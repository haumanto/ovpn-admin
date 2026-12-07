package main

// Tests T5, T6, T7 and T14 of the audit-append design: the loop file setup/audit-probe.sh with a stub command, the wiring of the
// start script, the freeze of the existing probe's files, and the layout step for the event file. As in rehash_scripts_test.go
// they run the real scripts of setup/ under bash with stubs for the binaries; nothing here needs OpenVPN or a container. The
// helpers (setupFile, readSetup, worldTempDir, runShell, statLine, layoutRig, runLayout) are the ones of that file.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ---- the rig of the loop -----------------------------------------------------------------------------------------------------

type auditLoopRig struct {
	t      *testing.T
	dir    string
	state  string
	bin    string
	events string // one line per call of the stub command ("run <args>") and of the stub sleep ("sleep <n>"), in order
	env    []string
}

const (
	auditGoodLine    = `openvpn-user: audit probe user=65534 append=ok space=ok`
	auditProbeRecord = "audit-probe.json"
)

// newAuditLoopRig: a state directory, a stub "openvpn-user" that logs its arguments and prints $STUB_OUT, exits $STUB_RC and may
// sleep $STUB_SLEEP seconds, and a stub "sleep" that logs its argument and kills the shell that called it on the call number
// $STUB_STOP_AFTER (3 by default).
func newAuditLoopRig(t *testing.T) *auditLoopRig {
	t.Helper()
	dir := worldTempDir(t)
	r := &auditLoopRig{t: t, dir: dir, state: filepath.Join(dir, "state"), bin: filepath.Join(dir, "bin"), events: filepath.Join(dir, "events")}
	if err := os.Mkdir(r.state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(r.bin, 0755); err != nil {
		t.Fatal(err)
	}
	ou := "#!/bin/sh\nprintf 'run %s\\n' \"$*\" >> \"$STUB_EVENTS\"\n[ -z \"$STUB_SLEEP\" ] || exec sleep.real \"$STUB_SLEEP\"\n[ -z \"$STUB_OUT\" ] || printf '%b' \"$STUB_OUT\"\nexit \"${STUB_RC:-0}\"\n"
	sl := "#!/bin/sh\nprintf 'sleep %s\\n' \"$*\" >> \"$STUB_EVENTS\"\nn=$(grep -c '^sleep ' \"$STUB_EVENTS\")\n[ \"$n\" -lt \"${STUB_STOP_AFTER:-3}\" ] || kill -9 \"$PPID\"\n"
	for name, body := range map[string]string{"openvpn-user": ou, "sleep": sl} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realSleep, filepath.Join(r.bin, "sleep.real")); err != nil {
		t.Fatal(err)
	}
	r.env = []string{"PATH=" + r.bin + ":" + os.Getenv("PATH"), "STATE_DIR=" + r.state, "STUB_EVENTS=" + r.events}
	return r
}

func (r *auditLoopRig) stub(name, body string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.bin, name), []byte("#!/bin/sh\n"+body), 0755); err != nil {
		r.t.Fatal(err)
	}
}

func (r *auditLoopRig) run(script string, env ...string) shellResult {
	r.t.Helper()
	return runShell(r.t, "bash", append(append([]string{}, r.env...), env...), `. "$1"; `+script, setupFile(r.t, "audit-probe.sh"))
}

func (r *auditLoopRig) runX(script string, env ...string) shellResult {
	r.t.Helper()
	return runShell(r.t, "bash", append(append([]string{}, r.env...), env...), `set -ex; . "$1"; `+script, setupFile(r.t, "audit-probe.sh"))
}

func (r *auditLoopRig) recordPath() string { return filepath.Join(r.state, auditProbeRecord) }

func (r *auditLoopRig) lines(name string) []string {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, name))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func (r *auditLoopRig) record() (string, os.FileInfo) {
	r.t.Helper()
	raw, err := os.ReadFile(r.recordPath())
	if err != nil {
		r.t.Fatalf("no record: %v", err)
	}
	fi, _ := os.Lstat(r.recordPath())
	return string(raw), fi
}

var auditRecordRe = regexp.MustCompile(`^\{"version": 1, "time": ([0-9]+), "append": "([a-z]+)", "space": "([a-z]+)"\}\n$`)

func auditProbeOut(a, s string) string {
	return `openvpn-user: audit probe user=65534 append=` + a + ` space=` + s + `\n`
}

func auditProbeLines(out string) []string {
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(l, "audit probe:") {
			got = append(got, l)
		}
	}
	return got
}

// ---- T5: the record ----------------------------------------------------------------------------------------------------------

func TestAuditT5_TheLoopRecordsEveryWordAsRootWithMode0600(t *testing.T) {
	r := newAuditLoopRig(t)
	appendWords := strings.Fields("ok eacces eperm erofs eisdir enotdir enospc edquot eloop notreg enxio enoent other")
	spaceWords := strings.Fields("ok enospc edquot eacces eperm erofs enoent other")
	calls := 0
	check := func(a, s string) {
		t.Helper()
		start := time.Now().Unix()
		if res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut(a, s)); res.code != 0 {
			t.Fatalf("audit_probe_once: exit %d: %s", res.code, res.out)
		}
		calls++
		rec, fi := r.record()
		m := auditRecordRe.FindStringSubmatch(rec)
		if m == nil {
			t.Fatalf("record %q is not the record of the design", rec)
		}
		if ts, _ := strconv.ParseInt(m[1], 10, 64); ts < start-1 || ts > time.Now().Unix()+1 {
			t.Errorf("record time %s is not now", m[1])
		}
		if m[2] != a || m[3] != s {
			t.Errorf("record append=%s space=%s, want %s %s", m[2], m[3], a, s)
		}
		if fi.Mode().Perm() != 0600 || !fi.Mode().IsRegular() {
			t.Errorf("record mode %v, want a regular file of 0600", fi.Mode())
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
			t.Errorf("the record belongs to uid %v, want the uid of the loop (root in the container)", fi.Sys())
		}
		if ents, _ := os.ReadDir(r.state); len(ents) != 1 {
			t.Errorf("state directory holds %d entries, want the record alone (no temporary file)", len(ents))
		}
	}
	for _, a := range appendWords {
		check(a, "ok")
	}
	for _, s := range spaceWords {
		check("ok", s)
	}
	ev := r.lines("events")
	want := "run audit-probe --audit-log=/etc/openvpn/audit/audit.tsv --as-user=nobody --as-group=nogroup"
	if len(ev) != calls || ev[0] != want {
		t.Errorf("the command was called %d times as %q, want %d calls of %q", len(ev), ev[0], calls, want)
	}
}

func TestAuditT5_AnythingButTheOneLineIsNoanswerTwice(t *testing.T) {
	good := `openvpn-user: audit probe user=65534 append=ok space=ok`
	cases := map[string]struct{ out, rc string }{
		"an unknown word":                  {out: `openvpn-user: audit probe user=65534 append=maybe space=ok\n`},
		"a word of the other list":         {out: `openvpn-user: audit probe user=65534 append=ok space=eisdir\n`},
		"noanswer from the command itself": {out: `openvpn-user: audit probe user=65534 append=noanswer space=noanswer\n`},
		"a missing field":                  {out: `openvpn-user: audit probe user=65534 append=ok\n`},
		"extra text on the line":           {out: good + ` and more\n`},
		"a second line":                    {out: good + `\nsomething else\n`},
		"text before the line":             {out: "noise\\n" + good + `\n`},
		"no output":                        {out: ``},
		"a non-numeric user":               {out: `openvpn-user: audit probe user=nobody append=ok space=ok\n`},
		"a good line, exit status":         {out: good + `\n`, rc: "3"},
		"upper case words":                 {out: `openvpn-user: audit probe user=1 append=OK space=OK\n`},
		"a record that injects":            {out: `openvpn-user: audit probe user=1 append=ok", "x": "space=ok\n`},
		"the line of the other probe":      {out: `openvpn-user: rehash probe user=65534 spool=ok report=ok\n`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newAuditLoopRig(t)
			env := []string{"STUB_OUT=" + c.out}
			if c.rc != "" {
				env = append(env, "STUB_RC="+c.rc)
			}
			if res := r.run(`audit_probe_once`, env...); res.code != 0 {
				t.Fatalf("exit %d: %s", res.code, res.out)
			}
			rec, _ := r.record()
			if m := auditRecordRe.FindStringSubmatch(rec); m == nil || m[2] != "noanswer" || m[3] != "noanswer" {
				t.Errorf("record %q, want noanswer twice", rec)
			}
		})
	}
}

func TestAuditT5_ACommandThatRunsTooLongIsNoanswerTwice(t *testing.T) {
	r := newAuditLoopRig(t)
	start := time.Now()
	// the limit is a constant (30 seconds); the test lowers the variable after the script is read, as a test of the mechanism
	res := r.run(`AUDIT_PROBE_TIMEOUT=1; audit_probe_once`, "STUB_SLEEP=20", "STUB_OUT="+auditProbeOut("ok", "ok"))
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the probe was not stopped: %v", time.Since(start))
	}
	if rec, _ := r.record(); !strings.Contains(rec, `"append": "noanswer", "space": "noanswer"`) {
		t.Errorf("record %q, want noanswer twice", rec)
	}
	if got := auditProbeLines(res.out); len(got) != 1 || !strings.HasSuffix(got[0], "(exit status 137)") {
		t.Errorf("lines %q, want one line that ends with the exit status of the killed command", got)
	}
}

// ---- T5: the lines on stderr -------------------------------------------------------------------------------------------------

func TestAuditT5_TheFirstRunPrintsItsLineThenOneLinePerChange(t *testing.T) {
	r := newAuditLoopRig(t)
	script := `
run() { STUB_OUT="$1"; export STUB_OUT; audit_probe_once; }
run '` + auditProbeOut("ok", "ok") + `'
run '` + auditProbeOut("ok", "ok") + `'
run '` + auditProbeOut("eacces", "ok") + `'
run '` + auditProbeOut("eacces", "ok") + `'
run '` + auditProbeOut("eperm", "ok") + `'
run '` + auditProbeOut("ok", "ok") + `'
run '` + auditProbeOut("ok", "ok") + `'`
	res := r.run(script)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	want := []string{
		"audit probe: append=ok space=ok",
		"audit probe: append=eacces space=ok",
		"audit probe: append=eperm space=ok",
		"audit probe: append=ok space=ok",
	}
	if got := auditProbeLines(res.out); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines %q, want %q", got, want)
	}
}

func TestAuditT5_TheNoanswerLineHoldsTheExitStatus(t *testing.T) {
	r := newAuditLoopRig(t)
	res := r.run(`audit_probe_once`, "STUB_RC=3", "STUB_OUT=")
	got := auditProbeLines(res.out)
	if len(got) != 1 || got[0] != "audit probe: append=noanswer space=noanswer (exit status 3)" {
		t.Errorf("lines %q", got)
	}
	// a line the command printed that does not fit, with exit status 0, says so too
	r = newAuditLoopRig(t)
	res = r.run(`audit_probe_once`, "STUB_OUT=garbage\\n")
	got = auditProbeLines(res.out)
	if len(got) != 1 || got[0] != "audit probe: append=noanswer space=noanswer (exit status 0)" {
		t.Errorf("lines %q", got)
	}
}

func TestAuditT5_AStateThatIsNotTwoOkIsPrintedAgainAtEverySixtiethRunAndAHealthyOneNever(t *testing.T) {
	r := newAuditLoopRig(t)
	res := r.run(`export STUB_OUT='` + auditProbeOut("eacces", "ok") + `'; for i in $(seq 1 59); do audit_probe_once; done`)
	if got := auditProbeLines(res.out); len(got) != 1 {
		t.Fatalf("59 runs of one failing result printed %d lines, want 1: %q", len(got), got)
	}
	r = newAuditLoopRig(t)
	res = r.run(`export STUB_OUT='` + auditProbeOut("eacces", "ok") + `'; for i in $(seq 1 120); do audit_probe_once; done`)
	got := auditProbeLines(res.out)
	if len(got) != 3 {
		t.Fatalf("120 runs of one failing result printed %d lines, want 3 (runs 1, 60 and 120): %q", len(got), got)
	}
	for _, l := range got {
		if l != "audit probe: append=eacces space=ok" {
			t.Errorf("repeated line %q", l)
		}
	}
	r = newAuditLoopRig(t)
	res = r.run(`export STUB_OUT='` + auditProbeOut("ok", "ok") + `'; for i in $(seq 1 130); do audit_probe_once; done`)
	if got := auditProbeLines(res.out); len(got) != 1 {
		t.Errorf("130 healthy runs printed %d lines, want 1 (the first): %q", len(got), got)
	}
}

// ---- T5: a record that cannot be written -----------------------------------------------------------------------------------------

func (r *auditLoopRig) failingMv() {
	r.t.Helper()
	r.stub("mv", "exit 1\n")
}

func TestAuditT5_ARecordThatCannotBeWrittenIsCutToOneByteWhenItIsARegularFile(t *testing.T) {
	r := newAuditLoopRig(t)
	if res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok")); res.code != 0 {
		t.Fatalf("the first record: %s", res.out)
	}
	before, _ := r.record()
	if len(before) < 40 {
		t.Fatalf("record %q is shorter than expected", before)
	}
	r.failingMv()
	res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok"))
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	after, fi := r.record()
	if len(after) != 1 || after != before[:1] {
		t.Errorf("record %q after a failed write, want its first byte %q", after, before[:1])
	}
	if fi.Size() != 1 {
		t.Errorf("size %d, want 1", fi.Size())
	}
	want := "audit probe: cannot write " + r.recordPath() + "; cut it short"
	found := false
	for _, l := range auditProbeLines(res.out) {
		found = found || l == want
	}
	if !found {
		t.Errorf("output %q does not hold the line %q", res.out, want)
	}
	if ents, _ := os.ReadDir(r.state); len(ents) != 1 {
		t.Errorf("the state directory holds %d entries, want the record alone (the temporary file is removed)", len(ents))
	}
}

func TestAuditT5_ARecordThatIsNotARegularFileIsLeftAloneAndTheLineSaysSo(t *testing.T) {
	for _, kind := range []string{"link", "fifo", "directory", "nothing", "a link to a directory"} {
		t.Run(kind, func(t *testing.T) {
			r := newAuditLoopRig(t)
			rec := r.recordPath()
			target := filepath.Join(r.dir, "target")
			if err := os.WriteFile(target, []byte("the target stays whole\n"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "link":
				if err := os.Symlink(target, rec); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(rec, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(rec, 0700); err != nil {
					t.Fatal(err)
				}
			case "a link to a directory":
				d := filepath.Join(r.dir, "adir")
				if err := os.Mkdir(d, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(d, rec); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "directory" && kind != "a link to a directory" {
				r.failingMv() // a real rename replaces a link or a FIFO; the stub makes the write fail
			}
			start := time.Now()
			res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok"))
			if time.Since(start) > 10*time.Second {
				t.Errorf("the step took %v: a FIFO must not hold it", time.Since(start))
			}
			if res.code != 0 {
				t.Fatalf("exit %d: %s", res.code, res.out)
			}
			want := "audit probe: cannot write " + rec + " and cannot cut it short"
			found := false
			for _, l := range auditProbeLines(res.out) {
				found = found || l == want
			}
			if !found {
				t.Errorf("output %q does not hold the line %q", res.out, want)
			}
			if b, _ := os.ReadFile(target); string(b) != "the target stays whole\n" {
				t.Errorf("the target of the link changed: %q", b)
			}
			fi, err := os.Lstat(rec)
			switch kind {
			case "nothing":
				if !os.IsNotExist(err) {
					t.Errorf("something was made at the record's name: %v", err)
				}
			case "link", "a link to a directory":
				if err != nil || fi.Mode()&os.ModeSymlink == 0 {
					t.Errorf("the link is gone: %v, %v", fi, err)
				}
			case "fifo":
				if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
					t.Errorf("the FIFO is gone: %v, %v", fi, err)
				}
			case "directory":
				if err != nil || !fi.IsDir() {
					t.Errorf("the directory is gone: %v, %v", fi, err)
				}
				if ents, _ := os.ReadDir(rec); len(ents) != 0 {
					t.Errorf("the record was moved into the directory: %d entries", len(ents))
				}
			}
			for _, e := range func() []os.DirEntry { e, _ := os.ReadDir(r.state); return e }() {
				if strings.Contains(e.Name(), ".tmp.") {
					t.Errorf("a temporary file is left: %s", e.Name())
				}
			}
		})
	}
}

func TestAuditT5_ACutThatFailsSaysSoAndLeavesTheOldRecord(t *testing.T) {
	r := newAuditLoopRig(t)
	if res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok")); res.code != 0 {
		t.Fatalf("the first record: %s", res.out)
	}
	before, _ := r.record()
	r.failingMv()
	r.stub("truncate", "exit 1\n")
	res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok"))
	if after, _ := r.record(); after != before {
		t.Errorf("record %q, want it as it was %q", after, before)
	}
	want := "audit probe: cannot write " + r.recordPath() + " and cannot cut it short"
	found := false
	for _, l := range auditProbeLines(res.out) {
		found = found || l == want
	}
	if !found {
		t.Errorf("output %q does not hold the line %q", res.out, want)
	}
}

func TestAuditT5_ACutRecordCallsTruncateWithTheOneByteFlagOnly(t *testing.T) {
	r := newAuditLoopRig(t)
	if res := r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok")); res.code != 0 {
		t.Fatalf("the first record: %s", res.out)
	}
	r.failingMv()
	r.stub("truncate", "printf '%s\\n' \"$*\" >> \"$STUB_EVENTS\"\nexit 0\n")
	r.run(`audit_probe_once`, "STUB_OUT="+auditProbeOut("ok", "ok"))
	var got []string
	for _, l := range r.lines("events") {
		if !strings.HasPrefix(l, "run ") && !strings.HasPrefix(l, "sleep ") {
			got = append(got, l)
		}
	}
	if len(got) != 1 || got[0] != "-s 1 "+r.recordPath() {
		t.Errorf("truncate was called as %q, want exactly one call of '-s 1 <record>' (one byte, not none)", got)
	}
}

func TestAuditT5_TheWriteFailureLineIsPrintedWhenItBeginsAndAtEverySixtiethRun(t *testing.T) {
	r := newAuditLoopRig(t)
	missing := filepath.Join(r.dir, "no-such-state-dir")
	res := r.run(`export STUB_OUT='`+auditProbeOut("ok", "ok")+`'; for i in $(seq 1 120); do audit_probe_once; done`, "STATE_DIR="+missing)
	var got []string
	for _, l := range auditProbeLines(res.out) {
		if strings.Contains(l, "cannot write") {
			got = append(got, l)
		}
	}
	want := "audit probe: cannot write " + filepath.Join(missing, auditProbeRecord) + " and cannot cut it short"
	if len(got) != 3 || got[0] != want {
		t.Errorf("%d lines %q, want 3 (runs 1, 60 and 120) of %q", len(got), got, want)
	}
	// nothing else is printed: the shell's own error text of a failed write must not come every minute beside the loop's line
	if n, m := len(strings.Split(strings.TrimSpace(res.out), "\n")), len(auditProbeLines(res.out)); n != m {
		t.Errorf("%d lines of output, %d of them the loop's own:\n%s", n, m, res.out)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("the loop made the state directory: %v", err)
	}
	// a write that works again ends the state: the next failure prints again at once
	r = newAuditLoopRig(t)
	r.failingMv()
	res = r.run(`export STUB_OUT='` + auditProbeOut("ok", "ok") + `'; audit_probe_once; audit_probe_once; rm -f "${STATE_DIR}/../bin/mv"; hash -r; audit_probe_once; ` +
		`printf '#!/bin/sh\nexit 1\n' > "${STATE_DIR}/../bin/mv"; chmod 755 "${STATE_DIR}/../bin/mv"; hash -r; audit_probe_once`)
	n := 0
	for _, l := range auditProbeLines(res.out) {
		if strings.Contains(l, "cannot write") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d write failure lines, want 2 (one when it began, one when it began again after a good write)", n)
	}
}

// ---- T5/T6: the loop and the start function ------------------------------------------------------------------------------------

func TestAuditT5_TheLoopSleepsSixtySecondsBeforeEachRun(t *testing.T) {
	r := newAuditLoopRig(t)
	res := r.run(`audit_probe_loop`, "STUB_OUT="+auditProbeOut("ok", "ok"))
	if res.code != 128+int(syscall.SIGKILL) {
		t.Fatalf("the loop ended with %d (%s); the stub sleep stops it with SIGKILL on the third call", res.code, res.out)
	}
	ev := r.lines("events")
	want := []string{"sleep 60", "run audit-probe --audit-log=/etc/openvpn/audit/audit.tsv --as-user=nobody --as-group=nogroup", "sleep 60",
		"run audit-probe --audit-log=/etc/openvpn/audit/audit.tsv --as-user=nobody --as-group=nogroup", "sleep 60"}
	if strings.Join(ev, "\n") != strings.Join(want, "\n") {
		t.Errorf("events %q, want %q (the first run of a start is made by the start function, so the loop sleeps first)", ev, want)
	}
}

func TestAuditT6_TheStartFunctionMakesOneRunBeforeItStartsTheLoopAndTheLoopRepeatsNoLine(t *testing.T) {
	r := newAuditLoopRig(t)
	res := r.run(`audit_probe_start; wait`, "STUB_OUT="+auditProbeOut("ok", "ok"))
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	ev := r.lines("events")
	if len(ev) < 2 || !strings.HasPrefix(ev[0], "run ") || ev[1] != "sleep 60" {
		t.Fatalf("events %q: the first run must come before the first sleep", ev)
	}
	runs := 0
	for _, l := range ev {
		if strings.HasPrefix(l, "run ") {
			runs++
		}
	}
	if runs != 3 {
		t.Errorf("%d runs, want 3 (one in the foreground and two of the loop before the stub stops it)", runs)
	}
	if got := auditProbeLines(res.out); len(got) != 1 || got[0] != "audit probe: append=ok space=ok" {
		t.Errorf("lines %q, want the one line of the first run (the loop inherits its result and repeats nothing)", got)
	}
	if rec, _ := r.record(); auditRecordRe.FindStringSubmatch(rec) == nil {
		t.Errorf("record %q", rec)
	}
}

func TestAuditT6_AFirstRunThatFailsOrHitsItsTimeoutDoesNotStopTheScript(t *testing.T) {
	for name, env := range map[string][]string{
		"a failing command":                   {"STUB_RC=1", "STUB_OUT="},
		"a command that hangs":                {"STUB_SLEEP=20", "STUB_OUT=" + auditProbeOut("ok", "ok")},
		"a state tree that cannot be written": {"STATE_DIR=/nonexistent/state", "STUB_OUT=" + auditProbeOut("ok", "ok")},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAuditLoopRig(t)
			start := time.Now()
			res := r.runX(`AUDIT_PROBE_TIMEOUT=1; audit_probe_start; echo SCRIPT-WENT-ON; wait`, env...)
			if res.code != 0 || !strings.Contains(res.out, "SCRIPT-WENT-ON") {
				t.Fatalf("exit %d: the script did not go on:\n%s", res.code, res.out)
			}
			if time.Since(start) > 15*time.Second {
				t.Errorf("took %v", time.Since(start))
			}
		})
	}
}

func TestAuditT6_TheStartFunctionSwitchesTracingOffForItsOwnLinesAndBackOnForTheCaller(t *testing.T) {
	r := newAuditLoopRig(t)
	res := r.runX(`audit_probe_start; echo AFTER-START; wait`, "STUB_OUT="+auditProbeOut("ok", "ok"))
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	for _, traced := range []string{"+ timeout", "+ openvpn-user", "+ printf", "+ date", "+ mv "} {
		if strings.Contains(res.out, traced) {
			t.Errorf("the output holds the traced line %q: tracing must be off for the function's own lines", traced)
		}
	}
	if !strings.Contains(res.out, "+ echo AFTER-START") {
		t.Errorf("the caller's tracing was not switched back on:\n%s", res.out)
	}
}

func TestAuditT6_WithAnotherAuditLogFileTheStartPrintsTheLineAndStillPassesTheConstant(t *testing.T) {
	line := "audit probe: OVPN_AUDIT_LOG is set to /srv/other/audit.tsv, but the connection hooks do not see that variable and write /etc/openvpn/audit/audit.tsv; the write test tests that file. Remove the override."
	r := newAuditLoopRig(t)
	res := r.run(`audit_probe_start; wait`, "AUDIT_LOG_FILE=/srv/other/audit.tsv", "STUB_OUT="+auditProbeOut("ok", "ok"))
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	if n := strings.Count(res.out, line+"\n"); n != 1 {
		t.Errorf("the line was printed %d times, want once; output:\n%s", n, res.out)
	}
	if strings.Index(res.out, line) > strings.Index(res.out, "audit probe: append=") {
		t.Errorf("the line must come before the first run's line:\n%s", res.out)
	}
	for _, l := range r.lines("events") {
		if strings.HasPrefix(l, "run ") && !strings.Contains(l, "--audit-log=/etc/openvpn/audit/audit.tsv ") {
			t.Errorf("the command got %q: the path must be the constant, not AUDIT_LOG_FILE", l)
		}
	}
	for name, env := range map[string][]string{"the default": {"AUDIT_LOG_FILE=/etc/openvpn/audit/audit.tsv"}, "not set by a layout": {}, "an empty value is the default": {"AUDIT_LOG_FILE="}} {
		r = newAuditLoopRig(t)
		res = r.run(`audit_probe_start; wait`, append(env, "STUB_OUT="+auditProbeOut("ok", "ok"))...)
		if strings.Contains(res.out, "OVPN_AUDIT_LOG is set to") {
			t.Errorf("%s: the override line was printed:\n%s", name, res.out)
		}
	}
}

// ---- T14: the layout step for the event file ------------------------------------------------------------------------------------------

func auditLayoutFileFunction(t *testing.T) string {
	t.Helper()
	src := readSetup(t, "layout.sh")
	i := strings.Index(src, "# layout_file PATH OWNER: an existing file gets owner and mode 0600")
	if i < 0 {
		t.Fatal("the comment line of layout_file is gone")
	}
	j := strings.Index(src[i:], "\n}\n")
	if j < 0 {
		t.Fatal("the end of layout_file is gone")
	}
	return src[i : i+j+3]
}

func TestAuditT14_TheBodyOfLayoutFileIsByteForByteThatOfTheBase(t *testing.T) {
	sum := sha256.Sum256([]byte(auditLayoutFileFunction(t)))
	if got, want := hex.EncodeToString(sum[:]), "f7d050441eaed7133e021bf8036fdfc56748993135627fc06c7210b61ac5cf2a"; got != want {
		t.Errorf("layout_file (its comment line and its body): sha256 %s, want %s", got, want)
	}
}

func TestAuditT14_ADirectoryAtTheEventFilesPathKeepsItsModeAndOwnerAndTheStartGoesOn(t *testing.T) {
	audit, state, env := layoutRig(t)
	if err := os.MkdirAll(audit, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(audit, "audit.tsv")
	if err := os.Mkdir(p, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0755); err != nil {
		t.Fatal(err)
	}
	before := statLine(t, p)
	res := runLayout(t, env)
	if res.code != 0 {
		t.Fatalf("layout: exit %d, want 0 (a start does not refuse for a directory at the event file): %s", res.code, res.out)
	}
	if after := statLine(t, p); after != before {
		t.Errorf("the directory changed: %q then %q (no chown, no chmod)", before, after)
	}
	var lines []string
	for _, l := range strings.Split(res.out, "\n") {
		if strings.Contains(l, "audit event file") {
			lines = append(lines, l)
		}
	}
	want := "ERROR: audit event file: " + p + " exists and is not a regular file; the connection hooks cannot record events until it is moved away (the start continues)"
	if len(lines) != 1 || lines[0] != want {
		t.Errorf("lines %q, want exactly %q", lines, want)
	}
	if strings.Contains(res.out, "ERROR: layout:") {
		t.Errorf("the output holds a line that starts with 'ERROR: layout:', which means a start that stops: %s", res.out)
	}
	// the rest of the layout was done: the state tree is there
	if got := statLine(t, state); !strings.HasPrefix(got, "root:root 700 directory") {
		t.Errorf("the state directory is %q", got)
	}
}

func TestAuditT14_ALinkIsStillRefusedAlsoALinkToADirectory(t *testing.T) {
	for _, kind := range []string{"a link to a file", "a link to a directory", "a dangling link"} {
		t.Run(kind, func(t *testing.T) {
			audit, _, env := layoutRig(t)
			if err := os.MkdirAll(audit, 0700); err != nil {
				t.Fatal(err)
			}
			other := worldTempDir(t)
			target := filepath.Join(other, "t")
			switch kind {
			case "a link to a file":
				if err := os.WriteFile(target, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "a link to a directory":
				target = other
			}
			p := filepath.Join(audit, "audit.tsv")
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			res := runLayout(t, env)
			if res.code == 0 {
				t.Fatalf("the layout step went on over a link: %s", res.out)
			}
			if !strings.Contains(res.out, "ERROR: layout:") || !strings.Contains(res.out, "symbolic link") {
				t.Errorf("output %q does not say why it stopped", res.out)
			}
			if fi, _ := os.Lstat(p); fi == nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("the link was replaced")
			}
		})
	}
}

func TestAuditT14_ARegularEventFileGetsTheHooksOwnerAndMode0600AsBefore(t *testing.T) {
	audit, _, env := layoutRig(t)
	if err := os.MkdirAll(audit, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(audit, "audit.tsv")
	if err := os.WriteFile(p, []byte("auth_ok\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	if got := statLine(t, p); !strings.HasPrefix(got, "nobody:nogroup 600 regular file") {
		t.Errorf("the event file is %q, want nobody:nogroup 600", got)
	}
	// a second run changes nothing
	before := statLine(t, p)
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("second layout run: exit %d: %s", res.code, res.out)
	}
	if after := statLine(t, p); after != before {
		t.Errorf("a second run changed the event file: %q then %q", before, after)
	}
	// a missing event file is left to its writer
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("layout without an event file: exit %d: %s", res.code, res.out)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("the layout step made the event file: %v", err)
	}
}

// An event file whose owner cannot be set still stops the start, as before (the immutable file with a wrong owner: chattr +i needs
// a capability the test does not have, so the same refusal is made by a chown that fails).
func TestAuditT14_AnOwnerThatCannotBeSetStillReturnsNonZero(t *testing.T) {
	audit, _, env := layoutRig(t)
	rehashDir := filepath.Join(audit, "rehash-failed")
	if err := os.MkdirAll(rehashDir, 0700); err != nil {
		t.Fatal(err)
	}
	// the two directories already belong to the hooks' owner, so that only the event file's owner has to be set
	if out, err := exec.Command("chown", "-R", "nobody:nogroup", audit).CombinedOutput(); err != nil {
		t.Skipf("no nobody:nogroup here: %v: %s", err, out)
	}
	p := filepath.Join(audit, "audit.tsv")
	if err := os.WriteFile(p, nil, 0600); err != nil { // root's, the hooks' owner is nobody
		t.Fatal(err)
	}
	bin := stubBin(t, "chown", "echo 'chown: Operation not permitted' >&2\nexit 1\n")
	res := runLayout(t, append(env, "PATH="+bin+":"+os.Getenv("PATH")))
	if res.code == 0 {
		t.Fatalf("the layout step went on over a file whose owner it cannot set: %s", res.out)
	}
	if strings.Contains(res.out, "audit event file") {
		t.Errorf("the refusal came with the line for a file that is not regular: %s", res.out)
	}
}

func TestAuditT14_TheProbeRecordIsReownedLikeTheOtherRootFilesAndALinkInItsPlaceIsRefused(t *testing.T) {
	_, state, env := layoutRig(t)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	rec := filepath.Join(state, "audit-probe.json")
	if err := os.WriteFile(rec, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rec, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(rec, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	if got := statLine(t, rec); !strings.HasPrefix(got, "root:root 600 regular file") {
		t.Errorf("audit-probe.json is %q, want root:root 600", got)
	}
	if err := os.Remove(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", rec); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code == 0 {
		t.Errorf("a symlink as the probe record was accepted: %s", res.out)
	}
	// and the layout step does not make the record
	_, state2, env2 := layoutRig(t)
	if res := runLayout(t, env2); res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	if _, err := os.Stat(filepath.Join(state2, "audit-probe.json")); !os.IsNotExist(err) {
		t.Errorf("the layout step made the probe record: %v", err)
	}
}

// A path that is not a regular file at one of the six files of the state tree is handled as it was: layout_file sets owner and
// mode 0600 on it, a directory included, and prints nothing about the connection hooks.
func TestAuditT14_ADirectoryAtOneOfTheSixStateFilesIsHandledAsBefore(t *testing.T) {
	_, state, env := layoutRig(t)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(state, "bans.tsv")
	if err := os.Mkdir(p, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0755); err != nil {
		t.Fatal(err)
	}
	res := runLayout(t, env)
	if res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	if got := statLine(t, p); !strings.HasPrefix(got, "root:root 600 directory") {
		t.Errorf("a directory at bans.tsv is %q, want root:root 600 as layout_file always did", got)
	}
	if strings.Contains(res.out, "audit event file") {
		t.Errorf("a line about the connection hooks for the ban list: %s", res.out)
	}
}

// ---- T6: the wiring --------------------------------------------------------------------------------------------------------------

func TestAuditT6_StartScriptSourcesTheLoopAndStartsItOnceAfterTheLayoutAndBeforeTheBanEngine(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	srcLine := `. "$(dirname "${BASH_SOURCE[0]}")/audit-probe.sh"`
	layoutIdx := strings.Index(conf, "ovpn_layout_prepare\n")
	srcIdx := strings.Index(conf, srcLine)
	startIdx := strings.Index(conf, "\naudit_probe_start\n")
	banIdx := strings.Index(conf, "# --- OpenVPN log, ban engine")
	passwdIdx := strings.Index(conf, `if [ "${OVPN_PASSWD_AUTH:-false}" = "true" ]; then`)
	if layoutIdx < 0 || srcIdx < layoutIdx || startIdx < srcIdx || banIdx < startIdx || passwdIdx < 0 {
		t.Fatalf("order in configure.sh: layout %d, source %d, start %d, ban engine %d; want them in this order", layoutIdx, srcIdx, startIdx, banIdx)
	}
	if strings.Count(conf, srcLine) != 1 || strings.Count(conf, "audit_probe_start") != 1 {
		t.Errorf("configure.sh must source the loop once (%d) and start it once (%d)", strings.Count(conf, srcLine), strings.Count(conf, "audit_probe_start"))
	}
	// not inside any condition: every block that opens between the layout step and the start line is closed again before it
	open := 0
	opens := regexp.MustCompile(`^\s*(if|case|while|until|for)\b`)
	closes := regexp.MustCompile(`^\s*(fi|esac|done)\b`)
	for _, l := range strings.Split(conf[layoutIdx:startIdx], "\n") {
		if opens.MatchString(l) {
			open++
		}
		if closes.MatchString(l) {
			open--
		}
	}
	if open != 0 {
		t.Errorf("the start line is inside %d open block(s)", open)
	}
	if !strings.Contains(conf, "\naudit_probe_start\n") {
		t.Errorf("the start line is not on a line of its own at the left margin")
	}
}

func TestAuditT6_TheLoopFilesConstantsUserGroupAndPathAreTheOnesTheHooksUse(t *testing.T) {
	probe := readSetup(t, "audit-probe.sh")
	ovpn := readSetup(t, "openvpn.conf")
	for key, name := range map[string]string{"user": "AUDIT_PROBE_USER", "group": "AUDIT_PROBE_GROUP"} {
		cm := regexp.MustCompile(`(?m)^` + key + ` (\S+)$`).FindStringSubmatch(ovpn)
		pm := regexp.MustCompile(`(?m)^` + name + `=(\S+)$`).FindStringSubmatch(probe)
		if cm == nil || pm == nil || cm[1] != pm[1] {
			t.Errorf("openvpn.conf %q %v, loop %s %v", key, cm, name, pm)
		}
	}
	if !regexp.MustCompile(`(?m)^AUDIT_PROBE_INTERVAL=60$`).MatchString(probe) || !regexp.MustCompile(`(?m)^AUDIT_PROBE_TIMEOUT=30$`).MatchString(probe) {
		t.Errorf("the loop's constants are not 60 and 30 seconds")
	}
	// the path is the constant, equal to the default of the hooks' own line, and not the layout's variable
	re := regexp.MustCompile(`\$\{OVPN_AUDIT_LOG:-([^}]*)\}`)
	hooks := re.FindStringSubmatch(readSetup(t, "audit.sh"))
	pm := regexp.MustCompile(`(?m)^AUDIT_PROBE_PATH=(\S+)$`).FindStringSubmatch(probe)
	if hooks == nil || pm == nil || hooks[1] != pm[1] || pm[1] != "/etc/openvpn/audit/audit.tsv" {
		t.Errorf("the hooks' default %v, the loop's constant %v", hooks, pm)
	}
	for _, l := range strings.Split(probe, "\n") {
		if strings.Contains(l, "audit-probe --audit-log=") && strings.Contains(l, "AUDIT_LOG_FILE") {
			t.Errorf("the command line gives AUDIT_LOG_FILE, not the constant: %q", l)
		}
	}
	if !strings.Contains(probe, `openvpn-user audit-probe --audit-log="${AUDIT_PROBE_PATH}"`) {
		t.Errorf("the loop does not run the command with the constant path")
	}
	// nothing in setup/ hands OVPN_AUDIT_LOG to the hooks
	ents, err := os.ReadDir("setup")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join("setup", e.Name()))
		if err != nil {
			continue
		}
		for i, l := range strings.Split(string(raw), "\n") {
			if strings.Contains(l, "setenv") && strings.Contains(l, "OVPN_AUDIT_LOG") {
				t.Errorf("setup/%s:%d hands OVPN_AUDIT_LOG to the hooks: %q; the probe's path would have to change in the same change", e.Name(), i+1, l)
			}
		}
	}
	// no tool in the image changes its privileges for it
	if strings.Contains(probe, "--privileged") || strings.Contains(probe, "cap-add") || strings.Contains(probe, "--security-opt") {
		t.Errorf("the loop asks for more privilege")
	}
	if !strings.Contains(probe, "truncate -s 1") || strings.Contains(probe, ": >") && strings.Contains(probe, "\"${rec}\"") {
		t.Errorf("the cut is not 'truncate -s 1'")
	}
}

// ---- T7: the existing probe's files, byte for byte ----------------------------------------------------------------------------------

func TestAuditT7_TheExistingProbesFilesAreByteForByteTheSame(t *testing.T) {
	for path, want := range map[string]string{
		"setup/rehash-probe.sh":                        "d95ada71d7ee350d4b621c1205cca54ce1bd975ca8470a2ab559885c3277ecc2",
		"third_party/openvpn-user/src/rehash_probe.go": "2cfce4d12cab1ab1a46ac060ab3eada8dac7d1cc74d94368767c729cc22a6414",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: sha256 %s, want %s (the existing probe is not edited)", path, got, want)
		}
	}
	// and the regex the existing loop accepts is still in its file
	if !strings.Contains(readSetup(t, "rehash-probe.sh"), `re='^openvpn-user: rehash probe user=[0-9]+ spool=(ok|fail) report=(ok|fail)$'`) {
		t.Errorf("the existing probe's regex moved")
	}
}
