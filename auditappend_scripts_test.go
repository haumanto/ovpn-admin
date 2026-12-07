package main

// Tests T5, T6, T7 and T14 of the audit-append design: the loop file setup/audit-probe.sh with a stub command, the wiring of the
// start script, the freeze of the existing probe's files, and the layout step for the event file. As in rehash_scripts_test.go
// they run the real scripts of setup/ under bash with stubs for the binaries; nothing here needs OpenVPN or a container. The
// helpers (setupFile, readSetup, worldTempDir, runShell, statLine, layoutRig, runLayout) are the ones of that file.

import (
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
