package main

// Tests T61 (the scripts of the openvpn container) and T84 (the probe loop) of the rehash-severity design, sections 6 and 7.7.
// They run the real scripts of setup/ under bash and sh with stubs for the binaries; nothing here needs OpenVPN or a container.

import (
	"bytes"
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

func setupFile(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("setup", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func readSetup(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(setupFile(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// worldTempDir is a temporary directory every user can enter (the layout script hands directories to "nobody").
func worldTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "rehash-scripts-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

type shellResult struct {
	out  string
	code int
}

func runShell(t *testing.T, shell string, env []string, script string, args ...string) shellResult {
	t.Helper()
	cmd := exec.Command(shell, append([]string{"-c", script, "sh"}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	res := shellResult{out: buf.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		res.code = ee.ExitCode()
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			res.code = 128 + int(ws.Signal())
		}
	} else if err != nil {
		t.Fatal(err)
	}
	return res
}

func statLine(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("stat", "-c", "%U:%G %a %F %z", path).CombinedOutput()
	if err != nil {
		t.Fatalf("stat %s: %v: %s", path, err, out)
	}
	return strings.TrimSpace(string(out))
}

// ---- T61: the layout step makes rehash-failed ------------------------------------------------------------------------------

func layoutRig(t *testing.T) (audit, state string, env []string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the layout script hands directories to nobody:nogroup and root:root; it needs root (the suite runs as root in the container)")
	}
	base := worldTempDir(t)
	audit, state = filepath.Join(base, "audit"), filepath.Join(base, "state")
	env = []string{"OVPN_AUDIT_LOG=" + filepath.Join(audit, "audit.tsv"), "OVPN_STATE_DIR=" + state, "OVPN_AUDIT_OWNER="}
	return
}

func runLayout(t *testing.T, env []string) shellResult {
	t.Helper()
	return runShell(t, "bash", env, `. "$1"; ovpn_layout_prepare`, setupFile(t, "layout.sh"))
}

func TestT61_LayoutMakesTheReportDirectory(t *testing.T) {
	audit, state, env := layoutRig(t)
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	rd := filepath.Join(audit, "rehash-failed")
	fi, err := os.Lstat(rd)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("rehash-failed is not a real directory: %v, %v", fi, err)
	}
	// the hooks' owner (the owner of the event file's directory) and mode 0700
	if got := statLine(t, rd); !strings.HasPrefix(got, "nobody:nogroup 700 directory") {
		t.Errorf("rehash-failed is %q, want nobody:nogroup 700 directory", got)
	}
	if got := statLine(t, audit); !strings.HasPrefix(got, "nobody:nogroup 700 directory") {
		t.Errorf("the audit directory is %q", got)
	}

	// a second run changes nothing: no chown, no chmod (the status change time stays)
	before := statLine(t, rd)
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("second layout run: exit %d: %s", res.code, res.out)
	}
	if after := statLine(t, rd); after != before {
		t.Errorf("a second run changed the directory: %q then %q", before, after)
	}
	// nothing was made in the state tree for it, and the probe record is not made by the layout step
	if _, err := os.Stat(filepath.Join(state, "rehash-failed")); !os.IsNotExist(err) {
		t.Errorf("rehash-failed appeared in the state tree: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "rehash-probe.json")); !os.IsNotExist(err) {
		t.Errorf("the layout step made the probe record: %v", err)
	}
}

func TestT61_LayoutFixesAWrongOwnerAndMode(t *testing.T) {
	audit, _, env := layoutRig(t)
	rd := filepath.Join(audit, "rehash-failed")
	if err := os.MkdirAll(rd, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rd, 0755); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	if got := statLine(t, rd); !strings.HasPrefix(got, "nobody:nogroup 700 directory") {
		t.Errorf("rehash-failed is %q, want nobody:nogroup 700 directory", got)
	}
}

func TestT61_LayoutRefusesALinkOrAFileInItsPlace(t *testing.T) {
	for _, kind := range []string{"symlink", "file"} {
		t.Run(kind, func(t *testing.T) {
			audit, _, env := layoutRig(t)
			if err := os.MkdirAll(audit, 0700); err != nil {
				t.Fatal(err)
			}
			rd := filepath.Join(audit, "rehash-failed")
			elsewhere := filepath.Join(worldTempDir(t), "elsewhere")
			if kind == "symlink" {
				if err := os.Mkdir(elsewhere, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(elsewhere, rd); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(rd, nil, 0600); err != nil {
				t.Fatal(err)
			}
			res := runLayout(t, env)
			if res.code == 0 {
				t.Fatalf("the layout step went on over a %s: %s", kind, res.out)
			}
			if kind == "symlink" && !strings.Contains(res.out, "symbolic link") {
				t.Errorf("output %q does not say why it stopped", res.out)
			}
			if kind == "symlink" {
				if _, err := os.Stat(filepath.Join(elsewhere, "x")); !os.IsNotExist(err) {
					t.Errorf("something appeared behind the link")
				}
				if fi, _ := os.Lstat(rd); fi == nil || fi.Mode()&os.ModeSymlink == 0 {
					t.Errorf("the link was replaced")
				}
			}
		})
	}
}

func TestT61_LayoutListsTheProbeRecordWithTheRootFiles(t *testing.T) {
	_, state, env := layoutRig(t)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	rec := filepath.Join(state, "rehash-probe.json")
	if err := os.WriteFile(rec, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rec, 0644); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code != 0 {
		t.Fatalf("layout: exit %d: %s", res.code, res.out)
	}
	if got := statLine(t, rec); !strings.HasPrefix(got, "root:root 600 regular file") {
		t.Errorf("rehash-probe.json is %q, want root:root 600", got)
	}
	// a link in its place is refused like every other file of the state tree
	if err := os.Remove(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", rec); err != nil {
		t.Fatal(err)
	}
	if res := runLayout(t, env); res.code == 0 {
		t.Errorf("a symlink as the probe record was accepted: %s", res.out)
	}
}

// ---- T61: the hook script passes --rehash-report-dir -------------------------------------------------------------------

func stubBin(t *testing.T, name, body string) string {
	t.Helper()
	dir := worldTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestT61_HookScriptPassesTheReportDirectoryOfTheEventFile(t *testing.T) {
	for _, rc := range []string{"0", "1"} {
		t.Run("openvpn-user exits "+rc, func(t *testing.T) {
			work := worldTempDir(t)
			args := filepath.Join(work, "args")
			stdin := filepath.Join(work, "stdin")
			bin := stubBin(t, "openvpn-user", "printf '%s\\n' \"$@\" > \"$STUB_ARGS\"\ncat > \"$STUB_STDIN\"\nexit \"$STUB_RC\"\n")
			creds := filepath.Join(work, "creds")
			if err := os.WriteFile(creds, []byte("alice\nthe-password\n"), 0600); err != nil {
				t.Fatal(err)
			}
			auditLog := filepath.Join(work, "audit", "events", "audit.tsv")
			env := []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "STUB_ARGS=" + args, "STUB_STDIN=" + stdin, "STUB_RC=" + rc,
				"common_name=alice", "OVPN_AUDIT_LOG=" + auditLog}
			res := runShell(t, "sh", env, `exec "$0" "$@"`, setupFile(t, "auth.sh"), creds)
			wantCode := 0
			if rc == "1" {
				wantCode = 1
			}
			if res.code != wantCode {
				t.Fatalf("auth.sh exit %d, want %d: %s", res.code, wantCode, res.out)
			}
			raw, err := os.ReadFile(args)
			if err != nil {
				t.Fatalf("the stub was not called: %v", err)
			}
			got := strings.Split(strings.TrimSpace(string(raw)), "\n")
			want := []string{"auth", "--db.path=/etc/openvpn/easyrsa/pki/users.db", "--user=alice", "--password-stdin",
				"--rehash-report-dir=" + filepath.Join(work, "audit", "events", "rehash-failed")}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("openvpn-user got %q, want %q", got, want)
			}
			if in, _ := os.ReadFile(stdin); string(in) != "the-password\n" {
				t.Errorf("the password did not go through stdin: %q", in)
			}
			if strings.Contains(string(raw), "the-password") {
				t.Errorf("the password is on the command line")
			}
		})
	}
}

func TestT61_HookScriptAndEventFileShareTheDirectoryVariableAndDefault(t *testing.T) {
	re := regexp.MustCompile(`\$\{OVPN_AUDIT_LOG:-([^}]*)\}`)
	auth := re.FindStringSubmatch(readSetup(t, "auth.sh"))
	audit := re.FindStringSubmatch(readSetup(t, "audit.sh"))
	if auth == nil || audit == nil || auth[1] != audit[1] || auth[1] != "/etc/openvpn/audit/audit.tsv" {
		t.Errorf("auth.sh default %v, audit.sh default %v: the report directory must derive from the same variable and default as the event file", auth, audit)
	}
	if !strings.Contains(readSetup(t, "auth.sh"), `/rehash-failed"`) {
		t.Errorf("auth.sh does not name rehash-failed")
	}
}

// ---- T61: the wiring of the start script --------------------------------------------------------------------------------

func TestT61_StartScriptSourcesTheProbeAndStartsItBesideTheLogLoop(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	srcLine := `. "$(dirname "${BASH_SOURCE[0]}")/rehash-probe.sh"`
	layoutIdx := strings.Index(conf, "ovpn_layout_prepare\n")
	srcIdx := strings.Index(conf, srcLine)
	rotateIdx := strings.Index(conf, "rotate_log \"${FAIL2BAN_LOG}\" || echo \"log rotation of ${FAIL2BAN_LOG} failed\"")
	startIdx := strings.Index(conf, "\nrehash_probe_start\n")
	addrIdx := strings.Index(conf, "\naddress_plan_line\n")
	if layoutIdx < 0 || srcIdx < layoutIdx || rotateIdx < srcIdx || startIdx < rotateIdx || addrIdx < startIdx {
		t.Errorf("order in configure.sh: layout %d, source %d, log loop %d, probe start %d, address plan %d; want them in this order", layoutIdx, srcIdx, rotateIdx, startIdx, addrIdx)
	}
	if strings.Count(conf, "rehash_probe_start") < 1 || strings.Count(conf, "\nrehash_probe_start\n") != 1 {
		t.Errorf("configure.sh must start the probe exactly once")
	}
	// the helper ships with the setup directory, and nothing else lists the files of it
	df, err := os.ReadFile("Dockerfile.openvpn")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(df), "COPY setup/ /etc/openvpn/setup") {
		t.Errorf("Dockerfile.openvpn no longer copies the whole setup directory; rehash-probe.sh would not ship")
	}
	// the user and group of the probe are the ones OpenVPN drops to
	ovpn := readSetup(t, "openvpn.conf")
	probe := readSetup(t, "rehash-probe.sh")
	for key, name := range map[string]string{"user": "REHASH_PROBE_USER", "group": "REHASH_PROBE_GROUP"} {
		cm := regexp.MustCompile(`(?m)^` + key + ` (\S+)$`).FindStringSubmatch(ovpn)
		pm := regexp.MustCompile(`(?m)^` + name + `=(\S+)$`).FindStringSubmatch(probe)
		if cm == nil || pm == nil || cm[1] != pm[1] {
			t.Errorf("openvpn.conf %q %v, probe %s %v", key, cm, name, pm)
		}
	}
	// the constants of D27
	if !regexp.MustCompile(`(?m)^REHASH_PROBE_INTERVAL=60$`).MatchString(probe) || !regexp.MustCompile(`(?m)^REHASH_PROBE_TIMEOUT=30$`).MatchString(probe) {
		t.Errorf("the probe's constants are not 60 and 30 seconds")
	}
	// no tool in the image changes its privileges for it
	if strings.Contains(conf+probe, "--privileged") || strings.Contains(probe, "cap-add") {
		t.Errorf("the probe asks for more privilege")
	}
}

// ---- T84: the loop --------------------------------------------------------------------------------------------------------

type probeScriptRig struct {
	t     *testing.T
	dir   string
	state string
	calls string
	env   []string
}

// newProbeRig: a state directory, a stub "openvpn-user" that logs its arguments and prints $STUB_OUT, exits $STUB_RC and may
// sleep $STUB_SLEEP seconds, and a stub "sleep" that logs its argument and kills the shell that called it on the third call.
func newProbeRig(t *testing.T) *probeScriptRig {
	t.Helper()
	dir := worldTempDir(t)
	r := &probeScriptRig{t: t, dir: dir, state: filepath.Join(dir, "state"), calls: filepath.Join(dir, "calls")}
	if err := os.Mkdir(r.state, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	ou := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$STUB_CALLS\"\n[ -z \"$STUB_SLEEP\" ] || exec sleep.real \"$STUB_SLEEP\"\n[ -z \"$STUB_OUT\" ] || printf '%b' \"$STUB_OUT\"\nexit \"${STUB_RC:-0}\"\n"
	sl := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$STUB_SLEEPS\"\nn=$(wc -l < \"$STUB_SLEEPS\")\n[ \"$n\" -lt \"${STUB_STOP_AFTER:-3}\" ] || kill -9 \"$PPID\"\n"
	for name, body := range map[string]string{"openvpn-user": ou, "sleep": sl} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realSleep, filepath.Join(bin, "sleep.real")); err != nil {
		t.Fatal(err)
	}
	r.env = []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "STATE_DIR=" + r.state, "EASY_RSA_LOC=/x/easyrsa", "AUDIT_LOG_DIR=/x/audit",
		"STUB_CALLS=" + r.calls, "STUB_SLEEPS=" + filepath.Join(dir, "sleeps")}
	return r
}

func (r *probeScriptRig) run(script string, env ...string) shellResult {
	r.t.Helper()
	return runShell(r.t, "bash", append(append([]string{}, r.env...), env...), `. "$1"; `+script, setupFile(r.t, "rehash-probe.sh"))
}

func (r *probeScriptRig) record() (string, os.FileInfo) {
	r.t.Helper()
	p := filepath.Join(r.state, "rehash-probe.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		r.t.Fatalf("no probe record: %v", err)
	}
	fi, _ := os.Lstat(p)
	return string(raw), fi
}

func (r *probeScriptRig) lines(name string) []string {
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

var probeRecordRe = regexp.MustCompile(`^\{"version": 1, "time": ([0-9]+), "spool": "(ok|fail)", "report": "(ok|fail)"\}\n$`)

const goodProbeLine = `openvpn-user: rehash probe user=65534 spool=ok report=ok`

func TestT84_TheLoopRecordsTheProbeAsRootWithMode0600(t *testing.T) {
	r := newProbeRig(t)
	for _, c := range []struct{ out, spool, report string }{
		{goodProbeLine + `\n`, "ok", "ok"},
		{`openvpn-user: rehash probe user=65534 spool=fail report=ok\n`, "fail", "ok"},
		{`openvpn-user: rehash probe user=65534 spool=ok report=fail\n`, "ok", "fail"},
		{`openvpn-user: rehash probe user=0 spool=fail report=fail\n`, "fail", "fail"},
	} {
		start := time.Now().Unix()
		if res := r.run(`rehash_probe_once`, "STUB_OUT="+c.out); res.code != 0 {
			t.Fatalf("rehash_probe_once: exit %d: %s", res.code, res.out)
		}
		rec, fi := r.record()
		m := probeRecordRe.FindStringSubmatch(rec)
		if m == nil {
			t.Fatalf("record %q is not the record of 7.7", rec)
		}
		if ts, _ := strconv.ParseInt(m[1], 10, 64); ts < start-1 || ts > time.Now().Unix()+1 {
			t.Errorf("record time %s is not now", m[1])
		}
		if m[2] != c.spool || m[3] != c.report {
			t.Errorf("record spool=%s report=%s, want spool=%s report=%s", m[2], m[3], c.spool, c.report)
		}
		if fi.Mode().Perm() != 0600 || !fi.Mode().IsRegular() {
			t.Errorf("record mode %v, want a regular file of 0600", fi.Mode())
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
			t.Errorf("the record belongs to uid %v, want the uid of the loop (root in the container)", fi.Sys())
		}
		ents, _ := os.ReadDir(r.state)
		if len(ents) != 1 {
			t.Errorf("state directory holds %d entries, want the record alone (no temporary file)", len(ents))
		}
	}
	// the command line the loop used
	calls := r.lines("calls")
	want := "rehash-probe --db.path=/x/easyrsa/pki/users.db --rehash-report-dir=/x/audit/rehash-failed --as-user=nobody --as-group=nogroup"
	if len(calls) != 4 || calls[0] != want {
		t.Errorf("openvpn-user was called %q, want 4 calls of %q", calls, want)
	}
}

func TestT84_AnythingButTheOneLineIsFailTwice(t *testing.T) {
	cases := map[string]struct {
		out, rc, sleep string
	}{
		"an unknown word":          {out: `openvpn-user: rehash probe user=65534 spool=maybe report=ok\n`},
		"a missing field":          {out: `openvpn-user: rehash probe user=65534 spool=ok\n`},
		"extra text on the line":   {out: goodProbeLine + ` and more\n`},
		"a second line":            {out: goodProbeLine + `\nsomething else\n`},
		"text before the line":     {out: "noise\\n" + goodProbeLine + `\n`},
		"no output":                {out: ``},
		"a non-numeric user":       {out: `openvpn-user: rehash probe user=nobody spool=ok report=ok\n`},
		"a good line, exit status": {out: goodProbeLine + `\n`, rc: "3"},
		"upper case words":         {out: `openvpn-user: rehash probe user=1 spool=OK report=OK\n`},
		"a record that injects":    {out: `openvpn-user: rehash probe user=1 spool=ok", "x": "report=ok\n`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newProbeRig(t)
			env := []string{"STUB_OUT=" + c.out}
			if c.rc != "" {
				env = append(env, "STUB_RC="+c.rc)
			}
			if res := r.run(`rehash_probe_once`, env...); res.code != 0 {
				t.Fatalf("exit %d: %s", res.code, res.out)
			}
			rec, _ := r.record()
			if m := probeRecordRe.FindStringSubmatch(rec); m == nil || m[2] != "fail" || m[3] != "fail" {
				t.Errorf("record %q, want fail twice", rec)
			}
		})
	}
}

func TestT84_ACommandThatRunsTooLongIsFailTwice(t *testing.T) {
	r := newProbeRig(t)
	start := time.Now()
	// the limit is a constant (30 seconds); the test lowers the variable after the script is read, as a test of the mechanism
	res := r.run(`REHASH_PROBE_TIMEOUT=1; rehash_probe_once`, "STUB_SLEEP=20", "STUB_OUT="+goodProbeLine+`\n`)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the probe was not stopped: %v", time.Since(start))
	}
	if rec, _ := r.record(); !strings.Contains(rec, `"spool": "fail", "report": "fail"`) {
		t.Errorf("record %q, want fail twice", rec)
	}
}

func TestT84_TheLoopRunsOnceAtTheStartAndThenEveryMinute(t *testing.T) {
	r := newProbeRig(t)
	res := r.run(`rehash_probe_loop`, "STUB_OUT="+goodProbeLine+`\n`)
	if res.code != 128+int(syscall.SIGKILL) {
		t.Fatalf("the loop ended with %d (%s); the stub sleep stops it with SIGKILL on the third call", res.code, res.out)
	}
	if calls := r.lines("calls"); len(calls) != 3 {
		t.Errorf("the probe ran %d times in 3 rounds, want 3 (the first before any sleep)", len(calls))
	}
	sleeps := r.lines("sleeps")
	if len(sleeps) != 3 {
		t.Fatalf("slept %d times, want 3", len(sleeps))
	}
	for _, s := range sleeps {
		if s != "60" {
			t.Errorf("slept %q, want 60 seconds between two runs", s)
		}
	}
	if rec, _ := r.record(); probeRecordRe.FindStringSubmatch(rec) == nil {
		t.Errorf("record %q", rec)
	}
}

func TestT84_NoRecordWithPasswordAuthOff(t *testing.T) {
	for _, env := range [][]string{{}, {"OVPN_PASSWD_AUTH=false"}, {"OVPN_PASSWD_AUTH=TRUE"}, {"OVPN_PASSWD_AUTH="}} {
		r := newProbeRig(t)
		res := r.run(`rehash_probe_start; wait`, append(env, "STUB_OUT="+goodProbeLine+`\n`)...)
		if res.code != 0 {
			t.Fatalf("%v: exit %d: %s", env, res.code, res.out)
		}
		if _, err := os.Stat(filepath.Join(r.state, "rehash-probe.json")); !os.IsNotExist(err) {
			t.Errorf("%v: a record was written with password authentication off", env)
		}
		if calls := r.lines("calls"); len(calls) != 0 {
			t.Errorf("%v: the probe ran: %q", env, calls)
		}
	}
	// and with it on, the background loop writes the record by itself
	r := newProbeRig(t)
	res := r.run(`rehash_probe_start; wait`, "OVPN_PASSWD_AUTH=true", "STUB_OUT="+goodProbeLine+`\n`)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.out)
	}
	if rec, _ := r.record(); probeRecordRe.FindStringSubmatch(rec) == nil {
		t.Errorf("record %q", rec)
	}
	if calls := r.lines("calls"); len(calls) != 3 {
		t.Errorf("the background loop ran the probe %d times, want 3", len(calls))
	}
}

func TestT84_ARecordThatCannotBeWrittenSaysSoAndLeavesNoTemporaryFile(t *testing.T) {
	r := newProbeRig(t)
	missing := filepath.Join(r.dir, "no-such-state-dir")
	res := r.run(`rehash_probe_once; echo rc=$?`, "STATE_DIR="+missing, "STUB_OUT="+goodProbeLine+`\n`)
	if !strings.Contains(res.out, "rc=1") || !strings.Contains(res.out, "cannot write") {
		t.Errorf("output %q, want a message and a non-zero status", res.out)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("the probe made the state directory: %v", err)
	}
}
