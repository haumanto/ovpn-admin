package main

// Tests of the rotation of the connection hooks' event file on the script side: the settings check in setup/configure.sh, the wiring of
// the start script and setup/audit-rotate.sh with a stub command. As in auditappend_scripts_test.go they run the real scripts under bash.
// The command itself, "openvpn-user audit-rotate", is tested in its own module (third_party/openvpn-user), which "go test ./" here does
// not run. The helpers setupFile, readSetup, worldTempDir, runShell and newAuditLoopRig are the ones of the two older script test files.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	rotateOKLine   = `openvpn-user: audit rotate status=ok errno=none\n`
	rotateName1    = "ovpn-admin-audit.v1.20261227T051500Z"
	rotateName2    = "ovpn-admin-audit.v1.20261226T051500Z"
	rotateRunEvent = "run audit-rotate --audit-log=/etc/openvpn/audit/audit.tsv --as-user=nobody --as-group=nogroup --max-bytes=10485760 --keep=5"
)

func rotateStatus(word, errno string) string {
	return `openvpn-user: audit rotate status=` + word + ` errno=` + errno + `\n`
}

// rotateShell sources the file with the settings configure.sh would have checked and the stub as the command.
func rotateShell(r *auditLoopRig, opts, script string, env ...string) shellResult {
	r.t.Helper()
	// as the rig's stub, but a "sleep" that also works where all of coreutils is one program that looks at its own name
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		r.t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(r.bin, "openvpn-user")); err == nil {
		r.stub("openvpn-user", strings.Replace(strings.TrimPrefix(string(b), "#!/bin/sh\n"), "exec sleep.real ", "exec "+sleep+" ", 1))
	}
	base := append(append([]string{}, r.env...), "AUDIT_MAX_BYTES=10485760", "AUDIT_KEEP=5", "LOG_ROTATE_INTERVAL=60")
	return runShell(r.t, "bash", append(base, env...), opts+`. "$1"; AUDIT_ROTATE_BIN=openvpn-user; `+script, setupFile(r.t, "audit-rotate.sh"))
}

func rotateLines(out string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(l, "audit rotation: "); ok {
			got = append(got, rest)
		}
	}
	return got
}

func wantRotateLines(t *testing.T, res shellResult, want ...string) {
	t.Helper()
	if got := rotateLines(res.out); res.code != 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("exit %d, lines %q, want %q; output:\n%s", res.code, got, want, res.out)
	}
}

// ---- the settings -------------------------------------------------------------------------------------------------------------

// configureUntilThePort runs the real start script. OVPN_SERVER_PORT=0 is refused right after the block under test, so the script always
// ends there, before it changes anything, also when the block under test lets a value through.
func configureUntilThePort(t *testing.T, env ...string) (shellResult, func() string) {
	t.Helper()
	dir := worldTempDir(t)
	audit := filepath.Join(dir, "audit")
	if err := os.Mkdir(audit, 0755); err != nil { // the layout step would set 0700 and make rehash-failed/
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "audit.tsv"), []byte("auth_ok\n"), 0644); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		var out strings.Builder
		if err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			st := fi.Sys().(*syscall.Stat_t)
			fmt.Fprintf(&out, "%s %d:%d %v %d %d %d\n", p, st.Uid, st.Gid, fi.Mode(), st.Ino, fi.Size(), st.Ctim.Nano())
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	before := state()
	all := append([]string{"OVPN_AUDIT_LOG=" + filepath.Join(audit, "audit.tsv"), "OVPN_STATE_DIR=" + filepath.Join(dir, "state"), "OVPN_SERVER_PORT=0", "BASIC_USERNAME=", "BASIC_PASSWORD="}, env...)
	res := runShell(t, "bash", all, `exec bash "$1"`, setupFile(t, "configure.sh"))
	return res, func() string {
		if after := state(); after != before {
			return "before:\n" + before + "after:\n" + after
		}
		return ""
	}
}

func configureErrors(out string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "ERROR:") {
			got = append(got, l)
		}
	}
	return got
}

func TestAuditRotateSettings_ABadValueStopsTheStartBeforeAnythingIsChanged(t *testing.T) {
	const maxVar, keepVar = "OVPN_AUDIT_MAX_BYTES", "OVPN_AUDIT_KEEP"
	type c struct{ name, value, also string }
	var cases []c
	for _, v := range []string{"abc", "-1", "+5", " 10485760", "10485760 ", "10485760\n", "010", "0010485760", "00", "1", "4095", "1099511627777", "9999999999999", strings.Repeat("9", 30), "10M", "4096.5", "1e6", "0x2000"} {
		cases = append(cases, c{maxVar, v, ""})
	}
	for _, v := range []string{"0", "100", "05", "-1", "+5", " 5", "5 ", "5\n", "x", "1.5", strings.Repeat("9", 30)} {
		cases = append(cases, c{keepVar, v, ""}, c{keepVar, v, maxVar + "=0"})
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s=%q %s", c.name, c.value, c.also), func(t *testing.T) {
			res, changed := configureUntilThePort(t, c.name+"="+c.value, c.also+"X=")
			if c.also != "" {
				res, changed = configureUntilThePort(t, c.name+"="+c.value, c.also)
			}
			got := configureErrors(res.out)
			if res.code != 1 || len(got) != 1 || !strings.HasPrefix(got[0], "ERROR: "+c.name+" must be ") {
				t.Errorf("exit %d, errors %q; want exit 1 and one ERROR that names %s", res.code, got, c.name)
			}
			if d := changed(); d != "" {
				t.Errorf("the prepared tree changed: %s", d)
			}
		})
	}
}

func TestAuditRotateSettings_GoodEmptyAndMissingValues(t *testing.T) {
	for _, c := range []struct{ max, keep, wantMax, wantKeep string }{
		{"-", "-", "10485760", "5"}, // not set
		{"", "", "10485760", "5"},   // set and empty, as an old env file may have it
		{"0", "1", "0", "1"},
		{"4096", "99", "4096", "99"},
		{"1099511627776", "10", "1099511627776", "10"},
		{"10485760", "9", "10485760", "9"},
	} {
		t.Run(c.max+"/"+c.keep, func(t *testing.T) {
			var env []string
			for name, v := range map[string]string{"OVPN_AUDIT_MAX_BYTES": c.max, "OVPN_AUDIT_KEEP": c.keep} {
				if v == "-" {
					if _, set := os.LookupEnv(name); set {
						t.Skipf("%s is set in the environment of the suite", name)
					}
					continue
				}
				env = append(env, name+"="+v)
			}
			res, _ := configureUntilThePort(t, env...)
			if got := configureErrors(res.out); len(got) != 1 || !strings.Contains(got[0], "OVPN_SERVER_PORT") {
				t.Fatalf("errors %q, want the one of OVPN_SERVER_PORT: the two values are good", got)
			}
			for _, l := range []string{"+ AUDIT_MAX_BYTES=" + c.wantMax + "\n", "+ AUDIT_KEEP=" + c.wantKeep + "\n"} {
				if !strings.Contains(res.out, l) {
					t.Errorf("the trace has no line %q", l)
				}
			}
		})
	}
}

// ---- the wiring ---------------------------------------------------------------------------------------------------------------

func TestAuditRotateWiring_OneRoundAfterTheLayoutAndBeforeTheAppendProbe(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	src := "\n. \"$(dirname \"${BASH_SOURCE[0]}\")/audit-rotate.sh\"\naudit_rotate_start\n"
	at := []int{
		strings.Index(conf, "\n# --- audit rotation settings: begin ---\n"),
		strings.Index(conf, "\novpn_layout_prepare\n"),
		strings.Index(conf, src),
		strings.Index(conf, "\n. \"$(dirname \"${BASH_SOURCE[0]}\")/audit-probe.sh\"\n"),
		strings.Index(conf, "\naudit_probe_start\n"),
		strings.Index(conf, "# --- OpenVPN log, ban engine"),
	}
	for i := range at {
		if at[i] < 0 || i > 0 && at[i] <= at[i-1] {
			t.Fatalf("order in configure.sh (settings, layout, rotation, probe file, probe start, ban engine): %v", at)
		}
	}
	if n := strings.Count(conf, "audit_rotate_start"); n != 1 {
		t.Errorf("configure.sh names audit_rotate_start %d times, want 1", n)
	}
	// not inside a condition: the lines from the layout step to the start open no block
	for _, l := range strings.Split(conf[at[1]:at[2]+len(src)], "\n") {
		if regexp.MustCompile(`^\s*(if|case|while|until|for|\{|\()(\s|$)`).MatchString(l) {
			t.Errorf("a block opens between the layout step and the rotation: %q", l)
		}
	}
	// the root log loop does not know the event file or its archives
	loop := conf[strings.Index(conf, "\nrotate_log() {"):]
	loop = loop[strings.Index(loop, "# ongoing log bound:"):]
	if loop = loop[:strings.Index(loop, "\n) &\n")]; strings.Contains(loop, "audit") {
		t.Errorf("the root log loop names the audit files: %s", loop)
	}
	df, err := os.ReadFile("Dockerfile.openvpn")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(df), "COPY setup/ /etc/openvpn/setup") {
		t.Errorf("Dockerfile.openvpn no longer copies the whole setup directory; audit-rotate.sh would not ship")
	}
}

// The lines of configure.sh from the rotation to the append probe, as they are, under its options, for both roles and every setting that
// might gate them.
func TestAuditRotateWiring_TheLinesOfTheStartScriptRunTheRotationFirstThenTheProbe(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	i := strings.Index(conf, "\n. \"$(dirname \"${BASH_SOURCE[0]}\")/audit-rotate.sh\"\n")
	j := strings.Index(conf, "\naudit_probe_start\n")
	if i < 0 || j < i {
		t.Fatal("the lines are not in configure.sh")
	}
	part := strings.Replace(conf[i:j+len("\naudit_probe_start\n")], "\naudit_rotate_start\n", "\nAUDIT_ROTATE_BIN=openvpn-user\naudit_rotate_start\n", 1)
	for _, role := range []string{"master", "slave"} {
		for _, on := range []string{"true", "false"} {
			for _, max := range []string{"10485760", "0"} {
				t.Run(fmt.Sprintf("%s auth and bans %s max %s", role, on, max), func(t *testing.T) {
					r := newAuditLoopRig(t)
					script := filepath.Join(r.dir, "part.sh")
					for _, f := range []string{"audit-rotate.sh", "audit-probe.sh"} {
						if err := os.Symlink(setupFile(t, f), filepath.Join(r.dir, f)); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(script, []byte("set -ex\n"+part+"wait\necho WENT-ON\n"), 0644); err != nil {
						t.Fatal(err)
					}
					// both loops stop at their first sleep
					res := runShell(t, "bash", append(append([]string{}, r.env...), "AUDIT_MAX_BYTES="+max, "AUDIT_KEEP=5", "LOG_ROTATE_INTERVAL=60", "STUB_STOP_AFTER=1",
						"OVPN_ROLE="+role, "OVPN_PASSWD_AUTH="+on, "OVPN_BAN_ENABLED="+on, "STUB_RC=1", "STUB_OUT="), `exec bash "$1"`, script)
					if res.code != 0 || !strings.Contains(res.out, "WENT-ON\n") {
						t.Fatalf("exit %d, the start did not go on:\n%s", res.code, res.out)
					}
					var runs []string
					for _, l := range r.lines("events") {
						if f := strings.Fields(l); f[0] == "run" {
							runs = append(runs, f[1])
						}
					}
					want := "audit-rotate audit-probe"
					if max == "0" {
						want = "audit-probe"
					}
					if got := strings.Join(runs, " "); got != want {
						t.Errorf("commands %q, want %q", got, want)
					}
				})
			}
		}
	}
}

// Root starts one fixed command with fixed words and two checked numbers, and does nothing else to the tree.
func TestAuditRotateWiring_RootOnlyStartsTheCommand(t *testing.T) {
	sh := readSetup(t, "audit-rotate.sh")
	var code []string
	for _, l := range strings.Split(sh, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			code = append(code, l)
		}
	}
	text := strings.Join(code, "\n")
	call := "timeout -s KILL \"${AUDIT_ROTATE_TIMEOUT}\" \"${AUDIT_ROTATE_BIN}\" audit-rotate --audit-log=\"${AUDIT_ROTATE_PATH}\" \\\n" +
		"--as-user=\"${AUDIT_ROTATE_USER}\" --as-group=\"${AUDIT_ROTATE_GROUP}\" \\\n--max-bytes=\"${AUDIT_MAX_BYTES}\" --keep=\"${AUDIT_KEEP}\" </dev/null | head -c "
	if strings.Count(text, call) != 1 || strings.Count(text, "${AUDIT_ROTATE_BIN}") != 1 {
		t.Errorf("the one call of the command is not the expected one:\n%s", text)
	}
	if m := regexp.MustCompile(`(?m)(^|[;&|(]\s*|\b(then|do|else)\s+)(rm|mv|cp|ln|ls|cat|stat|find|chown|chmod|touch|install|truncate|mkdir|rmdir|eval|exec|source|test|sed|awk|xargs|tee|dd)\s[^\n]*`).FindAllString(text, -1); len(m) != 1 || !strings.Contains(m[0], "exec 2>/dev/null") {
		t.Errorf("commands beside the one call: %q", m)
	}
	for _, l := range code {
		if strings.Contains(l, "${AUDIT_ROTATE_PATH}") && regexp.MustCompile(`(>|<|-[a-zA-Z] )\s*"?\$\{AUDIT_ROTATE_PATH\}`).MatchString(l) {
			t.Errorf("the path is tested or redirected: %q", l)
		}
		if regexp.MustCompile(`\$\{(line|out|unsafe|status|errno)\}`).MatchString(l) && regexp.MustCompile(`(>|<)\s*"?\$\{`).MatchString(strings.ReplaceAll(l, `<<<"${out}"`, "")) {
			t.Errorf("output of the command is used as a path: %q", l)
		}
	}
	for name, want := range map[string]string{"AUDIT_ROTATE_BIN": "/usr/local/bin/openvpn-user", "AUDIT_ROTATE_PATH": "/etc/openvpn/audit/audit.tsv", "AUDIT_ROTATE_TIMEOUT": "30", "AUDIT_ROTATE_OUTPUT_MAX": "16384", "AUDIT_ROTATE_REMIND": "3600"} {
		if !strings.Contains(sh, "\n"+name+"="+want+"\n") {
			t.Errorf("%s is not %s", name, want)
		}
	}
	// the user and group of OpenVPN, the default path of the hooks, the place of the command in the image
	ovpn := readSetup(t, "openvpn.conf")
	for key, name := range map[string]string{"user": "AUDIT_ROTATE_USER", "group": "AUDIT_ROTATE_GROUP"} {
		a := regexp.MustCompile(`(?m)^` + key + ` (\S+)$`).FindStringSubmatch(ovpn)
		b := regexp.MustCompile(`(?m)^` + name + `=(\S+)$`).FindStringSubmatch(sh)
		if a == nil || b == nil || a[1] != b[1] {
			t.Errorf("openvpn.conf %s %v, %s %v", key, a, name, b)
		}
	}
	if !strings.Contains(readSetup(t, "audit.sh"), "${OVPN_AUDIT_LOG:-/etc/openvpn/audit/audit.tsv}") {
		t.Errorf("the default path of the hooks is another one")
	}
	if df, err := os.ReadFile("Dockerfile.openvpn"); err != nil || !strings.Contains(string(df), "/out/openvpn-user /usr/local/bin/openvpn-user\n") {
		t.Errorf("Dockerfile.openvpn puts openvpn-user somewhere else: %v", err)
	}
}

// The command and the script know the same words, the same archive names and the same fixed values.
func TestAuditRotateWiring_TheScriptAndTheCommandAgree(t *testing.T) {
	sh := readSetup(t, "audit-rotate.sh")
	b, err := os.ReadFile("third_party/openvpn-user/src/audit_rotate.go")
	if err != nil {
		t.Fatal(err)
	}
	command := string(b)
	block := regexp.MustCompile(`(?s)// The status words\..*?\nconst \((.*?)\n\)`).FindStringSubmatch(command)
	words := regexp.MustCompile(`(?m)^  local words='([a-z|-]+)'$`).FindStringSubmatch(sh)
	if block == nil || words == nil {
		t.Fatal("the lists of the words are not where they were")
	}
	var inGo []string
	for _, m := range regexp.MustCompile(`= +"([a-z-]+)"`).FindAllStringSubmatch(block[1], -1) {
		inGo = append(inGo, m[1])
	}
	if got := strings.Join(inGo, "|"); got != words[1] {
		t.Errorf("the command's words %s, the script's %s", got, words[1])
	}
	if !strings.Contains(command, "`^ovpn-admin-audit\\.v1\\.[0-9]{8}T[0-9]{6}Z$`") || !strings.Contains(sh, `name='ovpn-admin-audit\.v1\.[0-9]{8}T[0-9]{6}Z'`) {
		t.Errorf("the two patterns of an archive name differ")
	}
	for _, s := range []string{`auditRotateDir  = "/etc/openvpn/audit"`, `auditRotateLive = "audit.tsv"`, `auditRotateUser  = "nobody"`, `auditRotateGroup = "nogroup"`} {
		if !strings.Contains(command, s) {
			t.Errorf("the command does not hold %s", s)
		}
	}
	for _, m := range regexp.MustCompile("return \"([a-z]+)\"\n").FindAllStringSubmatch(command, -1) {
		if !regexp.MustCompile(`^[a-z]{2,12}$`).MatchString(m[1]) {
			t.Errorf("the errno word %q does not fit the script's pattern", m[1])
		}
	}
}

// ---- one round ----------------------------------------------------------------------------------------------------------------

func TestAuditRotateRound_TheCommandLineAndWhatIsPrinted(t *testing.T) {
	r := newAuditLoopRig(t)
	res := rotateShell(r, "", `audit_rotate_once`, `STUB_OUT=openvpn-user: audit rotate live-created\nopenvpn-user: audit rotate rotated size=10485761 limit=10485760 name=`+rotateName1+`\nopenvpn-user: audit rotate deleted name=`+rotateName2+`\n`+rotateOKLine)
	wantRotateLines(t, res, "live-created", "rotated size=10485761 limit=10485760 name="+rotateName1, "deleted name="+rotateName2)
	if ev := r.lines("events"); len(ev) != 1 || ev[0] != rotateRunEvent {
		t.Errorf("events %q, want the one call %q", ev, rotateRunEvent)
	}
	// a round in which nothing happened prints nothing
	r = newAuditLoopRig(t)
	if res := rotateShell(r, "", `audit_rotate_once; audit_rotate_once`, "STUB_OUT="+rotateOKLine); res.out != "" || res.code != 0 {
		t.Errorf("exit %d, output %q, want none", res.code, res.out)
	}
}

func TestAuditRotateRound_AnythingElseIsNoanswerAndIsNotPrinted(t *testing.T) {
	good := `openvpn-user: audit rotate deleted name=` + rotateName2 + `\n`
	kept := "deleted name=" + rotateName2
	for name, c := range map[string]struct {
		out, rc string
		lines   []string
	}{
		"no output":                  {"", "", nil},
		"no output, exit 1":          {"", "1", nil},
		"no final line":              {good, "", []string{kept}},
		"killed after a deletion":    {good, "137", []string{kept}},
		"a word that is not listed":  {rotateStatus("fine", "none"), "1", nil},
		"noanswer from the command":  {rotateStatus("noanswer", "none"), "1", nil},
		"ok with a failing exit":     {rotateOKLine, "1", nil},
		"a failure with exit 0":      {rotateStatus("clock", "none"), "0", nil},
		"a failure with exit 2":      {rotateStatus("clock", "none"), "2", nil},
		"a line after the final one": {rotateOKLine + good, "", nil},
		"two final lines":            {rotateOKLine + rotateOKLine, "", nil},
		"a name with a suffix":       {`openvpn-user: audit rotate deleted name=` + rotateName2 + `.gz\n` + rotateOKLine, "", nil},
		"a name with a path":         {`openvpn-user: audit rotate deleted name=../` + rotateName2 + `\n` + rotateOKLine, "", nil},
		"a command in the name":      {`openvpn-user: audit rotate deleted name=$(touch /tmp/x)\n` + rotateOKLine, "", nil},
		"a size that is no number":   {`openvpn-user: audit rotate rotated size=1x limit=2 name=` + rotateName1 + `\n` + rotateOKLine, "", nil},
		"an errno that is a text":    {rotateStatus("clock", "no space left"), "1", nil},
		"the line of the probe":      {auditProbeOut("ok", "ok"), "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAuditLoopRig(t)
			rc := c.rc
			if rc == "" {
				rc = "0"
			}
			res := rotateShell(r, "", `audit_rotate_once`, "STUB_OUT="+c.out, "STUB_RC="+rc)
			wantRotateLines(t, res, append(c.lines, "status=noanswer errno=none (exit status "+rc+")")...)
			if n := strings.Count(res.out, "\n"); n != len(c.lines)+1 {
				t.Errorf("%d lines of output, want %d:\n%s", n, len(c.lines)+1, res.out)
			}
		})
	}
}

// 100 deletions, the most one round makes, are printed. More than 16 KiB is not read to its end and not printed at all.
func TestAuditRotateRound_TheOutputIsBounded(t *testing.T) {
	r := newAuditLoopRig(t)
	line := "openvpn-user: audit rotate deleted name=" + rotateName2 + "\n"
	stub := func(n string) {
		r.stub("openvpn-user", "i=0; while [ $i -lt "+n+" ]; do printf '"+strings.TrimSuffix(line, "\n")+"\\n'; i=$((i+1)); done\nprintf '"+rotateOKLine+"'\n")
	}
	stub("100")
	if got := rotateLines(rotateShell(r, "", `audit_rotate_once`).out); len(got) != 100 {
		t.Errorf("%d lines of a round with 100 deletions", len(got))
	}
	stub("100000")
	start := time.Now()
	got := rotateLines(rotateShell(r, "", `audit_rotate_once`).out)
	if len(got) != 1 || !strings.HasPrefix(got[0], "status=noanswer errno=none (exit status ") {
		t.Errorf("%d lines, want noanswer alone", len(got))
	}
	if time.Since(start) > 20*time.Second {
		t.Errorf("took %v: the command was not ended when its output was too long", time.Since(start))
	}
}

func TestAuditRotateRound_ACommandThatHangsIsKilledAndTheNextRoundRuns(t *testing.T) {
	r := newAuditLoopRig(t)
	start := time.Now()
	res := rotateShell(r, "", `AUDIT_ROTATE_TIMEOUT=1; STUB_SLEEP=47.25 audit_rotate_once; audit_rotate_once`, "STUB_OUT="+rotateOKLine)
	wantRotateLines(t, res, "status=noanswer errno=none (exit status 137)", "status=ok")
	if strings.TrimSpace(res.out) != "audit rotation: status=noanswer errno=none (exit status 137)\naudit rotation: status=ok" {
		t.Errorf("more than the two lines was printed:\n%s", res.out)
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("took %v", d)
	}
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "47.25") {
			t.Errorf("the killed command is still there: %q", b)
		}
	}
}

// ---- the lines about a state --------------------------------------------------------------------------------------------------

func TestAuditRotateLines_AFailureIsPrintedOnAChangeAndAgainAfterAnHourOfTimeNotOfRounds(t *testing.T) {
	r := newAuditLoopRig(t)
	script := `
audit_rotate_clock() { AUDIT_ROTATE_NOW=$T; }
run() { T=$1; STUB_OUT="$2"; STUB_RC="$3"; export STUB_OUT STUB_RC; echo "@$1"; audit_rotate_once; }
clock='` + rotateStatus("clock", "none") + `' full='` + rotateStatus("create-failed", "enospc") + `' ok='` + rotateOKLine + `'
run 100 "$ok" 0
run 200 "$clock" 1
for i in $(seq 1 100); do run 201 "$clock" 1; done
run 3799 "$clock" 1
run 3800 "$clock" 1
run 3801 "$clock" 1
run 7400 "$clock" 1
run 7401 "$full" 1
run 7402 "$full" 1
run 7403 "$ok" 0
run 20000 "$ok" 0
run 20001 "$full" 1`
	res := rotateShell(r, "", script)
	at, got := "", []string{}
	for _, l := range strings.Split(res.out, "\n") {
		if strings.HasPrefix(l, "@") {
			at = l
		} else if l != "" {
			got = append(got, at+" "+strings.TrimPrefix(l, "audit rotation: "))
		}
	}
	want := []string{"@200 status=clock errno=none", "@3800 status=clock errno=none", "@7400 status=clock errno=none", "@7401 status=create-failed errno=enospc", "@7403 status=ok", "@20001 status=create-failed errno=enospc"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("lines\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// the clock is the uptime: a wall clock that is set moves no reminder
	res = rotateShell(r, "", `audit_rotate_clock; read -r up _ </proc/uptime; echo "$AUDIT_ROTATE_NOW ${up%%.*}"`)
	var a, b int
	if _, err := fmt.Sscan(res.out, &a, &b); err != nil || b-a > 2 || b < a {
		t.Errorf("the reminder clock is %q, want the uptime", res.out)
	}
}

func TestAuditRotateLines_UnsafeArchivesOnAChangeAndAfterAnHour(t *testing.T) {
	r := newAuditLoopRig(t)
	u := func(n string) string { return `openvpn-user: audit rotate unsafe-archives count=` + n + `\n` }
	script := `
audit_rotate_clock() { AUDIT_ROTATE_NOW=$T; }
run() { T=$1; STUB_OUT="$2"; STUB_RC="$3"; export STUB_OUT STUB_RC; audit_rotate_once; }
run 10 '` + u("2") + rotateOKLine + `' 0
run 20 '` + u("2") + rotateOKLine + `' 0
run 30 '` + rotateStatus("scan-incomplete", "eio") + `' 1
run 40 '` + u("2") + rotateOKLine + `' 0
run 50 '` + u("3") + rotateOKLine + `' 0
run 3650 '` + u("3") + rotateOKLine + `' 0
run 3660 '` + rotateOKLine + `' 0
run 9000 '` + rotateOKLine + `' 0`
	wantRotateLines(t, rotateShell(r, "", script), "unsafe-archives count=2", "status=scan-incomplete errno=eio", "status=ok", "unsafe-archives count=3", "unsafe-archives count=3", "unsafe-archives count=0")
}

// ---- the start and the loop ---------------------------------------------------------------------------------------------------

const rotateOnLine = "on limit=10485760 keep=5 interval=60; names of the form ovpn-admin-audit.v1.<YYYYMMDD>T<hhmmss>Z beside /etc/openvpn/audit/audit.tsv are reserved, all but the newest 5 are deleted"

func TestAuditRotateStart_OneRoundThenALoopThatSleepsFirst(t *testing.T) {
	r := newAuditLoopRig(t)
	res := rotateShell(r, "", `audit_rotate_start; echo STARTED >> "$STUB_EVENTS"; wait`, "LOG_ROTATE_INTERVAL=7", "STUB_OUT="+rotateOKLine)
	wantRotateLines(t, res, strings.Replace(rotateOnLine, "interval=60", "interval=7", 1))
	var ev []string
	started := false
	for _, l := range r.lines("events") {
		if l == "STARTED" {
			started = true
			continue
		}
		ev = append(ev, l)
	}
	want := []string{rotateRunEvent, "sleep 7", rotateRunEvent, "sleep 7", rotateRunEvent, "sleep 7"}
	if !started || strings.Join(ev, "\n") != strings.Join(want, "\n") {
		t.Errorf("events %q, want %q (one round, then the loop: sleep, round, sleep, ...)", ev, want)
	}
}

func TestAuditRotateStart_OffIsOneLineAndNothingElse(t *testing.T) {
	r := newAuditLoopRig(t)
	res := rotateShell(r, "set -ex; ", `audit_rotate_start; wait; echo WENT-ON`, "AUDIT_MAX_BYTES=0", "STUB_OUT="+rotateOKLine, "AUDIT_LOG_FILE=/srv/x/audit.tsv")
	wantRotateLines(t, res, "off")
	if ev := r.lines("events"); ev != nil {
		t.Errorf("events %q: the command and the loop must not start", ev)
	}
	if !strings.Contains(res.out, "\nWENT-ON\n") {
		t.Errorf("the start did not go on:\n%s", res.out)
	}
}

func TestAuditRotateStart_ARoundThatFailsOrHangsDoesNotStopTheStart(t *testing.T) {
	for name, c := range map[string]struct {
		env  []string
		line string
	}{
		"a refusal":    {[]string{"STUB_RC=1", "STUB_OUT=" + rotateStatus("unsupported", "eperm")}, "status=unsupported errno=eperm"},
		"no answer":    {[]string{"STUB_RC=3", "STUB_OUT="}, "status=noanswer errno=none (exit status 3)"},
		"a hang":       {[]string{"STUB_SLEEP=20", "STUB_OUT="}, "status=noanswer errno=none (exit status 137)"},
		"no such file": {[]string{"STUB_OUT=", "NOBIN=1"}, "status=noanswer errno=none (exit status 127)"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAuditLoopRig(t)
			start := time.Now()
			res := rotateShell(r, "set -ex; ", `AUDIT_ROTATE_TIMEOUT=1; [ -z "${NOBIN:-}" ] || AUDIT_ROTATE_BIN=/nonexistent/openvpn-user; audit_rotate_start; wait; case "$-" in *x*) echo TRACING-IS-ON ;; esac; echo WENT-ON`, append(c.env, "STUB_STOP_AFTER=2")...)
			// the loop goes on with the state of the first round and repeats nothing
			wantRotateLines(t, res, rotateOnLine, c.line)
			if !strings.Contains(res.out, "\nWENT-ON\n") {
				t.Errorf("the start did not go on:\n%s", res.out)
			}
			if d := time.Since(start); d > 15*time.Second {
				t.Errorf("took %v", d)
			}
			for _, traced := range []string{"+ timeout", "+ openvpn-user", "+ printf", "+ read", "+ local out", "+ local LC_ALL"} {
				if strings.Contains(res.out, traced) {
					t.Errorf("the output holds the traced line %q", traced)
				}
			}
			// the shell's own flag, read when the loop has ended: a line of the trace can be mixed with one of the loop's
			if !strings.Contains(res.out, "\nTRACING-IS-ON\n") {
				t.Errorf("the caller's tracing was not switched back on:\n%s", res.out)
			}
		})
	}
}

func TestAuditRotateStart_APathOrOwnerOverrideIsIgnoredWithOneWarning(t *testing.T) {
	for name, env := range map[string][]string{
		"the path":  {"AUDIT_LOG_FILE=/srv/other/audit.tsv"},
		"the owner": {"LAYOUT_AUDIT_OWNER=daemon:daemon"},
		"both":      {"AUDIT_LOG_FILE=/srv/other/audit.tsv", "LAYOUT_AUDIT_OWNER=daemon:daemon"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAuditLoopRig(t)
			res := rotateShell(r, "", `audit_rotate_start; wait`, append(env, "STUB_OUT="+rotateOKLine, "STUB_STOP_AFTER=2")...)
			got := rotateLines(res.out)
			if len(got) != 2 || !strings.HasPrefix(got[1], "WARNING: OVPN_AUDIT_LOG or OVPN_AUDIT_OWNER ") {
				t.Errorf("lines %q, want the on line and one warning", got)
			}
			for _, l := range r.lines("events") {
				if strings.HasPrefix(l, "run ") && l != rotateRunEvent {
					t.Errorf("the command got %q", l)
				}
			}
		})
	}
	r := newAuditLoopRig(t)
	res := rotateShell(r, "", `audit_rotate_start; wait`, "AUDIT_LOG_FILE=/etc/openvpn/audit/audit.tsv", "LAYOUT_AUDIT_OWNER=nobody:nogroup", "STUB_OUT="+rotateOKLine, "STUB_STOP_AFTER=1")
	wantRotateLines(t, res, rotateOnLine)
}

func TestAuditRotateStart_SourcingTheFileDoesNothing(t *testing.T) {
	r := newAuditLoopRig(t)
	if res := rotateShell(r, "", `:`); res.out != "" || res.code != 0 || r.lines("events") != nil {
		t.Errorf("exit %d, output %q, events %q", res.code, res.out, r.lines("events"))
	}
	res := rotateShell(r, "", `audit_rotate_loop`, "STUB_OUT="+rotateOKLine)
	if res.code != 128+int(syscall.SIGKILL) {
		t.Errorf("the loop ended with %d (%s); only the stub sleep ends it", res.code, res.out)
	}
}
