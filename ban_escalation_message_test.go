package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The start line of configure.sh must print the escalation list that ovpn-ban.sh enforces, in every combination of
// OVPN_BAN_ESCALATION, OVPN_BAN_BANTIME and OVPN_BAN_REPEAT_COUNT (v0.2.2: it printed "default 10m,1h,24h,0" also when a legacy
// variable had made ovpn-ban.sh build another list).
//
// configure.sh cannot be started here (it needs root, OpenVPN and fail2ban), but the line that is printed needs none of them. The test
// therefore RUNS THE REAL TEXT: the echo of the start line is cut out of configure.sh by its own text (never by line number: a line that
// moves is still found, a line that is changed or deleted fails the test loudly), together with the assignments of the eight values it
// reads and the three lines that ask ovpn-ban.sh for the list. They run in bash against the real ovpn-ban.sh, and the assertions are on
// what that echo printed. Nothing the test prints itself is ever asserted on: the earlier version of this test printed the values with its
// own printf, so the original defect (a hard-coded list in the echo) left it green.

// scriptLines returns the lines of path from the first one with the prefix start through the first one with the prefix end (inclusive).
func scriptLines(t *testing.T, path, start, end string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		if !in && strings.HasPrefix(l, start) {
			in = true
		}
		if in {
			out = append(out, l)
			if strings.HasPrefix(l, end) {
				return strings.Join(out, "\n") + "\n"
			}
		}
	}
	t.Fatalf("%s: no block from %q to %q", path, start, end)
	return ""
}

// scriptLine returns the one line of path that starts with prefix; none or more than one is a failure.
func scriptLine(t *testing.T, path, prefix string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, prefix) {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: want exactly one line starting with %q, found %d (the start line of configure.sh moved, changed or was deleted)", path, prefix, len(found))
	}
	return found[0]
}

// the text of the start line: the test finds the real echo by this prefix
const startLinePrefix = `    echo "fail2ban: jail ovpn-admin running (`

// startVals are the values of the five settings the start line prints besides the list; the zero value means the defaults of configure.sh.
type startVals struct{ maxretry, findtime, decay, prefix, entries string }

func (v startVals) env() []string {
	var e []string
	for k, x := range map[string]string{"OVPN_BAN_MAXRETRY": v.maxretry, "OVPN_BAN_FINDTIME": v.findtime, "OVPN_BAN_DECAY_DAYS": v.decay, "OVPN_BAN_IPV6_PREFIX": v.prefix, "OVPN_BAN_MAX_ENTRIES": v.entries} {
		if x != "" {
			e = append(e, k+"="+x)
		}
	}
	return e
}

func (v startVals) orDefault() startVals {
	d := func(x, def string) string {
		if x == "" {
			return def
		}
		return x
	}
	return startVals{d(v.maxretry, "3"), d(v.findtime, "600"), d(v.decay, "30"), d(v.prefix, "64"), d(v.entries, "500")}
}

// wantStartLine is the line the operator must read, spelled out in full (never computed by the code under test).
func wantStartLine(v startVals, jail, list, source string) string {
	v = v.orDefault()
	return fmt.Sprintf(`fail2ban: jail ovpn-admin running (maxretry=%s findtime=%ss jail-bantime=%ss escalation="%s" (%s) decay-days=%s ipv6-prefix=/%s max-entries=%s)`,
		v.maxretry, v.findtime, jail, list, source, v.decay, v.prefix, v.entries)
}

// runStartLine runs the REAL start line of configure.sh and returns its stdout, its stderr and the exit status of the probe. The probe is
// the real text of configure.sh and nothing else: the assignments of the settings, the three lines that ask ovpn-ban.sh (BAN_TOOL is a
// wrapper around the real script, in the environment of the rig), then the echo itself. A value that ovpn-ban.sh refuses stops the probe
// before the echo, exactly as set -e stops configure.sh.
func runStartLine(t *testing.T, r *banRig, env []string) (stdout, stderr string, code int) {
	t.Helper()
	cfg := filepath.Join("setup", "configure.sh")
	wrapper := filepath.Join(r.dir, "ovpn-ban-tool")
	if err := os.WriteFile(wrapper, []byte("#!/bin/bash\nexec bash '"+r.script+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.WriteString("set -e\nBAN_TOOL='" + wrapper + "'\n")
	for _, p := range []string{"BAN_MAXRETRY=", "BAN_FINDTIME=", "BAN_BANTIME=", "BAN_ESCALATION=", "BAN_REPEAT_COUNT=", "BAN_DECAY_DAYS=", "BAN_IPV6_PREFIX=", "BAN_MAX_ENTRIES=", "BAN_JAIL_BANTIME=", "BAN_ESCALATION_OUT=", "BAN_ESCALATION_USED=", "BAN_ESCALATION_SOURCE="} {
		sb.WriteString(scriptLine(t, cfg, p) + "\n")
	}
	sb.WriteString(scriptLine(t, cfg, startLinePrefix) + "\n")
	probe := filepath.Join(r.dir, "start-line-probe.sh")
	if err := os.WriteFile(probe, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", probe)
	cmd.Env = append(append([]string{}, r.env...), env...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return strings.TrimRight(o.String(), "\n"), e.String(), code
}

// banResolves runs the real resolution block of ovpn-ban.sh under env: the list in seconds it ends up with, or the refusal (exit 9 = die).
func banResolves(t *testing.T, env []string) (secs string, code int) {
	t.Helper()
	banSh := filepath.Join("setup", "ovpn-ban.sh")
	block := scriptLines(t, banSh, "parse_escalation() {", "parse_escalation \"$ESCALATION\"")
	return runBash(t, "set -e\ndie() { echo \"die: $*\" >&2; exit 9; }\n"+block+"echo \"$STEPS_CSV\"\n", env)
}

// parseLikeTheBan parses a printed list with the real parser of ovpn-ban.sh and returns the list in seconds.
func parseLikeTheBan(t *testing.T, list string) (secs string, code int) {
	t.Helper()
	fn := scriptLines(t, filepath.Join("setup", "ovpn-ban.sh"), "parse_escalation() {", "}")
	return runBash(t, "set -e\n"+fn+"parse_escalation \"$LIST\" || exit 9\necho \"$STEPS_CSV\"\n", []string{"LIST=" + list})
}

func runBash(t *testing.T, script string, env []string) (string, int) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.sh")
	if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", p)
	cmd.Env = append(append(os.Environ(), "OVPN_BAN_ESCALATION=", "OVPN_BAN_BANTIME=", "OVPN_BAN_REPEAT_COUNT="), env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(string(out), "\n"), code
}

func TestStartLineEscalationMatchesTheBanEngine(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	cases := []struct {
		name       string
		env        []string
		vals       startVals
		wantList   string // exact text of the printed list
		wantSecs   string // seconds, as ovpn-ban.sh resolves it
		wantSource string // exact text
	}{
		{"neither legacy variable", nil, startVals{}, "10m,1h,24h,0", "600,3600,86400,0", "built-in"},
		{"OVPN_BAN_BANTIME only", []string{"OVPN_BAN_BANTIME=1800"}, startVals{}, "1800,0", "1800,0", "legacy OVPN_BAN_BANTIME=1800 OVPN_BAN_REPEAT_COUNT=2: 1800 seconds x 1, then permanent"},
		{"OVPN_BAN_REPEAT_COUNT only", []string{"OVPN_BAN_REPEAT_COUNT=4"}, startVals{}, "3600,3600,3600,0", "3600,3600,3600,0", "legacy OVPN_BAN_BANTIME=3600 OVPN_BAN_REPEAT_COUNT=4: 3600 seconds x 3, then permanent"},
		{"both legacy variables", []string{"OVPN_BAN_BANTIME=900", "OVPN_BAN_REPEAT_COUNT=3"}, startVals{}, "900,900,0", "900,900,0", "legacy OVPN_BAN_BANTIME=900 OVPN_BAN_REPEAT_COUNT=3: 900 seconds x 2, then permanent"},
		{"repeat count 1: every ban permanent", []string{"OVPN_BAN_REPEAT_COUNT=1"}, startVals{}, "0", "0", "legacy OVPN_BAN_BANTIME=3600 OVPN_BAN_REPEAT_COUNT=1: 3600 seconds x 0, then permanent"},
		{"OVPN_BAN_ESCALATION alone", []string{"OVPN_BAN_ESCALATION=90s, 2h"}, startVals{}, "90s, 2h", "90,7200", "OVPN_BAN_ESCALATION"},
		{"OVPN_BAN_ESCALATION wins over both legacy variables", []string{"OVPN_BAN_ESCALATION=5m,0", "OVPN_BAN_BANTIME=900", "OVPN_BAN_REPEAT_COUNT=3"}, startVals{}, "5m,0", "300,0", "OVPN_BAN_ESCALATION"},
		{"the other five values come from their settings", []string{"OVPN_BAN_ESCALATION=1d,0"}, startVals{"5", "300", "7", "56", "100"}, "1d,0", "86400,0", "OVPN_BAN_ESCALATION"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newBanRig(t)
			// 1. the real line, run: this is what the operator reads
			jail := strings.SplitN(c.wantSecs, ",", 2)[0]
			if jail == "0" {
				jail = "-1" // the jail bantime of a permanent first step
			}
			printed, stderr, code := runStartLine(t, r, append(c.env, c.vals.env()...))
			if code != 0 {
				t.Fatalf("the start line probe failed (exit %d): %s", code, stderr)
			}
			if want := wantStartLine(c.vals, jail, c.wantList, c.wantSource); printed != want {
				t.Errorf("the start line printed\n  %s\nwant\n  %s", printed, want)
			}
			if strings.Contains(printed, "default") {
				t.Errorf("start line still says \"default\": %s", printed)
			}
			// 2. the list in that printed line, parsed with the real parser of ovpn-ban.sh, is the list ovpn-ban.sh enforces: the resolution
			// block run on its own, the answer of the real engine, and the table
			m := regexp.MustCompile(`escalation="([^"]*)"`).FindStringSubmatch(printed)
			if m == nil {
				t.Fatalf("no escalation=\"...\" in the printed line: %s", printed)
			}
			printedSecs, pc := parseLikeTheBan(t, m[1])
			if pc != 0 {
				t.Fatalf("ovpn-ban.sh would refuse the list that the start line prints: %q", m[1])
			}
			ban, bc := banResolves(t, append(c.env, c.vals.env()...))
			if bc != 0 {
				t.Fatalf("ovpn-ban.sh resolution block refused: %s", ban)
			}
			if ban != c.wantSecs {
				t.Errorf("ovpn-ban.sh resolves %q, want %q", ban, c.wantSecs)
			}
			if printedSecs != ban {
				t.Errorf("the printed list (%q = %q seconds) is not the list ovpn-ban.sh enforces (%q)", m[1], printedSecs, ban)
			}
			// 3. the whole real engine (a started rig) agrees on the answer and on the first step (the jail bantime)
			ans, ac := r.run(append(c.env, c.vals.env()...), "escalation")
			if ac != 0 || ans != m[1]+"\n"+c.wantSource+"\n" {
				t.Errorf("ovpn-ban.sh escalation = %q (exit %d), want %q", ans, ac, m[1]+"\n"+c.wantSource+"\n")
			}
			if got, _ := r.run(c.env, "jail-bantime"); strings.TrimSpace(got) != jail {
				t.Errorf("ovpn-ban.sh jail-bantime = %q, want %q (first step of %q)", got, jail, c.wantSecs)
			}
		})
	}
}

// What ovpn-ban.sh refuses, the start of configure.sh must refuse too: the start line is never reached, and it never prints a list
// the engine would not accept. (The earlier helper of configure.sh, a copy of the rule, printed e.g. "abc,0" for OVPN_BAN_BANTIME=abc;
// only the jail-bantime call before it stopped the real script. There is no copy any more.)
func TestStartLineIsNeverPrintedForAListTheBanEngineRefuses(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	cases := []struct {
		name string
		env  []string
	}{
		{"OVPN_BAN_BANTIME not a number", []string{"OVPN_BAN_BANTIME=abc"}},
		{"OVPN_BAN_BANTIME with a leading zero", []string{"OVPN_BAN_BANTIME=0600"}},
		{"OVPN_BAN_BANTIME is a unit value", []string{"OVPN_BAN_BANTIME=10m"}},
		{"OVPN_BAN_REPEAT_COUNT zero", []string{"OVPN_BAN_REPEAT_COUNT=0"}},
		{"OVPN_BAN_REPEAT_COUNT negative", []string{"OVPN_BAN_REPEAT_COUNT=-1"}},
		{"OVPN_BAN_REPEAT_COUNT not a number", []string{"OVPN_BAN_REPEAT_COUNT=two"}},
		{"unknown unit in the list", []string{"OVPN_BAN_ESCALATION=10x,1h"}},
		{"an empty step in the list", []string{"OVPN_BAN_ESCALATION=10m,,0"}},
		{"a step too long", []string{"OVPN_BAN_ESCALATION=99999d,0"}},
		{"a bad legacy value is refused although OVPN_BAN_ESCALATION wins", []string{"OVPN_BAN_ESCALATION=5m,0", "OVPN_BAN_BANTIME=abc"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newBanRig(t)
			// the engine refuses: the resolution block, and the real script
			if out, code := banResolves(t, c.env); code == 0 {
				t.Fatalf("the case is not one ovpn-ban.sh refuses (it resolves %q): fix the table", out)
			}
			if out, code := r.run(c.env, "escalation"); code == 0 {
				t.Fatalf("ovpn-ban.sh escalation accepted it: %q", out)
			}
			// configure.sh does not get to its start line
			stdout, stderr, code := runStartLine(t, r, c.env)
			if code == 0 || strings.Contains(stdout, "jail ovpn-admin running") {
				t.Errorf("the start line was printed for a list ovpn-ban.sh refuses (exit %d): %q", code, stdout)
			}
			if !strings.Contains(stderr, "ovpn-ban:") {
				t.Errorf("the refusal does not come from ovpn-ban.sh: %q", stderr)
			}
		})
	}
}
