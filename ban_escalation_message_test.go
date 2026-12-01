package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The start line of configure.sh must print the escalation list that ovpn-ban.sh enforces, in every combination of
// OVPN_BAN_ESCALATION, OVPN_BAN_BANTIME and OVPN_BAN_REPEAT_COUNT (v0.2.2: it printed "default 10m,1h,24h,0" also when a legacy
// variable had made ovpn-ban.sh build another list). configure.sh cannot be started here (it needs root, OpenVPN and fail2ban), so the
// test cuts the real text out of both scripts: ban_escalation_used (and the three assignments it reads) from configure.sh, the
// resolution block from ovpn-ban.sh, and runs them side by side. The printed list is then parsed with the parser of ovpn-ban.sh, so
// "10m,1h,24h,0" and "600,3600,86400,0" count as the same list.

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

// escalationBoth runs both scripts' real code under env and returns what ovpn-ban.sh resolves (seconds), what configure.sh prints, the
// same printed list in seconds, and the source text.
func escalationBoth(t *testing.T, env ...string) (ban, printed, printedSecs, source string) {
	t.Helper()
	cfg := filepath.Join("setup", "configure.sh")
	banSh := filepath.Join("setup", "ovpn-ban.sh")
	cfgVars := scriptLines(t, cfg, "BAN_BANTIME=", "BAN_BANTIME=") +
		scriptLines(t, cfg, "BAN_ESCALATION=", "BAN_ESCALATION=") +
		scriptLines(t, cfg, "BAN_REPEAT_COUNT=", "BAN_REPEAT_COUNT=")
	cfgFn := scriptLines(t, cfg, "ban_escalation_used() {", "}")
	banBlock := scriptLines(t, banSh, "parse_escalation() {", "parse_escalation \"$ESCALATION\"")
	banFn := scriptLines(t, banSh, "parse_escalation() {", "}")
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(script string) string {
		cmd := exec.Command("bash", script)
		cmd.Env = append(os.Environ(), "OVPN_BAN_ESCALATION=", "OVPN_BAN_BANTIME=", "OVPN_BAN_REPEAT_COUNT=")
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return strings.TrimRight(string(out), "\n")
	}
	// ovpn-ban.sh: the real resolution block, then the list it ends up with
	ban = run(write("ban.sh", "set -e\ndie() { echo \"die: $*\" >&2; exit 9; }\n"+banBlock+"echo \"$STEPS_CSV\"\n"))
	// configure.sh: the real assignments and function, then what the start line would print; the list is also parsed the ovpn-ban.sh way
	cfgOut := run(write("cfg.sh", "set -e\ndie() { echo \"die: $*\" >&2; exit 9; }\n"+banFn+cfgVars+cfgFn+
		"ban_escalation_used\nparse_escalation \"$BAN_ESCALATION_USED\" || die \"printed list does not parse\"\n"+
		"printf '%s\\n%s\\n%s\\n' \"$BAN_ESCALATION_USED\" \"$STEPS_CSV\" \"$BAN_ESCALATION_SOURCE\"\n"))
	parts := strings.SplitN(cfgOut, "\n", 3)
	if len(parts) != 3 {
		t.Fatalf("configure.sh probe output: %q", cfgOut)
	}
	return ban, parts[0], parts[1], parts[2]
}

func TestStartLineEscalationMatchesTheBanEngine(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	cases := []struct {
		name        string
		env         []string
		wantPrinted string // exact text of the printed list
		wantBan     string // seconds, as ovpn-ban.sh resolves it
		wantSource  string // substring
	}{
		{"neither legacy variable", nil, "10m,1h,24h,0", "600,3600,86400,0", "built-in"},
		{"OVPN_BAN_BANTIME only", []string{"OVPN_BAN_BANTIME=1800"}, "1800,0", "1800,0", "OVPN_BAN_BANTIME=1800 OVPN_BAN_REPEAT_COUNT=2"},
		{"OVPN_BAN_REPEAT_COUNT only", []string{"OVPN_BAN_REPEAT_COUNT=4"}, "3600,3600,3600,0", "3600,3600,3600,0", "OVPN_BAN_BANTIME=3600 OVPN_BAN_REPEAT_COUNT=4"},
		{"both legacy variables", []string{"OVPN_BAN_BANTIME=900", "OVPN_BAN_REPEAT_COUNT=3"}, "900,900,0", "900,900,0", "900 seconds x 2, then permanent"},
		{"repeat count 1: every ban permanent", []string{"OVPN_BAN_REPEAT_COUNT=1"}, "0", "0", "3600 seconds x 0, then permanent"},
		{"OVPN_BAN_ESCALATION alone", []string{"OVPN_BAN_ESCALATION=90s, 2h"}, "90s, 2h", "90,7200", "OVPN_BAN_ESCALATION"},
		{"OVPN_BAN_ESCALATION wins over both legacy variables", []string{"OVPN_BAN_ESCALATION=5m,0", "OVPN_BAN_BANTIME=900", "OVPN_BAN_REPEAT_COUNT=3"}, "5m,0", "300,0", "OVPN_BAN_ESCALATION"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ban, printed, printedSecs, source := escalationBoth(t, c.env...)
			t.Logf("ovpn-ban.sh resolves %q; configure.sh prints escalation=%q (%s)", ban, printed, source)
			if printed != c.wantPrinted {
				t.Errorf("printed list = %q, want %q", printed, c.wantPrinted)
			}
			if ban != c.wantBan {
				t.Errorf("ovpn-ban.sh resolves %q, want %q", ban, c.wantBan)
			}
			if printedSecs != ban {
				t.Errorf("the printed list (%q = %q seconds) is not the list ovpn-ban.sh enforces (%q)", printed, printedSecs, ban)
			}
			// the whole real script agrees on the first step (the jail bantime; 0 = permanent is printed as -1)
			first := strings.SplitN(c.wantBan, ",", 2)[0]
			if first == "0" {
				first = "-1"
			}
			if got := strings.TrimSpace(newBanRig(t, c.env...).must("jail-bantime")); got != first {
				t.Errorf("ovpn-ban.sh jail-bantime = %q, want %q (first step of %q)", got, first, c.wantBan)
			}
			if !strings.Contains(source, c.wantSource) {
				t.Errorf("source text %q lacks %q", source, c.wantSource)
			}
			if strings.Contains(printed+source, "default") {
				t.Errorf("start line still says \"default\": %q (%s)", printed, source)
			}
		})
	}
}
