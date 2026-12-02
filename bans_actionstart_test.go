package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The jail start action (ovpn-ban.sh action-start) must keep live enforcement: it creates and restores only what is missing and never
// flushes, deletes a rule or tears a chain down on a healthy engine. teardown (actionstop) stays the destructive path. The firewall is the
// fake of bans_test.go; its call log (fw/calls) is what shows that no destructive call was made.

var actionStartPermanent = []string{"5.6.7.1", "5.6.7.2", "5.6.7.3"}

// actionRig: a rig with three permanent bans, rules and rows in place and the call log emptied.
func actionRig(t *testing.T, extra ...string) *banRig {
	t.Helper()
	r := newBanRig(t, extra...)
	for _, ip := range actionStartPermanent {
		r.must("ban-manual", ip)
	}
	if got := len(r.rules("4")); got != 3 {
		t.Fatalf("setup of the rig: %d DROP rules, want 3", got)
	}
	r.clearCalls()
	return r
}

func (r *banRig) clearCalls() {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, "fw", "calls"), nil, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// calls returns the firewall calls since clearCalls, one per line, without the binary name and the "-w 5" lock wait.
func (r *banRig) calls() []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(r.read("fw/calls")), "\n") {
		if l == "" {
			continue
		}
		l = strings.TrimPrefix(strings.TrimPrefix(l, "iptables "), "ip6tables ")
		out = append(out, strings.TrimPrefix(l, "-w 5 "))
	}
	return out
}

func (r *banRig) destructiveCalls() []string {
	var out []string
	for _, c := range r.calls() {
		switch {
		case strings.HasPrefix(c, "-F "), strings.HasPrefix(c, "-X "), strings.HasPrefix(c, "-D "):
			out = append(out, c)
		}
	}
	return out
}

func TestBanActionStartKeepsAHealthyChain(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	rulesBefore := strings.Join(r.rules("4"), "\n")
	fwBefore := r.read("fw/rules4") + "|" + r.read("fw/rules6")
	listBefore := r.read("audit/bans.tsv")
	st, err := os.Stat(filepath.Join(r.dir, "audit", "bans.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		r.clearCalls()
		if out, code := r.run(nil, "action-start"); code != 0 {
			t.Fatalf("action-start run %d: exit %d: %s", run, code, out)
		}
		if bad := r.destructiveCalls(); len(bad) != 0 {
			t.Errorf("run %d: a healthy chain was touched destructively: %q", run, bad)
		}
		if got := strings.Join(r.rules("4"), "\n"); got != rulesBefore {
			t.Errorf("run %d: DROP rules changed:\nbefore %q\nafter  %q", run, rulesBefore, got)
		}
		if got := r.read("fw/rules4") + "|" + r.read("fw/rules6"); got != fwBefore {
			t.Errorf("run %d: the rule file of the fake firewall changed:\nbefore %q\nafter  %q", run, fwBefore, got)
		}
		if got := r.read("audit/bans.tsv"); got != listBefore {
			t.Errorf("run %d: the ban list changed:\nbefore %q\nafter  %q", run, listBefore, got)
		}
	}
	st2, err := os.Stat(filepath.Join(r.dir, "audit", "bans.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(st, st2) || !st.ModTime().Equal(st2.ModTime()) {
		t.Errorf("the ban list file was replaced by action-start (a row was written for a rule that was already correct)")
	}
}

func TestBanActionStartRestoresOnlyWhatIsMissing(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	fw := filepath.Join(r.dir, "fw", "rules4")
	gone := "-A OVPN_BAN -s 5.6.7.2/32 -j DROP"
	body := r.read("fw/rules4")
	if !strings.Contains(body, gone) {
		t.Fatalf("rig: %q not in the fake firewall:\n%s", gone, body)
	}
	if err := os.WriteFile(fw, []byte(strings.Replace(body, gone+"\n", "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	listBefore := r.read("audit/bans.tsv")
	r.clearCalls()
	if out, code := r.run(nil, "action-start"); code != 0 {
		t.Fatalf("action-start: exit %d: %s", code, out)
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules after action-start, want 3: %q", got, r.rules("4"))
	}
	if !strings.Contains(r.read("fw/rules4"), gone) {
		t.Errorf("the missing rule was not restored")
	}
	if bad := r.destructiveCalls(); len(bad) != 0 {
		t.Errorf("destructive calls while restoring one rule: %q", bad)
	}
	if got := r.read("audit/bans.tsv"); got != listBefore {
		t.Errorf("the ban list changed while only a rule was missing:\nbefore %q\nafter  %q", listBefore, got)
	}
	// the existing rules were not re-added: exactly one -A call (the missing rule) in the log
	adds := 0
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "-A OVPN_BAN ") {
			adds++
		}
	}
	if adds != 1 {
		t.Errorf("%d rule appends, want exactly 1 (only the missing rule): %q", adds, r.calls())
	}
}

func TestBanActionStartAddsTheNewJumpBeforeRemovingTheOldOne(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	r.clearCalls()
	// the listener moves from udp/1194 to udp/1195 and tcp/1195
	out, code := r.run([]string{"OVPN_BAN_PORT=1195", "OVPN_BAN_PROTOS=udp tcp"}, "action-start")
	if code != 0 {
		t.Fatalf("action-start: exit %d: %s", code, out)
	}
	firstAdd, firstDel := -1, -1
	for i, c := range r.calls() {
		if firstAdd < 0 && strings.HasPrefix(c, "-I INPUT ") && strings.Contains(c, "--dport 1195") {
			firstAdd = i
		}
		if firstDel < 0 && strings.HasPrefix(c, "-D INPUT ") && strings.Contains(c, "--dport 1194") {
			firstDel = i
		}
	}
	if firstAdd < 0 || firstDel < 0 || firstAdd > firstDel {
		t.Errorf("order of the jump changes: first add of a 1195 jump at call %d, first delete of the 1194 jump at call %d (want add before delete)\n%s", firstAdd, firstDel, strings.Join(r.calls(), "\n"))
	}
	var jumps []string
	for _, l := range strings.Split(r.read("fw/rules4"), "\n") {
		if strings.HasPrefix(l, "-A INPUT ") && strings.HasSuffix(l, " -j OVPN_BAN") {
			jumps = append(jumps, l)
		}
	}
	if len(jumps) != 2 || strings.Contains(strings.Join(jumps, "\n"), "1194") {
		t.Errorf("INPUT jumps after the scope change: %q, want the udp and tcp jump of port 1195 only", jumps)
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules after the scope change, want 3", got)
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "-F ") || strings.HasPrefix(c, "-X ") {
			t.Errorf("the chain was flushed or deleted by a scope change: %q", c)
		}
	}
}

func TestBanTeardownStaysDestructive(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	r.clearCalls()
	if out, code := r.run(nil, "teardown"); code != 0 {
		t.Fatalf("teardown: exit %d: %s", code, out)
	}
	sawF, sawX := false, false
	for _, c := range r.calls() {
		sawF = sawF || strings.HasPrefix(c, "-F OVPN_BAN")
		sawX = sawX || strings.HasPrefix(c, "-X OVPN_BAN")
	}
	if !sawF || !sawX {
		t.Errorf("teardown did not flush and delete the chain (flush %v, delete %v): %q", sawF, sawX, r.calls())
	}
	if rules := r.rules("4"); len(rules) != 0 {
		t.Errorf("DROP rules left after teardown: %q", rules)
	}
	if strings.Contains(r.read("fw/rules4"), "OVPN_BAN") {
		t.Errorf("chain or jump left after teardown:\n%s", r.read("fw/rules4"))
	}
	if got := strings.TrimSpace(r.read("audit/bans.tsv")); got != "" {
		t.Errorf("ban list not emptied by teardown: %q", got)
	}
	// a start after a real stop rebuilds everything from the history
	if out, code := r.run(nil, "action-start"); code != 0 {
		t.Fatalf("action-start after teardown: exit %d: %s", code, out)
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules after action-start following a teardown, want 3", got)
	}
}

func TestConfigureWritesTheNonDestructiveStartAction(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("setup", "configure.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var start, stop []string
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "actionstart"):
			start = append(start, l)
		case strings.HasPrefix(l, "actionstop"):
			stop = append(stop, l)
		}
	}
	if len(start) != 1 || !strings.HasSuffix(start[0], "${BAN_TOOL} action-start") {
		t.Errorf("actionstart lines %q, want one line ending in \"${BAN_TOOL} action-start\"", start)
	}
	if len(stop) != 1 || !strings.HasSuffix(stop[0], "${BAN_TOOL} teardown") {
		t.Errorf("actionstop lines %q, want one line ending in \"${BAN_TOOL} teardown\"", stop)
	}
	if strings.Contains(strings.Join(start, "\n"), "teardown") {
		t.Errorf("the start action must not tear down: %q", start)
	}
}
