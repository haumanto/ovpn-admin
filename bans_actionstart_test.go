package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// ---- the one-jump race: the jump of this configuration is confirmed under the state lock, and nothing is removed without it -----------

// TestBanActionStartTouchesTheFirewallOnlyUnderTheStateLock: two overlapping starts for different listeners each took the jump of the other
// out as stale because the jump of the first was confirmed BEFORE the lock was taken and trusted afterwards. Here the state lock is held by
// someone else: the start must not make a single firewall call while it waits, and must do its whole work when the lock is released.
func TestBanActionStartTouchesTheFirewallOnlyUnderTheStateLock(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	lock := filepath.Join(r.dir, "audit", "bans.tsv.lock")
	held := filepath.Join(r.dir, "held")
	release := filepath.Join(r.dir, "release")
	// the holder ends by itself when the release file appears (a kill of flock alone would leave its child with the inherited lock)
	holder := exec.Command("flock", "-x", lock, "sh", "-c", "touch \"$1\"; i=0; while [ ! -e \"$2\" ] && [ $i -lt 600 ]; do i=$((i+1)); sleep 0.1; done", "sh", held, release)
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.WriteFile(release, nil, 0o600); _ = holder.Wait() }()
	for i := 0; ; i++ {
		if _, err := os.Stat(held); err == nil {
			break
		}
		if i > 100 {
			t.Fatal("the lock holder did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.clearCalls()
	cmd := exec.Command("bash", r.script, "action-start")
	cmd.Env = append(append([]string{}, r.env...), "OVPN_BAN_PORT=1195", "OVPN_BAN_PROTOS=udp")
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		done <- result{out, err}
	}()
	time.Sleep(1500 * time.Millisecond)
	if c := r.calls(); len(c) != 0 {
		t.Errorf("the start made firewall calls while another process held the state lock (they are not under the lock): %q", c)
	}
	if strings.Contains(r.read("fw/rules4"), "--dport 1195") {
		t.Errorf("the jump of the new configuration was inserted before the state lock was taken")
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = holder.Wait()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("action-start after the lock was released: %v: %s", res.err, res.out)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("action-start did not finish after the lock was released")
	}
	var jumps []string
	for _, l := range strings.Split(r.read("fw/rules4"), "\n") {
		if strings.HasPrefix(l, "-A INPUT ") && strings.HasSuffix(l, " -j OVPN_BAN") {
			jumps = append(jumps, l)
		}
	}
	if len(jumps) != 1 || !strings.Contains(jumps[0], "--dport 1195") {
		t.Errorf("INPUT jumps after the start: %q, want exactly the one of port 1195", jumps)
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules after the start, want 3", got)
	}
}

// fakeVanishingJump wraps the fake firewall: just before the first listing of INPUT (the one the stale deletion reads) it removes the
// UDP/1195 jump as an outside actor would, and from then on refuses to insert it again. Everything else is the fake.
const fakeVanishingJump = `#!/usr/bin/env bash
f="$FAKE_FW_DIR/rules4"
if [ "$(basename "$0")" = iptables ] && [ "$*" = "-w 5 -S INPUT" ] && [ ! -e "$FAKE_FW_DIR/vanished" ]; then
  grep -vxF -- "-A INPUT -p udp --dport 1195 -j OVPN_BAN" "$f" > "$f.new"; cat "$f.new" > "$f"; rm -f "$f.new"
  touch "$FAKE_FW_DIR/vanished"
fi
if [ -e "$FAKE_FW_DIR/vanished" ] && [ "$*" = "-w 5 -I INPUT 1 -p udp --dport 1195 -j OVPN_BAN" ]; then
  echo "$(basename "$0") $*" >> "$FAKE_FW_DIR/calls"; echo "REFUSED" >> "$FAKE_FW_DIR/calls"; exit 97
fi
exec bash "$FAKE_FW_REAL/$(basename "$0")" "$@"
`

// TestBanActionStartNeverTradesTheLastJumpForNothing: when the jump of this configuration is not in the firewall at the moment the stale
// jumps would be removed, the jump that works (the one of the earlier configuration) is left alone and the start exits non-zero.
func TestBanActionStartNeverTradesTheLastJumpForNothing(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	wrap := filepath.Join(r.dir, "wrap")
	if err := os.Mkdir(wrap, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(wrap, n), []byte(fakeVanishingJump), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.clearCalls()
	out, code := r.run([]string{
		"PATH=" + wrap + string(os.PathListSeparator) + filepath.Join(r.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_FW_REAL=" + filepath.Join(r.dir, "bin"),
		"OVPN_BAN_PORT=1195", "OVPN_BAN_PROTOS=udp",
	}, "action-start")
	if code == 0 {
		t.Errorf("action-start exited 0 although the jump of its configuration was gone and could not be put back:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "fw", "vanished")); err != nil {
		t.Fatalf("the injection did not fire (the start never listed INPUT):\n%s", out)
	}
	body := r.read("fw/rules4")
	if !strings.Contains(body, "-A INPUT -p udp --dport 1194 -j OVPN_BAN") && !strings.Contains(body, "-A INPUT -p udp -m udp --dport 1194 -j OVPN_BAN") {
		t.Errorf("the working UDP/1194 jump was removed although no jump of the new configuration was there:\n%s\n%s", body, out)
	}
	// the raw call log keeps the binary name: only the IPv4 firewall counts here (the IPv6 jump of the old listener may go, it has a new one)
	for _, c := range strings.Split(r.read("fw/calls"), "\n") {
		if strings.HasPrefix(c, "iptables -w 5 -D INPUT ") {
			t.Errorf("an IPv4 jump was deleted: %q", c)
		}
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules, want 3", got)
	}
	if !strings.Contains(out, "left alone") {
		t.Errorf("the refusal to remove is not explained in the output:\n%s", out)
	}
}

// wrapFirewall puts a wrapper ahead of the fake firewall on PATH (both binary names) and runs action-start for the listener given in env.
// cmd is the command of the script (action-start, check). The wrapper sees the call first and ends in `exec bash "$FAKE_FW_REAL/<name>"`, the fake of bans_test.go.
func (r *banRig) wrapFirewall(cmd, wrapper string, env ...string) (string, int) {
	r.t.Helper()
	wrap := filepath.Join(r.dir, "wrap")
	if err := os.Mkdir(wrap, 0o700); err != nil {
		r.t.Fatal(err)
	}
	for _, n := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(wrap, n), []byte(wrapper), 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
	r.clearCalls()
	return r.run(append([]string{
		"PATH=" + wrap + string(os.PathListSeparator) + filepath.Join(r.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_FW_REAL=" + filepath.Join(r.dir, "bin"),
	}, env...), cmd)
}

// ipv4Deletes: the IPv4 "-D INPUT" calls of the raw call log (it keeps the binary name; IPv6 jumps of the old listener may go).
func (r *banRig) ipv4Deletes() []string {
	var out []string
	for _, c := range strings.Split(r.read("fw/calls"), "\n") {
		if strings.HasPrefix(c, "iptables -w 5 -D INPUT ") {
			out = append(out, c)
		}
	}
	return out
}

// fakeOneTransportJumpGone wraps the fake firewall for the dual transport (udp and tcp, port 1195): the call right after the TCP jump was
// inserted (the last step of the setup) removes that jump, as an outside actor would, and it is never put back. The UDP/1195 jump stays,
// and so does the stale UDP/1194 jump of the earlier configuration.
const fakeOneTransportJumpGone = `#!/usr/bin/env bash
f="$FAKE_FW_DIR/rules4"
if [ "$(basename "$0")" = iptables ]; then
  if [ -e "$FAKE_FW_DIR/tcpin" ] && [ ! -e "$FAKE_FW_DIR/vanished" ]; then
    grep -vxF -- "-A INPUT -p tcp --dport 1195 -j OVPN_BAN" "$f" > "$f.new"; cat "$f.new" > "$f"; rm -f "$f.new"
    touch "$FAKE_FW_DIR/vanished"
  fi
  if [ "$*" = "-w 5 -I INPUT 1 -p tcp --dport 1195 -j OVPN_BAN" ]; then touch "$FAKE_FW_DIR/tcpin"; fi
fi
exec bash "$FAKE_FW_REAL/$(basename "$0")" "$@"
`

// TestBanActionStartRefusesWhenOneOfTwoJumpsIsGone: OVPN_BAN_PROTOS="udp tcp", one port. The setup succeeds, then ONE of the two jumps of this
// configuration (TCP) goes while the other (UDP) stays. drop_stale_jumps alone would not notice: its own check only asks for AT LEAST ONE jump
// of the configuration, and the UDP one is there, so the stale jump of the earlier listener (UDP/1194) would be removed and the start would
// end with a jump for one transport only. The check of EVERY transport (jumps_ok) before the deletion is the only thing that refuses here.
// (The restore that follows the refusal puts the missing TCP jump back, so the end state is not asserted on it: the staging is proved by
// the "vanished" marker of the wrapper and by the refusal message.)
func TestBanActionStartRefusesWhenOneOfTwoJumpsIsGone(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	out, code := r.wrapFirewall("action-start", fakeOneTransportJumpGone, "OVPN_BAN_PORT=1195", `OVPN_BAN_PROTOS=udp tcp`)
	if _, err := os.Stat(filepath.Join(r.dir, "fw", "vanished")); err != nil {
		t.Fatalf("the injection did not fire (the TCP jump was never inserted and then removed):\n%s", out)
	}
	if code == 0 {
		t.Errorf("action-start exited 0 although one of the two jumps of its configuration was gone:\n%s", out)
	}
	if del := r.ipv4Deletes(); len(del) != 0 {
		t.Errorf("an IPv4 jump was deleted although a jump of this configuration was missing: %q", del)
	}
	body := r.read("fw/rules4")
	if !strings.Contains(body, "-A INPUT -p udp --dport 1195 -j OVPN_BAN") {
		t.Errorf("the surviving UDP/1195 jump is not in the firewall:\n%s", body)
	}
	if !strings.Contains(body, "-A INPUT -p udp --dport 1194 -j OVPN_BAN") {
		t.Errorf("the stale UDP/1194 jump was removed although the configuration was not confirmed:\n%s", body)
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules, want 3", got)
	}
	if !strings.Contains(out, "is not present") || !strings.Contains(out, "left alone") {
		t.Errorf("the refusal to remove is not explained in the output:\n%s", out)
	}
}

// fakeUnreadableSecondRead wraps the fake IPv4 firewall: the SECOND read of the ban chain ("-n -L OVPN_BAN": the first is the setup, the second
// is the check before the stale deletion) fails with status 4, a resource problem of the backend, and every other call is the fake.
const fakeUnreadableSecondRead = `#!/usr/bin/env bash
if [ "$(basename "$0")" = iptables ] && [ "$*" = "-w 5 -n -L OVPN_BAN" ]; then
  echo x >> "$FAKE_FW_DIR/chainreads"
  if [ "$(wc -l < "$FAKE_FW_DIR/chainreads")" -eq 2 ]; then echo "iptables: injected read error" >&2; exit 4; fi
fi
exec bash "$FAKE_FW_REAL/$(basename "$0")" "$@"
`

// TestBanActionStartSaysUnreadableWhenTheFirewallCannotBeRead: a read that FAILS (status 4) is not a jump that is missing. The start still
// refuses (nothing is removed, exit non-zero) but it says that the firewall could not be read, and does not say "not present".
func TestBanActionStartSaysUnreadableWhenTheFirewallCannotBeRead(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	out, code := r.wrapFirewall("action-start", fakeUnreadableSecondRead, "OVPN_BAN_PORT=1195", "OVPN_BAN_PROTOS=udp")
	if b, err := os.ReadFile(filepath.Join(r.dir, "fw", "chainreads")); err != nil || strings.Count(string(b), "x") < 2 {
		t.Fatalf("the injection did not fire (fewer than two reads of the chain): %v\n%s", err, out)
	}
	if code == 0 {
		t.Errorf("action-start exited 0 although the firewall could not be read:\n%s", out)
	}
	if del := r.ipv4Deletes(); len(del) != 0 {
		t.Errorf("an IPv4 jump was deleted although the firewall could not be read: %q", del)
	}
	body := r.read("fw/rules4")
	for _, want := range []string{"-A INPUT -p udp --dport 1194 -j OVPN_BAN", "-A INPUT -p udp --dport 1195 -j OVPN_BAN"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q is not in the firewall:\n%s", want, body)
		}
	}
	if got := len(r.rules("4")); got != 3 {
		t.Errorf("%d DROP rules, want 3", got)
	}
	if !strings.Contains(out, "could not be read") || !strings.Contains(out, "nothing was removed") {
		t.Errorf("the refusal does not say that the firewall could not be read:\n%s", out)
	}
	if strings.Contains(out, "is not present") {
		t.Errorf("a read error was reported as a missing jump:\n%s", out)
	}
}

// fakeUnreadableFirstRead: the first read of the ban chain fails with status 4 (what "check" asks first), everything else is the fake.
const fakeUnreadableFirstRead = `#!/usr/bin/env bash
if [ "$(basename "$0")" = iptables ] && [ "$*" = "-w 5 -n -L OVPN_BAN" ]; then echo "iptables: injected read error" >&2; exit 4; fi
exec bash "$FAKE_FW_REAL/$(basename "$0")" "$@"
`

// TestBanCheckSaysUnreadableWhenTheFirewallCannotBeRead: "check" on a healthy firewall passes; when the read of the chain fails (status 4) it
// still fails, but says that the firewall could not be read and not that the chain or its jump is missing.
func TestBanCheckSaysUnreadableWhenTheFirewallCannotBeRead(t *testing.T) {
	t.Parallel()
	r := actionRig(t)
	if out, code := r.run(nil, "check"); code != 0 {
		t.Fatalf("check on a healthy firewall: exit %d: %s", code, out)
	}
	out, code := r.wrapFirewall("check", fakeUnreadableFirstRead)
	if code == 0 {
		t.Errorf("check exited 0 although the firewall could not be read:\n%s", out)
	}
	if !strings.Contains(out, "could not be read") || strings.Contains(out, "is missing") {
		t.Errorf("check does not say that the firewall could not be read, or calls it missing:\n%s", out)
	}
}
