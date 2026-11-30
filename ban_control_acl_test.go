package main

// Tests of the three acl-* actions of the queue watcher (setup/ovpn-ban-control.py, SPEC.md 3.7, "Watcher changes").
//
// The watcher under test is the real python program, started as a process, against a real control directory. The client is the
// panel's own code (aclSend, aclConfirmHold/Sync/Release, the whole change protocol of aclproto.go), never a copy of its request
// format. The one thing that is NOT real here is the rule script: a small sh program (aclStubScript) that keeps hold files, reads
// the serial from the manifest and prints the `ovpn-acl-result` line, because ovpn-acl.sh needs iptables and the kernel. It proves
// the parsing and the answer plumbing only. TestWatcherAcl_RealRuleScript runs the same requests against the real ovpn-acl.sh when
// the driver probes/watcher-real.sh (a disposable container of the product image) asks for it, and is skipped otherwise.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// aclStubScript: a STUB of ovpn-acl.sh. Files in $STUB_DIR steer it: hang (sleep, writes its pid to pid), exit (exit status to use, with
// a diagnostic that names a path), noline (exit 0 and print nothing), line (print this text instead of the result line), serial (report this
// serial instead of the manifest's), rules (report this rules= value), broken (the broken= value of a run with no user).
const aclStubScript = `#!/bin/sh
S="$STUB_DIR"; CCD="$STUB_CCD"
echo "$*" >>"$S/calls.log"
if [ -e "$S/hang" ]; then echo $$ >"$S/pid"; sleep 120; exit 0; fi
if [ -e "$S/exit" ]; then echo "ovpn-acl: refused secretname in /etc/openvpn/ccd/secretfile" >&2; exit "$(cat "$S/exit")"; fi
if [ -e "$S/noline" ]; then exit 0; fi
if [ -e "$S/line" ]; then cat "$S/line"; exit 0; fi
serial=$(awk '$1=="serial"{print $2; exit}' "$CCD/+ovpn-acl-manifest")
[ -e "$S/serial" ] && serial=$(cat "$S/serial")
rules=ok; [ -e "$S/rules" ] && rules=$(cat "$S/rules")
broken=0; [ -e "$S/broken" ] && broken=$(cat "$S/broken")
class_of() { if grep -q '^# ovpn-admin-acl allow' "$CCD/$1" 2>/dev/null; then echo r; else echo u; fi; }
holds() { ls "$S/hold" 2>/dev/null | wc -l | tr -d ' '; }
line() {
  if [ -n "$1" ]; then
    h=no; [ -e "$S/hold/$1" ] && h=yes
    echo "ovpn-acl-result sync serial=$serial gen=g$serial boot=B1 rules=$rules users=0 broken=$broken holds=$(holds) user=$(class_of "$1") held=$h"
  else
    echo "ovpn-acl-result sync serial=$serial gen=g$serial boot=B1 rules=$rules users=0 broken=$broken holds=$(holds) user=-"
  fi
}
case "$1" in
  hold) mkdir -p "$S/hold"; echo "change $3" >"$S/hold/$2"; line "$2" ;;
  sync) if [ "${2:-}" = "--user" ]; then line "$3"; else line ""; fi ;;
  release)
    if [ -f "$S/hold/$2" ] && [ "$(sed -n 's/^change //p' "$S/hold/$2")" = "$3" ] && ! awk -v n="$2" '$1=="hold" && $2==n {f=1} END {exit !f}' "$CCD/+ovpn-acl-manifest"; then rm -f "$S/hold/$2"; fi
    line "$2" ;;
  *) exit 64 ;;
esac
`

type aclWatcherRig struct {
	t      *testing.T
	ctl    string
	stub   string
	stderr *aclLogBuffer
}

type aclLogBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *aclLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *aclLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startAclWatcher starts the real watcher on ctl (created 0700 when missing) with the stub as OVPN_ACL_TOOL and a ban tool that does nothing.
// ccd is the directory the stub reads the manifest and the policy blocks from.
func startAclWatcher(t *testing.T, ctl, ccd string) *aclWatcherRig {
	t.Helper()
	watcher, err := filepath.Abs(filepath.Join("setup", "ovpn-ban-control.py"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ctl, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ctl, 0o700); err != nil {
		t.Fatal(err)
	}
	stubDir := t.TempDir()
	stub := filepath.Join(stubDir, "ovpn-acl-stub.sh")
	if err := os.WriteFile(stub, []byte(aclStubScript), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(stubDir, "state")
	if err := os.Mkdir(state, 0o755); err != nil {
		t.Fatal(err)
	}
	rig := &aclWatcherRig{t: t, ctl: ctl, stub: state, stderr: &aclLogBuffer{}}
	cmd := exec.Command("python3", watcher, ctl)
	cmd.Env = append(os.Environ(), "OVPN_ACL_TOOL="+stub, "OVPN_BAN_TOOL=/bin/true", "OVPN_BAN_CONTROL_POLL=0.02", "OVPN_BAN_SWEEP_SECONDS=0",
		"STUB_DIR="+state, "STUB_CCD="+ccd, "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stderr = rig.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return rig
}

func (r *aclWatcherRig) set(name, content string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, name), []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *aclWatcherRig) unset(names ...string) {
	r.t.Helper()
	for _, n := range names {
		if err := os.Remove(filepath.Join(r.stub, n)); err != nil && !os.IsNotExist(err) {
			r.t.Fatal(err)
		}
	}
}

// calls: one line per run of the stub, its argument vector.
func (r *aclWatcherRig) calls() []string {
	data, err := os.ReadFile(filepath.Join(r.stub, "calls.log"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

// raw writes a request body under the file name id and waits for its result.
func (r *aclWatcherRig) raw(id string, body []byte) banControlResult {
	r.t.Helper()
	res, err := submitControlBytes(context.Background(), r.ctl, id, body, 30*time.Second)
	if err != nil {
		r.t.Fatalf("%s: %v", id, err)
	}
	return res
}

func aclRawID(t *testing.T, n int) string {
	t.Helper()
	return fmt.Sprintf("req%d-%d", n, time.Now().UnixNano())
}

// ---------------------------------------------------------------------------------------------------------------
// the whole change protocol of the panel against the real watcher

// TestWatcherAcl_ChangeProtocolRunsThroughTheRealWatcher: the first list of a user (H2), every request made by the panel's own code.
// Before the three actions existed the watcher refused each of these with `action must be "ban" or "unban"` and the save answered 503.
func TestWatcherAcl_ChangeProtocolRunsThroughTheRealWatcher(t *testing.T) {
	dir := setupACLTest(t, false)
	if _, err := publishPolicyManifest(nil); err != nil {
		t.Fatal(err)
	}
	useChangeProtocol(t)
	banControlWait = 20 * time.Second
	rig := startAclWatcher(t, banControlDir(), dir)

	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
	out.Finish(true)
	if out.Status != http.StatusOK || !out.Saved || out.Enforcement != "confirmed" {
		t.Fatalf("= %d %q saved=%v enforcement=%s, want 200 saved confirmed; watcher said:\n%s", out.Status, out.Message, out.Saved, out.Enforcement, rig.stderr.String())
	}
	calls := rig.calls()
	if len(calls) != 3 {
		t.Fatalf("the rule script ran %d times: %q, want hold, sync --user, release", len(calls), calls)
	}
	hold, syncc, rel := strings.Fields(calls[0]), strings.Fields(calls[1]), strings.Fields(calls[2])
	if len(hold) != 4 || hold[0] != "hold" || hold[1] != "alice" || hold[3] != aclAddr4 {
		t.Errorf("hold argv = %q, want hold alice <change> %s", calls[0], aclAddr4)
	}
	if strings.Join(syncc, " ") != "sync --user alice" {
		t.Errorf("sync argv = %q", calls[1])
	}
	if len(rel) != 3 || rel[0] != "release" || rel[1] != "alice" || len(hold) == 4 && rel[2] != hold[2] {
		t.Errorf("release argv = %q, want release alice <the change of the hold>", calls[2])
	}
	if _, err := os.Stat(filepath.Join(rig.stub, "hold", "alice")); !os.IsNotExist(err) {
		t.Errorf("the hold file is still there after the release: %v", err)
	}
	if text := readT(t, filepath.Join(dir, "alice")); !strings.Contains(text, "ovpn-admin-acl allow 10.0.5.0/24") {
		t.Errorf("the list was not written: %q", text)
	}
	if got := rig.stderr.String(); strings.Contains(got, "rejected") {
		t.Errorf("the watcher rejected a request of the panel:\n%s", got)
	}
}

// TestWatcherAcl_ConfirmationNeedsEverything: the answers the panel gets, one by one, with aclSend and aclConfirmSync. Only the first row
// confirms. A lower serial, a missing or failed rules=, no result line, a failing exit status, a doubled field: none of them does.
func TestWatcherAcl_ConfirmationNeedsEverything(t *testing.T) {
	dir := setupACLTest(t, false)
	rig := startAclWatcher(t, banControlDir(), dir)
	useChangeProtocol(t)
	banControlWait = 20 * time.Second
	if err := os.WriteFile(filepath.Join(dir, "+ovpn-acl-manifest"), []byte("ovpn-acl-manifest 1\nserial 5\nend 0 x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "alice"), []byte("ifconfig-push "+aclAddr4+" 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	entry := func() *aclJournalEntry {
		return &aclJournalEntry{Kind: aclKindChange, User: "alice", Expect: "r", Serial: 5, Boot: "B1"}
	}
	rows := []struct {
		name      string
		setup     func()
		wantOK    bool   // what the watcher answers
		confirmed bool   // what aclConfirmSync makes of it
		contains  string // in the message of the answer
	}{
		{"serial 5 asked, serial 5, rules ok, class r", func() {}, true, true, "sync serial=5 gen=g5 boot=B1 rules=ok"},
		{"serial 5 asked, the tool reports a higher serial", func() { rig.set("serial", "9") }, true, true, "serial=9"},
		{"serial 5 asked, the tool reports a LOWER serial (W5)", func() { rig.set("serial", "4") }, false, false, "older than the 5 asked for"},
		{"rules=failed with exit 0", func() { rig.set("rules", "failed") }, false, false, "rules=failed"},
		{"rules=changing", func() { rig.set("rules", "changing") }, false, false, "the rules are not confirmed"},
		{"no rules= in the line", func() {
			rig.set("line", "ovpn-acl-result sync serial=5 gen=g5 boot=B1 users=0 broken=0 holds=0 user=r held=no\n")
		}, false, false, "not confirmed"},
		{"no serial in the line", func() {
			rig.set("line", "ovpn-acl-result sync gen=g5 boot=B1 rules=ok users=0 broken=0 holds=0 user=r held=no\n")
		}, false, false, "no serial"},
		{"serial field twice", func() {
			rig.set("line", "ovpn-acl-result sync serial=9 serial=5 gen=g boot=B1 rules=ok user=r held=no\n")
		}, false, false, "no result line"},
		{"no result line, exit 0", func() { rig.set("noline", "") }, false, false, "no result line"},
		{"a line of another kind", func() { rig.set("line", "ovpn-ban-result ban serial=9 rules=ok\n") }, false, false, "no result line"},
		{"exit 2, rules not in place", func() { rig.set("exit", "2") }, false, false, "the rules are not in place"},
		{"exit 3, policy unknown", func() { rig.set("exit", "3") }, false, false, "policy is unknown"},
		{"exit 1, a broken list", func() { rig.set("exit", "1") }, false, false, "broken"},
		{"exit 4, did not start", func() { rig.set("exit", "4") }, false, false, "did not start"},
		{"the class is u where r is expected (the panel refuses, not the watcher)", func() {
			if err := os.WriteFile(filepath.Join(dir, "alice"), []byte("ifconfig-push "+aclAddr4+" 255.255.255.0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, true, false, "user=u"},
	}
	for _, row := range rows {
		rig.unset("serial", "rules", "line", "noline", "exit", "hang", "broken")
		row.setup()
		ans, why := aclSend("acl-sync", "alice", "", nil, 5, true)
		if why != "" {
			t.Errorf("%s: no answer: %s", row.name, why)
			continue
		}
		checkCleanFacts(t, row.name, ans)
		if ans.OK != row.wantOK {
			t.Errorf("%s: ok=%v message %q, want ok=%v", row.name, ans.OK, ans.Message, row.wantOK)
		}
		if !strings.Contains(ans.Message, row.contains) {
			t.Errorf("%s: message %q does not contain %q", row.name, ans.Message, row.contains)
		}
		if reason, _ := aclConfirmSync(ans, entry()); (reason == "") != row.confirmed {
			t.Errorf("%s: aclConfirmSync reason %q, confirmed should be %v (answer %+v)", row.name, reason, row.confirmed, ans)
		}
		if strings.Contains(ans.Message, "secretname") || strings.Contains(ans.Message, "secretfile") || strings.Contains(ans.Message, "/etc/") {
			t.Errorf("%s: the message carries text of the tool's diagnostic: %q", row.name, ans.Message)
		}
	}
	if got := rig.stderr.String(); !strings.Contains(got, "secretfile") {
		t.Errorf("the diagnostic of the tool is not in the watcher's log (it is the place for it): %q", got)
	}
}

// checkCleanFacts: the panel reads the answer by splitting it at white space, so a field must end at a space. A note after the fields
// ("held=yes; 1 user(s) ...") would make the value "yes;" and the panel would take the hold for something else.
func checkCleanFacts(t *testing.T, name string, a aclAnswer) {
	t.Helper()
	f := a.Facts
	if f.Held != "" && f.Held != "yes" && f.Held != "no" || f.Rules != "" && f.Rules != "ok" && f.Rules != "failed" || len(f.Class) > 1 || len(f.Boot) > 40 {
		t.Errorf("%s: the panel reads the fields of %q as %+v", name, a.Message, f)
	}
}

// the same request without a serial: the answer is ok when the tool is, and never carries a serial the tool did not print
func TestWatcherAcl_SyncWithoutUserAndWithoutSerial(t *testing.T) {
	dir := setupACLTest(t, false)
	rig := startAclWatcher(t, banControlDir(), dir)
	useChangeProtocol(t)
	banControlWait = 20 * time.Second
	if err := os.WriteFile(filepath.Join(dir, "+ovpn-acl-manifest"), []byte("ovpn-acl-manifest 1\nserial 3\nend 0 x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ans, why := aclSend("acl-sync", "", "", nil, 0, false)
	if why != "" || !ans.OK || ans.Message != "sync serial=3 gen=g3 boot=B1 rules=ok users=0 broken=0 holds=0 user=-" {
		t.Errorf("sync: %+v %q", ans, why)
	}
	if calls := rig.calls(); len(calls) != 1 || calls[0] != "sync" {
		t.Errorf("argv = %q, want exactly `sync`", calls)
	}
	// broken users elsewhere: exit 0 with --user (not alice's list), and the message says how many
	rig.set("broken", "2")
	ans, _ = aclSend("acl-sync", "alice", "", nil, 3, true)
	if !ans.OK || !strings.HasSuffix(ans.Message, " | 2 user(s) have a broken access list, see the server log") {
		t.Errorf("broken elsewhere: %+v", ans)
	}
	if ans.Facts.Held != "no" || ans.Facts.Class != "u" || ans.Facts.Rules != "ok" || !ans.Facts.HasSerial || ans.Facts.Serial != 3 {
		t.Errorf("the fields the panel reads from the answer with the broken-list note: %+v", ans.Facts)
	}
	// a serial of 0 is a serial: a request that carries it is checked against it
	ans, _ = aclSend("acl-sync", "alice", "", nil, 0, true)
	if !ans.OK {
		t.Errorf("serial 0 asked: %+v", ans)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// strict refusals

func TestWatcherAcl_BadRequestsAreRefusedAndTheToolNeverRuns(t *testing.T) {
	t.Parallel()
	ctl := filepath.Join(t.TempDir(), "control")
	rig := startAclWatcher(t, ctl, t.TempDir())
	long := strings.Repeat("a", 256)
	cases := []struct{ name, body string }{
		// keys the protocol does not send
		{"sync with ip", `{"id":"%s","action":"acl-sync","ip":"10.0.0.1"}`},
		{"sync with force", `{"id":"%s","action":"acl-sync","force":true}`},
		{"sync with change", `{"id":"%s","action":"acl-sync","change":"c1"}`},
		{"hold with reason", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","reason":"x"}`},
		{"hold with minutes", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","minutes":5}`},
		{"release with ip", `{"id":"%s","action":"acl-release","user":"alice","change":"c1","ip":"10.0.0.1"}`},
		// addresses are reserved by acl-hold only
		{"sync with addrs", `{"id":"%s","action":"acl-sync","user":"alice","addrs":["10.0.0.1"]}`},
		{"release with addrs", `{"id":"%s","action":"acl-release","user":"alice","change":"c1","addrs":["10.0.0.1"]}`},
		{"hold with five addrs", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","addrs":["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5"]}`},
		{"hold with no addrs in the list", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","addrs":[]}`},
		{"hold with addrs not a list", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","addrs":"10.0.0.1"}`},
		{"hold with an address that is not one", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","addrs":["10.0.0.1; rm"]}`},
		{"hold with an option as address", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","addrs":["--x"]}`},
		{"hold with a number as address", `{"id":"%s","action":"acl-hold","user":"alice","change":"c1","addrs":[10]}`},
		// required keys
		{"hold without user", `{"id":"%s","action":"acl-hold","change":"c1"}`},
		{"hold without change", `{"id":"%s","action":"acl-hold","user":"alice"}`},
		{"release without user", `{"id":"%s","action":"acl-release","change":"c1"}`},
		{"release without change", `{"id":"%s","action":"acl-release","user":"alice"}`},
		// values
		{"user with a slash", `{"id":"%s","action":"acl-sync","user":"../etc/passwd"}`},
		{"user dot dot", `{"id":"%s","action":"acl-sync","user":".."}`},
		{"user dot", `{"id":"%s","action":"acl-sync","user":"."}`},
		{"user with a space", `{"id":"%s","action":"acl-hold","user":"a b","change":"c1"}`},
		{"user with a plus", `{"id":"%s","action":"acl-hold","user":"+ovpn-acl-manifest","change":"c1"}`},
		{"user with a newline", `{"id":"%s","action":"acl-sync","user":"alice\n"}`},
		{"user 256 characters", `{"id":"%s","action":"acl-sync","user":"` + long + `"}`},
		{"user empty", `{"id":"%s","action":"acl-sync","user":""}`},
		{"user null", `{"id":"%s","action":"acl-sync","user":null}`},
		{"user a number", `{"id":"%s","action":"acl-sync","user":7}`},
		{"change with a slash", `{"id":"%s","action":"acl-hold","user":"alice","change":"a/b"}`},
		{"change 65 characters", `{"id":"%s","action":"acl-hold","user":"alice","change":"` + strings.Repeat("c", 65) + `"}`},
		{"change empty", `{"id":"%s","action":"acl-release","user":"alice","change":""}`},
		{"change with a newline", `{"id":"%s","action":"acl-release","user":"alice","change":"c1\n"}`},
		{"serial as text", `{"id":"%s","action":"acl-sync","serial":"5"}`},
		{"serial negative", `{"id":"%s","action":"acl-sync","serial":-1}`},
		{"serial fraction", `{"id":"%s","action":"acl-sync","serial":1.5}`},
		{"serial true", `{"id":"%s","action":"acl-sync","serial":true}`},
		{"serial null", `{"id":"%s","action":"acl-sync","serial":null}`},
		{"serial 2^64", `{"id":"%s","action":"acl-sync","serial":18446744073709551616}`},
		// the action itself
		{"an acl action that does not exist", `{"id":"%s","action":"acl-kill","user":"alice"}`},
		{"acl-status", `{"id":"%s","action":"acl-status"}`},
		{"acl action in capitals", `{"id":"%s","action":"ACL-SYNC"}`},
		{"action a list", `{"id":"%s","action":["acl-sync"]}`},
		{"no action", `{"id":"%s","user":"alice"}`},
	}
	for i, c := range cases {
		id := aclRawID(t, i)
		body := c.body
		if strings.Contains(body, "%s") {
			body = strings.Replace(body, "%s", id, 1)
		}
		res := rig.raw(id, []byte(body))
		if res.OK || res.Message == "" {
			t.Errorf("%s: %+v, want a refusal with a message", c.name, res)
		}
		if strings.Contains(res.Message, "etc/passwd") || strings.Contains(res.Message, "10.0.0.1") || strings.Contains(res.Message, "alice") {
			t.Errorf("%s: the message repeats the request: %q", c.name, res.Message)
		}
	}
	// the id of another request, and a request that is not an object
	id := aclRawID(t, 900)
	if res := rig.raw(id, []byte(`{"id":"someone-elses-id","action":"acl-sync"}`)); res.OK || !strings.Contains(res.Message, "equal the request file name") {
		t.Errorf("another request's id: %+v", res)
	}
	if res := rig.raw(aclRawID(t, 901), []byte(`{"id":"`+strings.Repeat("a", 65)+`","action":"acl-sync"}`)); res.OK {
		t.Errorf("a 65 character id: %+v", res)
	}
	if res := rig.raw(aclRawID(t, 902), []byte(`["acl-sync"]`)); res.OK {
		t.Errorf("a list: %+v", res)
	}
	if res := rig.raw(aclRawID(t, 903), []byte(`{"action":"acl-sync"}`)); res.OK {
		t.Errorf("no id: %+v", res)
	}
	if calls := rig.calls(); len(calls) != 0 {
		t.Errorf("the rule script ran for a refused request: %q", calls)
	}
	// and the watcher is still serving: a good request right after all of that
	good := aclRawID(t, 905)
	if res := rig.raw(good, []byte(`{"id":"`+good+`","action":"acl-sync","serial":0}`)); res.Message == "" {
		t.Errorf("no answer to a good request after the refusals: %+v", res)
	}
	if calls := rig.calls(); len(calls) != 1 || calls[0] != "sync" {
		t.Errorf("after the good request the script calls = %q, want one `sync`", calls)
	}
}

// the answer contains only the fields of the result line, each in the one form accepted; text of the line that is not a field is dropped
func TestWatcherAcl_AnswerCarriesOnlyTheToolFields(t *testing.T) {
	t.Parallel()
	ctl := filepath.Join(t.TempDir(), "control")
	rig := startAclWatcher(t, ctl, t.TempDir())
	rig.set("line", "noise before\novpn-acl-result sync serial=5 gen=a;b boot=B1 rules=ok users=1 broken=0 holds=0 user=r held=no extra=evil\n")
	id := aclRawID(t, 1)
	res := rig.raw(id, []byte(`{"id":"`+id+`","action":"acl-release","user":"alice","change":"c1","serial":5}`))
	if !res.OK || res.Message != "release serial=5 boot=B1 rules=ok users=1 broken=0 holds=0 user=r held=no" {
		t.Errorf("= %+v (gen with a semicolon and the field extra must be dropped)", res)
	}
	if got := rig.calls(); len(got) != 1 || got[0] != "release alice c1" {
		t.Errorf("argv = %q", got)
	}
	// a hold passes every address, in order, as separate arguments
	rig.set("line", "ovpn-acl-result sync serial=7 gen="+strings.Repeat("a", 64)+" boot=B1 rules=ok users=1 broken=0 holds=1 user=u held=yes\n")
	id = aclRawID(t, 2)
	res = rig.raw(id, []byte(`{"id":"`+id+`","action":"acl-hold","user":"a.b@c-d_e","change":"Ab-1_x","addrs":["172.16.100.200","fd00:16:100::2000"],"serial":7}`))
	if !res.OK || !strings.Contains(res.Message, "held=yes") || !strings.Contains(res.Message, "gen="+strings.Repeat("a", 64)+" ") {
		t.Errorf("hold: %+v", res)
	}
	if got := rig.calls(); len(got) != 2 || got[1] != "hold a.b@c-d_e Ab-1_x 172.16.100.200 fd00:16:100::2000" {
		t.Errorf("hold argv = %q", got)
	}
}

// a run that does not end is killed after 20 s, answered as a failure, and the watcher goes on (SPEC.md section 10, M2 item 2)
func TestWatcherAcl_ARunThatHangsIsKilled(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("takes 20 s")
	}
	ctl := filepath.Join(t.TempDir(), "control")
	rig := startAclWatcher(t, ctl, t.TempDir())
	rig.set("hang", "")
	id := aclRawID(t, 1)
	start := time.Now()
	res := rig.raw(id, []byte(`{"id":"`+id+`","action":"acl-sync","serial":1}`))
	if res.OK || !strings.Contains(res.Message, "timed out after 20 s") {
		t.Errorf("= %+v, want a failure that says it timed out", res)
	}
	if d := time.Since(start); d < 19*time.Second || d > 29*time.Second {
		t.Errorf("answered after %s, want about 20 s", d)
	}
	pid, err := os.ReadFile(filepath.Join(rig.stub, "pid"))
	if err != nil {
		t.Fatal(err)
	}
	var p int
	if _, err := fmt.Sscan(string(pid), &p); err != nil || p <= 1 {
		t.Fatalf("pid %q", pid)
	}
	if err := syscall.Kill(p, 0); err == nil {
		t.Errorf("the run (pid %d) is still alive after the timeout", p)
	}
	rig.unset("hang")
	rig.set("line", "ovpn-acl-result sync serial=2 gen=g boot=B1 rules=ok users=0 broken=0 holds=0 user=-\n")
	id = aclRawID(t, 2)
	if res := rig.raw(id, []byte(`{"id":"`+id+`","action":"acl-sync","serial":1}`)); !res.OK {
		t.Errorf("the watcher did not serve the next request: %+v", res)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the ban path

// The ban and unban requests keep their keys, their checks and their words. (The python watcher's own ban tests are TestBanWatcherManualBan and
// the gate tests, which this card did not touch. watcher-probes/ban_diff.py of the evidence directory compares the old and the new watcher on 24 requests byte for byte.)
func TestWatcherAcl_BanPathKeepsItsRefusals(t *testing.T) {
	t.Parallel()
	ctl := filepath.Join(t.TempDir(), "control")
	rig := startAclWatcher(t, ctl, t.TempDir())
	want := map[string]string{
		`{"id":"%s","action":"ban","ip":"203.0.113.9","user":"alice"}`: "request needs id, action and ip (reason, force and minutes are optional); no other keys",
		`{"id":"%s","action":"ban","ip":"203.0.113.9","serial":1}`:     "request needs id, action and ip (reason, force and minutes are optional); no other keys",
		`{"id":"%s","action":"unban","ip":"203.0.113.9","force":true}`: "force and minutes apply to ban only",
		`{"id":"%s","action":"ban","ip":"203.0.113.9","minutes":0}`:    "minutes must be a whole number from 1 to 525600",
		`{"id":"%s","action":"kill","ip":"203.0.113.9"}`:               `action must be "ban" or "unban"`,
		`{"id":"%s","action":"acl-kill","ip":"203.0.113.9"}`:           `action must be "ban" or "unban"`,
		`{"id":"%s","action":"ban"}`:                                   "request needs id, action and ip (reason, force and minutes are optional); no other keys",
		`{"id":"%s","action":"ban","ip":"203.0.113.9","reason":"a;b"}`: "reason must match [A-Za-z0-9 ._:-]{0,120}",
	}
	i := 0
	for body, msg := range want {
		i++
		id := aclRawID(t, i)
		res := rig.raw(id, []byte(strings.Replace(body, "%s", id, 1)))
		if res.OK || res.Message != msg {
			t.Errorf("%s -> %+v, want refusal %q", body, res, msg)
		}
	}
	// a good ban still reaches the ban tool, not the acl tool
	id := aclRawID(t, 99)
	if res := rig.raw(id, []byte(`{"id":"`+id+`","action":"ban","ip":"203.0.113.9"}`)); !res.OK || !strings.Contains(res.Message, "succeeded") {
		t.Errorf("ban through /bin/true: %+v", res)
	}
	if calls := rig.calls(); len(calls) != 0 {
		t.Errorf("the acl tool ran for ban requests: %q", calls)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the real rule script

// startRealWatcher starts the real watcher on ctl with the real rule script behind it (and a ban tool that does nothing).
func startRealWatcher(t *testing.T, ctl, acl string) *aclLogBuffer {
	t.Helper()
	watcher, err := filepath.Abs(filepath.Join("setup", "ovpn-ban-control.py"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ctl, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", watcher, ctl)
	cmd.Env = append(os.Environ(), "OVPN_ACL_TOOL="+acl, "OVPN_BAN_TOOL=/bin/true", "OVPN_BAN_CONTROL_POLL=0.05", "OVPN_BAN_SWEEP_SECONDS=0", "PYTHONDONTWRITEBYTECODE=1")
	stderr := &aclLogBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return stderr
}

// TestWatcherAcl_RealRuleScript_PanelSave: the whole change protocol of the panel (a first list for carol, case D) through the real
// watcher into the real ovpn-acl.sh. Same container as above, with the scenario "clean". Skipped everywhere else.
func TestWatcherAcl_RealRuleScript_PanelSave(t *testing.T) {
	root := os.Getenv("OVPN_REAL_ACL_ROOT")
	if root == "" {
		t.Skip("needs the disposable container of watcher-probes/real-run.sh in the evidence directory (OVPN_REAL_ACL_ROOT)")
	}
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice", "bob", "carol", "frank")
	setFlag(t, ccdDir, filepath.Join(root, "ccd"))
	setFlag(t, storageBackend, "filesystem")
	setFlag(t, ccdTemplatePath, "")
	setFlag(t, ccdEnabled, true)
	setFlag(t, stateDir, root)
	useAddressPlan(t, "")
	useChangeProtocol(t)
	banControlWait = 60 * time.Second
	stderr := startRealWatcher(t, banControlDir(), os.Getenv("OVPN_REAL_ACL_SCRIPT"))
	if _, err := publishPolicyManifest(nil); err != nil {
		t.Fatal(err)
	}
	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, `{"User":"carol","ClientAddress":"172.16.100.210","AccessList":[{"Network":"10.0.8.0/24"}]}`))
	out.Finish(true)
	t.Logf("SAVE carol, first list: HTTP %d Saved=%v Enforcement=%s Message=%q", out.Status, out.Saved, out.Enforcement, out.Message)
	if out.Status != http.StatusOK || !out.Saved || out.Enforcement != "confirmed" {
		t.Errorf("= %d %q saved=%v enforcement=%s, want 200 saved confirmed; watcher log:\n%s", out.Status, out.Message, out.Saved, out.Enforcement, stderr.String())
	}
	var logged []string
	for _, l := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(l, "request") {
			logged = append(logged, l[strings.Index(l, ": ")+2:])
		}
	}
	t.Logf("WATCHER LOG %q", logged)
	if len(logged) != 3 {
		t.Errorf("the watcher handled %d requests, want acl-hold, acl-sync, acl-release", len(logged))
	}
}

// TestWatcherAcl_RealRuleScript: the three requests of the panel's own client through the real watcher into the REAL ovpn-acl.sh and the
// real kernel rules of a disposable container (watcher-probes/real-run.sh builds the fixture and runs this test binary there). Skipped
// everywhere else. Prints the answers it got.
func TestWatcherAcl_RealRuleScript(t *testing.T) {
	root := os.Getenv("OVPN_REAL_ACL_ROOT")
	if root == "" {
		t.Skip("needs the disposable container of watcher-probes/real-run.sh in the evidence directory (OVPN_REAL_ACL_ROOT)")
	}
	acl := os.Getenv("OVPN_REAL_ACL_SCRIPT")
	fixture := os.Getenv("OVPN_REAL_ACL_FIXTURE")
	setFlag(t, stateDir, root)
	ctl := banControlDir()
	ccd := filepath.Join(root, "ccd")
	useChangeProtocol(t)
	banControlWait = 60 * time.Second
	stderr := startRealWatcher(t, ctl, acl)

	remanifest := func(serial string, holds ...string) {
		t.Helper()
		args := append([]string{fixture, "remanifest", root, serial}, holds...)
		if out, err := exec.Command("python3", args...).CombinedOutput(); err != nil {
			t.Fatalf("remanifest %v: %v %s", args, err, out)
		}
	}
	say := func(label string, a aclAnswer) {
		t.Logf("ANSWER %-34s ok=%v message=%q", label, a.OK, a.Message)
	}
	const addr = "172.16.100.210"
	// C2: the manifest carries the hold line, then acl-hold with that serial (carol: unrestricted, fixed address outside the automatic range)
	remanifest("2", "hold", "carol", "chg1", addr)
	hold, why := aclSend("acl-hold", "carol", "chg1", []string{addr}, 2, true)
	if why != "" {
		t.Fatalf("acl-hold: no answer: %s", why)
	}
	say("acl-hold carol chg1 (serial 2)", hold)
	if r := aclConfirmHold(hold, 2); r != "" {
		t.Errorf("hold not confirmed: %s; message %q; watcher log:\n%s", r, hold.Message, stderr.String())
	}
	// C4: the list is written (the hold stays in the manifest), serial 3; C5: acl-sync for carol
	if err := os.WriteFile(filepath.Join(ccd, "carol"), []byte("ifconfig-push "+addr+" 255.255.255.0\n# ovpn-admin-acl allow 10.0.8.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	remanifest("3", "hold", "carol", "chg1", addr)
	syncAns, why := aclSend("acl-sync", "carol", "", nil, 3, true)
	if why != "" {
		t.Fatalf("acl-sync: no answer: %s", why)
	}
	say("acl-sync carol (serial 3)", syncAns)
	e := &aclJournalEntry{Kind: aclKindChange, User: "carol", Expect: "r", Serial: 3, Boot: hold.Facts.Boot}
	if r, _ := aclConfirmSync(syncAns, e); r != "" {
		t.Errorf("sync not confirmed: %s; message %q; watcher log:\n%s", r, syncAns.Message, stderr.String())
	}
	if syncAns.Facts.Held != "yes" {
		t.Errorf("carol is not held between hold and release: %+v", syncAns.Facts)
	}
	// W5: a serial that the tool's line cannot reach is no confirmation
	late, _ := aclSend("acl-sync", "carol", "", nil, 99, true)
	say("acl-sync carol (serial 99, too high)", late)
	if late.OK {
		t.Errorf("a serial higher than the line's was confirmed: %+v", late)
	}
	if r, _ := aclConfirmSync(late, e); r == "" {
		t.Errorf("aclConfirmSync accepted it")
	}
	// W1c: dave's own list is broken: the run about dave is not ok
	dave, _ := aclSend("acl-sync", "dave", "", nil, 3, true)
	say("acl-sync dave (own list broken)", dave)
	if dave.OK {
		t.Errorf("a broken list was confirmed: %+v", dave)
	}
	// C7: the manifest without the hold line, serial 4, then acl-release
	remanifest("4")
	rel, why := aclSend("acl-release", "carol", "chg1", nil, 4, true)
	if why != "" {
		t.Fatalf("acl-release: no answer: %s", why)
	}
	say("acl-release carol chg1 (serial 4)", rel)
	if r := aclConfirmRelease(rel, 4); r != "" {
		t.Errorf("release not confirmed: %s; message %q; watcher log:\n%s", r, rel.Message, stderr.String())
	}
	var logged []string
	for _, l := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(l, "request") {
			logged = append(logged, l)
		}
	}
	data, _ := json.Marshal(logged)
	t.Logf("WATCHER LOG %s", data)
}
