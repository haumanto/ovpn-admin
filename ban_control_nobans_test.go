package main

// OVPN_BAN_CONTROL_BANS of the queue watcher (setup/ovpn-ban-control.py, SPEC.md 3.7, row W3): the watcher is started without the ban engine
// (OVPN_BAN_ENABLED=false, a failed jail with OVPN_BAN_REQUIRED=false, the chart) so that the access list still has its queue.
// With the switch false it must serve the three acl-* actions and nothing of the ban engine: a valid ban or unban is refused and the ban
// tool is never run, and the expiry sweep (ovpn-ban.sh expire) never runs. Unset it must behave exactly as before the switch existed.
//
// The watcher is the real python program as a process on a real control directory. The ban tool is a recording stub (every run is a line of
// a log), the rule script is aclStubScript of ban_control_acl_test.go. The same shape against the real ovpn-ban.sh and ovpn-acl.sh in a
// container of the product image is probes/watcher-run.sh.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const recordingBanTool = `#!/bin/sh
echo "$*" >>"$BAN_LOG"
exit 0
`

// startSwitchWatcher starts the watcher with a sweep every 0.2 s; extra is added to its environment (the switch, or nothing).
func startSwitchWatcher(t *testing.T, extra ...string) (banLog string, rig *aclWatcherRig) {
	t.Helper()
	watcher, err := filepath.Abs(filepath.Join("setup", "ovpn-ban-control.py"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctl := filepath.Join(dir, "control")
	if err := os.Mkdir(ctl, 0o700); err != nil {
		t.Fatal(err)
	}
	banTool := filepath.Join(dir, "ban-tool.sh")
	aclTool := filepath.Join(dir, "acl-tool.sh")
	banLog = filepath.Join(dir, "ban.log")
	ccd := filepath.Join(dir, "ccd")
	state := filepath.Join(dir, "state")
	for _, d := range []string{ccd, state} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ccd, "+ovpn-acl-manifest"), []byte("ovpn-acl-manifest 1\nserial 1\nend 0 x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{banTool: recordingBanTool, aclTool: aclStubScript} {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rig = &aclWatcherRig{t: t, ctl: ctl, stub: state, stderr: &aclLogBuffer{}}
	cmd := exec.Command("python3", watcher, ctl)
	cmd.Env = append(os.Environ(), "OVPN_BAN_TOOL="+banTool, "OVPN_ACL_TOOL="+aclTool, "OVPN_BAN_CONTROL_POLL=0.02", "OVPN_BAN_SWEEP_SECONDS=0.2",
		"BAN_LOG="+banLog, "STUB_DIR="+state, "STUB_CCD="+ccd, "PYTHONDONTWRITEBYTECODE=1")
	cmd.Env = append(cmd.Env, extra...)
	cmd.Stderr = rig.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return banLog, rig
}

func readBanLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

// TestWatcherNoBans_ServesTheAccessListAndNothingOfTheBanEngine: OVPN_BAN_CONTROL_BANS=false.
func TestWatcherNoBans_ServesTheAccessListAndNothingOfTheBanEngine(t *testing.T) {
	t.Parallel()
	banLog, rig := startSwitchWatcher(t, "OVPN_BAN_CONTROL_BANS=false")
	send := func(n int, body string) banControlResult {
		id := aclRawID(t, n)
		return rig.raw(id, []byte(strings.Replace(body, "%s", id, 1)))
	}
	// the three access list actions are answered by the rule script
	for i, c := range []struct{ body, prefix string }{
		{`{"id":"%s","action":"acl-hold","user":"alice","change":"chg1","addrs":["172.16.100.200"],"serial":1}`, "hold serial=1 "},
		{`{"id":"%s","action":"acl-sync","user":"alice","serial":1}`, "sync serial=1 "},
		{`{"id":"%s","action":"acl-release","user":"alice","change":"chg1","serial":1}`, "release serial=1 "},
	} {
		if res := send(i+1, c.body); !res.OK || !strings.HasPrefix(res.Message, c.prefix) {
			t.Errorf("%s -> %+v, want ok with %q", c.body, res, c.prefix)
		}
	}
	// a valid ban and unban: refused in the words of SPEC W3, the ban tool is not run
	for i, body := range []string{
		`{"id":"%s","action":"ban","ip":"203.0.113.9","reason":"x","force":true,"minutes":5}`,
		`{"id":"%s","action":"ban","ip":"203.0.113.9"}`,
		`{"id":"%s","action":"unban","ip":"203.0.113.9"}`,
	} {
		if res := send(10+i, body); res.OK || res.Message != "the ban engine is not running" {
			t.Errorf("%s -> %+v, want the refusal \"the ban engine is not running\"", body, res)
		}
	}
	// a malformed request still gets the refusal it always got (the check of the shape comes first)
	if res := send(20, `{"id":"%s","action":"ban"}`); res.OK || !strings.HasPrefix(res.Message, "request needs id, action and ip") {
		t.Errorf("malformed ban -> %+v", res)
	}
	// the expiry sweep runs every 0.2 s when the switch is on: wait for 10 of them and look at the ban tool's log
	time.Sleep(2 * time.Second)
	if log := readBanLog(t, banLog); log != "" {
		t.Errorf("the ban tool ran with OVPN_BAN_CONTROL_BANS=false: %q", log)
	}
	if calls := rig.calls(); len(calls) != 3 {
		t.Errorf("the rule script ran %d times, want 3: %q", len(calls), calls)
	}
	if !strings.Contains(rig.stderr.String(), "access list only") {
		t.Errorf("the start line does not say that the watcher serves the access list only: %q", rig.stderr.String())
	}
}

// TestWatcherNoBans_SwitchUnsetIsTheOldWatcher: the control. Without the switch (and with anything but "false") bans reach the ban tool
// and the sweep runs, as before.
func TestWatcherNoBans_SwitchUnsetIsTheOldWatcher(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string][]string{"unset": nil, "true": {"OVPN_BAN_CONTROL_BANS=true"}, "empty": {"OVPN_BAN_CONTROL_BANS="}, "no": {"OVPN_BAN_CONTROL_BANS=no"}} {
		extra := extra
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			banLog, rig := startSwitchWatcher(t, extra...)
			id := aclRawID(t, 1)
			res := rig.raw(id, []byte(`{"id":"`+id+`","action":"ban","ip":"203.0.113.9"}`))
			if !res.OK || !strings.Contains(res.Message, "succeeded") {
				t.Errorf("ban -> %+v, want it served by the ban tool", res)
			}
			time.Sleep(time.Second)
			log := readBanLog(t, banLog)
			if !strings.Contains(log, "ban-manual") || !strings.Contains(log, "expire") {
				t.Errorf("the ban tool log lacks the ban or the sweep: %q", log)
			}
		})
	}
}
