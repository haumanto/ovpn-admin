package main

// Tests of the R3 F5 fix (the policy gate never ran on the shipped slave). Only symbols that exist on the parent commit
// 5b1224f are used, so the same file runs against it: the two TestR3F5 tests that carry the fix are meant to FAIL there.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------------------------------------------
// R3 F5: the policy gate of the slave's import runs on the shipped slave

// the shipped slave compose names --ccd.path and, as the master compose does, enables client-config-dir: the policy gate of the
// import (applyMasterSnapshot, checkStagedPolicy) is reached only with ccdEnabled
func TestR3F5_ShippedSlaveComposeEnablesClientConfigDir(t *testing.T) {
	data, err := os.ReadFile("docker-compose-slave.yaml")
	if err != nil {
		t.Fatal(err)
	}
	block := composeServiceBlock(t, string(data), "ovpn-admin")
	if !strings.Contains(block, `--ccd.path="/mnt/ccd"`) {
		t.Fatal("the slave's command no longer names --ccd.path: the test premise is gone")
	}
	if !regexp.MustCompile(`(?m)^\s+OVPN_CCD:\s*"true"\s*$`).MatchString(block) {
		t.Error(`the slave's ovpn-admin service does not set OVPN_CCD: "true": ccdEnabled stays false and the import takes the policy-blind path`)
	}
	if !strings.Contains(block, `--role="slave"`) {
		t.Error("the service under test is not the slave")
	}
}

// a slave that cannot enforce a policy (client-config-dir off) does not import a snapshot that carries a manifest
func TestR3F5_SlaveWithoutClientConfigDirRefusesAnArchiveWithAManifest(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, map[string]string{"keep": "old\n"})
	setFlag(t, ccdEnabled, false) // the shipped compose before the fix: --ccd.path and no OVPN_CCD
	f.slave.syncDataFromMaster()
	if f.succeeded() {
		t.Error("the sync was recorded as a success by a slave that cannot enforce the policy")
	}
	if !strings.Contains(f.slave.lastSyncError, "cannot enforce") || !strings.Contains(f.slave.lastSyncError, "OVPN_CCD") {
		t.Errorf("the refusal does not name the reason: %q", f.slave.lastSyncError)
	}
	if _, ok := f.read(t, "alice"); ok {
		t.Error("alice was imported by a path that cannot check the policy")
	}
	if got, ok := f.read(t, "keep"); !ok || got != "old\n" {
		t.Errorf("the live ccd was changed: %q %v", got, ok)
	}
	if _, err := os.Stat(filepath.Join(f.slavePki, "pki", "index.txt")); err == nil {
		t.Error("the certificate archive was applied")
	}
}

// the plain path stays for a master that has no policy at all
func TestR3F5_SlaveWithoutClientConfigDirStillTakesAnArchiveWithoutAManifest(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, "", false, nil)
	setFlag(t, ccdEnabled, false)
	f.slave.syncDataFromMaster()
	if !f.succeeded() {
		t.Fatalf("the plain import of a master without a policy failed: %q", f.slave.lastSyncError)
	}
	if got, _ := f.read(t, "alice"); got != f5Restricted {
		t.Errorf("alice = %q", got)
	}
}
