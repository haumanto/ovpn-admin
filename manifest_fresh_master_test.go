package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The fresh-master order that QA measured (t_e584c1f9, blocker 1): the panel starts before easy-rsa has made
// pki/index.txt, the publish at start fails, and the first user is created afterwards. A master in that state must serve a
// manifest that parses: a slave's import refuses an archive without one, for ever.
//
// This test names no symbol of the repair on purpose: at 838c858 it compiles and fails, after the repair it passes.
func TestFreshMasterServesManifestAfterFirstUserCreate(t *testing.T) {
	oAdmin, pki := setupFakeEasyrsa(t)
	dir := setupCcdDir(t, nil)
	setFlag(t, ccdEnabled, true)
	setFlag(t, serverRole, "master")
	setFlag(t, authByPassword, false)

	// no PKI index yet: what the panel sees at start on a fresh master
	index := filepath.Join(pki, "index.txt")
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}
	// the publish of the start block of main(), as it ran at 838c858
	if _, err := publishPolicyManifest(nil); err == nil {
		t.Fatal("the start publish succeeded without an index; the fixture is not a fresh master")
	}
	if _, err := os.Stat(filepath.Join(dir, aclManifestName)); err == nil {
		t.Fatal("a manifest exists before any publish succeeded")
	}

	// easy-rsa makes the index, then an admin creates the first user
	if err := os.WriteFile(index, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if ok, msg, _ := oAdmin.userCreateStatus("qaalice", ""); !ok {
		t.Fatalf("create qaalice: %s", msg)
	}

	data, err := os.ReadFile(filepath.Join(dir, aclManifestName))
	if err != nil {
		t.Fatalf("after the first user was created the master serves no manifest: %v", err)
	}
	m, err := parseManifest(data)
	if err != nil {
		t.Fatalf("the manifest does not parse: %v\n%s", err, data)
	}
	if m.Serial < 1 {
		t.Errorf("serial = %d", m.Serial)
	}
}
