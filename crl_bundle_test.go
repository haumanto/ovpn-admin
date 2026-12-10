package main

// v0.6.0, the second build card: OpenVPN reads pki/crl-bundle.pem (setup/openvpn.conf, crl-verify), so every rebuild of the CRL by the
// panel must put that file in place, and every check that says what the VPN server refuses must read it (SPEC.md 3.1, D6, 5.1, 5.3).
// These rows run the panel's real revoke, unrevoke and repair paths over the fake easyrsa of user_ops_test.go, which writes a real CRL.

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// bundleLists reads pki/crl-bundle.pem as OpenVPN gets it: it must hold exactly one CRL (one authority), and tells whether it lists serial.
func bundleLists(t *testing.T, pki, serial string) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(pki, "crl-bundle.pem"))
	if err != nil {
		t.Fatalf("the file OpenVPN reads: %v", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("crl-bundle.pem is not exactly one CRL: %q", data)
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range crl.RevokedCertificateEntries {
		if serialMatches(e.SerialNumber, serial) {
			return true
		}
	}
	return false
}

func bundleSameBytes(t *testing.T, a, b string) bool {
	t.Helper()
	x, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(x, y)
}

// The revocation row: a revoke by the panel reaches the file OpenVPN reads, byte for byte the CRL easy-rsa wrote, mode 0644.
// Before this card the panel wrote crl.pem only, and the daemon (crl-verify pki/crl-bundle.pem) never saw the revoke.
func TestCrlBundle_ARevokeIsInTheFileOpenVPNReads(t *testing.T) {
	oAdmin, pki := setupFakeEasyrsa(t)
	mustCreate(t, oAdmin, "alice", "")
	mustCreate(t, oAdmin, "bob", "")
	serial := serialOf(t, "alice")

	if err, msg := oAdmin.userRevoke("alice"); err != nil {
		t.Fatalf("userRevoke: %v (%s)", err, msg)
	}
	if !bundleLists(t, pki, serial) {
		t.Fatal("pki/crl-bundle.pem does not list the revoked serial: OpenVPN would still admit alice")
	}
	if bundleLists(t, pki, serialOf(t, "bob")) {
		t.Error("the bundle lists bob, who was not revoked")
	}
	if !bundleSameBytes(t, filepath.Join(pki, "crl-bundle.pem"), filepath.Join(pki, "crl.pem")) {
		t.Error("with one authority the bundle must be crl.pem byte for byte (3.1), not a CRL made again")
	}
	if st, err := os.Stat(filepath.Join(pki, "crl-bundle.pem")); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("crl-bundle.pem: %v, mode %v, want 0644 (OpenVPN reads it as nobody)", err, st.Mode().Perm())
	}
	leftovers, _ := filepath.Glob(filepath.Join(pki, ".crl-bundle.pem.tmp-*"))
	if len(leftovers) != 0 {
		t.Errorf("temp files left in pki/: %v", leftovers)
	}
}

// An unrevoke takes the serial out of the file OpenVPN reads, too.
func TestCrlBundle_AnUnrevokeIsInTheFileOpenVPNReads(t *testing.T) {
	oAdmin, pki := setupFakeEasyrsa(t)
	mustCreate(t, oAdmin, "alice", "")
	serial := serialOf(t, "alice")
	if err, msg := oAdmin.userRevoke("alice"); err != nil {
		t.Fatalf("userRevoke: %v (%s)", err, msg)
	}
	if err, msg := oAdmin.userUnrevoke("alice"); err != nil {
		t.Fatalf("userUnrevoke: %v (%s)", err, msg)
	}
	if bundleLists(t, pki, serial) {
		t.Error("pki/crl-bundle.pem still lists the unrevoked serial: OpenVPN would still refuse alice")
	}
}

// A stop between gen-crl and the rename of the bundle leaves a bundle older than crl.pem. The repair that runs every 15 minutes reads the
// file OpenVPN reads, finds the revoked serial missing there, and rebuilds it. Before this card it read crl.pem, found nothing missing, and
// the daemon admitted the revoked user until the next start.
func TestCrlBundle_ABundleLeftBehindCrlPemIsRepaired(t *testing.T) {
	oAdmin, pki := setupFakeEasyrsa(t)
	mustCreate(t, oAdmin, "alice", "")
	serial := serialOf(t, "alice")
	if err := easyrsaGenCrl(); err != nil {
		t.Fatal(err)
	}
	if err := crlFix(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(pki, "crl-bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err, msg := oAdmin.userRevoke("alice"); err != nil {
		t.Fatalf("userRevoke: %v (%s)", err, msg)
	}
	// the state of the stop: crl.pem lists alice, the bundle is the one from before
	if err := os.WriteFile(filepath.Join(pki, "crl-bundle.pem"), before, 0o644); err != nil {
		t.Fatal(err)
	}
	if bundleLists(t, pki, serial) {
		t.Fatal("the fixture is wrong: the old bundle lists alice")
	}
	missing, err := crlMissingRevoked()
	if err != nil || len(missing) != 1 {
		t.Fatalf("crlMissingRevoked = %v, %v: want alice's serial, read from the file OpenVPN reads", missing, err)
	}
	oAdmin.renewalGraceTick()
	if !bundleLists(t, pki, serial) {
		t.Error("the repair did not put alice's serial into pki/crl-bundle.pem")
	}
}

// A crl.pem that is not exactly one CRL is never published: the bundle stays as it was and the caller gets the error.
func TestCrlBundle_WhatIsNotOneCRLIsNotPublished(t *testing.T) {
	oAdmin, pki := setupFakeEasyrsa(t)
	mustCreate(t, oAdmin, "alice", "")
	if err := easyrsaGenCrl(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(filepath.Join(pki, "crl-bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"garbage":   []byte("not a crl\n"),
		"two CRLs":  append(append([]byte{}, good...), good...),
		"a cert":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		"empty":     {},
		"bad bytes": pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{1, 2, 3}}),
	} {
		if err := os.WriteFile(filepath.Join(pki, "crl.pem"), content, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := crlFix(); err == nil {
			t.Errorf("%s: crlFix() = nil, want the refused bundle reported", name)
		}
		if got, _ := os.ReadFile(filepath.Join(pki, "crl-bundle.pem")); !bytes.Equal(got, good) {
			t.Errorf("%s: the bundle was replaced", name)
		}
	}
}

// The second publish of the same CRL writes nothing: same inode, same time.
func TestCrlBundle_PublishingTheSameCRLAgainChangesNothing(t *testing.T) {
	_, pki := setupFakeEasyrsa(t)
	if err := easyrsaGenCrl(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(pki, "crl-bundle.pem")
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	st1, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishCrlBundle(); err != nil {
		t.Fatal(err)
	}
	st2, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st1.Sys().(*syscall.Stat_t).Ino != st2.Sys().(*syscall.Stat_t).Ino || !st2.ModTime().Equal(st1.ModTime()) {
		t.Errorf("the second publish wrote the file again (inode %d -> %d, time %v -> %v)",
			st1.Sys().(*syscall.Stat_t).Ino, st2.Sys().(*syscall.Stat_t).Ino, st1.ModTime(), st2.ModTime())
	}
}
