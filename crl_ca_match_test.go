package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The start of configure.sh must warn, and only warn, when pki/crl.pem holds no CRL from a CA of pki/ca.crt. OpenVPN fails OPEN in that
// case: a revoked client of a CA that has no CRL in the file is admitted when the file holds a CRL of another CA (measurement t_d40d6fd3).
//
// configure.sh cannot be started here (it needs root, OpenVPN and fail2ban). The check needs none of them, so, as in
// ban_escalation_message_test.go, the test RUNS THE REAL TEXT: the block between the two markers is cut out of configure.sh by its own
// text and run in bash under "set -ex" (the script's own mode), with real openssl, against certificates and CRLs made here. The
// assertions are on what that block printed, on its exit status, and on the line after it that proves the script went on.

const (
	crlCheckBegin = "# --- CRL/CA match check: begin ---"
	crlCheckEnd   = "# --- CRL/CA match check: end ---"
	crlWarnPrefix = "WARNING: pki/crl.pem holds no CRL from the CA in pki/ca.crt"
)

// testCA is a certificate that issues, with its key.
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
	der  []byte
}

func newTestKey(t *testing.T, useRSA bool) crypto.Signer {
	t.Helper()
	if useRSA {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// makeCert makes a certificate named cn. parent nil: self-signed. isCA false: an end-entity certificate (CA:FALSE).
func makeCert(t *testing.T, cn string, parent *testCA, isCA, useRSA bool) *testCA {
	t.Helper()
	key := newTestKey(t, useRSA)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	signer, signerCert := key, tpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: c, key: key, der: der}
}

func (c *testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

// crl is a CRL signed by c, with no entry (nothing revoked): only its signature and issuer name matter to the check.
func (c *testCA) crl(t *testing.T) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, c.cert, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// crlRun is what the real block printed and how it ended.
type crlRun struct {
	stdout, stderr string
	code           int
}

// warnings returns the stderr lines that carry the fixed prefix.
func (r crlRun) warnings() []string {
	var w []string
	for _, l := range strings.Split(r.stderr, "\n") {
		if strings.HasPrefix(l, crlWarnPrefix) {
			w = append(w, l)
		}
	}
	return w
}

// runCRLCheck puts caPEM and crlPEM (nil: no such file) into a fresh <dir>/pki and runs the real block of configure.sh against it, in
// bash under "set -ex" as the script runs, then echoes REACHED. pathPrefix (may be empty) goes in front of PATH.
func runCRLCheck(t *testing.T, caPEM, crlPEM []byte, pathPrefix string) crlRun {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed here")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not installed here: the check is run for real, never faked")
	}
	block := scriptLines(t, filepath.Join("setup", "configure.sh"), crlCheckBegin, crlCheckEnd)
	dir := t.TempDir()
	pki := filepath.Join(dir, "pki")
	if err := os.MkdirAll(pki, 0o755); err != nil {
		t.Fatal(err)
	}
	if caPEM != nil {
		if err := os.WriteFile(filepath.Join(pki, "ca.crt"), caPEM, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if crlPEM != nil {
		if err := os.WriteFile(filepath.Join(pki, "crl.pem"), crlPEM, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// EASY_RSA_LOC is set before set -ex so that its own trace line is not in stderr; "echo REACHED" is the line after the block.
	probe := filepath.Join(dir, "probe.sh")
	src := "EASY_RSA_LOC='" + dir + "'\nTMPDIR='" + dir + "'\nset -ex\n" + block + "echo REACHED\n"
	if err := os.WriteFile(probe, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", probe)
	cmd.Env = os.Environ()
	if pathPrefix != "" {
		cmd.Env = append(cmd.Env, "PATH="+pathPrefix+":"+os.Getenv("PATH"))
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatal(err)
		}
	}
	// the check must leave nothing behind in its temporary directory
	left, _ := filepath.Glob(filepath.Join(dir, "tmp.*"))
	left2, _ := filepath.Glob(filepath.Join(dir, "*.XXXXXX"))
	if len(left)+len(left2) != 0 {
		t.Errorf("the check left temporary files behind: %v %v", left, left2)
	}
	return crlRun{so.String(), se.String(), code}
}

// wantSilent asserts that the check printed nothing and the script went on: exit 0, REACHED on stdout, and in stderr only the trace of
// the line after the block (set -x is back on by then), nothing from inside the check.
func wantSilent(t *testing.T, r crlRun) {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("exit status %d, want 0; stderr:\n%s", r.code, r.stderr)
	}
	if r.stdout != "REACHED\n" {
		t.Fatalf("stdout = %q, want %q", r.stdout, "REACHED\n")
	}
	if strings.TrimSpace(r.stderr) != "+ echo REACHED" {
		t.Fatalf("the check must print nothing and leave no trace; stderr:\n%s", r.stderr)
	}
}

// wantWarned asserts exactly one warning line (fixed prefix, one line, names every CA in names, no key material), exit 0, and that the
// script went on.
func wantWarned(t *testing.T, r crlRun, names ...string) {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("a warning must not change the exit status: got %d, want 0; stderr:\n%s", r.code, r.stderr)
	}
	if r.stdout != "REACHED\n" {
		t.Fatalf("the script must go on after the warning: stdout = %q", r.stdout)
	}
	w := r.warnings()
	if len(w) != 1 {
		t.Fatalf("want exactly one warning line with the prefix %q, got %d; stderr:\n%s", crlWarnPrefix, len(w), r.stderr)
	}
	for _, n := range names {
		if !strings.Contains(w[0], "CN="+n) && !strings.Contains(w[0], "CN = "+n) {
			t.Errorf("the warning does not name the CA %q: %s", n, w[0])
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(r.stderr), "\n") {
		if l != w[0] && l != "+ echo REACHED" {
			t.Errorf("unexpected stderr line besides the warning: %q", l)
		}
	}
	if strings.Contains(r.stderr, "BEGIN") || strings.Contains(r.stderr, "PRIVATE") {
		t.Errorf("the warning must not print key or certificate material:\n%s", r.stderr)
	}
}

// (a) the v0.5.0 layout: one self-signed CA, one CRL signed by it. Silent. Both key types: easy-rsa makes RSA, a hand-made PKI may be EC.
func TestCRLCAMatch_OwnCRLSilent(t *testing.T) {
	for _, useRSA := range []bool{true, false} {
		ca := makeCert(t, "Easy-RSA CA", nil, true, useRSA)
		wantSilent(t, runCRLCheck(t, ca.pem(), ca.crl(t), ""))
	}
}

// (b) a CRL of another key: with the same name (a PKI that was made again under the same name, the realistic case, which a comparison of
// names does not catch) and with another name.
func TestCRLCAMatch_OtherKeyWarned(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, true)
	sameName := makeCert(t, "Easy-RSA CA", nil, true, true)
	other := makeCert(t, "Some Other CA", nil, true, false)
	wantWarned(t, runCRLCheck(t, ca.pem(), sameName.crl(t), ""), "Easy-RSA CA")
	wantWarned(t, runCRLCheck(t, ca.pem(), other.crl(t), ""), "Easy-RSA CA")
}

// (c) no crl.pem (the slave's own refusal for that is a separate line of configure.sh), and no ca.crt: nothing printed by the check.
func TestCRLCAMatch_FilesAbsentSilent(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	wantSilent(t, runCRLCheck(t, ca.pem(), nil, ""))
	wantSilent(t, runCRLCheck(t, nil, ca.crl(t), ""))
	wantSilent(t, runCRLCheck(t, nil, nil, ""))
}

// (d) an empty or unparseable crl.pem or ca.crt: "cannot tell", nothing printed, no failure.
func TestCRLCAMatch_UnparseableSilent(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	crl := ca.crl(t)
	truncated := crl[:len(crl)/2]
	garbageBody := []byte("-----BEGIN X509 CRL-----\nnot base64 at all !!!\n-----END X509 CRL-----\n")
	for name, bad := range map[string][]byte{
		"empty": {}, "text": []byte("this is not a crl\n"), "truncated": truncated, "garbage-body": garbageBody, "binary": {0, 1, 2, 0xff, 0xfe},
	} {
		t.Run("crl-"+name, func(t *testing.T) { wantSilent(t, runCRLCheck(t, ca.pem(), bad, "")) })
		t.Run("ca-"+name, func(t *testing.T) { wantSilent(t, runCRLCheck(t, bad, crl, "")) })
	}
}

// ca.crt with a chain: the root and the intermediate that issues the clients. The CRL of the intermediate is the right one; the root
// has an intermediate under it in the file, so it is not asked for a CRL of its own (rule in configure.sh): silent. A CRL of the root
// alone, with the intermediate present, is a CRL that does not belong to the CA that issues the clients: warned, naming the intermediate.
func TestCRLCAMatch_ChainTolerant(t *testing.T) {
	root := makeCert(t, "Root CA", nil, true, false)
	inter := makeCert(t, "Issuing CA", root, true, false)
	bundle := cat(root.pem(), inter.pem())
	wantSilent(t, runCRLCheck(t, bundle, inter.crl(t), ""))
	wantSilent(t, runCRLCheck(t, bundle, cat(root.crl(t), inter.crl(t)), ""))
	r := runCRLCheck(t, bundle, root.crl(t), "")
	wantWarned(t, r, "Issuing CA")
	if strings.Contains(r.warnings()[0], "CN=Root CA") || strings.Contains(r.warnings()[0], "CN = Root CA") {
		t.Errorf("the root must not be named: %s", r.warnings()[0])
	}
}

// ca.crt with two independent CAs (a PKI that was moved to a new CA while the old one is still trusted): each needs a CRL, and the
// warning names only the one that has none.
func TestCRLCAMatch_TwoCAs(t *testing.T) {
	old := makeCert(t, "Old CA", nil, true, false)
	next := makeCert(t, "New CA", nil, true, false)
	bundle := cat(old.pem(), next.pem())
	wantSilent(t, runCRLCheck(t, bundle, cat(old.crl(t), next.crl(t)), ""))
	r := runCRLCheck(t, bundle, next.crl(t), "")
	wantWarned(t, r, "Old CA")
	if strings.Contains(r.warnings()[0], "New CA") {
		t.Errorf("only the CA without a CRL may be named: %s", r.warnings()[0])
	}
}

// A certificate in ca.crt that cannot issue (CA:FALSE) is not asked for a CRL: silent.
func TestCRLCAMatch_NonCASilent(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	leaf := makeCert(t, "just a leaf", ca, false, false)
	wantSilent(t, runCRLCheck(t, cat(ca.pem(), leaf.pem()), ca.crl(t), ""))
}

// Whatever goes wrong inside the check is "cannot tell": an openssl that fails, or that prints rubbish, changes neither the output nor
// the exit status of the script under set -e.
func TestCRLCAMatch_BrokenOpensslSilent(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)
	for name, body := range map[string]string{
		"fails":   "#!/bin/sh\nexit 1\n",
		"rubbish": "#!/bin/sh\necho 'verify failure'\necho 'Error getting CRL issuer certificate'\nexit 3\n",
		"killed":  "#!/bin/sh\nkill -9 $$\n",
	} {
		t.Run(name, func(t *testing.T) {
			stub := t.TempDir()
			if err := os.WriteFile(filepath.Join(stub, "openssl"), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
			wantSilent(t, runCRLCheck(t, ca.pem(), other.crl(t), stub))
		})
	}
}

// The call is where it must be in configure.sh: after the slave's refusal of a missing crl.pem and after the master's gen-crl (so a
// slave has waited for its first sync, and a master has made its CRL, before the check looks), with the tracing off around the call and
// back on after it, and with the call unable to stop the script.
func TestCRLCAMatch_CallSite(t *testing.T) {
	s := readSetup(t, "configure.sh")
	idx := func(sub string) int {
		t.Helper()
		if n := strings.Count(s, sub); n != 1 {
			t.Fatalf("want exactly one %q in configure.sh, found %d", sub, n)
		}
		return strings.Index(s, sub)
	}
	refusal := idx(`ERROR: slave without pki/crl.pem`)
	genCRL := idx("  easyrsa gen-crl\n")
	begin, end := idx(crlCheckBegin), idx(crlCheckEnd)
	if !(refusal < begin && genCRL < begin && begin < end) {
		t.Fatalf("the check must come after the slave's refusal (%d) and the master's gen-crl (%d): block at %d..%d", refusal, genCRL, begin, end)
	}
	block := s[begin:end]
	call := "{ set +x; } 2>/dev/null\ncrl_ca_match_check \"${EASY_RSA_LOC}/pki\" || true\nset -x\n"
	if !strings.Contains(block, call) {
		t.Errorf("the call must switch tracing off, never stop the script (|| true) and switch tracing on again, as:\n%s", call)
	}
	// the refusal of a slave without a CRL is untouched
	if !strings.Contains(s, "  if [ ! -s \"${EASY_RSA_LOC}/pki/crl.pem\" ]; then\n    echo \"ERROR: slave without pki/crl.pem") {
		t.Error("the slave's refusal of a missing crl.pem was changed")
	}
	// a warning only: the block has no exit and no refusal
	if strings.Contains(block, "exit 1") || strings.Contains(block, "ERROR:") {
		t.Error("the check must only warn: no exit 1 and no ERROR in its block")
	}
}
