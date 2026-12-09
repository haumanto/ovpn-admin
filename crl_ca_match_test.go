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

// crlRun is what the real block printed, how it ended and how long the caller waited for it.
type crlRun struct {
	stdout, stderr string
	code           int
	elapsed        time.Duration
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
	// cmd.Run returns only when the process has ended AND every holder of its stdout/stderr has closed them, so a stalled child that
	// the check left behind would show up in the elapsed time as well.
	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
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
	return crlRun{so.String(), se.String(), code, elapsed}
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

// ca.crt with a chain: the root and the intermediate that issues the clients. EVERY certificate that can issue needs a CRL of its own key,
// the root too, although the intermediate is under it in the file (the root may sign clients itself, and without its CRL the revocation of
// the issuing certificate is not checked): both CRLs, silent; the CRL of the intermediate alone warns, naming the root; the CRL of the
// root alone warns, naming the intermediate.
func TestCRLCAMatch_ChainEveryCAWantsItsCRL(t *testing.T) {
	root := makeCert(t, "Root CA", nil, true, false)
	inter := makeCert(t, "Issuing CA", root, true, false)
	bundle := cat(root.pem(), inter.pem())
	wantSilent(t, runCRLCheck(t, bundle, cat(root.crl(t), inter.crl(t)), ""))
	r := runCRLCheck(t, bundle, inter.crl(t), "")
	wantWarned(t, r, "Root CA")
	if strings.Contains(r.warnings()[0], "CN=Issuing CA") || strings.Contains(r.warnings()[0], "CN = Issuing CA") {
		t.Errorf("only the root has no CRL, the intermediate must not be named: %s", r.warnings()[0])
	}
	r = runCRLCheck(t, bundle, root.crl(t), "")
	wantWarned(t, r, "Issuing CA")
	if strings.Contains(r.warnings()[0], "CN=Root CA") || strings.Contains(r.warnings()[0], "CN = Root CA") {
		t.Errorf("only the intermediate has no CRL, the root must not be named: %s", r.warnings()[0])
	}
}

// The migration bundle of the verifier: the root, the intermediate that issues the clients now, and the old self-signed CA, all three
// CRLs: silent. The same bundle with only the root's CRL missing: warned, naming the root and no other CA (the root signed legacy clients
// directly and later signed the intermediate; openssl verify -crl_check says "unable to get certificate CRL" for such a client).
// Red on 1849d85, which skipped the root because the intermediate is under it.
func TestCRLCAMatch_MigrationBundleMissingRootCRL(t *testing.T) {
	root := makeCert(t, "QA Root", nil, true, false)
	inter := makeCert(t, "QA Issuing", root, true, false)
	old := makeCert(t, "QA Old Self-signed", nil, true, true)
	bundle := cat(root.pem(), inter.pem(), old.pem())
	wantSilent(t, runCRLCheck(t, bundle, cat(root.crl(t), inter.crl(t), old.crl(t)), ""))
	r := runCRLCheck(t, bundle, cat(inter.crl(t), old.crl(t)), "")
	wantWarned(t, r, "QA Root")
	for _, other := range []string{"QA Issuing", "QA Old Self-signed"} {
		if strings.Contains(r.warnings()[0], other) {
			t.Errorf("only the root has no CRL, %q must not be named: %s", other, r.warnings()[0])
		}
	}
	// the warning says what the operator loses, in that one line
	if !strings.Contains(r.warnings()[0], "cannot be revoked") {
		t.Errorf("the warning must say that the clients of that CA cannot be revoked: %s", r.warnings()[0])
	}
}

// No other certificate of ca.crt is evidence about a CA: a CA that has no CRL of its own key is reported whatever else the file holds.
// A CA:FALSE leaf issued by the root, a block that does not parse, and a certificate that
// carries the root's name as its issuer but was signed by another key must each change no verdict. Red on 1849d85, which took any
// certificate whose issuer NAME is the root's for a child of the root and then skipped the root.
func TestCRLCAMatch_OtherCertificatesDoNotHideAnIssuer(t *testing.T) {
	root := makeCert(t, "Easy-RSA CA", nil, true, false)
	unrelated := makeCert(t, "Some Other CA", nil, true, false)
	leaf := makeCert(t, "just a leaf", root, false, false)
	// same name as the root, other key; a CA certificate issued under that impostor carries the root's NAME as its issuer
	impostor := makeCert(t, "Easy-RSA CA", nil, true, true)
	underImpostor := makeCert(t, "Issued under the impostor", impostor, true, false)
	garbage := []byte("-----BEGIN CERTIFICATE-----\nnot base64 at all !!!\n-----END CERTIFICATE-----\n")
	for name, bundle := range map[string][]byte{
		"alone":               root.pem(),
		"ca-false-leaf":       cat(root.pem(), leaf.pem()),
		"leaf-first":          cat(leaf.pem(), root.pem()),
		"unparseable-block":   cat(root.pem(), garbage),
		"same-name-other-key": cat(root.pem(), underImpostor.pem()),
	} {
		t.Run(name, func(t *testing.T) {
			crls := unrelated.crl(t)
			if name == "same-name-other-key" {
				crls = cat(crls, underImpostor.crl(t)) // the CA that really sits in the file has its CRL; the root has none
			}
			r := runCRLCheck(t, bundle, crls, "")
			wantWarned(t, r, "Easy-RSA CA")
			if strings.Contains(r.warnings()[0], "just a leaf") || strings.Contains(r.warnings()[0], "Issued under the impostor") {
				t.Errorf("only the root is named: %s", r.warnings()[0])
			}
		})
	}
	// and with the root's own CRL, the same bundles stay silent (the leaf and the others do not ask for a CRL of their own)
	for name, bundle := range map[string][]byte{
		"ca-false-leaf":     cat(root.pem(), leaf.pem()),
		"unparseable-block": cat(root.pem(), garbage),
	} {
		t.Run(name+"-with-its-crl", func(t *testing.T) { wantSilent(t, runCRLCheck(t, bundle, root.crl(t), "")) })
	}
}

const (
	crlCheckLimit  = 5 * time.Second // the wall-clock limit of the whole probe in configure.sh
	crlCheckMargin = 2 * time.Second // what the caller may wait beyond the limit: the kill, the cleanup and a loaded host
	crlStall       = "30"            // seconds a stalled openssl sleeps: far beyond limit + margin, so that a missing bound shows
)

// An openssl that stalls must not hold the start for longer than the limit of the WHOLE probe plus the margin, and the check then says
// nothing (it cannot tell) and the script goes on with exit 0. The fixture is a mismatch that WOULD warn if openssl answered, so the
// silence comes from the timeout. Three stalls: a wrapper script whose "sleep" child is not the process that was started (the case that a
// kill of the direct child alone does not end: the orphan keeps the descriptors open, and Run waits for them), an exec'd sleep, and one
// stall in the middle of a probe whose later calls would work (the verifier's shim). The measured times are logged.
func TestCRLCAMatch_StallIsBoundedAndSilent(t *testing.T) {
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)

	healthy := runCRLCheck(t, ca.pem(), other.crl(t), "")
	wantWarned(t, healthy, "Easy-RSA CA")
	t.Logf("healthy case (a warning, no stall): caller waited %v", healthy.elapsed)

	for name, body := range map[string]string{
		"wrapper-script":  "#!/bin/sh\ntouch \"$0.hit\"\nsleep " + crlStall + "\n",
		"exec-sleep":      "#!/bin/sh\ntouch \"$0.hit\"\nexec sleep " + crlStall + "\n",
		"first-call-only": "#!/bin/sh\nif [ ! -e \"$0.hit\" ]; then touch \"$0.hit\"; sleep " + crlStall + "; fi\nexec " + realOpenssl + " \"$@\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			stub := t.TempDir()
			if err := os.WriteFile(filepath.Join(stub, "openssl"), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
			r := runCRLCheck(t, ca.pem(), other.crl(t), stub)
			t.Logf("stall case %s: caller waited %v (limit %v, margin allowed %v)", name, r.elapsed, crlCheckLimit, crlCheckMargin)
			if _, err := os.Stat(filepath.Join(stub, "openssl.hit")); err != nil {
				t.Fatalf("the shim was never called, the stall was not exercised: %v", err)
			}
			wantSilent(t, r)
			if r.elapsed > crlCheckLimit+crlCheckMargin {
				t.Errorf("the caller waited %v for a stalled openssl, want at most %v (limit %v + margin %v)", r.elapsed, crlCheckLimit+crlCheckMargin, crlCheckLimit, crlCheckMargin)
			}
			if r.elapsed < crlCheckLimit-100*time.Millisecond {
				t.Errorf("the caller waited only %v: the stall ended before the limit of %v, so the bound was not exercised", r.elapsed, crlCheckLimit)
			}
		})
	}
}

// How big a bundle the 5-second limit covers. The check costs about 6 openssl calls per certificate and one more per certificate and CRL
// tried, so its time grows with the product of the two; 50 certificates is the largest bundle that is checked at all. A bundle of N CAs
// with N-1 CRLs (the last CA has none, so a finished check WARNS and a timed-out one is silent) is run for several N, and the time and
// the outcome are LOGGED: they are the measurement on which the limit rests, and they differ per host and image. Asserted: for any N the
// caller waits no more than limit + margin, the script goes on with exit 0 and at most one line is printed; and for the realistic size
// (N=3: root, issuing CA, old CA) the check finishes in time and warns.
func TestCRLCAMatch_BundleSizeAgainstTheLimit(t *testing.T) {
	var cas []*testCA
	for i := 0; i < 50; i++ {
		cas = append(cas, makeCert(t, "Bundle CA "+string(rune('A'+i/26))+string(rune('a'+i%26)), nil, true, false))
	}
	for _, n := range []int{3, 10, 20, 50} {
		var bundle, crls []byte
		for i, c := range cas[:n] {
			bundle = cat(bundle, c.pem())
			if i != n-1 {
				crls = cat(crls, c.crl(t))
			}
		}
		r := runCRLCheck(t, bundle, crls, "")
		outcome := "finished: warned"
		if len(r.warnings()) == 0 {
			outcome = "TIMED OUT: silent"
		}
		t.Logf("bundle of %d CAs, %d CRLs: caller waited %v (limit %v): %s", n, n-1, r.elapsed, crlCheckLimit, outcome)
		if r.code != 0 || r.stdout != "REACHED\n" || len(r.warnings()) > 1 {
			t.Errorf("n=%d: exit %d, stdout %q, %d warnings; stderr:\n%s", n, r.code, r.stdout, len(r.warnings()), r.stderr)
		}
		if r.elapsed > crlCheckLimit+crlCheckMargin {
			t.Errorf("n=%d: the caller waited %v, want at most %v", n, r.elapsed, crlCheckLimit+crlCheckMargin)
		}
		if n == 3 {
			wantWarned(t, r, cas[2].cert.Subject.CommonName)
		}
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
