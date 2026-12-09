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
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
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
	// the line of a check that ran out of time: the same shape as the warning, so that silence keeps meaning "checked, nothing to report"
	crlTimeoutPrefix = "WARNING: the CRL/CA check did not finish within "
	// The timeout line, the whole of it, byte for byte, for a limit of %d seconds (N6 of the re-check of ec3d037: the line ends with
	// " Starting anyway.", which the card that asked for it had left out; the line as it ships is the contract, and this is it). One
	// line, no CA named, no trailing space, no newline inside; the newline that ends it is the one of the echo.
	crlTimeoutLineFmt = "WARNING: the CRL/CA check did not finish within %d seconds, so whether pki/crl.pem covers the CAs in pki/ca.crt is unknown. Starting anyway."
)

// crlTimeoutLine is the timeout line for a limit of secs seconds.
func crlTimeoutLine(secs int) string { return fmt.Sprintf(crlTimeoutLineFmt, secs) }

var crlLimitRe = regexp.MustCompile(`(?m)^crl_ca_match_limit=(\d+)`)

// crlOldTimer is the timer of 809a6d3, whose limit is inline.
const crlOldTimer = "( sleep 5; kill"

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
	dir            string // the directory of the run: its pki/ and, as TMPDIR, whatever the check left in its temporary directory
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

// timeoutLines returns the stderr lines of a check that ran out of time.
func (r crlRun) timeoutLines() []string {
	var w []string
	for _, l := range strings.Split(r.stderr, "\n") {
		if strings.HasPrefix(l, crlTimeoutPrefix) {
			w = append(w, l)
		}
	}
	return w
}

// wantTimedOut asserts that the check said it did not finish, in exactly one line of the shape of the warning that names the limit (secs),
// and that nothing else changed: exit 0, the script went on, no warning about a CA (the check did not decide), nothing else printed, no
// key material.
func wantTimedOut(t *testing.T, r crlRun, secs int) {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("a timeout must not change the exit status: got %d, want 0; stderr:\n%s", r.code, r.stderr)
	}
	if r.stdout != "REACHED\n" {
		t.Fatalf("the script must go on after a timeout: stdout = %q", r.stdout)
	}
	w := r.timeoutLines()
	if len(w) != 1 {
		t.Fatalf("want exactly one line with the prefix %q, got %d; stderr:\n%s", crlTimeoutPrefix, len(w), r.stderr)
	}
	// byte for byte, suffix included (the prefix and the substrings of the earlier version of this check let the suffix drift)
	if w[0] != crlTimeoutLine(secs) {
		t.Errorf("the timeout line is not the pinned literal:\n got  %q\n want %q", w[0], crlTimeoutLine(secs))
	}
	if len(r.warnings()) != 0 {
		t.Errorf("a check that did not finish must not name a CA: %v", r.warnings())
	}
	for _, l := range strings.Split(strings.TrimSpace(r.stderr), "\n") {
		if l != w[0] && l != "+ echo REACHED" {
			t.Errorf("unexpected stderr line besides the timeout line: %q", l)
		}
	}
	if strings.Contains(r.stderr, "BEGIN") || strings.Contains(r.stderr, "PRIVATE") {
		t.Errorf("the line must not print key or certificate material:\n%s", r.stderr)
	}
}

// realCRLLimit is the limit that configure.sh declares (crl_ca_match_limit=N, seconds), read from its text. The older text (809a6d3) has
// its 5 seconds inline, in the timer; that one counts as declared too, so that the rows can run against it and show red there.
func realCRLLimit(t *testing.T) int {
	t.Helper()
	block := scriptLines(t, filepath.Join("setup", "configure.sh"), crlCheckBegin, crlCheckEnd)
	m := crlLimitRe.FindAllStringSubmatch(block, -1)
	if len(m) == 0 && strings.Count(block, crlOldTimer) == 1 {
		return 5
	}
	if len(m) != 1 {
		t.Fatalf("want exactly one crl_ca_match_limit=N line in the block of configure.sh, found %d", len(m))
	}
	n, err := strconv.Atoi(m[0][1])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// crlOpts: limit > 0 runs the real block with ONLY that one number changed (the declared limit), so that a stall row need not wait for
// the real limit; the row fails if the declared limit is not there to be changed. keepTmp: the row itself stops rm from working, so
// the leftover check does not apply.
type crlOpts struct {
	pathPrefix string
	limit      int
	keepTmp    bool
}

// runCRLCheck puts caPEM and crlPEM (nil: no such file) into a fresh <dir>/pki and runs the real block of configure.sh against it, in
// bash under "set -ex" as the script runs, then echoes REACHED. pathPrefix (may be empty) goes in front of PATH.
func runCRLCheck(t *testing.T, caPEM, crlPEM []byte, pathPrefix string) crlRun {
	t.Helper()
	return runCRLCheckOpts(t, caPEM, crlPEM, crlOpts{pathPrefix: pathPrefix})
}

func runCRLCheckOpts(t *testing.T, caPEM, crlPEM []byte, o crlOpts) crlRun {
	t.Helper()
	pathPrefix := o.pathPrefix
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed here")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not installed here: the check is run for real, never faked")
	}
	block := scriptLines(t, filepath.Join("setup", "configure.sh"), crlCheckBegin, crlCheckEnd)
	if o.limit > 0 {
		switch {
		case len(crlLimitRe.FindAllString(block, -1)) == 1:
			block = crlLimitRe.ReplaceAllString(block, "crl_ca_match_limit="+strconv.Itoa(o.limit))
		case strings.Count(block, crlOldTimer) == 1:
			// the text of 809a6d3 has its 5 seconds inline: the rows can run against it too (to show them red), with that one number changed
			block = strings.Replace(block, crlOldTimer, "( sleep "+strconv.Itoa(o.limit)+"; kill", 1)
		default:
			t.Fatalf("the block declares no limit (crl_ca_match_limit=N at the start of a line), so the limit cannot be shortened here")
		}
	}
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
	left3, _ := filepath.Glob(filepath.Join(dir, "crl-ca-check.*"))
	if n := len(left) + len(left2) + len(left3); n != 0 && !o.keepTmp {
		t.Errorf("the check left temporary files behind: %v %v %v", left, left2, left3)
	}
	return crlRun{so.String(), se.String(), code, elapsed, dir}
}

// strays lists the processes that run "sleep <marker>" (the shims of the stall rows sleep for a number that no other process uses).
// Polled for up to a second: a killed process needs a moment to be gone.
func strays(marker string) []string {
	needle := "sleep " + marker
	var found []string
	for try := 0; try < 10; try++ {
		found = found[:0]
		files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			if cmd := strings.ReplaceAll(string(b), "\x00", " "); strings.Contains(cmd, needle) {
				found = append(found, filepath.Base(filepath.Dir(f))+": "+cmd)
			}
		}
		if len(found) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return found
}

// newMarker is the argument of the "sleep" of a shim, secs.<six digits>, that no other process on the host uses.
func newMarker(secs int) string {
	return fmt.Sprintf("%d.%06d", secs, time.Now().UnixNano()%1000000)
}

// killStrays ends what a row found alive, so that a failing row does not leave sleeps behind.
func killStrays(marker string) {
	needle := "sleep " + marker
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.Contains(strings.ReplaceAll(string(b), "\x00", " "), needle) {
			if pid, err := strconv.Atoi(filepath.Base(filepath.Dir(f))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}
}

// wantNoStrays asserts that nothing marked is alive.
func wantNoStrays(t *testing.T, marker string) {
	t.Helper()
	if _, err := os.Stat("/proc/self/cmdline"); err != nil {
		t.Skip("no /proc here: survivors cannot be listed")
	}
	if s := strays(marker); len(s) != 0 {
		killStrays(marker)
		t.Errorf("processes of the shim are still alive after the check ended: %v", s)
	}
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
	crlTestLimit   = 5               // seconds: the limit of the stall rows, shortened from the real one (only that one number of the block changes)
	crlCheckMargin = 2 * time.Second // what the caller may wait beyond the limit: the kill, the cleanup and a loaded host
	crlWantLimit   = 20              // the least the declared limit may be: three times the 6 s that ten CAs took at 30 busy loops (t_a78dceb6)
)

// stubOpenssl writes an "openssl" (or any other tool) shim into a fresh directory and returns the directory, to go in front of PATH.
func stubTool(t *testing.T, name, body string) string {
	t.Helper()
	stub := t.TempDir()
	if err := os.WriteFile(filepath.Join(stub, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return stub
}

// The limit is declared once, in the block, and is wide: what the check costs on a busy host was measured (t_a78dceb6: the realistic
// bundle of three CAs 1.3 s and ten CAs 6.0 s at 30 busy loops in the container of the product image, 3.2 s and 9.5 s at 60), and the
// limit keeps a wide margin over that. A limit that is too small makes a busy host lose the warning (the fault of 809a6d3).
func TestCRLCAMatch_LimitIsDeclaredAndWide(t *testing.T) {
	if n := realCRLLimit(t); n < crlWantLimit {
		t.Errorf("crl_ca_match_limit=%d, want at least %d seconds", n, crlWantLimit)
	}
}

// An openssl that stalls must not hold the start for longer than the limit of the WHOLE check plus the margin, and the check then SAYS
// so (one line, the shape of the warning: silence must keep meaning "checked, nothing to report"), exits 0, lets the script go on and
// leaves no process of the stall behind. The fixture is a mismatch that WOULD warn if openssl answered, so the line comes from the
// timeout. Three stalls: a wrapper script whose "sleep" child is not the process that was started (the case that a kill of the direct
// child alone does not end: the orphan keeps the descriptors open, and Run waits for them), an exec'd sleep, and one stall in the
// middle of a check whose later calls would work (the verifier's shim). The limit is shortened to crlTestLimit for these rows; the row
// at the real limit is TestCRLCAMatch_TimeoutAtTheRealLimit. The measured times are logged.
func TestCRLCAMatch_StallIsBoundedAndSaysSo(t *testing.T) {
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)

	healthy := runCRLCheck(t, ca.pem(), other.crl(t), "")
	wantWarned(t, healthy, "Easy-RSA CA")
	if len(healthy.timeoutLines()) != 0 {
		t.Errorf("a check that finished must not say that it did not: %v", healthy.timeoutLines())
	}
	t.Logf("healthy case (a warning, no stall): caller waited %v", healthy.elapsed)

	for name, body := range map[string]string{
		"wrapper-script":  "#!/bin/sh\ntouch \"$0.hit\"\nsleep %s\n",
		"exec-sleep":      "#!/bin/sh\ntouch \"$0.hit\"\nexec sleep %s\n",
		"first-call-only": "#!/bin/sh\nif [ ! -e \"$0.hit\" ]; then touch \"$0.hit\"; sleep %s; fi\nexec " + realOpenssl + " \"$@\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			marker := newMarker(30)
			stub := stubTool(t, "openssl", fmt.Sprintf(body, marker))
			r := runCRLCheckOpts(t, ca.pem(), other.crl(t), crlOpts{pathPrefix: stub, limit: crlTestLimit})
			limit := time.Duration(crlTestLimit) * time.Second
			t.Logf("stall case %s: caller waited %v (limit %v, margin allowed %v)", name, r.elapsed, limit, crlCheckMargin)
			if _, err := os.Stat(filepath.Join(stub, "openssl.hit")); err != nil {
				t.Fatalf("the shim was never called, the stall was not exercised: %v", err)
			}
			wantTimedOut(t, r, crlTestLimit)
			if r.elapsed > limit+crlCheckMargin {
				t.Errorf("the caller waited %v for a stalled openssl, want at most %v (limit %v + margin %v)", r.elapsed, limit+crlCheckMargin, limit, crlCheckMargin)
			}
			if r.elapsed < limit-100*time.Millisecond {
				t.Errorf("the caller waited only %v: the stall ended before the limit of %v, so the bound was not exercised", r.elapsed, limit)
			}
			wantNoStrays(t, marker)
		})
	}
}

// The line says the limit that was in force, whatever it is, and it is the ONLY thing printed: one line, no warning about a CA. A check
// that finishes afterwards, with the same fixture and a working openssl, prints the warning and no timeout line.
func TestCRLCAMatch_TimeoutSaysSo(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)
	marker := newMarker(30)
	stub := stubTool(t, "openssl", "#!/bin/sh\nexec sleep "+marker+"\n")
	r := runCRLCheckOpts(t, ca.pem(), other.crl(t), crlOpts{pathPrefix: stub, limit: 3})
	t.Logf("limit 3 s, every openssl call stalls: caller waited %v; line: %s", r.elapsed, strings.Join(r.timeoutLines(), " | "))
	wantTimedOut(t, r, 3)
	if r.elapsed > 3*time.Second+crlCheckMargin {
		t.Errorf("the caller waited %v, want at most %v", r.elapsed, 3*time.Second+crlCheckMargin)
	}
	wantNoStrays(t, marker)
	// and a check that decides is not a timeout
	r = runCRLCheckOpts(t, ca.pem(), other.crl(t), crlOpts{limit: 3})
	wantWarned(t, r, "Easy-RSA CA")
	if len(r.timeoutLines()) != 0 {
		t.Errorf("a check that finished printed the timeout line: %v", r.timeoutLines())
	}
	r = runCRLCheckOpts(t, ca.pem(), ca.crl(t), crlOpts{limit: 3})
	wantSilent(t, r)
}

// The same at the REAL limit of configure.sh, unchanged: the constant that ships is the one that is exercised, one stall.
func TestCRLCAMatch_TimeoutAtTheRealLimit(t *testing.T) {
	secs := realCRLLimit(t)
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)
	marker := newMarker(300)
	stub := stubTool(t, "openssl", "#!/bin/sh\nsleep "+marker+"\n")
	r := runCRLCheck(t, ca.pem(), other.crl(t), stub)
	limit := time.Duration(secs) * time.Second
	t.Logf("real limit %v: caller waited %v (margin allowed %v)", limit, r.elapsed, crlCheckMargin)
	wantTimedOut(t, r, secs)
	if r.elapsed > limit+crlCheckMargin || r.elapsed < limit-100*time.Millisecond {
		t.Errorf("the caller waited %v, want %v to %v", r.elapsed, limit, limit+crlCheckMargin)
	}
	wantNoStrays(t, marker)
}

// The temporary directory is inside the bound of the job, not outside it: a mktemp that stalls, and an rm that stalls (the cleanup inside
// the check, and the one after a timeout, which is itself given a recovery grace of a second at most), end in the timeout line within
// the limit plus that second and the margin, with no process of the stall left. The bound is therefore the limit + the grace, not the
// limit alone (N9 of the re-check of ec3d037: 31.1 s for the 30 s limit), and the cleanup is best effort: after a stalled rm one
// temporary directory stays behind. Both are held below, as the block comment states them. 809a6d3 made the temporary directory in the
// caller, outside its bound: a stalled mktemp held the start for as long as it stalled.
func TestCRLCAMatch_TempDirIsInsideTheBound(t *testing.T) {
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Skip("mktemp is not installed here")
	}
	const limit = 3
	for name, tc := range map[string]struct {
		tool, body string
		keepTmp    bool
	}{
		"mktemp": {"mktemp", "#!/bin/sh\nsleep %s\nexec " + realMktemp + " \"$@\"\n", false},
		"rm":     {"rm", "#!/bin/sh\nsleep %s\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			marker := newMarker(20)
			stub := stubTool(t, tc.tool, fmt.Sprintf(tc.body, marker))
			r := runCRLCheckOpts(t, ca.pem(), other.crl(t), crlOpts{pathPrefix: stub, limit: limit, keepTmp: tc.keepTmp})
			t.Logf("%s stalls 20 s, limit %d s: caller waited %v", name, limit, r.elapsed)
			wantTimedOut(t, r, limit)
			if max := time.Duration(limit)*time.Second + time.Second + crlCheckMargin; r.elapsed > max {
				t.Errorf("the caller waited %v, want at most %v: the temporary directory is outside the bound", r.elapsed, max)
			}
			wantNoStrays(t, marker)
			// What the block comment says about the cleanup (N9): it is best effort. The bound is the limit PLUS a recovery grace of up to
			// a second for the removal after a timeout, and an rm that stalls leaves its directory behind: one per run, in TMPDIR.
			left, _ := filepath.Glob(filepath.Join(r.dir, "crl-ca-check.*"))
			if tc.keepTmp {
				if r.elapsed < time.Duration(limit)*time.Second+900*time.Millisecond {
					t.Errorf("the caller waited only %v: the recovery grace of a second after the limit of %d s was not spent", r.elapsed, limit)
				}
				if len(left) != 1 {
					t.Errorf("a stalled rm must leave exactly one temporary directory behind (the documented limit), found %v", left)
				}
			} else if len(left) != 0 {
				t.Errorf("a stalled mktemp made no directory, found %v", left)
			}
		})
	}
}

// A child that the check's own tools leave behind does not outlive the check, on the healthy path too (809a6d3 killed the group only
// when the timer fired: seven sleeps stayed in the re-check). The shim answers for real and leaves a sleeping child with every
// descriptor but 9 closed. The one limit that stays: a child that calls setsid is in another group and escapes (inherent, written in
// the block comment); the row pins that, so that the comment and the behaviour cannot drift apart.
func TestCRLCAMatch_ChildLeftBehindDoesNotSurvive(t *testing.T) {
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	ca := makeCert(t, "Easy-RSA CA", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)
	t.Run("same-group", func(t *testing.T) {
		marker := newMarker(30)
		stub := stubTool(t, "openssl", "#!/bin/sh\nsleep "+marker+" </dev/null >/dev/null 2>&1 &\nexec "+realOpenssl+" \"$@\"\n")
		r := runCRLCheck(t, ca.pem(), other.crl(t), stub)
		wantWarned(t, r, "Easy-RSA CA")
		t.Logf("a child left behind by every call: caller waited %v", r.elapsed)
		// a child that is left alive holds descriptor 9 (the real stderr of the script) and so holds whoever reads it: Run, here
		if r.elapsed > 10*time.Second {
			t.Errorf("the caller waited %v: a child that the check left behind was still alive and held the descriptors", r.elapsed)
		}
		wantNoStrays(t, marker)
	})
	t.Run("setsid-escapes", func(t *testing.T) {
		if _, err := exec.LookPath("setsid"); err != nil {
			t.Skip("setsid is not installed here")
		}
		// the child is in a session of its own, so the group kill does not reach it; it keeps descriptor 9 (the real stderr of the script),
		// so the caller's Run waits for the 2 seconds; it then leaves a file, which a killed child could not
		stub := stubTool(t, "openssl", "#!/bin/sh\nsetsid sh -c 'sleep 2; : > \"$1\"' x \"$0.escaped\" </dev/null >/dev/null &\nexec "+realOpenssl+" \"$@\"\n")
		r := runCRLCheck(t, ca.pem(), other.crl(t), stub)
		wantWarned(t, r, "Easy-RSA CA")
		t.Logf("a child in a new session: caller waited %v (the descriptor it holds)", r.elapsed)
		if _, err := os.Stat(filepath.Join(stub, "openssl.escaped")); err != nil {
			t.Errorf("no child escaped the group kill any more: the limit written in the block comment (1) is out of date (%v)", err)
		}
	})
	// N7 of the re-check of ec3d037: the block comment said "one stray process per run at most". What escapes is one process per helper
	// call that leaves one: here every openssl call leaves a child in a session of its own (descriptor 9 closed, so that nothing waits for
	// it); in this fixture as many of them are alive after a clean check as the check made calls: 3 for a single CA (one x509, one crl, one
	// crl -CAfile), 9 for a clean bundle of three CAs. That is an observation, not a cap: see the two-per-call row.
	// Nothing bounds what one call spawns: a helper that leaves two children per call leaves two per call (6 after the 3 calls of a single CA).
	t.Run("setsid-escapes-two-per-call-1-CA", func(t *testing.T) {
		if _, err := exec.LookPath("setsid"); err != nil {
			t.Skip("setsid is not installed here")
		}
		c := makeCert(t, "Stray CA 0", nil, true, false)
		marker := newMarker(30)
		child := "setsid sleep " + marker + " </dev/null >/dev/null 2>&1 9>&- &\n"
		stub := stubTool(t, "openssl", "#!/bin/sh\nprintf x >> \"$0.calls\"\n"+child+child+"exec "+realOpenssl+" \"$@\"\n")
		r := runCRLCheck(t, c.pem(), c.crl(t), stub)
		wantSilent(t, r)
		b, _ := os.ReadFile(filepath.Join(stub, "openssl.calls"))
		alive := strays(marker)
		killStrays(marker)
		t.Logf("1 CA: %d openssl calls, %d stray processes alive after the check", len(b), len(alive))
		if len(b) != 3 || len(alive) != 6 {
			t.Errorf("1 CA: %d calls and %d strays, want 3 calls and 6 strays (two per call)", len(b), len(alive))
		}
	})
	for _, n := range []int{1, 3} {
		t.Run(fmt.Sprintf("setsid-escapes-one-per-call-%d-CAs", n), func(t *testing.T) {
			if _, err := exec.LookPath("setsid"); err != nil {
				t.Skip("setsid is not installed here")
			}
			var bundle, crls []byte
			for i := 0; i < n; i++ {
				c := makeCert(t, fmt.Sprintf("Stray CA %d", i), nil, true, false)
				bundle, crls = cat(bundle, c.pem()), cat(crls, c.crl(t))
			}
			marker := newMarker(30)
			stub := stubTool(t, "openssl", "#!/bin/sh\nprintf x >> \"$0.calls\"\nsetsid sleep "+marker+" </dev/null >/dev/null 2>&1 9>&- &\nexec "+realOpenssl+" \"$@\"\n")
			r := runCRLCheck(t, bundle, crls, stub)
			wantSilent(t, r)
			b, _ := os.ReadFile(filepath.Join(stub, "openssl.calls"))
			alive := strays(marker)
			killStrays(marker)
			t.Logf("%d CAs: %d openssl calls, %d stray processes alive after the check", n, len(b), len(alive))
			if len(b) != 3*n || len(alive) != len(b) {
				t.Errorf("%d CAs: %d calls and %d strays, want %d calls and as many strays (one per call, not one per run)", n, len(b), len(alive), 3*n)
			}
		})
	}
}

// N6: the timeout line is one literal, and it is written down twice in the block, both pinned here: in the code (with the limit as
// ${crl_ca_match_limit}), exactly once, and in the comment beside it (for the real limit), so that the comment cannot drift from the
// line. The runtime side of the same literal is wantTimedOut, which compares the whole line byte for byte.
func TestCRLCAMatch_TimeoutLineLiteralIsPinned(t *testing.T) {
	block := scriptLines(t, filepath.Join("setup", "configure.sh"), crlCheckBegin, crlCheckEnd)
	code := `echo "` + strings.Replace(crlTimeoutLine(0), "within 0 seconds", "within ${crl_ca_match_limit} seconds", 1) + `" >&9`
	if n := strings.Count(block, code); n != 1 {
		t.Errorf("want the timeout line in the code exactly once, as:\n%s\nfound %d", code, n)
	}
	if n := strings.Count(block, "did not finish within"); n < 2 {
		t.Errorf("the block has no other mention of the timeout line (the comment beside the echo states it in full): %d", n)
	}
	if want := "# " + crlTimeoutLine(realCRLLimit(t)); !strings.Contains(block, want) {
		t.Errorf("the comment beside the echo must state the whole line for the real limit, as:\n%s", want)
	}
}

// countingOpenssl is an "openssl" that counts its calls (one byte per call in <dir>/openssl.calls) and then is the real one.
func countingOpenssl(t *testing.T) (stub string, calls func() int) {
	t.Helper()
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	stub = stubTool(t, "openssl", "#!/bin/sh\nprintf x >> \"$0.calls\"\nexec "+realOpenssl+" \"$@\"\n")
	return stub, func() int {
		fi, err := os.Stat(filepath.Join(stub, "openssl.calls"))
		if err != nil {
			return 0
		}
		return int(fi.Size())
	}
}

// The cost, counted, not timed (the time depends on the host; the number of processes does not): one openssl call per certificate, one
// per CRL, one per CA that can issue, and every CRL of the file once more for a CA that has none: at most 4 calls per CA for a bundle
// of N CAs with N CRLs (3N when complete) or N-1 (4N-3 with the root's CRL missing). 809a6d3 made 5 calls per certificate plus one per CRL
// and one per pair: 22 to 24 calls for three CAs, 113 to 115 for ten.
func TestCRLCAMatch_CostIsAboutOneCallPerCertificate(t *testing.T) {
	for _, n := range []int{3, 10} {
		var cas []*testCA
		for i := 0; i < n; i++ {
			cas = append(cas, makeCert(t, fmt.Sprintf("Cost CA %02d", i), nil, true, false))
		}
		var bundle, all, withoutFirst []byte
		for i, c := range cas {
			bundle = cat(bundle, c.pem())
			all = cat(all, c.crl(t))
			if i != 0 {
				withoutFirst = cat(withoutFirst, c.crl(t))
			}
		}
		for name, crls := range map[string][]byte{"complete": all, "first-crl-missing": withoutFirst} {
			stub, calls := countingOpenssl(t)
			r := runCRLCheck(t, bundle, crls, stub)
			t.Logf("%d CAs, %s: %d openssl calls (%.1f per certificate), caller waited %v", n, name, calls(), float64(calls())/float64(n), r.elapsed)
			if name == "complete" {
				wantSilent(t, r)
			} else {
				wantWarned(t, r, "Cost CA 00")
			}
			if n == 3 && calls() != 9 {
				t.Errorf("3 CAs, %s: %d openssl calls, want 9 (3 x509, then CRL reads and verifications)", name, calls())
			}
			if c := calls(); c == 0 || c > 4*n {
				t.Errorf("%d CAs, %s: %d openssl calls, want between 1 and %d (4 per certificate)", n, name, c, 4*n)
			}
		}
	}
}

// How many openssl calls of each kind the check makes, counted by the first argument (x509, crl).
func countingOpensslBy(t *testing.T) (stub string, calls func(sub string) int) {
	t.Helper()
	realOpenssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	stub = stubTool(t, "openssl", "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$0.calls\"\nexec "+realOpenssl+" \"$@\"\n")
	return stub, func(sub string) int {
		b, _ := os.ReadFile(filepath.Join(stub, "openssl.calls"))
		n := 0
		for _, l := range strings.Split(string(b), "\n") {
			if l == sub {
				n++
			}
		}
		return n
	}
}

// The second "openssl x509" (N8 of the re-check of ec3d037): the block comment said that one is made only for a version 1 certificate.
// It is made in two cases, and these rows hold both, and the normal case that the comment keeps: (1) the VERSION LOOKUP, for a
// self-issued certificate whose extensions print no "CA:" line (a version 1 certificate, and also a version 3 one without
// basicConstraints); (2) the RETRY WITHOUT EXTENSIONS after the first call failed, which a block that does not parse does too (a
// second time, both calls fail: two calls for a malformed block, three for a good block and a malformed one). Normal: one call per
// certificate (1 for a single CA, 3 for a bundle of three). Counted, as the cost rows are, never timed.
func TestCRLCAMatch_SecondX509CallIsVersionLookupOrRetry(t *testing.T) {
	ca := makeCert(t, "Count CA", nil, true, false)
	b := makeCert(t, "Count CA B", nil, true, false)
	c := makeCert(t, "Count CA C", nil, true, false)
	other := makeCert(t, "Some Other CA", nil, true, false)
	leaf := makeCert(t, "just a leaf", ca, false, false)
	// a version 3 self-issued certificate with no basicConstraints and no key usage
	key := newTestKey(t, false)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "V3 no BC"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	v3NoBC := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	garbage := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	for _, tc := range []struct {
		name   string
		bundle []byte
		crls   []byte
		want   int // calls of "openssl x509"
	}{
		{"one-ca", ca.pem(), ca.crl(t), 1},
		{"three-cas", cat(ca.pem(), b.pem(), c.pem()), cat(ca.crl(t), b.crl(t), c.crl(t)), 3},
		{"ca-and-a-leaf-signed-by-it", cat(ca.pem(), leaf.pem()), ca.crl(t), 2},
		{"v3-self-issued-without-basic-constraints", v3NoBC, other.crl(t), 2},
		{"malformed-block", garbage, other.crl(t), 2},
		{"one-ca-and-a-malformed-block", cat(ca.pem(), garbage), ca.crl(t), 3},
		{"two-malformed-blocks", cat(garbage, garbage), other.crl(t), 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub, calls := countingOpensslBy(t)
			r := runCRLCheck(t, tc.bundle, tc.crls, stub)
			t.Logf("%d x509 calls, %d crl calls", calls("x509"), calls("crl"))
			if r.code != 0 || r.stdout != "REACHED\n" || len(r.timeoutLines()) != 0 {
				t.Errorf("exit %d, stdout %q, timeout lines %v; stderr:\n%s", r.code, r.stdout, r.timeoutLines(), r.stderr)
			}
			if got := calls("x509"); got != tc.want {
				t.Errorf("%d openssl x509 calls, want %d", got, tc.want)
			}
		})
	}
	// a version 1 self-signed certificate (an old PKI): the second call reads its version. Made with the openssl of the host; one that
	// makes version 3 certificates whatever it is asked (OpenSSL 3.2 and later add key identifiers) cannot make this row.
	t.Run("v1-self-signed", func(t *testing.T) {
		dir := t.TempDir()
		run := func(args ...string) {
			t.Helper()
			if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
				t.Skipf("openssl %v: %v: %s", args, err, out)
			}
		}
		run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", filepath.Join(dir, "k.pem"))
		run("req", "-new", "-key", filepath.Join(dir, "k.pem"), "-subj", "/CN=V1 CA", "-out", filepath.Join(dir, "r.csr"))
		run("x509", "-req", "-in", filepath.Join(dir, "r.csr"), "-signkey", filepath.Join(dir, "k.pem"), "-days", "2", "-out", filepath.Join(dir, "c.pem"))
		v1, err := os.ReadFile(filepath.Join(dir, "c.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := exec.Command("openssl", "x509", "-in", filepath.Join(dir, "c.pem"), "-noout", "-text").Output(); !strings.Contains(string(out), "Version: 1 ") {
			t.Skip("this openssl does not make version 1 certificates")
		}
		stub, calls := countingOpensslBy(t)
		r := runCRLCheck(t, v1, other.crl(t), stub)
		t.Logf("%d x509 calls, %d crl calls", calls("x509"), calls("crl"))
		wantWarned(t, r, "V1 CA")
		if got := calls("x509"); got != 2 {
			t.Errorf("%d openssl x509 calls for a version 1 certificate, want 2", got)
		}
	})
	// both cases on one parseable version 1 certificate: the call with -ext is made to fail, so the retry without extensions and then the
	// version lookup follow: three calls on one certificate.
	t.Run("v1-self-signed-with-the-extension-call-failing", func(t *testing.T) {
		dir := t.TempDir()
		run := func(args ...string) {
			t.Helper()
			if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
				t.Skipf("openssl %v: %v: %s", args, err, out)
			}
		}
		run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", filepath.Join(dir, "k.pem"))
		run("req", "-new", "-key", filepath.Join(dir, "k.pem"), "-subj", "/CN=V1 CA", "-out", filepath.Join(dir, "r.csr"))
		run("x509", "-req", "-in", filepath.Join(dir, "r.csr"), "-signkey", filepath.Join(dir, "k.pem"), "-days", "2", "-out", filepath.Join(dir, "c.pem"))
		v1, err := os.ReadFile(filepath.Join(dir, "c.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := exec.Command("openssl", "x509", "-in", filepath.Join(dir, "c.pem"), "-noout", "-text").Output(); !strings.Contains(string(out), "Version: 1 ") {
			t.Skip("this openssl does not make version 1 certificates")
		}
		realOpenssl, err := exec.LookPath("openssl")
		if err != nil {
			t.Fatal(err)
		}
		stub := stubTool(t, "openssl", "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$0.calls\"\ncase \" $* \" in *\" -ext \"*) exit 1;; esac\nexec "+realOpenssl+" \"$@\"\n")
		r := runCRLCheck(t, v1, other.crl(t), stub)
		b, _ := os.ReadFile(filepath.Join(stub, "openssl.calls"))
		got := 0
		for _, l := range strings.Split(string(b), "\n") {
			if l == "x509" {
				got++
			}
		}
		t.Logf("%d x509 calls", got)
		wantWarned(t, r, "V1 CA")
		if got != 3 {
			t.Errorf("%d openssl x509 calls for a version 1 certificate whose first call fails, want 3", got)
		}
	})
}

// A ten-CA bundle must be DECIDED, not timed out: the root, four issuing CAs under it, five older self-signed CAs (two RSA). With every
// CRL: silent. With only the root's CRL missing: one warning, naming the root and no other CA. 809a6d3 timed out to silence here on
// the Go image when idle (5.05 s), and the measurement on the product image put the same limit at about 20 CAs. The calls are counted
// too (at most 4 per certificate), because the time of a host that is not busy can be just inside the old 5 seconds.
func TestCRLCAMatch_TenAuthoritiesAreDecided(t *testing.T) {
	root := makeCert(t, "Ten Root", nil, true, false)
	all := []*testCA{root}
	for i := 1; i <= 4; i++ {
		all = append(all, makeCert(t, fmt.Sprintf("Ten Issuing %d", i), root, true, false))
	}
	for i := 1; i <= 5; i++ {
		all = append(all, makeCert(t, fmt.Sprintf("Ten Old %d", i), nil, true, i <= 2))
	}
	var bundle, withRoot, withoutRoot []byte
	for i, c := range all {
		bundle = cat(bundle, c.pem())
		withRoot = cat(withRoot, c.crl(t))
		if i != 0 {
			withoutRoot = cat(withoutRoot, c.crl(t))
		}
	}
	limit := time.Duration(realCRLLimit(t)) * time.Second
	t.Run("complete-silent", func(t *testing.T) {
		stub, calls := countingOpenssl(t)
		r := runCRLCheck(t, bundle, withRoot, stub)
		t.Logf("10 CAs, 10 CRLs: caller waited %v (limit %v), %d openssl calls", r.elapsed, limit, calls())
		wantSilent(t, r)
		if c := calls(); c == 0 || c > 40 {
			t.Errorf("%d openssl calls for ten CAs, want between 1 and 40", c)
		}
	})
	t.Run("root-crl-missing-warned", func(t *testing.T) {
		stub, calls := countingOpenssl(t)
		r := runCRLCheck(t, bundle, withoutRoot, stub)
		t.Logf("10 CAs, 9 CRLs: caller waited %v (limit %v), %d openssl calls", r.elapsed, limit, calls())
		wantWarned(t, r, "Ten Root")
		if len(r.timeoutLines()) != 0 {
			t.Errorf("the check must decide, not time out: %v", r.timeoutLines())
		}
		for _, other := range []string{"Ten Issuing", "Ten Old"} {
			if strings.Contains(r.warnings()[0], other) {
				t.Errorf("only the root has no CRL, %q must not be named: %s", other, r.warnings()[0])
			}
		}
		if c := calls(); c == 0 || c > 40 {
			t.Errorf("%d openssl calls for ten CAs, want between 1 and 40", c)
		}
	})
}

// How big a bundle the limit covers. The check costs one openssl call per certificate, one per CRL, and one per CA that can issue (every
// CRL of the file for a CA that has none), so its time grows about linearly with the size of the bundle. A bundle of N CAs with N-1 CRLs
// (the last CA has none, so a finished check WARNS and a timed-out one says so) is run for several N, and the time and the outcome are
// LOGGED: they depend on the host and the image. Asserted: for any N the caller waits no more than limit + margin, the script goes on
// with exit 0, exactly one line is printed (the warning of the last CA, or the timeout line, never silence and never both), and the
// sizes of 10 CAs and below (the realistic ones) are decided.
func TestCRLCAMatch_BundleSizeAgainstTheLimit(t *testing.T) {
	var cas []*testCA
	for i := 0; i < 50; i++ {
		cas = append(cas, makeCert(t, "Bundle CA "+string(rune('A'+i/26))+string(rune('a'+i%26)), nil, true, false))
	}
	secs := realCRLLimit(t)
	limit := time.Duration(secs) * time.Second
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
		if len(r.timeoutLines()) != 0 {
			outcome = "TIMED OUT: said so"
		}
		t.Logf("bundle of %d CAs, %d CRLs: caller waited %v (limit %v): %s", n, n-1, r.elapsed, limit, outcome)
		if r.code != 0 || r.stdout != "REACHED\n" || len(r.warnings())+len(r.timeoutLines()) != 1 {
			t.Errorf("n=%d: exit %d, stdout %q, %d warnings, %d timeout lines; stderr:\n%s", n, r.code, r.stdout, len(r.warnings()), len(r.timeoutLines()), r.stderr)
		}
		if r.elapsed > limit+crlCheckMargin {
			t.Errorf("n=%d: the caller waited %v, want at most %v", n, r.elapsed, limit+crlCheckMargin)
		}
		if n <= 10 {
			wantWarned(t, r, cas[n-1].cert.Subject.CommonName)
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
