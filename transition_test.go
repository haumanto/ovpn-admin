package main

// v0.6.0: the close of the transition (SPEC.md 7.4, decision D22) and the two checks of the CA file at a start (SPEC.md 7.2, revision 8: the
// old anchor's end date, and two certificates of one subject), with the unrevoke that the close refuses.
//
// The start is the real text: setup/configure.sh between its frames "# --- the transition and the CA file: begin/end ---" (setup/transition.sh
// beside it), preceded, on a master, by pki_generated_assemble (setup/pki-generated.sh) as configure.sh runs it, and followed by the CRL set check
// (gateSegment: the text between tcv2_chmod_keys and "# Select iptables backend.", with setup/crl-set-check.sh), then "echo REACHED". REACHED
// is the start going on to the network and to openvpn. The PKI is made here with crypto/x509, with dates set to the second: the old self-signed
// certificate (legacy-ca.crt), the root, the issuing certificate signed by the root for the same key and subject, a server certificate and
// client certificates. A client from before the root names its issuer by key identifier, name and serial, as easy-rsa's own line writes it
// (authorityKeyIdentifier = keyid,issuer:always); a certificate made since the root names it by key only (D4). index.txt and
// certs_by_serial/ are written as easy-rsa writes them.
//
// The duplicate-subject rows use the shape the build's start check passed and both shipped daemons refused (row X14 of the design; the logs are
// rev7-evidence/shape-6b-2710-r2.log and rev7-evidence/shape-6b-2623-r2.log): root-ca.crt, ca.crt, legacy-ca.crt in one CA file.
//
// V060GATE_SRC names another tree for the shell scripts: the tip before this card (the rows red) or a mutated copy (the mutation proof). On the
// tip the frame is not there, and the start is the generated files and the CRL set check only. This file uses only names that the tip has too,
// so it also compiles against the tip's Go code (the unrevoke row is red there as well).

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	trBegin = "# --- the transition and the CA file: begin ---"
	trEnd   = "# --- the transition and the CA file: end ---"
	// the sentence of D22 for a refused unrevoke
	trUnrevokeRefused = "this certificate was issued before the root and can no longer be accepted by the server: rotate the user instead"
)

// ---- the PKI

type trOpts struct {
	legacyEnds time.Duration   // the end of legacy-ca.crt, from now (negative: ended)
	caEnds     time.Duration   // the end of the root-signed issuing certificate, from now (0: 3 years)
	pre        []time.Duration // the ends of the clients from before the root, from now; each is a V line of index.txt
	post       []time.Duration // the ends of the clients made since the root
	noRoot     bool            // an install that has no root: ca.crt is the self-signed certificate, no root file, no legacy-ca.crt
}

type trCert struct {
	der []byte
	c   *x509.Certificate
}

func (c trCert) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

type trPKI struct {
	root, ca, legacy, server trCert
	pre, post                []trCert
	crl, rootCrl             []byte
	rootKey, issKey          *ecdsa.PrivateKey
}

func trKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func trSign(t *testing.T, tmpl, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) trCert {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return trCert{der, c}
}

// trAKIWithSerial is the authorityKeyIdentifier easy-rsa writes into a certificate by default: key identifier, issuer name and serial.
func trAKIWithSerial(t *testing.T, keyID, issuerName []byte, serial *big.Int) pkix.Extension {
	t.Helper()
	kid, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: keyID})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: issuerName})
	if err != nil {
		t.Fatal(err)
	}
	names, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: dir})
	if err != nil {
		t.Fatal(err)
	}
	ser, err := asn1.Marshal(serial)
	if err != nil {
		t.Fatal(err)
	}
	ser[0] = 0x82 // [2] IMPLICIT INTEGER
	body := append(append(kid, names...), ser...)
	val, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: val}
}

func trCA(cn string, serial int64, notBefore, notAfter time.Time, skid []byte) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          skid,
	}
}

func trLeaf(cn string, serial int64, notBefore, notAfter time.Time, eku x509.ExtKeyUsage) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
	}
}

func trMake(t *testing.T, o trOpts) *trPKI {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	p := &trPKI{}
	rootKey, issKey := trKey(t), trKey(t)
	p.rootKey, p.issKey = rootKey, issKey
	spki, err := x509.MarshalPKIXPublicKey(&issKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	skid := sha256.Sum256(spki) // one key identifier for both certificates of the issuing key (R19)
	rootTmpl := trCA("Test Root CA", 0x0101, now.Add(-time.Hour), now.AddDate(20, 0, 0), []byte("root-key-identifier-01"))
	p.root = trSign(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if o.legacyEnds == 0 {
		o.legacyEnds = 10 * 365 * 24 * time.Hour
	}
	legacyTmpl := trCA("ca", 0x1111, now.AddDate(-2, 0, 0), now.Add(o.legacyEnds), skid[:20])
	p.legacy = trSign(t, legacyTmpl, legacyTmpl, &issKey.PublicKey, issKey)
	if o.caEnds == 0 {
		o.caEnds = 3 * 365 * 24 * time.Hour
	}
	caTmpl := trCA("ca", 0x3333, now.AddDate(0, 0, -30), now.Add(o.caEnds), skid[:20])
	caTmpl.MaxPathLen, caTmpl.MaxPathLenZero = 0, true
	p.ca = trSign(t, caTmpl, p.root.c, &issKey.PublicKey, rootKey)
	issuer := p.ca.c // a certificate made since the root: the issuer by key only
	if o.noRoot {
		issuer = p.legacy.c
	}
	p.server = trSign(t, trLeaf("server", 0x5555, now.Add(-time.Hour), now.AddDate(2, 0, 0), x509.ExtKeyUsageServerAuth), issuer, &trKey(t).PublicKey, issKey)
	for i, d := range o.pre {
		tmpl := trLeaf(fmt.Sprintf("old%d", i+1), int64(0x6001+i), now.AddDate(-1, 0, 0), now.Add(d), x509.ExtKeyUsageClientAuth)
		tmpl.ExtraExtensions = []pkix.Extension{trAKIWithSerial(t, skid[:20], p.legacy.c.RawSubject, p.legacy.c.SerialNumber)}
		p.pre = append(p.pre, trSign(t, tmpl, p.legacy.c, &trKey(t).PublicKey, issKey))
	}
	for i, d := range o.post {
		tmpl := trLeaf(fmt.Sprintf("new%d", i+1), int64(0x7001+i), now.Add(-time.Hour), now.Add(d), x509.ExtKeyUsageClientAuth)
		p.post = append(p.post, trSign(t, tmpl, issuer, &trKey(t).PublicKey, issKey))
	}
	crl := func(iss *x509.Certificate, key *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.AddDate(0, 0, 180)}, iss, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	}
	if o.noRoot {
		p.crl = crl(p.legacy.c, issKey)
	} else {
		p.crl = crl(p.ca.c, issKey)
		p.rootCrl = crl(p.root.c, rootKey)
	}
	return p
}

func trIndexLine(c trCert, flag string) string {
	exp := c.c.NotAfter.UTC().Format("060102150405Z")
	rev := ""
	if flag == "R" {
		rev = time.Now().UTC().Format("060102150405Z")
	}
	return fmt.Sprintf("%s\t%s\t%s\t%s\tunknown\t/CN=%s\n", flag, exp, rev, trSerial(c), c.c.Subject.CommonName)
}

func trSerial(c trCert) string { return strings.ToUpper(fmt.Sprintf("%04x", c.c.SerialNumber)) }

func trWriteFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// trWrite lays the PKI out in <e>/pki as an upgraded install has it (or an install with no root, o.noRoot); index.txt lists the server and
// every client as valid, each with its copy in certs_by_serial/.
func trWrite(t *testing.T, e string, p *trPKI, o trOpts) {
	t.Helper()
	pki := filepath.Join(e, "pki")
	var index strings.Builder
	for _, c := range append(append([]trCert{p.server}, p.pre...), p.post...) {
		index.WriteString(trIndexLine(c, "V"))
		trWriteFile(t, filepath.Join(pki, "certs_by_serial", trSerial(c)+".pem"), c.pem())
	}
	trWriteFile(t, filepath.Join(pki, "index.txt"), []byte(index.String()))
	trWriteFile(t, filepath.Join(pki, "issued", "server.crt"), p.server.pem())
	trWriteFile(t, filepath.Join(pki, "crl.pem"), p.crl)
	if o.noRoot {
		trWriteFile(t, filepath.Join(pki, "ca.crt"), p.legacy.pem())
		return
	}
	trWriteFile(t, filepath.Join(pki, "ca.crt"), p.ca.pem())
	trWriteFile(t, filepath.Join(pki, "legacy-ca.crt"), p.legacy.pem())
	trWriteFile(t, filepath.Join(pki, "root-ca.crt"), p.root.pem())
	trWriteFile(t, filepath.Join(pki, "root-crl.pem"), p.rootCrl)
	sum := sha256.Sum256(p.root.pem())
	trWriteFile(t, filepath.Join(pki, "root-ca.id"), []byte(hex.EncodeToString(sum[:])+"\n"))
}

// trSlaveFiles writes the three generated files as a slave receives them from its master (a slave assembles nothing).
func trSlaveFiles(t *testing.T, e string, caChain []byte, p *trPKI) {
	t.Helper()
	pki := filepath.Join(e, "pki")
	trWriteFile(t, filepath.Join(pki, "ca-chain.crt"), caChain)
	trWriteFile(t, filepath.Join(pki, "server-chain.crt"), p.ca.pem())
	trWriteFile(t, filepath.Join(pki, "crl-bundle.pem"), append(append([]byte{}, p.crl...), p.rootCrl...))
}

// ---- the start

type trStartOpts struct {
	role    string            // "" master
	whole   bool              // the root-state block of configure.sh first, with the real record start-wait (in <e>/state/control)
	sync    string            // a directory whose files arrive in pki/ between the root-state block and the transition (a fresh slave's first sync)
	replace map[string]string // a declared value of the frame and its replacement
	gate    map[string]string // the same for the CRL set check
	limit   time.Duration     // how long to watch the run when no line comes
	hold    time.Duration     // after the first ERROR or WARNING line: how long to go on watching
	onLine  func(r *gateRun)  // called once, at the first ERROR or WARNING line (the run still going)
}

// trStart runs the start over the easy-rsa directory e (see the head of this file) and returns what it printed.
func trStart(t *testing.T, e string, o trStartOpts) *gateRun {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not installed here: the start is run for real, never faked")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed here")
	}
	if o.limit == 0 {
		o.limit = 60 * time.Second
	}
	setup := filepath.Join(t.TempDir(), "setup")
	if err := os.MkdirAll(setup, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"crl-set-check.sh", "pki-generated.sh", "transition.sh"} {
		if b, err := os.ReadFile(filepath.Join(gateSrc(t), "setup", f)); err == nil {
			if err := os.WriteFile(filepath.Join(setup, f), b, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	frame := rootFrame(t, trBegin, trEnd)
	for from, to := range o.replace {
		if frame == "" {
			break // the tip before this card: no frame, nothing to change
		}
		if strings.Count(frame, "\n"+from) != 1 {
			t.Fatalf("the frame does not declare %q once at the start of a line", from)
		}
		frame = strings.Replace(frame, "\n"+from, "\n"+to, 1)
	}
	var src strings.Builder
	fmt.Fprintf(&src, "EASY_RSA_LOC='%s'\nOVPN_ROLE='%s'\nTMPDIR='%s'\nexport TMPDIR\nset -ex\ncd \"${EASY_RSA_LOC}\"\n", e, o.role, t.TempDir())
	if o.whole {
		if err := os.MkdirAll(filepath.Dir(trRecord(e)), 0o755); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&src, "tcv2_record_dir() { printf '%%s' '%s'; }\n", filepath.Dir(trRecord(e)))
		record := rootFrame(t, `# --- the record start-wait (SPEC.md 7.2, D24) ---`, rootStateBegin)
		if !strings.Contains(record, "start_wait_set() {") {
			t.Fatal("configure.sh: the record start-wait does not stand right before the root-state block")
		}
		src.WriteString(record)
		src.WriteString(rootFrame(t, rootStateBegin, rootStateEnd))
	}
	if o.sync != "" {
		fmt.Fprintf(&src, "cp -R '%s'/. \"${EASY_RSA_LOC}/pki/\"\n", o.sync)
	}
	if o.role != "slave" {
		src.WriteString(`. "$(dirname "${BASH_SOURCE[0]}")/pki-generated.sh"` + "\n")
		src.WriteString(`pki_generated_assemble "${EASY_RSA_LOC}/pki" || echo "ERROR: the generated files of pki/ were not all written (line above); the start check below decides" >&2` + "\n")
	}
	src.WriteString(frame)
	seg := gateSegment(t)
	for from, to := range o.gate {
		if strings.Count(seg, "\n"+from) != 1 {
			t.Fatalf("the start check does not have %q once at the start of a line", from)
		}
		seg = strings.Replace(seg, "\n"+from, "\n"+to, 1)
	}
	src.WriteString(seg)
	src.WriteString("echo REACHED\n")
	probe := filepath.Join(setup, "start.sh")
	if err := os.WriteFile(probe, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", probe)
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	r := &gateRun{dir: e, start: time.Now()}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.sid = cmd.Process.Pid
	defer gateKillSession(r.sid)
	var wg sync.WaitGroup
	read := func(rd *bufio.Scanner, into *[]gateLine) {
		defer wg.Done()
		for rd.Scan() {
			r.mu.Lock()
			*into = append(*into, gateLine{rd.Text(), time.Since(r.start)})
			r.mu.Unlock()
		}
	}
	wg.Add(2)
	go read(bufio.NewScanner(stdout), &r.stdout)
	go read(bufio.NewScanner(stderr), &r.stderr)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		err := cmd.Wait()
		r.mu.Lock()
		r.exited = true
		r.elapsed = time.Since(r.start)
		if ee, ok := err.(*exec.ExitError); ok {
			r.code = ee.ExitCode()
		}
		r.mu.Unlock()
		close(done)
	}()
	deadline := time.After(o.limit)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	var holdUntil <-chan time.Time
	called := false
	for {
		select {
		case <-done:
			return r
		case <-deadline:
			if holdUntil == nil {
				gateKillSession(r.sid)
				<-done
				return r
			}
		case <-holdUntil:
			gateKillSession(r.sid)
			<-done
			return r
		case <-tick.C:
			if !called && len(r.errors()) > 0 {
				called = true
				if o.onLine != nil {
					o.onLine(r)
				}
				holdUntil = time.After(o.hold)
			}
		}
	}
}

// trRecord is the record start-wait of a run with o.whole.
func trRecord(e string) string { return filepath.Join(e, "state", "control", "start-wait") }

func trStdout(r *gateRun) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, l := range r.stdout {
		out = append(out, l.text)
	}
	return out
}

// trCloseLines are the lines of the close (stdout).
func trCloseLines(r *gateRun) []string {
	var out []string
	for _, l := range trStdout(r) {
		if strings.HasPrefix(l, "The transition is closed") {
			out = append(out, l)
		}
	}
	return out
}

func trCat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func trWantClosed(t *testing.T, e string, p *trPKI, r *gateRun, why string) {
	t.Helper()
	pki := filepath.Join(e, "pki")
	closeLines := trCloseLines(r)
	want := "The transition is closed (SPEC.md D22): " + why + ". pki/legacy-ca.crt is now legacy-ca.crt.closed, and pki/ca-chain.crt holds the root and the issuing certificate only. From now on this server accepts only client certificates that chain to the root: a config file made before the root no longer connects, and the panel refuses to unrevoke a certificate issued before the root (rotate the user instead). This cannot be undone without a re-issue."
	if len(closeLines) != 1 || closeLines[0] != want {
		t.Fatalf("the close line: got %d line(s) %q\nwant exactly one:\n  %q\nstdout: %q\nstderr:\n%s", len(closeLines), closeLines, want, trStdout(r), r.stderrText())
	}
	if _, err := os.Lstat(filepath.Join(pki, "legacy-ca.crt")); !os.IsNotExist(err) {
		t.Fatalf("pki/legacy-ca.crt is still there after the close (%v)", err)
	}
	if got := rtRead(t, filepath.Join(pki, "legacy-ca.crt.closed")); !bytes.Equal(got, p.legacy.pem()) {
		t.Fatal("pki/legacy-ca.crt.closed is not the old self-signed certificate")
	}
	if got, want := rtRead(t, filepath.Join(pki, "ca-chain.crt")), trCat(p.root.pem(), p.ca.pem()); !bytes.Equal(got, want) {
		t.Fatalf("pki/ca-chain.crt after the close is not root-ca.crt then ca.crt:\n%s", got)
	}
}

func trWantOpen(t *testing.T, e string, p *trPKI, r *gateRun) {
	t.Helper()
	pki := filepath.Join(e, "pki")
	if l := trCloseLines(r); len(l) != 0 {
		t.Fatalf("the transition was closed: %q", l)
	}
	if got := rtRead(t, filepath.Join(pki, "legacy-ca.crt")); !bytes.Equal(got, p.legacy.pem()) {
		t.Fatal("pki/legacy-ca.crt is not the old self-signed certificate any more")
	}
	if _, err := os.Lstat(filepath.Join(pki, "legacy-ca.crt.closed")); !os.IsNotExist(err) {
		t.Fatalf("pki/legacy-ca.crt.closed exists (%v)", err)
	}
}

func trWantReachedSilently(t *testing.T, r *gateRun) {
	t.Helper()
	if !r.exited || r.code != 0 || !r.reached() || len(r.errors()) != 0 {
		t.Fatalf("the start did not go on silently: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
}

// trEndText is the end date as openssl prints it (the notAfter of "openssl x509 -enddate").
func trEndText(c trCert) string {
	s := c.c.NotAfter.UTC().Format("Jan _2 15:04:05 2006 MST")
	return strings.Replace(s, "UTC", "GMT", 1)
}

// ---- the rows of the card

// Row 1. legacy-ca.crt has ended, two clients from before the root are still valid on their own dates. The count is zero (nothing chains to an
// ended anchor), so this start closes the transition, and goes on: the CA file is root then issuing, and the CRL set check passes. Not a refusal
// with no way out. Before this card the same tree waited for ever on the CRL set check (the chain of legacy-ca.crt does not verify any more).
func TestTransition_AnExpiredLegacyWithValidClientsFromBeforeTheRootReachesTheCloseNotADeadRefusal(t *testing.T) {
	o := trOpts{legacyEnds: -2 * 24 * time.Hour, pre: []time.Duration{300 * 24 * time.Hour, 400 * 24 * time.Hour}, post: []time.Duration{700 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	r := trStart(t, e, trStartOpts{hold: 3 * time.Second, limit: 90 * time.Second})
	trWantClosed(t, e, p, r, "pki/legacy-ca.crt ended on "+trEndText(p.legacy)+", and since then no certificate issued before the root can be accepted")
	trWantReachedSilently(t, r)
}

// Row 2. Clients from before the root are still valid and legacy-ca.crt ends in 10 days: the start refuses, names the file, the date and the
// way out, and waits (D24). The way out works: once the last client from before the root is revoked in index.txt (what Users, Revoke does, and
// what Renew does when its grace ends), the same start closes the transition by itself at its next look and goes on.
func TestTransition_LegacyEndingIn10DaysWithValidClientsFromBeforeTheRootRefusesWithTheWayOut(t *testing.T) {
	o := trOpts{legacyEnds: 10*24*time.Hour + time.Hour, pre: []time.Duration{300 * 24 * time.Hour}, post: []time.Duration{700 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	index := filepath.Join(e, "pki", "index.txt")
	var reachedBeforeTheWayOut bool
	var linesBeforeTheWayOut []gateLine
	r := trStart(t, e, trStartOpts{
		replace: map[string]string{"transition_retry=5": "transition_retry=1"},
		hold:    40 * time.Second,
		onLine: func(r *gateRun) {
			time.Sleep(2500 * time.Millisecond) // two more looks: it still waits
			reachedBeforeTheWayOut = r.reached()
			linesBeforeTheWayOut = r.errors()
			// the way out: the client from before the root is revoked
			b, err := os.ReadFile(index)
			if err != nil {
				t.Error(err)
				return
			}
			nb := strings.Replace(string(b), trIndexLine(p.pre[0], "V"), trIndexLine(p.pre[0], "R"), 1)
			if nb == string(b) {
				t.Error("index.txt: the line of the client from before the root was not found")
			}
			if err := os.WriteFile(index, []byte(nb), 0o644); err != nil {
				t.Error(err)
			}
		},
	})
	want := "ERROR: pki/legacy-ca.crt ends on " + trEndText(p.legacy) + " (10 days). This server validates every client against it, and from that date every client is refused. It is not started. Close the transition first: renew in the panel (Users, Renew) each of the 1 certificate(s) issued before the root that are still valid and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md)."
	if len(linesBeforeTheWayOut) != 1 || linesBeforeTheWayOut[0].text != want {
		t.Fatalf("the refusal: got %v\nwant exactly one line\n  %q\nstderr:\n%s", linesBeforeTheWayOut, want, r.stderrText())
	}
	if reachedBeforeTheWayOut {
		t.Fatal("the start went on (REACHED) while the client from before the root was still valid")
	}
	trWantClosed(t, e, p, r, "no certificate issued before the root is still valid")
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("after the way out the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
	if n := len(r.errors()); n != 1 {
		t.Fatalf("the wait printed %d lines in a few seconds, want one (at most once every 120 seconds); stderr:\n%s", n, r.stderrText())
	}
}

// Row 3. The count is zero and the transition is closed (ca-chain.crt is root, then issuing; legacy-ca.crt.closed): an unrevoke of a
// certificate from before the root is refused with the design's sentence, and nothing is changed. While the transition is open, and for a
// certificate made since the root, the unrevoke goes on.
func TestTransition_AfterTheCloseAnUnrevokeOfACertificateFromBeforeTheRootIsRefused(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not installed here")
	}
	setup := func(t *testing.T, closed bool) (*OvpnAdmin, string, *trPKI) {
		oAdmin, pki := setupFakeEasyrsa(t)
		o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}, post: []time.Duration{300 * 24 * time.Hour}}
		p := trMake(t, o)
		trWriteFile(t, filepath.Join(pki, "ca.crt"), p.ca.pem())
		trWriteFile(t, filepath.Join(pki, "root-ca.crt"), p.root.pem())
		trWriteFile(t, filepath.Join(pki, "root-crl.pem"), p.rootCrl)
		trWriteFile(t, filepath.Join(pki, "crl.pem"), p.crl)
		if closed {
			trWriteFile(t, filepath.Join(pki, "legacy-ca.crt.closed"), p.legacy.pem())
			trWriteFile(t, filepath.Join(pki, "ca-chain.crt"), trCat(p.root.pem(), p.ca.pem()))
		} else {
			trWriteFile(t, filepath.Join(pki, "legacy-ca.crt"), p.legacy.pem())
			trWriteFile(t, filepath.Join(pki, "ca-chain.crt"), trCat(p.root.pem(), p.legacy.pem()))
		}
		// both clients revoked, as easy-rsa leaves them: the line R, the files under revoked/
		var index strings.Builder
		for _, c := range []trCert{p.pre[0], p.post[0]} {
			index.WriteString(trIndexLine(c, "R"))
			s := trSerial(c)
			trWriteFile(t, filepath.Join(pki, "revoked", "certs_by_serial", s+".crt"), c.pem())
			trWriteFile(t, filepath.Join(pki, "revoked", "private_by_serial", s+".key"), []byte("key of "+c.c.Subject.CommonName+"\n"))
			trWriteFile(t, filepath.Join(pki, "revoked", "reqs_by_serial", s+".req"), []byte("req of "+c.c.Subject.CommonName+"\n"))
		}
		trWriteFile(t, filepath.Join(pki, "index.txt"), []byte(index.String()))
		return oAdmin, pki, p
	}
	t.Run("closed, from before the root: refused, nothing changed", func(t *testing.T) {
		oAdmin, pki, p := setup(t, true)
		before := rootTreeState(t, filepath.Dir(pki))
		err, msg := oAdmin.userUnrevoke("old1")
		if err == nil || !strings.Contains(msg, trUnrevokeRefused) || !strings.Contains(err.Error(), trUnrevokeRefused) {
			t.Fatalf("userUnrevoke(old1) = %v, %q; want a refusal with %q", err, msg, trUnrevokeRefused)
		}
		if got := userOpErrorStatus(err); got != 400 {
			t.Errorf("the HTTP status of the refusal is %d, want 400", got)
		}
		if d := rootDiff(before, rootTreeState(t, filepath.Dir(pki))); len(d) != 0 {
			t.Fatalf("the refused unrevoke changed files: %v", d)
		}
		mustExist(t, pki, "revoked/certs_by_serial/"+trSerial(p.pre[0])+".crt")
	})
	t.Run("closed, made since the root: not refused", func(t *testing.T) {
		oAdmin, pki, p := setup(t, true)
		_, msg := oAdmin.userUnrevoke("new1")
		if strings.Contains(msg, trUnrevokeRefused) || strings.Contains(msg, "is refused") {
			t.Fatalf("userUnrevoke(new1) was refused: %q", msg)
		}
		mustExist(t, pki, "issued/new1.crt", "certs_by_serial/"+trSerial(p.post[0])+".pem")
	})
	t.Run("open, from before the root: not refused", func(t *testing.T) {
		oAdmin, pki, p := setup(t, false)
		_, msg := oAdmin.userUnrevoke("old1")
		if strings.Contains(msg, trUnrevokeRefused) || strings.Contains(msg, "is refused") {
			t.Fatalf("userUnrevoke(old1) was refused while the transition is open: %q", msg)
		}
		mustExist(t, pki, "issued/old1.crt", "certs_by_serial/"+trSerial(p.pre[0])+".pem")
	})
	t.Run("closed, the CA file cannot be read: refused", func(t *testing.T) {
		oAdmin, pki, _ := setup(t, true)
		if err := os.Remove(filepath.Join(pki, "ca-chain.crt")); err != nil {
			t.Fatal(err)
		}
		before := rootTreeState(t, filepath.Dir(pki))
		err, msg := oAdmin.userUnrevoke("new1")
		if err == nil || !strings.Contains(msg, "cannot be told") {
			t.Fatalf("userUnrevoke(new1) with no CA file = %v, %q; want a refusal that says it cannot be told", err, msg)
		}
		if d := rootDiff(before, rootTreeState(t, filepath.Dir(pki))); len(d) != 0 {
			t.Fatalf("the refused unrevoke changed files: %v", d)
		}
	})
}

// Row 4. Two certificates of one subject in the CA file: refused, with the positions. The 6b shape of X14 (root, issuing, old self-signed: the
// last two are both CN=ca and hold one key) passed the build's start check and ended both shipped daemons at start; two certificates of one
// subject and two keys; and two names that differ in bytes but not in OpenSSL's canonical form (case and inner spaces), which the daemon calls one
// name (X509_NAME_cmp). Run on a slave, whose CA file is the one its master sent (a master assembles its own and never writes these shapes).
func TestTransition_ACAFileWithTwoCertificatesOfOneSubjectIsRefused(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	now := time.Now()
	k := trKey(t)
	otherTmpl := trCA("ca", 0x7777, now.Add(-time.Hour), now.AddDate(5, 0, 0), []byte("another-key-identifier"))
	other := trSign(t, otherTmpl, otherTmpl, &k.PublicKey, k)
	k2 := trKey(t)
	rootTwinTmpl := trCA("test   ROOT ca", 0x0909, now.Add(-time.Hour), now.AddDate(5, 0, 0), []byte("root-twin-key-identifier"))
	rootTwin := trSign(t, rootTwinTmpl, rootTwinTmpl, &k2.PublicKey, k2)
	for _, c := range []struct {
		name  string
		chain []byte
		i, j  int
	}{
		{"root, issuing, old self-signed (X14, shape 6b)", trCat(p.root.pem(), p.ca.pem(), p.legacy.pem()), 2, 3},
		{"two keys under CN=ca", trCat(p.root.pem(), p.legacy.pem(), other.pem()), 2, 3},
		{"one name in OpenSSL's canonical form", trCat(p.root.pem(), p.legacy.pem(), rootTwin.pem()), 1, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := t.TempDir()
			trWrite(t, e, p, o)
			trSlaveFiles(t, e, c.chain, p)
			r := trStart(t, e, trStartOpts{role: "slave", hold: 2 * time.Second})
			want := fmt.Sprintf("ERROR: pki/ca-chain.crt holds two certificates with one subject, certificates %d and %d. OpenVPN does not load such a CA file. It is not started.", c.i, c.j)
			errs := r.errors()
			if r.reached() || len(errs) == 0 || errs[0].text != want {
				t.Fatalf("reached=%v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
			}
		})
	}
}

// ---- the count: the structure with -no_check_time, each date by itself (R1-11, X11); the rows the mutation proof needs

// The issuing certificate has expired (the state of 9.3) and the clients made since the root are valid on their own dates; the one client from
// before the root is revoked. With -no_check_time on the structure test those clients chain to the root and are not counted, so the count is
// zero and the transition closes. Counted with the dates checked, each of them would fail through the expired issuing certificate, pass
// through legacy-ca.crt, and keep the transition open: X11. (The start then waits on the CRL set check: the issuing certificate has expired.)
func TestTransition_AnExpiredIssuingCertificateDoesNotTurnClientsMadeSinceTheRootIntoPreRoot(t *testing.T) {
	o := trOpts{caEnds: -24 * time.Hour, post: []time.Duration{300 * 24 * time.Hour, 500 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second, limit: 90 * time.Second})
	trWantClosed(t, e, p, r, "no certificate issued before the root is still valid")
	errs := r.errors()
	if r.reached() || len(errs) == 0 || !strings.HasPrefix(errs[0].text, "ERROR: openssl verify -crl_check_all does not say OK for ") {
		t.Fatalf("after the close the start must wait on the CRL set check (the issuing certificate has expired); reached=%v, stderr:\n%s", r.reached(), r.stderrText())
	}
}

// A client from before the root whose own end date has passed, while index.txt still marks it valid (easy-rsa does not change the flag when a
// certificate expires), does not keep the transition open: its date is looked at by itself.
func TestTransition_AnExpiredClientFromBeforeTheRootDoesNotKeepTheTransitionOpen(t *testing.T) {
	o := trOpts{pre: []time.Duration{-24 * time.Hour}, post: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second, limit: 90 * time.Second})
	trWantClosed(t, e, p, r, "no certificate issued before the root is still valid")
	trWantReachedSilently(t, r)
}

// ---- the edges of the refusal and of the close

// A valid client from before the root and a legacy-ca.crt that ends in 31 days: no refusal, no close, the transition stays open, nothing is
// printed. At 29 days the start refuses. The boundary is openssl's own -checkend 2592000.
func TestTransition_TheWindowIs30Days(t *testing.T) {
	for _, c := range []struct {
		days   int
		refuse bool
	}{{31, false}, {29, true}} {
		t.Run(fmt.Sprintf("%d days", c.days), func(t *testing.T) {
			o := trOpts{legacyEnds: time.Duration(c.days)*24*time.Hour + time.Hour, pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
			trWantOpen(t, e, p, r)
			if !c.refuse {
				trWantReachedSilently(t, r)
				return
			}
			errs := r.errors()
			if r.reached() || len(errs) != 1 || !strings.HasPrefix(errs[0].text, fmt.Sprintf("ERROR: pki/legacy-ca.crt ends on %s (%d days). ", trEndText(p.legacy), c.days)) {
				t.Fatalf("reached=%v; want one refusal line; stderr:\n%s", r.reached(), r.stderrText())
			}
		})
	}
}

// A slave does not close (it gets its CA file from the master) and refuses an old anchor near its end with the master's way out.
func TestTransition_ASlaveRefusesAnOldAnchorNearItsEndAndPointsToTheMaster(t *testing.T) {
	o := trOpts{legacyEnds: 10*24*time.Hour + time.Hour, pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	if err := os.Remove(filepath.Join(e, "pki", "index.txt")); err != nil { // a slave's count would not be asked: no index needed
		t.Fatal(err)
	}
	trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
	r := trStart(t, e, trStartOpts{role: "slave", hold: 2 * time.Second})
	want := "ERROR: pki/legacy-ca.crt ends on " + trEndText(p.legacy) + " (10 days). This server validates every client against it, and from that date every client is refused. It is not started. Close the transition on the master first: renew there, in the panel (Users, Renew), each certificate issued before the root that is still valid and let its grace end, or revoke it; the master's next start then closes the transition, and this slave goes on by itself once the sync has brought the new CA file (docs/ROOT-CA.md)."
	errs := r.errors()
	if r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
	trWantOpen(t, e, p, r)
}

// A count that cannot be made (a valid line of index.txt whose certificate is not in certs_by_serial/) closes nothing: the transition stays
// open, a WARNING says why, and with a far end date the start goes on.
func TestTransition_ACountThatCannotBeMadeClosesNothing(t *testing.T) {
	o := trOpts{post: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	if err := os.Remove(filepath.Join(e, "pki", "certs_by_serial", trSerial(p.post[0])+".pem")); err != nil {
		t.Fatal(err)
	}
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
	trWantOpen(t, e, p, r)
	want := "WARNING: the certificates issued before the root could not be counted (the certificate of serial " + trSerial(p.post[0]) + ", valid in pki/index.txt, is not in pki/certs_by_serial/): the transition stays open (SPEC.md 7.4, D22)."
	errs := r.errors()
	if !r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant the start to go on after\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
}

// The close happens once: a second start over the closed tree prints no close line, renames nothing, and goes on.
func TestTransition_TheCloseIsSaidOnce(t *testing.T) {
	o := trOpts{post: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
	trWantClosed(t, e, p, r, "no certificate issued before the root is still valid")
	trWantReachedSilently(t, r)
	before := rootTreeState(t, e)
	r2 := trStart(t, e, trStartOpts{hold: 2 * time.Second})
	trWantReachedSilently(t, r2)
	if l := trCloseLines(r2); len(l) != 0 {
		t.Fatalf("the second start said the close again: %q", l)
	}
	if d := rootDiff(before, rootTreeState(t, e)); len(d) != 0 {
		t.Fatalf("the second start changed files: %v", d)
	}
}

// An install with no root has no transition: its CA file is the one self-signed certificate, and an end date near is not this check's (the
// near end of the issuing certificate is the page's and the self-test's, section 10).
func TestTransition_AnInstallWithoutARootHasNoTransition(t *testing.T) {
	o := trOpts{noRoot: true, legacyEnds: 10 * 24 * time.Hour, post: []time.Duration{5 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
	trWantReachedSilently(t, r)
	if l := trCloseLines(r); len(l) != 0 {
		t.Fatalf("closed on an install with no root: %q", l)
	}
}

// ---- the real path: easy-rsa's own files

// A v0.5.1 install made by easy-rsa and upgraded in place by the installer (the helpers of rootca_test.go): the installer's summary counts two
// certificates from before the root (olduser and the previous server certificate). A start keeps the transition open and goes on, silent.
// Once both are revoked (olduser by easyrsa revoke; the previous server certificate as the panel's Confirm of the renewal leaves it, its line R),
// and the CRL is made again, the next start closes the transition with easy-rsa's own index.txt and certs_by_serial/, and goes on. A host
// without easy-rsa skips this row (it runs in the panel image).
func TestTransition_ARealV051InstallClosesOnceItsLastOldCertificateIsRevoked(t *testing.T) {
	e := rootV051(t)
	rootInstallOK(t, e, rootSharedBundle(t))
	pki := filepath.Join(e, "pki")
	legacy := rtRead(t, filepath.Join(pki, "legacy-ca.crt"))
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second, limit: 90 * time.Second})
	trWantReachedSilently(t, r)
	if l := trCloseLines(r); len(l) != 0 {
		t.Fatalf("closed with two certificates from before the root still valid: %q", l)
	}
	if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "revoke", "olduser"); err != nil {
		t.Fatalf("easyrsa revoke olduser: %v\n%s", err, out)
	}
	index := filepath.Join(pki, "index.txt")
	lines := strings.Split(string(rtRead(t, index)), "\n")
	var servers []int
	for i, l := range lines {
		if f := strings.Split(l, "\t"); len(f) == 6 && f[0] == "V" && strings.HasSuffix(f[5], "/CN=server") {
			servers = append(servers, i)
		}
	}
	if len(servers) != 2 {
		t.Fatalf("index.txt has %d valid lines for the server, want 2 (the previous one and the installer's):\n%s", len(servers), rtRead(t, index))
	}
	f := strings.Split(lines[servers[0]], "\t")
	f[0], f[2] = "R", time.Now().UTC().Format("060102150405Z")
	lines[servers[0]] = strings.Join(f, "\t")
	trWriteFile(t, index, []byte(strings.Join(lines, "\n")))
	if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "gen-crl"); err != nil {
		t.Fatalf("easyrsa gen-crl: %v\n%s", err, out)
	}
	r = trStart(t, e, trStartOpts{hold: 2 * time.Second, limit: 90 * time.Second})
	closeLines := trCloseLines(r)
	if len(closeLines) != 1 || !strings.HasPrefix(closeLines[0], "The transition is closed (SPEC.md D22): no certificate issued before the root is still valid. ") {
		t.Fatalf("the close line: %q\nstderr:\n%s", closeLines, r.stderrText())
	}
	trWantReachedSilently(t, r)
	if got := rtRead(t, filepath.Join(pki, "legacy-ca.crt.closed")); !bytes.Equal(got, legacy) {
		t.Fatal("pki/legacy-ca.crt.closed is not the old self-signed certificate")
	}
	if got, want := rtRead(t, filepath.Join(pki, "ca-chain.crt")), trCat(rtRead(t, filepath.Join(pki, "root-ca.crt")), rtRead(t, filepath.Join(pki, "ca.crt"))); !bytes.Equal(got, want) {
		t.Fatal("pki/ca-chain.crt after the close is not root-ca.crt then ca.crt")
	}
}

// ---- v0.7.0: the CRL set check reads the transition from the CA file (SPEC.md 5.3 point 2, 7.4), over the whole start

// trAnotherKey is a self-signed CA certificate with the subject of the issuing certificate and another key: what a slave keeps as its old copy
// after its master made a new issuing key.
func trAnotherKey(t *testing.T) trCert {
	t.Helper()
	k := trKey(t)
	tmpl := trCA("ca", 0x1111, time.Now().AddDate(-2, 0, 0), time.Now().AddDate(5, 0, 0), []byte("another-key-identifier"))
	return trSign(t, tmpl, tmpl, &k.PublicKey, k)
}

// A slave whose master has closed the transition: the CA file is root, then issuing, and the sync left the slave's copy of the old certificate
// in pki/ (an import deletes nothing). The copy is not asked, whatever it is: the start goes on, silent, and the copy stays as it is. Before: an
// ended copy, and a copy of another key, made the start wait for ever.
func TestTransition_ASlaveWithAStaleCopyAfterTheCloseStarts(t *testing.T) {
	for _, c := range []struct {
		name  string
		ends  time.Duration
		other bool
	}{
		{"still valid", 0, false},
		{"ended", -2 * 24 * time.Hour, false},
		{"of another key", 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := trOpts{legacyEnds: c.ends, post: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			if c.other {
				p.legacy = trAnotherKey(t)
			}
			e := t.TempDir()
			trWrite(t, e, p, o)
			trSlaveFiles(t, e, trCat(p.root.pem(), p.ca.pem()), p)
			before := rootTreeState(t, filepath.Join(e, "pki"))
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 2 * time.Second})
			trWantReachedSilently(t, r)
			if d := rootDiff(before, rootTreeState(t, filepath.Join(e, "pki"))); len(d) != 0 {
				t.Errorf("the start changed pki/: %v", d)
			}
		})
	}
}

// A slave whose CA file still holds the old certificate and whose copy pki/legacy-ca.crt is gone: the second verify is owed and cannot be made, so
// the start waits; once the file is back (the next sync writes it) the same start goes on by itself.
func TestTransition_ASlaveWithoutItsCopyWaitsWhileTheTransitionIsOpenAndGoesOnWhenItIsBack(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
	legacy := filepath.Join(e, "pki", "legacy-ca.crt")
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	var early bool
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 30 * time.Second, onLine: func(r *gateRun) {
		trOneMoreLook(t, r) // it still waits
		early = r.reached()
		trWriteFile(t, legacy, p.legacy.pem())
	}})
	want := gateCannot + "the certificate file pki/legacy-ca.crt cannot be read"
	if errs := r.errors(); len(errs) != 1 || errs[0].text != want {
		t.Fatalf("lines %v\nwant exactly one\n  %q\nstderr:\n%s", errs, want, r.stderrText())
	}
	if early {
		t.Fatal("the start went on while the file was missing")
	}
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("the start did not go on once the file was back: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
}

// An install with no root: its CA file is a copy of the self-signed ca.crt, which holds the issuing key. That is no open transition: the start
// goes on without pki/legacy-ca.crt, on a master and on a slave.
func TestTransition_AnInstallWithoutARootStartsAsBeforeOnAMasterAndOnASlave(t *testing.T) {
	for _, role := range []string{"", "slave"} {
		t.Run("role "+role, func(t *testing.T) {
			o := trOpts{noRoot: true, post: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			pki := filepath.Join(e, "pki")
			trWriteFile(t, filepath.Join(pki, "ca-chain.crt"), p.legacy.pem())
			trWriteFile(t, filepath.Join(pki, "server-chain.crt"), p.legacy.pem())
			trWriteFile(t, filepath.Join(pki, "crl-bundle.pem"), p.crl)
			r := trStart(t, e, trStartOpts{role: role, whole: true, hold: 2 * time.Second})
			trWantReachedSilently(t, r)
		})
	}
}

// ---- v0.7.0: item 5 of 7.2 at a start: pki/legacy-ca.crt is self-signed and has the public key, the subject and the subject key identifier of
// pki/ca.crt. Asked on a master whenever the file is there, in the root-state block, before the CA file is assembled; on a slave when the file is
// there and the transition is open, after the first sync.

const (
	trItem5Master = "This start would take it into the server's CA file. It is not started. Put the genuine file back first: it is the old self-signed CA certificate, usually still the second certificate in pki/ca-chain.crt, which this start has not written, or the pki/ca.crt of a backup from before the root. This start then goes on by itself. Do not only remove pki/legacy-ca.crt: the server then starts without the old certificate and refuses every client whose certificate was issued before the root."
	trItem5Slave  = "It is not started. The next successful sync writes the master's file here again, and this start then goes on by itself; if this line comes back after that, look at pki/legacy-ca.crt on the master. The genuine file is the old self-signed CA certificate that pki/ca-chain.crt holds. Do not only remove pki/legacy-ca.crt: this start then waits for the file until a sync brings it."
)

func trItem5Line(role, differs string) string {
	way := trItem5Master
	if role == "slave" {
		way = trItem5Slave
	}
	if strings.HasPrefix(differs, "cannot: ") {
		return "ERROR: the check of pki/legacy-ca.crt could not decide: " + strings.TrimPrefix(differs, "cannot: ") + ". " + way
	}
	return "ERROR: pki/legacy-ca.crt is not the old CA certificate that belongs to pki/ca.crt: " + differs + ". " + way
}

var (
	trOIDSKID = asn1.ObjectIdentifier{2, 5, 29, 14}
	trOIDBC   = asn1.ObjectIdentifier{2, 5, 29, 19}
)

// trLegacyTmpl is the template of the genuine legacy-ca.crt of p: its subject, serial, dates and key identifier.
func trLegacyTmpl(p *trPKI) *x509.Certificate {
	c := p.legacy.c
	tmpl := trCA("ca", 0, c.NotBefore, c.NotAfter, c.SubjectKeyId)
	tmpl.SerialNumber = c.SerialNumber
	return tmpl
}

// trNoSKID makes a CA template carry no subject key identifier (crypto/x509 computes one for every template with IsCA).
func trNoSKID(tmpl *x509.Certificate) *x509.Certificate {
	tmpl.SubjectKeyId, tmpl.IsCA, tmpl.BasicConstraintsValid = nil, false, false
	tmpl.ExtraExtensions = []pkix.Extension{{Id: trOIDBC, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}}
	return tmpl
}

// trName is the DER of a name of one common name, in the string type of tag.
func trName(t *testing.T, tag int, cn string) []byte {
	t.Helper()
	b, err := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: tag, Bytes: []byte(cn)}}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// trHexID is a key identifier as openssl prints it.
func trHexID(b []byte) string {
	var parts []string
	for _, x := range b {
		parts = append(parts, fmt.Sprintf("%02X", x))
	}
	return strings.Join(parts, ":")
}

// trDumpCN is a name of one common name as the check prints it: the encoded bytes of the value, its type among them.
func trDumpCN(tag int, cn string) string {
	return "2.5.4.3=#" + strings.ToUpper(hex.EncodeToString(append([]byte{byte(tag), byte(len(cn))}, cn...)))
}

type trWrong struct {
	name string
	// make writes the wrong file over legacy (the path of pki/legacy-ca.crt) and says what the line must name
	make func(t *testing.T, p *trPKI, legacy string) string
}

func trWrongFiles() []trWrong {
	write := func(t *testing.T, path string, c trCert) { t.Helper(); trWriteFile(t, path, c.pem()) }
	self := func(t *testing.T, p *trPKI, tmpl *x509.Certificate) trCert {
		return trSign(t, tmpl, tmpl, &p.issKey.PublicKey, p.issKey)
	}
	subject := func(t *testing.T, p *trPKI, path string, tag int, cn string) string {
		tmpl := trLegacyTmpl(p)
		tmpl.RawSubject = trName(t, tag, cn)
		write(t, path, self(t, p, tmpl))
		return "its subject is " + trDumpCN(tag, cn) + " and the one of pki/ca.crt is " + trDumpCN(asn1.TagPrintableString, "ca") + ", compared byte for byte"
	}
	return []trWrong{
		{"no subject key identifier (right key, subject and serial)", func(t *testing.T, p *trPKI, path string) string {
			write(t, path, self(t, p, trNoSKID(trLegacyTmpl(p))))
			return "it has no subject key identifier and pki/ca.crt has one"
		}},
		{"no subject key identifier, ended", func(t *testing.T, p *trPKI, path string) string {
			tmpl := trNoSKID(trLegacyTmpl(p))
			tmpl.NotAfter = time.Now().Add(-48 * time.Hour)
			write(t, path, self(t, p, tmpl))
			return "it has no subject key identifier and pki/ca.crt has one"
		}},
		{"another subject key identifier", func(t *testing.T, p *trPKI, path string) string {
			tmpl := trLegacyTmpl(p)
			tmpl.SubjectKeyId = []byte{1, 2, 3, 4}
			write(t, path, self(t, p, tmpl))
			return "its subject key identifier is 01:02:03:04 and the one of pki/ca.crt is " + trHexID(p.ca.c.SubjectKeyId)
		}},
		{"another key", func(t *testing.T, p *trPKI, path string) string {
			k := trKey(t)
			tmpl := trLegacyTmpl(p)
			write(t, path, trSign(t, tmpl, tmpl, &k.PublicKey, k))
			return "it has another public key"
		}},
		{"another key and another subject", func(t *testing.T, p *trPKI, path string) string {
			k := trKey(t)
			tmpl := trLegacyTmpl(p)
			tmpl.RawSubject = trName(t, asn1.TagPrintableString, "cb")
			write(t, path, trSign(t, tmpl, tmpl, &k.PublicKey, k))
			return "it has another public key; its subject is " + trDumpCN(asn1.TagPrintableString, "cb") + " and the one of pki/ca.crt is " + trDumpCN(asn1.TagPrintableString, "ca") + ", compared byte for byte"
		}},
		{"another subject", func(t *testing.T, p *trPKI, path string) string {
			return subject(t, p, path, asn1.TagPrintableString, "ca2")
		}},
		{"a subject that differs in case only", func(t *testing.T, p *trPKI, path string) string {
			return subject(t, p, path, asn1.TagPrintableString, "CA")
		}},
		{"the same subject in another string type", func(t *testing.T, p *trPKI, path string) string {
			return subject(t, p, path, asn1.TagUTF8String, "ca")
		}},
		{"issuer and subject equal, signed by another key", func(t *testing.T, p *trPKI, path string) string {
			tmpl := trLegacyTmpl(p)
			write(t, path, trSign(t, tmpl, tmpl, &p.issKey.PublicKey, trKey(t)))
			return "it is not self-signed"
		}},
		{"the root-signed ca.crt", func(t *testing.T, p *trPKI, path string) string {
			write(t, path, p.ca)
			return "it is not self-signed"
		}},
		{"a second certificate behind the genuine one", func(t *testing.T, p *trPKI, path string) string {
			trWriteFile(t, path, trCat(p.legacy.pem(), trAnotherKey(t).pem()))
			return "it holds 2 PEM blocks and must hold one certificate"
		}},
		{"a link that points nowhere", func(t *testing.T, p *trPKI, path string) string {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/nowhere/legacy-ca.crt", path); err != nil {
				t.Fatal(err)
			}
			return "cannot: the file cannot be read (a link that points to no file here)"
		}},
		{"no certificate", func(t *testing.T, p *trPKI, path string) string {
			trWriteFile(t, path, []byte("not a certificate\n"))
			return "cannot: the file cannot be read as a certificate"
		}},
		{"a subject key identifier that cannot be read", func(t *testing.T, p *trPKI, path string) string {
			tmpl := trLegacyTmpl(p)
			tmpl.ExtraExtensions = []pkix.Extension{{Id: trOIDSKID, Value: []byte{0x01, 0x01, 0xff}}}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.issKey.PublicKey, p.issKey)
			if err != nil {
				t.Fatal(err)
			}
			trWriteFile(t, path, trCert{der: der}.pem())
			return "cannot: the subject key identifier of legacy-ca.crt cannot be read (openssl status 0)"
		}},
	}
}

// Every wrong file, on a master and on a slave. One client from before the root is still valid, so the transition would stay open. The start
// waits with one line that names the file and what differs, the record start-wait holds that line, and nothing under pki/ has changed: on a
// master the CA file of the last start (the genuine certificate is its second) is not written from the wrong file, and the transition is not
// closed. Once the genuine file is back the same start goes on by itself.
func TestTransition_Item5AWrongLegacyFileWaitsWithTheLineAndTheRecord(t *testing.T) {
	for _, role := range []string{"", "slave"} {
		for _, w := range trWrongFiles() {
			t.Run(map[string]string{"": "master", "slave": "slave"}[role]+", "+w.name, func(t *testing.T) {
				t.Parallel()
				o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
				p := trMake(t, o)
				e := t.TempDir()
				pki := filepath.Join(e, "pki")
				legacy := filepath.Join(pki, "legacy-ca.crt")
				trWrite(t, e, p, o)
				trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p) // on a master: the files of its last start
				want := trItem5Line(role, w.make(t, p, legacy))
				before := rootTreeState(t, pki)
				var early bool
				var record string
				var changed []string
				r := trStart(t, e, trStartOpts{role: role, whole: true, hold: 40 * time.Second, onLine: func(r *gateRun) {
					time.Sleep(6 * time.Second) // one more look: it still waits
					early = r.reached()
					b, _ := os.ReadFile(trRecord(e))
					record = string(b)
					changed = rootDiff(before, rootTreeState(t, pki))
					_ = os.Remove(legacy)
					trWriteFile(t, legacy, p.legacy.pem())
				}})
				if errs := r.errors(); len(errs) != 1 || errs[0].text != want {
					t.Fatalf("lines %v\nwant exactly one\n  %q\nstderr:\n%s", errs, want, r.stderrText())
				}
				if early {
					t.Error("the start went on (REACHED) with the wrong file")
				}
				state := map[string]string{"": "root-state", "slave": "transition"}[role]
				if record != state+" "+want+"\n" {
					t.Errorf("the record start-wait is %q, want the state %s and the line", record, state)
				}
				if len(changed) != 0 {
					t.Errorf("the start wrote into pki/ while it waited: %v", changed)
				}
				if !r.exited || r.code != 0 || !r.reached() {
					t.Fatalf("with the genuine file back the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
				}
				trWantOpen(t, e, p, r)
				if _, err := os.Lstat(trRecord(e)); !os.IsNotExist(err) {
					t.Errorf("the record start-wait is still there after the wait (%v)", err)
				}
			})
		}
	}
}

// The genuine file passes, on a master and on a slave: the start goes on, silent, the transition open.
func TestTransition_Item5TheGenuineFilePasses(t *testing.T) {
	for _, role := range []string{"", "slave"} {
		t.Run("role "+role, func(t *testing.T) {
			o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
			r := trStart(t, e, trStartOpts{role: role, whole: true, hold: 2 * time.Second})
			trWantReachedSilently(t, r)
			trWantOpen(t, e, p, r)
		})
	}
}

// Item 5 never looks at a date: a genuine file that has ended passes it, and the start closes the transition, which is the way out of an ended
// old anchor.
func TestTransition_Item5AGenuineFileThatHasEndedPassesAndTheStartCloses(t *testing.T) {
	o := trOpts{legacyEnds: -2 * 24 * time.Hour, pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	r := trStart(t, e, trStartOpts{whole: true, hold: 2 * time.Second})
	trWantClosed(t, e, p, r, "pki/legacy-ca.crt ended on "+trEndText(p.legacy)+", and since then no certificate issued before the root can be accepted")
	trWantReachedSilently(t, r)
}

// The subject key identifier when pki/ca.crt has none: a file without one passes, a file with one waits.
func TestTransition_Item5TheIdentifierWhenTheIssuingCertificateHasNone(t *testing.T) {
	for _, c := range []struct {
		name    string
		both    bool
		differs string
	}{
		{"both have none", true, ""},
		{"only the old one has it", false, "it has a subject key identifier and pki/ca.crt has none"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := trOpts{}
			p := trMake(t, o)
			tmpl := trNoSKID(trCA("ca", 0x3333, p.ca.c.NotBefore, p.ca.c.NotAfter, nil))
			p.ca = trSign(t, tmpl, p.root.c, &p.issKey.PublicKey, p.rootKey)
			if c.both {
				l := trNoSKID(trLegacyTmpl(p))
				p.legacy = trSign(t, l, l, &p.issKey.PublicKey, p.issKey)
			}
			e := t.TempDir()
			trWrite(t, e, p, o)
			r := rootStart(t, e, rootStartOpts{limit: 20 * time.Second}) // the root-state block alone: the item itself
			if c.differs == "" {
				trWantReachedSilently(t, r)
				return
			}
			rootWantWaitLine(t, r, trItem5Line("", c.differs))
		})
	}
}

// The other side of the comparison cannot be read: the line names pki/ca.crt and does not send the operator to replace pki/legacy-ca.crt.
func TestTransition_Item5AnIssuingCertificateThatCannotBeReadIsNamed(t *testing.T) {
	p := trMake(t, trOpts{})
	e := t.TempDir()
	trWrite(t, e, p, trOpts{})
	trWriteFile(t, filepath.Join(e, "pki", "ca.crt"), []byte("not a certificate\n"))
	r := rootStart(t, e, rootStartOpts{limit: 20 * time.Second})
	rootWantWaitLine(t, r, "ERROR: the check of pki/legacy-ca.crt could not decide: the public key of ca.crt cannot be read (openssl status 1: ")
	if l := r.errors()[0].text; !strings.HasSuffix(l, "). It is not started.") || strings.Contains(l, "genuine") {
		t.Errorf("the line gives a way out that does not fit an unreadable pki/ca.crt: %q", l)
	}
}

// Where item 5 asks nothing, no openssl is needed: with an openssl that always fails, the root-state block of a master passes without the file,
// passes on an install with no root whatever the file is (nothing takes it there), and passes on a slave (which asks later).
func TestTransition_Item5AsksNothingOnAMasterWithoutTheFileOrWithoutARoot(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, o trOpts, role string, edit func(p *trPKI, legacy string)) *gateRun {
		p := trMake(t, o)
		e := t.TempDir()
		trWrite(t, e, p, o)
		edit(p, filepath.Join(e, "pki", "legacy-ca.crt"))
		return rootStart(t, e, rootStartOpts{role: role, path: bin, limit: 20 * time.Second})
	}
	t.Run("a master without the file", func(t *testing.T) {
		trWantReachedSilently(t, start(t, trOpts{}, "", func(p *trPKI, legacy string) { _ = os.Remove(legacy) }))
	})
	t.Run("a master without a root", func(t *testing.T) {
		trWantReachedSilently(t, start(t, trOpts{noRoot: true}, "", func(p *trPKI, legacy string) { trWriteFile(t, legacy, p.ca.pem()) }))
	})
	t.Run("a slave", func(t *testing.T) {
		trWantReachedSilently(t, start(t, trOpts{}, "slave", func(p *trPKI, legacy string) { trWriteFile(t, legacy, p.ca.pem()) }))
	})
	t.Run("the control: a master with the file asks", func(t *testing.T) {
		rootWantWaitLine(t, start(t, trOpts{}, "", func(p *trPKI, legacy string) {}), "ERROR: the check of pki/legacy-ca.crt could not decide: ")
	})
}

// A slave with an open transition and without its copy waits on the set check, and a sync brings a file (here by a rename, as a whole). The
// transition block above that wait had no file to ask, so the set wait asks item 5 of it: every wrong file keeps the start waiting, with the line
// of item 5 at the next look and in the record start-wait. Once the genuine file is there the same start goes on by itself.
func TestTransition_Item5AFileThatComesBackDuringTheSetWaitIsAsked(t *testing.T) {
	for _, w := range trWrongFiles() {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
			legacy, wrong, genuine := filepath.Join(e, "pki", "legacy-ca.crt"), filepath.Join(e, "wrong.crt"), filepath.Join(e, "genuine.crt")
			trWriteFile(t, wrong, p.legacy.pem())
			want := trItem5Line("slave", w.make(t, p, wrong))
			trMove(t, legacy, genuine)
			var early bool
			var record string
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 40 * time.Second, onLine: func(r *gateRun) {
				trMove(t, wrong, legacy)
				record = trWaitRecord(e, want)
				trOneMoreLook(t, r) // it still waits
				early = r.reached()
				trMove(t, genuine, legacy)
			}})
			if early {
				t.Error("the start went on (REACHED) with the wrong file")
			}
			if record != "transition "+want+"\n" {
				t.Errorf("the record start-wait is %q\nwant the state transition and\n  %q", record, want)
			}
			missing := gateCannot + "the certificate file pki/legacy-ca.crt cannot be read"
			if errs := r.errors(); len(errs) != 2 || errs[0].text != missing || errs[1].text != want {
				t.Fatalf("lines %v\nwant exactly\n  %q\n  %q\nstderr:\n%s", errs, missing, want, r.stderrText())
			}
			if !r.exited || r.code != 0 || !r.reached() {
				t.Fatalf("with the genuine file back the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
			}
			trWantOpen(t, e, p, r)
			if _, err := os.Lstat(trRecord(e)); !os.IsNotExist(err) {
				t.Errorf("the record start-wait is still there after the wait (%v)", err)
			}
		})
	}
}

// The file comes after the transition block has looked and before the set check does, so that the set check passes at its first run and there is no
// wait on the missing file: item 5 is asked all the same. The wrong file here is one the set check has nothing against.
func TestTransition_Item5AFileThatComesBetweenTheTransitionBlockAndTheSetCheckIsAsked(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
	legacy, wrong := filepath.Join(e, "pki", "legacy-ca.crt"), filepath.Join(e, "wrong.crt")
	want := trItem5Line("slave", trWrongFiles()[0].make(t, p, wrong))
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	const block = `transition_wait "${EASY_RSA_LOC}/pki" "${OVPN_ROLE:-master}"`
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 7 * time.Second,
		replace: map[string]string{block: block + "\nmv '" + wrong + "' '" + legacy + "'"}})
	if errs := r.errors(); r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
}

// trWrongGateFiles are the files of a slave with an open transition and a wrong copy that the set check has nothing against, for a run of the set
// check block alone (runGate), and the line of item 5 for it.
func trWrongGateFiles(t *testing.T) (map[string][]byte, string) {
	t.Helper()
	p := trMake(t, trOpts{})
	wrong := filepath.Join(t.TempDir(), "wrong.crt")
	want := trItem5Line("slave", trWrongFiles()[0].make(t, p, wrong))
	return map[string][]byte{
		"ca-chain.crt": trCat(p.root.pem(), p.legacy.pem()), "crl-bundle.pem": trCat(p.crl, p.rootCrl), "root-ca.crt": p.root.pem(), "ca.crt": p.ca.pem(),
		"legacy-ca.crt": rtRead(t, wrong), "issued/server.crt": p.server.pem()}, want
}

// A refusal of the set check that does not name pki/legacy-ca.crt keeps its own line, at the time it has today, also beside a wrong copy: item 5
// is asked once that refusal is gone.
func TestTransition_Item5LeavesARefusalOfTheSetCheckThatIsNotAboutTheFileItsLine(t *testing.T) {
	files, _ := trWrongGateFiles(t)
	files["crl-bundle.pem"] = nil
	r := runGate(t, gateOpts{role: "slave", files: files, hold: 7 * time.Second})
	wantWaits(t, r, gateCannot+"the CRL file pki/crl-bundle.pem cannot be read")
}

// The line of item 5 in the set wait comes again once per period (here 3 s, shorter than one retry, so at every look), and is the only line.
func TestTransition_Item5InTheSetWaitSaysItsLineOncePerPeriod(t *testing.T) {
	files, want := trWrongGateFiles(t)
	r := runGate(t, gateOpts{role: "slave", files: files, replace: map[string]string{"crl_set_period=120": "crl_set_period=3"}, hold: 12 * time.Second})
	errs := r.errors()
	if r.reached() || len(errs) < 2 || len(errs) > 3 {
		t.Fatalf("reached=%v, %d lines in 12 s, want 2 or 3; stderr:\n%s", r.reached(), len(errs), r.stderrText())
	}
	for _, l := range errs {
		if l.text != want {
			t.Errorf("line %q\nwant %q", l.text, want)
		}
	}
}

// The master closes the transition while the slave is in the set wait: the sync brings the CA file without the old certificate, and a copy of
// another key lies in pki/. By the test of 7.4 the copy is not asked: the start goes on.
func TestTransition_Item5IsNotAskedInTheSetWaitOnceTheTransitionIsClosed(t *testing.T) {
	o := trOpts{post: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
	pki := filepath.Join(e, "pki")
	bundle := filepath.Join(e, "crl-bundle.pem")
	trMove(t, filepath.Join(pki, "crl-bundle.pem"), bundle)
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 30 * time.Second, onLine: func(r *gateRun) {
		trWriteFile(t, filepath.Join(pki, "ca-chain.crt"), trCat(p.root.pem(), p.ca.pem()))
		trWriteFile(t, filepath.Join(pki, "legacy-ca.crt"), trAnotherKey(t).pem())
		trMove(t, bundle, filepath.Join(pki, "crl-bundle.pem")) // last: until now the set check refuses
	}})
	want := gateCannot + "the CRL file pki/crl-bundle.pem cannot be read"
	if errs := r.errors(); len(errs) != 1 || errs[0].text != want {
		t.Fatalf("lines %v\nwant exactly one\n  %q\nstderr:\n%s", errs, want, r.stderrText())
	}
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
}

// ---- v0.7.0: a new pki/ca-chain.crt that a sync brings while the slave is in the set wait gets the whole of the transition block

const trSlaveWay = "Close the transition on the master first: renew there, in the panel (Users, Renew), each certificate issued before the root that is still valid and let its grace end, or revoke it; the master's next start then closes the transition, and this slave goes on by itself once the sync has brought the new CA file (docs/ROOT-CA.md)."

// trLegacyEnding is the old certificate of p (key, subject, serial, key identifier) with another end date, from now.
func trLegacyEnding(t *testing.T, p *trPKI, ends time.Duration) trCert {
	t.Helper()
	tmpl := trLegacyTmpl(p)
	tmpl.NotAfter = time.Now().Truncate(time.Second).Add(ends)
	return trSign(t, tmpl, tmpl, &p.issKey.PublicKey, p.issKey)
}

// The slave waits because its copy is missing. A sync brings a new CA file that the transition block refuses, and the copy that belongs to it (or
// no copy yet): the start waits with the line of that check, in the log and in the record start-wait. Once a sync brings good files the same start
// goes on by itself.
func TestTransition_ACAFileThatComesDuringTheSetWaitGetsTheTransitionChecks(t *testing.T) {
	const day = 24 * time.Hour
	dup := func(i, j int) string {
		return fmt.Sprintf("ERROR: pki/ca-chain.crt holds two certificates with one subject, certificates %d and %d. OpenVPN does not load such a CA file. It is not started.", i, j)
	}
	twice := func(t *testing.T, p *trPKI) ([]byte, []byte, string) {
		return trCat(p.root.pem(), p.ca.pem(), p.legacy.pem()), p.legacy.pem(), dup(2, 3)
	}
	for _, c := range []struct {
		name string
		make func(t *testing.T, p *trPKI) (chain, legacy []byte, want string)
	}{
		{"two certificates of one subject", twice},
		{"two certificates of one subject, the copy still missing", func(t *testing.T, p *trPKI) ([]byte, []byte, string) {
			chain, _, want := twice(t, p)
			return chain, nil, want
		}},
		{"the old certificate ends in 10 days", func(t *testing.T, p *trPKI) ([]byte, []byte, string) {
			old := trLegacyEnding(t, p, 10*day+time.Hour)
			return trCat(p.root.pem(), old.pem()), old.pem(), "ERROR: pki/legacy-ca.crt ends on " + trEndText(old) + " (10 days). This server validates every client against it, and from that date every client is refused. It is not started. " + trSlaveWay
		}},
		{"the old certificate has ended", func(t *testing.T, p *trPKI) ([]byte, []byte, string) {
			old := trLegacyEnding(t, p, -2*day-time.Hour)
			return trCat(p.root.pem(), old.pem()), old.pem(), "ERROR: pki/legacy-ca.crt ended on " + trEndText(old) + " (2 days ago). This server validates every client against it, and from that date every client would be refused. It is not started. " + trSlaveWay
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := trOpts{pre: []time.Duration{300 * day}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			good := trCat(p.root.pem(), p.legacy.pem())
			trSlaveFiles(t, e, good, p)
			chain, legacy := filepath.Join(e, "pki", "ca-chain.crt"), filepath.Join(e, "pki", "legacy-ca.crt")
			if err := os.Remove(legacy); err != nil {
				t.Fatal(err)
			}
			put := func(path string, b []byte) { // whole, by a rename
				trWriteFile(t, filepath.Join(e, "arrives"), b)
				trMove(t, filepath.Join(e, "arrives"), path)
			}
			newChain, newLegacy, want := c.make(t, p)
			var early bool
			var record string
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 40 * time.Second, onLine: func(r *gateRun) {
				put(chain, newChain)
				if newLegacy != nil {
					put(legacy, newLegacy) // last: until now the set check refuses
				}
				record = trWaitRecord(e, want)
				trOneMoreLook(t, r) // it still waits
				early = r.reached()
				put(chain, good)
				put(legacy, p.legacy.pem())
			}})
			if early {
				t.Error("the start went on (REACHED) with the refused CA file")
			}
			if record != "transition "+want+"\n" {
				t.Errorf("the record start-wait is %q\nwant the state transition and\n  %q", record, want)
			}
			missing := gateCannot + "the certificate file pki/legacy-ca.crt cannot be read"
			if errs := r.errors(); len(errs) != 2 || errs[0].text != missing || errs[1].text != want {
				t.Fatalf("lines %v\nwant exactly\n  %q\n  %q\nstderr:\n%s", errs, missing, want, r.stderrText())
			}
			if !r.exited || r.code != 0 || !r.reached() {
				t.Fatalf("with good files the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
			}
			trWantOpen(t, e, p, r)
			if _, err := os.Lstat(trRecord(e)); !os.IsNotExist(err) {
				t.Errorf("the record start-wait is still there after the wait (%v)", err)
			}
		})
	}
}

// The same wait, and the sync brings a new CA file that is fine (the old certificate made again, 31 days left) with its genuine copy: the start goes
// on, and the only line is the one of the missing file.
func TestTransition_AGoodCAFileThatComesDuringTheSetWaitGoesOn(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
	chain, legacy := filepath.Join(e, "pki", "ca-chain.crt"), filepath.Join(e, "pki", "legacy-ca.crt")
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	old := trLegacyEnding(t, p, 31*24*time.Hour+time.Hour)
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 30 * time.Second, onLine: func(r *gateRun) {
		trWriteFile(t, chain, trCat(p.root.pem(), old.pem()))
		trWriteFile(t, legacy, old.pem())
	}})
	want := gateCannot + "the certificate file pki/legacy-ca.crt cannot be read"
	if errs := r.errors(); len(errs) != 1 || errs[0].text != want {
		t.Fatalf("lines %v\nwant exactly one\n  %q\nstderr:\n%s", errs, want, r.stderrText())
	}
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
}

// The two checks pass on the same files or the start does not go on: a sync that lands after the set check has passed and before the transition
// checks have (here the openssl of their first call moves a CRL file in that lacks the issuing CRL) sends the start back to the set check. The first
// look says that the file changed, the second what is wrong with it.
func TestTransition_ASyncBetweenTheTwoChecksOfTheSetWaitIsCheckedAgain(t *testing.T) {
	real, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	p := trMake(t, trOpts{})
	files := map[string][]byte{
		"ca-chain.crt": trCat(p.root.pem(), p.legacy.pem()), "crl-bundle.pem": trCat(p.crl, p.rootCrl), "root-ca.crt": p.root.pem(), "ca.crt": p.ca.pem(),
		"legacy-ca.crt": p.legacy.pem(), "issued/server.crt": p.server.pem(), "arrives": p.rootCrl}
	bin := t.TempDir()
	// -subject_hash without -issuer_hash is asked by the check for two certificates of one subject only
	wrapper := "#!/bin/sh\ncase \" $* \" in *' -issuer_hash '*) ;; *' -subject_hash '*) mv \"$PWD/pki/arrives\" \"$PWD/pki/crl-bundle.pem\" 2>/dev/null ;; esac\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	// the segment runs in the directory of the start; the wrapper needs the one that holds pki/
	r := runGate(t, gateOpts{role: "slave", files: files, path: bin, hold: 12 * time.Second, replace: map[string]string{"crl_set_retry=5": "cd \"${EASY_RSA_LOC}\"; crl_set_retry=5"}})
	if _, err := os.Stat(filepath.Join(r.dir, "pki", "arrives")); !os.IsNotExist(err) {
		t.Fatalf("the transition checks were not asked, so the sync never landed (%v); reached=%v", err, r.reached())
	}
	changed := trChangedLine("crl-bundle.pem")
	refused := gateRule + "no CRL in pki/crl-bundle.pem is signed by the key of certificate 2 of pki/ca-chain.crt. OpenVPN would accept a revoked certificate of that CA, so it is not started." + gateHint
	wantWaits(t, r, changed, refused)
}

// ---- v0.7.0: the set wait of a slave goes on only over files it read whole (finding R1 of the second audit). The panel's import writes a file by
// emptying it and copying into it (helpers.go), so a look can find it empty or cut, also when the bytes of the sync are the ones already there.

// trDuring makes the check fn of the set wait see pki/ca-chain.crt as an import under way leaves it: while <e>/hurt exists the file is set aside for
// the time of fn, and change (shell; $chain is the path) may put something in its place. Before and after fn the file is as it was, so that every
// other look sees the whole file. when is one more condition (shell), empty for none.
func trDuring(fn, when, change string) map[string]string {
	const call = "crl_set_wait\nset -x"
	if when == "" {
		when = "true"
	}
	return map[string]string{call: `eval "whole_$(declare -f ` + fn + `)"
` + fn + `() {
  local hurt=0 rc=0 chain="${EASY_RSA_LOC}/pki/ca-chain.crt"
  if [ -e "${EASY_RSA_LOC}/hurt" ] && ` + when + `; then
    hurt=1
    mv "${chain}" "${EASY_RSA_LOC}/kept"
    ` + change + `
  fi
  whole_` + fn + ` "$@" || rc=$?
  if [ "${hurt}" = 1 ]; then
    rmdir "${chain}" 2>/dev/null || rm -f "${chain}"
    mv "${EASY_RSA_LOC}/kept" "${chain}"
  fi
  return "${rc}"
}
` + call}
}

const (
	trPart     = `cp "${EASY_RSA_LOC}/part" "${chain}"`
	trOtherSum = "was read with another SHA-256 than at the start of this look: it was written meanwhile, or read in part"
)

func trChainCannot(why string) string {
	return "ERROR: the check of pki/ca-chain.crt could not decide: pki/ca-chain.crt " + why + ". It is not started."
}

func trRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Error(err)
	}
}

// The set check has passed, and the transition checks after it find pki/ca-chain.crt empty, cut, or not there, while its bytes are the same at both
// looks of the wait: the start waits, says so in the log and in the record start-wait, and goes on by itself once the file is read whole. Before,
// the check left such a file to the set check, which had already run, and the start went on.
func TestTransition_TheSetWaitNeverGoesOnOverACAFileThatWasNotReadWhole(t *testing.T) {
	for _, c := range []struct {
		name   string
		fn     string
		change string
		part   func(root, old []byte) []byte
		want   string
	}{
		{"empty", "transition_eval", trPart, func(root, old []byte) []byte { return nil }, "holds no certificate"},
		{"cut in the first certificate", "transition_eval", trPart, func(root, old []byte) []byte { return root[:len(root)/2] }, "is cut off: certificate 1 has no end line"},
		{"cut in the second certificate", "transition_eval", trPart, func(root, old []byte) []byte { return trCat(root, old[:len(old)/2]) }, "is cut off: certificate 2 has no end line"},
		{"cut right before the end line", "transition_eval", trPart, func(root, old []byte) []byte {
			return trCat(root, old[:bytes.Index(old, []byte("-----END CERTIFICATE-----"))])
		}, "is cut off: certificate 2 has no end line"},
		{"cut between the two certificates", "transition_eval", trPart, func(root, old []byte) []byte { return root }, trOtherSum},
		{"not there", "transition_eval", ":", nil, "cannot be read"},
		{"not a file", "transition_eval", `mkdir "${chain}"`, nil, "cannot be read"},
		{"empty for the open test of item 5 only", "transition_legacy_slave", trPart, func(root, old []byte) []byte { return nil }, "holds no certificate"},
		{"cut between the two certificates for the open test of item 5 only", "transition_legacy_slave", trPart, func(root, old []byte) []byte { return root }, trOtherSum},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
			hurt := filepath.Join(e, "hurt")
			trWriteFile(t, hurt, nil)
			if c.part != nil {
				trWriteFile(t, filepath.Join(e, "part"), c.part(p.root.pem(), p.legacy.pem()))
			}
			want := trChainCannot(c.want)
			var early bool
			var record string
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, gate: trDuring(c.fn, "", c.change), hold: 30 * time.Second, onLine: func(r *gateRun) {
				time.Sleep(time.Second)
				record = trWaitRecord(e, want)
				early = r.reached()
				trRemove(t, hurt) // the wait sleeps now: the file is whole at the next look
			}})
			if errs := r.errors(); early || len(errs) != 1 || errs[0].text != want {
				t.Fatalf("reached before the file was whole=%v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", early || len(errs) == 0 && r.reached(), errs, want, r.stderrText())
			}
			if record != "transition "+want+"\n" {
				t.Errorf("the record start-wait is %q\nwant the state transition and\n  %q", record, want)
			}
			trWantWentOn(t, e, r)
		})
	}
}

// trWantWentOn: the start of a run with o.whole went on, and its record start-wait is gone.
func trWantWentOn(t *testing.T, e string, r *gateRun) {
	t.Helper()
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
	if _, err := os.Lstat(trRecord(e)); !os.IsNotExist(err) {
		t.Errorf("the record start-wait is still there after the wait (%v)", err)
	}
}

// What such a read hides: the old certificate ends in 10 days, which the set check has nothing against, and the check that refuses it reads the
// root only. The start waits.
func TestTransition_ACutCAFileDoesNotHideAnOldCertificateNearItsEnd(t *testing.T) {
	p := trMake(t, trOpts{legacyEnds: 10 * 24 * time.Hour})
	files := map[string][]byte{
		"ca-chain.crt": trCat(p.root.pem(), p.legacy.pem()), "crl-bundle.pem": trCat(p.crl, p.rootCrl), "root-ca.crt": p.root.pem(), "ca.crt": p.ca.pem(),
		"legacy-ca.crt": p.legacy.pem(), "issued/server.crt": p.server.pem(), "../hurt": {}, "../part": p.root.pem()}
	r := runGate(t, gateOpts{role: "slave", files: files, replace: trDuring("transition_eval", "", trPart), hold: 7 * time.Second})
	wantWaits(t, r, trChainCannot(trOtherSum))
}

// The same for the check of two certificates of one subject, on a slave that has no copy of the old certificate, so that no later check of the look
// reads the file: it holds the issuing certificate and its renewal, which the set check has nothing against. Only the read of the check itself is hurt.
func TestTransition_ACutCAFileDoesNotHideTwoCertificatesOfOneSubject(t *testing.T) {
	p := trMake(t, trOpts{})
	tmpl := trCA("ca", 0x3334, time.Now().AddDate(0, 0, -1), time.Now().AddDate(3, 0, 0), p.ca.c.SubjectKeyId)
	renewed := trSign(t, tmpl, p.root.c, &p.issKey.PublicKey, p.rootKey)
	for _, c := range []struct {
		name string
		part []byte
		want string
	}{
		{"the control: read whole", trCat(p.root.pem(), p.ca.pem(), renewed.pem()), gateTwoOfOneSubject},
		{"empty", []byte{}, trChainCannot("holds no certificate")},
		{"cut before the second of the two", trCat(p.root.pem(), p.ca.pem()), trChainCannot(trOtherSum)},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string][]byte{
				"ca-chain.crt": trCat(p.root.pem(), p.ca.pem(), renewed.pem()), "crl-bundle.pem": trCat(p.crl, p.rootCrl), "root-ca.crt": p.root.pem(), "ca.crt": p.ca.pem(),
				"issued/server.crt": p.server.pem(), "../hurt": {}, "../part": c.part}
			r := runGate(t, gateOpts{role: "slave", files: files, replace: trDuring("transition_read_blocks", `[ "${FUNCNAME[1]}" = transition_cafile ]`, trPart), hold: 7 * time.Second})
			wantWaits(t, r, c.want)
		})
	}
}

// The set check asks whether the transition is open too, to know whether the chain of the old certificate is owed. Cut between the two
// certificates, the file looks like the one of a closed transition: the second verify is made all the same (here it refuses the set).
func TestTransition_ACutCAFileDoesNotDropTheSecondVerifyOfASlave(t *testing.T) {
	files := gateFiles(t)
	files["ca-chain.crt"] = gateCat(t, "root.crt", "legacy.crt")
	files["crl-bundle.pem"] = gateCat(t, "iss-serial.pem", "root-crl.pem")
	files["../hurt"], files["../part"] = []byte{}, gateRead(t, "root.crt")
	r := runGate(t, gateOpts{role: "slave", files: files, replace: trDuring("transition_open", `[ "${BASH_SUBSHELL}" -gt 0 ]`, trPart), hold: 7 * time.Second})
	wantWaits(t, r, "ERROR: openssl verify -crl_check_all does not say OK for pki/issued/server.crt through pki/legacy-ca.crt with pki/crl-bundle.pem: error 3 at 0 depth lookup: unable to get certificate CRL. It is not started.")
}

// A certificate without its end line is an incomplete read for whoever asks: "cannot tell", never a file with one certificate less. The control: the
// whole files are open and closed.
func TestTransition_TheOpenTestDoesNotReadACutFileAsAClosedTransition(t *testing.T) {
	p := trMake(t, trOpts{})
	root, ca, old := p.root.pem(), p.ca.pem(), p.legacy.pem()
	for _, c := range []struct {
		name  string
		chain []byte
		want  string
	}{
		{"open", trCat(root, old), "0 "},
		{"closed", trCat(root, ca), "1 "},
		{"cut in the old certificate", trCat(root, old[:len(old)-30]), "2 pki/ca-chain.crt is cut off: certificate 2 has no end line"},
		{"cut without a line end", trCat(root, old[:100]), "2 pki/ca-chain.crt is cut off: certificate 2 has no end line"},
		{"a begin line inside a certificate", trCat(root[:200], []byte("\n"), ca), "2 pki/ca-chain.crt is cut off: certificate 1 has no end line"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := t.TempDir()
			trWrite(t, e, p, trOpts{})
			trSlaveFiles(t, e, c.chain, p)
			script := filepath.Join(t.TempDir(), "ask.sh")
			trWriteFile(t, script, []byte("set -e\n. '"+filepath.Join(gateSrc(t), "setup", "transition.sh")+"'\nrc=0\ntransition_open '"+filepath.Join(e, "pki")+"' || rc=$?\nprintf '%s %s' \"${rc}\" \"${transition_why}\"\n"))
			out, err := exec.Command("bash", script).CombinedOutput()
			if err != nil || string(out) != c.want {
				t.Errorf("got %q (%v)\nwant %q", out, err, c.want)
			}
		})
	}
}

// A CA file that is cut and stays so is refused by the set check, with its own line, as before: the transition block leaves it to that check.
func TestTransition_ACAFileThatStaysCutWaitsWithTheLineOfTheSetCheck(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e := t.TempDir()
	trWrite(t, e, p, o)
	old := p.legacy.pem()
	trSlaveFiles(t, e, trCat(p.root.pem(), old[:len(old)/2]), p)
	want := gateCannot + "the CA file pki/ca-chain.crt is cut off: PEM block 2 has no end line"
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 7 * time.Second})
	if errs := r.errors(); r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
}

// A slave goes on only when the SHA-256 of every file its checks read is known: a sha256sum that fails for one of them, or prints nothing or a part
// of its answer, makes the start wait with a line that names the file. Once it answers again the same start goes on. Before, two failed samples
// were two equal ones.
func TestTransition_ASampleOfTheFilesThatFailsIsNoSample(t *testing.T) {
	real, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Fatal(err)
	}
	type row struct{ name, file, how, why string }
	var rows []row
	for _, f := range []string{"ca-chain.crt", "crl-bundle.pem", "ca.crt", "issued/server.crt", "legacy-ca.crt", "root-ca.crt", "root-crl.pem", "root-ca.id"} {
		rows = append(rows, row{f + " fails", f, "exit 1", "(sha256sum status 1)"})
	}
	rows = append(rows,
		row{"no answer, status 0", "ca-chain.crt", "exit 0", "(sha256sum status 0)"},
		row{"a part of the answer, status 0", "crl-bundle.pem", "printf 0123456789abcdef; exit 0", "(sha256sum status 0)"},
		row{"the whole answer, status 1", "crl-bundle.pem", "'" + real + "' \"$@\"; exit 1", "(sha256sum status 1)"})
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := trMake(t, trOpts{})
			sum := sha256.Sum256(p.root.pem())
			files := map[string][]byte{
				"ca-chain.crt": trCat(p.root.pem(), p.legacy.pem()), "crl-bundle.pem": trCat(p.crl, p.rootCrl), "root-ca.crt": p.root.pem(), "ca.crt": p.ca.pem(),
				"legacy-ca.crt": p.legacy.pem(), "issued/server.crt": p.server.pem(), "root-crl.pem": p.rootCrl, "root-ca.id": []byte(hex.EncodeToString(sum[:]) + "\n")}
			bin := t.TempDir()
			broken := filepath.Join(bin, "broken")
			trWriteFile(t, broken, nil)
			stub := "#!/bin/sh\ncase \" $* \" in *[/\\ ]" + c.file + "\\ *) if [ -e '" + broken + "' ]; then " + c.how + "; fi ;; esac\nexec '" + real + "' \"$@\"\n"
			if err := os.WriteFile(filepath.Join(bin, "sha256sum"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			want := "ERROR: the check of the files in pki/ could not decide: the SHA-256 of pki/" + c.file + " cannot be told " + c.why + ". It is not started."
			var early bool
			r := runGate(t, gateOpts{role: "slave", files: files, path: bin, hold: 30 * time.Second, onLine: func(r *gateRun) {
				time.Sleep(6 * time.Second) // one more look: it still waits
				early = r.reached()
				trRemove(t, broken)
			}})
			if errs := r.errors(); early || len(errs) != 1 || errs[0].text != want {
				t.Fatalf("reached while sha256sum failed=%v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", early || len(errs) == 0 && r.reached(), errs, want, r.stderrText())
			}
			if !r.exited || r.code != 0 || !r.reached() {
				t.Fatalf("the start did not go on once sha256sum answered: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
			}
		})
	}
}

// A file that is not there is no failure: what lies in the place of the copy of a slave whose master has closed the transition is not asked, and the
// start goes on, also with a link that points nowhere or a directory there.
func TestTransition_WhatIsNoFileInThePlaceOfAStaleCopyDoesNotHoldTheStart(t *testing.T) {
	for name, put := range map[string]func(path string) error{
		"nothing":                    func(path string) error { return nil },
		"a link that points nowhere": func(path string) error { return os.Symlink("/nowhere/legacy-ca.crt", path) },
		"a directory":                func(path string) error { return os.Mkdir(path, 0o755) },
	} {
		t.Run(name, func(t *testing.T) {
			p := trMake(t, trOpts{})
			e := t.TempDir()
			trWrite(t, e, p, trOpts{})
			trSlaveFiles(t, e, trCat(p.root.pem(), p.ca.pem()), p)
			legacy := filepath.Join(e, "pki", "legacy-ca.crt")
			trRemove(t, legacy)
			if err := put(legacy); err != nil {
				t.Fatal(err)
			}
			trWantReachedSilently(t, trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 2 * time.Second}))
		})
	}
}

func trChangedLine(file string) string {
	return "ERROR: pki/" + file + " changed while this start checked the files in pki/, so the checks did not all see the same files. It is not started. They run again every 5 seconds, and this start goes on by itself once the files stay as they are."
}

// trChanging lets a file of pki/ change (a line end more, which no check minds) between the set check and the transition checks of every look, while
// <e>/hurt exists, and counts the looks in <e>/looks.
func trChanging(file string) map[string]string {
	const call = "crl_set_wait\nset -x"
	return map[string]string{call: `eval "whole_$(declare -f transition_eval)"
transition_eval() {
  echo x >>"${EASY_RSA_LOC}/looks"
  [ ! -e "${EASY_RSA_LOC}/hurt" ] || echo >>"${EASY_RSA_LOC}/pki/` + file + `"
  whole_transition_eval "$@"
}
` + call}
}

// The files change at every look while each check passes: the start waits, with a line and the record start-wait, and looks once per retry (5 s), not
// at full speed. Once the files stay as they are it goes on. root-crl.pem and root-ca.id say, with root-ca.crt, whether the install has a root.
func TestTransition_FilesThatKeepChangingAreARecordedAndThrottledWait(t *testing.T) {
	for _, c := range []struct{ file, state, want string }{
		{"crl-bundle.pem", "files", trChangedLine("crl-bundle.pem")},
		{"root-crl.pem", "files", trChangedLine("root-crl.pem")},
		{"root-ca.id", "files", trChangedLine("root-ca.id")},
		{"legacy-ca.crt", "files", trChangedLine("legacy-ca.crt")}, // the transition is open: the copy is one of the files
		{"ca-chain.crt", "transition", trChainCannot(trOtherSum)},  // the transition checks see it first
	} {
		t.Run(c.file, func(t *testing.T) {
			t.Parallel()
			o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e := t.TempDir()
			trWrite(t, e, p, o)
			trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
			hurt := filepath.Join(e, "hurt")
			trWriteFile(t, hurt, nil)
			var early bool
			var record string
			var looks int
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, gate: trChanging(c.file), limit: 20 * time.Second, hold: 40 * time.Second, onLine: func(r *gateRun) {
				time.Sleep(12 * time.Second)
				b, _ := os.ReadFile(filepath.Join(e, "looks"))
				looks = strings.Count(string(b), "x")
				record = trWaitRecord(e, c.want)
				early = r.reached()
				trRemove(t, hurt)
			}})
			if errs := r.errors(); early || len(errs) != 1 || errs[0].text != c.want {
				b, _ := os.ReadFile(filepath.Join(e, "looks"))
				t.Fatalf("reached=%v, %d looks in %v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", r.reached(), strings.Count(string(b), "x"), r.elapsed, errs, c.want, r.stderrText())
			}
			if looks < 2 || looks > 4 {
				t.Errorf("%d looks in the 12 s after the line; want one every 5 s (2 to 4)", looks)
			}
			if record != c.state+" "+c.want+"\n" {
				t.Errorf("the record start-wait is %q\nwant the state %s and\n  %q", record, c.state, c.want)
			}
			trWantWentOn(t, e, r)
		})
	}
}

// The line of a change comes again once per period (here 3 s, shorter than one retry, so at every look).
func TestTransition_FilesThatKeepChangingAreSaidOncePerPeriod(t *testing.T) {
	p := trMake(t, trOpts{})
	files := map[string][]byte{
		"ca-chain.crt": trCat(p.root.pem(), p.legacy.pem()), "crl-bundle.pem": trCat(p.crl, p.rootCrl), "root-ca.crt": p.root.pem(), "ca.crt": p.ca.pem(),
		"legacy-ca.crt": p.legacy.pem(), "issued/server.crt": p.server.pem(), "../hurt": {}}
	replace := trChanging("crl-bundle.pem")
	replace["crl_set_period=120"] = "crl_set_period=3"
	r := runGate(t, gateOpts{role: "slave", files: files, replace: replace, limit: 20 * time.Second, hold: 12 * time.Second})
	errs := r.errors()
	if r.reached() || len(errs) < 2 || len(errs) > 3 {
		t.Fatalf("reached=%v, %d lines in 12 s, want 2 or 3; stderr:\n%s", r.reached(), len(errs), r.stderrText())
	}
	for _, l := range errs {
		if l.text != trChangedLine("crl-bundle.pem") {
			t.Errorf("line %q\nwant %q", l.text, trChangedLine("crl-bundle.pem"))
		}
	}
}

// trOneMoreLook waits until the start, which waits, has looked once more and sleeps again (the sleep of 5 s between two looks is a new process). What
// the caller then does to the files falls between two looks: a file that changes during one gets a line of its own.
func trOneMoreLook(t *testing.T, r *gateRun) {
	t.Helper()
	asleep := func() int {
		for _, pid := range gateSession(r.sid) {
			if b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); string(b) == "sleep\x005\x00" {
				return pid
			}
		}
		return 0
	}
	first := 0
	for i := 0; i < 1200; i++ {
		if pid := asleep(); first == 0 {
			first = pid
		} else if pid != 0 && pid != first {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the start did not look again within a minute")
}

func trMove(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// ---- v0.7.0: what the set check itself reads (the rest of finding R1 in the third audit), and the copy that a closed transition does not need
// (finding R2)

// trPrepare is a slave with the files of p in pki/, chain as its CA file, and <e>/hurt, which a hook of the rows below asks for.
func trPrepare(t *testing.T, p *trPKI, o trOpts, chain []byte) (e, hurt string) {
	t.Helper()
	e = t.TempDir()
	trWrite(t, e, p, o)
	trSlaveFiles(t, e, chain, p)
	hurt = filepath.Join(e, "hurt")
	trWriteFile(t, hurt, nil)
	return e, hurt
}

// trWantOneWait runs a slave whose first look must wait with the line want in the state of the record start-wait. The cause is <e>/hurt: it goes away
// while the wait sleeps, and the same start goes on.
func trWantOneWait(t *testing.T, e, state, want string, gate map[string]string) {
	t.Helper()
	var early bool
	var record string
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, gate: gate, hold: 30 * time.Second, onLine: func(r *gateRun) {
		time.Sleep(time.Second)
		record = trWaitRecord(e, want)
		early = r.reached()
		trRemove(t, filepath.Join(e, "hurt"))
	}})
	if errs := r.errors(); early || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached before the cause was gone=%v, lines %v\nwant the start to wait with\n  %q\nstderr:\n%s", early || len(errs) == 0 && r.reached(), errs, want, r.stderrText())
	}
	if record != state+" "+want+"\n" {
		t.Errorf("the record start-wait is %q\nwant the state %s and\n  %q", record, state, want)
	}
	trWantWentOn(t, e, r)
}

const trInTheSetCheck = `[ "${BASH_SUBSHELL}" -gt 0 ]` // the open test of the set check is asked in a process of its own

// The first question of the set check, whether the transition is open, finds pki/ca-chain.crt empty, cut or not there, and the file is whole again
// for all that comes after it: the set check passes on both chains, and so do the transition checks. The start waits all the same, with the line of
// that question. Before, its answer was lost and the start went on.
func TestTransition_AnOpenTestThatCannotTellWaitsThoughTheSetCheckPasses(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	root, old := p.root.pem(), p.legacy.pem()
	for _, c := range []struct {
		name, change string
		part         []byte
		want         string
	}{
		{"empty", trPart, []byte{}, "holds no certificate"},
		{"cut in the second certificate", trPart, trCat(root, old[:len(old)/2]), "is cut off: certificate 2 has no end line"},
		{"cut between the two certificates", trPart, root, trOtherSum},
		{"not there", ":", nil, "cannot be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, _ := trPrepare(t, p, o, trCat(root, old))
			trWriteFile(t, filepath.Join(e, "part"), c.part)
			trWantOneWait(t, e, "transition", trChainCannot(c.want), trDuring("transition_open", trInTheSetCheck, c.change))
		})
	}
}

// trHookedOpen makes the open test of the set check find something else in pki/ (shell, before and after it) while <e>/hurt exists.
func trHookedOpen(before, after string) map[string]string {
	const call = "crl_set_wait\nset -x"
	return map[string]string{call: `eval "whole_$(declare -f transition_open)"
transition_open() {
  local rc=0 pki="${EASY_RSA_LOC}/pki"
  if ! { ` + trInTheSetCheck + ` && [ -e "${EASY_RSA_LOC}/hurt" ]; }; then
    whole_transition_open "$@"
    return
  fi
  ` + before + `
  whole_transition_open "$@" || rc=$?
  ` + after + `
  return "${rc}"
}
` + call}
}

// The same question finds another pki/ca.crt than every other look and says "closed" of an open transition, so the chain of the old certificate is
// not asked. The transition checks after it say "open": two answers in one look are no answer, and the start waits.
func TestTransition_TwoAnswersWhetherTheTransitionIsOpenAreAWait(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e, _ := trPrepare(t, p, o, trCat(p.root.pem(), p.legacy.pem()))
	trWriteFile(t, filepath.Join(e, "other.crt"), trAnotherKey(t).pem())
	trWantOneWait(t, e, "transition", "ERROR: the check of pki/ca-chain.crt could not decide: two reads of one look did not agree whether the transition is open, so a file in pki/ was written meanwhile. It is not started.",
		trHookedOpen(`mv "${pki}/ca.crt" "${EASY_RSA_LOC}/ca.kept"; cp "${EASY_RSA_LOC}/other.crt" "${pki}/ca.crt"`, `mv "${EASY_RSA_LOC}/ca.kept" "${pki}/ca.crt"`))
}

const (
	trSetCheckOtherSum = gateCannot + "the CA file pki/ca-chain.crt was read with another SHA-256 than at the start of this look: it was written meanwhile, or read in part"
	trSetCheckNoSum    = gateCannot + "the SHA-256 of the CA file pki/ca-chain.crt cannot be told (sha256sum status %d)"
)

// The set check splits the bytes that the look goes by, or the start waits: while the check runs, and only then, pki/ca-chain.crt is another file.
// Before, the first two went on: the check has nothing against either of them.
func TestTransition_TheSetCheckReadsTheCAFileOfTheLook(t *testing.T) {
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	root, ca, old := p.root.pem(), p.ca.pem(), p.legacy.pem()
	for _, c := range []struct {
		name string
		part []byte
	}{
		{"the file of a closed transition", trCat(root, ca)},
		{"without its last line", trCat(root, old)},
		{"cut between the two certificates", root},
		{"cut in the second certificate", trCat(root, old[:len(old)/2])},
		{"empty", []byte{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, _ := trPrepare(t, p, o, trCat(root, old, []byte("\n")))
			trWriteFile(t, filepath.Join(e, "part"), c.part)
			trWriteFile(t, filepath.Join(e, "tool.sh"), []byte(`if [ -e hurt ]; then
  mv pki/ca-chain.crt kept
  cp part pki/ca-chain.crt
fi
rc=0
bash "${real_tool}" "$@" || rc=$?
if [ -e kept ]; then
  mv kept pki/ca-chain.crt
fi
exit "${rc}"
`))
			trWantOneWait(t, e, "files", trSetCheckOtherSum, map[string]string{
				"crl_set_wait\nset -x": "export real_tool=${crl_set_tool}\ncrl_set_tool=${EASY_RSA_LOC}/tool.sh\ncrl_set_wait\nset -x"})
		})
	}
}

// A sha256sum that does not answer the set check (its input is a file; the transition checks give it a pipe, and the look a name) is a wait too.
func TestTransition_ASetCheckThatCannotTellTheBytesItReadsWaits(t *testing.T) {
	real, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Fatal(err)
	}
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	for _, c := range []struct {
		name, how string
		status    int
	}{
		{"fails", "exit 1", 1},
		{"no answer, status 0", "exit 0", 0},
		{"a part of the answer, status 0", "printf 0123456789abcdef; exit 0", 0},
		{"the whole answer, status 1", "'" + real + "'; exit 1", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, hurt := trPrepare(t, p, o, trCat(p.root.pem(), p.legacy.pem()))
			trStub(t, e, "sha256sum", "if [ $# = 0 ] && [ -f /dev/stdin ] && [ -e '"+hurt+"' ]; then "+c.how+"; fi\nexec '"+real+"' \"$@\"")
			trWantOneWait(t, e, "files", fmt.Sprintf(trSetCheckNoSum, c.status), trStubPath)
		})
	}
}

// trStub writes a command that stands in for the tool name into <e>/bin; trStubPath puts that directory in front of PATH for the set wait.
func trStub(t *testing.T, e, name, body string) {
	t.Helper()
	trWriteFile(t, filepath.Join(e, "bin", name), []byte("#!/bin/sh\n"+body+"\n"))
	if err := os.Chmod(filepath.Join(e, "bin", name), 0o755); err != nil {
		t.Fatal(err)
	}
}

var trStubPath = map[string]string{"crl_set_wait\nset -x": "PATH=${EASY_RSA_LOC}/bin:${PATH}\ncrl_set_wait\nset -x"}

// The argument of setup/crl-set-check.sh by itself: with the SHA-256 of the file the check says what it says without it; with another it ends 3; what
// is no SHA-256 is a wrong argument.
func TestTransition_TheSetCheckTakesTheSHA256OfTheCAFile(t *testing.T) {
	ca, crl := filepath.Join(gatePKI(t), "root.crt"), filepath.Join(gatePKI(t), "root-crl.pem")
	sum := sha256.Sum256(gateRead(t, "root.crt"))
	good := hex.EncodeToString(sum[:])
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"its own", []string{"--ca-sha256", good}, 0, ""},
		{"another", []string{"--ca-sha256", strings.Repeat("0", 64)}, 3, gateCannot + "the CA file " + ca + " was read with another SHA-256 than at the start of this look: it was written meanwhile, or read in part\n"},
		{"a part of it", []string{"--ca-sha256", good[:63]}, 2, gateCannot + "--ca-sha256 needs a SHA-256 of 64 hexadecimal digits"},
		{"empty", []string{"--ca-sha256", ""}, 2, gateCannot + "--ca-sha256 needs a SHA-256 of 64 hexadecimal digits"},
		{"no value", []string{"--ca-sha256"}, 2, gateCannot + "--ca-sha256 needs a SHA-256 of 64 hexadecimal digits"},
		{"twice", []string{"--ca-sha256", good, "--ca-sha256", good}, 2, gateCannot + "--ca-sha256 was given twice"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := runCRLSetWith(t, crlSetRun{script: filepath.Join(gateSrc(t), "setup", "crl-set-check.sh")}, crlSetEnv(), append([]string{"--ca", ca, "--crl", crl}, c.args...)...)
			if r.code != c.code || r.stdout != "" || !strings.HasPrefix(r.stderr, c.want) || (c.want == "") != (r.stderr == "") || strings.Count(r.stderr, "\n") > 1 {
				t.Errorf("status %d, stdout %q, stderr %q\nwant status %d and %q", r.code, r.stdout, r.stderr, c.code, c.want)
			}
		})
	}
	// what has that SHA-256 is what is judged: the file is another one as soon as the SHA-256 has been taken
	t.Run("written after the read", func(t *testing.T) {
		real, err := exec.LookPath("sha256sum")
		if err != nil {
			t.Fatal(err)
		}
		e := t.TempDir()
		live := filepath.Join(e, "ca-chain.crt")
		trWriteFile(t, live, gateRead(t, "root.crt"))
		trStub(t, e, "sha256sum", "'"+real+"' \"$@\"\necho 'not a certificate' >'"+live+"'")
		r := runCRLSetWith(t, crlSetRun{script: filepath.Join(gateSrc(t), "setup", "crl-set-check.sh")}, []string{"PATH=" + filepath.Join(e, "bin") + ":" + os.Getenv("PATH")},
			"--ca", live, "--ca-sha256", good, "--crl", crl)
		if b := rtRead(t, live); string(b) != "not a certificate\n" || r.code != 0 || r.stderr != "" {
			t.Errorf("status %d, stderr %q, the file is now %q; want a pass over the bytes that were read", r.code, r.stderr, b)
		}
	})
}

// trUnreadable puts a regular file whose contents cannot be read, for root neither, in the place of path: its modes and its type say nothing of it.
func trUnreadable(t *testing.T, path string) {
	t.Helper()
	_ = os.Remove(path)
	if err := os.Symlink("/proc/self/mem", path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("%s is no regular file (%v)", path, err)
	}
	if b, err := os.ReadFile(path); err == nil {
		t.Fatalf("%s can be read (%d bytes)", path, len(b))
	}
}

// A slave whose master has closed the transition, or that has no root, does not need its copy of the old certificate, and nothing sends that file again:
// a copy whose contents cannot be read, or whose SHA-256 cannot be told, does not end, or is another at every look, does not hold the start. Before, it
// waited for ever.
func TestTransition_AStaleCopyThatCannotBeReadDoesNotHoldTheStart(t *testing.T) {
	real, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Fatal(err)
	}
	asked := func(then string) func(t *testing.T, e, legacy string) {
		return func(t *testing.T, e, legacy string) {
			trStub(t, e, "sha256sum", "case \" $* \" in *legacy-ca.crt\\ *) "+then+" ;; esac\nexec '"+real+"' \"$@\"")
		}
	}
	for _, c := range []struct {
		name string
		make func(t *testing.T, e, legacy string)
	}{
		{"its contents cannot be read", func(t *testing.T, e, legacy string) { trUnreadable(t, legacy) }},
		{"sha256sum fails", asked("exit 1")},
		{"sha256sum fails at the last look only", asked(`[ ! -e "${0%/bin/*}/once" ] || exit 1; : >"${0%/bin/*}/once"`)},
		{"sha256sum does not end", asked("exec sleep 300")},
		{"another at every look", asked(`echo x >>"${0%/bin/*}/pki/legacy-ca.crt"`)},
	} {
		for _, noRoot := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, no root=%v", c.name, noRoot), func(t *testing.T) {
				t.Parallel()
				o := trOpts{noRoot: noRoot, post: []time.Duration{300 * 24 * time.Hour}}
				p := trMake(t, o)
				chain := trCat(p.root.pem(), p.ca.pem())
				if noRoot {
					chain = p.legacy.pem()
				}
				e, _ := trPrepare(t, p, o, chain)
				legacy := filepath.Join(e, "pki", "legacy-ca.crt")
				trWriteFile(t, legacy, p.legacy.pem())
				if noRoot {
					trWriteFile(t, filepath.Join(e, "pki", "crl-bundle.pem"), p.crl)
				}
				c.make(t, e, legacy)
				trWantReachedSilently(t, trStart(t, e, trStartOpts{role: "slave", whole: true, gate: trStubPath, limit: 40 * time.Second, hold: 2 * time.Second}))
			})
		}
	}
}

// The other files of a closed slave are needed as before: one whose SHA-256 cannot be told is a wait, beside a copy that cannot be read too.
func TestTransition_AClosedSlaveStillNeedsEveryOtherFile(t *testing.T) {
	real, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Fatal(err)
	}
	o := trOpts{post: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	for _, f := range []string{"ca-chain.crt", "crl-bundle.pem", "ca.crt", "issued/server.crt", "root-ca.crt", "root-crl.pem", "root-ca.id"} {
		t.Run(f, func(t *testing.T) {
			t.Parallel()
			e, hurt := trPrepare(t, p, o, trCat(p.root.pem(), p.ca.pem()))
			trUnreadable(t, filepath.Join(e, "pki", "legacy-ca.crt"))
			trStub(t, e, "sha256sum", "case \" $* \" in *pki/"+f+"\\ *) [ ! -e '"+hurt+"' ] || exit 1 ;; esac\nexec '"+real+"' \"$@\"")
			trWantOneWait(t, e, "files", "ERROR: the check of the files in pki/ could not decide: the SHA-256 of pki/"+f+" cannot be told (sha256sum status 1). It is not started.", trStubPath)
		})
	}
}

// While the transition is open the copy is needed: one whose SHA-256 cannot be told at the first look at it, or at the last one only, is a wait.
func TestTransition_ACopyWhoseSHA256CannotBeToldHoldsAnOpenSlave(t *testing.T) {
	real, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Fatal(err)
	}
	o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	for name, which := range map[string]string{"at the first look at it": "-eq 1", "at the last look at it only": "-eq 2", "at both": "-gt 0"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, hurt := trPrepare(t, p, o, trCat(p.root.pem(), p.legacy.pem()))
			trStub(t, e, "sha256sum", "case \" $* \" in *pki/legacy-ca.crt\\ *) if [ -e '"+hurt+"' ]; then echo x >>'"+e+"/asked'; [ ! \"$(wc -l <'"+e+"/asked')\" "+which+" ] || exit 1; fi ;; esac\nexec '"+real+"' \"$@\"")
			trWantOneWait(t, e, "files", "ERROR: the check of the files in pki/ could not decide: the SHA-256 of pki/legacy-ca.crt cannot be told (sha256sum status 1). It is not started.", trStubPath)
		})
	}
}

// The transition opens while a closed slave with a copy that cannot be read looks: the sync brings the CA file with the old certificate at one place
// of the look or another. "Closed" was true of the file before, and says nothing of this one: the start waits, first for the file that changed, then
// for the copy, and goes on once the genuine copy is there.
func TestTransition_ATransitionThatOpensDuringALookNeedsTheCopy(t *testing.T) {
	const call = "crl_set_wait\nset -x"
	const arrives = `if [ -e "${EASY_RSA_LOC}/arrives" ]; then mv "${EASY_RSA_LOC}/arrives" "${EASY_RSA_LOC}/pki/ca-chain.crt"; fi`
	hook := func(before, after string) map[string]string {
		return map[string]string{call: "eval \"whole_$(declare -f transition_eval)\"\ntransition_eval() {\n  local rc=0\n  " + before + "\n  whole_transition_eval \"$@\" || rc=$?\n  " + after + "\n  return \"${rc}\"\n}\n" + call}
	}
	copyLine := trItem5Line("slave", "cannot: the file cannot be read as a certificate")
	for _, c := range []struct {
		name  string
		gate  map[string]string
		lines []string // the second line of one state within 120 s is in the record only
	}{
		{"before the open test of the set check", trHookedOpen(arrives, ":"), []string{trSetCheckOtherSum, copyLine}},
		{"between that test and the set check", trHookedOpen(":", arrives), []string{trSetCheckOtherSum, copyLine}},
		{"before the transition checks", hook(arrives, ":"), []string{trChainCannot(trOtherSum)}},
		{"after the transition checks", hook(":", arrives), []string{trChangedLine("ca-chain.crt"), copyLine}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			e, _ := trPrepare(t, p, o, trCat(p.root.pem(), p.ca.pem()))
			legacy := filepath.Join(e, "pki", "legacy-ca.crt")
			trUnreadable(t, legacy)
			trWriteFile(t, filepath.Join(e, "arrives"), trCat(p.root.pem(), p.legacy.pem()))
			trWriteFile(t, filepath.Join(e, "genuine"), p.legacy.pem())
			var early bool
			var record string
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, gate: c.gate, hold: 40 * time.Second, onLine: func(r *gateRun) {
				record = trWaitRecord(e, copyLine)
				trOneMoreLook(t, r) // it still waits
				early = r.reached()
				trMove(t, filepath.Join(e, "genuine"), legacy)
			}})
			var got []string
			for _, l := range r.errors() {
				got = append(got, l.text)
			}
			if early || strings.Join(got, "\n") != strings.Join(c.lines, "\n") {
				t.Fatalf("reached without the copy=%v, lines %q\nwant\n  %q\nstderr:\n%s", early || len(got) == 0 && r.reached(), got, c.lines, r.stderrText())
			}
			if record != "transition "+copyLine+"\n" {
				t.Errorf("the record start-wait is %q\nwant the state transition and\n  %q", record, copyLine)
			}
			trWantWentOn(t, e, r)
		})
	}
}

// The other way round: an open slave waits on a copy that cannot be read, and the sync brings the CA file of a closed transition. The copy stays as it
// is and is not needed any more: the start goes on.
func TestTransition_ATransitionThatClosesDuringTheWaitEndsTheNeedOfTheCopy(t *testing.T) {
	o := trOpts{post: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	e, _ := trPrepare(t, p, o, trCat(p.root.pem(), p.legacy.pem()))
	legacy, closed := filepath.Join(e, "pki", "legacy-ca.crt"), filepath.Join(e, "closed")
	trUnreadable(t, legacy)
	trWriteFile(t, closed, trCat(p.root.pem(), p.ca.pem()))
	var early bool
	want := trItem5Line("slave", "cannot: the file cannot be read as a certificate")
	r := trStart(t, e, trStartOpts{role: "slave", whole: true, hold: 40 * time.Second, onLine: func(r *gateRun) {
		trOneMoreLook(t, r)
		early = r.reached()
		trMove(t, closed, filepath.Join(e, "pki", "ca-chain.crt"))
	}})
	if errs := r.errors(); early || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached while open=%v, lines %v\nwant exactly one\n  %q\nstderr:\n%s", early, errs, want, r.stderrText())
	}
	trWantWentOn(t, e, r)
}

// A fresh slave: its first start finds an empty pki/, and the files come with the first sync, after the root-state block. Item 5 is asked of what
// the sync brought: the genuine file passes, a wrong one waits.
func TestTransition_Item5AFreshSlaveAsksItOfWhatTheFirstSyncBrings(t *testing.T) {
	for _, wrong := range []bool{false, true} {
		t.Run(fmt.Sprintf("wrong=%v", wrong), func(t *testing.T) {
			o := trOpts{pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			master := t.TempDir()
			trWrite(t, master, p, o)
			trSlaveFiles(t, master, trCat(p.root.pem(), p.legacy.pem()), p)
			want := ""
			if wrong {
				w := trWrongFiles()[0]
				want = trItem5Line("slave", w.make(t, p, filepath.Join(master, "pki", "legacy-ca.crt")))
			}
			e := t.TempDir()
			if err := os.MkdirAll(filepath.Join(e, "pki"), 0o755); err != nil {
				t.Fatal(err)
			}
			r := trStart(t, e, trStartOpts{role: "slave", whole: true, sync: filepath.Join(master, "pki"), hold: 2 * time.Second})
			if !wrong {
				trWantReachedSilently(t, r)
				return
			}
			if errs := r.errors(); r.reached() || len(errs) != 1 || errs[0].text != want {
				t.Fatalf("reached=%v, lines %v\nwant\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
			}
		})
	}
}

// ---- v0.7.0: the way out a waiting master prints names the server certificate and Confirm (SPEC.md 7.2, 11.1 step 10). The record of the
// renewal, pki/server-renewal.json, chooses the words and nothing else: pending, with a previousSerial that is one of the counted, says it as a
// fact; no record, or nothing pending, or a serial that is not counted, gives the users' way out only; a record that cannot be read or does not
// parse, or a count that could not be made beside a pending one, says it as a possibility.

const (
	trWayEnd        = "nce none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md)."
	trWhyRecord     = "pki/server-renewal.json, which would say so, cannot be read"
	trWhyNotCounted = "they could not be counted"
)

func trWayUsers(n int) string {
	return fmt.Sprintf("Close the transition first: renew in the panel (Users, Renew) each of the %d certificate(s) issued before the root that are still valid and let its grace end, or revoke it; o", n) + trWayEnd
}

func trWayFact(n int) string {
	return fmt.Sprintf("Close the transition first: one of the %d certificate(s) issued before the root that are still valid is the server's previous certificate: confirm the server certificate in the panel (Server certificate, Confirm) while this start waits, which revokes that one. Renew there (Users, Renew) each other one, if any, and let its grace end, or revoke it; o", n) + trWayEnd
}

func trWayMaybe(which, why string) string {
	return "Close the transition first: renew in the panel (Users, Renew) each " + which + " and let its grace end, or revoke it. One of them may be the server's previous certificate (" + why + "): if it is, confirm the server certificate in the panel (Server certificate, Confirm) while this start waits. O" + trWayEnd
}

func trWhich(n int) string {
	return fmt.Sprintf("of the %d certificate(s) issued before the root that are still valid", n)
}

const trWhichNotCounted = "certificate issued before the root that is still valid"

func trEndsLine(p *trPKI, way string) string {
	return "ERROR: pki/legacy-ca.crt ends on " + trEndText(p.legacy) + " (10 days). This server validates every client against it, and from that date every client is refused. It is not started. " + way
}

const trNear = 10*24*time.Hour + time.Hour // the end of legacy-ca.crt in these rows: inside the 30 days

// trPrevServer adds the server's previous certificate: issued before the root, still valid. Its serial is 2F in the record (serialHex) and 002F
// in the index.txt of these tests.
func trPrevServer(t *testing.T, p *trPKI) {
	t.Helper()
	now := time.Now()
	tmpl := trLeaf("server", 0x2F, now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0), x509.ExtKeyUsageServerAuth)
	tmpl.ExtraExtensions = []pkix.Extension{trAKIWithSerial(t, p.legacy.c.SubjectKeyId, p.legacy.c.RawSubject, p.legacy.c.SerialNumber)}
	p.pre = append(p.pre, trSign(t, tmpl, p.legacy.c, &trKey(t).PublicKey, p.issKey))
}

func trRenewalPath(e string) string { return filepath.Join(e, "pki", "server-renewal.json") }

// trRecordState writes the record as saveServerRenewal does (cert_lifecycle.go): the same type, indented, mode 0600.
func trRecordState(st serverRenewalState) func(t *testing.T, path string) {
	return func(t *testing.T, path string) {
		t.Helper()
		b, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func trRecordText(s string) func(t *testing.T, path string) {
	return func(t *testing.T, path string) { t.Helper(); trWriteFile(t, path, []byte(s)) }
}

// trWaitRecord is the record start-wait of a run with o.whole, once it holds want, or after 20 seconds.
func trWaitRecord(e, want string) string {
	var s string
	for i := 0; i < 100; i++ {
		b, _ := os.ReadFile(trRecord(e))
		if s = string(b); strings.Contains(s, want) {
			return s
		}
		time.Sleep(200 * time.Millisecond)
	}
	return s
}

type trRecordCase struct {
	name string
	put  func(t *testing.T, path string)
	way  string
}

// trRecordCases are the states of the record beside two certificates from before the root, a user's and the server's previous one (2F).
func trRecordCases() []trRecordCase {
	pending := serverRenewalState{RestartPending: true, PreviousSerial: "2F", PreviousBackupDir: "server-backup-1", NewSerial: "5555"}
	with := func(f func(st *serverRenewalState)) serverRenewalState { st := pending; f(&st); return st }
	return []trRecordCase{
		{"pending, the previous serial is counted", trRecordState(pending), trWayFact(2)},
		{"pending, the previous serial is not counted", trRecordState(with(func(st *serverRenewalState) { st.PreviousSerial = "7001" })), trWayUsers(2)},
		{"pending, the previous serial is a part of a counted one", trRecordState(with(func(st *serverRenewalState) { st.PreviousSerial = "F" })), trWayUsers(2)},
		{"missing", func(t *testing.T, path string) {}, trWayUsers(2)},
		{"nothing pending, confirmed", trRecordState(with(func(st *serverRenewalState) { st.RestartPending, st.ConfirmedAt = false, "2026-12-23T00:00:00Z" })), trWayUsers(2)},
		// a directory: it cannot be read by root either, which these tests may run as
		{"cannot be read", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, trWayMaybe(trWhich(2), trWhyRecord)},
		{"does not parse", trRecordText("{\n  \"restartPending\": true,\n  \"previousSerial\": \"2F\",\n"), trWayMaybe(trWhich(2), trWhyRecord)},
		{"empty", trRecordText(""), trWayMaybe(trWhich(2), trWhyRecord)},
		{"no object", trRecordText("[]\n"), trWayMaybe(trWhich(2), trWhyRecord)},
		{"restartPending is no boolean", trRecordText(`{"restartPending":"true","previousSerial":"2F"}`), trWayMaybe(trWhich(2), trWhyRecord)},
		{"pending without a previous serial", trRecordText(`{"restartPending":true,"newSerial":"5555"}`), trWayMaybe(trWhich(2), trWhyRecord)},
	}
}

// Every state of the record: one line with the words of that state, the same line in the record start-wait, and the same wait: the start does not go
// on while the two are valid, and closes and goes on by itself once both are revoked in index.txt, whatever the record still says.
func TestTransition_TheRecordOfTheServerRenewalChoosesTheWordsOfTheWayOut(t *testing.T) {
	for _, c := range trRecordCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := trOpts{legacyEnds: trNear, pre: []time.Duration{300 * 24 * time.Hour}, post: []time.Duration{700 * 24 * time.Hour}}
			p := trMake(t, o)
			trPrevServer(t, p)
			e := t.TempDir()
			trWrite(t, e, p, o)
			c.put(t, trRenewalPath(e))
			var early bool
			var record string
			r := trStart(t, e, trStartOpts{whole: true, replace: map[string]string{"transition_retry=5": "transition_retry=1"}, hold: 40 * time.Second, onLine: func(r *gateRun) {
				time.Sleep(2500 * time.Millisecond) // two more looks: it still waits
				early = r.reached()
				b, _ := os.ReadFile(trRecord(e))
				record = string(b)
				index := filepath.Join(e, "pki", "index.txt")
				s := string(rtRead(t, index))
				for _, x := range p.pre {
					s = strings.Replace(s, trIndexLine(x, "V"), trIndexLine(x, "R"), 1)
				}
				trWriteFile(t, index, []byte(s))
			}})
			want := trEndsLine(p, c.way)
			if errs := r.errors(); len(errs) != 1 || errs[0].text != want {
				t.Errorf("lines %v\nwant exactly one\n  %q\nstderr:\n%s", errs, want, r.stderrText())
			}
			if record != "transition "+want+"\n" {
				t.Errorf("the record start-wait is %q, want the state transition and the line", record)
			}
			if early {
				t.Error("the start went on (REACHED) while two certificates from before the root were valid")
			}
			trWantClosed(t, e, p, r, "no certificate issued before the root is still valid")
			if !r.exited || r.code != 0 || !r.reached() {
				t.Errorf("after the way out the start did not go on: exited=%v code=%d reached=%v", r.exited, r.code, r.reached())
			}
		})
	}
}

// The other side of the decision: with legacy-ca.crt 31 days from its end the start goes on, silent, in every state of the record.
func TestTransition_TheRecordOfTheServerRenewalNeverMakesAStartWait(t *testing.T) {
	for _, c := range trRecordCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := trOpts{legacyEnds: 31*24*time.Hour + time.Hour, pre: []time.Duration{300 * 24 * time.Hour}}
			p := trMake(t, o)
			trPrevServer(t, p)
			e := t.TempDir()
			trWrite(t, e, p, o)
			c.put(t, trRenewalPath(e))
			r := trStart(t, e, trStartOpts{whole: true, hold: 2 * time.Second})
			trWantReachedSilently(t, r)
			trWantOpen(t, e, p, r)
		})
	}
}

// The last one left is the server's: the operator who has done every user is told whose it is.
func TestTransition_TheLastCertificateLeftIsTheServersAndTheLineSaysSo(t *testing.T) {
	o := trOpts{legacyEnds: trNear, post: []time.Duration{700 * 24 * time.Hour}}
	p := trMake(t, o)
	trPrevServer(t, p)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trRecordState(serverRenewalState{RestartPending: true, PreviousSerial: "2F", NewSerial: "5555"})(t, trRenewalPath(e))
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
	want := trEndsLine(p, trWayFact(1))
	if errs := r.errors(); r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
}

// Confirm first, the user later: once the server's previous certificate is revoked and the record says that nothing is pending, the same wait goes on
// with the users' way out alone, and Confirm (which would now refuse) is not named any more.
func TestTransition_AfterConfirmTheWaitNamesTheUsersOnly(t *testing.T) {
	o := trOpts{legacyEnds: trNear, pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	trPrevServer(t, p)
	e := t.TempDir()
	trWrite(t, e, p, o)
	st := serverRenewalState{RestartPending: true, PreviousSerial: "2F", NewSerial: "5555"}
	trRecordState(st)(t, trRenewalPath(e))
	var record string
	r := trStart(t, e, trStartOpts{whole: true, replace: map[string]string{"transition_retry=5": "transition_retry=1"}, hold: time.Second, onLine: func(r *gateRun) {
		index := filepath.Join(e, "pki", "index.txt")
		trWriteFile(t, index, []byte(strings.Replace(string(rtRead(t, index)), trIndexLine(p.pre[1], "V"), trIndexLine(p.pre[1], "R"), 1)))
		st.RestartPending = false
		trRecordState(st)(t, trRenewalPath(e))
		record = trWaitRecord(e, trWayUsers(1))
	}})
	if want := trEndsLine(p, trWayFact(2)); len(r.errors()) == 0 || r.errors()[0].text != want {
		t.Errorf("lines %v\nwant first\n  %q", r.errors(), want)
	}
	if want := "transition " + trEndsLine(p, trWayUsers(1)) + "\n"; record != want {
		t.Errorf("after Confirm the record start-wait is\n  %q\nwant\n  %q", record, want)
	}
	if r.reached() {
		t.Error("the start went on (REACHED) while the user's certificate was valid")
	}
}

// The count could not be made (a valid line whose certificate is not in certs_by_serial/): nothing is known to be counted, so a pending record gives
// the possibility and never the fact; without a record the line is the users' way out.
func TestTransition_WithoutACountThePreviousServerCertificateIsAPossibility(t *testing.T) {
	pending := trRecordState(serverRenewalState{RestartPending: true, PreviousSerial: "2F", NewSerial: "5555"})
	for _, c := range []trRecordCase{
		{"pending", pending, trWayMaybe(trWhichNotCounted, trWhyNotCounted)},
		{"missing", func(t *testing.T, path string) {}, "Close the transition first: renew in the panel (Users, Renew) each " + trWhichNotCounted + " and let its grace end, or revoke it; o" + trWayEnd},
		{"does not parse", trRecordText("{"), trWayMaybe(trWhichNotCounted, trWhyRecord)},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := trOpts{legacyEnds: trNear, pre: []time.Duration{300 * 24 * time.Hour}, post: []time.Duration{700 * 24 * time.Hour}}
			p := trMake(t, o)
			trPrevServer(t, p) // before the line that cannot be counted, in index.txt: the count has seen it when it stops
			e := t.TempDir()
			trWrite(t, e, p, o)
			c.put(t, trRenewalPath(e))
			if err := os.Remove(filepath.Join(e, "pki", "certs_by_serial", trSerial(p.post[0])+".pem")); err != nil {
				t.Fatal(err)
			}
			r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
			want := trEndsLine(p, c.way)
			errs := r.errors()
			if r.reached() || len(errs) != 2 || !strings.HasPrefix(errs[0].text, "WARNING: the certificates issued before the root could not be counted (") || errs[1].text != want {
				t.Fatalf("reached=%v, lines %v\nwant the WARNING of the count, then\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
			}
		})
	}
}

// A reader that fails (no python3, or one that ends with an error) is a record that cannot be read: the possibility, and the same wait.
func TestTransition_AReaderOfTheRecordThatFailsIsAPossibility(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte("#!/bin/sh\necho none\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	o := trOpts{legacyEnds: trNear, pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	trPrevServer(t, p)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trRecordState(serverRenewalState{RestartPending: true, PreviousSerial: "2F", NewSerial: "5555"})(t, trRenewalPath(e))
	r := trStart(t, e, trStartOpts{hold: 2 * time.Second})
	want := trEndsLine(p, trWayMaybe(trWhich(2), trWhyRecord))
	if errs := r.errors(); r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
}

// A slave prints its own line whatever record lies in its pki/: Confirm is on the master.
func TestTransition_TheRecordOfTheServerRenewalDoesNotChangeTheLineOfASlave(t *testing.T) {
	o := trOpts{legacyEnds: trNear, pre: []time.Duration{300 * 24 * time.Hour}}
	p := trMake(t, o)
	trPrevServer(t, p)
	e := t.TempDir()
	trWrite(t, e, p, o)
	trSlaveFiles(t, e, trCat(p.root.pem(), p.legacy.pem()), p)
	trRecordState(serverRenewalState{RestartPending: true, PreviousSerial: "2F", NewSerial: "5555"})(t, trRenewalPath(e))
	r := trStart(t, e, trStartOpts{role: "slave", hold: 2 * time.Second})
	want := trEndsLine(p, "Close the transition on the master first: renew there, in the panel (Users, Renew), each certificate issued before the root that is still valid and let its grace end, or revoke it; the master's next start then closes the transition, and this slave goes on by itself once the sync has brought the new CA file (docs/ROOT-CA.md).")
	if errs := r.errors(); r.reached() || len(errs) != 1 || errs[0].text != want {
		t.Fatalf("reached=%v, lines %v\nwant\n  %q\nstderr:\n%s", r.reached(), errs, want, r.stderrText())
	}
}

// The real files: a v0.5.1 install made by easy-rsa whose old CA certificate ends in 10 days, upgraded by the installer, which renews the server
// certificate and writes the record itself. The start waits and says that one of the two is the server's. olduser is revoked: one is left, and the
// record start-wait says whose. Then the panel's own Confirm (serverConfirmRenew) while the start waits: the start closes the transition by itself
// and goes on. No OpenVPN runs here: this is the start script and the panel's routine over one pki/, not the two containers (P25). A host without
// easy-rsa skips this row.
func TestTransition_ARealInstallWaitsNamesTheServersCertificateAndGoesOnAfterConfirm(t *testing.T) {
	e := rootV051(t)
	pki := filepath.Join(e, "pki")
	// the same key, name, serial and key identifier; the end date alone is another
	out, err := rootRun(t, e, nil, "", "bash", "-ec", `serial=$(openssl x509 -noout -serial -in pki/ca.crt | cut -d= -f2)
printf 'basicConstraints=CA:TRUE\nsubjectKeyIdentifier=hash\nkeyUsage=cRLSign,keyCertSign\n' >ext
openssl x509 -x509toreq -copy_extensions none -in pki/ca.crt -signkey pki/private/ca.key -out req
openssl x509 -req -in req -signkey pki/private/ca.key -set_serial "0x$serial" -days 10 -extfile ext -out pki/ca.crt
rm ext req`)
	if err != nil {
		t.Fatalf("the old CA certificate with 10 days left: %v\n%s", err, out)
	}
	rootInstallOK(t, e, rootSharedBundle(t))
	setFlag(t, easyrsaDirPath, e)
	setFlag(t, easyrsaBinPath, "easyrsa")
	setFlag(t, indexTxtPath, filepath.Join(pki, "index.txt"))
	setFlag(t, storageBackend, "filesystem")
	st, err := loadServerRenewal()
	if err != nil || !st.RestartPending || st.PreviousSerial == "" {
		t.Fatalf("the installer left no pending server renewal: %+v %v", st, err)
	}
	oAdmin := &OvpnAdmin{createUserMutex: &sync.Mutex{}}
	var early bool
	r := trStart(t, e, trStartOpts{whole: true, replace: map[string]string{"transition_retry=5": "transition_retry=1"}, hold: 60 * time.Second, limit: 120 * time.Second, onLine: func(r *gateRun) {
		if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "revoke", "olduser"); err != nil {
			t.Errorf("easyrsa revoke olduser: %v\n%s", err, out)
		}
		if s := trWaitRecord(e, trWayFact(1)); !strings.Contains(s, trWayFact(1)) {
			t.Errorf("with olduser revoked the record start-wait is %q\nwant it to say\n  %q", s, trWayFact(1))
		}
		early = r.reached()
		if _, err := oAdmin.serverConfirmRenew(); err != nil {
			t.Errorf("Confirm beside the waiting start: %v", err)
		}
	}})
	if errs := r.errors(); len(errs) == 0 || !strings.HasSuffix(errs[0].text, trWayFact(2)) {
		t.Errorf("lines %v\nwant the refusal to end with\n  %q\nstderr:\n%s", errs, trWayFact(2), r.stderrText())
	}
	if early {
		t.Error("the start went on (REACHED) before Confirm")
	}
	if l := trCloseLines(r); len(l) != 1 || !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("after Confirm the start did not close and go on: close lines %q exited=%v code=%d reached=%v; stderr:\n%s", l, r.exited, r.code, r.reached(), r.stderrText())
	}
}

// The two texts of scripts/upgrade.sh that say to confirm once a client has been seen to connect carry the exception of SPEC.md 11.1 step 10: --help,
// and the end of an install of the root.
func TestTransition_UpgradeShSaysTheExceptionOfConfirmWhereItSaysConfirm(t *testing.T) {
	needBash(t)
	help, err := exec.Command("bash", "scripts/upgrade.sh", "--help").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	rc, end, stderr, _ := newRootRig(t).run(rootEnv(), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc != 0 {
		t.Fatalf("the install of the root: rc %d\n%s", rc, stderr)
	}
	const exception = "while a start waits on the end date of the old CA certificate (pki/legacy-ca.crt), no client can connect, and the wait cannot end before this Confirm. There, confirm the server certificate in the panel of the master (Server certificate, Confirm) while the start waits."
	for name, text := range map[string]string{"--help": string(help), "the end of an install": end} {
		flat := strings.Join(strings.Fields(text), " ")
		sight := strings.Index(flat, "in the panel once you have seen a client connect")
		if at := strings.Index(flat, exception); sight < 0 || at < sight {
			t.Errorf("%s: the sentence \"once you have seen a client connect\" is at %d, the exception at %d (want it after the sentence):\n%s", name, sight, at, text)
		}
		if a, b := strings.Count(flat, "once you have seen a client connect"), strings.Count(flat, exception); a != b {
			t.Errorf("%s: %d sentences and %d exceptions", name, a, b)
		}
	}
}

// The frame is in configure.sh once, after the generated files are assembled (master) and before the CRL set check, and it sources the file
// that holds the functions.
func TestTransition_TheBlockStandsAfterTheAssemblyAndBeforeTheSetCheck(t *testing.T) {
	b := string(rtRead(t, filepath.Join(gateSrc(t), "setup", "configure.sh")))
	at := func(s string) int {
		if n := strings.Count(b, s); n != 1 {
			t.Fatalf("configure.sh holds %q %d times, want once", s, n)
		}
		return strings.Index(b, s)
	}
	assemble, begin, end, setCheck := at(`pki_generated_assemble "${EASY_RSA_LOC}/pki" ||`), at(trBegin+"\n"), at(trEnd+"\n"), at("# --- CRL set check: begin ---")
	if !(assemble < begin && begin < end && end < setCheck) {
		t.Fatalf("order: assemble %d, begin %d, end %d, set check %d", assemble, begin, end, setCheck)
	}
	if !regexp.MustCompile(`(?m)^\. "\$\(dirname "\$\{BASH_SOURCE\[0\]\}"\)/transition\.sh"$`).MatchString(b[begin:end]) {
		t.Fatal("the frame does not source setup/transition.sh")
	}
}
