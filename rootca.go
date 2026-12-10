package main

// v0.6.0, the offline root (SPEC.md revision 6b, 7.3 and decision D13): the installer of a ceremony bundle and the request for the ceremony,
// as one-shot modes of the panel binary beside --selftest. No HTTP route installs, replaces or removes trust material (D13): whoever installs
// a root decides whom every future client trusts, and an admin session must not hold that.
//
//	--root-request                                  writes pki/reqs/ca.req for the key of pki/private/ca.key with the exact subject of
//	                                                pki/ca.crt, prints its SHA-256, changes nothing else (safe on a running stack)
//	--root-install=DIR --root-fingerprint=HEX       verifies the bundle in DIR, then installs it (7.3, steps 1 to 7)
//	--root-install=DIR --root-check                 verifies the bundle and the installation's state, installs nothing
//
// The root key is never read here and never needed: the bundle holds only public files (root-ca.crt, ca.crt, root-crl.pem, root-ca.id and a
// manifest of their SHA-256 sums), made by setup/root-ceremony.sh on a computer that is not the VPN host.
//
// Built in this card: the kinds "first root on an existing install" (steps 1 to 7) and "renewal" (the installed root, a new certificate of the
// same issuing key: steps 1, 4, 5, 6, 7). Not built, and refused with a sentence that changes nothing: a first root on a fresh install (state S1,
// which the start script of this tree does not make yet), --replace-root, --root-stage, --root-unstage, --root-status and --new-issuing-key.
//
// What a stop leaves (7.3): the journal root-install.journal beside pki/ says at which step; the installer never undoes anything by itself;
// the same command, run again, starts at step 1 and lets each step's own test on the files skip what is done. The one exception is a stop
// inside step 3, the renewal of the server certificate: the next run refuses and names the backup directory to restore from.

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kingpin/v2"
)

var (
	rootRequestCLI  = kingpin.Flag("root-request", "one-shot: write pki/reqs/ca.req, the request of the issuing key for the root ceremony, print its SHA-256 and exit (SPEC.md 7.3)").Bool()
	rootInstallDir  = kingpin.Flag("root-install", "one-shot: verify the ceremony bundle in this directory and install it, then exit; the panel must be stopped (SPEC.md 7.3)").PlaceHolder("DIR").String()
	rootFingerprint = kingpin.Flag("root-fingerprint", "the SHA-256 of the bundle's root-ca.crt, as written on paper at the ceremony").PlaceHolder("HEX").String()
	rootCheckCLI    = kingpin.Flag("root-check", "with --root-install: verify the bundle and install nothing").Bool()
)

const (
	rootJournalName = "root-install.journal"
	rootTmpDirName  = "root-install.tmp"
	rootJournalHead = "ovpn-admin root-install journal 1"

	rootKindFirstExisting = "first-root-existing"
	rootKindRenewal       = "renewal"

	// the bound of the checks of step 4 (SPEC.md 5.5: 120 seconds for the whole check, at every place that asks the rule)
	rootCheckLimit = 120 * time.Second
)

// the three root files: all of them or none (SPEC.md 7.1, and Conductor's condition on the second build card)
var rootFileNames = []string{"root-ca.crt", "root-crl.pem", "root-ca.id"}

var rootStepNames = map[int]string{
	1: "the root files",
	2: "the old CA certificate and the key-only lines",
	3: "the renewal of the server certificate",
	4: "the candidates and their checks",
	5: "the commit of pki/ca.crt",
	6: "the three generated files",
	7: "the summary",
}

func rootJournalPath() string { return filepath.Join(*easyrsaDirPath, rootJournalName) }
func rootTmpDir() string      { return filepath.Join(*easyrsaDirPath, rootTmpDirName) }

// rootInstallPoint is a test seam for the kill rows (SPEC.md P16): with OVPN_ROOT_INSTALL_PAUSE_AT=<point> and OVPN_ROOT_INSTALL_PAUSE_FILE=
// <file> in its environment, the process writes "<pid> <point>" to <file> when it reaches <point> and then sleeps until it is killed; the test
// sends it a real SIGKILL there. Without both variables, as in the product, it does nothing.
func rootInstallPoint(name string) {
	at, file := os.Getenv("OVPN_ROOT_INSTALL_PAUSE_AT"), os.Getenv("OVPN_ROOT_INSTALL_PAUSE_FILE")
	if at == "" || file == "" || at != name {
		return
	}
	_ = os.WriteFile(file, []byte(fmt.Sprintf("%d %s\n", os.Getpid(), name)), 0o600)
	for {
		time.Sleep(time.Hour)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the command line

// runRootCLI runs --root-request or --root-install and returns the exit status: 0 done, 1 refused or failed (the reason on stderr).
func runRootCLI(stdout, stderr io.Writer) int {
	if *indexTxtPath == "" {
		*indexTxtPath = *easyrsaDirPath + "/pki/index.txt"
	}
	var err error
	switch {
	case *rootRequestCLI && *rootInstallDir != "":
		err = errors.New("--root-request and --root-install are two separate runs")
	case *rootRequestCLI:
		err = rootRequest(stdout)
	case *rootCheckCLI && *rootInstallDir == "":
		err = errors.New("--root-check needs --root-install=DIR")
	default:
		err = rootInstall(stdout, *rootInstallDir, *rootFingerprint, *rootCheckCLI, rootCommandLine())
	}
	if err != nil {
		msg := err.Error()
		if !strings.HasSuffix(msg, ".") {
			msg += "."
		}
		fmt.Fprintf(stderr, "ERROR: %s\n", msg)
		return 1
	}
	return 0
}

// rootCommandLine is the command line of this run without the fingerprint (the journal keeps it; the operator types the fingerprint again).
func rootCommandLine() string {
	var parts []string
	for i := 0; i < len(os.Args); i++ {
		a := os.Args[i]
		if strings.HasPrefix(a, "--root-fingerprint=") {
			continue
		}
		if a == "--root-fingerprint" {
			i++
			continue
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------------------------------------------------------
// --root-request

// rootRequest writes pki/reqs/ca.req: a certificate request for the key of pki/private/ca.key with the exact subject of pki/ca.crt (the encoded
// name, byte for byte). A request that is there already for that key and that subject is kept, so the SHA-256 on the operator's paper stays
// true. Nothing else is changed.
func rootRequest(stdout io.Writer) error {
	if *serverRole == "slave" {
		return errors.New("--root-request runs on a master only: a slave holds no issuing key. Nothing was changed")
	}
	caCert, err := rootReadOneCert(pkiFile("ca.crt"))
	if err != nil {
		return fmt.Errorf("pki/ca.crt: %v. Nothing was changed", err)
	}
	signer, err := rootReadSigner(pkiFile("private", "ca.key"))
	if err != nil {
		return fmt.Errorf("pki/private/ca.key: %v. Nothing was changed", err)
	}
	if !rootSamePublicKey(signer.Public(), caCert.PublicKey) {
		return errors.New("pki/private/ca.key is not the key of pki/ca.crt. Nothing was changed")
	}
	reqPath := pkiFile("reqs", "ca.req")
	if old, err := os.ReadFile(reqPath); err == nil {
		if b, _ := pem.Decode(old); b != nil && b.Type == "CERTIFICATE REQUEST" {
			if csr, err := x509.ParseCertificateRequest(b.Bytes); err == nil && csr.CheckSignature() == nil &&
				rootSamePublicKey(csr.PublicKey, caCert.PublicKey) && bytes.Equal(csr.RawSubject, caCert.RawSubject) {
				fmt.Fprintf(stdout, "pki/reqs/ca.req is there already for this key and this subject, and was kept.\nSHA-256 of the request, write it on paper: %s\n", rootSha(old))
				return nil
			}
		}
	}
	der, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{RawSubject: caCert.RawSubject}, signer)
	if err != nil {
		return fmt.Errorf("the request could not be made: %v. Nothing was changed", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(reqPath), 0o700); err != nil {
		return err
	}
	if err := atomicWriteFile(reqPath, data, 0o600); err != nil {
		return fmt.Errorf("pki/reqs/ca.req could not be written: %v", err)
	}
	fmt.Fprintf(stdout, "pki/reqs/ca.req written: the request of the issuing key (subject %s).\nSHA-256 of the request, write it on paper: %s\n", caCert.Subject.String(), rootSha(data))
	return nil
}

// ---------------------------------------------------------------------------------------------------------------
// the bundle

type rootBundle struct {
	dir                           string
	rootPEM, caPEM, crlPEM, idPEM []byte
	root, ca                      *x509.Certificate
	crl                           *x509.RevocationList
	rootSha, caSha                string
}

func rootSha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// rootOnlyBlocks decodes data as PEM blocks of one type and nothing else: no text outside the blocks (SPEC.md 5.5 refuses it at a start).
func rootOnlyBlocks(data []byte, typ string) ([]*pem.Block, error) {
	var out []*pem.Block
	rest := data
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != typ {
			return nil, fmt.Errorf("holds a PEM block of type %q, want %q", b.Type, typ)
		}
		out = append(out, b)
		rest = r
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("holds text outside its PEM blocks")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("holds no %s", typ)
	}
	return out, nil
}

func rootParseOneCert(data []byte) (*x509.Certificate, error) {
	blocks, err := rootOnlyBlocks(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	if len(blocks) != 1 {
		return nil, fmt.Errorf("holds %d certificates, want exactly one", len(blocks))
	}
	return x509.ParseCertificate(blocks[0].Bytes)
}

// rootReadOneCert reads a file of exactly one certificate. A file written by easy-rsa may carry its text dump before the block (issued/).
func rootReadOneCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, b := range pemBlocks(data) {
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			certs = append(certs, c)
		}
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("holds %d certificates, want exactly one", len(certs))
	}
	return certs[0], nil
}

func rootReadSigner(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, b := range pemBlocks(data) {
		if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
			continue
		}
		if encryptedKeyBlock(b) {
			return nil, errors.New("the key is encrypted")
		}
		var key any
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			key = k
		} else if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			key = k
		} else if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			key = k
		}
		if s, ok := key.(crypto.Signer); ok {
			return s, nil
		}
	}
	return nil, errors.New("holds no private key that can be read")
}

func rootSamePublicKey(a, b crypto.PublicKey) bool {
	da, err1 := x509.MarshalPKIXPublicKey(a)
	db, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(da, db)
}

func rootSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// loadRootBundle reads and verifies the ceremony bundle by itself (7.3: the manifest, the root, the issuing certificate, the root's CRL).
func loadRootBundle(dir string, now time.Time) (*rootBundle, error) {
	b := &rootBundle{dir: dir}
	read := func(name string) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("the bundle's %s cannot be read: %v", name, err)
		}
		return data, nil
	}
	var err error
	if b.rootPEM, err = read("root-ca.crt"); err != nil {
		return nil, err
	}
	if b.caPEM, err = read("ca.crt"); err != nil {
		return nil, err
	}
	if b.crlPEM, err = read("root-crl.pem"); err != nil {
		return nil, err
	}
	if b.idPEM, err = read("root-ca.id"); err != nil {
		return nil, err
	}
	manifest, err := read("manifest")
	if err != nil {
		return nil, err
	}
	b.rootSha, b.caSha = rootSha(b.rootPEM), rootSha(b.caPEM)
	want := map[string][]byte{"root-ca.crt": b.rootPEM, "ca.crt": b.caPEM, "root-crl.pem": b.crlPEM, "root-ca.id": b.idPEM}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("the bundle's manifest has a line that is not \"<sha256>  <file>\": %q", sc.Text())
		}
		name := strings.TrimPrefix(f[1], "*")
		data, ok := want[name]
		if !ok || seen[name] {
			return nil, fmt.Errorf("the bundle's manifest names %q, which is not one of its four files or is named twice", name)
		}
		if !strings.EqualFold(f[0], rootSha(data)) {
			return nil, fmt.Errorf("the bundle's manifest does not match its file %s", name)
		}
		seen[name] = true
	}
	if len(seen) != len(want) {
		return nil, errors.New("the bundle's manifest does not list all four files (root-ca.crt, ca.crt, root-crl.pem, root-ca.id)")
	}
	if b.root, err = rootParseOneCert(b.rootPEM); err != nil {
		return nil, fmt.Errorf("the bundle's root-ca.crt %v", err)
	}
	if !b.root.IsCA || !b.root.BasicConstraintsValid || !rootSelfSigned(b.root) {
		return nil, errors.New("the bundle's root-ca.crt is not a self-signed CA certificate")
	}
	idLines := strings.Split(strings.TrimRight(string(b.idPEM), "\n"), "\n")
	if len(idLines) != 3 || strings.TrimSpace(idLines[0]) != b.rootSha {
		return nil, errors.New("the bundle's root-ca.id does not name its root-ca.crt on its first line (three lines: the root's SHA-256, the key file's body hashes, the time)")
	}
	if b.ca, err = rootParseOneCert(b.caPEM); err != nil {
		return nil, fmt.Errorf("the bundle's ca.crt %v", err)
	}
	if err := b.ca.CheckSignatureFrom(b.root); err != nil {
		return nil, fmt.Errorf("the bundle's ca.crt does not verify against the bundle's root: %v", err)
	}
	if !b.ca.IsCA || !b.ca.BasicConstraintsValid || b.ca.MaxPathLen != 0 || !b.ca.MaxPathLenZero {
		return nil, errors.New("the bundle's ca.crt is not a CA certificate with pathlen:0")
	}
	if now.Before(b.ca.NotBefore) {
		return nil, fmt.Errorf("the bundle's ca.crt is not valid before %s (was the clock of the ceremony computer wrong?)", b.ca.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(b.ca.NotAfter) {
		return nil, fmt.Errorf("the bundle's ca.crt expired on %s", b.ca.NotAfter.UTC().Format(time.RFC3339))
	}
	crlBlocks, err := rootOnlyBlocks(b.crlPEM, "X509 CRL")
	if err != nil || len(crlBlocks) != 1 {
		return nil, errors.New("the bundle's root-crl.pem is not exactly one CRL")
	}
	if b.crl, err = x509.ParseRevocationList(crlBlocks[0].Bytes); err != nil {
		return nil, fmt.Errorf("the bundle's root-crl.pem does not parse: %v", err)
	}
	if err := b.crl.CheckSignatureFrom(b.root); err != nil {
		return nil, fmt.Errorf("the bundle's root-crl.pem is not signed by the bundle's root: %v", err)
	}
	if b.crl.NextUpdate.IsZero() || !now.Before(b.crl.NextUpdate) {
		return nil, errors.New("the bundle's root-crl.pem has expired")
	}
	if now.Before(b.crl.ThisUpdate) {
		return nil, fmt.Errorf("the bundle's root-crl.pem is not valid before %s", b.crl.ThisUpdate.UTC().Format(time.RFC3339))
	}
	for _, e := range b.crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(b.ca.SerialNumber) == 0 {
			return nil, errors.New("the bundle's root-crl.pem lists the bundle's own ca.crt as revoked")
		}
	}
	return b, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the journal

type rootJournalBackup struct{ name, serial string }

type rootJournal struct {
	rootSha, caSha, kind, command string
	step                          int
	backups                       []rootJournalBackup // every call of the server renewal's routine by this install, the newest last
	confirmed                     string              // the new serial of step 3, confirmed at its end
}

func (j *rootJournal) newest() (rootJournalBackup, bool) {
	if len(j.backups) == 0 {
		return rootJournalBackup{}, false
	}
	return j.backups[len(j.backups)-1], true
}

func (j *rootJournal) encode() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nroot-sha256 %s\nca-sha256 %s\nkind %s\ncommand %s\nstep %d\n", rootJournalHead, j.rootSha, j.caSha, j.kind,
		strings.NewReplacer("\n", " ", "\r", " ").Replace(j.command), j.step)
	for _, bk := range j.backups {
		s := bk.serial
		if s == "" {
			s = "-"
		}
		fmt.Fprintf(&b, "backup %s %s\n", bk.name, s)
	}
	if j.confirmed != "" {
		fmt.Fprintf(&b, "confirmed %s\n", j.confirmed)
	}
	return []byte(b.String())
}

// write puts the journal in place by a temp file and a rename, synced, before the step it names begins.
func (j *rootJournal) write() error {
	if err := atomicWriteFile(rootJournalPath(), j.encode(), 0o600); err != nil {
		return fmt.Errorf("the journal %s could not be written: %v", rootJournalPath(), err)
	}
	return nil
}

func readRootJournal() (*rootJournal, error) {
	data, err := os.ReadFile(rootJournalPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the journal %s cannot be read: %v", rootJournalPath(), err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 0 || lines[0] != rootJournalHead {
		return nil, fmt.Errorf("%s is not a journal of this installer", rootJournalPath())
	}
	j := &rootJournal{}
	for _, l := range lines[1:] {
		key, val, _ := strings.Cut(l, " ")
		switch key {
		case "root-sha256":
			j.rootSha = val
		case "ca-sha256":
			j.caSha = val
		case "kind":
			j.kind = val
		case "command":
			j.command = val
		case "step":
			j.step, _ = strconv.Atoi(val)
		case "backup":
			name, serial, _ := strings.Cut(val, " ")
			if serial == "-" {
				serial = ""
			}
			j.backups = append(j.backups, rootJournalBackup{name, serial})
		case "confirmed":
			j.confirmed = val
		}
	}
	if j.rootSha == "" || j.caSha == "" || (j.kind != rootKindFirstExisting && j.kind != rootKindRenewal) {
		return nil, fmt.Errorf("the journal %s is damaged", rootJournalPath())
	}
	return j, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the server certificate pair and the leftovers of its renewal

func rootStep3Leftovers() []string {
	var left []string
	for _, p := range certFilesOf(serverCertName + certTmpSuffix).all() {
		if _, err := os.Lstat(p); err == nil {
			left = append(left, p)
		}
	}
	return left
}

func rootServerPairFits() bool {
	live := certFilesOf(serverCertName)
	cert, err := rootReadOneCert(live.crt)
	if err != nil {
		return false
	}
	key, err := rootReadSigner(live.key)
	if err != nil {
		return false
	}
	return rootSamePublicKey(key.Public(), cert.PublicKey)
}

func rootRelPki(p string) string {
	if rel, err := filepath.Rel(*easyrsaDirPath, p); err == nil {
		return rel
	}
	return p
}

// rootStep3Refusal is the text for a leftover of step 3 (7.3, case (a) of the list; revision 5 N1).
func rootStep3Refusal(j *rootJournal, left []string) error {
	newest, _ := j.newest()
	var b strings.Builder
	fmt.Fprintf(&b, "step 3 of this install, the renewal of the server certificate, was stopped half way. Nothing was repaired, and this run changed nothing. Stop the stack. Copy (do not move) from the backup directory pki/%s: its server.crt to pki/issued/, its server.key to pki/private/ and, if it holds one, its server.req to pki/reqs/.", newest.name)
	if len(left) > 0 {
		var rel []string
		for _, p := range left {
			rel = append(rel, rootRelPki(p))
		}
		fmt.Fprintf(&b, " Then remove these leftover files of the stopped renewal: %s.", strings.Join(rel, ", "))
	}
	b.WriteString(" Do not remove or rename the backup directory. Then run this command again. It goes on from step 3.")
	return errors.New(b.String())
}

// ---------------------------------------------------------------------------------------------------------------
// --root-install

type rootInstaller struct {
	out     io.Writer
	b       *rootBundle
	j       *rootJournal
	now     time.Time
	keyPub  crypto.PublicKey
	command string
}

func rootInstall(stdout io.Writer, dir, fingerprint string, checkOnly bool, command string) error {
	now := certNow()
	if *serverRole == "slave" {
		return errors.New("--root-install runs on a master only (--role=slave). Nothing was changed")
	}
	if dir == "" {
		return errors.New("--root-install needs the directory of the ceremony bundle. Nothing was changed")
	}
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "" && !checkOnly {
		return errors.New("--root-install needs --root-fingerprint=<the SHA-256 of root-ca.crt from your paper>, or --root-check to verify only. Nothing was changed")
	}
	if !checkOnly {
		if addr, up := rootPanelAnswers(); up {
			return fmt.Errorf("something answers on the panel's port (%s): the panel must be stopped while the installer runs (docker compose -p <project> stop ovpn-admin), because two processes must not write one PKI. Nothing was changed", addr)
		}
	}
	b, err := loadRootBundle(dir, now)
	if err != nil {
		return fmt.Errorf("%v. Nothing was changed", err)
	}
	if fp != "" && fp != b.rootSha {
		return fmt.Errorf("the SHA-256 of the bundle's root-ca.crt is %s, not the fingerprint you gave (%s). The bundle may have been swapped. Nothing was changed", b.rootSha, fp)
	}
	signer, err := rootReadSigner(pkiFile("private", "ca.key"))
	if err != nil {
		return fmt.Errorf("pki/private/ca.key: %v. It is the issuing key and must stay here. Nothing was changed", err)
	}
	if !rootSamePublicKey(signer.Public(), b.ca.PublicKey) {
		return errors.New("the bundle's ca.crt does not carry the public key of pki/private/ca.key: the root signed another key. Nothing was changed")
	}
	j, err := readRootJournal()
	if err != nil {
		return fmt.Errorf("%v. Nothing was changed", err)
	}
	if j != nil && (j.rootSha != b.rootSha || j.caSha != b.caSha) {
		return fmt.Errorf("an install of another bundle was interrupted (its root %s, its ca.crt %s; this bundle's root %s, its ca.crt %s): finish the interrupted install with its own bundle, or go back by UPGRADING.md step 14. Nothing was changed", j.rootSha, j.caSha, b.rootSha, b.caSha)
	}

	installed, instErr := rootReadOneCert(pkiFile("ca.crt"))
	if instErr != nil && !os.IsNotExist(instErr) {
		return fmt.Errorf("pki/ca.crt: %v. Nothing was changed", instErr)
	}
	if installed != nil {
		if !bytes.Equal(installed.RawSubject, b.ca.RawSubject) {
			return fmt.Errorf("the subject of the bundle's ca.crt (%s) is not the subject of pki/ca.crt (%s), compared as encoded names, byte for byte. Nothing was changed", b.ca.Subject, installed.Subject)
		}
		if !bytes.Equal(installed.SubjectKeyId, b.ca.SubjectKeyId) {
			return errors.New("the subject key identifier of the bundle's ca.crt differs from the one of pki/ca.crt; certificates issued under one would not chain through the other (SPEC.md R19). Nothing was changed")
		}
	}

	kind := ""
	switch {
	case j != nil:
		kind = j.kind
	case installed == nil:
		return errors.New("pki/ca.crt is missing: a first root on a fresh install, or after a new issuing key, is not built by this installer yet. Nothing was changed")
	case rootSelfSigned(installed):
		kind = rootKindFirstExisting
	default:
		instRoot, err := os.ReadFile(pkiFile("root-ca.crt"))
		if err != nil {
			return fmt.Errorf("pki/ca.crt is signed by a root and pki/root-ca.crt cannot be read (%v): the root files are incomplete. Nothing was changed", err)
		}
		if rootSha(instRoot) != b.rootSha {
			return fmt.Errorf("the bundle's root (%s) is not the installed root (%s). Replacing a root (--replace-root) is a recovery that this installer does not do yet. Nothing was changed", b.rootSha, rootSha(instRoot))
		}
		kind = rootKindRenewal
	}

	if kind == rootKindFirstExisting {
		if !fRegularFile(pkiFile("issued", "server.crt")) {
			return errors.New("pki/issued/server.crt is missing: this is not an existing install that serves. Nothing was changed")
		}
		// every run before the commit of step 5, that is, while pki/ca.crt is still the self-signed certificate (revision 3, B2 and B3)
		if installed != nil && rootSelfSigned(installed) {
			if err := rootFirstRootPrecheck(j); err != nil {
				return err
			}
		}
	}

	if checkOnly {
		fmt.Fprintf(stdout, "The bundle verifies: root %s, issuing certificate serial %s, signed until %s. Kind of install: %s. Nothing was installed (--root-check).\n",
			b.rootSha, serialHex(b.ca), rootSignedUntil(b).UTC().Format(time.RFC3339), kind)
		return nil
	}

	if j == nil {
		j = &rootJournal{rootSha: b.rootSha, caSha: b.caSha, kind: kind, command: command}
	}
	in := &rootInstaller{out: stdout, b: b, j: j, now: now, keyPub: signer.Public(), command: command}
	return in.run()
}

// rootFirstRootPrecheck is the pending-renewal item of the list of 7.3 for a first root on an existing install, with its split (revision 4,
// rulings D1 and D2; revision 5, N1; revision 6, N5).
func rootFirstRootPrecheck(j *rootJournal) error {
	st, err := loadServerRenewal()
	if err != nil {
		return fmt.Errorf("server-renewal.json: %v. Nothing was changed", err)
	}
	left := rootStep3Leftovers()
	if j != nil {
		if newest, began := j.newest(); began {
			// (a) a leftover of step 3: this install's journal records that step 3 began
			pendingOther := st.RestartPending && normSerial(st.NewSerial) != normSerial(newest.serial)
			if len(left) > 0 || pendingOther || !rootServerPairFits() {
				return rootStep3Refusal(j, left)
			}
			return nil // the exemption: a pending renewal whose new serial is the journal's was made by this install's step 3
		}
	}
	// (b) a renewal that is not this install's
	if st.RestartPending {
		return errors.New("a server certificate renewal is pending. Finish it first (restart openvpn, then Confirm in the panel), then run this command again. Nothing was changed")
	}
	if len(left) > 0 {
		var rel []string
		for _, p := range left {
			rel = append(rel, rootRelPki(p))
		}
		return fmt.Errorf("files of an interrupted renewal of the server certificate are left: %s. Nothing is pending. Remove those files, then run this command again. Nothing was changed", strings.Join(rel, ", "))
	}
	return nil
}

// rootPanelAnswers tells whether something accepts a connection on the panel's port (7.3: the panel must be stopped; R15).
func rootPanelAnswers() (string, bool) {
	host := *listenHost
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, *listenPort)
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return addr, false
	}
	_ = c.Close()
	return addr, true
}

func rootSignedUntil(b *rootBundle) time.Time {
	t := b.ca.NotAfter
	if b.crl.NextUpdate.Before(t) {
		t = b.crl.NextUpdate
	}
	return t
}

func (in *rootInstaller) steps() []int {
	if in.j.kind == rootKindFirstExisting {
		return []int{1, 2, 3, 4, 5, 6, 7}
	}
	return []int{1, 4, 5, 6, 7}
}

func (in *rootInstaller) run() error {
	for _, n := range in.steps() {
		in.j.step = n
		if err := in.j.write(); err != nil {
			return err
		}
		rootInstallPoint(fmt.Sprintf("step-%d", n))
		var err error
		switch n {
		case 1:
			err = in.step1()
		case 2:
			err = in.step2()
		case 3:
			err = in.step3()
		case 4:
			err = in.step4()
		case 5:
			err = in.step5()
		case 6:
			err = in.step6()
		case 7:
			return in.step7()
		}
		if err != nil {
			return fmt.Errorf("the install stopped at step %d (%s): %v. The journal %s says so; run the same command again to finish it, or go back by UPGRADING.md step 14", n, rootStepNames[n], err, rootJournalPath())
		}
	}
	return nil
}

// step 1: root-ca.crt, root-crl.pem, root-ca.id into pki/, each by a temp file and a rename. Done when each is byte-equal to the bundle's.
func (in *rootInstaller) step1() error {
	for i, f := range []struct {
		name string
		data []byte
	}{{"root-ca.crt", in.b.rootPEM}, {"root-crl.pem", in.b.crlPEM}, {"root-ca.id", in.b.idPEM}} {
		if i > 0 {
			rootInstallPoint("step-1-before-" + f.name)
		}
		if old, err := os.ReadFile(pkiFile(f.name)); err == nil && bytes.Equal(old, f.data) {
			continue
		}
		if err := atomicWriteFile(pkiFile(f.name), f.data, 0o644); err != nil {
			return fmt.Errorf("pki/%s could not be written: %v", f.name, err)
		}
	}
	return nil
}

// the three lines of D4 (SPEC.md 3.4): the issuer of a client certificate, a server certificate and the CRL named by key identifier only
var (
	rootAKILine    = regexp.MustCompile(`(?m)^([ \t]*authorityKeyIdentifier[ \t]*=[ \t]*)([^\r\n]*)$`)
	rootSectionHdr = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*([^\]\s]+)[ \t]*\][ \t]*$`)
)

// rootKeyOnlyEdit returns the text with its authorityKeyIdentifier line made key-only (in [ crl_ext ] only, for the configuration file), and
// whether that line is key-only already. A file without such a line is refused: easy-rsa would fall back to a line this installer did not set.
func rootKeyOnlyEdit(text, section, keyOnly string) (string, bool, error) {
	start, end := 0, len(text)
	if section != "" {
		start = -1
		for _, m := range rootSectionHdr.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			if start >= 0 {
				end = m[0]
				break
			}
			if name == section {
				start = m[1]
			}
		}
		if start < 0 {
			return "", false, fmt.Errorf("has no [ %s ] section", section)
		}
	}
	part := text[start:end]
	locs := rootAKILine.FindAllStringSubmatchIndex(part, -1)
	if len(locs) == 0 {
		return "", false, errors.New("has no authorityKeyIdentifier line")
	}
	done := true
	for _, l := range locs {
		if strings.Contains(part[l[4]:l[5]], "issuer") {
			done = false
		}
	}
	if done {
		return text, true, nil
	}
	edited := rootAKILine.ReplaceAllStringFunc(part, func(line string) string {
		m := rootAKILine.FindStringSubmatch(line)
		return m[1] + keyOnly
	})
	return text[:start] + edited + text[end:], false, nil
}

var rootD4Files = []struct{ rel, section, keyOnly string }{
	{"x509-types/client", "", "keyid"},
	{"x509-types/server", "", "keyid"},
	{"openssl-easyrsa.cnf", "crl_ext", "keyid:always"},
}

// rootD4Done tells whether the three lines are key-only.
func rootD4Done() (bool, error) {
	for _, f := range rootD4Files {
		data, err := os.ReadFile(pkiFile(f.rel))
		if err != nil {
			return false, fmt.Errorf("pki/%s cannot be read: %v", f.rel, err)
		}
		_, done, err := rootKeyOnlyEdit(string(data), f.section, f.keyOnly)
		if err != nil {
			return false, fmt.Errorf("pki/%s %v", f.rel, err)
		}
		if !done {
			return false, nil
		}
	}
	return true, nil
}

// step 2: copy the self-signed ca.crt to legacy-ca.crt; apply D4's three lines, keeping the originals beside them with the suffix .v050.
func (in *rootInstaller) step2() error {
	legacyOK := false
	if c, err := rootReadOneCert(pkiFile("legacy-ca.crt")); err == nil && rootSelfSigned(c) && rootSamePublicKey(c.PublicKey, in.keyPub) {
		legacyOK = true
	}
	if !legacyOK {
		data, err := os.ReadFile(pkiFile("ca.crt"))
		if err != nil {
			return fmt.Errorf("pki/ca.crt cannot be read: %v", err)
		}
		c, err := rootParseOneCert(data)
		if err != nil || !rootSelfSigned(c) || !rootSamePublicKey(c.PublicKey, in.keyPub) {
			return errors.New("pki/legacy-ca.crt is missing or not the old self-signed certificate of the issuing key, and pki/ca.crt is not that certificate either")
		}
		if err := atomicWriteFile(pkiFile("legacy-ca.crt"), data, 0o644); err != nil {
			return fmt.Errorf("pki/legacy-ca.crt could not be written: %v", err)
		}
	}
	rootInstallPoint("step-2-lines")
	for _, f := range rootD4Files {
		p := pkiFile(f.rel)
		data, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("pki/%s cannot be read: %v", f.rel, err)
		}
		edited, done, err := rootKeyOnlyEdit(string(data), f.section, f.keyOnly)
		if err != nil {
			return fmt.Errorf("pki/%s %v", f.rel, err)
		}
		if done {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(p + ".v050"); os.IsNotExist(err) {
			if err := atomicWriteFile(p+".v050", data, st.Mode().Perm()); err != nil {
				return fmt.Errorf("pki/%s.v050 could not be written: %v", f.rel, err)
			}
		}
		if err := atomicWriteFile(p, []byte(edited), st.Mode().Perm()); err != nil {
			return fmt.Errorf("pki/%s could not be written: %v", f.rel, err)
		}
	}
	return nil
}

// rootOpenssl runs the openssl tool with a deadline; out is its combined output.
func rootOpenssl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "openssl", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(out), fmt.Errorf("the check did not finish within %d seconds", int(rootCheckLimit.Seconds()))
	}
	return string(out), err
}

// rootVerifyOK runs "openssl verify <args> <leaf>" and is true only for the answer "<leaf>: OK" with status 0.
func rootVerifyOK(ctx context.Context, leaf string, args ...string) (bool, string, error) {
	full := append([]string{"verify", "-no-CApath", "-no-CAstore"}, args...)
	full = append(full, leaf)
	out, err := rootOpenssl(ctx, full...)
	if ctx.Err() != nil {
		return false, out, err
	}
	ok := err == nil && strings.TrimSpace(out) == leaf+": OK"
	return ok, strings.TrimSpace(out), nil
}

// step 3: the server certificate renewed by the panel's own routine (E21, E34), under a backup directory name this install picks.
func (in *rootInstaller) step3() error {
	ctx, cancel := context.WithTimeout(context.Background(), rootCheckLimit)
	defer cancel()
	live := certFilesOf(serverCertName)
	passes, _, err := rootVerifyOK(ctx, live.crt, "-no_check_time", "-CAfile", filepath.Join(in.b.dir, "root-ca.crt"), "-untrusted", filepath.Join(in.b.dir, "ca.crt"))
	if err != nil {
		return err
	}
	if passes {
		cert, err := rootReadOneCert(live.crt)
		if err != nil {
			return err
		}
		st, err := loadServerRenewal()
		if err != nil {
			return err
		}
		left := rootStep3Leftovers()
		if !rootServerPairFits() || len(left) > 0 || normSerial(st.NewSerial) != normSerial(serialHex(cert)) {
			if _, began := in.j.newest(); began {
				return rootStep3Refusal(in.j, left)
			}
			return errors.New("pki/issued/server.crt chains through the bundle, but it does not fit pki/private/server.key, or server-renewal.json does not record it, and this install's journal records no renewal of its own; nothing was repaired")
		}
		if in.j.confirmed != serialHex(cert) {
			in.j.confirmed = serialHex(cert)
			return in.j.write()
		}
		return nil
	}
	// step 3 begun and not done (a first pass, the run after a restore, the run after a stop before the routine's first temporary file):
	// a new backup directory name of the routine's own form that no entry of pki/ has, written into the journal before the routine is called
	name := ""
	for t := in.now.Unix(); ; t++ {
		name = fmt.Sprintf("server-backup-%d", t)
		if _, err := os.Lstat(pkiFile(name)); os.IsNotExist(err) {
			used := false
			for _, bk := range in.j.backups {
				used = used || bk.name == name
			}
			if !used {
				break
			}
		}
	}
	in.j.backups = append(in.j.backups, rootJournalBackup{name: name})
	if err := in.j.write(); err != nil {
		return err
	}
	rootInstallPoint("step-3-backup-named")
	res, err := renewServerCertPKI(name, certNow(), serverRenewHooks{
		beforeFirstRename: func(newSerial string) error {
			in.j.backups[len(in.j.backups)-1].serial = newSerial
			if err := in.j.write(); err != nil {
				return err
			}
			rootInstallPoint("step-3-journal-serial")
			return nil
		},
		betweenRenames: func() { rootInstallPoint("step-3-between-renames") },
		beforeSave:     func() { rootInstallPoint("step-3-before-save") },
	})
	if err != nil {
		return err
	}
	rootInstallPoint("step-3-before-confirm")
	in.j.confirmed = res.newSerial
	return in.j.write()
}

// step 4: gen-crl, the three candidates in root-install.tmp/ beside pki/, and the checks of 5.5 and 5.3 points 1 and 2 on them, before
// anything that OpenVPN or easy-rsa reads is replaced.
func (in *rootInstaller) step4() error {
	if _, err := runCommand(*easyrsaDirPath, "", *easyrsaBinPath, "--batch", "gen-crl"); err != nil {
		return fmt.Errorf("easyrsa gen-crl failed: %v", err)
	}
	// readable for a running OpenVPN of v0.5, which reads crl.pem as nobody (crlFix does the same)
	if err := os.Chmod(pkiFile("crl.pem"), 0o644); err != nil {
		return err
	}
	crl, err := os.ReadFile(pkiFile("crl.pem"))
	if err != nil {
		return err
	}
	// the files as they are on disk, joined as the start script joins them (setup/pki-generated.sh), so that the next start rewrites nothing.
	// The CA file is root-ca.crt, then legacy-ca.crt while it is there, else ca.crt: never ca.crt and legacy-ca.crt together, which carry
	// one subject and which OpenVPN 2.6.23 and 2.7.10 refuse to load in one CA file (Conductor ruling 1 on t_1f0fe656, measured).
	var legacy []byte
	if data, err := os.ReadFile(pkiFile("legacy-ca.crt")); err == nil {
		legacy = data
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp := rootTmpDir()
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	caFile := rootJoin(in.b.rootPEM, in.b.caPEM)
	if legacy != nil {
		caFile = rootJoin(in.b.rootPEM, legacy)
	}
	cands := map[string][]byte{
		"server-chain.crt": in.b.caPEM,
		"ca-chain.crt":     caFile,
		"crl-bundle.pem":   rootJoin(crl, in.b.crlPEM),
		"chain-root.pem":   rootJoin(in.b.rootPEM, in.b.caPEM), // for the check of 5.3 point 2 only; never renamed into pki/
	}
	for name, data := range cands {
		if err := atomicWriteFile(filepath.Join(tmp, name), data, 0o644); err != nil {
			return err
		}
	}
	if err := rootCrlSetRule(cands["ca-chain.crt"], cands["crl-bundle.pem"], certNow()); err != nil {
		return fmt.Errorf("the candidates do not pass the rule of SPEC.md 5.5: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), rootCheckLimit)
	defer cancel()
	leaf := pkiFile("issued", "server.crt")
	chains := []string{filepath.Join(tmp, "chain-root.pem")}
	if legacy != nil {
		chains = append(chains, pkiFile("legacy-ca.crt"))
	}
	for _, chain := range chains {
		ok, out, err := rootVerifyOK(ctx, leaf, "-crl_check_all", "-CAfile", chain, "-CRLfile", filepath.Join(tmp, "crl-bundle.pem"))
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("openssl verify -crl_check_all does not say OK for pki/issued/server.crt through %s with the candidate CRL bundle: %s", rootRelPki(chain), strings.ReplaceAll(out, "\n", " | "))
		}
	}
	return nil
}

func rootJoin(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, p...)
		if p[len(p)-1] != '\n' {
			out = append(out, '\n')
		}
	}
	return out
}

// step 5, the commit: the bundle's ca.crt renamed in as pki/ca.crt. From here on easy-rsa signs under the root-signed certificate.
func (in *rootInstaller) step5() error {
	if old, err := os.ReadFile(pkiFile("ca.crt")); err == nil && bytes.Equal(old, in.b.caPEM) {
		return nil
	}
	return atomicWriteFile(pkiFile("ca.crt"), in.b.caPEM, 0o644)
}

// step 6: the three candidates renamed into pki/, the CRL bundle last; root-install.tmp/ removed.
func (in *rootInstaller) step6() error {
	tmp := rootTmpDir()
	for i, name := range []string{"server-chain.crt", "ca-chain.crt", "crl-bundle.pem"} {
		if i > 0 {
			rootInstallPoint("step-6-before-" + name)
		}
		cand := filepath.Join(tmp, name)
		data, err := os.ReadFile(cand)
		if err != nil {
			return fmt.Errorf("the candidate %s cannot be read: %v", cand, err)
		}
		if old, err := os.ReadFile(pkiFile(name)); err == nil && bytes.Equal(old, data) {
			_ = os.Chmod(pkiFile(name), 0o644)
			continue
		}
		if err := os.Chmod(cand, 0o644); err != nil {
			return err
		}
		if err := os.Rename(cand, pkiFile(name)); err != nil {
			return fmt.Errorf("%s could not be renamed into pki/: %v", name, err)
		}
		if d, err := os.Open(filepath.Dir(pkiFile(name))); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return os.RemoveAll(tmp)
}

// step 7: the summary; the journal removed.
func (in *rootInstaller) step7() error {
	count, err := rootPreRootCount(in.now)
	countText := strconv.Itoa(count)
	if err != nil {
		countText = "unknown (" + err.Error() + ")"
	}
	fmt.Fprintf(in.out, "The root is installed.\n  root fingerprint: %s\n  issuing certificate serial: %s\n  signed-until date: %s\n  certificates from before the root that keep the transition open: %s\nRestart the openvpn container in a window: OpenVPN reads the CA file only when it starts.\n",
		in.b.rootSha, serialHex(in.b.ca), rootSignedUntil(in.b).UTC().Format(time.RFC3339), countText)
	rootInstallPoint("step-7-before-remove")
	if err := os.Remove(rootJournalPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("the journal %s could not be removed: %v", rootJournalPath(), err)
	}
	return nil
}

// rootPreRootCount counts the pre-root certificates of SPEC.md 7.4: valid in index.txt, not past their own end date, refused through the root
// chain and accepted through legacy-ca.crt (both with -no_check_time), while legacy-ca.crt has not expired. It runs at the end of an install,
// two openssl processes per valid certificate.
func rootPreRootCount(now time.Time) (int, error) {
	legacy, err := rootReadOneCert(pkiFile("legacy-ca.crt"))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !now.Before(legacy.NotAfter) {
		return 0, nil
	}
	lines, err := readIndexTxt()
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), rootCheckLimit)
	defer cancel()
	n := 0
	for _, l := range lines {
		if l.Flag != "V" {
			continue
		}
		f := pkiFile("certs_by_serial", normSerialFile(l.SerialNumber)+".pem")
		c, err := rootReadOneCert(f)
		if err != nil || !now.Before(c.NotAfter) {
			continue
		}
		viaRoot, _, err := rootVerifyOK(ctx, f, "-no_check_time", "-CAfile", pkiFile("root-ca.crt"), "-untrusted", pkiFile("ca.crt"))
		if err != nil {
			return n, err
		}
		viaLegacy, _, err := rootVerifyOK(ctx, f, "-no_check_time", "-CAfile", pkiFile("legacy-ca.crt"))
		if err != nil {
			return n, err
		}
		if !viaRoot && viaLegacy {
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the rule of SPEC.md 5.5 (D25), asked of the installer's candidates

// rootCrlSetRule: every certificate of the CA file is a CA; for each distinct public key among them exactly one CRL of the CRL file whose
// signature verifies under that key, whose issuer name is the subject of every certificate of that key, whose thisUpdate has passed and whose
// nextUpdate has not; no CRL that verifies under none of the keys. Every "cannot tell" refuses.
func rootCrlSetRule(caPEM, crlPEM []byte, now time.Time) error {
	certBlocks, err := rootOnlyBlocks(caPEM, "CERTIFICATE")
	if err != nil {
		return fmt.Errorf("the CA file %v", err)
	}
	type keyGroup struct {
		certs     []*x509.Certificate
		positions []int
	}
	var keys []string
	groups := map[string]*keyGroup{}
	for i, b := range certBlocks {
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return fmt.Errorf("certificate %d of the CA file does not parse: %v", i+1, err)
		}
		if !c.BasicConstraintsValid || !c.IsCA {
			return fmt.Errorf("certificate %d of the CA file is not a CA certificate (no basicConstraints CA:TRUE)", i+1)
		}
		k := string(c.RawSubjectPublicKeyInfo)
		if groups[k] == nil {
			groups[k] = &keyGroup{}
			keys = append(keys, k)
		}
		groups[k].certs = append(groups[k].certs, c)
		groups[k].positions = append(groups[k].positions, i+1)
	}
	crlBlocks, err := rootOnlyBlocks(crlPEM, "X509 CRL")
	if err != nil {
		return fmt.Errorf("the CRL file %v", err)
	}
	found := map[string][]int{}
	for j, b := range crlBlocks {
		crl, err := x509.ParseRevocationList(b.Bytes)
		if err != nil {
			return fmt.Errorf("CRL %d does not parse: %v", j+1, err)
		}
		signedBy := ""
		for _, k := range keys {
			if crl.CheckSignatureFrom(groups[k].certs[0]) == nil {
				signedBy = k
				break
			}
		}
		if signedBy == "" {
			return fmt.Errorf("CRL %d is signed by no key of the CA file", j+1)
		}
		g := groups[signedBy]
		for _, c := range g.certs {
			if !bytes.Equal(crl.RawIssuer, c.RawSubject) {
				return fmt.Errorf("CRL %d does not carry the issuer name of certificates %v of the CA file", j+1, g.positions)
			}
		}
		if now.Before(crl.ThisUpdate) {
			return fmt.Errorf("CRL %d is not valid before %s", j+1, crl.ThisUpdate.UTC().Format(time.RFC3339))
		}
		if crl.NextUpdate.IsZero() {
			return fmt.Errorf("CRL %d has no nextUpdate", j+1)
		}
		if !now.Before(crl.NextUpdate) {
			return fmt.Errorf("CRL %d expired on %s", j+1, crl.NextUpdate.UTC().Format(time.RFC3339))
		}
		found[signedBy] = append(found[signedBy], j+1)
	}
	for _, k := range keys {
		switch n := len(found[k]); {
		case n == 0:
			return fmt.Errorf("no CRL is signed by the key of certificates %v of the CA file", groups[k].positions)
		case n > 1:
			return fmt.Errorf("%d CRLs are signed by the key of certificates %v of the CA file: CRLs %v", n, groups[k].positions, found[k])
		}
	}
	return nil
}
