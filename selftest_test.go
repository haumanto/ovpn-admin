package main

// Tests of the self-test (selftest.go). They run on a fixture directory (a PKI of generated certificates, a real admin audit
// trail written by the panel's own code, a ban list, an OpenVPN log) and on stub commands: no test touches the firewall of the
// host, starts a container or needs easy-rsa. The one test that runs real processes uses shell scripts of its own as the
// "iptables" binary.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

var stNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const (
	stFenceCmd4 = "iptables -C INPUT -i tun+ -p tcp --dport 8080 -j DROP"
	stFenceCmd6 = "ip6tables -C INPUT -i tun+ -p tcp --dport 8080 -j DROP"
	stKeyBody   = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC-PRIVATE-KEY-BODY"

	// real bcrypt hashes of the password "correct horse" at cost 4 and 12 (generated once with golang.org/x/crypto/bcrypt)
	stHash4  = "$2a$04$rbAh2GYGizuw.ueid9MYdOQZo7phsydjnM2jyhMbOLEaFi9nSQ0Gu"
	stHash12 = "$2a$12$AM1IqK.aVwc7obr53kDsOetn8w0R8WthyPzMACN6TtJjXjM5lbY4."
)

// ---------------------------------------------------------------------------------------------------------------
// stub commands

// stTools stands in for iptables, ip6tables, sqlite3, openvpn, easyrsa and apk. It remembers every command line.
type stTools struct {
	mu     sync.Mutex
	calls  []string
	fence4 bool
	fence6 bool
	chain4 bool
	jump4  bool
	chain6 bool
	jump6  bool
	drop4  []string // sources of the "-A OVPN_BAN -s SRC -j DROP" rules the stub lists (as iptables -S prints them)
	drop6  []string // the same for OVPN_BAN6
	// beforeList and afterList run inside "iptables -S" of the chain family (v6): before the listing is built (a change they make is in it)
	// and after it (a change they make is not): where a concurrent unban or ban lands relative to the listing
	beforeList func(v6 bool)
	afterList  func(v6 bool)
	denied     bool            // "Permission denied (you must be root)", exit 4, like iptables without CAP_NET_ADMIN
	missing    map[string]bool // binaries that are not installed
	// sqlite3
	sqliteCode int
	sqliteOut  string
	hashOut    string // what "SELECT username, password FROM users" prints
	// versions
	openvpnOut string
	easyrsaOut string
	apkOut     string
}

func newStTools() *stTools {
	return &stTools{
		fence4: true, fence6: true, chain4: true, jump4: true, chain6: true, jump6: true,
		drop4:      []string{"203.0.113.9/32"}, // the one permanent ban of the fixture's bans.tsv
		missing:    map[string]bool{},
		sqliteOut:  "3\n",
		hashOut:    "alice|" + stHash12 + "\nbob|" + stHash12 + "\ncarol|\n", // carol has no password: not a hash
		openvpnOut: "OpenVPN 2.7.9 x86_64-alpine-linux-musl [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [MH/PKTINFO] [AEAD]\nbuilt on Oct 1 2026\n",
		easyrsaOut: "EasyRSA Version Information\nVersion:     ~VER~\nGenerated:   ~DATE~\nSSL Lib:     OpenSSL 3.5.9\nGit Commit:  ~GITHEAD~\n",
		apkOut:     "easy-rsa-3.2.5-r0 x86_64 {easy-rsa} (GPL-2.0-only) [installed]\n",
	}
}

func (f *stTools) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

func (f *stTools) ran(cmd string) bool {
	for _, c := range f.called() {
		if c == cmd {
			return true
		}
	}
	return false
}

func (f *stTools) run(_ context.Context, name string, args ...string) (string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(append([]string{name}, args...), " "))
	if f.missing[name] {
		return "", -1, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	switch name {
	case "iptables", "ip6tables":
		v6 := name == "ip6tables"
		if len(args) > 0 && args[0] == "-S" && f.beforeList != nil {
			f.beforeList(v6)
		}
		if f.denied {
			return name + ": Could not fetch rule set generation id: Permission denied (you must be root)\n", 4, nil
		}
		fence, chain, jump, cname, drops := f.fence4, f.chain4, f.jump4, "OVPN_BAN", f.drop4
		if v6 {
			fence, chain, jump, cname, drops = f.fence6, f.chain6, f.jump6, "OVPN_BAN6", f.drop6
		}
		switch args[0] {
		case "-C":
			if strings.Join(args, " ") == "-C INPUT -i tun+ -p tcp --dport 8080 -j DROP" && fence {
				return "", 0, nil
			}
			return name + ": Bad rule (does a matching rule exist in that chain?).\n", 1, nil
		case "-S":
			var b strings.Builder
			b.WriteString("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n")
			if chain {
				b.WriteString("-N " + cname + "\n")
			}
			if chain {
				for _, src := range drops {
					b.WriteString("-A " + cname + " -s " + src + " -j DROP\n")
				}
			}
			// decoys: a DROP of another chain must never count as a ban rule of this one
			b.WriteString("-N OTHER\n-A OTHER -s 198.51.100.77/32 -j DROP\n-A OTHER -j " + cname + "\n-A INPUT -j " + cname + "_SPARE\n-A " + cname + "_SPARE -s 203.0.113.99/32 -j DROP\n")
			if jump {
				b.WriteString("-A INPUT -p tcp -m tcp --dport 1194 -j " + cname + "\n")
			}
			if fence {
				b.WriteString("-A INPUT -i tun+ -p tcp -m tcp --dport 8080 -j DROP\n")
			}
			if f.afterList != nil {
				f.afterList(v6)
			}
			return b.String(), 0, nil
		}
	case "sqlite3":
		if strings.Contains(args[len(args)-1], "password") { // the hash read of hash_cost
			return f.hashOut, f.sqliteCode, nil
		}
		return f.sqliteOut, f.sqliteCode, nil
	case "openvpn":
		return f.openvpnOut, 0, nil
	case "easyrsa":
		return f.easyrsaOut, 0, nil
	case "apk":
		return f.apkOut, 0, nil
	}
	return "unexpected command\n", 127, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the fixture

type stFixture struct {
	t        *testing.T
	root     string
	pki      string
	state    string
	trail    string
	tools    *stTools
	ownerUID int
	applier  *rehashSpoolApplier // the re-hash applier of this "panel process"; healthy until a test sets an error
}

func stWriteCert(t *testing.T, pki, name string, serial int64, notAfter time.Time, kind string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notAfter.Add(-3 * 365 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	path := filepath.Join(pki, "issued", name+".crt")
	switch kind {
	case certKindCA:
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
		path = filepath.Join(pki, "ca.crt")
	case certKindServer:
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	default:
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stWriteCRL(t *testing.T, pki string, nextUpdate time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: stNow.Add(-24 * time.Hour), NotAfter: stNow.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: nextUpdate.Add(-180 * 24 * time.Hour), NextUpdate: nextUpdate,
	}, caCert, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pki, "crl.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newStFixture builds a healthy box: every check passes (and none is a WARN).
func newStFixture(t *testing.T) *stFixture {
	t.Helper()
	asAdmin(t)
	root := t.TempDir()
	f := &stFixture{t: t, root: root, pki: filepath.Join(root, "pki"), state: filepath.Join(root, "state"), tools: newStTools(), ownerUID: os.Getuid(),
		applier: &rehashSpoolApplier{now: func() time.Time { return stNow }}}
	f.trail = filepath.Join(f.state, "audit", "admin-audit.log")
	for _, d := range []string{filepath.Join(f.pki, "issued"), filepath.Join(f.pki, "private"), filepath.Join(f.state, "audit")} {
		stMust(t, os.MkdirAll(d, 0o700))
	}
	day := 24 * time.Hour
	stWriteCert(t, f.pki, "ca", 1, stNow.Add(3650*day), certKindCA)
	stWriteCert(t, f.pki, "server", 2, stNow.Add(700*day), certKindServer)
	stWriteCert(t, f.pki, "alice", 3, stNow.Add(300*day), certKindClient)
	stWriteCert(t, f.pki, "bob", 4, stNow.Add(200*day), certKindClient)
	stWriteCRL(t, f.pki, stNow.Add(150*day))
	index := "V\t351231235959Z\t\t02\tunknown\t/CN=server\nV\t351231235959Z\t\t03\tunknown\t/CN=alice\nV\t351231235959Z\t\t04\tunknown\t/CN=bob\n"
	stMust(t, os.WriteFile(filepath.Join(f.pki, "index.txt"), []byte(index), 0o600))
	key := "-----BEGIN PRIVATE KEY-----\n" + stKeyBody + "\n-----END PRIVATE KEY-----\n"
	stMust(t, os.WriteFile(filepath.Join(f.pki, "private", "ca.key"), []byte(key), 0o600))
	stMust(t, os.WriteFile(filepath.Join(f.pki, "private", "server.key"), []byte(key), 0o600))
	stMust(t, os.WriteFile(filepath.Join(f.pki, "users.db"), append([]byte(sqliteMagic), make([]byte, 84)...), 0o640))
	// a ban list with one permanent ban, written now
	stMust(t, os.WriteFile(filepath.Join(f.state, "bans.tsv"), []byte(fmt.Sprintf("203.0.113.9\t%d\t0\t3\tauth-failed\n", stNow.Unix())), 0o600))
	stMust(t, os.Chtimes(filepath.Join(f.state, "bans.tsv"), stNow.Add(-2*time.Hour), stNow.Add(-2*time.Hour)))
	f.writeLog("2026-11-30 10:00:00 tcp6-server:[2001:db8::7]:5555 TLS: Initial packet from [AF_INET6]\n" +
		"2026-11-30 10:00:01 tcp6-server:[2001:db8::7]:5555 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 256 bits EC, signature: ecdsa-with-SHA256, peer temporary key: 253 bits X25519\n")
	f.writeTrail(5)
	// v0.5.0: the server key, the record of the start gate and the acl-capability of the same start (handshake_wrap)
	f.writeHandshakeFixture()

	setFlag(t, easyrsaDirPath, root)
	setFlag(t, indexTxtPath, filepath.Join(f.pki, "index.txt"))
	setFlag(t, authDatabase, filepath.Join(f.pki, "users.db"))
	setFlag(t, authByPassword, true)
	setFlag(t, listenPort, "8080")
	setFlag(t, stateDir, f.state)
	setFlag(t, adminAuditFileFlag, f.trail)
	setFlag(t, insecureNoAuth, false)
	setFlag(t, masterSyncToken, "")
	setFlag(t, masterAllowInsecureHTTP, false)
	setFlag(t, storageBackend, "filesystem")
	setFlag(t, serverRole, "master")
	setFlag(t, selfTestOpenvpnLog, "")
	setFlag(t, selfTestIptablesBin, "iptables")
	setFlag(t, selfTestIp6tablesBin, "ip6tables")
	setFlag(t, easyrsaBinPath, "easyrsa")
	setFlag(t, mgmtAddress, []string{})
	setNetworks(t, "192.168.100.0/24", "fd00:192:168:100::/64")
	t.Setenv("OVPN_BAN_ENABLED", "")
	clearTelegram(t)
	return f
}

// stBoot is the boot id of the fixture's start: the one acl-capability and the record handshake-wrap both carry.
const stBoot = "0123456789abcdef0123456789abcdef"

// writeHandshakeFixture makes handshake_wrap PASS: a whole server key at 0600 owned by the test's user, acl-capability with the boot id, and
// the record of a start that passed its gate, with the key's sha256.
func (f *stFixture) writeHandshakeFixture() {
	f.t.Helper()
	key := filepath.Join(f.pki, "tls-crypt-v2-server.key")
	stMust(f.t, os.WriteFile(key, []byte(tlsCryptV2ServerHeader+"\nAAAA\n-----END OpenVPN tls-crypt-v2 server key-----\n"), 0o600))
	stMust(f.t, os.Chmod(key, 0o600))
	ctl := filepath.Join(f.state, "control")
	stMust(f.t, os.MkdirAll(ctl, 0o700))
	stMust(f.t, os.WriteFile(filepath.Join(ctl, "acl-capability"), []byte("ok\nboot="+stBoot+"\n"), 0o644))
	f.writeRecord("wrap=tls-crypt-v2", "tls_auth=absent", "auth=SHA256", "server_key_sha256="+f.keySHA(), "boot="+stBoot)
}

func (f *stFixture) keySHA() string {
	f.t.Helper()
	sum, err := sha256OfFile(filepath.Join(f.pki, "tls-crypt-v2-server.key"))
	stMust(f.t, err)
	return sum
}

func (f *stFixture) writeRecord(lines ...string) {
	f.t.Helper()
	stMust(f.t, os.WriteFile(filepath.Join(f.state, "control", "handshake-wrap"), []byte(strings.Join(lines, "\n")+"\n"), 0o644))
}

func (f *stFixture) writeLog(content string) {
	f.t.Helper()
	stMust(f.t, os.WriteFile(filepath.Join(f.state, "openvpn.log"), []byte(content), 0o600))
}

// writeTrail writes n records with the panel's own code (hash chain, checkpoint) and closes the trail.
func (f *stFixture) writeTrail(n int) {
	f.t.Helper()
	a, err := openAdminAuditLog(f.trail, "")
	stMust(f.t, err)
	for i := 0; i < n; i++ {
		_, err := a.Record("operator", "user.create", fmt.Sprintf("user%d", i), "127.0.0.1", adminAuditResultOK, "created")
		stMust(f.t, err)
	}
	a.Close()
}

// st is the self-test of the fixture: stub commands, the clock at stNow, no mgmt answer.
func (f *stFixture) st() *selfTest {
	return &selfTest{
		now:           func() time.Time { return stNow },
		run:           f.tools.run,
		ownerUID:      f.ownerUID,
		scanCerts:     scanCertsLocked,
		mgmtVersion:   func() string { return "" },
		appVersion:    func() string { return "0.1.12" },
		sleep:         func(time.Duration) {},
		rehashApplier: func() *rehashSpoolApplier { return f.applier },
		auditProbeFn:  auditProbeOKFn,
	}
}

func (f *stFixture) report() selfTestReport { return f.st().Run() }

func (r selfTestReport) get(t *testing.T, name string) selfTestCheck {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", name, r.Checks)
	return selfTestCheck{}
}

func (r selfTestReport) statuses() map[string]string {
	m := map[string]string{}
	for _, c := range r.Checks {
		m[c.Name] = c.Status
	}
	return m
}

func expectStatus(t *testing.T, r selfTestReport, name, want string, detail ...string) selfTestCheck {
	t.Helper()
	c := r.get(t, name)
	if c.Status != want {
		t.Fatalf("%s: status %s, want %s: %s", name, c.Status, want, c.Detail)
	}
	for _, d := range detail {
		if !strings.Contains(c.Detail, d) {
			t.Fatalf("%s: detail %q does not contain %q", name, c.Detail, d)
		}
	}
	return c
}

func useSelfTest(t *testing.T, s *selfTest) {
	t.Helper()
	old := newSelfTestFor
	newSelfTestFor = func(*OvpnAdmin) *selfTest { return s }
	t.Cleanup(func() { newSelfTestFor = old })
}

var allChecks = []string{"admin_fence", "ban_jail", "crl_age", "cert_expiry", "key_modes", "credentials", "control_channel", "audit_chain", "audit_append", "sync", "versions", "pki_readable", "rehash_spool", "rehash_drain", "hash_cost", "handshake_wrap"}

// ---------------------------------------------------------------------------------------------------------------
// the report as a whole

func TestSelfTestHealthyFixtureIsAllPass(t *testing.T) {
	f := newStFixture(t)
	r := f.report()
	var names []string
	for _, c := range r.Checks {
		names = append(names, c.Name)
		if c.Status != selfTestPass {
			t.Errorf("%s: %s: %s", c.Name, c.Status, c.Detail)
		}
		if c.Detail == "" {
			t.Errorf("%s has no detail", c.Name)
		}
	}
	if strings.Join(names, ",") != strings.Join(allChecks, ",") {
		t.Fatalf("checks and their order: %v", names)
	}
	if r.Verdict != selfTestPass || selfTestExitCode(r) != 0 {
		t.Fatalf("verdict %s, exit %d", r.Verdict, selfTestExitCode(r))
	}
	if pass, warn, fail := r.counts(); pass != 16 || warn != 0 || fail != 0 {
		t.Fatalf("counts %d/%d/%d", pass, warn, fail)
	}
	if _, err := time.Parse(time.RFC3339, r.GeneratedAt); err != nil {
		t.Fatalf("generatedAt %q: %v", r.GeneratedAt, err)
	}
	// the firewall is asked exactly as the contract says, for both families (IPv6 is on in the fixture)
	for _, want := range []string{stFenceCmd4, stFenceCmd6, "iptables -S", "ip6tables -S"} {
		if !f.tools.ran(want) {
			t.Errorf("command %q was not run; ran %q", want, f.tools.called())
		}
	}
}

func TestSelfTestCLIOutputIsAlignedWithAVerdict(t *testing.T) {
	f := newStFixture(t)
	var out bytes.Buffer
	if code := runSelfTestCLI(&out, f.st()); code != 0 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 1+16+1 {
		t.Fatalf("%d lines:\n%s", len(lines), out.String())
	}
	if !strings.HasPrefix(lines[0], "ovpn-admin ") || !strings.Contains(lines[0], "self-test") {
		t.Fatalf("header: %q", lines[0])
	}
	// "control_channel" is the widest name (15): the status column starts at the same offset on every line
	for i, name := range allChecks {
		line := lines[1+i]
		if !strings.HasPrefix(line, name) || line[15:17] != "  " || line[17:21] != "PASS" || line[21:23] != "  " || len(line) <= 23 {
			t.Errorf("line %d is not aligned: %q", i, line)
		}
	}
	if lines[len(lines)-1] != "verdict: PASS (16 PASS, 0 WARN, 0 FAIL)" {
		t.Fatalf("verdict line: %q", lines[len(lines)-1])
	}
}

func TestSelfTestExitCodes(t *testing.T) {
	f := newStFixture(t)
	var out bytes.Buffer
	// WARN is allowed: 0
	f.tools.denied = true
	if code := runSelfTestCLI(&out, f.st()); code != 0 || !strings.Contains(out.String(), "WARN") || strings.Contains(out.String(), "FAIL ") {
		t.Fatalf("only WARN: exit %d\n%s", code, out.String())
	}
	// a FAIL: 1
	f = newStFixture(t)
	f.tools.fence4 = false
	out.Reset()
	if code := runSelfTestCLI(&out, f.st()); code != 1 || !strings.Contains(out.String(), "verdict: FAIL") {
		t.Fatalf("a FAIL: exit %d\n%s", code, out.String())
	}
	// an internal error (a check that panics): 2, and the other checks still ran
	f = newStFixture(t)
	old := selfTestRegistry
	selfTestRegistry = func() []selfTestEntry {
		return append([]selfTestEntry{{"boom", func(*selfTest) (string, string) { panic("kaboom") }}}, old()...)
	}
	t.Cleanup(func() { selfTestRegistry = old })
	out.Reset()
	if code := runSelfTestCLI(&out, f.st()); code != 2 {
		t.Fatalf("internal error: exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "boom") || !strings.Contains(out.String(), "internal error") || !strings.Contains(out.String(), "pki_readable     PASS") {
		t.Fatalf("the panic must show and the rest must run:\n%s", out.String())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// admin_fence

func TestSelfTestFenceRemovedIsFail(t *testing.T) {
	f := newStFixture(t)
	f.tools.fence4 = false
	r := f.report()
	expectStatus(t, r, "admin_fence", selfTestFail, "iptables", "tun+", "8080")
	if r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
		t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
	}
	// one failure hides nothing: every other check still ran and passed
	for _, name := range allChecks {
		if name != "admin_fence" {
			expectStatus(t, r, name, selfTestPass)
		}
	}
}

func TestSelfTestFenceIPv6TwinIsRequiredOnlyWithIPv6(t *testing.T) {
	f := newStFixture(t)
	f.tools.fence6 = false
	expectStatus(t, f.report(), "admin_fence", selfTestFail, "ip6tables")

	f = newStFixture(t)
	f.tools.fence6 = false
	setNetworks(t, "192.168.100.0/24", "")
	r := f.report()
	expectStatus(t, r, "admin_fence", selfTestPass)
	for _, c := range f.tools.called() {
		if strings.HasPrefix(c, "ip6tables") {
			t.Fatalf("IPv6 is off, ip6tables must not run: %q", c)
		}
	}
	// the port is the panel's own
	setFlag(t, listenPort, "9090")
	expectStatus(t, f.report(), "admin_fence", selfTestFail)
	if !f.tools.ran("iptables -C INPUT -i tun+ -p tcp --dport 9090 -j DROP") {
		t.Fatalf("the rule of the configured port was not asked: %q", f.tools.called())
	}
	setFlag(t, listenPort, "http")
	expectStatus(t, f.report(), "admin_fence", selfTestFail, "not a port")
}

func TestSelfTestFirewallThatCannotBeReadIsWarnNotPassNotFail(t *testing.T) {
	f := newStFixture(t)
	f.tools.denied = true
	r := f.report()
	c := expectStatus(t, r, "admin_fence", selfTestWarn, "CAP_NET_ADMIN")
	if strings.Contains(c.Detail, "no rule") {
		t.Fatalf("a firewall that cannot be read must not claim the rule is missing: %s", c.Detail)
	}
	expectStatus(t, r, "ban_jail", selfTestWarn, "CAP_NET_ADMIN")
	if r.Verdict != selfTestPass {
		t.Fatalf("verdict %s", r.Verdict)
	}
}

func TestSelfTestMissingIptablesBinaryIsFail(t *testing.T) {
	f := newStFixture(t)
	f.tools.missing["iptables"] = true
	r := f.report()
	expectStatus(t, r, "admin_fence", selfTestFail, "not installed")
	expectStatus(t, r, "ban_jail", selfTestFail, "not installed")
}

func TestSelfTestIptablesBinaryIsTheConfiguredOne(t *testing.T) {
	f := newStFixture(t)
	setFlag(t, selfTestIptablesBin, "iptables-legacy")
	setFlag(t, selfTestIp6tablesBin, "ip6tables-legacy")
	r := f.report()
	// the stub does not know iptables-legacy: exit 127 is "cannot read", not a pass; both families say the same, once
	c := expectStatus(t, r, "admin_fence", selfTestWarn, "iptables-legacy")
	if strings.Count(c.Detail, "cannot read the firewall") != 1 || !strings.Contains(c.Detail, "ip6tables: the same") {
		t.Fatalf("the same warning twice: %s", c.Detail)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// ban_jail

func TestSelfTestBanJail(t *testing.T) {
	t.Run("no ban chain", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.chain4 = false
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN", "does not exist")
	})
	t.Run("a chain that INPUT never reaches", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.jump4 = false // the stub lists decoys: a jump from another chain and a jump to OVPN_BAN_SPARE
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "no jump to OVPN_BAN")
	})
	t.Run("IPv6 chain missing", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.chain6 = false
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN6")
	})
	t.Run("IPv6 chain is not asked with IPv6 off", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.chain6 = false
		setNetworks(t, "192.168.100.0/24", "")
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("no ban ever written", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.state, "bans.tsv")))
		r := f.report()
		expectStatus(t, r, "ban_jail", selfTestWarn, "no ban has ever been written")
		if r.Verdict != selfTestPass {
			t.Fatalf("WARN must not fail the verdict: %s", r.Verdict)
		}
	})
	t.Run("a ban list nobody has written for 30 days", func(t *testing.T) {
		f := newStFixture(t)
		old := stNow.Add(-31 * 24 * time.Hour)
		stMust(t, os.Chtimes(filepath.Join(f.state, "bans.tsv"), old, old))
		expectStatus(t, f.report(), "ban_jail", selfTestWarn, "31 days ago")
		young := stNow.Add(-29 * 24 * time.Hour)
		stMust(t, os.Chtimes(filepath.Join(f.state, "bans.tsv"), young, young))
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("a ban list that cannot be read", func(t *testing.T) {
		f := newStFixture(t)
		p := filepath.Join(f.state, "bans.tsv")
		stMust(t, os.Remove(p))
		stMust(t, os.Mkdir(p, 0o700)) // reading a directory fails whoever runs the test
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "not readable")
	})
	t.Run("engine switched off", func(t *testing.T) {
		f := newStFixture(t)
		t.Setenv("OVPN_BAN_ENABLED", "false")
		f.tools.chain4 = false
		expectStatus(t, f.report(), "ban_jail", selfTestWarn, "OVPN_BAN_ENABLED=false")
	})
	t.Run("the addresses of the bans are not reported", func(t *testing.T) {
		f := newStFixture(t)
		c := expectStatus(t, f.report(), "ban_jail", selfTestPass, "1 active ban")
		if strings.Contains(c.Detail, "203.0.113.9") {
			t.Fatalf("an address in the detail: %s", c.Detail)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// ban_jail: the ban list against the DROP rules, source by source

// stRuleSource is the source field "iptables -S" prints for a ban of src: an address carries /32 or /128, a network its prefix.
func stRuleSource(src string) string {
	if strings.Contains(src, "/") {
		return src
	}
	if strings.Contains(src, ":") {
		return src + "/128"
	}
	return src + "/32"
}

// setBans is the healthy state: bans.tsv holds one permanent ban per source and the stub firewall lists exactly one DROP rule for each,
// in the chain of its family. A test then breaks one side.
func (f *stFixture) setBans(sources ...string) {
	f.t.Helper()
	var rows strings.Builder
	f.tools.drop4, f.tools.drop6 = nil, nil
	for _, src := range sources {
		fmt.Fprintf(&rows, "%s\t%d\t0\t3\tauth-failed\n", src, stNow.Unix())
		if strings.Contains(src, ":") {
			f.tools.drop6 = append(f.tools.drop6, stRuleSource(src))
		} else {
			f.tools.drop4 = append(f.tools.drop4, stRuleSource(src))
		}
	}
	p := filepath.Join(f.state, "bans.tsv")
	stMust(f.t, os.WriteFile(p, []byte(rows.String()), 0o600))
	stMust(f.t, os.Chtimes(p, stNow.Add(-2*time.Hour), stNow.Add(-2*time.Hour)))
}

func stTenSources() []string {
	var s []string
	for i := 1; i <= 10; i++ {
		s = append(s, fmt.Sprintf("203.0.113.%d", i))
	}
	return s
}

func TestSelfTestBanRules(t *testing.T) {
	notIn := func(t *testing.T, c selfTestCheck, parts ...string) {
		t.Helper()
		for _, p := range parts {
			if strings.Contains(c.Detail, p) {
				t.Fatalf("detail %q must not contain %q", c.Detail, p)
			}
		}
	}

	// 1. the reported case: ten active rows, nine DROP rules, chain and jump intact
	t.Run("ten rows nine rules", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = f.tools.drop4[:9] // the 10th rule (203.0.113.10) is gone
		r := f.report()
		c := expectStatus(t, r, "ban_jail", selfTestFail, "203.0.113.10", "1 of 10", "OVPN_BAN")
		notIn(t, c, "203.0.113.9,", "203.0.113.1,")
		if r.Verdict != selfTestFail {
			t.Fatalf("verdict %s", r.Verdict)
		}
	})

	// 2. control
	t.Run("ten rows ten rules", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		c := expectStatus(t, f.report(), "ban_jail", selfTestPass, "10 active ban")
		notIn(t, c, "203.0.113.")
	})

	// 3. a count match is not enough: ten rules, but one of them is another source
	t.Run("ten rows ten rules one is another source", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4[6] = "198.51.100.7/32" // 203.0.113.7 is not dropped any more, a stranger is
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "203.0.113.7")
		notIn(t, c, "198.51.100.7", "203.0.113.8")
	})

	// 4 and 5. the old verdicts survive
	t.Run("missing jump", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.jump4 = false
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "no jump to OVPN_BAN")
		notIn(t, c, "have no DROP rule")
	})
	t.Run("missing chain", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.chain4 = false
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN", "does not exist")
		notIn(t, c, "have no DROP rule")
	})

	// 6. formatting is not a difference
	t.Run("/32 suffix against the plain address", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7", "203.0.113.8")
		f.tools.drop4 = []string{"203.0.113.7/32", "203.0.113.8/32"}
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("a listing without the /32", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7", "203.0.113.8")
		f.tools.drop4 = []string{"203.0.113.7", "203.0.113.8"}
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("a /32 in the row against a plain rule", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7/32")
		f.tools.drop4 = []string{"203.0.113.7"}
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})

	// 7. IPv6
	t.Run("IPv6 /128 against the plain address, and a /64 network", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8::7", "2001:db8:1:2::/64", "2001:db8:aa::/48")
		if got := strings.Join(f.tools.drop6, " "); got != "2001:db8::7/128 2001:db8:1:2::/64 2001:db8:aa::/48" {
			t.Fatalf("stub rules %q", got)
		}
		expectStatus(t, f.report(), "ban_jail", selfTestPass, "OVPN_BAN6")
		f.tools.drop6 = []string{"2001:db8::7", "2001:db8:1:2::/64", "2001:db8:aa::/48"} // plain, without /128
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("a /64 ban is not met by the /128 of its first address", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8:1:2::/64")
		f.tools.drop6 = []string{"2001:db8:1:2::/128"}
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN6", "2001:db8:1:2::/64")
	})
	t.Run("a /128 ban is not met by the /64 around it", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8:1:2::7")
		f.tools.drop6 = []string{"2001:db8:1:2::/64"}
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN6", "2001:db8:1:2::7")
	})
	t.Run("an IPv6 address written in another form", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:0db8:0000:0000:0000:0000:0000:0007")
		f.tools.drop6 = []string{"2001:db8::7/128"}
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("an IPv6 ban with no rule in OVPN_BAN6 names the IPv6 chain only", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8::7")
		f.tools.drop6 = nil
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "ip6tables", "OVPN_BAN6", "2001:db8::7")
		notIn(t, c, "iptables: 1 of")
	})
	t.Run("a rule in the chain of the other family does not count", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8::7")
		f.tools.drop4, f.tools.drop6 = []string{"2001:db8::7/128"}, []string{"203.0.113.9/32"}
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN", "OVPN_BAN6", "203.0.113.9", "2001:db8::7")
		if strings.Count(c.Detail, "no DROP rule") != 2 {
			t.Fatalf("each family names its own missing source: %s", c.Detail)
		}
	})
	t.Run("IPv6 off: an IPv6 row is not compared", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8::7")
		f.tools.drop6 = nil
		setNetworks(t, "192.168.100.0/24", "")
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})

	// 8. no substring match
	t.Run("203.0.113.7 is not 203.0.113.70", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7")
		f.tools.drop4 = []string{"203.0.113.70/32"}
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "203.0.113.7")
		notIn(t, c, "203.0.113.70")
	})
	t.Run("a DROP of another chain does not count", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("198.51.100.77") // the decoy chain OTHER holds a DROP for exactly this address
		f.tools.drop4 = nil
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "198.51.100.77")
	})
	t.Run("a DROP of the spare chain does not count", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.99") // the stub lists a DROP for it in OVPN_BAN_SPARE
		f.tools.drop4 = nil
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "203.0.113.99")
	})
	t.Run("a rule that is not a plain source DROP does not count", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7")
		f.tools.drop4 = []string{"203.0.113.7/32 -p tcp"} // "-s SRC -p tcp -j DROP" drops less than the ban says
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "203.0.113.7")
	})

	// the list is capped like the rest of the file
	t.Run("the missing sources are capped at five", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = nil
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "10 of 10", "and 5 more")
		if n := strings.Count(c.Detail, "203.0.113."); n != 5 {
			t.Fatalf("%d sources named: %s", n, c.Detail)
		}
	})

	// a rule with no row is the ban engine's business
	t.Run("a DROP rule with no row is not a failure", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7")
		f.tools.drop4 = append(f.tools.drop4, "192.0.2.55/32", "192.0.2.56/32")
		expectStatus(t, f.report(), "ban_jail", selfTestPass)
	})
	t.Run("an expired row is not expected", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.7")
		p := filepath.Join(f.state, "bans.tsv")
		expired := fmt.Sprintf("203.0.113.7\t%d\t0\t3\tauth-failed\n203.0.113.8\t%d\t%d\t1\tauth-failed\n", stNow.Unix(), stNow.Unix()-7200, stNow.Unix()-60)
		stMust(t, os.WriteFile(p, []byte(expired), 0o600))
		stMust(t, os.Chtimes(p, stNow.Add(-2*time.Hour), stNow.Add(-2*time.Hour)))
		expectStatus(t, f.report(), "ban_jail", selfTestPass, "1 active ban")
	})
	t.Run("a temporary ban that has not run out is expected", func(t *testing.T) {
		f := newStFixture(t)
		p := filepath.Join(f.state, "bans.tsv")
		stMust(t, os.WriteFile(p, []byte(fmt.Sprintf("203.0.113.8\t%d\t%d\t1\tauth-failed\n", stNow.Unix()-60, stNow.Unix()+3600)), 0o600))
		stMust(t, os.Chtimes(p, stNow.Add(-2*time.Hour), stNow.Add(-2*time.Hour)))
		expectStatus(t, f.report(), "ban_jail", selfTestFail, "203.0.113.8") // the stub lists only 203.0.113.9
	})

	// 9. the file states stay what they were; a missing file is not a rule-comparison FAIL
	t.Run("no bans.tsv", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.state, "bans.tsv")))
		f.tools.drop4 = nil
		r := f.report()
		c := expectStatus(t, r, "ban_jail", selfTestWarn, "no ban has ever been written")
		notIn(t, c, "no DROP rule")
		if r.Verdict != selfTestPass {
			t.Fatalf("WARN must not fail the verdict: %s", r.Verdict)
		}
	})
	t.Run("bans.tsv unreadable", func(t *testing.T) {
		f := newStFixture(t)
		p := filepath.Join(f.state, "bans.tsv")
		stMust(t, os.Remove(p))
		stMust(t, os.Mkdir(p, 0o700))
		f.tools.drop4 = nil
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "not readable")
		notIn(t, c, "no DROP rule")
	})
	t.Run("an empty bans.tsv with DROP rules", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans()
		f.tools.drop4 = []string{"192.0.2.55/32"}
		expectStatus(t, f.report(), "ban_jail", selfTestPass, "0 active ban")
	})

	// 10. the engine is off
	t.Run("engine switched off", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = nil // ten rows and no rule at all: with the engine off nothing is compared
		t.Setenv("OVPN_BAN_ENABLED", "false")
		r := f.report()
		c := expectStatus(t, r, "ban_jail", selfTestWarn, "OVPN_BAN_ENABLED=false")
		notIn(t, c, "no DROP rule")
		if f.tools.ran("iptables -S") {
			t.Fatalf("the firewall was listed with the engine off: %v", f.tools.called())
		}
		if r.Verdict != selfTestPass {
			t.Fatalf("WARN must not fail the verdict: %s", r.Verdict)
		}
	})

	// the firewall cannot be read: the old WARN, no comparison
	t.Run("a firewall that cannot be read", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.denied = true
		c := expectStatus(t, f.report(), "ban_jail", selfTestWarn, "CAP_NET_ADMIN")
		notIn(t, c, "no DROP rule")
	})
}

// ---------------------------------------------------------------------------------------------------------------
// ban_jail: an unban that lands while the check runs is not a missing rule; a lost rule still is

// rowsOnly rewrites bans.tsv with one permanent row per source and leaves the stub firewall alone: the ban list moving on by itself,
// the way the ban engine's publish does.
func (f *stFixture) rowsOnly(sources ...string) {
	f.t.Helper()
	var rows strings.Builder
	for _, src := range sources {
		fmt.Fprintf(&rows, "%s\t%d\t0\t3\tauth-failed\n", src, stNow.Unix())
	}
	p := filepath.Join(f.state, "bans.tsv")
	stMust(f.t, os.WriteFile(p, []byte(rows.String()), 0o600))
	stMust(f.t, os.Chtimes(p, stNow.Add(-2*time.Hour), stNow.Add(-2*time.Hour)))
}

// without returns list minus one source.
func stWithout(list []string, drop string) []string {
	var out []string
	for _, s := range list {
		if s != drop && s != stRuleSource(drop) {
			out = append(out, s)
		}
	}
	return out
}

func TestSelfTestBanJailUnbanWhileRunning(t *testing.T) {
	const gone = "203.0.113.5"

	// the ban engine removes the rule, then the row. One unban landing just before the listing: both are gone when bans.tsv is read.
	// (b671b80 read bans.tsv before the listing: the row was in its snapshot, the rule not in the listing: a false FAIL.)
	t.Run("unban lands right before the listing", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.beforeList = func(v6 bool) {
			if v6 {
				return
			}
			f.tools.drop4 = stWithout(f.tools.drop4, gone)
			f.rowsOnly(stWithout(stTenSources(), gone)...)
			f.tools.beforeList = nil
		}
		c := expectStatus(t, f.report(), "ban_jail", selfTestPass, "9 active ban")
		if strings.Contains(c.Detail, "no DROP rule") {
			t.Fatalf("an unbanned source was reported: %s", c.Detail)
		}
	})

	// an unban landing just after the listing: the rule is in the listing and the row was in the first reading: nothing is missing
	// (the count is the one of that reading, 10)
	t.Run("unban lands right after the listing", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.afterList = func(v6 bool) {
			if v6 {
				return
			}
			f.rowsOnly(stWithout(stTenSources(), gone)...)
			f.tools.afterList = nil
		}
		expectStatus(t, f.report(), "ban_jail", selfTestPass, "10 active ban")
	})

	// the instant between the two steps of the engine: the rule is gone from the listing, the row is still in bans.tsv at the first
	// reading and gone at the second (after the pause)
	t.Run("rule gone, row removed a moment later", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.beforeList = func(v6 bool) {
			if !v6 {
				f.tools.drop4 = stWithout(f.tools.drop4, gone) // the row stays: the engine has not published yet
			}
		}
		st := f.st()
		var slept []time.Duration
		st.sleep = func(d time.Duration) {
			slept = append(slept, d)
			f.rowsOnly(stWithout(stTenSources(), gone)...) // the publish finished
		}
		c := expectStatus(t, st.Run(), "ban_jail", selfTestPass, "9 active ban")
		if len(slept) != 1 || slept[0] != selfTestUnbanSettle {
			t.Fatalf("the confirming reading waits once, %v: %v", selfTestUnbanSettle, slept)
		}
		if strings.Contains(c.Detail, "no DROP rule") {
			t.Fatalf("an unbanned source was reported: %s", c.Detail)
		}
	})

	// the same instant, but the row never goes: the rule is lost, and it is named
	t.Run("rule gone, row stays", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(f.tools.drop4, gone)
		st := f.st()
		slept := 0
		st.sleep = func(time.Duration) { slept++ }
		c := expectStatus(t, st.Run(), "ban_jail", selfTestFail, gone, "1 of 10", "OVPN_BAN")
		if slept != 1 {
			t.Fatalf("slept %d times", slept)
		}
		if strings.Contains(c.Detail, "203.0.113.4") {
			t.Fatalf("only the lost source is named: %s", c.Detail)
		}
	})

	// two rules lost, one of the two sources unbanned during the pause: only the other is named, of the rows that are left
	t.Run("two missing, one unbanned meanwhile", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(stWithout(f.tools.drop4, "203.0.113.5"), "203.0.113.6")
		st := f.st()
		st.sleep = func(time.Duration) { f.rowsOnly(stWithout(stTenSources(), "203.0.113.5")...) }
		c := expectStatus(t, st.Run(), "ban_jail", selfTestFail, "203.0.113.6", "1 of 9")
		if strings.Contains(c.Detail, "203.0.113.5") {
			t.Fatalf("the unbanned source is named: %s", c.Detail)
		}
	})

	// a ban added after the first reading is not named by this check (the next one sees it); the lost rule found first still is
	t.Run("a ban added meanwhile is not named", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(f.tools.drop4, "203.0.113.10")
		st := f.st()
		st.sleep = func(time.Duration) { f.rowsOnly(append(stTenSources(), "203.0.113.77")...) }
		c := expectStatus(t, st.Run(), "ban_jail", selfTestFail, "203.0.113.10")
		if strings.Contains(c.Detail, "203.0.113.77") {
			t.Fatalf("a source added after the first reading is named: %s", c.Detail)
		}
	})

	// bans.tsv unreadable at the second reading: the source is not confirmed gone, so it stays reported (fail closed)
	t.Run("the list cannot be read again", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(f.tools.drop4, "203.0.113.10")
		st := f.st()
		st.sleep = func(time.Duration) { stMust(t, os.Remove(filepath.Join(f.state, "bans.tsv"))) }
		expectStatus(t, st.Run(), "ban_jail", selfTestFail, "203.0.113.10")
	})

	// a healthy box never waits
	t.Run("no pause when nothing is missing", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		st := f.st()
		st.sleep = func(time.Duration) { t.Fatal("a healthy check must not wait") }
		expectStatus(t, st.Run(), "ban_jail", selfTestPass, "10 active ban")
	})

	// each family reads bans.tsv around ITS listing: an IPv6 unban landing between the two listings is not a missing rule either
	t.Run("IPv6 unban between the two listings", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans("203.0.113.9", "2001:db8::7", "2001:db8::8")
		f.tools.beforeList = func(v6 bool) {
			if v6 {
				f.tools.drop6 = stWithout(f.tools.drop6, "2001:db8::8")
				f.rowsOnly("203.0.113.9", "2001:db8::7")
				f.tools.beforeList = nil
			}
		}
		c := expectStatus(t, f.report(), "ban_jail", selfTestPass)
		if strings.Contains(c.Detail, "no DROP rule") {
			t.Fatalf("an unbanned source was reported: %s", c.Detail)
		}
	})

	// the mirror of the unban cases: a ban landing in the window of the listing. The engine adds the rule, then the row. bans.tsv is read
	// before the listing and once more after settle, and a source is named only if it is in both: a row that appears later is not named.
	// (e92cfcb read bans.tsv only after the listing: the row was in its reading, the rule not in the listing: a false FAIL.)
	const fresh = "203.0.113.77"
	t.Run("ban lands right after the listing", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.afterList = func(v6 bool) {
			if v6 {
				return
			}
			f.tools.drop4 = append([]string{fresh}, f.tools.drop4...)
			f.rowsOnly(append(stTenSources(), fresh)...)
			f.tools.afterList = nil
		}
		st := f.st()
		st.sleep = func(time.Duration) {}
		c := st.Run().get(t, "ban_jail")
		if strings.Contains(c.Detail, fresh) {
			t.Fatalf("false FAIL: %s", c.Detail)
		}
		if c.Status != selfTestPass {
			t.Fatalf("status %s, want %s: %s", c.Status, selfTestPass, c.Detail)
		}
	})

	// the same window with the row written and the rule not (yet) anywhere: the listing never had it, the second reading is not needed
	t.Run("ban lands right after the listing, rule never in the listing", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.afterList = func(v6 bool) {
			if v6 {
				return
			}
			f.rowsOnly(append(stTenSources(), fresh)...)
			f.tools.afterList = nil
		}
		st := f.st()
		st.sleep = func(time.Duration) { t.Fatal("nothing was missing at the first reading: no pause") }
		c := st.Run().get(t, "ban_jail")
		if strings.Contains(c.Detail, fresh) || c.Status != selfTestPass {
			t.Fatalf("false FAIL: %s %s", c.Status, c.Detail)
		}
	})

	// a ban landing just before the listing: row and rule are both there when the listing is built, the row was not in the first reading
	t.Run("ban lands right before the listing", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.beforeList = func(v6 bool) {
			if v6 {
				return
			}
			f.tools.drop4 = append([]string{fresh}, f.tools.drop4...)
			f.rowsOnly(append(stTenSources(), fresh)...)
			f.tools.beforeList = nil
		}
		c := f.report().get(t, "ban_jail")
		if strings.Contains(c.Detail, fresh) || c.Status != selfTestPass {
			t.Fatalf("false FAIL: %s %s", c.Status, c.Detail)
		}
	})

	// a ban landing during the settle, with a lost rule that makes the check wait: the lost rule is named, the new row is not
	t.Run("ban lands during the settle", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(f.tools.drop4, "203.0.113.3")
		st := f.st()
		st.sleep = func(time.Duration) { f.rowsOnly(append(stTenSources(), fresh)...) } // the row of a ban whose rule the listing never had
		c := expectStatus(t, st.Run(), "ban_jail", selfTestFail, "203.0.113.3")
		if strings.Contains(c.Detail, fresh) {
			t.Fatalf("a ban that landed during the settle is named: %s", c.Detail)
		}
	})

	// both windows at once: a ban after the listing and a rule really lost. Only the lost rule is named.
	t.Run("ban after the listing and a lost rule", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(f.tools.drop4, "203.0.113.10")
		f.tools.afterList = func(v6 bool) {
			if v6 {
				return
			}
			f.rowsOnly(append(stTenSources(), fresh)...)
			f.tools.afterList = nil
		}
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "203.0.113.10")
		if strings.Contains(c.Detail, fresh) {
			t.Fatalf("a ban that landed after the listing is named: %s", c.Detail)
		}
	})

	// the first reading fails: nothing to intersect against, so the check falls back to the listing, one reading after it, and the settle
	// reading (the order of e92cfcb). A lost rule whose row stays is still named; an unban during the settle still is not.
	t.Run("the first reading fails", func(t *testing.T) {
		run := func(t *testing.T, unban bool) (string, string) {
			f := newStFixture(t)
			f.setBans(stTenSources()...)
			f.tools.drop4 = stWithout(f.tools.drop4, "203.0.113.10")
			st := f.st()
			st.sleep = func(time.Duration) {
				if unban {
					f.rowsOnly(stWithout(stTenSources(), "203.0.113.10")...)
				}
			}
			reads := 0
			readBans := func() ([]banEntry, bool) {
				reads++
				if reads == 1 {
					return nil, false
				}
				return st.selfTestActiveBans()
			}
			status, detail := st.jailOne(*selfTestIptablesBin, "OVPN_BAN", false, readBans, selfTestBanLines)
			if want := 3; reads != want {
				t.Fatalf("%d readings, want %d (the failed one, one after the listing, one after the settle)", reads, want)
			}
			return status, detail
		}
		if status, detail := run(t, false); status != selfTestFail || !strings.Contains(detail, "203.0.113.10") {
			t.Fatalf("a lost rule is not named: %s %s", status, detail)
		}
		if status, detail := run(t, true); status != selfTestPass || strings.Contains(detail, "no DROP rule") {
			t.Fatalf("an unban during the settle is named: %s %s", status, detail)
		}
	})

	// ---- pins of the leftovers and gaps named by QA t_72b65950 (REPORT.md F1, F2, F3) on d8dd64a. Tests only: each of the first two
	// records what the code does TODAY and why that is accepted; the last two lock down behaviour that is correct.

	// F1. KNOWN, ACCEPTED LEFTOVER: a false FAIL. The same source is unbanned before the listing and banned again before the confirming
	// reading: the row is in the first reading and in the second, the listing (taken in between) has no rule for it, so the source is
	// named although its DROP rule is live when the check ends. QA reproduced it on a real engine (same-source-unban-reban).
	// It needs an unban and a fresh ban of the SAME address inside one check (a few ms before the listing, a full engine ban inside the
	// 1 s settle), and the check runs every 24 h: the expected rate is about zero, the cost one noisy alert.
	// The fix was investigated and REJECTED (REPORT.md F1, scratch r3_fix.diff, never applied): confirming only when banned_at matches
	// between the two readings silences this case but also silences a rule that is really lost and restored by a re-ban (the engine
	// writes a new banned_at then), so it trades a rare false FAIL for a rare MISSED FAIL. Only a snapshot of rows and rules under the
	// engine's state lock is exact, and that is not worth it at this rate. If this test turns red, the behaviour changed: decide that on
	// purpose, do not just edit the expectation.
	t.Run("known leftover: same source unbanned before the listing and banned again before the confirming reading is named", func(t *testing.T) {
		const x = "203.0.113.5"
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.beforeList = func(v6 bool) {
			if v6 {
				return
			}
			// the unban: the engine removes the rule, then the row. The first reading (before the listing) already has the row.
			f.tools.drop4 = stWithout(f.tools.drop4, x)
			f.rowsOnly(stWithout(stTenSources(), x)...)
			f.tools.beforeList = nil
		}
		st := f.st()
		slept := 0
		st.sleep = func(time.Duration) {
			slept++
			// the fresh ban of the same address: rule, then row. The listing already taken has no rule for it.
			f.tools.drop4 = append(f.tools.drop4, stRuleSource(x))
			f.rowsOnly(stTenSources()...)
		}
		c := expectStatus(t, st.Run(), "ban_jail", selfTestFail, x, "1 of 10", "OVPN_BAN")
		if slept != 1 {
			t.Fatalf("slept %d times, want 1", slept)
		}
		live := false
		for _, r := range f.tools.drop4 {
			live = live || r == stRuleSource(x)
		}
		if !live {
			t.Fatalf("the staging is wrong: the DROP rule of %s is not live at the end, so this would be a true FAIL: %v", x, f.tools.drop4)
		}
		if strings.Contains(c.Detail, "203.0.113.4") || strings.Contains(c.Detail, "203.0.113.6") {
			t.Fatalf("only the re-banned source is named: %s", c.Detail)
		}
	})

	// F2. THE DEGRADED PATH, ACCEPTED: the first reading of bans.tsv fails, so there is nothing to intersect against and the check falls
	// back to the order of e92cfcb (listing, one reading after it, settle reading). A ban whose row lands after the listing, with no rule in
	// that listing, is in both of those readings and is therefore named: a false FAIL while its DROP rule is live. QA reproduced it on the
	// real engine (degraded-new-after-listing). It is accepted because the engine never makes a read fail once and succeed a moment later:
	// bans.tsv is replaced by atomic rename, so a concurrent reader gets the old or the new file, never ENOENT (ovpn-ban.sh write_file); a
	// persistent failure fails all three readings and names nothing. It needs an outside actor and a new ban inside a window of a few ms.
	// The comment on jailOne says the same. The sibling "the first reading fails" covers a lost rule and a settle-time unban only.
	t.Run("degraded path: the first reading fails and a ban lands after the listing, it is named (accepted)", func(t *testing.T) {
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.afterList = func(v6 bool) {
			if v6 {
				return
			}
			// the new ban lands after the listing was built: the listing has no rule for it, the row is there for every later reading
			f.rowsOnly(append(stTenSources(), fresh)...)
			f.tools.afterList = nil
		}
		st := f.st()
		slept := 0
		st.sleep = func(time.Duration) { slept++ }
		reads := 0
		readBans := func() ([]banEntry, bool) {
			reads++
			if reads == 1 {
				return nil, false
			}
			return st.selfTestActiveBans()
		}
		status, detail := st.jailOne(*selfTestIptablesBin, "OVPN_BAN", false, readBans, selfTestBanLines)
		if reads != 3 || slept != 1 {
			t.Fatalf("%d readings and %d pauses, want 3 and 1 (the failed one, one after the listing, one after the settle)", reads, slept)
		}
		if status != selfTestFail || !strings.Contains(detail, fresh) || !strings.Contains(detail, "1 of 11") {
			t.Fatalf("today the fallback names the new ban: %s %s", status, detail)
		}
	})

	// F3a. The mirror of "IPv6 unban between the two listings": an IPv6 ban landing after the IPv4 listing is not a missing rule of the
	// IPv6 chain. Each family reads bans.tsv before ITS OWN listing, so the row is not in the IPv6 first reading however the rule and the
	// listing fall; nothing is missing at that reading, no pause and no name. The second and third variants are the ones that bite: the
	// IPv6 listing does not have the rule, so a family that read bans.tsv only after its listing would name the address.
	const fresh6 = "2001:db8::77"
	for _, tc := range []struct {
		name  string
		stage func(f *stFixture)
	}{
		{"rule and row land between the two listings", func(f *stFixture) {
			f.tools.beforeList = func(v6 bool) {
				if v6 {
					f.tools.drop6 = append(f.tools.drop6, stRuleSource(fresh6))
					f.rowsOnly("203.0.113.9", "2001:db8::7", fresh6)
					f.tools.beforeList = nil
				}
			}
		}},
		{"row lands between the two listings, rule not in the IPv6 listing", func(f *stFixture) {
			f.tools.beforeList = func(v6 bool) {
				if v6 {
					f.rowsOnly("203.0.113.9", "2001:db8::7", fresh6)
					f.tools.beforeList = nil
				}
			}
		}},
		{"rule and row land right after the IPv6 listing", func(f *stFixture) {
			f.tools.afterList = func(v6 bool) {
				if v6 {
					f.tools.drop6 = append(f.tools.drop6, stRuleSource(fresh6))
					f.rowsOnly("203.0.113.9", "2001:db8::7", fresh6)
					f.tools.afterList = nil
				}
			}
		}},
	} {
		tc := tc
		t.Run("IPv6 ban "+tc.name, func(t *testing.T) {
			f := newStFixture(t)
			f.setBans("203.0.113.9", "2001:db8::7")
			tc.stage(f)
			st := f.st()
			st.sleep = func(time.Duration) { t.Fatal("nothing was missing at the first reading of either family: no pause") }
			c := expectStatus(t, st.Run(), "ban_jail", selfTestPass)
			if strings.Contains(c.Detail, fresh6) || strings.Contains(c.Detail, "no DROP rule") {
				t.Fatalf("a ban that landed after the first reading of its family is named: %s", c.Detail)
			}
		})
	}

	// F3b. A rule that is gone when the firewall is listed and back before the confirming reading is still named. The source is in both
	// readings (first ∩ again) and BOTH are compared with the one listing taken in between, which has no rule for it: the check saw an
	// active row with no rule at that instant, so the hole was real then (QA: "correct"; on a real host the watcher sweep's READD puts
	// the rule back and logs a WARNING, and the alert reports a real, if short, loss). This is NOT the F1 case: no unban and no re-ban
	// happened, the row never moved. Locks down that a restore after the listing does not hide a loss (that would be a missed FAIL).
	t.Run("rule gone at the listing, restored before the confirming reading: still named", func(t *testing.T) {
		const lost = "203.0.113.10"
		f := newStFixture(t)
		f.setBans(stTenSources()...)
		f.tools.drop4 = stWithout(f.tools.drop4, lost)
		st := f.st()
		slept := 0
		st.sleep = func(time.Duration) {
			slept++
			f.tools.drop4 = append(f.tools.drop4, stRuleSource(lost)) // the sweep puts the rule back; the row never moved
		}
		expectStatus(t, st.Run(), "ban_jail", selfTestFail, lost, "1 of 10", "OVPN_BAN")
		if slept != 1 {
			t.Fatalf("slept %d times, want 1", slept)
		}
	})
}

// the detail of a dual-family FAIL is cut between whole sources, never inside an address, and keeps the count of the rest of both
func TestSelfTestBanJailDetailFitsWholeItems(t *testing.T) {
	long4 := func(i int) string { return fmt.Sprintf("255.255.255.%d", 100+i) }                         // 15 runes
	long6 := func(i int) string { return fmt.Sprintf("2001:db8:85a3:1234:5678:9abc:8a2e:%x", 0x370+i) } // 36 runes
	build := func(n4, n6 int) (v4, v6 []string) {
		for i := 0; i < n4; i++ {
			v4 = append(v4, long4(i))
		}
		for i := 0; i < n6; i++ {
			v6 = append(v6, long6(i))
		}
		return
	}
	whole := func(t *testing.T, detail string, v4, v6 []string) {
		t.Helper()
		ok := map[string]bool{}
		for _, a := range append(append([]string{}, v4...), v6...) {
			ok[a] = true
		}
		for _, tok := range strings.FieldsFunc(detail, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }) {
			if (strings.Contains(tok, ":") || strings.Count(tok, ".") == 3) && !strings.HasSuffix(tok, ":") && !ok[tok] && !strings.HasPrefix(tok, "bans") {
				t.Fatalf("token %q is not a whole source: %s", tok, detail)
			}
		}
	}

	t.Run("worst case: both families far over the limit", func(t *testing.T) {
		f := newStFixture(t)
		v4, v6 := build(20, 20)
		f.setBans(append(append([]string{}, v4...), v6...)...)
		f.tools.drop4, f.tools.drop6 = nil, nil
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "OVPN_BAN:", "OVPN_BAN6:", "20 of 20")
		n := len([]rune(c.Detail))
		t.Logf("dual-family detail, %d runes: %s", n, c.Detail)
		if n > selfTestMaxDetail || strings.HasSuffix(c.Detail, "...") {
			t.Fatalf("the detail is cut (%d runes): %s", n, c.Detail)
		}
		if strings.Count(c.Detail, " more") != 2 {
			t.Fatalf("each family keeps the count of the rest: %s", c.Detail)
		}
		if !strings.Contains(c.Detail, "bans.tsv readable") {
			t.Fatalf("the sentence of bans.tsv was cut: %s", c.Detail)
		}
		whole(t, c.Detail, v4, v6)
	})

	t.Run("every size on each side stays whole and under the limit", func(t *testing.T) {
		for n4 := 0; n4 <= 8; n4++ {
			for n6 := 0; n6 <= 8; n6++ {
				if n4+n6 == 0 {
					continue
				}
				f := newStFixture(t)
				v4, v6 := build(n4, n6)
				// a permanent ban that has its rule keeps the rest of the fixture healthy
				f.setBans(append(append([]string{}, v4...), v6...)...)
				f.tools.drop4, f.tools.drop6 = nil, nil
				c := f.report().get(t, "ban_jail")
				if n := len([]rune(c.Detail)); n > selfTestMaxDetail || strings.HasSuffix(c.Detail, "...") {
					t.Fatalf("%d+%d missing: %d runes: %s", n4, n6, n, c.Detail)
				}
				whole(t, c.Detail, v4, v6)
			}
		}
	})

	// the longest sentence bans.tsv adds (a list nobody wrote for years) and the longest binary names in use: still under the limit
	t.Run("longest bans.tsv sentence and long binary names", func(t *testing.T) {
		f := newStFixture(t)
		v4, v6 := build(20, 20)
		f.setBans(append(append([]string{}, v4...), v6...)...)
		f.tools.drop4, f.tools.drop6 = nil, nil
		old := stNow.Add(-40000 * 24 * time.Hour)
		stMust(t, os.Chtimes(filepath.Join(f.state, "bans.tsv"), old, old))
		setFlag(t, selfTestIptablesBin, "iptables-legacy-extra-12")
		setFlag(t, selfTestIp6tablesBin, "ip6tables-legacy-extra-1")
		st := f.st()
		stub := st.run
		st.run = func(ctx context.Context, name string, args ...string) (string, int, error) {
			return stub(ctx, strings.TrimSuffix(strings.TrimSuffix(name, "-legacy-extra-12"), "-legacy-extra-1"), args...)
		}
		c := expectStatus(t, st.Run(), "ban_jail", selfTestFail, "20 of 20", "40000 days ago")
		n := len([]rune(c.Detail))
		t.Logf("longest case, %d runes: %s", n, c.Detail)
		if n > selfTestMaxDetail || strings.HasSuffix(c.Detail, "...") {
			t.Fatalf("the detail is cut (%d runes): %s", n, c.Detail)
		}
		whole(t, c.Detail, v4, v6)
	})

	t.Run("one family only has the room of both", func(t *testing.T) {
		f := newStFixture(t)
		setNetworks(t, "192.168.100.0/24", "")
		v4, _ := build(9, 0)
		f.setBans(v4...)
		f.tools.drop4 = nil
		c := expectStatus(t, f.report(), "ban_jail", selfTestFail, "9 of 9", "and 4 more")
		if strings.Count(c.Detail, "255.255.255.") != 5 {
			t.Fatalf("five named: %s", c.Detail)
		}
	})

	t.Run("selfTestFitList", func(t *testing.T) {
		items := []string{"aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc", "dddddddddd", "eeeeeeeeee", "ffffffffff", "gggggggggg"}
		for _, c := range []struct {
			items  []string
			budget int
			want   string
		}{
			{items, 200, "aaaaaaaaaa, bbbbbbbbbb, cccccccccc, dddddddddd, eeeeeeeeee and 2 more"},
			{items, 44, "aaaaaaaaaa, bbbbbbbbbb and 5 more"}, // three named and "and 4 more" are 45 runes
			{items, 21, "aaaaaaaaaa and 6 more"},
			{items, 1, "aaaaaaaaaa and 6 more"}, // the first source is always named, whole
			{items[:3], 40, "aaaaaaaaaa, bbbbbbbbbb, cccccccccc"},
		} {
			if got := selfTestFitList(c.items, c.budget); got != c.want {
				t.Errorf("budget %d: %q, want %q", c.budget, got, c.want)
			}
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// crl_age and cert_expiry

func TestSelfTestCrlAge(t *testing.T) {
	cases := []struct {
		name string
		next time.Duration
		want string
	}{
		{"half a year", 150 * 24 * time.Hour, selfTestPass},
		{"31 days", 31 * 24 * time.Hour, selfTestPass},
		{"29 days", 29 * 24 * time.Hour, selfTestWarn},
		{"8 days", 8 * 24 * time.Hour, selfTestWarn},
		{"6 days", 6 * 24 * time.Hour, selfTestFail},
		{"a minute", time.Minute, selfTestFail},
		{"expired", -time.Hour, selfTestFail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newStFixture(t)
			stWriteCRL(t, f.pki, stNow.Add(c.next))
			r := f.report()
			got := expectStatus(t, r, "crl_age", c.want)
			if c.want == selfTestFail && c.next < 0 && !strings.Contains(got.Detail, "expired") {
				t.Fatalf("detail: %s", got.Detail)
			}
		})
	}
	t.Run("no CRL", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "crl.pem")))
		expectStatus(t, f.report(), "crl_age", selfTestFail, "cannot be read")
	})
	t.Run("not a CRL", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.WriteFile(filepath.Join(f.pki, "crl.pem"), []byte("garbage"), 0o644))
		expectStatus(t, f.report(), "crl_age", selfTestFail)
	})
}

func TestSelfTestCertExpiry(t *testing.T) {
	day := 24 * time.Hour
	t.Run("a certificate moved to within 3 days is FAIL and named", func(t *testing.T) {
		f := newStFixture(t)
		stWriteCert(t, f.pki, "alice", 3, stNow.Add(3*day-time.Minute), certKindClient)
		r := f.report()
		expectStatus(t, r, "cert_expiry", selfTestFail, "alice")
		if r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
			t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
		}
		expectStatus(t, r, "key_modes", selfTestPass) // independent
	})
	t.Run("boundaries: 7 days FAIL below, WARN below 30", func(t *testing.T) {
		for _, c := range []struct {
			left time.Duration
			want string
		}{{7*day - time.Second, selfTestFail}, {7*day + time.Second, selfTestWarn}, {30*day - time.Second, selfTestWarn}, {30*day + time.Second, selfTestPass}} {
			f := newStFixture(t)
			stWriteCert(t, f.pki, "bob", 4, stNow.Add(c.left), certKindClient)
			expectStatus(t, f.report(), "cert_expiry", c.want)
		}
	})
	t.Run("expired", func(t *testing.T) {
		f := newStFixture(t)
		stWriteCert(t, f.pki, "bob", 4, stNow.Add(-day), certKindClient)
		expectStatus(t, f.report(), "cert_expiry", selfTestFail, "bob", "expired")
	})
	t.Run("the server certificate and the CA count", func(t *testing.T) {
		f := newStFixture(t)
		stWriteCert(t, f.pki, "server", 2, stNow.Add(2*day), certKindServer)
		expectStatus(t, f.report(), "cert_expiry", selfTestFail, "server")
		f = newStFixture(t)
		stWriteCert(t, f.pki, "ca", 1, stNow.Add(10*day), certKindCA)
		expectStatus(t, f.report(), "cert_expiry", selfTestWarn, "ca")
	})
	t.Run("a revoked certificate does not count", func(t *testing.T) {
		f := newStFixture(t)
		stWriteCert(t, f.pki, "bob", 4, stNow.Add(-day), certKindClient)
		index := "V\t351231235959Z\t\t02\tunknown\t/CN=server\nV\t351231235959Z\t\t03\tunknown\t/CN=alice\nR\t351231235959Z\t261101000000Z\t04\tunknown\t/CN=bob\n"
		stMust(t, os.WriteFile(filepath.Join(f.pki, "index.txt"), []byte(index), 0o600))
		expectStatus(t, f.report(), "cert_expiry", selfTestPass)
	})
	t.Run("no CA, no server certificate", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "ca.crt")))
		expectStatus(t, f.report(), "cert_expiry", selfTestFail, "no CA certificate")
		f = newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "issued", "server.crt")))
		expectStatus(t, f.report(), "cert_expiry", selfTestFail, "no server certificate")
	})
	t.Run("many names are counted, not listed", func(t *testing.T) {
		f := newStFixture(t)
		for i := 0; i < 9; i++ {
			stWriteCert(t, f.pki, fmt.Sprintf("c%d", i), int64(10+i), stNow.Add(day), certKindClient)
		}
		expectStatus(t, f.report(), "cert_expiry", selfTestFail, "and 4 more")
	})
	t.Run("the detail names the soonest certificate", func(t *testing.T) {
		f := newStFixture(t)
		expectStatus(t, f.report(), "cert_expiry", selfTestPass, "4 certificates (2 client, 1 server, 1 CA)", "soonest: bob, 200.0 days left")
	})
}

func TestSelfTestPkiChecksAreSkippedOnKubernetes(t *testing.T) {
	f := newStFixture(t)
	setFlag(t, storageBackend, "kubernetes.secrets")
	r := f.report()
	for _, n := range []string{"crl_age", "cert_expiry", "key_modes", "pki_readable"} {
		expectStatus(t, r, n, selfTestWarn, "kubernetes.secrets")
	}
	expectStatus(t, r, "admin_fence", selfTestPass)
}

// ---------------------------------------------------------------------------------------------------------------
// key_modes and pki_readable

func TestSelfTestKeyModes(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		f := newStFixture(t)
		expectStatus(t, f.report(), "key_modes", selfTestPass, "ca.key 0600 root", "server.key 0600 root", "index.txt 0600", "users.db 0640")
	})
	for _, c := range []struct {
		file, what string
		mode       os.FileMode
	}{
		{"private/ca.key", "private/ca.key has mode 0644", 0o644},
		{"private/server.key", "private/server.key has mode 0640", 0o640},
		{"index.txt", "index.txt has mode 0644", 0o644},
		{"users.db", "users.db has mode 0646: writable by everybody", 0o646},
	} {
		t.Run("mode of "+c.file, func(t *testing.T) {
			f := newStFixture(t)
			stMust(t, os.Chmod(filepath.Join(f.pki, c.file), c.mode))
			expectStatus(t, f.report(), "key_modes", selfTestFail, c.what)
		})
	}
	t.Run("users.db readable by everybody is a warning: the login hook runs as nobody and needs it", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Chmod(filepath.Join(f.pki, "users.db"), 0o644)) // what openvpn-user leaves, measured
		r := f.report()
		expectStatus(t, r, "key_modes", selfTestWarn, "users.db has mode 0644", "root:nogroup 0640")
		if r.Verdict != selfTestPass {
			t.Fatal("a warning must not fail the verdict")
		}
		// a failure in the same check still wins, and names both
		stMust(t, os.Chmod(filepath.Join(f.pki, "index.txt"), 0o644))
		expectStatus(t, f.report(), "key_modes", selfTestFail, "index.txt has mode 0644", "users.db has mode 0644")
	})
	t.Run("a key readable by the group is not 0600", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Chmod(filepath.Join(f.pki, "private", "ca.key"), 0o660))
		expectStatus(t, f.report(), "key_modes", selfTestFail, "0660")
	})
	t.Run("0400 is stricter and accepted", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Chmod(filepath.Join(f.pki, "private", "server.key"), 0o400))
		expectStatus(t, f.report(), "key_modes", selfTestPass)
	})
	t.Run("not owned by root", func(t *testing.T) {
		f := newStFixture(t)
		f.ownerUID = os.Getuid() + 1 // stands for "root": the files belong to somebody else
		expectStatus(t, f.report(), "key_modes", selfTestFail, "owned by uid", "expected root")
	})
	t.Run("a missing key", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "private", "server.key")))
		expectStatus(t, f.report(), "key_modes", selfTestFail, "server.key does not exist")
	})
	t.Run("a slave holds no CA key", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "private", "ca.key")))
		expectStatus(t, f.report(), "key_modes", selfTestFail, "ca.key does not exist")
		setFlag(t, serverRole, "slave")
		expectStatus(t, f.report(), "key_modes", selfTestPass, "slave")
	})
	t.Run("no users.db without password authentication", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "users.db")))
		expectStatus(t, f.report(), "key_modes", selfTestFail, "users.db does not exist")
		setFlag(t, authByPassword, false)
		expectStatus(t, f.report(), "key_modes", selfTestPass, "password authentication is off")
	})
	t.Run("the key itself is never read into the answer", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Chmod(filepath.Join(f.pki, "private", "ca.key"), 0o644))
		r := f.report()
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), stKeyBody) || strings.Contains(string(raw), "BEGIN PRIVATE KEY") {
			t.Fatalf("key material in the answer: %s", raw)
		}
	})
}

func TestSelfTestPkiReadable(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		f := newStFixture(t)
		expectStatus(t, f.report(), "pki_readable", selfTestPass, "index.txt parses (3 records)", "users.db opens read-only (3 user rows)")
		if !f.tools.ran("sqlite3 -readonly " + filepath.Join(f.pki, "users.db") + " SELECT count(*) FROM users;") {
			t.Fatalf("users.db must be opened with -readonly: %q", f.tools.called())
		}
	})
	t.Run("a line of index.txt that is not a record", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.WriteFile(filepath.Join(f.pki, "index.txt"), []byte("V\t351231235959Z\t\t02\tunknown\t/CN=server\nthis is not a record\n"), 0o600))
		expectStatus(t, f.report(), "pki_readable", selfTestFail, "line 2")
	})
	t.Run("index.txt missing", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "index.txt")))
		expectStatus(t, f.report(), "pki_readable", selfTestFail, "index.txt is not readable")
	})
	t.Run("an empty index is a valid index", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.WriteFile(filepath.Join(f.pki, "index.txt"), nil, 0o600))
		expectStatus(t, f.report(), "pki_readable", selfTestPass, "0 records")
	})
	t.Run("users.db that is not a database", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.WriteFile(filepath.Join(f.pki, "users.db"), []byte("not a database at all, just text"), 0o640))
		expectStatus(t, f.report(), "pki_readable", selfTestFail, "not an SQLite database")
	})
	t.Run("sqlite3 cannot open it", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.sqliteCode, f.tools.sqliteOut = 1, "Error: database disk image is malformed\n"
		expectStatus(t, f.report(), "pki_readable", selfTestFail, "does not open read-only", "malformed")
	})
	t.Run("no sqlite3 command: the header decides", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.missing["sqlite3"] = true
		expectStatus(t, f.report(), "pki_readable", selfTestPass, "header checked only")
	})
	t.Run("users.db missing with password authentication on", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.pki, "users.db")))
		expectStatus(t, f.report(), "pki_readable", selfTestFail, "does not exist")
		setFlag(t, authByPassword, false)
		expectStatus(t, f.report(), "pki_readable", selfTestPass, "password authentication is off")
	})
}

// ---------------------------------------------------------------------------------------------------------------
// credentials, sync, versions

func TestSelfTestCredentials(t *testing.T) {
	f := newStFixture(t)
	expectStatus(t, f.report(), "credentials", selfTestPass)
	setFlag(t, basicPassword, "")
	expectStatus(t, f.report(), "credentials", selfTestFail, "only one")
	setFlag(t, basicPassword, "panel-test-pass")
	setFlag(t, basicUsername, "")
	expectStatus(t, f.report(), "credentials", selfTestFail, "only one")
	setFlag(t, basicPassword, "")
	expectStatus(t, f.report(), "credentials", selfTestFail, "no authentication")
	setFlag(t, insecureNoAuth, true)
	r := f.report()
	expectStatus(t, r, "credentials", selfTestWarn, "explicit choice")
	if r.Verdict != selfTestPass {
		t.Fatalf("the explicit flag is allowed: verdict %s", r.Verdict)
	}
}

func TestSelfTestSync(t *testing.T) {
	f := newStFixture(t)
	expectStatus(t, f.report(), "sync", selfTestPass, "sync is off")
	setFlag(t, masterSyncToken, "0123456789abcdef0123456789abcdef")
	expectStatus(t, f.report(), "sync", selfTestPass, "plain HTTP", "refused")
	setFlag(t, masterAllowInsecureHTTP, true)
	c := expectStatus(t, f.report(), "sync", selfTestFail, "plain HTTP")
	if strings.Contains(c.Detail, "0123456789abcdef") {
		t.Fatalf("the token is in the detail: %s", c.Detail)
	}
	// insecure HTTP without a token serves nothing
	setFlag(t, masterSyncToken, "")
	expectStatus(t, f.report(), "sync", selfTestPass)
	setFlag(t, masterSyncToken, "   ")
	expectStatus(t, f.report(), "sync", selfTestPass)
}

func TestSelfTestVersions(t *testing.T) {
	t.Run("all known", func(t *testing.T) {
		f := newStFixture(t)
		expectStatus(t, f.report(), "versions", selfTestPass, "ovpn-admin 0.1.12", "OpenVPN 2.7.9 (binary of this image)", "easy-rsa 3.2.5")
	})
	t.Run("the running server is asked first", func(t *testing.T) {
		f := newStFixture(t)
		s := f.st()
		s.mgmtVersion = func() string { return "2.7.7" }
		r := s.Run()
		expectStatus(t, r, "versions", selfTestPass, "OpenVPN 2.7.7 (running server)")
		if f.tools.ran("openvpn --version") {
			t.Fatal("the binary must not be asked when the server answered")
		}
	})
	t.Run("a dev build or no version is FAIL", func(t *testing.T) {
		for _, v := range []string{"dev", "", "  "} {
			f := newStFixture(t)
			s := f.st()
			s.appVersion = func() string { return v }
			expectStatus(t, s.Run(), "versions", selfTestFail, "not a release build")
		}
	})
	t.Run("easy-rsa prints its own version", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.easyrsaOut = "EasyRSA Version Information\nVersion:     3.1.7\n"
		expectStatus(t, f.report(), "versions", selfTestPass, "easy-rsa 3.1.7")
	})
	t.Run("versions that cannot be found are WARN", func(t *testing.T) {
		f := newStFixture(t)
		f.tools.missing["openvpn"], f.tools.missing["apk"] = true, true
		r := f.report()
		expectStatus(t, r, "versions", selfTestWarn, "OpenVPN version unknown", "easy-rsa version unknown")
		if r.Verdict != selfTestPass {
			t.Fatal("unknown versions are not a failure")
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// control_channel

func TestSelfTestControlChannel(t *testing.T) {
	ctl := func(v string) string {
		return "2026-11-30 10:00:01 tcp6-server:[2001:db8::7]:5555 Control Channel: " + v + ", cipher " + v + " TLS_AES_256_GCM_SHA384, peer certificate: 256 bits EC\n"
	}
	t.Run("the newest line decides", func(t *testing.T) {
		f := newStFixture(t)
		f.writeLog(ctl("TLSv1.0") + "noise\n" + ctl("TLSv1.2") + "more noise\n")
		expectStatus(t, f.report(), "control_channel", selfTestPass, "TLSv1.2")
		f.writeLog(ctl("TLSv1.3") + ctl("TLSv1.1") + "noise\n")
		expectStatus(t, f.report(), "control_channel", selfTestFail, "TLSv1.1", "TLS floor")
	})
	t.Run("old versions", func(t *testing.T) {
		for _, v := range []string{"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"} {
			f := newStFixture(t)
			f.writeLog(ctl(v))
			expectStatus(t, f.report(), "control_channel", selfTestFail, v)
		}
	})
	t.Run("a version nobody knows", func(t *testing.T) {
		f := newStFixture(t)
		f.writeLog(ctl("QUICv9"))
		expectStatus(t, f.report(), "control_channel", selfTestWarn, "QUICv9")
	})
	t.Run("a log without a handshake", func(t *testing.T) {
		f := newStFixture(t)
		f.writeLog("2026-11-30 09:00:00 OpenVPN 2.7.9 started\n2026-11-30 09:00:01 Initialization Sequence Completed\n")
		expectStatus(t, f.report(), "control_channel", selfTestWarn, "no client has connected")
	})
	t.Run("no log", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.state, "openvpn.log")))
		expectStatus(t, f.report(), "control_channel", selfTestWarn, "does not exist")
	})
	t.Run("a log that was just rotated: the copy still holds the handshake", func(t *testing.T) {
		f := newStFixture(t)
		old := ctl("TLSv1.3")
		f.writeLog("")
		stMust(t, os.WriteFile(filepath.Join(f.state, "openvpn.log.1"), []byte(old), 0o600))
		expectStatus(t, f.report(), "control_channel", selfTestPass, "TLSv1.3")
	})
	t.Run("a very long line before it does not hide it", func(t *testing.T) {
		f := newStFixture(t)
		f.writeLog(strings.Repeat("x", 3<<20) + "\n" + ctl("TLSv1.2"))
		expectStatus(t, f.report(), "control_channel", selfTestPass, "TLSv1.2")
	})
	t.Run("the log of the audit directory when there is no state directory", func(t *testing.T) {
		f := newStFixture(t)
		setFlag(t, stateDir, "")
		auditDir := t.TempDir()
		setFlag(t, auditPath, filepath.Join(auditDir, "audit.tsv"))
		stMust(t, os.WriteFile(filepath.Join(auditDir, "openvpn.log"), []byte(ctl("TLSv1.3")), 0o600))
		expectStatus(t, f.report(), "control_channel", selfTestPass, "TLSv1.3")
	})
	t.Run("an explicit log path wins", func(t *testing.T) {
		f := newStFixture(t)
		p := filepath.Join(t.TempDir(), "x.log")
		stMust(t, os.WriteFile(p, []byte(ctl("TLSv1.0")), 0o600))
		setFlag(t, selfTestOpenvpnLog, p)
		expectStatus(t, f.report(), "control_channel", selfTestFail, "TLSv1.0")
	})
	t.Run("the detail holds the version and the cipher, not the line", func(t *testing.T) {
		f := newStFixture(t)
		c := expectStatus(t, f.report(), "control_channel", selfTestPass, "TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384")
		if strings.Contains(c.Detail, "2001:db8") || strings.Contains(c.Detail, "peer certificate") {
			t.Fatalf("the log line leaked: %s", c.Detail)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// audit_chain

func alterAuditLine(t *testing.T, path string, line int, from, to string) {
	t.Helper()
	data, err := os.ReadFile(path)
	stMust(t, err)
	lines := strings.Split(string(data), "\n")
	if !strings.Contains(lines[line-1], from) {
		t.Fatalf("line %d has no %q: %s", line, from, lines[line-1])
	}
	lines[line-1] = strings.Replace(lines[line-1], from, to, 1)
	stMust(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600))
}

func TestSelfTestAuditChain(t *testing.T) {
	t.Run("an intact trail read from outside the panel", func(t *testing.T) {
		f := newStFixture(t)
		expectStatus(t, f.report(), "audit_chain", selfTestPass, "5 lines", "seq 1 to 5")
	})
	t.Run("an intact trail of the running panel", func(t *testing.T) {
		f := newStFixture(t)
		a, err := openAdminAuditLog(f.trail, "")
		stMust(t, err)
		t.Cleanup(a.Close)
		_, err = a.Record("operator", "user.create", "zed", "127.0.0.1", adminAuditResultOK, "created")
		stMust(t, err)
		s := f.st()
		s.audit = a
		expectStatus(t, s.Run(), "audit_chain", selfTestPass, "6 lines")
	})
	t.Run("a new trail with no record yet", func(t *testing.T) {
		f := newStFixture(t)
		for _, p := range []string{f.trail, f.trail + adminAuditCheckpointSuffix, filepath.Join(filepath.Dir(filepath.Dir(f.trail)), adminAuditSentinelName)} {
			stMust(t, os.Remove(p))
		}
		a, err := openAdminAuditLog(f.trail, "")
		stMust(t, err)
		a.Close()
		expectStatus(t, f.report(), "audit_chain", selfTestPass, "no record yet")
	})
	t.Run("the third line altered names the line", func(t *testing.T) {
		f := newStFixture(t)
		alterAuditLine(t, f.trail, 3, `"target":"user2"`, `"target":"mallory"`)
		r := f.report()
		c := expectStatus(t, r, "audit_chain", selfTestFail, "broken at seq 3", "line 3 of admin-audit.log", "hash")
		if strings.Contains(c.Detail, "mallory") {
			t.Fatalf("the altered text is echoed: %s", c.Detail)
		}
		if r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
			t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
		}
		// the same through the panel's own trail
		a, err := openAdminAuditLog(f.trail, "")
		if err == nil {
			t.Cleanup(a.Close)
			s := f.st()
			s.audit = a
			expectStatus(t, s.Run(), "audit_chain", selfTestFail, "seq 3")
		}
	})
	t.Run("the last line cut off", func(t *testing.T) {
		f := newStFixture(t)
		data, err := os.ReadFile(f.trail)
		stMust(t, err)
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		stMust(t, os.WriteFile(f.trail, []byte(strings.Join(lines[:4], "\n")+"\n"), 0o600))
		expectStatus(t, f.report(), "audit_chain", selfTestFail, "seq 5")
	})
	t.Run("a line removed from the middle", func(t *testing.T) {
		f := newStFixture(t)
		data, err := os.ReadFile(f.trail)
		stMust(t, err)
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		lines = append(lines[:1], lines[2:]...)
		stMust(t, os.WriteFile(f.trail, []byte(strings.Join(lines, "\n")+"\n"), 0o600))
		expectStatus(t, f.report(), "audit_chain", selfTestFail, "broken at seq 2")
	})
	t.Run("the trail is gone", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(f.trail))
		expectStatus(t, f.report(), "audit_chain", selfTestFail, "missing")
	})
	t.Run("no trail configured", func(t *testing.T) {
		f := newStFixture(t)
		setFlag(t, adminAuditFileFlag, "")
		expectStatus(t, f.report(), "audit_chain", selfTestFail, "no admin audit trail")
	})
	t.Run("a trail that cannot be vouched for is not green", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(f.trail+adminAuditCheckpointSuffix))
		expectStatus(t, f.report(), "audit_chain", selfTestFail, "cannot be verified", "no checkpoint")
	})
	t.Run("the command line changes nothing on disk", func(t *testing.T) {
		f := newStFixture(t)
		before := dirSnapshot(t, filepath.Dir(f.trail))
		f.report()
		f.report()
		if after := dirSnapshot(t, filepath.Dir(f.trail)); after != before {
			t.Fatalf("the audit directory changed:\nbefore %s\nafter  %s", before, after)
		}
	})
	t.Run("a read that races the writer is repeated once", func(t *testing.T) {
		f := newStFixture(t)
		s := f.st()
		slept := 0
		// the first read sees a half written last line, the second sees it complete
		data, err := os.ReadFile(f.trail)
		stMust(t, err)
		stMust(t, os.WriteFile(f.trail, data[:len(data)-20], 0o600))
		s.sleep = func(time.Duration) {
			slept++
			stMust(t, os.WriteFile(f.trail, data, 0o600))
		}
		expectStatus(t, s.Run(), "audit_chain", selfTestPass)
		if slept != 1 {
			t.Fatalf("slept %d times", slept)
		}
	})
}

func dirSnapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	stMust(t, err)
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		stMust(t, err)
		data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		fmt.Fprintf(&b, "%s:%d:%d:%x;", e.Name(), info.Size(), info.ModTime().UnixNano(), len(data))
	}
	parent := filepath.Dir(dir)
	pe, _ := os.ReadDir(parent)
	for _, e := range pe {
		fmt.Fprintf(&b, "[%s]", e.Name())
	}
	return b.String()
}

// ---------------------------------------------------------------------------------------------------------------
// nothing secret in an answer

func TestSelfTestAnswerHoldsNoSecret(t *testing.T) {
	f := newStFixture(t)
	const (
		pass   = "Pa55-never-print-XYZ"
		token  = "sync-token-never-print-ABC123"
		mpass  = "master-pass-never-print-QQ77"
		tgtoke = "999999:TG-TOKEN-never-print"
	)
	setFlag(t, basicPassword, pass)
	setFlag(t, masterSyncToken, token)
	setFlag(t, masterBasicAuthPassword, mpass)
	t.Setenv("OVPN_TELEGRAM_BOT_TOKEN", tgtoke)
	// make as many checks as possible say something: a failed fence, a bad key mode, a broken trail, a near certificate
	f.tools.fence4 = false
	f.tools.sqliteOut = "Error: " + pass + " " + token + "\n"
	f.tools.sqliteCode = 1
	stMust(t, os.Chmod(filepath.Join(f.pki, "private", "ca.key"), 0o644))
	stWriteCert(t, f.pki, "alice", 3, stNow.Add(48*time.Hour), certKindClient)
	alterAuditLine(t, f.trail, 3, `"target":"user2"`, `"target":"mallory"`)
	setFlag(t, masterAllowInsecureHTTP, true)

	r := f.report()
	var cli bytes.Buffer
	printSelfTestReport(&cli, r)
	raw, _ := json.Marshal(r)
	ca, err := os.ReadFile(filepath.Join(f.pki, "ca.crt"))
	stMust(t, err)
	caBody := strings.Split(string(ca), "\n")[1]
	for _, text := range []string{cli.String(), string(raw)} {
		for _, secret := range []string{pass, token, mpass, tgtoke, stKeyBody, "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE", caBody[:30]} {
			if strings.Contains(text, secret) {
				t.Errorf("%q is in the answer:\n%s", secret, text)
			}
		}
	}
	// the masked value took the place of the secret where a command echoed it
	if !strings.Contains(cli.String(), "***") {
		t.Errorf("the echoed secret was not masked:\n%s", cli.String())
	}
}

func TestSelfTestSanitize(t *testing.T) {
	setFlag(t, basicPassword, "hunter2-long")
	if got := selfTestSanitize("a\n\tb   c hunter2-long d"); got != "a b c *** d" {
		t.Fatalf("got %q", got)
	}
	if got := selfTestSanitize("x -----BEGIN RSA PRIVATE KEY----- MIIE"); strings.Contains(got, "MIIE") || !strings.Contains(got, "withheld") {
		t.Fatalf("PEM not withheld: %q", got)
	}
	long := selfTestSanitize(strings.Repeat("é", 1000))
	if n := len([]rune(long)); n != selfTestMaxDetail || !strings.HasSuffix(long, "...") {
		t.Fatalf("length %d: %q", n, long[len(long)-10:])
	}
	// a short secret would damage the text around it: not masked
	setFlag(t, basicPassword, "ab")
	if got := selfTestSanitize("table"); got != "table" {
		t.Fatalf("got %q", got)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the endpoint

func selfTestHandlerCall(t *testing.T, method string, creds bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/api/selftest", nil)
	if creds {
		req.SetBasicAuth(honestAdminUser, honestAdminPass)
	}
	rec := httptest.NewRecorder()
	certTestAdmin().selfTestHandler(rec, req)
	return rec
}

func TestSelfTestEndpointShapeAndAuth(t *testing.T) {
	f := newStFixture(t)
	useSelfTest(t, f.st())

	rec := selfTestHandlerCall(t, http.MethodGet, true)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	var body struct {
		Verdict     string `json:"verdict"`
		GeneratedAt string `json:"generatedAt"`
		Checks      []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
	}
	stMust(t, json.Unmarshal(rec.Body.Bytes(), &body))
	if body.Verdict != "PASS" || len(body.Checks) != 16 {
		t.Fatalf("%+v", body)
	}
	if _, err := time.Parse(time.RFC3339, body.GeneratedAt); err != nil {
		t.Fatal(err)
	}
	for i, c := range body.Checks {
		if c.Name != allChecks[i] || c.Status != "PASS" || c.Detail == "" {
			t.Errorf("check %d: %+v", i, c)
		}
	}
	var keys map[string]json.RawMessage
	stMust(t, json.Unmarshal(rec.Body.Bytes(), &keys))
	if len(keys) != 3 {
		t.Fatalf("the answer has exactly verdict, checks and generatedAt: %v", keys)
	}

	// admin credentials only
	if rec := selfTestHandlerCall(t, http.MethodGet, false); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "verdict") {
		t.Fatalf("without credentials: %d %s", rec.Code, rec.Body.String())
	}
	if rec := selfTestHandlerCall(t, http.MethodPost, true); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rec.Code)
	}
	setFlag(t, basicUsername, "")
	setFlag(t, basicPassword, "")
	if rec := selfTestHandlerCall(t, http.MethodGet, true); rec.Code != http.StatusForbidden {
		t.Fatalf("no credentials configured: %d", rec.Code)
	}
}

func TestSelfTestEndpointGivesTheVerdictOfTheCLI(t *testing.T) {
	for name, mutate := range map[string]func(*stFixture){
		"healthy":       func(*stFixture) {},
		"fence removed": func(f *stFixture) { f.tools.fence4 = false },
		"cert in 3 days": func(f *stFixture) {
			stWriteCert(t, f.pki, "bob", 4, stNow.Add(72*time.Hour-time.Minute), certKindClient)
		},
		"audit altered": func(f *stFixture) { alterAuditLine(t, f.trail, 3, `"target":"user2"`, `"target":"x"`) },
		"warn only":     func(f *stFixture) { f.tools.denied = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := newStFixture(t)
			mutate(f)
			useSelfTest(t, f.st())
			var cli bytes.Buffer
			code := runSelfTestCLI(&cli, f.st())

			rec := selfTestHandlerCall(t, http.MethodGet, true)
			var got selfTestReport
			stMust(t, json.Unmarshal(rec.Body.Bytes(), &got))
			want := map[bool]string{true: "FAIL", false: "PASS"}[code == 1]
			if got.Verdict != want {
				t.Fatalf("endpoint %s, CLI exit %d", got.Verdict, code)
			}
			if !strings.Contains(cli.String(), "verdict: "+got.Verdict) {
				t.Fatalf("CLI: %s", cli.String())
			}
			cliRep := f.report()
			if fmt.Sprint(got.statuses()) != fmt.Sprint(cliRep.statuses()) {
				t.Fatalf("statuses differ:\nendpoint %v\ncli      %v", got.statuses(), cliRep.statuses())
			}
		})
	}
}

func TestSelfTestEndpointRecordsTheRunInTheTrail(t *testing.T) {
	f := newStFixture(t)
	a := useAdminAudit(t, "")
	useSelfTest(t, f.st())
	if rec := selfTestHandlerCall(t, http.MethodGet, true); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	recs := auditActions(t, a)
	last := recs[len(recs)-1]
	if last.Action != "selftest.run" || last.Result != adminAuditResultOK || !strings.Contains(last.Detail, "verdict=PASS pass=16 warn=0 fail=0") {
		t.Fatalf("%+v", last)
	}
}

func TestSelfTestEndpointInternalErrorIs500(t *testing.T) {
	f := newStFixture(t)
	old := selfTestRegistry
	selfTestRegistry = func() []selfTestEntry {
		return []selfTestEntry{{"boom", func(*selfTest) (string, string) { panic("x") }}}
	}
	t.Cleanup(func() { selfTestRegistry = old })
	useSelfTest(t, f.st())
	rec := selfTestHandlerCall(t, http.MethodGet, true)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"FAIL"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the schedule and the Telegram message

func TestSelfTestScheduledFailSendsOneMessageAndLogsAnError(t *testing.T) {
	f := newStFixture(t)
	m := startTgMock(t)
	useTelegram(t, m)
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	f.tools.fence4 = false
	stWriteCert(t, f.pki, "bob", 4, stNow.Add(48*time.Hour), certKindClient)
	setFlag(t, masterSyncToken, "sync-token-never-print-ABC123")
	useSelfTest(t, f.st())

	rep := certTestAdmin().selfTestScheduled()
	if rep.Verdict != selfTestFail {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	texts := m.texts()
	if len(texts) != 1 {
		t.Fatalf("%d messages: %q", len(texts), texts)
	}
	msg := texts[0]
	for _, want := range []string{"self-test FAILED: 2 of 16", "admin_fence: ", "tun+", "cert_expiry: ", "bob"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	for _, no := range []string{"ban_jail", "versions", testBotToken, "sync-token-never-print", "BEGIN"} {
		if strings.Contains(msg, no) {
			t.Errorf("message holds %q:\n%s", no, msg)
		}
	}
	errs := 0
	for _, e := range hook.AllEntries() {
		if e.Level == log.ErrorLevel && strings.Contains(e.Message, "self-test:") {
			errs++
		}
		if strings.Contains(e.Message, testBotToken) {
			t.Errorf("the token is in the log: %s", e.Message)
		}
	}
	if errs < 3 { // one line per failed check and the verdict line
		t.Errorf("error lines: %d", errs)
	}
	// one message per run
	certTestAdmin().selfTestScheduled()
	if n := len(m.texts()); n != 2 {
		t.Fatalf("a second run sends its own message: %d", n)
	}
}

func TestSelfTestScheduledHealthyAndWarnSendNothing(t *testing.T) {
	f := newStFixture(t)
	m := startTgMock(t)
	useTelegram(t, m)
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	useSelfTest(t, f.st())
	if rep := certTestAdmin().selfTestScheduled(); rep.Verdict != selfTestPass {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	f.tools.denied = true
	if rep := certTestAdmin().selfTestScheduled(); rep.Verdict != selfTestPass {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	if n := len(m.texts()); n != 0 {
		t.Fatalf("%d messages for PASS and WARN: %q", n, m.texts())
	}
	for _, e := range hook.AllEntries() {
		if e.Level <= log.ErrorLevel {
			t.Errorf("an error line without a FAIL: %s", e.Message)
		}
	}
}

func TestSelfTestScheduledSurvivesTelegramProblems(t *testing.T) {
	f := newStFixture(t)
	f.tools.fence4 = false
	useSelfTest(t, f.st())
	// Telegram off
	clearTelegram(t)
	if rep := certTestAdmin().selfTestScheduled(); rep.Verdict != selfTestFail {
		t.Fatal(rep.Verdict)
	}
	// Telegram answering 500
	m := startTgMock(t)
	useTelegram(t, m)
	m.setStatus(500)
	if rep := certTestAdmin().selfTestScheduled(); rep.Verdict != selfTestFail {
		t.Fatal(rep.Verdict)
	}
	if len(m.texts()) != 1 {
		t.Fatalf("the failed send was not tried once: %d", len(m.texts()))
	}
}

func TestSelfTestMessageIsBoundedToOneMessage(t *testing.T) {
	rep := selfTestReport{}
	for i := 0; i < 40; i++ {
		rep.Checks = append(rep.Checks, selfTestCheck{Name: fmt.Sprintf("check%d", i), Status: selfTestFail, Detail: strings.Repeat("d", 390)})
	}
	if n := len([]rune(selfTestMessage(rep))); n > telegramMaxText || n < 3000 {
		t.Fatalf("message of %d characters", n)
	}
}

func TestSelfTestLoopRunsAndStops(t *testing.T) {
	f := newStFixture(t)
	var runs atomic.Int32
	s := f.st()
	old := newSelfTestFor
	newSelfTestFor = func(*OvpnAdmin) *selfTest { runs.Add(1); return s }
	t.Cleanup(func() { newSelfTestFor = old })

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { certTestAdmin().selfTestLoop(30*time.Millisecond, 30*time.Millisecond, stop); close(done) }()
	time.Sleep(10 * time.Millisecond)
	if runs.Load() != 0 {
		t.Fatal("the first run must wait for the delay (the openvpn container sets the firewall up while the panel starts)")
	}
	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if runs.Load() < 3 {
		t.Fatalf("only %d runs", runs.Load())
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop")
	}
}

func TestSelfTestEnabledOnlyFalseSwitchesItOff(t *testing.T) {
	for v, want := range map[string]bool{"": true, "true": true, "1": true, "yes": true, "TRUE": true, "false": false, "False": false, " false ": false, "FALSE": false} {
		setFlag(t, selfTestEnabledFlag, v)
		if got := selfTestEnabled(); got != want {
			t.Errorf("OVPN_SELFTEST_ENABLED=%q: enabled=%v, want %v", v, got, want)
		}
	}
	f := newStFixture(t)
	var runs atomic.Int32
	old := newSelfTestFor
	newSelfTestFor = func(*OvpnAdmin) *selfTest { runs.Add(1); return f.st() }
	t.Cleanup(func() { newSelfTestFor = old })
	setFlag(t, selfTestEnabledFlag, "false")
	done := make(chan struct{})
	go func() { certTestAdmin().selfTestLoop(time.Millisecond, time.Millisecond, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a switched off loop must return at once")
	}
	if runs.Load() != 0 {
		t.Fatal("a switched off loop ran")
	}
}

func TestSelfTestOnlyOneRunAtATime(t *testing.T) {
	f := newStFixture(t)
	var cur, peak atomic.Int32
	s := f.st()
	s.run = func(ctx context.Context, name string, args ...string) (string, int, error) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		cur.Add(-1)
		return f.tools.run(ctx, name, args...)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.runLocked() }()
	}
	wg.Wait()
	if peak.Load() != 1 {
		t.Fatalf("%d commands ran at the same time", peak.Load())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// real processes: the exec path with scripts of our own

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	stMust(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return p
}

func TestSelfTestExecPathWithRealProcesses(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv")
	f := newStFixture(t)
	setNetworks(t, "192.168.100.0/24", "")
	s := f.st()
	s.run = selfTestExec

	// exit 0: the rule is there, and the command line is exactly the contract's
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-ok", `echo "$@" >> `+argvFile+`; exit 0`))
	expectStatus(t, s.Run(), "admin_fence", selfTestPass)
	argv, err := os.ReadFile(argvFile)
	stMust(t, err)
	if first, _, _ := strings.Cut(string(argv), "\n"); first != "-C INPUT -i tun+ -p tcp --dport 8080 -j DROP" {
		t.Fatalf("argv: %q", argv)
	}
	// exit 1 with iptables' own words: the rule is missing
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-bad", `echo "iptables: Bad rule (does a matching rule exist in that chain?)." >&2; exit 1`))
	expectStatus(t, s.Run(), "admin_fence", selfTestFail, "no rule")
	// exit 1 without those words, and exit 4: cannot tell
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-odd", `echo "something else" >&2; exit 1`))
	expectStatus(t, s.Run(), "admin_fence", selfTestWarn, "cannot read the firewall")
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-perm", `echo "Permission denied (you must be root)" >&2; exit 4`))
	expectStatus(t, s.Run(), "admin_fence", selfTestWarn, "permission denied")
	// no such binary, by name and by path
	setFlag(t, selfTestIptablesBin, "ovpn-admin-no-such-iptables")
	expectStatus(t, s.Run(), "admin_fence", selfTestFail, "not installed")
	setFlag(t, selfTestIptablesBin, filepath.Join(dir, "absent"))
	expectStatus(t, s.Run(), "admin_fence", selfTestFail, "not installed")
	// a hanging command is stopped
	old := selfTestCmdTimeout
	selfTestCmdTimeout = 300 * time.Millisecond
	t.Cleanup(func() { selfTestCmdTimeout = old })
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-hang", `exec sleep 30`))
	start := time.Now()
	expectStatus(t, s.Run(), "admin_fence", selfTestWarn, "timed out")
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the hanging command held the run for %s", time.Since(start))
	}
	// the listing for ban_jail, as the real tool prints it: the fixture's one ban (203.0.113.9) has its DROP rule
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-list", `printf '%s\n' '-P INPUT ACCEPT' '-N OVPN_BAN' '-A INPUT -p udp -m udp --dport 1194 -j OVPN_BAN' '-A OVPN_BAN -s 203.0.113.9/32 -j DROP'`))
	expectStatus(t, s.Run(), "ban_jail", selfTestPass, "OVPN_BAN")
	// the same listing without the rule of the ban: the real exec path reaches the comparison too
	setFlag(t, selfTestIptablesBin, writeScript(t, dir, "ipt-list-norule", `printf '%s\n' '-P INPUT ACCEPT' '-N OVPN_BAN' '-A INPUT -p udp -m udp --dport 1194 -j OVPN_BAN'`))
	expectStatus(t, s.Run(), "ban_jail", selfTestFail, "no DROP rule", "203.0.113.9")
}

func TestSelfTestExecErrorsAreNotShellErrors(t *testing.T) {
	// no shell: an argument with shell syntax is one argument
	out, code, err := selfTestExec(context.Background(), "echo", "a;b", "$(id)")
	if err != nil || code != 0 || strings.TrimSpace(out) != "a;b $(id)" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	_, _, err = selfTestExec(context.Background(), "ovpn-admin-no-such-binary")
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("%v", err)
	}
}
