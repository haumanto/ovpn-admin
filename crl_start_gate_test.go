package main

// The start check of v0.6.0 at the place of the v0.5.1 warning in setup/configure.sh (SPEC.md 5.5, D25, 5.3 point 2; the wait of D24).
//
// configure.sh cannot be started here (it needs root, OpenVPN and fail2ban). The check needs none of them, so these tests RUN THE REAL TEXT:
// the part of configure.sh between the line that sets the modes of the keys (tcv2_chmod_keys, before the check) and "# Select iptables
// backend." (after it) is cut out by those two lines, which stand in the text of v0.5.1 and in this one, and run in bash under "set -ex", as
// the script runs, followed by "echo REACHED": REACHED on stdout is the start going on to the first command that touches the network, and
// later to openvpn. The PKI is made here with the openssl tool (easy-rsa makes its CRLs with "openssl ca -gencrl", and so does this), so that
// a CRL can name its issuer by serial as easy-rsa's own line does.
//
// A refusal is a WAIT (D24): the run does not end, does not reach REACHED, prints its one line once, and asks again every crl_set_retry
// seconds. A row that expects a refusal watches the run until the line comes, then for longer than one retry, and then kills the whole session
// of the run (setsid), every process in it.
//
// Since v0.7.0 the block asks setup/transition.sh whether the transition is open (transition_open). configure.sh has sourced that file before the
// block; here runGate sources it, right before the text of the block.
//
// V060GATE_SRC names another directory that holds setup/configure.sh and setup/crl-set-check.sh: the text before the change (to show the rows
// red), or a mutated copy (the mutation proof).

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	gateBeginLine = `tcv2_chmod_keys "${EASY_RSA_LOC}/pki" || exit 1`
	gateEndLine   = "# Select iptables backend."
	gateHint      = " On a master: docker compose -p <project> exec ovpn-admin /app/ovpn-admin --selftest says what is wrong with the bundle." +
		" On a slave: wait for the next sync, then look at the master."
	gateRule    = "ERROR: the CRL file does not match the CA file: "
	gateCannot  = "ERROR: the CRL-to-CA check could not decide: "
	gateTimeout = "ERROR: the CRL-to-CA check could not decide: the check did not finish within %d seconds"
)

func gateSrc(t *testing.T) string {
	t.Helper()
	d := os.Getenv("V060GATE_SRC")
	if d == "" {
		d = "."
	}
	abs, err := filepath.Abs(d)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// gateSegment is the text of configure.sh after the line gateBeginLine and before the line gateEndLine. Each must stand exactly once.
func gateSegment(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(gateSrc(t), "setup", "configure.sh"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	begin, end := -1, -1
	for i, l := range lines {
		if l == gateBeginLine {
			if begin >= 0 {
				t.Fatalf("configure.sh has the line %q twice", gateBeginLine)
			}
			begin = i
		}
		if l == gateEndLine {
			if end >= 0 {
				t.Fatalf("configure.sh has the line %q twice", gateEndLine)
			}
			end = i
		}
	}
	if begin < 0 || end < 0 || end < begin {
		t.Fatalf("configure.sh lacks the lines that frame the start check (%d, %d)", begin, end)
	}
	return strings.Join(lines[begin+1:end], "\n") + "\n"
}

// ---- the PKI, made once per test binary with the openssl tool

const gatePKIScript = `set -eu
cd "$1"
cat > req.cnf <<'EOF'
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = placeholder
[ v3_self ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
export OPENSSL_CONF="$PWD/req.cnf"
q() { "$@" >/dev/null 2>&1 || { echo "FAILED: $*" >&2; "$@"; exit 1; }; }
ec() { q openssl req -x509 -config req.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -subj "$2" -days 3650 -set_serial "$3" -extensions v3_self -out "$1.crt"; }
ec root "/CN=Test Root CA" 0x0101
ec unrel "/CN=Unrelated CA" 0x0202
q openssl genrsa -out iss.key 2048
q openssl req -new -config req.cnf -key iss.key -subj "/CN=Test Issuing CA" -out iss.csr
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > ca.ext
q openssl x509 -req -in iss.csr -CA root.crt -CAkey root.key -set_serial 0x3333 -days 1095 -extfile ca.ext -out ca.crt
# the old self-signed certificate of the same key and subject (an upgraded install), and the same without any extension (no basicConstraints)
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n' > legacy.ext
q openssl x509 -req -in iss.csr -signkey iss.key -set_serial 0x1111 -days 3650 -extfile legacy.ext -out legacy.crt
q openssl x509 -req -in iss.csr -signkey iss.key -set_serial 0x1112 -days 3650 -out legacy-nobc.crt
# the server certificate, issued by the issuing key, its issuer named by key only (D4)
q openssl req -new -config req.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -subj /CN=server -out server.csr
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > server.ext
q openssl x509 -req -in server.csr -CA ca.crt -CAkey iss.key -set_serial 0x5555 -days 825 -extfile server.ext -out server.crt
# another key under the issuing subject (an imposter)
q openssl req -x509 -config req.cnf -newkey rsa:2048 -nodes -keyout other.key -subj "/CN=Test Issuing CA" -days 3650 -set_serial 0x7777 -extensions v3_self -out other.crt
mkcrl() { # out cert key aki [openssl ca arguments]
  local out=$1 cert=$2 key=$3 aki=$4 d
  shift 4
  d=db-$out
  mkdir -p "$d"
  : > "$d/index.txt"
  echo 01 > "$d/crlnumber"
  printf '[ ca ]\ndefault_ca = c\n[ c ]\ndatabase = %s\ncrlnumber = %s\ncertificate = %s\nprivate_key = %s\ndefault_md = sha256\ndefault_crl_days = 180\ncrl_extensions = crl_ext\n[ crl_ext ]\nauthorityKeyIdentifier = %s\n' \
    "$PWD/$d/index.txt" "$PWD/$d/crlnumber" "$PWD/$cert" "$PWD/$key" "$aki" > "$d/ca.cnf"
  q openssl ca -config "$d/ca.cnf" -gencrl -out "$out" "$@"
}
mkcrl root-crl.pem root.crt root.key keyid:always
mkcrl iss-crl.pem ca.crt iss.key keyid:always
mkcrl iss-crl2.pem ca.crt iss.key keyid:always
mkcrl iss-serial.pem ca.crt iss.key keyid:always,issuer:always
mkcrl iss-expired.pem ca.crt iss.key keyid:always -crl_lastupdate 20200101000000Z -crl_nextupdate 20200201000000Z
mkcrl iss-future.pem ca.crt iss.key keyid:always -crl_lastupdate 20990101000000Z -crl_nextupdate 20991231000000Z
mkcrl imposter.pem other.crt other.key keyid:always
mkcrl unrel-crl.pem unrel.crt unrel.key keyid:always
rm -f -- *.key *.csr
`

var (
	gatePKIOnce sync.Once
	gatePKIDir  string
	gatePKIErr  error
)

// gatePKI is the directory of the PKI made once: certificates and CRLs, no private key (removed after use).
func gatePKI(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not installed here: the check is run for real, never faked")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed here")
	}
	gatePKIOnce.Do(func() {
		dir, err := os.MkdirTemp("", "v060gate-pki-")
		if err != nil {
			gatePKIErr = err
			return
		}
		cmd := exec.Command("bash", "-c", gatePKIScript, "gen", dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			gatePKIErr = fmt.Errorf("making the PKI: %v\n%s", err, out)
			return
		}
		gatePKIDir = dir
	})
	if gatePKIErr != nil {
		t.Fatal(gatePKIErr)
	}
	return gatePKIDir
}

func gateRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(gatePKI(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gateCat(t *testing.T, names ...string) []byte {
	t.Helper()
	var parts [][]byte
	for _, n := range names {
		parts = append(parts, gateRead(t, n))
	}
	return bytes.Join(parts, nil)
}

// gateFiles is the PKI of an upgraded install, as v0.6.0 lays it out (SPEC.md 3.1): the CA file root, issuing, old certificate; the CRL file
// the issuing CRL, then the root's; the files of the chains; the server certificate. A row changes what it needs (nil: the file is not there).
func gateFiles(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"ca-chain.crt":      gateCat(t, "root.crt", "ca.crt", "legacy.crt"),
		"crl-bundle.pem":    gateCat(t, "iss-crl.pem", "root-crl.pem"),
		"root-ca.crt":       gateRead(t, "root.crt"),
		"ca.crt":            gateRead(t, "ca.crt"),
		"legacy-ca.crt":     gateRead(t, "legacy.crt"),
		"issued/server.crt": gateRead(t, "server.crt"),
		"crl.pem":           gateRead(t, "iss-crl.pem"),
		"root-crl.pem":      gateRead(t, "root-crl.pem"),
	}
}

// ---- running the segment

type gateOpts struct {
	files   map[string][]byte
	replace map[string]string // a declared value of the segment ("crl_set_period=120") and its replacement; the row fails if it is not there
	path    string            // in front of PATH
	role    string            // OVPN_ROLE of the run ("" master)
	limit   time.Duration     // how long to wait for the line or for REACHED
	hold    time.Duration     // after the line: how long to go on watching
	onLine  func(r *gateRun)  // called once, when the first ERROR line has come (the run still going)
}

type gateLine struct {
	text string
	at   time.Duration
}

type gateRun struct {
	mu      sync.Mutex
	stderr  []gateLine
	stdout  []gateLine
	exited  bool
	code    int
	elapsed time.Duration
	dir     string
	sid     int
	start   time.Time
}

func (r *gateRun) errors() []gateLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []gateLine
	for _, l := range r.stderr {
		if strings.HasPrefix(l.text, "ERROR:") || strings.HasPrefix(l.text, "WARNING:") {
			out = append(out, l)
		}
	}
	return out
}

func (r *gateRun) reached() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.stdout {
		if l.text == "REACHED" {
			return true
		}
	}
	return false
}

func (r *gateRun) stderrText() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, l := range r.stderr {
		fmt.Fprintf(&b, "[%6.2fs] %s\n", l.at.Seconds(), l.text)
	}
	return b.String()
}

// gateSession lists the processes of session sid.
func gateSession(sid int) []int {
	var pids []int
	files, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		fields := strings.Fields(s[i+1:])
		// state ppid pgrp session ...
		if len(fields) < 4 {
			continue
		}
		if v, err := strconv.Atoi(fields[3]); err == nil && v == sid {
			if pid, err := strconv.Atoi(filepath.Base(filepath.Dir(f))); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

func gateKillSession(sid int) {
	_ = syscall.Kill(sid, syscall.SIGKILL) // the shell first: one that outlives its child says "Killed" on stderr, a line that is not the start's
	for try := 0; try < 20; try++ {
		pids := gateSession(sid)
		if len(pids) == 0 {
			return
		}
		for _, p := range pids {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// runGate writes the files into <dir>/pki, the segment into <dir>/setup/start.sh beside copies of crl-set-check.sh and transition.sh, and runs it.
func runGate(t *testing.T, o gateOpts) *gateRun {
	t.Helper()
	gatePKI(t)
	seg := gateSegment(t)
	for from, to := range o.replace {
		if strings.Count(seg, "\n"+from) != 1 {
			t.Fatalf("the start check does not declare %q once at the start of a line, so it cannot be changed for this row", from)
		}
		seg = strings.Replace(seg, "\n"+from, "\n"+to, 1)
	}
	if o.limit == 0 {
		o.limit = 60 * time.Second
	}
	dir := t.TempDir()
	for name, b := range o.files {
		if b == nil {
			continue
		}
		p := filepath.Join(dir, "pki", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "pki"), 0o755); err != nil {
		t.Fatal(err)
	}
	setup := filepath.Join(dir, "setup")
	if err := os.MkdirAll(setup, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"crl-set-check.sh", "transition.sh"} {
		if tool, err := os.ReadFile(filepath.Join(gateSrc(t), "setup", name)); err == nil {
			if err := os.WriteFile(filepath.Join(setup, name), tool, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(setup, "start.sh")
	src := "EASY_RSA_LOC='" + dir + "'\nOVPN_ROLE='" + o.role + "'\nTMPDIR='" + tmp + "'\nexport TMPDIR\n. '" + filepath.Join(setup, "transition.sh") + "'\nset -ex\n" + seg + "echo REACHED\n"
	if err := os.WriteFile(probe, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", probe)
	cmd.Env = os.Environ()
	if o.path != "" {
		cmd.Env = append(cmd.Env, "PATH="+o.path+":"+os.Getenv("PATH"))
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	r := &gateRun{dir: dir, start: time.Now()}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.sid = cmd.Process.Pid
	t.Cleanup(func() { gateKillSession(r.sid) })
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
				if o.hold > 0 {
					holdUntil = time.After(o.hold)
				}
			}
		}
	}
}

// wantProceeds: the start went on, silent (only the trace of the line after the block), and the script ended 0.
func wantProceeds(t *testing.T, r *gateRun) {
	t.Helper()
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("the start did not go on: exited=%v code=%d reached=%v; stderr:\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.stderr {
		if l.text != "+ echo REACHED" {
			t.Errorf("a good set must start silently; stderr has %q", l.text)
		}
	}
}

// wantWaits: the start did not go on, did not end, and printed exactly the lines want (one per cause it waited on, exact, in that order), and
// nothing else.
func wantWaits(t *testing.T, r *gateRun, want ...string) {
	t.Helper()
	if r.reached() {
		t.Fatalf("the start went on (REACHED) where it must refuse; stderr:\n%s", r.stderrText())
	}
	errs := r.errors()
	if len(errs) == 0 {
		t.Fatalf("the start printed no line; exited=%v code=%d; stderr:\n%s", r.exited, r.code, r.stderrText())
	}
	r.mu.Lock()
	exited, code, all := r.exited, r.code, append([]gateLine(nil), r.stderr...)
	r.mu.Unlock()
	if exited && code != -1 && code != 137 {
		t.Errorf("the start ended (status %d) where it must wait (D24)", code)
	}
	if len(errs) != len(want) {
		t.Errorf("want %d line(s) while the start waits (at most one of a cause every 120 s), got %d:\n%s", len(want), len(errs), r.stderrText())
	}
	for i := range min(len(errs), len(want)) {
		if errs[i].text != want[i] {
			t.Errorf("the line is not the one of this cause:\n got  %q\n want %q", errs[i].text, want[i])
		}
	}
	for _, l := range all {
		if !strings.HasPrefix(l.text, "ERROR:") {
			t.Errorf("unexpected stderr line besides the lines of the wait: %q", l.text)
		}
	}
	if strings.Contains(r.stderrText(), "PRIVATE") || strings.Contains(r.stderrText(), "BEGIN") {
		t.Errorf("the line must not print key or certificate material")
	}
}

// ---- the rows

type gateRow struct {
	name  string
	edit  func(t *testing.T, f map[string][]byte)
	want  string // "" : the start goes on
	extra func(t *testing.T, r *gateRun)
}

func gateRows() []gateRow {
	set := func(name string, parts ...string) func(t *testing.T, f map[string][]byte) {
		return func(t *testing.T, f map[string][]byte) {
			if len(parts) == 0 {
				f[name] = nil
				return
			}
			f[name] = gateCat(t, parts...)
		}
	}
	both := func(a, b func(t *testing.T, f map[string][]byte)) func(t *testing.T, f map[string][]byte) {
		return func(t *testing.T, f map[string][]byte) { a(t, f); b(t, f) }
	}
	rule := func(middle string) string { return gateRule + middle + gateHint }
	refuseAll := "OpenVPN would refuse every client whose certificate is checked against that CRL. It is not started."
	return []gateRow{
		// ---- the good path: these start, silent
		{"good_upgraded_install_three_certificates_two_keys", nil, "", nil},
		{"good_fresh_install_no_legacy", both(set("ca-chain.crt", "root.crt", "ca.crt"), set("legacy-ca.crt")), "", nil},

		// ---- half 1, the set rule: one row per cause of the table of 5.5
		{"a_root_crl_only_no_crl_for_the_issuing_key", set("crl-bundle.pem", "root-crl.pem"),
			rule("no CRL in pki/crl-bundle.pem is signed by the key of certificates 2 and 3 of pki/ca-chain.crt. OpenVPN would accept a revoked certificate of that CA, so it is not started."), nil},
		{"b_issuing_crl_only_no_crl_for_the_root_key", set("crl-bundle.pem", "iss-crl.pem"),
			rule("no CRL in pki/crl-bundle.pem is signed by the key of certificate 1 of pki/ca-chain.crt. OpenVPN would accept a revoked certificate of that CA, so it is not started."), nil},
		{"c_unrelated_crl_in_place_of_the_issuing_one", set("crl-bundle.pem", "unrel-crl.pem", "root-crl.pem"),
			rule("no CRL in pki/crl-bundle.pem is signed by the key of certificates 2 and 3 of pki/ca-chain.crt. OpenVPN would accept a revoked certificate of that CA, so it is not started."), nil},
		{"j_wrong_signature_issuing_name_other_key", set("crl-bundle.pem", "imposter.pem", "root-crl.pem"),
			rule("CRL 1 in pki/crl-bundle.pem names certificates 2 and 3 of pki/ca-chain.crt as its issuer and is not signed by their key. " + refuseAll), nil},
		{"h_expired_issuing_crl", set("crl-bundle.pem", "iss-expired.pem", "root-crl.pem"),
			rule("CRL 1 in pki/crl-bundle.pem, signed by the key of certificates 2 and 3 of pki/ca-chain.crt, expired on Feb  1 00:00:00 2020 GMT. " + refuseAll), nil},
		{"not_yet_valid_issuing_crl", set("crl-bundle.pem", "iss-future.pem", "root-crl.pem"),
			rule("CRL 1 in pki/crl-bundle.pem, signed by the key of certificates 2 and 3 of pki/ca-chain.crt, is not valid before Jan  1 00:00:00 2099 GMT. " + refuseAll), nil},
		{"e_empty_crl_file", func(t *testing.T, f map[string][]byte) { f["crl-bundle.pem"] = []byte{} },
			rule("pki/crl-bundle.pem holds no CRL. OpenVPN would refuse every client. It is not started."), nil},
		{"d_extra_crl_of_another_ca", set("crl-bundle.pem", "iss-crl.pem", "root-crl.pem", "unrel-crl.pem"),
			rule("CRL 3 in pki/crl-bundle.pem is signed by no key of pki/ca-chain.crt. The set is not exact; this start refuses it by rule."), nil},
		{"g_second_crl_of_one_key", set("crl-bundle.pem", "iss-crl.pem", "root-crl.pem", "iss-crl2.pem"),
			rule("pki/crl-bundle.pem holds 2 CRLs signed by the key of certificates 2 and 3 of pki/ca-chain.crt: CRL 1 and CRL 3. The set is not exact; this start refuses it by rule."), nil},

		// ---- half 2, the chain check: half 1 passes this set, OpenSSL does not apply it on the chain of the old certificate
		{"half2_serial_named_issuing_crl_error_3", set("crl-bundle.pem", "iss-serial.pem", "root-crl.pem"),
			"ERROR: openssl verify -crl_check_all does not say OK for pki/issued/server.crt through pki/legacy-ca.crt with pki/crl-bundle.pem: error 3 at 0 depth lookup: unable to get certificate CRL. It is not started.", nil},

		// ---- v0.7.0: the second chain follows the CA file (SPEC.md 5.3 point 2 and 7.4), not the presence of pki/legacy-ca.crt. The CA file as a
		// start writes it while the transition is open is root, then the old certificate.
		{"open_as_the_start_assembles_it", set("ca-chain.crt", "root.crt", "legacy.crt"), "", nil},
		{"open_as_the_start_assembles_it_serial_named_issuing_crl", both(set("ca-chain.crt", "root.crt", "legacy.crt"), set("crl-bundle.pem", "iss-serial.pem", "root-crl.pem")),
			"ERROR: openssl verify -crl_check_all does not say OK for pki/issued/server.crt through pki/legacy-ca.crt with pki/crl-bundle.pem: error 3 at 0 depth lookup: unable to get certificate CRL. It is not started.", nil},
		{"open_and_the_file_is_missing", both(set("ca-chain.crt", "root.crt", "legacy.crt"), set("legacy-ca.crt")),
			gateCannot + "the certificate file pki/legacy-ca.crt cannot be read", nil},
		{"closed_with_a_stale_copy_that_is_still_valid", set("ca-chain.crt", "root.crt", "ca.crt"), "", nil},
		{"closed_with_a_stale_copy_that_is_still_valid_serial_named_issuing_crl", both(set("ca-chain.crt", "root.crt", "ca.crt"), set("crl-bundle.pem", "iss-serial.pem", "root-crl.pem")), "", nil},
		{"closed_with_a_stale_copy_of_another_key", both(set("ca-chain.crt", "root.crt", "ca.crt"), set("legacy-ca.crt", "other.crt")), "", nil},

		// ---- cannot tell: each refuses with its own sentence
		{"cannot_tell_certificate_without_basic_constraints", both(set("ca-chain.crt", "root.crt", "ca.crt", "legacy-nobc.crt"), set("legacy-ca.crt", "legacy-nobc.crt")),
			gateCannot + "certificate 3 of pki/ca-chain.crt has no basicConstraints", nil},
		{"k_cannot_tell_crl_file_missing_v050_layout", set("crl-bundle.pem"),
			gateCannot + "the CRL file pki/crl-bundle.pem cannot be read", nil},
		{"k_cannot_tell_ca_file_missing_v050_layout", both(set("ca-chain.crt"), set("crl-bundle.pem")),
			gateCannot + "the CA file pki/ca-chain.crt cannot be read", nil},
		{"cannot_tell_server_certificate_missing", set("issued/server.crt"),
			gateCannot + "the certificate pki/issued/server.crt cannot be read", nil},
	}
}

// gateSlaveWant are the rows whose verdict or line on a slave is not the one of the table since v0.7.0: a slave asks the checks of the transition
// block again in this block. The CA file of both holds the issuing and the old certificate, two certificates of one subject, which OpenVPN does
// not load (SPEC.md 7.2, revision 8; X14): a start must refuse it. The first row went on here before (the transition block, which this test does not
// run, refused the file); the second waited with the line of half 2. The rows of a master are as the table says.
var gateSlaveWant = map[string]string{
	"good_upgraded_install_three_certificates_two_keys": gateTwoOfOneSubject,
	"half2_serial_named_issuing_crl_error_3":            gateTwoOfOneSubject,
}

const gateTwoOfOneSubject = "ERROR: pki/ca-chain.crt holds two certificates with one subject, certificates 2 and 3. OpenVPN does not load such a CA file. It is not started."

func TestV060GateRows(t *testing.T) {
	for _, role := range []string{"", "slave"} {
		for _, row := range gateRows() {
			role, row := role, row
			name := row.name
			if role != "" {
				name = role + "_" + name
				if want, ok := gateSlaveWant[row.name]; ok {
					row.want = want
				}
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := gateFiles(t)
				if row.edit != nil {
					row.edit(t, f)
				}
				if row.want == "" {
					r := runGate(t, gateOpts{files: f, role: role})
					wantProceeds(t, r)
					return
				}
				// after the line, watch for longer than one retry (crl_set_retry, 5 s): no second line, still waiting
				r := runGate(t, gateOpts{files: f, role: role, hold: 7 * time.Second})
				wantWaits(t, r, row.want)
			})
		}
	}
}

// v0.7.0: a test of the transition that cannot tell never drops the second verify. The openssl here fails on the one call only that test makes
// (-issuer_hash), over a set that only the second verify refuses: the start still refuses, with the line of that verify.
func TestV070GateATransitionThatCannotBeToldKeepsTheSecondVerify(t *testing.T) {
	bin := t.TempDir()
	real, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	asked := filepath.Join(bin, "asked")
	wrapper := "#!/bin/sh\ncase \" $* \" in *' -issuer_hash '*) echo x >>'" + asked + "'; exit 3 ;; esac\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	f := gateFiles(t)
	f["ca-chain.crt"] = gateCat(t, "root.crt", "legacy.crt")
	f["crl-bundle.pem"] = gateCat(t, "iss-serial.pem", "root-crl.pem")
	r := runGate(t, gateOpts{files: f, path: bin, hold: 2 * time.Second})
	wantWaits(t, r, "ERROR: openssl verify -crl_check_all does not say OK for pki/issued/server.crt through pki/legacy-ca.crt with pki/crl-bundle.pem: error 3 at 0 depth lookup: unable to get certificate CRL. It is not started.")
	if _, err := os.Stat(asked); err != nil {
		t.Fatalf("the block never asked whether the transition is open, so this row shows nothing: %v", err)
	}
}

// (l) an openssl that ends with a status the check does not expect: refused, with its own sentence.
func TestV060GateOpensslUnexpectedStatus(t *testing.T) {
	bin := t.TempDir()
	stub := "#!/bin/sh\nexit 3\n"
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	r := runGate(t, gateOpts{files: gateFiles(t), path: bin, hold: 7 * time.Second})
	wantWaits(t, r, gateCannot+"openssl ended with status 3 on certificate 1 of the CA file pki/ca-chain.crt, which the check does not expect")
}

// gateStrays lists the live processes whose command line holds needle.
func gateStrays(needle string) []string {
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

func gateMarker(secs int) string { return fmt.Sprintf("%d.%06d", secs, time.Now().UnixNano()%1000000) }

// The bound, at the shipped numbers: an openssl that hangs for ever. The start refuses at the bound with the sentence of 5.5, the hung call is
// gone when the line comes, and the start goes on waiting (no REACHED, no second line within one more retry).
func TestV060GateHungOpensslRefusesAtTheShippedBound(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the shipped bound, 120 s")
	}
	bin := t.TempDir()
	marker := gateMarker(9999)
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte("#!/bin/sh\nexec sleep "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var atLine []string
	r := runGate(t, gateOpts{files: gateFiles(t), path: bin, limit: 180 * time.Second, hold: 3 * time.Second,
		onLine: func(r *gateRun) { atLine = gateStrays("sleep " + marker) }})
	wantWaits(t, r, fmt.Sprintf(gateTimeout, 120))
	errs := r.errors()
	if len(errs) > 0 && (errs[0].at < 119*time.Second || errs[0].at > 130*time.Second) {
		t.Errorf("the line came after %v; want it at the bound of 120 s", errs[0].at)
	}
	if len(atLine) != 0 {
		t.Errorf("the hung openssl was still alive when the line came: %v", atLine)
	}
	if s := gateStrays("sleep " + marker); len(s) != 0 {
		t.Errorf("processes left after the run was ended: %v", s)
	}
}

// The bound of configure.sh itself, around the whole run: a mktemp that hangs (before the check's own bound starts). With the period made 3 s
// (one declared number), the run is ended at 3 + crl_set_grace seconds and the start refuses with the sentence of the bound; the hung mktemp
// is gone when the line comes.
func TestV060GateHungMktempIsEndedByTheOuterBound(t *testing.T) {
	bin := t.TempDir()
	marker := gateMarker(9998)
	if err := os.WriteFile(filepath.Join(bin, "mktemp"), []byte("#!/bin/sh\nexec sleep "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var atLine []string
	r := runGate(t, gateOpts{files: gateFiles(t), path: bin, replace: map[string]string{"crl_set_period=120": "crl_set_period=3"},
		limit: 60 * time.Second, hold: 2 * time.Second, onLine: func(r *gateRun) { atLine = gateStrays("sleep " + marker) }})
	wantWaits(t, r, fmt.Sprintf(gateTimeout, 3))
	if errs := r.errors(); len(errs) > 0 && errs[0].at > 20*time.Second {
		t.Errorf("the line came after %v; want it near 3 + 5 s", errs[0].at)
	}
	if len(atLine) != 0 {
		t.Errorf("the hung mktemp was still alive when the line came: %v", atLine)
	}
}

// The wait (D24): a failed check, then the set made good while the start waits. In one run: the line once, then the start goes on by itself.
// The check is not run hot meanwhile: it is asked about once every crl_set_retry seconds (counted on the calls of openssl).
func TestV060GateWaitsThenProceedsWhenTheSetIsGood(t *testing.T) {
	bin := t.TempDir()
	count := filepath.Join(bin, "calls")
	real, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := "#!/bin/sh\n[ \"$1\" = crl ] && echo x >> '" + count + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	f := gateFiles(t)
	f["crl-bundle.pem"] = gateRead(t, "root-crl.pem") // the issuing CRL is missing
	good := gateCat(t, "iss-crl.pem", "root-crl.pem")
	var fixedAt time.Duration
	r := runGate(t, gateOpts{files: f, path: bin, limit: 60 * time.Second, onLine: func(r *gateRun) {
		time.Sleep(6 * time.Second) // at least one more run of the check while the set is still bad
		p := filepath.Join(r.dir, "pki", "crl-bundle.pem")
		if err := os.WriteFile(p+".new", good, 0o644); err != nil {
			t.Error(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			t.Error(err)
		}
		fixedAt = time.Since(r.start)
	}})
	if !r.exited || r.code != 0 || !r.reached() {
		t.Fatalf("the start did not go on after the set was made good: exited=%v code=%d reached=%v\n%s", r.exited, r.code, r.reached(), r.stderrText())
	}
	errs := r.errors()
	if len(errs) != 1 {
		t.Fatalf("want the line exactly once, got %d:\n%s", len(errs), r.stderrText())
	}
	if !strings.HasPrefix(errs[0].text, gateRule+"no CRL in pki/crl-bundle.pem is signed by the key of certificates 2 and 3") {
		t.Errorf("unexpected line: %q", errs[0].text)
	}
	if r.elapsed-fixedAt > 15*time.Second {
		t.Errorf("the start went on %v after the set was made good; want about one retry (5 s)", r.elapsed-fixedAt)
	}
	b, _ := os.ReadFile(count)
	calls := strings.Count(string(b), "x")
	// a bad run (the root's CRL alone) makes 2 "crl" calls (read it, check its signature); the good run makes 4 (two CRLs)
	runs := (calls - 4) / 2
	maxRuns := int(fixedAt/(5*time.Second)) + 2
	if runs < 2 || runs > maxRuns {
		t.Errorf("the check ran %d times while the set was bad (for %v); want at least 2 and at most %d (about one run every 5 s)", runs, fixedAt, maxRuns)
	}
}

// The declared numbers: the period of the line is the check's own bound (5.5, ruling C4), the retry is the 5 s of the wait procedure (7.2).
func TestV060GateNumbersArePinned(t *testing.T) {
	seg := gateSegment(t)
	for _, want := range []string{"\ncrl_set_period=120 ", "\ncrl_set_retry=5 "} {
		if strings.Count(seg, want) != 1 {
			t.Errorf("the start check must declare %q once", strings.TrimSpace(want))
		}
	}
	b, err := os.ReadFile(filepath.Join(gateSrc(t), "setup", "crl-set-check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^CHECK_LIMIT=120$`).Match(b) {
		t.Errorf("crl-set-check.sh must declare CHECK_LIMIT=120, the number of the start's period")
	}
}

// The good path is not slower than the v0.5.1 warning was: measured here, logged; the bound asserted is loose (a test host can be busy).
func TestV060GateGoodPathCost(t *testing.T) {
	var ds []time.Duration
	for i := 0; i < 7; i++ {
		r := runGate(t, gateOpts{files: gateFiles(t)})
		wantProceeds(t, r)
		ds = append(ds, r.elapsed)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	t.Logf("good path, upgraded install (3 certificates, 2 CRLs, 2 chains): median %v of %d runs, first-run order fastest %v slowest %v", ds[len(ds)/2], len(ds), ds[0], ds[len(ds)-1])
	if ds[len(ds)/2] > 10*time.Second {
		t.Errorf("the good path took a median of %v", ds[len(ds)/2])
	}
}
