package main

// v0.6.0, the third build card: the offline root (SPEC.md revision 6b, 7.1, 7.3, D13; DECIDED.md O1, D3, D22, D25).
//
// Everything here runs for real: easy-rsa makes the v0.5.1 install the way setup/configure.sh of v0.5.1 does (init-pki, the copy of easy-rsa's
// files into pki/, build-ca, build-server-full, a client, gen-crl); setup/root-ceremony.sh makes the root and signs (easy-rsa again, with the
// passphrase given through easy-rsa's own EASYRSA_PASSIN/EASYRSA_PASSOUT); the installer is this test binary run as the panel binary
// (TestMain: OVPN_ADMIN_TEST_AS_MAIN=1 calls main()), with --root-request and --root-install; the start is the text of setup/configure.sh
// between its frames, with setup/pki-generated.sh and setup/crl-set-check.sh, in bash. The kill rows send a real SIGKILL to the installer
// process at each stop point. A host without easy-rsa skips these rows.
//
// V060GATE_SRC names another tree for the shell scripts (the text before this card, for the red rows; a mutated copy, for the mutation proof).

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const rootPass = "correct horse battery staple, for the tests only"

func rootTestTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"easyrsa", "openssl", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed here: the root rows run easy-rsa and openssl for real", tool)
		}
	}
	if _, err := os.Stat("/usr/share/easy-rsa/x509-types/server"); err != nil {
		t.Skip("easy-rsa's files are not in /usr/share/easy-rsa here")
	}
}

func rootRun(t *testing.T, dir string, env []string, stdin string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func rootSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func rootFileSum(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return rootSum(b)
}

func rtRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---- the v0.5.1 install (made once, copied per row)

const rootV051Script = `set -eu
cd "$1"
export EASYRSA_BATCH=1
q() { "$@" >/dev/null 2>&1 || { echo "FAILED: $*" >&2; "$@"; exit 1; }; }
q easyrsa init-pki
cp -R /usr/share/easy-rsa/* pki/
echo ca | easyrsa build-ca nopass >/dev/null 2>&1
q easyrsa build-server-full server nopass
q easyrsa build-client-full olduser nopass
q easyrsa gen-crl
chmod 644 pki/crl.pem
`

var (
	rootV051Once sync.Once
	rootV051Dir  string
	rootV051Err  error
)

// rootV051 is a copy of one v0.5.1 install (the easy-rsa directory, pki/ inside it), the same issuing key in every copy.
func rootV051(t *testing.T) string {
	t.Helper()
	rootTestTools(t)
	rootV051Once.Do(func() {
		dir, err := os.MkdirTemp("", "v060root-v051-")
		if err != nil {
			rootV051Err = err
			return
		}
		cmd := exec.Command("bash", "-c", rootV051Script, "v051", dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			rootV051Err = fmt.Errorf("making the v0.5.1 install: %v\n%s", err, out)
			return
		}
		rootV051Dir = dir
	})
	if rootV051Err != nil {
		t.Fatal(rootV051Err)
	}
	dst := filepath.Join(t.TempDir(), "easyrsa")
	if out, err := exec.Command("cp", "-a", rootV051Dir, dst).CombinedOutput(); err != nil {
		t.Fatalf("copying the install: %v %s", err, out)
	}
	return dst
}

// ---- the panel binary (this test binary, run as main)

type rootCLIResult struct {
	out    string
	code   int
	signal syscall.Signal
}

func rootFreePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

func rootCLICmd(t *testing.T, easyrsa string, extraEnv []string, args ...string) *exec.Cmd {
	t.Helper()
	full := append([]string{"--easyrsa.path=" + easyrsa, "--listen.port=" + rootFreePort(t)}, args...)
	cmd := exec.Command(os.Args[0], full...)
	cmd.Env = append(append(os.Environ(), "OVPN_ADMIN_TEST_AS_MAIN=1"), extraEnv...)
	return cmd
}

func rootCLIResultOf(out []byte, err error) rootCLIResult {
	r := rootCLIResult{out: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			r.signal = st.Signal()
		}
	} else if err != nil {
		r.code = -1
		r.out += err.Error()
	}
	return r
}

func rootCLI(t *testing.T, easyrsa string, args ...string) rootCLIResult {
	t.Helper()
	out, err := rootCLICmd(t, easyrsa, nil, args...).CombinedOutput()
	return rootCLIResultOf(out, err)
}

// ---- the ceremony (one root per test binary; it signs the one issuing key of rootV051, a renewal each time after the first)

var (
	rootCerOnce sync.Once
	rootCerDir  string
	rootCerErr  error
	rootCerMu   sync.Mutex
)

func rootCeremonyScript(t *testing.T) string {
	t.Helper()
	p := filepath.Join(gateSrc(t), "setup", "root-ceremony.sh")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("setup/root-ceremony.sh: %v", err)
	}
	return p
}

func rootCerEnv(rootA, transfer string) []string {
	return []string{"EASYRSA_PASSIN=env:ROOT_TEST_PASS", "EASYRSA_PASSOUT=env:ROOT_TEST_PASS", "ROOT_TEST_PASS=" + rootPass,
		"ROOT_CA_DIR=" + rootA, "TRANSFER_DIR=" + transfer, "ROOT_B_DIR=" + rootA + "-b"}
}

// rootCeremonyRoot is the ROOT-A directory of the test root, made once, outside every easy-rsa directory of the rows.
func rootCeremonyRoot(t *testing.T) string {
	t.Helper()
	script := rootCeremonyScript(t)
	rootCerOnce.Do(func() {
		dir, err := os.MkdirTemp("", "v060root-ROOT-A-")
		if err != nil {
			rootCerErr = err
			return
		}
		out, err := rootRun(t, dir, rootCerEnv(dir, dir), "", "bash", script, "init")
		if err != nil {
			rootCerErr = fmt.Errorf("root-ceremony.sh init: %v\n%s", err, out)
			return
		}
		rootCerDir = dir
	})
	if rootCerErr != nil {
		t.Fatal(rootCerErr)
	}
	return rootCerDir
}

// rootSign signs req at the test root and returns the bundle directory.
func rootSign(t *testing.T, req string, extra ...string) string {
	t.Helper()
	rootA := rootCeremonyRoot(t)
	rootCerMu.Lock()
	defer rootCerMu.Unlock()
	time.Sleep(1100 * time.Millisecond) // the ceremony names the request by the second
	transfer := t.TempDir()
	args := append([]string{rootCeremonyScript(t), "sign", req}, extra...)
	out, err := rootRun(t, transfer, rootCerEnv(rootA, transfer), "yes\n", "bash", args...)
	if err != nil {
		t.Fatalf("root-ceremony.sh sign: %v\n%s", err, out)
	}
	return filepath.Join(transfer, "root-bundle")
}

var (
	rootBundleOnce sync.Once
	rootBundleDir  string
)

// rootSharedBundle is one bundle for the issuing key of rootV051 (every copy has that key): made from the request of the first install.
func rootSharedBundle(t *testing.T) string {
	t.Helper()
	rootTestTools(t) // a host without easy-rsa skips here, before the Once (a skip inside it would leave the bundle unmade for later rows)
	rootBundleOnce.Do(func() {
		e := rootV051(t)
		if r := rootCLI(t, e, "--root-request"); r.code != 0 {
			t.Fatalf("--root-request: status %d\n%s", r.code, r.out)
		}
		dir, _ := os.MkdirTemp("", "v060root-bundle-")
		src := rootSign(t, filepath.Join(e, "pki", "reqs", "ca.req"))
		if out, err := exec.Command("cp", "-a", src, filepath.Join(dir, "root-bundle")).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		rootBundleDir = filepath.Join(dir, "root-bundle")
	})
	if rootBundleDir == "" {
		t.Fatal("the shared bundle was not made (an earlier row failed making it)")
	}
	return rootBundleDir
}

func rootFP(t *testing.T, bundle string) string {
	t.Helper()
	return rootFileSum(t, filepath.Join(bundle, "root-ca.crt"))
}

func rootInstallOK(t *testing.T, e, bundle string) rootCLIResult {
	t.Helper()
	r := rootCLI(t, e, "--root-install="+bundle, "--root-fingerprint="+rootFP(t, bundle))
	if r.code != 0 || r.signal != 0 {
		t.Fatalf("--root-install: status %d signal %v\n%s", r.code, r.signal, r.out)
	}
	return r
}

// ---- openssl verify

func rootVerify(t *testing.T, leaf string, args ...string) string {
	t.Helper()
	full := append([]string{"verify", "-no-CApath", "-no-CAstore"}, args...)
	full = append(full, leaf)
	out, _ := exec.Command("openssl", full...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

func rootWantVerify(t *testing.T, what, leaf, want string, args ...string) {
	t.Helper()
	got := rootVerify(t, leaf, args...)
	if !strings.Contains(got, want) {
		t.Errorf("%s: openssl verify %v %s says %q, want it to contain %q", what, args, filepath.Base(leaf), got, want)
	}
}

func rootPEMBlocks(t *testing.T, p string) []*pem.Block {
	t.Helper()
	var out []*pem.Block
	rest := rtRead(t, p)
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			return out
		}
		out = append(out, b)
		rest = r
	}
}

// ---- the start (frames of configure.sh, run in bash)

const (
	rootStateBegin = "# --- root state: begin ---"
	rootStateEnd   = "# --- root state: end ---"
)

// rootFrame is the text of configure.sh between two frame lines; "" when the frame is not there (the text before this card has none).
func rootFrame(t *testing.T, begin, end string) string {
	t.Helper()
	lines := strings.Split(string(rtRead(t, filepath.Join(gateSrc(t), "setup", "configure.sh"))), "\n")
	b, e := -1, -1
	for i, l := range lines {
		if l == begin && b < 0 {
			b = i
		}
		if l == end && e < 0 {
			e = i
		}
	}
	if b < 0 || e < b {
		return ""
	}
	return strings.Join(lines[b+1:e], "\n") + "\n"
}

type rootStartOpts struct {
	role     string        // "" master
	withGate bool          // also: the generated files (setup/pki-generated.sh) and the start check (crl-set-check.sh)
	path     string        // in front of PATH
	limit    time.Duration // how long to wait for an ERROR line or REACHED
}

// rootStart runs, over the easy-rsa directory e: the root-state block of configure.sh, then (withGate) pki_generated_assemble and the start
// check, then "echo REACHED". It stops at the first ERROR line (the start waits) or when the script ends.
func rootStart(t *testing.T, e string, o rootStartOpts) *gateRun {
	t.Helper()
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
	var src strings.Builder
	fmt.Fprintf(&src, "EASY_RSA_LOC='%s'\nOVPN_ROLE='%s'\nTMPDIR='%s'\nexport TMPDIR\nset -ex\n", e, o.role, t.TempDir())
	src.WriteString(rootFrame(t, rootStateBegin, rootStateEnd))
	if o.withGate {
		src.WriteString(`. "$(dirname "${BASH_SOURCE[0]}")/pki-generated.sh"` + "\n")
		src.WriteString(`. "$(dirname "${BASH_SOURCE[0]}")/transition.sh"` + "\n") // the start check asks transition_open
		src.WriteString(`pki_generated_assemble "${EASY_RSA_LOC}/pki" || echo "ERROR: the generated files of pki/ were not all written (line above); the start check below decides" >&2` + "\n")
		src.WriteString(gateSegment(t))
	}
	src.WriteString("echo REACHED\n")
	probe := filepath.Join(setup, "start.sh")
	if err := os.WriteFile(probe, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", probe)
	cmd.Env = os.Environ()
	if o.path != "" {
		cmd.Env = append(cmd.Env, "PATH="+o.path+":"+os.Getenv("PATH"))
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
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
		if ee, ok := err.(*exec.ExitError); ok {
			r.code = ee.ExitCode()
		}
		r.mu.Unlock()
		close(done)
	}()
	deadline := time.After(o.limit)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return r
		case <-deadline:
			gateKillSession(r.sid)
			<-done
			return r
		case <-tick.C:
			if len(r.errors()) > 0 {
				time.Sleep(300 * time.Millisecond)
				gateKillSession(r.sid)
				<-done
				return r
			}
		}
	}
}

func rootWantWaitLine(t *testing.T, r *gateRun, prefix string) {
	t.Helper()
	if r.reached() {
		t.Fatalf("the start went on (REACHED) where it must wait; stderr:\n%s", r.stderrText())
	}
	errs := r.errors()
	if len(errs) == 0 {
		t.Fatalf("the start printed no ERROR line; stderr:\n%s", r.stderrText())
	}
	if !strings.HasPrefix(errs[0].text, prefix) {
		t.Fatalf("the start's first line is\n  %q\nwant it to begin\n  %q", errs[0].text, prefix)
	}
}

func rootWantReached(t *testing.T, r *gateRun) {
	t.Helper()
	if !r.reached() || len(r.errors()) != 0 {
		t.Fatalf("the start did not go on silently: reached=%v; stderr:\n%s", r.reached(), r.stderrText())
	}
}

// rootTreeState is name -> sha256 of every file under dir (directories listed with a trailing slash).
func rootTreeState(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			m[rel+"/"] = "dir"
			return nil
		}
		if b, err := os.ReadFile(p); err == nil {
			m[rel] = rootSum(b)
		}
		return nil
	})
	return m
}

func rootDiff(a, b map[string]string) []string {
	var d []string
	for k, v := range a {
		if w, ok := b[k]; !ok {
			d = append(d, "- "+k)
		} else if w != v {
			d = append(d, "~ "+k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			d = append(d, "+ "+k)
		}
	}
	sort.Strings(d)
	return d
}

// rootWantInstalled checks the state 7.3 leaves after a whole install of a first root on an existing install (O1, D3, 3.1).
func rootWantInstalled(t *testing.T, e, bundle string, oldCA []byte) {
	t.Helper()
	pki := filepath.Join(e, "pki")
	for _, f := range []string{"root-ca.crt", "root-crl.pem", "root-ca.id", "ca.crt"} {
		if !bytes.Equal(rtRead(t, filepath.Join(pki, f)), rtRead(t, filepath.Join(bundle, f))) {
			t.Errorf("pki/%s is not the bundle's %s", f, f)
		}
	}
	if !bytes.Equal(rtRead(t, filepath.Join(pki, "legacy-ca.crt")), oldCA) {
		t.Errorf("pki/legacy-ca.crt is not the old self-signed ca.crt")
	}
	root, legacy := rtRead(t, filepath.Join(bundle, "root-ca.crt")), oldCA
	ca := rtRead(t, filepath.Join(bundle, "ca.crt"))
	if got := rtRead(t, filepath.Join(pki, "ca-chain.crt")); !bytes.Equal(got, rtJoin(root, legacy)) {
		t.Errorf("pki/ca-chain.crt is not root-ca.crt, then legacy-ca.crt (Conductor ruling 1: the CA file that keeps the old clients)")
	}
	rootWantOneCertPerSubject(t, filepath.Join(pki, "ca-chain.crt"))
	if got := rtRead(t, filepath.Join(pki, "server-chain.crt")); !bytes.Equal(got, ca) {
		t.Errorf("pki/server-chain.crt is not the root-signed ca.crt alone (3.1: the server never sends two certificates of one key)")
	}
	crl := rtRead(t, filepath.Join(pki, "crl.pem"))
	if got := rtRead(t, filepath.Join(pki, "crl-bundle.pem")); !bytes.Equal(got, rtJoin(crl, rtRead(t, filepath.Join(bundle, "root-crl.pem")))) {
		t.Errorf("pki/crl-bundle.pem is not crl.pem, then root-crl.pem (3.1, D8)")
	}
	for _, f := range []string{"x509-types/client", "x509-types/server", "openssl-easyrsa.cnf"} {
		b := string(rtRead(t, filepath.Join(pki, f)))
		if _, err := os.Stat(filepath.Join(pki, f+".v050")); err != nil {
			t.Errorf("pki/%s.v050 (the original, 7.3 step 2) is missing", f)
		}
		sec := ""
		if f == "openssl-easyrsa.cnf" {
			sec = "crl_ext"
		}
		if !rtKeyOnly(b, sec) {
			t.Errorf("pki/%s: the authorityKeyIdentifier line is not key-only (D4)", f)
		}
	}
	if _, err := os.Stat(filepath.Join(e, "root-install.journal")); !os.IsNotExist(err) {
		t.Errorf("the journal is still there after a whole install (%v)", err)
	}
	if _, err := os.Stat(filepath.Join(e, "root-install.tmp")); !os.IsNotExist(err) {
		t.Errorf("root-install.tmp/ is still there after a whole install (%v)", err)
	}
	// no file under pki/ holds the root key, in any form the ceremony wrote: the root key file stays on ROOT-A
	rootKey := rtRead(t, filepath.Join(rootCeremonyRoot(t), "pki", "private", "ca.key"))
	kb, _ := pem.Decode(rootKey)
	_ = filepath.WalkDir(pki, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, err := os.ReadFile(p); err == nil && kb != nil && bytes.Contains(b, kb.Bytes[:64]) || bytes.Contains(b, rootKey[30:120]) {
				t.Errorf("%s holds the root key", p)
			}
		}
		return nil
	})
	// the chains, with the files the server reads (ca-chain.crt, server-chain.crt, crl-bundle.pem)
	chain, bundleCRL, sc := filepath.Join(pki, "ca-chain.crt"), filepath.Join(pki, "crl-bundle.pem"), filepath.Join(pki, "server-chain.crt")
	old := filepath.Join(pki, "issued", "olduser.crt")
	rootWantVerify(t, "O1: the client from before the root, at the server", old, ": OK", "-crl_check_all", "-CAfile", chain, "-CRLfile", bundleCRL)
	rootWantVerify(t, "the client from before the root does not chain through the root (why legacy-ca.crt stays)", old, "error 20",
		"-CAfile", filepath.Join(pki, "root-ca.crt"), "-untrusted", filepath.Join(pki, "ca.crt"))
	srv := filepath.Join(pki, "issued", "server.crt")
	rootWantVerify(t, "O1: the new server certificate, for a client whose <ca> is the old self-signed certificate", srv, ": OK", "-CAfile", filepath.Join(pki, "legacy-ca.crt"), "-untrusted", sc)
	rootWantVerify(t, "D5: the new server certificate, for a client whose <ca> is the root", srv, ": OK", "-CAfile", filepath.Join(pki, "root-ca.crt"), "-untrusted", sc)
	rootWantVerify(t, "the new server certificate at the server, with the bundle", srv, ": OK", "-crl_check_all", "-CAfile", chain, "-CRLfile", bundleCRL)
}

// ---- the rows

// Root created once: init makes the root once; a second init refuses and changes nothing; signing again (a renewal) never rewrites the root
// key; the bundle holds no private key. Before this card: setup/root-ceremony.sh does not exist.
func TestRoot_TheRootIsMadeOnceAndItsKeyIsNeverRewritten(t *testing.T) {
	rootTestTools(t)
	script := rootCeremonyScript(t)
	rootA := filepath.Join(t.TempDir(), "ROOT-A")
	transfer := t.TempDir()
	if err := os.MkdirAll(rootA, 0o700); err != nil {
		t.Fatal(err)
	}
	env := rootCerEnv(rootA, transfer)
	out, err := rootRun(t, transfer, env, "", "bash", script, "init")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	keyPath, rootPath := filepath.Join(rootA, "pki", "private", "ca.key"), filepath.Join(rootA, "pki", "ca.crt")
	key1, root1 := rootFileSum(t, keyPath), rootFileSum(t, rootPath)
	if !strings.Contains(string(rtRead(t, keyPath)), "ENCRYPTED PRIVATE KEY") {
		t.Errorf("the root key is not encrypted with the passphrase (D14)")
	}
	out, err = rootRun(t, transfer, env, "", "bash", script, "init")
	if err == nil || !strings.Contains(out, "init makes a root once and changed nothing") {
		t.Errorf("a second init: err=%v, output %q; want a refusal that says it makes a root once", err, out)
	}
	if rootFileSum(t, keyPath) != key1 || rootFileSum(t, rootPath) != root1 {
		t.Fatalf("a second init rewrote the root key or the root certificate")
	}
	e := rootV051(t)
	if r := rootCLI(t, e, "--root-request"); r.code != 0 {
		t.Fatalf("--root-request: %d %s", r.code, r.out)
	}
	req := filepath.Join(e, "pki", "reqs", "ca.req")
	for i := 0; i < 2; i++ {
		time.Sleep(1100 * time.Millisecond)
		out, err = rootRun(t, transfer, env, "yes\n", "bash", script, "sign", req)
		if err != nil {
			t.Fatalf("sign %d: %v\n%s", i+1, err, out)
		}
		if i == 1 && !strings.Contains(out, "renewal: this root has signed this key before") {
			t.Errorf("the second sign of the same key does not say renewal:\n%s", out)
		}
		if rootFileSum(t, keyPath) != key1 || rootFileSum(t, rootPath) != root1 {
			t.Fatalf("sign %d rewrote the root key or the root certificate", i+1)
		}
	}
	bundle := filepath.Join(transfer, "root-bundle")
	ents, _ := os.ReadDir(bundle)
	var names []string
	for _, en := range ents {
		names = append(names, en.Name())
		if b := rtRead(t, filepath.Join(bundle, en.Name())); bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Errorf("the bundle's %s holds a private key", en.Name())
		}
	}
	if strings.Join(names, " ") != "ca.crt manifest root-ca.crt root-ca.id root-crl.pem" {
		t.Errorf("the bundle holds %v", names)
	}
	if got := strings.SplitN(string(rtRead(t, filepath.Join(bundle, "root-ca.id"))), "\n", 2)[0]; got != root1 {
		t.Errorf("root-ca.id line 1 is %q, want the SHA-256 of the root certificate %s", got, root1)
	}
}

// A v0.5.1 install upgraded in place: --root-request, the ceremony, --root-install. It ends with the root files, legacy-ca.crt, the chain and
// the bundle of 3.1; the client from before the root verifies at the server and the new server certificate verifies for both kinds of client;
// the start that follows (the root-state block, the generated files, the start check) goes on silently and rewrites none of the installer's
// files. Before this card: --root-request is not a flag of the panel binary.
func TestRoot_AV051InstallUpgradedInPlaceEndsWithTheRootTheChainAndTheBundle(t *testing.T) {
	e := rootV051(t)
	oldCA := rtRead(t, filepath.Join(e, "pki", "ca.crt"))
	r := rootCLI(t, e, "--root-request")
	if r.code != 0 || !strings.Contains(r.out, "SHA-256 of the request") {
		t.Fatalf("--root-request: status %d\n%s", r.code, r.out)
	}
	csr, err := x509.ParseCertificateRequest(rootPEMBlocks(t, filepath.Join(e, "pki", "reqs", "ca.req"))[0].Bytes)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, _ := x509.ParseCertificate(rootPEMBlocks(t, filepath.Join(e, "pki", "ca.crt"))[0].Bytes)
	if !bytes.Equal(csr.RawSubject, oldCert.RawSubject) {
		t.Errorf("the request's subject is not the exact subject of ca.crt")
	}
	bundle := rootSign(t, filepath.Join(e, "pki", "reqs", "ca.req"))
	r = rootInstallOK(t, e, bundle)
	if !strings.Contains(r.out, "certificates from before the root that keep the transition open: 2") {
		t.Errorf("the summary does not count the two certificates from before the root (olduser and the previous server certificate):\n%s", r.out)
	}
	rootWantInstalled(t, e, bundle, oldCA)
	before := rootTreeState(t, filepath.Join(e, "pki"))
	rootWantReached(t, rootStart(t, e, rootStartOpts{withGate: true}))
	if d := rootDiff(before, rootTreeState(t, filepath.Join(e, "pki"))); len(d) != 0 {
		t.Errorf("the start after the install rewrote files the installer had written: %v", d)
	}
}

// Root created once, at the installer: a second run of the same command creates no second root, renews no second server certificate, makes
// no second backup directory and leaves the root files and the root key as they are. Before this card: no installer.
func TestRoot_ASecondInstallRunCreatesNoSecondRoot(t *testing.T) {
	e := rootV051(t)
	bundle := rootSharedBundle(t)
	rootInstallOK(t, e, bundle)
	keyBefore := rootFileSum(t, filepath.Join(rootCeremonyRoot(t), "pki", "private", "ca.key"))
	before := rootTreeState(t, filepath.Join(e, "pki"))
	rootInstallOK(t, e, bundle)
	after := rootTreeState(t, filepath.Join(e, "pki"))
	var unexpected []string
	for _, d := range rootDiff(before, after) {
		// gen-crl runs again at step 4 ("never: it is always done again"), so crl.pem, crl.der and the bundle that follows it change
		switch strings.TrimLeft(d, "-+~ ") {
		case "crl.pem", "crl.der", "crl-bundle.pem", "index.txt.attr.old":
			continue
		}
		unexpected = append(unexpected, d)
	}
	if len(unexpected) != 0 {
		t.Errorf("a second run changed more than the CRL: %v", unexpected)
	}
	if rootFileSum(t, filepath.Join(rootCeremonyRoot(t), "pki", "private", "ca.key")) != keyBefore {
		t.Errorf("the root key changed")
	}
	backups, _ := filepath.Glob(filepath.Join(e, "pki", "server-backup-*"))
	if len(backups) != 1 {
		t.Errorf("%d backup directories after two runs, want 1: %v", len(backups), backups)
	}
}

// Revocation through both authorities: a client revoked by the issuing CA is refused, whether it is from before the root (through
// legacy-ca.crt) or after it (through the root); the root's own CRL is in the bundle; and a revocation at the root (the root's CRL lists the
// issuing certificate) is honoured: every chain through the root-signed certificate is refused, and the start refuses. Before this card: no
// installer; and the panel's bundle carried crl.pem alone.
func TestRoot_RevocationThroughBothAuthorities(t *testing.T) {
	e := rootV051(t)
	bundle := rootSharedBundle(t)
	rootInstallOK(t, e, bundle)
	pki := filepath.Join(e, "pki")
	if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "build-client-full", "newuser", "nopass"); err != nil {
		t.Fatalf("a client after the root: %v\n%s", err, out)
	}
	for _, u := range []string{"olduser", "newuser"} {
		// BLOCKED on the easy-rsa pin (Conductor ruling 2): newuser is a key-only (D4) certificate, and easy-rsa 3.2.3, the panel image's
		// version, dies revoking it ("forbid_selfsign - signing_serial"); this row fails there until the panel image pins 3.2.5 or later.
		if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "revoke", u); err != nil {
			if strings.Contains(out, "forbid_selfsign") {
				t.Fatalf("revoke %s: BLOCKED on the easy-rsa >= 3.2.5 pin of the panel image (Conductor ruling 2): this easy-rsa cannot revoke a key-only (D4) certificate: %v\n%s", u, err, out)
			}
			t.Fatalf("revoke %s: %v\n%s", u, err, out)
		}
	}
	if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "gen-crl"); err != nil {
		t.Fatalf("gen-crl: %v\n%s", err, out)
	}
	// the panel's own publish of the bundle (5.1: after every rebuild), in this process, over this install
	saved := *easyrsaDirPath
	*easyrsaDirPath = e
	defer func() { *easyrsaDirPath = saved }()
	if err := publishCrlBundle(); err != nil {
		t.Fatalf("publishCrlBundle: %v", err)
	}
	blocks := rootPEMBlocks(t, filepath.Join(pki, "crl-bundle.pem"))
	if len(blocks) != 2 {
		t.Fatalf("the published bundle holds %d PEM blocks, want 2 (crl.pem, then root-crl.pem)", len(blocks))
	}
	rootCRL, _ := pem.Decode(rtRead(t, filepath.Join(pki, "root-crl.pem")))
	if !bytes.Equal(blocks[1].Bytes, rootCRL.Bytes) {
		t.Errorf("the second CRL of the published bundle is not the root's CRL (D8)")
	}
	chain, crl := filepath.Join(pki, "ca-chain.crt"), filepath.Join(pki, "crl-bundle.pem")
	revoked := func(u string) string {
		return filepath.Join(pki, "revoked", "certs_by_serial", rootSerialFileOf(t, pki, u)+".crt")
	}
	rootWantVerify(t, "the client from before the root, revoked by the issuing CA", revoked("olduser"), "certificate revoked", "-crl_check_all", "-CAfile", chain, "-CRLfile", crl)
	rootWantVerify(t, "the client after the root, revoked by the issuing CA", revoked("newuser"), "certificate revoked", "-crl_check_all", "-CAfile", chain, "-CRLfile", crl)
	rootWantVerify(t, "the server certificate, not revoked", filepath.Join(pki, "issued", "server.crt"), ": OK", "-crl_check_all", "-CAfile", chain, "-CRLfile", crl)

	// the root revokes the issuing certificate: the root's CRL as the ceremony makes it, with that certificate listed
	if out, err := rootRun(t, e, []string{"EASYRSA_BATCH=1"}, "", "easyrsa", "build-client-full", "thirduser", "nopass"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	rootA := rootCeremonyRoot(t)
	rootCerMu.Lock()
	issued, _ := filepath.Glob(filepath.Join(rootA, "pki", "issued", "issuing-*.crt"))
	caSerial := strings.ToUpper(serialHex(rootCertOf(t, filepath.Join(pki, "ca.crt"))))
	name := ""
	for _, p := range issued {
		if strings.ToUpper(serialHex(rootCertOf(t, p))) == caSerial {
			name = strings.TrimSuffix(filepath.Base(p), ".crt")
		}
	}
	revokeRoot := t.TempDir()
	if out, err := exec.Command("cp", "-a", filepath.Join(rootA, "pki"), revokeRoot).CombinedOutput(); err != nil {
		rootCerMu.Unlock()
		t.Fatalf("%v %s", err, out)
	}
	rootCerMu.Unlock()
	if name == "" {
		t.Fatalf("the root has no record of the installed issuing certificate (serial %s)", caSerial)
	}
	env := []string{"EASYRSA_BATCH=1", "EASYRSA_PASSIN=env:ROOT_TEST_PASS", "ROOT_TEST_PASS=" + rootPass}
	rpki := filepath.Join(revokeRoot, "pki")
	if out, err := rootRun(t, revokeRoot, env, "", "easyrsa", "--pki="+rpki, "revoke", name, "keyCompromise"); err != nil {
		t.Fatalf("the root revokes the issuing certificate: %v\n%s", err, out)
	}
	if out, err := rootRun(t, revokeRoot, env, "", "easyrsa", "--pki="+rpki, "gen-crl"); err != nil {
		t.Fatalf("the root's gen-crl: %v\n%s", err, out)
	}
	if err := atomicWriteFile(filepath.Join(pki, "root-crl.pem"), rtRead(t, filepath.Join(rpki, "crl.pem")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := publishCrlBundle(); err != nil {
		t.Fatalf("publishCrlBundle with the root's new CRL: %v", err)
	}
	// honoured on the chain of the root: root-ca.crt + ca.crt, the chain the start check's half 2 asks (5.3 point 2) and the one a server
	// trusts once the transition is closed (D22) or on an install that never had one
	rootChain := filepath.Join(t.TempDir(), "root-chain.pem")
	if err := os.WriteFile(rootChain, rtJoin(rtRead(t, filepath.Join(pki, "root-ca.crt")), rtRead(t, filepath.Join(pki, "ca.crt"))), 0o644); err != nil {
		t.Fatal(err)
	}
	third := filepath.Join(pki, "issued", "thirduser.crt")
	rootWantVerify(t, "a client after the root, not revoked by the issuing CA, once the root has revoked the issuing certificate", third, "certificate revoked", "-crl_check_all", "-CAfile", rootChain, "-CRLfile", crl)
	rootWantVerify(t, "the same client, the error is at depth 1 (the issuing certificate)", third, "at 1 depth", "-crl_check_all", "-CAfile", rootChain, "-CRLfile", crl)
	// measured, and the design's own limit (SPEC.md 1.3, 9.4): while the transition is open, ca-chain.crt also trusts legacy-ca.crt, the old
	// self-signed certificate of the same key, and OpenSSL takes it as the anchor for a key-only certificate; the root's CRL does not reach that
	// chain. 9.4 ends the transition in the same act (--new-issuing-key moves legacy-ca.crt out), which this card does not build.
	t.Logf("transition open, ca-chain.crt with the root's revocation of the issuing certificate: %s", rootVerify(t, third, "-crl_check_all", "-CAfile", chain, "-CRLfile", crl))
	r := rootStart(t, e, rootStartOpts{withGate: true})
	rootWantWaitLine(t, r, "ERROR: openssl verify -crl_check_all does not say OK for pki/issued/server.crt through pki/root-ca.crt")
}

func rootCertOf(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	for _, b := range rootPEMBlocks(t, p) {
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
	}
	t.Fatalf("%s holds no certificate", p)
	return nil
}

// rootSerialFileOf is the serial of the newest certificate of user in index.txt, as easy-rsa names its files.
func rootSerialFileOf(t *testing.T, pki, user string) string {
	t.Helper()
	s := ""
	for _, l := range strings.Split(string(rtRead(t, filepath.Join(pki, "index.txt"))), "\n") {
		f := strings.Split(l, "\t")
		if len(f) == 6 && strings.HasSuffix(f[5], "/CN="+user) {
			s = f[3]
		}
	}
	if s == "" {
		t.Fatalf("index.txt has no line for %s", user)
	}
	return s
}

// ---- the start rows, over a rooted PKI made with the openssl tool (the gate harness's PKI), independent of the installer

func rootGatePKI(t *testing.T) string {
	t.Helper()
	gatePKI(t)
	e := t.TempDir()
	root := gateRead(t, "root.crt")
	files := map[string][]byte{
		"ca.crt":            gateRead(t, "ca.crt"),
		"crl.pem":           gateRead(t, "iss-crl.pem"),
		"root-ca.crt":       root,
		"root-crl.pem":      gateRead(t, "root-crl.pem"),
		"root-ca.id":        []byte(rootSum(root) + "\n" + strings.Repeat("0", 64) + "\n2026-12-10T00:00:00Z\n"),
		"legacy-ca.crt":     gateRead(t, "legacy.crt"),
		"issued/server.crt": gateRead(t, "server.crt"),
	}
	for n, b := range files {
		p := filepath.Join(e, "pki", n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// The control: all three root files. The start writes the chain (root, then the old self-signed certificate: Conductor ruling 1) and the
// bundle (issuing CRL, root CRL) and goes on, silent. Before this card: the start writes the files of one authority and refuses, the root's
// CRL missing from the bundle (error 3).
func TestRootStart_AWholeRootSetStartsWithTheChainAndTheBundleOfTheRoot(t *testing.T) {
	e := rootGatePKI(t)
	r := rootStart(t, e, rootStartOpts{withGate: true})
	rootWantReached(t, r)
	pki := filepath.Join(e, "pki")
	if got, want := rtRead(t, filepath.Join(pki, "ca-chain.crt")), rtJoin(gateRead(t, "root.crt"), gateRead(t, "legacy.crt")); !bytes.Equal(got, want) {
		t.Errorf("ca-chain.crt is not root-ca.crt, then legacy-ca.crt, in that order (Conductor ruling 1)")
	}
	rootWantOneCertPerSubject(t, filepath.Join(pki, "ca-chain.crt"))
	if got, want := rtRead(t, filepath.Join(pki, "crl-bundle.pem")), rtJoin(gateRead(t, "iss-crl.pem"), gateRead(t, "root-crl.pem")); !bytes.Equal(got, want) {
		t.Errorf("crl-bundle.pem is not crl.pem, then root-crl.pem (3.1, D8)")
	}
	if got := rtRead(t, filepath.Join(pki, "server-chain.crt")); !bytes.Equal(got, gateRead(t, "ca.crt")) {
		t.Errorf("server-chain.crt is not ca.crt alone")
	}
}

// A rooted install without legacy-ca.crt (no client from before the root to keep): the CA file is root-ca.crt, then ca.crt, the chain rule's
// own shape, and the start goes on. Before this card: the start writes the files of one authority and refuses (error 3).
func TestRootStart_WithoutLegacyTheCAFileIsTheRootThenTheIssuingCertificate(t *testing.T) {
	e := rootGatePKI(t)
	if err := os.Remove(filepath.Join(e, "pki", "legacy-ca.crt")); err != nil {
		t.Fatal(err)
	}
	r := rootStart(t, e, rootStartOpts{withGate: true})
	rootWantReached(t, r)
	pki := filepath.Join(e, "pki")
	if got, want := rtRead(t, filepath.Join(pki, "ca-chain.crt")), rtJoin(gateRead(t, "root.crt"), gateRead(t, "ca.crt")); !bytes.Equal(got, want) {
		t.Errorf("without legacy-ca.crt, ca-chain.crt is not root-ca.crt, then ca.crt")
	}
	rootWantOneCertPerSubject(t, filepath.Join(pki, "ca-chain.crt"))
}

// All-or-nothing: one root file deleted at a time; the start waits and its line names that file; no generated file is written (never the
// set of one authority). On a slave the same, with the slave's sentence. Before this card: no such line (the start check's own refusal, or
// the cannot-read line of the chain).
func TestRootStart_AHalfWrittenRootSetRefusesNamingTheMissingFile(t *testing.T) {
	for _, role := range []string{"", "slave"} {
		for _, f := range []string{"root-ca.crt", "root-crl.pem", "root-ca.id"} {
			t.Run(fmt.Sprintf("%s_without_%s", map[string]string{"": "master", "slave": "slave"}[role], f), func(t *testing.T) {
				e := rootGatePKI(t)
				if err := os.Remove(filepath.Join(e, "pki", f)); err != nil {
					t.Fatal(err)
				}
				before := rootTreeState(t, filepath.Join(e, "pki"))
				r := rootStart(t, e, rootStartOpts{withGate: true, role: role, limit: 20 * time.Second})
				want := "ERROR: the root files in pki/ are incomplete: pki/" + f + ". "
				rootWantWaitLine(t, r, want)
				if role == "" && !strings.Contains(r.errors()[0].text, "Only the installer writes them.") {
					t.Errorf("the master's line lacks the installer's sentence: %q", r.errors()[0].text)
				}
				if d := rootDiff(before, rootTreeState(t, filepath.Join(e, "pki"))); len(d) != 0 {
					t.Errorf("the refused start wrote into pki/: %v", d)
				}
			})
		}
	}
	t.Run("two_missing", func(t *testing.T) {
		e := rootGatePKI(t)
		_ = os.Remove(filepath.Join(e, "pki", "root-crl.pem"))
		_ = os.Remove(filepath.Join(e, "pki", "root-ca.id"))
		rootWantWaitLine(t, rootStart(t, e, rootStartOpts{withGate: true, limit: 20 * time.Second}), "ERROR: the root files in pki/ are incomplete: pki/root-crl.pem pki/root-ca.id. ")
	})
	t.Run("root_ca_id_names_another_root", func(t *testing.T) {
		e := rootGatePKI(t)
		if err := os.WriteFile(filepath.Join(e, "pki", "root-ca.id"), []byte(strings.Repeat("ab", 32)+"\n-\n-\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rootWantWaitLine(t, rootStart(t, e, rootStartOpts{withGate: true, limit: 20 * time.Second}), "ERROR: pki/root-ca.crt is not the root that pki/root-ca.id names")
	})
}

// S4: a journal beside pki/ holds the start, whatever the other files are. Older than a minute: the line names the step and the command, and
// for step 3 the sentence of the restore. Younger: the start waits and prints nothing. Before this card: the start goes on.
func TestRootStart_AnInterruptedInstallWaitsAndNamesTheStep(t *testing.T) {
	for _, step := range []int{1, 3, 6} {
		t.Run(fmt.Sprintf("step_%d", step), func(t *testing.T) {
			e := rootGatePKI(t)
			j := filepath.Join(e, "root-install.journal")
			body := fmt.Sprintf("%s\nroot-sha256 %s\nca-sha256 %s\nkind first-root-existing\ncommand /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle\nstep %d\n",
				rtJournalHead, strings.Repeat("a", 64), strings.Repeat("b", 64), step)
			if err := os.WriteFile(j, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-2 * time.Minute)
			_ = os.Chtimes(j, old, old)
			r := rootStart(t, e, rootStartOpts{withGate: true, limit: 20 * time.Second})
			want := fmt.Sprintf("ERROR: an install of a root bundle was interrupted at step %d (%s). Run the same command again to finish it: /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint=<yours>.", step, rtStepNames[step])
			rootWantWaitLine(t, r, want)
			line := r.errors()[0].text
			if step == 3 != strings.Contains(line, "If that command refuses and names a backup directory, step 3 was stopped half way") {
				t.Errorf("the restore sentence is there for step %d: %v (want it for step 3 only)", step, !(step == 3))
			}
			if !strings.HasSuffix(line, "To go back instead: UPGRADING.md, v0.5.0 to v0.6.0, step 14.") {
				t.Errorf("the line does not end with the way back: %q", line)
			}
		})
	}
	// v0.7.0: the journal comes before item 5 of 7.2 (pki/legacy-ca.crt): a file that item 5 refuses does not hide the interrupted install
	t.Run("before_the_check_of_legacy_ca", func(t *testing.T) {
		e := rootGatePKI(t)
		if err := os.WriteFile(filepath.Join(e, "pki", "legacy-ca.crt"), gateRead(t, "other.crt"), 0o644); err != nil {
			t.Fatal(err)
		}
		rootWantWaitLine(t, rootStart(t, e, rootStartOpts{withGate: true, limit: 20 * time.Second}), "ERROR: pki/legacy-ca.crt is not the old CA certificate that belongs to pki/ca.crt: it has another public key")
		j := filepath.Join(e, "root-install.journal")
		if err := os.WriteFile(j, []byte(rtJournalHead+"\nstep 5\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-2 * time.Minute)
		_ = os.Chtimes(j, old, old)
		rootWantWaitLine(t, rootStart(t, e, rootStartOpts{withGate: true, limit: 20 * time.Second}), "ERROR: an install of a root bundle was interrupted at step 5 ")
	})
	t.Run("young_journal_waits_silently", func(t *testing.T) {
		e := rootGatePKI(t)
		if err := os.WriteFile(filepath.Join(e, "root-install.journal"), []byte(rtJournalHead+"\nstep 2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := rootStart(t, e, rootStartOpts{withGate: true, limit: 8 * time.Second})
		if r.reached() || len(r.errors()) != 0 {
			t.Fatalf("a young journal: reached=%v, lines %v; want a silent wait", r.reached(), r.errors())
		}
	})
}

// ---- helpers of these rows, kept here so that the rows compile against the tree before this card (the red run)

const rtJournalHead = "ovpn-admin root-install journal 1"

var rtStepNames = map[int]string{1: "the root files", 2: "the old CA certificate and the key-only lines", 3: "the renewal of the server certificate",
	4: "the candidates and their checks", 5: "the commit of pki/ca.crt", 6: "the three generated files", 7: "the summary"}

// rtJoin joins files as cat does, with a newline added where a part does not end in one.
func rtJoin(parts ...[]byte) []byte {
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

// rootWantOneCertPerSubject: no two certificates of the CA file carry one subject. OpenVPN 2.6.23 and 2.7.10 refuse such a file at start
// ("Cannot load CA certificate file ... (entry 3 did not validate)", "Exiting due to fatal error"), measured with root-ca.crt, ca.crt and
// legacy-ca.crt in one file (Conductor ruling 1 on t_1f0fe656).
func rootWantOneCertPerSubject(t *testing.T, path string) {
	t.Helper()
	seen := map[string]int{}
	for i, b := range rootPEMBlocks(t, path) {
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatalf("certificate %d of %s does not parse: %v", i+1, path, err)
		}
		if j, ok := seen[string(c.RawSubject)]; ok {
			t.Errorf("certificates %d and %d of %s carry one subject (%s): OpenVPN refuses that CA file at start and exits", j, i+1, filepath.Base(path), c.Subject)
		}
		seen[string(c.RawSubject)] = i + 1
	}
}

// rtKeyOnly: every authorityKeyIdentifier line (of section sec, when given) names no issuer, and there is at least one.
func rtKeyOnly(text, sec string) bool {
	if sec != "" {
		i := regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*` + sec + `[ \t]*\]`).FindStringIndex(text)
		if i == nil {
			return false
		}
		text = text[i[1]:]
		if j := regexp.MustCompile(`(?m)^[ \t]*\[`).FindStringIndex(text); j != nil {
			text = text[:j[0]]
		}
	}
	lines := regexp.MustCompile(`(?m)^[ \t]*authorityKeyIdentifier[ \t]*=([^\r\n]*)$`).FindAllStringSubmatch(text, -1)
	if len(lines) == 0 {
		return false
	}
	for _, l := range lines {
		if strings.Contains(l[1], "issuer") {
			return false
		}
	}
	return true
}
