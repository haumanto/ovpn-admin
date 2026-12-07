package main

// SPEC.md of v0.5.0, sections 1.1, 1.2, 1.3 and the record of 9: the server key, the init command, the slave's wait, the start gate and the
// record. The real shell code is run: setup/tls-crypt-v2.sh is sourced (or setup/tls-crypt-v2-init.sh is executed) with a real bash, an
// openvpn stub that only writes a key file, and files in a temp directory. Nothing here needs the openvpn binary, a container or the network.
// TCV2_LIB names another copy of the library: the mutation checks of the builder's notes run these same tests against a library with one rule
// removed, to show that each rule has a test that can fail.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	tcvHeader  = "-----BEGIN OpenVPN tls-crypt-v2 server key-----"
	tcvFooter  = "-----END OpenVPN tls-crypt-v2 server key-----"
	tcvKeyBody = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BB\nQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=\n"
)

func tcvLib(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("TCV2_LIB"); p != "" {
		return p
	}
	p, err := filepath.Abs("setup/tls-crypt-v2.sh")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type tcvResult struct {
	stdout, stderr string
	rc             int
}

// tcvRun runs a bash script text with the library sourced first. env entries are KEY=VALUE.
func tcvRun(t *testing.T, script string, env ...string) tcvResult {
	t.Helper()
	needBash(t)
	cmd := exec.Command("bash", "-c", "source \"$TCV2_LIB_PATH\"\n"+script)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "TCV2_LIB_PATH=" + tcvLib(t)}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	rc := 0
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return tcvResult{out.String(), errb.String(), rc}
}

func tcvKeyText() string { return tcvHeader + "\n" + tcvKeyBody + tcvFooter + "\n" }

func tcvWrite(t *testing.T, path string, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// tcvShim writes an openvpn stub into <dir>/bin and returns that directory for PATH. SHIM_MODE: "" good key, fail, wrongheader, empty.
func tcvShim(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	src := `#!/bin/sh
[ "$1" = "--genkey" ] && [ "$2" = "tls-crypt-v2-server" ] && [ -n "$3" ] || { echo "stub: unexpected arguments: $*" >&2; exit 2; }
case "$SHIM_MODE" in
  fail) echo "stub: boom" >&2; exit 1 ;;
  wrongheader) printf -- '-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n' >"$3"; exit 0 ;;
  empty) : >"$3"; exit 0 ;;
esac
printf '%s\n' '` + tcvHeader + `' 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4' '` + tcvFooter + `' >"$3"
`
	tcvWrite(t, filepath.Join(bin, "openvpn"), src, 0o755)
	return bin
}

func tcvMode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func tcvSha(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ---- tcv2_create, tcv2_key_header_ok, tcv2_key_whole_ok ----

func TestTcv2Create_WritesA0600KeyWithTheHeaderAndLeavesNoNewFile(t *testing.T) {
	dir := t.TempDir()
	bin := tcvShim(t, dir)
	key := filepath.Join(dir, "pki", "tls-crypt-v2-server.key")
	if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
		t.Fatal(err)
	}
	r := tcvRun(t, `umask 022; tcv2_create "$KEY"`, "PATH="+bin+":"+os.Getenv("PATH"), "KEY="+key)
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if m := tcvMode(t, key); m != 0o600 {
		t.Errorf("the key has mode %04o under umask 022, want 0600 (umask 077 inside the function)", m)
	}
	b, _ := os.ReadFile(key)
	if !strings.HasPrefix(string(b), tcvHeader+"\n") {
		t.Errorf("the key does not start with the header:\n%s", b)
	}
	if _, err := os.Stat(key + ".new"); err == nil {
		t.Errorf("%s.new is left behind", key)
	}
}

func TestTcv2Create_FailureLeavesNoKeyAndNoHalfKey(t *testing.T) {
	for _, mode := range []string{"fail", "wrongheader", "empty"} {
		dir := t.TempDir()
		bin := tcvShim(t, dir)
		key := filepath.Join(dir, "tls-crypt-v2-server.key")
		r := tcvRun(t, `tcv2_create "$KEY"`, "PATH="+bin+":"+os.Getenv("PATH"), "KEY="+key, "SHIM_MODE="+mode)
		if r.rc == 0 {
			t.Errorf("%s: tcv2_create reported success", mode)
		}
		for _, p := range []string{key, key + ".new"} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%s: %s exists after a failed creation", mode, p)
			}
		}
	}
}

func TestTcv2KeyChecks(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name         string
		content      *string
		header, whol bool
	}{
		{"whole key", ptr(tcvKeyText()), true, true},
		{"header only, no END line", ptr(tcvHeader + "\n" + tcvKeyBody), true, false},
		{"empty", ptr(""), false, false},
		{"ta.key", ptr("-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n"), false, false},
		{"header on line 2", ptr("\n" + tcvKeyText()), false, false},
		{"header with a trailing carriage return", ptr(tcvHeader + "\r\n" + tcvKeyBody + tcvFooter + "\n"), false, false},
		{"absent", nil, false, false},
	}
	for i, c := range cases {
		p := filepath.Join(dir, fmt.Sprintf("k%d", i))
		if c.content != nil {
			tcvWrite(t, p, *c.content, 0o600)
		}
		for _, fn := range []struct {
			name string
			want bool
		}{{"tcv2_key_header_ok", c.header}, {"tcv2_key_whole_ok", c.whol}} {
			r := tcvRun(t, fn.name+` "$P"`, "P="+p)
			if (r.rc == 0) != fn.want {
				t.Errorf("%s on %q: rc %d, want ok=%v", fn.name, c.name, r.rc, fn.want)
			}
		}
	}
	// a directory is not a key
	r := tcvRun(t, `tcv2_key_header_ok "$P"`, "P="+dir)
	if r.rc == 0 {
		t.Errorf("a directory passed tcv2_key_header_ok")
	}
}

func ptr(s string) *string { return &s }

// ---- the master's key block ----

func TestTcv2MasterKeyBlock(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "tls-crypt-v2-server.key")

	// missing: ERROR, names the init command, creates nothing (the openvpn stub would fail the test if it were called)
	bin := tcvShim(t, dir)
	r := tcvRun(t, `tcv2_master_key_block "$KEY"`, "KEY="+key, "PATH="+bin+":"+os.Getenv("PATH"), "SHIM_MODE=fail")
	if r.rc == 0 {
		t.Fatalf("a master with no key went on")
	}
	for _, want := range []string{"ERROR", "tls-crypt-v2-init.sh", "docker compose -p openvpn-master run --rm --no-deps --entrypoint", "ends every client config issued before now"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the message lacks %q:\n%s", want, r.stderr)
		}
	}
	if _, err := os.Stat(key); err == nil {
		t.Errorf("the key was created by the check")
	}

	// present, empty, wrong kind: ERROR, the file is left as it is (not regenerated)
	for name, content := range map[string]string{
		"empty":  "",
		"ta.key": "-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n",
	} {
		tcvWrite(t, key, content, 0o600)
		r = tcvRun(t, `tcv2_master_key_block "$KEY"`, "KEY="+key, "PATH="+bin+":"+os.Getenv("PATH"), "SHIM_MODE=fail")
		if r.rc == 0 || !strings.Contains(r.stderr, "not regenerated") {
			t.Errorf("%s: rc %d, stderr %q", name, r.rc, r.stderr)
		}
		if b, _ := os.ReadFile(key); string(b) != content {
			t.Errorf("%s: the file was changed to %q", name, b)
		}
	}
	// a key that is a directory
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(key, 0o755); err != nil {
		t.Fatal(err)
	}
	if r = tcvRun(t, `tcv2_master_key_block "$KEY"`, "KEY="+key); r.rc == 0 {
		t.Errorf("a directory in the key's place passed")
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}

	// present and valid: passes, and nothing is changed
	tcvWrite(t, key, tcvKeyText(), 0o600)
	before := tcvSha(t, key)
	if r = tcvRun(t, `tcv2_master_key_block "$KEY"`, "KEY="+key); r.rc != 0 {
		t.Errorf("a valid key was refused: %s", r.stderr)
	}
	if tcvSha(t, key) != before {
		t.Errorf("the key was changed")
	}
}

// ---- chmod 600 on every start ----

func TestTcv2ChmodKeys_BothFilesBecome0600AndOnlyThose(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	tcvWrite(t, filepath.Join(pki, "tls-crypt-v2-server.key"), tcvKeyText(), 0o644)
	tcvWrite(t, filepath.Join(pki, "private", "server.key"), "KEY", 0o644)
	tcvWrite(t, filepath.Join(pki, "crl.pem"), "CRL", 0o644)
	if r := tcvRun(t, `tcv2_chmod_keys "$PKI"`, "PKI="+pki); r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	for _, f := range []string{"tls-crypt-v2-server.key", "private/server.key"} {
		if m := tcvMode(t, filepath.Join(pki, f)); m != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", f, m)
		}
	}
	if m := tcvMode(t, filepath.Join(pki, "crl.pem")); m != 0o644 {
		t.Errorf("crl.pem was touched: %04o", m)
	}
	// a pki with neither file is not an error here (the key block decides about the key)
	if r := tcvRun(t, `tcv2_chmod_keys "$PKI"`, "PKI="+t.TempDir()); r.rc != 0 {
		t.Errorf("an empty pki directory failed: %s", r.stderr)
	}
}

func TestConfigureSh_ChmodsKeysOnEveryStartBeforeTheGate(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	chmodAt := strings.Index(conf, `tcv2_chmod_keys "${EASY_RSA_LOC}/pki"`)
	gateAt := strings.Index(conf, "tcv2_gate /etc/openvpn/openvpn.conf")
	if chmodAt < 0 || gateAt < 0 || chmodAt > gateAt {
		t.Fatalf("chmod at %d, gate at %d: the chmod must be there and come first", chmodAt, gateAt)
	}
	// not inside the slave or the master branch only: it comes after the end of that if
	between := conf[strings.LastIndex(conf[:chmodAt], "easyrsa gen-crl"):chmodAt]
	if !strings.Contains(between, "\nfi\n") {
		t.Errorf("the chmod must run for both roles, after the end of the role if:\n%s", between)
	}
}

// ---- the record of an earlier start ----

func TestTcv2RemoveRecord(t *testing.T) {
	state := t.TempDir()
	rec := filepath.Join(state, "control", "handshake-wrap")
	tcvWrite(t, rec, "wrap=tls-crypt-v2\n", 0o644)
	if r := tcvRun(t, `tcv2_remove_record`, "OVPN_STATE_DIR="+state); r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if _, err := os.Stat(rec); err == nil {
		t.Errorf("the record is still there")
	}
	// no record, no directory: nothing to remove, not an error
	if r := tcvRun(t, `tcv2_remove_record`, "OVPN_STATE_DIR="+t.TempDir()+"/nowhere"); r.rc != 0 {
		t.Errorf("an absent record is not an error: %s", r.stderr)
	}
	// a record that cannot be removed stops the start (a directory with content stands in for it)
	tcvWrite(t, filepath.Join(rec, "x"), "x", 0o644)
	if err := os.Remove(rec); err == nil {
		t.Fatal("test setup: the record directory has no content")
	}
	if r := tcvRun(t, `tcv2_remove_record`, "OVPN_STATE_DIR="+state); r.rc == 0 || !strings.Contains(r.stderr, "cannot be removed") {
		t.Errorf("rc %d, stderr %q: a record that cannot be removed must stop the start", r.rc, r.stderr)
	}
}

func TestConfigureSh_RemovesTheRecordBeforeASlaveWaitsAndBeforeAnythingCanStopTheStart(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	at := func(s string) int {
		i := strings.Index(conf, s)
		if i < 0 {
			t.Fatalf("configure.sh has no %q", s)
		}
		return i
	}
	rm := at("tcv2_remove_record || exit 1")
	for _, later := range []string{`if [ -e "${SERVER_CERT}" ]`, "slave_wait_first_sync", "tcv2_slave_wait_key", "tcv2_master_key_block", "tcv2_gate /etc"} {
		if rm > at(later) {
			t.Errorf("the record is removed after %q", later)
		}
	}
	if strings.Count(conf, "tcv2_write_record") != 1 {
		t.Errorf("the record must be written in exactly one place")
	}
	if at("tcv2_write_record") < at("tcv2_gate /etc") || at("tcv2_write_record") > strings.LastIndex(conf, "exec openvpn") {
		t.Errorf("the record is written between the gate and exec openvpn")
	}
}

// ---- the slave's wait ----

func TestTcv2SlaveWaitKey_WaitsWithoutExitPollsTheFileAndSaysSoOnceAMinute(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "tls-crypt-v2-server.key")
	counter := filepath.Join(dir, "sleeps")
	// the stub sleep records its argument and brings the key at the 30th look (a whole key; before it a damaged one)
	script := `
tcv2_sleep() {
  n=$(( $(cat "$COUNTER" 2>/dev/null || echo 0) + 1 )); echo $n >"$COUNTER"
  echo "sleep $1" >>"$COUNTER.log"
  if [ $n -eq 10 ]; then printf '%s\n' "` + tcvHeader + `" "AAAA" >"$KEY"; fi
  if [ $n -eq 30 ]; then printf '%s\n' "` + tcvHeader + `" "AAAA" "` + tcvFooter + `" >"$KEY"; fi
}
tcv2_slave_wait_key "$KEY"
echo "returned after $(cat "$COUNTER") sleeps"
`
	r := tcvRun(t, script, "KEY="+key, "COUNTER="+counter)
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if !strings.Contains(r.stdout, "returned after 30 sleeps") {
		t.Errorf("it must go on only when the key is whole (header first, END line last), not at the half key of look 10:\n%s", r.stdout)
	}
	// 30 looks of 5 seconds = 150 s: the line at the first look, then every 12th (once a minute): looks 1, 13, 25
	line := "slave: waiting for pki/tls-crypt-v2-server.key from the master (the master is older than v0.5.0, or no sync has brought the key yet); the VPN port stays closed until it arrives"
	if n := strings.Count(r.stdout, line); n != 3 {
		t.Errorf("the wait line was printed %d times in 150 seconds, want 3 (once a minute):\n%s", n, r.stdout)
	}
	if b, _ := os.ReadFile(counter + ".log"); strings.Count(string(b), "sleep 5\n") != 30 || strings.Contains(strings.ReplaceAll(string(b), "sleep 5\n", ""), "sleep") {
		t.Errorf("every sleep must be 5 seconds:\n%s", b)
	}
}

func TestTcv2SlaveWaitKey_IsAPlainPollOfTheFile(t *testing.T) {
	// the wait must not call slave_wait_first_sync (it polls the panel with a login that is unset by then) and must never exit or create a key
	r := tcvRun(t, `declare -f tcv2_slave_wait_key`)
	body := r.stdout
	for _, bad := range []string{"slave_wait_first_sync", "exit", "genkey", "tcv2_create", "set -x"} {
		if strings.Contains(body, bad) {
			t.Errorf("tcv2_slave_wait_key mentions %q:\n%s", bad, body)
		}
	}
	conf := readSetup(t, "configure.sh")
	i := strings.Index(conf, "tcv2_slave_wait_key \"${EASY_RSA_LOC}")
	if i < 0 {
		t.Fatal("configure.sh does not call the wait")
	}
	before, after := conf[max(0, i-120):i], conf[i:min(len(conf), i+160)]
	if !strings.Contains(before, "set +x") || !strings.Contains(after, "set -x") {
		t.Errorf("the trace must be off around the wait:\n%s%s", before, after)
	}
}

// ---- the init command ----

func tcvInit(t *testing.T, easyrsa string, env []string, args ...string) tcvResult {
	t.Helper()
	needBash(t)
	script, err := filepath.Abs("setup/tls-crypt-v2-init.sh")
	if err != nil {
		t.Fatal(err)
	}
	bin := tcvShim(t, filepath.Dir(easyrsa))
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Env = append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "TCV2_EASYRSA_DIR=" + easyrsa}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	rc := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		rc = ee.ExitCode()
	}
	return tcvResult{out.String(), errb.String(), rc}
}

func TestTcv2Init_MakesTheKeyOnceAndIgnoresItsArguments(t *testing.T) {
	root := t.TempDir()
	easy := filepath.Join(root, "easyrsa")
	tcvWrite(t, filepath.Join(easy, "pki", "issued", "server.crt"), "CRT", 0o644)
	key := filepath.Join(easy, "pki", "tls-crypt-v2-server.key")
	// docker compose run keeps the service's command: as arguments of the replaced entrypoint
	r := tcvInit(t, easy, nil, "/etc/openvpn/setup/configure.sh")
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if !strings.Contains(r.stdout, "tls-crypt-v2 server key created: every client config issued before now is refused once the server starts. Download a new one for every user from the panel.") {
		t.Errorf("the loud line is missing:\n%s", r.stdout)
	}
	if m := tcvMode(t, key); m != 0o600 {
		t.Errorf("mode %04o, want 0600", m)
	}
	h1 := tcvSha(t, key)
	// a second run: same hash, exit 0, says so
	r = tcvInit(t, easy, nil, "--whatever", "x")
	if r.rc != 0 || tcvSha(t, key) != h1 || strings.Contains(r.stdout, "created") {
		t.Errorf("second run: rc %d, hash changed %v, stdout %q", r.rc, tcvSha(t, key) != h1, r.stdout)
	}
}

func TestTcv2Init_RefusalsChangeNothing(t *testing.T) {
	// a slave
	root := t.TempDir()
	easy := filepath.Join(root, "easyrsa")
	tcvWrite(t, filepath.Join(easy, "pki", "issued", "server.crt"), "CRT", 0o644)
	r := tcvInit(t, easy, []string{"OVPN_ROLE=slave"})
	if r.rc == 0 || !strings.Contains(r.stderr, "slave") {
		t.Errorf("slave: rc %d, %q", r.rc, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(easy, "pki", "tls-crypt-v2-server.key")); err == nil {
		t.Errorf("a slave got a key")
	}
	// no PKI
	easy2 := filepath.Join(t.TempDir(), "easyrsa")
	if err := os.MkdirAll(easy2, 0o755); err != nil {
		t.Fatal(err)
	}
	r = tcvInit(t, easy2, nil)
	if r.rc == 0 || !strings.Contains(r.stderr, "no PKI") {
		t.Errorf("no PKI: rc %d, %q", r.rc, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(easy2, "pki")); err == nil {
		t.Errorf("the init command made a pki directory")
	}
	// a key that is there and not valid: not replaced
	key := filepath.Join(easy, "pki", "tls-crypt-v2-server.key")
	tcvWrite(t, key, "", 0o600)
	r = tcvInit(t, easy, nil)
	if r.rc == 0 {
		t.Errorf("an empty key file was accepted or replaced")
	}
	if b, _ := os.ReadFile(key); len(b) != 0 {
		t.Errorf("the empty file was replaced")
	}
	// the stub fails: no key, no half key
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	r = tcvInit(t, easy, []string{"SHIM_MODE=fail"})
	if r.rc == 0 {
		t.Errorf("a failed creation exited 0")
	}
	for _, p := range []string{key, key + ".new"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s exists", p)
		}
	}
}

// ---- the start gate ----

// tcvConf is the shipped setup/openvpn.conf with the key path replaced, and the lines configure.sh appends.
func tcvConf(t *testing.T, key string, withPasswd bool) string {
	t.Helper()
	b, err := os.ReadFile("setup/openvpn.conf")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "/etc/openvpn/easyrsa/pki/tls-crypt-v2-server.key", key)
	if !strings.Contains(s, "tls-crypt-v2 "+key+"\n") {
		t.Fatalf("setup/openvpn.conf has no tls-crypt-v2 line for the key")
	}
	s += "script-security 2\nclient-connect /etc/openvpn/scripts/client-connect.sh\nclient-disconnect /etc/openvpn/scripts/client-disconnect.sh\n"
	if withPasswd {
		s += "auth-user-pass-verify /etc/openvpn/scripts/auth.sh via-file\nverify-client-cert require\n"
	}
	return s
}

type gateCase struct {
	name   string
	mutate func(conf, key string) string // the file text handed to the gate
	refuse bool
	want   string // part of the ERROR line, refused cases
	auth   string // the digest the record must name, accepted cases
}

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

// add appends lines at the end of the shipped file
func add(lines string) func(conf, key string) string {
	return func(conf, key string) string { return conf + lines }
}

func replaceAuth(with string) func(conf, key string) string {
	return func(conf, key string) string { return strings.Replace(conf, "auth SHA256\n", with, 1) }
}

func gateCases() []gateCase {
	tlsAuth := func(key string) string { return "tls-auth " + key + " 0\n" }
	_ = tlsAuth
	return []gateCase{
		// ---- accepted ----
		{name: "the shipped file", mutate: func(c, k string) string { return c }, auth: "SHA256"},
		{name: "the shipped file, every line end CRLF", mutate: func(c, k string) string { return crlf(c) }, auth: "SHA256"},
		{name: "the shipped file with no newline at the end", mutate: func(c, k string) string { return strings.TrimSuffix(c, "\n") }, auth: "SHA256"},
		{name: "a commented tls-auth", mutate: func(c, k string) string { return c + "# tls-auth " + k + " 0\n" }, auth: "SHA256"},
		{name: "a semicolon-commented tls-auth", mutate: func(c, k string) string { return c + ";tls-auth " + k + " 0\n" }, auth: "SHA256"},
		{name: "auth sha256 in lower case", mutate: replaceAuth("auth sha256\n"), auth: "SHA256"},
		{name: "auth SHA384", mutate: replaceAuth("auth SHA384\n"), auth: "SHA384"},
		{name: "auth SHA512 with a trailing comment-free tab", mutate: replaceAuth("auth\tSHA512\t\n"), auth: "SHA512"},
		{name: "--auth with the daemon's one leading --", mutate: replaceAuth("--auth SHA256\n"), auth: "SHA256"},
		{name: "TLS-AUTH in capitals (the daemon refuses it itself: P4(e))", mutate: func(c, k string) string { return c + "TLS-AUTH " + k + " 0\n" }, auth: "SHA256"},
		{name: "a line of exactly 255 bytes with its newline", mutate: func(c, k string) string { return c + "#" + strings.Repeat("x", 253) + "\n" }, auth: "SHA256"},
		{name: "a last line of 255 bytes with no newline", mutate: func(c, k string) string { return c + "#" + strings.Repeat("x", 254) }, auth: "SHA256"},
		{name: "auth-nocache and auth-user-pass-verify are not auth", mutate: add("auth-nocache\nauth-user-pass-verify /x via-file\n"), auth: "SHA256"},
		{name: "a quote or an angle bracket in a comment is only a comment", mutate: add("# \"quoted\" <ca> \\ backslash\n"), auth: "SHA256"},
		{name: "a quote after the first word of an unwatched option", mutate: add("push \"route-metric 9999\"\n"), auth: "SHA256"},
		// ---- refused: the names (P4(b)) ----
		{name: "tls-auth <path>", mutate: func(c, k string) string { return c + "tls-auth " + k + " 0\n" }, refuse: true, want: "tls-auth"},
		{name: "--tls-auth <path>", mutate: func(c, k string) string { return c + "--tls-auth " + k + " 0\n" }, refuse: true, want: "tls-auth"},
		{name: "tls-auth, two spaces", mutate: func(c, k string) string { return c + "tls-auth  " + k + " 0\n" }, refuse: true, want: "tls-auth"},
		{name: "tls-auth, a tab", mutate: func(c, k string) string { return c + "tls-auth\t" + k + " 0\n" }, refuse: true, want: "tls-auth"},
		{name: "tls-auth, two tabs", mutate: func(c, k string) string { return c + "tls-auth\t\t" + k + " 0\n" }, refuse: true, want: "tls-auth"},
		{name: "tls-auth with a trailing note", mutate: func(c, k string) string { return c + "tls-auth " + k + " 0 # note\n" }, refuse: true, want: "tls-auth"},
		{name: "tls-crypt <path>", mutate: func(c, k string) string { return c + "tls-crypt " + k + "\n" }, refuse: true, want: "tls-crypt"},
		{name: "a <tls-auth> block", mutate: add("<tls-auth>\nAA\n</tls-auth>\n"), refuse: true, want: "rule 4"},
		{name: "--<tls-auth> block", mutate: add("--<tls-auth>\nAA\n</tls-auth>\n"), refuse: true, want: "rule 4"},
		{name: "a <tls-auth> block closed by </tls-auth>x", mutate: add("<tls-auth>\nAA\n</tls-auth>x\n"), refuse: true, want: "rule 4"},
		{name: "a <ca> block closed by </ca>x, then tls-auth", mutate: func(c, k string) string { return c + "<ca>\nAA\n</ca>x\ntls-auth " + k + " 0\n" }, refuse: true, want: "rule 4"},
		{name: "a whole <ca> block and no tls-auth", mutate: add("<ca>\nAA\n</ca>\n"), refuse: true, want: "rule 4"},
		{name: "config <file>", mutate: add("config /etc/openvpn/more.conf\n"), refuse: true, want: "rule 6"},
		{name: "--config <file>", mutate: add("--config /etc/openvpn/more.conf\n"), refuse: true, want: "rule 6"},
		{name: "a second auth SHA1", mutate: add("auth SHA1\n"), refuse: true, want: "exactly one auth"},
		{name: "auth SHA1 in place of the auth line", mutate: replaceAuth("auth SHA1\n"), refuse: true, want: "auth"},
		{name: "auth \"SHA256\" in place of the auth line", mutate: replaceAuth("auth \"SHA256\"\n"), refuse: true, want: "rule 7"},
		{name: "auth SHA256 with a second word", mutate: replaceAuth("auth SHA256 extra\n"), refuse: true, want: "exactly one argument"},
		{name: "no auth line", mutate: replaceAuth(""), refuse: true, want: "exactly one auth"},
		{name: "auth with no argument", mutate: replaceAuth("auth\n"), refuse: true, want: "exactly one argument"},
		{name: "auth none", mutate: replaceAuth("auth none\n"), refuse: true, want: "SHA256, SHA384 or SHA512"},
		{name: "two tls-crypt-v2 lines", mutate: func(c, k string) string { return c + "tls-crypt-v2 " + k + "\n" }, refuse: true, want: "exactly one tls-crypt-v2"},
		{name: "no tls-crypt-v2 line", mutate: func(c, k string) string { return strings.Replace(c, "tls-crypt-v2 "+k+"\n", "", 1) }, refuse: true, want: "exactly one tls-crypt-v2"},
		{name: "tls-crypt-v2 with two arguments", mutate: func(c, k string) string {
			return strings.Replace(c, "tls-crypt-v2 "+k+"\n", "tls-crypt-v2 "+k+" force-cookie\n", 1)
		}, refuse: true, want: "exactly one argument"},
		{name: "tls-crypt-v2 names a file that does not exist", mutate: func(c, k string) string {
			return strings.Replace(c, "tls-crypt-v2 "+k+"\n", "tls-crypt-v2 "+k+".gone\n", 1)
		}, refuse: true, want: "not a regular, non-empty file"},
		{name: "tls-crypt-v2 with the path quoted", mutate: func(c, k string) string {
			return strings.Replace(c, "tls-crypt-v2 "+k+"\n", "tls-crypt-v2 \""+k+"\"\n", 1)
		}, refuse: true, want: "rule 7"},
		// ---- refused: the other measured spellings of GATE-SPELLINGS.md ----
		{name: "\"tls-auth\" in double quotes", mutate: func(c, k string) string { return c + "\"tls-auth\" " + k + " 0\n" }, refuse: true, want: "rule 4"},
		{name: "'tls-auth' in single quotes", mutate: func(c, k string) string { return c + "'tls-auth' " + k + " 0\n" }, refuse: true, want: "rule 4"},
		{name: "\"--tls-auth\" quoted with dashes", mutate: func(c, k string) string { return c + "\"--tls-auth\" " + k + " 0\n" }, refuse: true, want: "rule 4"},
		{name: "a backslash inside the name", mutate: func(c, k string) string { return c + "tls\\-auth " + k + " 0\n" }, refuse: true, want: "rule 4"},
		{name: "a form feed before tls-auth", mutate: func(c, k string) string { return c + "\ftls-auth " + k + " 0\n" }, refuse: true, want: "rule 1"},
		{name: "a vertical tab before tls-auth", mutate: func(c, k string) string { return c + "\vtls-auth " + k + " 0\n" }, refuse: true, want: "rule 1"},
		{name: "a byte order mark before tls-auth as line 1", mutate: func(c, k string) string { return "\xef\xbb\xbftls-auth " + k + " 0\n" + c }, refuse: true, want: "line 1 holds the byte 0xef"},
		{name: "tls-au, a carriage return, th", mutate: func(c, k string) string { return c + "tls-au\rth " + k + " 0\n" }, refuse: true, want: "rule 1"},
		{name: "a carriage return directly before tls-auth", mutate: func(c, k string) string { return c + "\rtls-auth " + k + " 0\n" }, refuse: true, want: "rule 1"},
		{name: "the shipped file in CRLF and a tls-auth line", mutate: func(c, k string) string { return crlf(c) + "tls-auth " + k + " 0\r\n" }, refuse: true, want: "tls-auth"},
		{name: "setenv opt tls-auth", mutate: func(c, k string) string { return c + "setenv opt tls-auth " + k + " 0\n" }, refuse: true, want: "setenv opt"},
		{name: "setenv \"opt\" tls-auth", mutate: func(c, k string) string { return c + "setenv \"opt\" tls-auth " + k + " 0\n" }, refuse: true, want: "rule 7"},
		{name: "setenv 'opt' tls-auth", mutate: func(c, k string) string { return c + "setenv 'opt' tls-auth " + k + " 0\n" }, refuse: true, want: "rule 7"},
		{name: "a harmless setenv with a quote", mutate: add("setenv FOO \"bar\"\n"), refuse: true, want: "rule 7"},
		// ---- refused: a reading rule with no option behind it ----
		{name: "the shipped file with a byte order mark and nothing else", mutate: func(c, k string) string { return "\xef\xbb\xbf" + c }, refuse: true, want: "line 1 holds the byte 0xef"},
		{name: "a non-ASCII character in a comment", mutate: add("# caf\xc3\xa9\n"), refuse: true, want: "rule 1"},
		{name: "a NUL byte", mutate: add("#a\x00b\n"), refuse: true, want: "rule 1"},
		{name: "a carriage return in the middle of a comment", mutate: add("# a\rb\n"), refuse: true, want: "rule 1"},
		{name: "a carriage return at the very end with no newline", mutate: func(c, k string) string { return c + "# x\r" }, refuse: true, want: "rule 1"},
		{name: "two carriage returns before a newline", mutate: add("# x\r\r\n"), refuse: true, want: "rule 1"},
		{name: "a DEL byte", mutate: add("# x\x7f\n"), refuse: true, want: "rule 1"},
		// ---- refused: the length ----
		{name: "a comment of 300 bytes with tls-auth after byte 257", mutate: func(c, k string) string { return c + "#" + strings.Repeat("x", 255) + " tls-auth " + k + "\n" }, refuse: true, want: "rule 2"},
		{name: "a line of 255 bytes plus its newline (256)", mutate: add("#" + strings.Repeat("x", 254) + "\n"), refuse: true, want: "rule 2"},
		{name: "a CRLF line one byte shorter: 255 with the CRLF is the limit, 256 is refused", mutate: func(c, k string) string { return crlf(c) + "#" + strings.Repeat("x", 253) + "\r\n" }, refuse: true, want: "rule 2"},
		{name: "tls-auth as the last line with no newline", mutate: func(c, k string) string { return c + "tls-auth " + k + " 0" }, refuse: true, want: "tls-auth"},
		{name: "a last line of 256 bytes with no newline", mutate: func(c, k string) string { return c + "#" + strings.Repeat("x", 255) }, refuse: true, want: "rule 2"},
	}
}

func TestTcv2Gate(t *testing.T) {
	needBash(t)
	for _, withPasswd := range []bool{false, true} {
		for _, c := range gateCases() {
			c := c
			t.Run(fmt.Sprintf("passwd=%v/%s", withPasswd, c.name), func(t *testing.T) {
				dir := t.TempDir()
				key := filepath.Join(dir, "tls-crypt-v2-server.key")
				tcvWrite(t, key, tcvKeyText(), 0o600)
				conf := filepath.Join(dir, "openvpn.conf")
				tcvWrite(t, conf, c.mutate(tcvConf(t, key, withPasswd), key), 0o644)
				r := tcvRun(t, `tcv2_gate "$CONF"; rc=$?; echo "key=$TCV2_GATE_KEY auth=$TCV2_GATE_AUTH"; exit $rc`, "CONF="+conf)
				if c.refuse {
					if r.rc == 0 {
						t.Fatalf("the gate let the file through")
					}
					if !strings.Contains(r.stderr, "ERROR") || !strings.Contains(r.stderr, c.want) {
						t.Errorf("the ERROR line does not hold %q:\n%s", c.want, r.stderr)
					}
					if strings.Count(strings.TrimSpace(r.stderr), "\n") != 0 {
						t.Errorf("one ERROR line expected:\n%s", r.stderr)
					}
					if !strings.Contains(r.stdout, "key= auth=\n") {
						t.Errorf("a refused file left a key or a digest set: %q", r.stdout)
					}
					return
				}
				if r.rc != 0 {
					t.Fatalf("the gate refused a file the daemon takes: %s", r.stderr)
				}
				if want := "key=" + key + " auth=" + c.auth + "\n"; r.stdout != want {
					t.Errorf("got %q, want %q", r.stdout, want)
				}
			})
		}
	}
}

func TestTcv2Gate_TheErrorNamesTheLineAndTheByteOfAByteOrderMark(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	tcvWrite(t, key, tcvKeyText(), 0o600)
	conf := filepath.Join(dir, "c")
	tcvWrite(t, conf, "\xef\xbb\xbf"+tcvConf(t, key, false), 0o644)
	r := tcvRun(t, `tcv2_gate "$CONF"`, "CONF="+conf)
	if r.rc == 0 || !strings.Contains(r.stderr, "line 1 holds the byte 0xef") {
		t.Errorf("rc %d: %s", r.rc, r.stderr)
	}
	// and a byte on line 9
	tcvWrite(t, conf, "a\nb\nc\nd\ne\nf\ng\nh\n# x\x0cy\n", 0o644)
	r = tcvRun(t, `tcv2_gate "$CONF"`, "CONF="+conf)
	if !strings.Contains(r.stderr, "line 9 holds the byte 0x0c") {
		t.Errorf("%s", r.stderr)
	}
}

func TestTcv2Gate_AKeyFileThatIsNotAServerKeyIsRefused(t *testing.T) {
	for name, content := range map[string]string{
		"empty":                "",
		"a ta.key":             "-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n",
		"a client key":         "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAA\n-----END OpenVPN tls-crypt-v2 client key-----\n",
		"the header on line 2": "\n" + tcvKeyText(),
	} {
		dir := t.TempDir()
		key := filepath.Join(dir, "k")
		tcvWrite(t, key, content, 0o600)
		conf := filepath.Join(dir, "c")
		tcvWrite(t, conf, tcvConf(t, key, false), 0o644)
		r := tcvRun(t, `tcv2_gate "$CONF"`, "CONF="+conf)
		if r.rc == 0 || !strings.Contains(r.stderr, "first line is") {
			t.Errorf("%s: rc %d, %s", name, r.rc, r.stderr)
		}
	}
}

func TestTcv2Gate_AFileThatCannotBeReadIsRefused(t *testing.T) {
	if r := tcvRun(t, `tcv2_gate /nonexistent/openvpn.conf`); r.rc == 0 {
		t.Errorf("a missing file passed")
	}
	if r := tcvRun(t, `tcv2_gate "$D"`, "D="+t.TempDir()); r.rc == 0 {
		t.Errorf("a directory passed")
	}
}

// ---- the record ----

func tcvReadRecord(t *testing.T, state string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(state, "control", "handshake-wrap"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("\r")) {
		t.Errorf("the record holds a carriage return: %q", b)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 5 {
		t.Errorf("the record has %d lines, want 5:\n%s", len(lines), b)
	}
	m := map[string]string{}
	var order []string
	for _, l := range lines {
		k, v, _ := strings.Cut(l, "=")
		m[k] = v
		order = append(order, k)
	}
	if strings.Join(order, ",") != "wrap,tls_auth,auth,server_key_sha256,boot" {
		t.Errorf("the lines are in the order %v", order)
	}
	return m
}

func TestTcv2WriteRecord_FiveLinesWithTheHashOfTheKeyAndTheBootId(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	acl := filepath.Join(dir, "acl")
	tcvWrite(t, filepath.Join(state, "control", "keep"), "x", 0o600)
	key := filepath.Join(dir, "k")
	tcvWrite(t, key, tcvKeyText(), 0o600)
	boot := "0123456789abcdef0123456789abcdef"
	tcvWrite(t, filepath.Join(acl, "boot"), boot+"\n", 0o644)
	r := tcvRun(t, `tcv2_write_record "$KEY" SHA256`, "KEY="+key, "OVPN_STATE_DIR="+state, "OVPN_ACL_DIR="+acl)
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	m := tcvReadRecord(t, state)
	if m["wrap"] != "tls-crypt-v2" || m["tls_auth"] != "absent" || m["auth"] != "SHA256" || m["server_key_sha256"] != tcvSha(t, key) || m["boot"] != boot {
		t.Errorf("record: %v", m)
	}
	if ents, _ := os.ReadDir(filepath.Join(state, "control")); len(ents) != 2 {
		t.Errorf("a temporary file is left in the directory: %v", ents)
	}
	// no boot id: the VPN is not stopped, the record names no start and the script says so
	if err := os.Remove(filepath.Join(acl, "boot")); err != nil {
		t.Fatal(err)
	}
	r = tcvRun(t, `tcv2_write_record "$KEY" SHA256`, "KEY="+key, "OVPN_STATE_DIR="+state, "OVPN_ACL_DIR="+acl)
	if r.rc != 0 || !strings.Contains(r.stderr, "no boot id") {
		t.Errorf("rc %d, stderr %q", r.rc, r.stderr)
	}
	if m := tcvReadRecord(t, state); m["boot"] != "" {
		t.Errorf("boot = %q", m["boot"])
	}
	// a record that cannot be written stops the start
	r = tcvRun(t, `tcv2_write_record "$KEY" SHA256`, "KEY="+key, "OVPN_STATE_DIR="+dir+"/no/such/dir", "OVPN_ACL_DIR="+acl)
	if r.rc == 0 {
		t.Errorf("an unwritable record directory was not an error")
	}
}

// a gate that refuses (or a wait) leaves no record, even when the state directory still holds the record of an earlier good start
func TestTcv2Gate_ARefusedStartLeavesNoRecordWhenTheStartRemovedItFirst(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	key := filepath.Join(dir, "k")
	tcvWrite(t, key, tcvKeyText(), 0o600)
	tcvWrite(t, filepath.Join(state, "control", "handshake-wrap"), "wrap=tls-crypt-v2\ntls_auth=absent\nauth=SHA256\nserver_key_sha256=00\nboot=aa\n", 0o644)
	conf := filepath.Join(dir, "c")
	tcvWrite(t, conf, tcvConf(t, key, false)+"tls-auth "+key+" 0\n", 0o644)
	// configure.sh's order: remove, then (later) gate, then write only when the gate passed
	r := tcvRun(t, `tcv2_remove_record && tcv2_gate "$CONF" && tcv2_write_record "$TCV2_GATE_KEY" "$TCV2_GATE_AUTH"`, "CONF="+conf, "OVPN_STATE_DIR="+state)
	if r.rc == 0 {
		t.Fatalf("the gate let tls-auth through")
	}
	if _, err := os.Stat(filepath.Join(state, "control", "handshake-wrap")); err == nil {
		t.Errorf("a record is left after a refused start")
	}
}

// the CRLF file passes the gate and its record names SHA256 with no carriage return (P4(c))
func TestTcv2Gate_TheCRLFFileGivesARecordWithNoCarriageReturn(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	acl := filepath.Join(dir, "acl")
	tcvWrite(t, filepath.Join(state, "control", "keep"), "x", 0o600)
	tcvWrite(t, filepath.Join(acl, "boot"), "0123456789abcdef0123456789abcdef\n", 0o644)
	key := filepath.Join(dir, "k")
	tcvWrite(t, key, tcvKeyText(), 0o600)
	conf := filepath.Join(dir, "c")
	tcvWrite(t, conf, crlf(tcvConf(t, key, true)), 0o644)
	r := tcvRun(t, `tcv2_gate "$CONF" && tcv2_write_record "$TCV2_GATE_KEY" "$TCV2_GATE_AUTH"`, "CONF="+conf, "OVPN_STATE_DIR="+state, "OVPN_ACL_DIR="+acl)
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if m := tcvReadRecord(t, state); m["auth"] != "SHA256" {
		t.Errorf("record %v", m)
	}
}

// ---- the files themselves ----

func TestShippedOpenvpnConf_HasTheWrapAndNoTlsAuth(t *testing.T) {
	conf := readSetup(t, "openvpn.conf")
	count := func(name string) int {
		n := 0
		for _, l := range strings.Split(conf, "\n") {
			f := strings.Fields(l)
			if len(f) > 0 && f[0] == name {
				n++
			}
		}
		return n
	}
	if count("tls-auth") != 0 || count("key-direction") != 0 || count("tls-crypt") != 0 || count("tls-crypt-v2") != 1 || count("auth") != 1 {
		t.Errorf("tls-auth %d, key-direction %d, tls-crypt %d, tls-crypt-v2 %d, auth %d: want 0, 0, 0, 1, 1", count("tls-auth"), count("key-direction"), count("tls-crypt"), count("tls-crypt-v2"), count("auth"))
	}
	if !strings.Contains(conf, "\ntls-crypt-v2 /etc/openvpn/easyrsa/pki/tls-crypt-v2-server.key\n") || !strings.Contains(conf, "\nauth SHA256\n") {
		t.Errorf("the lines of section 1.1 are not there")
	}
	if strings.Contains(conf, "tls-groups") {
		t.Errorf("a tls-groups line: post-quantum is not enforced in v0.5.0 (D17)")
	}
}

func TestConfigureSh_MakesNoTaKeyAndKeepsTheGateFree(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	for _, l := range strings.Split(conf, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if strings.Contains(l, "ta.key") || strings.Contains(l, "genkey secret") || strings.Contains(l, "--genkey tls-auth") {
			t.Errorf("configure.sh still makes or names ta.key: %s", l)
		}
	}
	if !strings.Contains(conf, `tcv2_create "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key"`) {
		t.Errorf("a fresh master must make the server key with the PKI")
	}
}

func TestDockerfileOpenvpn_ChecksTheInitCommandIsInTheImage(t *testing.T) {
	b, err := os.ReadFile("Dockerfile.openvpn")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "test -x /etc/openvpn/setup/tls-crypt-v2-init.sh") {
		t.Errorf("Dockerfile.openvpn does not check the init command")
	}
	fi, err := os.Stat("setup/tls-crypt-v2-init.sh")
	if err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("setup/tls-crypt-v2-init.sh must exist and be executable: %v", err)
	}
}
