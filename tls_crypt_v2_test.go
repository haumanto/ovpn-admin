package main

// SPEC.md of v0.5.0, sections 1.1, 1.2, 1.3 and the record of 9: the server key, the init command, the slave's wait, the start gate and the
// record. The real shell code is run: setup/tls-crypt-v2.sh is sourced (or setup/tls-crypt-v2-init.sh is executed) with a real bash, an
// openvpn stub that only writes a key file, and files in a temp directory. Nothing here needs the openvpn binary, a container or the network.
// TCV2_LIB names another copy of the library: the mutation checks of the builder's notes run these same tests against a library with one rule
// removed, to show that each rule has a test that can fail.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	tcvHeader = "-----BEGIN OpenVPN tls-crypt-v2 server key-----"
	tcvFooter = "-----END OpenVPN tls-crypt-v2 server key-----"
)

// tcvBodyLines are the three body lines of a real server key (measured with openvpn 2.6 and 2.7: 128 bytes, 172 characters, 64+64+44).
func tcvBodyLines() []string {
	raw := make([]byte, 128)
	for i := range raw {
		raw[i] = byte(i)
	}
	b := base64.StdEncoding.EncodeToString(raw)
	return []string{b[:64], b[64:128], b[128:]}
}

// tcvKeyBody is those lines, each with its line end
var tcvKeyBody = strings.Join(tcvBodyLines(), "\n") + "\n"

// tcvKeyWith is a key with the given body lines and the header and END line of a real one
func tcvKeyWith(body ...string) string {
	return tcvHeader + "\n" + strings.Join(append(body, ""), "\n") + tcvFooter + "\n"
}

// tcvDigestLine is the content of KEY.sha256 for text, as sha256sum prints it for a file of the name given
func tcvDigestLine(text, name string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

// tcvWriteKey writes text as a key and, beside it, its digest file the way tcv2_create does
func tcvWriteKey(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	tcvWrite(t, path, text, mode)
	tcvWrite(t, path+".sha256", tcvDigestLine(text, filepath.Base(path)), 0o644)
}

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

// tcvShim writes an openvpn stub into <dir>/bin and returns that directory for PATH. SHIM_MODE: "" good key (header, 3 body lines, END line),
// fail, wrongheader, empty, trunc (header and one body line), garbage (a body line that is not base64), short (a body of 2 lines, END line kept).
func tcvShim(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	src := `#!/bin/sh
[ "$1" = "--genkey" ] && [ "$2" = "tls-crypt-v2-server" ] && [ -n "$3" ] || { echo "stub: unexpected arguments: $*" >&2; exit 2; }
case "$SHIM_MODE" in
  fail) echo "stub: boom" >&2; exit 1 ;;
  wrongheader) printf -- '-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n' >"$3"; exit 0 ;;
  empty) : >"$3"; exit 0 ;;
  trunc) printf '%s\n' '` + tcvHeader + `' '` + tcvBodyLines()[0] + `' >"$3"; exit 0 ;;
  garbage) printf '%s\n' '` + tcvHeader + `' '` + tcvBodyLines()[0] + `' 'not base64 !!' '` + tcvBodyLines()[2] + `' '` + tcvFooter + `' >"$3"; exit 0 ;;
  short) printf '%s\n' '` + tcvHeader + `' '` + tcvBodyLines()[0] + `' '` + tcvBodyLines()[2] + `' '` + tcvFooter + `' >"$3"; exit 0 ;;
esac
printf '%s\n' '` + tcvHeader + `' '` + tcvBodyLines()[0] + `' '` + tcvBodyLines()[1] + `' '` + tcvBodyLines()[2] + `' '` + tcvFooter + `' >"$3"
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
	for _, left := range []string{key + ".new", key + ".sha256.new"} {
		if _, err := os.Stat(left); err == nil {
			t.Errorf("%s is left behind", left)
		}
	}
	// F1 layer 2: the digest file of the key that was made, from the same bytes, "<sha256>  <file name>"
	side, err := os.ReadFile(key + ".sha256")
	if err != nil {
		t.Fatalf("no digest file after creation: %v", err)
	}
	if want := tcvDigestLine(string(b), "tls-crypt-v2-server.key"); string(side) != want {
		t.Errorf("the digest file is %q, want %q", side, want)
	}
	if r := tcvRun(t, `tcv2_key_ok "$KEY"`, "KEY="+key); r.rc != 0 {
		t.Errorf("the key that tcv2_create made fails tcv2_key_ok: %s", r.stderr)
	}
}

func TestTcv2Create_FailureLeavesNoKeyAndNoHalfKey(t *testing.T) {
	for _, mode := range []string{"fail", "wrongheader", "empty", "trunc", "garbage", "short"} {
		dir := t.TempDir()
		bin := tcvShim(t, dir)
		key := filepath.Join(dir, "tls-crypt-v2-server.key")
		r := tcvRun(t, `tcv2_create "$KEY"`, "PATH="+bin+":"+os.Getenv("PATH"), "KEY="+key, "SHIM_MODE="+mode)
		if r.rc == 0 {
			t.Errorf("%s: tcv2_create reported success", mode)
		}
		for _, p := range []string{key, key + ".new", key + ".sha256", key + ".sha256.new"} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%s: %s exists after a failed creation", mode, p)
			}
		}
	}
}

// ---- F1: the key check reads the whole key (tcv2_key_ok) ----

// tcvDamage is one way a server key can be wrong. Every one must be refused at every place that decides about the key. The first five are
// the five damaged keys of the card; the others are the cases around them.
type tcvDamage struct {
	name     string
	text     string // the key file
	digestOf string // the text whose digest is recorded beside it; "" = text itself
	noDigest bool   // no digest file at all
	symlink  bool   // the path is a link to a good key (with its digest)
	layer    string // the layer that must refuse it
	why      string // part of the reason
}

func tcvDamages() []tcvDamage {
	b := tcvBodyLines()
	good := tcvKeyText()
	swap := byte('A')
	if b[1][0] == 'A' {
		swap = 'B'
	}
	garbledBody := swap // one character of line 3 changed to another base64 character: same alphabet, same length
	garbled := tcvKeyWith(b[0], string(garbledBody)+b[1][1:], b[2])
	return []tcvDamage{
		{name: "truncated", text: tcvHeader + "\n" + b[0] + "\n", layer: "1", why: "lines"},
		{name: "emptied", text: tcvHeader + "\n" + tcvFooter + "\n", layer: "1", why: "not base64"},
		{name: "text after END", text: good + "junk\n", layer: "1", why: "more than 5 lines"},
		{name: "one body line gone, END kept", text: tcvKeyWith(b[0], b[2]), layer: "1", why: "line 4 that is not base64"},
		{name: "garbled, same length, still base64", text: garbled, digestOf: good, layer: "2", why: "does not match its recorded digest"},
		{name: "no digest file", text: good, noDigest: true, layer: "2", why: "no recorded digest"},
		{name: "digest of another key", text: good, digestOf: tcvKeyWith(b[1], b[0], b[2]), layer: "2", why: "does not match its recorded digest"},
		{name: "symbolic link", symlink: true, layer: "1", why: "symbolic link"},
		{name: "a NUL byte in the body", text: tcvKeyWith(b[0], b[1][:5]+"\x00"+b[1][6:], b[2]), layer: "1", why: "NUL"},
		{name: "no line end at the end", text: strings.TrimSuffix(good, "\n"), layer: "1", why: "line end"},
		{name: "carriage returns", text: strings.ReplaceAll(good, "\n", "\r\n"), layer: "1", why: "does not start with the line"},
		{name: "body of 3 lines, one short", text: tcvKeyWith(b[0], b[1], b[2][:40]), layer: "1", why: "characters"},
		{name: "a body that is not base64", text: tcvKeyWith(b[0], b[1], strings.Repeat("!", 44)), layer: "1", why: "not base64"},
		{name: "a padding character inside the body", text: tcvKeyWith(b[0], b[1][:10]+"="+b[1][11:], b[2]), layer: "1", why: "does not decode to 128 bytes"},
		{name: "ta.key", text: "-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n", layer: "1", why: "does not start with the line"},
		{name: "empty", text: "", layer: "1", why: "empty"},
	}
}

// place makes the key (or what stands for it) at path, with the digest file the case asks for
func (d tcvDamage) place(t *testing.T, path string) {
	t.Helper()
	name := filepath.Base(path)
	if d.symlink {
		real := path + ".real"
		tcvWriteKey(t, real, tcvKeyText(), 0o600)
		tcvWrite(t, path+".sha256", tcvDigestLine(tcvKeyText(), name), 0o644)
		if err := os.Symlink(real, path); err != nil {
			t.Fatal(err)
		}
		return
	}
	tcvWrite(t, path, d.text, 0o600)
	if d.noDigest {
		return
	}
	of := d.digestOf
	if of == "" {
		of = d.text
	}
	tcvWrite(t, path+".sha256", tcvDigestLine(of, name), 0o644)
}

func TestTcv2KeyOk_TheGoodKeyPassesAndEveryDamagedKeyIsRefused(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "good", "tls-crypt-v2-server.key")
	tcvWriteKey(t, key, tcvKeyText(), 0o600)
	if r := tcvRun(t, `tcv2_key_ok "$K"`, "K="+key); r.rc != 0 {
		t.Fatalf("the good key was refused: %s", r.stderr)
	}
	// a key and its digest file with no mode bits to speak of still pass: the check does not look at modes (the gate's chmod and the self-test do)
	if r := tcvRun(t, `tcv2_key_ok "$K"`, "K="+filepath.Join(dir, "absent")); r.rc == 0 {
		t.Errorf("an absent key passed")
	}
	if r := tcvRun(t, `tcv2_key_ok "$K"`, "K="+dir); r.rc == 0 {
		t.Errorf("a directory passed")
	}
	for _, d := range tcvDamages() {
		p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
		d.place(t, p)
		r := tcvRun(t, `tcv2_key_ok "$K"; rc=$?; echo "layer=$TCV2_KEY_LAYER"; echo "why=$TCV2_KEY_WHY"; exit $rc`, "K="+p)
		if r.rc == 0 {
			t.Errorf("%s: the damaged key passed tcv2_key_ok", d.name)
			continue
		}
		if !strings.Contains(r.stdout, "layer="+d.layer+"\n") || !strings.Contains(r.stdout, d.why) {
			t.Errorf("%s: want layer %s and a reason with %q, got:\n%s", d.name, d.layer, d.why, r.stdout)
		}
		// the check never records a digest for a key that has none: a garbled key would vouch for itself
		if d.noDigest {
			if _, err := os.Stat(p + ".sha256"); err == nil {
				t.Errorf("%s: the check created the digest file", d.name)
			}
		}
	}
}

func TestTcv2KeyOk_ALackOfADigestNamesTheOneCommandThatRecordsIt(t *testing.T) {
	key := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
	tcvWrite(t, key, tcvKeyText(), 0o600)
	r := tcvRun(t, `tcv2_key_ok "$K"; echo "$TCV2_KEY_WHY"`, "K="+key)
	for _, want := range []string{"no recorded digest", "sha256sum tls-crypt-v2-server.key > tls-crypt-v2-server.key.sha256", "docker compose -p openvpn-master run --rm --no-deps --entrypoint /bin/sh openvpn"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the reason lacks %q:\n%s", want, r.stdout)
		}
	}
	// and that very command, run as the message says, records a digest that the check then accepts
	cmd := "cd " + filepath.Dir(key) + " && sha256sum tls-crypt-v2-server.key > tls-crypt-v2-server.key.sha256"
	if r := tcvRun(t, cmd+` && tcv2_key_ok "$K"`, "K="+key); r.rc != 0 {
		t.Errorf("the recorded key is refused: %s", r.stderr)
	}
}

// ---- F1: every place that decides about the key refuses every damaged key, and a refused start leaves no record ----

func TestTcv2DamagedKey_TheMastersStartRefusesIt(t *testing.T) {
	for _, d := range tcvDamages() {
		p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
		d.place(t, p)
		before, _ := os.ReadFile(p)
		r := tcvRun(t, `tcv2_master_key_block "$K"`, "K="+p)
		if r.rc == 0 {
			t.Errorf("%s: the master's block let it by", d.name)
			continue
		}
		if !strings.Contains(r.stderr, "ERROR") || !strings.Contains(r.stderr, "Stopping the container") || !strings.Contains(r.stderr, "not regenerated") {
			t.Errorf("%s: the message is not the refusal of a master: %q", d.name, r.stderr)
		}
		if after, _ := os.ReadFile(p); string(after) != string(before) {
			t.Errorf("%s: the block changed the key", d.name)
		}
	}
}

func TestTcv2DamagedKey_TheGateRefusesItAndNoRecordIsLeft(t *testing.T) {
	for _, d := range tcvDamages() {
		dir := t.TempDir()
		p := filepath.Join(dir, "tls-crypt-v2-server.key")
		d.place(t, p)
		conf := filepath.Join(dir, "openvpn.conf")
		tcvWrite(t, conf, tcvConf(t, p, false), 0o644)
		state := filepath.Join(dir, "state")
		rec := filepath.Join(state, "control", "handshake-wrap")
		tcvWrite(t, rec, "wrap=tls-crypt-v2\ntls_auth=absent\nauth=SHA256\nserver_key_sha256=00\nboot=aa\n", 0o644) // the record of an earlier start
		// the very sequence of configure.sh, in its order: the record of the earlier start goes, the gate decides, the record is written after it
		r := tcvRun(t, `tcv2_remove_record && tcv2_gate "$CONF" && tcv2_write_record "$TCV2_GATE_KEY" "$TCV2_GATE_AUTH"`, "CONF="+conf, "OVPN_STATE_DIR="+state)
		if r.rc == 0 {
			t.Errorf("%s: the gate let it by", d.name)
		}
		if !strings.Contains(r.stderr, "start gate") || !strings.Contains(r.stderr, d.why) {
			t.Errorf("%s: the gate's message lacks %q: %q", d.name, d.why, r.stderr)
		}
		if _, err := os.Stat(rec); err == nil {
			t.Errorf("%s: a start that stopped left a record", d.name)
		}
	}
}

func TestTcv2DamagedKey_TheInitCommandRefusesItAndChangesNothing(t *testing.T) {
	for _, d := range tcvDamages() {
		easy := filepath.Join(t.TempDir(), "easyrsa")
		tcvWrite(t, filepath.Join(easy, "pki", "issued", "server.crt"), "CRT", 0o644)
		key := filepath.Join(easy, "pki", "tls-crypt-v2-server.key")
		d.place(t, key)
		snapshot := func() string {
			var sb strings.Builder
			ents, _ := os.ReadDir(filepath.Dir(key))
			for _, e := range ents {
				fi, _ := os.Lstat(filepath.Join(filepath.Dir(key), e.Name()))
				b, _ := os.ReadFile(filepath.Join(filepath.Dir(key), e.Name()))
				sb.WriteString(e.Name() + "|" + fi.Mode().String() + "|" + string(b) + "\n")
			}
			return sb.String()
		}
		before := snapshot()
		r := tcvInit(t, easy, []string{"SHIM_MODE=fail"})
		if r.rc == 0 {
			t.Errorf("%s: the init command accepted it (rc 0): %s", d.name, r.stdout)
			continue
		}
		if !strings.Contains(r.stderr, "Nothing was changed") {
			t.Errorf("%s: %q", d.name, r.stderr)
		}
		if snapshot() != before {
			t.Errorf("%s: the init command changed the files", d.name)
		}
	}
}

func TestTcv2SlaveWaitKey_KeepsWaitingAtEveryDamagedKey(t *testing.T) {
	for _, d := range tcvDamages() {
		dir := t.TempDir()
		key := filepath.Join(dir, "tls-crypt-v2-server.key")
		d.place(t, key)
		counter := filepath.Join(dir, "sleeps")
		// the stub sleep ends the whole run with rc 99 at the 40th look: a wait that gave up, or returned, would show a different rc
		script := `
tcv2_sleep() {
  n=$(( $(cat "$COUNTER" 2>/dev/null || echo 0) + 1 )); echo $n >"$COUNTER"
  if [ $n -eq 40 ]; then exit 99; fi
}
tcv2_slave_wait_key "$KEY"
echo "RETURNED"
`
		r := tcvRun(t, script, "KEY="+key, "COUNTER="+counter)
		if r.rc != 99 || strings.Contains(r.stdout, "RETURNED") {
			t.Errorf("%s: the wait returned or exited on a damaged key (rc %d):\n%s", d.name, r.rc, r.stdout)
		}
		if !strings.Contains(r.stdout, "waiting for pki/tls-crypt-v2-server.key from the master") {
			t.Errorf("%s: no wait line:\n%s", d.name, r.stdout)
		}
	}
}

func TestTcv2SlaveWaitKey_ADigestThatArrivesAfterTheKeyEndsTheWait(t *testing.T) {
	// the sync writes the key, and the digest file after it: between the two the wait keeps waiting, and it ends at the digest, not before
	dir := t.TempDir()
	key := filepath.Join(dir, "tls-crypt-v2-server.key")
	counter := filepath.Join(dir, "sleeps")
	tcvWrite(t, filepath.Join(dir, "good", "key"), tcvKeyText(), 0o600)
	script := `
tcv2_sleep() {
  n=$(( $(cat "$COUNTER" 2>/dev/null || echo 0) + 1 )); echo $n >"$COUNTER"
  if [ $n -eq 2 ]; then cp "$GOOD" "$KEY"; fi
  if [ $n -eq 14 ]; then printf '%s  %s\n' "$SHA" tls-crypt-v2-server.key >"$KEY.sha256"; fi
}
tcv2_slave_wait_key "$KEY"
echo "returned after $(cat "$COUNTER") sleeps"
`
	sum := sha256.Sum256([]byte(tcvKeyText()))
	r := tcvRun(t, script, "KEY="+key, "COUNTER="+counter, "GOOD="+filepath.Join(dir, "good", "key"), "SHA="+hex.EncodeToString(sum[:]))
	if r.rc != 0 || !strings.Contains(r.stdout, "returned after 14 sleeps") {
		t.Errorf("rc %d:\n%s", r.rc, r.stdout)
	}
	if !strings.Contains(r.stdout, "digest file") {
		t.Errorf("the wait did not say that the digest is what it waits for:\n%s", r.stdout)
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
	tcvWriteKey(t, key, tcvKeyText(), 0o600)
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
	// the stub sleep records its argument and brings the key at the 30th look and its digest file at the 31st (a whole key; before it a half
	// one, as a copy in flight leaves it)
	tcvWrite(t, filepath.Join(dir, "good", "key"), tcvKeyText(), 0o600)
	sum := sha256.Sum256([]byte(tcvKeyText()))
	script := `
tcv2_sleep() {
  n=$(( $(cat "$COUNTER" 2>/dev/null || echo 0) + 1 )); echo $n >"$COUNTER"
  echo "sleep $1" >>"$COUNTER.log"
  if [ $n -eq 10 ]; then printf '%s\n' "` + tcvHeader + `" "AAAA" >"$KEY"; fi
  if [ $n -eq 30 ]; then cp "$GOOD" "$KEY"; fi
  if [ $n -eq 31 ]; then printf '%s  %s\n' "$SHA" tls-crypt-v2-server.key >"$KEY.sha256"; fi
}
tcv2_slave_wait_key "$KEY"
echo "returned after $(cat "$COUNTER") sleeps"
`
	r := tcvRun(t, script, "KEY="+key, "COUNTER="+counter, "GOOD="+filepath.Join(dir, "good", "key"), "SHA="+hex.EncodeToString(sum[:]))
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if !strings.Contains(r.stdout, "returned after 31 sleeps") {
		t.Errorf("it must go on only when the key is whole and its digest file is there, not at the half key of look 10 and not at the key of look 30:\n%s", r.stdout)
	}
	// 30 looks of 5 seconds = 150 s: the line at the first look, then every 12th (once a minute): looks 1, 13, 25
	line := "slave: waiting for pki/tls-crypt-v2-server.key from the master (the master is older than v0.5.0, or no sync has brought the key yet); the VPN port stays closed until it arrives"
	if n := strings.Count(r.stdout, line); n != 3 {
		t.Errorf("the wait line was printed %d times in 150 seconds, want 3 (once a minute):\n%s", n, r.stdout)
	}
	if b, _ := os.ReadFile(counter + ".log"); strings.Count(string(b), "sleep 5\n") != 31 || strings.Contains(strings.ReplaceAll(string(b), "sleep 5\n", ""), "sleep") {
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
		}, refuse: true, want: "is not a regular file"},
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
				tcvWriteKey(t, key, tcvKeyText(), 0o600)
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
	tcvWriteKey(t, key, tcvKeyText(), 0o600)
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
		tcvWriteKey(t, key, content, 0o600)
		conf := filepath.Join(dir, "c")
		tcvWrite(t, conf, tcvConf(t, key, false), 0o644)
		r := tcvRun(t, `tcv2_gate "$CONF"`, "CONF="+conf)
		if r.rc == 0 || !strings.Contains(r.stderr, "start gate: the tls-crypt-v2 path "+key) {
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
	tcvWriteKey(t, key, tcvKeyText(), 0o600)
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
	tcvWriteKey(t, key, tcvKeyText(), 0o600)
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
	tcvWriteKey(t, key, tcvKeyText(), 0o600)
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
