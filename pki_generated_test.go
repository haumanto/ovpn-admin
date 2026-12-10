package main

// v0.6.0, the second build card: the three generated files (SPEC.md 3.1, D6) and the start check on an install with one authority.
//
// setup/pki-generated.sh is run for real (bash, the same text configure.sh sources), over a PKI made here with the openssl tool the way
// easy-rsa makes it (a self-signed CA, "openssl ca -gencrl" with easy-rsa's own crl_ext line). What it writes is then handed to the real
// start check of configure.sh, through the harness of crl_start_gate_test.go (runGate: the text between tcv2_chmod_keys and "# Select
// iptables backend.", run in bash; REACHED is the start going on). V060GATE_SRC names another tree for both scripts: the text before this
// card (the rows red) or a mutated copy (the mutation proof).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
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

const oneCAPKIScript = `set -eu
cd "$1"
cat > req.cnf <<'EOF'
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = placeholder
[ v3_ca ]
basicConstraints = CA:true
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer:always
keyUsage = cRLSign, keyCertSign
EOF
export OPENSSL_CONF="$PWD/req.cnf"
q() { "$@" >/dev/null 2>&1 || { echo "FAILED: $*" >&2; "$@"; exit 1; }; }
# the CA of an install with one authority, as easy-rsa's build-ca makes it (x509-types/ca), and another CA with the same name
q openssl req -x509 -config req.cnf -newkey rsa:2048 -nodes -keyout ca.key -subj /CN=ca -days 3650 -set_serial 0x0a -extensions v3_ca -out ca.crt
q openssl req -x509 -config req.cnf -newkey rsa:2048 -nodes -keyout other.key -subj /CN=ca -days 3650 -set_serial 0x0b -extensions v3_ca -out other.crt
leaf() { # name eku serial
  q openssl req -new -config req.cnf -newkey rsa:2048 -nodes -keyout "$1.key" -subj "/CN=$1" -out "$1.csr"
  printf 'basicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer:always\nextendedKeyUsage=%s\nkeyUsage=digitalSignature,keyEncipherment\n' "$2" > "$1.ext"
  q openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -set_serial "$3" -days 825 -extfile "$1.ext" -out "$1.crt"
}
leaf server serverAuth 0x5555
leaf bob clientAuth 0x6666
mkdb() { # dir cert key
  mkdir -p "$1"; : > "$1/index.txt"; echo 01 > "$1/crlnumber"
  printf '[ ca ]\ndefault_ca = c\n[ c ]\ndatabase = %s\ncrlnumber = %s\ncertificate = %s\nprivate_key = %s\ndefault_md = sha256\ndefault_crl_days = 180\ncrl_extensions = crl_ext\n[ crl_ext ]\nauthorityKeyIdentifier = keyid:always,issuer:always\n' \
    "$PWD/$1/index.txt" "$PWD/$1/crlnumber" "$PWD/$2" "$PWD/$3" > "$1/ca.cnf"
}
mkdb db ca.crt ca.key
q openssl ca -config db/ca.cnf -gencrl -out crl-empty.pem
q openssl ca -config db/ca.cnf -gencrl -out crl-expired.pem -crl_lastupdate 20200101000000Z -crl_nextupdate 20200201000000Z
q openssl ca -config db/ca.cnf -revoke bob.crt
q openssl ca -config db/ca.cnf -gencrl -out crl-bob.pem
mkdb db-other other.crt other.key
q openssl ca -config db-other/ca.cnf -gencrl -out crl-other.pem
rm -f -- *.key *.csr
`

var (
	oneCAOnce sync.Once
	oneCADir  string
	oneCAErr  error
)

func oneCAPKI(t *testing.T) string {
	t.Helper()
	gatePKI(t) // the tool checks of the gate harness (openssl, bash)
	oneCAOnce.Do(func() {
		dir, err := os.MkdirTemp("", "v060gen-pki-")
		if err != nil {
			oneCAErr = err
			return
		}
		out, err := exec.Command("bash", "-c", oneCAPKIScript, "gen", dir).CombinedOutput()
		if err != nil {
			oneCAErr = fmt.Errorf("making the PKI: %v\n%s", err, out)
			return
		}
		oneCADir = dir
	})
	if oneCAErr != nil {
		t.Fatal(oneCAErr)
	}
	return oneCADir
}

func oneCARead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(oneCAPKI(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// v051PKI is pki/ of an install as v0.5.1 leaves it: ca.crt, crl.pem, the server certificate, a client, the files easy-rsa keeps; no
// ca-chain.crt, no server-chain.crt, no crl-bundle.pem. A fresh install of this release has the same layout when gen-crl has run.
func v051PKI(t *testing.T) string {
	t.Helper()
	pki := filepath.Join(t.TempDir(), "pki")
	for name, b := range map[string][]byte{
		"ca.crt":            oneCARead(t, "ca.crt"),
		"crl.pem":           oneCARead(t, "crl-empty.pem"),
		"issued/server.crt": oneCARead(t, "server.crt"),
		"issued/bob.crt":    oneCARead(t, "bob.crt"),
		"index.txt":         []byte("V\t290101000000Z\t\t6666\tunknown\t/CN=bob\n"),
		"dh.pem":            []byte("dh\n"),
		"private/ca.key":    []byte("not read by anything here\n"),
	} {
		p := filepath.Join(pki, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return pki
}

type genRun struct {
	out  string
	code int
}

// assemble runs pki_generated_assemble over pki, in bash, with the setup/pki-generated.sh of gateSrc; pathDir goes in front of PATH.
func assemble(t *testing.T, pki, pathDir string) genRun {
	t.Helper()
	lib := filepath.Join(gateSrc(t), "setup", "pki-generated.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Fatalf("setup/pki-generated.sh: %v", err)
	}
	cmd := exec.Command("bash", "-c", `. "$1" && pki_generated_assemble "$2"`, "assemble", lib, pki)
	cmd.Env = os.Environ()
	if pathDir != "" {
		cmd.Env = append(cmd.Env, "PATH="+pathDir+":"+os.Getenv("PATH"))
	}
	out, err := cmd.CombinedOutput()
	r := genRun{out: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			r.code = 128 + int(st.Signal())
		}
	} else if err != nil {
		t.Fatal(err)
	}
	return r
}

// genPkiState is name -> "sha256 inode mtime" of every file under pki.
func genPkiState(t *testing.T, pki string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(pki, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		rel, _ := filepath.Rel(pki, p)
		m[rel] = fmt.Sprintf("%s %d %d %o", hex.EncodeToString(h[:]), st.Sys().(*syscall.Stat_t).Ino, st.ModTime().UnixNano(), st.Mode().Perm())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// filesOf reads every file under pki into the map the gate harness writes back (runGate).
func filesOf(t *testing.T, pki string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	err := filepath.WalkDir(pki, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(pki, p)
		m[rel] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func wantGenerated(t *testing.T, pki string) {
	t.Helper()
	for name, src := range map[string]string{"server-chain.crt": "ca.crt", "ca-chain.crt": "ca.crt", "crl-bundle.pem": "crl.pem"} {
		got, err := os.ReadFile(filepath.Join(pki, name))
		if err != nil {
			t.Errorf("%s was not written: %v", name, err)
			continue
		}
		want, _ := os.ReadFile(filepath.Join(pki, src))
		if string(got) != string(want) {
			t.Errorf("%s is not %s byte for byte", name, src)
		}
		if st, _ := os.Stat(filepath.Join(pki, name)); st.Mode().Perm() != 0o644 {
			t.Errorf("%s has mode %o, want 644 (OpenVPN reads the CRL file as nobody)", name, st.Mode().Perm())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(pki, ".*.tmp")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

// ---- the rows

// A fresh install (and a v0.5.1 install, the same layout): the three files are written, nothing else under pki/ changes (crl.pem is the
// CRL easy-rsa wrote, not regenerated), and the real start check passes, silent. Before this card: no file written, and the start waits on
// "the CA file pki/ca-chain.crt cannot be read".
func TestPkiGenerated_AnInstallWithoutTheFilesGetsThemAndTheStartCheckIsSilent(t *testing.T) {
	pki := v051PKI(t)
	before := genPkiState(t, pki)
	if r := assemble(t, pki, ""); r.code != 0 || r.out != "" {
		t.Fatalf("pki_generated_assemble: status %d, output %q; want 0 and nothing", r.code, r.out)
	}
	wantGenerated(t, pki)
	after := genPkiState(t, pki)
	for name, st := range before {
		if after[name] != st {
			t.Errorf("%s changed: %s -> %s", name, st, after[name])
		}
	}
	var added []string
	for name := range after {
		if _, ok := before[name]; !ok {
			added = append(added, name)
		}
	}
	sort.Strings(added)
	if strings.Join(added, " ") != "ca-chain.crt crl-bundle.pem server-chain.crt" {
		t.Errorf("files added: %v, want exactly the three generated files", added)
	}
	wantProceeds(t, runGate(t, gateOpts{files: filesOf(t, pki)}))
}

// The second run changes no file: the content, the inode and the time of every file under pki/ are the same.
func TestPkiGenerated_ASecondRunChangesNoFile(t *testing.T) {
	pki := v051PKI(t)
	if r := assemble(t, pki, ""); r.code != 0 {
		t.Fatalf("first run: %d %s", r.code, r.out)
	}
	first := genPkiState(t, pki)
	if r := assemble(t, pki, ""); r.code != 0 || r.out != "" {
		t.Fatalf("second run: status %d, output %q", r.code, r.out)
	}
	second := genPkiState(t, pki)
	if len(first) != len(second) {
		t.Errorf("%d files after the first run, %d after the second", len(first), len(second))
	}
	for name, st := range first {
		if second[name] != st {
			t.Errorf("the second run changed %s: %s -> %s", name, st, second[name])
		}
	}
	wantProceeds(t, runGate(t, gateOpts{files: filesOf(t, pki)}))
}

// Revocation at a start: gen-crl wrote a crl.pem that lists bob; the next assembly carries it into the bundle, and OpenSSL, given the two
// files OpenVPN reads, refuses bob as revoked and still accepts the server certificate.
func TestPkiGenerated_ANewCrlIsCarriedIntoTheBundleAndRefusesTheRevokedClient(t *testing.T) {
	pki := v051PKI(t)
	if r := assemble(t, pki, ""); r.code != 0 {
		t.Fatalf("first run: %d %s", r.code, r.out)
	}
	if err := os.WriteFile(filepath.Join(pki, "crl.pem"), oneCARead(t, "crl-bob.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := assemble(t, pki, ""); r.code != 0 {
		t.Fatalf("second run: %d %s", r.code, r.out)
	}
	wantGenerated(t, pki)
	verify := func(leaf string) string {
		out, _ := exec.Command("openssl", "verify", "-no-CApath", "-no-CAstore", "-crl_check", "-CAfile", filepath.Join(pki, "ca-chain.crt"),
			"-CRLfile", filepath.Join(pki, "crl-bundle.pem"), filepath.Join(pki, "issued", leaf)).CombinedOutput()
		return string(out)
	}
	if out := verify("bob.crt"); !strings.Contains(out, "certificate revoked") {
		t.Errorf("bob through ca-chain.crt and crl-bundle.pem: %q, want certificate revoked", out)
	}
	if out := verify("server.crt"); !strings.Contains(out, ": OK") {
		t.Errorf("server through ca-chain.crt and crl-bundle.pem: %q, want OK", out)
	}
	wantProceeds(t, runGate(t, gateOpts{files: filesOf(t, pki)}))
}

// A kill between the renames (SPEC.md 7.3, "What a stop leaves"): the k-th rename is never made, the shell that assembles is killed (SIGKILL)
// in its place. What is left is a start the check refuses, naming the file; and the next run writes all three, and the check is silent.
func TestPkiGenerated_AKillBetweenTheRenamesLeavesARefusedStartNamingTheCause(t *testing.T) {
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		kill int
		want string
		kept []string
	}{
		{1, gateCannot + "the CA file pki/ca-chain.crt cannot be read", nil},
		{2, gateCannot + "the CA file pki/ca-chain.crt cannot be read", []string{"server-chain.crt"}},
		{3, gateCannot + "the CRL file pki/crl-bundle.pem cannot be read", []string{"server-chain.crt", "ca-chain.crt"}},
	}
	for _, c := range cases {
		c := c
		t.Run(fmt.Sprintf("killed_at_rename_%d", c.kill), func(t *testing.T) {
			t.Parallel()
			pki := v051PKI(t)
			wrap := t.TempDir()
			count := filepath.Join(wrap, "count")
			script := fmt.Sprintf("#!/usr/bin/env bash\nn=$(( $(cat %q 2>/dev/null || echo 0) + 1 ))\necho \"$n\" > %q\nif [ \"$n\" = %d ]; then kill -KILL \"$PPID\"; exit 1; fi\nexec %q \"$@\"\n",
				count, count, c.kill, realMv)
			if err := os.WriteFile(filepath.Join(wrap, "mv"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			if r := assemble(t, pki, wrap); r.code != 128+int(syscall.SIGKILL) {
				t.Fatalf("the assembly was not killed: status %d, %q", r.code, r.out)
			}
			for _, name := range []string{"server-chain.crt", "ca-chain.crt", "crl-bundle.pem"} {
				_, err := os.Stat(filepath.Join(pki, name))
				kept := false
				for _, k := range c.kept {
					kept = kept || k == name
				}
				if kept != (err == nil) {
					t.Errorf("%s: in place %v, want %v", name, err == nil, kept)
				}
			}
			wantWaits(t, runGate(t, gateOpts{files: filesOf(t, pki), hold: 7 * time.Second}), c.want)
			// the next start
			if r := assemble(t, pki, ""); r.code != 0 || r.out != "" {
				t.Fatalf("the next run: status %d, %q", r.code, r.out)
			}
			wantGenerated(t, pki)
			wantProceeds(t, runGate(t, gateOpts{files: filesOf(t, pki)}))
		})
	}
}

// The start check on an install with one authority (no root file): the chain of 5.3 point 2 is pki/ca.crt alone. The rows of card 1 keep
// their files (a root in pki/) and their lines; these add the install that has none.
func TestPkiGenerated_TheStartCheckOnAnInstallWithOneAuthority(t *testing.T) {
	base := func(t *testing.T) map[string][]byte {
		return map[string][]byte{
			"ca-chain.crt":      oneCARead(t, "ca.crt"),
			"server-chain.crt":  oneCARead(t, "ca.crt"),
			"crl-bundle.pem":    oneCARead(t, "crl-empty.pem"),
			"ca.crt":            oneCARead(t, "ca.crt"),
			"crl.pem":           oneCARead(t, "crl-empty.pem"),
			"issued/server.crt": oneCARead(t, "server.crt"),
		}
	}
	rule := func(middle string) string { return gateRule + middle + gateHint }
	rows := []struct {
		name string
		edit func(t *testing.T, f map[string][]byte)
		want string
	}{
		{"good_one_authority", nil, ""},
		{"bundle_missing", func(t *testing.T, f map[string][]byte) { f["crl-bundle.pem"] = nil },
			gateCannot + "the CRL file pki/crl-bundle.pem cannot be read"},
		{"bundle_expired", func(t *testing.T, f map[string][]byte) { f["crl-bundle.pem"] = oneCARead(t, "crl-expired.pem") },
			rule("CRL 1 in pki/crl-bundle.pem, signed by the key of certificate 1 of pki/ca-chain.crt, expired on Feb  1 00:00:00 2020 GMT. " +
				"OpenVPN would refuse every client whose certificate is checked against that CRL. It is not started.")},
		{"bundle_of_another_key_with_the_same_name", func(t *testing.T, f map[string][]byte) { f["crl-bundle.pem"] = oneCARead(t, "crl-other.pem") },
			rule("CRL 1 in pki/crl-bundle.pem names certificate 1 of pki/ca-chain.crt as its issuer and is not signed by its key. " +
				"OpenVPN would refuse every client whose certificate is checked against that CRL. It is not started.")},
		{"bundle_empty", func(t *testing.T, f map[string][]byte) { f["crl-bundle.pem"] = []byte{} },
			rule("pki/crl-bundle.pem holds no CRL. OpenVPN would refuse every client. It is not started.")},
		// a root file is there and root-ca.crt is not: the root chain is still asked for, and refused as card 1 refuses it
		{"root_file_without_root_ca_crt", func(t *testing.T, f map[string][]byte) { f["root-crl.pem"] = []byte("x\n") },
			gateCannot + "the certificate file pki/root-ca.crt cannot be read"},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := base(t)
			if row.edit != nil {
				row.edit(t, f)
			}
			if row.want == "" {
				wantProceeds(t, runGate(t, gateOpts{files: f}))
				return
			}
			wantWaits(t, runGate(t, gateOpts{files: f, hold: 7 * time.Second}), row.want)
		})
	}
}

// configure.sh writes the three files on a master after gen-crl and before the start check (7.1 S2), sourcing the same file these rows run;
// openvpn.conf names them, once each, and no longer names ca.crt or crl.pem.
func TestPkiGenerated_ConfigureShAndOpenvpnConfUseTheGeneratedFiles(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(gateSrc(t), "setup", "configure.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	genCrl := strings.Index(s, "\n  easyrsa gen-crl\n")
	src := strings.Index(s, "\n  . \"$(dirname \"${BASH_SOURCE[0]}\")/pki-generated.sh\"\n")
	call := strings.Index(s, "\n  pki_generated_assemble \"${EASY_RSA_LOC}/pki\" ||")
	gate := strings.Index(s, "\n"+gateBeginLine+"\n")
	check := strings.Index(s, "\ncrl_set_wait\n")
	if genCrl < 0 || src < 0 || call < 0 || gate < 0 || check < 0 || !(genCrl < src && src < call && call < gate && gate < check) {
		t.Errorf("configure.sh: want gen-crl (%d) < source (%d) < pki_generated_assemble (%d) < the gate's begin line (%d) < crl_set_wait (%d)",
			genCrl, src, call, gate, check)
	}
	if strings.Count(s, "pki_generated_assemble") != 1 {
		t.Errorf("configure.sh calls pki_generated_assemble %d times, want once (the master branch)", strings.Count(s, "pki_generated_assemble"))
	}
	conf, err := os.ReadFile(filepath.Join(gateSrc(t), "setup", "openvpn.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for opt, want := range map[string]string{"ca": "/etc/openvpn/easyrsa/pki/ca-chain.crt", "extra-certs": "/etc/openvpn/easyrsa/pki/server-chain.crt",
		"crl-verify": "/etc/openvpn/easyrsa/pki/crl-bundle.pem"} {
		lines := regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(opt)+` .*$`).FindAllString(string(conf), -1)
		if len(lines) != 1 || lines[0] != opt+" "+want {
			t.Errorf("openvpn.conf: the %s lines are %q, want exactly %q", opt, lines, opt+" "+want)
		}
	}
}
