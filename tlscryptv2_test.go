package main

// SPEC.md of v0.5.0, sections 2, 3 and 7: the client key made at download, the 503 that carries no part of a config, the template, the trace
// line that logged the whole config, the reserved name. The openvpn binary is a shell stand-in (openvpnBinary) that checks the arguments of the
// mint and writes a key block, so no test needs the real binary.

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

const fakeServerKey = "-----BEGIN OpenVPN tls-crypt-v2 server key-----\nAAAA\n-----END OpenVPN tls-crypt-v2 server key-----\n"

// the stand-in. FAKE_OPENVPN_MODE: "" a good key (random body), "exit1", "keyexit1" (a good key on stdout, then exit 1), "stdouterr" (the errors on
// stdout, as the daemon writes them, then exit 1), "garbage", "extra" (text after the block), "two" (two blocks),
// "tlsauthtype" (a block of another type), "hang". FAKE_OPENVPN_LOG: where the arguments go, one per line.
const fakeOpenvpnScript = `#!/bin/sh
[ -n "$FAKE_OPENVPN_LOG" ] && { for a in "$@"; do printf '%s\n' "$a"; done >"$FAKE_OPENVPN_LOG"; }
[ "$1" = "--tls-crypt-v2" ] && [ -e "$2" ] && [ "$3" = "--genkey" ] && [ "$4" = "tls-crypt-v2-client" ] && [ "$5" = "" ] && [ -n "$6" ] && [ $# -eq 6 ] || { echo "stand-in: unexpected arguments" >&2; exit 2; }
body() { head -c 60 /dev/urandom | base64 -w 0 | fold -w 64; echo; }
blk() { echo "-----BEGIN OpenVPN tls-crypt-v2 client key-----"; body; echo "-----END OpenVPN tls-crypt-v2 client key-----"; }
case "$FAKE_OPENVPN_MODE" in
  exit1) echo "ERROR: invalid tls-crypt-v2 server key format" >&2; exit 1 ;;
  keyexit1) blk; exit 1 ;;
  stdouterr) echo "2026-12-07 13:40:14 crypto_pem_decode: PEM decode failed"; echo "2026-12-07 13:40:14 ERROR: OpenVPN tls-crypt-v2 server key pem decode failed"; exit 1 ;;
  garbage) echo "hello"; exit 0 ;;
  extra) blk; echo "trailing text"; exit 0 ;;
  two) blk; blk; exit 0 ;;
  tlsauthtype) echo "-----BEGIN OpenVPN Static key V1-----"; body; echo "-----END OpenVPN Static key V1-----"; exit 0 ;;
  hang) exec sleep 30 ;;
  empty) exit 0 ;;
esac
blk
`

// useFakeTLSCryptV2 puts the stand-in in place of the openvpn binary and a server key into <easyrsa>/pki; it returns the log file of the arguments.
func useFakeTLSCryptV2(t *testing.T, easyrsaDir string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "openvpn")
	if err := os.WriteFile(bin, []byte(fakeOpenvpnScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(easyrsaDir, "pki"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(easyrsaDir, "pki", tlsCryptV2ServerKeyFile), []byte(fakeServerKey), 0o600); err != nil {
		t.Fatal(err)
	}
	setFlag(t, &openvpnBinary, bin)
	logf := filepath.Join(t.TempDir(), "args")
	t.Setenv("FAKE_OPENVPN_LOG", logf)
	t.Setenv("FAKE_OPENVPN_MODE", "")
	return logf
}

// a master panel with one user, alice, in a temp easy-rsa directory, and a server key
func tcvPanel(t *testing.T) (oAdmin *OvpnAdmin, dir, argsLog string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{"issued", "private"} {
		if err := os.MkdirAll(filepath.Join(dir, "pki", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{
		"pki/index.txt":         "V\t351231235959Z\t\t01\tunknown\t/CN=alice\n",
		"pki/ca.crt":            "-----BEGIN CERTIFICATE-----\nCAPEM\n-----END CERTIFICATE-----\n",
		"pki/issued/alice.crt":  "-----BEGIN CERTIFICATE-----\nALICECERT\n-----END CERTIFICATE-----\n",
		"pki/private/alice.key": "-----BEGIN PRIVATE KEY-----\nALICEPRIVATEKEYBODY\n-----END PRIVATE KEY-----\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setFlag(t, easyrsaDirPath, dir)
	setFlag(t, indexTxtPath, filepath.Join(dir, "pki", "index.txt"))
	setFlag(t, storageBackend, "filesystem")
	setFlag(t, clientConfigTemplatePath, "")
	setFlag(t, authByPassword, false)
	old := ovpnServers
	t.Cleanup(func() { ovpnServers = old })
	ovpnServers = []OpenvpnServer{{Host: "vpn.example.org", Port: "1194", Protocol: "tcp"}}
	argsLog = useFakeTLSCryptV2(t, dir)
	return &OvpnAdmin{}, dir, argsLog
}

func blockOf(text string) string {
	i := strings.Index(text, "<tls-crypt-v2>\n")
	j := strings.Index(text, "</tls-crypt-v2>")
	if i < 0 || j < i {
		return ""
	}
	return text[i+len("<tls-crypt-v2>\n") : j]
}

// ---- the mint ----

func TestMint_CallsOpenvpnWithTheServerKeyAnEmptyFileNameAndTheBase64Metadata(t *testing.T) {
	_, dir, argsLog := tcvPanel(t)
	fixed := time.Unix(1796629500, 0)
	old := tlsCryptV2Now
	tlsCryptV2Now = func() time.Time { return fixed }
	t.Cleanup(func() { tlsCryptV2Now = old })

	key, err := mintTLSCryptV2ClientKey("alice.o_k-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, tlsCryptV2ClientBegin+"\n") || !strings.HasSuffix(key, tlsCryptV2ClientEnd+"\n") {
		t.Errorf("the key is not one block ending in a newline: %q", key)
	}
	b, _ := os.ReadFile(argsLog)
	args := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	meta := base64.StdEncoding.EncodeToString([]byte("v1 1796629500 alice.o_k-1"))
	want := []string{"--tls-crypt-v2", filepath.Join(dir, "pki", tlsCryptV2ServerKeyFile), "--genkey", "tls-crypt-v2-client", "", meta}
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Errorf("arguments\n got %q\nwant %q", args, want)
	}
	// the metadata is the one measured in row M of the spec
	if got, _ := base64.StdEncoding.DecodeString(meta); string(got) != "v1 1796629500 alice.o_k-1" {
		t.Errorf("metadata %q", got)
	}
}

func TestMint_EveryDownloadGetsAFreshKeyAndNothingIsStored(t *testing.T) {
	oAdmin, dir, _ := tcvPanel(t)
	before := listTree(t, dir)
	var blocks []string
	for i := 0; i < 3; i++ {
		conf, err := oAdmin.renderClientConfigChecked("alice")
		if err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, blockOf(conf))
	}
	if blocks[0] == "" || blocks[0] == blocks[1] || blocks[1] == blocks[2] || blocks[0] == blocks[2] {
		t.Errorf("three downloads gave blocks that are empty or repeat: %q", blocks)
	}
	if after := listTree(t, dir); after != before {
		t.Errorf("the download wrote into the easy-rsa tree:\nbefore %s\nafter  %s", before, after)
	}
}

func listTree(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			out = append(out, p+" "+fi.Mode().String()+" "+strconv.FormatInt(fi.Size(), 10))
		}
		return nil
	})
	return strings.Join(out, "\n")
}

func TestMint_FailuresAreConfigUnavailableAndCarryNoKeyMaterial(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(t *testing.T, dir string)
		mode   string
		public string
	}{
		{"server key missing", func(t *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, "pki", tlsCryptV2ServerKeyFile)) }, "", configMsgNoServerKey},
		{"server key empty", func(t *testing.T, dir string) {
			_ = os.WriteFile(filepath.Join(dir, "pki", tlsCryptV2ServerKeyFile), nil, 0o600)
		}, "", configMsgNoServerKey},
		{"server key is a directory", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "pki", tlsCryptV2ServerKeyFile)
			_ = os.Remove(p)
			_ = os.Mkdir(p, 0o755)
		}, "", configMsgNoServerKey},
		{"openvpn exits 1", nil, "exit1", configMsgMintFailed},
		{"openvpn writes a whole key to stdout and then exits 1 (F4: a failed run is never accepted)", nil, "keyexit1", configMsgMintFailed},
		{"openvpn writes its errors to stdout and exits 1", nil, "stdouterr", configMsgMintFailed},
		{"output is not a key", nil, "garbage", configMsgMintFailed},
		{"no output at all", nil, "empty", configMsgMintFailed},
		{"text after the block", nil, "extra", configMsgMintFailed},
		{"two blocks", nil, "two", configMsgMintFailed},
		{"a block of another type", nil, "tlsauthtype", configMsgMintFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oAdmin, dir, _ := tcvPanel(t)
			if c.setup != nil {
				c.setup(t, dir)
			}
			t.Setenv("FAKE_OPENVPN_MODE", c.mode)
			conf, err := oAdmin.renderClientConfigChecked("alice")
			var un configUnavailableError
			if err == nil {
				t.Fatalf("a config was made: %q", conf)
			}
			un, ok := err.(configUnavailableError)
			if !ok {
				t.Fatalf("error %T %v, want configUnavailableError", err, err)
			}
			if conf != "" {
				t.Errorf("a part of a config came with the error: %q", conf)
			}
			if un.Public() != c.public {
				t.Errorf("public sentence %q, want %q", un.Public(), c.public)
			}
			for _, s := range []string{un.Public(), un.Error()} {
				if strings.Contains(s, "-----") || strings.Contains(s, "\n") {
					t.Errorf("the text holds PEM material or a second line: %q", s)
				}
			}
		})
	}
}

func TestMint_AHangIsStoppedAtTheTimeLimit(t *testing.T) {
	oAdmin, _, _ := tcvPanel(t)
	t.Setenv("FAKE_OPENVPN_MODE", "hang")
	setFlag(t, &tlsCryptV2MintTimeout, 300*time.Millisecond)
	start := time.Now()
	_, err := oAdmin.renderClientConfigChecked("alice")
	if err == nil {
		t.Fatal("a config was made by a command that never finished")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the mint held the download for %s", d)
	}
	if !strings.Contains(err.Error(), "did not finish") {
		t.Errorf("error %q", err)
	}
}

func TestMint_MetadataOverTheDaemonsLimitIsRefusedBeforeTheCommandRuns(t *testing.T) {
	_, _, argsLog := tcvPanel(t)
	_, err := mintTLSCryptV2ClientKey(strings.Repeat("a", 800))
	if err == nil {
		t.Fatal("800 bytes of user name were accepted")
	}
	if _, statErr := os.Stat(argsLog); statErr == nil {
		t.Errorf("openvpn was run")
	}
	// the longest name the panel allows (64 bytes) is far below the limit
	if _, err := mintTLSCryptV2ClientKey(strings.Repeat("a", 64)); err != nil {
		t.Errorf("a 64 byte name: %v", err)
	}
}

func TestTLSCryptV2ClientKeyPEM(t *testing.T) {
	good := tlsCryptV2ClientBegin + "\nAAAA+/==\nBBBB\n" + tlsCryptV2ClientEnd
	for _, c := range []struct {
		name, in string
		ok       bool
	}{
		{"a block", good, true},
		{"a block and a newline", good + "\n", true},
		{"a block and two newlines", good + "\n\n", false},
		{"text before", "x\n" + good, false},
		{"text after", good + "\nx", false},
		{"a leading blank line", "\n" + good, false},
		{"an empty body", tlsCryptV2ClientBegin + "\n" + tlsCryptV2ClientEnd, false},
		{"a blank line inside", tlsCryptV2ClientBegin + "\nAA\n\nBB\n" + tlsCryptV2ClientEnd, false},
		{"a non base64 line", tlsCryptV2ClientBegin + "\nAA BB\n" + tlsCryptV2ClientEnd, false},
		{"a carriage return", tlsCryptV2ClientBegin + "\nAA\r\n" + tlsCryptV2ClientEnd, false},
		{"another type", "-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----", false},
		{"two blocks", good + "\n" + good, false},
		{"empty", "", false},
	} {
		if _, ok := tlsCryptV2ClientKeyPEM(c.in); ok != c.ok {
			t.Errorf("%s: ok=%v, want %v", c.name, ok, c.ok)
		}
	}
}

func TestCheckRenderedTLSCryptV2(t *testing.T) {
	key := tlsCryptV2ClientBegin + "\nAAAA\n" + tlsCryptV2ClientEnd + "\n"
	block := "<tls-crypt-v2>\n" + key + "</tls-crypt-v2>\n"
	for _, c := range []struct {
		name, text string
		ok         bool
	}{
		{"the key in one block", "client\n" + block, true},
		{"an empty block", "<tls-crypt-v2>\n</tls-crypt-v2>\n", false},
		{"no block", "client\n", false},
		{"a block with another key", "<tls-crypt-v2>\nBBBB\n</tls-crypt-v2>\n", false},
		{"two blocks", block + block, false},
		{"a tls-auth block beside it", block + "<tls-auth>\nAA\n</tls-auth>\n", false},
		{"a tls-auth line beside it", block + "tls-auth ta.key 1\n", false},
		{"a --tls-auth line beside it", block + "  --tls-auth ta.key 1\n", false},
		{"a comment that names tls-auth", block + "# no tls-auth here\n", true},
		{"the close before the open", "</tls-crypt-v2>\n<tls-crypt-v2>\n" + key, false},
	} {
		if err := checkRenderedTLSCryptV2(c.text, key); (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// ---- the config and the 503 ----

func TestRenderClientConfig_HasTheBlockAndTheAuthLineAndNoTlsAuth(t *testing.T) {
	oAdmin, _, _ := tcvPanel(t)
	conf, err := oAdmin.renderClientConfigChecked("alice")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(conf, "<tls-crypt-v2>"); n != 1 {
		t.Errorf("%d <tls-crypt-v2> blocks", n)
	}
	b := blockOf(conf)
	if !strings.HasPrefix(b, tlsCryptV2ClientBegin+"\n") || !strings.HasSuffix(b, tlsCryptV2ClientEnd+"\n") {
		t.Errorf("the block is not the key from BEGIN to END:\n%s", b)
	}
	for _, gone := range []string{"<tls-auth>", "</tls-auth>", "key-direction", "ta.key"} {
		if strings.Contains(conf, gone) {
			t.Errorf("the config still holds %q", gone)
		}
	}
	lines := strings.Split(conf, "\n")
	count := func(want string) int {
		n := 0
		for _, l := range lines {
			if l == want {
				n++
			}
		}
		return n
	}
	if count("auth SHA256") != 1 || count("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305") != 1 {
		t.Errorf("auth SHA256 %d, data-ciphers %d, want 1 and 1", count("auth SHA256"), count("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"))
	}
	for _, want := range []string{"remote vpn.example.org 1194 tcp", "<cert>", "<key>", "<ca>"} {
		if !strings.Contains(conf, want) {
			t.Errorf("the config lost %q", want)
		}
	}
}

func showConfig(oAdmin *OvpnAdmin, user string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	oAdmin.userShowConfigHandler(rec, authedRequest(http.MethodGet, "/api/user/config/show?username="+user, url.Values{"username": {user}}, "operator"))
	return rec
}

func TestShowConfig_503WithOneSentenceAndNoPartOfAConfig(t *testing.T) {
	a := useAdminAudit(t, "")
	oAdmin, dir, _ := tcvPanel(t)
	if rec := showConfig(oAdmin, "alice"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "<tls-crypt-v2>") {
		t.Fatalf("a good download: %d %q", rec.Code, rec.Body.String())
	}
	if err := os.Remove(filepath.Join(dir, "pki", tlsCryptV2ServerKeyFile)); err != nil {
		t.Fatal(err)
	}
	rec := showConfig(oAdmin, "alice")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
	body := rec.Body.String()
	if strings.TrimSpace(body) != configMsgNoServerKey {
		t.Errorf("body %q", body)
	}
	for _, leak := range []string{"<cert>", "<key>", "<ca>", "-----", "PRIVATE", "remote ", "tls-auth", "ALICE"} {
		if strings.Contains(body, leak) {
			t.Errorf("the 503 holds %q: %q", leak, body)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content type %q", ct)
	}
	// the audit trail records the failure
	recs := parseAuditLines(t, readAuditFile(t, a.path))
	last := recs[len(recs)-1]
	if last.Action != auditActUserConfigDownload || last.Result != "fail" {
		t.Errorf("last record %+v", last)
	}
}

func TestShowConfig_AnUnknownUserKeepsItsAnswer(t *testing.T) {
	oAdmin, _, _ := tcvPanel(t)
	rec := showConfig(oAdmin, "ghost")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `user "ghost" not found`) {
		t.Errorf("%d %q", rec.Code, rec.Body.String())
	}
}

func TestShowConfig_ACustomTemplateWrittenForV044Is503WithTheTemplateSentence(t *testing.T) {
	v044 := "client\nremote x 1 tcp\n<cert>\n{{ .Cert -}}\n</cert>\n<key>\n{{ .Key -}}\n</key>\n<tls-auth>\n{{ .TLS -}}\n</tls-auth>\nkey-direction 1\n"
	noBlock := "client\nremote x 1 tcp\n<cert>\n{{ .Cert -}}\n</cert>\n"
	oldAndNew := "<tls-auth>\nAAAA\n</tls-auth>\n<tls-crypt-v2>\n{{ .TLSCryptV2 -}}\n</tls-crypt-v2>\n"
	tlsAuthLine := "tls-auth /x 1\n<tls-crypt-v2>\n{{ .TLSCryptV2 -}}\n</tls-crypt-v2>\n"
	for name, tpl := range map[string]string{"names .TLS": v044, "no block at all": noBlock, "a tls-auth block kept beside": oldAndNew, "a tls-auth line kept beside": tlsAuthLine} {
		t.Run(name, func(t *testing.T) {
			a := useAdminAudit(t, "")
			oAdmin, _, _ := tcvPanel(t)
			p := filepath.Join(t.TempDir(), "c.tpl")
			if err := os.WriteFile(p, []byte(tpl), 0o600); err != nil {
				t.Fatal(err)
			}
			setFlag(t, clientConfigTemplatePath, p)
			rec := showConfig(oAdmin, "alice")
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status %d: %q", rec.Code, rec.Body.String())
			}
			if strings.TrimSpace(rec.Body.String()) != "the client template does not carry the tls-crypt-v2 block: update your template (UPGRADING.md)" {
				t.Errorf("body %q", rec.Body.String())
			}
			recs := parseAuditLines(t, readAuditFile(t, a.path))
			if last := recs[len(recs)-1]; last.Result != "fail" || !strings.Contains(last.Detail, "template") {
				t.Errorf("audit %+v", last)
			}
		})
	}
}

// P6: at trace level nothing of the config is logged: not the client key, not the user's private key, not a PEM line.
func TestDownload_AtTraceLevelNothingOfTheConfigIsLogged(t *testing.T) {
	oAdmin, _, _ := tcvPanel(t)
	var buf bytes.Buffer
	oldOut, oldLevel := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(&buf)
	log.SetLevel(log.TraceLevel)
	t.Cleanup(func() { log.SetOutput(oldOut); log.SetLevel(oldLevel) })

	conf, err := oAdmin.renderClientConfigChecked("alice")
	if err != nil {
		t.Fatal(err)
	}
	logged := buf.String()
	if logged == "" {
		t.Fatal("nothing was logged at trace level: the test cannot see a leak")
	}
	if strings.Contains(logged, "-----BEGIN") || strings.Contains(logged, "ALICEPRIVATEKEYBODY") {
		t.Errorf("the log holds PEM material:\n%s", logged)
	}
	for _, line := range strings.Split(blockOf(conf), "\n") {
		if len(line) > 10 && strings.Contains(logged, line) {
			t.Errorf("the log holds a line of the client key: %q", line)
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), `Rendered config for user`) {
		t.Errorf("main.go still has the trace line that logs the whole rendered config")
	}
}

// F3: the daemon writes its errors to stdout, so the log of a failed mint must carry the first ERROR line from there, and nothing else of stdout
func TestMint_TheLogNamesTheCauseFromStdoutAndLogsNoKey(t *testing.T) {
	for _, mode := range []string{"stdouterr", "keyexit1"} {
		wantCause := mode == "stdouterr"
		oAdmin, _, _ := tcvPanel(t)
		t.Setenv("FAKE_OPENVPN_MODE", mode)
		var buf bytes.Buffer
		oldOut, oldLevel := log.StandardLogger().Out, log.GetLevel()
		log.SetOutput(&buf)
		log.SetLevel(log.TraceLevel)
		if _, err := oAdmin.renderClientConfigChecked("alice"); err == nil {
			t.Fatalf("%s: no error", mode)
		}
		log.SetOutput(oldOut)
		log.SetLevel(oldLevel)
		out := buf.String()
		if wantCause && !strings.Contains(out, "exit status 1: ERROR: OpenVPN tls-crypt-v2 server key pem decode failed") {
			t.Errorf("%s: the log does not name the cause that openvpn wrote to stdout:\n%s", mode, out)
		}
		if strings.Contains(out, "-----BEGIN") || strings.Contains(out, "crypto_pem_decode") {
			t.Errorf("%s: the log holds more of stdout than the one ERROR line:\n%s", mode, out)
		}
	}
}

func TestOpenvpnErrorLine(t *testing.T) {
	long := "ERROR: " + strings.Repeat("x", 500)
	for in, want := range map[string]string{
		"":                                      "",
		"no cause here\n":                       "",
		"a\n2026-12-07 13:40:14 ERROR: boom\nb": "ERROR: boom",
		long:                                    long[:300],
	} {
		if got := openvpnErrorLine(in); got != want {
			t.Errorf("%q: got %q, want %q", in[:min(len(in), 30)], got, want)
		}
	}
	if got := openvpnErrorLine("x", "ERROR: from the second"); got != "ERROR: from the second" {
		t.Errorf("second output: %q", got)
	}
}

func TestDownload_AFailedMintLogsNoKeyMaterial(t *testing.T) {
	oAdmin, _, _ := tcvPanel(t)
	t.Setenv("FAKE_OPENVPN_MODE", "two")
	var buf bytes.Buffer
	oldOut, oldLevel := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(&buf)
	log.SetLevel(log.TraceLevel)
	t.Cleanup(func() { log.SetOutput(oldOut); log.SetLevel(oldLevel) })
	if _, err := oAdmin.renderClientConfigChecked("alice"); err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(buf.String(), "-----BEGIN") || strings.Contains(buf.String(), "ALICEPRIVATEKEYBODY") {
		t.Errorf("the log holds PEM material:\n%s", buf.String())
	}
}

func TestOpenvpnClientConfig_HasNoTLSField(t *testing.T) {
	// with no .TLS field no template can render ta.key again
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "type openvpnClientConfig struct {")
	body := s[i : i+strings.Index(s[i:], "\n}\n")]
	if strings.Contains(body, "\tTLS ") || strings.Contains(body, "\tTLS\t") || !strings.Contains(body, "TLSCryptV2") {
		t.Errorf("openvpnClientConfig:\n%s", body)
	}
	if strings.Contains(s, `pki/ta.key`) {
		t.Errorf("main.go still reads pki/ta.key")
	}
}

func TestReservedUsername_TlsCryptV2Server(t *testing.T) {
	for _, n := range []string{"tls-crypt-v2-server", "TLS-Crypt-V2-Server"} {
		if err := validateUsername(n); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%q: %v", n, err)
		}
	}
	if err := validateUsername("tls-crypt-v2-server2"); err != nil {
		t.Errorf("a name that only starts with the reserved one: %v", err)
	}
}

func TestClientTemplate_HasTheBlockAndNoKeyDirection(t *testing.T) {
	b, err := os.ReadFile("templates/client.conf.tpl")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"\nauth SHA256\n", "<tls-crypt-v2>\n{{ .TLSCryptV2 -}}\n</tls-crypt-v2>"} {
		if !strings.Contains(s, want) {
			t.Errorf("the template lacks %q", want)
		}
	}
	for _, gone := range []string{"key-direction", "<tls-auth>", ".TLS "} {
		if strings.Contains(s, gone) {
			t.Errorf("the template still has %q", gone)
		}
	}
}

func TestDockerfileOvpnAdmin_PinsOpenvpn(t *testing.T) {
	b, err := os.ReadFile("Dockerfile.ovpn-admin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"openvpn=2.6.23-r1"`) {
		t.Errorf("the panel image's openvpn is not pinned to the Alpine 3.23 version")
	}
}
