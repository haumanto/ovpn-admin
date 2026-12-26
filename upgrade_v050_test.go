package main

// SPEC.md of v0.5.0, sections 5 and 6: scripts/upgrade.sh and the client re-issue. The script is run for real with a docker in front of the real
// PATH that records every call and answers like a healthy compose; "init" is what the stand-in does on the run of the init command.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type upRig struct {
	t      *testing.T
	proj   string
	easy   string
	calls  string
	shim   string
	health string
}

// the part every stand-in shares: "docker compose -p NAME -f FILE [-f FILE ...] VERB ...". The project and every file are skipped, however many
// there are, so that the verb is $1 and its first argument $2.
const shimSkipFiles = `
[ "$1" = "compose" ] && shift
while [ "$1" = "-p" ] || [ "$1" = "-f" ]; do shift 2; done
verb="$1"
`

// "config --services": SHIM_CONFIG_SERVICES (space separated) is what the compose files define; unset: the two services of a plain master
const shimServices = `printf '%s\n' ${SHIM_CONFIG_SERVICES:-openvpn ovpn-admin}`

// "config": the merged configuration as far as the script reads it. openvpn has a build: section, as in the file of the rigs, unless
// SHIM_REGISTRY_BASE is set; sync-proxy has one when SHIM_PROXY_BUILD is set. What real Compose answers for the shipped files is the business of
// TestUpgradeSh_TheMergedConfigurationDecidesWhatIsPulledBesideTheBuild.
const shimConfig = `echo 'services:'; echo '  openvpn:'
    if [ -n "$SHIM_REGISTRY_BASE" ]; then echo '    image: x'; else printf '    build:\n      context: .\n'; fi
    printf '  ovpn-admin:\n    image: y\n'
    [ -z "$SHIM_PROXY_BUILD" ] || printf '  sync-proxy:\n    build:\n      context: .\n    image: sync-proxy:local\n'`

const upShim = `#!/bin/sh
echo "docker $*" >> "$SHIM_CALLS"
[ "$1" = "compose" ] && [ "$2" = "version" ] && { echo "Docker Compose version v2.29.0"; exit 0; }
# docker ps is the read-only label read (the guard of N2) and the preflight's "any container" check. SHIM_SERVICES (space separated service
# names) are the containers of the project SHIM_PROJECT; any other project filter sees none. Unset: no container, as before.
if [ "$1" = "ps" ]; then
  case "$*" in *"label=com.docker.compose.project=$SHIM_PROJECT"*) ;; *) exit 0 ;; esac
  case "$*" in *"label=com.docker.compose.service=openvpn"*) case " $SHIM_SERVICES " in *" openvpn "*) echo vpn0123456789 ;; esac; exit 0 ;; esac
  case "$*" in
    *--format*) for s in $SHIM_SERVICES; do printf '%s\n' "$s"; done ;;
    *) [ -z "$SHIM_SERVICES" ] || echo abc123 ;;
  esac
  exit 0
fi
` + shimSkipFiles + `
case "$verb" in
  config)
    case "$2" in
      -q) exit 0 ;;
      --services) ` + shimServices + `; exit 0 ;;
    esac
    ` + shimConfig + `; exit 0 ;;
  build) exit "${SHIM_BUILD_RC:-0}" ;;
  run)
    # the init command of the new image: it makes the key
    if [ -n "$SHIM_MAKE_KEY" ]; then printf 'KEY-MADE-BY-THE-INIT-COMMAND\n' > "$SHIM_KEY_PATH"; fi
    exit 0 ;;
  exec) echo "OpenVPN Version: 2.7.9"; exit 0 ;;
  *) exit 0 ;;
esac
`

func newUpRig(t *testing.T, key string, pki bool) *upRig {
	t.Helper()
	needBash(t)
	dir := t.TempDir()
	r := &upRig{t: t, proj: filepath.Join(dir, "proj"), shim: filepath.Join(dir, "shim"), calls: filepath.Join(dir, "docker.calls")}
	r.easy = filepath.Join(r.proj, "easyrsa_master")
	for _, d := range []string{r.proj, r.shim, filepath.Join(r.proj, "ccd_master"), r.easy} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	compose := "services:\n  openvpn:\n    build:\n      context: .\n    volumes:\n      - ./easyrsa_master:/etc/openvpn/easyrsa\n      - ./ccd_master:/etc/openvpn/ccd\n  ovpn-admin:\n    image: y\n"
	if err := os.WriteFile(filepath.Join(r.proj, "docker-compose.yaml"), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	if pki {
		// v0.6.0: the upgrade of every release (no root flag) is refused on a master without a root (check_master_root), so a PKI of this
		// rig is one that was given its root (pki/root-ca.crt). newRootRig takes it away again: the root modes start from a v0.5.x install.
		for f, c := range map[string]string{"issued/server.crt": "CRT", "ca.crt": "CA", "root-ca.crt": "ROOT"} {
			p := filepath.Join(r.easy, "pki", f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if key != "" {
		if err := os.WriteFile(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key"), []byte(key), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r.shim, "docker"), []byte(upShim), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("pong")) }))
	t.Cleanup(srv.Close)
	r.health = srv.URL + "/ping"
	return r
}

func (r *upRig) run(env []string, args ...string) (rc int, stdout, stderr string, calls []string) {
	r.t.Helper()
	script, err := filepath.Abs("scripts/upgrade.sh")
	if err != nil {
		r.t.Fatal(err)
	}
	full := append([]string{script, "--project-dir", r.proj, "--project-name", "uptest", "--health-url", r.health, "--health-timeout", "5", "--mgmt-timeout", "5", "--target-version", "v0.5.0"}, args...)
	cmd := exec.Command("bash", full...)
	cmd.Env = append([]string{"PATH=" + r.shim + ":" + os.Getenv("PATH"), "HOME=" + filepath.Dir(r.proj), "SHIM_CALLS=" + r.calls, "SHIM_KEY_PATH=" + filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")}, env...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if runErr := cmd.Run(); runErr != nil {
		ee, ok := runErr.(*exec.ExitError)
		if !ok {
			r.t.Fatal(runErr)
		}
		rc = ee.ExitCode()
	}
	if b, err := os.ReadFile(r.calls); err == nil {
		calls = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return rc, out.String(), errb.String(), calls
}

func callIndex(calls []string, contains ...string) int {
	for i, c := range calls {
		ok := true
		for _, w := range contains {
			if !strings.Contains(c, w) {
				ok = false
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

func (r *upRig) backups() []string {
	m, _ := filepath.Glob(filepath.Join(r.proj, "backups", "*"))
	return m
}

// (d) without the flag the script stops before the backup, with and without --yes and --dry-run, and names the flag
func TestUpgradeSh_WithoutTheFlagItStopsBeforeTheBackupWhenTheKeyHasToBeMade(t *testing.T) {
	for _, args := range [][]string{{}, {"--yes"}, {"--dry-run", "--yes"}, {"--dry-run"}} {
		r := newUpRig(t, "", true)
		rc, _, stderr, calls := r.run(nil, args...)
		if rc == 0 {
			t.Errorf("%v: exit 0 without the flag", args)
		}
		for _, want := range []string{"--accept-client-reissue", "every client config issued before it", "--yes does not stand in for it", "Nothing was changed"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%v: the message lacks %q:\n%s", args, want, stderr)
			}
		}
		for _, bad := range []string{"build", "pull", " run ", "up -d", " exec ", "stop"} {
			if callIndex(calls, bad) >= 0 {
				t.Errorf("%v: docker was called with %q before the stop: %v", args, bad, calls)
			}
		}
		if len(r.backups()) != 0 {
			t.Errorf("%v: a backup was taken", args)
		}
		if _, err := os.Stat(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")); err == nil {
			t.Errorf("%v: a key exists", args)
		}
	}
}

func TestUpgradeSh_WithTheFlagTheKeyIsMadeAfterTheBackupAndTheBuildAndBeforeTheStart(t *testing.T) {
	r := newUpRig(t, "", true)
	rc, stdout, stderr, calls := r.run([]string{"SHIM_MAKE_KEY=1"}, "--yes", "--accept-client-reissue")
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	build := callIndex(calls, "-f docker-compose.yaml build")
	init := callIndex(calls, " run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn")
	startVPN := callIndex(calls, "up -d --no-deps openvpn")
	startAdmin := callIndex(calls, "up -d --no-deps ovpn-admin")
	if build < 0 || init < 0 || startVPN < 0 || startAdmin < 0 || !(build < init && init < startVPN && startVPN < startAdmin) {
		t.Errorf("order: build %d, init %d, start openvpn %d, start ovpn-admin %d\n%v", build, init, startVPN, startAdmin, calls)
	}
	if n := len(r.backups()); n != 1 {
		t.Errorf("%d backups, want 1 (taken before the build)", n)
	}
	// the backup of the pre-upgrade data has no key: it was taken before the init command made it
	if b, err := exec.Command("tar", "-tzf", r.backups()[0]).Output(); err != nil || strings.Contains(string(b), "tls-crypt-v2-server.key") {
		t.Errorf("the backup holds the key or cannot be listed: %v\n%s", err, b)
	}
	if !strings.Contains(stdout, "client re-issue:") || !strings.Contains(stdout, "server key:") {
		t.Errorf("the plan does not say what will happen:\n%s", stdout)
	}
}

func TestUpgradeSh_NoFlagIsNeededWhenTheKeyIsThereOrThereIsNoPKI(t *testing.T) {
	for name, r := range map[string]*upRig{"key present": newUpRig(t, "KEY\n", true), "no pki yet": newUpRig(t, "", false)} {
		rc, stdout, stderr, calls := r.run(nil, "--yes")
		if rc != 0 {
			t.Errorf("%s: rc %d\n%s\n%s", name, rc, stdout, stderr)
		}
		if callIndex(calls, " run --rm") >= 0 {
			t.Errorf("%s: the init command was run: %v", name, calls)
		}
	}
	// an existing key is never touched by the script
	r := newUpRig(t, "KEY\n", true)
	r.run([]string{"SHIM_MAKE_KEY=1"}, "--yes", "--accept-client-reissue")
	if b, _ := os.ReadFile(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")); string(b) != "KEY\n" {
		t.Errorf("the key was changed: %q", b)
	}
}

// (e) a failure after the init command: the printed rollback keeps the data
func TestUpgradeSh_AFailureAfterTheKeyWasMadePrintsARollbackThatKeepsTheData(t *testing.T) {
	r := newUpRig(t, "", true)
	r.health = "http://127.0.0.1:1/ping" // answers nothing
	rc, _, stderr, calls := r.run([]string{"SHIM_MAKE_KEY=1"}, "--yes", "--accept-client-reissue", "--health-timeout", "1")
	if rc == 0 {
		t.Fatalf("a health check that fails exited 0")
	}
	keyPath := filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("the key is gone: %v (calls %v)", err, calls)
	}
	i := strings.Index(stderr, "ROLLBACK")
	if i < 0 {
		t.Fatalf("no rollback text:\n%s", stderr)
	}
	text := stderr[i:]
	marker := "Only if the data itself is damaged:"
	j := strings.Index(text, marker)
	if j < 0 {
		t.Fatalf("no %q section:\n%s", marker, text)
	}
	steps, damaged := text[:j], text[j:]
	for _, want := range []string{
		"# 2. keep the data as it is. Do NOT restore the backup: it has no tls-crypt-v2-server.key. Without that key every config downloaded since this upgrade stops working, and you re-issue all of them a second time.",
		"# 1. stop the stack", "# 3. go back to the previous version", "# 4. start the previous version", "# 5. check that it answers",
	} {
		if !strings.Contains(steps, want) {
			t.Errorf("the steps lack %q:\n%s", want, steps)
		}
	}
	for _, bad := range []string{"tar -xzf", "failed-upgrade", "restore the data"} {
		if strings.Contains(steps, bad) {
			t.Errorf("the numbered steps still hold %q:\n%s", bad, steps)
		}
	}
	for _, want := range []string{"tar -xzf", "mv easyrsa_master easyrsa_master.failed-upgrade", "a second re-issue"} {
		if !strings.Contains(damaged, want) {
			t.Errorf("the damaged-data section lacks %q:\n%s", want, damaged)
		}
	}
	if b, _ := os.ReadFile(keyPath); string(b) != "KEY-MADE-BY-THE-INIT-COMMAND\n" {
		t.Errorf("the key changed: %q", b)
	}
}

// a failure before the key exists: today's text, unchanged
func TestUpgradeSh_AFailureBeforeTheKeyExistsPrintsTheRollbackOfEveryRelease(t *testing.T) {
	r := newUpRig(t, "", true)
	rc, _, stderr, _ := r.run([]string{"SHIM_BUILD_RC=1"}, "--yes", "--accept-client-reissue")
	if rc == 0 {
		t.Fatal("a failed build exited 0")
	}
	for _, want := range []string{"# 2. restore the data: move the current directories aside, then unpack the backup", "mv easyrsa_master easyrsa_master.failed-upgrade", "tar -xzf"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the rollback lacks %q:\n%s", want, stderr)
		}
	}
	for _, bad := range []string{"Do NOT restore", "Only if the data itself is damaged", "a second re-issue"} {
		if strings.Contains(stderr, bad) {
			t.Errorf("the rollback says %q before any key exists:\n%s", bad, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")); err == nil {
		t.Errorf("a key exists after a failed build")
	}
}

func TestUpgradeSh_HelpNamesTheFlag(t *testing.T) {
	needBash(t)
	out, err := exec.Command("bash", "scripts/upgrade.sh", "--help").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--accept-client-reissue") || !strings.Contains(string(out), "--yes does not stand in for it") {
		t.Errorf("%v\n%s", err, out)
	}
}

// ---- the note of section 12 and the three sentences of the build list ----

func TestUpgradingMd_TheV050NoteIsTheFirstSectionWithItsStep1AndItsNotTested(t *testing.T) {
	b, err := os.ReadFile("UPGRADING.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	first := strings.Index(s, "\n## ")
	if first < 0 || !strings.HasPrefix(s[first:], "\n## v0.4.4 → v0.5.0\n") {
		t.Fatalf("the first section is not v0.4.4 → v0.5.0: %.60q", s[first:])
	}
	end := strings.Index(s[first+4:], "\n## ")
	note := s[first : first+4+end]
	for _, want := range []string{
		"**Read step 1 before anything else. This release stops every client config you have handed out. Each user needs a new file, once.**",
		"1. **Tell your users before you upgrade.**",
		"--accept-client-reissue",
		"docker compose -p openvpn-master run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn",
		"`handshake_wrap` must say PASS",
		"**Do not restore the data backup and do not delete `tls-crypt-v2-server.key`.**",
		"Not tested: OpenVPN Connect and Tunnelblick, on any system",
		"A client with OpenSSL 3.5 or newer already negotiated the hybrid key agreement `X25519MLKEM768` with a v0.4.4 server",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("the note lacks %q", want)
		}
	}
	// the note must not name auth SHA256 as a reason for the re-issue, nor say post-quantum is added
	if strings.Contains(note, "because of `auth SHA256`") || strings.Contains(note, "adds post-quantum") {
		t.Errorf("the note overstates what the release does")
	}
	if !strings.Contains(s[:first], "[v0.4.4 → v0.5.0](#v044--v050)") {
		t.Errorf("the index of sections does not list the new section")
	}
}

func TestReadmeAndSlaveComposeSentencesOfV050(t *testing.T) {
	readme, _ := os.ReadFile("README.md")
	if !strings.Contains(string(readme), "**From v0.5.0 config downloads fail with it** (HTTP 503)") {
		t.Errorf("README.md does not say that kubernetes.secrets downloads fail")
	}
	compose, _ := os.ReadFile("docker-compose-slave.yaml")
	if strings.Contains(string(compose), "the tls-auth key") || !strings.Contains(string(compose), "tls-crypt-v2 client key") {
		t.Errorf("docker-compose-slave.yaml still says the slave panel serves the tls-auth key")
	}
}
