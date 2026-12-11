package main

// v0.6.0: the root modes of scripts/upgrade.sh (--root-request; --root-bundle with --root-fingerprint), run for real with a docker in front
// of the real PATH that records every call (the rig of upgrade_v050_test.go, with a stand-in that also answers the root modes). What these
// rows pin is the order of the commands around the installer and what the script says when a step fails; the installer itself, the real
// images and a real v0.5.1 install are the rows of probes/upgrade-sh-root.sh and probes/upgrade-sh-kill.sh.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const rootShim = `#!/bin/sh
echo "docker $*" >> "$SHIM_CALLS"
[ "$1" = "compose" ] && [ "$2" = "version" ] && { echo "Docker Compose version v2.29.0"; exit 0; }
if [ "$1" = "ps" ]; then
  case "$*" in *"label=com.docker.compose.project=$SHIM_PROJECT"*) ;; *) exit 0 ;; esac
  # the read of the root modes: is an openvpn container of the project running
  case "$*" in *"label=com.docker.compose.service=openvpn"*) [ -n "$SHIM_VPN_DOWN" ] || echo vpn0123456789; exit 0 ;; esac
  case "$*" in
    *--format*) for s in $SHIM_SERVICES; do printf '%s\n' "$s"; done ;;
    *) [ -z "$SHIM_SERVICES" ] || echo abc123 ;;
  esac
  exit 0
fi
verb="$6"
case "$verb" in
  config)
    case "$7" in
      -q) exit 0 ;;
      --services) printf 'openvpn\novpn-admin\n'; exit 0 ;;
    esac
    printf 'services:\n  openvpn:\n    image: x\n'; exit 0 ;;
  build) exit 0 ;;
  run)
    case "$*" in
      *--root-check*) echo "The bundle verifies (stand-in)."; exit "${SHIM_CHECK_RC:-0}" ;;
      *--root-install=*)
        env | grep '^OVPN_ROOT_INSTALL_' | sed 's/^/seam-env /' >> "$SHIM_CALLS"
        [ "${SHIM_INSTALL_RC:-0}" = 0 ] || echo "ERROR: the installer stand-in refused." >&2
        exit "${SHIM_INSTALL_RC:-0}" ;;
      *--root-request*) echo "SHA-256 of the request, write it on paper: 00ff"; exit 0 ;;
    esac
    exit 0 ;;
  exec)
    case "$*" in *"command -v nc"*) echo /usr/bin/nc; exit 0 ;; esac
    [ -z "$SHIM_EXEC_FAIL" ] || exit 1
    echo "OpenVPN Version: 2.7.9"; exit 0 ;;
  *) exit 0 ;;
esac
`

const upRootFP = "0756b339aa11bb22cc33dd44ee55ff660756b339aa11bb22cc33dd44ee55ff66"

// a v0.5.x install as the root modes need it: a PKI with its tls-crypt-v2 key, the panel's mount of the easy-rsa directory, and the bundle
// copied to easyrsa_master/root-in/root-bundle
func newRootRig(t *testing.T) *upRig {
	t.Helper()
	r := newUpRig(t, "KEY\n", true)
	// a v0.5.x install has no root yet (newUpRig's PKI has one, for the upgrade of every release)
	if err := os.Remove(filepath.Join(r.easy, "pki", "root-ca.crt")); err != nil {
		t.Fatal(err)
	}
	compose := "services:\n  openvpn:\n    build:\n      context: .\n    volumes:\n      - ./easyrsa_master:/etc/openvpn/easyrsa\n      - ./ccd_master:/etc/openvpn/ccd\n" +
		"  ovpn-admin:\n    image: y\n    volumes:\n      - ./easyrsa_master:/mnt/easyrsa\n      - ./ccd_master:/mnt/ccd\n"
	for p, c := range map[string]string{
		filepath.Join(r.proj, "docker-compose.yaml"):                   compose,
		filepath.Join(r.easy, "root-in", "root-bundle", "root-ca.crt"): "ROOT",
		filepath.Join(r.shim, "docker"):                                rootShim,
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func rootEnv(extra ...string) []string {
	return append([]string{"SHIM_PROJECT=uptest", "SHIM_SERVICES=openvpn ovpn-admin"}, extra...)
}

var rootInstallArgs = []string{"--target-version", "v0.6.0", "--root-bundle", "easyrsa_master/root-in/root-bundle", "--root-fingerprint", upRootFP}

func noCall(t *testing.T, calls []string, what string, words ...string) {
	t.Helper()
	for _, w := range words {
		if i := callIndex(calls, w); i >= 0 {
			t.Errorf("%s: docker was called with %q: %s", what, w, calls[i])
		}
	}
}

func TestUpgradeSh_RootArgumentsAreCheckedBeforeDockerIsAsked(t *testing.T) {
	for name, args := range map[string][]string{
		"bundle without fingerprint": {"--root-bundle", "easyrsa_master/root-in/root-bundle"},
		"fingerprint not 64 hex":     {"--root-bundle", "easyrsa_master/root-in/root-bundle", "--root-fingerprint", "0756b339"},
		"fingerprint alone":          {"--root-fingerprint", upRootFP},
		"request and bundle at once": {"--root-request", "--root-bundle", "easyrsa_master/root-in/root-bundle", "--root-fingerprint", upRootFP},
		"bundle with --backup-only":  {"--root-bundle", "easyrsa_master/root-in/root-bundle", "--root-fingerprint", upRootFP, "--backup-only"},
	} {
		r := newRootRig(t)
		rc, _, stderr, calls := r.run(rootEnv(), append([]string{"--yes"}, args...)...)
		if rc == 0 || !strings.Contains(stderr, "ERROR:") {
			t.Errorf("%s: rc %d, stderr:\n%s", name, rc, stderr)
		}
		if len(calls) > 0 && calls[0] != "" {
			t.Errorf("%s: docker was asked before the arguments were refused: %v", name, calls)
		}
		if len(r.backups()) != 0 {
			t.Errorf("%s: a backup was taken", name)
		}
	}
}

func TestUpgradeSh_RootBundleOutsideTheEasyRsaDirectoryIsRefusedWithNothingChanged(t *testing.T) {
	r := newRootRig(t)
	outside := filepath.Join(r.proj, "root-bundle")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{"--yes", "--root-bundle", outside, "--root-fingerprint", upRootFP}
	rc, _, stderr, calls := r.run(rootEnv(), args...)
	if rc == 0 || !strings.Contains(stderr, "is not inside the easy-rsa directory") || !strings.Contains(stderr, "Nothing was changed") {
		t.Errorf("rc %d, stderr:\n%s", rc, stderr)
	}
	noCall(t, calls, "outside bundle", " run ", " stop ", "up -d", " build")
	if len(r.backups()) != 0 {
		t.Errorf("a backup was taken")
	}
}

func TestUpgradeSh_RootBundleRunsTheCheckTheBackupTheStopTheInstallAndTheRecreateInThatOrder(t *testing.T) {
	r := newRootRig(t)
	rc, stdout, stderr, calls := r.run(rootEnv(), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	check := callIndex(calls, "run -T --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-check --root-fingerprint="+upRootFP)
	stop := callIndex(calls, "-f docker-compose.yaml stop ovpn-admin")
	install := callIndex(calls, "run -T --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint="+upRootFP)
	recreate := callIndex(calls, "up -d --no-build --force-recreate openvpn ovpn-admin")
	mgmt := callIndex(calls, "exec -T openvpn sh -c (printf")
	if check < 0 || stop < 0 || install < 0 || recreate < 0 || mgmt < 0 || !(check < stop && stop < install && install < recreate && recreate < mgmt) {
		t.Errorf("order: check %d, stop %d, install %d, recreate %d, management %d\n%s", check, stop, install, recreate, mgmt, strings.Join(calls, "\n"))
	}
	// the images of --root-request are used: nothing is built or pulled, and the stack is never taken down
	noCall(t, calls, "root install", " build", " pull", " down", "--no-deps openvpn")
	if n := len(r.backups()); n != 1 {
		t.Errorf("%d backups, want 1", n)
	}
	if !strings.Contains(stdout, "Upgrade to v0.6.0 finished: the root is installed") {
		t.Errorf("no end line:\n%s", stdout)
	}
	// the backup is taken after the check: a refusal of the check leaves no archive (the next row); here the plan names the archive
	if !strings.Contains(stdout, "2. backup:     "+filepath.Join(r.proj, "backups", "pre-v0.6.0-")) {
		t.Errorf("the plan does not name the backup path:\n%s", stdout)
	}
	if callIndex(calls, "seam-env") >= 0 {
		t.Errorf("a seam variable reached the installer without being set: %v", calls)
	}
}

func TestUpgradeSh_RootBundleDryRunPrintsEveryStepAndTheBackupPathAndRunsNothing(t *testing.T) {
	r := newRootRig(t)
	rc, stdout, stderr, calls := r.run(rootEnv(), append([]string{"--dry-run"}, rootInstallArgs...)...)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	noCall(t, calls, "dry run", " run ", " stop ", "up -d", " exec ", " build", " pull")
	if len(r.backups()) != 0 {
		t.Errorf("the dry run took a backup")
	}
	if _, err := os.Stat(filepath.Join(r.proj, "backups")); err == nil {
		t.Errorf("the dry run made the backup directory")
	}
	want := []string{"1. check:", "--root-check", "2. backup:", "3. stop panel:", "4. install:", "5. recreate:",
		"+ tar -czf " + filepath.Join(r.proj, "backups", "pre-v0.6.0-"), "+ docker compose -p uptest -f docker-compose.yaml stop ovpn-admin",
		"+ docker compose -p uptest -f docker-compose.yaml up -d --no-build --force-recreate openvpn ovpn-admin", "Dry run finished: nothing was changed or started."}
	last := -1
	for _, w := range want {
		i := strings.Index(stdout, w)
		if i < 0 {
			t.Errorf("the dry run does not print %q:\n%s", w, stdout)
			continue
		}
		if i < last {
			t.Errorf("%q is printed out of order", w)
		}
		last = i
	}
}

func TestUpgradeSh_ARefusalOfTheCheckStopsBeforeTheBackupAndTheStop(t *testing.T) {
	r := newRootRig(t)
	rc, stdout, stderr, calls := r.run(rootEnv("SHIM_CHECK_RC=1"), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc == 0 {
		t.Fatalf("a refused check exited 0\n%s", stdout)
	}
	if !strings.Contains(stderr, "This run changed nothing") || strings.Contains(stderr, "ROLLBACK") {
		t.Errorf("stderr:\n%s", stderr)
	}
	noCall(t, calls, "refused check", " stop ", "up -d")
	n := 0
	for _, c := range calls {
		if strings.Contains(c, "--root-install=") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d runs of the panel binary with --root-install, want 1 (the check): %v", n, calls)
	}
	if len(r.backups()) != 0 {
		t.Errorf("a backup was taken after the check refused")
	}
}

func TestUpgradeSh_AnInstallerThatStopsLeavesTheStackAloneAndSaysRunTheSameCommandAgain(t *testing.T) {
	r := newRootRig(t)
	rc, _, stderr, calls := r.run(rootEnv("SHIM_INSTALL_RC=1"), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc == 0 {
		t.Fatal("a failed install exited 0")
	}
	noCall(t, calls, "failed install", "up -d")
	for _, w := range []string{"THE ROOT INSTALL DID NOT FINISH", "Run the same command again. It finishes what was begun:",
		"--root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <yours>", "names a backup directory (pki/server-backup-<digits>)",
		"Do not delete or rename that backup", "step 14"} {
		if !strings.Contains(stderr, w) {
			t.Errorf("the text lacks %q:\n%s", w, stderr)
		}
	}
	// the v0.5.x rollback (restore the archive, git checkout) is not the way out of an interrupted root install
	for _, bad := range []string{"tar -xzf", "git checkout", "failed-upgrade"} {
		if strings.Contains(stderr, bad) {
			t.Errorf("the text says %q:\n%s", bad, stderr)
		}
	}
	if len(r.backups()) != 1 {
		t.Errorf("%d backups, want 1", len(r.backups()))
	}
}

func TestUpgradeSh_AnOpenvpnThatDoesNotServeAfterTheRecreateIsAnErrorWithThePanelStarted(t *testing.T) {
	r := newRootRig(t)
	rc, _, stderr, calls := r.run(rootEnv("SHIM_EXEC_FAIL=1"), append([]string{"--yes", "--mgmt-timeout", "2"}, rootInstallArgs...)...)
	if rc == 0 {
		t.Fatal("exit 0 with a VPN that does not serve")
	}
	if callIndex(calls, "up -d --no-build --force-recreate openvpn ovpn-admin") < 0 {
		t.Errorf("the panel was not started together with openvpn: %v", calls)
	}
	for _, w := range []string{"the VPN is NOT serving", "THE ROOT IS INSTALLED; THE START DID NOT FINISH"} {
		if !strings.Contains(stderr, w) {
			t.Errorf("stderr lacks %q:\n%s", w, stderr)
		}
	}
}

func TestUpgradeSh_WithTheStackStoppedTheNewOpenvpnIsStartedFirstOnlyWhenAnInstallWasInterrupted(t *testing.T) {
	// no journal: nothing is started for you, nothing changes
	r := newRootRig(t)
	rc, _, stderr, calls := r.run(rootEnv("SHIM_VPN_DOWN=1"), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc == 0 || !strings.Contains(stderr, "no openvpn container of the compose project 'uptest' is running") || !strings.Contains(stderr, "Nothing was changed") {
		t.Errorf("rc %d, stderr:\n%s", rc, stderr)
	}
	noCall(t, calls, "stopped stack, no journal", " run ", "up -d", " stop ")
	// the journal of an interrupted install: the new openvpn first (it waits while the journal is there), then the same sequence
	r2 := newRootRig(t)
	if err := os.WriteFile(filepath.Join(r2.easy, "root-install.journal"), []byte("ovpn-admin root-install journal 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, stdout, stderr, calls := r2.run(rootEnv("SHIM_VPN_DOWN=1"), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	first := callIndex(calls, "up -d --no-build --no-deps openvpn")
	check := callIndex(calls, "--root-check")
	if first < 0 || check < 0 || first > check {
		t.Errorf("the new openvpn is not started before the check: first %d, check %d\n%s", first, check, strings.Join(calls, "\n"))
	}
	// and it is not recreated after the install: it goes on by itself once the journal is gone; the panel is started after its wait
	install := callIndex(calls, "--root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint=")
	mgmt := callIndex(calls, "exec -T openvpn sh -c (printf")
	panel := callIndex(calls, "up -d --no-build --no-deps ovpn-admin")
	if install < 0 || mgmt < 0 || panel < 0 || !(install < mgmt && mgmt < panel) {
		t.Errorf("order after the install: install %d, management %d, panel %d\n%s", install, mgmt, panel, strings.Join(calls, "\n"))
	}
	noCall(t, calls, "the new openvpn started first", "--force-recreate")
	if !strings.Contains(stdout, "0. openvpn:    not running, and the journal of an interrupted install is there") || !strings.Contains(stdout, "5. panel:") {
		t.Errorf("the plan does not say so:\n%s", stdout)
	}
}

func TestUpgradeSh_TheTestSeamReachesTheInstallerOnlyAndOnlyWhenBothVariablesAreSet(t *testing.T) {
	r := newRootRig(t)
	_, _, _, calls := r.run(rootEnv("OVPN_ROOT_INSTALL_PAUSE_AT=step-1"), append([]string{"--yes"}, rootInstallArgs...)...)
	if callIndex(calls, "-e OVPN_ROOT_INSTALL_PAUSE_AT") >= 0 {
		t.Errorf("one variable alone was forwarded: %v", calls)
	}
	r2 := newRootRig(t)
	_, _, _, calls = r2.run(rootEnv("OVPN_ROOT_INSTALL_PAUSE_AT=step-1", "OVPN_ROOT_INSTALL_PAUSE_FILE=/tmp/p"), append([]string{"--yes"}, rootInstallArgs...)...)
	withSeam := callIndex(calls, "-e OVPN_ROOT_INSTALL_PAUSE_AT -e OVPN_ROOT_INSTALL_PAUSE_FILE ovpn-admin /app/ovpn-admin --root-install=")
	if withSeam < 0 || strings.Contains(calls[withSeam], "--root-check") {
		t.Errorf("the seam is not on the install run alone: %v", calls)
	}
	if i := callIndex(calls, "--root-check"); i >= 0 && strings.Contains(calls[i], "OVPN_ROOT_INSTALL") {
		t.Errorf("the seam reached the check: %s", calls[i])
	}
}

func TestUpgradeSh_RootRequestBuildsThenWritesTheRequestAndTouchesNothingElse(t *testing.T) {
	r := newRootRig(t)
	rc, stdout, stderr, calls := r.run(rootEnv(), "--yes", "--target-version", "v0.6.0", "--root-request")
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	build := callIndex(calls, "-f docker-compose.yaml build --pull")
	req := callIndex(calls, "run -T --rm --no-deps ovpn-admin /app/ovpn-admin --root-request")
	if build < 0 || req < 0 || build > req {
		t.Errorf("order: build %d, request %d\n%s", build, req, strings.Join(calls, "\n"))
	}
	noCall(t, calls, "--root-request", " stop ", "up -d", " exec ", "--root-install")
	if len(r.backups()) != 0 {
		t.Errorf("--root-request took a backup")
	}
	if !strings.Contains(stdout, "write it on paper") || !strings.Contains(stdout, "--root-bundle "+filepath.Join(r.easy, "root-in", "root-bundle")) {
		t.Errorf("the output does not pass on the SHA-256 and the next command:\n%s", stdout)
	}
	// and its dry run runs nothing
	r2 := newRootRig(t)
	rc, stdout, _, calls = r2.run(rootEnv(), "--dry-run", "--target-version", "v0.6.0", "--root-request")
	if rc != 0 || !strings.Contains(stdout, "2. request:") {
		t.Errorf("rc %d:\n%s", rc, stdout)
	}
	noCall(t, calls, "--root-request --dry-run", " run ", " build", " stop ", "up -d")
}

func TestUpgradeSh_TheHelpSaysWhatTheRootUpgradeDoesForClientsAndWhenItIsFinished(t *testing.T) {
	needBash(t)
	b, err := exec.Command("bash", "scripts/upgrade.sh", "--help").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, w := range []string{"--root-request", "--root-bundle DIR", "--root-fingerprint HEX", "Your users keep their config files",
		"Each connected tunnel drops once", "run the same command again", "Confirm it in the panel", "closes it by itself at the first start",
		"ends in less than 30 days"} {
		if !strings.Contains(out, w) {
			t.Errorf("--help lacks %q", w)
		}
	}
	for _, bad := range []string{"always", "never drops", "guarantee", "zero downtime", "no downtime"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("--help promises %q", bad)
		}
	}
}
