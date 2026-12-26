package main

// v0.6.0: the root modes of scripts/upgrade.sh (--root-request; --root-bundle with --root-fingerprint), run for real with a docker in front
// of the real PATH that records every call (the rig of upgrade_v050_test.go, with a stand-in that also answers the root modes). What these
// rows pin is the order of the commands around the installer and what the script says when a step fails; the installer itself, the real
// images and a real v0.5.1 install are the rows of probes/upgrade-sh-root.sh and probes/upgrade-sh-kill.sh.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
# the live mounts of the openvpn container (several compose files only): none, or a docker that cannot tell
[ "$1" = "inspect" ] && { [ -z "$SHIM_INSPECT_FAIL" ] || { echo "Error: inspect stand-in failed" >&2; exit 1; }; exit 0; }
` + shimSkipFiles + `
case "$verb" in
  config)
    case "$2" in
      -q) exit 0 ;;
      --services) ` + shimServices + `; exit 0 ;;
    esac
    ` + shimConfig + `; exit 0 ;;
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

// a resumed install: the archive of this run holds the half-installed PKI, so no text may pass it off as the backup from before the install,
// and every text names the one that is (the first run's). A run that is not a resume says what it said before.
func TestUpgradeSh_AResumedRootInstallDoesNotCallItsArchiveTheBackupFromBeforeTheInstall(t *testing.T) {
	const (
		plain   = "The backup of this run is: "
		notPre  = "It holds the half-installed PKI with the installer's journal, not the data from before the install."
		keep    = "Keep the backup of the first run, the one that the interrupted run named: it is the only one from before the install."
		endLine = "Upgrade to v0.6.0 finished: the root is installed and the stack runs on the new images."
	)
	for name, rw := range map[string]struct {
		env   []string
		fails bool
		block string // the block of the resume text that is printed
	}{
		"finishes":                 {},
		"stops again":              {[]string{"SHIM_INSTALL_RC=1"}, true, "THE ROOT INSTALL DID NOT FINISH"},
		"installs, does not start": {[]string{"SHIM_EXEC_FAIL=1"}, true, "THE ROOT IS INSTALLED; THE START DID NOT FINISH"},
	} {
		for _, resumed := range []bool{true, false} {
			t.Run(name+map[bool]string{true: ", resumed", false: ", first run"}[resumed], func(t *testing.T) {
				r := newRootRig(t)
				if resumed {
					r.write("easyrsa_master/root-install.journal", "ovpn-admin root-install journal 1\n")
					r.write("easyrsa_master/root-install.tmp/ca-chain.crt", "CHAIN")
				}
				rc, stdout, stderr, _ := r.run(rootEnv(rw.env...), append([]string{"--yes", "--mgmt-timeout", "2"}, rootInstallArgs...)...)
				if (rc != 0) != rw.fails || len(r.backups()) != 1 {
					t.Fatalf("rc %d, backups %v\n%s\n%s", rc, r.backups(), stdout, stderr)
				}
				archive := filepath.Join(mustEvalSymlinks(t, r.proj), "backups", filepath.Base(r.backups()[0]))
				// the text that names the archive: the resume block on stderr, or what follows the end line on stdout
				text, start := stderr, rw.block
				if !rw.fails {
					text, start = stdout, endLine
				}
				i := strings.Index(text, start)
				if i < 0 {
					t.Fatalf("no %q:\n%s\n%s", start, stdout, stderr)
				}
				text = text[i:]
				b, err := exec.Command("tar", "-tzf", r.backups()[0]).Output()
				if err != nil || strings.Contains(string(b), "root-install.journal") != resumed || strings.Contains(string(b), "root-install.tmp/") != resumed {
					t.Errorf("the contents of the archive: %v\n%s", err, b)
				}
				want, bad := []string{plain + archive + "\n"}, []string{"resume-run archive", notPre, keep}
				if !rw.fails {
					want = []string{endLine + " Backup kept at: " + archive + "\n"}
				} else if strings.Contains(rw.block, "INSTALL DID NOT FINISH") {
					want = append(want, "Keep it: it is the backup from before the install.")
				}
				if resumed {
					want, bad = []string{"The resume-run archive (the backup that this run took) is: " + archive + "\n", notPre, keep}, []string{plain, "Backup kept at", "Keep it:"}
				}
				for _, w := range want {
					if !strings.Contains(text, w) {
						t.Errorf("the text lacks %q:\n%s", w, text)
					}
				}
				for _, w := range bad {
					if strings.Contains(text, w) {
						t.Errorf("the text says %q:\n%s", w, text)
					}
				}
			})
		}
	}
}

// the rollback text says what the archive of this run really holds: the tls-crypt-v2 server key, when it was there before the backup (every
// upgrade from v0.5.0 on), or not, when it was made after it (by this run, or by the first start of a data directory without a PKI)
func TestUpgradeSh_TheRollbackSaysWhetherTheBackupHoldsTheServerKey(t *testing.T) {
	const (
		stepHas   = "  # 2. keep the data as it is: this run did not touch the tls-crypt-v2 server key. The backup holds the same tls-crypt-v2-server.key; restore it only if the data itself is damaged (see below).\n"
		dataHas   = "Only if the data itself is damaged: restore the backup. It holds the tls-crypt-v2-server.key, so restoring it does not cause a second re-issue:\n"
		stepHasNo = "  # 2. keep the data as it is. Do NOT restore the backup: it has no tls-crypt-v2-server.key. Without that key every config downloaded since this upgrade stops working, and you re-issue all of them a second time.\n"
		dataHasNo = "Only if the data itself is damaged: restore the backup, and know that it has no tls-crypt-v2-server.key, so the next upgrade makes a new one and every config downloaded since this upgrade stops working (a second re-issue):\n"
	)
	keyAtUp := strings.Replace(upShim, "  build) exit", "  up) mkdir -p \"$(dirname \"$SHIM_KEY_PATH\")\"; echo KEY > \"$SHIM_KEY_PATH\"; exit 0 ;;\n  build) exit", 1)
	for name, rw := range map[string]struct {
		rig  func() *upRig
		env  []string
		args []string
		has  bool
	}{
		"the key was there":                 {func() *upRig { return newUpRig(t, "KEY\n", true) }, nil, nil, true},
		"the key was there, a proxy master": {func() *upRig { return newProxyRig(t, true) }, proxyEnv(), withFiles(proxyFiles), true},
		"this run made the key":             {func() *upRig { return newUpRig(t, "", true) }, []string{"SHIM_MAKE_KEY=1"}, []string{"--accept-client-reissue"}, false},
		"the first start of an empty data directory made the key": {func() *upRig {
			r := newUpRig(t, "", false)
			if err := os.WriteFile(filepath.Join(r.shim, "docker"), []byte(keyAtUp), 0o755); err != nil {
				t.Fatal(err)
			}
			return r
		}, nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := rw.rig()
			r.health = "http://127.0.0.1:1/ping" // answers nothing
			rc, stdout, stderr, _ := r.run(rw.env, append([]string{"--yes", "--health-timeout", "1"}, rw.args...)...)
			if rc == 0 || len(r.backups()) != 1 {
				t.Fatalf("rc %d, backups %v\n%s\n%s", rc, r.backups(), stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")); err != nil {
				t.Fatalf("the row has no key after the run: %v", err)
			}
			b, err := exec.Command("tar", "-tzf", r.backups()[0]).Output()
			if err != nil || strings.Contains(string(b), "easyrsa_master/pki/tls-crypt-v2-server.key\n") != rw.has {
				t.Errorf("the archive holds the key: want %v (%v)\n%s", rw.has, err, b)
			}
			want, bad := []string{stepHasNo, dataHasNo}, []string{stepHas, dataHas}
			if rw.has {
				want, bad = bad, []string{"it has no tls-crypt-v2-server.key", "Do NOT restore the backup", "you re-issue all of them", "(a second re-issue)"}
			}
			for _, w := range append(want, "  tar -xzf "+filepath.Join(mustEvalSymlinks(t, r.proj), "backups", filepath.Base(r.backups()[0]))+" -C ") {
				if strings.Count(stderr, w) != 1 {
					t.Errorf("the rollback has %d of %q, want 1:\n%s", strings.Count(stderr, w), w, stderr)
				}
			}
			for _, w := range bad {
				if strings.Contains(stderr, w) {
					t.Errorf("the rollback says %q:\n%s", w, stderr)
				}
			}
		})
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

// ---- v0.7.4: a master that runs the sync proxy, and a stack started from several compose files. The rig is the one above with a second compose
// file: the shipped docker-compose.sync-proxy.yaml, read from this repository, with its two required variables in .env. What these rows pin is
// the argv: which command, with which files, in which order. That a container really ends up in the new network namespace is not visible here.

var proxyFiles = []string{"docker-compose.yaml", "docker-compose.sync-proxy.yaml"}

// withFiles names every compose file, in order, in front of the other arguments
func withFiles(files []string, args ...string) []string {
	var out []string
	for _, f := range files {
		out = append(out, "--compose-file", f)
	}
	return append(out, args...)
}

// hasRoot: the master was given its root already (the path of every release); without it the root modes start from here
func newProxyRig(t *testing.T, hasRoot bool) *upRig {
	t.Helper()
	r := newRootRig(t)
	overlay, err := os.ReadFile("docker-compose.sync-proxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r.write("docker-compose.sync-proxy.yaml", string(overlay))
	r.write(".env", "OVPN_SYNC_PROXY_CONF=/srv/proxy/ovpn-sync.conf\nOVPN_SYNC_TLS_DIR=/srv/proxy/tls\n")
	if hasRoot {
		r.write("easyrsa_master/pki/root-ca.crt", "ROOT")
	}
	return r
}

// write puts a file into the project dir
func (r *upRig) write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.proj, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// a proxy master as the shipped files make it: the image of the proxy is built (SHIM_PROXY_BUILD)
func proxyEnv(extra ...string) []string {
	return rootEnv(append([]string{"SHIM_SERVICES=openvpn ovpn-admin sync-proxy", "SHIM_CONFIG_SERVICES=openvpn ovpn-admin sync-proxy", "SHIM_PROXY_BUILD=1"}, extra...)...)
}

const shippedProxyImage = "    build:\n      context: .\n      dockerfile: Dockerfile.sync-proxy\n    image: sync-proxy:local\n"

// registryProxy is the shipped overlay with a registry image for the proxy instead of the build: a file of the operator's own, or the one of
// v0.7.3 and older
func registryProxy(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("docker-compose.sync-proxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), shippedProxyImage) != 1 {
		t.Fatalf("docker-compose.sync-proxy.yaml does not build the proxy with\n%s", shippedProxyImage)
	}
	return strings.Replace(string(b), shippedProxyImage, "    image: registry.example/nginx:1\n", 1)
}

// the words every compose call of a run starts with
func composeWords(project string, files ...string) string {
	return "docker compose -p " + project + " -f " + strings.Join(files, " -f ") + " "
}

// assertEveryComposeCallCarriesTheList: every recorded compose call except "compose version" has -p PROJECT and one -f per file, in order, and
// nothing between them and the verb
func assertEveryComposeCallCarriesTheList(t *testing.T, calls []string, project string, files ...string) {
	t.Helper()
	want, n := composeWords(project, files...), 0
	for _, c := range calls {
		if !isComposeCall(c) || c == "docker compose version" {
			continue
		}
		n++
		if !strings.HasPrefix(c, want) || strings.HasPrefix(c, want+"-f ") {
			t.Errorf("a compose call does not carry %q: %q", strings.TrimSpace(want), c)
		}
	}
	if n == 0 {
		t.Errorf("no compose call was recorded: %v", calls)
	}
}

// the same for every command line that the run printed (plan, dry run, rollback and resume text)
func assertEveryPrintedCommandCarriesTheList(t *testing.T, text, project string, files ...string) {
	t.Helper()
	want := strings.TrimSpace(composeWords(project, files...))
	got := regexp.MustCompile(`docker compose -p `+regexp.QuoteMeta(project)+`(?: -f \S+)*`).FindAllString(text, -1)
	if len(got) == 0 {
		t.Errorf("no compose command was printed:\n%s", text)
	}
	for _, g := range got {
		if g != want {
			t.Errorf("a printed command names %q, want %q", g, want)
		}
	}
}

// callsWith returns the recorded calls that contain the text
func callsWith(calls []string, text string) []string {
	var out []string
	for _, c := range calls {
		if strings.Contains(c, text) {
			out = append(out, c)
		}
	}
	return out
}

// Every mode, and in every mode every command: the list of files is in each call and in each printed line. "sites" are the verbs that the row
// must have reached, so that a row that stops early does not pass for want of calls.
func TestUpgradeSh_EveryComposeCallCarriesEveryFileInOrder(t *testing.T) {
	bundle := append([]string{"--yes"}, rootInstallArgs...)
	type row struct {
		root    bool // the master has its root
		noKey   bool // the tls-crypt-v2 server key has to be made: the init command runs
		journal bool // an interrupted install
		third   bool // a third compose file
		env     []string
		args    []string
		fails   bool
		sites   []string
		printed []string
	}
	for name, rw := range map[string]row{
		"main": {root: true, noKey: true, args: []string{"--yes", "--accept-client-reissue"},
			sites: []string{"config -q", "config --services", "build --pull", "run --rm --no-deps --entrypoint", "up -d --no-deps openvpn", "exec -T openvpn", "up -d --no-deps --force-recreate ovpn-admin sync-proxy", "ps"}},
		"main, three files": {root: true, third: true, args: []string{"--yes"}, sites: []string{"build --pull", "up -d --no-deps openvpn"}},
		"main, dry run":     {root: true, args: []string{"--dry-run"}, sites: []string{"config --services"}, printed: []string{"exec -T openvpn"}},
		"backup only":       {root: true, args: []string{"--yes", "--backup-only"}, sites: []string{"config --services"}},
		"root request":      {args: []string{"--yes", "--root-request"}, sites: []string{"build --pull", "--root-request"}},
		"root bundle": {args: bundle,
			sites: []string{"--root-check", "stop ovpn-admin", "--root-install=", "up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy", "exec -T openvpn"}},
		"root bundle, dry run": {args: append([]string{"--dry-run"}, rootInstallArgs...), sites: []string{"config --services"}, printed: []string{"--root-check", "stop ovpn-admin"}},
		"start first": {journal: true, env: []string{"SHIM_VPN_DOWN=1"}, args: bundle,
			sites: []string{"up -d --no-build --no-deps openvpn", "--root-check", "up -d --no-build --no-deps --force-recreate ovpn-admin sync-proxy"}},
		"failed wait": {root: true, env: []string{"SHIM_EXEC_FAIL=1"}, args: []string{"--yes", "--mgmt-timeout", "2"}, fails: true,
			sites: []string{"ps -a -q openvpn", "logs --no-color", "ps -a"}, printed: []string{" stop\n", "--force-recreate openvpn ovpn-admin sync-proxy"}},
		"failed wait, root bundle": {env: []string{"SHIM_EXEC_FAIL=1"}, args: append([]string{"--mgmt-timeout", "2"}, bundle...), fails: true,
			sites: []string{"logs --no-color"}, printed: []string{" logs openvpn)", " up -d openvpn\n", " up -d --no-deps --force-recreate ovpn-admin sync-proxy\n"}},
		"failed install": {env: []string{"SHIM_INSTALL_RC=1"}, args: bundle, fails: true, sites: []string{"--root-install="},
			printed: []string{" --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.6.0 --root-bundle "}},
	} {
		t.Run(name, func(t *testing.T) {
			r, files := newProxyRig(t, rw.root), proxyFiles
			if rw.noKey {
				if err := os.Remove(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")); err != nil {
					t.Fatal(err)
				}
			}
			if rw.journal {
				r.write("easyrsa_master/root-install.journal", "ovpn-admin root-install journal 1\n")
			}
			if rw.third {
				files = append(append([]string{}, files...), "docker-compose.extra.yaml")
				r.write("docker-compose.extra.yaml", "services:\n  openvpn:\n    environment:\n      LOG: x\n")
			}
			rc, stdout, stderr, calls := r.run(proxyEnv(rw.env...), withFiles(files, rw.args...)...)
			if (rc != 0) != rw.fails {
				t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
			}
			assertEveryComposeCallCarriesTheList(t, calls, "uptest", files...)
			// the shipped proxy file builds its image: in no mode is anything pulled
			noCall(t, calls, name, " pull")
			if name != "backup only" { // it prints no compose command
				assertEveryPrintedCommandCarriesTheList(t, stdout+stderr, "uptest", files...)
			}
			for _, s := range rw.sites {
				if len(callsWith(calls, composeWords("uptest", files...)+s)) == 0 && len(callsWith(calls, s)) == 0 {
					t.Errorf("the row did not reach the command %q:\n%s", s, strings.Join(calls, "\n"))
				}
			}
			for _, p := range rw.printed {
				if !strings.Contains(stdout+stderr, p) {
					t.Errorf("the run did not print %q:\n%s\n%s", p, stdout, stderr)
				}
			}
		})
	}
}

// Several files and no service sync-proxy: only the list of files is new, the commands are those of every release
func TestUpgradeSh_WithoutAProxyTheStartCommandsAreUnchanged(t *testing.T) {
	for name, second := range map[string]string{
		"an overlay of another name": "docker-compose.extra.yaml",
		// the name of the shipped proxy file proves nothing: this one defines no proxy
		"an overlay that is called like the proxy file": "docker-compose.sync-proxy.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			r, files := newProxyRig(t, true), []string{"docker-compose.yaml", second}
			r.write(second, "services:\n  openvpn:\n    environment:\n      LOG: x\n")
			rc, stdout, stderr, calls := r.run(rootEnv(), withFiles(files, "--yes")...)
			if rc != 0 {
				t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
			}
			ups := callsWith(calls, " up ")
			want := []string{composeWords("uptest", files...) + "up -d --no-deps openvpn", composeWords("uptest", files...) + "up -d --no-deps ovpn-admin"}
			if strings.Join(ups, "\n") != strings.Join(want, "\n") {
				t.Errorf("the start commands are\n%s\nwant\n%s", strings.Join(ups, "\n"), strings.Join(want, "\n"))
			}
			noCall(t, calls, name, "--force-recreate", " pull")
			if strings.Contains(stdout, "sync proxy:") || !strings.Contains(stdout, "compose files: docker-compose.yaml, "+second+" (merged in this order)\n") {
				t.Errorf("the plan:\n%s", stdout)
			}
		})
	}
}

// The panel and the proxy start after the management interface has answered. It does not answer here: after the fetch no command names the proxy
// or starts the panel, and the rollback text brings all three back in one command, with both files.
func TestUpgradeSh_TheProxyIsNotTouchedBeforeTheManagementInterfaceAnswers(t *testing.T) {
	r := newProxyRig(t, true)
	rc, stdout, stderr, calls := r.run(proxyEnv("SHIM_EXEC_FAIL=1"), withFiles(proxyFiles, "--yes", "--mgmt-timeout", "2")...)
	if rc == 0 {
		t.Fatalf("exit 0 although the management interface never answered\n%s", stdout)
	}
	fetched := callIndex(calls, "build --pull")
	vpn := callIndex(calls, "up -d --no-deps openvpn")
	if fetched < 0 || vpn < 0 || fetched > vpn {
		t.Fatalf("fetch %d, start of openvpn %d:\n%s", fetched, vpn, strings.Join(calls, "\n"))
	}
	for _, c := range calls[fetched+1:] {
		words := strings.TrimPrefix(c, composeWords("uptest", proxyFiles...))
		if callHasWord(words, "sync-proxy") || (callHasWord(words, "up") && callHasWord(words, "ovpn-admin")) {
			t.Errorf("a dependant was touched before the management interface answered: %q", c)
		}
	}
	dc := composeWords("uptest", proxyFiles...)
	for _, w := range []string{"  " + dc + "stop\n", "  " + dc + "build\n  " + dc + "up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy\n"} {
		if !strings.Contains(stderr, w) {
			t.Errorf("the rollback text lacks %q:\n%s", w, stderr)
		}
	}
	// a stack of registry images, the proxy's too, is pulled, not built
	r = newProxyRig(t, true)
	b, err := os.ReadFile(filepath.Join(r.proj, "docker-compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	registryBase := strings.Replace(string(b), "    build:\n      context: .\n", "    image: x\n", 1)
	r.write("docker-compose.yaml", registryBase)
	r.write("docker-compose.sync-proxy.yaml", registryProxy(t))
	rc, _, stderr, calls = r.run(proxyEnv("SHIM_EXEC_FAIL=1", "SHIM_REGISTRY_BASE=1", "SHIM_PROXY_BUILD="), withFiles(proxyFiles, "--yes", "--mgmt-timeout", "2")...)
	if w := "  " + dc + "pull\n  " + dc + "up -d --force-recreate openvpn ovpn-admin sync-proxy\n"; rc == 0 || !strings.Contains(stderr, w) {
		t.Errorf("rc %d, the rollback text of a pull stack lacks %q:\n%s", rc, w, stderr)
	}
	if got := callsWith(calls, " pull"); len(got) != 1 || !strings.HasSuffix(got[0], " pull") {
		t.Errorf("a pull stack is fetched with one pull of everything: %v", got)
	}
	noCall(t, calls, "a pull stack", " build")
	// registry images in the base file and the shipped proxy file: the proxy is built, the other two are pulled, also on the way back
	r = newProxyRig(t, true)
	r.write("docker-compose.yaml", registryBase)
	rc, _, stderr, _ = r.run(proxyEnv("SHIM_EXEC_FAIL=1", "SHIM_REGISTRY_BASE=1"), withFiles(proxyFiles, "--yes", "--mgmt-timeout", "2")...)
	if w := "  " + dc + "build\n  " + dc + "pull openvpn ovpn-admin\n  " + dc + "up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy\n"; rc == 0 || !strings.Contains(stderr, w) {
		t.Errorf("rc %d, the rollback text of a registry stack with the shipped proxy file lacks %q:\n%s", rc, w, stderr)
	}
}

func TestUpgradeSh_RootRequestOnAProxyMasterRecreatesNothing(t *testing.T) {
	r := newProxyRig(t, false)
	args := withFiles(proxyFiles, "--target-version", "v0.6.0", "--root-request")
	rc, stdout, stderr, calls := r.run(proxyEnv(), append([]string{"--yes"}, args...)...)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	dc := composeWords("uptest", proxyFiles...)
	build, req := callIndex(calls, dc+"build --pull"), callIndex(calls, dc+"run -T --rm --no-deps ovpn-admin /app/ovpn-admin --root-request")
	if build < 0 || build > req {
		t.Errorf("order: build %d, request %d\n%s", build, req, strings.Join(calls, "\n"))
	}
	noCall(t, calls, "the shipped proxy file", " pull")
	for _, c := range calls {
		if isComposeCall(c) && callHasWord(strings.TrimPrefix(c, dc), "up", "stop", "restart", "start", "down", "exec") {
			t.Errorf("--root-request touched the stack: %q", c)
		}
	}
	if len(r.backups()) != 0 {
		t.Errorf("--root-request took a backup")
	}
	if !strings.Contains(stdout, "1. build:      "+dc+"build --pull\n2. request: ") {
		t.Errorf("the build must be the only image step of the plan:\n%s", stdout)
	}
}

func TestUpgradeSh_RootBundleOnAProxyMasterRecreatesAllThreeInOneCommand(t *testing.T) {
	r := newProxyRig(t, false)
	rc, stdout, stderr, calls := r.run(proxyEnv(), withFiles(proxyFiles, append([]string{"--yes"}, rootInstallArgs...)...)...)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	dc := composeWords("uptest", proxyFiles...)
	recreate := dc + "up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy"
	last := -1
	for _, w := range []string{"--root-check", dc + "stop ovpn-admin", "--root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint=", recreate, "exec -T openvpn sh -c (printf"} {
		i := callIndex(calls, w)
		if i <= last {
			t.Errorf("%q is call %d, after call %d:\n%s", w, i, last, strings.Join(calls, "\n"))
		}
		last = i
	}
	if ups := callsWith(calls, " up "); len(ups) != 1 || ups[0] != recreate {
		t.Errorf("want one up, %q: %v", recreate, ups)
	}
	if stops := callsWith(calls, " stop"); len(stops) != 1 || stops[0] != dc+"stop ovpn-admin" {
		t.Errorf("the stop names the panel only: %v", stops)
	}
	// the backup is between the check and the stop
	check, backup, stop := strings.Index(stdout, "The bundle verifies"), strings.Index(stdout, "backup archive:"), strings.Index(stdout, "+ "+dc+"stop ovpn-admin")
	if check < 0 || !(check < backup && backup < stop) || len(r.backups()) != 1 {
		t.Errorf("order: check %d, backup %d, stop %d, %d archives\n%s", check, backup, stop, len(r.backups()), stdout)
	}
	for _, w := range []string{"stop ovpn-admin   (the VPN and the sync proxy keep running; slaves get 502 until step 5)\n", "5. recreate:   " + recreate + "   (every tunnel drops once)\n"} {
		if !strings.Contains(stdout, w) {
			t.Errorf("the plan lacks %q:\n%s", w, stdout)
		}
	}
}

func TestUpgradeSh_RootBundleStartFirstOnAProxyMasterDoesNotRecreateOpenvpn(t *testing.T) {
	r := newProxyRig(t, false)
	r.write("easyrsa_master/root-install.journal", "ovpn-admin root-install journal 1\n")
	rc, stdout, stderr, calls := r.run(proxyEnv("SHIM_VPN_DOWN=1"), withFiles(proxyFiles, append([]string{"--yes"}, rootInstallArgs...)...)...)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	dc := composeWords("uptest", proxyFiles...)
	want := []string{dc + "up -d --no-build --no-deps openvpn", dc + "up -d --no-build --no-deps --force-recreate ovpn-admin sync-proxy"}
	if ups := callsWith(calls, " up "); strings.Join(ups, "\n") != strings.Join(want, "\n") {
		t.Errorf("the up commands are\n%s\nwant\n%s", strings.Join(ups, "\n"), strings.Join(want, "\n"))
	}
	// the panel and the proxy after the wait for the openvpn that was started first
	if probe, deps := callIndex(calls, "exec -T openvpn sh -c (printf"), callIndex(calls, want[1]); probe < 0 || probe > deps {
		t.Errorf("the management interface was asked at %d, the dependants started at %d", probe, deps)
	}
	noCall(t, calls, "start first", "--force-recreate openvpn")
	if !strings.Contains(stdout, "5. panel:      "+want[1]+"   (after the wait below") {
		t.Errorf("the plan:\n%s", stdout)
	}
}

// ---- the backup and the variables, read from all the files

const movedPKI = "alternate-pki.yaml"

func overlayMounts(vpn, panel []string) string {
	block := func(ms []string) string {
		if len(ms) == 0 {
			return "    environment:\n      LOG: x\n"
		}
		return "    volumes:\n      - " + strings.Join(ms, "\n      - ") + "\n"
	}
	return "services:\n  openvpn:\n" + block(vpn) + "  ovpn-admin:\n" + block(panel)
}

// an overlay that moves the PKI: the later file wins per target, so the archive holds the directory the stack uses, and the key check looks there
func TestUpgradeSh_TheBackupFollowsTheLaterFile(t *testing.T) {
	overlay := overlayMounts([]string{"./alternate-pki:/etc/openvpn/easyrsa"}, []string{"./alternate-pki:/mnt/easyrsa"})
	for name, body := range map[string]string{
		"the overlay":                          overlay,
		"the overlay without a last line feed": strings.TrimSuffix(overlay, "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newProxyRig(t, true)
			r.write(movedPKI, body)
			for _, f := range []string{"ca.crt", "issued/server.crt", "root-ca.crt", "tls-crypt-v2-server.key"} {
				r.write("alternate-pki/pki/"+f, "MOVED")
			}
			// the base file's directory would be refused for its missing key, if the script looked there
			if err := os.Remove(filepath.Join(r.easy, "pki", "tls-crypt-v2-server.key")); err != nil {
				t.Fatal(err)
			}
			rc, stdout, stderr, _ := r.run(rootEnv(), withFiles([]string{"docker-compose.yaml", movedPKI}, "--yes", "--backup-only")...)
			if rc != 0 || len(r.backups()) != 1 {
				t.Fatalf("rc %d, backups %v\n%s\n%s", rc, r.backups(), stdout, stderr)
			}
			if !strings.Contains(stdout, "found "+filepath.Join(r.proj, "alternate-pki", "pki", "tls-crypt-v2-server.key")) {
				t.Errorf("the key check did not read alternate-pki/pki:\n%s", stdout)
			}
			b, err := exec.Command("tar", "-tzf", r.backups()[0]).Output()
			list := string(b)
			if err != nil || !strings.Contains(list, "alternate-pki/pki/ca.crt") || !strings.Contains(list, "ccd_master/") || strings.Contains(list, "easyrsa_master") {
				t.Errorf("the archive must hold alternate-pki and ccd_master and not easyrsa_master: %v\n%s", err, list)
			}
		})
	}
}

// assertStoppedInPreflight: refused by a check of the files, after the guard: nothing but reads ran, no plan, no backup, no file written
func assertStoppedInPreflight(t *testing.T, r *upRig, before []string, rc int, stdout, stderr string, calls []string, want ...string) {
	t.Helper()
	if rc != 1 {
		t.Errorf("rc %d, want 1\n%s\n%s", rc, stdout, stderr)
	}
	for _, w := range append(want, "Nothing was changed.", "No backup was taken and nothing was changed") {
		if !strings.Contains(stderr, w) {
			t.Errorf("the refusal lacks %q:\n%s", w, stderr)
		}
	}
	if strings.Contains(stdout, "== Plan") {
		t.Errorf("the plan was printed before the refusal:\n%s", stdout)
	}
	noCall(t, calls, "refused", " build", " pull", " run ", " up ", " exec ", " stop", " down", " rm", " create", " start")
	if after := gateTreeState(t, r.proj); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Errorf("the refusal changed the project:\nbefore %v\nafter  %v", before, after)
	}
}

func TestUpgradeSh_AnOverlayThatMovesOnlyOneSideOfThePKIIsRefused(t *testing.T) {
	for name, rw := range map[string]struct{ body, want string }{
		"the PKI of openvpn only":       {overlayMounts([]string{"./other:/etc/openvpn/easyrsa"}, nil), "two different easy-rsa directories, {proj}/other into openvpn and {proj}/easyrsa_master into ovpn-admin"},
		"the PKI of the panel only":     {overlayMounts(nil, []string{"./other:/mnt/easyrsa"}), "two different easy-rsa directories, {proj}/easyrsa_master into openvpn and {proj}/other into ovpn-admin"},
		"the ccd directory of one side": {overlayMounts([]string{"./other:/etc/openvpn/ccd"}, nil), "two different ccd directories, {proj}/other into openvpn and {proj}/ccd_master into ovpn-admin"},
	} {
		for _, mode := range [][]string{{"--yes"}, {"--yes", "--backup-only"}, {"--dry-run"}} {
			t.Run(name+" "+strings.Join(mode, " "), func(t *testing.T) {
				r := newProxyRig(t, true)
				r.write(movedPKI, rw.body)
				r.write("other/x", "x")
				before := gateTreeState(t, r.proj)
				rc, stdout, stderr, calls := r.run(rootEnv(), withFiles([]string{"docker-compose.yaml", movedPKI}, mode...)...)
				assertStoppedInPreflight(t, r, before, rc, stdout, stderr, calls, "the compose files (docker-compose.yaml, alternate-pki.yaml) mount "+strings.ReplaceAll(rw.want, "{proj}", r.proj))
			})
		}
	}
}

func TestUpgradeSh_ALongFormMountInAMultiFileRunIsRefused(t *testing.T) {
	long := func(target string) string {
		return "services:\n  openvpn:\n    volumes:\n      - type: bind\n        source: ./other\n        " + target
	}
	for name, rw := range map[string]struct{ body, target string }{
		"plain":               {long("target: /etc/openvpn/easyrsa\n"), "/etc/openvpn/easyrsa"},
		"quoted":              {long("target: \"/etc/openvpn/ccd\"\n"), "/etc/openvpn/ccd"},
		"with a comment":      {long("target: '/etc/openvpn/audit' # login history\n"), "/etc/openvpn/audit"},
		"the panel's":         {long("target: /mnt/easyrsa\n"), "/mnt/easyrsa"},
		"no last line feed":   {long("target: /mnt/ccd"), "/mnt/ccd"},
		"target as first key": {"services:\n  openvpn:\n    volumes:\n      - target: /mnt/audit\n        source: ./other\n        type: bind\n", "/mnt/audit"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newProxyRig(t, true)
			r.write(movedPKI, rw.body)
			before := gateTreeState(t, r.proj)
			rc, stdout, stderr, calls := r.run(rootEnv(), withFiles([]string{"docker-compose.yaml", movedPKI}, "--yes")...)
			assertStoppedInPreflight(t, r, before, rc, stdout, stderr, calls, "alternate-pki.yaml mounts "+rw.target+" in the long form (type/source/target)", "- SOURCE:TARGET")
		})
	}
	// a long-form mount of anything else is not the script's business
	r := newProxyRig(t, true)
	r.write(movedPKI, long("target: /etc/openvpn/easyrsa-extra\n"))
	if rc, stdout, stderr, _ := r.run(rootEnv(), withFiles([]string{"docker-compose.yaml", movedPKI}, "--yes")...); rc != 0 {
		t.Errorf("a long-form mount of another target: rc %d\n%s\n%s", rc, stdout, stderr)
	}
}

func TestUpgradeSh_RequiredVariablesOfEveryFileAreChecked(t *testing.T) {
	r := newProxyRig(t, true)
	r.write(".env", "OVPN_SYNC_PROXY_CONF=/srv/proxy/ovpn-sync.conf\n")
	rc, stdout, stderr, calls := r.run(proxyEnv(), withFiles(proxyFiles, "--yes")...)
	if want := "requires these variables and they are not set in the environment or in " + r.proj + "/.env: OVPN_SYNC_TLS_DIR (see UPGRADING.md)"; rc != 1 || !strings.Contains(stderr, want) {
		t.Errorf("rc %d, stderr lacks %q:\n%s", rc, want, stderr)
	}
	if strings.Contains(stdout, "== Plan") || len(r.backups()) != 0 || len(callsWith(calls, "docker compose -p")) != 0 {
		t.Errorf("the run went on without the variable: %v\n%s", calls, stdout)
	}
	// set in .env (the first run changed nothing) or in the environment: the run goes on
	if rc, stdout, stderr, _ := r.run(proxyEnv("OVPN_SYNC_TLS_DIR=/srv/proxy/tls"), withFiles(proxyFiles, "--yes", "--backup-only")...); rc != 0 {
		t.Errorf("the variable in the environment: rc %d\n%s\n%s", rc, stdout, stderr)
	}
	r = newProxyRig(t, true)
	if rc, stdout, stderr, _ := r.run(proxyEnv(), withFiles(proxyFiles, "--yes")...); rc != 0 {
		t.Errorf("both variables in .env: rc %d\n%s\n%s", rc, stdout, stderr)
	}
}

// several files and a docker that cannot tell the live mounts: the script does not guess that the backup is the right one
func TestUpgradeSh_WhenTheMountsOfOpenvpnCannotBeReadAMultiFileRunStops(t *testing.T) {
	r := newProxyRig(t, true)
	before := gateTreeState(t, r.proj)
	rc, stdout, stderr, calls := r.run(proxyEnv("SHIM_INSPECT_FAIL=1"), withFiles(proxyFiles, "--yes")...)
	assertStoppedInPreflight(t, r, before, rc, stdout, stderr, calls, "could not read the mounts of the openvpn container")
	// one file: the mounts are not asked for, as before
	r = newProxyRig(t, true)
	rc, stdout, stderr, calls = r.run(rootEnv("SHIM_INSPECT_FAIL=1"), "--yes")
	if rc != 0 || callIndex(calls, "docker inspect") >= 0 {
		t.Errorf("one file: rc %d, calls %v\n%s\n%s", rc, calls, stdout, stderr)
	}
}

// a project with no container and files that define the proxy: nothing proves the list, and the warning says what will be started
func TestUpgradeSh_AnEmptyProjectWithTheProxyFilesIsWarnedThatNothingProvesTheList(t *testing.T) {
	r := newProxyRig(t, true)
	rc, stdout, stderr, _ := r.run(proxyEnv("SHIM_SERVICES="), withFiles(proxyFiles, "--dry-run")...)
	want := "The consequence: no container of the project 'uptest' exists, so nothing proves that these compose files are the ones your stack was started from, " +
		"and it will back up easyrsa_master ccd_master and then build and start openvpn, ovpn-admin and sync-proxy under the name 'uptest'.\n"
	if rc != 0 || !strings.Contains(stderr, want) {
		t.Errorf("rc %d, the warning lacks %q:\n%s", rc, want, stderr)
	}
	if !strings.Contains(stdout, "no running sync-proxy container was found: this run creates and starts it") {
		t.Errorf("the plan does not say that the proxy is created:\n%s", stdout)
	}
}

// the names given with --compose-file, checked before docker is asked
func TestUpgradeSh_ComposeFileNamesAreChecked(t *testing.T) {
	for name, rw := range map[string]struct {
		files []string
		want  string
	}{
		"a path":                {[]string{"docker-compose.yaml", "sub/x.yaml"}, "--compose-file is a file name inside the project dir, not a path"},
		"a comma":               {[]string{"docker-compose.yaml", "a,b.yaml"}, "--compose-file 'a,b.yaml' has a comma in it: Compose records the files of a stack as a comma separated list, so this script could not compare it. Rename the file, or upgrade by hand (UPGRADING.md)."},
		"a comma, one file":     {[]string{"a,b.yaml"}, "--compose-file 'a,b.yaml' has a comma in it"},
		"the same name twice":   {[]string{"docker-compose.yaml", "x.yaml", "docker-compose.yaml"}, "--compose-file 'docker-compose.yaml' is given twice: name each compose file once, in the order the stack was started with"},
		"two names of one file": {[]string{"docker-compose.yaml", "link.yaml"}, "--compose-file 'link.yaml' (the same file as 'docker-compose.yaml') is given twice: name each compose file once, in the order the stack was started with"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newProxyRig(t, true)
			if err := os.Symlink("docker-compose.yaml", filepath.Join(r.proj, "link.yaml")); err != nil {
				t.Fatal(err)
			}
			rc, _, stderr, calls := r.run(rootEnv(), withFiles(rw.files, "--yes")...)
			if rc != 1 || !strings.Contains(stderr, "ERROR: "+rw.want) {
				t.Errorf("rc %d, want %q:\n%s", rc, rw.want, stderr)
			}
			if len(calls) != 0 || len(r.backups()) != 0 {
				t.Errorf("docker was asked or a backup taken: %v", calls)
			}
		})
	}
	// a file that does not exist is named by the preflight, each file on its own, after the guard
	r := newProxyRig(t, true)
	rc, _, stderr, calls := r.run(rootEnv(), withFiles([]string{"docker-compose.yaml", "missing.yaml"}, "--yes")...)
	if rc != 1 || !strings.Contains(stderr, "ERROR: compose file does not exist: "+filepath.Join(r.proj, "missing.yaml")+"\n") || callIndex(calls, "docker ps -a") != 0 {
		t.Errorf("rc %d, calls %v:\n%s", rc, calls, stderr)
	}
}
