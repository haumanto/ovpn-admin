package main

// v0.6.0, two items of "Before a tag" (RELEASE-v0.6.0.md, items 4 and 5), run for real with a docker in front of the real PATH that records
// every call (the rig of upgrade_v050_test.go and upgrade_root_test.go, with a stand-in that also answers the reads these rows need):
//   - no root, no v0.6.0 master (SPEC.md D12; section 2, point 6): the upgrade of every release (no root flag) on a master whose PKI has none
//     of the root files is refused before the plan, the backup or any compose command that changes something; a slave is not.
//   - the record start-wait (SPEC.md 7.2, D24): while the new openvpn container waits on a failed start check, or once it has ended, the
//     script says so at once with the reason, and does not wait out --mgmt-timeout; a start that is only slow is waited for to the timeout.
// The real images, a real v0.5.1 install and real failed starts are the rows of probes/upgrade-sh-gate.sh.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// the stand-in of upgrade_root_test.go plus:
//
//	SHIM_ROLE      the openvpn service's OVPN_ROLE in the rendered compose file ("compose config")
//	SHIM_RECORD    the record start-wait the container holds (the read of the script, by its marker "start-wait")
//	SHIM_RECORD_ONCE  the record is there at the first read only (the last word of an earlier start)
//	SHIM_EXITED    the openvpn container has ended: exec fails, "compose ps -a -q openvpn" names it, inspect says "exited 17", its log ends with
//	               easy-rsa's lock-file error
//	SHIM_MGMT_AFTER   the management interface answers from that probe on (a slow start); SHIM_EXEC_FAIL: never
const gateShim = `#!/bin/sh
echo "docker $*" >> "$SHIM_CALLS"
[ "$1" = "compose" ] && [ "$2" = "version" ] && { echo "Docker Compose version v2.29.0"; exit 0; }
if [ "$1" = "ps" ]; then
  case "$*" in *"label=com.docker.compose.project=$SHIM_PROJECT"*) ;; *) exit 0 ;; esac
  case "$*" in *"label=com.docker.compose.service=openvpn"*) echo vpn0123456789; exit 0 ;; esac
  case "$*" in
    *--format*) for s in $SHIM_SERVICES; do printf '%s\n' "$s"; done ;;
    *) [ -z "$SHIM_SERVICES" ] || echo abc123 ;;
  esac
  exit 0
fi
[ "$1" = "inspect" ] && { echo "exited 17"; exit 0; }
[ "$1" = "logs" ] && { printf '+ easyrsa gen-crl\nEasy-RSA error:\n\nERROR: lock-file exists!\n'; exit 0; }
` + shimSkipFiles + `
case "$verb" in
  config)
    case "$2" in
      -q) exit 0 ;;
      --services) ` + shimServices + `; exit 0 ;;
    esac
    if [ -n "$SHIM_ROLE" ]; then
      printf 'services:\n  openvpn:\n    environment:\n      OVPN_ROLE: %s\n    image: x\n  ovpn-admin:\n    image: y\n' "$SHIM_ROLE"
    else
      printf 'services:\n  openvpn:\n    image: x\n'
    fi
    exit 0 ;;
  ps)
    case "$*" in *"-q openvpn"*) [ -z "$SHIM_EXITED" ] || echo deadbeef0123 ;; esac
    exit 0 ;;
  build) exit 0 ;;
  run)
    case "$*" in
      *--root-check*) echo "The bundle verifies (stand-in)."; exit 0 ;;
      *--root-request*) echo "SHA-256 of the request, write it on paper: 00ff"; exit 0 ;;
    esac
    exit 0 ;;
  exec)
    if [ -n "$SHIM_EXITED" ]; then
      [ -n "$SHIM_EXITED_SILENT" ] || echo 'service "openvpn" is not running' >&2
      exit 1
    fi
    case "$*" in
      *"command -v nc"*) echo /usr/bin/nc; exit 0 ;;
      *start-wait*)
        [ -n "$SHIM_RECORD" ] || exit 0
        if [ -n "$SHIM_RECORD_ONCE" ]; then
          [ ! -e "$SHIM_CALLS.record" ] || exit 0
          : > "$SHIM_CALLS.record"
        fi
        printf 'start-wait: %s\n' "$SHIM_RECORD"; exit 0 ;;
    esac
    [ -z "$SHIM_EXEC_FAIL" ] || exit 1
    if [ -n "$SHIM_MGMT_AFTER" ]; then
      echo x >> "$SHIM_CALLS.mgmt"
      [ "$(wc -l < "$SHIM_CALLS.mgmt")" -ge "$SHIM_MGMT_AFTER" ] || exit 1
    fi
    echo "OpenVPN Version: 2.7.9"; exit 0 ;;
  *) exit 0 ;;
esac
`

func gateRig(t *testing.T, root bool) *upRig {
	t.Helper()
	r := newRootRig(t)
	if root {
		if err := os.WriteFile(filepath.Join(r.easy, "pki", "root-ca.crt"), []byte("ROOT"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r.shim, "docker"), []byte(gateShim), 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

// every file under the project with its content, and every directory: what a refusal must leave as it was
func gateTreeState(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if fi.IsDir() {
			out = append(out, rel+"/")
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out = append(out, rel+" "+string(b))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

const gateRefusal = "this master has no root (none of root-ca.crt, root-crl.pem and root-ca.id is in "

// Item 1: the plain path on a master without a root refuses with one sentence, changes nothing, and asks docker nothing that changes
// anything; the same install with the root flags is upgraded.
func TestUpgradeSh_AMasterWithoutARootIsRefusedAndTheRootFlagsStillWork(t *testing.T) {
	for _, args := range [][]string{{"--yes"}, {"--yes", "--target-version", "v0.6.0"}, {"--dry-run"}, {}} {
		r := gateRig(t, false)
		before := gateTreeState(t, r.proj)
		rc, stdout, stderr, calls := r.run(rootEnv(), args...)
		if rc == 0 {
			t.Errorf("%v: a master without a root was upgraded (rc 0):\n%s", args, stdout)
		}
		want := gateRefusal + filepath.Join(r.easy, "pki") + "), and this script does not upgrade a master to v0.6.0 without one, so it changed nothing: " +
			"make the root first, as docs/ROOT-CA.md says, with --root-request and then --root-bundle DIR --root-fingerprint HEX."
		if !strings.Contains(stderr, "ERROR: "+want+"\n") {
			t.Errorf("%v: the refusal is not the sentence %q:\n%s", args, want, stderr)
		}
		if strings.Contains(stdout, "== Plan") {
			t.Errorf("%v: the plan was printed before the refusal:\n%s", args, stdout)
		}
		noCall(t, calls, "refused", " build", " pull", " run ", "up -d", " exec ", " stop", " down", " rm", " create", " start")
		if len(r.backups()) != 0 {
			t.Errorf("%v: a backup was taken", args)
		}
		if after := gateTreeState(t, r.proj); strings.Join(after, "\n") != strings.Join(before, "\n") {
			t.Errorf("%v: the refusal changed the project:\nbefore %v\nafter  %v", args, before, after)
		}
		if strings.Contains(stderr, "ROLLBACK") {
			t.Errorf("%v: a refusal printed a rollback:\n%s", args, stderr)
		}
	}
	// the same install, with the root flags: the request, then the bundle
	r := gateRig(t, false)
	if rc, stdout, stderr, _ := r.run(rootEnv(), "--yes", "--target-version", "v0.6.0", "--root-request"); rc != 0 {
		t.Errorf("--root-request on the refused master: rc %d\n%s\n%s", rc, stdout, stderr)
	}
	rc, stdout, stderr, calls := r.run(rootEnv(), append([]string{"--yes"}, rootInstallArgs...)...)
	if rc != 0 || !strings.Contains(stdout, "Upgrade to v0.6.0 finished: the root is installed") || strings.Contains(stderr, gateRefusal) {
		t.Errorf("--root-bundle on the refused master: rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if callIndex(calls, "up -d --no-build --force-recreate openvpn ovpn-admin") < 0 {
		t.Errorf("--root-bundle did not recreate the stack: %v", calls)
	}
}

// Item 1, what is not refused: a master that has its root (any of the three files), and a slave (OVPN_ROLE=slave), which never makes one.
func TestUpgradeSh_ASlaveAndAMasterWithItsRootAreNotRefused(t *testing.T) {
	r := gateRig(t, false)
	rc, stdout, stderr, calls := r.run(rootEnv("SHIM_ROLE=slave"), "--yes")
	if rc != 0 || strings.Contains(stderr, gateRefusal) || !strings.Contains(stdout, "role: slave") {
		t.Errorf("a slave without a root: rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if callIndex(calls, "up -d --no-deps openvpn") < 0 || callIndex(calls, "up -d --no-deps ovpn-admin") < 0 {
		t.Errorf("the slave was not upgraded by the path of every release: %v", calls)
	}
	// and the refusal really looks at the role: the same files as a master are refused (the first row), as "master" written out
	r = gateRig(t, false)
	if rc, _, stderr, _ := r.run(rootEnv("SHIM_ROLE=master"), "--yes"); rc == 0 || !strings.Contains(stderr, gateRefusal) {
		t.Errorf("OVPN_ROLE=master without a root: rc %d\n%s", rc, stderr)
	}
	for _, f := range []string{"root-ca.crt", "root-crl.pem", "root-ca.id"} {
		r := gateRig(t, false)
		if err := os.WriteFile(filepath.Join(r.easy, "pki", f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		rc, stdout, stderr, _ := r.run(rootEnv(), "--yes")
		if rc != 0 || strings.Contains(stderr, gateRefusal) || !strings.Contains(stdout, "Upgrade to v0.5.0 finished.") {
			t.Errorf("a master with pki/%s: rc %d\n%s\n%s", f, rc, stdout, stderr)
		}
	}
}

// Item 2: a start that waits on a failed check (the record start-wait) or has ended is said within seconds, with its reason, on the path of
// every release and on the root path, where the panel is started all the same. --mgmt-timeout is the default, 180 s.
func TestUpgradeSh_AFailedStartIsSaidAtOnceWithItsReason(t *testing.T) {
	const sentence = "ERROR: the root files in pki/ are incomplete: pki/root-crl.pem. Only the installer writes them. Run it again with your bundle: docs/ROOT-CA.md."
	type row struct {
		root  bool // the root path (--root-bundle); else the path of every release on a master with its root
		env   []string
		words []string
	}
	rows := map[string]row{
		"waits, path of every release": {false, []string{"SHIM_EXEC_FAIL=1", "SHIM_RECORD=root-state " + sentence},
			[]string{"the VPN is NOT serving", "it waits on a failed start check with the VPN port closed (record start-wait, state root-state): " + sentence, "ovpn-admin was NOT started or recreated."}},
		"waits, root path": {true, []string{"SHIM_EXEC_FAIL=1", "SHIM_RECORD=root-state " + sentence},
			[]string{"ERROR: the VPN is NOT serving. The root is installed (the installer ended with status 0) and the panel was started, but the start of the new openvpn container failed: it waits on a failed start check with the VPN port closed (record start-wait, state root-state): " + sentence}},
		"ended, path of every release": {false, []string{"SHIM_EXITED=1"},
			[]string{"the VPN is NOT serving", "the openvpn container has ended (exited, exit status 17); its last ERROR line: ERROR: lock-file exists!"}},
		"ended, root path": {true, []string{"SHIM_EXITED=1"},
			[]string{"ERROR: the VPN is NOT serving. The root is installed (the installer ended with status 0) and the panel was started, but the start of the new openvpn container failed: the openvpn container has ended (exited, exit status 17); its last ERROR line: ERROR: lock-file exists!"}},
		// measured on the real path (probes/upgrade-sh-gate.sh, row E): the exec into a container that ends answers nothing at all, which is
		// what a missing nc answers; the start state is asked before nc is called missing
		"ended, the exec answers nothing": {false, []string{"SHIM_EXITED=1", "SHIM_EXITED_SILENT=1"},
			[]string{"the VPN is NOT serving", "the openvpn container has ended (exited, exit status 17); its last ERROR line: ERROR: lock-file exists!"}},
	}
	for name, rw := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := gateRig(t, !rw.root)
			args := []string{"--yes", "--mgmt-timeout", "180"}
			if rw.root {
				args = append(args, rootInstallArgs...)
			}
			t0 := time.Now()
			rc, _, stderr, calls := r.run(rootEnv(rw.env...), args...)
			took := time.Since(t0)
			if rc == 0 {
				t.Errorf("exit 0 for a start that failed")
			}
			if took > 30*time.Second {
				t.Errorf("the failed start was said after %s, not at once (--mgmt-timeout 180)", took.Round(time.Second))
			}
			for _, w := range rw.words {
				if !strings.Contains(stderr, w) {
					t.Errorf("stderr lacks %q:\n%s", w, stderr)
				}
			}
			if strings.Contains(stderr, "did not answer within 180s") || strings.Contains(stderr, "within 180s. Its log above") || strings.Contains(stderr, "'nc' tool is missing") {
				t.Errorf("the timeout's words for a start that failed:\n%s", stderr)
			}
			if rw.root {
				if callIndex(calls, "up -d --no-build --force-recreate openvpn ovpn-admin") < 0 {
					t.Errorf("the panel was not started with openvpn: %v", calls)
				}
			} else if callIndex(calls, "up -d --no-deps ovpn-admin") >= 0 {
				t.Errorf("the path of every release started the panel after a failed start: %v", calls)
			}
			t.Logf("said after %s", took.Round(100*time.Millisecond))
		})
	}
}

// Item 2, the other side: a record seen once and gone at the next read (the last word of an earlier start, or a wait that has just ended) is
// not a failed start, and a start that is only slow (no record, the container runs) is waited for to the timeout, with the timeout's words.
func TestUpgradeSh_ARecordSeenOnceIsNotAFailedStartAndASlowStartRunsToTheTimeout(t *testing.T) {
	t.Run("record seen once, then served", func(t *testing.T) {
		t.Parallel()
		r := gateRig(t, true)
		rc, stdout, stderr, calls := r.run(rootEnv("SHIM_RECORD=root-state ERROR: an install of a root bundle was interrupted at step 6", "SHIM_RECORD_ONCE=1", "SHIM_MGMT_AFTER=6"), "--yes", "--mgmt-timeout", "60")
		if rc != 0 || strings.Contains(stderr, "NOT serving") || strings.Contains(stderr, "the start of the openvpn container FAILED") {
			t.Errorf("a record seen once was taken for a failed start: rc %d\n%s\n%s", rc, stdout, stderr)
		}
		n := 0
		for _, c := range calls {
			if strings.Contains(c, "start-wait") {
				n++
			}
		}
		if n < 2 {
			t.Errorf("the record was read %d times, want it read again before it is believed: %v", n, calls)
		}
	})
	t.Run("slow start, no record", func(t *testing.T) {
		t.Parallel()
		r := gateRig(t, true)
		t0 := time.Now()
		rc, _, stderr, _ := r.run(rootEnv("SHIM_EXEC_FAIL=1"), "--yes", "--mgmt-timeout", "12")
		took := time.Since(t0)
		if rc == 0 || !strings.Contains(stderr, "NOT ready: the management interface did not answer within 12s") || strings.Contains(stderr, "the start of the openvpn container FAILED") {
			t.Errorf("rc %d\n%s", rc, stderr)
		}
		if took < 12*time.Second {
			t.Errorf("a slow start was given up after %s, before its timeout of 12s", took.Round(time.Second))
		}
	})
}
