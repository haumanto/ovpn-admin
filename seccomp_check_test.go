package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The seccomp write check (scripts/seccomp-write-check.sh).
//
// Why a script and not a Go test body: seccomp is applied to a container by the Docker daemon, and a "go test" runs on
// the kernel of the machine that runs it, where a syscall a profile would deny simply succeeds. The check has to build
// the real image and run it under the daemon's default profile (see the header of the script). This file does two things:
//
//   - TestSeccompWriteCheckInContainer is the opt-in test that runs the script. It is OFF unless OVPN_SECCOMP_CHECK is
//     set, and then a skipped run is never a silent pass: see the test.
//   - the other tests run always. They need no Docker. They pin the properties that make the script honest: a host that
//     cannot run containers gets exit status 2 and a "SKIP:" line (never 0), and no container is started without an
//     explicit seccomp profile, unconfined, privileged or with added capabilities.

const (
	seccompCheckScript  = "scripts/seccomp-write-check.sh"
	seccompCheckInner   = "scripts/seccomp-write-check-inner.sh"
	seccompCheckEnv     = "OVPN_SECCOMP_CHECK"
	seccompExitSkipped  = 2
	seccompSkipMarker   = "SKIP:"
	seccompRequireValue = "require"
)

func runSeccompCheck(t *testing.T, env []string) (out string, code int) {
	t.Helper()
	cmd := exec.Command("/bin/sh", seccompCheckScript)
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return buf.String(), 0
	case errors.As(err, &ee):
		return buf.String(), ee.ExitCode()
	default:
		t.Fatalf("cannot run %s: %v", seccompCheckScript, err)
		return "", -1
	}
}

// TestSeccompWriteCheckInContainer runs the real check. Opt in with OVPN_SECCOMP_CHECK=1 on a machine that has a Docker
// daemon (it builds the image, about 6 minutes cold, and runs three short containers).
//
//	OVPN_SECCOMP_CHECK=1        a host that cannot run containers SKIPs, with the reason the script printed
//	OVPN_SECCOMP_CHECK=require  the same host FAILS: use it in CI, where a skip must not look like a pass
//
// Without the variable the test SKIPs and says so: a skipped test is reported as SKIP by "go test -v", never as PASS.
func TestSeccompWriteCheckInContainer(t *testing.T) {
	mode := os.Getenv(seccompCheckEnv)
	if mode == "" {
		t.Skipf("SKIPPED, NOT PASSED: opt-in test, set %s=1 (or =%s) on a machine with Docker to run %s", seccompCheckEnv, seccompRequireValue, seccompCheckScript)
	}
	out, code := runSeccompCheck(t, os.Environ())
	t.Log("\n" + out)
	switch code {
	case 0:
		if !strings.Contains(out, "RESULT: PASS") {
			t.Fatalf("exit status 0 but no RESULT: PASS line: the script is not trusted\n%s", out)
		}
	case seccompExitSkipped:
		if mode == seccompRequireValue {
			t.Fatalf("%s=%s and the check could not run, which is a failure here (script exit %d)", seccompCheckEnv, mode, code)
		}
		t.Skipf("SKIPPED, NOT PASSED: this environment cannot run containers; the script's reason is in the log above (exit %d)", code)
	default:
		t.Fatalf("the seccomp write check failed (script exit %d)", code)
	}
}

// A host that cannot run containers must get "SKIP:" and exit status 2, never 0.
func TestSeccompWriteCheckSkipIsNeverAPass(t *testing.T) {
	// no docker at all
	empty := t.TempDir()
	out, code := runSeccompCheck(t, []string{"PATH=" + empty + ":/bin:/usr/bin", "TMPDIR=" + empty})
	_, e1 := os.Stat("/bin/docker")
	_, e2 := os.Stat("/usr/bin/docker")
	if e1 == nil || e2 == nil {
		// a docker binary lives in /bin or /usr/bin: this case cannot be set up here, the shim cases below still run
		t.Logf("docker is in /bin or /usr/bin, the no-docker case is not set up")
	} else {
		if code != seccompExitSkipped || !strings.Contains(out, seccompSkipMarker) || strings.Contains(out, "RESULT: PASS") {
			t.Fatalf("no docker: want exit %d and a %q line, got exit %d:\n%s", seccompExitSkipped, seccompSkipMarker, code, out)
		}
		if !strings.Contains(out, "docker CLI is not installed") {
			t.Fatalf("the skip does not print its reason:\n%s", out)
		}
	}

	// a docker CLI whose daemon does not answer
	shim := t.TempDir()
	if err := os.WriteFile(filepath.Join(shim, "docker"), []byte("#!/bin/sh\necho 'Cannot connect to the Docker daemon' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code = runSeccompCheck(t, []string{"PATH=" + shim + ":/bin:/usr/bin", "TMPDIR=" + shim})
	if code != seccompExitSkipped || !strings.Contains(out, seccompSkipMarker) || strings.Contains(out, "RESULT: PASS") {
		t.Fatalf("daemon down: want exit %d and a %q line, got exit %d:\n%s", seccompExitSkipped, seccompSkipMarker, code, out)
	}
	if !strings.Contains(out, "no docker daemon answers") {
		t.Fatalf("the skip does not print its reason:\n%s", out)
	}

	// a daemon that is too old for seccomp=builtin
	old := t.TempDir()
	if err := os.WriteFile(filepath.Join(old, "docker"), []byte("#!/bin/sh\ncase \"$1\" in info) exit 0;; version) echo 24.0.7; exit 0;; esac\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code = runSeccompCheck(t, []string{"PATH=" + old + ":/bin:/usr/bin", "TMPDIR=" + old})
	if code != seccompExitSkipped || !strings.Contains(out, seccompSkipMarker) || !strings.Contains(out, "older than 25") {
		t.Fatalf("old daemon: want exit %d, a %q line and its reason, got exit %d:\n%s", seccompExitSkipped, seccompSkipMarker, code, out)
	}
}

// Every container the script makes names its seccomp profile, and none is unconfined, privileged or given capabilities.
func TestSeccompWriteCheckStartsNothingUnconfined(t *testing.T) {
	forbidden := []string{"unconfined", "--privileged", "--cap-add", "--cap_add", "--security-opt=", "apparmor=unconfined", "systempaths", "--pid", "--userns", "--device"}
	creates := 0
	for _, f := range []string{seccompCheckScript, seccompCheckInner} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "#") {
				continue
			}
			for _, bad := range forbidden {
				if strings.Contains(code, bad) {
					t.Errorf("%s:%d: %q is not allowed here: %s", f, i+1, bad, code)
				}
			}
			if strings.HasPrefix(code, "echo") {
				continue
			}
			if strings.Contains(code, "docker run") || strings.Contains(code, "docker create") {
				creates++
				if !strings.Contains(code, `--security-opt "seccomp=`) {
					t.Errorf("%s:%d: a container is started without an explicit seccomp profile: %s", f, i+1, code)
				}
			}
		}
	}
	if creates == 0 {
		t.Fatal("found no docker create/run line in the script: this guard checks nothing")
	}
}

// The check never lowers the bcrypt cost: the only cost 4 thing in it is the stale row it must repair.
func TestSeccompWriteCheckFixtureIsTheStaleRowOnly(t *testing.T) {
	data, err := os.ReadFile(seccompCheckInner)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, `H4='$2a$04$`) {
		t.Fatal("the cost 4 fixture is gone: the check no longer starts from a stale row")
	}
	for _, bad := range []string{"bcryptCost", "MinCost", "cost=4", "--cost"} {
		if strings.Contains(s, bad) {
			t.Errorf("the inner script mentions %q: it must not touch the cost", bad)
		}
	}
}
