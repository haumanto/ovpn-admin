package main

// F-C, the upgrade.sh half (QA, report of t_58d6ecef on 9de66cf): scripts/upgrade.sh names one compose file, and a master that runs the
// sync proxy is started from two. Recreating openvpn from the base file alone drops the proxy port and its fence and leaves the panel and
// the proxy in the old namespace, so the script refuses before it does anything. The script is run for real, with a docker in front of the
// real PATH that records every call and always fails: "before any compose command" is then a count of zero calls.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runUpgradeGuard(t *testing.T, withProxyFile bool, extra ...string) (rc int, stderr string, dockerCalls []string) {
	t.Helper()
	needBash(t)
	script, err := filepath.Abs("scripts/upgrade.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	proj := filepath.Join(dir, "proj")
	shim := filepath.Join(dir, "shim")
	for _, d := range []string{proj, shim} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(proj, "docker-compose.yaml"), []byte("services:\n  openvpn:\n    image: x\n  ovpn-admin:\n    image: y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if withProxyFile {
		if err := os.WriteFile(filepath.Join(proj, "docker-compose.sync-proxy.yaml"), []byte("services:\n  sync-proxy:\n    image: z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(dir, "docker.calls")
	shimSrc := "#!/bin/sh\nprintf '%s\\n' \"docker $*\" >> \"" + calls + "\"\nexit 99\n"
	if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(shimSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	args := append([]string{script, "--project-dir", proj, "--project-name", "guardtest", "--dry-run", "--yes"}, extra...)
	cmd := exec.Command("bash", args...)
	cmd.Env = []string{"PATH=" + shim + ":" + os.Getenv("PATH"), "HOME=" + dir}
	var errb strings.Builder
	cmd.Stderr = &errb
	runErr := cmd.Run()
	rc = 0
	if ee, ok := runErr.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if runErr != nil {
		t.Fatal(runErr)
	}
	if b, err := os.ReadFile(calls); err == nil {
		dockerCalls = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return rc, errb.String(), dockerCalls
}

func TestUpgradeSh_RefusesAMasterThatRunsTheSyncProxyBeforeAnyComposeCommand(t *testing.T) {
	rc, stderr, calls := runUpgradeGuard(t, true)
	if rc == 0 {
		t.Errorf("exit 0: the script went on with the proxy file present and not named\n%s", stderr)
	}
	if len(calls) != 0 {
		t.Errorf("docker was called %d times before the refusal (%v): the refusal must come before any compose command", len(calls), calls)
	}
	for _, want := range []string{"docker-compose.sync-proxy.yaml", "runs the sync proxy", "cannot upgrade a master that runs the sync proxy in this version", `README.md under "Upgrading" by hand`} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the message does not say %q:\n%s", want, stderr)
		}
	}
}

func TestUpgradeSh_TheProxyFileNamedByComposeFileIsNotRefused(t *testing.T) {
	// the guard is about the file that is NOT named: naming it is the operator's own single-file choice and is not this guard's business
	_, stderr, calls := runUpgradeGuard(t, true, "--compose-file", "docker-compose.sync-proxy.yaml")
	if strings.Contains(stderr, "runs the sync proxy") {
		t.Errorf("the guard fired for a proxy file that was named:\n%s", stderr)
	}
	if len(calls) == 0 {
		t.Error("the script never reached docker: the guard stopped a run it must not stop")
	}
}

func TestUpgradeSh_WithoutTheProxyFileTheNormalPathRunsAsBefore(t *testing.T) {
	_, stderr, calls := runUpgradeGuard(t, false)
	if strings.Contains(stderr, "runs the sync proxy") {
		t.Errorf("the guard fired with no proxy file:\n%s", stderr)
	}
	if len(calls) == 0 || !strings.HasPrefix(calls[0], "docker compose version") {
		t.Errorf("the normal path did not reach its first docker call (compose version): %v\n%s", calls, stderr)
	}
}
