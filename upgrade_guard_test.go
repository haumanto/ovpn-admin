package main

// F-C, the upgrade.sh half (QA, report of t_58d6ecef on 9de66cf), and N2 (the guard decides from the running stack, not from a file).
// scripts/upgrade.sh names one compose file, and a master that runs the sync proxy is started from two. Recreating openvpn from the base
// file alone drops the proxy port and its fence and leaves the panel and the proxy in the old namespace, so the script refuses before it
// does anything. N2: the first form of the guard asked whether docker-compose.sync-proxy.yaml EXISTS in the project dir. That file is tracked
// in the repository, so every git checkout of it (the documented deployment: git clone and ./start.sh) was refused as a proxy master, and a
// master started from a copy of the file kept elsewhere was not. The guard now asks the project's own containers (Compose labels) whether a
// service "sync-proxy" exists.
//
// The script is run for real, with a docker in front of the real PATH that records every call. It answers only the read-only label read
// ("docker ps -a --filter label=com.docker.compose.project=NAME --format ..."), with the services SHIM_SERVICES says belong to the project
// SHIM_PROJECT, and "docker compose version"; every other call exits 99. "Before any compose command" is then a check of the recorded calls:
// every one of them is a "docker ps", none is a compose subcommand, and not one file was written in the project dir.

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const guardShim = `#!/bin/sh
printf '%s\n' "docker $*" >> "$SHIM_CALLS"
if [ "$1" = "ps" ]; then
  [ -z "$SHIM_PS_RC" ] || exit "$SHIM_PS_RC"
  case "$*" in *"label=com.docker.compose.project=$SHIM_PROJECT"*) ;; *) exit 0 ;; esac
  case "$*" in
    *--format*) for s in $SHIM_SERVICES; do printf '%s\n' "$s"; done ;;
    *) [ -z "$SHIM_SERVICES" ] || echo abc123 ;;
  esac
  exit 0
fi
[ "$1" = "compose" ] && [ "$2" = "version" ] && { echo "Docker Compose version v2.29.0"; exit 0; }
exit 99
`

type guardOpts struct {
	proxyFile bool     // docker-compose.sync-proxy.yaml is in the project dir (every git checkout has it)
	services  []string // services of the containers that exist in the project "guardtest"
	otherProj []string // services of the containers that exist in another project
	psRC      string   // the rc of "docker ps": docker is installed but does not answer
	args      []string
}

type guardRun struct {
	rc               int
	stdout, stderr   string
	calls            []string
	filesBefore, now []string
}

func projectFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func runUpgradeGuard(t *testing.T, o guardOpts) guardRun {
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
	if o.proxyFile {
		if err := os.WriteFile(filepath.Join(proj, "docker-compose.sync-proxy.yaml"), []byte("services:\n  sync-proxy:\n    image: z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(dir, "docker.calls")
	if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(guardShim), 0o755); err != nil {
		t.Fatal(err)
	}
	// the project name of the containers: "guardtest" is the name the script is given; "otherproj" holds the services of a wrong --project-name
	shimProject, services := "guardtest", o.services
	if len(o.otherProj) > 0 {
		shimProject, services = "otherproj", o.otherProj
	}
	args := append([]string{script, "--project-dir", proj, "--project-name", "guardtest", "--dry-run", "--yes"}, o.args...)
	cmd := exec.Command("bash", args...)
	cmd.Env = []string{"PATH=" + shim + ":" + os.Getenv("PATH"), "HOME=" + dir, "SHIM_CALLS=" + calls, "SHIM_PROJECT=" + shimProject,
		"SHIM_SERVICES=" + strings.Join(services, " "), "SHIM_PS_RC=" + o.psRC}
	var outb, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &outb, &errb
	before := projectFiles(t, proj)
	runErr := cmd.Run()
	r := guardRun{stdout: outb.String(), stderr: errb.String(), filesBefore: before, now: projectFiles(t, proj)}
	if ee, ok := runErr.(*exec.ExitError); ok {
		r.rc = ee.ExitCode()
	} else if runErr != nil {
		t.Fatal(runErr)
	}
	if b, err := os.ReadFile(calls); err == nil {
		r.calls = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return r
}

// a compose command of either generation: "docker compose ..." or "docker-compose ..." (the label name "com.docker.compose.*" is not one)
func isComposeCall(c string) bool {
	f := strings.Fields(c)
	return (len(f) > 1 && f[0] == "docker" && f[1] == "compose") || (len(f) > 0 && f[0] == "docker-compose")
}

// assertRefusedBeforeAnyComposeCommand is the invariant of the old zero-docker-calls check, kept in its substance: the only docker calls
// before the refusal are the read-only label read, no compose subcommand of any kind ran (up, down, stop, start, rm, create, recreate,
// build, pull, run, and not even version or config), no backup dir exists and no file was written.
func assertRefusedBeforeAnyComposeCommand(t *testing.T, r guardRun) {
	t.Helper()
	if r.rc == 0 {
		t.Errorf("exit 0: the script went on with a sync-proxy service in the project\n%s", r.stderr)
	}
	if len(r.calls) == 0 {
		t.Errorf("docker was never asked: the guard did not read the project's containers")
	}
	for _, c := range r.calls {
		if !strings.HasPrefix(c, "docker ps ") {
			t.Errorf("a docker call that is not the read-only \"docker ps\" ran before the refusal: %q (all: %v)", c, r.calls)
		}
		if isComposeCall(c) {
			t.Errorf("a compose command ran before the refusal: %q", c)
		}
		// ps changes no container; the verbs below would, and none of them may appear in a call before the refusal
		for _, f := range strings.Fields(c) {
			switch f {
			case "up", "down", "stop", "start", "rm", "create", "recreate", "build", "pull", "run", "exec", "kill", "restart":
				t.Errorf("a mutating verb %q in a call before the refusal: %q", f, c)
			}
		}
		if !strings.Contains(c, "label=com.docker.compose.project=guardtest") {
			t.Errorf("the read is not scoped to the project: %q", c)
		}
	}
	if !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("a file or directory was written in the project dir before the refusal (backups/ included):\nbefore %v\nafter  %v", r.filesBefore, r.now)
	}
	for _, want := range []string{"service 'sync-proxy'", "docker-compose.sync-proxy.yaml", "runs the sync proxy", "cannot upgrade a master that runs the sync proxy in this version", `README.md under "Upgrading" by hand`, "Nothing was changed"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the message does not say %q:\n%s", want, r.stderr)
		}
	}
}

// row 3
func TestUpgradeSh_RefusesAMasterThatRunsTheSyncProxyBeforeAnyComposeCommand(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn", "ovpn-admin", "sync-proxy"}})
	assertRefusedBeforeAnyComposeCommand(t, r)
}

// row 4 (N2 point 4): a master started from a copy of the proxy file kept outside the project dir
func TestUpgradeSh_RefusesARunningSyncProxyEvenWhenTheFileIsNotInTheProjectDir(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, services: []string{"openvpn", "ovpn-admin", "sync-proxy"}})
	assertRefusedBeforeAnyComposeCommand(t, r)
}

// row 1 (N2, the defect): a git checkout has the tracked file, and the master it deploys usually does not run the proxy
func TestUpgradeSh_ACheckoutWithTheTrackedProxyFileAndNoProxyContainerIsNotRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn", "ovpn-admin"}})
	if strings.Contains(r.stderr, "runs the sync proxy") || strings.Contains(r.stderr, "cannot upgrade a master") {
		t.Errorf("the guard refused a checkout whose stack has no sync-proxy service:\n%s", r.stderr)
	}
	if !strings.Contains(r.stdout, "== Preflight") {
		t.Errorf("the script did not reach the preflight:\nstdout: %s\nstderr: %s", r.stdout, r.stderr)
	}
	if callIndex(r.calls, "compose version") < 0 {
		t.Errorf("the script never reached its first compose call (compose version): %v\n%s", r.calls, r.stderr)
	}
	// one line, so the operator is not surprised that a file in the directory is not used
	if !strings.Contains(r.stdout, "docker-compose.sync-proxy.yaml is in the project dir, but no container of the project 'guardtest' is the sync-proxy service") ||
		!strings.Contains(r.stdout, "docker-compose.yaml is the file the stack uses") {
		t.Errorf("no line says that the present proxy file is not in use:\n%s", r.stdout)
	}
}

// row 5 (N2 point 5): nothing of the project exists, so there is no proxy to drop; preflight's own warning is the signal. The whole run is
// the rig of upgrade_v050_test.go, because the warning comes after the data directories are found.
func TestUpgradeSh_NoContainersOfTheProjectIsNotRefusedAndPreflightWarns(t *testing.T) {
	for name, env := range map[string][]string{
		"proxy file present, project has no container":          {"SHIM_PROJECT=uptest"},
		"proxy file present, the proxy runs in ANOTHER project": {"SHIM_PROJECT=otherproj", "SHIM_SERVICES=openvpn ovpn-admin sync-proxy"},
	} {
		r := newUpRig(t, "", true)
		if err := os.WriteFile(filepath.Join(r.proj, "docker-compose.sync-proxy.yaml"), []byte("services:\n  sync-proxy:\n    image: z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rc, stdout, stderr, _ := r.run(env, "--dry-run", "--accept-client-reissue")
		if rc != 0 || strings.Contains(stderr, "runs the sync proxy") {
			t.Errorf("%s: refused or failed, rc %d:\n%s", name, rc, stderr)
		}
		if !strings.Contains(stdout, "== Plan") {
			t.Errorf("%s: the run did not reach the plan:\n%s", name, stdout)
		}
		if !strings.Contains(stderr, "no containers belong to the compose project 'uptest'") {
			t.Errorf("%s: preflight did not warn that the project has no container:\n%s", name, stderr)
		}
	}
}

// docker is installed but does not answer: the script cannot tell whether a proxy runs, so it stops (fail closed), changing nothing
func TestUpgradeSh_WhenDockerCannotBeAskedTheGuardStopsAndChangesNothing(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, psRC: "1"})
	if r.rc == 0 {
		t.Errorf("exit 0: the script went on although it could not read the project's containers\n%s", r.stderr)
	}
	for _, want := range []string{"could not read the containers of the compose project 'guardtest'", "Nothing was changed"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the message does not say %q:\n%s", want, r.stderr)
		}
	}
	for _, c := range r.calls {
		if isComposeCall(c) {
			t.Errorf("a compose command ran: %q", c)
		}
	}
	if !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("a file was written in the project dir:\nbefore %v\nafter  %v", r.filesBefore, r.now)
	}
}

// row 6: unchanged
func TestUpgradeSh_TheProxyFileNamedByComposeFileIsNotRefused(t *testing.T) {
	// the guard is about the file that is NOT named: naming it is the operator's own single-file choice and is not this guard's business
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, args: []string{"--compose-file", "docker-compose.sync-proxy.yaml"}})
	if strings.Contains(r.stderr, "runs the sync proxy") {
		t.Errorf("the guard fired for a proxy file that was named:\n%s", r.stderr)
	}
	if len(r.calls) == 0 {
		t.Error("the script never reached docker: the guard stopped a run it must not stop")
	}
}

func TestUpgradeSh_WithoutTheProxyFileTheNormalPathRunsAsBefore(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, services: []string{"openvpn", "ovpn-admin"}})
	if strings.Contains(r.stderr, "runs the sync proxy") {
		t.Errorf("the guard fired with no proxy file:\n%s", r.stderr)
	}
	// the label read comes first, then the normal path's first docker call
	if callIndex(r.calls, "compose version") < 0 {
		t.Errorf("the normal path did not reach its first docker call (compose version): %v\n%s", r.calls, r.stderr)
	}
	if strings.Contains(r.stdout, "is in the project dir, but no container") {
		t.Errorf("the 'file is present but not in use' line was printed with no proxy file:\n%s", r.stdout)
	}
}

// row 2 (N2, the defect, whole run): a checkout with the tracked proxy file, --dry-run --accept-client-reissue, reaches the plan
func TestUpgradeSh_ACheckoutWithTheTrackedProxyFileReachesThePlanOnADryRun(t *testing.T) {
	r := newUpRig(t, "", true)
	if err := os.WriteFile(filepath.Join(r.proj, "docker-compose.sync-proxy.yaml"), []byte("services:\n  sync-proxy:\n    image: z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rc, stdout, stderr, calls := r.run([]string{"SHIM_PROJECT=uptest", "SHIM_SERVICES=openvpn ovpn-admin"}, "--dry-run", "--accept-client-reissue")
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if strings.Contains(stderr, "runs the sync proxy") {
		t.Errorf("the guard refused:\n%s", stderr)
	}
	if !strings.Contains(stdout, "== Plan") || !strings.Contains(stdout, "tls-crypt-v2-init.sh") {
		t.Errorf("the run did not reach the plan:\n%s", stdout)
	}
	for _, bad := range []string{"build", " run ", "up -d", " exec ", "stop"} {
		if callIndex(calls, bad) >= 0 {
			t.Errorf("the dry run called docker with %q: %v", bad, calls)
		}
	}
	if len(r.backups()) != 0 {
		t.Errorf("the dry run took a backup")
	}
}
