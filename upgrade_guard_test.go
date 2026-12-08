package main

// F-C, the upgrade.sh half (QA, report of t_58d6ecef on 9de66cf), and N2 (the guard decides from the running stack, not from a file).
// scripts/upgrade.sh names one compose file, and a master that runs the sync proxy is started from two. Recreating openvpn from the base
// file alone drops the proxy port and its fence and leaves the panel and the proxy in the old namespace, so the script refuses before it
// does anything. N2: the first form of the guard asked whether docker-compose.sync-proxy.yaml EXISTS in the project dir. That file is tracked
// in the repository, so every git checkout of it (the documented deployment: git clone and ./start.sh) was refused as a proxy master, and a
// master started from a copy of the file kept elsewhere was not. The guard now asks the project's own containers (Compose labels) whether a
// service "sync-proxy" exists.
//
// The script is run for real, with a docker in front of the real PATH that records every call. The shim is a small docker, not a rubber
// stamp: it reads the WHOLE argv of "docker ps" and answers only what that argv asks for (SHIM_CONTAINERS is the table of containers that
// exist: project, service, name, state).
//   -a / --all     without it only running containers are listed, with it stopped ones too
//   --filter       only label=com.docker.compose.project=NAME, matched for EXACT equality with a container's project (never a substring)
//   --format       {{.Label "com.docker.compose.service"}} prints service names, {{.Names}} prints container names; any other template, any
//                  other filter and any other flag FAILS THE TEST (rc 98, a line in SHIM_FAIL that the harness turns into t.Errorf), because
//                  a guard that asks for a field no row covers is how four weakened guards once passed 16 of 16 rows
//   -q             container ids
// No match prints nothing and exits 0, as docker does. "docker compose version" answers; every other call exits 99. "Before any compose
// command" is then a check of the recorded calls: every one of them is a "docker ps", none is a compose subcommand, and not one file was
// written in the project dir. The rule these rows hold: a change that makes the guard WEAKER turns a row red (the four weakened guards QA
// built are named at the rows that kill them).
//
// Not covered here: a proxy service renamed away from "sync-proxy" is not seen (L5, a known limit of the guard, recorded in the release note).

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
fail() { printf 'SHIM: %s\n' "$*" >> "$SHIM_FAIL"; printf 'SHIM: %s\n' "$*" >&2; exit 98; }
if [ "$1" = "ps" ]; then
  [ -z "$SHIM_PS_RC" ] || exit "$SHIM_PS_RC"
  shift
  all=0; quiet=0; have_filter=0; want=; format=
  while [ $# -gt 0 ]; do
    case "$1" in
      -a|--all) all=1 ;;
      -q|--quiet) quiet=1 ;;
      -aq|-qa) all=1; quiet=1 ;;
      -f|--filter)
        [ $# -ge 2 ] || fail "docker ps: $1 has no value"
        [ "$have_filter" = 0 ] || fail "docker ps: a second filter is not modelled: $2"
        case "$2" in
          label=com.docker.compose.project=*) have_filter=1; want=${2#label=com.docker.compose.project=} ;;
          *) fail "docker ps: filter '$2' is not label=com.docker.compose.project=NAME" ;;
        esac
        shift ;;
      --format)
        [ $# -ge 2 ] || fail "docker ps: --format has no value"
        format=$2; shift ;;
      *) fail "docker ps: argument '$1' is not modelled" ;;
    esac
    shift
  done
  if [ -n "$format" ]; then
    case "$format" in
      '{{.Label "com.docker.compose.service"}}') field=service ;;
      '{{.Names}}') field=name ;;
      *) fail "docker ps: the template '$format' is not modelled" ;;
    esac
  elif [ "$quiet" = 1 ]; then
    field=id
  else
    fail "docker ps: neither --format nor -q, the table is not modelled"
  fi
  printf '%s\n' "$SHIM_CONTAINERS" | while read -r p s n st; do
    [ -n "$p" ] || continue
    [ "$have_filter" = 0 ] || [ "$p" = "$want" ] || continue
    [ "$all" = 1 ] || [ "$st" = running ] || continue
    case "$field" in service) printf '%s\n' "$s" ;; name) printf '%s\n' "$n" ;; id) printf 'id-%s\n' "$n" ;; esac
  done
  exit 0
fi
[ "$1" = "compose" ] && [ "$2" = "version" ] && { echo "Docker Compose version v2.29.0"; exit 0; }
exit 99
`

// a container that exists on the shim's docker, in a project other than "guardtest"
type guardContainer struct {
	project, service string
	stopped          bool
}

type guardOpts struct {
	proxyFile bool             // docker-compose.sync-proxy.yaml is in the project dir (every git checkout has it)
	services  []string         // services of the RUNNING containers of the project "guardtest" (the name the script is given)
	stopped   []string         // services of the STOPPED containers of the project "guardtest"
	others    []guardContainer // containers of other projects
	psRC      string           // the rc of "docker ps": docker is installed but does not answer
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

// the table the shim reads: "project service name state", one container per line
func guardTable(o guardOpts) string {
	var b strings.Builder
	n := 0
	add := func(project, service string, stopped bool) {
		n++
		state := "running"
		if stopped {
			state = "exited"
		}
		b.WriteString(project + " " + service + " " + project + "-" + service + "-" + string(rune('0'+n)) + " " + state + "\n")
	}
	for _, s := range o.services {
		add("guardtest", s, false)
	}
	for _, s := range o.stopped {
		add("guardtest", s, true)
	}
	for _, c := range o.others {
		add(c.project, c.service, c.stopped)
	}
	return b.String()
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
	shimFail := filepath.Join(dir, "shim.fail")
	if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(guardShim), 0o755); err != nil {
		t.Fatal(err)
	}
	args := append([]string{script, "--project-dir", proj, "--project-name", "guardtest", "--dry-run", "--yes"}, o.args...)
	cmd := exec.Command("bash", args...)
	cmd.Env = []string{"PATH=" + shim + ":" + os.Getenv("PATH"), "HOME=" + dir, "SHIM_CALLS=" + calls, "SHIM_FAIL=" + shimFail,
		"SHIM_CONTAINERS=" + guardTable(o), "SHIM_PS_RC=" + o.psRC}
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
	// the shim was asked for something it does not model: that is a failure of the guard under test, however the script went on
	if b, err := os.ReadFile(shimFail); err == nil {
		t.Errorf("the guard asked the shim for something no row covers:\n%s", b)
	}
	return r
}

// the words of a recorded call, so that "-a" is the flag and not a piece of another word
func callHasWord(c string, words ...string) bool {
	for _, f := range strings.Fields(c) {
		for _, w := range words {
			if f == w {
				return true
			}
		}
	}
	return false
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
		// the whole word, so that the project "guardtest-x" is not the project "guardtest"
		if !callHasWord(c, "label=com.docker.compose.project=guardtest") {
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

// the script went on: no refusal, and it reached its first compose call
func assertNotRefused(t *testing.T, r guardRun, what string) {
	t.Helper()
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("%s: the guard refused:\n%s", what, r.stderr)
	}
	if callIndex(r.calls, "compose version") < 0 {
		t.Errorf("%s: the script never reached its first compose call (compose version): %v\n%s", what, r.calls, r.stderr)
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
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the guard refused a checkout whose stack has no sync-proxy service:\n%s", r.stderr)
	}
	if !strings.Contains(r.stdout, "== Preflight") {
		t.Errorf("the script did not reach the preflight:\nstdout: %s\nstderr: %s", r.stdout, r.stderr)
	}
	if callIndex(r.calls, "compose version") < 0 {
		t.Errorf("the script never reached its first compose call (compose version): %v\n%s", r.calls, r.stderr)
	}
	// one line, so the operator is not surprised that a file in the directory is not used: true here, the stack exists and none of its
	// containers is the proxy
	if !strings.Contains(r.stdout, "docker-compose.sync-proxy.yaml is in the project dir, but no container of the project 'guardtest' is the sync-proxy service") ||
		!strings.Contains(r.stdout, "docker-compose.yaml is the file the stack uses") {
		t.Errorf("no line says that the present proxy file is not in use:\n%s", r.stdout)
	}
}

// ---- the rows that make each weakened guard visible. Each fails against the mutant it names and passes against the guard.

// MUTANT "grep -q" for "grep -qx": the service name sync-proxy-2 contains sync-proxy, and a stack with it (and no proxy) is falsely refused
func TestUpgradeSh_NearNameWithAHyphenIsNotTheSyncProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn", "ovpn-admin", "sync-proxy-2"}})
	assertNotRefused(t, r, "services openvpn, ovpn-admin, sync-proxy-2")
}

// MUTANT "grep -q" for "grep -qx": mysync-proxy contains sync-proxy as its tail
func TestUpgradeSh_NearNameWithAPrefixIsNotTheSyncProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"mysync-proxy"}})
	assertNotRefused(t, r, "service mysync-proxy")
}

// MUTANT "docker ps" without -a: a stopped proxy is invisible, and the script goes on and recreates openvpn under a proxy that will be
// started again in the old namespace. The message names the way out, because the stopped container is what stops the script.
func TestUpgradeSh_AStoppedSyncProxyIsRefusedToo(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn"}, stopped: []string{"sync-proxy"}})
	assertRefusedBeforeAnyComposeCommand(t, r)
	// L3: every proxy container of the project is stopped, so say that, and that docker rm is what clears the refusal
	for _, want := range []string{"is stopped", "'docker rm' on it clears this refusal", "once you are sure you no longer need the sync proxy"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("a refusal caused by a stopped proxy does not say %q:\n%s", want, r.stderr)
		}
	}
}

// MUTANT "docker ps" without -a, read from the record instead of the outcome: the call that decides asks for stopped containers as well
func TestUpgradeSh_TheGuardReadAsksForStoppedContainersToo(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn"}, stopped: []string{"sync-proxy"}})
	assertRefusedBeforeAnyComposeCommand(t, r)
	if len(r.calls) == 0 || !callHasWord(r.calls[0], "-a", "--all") {
		t.Errorf("the first docker call, the guard's read, does not ask for stopped containers (-a or --all): %v", r.calls)
	}
}

// MUTANT --format '{{.Names}}': container names are guardtest-sync-proxy-1, never "sync-proxy", so a running proxy would go unseen. The
// answer must come from the service label, and the record proves which field the guard asked for.
func TestUpgradeSh_TheGuardAsksForTheServiceLabelNotTheContainerName(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn", "ovpn-admin", "sync-proxy"}})
	assertRefusedBeforeAnyComposeCommand(t, r)
	if len(r.calls) == 0 || !strings.Contains(r.calls[0], "com.docker.compose.service") {
		t.Errorf("the guard's read does not ask for the service label (com.docker.compose.service): %v", r.calls)
	}
	for _, c := range r.calls {
		if strings.Contains(c, "{{.Names}}") {
			t.Errorf("the guard decided from container names: %q", c)
		}
	}
	// the refusal of a RUNNING proxy is a real one: no word about removing it
	if strings.Contains(r.stderr, "docker rm") || strings.Contains(r.stderr, "is stopped") {
		t.Errorf("a running proxy is refused with advice for a stopped one:\n%s", r.stderr)
	}
}

// the hint is for a project whose proxy containers are ALL stopped: with one running as well, the running one is the reason
func TestUpgradeSh_NoRemoveAdviceWhileAnyProxyContainerRuns(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn", "sync-proxy"}, stopped: []string{"sync-proxy"}})
	assertRefusedBeforeAnyComposeCommand(t, r)
	if strings.Contains(r.stderr, "docker rm") || strings.Contains(r.stderr, "is stopped") {
		t.Errorf("a project with a running proxy container is told to remove it:\n%s", r.stderr)
	}
}

// MUTANT --filter label=com.docker.compose.project=${PROJECT_NAME}-x: the read is for another project, and the proxy of the project
// "guardtest-x" is not the proxy of "guardtest". The shim matches the filter for equality, so a read of the wrong project sees the proxy of
// that one and refuses; the guard asked about "guardtest" sees its own two services and goes on.
func TestUpgradeSh_AProxyOfAnotherProjectIsNotThisProjectsProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, services: []string{"openvpn", "ovpn-admin"},
		others: []guardContainer{{project: "guardtest-x", service: "sync-proxy"}, {project: "guardtest-x", service: "openvpn"}}})
	assertNotRefused(t, r, "a sync-proxy container in project guardtest-x, the query for guardtest")
}

// the project has no container at all (a wrong --project-name, or a stack that was never created), the proxy file is there: not refused
// (unchanged), and no claim that "this stack does not use it": the script cannot know, and preflight's warning is the one voice
func TestUpgradeSh_NoContainerAtAllNeitherRefusesNorClaimsTheStackDoesNotUseTheFile(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true})
	assertNotRefused(t, r, "no container in the project")
	for _, bad := range []string{"does not use it", "is in the project dir, but no container", "is the file the stack uses"} {
		if strings.Contains(r.stdout, bad) || strings.Contains(r.stderr, bad) {
			t.Errorf("a project with no container is told %q although nothing is known of its stack:\nstdout: %s\nstderr: %s", bad, r.stdout, r.stderr)
		}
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
		if rc != 0 || strings.Contains(stderr, "cannot upgrade a master that runs the sync proxy") {
			t.Errorf("%s: refused or failed, rc %d:\n%s", name, rc, stderr)
		}
		if !strings.Contains(stdout, "== Plan") {
			t.Errorf("%s: the run did not reach the plan:\n%s", name, stdout)
		}
		if !strings.Contains(stderr, "no containers belong to the compose project 'uptest'") {
			t.Errorf("%s: preflight did not warn that the project has no container:\n%s", name, stderr)
		}
		// L4: the one message states the consequence plainly, before any backup: what it cannot tell, which dirs it will back up, and under
		// which name it will build and start. A wrong --project-name on a checkout is not refused (a stopped stack has no container).
		for _, want := range []string{"no container of the project 'uptest' exists", "cannot tell whether the stack you mean runs the sync proxy",
			"it will back up easyrsa_master ccd_master and then build and start the project under the name 'uptest'"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%s: the warning does not state the consequence, missing %q:\n%s", name, want, stderr)
			}
		}
		if strings.Count(stderr, "no containers belong to the compose project") != 1 {
			t.Errorf("%s: the empty project is not told in exactly one message:\n%s", name, stderr)
		}
		// L2: nothing is known of the stack, so no claim that it does not use the file
		if strings.Contains(stdout, "does not use it") || strings.Contains(stderr, "does not use it") {
			t.Errorf("%s: a project with no container is told that its stack does not use the proxy file:\n%s\n%s", name, stdout, stderr)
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
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the guard fired for a proxy file that was named:\n%s", r.stderr)
	}
	if len(r.calls) == 0 {
		t.Error("the script never reached docker: the guard stopped a run it must not stop")
	}
}

func TestUpgradeSh_WithoutTheProxyFileTheNormalPathRunsAsBefore(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, services: []string{"openvpn", "ovpn-admin"}})
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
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
	if strings.Contains(stderr, "cannot upgrade a master that runs the sync proxy") {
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
