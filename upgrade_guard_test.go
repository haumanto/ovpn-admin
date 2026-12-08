package main

// F-C, the upgrade.sh half (QA, report of t_58d6ecef on 9de66cf), and N2 (the guard decides from the running stack, not from a file).
// scripts/upgrade.sh names one compose file, and a master that runs the sync proxy is started from two. Recreating openvpn from the base
// file alone drops the proxy port and its fence and leaves the panel and the proxy in the old namespace, so the script refuses before it
// does anything. N2: the first form of the guard asked whether docker-compose.sync-proxy.yaml EXISTS in the project dir. That file is tracked
// in the repository, so every git checkout of it (the documented deployment: git clone and ./start.sh) was refused as a proxy master, and a
// master started from a copy of the file kept elsewhere was not. The guard now asks the project's own containers (Compose labels) whether a
// service "sync-proxy" exists.
//
// THE GUARD ROWS RUN AGAINST THE REAL DOCKER, NOT A MODEL OF IT. The first harness of this file was a shim that imitated "docker ps". It
// imitated it wrongly in two ways that mattered, and four weakened guards (QA's B1, B2, B4, C4) passed every row because of it:
//   - real docker lists the NEWEST container first; the shim listed the oldest first, so a guard that read only the last line, or skipped
//     the first line as a header, looked right against the shim and was wrong against docker (B1, B2);
//   - real docker lets -q win over --format ("WARNING: Ignoring custom format, because both --format and --quiet are set") and prints
//     container ids; the shim let --format win, so a guard that added -q to its read still got service names from the shim (B4, C4).
// So: the rows create real containers (alpine:3, "sleep", --network none, the Compose labels), the script is given a "docker" that records
// its argv and execs the real binary, and every container a row created is removed in t.Cleanup, which fails the test if one survives.
// A shim of docker remains for exactly two rows, because real docker cannot be made broken or absent on demand: "docker is installed but
// does not answer" (guardShim, SHIM_PS_RC) and "no docker in PATH" (a PATH of symlinks with no docker).
//
// THIS FILE NEEDS A DOCKER DAEMON. Without a docker CLI in PATH every row that needs one is SKIPPED (the one skip path, requireDocker), and
// a green run without docker proves nothing about the guard. With the CLI in PATH and no daemon behind it the rows FAIL, they do not skip.
// The Go test image has no docker: mount the host's CLI and socket (see the card t_ba0c27e4 for the command).
//
// "Before any compose command" is a check of the recorded calls: every one of them is a "docker ps", none is a compose subcommand, and not
// one file was written in the project dir. The rule these rows hold: a change that makes the guard WEAKER, or reads it in a way real docker
// answers differently, turns a row red (the weakened guards QA built are named at the rows that kill them).
//
// Not covered here: a proxy service renamed away from "sync-proxy" is not seen (L5, a known limit of the guard, recorded in the release note).

import (
	"crypto/rand"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

// the wrapper in front of the real docker: it records the whole argv, then execs the real binary. Nothing is answered by the wrapper.
const guardDockerWrapper = `#!/bin/sh
printf '%s\n' "docker $*" >> "$SHIM_CALLS"
exec "$GUARD_REAL_DOCKER" "$@"
`

// the same wrapper for the whole-run rows (upgrade_v050_test.go's rig): "docker ps" is the real docker's, every other call is that rig's
// stand-in (docker.up), which answers the compose calls of the later stages that no guard row is about
const guardPsPassthrough = `#!/bin/sh
if [ "$1" = "ps" ]; then
  printf '%s\n' "docker $*" >> "$SHIM_CALLS"
  exec "$GUARD_REAL_DOCKER" "$@"
fi
exec "$(dirname "$0")/docker.up" "$@"
`

// the one shim that is left: docker is installed but does not answer
const guardShim = `#!/bin/sh
printf '%s\n' "docker $*" >> "$SHIM_CALLS"
if [ "$1" = "ps" ]; then exit "${SHIM_PS_RC:-1}"; fi
[ "$1" = "compose" ] && [ "$2" = "version" ] && { echo "Docker Compose version v2.29.0"; exit 0; }
exit 99
`

const guardOwnerLabel = "guardsh.owner"

// a container of a row, in the order the row creates it. docker lists the NEWEST first, so the last one created is the first line of a read.
type guardContainer struct {
	service string
	stopped bool
	project string // "" is the project under test; otherwise a project name in which "%s" stands for it (for example "%s-x")
}

func up(services ...string) []guardContainer {
	var out []guardContainer
	for _, s := range services {
		out = append(out, guardContainer{service: s})
	}
	return out
}

func down(services ...string) []guardContainer {
	var out []guardContainer
	for _, s := range services {
		out = append(out, guardContainer{service: s, stopped: true})
	}
	return out
}

func inProject(project string, cs []guardContainer) []guardContainer {
	for i := range cs {
		cs[i].project = project
	}
	return cs
}

// the containers of a row, in the order they are created
func created(parts ...[]guardContainer) []guardContainer {
	var out []guardContainer
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

type guardOpts struct {
	proxyFile  bool             // docker-compose.sync-proxy.yaml is in the project dir (every git checkout has it)
	containers []guardContainer // created in this order, on the real docker, in the project the script is given
	psRC       string           // the rc of "docker ps": docker is installed but does not answer (the shim row)
	noDocker   bool             // docker is not in PATH (the other shim row)
	args       []string
}

type guardRun struct {
	project          string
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

// ---- the real docker

// requireDocker is the ONE skip path of the guard rows: no docker CLI in PATH. A skipped row says so; a passing fake row would not.
func requireDocker(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("docker is not installed: the guard rows need a real docker")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// bash is the script's interpreter: its absence is a broken test host, not a reason to skip a row
func requireBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatalf("bash is not installed: the guard rows run scripts/upgrade.sh with it (%v)", err)
	}
}

// the docker settings of the caller that the script's docker must keep, because the script gets an otherwise empty environment
func dockerEnv(docker string) []string {
	env := []string{"GUARD_REAL_DOCKER=" + docker}
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONFIG"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

var (
	guardLabSeq atomic.Int64
	notAlnum    = regexp.MustCompile(`[^a-z0-9]+`)
)

type guardMade struct {
	name, project, service string
	stopped                bool
}

// a guardLab owns the real containers of one row. Every one of them carries the label guardsh.owner=<its project>, and t.Cleanup removes
// them all and FAILS the test if one is still there afterwards: a test that leaks a container is a defect in the test.
type guardLab struct {
	t       *testing.T
	docker  string
	project string // the project under test: guardsh_<test>_<random>_<n>, unique per row, per process and per container, so parallel runs cannot collide
	made    []guardMade
}

func newGuardLab(t *testing.T) *guardLab {
	t.Helper()
	l := &guardLab{t: t, docker: requireDocker(t)}
	name := strings.Trim(notAlnum.ReplaceAllString(strings.ToLower(strings.TrimPrefix(t.Name(), "TestUpgradeSh_")), "_"), "_")
	if len(name) > 40 {
		name = strings.Trim(name[:40], "_")
	}
	// unique per row, per process AND per machine-namespace: a pid is not enough (parallel test containers each see the same small pids), so
	// the project carries random bytes as well
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	l.project = fmt.Sprintf("guardsh_%s_%x_%d", name, rnd, guardLabSeq.Add(1))
	t.Cleanup(l.cleanup)
	return l
}

func (l *guardLab) dock(args ...string) string {
	l.t.Helper()
	out, err := exec.Command(l.docker, args...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// create makes one inert container of the Compose shape: the project and service labels, alpine:3 running sleep, no network, no volume
func (l *guardLab) create(c guardContainer) {
	l.t.Helper()
	project := l.project
	if c.project != "" {
		project = strings.ReplaceAll(c.project, "%s", l.project)
	}
	// the container NAME is not the service (a Compose name is <project>-<service>-<n>); a service name docker would not take as part of a
	// container name (a space) is written with an underscore there, and the label keeps the service exactly
	name := fmt.Sprintf("%s-%s-%d", project, regexp.MustCompile(`[^A-Za-z0-9_.-]`).ReplaceAllString(c.service, "_"), len(l.made)+1)
	// recorded before the call: a create that fails half way is still removed by the cleanup
	l.made = append(l.made, guardMade{name: name, project: project, service: c.service, stopped: c.stopped})
	l.dock("run", "-d", "--name", name, "--network", "none",
		"--label", "com.docker.compose.project="+project, "--label", "com.docker.compose.service="+c.service,
		"--label", guardOwnerLabel+"="+l.project, "alpine:3", "sleep", "600")
	if c.stopped {
		l.dock("stop", "-t", "0", name)
	}
}

func (l *guardLab) createAll(cs []guardContainer) {
	l.t.Helper()
	for _, c := range cs {
		l.create(c)
	}
	l.checkDockerOrder()
}

// services of the project under test as docker lists them, the way the guard asks (all=true is -a)
func (l *guardLab) listServices(all bool) []string {
	l.t.Helper()
	args := []string{"ps"}
	if all {
		args = append(args, "-a")
	}
	args = append(args, "--filter", "label=com.docker.compose.project="+l.project, "--format", `{{.Label "com.docker.compose.service"}}`)
	var lines []string
	for _, ln := range strings.Split(l.dock(args...), "\n") {
		if ln != "" {
			lines = append(lines, ln)
		}
	}
	return lines
}

// the premise of every row, measured and not assumed: real docker lists the newest container first. If this docker does not, the row would
// not be testing the order it claims to, so the row stops here.
func (l *guardLab) checkDockerOrder() {
	l.t.Helper()
	var all, running []string
	for i := len(l.made) - 1; i >= 0; i-- {
		m := l.made[i]
		if m.project != l.project {
			continue
		}
		all = append(all, m.service)
		if !m.stopped {
			running = append(running, m.service)
		}
	}
	if got := l.listServices(true); !reflect.DeepEqual(got, all) {
		l.t.Fatalf("docker ps -a does not list the project newest first: want %v, got %v", all, got)
	}
	if got := l.listServices(false); !reflect.DeepEqual(got, running) {
		l.t.Fatalf("docker ps does not list the running containers of the project newest first: want %v, got %v", running, got)
	}
}

func (l *guardLab) ownerIDs() ([]string, error) {
	out, err := exec.Command(l.docker, "ps", "-a", "-q", "--filter", "label="+guardOwnerLabel+"="+l.project).Output()
	return strings.Fields(string(out)), err
}

// the cleanup: remove every container the row created, then prove none is left (by the owner label and by each name)
func (l *guardLab) cleanup() {
	t := l.t
	if len(l.made) > 0 {
		args := []string{"rm", "-f"}
		for _, m := range l.made {
			args = append(args, m.name)
		}
		if out, err := exec.Command(l.docker, args...).CombinedOutput(); err != nil {
			// a name whose create never happened is not an error of the row; the survivor checks below decide
			t.Logf("docker rm -f of the row's containers: %v\n%s", err, out)
		}
	}
	ids, err := l.ownerIDs()
	if err != nil {
		t.Errorf("could not list the containers left by this row: %v", err)
	}
	if len(ids) > 0 {
		t.Errorf("the row leaked %d container(s) with %s=%s: %v", len(ids), guardOwnerLabel, l.project, ids)
		_ = exec.Command(l.docker, append([]string{"rm", "-f"}, ids...)...).Run()
	}
	for _, m := range l.made {
		out, _ := exec.Command(l.docker, "ps", "-a", "-q", "--filter", "name=^/"+m.name+"$").Output()
		if strings.TrimSpace(string(out)) != "" {
			t.Errorf("the container %s of this row survived the cleanup", m.name)
		}
	}
}

// ---- running the script

// a PATH directory with the tools the script needs before its guard and no docker at all
func pathWithoutDocker(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "nodocker")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"bash", "sh", "env", "realpath", "dirname", "basename", "cat", "date", "mkdir", "id", "tr", "grep", "sed", "awk",
		"readlink", "uname", "hostname", "mktemp", "rm", "tar", "sha256sum", "curl", "cp", "mv", "find", "sort", "head", "tail", "wc", "cut",
		"tee", "ls", "stat", "flock", "sleep", "printf", "touch", "chmod", "ln", "xargs", "diff", "cmp", "gzip", "sync", "df", "du", "nc", "python3"} {
		if p, err := exec.LookPath(tool); err == nil {
			if abs, err := filepath.Abs(p); err == nil {
				if err := os.Symlink(abs, filepath.Join(bin, tool)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(bin, "docker")); err == nil {
		t.Fatal("the PATH of the no-docker row has a docker in it")
	}
	return bin
}

func runUpgradeGuard(t *testing.T, o guardOpts) guardRun {
	t.Helper()
	requireBash(t)
	script, err := filepath.Abs("scripts/upgrade.sh")
	if err != nil {
		t.Fatal(err)
	}
	project := "guardtest" // the shim rows have no container to name
	var env []string
	dir := t.TempDir()
	proj := filepath.Join(dir, "proj")
	shim := filepath.Join(dir, "shim")
	for _, d := range []string{proj, shim} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(dir, "docker.calls")
	path := shim + ":" + os.Getenv("PATH")
	switch {
	case o.noDocker:
		path = pathWithoutDocker(t, dir)
	case o.psRC != "":
		if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(guardShim), 0o755); err != nil {
			t.Fatal(err)
		}
		env = append(env, "SHIM_PS_RC="+o.psRC)
	default:
		lab := newGuardLab(t)
		project = lab.project
		lab.createAll(o.containers)
		if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(guardDockerWrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		env = append(env, dockerEnv(lab.docker)...)
	}
	if err := os.WriteFile(filepath.Join(proj, "docker-compose.yaml"), []byte("services:\n  openvpn:\n    image: x\n  ovpn-admin:\n    image: y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o.proxyFile {
		if err := os.WriteFile(filepath.Join(proj, "docker-compose.sync-proxy.yaml"), []byte("services:\n  sync-proxy:\n    image: z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := append([]string{script, "--project-dir", proj, "--project-name", project, "--dry-run", "--yes"}, o.args...)
	cmd := exec.Command("bash", args...)
	cmd.Env = append([]string{"PATH=" + path, "HOME=" + dir, "SHIM_CALLS=" + calls}, env...)
	var outb, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &outb, &errb
	before := projectFiles(t, proj)
	runErr := cmd.Run()
	r := guardRun{project: project, stdout: outb.String(), stderr: errb.String(), filesBefore: before, now: projectFiles(t, proj)}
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

// the call asks for ids: --quiet, -q, or -q inside a cluster of short flags (-aq, -qa). Real docker lets this beat --format.
func callAsksQuiet(c string) bool {
	for _, f := range strings.Fields(c) {
		if f == "--quiet" || (strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.Contains(f, "q")) {
			return true
		}
	}
	return false
}

func callAsksFormat(c string) bool {
	for _, f := range strings.Fields(c) {
		if f == "--format" || strings.HasPrefix(f, "--format=") {
			return true
		}
	}
	return false
}

// a compose command of either generation: "docker compose ..." or "docker-compose ..." (the label name "com.docker.compose.*" is not one)
func isComposeCall(c string) bool {
	f := strings.Fields(c)
	return (len(f) > 1 && f[0] == "docker" && f[1] == "compose") || (len(f) > 0 && f[0] == "docker-compose")
}

// assertGuardReadsAreFormatReads: on real docker -q beats --format, so a guard read that asks for ids gets container ids where it parses
// service names, and sees no proxy (QA B4 for the first read, C4 for the second). Every call of a refused run IS a guard read.
func assertGuardReadsAreFormatReads(t *testing.T, calls []string) {
	t.Helper()
	for _, c := range calls {
		if !callAsksFormat(c) {
			t.Errorf("a guard read does not ask for --format: %q", c)
		}
		if callAsksQuiet(c) {
			t.Errorf("a guard read asks for -q/--quiet, which real docker lets win over --format (it then prints container ids, not service names): %q", c)
		}
	}
}

// assertRefusedBeforeAnyComposeCommand is the invariant of the old zero-docker-calls check, kept in its substance: the only docker calls
// before the refusal are the read-only label read, no compose subcommand of any kind ran (up, down, stop, start, rm, create, recreate,
// build, pull, run, and not even version or config), no backup dir exists and no file was written. stoppedHint says whether the
// refusal must carry the L3 clause (every proxy container of the project is stopped) or must not (a proxy container runs).
func assertRefusedBeforeAnyComposeCommand(t *testing.T, r guardRun, stoppedHint bool) {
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
		// the whole word, so that the project "guardsh_x-x" is not the project "guardsh_x"
		if !callHasWord(c, "label=com.docker.compose.project="+r.project) {
			t.Errorf("the read is not scoped to the project: %q", c)
		}
	}
	assertGuardReadsAreFormatReads(t, r.calls)
	if !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("a file or directory was written in the project dir before the refusal (backups/ included):\nbefore %v\nafter  %v", r.filesBefore, r.now)
	}
	for _, want := range []string{"service 'sync-proxy'", "docker-compose.sync-proxy.yaml", "runs the sync proxy", "cannot upgrade a master that runs the sync proxy in this version", `README.md under "Upgrading" by hand`, "Nothing was changed"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the message does not say %q:\n%s", want, r.stderr)
		}
	}
	if stoppedHint {
		// L3: every proxy container of the project is stopped, so say that, and that docker rm is what clears the refusal
		for _, want := range []string{"is stopped", "'docker rm' on it clears this refusal", "once you are sure you no longer need the sync proxy"} {
			if !strings.Contains(r.stderr, want) {
				t.Errorf("a refusal caused by a stopped proxy does not say %q:\n%s", want, r.stderr)
			}
		}
	} else if strings.Contains(r.stderr, "docker rm") || strings.Contains(r.stderr, "is stopped") {
		// a proxy that runs is refused for a real reason: no word about removing it
		t.Errorf("a refusal with a running proxy container carries advice for a stopped one:\n%s", r.stderr)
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

// ---- the premises, measured on the docker the rows run against

// What the guard relies on, stated as tests of docker itself. If one of them goes red the rows below are not about the docker they think
// they are, and that is the finding.
func TestUpgradeSh_RealDockerPremisesTheGuardRowsRelyOn(t *testing.T) {
	requireBash(t)
	l := newGuardLab(t)
	l.createAll(created(up("openvpn"), down("ovpn-admin"), up("sync-proxy"), inProject("%s-x", up("sync-proxy"))))
	// newest first, and -a is what shows the stopped one (checkDockerOrder asserted both); the other project is not in this one's list
	if got := l.listServices(true); !reflect.DeepEqual(got, []string{"sync-proxy", "ovpn-admin", "openvpn"}) {
		t.Errorf("the project's read: %v", got)
	}
	// -q beats --format: ids on stdout, the warning on stderr, no service name anywhere on stdout
	cmd := exec.Command(l.docker, "ps", "-a", "-q", "--filter", "label=com.docker.compose.project="+l.project, "--format", `{{.Label "com.docker.compose.service"}}`)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	ids := strings.Fields(so.String())
	if len(ids) != 3 || !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(ids[0]) {
		t.Errorf("-q with --format did not print three container ids on stdout: %q", so.String())
	}
	if strings.Contains(so.String(), "sync-proxy") || !strings.Contains(se.String(), "Ignoring custom format") {
		t.Errorf("-q with --format: stdout %q, stderr %q", so.String(), se.String())
	}
}

// the wrapper is not a model: what it prints is what the real docker prints, and every call is recorded
func TestUpgradeSh_TheDockerWrapperReachesTheRealDockerAndRecordsTheArgv(t *testing.T) {
	requireBash(t)
	l := newGuardLab(t)
	l.createAll(created(up("openvpn"), up("sync-proxy")))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(guardDockerWrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(dir, "calls")
	args := []string{"ps", "-a", "--filter", "label=com.docker.compose.project=" + l.project, "--format", `{{.Label "com.docker.compose.service"}}`}
	cmd := exec.Command(filepath.Join(dir, "docker"), args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "SHIM_CALLS=" + calls}, dockerEnv(l.docker)...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Fields(string(out))[0] != "sync-proxy" || string(out) != l.dock(args...) {
		t.Errorf("the wrapper's answer is not the real docker's: %q", out)
	}
	rec, _ := os.ReadFile(calls)
	if !strings.HasPrefix(string(rec), "docker ps -a --filter label=com.docker.compose.project="+l.project+" --format ") {
		t.Errorf("the argv was not recorded: %q", rec)
	}
}

// the cleanup is proven, not trusted: after a sub-test that created containers has finished, none of them exists
func TestUpgradeSh_TheLabRemovesEveryContainerItCreated(t *testing.T) {
	docker := requireDocker(t)
	var owner string
	var names []string
	t.Run("lab", func(t *testing.T) {
		l := newGuardLab(t)
		l.createAll(created(up("openvpn"), down("sync-proxy"), inProject("%s-x", up("sync-proxy"))))
		owner = l.project
		for _, m := range l.made {
			names = append(names, m.name)
		}
		if ids, err := l.ownerIDs(); err != nil || len(ids) != 3 {
			t.Fatalf("the sub-test should have three containers while it runs: %v %v", ids, err)
		}
	})
	if len(names) != 3 {
		t.Fatalf("the sub-test did not create its containers: %v", names)
	}
	out, err := exec.Command(docker, "ps", "-a", "-q", "--filter", "label="+guardOwnerLabel+"="+owner).Output()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("containers of the finished sub-test survive: %q (%v)", out, err)
	}
	for _, n := range names {
		out, _ := exec.Command(docker, "ps", "-a", "-q", "--filter", "name=^/"+n+"$").Output()
		if strings.TrimSpace(string(out)) != "" {
			t.Errorf("the container %s survives its sub-test", n)
		}
	}
}

// ---- the rows

// row 3
func TestUpgradeSh_RefusesAMasterThatRunsTheSyncProxyBeforeAnyComposeCommand(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// row 4 (N2 point 4): a master started from a copy of the proxy file kept outside the project dir
func TestUpgradeSh_RefusesARunningSyncProxyEvenWhenTheFileIsNotInTheProjectDir(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, containers: up("openvpn", "ovpn-admin", "sync-proxy")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// row 1 (N2, the defect): a git checkout has the tracked file, and the master it deploys usually does not run the proxy
func TestUpgradeSh_ACheckoutWithTheTrackedProxyFileAndNoProxyContainerIsNotRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin")})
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
	if !strings.Contains(r.stdout, "docker-compose.sync-proxy.yaml is in the project dir, but no container of the project '"+r.project+"' is the sync-proxy service") ||
		!strings.Contains(r.stdout, "docker-compose.yaml is the file the stack uses") {
		t.Errorf("no line says that the present proxy file is not in use:\n%s", r.stdout)
	}
}

// ---- the order rows. Real docker lists the NEWEST container first; these rows put the proxy at every position of the read, because a
// guard that looks at one line only (or skips one) is right at some positions and wrong at the others.

// the proxy is created FIRST, so docker lists it LAST: openvpn, sync-proxy. A guard that reads only the first line (head -n 1) misses it.
func TestUpgradeSh_AProxyThatIsTheLastLineOfTheReadIsRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("sync-proxy", "openvpn", "ovpn-admin")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// the proxy is created LAST, so docker lists it FIRST. MUTANT B1 ([[ "${PROJECT_SERVICES##*$'\n'}" == sync-proxy ]], the last line only)
// and MUTANT B2 (tail -n +2 | grep -qx, the first line skipped as a header) both miss it, and the old shim, which listed oldest first and
// put the proxy last, let both pass.
func TestUpgradeSh_AProxyThatIsTheFirstLineOfTheReadIsRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// the proxy is neither first nor last: ovpn-admin, sync-proxy, openvpn. MUTANT B1 (last line only) misses it; so does any first-line-only read.
func TestUpgradeSh_AProxyInTheMiddleOfTheReadIsRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "sync-proxy", "ovpn-admin")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// the proxy is the only line: a read that skips the first line as a header (MUTANT B2) sees nothing
func TestUpgradeSh_AProxyThatIsTheOnlyContainerIsRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("sync-proxy")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// the same positions for a STOPPED proxy, which only the -a read sees
func TestUpgradeSh_AStoppedProxyIsRefusedAtEveryPositionOfTheRead(t *testing.T) {
	for name, cs := range map[string][]guardContainer{
		"first line":  created(up("openvpn"), up("ovpn-admin"), down("sync-proxy")),
		"middle":      created(up("openvpn"), down("sync-proxy"), up("ovpn-admin")),
		"last line":   created(down("sync-proxy"), up("openvpn"), up("ovpn-admin")),
		"only":        down("sync-proxy"),
		"running too": created(down("sync-proxy"), up("openvpn"), up("sync-proxy")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: cs})
			assertRefusedBeforeAnyComposeCommand(t, r, name != "running too")
		})
	}
}

// ---- the flags that real docker answers differently from a model

// MUTANT B4 (docker ps -a -q ... --format ...: -q wins on real docker, the read gets ids, no proxy is ever seen) and MUTANT C4 (the same -q
// on the second read, the one that decides the stopped hint). The record is read as docker would read it: a guard read has --format and
// no -q, --quiet or -q inside a cluster of short flags. The second read exists (it runs once a proxy is found) and asks WITHOUT -a.
func TestUpgradeSh_TheGuardReadsAskForFormatAndNeverForQuiet(t *testing.T) {
	for name, cs := range map[string][]guardContainer{
		"running proxy": up("openvpn", "sync-proxy"),
		"stopped proxy": created(up("openvpn"), down("sync-proxy")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: cs})
			assertRefusedBeforeAnyComposeCommand(t, r, name == "stopped proxy")
			if len(r.calls) != 2 {
				t.Fatalf("a refusal makes exactly two read-only reads (the project's containers, then the running ones): %v", r.calls)
			}
			assertGuardReadsAreFormatReads(t, r.calls)
			if !callHasWord(r.calls[0], "-a", "--all") {
				t.Errorf("the first read does not ask for stopped containers (-a or --all): %q", r.calls[0])
			}
			if callHasWord(r.calls[1], "-a", "--all") || callAsksQuiet(r.calls[1]) {
				t.Errorf("the second read must list the RUNNING containers only (no -a, no -q): %q", r.calls[1])
			}
		})
	}
}

// ---- the rows that make each other weakened guard visible. Each fails against the mutant it names and passes against the guard.

// MUTANT "grep -q" for "grep -qx": the service name sync-proxy-2 contains sync-proxy, and a stack with it (and no proxy) is falsely refused
func TestUpgradeSh_NearNameWithAHyphenIsNotTheSyncProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy-2")})
	assertNotRefused(t, r, "services openvpn, ovpn-admin, sync-proxy-2")
}

// MUTANT "grep -q" for "grep -qx": mysync-proxy contains sync-proxy as its tail
func TestUpgradeSh_NearNameWithAPrefixIsNotTheSyncProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("mysync-proxy")})
	assertNotRefused(t, r, "service mysync-proxy")
}

// MUTANT "grep -q" for "grep -qx" (and a prefix match "sync-proxy*"): sync-proxy.old starts with sync-proxy
func TestUpgradeSh_NearNameWithADotSuffixIsNotTheSyncProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "sync-proxy.old")})
	assertNotRefused(t, r, "service sync-proxy.old")
}

// MUTANT B11 (grep -qxi: case-insensitive) and MUTANT B12 (grep -qxE "sync.proxy.?": a dot that matches any character, an optional tail):
// docker's service labels are case-sensitive and these are other services, so a stack with only these is not a proxy master. These rows hold
// the guard as it is; they exist so that a future over-strict edit turns red.
func TestUpgradeSh_ServicesThatOnlyLookLikeTheProxyAreNotTheSyncProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "SYNC-PROXY", "Sync-Proxy", "sync.proxy", "sync_proxy", "sync-proxy1", "sync proxy")})
	assertNotRefused(t, r, "services SYNC-PROXY, Sync-Proxy, sync.proxy, sync_proxy, sync-proxy1")
}

// the second half of B11: SYNC-PROXY next to the real sync-proxy. The real one is what refuses.
func TestUpgradeSh_TheRealProxyIsRefusedNextToAServiceNamedInCapitals(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("SYNC-PROXY", "sync-proxy", "openvpn")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
}

// MUTANT B11 on the second read: a RUNNING SYNC-PROXY is not the proxy, so the proxy that is stopped is still the only proxy, and the L3
// clause (every proxy container is stopped) is true. A case-insensitive second read counts the capitals as running and drops the clause.
func TestUpgradeSh_AStoppedProxyNextToARunningServiceNamedInCapitalsStillGetsTheHint(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn", "SYNC-PROXY"), down("sync-proxy"))})
	assertRefusedBeforeAnyComposeCommand(t, r, true)
}

// MUTANT "docker ps" without -a: a stopped proxy is invisible, and the script goes on and recreates openvpn under a proxy that will be
// started again in the old namespace. The message names the way out, because the stopped container is what stops the script.
func TestUpgradeSh_AStoppedSyncProxyIsRefusedToo(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn"), down("sync-proxy"))})
	// L3 is checked inside: every proxy container of the project is stopped, so the refusal says that and that docker rm clears it
	assertRefusedBeforeAnyComposeCommand(t, r, true)
}

// MUTANT "docker ps" without -a, read from the record instead of the outcome: the call that decides asks for stopped containers as well
func TestUpgradeSh_TheGuardReadAsksForStoppedContainersToo(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn"), down("sync-proxy"))})
	assertRefusedBeforeAnyComposeCommand(t, r, true)
	if len(r.calls) == 0 || !callHasWord(r.calls[0], "-a", "--all") {
		t.Errorf("the first docker call, the guard's read, does not ask for stopped containers (-a or --all): %v", r.calls)
	}
}

// MUTANT --format '{{.Names}}': container names are <project>-sync-proxy-<n>, never "sync-proxy", so a running proxy would go unseen. The
// answer must come from the service label, and the record proves which field the guard asked for.
func TestUpgradeSh_TheGuardAsksForTheServiceLabelNotTheContainerName(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy")})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
	if len(r.calls) == 0 || !strings.Contains(r.calls[0], "com.docker.compose.service") {
		t.Errorf("the guard's read does not ask for the service label (com.docker.compose.service): %v", r.calls)
	}
	for _, c := range r.calls {
		if strings.Contains(c, "{{.Names}}") {
			t.Errorf("the guard decided from container names: %q", c)
		}
	}
}

// MUTANT C4 and its relatives, by the outcome: the hint is for a project whose proxy containers are ALL stopped. A project whose proxy
// RUNS, alone or next to a stopped one, is never told to remove it.
func TestUpgradeSh_NoRemoveAdviceWhileAnyProxyContainerRuns(t *testing.T) {
	for name, cs := range map[string][]guardContainer{
		"running proxy only":        up("openvpn", "sync-proxy"),
		"running and stopped proxy": created(down("sync-proxy"), up("openvpn", "sync-proxy")),
		"running, then stopped":     created(up("sync-proxy"), down("sync-proxy")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: cs})
			assertRefusedBeforeAnyComposeCommand(t, r, false)
		})
	}
}

// MUTANT --filter label=com.docker.compose.project=${PROJECT_NAME}-x: the read is for another project, and the proxy of the project
// "<p>-x" is not the proxy of "<p>". Docker matches the filter value for equality, so a read of the wrong project sees the proxy of that
// one and refuses; the guard asked about the project sees its own two services and goes on.
func TestUpgradeSh_AProxyOfAnotherProjectIsNotThisProjectsProxy(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(
		inProject("%s-x", up("sync-proxy")), up("openvpn"), inProject("%s-x", up("openvpn")), up("ovpn-admin"))})
	assertNotRefused(t, r, "a sync-proxy container in project <p>-x, the query for <p>")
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

// ---- the whole run. The rig of upgrade_v050_test.go, with "docker ps" handed to the real docker (everything else stays that rig's
// stand-in, which only answers the compose calls of the later stages): the warning comes after the data directories are found.

func newRealPsRig(t *testing.T) (*upRig, *guardLab) {
	t.Helper()
	l := newGuardLab(t)
	r := newUpRig(t, "", true)
	front := filepath.Join(r.shim, "docker")
	if err := os.Rename(front, filepath.Join(r.shim, "docker.up")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(front, []byte(guardPsPassthrough), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.proj, "docker-compose.sync-proxy.yaml"), []byte("services:\n  sync-proxy:\n    image: z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return r, l
}

// row 5 (N2 point 5): nothing of the project exists, so there is no proxy to drop; preflight's own warning is the signal.
func TestUpgradeSh_NoContainersOfTheProjectIsNotRefusedAndPreflightWarns(t *testing.T) {
	for name, others := range map[string][]guardContainer{
		"proxy file present, project has no container":          nil,
		"proxy file present, the proxy runs in ANOTHER project": inProject("%s-other", up("openvpn", "ovpn-admin", "sync-proxy")),
	} {
		t.Run(name, func(t *testing.T) {
			r, l := newRealPsRig(t)
			l.createAll(others)
			rc, stdout, stderr, _ := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project)
			if rc != 0 || strings.Contains(stderr, "cannot upgrade a master that runs the sync proxy") {
				t.Errorf("%s: refused or failed, rc %d:\n%s", name, rc, stderr)
			}
			if !strings.Contains(stdout, "== Plan") {
				t.Errorf("%s: the run did not reach the plan:\n%s", name, stdout)
			}
			if !strings.Contains(stderr, "no containers belong to the compose project '"+l.project+"'") {
				t.Errorf("%s: preflight did not warn that the project has no container:\n%s", name, stderr)
			}
			// L4: the one message states the consequence plainly, before any backup: what it cannot tell, which dirs it will back up, and under
			// which name it will build and start. A wrong --project-name on a checkout is not refused (a stopped stack has no container).
			for _, want := range []string{"no container of the project '" + l.project + "' exists", "cannot tell whether the stack you mean runs the sync proxy",
				"it will back up easyrsa_master ccd_master and then build and start the project under the name '" + l.project + "'"} {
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
		})
	}
}

// docker is installed but does not answer: the script cannot tell whether a proxy runs, so it stops (fail closed), changing nothing.
// A SHIM row: real docker cannot be made to fail on demand.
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

// docker is not in PATH: the guard is skipped (it asks docker, and there is none), and the script stops at its own check, writing nothing.
// A SHIM row (a PATH of symlinks with no docker): real docker cannot be made absent while it is the thing under test.
func TestUpgradeSh_WithNoDockerInPathTheScriptStopsAtPreflightAndChangesNothing(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, noDocker: true})
	if r.rc == 0 {
		t.Errorf("exit 0 with no docker in PATH\n%s", r.stderr)
	}
	if !strings.Contains(r.stderr, "docker is not installed or not in PATH") {
		t.Errorf("the script did not stop at its docker check:\n%s", r.stderr)
	}
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the guard fired with no docker to ask:\n%s", r.stderr)
	}
	if len(r.calls) != 0 {
		t.Errorf("docker was called with no docker in PATH: %v", r.calls)
	}
	if !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("a file was written in the project dir:\nbefore %v\nafter  %v", r.filesBefore, r.now)
	}
}

// row 6: unchanged
func TestUpgradeSh_TheProxyFileNamedByComposeFileIsNotRefused(t *testing.T) {
	// the guard is about the file that is NOT named: naming it is the operator's own single-file choice and is not this guard's business.
	// A running proxy is there on purpose: even with it, naming the file is not refused.
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "sync-proxy"), args: []string{"--compose-file", "docker-compose.sync-proxy.yaml"}})
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the guard fired for a proxy file that was named:\n%s", r.stderr)
	}
	if len(r.calls) == 0 {
		t.Error("the script never reached docker: the guard stopped a run it must not stop")
	}
}

func TestUpgradeSh_WithoutTheProxyFileTheNormalPathRunsAsBefore(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, containers: up("openvpn", "ovpn-admin")})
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
	r, l := newRealPsRig(t)
	l.createAll(up("openvpn", "ovpn-admin"))
	rc, stdout, stderr, calls := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project)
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
