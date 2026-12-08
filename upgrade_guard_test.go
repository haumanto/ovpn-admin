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
// The second guard in the same read (the wrong-target guard, the rows at the end of this file): the named project's containers must come from
// THIS checkout (the Compose labels working_dir and config_files), or the script refuses before any backup. Those rows use the same real
// docker and the same wrapper; the one wrapper with a fault in it (guardFaultSecondReadWrapper) is for the row that needs the second read of
// the sync-proxy guard to fail.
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

// the same wrapper with ONE injected fault, for the row that needs the second guard read to fail: real docker cannot be made to answer the
// first "docker ps -a" and fail the next "docker ps" on demand. Nothing is answered by the wrapper: the faulted call exits 1 and prints
// nothing, every other call is the real docker's.
const guardFaultSecondReadWrapper = `#!/bin/sh
printf '%s\n' "docker $*" >> "$SHIM_CALLS"
if [ "$1" = "ps" ]; then
  case " $* " in
    *" -a "*) ;;
    *) exit 1 ;;
  esac
fi
exec "$GUARD_REAL_DOCKER" "$@"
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
	// the Compose labels that say where the stack was started (com.docker.compose.project.working_dir / .config_files); "" = the label is not
	// set, as on a container Compose did not start. {proj} is the project dir of the run, {link} a symlink to it (see expandGuardPaths).
	workingDir, configFiles string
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

// startedFrom gives the containers the labels Compose puts on every container it starts: the directory and the compose file(s) (a comma
// list for a stack started from several files). Either may be "" (label absent).
func startedFrom(workingDir, configFiles string, cs []guardContainer) []guardContainer {
	for i := range cs {
		cs[i].workingDir, cs[i].configFiles = workingDir, configFiles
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
	proxyFile      bool             // docker-compose.sync-proxy.yaml is in the project dir (every git checkout has it)
	containers     []guardContainer // created in this order, on the real docker, in the project the script is given
	psRC           string           // the rc of "docker ps": docker is installed but does not answer (the shim row)
	noDocker       bool             // docker is not in PATH (the other shim row)
	failPsWithoutA bool             // fault injection over the REAL docker: "docker ps" WITHOUT -a (the second guard read) exits 1; every other call is the real docker's
	relDir         bool             // run from the directory above the project dir (so that "./proj" and "proj/" are real relative paths)
	files          []string         // more files in the project dir (compose files the row names with --compose-file)
	mkdirs         []string         // directories to create on this host before the run ({proj} and {link} expand): a recorded directory that EXISTS
	args           []string         // {proj} and {link} in them are the project dir and a symlink to it
}

type guardRun struct {
	project          string
	proj             string // the project dir of the run, symlinks resolved (what the script resolves it to)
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
	args := []string{"run", "-d", "--name", name, "--network", "none",
		"--label", "com.docker.compose.project=" + project, "--label", "com.docker.compose.service=" + c.service,
		"--label", guardOwnerLabel + "=" + l.project}
	if c.workingDir != "" {
		args = append(args, "--label", "com.docker.compose.project.working_dir="+c.workingDir)
	}
	if c.configFiles != "" {
		args = append(args, "--label", "com.docker.compose.project.config_files="+c.configFiles)
	}
	l.dock(append(args, "alpine:3", "sleep", "600")...)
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
	// the script resolves the project dir with realpath: the rows compare with the same resolved path, and a symlink to it exists for the
	// rows about "the same directory reached by another path"
	proj, err = filepath.EvalSymlinks(proj)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(proj, link); err != nil {
		t.Fatal(err)
	}
	expand := strings.NewReplacer("{proj}", proj, "{link}", link).Replace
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
		var cs []guardContainer
		for _, c := range o.containers {
			c.workingDir, c.configFiles = expand(c.workingDir), expand(c.configFiles)
			cs = append(cs, c)
		}
		lab.createAll(cs)
		wrapper := guardDockerWrapper
		if o.failPsWithoutA {
			wrapper = guardFaultSecondReadWrapper
		}
		if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(wrapper), 0o755); err != nil {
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
	for _, f := range o.files {
		if err := os.WriteFile(filepath.Join(proj, f), []byte("services:\n  openvpn:\n    image: x\n  ovpn-admin:\n    image: y\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range o.mkdirs {
		if err := os.MkdirAll(expand(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{script, "--project-dir", proj, "--project-name", project, "--dry-run", "--yes"}
	for _, a := range o.args {
		args = append(args, expand(a))
	}
	cmd := exec.Command("bash", args...)
	if o.relDir {
		cmd.Dir = dir
	}
	cmd.Env = append([]string{"PATH=" + path, "HOME=" + dir, "SHIM_CALLS=" + calls}, env...)
	var outb, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &outb, &errb
	before := projectFiles(t, proj)
	runErr := cmd.Run()
	r := guardRun{project: project, proj: proj, stdout: outb.String(), stderr: errb.String(), filesBefore: before, now: projectFiles(t, proj)}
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
	assertOnlyReadsBeforeTheRefusal(t, r)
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

// assertOnlyReadsBeforeTheRefusal holds for EVERY refusal of the guard, the sync-proxy one and the wrong-target one: the script stopped
// (rc != 0), docker was asked, and everything it asked was the read-only "docker ps" scoped to the project with --format (never a compose
// subcommand, never a verb that changes a container), and not one file or directory was written in the project dir (backups/ included).
func assertOnlyReadsBeforeTheRefusal(t *testing.T, r guardRun) {
	t.Helper()
	if r.rc == 0 {
		t.Errorf("exit 0: the script went on\n%s", r.stderr)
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
}

// the wrong-target refusal: the named project's containers were started from somewhere else. The message must carry the substance (match
// on key phrases, so an honest rewording is not a failure): the project, where the containers really came from, what this run would use, the
// flags to check, and that nothing was changed.
func assertRefusedAsAnotherCheckout(t *testing.T, r guardRun, actual ...string) {
	t.Helper()
	assertOnlyReadsBeforeTheRefusal(t, r)
	// the read is ONE docker ps -a, and that one read carries the labels: no second call, no inspect
	if len(r.calls) != 1 || !callHasWord(r.calls[0], "-a", "--all") {
		t.Errorf("the wrong-target guard must decide from the one docker ps -a that lists the containers: %v", r.calls)
	}
	if len(r.calls) > 0 {
		for _, label := range []string{"com.docker.compose.project.working_dir", "com.docker.compose.project.config_files"} {
			if !strings.Contains(r.calls[0], label) {
				t.Errorf("the read does not ask for the label %s: %q", label, r.calls[0])
			}
		}
	}
	want := append([]string{"'" + r.project + "'", "were not started from this checkout", r.proj, "Nothing was changed.", "--project-name", "--project-dir", "--compose-file"}, actual...)
	for _, w := range want {
		w = strings.ReplaceAll(w, "{proj}", r.proj)
		if !strings.Contains(r.stderr, w) {
			t.Errorf("the message does not say %q:\n%s", w, r.stderr)
		}
	}
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the wrong-target refusal is told as a sync-proxy refusal:\n%s", r.stderr)
	}
}

// the script went on: no refusal of either guard, and it reached its first compose call
func assertNotRefused(t *testing.T, r guardRun, what string) {
	t.Helper()
	if strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("%s: the guard refused:\n%s", what, r.stderr)
	}
	if strings.Contains(r.stderr, "were not started from this checkout") {
		t.Errorf("%s: the wrong-target guard refused:\n%s", what, r.stderr)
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

// ---- the wrong-target guard (QA t_c9a1768f). The script asked only WHETHER the named project has a container, never WHOSE. A --project-name
// that names another stack was upgraded with THIS checkout's compose file and bind mounts: a backup, then "up -d" on the other stack's
// openvpn. Compose records where it started every container (the labels com.docker.compose.project.working_dir and .config_files), so the
// containers are made here with those labels on the real docker, and the script is run against them.
//
// The rule these rows hold, in both directions, because the false refusal is as bad as the missing one:
//   - a label that is PRESENT and NAMES something else (the directory, or a compose file that is not this run's) refuses, before any compose
//     command, backup or file;
//   - a label that is missing, empty or not an absolute path says nothing, and the script goes on as before;
//   - a project with no container at all is the fresh start preflight() warns about, and goes on as before (rows above);
//   - the same directory by another path (a trailing slash, a relative --project-dir, a symlink, a ".." in the label) is the same directory.

const otherStackDir = "/srv/another-stack-of-this-host"

// the stack this checkout really started: both labels are this run's
func ownStack(cs []guardContainer) []guardContainer {
	return startedFrom("{proj}", "{proj}/docker-compose.yaml", cs)
}

func TestUpgradeSh_AProjectNameOfAnotherStacksContainersIsRefusedBeforeAnyBackup(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{containers: startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin"))})
	// the message names the directory and the file the containers really came from AND the directory and file this run would use
	assertRefusedAsAnotherCheckout(t, r, otherStackDir, otherStackDir+"/docker-compose.yaml", r.proj+"/docker-compose.yaml")
}

// the other stack's directory EXISTS on this host (here: the parent of the project dir): a real second checkout is refused as well, and so is
// a stack whose label records only the directory (the file label is absent) or only the file
func TestUpgradeSh_AnotherStackIsRefusedWhicheverLabelNamesIt(t *testing.T) {
	for name, cs := range map[string][]guardContainer{
		"directory exists on this host":                startedFrom("{proj}/..", "{proj}/../docker-compose.yaml", up("openvpn", "ovpn-admin")),
		"only the directory label":                     startedFrom(otherStackDir, "", up("openvpn", "ovpn-admin")),
		"only the file label":                          startedFrom("", otherStackDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin")),
		"a stopped stack":                              startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml", down("openvpn", "ovpn-admin")),
		"the directory differs only by a sibling name": startedFrom("{proj}-2", "{proj}-2/docker-compose.yaml", up("openvpn")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{containers: cs})
			assertRefusedAsAnotherCheckout(t, r)
		})
	}
}

// ONE foreign container among the project's containers is enough, wherever it is listed (docker lists the newest first): a guard that reads
// the first line only, or the last, passes one of these two.
func TestUpgradeSh_OneForeignContainerAnywhereInTheReadIsRefused(t *testing.T) {
	foreign := func(s string) []guardContainer {
		return startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml", up(s))
	}
	own := func(s string) []guardContainer { return ownStack(up(s)) }
	for name, cs := range map[string][]guardContainer{
		"foreign listed first":  created(own("openvpn"), foreign("ovpn-admin")),
		"foreign listed last":   created(foreign("ovpn-admin"), own("openvpn")),
		"foreign in the middle": created(own("openvpn"), foreign("ovpn-admin"), own("ovpn-extra")),
		"foreign after hand-started containers that carry no label":  created(foreign("ovpn-admin"), up("openvpn"), up("ovpn-extra")),
		"foreign before hand-started containers that carry no label": created(up("openvpn"), up("ovpn-extra"), foreign("ovpn-admin")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{containers: cs})
			assertRefusedAsAnotherCheckout(t, r, otherStackDir)
		})
	}
}

// the wrong stack is told as the wrong stack, whatever else it runs: the proxy refusal would say "this master runs the sync proxy" of a
// master that is somebody else's
func TestUpgradeSh_AnotherStacksProxyIsTheWrongTargetNotTheSyncProxyRefusal(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin", "sync-proxy"))})
	assertRefusedAsAnotherCheckout(t, r, otherStackDir)
}

// --compose-file is the v0.4.4 shape of the same wrong target: the stack was started from docker-compose.yaml, this run names another file of
// the same directory, so the containers would be recreated from a different file
func TestUpgradeSh_ANamedComposeFileThatIsNotTheOneTheStackWasStartedFromIsRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{
		files:      []string{"docker-compose.other.yaml"},
		args:       []string{"--compose-file", "docker-compose.other.yaml"},
		containers: ownStack(up("openvpn", "ovpn-admin"))})
	// the directory is the same: what the message must name is the file the containers came from and the file this run would use
	assertRefusedAsAnotherCheckout(t, r, "{proj}/docker-compose.yaml", "{proj}/docker-compose.other.yaml")
}

// ---- the rows that must NOT refuse. A refusal of the right stack is the defect this release spent a week removing once already.

// the normal upgrade: the containers were started from this directory with this file
func TestUpgradeSh_TheContainersOfThisCheckoutAreNotRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{containers: ownStack(up("openvpn", "ovpn-admin"))})
	assertNotRefused(t, r, "containers whose labels are this checkout's")
	if !strings.Contains(r.stdout, "== Preflight") {
		t.Errorf("the script did not reach the preflight:\n%s\n%s", r.stdout, r.stderr)
	}
	// a stopped stack, and a stack with the tracked proxy file next to it, are the same stack
	r = runUpgradeGuard(t, guardOpts{proxyFile: true, containers: ownStack(down("openvpn", "ovpn-admin"))})
	assertNotRefused(t, r, "a stopped stack of this checkout")
}

// a container with no label that says where it was started (an older Compose, a hand-started container) is not evidence of a wrong target
func TestUpgradeSh_ContainersWithNoLocationLabelAreNotRefused(t *testing.T) {
	for name, cs := range map[string][]guardContainer{
		"no label at all":                          up("openvpn", "ovpn-admin"),
		"only the directory label, and it is ours": startedFrom("{proj}", "", up("openvpn", "ovpn-admin")),
		"only the file label, and it is ours":      startedFrom("", "{proj}/docker-compose.yaml", up("openvpn", "ovpn-admin")),
		// a value that is not an absolute path cannot be compared, and says nothing
		"a relative directory label": startedFrom("some/where/else", "", up("openvpn")),
		"a relative file label":      startedFrom("", "other/docker-compose.yaml", up("openvpn")),
		// one container of the project has labels and the other does not: the one that does is ours
		"labelled and unlabelled containers": created(up("openvpn"), ownStack(up("ovpn-admin"))),
		"unlabelled and labelled containers": created(ownStack(up("ovpn-admin")), up("openvpn")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{containers: cs})
			assertNotRefused(t, r, name)
		})
	}
}

// the same directory by another path is the same directory. Each row is one way of writing it; the labels and the arguments are resolved
// on both sides, so none of them is a mismatch.
func TestUpgradeSh_TheSameDirectoryByAnotherPathIsNotRefused(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"label through a symlink to the directory":                           {containers: startedFrom("{link}", "{link}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"label with a trailing slash":                                        {containers: startedFrom("{proj}/", "{proj}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"label with a dot-dot that comes back":                               {containers: startedFrom("{proj}/../proj", "{proj}/../proj/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the file label alone, through the symlink":                          {containers: startedFrom("", "{link}/docker-compose.yaml", up("openvpn"))},
		"a relative --project-dir":                                           {relDir: true, args: []string{"--project-dir", "./proj"}, containers: ownStack(up("openvpn", "ovpn-admin"))},
		"a relative --project-dir with a trailing slash":                     {relDir: true, args: []string{"--project-dir", "proj/"}, containers: ownStack(up("openvpn", "ovpn-admin"))},
		"--project-dir through the symlink":                                  {args: []string{"--project-dir", "{link}"}, containers: ownStack(up("openvpn", "ovpn-admin"))},
		"--project-dir through the symlink and labels through the real path": {args: []string{"--project-dir", "{link}/"}, containers: startedFrom("{proj}", "{proj}/docker-compose.yaml", up("openvpn"))},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			assertNotRefused(t, r, name)
		})
	}
}

// --compose-file naming another file is not a mismatch when the stack WAS started from that file; a stack started from several files (the
// proxy master, or a base file with an override) lists them with commas, and a run whose file is one of them is not refused by THIS guard
func TestUpgradeSh_TheComposeFileTheStackWasStartedFromIsNotRefused(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"the stack was started from the named file": {files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"},
			containers: startedFrom("{proj}", "{proj}/docker-compose.other.yaml", up("openvpn", "ovpn-admin"))},
		"the named file is one of several the stack was started from": {containers: startedFrom("{proj}", "{proj}/docker-compose.yaml,{proj}/docker-compose.override.yaml", up("openvpn", "ovpn-admin"))},
		"the named file is the second of several":                     {containers: startedFrom("{proj}", "{proj}/docker-compose.override.yaml,{proj}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			assertNotRefused(t, r, name)
		})
	}
}

// the other half of the multi-file row: a list that does NOT contain this run's file is another stack
func TestUpgradeSh_AListOfComposeFilesWithoutThisRunsFileIsRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{containers: startedFrom("{proj}", "{proj}/a.yaml,{proj}/b.yaml", up("openvpn", "ovpn-admin"))})
	assertRefusedAsAnotherCheckout(t, r, "{proj}/a.yaml,{proj}/b.yaml")
}

// the whole-run rig (real "docker ps", the rig's stand-in for compose): a checkout whose containers carry its own labels, and a checkout
// with the tracked proxy file and no proxy container, both reach the plan. This is the 5da0e6b row again with labels on the containers.
func TestUpgradeSh_ACheckoutWithItsOwnLabelsReachesThePlanOnADryRun(t *testing.T) {
	r, l := newRealPsRig(t)
	realProj, err := filepath.EvalSymlinks(r.proj)
	if err != nil {
		t.Fatal(err)
	}
	l.createAll(startedFrom(realProj, realProj+"/docker-compose.yaml", up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, _ := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project)
	if rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if strings.Contains(stderr, "were not started from this checkout") || strings.Contains(stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the guard refused:\n%s", stderr)
	}
	if !strings.Contains(stdout, "== Plan") || !strings.Contains(stdout, "tls-crypt-v2-init.sh") {
		t.Errorf("the run did not reach the plan:\n%s", stdout)
	}
	if strings.Contains(stderr, "no containers belong to the compose project") {
		t.Errorf("preflight warns of an empty project although the project has containers:\n%s", stderr)
	}
	if len(r.backups()) != 0 {
		t.Errorf("the dry run took a backup")
	}
}

// and the same rig refuses the other stack's containers, before the plan, with nothing written
func TestUpgradeSh_AWholeRunAgainstAnotherStacksContainersStopsBeforeThePlan(t *testing.T) {
	r, l := newRealPsRig(t)
	l.createAll(startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, calls := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project)
	if rc == 0 {
		t.Fatalf("rc 0: the run went on against another stack's containers\n%s\n%s", stdout, stderr)
	}
	for _, want := range []string{"were not started from this checkout", otherStackDir, "Nothing was changed."} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the message does not say %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stdout, "== Preflight") || strings.Contains(stdout, "== Plan") {
		t.Errorf("the run printed its preflight or plan before the refusal:\n%s", stdout)
	}
	for _, c := range calls {
		if isComposeCall(c) || !strings.HasPrefix(c, "docker ps ") {
			t.Errorf("a docker call that is not the read-only ps ran before the refusal: %q", c)
		}
	}
	if len(r.backups()) != 0 {
		t.Errorf("a backup was taken")
	}
}

// ---- the refusal of the sync proxy says what it claims (QA's C1 and C2, and the message that no row held)

// What the operator must read: the CAUSE (a container of the service sync-proxy exists in the project), BOTH compose files (the proxy file
// the master needs and the file this run names), the project, and that nothing was changed. Key phrases only, so an honest rewording is not a
// failure. docker-compose.yaml is not a substring of docker-compose.sync-proxy.yaml, so each file is asserted on its own; and a custom
// --compose-file is named as given, not as the default.
func TestUpgradeSh_TheSyncProxyRefusalNamesTheCauseBothComposeFilesAndThatNothingChanged(t *testing.T) {
	for name, o := range map[string]struct {
		opts  guardOpts
		named string
	}{
		"the default file": {guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy")}, "docker-compose.yaml"},
		"a custom file": {guardOpts{proxyFile: true, files: []string{"docker-compose.custom.yaml"}, args: []string{"--compose-file", "docker-compose.custom.yaml"},
			containers: up("openvpn", "ovpn-admin", "sync-proxy")}, "docker-compose.custom.yaml"},
		// a real proxy master as Compose labels it: started from both files in this directory. The wrong-target guard must let it through to
		// the proxy refusal, which is the one that explains it.
		"a proxy master with its Compose labels": {guardOpts{proxyFile: true,
			containers: startedFrom("{proj}", "{proj}/docker-compose.yaml,{proj}/docker-compose.sync-proxy.yaml", up("openvpn", "ovpn-admin", "sync-proxy"))}, "docker-compose.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o.opts)
			assertRefusedBeforeAnyComposeCommand(t, r, false)
			for _, want := range []string{
				"'" + r.project + "'",            // the project
				"service 'sync-proxy'",           // the cause
				"docker-compose.sync-proxy.yaml", // the file the proxy master needs
				o.named,                          // the file this run names
				"names only " + o.named,          // ... as the one file it names
				"Nothing was changed.",
			} {
				if !strings.Contains(r.stderr, want) {
					t.Errorf("the sync-proxy refusal does not say %q:\n%s", want, r.stderr)
				}
			}
			if strings.Contains(r.stderr, "were not started from this checkout") {
				t.Errorf("a proxy master of this checkout is told it is another stack:\n%s", r.stderr)
			}
		})
	}
}

// QA's C2: the hint for a stopped proxy is true when no RUNNING container is the proxy. A running service whose name only CONTAINS sync-proxy
// (sync-proxy-2) is not the proxy, so with the proxy stopped the hint is still required. A substring match on the second read drops it.
func TestUpgradeSh_AStoppedProxyNextToARunningNearNameStillGetsTheHint(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn", "sync-proxy-2"), down("sync-proxy"))})
	assertRefusedBeforeAnyComposeCommand(t, r, true)
}

// QA's C1: when the SECOND read (the running containers, for the hint) fails, the refusal stands, with its whole message, and without the
// hint (the script cannot tell that the proxy is stopped). Left unguarded, "set -e" ends the script at the bare assignment: exit 1 with an
// EMPTY error line, no reason given. Real docker cannot fail the second read on demand, so the ONE fault is injected: the wrapper of this
// row is the real docker, except that "docker ps" without -a exits 1.
func TestUpgradeSh_WhenTheSecondReadFailsTheProxyRefusalStillStandsWithItsMessage(t *testing.T) {
	for name, cs := range map[string][]guardContainer{
		"running proxy": up("openvpn", "sync-proxy"),
		"stopped proxy": created(up("openvpn"), down("sync-proxy")),
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{proxyFile: true, failPsWithoutA: true, containers: cs})
			if len(r.calls) != 2 || callHasWord(r.calls[1], "-a", "--all") {
				t.Fatalf("the row's premise: the guard makes its first read (ps -a) and then the second one (ps, which the wrapper fails): %v", r.calls)
			}
			// no hint: the refusal does not know the proxy is stopped, and says nothing of removing it
			assertRefusedBeforeAnyComposeCommand(t, r, false)
		})
	}
}

// ---- a moved checkout (QA t_c9a1768f follow-up, card t_e347486c). The refusal above is right for another stack, and a dead end for a
// checkout that was moved, renamed or restored from a copy: the containers name the OLD directory, every argument of the run is right, and
// there was no way past. --accept-moved-checkout is the one deliberate way, and it is narrow. It clears a container ONLY when the recorded
// directory no longer exists on this host AND the recorded compose file list names this run's file at that directory. Everything else
// stays refused with the flag SET, and every row below that says so is run with the flag set, because a row run without it would pass
// for a flag that is a blanket --force.
//
// Honest limit, not a row: a mistyped --project-name that reaches another stack whose directory is ALSO gone looks exactly like a moved
// checkout, and that is what the flag asserts.

const (
	movedFlag = "--accept-moved-checkout"
	// a directory that does not exist on this host: the old place of the moved checkout
	goneDir = "/srv/checkout-that-was-moved-away"
)

// the stack the moved checkout used to run: both labels name the old directory
func movedStack(cs []guardContainer) []guardContainer {
	return startedFrom(goneDir, goneDir+"/docker-compose.yaml", cs)
}

// the acknowledgement: stderr says, in one loud line, that the containers were started from another directory and that the operator
// asserted the move. Key phrases, so an honest rewording is not a failure.
func assertMovedCheckoutAcknowledged(t *testing.T, r guardRun, what string) {
	t.Helper()
	var line string
	for _, l := range strings.Split(r.stderr, "\n") {
		if strings.Contains(l, movedFlag+":") {
			line = l
		}
	}
	if line == "" {
		t.Errorf("%s: no acknowledgement line for the moved checkout:\n%s", what, r.stderr)
		return
	}
	if !strings.HasPrefix(line, "WARNING: ") {
		t.Errorf("%s: the acknowledgement is not a warning line: %q", what, line)
	}
	for _, w := range []string{"'" + r.project + "'", "started from another directory", goneDir, "no longer exists", "You asserted", "moved or restored this checkout", r.proj} {
		if !strings.Contains(line, w) {
			t.Errorf("%s: the acknowledgement does not say %q: %q", what, w, line)
		}
	}
}

func assertNoMovedAcknowledgement(t *testing.T, r guardRun, what string) {
	t.Helper()
	if strings.Contains(r.stderr, movedFlag+":") {
		t.Errorf("%s: an acknowledgement of a moved checkout was printed where nothing was moved:\n%s", what, r.stderr)
	}
}

// the refusal with the flag set must still be the refusal, with no acknowledgement and nothing read but the one docker ps -a
func assertStillRefusedWithTheFlag(t *testing.T, r guardRun, what string, actual ...string) {
	t.Helper()
	assertRefusedAsAnotherCheckout(t, r, actual...)
	assertNoMovedAcknowledgement(t, r, what)
}

// the moved checkout, without the flag: refused as before (the held behaviour), and the refusal now TEACHES the case: it says that the
// directory is gone, that this is the moved or restored checkout and not a second live stack, and names the flag. --yes is on in every row of
// this file, so this row also holds that --yes does not stand in for the flag.
func TestUpgradeSh_AMovedCheckoutWithoutTheFlagIsRefusedAndTheRefusalTeachesTheCase(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{containers: movedStack(up("openvpn", "ovpn-admin"))})
	assertRefusedAsAnotherCheckout(t, r, goneDir, goneDir+"/docker-compose.yaml")
	for _, w := range []string{"no longer exists", "moved, renamed or restored checkout", "not a second live stack", movedFlag} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("the refusal does not teach the moved checkout, it does not say %q:\n%s", w, r.stderr)
		}
	}
	assertNoMovedAcknowledgement(t, r, "no flag")
}

// the refusal of a stack whose directory STILL EXISTS does not offer the flag as the way out: it says the directory exists and the flag does
// not clear it, and does not say the directory is gone
func TestUpgradeSh_TheRefusalOfAStackWhoseDirectoryStillExistsDoesNotCallItAMovedCheckout(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{mkdirs: []string{"{proj}-2"}, containers: startedFrom("{proj}-2", "{proj}-2/docker-compose.yaml", up("openvpn", "ovpn-admin"))})
	assertRefusedAsAnotherCheckout(t, r)
	if !strings.Contains(r.stderr, "still exists on this host") || !strings.Contains(r.stderr, "another live stack") {
		t.Errorf("the refusal does not say that the directory still exists and the stack is another live one:\n%s", r.stderr)
	}
	for _, w := range []string{"no longer exists", "not a second live stack", "run the script again with " + movedFlag} {
		if strings.Contains(r.stderr, w) {
			t.Errorf("the refusal of a live second stack says %q:\n%s", w, r.stderr)
		}
	}
}

// the moved checkout WITH the flag proceeds, and says so loudly. Each row is a way the old stack's labels can look; every one is the same
// moved checkout.
func TestUpgradeSh_AMovedCheckoutWithTheFlagProceedsAndSaysSo(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"both labels name the old directory":      {containers: movedStack(up("openvpn", "ovpn-admin"))},
		"a stopped stack":                         {containers: movedStack(down("openvpn", "ovpn-admin"))},
		"a trailing slash on the old directory":   {containers: startedFrom(goneDir+"/", goneDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"only the directory label":                {containers: startedFrom(goneDir, "", up("openvpn", "ovpn-admin"))},
		"the old file list holds this run's file": {containers: startedFrom(goneDir, goneDir+"/docker-compose.override.yaml,"+goneDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the named file is the one it ran from":   {files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"}, containers: startedFrom(goneDir, goneDir+"/docker-compose.other.yaml", up("openvpn", "ovpn-admin"))},
		"every container of the stack moved":      {containers: created(movedStack(up("openvpn")), movedStack(up("ovpn-admin")), up("ovpn-extra"))},
		"the tracked proxy file next to it":       {proxyFile: true, containers: movedStack(up("openvpn", "ovpn-admin"))},
	} {
		t.Run(name, func(t *testing.T) {
			o.args = append(o.args, movedFlag)
			r := runUpgradeGuard(t, o)
			assertNotRefused(t, r, name)
			assertMovedCheckoutAcknowledged(t, r, name)
			// a dry run: the guard's read is the one docker ps -a, and the project dir is as the run found it
			if len(r.calls) == 0 || !strings.HasPrefix(r.calls[0], "docker ps ") || !callHasWord(r.calls[0], "-a", "--all") {
				t.Errorf("%s: the first docker call is not the guard's read-only ps -a: %v", name, r.calls)
			}
			if !reflect.DeepEqual(r.filesBefore, r.now) {
				t.Errorf("%s: the dry run wrote in the project dir: %v -> %v", name, r.filesBefore, r.now)
			}
		})
	}
}

// the flag does not become a bypass of the OTHER guard: a moved checkout whose stack runs the sync proxy is refused as a proxy master
func TestUpgradeSh_TheFlagDoesNotClearTheSyncProxyRefusalOfAMovedStack(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, args: []string{movedFlag}, containers: movedStack(up("openvpn", "ovpn-admin", "sync-proxy"))})
	assertRefusedBeforeAnyComposeCommand(t, r, false)
	if !strings.Contains(r.stderr, "cannot upgrade a master that runs the sync proxy") {
		t.Errorf("the moved stack with a sync proxy was not refused as a proxy master:\n%s", r.stderr)
	}
}

// THE row that stops the flag becoming a bypass: ANOTHER STACK'S containers, the flag SET. The recorded directory exists on this host, so it
// is a live stack (or a live copy), not a moved checkout. Each row is a different way it exists.
func TestUpgradeSh_TheFlagDoesNotClearAnotherStacksContainers(t *testing.T) {
	foreign := func(dir string, cs []guardContainer) []guardContainer {
		return startedFrom(dir, dir+"/docker-compose.yaml", cs)
	}
	for name, o := range map[string]guardOpts{
		"the directory is the parent of this one":                 {containers: foreign("{proj}/..", up("openvpn", "ovpn-admin"))},
		"a sibling directory that exists":                         {mkdirs: []string{"{proj}-2"}, containers: foreign("{proj}-2", up("openvpn", "ovpn-admin"))},
		"a stopped stack in a directory that exists":              {mkdirs: []string{"{proj}-2"}, containers: foreign("{proj}-2", down("openvpn", "ovpn-admin"))},
		"only the directory label, and the directory exists":      {mkdirs: []string{"{proj}-2"}, containers: startedFrom("{proj}-2", "", up("openvpn", "ovpn-admin"))},
		"the other stack runs a proxy":                            {proxyFile: true, mkdirs: []string{"{proj}-2"}, containers: foreign("{proj}-2", up("openvpn", "ovpn-admin", "sync-proxy"))},
		"a live foreign container listed first, ours listed last": {mkdirs: []string{"{proj}-2"}, containers: created(ownStack(up("openvpn")), foreign("{proj}-2", up("ovpn-admin")))},
		"a live foreign container listed last, ours listed first": {mkdirs: []string{"{proj}-2"}, containers: created(foreign("{proj}-2", up("ovpn-admin")), ownStack(up("openvpn")))},
		"a live foreign container among unlabelled ones":          {mkdirs: []string{"{proj}-2"}, containers: created(up("openvpn"), foreign("{proj}-2", up("ovpn-admin")), up("ovpn-extra"))},
	} {
		t.Run(name, func(t *testing.T) {
			o.args = append(o.args, movedFlag)
			r := runUpgradeGuard(t, o)
			assertStillRefusedWithTheFlag(t, r, name)
			if !strings.Contains(r.stderr, "still exists on this host") && !strings.Contains(r.stderr, "were not started from this checkout") {
				t.Errorf("%s: the refusal is not the wrong-target refusal:\n%s", name, r.stderr)
			}
		})
	}
}

// one moved container does not carry a foreign one past the guard: the flag is judged container by container, and one container that is not
// a moved checkout's is enough, wherever it is listed (docker lists the newest first)
func TestUpgradeSh_AMovedContainerDoesNotCarryAForeignOnePastTheGuard(t *testing.T) {
	foreignLive := startedFrom("{proj}-2", "{proj}-2/docker-compose.yaml", up("ovpn-admin"))
	foreignGone := startedFrom("/srv/another-gone-stack", "/srv/another-gone-stack/other.yaml", up("ovpn-admin"))
	for name, o := range map[string]guardOpts{
		"moved listed first, a live foreign one last":    {mkdirs: []string{"{proj}-2"}, containers: created(foreignLive, movedStack(up("openvpn")))},
		"moved listed last, a live foreign one first":    {mkdirs: []string{"{proj}-2"}, containers: created(movedStack(up("openvpn")), foreignLive)},
		"moved listed first, one with another file last": {containers: created(foreignGone, movedStack(up("openvpn")))},
		"moved listed last, one with another file first": {containers: created(movedStack(up("openvpn")), foreignGone)},
	} {
		t.Run(name, func(t *testing.T) {
			o.args = append(o.args, movedFlag)
			r := runUpgradeGuard(t, o)
			assertStillRefusedWithTheFlag(t, r, name)
		})
	}
}

// the flag does not clear a wrong --compose-file, whether the directory is this one, gone, or a list that does not hold the file
func TestUpgradeSh_TheFlagDoesNotClearAWrongComposeFile(t *testing.T) {
	for name, o := range map[string]struct {
		o       guardOpts
		message string // a key phrase the refusal must carry, "" for none
	}{
		"the directory is this one, another file named": {guardOpts{
			files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"},
			containers: ownStack(up("openvpn", "ovpn-admin"))}, ""},
		"the directory is gone, another file named": {guardOpts{
			files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"},
			containers: movedStack(up("openvpn", "ovpn-admin"))}, "does not clear a different compose file"},
		"the directory is gone, a list that does not hold this file": {guardOpts{
			containers: startedFrom(goneDir, goneDir+"/a.yaml,"+goneDir+"/b.yaml", up("openvpn", "ovpn-admin"))}, "does not clear a different compose file"},
		// the file has this run's NAME but is in another directory than the recorded one: the moved equivalent is <recorded dir>/<file>
		"the directory is gone, the file of that name is somewhere else": {guardOpts{
			containers: startedFrom(goneDir, "/srv/elsewhere/docker-compose.yaml", up("openvpn", "ovpn-admin"))}, "does not clear a different compose file"},
		"only the file label, and it is not ours": {guardOpts{
			containers: startedFrom("", goneDir+"/a.yaml", up("openvpn", "ovpn-admin"))}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			o.o.args = append(o.o.args, movedFlag)
			r := runUpgradeGuard(t, o.o)
			assertStillRefusedWithTheFlag(t, r, name)
			if o.message != "" && !strings.Contains(r.stderr, o.message) {
				t.Errorf("%s: the refusal does not say %q:\n%s", name, o.message, r.stderr)
			}
		})
	}
}

// the right checkout, the flag ABSENT: exactly as before. Nothing is refused, no acknowledgement is printed, and the refusal's advice about
// the flag is not on a run that was not refused. (TheContainersOfThisCheckoutAreNotRefused holds the same without checking the output.)
func TestUpgradeSh_TheRightCheckoutWithoutTheFlagRunsAsBeforeAndSaysNothingOfIt(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"its own labels":                {containers: ownStack(up("openvpn", "ovpn-admin"))},
		"a stopped stack of its own":    {proxyFile: true, containers: ownStack(down("openvpn", "ovpn-admin"))},
		"no labels":                     {containers: up("openvpn", "ovpn-admin")},
		"its own labels through a link": {containers: startedFrom("{link}", "{link}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			assertNotRefused(t, r, name)
			assertNoMovedAcknowledgement(t, r, name)
			if strings.Contains(r.stderr, movedFlag) {
				t.Errorf("%s: the run says something of the flag:\n%s", name, r.stderr)
			}
		})
	}
}

// the flag where nothing was moved: it is an acknowledgement of a move, not a switch. The right checkout with the flag set goes on and
// prints no acknowledgement (nothing was acknowledged).
func TestUpgradeSh_TheFlagOnTheRightCheckoutIsNotAnAcknowledgementOfAnything(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{args: []string{movedFlag}, containers: ownStack(up("openvpn", "ovpn-admin"))})
	assertNotRefused(t, r, "the flag on the right checkout")
	assertNoMovedAcknowledgement(t, r, "the flag on the right checkout")
}

// the whole run: the flag on a moved checkout takes the run past the guard to the plan, with the acknowledgement on stderr and nothing taken;
// the same flag against a stack whose directory exists stops before the preflight, with nothing written
func TestUpgradeSh_AWholeRunOfAMovedCheckoutWithTheFlagReachesThePlanAndAnotherStackDoesNot(t *testing.T) {
	r, l := newRealPsRig(t)
	l.createAll(movedStack(up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, calls := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project, movedFlag)
	if rc != 0 {
		t.Fatalf("the moved checkout with the flag: rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if strings.Contains(stderr, "were not started from this checkout") {
		t.Errorf("the guard refused the moved checkout with the flag:\n%s", stderr)
	}
	if !strings.Contains(stderr, movedFlag+":") || !strings.Contains(stderr, "started from another directory") || !strings.Contains(stderr, goneDir) {
		t.Errorf("no acknowledgement of the moved checkout on stderr:\n%s", stderr)
	}
	if !strings.Contains(stdout, "== Plan") {
		t.Errorf("the run did not reach the plan:\n%s", stdout)
	}
	if len(r.backups()) != 0 {
		t.Errorf("the dry run took a backup")
	}
	_ = calls

	r2, l2 := newRealPsRig(t)
	realProj, err := filepath.EvalSymlinks(r2.proj)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Dir(realProj) // exists on this host
	l2.createAll(startedFrom(other, other+"/docker-compose.yaml", up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, calls = r2.run(dockerEnv(l2.docker), "--dry-run", "--accept-client-reissue", "--project-name", l2.project, movedFlag)
	if rc == 0 {
		t.Fatalf("rc 0: the flag took the run past another stack's containers\n%s\n%s", stdout, stderr)
	}
	if !strings.Contains(stderr, "were not started from this checkout") || !strings.Contains(stderr, "Nothing was changed.") {
		t.Errorf("not the wrong-target refusal:\n%s", stderr)
	}
	if strings.Contains(stderr, movedFlag+":") || strings.Contains(stdout, "== Preflight") || strings.Contains(stdout, "== Plan") {
		t.Errorf("the run acknowledged a move or went on to its preflight or plan:\n%s\n%s", stdout, stderr)
	}
	for _, c := range calls {
		if isComposeCall(c) || !strings.HasPrefix(c, "docker ps ") {
			t.Errorf("a docker call that is not the read-only ps ran before the refusal: %q", c)
		}
	}
	if len(r2.backups()) != 0 {
		t.Errorf("a backup was taken")
	}
}
