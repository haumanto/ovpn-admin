package main

// The guard of scripts/upgrade.sh: whose containers are these, from which compose files were they started, and do they include the sync proxy?
// It decides from the running stack (Compose labels), never from a file that lies in the project dir: docker-compose.sync-proxy.yaml is tracked in
// this repository, so every git checkout has it, and most of them run no proxy (N2).
//
// From v0.7.4 the script takes several compose files (--compose-file once per file) and upgrades a master that runs the sync proxy. What it
// refuses, before it changes anything: a list of files that is not the recorded one, in the recorded order (the guard, from one docker ps -a), and
// a proxy container whose service none of the named files defines (the preflight, because only Compose can say what the files define).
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
// one file was written in the project dir. The one refusal that comes later, a proxy container that the files do not define, may use three
// compose commands that only read (version, config -q, config --services), and the rows pin that list. The rule these rows hold: a change that makes the guard WEAKER, or reads it in a way real docker
// answers differently, turns a row red (the weakened guards QA built are named at the rows that kill them).
//
// The second guard in the same read (the wrong-target guard, the rows at the end of this file): the named project's containers must come from
// THIS checkout (the Compose labels working_dir and config_files), or the script refuses before any backup. Those rows use the same real
// docker and the same wrapper; the one wrapper with a fault in it (guardFaultSecondReadWrapper) is for the row that needs the second read, the
// one that asks whether the proxy container runs, to fail.
//
// ONE ROW MOUNTS A DIRECTORY of the test into a container (the live mounts of openvpn). In a test container the directory must be one the docker
// daemon sees under the same path: set TMPDIR to a host directory that is mounted at the same path.
//
// Not covered here: with one compose file, a proxy service renamed away from "sync-proxy" is not seen (L5, a known limit of the guard, recorded
// in the release note). With several files it is refused when it shares the network namespace of openvpn (the row of the third service).
//
// t_51640e0a: the guard accepts what it can PROVE is this checkout, and does not guess. The rows at the end of this file hold that: no option
// waves a moved checkout through (its refusal teaches the symlink route and the remove-the-containers route), the recorded list of compose files
// is compared by equality, not membership, and a file NAME is no proof, so the proxy checks run whatever the file is called.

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
	"time"
)

// the wrapper in front of the real docker: it records the whole argv, then execs the real binary. Nothing is answered by the wrapper.
const guardDockerWrapper = `#!/bin/sh
printf '%s\n' "docker $*" >> "$SHIM_CALLS"
exec "$GUARD_REAL_DOCKER" "$@"
`

// the same wrapper for the whole-run rows (upgrade_v050_test.go's rig): "docker ps" and "docker inspect" are the real docker's, every other call is that rig's
// stand-in (docker.up), which answers the compose calls of the later stages that no guard row is about
const guardPsPassthrough = `#!/bin/sh
if [ "$1" = "ps" ] || [ "$1" = "inspect" ]; then
  printf '%s\n' "docker $*" >> "$SHIM_CALLS"
  exec "$GUARD_REAL_DOCKER" "$@"
fi
exec "$(dirname "$0")/docker.up" "$@"
`

// and with "compose config" the real Compose's too: the services and the build: sections are its answer about the files of the row, and only the
// commands that would build, pull or start something are the stand-in's
const guardConfigPassthrough = `#!/bin/sh
case "$*" in
  ps*|inspect*|"compose -p "*" config"|"compose -p "*" config "*)
    printf '%s\n' "docker $*" >> "$SHIM_CALLS"
    exec "$GUARD_REAL_DOCKER" "$@" ;;
esac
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

// the proxy overlay of the rows: like the shipped file it adds the service and needs the base file
const guardProxyFile = "services:\n  sync-proxy:\n    image: z\n    network_mode: service:openvpn\n"

// the words of the two refusals that are not the wrong-target one
const (
	proxyRefusal = "define no service 'sync-proxy'"
	listRefusal  = "were started from the compose files '"
)

// both files of a proxy master, as arguments and as Compose records them
var (
	bothFiles  = []string{"--compose-file", "docker-compose.yaml", "--compose-file", "docker-compose.sync-proxy.yaml"}
	bothLabels = "{proj}/docker-compose.yaml,{proj}/docker-compose.sync-proxy.yaml"
)

// how long checkDockerOrder waits for "docker ps" to show the state the row created
const dockerSettle = 10 * time.Second

// a container of a row, in the order the row creates it. docker lists the NEWEST first, so the last one created is the first line of a read.
type guardContainer struct {
	service string
	stopped bool
	project string // "" is the project under test; otherwise a project name in which "%s" stands for it (for example "%s-x")
	// the Compose labels that say where the stack was started (com.docker.compose.project.working_dir / .config_files); "" = the label is not
	// set, as on a container Compose did not start. {proj} is the project dir of the run, {link} a symlink to it (see expandGuardPaths).
	workingDir, configFiles string
	// bind mounts, "SOURCE:TARGET" with an absolute SOURCE that exists (docker --mount, so a missing one fails the row and is not created)
	mounts []string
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
	proxyFile      bool              // docker-compose.sync-proxy.yaml is in the project dir (every git checkout has it)
	containers     []guardContainer  // created in this order, on the real docker, in the project the script is given
	psRC           string            // the rc of "docker ps": docker is installed but does not answer (the shim row)
	noDocker       bool              // docker is not in PATH (the other shim row)
	failPsWithoutA bool              // fault injection over the REAL docker: "docker ps" WITHOUT -a (the second guard read) exits 1; every other call is the real docker's
	relDir         bool              // run from the directory above the project dir (so that "./proj" and "proj/" are real relative paths)
	files          []string          // more files in the project dir (compose files the row names with --compose-file): a self-contained master
	bodies         map[string]string // files in the project dir with this content, written last
	mkdirs         []string          // directories to create on this host before the run ({proj} and {link} expand): a recorded directory that EXISTS
	lockDirs       []string          // directories (made by mkdirs) that get mode 000 before the run, restored by t.Cleanup: a recorded directory that stat cannot look at
	env            []string          // more environment variables for the script (the script gets an otherwise empty one)
	args           []string          // {proj} and {link} in them are the project dir and a symlink to it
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
	for _, m := range c.mounts {
		src, dst, _ := strings.Cut(m, ":")
		args = append(args, "--mount", "type=bind,source="+src+",target="+dst)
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
//
// Both reads are repeated for at most dockerSettle: "docker stop" can return before the daemon has committed the stop to the view that
// "docker ps" reads (docker 28.0 does not wait for it), so a container that was just stopped may still be listed as running. The wait is on
// "docker ps" and not on "docker inspect", because inspect reads the live state and says "stopped" while ps does not yet. What is expected
// does not change: a list that is still wrong at the deadline fails the row.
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
	deadline := time.Now().Add(dockerSettle)
	settled := func(all bool, want []string) []string {
		l.t.Helper()
		got := l.listServices(all)
		for !reflect.DeepEqual(got, want) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
			got = l.listServices(all)
		}
		return got
	}
	if got := settled(true, all); !reflect.DeepEqual(got, all) {
		l.t.Fatalf("docker ps -a does not list the project newest first: want %v, got %v", all, got)
	}
	if got := settled(false, running); !reflect.DeepEqual(got, running) {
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
			// the name of a row is part of its temp dir, and Compose separates the recorded files with commas: a comma there is another label
			if c.configFiles != "" && strings.Contains(proj, ",") {
				t.Fatalf("the name of this row puts a comma into the project dir %s: rename the row", proj)
			}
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
	// the data directories of the default mounts: a run that is not refused goes on to the plan, and one that the preflight refuses gets there
	for _, d := range []string{"easyrsa_master", "ccd_master"} {
		if err := os.Mkdir(filepath.Join(proj, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if o.proxyFile {
		if err := os.WriteFile(filepath.Join(proj, "docker-compose.sync-proxy.yaml"), []byte(guardProxyFile), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range o.files {
		if err := os.WriteFile(filepath.Join(proj, f), []byte("services:\n  openvpn:\n    image: x\n  ovpn-admin:\n    image: y\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range o.bodies {
		if err := os.WriteFile(filepath.Join(proj, f), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range o.mkdirs {
		if err := os.MkdirAll(expand(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// a locked directory: mode 000, restored before the temp dir is removed (cleanups run last in, first out). Root passes every permission
	// check, so a run that is root drops CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH from the script's capability bounding set with setpriv
	// (the script and everything it starts then see the lock); the premise is MEASURED, not assumed: stat of a child of the locked directory
	// must say "Permission denied" under exactly that command prefix, or the row stops (a missing setpriv fails the row, it does not skip it).
	var prefix []string
	if len(o.lockDirs) > 0 && os.Geteuid() == 0 {
		sp, err := exec.LookPath("setpriv")
		if err != nil {
			t.Fatalf("this row needs setpriv to run as root without CAP_DAC_OVERRIDE: %v", err)
		}
		prefix = []string{sp, "--bounding-set=-dac_override,-dac_read_search"}
	}
	withPrefix := func(argv ...string) *exec.Cmd {
		full := append(append([]string{}, prefix...), argv...)
		return exec.Command(full[0], full[1:]...)
	}
	for _, d := range o.lockDirs {
		d = expand(d)
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d, 0o755) })
		out, _ := withPrefix("env", "LC_ALL=C", "stat", "--", filepath.Join(d, "probe")).CombinedOutput()
		if !strings.Contains(string(out), "Permission denied") {
			t.Fatalf("the premise of the row: a child of the locked directory %s must be unreadable for the script, and stat said %q", d, out)
		}
	}
	args := []string{script, "--project-dir", proj, "--project-name", project, "--dry-run", "--yes"}
	for _, a := range o.args {
		args = append(args, expand(a))
	}
	cmd := withPrefix(append([]string{"bash"}, args...)...)
	if o.relDir {
		cmd.Dir = dir
	}
	cmd.Env = append(append([]string{"PATH=" + path, "HOME=" + dir, "SHIM_CALLS=" + calls}, env...), o.env...)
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

// the docker ps calls of a run: the guard's read and, when a container is the proxy, the read of the running ones
func psCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "docker ps ") {
			out = append(out, c)
		}
	}
	return out
}

// assertRefusedForAProxyThatTheFilesDoNotDefine: a container of the project is the service sync-proxy, and the files of the run (as the message
// lists them) define none. Before the refusal ran the guard's read, three compose commands that only read, and the read that tells a stopped
// proxy from a running one; no plan was printed, no backup dir exists and no file was written. stoppedHint says whether the refusal must carry
// the L3 clause (every proxy container of the project is stopped) or must not (a proxy container runs, or it cannot be told).
func assertRefusedForAProxyThatTheFilesDoNotDefine(t *testing.T, r guardRun, stoppedHint bool, files string) {
	t.Helper()
	if r.rc != 1 {
		t.Errorf("exit %d, want 1\n%s\n%s", r.rc, r.stdout, r.stderr)
	}
	dc := composeWords(r.project, strings.Split(files, ", ")...)
	allowed := map[string]bool{"docker compose version": true, dc + "config -q": true, dc + "config --services": true}
	seen := map[string]bool{}
	for _, c := range r.calls {
		if isComposeCall(c) {
			seen[c] = true
			if !allowed[c] {
				t.Errorf("a compose command that is not version, config -q or config --services ran before the refusal: %q", c)
			}
		} else if !strings.HasPrefix(c, "docker ps ") || !callHasWord(c, "label=com.docker.compose.project="+r.project) {
			t.Errorf("a docker call that is not a read of the project's containers ran before the refusal: %q", c)
		}
	}
	if len(seen) != len(allowed) {
		t.Errorf("the refusal is Compose's answer about the files: want the calls %v, got %v", allowed, r.calls)
	}
	ps := psCalls(r.calls)
	assertGuardReadsAreFormatReads(t, ps)
	if len(ps) != 2 || !callHasWord(ps[0], "-a", "--all") || callHasWord(ps[len(ps)-1], "-a", "--all") {
		t.Errorf("want two reads, the project's containers (-a) and then the running ones: %v", ps)
	}
	if strings.Contains(r.stdout, "== Plan") {
		t.Errorf("the plan was printed before the refusal:\n%s", r.stdout)
	}
	if !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("a file or directory was written in the project dir before the refusal (backups/ included):\nbefore %v\nafter  %v", r.filesBefore, r.now)
	}
	for _, want := range []string{"found a container of the compose project '" + r.project + "' for the service 'sync-proxy'", "so this master runs the sync proxy",
		"the compose files of this run (" + files + ") " + proxyRefusal, "would drop the proxy port and its fence and leave the panel and the proxy in the old network namespace",
		"--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml", "Nothing was changed."} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the message does not say %q:\n%s", want, r.stderr)
		}
	}
	for _, bad := range []string{listRefusal, "were not started from this checkout"} {
		if strings.Contains(r.stderr, bad) {
			t.Errorf("the refusal is told as another one (%q):\n%s", bad, r.stderr)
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

// assertOnlyReadsBeforeTheRefusal holds for EVERY refusal of the guard, the wrong-target one and the one of the list of files: the script stopped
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
	for _, bad := range []string{proxyRefusal, listRefusal} {
		if strings.Contains(r.stderr, bad) {
			t.Errorf("the wrong-target refusal is told as another one (%q):\n%s", bad, r.stderr)
		}
	}
}

// the script went on: no refusal of the guard or of the proxy check, and the dry run printed its plan and ended with 0
func assertNotRefused(t *testing.T, r guardRun, what string) {
	t.Helper()
	for _, bad := range []string{proxyRefusal, listRefusal, "were not started from this checkout"} {
		if strings.Contains(r.stderr, bad) {
			t.Errorf("%s: refused (%q):\n%s", what, bad, r.stderr)
		}
	}
	if callIndex(r.calls, "compose version") < 0 {
		t.Errorf("%s: the script never reached its first compose call (compose version): %v\n%s", what, r.calls, r.stderr)
	}
	if r.rc != 0 || !strings.Contains(r.stdout, "== Plan") {
		t.Errorf("%s: the run did not reach the plan, rc %d:\n%s\n%s", what, r.rc, r.stdout, r.stderr)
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

// row 3, INVERTED in v0.7.4 (it was ...RefusesAMasterThatRunsTheSyncProxyBeforeAnyComposeCommand): a proxy master with both files named goes on to
// the plan, and the plan recreates the panel and the proxy together after openvpn
func TestUpgradeSh_AMasterThatRunsTheSyncProxyIsUpgradedWithBothFiles(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: startedFrom("{proj}", bothLabels, up("openvpn", "ovpn-admin", "sync-proxy")), args: bothFiles})
	assertNotRefused(t, r, "a proxy master, both files named")
	files := []string{"docker-compose.yaml", "docker-compose.sync-proxy.yaml"}
	assertEveryComposeCallCarriesTheList(t, r.calls, r.project, files...)
	assertEveryPrintedCommandCarriesTheList(t, r.stdout, r.project, files...)
	dc := composeWords(r.project, files...)
	for _, w := range []string{
		"compose files: docker-compose.yaml, docker-compose.sync-proxy.yaml (merged in this order)\n",
		"start:         " + dc + "up -d --no-deps openvpn\n               wait for the management interface for up to 180s (probe below)\n               " +
			dc + "up -d --no-deps --force-recreate ovpn-admin sync-proxy\nsync proxy:    ovpn-admin and sync-proxy are recreated together after openvpn, so that both join its new network namespace. " +
			"Not in the backup: the proxy's configuration file and TLS directory (OVPN_SYNC_PROXY_CONF, OVPN_SYNC_TLS_DIR)\n",
	} {
		if !strings.Contains(r.stdout, w) {
			t.Errorf("the plan lacks %q:\n%s", w, r.stdout)
		}
	}
	if strings.Contains(r.stdout, proxyIsCreated) {
		t.Errorf("a running proxy is told as one that does not run:\n%s", r.stdout)
	}
	// the file is in use, so no line calls it unused
	if strings.Contains(r.stdout, "does not use it") {
		t.Errorf("the note about an unused proxy file is printed for a run that names it:\n%s", r.stdout)
	}
}

// what the plan says when no container of the proxy runs
const proxyIsCreated = "               no running sync-proxy container was found: this run creates and starts it\n"

// row 1 (N2, the defect): a git checkout has the tracked file, and the master it deploys usually does not run the proxy
func TestUpgradeSh_ACheckoutWithTheTrackedProxyFileAndNoProxyContainerIsNotRefused(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin")})
	assertNotRefused(t, r, "a checkout whose stack has no sync-proxy service")
	// one line, so the operator is not surprised that a file in the directory is not used: true here, the stack exists and none of its
	// containers is the proxy
	if !strings.Contains(r.stdout, "docker-compose.sync-proxy.yaml is in the project dir, but no container of the project '"+r.project+"' is the sync-proxy service") ||
		!strings.Contains(r.stdout, "docker-compose.yaml is the file the stack uses") {
		t.Errorf("no line says that the present proxy file is not in use:\n%s", r.stdout)
	}
}

// ---- the order rows. Real docker lists the NEWEST container first; these rows put the proxy at every position of the read, because a
// guard that looks at one line only (or skips one) is right at some positions and wrong at the others.

// The proxy rows without labels (a container that Compose did not start, an old Compose), one-file runs: the guard cannot compare a list, and the
// files define no service sync-proxy, so the preflight refuses. One row per position of the proxy in the read, running and stopped: MUTANT B1 (the
// last line only) misses the first, the middle and "only" is what a read that skips the first line as a header (MUTANT B2) misses, and
// head -n 1 misses the last. It replaces the rows of the v0.7.3 refusal, one test per position, and the rows of the file's name.
func TestUpgradeSh_AProxyContainerWithFilesThatDefineNoProxyIsRefused(t *testing.T) {
	const base = "docker-compose.yaml"
	named := []string{"--compose-file", "docker-compose.sync-proxy.yaml"}
	for name, rw := range map[string]struct {
		o       guardOpts
		stopped bool   // every proxy container is stopped: the refusal carries the hint
		files   string // the files as the message names them
	}{
		// docker lists the newest first: the container that is created last is the first line
		"first line of the read": {guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy")}, false, base},
		"middle of the read":     {guardOpts{proxyFile: true, containers: up("openvpn", "sync-proxy", "ovpn-admin")}, false, base},
		"last line of the read":  {guardOpts{proxyFile: true, containers: up("sync-proxy", "openvpn", "ovpn-admin")}, false, base},
		"the only container":     {guardOpts{proxyFile: true, containers: up("sync-proxy")}, false, base},
		"stopped, first line":    {guardOpts{proxyFile: true, containers: created(up("openvpn"), up("ovpn-admin"), down("sync-proxy"))}, true, base},
		"stopped, middle":        {guardOpts{proxyFile: true, containers: created(up("openvpn"), down("sync-proxy"), up("ovpn-admin"))}, true, base},
		"stopped, last line":     {guardOpts{proxyFile: true, containers: created(down("sync-proxy"), up("openvpn"), up("ovpn-admin"))}, true, base},
		"stopped, only":          {guardOpts{proxyFile: true, containers: down("sync-proxy")}, true, base},
		"stopped and running":    {guardOpts{proxyFile: true, containers: created(down("sync-proxy"), up("openvpn"), up("sync-proxy"))}, false, base},
		// a master started from a copy of the proxy file kept outside the project dir
		"the proxy file is not in the project dir": {guardOpts{containers: up("openvpn", "ovpn-admin", "sync-proxy")}, false, base},
		"a custom file": {guardOpts{proxyFile: true, files: []string{"docker-compose.custom.yaml"}, args: []string{"--compose-file", "docker-compose.custom.yaml"},
			containers: up("openvpn", "ovpn-admin", "sync-proxy")}, false, "docker-compose.custom.yaml"},
		// a file NAME proves nothing: a valid, self-contained compose file that is called like the overlay and defines no proxy (QA's shape)
		"a self-contained file of the overlay's name": {guardOpts{files: []string{"docker-compose.sync-proxy.yaml"}, args: named,
			containers: up("openvpn", "ovpn-admin", "sync-proxy")}, false, "docker-compose.sync-proxy.yaml"},
		"the same, stopped proxy": {guardOpts{files: []string{"docker-compose.sync-proxy.yaml"}, args: named,
			containers: created(up("openvpn", "ovpn-admin"), down("sync-proxy"))}, true, "docker-compose.sync-proxy.yaml"},
		// ... and with labels that say exactly this run's one file: the guard has nothing to refuse, the files still define no proxy
		"the same, labelled as this checkout's": {guardOpts{files: []string{"docker-compose.sync-proxy.yaml"}, args: named,
			containers: startedFrom("{proj}", "{proj}/docker-compose.sync-proxy.yaml", up("openvpn", "ovpn-admin", "sync-proxy"))}, false, "docker-compose.sync-proxy.yaml"},
		"two files that define no proxy": {guardOpts{files: []string{"docker-compose.custom.yaml"}, args: []string{"--compose-file", base, "--compose-file", "docker-compose.custom.yaml"},
			containers: up("ovpn-admin", "sync-proxy")}, false, base + ", docker-compose.custom.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, rw.o)
			if strings.Contains(rw.files, ", ") {
				// several files: one more read, whether there is an openvpn container whose mounts can be compared (there is none here)
				r.calls = dropCalls(r.calls, "label=com.docker.compose.service=openvpn")
			}
			assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, rw.stopped, rw.files)
		})
	}
	// the overlay alone defines the proxy and no openvpn: refused as before, as a file that is not a master's, with nothing changed
	r := runUpgradeGuard(t, guardOpts{bodies: map[string]string{"docker-compose.sync-proxy.yaml": "services:\n  sync-proxy:\n    image: z\n"}, containers: up("openvpn", "sync-proxy"), args: named})
	if r.rc != 1 || !strings.Contains(r.stderr, "docker-compose.sync-proxy.yaml has no 'openvpn' and 'ovpn-admin' services (found: sync-proxy") || !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("the overlay alone: rc %d\n%s", r.rc, r.stderr)
	}
}

// dropCalls returns the calls without the ones that have the word
func dropCalls(calls []string, word string) []string {
	var out []string
	for _, c := range calls {
		if !callHasWord(c, word) {
			out = append(out, c)
		}
	}
	return out
}

// INVERTED in v0.7.4 (it was ...AStoppedSyncProxyIsRefusedToo and ...AStoppedProxyIsRefusedAtEveryPositionOfTheRead): with both files named a
// stopped proxy, or none at all, is no reason to stop. The files define the service, the run creates or starts it, and the plan says so. The
// positions stay as rows, because the plan's line depends on the same read.
func TestUpgradeSh_AStoppedProxyIsStartedNotRefused(t *testing.T) {
	of := func(cs []guardContainer) []guardContainer { return startedFrom("{proj}", bothLabels, cs) }
	for name, rw := range map[string]struct {
		cs      []guardContainer
		creates bool
	}{
		"first line":    {created(of(up("openvpn", "ovpn-admin")), of(down("sync-proxy"))), true},
		"middle":        {created(of(up("openvpn")), of(down("sync-proxy")), of(up("ovpn-admin"))), true},
		"last line":     {created(of(down("sync-proxy")), of(up("openvpn", "ovpn-admin"))), true},
		"only":          {of(down("sync-proxy")), true},
		"never created": {of(up("openvpn", "ovpn-admin")), true},
		"running too":   {created(of(down("sync-proxy")), of(up("openvpn", "sync-proxy"))), false},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: rw.cs, args: bothFiles})
			assertNotRefused(t, r, name)
			if got := strings.Contains(r.stdout, proxyIsCreated); got != rw.creates {
				t.Errorf("the plan says that the proxy is created and started: %v, want %v\n%s", got, rw.creates, r.stdout)
			}
			if !strings.Contains(r.stdout, "up -d --no-deps --force-recreate ovpn-admin sync-proxy") {
				t.Errorf("the plan does not start the proxy:\n%s", r.stdout)
			}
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
			assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, name == "stopped proxy", "docker-compose.yaml")
			ps := psCalls(r.calls)
			if len(ps) != 2 {
				t.Fatalf("a refusal makes exactly two read-only reads (the project's containers, then the running ones): %v", r.calls)
			}
			assertGuardReadsAreFormatReads(t, ps)
			if ps[0] != r.calls[0] || !callHasWord(ps[0], "-a", "--all") {
				t.Errorf("the first call of the run must be the read that asks for stopped containers too (-a or --all): %v", r.calls)
			}
			if callHasWord(ps[1], "-a", "--all") || callAsksQuiet(ps[1]) {
				t.Errorf("the second read must list the RUNNING containers only (no -a, no -q): %q", ps[1])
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
func TestUpgradeSh_TheRealProxyIsSeenNextToAServiceNamedInCapitals(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("SYNC-PROXY", "sync-proxy", "openvpn")})
	assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, false, "docker-compose.yaml")
}

// MUTANT B11 on the second read: a RUNNING SYNC-PROXY is not the proxy, so the proxy that is stopped is still the only proxy, and the L3
// clause (every proxy container is stopped) is true. A case-insensitive second read counts the capitals as running and drops the clause.
func TestUpgradeSh_AStoppedProxyNextToARunningServiceNamedInCapitalsStillGetsTheHint(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn", "SYNC-PROXY"), down("sync-proxy"))})
	assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, true, "docker-compose.yaml")
}

// MUTANT "docker ps" without -a: a stopped proxy is invisible, and with files that define no proxy the script goes on and recreates openvpn under
// a proxy that will be started again in the old namespace. Read from the record as well as from the outcome.
func TestUpgradeSh_TheGuardReadAsksForStoppedContainersToo(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn"), down("sync-proxy"))})
	assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, true, "docker-compose.yaml")
	if len(r.calls) == 0 || !callHasWord(r.calls[0], "-a", "--all") {
		t.Errorf("the first docker call, the guard's read, does not ask for stopped containers (-a or --all): %v", r.calls)
	}
}

// MUTANT --format '{{.Names}}': container names are <project>-sync-proxy-<n>, never "sync-proxy", so a running proxy would go unseen. The
// answer must come from the service label, and the record proves which field the guard asked for.
func TestUpgradeSh_TheGuardAsksForTheServiceLabelNotTheContainerName(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: up("openvpn", "ovpn-admin", "sync-proxy")})
	assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, false, "docker-compose.yaml")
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
			assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, false, "docker-compose.yaml")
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
			if rc != 0 || strings.Contains(stderr, proxyRefusal) {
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
	if strings.Contains(r.stderr, proxyRefusal) {
		t.Errorf("the guard fired with no docker to ask:\n%s", r.stderr)
	}
	if len(r.calls) != 0 {
		t.Errorf("docker was called with no docker in PATH: %v", r.calls)
	}
	if !reflect.DeepEqual(r.filesBefore, r.now) {
		t.Errorf("a file was written in the project dir:\nbefore %v\nafter  %v", r.filesBefore, r.now)
	}
}

// the same carve-out also switched off the "docker does not answer" stop: a run that named the proxy file never asked docker here, and
// went on blind. A SHIM row (real docker cannot be made to fail on demand).
func TestUpgradeSh_WhenDockerCannotBeAskedANamedProxyFileDoesNotSkipTheStop(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, psRC: "1", args: []string{"--compose-file", "docker-compose.sync-proxy.yaml"}})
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
}

// naming the proxy file with NO proxy container in the project is not refused (nothing runs under it), and the run does not print the
// note that calls the file it is using "not in use"
func TestUpgradeSh_ANamedProxyFileWithNoProxyContainerIsNotRefusedAndTheNoteDoesNotContradictIt(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{files: []string{"docker-compose.sync-proxy.yaml"}, containers: up("openvpn", "ovpn-admin"), args: []string{"--compose-file", "docker-compose.sync-proxy.yaml"}})
	assertNotRefused(t, r, "the proxy file named, no proxy container")
	if strings.Contains(r.stdout, "does not use it") || strings.Contains(r.stdout, "is the file the stack uses") {
		t.Errorf("the note about a present proxy file contradicts the run that names it:\n%s", r.stdout)
	}
}

func TestUpgradeSh_WithoutTheProxyFileTheNormalPathRunsAsBefore(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: false, containers: up("openvpn", "ovpn-admin")})
	assertNotRefused(t, r, "no proxy file, no proxy")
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
	if strings.Contains(stderr, proxyRefusal) {
		t.Errorf("refused:\n%s", stderr)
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

// the wrong stack is told as the wrong stack, whatever else it runs, and also when this run names both files of a proxy master
func TestUpgradeSh_AnotherStacksProxyIsTheWrongTargetNotTheSyncProxyRefusal(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin", "sync-proxy"))})
	assertRefusedAsAnotherCheckout(t, r, otherStackDir)
	r = runUpgradeGuard(t, guardOpts{proxyFile: true, args: bothFiles,
		containers: startedFrom(otherStackDir, otherStackDir+"/docker-compose.yaml,"+otherStackDir+"/docker-compose.sync-proxy.yaml", up("openvpn", "ovpn-admin", "sync-proxy"))})
	assertRefusedAsAnotherCheckout(t, r, "with the compose files '"+otherStackDir+"/docker-compose.yaml,"+otherStackDir+"/docker-compose.sync-proxy.yaml'",
		"the compose files '{proj}/docker-compose.yaml,{proj}/docker-compose.sync-proxy.yaml'")
	// a container of another stack is the more important thing to say, also after a container whose list differs (docker lists the newest first)
	r = runUpgradeGuard(t, guardOpts{proxyFile: true, args: bothFiles, containers: created(startedFrom(otherStackDir, "", up("openvpn")), ownStack(up("ovpn-admin")))})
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

// --compose-file naming another file is not a mismatch when the stack WAS started from that file. CHANGED on purpose (t_51640e0a): this row
// also held that a run whose file is ONE OF several recorded files is not refused ("the named file is one of several", "... the second of
// several"). That was membership, and it let a stack started from a base file and an overlay be recreated from the base file alone: those two rows
// moved to the refusal rows below (AOneFileRunAgainstAStackOfSeveralFilesIsRefused). What stays here is the single-file case.
func TestUpgradeSh_TheComposeFileTheStackWasStartedFromIsNotRefused(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"the stack was started from the named file": {files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"},
			containers: startedFrom("{proj}", "{proj}/docker-compose.other.yaml", up("openvpn", "ovpn-admin"))},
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
	if strings.Contains(stderr, "were not started from this checkout") || strings.Contains(stderr, proxyRefusal) {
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

// QA's C2: the hint for a stopped proxy is true when no RUNNING container is the proxy. A running service whose name only CONTAINS sync-proxy
// (sync-proxy-2) is not the proxy, so with the proxy stopped the hint is still required. A substring match on the second read drops it.
func TestUpgradeSh_AStoppedProxyNextToARunningNearNameStillGetsTheHint(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, containers: created(up("openvpn", "sync-proxy-2"), down("sync-proxy"))})
	assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, true, "docker-compose.yaml")
}

// QA's C1: when the SECOND read (the running containers, for the hint; since v0.7.4 it is made by the preflight) fails, the refusal stands, with its whole message, and without the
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
			if ps := psCalls(r.calls); len(ps) != 2 || callHasWord(ps[1], "-a", "--all") {
				t.Fatalf("the row's premise: the guard makes its first read (ps -a) and the preflight the second one (ps, which the wrapper fails): %v", r.calls)
			}
			// no hint: the refusal does not know the proxy is stopped, and says nothing of removing it
			assertRefusedForAProxyThatTheFilesDoNotDefine(t, r, false, "docker-compose.yaml")
		})
	}
}

// ---- what the guard cannot prove, it refuses (t_51640e0a). Three holes QA proved in the guard of the cards before, one file pair:
//
//  1. A moved checkout. The guard is built on labels, and once the recorded directory is gone the labels cannot prove anything: nothing is
//     left to compare, and a compose file of the same name in some other checkout is not evidence. The option that guessed at it (a flag
//     that accepted a gone directory whose recorded file list "agreed") accepted an UNRELATED checkout with a same-named file, accepted an
//     absent or relative-only file list, and read "cannot stat" as "gone". It is deleted, with no alias, variable or config key. The
//     refusal teaches the two deliberate routes instead: the old path put back as a symlink to this checkout (the operator saying "same
//     place"), or the old containers removed. And that a running container keeps its binds even when its directory is gone.
//  2. A stack started from several compose files. The rule was membership (this run's file is one of the recorded ones), so up -d recreated the
//     stack without the overlay's binds. The rule is equality of the two lists, order included, and since v0.7.4 a run may name several files.
//  3. A file NAME as a safety proof (the proxy carve-out): above, in the proxy rows.

const (
	// the removed option, written in pieces so that a grep of THIS file finds no trace of the name either
	removedFlag = "--accept-" + "moved-" + "checkout"
	// a directory that does not exist on this host: the old place of the moved checkout
	goneDir = "/srv/checkout-that-was-moved-away"
)

// the stack the moved checkout used to run: both labels name the old directory
func movedStack(cs []guardContainer) []guardContainer {
	return startedFrom(goneDir, goneDir+"/docker-compose.yaml", cs)
}

// the refusal of a gone directory TEACHES the two routes and the one fact that makes the second one safe to follow, and offers nothing that
// guesses. Key phrases, so an honest rewording is not a failure.
func assertTeachesTheTwoRoutes(t *testing.T, r guardRun, what string) {
	t.Helper()
	for _, w := range []string{
		"no longer exists on this host",
		"has no flag for it",
		"Put the old path back as a symlink to this checkout", "ln -s '" + r.proj + "' '" + goneDir + "'",
		"Stop and remove the old containers yourself", "preflight warns that none exists",
		"A running container keeps its bind mounts even when the directory it was started from is gone",
		"a moved checkout whose containers are still up is a live stack: stop it deliberately first, never assume it is stale",
	} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("%s: the refusal does not say %q:\n%s", what, w, r.stderr)
		}
	}
	for _, bad := range []string{removedFlag, "--accept", "run the script again with --"} {
		if strings.Contains(r.stderr, bad) {
			t.Errorf("%s: the refusal offers something that guesses (%q):\n%s", what, bad, r.stderr)
		}
	}
}

// the option does not exist: not as an option, not as a trace in the script, not as a variable that does the same
func TestUpgradeSh_NoOptionWavesAMovedCheckoutThrough(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"the moved checkout, the old option":     {containers: movedStack(up("openvpn", "ovpn-admin")), args: []string{removedFlag}},
		"the right checkout, the old option":     {containers: ownStack(up("openvpn", "ovpn-admin")), args: []string{removedFlag}},
		"no container, the old option":           {args: []string{removedFlag}},
		"the old variable names, the moved one":  {containers: movedStack(up("openvpn", "ovpn-admin")), env: []string{"ACCEPT_" + "MOVED=1", "ACCEPT_" + "MOVED_CHECKOUT=1"}},
		"the old option in the middle of a line": {containers: movedStack(up("openvpn")), args: []string{"--backup-only", removedFlag, "--accept-client-reissue"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			if r.rc == 0 {
				t.Fatalf("exit 0: the script went on\n%s", r.stderr)
			}
			if strings.Contains(strings.Join(o.args, " "), removedFlag) {
				// rejected as an unknown option, at the parse: before docker was asked at all, and nothing written
				if !strings.Contains(r.stderr, "unknown argument: "+removedFlag) {
					t.Errorf("the old option is not rejected as an unknown argument:\n%s", r.stderr)
				}
				if len(r.calls) != 0 {
					t.Errorf("docker was asked before the unknown option was rejected: %v", r.calls)
				}
			} else if name == "the old variable names, the moved one" {
				// the variables do nothing: the moved checkout is refused as it is without them
				assertRefusedAsAnotherCheckout(t, r, goneDir)
			}
			if !reflect.DeepEqual(r.filesBefore, r.now) {
				t.Errorf("a file was written in the project dir: %v -> %v", r.filesBefore, r.now)
			}
			if strings.Contains(r.stderr, "WARNING: "+removedFlag) {
				t.Errorf("the old acknowledgement line is printed:\n%s", r.stderr)
			}
		})
	}
	// no trace in the script: not the option, not its variable, not the function or the variables of the removed path
	b, err := os.ReadFile("scripts/upgrade.sh")
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(b))
	// (written in pieces, like removedFlag: a grep of this file finds no trace of the names either)
	for _, trace := range []string{"accept" + "-moved", "accept" + "_moved", "moved" + "-checkout", "moved" + "_checkout", "moved_files" + "_agree", "moved" + "_dir", "moved" + "_files", "moved" + "=", "moved" + "_advice"} {
		if strings.Contains(low, trace) {
			t.Errorf("scripts/upgrade.sh still has a trace of the removed option: %q", trace)
		}
	}
	help := exec.Command("bash", "scripts/upgrade.sh", "--help")
	if out, err := help.CombinedOutput(); err != nil || strings.Contains(strings.ToLower(string(out)), "moved") {
		t.Errorf("--help (%v) still says something of a moved checkout:\n%s", err, out)
	}
}

// THE row of the card: the recorded directory is gone, and THIS checkout has a file of the same name (docker-compose.yaml is always in the
// project dir of a row). Nothing ties the two together but a file name, and there is no option to say that they are the same place: the run
// is refused before any backup, and the refusal names both routes. Each row is another way the old stack's labels can look.
func TestUpgradeSh_AGoneDirectoryIsRefusedAndTheRefusalTeachesTheTwoRoutes(t *testing.T) {
	ownStackFirst := created(ownStack(up("openvpn")), movedStack(up("ovpn-admin")))
	ownStackLast := created(movedStack(up("ovpn-admin")), ownStack(up("openvpn")))
	for name, o := range map[string]guardOpts{
		"both labels name the old directory, this checkout has a file of that name": {containers: movedStack(up("openvpn", "ovpn-admin"))},
		"a stopped stack":                       {containers: movedStack(down("openvpn", "ovpn-admin"))},
		"a trailing slash on the old directory": {containers: startedFrom(goneDir+"/", goneDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		// the holes of the removed option: the file list absent, or relative only (nothing recorded to compare at all)
		"only the directory label, no file list":                   {containers: startedFrom(goneDir, "", up("openvpn", "ovpn-admin"))},
		"a relative-only file list":                                {containers: startedFrom(goneDir, "docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the old file list holds a file of this name among others": {containers: startedFrom(goneDir, goneDir+"/docker-compose.override.yaml,"+goneDir+"/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the named file is the one it ran from":                    {files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"}, containers: startedFrom(goneDir, goneDir+"/docker-compose.other.yaml", up("openvpn", "ovpn-admin"))},
		"the tracked proxy file next to it, no proxy":              {proxyFile: true, containers: movedStack(up("openvpn", "ovpn-admin"))},
		"the moved container is listed first":                      {containers: ownStackFirst},
		"the moved container is listed last":                       {containers: ownStackLast},
		"among hand-started containers":                            {containers: created(up("openvpn"), movedStack(up("ovpn-admin")), up("ovpn-extra"))},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			assertRefusedAsAnotherCheckout(t, r, goneDir)
			assertTeachesTheTwoRoutes(t, r, name)
			if strings.Contains(r.stderr, "still exists on this host") {
				t.Errorf("%s: a directory that is gone is told as one that still exists:\n%s", name, r.stderr)
			}
		})
	}
}

// the other directories are not the moved checkout: one that still exists is another live stack or a checkout that is still there, and no
// route of the moved checkout is offered for it
func TestUpgradeSh_AStackWhoseDirectoryStillExistsIsRefusedAndIsNotCalledAMovedCheckout(t *testing.T) {
	foreign := func(dir string, cs []guardContainer) []guardContainer {
		return startedFrom(dir, dir+"/docker-compose.yaml", cs)
	}
	for name, o := range map[string]guardOpts{
		"the directory is the parent of this one":    {containers: foreign("{proj}/..", up("openvpn", "ovpn-admin"))},
		"a sibling directory that exists":            {mkdirs: []string{"{proj}-2"}, containers: foreign("{proj}-2", up("openvpn", "ovpn-admin"))},
		"a stopped stack in a directory that exists": {mkdirs: []string{"{proj}-2"}, containers: foreign("{proj}-2", down("openvpn", "ovpn-admin"))},
		"only the directory label":                   {mkdirs: []string{"{proj}-2"}, containers: startedFrom("{proj}-2", "", up("openvpn", "ovpn-admin"))},
		// exists, but the directory itself is mode 000: stat of the directory works, so it exists
		"a directory that exists and cannot be read":       {mkdirs: []string{"{proj}-locked"}, lockDirs: []string{"{proj}-locked"}, containers: foreign("{proj}-locked", up("openvpn", "ovpn-admin"))},
		"a live foreign container listed first, ours last": {mkdirs: []string{"{proj}-2"}, containers: created(ownStack(up("openvpn")), foreign("{proj}-2", up("ovpn-admin")))},
		"a live foreign container listed last, ours first": {mkdirs: []string{"{proj}-2"}, containers: created(foreign("{proj}-2", up("ovpn-admin")), ownStack(up("openvpn")))},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			assertRefusedAsAnotherCheckout(t, r)
			if !strings.Contains(r.stderr, "still exists on this host") || !strings.Contains(r.stderr, "another live stack") {
				t.Errorf("%s: the refusal does not say that the directory still exists and the stack is another live one:\n%s", name, r.stderr)
			}
			for _, bad := range []string{"no longer exists", "Put the old path back", "ln -s", "has no flag for it", removedFlag} {
				if strings.Contains(r.stderr, bad) {
					t.Errorf("%s: the refusal of a live second stack says %q:\n%s", name, bad, r.stderr)
				}
			}
		})
	}
}

// QA: "cannot stat" is not "gone". The recorded directory sits below a directory the script may not search (a PermissionError, not
// "no such file"), so the script cannot know whether it exists. The old code read that as gone (! -e) and printed "no longer exists".
// The refusal stands, and it says that the script cannot check the directory and why, and does not call it gone nor offer the routes that
// are for a gone one. (Run as root, the script runs without CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH: see runUpgradeGuard.)
func TestUpgradeSh_ADirectoryThatCannotBeCheckedIsNotCalledGone(t *testing.T) {
	r := runUpgradeGuard(t, guardOpts{
		mkdirs: []string{"{proj}-locked/inner"}, lockDirs: []string{"{proj}-locked"},
		containers: startedFrom("{proj}-locked/inner", "{proj}-locked/inner/docker-compose.yaml", up("openvpn", "ovpn-admin"))})
	assertRefusedAsAnotherCheckout(t, r)
	for _, want := range []string{"cannot be checked from here", "stat said: Permission denied", "does not treat it as gone"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the refusal does not say %q:\n%s", want, r.stderr)
		}
	}
	for _, bad := range []string{"no longer exists", "Put the old path back", "ln -s", "has no flag for it", "still exists on this host"} {
		if strings.Contains(r.stderr, bad) {
			t.Errorf("a directory the script could not look at is told with %q:\n%s", bad, r.stderr)
		}
	}
}

// ---- several compose files: equality, not membership

// the refusal of the list: before any backup, build or compose command, decided from the one docker ps -a, naming the recorded files and this
// run's, and that the two lists must be the same files in the same order
func assertRefusedAsSeveralComposeFiles(t *testing.T, r guardRun, listed ...string) {
	t.Helper()
	assertOnlyReadsBeforeTheRefusal(t, r)
	if len(r.calls) != 1 || !callHasWord(r.calls[0], "-a", "--all") {
		t.Errorf("the refusal decides from the one docker ps -a: %v", r.calls)
	}
	if r.rc != 1 {
		t.Errorf("exit %d, want 1", r.rc)
	}
	want := append([]string{"'" + r.project + "'", listRefusal, "com.docker.compose.project.config_files, in that order",
		"must be the same files in the same order", "Name every file the stack was started from, in that order, one --compose-file for each", "Nothing was changed."}, listed...)
	for _, w := range want {
		if !strings.Contains(r.stderr, strings.ReplaceAll(w, "{proj}", r.proj)) {
			t.Errorf("the refusal does not say %q:\n%s", w, r.stderr)
		}
	}
	for _, bad := range []string{"were not started from this checkout", proxyRefusal} {
		if strings.Contains(r.stderr, bad) {
			t.Errorf("a difference of the lists is told as another refusal (%q):\n%s", bad, r.stderr)
		}
	}
}

// the arguments that the refusal of the list suggests
func suggested(files ...string) string {
	return "one --compose-file for each: --compose-file " + strings.Join(files, " --compose-file ") + ". Nothing was changed."
}

// QA's case (alternate-pki.yaml): the stack was started from <dir>/docker-compose.yaml,<dir>/alternate-pki.yaml, the run names
// docker-compose.yaml in the same directory. up -d would recreate openvpn without the overlay's bind mount and the backup would be taken from
// the base file. Each row is another way the list looks. (Until v0.7.3 this was ...AStackStartedFromSeveralComposeFilesIsRefusedBeforeAnyBackup:
// such a stack could not be upgraded at all; now the refusal names the arguments that match.)
func TestUpgradeSh_AOneFileRunAgainstAStackOfSeveralFilesIsRefused(t *testing.T) {
	const base, overlay = "{proj}/docker-compose.yaml", "{proj}/alternate-pki.yaml"
	several := func(files string, cs []guardContainer) []guardContainer { return startedFrom("{proj}", files, cs) }
	both := suggested("docker-compose.yaml", "alternate-pki.yaml")
	for name, o := range map[string]struct {
		o      guardOpts
		listed []string // what the message must show of the recorded list, and what it suggests
	}{
		"this run's file first, an overlay second": {guardOpts{containers: several(base+","+overlay, up("openvpn", "ovpn-admin"))}, []string{"'" + base + "," + overlay + "'", "this run names '" + base + "'", both}},
		"this run's file second, an overlay first": {guardOpts{containers: several(overlay+","+base, up("openvpn", "ovpn-admin"))}, []string{overlay + "," + base, suggested("alternate-pki.yaml", "docker-compose.yaml")}},
		"three files":     {guardOpts{containers: several(base+","+overlay+",{proj}/third.yaml", up("openvpn", "ovpn-admin"))}, []string{base + "," + overlay + ",{proj}/third.yaml", suggested("docker-compose.yaml", "alternate-pki.yaml", "third.yaml")}},
		"a stopped stack": {guardOpts{containers: several(base+","+overlay, down("openvpn", "ovpn-admin"))}, []string{base + "," + overlay, both}},
		"only the file label, no directory label":   {guardOpts{containers: startedFrom("", base+","+overlay, up("openvpn", "ovpn-admin"))}, []string{base + "," + overlay, both}},
		"the files through a symlink":               {guardOpts{containers: startedFrom("{link}", "{link}/docker-compose.yaml,{link}/alternate-pki.yaml", up("openvpn", "ovpn-admin"))}, []string{"alternate-pki.yaml", both}},
		"a relative second file":                    {guardOpts{containers: several(base+",alternate-pki.yaml", up("openvpn", "ovpn-admin"))}, []string{base + ",alternate-pki.yaml", both}},
		"relative files only":                       {guardOpts{containers: several("docker-compose.yaml,alternate-pki.yaml", up("openvpn", "ovpn-admin"))}, []string{"docker-compose.yaml,alternate-pki.yaml", both}},
		"relative files and no directory label":     {guardOpts{containers: startedFrom("", "docker-compose.yaml,alternate-pki.yaml", up("openvpn", "ovpn-admin"))}, []string{"docker-compose.yaml,alternate-pki.yaml", "cannot be named to this script"}},
		"the proxy overlay, and no proxy container": {guardOpts{proxyFile: true, containers: several(bothLabels, up("openvpn", "ovpn-admin"))}, []string{suggested("docker-compose.yaml", "docker-compose.sync-proxy.yaml")}},
		// a real proxy master as Compose labels it: the list refusal is the one that explains it, and it names the command
		"a proxy master with its Compose labels":    {guardOpts{proxyFile: true, containers: several(bothLabels, up("openvpn", "ovpn-admin", "sync-proxy"))}, []string{suggested("docker-compose.yaml", "docker-compose.sync-proxy.yaml")}},
		"a multi-file container listed first":       {guardOpts{containers: created(ownStack(up("openvpn")), several(base+","+overlay, up("ovpn-admin")))}, []string{base + "," + overlay, both}},
		"a multi-file container listed last":        {guardOpts{containers: created(several(base+","+overlay, up("ovpn-admin")), ownStack(up("openvpn")))}, []string{base + "," + overlay, both}},
		"among hand-started containers":             {guardOpts{containers: created(up("openvpn"), several(base+","+overlay, up("ovpn-admin")), up("ovpn-extra"))}, []string{base + "," + overlay, both}},
		"the named file is another one of the list": {guardOpts{files: []string{"alternate-pki.yaml"}, args: []string{"--compose-file", "alternate-pki.yaml"}, containers: several(base+","+overlay, up("openvpn", "ovpn-admin"))}, []string{base + "," + overlay, both}},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o.o)
			assertRefusedAsSeveralComposeFiles(t, r, o.listed...)
		})
	}
}

// the files of the rows below: two overlays that exist, so that nothing but the guard can stop the run
var overlayFiles = []string{"alternate-pki.yaml", "third.yaml"}

// Compose merges the files in the order they are given: the same files in another order are another configuration
func TestUpgradeSh_TheSameFilesInAnotherOrderAreRefused(t *testing.T) {
	for name, rw := range map[string]struct{ recorded, passed []string }{
		"two files":             {[]string{"docker-compose.yaml", "alternate-pki.yaml"}, []string{"alternate-pki.yaml", "docker-compose.yaml"}},
		"the last two of three": {[]string{"docker-compose.yaml", "alternate-pki.yaml", "third.yaml"}, []string{"docker-compose.yaml", "third.yaml", "alternate-pki.yaml"}},
	} {
		t.Run(name, func(t *testing.T) {
			label := "{proj}/" + strings.Join(rw.recorded, ",{proj}/")
			r := runUpgradeGuard(t, guardOpts{files: overlayFiles, args: withFiles(rw.passed), containers: startedFrom("{proj}", label, up("openvpn", "ovpn-admin"))})
			assertRefusedAsSeveralComposeFiles(t, r, "'"+label+"'", "this run names '{proj}/"+strings.Join(rw.passed, ",{proj}/")+"'", suggested(rw.recorded...))
		})
	}
}

func TestUpgradeSh_AListWithOneFileMoreOrLessIsRefused(t *testing.T) {
	all := append([]string{"docker-compose.yaml"}, overlayFiles...)
	for name, rw := range map[string]struct{ recorded, passed []string }{
		"recorded 2 and passed 3": {all[:2], all},
		"recorded 3 and passed 2": {all, all[:2]},
		// a one-file stack is not turned into a stack of two files by an upgrade
		"recorded 1 and passed 2": {all[:1], all[:2]},
	} {
		t.Run(name, func(t *testing.T) {
			label := "{proj}/" + strings.Join(rw.recorded, ",{proj}/")
			r := runUpgradeGuard(t, guardOpts{files: overlayFiles, args: withFiles(rw.passed), containers: startedFrom("{proj}", label, up("openvpn", "ovpn-admin"))})
			assertRefusedAsSeveralComposeFiles(t, r, "'"+label+"'", suggested(rw.recorded...))
		})
	}
}

// a recorded file that is not directly inside the project dir has no name this script takes: the by-hand procedure, and no arguments
func TestUpgradeSh_ARecordedFileOutsideTheProjectDirGetsTheByHandAdvice(t *testing.T) {
	for name, second := range map[string]string{"another directory": "/srv/x/overlay.yaml", "a directory inside the project dir": "{proj}/sub/overlay.yaml"} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{containers: startedFrom("{proj}", "{proj}/docker-compose.yaml,"+second, up("openvpn", "ovpn-admin"))})
			assertRefusedAsSeveralComposeFiles(t, r, second, "is not directly inside '{proj}' cannot be named to this script", `UPGRADING.md, "By-hand upgrade of a multi-file master"`)
			if strings.Contains(r.stderr, "for each: --compose-file") {
				t.Errorf("the refusal suggests arguments although a file cannot be named:\n%s", r.stderr)
			}
		})
	}
}

// ... and the same list, in the same order, is accepted, however the label is written
func TestUpgradeSh_AStackStartedFromSeveralComposeFilesIsAcceptedWithTheSameList(t *testing.T) {
	const base, overlay, third = "{proj}/docker-compose.yaml", "{proj}/alternate-pki.yaml", "{proj}/third.yaml"
	two, three := []string{"docker-compose.yaml", "alternate-pki.yaml"}, append([]string{"docker-compose.yaml"}, overlayFiles...)
	pair := func() []guardContainer { return up("openvpn", "ovpn-admin") }
	for name, rw := range map[string]struct {
		files []string
		cs    []guardContainer
	}{
		"two files":                      {two, startedFrom("{proj}", base+","+overlay, pair())},
		"three files":                    {three, startedFrom("{proj}", base+","+overlay+","+third, pair())},
		"through a symlink":              {two, startedFrom("{link}", "{link}/docker-compose.yaml,{link}/alternate-pki.yaml", pair())},
		"a file written twice":           {two, startedFrom("{proj}", base+","+overlay+",{link}/docker-compose.yaml", pair())},
		"a trailing comma":               {two, startedFrom("{proj}", base+","+overlay+",", pair())},
		"a stopped stack":                {two, startedFrom("{proj}", base+","+overlay, down("openvpn", "ovpn-admin"))},
		"only the file label":            {two, startedFrom("", base+","+overlay, pair())},
		"relative names and a directory": {two, startedFrom("{proj}", "docker-compose.yaml,alternate-pki.yaml", pair())},
		"among hand-started containers":  {two, created(up("openvpn"), startedFrom("{proj}", base+","+overlay, up("ovpn-admin")))},
		"no label on any container":      {two, pair()},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{files: overlayFiles, args: withFiles(rw.files), containers: rw.cs})
			assertNotRefused(t, r, name)
			assertEveryComposeCallCarriesTheList(t, r.calls, r.project, rw.files...)
			if !strings.Contains(r.stdout, "compose files: "+strings.Join(rw.files, ", ")+" (merged in this order)\n") {
				t.Errorf("the plan does not name the files in order:\n%s", r.stdout)
			}
		})
	}
}

// A service of an overlay that this script does not know shares the network namespace of openvpn: it would be left in the old one, so the run
// stops before the plan. The answer is the real Compose's (its rendered configuration), and a service with a network of its own is left alone.
func TestUpgradeSh_AThirdServiceInTheNamespaceOfOpenvpnIsRefused(t *testing.T) {
	overlay := func(mode string) map[string]string {
		return map[string]string{"extra.yaml": "services:\n  exporter:\n    image: e\n    " + mode + "\n"}
	}
	args := withFiles([]string{"docker-compose.yaml", "docker-compose.sync-proxy.yaml", "extra.yaml"})
	label := bothLabels + ",{proj}/extra.yaml"
	for name, mode := range map[string]string{"plain": "network_mode: service:openvpn", "quoted": `network_mode: "service:openvpn"`} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, guardOpts{proxyFile: true, bodies: overlay(mode), args: args, containers: startedFrom("{proj}", label, up("openvpn", "ovpn-admin", "sync-proxy", "exporter"))})
			for _, w := range []string{"the service 'exporter' shares the network namespace of openvpn (network_mode: service:openvpn)", "'exporter' would be left in the old namespace",
				`UPGRADING.md, "By-hand upgrade of a multi-file master"`, "Nothing was changed."} {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("the refusal lacks %q:\n%s", w, r.stderr)
				}
			}
			if r.rc != 1 || strings.Contains(r.stdout, "== Plan") || !reflect.DeepEqual(r.filesBefore, r.now) {
				t.Errorf("rc %d, or a plan or a file before the refusal:\n%s", r.rc, r.stdout)
			}
			for _, c := range r.calls {
				if isComposeCall(c) && !callHasWord(c, "version", "config") {
					t.Errorf("a compose command that is not a read ran before the refusal: %q", c)
				}
			}
		})
	}
	r := runUpgradeGuard(t, guardOpts{proxyFile: true, bodies: overlay("network_mode: none"), args: args, containers: startedFrom("{proj}", label, up("openvpn", "ovpn-admin", "sync-proxy", "exporter"))})
	assertNotRefused(t, r, "a third service with its own network")
	if strings.Contains(r.stdout, "exporter") {
		t.Errorf("a service that is left alone is named in the plan:\n%s", r.stdout)
	}
}

// the other side of the equality rule, the rows that must NOT refuse: the recorded list is exactly this run's one file, however it is
// written. A refuse-everything-with-a-comma mutant, or one that counts the entries as written, fails here.
func TestUpgradeSh_AStackStartedFromExactlyThisRunsFileIsNotRefused(t *testing.T) {
	for name, o := range map[string]guardOpts{
		"the one file":                                {containers: startedFrom("{proj}", "{proj}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the one file, through a symlink":             {containers: startedFrom("{link}", "{link}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the same file written twice":                 {containers: startedFrom("{proj}", "{proj}/docker-compose.yaml,{link}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"the one file and a trailing comma":           {containers: startedFrom("{proj}", "{proj}/docker-compose.yaml,", up("openvpn", "ovpn-admin"))},
		"the one file, only the file label":           {containers: startedFrom("", "{proj}/docker-compose.yaml", up("openvpn", "ovpn-admin"))},
		"a stopped stack":                             {containers: startedFrom("{proj}", "{proj}/docker-compose.yaml", down("openvpn", "ovpn-admin"))},
		"the named file is the one file":              {files: []string{"docker-compose.other.yaml"}, args: []string{"--compose-file", "docker-compose.other.yaml"}, containers: startedFrom("{proj}", "{proj}/docker-compose.other.yaml", up("openvpn", "ovpn-admin"))},
		"a relative single file label (says nothing)": {containers: startedFrom("", "other/docker-compose.yaml", up("openvpn"))},
		// a container Compose did not start says nothing about the target: the lenient rule is not part of this defect
		"no location label on any container":        {containers: up("openvpn", "ovpn-admin")},
		"no location label, the proxy file present": {proxyFile: true, containers: up("openvpn", "ovpn-admin")},
	} {
		t.Run(name, func(t *testing.T) {
			r := runUpgradeGuard(t, o)
			assertNotRefused(t, r, name)
			if !strings.Contains(r.stdout, "== Preflight") {
				t.Errorf("%s: the script did not reach the preflight:\n%s\n%s", name, r.stdout, r.stderr)
			}
		})
	}
}

// ---- the whole run (the rig of upgrade_v050_test.go with the real "docker ps")

// assertWholeRunStoppedAtTheGuard: nothing but the read-only ps ran, no preflight or plan was printed, nothing was backed up
func assertWholeRunStoppedAtTheGuard(t *testing.T, r *upRig, rc int, stdout, stderr string, calls []string, what string) {
	t.Helper()
	if rc == 0 {
		t.Fatalf("%s: rc 0: the run went on\n%s\n%s", what, stdout, stderr)
	}
	if strings.Contains(stdout, "== Preflight") || strings.Contains(stdout, "== Plan") {
		t.Errorf("%s: the run printed its preflight or plan before the refusal:\n%s", what, stdout)
	}
	for _, c := range calls {
		if isComposeCall(c) || !strings.HasPrefix(c, "docker ps ") {
			t.Errorf("%s: a docker call that is not the read-only ps ran before the refusal: %q", what, c)
		}
	}
	if len(r.backups()) != 0 {
		t.Errorf("%s: a backup was taken", what)
	}
}

// INVERTED in v0.7.4 (it was ...AWholeRunOfAStackStartedFromSeveralComposeFilesStopsBeforeThePlan). A real run, not a dry one, of a proxy master
// whose containers carry Compose's labels: the backup, the build, the pull of the proxy image, the start of openvpn, the probe, and then ONE
// command for the panel and the proxy, forced. Every command carries both files. The proxy of this rig is a registry image (an overlay of the
// operator's own); with the shipped overlay there is no pull, which is the next test.
func TestUpgradeSh_AWholeRunOfAProxyMasterRunsEveryCommandWithBothFiles(t *testing.T) {
	r, l := newRealPsRig(t)
	realProj := mustEvalSymlinks(t, r.proj)
	l.createAll(startedFrom(realProj, strings.ReplaceAll(bothLabels, "{proj}", realProj), up("openvpn", "ovpn-admin", "sync-proxy")))
	env := append(dockerEnv(l.docker), "SHIM_CONFIG_SERVICES=openvpn ovpn-admin sync-proxy", "SHIM_MAKE_KEY=1")
	rc, stdout, stderr, calls := r.run(env, append([]string{"--yes", "--accept-client-reissue", "--project-name", l.project}, bothFiles...)...)
	if rc != 0 || !strings.Contains(stdout, "Upgrade to v0.5.0 finished.") {
		t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
	}
	files := []string{"docker-compose.yaml", "docker-compose.sync-proxy.yaml"}
	assertEveryComposeCallCarriesTheList(t, calls, l.project, files...)
	assertEveryPrintedCommandCarriesTheList(t, stdout, l.project, files...)
	dc := composeWords(l.project, files...)
	vpn, deps := dc+"up -d --no-deps openvpn", dc+"up -d --no-deps --force-recreate ovpn-admin sync-proxy"
	last := -1
	for _, w := range []string{dc + "build --pull", dc + "pull sync-proxy", dc + "run --rm --no-deps --entrypoint", vpn, dc + "exec -T openvpn sh -c (printf", deps} {
		i := callIndex(calls, w)
		if i <= last {
			t.Errorf("%q is call %d, after call %d:\n%s", w, i, last, strings.Join(calls, "\n"))
		}
		last = i
	}
	if ups := callsWith(calls, " up "); len(ups) != 2 || ups[0] != vpn || ups[1] != deps {
		t.Errorf("want two up commands, %q and %q: %v", vpn, deps, ups)
	}
	// the backup is taken where every release takes it: before the build
	if backup, build := strings.Index(stdout, "backup archive:"), strings.Index(stdout, "+ "+dc+"build --pull"); backup < 0 || backup > build || len(r.backups()) != 1 {
		t.Errorf("backup at %d, build at %d, %d archives:\n%s", backup, build, len(r.backups()), stdout)
	}
	noCall(t, calls, "a whole run", " down", " stop", " rm ")
}

// Where the images of a proxy master come from. The shipped files build all three, so build --pull is the only image step and a pull of the proxy,
// whose image is local, would fail; an overlay of the operator's own with a registry image keeps its "pull sync-proxy" after the build. The
// configuration is the real Compose's answer about the real files, so a guess from the file name or from a grep over the files is red here.
func TestUpgradeSh_TheMergedConfigurationDecidesWhatIsPulledBesideTheBuild(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const base, over, own = "docker-compose.yaml", "docker-compose.sync-proxy.yaml", "own.yaml"
	shippedBase, shippedOver := read(base), read(over)
	registryBase := "services:\n  openvpn:\n    image: registry.example/openvpn:1\n    volumes:\n      - ./easyrsa_master:/etc/openvpn/easyrsa\n      - ./ccd_master:/etc/openvpn/ccd\n" +
		"  ovpn-admin:\n    image: registry.example/ovpn-admin:1\n    network_mode: service:openvpn\n    volumes:\n      - ./easyrsa_master:/mnt/easyrsa\n      - ./ccd_master:/mnt/ccd\n"
	builtBase := strings.NewReplacer("image: registry.example/openvpn:1", "build: .", "image: registry.example/ovpn-admin:1", "build: .").Replace(registryBase)
	proxyService := "  sync-proxy:\n    network_mode: service:openvpn\n    "
	for name, rw := range map[string]struct {
		files []string
		body  map[string]string
		pull  string // what is pulled by name after the build, "" = nothing
	}{
		"the two shipped files":                      {files: []string{base, over}, body: map[string]string{base: shippedBase, over: shippedOver}},
		"an own overlay with a registry image":       {files: []string{base, own}, body: map[string]string{base: shippedBase, own: registryProxy(t)}, pull: "sync-proxy"},
		"a registry image under the shipped name":    {files: []string{base, over}, body: map[string]string{base: shippedBase, over: registryProxy(t)}, pull: "sync-proxy"},
		"an own overlay that builds":                 {files: []string{base, own}, body: map[string]string{base: shippedBase, own: shippedOver}},
		"a later file takes the build away":          {files: []string{base, over, own}, body: map[string]string{base: shippedBase, over: shippedOver, own: "services:\n  sync-proxy:\n    build: !reset null\n    image: registry.example/nginx:1\n"}, pull: "sync-proxy"},
		"registry images and the shipped proxy file": {files: []string{base, over}, body: map[string]string{base: registryBase, over: shippedOver}, pull: "openvpn ovpn-admin"},
		"one file that builds the proxy too":         {files: []string{base}, body: map[string]string{base: builtBase + proxyService + "build: .\n"}},
		"one file whose proxy is a registry image":   {files: []string{base}, body: map[string]string{base: builtBase + proxyService + "image: registry.example/nginx:1\n"}, pull: "sync-proxy"},
	} {
		t.Run(name, func(t *testing.T) {
			r, l := newRealPsRig(t)
			if err := os.WriteFile(filepath.Join(r.shim, "docker"), []byte(guardConfigPassthrough), 0o755); err != nil {
				t.Fatal(err)
			}
			for f, body := range rw.body {
				r.write(f, body)
			}
			r.write(".env", "OVPN_SYNC_PROXY_CONF=/srv/proxy/ovpn-sync.conf\nOVPN_SYNC_TLS_DIR=/srv/proxy/tls\nBASIC_USERNAME=row\nBASIC_PASSWORD=row\n")
			r.write("easyrsa_master/pki/tls-crypt-v2-server.key", "KEY\n")
			l.createAll(up("openvpn", "ovpn-admin", "sync-proxy"))
			dc := composeWords(l.project, rw.files...)
			fetch := []string{dc + "build --pull"}
			if rw.pull != "" {
				fetch = append(fetch, dc+"pull "+rw.pull)
			}
			vpn, deps := dc+"up -d --no-deps openvpn", dc+"up -d --no-deps --force-recreate ovpn-admin sync-proxy"
			run := func(args ...string) (string, []string) {
				t.Helper()
				_ = os.Remove(r.calls)
				rc, stdout, stderr, calls := r.run(dockerEnv(l.docker), withFiles(rw.files, append([]string{"--project-name", l.project}, args...)...)...)
				if rc != 0 {
					t.Fatalf("%v: rc %d\n%s\n%s", args, rc, stdout, stderr)
				}
				var changing []string // every compose call that is not a read
				for _, c := range calls {
					if isComposeCall(c) && !callHasWord(c, "version", "config", "ps", "exec") {
						changing = append(changing, c)
					}
				}
				return stdout, changing
			}
			same := func(what string, got, want []string) {
				t.Helper()
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s:\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
			}
			says := func(stdout, want string) {
				t.Helper()
				if !strings.Contains(stdout, want) {
					t.Errorf("the run does not print %q:\n%s", want, stdout)
				}
			}
			plan := strings.Join(fetch, "\n               ") + "\n"

			stdout, calls := run("--dry-run")
			same("a dry run changes nothing", calls, nil)
			says(stdout, "\nupgrade:       "+plan+"start:         "+vpn+"\n")
			says(stdout, "\n== Upgrade\n+ "+strings.Join(append(append([]string{}, fetch...), vpn), "\n+ ")+"\n")

			stdout, calls = run("--yes")
			same("the commands of a whole run", calls, append(append([]string{}, fetch...), vpn, deps))
			says(stdout, "\nupgrade:       "+plan+"start:         "+vpn+"\n")

			stdout, calls = run("--yes", "--root-request")
			same("the commands of --root-request", calls, append(append([]string{}, fetch...), dc+"run -T --rm --no-deps ovpn-admin /app/ovpn-admin --root-request"))
			says(stdout, "\n1. build:      "+plan+"2. request:    ")
		})
	}
}

// The directories that the backup will hold must be the ones the openvpn container has mounted: the files or a variable may have changed since the
// start. Real containers with real bind mounts, read with docker inspect.
func TestUpgradeSh_TheLiveMountOfOpenvpnMustBeTheBackedUpDirectory(t *testing.T) {
	for name, rw := range map[string]struct {
		mounts  []string // {proj} is the project dir, {link} a symlink to it
		stopped bool
		refused string
	}{
		"another PKI directory":                    {mounts: []string{"{proj}/other:/etc/openvpn/easyrsa", "{proj}/ccd_master:/etc/openvpn/ccd"}, refused: "'{proj}/other' at /etc/openvpn/easyrsa, and the compose files of this run give '{proj}/easyrsa_master'"},
		"another PKI directory, stopped container": {mounts: []string{"{proj}/other:/etc/openvpn/easyrsa"}, stopped: true, refused: "'{proj}/other' at /etc/openvpn/easyrsa"},
		"another ccd directory":                    {mounts: []string{"{proj}/easyrsa_master:/etc/openvpn/easyrsa", "{proj}/other:/etc/openvpn/ccd"}, refused: "'{proj}/other' at /etc/openvpn/ccd, and the compose files of this run give '{proj}/ccd_master'"},
		"an audit directory the files do not name": {mounts: []string{"{proj}/other:/etc/openvpn/audit"}, refused: "'{proj}/other' at /etc/openvpn/audit, and the compose files of this run give '(no such mount)'"},
		"the same directories":                     {mounts: []string{"{proj}/easyrsa_master:/etc/openvpn/easyrsa", "{proj}/ccd_master:/etc/openvpn/ccd", "{proj}/other:/var/lib/ovpn-admin"}},
		"the same directory through a symlink":     {mounts: []string{"{link}/easyrsa_master:/etc/openvpn/easyrsa"}},
		"no bind mount":                            {},
	} {
		t.Run(name, func(t *testing.T) {
			r, l := newRealPsRig(t)
			proj := mustEvalSymlinks(t, r.proj)
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(proj, link); err != nil {
				t.Fatal(err)
			}
			r.write("other/x", "x")
			expand := strings.NewReplacer("{proj}", proj, "{link}", link).Replace
			vpn := guardContainer{service: "openvpn", stopped: rw.stopped}
			for _, m := range rw.mounts {
				vpn.mounts = append(vpn.mounts, expand(m))
			}
			l.createAll(startedFrom(proj, expand(bothLabels), []guardContainer{vpn, {service: "ovpn-admin"}}))
			before := gateTreeState(t, r.proj)
			env := append(dockerEnv(l.docker), "SHIM_CONFIG_SERVICES=openvpn ovpn-admin sync-proxy")
			rc, stdout, stderr, calls := r.run(env, append([]string{"--dry-run", "--accept-client-reissue", "--project-name", l.project}, bothFiles...)...)
			if callIndex(calls, "docker inspect --format") < 0 {
				t.Errorf("the mounts of the container were not read: %v", calls)
			}
			if rw.refused == "" {
				if rc != 0 || !strings.Contains(stdout, "== Plan") {
					t.Errorf("rc %d\n%s\n%s", rc, stdout, stderr)
				}
				return
			}
			assertStoppedInPreflight(t, r, before, rc, stdout, stderr, calls, "the running openvpn container mounts "+expand(rw.refused), "The backup would not hold the data the stack uses",
				`"By-hand upgrade of a multi-file master", part A`)
		})
	}
}

// the whole-run rig: a proxy runs, and the one file that is named is called like the overlay and defines no proxy (the stand-in's answer)
func TestUpgradeSh_AWholeRunNamingTheProxyFileWithAProxyRunningStopsBeforeThePlan(t *testing.T) {
	r, l := newRealPsRig(t)
	l.createAll(up("openvpn", "sync-proxy"))
	before := gateTreeState(t, r.proj)
	rc, stdout, stderr, calls := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project, "--compose-file", "docker-compose.sync-proxy.yaml")
	assertStoppedInPreflight(t, r, before, rc, stdout, stderr, calls, "the compose files of this run (docker-compose.sync-proxy.yaml) "+proxyRefusal)
}

// the moved checkout, whole: refused with no way to wave it through; then each of the two routes the refusal teaches, run for real on the
// same rig, reaches the plan with exit 0 and no flag.
func TestUpgradeSh_AWholeRunOfAMovedCheckoutIsRefusedAndBothRoutesReachThePlan(t *testing.T) {
	// refused
	r, l := newRealPsRig(t)
	l.createAll(movedStack(up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, calls := r.run(dockerEnv(l.docker), "--dry-run", "--accept-client-reissue", "--project-name", l.project)
	assertWholeRunStoppedAtTheGuard(t, r, rc, stdout, stderr, calls, "the moved checkout")
	assertTeachesTheTwoRoutes(t, guardRun{proj: mustEvalSymlinks(t, r.proj), stderr: stderr}, "the whole run")

	// route 1: the old path is a symlink to this checkout (the container's labels were recorded against the symlink)
	r1, l1 := newRealPsRig(t)
	realProj := mustEvalSymlinks(t, r1.proj)
	oldPath := filepath.Join(t.TempDir(), "moved-from")
	if err := os.Symlink(realProj, oldPath); err != nil {
		t.Fatal(err)
	}
	l1.createAll(startedFrom(oldPath, oldPath+"/docker-compose.yaml", up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, _ = r1.run(dockerEnv(l1.docker), "--dry-run", "--accept-client-reissue", "--project-name", l1.project)
	if rc != 0 || !strings.Contains(stdout, "== Plan") || strings.Contains(stderr, "were not started from this checkout") {
		t.Errorf("route 1 (the old path is a symlink to this checkout): rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if strings.Contains(stderr, "no containers belong to the compose project") {
		t.Errorf("route 1 keeps the containers: preflight must not warn of an empty project:\n%s", stderr)
	}

	// route 2: the old containers are removed, then the same run
	r2, l2 := newRealPsRig(t)
	l2.createAll(movedStack(up("openvpn", "ovpn-admin")))
	rc, stdout, stderr, _ = r2.run(dockerEnv(l2.docker), "--dry-run", "--accept-client-reissue", "--project-name", l2.project)
	if rc == 0 {
		t.Fatalf("route 2 premise: the moved checkout with its containers must be refused first\n%s\n%s", stdout, stderr)
	}
	rm := []string{"rm", "-f"}
	for _, m := range l2.made {
		rm = append(rm, m.name)
	}
	l2.dock(rm...)
	rc, stdout, stderr, _ = r2.run(dockerEnv(l2.docker), "--dry-run", "--accept-client-reissue", "--project-name", l2.project)
	if rc != 0 || !strings.Contains(stdout, "== Plan") {
		t.Errorf("route 2 (the old containers removed): rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if !strings.Contains(stderr, "no containers belong to the compose project '"+l2.project+"'") {
		t.Errorf("route 2: preflight did not warn that the project has no container:\n%s", stderr)
	}
}

func mustEvalSymlinks(t *testing.T, p string) string {
	t.Helper()
	out, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
