package main

// QA's findings F1, F3 and F4 on the slave's first-start wait (report of t_ccc99471 on 8104cff).
//
//   F1  the panel login (BASIC_USERNAME, BASIC_PASSWORD) stayed readable in /proc/<pid>/environ of the two bash loops configure.sh
//       forks after the unset. A forked bash keeps the environment block of its own execve, so unsetting is not enough. The login
//       is now handed over at the very top of configure.sh: the script reads it from a descriptor into plain (never exported)
//       shell variables and re-executes itself once without it. These tests run that block with a real bash.
//   F3  a panel image older than the openvpn image answers 404 for api/sync/last/applied: the wait must say so, and must not
//       treat 404 as ready or fall back on api/sync/last/successful.
//   F4  a wrong password locks 127.0.0.1 (authguard.go: the maxFailures-th failure within --auth.fail-window, then 15 min,
//       1 h, 4 h, 24 h for repeats, and the lock is checked before the credentials): the wait backs off on 401, says why after
//       three, and never gets near the lock. The loop is setup/slave-wait.sh, sourced here against a stub panel with a sleep that only
//       records its argument, so nothing sleeps.
//   B2  (QA, report of t_e584c1f9 on 838c858) the wait passed "Authorization: Basic <b64>" to wget as an argument, and /proc/<pid>/cmdline is
//       readable by every user of the host. The wait now makes the request in bash over /dev/tcp: nothing is exec'd to send it. These
//       tests run the real wait against a real listener and read /proc while it runs.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	waitLib          = "setup/slave-wait.sh"
	handoverBegin    = "# --- panel login hand-over: begin"
	handoverEnd      = "# --- panel login hand-over: end"
	testPanelUser    = "panel-admin"
	testPanelSecret  = "s3cret-pw-9f2c"
	readyStamp       = "2026-12-04 10:00:00"
	exhaustedSentinl = "EXHAUSTED-SENTINEL"
)

func needBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("no /proc/<pid>/environ on this host")
	}
}

// ---- F1 ----

// handoverBlock is the text of configure.sh between the two marker lines (the markers included).
func handoverBlock(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("setup/configure.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	i := strings.Index(text, handoverBegin)
	j := strings.Index(text, handoverEnd)
	if i < 0 || j < i {
		t.Fatalf("configure.sh has no block between %q and %q: nothing re-executes the script without the panel login, so the forked bash loops keep BASIC_PASSWORD in /proc/<pid>/environ", handoverBegin, handoverEnd)
	}
	end := strings.Index(text[j:], "\n")
	return text[i : j+end+1]
}

type handoverRun struct {
	stdout, stderr string
	passes         int
	bg             string
}

// runHandover runs the real hand-over block of configure.sh in a script of its own, with the trace on as configure.sh has it (set -ex),
// under the given environment. After the block the script reports what the shell, a forked background subshell and an exec'd child see.
func runHandover(t *testing.T, env []string) handoverRun {
	t.Helper()
	needBash(t)
	dir := t.TempDir()
	passes := filepath.Join(dir, "passes")
	bg := filepath.Join(dir, "bg")
	script := "#!/usr/bin/env bash\nset -ex\necho pass >> '" + passes + "'\n" + handoverBlock(t) + `
{ set +x; } 2>/dev/null
printf 'shell-vars user=%s pass=%s\n' "${BASIC_USERNAME-unset}" "${BASIC_PASSWORD-unset}"
printf 'own-environ BASIC entries=%s\n' "$(tr '\0' '\n' < /proc/$$/environ | grep -c '^BASIC_' || true)"
{ printf 'forked-bash BASIC entries=%s\n' "$(tr '\0' '\n' < /proc/$BASHPID/environ | grep -c '^BASIC_' || true)" > '` + bg + `'; } &
wait
printf 'exec-child BASIC entries=%s\n' "$(env | grep -c '^BASIC_' || true)"
printf 'exec-child marker entries=%s\n' "$(env | grep -c '^_OVPN_LOGIN' || true)"
`
	path := filepath.Join(dir, "configure-like.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", path)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		t.Fatalf("the hand-over script failed: %v\nstdout:\n%s\nstderr:\n%s", err, so.String(), se.String())
	}
	r := handoverRun{stdout: so.String(), stderr: se.String()}
	if b, err := os.ReadFile(passes); err == nil {
		r.passes = strings.Count(string(b), "pass")
	}
	if b, err := os.ReadFile(bg); err == nil {
		r.bg = strings.TrimSpace(string(b))
	}
	return r
}

func TestSlaveWait_F1_ReexecLeavesNoProcessWithThePanelPasswordInProc(t *testing.T) {
	r := runHandover(t, []string{"BASIC_USERNAME=" + testPanelUser, "BASIC_PASSWORD=" + testPanelSecret})
	// one re-execution, not a loop: the first pass hands the login over and replaces itself, the second reads it
	if r.passes != 2 {
		t.Errorf("the script ran %d times, want exactly 2 (the original and one re-exec)", r.passes)
	}
	// the wait still gets the login: plain shell variables with the right values
	if want := "shell-vars user=" + testPanelUser + " pass=" + testPanelSecret; !strings.Contains(r.stdout, want) {
		t.Errorf("the wait would not get the login (no %q in):\n%s", want, r.stdout)
	}
	// and nothing carries it in /proc: the shell itself (the re-exec'd image), a forked bash (what supervise_ban_control and the log rotation are), an exec'd child
	for _, want := range []string{"own-environ BASIC entries=0", "exec-child BASIC entries=0", "exec-child marker entries=0"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %q in:\n%s", want, r.stdout)
		}
	}
	if r.bg != "forked-bash BASIC entries=0" {
		t.Errorf("a forked bash still has BASIC_* in /proc/<pid>/environ: %q (QA: value_is_slave_panel_password=yes)", r.bg)
	}
	// set -x is on in configure.sh: neither the login nor the descriptor trick may end up in the container log
	for _, secret := range []string{testPanelSecret, testPanelUser} {
		if strings.Contains(r.stderr, secret) {
			t.Errorf("the trace shows %q:\n%s", secret, r.stderr)
		}
	}
}

func TestSlaveWait_F1_TheMarkerStopsALoopAndWithoutALoginThereIsNoReexec(t *testing.T) {
	// the restart path of a slave: compose passes the login on every start, so every start re-executes once, and only once
	for i := 1; i <= 2; i++ {
		r := runHandover(t, []string{"BASIC_USERNAME=" + testPanelUser, "BASIC_PASSWORD=" + testPanelSecret})
		if r.passes != 2 {
			t.Errorf("start %d: %d passes, want 2", i, r.passes)
		}
	}
	// a master (compose gives its openvpn service no BASIC_*): nothing to hand over, the script is not re-executed
	r := runHandover(t, nil)
	if r.passes != 1 {
		t.Errorf("without a panel login the script ran %d times, want 1", r.passes)
	}
	if !strings.Contains(r.stdout, "shell-vars user=unset pass=unset") {
		t.Errorf("a master got BASIC_* variables from nowhere:\n%s", r.stdout)
	}
	// the marker is what ends the recursion: a second pass that is told it is the second pass never re-executes, whatever the
	// environment holds (here the login is still in it and no descriptor was handed over: it must not loop and must not hang)
	r = runHandover(t, []string{"_OVPN_LOGIN_HANDED=1", "BASIC_USERNAME=" + testPanelUser, "BASIC_PASSWORD=" + testPanelSecret})
	if r.passes != 1 {
		t.Errorf("with the marker set the script ran %d times, want 1: the marker does not stop the re-exec", r.passes)
	}
}

func TestSlaveWait_F1_HandoverComesFirstAndTheWaitComesBeforeTheUnset(t *testing.T) {
	data, err := os.ReadFile("setup/configure.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	lines := strings.Split(text, "\n")
	begin, firstStmt, call, unset := -1, -1, -1, -1
	for i, l := range lines {
		switch {
		case begin < 0 && strings.HasPrefix(l, handoverBegin):
			begin = i
		case firstStmt < 0 && strings.HasPrefix(l, "EASY_RSA_LOC="):
			firstStmt = i
		case call < 0 && strings.HasPrefix(strings.TrimSpace(l), "slave_wait_first_sync"):
			call = i
		case l == "unset BASIC_USERNAME BASIC_PASSWORD":
			unset = i
		}
	}
	if begin < 0 || firstStmt < 0 || call < 0 || unset < 0 {
		t.Fatalf("premise: hand-over begin %d, first statement %d, wait call %d, unset %d (1-based, 0 = missing)", begin+1, firstStmt+1, call+1, unset+1)
	}
	// the hand-over is the first thing the script does: no child, no fork, no function has run before the re-exec
	if begin > firstStmt {
		t.Errorf("the hand-over (line %d) must come before the first statement (line %d)", begin+1, firstStmt+1)
	}
	// the wait (which uses the login) comes after the hand-over and before the unset
	if !(begin < call && call < unset) {
		t.Errorf("order wrong: hand-over line %d, wait line %d, unset line %d", begin+1, call+1, unset+1)
	}
	// the login is never exported again, by the script or by the wait
	lib, err := os.ReadFile(waitLib)
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{"configure.sh": text, waitLib: string(lib)} {
		if regexp.MustCompile(`(?m)^\s*(export|declare -x|typeset -x)\s+.*BASIC_`).MatchString(src) {
			t.Errorf("%s exports BASIC_*: the login would be in the environment of every child again", name)
		}
	}
}

// ---- the stub panel and the harness for F3, F4 and the argv proof ----
//
// The wait is run for real: setup/slave-wait.sh sourced into a bash, talking over a real TCP connection to a stub panel in this test
// process (a listener on 127.0.0.1:<port>, OVPN_LISTEN_PORT), with a sleep that only records its argument. The stub reads each request up
// to the blank line, keeps it, and answers the next scripted response.

type waitResp struct {
	status   int    // HTTP status of a built answer (HTTP/1.0, Content-Length, close)
	body     string // its body
	raw      string // when set: written as it is instead of a built answer
	mode     string // "close": accept, read the request, close without a word; "silent": accept, read the request, say nothing
	keepOpen bool   // with raw: do not close after writing it
}

var (
	rReady   = waitResp{status: 200, body: readyStamp}
	rUnknown = waitResp{status: 200, body: "unknown"}
	rEmpty   = waitResp{status: 200, body: ""}
	rClose   = waitResp{mode: "close"} // what a panel that is up but not serving yet looks like to the wait
	r401     = waitResp{status: 401, body: "Unauthorized\n"}
	r404     = waitResp{status: 404, body: "404 page not found\n"}
	r429     = waitResp{status: 429, body: "too many failed logins\n"}
	r502     = waitResp{status: 502, body: "Bad Gateway\n"}
)

func repeat(r waitResp, n int) []waitResp {
	out := make([]waitResp, n)
	for i := range out {
		out[i] = r
	}
	return out
}

func seq(parts ...[]waitResp) []waitResp {
	var out []waitResp
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var statusText = map[int]string{200: "OK", 204: "No Content", 401: "Unauthorized", 404: "Not Found", 429: "Too Many Requests", 502: "Bad Gateway"}

type stubPanel struct {
	ln        net.Listener
	script    []waitResp
	mu        sync.Mutex
	heads     []string
	conns     []net.Conn
	exhausted bool
	hook      func(i int) // called while request i is open (read, not yet answered)
}

func newStub(t *testing.T, script []waitResp) *stubPanel {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &stubPanel{ln: ln, script: script}
	go s.loop()
	t.Cleanup(s.close)
	return s
}

func (s *stubPanel) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *stubPanel) close() {
	s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
}

func (s *stubPanel) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.heads...)
}

func (s *stubPanel) loop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		i := len(s.heads)
		s.heads = append(s.heads, "")
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		s.serve(c, i)
	}
}

func (s *stubPanel) serve(c net.Conn, i int) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	var head strings.Builder
	for {
		l, err := br.ReadString('\n')
		head.WriteString(l)
		if err != nil || strings.TrimRight(l, "\r\n") == "" {
			break
		}
	}
	s.mu.Lock()
	s.heads[i] = head.String()
	var r waitResp
	if i < len(s.script) {
		r = s.script[i]
	} else {
		s.exhausted = true
		r = waitResp{status: 200, body: exhaustedSentinl}
	}
	hook := s.hook
	s.mu.Unlock()
	if hook != nil {
		hook(i)
	}
	c.SetReadDeadline(time.Time{})
	switch {
	case r.mode == "close":
	case r.mode == "silent":
		io.Copy(io.Discard, c) // until the wait gives up and closes
	case r.raw != "":
		io.WriteString(c, r.raw)
		if r.keepOpen {
			io.Copy(io.Discard, c)
		}
	default:
		fmt.Fprintf(c, "HTTP/1.0 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", r.status, statusText[r.status], len(r.body), r.body)
	}
}

type waitOpts struct {
	timeout int                   // SLAVE_WAIT_POLL_TIMEOUT; 0 keeps the script's own
	noLogin bool                  // a wait without BASIC_*
	tmpdir  string                // TMPDIR of the wait; empty: a fresh directory
	hook    func(i int, root int) // called by the stub while request i is open; root is the pid of the bash running the wait
}

type waitRun struct {
	out     string   // stdout and stderr, in order
	sleeps  []int    // the arguments slave_wait_sleep got, in order
	reqs    []string // the head of every request the stub got
	result  string   // last_sync after the loop
	polls   int
	elapsed time.Duration
}

func runWait(t *testing.T, resp []waitResp) waitRun { return runWaitOpts(t, resp, waitOpts{}) }

// runWaitOpts sources the real setup/slave-wait.sh, answers each poll with the next scripted response, records the sleeps instead of sleeping.
func runWaitOpts(t *testing.T, resp []waitResp, o waitOpts) waitRun {
	t.Helper()
	needBash(t)
	lib, err := filepath.Abs(waitLib)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lib); err != nil {
		t.Fatalf("%s is missing: the wait is not a function that can be run on its own", waitLib)
	}
	dir := t.TempDir()
	tmp := o.tmpdir
	if tmp == "" {
		tmp = filepath.Join(dir, "tmp")
		if err := os.Mkdir(tmp, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stub := newStub(t, resp)
	var root atomic.Int64
	if o.hook != nil {
		stub.hook = func(i int) {
			for n := 0; root.Load() == 0 && n < 1000; n++ {
				time.Sleep(time.Millisecond)
			}
			o.hook(i, int(root.Load()))
		}
	}
	login := "BASIC_USERNAME=" + testPanelUser + "\nBASIC_PASSWORD=" + testPanelSecret + "\n"
	if o.noLogin {
		login = ""
	}
	timeout := ""
	if o.timeout > 0 {
		timeout = "SLAVE_WAIT_POLL_TIMEOUT=" + strconv.Itoa(o.timeout) + "\n"
	}
	// BASIC_* are plain shell variables, as configure.sh's hand-over leaves them: not in the environment of the wait
	script := "set -e\n. \"$LIB\"\n" + timeout + login + `slave_wait_sleep() { echo "SLEEP $1"; }
slave_wait_first_sync
echo "RESULT=${last_sync}"
`
	path := filepath.Join(dir, "wait.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", path)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib, "TMPDIR=" + tmp, "OVPN_LISTEN_PORT=" + strconv.Itoa(stub.port())}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	root.Store(int64(cmd.Process.Pid))
	err = cmd.Wait()
	r := waitRun{out: buf.String(), elapsed: time.Since(start)}
	if err != nil {
		t.Fatalf("the wait failed (a hard exit would turn a typo into a crash loop): %v\n%s", err, r.out)
	}
	stub.mu.Lock()
	exhausted := stub.exhausted
	stub.mu.Unlock()
	if exhausted {
		t.Fatalf("the wait polled more often than the %d scripted answers:\n%s", len(resp), r.out)
	}
	for _, l := range strings.Split(r.out, "\n") {
		if v, ok := strings.CutPrefix(l, "SLEEP "); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				t.Fatalf("bad sleep line %q", l)
			}
			r.sleeps = append(r.sleeps, n)
		}
		if v, ok := strings.CutPrefix(l, "RESULT="); ok {
			r.result = v
		}
	}
	r.reqs = stub.requests()
	r.polls = len(r.reqs)
	return r
}

// runGet runs one slave_wait_get against the stub and returns the status and the body it printed.
func runGet(t *testing.T, resp waitResp, basic string, timeout int) (int, string, time.Duration) {
	t.Helper()
	needBash(t)
	lib, _ := filepath.Abs(waitLib)
	if _, err := os.Stat(lib); err != nil {
		t.Fatalf("%s is missing", waitLib)
	}
	stub := newStub(t, []waitResp{resp})
	cmd := exec.Command("bash", "-c", `. "$LIB"; SLAVE_WAIT_POLL_TIMEOUT="$T"; slave_wait_get "$P" "$B"`)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib, "T=" + strconv.Itoa(timeout), "P=" + strconv.Itoa(stub.port()), "B=" + basic}
	start := time.Now()
	out, err := cmd.Output()
	el := time.Since(start)
	if err != nil {
		t.Fatalf("slave_wait_get: %v\n%s", err, out)
	}
	first, rest, _ := strings.Cut(string(out), "\n")
	st, err := strconv.Atoi(first)
	if err != nil {
		t.Fatalf("slave_wait_get printed %q as its status", first)
	}
	return st, strings.TrimRight(rest, "\n"), el
}

func countLines(out, sub string) int {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func basicOf(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// ---- B2 (QA, report of t_e584c1f9 on 838c858): the login must not be in argv ----

// procScan is what an unprivileged user (or this test, as whoever it runs as) can read from /proc about the processes of the wait.
type procScan struct {
	hits        []string // "<pid> <cmdline|environ> <what> in: <the start of the argv>"
	descendants int      // processes below root seen in this scan (root excluded)
	rootSeen    bool
}

// needles of the panel login: the password, user:password, the Basic value and its first 16 characters (a part of it)
func loginNeedles() []string {
	b := basicOf(testPanelUser, testPanelSecret)
	return []string{testPanelSecret, testPanelUser + ":" + testPanelSecret, b, b[:16]}
}

func scanProc(needles []string, root int) procScan {
	var s procScan
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return s
	}
	ppid := map[int]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		st, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...: comm may hold spaces and parentheses, so cut at the last ')'
		if i := bytes.LastIndexByte(st, ')'); i >= 0 {
			f := strings.Fields(string(st[i+1:]))
			if len(f) >= 2 {
				ppid[pid], _ = strconv.Atoi(f[1])
			}
		}
	}
	below := func(pid int) bool {
		for i := 0; i < 64 && pid > 1; i++ {
			pid = ppid[pid]
			if pid == root {
				return true
			}
		}
		return false
	}
	for pid := range ppid {
		if pid == root {
			s.rootSeen = true
		} else if below(pid) {
			s.descendants++
		}
		for _, file := range []string{"cmdline", "environ"} {
			b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/" + file)
			if err != nil {
				continue // gone, or not readable by this user: a user that cannot read it cannot leak it either way
			}
			for _, n := range needles {
				if bytes.Contains(b, []byte(n)) {
					argv := strings.ReplaceAll(string(b), "\x00", " ")
					if len(argv) > 60 {
						argv = argv[:60]
					}
					s.hits = append(s.hits, fmt.Sprintf("pid %d /proc/%d/%s holds a part of the login (%d bytes of it); starts with %q", pid, pid, file, len(n), argv))
					break
				}
			}
		}
	}
	return s
}

// A control for the scanner: the old mechanism, a process that carries the login as an argument, must be seen. Without this a scanner that
// sees nothing would pass the real test.
func TestSlaveWait_B2_TheScannerSeesAnArgvThatCarriesTheLogin(t *testing.T) {
	needBash(t)
	sleeper := exec.Command("bash", "-c", "sleep 5; :", "x", "Authorization: Basic "+basicOf(testPanelUser, testPanelSecret))
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { sleeper.Process.Kill(); sleeper.Wait() }()
	time.Sleep(100 * time.Millisecond)
	if s := scanProc(loginNeedles(), os.Getpid()); len(s.hits) == 0 {
		t.Fatal("the /proc scan does not see a login that is in a process's argv: the argv test would prove nothing")
	}
}

func TestSlaveWait_B2_NoProcessOfTheWaitHasTheLoginInArgvOrEnviron(t *testing.T) {
	needBash(t)
	if _, err := os.Stat("/proc/self/cmdline"); err != nil {
		t.Skip("no /proc/<pid>/cmdline on this host")
	}
	needles := loginNeedles()
	var (
		mu          sync.Mutex
		hits        = map[string]bool{}
		samples     int
		sawChildren int
		hookScans   []procScan
		stop        = make(chan struct{})
		done        = make(chan struct{})
		rootPID     atomic.Int64
	)
	// a sampler that reads /proc as fast as it can for the whole run: the encoding pipeline and the subshells are short-lived
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			root := int(rootPID.Load())
			if root == 0 {
				time.Sleep(time.Millisecond)
				continue
			}
			s := scanProc(needles, root)
			mu.Lock()
			samples++
			if s.descendants > sawChildren {
				sawChildren = s.descendants
			}
			for _, h := range s.hits {
				hits[h] = true
			}
			mu.Unlock()
		}
	}()
	// three requests, each held open for a while so that the sampler (and the scan in the hook) catch the wait in the middle of a poll,
	// which is where the wget of 838c858 sat with the Basic header in its argument vector
	resp := []waitResp{r401, r401, rReady}
	r := runWaitOpts(t, resp, waitOpts{hook: func(i int, root int) {
		rootPID.Store(int64(root))
		s := scanProc(needles, root)
		mu.Lock()
		hookScans = append(hookScans, s)
		mu.Unlock()
		time.Sleep(300 * time.Millisecond)
	}})
	close(stop)
	<-done
	if r.result != readyStamp {
		t.Fatalf("the wait did not run to its end: result %q\n%s", r.result, r.out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hookScans) != 3 {
		t.Fatalf("the hook ran %d times, want 3", len(hookScans))
	}
	for i, s := range hookScans {
		// the scan must have seen the wait itself and the process that is making the request: otherwise it saw an empty room
		if !s.rootSeen {
			t.Errorf("poll %d: the scan did not see the bash that runs the wait", i+1)
		}
		if s.descendants < 1 {
			t.Errorf("poll %d: the scan saw no process below the wait: nothing to read the argv of", i+1)
		}
		for _, h := range s.hits {
			t.Errorf("poll %d, while the request is open: %s", i+1, h)
		}
	}
	for h := range hits {
		t.Errorf("sampled during the run: %s", h)
	}
	if samples < 20 {
		t.Errorf("the sampler took %d samples in a run of %v: too few to say anything", samples, r.elapsed)
	}
	t.Logf("polls %d, sampler passes %d, most processes below the wait seen at once %d, hits %d", r.polls, samples, sawChildren, len(hits))
}

// "No file on disk": the wait writes nothing while it runs (838c858 had a mktemp file for wget's standard error).
func TestSlaveWait_B2_TheWaitWritesNoFileWhileItWaits(t *testing.T) {
	tmp := t.TempDir()
	var during []string
	runWaitOpts(t, seq(repeat(r401, 2), []waitResp{rReady}), waitOpts{tmpdir: tmp, hook: func(i int, root int) {
		ents, _ := os.ReadDir(tmp)
		for _, e := range ents {
			during = append(during, fmt.Sprintf("poll %d: %s", i+1, e.Name()))
		}
	}})
	if len(during) > 0 {
		t.Errorf("files in TMPDIR while the wait polls: %v", during)
	}
	if ents, _ := os.ReadDir(tmp); len(ents) > 0 {
		t.Errorf("files left in TMPDIR after the wait: %d", len(ents))
	}
	// and nothing in the script that would make one
	lib, err := os.ReadFile(waitLib)
	if err != nil {
		t.Fatal(err)
	}
	if code := stripComments(string(lib)); regexp.MustCompile(`mktemp|>\s*/tmp|>\s*"?\$\{?TMPDIR|/dev/shm|\btee\b`).MatchString(code) {
		t.Errorf("%s makes a file", waitLib)
	}
}

func stripComments(src string) string {
	var b strings.Builder
	for _, l := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

func TestSlaveWait_B2_NothingIsExecutedToSendTheRequest(t *testing.T) {
	lib, err := os.ReadFile(waitLib)
	if err != nil {
		t.Fatal(err)
	}
	code := stripComments(string(lib))
	if m := regexp.MustCompile(`(^|[\s;|&(])(wget|curl|nc|ncat|socat|openssl)(\s|$)|--header|https://`).FindString(code); m != "" {
		t.Errorf("%s uses %q: the request is made by bash over /dev/tcp, with nothing exec'd and nothing with an argv", waitLib, strings.TrimSpace(m))
	}
	if !strings.Contains(code, `/dev/tcp/127.0.0.1/${port}`) {
		t.Errorf("%s does not open /dev/tcp/127.0.0.1/${port}", waitLib)
	}
}

// ---- what goes over the wire ----

func TestSlaveWait_TheRequestIsOneGetOfTheAppliedRouteWithTheBasicLogin(t *testing.T) {
	r := runWait(t, seq(repeat(r401, 1), []waitResp{rReady}))
	if r.polls != 2 {
		t.Fatalf("%d requests, want 2", r.polls)
	}
	for i, h := range r.reqs {
		lines := strings.Split(strings.TrimRight(h, "\r\n"), "\r\n")
		if lines[0] != "GET /api/sync/last/applied HTTP/1.0" {
			t.Errorf("request %d: request line %q, want GET /api/sync/last/applied HTTP/1.0", i+1, lines[0])
		}
		var auth []string
		for _, l := range lines[1:] {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "authorization") {
				auth = append(auth, strings.TrimSpace(v))
			}
		}
		if want := "Basic " + basicOf(testPanelUser, testPanelSecret); len(auth) != 1 || auth[0] != want {
			t.Errorf("request %d: Authorization %q, want exactly one, %q", i+1, auth, want)
		}
		if !strings.HasSuffix(h, "\r\n\r\n") {
			t.Errorf("request %d does not end in a blank line: %q", i+1, h)
		}
	}
}

func TestSlaveWait_WithoutALoginTheRequestCarriesNoAuthorization(t *testing.T) {
	// a master has none and does not wait; a slave started without the login still polls (and is told 401): as before, no header
	r := runWaitOpts(t, []waitResp{rReady}, waitOpts{noLogin: true})
	if r.result != readyStamp || strings.Contains(strings.ToLower(r.reqs[0]), "authorization") {
		t.Errorf("result %q, request %q", r.result, r.reqs[0])
	}
}

func TestSlaveWait_AgainstARealNetHTTPServerLikeThePanel(t *testing.T) {
	needBash(t)
	// the panel is a net/http server: its answer to an HTTP/1.0 request (Content-Length, close) must be readable, and its own check of
	// the Basic header must accept what the wait sends
	var seen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		u, p, ok := r.BasicAuth()
		if r.URL.Path != "/api/sync/last/applied" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if !ok || u != testPanelUser || p != testPanelSecret {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, readyStamp)
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	lib, _ := filepath.Abs(waitLib)
	for _, c := range []struct{ user, pass, want string }{
		{testPanelUser, testPanelSecret, "200 " + readyStamp},
		{testPanelUser, "wrong", "401"},
	} {
		cmd := exec.Command("bash", "-c", `. "$LIB"; slave_wait_get "$P" "$B"`)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib, "P=" + strconv.Itoa(port), "B=" + basicOf(c.user, c.pass)}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Replace(strings.TrimRight(string(out), "\n"), "\n", " ", 1); got != c.want {
			t.Errorf("login %q: slave_wait_get printed %q, want %q", c.pass, got, c.want)
		}
	}
	if seen.Load() != 2 {
		t.Errorf("the server saw %d requests, want 2", seen.Load())
	}
}

// ---- the parser: every shape of answer a panel (or whatever else listens on the port) can give ----

func TestSlaveWait_ParsesTheAnswerAndNeverHangs(t *testing.T) {
	stamp := readyStamp // 19 bytes
	cases := []struct {
		name    string
		r       waitResp
		timeout int
		status  int
		body    string
		maxSecs float64
	}{
		{"content-length", waitResp{raw: "HTTP/1.0 200 OK\r\nContent-Length: 19\r\n\r\n" + stamp}, 10, 200, stamp, 3},
		{"content-length, lower case name", waitResp{raw: "HTTP/1.1 200 OK\r\ncontent-length: 19\r\n\r\n" + stamp}, 10, 200, stamp, 3},
		{"content-length, upper case name and spaces", waitResp{raw: "HTTP/1.1 200 OK\r\nCONTENT-LENGTH:   19  \r\n\r\n" + stamp}, 10, 200, stamp, 3},
		{"no content-length, ends with the close, no newline", waitResp{raw: "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n" + stamp}, 10, 200, stamp, 3},
		{"no content-length, ends with the close, newline", waitResp{raw: "HTTP/1.0 200 OK\r\n\r\n" + stamp + "\n"}, 10, 200, stamp, 3},
		{"bare LF line ends", waitResp{raw: "HTTP/1.1 200 OK\nContent-Length: 19\n\n" + stamp}, 10, 200, stamp, 3},
		{"content-length shorter than the stream: exactly that much", waitResp{raw: "HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\n" + stamp}, 10, 200, "2026", 3},
		{"status line without a reason phrase", waitResp{raw: "HTTP/1.1 200\r\nContent-Length: 19\r\n\r\n" + stamp}, 10, 200, stamp, 3},
		{"204: no body", waitResp{raw: "HTTP/1.1 204 No Content\r\n\r\n"}, 10, 204, "", 3},
		{"an error status has no body, whatever it says", waitResp{raw: "HTTP/1.0 401 Unauthorized\r\nContent-Length: 19\r\n\r\n" + stamp}, 10, 401, "", 3},
		{"404", waitResp{raw: "HTTP/1.0 404 Not Found\r\n\r\n" + stamp}, 10, 404, "", 3},
		{"429", waitResp{raw: "HTTP/1.0 429 Too Many Requests\r\n\r\n"}, 10, 429, "", 3},
		{"not HTTP", waitResp{raw: "SSH-2.0-OpenSSH_9.6\r\n"}, 10, 0, "", 3},
		{"HTTP/2 preface is not HTTP/1", waitResp{raw: "HTTP/2.0 200 OK\r\n\r\n" + stamp}, 10, 0, "", 3},
		{"a status that is not three digits", waitResp{raw: "HTTP/1.1 20 OK\r\n\r\n" + stamp}, 10, 0, "", 3},
		{"status line cut off by the close", waitResp{raw: "HTTP/1.1 401"}, 10, 0, "", 3},
		{"headers cut off by the close: the status stands, no body", waitResp{raw: "HTTP/1.1 200 OK\r\nContent-Le"}, 10, 200, "", 3},
		{"body shorter than content-length, then the close: cut off, no body", waitResp{raw: "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n2026-"}, 10, 200, "", 3},
		{"content-length larger than the cap", waitResp{raw: "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + stamp}, 10, 200, "", 3},
		{"an endless header block", waitResp{raw: "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-A: b\r\n", 150) + "\r\n" + stamp}, 10, 200, "", 3},
		{"closed without a word", rClose, 10, 0, "", 3},
		{"silent: the poll's own time limit", waitResp{mode: "silent"}, 1, 0, "", 4},
		{"status and headers, then silence (kept open): the limit, and the status stands", waitResp{raw: "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n", keepOpen: true}, 1, 200, "", 4},
		{"body cut off by silence (kept open): no body", waitResp{raw: "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n2026-", keepOpen: true}, 1, 200, "", 4},
		{"no content-length and silence after a full line (kept open): the line stands, a half line does not", waitResp{raw: "HTTP/1.0 200 OK\r\n\r\n" + stamp + "\nhalf", keepOpen: true}, 1, 200, stamp, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, body, el := runGet(t, c.r, "dXNlcjpwdw==", c.timeout)
			if st != c.status || body != c.body {
				t.Errorf("got status %d body %q, want status %d body %q", st, body, c.status, c.body)
			}
			if el.Seconds() > c.maxSecs {
				t.Errorf("took %v, want at most %vs: a silent panel must not hold the wait", el, c.maxSecs)
			}
		})
	}
}

func TestSlaveWait_NothingListeningIsNotReady(t *testing.T) {
	needBash(t)
	lib, _ := filepath.Abs(waitLib)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // a port that was free a moment ago: connection refused
	cmd := exec.Command("bash", "-c", `set -e; . "$LIB"; slave_wait_get "$P" "$B"; echo "rc=$?"`)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib, "P=" + strconv.Itoa(port), "B=x"}
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "0\nrc=0\n" {
		t.Errorf("refused connection: %q, %v; want status 0 and return 0 under set -e, with nothing printed on stderr", out, err)
	}
}

// ---- F3 ----

func TestSlaveWait_F3_A404IsNotReadyAndNamesTheVersionSkew(t *testing.T) {
	r := runWait(t, seq(repeat(r404, 4), []waitResp{rReady}))
	// 404 is not "ready": the loop went on through four of them and released on the fifth answer, the one with a time in it
	if r.result != readyStamp || r.polls != 5 {
		t.Fatalf("result %q after %d polls, want %q after 5: a 404 was treated as ready (or the wait gave up)", r.result, r.polls, readyStamp)
	}
	if !equalInts(r.sleeps, []int{5, 5, 5, 5}) {
		t.Errorf("sleeps %v, a 404 is not an authentication problem and keeps the 5 s poll", r.sleeps)
	}
	if got := countLines(r.out, "older than this openvpn image"); got != 1 {
		t.Fatalf("the version-skew line was printed %d times in 4 polls, want once (from the third 404):\n%s", got, r.out)
	}
	for _, want := range []string{"api/sync/last/applied", "rebuild both", "docker-compose-slave.yaml"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("the version-skew line does not say %q:\n%s", want, r.out)
		}
	}
	// no 401 or lock message for a 404
	if strings.Contains(r.out, "cannot log in") || strings.Contains(r.out, "locked") {
		t.Errorf("a 404 produced an authentication message:\n%s", r.out)
	}
}

func TestSlaveWait_F3_TheSkewLineRepeatsEveryTwelfthPollNotEveryPoll(t *testing.T) {
	r := runWait(t, seq(repeat(r404, 27), []waitResp{rReady}))
	if got := countLines(r.out, "older than this openvpn image"); got != 3 {
		t.Errorf("27 answers of 404 printed the line %d times, want 3 (3rd, 15th, 27th):\n%s", got, r.out)
	}
}

func TestSlaveWait_F3_NoFallbackOnTheStrictFact(t *testing.T) {
	lib, err := os.ReadFile(waitLib)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lib), "last/successful") {
		t.Error("the wait names last/successful: a fallback on it brings back the deadlock of a new pair")
	}
}

// ---- F4 ----

func TestSlaveWait_F4_IntervalSchedule(t *testing.T) {
	needBash(t)
	lib, err := filepath.Abs(waitLib)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lib); err != nil {
		t.Fatalf("%s is missing", waitLib)
	}
	cases := []struct {
		class string
		n     int
		want  int
	}{
		// an ordinary not-ready answer (refused, empty, unknown, 5xx): the flat 5 s of the QA-measured 20 s start
		{"notready", 1, 5}, {"notready", 2, 5}, {"notready", 40, 5},
		// the version skew is not an authentication failure
		{"skew", 1, 5}, {"skew", 30, 5},
		// 401: two quick retries, then the hold that keeps the failures under the lock
		{"unauthorized", 1, 2}, {"unauthorized", 2, 4}, {"unauthorized", 3, 450}, {"unauthorized", 4, 450}, {"unauthorized", 500, 450},
		// 429: already locked, polling is not counted, so it is cheap to look more often
		{"locked", 1, 30}, {"locked", 9, 30},
	}
	var script strings.Builder
	script.WriteString("set -e\n. \"$LIB\"\n")
	for _, c := range cases {
		fmt.Fprintf(&script, "echo \"%s %d $(slave_wait_interval %s %d)\"\n", c.class, c.n, c.class, c.n)
	}
	cmd := exec.Command("bash", "-c", script.String())
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(got) != len(cases) {
		t.Fatalf("got %d lines for %d cases:\n%s", len(got), len(cases), out)
	}
	for i, c := range cases {
		if want := fmt.Sprintf("%s %d %d", c.class, c.n, c.want); got[i] != want {
			t.Errorf("slave_wait_interval: got %q, want %q", got[i], want)
		}
	}
}

func TestSlaveWait_F4_ClassifyKeepsTheSuccessConditionAndNamesTheStatus(t *testing.T) {
	needBash(t)
	lib, _ := filepath.Abs(waitLib)
	if _, err := os.Stat(lib); err != nil {
		t.Fatalf("%s is missing", waitLib)
	}
	cases := []struct {
		out    string
		status string
		want   string
	}{
		// the success condition: the panel's own time and nothing else (8104cff said "non-empty and not unknown"; F-F made it exact, see
		// TestSlaveWait_FF_ClassifyIsExact), whatever the status says
		{readyStamp, "200", "ready"}, {"x", "200", "notready"}, {"x", "0", "notready"},
		{"", "200", "notready"}, {"unknown", "200", "notready"},
		{"", "401", "unauthorized"}, {"", "404", "skew"}, {"", "429", "locked"},
		{"", "0", "notready"}, {"", "502", "notready"}, {"", "500", "notready"}, {"", "204", "notready"},
		// a status that merely contains the digits is not a 401
		{"", "4010", "notready"}, {"", "1401", "notready"},
	}
	for _, c := range cases {
		cmd := exec.Command("bash", "-c", `. "$LIB"; slave_wait_classify "$1" "$2"`, "x", c.out, c.status)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("classify(%q, %q) = %q, want %q", c.out, c.status, got, c.want)
		}
	}
}

func TestSlaveWait_F4_AnErrorStatusNeverReleasesWhateverItsBodySays(t *testing.T) {
	// what wget -q did: nothing on standard output for a non-2xx answer. A 401, 404, 429 or 502 whose body is a time must not end the wait.
	body := func(r waitResp) waitResp { r.body = readyStamp; return r }
	r := runWait(t, seq([]waitResp{body(r401), body(r404), body(r429), body(r502)}, []waitResp{rReady}))
	if r.polls != 5 || r.result != readyStamp {
		t.Errorf("%d polls, result %q: an error answer with a body released the wait", r.polls, r.result)
	}
}

func TestSlaveWait_F4_TheHealthyStartKeepsItsFlatFiveSecondPoll(t *testing.T) {
	// the QA-measured 20 s start: not ready for a while (the panel answers nothing, answers an empty time, answers unknown, answers 502), then the time
	r := runWait(t, seq([]waitResp{rClose, rEmpty, rUnknown, r502}, []waitResp{rReady}))
	if r.result != readyStamp {
		t.Fatalf("result %q", r.result)
	}
	if !equalInts(r.sleeps, []int{5, 5, 5, 5}) {
		t.Errorf("sleeps %v: a slave that is merely not ready yet must still be polled every 5 s (4 sleeps = 20 s), the back-off is for authentication failures", r.sleeps)
	}
	if strings.Contains(r.out, "WARNING") {
		t.Errorf("a healthy slow start printed a warning:\n%s", r.out)
	}
}

func TestSlaveWait_F4_ASilentPanelCostsOnePollTimeoutNotTheWait(t *testing.T) {
	r := runWaitOpts(t, seq([]waitResp{{mode: "silent"}}, []waitResp{rReady}), waitOpts{timeout: 1})
	if r.result != readyStamp || !equalInts(r.sleeps, []int{5}) {
		t.Errorf("result %q, sleeps %v: a silent answer is \"notready\" (one 5 s sleep) and the next poll goes on", r.result, r.sleeps)
	}
	if r.elapsed > 6*time.Second {
		t.Errorf("a silent panel held the wait for %v with a 1 s poll limit", r.elapsed)
	}
}

// the four classes, told apart on the wire in one run, each with its own pace and its own line
func TestSlaveWait_AllFourClassesAreToldApartThroughTheRealRequest(t *testing.T) {
	r := runWait(t, seq(
		[]waitResp{rClose}, // notready          -> 5
		repeat(r401, 3),    // unauthorized x3   -> 2, 4, 450 and the warning at the third answer
		[]waitResp{r429},   // locked            -> 30 and the lock line
		repeat(r404, 3),    // skew x3           -> 5, 5, 5 and the skew line at the third answer
		[]waitResp{rReady}))
	if r.result != readyStamp || r.polls != 9 {
		t.Fatalf("result %q after %d polls, want %q after 9:\n%s", r.result, r.polls, readyStamp, r.out)
	}
	if want := []int{5, 2, 4, 450, 30, 5, 5, 5}; !equalInts(r.sleeps, want) {
		t.Errorf("sleeps %v, want %v", r.sleeps, want)
	}
	for sub, want := range map[string]int{"cannot log in to its panel": 1, "locked 127.0.0.1": 1, "older than this openvpn image": 1} {
		if got := countLines(r.out, sub); got != want {
			t.Errorf("%q printed %d times, want %d:\n%s", sub, got, want, r.out)
		}
	}
	// the 401 line comes at the third 401 answer: after the sleeps 5, 2, 4 and before the 450
	lines := strings.Split(r.out, "\n")
	sleeps := 0
	for _, l := range lines {
		if strings.Contains(l, "cannot log in to its panel") {
			break
		}
		if strings.HasPrefix(l, "SLEEP ") {
			sleeps++
		}
	}
	if sleeps != 3 {
		t.Errorf("the 401 line came after %d sleeps, want 3 (5, 2, 4)", sleeps)
	}
	if strings.Contains(r.out, testPanelSecret) || strings.Contains(r.out, basicOf(testPanelUser, testPanelSecret)) {
		t.Errorf("the output carries the login or its Basic form")
	}
}

func TestSlaveWait_F4_ThreeUnauthorizedPollsSayWhyOnceAndTheWaitKeepsGoing(t *testing.T) {
	r := runWait(t, seq(repeat(r401, 6), []waitResp{rReady}))
	// it does not exit: after six 401 it is still polling, and it ends when the panel finally answers
	if r.result != readyStamp || r.polls != 7 {
		t.Fatalf("result %q after %d polls, want %q after 7 (no hard exit on a wrong login)", r.result, r.polls, readyStamp)
	}
	if !equalInts(r.sleeps, []int{2, 4, 450, 450, 450, 450}) {
		t.Errorf("sleeps %v, want 2, 4, then the hold of 450", r.sleeps)
	}
	if got := countLines(r.out, "cannot log in to its panel"); got != 1 {
		t.Fatalf("the 401 line was printed %d times, want exactly once:\n%s", got, r.out)
	}
	for _, want := range []string{"BASIC_USERNAME", "BASIC_PASSWORD", "OVPN_AUTH_MAX_FAILURES", "127.0.0.1"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("the 401 line does not name %s:\n%s", want, r.out)
		}
	}
	for _, secret := range []string{testPanelSecret, basicOf(testPanelUser, testPanelSecret)} {
		if strings.Contains(r.out, secret) {
			t.Errorf("the output carries the login or its Basic form")
		}
	}
	// when: after the third 401 (two sleeps done), before the hold begins
	lines := strings.Split(r.out, "\n")
	msg, sleeps := -1, 0
	for i, l := range lines {
		if strings.Contains(l, "cannot log in to its panel") {
			msg = i
			break
		}
		if strings.HasPrefix(l, "SLEEP ") {
			sleeps++
		}
	}
	if msg < 0 || sleeps != 2 {
		t.Errorf("the line came after %d sleeps (line %d), want after the second sleep and before the third", sleeps, msg)
	}
	// no message of the 429 kind for a 401
	if strings.Contains(r.out, "locked 127.0.0.1") {
		t.Errorf("a 401 produced the lock line:\n%s", r.out)
	}
}

func TestSlaveWait_F4_ABadLoginNeverReachesTheLockOfTheDefaultPolicy(t *testing.T) {
	// authguard.go: the --auth.max-failures-th (default 5) failure within --auth.fail-window (default 15 min) locks the address, for 15 min,
	// then 1 h, 4 h, 24 h for repeats within 24 h. Poll a wrong login 40 times and count the most failures that fall into any one window.
	const maxFailures, window = 5, 900
	r := runWait(t, seq(repeat(r401, 40), []waitResp{rReady}))
	times := []int{0}
	for _, s := range r.sleeps {
		times = append(times, times[len(times)-1]+s)
	}
	most := 0
	for i := range times[:40] {
		n := 0
		for j := i; j < 40; j++ {
			if times[j]-times[i] < window {
				n++
			}
		}
		if n > most {
			most = n
		}
	}
	if most >= maxFailures {
		t.Errorf("%d wrong logins fall into one %d s window (schedule %v): the panel locks 127.0.0.1 at %d, and the lock grows to 24 h", most, window, r.sleeps[:8], maxFailures)
	}
	// the quick part is short: the message comes within seconds
	if len(r.sleeps) < 3 || r.sleeps[0]+r.sleeps[1] > 10 {
		t.Errorf("the first retries are not quick: %v", r.sleeps)
	}
}

func TestSlaveWait_F4_ALockAnswerIsSaidOnceAndDoesNotResetTheCount(t *testing.T) {
	// 401, 401, then the lock (429, not counted by the panel), then the password is still wrong: the count goes on at 3, no new quick retries
	r := runWait(t, seq(repeat(r401, 2), []waitResp{r429, r401, r401}, []waitResp{rReady}))
	if r.result != readyStamp {
		t.Fatalf("result %q", r.result)
	}
	if !equalInts(r.sleeps, []int{2, 4, 30, 450, 450}) {
		t.Errorf("sleeps %v, want 2, 4, 30 (locked), then 450, 450 (the third and fourth 401)", r.sleeps)
	}
	if got := countLines(r.out, "locked 127.0.0.1"); got != 1 {
		t.Errorf("the lock line was printed %d times, want once:\n%s", got, r.out)
	}
	if got := countLines(r.out, "cannot log in to its panel"); got != 1 {
		t.Errorf("the 401 line was printed %d times, want once:\n%s", got, r.out)
	}
}

// ---- F-F (QA, report of t_58d6ecef on 9de66cf): the release is exact ----
//
// The panel answers one of two things: "unknown", or a time in stringDateFormat (main.go:57, "2006-01-02 15:04:05"). Anything else is
// not an answer, and a chunked transfer is never read (the wait does not de-chunk): its body would be the chunk framing, not the answer.

const (
	chunkedUnknown = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nunknown\r\n0\r\n\r\n"
	chunkedStamp   = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n13\r\n2026-12-04 11:38:04\r\n0\r\n\r\n"
	realStamp      = "2026-12-04 11:38:04"
)

// bodies a 200 can carry that are not an answer of the panel, and the one real answer
var notAnAnswer = []struct{ name, body string }{
	{"a single word", "OK"},
	{"an html fragment", "<html><body><h1>It works</h1></body></html>"},
	{"the ISO 8601 shape of the same time", "2026-12-04T11:38:04Z"},
	{"unknown", "unknown"},
	{"a time with trailing text", "2026-12-04 11:38:04 UTC"},
	{"a time with leading text", "at 2026-12-04 11:38:04"},
	{"a time cut short", "2026-12-04 11:38"},
	{"two lines, the second a time", "unknown\n2026-12-04 11:38:04"},
	{"digits in the wrong places", "2026/12/04 11:38:04"},
	{"letters for digits", "20xx-12-04 11:38:04"},
}

func TestSlaveWait_FF_AChunkedAnswerIsRefusedAndNoBodyIsRead(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"chunked unknown", chunkedUnknown},
		{"chunked timestamp", chunkedStamp},
		{"lower case name, spaces around the value", "HTTP/1.1 200 OK\r\ntransfer-encoding:   chunked  \r\n\r\n13\r\n" + realStamp + "\r\n0\r\n\r\n"},
		{"upper case", "HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: CHUNKED\r\n\r\n13\r\n" + realStamp + "\r\n0\r\n\r\n"},
		{"chunked is one of several codings", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n13\r\n" + realStamp + "\r\n0\r\n\r\n"},
		{"the header is not the first", "HTTP/1.1 200 OK\r\nX-A: b\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nX-C: d\r\n\r\n13\r\n" + realStamp + "\r\n0\r\n\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, body, _ := runGet(t, waitResp{raw: c.raw}, "dXNlcjpwdw==", 10)
			if st != 200 || body != "" {
				t.Errorf("got status %d body %q, want status 200 and no body: a chunked answer is refused, whatever it carries", st, body)
			}
			r := runWait(t, seq([]waitResp{{raw: c.raw}}, []waitResp{rReady}))
			if r.polls != 2 || r.result != readyStamp || !equalInts(r.sleeps, []int{5}) {
				t.Errorf("%d polls, sleeps %v, result %q: the chunked answer released the wait (want notready: one 5 s sleep, then the real answer)", r.polls, r.sleeps, r.result)
			}
		})
	}
}

func TestSlaveWait_FF_AChunkedAnswerThatNeverEndsCostsNoMoreThanItsHeaders(t *testing.T) {
	// no body is read, so a chunked answer that is kept open after its headers does not hold the poll
	st, body, el := runGet(t, waitResp{raw: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n13\r\n2026-", keepOpen: true}, "dXNlcjpwdw==", 10)
	if st != 200 || body != "" || el.Seconds() > 3 {
		t.Errorf("status %d body %q after %v, want 200, no body, at once", st, body, el)
	}
}

func TestSlaveWait_FF_OnlyThePanelsOwnTimeReleasesTheWait(t *testing.T) {
	for _, c := range notAnAnswer {
		t.Run(c.name, func(t *testing.T) {
			r := runWait(t, seq([]waitResp{{status: 200, body: c.body}}, []waitResp{rReady}))
			if r.polls != 2 || r.result != readyStamp || !equalInts(r.sleeps, []int{5}) {
				t.Errorf("200 %q: %d polls, sleeps %v, result %q: it released the wait", c.body, r.polls, r.sleeps, r.result)
			}
		})
	}
	// the real answer must still release, at the first poll, with no sleep and no line: this is what protects against over-tightening
	for _, body := range []string{realStamp, realStamp + "\n", "2000-01-01 00:00:00", "2026-12-04 23:59:59"} {
		r := runWait(t, []waitResp{{status: 200, body: body}})
		if r.polls != 1 || len(r.sleeps) != 0 || r.result != strings.TrimRight(body, "\n") || strings.Contains(r.out, "WARNING") {
			t.Errorf("200 %q: %d polls, sleeps %v, result %q: the real answer must release at once", body, r.polls, r.sleeps, r.result)
		}
	}
}

func TestSlaveWait_FF_ClassifyIsExact(t *testing.T) {
	needBash(t)
	lib, _ := filepath.Abs(waitLib)
	cases := []struct{ out, status, want string }{
		{realStamp, "200", "ready"}, {readyStamp, "200", "ready"},
		{"unknown", "200", "notready"}, {"", "200", "notready"},
		{"OK", "200", "notready"}, {"x", "200", "notready"}, {"x", "0", "notready"},
		{"<html><body>hi</body></html>", "200", "notready"},
		{"2026-12-04T11:38:04Z", "200", "notready"},
		{"2026-12-04 11:38:04 ", "200", "notready"}, {" 2026-12-04 11:38:04", "200", "notready"},
		{"2026-12-04 11:38:04\nx", "200", "notready"}, {"x\n2026-12-04 11:38:04", "200", "notready"},
		{"7\nunknown\n0", "200", "notready"}, // what the chunked framing looked like to the old wait
		{"2026-12-04 11:38:0", "200", "notready"}, {"2026-12-04 11:38:044", "200", "notready"},
	}
	for _, c := range cases {
		cmd := exec.Command("bash", "-c", `. "$LIB"; slave_wait_classify "$1" "$2"`, "x", c.out, c.status)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("classify(%q, %q) = %q, want %q", c.out, c.status, got, c.want)
		}
	}
}
