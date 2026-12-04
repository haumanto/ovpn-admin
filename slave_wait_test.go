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
//       three, and never gets near the lock. The loop is setup/slave-wait.sh, sourced here with a fake wget and a sleep that only
//       records its argument, so nothing sleeps.

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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

// ---- the fake wget harness for F3 and F4 ----

type waitResp struct{ out, err string }

var (
	rReady   = waitResp{readyStamp, ""}
	rUnknown = waitResp{"unknown", ""}
	rEmpty   = waitResp{"", ""}
	rRefused = waitResp{"", "wget: can't connect to remote host (127.0.0.1): Connection refused"}
	r401     = waitResp{"", "wget: server returned error: HTTP/1.1 401 Unauthorized"}
	r404     = waitResp{"", "wget: server returned error: HTTP/1.1 404 Not Found"}
	r429     = waitResp{"", "wget: server returned error: HTTP/1.1 429 Too Many Requests"}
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

type waitRun struct {
	out    string   // stdout and stderr, in order
	sleeps []int    // the arguments slave_wait_sleep got, in order
	args   []string // the arguments of every wget call
	result string   // last_sync after the loop
	polls  int
}

// runWait sources the real setup/slave-wait.sh, answers each poll with the next scripted response, records the sleeps instead of sleeping.
func runWait(t *testing.T, resp []waitResp) waitRun {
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
	var b strings.Builder
	for _, r := range resp {
		fmt.Fprintf(&b, "%s\t%s\n", r.out, r.err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resp"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `set -e
. "$LIB"
BASIC_USERNAME=` + testPanelUser + `
BASIC_PASSWORD=` + testPanelSecret + `
wget() {
  n=$(( $(cat "$D/n" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$D/n"
  printf '%s\n' "$*" >> "$D/args"
  line="$(sed -n "${n}p" "$D/resp")"
  if [ -z "$line" ]; then echo exhausted > "$D/exhausted"; printf '%s' '` + exhaustedSentinl + `'; return 0; fi
  out="${line%%$'\t'*}"; err="${line#*$'\t'}"
  printf '%s' "$out"
  if [ -n "$err" ]; then echo "$err" >&2; return 1; fi
}
slave_wait_sleep() { echo "SLEEP $1"; }
slave_wait_first_sync
echo "RESULT=${last_sync}"
`
	path := filepath.Join(dir, "wait.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", path)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib, "D=" + dir}
	outb, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the wait failed (a hard exit would turn a typo into a crash loop): %v\n%s", err, outb)
	}
	r := waitRun{out: string(outb)}
	if _, err := os.Stat(filepath.Join(dir, "exhausted")); err == nil {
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
	if b, err := os.ReadFile(filepath.Join(dir, "args")); err == nil {
		r.args = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	r.polls = len(r.args)
	return r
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
	cases := []struct{ out, err, want string }{
		// the success condition of 8104cff, unchanged: non-empty and not "unknown", whatever stderr says
		{readyStamp, "", "ready"}, {"x", "", "ready"},
		{"", "", "notready"}, {"unknown", "", "notready"},
		{"", r401.err, "unauthorized"}, {"", r404.err, "skew"}, {"", r429.err, "locked"},
		{"", rRefused.err, "notready"}, {"", "wget: server returned error: HTTP/1.1 502 Bad Gateway", "notready"},
		// a status that merely contains the digits is not a 401
		{"", "wget: can't connect to remote host (127.0.0.1): Connection refused 4010", "notready"},
	}
	for _, c := range cases {
		cmd := exec.Command("bash", "-c", `. "$LIB"; slave_wait_classify "$1" "$2"`, "x", c.out, c.err)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIB=" + lib}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("classify(%q, %q) = %q, want %q", c.out, c.err, got, c.want)
		}
	}
}

func TestSlaveWait_F4_TheHealthyStartKeepsItsFlatFiveSecondPoll(t *testing.T) {
	// the QA-measured 20 s start: not ready for a while (the panel refuses, answers nothing, answers unknown), then the time
	r := runWait(t, seq([]waitResp{rRefused, rRefused, rEmpty, rUnknown}, []waitResp{rReady}))
	if r.result != readyStamp {
		t.Fatalf("result %q", r.result)
	}
	if !equalInts(r.sleeps, []int{5, 5, 5, 5}) {
		t.Errorf("sleeps %v: a slave that is merely not ready yet must still be polled every 5 s (4 sleeps = 20 s), the back-off is for authentication failures", r.sleeps)
	}
	if strings.Contains(r.out, "WARNING") {
		t.Errorf("a healthy slow start printed a warning:\n%s", r.out)
	}
	// the request: quiet, the applied route, Basic with the panel's own login
	if len(r.args) < 1 {
		t.Fatal("wget was never called")
	}
	wantAuth := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(testPanelUser+":"+testPanelSecret))
	for _, a := range r.args {
		if !strings.Contains(a, "-q") || !strings.Contains(a, wantAuth) || !strings.Contains(a, "http://127.0.0.1:8080/api/sync/last/applied") || !strings.HasSuffix(a, "-O -") {
			t.Errorf("wget got %q, want -q, %q, the applied route on 127.0.0.1:8080, and -O -", a, wantAuth)
		}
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
	for _, secret := range []string{testPanelSecret, base64.StdEncoding.EncodeToString([]byte(testPanelUser + ":" + testPanelSecret))} {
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
