package main

// Step 6 of the v0.3.0 TOTP work: the ceiling (SPEC D8 rule 2, P3b) and the proof that rule 1 still holds.
//
// Rows of SPEC.md and what this file does with them:
//
//	T-L1..T-L3  one counter, a correct Basic clears nothing, a full login clears it
//	            DONE in step 5b (TestLockCounterIsOneAndOnlyAFullLoginClearsIt); rule 1 is held again here,
//	            with the ceiling next to it (TestCeilingRule1...).
//	T-L4        10 attempts, right password, wrong code, new address each: stop on the 10th, an 11th with a RIGHT code is 429,
//	            one Telegram call                                    DONE: TestCeilingFiresOnTheTenthAndNotBefore,
//	                                                                       TestCeilingStopIsOneTelegramLinePerStop.
//	            "auth.totp.locked"                                   DONE, step 8 (D10): TestD10LockedLine (adminaudit_test.go).
//	T-L5        the same from a source inside the allowlist          DONE: TestCeilingCountsAcrossSourcesAllowlistedIncluded; its audit
//	                                                                       line: TestD10LockedLineAndRecoveryFromAllowlistedSources.
//	T-L6        during a stop, a valid recovery code                 DONE: TestCeilingStoppedCodeLoginIs429AndARecoveryCodeStillWorks; its
//	                                                                       audit lines: TestD10LockedLineAndRecoveryFromAllowlistedSources.
//	T-L7        10 attempts with a wrong password, new address each  DONE: TestCeilingCountsOnlyRightPasswordWrongCode.
//	T-L8        the steps rise to 24 h and stay there                DONE: TestCeilingStepSequence, TestCeilingRepeatBoundary.
//	T-L9        9 attempts, longer than the window, 1                DONE: TestCeilingOldAttemptsLeaveTheWindow.
//	Restart     a stop and the tally survive a restart               DONE: TestCeilingSurvivesARestart.
//	File        additive field, old file loads, odd values cut       DONE: TestCeilingFileIsAdditive.
//
// A mixed run (some attempts from allowlisted sources, some from others) cannot be built: a non-empty --admin.allow-cidr
// answers 403 to every source outside it, so with an allowlist every source that reaches the login is allowlisted,
// and without one none is.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const ceilRecoveryCode = "AAAA-1111-2222-3333" // the one recovery code newSxRig enrolls

var ceilSeq atomic.Int64

// ceilAddr is a new address each time, outside the allowlist of the tests that have one.
func ceilAddr() string {
	n := ceilSeq.Add(1)
	return fmt.Sprintf("203.0.%d.%d:40000", n/250%250, n%250+1)
}

// ceilAllowAddr is a new address each time, inside 192.0.2.0/24.
func ceilAllowAddr() string {
	n := ceilSeq.Add(1)
	return fmt.Sprintf("192.0.2.%d:40000", n%250+1)
}

func ceilRig(t *testing.T, o sxOpts) *sxRig {
	t.Helper()
	o.allowHTTP = true // a lab panel, so that a non-loopback peer can post; the transport rule has its own tests
	return newSxRig(t, o)
}

// rightPassWrongCode is one counted attempt: the password is right, the code is wrong.
func (r *sxRig) rightPassWrongCode(remote string) *httptest.ResponseRecorder {
	return r.postLogin(remote, honestAdminUser, honestAdminPass, r.wrongCode())
}

// ceil is a copy of the ceiling state.
func (r *sxRig) ceil() ceilingState {
	r.guard.mu.Lock()
	defer r.guard.mu.Unlock()
	c := r.guard.ceiling
	c.Attempts = append([]int64(nil), c.Attempts...)
	return c
}

// fireCeiling makes the ten counted attempts of a stop, each from a new address (or from allowAddr), all at the
// instant of the fake clock. The first nine must be plain 401s that stop nothing; the tenth is a plain 401 too, and
// it starts the stop.
func (r *sxRig) fireCeiling(addr func() string) ceilingResult {
	r.t.Helper()
	before := len(r.stops)
	for i := 1; i <= authCeilingAttempts; i++ {
		rec := r.rightPassWrongCode(addr())
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
			r.t.Fatalf("attempt %d of the ten: %d %q, want the plain 401", i, rec.Code, rec.Body.String())
		}
		if i < authCeilingAttempts {
			if stopped, _ := r.guard.ceilingStopped(); stopped || len(r.stops) != before {
				r.t.Fatalf("stopped after attempt %d, not the %dth", i, authCeilingAttempts)
			}
		}
	}
	if stopped, _ := r.guard.ceilingStopped(); !stopped || len(r.stops) != before+1 {
		r.t.Fatalf("not stopped after the %dth attempt (stops announced: %d)", authCeilingAttempts, len(r.stops)-before)
	}
	return r.stops[len(r.stops)-1]
}

func retryAfter(t *testing.T, rec *httptest.ResponseRecorder) int {
	t.Helper()
	n, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil {
		t.Fatalf("Retry-After %q", rec.Header().Get("Retry-After"))
	}
	return n
}

// ---------------------------------------------------------------------------------------------------------------

// T-L4. The ceiling fires on the 10th attempt: not the 9th, not the 11th. The 429 body is held to its exact bytes.
func TestCeilingFiresOnTheTenthAndNotBefore(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	good := r.code() // fetched first: it may move the clock, and the clock must stand still from here on
	replay := r.store.replayValue()

	for i := 1; i <= 9; i++ {
		if rec := r.rightPassWrongCode(ceilAddr()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
		if stopped, _ := r.guard.ceilingStopped(); stopped {
			t.Fatalf("code checking stopped on the %dth attempt, the ceiling is the 10th", i)
		}
		if r.ceilingTally() != i {
			t.Fatalf("after %d attempts the tally is %d", i, r.ceilingTally())
		}
	}
	if len(r.stops) != 0 {
		t.Fatal("a stop was announced before the 10th")
	}
	// the 10th: itself an ordinary 401, and the stop begins
	rec := r.rightPassWrongCode(ceilAddr())
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Fatalf("10th: %d %q", rec.Code, rec.Body.String())
	}
	if stopped, wait := r.guard.ceilingStopped(); !stopped || wait != 15*time.Minute {
		t.Fatalf("after the 10th: stopped=%v wait=%s, want true and 15m0s", stopped, wait)
	}
	if len(r.stops) != 1 || r.stops[0].dur != 15*time.Minute || r.stops[0].strikes != 1 {
		t.Fatalf("stops announced: %+v", r.stops)
	}
	// the 11th, from yet another address, with a RIGHT code and the right password: 429, nothing compared
	rec = r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, good)
	const want = "Too many wrong codes. Code checking is stopped for everyone. Try again in 15 minutes, or use a recovery code.\n"
	if rec.Code != http.StatusTooManyRequests || rec.Body.String() != want {
		t.Fatalf("11th: %d %q\nwant 429 %q", rec.Code, rec.Body.String(), want)
	}
	if n := retryAfter(t, rec); n != 900 {
		t.Errorf("Retry-After %d, want 900", n)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type %q", ct)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("the 429 set a cookie")
	}
	if r.store.replayValue() != replay {
		t.Error("the right code was compared (and used) while code checking was stopped")
	}
	// the 11th did not count: nothing is being checked
	if r.ceilingTally() != 0 {
		t.Errorf("tally %d during the stop, want 0", r.ceilingTally())
	}
}

func (r *sxRig) ceilingTally() int { return r.guard.ceilingAttempts() }

// T-L5. It counts across sources, allowlisted included: the ten add up whichever addresses they come from, and an
// allowlisted source is not in the per-source lock at all.
func TestCeilingCountsAcrossSourcesAllowlistedIncluded(t *testing.T) {
	r := ceilRig(t, sxOpts{allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	r.code()
	// many different addresses, and one of them over and over: the lock never counts an allowlisted source
	same := "192.0.2.77:40000"
	for i := 1; i <= 9; i++ {
		a := same
		if i%2 == 0 {
			a = ceilAllowAddr()
		}
		if rec := r.rightPassWrongCode(a); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	if r.entries() != 0 {
		t.Error("an allowlisted source is in the per-source lock")
	}
	if r.ceilingTally() != 9 {
		t.Fatalf("tally %d after nine attempts from allowlisted sources, want 9", r.ceilingTally())
	}
	if stopped, _ := r.guard.ceilingStopped(); stopped {
		t.Fatal("stopped on the 9th")
	}
	if rec := r.rightPassWrongCode(same); rec.Code != http.StatusUnauthorized {
		t.Fatalf("10th: %d", rec.Code)
	}
	if stopped, _ := r.guard.ceilingStopped(); !stopped || len(r.stops) != 1 {
		t.Fatalf("the 10th from allowlisted sources did not stop code checking (stops %d)", len(r.stops))
	}
	good := r.code()
	if rec := r.postLogin(same, honestAdminUser, honestAdminPass, good); rec.Code != http.StatusTooManyRequests {
		t.Errorf("an allowlisted source with a right code during the stop: %d, want 429", rec.Code)
	}
	if r.entries() != 0 {
		t.Error("the refusal put an allowlisted source in the per-source lock")
	}
}

// T-L7 and "the two numbers move independently". A wrong password counts in the per-source lock and not in the
// ceiling; a right password with a wrong code counts in both; a right code with a wrong password is T-N1b.
func TestCeilingCountsOnlyRightPasswordWrongCode(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	a := "203.0.113.9:40000"
	lock := func() int { return r.fails(a) }
	r.code()

	// wrong password, wrong code
	r.postLogin(a, honestAdminUser, "wrong", r.wrongCode())
	// wrong password, right code (T-N1b)
	r.postLogin(a, honestAdminUser, "wrong", r.code())
	r.postLogin(a, honestAdminUser, "wrong", r.wrongCode())
	if lock() != 3 || r.ceilingTally() != 0 {
		t.Fatalf("after three wrong passwords: lock %d, ceiling %d, want 3 and 0", lock(), r.ceilingTally())
	}
	// right password, wrong code: both move
	r.rightPassWrongCode(a)
	if lock() != 4 || r.ceilingTally() != 1 {
		t.Fatalf("after one wrong code: lock %d, ceiling %d, want 4 and 1", lock(), r.ceilingTally())
	}
	// another source: its own lock, the same ceiling
	b := ceilAddr()
	r.rightPassWrongCode(b)
	if r.fails(b) != 1 || lock() != 4 || r.ceilingTally() != 2 {
		t.Fatalf("second source: its lock %d, first lock %d, ceiling %d, want 1, 4, 2", r.fails(b), lock(), r.ceilingTally())
	}
	// a wrong password moves the lock and leaves the ceiling where it is
	r.postLogin(b, honestAdminUser, "wrong", r.wrongCode())
	if r.fails(b) != 2 || r.ceilingTally() != 2 {
		t.Fatalf("a wrong password: lock %d, ceiling %d, want 2 and 2", r.fails(b), r.ceilingTally())
	}

	// T-L7: ten wrong passwords, each from a new address: no stop
	r2 := ceilRig(t, sxOpts{})
	good := r2.code()
	for i := 0; i < 10; i++ {
		if rec := r2.postLogin(ceilAddr(), honestAdminUser, "wrong", r2.wrongCode()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d", i, rec.Code)
		}
	}
	if stopped, _ := r2.guard.ceilingStopped(); stopped || r2.ceilingTally() != 0 || len(r2.stops) != 0 {
		t.Fatalf("ten wrong passwords moved the ceiling: stopped=%v tally=%d stops=%d", stopped, r2.ceilingTally(), len(r2.stops))
	}
	if rec := r2.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, good); rec.Code != http.StatusNoContent {
		t.Errorf("a full login after ten wrong passwords: %d", rec.Code)
	}
}

// T-L6. While it is stopped a login with a code is 429 and a recovery code still succeeds. Both in one test.
func TestCeilingStoppedCodeLoginIs429AndARecoveryCodeStillWorks(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	good := r.code()
	r.fireCeiling(ceilAddr)

	// every login with six digits is 429: right, wrong, wrong password
	for name, c := range map[string][3]string{
		"right code":     {honestAdminUser, honestAdminPass, good},
		"wrong code":     {honestAdminUser, honestAdminPass, r.wrongCode()},
		"wrong password": {honestAdminUser, "wrong", good},
	} {
		if rec := r.postLogin(ceilAddr(), c[0], c[1], c[2]); rec.Code != http.StatusTooManyRequests {
			t.Errorf("%s during the stop: %d, want 429", name, rec.Code)
		}
	}
	// a recovery code with a wrong password is refused and is NOT used up
	rec := r.postLogin(ceilAddr(), honestAdminUser, "wrong", ceilRecoveryCode)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Fatalf("recovery code, wrong password: %d %q", rec.Code, rec.Body.String())
	}
	if r.store.recoveryRemaining() != 1 {
		t.Fatal("a wrong password burned the recovery code")
	}
	// a wrong recovery code is a plain 401, not a 429 and not a success
	if rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, "BBBB-1111-2222-3333"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong recovery code: %d", rec.Code)
	}
	// the right one, with the right password: in
	rec = r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, ceilRecoveryCode)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("recovery code during the stop: %d %q, want 204", rec.Code, rec.Body.String())
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("%d cookies", len(cs))
	}
	if rr := r.do(sxWithCookie(sxReq(http.MethodGet, "/api/anything", loopback, nil), cs[0])); rr.Code != http.StatusOK {
		t.Errorf("the session of the recovery login: %d", rr.Code)
	}
	if r.store.recoveryRemaining() != 0 {
		t.Error("the recovery code was not used up")
	}
	// single use
	if rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, ceilRecoveryCode); rec.Code != http.StatusUnauthorized {
		t.Errorf("the recovery code a second time: %d, want 401", rec.Code)
	}
	// none of that moved the ceiling or announced a second stop, and code checking is still stopped
	if r.ceilingTally() != 0 || len(r.stops) != 1 {
		t.Errorf("tally %d, stops %d; recovery attempts must not count or restart the stop", r.ceilingTally(), len(r.stops))
	}
	if rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, good); rec.Code != http.StatusTooManyRequests {
		t.Errorf("code login after the recovery login: %d, want 429 (still stopped)", rec.Code)
	}
	// and the stop ends by itself
	r.clock.advance(15*time.Minute + time.Second)
	if rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Errorf("a right code after the stop ended: %d", rec.Code)
	}
}

// The step sequence as observed: 15 min, 1 h, 4 h, 24 h, 24 h, 24 h. Under a steady attack, each stop beginning the
// moment the last one ends, it stays at 24 h.
func TestCeilingStepSequence(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	want := []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour, 24 * time.Hour, 24 * time.Hour}
	var seen []time.Duration
	var retry []int
	for i := range want {
		good := r.code()
		res := r.fireCeiling(ceilAddr)
		rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, good)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("stop %d: the right code got %d", i+1, rec.Code)
		}
		seen = append(seen, res.dur)
		retry = append(retry, retryAfter(t, rec))
		// the attacker starts again the second the stop is over
		r.clock.advance(res.dur)
		if stopped, _ := r.guard.ceilingStopped(); stopped {
			t.Fatalf("stop %d: still stopped at its end", i+1)
		}
	}
	t.Logf("observed stop lengths: %v (Retry-After seconds: %v)", seen, retry)
	for i := range want {
		if seen[i] != want[i] || retry[i] != int(want[i]/time.Second) {
			t.Errorf("stop %d: %s, Retry-After %d, want %s", i+1, seen[i], retry[i], want[i])
		}
	}
	if got := r.ceil().Strikes; got != len(authCeilingSteps) {
		t.Errorf("strikes %d, want %d (it stays at the last step, never past it)", got, len(authCeilingSteps))
	}
}

// boundaryStep: prior stops in a row (each begun at once after the last one ended), then a new stop begins `offset`
// after the end of the last one. It returns the step of the new stop.
func boundaryStep(t *testing.T, prior int, offset time.Duration) (int, time.Duration) {
	t.Helper()
	r := ceilRig(t, sxOpts{})
	var res ceilingResult
	for i := 0; i < prior; i++ {
		res = r.fireCeiling(ceilAddr)
		r.clock.advance(res.dur)
	}
	end := time.Unix(r.ceil().StoppedUntil, 0)
	if !r.clock.now().Equal(end) {
		t.Fatalf("setup: clock %s, last stop ended %s", r.clock.now(), end)
	}
	r.clock.advance(offset)
	res = r.fireCeiling(ceilAddr)
	return res.strikes, res.dur
}

// The repeat boundary, both sides, to the second: a stop that begins BEFORE 24 h after the end of the previous one is
// a repeat; one that begins at or after that instant is not.
func TestCeilingRepeatBoundary(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		name   string
		prior  int
		offset time.Duration
		step   int
		dur    time.Duration
	}{
		{"after one 15 min stop, 0 s after its end", 1, 0, 2, time.Hour},
		{"after one 15 min stop, 24 h less 1 s", 1, day - time.Second, 2, time.Hour},
		{"after one 15 min stop, exactly 24 h", 1, day, 1, 15 * time.Minute},
		{"after one 15 min stop, 24 h and 1 s", 1, day + time.Second, 1, 15 * time.Minute},
		{"after the 24 h stop, 24 h less 1 s: still 24 h", 4, day - time.Second, 4, day},
		{"after the 24 h stop, exactly 24 h: starts over", 4, day, 1, 15 * time.Minute},
		{"after the 24 h stop, 24 h and 1 s: starts over", 4, day + time.Second, 1, 15 * time.Minute},
		{"after two stops, 23 h (T-L8)", 2, 23 * time.Hour, 3, 4 * time.Hour},
	} {
		step, dur := boundaryStep(t, c.prior, c.offset)
		if step != c.step || dur != c.dur {
			t.Errorf("%s: step %d (%s), want step %d (%s)", c.name, step, dur, c.step, c.dur)
		}
	}
}

// T-L8 as the table words it: a stop ends; 10 more attempts 23 h later; and again 23 h after that stop ends. The
// steps keep rising to 24 h and do not restart at 15 minutes.
func TestCeilingTL8TwentyThreeHoursAfterEachEnd(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	want := []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour, 24 * time.Hour}
	for i, w := range want {
		res := r.fireCeiling(ceilAddr)
		if res.dur != w {
			t.Fatalf("stop %d: %s, want %s", i+1, res.dur, w)
		}
		r.clock.advance(res.dur + 23*time.Hour)
	}
}

// T-L9. Nine attempts, then nothing for longer than the fail window, then one: the old ones left the window.
func TestCeilingOldAttemptsLeaveTheWindow(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	r.code()
	for i := 0; i < 9; i++ {
		r.rightPassWrongCode(ceilAddr())
	}
	r.clock.advance(15*time.Minute + time.Second)
	if rec := r.rightPassWrongCode(ceilAddr()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("%d", rec.Code)
	}
	if stopped, _ := r.guard.ceilingStopped(); stopped || len(r.stops) != 0 {
		t.Fatal("the old attempts still counted")
	}
	if r.ceilingTally() != 1 {
		t.Errorf("tally %d, want 1", r.ceilingTally())
	}
}

// A restart must not reset the ceiling: a stop in force stays in force, the step it reached is remembered, and the
// tally of a stop that has not happened yet is kept too.
func TestCeilingSurvivesARestart(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	good := r.code()
	first := r.fireCeiling(ceilAddr)
	before := r.ceil()

	r.restart() // a new process: the guard reads auth-throttle.json again
	if after := r.ceil(); after.StoppedUntil != before.StoppedUntil || after.Strikes != before.Strikes {
		t.Fatalf("the ceiling after a restart: %+v, before %+v", after, before)
	}
	rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, good)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a right code right after a restart: %d, want 429: the restart reset the ceiling", rec.Code)
	}
	if n := retryAfter(t, rec); n != 900 {
		t.Errorf("Retry-After %d after the restart, want 900", n)
	}
	// a recovery code still works after the restart, too
	if rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, ceilRecoveryCode); rec.Code != http.StatusNoContent {
		t.Errorf("recovery code after the restart: %d", rec.Code)
	}

	// the step is remembered: the next stop, begun at once after the end, is step 2 although the process is new
	r.clock.advance(first.dur)
	r.restart()
	if res := r.fireCeiling(ceilAddr); res.strikes != 2 || res.dur != time.Hour {
		t.Fatalf("the stop after a restart: step %d (%s), want step 2 (1h0m0s)", res.strikes, res.dur)
	}

	// and so is a tally on its way: five attempts, a restart, five more
	r2 := ceilRig(t, sxOpts{})
	r2.code()
	for i := 0; i < 5; i++ {
		r2.rightPassWrongCode(ceilAddr())
	}
	r2.restart()
	if r2.ceilingTally() != 5 {
		t.Fatalf("tally after a restart: %d, want 5", r2.ceilingTally())
	}
	for i := 0; i < 4; i++ {
		r2.rightPassWrongCode(ceilAddr())
	}
	if stopped, _ := r2.guard.ceilingStopped(); stopped {
		t.Fatal("stopped on the 9th")
	}
	r2.rightPassWrongCode(ceilAddr())
	if stopped, _ := r2.guard.ceilingStopped(); !stopped {
		t.Fatal("no stop on the 10th across a restart")
	}

	// on disk: the same file as the lock, 0600, one new optional field
	fi, err := os.Stat(filepath.Join(r.dir, authThrottleFileName))
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("state file: %v, %v", fi, err)
	}
	if entries, _ := os.ReadDir(r.dir); len(entries) > 2 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("more files in the state directory than lock, TOTP state and the directory's own: %v", names)
	}
}

// The file format stays what it was: version 1, the same fields; the ceiling is one additive optional field.
func TestCeilingFileIsAdditive(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	load := func(content string) *authGuard {
		dir := t.TempDir()
		if content != "" {
			if err := os.WriteFile(filepath.Join(dir, authThrottleFileName), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		g := newAuthGuard(cfg, dir)
		g.now = func() time.Time { return now }
		if err := g.load(); err != nil {
			t.Fatalf("load: %v", err)
		}
		return g
	}
	hash := "0123456789abcdef"

	// 1. a file of the release before: no ceiling, the lock entry is read as ever
	old := `{"version":1,"sources":{"203.0.113.5|` + hash + `":{"fails":[` + strconv.FormatInt(now.Unix()-10, 10) + `],"last_fail":` + strconv.FormatInt(now.Unix()-10, 10) + `,"strikes":0,"last_lock":0,"locked_until":0}}}`
	g := load(old)
	if g.failureCount("203.0.113.5|"+hash) != 1 {
		t.Error("the lock entry of an old file was not read")
	}
	if stopped, _ := g.ceilingStopped(); stopped || g.ceiling.Strikes != 0 || g.ceiling.StoppedUntil != 0 {
		t.Errorf("an old file gave a ceiling: %+v", g.ceiling)
	}

	// 2. a panel that never used the ceiling writes the file it always wrote: no "ceiling" key
	g.mu.Lock()
	data, err := g.fileBytesLocked()
	g.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ceiling") {
		t.Errorf("an unused ceiling is in the file: %s", data)
	}

	// 3. with a stop in it, the file carries the field, and a reader that has never heard of it still reads the rest
	g.ceilingAlert = func(ceilingResult, time.Duration) {}
	for i := 0; i < authCeilingAttempts; i++ {
		g.ceilingFail()
	}
	g.mu.Lock()
	data, err = g.fileBytesLocked()
	g.mu.Unlock()
	if err != nil || !strings.Contains(string(data), `"ceiling":{`) || !strings.Contains(string(data), `"version":1`) {
		t.Fatalf("file with a stop: %s, %v", data, err)
	}
	var legacy struct {
		Version int                       `json:"version"`
		Sources map[string]*throttleEntry `json:"sources"`
	}
	if err := json.Unmarshal(data, &legacy); err != nil || legacy.Version != 1 || len(legacy.Sources) != 1 {
		t.Errorf("a reader without the field: %+v, %v", legacy, err)
	}

	// 4. values that cannot be true are cut back, not believed
	until := func(secs int64) string { return strconv.FormatInt(now.Unix()+secs, 10) }
	g = load(`{"version":1,"sources":{},"ceiling":{"strikes":2,"stopped_until":` + until(30*24*3600) + `}}`)
	if _, wait := g.ceilingStopped(); wait != 24*time.Hour {
		t.Errorf("a stop a month long was kept: %s, want it cut to 24h", wait)
	}
	g = load(`{"version":1,"sources":{},"ceiling":{"strikes":99,"stopped_until":` + until(600) + `}}`)
	if stopped, _ := g.ceilingStopped(); stopped {
		t.Error("a step outside the list was believed")
	}
	g = load(`{"version":1,"sources":{},"ceiling":{"strikes":-1,"stopped_until":-5}}`)
	if stopped, _ := g.ceilingStopped(); stopped {
		t.Error("negative values were believed")
	}
	many := make([]string, 30)
	for i := range many {
		many[i] = strconv.FormatInt(now.Unix()-int64(i), 10)
	}
	g = load(`{"version":1,"sources":{},"ceiling":{"attempts":[` + strings.Join(many, ",") + `,` + until(100) + `]}}`)
	if n := g.ceilingAttempts(); n != authCeilingAttempts-1 {
		t.Errorf("30 stored attempts gave a tally of %d, want %d at most (the file cannot make a stop by itself)", n, authCeilingAttempts-1)
	}
	// a missing file is a first start
	if g = load(""); g.ceiling.StoppedUntil != 0 {
		t.Error("first start")
	}
}

// Rule 1 still holds, with the ceiling next to it: a correct Basic request on a password-only path clears no lock
// entry and neither advances nor resets the ceiling; a wrong one counts in the lock and not in the ceiling.
func TestCeilingRule1BasicSuccessMovesNothing(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	a := remoteNet
	r.code()
	for i := 0; i < 3; i++ {
		r.rightPassWrongCode(a)
	}
	if r.fails(a) != 3 || r.ceilingTally() != 3 {
		t.Fatalf("setup: lock %d, ceiling %d", r.fails(a), r.ceilingTally())
	}
	snap := r.ceil()
	same := func(when string) {
		t.Helper()
		if got := r.ceil(); got.Strikes != snap.Strikes || got.StoppedUntil != snap.StoppedUntil || fmt.Sprint(got.Attempts) != fmt.Sprint(snap.Attempts) {
			t.Fatalf("%s: the ceiling moved: %+v, was %+v", when, got, snap)
		}
	}
	for _, path := range []string{"/metrics", "/api/sync/last/try", "/api/sync/last/successful", "/api/sync/last/applied"} {
		if rec := r.do(sxBasic(sxReq(http.MethodGet, path, a, nil))); rec.Code != http.StatusOK {
			t.Fatalf("right Basic on %s: %d", path, rec.Code)
		}
		if r.fails(a) != 3 {
			t.Fatalf("right Basic on %s cleared the lock entry: %d, want 3", path, r.fails(a))
		}
		same("right Basic on " + path)
	}
	// a wrong Basic: the lock counts it, the ceiling does not (the password was wrong)
	bad := sxReq(http.MethodGet, "/metrics", a, nil)
	bad.SetBasicAuth(honestAdminUser, "wrong")
	if rec := r.do(bad); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong Basic: %d", rec.Code)
	}
	if r.fails(a) != 4 {
		t.Errorf("lock %d after a wrong Basic, want 4", r.fails(a))
	}
	same("wrong Basic")

	// a full login clears the lock entry of its pair and leaves the ceiling alone: the tally is of all sources and
	// ages out with the window; one good login does not erase what someone else did
	r.clock.advance(time.Second)
	if rec := r.postLogin(a, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Fatalf("full login: %d", rec.Code)
	}
	if r.fails(a) != 0 {
		t.Errorf("a full login left lock %d, want 0", r.fails(a))
	}
	if r.ceilingTally() != 3 {
		t.Errorf("a full login changed the ceiling tally to %d, want 3", r.ceilingTally())
	}

	// while it is stopped, a correct Basic on a password-only path changes nothing either, and still answers 200 (the
	// metrics path stays on the password)
	for i := 0; i < 7; i++ {
		r.rightPassWrongCode(ceilAddr())
	}
	if stopped, _ := r.guard.ceilingStopped(); !stopped {
		t.Fatal("setup: not stopped")
	}
	snap = r.ceil()
	if rec := r.do(sxBasic(sxReq(http.MethodGet, "/metrics", ceilAddr(), nil))); rec.Code != http.StatusOK {
		t.Errorf("metrics with Basic during a stop: %d, want 200", rec.Code)
	}
	same("right Basic during a stop")
	if stopped, _ := r.guard.ceilingStopped(); !stopped {
		t.Error("a correct Basic request lifted the stop")
	}
}

// One Telegram line per stop, through the real sender, as plain text; not one per blocked attempt.
func TestCeilingStopIsOneTelegramLinePerStop(t *testing.T) {
	m := startTgMock(t)
	useTelegram(t, m)
	r := ceilRig(t, sxOpts{})
	r.guard.ceilingAlert = sendCeilingAlert // the real one
	good := r.code()

	r.fireCeiling2()
	for i := 0; i < 20; i++ { // blocked attempts: 429, and no more lines
		if rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, good); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("blocked attempt %d: %d", i, rec.Code)
		}
	}
	waitTexts := func(n int) []string {
		deadline := time.Now().Add(5 * time.Second)
		for len(m.texts()) < n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond) // a second line that should not be there would arrive about now
		return m.texts()
	}
	texts := waitTexts(1)
	if len(texts) != 1 {
		t.Fatalf("%d Telegram lines after one stop and 20 blocked attempts, want 1", len(texts))
	}
	txt := texts[0]
	if strings.Contains(txt, "\n") || !strings.Contains(txt, "Code checking is stopped for 15m0s") || !strings.Contains(txt, "step 1 of 4") ||
		!strings.Contains(txt, "A recovery code still works") {
		t.Errorf("text = %q", txt)
	}
	for _, bad := range []string{honestAdminUser, honestAdminPass, testBotToken, "000000", good} {
		if strings.Contains(txt, bad) {
			t.Errorf("the line holds %q", bad)
		}
	}
	m.mu.Lock()
	for _, b := range m.bodies {
		if _, ok := b["parse_mode"]; ok {
			t.Error("the line was sent with a parse_mode: it must be plain text")
		}
	}
	m.mu.Unlock()

	// the next stop is the next line
	r.clock.advance(15*time.Minute + time.Second)
	r.fireCeiling2()
	if got := waitTexts(2); len(got) != 2 || !strings.Contains(got[1], "step 2 of 4") {
		t.Errorf("after the second stop: %q", got)
	}
}

// fireCeiling2 is fireCeiling that does not look at r.stops (the real sender is in place).
func (r *sxRig) fireCeiling2() {
	r.t.Helper()
	for i := 0; i < authCeilingAttempts; i++ {
		if rec := r.rightPassWrongCode(ceilAddr()); rec.Code != http.StatusUnauthorized {
			r.t.Fatalf("attempt %d: %d", i+1, rec.Code)
		}
	}
	if stopped, _ := r.guard.ceilingStopped(); !stopped {
		r.t.Fatal("not stopped")
	}
}

// The text is plain: no markup characters of Telegram's formats.
func TestCeilingAlertTextIsPlain(t *testing.T) {
	txt := ceilingAlertText(ceilingResult{stopped: true, dur: 4 * time.Hour, strikes: 3}, 15*time.Minute)
	if strings.ContainsAny(txt, "*_`[]<>\\") || strings.Contains(txt, "\n") {
		t.Errorf("markup or a line break in %q", txt)
	}
	if !strings.Contains(txt, "4h0m0s") || !strings.Contains(txt, "step 3 of 4") {
		t.Errorf("%q", txt)
	}
}

// A guard without credentials to check (guard == nil, as some tests build the chain) has no ceiling and must not
// panic; and a mode-basic panel never reaches any of this (TestBasicModeStillServesWithNoSessionNoCookieNoTOTP).
func TestCeilingNilGuardIsHarmless(t *testing.T) {
	r := ceilRig(t, sxOpts{})
	r.guard = nil
	r.build()
	for i := 0; i < 12; i++ {
		r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, r.wrongCode())
	}
}
