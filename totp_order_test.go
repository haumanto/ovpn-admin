package main

// The order of the second factor's state machine (Auditor F-M2, F-M3).
//
// F-M2: a six-digit code is COMPARED before the password is known and SPENT only after it is right. A wrong password
// must not burn a good code; the replay rule (a matched step is spent once) must stay exactly as strict.
//
// F-M3: a ticket of a begun enrollment is bound to the enrollment generation it was issued against. A later rotation
// makes every earlier ticket stale, and a login that matched a replaced secret is refused before a session exists.
//
// Every test of the two defects that runs through the HTTP handlers uses only what the code had before this change
// (the rig, the handlers, totpCheck), so it can be run against the old commit and must go red there.

import (
	"net/http"
	"sync"
	"testing"
	"time"
)

// ---- F-M2: a wrong password does not spend a good code ----

func TestWrongPasswordDoesNotSpendAGoodCode(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	before := r.store.replayValue()

	// a valid code with the wrong password: refused ...
	if rec := r.login(loopback, honestAdminUser, "not-the-password", code); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong password with a good code: %d, want 401", rec.Code)
	}
	// ... and the code is NOT spent: the replay value did not move
	if got := r.store.replayValue(); got != before {
		t.Fatalf("a rejected password moved the replay value from %d to %d: the good code was burned", before, got)
	}
	// the same code, now with the right password, logs in
	rec := r.login(loopback, honestAdminUser, honestAdminPass, code)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("the same code with the right password: %d %q, want 204 (the wrong password burned it)", rec.Code, rec.Body.String())
	}
	if got := r.store.replayValue(); got <= before {
		t.Errorf("a successful login did not spend the code: replay value %d, was %d", got, before)
	}
}

// the rule that survives: one code, one login
func TestAGoodCodeLogsInOnceAndOnlyOnce(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusNoContent {
		t.Fatalf("first use: %d %q", rec.Code, rec.Body.String())
	}
	spent := r.store.replayValue()
	// the same code again, right password: refused (replayed), from the same and from another address
	for _, remote := range []string{loopback, "198.51.100.20:1"} {
		if rec := r.login(remote, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
			t.Errorf("second use of one code from %s: %d, want 401", remote, rec.Code)
		}
	}
	// a code of an EARLIER step is refused too: the high-water mark, not just "this exact code"
	older := totpCode(r.secret, totpStepOf(r.clock.now())-1, totpDigits)
	if rec := r.login("198.51.100.21:1", honestAdminUser, honestAdminPass, older); rec.Code != http.StatusUnauthorized {
		t.Errorf("a code of an earlier step after a later one was spent: %d, want 401", rec.Code)
	}
	if got := r.store.replayValue(); got != spent {
		t.Errorf("refused logins moved the replay value from %d to %d", spent, got)
	}
}

// both directions in one place: wrong password keeps the code, right password spends it, nothing spends it twice
func TestCodeLifecycleBothDirections(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	step := totpStepOf(r.clock.now())
	for i := 0; i < 3; i++ { // a bad password never spends it, however often
		if rec := r.login(loopback, honestAdminUser, "wrong", code); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password #%d: %d", i, rec.Code)
		}
	}
	if r.store.replayValue() >= step {
		t.Fatalf("replay value %d already covers step %d after rejected passwords", r.store.replayValue(), step)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusNoContent {
		t.Fatalf("right password, same code: %d", rec.Code)
	}
	if r.store.replayValue() != step {
		t.Fatalf("replay value %d after the login, want the step of the code, %d", r.store.replayValue(), step)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
		t.Fatalf("right password, code a second time: %d, want 401", rec.Code)
	}
}

// a re-enrollment begin is the same rule: its code is a second factor
func TestReenrollmentBeginWrongPasswordDoesNotSpendAGoodCode(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()
	code := r.code()
	before := r.store.replayValue()
	if rec := r.reenrollBegin(c, "not-the-password", code); rec.Code != http.StatusUnauthorized {
		t.Fatalf("re-enrollment with a wrong password: %d, want 401", rec.Code)
	}
	if got := r.store.replayValue(); got != before {
		t.Fatalf("a rejected password moved the replay value from %d to %d", before, got)
	}
	if rec := r.reenrollBegin(c, honestAdminPass, code); rec.Code != http.StatusOK {
		t.Fatalf("the same code with the right password: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.reenrollBegin(c, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
		t.Errorf("the same code a second time: %d, want 401 (replayed)", rec.Code)
	}
}

// verify compares and changes nothing; commit spends once
func TestVerifyChangesNothingAndCommitSpendsOnce(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	now := r.clock.now()
	before := r.store.replayValue()

	a, b := r.store.verify(code, now), r.store.verify(code, now)
	if !a.OK || !b.OK {
		t.Fatalf("verify: %v %v, want both OK (nothing is spent by comparing)", a.Reason, b.Reason)
	}
	if got := r.store.replayValue(); got != before {
		t.Fatalf("verify moved the replay value from %d to %d", before, got)
	}
	if ra := r.store.commit(a); !ra.OK {
		t.Fatalf("first commit: %s", ra.Reason)
	}
	if rb := r.store.commit(b); rb.OK || rb.Reason != totpReasonReplayed {
		t.Fatalf("second commit of the same code: OK=%v reason=%q, want refused as replayed", rb.OK, rb.Reason)
	}
	// a result that did not match is never spent
	if bad := r.store.commit(r.store.verify(r.wrongCode(), now)); bad.OK {
		t.Fatal("a wrong code was committed")
	}
}

// two requests that matched one code at the same moment: exactly one gets in
func TestConcurrentLoginsWithOneCodeHaveExactlyOneWinner(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	const n = 6
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rec := r.login("198.51.100."+string(rune('1'+i))+":1", honestAdminUser, honestAdminPass, code)
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		}(i)
	}
	close(start)
	wg.Wait()
	if codes[http.StatusNoContent] != 1 {
		t.Fatalf("%v: want exactly one 204 for one code", codes)
	}
	if r.sessions.count() != 1 {
		t.Errorf("%d sessions, want 1", r.sessions.count())
	}
}

// ---- F-M3: a stale ticket does not survive a rotation ----

// begin re-enrollment twice from one session (tickets A and B); B completes; A must now be refused, and must not
// replace B's enrollment. A fresh ticket after that still works.
func TestStaleReenrollmentTicketIsRefusedAfterALaterRotation(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()
	a, secretA := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	b, secretB := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))

	// the later one completes
	parseCodes(t, r.confirm(c, b.Ticket, r.proof(secretB)))
	r.secret = secretB
	if d := tsReadState(t, r.dir); string(d.secret) != string(secretB) {
		t.Fatal("the rotation of ticket B is not on disk")
	}

	// the earlier ticket is refused and changes nothing
	if rec := r.confirm(c, a.Ticket, r.proof(secretA)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale ticket A after B committed: %d %q, want 401", rec.Code, rec.Body.String())
	}
	if d := tsReadState(t, r.dir); string(d.secret) != string(secretB) {
		t.Fatal("the stale ticket replaced the enrollment of the later rotation")
	}
	r.clock.advance(time.Minute)
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, totpCode(secretA, totpStepOf(r.clock.now()), totpDigits)); rec.Code != http.StatusUnauthorized {
		t.Errorf("a code of the stale ticket's secret logs in: %d", rec.Code)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Errorf("a code of the current secret: %d, want 204", rec.Code)
	}

	// the legitimate current ticket still works
	cur, secretC := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	if codes := parseCodes(t, r.confirm(c, cur.Ticket, r.proof(secretC))); len(codes) != totpRecoveryCount {
		t.Fatalf("the current ticket gave %d recovery codes", len(codes))
	}
	if d := tsReadState(t, r.dir); string(d.secret) != string(secretC) {
		t.Fatal("the current ticket did not rotate the secret")
	}
}

// a rotation that happens by any other way (here: straight at the store) also makes an outstanding ticket stale: the
// ticket is bound to a generation, not only to its own existence
func TestTicketOfAReplacedGenerationIsRefused(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()
	a, secretA := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))

	other, _ := newTOTPSecret()
	_, hashes, _ := newRecoveryCodes(totpRecoveryCount)
	if err := r.store.enroll(other, hashes, r.clock.now()); err != nil {
		t.Fatal(err)
	}
	if rec := r.confirm(c, a.Ticket, r.proof(secretA)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("ticket of an older generation: %d %q, want 401", rec.Code, rec.Body.String())
	}
	if d := tsReadState(t, r.dir); string(d.secret) != string(other) {
		t.Fatal("the stale ticket overwrote the newer enrollment")
	}
}

// one committed rotation ends every other outstanding ticket
func TestCommittingARotationInvalidatesTheOtherTickets(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()
	_, _ = parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	b, secretB := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	_, _ = parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	if n := r.sa.tickets.count(); n != 3 {
		t.Fatalf("%d tickets outstanding before the commit, want 3", n)
	}
	parseCodes(t, r.confirm(c, b.Ticket, r.proof(secretB)))
	if n := r.sa.tickets.count(); n != 0 {
		t.Fatalf("%d tickets still outstanding after a rotation committed, want 0", n)
	}
}

// the ticket is revalidated against a fresh clock at the moment of the commit, not the clock of the request's start
func TestConfirmRevalidatesTheTicketAgainstAFreshClock(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()
	a, secretA := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	proof := r.proof(secretA)

	// the first reading of the clock (the start of the request) is inside the ticket's life, every later one is past it
	var mu sync.Mutex
	calls := 0
	real := r.sa.now
	r.sa.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return real()
		}
		return real().Add(totpTicketLifetime + time.Minute)
	}
	if rec := r.confirm(c, a.Ticket, proof); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a ticket that expired while the proof was being checked: %d %q, want 401", rec.Code, rec.Body.String())
	}
	if d := tsReadState(t, r.dir); string(d.secret) == string(secretA) {
		t.Fatal("an expired ticket was committed")
	}
}

// a login that matched a secret which was replaced before the code was spent is refused: the old secret's replay rule
// reports the refusal, it no longer reports success with a logged error
func TestCodeOfAReplacedEnrollmentIsRefusedNotAccepted(t *testing.T) {
	r := newEnRig(t, true)
	enr := r.store.cur.Load()
	code := r.code()
	now := r.clock.now()

	other, _ := newTOTPSecret()
	_, hashes, _ := newRecoveryCodes(totpRecoveryCount)
	if err := r.store.enroll(other, hashes, now); err != nil {
		t.Fatal(err)
	}
	res := totpCheck(enr.secret, code, now, enr.replay) // the login that was in flight on the old enrollment
	if res.OK {
		t.Fatalf("a code of a replaced enrollment was accepted (persist error: %v)", res.PersistErr)
	}
	if got := enr.replay.value(); got > totpStepOf(now) {
		t.Errorf("the refused code still moved the old replay value to %d", got)
	}
}

// the same through the store: verified before the rotation, committed after it
func TestCommitAfterARotationIsRefusedAsStale(t *testing.T) {
	r2 := newEnRig(t, true)
	code2 := r2.code()
	v := r2.store.verify(code2, r2.clock.now())
	if !v.OK {
		t.Fatalf("verify: %s", v.Reason)
	}
	other2, _ := newTOTPSecret()
	_, hashes2, _ := newRecoveryCodes(totpRecoveryCount)
	if err := r2.store.enroll(other2, hashes2, r2.clock.now()); err != nil {
		t.Fatal(err)
	}
	if got := r2.store.commit(v); got.OK || got.Reason != totpReasonStale {
		t.Fatalf("commit after a rotation: OK=%v reason=%q, want refused as stale", got.OK, got.Reason)
	}
}

// the rotation lands between the spend of the code and the creation of the session: no session is left behind
func TestLoginIsRefusedWhenTheSecondFactorIsReplacedBeforeTheSessionExists(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	other, _ := newTOTPSecret()
	_, hashes, _ := newRecoveryCodes(totpRecoveryCount)

	fired := false
	realNow := r.sessions.now
	r.sessions.now = func() time.Time { // create() reads the clock: the rotation happens right there
		if !fired {
			fired = true
			if err := r.store.enroll(other, hashes, r.clock.now()); err != nil {
				t.Error(err)
			}
		}
		return realNow()
	}
	rec := r.login(loopback, honestAdminUser, honestAdminPass, code)
	if !fired {
		t.Fatal("the hook did not fire: the login made no session")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login that raced a rotation: %d %q, want 401", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a cookie was set")
	}
	if n := r.sessions.count(); n != 0 {
		t.Errorf("%d sessions left behind", n)
	}
}
