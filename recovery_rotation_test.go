package main

// Auditor residual 1: a recovery login must not outlive a factor rotation.
//
// A recovery code is spent at COMPARE time (totpStore.consumeRecovery), before any session exists, and a rotation
// writes the new enrollment first and ends the sessions that exist at that instant second. A recovery login that spent
// an old-generation code, lost the race to a rotation, and only then created its session was therefore never seen by
// the rotation's revoke, and the generation check after create() exempted it (`!f.recovery`). Result: a usable bearer
// for a second factor that no longer exists.
//
// The fix carries the enrollment the code was spent against (secondFactorResult.enr) to the check after create(), and
// applies it to BOTH proof kinds: the six-digit code (the enrollment verify compared it with) and the recovery code (the
// enrollment consumeRecoveryFor spent it in). The comparison and the check use one identity, so a legitimate recovery
// login that nothing rotated is not touched.
//
// Everything here uses only what the code had before the change (the rig, the handlers, store.enroll), so it can be run
// against the old commit and must go red there.

import (
	"net/http"
	"testing"
	"time"
)

// rotateAtSessionCreate arms the session table so that the first create() finds the second factor replaced: the
// rotation lands after the proof was spent and before the session exists, the order that matters. It returns a pointer
// to whether the hook fired and the new secret and codes of the replacement.
func rotateAtSessionCreate(t *testing.T, r *enRig) (fired *bool, newSecret []byte, newCodes []string) {
	t.Helper()
	other, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	codes, hashes, err := newRecoveryCodes(totpRecoveryCount)
	if err != nil {
		t.Fatal(err)
	}
	f := false
	realNow := r.sessions.now
	r.sessions.now = func() time.Time { // create() reads the clock: the rotation commits right there
		if !f {
			f = true
			if err := r.store.enroll(other, hashes, r.clock.now()); err != nil {
				t.Error(err)
			}
		}
		return realNow()
	}
	return &f, other, codes
}

// THE REGRESSION TEST. Against f255dd1 the recovery login answers 204 with a cookie, and the cookie is a live session.
func TestRecoveryLoginIsRefusedWhenTheSecondFactorIsReplacedBeforeTheSessionExists(t *testing.T) {
	r := newEnRig(t, true)
	old := r.codes[0]
	fired, _, _ := rotateAtSessionCreate(t, r)

	rec := r.login(loopback, honestAdminUser, honestAdminPass, old)
	if !*fired {
		t.Fatal("the hook did not fire: the login made no session")
	}
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Fatalf("an old-generation recovery login that raced a rotation: %d %q, want 401 %q", rec.Code, rec.Body.String(), adminLoginFailedBody)
	}
	if cs := rec.Result().Cookies(); len(cs) != 0 {
		t.Fatalf("a cookie was set for a second factor that no longer exists: %v", cs)
	}
	if n := r.sessions.count(); n != 0 {
		t.Fatalf("%d sessions left behind: a usable bearer outlived the rotation", n)
	}
	// and nothing is reachable with it, whatever a client might have kept
	if len(r.reached) != 0 {
		t.Fatalf("the application was reached: %v", r.reached)
	}
	if len(r.notices) != 0 {
		t.Errorf("a recovery login that was refused sent the owner a Telegram line as if it had succeeded: %q", r.notices)
	}
}

// the same property for the six-digit code stays (the existing guard), so both proof kinds are held to one rule
func TestSixDigitLoginIsRefusedWhenTheSecondFactorIsReplacedBeforeTheSessionExists(t *testing.T) {
	r := newEnRig(t, true)
	code := r.code()
	fired, _, _ := rotateAtSessionCreate(t, r)
	rec := r.login(loopback, honestAdminUser, honestAdminPass, code)
	if !*fired || rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 || r.sessions.count() != 0 {
		t.Fatalf("fired=%v code=%d cookies=%d sessions=%d, want a refused login with nothing left behind",
			*fired, rec.Code, len(rec.Result().Cookies()), r.sessions.count())
	}
}

// THE OTHER DIRECTION. The check must not turn a recovery login into a race against itself: when nothing rotated, a
// current-generation recovery code logs in and the session works; after a real rotation the NEW generation's code logs
// in the same way, and the old generation's does not.
func TestCurrentGenerationRecoveryLoginStillWorks(t *testing.T) {
	r := newEnRig(t, true)

	// nothing rotates between the spend and the session: the hook-free path, through the same create()
	rec := r.login(loopback, honestAdminUser, honestAdminPass, r.codes[1])
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a current-generation recovery code: %d %q, want 204", rec.Code, rec.Body.String())
	}
	c := cookieOf(t, rec)
	if rr := r.get("/api/users/list", loopback, c); rr.Code != http.StatusOK {
		t.Fatalf("the session of that login: %d, want 200", rr.Code)
	}
	if len(r.notices) != 1 {
		t.Errorf("notices after one recovery login: %q", r.notices)
	}

	// a real rotation (the HTTP flow: store.enroll, then every other session ends)
	session := r.logIn()
	oldCodes := r.codes
	ans, newSecret := parseBegin(t, r.reenrollBegin(session, honestAdminPass, r.code()))
	newCodes := parseCodes(t, r.confirm(session, ans.Ticket, r.proof(newSecret)))
	if rr := r.get("/api/users/list", loopback, c); !sessionRequired(rr) {
		t.Fatalf("the earlier recovery session after the rotation: %d, want 401 session required", rr.Code)
	}
	r.secret, r.codes = newSecret, newCodes

	if rec := r.login(loopback, honestAdminUser, honestAdminPass, oldCodes[2]); rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Errorf("an old-generation recovery code after the rotation: %d, cookies %d, want 401 and none", rec.Code, len(rec.Result().Cookies()))
	}
	rec = r.login(loopback, honestAdminUser, honestAdminPass, newCodes[0])
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a new-generation recovery code after the rotation: %d %q, want 204", rec.Code, rec.Body.String())
	}
	if rr := r.get("/api/users/list", loopback, cookieOf(t, rec)); rr.Code != http.StatusOK {
		t.Errorf("the session of the new-generation recovery login: %d, want 200", rr.Code)
	}
}
