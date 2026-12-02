package main

// Auditor residual 2: the lock key spaces of the two login modes are not disjoint.
//
// Before: basic mode keyed a lock "<src>|<16 hex of sha256(user)>" and session-totp keyed it "<src>|<16 hex of
// sha256("session-totp\x00" + user)>": the same shape in one file, with nothing in the key saying which mode it came
// from. The user name in basic mode is whatever the client claims in the Authorization header, so an attacker could
// choose a Basic user name that hashes to the key of ANOTHER account's session lock (the name "session-totp\x00alice"
// is the preimage of the session key of "alice"), and the other way round. A lock earned in one mode then denied a login
// in the other for an account the attacker does not own. Not reachable while only one mode is live, which was an
// assumption and not a design.
//
// The fix gives the two domains different SHAPES, so that they are disjoint by construction and not by a hash that an
// attacker is free to aim at: a session-totp key is "<src>|session-totp|<16 hex>" (a tag, and the hash of the bare user
// name), a basic key is exactly what v0.2.1 wrote, "<src>|<16 hex>", with no second "|". Nothing about the user name can
// make one into the other.
//
// The tests in this file use only what the code had before (lockKey, lockKeyIn, the rigs, the chains), so they can be
// run against the old commit and must go red there; the ones that name new API are in authguard_keyformat_test.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const keyspaceSrc = "198.51.100.90:40000"

// craftedBasicName is the HTTP Basic user name that is the preimage of the session-totp key of user.
func craftedBasicName(user string) string { return sessionKeySpace + "\x00" + user }

// reloadSessionGuard is a new process in mode session-totp on the rig's state directory.
func reloadSessionGuard(t *testing.T, r *sxRig) {
	t.Helper()
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	g := newAuthGuard(cfg, r.dir)
	g.now = r.clock.now
	g.alert = func(time.Duration, []string) {}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	r.guard = g
	r.build()
}

// THE REGRESSION TEST (attack, basic -> session). The attacker earns a lock in mode basic under a user name of its own
// choosing, and the lock must not deny the session-totp login of the real account from the same source.
func TestBasicLockWithACraftedUserNameDoesNotDenyTheSessionLogin(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	src := keyspaceSrc

	h, _ := restartInBasic(t, r, nil) // mode basic on the shared state directory
	crafted := craftedBasicName(honestAdminUser)
	for i := 0; i < 5; i++ {
		if rec := basicGet(h, src, crafted, "wrong-"+strconv.Itoa(i)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong Basic password %d: %d, want 401", i+1, rec.Code)
		}
	}
	// the lock was earned in mode basic, and it holds there, for the name the attacker claimed
	if rec := basicGet(h, src, crafted, "wrong"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the crafted Basic name after five failures: %d, want 429 (the attack did not earn its lock)", rec.Code)
	}

	// mode session-totp on the same file: the real account, from the same source, with everything right
	reloadSessionGuard(t, r)
	rec := r.postLogin(src, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a right session-totp login after a lock earned in basic under a crafted name: %d %q Retry-After=%q, want 204",
			rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"))
	}
}

// THE REGRESSION TEST (attack, session -> basic). The attacker types a user name at the session-totp login that equals
// the key of a basic account whose name happens to carry the tag; the basic account is not denied afterwards.
func TestSessionLockWithAnAttackerChosenUserNameDoesNotDenyTheBasicLogin(t *testing.T) {
	const basicAdmin = "session-totp\x00ops" // a basic-mode account name that is the preimage of session user "ops"
	r := newSxRig(t, sxOpts{allowHTTP: true})
	src := keyspaceSrc
	r.code() // move the clock past the replay floor
	for i := 0; i < 5; i++ {
		if rec := r.postLogin(src, "ops", "wrong-"+strconv.Itoa(i), r.wrongCode()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong session login %d: %d, want 401", i+1, rec.Code)
		}
	}
	if rec := r.postLogin(src, "ops", "wrong", r.wrongCode()); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the session login of \"ops\" after five failures: %d, want 429 (the lock was not earned)", rec.Code)
	}

	// restart in mode basic, the basic account is the one whose name carries the tag
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	g := newAuthGuard(cfg, r.dir)
	g.now = r.clock.now
	g.alert = func(time.Duration, []string) {}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("panel")) })
	h := buildAuthChain(app, basicAdmin, honestAdminPass, g, cfg, "/ping")
	if rec := basicGet(h, src, basicAdmin, honestAdminPass); rec.Code != http.StatusOK {
		t.Fatalf("the basic account after a session lock earned under another mode's name: %d, want 200", rec.Code)
	}
}

// THE LEGITIMATE DIRECTION, both ways. Each mode still locks its own account, from the key it always used, and the
// other mode's lock sits in the same file without touching it.
func TestEachModeStillLocksItsOwnAccountAndKeepsTheOthersLockInTheFile(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	src := keyspaceSrc
	lockBySessionLogin(t, r, src) // session-totp lock for the real account, 429 proven inside

	h, _ := restartInBasic(t, r, nil)
	// basic mode is not locked by it (the way back, QA F1) ...
	if rec := basicGet(h, "198.51.100.91:1", honestAdminUser, "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong Basic password from another source: %d, want 401", rec.Code)
	}
	if rec := basicGet(h, src, honestAdminUser, honestAdminPass); rec.Code != http.StatusOK {
		t.Fatalf("correct Basic from the source that holds a session lock: %d, want 200", rec.Code)
	}
	// ... and basic locks its own account
	for i := 0; i < 5; i++ {
		basicGet(h, "198.51.100.92:1", honestAdminUser, "wrong-"+strconv.Itoa(i))
	}
	if rec := basicGet(h, "198.51.100.92:1", honestAdminUser, honestAdminPass); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("basic did not lock its own account: %d, want 429", rec.Code)
	}
	// the file basic mode just wrote still carries the session lock: back in session-totp it holds
	reloadSessionGuard(t, r)
	if rec := r.postLogin(src, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusTooManyRequests {
		t.Errorf("the session lock after a round trip through basic mode: %d, want 429", rec.Code)
	}
	if rec := r.postLogin("198.51.100.92:1", honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Errorf("the basic lock of another source denied the session login: %d, want 204", rec.Code)
	}
}

// v0.2.1 wrote "<address>|<16 hex of sha256(user name)>" and nothing else. Such a lock, written by hand here with no
// help from this program's own key function, must still hold in mode basic after this change.
func TestALockWrittenByV021StillHolds(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	sum := sha256.Sum256([]byte(honestAdminUser))
	key := "198.51.100.93|" + hex.EncodeToString(sum[:8])
	until := clock.now().Add(10 * time.Minute).Unix()
	file := map[string]any{"version": 1, "sources": map[string]any{
		key: map[string]any{"last_fail": until - 900, "strikes": 1, "last_lock": until - 900, "locked_until": until},
	}}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, authThrottleFileName), data, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	g := newAuthGuard(cfg, dir)
	g.now = clock.now
	g.alert = func(time.Duration, []string) {}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("panel")) })
	h := buildAuthChain(app, honestAdminUser, honestAdminPass, g, cfg, "/ping")
	rec := basicGet(h, "198.51.100.93:5555", honestAdminUser, honestAdminPass)
	ra, _ := strconv.Atoi(rec.Header().Get("Retry-After"))
	if rec.Code != http.StatusTooManyRequests || ra <= 0 || ra > 600 {
		t.Fatalf("a v0.2.1 basic lock after the change: %d Retry-After=%q, want 429 with at most 600 s left", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := basicGet(h, "198.51.100.94:5555", honestAdminUser, honestAdminPass); rec.Code != http.StatusOK {
		t.Errorf("another source: %d, want 200", rec.Code)
	}
}

// What becomes of the session-space entries that an unreleased v0.3.0 build wrote ("<src>|<16 hex of sha256(
// "session-totp\x00" + user)>"): they are the SAME SHAPE as a basic entry, nothing in them says otherwise, so they load
// as basic entries. They match no real basic account, and the session login no longer looks them up: it is not denied by
// one. A session lock earned by such a build is forgotten once at the upgrade; nothing is released that v0.2.1 held.
func TestAnOldSessionSpaceEntryIsReadAsBasicAndDoesNotDenyTheSessionLogin(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	src := keyspaceSrc
	sum := sha256.Sum256([]byte(craftedBasicName(honestAdminUser))) // the old session key of the real account
	key := sxHost(src) + "|" + hex.EncodeToString(sum[:8])
	until := r.clock.now().Add(10 * time.Minute).Unix()
	file := map[string]any{"version": 1, "sources": map[string]any{
		key: map[string]any{"last_fail": until - 900, "strikes": 1, "last_lock": until - 900, "locked_until": until},
	}}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, authThrottleFileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	reloadSessionGuard(t, r)
	if rec := r.postLogin(src, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Fatalf("an old-format entry denied the session login: %d, want 204 (it must be read as a basic entry, not as a session lock)", rec.Code)
	}
}
