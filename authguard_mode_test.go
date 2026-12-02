package main

// QA F1 of the v0.3.0 release: the documented way back, "--admin.auth-mode=basic and a restart", must work for the
// operator who is locked out. A lock earned by wrong codes at the session-totp login used to be keyed exactly like
// a lock earned by wrong HTTP Basic passwords, so the restart in mode basic met the same lock and answered 429.
// Decision: Option B, the key is mode specific (authguard.go: lockKeyIn, sessionKeySpace). These tests restart
// on the SAME state directory, the way QA did, and keep the brute-force protection of mode basic in view.

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

const modeLockedSrc = "198.51.100.77:51234"

// lockBySessionLogin makes five wrong-code logins (right password) from src and checks the sixth is refused 429.
func lockBySessionLogin(t *testing.T, r *sxRig, src string) {
	t.Helper()
	r.code() // move the clock past the replay floor
	for i := 0; i < 5; i++ {
		if rec := r.postLogin(src, honestAdminUser, honestAdminPass, r.wrongCode()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d, want 401", i+1, rec.Code)
		}
	}
	rec := r.postLogin(src, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("the session-totp login of the locked source: %d Retry-After=%q, want 429 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// restartInBasic is a new process on the same state directory with only the mode changed: a new guard that loads
// the file, and the chain of mode basic.
func restartInBasic(t *testing.T, r *sxRig, allow []netip.Prefix) (http.Handler, *authGuard) {
	t.Helper()
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute, allow: allow}
	g := newAuthGuard(cfg, r.dir)
	g.now = r.clock.now
	g.alert = func(time.Duration, []string) {}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("panel")) })
	h, err := buildPanelAuthChain(false, app, sessionAuthConfig{username: honestAdminUser, password: honestAdminPass, guard: g, cfg: cfg, base: "/"})
	if err != nil {
		t.Fatal(err)
	}
	return h, g
}

func basicGet(h http.Handler, remote, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/users/list", nil)
	req.RemoteAddr = remote
	req.SetBasicAuth(user, pass)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// THE REGRESSION TEST OF F1. Against b7eeff7 the Basic request of the locked source answers 429.
func TestBasicFallbackRecoversAnOperatorLockedAtTheTOTPLogin(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	lockBySessionLogin(t, r, modeLockedSrc)

	h, _ := restartInBasic(t, r, nil)
	rec := basicGet(h, modeLockedSrc, honestAdminUser, honestAdminPass)
	if rec.Code != http.StatusOK || rec.Body.String() != "panel" {
		t.Fatalf("mode basic after the restart, correct Basic from the locked source: %d %q (Retry-After %q), want 200 and the panel",
			rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"))
	}

	// and the way forward again: the lock earned in session-totp still holds in session-totp, after a restart
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	g := newAuthGuard(cfg, r.dir)
	g.now = r.clock.now
	g.alert = func(time.Duration, []string) {}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	r.guard = g
	r.build()
	if rec := r.postLogin(modeLockedSrc, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusTooManyRequests {
		t.Errorf("session-totp after a restart: %d, the lock earned there must still hold", rec.Code)
	}
}

// The lock of mode basic is untouched: wrong Basic passwords from one source lock that source, the answer is 429 with
// Retry-After, a correct password does not get through while the lock holds, and the lock survives a restart in basic.
func TestBasicModeWrongPasswordsStillLockAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("panel")) })
	build := func() http.Handler {
		g := newAuthGuard(cfg, dir)
		g.now = clock.now
		g.alert = func(time.Duration, []string) {}
		if err := g.load(); err != nil {
			t.Fatal(err)
		}
		return buildAuthChain(app, honestAdminUser, honestAdminPass, g, cfg, "/ping")
	}
	h := build()
	for i := 0; i < 5; i++ {
		if rec := basicGet(h, modeLockedSrc, honestAdminUser, "wrong-"+strconv.Itoa(i)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d, want 401", i+1, rec.Code)
		}
	}
	for name, h := range map[string]http.Handler{"same process": h, "after a restart": build()} {
		rec := basicGet(h, modeLockedSrc, honestAdminUser, honestAdminPass)
		ra, _ := strconv.Atoi(rec.Header().Get("Retry-After"))
		if rec.Code != http.StatusTooManyRequests || ra <= 0 {
			t.Errorf("%s: correct password from the locked source: %d Retry-After=%q, want 429 with a positive Retry-After", name, rec.Code, rec.Header().Get("Retry-After"))
		}
		if rec := basicGet(h, "198.51.100.78:1", honestAdminUser, honestAdminPass); rec.Code != http.StatusOK {
			t.Errorf("%s: another source: %d, want 200", name, rec.Code)
		}
	}
}

// The other direction: wrong Basic passwords in mode basic do not turn into a session-totp lock, and wrong codes do not
// make Basic locks. The two paths count apart; each still locks by itself (the two tests above).
func TestTheTwoLoginPathsKeepTheirLocksApart(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	if a, b := r.guard.lockKey("198.51.100.1", honestAdminUser), lockKey("198.51.100.1", honestAdminUser); a == b {
		t.Fatal("the session-totp key and the mode basic key are the same string")
	}
	g := newAuthGuard(authConfig{maxFailures: 5, window: time.Minute}, t.TempDir())
	if a, b := g.lockKey("198.51.100.1", honestAdminUser), lockKey("198.51.100.1", honestAdminUser); a != b {
		t.Fatalf("mode basic's key changed: %q vs %q (locks written by an earlier version would stop holding)", a, b)
	}
	if !validSourceKey(r.guard.lockKey("198.51.100.1", honestAdminUser)) {
		t.Error("the session-totp key is not a valid key for load()")
	}
}

// Recovery route two: a source inside --admin.allow-cidr is never locked and never counted, on a state that locks it.
func TestAllowListedSourceGetsInOnALockedState(t *testing.T) {
	for _, origin := range []string{"wrong codes (session-totp)", "wrong Basic passwords (basic)"} {
		t.Run(origin, func(t *testing.T) {
			r := newSxRig(t, sxOpts{allowHTTP: true})
			src := modeLockedSrc
			if strings.Contains(origin, "codes") {
				lockBySessionLogin(t, r, src)
			} else {
				cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
				r.guard = newAuthGuard(cfg, r.dir)
				r.guard.now = r.clock.now
				r.guard.alert = func(time.Duration, []string) {}
				h := buildAuthChain(http.NotFoundHandler(), honestAdminUser, honestAdminPass, r.guard, cfg, "/ping")
				for i := 0; i < 5; i++ {
					basicGet(h, src, honestAdminUser, "wrong")
				}
				if rec := basicGet(h, src, honestAdminUser, honestAdminPass); rec.Code != http.StatusTooManyRequests {
					t.Fatalf("not locked before the restart: %d", rec.Code)
				}
			}
			allow := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
			// restart in basic, the lock is on disk; the allow-list now names the source
			h, g := restartInBasic(t, r, allow)
			for i := 0; i < 8; i++ { // eight wrong passwords from an allow-listed source: never counted, never locked
				if rec := basicGet(h, src, honestAdminUser, "wrong"); rec.Code != http.StatusUnauthorized {
					t.Fatalf("wrong password %d from the allow-listed source: %d, want 401 (not 429)", i+1, rec.Code)
				}
			}
			if rec := basicGet(h, src, honestAdminUser, honestAdminPass); rec.Code != http.StatusOK {
				t.Fatalf("correct password from the allow-listed source: %d, want 200", rec.Code)
			}
			if n := g.failureCount(lockKey(sxHost(src), honestAdminUser)); n != 0 {
				t.Errorf("allow-listed failures were counted: %d", n)
			}
			// a source outside the list is 403 before anything else (the list is a list, not an exemption)
			if rec := basicGet(h, "203.0.113.5:1", honestAdminUser, honestAdminPass); rec.Code != http.StatusForbidden {
				t.Errorf("source outside the allow-list: %d, want 403", rec.Code)
			}
		})
	}
}

// The refusal of a session setting in mode basic is the second trap on the way back. It must name the settings that
// are still set, say that the mode change alone is not enough, and say what is true of the lock.
func TestBasicRefusalIsOneActionableParagraph(t *testing.T) {
	err := validateAdminAuthMode(adminAuthModeBasic, "u", "p", false, time.Hour, adminSessionMaxDefault, true)
	if err == nil {
		t.Fatal("basic with session settings changed was accepted")
	}
	msg := err.Error()
	for _, want := range []string{
		"--admin.session-idle (OVPN_ADMIN_SESSION_IDLE)", "--admin.allow-insecure-http (OVPN_ADMIN_ALLOW_INSECURE_HTTP)",
		"not enough", "remove", "does not carry over", "Retry-After", "--admin.allow-cidr", "--admin.auth-mode=session-totp",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "OVPN_ADMIN_SESSION_MAX") || strings.Contains(msg, "--admin.session-max") {
		t.Errorf("the refusal names a setting that is not set: %s", msg)
	}
	if strings.Contains(msg, "\n") {
		t.Errorf("not one paragraph: %q", msg)
	}
}
