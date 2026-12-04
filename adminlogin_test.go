package main

// Step 5b of the v0.3.0 TOTP work: the session (D2), the login (D3), the path list (D4) and the transport rule
// (D9). Every test drives the assembled chain over HTTP with a fake clock and asserts on the status, the body, the
// cookie and the lock counter.
//
// Rows of SPEC.md and what this file does with them:
//
//	T-N1   right password, wrong code      DONE: 401, the same body as a wrong password, no cookie, lock +1, no WWW-Authenticate.
//	                                       DONE, step 6 (D8): "ceiling counter +1" (ceiling_test.go). DONE, step 8 (D10): the audit
//	                                       line auth.totp.fail, with the way it failed (adminaudit_test.go: TestD10TOTPFailLineSaysWhichFailure).
//	T-N1b  wrong password, right code      DONE: 401, same body, lock +1. DONE, step 6: "ceiling unchanged" (ceiling_test.go). DONE, step 8:
//	                                       the audit line auth.session.login.fail (adminaudit_test.go: TestD10LoginFailLine).
//	T-N4   automation still works          DONE through the real sync handlers: both archives with token and Basic, 200, a gzip
//	                                       body, sync.export recorded as "ok" twice. No code was asked for.
//	T-N4b  last/successful with Basic      DONE (and last/try, and HEAD).
//	T-N4c  metrics with Basic              DONE.
//	T-N4d  /ping with nothing              DONE, from a non-loopback peer over plain HTTP too.
//	T-N4e  right token wrong Basic, wrong token, plain HTTP from a non-loopback peer
//	                                       DONE: 401, 403, 426, each compared with the answer of the chain of mode basic.
//	T-N4f  POST api/user/create, Basic, no session
//	                                       DONE, all four parts: 401, no WWW-Authenticate, the handler not reached, lock unchanged.
//	T-N4g  users/list, config/show, audit/admin with Basic
//	                                       DONE: 401 each and no key material in the body.
//	T-X1..T-X7 transport                   DONE (TestTransport...). The start-up line is tested as the text adminTransportLine
//	                                       returns; that main() logs it is not exercised (main() is not run by a test).
//	T-C1   idle, total, logout, restart    DONE. T-C2: DONE with the real userCreateHandler. T-C3: DONE.
//	T-G1..T-G3                             DONE in step 2 (whoami_test.go); here a login makes the actor session:<user> reach the app.
//
//	Also DONE here, beyond the card's list: the escape hatch (mode basic serves with no session, no cookie and no code,
//	and its lock still clears on a good login), the ninth session drops the oldest, replay of a cookie after Log out,
//	cookie attributes, the 256-bit value and its hash, a Basic header is ignored on a session-only path.
//
//	Also DONE, step 8 (D10), adminaudit_test.go: every audit action name of the login (auth.session.login.ok, auth.session.login.fail,
//	auth.totp.fail, auth.session.logout, the transport refusal line) and T-N2 at the endpoint's audit detail ("replayed").
//
//	NOT DONE, by ID, and why:
//	  T-N3b (clock hint on the page): the hint line of D6 is tested (TestLoginClockHint); the page is step 9.
//	  T-L1..T-L9, the ceiling: DONE in step 6, ceiling_test.go. (T-L1..T-L3 also hold for the one counter here: TestLockCounterIsOneAndOnlyAFullLoginClearsIt.)
//	  T-B*, T-R*: step 7. Step 6 added only the bare hook the ceiling needs to be tested (a code that is not six digits is offered to consumeRecovery).
//	  T-M2: 5a (adminmode_test.go).

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sxKeyMaterial = "-----BEGIN PRIVATE KEY----- sx-key-material"

type sxRig struct {
	t        *testing.T
	clock    *fakeClock
	dir      string
	secret   []byte
	store    *totpStore
	guard    *authGuard
	sessions *adminSessions
	handler  http.Handler
	opts     sxOpts
	app      http.Handler
	reached  []string        // "METHOD path" of every request that got through to the application
	who      []string        // the who-is-this value each of them carried
	stops    []ceilingResult // every ceiling stop the guard announced (the Telegram line of D8), oldest first
	said     []string        // every Telegram line the gate asked for (D10), oldest first
}

type sxOpts struct {
	base       string
	trustProxy bool
	allowHTTP  bool
	allow      []netip.Prefix
	app        http.Handler // default: a stub that records the request and answers with key material
	idle, max  time.Duration
}

func newSxRig(t *testing.T, o sxOpts) *sxRig {
	t.Helper()
	setFlag(t, &adminSessionMode, true)
	if o.base == "" {
		o.base = "/"
	}
	if o.idle == 0 {
		o.idle = adminSessionIdleDefault
	}
	if o.max == 0 {
		o.max = adminSessionMaxDefault
	}
	r := &sxRig{t: t, opts: o, dir: t.TempDir()}
	r.clock = &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	r.app = o.app
	if r.app == nil {
		r.app = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.reached = append(r.reached, req.Method+" "+req.URL.Path)
			who := "none"
			if wh, ok := authWhoFrom(req); ok {
				who = string(wh.Kind) + ":" + wh.User
			}
			r.who = append(r.who, who)
			_, _ = w.Write([]byte(sxKeyMaterial))
		})
	}
	secret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	r.secret = secret
	store, _, err := openTOTPStore(r.dir, r.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.enroll(secret, tsHashes("AAAA-1111-2222-3333"), r.clock.now()); err != nil {
		t.Fatal(err)
	}
	r.store = store
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute, allow: o.allow, trustProxy: o.trustProxy}
	r.guard = newAuthGuard(cfg, r.dir)
	r.guard.now = r.clock.now
	r.guard.alert = func(time.Duration, []string) {}
	r.guard.ceilingAlert = func(res ceilingResult, _ time.Duration) { r.stops = append(r.stops, res) }
	r.build()
	return r
}

// build makes the chain (again, for a restart) from the rig's current store, guard and a fresh session table.
func (r *sxRig) build() {
	r.t.Helper()
	r.sessions = newAdminSessions(r.opts.idle, r.opts.max, r.clock.now)
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute, allow: r.opts.allow, trustProxy: r.opts.trustProxy}
	h, err := buildSessionAuthChain(r.app, sessionAuthConfig{
		username: honestAdminUser, password: honestAdminPass, guard: r.guard, cfg: cfg,
		base: r.opts.base, metricsPath: "/metrics", sessions: r.sessions, totp: r.store,
		allowInsecureHTTP: r.opts.allowHTTP, now: r.clock.now,
		notify: func(s string) { r.said = append(r.said, s) },
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.handler = h
}

// restart is a new process: the store is read from the directory again, the session table is new, the lock file is
// read again.
func (r *sxRig) restart() {
	r.t.Helper()
	store, _, err := openTOTPStore(r.dir, r.clock.now())
	if err != nil {
		r.t.Fatal(err)
	}
	r.store = store
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute, allow: r.opts.allow, trustProxy: r.opts.trustProxy}
	r.guard = newAuthGuard(cfg, r.dir)
	r.guard.now = r.clock.now
	r.guard.alert = func(time.Duration, []string) {}
	r.guard.ceilingAlert = func(res ceilingResult, _ time.Duration) { r.stops = append(r.stops, res) }
	if err := r.guard.load(); err != nil {
		r.t.Fatal(err)
	}
	r.build()
}

func (r *sxRig) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	return rec
}

func sxReq(method, target, remote string, form url.Values, hdr ...string) *http.Request {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.RemoteAddr = remote
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	return req
}

func sxBasic(req *http.Request) *http.Request {
	req.SetBasicAuth(honestAdminUser, honestAdminPass)
	return req
}

func sxHost(remote string) string { return strings.Split(remote, ":")[0] }

// code is a code the checker will accept now: the fake clock moves on until the current step is past the replay value
// (the start floor, or the step of the last login).
func (r *sxRig) code() string {
	r.t.Helper()
	for totpStepOf(r.clock.now()) <= r.store.replayValue() {
		r.clock.advance(30 * time.Second)
	}
	return totpCode(r.secret, totpStepOf(r.clock.now()), totpDigits)
}

// codeAt is a code of the step d away from the current one, after the clock has moved on far enough that the step is
// past the replay value: a code the checker accepts when d is -1, 0 or 1, and one it names as drifted when d is 2..10.
func (r *sxRig) codeAt(d int64) string {
	r.t.Helper()
	for totpStepOf(r.clock.now())+d <= r.store.replayValue() {
		r.clock.advance(30 * time.Second)
	}
	return totpCode(r.secret, totpStepOf(r.clock.now())+d, totpDigits)
}

// wrongCode is six digits that are the code of no step within twelve of the current one: refused as plainly wrong,
// never as drifted, never accepted (the secret is random, so a fixed string could be right once in a long while).
func (r *sxRig) wrongCode() string {
	r.t.Helper()
	cur := totpStepOf(r.clock.now())
	for n := 0; n < 1000; n++ {
		cand := "00" + string(rune('0'+n/100%10)) + string(rune('0'+n/10%10)) + string(rune('0'+n%10)) + "1"
		cand = cand[:6]
		clash := false
		for d := int64(-12); d <= 12; d++ {
			if totpCode(r.secret, cur+d, totpDigits) == cand {
				clash = true
			}
		}
		if !clash {
			return cand
		}
	}
	r.t.Fatal("no wrong code found")
	return ""
}

func sxLoginForm(user, pass, code string) url.Values {
	return url.Values{"username": {user}, "password": {pass}, "code": {code}}
}

func (r *sxRig) postLogin(remote, user, pass, code string, hdr ...string) *httptest.ResponseRecorder {
	return r.do(sxReq(http.MethodPost, r.opts.base+"api/session/login", remote, sxLoginForm(user, pass, code), hdr...))
}

// logIn is a right login from the loopback peer; it returns the session cookie.
func (r *sxRig) logIn() *http.Cookie {
	r.t.Helper()
	rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusNoContent {
		r.t.Fatalf("login: %d %q", rec.Code, rec.Body.String())
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		r.t.Fatalf("login set %d cookies", len(cs))
	}
	return cs[0]
}

func sxWithCookie(req *http.Request, c *http.Cookie) *http.Request {
	req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	return req
}

func (r *sxRig) fails(remote string) int {
	return r.guard.failureCount(r.guard.lockKey(sxHost(remote), honestAdminUser))
}

func (r *sxRig) entries() int {
	r.guard.mu.Lock()
	defer r.guard.mu.Unlock()
	return len(r.guard.entries)
}

// ---------------------------------------------------------------------------------------------------------------
// the escape hatch

// THE TEST THAT PROTECTS THE OWNER. If session-totp is broken, --admin.auth-mode=basic and a restart is the way back,
// and that mode must serve with no session, no cookie and no code, exactly as before this release.
func TestBasicModeStillServesWithNoSessionNoCookieNoTOTP(t *testing.T) {
	setFlag(t, &adminSessionMode, false)
	if err := validateAdminAuthMode(adminAuthModeBasic, honestAdminUser, honestAdminPass, false, adminSessionIdleDefault, adminSessionMaxDefault, false); err != nil {
		t.Fatalf("basic with the defaults is refused: %v", err)
	}
	reached := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reached++
		who, _ := authWhoFrom(req)
		_, _ = w.Write([]byte("app:" + string(who.Kind)))
	})
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	guard := newAuthGuard(cfg, t.TempDir())
	guard.now = clock.now
	// no session table, no TOTP store, nothing of session-totp: mode basic must not need any of it
	h, err := buildPanelAuthChain(false, app, sessionAuthConfig{
		username: honestAdminUser, password: honestAdminPass, guard: guard, cfg: cfg, base: "/", metricsPath: "/metrics",
	})
	if err != nil {
		t.Fatal(err)
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if len(rec.Result().Cookies()) != 0 || rec.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s %s: mode basic set a cookie: %q", req.Method, req.URL.Path, rec.Header().Values("Set-Cookie"))
		}
		return rec
	}

	// Basic only: every kind of path is served, a state-changing POST too, and from a non-loopback peer over plain HTTP
	for _, c := range []struct{ method, path, remote string }{
		{http.MethodGet, "/api/users/list", loopback},
		{http.MethodGet, "/api/users/list", remoteNet},
		{http.MethodPost, "/api/user/create", remoteNet},
		{http.MethodGet, "/api/audit/admin", remoteNet},
		{http.MethodGet, "/", remoteNet},
		{http.MethodGet, "/metrics", remoteNet},
		{http.MethodGet, "/api/sync/last/successful", loopback},
		{http.MethodPost, "/api/session/login", remoteNet}, // not a path of this mode: it is an unknown path, which the application answers
	} {
		before := reached
		rec := serve(sxBasic(sxReq(c.method, c.path, c.remote, nil)))
		if rec.Code != http.StatusOK || reached != before+1 || !strings.HasPrefix(rec.Body.String(), "app:basic") {
			t.Errorf("mode basic %s %s from %s with Basic only: %d %q (reached %d), want 200 from the application as kind basic", c.method, c.path, c.remote, rec.Code, rec.Body.String(), reached-before)
		}
	}
	// no credentials: the browser challenge, as before
	rec := serve(sxReq(http.MethodGet, "/api/users/list", remoteNet, nil))
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Errorf("mode basic without credentials: %d, WWW-Authenticate %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	// /ping with nothing
	if rec := serve(sxReq(http.MethodGet, "/ping", remoteNet, nil)); rec.Code != http.StatusOK {
		t.Errorf("mode basic /ping: %d", rec.Code)
	}
	// a cookie is not looked at, a code is not asked for
	before := reached
	req := sxBasic(sxReq(http.MethodGet, "/api/users/list", loopback, nil))
	req.AddCookie(&http.Cookie{Name: adminSessionCookieSecure, Value: "not-a-session"})
	if rec := serve(req); rec.Code != http.StatusOK || reached != before+1 {
		t.Errorf("mode basic with a stray session cookie: %d", rec.Code)
	}
	// the lock: a wrong password is counted, a right one clears the count (rule 1 of D8 belongs to session-totp only)
	key := lockKey("198.51.100.20", honestAdminUser)
	for i := 0; i < 2; i++ {
		req := sxReq(http.MethodGet, "/api/users/list", remoteNet, nil)
		req.SetBasicAuth(honestAdminUser, "wrong")
		if rec := serve(req); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", rec.Code)
		}
	}
	if n := guard.failureCount(key); n != 2 {
		t.Errorf("mode basic: %d failures counted, want 2", n)
	}
	serve(sxBasic(sxReq(http.MethodGet, "/api/users/list", remoteNet, nil)))
	if n := guard.failureCount(key); n != 0 {
		t.Errorf("mode basic: a right login left %d failures, it must clear them as before", n)
	}

	// session-totp, asked for without its parts, fails closed instead of building an open chain
	if _, err := buildPanelAuthChain(true, app, sessionAuthConfig{username: honestAdminUser, password: honestAdminPass, guard: guard, cfg: cfg, base: "/"}); err == nil {
		t.Error("session-totp built without a session table and a TOTP store")
	}
	if _, err := buildPanelAuthChain(true, app, sessionAuthConfig{guard: guard, cfg: cfg, base: "/", sessions: newAdminSessions(time.Minute, time.Hour, nil), totp: &totpStore{}}); err == nil {
		t.Error("session-totp built without credentials")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the session

func TestSessionTokenIs256BitsAndOnlyItsHashIsKept(t *testing.T) {
	s := newAdminSessions(time.Minute, time.Hour, nil)
	a, err := s.create("op", "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.create("op", "198.51.100.7")
	if a == b {
		t.Fatal("two sessions got the same value")
	}
	if len(a) != 43 { // 32 bytes, base64 without padding
		t.Errorf("value %q is %d characters, want 43 (256 bits)", a, len(a))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if string(k[:]) == a || strings.Contains(e.user+e.source, a) {
			t.Error("the value itself is kept")
		}
		if k != adminSessionKey(a) && k != adminSessionKey(b) {
			t.Error("the key of a session is not the SHA-256 of its value")
		}
		if e.user != "op" || e.source != "198.51.100.7" || e.created.IsZero() || e.lastUsed.IsZero() {
			t.Errorf("the facts of the session are %+v", e)
		}
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	r := newSxRig(t, sxOpts{base: "/admin/"})
	rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("login: %d %q", rec.Code, rec.Body.String())
	}
	raw := rec.Header().Get("Set-Cookie")
	t.Logf("Set-Cookie as observed: %s", raw)
	parts := strings.Split(raw, "; ")
	if !strings.HasPrefix(parts[0], "__Secure-ovpn-admin-session=") || len(parts[0]) < len("__Secure-ovpn-admin-session=")+43 {
		t.Errorf("name or value: %q", parts[0])
	}
	have := map[string]bool{}
	for _, p := range parts[1:] {
		have[p] = true
	}
	for _, want := range []string{"Path=/admin/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !have[want] {
			t.Errorf("attribute %q missing in %q", want, raw)
		}
	}
	for _, bad := range []string{"Domain", "Max-Age", "Expires"} {
		if strings.Contains(raw, bad) {
			t.Errorf("%s in %q", bad, raw)
		}
	}
	if strings.HasPrefix(raw, "__Host-") {
		t.Error("__Host- forces Path=/ and must not be used")
	}
	if rec.Body.Len() != 0 {
		t.Errorf("the 204 has a body: %q", rec.Body.String())
	}
}

func TestSessionIsServedAndTheApplicationSeesTheSessionActor(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	c := r.logIn()
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodHead} {
		rec := r.do(sxWithCookie(sxReq(m, "/api/user/create", loopback, nil), c))
		if rec.Code != http.StatusOK {
			t.Errorf("%s with a session: %d", m, rec.Code)
		}
	}
	// the UI itself, a path of no handler of the list: also served with the session
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/", loopback, nil), c)); rec.Code != http.StatusOK {
		t.Errorf("/ with a session: %d", rec.Code)
	}
	for _, w := range r.who {
		if w != "session:"+honestAdminUser {
			t.Errorf("the application saw %q, want session:%s", w, honestAdminUser)
		}
	}
	if len(r.who) != 4 {
		t.Errorf("%d requests reached the application, want 4", len(r.who))
	}
	// a Basic header next to a valid session is not read: still the session
	req := sxWithCookie(sxBasic(sxReq(http.MethodGet, "/api/users/list", loopback, nil)), c)
	r.do(req)
	if got := r.who[len(r.who)-1]; got != "session:"+honestAdminUser {
		t.Errorf("with both: %q", got)
	}
}

func TestSessionIdleLimitEndsASessionAndUseExtendsIt(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	c := r.logIn()
	get := func() int { return r.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", loopback, nil), c)).Code }
	r.clock.advance(29 * time.Minute)
	if code := get(); code != http.StatusOK {
		t.Fatalf("after 29 minutes: %d", code)
	}
	r.clock.advance(29 * time.Minute) // 58 minutes after the login but 29 after the last request
	if code := get(); code != http.StatusOK {
		t.Fatalf("29 minutes after a request: %d, the idle limit counts from the last use", code)
	}
	r.clock.advance(30 * time.Minute)
	if code := get(); code != http.StatusUnauthorized {
		t.Fatalf("30 minutes without a request: %d, want 401", code)
	}
	r.clock.advance(time.Second)
	if code := get(); code != http.StatusUnauthorized {
		t.Fatalf("an ended session came back: %d", code)
	}
	if r.sessions.count() != 0 {
		t.Error("the ended session is still in the table")
	}
}

func TestSessionTotalLimitEndsABusySession(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	c := r.logIn()
	get := func() int { return r.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", loopback, nil), c)).Code }
	for i := 1; i <= 35; i++ { // a request every 20 minutes: never idle
		r.clock.advance(20 * time.Minute)
		if code := get(); code != http.StatusOK {
			t.Fatalf("busy session at %d minutes: %d", i*20, code)
		}
	}
	r.clock.advance(19*time.Minute + 59*time.Second) // 11 h 59 min 59 s after the login
	if code := get(); code != http.StatusOK {
		t.Fatalf("one second before the total limit: %d", code)
	}
	r.clock.advance(time.Second) // 12 h
	if code := get(); code != http.StatusUnauthorized {
		t.Fatalf("at the total limit: %d, want 401 although the session was busy", code)
	}
}

func TestSessionLimitsComeFromTheSettings(t *testing.T) {
	r := newSxRig(t, sxOpts{idle: time.Minute, max: 5 * time.Minute})
	c := r.logIn()
	get := func() int { return r.do(sxWithCookie(sxReq(http.MethodGet, "/x", loopback, nil), c)).Code }
	r.clock.advance(50 * time.Second)
	if get() != http.StatusOK {
		t.Fatal("within the idle setting")
	}
	r.clock.advance(60 * time.Second)
	if get() != http.StatusUnauthorized {
		t.Fatal("past the idle setting of one minute")
	}
	c = r.logIn()
	for i := 0; i < 5; i++ {
		r.clock.advance(50 * time.Second)
		if get() != http.StatusOK {
			t.Fatalf("busy, request %d", i)
		}
	}
	r.clock.advance(50 * time.Second)
	if get() != http.StatusUnauthorized {
		t.Fatal("past the total setting of five minutes")
	}
}

func TestSessionNinthLoginDropsTheOldest(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	var cookies []*http.Cookie
	for i := 0; i < 9; i++ {
		cookies = append(cookies, r.logIn())
		if want := min(i+1, adminSessionLimit); r.sessions.count() != want {
			t.Fatalf("after login %d: %d live sessions, want %d", i+1, r.sessions.count(), want)
		}
	}
	get := func(c *http.Cookie) int {
		return r.do(sxWithCookie(sxReq(http.MethodGet, "/x", loopback, nil), c)).Code
	}
	if code := get(cookies[0]); code != http.StatusUnauthorized {
		t.Errorf("the oldest session after a ninth login: %d, want 401", code)
	}
	for i := 1; i < 9; i++ {
		if code := get(cookies[i]); code != http.StatusOK {
			t.Errorf("session %d: %d, want 200", i+1, code)
		}
	}
}

func TestLogoutIsAPostThatEndsTheSessionOnTheServer(t *testing.T) {
	r := newSxRig(t, sxOpts{base: "/admin/"})
	c := r.logIn()
	other := r.logIn()
	target := "/admin/api/session/logout"
	// not a POST: 405, the session stays
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, target, loopback, nil), c)); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET logout: %d", rec.Code)
	}
	// a foreign origin: 403, the session stays
	if rec := r.do(sxWithCookie(sxReq(http.MethodPost, target, loopback, nil, "Origin", "https://evil.example"), c)); rec.Code != http.StatusForbidden {
		t.Errorf("logout from a foreign origin: %d", rec.Code)
	}
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/admin/x", loopback, nil), c)); rec.Code != http.StatusOK {
		t.Fatalf("the session did not survive a refused logout: %d", rec.Code)
	}
	// without a session: 401
	if rec := r.do(sxReq(http.MethodPost, target, loopback, nil)); rec.Code != http.StatusUnauthorized {
		t.Errorf("logout with no session: %d", rec.Code)
	}
	rec := r.do(sxWithCookie(sxReq(http.MethodPost, target, loopback, nil), c))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %q", rec.Code, rec.Body.String())
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 || cs[0].Name != c.Name || cs[0].Value != "" || cs[0].MaxAge >= 0 || cs[0].Path != "/admin/" || !cs[0].Secure || !cs[0].HttpOnly {
		t.Errorf("the clearing cookie is %q", rec.Header().Get("Set-Cookie"))
	}
	// replaying the old cookie: refused, because the server forgot it
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/admin/x", loopback, nil), c)); rec.Code != http.StatusUnauthorized {
		t.Errorf("the cookie of a logged-out session: %d, want 401", rec.Code)
	}
	// another session is not touched
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/admin/x", loopback, nil), other)); rec.Code != http.StatusOK {
		t.Errorf("the other session: %d", rec.Code)
	}
}

func TestRestartEndsEverySession(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	a, b := r.logIn(), r.logIn()
	r.restart()
	for _, c := range []*http.Cookie{a, b} {
		if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", loopback, nil), c)); rec.Code != http.StatusUnauthorized {
			t.Errorf("a cookie of before the restart: %d, want 401", rec.Code)
		}
	}
	// no session secret touched the disk
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if name := e.Name(); name != totpStateFileName && name != authThrottleFileName {
			t.Errorf("an unexpected file in the state directory: %s", name)
		}
	}
	// and a new login works after it
	r.logIn()
}

// ---------------------------------------------------------------------------------------------------------------
// the login (D3)

func TestLoginEveryWrongCombinationIsTheSame(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	type outcome struct {
		code int
		body string
		wwwa string
		ck   int
	}
	run := func(user, pass string, codeOf func() string) outcome {
		rec := r.postLogin(loopback, user, pass, codeOf())
		return outcome{rec.Code, rec.Body.String(), rec.Header().Get("WWW-Authenticate"), len(rec.Result().Cookies())}
	}
	cases := map[string]outcome{
		"T-N1 right password, wrong code":  run(honestAdminUser, honestAdminPass, func() string { r.code(); return r.wrongCode() }),
		"T-N1b wrong password, right code": run(honestAdminUser, "wrong", r.code),
		"wrong user name, right code":      run("intruder", honestAdminPass, r.code),
		"everything wrong":                 run("intruder", "wrong", func() string { r.code(); return r.wrongCode() }),
		"empty fields":                     run("", "", func() string { return "" }),
		"code with five digits":            run(honestAdminUser, honestAdminPass, func() string { return "12345" }),
		"code with letters":                run(honestAdminUser, honestAdminPass, func() string { return "abcdef" }),
	}
	// a replayed code: log in with it, then send it again
	good := r.code()
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, good); rec.Code != http.StatusNoContent {
		t.Fatalf("login: %d", rec.Code)
	}
	cases["replayed code"] = run(honestAdminUser, honestAdminPass, func() string { return good })

	want := adminLoginFailedBody
	for name, o := range cases {
		if o.code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, o.code)
		}
		if o.body != want {
			t.Errorf("%s: body %q, want %q", name, o.body, want)
		}
		if o.wwwa != "" {
			t.Errorf("%s: WWW-Authenticate %q (a browser would offer its password pop-up)", name, o.wwwa)
		}
		if o.ck != 0 {
			t.Errorf("%s: a cookie was set", name)
		}
	}
	t.Logf("the 401 body, byte for byte: %q", want)
}

func TestLoginTheAnswerNamesNoFactor(t *testing.T) {
	for _, s := range []string{adminLoginFailedBody} {
		l := strings.ToLower(s)
		for _, bad := range []string{"password was", "wrong password", "wrong code", "incorrect password", "invalid password", "invalid code", "user name was"} {
			if strings.Contains(l, bad) {
				t.Errorf("the 401 text %q says which factor was wrong (%q)", s, bad)
			}
		}
	}
}

func TestLoginClockHint(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	step := r.codeAt
	// two steps off: refused. The hint of D6 is given only when the user name and the password are right; a wrong
	// password gets the generic text, byte for byte (Auditor residual 4: the hint must not answer before the password is known).
	rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, step(2))
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody+adminClockHintLine {
		t.Errorf("right password, code two steps off: %d %q", rec.Code, rec.Body.String())
	}
	rec = r.postLogin(loopback, honestAdminUser, "wrong", step(2))
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Errorf("wrong password, code two steps off: %d %q, want the generic text with no hint", rec.Code, rec.Body.String())
	}
	// a drifted code is not accepted, and not remembered either
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, step(-2)); rec.Code != http.StatusUnauthorized {
		t.Errorf("code two steps back: %d", rec.Code)
	}
	// eleven steps off: no hint
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, step(11)); rec.Body.String() != adminLoginFailedBody {
		t.Errorf("eleven steps off: %q", rec.Body.String())
	}
	// T-N3: one step either side is accepted
	for _, d := range []int64{-1, 1} {
		code := step(d)
		// the replay value is a step: a code from the future is accepted once, and what came before it is then refused
		if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusNoContent {
			t.Errorf("code %+d steps off: %d", d, rec.Code)
		}
		r.clock.advance(120 * time.Second)
	}
}

func TestLockCounterIsOneAndOnlyAFullLoginClearsIt(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	// T-N1, T-N1b: each wrong login is exactly one attempt, whichever factor was wrong
	rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, "000000") // not secure: 426, nothing counted
	if rec.Code != http.StatusUpgradeRequired || r.fails(remoteNet) != 0 {
		t.Fatalf("setup: %d, %d", rec.Code, r.fails(remoteNet))
	}
	r.opts.allowHTTP = true
	r.build() // a lab panel, so that a non-loopback peer can post; the transport rule has its own tests
	c := func() string { return r.code() }
	r.code()
	if rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, r.wrongCode()); rec.Code != http.StatusUnauthorized || r.fails(remoteNet) != 1 {
		t.Fatalf("T-N1: %d, lock %d, want 401 and 1", rec.Code, r.fails(remoteNet))
	}
	if rec := r.postLogin(remoteNet, honestAdminUser, "wrong", c()); rec.Code != http.StatusUnauthorized || r.fails(remoteNet) != 2 {
		t.Fatalf("T-N1b: %d, lock %d, want 401 and 2", rec.Code, r.fails(remoteNet))
	}
	// T-L1: wrong Basic on a password-only path and wrong codes share the one counter
	req := sxReq(http.MethodGet, "/metrics", remoteNet, nil)
	req.SetBasicAuth(honestAdminUser, "wrong")
	if rec := r.do(req); rec.Code != http.StatusUnauthorized || r.fails(remoteNet) != 3 {
		t.Fatalf("wrong Basic on /metrics: %d, lock %d, want 401 and 3", rec.Code, r.fails(remoteNet))
	}
	// T-L2: a correct Basic request on a password-only path clears nothing
	if rec := r.do(sxBasic(sxReq(http.MethodGet, "/metrics", remoteNet, nil))); rec.Code != http.StatusOK || r.fails(remoteNet) != 3 {
		t.Fatalf("right Basic on /metrics: %d, lock %d, want 200 and 3 (nothing cleared)", rec.Code, r.fails(remoteNet))
	}
	// T-L3: a full login clears it
	if rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, c()); rec.Code != http.StatusNoContent || r.fails(remoteNet) != 0 {
		t.Fatalf("full login: %d, lock %d, want 204 and 0", rec.Code, r.fails(remoteNet))
	}
	// the lock locks: five attempts, then 429 before anything is compared, even for a right password and a right code
	for i := 0; i < 5; i++ {
		r.postLogin(remoteNet, honestAdminUser, "wrong", "000000")
	}
	good := r.code()
	before := r.store.replayValue()
	rec = r.postLogin(remoteNet, honestAdminUser, honestAdminPass, good)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "Too many failed logins") {
		t.Fatalf("sixth attempt: %d, %q", rec.Code, rec.Body.String())
	}
	// 15 minutes, less the time the fake clock moved on while the test fetched a code
	if ra, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || ra < 600 || ra > 900 {
		t.Fatalf("Retry-After %q, want a number of seconds up to 900", rec.Header().Get("Retry-After"))
	}
	if r.store.replayValue() != before {
		t.Error("the code was compared while the pair was locked")
	}
	// the lock ends
	r.clock.advance(15*time.Minute + time.Second)
	if rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Errorf("after the lock: %d", rec.Code)
	}
}

func TestLoginAllowlistedSourceIsNeverCounted(t *testing.T) {
	r := newSxRig(t, sxOpts{allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	for i := 0; i < 8; i++ {
		if rec := r.postLogin(loopback, honestAdminUser, "wrong", "000000"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d, an allowlisted source is never locked", i, rec.Code)
		}
	}
	if r.entries() != 0 {
		t.Error("an allowlisted source was counted")
	}
	r.logIn()
}

func TestLoginUsesTheFormAndNotTheAuthorizationHeaderOrTheURL(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	// right Basic header, nothing in the form: refused
	rec := r.do(sxBasic(sxReq(http.MethodPost, "/api/session/login", loopback, url.Values{})))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("Basic header only: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	// credentials in the query string are not read
	q := url.Values{"username": {honestAdminUser}, "password": {honestAdminPass}, "code": {r.code()}}
	rec = r.do(sxReq(http.MethodPost, "/api/session/login?"+q.Encode(), loopback, url.Values{}))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("credentials in the URL: %d", rec.Code)
	}
	// a GET is not a login
	if rec := r.do(sxReq(http.MethodGet, "/api/session/login", loopback, nil)); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET login: %d", rec.Code)
	}
}

// T-C3: a login POST with a foreign Origin is refused before anything is compared.
func TestLoginForeignOriginIsRefusedBeforeAnythingIsCompared(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	good := r.code()
	rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, good, "Origin", "https://evil.example")
	if rec.Code != http.StatusForbidden || len(rec.Result().Cookies()) != 0 || r.fails(loopback) != 0 {
		t.Errorf("foreign Origin: %d, %d cookies, lock %d", rec.Code, len(rec.Result().Cookies()), r.fails(loopback))
	}
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, good); rec.Code != http.StatusNoContent {
		t.Errorf("the code was used by the refused request: %d", rec.Code)
	}
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, r.code(), "Origin", "http://example.com"); rec.Code != http.StatusNoContent {
		t.Errorf("the same origin: %d", rec.Code)
	}
}

// T-C2, with the real handler: a session does not skip the same-origin check that every state-changing handler makes.
func TestSessionDoesNotSkipTheSameOriginCheckOfTheHandlers(t *testing.T) {
	oAdmin := new(OvpnAdmin)
	r := newSxRig(t, sxOpts{app: http.HandlerFunc(oAdmin.userCreateHandler)})
	c := r.logIn()
	rec := r.do(sxWithCookie(sxReq(http.MethodPost, "/api/user/create", loopback, url.Values{"username": {"mallory"}, "password": {"x"}}, "Origin", "https://evil.example"), c))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "cross-site request refused") {
		t.Errorf("a session with a foreign Origin: %d %q, want 403", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// D4: the path list

// T-N4f is the important negative.
func TestNoSessionPostWithBasicIsRefusedAndCountsNothing(t *testing.T) {
	for _, remote := range []string{loopback, remoteNet} {
		r := newSxRig(t, sxOpts{allowHTTP: true}) // plain HTTP allowed, so that the transport rule is not what answers
		rec := r.do(sxBasic(sxReq(http.MethodPost, "/api/user/create", remote, url.Values{"username": {"mallory"}, "password": {"x"}})))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", remote, rec.Code)
		}
		if h := rec.Header().Get("WWW-Authenticate"); h != "" { // part 2
			t.Errorf("%s: WWW-Authenticate %q", remote, h)
		}
		if len(r.reached) != 0 { // part 3: no user created, the handler never ran
			t.Errorf("%s: the handler was reached: %v", remote, r.reached)
		}
		if r.fails(remote) != 0 || r.entries() != 0 { // part 4
			t.Errorf("%s: the lock counter moved: %d (%d entries)", remote, r.fails(remote), r.entries())
		}
		// a WRONG Basic header on such a path is not compared and not counted either: no password oracle
		bad := sxReq(http.MethodPost, "/api/user/create", remote, url.Values{})
		bad.SetBasicAuth(honestAdminUser, "wrong")
		for i := 0; i < 8; i++ {
			if rec := r.do(bad.Clone(bad.Context())); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("wrong Basic on a session path: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
		}
		if r.entries() != 0 {
			t.Errorf("%s: wrong Basic headers on a session path were counted", remote)
		}
		if body := r.do(sxBasic(sxReq(http.MethodPost, "/api/user/create", remote, nil))).Body.String(); body != adminSessionRequiredBody {
			t.Errorf("body %q", body)
		}
	}
}

func TestNoSessionReadingPathsWithBasicAreRefusedWithNoKeyInTheBody(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	for _, p := range []string{"/api/users/list", "/api/user/config/show?username=alice", "/api/audit/admin", "/api/audit/verify", "/api/selftest",
		"/api/certs/expiry", "/api/user/statistic", "/api/server/settings", "/api/session/logout"} {
		rec := r.do(sxBasic(sxReq(http.MethodGet, p, loopback, nil)))
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("GET %s: %d, WWW-Authenticate %q, want 401 and none", p, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
		if strings.Contains(rec.Body.String(), "PRIVATE KEY") || strings.Contains(rec.Body.String(), sxKeyMaterial) {
			t.Errorf("GET %s: key material in the body", p)
		}
	}
	// step 9 (D14): the panel's own page is no longer the JSON 401 but a 302 to the login page (still with no challenge, no
	// key in the body, and the application not reached); GET api/session is the state, answered by the gate itself.
	for _, p := range []string{"/", "/index.html"} {
		rec := r.do(sxBasic(sxReq(http.MethodGet, p, loopback, nil)))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" || rec.Header().Get("WWW-Authenticate") != "" || rec.Body.Len() != 0 {
			t.Errorf("GET %s: %d Location %q WWW-Authenticate %q body %q, want a bare 302 to /login", p, rec.Code, rec.Header().Get("Location"), rec.Header().Get("WWW-Authenticate"), rec.Body.String())
		}
	}
	if rec := r.do(sxBasic(sxReq(http.MethodGet, "/api/session", loopback, nil))); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Errorf("GET /api/session with Basic: %d %q", rec.Code, rec.Body.String())
	}
	if len(r.reached) != 0 {
		t.Errorf("the application was reached: %v", r.reached)
	}
	if r.entries() != 0 {
		t.Error("the lock counted a request on a session path")
	}
}

// The password-only paths take GET and HEAD and nothing else.
func TestPasswordOnlyAccessIsGetAndHeadOnly(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	for _, p := range []string{"/metrics", "/api/sync/last/try", "/api/sync/last/successful", "/api/sync/last/applied", certsPath, ccdPath} {
		for _, m := range []string{http.MethodGet, http.MethodHead} {
			if rec := r.do(sxBasic(sxReq(m, p, remoteNet, nil))); rec.Code != http.StatusOK {
				t.Errorf("%s %s with Basic: %d, want 200", m, p, rec.Code)
			}
		}
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			// from a secure peer: not compared, not counted, 401 and no challenge
			rec := r.do(sxBasic(sxReq(m, p, loopback, nil)))
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("%s %s with Basic: %d %q, want 401 without a challenge", m, p, rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
			// from a non-loopback peer over plain HTTP the transport rule answers first: 426, nothing compared
			if rec := r.do(sxBasic(sxReq(m, p, remoteNet, nil))); rec.Code != http.StatusUpgradeRequired {
				t.Errorf("%s %s with Basic from a non-loopback peer: %d, want 426", m, p, rec.Code)
			}
		}
	}
	// the list is closed: a path next to it is not on it
	for _, p := range []string{"/metrics/", "/metricsx", "/api/sync/last", "/api/sync/last/try/", "/api/sync/last/successful2", "/api/data/certs", "/ping/x", "//metrics"} {
		if rec := r.do(sxBasic(sxReq(http.MethodGet, p, loopback, nil))); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with Basic: %d, it is not on the list", p, rec.Code)
		}
	}
	if r.entries() != 0 {
		t.Error("a right Basic request created a lock entry")
	}
}

// A wrong Basic header on a password-only path is what it is today: 401 with the challenge, counted.
func TestPasswordOnlyPathWrongBasicIsAsToday(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	for _, withHeader := range []bool{false, true} {
		req := sxReq(http.MethodGet, "/metrics", loopback, nil)
		if withHeader {
			req.SetBasicAuth(honestAdminUser, "wrong")
		}
		rec := r.do(req)
		if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
			t.Errorf("header=%v: %d %q", withHeader, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
	if r.fails(loopback) != 1 {
		t.Errorf("%d failures counted, want 1 (only the attempt that sent credentials)", r.fails(loopback))
	}
}

// T-N4c, T-N4d, and the transport behaviour of the list: it is today's.
func TestPasswordOnlyPathsKeepTodaysTransportBehaviour(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	// T-N4c: metrics with Basic, from a non-loopback peer over plain HTTP (a Prometheus on another host): served, as today
	if rec := r.do(sxBasic(sxReq(http.MethodGet, "/metrics", remoteNet, nil))); rec.Code != http.StatusOK {
		t.Errorf("T-N4c: %d", rec.Code)
	}
	// T-N4d: /ping with nothing
	rec := r.do(sxReq(http.MethodGet, "/ping", remoteNet, nil))
	if rec.Code != http.StatusOK || len(r.reached) == 0 || r.reached[len(r.reached)-1] != "GET /ping" {
		t.Errorf("T-N4d: %d %v", rec.Code, r.reached)
	}
	if rec := r.do(sxReq(http.MethodPost, "/ping", remoteNet, nil)); rec.Code != http.StatusOK {
		t.Errorf("/ping with any method is served as before: %d", rec.Code)
	}
}

// A non-loopback peer without a session over plain HTTP gets 426, and nothing is compared.
func TestNoSessionOverPlainHTTPFromANonLoopbackPeerIs426AndNothingIsCompared(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	for _, p := range []string{"/api/users/list", "/", "/api/user/create", "/api/session/logout"} {
		for _, withBasic := range []string{"wrong", "right", ""} {
			req := sxReq(http.MethodGet, p, remoteNet, nil)
			switch withBasic {
			case "wrong":
				req.SetBasicAuth(honestAdminUser, "wrong")
			case "right":
				req.SetBasicAuth(honestAdminUser, honestAdminPass)
			}
			rec := r.do(req)
			if rec.Code != http.StatusUpgradeRequired || rec.Header().Get("WWW-Authenticate") != "" || len(rec.Result().Cookies()) != 0 {
				t.Errorf("%s (Basic %q): %d, WWW-Authenticate %q", p, withBasic, rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
			if !strings.Contains(rec.Body.String(), "HTTPS") {
				t.Errorf("the 426 does not say what to do: %q", rec.Body.String())
			}
		}
	}
	if r.entries() != 0 || len(r.reached) != 0 {
		t.Errorf("something was compared or served: %d entries, %v", r.entries(), r.reached)
	}
}

// T-N4 through the real sync handlers.
func syncRig(t *testing.T) (*sxRig, *adminAuditLog) {
	t.Helper()
	a := useAdminAudit(t, "")
	oAdmin := syncMaster(t)
	oAdmin.lastSuccessfulSyncTime = "2026-12-01 11:59:00"
	oAdmin.lastAppliedSyncTime = "2026-12-01 11:58:00"
	oAdmin.lastSyncTime = "2026-12-01 12:00:00"
	mux := http.NewServeMux()
	mux.HandleFunc(certsPath, oAdmin.downloadCertsHandler)
	mux.HandleFunc(ccdPath, oAdmin.downloadCcdHandler)
	mux.HandleFunc("/api/sync/last/successful", oAdmin.lastSuccessfulSyncTimeHandler)
	mux.HandleFunc("/api/sync/last/applied", oAdmin.lastAppliedSyncTimeHandler)
	mux.HandleFunc("/api/sync/last/try", oAdmin.lastSyncTimeHandler)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("metrics")) })
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("pong")) })
	return newSxRig(t, sxOpts{app: mux}), a
}

func TestAutomationStillWorksInSessionMode(t *testing.T) {
	r, a := syncRig(t)
	syncGet := func(path, remote string, hdr ...string) *httptest.ResponseRecorder {
		return r.do(sxBasic(sxReq(http.MethodGet, path, remote, nil, hdr...)))
	}
	// T-N4: the slave pulls both archives with the token and Basic; no code was asked for
	for _, p := range []string{certsPath, ccdPath} {
		rec := syncGet(p, loopback, "X-OVPN-Token", syncTestToken)
		b := rec.Body.Bytes()
		if rec.Code != http.StatusOK || len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
			t.Errorf("T-N4 %s: %d, %d bytes, not a gzip archive", p, rec.Code, rec.Body.Len())
		}
	}
	exports := 0
	for _, rec := range parseAuditLines(t, readAuditFile(t, a.path)) {
		if rec.Action == auditActSyncExport && rec.Result == "ok" {
			exports++
			if rec.Actor != "basic-auth:"+honestAdminUser {
				t.Errorf("sync.export actor %q", rec.Actor)
			}
		}
	}
	if exports != 2 {
		t.Errorf("T-N4: %d sync.export records, want 2", exports)
	}
	// T-N4b: the slave's wait loop over loopback, and HEAD
	for _, p := range []string{"/api/sync/last/applied", "/api/sync/last/successful", "/api/sync/last/try"} {
		rec := syncGet(p, loopback)
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "2026-12-01 1") {
			t.Errorf("T-N4b %s: %d %q", p, rec.Code, rec.Body.String())
		}
	}
	for _, p := range []string{"/api/sync/last/applied", "/api/sync/last/successful"} {
		if rec := r.do(sxBasic(sxReq(http.MethodHead, p, loopback, nil))); rec.Code != http.StatusOK {
			t.Errorf("T-N4b HEAD %s: %d", p, rec.Code)
		}
	}
	// T-N4c, T-N4d
	if rec := syncGet("/metrics", loopback); rec.Code != http.StatusOK || rec.Body.String() != "metrics" {
		t.Errorf("T-N4c: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.do(sxReq(http.MethodGet, "/ping", remoteNet, nil)); rec.Code != http.StatusOK || rec.Body.String() != "pong" {
		t.Errorf("T-N4d: %d %q", rec.Code, rec.Body.String())
	}
	if r.entries() != 0 {
		t.Error("automation left lock entries")
	}
}

// T-N4e: each answer is the one of mode basic, which the same requests are sent to as the reference.
func TestSyncRefusalsAreAsTodayInSessionMode(t *testing.T) {
	r, _ := syncRig(t)
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	basicGuard := newAuthGuard(cfg, t.TempDir())
	basicChain := buildAuthChain(r.app, honestAdminUser, honestAdminPass, basicGuard, cfg, "/ping")

	type probe struct {
		name   string
		remote string
		user   string
		pass   string
		token  string
		want   int
	}
	for _, p := range []probe{
		{"right token, wrong Basic", loopback, honestAdminUser, "wrong", syncTestToken, http.StatusUnauthorized},
		{"wrong token, right Basic", loopback, honestAdminUser, honestAdminPass, "wrong-token", http.StatusForbidden},
		{"no token, right Basic", loopback, honestAdminUser, honestAdminPass, "", http.StatusForbidden},
		{"right token, right Basic, plain HTTP, non-loopback peer", remoteNet, honestAdminUser, honestAdminPass, syncTestToken, http.StatusUpgradeRequired},
		{"right token, right Basic, loopback", loopback, honestAdminUser, honestAdminPass, syncTestToken, http.StatusOK},
	} {
		for _, path := range []string{certsPath, ccdPath} {
			mk := func() *http.Request {
				req := sxReq(http.MethodGet, path, p.remote, nil)
				req.SetBasicAuth(p.user, p.pass)
				if p.token != "" {
					req.Header.Set("X-OVPN-Token", p.token)
				}
				return req
			}
			got := r.do(mk())
			ref := httptest.NewRecorder()
			basicChain.ServeHTTP(ref, mk())
			if got.Code != p.want || ref.Code != p.want {
				t.Errorf("%s %s: session mode %d, basic mode %d, want %d", p.name, path, got.Code, ref.Code, p.want)
			}
			if got.Header().Get("WWW-Authenticate") != ref.Header().Get("WWW-Authenticate") {
				t.Errorf("%s %s: WWW-Authenticate %q, mode basic %q", p.name, path, got.Header().Get("WWW-Authenticate"), ref.Header().Get("WWW-Authenticate"))
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// D9: the transport rule

func TestTransportRule(t *testing.T) {
	const proxyIP = "203.0.113.9"
	type c struct {
		name       string
		trustProxy bool
		remote     string
		hdr        []string
		tls        bool
		secure     bool
	}
	for _, tc := range []c{
		{"T-X1 non-loopback peer, no forwarded header", false, remoteNet, nil, false, false},
		{"T-X2 trust-proxy on, X-Forwarded-Proto http", true, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "http"}, false, false},
		{"T-X3 trust-proxy off, the client sends X-Forwarded-Proto https itself", false, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "https"}, false, false},
		{"T-X5 trust-proxy on, loopback peer, X-Forwarded-For, X-Forwarded-Proto http", true, loopback, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "http"}, false, false},
		{"T-X6 trust-proxy on, loopback peer, no forwarded header at all", true, loopback, nil, false, true},
		{"trust-proxy on, X-Forwarded-For and Proto https from the proxy", true, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "https"}, false, true},
		{"trust-proxy on, loopback proxy, https", true, loopback, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "https"}, false, true},
		{"trust-proxy on, X-Forwarded-For but no X-Forwarded-Proto", true, loopback, []string{"X-Forwarded-For", proxyIP}, false, false},
		{"trust-proxy on, the last X-Forwarded-Proto value is https", true, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "http, https"}, false, true},
		{"trust-proxy on, the last X-Forwarded-Proto value is http", true, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "https, http"}, false, false},
		{"trust-proxy on, two header lines, the last is http", true, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "https", "X-Forwarded-Proto", "http"}, false, false},
		{"trust-proxy on, non-loopback peer, no X-Forwarded-For, Proto https", true, remoteNet, []string{"X-Forwarded-Proto", "https"}, false, false},
		{"trust-proxy on, Proto in upper case", true, remoteNet, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "HTTPS"}, false, true},
		{"r.TLS is set", false, remoteNet, nil, true, true},
		// the blind spot of rule 3, written down as the spec names it: a proxy on this host with trust-proxy OFF is a loopback peer
		{"BLIND SPOT: trust-proxy off, loopback peer, the proxy says http", false, loopback, []string{"X-Forwarded-For", proxyIP, "X-Forwarded-Proto", "http"}, false, true},
	} {
		req := sxReq(http.MethodPost, "/api/session/login", tc.remote, nil, tc.hdr...)
		if tc.tls {
			req.TLS = &tls.ConnectionState{}
		}
		if got := requestSecure(req, tc.trustProxy); got != tc.secure {
			t.Errorf("%s: requestSecure = %v, want %v", tc.name, got, tc.secure)
		}

		// and the login says so: 426 with nothing compared, or the login goes on and works
		r := newSxRig(t, sxOpts{trustProxy: tc.trustProxy})
		code := r.code()
		form := sxLoginForm(honestAdminUser, honestAdminPass, code)
		req = sxReq(http.MethodPost, "/api/session/login", tc.remote, form, tc.hdr...)
		if tc.tls {
			req.TLS = &tls.ConnectionState{}
		}
		rec := r.do(req)
		if tc.secure {
			if rec.Code != http.StatusNoContent {
				t.Errorf("%s: login %d %q, want 204", tc.name, rec.Code, rec.Body.String())
			}
			continue
		}
		if rec.Code != http.StatusUpgradeRequired || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: login %d, want 426 and no cookie", tc.name, rec.Code)
		}
		if rec.Header().Get("Upgrade") == "" {
			t.Errorf("%s: no Upgrade header on the 426", tc.name)
		}
		if r.entries() != 0 {
			t.Errorf("%s: the lock counted a request that was refused for its transport", tc.name)
		}
		// nothing was compared: the same code, sent over a secure peer afterwards, still works
		if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusNoContent {
			t.Errorf("%s: the code was used by the 426 request: %d", tc.name, rec.Code)
		}
	}
}

// A session cookie presented over a transport that is not secure is refused with 426, on every path but /ping, and the
// session itself is not ended by it.
func TestSessionCookieOverPlainHTTPIs426(t *testing.T) {
	r := newSxRig(t, sxOpts{})
	c := r.logIn()
	for _, p := range []string{"/api/users/list", "/metrics", "/api/sync/last/try", "/api/session/logout", "/"} {
		rec := r.do(sxWithCookie(sxReq(http.MethodGet, p, remoteNet, nil), c))
		if rec.Code != http.StatusUpgradeRequired {
			t.Errorf("%s with the cookie over plain HTTP: %d, want 426", p, rec.Code)
		}
	}
	// with Basic next to it: still nothing is compared
	rec := r.do(sxWithCookie(sxBasic(sxReq(http.MethodGet, "/metrics", remoteNet, nil)), c))
	if rec.Code != http.StatusUpgradeRequired {
		t.Errorf("cookie and Basic on /metrics over plain HTTP: %d", rec.Code)
	}
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", loopback, nil), c)); rec.Code != http.StatusOK {
		t.Errorf("the session after the refusals: %d", rec.Code)
	}
	// the same cookie through the proxy that says https
	r2 := newSxRig(t, sxOpts{trustProxy: true})
	c2 := r2.logIn()
	hdr := []string{"X-Forwarded-For", "198.51.100.77", "X-Forwarded-Proto", "https"}
	if rec := r2.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", remoteNet, nil, hdr...), c2)); rec.Code != http.StatusOK {
		t.Errorf("through a proxy that says https: %d", rec.Code)
	}
	hdr[3] = "http"
	if rec := r2.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", remoteNet, nil, hdr...), c2)); rec.Code != http.StatusUpgradeRequired {
		t.Errorf("through a proxy that says http: %d", rec.Code)
	}
}

// T-X7.
func TestAllowInsecureHTTPForALab(t *testing.T) {
	r := newSxRig(t, sxOpts{allowHTTP: true})
	rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("login over plain HTTP from a non-loopback peer: %d", rec.Code)
	}
	raw := rec.Header().Get("Set-Cookie")
	t.Logf("lab Set-Cookie: %s", raw)
	if strings.Contains(raw, "Secure") || strings.Contains(raw, "__Secure-") {
		t.Errorf("the lab cookie claims Secure: %q", raw)
	}
	for _, want := range []string{"HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(raw, want) {
			t.Errorf("%q missing in %q", want, raw)
		}
	}
	c := rec.Result().Cookies()[0]
	if rec := r.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", remoteNet, nil), c)); rec.Code != http.StatusOK {
		t.Errorf("the lab session over plain HTTP: %d", rec.Code)
	}
	warn, line := adminTransportLine(false, true)
	if !warn || !strings.Contains(line, "--admin.allow-insecure-http") || !strings.Contains(line, "plain HTTP") {
		t.Errorf("the start-up warning: %v %q", warn, line)
	}
}

func TestTransportStartLineNamesTheSignalAndTheLimits(t *testing.T) {
	warn, off := adminTransportLine(false, false)
	if warn || !strings.Contains(off, "relies on rule 3 only") || !strings.Contains(off, "Blind spot") || !strings.Contains(off, "--admin.trust-proxy") {
		t.Errorf("trust-proxy off: %v %q", warn, off)
	}
	warn, on := adminTransportLine(true, false)
	if warn || !strings.Contains(on, "relies on rule 2") || !strings.Contains(on, "X-Forwarded-Proto") || !strings.Contains(on, "only as honest as the proxy") {
		t.Errorf("trust-proxy on: %v %q", warn, on)
	}
	for _, l := range []string{off, on} {
		if strings.Count(l, "\n") != 0 {
			t.Errorf("not one line: %q", l)
		}
	}
	if !strings.Contains(adminPlainHTTPRefusal, "HTTPS") || !strings.Contains(adminPlainHTTPRefusal, "X-Forwarded-Proto") {
		t.Errorf("the 426 text: %q", adminPlainHTTPRefusal)
	}
}
