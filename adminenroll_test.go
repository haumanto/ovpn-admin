package main

// Step 7 of the v0.3.0 TOTP work: bootstrap, enrollment, recovery codes, re-enrollment (SPEC D11, D12).
// Every test drives the assembled session gate over HTTP with a fake clock and asserts on the status, the body, the
// cookie, the state file on disk, the lock counter and the notices.
//
// Rows of SPEC.md and what this file does with them:
//
//	T-B1  mode on, no secret: every path with correct Basic is 401 except the D4 list
//	      DONE: TestClosedBootstrapServesOnlyTheLoginPageAndTheD4List. It names the paths it tried (t.Logf) and tries the
//	      panel's routes as the panel registers them (registerPanelRoutes), five methods, four ways of presenting
//	      credentials, and a real session in the table.
//	T-B2  wrong setup code: 401, counted, nothing written
//	      DONE: TestEnrollmentWithAWrongSetupCodeIsRefusedAndCountsInTheLock.
//	T-B3  enroll, never confirm: no file, still unenrolled
//	      DONE: TestNothingIsWrittenUntilAValidCodeIsProven (file absent before, absent after begin, absent after a wrong code,
//	      present after the right one).
//	T-B4  full enrollment: file 0600, ten codes once, a second use of the setup code refused
//	      DONE: TestFullEnrollmentWritesTheFileAndShowsTheCodesOnce, TestTenRecoveryCodesEightyBitsShownOnceStoredOnlyAsHashes.
//	      DONE, step 8 (D10): the audit line auth.totp.enroll, ok and fail (adminaudit_test.go: TestD10EnrollLines).
//	T-B5  setup code after 15 minutes: refused
//	      DONE: TestSetupCodeIsPrintedOnceLivesFifteenMinutesAndARestartMakesANewOne (14:59 works, 15:00 does not, a restart
//	      makes a new one, it is printed once).
//	      DONE, step 8: the audit line auth.totp.unenrolled (TestD10UnenrolledLine) and auth.session.login.fail for a wrong setup
//	      code (TestD10LoginFailLineBootstrap). The Telegram line of the start IS done and is asserted.
//	T-R1  recovery code: once, refused the second time, Telegram call
//	      DONE: TestUsedRecoveryCodeIsRefusedTheSecondTime. DONE, step 8: the remaining count in the audit line
//	      (auth.recovery.used: TestD10RecoveryUsedLineCarriesTheRemainingCount); the count is in the Telegram line and is asserted there.
//	T-R2  recovery code with the state file unwritable: login refused, code not consumed
//	      DONE: TestRecoveryCodeIsMarkedUsedBeforeTheSessionIsIssued (the file says "used" at the instant the session is created).
//	T-R3  re-enrollment from a session: old secret and old codes refused, other sessions ended
//	      DONE: TestReenrollmentReplacesTheSecretAndTheRecoveryCodesAndEndsEveryOtherSession and its companions.
//	T-R4  delete the state file, restart: bootstrap, a code of the old secret refused
//	      DONE: TestDeletingTheStateFileAndRestartingIsBootstrapAgain (the store-level half is totpstate_test.go).
//	Also  a recovery code works while the ceiling is stopped (D8): TestRecoveryCodeWorksWhileTheCeilingIsStopped
//	Also  no remote reset exists, by positive enumeration: TestNoRemoteResetExists
//
//	Done in step 8 (D10), adminaudit_test.go, not here: auth.totp.unenrolled, auth.totp.enroll (ok and fail),
//	auth.session.login.fail for a wrong setup code, auth.recovery.used, auth.session.login.ok with detail recovery.
//	DONE, step 9 (D14), adminloginpage_test.go: the login page, GET api/session (state), the QR code decoded back to its
//	string, the redirect of a page request and the 401 of an API request, Log out, and mode basic unchanged. The tests of
//	this file that named GET / and GET /api/session as refused were changed there, deliberately: a page request without a
//	session is now a 302 to the login page, and GET api/session answers.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// ---------------------------------------------------------------------------------------------------------------
// the rig

type enRig struct {
	t         *testing.T
	clock     *fakeClock
	dir       string
	store     *totpStore
	guard     *authGuard
	sessions  *adminSessions
	sa        *sessionAuth
	reached   []string // "METHOD path" of every request that got through to the application
	notices   []string // every Telegram line the gate asked for, in order
	logs      *bytes.Buffer
	setup     *totpSetup
	setupCode string   // read back from the log, as the operator would
	secret    []byte   // enrolled rig: the secret of the current enrollment
	codes     []string // enrolled rig: the recovery codes of the current enrollment, as shown
	// usedOnDisk at every call of the session table's clock. create() calls it once, so after a login the last entry is
	// the number of recovery codes the FILE said were used when the session was made.
	diskAtClock []int
}

var setupCodeInLog = regexp.MustCompile(`SETUP CODE ([0-9a-f]{4}(?:-[0-9a-f]{4}){7})`)

// newEnRig makes a panel in mode session-totp over a state directory that does not exist yet (bootstrap), or that
// holds an enrollment made before start (a panel that has been set up).
func newEnRig(t *testing.T, enrolled bool) *enRig {
	t.Helper()
	setFlag(t, &adminSessionMode, true)
	r := &enRig{t: t, dir: filepath.Join(t.TempDir(), "state"), logs: &bytes.Buffer{}}
	old := log.StandardLogger().Out
	log.SetOutput(r.logs)
	t.Cleanup(func() { log.SetOutput(old) })
	r.clock = &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	if enrolled {
		s, _, err := openTOTPStore(r.dir, r.clock.now())
		if err != nil {
			t.Fatal(err)
		}
		secret, err := newTOTPSecret()
		if err != nil {
			t.Fatal(err)
		}
		codes, hashes, err := newRecoveryCodes(totpRecoveryCount)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.enroll(secret, hashes, r.clock.now()); err != nil {
			t.Fatal(err)
		}
		r.secret, r.codes = secret, codes
	}
	r.start()
	return r
}

func (r *enRig) notify(text string) { r.notices = append(r.notices, text) }

// start is the start of the process: the store is read from the directory, the lock file is read, the session table and
// the tickets are new, and a panel with no secret makes a new setup code and prints it.
func (r *enRig) start() {
	r.t.Helper()
	store, _, err := openTOTPStore(r.dir, r.clock.now())
	if err != nil {
		r.t.Fatal(err)
	}
	r.store = store
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	r.guard = newAuthGuard(cfg, r.dir)
	r.guard.now = r.clock.now
	r.guard.alert = func(time.Duration, []string) {}
	r.guard.ceilingAlert = func(ceilingResult, time.Duration) {}
	if err := r.guard.load(); err != nil {
		r.t.Fatal(err)
	}
	r.sessions = newAdminSessions(adminSessionIdleDefault, adminSessionMaxDefault, func() time.Time {
		r.diskAtClock = append(r.diskAtClock, r.usedOnDisk())
		return r.clock.now()
	})
	r.setup, r.setupCode = nil, ""
	if !store.Enrolled() {
		before := r.logs.Len()
		setup, err := startTOTPBootstrap(r.clock.now(), r.notify)
		if err != nil {
			r.t.Fatal(err)
		}
		r.setup = setup
		m := setupCodeInLog.FindStringSubmatch(r.logs.String()[before:])
		if m == nil {
			r.t.Fatalf("the setup code is not in the log:\n%s", r.logs.String()[before:])
		}
		r.setupCode = m[1]
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.reached = append(r.reached, req.Method+" "+req.URL.Path)
		who := "none"
		if wh, ok := authWhoFrom(req); ok {
			who = string(wh.Kind) + ":" + wh.User
		}
		_, _ = w.Write([]byte("app:" + who))
	})
	sa, err := newSessionAuth(app, sessionAuthConfig{
		username: honestAdminUser, password: honestAdminPass, guard: r.guard, cfg: cfg,
		base: "/", metricsPath: "/metrics", sessions: r.sessions, totp: store,
		allowInsecureHTTP: true, // a lab panel, so that a non-loopback peer can post; the transport rule has its own tests
		now:               r.clock.now, setup: r.setup, notify: r.notify,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.sa = sa
}

// restart is a new process over the same state directory and the same clock.
func (r *enRig) restart() { r.t.Helper(); r.start() }

func (r *enRig) usedOnDisk() int {
	raw, err := os.ReadFile(totpStatePath(r.dir))
	if err != nil {
		return -1
	}
	d, err := parseTOTPState(raw)
	if err != nil {
		return -2
	}
	return len(d.used)
}

func (r *enRig) stateExists() bool {
	_, err := os.Stat(totpStatePath(r.dir))
	return err == nil
}

func (r *enRig) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.sa.ServeHTTP(rec, req)
	return rec
}

func (r *enRig) post(path, remote string, form url.Values, c *http.Cookie) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	req := sxReq(http.MethodPost, "/"+path, remote, form)
	if c != nil {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	return r.do(req)
}

func (r *enRig) get(path, remote string, c *http.Cookie) *httptest.ResponseRecorder {
	req := sxReq(http.MethodGet, path, remote, nil)
	if c != nil {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	return r.do(req)
}

func (r *enRig) begin(remote, user, pass, setupCode string) *httptest.ResponseRecorder {
	return r.post(adminEnrollBeginPath, remote, url.Values{"username": {user}, "password": {pass}, "setup_code": {setupCode}}, nil)
}

func (r *enRig) reenrollBegin(c *http.Cookie, pass, code string) *httptest.ResponseRecorder {
	return r.post(adminEnrollBeginPath, loopback, url.Values{"password": {pass}, "code": {code}}, c)
}

func (r *enRig) confirm(c *http.Cookie, ticket, code string) *httptest.ResponseRecorder {
	return r.post(adminEnrollConfirmPath, loopback, url.Values{"ticket": {ticket}, "code": {code}}, c)
}

type beginAnswer struct{ Secret, Otpauth, Ticket, QR string }

func parseBegin(t *testing.T, rec *httptest.ResponseRecorder) (beginAnswer, []byte) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll/begin: %d %q", rec.Code, rec.Body.String())
	}
	var raw map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("enroll/begin body: %v", err)
	}
	// step 9 (D14, O7) added the one key "qr": the same otpauth string as a PNG data: URL. The set is exact, so a fifth
	// key fails here; TestQR* decodes the picture back to the string.
	if len(raw) != 4 || raw["secret"] == "" || raw["otpauth"] == "" || raw["ticket"] == "" || !strings.HasPrefix(raw["qr"], "data:image/png;base64,") {
		t.Fatalf("enroll/begin answers %.300v, want exactly secret, otpauth, ticket and qr (a PNG data: URL)", raw)
	}
	secret, err := parseTOTPSecret(raw["secret"])
	if err != nil {
		t.Fatalf("the secret shown is not a 160-bit base32 secret: %v", err)
	}
	return beginAnswer{raw["secret"], raw["otpauth"], raw["ticket"], raw["qr"]}, secret
}

func parseCodes(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll/confirm: %d %q", rec.Code, rec.Body.String())
	}
	var v struct {
		Codes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v.Codes
}

func cookieOf(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("%d cookies, want 1 (status %d)", len(cs), rec.Code)
	}
	return cs[0]
}

// proof is the code of the app for a secret, now.
func (r *enRig) proof(secret []byte) string {
	return totpCode(secret, totpStepOf(r.clock.now()), totpDigits)
}

// code is a code of the current secret that the checker will accept now: the clock moves on until the current step is
// past the replay value.
func (r *enRig) code() string {
	r.t.Helper()
	for totpStepOf(r.clock.now()) <= r.store.replayValue() {
		r.clock.advance(30 * time.Second)
	}
	return totpCode(r.secret, totpStepOf(r.clock.now()), totpDigits)
}

func (r *enRig) wrongCode() string {
	r.t.Helper()
	cur := totpStepOf(r.clock.now())
	for n := 0; n < 1000; n++ {
		cand := fmt.Sprintf("%06d", 100001+n*7)
		clash := false
		for d := int64(-12); d <= 12; d++ {
			if r.secret != nil && totpCode(r.secret, cur+d, totpDigits) == cand {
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

func (r *enRig) login(remote, user, pass, code string) *httptest.ResponseRecorder {
	return r.post(adminLoginPath, remote, sxLoginForm(user, pass, code), nil)
}

func (r *enRig) logIn() *http.Cookie {
	r.t.Helper()
	rec := r.login(loopback, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusNoContent {
		r.t.Fatalf("login: %d %q", rec.Code, rec.Body.String())
	}
	return cookieOf(r.t, rec)
}

// enrollNow is the whole bootstrap enrollment from the loopback peer: begin, prove, confirm. It returns the session
// cookie of the new session, the recovery codes shown and the secret.
func (r *enRig) enrollNow() (*http.Cookie, []string, []byte) {
	r.t.Helper()
	ans, secret := parseBegin(r.t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	rec := r.confirm(nil, ans.Ticket, r.proof(secret))
	codes := parseCodes(r.t, rec)
	c := cookieOf(r.t, rec)
	r.secret, r.codes = secret, codes
	return c, codes, secret
}

func (r *enRig) failures(remote string) int {
	return r.guard.failureCount(r.guard.lockKey(sxHost(remote), honestAdminUser))
}

func sessionRequired(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusUnauthorized && rec.Body.String() == adminSessionRequiredBody && rec.Header().Get("WWW-Authenticate") == ""
}

// noneOf fails when any of the secrets appears in text.
func noneOf(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			t.Errorf("%s holds a secret it must not hold (%d characters of it)", what, len(s))
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// D11: the closed bootstrap

// THE MOST IMPORTANT TEST OF THE STEP. With no secret the panel serves the login page, the enrollment and the D4
// password-only list, and nothing else. It does not stop at one path: it takes the routes the panel registers.
func TestClosedBootstrapServesOnlyTheLoginPageAndTheD4List(t *testing.T) {
	r := newEnRig(t, false)
	panel := registerPanelRoutes(http.NewServeMux(), new(OvpnAdmin), "/", http.NotFoundHandler(), "/metrics", http.NotFoundHandler())
	d4 := map[string]bool{
		"/ping": true, "/metrics": true, "/api/sync/last/try": true, "/api/sync/last/successful": true, "/api/sync/last/applied": true,
		"/api/data/certs/download": true, "/api/data/ccd/download": true,
	}
	if len(panel) < 30 {
		t.Fatalf("only %d routes enumerated", len(panel))
	}

	// a session that is in the table (as if one had been made before the secret went away): it must not be honoured
	tok, err := r.sessions.create(honestAdminUser, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sess := &http.Cookie{Name: adminSessionCookieName(true), Value: tok}

	var refused []string
	seen := map[string]bool{}
	for _, p := range panel {
		if d4[p] {
			continue
		}
		targets := []string{p}
		if p == "/" { // the static web UI: the page and its assets
			targets = append(targets, "/index.html", "/dist/main.min.js", "/favicon.ico", "/static/anything")
		}
		for _, target := range targets {
			pageTarget := target == "/" || target == "/index.html"
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete} {
				for _, how := range []string{"basic", "cookie", "none", "basic+cookie"} {
					var form url.Values
					if method == http.MethodPost || method == http.MethodPut {
						form = url.Values{"username": {honestAdminUser}, "password": {honestAdminPass}}
					}
					req := sxReq(method, target, loopback, form)
					if strings.Contains(how, "basic") {
						req.SetBasicAuth(honestAdminUser, honestAdminPass)
					}
					if strings.Contains(how, "cookie") {
						req.AddCookie(sess)
					}
					rec := r.do(req)
					if pageTarget && (method == http.MethodGet || method == http.MethodHead) {
						// D14: a browser asking for the panel itself without a session is sent to the login page, whatever it
						// presents (a Basic header and a session cookie are not read, and a cookie that is not a live session
						// is no session). Assets and the API stay the JSON 401 below.
						if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/"+adminLoginPagePath || rec.Header().Get("WWW-Authenticate") != "" || rec.Header().Get("Cache-Control") != "no-store" {
							t.Errorf("%s %s (%s): %d Location %q, want 302 to /login with no challenge and no-store", method, target, how, rec.Code, rec.Header().Get("Location"))
						}
					} else if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
						t.Errorf("%s %s (%s): %d, want 401 with no challenge", method, target, how, rec.Code)
					}
					if !seen[target] {
						seen[target] = true
						refused = append(refused, target)
					}
				}
			}
		}
	}
	for _, p := range []string{"/api/session/logout", "/api/user/create", "/login.html", "/api/session/enroll", "/api/session/enroll/x"} {
		for _, how := range []string{"basic", "cookie"} {
			req := sxReq(http.MethodPost, p, loopback, url.Values{})
			if how == "basic" {
				req.SetBasicAuth(honestAdminUser, honestAdminPass)
			} else {
				req.AddCookie(sess)
			}
			if rec := r.do(req); rec.Code != http.StatusUnauthorized {
				t.Errorf("POST %s (%s): %d, want 401", p, how, rec.Code)
			}
		}
		if !seen[p] {
			refused = append(refused, p)
		}
	}
	if len(r.reached) != 0 {
		t.Errorf("the application was reached in bootstrap by %v", r.reached)
	}
	sort.Strings(refused)
	t.Logf("paths tried and refused in bootstrap (%d, each with 5 methods and 4 ways of presenting credentials): %v", len(refused), refused)

	// what IS served: the D4 list, GET and HEAD with Basic, and ping with nothing
	var served []string
	for p := range d4 {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			before := len(r.reached)
			var rec *httptest.ResponseRecorder
			if p == "/ping" {
				rec = r.do(sxReq(method, p, remoteNet, nil))
			} else {
				rec = r.do(sxBasic(sxReq(method, p, loopback, nil)))
			}
			if rec.Code != http.StatusOK || len(r.reached) != before+1 {
				t.Errorf("%s %s: %d, want 200 from the application", method, p, rec.Code)
			}
		}
		if p != "/ping" {
			// password-only is GET and HEAD only, and a wrong password is as today
			if rec := r.do(sxBasic(sxReq(http.MethodPost, p, loopback, url.Values{}))); rec.Code != http.StatusUnauthorized {
				t.Errorf("POST %s with Basic: %d, want 401", p, rec.Code)
			}
			bad := sxReq(http.MethodGet, p, ceilAddr(), nil)
			bad.SetBasicAuth(honestAdminUser, "wrong")
			if rec := r.do(bad); rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
				t.Errorf("GET %s with a wrong password: %d", p, rec.Code)
			}
		}
		served = append(served, p)
	}
	sort.Strings(served)

	// the login page answers; nothing in it is a secret. GET /api/session (the state of D14, step 9) answers too, with
	// exactly its three keys (TestSessionStateAnswersExactlyThreeKeys); in bootstrap it says not enrolled, not authenticated.
	page := r.get("/login", loopback, nil)
	if page.Code != http.StatusOK || !strings.HasPrefix(page.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET /login: %d %s", page.Code, page.Header().Get("Content-Type"))
	}
	if st := r.get("/api/session", loopback, nil); st.Code != http.StatusOK || st.Body.String() != `{"mode":"session-totp","enrolled":false,"authenticated":false}`+"\n" {
		t.Errorf("GET /api/session in bootstrap: %d %q", st.Code, st.Body.String())
	}
	// enrollment answers (it is how bootstrap ends) and refuses what it is not given
	if rec := r.post(adminEnrollBeginPath, loopback, url.Values{"username": {honestAdminUser}, "password": {honestAdminPass}}, nil); rec.Code != http.StatusUnauthorized || rec.Body.String() != adminEnrollFailedBody {
		t.Errorf("enroll/begin without the setup code: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.post(adminEnrollConfirmPath, loopback, url.Values{"ticket": {"none"}, "code": {"123456"}}, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("enroll/confirm without a ticket: %d", rec.Code)
	}
	if rec := r.get("/"+adminEnrollBeginPath, loopback, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET enroll/begin: %d", rec.Code)
	}
	// and a login cannot succeed: there is no secret, whatever it is given
	for _, code := range []string{"000000", "123456", "AAAA-BBBB-CCCC-DDDD", ""} {
		if rec := r.login(ceilAddr(), honestAdminUser, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
			t.Errorf("login in bootstrap with %q: %d, want 401", code, rec.Code)
		}
	}
	if n := r.guard.ceilingAttempts(); n != 0 {
		t.Errorf("a login in bootstrap counted %d in the ceiling: there is no code to guess", n)
	}
	t.Logf("routes served in bootstrap (password-only, GET and HEAD, Basic): %v; /ping; GET /login; GET /api/session; POST /api/session/login (always 401); POST /api/session/enroll/begin and /confirm (setup code and proof needed)", served)
	if r.stateExists() {
		t.Error("bootstrap wrote the state file")
	}
}

func TestSetupCodeIsPrintedOnceLivesFifteenMinutesAndARestartMakesANewOne(t *testing.T) {
	r := newEnRig(t, false)
	code := r.setupCode
	plain := normalizeSetupCode(code)
	raw, err := hex.DecodeString(plain)
	if err != nil || len(raw) != 16 {
		t.Fatalf("the setup code %q is not 128 bits of hex (%d bytes, %v)", "…", len(raw), err)
	}
	if got := strings.Count(r.logs.String(), code); got != 1 {
		t.Fatalf("the setup code is in the log %d times after start, want exactly 1", got)
	}
	if len(r.notices) != 1 || r.notices[0] != totpUnenrolledNotice {
		t.Fatalf("the start sent %d Telegram lines, want the one unenrolled line: %q", len(r.notices), r.notices)
	}
	noneOf(t, "the Telegram line of the start", r.notices[0], code, plain)

	// a second read: the pages, the state, wrong attempts. None of them shows it, and the log still has it once.
	var bodies []string
	for i := 0; i < 2; i++ {
		bodies = append(bodies, r.get("/login", loopback, nil).Body.String(), r.get("/login", loopback, nil).Body.String())
	}
	bodies = append(bodies, r.begin(loopback, honestAdminUser, honestAdminPass, "0000-0000").Body.String())
	bodies = append(bodies, r.login(loopback, honestAdminUser, honestAdminPass, "123456").Body.String())
	for _, b := range bodies {
		noneOf(t, "an answer of the panel", b, code, plain)
	}
	if got := strings.Count(r.logs.String(), code); got != 1 {
		t.Errorf("after reads and wrong attempts the setup code is in the log %d times, want exactly 1", got)
	}
	noneOf(t, "the setup struct", fmt.Sprintf("%+v %#v", r.setup, r.setup), code, plain)

	// the lifetime: 15 minutes from the start, to the second
	start := r.clock.now()
	t.Logf("setup code lifetime as observed: %s (expires %s after the start)", r.setup.expires.Sub(start), r.setup.expires.Sub(start))
	if r.setup.expires.Sub(start) != 15*time.Minute {
		t.Fatalf("lifetime %s, want 15m0s", r.setup.expires.Sub(start))
	}
	r.clock.advance(14*time.Minute + 59*time.Second)
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	_ = ans
	_ = secret
	r.clock.advance(time.Second) // 15:00 exactly
	if rec := r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode); rec.Code != http.StatusUnauthorized || rec.Body.String() != adminEnrollFailedBody {
		t.Errorf("begin with the setup code at 15m0s: %d %q, want 401", rec.Code, rec.Body.String())
	}
	// a ticket made at 14:59 does not outlive the setup code: confirm after expiry writes nothing
	r.clock.advance(time.Second)
	if rec := r.confirm(nil, ans.Ticket, r.proof(secret)); rec.Code != http.StatusUnauthorized {
		t.Errorf("confirm after the setup code expired: %d %q", rec.Code, rec.Body.String())
	}
	if r.stateExists() || r.store.Enrolled() {
		t.Error("an enrollment was written after the setup code had expired")
	}

	// a restart makes a new one: the old one is dead, the new one works, and each is in the log once
	old := r.setupCode
	r.restart()
	if r.setupCode == old {
		t.Fatal("a restart made the same setup code")
	}
	if rec := r.begin(loopback, honestAdminUser, honestAdminPass, old); rec.Code != http.StatusUnauthorized {
		t.Errorf("the setup code of the process before the restart: %d, want 401", rec.Code)
	}
	if rec := r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode); rec.Code != http.StatusOK {
		t.Errorf("the new setup code: %d %q", rec.Code, rec.Body.String())
	}
	if strings.Count(r.logs.String(), old) != 1 || strings.Count(r.logs.String(), r.setupCode) != 1 {
		t.Errorf("each setup code must be in the log exactly once")
	}
	if len(r.notices) != 2 {
		t.Errorf("%d Telegram lines after two starts, want 2 (one per start)", len(r.notices))
	}
}

func TestEnrollmentWithAWrongSetupCodeIsRefusedAndCountsInTheLock(t *testing.T) {
	const remote = "203.0.113.9:40000"
	r := newEnRig(t, false)
	for i := 1; i <= 4; i++ {
		rec := r.begin(remote, honestAdminUser, honestAdminPass, "0000-0000-0000-0000-0000-0000-0000-000"+fmt.Sprint(i))
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminEnrollFailedBody {
			t.Fatalf("wrong setup code %d: %d %q", i, rec.Code, rec.Body.String())
		}
		if got := r.failures(remote); got != i {
			t.Fatalf("after %d wrong setup codes the lock counts %d", i, got)
		}
	}
	if r.stateExists() || r.store.Enrolled() {
		t.Fatal("a wrong setup code wrote something")
	}
	// the 5th wrong one locks the pair; after that even the RIGHT setup code is 429 and nothing is compared
	if rec := r.begin(remote, honestAdminUser, honestAdminPass, "ffff"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("5th wrong setup code: %d", rec.Code)
	}
	if rec := r.begin(remote, honestAdminUser, honestAdminPass, r.setupCode); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("the right setup code after 5 failures: %d, want 429 with Retry-After", rec.Code)
	}
	// the same answer for a wrong user name and for a wrong password: nothing says which factor was wrong
	r2 := newEnRig(t, false)
	for name, c := range map[string][3]string{
		"wrong user":     {"nobody", honestAdminPass, r2.setupCode},
		"wrong password": {honestAdminUser, "wrong", r2.setupCode},
		"wrong setup":    {honestAdminUser, honestAdminPass, "1234"},
		"expired shape":  {honestAdminUser, honestAdminPass, ""},
	} {
		rec := r2.begin("198.51.100.1:1", c[0], c[1], c[2])
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminEnrollFailedBody {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body.String())
		}
	}
	// ONE counter: 3 wrong setup codes and 2 wrong logins, from one address, lock it
	r3 := newEnRig(t, false)
	for i := 0; i < 3; i++ {
		r3.begin(remote, honestAdminUser, honestAdminPass, "bad")
	}
	r3.login(remote, honestAdminUser, honestAdminPass, "123456")
	if got := r3.failures(remote); got != 4 {
		t.Errorf("3 wrong setup codes and 1 wrong login make %d failures, want 4 (one counter)", got)
	}
	r3.login(remote, honestAdminUser, honestAdminPass, "123456") // the 5th failure of the one counter locks the pair
	if rec := r3.begin(remote, honestAdminUser, honestAdminPass, r3.setupCode); rec.Code != http.StatusTooManyRequests {
		t.Errorf("after 5 mixed failures the right setup code: %d, want 429", rec.Code)
	}
	if n := r3.guard.ceilingAttempts(); n != 0 {
		t.Errorf("the ceiling counted %d: it is for a wrong CODE with a right password, and there is none in bootstrap", n)
	}
}

func TestNothingIsWrittenUntilAValidCodeIsProven(t *testing.T) {
	r := newEnRig(t, false)
	if r.stateExists() {
		t.Fatal("the state file exists before anything happened")
	}
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	// the secret as text, as an otpauth link and (O7, reversed by the owner on 2026-12-01) as a QR code of the same string,
	// which TestQRDecodesBackToTheExactOtpauthStringOfTheAnswer reads back; here: the answer has it, the PAGE does not
	if !strings.HasPrefix(ans.QR, "data:image/png;base64,") {
		t.Errorf("the answer has no QR code: %.40q", ans.QR)
	}
	u, err := url.Parse(ans.Otpauth)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" {
		t.Fatalf("otpauth link %q: %v", ans.Otpauth, err)
	}
	q := u.Query()
	if q.Get("secret") != ans.Secret || q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("algorithm") != "SHA1" || q.Get("issuer") != totpIssuer {
		t.Errorf("otpauth parameters %v", q)
	}
	if strings.ContainsAny(ans.Secret, "= \n") || len(ans.Secret) != 32 {
		t.Errorf("secret text %q: want 32 base32 characters", ans.Secret)
	}
	// the page has an empty <img> for the picture to arrive in, never a picture, a canvas or a QR library
	page := strings.ToLower(adminLoginPageHTML)
	for _, bad := range []string{"<canvas", "qrcode", "qrious", "src=\"data:", "src='data:", ans.QR} {
		if strings.Contains(page, bad) {
			t.Errorf("the page has %q: the QR code comes in the answer of enroll/begin, not in the page", bad)
		}
	}
	// begun, not confirmed: nothing on disk, nothing in memory, no cookie, no session
	if r.stateExists() || r.store.Enrolled() || r.sessions.count() != 0 {
		t.Fatal("enroll/begin changed something")
	}
	// wrong codes (not the code of the new secret): still nothing, still the same ticket, counted in the lock
	wrong := "000000"
	if wrong == r.proof(secret) {
		wrong = "000001"
	}
	rec := r.confirm(nil, ans.Ticket, wrong)
	if rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("a wrong code: %d, cookies %d", rec.Code, len(rec.Result().Cookies()))
	}
	// a code of ANOTHER secret is not the proof either
	other, _ := newTOTPSecret()
	if rec := r.confirm(nil, ans.Ticket, r.proof(other)); rec.Code != http.StatusUnauthorized {
		t.Errorf("a code of another secret: %d", rec.Code)
	}
	if r.stateExists() || r.store.Enrolled() || r.sessions.count() != 0 {
		t.Fatal("a wrong code wrote something")
	}
	if got := r.failures(loopback); got != 2 {
		t.Errorf("two wrong proofs count %d in the lock, want 2", got)
	}
	// the right code: now, and only now
	rec = r.confirm(nil, ans.Ticket, r.proof(secret))
	codes := parseCodes(t, rec)
	if !r.stateExists() || !r.store.Enrolled() || len(codes) != totpRecoveryCount {
		t.Fatalf("the right code did not enroll: file %v, enrolled %v, %d codes", r.stateExists(), r.store.Enrolled(), len(codes))
	}
	if d := tsReadState(t, r.dir); string(d.secret) != string(secret) {
		t.Error("the file holds another secret than the one shown")
	}
	if got := r.failures(loopback); got != 0 {
		t.Errorf("a full enrollment left %d failures in the lock", got)
	}
}

func TestEnrollmentWriteFailureChangesNothingAndSaysWhy(t *testing.T) {
	r := newEnRig(t, false)
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	restore := breakDir(t, r.dir) // the directory cannot take a file, for everyone including root
	rec := r.confirm(nil, ans.Ticket, r.proof(secret))
	if rec.Code != http.StatusInternalServerError || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("a failed write: %d, %d cookies; want 500 and no session", rec.Code, len(rec.Result().Cookies()))
	}
	for _, want := range []string{"Nothing was changed", "admin-totp.json", "cannot be written"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("the answer %q does not say %q", rec.Body.String(), want)
		}
	}
	noneOf(t, "the failure answer", rec.Body.String(), ans.Secret, ans.Ticket)
	if r.store.Enrolled() || r.sessions.count() != 0 || r.sa.tickets.count() != 1 || !r.setup.open(r.clock.now()) {
		t.Errorf("a failed write changed state: enrolled %v, sessions %d, tickets %d, setup open %v",
			r.store.Enrolled(), r.sessions.count(), r.sa.tickets.count(), r.setup.open(r.clock.now()))
	}
	if len(r.notices) != 1 { // only the one of the start: no "enrolled" line for an enrollment that did not happen
		t.Errorf("%d Telegram lines, want only the one of the start: %q", len(r.notices), r.notices)
	}
	// nothing is logged in a way that lets the closed panel serve: a login still cannot succeed
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.proof(secret)); rec.Code != http.StatusUnauthorized {
		t.Errorf("a login with the code of the unsaved secret: %d", rec.Code)
	}
	// the directory comes back: the same ticket and a fresh proof work, once
	restore()
	rec = r.confirm(nil, ans.Ticket, r.proof(secret))
	if parseCodes(t, rec); !r.store.Enrolled() || !r.stateExists() {
		t.Error("the retry after the directory came back did not enroll")
	}
}

func TestFullEnrollmentWritesTheFileAndShowsTheCodesOnce(t *testing.T) {
	r := newEnRig(t, false)
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	second, secret2 := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode)) // a second tab
	if rec := r.get("/login", loopback, nil); len(rec.Result().Cookies()) != 0 || len(r.sessions.m) != 0 {
		t.Error("a cookie or a session before the enrollment is complete")
	}
	rec := r.confirm(nil, ans.Ticket, r.proof(secret))
	codes := parseCodes(t, rec)
	c := cookieOf(t, rec)

	fi, err := os.Stat(totpStatePath(r.dir))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file %v, %v: want mode 0600", fi, err)
	}
	if di, err := os.Stat(r.dir); err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("state directory %v %v, want 0700", di, err)
	}
	// the session starts only now, and it is a working session of the one account
	if rec := r.get("/api/users/list", loopback, c); rec.Code != http.StatusOK || rec.Body.String() != "app:session:"+honestAdminUser {
		t.Errorf("the session of the enrollment: %d %q", rec.Code, rec.Body.String())
	}
	if !r.store.Enrolled() {
		t.Error("not enrolled after the enrollment")
	}
	// the ticket works once: a replay of the same confirm is refused and shows no codes
	if rec := r.confirm(nil, ans.Ticket, r.proof(secret)); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), codes[0]) {
		t.Errorf("the ticket a second time: %d", rec.Code)
	}
	// a second begun enrollment cannot overwrite the first: the panel is enrolled, the setup code is spent
	if rec := r.confirm(nil, second.Ticket, r.proof(secret2)); rec.Code != http.StatusUnauthorized {
		t.Errorf("the second ticket after the first enrollment: %d, want 401", rec.Code)
	}
	if d := tsReadState(t, r.dir); string(d.secret) != string(secret) {
		t.Error("the second enrollment replaced the first")
	}
	// the setup code is spent: the struct says so, and the endpoint no longer treats the panel as bootstrap
	if r.setup.valid(r.setupCode, r.clock.now()) || r.setup.open(r.clock.now()) {
		t.Error("the setup code is still valid after the enrollment")
	}
	if rec := r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode); !sessionRequired(rec) {
		t.Errorf("a second use of the setup code: %d %q, want 401 session required", rec.Code, rec.Body.String())
	}
	// Telegram: one line for the enrollment, holding no code, no secret, no user name
	if len(r.notices) != 2 || !strings.Contains(r.notices[1], "enrolled") {
		t.Fatalf("notices %q", r.notices)
	}
	noneOf(t, "the enrollment Telegram line", r.notices[1], append([]string{ans.Secret, ans.Ticket, r.setupCode, honestAdminUser, honestAdminPass}, codes...)...)
}

// ---------------------------------------------------------------------------------------------------------------
// D12: the recovery codes

func TestTenRecoveryCodesEightyBitsShownOnceStoredOnlyAsHashes(t *testing.T) {
	r := newEnRig(t, false)
	_, codes, secret := r.enrollNow()
	if len(codes) != 10 {
		t.Fatalf("%d codes, want 10", len(codes))
	}
	raw, err := os.ReadFile(totpStatePath(r.dir))
	if err != nil {
		t.Fatal(err)
	}
	d := tsReadState(t, r.dir)
	if len(d.hashes) != 10 || len(d.used) != 0 {
		t.Fatalf("file: %d hashes, %d used", len(d.hashes), len(d.used))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if !regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`).MatchString(c) {
			t.Errorf("code %d has the wrong shape: %q", i, c)
		}
		bits, err := totpBase32.DecodeString(strings.ReplaceAll(c, "-", ""))
		if err != nil || len(bits) != 10 { // 10 bytes: 80 bits
			t.Errorf("code %d is %d bytes (%v), want 10 (80 bits)", i, len(bits), err)
		}
		if seen[c] {
			t.Errorf("code %d repeats", i)
		}
		seen[c] = true
		if d.hashes[i] != totpRecoveryHash(c) {
			t.Errorf("hash %d is not the SHA-256 of code %d", i, i)
		}
		// the plaintext is not in the file, in any spelling
		for _, form := range []string{c, strings.ReplaceAll(c, "-", ""), strings.ToLower(c), strings.ToLower(strings.ReplaceAll(c, "-", ""))} {
			if bytes.Contains(raw, []byte(form)) {
				t.Errorf("the file holds recovery code %d in plain text (%d characters)", i, len(form))
			}
		}
	}
	// shown once: not in the log, not in a notice, not in the state answer, not on a second confirm
	noneOf(t, "the log", r.logs.String(), codes...)
	noneOf(t, "the Telegram lines", strings.Join(r.notices, "\n"), codes...)
	noneOf(t, "GET /login", r.get("/login", loopback, nil).Body.String(), codes...)
	noneOf(t, "the Telegram lines", strings.Join(r.notices, "\n"), base32OfSecret(secret))
	// the secret itself IS in the file in the clear: the server computes the code from it (D13, on purpose)
	if !bytes.Contains(raw, []byte(totpSecretBase32(secret))) {
		t.Error("the secret is not in the file")
	}
}

func base32OfSecret(secret []byte) string { return totpSecretBase32(secret) }

// T-R2, the ordering property. The session is made only after the use of the code is on disk, and a write that fails
// refuses the login with the code not used.
func TestRecoveryCodeIsMarkedUsedBeforeTheSessionIsIssued(t *testing.T) {
	r := newEnRig(t, true)
	code := r.codes[0]

	// the write fails: the login is refused, no session, the code is not used, and the answer says why
	restore := breakDir(t, r.dir)
	rec := r.login(loopback, honestAdminUser, honestAdminPass, code)
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != adminRecoveryNotStoredBody || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("a recovery code with the state file unwritable: %d %q, cookies %d", rec.Code, rec.Body.String(), len(rec.Result().Cookies()))
	}
	if r.sessions.count() != 0 {
		t.Fatal("a session exists although the use of the recovery code could not be stored")
	}
	if r.store.recoveryRemaining() != 10 {
		t.Fatalf("the refused code was consumed: %d remain", r.store.recoveryRemaining())
	}
	if len(r.notices) != 0 {
		t.Errorf("a Telegram line for a recovery code that was not used: %q", r.notices)
	}
	restore()

	// the write works: at the instant the session is created the FILE already says "used"
	r.diskAtClock = nil
	if before := r.usedOnDisk(); before != 0 {
		t.Fatalf("%d used before the login", before)
	}
	rec = r.login(loopback, honestAdminUser, honestAdminPass, code)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("the recovery code after the directory came back: %d %q", rec.Code, rec.Body.String())
	}
	if len(r.diskAtClock) != 1 || r.diskAtClock[0] != 1 {
		t.Fatalf("used marks on disk at the moment the session was created: %v, want [1]: the code must be stored BEFORE the session", r.diskAtClock)
	}
	// a crash right after the login: a restart still refuses the code (the mark is on disk, not in memory)
	r.restart()
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
		t.Errorf("after a restart the used recovery code: %d, want 401", rec.Code)
	}
	if d := tsReadState(t, r.dir); len(d.used) != 1 {
		t.Errorf("%d used on disk, want 1", len(d.used))
	}
}

func TestUsedRecoveryCodeIsRefusedTheSecondTime(t *testing.T) {
	r := newEnRig(t, true)
	code := r.codes[3]
	rec := r.login(loopback, honestAdminUser, honestAdminPass, code)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("first use: %d %q", rec.Code, rec.Body.String())
	}
	c := cookieOf(t, rec)
	if r2 := r.get("/api/users/list", loopback, c); r2.Code != http.StatusOK {
		t.Errorf("the session of a recovery login: %d", r2.Code)
	}
	// the Telegram line: once, with the count, no code
	if len(r.notices) != 1 || !strings.Contains(r.notices[0], "recovery code") || !strings.Contains(r.notices[0], "9 recovery codes remain") {
		t.Fatalf("notices after one recovery login: %q", r.notices)
	}
	noneOf(t, "the recovery Telegram line", r.notices[0], r.codes...)
	// the second time, in every spelling: 401, the same body as any wrong login, nothing set
	for _, form := range []string{code, strings.ToLower(code), strings.ReplaceAll(code, "-", ""), " " + code + " "} {
		rec := r.login(loopback, honestAdminUser, honestAdminPass, form)
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody || len(rec.Result().Cookies()) != 0 {
			t.Errorf("a used recovery code (%d characters): %d %q", len(form), rec.Code, rec.Body.String())
		}
	}
	if r.store.recoveryRemaining() != 9 || len(r.notices) != 1 {
		t.Errorf("remaining %d, notices %d", r.store.recoveryRemaining(), len(r.notices))
	}
	// a typed-differently FIRST use works (lower case, no hyphens), once
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, strings.ToLower(strings.ReplaceAll(r.codes[4], "-", ""))); rec.Code != http.StatusNoContent {
		t.Errorf("a recovery code typed in lower case without hyphens: %d", rec.Code)
	}
	// a wrong password must not burn a good code
	if rec := r.login(loopback, honestAdminUser, "wrong", r.codes[5]); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong password with a recovery code: %d", rec.Code)
	}
	if r.store.recoveryRemaining() != 8 {
		t.Errorf("a wrong password burned a recovery code: %d remain, want 8", r.store.recoveryRemaining())
	}
}

func TestRecoveryCodeWorksWhileTheCeilingIsStopped(t *testing.T) {
	r := newEnRig(t, true)
	good := r.code()
	for i := 0; i < authCeilingAttempts; i++ {
		addr := fmt.Sprintf("203.0.113.%d:40000", i+1)
		if rec := r.login(addr, honestAdminUser, honestAdminPass, r.wrongCode()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, rec.Code)
		}
	}
	if stopped, _ := r.guard.ceilingStopped(); !stopped {
		t.Fatal("the ceiling did not stop code checking after ten wrong codes with the right password")
	}
	if rec := r.login("198.51.100.77:40000", honestAdminUser, honestAdminPass, good); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a right six-digit code during the stop: %d, want 429", rec.Code)
	}
	rec := r.login("198.51.100.77:40000", honestAdminUser, honestAdminPass, r.codes[0])
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a real recovery code during the stop: %d %q, want 204", rec.Code, rec.Body.String())
	}
	if r2 := r.get("/api/users/list", loopback, cookieOf(t, rec)); r2.Code != http.StatusOK {
		t.Errorf("the session of that login: %d", r2.Code)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// D12: re-enrollment from inside

func TestReenrollmentReplacesTheSecretAndTheRecoveryCodesAndEndsEveryOtherSession(t *testing.T) {
	r := newEnRig(t, true)
	a, b := r.logIn(), r.logIn()
	for name, c := range map[string]*http.Cookie{"A": a, "B": b} {
		if rec := r.get("/api/users/list", loopback, c); rec.Code != http.StatusOK {
			t.Fatalf("session %s: %d", name, rec.Code)
		}
	}
	oldSecret, oldCodes := r.secret, r.codes
	beforeDisk := tsReadState(t, r.dir)

	// begin: the password and a current code. Nothing is replaced yet.
	ans, newSecret := parseBegin(t, r.reenrollBegin(a, honestAdminPass, r.code()))
	if string(newSecret) == string(oldSecret) {
		t.Fatal("the new secret is the old one")
	}
	if d := tsReadState(t, r.dir); string(d.secret) != string(beforeDisk.secret) || strings.Join(d.hashes, ",") != strings.Join(beforeDisk.hashes, ",") {
		t.Fatal("enroll/begin replaced the secret or the codes on disk")
	}
	if rec := r.get("/api/users/list", loopback, b); rec.Code != http.StatusOK {
		t.Fatal("enroll/begin ended a session before the new secret was proven")
	}
	// the proof, then the replacement
	rec := r.confirm(a, ans.Ticket, r.proof(newSecret))
	newCodes := parseCodes(t, rec)
	if len(newCodes) != 10 {
		t.Fatalf("%d new codes", len(newCodes))
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("re-enrollment issued a cookie: the session that made it simply goes on")
	}

	// the file: the new secret and the new codes, none used
	d := tsReadState(t, r.dir)
	if string(d.secret) != string(newSecret) || len(d.hashes) != 10 || len(d.used) != 0 {
		t.Fatalf("file after re-enrollment: %d hashes, %d used", len(d.hashes), len(d.used))
	}
	for i, c := range newCodes {
		if d.hashes[i] != totpRecoveryHash(c) {
			t.Errorf("new hash %d is not the hash of the new code", i)
		}
	}
	// every other session is dead, the one that re-enrolled is not
	if rec := r.get("/api/users/list", loopback, b); !sessionRequired(rec) {
		t.Errorf("session B after re-enrollment: %d %q, want 401 session required", rec.Code, rec.Body.String())
	}
	if rec := r.get("/api/users/list", loopback, a); rec.Code != http.StatusOK {
		t.Errorf("session A after re-enrollment: %d, want 200", rec.Code)
	}
	if r.sessions.count() != 1 {
		t.Errorf("%d sessions live, want 1", r.sessions.count())
	}
	// the old secret and every old recovery code are refused; the new ones work
	r.clock.advance(2 * time.Minute)
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, totpCode(oldSecret, totpStepOf(r.clock.now()), totpDigits)); rec.Code != http.StatusUnauthorized {
		t.Errorf("a code of the old secret: %d, want 401", rec.Code)
	}
	for i, c := range oldCodes { // all ten at the store, which is what decides; three of them through the login, each from its own address
		if ok, _, err := r.store.consumeRecovery(totpRecoveryHash(c)); ok || err != nil {
			t.Errorf("old recovery code %d accepted by the store: %v %v", i, ok, err)
		}
		if i < 3 {
			if rec := r.login(fmt.Sprintf("198.51.100.%d:1", 10+i), honestAdminUser, honestAdminPass, c); rec.Code != http.StatusUnauthorized {
				t.Errorf("old recovery code %d at the login: %d, want 401", i, rec.Code)
			}
		}
	}
	r.secret, r.codes = newSecret, newCodes
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Errorf("a code of the new secret: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, newCodes[0]); rec.Code != http.StatusNoContent {
		t.Errorf("a new recovery code: %d", rec.Code)
	}
	// the Telegram line names the other sessions ended, and holds no secret
	var line string
	for _, n := range r.notices {
		if strings.Contains(n, "re-enrolled") {
			line = n
		}
	}
	if !strings.Contains(line, "1 other session ended") {
		t.Errorf("the re-enrollment line is %q", line)
	}
	noneOf(t, "the re-enrollment line", line, append([]string{ans.Secret, ans.Ticket}, newCodes...)...)
}

// A lost phone plus one recovery code needs no shell: the recovery code is the second factor of the re-enrollment.
func TestReenrollmentWithARecoveryCodeNeedsNoShell(t *testing.T) {
	r := newEnRig(t, true)
	a := r.logIn()
	rec := r.reenrollBegin(a, honestAdminPass, r.codes[0])
	ans, newSecret := parseBegin(t, rec)
	if r.store.recoveryRemaining() != 9 {
		t.Errorf("the recovery code used as proof is not marked used: %d remain, want 9", r.store.recoveryRemaining())
	}
	if len(r.notices) != 1 || !strings.Contains(r.notices[0], "recovery code") {
		t.Errorf("a recovery code was used and no line was sent: %q", r.notices)
	}
	codes := parseCodes(t, r.confirm(a, ans.Ticket, r.proof(newSecret)))
	if len(codes) != 10 || r.store.recoveryRemaining() != 10 {
		t.Errorf("after confirming: %d codes, %d remain", len(codes), r.store.recoveryRemaining())
	}
	// the used code is not among the working ones any more, and neither is any other old one
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.codes[0]); rec.Code != http.StatusUnauthorized {
		t.Errorf("the recovery code that proved the re-enrollment: %d", rec.Code)
	}
}

func TestReenrollmentRefusals(t *testing.T) {
	r := newEnRig(t, true)
	a, b := r.logIn(), r.logIn()
	st := tsReadState(t, r.dir)
	unchanged := func(what string) {
		t.Helper()
		d := tsReadState(t, r.dir)
		if string(d.secret) != string(st.secret) || strings.Join(d.hashes, ",") != strings.Join(st.hashes, ",") {
			t.Fatalf("%s changed the enrollment", what)
		}
	}

	// no session: the bootstrap form (user, password, setup code) means nothing on an enrolled panel
	rec := r.begin(loopback, honestAdminUser, honestAdminPass, "0123-4567-89ab-cdef-0123-4567-89ab-cdef")
	if !sessionRequired(rec) {
		t.Errorf("enroll/begin with no session: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.reenrollBegin(nil, honestAdminPass, r.code()); !sessionRequired(rec) {
		t.Errorf("re-enrollment with the right password and code but no session: %d", rec.Code)
	}
	// a session but the wrong password: refused, counted in the lock; the ceiling is for a wrong CODE with the right password
	before := r.failures(loopback)
	ceilBefore := r.guard.ceilingAttempts()
	if rec := r.reenrollBegin(a, "wrong", r.code()); rec.Code != http.StatusUnauthorized || rec.Body.String() != adminReenrollFailedBody {
		t.Errorf("wrong password: %d %q", rec.Code, rec.Body.String())
	}
	if r.failures(loopback) != before+1 || r.guard.ceilingAttempts() != ceilBefore {
		t.Errorf("wrong password: lock %d->%d, ceiling %d->%d", before, r.failures(loopback), ceilBefore, r.guard.ceilingAttempts())
	}
	// a session, the right password and a wrong code: refused, in the lock AND in the ceiling, as at the login
	if rec := r.reenrollBegin(a, honestAdminPass, r.wrongCode()); rec.Code != http.StatusUnauthorized || rec.Body.String() != adminReenrollFailedBody {
		t.Errorf("wrong code: %d %q", rec.Code, rec.Body.String())
	}
	if r.guard.ceilingAttempts() != ceilBefore+1 {
		t.Errorf("a wrong code at re-enrollment counted %d in the ceiling, want %d", r.guard.ceilingAttempts(), ceilBefore+1)
	}
	// a wrong password with a recovery code does not burn it
	if rec := r.reenrollBegin(a, "wrong", r.codes[0]); rec.Code != http.StatusUnauthorized || r.store.recoveryRemaining() != 10 {
		t.Errorf("wrong password with a recovery code: %d, %d remain", rec.Code, r.store.recoveryRemaining())
	}
	unchanged("the refusals")

	// a ticket is bound to the session that began it
	ans, secret := parseBegin(t, r.reenrollBegin(a, honestAdminPass, r.code()))
	if rec := r.confirm(b, ans.Ticket, r.proof(secret)); !sessionRequired(rec) {
		t.Errorf("session B confirming the ticket of session A: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.confirm(nil, ans.Ticket, r.proof(secret)); !sessionRequired(rec) {
		t.Errorf("no session confirming a re-enrollment ticket: %d", rec.Code)
	}
	unchanged("a ticket used from the wrong session")
	// a wrong proof leaves the ticket and the enrollment alone
	if rec := r.confirm(a, ans.Ticket, "000000"); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong proof: %d", rec.Code)
	}
	unchanged("a wrong proof")
	// a ticket does not outlive its 10 minutes
	r.clock.advance(totpTicketLifetime + time.Second)
	if rec := r.confirm(a, ans.Ticket, r.proof(secret)); rec.Code != http.StatusUnauthorized {
		t.Errorf("an expired ticket: %d", rec.Code)
	}
	unchanged("an expired ticket")
}

func TestReenrollmentWriteFailureChangesNothingAndEndsNoSession(t *testing.T) {
	r := newEnRig(t, true)
	a, b := r.logIn(), r.logIn()
	oldSecret := r.secret
	ans, secret := parseBegin(t, r.reenrollBegin(a, honestAdminPass, r.code()))
	restore := breakDir(t, r.dir)
	rec := r.confirm(a, ans.Ticket, r.proof(secret))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "Nothing was changed") || !strings.Contains(rec.Body.String(), "admin-totp.json") {
		t.Fatalf("re-enrollment with an unwritable directory: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.get("/api/users/list", loopback, b); rec.Code != http.StatusOK {
		t.Errorf("session B after a failed re-enrollment: %d, a failed write must end no session", rec.Code)
	}
	if string(r.store.cur.Load().secret) != string(oldSecret) {
		t.Error("the secret in memory changed although the write failed")
	}
	restore()
	if d := tsReadState(t, r.dir); string(d.secret) != string(oldSecret) {
		t.Error("the file changed although the write failed")
	}
	// the same ticket works once the directory is back
	parseCodes(t, r.confirm(a, ans.Ticket, r.proof(secret)))
	if rec := r.get("/api/users/list", loopback, b); !sessionRequired(rec) {
		t.Errorf("session B after the successful retry: %d", rec.Code)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// D12: everything lost; no remote reset

func TestDeletingTheStateFileAndRestartingIsBootstrapAgain(t *testing.T) {
	r := newEnRig(t, true)
	oldSecret, oldCodes := r.secret, r.codes
	c := r.logIn()
	if rec := r.get("/api/users/list", loopback, c); rec.Code != http.StatusOK {
		t.Fatal("setup: no working session")
	}
	// the host stops the panel, deletes the file, starts it
	if err := os.Remove(totpStatePath(r.dir)); err != nil {
		t.Fatal(err)
	}
	r.restart()
	if r.store.Enrolled() || r.setupCode == "" || len(r.notices) != 1 || r.notices[0] != totpUnenrolledNotice {
		t.Fatalf("after the restart: enrolled %v, setup code %v, notices %q", r.store.Enrolled(), r.setupCode != "", r.notices)
	}
	// the old session died with the process; and even a session in the table is not honoured while closed
	if rec := r.get("/api/users/list", loopback, c); rec.Code != http.StatusUnauthorized {
		t.Errorf("the old session after the restart: %d", rec.Code)
	}
	r.clock.advance(2 * time.Minute)
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, totpCode(oldSecret, totpStepOf(r.clock.now()), totpDigits)); rec.Code != http.StatusUnauthorized {
		t.Errorf("a code of the old secret after the reset: %d, want 401", rec.Code)
	}
	for _, code := range oldCodes {
		if rec := r.login(ceilAddr(), honestAdminUser, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
			t.Errorf("an old recovery code after the reset: %d, want 401", rec.Code)
		}
	}
	// it needs the setup code from the log, and then it enrolls
	if rec := r.begin(loopback, honestAdminUser, honestAdminPass, "not-the-code"); rec.Code != http.StatusUnauthorized {
		t.Errorf("enrollment without the setup code: %d", rec.Code)
	}
	r.enrollNow()
	if !r.stateExists() || !r.store.Enrolled() {
		t.Error("the new enrollment was not written")
	}
}

// NO REMOTE RESET (O8, binding): a positive enumeration. The routes of the panel are listed as registerPanelRoutes
// registers them and as the session gate answers them itself, and the list is compared WHOLE: a route that is added,
// whatever it is called, fails this test until someone has looked at it. Then every route is tried, every method,
// from a remote client that has the password and every form field there is but no session, on an enrolled panel:
// the enrollment and the state file do not change.
func TestNoRemoteResetExists(t *testing.T) {
	r := newEnRig(t, true)
	panel := registerPanelRoutes(http.NewServeMux(), new(OvpnAdmin), "/", http.NotFoundHandler(), "/metrics", http.NotFoundHandler())
	sort.Strings(panel)
	wantPanel := []string{
		"/", "/api/address-plan", "/api/alerts", "/api/alerts/baseline", "/api/alerts/downloads", "/api/alerts/signal", "/api/audit-append", "/api/audit/admin", "/api/audit/verify", "/api/ban/manual", "/api/bans",
		"/api/certs/expiry", "/api/data/ccd/download", "/api/data/certs/download", "/api/hash-cost", "/api/selftest",
		"/api/server/confirm-renew", "/api/server/renew", "/api/server/settings", "/api/sync/last/applied", "/api/sync/last/successful", "/api/sync/last/try",
		"/api/unban", "/api/user/audit", "/api/user/ccd", "/api/user/ccd/apply", "/api/user/change-password",
		"/api/user/config/show", "/api/user/create", "/api/user/delete", "/api/user/disconnect", "/api/user/renew",
		"/api/user/revoke", "/api/user/rotate", "/api/user/statistic", "/api/user/unrevoke", "/api/users/list",
		"/metrics", "/ping",
	}
	if strings.Join(panel, "\n") != strings.Join(wantPanel, "\n") {
		t.Errorf("the panel's routes are not the reviewed list.\n got: %v\nwant: %v\nA new route must be looked at: it must not reset, clear, disable or replace the second factor.", panel, wantPanel)
	}
	chain := r.sa.Routes()
	// step 9 (D14) added "GET /api/session" deliberately: the state the login page asks before a session exists. It
	// answers mode, enrolled and authenticated and nothing else (TestSessionStateAnswersExactlyThreeKeys); it resets,
	// clears, disables and replaces nothing, and it is GET only (TestSessionStateIsGetOnlyAndNeedsNoSession).
	wantChain := []string{
		"GET /api/session", "GET /login", "POST /api/session/enroll/begin", "POST /api/session/enroll/confirm",
		"POST /api/session/login", "POST /api/session/logout",
	}
	if strings.Join(chain, "\n") != strings.Join(wantChain, "\n") {
		t.Errorf("the session gate's own routes are not the reviewed list.\n got: %v\nwant: %v", chain, wantChain)
	}
	// of those, exactly two can change the second factor, and neither can without a session on an enrolled panel (below)
	t.Logf("routes of the panel (%d): %v", len(panel), panel)
	t.Logf("routes of the session gate (%d): %v", len(chain), chain)

	// the sweep
	beforeFile, _ := os.ReadFile(totpStatePath(r.dir))
	beforeEnr := r.store.cur.Load()
	paths := map[string]bool{}
	for _, p := range panel {
		paths[p] = true
	}
	for _, c := range chain {
		paths[strings.SplitN(c, " ", 2)[1]] = true
	}
	for _, p := range []string{"/index.html", "/api/session/reset", "/api/session/enroll", "/api/totp/reset", "/api/admin/reset"} {
		paths[p] = true // names a remote reset might have: not routes, and answered as any unknown path
	}
	form := url.Values{
		"username": {honestAdminUser}, "password": {honestAdminPass}, "code": {"abc"}, "setup_code": {"0123-4567-89ab-cdef-0123-4567-89ab-cdef"},
		"ticket": {"x"}, "reset": {"1"}, "confirm": {"yes"}, "secret": {"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"},
	}
	n := 0
	for p := range paths {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			for _, remote := range []string{loopback, remoteNet} {
				req := sxReq(method, p, remote, form)
				req.SetBasicAuth(honestAdminUser, honestAdminPass)
				req.Header.Set("X-OVPN-Token", "anything")
				r.do(req)
				n++
			}
		}
	}
	afterFile, _ := os.ReadFile(totpStatePath(r.dir))
	if !bytes.Equal(beforeFile, afterFile) || r.store.cur.Load() != beforeEnr || !r.store.Enrolled() {
		t.Error("a request without a session changed the second factor")
	}
	if r.sessions.count() != 0 {
		t.Errorf("%d sessions exist after %d requests without a code", r.sessions.count(), n)
	}
	allowed := map[string]bool{ // the D4 list, GET and HEAD only: where Basic is read at all
		"GET /ping": true, "HEAD /ping": true, "POST /ping": true, "PUT /ping": true, "PATCH /ping": true, "DELETE /ping": true,
		"GET /metrics": true, "HEAD /metrics": true, "GET /api/sync/last/try": true, "HEAD /api/sync/last/try": true,
		"GET /api/sync/last/successful": true, "HEAD /api/sync/last/successful": true,
		"GET /api/sync/last/applied": true, "HEAD /api/sync/last/applied": true,
		"GET /api/data/certs/download": true, "HEAD /api/data/certs/download": true,
		"GET /api/data/ccd/download": true, "HEAD /api/data/ccd/download": true,
	}
	for _, got := range r.reached {
		if !allowed[got] {
			t.Errorf("a request without a session reached the application: %s", got)
		}
	}
	t.Logf("%d requests (every route x 6 methods x 2 peers, password and every form field, no session): enrollment unchanged, no session made", n)

	// the only door to a new secret on an enrolled panel needs a session, the password AND a current code
	for _, c := range []struct {
		name string
		rec  *httptest.ResponseRecorder
	}{
		{"password and a right code, no session", r.reenrollBegin(nil, honestAdminPass, r.code())},
		{"password and a recovery code, no session", r.reenrollBegin(nil, honestAdminPass, r.codes[0])},
		{"the bootstrap form with a made-up setup code", r.begin(loopback, honestAdminUser, honestAdminPass, "x")},
	} {
		if !sessionRequired(c.rec) {
			t.Errorf("%s: %d %q, want 401 session required", c.name, c.rec.Code, c.rec.Body.String())
		}
	}
	if r.store.recoveryRemaining() != 10 || r.setup != nil {
		t.Errorf("recovery remaining %d, setup code %v: an enrolled panel has none to give", r.store.recoveryRemaining(), r.setup)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// concurrency

func TestConcurrentConfirmsHaveExactlyOneWinner(t *testing.T) {
	r := newEnRig(t, false)
	a, secretA := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	b, secretB := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	type attempt struct {
		ticket string
		secret []byte
	}
	// the same ticket twice, and a second ticket: three requests at once, one enrollment
	jobs := []attempt{{a.Ticket, secretA}, {a.Ticket, secretA}, {b.Ticket, secretB}}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for _, j := range jobs {
		wg.Add(1)
		go func(j attempt) {
			defer wg.Done()
			rec := r.confirm(nil, j.ticket, r.proof(j.secret))
			if rec.Code == http.StatusOK {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(j)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d of 3 concurrent confirms won, want exactly 1", wins)
	}
	if r.sessions.count() != 1 || !r.store.Enrolled() {
		t.Errorf("sessions %d, enrolled %v", r.sessions.count(), r.store.Enrolled())
	}
}
