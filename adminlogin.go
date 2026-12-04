package main

// The login, the path list and the session gate of mode session-totp (SPEC D3, D4, D9).
//
// This file is the whole of the new auth chain. Mode "basic" does not touch it: main() builds the chain of
// authguard.go (buildAuthChain) exactly as before and only mode "session-totp" builds this one. If this chain
// is ever wrong, the way back is --admin.auth-mode=basic and a restart; nothing here changes how that mode
// answers, and a test (TestBasicModeStillServesWithNoSessionNoCookieNoTOTP) holds it.
//
// A request in mode session-totp is served when it carries a valid session, or when its path is on the closed
// list below and it meets that path's own condition. Nothing else is served.
//
//   - <base>ping                                       nothing (F20, unchanged)
//   - <base>api/data/certs/download, .../ccd/download  Basic, then the sync token and transport rule of the
//     handler itself (F16, F17, unchanged)
//   - <base>api/sync/last/try, .../successful, .../applied  Basic (F18)
//   - the metrics path                                 Basic (F19, owner's choice O4)
//
// Password-only access is GET and HEAD only. On every other path a Basic header is IGNORED: it is not
// compared, not counted in the lock, and the answer is 401 without WWW-Authenticate (so no browser pop-up).
// Not comparing it is what stops those paths from being a password oracle.
//
// The residual, named in the spec and not fixed here: the password-only paths remain a way to test a
// password without a code. They feed the same lock counter, so they give no extra guesses, but a correct
// password there is confirmed to the caller.
//
// Step 9 (D14), adminloginpage.go: the login page and GET api/session are answered by the chain itself (ownRoutes,
// adminenroll.go), before this gate, so they need no session and are NOT on the list above. A request for the panel's own
// page (the base URL or its index.html) without a session is a 302 to the login page; every other request without a
// session is the JSON 401. An answer of the application that this gate lets through carries X-Ovpn-Auth-Mode: session-totp.
//
// Audit lines (SPEC D10, the names and the throttles are in adminaudit.go): auth.session.login.ok, auth.session.login.fail,
// auth.totp.fail, auth.recovery.used, auth.session.logout and the refusal of the transport rule are written from here.
// The line says which factor failed; the answer never does. With --admin-audit.required a login whose line cannot be
// written is refused and no session is issued.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// adminLoginFailedBody is the one answer to every wrong combination of user name, password and code (D3). It
// says nothing about which of them was wrong, and a wrong user name, a wrong password, a wrong code, a
// replayed code and a code that is not six digits all get exactly these bytes. The only addition is the
// clock hint of D6, and that is given only to a request whose user name and password were right: before the
// password is known the caller gets the generic text, so a wrong password cannot be used to learn that a code was
// close to a time step. The drift itself is always in the audit line (auditLoginFailure), whatever the password was.
const (
	adminLoginFailedBody = "Login failed. Check the user name, the password and the code.\n"
	adminClockHintLine   = "If the code looks right, check the clock of your phone.\n"

	// adminCeilingBody is the 429 of a login with a six-digit code while the ceiling (D8 rule 2) has stopped code
	// checking. %s is the time left, from waitText. It is the same for every such login, right code or wrong.
	adminCeilingBody = "Too many wrong codes. Code checking is stopped for everyone. Try again in %s, or use a recovery code.\n"

	adminLoginPath  = "api/session/login"
	adminLogoutPath = "api/session/logout"

	// adminSessionRequiredBody is the answer to a request that needs a session and has none. It has no
	// WWW-Authenticate header: a browser must not offer its password pop-up for it.
	adminSessionRequiredBody = `{"status":"error","message":"a login session is required"}`
)

// sessionAuthConfig is what the chain of mode session-totp is built from.
type sessionAuthConfig struct {
	username, password string
	guard              *authGuard // the lock of the login; nil only in a test that does not look at it
	cfg                authConfig
	base               string // the base URL, with its trailing slash
	metricsPath        string
	sessions           *adminSessions
	totp               *totpStore
	allowInsecureHTTP  bool
	now                func() time.Time
	setup              *totpSetup   // the one-time setup code of the bootstrap state (D11); nil when a secret is enrolled
	notify             func(string) // sends one Telegram line (D10); nil in a test that does not look at it
}

type sessionAuth struct {
	sessionAuthConfig
	app          http.Handler
	passwordOnly http.Handler // Basic Auth, and the lock in front of it, for the paths on the list
	listed       map[string]bool
	cookieName   string
	refusedSeen  adminLoginThrottle  // log throttle of the 426 lines
	own          map[string]ownRoute // the paths this chain answers itself (adminenroll.go)
	tickets      *enrollTickets      // begun enrollments, in memory only
	enrollMu     sync.Mutex          // one confirm at a time: the ticket, the setup code and the write change together
}

// buildPanelAuthChain is main()'s one choice between the two chains. In mode basic it is buildAuthChain with the
// arguments main() always gave it: the session table and the TOTP store are not looked at, and no session, cookie
// or code exists. That is the way back from a broken session-totp: --admin.auth-mode=basic and a restart.
func buildPanelAuthChain(sessionMode bool, app http.Handler, sc sessionAuthConfig) (http.Handler, error) {
	if !sessionMode {
		return buildAuthChain(app, sc.username, sc.password, sc.guard, sc.cfg, sc.base+"ping"), nil
	}
	return buildSessionAuthChain(app, sc)
}

// buildSessionAuthChain is the counterpart of buildAuthChain for mode session-totp: the source allowlist
// (403 before anything else) outermost, then the session gate. It refuses to build without credentials: the
// list paths compare Basic, and a chain without credentials would serve them open.
func buildSessionAuthChain(app http.Handler, sc sessionAuthConfig) (http.Handler, error) {
	sa, err := newSessionAuth(app, sc)
	if err != nil {
		return nil, err
	}
	return adminAllowlistMiddleware(sa, sc.cfg.allow, sc.cfg.trustProxy), nil
}

// newSessionAuth is the session gate itself, without the source allowlist in front of it. buildSessionAuthChain
// wraps it; a test reads its list of routes.
func newSessionAuth(app http.Handler, sc sessionAuthConfig) (*sessionAuth, error) {
	if sc.username == "" || sc.password == "" {
		return nil, errors.New("the session-totp chain needs --basic.username and --basic.password")
	}
	if sc.sessions == nil || sc.totp == nil {
		return nil, errors.New("the session-totp chain needs the session table and the TOTP store")
	}
	if sc.now == nil {
		sc.now = time.Now
	}
	pingPath := sc.base + "ping"
	sa := &sessionAuth{sessionAuthConfig: sc, app: app, cookieName: adminSessionCookieName(sc.allowInsecureHTTP), tickets: newEnrollTickets()}
	sa.own = sa.ownRoutes()

	sa.listed = map[string]bool{
		sc.base + "api/sync/last/try":        true,
		sc.base + "api/sync/last/successful": true,
		sc.base + "api/sync/last/applied":    true,
		sc.base + downloadCertsApiUrl:        true,
		sc.base + downloadCcdApiUrl:          true,
	}
	if sc.metricsPath != "" {
		sa.listed[sc.metricsPath] = true
	}

	basic := basicAuthMiddleware(app, sc.username, sc.password, pingPath)
	if sc.guard != nil {
		sc.guard.setKeySpace(sessionKeySpace) // a lock earned here does not hold in mode basic (the way back)
		sa.passwordOnly = sc.guard.middleware(keepLockOnBasicSuccess(basic), sc.cfg.trustProxy, sc.cfg.allow, pingPath)
	} else {
		sa.passwordOnly = basic
	}
	return sa, nil
}

// keepLockOnBasicSuccess marks the lock attempt of a request so that a correct Basic comparison does not clear
// the entry (SPEC D8 rule 1): only a full login, password and code, clears it.
func keepLockOnBasicSuccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if at := authAttemptFrom(r); at != nil {
			marked := *at
			marked.keepOnSuccess = true
			r = r.WithContext(context.WithValue(r.Context(), authAttemptKey{}, &marked))
		}
		next.ServeHTTP(w, r)
	})
}

// passwordOnlyPath: the path is on the closed list and the method is GET or HEAD.
func (sa *sessionAuth) passwordOnlyPath(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && sa.listed[r.URL.Path]
}

// transportOK is rule D9 for this request, or true when --admin.allow-insecure-http turned the rule off.
func (sa *sessionAuth) transportOK(r *http.Request) bool {
	return sa.allowInsecureHTTP || requestSecure(r, sa.cfg.trustProxy)
}

func (sa *sessionAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == sa.base+"ping" {
		sa.app.ServeHTTP(w, r) // F20: no credentials, any method, as before
		return
	}
	if path == sa.base+adminLoginPath {
		sa.login(w, r)
		return
	}
	if rt, ok := sa.own[path]; ok { // the login page, the state, enrollment (adminenroll.go)
		sa.serveOwn(w, r, rt)
		return
	}

	cookies := sessionCookieValues(r, sa.cookieName)
	onList := sa.passwordOnlyPath(r)

	// Login, enrollment and every request that presents a session cookie must be secure; so must everything
	// that needs a session, because a request without a cookie is on its way to log in. Only the password-only
	// list keeps today's transport behaviour (the sync has its own rule, F16). Nothing is compared first.
	if (len(cookies) > 0 || !onList) && !sa.transportOK(r) {
		sa.refuseTransport(w, r)
		return
	}

	// While no secret is enrolled the panel is CLOSED (D11): no session is honoured, so nothing but the login page,
	// the enrollment and the password-only list is served. A session cannot exist then; this makes sure of it.
	if sa.totp.Enrolled() {
		for _, c := range cookies {
			if s, ok := sa.sessions.lookup(c); ok {
				r = withAuthWho(r, authKindSession, s.user)
				if path == sa.base+adminLogoutPath {
					sa.logout(w, r, c)
					return
				}
				w.Header().Set(adminAuthModeHeader, adminAuthModeSessionTOTP) // the frontend's cue that Log out exists (adminloginpage.go)
				sa.app.ServeHTTP(w, r)
				return
			}
		}
	}

	if onList {
		sa.passwordOnly.ServeHTTP(w, r)
		return
	}
	// No session and not on the list. The Authorization header, if any, was not read. A browser asking for the panel
	// itself goes to the login page (D14); every other path, the API above all, is the JSON 401 and never a redirect.
	if sa.isPanelPage(r) {
		sa.redirectToLogin(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(adminSessionRequiredBody))
}

// refuseTransport answers 426. The refusal is logged and recorded once per source per window, by the recorder every
// refusal uses (writeAuthRefusal): one decision for the log line and the audit line.
func (sa *sessionAuth) refuseTransport(w http.ResponseWriter, r *http.Request) {
	src := sessionSource(r, sa.cfg.trustProxy)
	if rec, skipped := sa.refusedSeen.shouldRecordFail(src, sa.now()); rec {
		log.Warnf("session-totp: plain HTTP refused with 426 remote=%s method=%s path=%s", r.RemoteAddr, r.Method, truncateRunes(r.URL.Path, 80))
		writeAuthRefusal(auditActTransportRefused, "", src, "plain HTTP refused: "+r.Method+" "+truncateRunes(r.URL.Path, 80), skipped)
	}
	h := w.Header()
	h.Set("Upgrade", "TLS/1.2, HTTP/1.1")
	h.Set("Connection", "Upgrade")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUpgradeRequired)
	_, _ = w.Write([]byte(adminPlainHTTPRefusal + "\n"))
}

// allowlisted: the source is inside --admin.allow-cidr. Such a source is trusted: never locked, never counted (F7).
func (sa *sessionAuth) allowlisted(r *http.Request) bool {
	addr, ok := clientAddr(r, sa.cfg.trustProxy)
	return ok && slices.ContainsFunc(sa.cfg.allow, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// credentialsMatch compares both the user name and the password, always both, in constant time, hashed first so
// that the length of the configured secrets does not leak (the comparison basicAuthMiddleware makes).
func (sa *sessionAuth) credentialsMatch(user, pass string) bool {
	wantUser, wantPass := sha256.Sum256([]byte(sa.username)), sha256.Sum256([]byte(sa.password))
	gotUser, gotPass := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(gotUser[:], wantUser[:])&subtle.ConstantTimeCompare(gotPass[:], wantPass[:]) == 1
}

// login is POST <base>api/session/login with the form fields username, password and code, in ONE request (D3).
// There is no "password accepted, waiting for the code" state: nothing half-authenticated exists. Both factors
// are evaluated whatever the first one gave, so the answer time does not tell either. One request is one
// attempt in the lock, whichever factor was wrong, and every wrong combination gets the same 401 text.
//
// Order: the transport rule (426, nothing compared), the same-origin check (403), the lock (429, before
// anything is compared), the ceiling (429 for a six-digit code, before anything is compared), then the comparison.
//
// The ceiling (D8 rule 2) counts a login with the right password and a wrong code, from any source, allowlisted
// ones included; it is the one thing here that an allowlisted source takes part in. While it has stopped code
// checking, a login with a six-digit code is refused with 429 and nothing is compared. A login whose code is not
// six digits is a recovery code attempt: it is still checked, because 80 bits cannot be guessed, so the owner
// is not shut out by the attacker.
//
// STEP 7 (D12) made the recovery code proper: its normal form (normalizeRecoveryCode), the Telegram line when one is
// used, the message for an unwritable state file (503, the code not used), and re-enrollment (adminenroll.go). A
// code that is not six digits is a recovery code attempt: it is hashed and offered to totpStore.consumeRecovery,
// which marks it used on disk before it counts and refuses when it cannot. That ordering is the security property:
// a crash must not leave a used code usable.
func (sa *sessionAuth) login(w http.ResponseWriter, r *http.Request) {
	if !sa.transportOK(r) {
		sa.refuseTransport(w, r)
		return
	}
	if !requireSameOriginPost(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	user, pass, code := r.PostFormValue("username"), r.PostFormValue("password"), r.PostFormValue("code")

	src := sessionSource(r, sa.cfg.trustProxy)
	var at *authAttempt
	if sa.guard != nil && !sa.allowlisted(r) {
		key := sa.guard.lockKey(src, user)
		if locked, wait := sa.guard.check(key); locked {
			sa.guard.refuseLocked(w, user, src, wait)
			return
		}
		at = &authAttempt{g: sa.guard, key: key, src: src}
	}
	_, sixDigits := normalizeTOTPCode(code)
	if sa.guard != nil && sixDigits {
		if stopped, wait := sa.guard.ceilingStopped(); stopped {
			sa.refuseCeiling(w, wait)
			return
		}
	}

	// both factors, always
	enrolled := sa.totp.Enrolled()
	credsOK := sa.credentialsMatch(user, pass)
	f := sa.checkSecondFactor(code, credsOK) // a recovery code is spent only by a login whose password is right
	if f.ok && sixDigits && sa.guard != nil {
		// A request that was already past the check above when another one began the stop: the code is not honoured.
		if stopped, wait := sa.guard.ceilingStopped(); stopped {
			sa.refuseCeiling(w, wait)
			return
		}
	}
	if credsOK {
		// A six-digit code was only compared so far. It is spent here, once the password is right and before the
		// session is issued, under the replay lock: a wrong password does not burn a good code, and of two requests
		// with one code exactly one gets in (the other is "replayed"). A refused request spends nothing.
		sa.spendCode(&f)
	}
	res, codeOK := f.res, f.ok

	h := w.Header()
	h.Set("Cache-Control", "no-store")
	if f.refused != nil {
		// The password and the recovery code were right and the use of the code could not be stored (D12): the
		// login is refused, the code is not used, and the operator is told why. Not a failure of the lock: nothing
		// was guessed. Only someone with the password and a right recovery code can see this answer.
		writeSessionText(w, http.StatusServiceUnavailable, adminRecoveryNotStoredBody)
		return
	}
	if !credsOK || !codeOK {
		log.Warnf("session-totp: login failed remote=%s", r.RemoteAddr) // the factor is in the audit line, never in the answer
		at.failed(r, user)                                              // nil-safe: the lock counts one attempt
		// D10: the line says which factor failed (the answer does not). It goes before the ceiling counts, so that the
		// attempt that tips it is written before auth.totp.locked.
		sa.auditLoginFailure(user, pass, code, src, credsOK, enrolled, sixDigits, f)
		if credsOK && enrolled && sa.guard != nil {
			// password right, code wrong: the one ceiling counter, whatever the source. In bootstrap there is no code
			// to guess, so a login there is a failure of the lock and nothing else.
			sa.guard.ceilingFail()
		}
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		body := adminLoginFailedBody
		if credsOK && res.ClockHint() { // the hint is for the owner: never before the password is right
			body += adminClockHintLine
		}
		_, _ = w.Write([]byte(body))
		return
	}

	token, err := sa.sessions.create(user, src)
	if err != nil {
		log.Errorf("session-totp: no session could be made: %v", err)
		http.Error(w, `{"status":"error"}`, http.StatusInternalServerError)
		return
	}
	if !sa.totp.currentEnrollment(f.enr) {
		// The second factor was replaced after the code was spent and before the session existed (a re-enrollment
		// ends every other session, and this one was made too late for that). It is not honoured. This holds for BOTH
		// proof kinds, against the enrollment the proof was compared with and spent in (f.enr): a recovery code is
		// spent at compare time, so a rotation can commit between that and this line, and the revoke of that rotation
		// never saw this session. A recovery login that nothing rotated is not affected: the identity is unchanged.
		sa.sessions.revoke(token)
		log.Warnf("session-totp: login refused remote=%s: the second factor was re-enrolled while it was in flight", r.RemoteAddr)
		writeSessionText(w, http.StatusUnauthorized, adminLoginFailedBody)
		return
	}
	// D10: the lines of a login are written before the session is handed out. With --admin-audit.required a line that
	// cannot be written refuses the login: the session is taken back, no cookie is set, and the lock is not cleared.
	secrets := auditSecrets(code, pass)
	auditErr := error(nil)
	factor := "totp"
	if f.recovery {
		factor = "recovery"
		auditErr = sa.auditRecoveryUsed(user, src, "to log in", f.remaining, secrets)
		sa.say(recoveryUsedNotice(src, f.remaining)) // the code is spent whatever the trail says: the owner is told
	}
	if err := recordTOTPLine(sessionActor(user), auditActSessionLoginOK, user, src, true, "login accepted, second factor: "+factor, secrets); err != nil && auditErr == nil {
		auditErr = err
	}
	if auditErr != nil && auditRequired() {
		sa.sessions.revoke(token)
		body := adminAuditRequiredLoginBody
		if f.recovery {
			body = adminAuditRecoverySpentNote + body
		}
		writeSessionText(w, http.StatusInternalServerError, body)
		return
	}
	at.succeeded() // only a full login clears the entry (D8 rule 1)
	// signal 1 (alerts.go): a session is granted exactly where its cookie is handed out
	panelAlerts.sessionLogin(src)
	http.SetCookie(w, adminSessionCookie(sa.base, token, sa.allowInsecureHTTP))
	w.WriteHeader(http.StatusNoContent)
}

// refuseCeiling is the 429 of a login with a code while the ceiling has stopped code checking.
func (sa *sessionAuth) refuseCeiling(w http.ResponseWriter, wait time.Duration) {
	secs := int((wait + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	// D10: nothing is recorded per refused request here; the stop itself is auth.totp.locked (authguard.go).
	h := w.Header()
	h.Set("Retry-After", strconv.Itoa(secs))
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusTooManyRequests)
	fmt.Fprintf(w, adminCeilingBody, waitText(secs))
}

// logout is POST <base>api/session/logout of a request that already carries a valid session: it deletes the
// session on the server and clears the cookie.
func (sa *sessionAuth) logout(w http.ResponseWriter, r *http.Request, token string) {
	if !requireSameOriginPost(w, r) {
		return
	}
	sa.sessions.revoke(token)
	who, _ := authWhoFrom(r)
	_ = recordTOTPLine(sessionActor(who.User), auditActSessionLogout, who.User, sessionSource(r, sa.cfg.trustProxy), true, "session ended by the user", nil)
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, adminSessionCookie(sa.base, "", sa.allowInsecureHTTP))
	w.WriteHeader(http.StatusNoContent)
}
