package main

// Bootstrap, enrollment, recovery codes and re-enrollment of mode session-totp (SPEC D11, D12).
//
// BOOTSTRAP IS CLOSED, NOT OPEN (D11). Mode on and no secret: the chain serves the login page, the password-only
// list of D4 and nothing else. A session is not honoured while no secret is enrolled (sessionOf, and the session
// branch of sessionAuth.ServeHTTP): even a session that somehow existed would open nothing. That is the one rule
// of this file that must never be relaxed; a bootstrap state that serves the panel is a hole.
//
// THE SETUP CODE (D11). At start, with no secret, the panel makes a one-time code of 128 random bits, prints it
// ONCE in its own log (startTOTPBootstrap), and sends a Telegram line that does not hold it. It lives in memory,
// for 15 minutes or until an enrollment has been written; a restart makes a new one. Only its SHA-256 is kept, so
// no function of this process can print it a second time, and no endpoint returns it. Enrollment needs the user
// name, the password AND the setup code: reading the log needs the host, so a stolen password alone cannot enroll a
// phone. A wrong setup code is a failure in the lock like any other.
//
// THE TWO STEPS (D11, D14 contract):
//
//	enroll/begin    bootstrap: username, password, setup_code. Re-enrollment (needs a session): password and a
//	                current code or a recovery code. Answer: the new secret as text and as an otpauth:// link
//	                (a QR code of the same string, O7: a data: URL), and a ticket. NOTHING is written to disk and nothing changes in memory.
//	enroll/confirm  ticket and one valid code of the NEW secret: the proof that the app works. Only then the state
//	                file is written (totpStore.enroll writes first and changes nothing when it cannot), the ten
//	                recovery codes are returned once, and only then the session starts (bootstrap) or every other
//	                session ends (re-enrollment).
//
// The ticket is 256 random bits, kept as a hash in memory for 10 minutes, and works once: a wrong code leaves it in
// place so a mistyped digit does not cost a restart (the lock bounds the tries), a written enrollment removes it,
// and a write that fails leaves it so the operator can retry once the directory is writable. A ticket of a
// re-enrollment is bound to the session that began it.
//
// RECOVERY CODES (D12). Ten, 80 random bits each, written XXXX-XXXX-XXXX-XXXX (base32), shown once, stored only as
// SHA-256 hashes. One works in place of the six-digit code and is marked used on disk before the session is
// issued (totpStore.consumeRecovery; when the write fails the login is refused). A recovery code spent at the begin
// of a re-enrollment is spent even if the operator never confirms: it was proof, and it is stored as used.
//
// NO REMOTE RESET (O8, binding). There is no route that resets, clears, disables or replaces the second factor
// without a session AND the password AND a current code or recovery code, and none that works from the host's
// absence. "Everything lost" is: stop the panel, delete admin-totp.json, start it. TestNoRemoteResetExists lists
// every route of the panel and of this chain and fails when a new one appears.
//
// One admin (F1): the panel has one account, one secret and one set of recovery codes. Nothing here has a user
// table.
//
// The audit names of D10 are in adminaudit.go; the lines of this file are marked by what they write. The Telegram lines of
// this step are the ones D10 lists for enrollment and recovery (and the start-up line of D11).
//
// Step 9 (D14), adminloginpage.go: the login page proper and GET api/session (the state: mode, enrolled,
// authenticated, nothing else). The QR code of the enrollment (adminqr.go) is carried in the answer of enroll/begin.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	totpSetupLifetime  = 15 * time.Minute
	totpSetupBytes     = 16 // 128 bits
	totpTicketLifetime = 10 * time.Minute
	totpTicketLimit    = 8
	totpRecoveryCount  = 10
	totpRecoveryBytes  = 10 // 80 bits, 16 base32 characters
	totpIssuer         = "ovpn-admin"

	adminLoginPagePath     = "login"
	adminSessionStatePath  = "api/session"
	adminEnrollBeginPath   = "api/session/enroll/begin"
	adminEnrollConfirmPath = "api/session/enroll/confirm"

	// adminEnrollFailedBody is the one answer to every refused enrollment step: a wrong user name, password or
	// setup code, an expired setup code, no such ticket. It names no factor.
	adminEnrollFailedBody = "Enrollment failed. Check the user name, the password and the setup code. The setup code is in the panel's log and lasts 15 minutes; a restart of the panel makes a new one.\n"
	// adminReenrollFailedBody: the re-enrollment of a logged-in operator, whose proof is the password and a code.
	adminReenrollFailedBody = "Re-enrollment failed. Check the password and the code.\n"
	// adminConfirmFailedBody: the code that proves the new app is wrong, or the ticket is gone.
	adminConfirmFailedBody = "That code does not match the new secret, or the enrollment has expired. Nothing was changed. Check the app, then try again; if the ticket expired, start the enrollment again.\n"
	// adminRecoveryNotStoredBody is what a login or re-enrollment says when the recovery code was right and its use
	// could not be written. It is only ever sent to someone with the right password and a right recovery code.
	adminRecoveryNotStoredBody = "The recovery code was NOT used and you are not logged in: the panel cannot write its TOTP state file, and a recovery code must be stored as used before it counts. The reason is in the panel's log. Make the state directory writable and try again, or use a code from your phone.\n"

	totpUnenrolledNotice = "ovpn-admin: the panel started with the second factor on and no secret enrolled. It is closed until someone enrolls with the setup code printed in the panel's log (it lasts 15 minutes; a restart makes a new one). " +
		"A first run and a state directory that was reset look the same: if you did not expect this, the state directory may have been reset."
)

// ---- the setup code ----

// totpSetup is the one-time code of the bootstrap state. Only its hash is kept.
type totpSetup struct {
	mu      sync.Mutex
	hash    [sha256.Size]byte
	expires time.Time
	used    bool
}

// newTOTPSetup makes a setup code of 128 random bits, written as eight groups of four hex digits. The text is
// returned once, here, for the caller to print; the struct keeps only its hash.
func newTOTPSetup(now time.Time) (*totpSetup, string, error) {
	raw := make([]byte, totpSetupBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	h := hex.EncodeToString(raw)
	groups := make([]string, 0, 8)
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return &totpSetup{hash: sha256.Sum256([]byte(h)), expires: now.Add(totpSetupLifetime)}, strings.Join(groups, "-"), nil
}

func normalizeSetupCode(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(s))
}

// valid: the code is the setup code, it has not been used and it has not expired. The comparison is in constant
// time and happens whatever the other checks say. A nil setup (an enrolled panel) is never valid.
func (s *totpSetup) valid(code string, now time.Time) bool {
	got := sha256.Sum256([]byte(normalizeSetupCode(code)))
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	same := subtle.ConstantTimeCompare(got[:], s.hash[:]) == 1
	return same && !s.used && now.Before(s.expires)
}

// open: the setup code can still be used (not used, not expired).
func (s *totpSetup) open(now time.Time) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.used && now.Before(s.expires)
}

// consume ends the setup code: an enrollment was written.
func (s *totpSetup) consume() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.used = true
	s.mu.Unlock()
}

// startTOTPBootstrap is what start does in mode session-totp with no secret: it makes the setup code, prints it
// ONCE in the log, and sends the Telegram line (which does not hold the code). A first run, a reset state
// directory and a damaged file moved aside all end here, and the panel does not say which.
func startTOTPBootstrap(now time.Time, notify func(string)) (*totpSetup, error) {
	setup, code, err := newTOTPSetup(now)
	if err != nil {
		return nil, err
	}
	// logAlways, not log.Warnf: this line is the only way into a closed panel, and --log.level=error used to drop it
	// (a start with no output and no way in). It keeps the log's output and format and ignores the level. The audit
	// line and the Telegram line below do not hold it.
	logAlways("session-totp: SETUP CODE %s (one time, kept in memory, valid for %s from now or until an enrollment is written; "+
		"enter it with the user name and the password on the login page to enroll the authenticator app; a restart makes a new one)", code, totpSetupLifetime)
	// D10: auth.totp.unenrolled. By the system, written with the trail, so this is called after the trail is open
	// (main.go). The line holds no code: the setup code is in the log line above and nowhere else.
	_ = adminAudit.system(auditActTOTPUnenrolled, auditTOTPTarget, true,
		"started with the second factor on and no secret enrolled: the panel is closed until an enrollment with the setup code; a first run and a reset state directory look the same")
	if notify != nil {
		notify(totpUnenrolledNotice)
	}
	return setup, nil
}

// ---- recovery codes ----

// newRecoveryCodes makes n codes of 80 random bits and their hashes, in the same order.
func newRecoveryCodes(n int) (codes, hashes []string, err error) {
	seen := map[string]bool{}
	for len(codes) < n {
		raw := make([]byte, totpRecoveryBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		s := totpBase32.EncodeToString(raw) // 80 bits: exactly 16 characters, no padding
		code := s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
		h := totpRecoveryHash(code)
		if seen[h] {
			continue
		}
		seen[h] = true
		codes = append(codes, code)
		hashes = append(hashes, h)
	}
	return codes, hashes, nil
}

// normalizeRecoveryCode is the form a recovery code is hashed in: upper case, grouped XXXX-XXXX-XXXX-XXXX, so that
// it can be typed with or without the hyphens, in any case, and with spaces. Anything that is not 16 characters
// after that is hashed as given (trimmed): it matches nothing, and that is the answer.
func normalizeRecoveryCode(s string) string {
	t := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(s))
	if len(t) != 16 {
		return strings.TrimSpace(s)
	}
	return t[0:4] + "-" + t[4:8] + "-" + t[8:12] + "-" + t[12:16]
}

// totpOtpauthURL is the link that opens an authenticator app. SHA1, 6 digits, 30 s are the defaults of the apps
// and are written out anyway.
func totpOtpauthURL(secretB32, user string) string {
	q := url.Values{"secret": {secretB32}, "issuer": {totpIssuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(totpIssuer+":"+user) + "?" + q.Encode()
}

// ---- tickets ----

// enrollTicket is one begun enrollment: the new secret, held in memory only until it has been proven.
type enrollTicket struct {
	user     string
	secret   []byte
	reenroll bool
	session  [sha256.Size]byte // re-enrollment: the session that began it
	// gen is the enrollment generation the ticket was issued against (totpStore.generation; 0 in bootstrap, where
	// nothing is enrolled). A confirm refuses a ticket whose generation is no longer the current one.
	gen     uint64
	expires time.Time
	seq     uint64
}

type enrollTickets struct {
	mu  sync.Mutex
	seq uint64
	m   map[[sha256.Size]byte]*enrollTicket
}

func newEnrollTickets() *enrollTickets {
	return &enrollTickets{m: map[[sha256.Size]byte]*enrollTicket{}}
}

func (t *enrollTickets) purgeLocked(now time.Time) {
	for k, e := range t.m {
		if !now.Before(e.expires) {
			delete(t.m, k)
		}
	}
}

// create stores a ticket and returns its value (256 random bits). Expired tickets go first; past the limit the
// oldest goes.
func (t *enrollTickets) create(e enrollTicket, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked(now)
	for len(t.m) >= totpTicketLimit {
		var oldestKey [sha256.Size]byte
		var oldest *enrollTicket
		for k, v := range t.m {
			if oldest == nil || v.seq < oldest.seq {
				oldestKey, oldest = k, v
			}
		}
		delete(t.m, oldestKey)
	}
	t.seq++
	e.seq = t.seq
	e.expires = now.Add(totpTicketLifetime)
	t.m[sha256.Sum256([]byte(token))] = &e
	return token, nil
}

func (t *enrollTickets) peek(token string, now time.Time) (enrollTicket, bool) {
	if token == "" {
		return enrollTicket{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[sha256.Sum256([]byte(token))]
	if !ok || !now.Before(e.expires) {
		return enrollTicket{}, false
	}
	return *e, true
}

func (t *enrollTickets) remove(token string) {
	t.mu.Lock()
	delete(t.m, sha256.Sum256([]byte(token)))
	t.mu.Unlock()
}

// invalidateBefore drops every ticket issued against an older generation than gen. It runs when an enrollment has
// been written: every other outstanding ticket, of the same session or of another, belongs to a secret that is gone.
func (t *enrollTickets) invalidateBefore(gen uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for k, e := range t.m {
		if e.gen < gen {
			delete(t.m, k)
			n++
		}
	}
	return n
}

func (t *enrollTickets) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// ---- the paths the chain answers itself ----

type ownRoute struct {
	method string
	h      http.HandlerFunc
}

// ownRoutes is the closed list of paths sessionAuth answers by itself, besides ping, the login and the logout.
// Dispatch and the enumeration of Routes read this one table.
func (sa *sessionAuth) ownRoutes() map[string]ownRoute {
	return map[string]ownRoute{
		sa.base + adminLoginPagePath:     {http.MethodGet, sa.loginPage},
		sa.base + adminSessionStatePath:  {http.MethodGet, sa.sessionState},
		sa.base + adminEnrollBeginPath:   {http.MethodPost, sa.enrollBegin},
		sa.base + adminEnrollConfirmPath: {http.MethodPost, sa.enrollConfirm},
	}
}

// Routes is every path the chain itself answers, as "METHOD path", sorted. A path that is not in this list and not
// registered by the panel's mux is refused without a session.
func (sa *sessionAuth) Routes() []string {
	out := []string{
		http.MethodPost + " " + sa.base + adminLoginPath,
		http.MethodPost + " " + sa.base + adminLogoutPath,
	}
	for p, r := range sa.own {
		out = append(out, r.method+" "+p)
	}
	sort.Strings(out)
	return out
}

// serveOwn answers one of the paths above. Every one of them needs the transport rule, whatever the session.
func (sa *sessionAuth) serveOwn(w http.ResponseWriter, r *http.Request, rt ownRoute) {
	if !sa.transportOK(r) {
		sa.refuseTransport(w, r)
		return
	}
	if r.Method != rt.method {
		w.Header().Set("Allow", rt.method)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rt.h(w, r)
}

func (sa *sessionAuth) say(text string) {
	if sa.notify != nil {
		sa.notify(text)
	}
}

// sessionOf is the live session of a request, if any. While no secret is enrolled there is none: bootstrap is
// closed, and a session is not honoured in it.
func (sa *sessionAuth) sessionOf(r *http.Request) (string, adminSession, bool) {
	if !sa.totp.Enrolled() {
		return "", adminSession{}, false
	}
	for _, c := range sessionCookieValues(r, sa.cookieName) {
		if s, ok := sa.sessions.lookup(c); ok {
			return c, s, true
		}
	}
	return "", adminSession{}, false
}

// attempt applies the lock to a request about user, the way the login does: a locked pair is answered 429 here
// (ok false); an allowlisted source is never locked and never counted (at nil, which is safe to use).
func (sa *sessionAuth) attempt(w http.ResponseWriter, r *http.Request, user, src string) (*authAttempt, bool) {
	if sa.guard == nil || sa.allowlisted(r) {
		return nil, true
	}
	key := sa.guard.lockKey(src, user)
	if locked, wait := sa.guard.check(key); locked {
		sa.guard.refuseLocked(w, user, src, wait)
		return nil, false
	}
	return &authAttempt{g: sa.guard, key: key, src: src}, true
}

func writeSessionJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSessionText(w http.ResponseWriter, status int, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// secondFactorResult is what the second factor of one request came to.
type secondFactorResult struct {
	ok        bool
	recovery  bool // the code was a recovery code, now stored as used
	remaining int  // recovery codes left, when recovery
	res       totpResult
	refused   error // a right recovery code whose use could not be stored: the request is refused
	// enr is the enrollment the proof was checked against, whichever kind it was: the one verify compared a six-digit
	// code with, the one consumeRecoveryFor spent a recovery code in. The login asks the store whether it is still
	// current just before it hands a session out (Auditor residual 1), so both kinds are held to one rule.
	enr *totpEnrollment
}

// checkSecondFactor tests a code, six digits or a recovery code, the way the login does. NEITHER kind is spent
// unless the password was right (credsOK), so a wrong password cannot burn one.
//
// A recovery code is spent here, when credsOK: the use is stored before it counts (totpStore.consumeRecovery), and
// when that fails, refused is set and ok is false. A six-digit code is only COMPARED here (totpStore.verify): f.ok
// says it matched a fresh step, and nothing is spent. The caller spends it with spendCode, after the password
// is known to be right and before anything is issued. Both factors are still evaluated whatever the first gave.
func (sa *sessionAuth) checkSecondFactor(code string, credsOK bool) secondFactorResult {
	_, sixDigits := normalizeTOTPCode(code)
	res := sa.totp.verify(code, sa.now())
	f := secondFactorResult{ok: res.OK, res: res, enr: res.enr}
	if !sixDigits && credsOK {
		enr, ok, remaining, err := sa.totp.consumeRecoveryFor(totpRecoveryHash(normalizeRecoveryCode(code)))
		if err != nil {
			log.Errorf("session-totp: a recovery code was refused because its use could not be stored: %v", err)
			f.refused = err
		}
		f.ok, f.recovery, f.remaining, f.enr = ok, ok, remaining, enr
	}
	return f
}

// spendCode is the second half of a six-digit code: it takes the matched step, under the replay lock, once the
// credentials are known to be valid and before the session (or the ticket) is issued. Of two requests that matched
// one code exactly one spends it; the other becomes a failure (replayed), and so does a code that matched an
// enrollment that has been replaced meanwhile (stale). A recovery code was spent in checkSecondFactor.
func (sa *sessionAuth) spendCode(f *secondFactorResult) {
	if !f.ok || f.recovery {
		return
	}
	res := sa.totp.commit(f.res)
	if res.PersistErr != nil {
		log.Errorf("session-totp: the accepted code could not be stored, logins keep working and a restart waits for the next code: %v", res.PersistErr)
	}
	f.res, f.ok = res, res.OK
}

func recoveryUsedNotice(src string, remaining int) string {
	return fmt.Sprintf("ovpn-admin: a recovery code was used to log in to the panel from %s. %d recovery codes remain.", src, remaining)
}

// sendPanelNotice is the sender of the Telegram lines of this file, the way sendCeilingAlert sends its line: it
// logs the text, and sends it when Telegram is configured, without blocking the request. The texts hold no
// code, no secret and no user name; an address is allowed (D10).
func sendPanelNotice(text string) {
	log.Warn(text)
	cfg, why := telegramConfigFromEnv()
	if !cfg.enabled {
		log.Warnf("session-totp: no Telegram line sent: %s", why)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), floodTelegramTimeout)
		defer cancel()
		if err := telegramSend(ctx, cfg, text); err != nil {
			log.Errorf("session-totp: the Telegram line was not sent: %v", err)
		}
	}()
}

// ---- enroll/begin ----

func (sa *sessionAuth) enrollBegin(w http.ResponseWriter, r *http.Request) {
	if !requireSameOriginPost(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if !sa.totp.Enrolled() {
		sa.bootstrapBegin(w, r)
		return
	}
	sa.reenrollBegin(w, r)
}

// beginAnswer makes the secret and the ticket and answers 200. Nothing is written anywhere: the secret exists in
// memory, in the ticket, until the operator has proven the app with a valid code.
func (sa *sessionAuth) beginAnswer(w http.ResponseWriter, user string, reenroll bool, session [sha256.Size]byte, gen uint64) {
	secret, err := newTOTPSecret()
	if err != nil {
		log.Errorf("session-totp: no secret could be made: %v", err)
		http.Error(w, `{"status":"error"}`, http.StatusInternalServerError)
		return
	}
	token, err := sa.tickets.create(enrollTicket{user: user, secret: secret, reenroll: reenroll, session: session, gen: gen}, sa.now())
	if err != nil {
		log.Errorf("session-totp: no ticket could be made: %v", err)
		http.Error(w, `{"status":"error"}`, http.StatusInternalServerError)
		return
	}
	b32 := totpSecretBase32(secret)
	otpauth := totpOtpauthURL(b32, user)
	answer := map[string]string{"secret": b32, "otpauth": otpauth, "ticket": token}
	// D14, O7: the same string as a picture. When it cannot be drawn the answer has no "qr" key and the page shows the
	// text and the link, which are the same secret, so the operator can still enroll.
	if qrURL, err := totpQRDataURL(otpauth); err != nil {
		log.Errorf("session-totp: the QR code could not be drawn, the answer carries the secret as text and as a link only: %v", err)
	} else {
		answer["qr"] = qrURL
	}
	writeSessionJSON(w, http.StatusOK, answer)
}

// bootstrapBegin: user name, password AND the setup code, all compared whatever the first one gave. Any wrong
// one is a failure in the lock; the answer names none of them.
func (sa *sessionAuth) bootstrapBegin(w http.ResponseWriter, r *http.Request) {
	user, pass, setupCode := r.PostFormValue("username"), r.PostFormValue("password"), r.PostFormValue("setup_code")
	src := sessionSource(r, sa.cfg.trustProxy)
	at, ok := sa.attempt(w, r, user, src)
	if !ok {
		return
	}
	credsOK := sa.credentialsMatch(user, pass)
	setupOK := sa.setup.valid(setupCode, sa.now())
	if !credsOK || !setupOK {
		log.Warnf("session-totp: enrollment refused remote=%s", r.RemoteAddr) // the factor is in the audit line, never in the answer
		at.failed(r, user)
		// D10: auth.session.login.fail, throttled like every password failure; the line says which one was wrong
		var which []string
		if !credsOK {
			which = append(which, "user name or password rejected")
		}
		if !setupOK {
			which = append(which, "setup code rejected (wrong, used or expired)")
		}
		recordTOTPLineThrottled(claimedActor(user), auditActSessionLoginFail, user, src,
			"enrollment refused: "+strings.Join(which, "; "), auditSecrets(pass, setupCode))
		writeSessionText(w, http.StatusUnauthorized, adminEnrollFailedBody)
		return
	}
	sa.beginAnswer(w, user, false, [sha256.Size]byte{}, 0) // nothing is enrolled: generation 0
}

// reenrollBegin: a logged-in operator gives the password AND a current code or a recovery code again. It is the
// login's second factor with the same lock, the same ceiling and the same single use; a wrong code with the right
// password counts in the ceiling like a wrong code at the login.
func (sa *sessionAuth) reenrollBegin(w http.ResponseWriter, r *http.Request) {
	token, sess, ok := sa.sessionOf(r)
	if !ok {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(adminSessionRequiredBody))
		return
	}
	pass, code := r.PostFormValue("password"), r.PostFormValue("code")
	// The generation the ticket will be bound to is read BEFORE the proof is checked: if the enrollment is replaced
	// while this request is in flight, the ticket carries the old generation and the confirm refuses it.
	gen := sa.totp.generation()
	src := sessionSource(r, sa.cfg.trustProxy)
	at, ok := sa.attempt(w, r, sess.user, src)
	if !ok {
		return
	}
	_, sixDigits := normalizeTOTPCode(code)
	if sa.guard != nil && sixDigits {
		if stopped, wait := sa.guard.ceilingStopped(); stopped {
			sa.refuseCeiling(w, wait)
			return
		}
	}
	credsOK := sa.credentialsMatch(sess.user, pass)
	f := sa.checkSecondFactor(code, credsOK)
	if f.ok && sixDigits && sa.guard != nil {
		if stopped, wait := sa.guard.ceilingStopped(); stopped {
			sa.refuseCeiling(w, wait)
			return
		}
	}
	if f.refused != nil {
		writeSessionText(w, http.StatusServiceUnavailable, adminRecoveryNotStoredBody)
		return
	}
	if credsOK {
		sa.spendCode(&f) // a six-digit code is spent only by a request whose password is right
	}
	if !credsOK || !f.ok {
		log.Warnf("session-totp: re-enrollment refused remote=%s", r.RemoteAddr)
		at.failed(r, sess.user)
		if credsOK && sa.guard != nil {
			sa.guard.ceilingFail() // password right, code wrong: the one ceiling counter, as at the login
		}
		// D10: auth.totp.enroll (fail); the line says which factor (the password, or the way the code failed)
		detail := "re-enrollment refused: "
		if !credsOK {
			detail += "password rejected"
			if !f.ok {
				detail += "; code also rejected: " + codeFailureDetail(sixDigits, f.res)
			}
		} else {
			detail += "code rejected: " + codeFailureDetail(sixDigits, f.res)
		}
		_ = recordTOTPLine(sessionActor(sess.user), auditActTOTPEnroll, sess.user, src, false, detail, auditSecrets(pass, code))
		body := adminReenrollFailedBody
		if credsOK && f.res.ClockHint() { // as at the login: the hint is given only after the password is right
			body += adminClockHintLine
		}
		writeSessionText(w, http.StatusUnauthorized, body)
		return
	}
	if f.recovery {
		// D10: auth.recovery.used, with how many remain
		_ = sa.auditRecoveryUsed(sess.user, src, "to re-enroll", f.remaining, auditSecrets(pass, code))
		sa.say(recoveryUsedNotice(src, f.remaining))
	}
	sa.beginAnswer(w, sess.user, true, adminSessionKey(token), gen)
}

// ---- enroll/confirm ----

// enrollConfirm checks one code of the NEW secret. Only a valid code writes anything. The ticket is peeked first
// (its user name keys the lock), then everything that changes state happens under enrollMu.
func (sa *sessionAuth) enrollConfirm(w http.ResponseWriter, r *http.Request) {
	if !requireSameOriginPost(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	tokenForm, code := r.PostFormValue("ticket"), r.PostFormValue("code")
	now := sa.now()
	tk, ok := sa.tickets.peek(tokenForm, now)
	if !ok {
		writeSessionText(w, http.StatusUnauthorized, adminConfirmFailedBody)
		return
	}
	var sessToken string
	if tk.reenroll {
		tok, _, ok := sa.sessionOf(r)
		if !ok || adminSessionKey(tok) != tk.session {
			h := w.Header()
			h.Set("Content-Type", "application/json")
			h.Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(adminSessionRequiredBody))
			return
		}
		sessToken = tok
	}
	src := sessionSource(r, sa.cfg.trustProxy)
	at, ok := sa.attempt(w, r, tk.user, src)
	if !ok {
		return
	}
	// the proof: a fresh replay rule for the new secret, so that any code of the accepted window counts once
	res := totpCheck(tk.secret, code, now, &totpReplay{highest: -1, used: map[string]bool{}})
	if !res.OK {
		log.Warnf("session-totp: the code that proves the new secret was refused remote=%s", r.RemoteAddr)
		at.failed(r, tk.user)
		// D10: auth.totp.enroll (fail). The code is not in the line, only the way it failed. A bootstrap enrollment has no
		// session yet: its actor is the claim of the ticket, not a proof.
		_ = recordTOTPLine(enrollActor(tk), auditActTOTPEnroll, tk.user, src, false, "enrollment proof rejected: "+res.Detail(), auditSecrets(code))
		body := adminConfirmFailedBody
		if res.ClockHint() {
			body += adminClockHintLine
		}
		writeSessionText(w, http.StatusUnauthorized, body)
		return
	}

	sa.enrollMu.Lock()
	defer sa.enrollMu.Unlock()
	// Everything that decides is revalidated here, under the lock that serialises every write, against a fresh
	// clock: the ticket (another request may have used it, or it may have expired while the proof was checked),
	// the generation it was issued against (a rotation since then makes it stale), and, for a re-enrollment, the
	// session (another rotation ends every other session).
	now = sa.now()
	tk, still := sa.tickets.peek(tokenForm, now)
	if !still {
		writeSessionText(w, http.StatusUnauthorized, adminConfirmFailedBody) // another request used it first
		return
	}
	if tk.gen != sa.totp.generation() {
		log.Warnf("session-totp: a stale enrollment ticket was refused remote=%s: the second factor was replaced since it was issued", r.RemoteAddr)
		_ = recordTOTPLine(enrollActor(tk), auditActTOTPEnroll, tk.user, src, false,
			"enrollment proof refused: the second factor was replaced since this ticket was issued (stale ticket); nothing was changed", auditSecrets(code))
		sa.tickets.remove(tokenForm)
		writeSessionText(w, http.StatusUnauthorized, adminConfirmFailedBody)
		return
	}
	if tk.reenroll {
		tok, _, ok := sa.sessionOf(r)
		if !ok || adminSessionKey(tok) != tk.session {
			h := w.Header()
			h.Set("Content-Type", "application/json")
			h.Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(adminSessionRequiredBody))
			return
		}
		sessToken = tok
	}
	if !tk.reenroll && (sa.totp.Enrolled() || !sa.setup.open(now)) {
		writeSessionText(w, http.StatusUnauthorized, adminEnrollFailedBody) // enrolled meanwhile, or the setup code ended
		return
	}
	codes, hashes, err := newRecoveryCodes(totpRecoveryCount)
	if err != nil {
		log.Errorf("session-totp: no recovery codes could be made: %v", err)
		http.Error(w, `{"status":"error"}`, http.StatusInternalServerError)
		return
	}
	if err := sa.totp.enroll(tk.secret, hashes, now); err != nil {
		// nothing changed: the old state (or none) stands, the ticket stays so a retry works once the directory is writable
		log.Errorf("session-totp: enrollment not stored: %v", err)
		_ = recordTOTPLine(enrollActor(tk), auditActTOTPEnroll, tk.user, src, false, "enrollment not stored, nothing changed: "+firstLine(err.Error()), auditSecrets(code))
		writeSessionJSON(w, http.StatusInternalServerError, map[string]string{"status": "error",
			"message": "Nothing was changed: the enrollment could not be stored. " + err.Error()})
		return
	}
	sa.tickets.remove(tokenForm)
	// the enrollment is written and has a new generation: every other ticket was issued against a secret that is gone
	sa.tickets.invalidateBefore(sa.totp.generation())

	if tk.reenroll {
		ended := sa.sessions.revokeOthers(sessToken)
		at.succeeded()
		// D10: auth.totp.enroll (ok). The state file is written already, so a trail that cannot take the line does not undo it.
		_ = recordTOTPLine(sessionActor(tk.user), auditActTOTPEnroll, tk.user, src, true,
			"re-enrollment: the secret and the recovery codes were replaced; "+plural(ended, "other session")+" ended", auditSecrets(code))
		sa.say(fmt.Sprintf("ovpn-admin: the second factor of the panel login was re-enrolled from %s: the secret and the recovery codes were replaced and %s ended.", src, plural(ended, "other session")))
		writeSessionJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
		return
	}

	sa.setup.consume()
	at.succeeded()
	enrollErr := recordTOTPLine(sessionActor(tk.user), auditActTOTPEnroll, tk.user, src, true,
		"first enrollment: a secret and "+plural(totpRecoveryCount, "recovery code")+" were stored; the session starts", auditSecrets(code))
	sa.say(fmt.Sprintf("ovpn-admin: a second factor was enrolled for the panel login from %s.", src))
	if enrollErr != nil && auditRequired() {
		// --admin-audit.required: no session without its line. The enrollment is on disk and its codes are shown (they
		// cannot be shown again), so the answer carries them; the operator logs in afterwards, which needs the same trail.
		writeSessionJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes,
			"notice": "No session was started: the audit record of the enrollment could not be written and --admin-audit.required is on. Keep these codes, fix the trail, then log in."})
		return
	}
	// the codes are made and stored; only now does the session start
	if tok, err := sa.sessions.create(tk.user, src); err != nil {
		log.Errorf("session-totp: no session could be made after the enrollment: %v", err)
	} else {
		panelAlerts.sessionLogin(src) // signal 1 (alerts.go): the second place a session cookie is handed out
		http.SetCookie(w, adminSessionCookie(sa.base, tok, sa.allowInsecureHTTP))
	}
	writeSessionJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}
