package main

// Step 8 of the v0.3.0 TOTP work: the audit names and the Telegram lines (SPEC D10).
//
// Rows of SPEC.md that earlier steps could not close without these lines, closed here:
//
//	T-N1   right password, wrong code     auth.totp.fail, detail "wrong code":                       TestD10TOTPFailLineSaysWhichFailure
//	T-N1b  wrong password, right code     auth.session.login.fail, detail names the factor:         TestD10LoginFailLine
//	T-N2   replayed code                  auth.totp.fail, detail "replayed":                          TestD10TOTPFailLineSaysWhichFailure
//	T-N3b  drifted code                   auth.totp.fail, detail names the distance:                  TestD10TOTPFailLineSaysWhichFailure
//	T-B4   full enrollment                auth.totp.enroll (ok, and the fail variants):               TestD10EnrollLines
//	T-B5   start with no secret           auth.totp.unenrolled; wrong setup code is login.fail:       TestD10UnenrolledLine, TestD10LoginFailLineBootstrap
//	T-L4   the ceiling                    auth.totp.locked, one Telegram call:                        TestD10LockedLine
//	T-R1   recovery code                  auth.recovery.used with the remaining count:                TestD10RecoveryUsedLineCarriesTheRemainingCount
//
// One test per action name (the nine names of adminaudit.go), then the rules that cut across them: the two throttles and why
// they differ, --admin-audit.required, the redaction test, the Telegram lines.

import (
	"bytes"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------------------------------------------
// helpers

// d10Trail installs a trail as the panel's for the test, the way the panel has it after start.
func d10Trail(t *testing.T) *adminAuditLog {
	t.Helper()
	a := openTestAudit(t, "")
	a.noSync = true
	old := adminAudit
	adminAudit = a
	t.Cleanup(func() { adminAudit = old })
	return a
}

func d10Records(t *testing.T, a *adminAuditLog) []adminAuditRecord {
	t.Helper()
	return parseAuditLines(t, readAuditFile(t, a.Path()))
}

func d10Lines(t *testing.T, a *adminAuditLog, action string) []adminAuditRecord {
	t.Helper()
	var out []adminAuditRecord
	for _, rec := range d10Records(t, a) {
		if rec.Action == action {
			out = append(out, rec)
		}
	}
	return out
}

// d10One is the one line of an action; it fails when there are none or several.
func d10One(t *testing.T, a *adminAuditLog, action string) adminAuditRecord {
	t.Helper()
	lines := d10Lines(t, a, action)
	if len(lines) != 1 {
		t.Fatalf("%d %s lines, want exactly 1: %+v", len(lines), action, lines)
	}
	return lines[0]
}

func d10Check(t *testing.T, rec adminAuditRecord, actor, action, target, source, result, detailHas string) {
	t.Helper()
	if rec.Action != action || rec.Actor != actor || rec.Target != target || rec.Source != source || rec.Result != result || !strings.Contains(rec.Detail, detailHas) {
		t.Errorf("record %+v\nwant action %q actor %q target %q source %q result %q detail containing %q", rec, action, actor, target, source, result, detailHas)
	}
}

// d10FailWrites makes every write of the trail fail, as a full disk does. The returned function puts it right again.
func d10FailWrites(a *adminAuditLog) (repair func()) {
	a.fault = func(op string) error {
		if op == "write" {
			return errors.New("injected: no space left on device")
		}
		return nil
	}
	return func() { a.fault = nil }
}

// ---------------------------------------------------------------------------------------------------------------
// auth.totp.unenrolled

func TestD10UnenrolledLine(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, false) // start with the second factor on and no secret
	rec := d10One(t, a, auditActTOTPUnenrolled)
	d10Check(t, rec, adminAuditSystemActor, "auth.totp.unenrolled", auditTOTPTarget, adminAuditLocalSource, adminAuditResultOK, "no secret enrolled")
	// the line does not hold the setup code, and the log holds it once: that is D11, the way the operator reads it
	if strings.Contains(rec.Detail, r.setupCode) || strings.Contains(rec.Detail, strings.ReplaceAll(r.setupCode, "-", "")) {
		t.Error("the unenrolled line holds the setup code")
	}
	// the Telegram line of the same event
	if len(r.notices) != 1 || r.notices[0] != totpUnenrolledNotice {
		t.Errorf("Telegram lines at the start: %q", r.notices)
	}
	// an enrolled start writes no such line
	b := d10Trail(t)
	newEnRig(t, true)
	if n := len(d10Lines(t, b, auditActTOTPUnenrolled)); n != 0 {
		t.Errorf("an enrolled start wrote %d unenrolled lines", n)
	}
}

// The trail is opened after the state, and the line needs it: main() must start the bootstrap after initAdminAudit.
// main() is not run by a test, so the order is read from its source.
func TestD10MainStartsTheBootstrapAfterTheTrailIsOpen(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	open, boot := strings.Index(text, "initAdminAudit()"), strings.Index(text, "startTOTPBootstrap(")
	if open < 0 || boot < 0 {
		t.Fatalf("main.go: initAdminAudit at %d, startTOTPBootstrap at %d", open, boot)
	}
	if boot < open {
		t.Error("main() starts the bootstrap before it opens the trail: auth.totp.unenrolled would be written to no trail")
	}
	if strings.Count(text, "startTOTPBootstrap(") != 1 {
		t.Error("main.go calls startTOTPBootstrap more than once")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.totp.enroll, ok and fail

func TestD10EnrollLines(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, false)
	host := sxHost(loopback)

	// bootstrap, the proof code is wrong: fail, the way it failed, no code in the line
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	bad := r.wrongCode()
	if rec := r.confirm(nil, ans.Ticket, bad); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong proof: %d", rec.Code)
	}
	fail := d10One(t, a, auditActTOTPEnroll)
	d10Check(t, fail, "unverified:"+honestAdminUser, "auth.totp.enroll", honestAdminUser, host, adminAuditResultFail, "enrollment proof rejected: wrong code")
	if strings.Contains(fail.Detail, bad) {
		t.Error("the proof code is in the line")
	}

	// the state file cannot be written: fail, and the line says nothing changed
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	restore := breakDir(t, r.dir)
	if rec := r.confirm(nil, ans.Ticket, r.proof(secret)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("unwritable: %d", rec.Code)
	}
	restore()
	lines := d10Lines(t, a, auditActTOTPEnroll)
	if len(lines) != 2 {
		t.Fatalf("%d enroll lines after the failed write, want 2", len(lines))
	}
	d10Check(t, lines[1], "unverified:"+honestAdminUser, "auth.totp.enroll", honestAdminUser, host, adminAuditResultFail, "nothing changed")

	// the retry works: ok, first enrollment, the actor is the session that starts
	rec := r.confirm(nil, ans.Ticket, r.proof(secret))
	codes := parseCodes(t, rec)
	cookie := cookieOf(t, rec)
	lines = d10Lines(t, a, auditActTOTPEnroll)
	if len(lines) != 3 {
		t.Fatalf("%d enroll lines after the enrollment, want 3", len(lines))
	}
	d10Check(t, lines[2], "session:"+honestAdminUser, "auth.totp.enroll", honestAdminUser, host, adminAuditResultOK, "first enrollment")
	for _, c := range codes {
		if strings.Contains(lines[2].Detail, c) {
			t.Error("a recovery code is in the enrollment line")
		}
	}
	r.secret, r.codes = secret, codes

	// re-enrollment: a wrong code is a fail line that says it was the code, a wrong password says the password, a right
	// one is ok and says how many other sessions ended
	other := r.logIn()
	_ = other
	before := len(d10Lines(t, a, auditActTOTPEnroll))
	badCode := r.wrongCode()
	if rec := r.reenrollBegin(cookie, honestAdminPass, badCode); rec.Code != http.StatusUnauthorized {
		t.Fatalf("re-enroll with a wrong code: %d", rec.Code)
	}
	if rec := r.reenrollBegin(cookie, "not-the-password", r.code()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("re-enroll with a wrong password: %d", rec.Code)
	}
	lines = d10Lines(t, a, auditActTOTPEnroll)
	if len(lines) != before+2 {
		t.Fatalf("%d enroll lines after two refused re-enrollments, want %d", len(lines), before+2)
	}
	d10Check(t, lines[before], "session:"+honestAdminUser, "auth.totp.enroll", honestAdminUser, host, adminAuditResultFail, "re-enrollment refused: code rejected: wrong code")
	d10Check(t, lines[before+1], "session:"+honestAdminUser, "auth.totp.enroll", honestAdminUser, host, adminAuditResultFail, "re-enrollment refused: password rejected")
	if strings.Contains(lines[before].Detail, badCode) || strings.Contains(lines[before+1].Detail, "not-the-password") {
		t.Error("a typed value is in a re-enrollment line")
	}
	ans2, secret2 := parseBegin(t, r.reenrollBegin(cookie, honestAdminPass, r.code()))
	if rec := r.confirm(cookie, ans2.Ticket, r.proof(secret2)); rec.Code != http.StatusOK {
		t.Fatalf("re-enroll confirm: %d", rec.Code)
	}
	lines = d10Lines(t, a, auditActTOTPEnroll)
	d10Check(t, lines[len(lines)-1], "session:"+honestAdminUser, "auth.totp.enroll", honestAdminUser, host, adminAuditResultOK, "re-enrollment")
	if !strings.Contains(lines[len(lines)-1].Detail, "1 other session ended") {
		t.Errorf("the re-enrollment line does not say how many sessions ended: %q", lines[len(lines)-1].Detail)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.session.login.ok

func TestD10LoginOKLineTotpAndRecoveryAreDistinguishable(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, true)
	host := sxHost(loopback)

	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Fatalf("login with a code: %d", rec.Code)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.codes[0]); rec.Code != http.StatusNoContent {
		t.Fatalf("login with a recovery code: %d", rec.Code)
	}
	oks := d10Lines(t, a, auditActSessionLoginOK)
	if len(oks) != 2 {
		t.Fatalf("%d login.ok lines for two logins, want 2 (it is not throttled): %+v", len(oks), oks)
	}
	d10Check(t, oks[0], "session:"+honestAdminUser, "auth.session.login.ok", honestAdminUser, host, adminAuditResultOK, "totp")
	d10Check(t, oks[1], "session:"+honestAdminUser, "auth.session.login.ok", honestAdminUser, host, adminAuditResultOK, "recovery")
	if strings.Contains(oks[0].Detail, "recovery") || strings.Contains(oks[1].Detail, "totp") {
		t.Errorf("the two factors are not told apart: %q and %q", oks[0].Detail, oks[1].Detail)
	}
	// the same user and source again within seconds: still a line each (the Basic login.ok is throttled, this one is not)
	for i := 0; i < 3; i++ {
		r.clock.advance(31 * time.Second)
		if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
			t.Fatalf("login %d: %d", i, rec.Code)
		}
	}
	if n := len(d10Lines(t, a, auditActSessionLoginOK)); n != 5 {
		t.Errorf("%d login.ok lines for five logins by one user from one source, want 5", n)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.session.login.fail

// T-N1b. A wrong password (with a right code) and a wrong user name: the line says it was the password or user name.
func TestD10LoginFailLine(t *testing.T) {
	a := d10Trail(t)
	r := ceilRig(t, sxOpts{})
	a.now = r.clock.now
	addr1, addr2 := ceilAddr(), ceilAddr()

	if rec := r.postLogin(addr1, honestAdminUser, "wrong-password-xyz", r.code()); rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Fatalf("wrong password: %d %q", rec.Code, rec.Body.String())
	}
	if rec := r.postLogin(addr2, "mallory", honestAdminPass, r.code()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong user name: %d", rec.Code)
	}
	lines := d10Lines(t, a, auditActSessionLoginFail)
	if len(lines) != 2 {
		t.Fatalf("%d login.fail lines, want 2 (two sources): %+v", len(lines), lines)
	}
	d10Check(t, lines[0], "unverified:"+honestAdminUser, "auth.session.login.fail", honestAdminUser, sxHost(addr1), adminAuditResultFail, "user name or password rejected")
	d10Check(t, lines[1], "unverified:mallory", "auth.session.login.fail", "mallory", sxHost(addr2), adminAuditResultFail, "user name or password rejected")
	if n := len(d10Lines(t, a, auditActTOTPFail)); n != 0 {
		t.Errorf("a wrong password wrote %d auth.totp.fail lines: the code was not the failure", n)
	}
	for _, rec := range lines {
		if strings.Contains(rec.Detail, "wrong-password-xyz") || strings.Contains(rec.Actor+rec.Target, "wrong-password-xyz") {
			t.Error("the typed password is in the line")
		}
	}
}

// T-B5, bootstrap: a wrong setup code is a login.fail, and it says it was the setup code. A right password with no secret
// enrolled is also a login.fail: there is no code to have been wrong.
func TestD10LoginFailLineBootstrap(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, false)
	a.now = r.clock.now

	wrongSetup := "ffff-ffff-ffff-ffff-ffff-ffff-ffff-ffff"
	if rec := r.begin("198.51.100.31:1", honestAdminUser, honestAdminPass, wrongSetup); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong setup code: %d", rec.Code)
	}
	if rec := r.begin("198.51.100.32:1", honestAdminUser, "not-the-password", r.setupCode); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := r.begin("198.51.100.33:1", "mallory", "not-the-password", wrongSetup); rec.Code != http.StatusUnauthorized {
		t.Fatalf("both wrong: %d", rec.Code)
	}
	if rec := r.login("198.51.100.34:1", honestAdminUser, honestAdminPass, "123456"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("login with the right password and no secret: %d", rec.Code)
	}
	lines := d10Lines(t, a, auditActSessionLoginFail)
	if len(lines) != 4 {
		t.Fatalf("%d login.fail lines, want 4: %+v", len(lines), lines)
	}
	d10Check(t, lines[0], "unverified:"+honestAdminUser, "auth.session.login.fail", honestAdminUser, "198.51.100.31", adminAuditResultFail, "enrollment refused: setup code rejected")
	if strings.Contains(lines[0].Detail, "password") {
		t.Errorf("a wrong setup code with a right password is blamed on the password: %q", lines[0].Detail)
	}
	d10Check(t, lines[1], "unverified:"+honestAdminUser, "auth.session.login.fail", honestAdminUser, "198.51.100.32", adminAuditResultFail, "enrollment refused: user name or password rejected")
	if strings.Contains(lines[1].Detail, "setup code") {
		t.Errorf("a wrong password with a right setup code is blamed on the setup code: %q", lines[1].Detail)
	}
	d10Check(t, lines[2], "unverified:mallory", "auth.session.login.fail", "mallory", "198.51.100.33", adminAuditResultFail, "user name or password rejected; setup code rejected")
	d10Check(t, lines[3], "unverified:"+honestAdminUser, "auth.session.login.fail", honestAdminUser, "198.51.100.34", adminAuditResultFail, "no second factor is enrolled")
	for _, rec := range lines {
		if strings.Contains(rec.Detail+rec.Actor+rec.Target, wrongSetup) || strings.Contains(rec.Detail, r.setupCode) {
			t.Error("a setup code is in a line")
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.totp.fail

// T-N1, T-N2, T-N3b. Password right, code wrong: the line says wrong, replayed or drifted, and for a recovery code that
// it was not accepted. The answer says none of it (that is held by TestLoginEveryWrongCombinationIsTheSame).
func TestD10TOTPFailLineSaysWhichFailure(t *testing.T) {
	a := d10Trail(t)
	r := ceilRig(t, sxOpts{})
	a.now = r.clock.now

	type attempt struct {
		name, detailHas, detailNot string
		code                       func() string
	}
	var replayed string
	cases := []attempt{
		{"wrong", "wrong code", "drift", func() string { return r.wrongCode() }},
		{"replayed", "replayed", "wrong code", func() string { return replayed }},
		{"drifted", "clock drift of about 5 x 30 s", "replayed", func() string { return r.codeAt(5) }},
		{"recovery code not accepted", "recovery code not accepted", "wrong code", func() string { return "ZZZZ-ZZZZ-ZZZZ-ZZZZ" }},
	}
	// the replay: a good login first, and the same code once more
	replayed = r.code()
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, replayed); rec.Code != http.StatusNoContent {
		t.Fatalf("the first use of the code: %d", rec.Code)
	}
	for _, c := range cases {
		remote := ceilAddr()
		code := c.code()
		rec := r.postLogin(remote, honestAdminUser, honestAdminPass, code)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", c.name, rec.Code)
		}
		lines := d10Lines(t, a, auditActTOTPFail)
		line := lines[len(lines)-1]
		d10Check(t, line, "unverified:"+honestAdminUser, "auth.totp.fail", honestAdminUser, sxHost(remote), adminAuditResultFail, c.detailHas)
		if strings.Contains(line.Detail, c.detailNot) {
			t.Errorf("%s: the detail %q also says %q", c.name, line.Detail, c.detailNot)
		}
		if strings.Contains(line.Detail+line.Actor+line.Target, code) {
			t.Errorf("%s: the code is in the line", c.name)
		}
	}
	if n := len(d10Lines(t, a, auditActTOTPFail)); n != len(cases) {
		t.Errorf("%d auth.totp.fail lines for %d failed codes", n, len(cases))
	}
	if n := len(d10Lines(t, a, auditActSessionLoginFail)); n != 0 {
		t.Errorf("a right password with a wrong code wrote %d login.fail lines", n)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.totp.locked

// T-L4. The tenth wrong code stops code checking: ten auth.totp.fail lines, then one auth.totp.locked, written by the
// system; one Telegram call; and the line is not written again for the requests refused during the stop.
func TestD10LockedLine(t *testing.T) {
	a := d10Trail(t)
	r := ceilRig(t, sxOpts{})
	a.now = r.clock.now
	res := r.fireCeiling(ceilAddr)

	lines := d10Lines(t, a, auditActTOTPLocked)
	if len(lines) != 1 {
		t.Fatalf("%d auth.totp.locked lines, want 1", len(lines))
	}
	d10Check(t, lines[0], adminAuditSystemActor, "auth.totp.locked", auditTOTPTarget, adminAuditLocalSource, adminAuditResultFail, "code checking stopped for 15m0s after 10 wrong codes")
	if !strings.Contains(lines[0].Detail, "step 1 of 4") {
		t.Errorf("the line does not name the step: %q", lines[0].Detail)
	}
	if res.strikes != 1 || len(r.stops) != 1 {
		t.Errorf("the Telegram call of the stop: %d, step %d, want one call at step 1", len(r.stops), res.strikes)
	}
	// ten failures first, the stop after the tenth
	recs := d10Records(t, a)
	fails, lockedAt := 0, int64(0)
	for _, rec := range recs {
		switch rec.Action {
		case auditActTOTPFail:
			fails++
			if lockedAt != 0 {
				t.Error("an auth.totp.fail line came after the stop")
			}
		case auditActTOTPLocked:
			lockedAt = rec.Seq
			if fails != authCeilingAttempts {
				t.Errorf("the stop was written after %d failures, want %d", fails, authCeilingAttempts)
			}
		}
	}
	// refused during the stop: a six-digit code gets 429 and writes nothing
	for i := 0; i < 4; i++ {
		if rec := r.rightPassWrongCode(ceilAddr()); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("during the stop: %d", rec.Code)
		}
	}
	if len(d10Lines(t, a, auditActTOTPLocked)) != 1 || len(d10Lines(t, a, auditActTOTPFail)) != authCeilingAttempts {
		t.Error("requests refused during the stop wrote lines")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.totp.locked

// T-L5 and T-L6. A source inside the allowlist takes part in the ceiling, so it writes the same lines: ten auth.totp.fail,
// then the stop. During the stop its recovery code still works, and says so: auth.recovery.used and a login.ok with recovery.
func TestD10LockedLineAndRecoveryFromAllowlistedSources(t *testing.T) {
	a := d10Trail(t)
	r := ceilRig(t, sxOpts{allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	a.now = r.clock.now
	r.fireCeiling(ceilAllowAddr)
	if n := len(d10Lines(t, a, auditActTOTPFail)); n != authCeilingAttempts {
		t.Errorf("%d auth.totp.fail lines from allowlisted sources, want %d", n, authCeilingAttempts)
	}
	d10Check(t, d10One(t, a, auditActTOTPLocked), adminAuditSystemActor, "auth.totp.locked", auditTOTPTarget, adminAuditLocalSource, adminAuditResultFail, "stopped for 15m0s")
	remote := ceilAllowAddr()
	if rec := r.postLogin(remote, honestAdminUser, honestAdminPass, ceilRecoveryCode); rec.Code != http.StatusNoContent {
		t.Fatalf("a recovery code during the stop: %d %q", rec.Code, rec.Body.String())
	}
	d10Check(t, d10One(t, a, auditActRecoveryUsed), "session:"+honestAdminUser, "auth.recovery.used", honestAdminUser, sxHost(remote), adminAuditResultOK, "0 recovery codes remaining")
	d10Check(t, d10One(t, a, auditActSessionLoginOK), "session:"+honestAdminUser, "auth.session.login.ok", honestAdminUser, sxHost(remote), adminAuditResultOK, "recovery")
}

// ---------------------------------------------------------------------------------------------------------------
// auth.recovery.used

// T-R1. A recovery code is consumed: the line says how many remain; the login line says it was a recovery code.
func TestD10RecoveryUsedLineCarriesTheRemainingCount(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, true)
	host := sxHost(loopback)

	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.codes[0]); rec.Code != http.StatusNoContent {
		t.Fatalf("first recovery login: %d", rec.Code)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, strings.ToLower(strings.ReplaceAll(r.codes[1], "-", ""))); rec.Code != http.StatusNoContent {
		t.Fatalf("second recovery login (typed in lower case, no hyphens): %d", rec.Code)
	}
	cookie := r.logIn()
	if rec := r.reenrollBegin(cookie, honestAdminPass, r.codes[2]); rec.Code != http.StatusOK {
		t.Fatalf("re-enroll with a recovery code: %d", rec.Code)
	}
	lines := d10Lines(t, a, auditActRecoveryUsed)
	if len(lines) != 3 {
		t.Fatalf("%d auth.recovery.used lines, want 3: %+v", len(lines), lines)
	}
	d10Check(t, lines[0], "session:"+honestAdminUser, "auth.recovery.used", honestAdminUser, host, adminAuditResultOK, "recovery code used to log in; 9 recovery codes remaining")
	d10Check(t, lines[1], "session:"+honestAdminUser, "auth.recovery.used", honestAdminUser, host, adminAuditResultOK, "8 recovery codes remaining")
	d10Check(t, lines[2], "session:"+honestAdminUser, "auth.recovery.used", honestAdminUser, host, adminAuditResultOK, "recovery code used to re-enroll; 7 recovery codes remaining")
	// the login line that follows says recovery, and comes after the recovery line
	var sawRecovery bool
	for _, rec := range d10Records(t, a) {
		if rec.Action == auditActRecoveryUsed {
			sawRecovery = true
		}
		if rec.Action == auditActSessionLoginOK && strings.Contains(rec.Detail, "recovery") && !sawRecovery {
			t.Error("login.ok (recovery) written before auth.recovery.used")
		}
	}
	// a used code is refused, and that is a failure of the code: not a second use
	if rec := r.login("198.51.100.77:1", honestAdminUser, honestAdminPass, r.codes[0]); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a used recovery code: %d", rec.Code)
	}
	if n := len(d10Lines(t, a, auditActRecoveryUsed)); n != 3 {
		t.Errorf("a refused recovery code wrote an auth.recovery.used line (%d lines)", n)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.session.logout

func TestD10LogoutLine(t *testing.T) {
	a := d10Trail(t)
	r := newSxRig(t, sxOpts{})
	c := r.logIn()
	rec := r.do(sxWithCookie(sxReq(http.MethodPost, "/api/session/logout", loopback, nil), c))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	d10Check(t, d10One(t, a, auditActSessionLogout), "session:"+honestAdminUser, "auth.session.logout", honestAdminUser, sxHost(loopback), adminAuditResultOK, "session ended")
	// a logout that was refused (a GET) is no logout
	c2 := r.logIn()
	r.do(sxWithCookie(sxReq(http.MethodGet, "/api/session/logout", loopback, nil), c2))
	if n := len(d10Lines(t, a, auditActSessionLogout)); n != 1 {
		t.Errorf("%d logout lines after one logout and one refused GET", n)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// auth.transport.refused and the lock refusal: the existing refusal recorder, one line per source per window

func TestD10TransportRefusalLineUsesTheRefusalRecorder(t *testing.T) {
	a := d10Trail(t)
	r := newSxRig(t, sxOpts{}) // the transport rule is on
	a.now = r.clock.now
	for i := 0; i < 6; i++ {
		if rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, "000000"); rec.Code != http.StatusUpgradeRequired {
			t.Fatalf("plain HTTP from a non-loopback peer: %d, want 426", rec.Code)
		}
	}
	line := d10One(t, a, auditActTransportRefused)
	d10Check(t, line, adminAuditUnauthActorMark, "auth.transport.refused", "", sxHost(remoteNet), adminAuditResultFail, "plain HTTP refused: POST /api/session/login")
	// another source has its own line; the same one again after the window says how many were left out
	r.postLogin("203.0.113.50:1", honestAdminUser, honestAdminPass, "000000")
	r.clock.advance(adminAuditLoginFailWindow + time.Second)
	r.postLogin(remoteNet, honestAdminUser, honestAdminPass, "000000")
	lines := d10Lines(t, a, auditActTransportRefused)
	if len(lines) != 3 {
		t.Fatalf("%d transport lines, want 3 (first source, second source, first source after the window): %+v", len(lines), lines)
	}
	if !strings.Contains(lines[2].Detail, "5 more from this source") {
		t.Errorf("the line after the window does not say how many were left out: %q", lines[2].Detail)
	}
	if strings.Contains(strings.Join([]string{line.Detail, lines[1].Detail, lines[2].Detail}, " "), honestAdminPass) {
		t.Error("the password is in a refusal line")
	}
}

// A lock refusal of the login uses the recorder the Basic login already had: the same action name, once per source per window.
func TestD10LockRefusalUsesTheExistingRecorder(t *testing.T) {
	a := d10Trail(t)
	r := newSxRig(t, sxOpts{})
	a.now = r.clock.now
	for i := 0; i < 5; i++ { // the fifth wrong password locks the pair
		r.postLogin(loopback, honestAdminUser, "wrong-password-xyz", r.code())
	}
	for i := 0; i < 8; i++ {
		if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("locked login %d: %d", i, rec.Code)
		}
	}
	locked := d10Lines(t, a, auditActLoginLocked)
	if len(locked) != 2 {
		t.Fatalf("%d auth.login.locked lines for the lock and eight refused requests, want 2 (the lock, and one refusal for the window): %+v", len(locked), locked)
	}
	if !strings.Contains(locked[0].Detail, "source locked for") || !strings.Contains(locked[1].Detail, "request refused") {
		t.Errorf("lines: %q, %q", locked[0].Detail, locked[1].Detail)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the two throttles, and why they differ

func TestD10PasswordFailuresAreThrottledAndCodeFailuresAreNot(t *testing.T) {
	t.Run("many password failures: one line per source per window, the next says how many were left out", func(t *testing.T) {
		a := d10Trail(t)
		r := ceilRig(t, sxOpts{})
		a.now = r.clock.now
		// one source, a new typed user name each time: no lock key is reused, so the lock does not stop the flood,
		// and only the throttle of the trail stands between the flood and the file
		const flood = 30
		for i := 0; i < flood; i++ {
			if rec := r.postLogin(remoteNet, "guess"+string(rune('a'+i%26))+string(rune('a'+i/26)), "wrong-password-xyz", r.wrongCode()); rec.Code != http.StatusUnauthorized {
				t.Fatalf("attempt %d: %d", i, rec.Code)
			}
		}
		if n := len(d10Lines(t, a, auditActSessionLoginFail)); n != 1 {
			t.Fatalf("%d login.fail lines for %d password failures from one source, want 1", n, flood)
		}
		r.clock.advance(adminAuditLoginFailWindow + time.Second)
		r.postLogin(remoteNet, "guessz", "wrong-password-xyz", r.wrongCode())
		lines := d10Lines(t, a, auditActSessionLoginFail)
		if len(lines) != 2 || !strings.Contains(lines[1].Detail, "29 more from this source") {
			t.Fatalf("the line after the window: %+v", lines)
		}
		// a different source is not throttled by the first
		r.postLogin("203.0.113.61:1", "guessy", "wrong-password-xyz", r.wrongCode())
		if n := len(d10Lines(t, a, auditActSessionLoginFail)); n != 3 {
			t.Errorf("%d lines after a second source, want 3", n)
		}
	})

	t.Run("many code failures: every one is a line, from one source or from many", func(t *testing.T) {
		a := d10Trail(t)
		r := ceilRig(t, sxOpts{})
		a.now = r.clock.now
		// one source, one user, one instant: four failures, below the lock of five
		for i := 0; i < 4; i++ {
			r.postLogin(remoteNet, honestAdminUser, honestAdminPass, r.wrongCode())
		}
		if n := len(d10Lines(t, a, auditActTOTPFail)); n != 4 {
			t.Fatalf("%d auth.totp.fail lines for four failures from one source at one instant, want 4", n)
		}
		// five more from five other sources, then the tenth stops it: ten lines in all, then the stop
		for i := 0; i < 5; i++ {
			r.rightPassWrongCode(ceilAddr())
		}
		r.rightPassWrongCode(ceilAddr()) // the tenth counted attempt
		if n := len(d10Lines(t, a, auditActTOTPFail)); n != authCeilingAttempts {
			t.Errorf("%d auth.totp.fail lines, want %d", n, authCeilingAttempts)
		}
		if n := len(d10Lines(t, a, auditActTOTPLocked)); n != 1 {
			t.Errorf("%d auth.totp.locked lines, want 1", n)
		}
	})

	t.Run("the one code failure the ceiling does not bound, a wrong recovery code during a stop, takes the throttle", func(t *testing.T) {
		a := d10Trail(t)
		r := ceilRig(t, sxOpts{})
		a.now = r.clock.now
		r.fireCeiling(ceilAddr)
		before := len(d10Lines(t, a, auditActTOTPFail))
		for i := 0; i < 4; i++ {
			if rec := r.postLogin(remoteNet, honestAdminUser, honestAdminPass, "ZZZZ-ZZZZ-ZZZZ-ZZZZ"); rec.Code != http.StatusUnauthorized {
				t.Fatalf("wrong recovery code %d during the stop: %d", i, rec.Code)
			}
		}
		if n := len(d10Lines(t, a, auditActTOTPFail)) - before; n != 1 {
			t.Errorf("%d auth.totp.fail lines for four wrong recovery codes from one source during a stop, want 1", n)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// --admin-audit.required

// A login whose line cannot be written is refused: no cookie, no session, the lock not cleared. With the switch off the
// failure is only logged, as it is today.
func TestD10AuditRequiredRefusesTheLoginAndIssuesNoSession(t *testing.T) {
	a := d10Trail(t)
	r := newSxRig(t, sxOpts{})
	a.now = r.clock.now
	for i := 0; i < 2; i++ {
		r.postLogin(loopback, honestAdminUser, "wrong-password-xyz", r.wrongCode())
	}
	if r.fails(loopback) != 2 {
		t.Fatalf("setup: %d failures counted", r.fails(loopback))
	}

	repair := d10FailWrites(a)
	setFlag(t, adminAuditRequiredFlag, true)
	rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, r.code())
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("login with the write failing and the trail required: %d %q, want 500", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 || rec.Header().Get("Set-Cookie") != "" {
		t.Error("a cookie was set for a login whose audit line could not be written")
	}
	if r.sessions.count() != 0 {
		t.Errorf("%d sessions exist after a refused login", r.sessions.count())
	}
	if !strings.Contains(rec.Body.String(), "--admin-audit.required") {
		t.Errorf("the answer does not say why: %q", rec.Body.String())
	}
	if r.fails(loopback) != 2 {
		t.Errorf("a refused login cleared the lock counter (%d)", r.fails(loopback))
	}
	// the code of that login was real: reaching the application with no cookie is still refused
	if rec := r.do(sxReq(http.MethodGet, "/api/users/list", loopback, nil)); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session, and the app answered %d", rec.Code)
	}

	// the trail comes back: the next login works, and its line is there
	repair()
	c := r.logIn()
	if c == nil || r.sessions.count() != 1 {
		t.Fatalf("login after the repair: %d sessions", r.sessions.count())
	}
	if n := len(d10Lines(t, a, auditActSessionLoginOK)); n != 1 {
		t.Errorf("%d login.ok lines after the repair, want 1", n)
	}

	// the switch off: the same failure is logged and the login stands
	setFlag(t, adminAuditRequiredFlag, false)
	d10FailWrites(a)
	if rec := r.postLogin(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent || len(rec.Result().Cookies()) != 1 {
		t.Errorf("login with the switch off and the write failing: %d, %d cookies, want 204 and 1", rec.Code, len(rec.Result().Cookies()))
	}
}

// A recovery code is spent before the trail is asked; when the trail then refuses the login the answer says the code is
// gone, the owner is told on Telegram, and no session starts.
func TestD10AuditRequiredRecoveryLoginSaysTheCodeIsSpent(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, true)
	d10FailWrites(a)
	setFlag(t, adminAuditRequiredFlag, true)
	rec := r.login(loopback, honestAdminUser, honestAdminPass, r.codes[0])
	if rec.Code != http.StatusInternalServerError || len(rec.Result().Cookies()) != 0 || r.sessions.count() != 0 {
		t.Fatalf("recovery login with the trail failing: %d, %d cookies, %d sessions", rec.Code, len(rec.Result().Cookies()), r.sessions.count())
	}
	if !strings.Contains(rec.Body.String(), "recovery code you used is spent") {
		t.Errorf("the answer: %q", rec.Body.String())
	}
	if r.usedOnDisk() != 1 {
		t.Errorf("%d recovery codes used on disk, want 1: the code is spent", r.usedOnDisk())
	}
	var told bool
	for _, n := range r.notices {
		told = told || strings.Contains(n, "a recovery code was used")
	}
	if !told {
		t.Errorf("no Telegram line for a spent recovery code: %q", r.notices)
	}
}

// The session an enrollment starts is a login too: with the trail required and failing, the codes are shown (they cannot
// be shown again) and no session starts.
func TestD10AuditRequiredEnrollmentStartsNoSession(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, false)
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	d10FailWrites(a)
	setFlag(t, adminAuditRequiredFlag, true)
	rec := r.confirm(nil, ans.Ticket, r.proof(secret))
	if codes := parseCodes(t, rec); len(codes) != totpRecoveryCount {
		t.Fatalf("%d codes shown", len(codes))
	}
	if len(rec.Result().Cookies()) != 0 || r.sessions.count() != 0 {
		t.Error("a session started for an enrollment whose audit line could not be written")
	}
	if !strings.Contains(rec.Body.String(), "No session was started") || !r.store.Enrolled() {
		t.Errorf("answer %q, enrolled %v", rec.Body.String(), r.store.Enrolled())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the redaction test

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

var hashFields = regexp.MustCompile(`"(prev|hash|sum)":"[0-9a-f]{64}"`)

// holds says whether needle is in haystack. A six-digit needle is a number, and a SHA-256 in hex (the prev and hash of every
// line) holds six digits in a row by chance often enough to make the test flaky; for it the two hash fields are blanked and
// the digits must stand alone. Every other needle is searched in the raw bytes.
func holds(haystack []byte, needle string) bool {
	if allDigits(needle) && len(needle) == 6 {
		blank := hashFields.ReplaceAll(haystack, []byte(`"$1":""`))
		return regexp.MustCompile(`(^|\D)` + needle + `(\D|$)`).Match(blank)
	}
	return bytes.Contains(haystack, []byte(needle))
}

func TestHoldsSeesWhatItLooksFor(t *testing.T) {
	// the control of the redaction test: it does find a code where there is one, and does not take a hash for one
	if !holds([]byte(`{"detail":"code 123456 was wrong"}`), "123456") || holds([]byte(`{"detail":"fine"}`), "123456") {
		t.Fatal("holds is blind")
	}
	h := strings.Repeat("a", 30) + "123456" + strings.Repeat("b", 28)
	if holds([]byte(`"prev":"`+h+`","hash":"`+h+`"`), "123456") {
		t.Fatal("six digits inside a hash are taken for a code")
	}
	if !holds([]byte("QQQQ-RRRR-SSSS-TTTT"), "RRRR-SSSS") {
		t.Fatal("holds does not find a long value")
	}
}

func TestAuditSecretsKnowTheFormsAPanelReadsAValueIn(t *testing.T) {
	got := auditSecrets("abcd-efgh-jkmn-pqrs", "  123456 ", "ab", "1a2b-3c4d-5e6f-7a8b-9c0d-1e2f-3a4b-5c6d")
	want := []string{"abcd-efgh-jkmn-pqrs", "ABCD-EFGH-JKMN-PQRS", "123456", "1a2b-3c4d-5e6f-7a8b-9c0d-1e2f-3a4b-5c6d", "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"}
	have := map[string]bool{}
	for _, s := range got {
		have[s] = true
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("%q is not in the list %q", w, got)
		}
	}
	if have["ab"] || have[""] {
		t.Errorf("a value shorter than %d characters is listed: %q", auditMinSecretLen, got)
	}
}

// THE TEST THAT MATTERS MOST OF THIS STEP. A code, a setup code and a recovery code are submitted, rightly and wrongly,
// through every path that writes a line (the bootstrap, the proof, the login with a code, with a recovery code, the
// re-enrollment). The bytes that were written to the trail (the file and its checkpoint), the log output and every Telegram
// line are then searched for each of them. The one thing the log may hold is the setup code the panel made itself at
// start: D11 has it printed once, there, for the operator to read, and nowhere else.
func TestD10NothingSecretReachesTheTrailTheLogOrTelegram(t *testing.T) {
	a := d10Trail(t)
	r := newEnRig(t, false)
	a.now = r.clock.now
	realSetup := r.setupCode

	typedWrongSetup := "0123-4567-89ab-cdef-0123-4567-89ab-cdef"
	var submitted []string // every value somebody typed, right or wrong, as a person would have to guess or be given it
	submit := func(v ...string) { submitted = append(submitted, v...) }

	// 1. the bootstrap: a wrong setup code, then the real one
	submit(typedWrongSetup, strings.ReplaceAll(typedWrongSetup, "-", ""))
	if rec := r.begin("198.51.100.41:1", honestAdminUser, honestAdminPass, typedWrongSetup); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong setup code: %d", rec.Code)
	}
	submit(realSetup, strings.ReplaceAll(realSetup, "-", ""))
	ans, secret := parseBegin(t, r.begin("198.51.100.42:1", honestAdminUser, honestAdminPass, realSetup))
	// 2. the proof: a wrong code, then a right one
	proofWrong, proofRight := r.wrongCode(), r.proof(secret)
	submit(proofWrong, proofRight)
	if rec := r.confirm(nil, ans.Ticket, proofWrong); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong proof: %d", rec.Code)
	}
	codes := parseCodes(t, r.confirm(nil, ans.Ticket, proofRight))
	r.secret, r.codes = secret, codes
	// 3. logins: a wrong code, a wrong recovery code, a right code, a right recovery code typed the way a person types it
	totpWrong := r.wrongCode()
	recWrong := "QQQQ-RRRR-SSSS-TTTT"
	totpRight := r.code()
	recRightTyped := strings.ToLower(strings.ReplaceAll(codes[0], "-", " "))
	submit(totpWrong, recWrong, totpRight, recRightTyped, codes[0], strings.ReplaceAll(codes[0], "-", ""))
	if rec := r.login("198.51.100.43:1", honestAdminUser, honestAdminPass, totpWrong); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", rec.Code)
	}
	if rec := r.login("198.51.100.44:1", honestAdminUser, honestAdminPass, recWrong); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong recovery code: %d", rec.Code)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, totpRight); rec.Code != http.StatusNoContent {
		t.Fatalf("right code: %d", rec.Code)
	}
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, recRightTyped); rec.Code != http.StatusNoContent {
		t.Fatalf("right recovery code: %d", rec.Code)
	}
	// 4. a value typed into the wrong box: the code as the user name, the password as the code
	if rec := r.login("198.51.100.45:1", totpWrong, "wrong-password-xyz", totpWrong); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a code as the user name: %d", rec.Code)
	}
	submit("wrong-password-xyz")
	// 5. a re-enrollment with a recovery code, and the stop of the ceiling for good measure
	cookie := r.logIn()
	ans2, secret2 := parseBegin(t, r.reenrollBegin(cookie, honestAdminPass, codes[1]))
	proof2 := r.proof(secret2)
	submit(codes[1], proof2)
	codes2 := parseCodes(t, r.confirm(cookie, ans2.Ticket, proof2))
	r.secret, r.codes = secret2, codes2
	for i := 0; i < authCeilingAttempts; i++ {
		w := r.wrongCode()
		submit(w)
		r.login(ceilAddr(), honestAdminUser, honestAdminPass, w)
	}
	// what the panel handed out, and must not write anywhere
	handedOut := append(append([]string{}, codes...), codes2...)
	handedOut = append(handedOut, ans.Secret, ans.Ticket, ans2.Secret, ans2.Ticket, honestAdminPass)

	// the bytes: the file as written and the checkpoint next to it
	trail, err := os.ReadFile(a.Path())
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, _ := os.ReadFile(a.checkpointPath())
	written := append(append([]byte{}, trail...), checkpoint...)
	logText := r.logs.String()
	telegram := strings.Join(r.notices, "\n")

	// the controls: the test is looking at real output
	for _, action := range []string{auditActTOTPUnenrolled, auditActTOTPEnroll, auditActSessionLoginOK, auditActSessionLoginFail, auditActTOTPFail, auditActRecoveryUsed, auditActTOTPLocked} {
		if !bytes.Contains(trail, []byte(`"action":"`+action+`"`)) {
			t.Errorf("control: the trail written holds no %s line", action)
		}
	}
	if !bytes.Contains(trail, []byte(`"actor":"unverified:[redacted]"`)) {
		t.Error("control: a code typed as the user name was not masked")
	}
	if len(r.notices) < 4 || !strings.Contains(logText, "SETUP CODE") {
		t.Fatalf("control: %d Telegram lines, log without the setup line", len(r.notices))
	}

	for _, v := range append(append([]string{}, submitted...), handedOut...) {
		if v == realSetup || v == strings.ReplaceAll(realSetup, "-", "") {
			continue // the log holds it once, by D11: asserted below
		}
		if holds(written, v) {
			t.Errorf("the trail holds %q", v)
		}
		if holds([]byte(logText), v) {
			t.Errorf("the log holds %q", v)
		}
		if holds([]byte(telegram), v) {
			t.Errorf("a Telegram line holds %q", v)
		}
	}
	// the setup code the panel made: in the log once (D11), never in the trail, never in a Telegram line, and not again
	// in the log after the line that prints it
	if n := strings.Count(logText, realSetup); n != 1 {
		t.Errorf("the log holds the setup code %d times, want exactly once (the line D11 prints it in)", n)
	}
	if strings.Contains(logText, strings.ReplaceAll(realSetup, "-", "")) {
		t.Error("the setup code is in the log in another form")
	}
	for _, form := range []string{realSetup, strings.ReplaceAll(realSetup, "-", "")} {
		if holds(written, form) || holds([]byte(telegram), form) {
			t.Errorf("the setup code %q is in the trail or in a Telegram line", form)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Telegram: the four lines, through the existing sender

func TestD10TelegramLines(t *testing.T) {
	d10Trail(t)
	r := newEnRig(t, false)
	typed := "mallory-typed"
	remote := "198.51.100.88:40000"
	host := sxHost(remote)

	// failures first, with a typed user name: nothing of them is sent to Telegram
	r.begin(remote, typed, "wrong-password-xyz", "ffff-ffff-ffff-ffff-ffff-ffff-ffff-ffff")
	r.login(remote, typed, "wrong-password-xyz", "123456")

	ans, secret := parseBegin(t, r.begin(remote, honestAdminUser, honestAdminPass, r.setupCode))
	var stop ceilingResult
	rec := r.post(adminEnrollConfirmPath, remote, map[string][]string{"ticket": {ans.Ticket}, "code": {r.proof(secret)}}, nil)
	codes := parseCodes(t, rec)
	r.secret, r.codes = secret, codes
	if rec := r.login(remote, honestAdminUser, honestAdminPass, codes[0]); rec.Code != http.StatusNoContent {
		t.Fatalf("recovery login: %d", rec.Code)
	}
	r.guard.ceilingAlert = func(res ceilingResult, _ time.Duration) { stop = res }
	for i := 0; i < authCeilingAttempts; i++ {
		r.login(ceilAddr(), honestAdminUser, honestAdminPass, r.wrongCode())
	}
	if !stop.stopped {
		t.Fatal("no ceiling stop")
	}

	lines := map[string]string{
		"panel started unenrolled": r.notices[0],
		"enrollment completed":     r.notices[1],
		"recovery code used":       r.notices[2],
		"ceiling stop":             ceilingAlertText(stop, r.guard.window),
	}
	if len(r.notices) != 3 {
		t.Fatalf("%d Telegram lines from the panel (start, enrollment, recovery), want 3: %q", len(r.notices), r.notices)
	}
	want := map[string]string{"panel started unenrolled": "started with the second factor on and no secret", "enrollment completed": "a second factor was enrolled",
		"recovery code used": "a recovery code was used", "ceiling stop": "guessing login codes"}
	for name, text := range lines {
		if !strings.Contains(text, want[name]) {
			t.Errorf("%s: %q", name, text)
		}
		// plain text, one line: nothing a parse mode would read as markup, and no newline
		if strings.ContainsAny(text, "<>*_`[]\n") {
			t.Errorf("%s: markup or a line break in %q", name, text)
		}
		// no typed user name, and not the configured one either; no secret of any kind
		for _, bad := range append([]string{typed, honestAdminUser, honestAdminPass, ans.Secret, ans.Ticket, r.setupCode}, codes...) {
			if strings.Contains(text, bad) {
				t.Errorf("%s holds %q", name, bad)
			}
		}
	}
	// an address is allowed, and is there where there is one
	for _, name := range []string{"enrollment completed", "recovery code used"} {
		if !strings.Contains(lines[name], host) {
			t.Errorf("%s does not name the address %s: %q", name, host, lines[name])
		}
	}
	if !strings.Contains(lines["recovery code used"], "9 recovery codes remain") {
		t.Errorf("the recovery line does not say how many remain: %q", lines["recovery code used"])
	}

	// through the sender that exists: each line arrives as the text it is, with no parse_mode
	mock := startTgMock(t)
	useTelegram(t, mock)
	send := func(f func()) {
		n := len(mock.texts())
		f()
		deadline := time.Now().Add(5 * time.Second)
		for len(mock.texts()) == n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}
	for _, name := range []string{"panel started unenrolled", "enrollment completed", "recovery code used"} {
		text := lines[name]
		send(func() { sendPanelNotice(text) })
	}
	send(func() { sendCeilingAlert(stop, r.guard.window) })
	got := mock.texts()
	if len(got) != 4 {
		t.Fatalf("the sender delivered %d messages, want 4", len(got))
	}
	for i, name := range []string{"panel started unenrolled", "enrollment completed", "recovery code used", "ceiling stop"} {
		if got[i] != lines[name] {
			t.Errorf("%s was delivered as %q", name, got[i])
		}
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	for _, body := range mock.bodies {
		if _, has := body["parse_mode"]; has {
			t.Error("a line was sent with a parse_mode: it must be plain text")
		}
	}
}
