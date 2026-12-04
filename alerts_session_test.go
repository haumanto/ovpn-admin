package main

// T15 to T17 of the anomaly alerts: signal 1 in mode session-totp. The hook is the hand-out of a session cookie (the
// login, and the end of a first enrollment), and nothing else: a refused second factor, a replayed code, a login whose
// audit line cannot be written, a password-only path and a re-enrollment grant no session and fire nothing.

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

const alSessionAction = "Not you? Change BASIC_PASSWORD, re-enroll the second factor and read the audit trail."

func alSessionLine(addr string, known int) string {
	return "ovpn-admin: panel login from a new source " + addr + " (" + fmtInt(known) + " known). " + alSessionAction
}

// alSession is the alerts and a panel in mode session-totp over one clock. The alerts rig is made first because it
// switches the mode off; the session rig switches it on.
func alSession(t *testing.T, o sxOpts) (*alRig, *sxRig) {
	t.Helper()
	al := newAlRig(t, alOpts{proxy: o.trustProxy, allow: o.allow})
	sx := newSxRig(t, o)
	al.useClock(sx.clock)
	return al, sx
}

// T15: a login with the right password and code from a new address is one line, that address in it, with the re-enroll
// sentence. Twenty requests with that session, then a second login from the same address: no line.
func TestAlertsT15SessionLoginFromANewAddressFiresOnce(t *testing.T) {
	al, sx := alSession(t, sxOpts{allowHTTP: true})
	remote := "203.0.113.7:4000"
	rec := sx.postLogin(remote, honestAdminUser, honestAdminPass, sx.code())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("login: %d %q", rec.Code, rec.Body.String())
	}
	c := rec.Result().Cookies()[0]
	lines := al.sent()
	if len(lines) != 1 || lines[0] != alSessionLine("203.0.113.7", 0) {
		t.Fatalf("the line of a session login:\n got %q\nwant %q", lines, alSessionLine("203.0.113.7", 0))
	}
	for i := 0; i < 20; i++ {
		if rec := sx.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", remote, nil), c)); rec.Code != http.StatusOK {
			t.Fatalf("request %d with the session: %d", i, rec.Code)
		}
	}
	if got := al.sent(); len(got) != 1 {
		t.Errorf("a request that only presents a session fired: %q", got[1:])
	}
	if rec := sx.postLogin(remote, honestAdminUser, honestAdminPass, sx.code()); rec.Code != http.StatusNoContent {
		t.Fatalf("second login: %d", rec.Code)
	}
	if got := al.sent(); len(got) != 1 {
		t.Errorf("a second login from a known address fired: %q", got[1:])
	}
	// a session is not tied to its address (limit d): the cookie used from elsewhere is not a login and is not seen
	if rec := sx.do(sxWithCookie(sxReq(http.MethodGet, "/api/users/list", "198.51.100.9:4000", nil), c)); rec.Code != http.StatusOK {
		t.Fatalf("the cookie from another address: %d", rec.Code)
	}
	if got := al.sent(); len(got) != 1 {
		t.Errorf("a session used from another address fired: %q", got[1:])
	}
}

// T16: a right password with a wrong code, with a replayed code, a wrong password with a right code and a login whose
// audit line cannot be written while the trail is required: no line, and the address is not learned. The next good login
// from it fires.
func TestAlertsT16FailedSecondFactorAndUnwritableTrailFireNothingAndLearnNothing(t *testing.T) {
	al, sx := alSession(t, sxOpts{allowHTTP: true})
	// a wrong code
	if rec := sx.postLogin("203.0.113.1:4000", honestAdminUser, honestAdminPass, sx.wrongCode()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", rec.Code)
	}
	// a wrong password with a right code
	if rec := sx.postLogin("203.0.113.1:4000", honestAdminUser, "wrong-password-xyz", sx.code()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	// a replayed code: it is spent by the login from the first address, and refused from the second
	code := sx.code()
	if rec := sx.postLogin("203.0.113.2:4000", honestAdminUser, honestAdminPass, code); rec.Code != http.StatusNoContent {
		t.Fatalf("the first use of a code: %d", rec.Code)
	}
	if rec := sx.postLogin("203.0.113.3:4000", honestAdminUser, honestAdminPass, code); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a replayed code: %d", rec.Code)
	}
	lines := al.sent()
	if len(lines) != 1 || !strings.Contains(lines[0], "203.0.113.2 (0 known)") {
		t.Fatalf("only the one good login may fire: %q", lines)
	}
	for _, bad := range []string{"203.0.113.1", "203.0.113.3"} {
		for _, k := range al.knownLogin() {
			if k == bad {
				t.Errorf("%s was learned by a login that failed its second factor", bad)
			}
		}
	}

	// the trail is required and cannot be written: the login is refused, no session, no cookie, no line, nothing learned
	repair := d10FailWrites(al.trail)
	setFlag(t, adminAuditRequiredFlag, true)
	rec := sx.postLogin("203.0.113.4:4000", honestAdminUser, honestAdminPass, sx.code())
	if rec.Code != http.StatusInternalServerError || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("login with the trail failing and required: %d, %d cookies", rec.Code, len(rec.Result().Cookies()))
	}
	if got := al.sent(); len(got) != 1 {
		t.Errorf("a login refused for its audit line fired: %q", got[1:])
	}
	for _, k := range al.knownLogin() {
		if k == "203.0.113.4" {
			t.Errorf("203.0.113.4 was learned by a login that was refused")
		}
	}
	repair()
	if rec := sx.postLogin("203.0.113.4:4000", honestAdminUser, honestAdminPass, sx.code()); rec.Code != http.StatusNoContent {
		t.Fatalf("login after the repair: %d", rec.Code)
	}
	lines = al.sent()
	if len(lines) != 2 || !strings.Contains(lines[1], "203.0.113.4 (1 known)") {
		t.Errorf("the next good login from that address must fire: %q", lines)
	}
}

// T17: in mode session-totp a correct Basic request to a password-only path from a new address is no panel login. A
// first enrollment that starts a session from a new address is one line; a re-enrollment is none; a login from an address
// inside --admin.allow-cidr is none.
func TestAlertsT17PasswordOnlyPathsAreNotALogin(t *testing.T) {
	al, sx := alSession(t, sxOpts{allowHTTP: true})
	for _, path := range []string{"/api/sync/last/try", "/api/sync/last/successful", "/api/sync/last/applied", "/metrics"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req := sxBasic(sxReq(method, path, "203.0.113.50:4000", nil))
			if rec := sx.do(req); rec.Code != http.StatusOK {
				t.Fatalf("%s %s with Basic: %d", method, path, rec.Code)
			}
		}
	}
	if len(sx.reached) == 0 {
		t.Fatal("the password-only paths did not reach the application: the test proves nothing")
	}
	if got := al.sent(); len(got) != 0 {
		t.Errorf("a correct Basic request to a password-only path fired login-new-source: %q", got)
	}
	if k := al.knownLogin(); len(k) != 0 {
		t.Errorf("a scraper or a slave was learned as a login source: %v", k)
	}
}

func TestAlertsT17FirstEnrollmentStartsASessionAndFiresOnceReenrollmentDoesNot(t *testing.T) {
	al := newAlRig(t, alOpts{})
	en := newEnRig(t, false)
	al.useClock(en.clock)
	remote := "203.0.113.9:4000"
	ans, secret := parseBegin(t, en.begin(remote, honestAdminUser, honestAdminPass, en.setupCode))
	rec := en.post(adminEnrollConfirmPath, remote, url.Values{"ticket": {ans.Ticket}, "code": {en.proof(secret)}}, nil)
	if codes := parseCodes(t, rec); len(codes) != totpRecoveryCount {
		t.Fatalf("%d recovery codes", len(codes))
	}
	c := cookieOf(t, rec) // a session was started
	lines := al.sent()
	if len(lines) != 1 || lines[0] != alSessionLine("203.0.113.9", 0) {
		t.Fatalf("a first enrollment from a new address:\n got %q\nwant %q", lines, alSessionLine("203.0.113.9", 0))
	}
	// the enrollment's own line is still sent, and neither line replaces the other
	var own bool
	for _, n := range en.notices {
		own = own || strings.Contains(n, "a second factor was enrolled for the panel login from 203.0.113.9")
	}
	if !own {
		t.Errorf("the enrollment's own line is missing: %q", en.notices)
	}

	// a re-enrollment grants no session: no line, whatever its address
	en.secret = secret
	ans, newSecret := parseBegin(t, en.reenrollBegin(c, honestAdminPass, en.code()))
	rec = en.confirm(c, ans.Ticket, en.proof(newSecret))
	if codes := parseCodes(t, rec); len(codes) != totpRecoveryCount || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("re-enrollment: %d codes, %d cookies", len(codes), len(rec.Result().Cookies()))
	}
	if got := al.sent(); len(got) != 1 {
		t.Errorf("a re-enrollment fired: %q", got[1:])
	}
}

func TestAlertsT17LoginFromTheAllowedNetworkFiresNothing(t *testing.T) {
	al, sx := alSession(t, sxOpts{allowHTTP: true, allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
	if rec := sx.postLogin("203.0.113.7:4000", honestAdminUser, honestAdminPass, sx.code()); rec.Code != http.StatusNoContent {
		t.Fatalf("login from the allowed network: %d", rec.Code)
	}
	if got := al.sent(); len(got) != 0 {
		t.Errorf("a session login from the allowed network fired: %q", got)
	}
	if k := al.knownLogin(); len(k) != 0 {
		t.Errorf("learned: %v", k)
	}
}

// With trust-proxy the session login names the address the lock names: the last X-Forwarded-For value.
func TestAlertsSessionLoginNamesTheForwardedAddress(t *testing.T) {
	al, sx := alSession(t, sxOpts{trustProxy: true})
	rec := sx.postLogin("127.0.0.1:4000", honestAdminUser, honestAdminPass, sx.code(), "X-Forwarded-For", "10.1.1.1, 203.0.113.77", "X-Forwarded-Proto", "https")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("login: %d %q", rec.Code, rec.Body.String())
	}
	if got := al.sent(); len(got) != 1 || !strings.Contains(got[0], "203.0.113.77 (0 known)") || strings.Contains(got[0], "127.0.0.1") {
		t.Errorf("the line: %q", got)
	}
}
