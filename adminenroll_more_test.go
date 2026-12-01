package main

// Step 7, the smaller rows: the shapes, the limits and the doors of enrollment. See adminenroll_test.go for the table
// of SPEC rows and for what is NOT DONE (the page of step 9). The audit names of step 8 are in adminaudit_test.go.

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNormalizeRecoveryCode(t *testing.T) {
	const want = "ABCD-EFGH-2345-6723"
	for _, in := range []string{want, "abcd-efgh-2345-6723", "ABCDEFGH23456723", "abcd efgh 2345 6723", "  ABCD-EFGH-2345-6723\n", "ab-cd-ef-gh-23-45-67-23"} {
		if got := normalizeRecoveryCode(in); got != want {
			t.Errorf("%q normalises to %q, want %q", in, got, want)
		}
	}
	// what is not 16 characters stays as typed (trimmed) and matches nothing
	for _, in := range []string{"", "ABCD", "ABCD-EFGH-2345-67234", " 12345 ", "ÄBCD-EFGH-2345-6723"} {
		if got := normalizeRecoveryCode(in); len(strings.ReplaceAll(got, "-", "")) == 16 && got == want {
			t.Errorf("%q normalises to a valid code", in)
		}
	}
	// the hash of a shown code is the hash of every spelling of it
	codes, hashes, err := newRecoveryCodes(totpRecoveryCount)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range codes {
		if totpRecoveryHash(normalizeRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", "")))) != hashes[i] {
			t.Errorf("code %d: another spelling hashes differently", i)
		}
	}
	// 200 codes: all different, all 16 characters of the base32 alphabet (80 bits each)
	many, _, err := newRecoveryCodes(200)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range many {
		if seen[c] || len(c) != 19 {
			t.Fatalf("code %q repeats or has the wrong length", c)
		}
		seen[c] = true
	}
}

func TestEnrollmentTicketsAreCappedAndExpire(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	tk := newEnrollTickets()
	var first string
	for i := 0; i < totpTicketLimit+1; i++ {
		tok, err := tk.create(enrollTicket{user: "u"}, now)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = tok
		}
	}
	if tk.count() != totpTicketLimit {
		t.Errorf("%d tickets, want the cap of %d", tk.count(), totpTicketLimit)
	}
	if _, ok := tk.peek(first, now); ok {
		t.Error("the oldest ticket survived the ninth")
	}
	tok, _ := tk.create(enrollTicket{user: "u"}, now)
	if _, ok := tk.peek(tok, now.Add(totpTicketLifetime-time.Second)); !ok {
		t.Error("a ticket is gone before its 10 minutes")
	}
	if _, ok := tk.peek(tok, now.Add(totpTicketLifetime)); ok {
		t.Error("a ticket outlived its 10 minutes")
	}
	if _, ok := tk.peek("", now); ok {
		t.Error("the empty ticket was accepted")
	}
}

// The new endpoints are not above the rules of the chain: the transport rule (426, nothing compared) and the
// same-origin check (403, nothing done) come first, and neither counts in the lock.
func TestEnrollmentEndpointsKeepTheTransportRuleAndTheSameOriginCheck(t *testing.T) {
	r := newEnRig(t, false)
	r.sa.allowInsecureHTTP = false // an ordinary panel: plain HTTP from a non-loopback peer is refused

	for _, path := range []string{adminEnrollBeginPath, adminEnrollConfirmPath} {
		rec := r.post(path, remoteNet, map[string][]string{"username": {honestAdminUser}, "password": {honestAdminPass}, "setup_code": {r.setupCode}, "ticket": {"x"}, "code": {"123456"}}, nil)
		if rec.Code != http.StatusUpgradeRequired {
			t.Errorf("%s over plain HTTP from a non-loopback peer: %d, want 426", path, rec.Code)
		}
	}
	for _, p := range []string{"/login"} {
		if rec := r.get(p, remoteNet, nil); rec.Code != http.StatusUpgradeRequired {
			t.Errorf("GET %s over plain HTTP from a non-loopback peer: %d, want 426", p, rec.Code)
		}
	}
	if r.failures(remoteNet) != 0 {
		t.Error("a refused transport counted in the lock")
	}
	// a foreign Origin: 403, and nothing is compared or counted or written
	for _, path := range []string{adminEnrollBeginPath, adminEnrollConfirmPath} {
		req := sxReq(http.MethodPost, "/"+path, loopback, map[string][]string{"username": {honestAdminUser}, "password": {honestAdminPass}, "setup_code": {r.setupCode}, "ticket": {"x"}, "code": {"1"}}, "Origin", "https://evil.example")
		req.Host = "panel.example"
		if rec := r.do(req); rec.Code != http.StatusForbidden {
			t.Errorf("%s with a foreign Origin: %d, want 403", path, rec.Code)
		}
	}
	if r.failures(loopback) != 0 || r.stateExists() || r.sa.tickets.count() != 0 {
		t.Error("a foreign Origin changed something")
	}
	// only POST: a GET on the two is 405, a POST on the page and the state is 405
	if rec := r.get("/"+adminEnrollBeginPath, loopback, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET enroll/begin: %d", rec.Code)
	}
	if rec := r.post("login", loopback, nil, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /login: %d", rec.Code)
	}
}

// The session starts after the file is on disk and after the codes exist, and its cookie is the one of every session.
func TestSessionStartsOnlyAfterTheEnrollmentIsOnDisk(t *testing.T) {
	r := newEnRig(t, false)
	r.sa.allowInsecureHTTP = false
	r.diskAtClock = nil
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	if len(r.diskAtClock) != 0 || r.sessions.count() != 0 {
		t.Fatal("a session was made by enroll/begin")
	}
	r.diskAtClock = nil
	rec := r.confirm(nil, ans.Ticket, r.proof(secret))
	codes := parseCodes(t, rec)
	if len(r.diskAtClock) < 1 || r.diskAtClock[0] != 0 {
		t.Fatalf("the file said %v (used marks, -1 = no file) when the session was created, want 0: the enrollment must be on disk first", r.diskAtClock)
	}
	if len(codes) != 10 {
		t.Fatalf("%d codes", len(codes))
	}
	raw := rec.Header().Get("Set-Cookie")
	t.Logf("Set-Cookie of the enrollment as observed: %s", strings.SplitN(raw, "=", 2)[0]+"=<256 bits>"+raw[strings.Index(raw, ";"):])
	for _, attr := range []string{"HttpOnly", "Secure", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(raw, attr) {
			t.Errorf("cookie lacks %s: %q", attr, raw)
		}
	}
	if !strings.HasPrefix(raw, "__Secure-ovpn-admin-session=") {
		t.Errorf("cookie name: %q", raw)
	}
}

// The code that proves the app is judged like a login code: a clock that is off gets the hint, a plain wrong code does not.
func TestEnrollmentProofGivesTheClockHintOnlyForADriftedCode(t *testing.T) {
	r := newEnRig(t, false)
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	drifted := totpCode(secret, totpStepOf(r.clock.now())+3, totpDigits)
	rec := r.confirm(nil, ans.Ticket, drifted)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), adminClockHintLine) {
		t.Errorf("a code three steps away: %d %q, want 401 with the clock hint", rec.Code, rec.Body.String())
	}
	r.secret = secret
	rec = r.confirm(nil, ans.Ticket, r.wrongCode())
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), adminClockHintLine) {
		t.Errorf("a plainly wrong code: %d %q, want 401 without the hint", rec.Code, rec.Body.String())
	}
	// a code one step off is inside the window and proves the app
	rec = r.confirm(nil, ans.Ticket, totpCode(secret, totpStepOf(r.clock.now())-1, totpDigits))
	parseCodes(t, rec)
}

// A first run and a state directory that was reset look the same: the same outcome at open, the same log line, the
// same Telegram line, the same closed panel. The panel promises no more than that (D11).
func TestFirstRunAndAResetDirectoryLookTheSame(t *testing.T) {
	first := newEnRig(t, false)
	reset := newEnRig(t, true)
	if err := os.Remove(totpStatePath(reset.dir)); err != nil {
		t.Fatal(err)
	}
	reset.restart()

	_, repFirst, err1 := openTOTPStore(first.dir, first.clock.now())
	_, repReset, err2 := openTOTPStore(reset.dir, reset.clock.now())
	if err1 != nil || err2 != nil || repFirst.Outcome != totpStateFirstRun || repReset.Outcome != totpStateFirstRun || repFirst.Notice != repReset.Notice {
		t.Fatalf("outcomes: %v %v (%v, %v)", repFirst.Outcome, repReset.Outcome, err1, err2)
	}
	for name, r := range map[string]*enRig{"first run": first, "reset": reset} {
		if r.store.Enrolled() || r.setupCode == "" || len(r.notices) != 1 || r.notices[0] != totpUnenrolledNotice {
			t.Errorf("%s: enrolled %v, notices %q", name, r.store.Enrolled(), r.notices)
		}
		if strings.Count(r.logs.String(), "SETUP CODE") != 1 {
			t.Errorf("%s: the setup code is printed %d times", name, strings.Count(r.logs.String(), "SETUP CODE"))
		}
		if rec := r.get("/api/users/list", loopback, nil); !sessionRequired(rec) {
			t.Errorf("%s: the panel is not closed: %d", name, rec.Code)
		}
	}
}
