package main

// T-G1 to T-G3 of the v0.5.0 TOTP spec (D5): the gates and the audit actor read the request's
// "who is this" value (whoami.go).

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// sessionRequest is what a request looks like after a session middleware vouched for it: no Basic header,
// the who-is-this value in the context.
func sessionRequest(r *http.Request) *http.Request {
	r.Header.Del("Authorization")
	return withAuthWho(r, authKindSession, honestAdminUser)
}

// gateEndpoints are the handlers behind auditEndpointGate and certAdminGate, with the method each takes.
func gateEndpoints(t *testing.T) map[string]struct {
	h      http.HandlerFunc
	method string
	target string
	okCode int // 0: only "not refused by the gate" is asserted
} {
	t.Helper()
	oAdmin, _ := setupScanPKI(t)
	f := newStFixture(t)
	useSelfTest(t, f.st())
	return map[string]struct {
		h      http.HandlerFunc
		method string
		target string
		okCode int
	}{
		"audit list":     {oAdmin.adminAuditListHandler, http.MethodGet, "/api/audit/admin?limit=5", http.StatusOK},
		"audit verify":   {oAdmin.adminAuditVerifyHandler, http.MethodGet, "/api/audit/verify", http.StatusOK},
		"self-test":      {oAdmin.selfTestHandler, http.MethodGet, "/api/selftest", http.StatusOK},
		"certs expiry":   {oAdmin.certsExpiryHandler, http.MethodGet, "/api/certs/expiry", http.StatusOK},
		"server renew":   {oAdmin.serverRenewHandler, http.MethodPost, "/api/server/renew", 0},
		"server confirm": {oAdmin.serverConfirmRenewHandler, http.MethodPost, "/api/server/renew/confirm", 0},
	}
}

// T-G1: with a session the audit list, audit verify, self-test and certificate endpoints answer, with no
// Basic header at all, in both modes.
func TestGatesAcceptASession(t *testing.T) {
	useAdminAudit(t, "")
	eps := gateEndpoints(t)
	for _, sessionMode := range []bool{false, true} {
		setFlag(t, &adminSessionMode, sessionMode)
		for name, ep := range eps {
			req := sessionRequest(httptest.NewRequest(ep.method, ep.target, nil))
			if req.Header.Get("Authorization") != "" {
				t.Fatalf("%s: the request carries an Authorization header", name)
			}
			rec := callHandler(ep.h, req)
			if rec.Code == http.StatusForbidden {
				t.Errorf("session mode=%v, %s: refused with 403: %s", sessionMode, name, rec.Body.String())
			}
			if ep.okCode != 0 && rec.Code != ep.okCode {
				t.Errorf("session mode=%v, %s: %d, want %d: %s", sessionMode, name, rec.Code, ep.okCode, rec.Body.String())
			}
		}
	}
}

// T-G2: in mode session-totp the same endpoints refuse a request that has the right Basic credentials and
// no session; and a Basic middleware's own value (kind basic) is not a session either.
func TestGatesRefuseBasicInSessionMode(t *testing.T) {
	useAdminAudit(t, "")
	eps := gateEndpoints(t)
	setFlag(t, &adminSessionMode, true)
	for name, ep := range eps {
		req := httptest.NewRequest(ep.method, ep.target, nil)
		req.SetBasicAuth(honestAdminUser, honestAdminPass)
		if rec := callHandler(ep.h, req); rec.Code != http.StatusForbidden {
			t.Errorf("%s with Basic only: %d, want 403: %s", name, rec.Code, rec.Body.String())
		}
		req = withAuthWho(httptest.NewRequest(ep.method, ep.target, nil), authKindBasic, honestAdminUser)
		req.SetBasicAuth(honestAdminUser, honestAdminPass)
		if rec := callHandler(ep.h, req); rec.Code != http.StatusForbidden {
			t.Errorf("%s with the Basic middleware's value: %d, want 403: %s", name, rec.Code, rec.Body.String())
		}
	}
}

// In mode basic the gates are as before: Basic is accepted, a request with neither is refused, and a
// forged kind-basic value without the credentials does not open them.
func TestGatesModeBasicUnchanged(t *testing.T) {
	useAdminAudit(t, "")
	eps := gateEndpoints(t)
	setFlag(t, &adminSessionMode, false)
	for name, ep := range eps {
		req := httptest.NewRequest(ep.method, ep.target, nil)
		req.SetBasicAuth(honestAdminUser, honestAdminPass)
		if rec := callHandler(ep.h, req); rec.Code == http.StatusForbidden {
			t.Errorf("%s with Basic: refused: %s", name, rec.Body.String())
		}
		if rec := callHandler(ep.h, httptest.NewRequest(ep.method, ep.target, nil)); rec.Code != http.StatusForbidden {
			t.Errorf("%s with nothing: %d, want 403", name, rec.Code)
		}
		forged := withAuthWho(httptest.NewRequest(ep.method, ep.target, nil), authKindBasic, honestAdminUser)
		if rec := callHandler(ep.h, forged); rec.Code != http.StatusForbidden {
			t.Errorf("%s with a kind-basic value and no credentials: %d, want 403", name, rec.Code)
		}
	}
}

// The actor strings, as the audit trail records them.
func TestAuditActorStrings(t *testing.T) {
	asAdmin(t)
	basic := func(user, pass string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.SetBasicAuth(user, pass)
		return r
	}
	for _, sessionMode := range []bool{false, true} {
		setFlag(t, &adminSessionMode, sessionMode)
		if got := auditActor(sessionRequest(httptest.NewRequest(http.MethodGet, "/x", nil))); got != "session:"+honestAdminUser {
			t.Errorf("mode session=%v: session actor %q", sessionMode, got)
		}
		if got := auditActor(httptest.NewRequest(http.MethodGet, "/x", nil)); got != "system" {
			t.Errorf("mode session=%v: no proof: %q, want system", sessionMode, got)
		}
		// the Basic middleware's value gives basic-auth: on a password-only path
		if got := auditActor(withAuthWho(basic(honestAdminUser, honestAdminPass), authKindBasic, honestAdminUser)); got != "basic-auth:"+honestAdminUser {
			t.Errorf("mode session=%v: basic actor %q", sessionMode, got)
		}
	}
	setFlag(t, &adminSessionMode, false)
	if got := auditActor(basic(honestAdminUser, honestAdminPass)); got != "basic-auth:"+honestAdminUser {
		t.Errorf("basic mode, right credentials: %q", got)
	}
	if got := auditActor(basic("mallory", "nope")); got != "unverified:mallory" {
		t.Errorf("basic mode, wrong credentials: %q, want unverified:mallory", got)
	}
	setFlag(t, basicUsername, "")
	setFlag(t, basicPassword, "")
	if got := auditActor(basic("anyone", "x")); got != "unverified:anyone" {
		t.Errorf("no credentials configured: %q, want unverified:anyone", got)
	}
	// session mode: a Basic header alone is not read, not even for a name
	setFlag(t, &adminSessionMode, true)
	if got := auditActor(basic("anyone", "x")); got != "system" {
		t.Errorf("session mode, Basic header only: %q, want system", got)
	}
}

// The Basic middleware puts the who-is-this value in the context of a request it let through, and none in
// the context of one it refused or one on an open path.
func TestBasicMiddlewarePutsTheValue(t *testing.T) {
	var got authWho
	var have bool
	h := basicAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, have = authWhoFrom(r)
	}), "root", "secret", "/ping")

	req := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	req.SetBasicAuth("root", "secret")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !have || got.Kind != authKindBasic || got.User != "root" {
		t.Fatalf("value after a good login: %+v have=%v", got, have)
	}

	have = false
	req = httptest.NewRequest(http.MethodGet, "/api/x", nil)
	req.SetBasicAuth("root", "wrong")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if have || rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong password reached the handler (have=%v code=%d)", have, rec.Code)
	}

	have = false
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ping", nil))
	if have {
		t.Fatal("an open path got a who-is-this value")
	}
}

// T-G3: a user created through a session is recorded with the actor session:<user>; through Basic, as
// before, basic-auth:<user>.
func TestUserCreateThroughASessionIsRecordedAsSession(t *testing.T) {
	a := useAdminAudit(t, "")
	oAdmin, _ := setupFakeEasyrsa(t)
	easyrsaGenCrl()
	mgmt := startFakeMgmt(t, "alice")
	withMgmt(oAdmin, map[string]string{"srv": mgmt.addr})

	create := func(name string, req *http.Request) {
		t.Helper()
		rec := httptest.NewRecorder()
		oAdmin.userCreateHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	form := func(name string) *http.Request {
		return authedRequest(http.MethodPost, "/api/user/create", url.Values{"username": {name}}, "")
	}

	setFlag(t, &adminSessionMode, true)
	create("carol", sessionRequest(form("carol")))

	setFlag(t, &adminSessionMode, false)
	create("dave", authedRequest(http.MethodPost, "/api/user/create", url.Values{"username": {"dave"}}, honestAdminUser))

	actors := map[string]string{}
	for _, r := range parseAuditLines(t, readAuditFile(t, a.path)) {
		if r.Action == auditActUserCreate {
			actors[r.Target] = r.Actor
		}
	}
	if actors["carol"] != "session:"+honestAdminUser {
		t.Errorf("created through a session: actor %q, want session:%s", actors["carol"], honestAdminUser)
	}
	if actors["dave"] != "basic-auth:"+honestAdminUser {
		t.Errorf("created through Basic: actor %q, want basic-auth:%s", actors["dave"], honestAdminUser)
	}
	if strings.Contains(strings.Join(mapValues(actors), " "), "system") {
		t.Errorf("an action was recorded as system: %v", actors)
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
