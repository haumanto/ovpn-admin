package main

// The login page and the state endpoint of mode session-totp (SPEC D14, step 9 of the v0.3.0 TOTP work).
//
// GET <base>login      the page. Self-contained (inline style and script, no asset, no CDN), text/html, no-store.
//                      No secret is in it: an enrollment's secret and QR code arrive in the answer of enroll/begin.
// GET <base>api/session {"mode","enrolled","authenticated"} and NOTHING else. The page asks it first, to choose between
//                      enrollment, login and "already logged in, go to the panel" (SameSite=Strict makes a link from
//                      another site arrive without the cookie, so the page must be able to look again).
//
// Both are in the closed table of paths the chain answers itself (ownRoutes, adminenroll.go): that table is
// dispatched BEFORE the session gate, so they need no session. They are NOT in sa.listed (adminlogin.go): that set is
// the paths that need the password by HTTP Basic and are handed on to the application, which is the opposite of what
// this endpoint is. A page request to the panel itself without a session is redirected to the login page
// (redirectToLogin); every other path without a session stays the JSON 401 (adminSessionRequiredBody).

import (
	_ "embed"
	"net/http"
)

//go:embed adminloginpage.html
var adminLoginPageHTML string

// adminAuthModeHeader is set on every answer of the application that the session gate lets through, and on nothing
// else. It is how the panel's own frontend learns that Log out exists, without asking api/session: in mode basic the
// header is never sent and the panel behaves exactly as before.
const adminAuthModeHeader = "X-Ovpn-Auth-Mode"

// loginPage is GET <base>login.
func (sa *sessionAuth) loginPage(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(adminLoginPageHTML))
}

// sessionStateAnswer is the whole of GET api/session. Adding a field here is a change of the contract and of the
// exact-keys test (TestSessionStateAnswersExactlyThreeKeys): no name, no secret, no time may be added.
type sessionStateAnswer struct {
	Mode          string `json:"mode"`
	Enrolled      bool   `json:"enrolled"`
	Authenticated bool   `json:"authenticated"`
}

// sessionState is GET <base>api/session. Authenticated is about the cookie of THIS request only: sessionOf looks up
// the caller's own cookie values, so another operator's session makes no difference. While no secret is enrolled no
// session is honoured, so it is false. The method rule and the transport rule are serveOwn's.
func (sa *sessionAuth) sessionState(w http.ResponseWriter, r *http.Request) {
	_, _, authenticated := sa.sessionOf(r)
	writeSessionJSON(w, http.StatusOK, sessionStateAnswer{Mode: adminAuthModeSessionTOTP, Enrolled: sa.totp.Enrolled(), Authenticated: authenticated})
}

// isPanelPage: the request is for the panel's own page, the root of the base URL or its index.html. Only a GET or a
// HEAD can be a page request. Everything else without a session, assets and API alike, is the JSON 401.
func (sa *sessionAuth) isPanelPage(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return r.URL.Path == sa.base || r.URL.Path == sa.base+"index.html"
}

// redirectToLogin answers a page request that has no session. 302, and no-store so that a cache never keeps it.
func (sa *sessionAuth) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Location", sa.base+adminLoginPagePath)
	w.WriteHeader(http.StatusFound)
}
