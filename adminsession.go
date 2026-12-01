package main

// The login session (SPEC D2) and the transport rule (SPEC D9) of mode session-totp.
//
// The session is server-side and lives in memory only. The cookie carries a random 256-bit value; the
// server keeps its SHA-256 and the facts of the session (user, the source address at login, created, last
// used). A stateless signed cookie was rejected on purpose: it cannot be revoked by Log out or by
// re-enrollment, so do not build one.
//
// A RESTART ENDS EVERY SESSION. That is by design and not a defect to be repaired: there is one admin, and
// no session secret ever touches the disk. Do not "fix" this by writing the sessions, or a key that signs
// them, to the state directory: a copy of that directory would then be a way into the panel. After a
// restart the operator logs in again.
//
// The transport rule is at the bottom of this file. Its limits are the spec's and are not softened here.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// adminSessionLimit is how many live sessions there can be; a ninth login drops the oldest one.
	adminSessionLimit = 8

	// The cookie name carries the __Secure- prefix (a browser then refuses it unless it is set with Secure).
	// __Host- is NOT used: it forces Path=/, and the panel supports a base URL below the root.
	adminSessionCookieSecure = "__Secure-ovpn-admin-session"
	// With --admin.allow-insecure-http the cookie is set without Secure, and a browser refuses a __Secure-
	// cookie that has no Secure attribute, so a lab panel uses this name instead.
	adminSessionCookieLab = "ovpn-admin-session"
)

// adminSession is what the server knows about one login. The cookie value itself is never kept.
type adminSession struct {
	user     string
	source   string // the address the login came from; kept for the owner, not compared on later requests
	created  time.Time
	lastUsed time.Time
	seq      uint64 // order of login, so that "the oldest" is exact when two logins share a clock reading
}

// adminSessions is the table of live sessions. Safe for concurrent use.
type adminSessions struct {
	mu   sync.Mutex
	now  func() time.Time
	idle time.Duration
	max  time.Duration
	seq  uint64
	m    map[[sha256.Size]byte]*adminSession
}

func newAdminSessions(idle, max time.Duration, now func() time.Time) *adminSessions {
	if now == nil {
		now = time.Now
	}
	return &adminSessions{now: now, idle: idle, max: max, m: map[[sha256.Size]byte]*adminSession{}}
}

func adminSessionKey(token string) [sha256.Size]byte { return sha256.Sum256([]byte(token)) }

// expiredLocked: no request for the idle limit, or the total limit since the login. Both end at the limit.
func (s *adminSessions) expiredLocked(e *adminSession, now time.Time) bool {
	return now.Sub(e.lastUsed) >= s.idle || now.Sub(e.created) >= s.max
}

func (s *adminSessions) purgeLocked(now time.Time) {
	for k, e := range s.m {
		if s.expiredLocked(e, now) {
			delete(s.m, k)
		}
	}
}

// create starts a session and returns the cookie value, 256 random bits. Expired sessions are dropped first so
// that they do not count as live; when eight live ones remain, the oldest (by login time) goes.
func (s *adminSessions) create(user, source string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.purgeLocked(now)
	for len(s.m) >= adminSessionLimit {
		var oldestKey [sha256.Size]byte
		var oldest *adminSession
		for k, e := range s.m {
			if oldest == nil || e.seq < oldest.seq {
				oldestKey, oldest = k, e
			}
		}
		delete(s.m, oldestKey)
	}
	s.seq++
	s.m[adminSessionKey(token)] = &adminSession{user: user, source: source, created: now, lastUsed: now, seq: s.seq}
	return token, nil
}

// lookup returns the session of a cookie value and counts the request as use. An expired session is deleted
// and not returned.
func (s *adminSessions) lookup(token string) (adminSession, bool) {
	if token == "" {
		return adminSession{}, false
	}
	k := adminSessionKey(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[k]
	if !ok {
		return adminSession{}, false
	}
	now := s.now()
	if s.expiredLocked(e, now) {
		delete(s.m, k)
		return adminSession{}, false
	}
	e.lastUsed = now
	return *e, true
}

// revoke deletes the session of a cookie value (Log out). It reports whether there was one.
func (s *adminSessions) revoke(token string) bool {
	k := adminSessionKey(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[k]
	delete(s.m, k)
	return ok
}

// revokeOthers deletes every session except the one of keepToken (re-enrollment, D12: it ends every other
// session) and returns how many it ended.
func (s *adminSessions) revokeOthers(keepToken string) int {
	keep := adminSessionKey(keepToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	n := 0
	for k := range s.m {
		if k != keep {
			delete(s.m, k)
			n++
		}
	}
	return n
}

// count is the number of sessions in the table that have not expired.
func (s *adminSessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	return len(s.m)
}

// ---- the cookie ----

// adminSessionCookieName is the name of the cookie for a panel that does or does not allow plain HTTP.
func adminSessionCookieName(allowInsecureHTTP bool) string {
	if allowInsecureHTTP {
		return adminSessionCookieLab
	}
	return adminSessionCookieSecure
}

// adminSessionCookie is the cookie of a new session (value != "") or the one that clears it (value == "").
// HttpOnly, SameSite=Strict, Path = the base URL, no Domain, Secure, and the __Secure- prefix; the last two
// only change with --admin.allow-insecure-http (T-X7). No Max-Age: the browser keeps it as a session cookie
// and the server enforces the limits.
func adminSessionCookie(base, value string, allowInsecureHTTP bool) *http.Cookie {
	c := &http.Cookie{
		Name:     adminSessionCookieName(allowInsecureHTTP),
		Value:    value,
		Path:     base,
		HttpOnly: true,
		Secure:   !allowInsecureHTTP,
		SameSite: http.SameSiteStrictMode,
	}
	if value == "" {
		c.MaxAge = -1
		c.Expires = time.Unix(0, 0)
	}
	return c
}

// sessionCookieValues are the values of every cookie of the panel's session name the request carries (a
// browser can hold two when their paths differ). The caller tries each.
func sessionCookieValues(r *http.Request, name string) []string {
	var out []string
	for _, c := range r.Cookies() {
		if c.Name == name && c.Value != "" {
			out = append(out, c.Value)
		}
	}
	return out
}

// ---- transport (D9) ----

// requestSecure says whether a request reached the panel over a transport it may trust, by the first rule
// that applies:
//
//  1. r.TLS is set: secure. The panel has no TLS listener, so this is never true today; it is kept so that a
//     later TLS listener needs no change of rule.
//  2. trustProxy is on and the request carries X-Forwarded-For (the same test the address rule uses, F15), so
//     it came through the proxy: secure only when the last X-Forwarded-Proto value is https. The peer address
//     is not looked at, because a proxy on the same host is always a loopback peer.
//  3. Otherwise: secure only when the TCP peer is loopback (the rule the sync already uses, F16).
//
// LIMITS, as the spec states them and not softened:
//   - The refusal (426) comes after the bytes have arrived: a password typed over plain HTTP has already
//     crossed the network. The rule makes sure nobody can WORK that way for more than one try.
//   - Rule 2 is only as honest as the proxy. If the panel can be reached around the proxy while
//     --admin.trust-proxy is on, a client can send both headers itself. The compose file's loopback-only
//     port is what closes that.
//   - Rule 3 has a blind spot. With a proxy on the same host and --admin.trust-proxy OFF every request is a
//     loopback peer and the panel sees nothing of the client's hop. The Secure attribute of the cookie, which
//     the browser enforces, is then the only guard. Behind any proxy, switch --admin.trust-proxy on.
func requestSecure(r *http.Request, trustProxy bool) bool {
	if r.TLS != nil {
		return true
	}
	if trustProxy && len(r.Header.Values("X-Forwarded-For")) > 0 {
		vals := r.Header.Values("X-Forwarded-Proto")
		if len(vals) == 0 {
			return false
		}
		last := vals[len(vals)-1]
		if i := strings.LastIndex(last, ","); i >= 0 {
			last = last[i+1:]
		}
		return strings.EqualFold(strings.TrimSpace(last), "https")
	}
	return requestFromLoopback(r)
}

const adminPlainHTTPRefusal = "plain HTTP is refused for the login and the session: use HTTPS (the password, the code and the session cookie must not cross the network in clear). A proxy in front of the panel has to send X-Forwarded-For and X-Forwarded-Proto, and the panel has to run with --admin.trust-proxy (OVPN_ADMIN_TRUST_PROXY). For a lab only: --admin.allow-insecure-http (OVPN_ADMIN_ALLOW_INSECURE_HTTP)"

// adminTransportLine is the one line the panel logs at start in mode session-totp: which of the three signals
// it will rely on. With --admin.allow-insecure-http it is the warning that the rule is off.
func adminTransportLine(trustProxy, allowInsecureHTTP bool) (warn bool, line string) {
	if allowInsecureHTTP {
		return true, "--admin.allow-insecure-http is set: the login and the session cookie are accepted over plain HTTP from any address, and the cookie is set without Secure. For a lab only"
	}
	if trustProxy {
		return false, "session-totp transport: a request is secure by the first rule that applies: (1) TLS on the connection (the panel has no TLS listener, so never today); " +
			"(2) --admin.trust-proxy is on and the request carries X-Forwarded-For: the last X-Forwarded-Proto value must be https. This panel relies on rule 2 for requests through the proxy, " +
			"and on rule 3 (the TCP peer is loopback) for a caller that sent no X-Forwarded-For. Rule 2 is only as honest as the proxy: the panel must not be reachable around it"
	}
	return false, "session-totp transport: a request is secure by the first rule that applies: (1) TLS on the connection (the panel has no TLS listener, so never today); " +
		"(2) --admin.trust-proxy is on (it is OFF: X-Forwarded-Proto is not read); (3) the TCP peer is loopback. This panel relies on rule 3 only. " +
		"Blind spot: a proxy on the same host is a loopback peer, so the panel cannot see the client's hop; behind any proxy set --admin.trust-proxy, or the Secure cookie in the browser is the only guard"
}

// sessionSource is the address a request came from as the lock and the allowlist see it.
func sessionSource(r *http.Request, trustProxy bool) string {
	if a, ok := clientAddr(r, trustProxy); ok {
		return a.String()
	}
	if a, ok := peerAddr(r); ok {
		return a.String()
	}
	return "unknown"
}
