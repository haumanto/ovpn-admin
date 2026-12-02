package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alecthomas/kingpin/v2"
	log "github.com/sirupsen/logrus"
)

// Auth hardening of the panel.
//
//   - validateNoAuthConfig: the panel does not start without credentials unless --insecure-no-auth says so.
//   - authGuard: failed logins are counted per source address AND user name (the lock key is
//     "address|hash of the user name"); a pair that reaches --auth.max-failures within --auth.fail-window is
//     locked (429 + Retry-After) for 15 min, 1 h, 4 h, 24 h for repeat offences within 24 h. Failures against
//     one account never lock another account from the same address. The lock is checked before the
//     credentials are compared. A correct login clears that pair. The state survives a restart
//     (OVPN_STATE_DIR/auth-throttle.json, 0600, replaced atomically). /ping is exempt; the metrics path is
//     counted like every other path. A source inside --admin.allow-cidr is trusted: never locked, never
//     counted. More than authFloodSources distinct sources failing within the window is reported once
//     (CRITICAL log line + one Telegram line); it never locks the account.
//   - the ceiling (mode session-totp only, SPEC D8 rule 2): attempts with the right password and a wrong code are
//     counted across ALL sources, allowlisted ones included; the 10th inside --auth.fail-window stops code checking
//     for everyone (login with a six-digit code answers 429; a recovery code still works), for 15 min, 1 h, 4 h, 24 h.
//     A stop that begins within 24 h of the END of the previous one is a repeat, so the step stays at 24 h under a
//     steady attack. One Telegram line per stop. It lives in the same file as the lock, as one additive field.
//   - adminAllowlistMiddleware: --admin.allow-cidr, checked before authentication.
//
// The source address is the direct peer address; with --admin.trust-proxy it is the last X-Forwarded-For
// value instead (behind a reverse proxy, or a published Docker port, the peer is the proxy or the bridge
// gateway, and one attacker would otherwise lock out everybody who comes in through it). Both the lock and
// the allowlist use the same address. The user name is stored only as a short hash: what was typed in the
// user name field (it may be a password) never reaches the state file.

const (
	authThrottleFileName   = "auth-throttle.json"
	authThrottleDefaultDir = "/var/lib/ovpn-admin/state"
	authRepeatWindow       = 24 * time.Hour // offences within this long of the previous lock are repeat offences
	authFloodSources       = 20             // "more than" this many distinct failing sources is reported
	authFloodListMax       = 40             // addresses named in the one Telegram line (then "and N more")
	authMaxSources         = 4096           // entries kept; the oldest go first
	authSaveWarnEvery      = time.Minute

	// authCeilingAttempts is the ceiling of SPEC D8 rule 2 (P3b): the number of attempts with the right password
	// and a wrong code, from all sources together and allowlisted ones included, that inside --auth.fail-window
	// stop code checking for everyone. The 10th one stops it. Not a flag: the arithmetic of the spec (1 in 8,000
	// on the first day of an attack) is written for this number.
	authCeilingAttempts = 10

	auditActLoginLocked   = "auth.login.locked"
	auditActAllowlistDeny = "admin.allowlist.deny"
	auditActRehash        = "auth.rehash"

	// rehashNoticePrefix starts the line that openvpn-user prints after it replaced an old hash.
	rehashNoticePrefix = "openvpn-user: rehash "
)

var authLockSteps = []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour}

// authCeilingSteps is how long the ceiling stops code checking: 15 min, 1 h, 4 h, then 24 h, which it stays at.
// The same numbers as authLockSteps, but its own value: the ceiling has its own repeat rule (see ceilingFail).
var authCeilingSteps = []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour}

var (
	insecureNoAuth  = kingpin.Flag("insecure-no-auth", "start the panel although --basic.username and --basic.password are both empty: the panel is then open to everyone who can reach it. Without this flag the panel refuses to start without credentials").Default("false").Envar("OVPN_INSECURE_NO_AUTH").Bool()
	authMaxFailures = kingpin.Flag("auth.max-failures", "failed Basic Auth logins from one source address within --auth.fail-window that lock that address (429 with Retry-After; 15 min, 1 h, 4 h, 24 h for repeat offences within 24 h); the lock is kept in OVPN_STATE_DIR/auth-throttle.json").Default("5").Envar("OVPN_AUTH_MAX_FAILURES").Int()
	authFailWindow  = kingpin.Flag("auth.fail-window", "window in which --auth.max-failures failed logins from one source address lock it").Default("15m").Envar("OVPN_AUTH_FAIL_WINDOW").Duration()
	adminAllowCIDR  = kingpin.Flag("admin.allow-cidr", "source network that may reach the panel (IPv4 or IPv6 CIDR); repeatable, env OVPN_ADMIN_ALLOW_CIDR is comma separated. Other sources get 403 before authentication, /ping and the metrics path included. Empty = no restriction").Envar("OVPN_ADMIN_ALLOW_CIDR").Strings()
	adminTrustProxy = kingpin.Flag("admin.trust-proxy", "take the source address from the last value of the X-Forwarded-For header instead of the peer address, for the allowlist and the login lock. Only behind a reverse proxy that sets the header; otherwise any client could name its own address").Default("false").Envar("OVPN_ADMIN_TRUST_PROXY").Bool()
)

// validateNoAuthConfig refuses a panel without credentials unless the operator asked for it by name.
func validateNoAuthConfig(username, password string, insecure bool) error {
	if username == "" && password == "" && !insecure {
		return errors.New("--basic.username and --basic.password are both empty: the panel would be open to everyone who can reach it " +
			"(they could create, revoke and delete VPN users and download client configurations). " +
			"Set both (BASIC_USERNAME and BASIC_PASSWORD), or pass --insecure-no-auth (OVPN_INSECURE_NO_AUTH=true) to run it open on purpose")
	}
	return nil
}

// authConfig is what the flags say, parsed and checked. It performs no I/O.
type authConfig struct {
	maxFailures int
	window      time.Duration
	allow       []netip.Prefix
	trustProxy  bool
}

func parseAuthConfig(maxFailures int, window time.Duration, cidrs []string, trustProxy bool) (authConfig, error) {
	if maxFailures < 1 {
		return authConfig{}, errors.New("--auth.max-failures must be at least 1")
	}
	if window <= 0 {
		return authConfig{}, errors.New("--auth.fail-window must be longer than zero")
	}
	allow, err := parseAllowCIDRs(cidrs)
	if err != nil {
		return authConfig{}, err
	}
	return authConfig{maxFailures: maxFailures, window: window, allow: allow, trustProxy: trustProxy}, nil
}

// parseAllowCIDRs reads the values of --admin.allow-cidr; each value may hold several comma separated CIDRs
// (the environment variable does). An unparsable entry is an error naming it: a typo must not silently widen
// or narrow the list.
func parseAllowCIDRs(values []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("--admin.allow-cidr: %q is not a CIDR such as 192.0.2.0/24 or 2001:db8::/32", part)
			}
			out = append(out, p.Masked())
		}
	}
	return out, nil
}

// ---- the source address ----

// peerAddr is the address of the TCP peer.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return parseAddrLoose(host)
}

// parseAddrLoose reads an address with or without port, brackets or zone; an IPv4 address in IPv6 notation
// is returned as IPv4, so that it matches an IPv4 prefix.
func parseAddrLoose(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.WithZone("").Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap(), true
	}
	if t := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"); t != s {
		if a, err := netip.ParseAddr(t); err == nil {
			return a.WithZone("").Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// clientAddr is the address the allowlist and the lock go by. Without trustProxy it is the peer and the
// X-Forwarded-For header is not read at all. With it, it is the last value of the header (the one the
// nearest proxy appended); no header means the request did not come through the proxy, so the peer. A last
// value that is not an address gives ok == false: the allowlist refuses it.
func clientAddr(r *http.Request, trustProxy bool) (netip.Addr, bool) {
	if trustProxy {
		if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
			last := vals[len(vals)-1]
			if i := strings.LastIndex(last, ","); i >= 0 {
				last = last[i+1:]
			}
			return parseAddrLoose(last)
		}
	}
	return peerAddr(r)
}

// ---- allowlist ----

// adminAllowlistMiddleware answers 403 without any detail to a source outside allow, before anything else
// looks at the request. An empty list is no restriction and returns next unchanged.
func adminAllowlistMiddleware(next http.Handler, allow []netip.Prefix, trustProxy bool) http.Handler {
	if len(allow) == 0 {
		return next
	}
	var seen adminLoginThrottle
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := clientAddr(r, trustProxy)
		if ok && slices.ContainsFunc(allow, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			next.ServeHTTP(w, r)
			return
		}
		shown := auditSource(r)
		if ok {
			shown = addr.String()
		}
		recordAuthRefusal(&seen, auditActAllowlistDeny, "", shown,
			"source outside --admin.allow-cidr: "+r.Method+" "+truncateRunes(r.URL.Path, 80))
		http.Error(w, "Forbidden", http.StatusForbidden)
	})
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// recordAuthRefusal writes a refusal to the admin audit trail, once per source per throttle window (a flood of
// refused requests is one event in substance); the next line says how many were left out. No credentials
// are ever passed in.
func recordAuthRefusal(th *adminLoginThrottle, action, user, src, detail string) {
	if adminAudit == nil {
		return
	}
	rec, skipped := th.shouldRecordFail(src, adminAudit.now())
	if !rec {
		return
	}
	writeAuthRefusal(action, user, src, detail, skipped)
}

// writeAuthRefusal is the line of a refusal once the throttle has said it is due. recordAuthRefusal and the transport
// refusal of session-totp (which has its own clock and shares one decision with its log line) both end here: one
// recorder, one format.
func writeAuthRefusal(action, user, src, detail string, skipped int) {
	if adminAudit == nil {
		return
	}
	if skipped > 0 {
		detail = fmt.Sprintf("%s; %d more from this source in the last %s not recorded", detail, skipped, adminAuditLoginFailWindow)
	}
	_ = adminAudit.loginEvent(action, user, src, adminAuditResultFail, detail)
}

// ---- failure throttle ----

// throttleEntry is what is known about one source. Times are Unix seconds.
type throttleEntry struct {
	Fails       []int64 `json:"fails,omitempty"` // failures inside the window, oldest first
	LastFail    int64   `json:"last_fail"`
	Strikes     int     `json:"strikes"`      // locks within the repeat window, 0..len(steps)
	LastLock    int64   `json:"last_lock"`    // start of the newest lock
	LockedUntil int64   `json:"locked_until"` // 0 = not locked
}

// ceilingState is the ceiling of SPEC D8 rule 2. It rides in the same file as the per-source lock, so a restart
// does not reset it to zero.
//
// FORMAT: this is an ADDITIVE, OPTIONAL field of auth-throttle.json ("ceiling"). The version stays 1, no existing
// field changes its meaning and none is removed. A file written before this field existed has no ceiling and
// loads as "not stopped, no history" (that is the upgrade path); a program that does not know the field ignores
// it. It is written only when it holds something, so a panel in mode basic writes the file it always wrote.
type ceilingState struct {
	Attempts     []int64 `json:"attempts,omitempty"` // password right, code wrong: Unix seconds inside the window, oldest first
	Strikes      int     `json:"strikes"`            // the step of the newest stop, 1..len(authCeilingSteps); 0 = no stop yet
	StoppedUntil int64   `json:"stopped_until"`      // end of the newest stop; also the start of the 24 h repeat window
}

type throttleFile struct {
	Version int                       `json:"version"`
	Sources map[string]*throttleEntry `json:"sources"`
	Ceiling *ceilingState             `json:"ceiling,omitempty"`
}

type authGuard struct {
	mu          sync.Mutex
	now         func() time.Time
	maxFailures int
	window      time.Duration
	steps       []time.Duration
	path        string // "" = memory only
	entries     map[string]*throttleEntry
	floodActive bool
	lastSaveLog time.Time

	ceiling      ceilingState
	ceilingSteps []time.Duration

	// alert is called (outside the lock) once when more than authFloodSources distinct sources fail within
	// the window. Tests replace it.
	alert func(window time.Duration, addrs []string)

	// ceilingAlert is called (outside the lock) once per ceiling stop. Tests replace it.
	ceilingAlert func(res ceilingResult, window time.Duration)

	lockedSeen adminLoginThrottle // audit throttle of the 429 lines

	keySpace string // "" = mode basic; sessionKeySpace = mode session-totp (see lockKeyIn)
}

func newAuthGuard(cfg authConfig, stateDir string) *authGuard {
	if stateDir == "" {
		stateDir = authThrottleDefaultDir
	}
	return &authGuard{
		now:         time.Now,
		maxFailures: cfg.maxFailures,
		window:      cfg.window,
		steps:       authLockSteps,
		path:        filepath.Join(stateDir, authThrottleFileName),
		entries:     map[string]*throttleEntry{},
		alert:       sendFloodAlert,

		ceilingSteps: authCeilingSteps,
		ceilingAlert: sendCeilingAlert,
	}
}

// authStateDirFromFlags is OVPN_STATE_DIR, or the default of the compose layout.
func authStateDirFromFlags() string {
	if *stateDir != "" {
		return filepath.Clean(*stateDir)
	}
	return authThrottleDefaultDir
}

// load reads the state of an earlier run. A missing file is a first start. A file that cannot be read or
// parsed is moved aside (so that the evidence stays) and the guard starts empty: the owner must not be
// locked out of the panel by a damaged file, and nobody but the panel's own user can write it.
func (g *authGuard) load() error {
	if g.path == "" {
		return nil
	}
	f, err := os.OpenFile(g.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var tf throttleFile
	if err == nil {
		err = json.NewDecoder(&limitedFile{f: f, left: 8 << 20}).Decode(&tf)
		_ = f.Close()
	}
	if err != nil || tf.Version != 1 {
		aside := g.path + ".corrupt-" + strconv.FormatInt(g.now().Unix(), 10)
		_ = os.Rename(g.path, aside)
		if err == nil {
			err = fmt.Errorf("unknown version %d", tf.Version)
		}
		return fmt.Errorf("%s was not usable (%v), moved aside to %s, the failure counters start empty", g.path, err, aside)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().Unix()
	for src, e := range tf.Sources {
		if e == nil || !validSourceKey(src) || e.Strikes < 0 || e.Strikes > len(g.steps) {
			continue
		}
		if g.expiredLocked(e, now) {
			continue
		}
		g.entries[src] = e
	}
	g.loadCeilingLocked(tf.Ceiling, now)
	return nil
}

// loadCeilingLocked takes the ceiling of an earlier run. A file without one (written before the field existed) is
// a ceiling that has never fired. Values that cannot be true are cut back, not trusted: no negative count, a step
// inside the list, a stop that ends no later than the longest step from now, no more attempts than it takes to
// fire, none outside the window.
func (g *authGuard) loadCeilingLocked(c *ceilingState, now int64) {
	g.ceiling = ceilingState{}
	if c == nil {
		return
	}
	out := ceilingState{Strikes: c.Strikes, StoppedUntil: c.StoppedUntil}
	if out.Strikes < 0 || out.Strikes > len(g.ceilingSteps) || out.StoppedUntil < 0 {
		return
	}
	if max := now + int64(g.ceilingSteps[len(g.ceilingSteps)-1]/time.Second); out.StoppedUntil > max {
		out.StoppedUntil = max
	}
	windowS := int64(g.window / time.Second)
	for _, t := range c.Attempts {
		if t <= now && now-t < windowS {
			out.Attempts = append(out.Attempts, t)
		}
	}
	if len(out.Attempts) >= authCeilingAttempts {
		out.Attempts = out.Attempts[len(out.Attempts)-(authCeilingAttempts-1):]
	}
	g.ceiling = out
}

type limitedFile struct {
	f    *os.File
	left int64
}

func (l *limitedFile) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errors.New("file too large")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.f.Read(p)
	l.left -= int64(n)
	return n, err
}

// lockKey is the key of one (source, account) pair in mode basic: "<address>|<first 16 hex of sha256(user name)>".
// It is the key v0.2.1 wrote and it has not changed: a lock written by an earlier version keeps holding, and an
// earlier version reads what this one writes for mode basic.
func lockKey(src, user string) string {
	sum := sha256.Sum256([]byte(user))
	return src + "|" + hex.EncodeToString(sum[:8])
}

// sessionKeySpace names the lock keys of mode session-totp. The login form, enrollment and the password-only
// paths of that mode share one key space with each other (SPEC D8 rule 1) and none with mode basic.
const sessionKeySpace = "session-totp"

// lockKeyIn is lockKey inside a key space. The empty space is mode basic's, and is lockKey itself.
//
// The two spaces are disjoint BY SHAPE, not by a hash: a basic key has exactly one "|" ("<address>|<16 hex>"), a
// session-totp key has two and names its space in the middle ("<address>|session-totp|<16 hex>"). The user name is
// only ever hashed into the last part, so nothing an attacker types as a user name (the Basic user name of mode
// basic is whatever the client claims) can turn a key of one space into a key of the other. Before, the space was
// hashed in together with the user name, and "session-totp\x00alice" as a Basic user name was the preimage of the
// session key of "alice" (Auditor residual 2).
//
// Basic keeps the v0.2.1 form on purpose, and its discriminator is the absence of a tag, which is what v0.2.1 wrote:
// the file stays readable by the version before in both directions, and no old lock needs rewriting.
func lockKeyIn(space, src, user string) string {
	if space == "" {
		return lockKey(src, user)
	}
	sum := sha256.Sum256([]byte(user))
	return src + "|" + space + "|" + hex.EncodeToString(sum[:8])
}

// setKeySpace makes the guard key its locks by space. The session chain calls it when it is built; a guard that
// nobody calls it on is mode basic's.
func (g *authGuard) setKeySpace(space string) {
	g.mu.Lock()
	g.keySpace = space
	g.mu.Unlock()
}

// lockKey is the key of the (source, account) pair in this guard's key space. A lock earned through the
// session-totp login (wrong codes) therefore does not hold in mode basic, which is the way back from a broken
// session-totp (the owner who is locked out restarts with --admin.auth-mode=basic and gets in), while wrong
// Basic passwords still lock under the key mode basic has always used.
func (g *authGuard) lockKey(src, user string) string {
	g.mu.Lock()
	space := g.keySpace
	g.mu.Unlock()
	return lockKeyIn(space, src, user)
}

// keySource is the address part of a lock key.
func keySource(key string) string {
	src, _, _ := strings.Cut(key, "|")
	return src
}

// validSourceKey accepts the keys lockKeyIn makes, of either space, and nothing else. An entry of the earlier format
// (the bare address) is not valid: it belonged to the lock that covered everybody behind one address, and is dropped
// at load.
func validSourceKey(s string) bool {
	_, _, ok := parseLockKey(s)
	return ok
}

// parseLockKey takes a key apart: the address, the key space it belongs to ("" = mode basic, sessionKeySpace =
// mode session-totp) and whether it is a key at all. It is the inverse of lockKeyIn and the one place the two shapes
// are told apart. A key whose space is not one this program knows is not valid: it is dropped at load, never read as
// basic.
func parseLockKey(s string) (src, space string, ok bool) {
	src, rest, found := strings.Cut(s, "|")
	if !found {
		return "", "", false
	}
	h := rest
	if sp, hash, tagged := strings.Cut(rest, "|"); tagged {
		if sp != sessionKeySpace {
			return "", "", false
		}
		space, h = sp, hash
	}
	if len(h) != 16 {
		return "", "", false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", "", false
	}
	if src == "unknown" {
		return src, space, true
	}
	if _, err := netip.ParseAddr(src); err != nil {
		return "", "", false
	}
	return src, space, true
}

// expiredLocked: nothing in e matters any more.
func (g *authGuard) expiredLocked(e *throttleEntry, now int64) bool {
	if e.LockedUntil > now {
		return false
	}
	if len(e.Fails) > 0 && now-e.LastFail < int64(g.window/time.Second) {
		return false
	}
	return e.LastLock == 0 || now-e.LastLock >= int64(authRepeatWindow/time.Second)
}

// save replaces the state file atomically (0600, temporary file in the same directory, fsync, rename). Called
// with g.mu held. A failure is logged (at most once a minute) and never changes an answer: the counters stay
// in memory.
func (g *authGuard) saveLocked() {
	if g.path == "" {
		return
	}
	if err := g.writeFileLocked(); err != nil {
		if now := g.now(); now.Sub(g.lastSaveLog) >= authSaveWarnEvery {
			g.lastSaveLog = now
			log.Warnf("auth throttle: the state cannot be saved to %s, a restart forgets the failure counters: %v", g.path, err)
		}
	}
}

// fileBytesLocked is the content of the state file. The ceiling is written only when it holds something.
func (g *authGuard) fileBytesLocked() ([]byte, error) {
	tf := throttleFile{Version: 1, Sources: g.entries}
	if c := g.ceiling; c.Strikes != 0 || c.StoppedUntil != 0 || len(c.Attempts) > 0 {
		tf.Ceiling = &c // a copy, taken with g.mu held
	}
	return json.Marshal(tf)
}

func (g *authGuard) writeFileLocked() error {
	data, err := g.fileBytesLocked()
	if err != nil {
		return err
	}
	return writeFileAtomic0600(g.path, data)
}

// writeFileAtomic0600 is the one way a state file of this panel is written: the directory is created 0700,
// the content goes to a temporary file in the same directory (0600), is fsynced, and is renamed over the
// target; then the directory is synced. The lock (auth-throttle.json) and the TOTP state (admin-totp.json,
// D13) both use it, so there is no second style.
func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*") // created 0600
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// buildAuthChain is the part of the handler chain that decides who gets to the application, outermost first:
// the source allowlist (403 before anything else), the login lock (429 before the credentials are compared;
// only pingPath exempt, the metrics path is counted like any other), Basic Auth. guard is nil when no credentials are configured.
func buildAuthChain(app http.Handler, username, password string, guard *authGuard, cfg authConfig, pingPath string) http.Handler {
	authed := basicAuthMiddleware(app, username, password, pingPath)
	if guard != nil {
		authed = guard.middleware(authed, cfg.trustProxy, cfg.allow, pingPath)
	}
	return adminAllowlistMiddleware(authed, cfg.allow, cfg.trustProxy)
}

// flush writes the state once (at start: it shows whether the file can be written).
func (g *authGuard) flush() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.saveLocked()
}

// check says whether src is locked and for how long. It is the first thing a request meets, before the
// credentials are looked at.
func (g *authGuard) check(src string) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entries[src]
	if e == nil {
		return false, 0
	}
	if wait := time.Unix(e.LockedUntil, 0).Sub(g.now()); e.LockedUntil != 0 && wait > 0 {
		return true, wait
	}
	return false, 0
}

type lockResult struct {
	locked  bool
	dur     time.Duration
	strikes int
}

// fail counts one failed login of src. It returns the lock this failure caused, if any.
func (g *authGuard) fail(src string) lockResult {
	var alertAddrs []string
	var res lockResult

	g.mu.Lock()
	now := g.now()
	nowU := now.Unix()
	e := g.entries[src]
	if e == nil {
		g.makeRoomLocked(nowU)
		e = &throttleEntry{}
		g.entries[src] = e
	}
	if e.LockedUntil > nowU {
		// a request that was already past the lock check when the lock was set: no second count
		g.mu.Unlock()
		return lockResult{}
	}
	windowS := int64(g.window / time.Second)
	if windowS < 1 {
		windowS = 1
	}
	kept := e.Fails[:0]
	for _, t := range e.Fails {
		if nowU-t < windowS {
			kept = append(kept, t)
		}
	}
	e.Fails = append(kept, nowU)
	e.LastFail = nowU
	if len(e.Fails) >= g.maxFailures {
		if e.LastLock != 0 && nowU-e.LastLock >= int64(authRepeatWindow/time.Second) {
			e.Strikes = 0
		}
		if e.Strikes < len(g.steps) {
			e.Strikes++
		}
		res = lockResult{locked: true, dur: g.steps[e.Strikes-1], strikes: e.Strikes}
		e.LockedUntil = nowU + int64(res.dur/time.Second)
		e.LastLock = nowU
		e.Fails = nil
	}
	alertAddrs = g.floodCheckLocked(nowU, windowS)
	g.saveLocked()
	g.mu.Unlock()

	if alertAddrs != nil && g.alert != nil {
		g.alert(g.window, alertAddrs)
	}
	return res
}

// ---- the ceiling (SPEC D8 rule 2) ----

// ceilingResult is the stop one counted attempt caused.
type ceilingResult struct {
	stopped bool
	dur     time.Duration
	strikes int // the step: 1 = 15 min, 2 = 1 h, 3 = 4 h, 4 = 24 h
	until   time.Time
}

// ceilingStopped says whether code checking is stopped and for how long. It is the first thing a login with a
// six-digit code meets, before anything is compared.
func (g *authGuard) ceilingStopped() (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ceiling.StoppedUntil == 0 {
		return false, 0
	}
	if wait := time.Unix(g.ceiling.StoppedUntil, 0).Sub(g.now()); wait > 0 {
		return true, wait
	}
	return false, 0
}

// ceilingFail counts one attempt with the right password and a wrong code, whatever its source. There is one
// counter for all sources and no per-source one: the per-source lock is a different thing and counts what it
// always counted. The authCeilingAttempts-th inside the window stops code checking.
//
// The steps do NOT copy the repeat arithmetic of the per-source lock. A stop is a repeat when it BEGINS before
// 24 h have passed since the END of the previous stop; the step then goes up one, and the last step (24 h) is
// where it stays. Under a steady attack the stop is 24 h long, every time. (Measured from the start of the
// previous lock, as F6b does, a 24 h lock would never count as a repeat and the steps would start over at 15 min;
// and escalating past the last step would lock the owner out for good.) A stop that begins exactly 24 h after the
// end of the previous one is not a repeat.
//
// Attempts that arrive while it is stopped are not counted: nothing is being checked.
func (g *authGuard) ceilingFail() ceilingResult {
	var res ceilingResult
	g.mu.Lock()
	nowU := g.now().Unix()
	c := &g.ceiling
	if c.StoppedUntil > nowU {
		g.mu.Unlock()
		return res
	}
	windowS := int64(g.window / time.Second)
	if windowS < 1 {
		windowS = 1
	}
	kept := c.Attempts[:0]
	for _, t := range c.Attempts {
		if nowU-t < windowS {
			kept = append(kept, t)
		}
	}
	c.Attempts = append(kept, nowU)
	if len(c.Attempts) >= authCeilingAttempts {
		repeat := c.StoppedUntil != 0 && nowU < c.StoppedUntil+int64(authRepeatWindow/time.Second)
		if !repeat {
			c.Strikes = 0
		}
		if c.Strikes < len(g.ceilingSteps) {
			c.Strikes++
		}
		dur := g.ceilingSteps[c.Strikes-1]
		c.StoppedUntil = nowU + int64(dur/time.Second)
		c.Attempts = nil
		res = ceilingResult{stopped: true, dur: dur, strikes: c.Strikes, until: time.Unix(c.StoppedUntil, 0)}
	}
	g.saveLocked()
	window := g.window
	g.mu.Unlock()

	if res.stopped {
		log.Warnf("auth ceiling: code checking is stopped for %s after %d logins with the right password and a wrong code (step %d)", res.dur, authCeilingAttempts, res.strikes)
		// D10: the stop is one line, by the system: the attempt that tipped it came from any source, and the ones
		// before it have their own auth.totp.fail lines. Not throttled: a stop is rare by construction.
		_ = adminAudit.system(auditActTOTPLocked, auditTOTPTarget, false, fmt.Sprintf(
			"code checking stopped for %s after %d wrong codes with the right password within %s (step %d of %d); a recovery code still works",
			res.dur, authCeilingAttempts, window, res.strikes, len(authCeilingSteps)))
		if g.ceilingAlert != nil {
			g.ceilingAlert(res, window)
		}
	}
	return res
}

// ceilingAttempts is the number of counted attempts inside the window (tests).
func (g *authGuard) ceilingAttempts() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.ceiling.Attempts)
}

// ceilingAlertText is the one Telegram line of a stop. Plain text. No code, no user name, no password.
func ceilingAlertText(res ceilingResult, window time.Duration) string {
	return fmt.Sprintf("ovpn-admin: someone with the panel password is guessing login codes: %d wrong codes within %s. "+
		"Code checking is stopped for %s (step %d of %d). A recovery code still works.",
		authCeilingAttempts, window, res.dur, res.strikes, len(authCeilingSteps))
}

// sendCeilingAlert logs CRITICAL and sends the Telegram line, when Telegram is configured, the way sendFloodAlert does.
func sendCeilingAlert(res ceilingResult, window time.Duration) {
	text := ceilingAlertText(res, window)
	log.Errorf("CRITICAL: %s", text)
	cfg, why := telegramConfigFromEnv()
	if !cfg.enabled {
		log.Warnf("auth ceiling: no Telegram line sent: %s", why)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), floodTelegramTimeout)
		defer cancel()
		if err := telegramSend(ctx, cfg, text); err != nil {
			log.Errorf("auth ceiling: the Telegram line was not sent: %v", err)
		}
	}()
}

// floodCheckLocked returns the addresses once when more than authFloodSources distinct sources have failed
// within the window, and nil otherwise; it re-arms when the number is back under the limit.
func (g *authGuard) floodCheckLocked(nowU, windowS int64) []string {
	seen := map[string]bool{}
	var addrs []string
	for key, e := range g.entries {
		if e.LastFail != 0 && nowU-e.LastFail < windowS {
			if src := keySource(key); !seen[src] {
				seen[src] = true
				addrs = append(addrs, src)
			}
		}
	}
	if len(addrs) <= authFloodSources {
		g.floodActive = false
		return nil
	}
	if g.floodActive {
		return nil
	}
	g.floodActive = true
	sort.Strings(addrs)
	return addrs
}

// makeRoomLocked drops what no longer matters and, when the table is still full, the entry that failed longest ago.
func (g *authGuard) makeRoomLocked(nowU int64) {
	if len(g.entries) < authMaxSources {
		return
	}
	for src, e := range g.entries {
		if g.expiredLocked(e, nowU) {
			delete(g.entries, src)
		}
	}
	for len(g.entries) >= authMaxSources {
		var oldest string
		var oldestT int64 = 1<<63 - 1
		for src, e := range g.entries {
			if e.LastFail < oldestT {
				oldest, oldestT = src, e.LastFail
			}
		}
		delete(g.entries, oldest)
	}
}

// succeeded clears everything known about src: a correct login ends the failure count and the repeat history.
func (g *authGuard) succeeded(src string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.entries[src]; !ok {
		return
	}
	delete(g.entries, src)
	g.saveLocked()
}

// failureCount is the number of failures inside the window that count towards the next lock (tests, metrics).
func (g *authGuard) failureCount(src string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.entries[src]; e != nil {
		return len(e.Fails)
	}
	return 0
}

// sourceKey is the address of a request: the address of clientAddr, or the peer text when the address is not one.
func (g *authGuard) sourceKey(r *http.Request, trustProxy bool) string {
	if a, ok := clientAddr(r, trustProxy); ok {
		return a.String()
	}
	if a, ok := peerAddr(r); ok {
		return a.String()
	}
	return "unknown"
}

type authAttemptKey struct{}

// authAttempt travels in the context of a request that is subject to the lock; basicAuthMiddleware reports
// the outcome of the credential comparison to it. key is the (source, account) pair, src the address alone
// (for the log).
type authAttempt struct {
	g   *authGuard
	key string
	src string
	// keepOnSuccess: a correct comparison does not clear the entry. Mode session-totp sets it on the
	// password-only paths (SPEC D8 rule 1): a correct Basic request there is not a full login, and must not
	// reset the counter of someone who is guessing codes. Always false in mode basic.
	keepOnSuccess bool
}

func authAttemptFrom(r *http.Request) *authAttempt {
	at, _ := r.Context().Value(authAttemptKey{}).(*authAttempt)
	return at
}

// failed is called for an attempt that sent credentials and was refused.
func (at *authAttempt) failed(r *http.Request, user string) {
	if at == nil {
		return
	}
	res := at.g.fail(at.key)
	if res.locked {
		log.Warnf("auth locked remote=%s for %s after %d failed logins (lock number %d within 24h)", at.src, res.dur, at.g.maxFailures, res.strikes)
		if adminAudit != nil {
			_ = adminAudit.loginEvent(auditActLoginLocked, user, at.src, adminAuditResultFail,
				fmt.Sprintf("source locked for %s after %d failed logins within %s (lock %d within 24h)", res.dur, at.g.maxFailures, at.g.window, res.strikes))
		}
	}
}

func (at *authAttempt) succeeded() {
	if at != nil && !at.keepOnSuccess {
		at.g.succeeded(at.key)
	}
}

// middleware answers 429 to a locked (source, account) pair before anything else looks at the request, and
// hands the outcome of the credential comparison to the guard. Requests for the exempt paths (/ping) pass
// untouched and are not counted; so do requests from a source inside allow (trusted: never locked, never
// counted).
func (g *authGuard) middleware(next http.Handler, trustProxy bool, allow []netip.Prefix, exempt ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(exempt, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if addr, ok := clientAddr(r, trustProxy); ok && slices.ContainsFunc(allow, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			next.ServeHTTP(w, r)
			return
		}
		src := g.sourceKey(r, trustProxy)
		user, _, _ := r.BasicAuth()
		key := g.lockKey(src, user)
		if locked, wait := g.check(key); locked {
			g.refuseLocked(w, user, src, wait)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), authAttemptKey{}, &authAttempt{g: g, key: key, src: src})))
	})
}

// refuseLocked is the 429 of a locked (source, account) pair: the audit line (once per source per window),
// Retry-After and the sentence. The Basic Auth middleware and the login form of session-totp share it.
func (g *authGuard) refuseLocked(w http.ResponseWriter, user, src string, wait time.Duration) {
	secs := int((wait + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	recordAuthRefusal(&g.lockedSeen, auditActLoginLocked, user, src,
		fmt.Sprintf("request refused, source is locked for another %ds", secs))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	fmt.Fprintf(w, "Too many failed logins for this account from this address. Try again in %s.\n", waitText(secs))
}

// waitText says how long a lock lasts, rounded up to whole minutes and carried into the hours, so that the
// sentence never reads "3 hours 60 minutes" (14395 s is 4 hours 0 minutes).
func waitText(secs int) string {
	if secs < 60 {
		return plural(secs, "second")
	}
	mins := (secs + 59) / 60
	if mins < 60 {
		return plural(mins, "minute")
	}
	return plural(mins/60, "hour") + " " + plural(mins%60, "minute")
}

func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// ---- flood alert ----

// floodAlertText is the one Telegram line. Counts and addresses are allowed in it (owner decision of 2026-11-23);
// no user name that was tried, no password.
func floodAlertText(window time.Duration, addrs []string) string {
	shown := addrs
	more := 0
	if len(shown) > authFloodListMax {
		more = len(shown) - authFloodListMax
		shown = shown[:authFloodListMax]
	}
	list := strings.Join(shown, ", ")
	if more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("ovpn-admin: failed panel logins from %d distinct sources within %s, the account is not locked: %s", len(addrs), window, list)
}

var floodTelegramTimeout = 15 * time.Second

// sendFloodAlert logs CRITICAL and sends the Telegram line, when Telegram is configured. It does not block the request.
func sendFloodAlert(window time.Duration, addrs []string) {
	text := floodAlertText(window, addrs)
	log.Errorf("CRITICAL: %s", text)
	cfg, why := telegramConfigFromEnv()
	if !cfg.enabled {
		log.Warnf("auth throttle: no Telegram line sent: %s", why)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), floodTelegramTimeout)
		defer cancel()
		if err := telegramSend(ctx, cfg, text); err != nil {
			log.Errorf("auth throttle: the Telegram line was not sent: %v", err)
		}
	}()
}

// ---- openvpn-user rehash notice ----

// auditRehashNotice writes the audit line for a re-hash that openvpn-user reported on its output. The user
// is the one the panel asked about, never a name read from the output; nothing but the costs is taken from it.
func auditRehashNotice(user, output string) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, rehashNoticePrefix) {
			continue
		}
		detail := "password hash re-made at bcrypt cost 12"
		if from, ok := strings.CutPrefix(line, rehashNoticePrefix+"cost "); ok {
			if i := strings.Index(from, " "); i > 0 {
				if _, err := strconv.Atoi(from[:i]); err == nil {
					detail = "password hash re-made at bcrypt cost 12, was cost " + from[:i]
				}
			}
		}
		_ = adminAudit.system(auditActRehash, user, true, detail)
		return
	}
}
