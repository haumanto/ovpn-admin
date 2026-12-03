package main

// Anomaly alerts beyond lockout (v0.4.0): three signals, each one plain-text Telegram line, then quiet.
//
//   - login-new-source:      a correct panel login from an address that is not in the known list
//   - sync-new-source:       a sync archive (PKI or CCD), or a part of one, sent to an address not known for that archive
//   - config-download-burst: client configurations of more than 10 different users downloaded within 15 minutes
//
// This file is the whole feature: the state (alerts-state.json next to auth-throttle.json), the three decision
// functions, the text builders, the sender and the four handlers (GET /api/alerts, POST /api/alerts/signal,
// POST /api/alerts/baseline, GET /api/alerts/downloads). The rules of the state (S1 to S9) are the ones of the
// design in the release note and the README; the short form:
//
//	S1  only an evaluation of signal 3 and its switch change `recent`; the load drops nothing by time.
//	S2  a load that cannot vouch for the record sets `from` to the clock.
//	S4  a refresh never lowers a stored time.
//	S5  a repeat is saved when its time is more than 10 seconds past the time last WRITTEN for that name.
//	S6  the unsaved flag changes under the same lock as every save, and the read copies it before it opens the file.
//	S7  only the stop save writes `clean` true, and only when Shutdown gave up on no request.
//	S8  one clock (alertsState.now) for every evaluation, `from`, the future-`since` check and the aside name.
//	S9  an aside name is unique: ...corrupt-<unix time>, then .2 to .99.
//
// It does not lock, ban, block or delay anything: a request is answered the same with the feature on, off or failing.
// It adds no flag and no environment variable. Methods of *alertsState return at once on a nil receiver, so a test
// that does not look at alerts needs no setup (the way adminAudit's do).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	"unicode"

	log "github.com/sirupsen/logrus"
)

const (
	alertsStateFileName = "alerts-state.json"

	alertSignalLogin = "login-new-source"
	alertSignalSync  = "sync-new-source"
	alertSignalBurst = "config-download-burst"

	alertArchivePKI = "PKI"
	alertArchiveCCD = "CCD"

	alertWindow       = 15 * time.Minute    // the window of every count
	alertLineLimit    = 5                   // lines per window for signal 1 and for the part deliveries of signal 2
	alertBurstLimit   = 10                  // signal 3 fires above this many different users
	alertKnownMax     = 1024                // known sources per list; the oldest go first
	alertKnownTTL     = 90 * 24 * time.Hour // a known source unused for this long is forgotten
	alertLastRefresh  = 24 * time.Hour      // `last` of a known source is saved when the stored value is older than this
	alertRecentMax    = 256                 // names kept by signal 3
	alertRepeatSave   = 10                  // seconds: S5
	alertWaitingMax   = 32                  // complete-delivery lines waiting for Telegram, per archive
	alertNameBound    = 2 * alertBurstLimit // names in the line of signal 3; the trigger never reaches it
	alertAddrBound    = 3                   // addresses in the line of signal 3
	alertNameRunes    = 32                  // a name in a line is cut to this
	alertFileMax      = 8 << 20             // the read cap, the one of the lock's file
	alertAsideMaxTry  = 99
	alertStateVersion = 1
)

// the seven sentences of GET /api/alerts/downloads when `complete` is false, in the order of the tests. Constants.
const (
	alertsWhyFile    = "state file: alerts-state.json is missing, unreadable or not what this build writes. No list: rotate every user."
	alertsWhyUnsaved = "not saved: the last save of alerts-state.json failed, so the file is behind. No list: rotate every user."
	alertsWhyOff     = "signal off: config-download-burst is switched off and records no download. No list: rotate every user."
	alertsWhyRecord  = "record starts later: the state began recording at or after since. No list: rotate every user."
	alertsWhyStale   = "stale window: since is 15 minutes or more before the newest download in the state, so names are already dropped. No list: rotate every user."
	alertsWhyLimit   = "name limit: the list would hold 256 names, the limit of the state, so names may be missing. No list: rotate every user."
	alertsWhyOdd     = "odd name: a download is recorded under a name the state cannot hold exactly. No list: rotate every user."
)

// alertsRetryDelays is how long a failed Telegram send waits before its two more tries. A variable so that a test
// does not wait five minutes.
var alertsRetryDelays = []time.Duration{30 * time.Second, 5 * time.Minute}

// errAlertsTelegramOff is what the sender answers when Telegram is not configured: no retry, a fail record.
var errAlertsTelegramOff = errors.New("Telegram is not configured")

// panelAlerts is the one alerts state of the panel. nil until main() has made it; every method returns at once on nil.
var panelAlerts *alertsState

// ---- the file ----

type alertsSrcEntry struct {
	First int64 `json:"first"`
	Last  int64 `json:"last"`
}

// alertsSrcList is what signal 1 keeps once and signal 2 keeps once per archive.
type alertsSrcList struct {
	Known    map[string]*alertsSrcEntry `json:"known"`
	Events   []int64                    `json:"events"` // the six newest event times at most
	Storm    bool                       `json:"storm"`
	Held     map[string]*alertsSrcEntry `json:"held"`
	HeldMore int                        `json:"held_more"`
}

type alertsLoginSig struct {
	Enabled *bool `json:"enabled"`
	alertsSrcList
}

type alertsSyncSig struct {
	Enabled *bool         `json:"enabled"`
	PKI     alertsSrcList `json:"PKI"`
	CCD     alertsSrcList `json:"CCD"`
}

type alertsRecentEntry struct {
	T   int64  `json:"t"`
	Src string `json:"src"`
}

type alertsBurstSig struct {
	Enabled *bool                         `json:"enabled"`
	From    int64                         `json:"from"`
	Recent  map[string]*alertsRecentEntry `json:"recent"`
	Active  bool                          `json:"active"`
}

type alertsSignals struct {
	Login alertsLoginSig `json:"login-new-source"`
	Sync  alertsSyncSig  `json:"sync-new-source"`
	Burst alertsBurstSig `json:"config-download-burst"`
}

type alertsFile struct {
	Version int           `json:"version"`
	Clean   bool          `json:"clean"`
	Signals alertsSignals `json:"signals"`
}

func alertsBool(b bool) *bool { return &b }

func alertsOn(p *bool) bool { return p == nil || *p }

func (l *alertsSrcList) normalize() {
	if l.Known == nil {
		l.Known = map[string]*alertsSrcEntry{}
	}
	if l.Held == nil {
		l.Held = map[string]*alertsSrcEntry{}
	}
	if l.Events == nil {
		l.Events = []int64{}
	}
}

func (f *alertsFile) normalize() {
	f.Version = alertStateVersion
	f.Signals.Login.alertsSrcList.normalize()
	f.Signals.Sync.PKI.normalize()
	f.Signals.Sync.CCD.normalize()
	if f.Signals.Burst.Recent == nil {
		f.Signals.Burst.Recent = map[string]*alertsRecentEntry{}
	}
	for _, p := range []**bool{&f.Signals.Login.Enabled, &f.Signals.Sync.Enabled, &f.Signals.Burst.Enabled} {
		if *p == nil {
			*p = alertsBool(true)
		}
	}
}

// ---- keys ----

// alertsPlainName is the widest set either user-name rule of the panel allows: 1 to 64 bytes, each a letter, a
// digit or one of ._-@ (truthfixes.go).
func alertsPlainName(s string) bool {
	if len(s) < 1 || len(s) > usernameMaxBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isUsernameAlnum(c) && c != '.' && c != '_' && c != '-' && c != '@' {
			return false
		}
	}
	return true
}

// alertsNameKey is the key of a name in `recent`: the name itself when it is a plain name, otherwise "sha256:" and
// the hex digest of its bytes. One key per different name, so the count is as before.
func alertsNameKey(name string) string {
	if alertsPlainName(name) {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func alertsValidNameKey(k string) bool {
	if alertsPlainName(k) {
		return true
	}
	h, ok := strings.CutPrefix(k, "sha256:")
	if !ok || len(h) != 64 {
		return false
	}
	b, err := hex.DecodeString(h)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == h
}

// alertsSourceKey is the key of an address in a known list: the exact address for IPv4, the /64 for IPv6 (the ban
// engine treats a /64 as one source, bans.go).
func alertsSourceKey(addr netip.Addr) string {
	addr = addr.WithZone("").Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func alertsValidSourceKey(k string) bool {
	if strings.Contains(k, "/") {
		p, err := netip.ParsePrefix(k)
		return err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == "" && p.Bits() == 64 && p.Masked() == p && p.String() == k
	}
	a, err := netip.ParseAddr(k)
	return err == nil && a.Is4() && a.String() == k
}

// alertsSourceParam reads the `source` of a baseline call: an address (IPv6 becomes its /64) or a /64 as the lists
// print it.
func alertsSourceParam(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if a, ok := parseAddrLoose(s); ok {
		return alertsSourceKey(a), true
	}
	if alertsValidSourceKey(s) {
		return s, true
	}
	return "", false
}

// ---- the state ----

type alertsState struct {
	mu   sync.Mutex
	now  func() time.Time // S8: the one clock; tests replace it as they replace authGuard.now
	path string           // "" = memory only

	proxy    bool // --admin.trust-proxy, for sessionSource at the call sites
	allow    []netip.Prefix
	password string // memory only: for the mask of the names in a line (section 4)

	send      func(ctx context.Context, text string) error // the alert hook: one try of one line; tests replace it
	readSeam  func()                                       // the seam of the read: once per call, after the file was read
	writeFile func(path string, data []byte) error         // the way the file is written; a test makes a save fail with it

	file        alertsFile
	written     map[string]int64 // S5: the time the FILE holds per name; never saved
	unsaved     bool             // S6
	loaded      bool
	lastSaveLog time.Time
	lastLine    map[string]int64 // time of the last line per signal (and archive); memory only
	waiting     map[string]int   // complete-delivery lines waiting for Telegram, per archive
	wg          sync.WaitGroup   // deliveries in flight (tests wait on it)
}

func newAlertsState(cfg authConfig, password, stateDir string) *alertsState {
	if stateDir == "" {
		stateDir = authThrottleDefaultDir
	}
	a := &alertsState{
		now:       time.Now,
		path:      filepath.Join(stateDir, alertsStateFileName),
		proxy:     cfg.trustProxy,
		allow:     cfg.allow,
		password:  password,
		send:      alertsTelegramSend,
		writeFile: writeFileAtomic0600,
		written:   map[string]int64{},
		lastLine:  map[string]int64{},
		waiting:   map[string]int{},
	}
	a.file = alertsFreshFile(a.now().Unix())
	return a
}

func alertsFreshFile(now int64) alertsFile {
	f := alertsFile{Version: alertStateVersion}
	f.Signals.Burst.From = now
	f.normalize()
	return f
}

// trustProxy is what the call sites hand to sessionSource.
func (a *alertsState) trustProxy() bool { return a != nil && a.proxy }

// wait blocks until every delivery in flight has finished (tests).
func (a *alertsState) wait() {
	if a != nil {
		a.wg.Wait()
	}
}

func (a *alertsState) allowed(addr netip.Addr) bool {
	return slices.ContainsFunc(a.allow, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// ---- reading the file ----

type alertsRead struct {
	f       *os.File // the open descriptor, kept until the check before a move aside is over; nil when it did not open
	af      alertsFile
	err     error
	missing bool // no file at all
	opened  bool // it opened: only then can it be moved aside by the read
}

func (r *alertsRead) close() {
	if r.f != nil {
		_ = r.f.Close()
		r.f = nil
	}
}

// readAlertsFile opens the file with no symlink followed, reads it with the 8 MiB cap at the read itself, parses it and
// asks for version 1. No lock is held over it.
func readAlertsFile(path string) *alertsRead {
	r := &alertsRead{}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		r.missing, r.err = true, err
		return r
	}
	if err != nil {
		r.err = err
		return r
	}
	r.f, r.opened = f, true
	if err := json.NewDecoder(&limitedFile{f: f, left: alertFileMax}).Decode(&r.af); err != nil {
		r.err = err
		return r
	}
	if r.af.Version != alertStateVersion {
		r.err = fmt.Errorf("unknown version %d", r.af.Version)
	}
	return r
}

// renameAsideLocked moves the file at a.path to its aside name (S9). The caller holds a.mu.
func (a *alertsState) renameAsideLocked() (string, error) {
	base := a.path + ".corrupt-" + strconv.FormatInt(a.now().Unix(), 10)
	name := base
	for n := 1; ; n++ {
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			break
		}
		if n >= alertAsideMaxTry {
			return "", errors.New("no free aside name")
		}
		name = base + "." + strconv.Itoa(n+1)
	}
	if err := os.Rename(a.path, name); err != nil {
		return "", err
	}
	return name, nil
}

// moveAsideIfSame is the read's move aside: only when the path still names the file that was read, known by device
// and inode of the open descriptor. Under the lock, so that no save of this process changes the path between the
// look and the move.
func (a *alertsState) moveAsideIfSame(r *alertsRead) {
	if r.f == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fi, err := os.Lstat(a.path)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	ofi, err := r.f.Stat()
	if err != nil {
		return
	}
	st, ok1 := fi.Sys().(*syscall.Stat_t)
	ost, ok2 := ofi.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || st.Dev != ost.Dev || st.Ino != ost.Ino {
		return
	}
	if name, err := a.renameAsideLocked(); err != nil {
		log.Errorf("alerts: %s was not usable and could not be moved aside: %v", a.path, err)
	} else {
		log.Errorf("alerts: %s was not usable, moved aside to %s", a.path, name)
	}
}

// load reads the state of an earlier run (S1, S2, S7). The load drops nothing by time. A file that cannot be used is
// moved aside and the state starts empty; the panel starts either way, and an empty known list makes the next login
// fire, so a damaged file fails loud.
func (a *alertsState) load() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().Unix()
	a.file = alertsFreshFile(now)
	a.written = map[string]int64{}
	a.loaded = true
	if a.path == "" {
		return nil
	}
	rd := readAlertsFile(a.path)
	defer rd.close()
	if rd.missing {
		return nil
	}
	if rd.err != nil {
		moved, err := a.renameAsideLocked()
		if err != nil {
			return fmt.Errorf("%s was not usable (%v) and could not be moved aside (%v), the alerts start empty", a.path, rd.err, err)
		}
		return fmt.Errorf("%s was not usable (%v), moved aside to %s, the alerts start empty and the next login from every address fires", a.path, rd.err, moved)
	}
	a.adoptLocked(rd.af, now)
	return nil
}

// adoptLocked takes a file that parsed as the state, with the rules of S2.
func (a *alertsState) adoptLocked(af alertsFile, now int64) {
	breakInRecord := false
	if !af.Clean {
		log.Error("alerts: the last stop was not clean, so config-download-burst can list downloads from now on only")
		breakInRecord = true
	}
	af.normalize()
	for _, l := range []*alertsSrcList{&af.Signals.Login.alertsSrcList, &af.Signals.Sync.PKI, &af.Signals.Sync.CCD} {
		adoptSrcList(l)
	}
	b := &af.Signals.Burst
	if b.From <= 0 {
		breakInRecord = true
	}
	for k, e := range b.Recent {
		if e == nil || e.T <= 0 || !alertsValidNameKey(k) {
			delete(b.Recent, k) // an entry this code does not write: the one thing a load drops
			breakInRecord = true
			continue
		}
		if e.Src != "" {
			if ad, ok := parseAddrLoose(e.Src); ok && ad.String() == e.Src {
				continue
			}
			e.Src = ""
		}
	}
	for len(b.Recent) > alertRecentMax {
		dropOldestRecent(b.Recent)
		breakInRecord = true
	}
	if breakInRecord {
		b.From = now
	}
	a.file = af
	for k, e := range b.Recent {
		a.written[k] = e.T
	}
}

func adoptSrcList(l *alertsSrcList) {
	for _, m := range []map[string]*alertsSrcEntry{l.Known, l.Held} {
		for k, e := range m {
			if e == nil || !alertsValidSourceKey(k) {
				delete(m, k)
			}
		}
		for len(m) > alertKnownMax {
			dropOldestSource(m)
		}
	}
	if len(l.Events) > alertLineLimit+1 {
		l.Events = l.Events[len(l.Events)-(alertLineLimit+1):]
	}
	if l.HeldMore < 0 {
		l.HeldMore = 0
	}
}

// dropOldestRecent removes the entry with the smallest time (the smaller key on a tie).
func dropOldestRecent(m map[string]*alertsRecentEntry) {
	var oldest string
	var oldestT int64
	first := true
	for k, e := range m {
		if first || e.T < oldestT || (e.T == oldestT && k < oldest) {
			oldest, oldestT, first = k, e.T, false
		}
	}
	if !first {
		delete(m, oldest)
	}
}

func dropOldestSource(m map[string]*alertsSrcEntry) {
	var oldest string
	var oldestT int64
	first := true
	for k, e := range m {
		if first || e.Last < oldestT || (e.Last == oldestT && k < oldest) {
			oldest, oldestT, first = k, e.Last, false
		}
	}
	if !first {
		delete(m, oldest)
	}
}

// ---- writing the file ----

// saveLocked writes the whole state. Every save and every change of the unsaved flag happens under a.mu (S6). clean is
// true only in the stop save (S7). A failure is logged at most once a minute, sets the flag and changes no answer but
// that of the read.
func (a *alertsState) saveLocked(clean bool) bool {
	if a.path == "" {
		return true
	}
	a.file.normalize()
	a.file.Clean = clean
	data, err := json.Marshal(a.file)
	if err == nil {
		err = a.writeFile(a.path, data)
	}
	if err != nil {
		a.unsaved = true
		if now := a.now(); now.Sub(a.lastSaveLog) >= authSaveWarnEvery {
			a.lastSaveLog = now
			log.Warnf("alerts: the state cannot be saved to %s, a restart forgets what is new since the last save: %v", a.path, err)
		}
		return false
	}
	a.unsaved = false
	for k, e := range a.file.Signals.Burst.Recent {
		a.written[k] = e.T
	}
	return true
}

// flush is the first save at start. It writes clean false.
func (a *alertsState) flush() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.saveLocked(false)
}

// stopSave is the one call of the stop path (closeTrailOnSignal): it saves once more, after the trail is closed.
// gaveUp is true when Shutdown returned an error, because a request that outlives it can still record a name; then
// `clean` is false. A stop that comes before the state is loaded saves nothing. It writes no audit record.
func (a *alertsState) stopSave(gaveUp bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.loaded {
		return
	}
	a.saveLocked(!gaveUp)
}

// ---- the events ----

// alertsEvent is one thing decided under the lock and done after it: a line to send, or a record to write.
type alertsEvent struct {
	kind     string // "line" | "storm" | "held" | "refused" | "config"
	signal   string
	lineKey  string // the key of lastLine; "" = none
	text     string
	detail   string // the record detail without its outcome
	reserved string // the archive whose waiting counter this line holds
}

// run does the events decided by an evaluation. It never blocks the request on Telegram.
func (a *alertsState) run(evs []alertsEvent) {
	for _, e := range evs {
		switch e.kind {
		case "held":
			// no line, one record; the result is fail because the record's ok means Telegram accepted a line
			a.record(e.signal, false, e.detail+" held: storm")
		case "refused":
			log.Errorf("CRITICAL: %s", alertsCut(e.text))
			a.record(e.signal, false, e.detail+" not sent: "+fmt.Sprintf("%d lines of this archive are waiting for Telegram", alertWaitingMax))
		default:
			a.deliver(e)
		}
	}
}

// record writes one alert.notify record (actor system). The detail holds typed values only: an address, a count, an
// archive, a number of bytes, a status.
func (a *alertsState) record(target string, ok bool, detail string) {
	_ = adminAudit.system(auditActAlertNotify, target, ok, detail)
}

// alertsCut is the whole line cut to the Telegram limit, the way the self-test message is.
func alertsCut(text string) string {
	if parts := splitTelegramText(text, telegramMaxText); len(parts) > 0 {
		return parts[0]
	}
	return text
}

// deliver copies sendFloodAlert: an error-level log line first, then the Telegram line from a goroutine, never
// blocking the request. A failed send is tried twice more from the same goroutine (30 seconds, 5 minutes), then
// recorded as failed. No state is kept for the retry.
func (a *alertsState) deliver(e alertsEvent) {
	text := alertsCut(e.text)
	log.Errorf("CRITICAL: %s", text)
	if e.lineKey != "" {
		a.mu.Lock()
		a.lastLine[e.lineKey] = a.now().Unix()
		a.mu.Unlock()
	}
	send := a.send
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		err := alertsSendWithRetry(send, text)
		if e.reserved != "" {
			a.mu.Lock()
			a.waiting[e.reserved]--
			a.mu.Unlock()
		}
		if e.kind == "config" {
			if err != nil {
				log.Errorf("alerts: the Telegram line was not sent: %v", err)
			}
			return
		}
		if err != nil {
			a.record(e.signal, false, e.detail+" not sent: "+err.Error())
			return
		}
		a.record(e.signal, true, e.detail+" sent")
	}()
}

func alertsSendWithRetry(send func(context.Context, string) error, text string) error {
	var err error
	for i := 0; ; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), floodTelegramTimeout)
		err = send(ctx, text)
		cancel()
		if err == nil || errors.Is(err, errAlertsTelegramOff) {
			break
		}
		if i >= len(alertsRetryDelays) {
			err = fmt.Errorf("failed after %d attempts: %w", i+1, err)
			break
		}
		log.Warnf("alerts: the Telegram line was not sent (%v), trying again in %s", err, alertsRetryDelays[i])
		time.Sleep(alertsRetryDelays[i])
	}
	return err
}

// alertsTelegramSend is one try with the sender the panel already has. With Telegram off a warning says no line was
// sent, and the caller keeps what it learned.
func alertsTelegramSend(ctx context.Context, text string) error {
	cfg, why := telegramConfigFromEnv()
	if !cfg.enabled {
		log.Warnf("alerts: no Telegram line sent: %s", why)
		return errAlertsTelegramOff
	}
	return telegramSend(ctx, cfg, text)
}

// ---- signals 1 and 2: new sources ----

type alertsDecision int

const (
	alertsKnown     alertsDecision = iota // known (or held and still held): nothing
	alertsHeldQuiet                       // held, quiet
	alertsHeldCount                       // held past the cap: only counted
	alertsLine                            // the event's own line
	alertsStorm                           // the storm line, and this source is held
	alertsHeldNew                         // held: a record and no line
)

type alertsSrcResult struct {
	d           alertsDecision
	knownBefore int
	heldCleared int // sources held by the storm this event ended
}

// addKnownLocked makes a source known, forgetting what is past its 90 days and then the oldest while the list is full.
func addKnownLocked(l *alertsSrcList, key string, now int64) {
	if len(l.Known) >= alertKnownMax {
		for k, e := range l.Known {
			if now-e.Last >= int64(alertKnownTTL/time.Second) {
				delete(l.Known, k)
			}
		}
		for len(l.Known) >= alertKnownMax {
			dropOldestSource(l.Known)
		}
	}
	l.Known[key] = &alertsSrcEntry{First: now, Last: now}
}

// knownLocked looks a source up. A hit refreshes `last` when the stored one is older than 24 hours (and says so);
// a source unused for 90 days is forgotten and unknown.
func knownLocked(l *alertsSrcList, key string, now int64) (known, changed bool) {
	e := l.Known[key]
	if e == nil {
		return false, false
	}
	if now-e.Last >= int64(alertKnownTTL/time.Second) {
		delete(l.Known, key)
		return false, true
	}
	if now-e.Last > int64(alertLastRefresh/time.Second) {
		e.Last = now
		return true, true
	}
	return true, false
}

// eventLocked is the storm rule of one list for an event of the kind "first request from an address that is neither
// known nor held" (signal 1) or "part delivery" (signal 2). learn is true for signal 1: the source becomes known when
// its own line is sent. For a part delivery it stays unknown.
func eventLocked(l *alertsSrcList, key string, now int64, learn bool) (res alertsSrcResult, changed bool) {
	known, ch := knownLocked(l, key, now)
	changed = ch
	if known {
		res.d = alertsKnown
		return
	}
	windowS := int64(alertWindow / time.Second)
	kept := l.Events[:0]
	for _, t := range l.Events {
		if now-t < windowS {
			kept = append(kept, t)
		}
	}
	if len(kept) != len(l.Events) {
		changed = true
	}
	l.Events = kept
	if l.Storm {
		if len(l.Events)+1 <= alertLineLimit {
			// the count is back under the limit: the storm ends, and this request is an ordinary event
			res.heldCleared = len(l.Held) + l.HeldMore
			l.Held, l.HeldMore, l.Storm = map[string]*alertsSrcEntry{}, 0, false
			changed = true
		} else if _, held := l.Held[key]; held {
			res.d = alertsHeldQuiet
			return
		} else if len(l.Held) >= alertKnownMax {
			// HELD-CAP H1 to H3: a request past the cap of the held set is only counted. It is no event: it adds no time
			// to the window, so a full held set cannot keep the storm open. It sets changed, because the return below
			// skips the line that does, and an unsaved count is lost by a hard stop (H7). The order is the rule: the
			// clear test is first (H4) and the held arm second, so a held source is never counted twice.
			l.HeldMore++
			res.d = alertsHeldCount
			changed = true
			return
		}
	}
	l.Events = append(l.Events, now)
	if len(l.Events) > alertLineLimit+1 {
		l.Events = l.Events[len(l.Events)-(alertLineLimit+1):]
	}
	changed = true
	res.knownBefore = len(l.Known)
	if l.Storm {
		res.d = holdLocked(l, key, now)
		return
	}
	if len(l.Events) <= alertLineLimit {
		if learn {
			addKnownLocked(l, key, now)
		}
		res.d = alertsLine
		return
	}
	l.Storm = true
	holdLocked(l, key, now)
	res.d = alertsStorm
	return
}

// holdLocked puts a source into the held set, which is capped; past the cap it is only counted.
func holdLocked(l *alertsSrcList, key string, now int64) alertsDecision {
	if len(l.Held) < alertKnownMax {
		l.Held[key] = &alertsSrcEntry{First: now, Last: now}
		return alertsHeldNew
	}
	l.HeldMore++
	return alertsHeldCount
}

// archiveList is the list of one archive; nil for a name that is neither.
func (s *alertsSyncSig) archiveList(archive string) *alertsSrcList {
	switch archive {
	case alertArchivePKI:
		return &s.PKI
	case alertArchiveCCD:
		return &s.CCD
	}
	return nil
}

// loginNewSource is signal 1. src is the address string the call site took with sessionSource: an address the check
// reads again, or "unknown", which is not evaluated.
func (a *alertsState) loginNewSource(src string) {
	if a == nil {
		return
	}
	addr, ok := parseAddrLoose(src)
	if !ok {
		return
	}
	var evs []alertsEvent
	a.mu.Lock()
	sig := &a.file.Signals.Login
	if alertsOn(sig.Enabled) && !a.allowed(addr) {
		now := a.now().Unix()
		res, changed := eventLocked(&sig.alertsSrcList, alertsSourceKey(addr), now, true)
		shown := addr.String()
		detail := "source=" + shown
		switch res.d {
		case alertsLine:
			evs = append(evs, alertsEvent{kind: "line", signal: alertSignalLogin, lineKey: alertSignalLogin, detail: detail,
				text: alertsLoginText(shown, res.knownBefore, adminSessionMode, res.heldCleared)})
		case alertsStorm:
			evs = append(evs,
				alertsEvent{kind: "storm", signal: alertSignalLogin, lineKey: alertSignalLogin, detail: "storm line", text: alertsLoginStormText()},
				alertsEvent{kind: "held", signal: alertSignalLogin, detail: detail})
		case alertsHeldNew:
			evs = append(evs, alertsEvent{kind: "held", signal: alertSignalLogin, detail: detail})
		}
		if changed {
			a.saveLocked(false)
		}
	}
	a.mu.Unlock()
	a.run(evs)
}

// basicLogin is the call of the successful branch of basicAuthMiddleware. In mode session-totp that branch serves only
// the password-only paths (a slave, a metrics scraper), which are not a panel login, so there it does nothing.
func (a *alertsState) basicLogin(src string) {
	if adminSessionMode {
		return
	}
	a.loginNewSource(src)
}

// sessionLogin is the call at the two hand-outs of a session cookie.
func (a *alertsState) sessionLogin(src string) { a.loginNewSource(src) }

// ---- signal 2: the counting writer and what it measured ----

type alertsOutcome int

const (
	alertsNothing alertsOutcome = iota
	alertsComplete
	alertsPart
)

// alertsDelivery is what the counting writer recorded of one response.
type alertsDelivery struct {
	status        int
	contentLength string
	bytes         int64
	err           error
}

// alertsCountingWriter wraps the response http.ServeFile writes to. It records the status given to WriteHeader, the
// Content-Length header at that moment, the bytes Write accepted and the first error Write returned. It does not
// offer ReadFrom, so the archive is copied through a buffer and every byte is counted.
type alertsCountingWriter struct {
	http.ResponseWriter
	d       alertsDelivery
	started bool
}

func (w *alertsCountingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *alertsCountingWriter) start(code int) {
	if !w.started {
		w.started = true
		w.d.status = code
		w.d.contentLength = w.ResponseWriter.Header().Get("Content-Length")
	}
}

func (w *alertsCountingWriter) WriteHeader(code int) {
	w.start(code)
	w.ResponseWriter.WriteHeader(code)
}

func (w *alertsCountingWriter) Write(p []byte) (int, error) {
	w.start(http.StatusOK)
	n, err := w.ResponseWriter.Write(p)
	w.d.bytes += int64(n)
	if err != nil && w.d.err == nil {
		w.d.err = err
	}
	return n, err
}

// outcome is what the handler passes on after http.ServeFile returned.
func (w *alertsCountingWriter) outcome() alertsDelivery { return w.d }

// classifyDelivery sorts a response into one of three outcomes. Complete: GET, status 200, no failed write, bytes equal
// to a Content-Length above zero. Nothing: no archive byte left (HEAD, a status that is neither 200 nor 206, no byte).
// Part: everything else; the signal cannot tell how much left, so it trusts nothing.
func classifyDelivery(method string, d alertsDelivery) alertsOutcome {
	if method == http.MethodHead || (d.status != http.StatusOK && d.status != http.StatusPartialContent) || d.bytes <= 0 {
		return alertsNothing
	}
	if method == http.MethodGet && d.status == http.StatusOK && d.err == nil {
		if n, err := strconv.ParseInt(d.contentLength, 10, 64); err == nil && n > 0 && n == d.bytes {
			return alertsComplete
		}
	}
	return alertsPart
}

// syncServed is signal 2. archive is PKI or CCD, chosen by the handler. src is the address string of the call site.
func (a *alertsState) syncServed(archive, src, method string, d alertsDelivery) {
	if a == nil {
		return
	}
	outcome := classifyDelivery(method, d)
	if outcome == alertsNothing {
		return
	}
	addr, ok := parseAddrLoose(src)
	if !ok {
		return
	}
	var evs []alertsEvent
	a.mu.Lock()
	sig := &a.file.Signals.Sync
	l := sig.archiveList(archive)
	if l != nil && alertsOn(sig.Enabled) {
		now := a.now().Unix()
		key := alertsSourceKey(addr)
		shown := addr.String()
		lineKey := alertSignalSync + "/" + archive
		base := "archive=" + archive + " source=" + shown
		changed := false
		if outcome == alertsComplete {
			evs, changed = a.completeLocked(l, archive, key, shown, lineKey, base, now)
		} else {
			part := fmt.Sprintf("%s part bytes=%d status=%d", base, d.bytes, d.status)
			var res alertsSrcResult
			res, changed = eventLocked(l, key, now, false)
			switch res.d {
			case alertsLine:
				evs = append(evs, alertsEvent{kind: "line", signal: alertSignalSync, lineKey: lineKey, detail: part,
					text: alertsSyncPartText(archive, shown, res.knownBefore, d.bytes, d.status, res.heldCleared)})
			case alertsStorm:
				evs = append(evs,
					alertsEvent{kind: "storm", signal: alertSignalSync, lineKey: lineKey, detail: "archive=" + archive + " storm line", text: alertsSyncStormText(archive)},
					alertsEvent{kind: "held", signal: alertSignalSync, detail: part})
			case alertsHeldNew:
				evs = append(evs, alertsEvent{kind: "held", signal: alertSignalSync, detail: part})
			}
		}
		if changed {
			a.saveLocked(false)
		}
	}
	a.mu.Unlock()
	a.run(evs)
}

// completeLocked is a complete delivery: outside the storm rule. To a source not known for that archive it sends its
// line at once and makes the source known; it does not read `storm` or the held set, is not counted in the events, and
// takes the source out of the held set. At most 32 such lines per archive wait for Telegram at once; a delivery that
// finds 32 waiting is refused, and its source is NOT made known.
func (a *alertsState) completeLocked(l *alertsSrcList, archive, key, shown, lineKey, base string, now int64) ([]alertsEvent, bool) {
	known, changed := knownLocked(l, key, now)
	if known {
		return nil, changed
	}
	detail := base + " complete"
	text := alertsSyncServedText(archive, shown, len(l.Known), l.Storm, len(l.Held)+l.HeldMore)
	if a.waiting[archive] >= alertWaitingMax {
		return []alertsEvent{{kind: "refused", signal: alertSignalSync, detail: detail, text: text}}, changed
	}
	delete(l.Held, key)
	addKnownLocked(l, key, now)
	a.waiting[archive]++
	return []alertsEvent{{kind: "line", signal: alertSignalSync, lineKey: lineKey, detail: detail, text: text, reserved: archive}}, true
}

// ---- signal 3: a burst of configuration downloads ----

// configDownloaded is signal 3. It is called after the handler rendered a configuration, with the error of the render:
// only a render without an error is counted. name is the name the handler rendered, untouched; src is the address
// string of the call site, and "unknown" (not an address) is recorded as an empty `src`.
func (a *alertsState) configDownloaded(name, src string, renderErr error) {
	if a == nil || renderErr != nil {
		return
	}
	shownSrc := ""
	if ad, ok := parseAddrLoose(src); ok {
		shownSrc = ad.String()
	}
	var ev *alertsEvent
	a.mu.Lock()
	sig := &a.file.Signals.Burst
	if alertsOn(sig.Enabled) {
		ev = a.burstLocked(sig, name, shownSrc)
	}
	a.mu.Unlock()
	if ev != nil {
		a.run([]alertsEvent{*ev})
	}
}

// burstLocked runs the three steps of the trigger and the save rules S4 and S5.
func (a *alertsState) burstLocked(sig *alertsBurstSig, name, src string) *alertsEvent {
	now := a.now().Unix()
	windowS := int64(alertWindow / time.Second)
	key := alertsNameKey(name)
	save := false

	// 1. drop every name whose newest download is 15 minutes old or older
	for k, e := range sig.Recent {
		if now-e.T >= windowS {
			delete(sig.Recent, k)
			delete(a.written, k)
		}
	}
	// 2. at or below the limit before this name is added: re-arm
	if len(sig.Recent) <= alertBurstLimit && sig.Active {
		sig.Active = false
		save = true
	}
	// 3. add the name, or refresh its time; a refresh never lowers a stored time (S4)
	if e := sig.Recent[key]; e == nil {
		sig.Recent[key] = &alertsRecentEntry{T: now, Src: src}
		save = true // a name that enters D is saved at once
	} else {
		if now > e.T {
			e.T, e.Src = now, src
		}
		if now-a.written[key] > alertRepeatSave { // S5: from the time the FILE holds, not the time in memory
			save = true
		}
	}
	for len(sig.Recent) > alertRecentMax {
		victim := oldestRecentKey(sig.Recent)
		delete(sig.Recent, victim)
		delete(a.written, victim)
	}
	var ev *alertsEvent
	if len(sig.Recent) > alertBurstLimit && !sig.Active {
		sig.Active = true
		save = true
		ev = a.burstEventLocked(sig)
	}
	if save {
		a.saveLocked(false)
	}
	return ev
}

func oldestRecentKey(m map[string]*alertsRecentEntry) string {
	var oldest string
	var oldestT int64
	first := true
	for k, e := range m {
		if first || e.T < oldestT || (e.T == oldestT && k < oldest) {
			oldest, oldestT, first = k, e.T, false
		}
	}
	return oldest
}

// burstEventLocked builds the line of signal 3 from the names in `recent`, masked first (section 4): control
// characters replaced, every occurrence of the Basic password replaced by [redacted], then cut to 32 runes. The state,
// the view and the read keep the raw name.
func (a *alertsState) burstEventLocked(sig *alertsBurstSig) *alertsEvent {
	keys := make([]string, 0, len(sig.Recent))
	oldest := int64(0)
	addrSet := map[string]bool{}
	for k, e := range sig.Recent {
		keys = append(keys, k)
		if oldest == 0 || e.T < oldest {
			oldest = e.T
		}
		if e.Src != "" {
			addrSet[e.Src] = true
		}
	}
	sort.Strings(keys)
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = alertsMaskName(k, a.password)
	}
	addrs := make([]string, 0, len(addrSet))
	for ad := range addrSet {
		addrs = append(addrs, ad)
	}
	sort.Strings(addrs)
	since := time.Unix(oldest, 0).UTC()
	return &alertsEvent{
		kind: "line", signal: alertSignalBurst, lineKey: alertSignalBurst,
		detail: fmt.Sprintf("users=%d since=%s", len(keys), since.Format(time.RFC3339)),
		text:   alertsBurstText(len(keys), addrs, names, since, adminSessionMode),
	}
}

// alertsMaskName is a name as a line may show it: valid UTF-8, control characters as spaces, the Basic password
// masked (before the cut, so that a cut cannot leave a piece of it), then cut to 32 runes.
func alertsMaskName(name, password string) string {
	name = strings.ToValidUTF8(name, "?")
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, name)
	if password != "" {
		name = strings.ReplaceAll(name, password, adminAuditRedacted)
	}
	return truncateRunes(name, alertNameRunes)
}

// ---- the text builders: pure functions of typed values, so that a request never reaches them ----

const (
	alertsLoginAction   = "Not you? Change BASIC_PASSWORD and read the audit trail."
	alertsLoginActionS  = "Not you? Change BASIC_PASSWORD, re-enroll the second factor and read the audit trail."
	alertsPKIAction     = "Not your slave? Change OVPN_MASTER_TOKEN; every client key was in it."
	alertsCCDAction     = "Not your slave? Change OVPN_MASTER_TOKEN; whoever holds it can take the PKI archive too."
	alertsPKIPartAction = "Not your slave? Change OVPN_MASTER_TOKEN; treat every client key as copied."
	alertsBurstPath     = "/api/alerts/downloads?since="
)

// alertsWithClause appends a clause after a semicolon, the form the trail uses for skipped lines: the final full stop
// of the sentence gives way to it.
func alertsWithClause(line, clause string) string {
	return strings.TrimSuffix(line, ".") + "; " + clause
}

func alertsLoginText(addr string, known int, session bool, held int) string {
	action := alertsLoginAction
	if session {
		action = alertsLoginActionS
	}
	line := fmt.Sprintf("ovpn-admin: panel login from a new source %s (%d known). %s", addr, known, action)
	if held > 0 {
		line = alertsWithClause(line, fmt.Sprintf("%d held during the storm, see the audit trail", held))
	}
	return line
}

func alertsLoginStormText() string {
	return fmt.Sprintf("ovpn-admin: more than %d new panel login sources within %s. Lines for this signal are held until the count drops; the audit trail has each one.",
		alertLineLimit, alertWindow)
}

func alertsArchiveAction(archive string) string {
	if archive == alertArchiveCCD {
		return alertsCCDAction
	}
	return alertsPKIAction
}

// alertsSyncServedText is the line of a complete delivery; while the archive's storm is set it ends with the held count.
func alertsSyncServedText(archive, addr string, known int, storm bool, held int) string {
	line := fmt.Sprintf("ovpn-admin: sync archive (%s) served to a new source %s (%d known). %s", archive, addr, known, alertsArchiveAction(archive))
	if storm {
		line = alertsWithClause(line, fmt.Sprintf("%d sources held for part deliveries, see the audit trail", held))
	}
	return line
}

func alertsSyncPartText(archive, addr string, known int, bytes int64, status, held int) string {
	action := alertsPKIPartAction
	if archive == alertArchiveCCD {
		action = alertsCCDAction
	}
	line := fmt.Sprintf("ovpn-admin: sync archive (%s) sent in part to a new source %s (%d known), %d bytes with status %d. %s", archive, addr, known, bytes, status, action)
	if held > 0 {
		line = alertsWithClause(line, fmt.Sprintf("%d held during the storm, see the audit trail", held))
	}
	return line
}

func alertsSyncStormText(archive string) string {
	line := fmt.Sprintf("ovpn-admin: more than %d part deliveries of the sync archive (%s) to new sources within %s. Part lines for it are held until the count drops; a complete delivery is still announced.",
		alertLineLimit, archive, alertWindow)
	if archive == alertArchivePKI {
		line += " Treat every client key as copied."
	}
	return line
}

// alertsBurstText is the line of signal 3. names are masked already; at most alertNameBound are printed, then "and N
// more"; at most alertAddrBound addresses. count is the number of names in the window, since the time of the oldest.
func alertsBurstText(count int, addrs, names []string, since time.Time, session bool) string {
	shown, more := names, 0
	if len(shown) > alertNameBound {
		more = len(shown) - alertNameBound
		shown = shown[:alertNameBound]
	}
	list := strings.Join(shown, ", ")
	if more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	from := ""
	if len(addrs) > 0 {
		sa, am := addrs, 0
		if len(sa) > alertAddrBound {
			am = len(sa) - alertAddrBound
			sa = sa[:alertAddrBound]
		}
		from = " from " + strings.Join(sa, ", ")
		if am > 0 {
			from += fmt.Sprintf(" and %d more", am)
		}
	}
	when := since.UTC().Format(time.RFC3339)
	action := "Not you? Change BASIC_PASSWORD, then rotate every user listed by " + alertsBurstPath + when + ", not only these."
	if session {
		action = "Not you? Change BASIC_PASSWORD, re-enroll the second factor, then rotate every user listed by " + alertsBurstPath + when + ", not only these."
	}
	return fmt.Sprintf("ovpn-admin: client configurations of %d users downloaded within %s%s: %s. Later downloads get no line while the count stays above %d. %s",
		count, alertWindow, from, list, alertBurstLimit, action)
}

func alertsConfigText(signal, what, addr string) string {
	return fmt.Sprintf("ovpn-admin: alert %s %s from %s.", signal, what, addr)
}

// ---- GET /api/alerts: the view ----

type alertsViewList struct {
	Known    int      `json:"known"`
	Sources  []string `json:"sources"`
	LastLine *string  `json:"last_line"`
	Storm    bool     `json:"storm"`
	Held     int      `json:"held"`
}

type alertsViewBurst struct {
	Enabled  bool     `json:"enabled"`
	Active   bool     `json:"active"`
	Count    int      `json:"count"`
	Users    []string `json:"users"`
	LastLine *string  `json:"last_line"`
}

type alertsView struct {
	Signals struct {
		Login struct {
			Enabled bool `json:"enabled"`
			alertsViewList
		} `json:"login-new-source"`
		Sync struct {
			Enabled  bool                      `json:"enabled"`
			Archives map[string]alertsViewList `json:"archives"`
		} `json:"sync-new-source"`
		Burst alertsViewBurst `json:"config-download-burst"`
	} `json:"signals"`
}

func (a *alertsState) lastLineText(key string) *string {
	t := a.lastLine[key]
	if t == 0 {
		return nil
	}
	s := time.Unix(t, 0).UTC().Format(time.RFC3339)
	return &s
}

func (a *alertsState) viewList(l *alertsSrcList, key string) alertsViewList {
	v := alertsViewList{Known: len(l.Known), Sources: []string{}, LastLine: a.lastLineText(key), Storm: l.Storm, Held: len(l.Held) + l.HeldMore}
	for k := range l.Known {
		v.Sources = append(v.Sources, k)
	}
	sort.Strings(v.Sources)
	return v
}

// view is the state as memory has it. It takes no name out of `recent` (S1): the names of the window are counted on the
// clock, none is dropped, and every name memory holds is listed.
func (a *alertsState) view() alertsView {
	a.mu.Lock()
	defer a.mu.Unlock()
	var v alertsView
	s := &a.file.Signals
	v.Signals.Login.Enabled = alertsOn(s.Login.Enabled)
	v.Signals.Login.alertsViewList = a.viewList(&s.Login.alertsSrcList, alertSignalLogin)
	v.Signals.Sync.Enabled = alertsOn(s.Sync.Enabled)
	v.Signals.Sync.Archives = map[string]alertsViewList{
		alertArchivePKI: a.viewList(&s.Sync.PKI, alertSignalSync+"/"+alertArchivePKI),
		alertArchiveCCD: a.viewList(&s.Sync.CCD, alertSignalSync+"/"+alertArchiveCCD),
	}
	b := alertsViewBurst{Enabled: alertsOn(s.Burst.Enabled), Active: s.Burst.Active, Users: []string{}, LastLine: a.lastLineText(alertSignalBurst)}
	now := a.now().Unix()
	for k, e := range s.Burst.Recent {
		b.Users = append(b.Users, k)
		if now-e.T < int64(alertWindow/time.Second) {
			b.Count++
		}
	}
	sort.Strings(b.Users)
	v.Signals.Burst = b
	return v
}

// ---- the switches ----

// setEnabled switches one signal. A switch to the state it already has changes nothing. Switching signal 3 off empties
// `recent` and clears `active`; switching it from off to on sets `from` (S3).
func (a *alertsState) setEnabled(name string, on bool) (changed, known bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var flag **bool
	s := &a.file.Signals
	switch name {
	case alertSignalLogin:
		flag = &s.Login.Enabled
	case alertSignalSync:
		flag = &s.Sync.Enabled
	case alertSignalBurst:
		flag = &s.Burst.Enabled
	default:
		return false, false
	}
	if alertsOn(*flag) == on {
		return false, true
	}
	*flag = alertsBool(on)
	if name == alertSignalBurst {
		if on {
			s.Burst.From = a.now().Unix()
		} else {
			s.Burst.Recent = map[string]*alertsRecentEntry{}
			s.Burst.Active = false
			a.written = map[string]int64{}
		}
	}
	a.saveLocked(false)
	return true, true
}

// forget removes one known source, or all of them, for signal 1 or 2 (signal 2: from both archive lists). It returns
// how many entries it removed.
func (a *alertsState) forget(name, key string, all bool) (removed int, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var lists []*alertsSrcList
	switch name {
	case alertSignalLogin:
		lists = []*alertsSrcList{&a.file.Signals.Login.alertsSrcList}
	case alertSignalSync:
		lists = []*alertsSrcList{&a.file.Signals.Sync.PKI, &a.file.Signals.Sync.CCD}
	default:
		return 0, false
	}
	for _, l := range lists {
		if all {
			removed += len(l.Known)
			l.Known = map[string]*alertsSrcEntry{}
		} else if _, in := l.Known[key]; in {
			delete(l.Known, key)
			removed++
		}
	}
	if removed > 0 {
		a.saveLocked(false)
	}
	return removed, true
}

// ---- the handlers ----

func alertsJSON(w http.ResponseWriter, r *http.Request, code int, v any) {
	body, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func alertsError(w http.ResponseWriter, code int, msg string) {
	body, _ := json.Marshal(map[string]string{"status": "error", "message": msg})
	http.Error(w, string(body), code)
}

func alertsNotRunning(w http.ResponseWriter) {
	alertsError(w, http.StatusServiceUnavailable, "the alerts are not running")
}

// alertsViewHandler is GET /api/alerts: enabled, the known sources, the time of the last line, the storm or active flag,
// and for signal 3 the names in memory. A view, not a list to rotate from.
func (oAdmin *OvpnAdmin) alertsViewHandler(w http.ResponseWriter, r *http.Request) {
	log.Info(r.RemoteAddr, " ", r.URL.Path)
	if !auditEndpointGate(w, r) {
		return
	}
	if !auditGetOnly(w, r) {
		return
	}
	if panelAlerts == nil {
		alertsNotRunning(w)
		return
	}
	alertsJSON(w, r, http.StatusOK, panelAlerts.view())
}

// alertsSignalHandler is POST /api/alerts/signal with name and enabled=true|false. Turning an alert off is itself
// recorded (alert.config) and announced, so it cannot be done quietly by whoever holds the password.
func (oAdmin *OvpnAdmin) alertsSignalHandler(w http.ResponseWriter, r *http.Request) {
	log.Info(r.RemoteAddr, " ", r.URL.Path)
	if !requireSameOriginPost(w, r) {
		return
	}
	if !auditEndpointGate(w, r) {
		return
	}
	a := panelAlerts
	if a == nil {
		alertsNotRunning(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	_ = r.ParseForm()
	name := r.FormValue("name")
	var on bool
	switch r.FormValue("enabled") {
	case "true":
		on = true
	case "false":
	default:
		alertsError(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	changed, known := a.setEnabled(name, on)
	if !known {
		alertsError(w, http.StatusBadRequest, "name must be one of "+alertSignalLogin+", "+alertSignalSync+", "+alertSignalBurst)
		return
	}
	if changed {
		word := "off"
		if on {
			word = "on"
		}
		from := sessionSource(r, a.proxy)
		_ = adminAudit.fromRequest(r, auditActAlertConfig, name, true, "switched "+word+" from "+from)
		a.run([]alertsEvent{{kind: "config", signal: name, text: alertsConfigText(name, "switched "+word, from)}})
	}
	alertsJSON(w, r, http.StatusOK, map[string]any{"status": "ok", "changed": changed, "name": name, "enabled": on})
}

// alertsBaselineHandler is POST /api/alerts/baseline with name and source=<address> or source=all: it forgets one known
// source, or all of them, for signal 1 or 2. For signal 3 it is a 400.
func (oAdmin *OvpnAdmin) alertsBaselineHandler(w http.ResponseWriter, r *http.Request) {
	log.Info(r.RemoteAddr, " ", r.URL.Path)
	if !requireSameOriginPost(w, r) {
		return
	}
	if !auditEndpointGate(w, r) {
		return
	}
	a := panelAlerts
	if a == nil {
		alertsNotRunning(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	_ = r.ParseForm()
	name := r.FormValue("name")
	if name != alertSignalLogin && name != alertSignalSync {
		alertsError(w, http.StatusBadRequest, "name must be "+alertSignalLogin+" or "+alertSignalSync)
		return
	}
	src := r.FormValue("source")
	all := src == "all"
	key := ""
	if !all {
		var ok bool
		if key, ok = alertsSourceParam(src); !ok {
			alertsError(w, http.StatusBadRequest, "source must be an address or all")
			return
		}
	}
	removed, _ := a.forget(name, key, all)
	if removed > 0 {
		what := "baseline: " + plural(removed, "known source") + " forgotten"
		from := sessionSource(r, a.proxy)
		scope := key
		if all {
			scope = "all"
		}
		_ = adminAudit.fromRequest(r, auditActAlertConfig, name, true, "baseline "+scope+": "+plural(removed, "known source")+" forgotten from "+from)
		a.run([]alertsEvent{{kind: "config", signal: name, text: alertsConfigText(name, what, from)}})
	}
	alertsJSON(w, r, http.StatusOK, map[string]any{"status": "ok", "changed": removed > 0, "removed": removed})
}

type alertsDownloadsNo struct {
	Since    string `json:"since"`
	Complete bool   `json:"complete"`
	Why      string `json:"why"`
}

type alertsDownloadsYes struct {
	Since     string   `json:"since"`
	Complete  bool     `json:"complete"`
	Downloads int      `json:"downloads"`
	Users     []string `json:"users"`
}

// alertsDownloadsHandler is GET /api/alerts/downloads?since=<RFC 3339>: every user whose configuration was downloaded
// since that time, read from alerts-state.json and nothing else, or the sentence that says it cannot.
func (oAdmin *OvpnAdmin) alertsDownloadsHandler(w http.ResponseWriter, r *http.Request) {
	log.Info(r.RemoteAddr, " ", r.URL.Path)
	if !auditEndpointGate(w, r) {
		return
	}
	if !auditGetOnly(w, r) {
		return
	}
	a := panelAlerts
	if a == nil {
		alertsNotRunning(w)
		return
	}
	// 1. since parses as RFC 3339 and is cut down to the whole second; no other parameter is read
	t, err := time.Parse(time.RFC3339, r.URL.Query().Get("since"))
	if err != nil {
		alertsError(w, http.StatusBadRequest, "since must be an RFC 3339 time such as 2026-12-02T13:40:00Z")
		return
	}
	since := t.Unix()
	// 2. the clock and the unsaved flag are copied BEFORE the file is opened: every save and every change of the flag
	// happens under this lock, so the copy is never newer than the file read next
	a.mu.Lock()
	clock, unsaved, path := a.now().Unix(), a.unsaved, a.path
	a.mu.Unlock()
	// 3. a since later than the alerts clock would read as "complete, nobody"
	if since > clock {
		alertsError(w, http.StatusBadRequest, "since is later than the clock of the alerts")
		return
	}
	// 4. the file, once; no lock is held over the read
	rd := readAlertsFile(path)
	defer rd.close()
	if a.readSeam != nil {
		a.readSeam()
	}
	// 5. a file that opened and then could not be used is moved aside, after the check
	if rd.opened && rd.err != nil {
		a.moveAsideIfSame(rd)
	}
	why, users := alertsDownloadsVerdict(rd, since, unsaved)
	sinceText := time.Unix(since, 0).UTC().Format(time.RFC3339)
	if why != "" {
		detail := "since=" + sinceText + " no list: " + alertsWhyHead(why)
		_ = adminAudit.fromRequest(r, auditActAuditRead, alertsStateFileName, true, detail)
		alertsJSON(w, r, http.StatusOK, alertsDownloadsNo{Since: sinceText, Complete: false, Why: why})
		return
	}
	_ = adminAudit.fromRequest(r, auditActAuditRead, alertsStateFileName, true, fmt.Sprintf("since=%s users=%d", sinceText, len(users)))
	alertsJSON(w, r, http.StatusOK, alertsDownloadsYes{Since: sinceText, Complete: true, Downloads: len(users), Users: users})
}

// alertsWhyHead is the first words of a sentence, up to its first colon.
func alertsWhyHead(why string) string {
	head, _, _ := strings.Cut(why, ":")
	return head
}

// alertsDownloadsVerdict runs the seven tests in order on the file read and the flag copied. The first that fails
// gives its sentence; when all pass, the sorted names with t >= since-10.
func alertsDownloadsVerdict(rd *alertsRead, since int64, unsaved bool) (string, []string) {
	b := &rd.af.Signals.Burst
	if rd.err != nil || b.From <= 0 {
		return alertsWhyFile, nil
	}
	if unsaved {
		return alertsWhyUnsaved, nil
	}
	if !alertsOn(b.Enabled) {
		return alertsWhyOff, nil
	}
	if since <= b.From {
		return alertsWhyRecord, nil
	}
	var newest int64
	for _, e := range b.Recent {
		if e != nil && e.T > newest {
			newest = e.T
		}
	}
	if len(b.Recent) > 0 && newest-since >= int64(alertWindow/time.Second) {
		return alertsWhyStale, nil
	}
	var users []string
	for k, e := range b.Recent {
		if e != nil && e.T >= since-alertRepeatSave {
			users = append(users, k)
		}
	}
	if len(users) >= alertRecentMax {
		return alertsWhyLimit, nil
	}
	for _, k := range users {
		if !alertsPlainName(k) {
			return alertsWhyOdd, nil
		}
	}
	sort.Strings(users)
	if users == nil {
		users = []string{}
	}
	return "", users
}
