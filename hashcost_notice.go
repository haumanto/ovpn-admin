package main

// The hash notice (SPEC 3, Q2 to Q5), the last observation and the panel endpoint (SPEC 4).
//
//   - The lifecycle: one function called from the scheduled run, only on a master. It is given the typed result of the hash scan and
//     acts on the outcome and on whether hash_cost is FAIL, never on the detail text. It sends one warning when old hashes are first
//     seen, stays quiet while the same accounts are outstanding, reminds every N days, warns again for an account that is new or
//     whose cost changed, and sends one recovery line when a complete scan finds none. A message that Telegram did not accept does
//     not advance the state. The state file holds sha256(exact name) and a cost, never a name.
//   - The observation: the last result of the checks in this process, in memory; the scheduled run also writes it to a snapshot file.
//     GET api/hash-cost reads it: no check runs, no command starts, the run lock is not taken, no audit record and no file is written.

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	hashNotifyAuditAction = "selftest.notify"
	hashNotifyAuditTarget = "hash_cost"

	hashNoticeMaxAccounts = 100000
)

// hashNoticeAction is the line every warning ends with.
const hashNoticeAction = "hash_cost is WARN, not FAIL: the password database was read and each listed value is a valid hash. A hash is raised to cost 12 after that user's next successful VPN login with a password, once the re-hash is stored. A login with a one-time code alone does not raise it, and a revoked account cannot log in. For an account that will not log in with a password again: on the master, set a new password in the panel or delete the account."

// ---------------------------------------------------------------------------------------------------------------
// the messages: pure builders, typed values in, plain text out (D5)

// hashNamesCapped lists accounts as display names with their costs, at most n of them, then "and N more".
func hashNamesCapped(accts []hashAccount, n int) string {
	var shown []string
	for i, a := range accts {
		if i >= n {
			break
		}
		shown = append(shown, a.shown())
	}
	out := strings.Join(shown, ", ")
	if len(accts) > n {
		more := fmt.Sprintf("and %d more", len(accts)-n)
		if out == "" {
			return more
		}
		out += " " + more
	}
	return out
}

func hashMessageCut(text string) string { return splitTelegramText(text, telegramMaxText)[0] }

func hashMessageM1(total int, below []hashAccount) string {
	return hashMessageCut(fmt.Sprintf("\u26a0\ufe0f ovpn-admin self-test WARNING: %d of %d accounts hold a password hash below bcrypt cost %d\n%s\n%s",
		len(below), total, selfTestHashCost, hashNamesCapped(below, hashNamesPerMessage), hashNoticeAction))
}

func hashMessageM2(total int, below, newOrChanged, before []hashAccount) string {
	left := max(hashNamesPerMessage-len(newOrChanged), 0)
	return hashMessageCut(fmt.Sprintf("\u26a0\ufe0f ovpn-admin self-test WARNING: %d new or changed account below bcrypt cost %d, %d of %d accounts in total\nNew or changed: %s\nReported before: %s\n%s",
		len(newOrChanged), selfTestHashCost, len(below), total,
		hashNamesCapped(newOrChanged, hashNamesPerMessage), hashNamesCapped(before, left), hashNoticeAction))
}

func hashMessageM3(total int, below []hashAccount, first, now time.Time, days int) string {
	since := first.UTC().Format("2006-01-02")
	ago := int(now.Sub(first) / (24 * time.Hour))
	return hashMessageCut(fmt.Sprintf("\u26a0\ufe0f ovpn-admin self-test reminder: %d of %d accounts still hold a password hash below bcrypt cost %d, first reported %s (%d days ago)\n%s\n%s\nIf one of these users has logged in with a password since %s, the re-hash is not being stored: run the self-test and look in the OpenVPN log for \"could not be spooled\".\nNext reminder in %d days (OVPN_SELFTEST_HASH_REMINDER_DAYS).",
		len(below), total, selfTestHashCost, since, ago, hashNamesCapped(below, hashNamesPerMessage), hashNoticeAction, since, days))
}

func hashMessageM4(total int, first time.Time) string {
	return hashMessageCut(fmt.Sprintf("\u2705 ovpn-admin self-test: all %d accounts with a password now hold a hash of bcrypt cost %d or more. The old-hash warning first reported %s is closed. This line is about password hashes only, not about the other checks.",
		total, selfTestHashCost, first.UTC().Format("2006-01-02")))
}

// ---------------------------------------------------------------------------------------------------------------
// the state (Q3)

type hashNoticeRecord struct {
	Version       int            `json:"version"`
	FirstReported string         `json:"first_reported,omitempty"`
	LastMessage   string         `json:"last_message,omitempty"`
	Accounts      map[string]int `json:"accounts"`
}

func (r *hashNoticeRecord) open() bool { return len(r.Accounts) > 0 }

// validate: version 1; at most 100,000 accounts; each key 64 lowercase hex characters; each cost from 4 to 11; with accounts both
// times present and parseable, first_reported not after last_message, last_message not more than 5 minutes after now; with no
// accounts, no times.
func (r *hashNoticeRecord) validate(now time.Time) error {
	if r.Version != 1 {
		return fmt.Errorf("version %d", r.Version)
	}
	if r.Accounts == nil || len(r.Accounts) > hashNoticeMaxAccounts {
		return fmt.Errorf("%d accounts", len(r.Accounts))
	}
	for k, c := range r.Accounts {
		if !isLowerHex64(k) || c < 4 || c >= selfTestHashCost {
			return fmt.Errorf("an account entry is not valid")
		}
	}
	if len(r.Accounts) == 0 {
		if r.FirstReported != "" || r.LastMessage != "" {
			return fmt.Errorf("times in a closed record")
		}
		return nil
	}
	first, err1 := parseRehashTime(r.FirstReported)
	last, err2 := parseRehashTime(r.LastMessage)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("a time does not parse")
	}
	if first.After(last) || last.After(now.Add(rehashStateFutureSlack)) {
		return fmt.Errorf("the times are not in order")
	}
	return nil
}

// hashNoticeState is the state of this process: read once, at the first scheduled run; after that memory is the truth and the
// file is only written.
type hashNoticeState struct {
	mu       sync.Mutex
	loaded   bool
	rec      hashNoticeRecord
	reminder sync.Once // the setting is logged once per process
}

var hashNotice = &hashNoticeState{}

// resetHashNoticeState forgets what this process knew (a test starts a new process with it).
func resetHashNoticeState() {
	hashNotice = &hashNoticeState{}
}

func (h *hashNoticeState) loadLocked(dir string, now time.Time) {
	if h.loaded {
		return
	}
	h.loaded = true
	h.rec = hashNoticeRecord{Version: 1, Accounts: map[string]int{}}
	var rec hashNoticeRecord
	if loadStateFile(dir, hashNoticeFileName, &rec, func() error { return rec.validate(now) }, now) {
		h.rec = rec
	}
}

func (h *hashNoticeState) saveLocked(dir string) {
	if err := saveStateFile(dir, hashNoticeFileName, h.rec); err != nil {
		log.Warnf("self-test: hash notice state %s was not saved: %v", hashNoticeFileName, err)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the lifecycle (D3)

// hashLifecycleRun is the seam of the tests: a lifecycle that panics must not stop the scheduled run (T35).
var hashLifecycleRun = (*OvpnAdmin).hashLifecycle

// hashLifecycleSafe calls the lifecycle and catches a panic in it.
func (oAdmin *OvpnAdmin) hashLifecycleSafe(now time.Time, rep selfTestReport) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("self-test: the hash notice failed with a panic and was skipped: %v", r)
		}
	}()
	hashLifecycleRun(oAdmin, now, rep)
}

func (oAdmin *OvpnAdmin) hashLifecycle(now time.Time, rep selfTestReport) {
	res := rep.hash
	if res == nil || res.outcome != hashOutcomeComplete || res.status == selfTestFail {
		return // skipped, failed or FAIL: nothing from the lifecycle, the state is not touched
	}
	if res.status == selfTestWarn && rep.Verdict == selfTestFail {
		// on a run whose verdict is FAIL nothing logs the WARN lines: this one is the lifecycle's own
		log.Warnf("self-test: hash_cost: %d of %d accounts below bcrypt cost %d", len(res.below), res.accounts, selfTestHashCost)
	}
	if oAdmin.role == "slave" {
		return // the master announces; a slave reads and writes no notice state
	}
	h := hashNotice
	h.mu.Lock()
	defer h.mu.Unlock()
	dir := authStateDirFromFlags()
	h.loadLocked(dir, now)
	if err := rehashStateDirTrusted(dir); err != nil {
		log.Warnf("self-test: the hash notice state is kept in memory only: %v", err)
	}
	if h.rec.open() {
		if last, err := parseRehashTime(h.rec.LastMessage); err == nil && last.After(now) {
			log.Warnf("self-test: the last hash message is dated after now (the clock went back): it is set to now")
			h.rec.LastMessage = now.UTC().Format(time.RFC3339)
		}
	}
	cfg, why := telegramConfigFromEnv()
	h.reminder.Do(func() { // the setting is read here; a bad value is named once per process, and never stops anything
		if _, ok := hashReminderDays(*selfTestHashReminderFlag); !ok {
			log.Warnf("self-test: OVPN_SELFTEST_HASH_REMINDER_DAYS (--selftest.hash-reminder-days) is not a whole number from 0 to %d: the default %d days is used", hashReminderMax, hashReminderDefault)
		}
	})

	if res.status == selfTestPass { // a complete clean scan
		if !h.rec.open() {
			return
		}
		first, _ := parseRehashTime(h.rec.FirstReported)
		text := hashMessageM4(res.accounts, first)
		if !cfg.enabled {
			log.Infof("self-test: the old-hash warning is closed (Telegram is off: %s): %s", why, text)
			h.rec = hashNoticeRecord{Version: 1, Accounts: map[string]int{}}
			h.saveLocked(dir)
			return
		}
		if oAdmin.hashSend(cfg, "recovery", 0, res.accounts, text) {
			h.rec = hashNoticeRecord{Version: 1, Accounts: map[string]int{}}
			h.saveLocked(dir)
		}
		return
	}

	// WARN: valid old hashes, the whole table read, the re-hash can work
	nowKeys := map[string]int{}
	for _, a := range res.below {
		nowKeys[rehashSHA(a.name)] = a.cost
	}
	stamp := now.UTC().Format(time.RFC3339)
	if !h.rec.open() { // M1
		if !cfg.enabled {
			return
		}
		if oAdmin.hashSend(cfg, "first warning", len(res.below), res.accounts, hashMessageM1(res.accounts, res.below)) {
			h.rec = hashNoticeRecord{Version: 1, FirstReported: stamp, LastMessage: stamp, Accounts: nowKeys}
			h.saveLocked(dir)
		}
		return
	}
	var newOrChanged, before []hashAccount
	for _, a := range res.below {
		if c, ok := h.rec.Accounts[rehashSHA(a.name)]; !ok || c != a.cost {
			newOrChanged = append(newOrChanged, a)
		} else {
			before = append(before, a)
		}
	}
	if len(newOrChanged) > 0 { // M2
		if !cfg.enabled {
			return
		}
		if oAdmin.hashSend(cfg, "new or changed warning", len(res.below), res.accounts, hashMessageM2(res.accounts, res.below, newOrChanged, before)) {
			h.rec.Accounts, h.rec.LastMessage = nowKeys, stamp
			h.saveLocked(dir)
		}
		return
	}
	// nobody new or changed: the accounts that left are pruned and saved at once, without touching last_message
	if len(nowKeys) != len(h.rec.Accounts) {
		h.rec.Accounts = nowKeys
		h.saveLocked(dir)
	}
	days, _ := hashReminderDays(*selfTestHashReminderFlag)
	if days == 0 || !cfg.enabled {
		return
	}
	last, err1 := parseRehashTime(h.rec.LastMessage)
	first, err2 := parseRehashTime(h.rec.FirstReported)
	if err1 != nil || err2 != nil || now.Sub(last) < time.Duration(days)*24*time.Hour {
		return
	}
	if oAdmin.hashSend(cfg, "reminder", len(res.below), res.accounts, hashMessageM3(res.accounts, res.below, first, now, days)) {
		h.rec.LastMessage = stamp
		h.saveLocked(dir)
	}
}

// hashSend sends one message and records one audit entry for the attempt: the kind, the two counts and "sent" or the failure class.
// No account name and no error text of the sender beyond its class.
func (oAdmin *OvpnAdmin) hashSend(cfg telegramConfig, kind string, below, accounts int, text string) bool {
	err := telegramSend(context.Background(), cfg, text)
	detail := fmt.Sprintf("%s: %d of %d accounts below bcrypt cost %d, ", kind, below, accounts, selfTestHashCost)
	if err != nil {
		log.Warnf("self-test: the hash message (%s) was not delivered: %v", kind, err)
		_ = adminAudit.system(hashNotifyAuditAction, hashNotifyAuditTarget, false, detail+"delivery failed: "+err.Error())
		return false
	}
	_ = adminAudit.system(hashNotifyAuditAction, hashNotifyAuditTarget, true, detail+"sent")
	return true
}

// ---------------------------------------------------------------------------------------------------------------
// the last observation (D10) and the snapshot

type hashEndpointBelow struct {
	User         string `json:"user"`
	Cost         int    `json:"cost"`
	RehashFailed bool   `json:"rehashFailed,omitempty"`
}

type hashObservation struct {
	At         time.Time
	Outcome    string
	Status     string
	Detail     string
	Accounts   int
	BelowTotal int
	Below      []hashEndpointBelow // display names, at most hashSnapshotMax
}

var (
	hashObsMu   sync.Mutex
	hashObsLast *hashObservation
	// hashCostNow is the clock of the endpoint (a test moves it)
	hashCostNow = time.Now
)

// resetHashObservation forgets the observation of this process (a test starts a new process with it).
func resetHashObservation() {
	hashObsMu.Lock()
	hashObsLast = nil
	hashObsMu.Unlock()
}

// hashObservationOf makes the observation of one report; nil when the run had no hash result.
func hashObservationOf(rep selfTestReport, at time.Time) *hashObservation {
	res := rep.hash
	if res == nil {
		return nil
	}
	o := &hashObservation{At: at, Outcome: res.outcome, Status: res.status, Detail: res.detail}
	for _, c := range rep.Checks {
		if c.Name == "hash_cost" {
			o.Status, o.Detail = c.Status, c.Detail // the detail as the sanitizer left it
		}
	}
	if res.outcome == hashOutcomeComplete {
		o.Accounts, o.BelowTotal = res.accounts, len(res.below)
		failed := map[string]bool{}
		for _, a := range res.rehashFailedAccounts() {
			failed[a.name] = true
		}
		for i, a := range res.below {
			if i >= hashSnapshotMax {
				break
			}
			o.Below = append(o.Below, hashEndpointBelow{User: hashDisplayName(a.name), Cost: a.cost, RehashFailed: failed[a.name]})
		}
	}
	return o
}

// state is one of never, clear, debt, fail, off (SPEC 4).
func (o *hashObservation) state() string {
	switch {
	case o == nil:
		return "never"
	case o.Outcome == hashOutcomeSkipped:
		return "off"
	case o.Status == selfTestFail || o.Outcome != hashOutcomeComplete:
		return "fail"
	case o.Status == selfTestWarn:
		return "debt"
	}
	return "clear"
}

// observeHashCost keeps the hash result of a run in memory (newest wins); the scheduled run also writes the snapshot.
func observeHashCost(rep selfTestReport, at time.Time, scheduled bool) {
	o := hashObservationOf(rep, at)
	if o == nil {
		return
	}
	hashObsMu.Lock()
	hashObsLast = o
	hashObsMu.Unlock()
	if scheduled {
		if err := saveStateFile(authStateDirFromFlags(), hashSnapshotFileName, hashSnapshotOf(o)); err != nil {
			log.Warnf("self-test: the hash snapshot %s was not saved: %v", hashSnapshotFileName, err)
		}
	}
}

// the snapshot: the observation as a file, display names only, at most 500 accounts with the exact total beside them
type hashSnapshot struct {
	Version    int                 `json:"version"`
	CheckedAt  string              `json:"checkedAt"`
	Outcome    string              `json:"outcome"`
	Status     string              `json:"status"`
	Detail     string              `json:"detail"`
	Accounts   int                 `json:"accounts"`
	BelowTotal int                 `json:"belowTotal"`
	Below      []hashEndpointBelow `json:"below"`
}

func hashSnapshotOf(o *hashObservation) hashSnapshot {
	s := hashSnapshot{Version: 1, CheckedAt: o.At.UTC().Format(time.RFC3339), Outcome: o.Outcome, Status: o.Status, Detail: o.Detail,
		Accounts: o.Accounts, BelowTotal: o.BelowTotal, Below: o.Below}
	if s.Below == nil {
		s.Below = []hashEndpointBelow{}
	}
	return s
}

func (s *hashSnapshot) validate(now time.Time) (*hashObservation, error) {
	at, err := parseRehashTime(s.CheckedAt)
	switch {
	case s.Version != 1:
		return nil, fmt.Errorf("version %d", s.Version)
	case err != nil:
		return nil, fmt.Errorf("checkedAt does not parse")
	case at.After(now.Add(rehashStateFutureSlack)):
		return nil, fmt.Errorf("checkedAt is in the future")
	case s.Outcome != hashOutcomeComplete && s.Outcome != hashOutcomeSkipped && s.Outcome != hashOutcomeFailed:
		return nil, fmt.Errorf("unknown outcome")
	case s.Status != selfTestPass && s.Status != selfTestWarn && s.Status != selfTestFail:
		return nil, fmt.Errorf("unknown status")
	case len(s.Below) > hashSnapshotMax || s.BelowTotal < len(s.Below) || s.Accounts < 0 || s.BelowTotal > s.Accounts:
		return nil, fmt.Errorf("the counts do not fit")
	}
	for _, b := range s.Below {
		if b.Cost < 4 || b.Cost >= selfTestHashCost {
			return nil, fmt.Errorf("a cost is not valid")
		}
	}
	return &hashObservation{At: at, Outcome: s.Outcome, Status: s.Status, Detail: s.Detail, Accounts: s.Accounts, BelowTotal: s.BelowTotal, Below: s.Below}, nil
}

// loadHashSnapshot is called once at the start of the panel, before it serves: a valid snapshot of an earlier process becomes the last
// observation, an invalid one is moved aside and treated as absent. The endpoint itself never writes (not even a rename), so this is
// where the move happens.
func loadHashSnapshot(now time.Time) {
	hashObsMu.Lock()
	defer hashObsMu.Unlock()
	if hashObsLast != nil {
		return
	}
	var snap hashSnapshot
	var obs *hashObservation
	if loadStateFile(authStateDirFromFlags(), hashSnapshotFileName, &snap, func() error {
		o, err := snap.validate(now)
		obs = o
		return err
	}, now) {
		hashObsLast = obs
	}
}

// lastHashObservation is memory first, the snapshot file after a restart. It reads and never writes (an invalid file is treated as
// absent here: it is moved aside by the scheduled run, not by a request).
func lastHashObservation(now time.Time) *hashObservation {
	hashObsMu.Lock()
	o := hashObsLast
	hashObsMu.Unlock()
	if o != nil {
		return o
	}
	dir := authStateDirFromFlags()
	if rehashStateDirTrusted(dir) != nil {
		return nil
	}
	var snap hashSnapshot
	found, err := readStrictJSON(filepath.Join(dir, hashSnapshotFileName), rehashStateMaxBytes, &snap)
	if !found || err != nil {
		return nil
	}
	o, err = snap.validate(now)
	if err != nil {
		return nil
	}
	return o
}

// ---------------------------------------------------------------------------------------------------------------
// the endpoint (D11)

type hashEndpointApplier struct {
	State string `json:"state"`
	Since string `json:"since,omitempty"`
}

type hashEndpointAnswer struct {
	State        string              `json:"state"`
	CheckedAt    string              `json:"checkedAt,omitempty"`
	AgeSeconds   *int64              `json:"ageSeconds,omitempty"`
	Stale        bool                `json:"stale"`
	Scheduled    bool                `json:"scheduled"`
	RequiredCost int                 `json:"requiredCost"`
	Accounts     int                 `json:"accounts"`
	BelowTotal   int                 `json:"belowTotal"`
	Below        []hashEndpointBelow `json:"below"`
	Detail       string              `json:"detail"`
	Applier      hashEndpointApplier `json:"applier"`
}

func hashEndpointAnswerFor(now time.Time) hashEndpointAnswer {
	o := lastHashObservation(now)
	a := hashEndpointAnswer{State: o.state(), Scheduled: selfTestEnabled(), RequiredCost: selfTestHashCost, Below: []hashEndpointBelow{}, Applier: hashEndpointApplier{State: "none"}}
	if o != nil {
		age := int64(now.Sub(o.At) / time.Second)
		if age < 0 {
			age = 0
		}
		a.CheckedAt, a.AgeSeconds = o.At.UTC().Format(time.RFC3339), &age
		a.Stale = now.Sub(o.At) > hashStaleAfter
		a.Accounts, a.BelowTotal = o.Accounts, o.BelowTotal
		if o.Below != nil {
			a.Below = o.Below
		}
		if a.State == "fail" {
			a.Detail = o.Detail
		}
	}
	if ap := activeRehashApplier.Load(); ap != nil {
		if open, since := ap.faultEpisode(); open {
			a.Applier = hashEndpointApplier{State: "failing", Since: since.UTC().Format(time.RFC3339)}
		} else {
			a.Applier = hashEndpointApplier{State: "ok"}
		}
	}
	return a
}

// hashCostHandler is GET api/hash-cost: admin only, GET only, read-only. It runs no check, starts no command, does not take the run
// lock, writes no audit record and no file.
func (oAdmin *OvpnAdmin) hashCostHandler(w http.ResponseWriter, r *http.Request) {
	if !auditEndpointGate(w, r) {
		return
	}
	if !auditGetOnly(w, r) {
		return
	}
	certJSON(w, http.StatusOK, hashEndpointAnswerFor(hashCostNow()))
}
