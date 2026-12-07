package main

// The session witness (SPEC 7): the panel's own proof that a password login did leave a trace of its re-hash.
//
// Every password login of an account below cost 12 ends in one of four things (a hash at cost 12, a spool entry, a live report of
// a failed re-hash, or a sign that this account's own hash was put back). When OpenVPN says a login happened and none of the four
// exists 5 minutes later, the panel has seen a login with no trace of a re-hash. The witness needs no byte from the hook.
//
// Three event sources, one shape (account name, time t):
//
//  1. a session in a complete answer of OpenVPN's management interface whose Username column holds exactly its name (a client whose
//     password was refused is listed for a moment under its certificate name with Username UNDEF: not a login);
//  2. an auth_ok line of the hooks' event file;
//  3. the hook's own warning line in OpenVPN's log (7.9), judged at once.
//
// The verdict comes from the panel's own read of users.db, the spool directory and the report directory, never from the event: a
// false event can only make the panel look at one account. A finding is live only while the account's stored hash is the one the
// finding names, so it ends by itself. The witness can only add a FAIL.
//
// It runs in the panel process, once per round of setState (every 28 seconds), under its own lock; a round that finds the lock
// taken does nothing. At most one scan of users.db per round. Constants, not settings (D27): the margin and every blind limit are
// selfTestSpoolMaxAge; at most 10,000 events; at most 4 MiB of log a round and 4096 bytes a line.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	witnessMaxEvents     = 10000
	witnessMaxSeen       = 50000
	witnessLogRoundBytes = 4 << 20
	witnessLogLineMax    = 4096
	// witnessNoBound is the t of a log line that nothing dates: the line is in the oldest file read, which has no older copy whose
	// time it could take (7.9). It is the one lower bound that is true of every line, 1970-01-01T00:00:01Z, and it is above zero because
	// the record refuses a finding whose t is not. It is before every process start, so a slave gives the line up (7.2, `before the
	// apply record`) and a master judges it; it is never taken from the line, the clock or a file time.
	witnessNoBound = int64(1)

	witnessSaveEvery = time.Minute
	// 10,000 findings of about 170 bytes
	witnessRecordMaxBytes = 4 << 20

	witnessSourceSession = "session"
	witnessSourceEvent   = "event"
	witnessSourceLog     = "log"

	blindEventsFull     = "events_full"
	blindScanUnreadable = "scan_unreadable"
	blindApplyOpen      = "apply_open"

	// the lines the hook prints (third_party/openvpn-user/src/commands.go, rehash_spool.go): a test holds the words (T85)
	witnessLogPrefix = "openvpn-user: warning: the password hash of "
	witnessLogMiddle = " was not re-made at cost "
)

// ---------------------------------------------------------------------------------------------------------------
// the apply interval (a slave): what the panel itself did to users.db

// applyRecord is what a slave publishes about its own writes of users.db, so that the witness can tell a hash the master's copy put
// back from a failed re-hash. Four values under one small lock: how many applies are open, the end of the newest closed one, a
// counter that moves at every open and every close, and the time the open count last went from 0 to 1.
type applyRecord struct {
	mu        sync.Mutex
	now       func() time.Time
	open      int
	openSince time.Time
	newestEnd time.Time
	counter   uint64
}

type applyReading struct {
	open      int
	openSince time.Time
	newestEnd time.Time
	counter   uint64
}

func newApplyRecord() *applyRecord { return &applyRecord{now: time.Now} }

func (a *applyRecord) begin() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.open == 0 {
		a.openSince = a.now()
	}
	a.open++
	a.counter++
}

func (a *applyRecord) end() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.open > 0 {
		a.open--
	}
	if a.open == 0 {
		a.openSince = time.Time{}
	}
	if t := a.now(); t.After(a.newestEnd) {
		a.newestEnd = t
	}
	a.counter++
}

// read takes the four values together in one hold of the lock.
func (a *applyRecord) read() applyReading {
	a.mu.Lock()
	defer a.mu.Unlock()
	return applyReading{open: a.open, openSince: a.openSince, newestEnd: a.newestEnd, counter: a.counter}
}

// rehashApply is the record of this process. The two sites of import.go that extract the certificate archive into the live PKI
// directory are the only places where a sync writes users.db: both go through extractCertsArchive.
var (
	rehashApply = newApplyRecord()
	// the extraction itself: a variable only so that a test can make it fail, hang or run while a scan runs (T94, T96)
	extractCertsArchiveFn = extractFromArchive
)

// extractCertsArchive extracts the archive and publishes the interval at the write: it opens immediately before the call and closes
// when it returns, with an error or without, or when it panics. An attempt that returns before this call never touched the database
// and opens nothing.
//
// Two files of the archive are keys that OpenVPN on the slave reads as root: the tls-crypt-v2 server key and private/server.key (SPEC.md of
// v0.5.0, section 8). The extraction creates every file with os.Create and ignores the mode in the archive, so a new file would land at 0644.
// For these two it works in three steps: before the extraction each is made a regular file of mode 0600 (created empty, or chmod 600 when it
// is there, and refused when it is not a regular file), so that os.Create finds it and keeps the mode and no key byte is ever written into a
// wider file; the extraction; and after it each must still be a regular file of mode 0600, or the import is not a success. A refusal before
// the extraction opens no interval: nothing was written.
func extractCertsArchive(archive, dir string) error {
	held, err := prepareWrapKeyFiles(archive, dir)
	if err != nil {
		return err
	}
	if err := extractCertsArchiveInterval(archive, dir); err != nil {
		return err
	}
	return checkWrapKeyFiles(dir, held)
}

func extractCertsArchiveInterval(archive, dir string) error {
	rehashApply.begin()
	defer rehashApply.end()
	return extractCertsArchiveFn(archive, dir)
}

// wrapKeyFiles are the two key files of the pki directory that stay at 0600 root through an import.
var wrapKeyFiles = []string{tlsCryptV2ServerKeyFile, "private/server.key"}

// prepareWrapKeyFiles is the step before the extraction. It returns the names, of wrapKeyFiles, that the archive holds.
func prepareWrapKeyFiles(archive, dir string) ([]string, error) {
	var held []string
	// what this step has done to the pki directory so far, for the one refusal that follows a change (F10): it must not say "nothing was changed"
	var changed []string
	for _, name := range wrapKeyFiles {
		if _, err := readArchiveFile(archive, name); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("reading %s of the archive: %w", name, err)
		}
		held = append(held, name)
		target := filepath.Join(dir, name)
		fi, err := os.Lstat(target)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, fmt.Errorf("creating the directory of %s: %w", name, err)
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return nil, fmt.Errorf("creating %s with mode 0600: %w", name, err)
			}
			changed = append(changed, "the empty file "+name+" was created with mode 0600 and is still there")
			if err := f.Close(); err != nil {
				return nil, fmt.Errorf("creating %s with mode 0600: %w", name, err)
			}
		case err != nil:
			return nil, fmt.Errorf("looking at %s: %w", name, err)
		case !fi.Mode().IsRegular():
			// a symbolic link is refused as well (F9): Lstat does not follow it
			if len(changed) > 0 {
				return nil, fmt.Errorf("%s is not a regular file: the import is refused before anything was extracted, but earlier in this step %s", name, strings.Join(changed, " and "))
			}
			return nil, fmt.Errorf("%s is not a regular file: the import is refused and nothing was changed", name)
		}
		// also after a create: the umask of the process may have taken bits away, never added any, but the mode is stated, not assumed
		if fi != nil && fi.Mode().Perm() != 0o600 {
			changed = append(changed, "the mode of "+name+" was set to 0600")
		}
		if err := os.Chmod(target, 0o600); err != nil {
			return nil, fmt.Errorf("setting mode 0600 on %s: %w", name, err)
		}
	}
	return held, nil
}

// checkWrapKeyFiles is the step after the extraction: each key file the archive held is a regular file of mode 0600.
func checkWrapKeyFiles(dir string, held []string) error {
	for _, name := range held {
		fi, err := os.Lstat(filepath.Join(dir, name))
		switch {
		case err != nil:
			return fmt.Errorf("after the import %s cannot be looked at: %w", name, err)
		case !fi.Mode().IsRegular():
			return fmt.Errorf("after the import %s is not a regular file", name)
		case fi.Mode().Perm() != 0o600:
			return fmt.Errorf("after the import %s has mode %04o, expected 0600", name, fi.Mode().Perm())
		}
	}
	return nil
}

// ---------------------------------------------------------------------------------------------------------------
// what hash_cost reads

type witnessFinding struct {
	OldSHA256 string   `json:"old_sha256"`
	T         int64    `json:"t"`
	Sources   []string `json:"sources"`
}

func (f witnessFinding) hasSource(s string) bool {
	for _, x := range f.Sources {
		if x == s {
			return true
		}
	}
	return false
}

// witnessBlind is why the witness cannot see: the reason and the fix of the texts of 7.5 and 7.9.
type witnessBlind struct {
	reason string
	fix    string
}

// witnessView is what the check reads: the findings keyed on sha256(exact name), and whether the witness can see.
type witnessView struct {
	findings map[string]witnessFinding
	blind    *witnessBlind
}

const (
	witnessFixMgmt    = "start the openvpn container, or correct --mgmt (OVPN_MGMT)"
	witnessFixLog     = "set --state.dir (OVPN_STATE_DIR) or --selftest.openvpn-log to the log of the openvpn container"
	witnessFixScan    = "make users.db readable for the panel; the reason is in the panel log"
	witnessFixApply   = "see the panel log, lines 'sync with master'"
	witnessFixFull    = "see the panel log, lines 'rehash witness'"
	witnessReasonMgmt = "OpenVPN's management interface has not answered the panel for 5 minutes, so a login that could not raise its hash would not be seen"
	witnessReasonNone = "no management interface is configured, so a login that could not raise its hash would not be seen"
)

func witnessBlindFor(code string) *witnessBlind {
	switch code {
	case blindEventsFull:
		return &witnessBlind{"the panel holds more login events than it can judge, so a login that could not raise its hash may not be seen", witnessFixFull}
	case blindScanUnreadable:
		return &witnessBlind{"the panel could not read users.db to judge a login for 5 minutes, so a login that could not raise its hash would not be seen", witnessFixScan}
	case blindApplyOpen:
		return &witnessBlind{"the copy from the master has been writing users.db for 5 minutes, so a login that could not raise its hash cannot be judged", witnessFixApply}
	}
	return nil
}

func witnessLogBlind(what string) *witnessBlind {
	return &witnessBlind{fmt.Sprintf("the panel cannot read OpenVPN's log (%s), so a warning of the login hook would not be seen", what), witnessFixLog}
}

// ---------------------------------------------------------------------------------------------------------------
// the record file: rehash-witness.json

type witnessRecordLog struct {
	Read int64  `json:"read"`
	At   string `json:"at"`
}

type witnessRecordBlind struct {
	Reason string `json:"reason"`
	Since  string `json:"since"`
}

type witnessRecord struct {
	Version  int                       `json:"version"`
	Answered string                    `json:"answered"`
	Log      witnessRecordLog          `json:"log"`
	Blind    json.RawMessage           `json:"blind"`
	Findings map[string]witnessFinding `json:"findings"`
}

// witnessRecordParsed is a record that passed every check.
type witnessRecordParsed struct {
	answered time.Time
	logRead  int64
	logAt    time.Time
	blind    *witnessRecordBlind
	findings map[string]witnessFinding
}

var witnessEpoch = time.Unix(0, 0).UTC()

func validBlindCode(c string) bool {
	return c == blindEventsFull || c == blindScanUnreadable || c == blindApplyOpen
}

// parseWitnessRecord reads the record strictly: the key blind must be there, null or an object with exactly two fields, a reason
// that is one of the three codes and a since that parses and is not more than 5 minutes after now. Anything else is invalid.
func parseWitnessRecord(data []byte, now time.Time) (*witnessRecordParsed, error) {
	var rec witnessRecord
	if err := decodeStrictJSON(data, &rec); err != nil {
		return nil, err
	}
	if rec.Version != 1 {
		return nil, fmt.Errorf("version %d", rec.Version)
	}
	out := &witnessRecordParsed{findings: map[string]witnessFinding{}}
	var err error
	if out.answered, err = parseRehashTime(rec.Answered); err != nil {
		return nil, errors.New("answered does not parse")
	}
	if out.answered.After(now.Add(rehashStateFutureSlack)) {
		return nil, errors.New("answered is in the future")
	}
	if rec.Log.Read < 0 {
		return nil, errors.New("log.read is negative")
	}
	out.logRead = rec.Log.Read
	if out.logAt, err = parseRehashTime(rec.Log.At); err != nil {
		return nil, errors.New("log.at does not parse")
	}
	if out.logAt.After(now.Add(rehashStateFutureSlack)) {
		return nil, errors.New("log.at is in the future")
	}
	switch {
	case len(rec.Blind) == 0:
		return nil, errors.New("the key blind is missing")
	case string(bytes.TrimSpace(rec.Blind)) == "null":
	default:
		var b witnessRecordBlind
		if err := decodeStrictJSON(rec.Blind, &b); err != nil {
			return nil, fmt.Errorf("blind: %w", err)
		}
		if !validBlindCode(b.Reason) {
			return nil, errors.New("blind: unknown reason")
		}
		since, err := parseRehashTime(b.Since)
		if err != nil || since.After(now.Add(rehashStateFutureSlack)) {
			return nil, errors.New("blind: since does not parse or is in the future")
		}
		out.blind = &b
	}
	if rec.Findings == nil {
		return nil, errors.New("the key findings is missing")
	}
	if len(rec.Findings) > witnessMaxEvents {
		return nil, errors.New("too many findings")
	}
	for k, f := range rec.Findings {
		if !isLowerHex64(k) || !isLowerHex64(f.OldSHA256) || f.T <= 0 || len(f.Sources) == 0 {
			return nil, errors.New("a finding is not valid")
		}
		for _, s := range f.Sources {
			if s != witnessSourceSession && s != witnessSourceEvent && s != witnessSourceLog {
				return nil, errors.New("a finding names an unknown source")
			}
		}
		out.findings[k] = f
	}
	return out, nil
}

// readWitnessRecord reads rehash-witness.json from the state directory; ok is false for a missing, invalid or untrusted file.
func readWitnessRecord(dir string, now time.Time) (*witnessRecordParsed, bool) {
	if rehashStateDirTrusted(dir) != nil {
		return nil, false
	}
	data, found, err := readStrictFile(filepath.Join(dir, rehashWitnessFileName), witnessRecordMaxBytes)
	if !found || err != nil {
		return nil, false
	}
	rec, err := parseWitnessRecord(data, now)
	if err != nil {
		return nil, false
	}
	return rec, true
}

// readWitnessRecordView is what every process that is not the panel knows: the record file and its own settings. A missing, invalid
// or old record is no answer: blind, never clear.
func readWitnessRecordView(dir string, now time.Time) witnessView {
	view := witnessView{findings: map[string]witnessFinding{}}
	rec, ok := readWitnessRecord(dir, now)
	if ok {
		view.findings = rec.findings
	}
	switch {
	case len(*mgmtAddress) == 0:
		view.blind = &witnessBlind{witnessReasonNone, witnessFixMgmt}
	case !ok || now.Sub(rec.answered) >= selfTestSpoolMaxAge:
		view.blind = &witnessBlind{witnessReasonMgmt, witnessFixMgmt}
	case rec.blind != nil:
		view.blind = witnessBlindFor(rec.blind.Reason)
	case selfTestOpenvpnLogPath() == "":
		view.blind = witnessLogBlind("none is configured")
	case now.Sub(rec.logAt) >= selfTestSpoolMaxAge:
		view.blind = witnessLogBlind(logProblemOf(selfTestOpenvpnLogPath()))
	}
	return view
}

// logProblemOf says in one phrase why the log file cannot be read.
func logProblemOf(path string) string {
	if path == "" {
		return "none is configured"
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return "it does not exist"
	}
	return "it cannot be read"
}

// ---------------------------------------------------------------------------------------------------------------
// the witness

type witnessEventKey struct {
	sha    string
	t      int64
	source string
}

type witnessEvent struct {
	key       witnessEventKey
	name      string // the exact name: in memory only, no file holds it
	t         int64
	noted     time.Time
	looked    bool // the first look was taken
	fp        string
	fpCounter uint64
}

type rehashWitness struct {
	// seams: the session list is handed to Round; everything else it reads is here, so that the tests need no OpenVPN and no root
	now          func() time.Time
	slave        func() bool
	active       func() bool // password auth on and not the kubernetes backend: the applier's own condition
	mgmtCount    func() int
	spoolDir     func() string
	reportDir    func() string
	stateDir     func() string
	logPath      func() string
	authOKEvents func() []auditEvent
	readTable    func() ([]userRow, string, string) // the full listing of D1; the scan seam of T94
	readReport   func(path string, limit int64) ([]byte, bool, error)
	apply        *applyRecord

	started time.Time

	mu sync.Mutex // the round lock

	st sync.RWMutex // everything below: read by view() while a round runs
	// events waiting for a look or for the judgement
	pending map[witnessEventKey]*witnessEvent
	seen    map[witnessEventKey]int64 // every event ever noted, so a session that lasts is one event
	// findings, keyed on sha256(name)
	findings   map[string]witnessFinding
	answeredAt time.Time // the last time every configured interface gave a complete answer
	logHave    bool      // a position in the log is known
	logRead    int64
	logAt      time.Time // time of the previous read: the lower bound of the login of a log line
	logOKAt    time.Time // the last read of the log that succeeded
	logWhat    string    // why the last read failed
	scanWait   time.Time // the first failed scan since a successful one, while an event waits for it
	fullAt     time.Time // when the list of events became full
	lastSave   time.Time
	saved      witnessSaved

	// undecided counts, by reason, the events dropped without a finding (the debug line says the same, without a name)
	undecided map[string]int
	// scans counts the scans the witness started (a test counts them: T73)
	scans int
}

// witnessSaved is what the last write of the record held, to find out when a write is due.
type witnessSaved struct {
	blind    string
	findings string
}

// newRehashWitness builds the witness of the panel process with its production seams.
func newRehashWitness() *rehashWitness {
	w := &rehashWitness{
		now:       time.Now,
		slave:     func() bool { return *serverRole == "slave" },
		active:    func() bool { return *authByPassword && !selfTestKubernetes() },
		mgmtCount: func() int { return len(mgmtInterfacesFromFlag(*mgmtAddress)) }, // distinct aliases: what mgmtGetSessionList answers once each
		spoolDir:  rehashSpoolDir,
		reportDir: rehashReportDir,
		stateDir:  authStateDirFromFlags,
		logPath:   selfTestOpenvpnLogPath,
		readTable: func() ([]userRow, string, string) {
			return readUserTable(selfTestExec, *authDatabase, *authByPassword)
		},
		apply: rehashApply,
	}
	al := newAuditLog(func() string { return *auditPath })
	w.authOKEvents = func() []auditEvent {
		var out []auditEvent
		for _, evs := range al.index().byUser {
			for _, ev := range evs {
				if ev.Event == auditEventAuthOK {
					out = append(out, ev)
				}
			}
		}
		return out
	}
	w.init()
	return w
}

func (w *rehashWitness) init() {
	w.started = w.now()
	w.pending = map[witnessEventKey]*witnessEvent{}
	w.seen = map[witnessEventKey]int64{}
	w.findings = map[string]witnessFinding{}
	w.undecided = map[string]int{}
}

// activeRehashWitness is the witness the panel started; nil in a process that has none (the command line).
var activeRehashWitness atomic.Pointer[rehashWitness]

// start restores the findings and the position in the log from the record (the panel reads it once, then trusts its memory), says
// what a restart loses and publishes the witness.
func (w *rehashWitness) start() {
	if rec, ok := readWitnessRecord(w.stateDir(), w.now()); ok {
		w.st.Lock()
		w.findings = rec.findings
		w.logHave, w.logRead, w.logAt = true, rec.logRead, rec.logAt
		w.st.Unlock()
	}
	if w.slave() {
		log.Warn("rehash witness: logins before this start are not judged by session or event line, and on this slave not by a warning line that was in OpenVPN's log before this process first read it")
	} else {
		log.Warn("rehash witness: logins before this start are not judged by session or event line")
	}
	activeRehashWitness.Store(w)
}

// startRehashWitness is called once at start with password auth on.
func startRehashWitness() { newRehashWitness().start() }

// witnessRound is called by setState after the session list is refreshed.
func witnessRound(list mgmtSessionList) {
	if w := activeRehashWitness.Load(); w != nil {
		w.Round(list)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the view

// blindCode is the first of the three states of the blind field that holds, in the order of 7.2, with the time it began.
func (w *rehashWitness) blindCode(now time.Time) (code string, since time.Time) {
	w.st.RLock()
	defer w.st.RUnlock()
	return w.blindCodeLocked(now)
}

func (w *rehashWitness) blindCodeLocked(now time.Time) (string, time.Time) {
	if len(w.pending) >= witnessMaxEvents {
		return blindEventsFull, w.fullSince(now)
	}
	if !w.scanWait.IsZero() && now.Sub(w.scanWait) >= selfTestSpoolMaxAge {
		return blindScanUnreadable, w.scanWait.Add(selfTestSpoolMaxAge)
	}
	if w.slave() {
		r := w.apply.read()
		if r.open > 0 && now.Sub(r.openSince) >= selfTestSpoolMaxAge {
			return blindApplyOpen, r.openSince.Add(selfTestSpoolMaxAge)
		}
	}
	return "", time.Time{}
}

// fullSince is when the list became full; it is kept in memory by Round.
func (w *rehashWitness) fullSince(now time.Time) time.Time {
	if w.fullAt.IsZero() {
		return now
	}
	return w.fullAt
}

// view is what hash_cost reads in the panel process: memory.
func (w *rehashWitness) view() witnessView {
	now := w.now()
	w.st.RLock()
	defer w.st.RUnlock()
	v := witnessView{findings: map[string]witnessFinding{}}
	for k, f := range w.findings {
		v.findings[k] = f
	}
	young := now.Sub(w.started) < selfTestSpoolMaxAge
	if !w.active() {
		return v
	}
	if code, _ := w.blindCodeLocked(now); code != "" {
		v.blind = witnessBlindFor(code)
		return v
	}
	if w.mgmtCount() == 0 {
		if !young {
			v.blind = &witnessBlind{witnessReasonNone, witnessFixMgmt}
			return v
		}
	} else {
		base := w.answeredAt
		if base.IsZero() {
			base = w.started
		}
		if now.Sub(base) >= selfTestSpoolMaxAge {
			v.blind = &witnessBlind{witnessReasonMgmt, witnessFixMgmt}
			return v
		}
	}
	base := w.logOKAt
	if base.IsZero() {
		base = w.started
	}
	if now.Sub(base) >= selfTestSpoolMaxAge {
		what := w.logWhat
		if what == "" {
			what = logProblemOf(w.logPath())
			if w.logPath() == "" {
				what = "none is configured"
			}
		}
		v.blind = witnessLogBlind(what)
	}
	return v
}

// ---------------------------------------------------------------------------------------------------------------
// one round

type witnessLogHit struct {
	name string
	t    int64
	off  int64 // offset of the line in the current file; -1 for a line of an older copy
}

func (w *rehashWitness) validSession(c clientStatus) bool {
	return c.CommonName != "" && c.CommonName != "UNDEF" && c.username == c.CommonName && c.connectedSinceUnix > 0 && c.connectedSinceUnix >= w.started.Unix()
}

func (w *rehashWitness) note(ev *witnessEvent) {
	if _, ok := w.seen[ev.key]; ok {
		return
	}
	if len(w.pending) >= witnessMaxEvents {
		if w.fullAt.IsZero() {
			w.fullAt = ev.noted
		}
		return // the list is full: blind until it has room
	}
	w.seen[ev.key] = ev.t
	w.pending[ev.key] = ev
	if len(w.seen) > witnessMaxSeen {
		w.pruneSeen()
	}
}

// pruneSeen forgets the oldest tenth of the events that are no longer waiting.
func (w *rehashWitness) pruneSeen() {
	type kv struct {
		k witnessEventKey
		t int64
	}
	var old []kv
	for k, t := range w.seen {
		if _, waiting := w.pending[k]; !waiting {
			old = append(old, kv{k, t})
		}
	}
	sort.Slice(old, func(i, j int) bool { return old[i].t < old[j].t })
	for i := 0; i < len(old) && i < witnessMaxSeen/10; i++ {
		delete(w.seen, old[i].k)
	}
}

func (w *rehashWitness) dueNow(ev *witnessEvent, now time.Time) bool {
	return now.Sub(time.Unix(ev.t, 0)) >= selfTestSpoolMaxAge
}

func (w *rehashWitness) countUndecided(reason string) {
	w.undecided[reason]++
	log.Debugf("rehash witness: an event is undecided: %s", reason)
}

// Round takes the session list of this round, notes the events, and when an event needs a look or is due takes one scan and judges.
func (w *rehashWitness) Round(list mgmtSessionList) {
	if !w.mu.TryLock() {
		return
	}
	defer w.mu.Unlock()
	if !w.active() {
		return
	}
	now := w.now()
	w.st.Lock()
	if len(w.pending) < witnessMaxEvents {
		w.fullAt = time.Time{}
	}
	// who answered
	complete := map[string]bool{}
	allComplete := len(list.answers) > 0 && len(list.answers) == w.mgmtCount()
	for _, a := range list.answers {
		complete[a.server] = a.complete
		if !a.complete {
			allComplete = false
		}
	}
	if allComplete {
		w.answeredAt = now
	}
	// source 1: the sessions of the interfaces that answered completely
	for _, c := range list.clients {
		if !complete[c.ConnectedTo] || !w.validSession(c) {
			continue
		}
		w.note(&witnessEvent{key: witnessEventKey{rehashSHA(c.CommonName), c.connectedSinceUnix, witnessSourceSession}, name: c.CommonName, t: c.connectedSinceUnix, noted: now})
	}
	// source 2: the auth_ok lines of the hooks' event file
	for _, ev := range w.authOKEvents() {
		if ev.Username == "" || ev.Time < w.started.Unix() {
			continue
		}
		w.note(&witnessEvent{key: witnessEventKey{rehashSHA(ev.Username), ev.Time, witnessSourceEvent}, name: ev.Username, t: ev.Time, noted: now})
	}
	w.st.Unlock()

	// source 3: the hook's warning line in OpenVPN's log
	hits, newRead, newAt, logOK := w.readLog(now)
	if len(hits) > 0 {
		sort.SliceStable(hits, func(i, j int) bool { return hits[i].t < hits[j].t })
	}

	w.st.Lock()
	needScan := len(hits) > 0
	for _, ev := range w.pending {
		if !ev.looked || w.dueNow(ev, now) {
			needScan = true
		}
	}
	w.st.Unlock()

	scanFailed := false
	if needScan {
		w.judge(now, hits, &newRead, &newAt, &scanFailed)
	} else {
		w.st.Lock()
		w.scanWait = time.Time{}
		w.st.Unlock()
	}
	w.st.Lock()
	if logOK && newRead >= 0 { // a negative position says: do not commit, read the same lines again next round
		w.logHave, w.logRead, w.logAt = true, newRead, newAt
	}
	w.st.Unlock()
	w.save(now, false)
}

// judge takes the one scan of the round and decides every event that needs it.
func (w *rehashWitness) judge(now time.Time, hits []witnessLogHit, newRead *int64, newAt *time.Time, scanFailed *bool) {
	slave := w.slave()
	before := w.apply.read()
	w.scans++
	rows, state, _ := w.readTable()
	after := w.apply.read()
	kept := !slave || (before.open == 0 && after.open == 0 && before.counter == after.counter)

	w.st.Lock()
	defer w.st.Unlock()
	needing := w.pendingNeedingLocked(now)

	if !kept {
		// an apply was open at some moment of this scan: nothing it returned is used, whether or not it succeeded
		for _, ev := range needing {
			delete(w.pending, ev.key)
			w.countUndecided("apply interval")
		}
		for range hits {
			w.countUndecided("apply interval")
		}
		w.scanWait = time.Time{}
		return
	}
	if state != tableOK {
		*scanFailed = true
		if w.scanWait.IsZero() && (len(needing) > 0 || len(hits) > 0) {
			w.scanWait = now
		}
		// a line of the log is read again with the same t: the position does not move past it
		if len(hits) > 0 {
			first := hits[0]
			for _, h := range hits {
				if h.off >= 0 && (first.off < 0 || h.off < first.off) {
					first = h
				}
			}
			if w.logHave && first.off >= 0 {
				*newRead, *newAt = first.off, w.logAt
			} else {
				*newRead = -1
			}
		}
		return
	}
	w.scanWait = time.Time{}

	byName := map[string]userRow{}
	for _, r := range rows {
		byName[r.name] = r
	}
	spool, reportDir := w.spoolDir(), w.reportDir()
	read := readStrictFile
	if w.readReport != nil {
		read = w.readReport
	}
	// the account holds a valid hash below the cost: the stored value, its fingerprint
	account := func(name string) (hashAccount, userRow, bool) {
		row, ok := byName[name]
		if !ok {
			return hashAccount{}, row, false
		}
		cost, valid := bcryptCostOf(row.value)
		return hashAccount{name: name, cost: cost, sha: rehashSHA(row.value)}, row, valid && cost < selfTestHashCost
	}
	// the login left something: a spool entry under the account's name, or a live report
	leftSomething := func(a hashAccount) bool {
		if _, err := os.Lstat(filepath.Join(spool, rehashSpoolEntryName(a.name))); err == nil {
			return true
		}
		return hookReportLiveWith(read, reportDir, a)
	}

	// the first look of the events that have none
	for _, ev := range needing {
		if ev.looked {
			continue
		}
		row, ok := byName[ev.name]
		if !ok {
			delete(w.pending, ev.key) // gone: condition 1 fails, the event ends
			continue
		}
		a := hashAccount{name: ev.name, sha: rehashSHA(row.value)}
		if cost, valid := bcryptCostOf(row.value); valid {
			a.cost = cost
		}
		if _, _, low := account(ev.name); low && leftSomething(a) {
			delete(w.pending, ev.key) // an entry or a live report found here ends the event: the login left something
			continue
		}
		ev.looked, ev.fp, ev.fpCounter = true, a.sha, after.counter
	}
	// the judgement of the events that are due and have a look
	for _, ev := range needing {
		if !ev.looked || !w.dueNow(ev, now) {
			continue
		}
		delete(w.pending, ev.key)
		if slave && (ev.fpCounter != after.counter || !after.newestEnd.IsZero() && after.newestEnd.Unix() >= ev.t) {
			w.countUndecided("apply interval")
			continue
		}
		a, row, low := account(ev.name)
		if _, ok := byName[ev.name]; !ok {
			continue // gone: no finding, and the event is not undecided
		}
		if rehashSHA(row.value) != ev.fp {
			w.countUndecided("value moved")
			continue
		}
		if !low || leftSomething(a) {
			continue
		}
		w.addFindingLocked(a, ev.t, ev.key.source, now)
	}
	// the events of the log: the first look is the judgement
	for _, h := range hits {
		if slave && (h.t < w.started.Unix() && h.t >= 0) {
			w.countUndecided("before the apply record")
			continue
		}
		if slave && !after.newestEnd.IsZero() && after.newestEnd.Unix() >= h.t {
			w.countUndecided("apply interval")
			continue
		}
		a, _, low := account(h.name)
		if !low || leftSomething(a) {
			continue
		}
		w.addFindingLocked(a, h.t, witnessSourceLog, now)
	}
	// a finding that is no longer live ends: the hash was raised, the password set or the account deleted
	bySHA := map[string]userRow{}
	for _, r := range rows {
		bySHA[rehashSHA(r.name)] = r
	}
	for k, f := range w.findings {
		live := false
		if r, ok := bySHA[k]; ok {
			if cost, valid := bcryptCostOf(r.value); valid && cost < selfTestHashCost && rehashSHA(r.value) == f.OldSHA256 {
				live = true
			}
		}
		if !live {
			delete(w.findings, k)
		}
	}
}

// pendingNeedingLocked are the events that need the scan of this round: no look yet, or due.
func (w *rehashWitness) pendingNeedingLocked(now time.Time) []*witnessEvent {
	var out []*witnessEvent
	for _, ev := range w.pending {
		if !ev.looked || w.dueNow(ev, now) {
			out = append(out, ev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].t != out[j].t {
			return out[i].t < out[j].t
		}
		return out[i].key.sha < out[j].key.sha
	})
	return out
}

func (w *rehashWitness) addFindingLocked(a hashAccount, t int64, source string, now time.Time) {
	k := rehashSHA(a.name)
	f, ok := w.findings[k]
	if ok && f.OldSHA256 == a.sha {
		if !f.hasSource(source) {
			f.Sources = append(f.Sources, source)
			sort.Strings(f.Sources)
			w.findings[k] = f
		}
		return
	}
	if len(w.findings) >= witnessMaxEvents {
		return
	}
	w.findings[k] = witnessFinding{OldSHA256: a.sha, T: t, Sources: []string{source}}
	log.Warn("rehash witness: a login with no trace of a re-hash was seen for an account below bcrypt cost 12 (finding recorded)")
}

// ---------------------------------------------------------------------------------------------------------------
// the log (7.9)

// witnessLogEvent reads one line of the log: the hook's own warning line gives the exact name quoted as %q.
func witnessLogEvent(line string) (name string, ok bool) {
	rest, found := strings.CutPrefix(line, witnessLogPrefix)
	if !found {
		return "", false
	}
	q, err := strconv.QuotedPrefix(rest)
	if err != nil {
		return "", false
	}
	if !strings.HasPrefix(rest[len(q):], witnessLogMiddle) {
		return "", false
	}
	name, err = strconv.Unquote(q)
	if err != nil || name == "" {
		return "", false
	}
	return name, true
}

// witnessDateStat is the stat that dates the files of the full read; a test replaces it to make one fail between the listing and the
// dating, which a rotation can do.
var witnessDateStat = os.Stat

// readLog reads what is new in OpenVPN's log. It returns the hook's warning lines found, the position and time to save when the
// round ends well, and whether the read succeeded. Only the hook's own line is read; no line of OpenVPN and no time stamp.
func (w *rehashWitness) readLog(now time.Time) (hits []witnessLogHit, newRead int64, newAt time.Time, ok bool) {
	path := w.logPath()
	w.st.Lock()
	defer w.st.Unlock()
	fail := func(what string) ([]witnessLogHit, int64, time.Time, bool) {
		w.logWhat = what
		return nil, w.logRead, w.logAt, false
	}
	if path == "" {
		return fail("none is configured")
	}
	cur, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fail("it does not exist")
	case err != nil || !cur.Mode().IsRegular():
		return fail("it cannot be read")
	}
	budget := int64(witnessLogRoundBytes)
	scanBytes := func(data []byte, t int64, base int64, current bool) {
		off := 0
		for off < len(data) {
			nl := bytes.IndexByte(data[off:], '\n')
			if nl < 0 {
				break
			}
			line := data[off : off+nl]
			start := int64(off)
			off += nl + 1
			if len(line) > witnessLogLineMax {
				continue
			}
			if name, ok := witnessLogEvent(strings.TrimRight(string(line), "\r")); ok {
				h := witnessLogHit{name: name, t: t, off: -1}
				if current {
					h.off = base + start
				}
				hits = append(hits, h)
			}
		}
	}
	// the full read: the copies .9 to .1 and the current file, oldest first, newest 4 MiB at most; the line of a file has the time of
	// the next older copy (cp -p keeps it), and a line in the oldest file has no bound (witnessNoBound): a master judges it, a slave
	// gives it up as older than its start
	fullRead := func() bool {
		var files []string
		for n := 9; n >= 1; n-- {
			p := path + "." + strconv.Itoa(n)
			if _, err := os.Stat(p); err == nil {
				files = append(files, p)
			}
		}
		files = append(files, path)
		// the time of a file dates the lines of the next newer one. A file that cannot be dated (it was rotated away between the
		// listing and now, or its time is not above zero) dates nothing: its newer file's lines get no bound, never a t of zero,
		// which the record refuses
		times := make([]int64, len(files))
		for i, p := range files {
			times[i] = witnessNoBound
			if fi, err := witnessDateStat(p); err == nil && fi.ModTime().Unix() > witnessNoBound {
				times[i] = fi.ModTime().Unix()
			}
		}
		type chunk struct {
			data    []byte
			t       int64
			base    int64
			current bool
		}
		var chunks []chunk
		left := budget
		for i := len(files) - 1; i >= 0 && left > 0; i-- {
			data, base, err := readTailComplete(files[i], left)
			if err != nil {
				if i == len(files)-1 {
					return false
				}
				continue
			}
			left -= int64(len(data))
			// the oldest file has no older copy to date its lines: they get no bound (witnessNoBound), they are not dropped. When the
			// log was never rotated the oldest file is the current file, and dropping it lost every line written before the first read
			bound := witnessNoBound
			if i > 0 {
				bound = times[i-1]
			}
			chunks = append(chunks, chunk{data: data, t: bound, base: base, current: i == len(files)-1})
			if i == len(files)-1 {
				// the saved position is the end of the last whole line of the current file, not its size: a last line with no line
				// break waits for the next round (7.9), and what the writer adds after the read is read then
				newRead = base + int64(len(data))
			}
		}
		for i := len(chunks) - 1; i >= 0; i-- {
			scanBytes(chunks[i].data, chunks[i].t, chunks[i].base, chunks[i].current)
		}
		return true
	}
	t := w.logAt.Unix()
	switch {
	case !w.logHave:
		if !fullRead() {
			return fail("it cannot be read")
		}
	case cur.Size() >= w.logRead:
		data, err := readRangeComplete(path, w.logRead, budget)
		if err != nil {
			return fail("it cannot be read")
		}
		scanBytes(data, t, w.logRead, true)
		newRead = w.logRead + int64(len(data))
	default: // emptied by a rotation: the rest of .1 from the saved position, then the current file from its start
		prev := path + ".1"
		pfi, perr := os.Stat(prev)
		if perr != nil || pfi.Size() < w.logRead {
			w.logHave = false
			if !fullRead() {
				return fail("it cannot be read")
			}
			break
		}
		rest, err := readRangeComplete(prev, w.logRead, budget)
		if err != nil {
			return fail("it cannot be read")
		}
		scanBytes(rest, t, 0, false)
		data, err := readRangeComplete(path, 0, budget-int64(len(rest)))
		if err != nil {
			return fail("it cannot be read")
		}
		scanBytes(data, t, 0, true)
		newRead = int64(len(data))
	}
	w.logOKAt, w.logWhat = now, ""
	return hits, newRead, now, true
}

// readRangeComplete reads from off to the end of the file, at most max bytes, and only whole lines: a last line with no line break
// waits for the next round.
func readRangeComplete(path string, off, max int64) ([]byte, error) {
	if max <= 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, err
	}
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		return data[:i+1], nil
	}
	if int64(len(data)) >= max { // one line longer than the budget: skip it so that the position moves on
		return data, nil
	}
	return nil, nil
}

// readTailComplete reads the last max bytes of a file from a line boundary, with the offset it started at.
func readTailComplete(path string, max int64) ([]byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	start := int64(0)
	if fi.Size() > max {
		start = fi.Size() - max
	}
	r := bufio.NewReader(io.NewSectionReader(f, start, fi.Size()-start))
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, 0, err
	}
	if start > 0 {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data, start = data[i+1:], start+int64(i)+1
		} else {
			return nil, start, nil
		}
	}
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		data = data[:i+1]
	} else {
		data = nil
	}
	return data, start, nil
}

// ---------------------------------------------------------------------------------------------------------------
// saving the record

// save writes rehash-witness.json when a finding was added or ended, when the blind field changed, and otherwise at most once a
// minute to move answered. force writes it anyway.
func (w *rehashWitness) save(now time.Time, force bool) {
	w.st.RLock()
	code, since := w.blindCodeLocked(now)
	fkeys := make([]string, 0, len(w.findings))
	for k, f := range w.findings {
		fkeys = append(fkeys, k+f.OldSHA256+strings.Join(f.Sources, ","))
	}
	sort.Strings(fkeys)
	fsig := strings.Join(fkeys, ";")
	answered := w.answeredAt
	if answered.IsZero() {
		answered = witnessEpoch
	}
	logAt := w.logAt
	if logAt.IsZero() {
		logAt = witnessEpoch
	}
	rec := witnessRecord{
		Version:  1,
		Answered: answered.UTC().Format(time.RFC3339),
		Log:      witnessRecordLog{Read: w.logRead, At: logAt.UTC().Format(time.RFC3339)},
		Findings: map[string]witnessFinding{},
	}
	for k, f := range w.findings {
		rec.Findings[k] = f
	}
	last, saved := w.lastSave, w.saved
	w.st.RUnlock()

	rec.Blind = json.RawMessage("null")
	if code != "" {
		b, _ := json.Marshal(witnessRecordBlind{Reason: code, Since: since.UTC().Format(time.RFC3339)})
		rec.Blind = b
	}
	due := force || code != saved.blind || fsig != saved.findings || now.Sub(last) >= witnessSaveEvery
	if !due {
		return
	}
	if err := saveStateFile(w.stateDir(), rehashWitnessFileName, rec); err != nil {
		log.Warnf("rehash witness: the record %s was not saved: %v", rehashWitnessFileName, err)
		return
	}
	w.st.Lock()
	w.lastSave, w.saved = now, witnessSaved{blind: code, findings: fsig}
	w.st.Unlock()
}
