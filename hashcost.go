package main

// hash_cost, split in two (D1): scanHashCost reads, renderHashCost turns the typed result into a status and a detail. The scan
// is one read of users.db; everything else the check needs (the two directories of the login hook, the reports of failed
// re-hashes, the standing probe and the session witness) is read inside it, never in a second pass over the database (D20, D26).
//
// The rule (SPEC 3, Q1), first match wins:
//
//	1  one of the five read failures                                              FAIL, today's text
//	2  the scan is not complete                                                   FAIL, "cannot check: ... not complete"
//	3  a stored value is not a complete, valid bcrypt hash                        FAIL, today's text
//	4  valid hashes below cost 12 and the spool directory or the report directory
//	   of the login hook is not ready                                             FAIL "Not a warning: ..."
//	   ... or the standing write probe failed or is blind                         FAIL
//	4a ... or the login hook reported a failed re-hash that is still live         FAIL
//	4b ... or the session witness holds a live finding or cannot see              FAIL
//	5  valid hashes below cost 12 and none of the above                           WARN
//	6  otherwise                                                                  PASS
//
// The cost stays 12. Nothing here lowers it, and nothing here turns a FAIL of today into a WARN except valid old hashes on a
// database that was read completely, with the re-hash able to work and no failed re-hash reported.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alecthomas/kingpin/v2"
)

const (
	hashOutcomeComplete = "complete"
	hashOutcomeSkipped  = "skipped"
	hashOutcomeFailed   = "failed"

	// D14: constants, not settings
	hashDetailNames     = 5   // names in the detail of a check (E5)
	hashNamesPerMessage = 10  // names in a Telegram message
	hashDisplayMax      = 32  // characters of a display name
	hashSnapshotMax     = 500 // accounts in the snapshot and in the endpoint answer
	hashStaleAfter      = 36 * time.Hour
	hashNameWithheld    = "[name withheld]"

	hashReminderDefault = 7
	hashReminderMax     = 365

	// the scan's output is cut at this size without a sign (limitedBuffer): a listing this long is not complete
	hashScanCap = 1 << 20
)

// D8: the one new setting. A string flag on purpose: an integer flag with a bad value stops the global flag parser, which runs before
// everything (the same reason --selftest.enabled is a string), and a typo in a reminder setting must not stop the panel.
var selfTestHashReminderFlag = kingpin.Flag("selftest.hash-reminder-days", "days between the reminders about accounts that still hold a password hash below bcrypt cost 12, whole days from 0 to 365; 0 never reminds (the first warning, the recovery line and every FAIL are not affected); anything else gives 7").Default("7").Envar("OVPN_SELFTEST_HASH_REMINDER_DAYS").String()

// hashReminderDays parses the setting. ok is false when the value is not a whole number from 0 to 365: the default 7 is returned,
// never "never".
func hashReminderDays(raw string) (days int, ok bool) {
	raw = strings.TrimSpace(raw)
	if !regexp.MustCompile(`^[0-9]{1,3}$`).MatchString(raw) {
		return hashReminderDefault, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > hashReminderMax {
		return hashReminderDefault, false
	}
	return n, true
}

// ---------------------------------------------------------------------------------------------------------------
// the display name (D6, Q5): the one text made of an account name at every new output

// hashNameSecrets are the strings an account name must not hold: the secrets the sanitizer knows (E29) and the bot token the
// sender actually uses, which can come from a file.
func hashNameSecrets() []string {
	out := selfTestSecrets()
	if file := os.Getenv("OVPN_TELEGRAM_BOT_TOKEN_FILE"); file != "" {
		if t, err := readTelegramTokenFile(file); err == nil && len(strings.TrimSpace(t)) >= 4 {
			out = append(out, strings.TrimSpace(t))
		}
	}
	return out
}

// hashDisplayName: a name that holds a configured secret, or looks like key material, is withheld whole; control characters and
// line breaks become "?"; the result is cut to 32 characters ("..." included). Redaction comes before cutting. Two accounts can
// show the same display name; they are still two accounts in every count and two keys in the state.
func hashDisplayName(name string) string {
	if selfTestPEMRe.MatchString(name) {
		return hashNameWithheld
	}
	for _, secret := range hashNameSecrets() {
		if strings.Contains(name, secret) {
			return hashNameWithheld
		}
	}
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == utf8.RuneError {
			return '?'
		}
		return r
	}, name)
	if utf8.RuneCountInString(name) > hashDisplayMax {
		name = string([]rune(name)[:hashDisplayMax-3]) + "..."
	}
	return name
}

// ---------------------------------------------------------------------------------------------------------------
// the typed result

type hashAccount struct {
	name string // the exact stored name, never shown
	cost int
	sha  string // SHA-256 of the stored hash string: the fingerprint reports and findings name
}

func (a hashAccount) shown() string {
	return fmt.Sprintf("%s (cost %d)", hashDisplayName(a.name), a.cost)
}

// probeView is the newest result of the standing write probe of the openvpn container (7.7).
type probeView struct {
	state      string // "ok", "fail", "blind"
	spoolFail  bool
	reportFail bool
}

const (
	probeOK    = "ok"
	probeFail  = "fail"
	probeBlind = "blind"
)

type hashScanResult struct {
	outcome string
	// failure is the whole detail of a FAIL that is a read failure or an incomplete scan (steps 1 and 2)
	failure string
	// note is the detail of a PASS that is not "all N accounts" (skipped)
	note string

	accounts int
	below    []hashAccount // valid hashes below the required cost, in the order of the scan
	invalid  []string      // exact names whose stored value is not a complete, valid bcrypt hash

	spoolReason  string // "" when ready
	reportReason string // "" when ready (the report directory)
	probe        probeView
	witness      witnessView

	reportLive  map[string]bool // exact name: a live report of a failed re-hash (section 6)
	findingLive map[string]bool // exact name: a live finding of the session witness (7.2)
	logFinding  map[string]bool // exact name: the live finding names the hook's warning line as a source

	status, detail string
}

// rehashFailedAccounts are the below accounts with a live report or a live finding: a subset of below.
func (r *hashScanResult) rehashFailedAccounts() []hashAccount {
	var out []hashAccount
	for _, a := range r.below {
		if r.reportLive[a.name] || r.findingLive[a.name] {
			out = append(out, a)
		}
	}
	return out
}

func (r *hashScanResult) reportAccounts() []hashAccount {
	var out []hashAccount
	for _, a := range r.below {
		if r.reportLive[a.name] {
			out = append(out, a)
		}
	}
	return out
}

// findingAccounts are the accounts with a live finding and no live report ("an account with both is named once").
func (r *hashScanResult) findingAccounts() []hashAccount {
	var out []hashAccount
	for _, a := range r.below {
		if r.findingLive[a.name] && !r.reportLive[a.name] {
			out = append(out, a)
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------
// the table of users.db (shared by the check and the witness: the same full listing, the same rules)

type userRow struct {
	name  string
	value string
}

const (
	tableOK      = "ok"
	tableSkipped = "skipped"
	tableFailed  = "failed"
)

// readUserTable is the full `sqlite3 -readonly` listing of the non-deleted accounts. A table that was read completely gives its
// rows (an empty value is not a hash and is left out) and "" as failure text; otherwise failure is the text of the FAIL.
func readUserTable(run func(ctx context.Context, name string, args ...string) (string, int, error), db string, passwordAuth bool) (rows []userRow, state, failure string) {
	f, err := os.Open(db)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !passwordAuth:
		return nil, tableSkipped, "users.db is absent and password authentication is off: no hash to check"
	case errors.Is(err, fs.ErrNotExist):
		return nil, tableFailed, "cannot check: users.db does not exist but password authentication is on"
	case err != nil:
		return nil, tableFailed, fmt.Sprintf("cannot check: users.db cannot be opened: %v", pathErr(err))
	}
	head := make([]byte, len(sqliteMagic))
	_, rerr := io.ReadFull(f, head)
	f.Close()
	if rerr != nil || string(head) != sqliteMagic {
		return nil, tableFailed, "cannot check: users.db is not an SQLite database"
	}
	out, code, qerr := run(context.Background(), "sqlite3", "-readonly", db, "SELECT username, password FROM users WHERE deleted = 0;")
	switch {
	case qerr != nil && (errors.Is(qerr, exec.ErrNotFound) || errors.Is(qerr, fs.ErrNotExist)):
		return nil, tableFailed, "cannot check: the sqlite3 command is not installed, so the password hashes cannot be read"
	case qerr != nil || code != 0:
		return nil, tableFailed, fmt.Sprintf("cannot check: users.db does not open read-only: %s", firstLine(out))
	}
	// the scan is complete only when the command ended with status 0, the output is shorter than the cap of the buffer (the rest
	// would be dropped without a sign) and every non-empty line has the delimiter
	const incomplete = "cannot check: the answer of sqlite3 was cut off or is not in the expected form, so the scan is not complete"
	if len(out) >= hashScanCap {
		return nil, tableFailed, incomplete
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		i := strings.LastIndex(line, "|") // a user name may hold a "|", a hash never does
		if i < 0 {
			return nil, tableFailed, incomplete
		}
		user, value := line[:i], strings.TrimSpace(line[i+1:])
		if value == "" { // not a hash
			continue
		}
		rows = append(rows, userRow{name: user, value: value})
	}
	return rows, tableOK, ""
}

// selfTestHashFullRe is the whole of a bcrypt hash: $2, a version letter, $, two digits, $, exactly 53 characters of the bcrypt
// alphabet. The start alone is not enough (E31): a cut value with "12" in it would count as clean.
var selfTestHashFullRe = regexp.MustCompile(`^\$2[abxy]\$([0-9]{2})\$[./A-Za-z0-9]{53}$`)

// bcryptCostOf is the cost of a complete, valid bcrypt hash (4 to 31); ok is false for anything else.
func bcryptCostOf(value string) (cost int, ok bool) {
	m := selfTestHashFullRe.FindStringSubmatch(value)
	if m == nil {
		return 0, false
	}
	cost, _ = strconv.Atoi(m[1])
	return cost, cost >= 4 && cost <= 31
}

// ---------------------------------------------------------------------------------------------------------------
// the two directories of the login hook (ready, as the panel sees them)

// hookOwner is the user the readiness test compares against: a seam, as the key owner is, so that the tests need no root.
func (s *selfTest) hookOwner() (uid, gid int) {
	if s.hookOwnerFn != nil {
		return s.hookOwnerFn()
	}
	return rehashHookOwner()
}

func (s *selfTest) hookReportDir() string {
	if s.reportDirFn != nil {
		return s.reportDirFn()
	}
	return rehashReportDir()
}

// rehashReportDir is the report directory the panel reads: rehash-failed inside the directory of the hooks' event file.
func rehashReportDir() string {
	if *auditPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(*auditPath), rehashReportDirName)
}

// dirProblem says what is wrong with a directory the login hook must write into, "" when it is right. mode0700 asks for exactly
// 0700 (the spool directory, which the panel makes); otherwise a directory closed to group and others is enough.
func dirProblem(dir string, uid int, mode0700 bool) string {
	if dir == "" {
		return "its path is not known"
	}
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "it does not exist"
	case err != nil:
		return "it cannot be read"
	case fi.Mode()&os.ModeSymlink != 0:
		return "it is a symbolic link"
	case !fi.IsDir():
		return "it is not a directory"
	}
	if owner, ok := fileOwner(fi); ok && owner != uid {
		return fmt.Sprintf("it is owned by user %d, not the login hook's user %d", owner, uid)
	}
	if mode0700 && fi.Mode().Perm() != 0o700 {
		return fmt.Sprintf("it has mode %04o, not 0700", fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Sprintf("it is writable by group or others (mode %04o)", fi.Mode().Perm())
	}
	return ""
}

// hookDirsReady: password authentication is on, the backend is not kubernetes, the spool directory is what the panel sets up (E33)
// and the report directory is the hook user's and closed to group and others. Read-only, in any process.
func (s *selfTest) hookDirsReady() (spoolReason, reportReason string) {
	uid, _ := s.hookOwner()
	switch {
	case !*authByPassword:
		spoolReason = "password authentication is off, so there is no login hook and no re-hash applier"
	case selfTestKubernetes():
		spoolReason = "the storage backend is kubernetes, which has no re-hash applier"
	default:
		if p := dirProblem(rehashSpoolDir(), uid, true); p != "" {
			spoolReason = "the re-hash spool directory is not ready for the login hook: " + p
		}
	}
	if p := dirProblem(s.hookReportDir(), uid, false); p != "" {
		reportReason = p
	}
	return spoolReason, reportReason
}

// ---------------------------------------------------------------------------------------------------------------
// the reports of the login hook (section 6), read inside the scan

// hookReportLive says whether the report of an account below the cost is live (6): a report that cannot be read or is not valid
// counts as live; a valid one is live only while its fingerprint is that of the value stored now.
func (s *selfTest) hookReportLive(dir string, a hashAccount) bool {
	return hookReportLiveWith(s.readReportFile, dir, a)
}

// hookReportLiveWith is hookReportLive with the reader as a seam (nil is the strict reader of the spool's kind): the panel has no
// other reader of a file the hook user wrote.
func hookReportLiveWith(read func(path string, limit int64) ([]byte, bool, error), dir string, a hashAccount) bool {
	if read == nil {
		read = readStrictFile
	}
	data, found, err := read(filepath.Join(dir, rehashSpoolEntryName(a.name)), rehashReportMaxBytes)
	if !found && err == nil {
		return false // the normal case: no report
	}
	if err != nil || len(data) == 0 {
		return true
	}
	var rep struct {
		Version   int    `json:"version"`
		User      string `json:"user"`
		OldSHA256 string `json:"old_sha256"`
		Time      int64  `json:"time"`
	}
	if decodeStrictJSON(data, &rep) != nil || rep.Version != 1 || rep.User != a.name || rep.Time <= 0 || !isLowerHex64(rep.OldSHA256) {
		return true
	}
	return rep.OldSHA256 == a.sha
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------------------------------------------
// the standing probe (7.7)

func (s *selfTest) probeStatus() probeView {
	if s.probeFn != nil {
		return s.probeFn()
	}
	return readProbeRecord(authStateDirFromFlags(), s.now())
}

// readProbeRecord reads rehash-probe.json, written by root in the openvpn container. Missing, invalid or older than the margin
// is the probe being blind; a "fail" in either field is a failed write test.
func readProbeRecord(dir string, now time.Time) probeView {
	if rehashStateDirTrusted(dir) != nil {
		return probeView{state: probeBlind}
	}
	var rec struct {
		Version int    `json:"version"`
		Time    int64  `json:"time"`
		Spool   string `json:"spool"`
		Report  string `json:"report"`
	}
	found, err := readStrictJSON(filepath.Join(dir, rehashProbeFileName), 4096, &rec)
	word := func(w string) bool { return w == "ok" || w == "fail" }
	if !found || err != nil || rec.Version != 1 || rec.Time <= 0 || !word(rec.Spool) || !word(rec.Report) {
		return probeView{state: probeBlind}
	}
	if now.Sub(time.Unix(rec.Time, 0)) >= selfTestSpoolMaxAge {
		return probeView{state: probeBlind}
	}
	if rec.Spool == "fail" || rec.Report == "fail" {
		return probeView{state: probeFail, spoolFail: rec.Spool == "fail", reportFail: rec.Report == "fail"}
	}
	return probeView{state: probeOK}
}

// ---------------------------------------------------------------------------------------------------------------
// the scan

// scanHashCost is the one read of users.db of a run, with everything that belongs to it.
func (s *selfTest) scanHashCost() *hashScanResult {
	res := &hashScanResult{outcome: hashOutcomeFailed}
	rows, state, failure := readUserTable(s.run, *authDatabase, *authByPassword)
	switch state {
	case tableSkipped:
		res.outcome, res.note = hashOutcomeSkipped, failure
		return res
	case tableFailed:
		res.failure = failure
		return res
	}
	res.outcome = hashOutcomeComplete
	res.accounts = len(rows)
	for _, r := range rows {
		cost, ok := bcryptCostOf(r.value)
		switch {
		case !ok:
			res.invalid = append(res.invalid, r.name)
		case cost < selfTestHashCost:
			res.below = append(res.below, hashAccount{name: r.name, cost: cost, sha: rehashSHA(r.value)})
		}
	}
	if len(res.below) == 0 {
		return res
	}
	// what decides WARN or FAIL for the accounts below the cost, read now, inside this scan
	res.spoolReason, res.reportReason = s.hookDirsReady()
	res.reportLive = map[string]bool{}
	res.findingLive = map[string]bool{}
	res.logFinding = map[string]bool{}
	if res.reportReason == "" {
		dir := s.hookReportDir()
		for _, a := range res.below { // at most one file per account below the cost; the directory is never listed
			if s.hookReportLive(dir, a) {
				res.reportLive[a.name] = true
			}
		}
	}
	if res.spoolReason == "" && res.reportReason == "" {
		res.probe = s.probeStatus()
		res.witness = s.witnessStatus()
		for _, a := range res.below {
			if f, ok := res.witness.findings[rehashSHA(a.name)]; ok && f.OldSHA256 == a.sha {
				res.findingLive[a.name] = true
				res.logFinding[a.name] = f.hasSource("log")
			}
		}
	}
	return res
}

func (s *selfTest) witnessStatus() witnessView {
	if s.witnessFn != nil {
		return s.witnessFn()
	}
	if w := activeRehashWitness.Load(); w != nil {
		return w.view()
	}
	return readWitnessRecordView(authStateDirFromFlags(), s.now())
}

// ---------------------------------------------------------------------------------------------------------------
// the renderer (pure: a typed result in, a status and a detail out)

const (
	selfTestRehashHookFix    = "Fix: set a new password for the account in the panel or delete it; the cause is on the hook's stderr, line 'openvpn-user: warning: the password hash of'"
	selfTestRehashWitnessFix = "Fix: set a new password for the account in the panel or delete it, then make the spool and report directories writable for the hook user"

	hashReportDirFix = "Fix: upgrade and restart the openvpn container; it makes the directory at its start"
)

// hashNames lists up to max accounts as display names with their costs, then "and N more".
func hashNames(accts []hashAccount, max int) string {
	var shown []string
	for i, a := range accts {
		if i == max {
			break
		}
		shown = append(shown, a.shown())
	}
	out := strings.Join(shown, ", ")
	if len(accts) > max {
		out += fmt.Sprintf(" and %d more", len(accts)-max)
	}
	return out
}

func renderHashCost(r *hashScanResult) (status, detail string) {
	switch {
	case r.failure != "":
		return selfTestFail, r.failure
	case r.outcome == hashOutcomeSkipped:
		return selfTestPass, r.note
	}
	live := r.reportAccounts()
	found := r.findingAccounts()
	also := func() string { // the clause the lower steps add to the detail of a higher one
		var parts []string
		if len(live) > 0 {
			parts = append(parts, fmt.Sprintf("Also: the login hook reported a failed re-hash for %d accounts", len(live)))
		}
		if len(found) > 0 {
			parts = append(parts, fmt.Sprintf("Also: %d logins show no re-hash", len(found)))
		}
		return strings.Join(parts, ". ")
	}
	withAlso := func(text string) string {
		if c := also(); c != "" {
			return text + ". " + c
		}
		return text
	}

	// step 3: a value that is not a complete, valid hash
	if len(r.invalid) > 0 {
		var shown []string
		for i, n := range r.invalid {
			if i == hashDetailNames {
				break
			}
			shown = append(shown, hashDisplayName(n))
		}
		list := strings.Join(shown, ", ")
		if len(r.invalid) > hashDetailNames {
			list += fmt.Sprintf(" and %d more", len(r.invalid)-hashDetailNames)
		}
		return selfTestFail, withAlso(fmt.Sprintf("cannot check %d of %d accounts: the stored value is not a bcrypt hash: %s", len(r.invalid), r.accounts, list))
	}
	if len(r.below) == 0 {
		return selfTestPass, fmt.Sprintf("all %d accounts with a password hold a hash of bcrypt cost %d or more", r.accounts, selfTestHashCost)
	}

	low := fmt.Sprintf("%d of %d accounts hold a password hash below bcrypt cost %d: %s", len(r.below), r.accounts, selfTestHashCost, hashNames(r.below, hashDetailNames))

	// step 4: a directory the login hook needs is not ready
	if r.spoolReason != "" {
		return selfTestFail, withAlso(fmt.Sprintf("%s. Not a warning: %s, so no login can raise these hashes. %s", low, r.spoolReason, selfTestRehashFix))
	}
	if r.reportReason != "" {
		return selfTestFail, withAlso(fmt.Sprintf("%s. Not a warning: the login hook has no usable report directory (%s), so a failed re-hash could not be reported. %s", low, r.reportReason, hashReportDirFix))
	}

	// the probe (7.7): the hook's side of "ready"
	switch r.probe.state {
	case probeFail:
		what := "the spool directory and its report directory"
		switch {
		case r.probe.spoolFail && !r.probe.reportFail:
			what = "the spool directory"
		case r.probe.reportFail && !r.probe.spoolFail:
			what = "its report directory"
		}
		return selfTestFail, fmt.Sprintf("the login hook cannot write %s: a write test run as the hook user inside the openvpn container failed, so no login can raise these hashes or report a failure. Fix: make it writable for the hook user in the openvpn container (mount, owner, free space).%s %s", what, alsoBeforeNames(also()), low)
	case probeBlind:
		return selfTestFail, fmt.Sprintf("cannot prove the re-hash works: the write test of the openvpn container has not reported for 5 minutes. Fix: upgrade and restart the openvpn container.%s %s", alsoBeforeNames(also()), low)
	}

	// 4a: a live report of a failed re-hash
	if len(live) > 0 {
		clause := ""
		if len(found) > 0 {
			clause = fmt.Sprintf(" Also: %d logins show no re-hash.", len(found))
		}
		return selfTestFail, fmt.Sprintf("the login hook reported a failed re-hash for %d of the %d accounts below bcrypt cost %d: the password login succeeded but the hash could not be raised and stays at its old cost. %s.%s Accounts: %s",
			len(live), len(r.below), selfTestHashCost, selfTestRehashHookFix, clause, hashNames(live, hashDetailNames))
	}

	// 4b: the session witness
	if r.witness.blind != nil {
		return selfTestFail, fmt.Sprintf("cannot prove the re-hash works: %s. Fix: %s.%s %s", r.witness.blind.reason, r.witness.blind.fix, alsoBeforeNames(also()), low)
	}
	if len(found) > 0 {
		if allLog(found, r.logFinding) {
			return selfTestFail, fmt.Sprintf("the login hook warned that it could not raise the hash of %d of the %d accounts below bcrypt cost %d, and there is no raised hash, no spool entry and no report. The reason is in OpenVPN's log, line 'openvpn-user: warning'. %s. Accounts: %s",
				len(found), len(r.below), selfTestHashCost, selfTestRehashWitnessFix, hashNames(found, hashDetailNames))
		}
		return selfTestFail, fmt.Sprintf("%d of the %d accounts below bcrypt cost %d logged in and show no re-hash: OpenVPN reports a password login, and %d minutes later the stored hash is unchanged, with no spool entry and no report. %s. Accounts: %s",
			len(found), len(r.below), selfTestHashCost, int(selfTestSpoolMaxAge/time.Minute), selfTestRehashWitnessFix, hashNames(found, hashDetailNames))
	}

	// step 5: valid old hashes, the re-hash can work and nothing failed
	return selfTestWarn, fmt.Sprintf("%s. A hash is raised after that user's next successful password login; if rehash_spool or rehash_drain fail, fix that first", low)
}

func allLog(accts []hashAccount, logFinding map[string]bool) bool {
	for _, a := range accts {
		if !logFinding[a.name] {
			return false
		}
	}
	return len(accts) > 0
}

// alsoBeforeNames puts the clause of a lower step before the account names, so that the 400 character cut cannot remove it.
func alsoBeforeNames(clause string) string {
	if clause == "" {
		return ""
	}
	return " " + clause + "."
}

// ---------------------------------------------------------------------------------------------------------------
// the check

func (s *selfTest) checkHashCost() (string, string) {
	// a scan that panics leaves this: the outcome is failed, never clear (the run recovers the panic and marks the report internal)
	s.hashRes = &hashScanResult{outcome: hashOutcomeFailed, failure: "internal error: the hash scan did not finish"}
	res := s.scanHashCost()
	res.status, res.detail = renderHashCost(res)
	s.hashRes = res
	return res.status, res.detail
}

// hashCostAnswer is the field "hashCost" of the JSON report (Q6): built for output from the typed result, with display names. The
// lifecycle does not read it; it reads the typed result.
type hashCostAnswer struct {
	Outcome      string         `json:"outcome"`
	RequiredCost int            `json:"requiredCost"`
	Accounts     int            `json:"accounts"`
	Below        []hashCostAcct `json:"below"`
	Invalid      []string       `json:"invalid"`
	RehashFailed []hashCostAcct `json:"rehashFailed"`
}

type hashCostAcct struct {
	User string `json:"user"`
	Cost int    `json:"cost"`
}

type hashCostOutcomeOnly struct {
	Outcome string `json:"outcome"`
}

// hashCostJSON is nil for a clean run (a complete scan with nothing below the cost and nothing invalid): the field is optional, and
// the answer of a healthy panel keeps the three fields it always had (verdict, checks, generatedAt). The panel's endpoint of section 4
// says "clear" for it.
func hashCostJSON(r *hashScanResult) any {
	if r == nil {
		return nil
	}
	if r.outcome != hashOutcomeComplete {
		return hashCostOutcomeOnly{Outcome: r.outcome}
	}
	if len(r.below) == 0 && len(r.invalid) == 0 {
		return nil
	}
	a := hashCostAnswer{Outcome: r.outcome, RequiredCost: selfTestHashCost, Accounts: r.accounts, Below: []hashCostAcct{}, Invalid: []string{}, RehashFailed: []hashCostAcct{}}
	for _, b := range r.below {
		a.Below = append(a.Below, hashCostAcct{User: hashDisplayName(b.name), Cost: b.cost})
	}
	for _, n := range r.invalid {
		a.Invalid = append(a.Invalid, hashDisplayName(n))
	}
	for _, b := range r.rehashFailedAccounts() {
		a.RehashFailed = append(a.RehashFailed, hashCostAcct{User: hashDisplayName(b.name), Cost: b.cost})
	}
	return a
}
