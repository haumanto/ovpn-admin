package main

// The change protocol of SPEC.md 3.7 (panel side): the journal (C1), the hold (C2), the write (C4), the rebuild and
// read-back (C5), the release (C7), the record (C8), recovery, and the retirement of a deleted user (T1 to T6).
//
// What this file makes true: `Enforcement: confirmed` is never claimed from a stored file or a published manifest. It is
// claimed only from an answer of the rule script that says ok, rules=ok, a serial not lower than the one this call
// published, and the class the panel expects for the user (aclConfirmSync). Everything else is "unknown".
//
// There is no C3: the panel ends no session and reads no `status` (SPEC.md Rev 4, D10, C1).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	log "github.com/sirupsen/logrus"
)

// aclChangeProtocol says that a save that changes a policy block (and a delete of a user who has one) runs the protocol.
// It is true everywhere except in the test binary: TestMain (aclproto_main_test.go) turns it off for the tests that were
// written before the protocol existed, because they check validation and storage and have no rule script behind the
// queue. Every test of the protocol itself turns it on. It is a variable, not a flag: an operator cannot switch honesty off.
var aclChangeProtocol = true

const (
	aclJournalDirName = "acl-journal"

	aclKindChange = "change"
	aclKindRetire = "retire"

	// steps of a journal entry: the step is the NEXT thing to do
	aclStepHold    = "hold"    // C2 / T1
	aclStepWrite   = "write"   // C4
	aclStepRevoke  = "revoke"  // T2 (and T3 up to the index): waits for the delete call
	aclStepRemove  = "remove"  // T3 done, T4 (publish without the name) next
	aclStepSync    = "sync"    // C5 / T5
	aclStepRelease = "release" // C7 / T6
	aclStepAbort   = "abort"   // C2 or C4 failed: take the hold away again
	aclStepRecord  = "record"  // C8: everything is confirmed, only the trail entry and the removal of the journal are left
)

// aclClassNoRecord is the class a rebuild reports for a name that has no record on the VPN server (SPEC.md 3.5 step 10,
// `user=<class or ->`). It is the only answer that confirms a retirement.
const aclClassNoRecord = "-"

// aclRecoveryInterval is the sweep of the recovery (SPEC.md 3.7, "Recovery"); a variable so that tests can shorten it.
var aclRecoveryInterval = 30 * time.Second

// aclStopBeforeStep is a seam for the tests of recovery: when it names a step, aclAdvance stops before running that step and
// leaves the journal entry exactly as a crash of the panel at that point would. Empty in the product.
var aclStopBeforeStep string

// aclRetireGrace is how long a retirement that stopped at the revocation waits for the operator to repeat the delete
// before recovery lets the user go (the user is then revoked or not, but no longer held, and not deleted).
var aclRetireGrace = 10 * time.Minute

// ---------------------------------------------------------------------------------------------------------------
// C1: the journal

// aclJournalEntry is the intent of one change. It is the panel's own file: `<state dir>/acl-journal/<user>.json`,
// directory 0700, file 0600, written through a temporary file, fsync and rename. It is never inside the queue directory.
//
// NewText (the ccd file the change will write) is kept so that recovery can finish C4 after a restart. SPEC.md names
// "change id, case, both block hashes, addresses, step"; the text is needed to resume at C4 and is the only addition.
type aclJournalEntry struct {
	Kind          string    `json:"kind"`
	Change        string    `json:"change"`
	User          string    `json:"user"`
	Case          string    `json:"case,omitempty"` // B to F
	Step          string    `json:"step"`
	OldHash       string    `json:"oldHash,omitempty"`
	NewHash       string    `json:"newHash,omitempty"`
	Addrs         []string  `json:"addrs,omitempty"`
	Expect        string    `json:"expect,omitempty"` // the class the panel expects in the answer of C5: u or r
	ListEntries   int       `json:"listEntries"`
	NewText       string    `json:"newText,omitempty"`
	HoldSerial    uint64    `json:"holdSerial,omitempty"`    // h
	Serial        uint64    `json:"serial,omitempty"`        // n
	ReleaseSerial uint64    `json:"releaseSerial,omitempty"` // r
	Boot          string    `json:"boot,omitempty"`          // the boot id noted at C2
	Saved         bool      `json:"saved"`                   // the ccd file was written
	Enforced      bool      `json:"enforced"`                // C5 confirmed
	Aborted       bool      `json:"aborted,omitempty"`
	Reason        string    `json:"reason,omitempty"` // why the last attempt stopped
	Created       time.Time `json:"created"`
	Updated       time.Time `json:"updated"`
}

func aclJournalDir() string {
	base := banStateBase()
	if base == "" {
		return ""
	}
	return filepath.Join(base, aclJournalDirName)
}

// errAclNoStateDir: there is no state directory, so there is no journal and the protocol cannot run.
var errAclNoStateDir = errors.New("no state directory is configured")

func aclJournalPath(user string) (string, error) {
	dir := aclJournalDir()
	if dir == "" {
		return "", errAclNoStateDir
	}
	if !usernameIsPathSafe(user) {
		return "", errors.New("the user name is not safe to use as a file name")
	}
	return filepath.Join(dir, user+".json"), nil
}

// aclJournalSave writes the entry: directory 0700, temporary file, fsync, rename, fsync of the directory.
func aclJournalSave(e *aclJournalEntry) error {
	path, err := aclJournalPath(e.User)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	e.Updated = time.Now().UTC()
	if e.Created.IsZero() {
		e.Created = e.Updated
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return atomicWriteTemp(path, data, 0o600)
}

// aclJournalRead: found=false means the store answered that there is no entry. An entry that cannot be read is an error.
func aclJournalRead(user string) (e aclJournalEntry, found bool, err error) {
	path, err := aclJournalPath(user)
	if err != nil {
		return e, false, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return e, false, nil
	}
	if err != nil {
		return e, true, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, true, fmt.Errorf("the journal entry of %s is damaged: %w", user, err)
	}
	if e.User != user || !validBanControlID(e.Change) {
		return e, true, fmt.Errorf("the journal entry of %s is damaged", user)
	}
	return e, true, nil
}

func aclJournalRemove(user string) error {
	path, err := aclJournalPath(user)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// aclJournalList returns every readable entry sorted by user, and the names of the files that are not readable.
func aclJournalList() (entries []aclJournalEntry, bad []string, err error) {
	dir := aclJournalDir()
	if dir == "" {
		return nil, nil, nil
	}
	items, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, it := range items {
		name := it.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, aclTmpPrefix) {
			continue
		}
		user := strings.TrimSuffix(name, ".json")
		e, found, rerr := aclJournalRead(user)
		if rerr != nil || !found {
			bad = append(bad, name)
			continue
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].User < entries[j].User })
	return entries, bad, nil
}

// aclRetireEntry returns the open retirement of a name, if any (the reservation of SPEC.md section 5).
func aclRetireEntry(user string) (aclJournalEntry, bool) {
	if !aclChangeProtocol || !usernameIsPathSafe(user) {
		return aclJournalEntry{}, false
	}
	e, found, err := aclJournalRead(user)
	if err != nil || !found || e.Kind != aclKindRetire {
		return aclJournalEntry{}, false
	}
	return e, true
}

// ---------------------------------------------------------------------------------------------------------------
// the per-user lock: one change per user at a time

var aclUserLocks = struct {
	sync.Mutex
	held map[string]bool
}{held: map[string]bool{}}

func aclTryLockUser(user string) bool {
	aclUserLocks.Lock()
	defer aclUserLocks.Unlock()
	if aclUserLocks.held[user] {
		return false
	}
	aclUserLocks.held[user] = true
	return true
}

func aclUnlockUser(user string) {
	aclUserLocks.Lock()
	delete(aclUserLocks.held, user)
	aclUserLocks.Unlock()
}

func aclChangeInProgressMessage(user string) string {
	return fmt.Sprintf("A change for %s is still being applied", user)
}

// ---------------------------------------------------------------------------------------------------------------
// the queue: acl-hold, acl-sync, acl-release (SPEC.md 3.7, "Watcher changes")

// aclControlRequest is the JSON of an ACL request. The keys are exactly the ones of the table in SPEC.md 3.7: acl-hold
// `id action user change [addrs] [serial]`, acl-sync `id action [user] [serial]`, acl-release `id action user change [serial]`.
type aclControlRequest struct {
	ID     string   `json:"id"`
	Action string   `json:"action"`
	User   string   `json:"user,omitempty"`
	Change string   `json:"change,omitempty"`
	Addrs  []string `json:"addrs,omitempty"`
	Serial *uint64  `json:"serial,omitempty"`
}

// aclFacts are the fields of the `ovpn-acl-result` line the watcher answers with (SPEC.md 3.5 step 10):
// `sync serial=<n> gen=<id> boot=<id> rules=<ok|failed> users=<n> broken=<n> holds=<n> user=<class or -> [held=<yes|no>]`.
type aclFacts struct {
	Serial    uint64
	HasSerial bool
	Rules     string
	Boot      string
	Class     string
	Held      string
}

type aclAnswer struct {
	OK      bool
	Message string
	Facts   aclFacts
}

func parseAclFacts(msg string) aclFacts {
	var f aclFacts
	seen := map[string]bool{}
	for _, tok := range strings.Fields(msg) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || seen[k] {
			continue
		}
		switch k {
		case "serial":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				f.Serial, f.HasSerial = n, true
				seen[k] = true
			}
		case "rules":
			f.Rules, seen[k] = v, true
		case "boot":
			f.Boot, seen[k] = v, true
		case "user":
			f.Class, seen[k] = v, true
		case "held":
			f.Held, seen[k] = v, true
		}
	}
	return f
}

// aclReasonText makes text from an answer fit into a sentence: one line, no control characters, no final stop.
func aclReasonText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 160 {
		// cut between words, never in the middle of one
		cut := string(r[:160])
		if i := strings.LastIndex(cut, " "); i > 80 {
			cut = cut[:i]
		}
		s = cut
	}
	return strings.TrimRight(s, ". ")
}

// aclSend queues one request and waits up to banControlWait for its answer. A non-empty reason says why there is no
// answer at all (nothing was confirmed).
func aclSend(action, user, change string, addrs []string, serial uint64, withSerial bool) (aclAnswer, string) {
	dir := banControlDir()
	if dir == "" {
		return aclAnswer{}, "no state directory is configured, so there is no queue to the VPN server"
	}
	id, err := newBanControlID()
	if err != nil {
		return aclAnswer{}, "no request id could be made"
	}
	req := aclControlRequest{ID: id, Action: action, User: user, Change: change, Addrs: addrs}
	if withSerial {
		req.Serial = &serial
	}
	body, err := json.Marshal(req)
	if err != nil {
		return aclAnswer{}, "the request could not be built"
	}
	res, err := submitControlBytes(context.Background(), dir, id, body, banControlWait)
	switch {
	case errors.Is(err, errBanControlTimeout):
		return aclAnswer{}, "the VPN server did not answer in time"
	case err != nil:
		return aclAnswer{}, "the queue to the VPN server failed: " + banControlErrorKind(err)
	}
	return aclAnswer{OK: res.OK, Message: res.Message, Facts: parseAclFacts(res.Message)}, ""
}

// aclWatcherCause picks, out of the text of a watcher answer, the part a person can act on (F10, QA-GATE-V020-R2).
// The watcher builds a failed answer as `<head> | <cause>` (setup/ovpn-ban-control.py, run_acl): the head is the
// protocol line `acl-sync serial=3 gen=.. boot=.. rules=failed users=.. broken=.. holds=1 user=u`, the cause is its own
// words ("the rules are not confirmed", "the answer is for serial 3, older than the 4 asked for", "2 user(s) have a
// broken access list, see the server log"). The cause is what is kept; the head is dropped, whole. A message that has no
// cause at all (only the head, or free text) is returned as it is, so that nothing the watcher said is lost.
func aclWatcherCause(msg string) string {
	parts := strings.Split(msg, " | ")
	if len(parts) < 2 {
		return msg
	}
	var causes []string
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || (i == 0 && aclTokenSoup(p)) {
			continue
		}
		causes = append(causes, p)
	}
	if len(causes) == 0 {
		return msg
	}
	return strings.Join(causes, "; ")
}

// aclTokenSoup: a segment whose words are key=value protocol fields (the head of a watcher answer).
func aclTokenSoup(s string) bool {
	fields := strings.Fields(s)
	pairs := 0
	for _, f := range fields {
		if strings.Contains(f, "=") {
			pairs++
		}
	}
	return pairs > 0 && pairs*2 >= len(fields)-1
}

func aclNotOKReason(a aclAnswer) string {
	if m := aclReasonText(aclWatcherCause(a.Message)); m != "" {
		return "the VPN server answered: " + m
	}
	return "the VPN server refused the request"
}

// aclConfirmHold: C2. Confirmed only when the answer is ok and carries a serial not lower than h. An answer that says the
// user is not held is no confirmation either.
func aclConfirmHold(a aclAnswer, h uint64) string {
	switch {
	case !a.OK:
		return aclNotOKReason(a)
	case !a.Facts.HasSerial:
		return "the answer carries no serial"
	case a.Facts.Serial < h:
		return fmt.Sprintf("the answer is for serial %d, older than %d", a.Facts.Serial, h)
	case a.Facts.Held == "no":
		return "the answer says the user is not held"
	}
	return ""
}

// aclConfirmSync: C5, the step that makes a 200 honest (SPEC.md 3.7 C5; test rows H6, H7, H8). `Enforced: confirmed` only
// when the answer is ok, says rules=ok, carries a serial not lower than n, and names the class the panel expects for the
// user. A timeout (the caller never gets here), ok:false, a lower serial, no serial, rules not ok or another class
// (class x included) is unknown. If the boot id differs from the one noted at C2, the hold must be counted (held=yes).
// rehold is true when only that last condition failed: the hold has to be made again in the new boot.
func aclConfirmSync(a aclAnswer, e *aclJournalEntry) (reason string, rehold bool) {
	f := a.Facts
	switch {
	case !a.OK:
		return aclNotOKReason(a), false
	case !f.HasSerial:
		return "the answer carries no serial", false
	case f.Serial < e.Serial:
		return fmt.Sprintf("the answer is for serial %d, older than %d", f.Serial, e.Serial), false
	case f.Rules != "ok":
		got := f.Rules
		if got == "" {
			got = "missing"
		}
		return fmt.Sprintf("the rules are not confirmed (rules=%s)", got), false
	}
	// F9 (QA-GATE-V020-R2): a retirement (SPEC.md 5, T5) is confirmed only when the answer shows NO RECORD for the name,
	// which is the class "-". A class u is a record (a legacy address-only user has one); it is not a completed
	// retirement, and the address and the name stay reserved until the answer shows the record is gone.
	want := e.Expect
	if e.Kind == aclKindRetire {
		want = aclClassNoRecord
	}
	// A save that leaves a user unrestricted (the panel expects u) is confirmed by u and equally by "no record": the rule script
	// prints "u" today for a named user it has no record of, and the fix of F9 in the script (a named user with no record is
	// "-") must not turn every such save into an unconfirmed one. Retirements are not touched by this: they accept "-" only.
	if e.Kind != aclKindRetire && e.Expect == "u" && f.Class == aclClassNoRecord {
		want = aclClassNoRecord
	}
	if f.Class != want {
		if f.Class == "x" {
			return fmt.Sprintf("the VPN server calls the access list of %s broken", e.User), false
		}
		got := f.Class
		if got == "" {
			got = "none"
		}
		if e.Kind == aclKindRetire {
			return fmt.Sprintf("the answer says class %s for %s: the VPN server still has a record of the deleted user, no record is expected", got, e.User), false
		}
		return fmt.Sprintf("the answer says class %s for %s, the panel expects %s", got, e.User, e.Expect), false
	}
	if e.Boot != "" && f.Boot != e.Boot && f.Held != "yes" {
		return "the VPN server started again and does not hold the user", true
	}
	return "", false
}

func aclConfirmRelease(a aclAnswer, r uint64) string {
	switch {
	case !a.OK:
		return aclNotOKReason(a)
	case !a.Facts.HasSerial:
		return "the answer carries no serial"
	case a.Facts.Serial < r:
		return fmt.Sprintf("the answer is for serial %d, older than %d", a.Facts.Serial, r)
	case a.Facts.Held == "yes":
		return "the answer says the user is still held"
	}
	return ""
}

// ---------------------------------------------------------------------------------------------------------------
// the hold lines of the manifest

func aclHoldsWith(h aclHold) func([]aclHold) []aclHold {
	return func(in []aclHold) []aclHold {
		out := make([]aclHold, 0, len(in)+1)
		for _, x := range in {
			if x.Name != h.Name {
				out = append(out, x)
			}
		}
		return append(out, h)
	}
}

// aclHoldsWithout removes the hold line of the user when it carries this change id.
func aclHoldsWithout(user, change string) func([]aclHold) []aclHold {
	return func(in []aclHold) []aclHold {
		out := make([]aclHold, 0, len(in))
		for _, x := range in {
			if x.Name == user && x.Change == change {
				continue
			}
			out = append(out, x)
		}
		return out
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the case and the addresses (SPEC.md 3.7, "Which case decides what is needed")

// aclAddrStrings: the canonical text of every address, old first then new, each once, v4 and v6.
func aclAddrStrings(groups ...[]netip.Addr) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, a := range g {
			s := canonicalAddr(a).String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// aclChangeCase decides the case and the addresses to quarantine. Cases B to F; case A (block unchanged) never gets here.
func aclChangeCase(old ccdOldState, newText string, newList []ccdAccessEntry) (kase string, addrs []string) {
	user := old.Ccd.User
	oldAddrs := storedFixedAddrs(old)
	newAddrs := storedFixedAddrs(ccdOldState{Ccd: parseCcdText(user, newText)})
	hadList, hasList := len(old.List) > 0, len(newList) > 0
	same := aclAddrStrings(oldAddrs) // the same text for old and new when nothing moved
	moved := strings.Join(same, ",") != strings.Join(aclAddrStrings(newAddrs), ",")
	switch {
	case !hadList && hasList:
		return "D", aclAddrStrings(oldAddrs, newAddrs)
	case hadList && hasList && moved:
		return "E", aclAddrStrings(oldAddrs, newAddrs)
	case hadList && hasList:
		return "C", nil
	case hadList && !hasList:
		return "F", nil
	}
	return "B", nil
}

// ---------------------------------------------------------------------------------------------------------------
// the steps

// aclOutcome is where a run of the protocol stopped, in the words of the two facts.
type aclOutcome struct {
	Saved    bool // the ccd file is written
	Enforced bool // C5 confirmed
	Released bool
	Aborted  bool
	Done     bool // the entry is at the record step: only C8 is left
	Reason   string
	Serial   uint64 // the manifest serial in force at the end of the run
}

// aclDoHold is C2 (and T1): publish the manifest with the hold line, then queue acl-hold with the same addresses and
// the serial of that manifest. It returns the reason when the hold is not confirmed.
func aclDoHold(e *aclJournalEntry) string {
	h, err := publishPolicyManifestHolds(nil, aclHoldsWith(aclHold{Name: e.User, Change: e.Change, Addrs: e.Addrs}))
	if err != nil {
		return fmt.Sprintf("the policy manifest could not be published: %s", aclReasonText(err.Error()))
	}
	e.HoldSerial = h
	_ = aclJournalSave(e)
	ans, reason := aclSend("acl-hold", e.User, e.Change, e.Addrs, h, true)
	if reason != "" {
		return reason
	}
	if r := aclConfirmHold(ans, h); r != "" {
		return r
	}
	e.Boot = ans.Facts.Boot
	return ""
}

// aclDoWrite is C4: write the ccd (atomic) and publish the manifest, serial n, still with the hold line. wrote says whether
// the file is in place afterwards: a non-empty reason with wrote=true means only the publication failed (the file is saved;
// the entry stays at this step and is retried, it is not an abort). revalidate repeats the checks of the save (recovery:
// other users may have changed since).
func aclDoWrite(e *aclJournalEntry, revalidate bool) (reason string, wrote bool) {
	cur, err := readCcdOldState(e.User)
	if err != nil {
		return fmt.Sprintf("the current settings of %s cannot be read", e.User), false
	}
	if !(cur.Present && cur.Text == e.NewText) {
		if revalidate {
			c := parseCcdText(e.User, e.NewText)
			list, lerr := parseCcdAccessList(e.NewText)
			if lerr != nil {
				return "the stored change is damaged", false
			}
			c.AccessList = &list
			if _, verr := validateCcdAgainst(c, cur); verr != nil {
				return "the change is no longer valid: " + aclReasonText(verr.Error()), false
			}
		}
		if *storageBackend == "kubernetes.secrets" {
			if werr := app.secretUpdateCcd(e.User, []byte(e.NewText)); werr != nil {
				log.Errorf("acl change %s: %v", e.User, werr)
				return "failed to write ccd", false
			}
		} else {
			if merr := os.MkdirAll(*ccdDir, 0755); merr != nil {
				log.Errorf("acl change %s: create ccd dir: %v", e.User, merr)
				return "failed to write ccd", false
			}
			if werr := atomicWriteTemp(filepath.Join(*ccdDir, e.User), []byte(e.NewText), 0644); werr != nil {
				log.Errorf("acl change %s: write ccd: %v", e.User, werr)
				return "failed to write ccd", false
			}
		}
	}
	e.Saved = true
	_ = aclJournalSave(e)
	// a block that went from non-empty to empty is what this very change asked for
	allowDrop := map[string]bool{}
	if e.OldHash != policyBlockHash(nil) && len(policyBlockLines(e.NewText)) == 0 {
		allowDrop[e.User] = true
	}
	n, perr := publishPolicyManifestHolds(allowDrop, nil)
	if perr != nil {
		log.Errorf("acl change %s: publish the policy manifest: %v", e.User, perr)
		return fmt.Sprintf("the policy manifest could not be published: %s", aclReasonText(perr.Error())), true
	}
	e.Serial = n
	return "", true
}

// aclDoSync is C5 (and T5): queue acl-sync with the user and serial n and read the answer. confirmed only per
// aclConfirmSync.
func aclDoSync(e *aclJournalEntry) (confirmed, rehold bool, reason string) {
	ans, why := aclSend("acl-sync", e.User, "", nil, e.Serial, true)
	if why != "" {
		return false, false, why
	}
	if r, rh := aclConfirmSync(ans, e); r != "" {
		return false, rh, r
	}
	return true, false, ""
}

// aclDoRelease is C7 (and T6, and the end of an abort): publish the manifest without the hold line, serial r, then queue
// acl-release with serial r.
func aclDoRelease(e *aclJournalEntry) string {
	r, err := publishPolicyManifestHolds(nil, aclHoldsWithout(e.User, e.Change))
	if err != nil {
		return fmt.Sprintf("the policy manifest could not be published: %s", aclReasonText(err.Error()))
	}
	e.ReleaseSerial = r
	_ = aclJournalSave(e)
	ans, why := aclSend("acl-release", e.User, e.Change, nil, r, true)
	if why != "" {
		return why
	}
	return aclConfirmRelease(ans, r)
}

func aclSetStep(e *aclJournalEntry, step string) {
	e.Step = step
	if err := aclJournalSave(e); err != nil {
		log.Errorf("acl journal of %s: %v", e.User, err)
	}
}

// aclAdvance runs the entry from its recorded step as far as it goes, never later (SPEC.md 3.7, "Recovery"). ccdHeld says
// that the caller holds ccdMutex; aclAdvance then owns it and gives it back before the rebuild is asked for, as it does
// when it takes it itself for the steps that need it (hold and write: another save must not claim the new address
// between the validation and the write). The caller must hold the per-user lock.
func aclAdvance(e *aclJournalEntry, ccdHeld bool) (out aclOutcome) {
	held := ccdHeld
	lock := func() {
		if !held {
			ccdMutex.Lock()
			held = true
		}
	}
	unlock := func() {
		if held {
			ccdMutex.Unlock()
			held = false
		}
	}
	defer unlock()
	fresh := !ccdHeld // a resumed entry: the save's own checks may be out of date
	finish := func(reason string) aclOutcome {
		out.Saved, out.Enforced, out.Aborted = e.Saved, e.Enforced, e.Aborted
		out.Reason = reason
		out.Released = e.Step == aclStepRecord && !e.Aborted
		out.Done = e.Step == aclStepRecord
		if serial, _, _, _ := currentManifestSerial(); serial > 0 {
			out.Serial = serial
		}
		e.Reason = reason
		_ = aclJournalSave(e)
		return out
	}
	for {
		if aclStopBeforeStep != "" && e.Step == aclStopBeforeStep {
			return finish("stopped here, as a crash of the panel would")
		}
		switch e.Step {
		case aclStepHold:
			lock()
			reason := aclDoHold(e)
			if reason == "" {
				if e.Kind == aclKindRetire {
					aclSetStep(e, aclStepRevoke)
				} else {
					aclSetStep(e, aclStepWrite)
				}
				continue
			}
			if e.Saved {
				// the file is already written (the hold has to be made again after a restart of the VPN server): the user stays
				// held and the next sweep tries again; letting it go would release it with nothing confirmed
				return finish(reason)
			}
			e.Aborted = true
			aclSetStep(e, aclStepAbort)
			// the hold line may be in the manifest already: take it out at once; the release is the recovery's
			if _, err := publishPolicyManifestHolds(nil, aclHoldsWithout(e.User, e.Change)); err != nil {
				log.Warnf("acl change %s: abort: %v", e.User, err)
			}
			return finish(reason)

		case aclStepWrite:
			lock()
			reason, wrote := aclDoWrite(e, fresh)
			if reason != "" && !wrote {
				e.Aborted = true
				aclSetStep(e, aclStepAbort)
				if _, err := publishPolicyManifestHolds(nil, aclHoldsWithout(e.User, e.Change)); err != nil {
					log.Warnf("acl change %s: abort: %v", e.User, err)
				}
				return finish(reason)
			}
			if reason != "" {
				return finish(reason) // saved, not published: the entry stays at this step
			}
			aclSetStep(e, aclStepSync)
			unlock()
			continue

		case aclStepRevoke:
			// a retirement waits here for the delete call (T2, T3); recovery lets it go after the grace
			if time.Since(e.Updated) > aclRetireGrace {
				e.Aborted = true
				aclSetStep(e, aclStepAbort)
				continue
			}
			return finish("the delete of " + e.User + " is not finished")

		case aclStepRemove:
			// T4: publish the manifest without the name (the name is not a current user any more, or its policy is gone)
			lock()
			if *storageBackend == "kubernetes.secrets" {
				// T3 again: the Secret is retired (the delete call did it), and the file of the retired user is gone, which is
				// what the reconciliation of the directory with the Secrets does (K1); a pass that is not complete removes nothing
				if app.KubeClient == nil {
					return finish("the Kubernetes client is not initialised, the ccd directory cannot be reconciled")
				}
				if rerr := app.updateCcdOnDisk(); rerr != nil {
					return finish(fmt.Sprintf("the ccd directory of %s cannot be reconciled with the secrets: %s", e.User, aclReasonText(rerr.Error())))
				}
			} else if usernameIsPathSafe(e.User) {
				// T3 again: the file of a retired user is gone (a missing file is fine)
				if rerr := os.Remove(filepath.Join(*ccdDir, e.User)); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
					return finish(fmt.Sprintf("the ccd file of %s cannot be removed: %s", e.User, aclReasonText(rerr.Error())))
				}
			}
			n, err := publishPolicyManifestHolds(map[string]bool{e.User: true}, nil)
			if err != nil {
				return finish(fmt.Sprintf("the policy manifest could not be published: %s", aclReasonText(err.Error())))
			}
			e.Serial = n
			aclSetStep(e, aclStepSync)
			unlock()
			continue

		case aclStepSync:
			unlock()
			confirmed, rehold, reason := aclDoSync(e)
			if rehold {
				aclSetStep(e, aclStepHold)
				continue
			}
			if !confirmed {
				return finish(reason)
			}
			e.Enforced = true
			aclSetStep(e, aclStepRelease)
			continue

		case aclStepRelease, aclStepAbort:
			unlock()
			if reason := aclDoRelease(e); reason != "" {
				return finish(reason)
			}
			aclSetStep(e, aclStepRecord)
			continue

		case aclStepRecord:
			return finish("")

		default:
			return finish("the journal entry has an unknown step " + e.Step)
		}
	}
}

// currentManifestSerial is the serial of the manifest on disk (0 when there is none or it is not valid).
func currentManifestSerial() (uint64, int, bool, error) {
	m, present, _, err := readManifestFile()
	if err != nil || !present {
		return 0, 0, present, err
	}
	return m.Serial, len(m.Entries), true, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the answer (SPEC.md 3.7 "Answer")

// aclFailureMessage: the two sentences of SPEC.md:618 and :619, character for character, and for a change that was not
// saved at all a plain statement of that.
func aclFailureMessage(e *aclJournalEntry, o aclOutcome) string {
	reason := o.Reason
	if reason == "" {
		reason = "the VPN server has not confirmed"
	}
	if !o.Saved {
		return fmt.Sprintf("Not saved: %s. Nothing was changed.", reason)
	}
	if e.Case == "F" && !o.Enforced {
		return fmt.Sprintf("Saved, but the VPN server did not confirm the change: %s. The old restriction may or may not still apply.", reason)
	}
	if o.Enforced {
		reason = "the rules were read back, but the release is not done (" + reason + ")"
	}
	return fmt.Sprintf("Saved, but enforcement is not confirmed: %s. %s cannot connect, and the affected addresses are closed, until the VPN server confirms. The panel keeps trying.", reason, e.User)
}

// aclAuditDetail is the text of the trail entry of C8: the two facts, the number of entries and the manifest serial. No
// network, and nothing that says a session ended or a user is offline.
func aclAuditDetail(e *aclJournalEntry, o aclOutcome) string {
	saved, enf := "no", "unknown"
	if o.Saved {
		saved = "yes"
	}
	if o.Enforced {
		enf = "confirmed"
	}
	rel := "no"
	if o.Released {
		rel = "yes"
	}
	d := fmt.Sprintf("client-config-dir entry (access list: %d entries); saved: %s; enforcement: %s; released: %s; manifest serial %d", e.ListEntries, saved, enf, rel, o.Serial)
	if e.Kind == aclKindRetire {
		d = fmt.Sprintf("user deleted; rules removed: %s; released: %s; manifest serial %d", enf, rel, o.Serial)
	}
	if o.Aborted {
		d += "; the change was not applied and the hold is taken away"
	}
	if !o.Done && o.Reason != "" {
		d += "; " + firstLine(aclReasonText(o.Reason))
	}
	return d
}

// ---------------------------------------------------------------------------------------------------------------
// recovery

var aclRecoveryKickCh = make(chan struct{}, 1)

// aclRecoveryKick asks the recovery loop to look now (after a call that left an entry open). It never blocks.
func aclRecoveryKick() {
	select {
	case aclRecoveryKickCh <- struct{}{}:
	default:
	}
}

var aclRecoveryOnce sync.Once

// startAclRecovery walks the journal at start and every aclRecoveryInterval (SPEC.md 3.7, "Recovery"). A restart of the
// panel must not leave a user held for ever.
func startAclRecovery() {
	if !aclChangeProtocol {
		return
	}
	aclRecoveryOnce.Do(func() {
		go func() {
			aclRecoverOnce()
			tick := time.NewTicker(aclRecoveryInterval)
			defer tick.Stop()
			for {
				select {
				case <-tick.C:
				case <-aclRecoveryKickCh:
				}
				aclRecoverOnce()
			}
		}()
	})
}

// aclRecoverOnce resumes every open entry at its recorded step. It returns how many entries it finished. An entry whose
// user lock is held belongs to a call in flight and is left alone.
func aclRecoverOnce() (finished int) {
	if !aclChangeProtocol {
		return 0
	}
	if *storageBackend == "kubernetes.secrets" && app.KubeClient != nil {
		// a rotation that stopped (F4) is settled by the sweep, like an open journal entry
		if err := app.kubeRotationRecover(); err != nil {
			log.Errorf("acl recovery: an open rotation could not be settled: %v", err)
		}
	}
	entries, bad, err := aclJournalList()
	if err != nil {
		log.Errorf("acl recovery: the journal cannot be read: %v", err)
		return 0
	}
	for _, name := range bad {
		log.Errorf("acl recovery: the journal entry %s cannot be read; that user stays as it is", name)
	}
	for i := range entries {
		e := entries[i]
		if !aclTryLockUser(e.User) {
			continue
		}
		func() {
			defer aclUnlockUser(e.User)
			o := aclAdvance(&e, false)
			if !o.Done {
				log.Warnf("acl recovery: %s (%s) is at step %s: %s", e.User, e.Kind, e.Step, o.Reason)
				return
			}
			if aclRecordRecovered(&e, o) {
				finished++
			}
		}()
	}
	return finished
}

// aclRecordRecovered is C8 for an entry that was finished by recovery: the trail gets the facts, then the journal entry
// goes. A trail entry that cannot be written leaves the entry, and the next sweep records it.
func aclRecordRecovered(e *aclJournalEntry, o aclOutcome) bool {
	action := auditActUserCcdApply
	if e.Kind == aclKindRetire {
		action = auditActUserDelete
	}
	ok := o.Saved && o.Enforced && o.Released
	if e.Kind == aclKindRetire {
		ok = o.Enforced && o.Released
	}
	if _, err := adminAudit.Record(adminAuditSystemActor, action, e.User, adminAuditLocalSource, auditResultText(ok), "recovered after the answer: "+aclAuditDetail(e, o)); err != nil {
		log.Errorf("acl recovery: the trail entry of %s was NOT recorded: %v", e.User, err)
		return false
	}
	if err := aclJournalRemove(e.User); err != nil {
		log.Errorf("acl recovery: the journal entry of %s cannot be removed: %v", e.User, err)
		return false
	}
	log.Infof("acl recovery: %s (%s) finished: saved %v, enforced %v, released %v", e.User, e.Kind, o.Saved, o.Enforced, o.Released)
	return true
}

func auditResultText(ok bool) string {
	if ok {
		return adminAuditResultOK
	}
	return adminAuditResultFail
}

// ---------------------------------------------------------------------------------------------------------------
// building an entry

func aclNewChangeID() (string, error) { return newBanControlID() }

// aclNewChangeEntry builds the entry of a save (C1): the case, the addresses, both block hashes, the expected class.
func aclNewChangeEntry(old ccdOldState, user, newText string, newList []ccdAccessEntry) (*aclJournalEntry, error) {
	id, err := aclNewChangeID()
	if err != nil {
		return nil, err
	}
	kase, addrs := aclChangeCase(old, newText, newList)
	newBlock := policyBlockLines(newText)
	class, _ := classifyPolicyBlock(newBlock)
	return &aclJournalEntry{
		Kind: aclKindChange, Change: id, User: user, Case: kase, Step: aclStepHold,
		OldHash: policyBlockHash(policyBlockLines(old.Text)), NewHash: policyBlockHash(newBlock),
		Addrs: addrs, Expect: string(class), ListEntries: len(newList), NewText: newText,
	}, nil
}

// ---------------------------------------------------------------------------------------------------------------
// retirement of a deleted user: T1 to T6 (SPEC.md section 5)

// aclRetirePendingError: the user is deleted and held, and the VPN server has not confirmed that its rules are gone.
// HTTP 503 (userOpErrorStatus).
type aclRetirePendingError struct{ msg string }

func (e aclRetirePendingError) Error() string { return e.msg }

// aclRetireNeeded: a delete runs T1 to T6 when the change protocol is on, ccd is on (the manifest is published) and the user
// has a policy block, that is an entry in the manifest and so possibly a record, a hold or a rule on the VPN server. A user
// without one has nothing to retire there. F9: the Kubernetes backend runs the same steps; its T3 is the retirement of the
// Secret and the reconciliation of the ccd directory (K1), see userDelete and aclStepRemove.
func aclRetireNeeded(user string) (old ccdOldState, need bool, err error) {
	if !aclChangeProtocol || !*ccdEnabled || aclJournalDir() == "" {
		return ccdOldState{}, false, nil
	}
	old, err = readCcdOldState(user)
	if err != nil {
		return ccdOldState{}, false, err
	}
	return old, old.Present && len(policyBlockLines(old.Text)) > 0, nil
}

// aclRetireStepWords: which step, for the sentence that refuses a new user of the same name.
func aclRetireStepWords(step string) string {
	switch step {
	case aclStepHold:
		return "the user is being held"
	case aclStepRevoke:
		return "the certificate is being revoked"
	case aclStepRemove:
		return "the policy is being removed"
	case aclStepSync:
		return "waiting for the VPN server to confirm that the rules are gone"
	case aclStepRelease, aclStepRecord:
		return "the hold is being released"
	case aclStepAbort:
		return "the hold is being taken away"
	}
	return step
}

// aclRetireAddressesInUse adds the addresses of every open retirement (other than the user's own call) to the map of
// addresses in use: nobody gets the old address until T6.
func aclRetireAddressesInUse(inUse map[netip.Addr]string, except string) {
	if !aclChangeProtocol {
		return
	}
	entries, _, err := aclJournalList()
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Kind != aclKindRetire || e.User == except {
			continue
		}
		for _, s := range e.Addrs {
			if a, err := netip.ParseAddr(s); err == nil {
				inUse[canonicalAddr(a)] = e.User
			}
		}
	}
}

// aclRetireBegin is T1: the journal entry of kind retire, the hold with every fixed address of the user. The caller holds
// createUserMutex; this takes the per-user lock, which the caller releases with aclUnlockUser. A repeated delete of a user
// whose retirement stopped before the revocation resumes that entry. It returns the entry at the step `revoke`, or a
// message that says why nothing was changed.
func aclRetireBegin(user string, old ccdOldState) (*aclJournalEntry, string) {
	if !aclTryLockUser(user) {
		return nil, aclChangeInProgressMessage(user)
	}
	unlock := true
	defer func() {
		if unlock {
			aclUnlockUser(user)
		}
	}()
	e, found, err := aclJournalRead(user)
	switch {
	case err != nil:
		log.Errorf("retire %s: journal: %v", user, err)
		return nil, fmt.Sprintf("Cannot read the journal of %s", user)
	case found && !(e.Kind == aclKindRetire && (e.Step == aclStepHold || e.Step == aclStepRevoke)):
		return nil, aclChangeInProgressMessage(user)
	case !found:
		id, err := aclNewChangeID()
		if err != nil {
			return nil, "No change id could be made"
		}
		e = aclJournalEntry{
			Kind: aclKindRetire, Change: id, User: user, Step: aclStepHold, Expect: "u",
			OldHash: policyBlockHash(policyBlockLines(old.Text)),
			Addrs:   aclAddrStrings(storedFixedAddrs(old)),
		}
		if err := aclJournalSave(&e); err != nil {
			log.Errorf("retire %s: journal: %v", user, err)
			return nil, "The journal of the delete could not be written"
		}
	}
	e.Step = aclStepHold
	if err := aclJournalSave(&e); err != nil {
		return nil, "The journal of the delete could not be written"
	}
	o := aclAdvance(&e, false)
	if e.Step != aclStepRevoke {
		aclRecoveryKick()
		return nil, fmt.Sprintf("The VPN server did not confirm the hold: %s", o.Reason)
	}
	unlock = false
	return &e, ""
}
