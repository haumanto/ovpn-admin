package main

// The check audit_append, the reader of the record it judges, and the read-only route that feeds the banner of the users view.
//
// The openvpn container proves once a minute that the connection hooks can open their event file for appending and that there
// is room beside it (setup/audit-probe.sh, "openvpn-user audit-probe"); root writes the two answers into the state directory as
// audit-probe.json. This file reads that record and turns it into the one text that the check, the route, the fast alert
// (auditappend_fault.go) and the banner all speak from. The texts are the operator's: they are word for word as the design has
// them, and the longest stays under the cut at selfTestMaxDetail.
//
// A record is a sample: it is true of the moment its test ran. Every text that speaks from it carries its age.

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

const (
	auditProbeFileName = "audit-probe.json"
	auditProbeMaxBytes = 4096
	// the largest base name of the panel's event file that a text shows: a longer one is its first 61 characters and "...", so
	// that the cut at selfTestMaxDetail takes the end of the text (the fix) from no text
	auditFileMaxRunes = 64

	auditBlindUntrusted = "untrusted"
	auditBlindMissing   = "missing"
	auditBlindShort     = "short"
	auditBlindInvalid   = "invalid"
	auditBlindStale     = "stale"

	auditStateOK       = "ok"
	auditStateFailing  = "failing"
	auditStateUnproven = "unproven"
	auditStateBlind    = "blind"
)

var (
	// the words of the record, as the reader accepts them: noanswer is in both lists
	auditAppendWords = strings.Fields("ok eacces eperm erofs eisdir enotdir enospc edquot eloop notreg enxio enoent other noanswer")
	auditSpaceWords  = strings.Fields("ok enospc edquot eacces eperm erofs enoent other noanswer")

	// the strong class: the hook's own open fails in the same way. Only these say that events are not recorded.
	auditStrongAppend = map[string]bool{"eacces": true, "eperm": true, "erofs": true, "eisdir": true, "enotdir": true, "enospc": true, "edquot": true}

	// auditAppendNow is the clock of the route (a test moves it)
	auditAppendNow = time.Now
)

// auditRecord is audit-probe.json: {"version": 1, "time": <unix>, "append": "<word>", "space": "<word>"}.
type auditRecord struct {
	Version int    `json:"version"`
	Time    int64  `json:"time"`
	Append  string `json:"append"`
	Space   string `json:"space"`
}

// auditProbeView is what one read of the record found. blind is "" for a valid record that is fresh. have says that a valid
// record was read, fresh or old; tested, age and the two words are then set.
type auditProbeView struct {
	blind  string
	have   bool
	tested time.Time
	age    time.Duration // 0 for a time ahead of the clock
	append string
	space  string
}

func auditWordIn(list []string, w string) bool {
	for _, x := range list {
		if x == w {
			return true
		}
	}
	return false
}

// readAuditProbe reads audit-probe.json in the state directory by the rule of the design: the state directory must be trusted;
// a missing record, one shorter than 2 bytes (root could not write it and cut it short), one that is not valid, and one 300
// seconds old or more are all blind. A time more than 5 minutes ahead of the clock is not valid.
func readAuditProbe(dir string, now time.Time) auditProbeView {
	if err := rehashStateDirTrusted(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return auditProbeView{blind: auditBlindMissing}
		}
		return auditProbeView{blind: auditBlindUntrusted}
	}
	data, found, err := readStrictFile(filepath.Join(dir, auditProbeFileName), auditProbeMaxBytes)
	switch {
	case err == nil && !found:
		return auditProbeView{blind: auditBlindMissing}
	case err != nil:
		return auditProbeView{blind: auditBlindInvalid}
	case len(data) < 2:
		return auditProbeView{blind: auditBlindShort}
	}
	var rec auditRecord
	if decodeStrictJSON(data, &rec) != nil || rec.Version != 1 || rec.Time <= 0 ||
		!auditWordIn(auditAppendWords, rec.Append) || !auditWordIn(auditSpaceWords, rec.Space) {
		return auditProbeView{blind: auditBlindInvalid}
	}
	tested := time.Unix(rec.Time, 0)
	if tested.Sub(now) > rehashStateFutureSlack {
		return auditProbeView{blind: auditBlindInvalid}
	}
	v := auditProbeView{have: true, tested: tested, append: rec.Append, space: rec.Space}
	if age := now.Sub(tested); age > 0 {
		v.age = age
	}
	if now.Sub(tested) >= selfTestSpoolMaxAge {
		v.blind = auditBlindStale
	}
	return v
}

// auditFileLabel is <file> of a text: the base name of the panel's own --audit.path, at most 64 characters.
func auditFileLabel() string {
	name := "audit.tsv"
	if p := *auditPath; p != "" {
		if b := filepath.Base(p); b != "." && b != string(filepath.Separator) {
			name = b
		}
	}
	if r := []rune(name); len(r) > auditFileMaxRunes {
		name = string(r[:auditFileMaxRunes-3]) + "..."
	}
	return name
}

type auditTextRow struct{ reason, fix string }

const (
	auditFixFreeSpace = "free space in the host directory mounted as the audit directory"
	auditFixQuota     = "raise the quota or free space in the host's audit directory"
	auditFixMoveAway  = "move it away on the host; the hooks make the file at the next event"
	auditFixByHand    = "run the write test by hand as the README says ('audit-probe'); it prints the error"
	auditFixRestart   = "restart the openvpn container, which makes the directory"
	auditFixWritable  = "mount the audit directory writable in the openvpn container"
	auditReasonOther  = "an error the write test has no word for"
	auditReasonEperm  = "not permitted, as with an immutable flag"
	auditNoAnswerWhat = "it ran longer than 30 seconds or could not become the hook user"
)

// test 1, the strong class: the hook's own open fails in the same way
var auditAppendStrongRows = map[string]auditTextRow{
	"eacces":  {"permission denied", "restart the openvpn container, which sets owner and mode of the file and its directory"},
	"eperm":   {auditReasonEperm, "on the host, remove the immutable flag from the file or its directory (chattr -i)"},
	"erofs":   {"read-only file system", auditFixWritable},
	"eisdir":  {"it is a directory", "move the directory away on the host; the hooks make the file at the next event"},
	"enotdir": {"a path part is not a directory", "on the host, make the audit directory's path a directory again; a restart before that fails"},
	"enospc":  {"it is absent and cannot be made: no space or no free inode", auditFixFreeSpace},
	"edquot":  {"it is absent and cannot be made: disk quota exceeded", auditFixQuota},
}

// test 1, the weak class: the probe's stricter flags refused the path, or it cannot know what the hook's own mkdir would do, or
// the errno is unknown
var auditAppendWeakRows = map[string]auditTextRow{
	"eloop":  {"it is a symbolic link", "move it away on the host; the hooks make the file at the next event; a restart before that fails"},
	"notreg": {"it is not a regular file", auditFixMoveAway},
	"enxio":  {"it is a FIFO with no reader, or a socket", auditFixMoveAway},
	"enoent": {"its directory does not exist", auditFixRestart},
	"other":  {auditReasonOther, auditFixByHand},
}

// test 2 with test 1 ok: space may be gone
var auditSpaceLoseRows = map[string]auditTextRow{
	"enospc": {"no space left on device, or no free inode", auditFixFreeSpace},
	"edquot": {"disk quota exceeded", auditFixQuota},
	"other":  {auditReasonOther, auditFixByHand},
}

// test 2 with test 1 ok: the hook user cannot write the directory
var auditSpaceDirRows = map[string]auditTextRow{
	"eacces": {"permission denied", "restart the openvpn container, which sets owner and mode of the directory"},
	"eperm":  {auditReasonEperm, "on the host, remove the immutable flag from the audit directory (chattr -i)"},
	"erofs":  {"read-only file system", auditFixWritable},
	"enoent": {"the directory does not exist", auditFixRestart},
}

// auditJudgement is what a view comes to. state is the route's word; class picks the template of the check's text and of the
// alert's messages.
type auditJudgement struct {
	state string // ok, failing, unproven, blind
	class string // ok, strong, weak, spacelose, spacedir, noanswer, blind
	// reason and fix are the route's; row is the <reason> of the check's text for a word of test 1 or test 2, what is the
	// <what> of a blind case and of noanswer
	reason, fix string
	row         string
	what        string
}

// judgeAudit judges a view. Test 1 wins over test 2.
func judgeAudit(v auditProbeView) auditJudgement {
	if v.blind != "" {
		j := auditJudgement{state: auditStateBlind, class: "blind"}
		switch v.blind {
		case auditBlindUntrusted:
			j.what, j.fix = "the state directory cannot be trusted", "make it a real directory owned by the panel's user and closed to group and others"
		case auditBlindMissing:
			j.what, j.fix = "there is no record "+auditProbeFileName, "if the openvpn container is older than this release, upgrade and restart it; give both containers the same state directory (OVPN_STATE_DIR); a first start has no record until its first test"
		case auditBlindShort:
			j.what, j.fix = "the openvpn container could not write the record "+auditProbeFileName, "check that the disk of the state directory is not full (df) and that the openvpn container can write that directory; its log has lines 'audit probe:'"
		case auditBlindStale:
			j.what, j.fix = "the record "+auditProbeFileName+" is "+selfTestAgo(v.age)+" old", "check that the openvpn container runs and is not paused, and that the disk of the state directory is not full (df); its log has lines 'audit probe:'"
		default: // invalid
			j.what, j.fix = "the record "+auditProbeFileName+" is not valid", "it is written again every minute; if this stays, look for lines 'audit probe:' in the log of the openvpn container"
		}
		j.reason = j.what
		return j
	}
	if v.append == "ok" && v.space == "ok" {
		return auditJudgement{state: auditStateOK, class: "ok"}
	}
	if v.append == "noanswer" || (v.append == "ok" && v.space == "noanswer") {
		what := "the write test did not answer " + selfTestAgo(v.age) + " ago: " + auditNoAnswerWhat
		return auditJudgement{state: auditStateUnproven, class: "noanswer", reason: auditNoAnswerWhat, what: what,
			fix: "the log of the openvpn container has the exit status, in a line that starts with 'audit probe:'"}
	}
	if v.append != "ok" {
		if row, ok := auditAppendStrongRows[v.append]; ok {
			return auditJudgement{state: auditStateFailing, class: "strong", reason: row.reason, row: row.reason, fix: row.fix}
		}
		row := auditAppendWeakRows[v.append]
		if row.reason == "" { // a word the reader accepted that has no row: cannot happen, and is still not a PASS
			row = auditAppendWeakRows["other"]
		}
		return auditJudgement{state: auditStateUnproven, class: "weak", reason: row.reason, row: row.reason, fix: row.fix}
	}
	if row, ok := auditSpaceLoseRows[v.space]; ok {
		return auditJudgement{state: auditStateUnproven, class: "spacelose", reason: "writing beside the event file failed: " + row.reason, row: row.reason, fix: row.fix}
	}
	row, ok := auditSpaceDirRows[v.space]
	if !ok {
		row = auditSpaceLoseRows["other"]
		return auditJudgement{state: auditStateUnproven, class: "spacelose", reason: "writing beside the event file failed: " + row.reason, row: row.reason, fix: row.fix}
	}
	return auditJudgement{state: auditStateUnproven, class: "spacedir", reason: "the hook user cannot write the directory: " + row.reason, row: row.reason, fix: row.fix}
}

// auditCheckText is the detail of the check audit_append for a judgement of a view, word for word.
func auditCheckText(v auditProbeView, j auditJudgement, file string) string {
	age := selfTestAgo(v.age)
	switch j.class {
	case "ok":
		return fmt.Sprintf("the connection hooks' event file (%s in the panel) opened for appending as the hook user %s ago: the write test of the openvpn container passed (no byte was written into the file; 4096 bytes were written beside it and removed)", file, age)
	case "strong":
		return fmt.Sprintf("the connection hooks cannot append to their event file (%s in the panel): as the hook user, opening it for appending failed %s ago (%s). While that lasts, VPN logins work but no event is recorded. Fix: %s", file, age, j.row, j.fix)
	case "weak":
		return fmt.Sprintf("cannot prove that the connection hooks record events in their event file (%s in the panel): as the hook user, the write test could not use it %s ago (%s). What the hooks do with it is not proven. Fix: %s", file, age, j.row, j.fix)
	case "spacelose":
		return fmt.Sprintf("the connection hooks may lose events: as the hook user, writing 4096 bytes beside their event file (%s in the panel) failed %s ago (%s). An event that needs new space may not be recorded. Fix: %s", file, age, j.row, j.fix)
	case "spacedir":
		return fmt.Sprintf("the hook user cannot write the directory of the event file (%s in the panel): making a file there failed %s ago (%s). The file opened, but cannot be made again if removed, and free space is not proven. Fix: %s", file, age, j.row, j.fix)
	}
	// blind, and noanswer in a fresh record
	return fmt.Sprintf("cannot prove that connection events are recorded: %s. The write test runs in the openvpn container every minute and root writes its result into the state directory. Fix: %s", j.what, j.fix)
}

// auditProbeStatus is the one read of the record for a run of the self-test: the seam, or the file.
func (s *selfTest) auditProbeStatus() auditProbeView {
	if s.auditProbeFn != nil {
		return s.auditProbeFn(s.now())
	}
	return readAuditProbe(authStateDirFromFlags(), s.now())
}

// checkAuditAppend: PASS for two "ok" in a fresh record, FAIL for everything else. There is no WARN: a proof that cannot be made
// is not a warning. It does not depend on the hash scan or on password authentication.
func (s *selfTest) checkAuditAppend() (string, string) {
	v := s.auditProbeStatus()
	j := judgeAudit(v)
	text := auditCheckText(v, j, auditFileLabel())
	if j.state == auditStateOK {
		return selfTestPass, text
	}
	return selfTestFail, text
}

// ---------------------------------------------------------------------------------------------------------------
// GET api/audit-append

type auditAppendAnswer struct {
	State      string `json:"state"`
	Tested     string `json:"tested,omitempty"`
	AgeSeconds *int64 `json:"ageSeconds,omitempty"`
	Age        string `json:"age,omitempty"`
	Append     string `json:"append,omitempty"`
	Space      string `json:"space,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Fix        string `json:"fix,omitempty"`
}

// auditAppendAnswerFor is the answer of the route for one read of the record. It holds no path, no file name, no user and
// nothing of the alert's episode.
func auditAppendAnswerFor(v auditProbeView) auditAppendAnswer {
	j := judgeAudit(v)
	a := auditAppendAnswer{State: j.state}
	if v.have {
		secs := int64(v.age / time.Second)
		a.Tested, a.AgeSeconds, a.Age = v.tested.UTC().Format(time.RFC3339), &secs, selfTestAgo(v.age)
		a.Append, a.Space = v.append, v.space
	}
	if j.state != auditStateOK {
		a.Reason, a.Fix = j.reason, j.fix
	}
	return a
}

// auditAppendHandler is GET api/audit-append: admin only, GET and HEAD only, read-only. It copies hashCostHandler, in its order
// and in what it leaves out: the gate, then the method rule, then the answer, and no log line per request (the page asks with
// every load of the user list). It runs no check, takes no lock of the self-test, starts no command, and writes no audit record
// and no file. It never answers 500 for a record it cannot read: that is the state "blind".
func (oAdmin *OvpnAdmin) auditAppendHandler(w http.ResponseWriter, r *http.Request) {
	if !auditEndpointGate(w, r) {
		return
	}
	if !auditGetOnly(w, r) {
		return
	}
	certJSON(w, http.StatusOK, auditAppendAnswerFor(readAuditProbe(authStateDirFromFlags(), auditAppendNow())))
}
