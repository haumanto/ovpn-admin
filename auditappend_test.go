package main

// Tests T8 to T11 and T16 of the audit-append design: the reader of audit-probe.json, the check audit_append with every text of
// its table word for word, the check's independence from the hash scan, the report of 15 checks, and the read-only route.
//
// The seam is the check's line and the record: the tests write a real record in a state directory and read it back, as the panel
// does. The expected texts below are written out here, apart from the tables of auditappend.go, so that a typo in one place is
// not copied into the other.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// auditProbeOKFn is the seam of a fixture that runs the whole list of checks and expects a PASS verdict: a fresh record with two
// "ok". A fixture sets it as `auditProbeFn: auditProbeOKFn`.
func auditProbeOKFn(now time.Time) auditProbeView {
	return auditProbeView{have: true, tested: now, append: "ok", space: "ok"}
}

// ---- the record --------------------------------------------------------------------------------------------------------------

func auditJSON(now time.Time, ago time.Duration, a, s string) string {
	return fmt.Sprintf("{\"version\": 1, \"time\": %d, \"append\": %q, \"space\": %q}\n", now.Add(-ago).Unix(), a, s)
}

// auditStateDir is a trusted state directory (a real directory of the test's own user, mode 0700) and the flag that names it.
func auditStateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	setFlag(t, stateDir, d)
	return d
}

func auditPutRecord(t *testing.T, dir, content string) {
	t.Helper()
	stMust(t, os.WriteFile(filepath.Join(dir, "audit-probe.json"), []byte(content), 0o600))
}

func auditCheckAt(now time.Time) (string, string) {
	s := &selfTest{now: func() time.Time { return now }}
	return s.checkAuditAppend()
}

func auditBaseName(t *testing.T, name string) {
	t.Helper()
	setFlag(t, auditPath, "/var/log/openvpn-audit/"+name)
}

// ---- T8: the reader ------------------------------------------------------------------------------------------------------------

func TestAuditT8_TheReaderSaysWhyItIsBlind(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	read := func() auditProbeView { return readAuditProbe(dir, now) }
	if v := read(); v.blind != auditBlindMissing || v.have {
		t.Errorf("no record: %+v", v)
	}
	// 0 bytes and 1 byte: the record cut short, never "not valid"
	for _, c := range []string{"", "{"} {
		auditPutRecord(t, dir, c)
		if v := read(); v.blind != auditBlindShort {
			t.Errorf("%d byte(s): %+v, want the record cut short", len(c), v)
		}
		if _, d := auditCheckAt(now); !strings.Contains(d, "the openvpn container could not write the record audit-probe.json") || strings.Contains(d, "is not valid") {
			t.Errorf("%d byte(s): %q", len(c), d)
		}
	}
	// 2 bytes are a record that is not valid
	auditPutRecord(t, dir, "{}")
	if v := read(); v.blind != auditBlindInvalid {
		t.Errorf("2 bytes: %+v, want invalid", v)
	}
	if _, d := auditCheckAt(now); !strings.Contains(d, "the record audit-probe.json is not valid") {
		t.Errorf("2 bytes: %q", d)
	}
	good := func(over string) string {
		return fmt.Sprintf("{\"version\": 1, \"time\": %d, \"append\": \"ok\", \"space\": \"ok\"%s}\n", now.Unix(), over)
	}
	invalid := map[string]string{
		"not JSON":                        "this is not json\n",
		"two JSON values":                 good("") + good(""),
		"an unknown field":                good(`, "path": "/x"`),
		"version 2":                       fmt.Sprintf("{\"version\": 2, \"time\": %d, \"append\": \"ok\", \"space\": \"ok\"}\n", now.Unix()),
		"version missing":                 fmt.Sprintf("{\"time\": %d, \"append\": \"ok\", \"space\": \"ok\"}\n", now.Unix()),
		"time 0":                          `{"version": 1, "time": 0, "append": "ok", "space": "ok"}` + "\n",
		"a negative time":                 `{"version": 1, "time": -5, "append": "ok", "space": "ok"}` + "\n",
		"a time as a string":              fmt.Sprintf("{\"version\": 1, \"time\": \"%d\", \"append\": \"ok\", \"space\": \"ok\"}\n", now.Unix()),
		"more than 5 min ahead":           fmt.Sprintf("{\"version\": 1, \"time\": %d, \"append\": \"ok\", \"space\": \"ok\"}\n", now.Add(5*time.Minute+time.Second).Unix()),
		"an append word of nowhere":       `{"version": 1, "time": ` + fmt.Sprint(now.Unix()) + `, "append": "maybe", "space": "ok"}` + "\n",
		"a space word of the append list": `{"version": 1, "time": ` + fmt.Sprint(now.Unix()) + `, "append": "ok", "space": "eisdir"}` + "\n",
		"an append word of the space list that is not there": `{"version": 1, "time": ` + fmt.Sprint(now.Unix()) + `, "append": "OK", "space": "ok"}` + "\n",
		"a record of more than 4096 bytes":                   good("") + strings.Repeat(" ", 4096),
	}
	for name, c := range invalid {
		auditPutRecord(t, dir, c)
		if v := read(); v.blind != auditBlindInvalid || v.have {
			t.Errorf("%s: %+v, want invalid", name, v)
		}
	}
	// 5 minutes ahead is fresh, with the age "under a minute"
	auditPutRecord(t, dir, fmt.Sprintf("{\"version\": 1, \"time\": %d, \"append\": \"ok\", \"space\": \"ok\"}\n", now.Add(5*time.Minute).Unix()))
	if v := read(); v.blind != "" || !v.have || v.age != 0 {
		t.Errorf("5 minutes ahead: %+v, want fresh with age 0", v)
	}
	if st, d := auditCheckAt(now); st != selfTestPass || !strings.Contains(d, "opened for appending as the hook user under a minute ago") {
		t.Errorf("5 minutes ahead: %s %q", st, d)
	}
	// noanswer is in both lists for the reader
	auditPutRecord(t, dir, auditJSON(now, 10*time.Second, "noanswer", "noanswer"))
	if v := read(); v.blind != "" || v.append != "noanswer" || v.space != "noanswer" {
		t.Errorf("noanswer: %+v", v)
	}
}

func TestAuditT8_299SecondsIsFreshAnd300IsBlind(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	auditPutRecord(t, dir, auditJSON(now, 299*time.Second, "ok", "ok"))
	if v := readAuditProbe(dir, now); v.blind != "" || !v.have || v.age != 299*time.Second {
		t.Errorf("299 s: %+v", v)
	}
	if st, d := auditCheckAt(now); st != selfTestPass || !strings.Contains(d, "4 min ago") {
		t.Errorf("299 s: %s %q", st, d)
	}
	auditPutRecord(t, dir, auditJSON(now, 300*time.Second, "ok", "ok"))
	v := readAuditProbe(dir, now)
	if v.blind != auditBlindStale || !v.have || v.append != "ok" {
		t.Errorf("300 s: %+v, want a stale record that was read", v)
	}
	want := "cannot prove that connection events are recorded: the record audit-probe.json is 5 min old. The write test runs in the openvpn container every minute and root writes its result into the state directory. Fix: check that the openvpn container runs and is not paused, and that the disk of the state directory is not full (df); its log has lines 'audit probe:'"
	if st, d := auditCheckAt(now); st != selfTestFail || d != want {
		t.Errorf("300 s: %s %q\nwant %q", st, d, want)
	}
	// a record of an hour: the house wording of the age goes on
	auditPutRecord(t, dir, auditJSON(now, 61*time.Minute, "ok", "ok"))
	if _, d := auditCheckAt(now); !strings.Contains(d, "is 1 h old.") {
		t.Errorf("an hour: %q", d)
	}
}

func TestAuditT8_AFifoALinkAndADirectoryInPlaceOfTheRecordAreNotValidAndDoNotHoldTheReader(t *testing.T) {
	now := stNow
	for _, kind := range []string{"fifo", "link", "directory", "a file that cannot be read"} {
		t.Run(kind, func(t *testing.T) {
			dir := auditStateDir(t)
			p := filepath.Join(dir, "audit-probe.json")
			switch kind {
			case "fifo":
				stMust(t, syscall.Mkfifo(p, 0o600))
			case "link":
				target := filepath.Join(t.TempDir(), "t")
				stMust(t, os.WriteFile(target, []byte(auditJSON(now, 0, "ok", "ok")), 0o600))
				stMust(t, os.Symlink(target, p))
			case "directory":
				stMust(t, os.Mkdir(p, 0o700))
			case "a file that cannot be read":
				if os.Geteuid() == 0 {
					t.Skip("root reads everything")
				}
				stMust(t, os.WriteFile(p, []byte(auditJSON(now, 0, "ok", "ok")), 0o000))
			}
			done := make(chan auditProbeView, 1)
			go func() { done <- readAuditProbe(dir, now) }()
			select {
			case v := <-done:
				if v.blind != auditBlindInvalid {
					t.Errorf("%+v, want invalid", v)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the reader waited")
			}
		})
	}
}

func TestAuditT8_AnUntrustedStateDirectoryIsBlindAndNothingIsRead(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	auditPutRecord(t, dir, auditJSON(now, 0, "ok", "ok"))
	stMust(t, os.Chmod(dir, 0o770))
	v := readAuditProbe(dir, now)
	if v.blind != auditBlindUntrusted || v.have {
		t.Errorf("a directory writable by the group: %+v", v)
	}
	want := "cannot prove that connection events are recorded: the state directory cannot be trusted. The write test runs in the openvpn container every minute and root writes its result into the state directory. Fix: make it a real directory owned by the panel's user and closed to group and others"
	if st, d := auditCheckAt(now); st != selfTestFail || d != want {
		t.Errorf("%s %q", st, d)
	}
	// a link in place of the directory
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "state")
	stMust(t, os.Symlink(real, link))
	if v := readAuditProbe(link, now); v.blind != auditBlindUntrusted {
		t.Errorf("a link: %+v", v)
	}
	// a directory that does not exist is a record that is not there (a panel with no shared state directory)
	if v := readAuditProbe(filepath.Join(real, "nowhere"), now); v.blind != auditBlindMissing {
		t.Errorf("no directory: %+v", v)
	}
}

// ---- T9: the check, every row, word for word -------------------------------------------------------------------------------------------

func wantPass(file, age string) string {
	return "the connection hooks' event file (" + file + " in the panel) opened for appending as the hook user " + age + " ago: the write test of the openvpn container passed (no byte was written into the file; 4096 bytes were written beside it and removed)"
}
func wantStrong(file, age, reason, fix string) string {
	return "the connection hooks cannot append to their event file (" + file + " in the panel): as the hook user, opening it for appending failed " + age + " ago (" + reason + "). While that lasts, VPN logins work but no event is recorded. Fix: " + fix
}
func wantWeak(file, age, reason, fix string) string {
	return "cannot prove that the connection hooks record events in their event file (" + file + " in the panel): as the hook user, the write test could not use it " + age + " ago (" + reason + "). What the hooks do with it is not proven. Fix: " + fix
}
func wantLose(file, age, reason, fix string) string {
	return "the connection hooks may lose events: as the hook user, writing 4096 bytes beside their event file (" + file + " in the panel) failed " + age + " ago (" + reason + "). An event that needs new space may not be recorded. Fix: " + fix
}
func wantDir(file, age, reason, fix string) string {
	return "the hook user cannot write the directory of the event file (" + file + " in the panel): making a file there failed " + age + " ago (" + reason + "). The file opened, but cannot be made again if removed, and free space is not proven. Fix: " + fix
}
func wantBlind(what, fix string) string {
	return "cannot prove that connection events are recorded: " + what + ". The write test runs in the openvpn container every minute and root writes its result into the state directory. Fix: " + fix
}

type auditRowCase struct {
	append, space string
	want          func(file, age string) string
}

func auditRowCases() []auditRowCase {
	var out []auditRowCase
	strong := [][3]string{
		{"eacces", "permission denied", "restart the openvpn container, which sets owner and mode of the file and its directory"},
		{"eperm", "not permitted, as with an immutable flag", "on the host, remove the immutable flag from the file or its directory (chattr -i)"},
		{"erofs", "read-only file system", "mount the audit directory writable in the openvpn container"},
		{"eisdir", "it is a directory", "move the directory out of the audit directory, which has reserved names; the next event makes the file"},
		{"enotdir", "a path part is not a directory", "on the host, make the audit directory's path a directory again; a restart before that fails"},
		{"enospc", "it is absent and cannot be made: no space or no free inode", "free space in the host directory mounted as the audit directory"},
		{"edquot", "it is absent and cannot be made: disk quota exceeded", "raise the quota or free space in the host's audit directory"},
	}
	for _, r := range strong {
		r := r
		out = append(out, auditRowCase{r[0], "ok", func(f, a string) string { return wantStrong(f, a, r[1], r[2]) }})
	}
	weak := [][3]string{
		{"eloop", "it is a symbolic link", "move it out of the audit directory: it has reserved names; a restart fails until then; a new file is made"},
		{"notreg", "it is not a regular file", "move it out of the audit directory: it has reserved names; the next event makes a file"},
		{"enxio", "it is a FIFO with no reader, or a socket", "move it out of the audit directory: it has reserved names; the next event makes a file"},
		{"enoent", "its directory does not exist", "restart the openvpn container, which makes the directory"},
		{"other", "an error the write test has no word for", "run the write test by hand as the README says ('audit-probe'); it prints the error"},
	}
	for _, r := range weak {
		r := r
		out = append(out, auditRowCase{r[0], "ok", func(f, a string) string { return wantWeak(f, a, r[1], r[2]) }})
	}
	lose := [][3]string{
		{"enospc", "no space left on device, or no free inode", "free space in the host directory mounted as the audit directory"},
		{"edquot", "disk quota exceeded", "raise the quota or free space in the host's audit directory"},
		{"other", "an error the write test has no word for", "run the write test by hand as the README says ('audit-probe'); it prints the error"},
	}
	for _, r := range lose {
		r := r
		out = append(out, auditRowCase{"ok", r[0], func(f, a string) string { return wantLose(f, a, r[1], r[2]) }})
	}
	dir := [][3]string{
		{"eacces", "permission denied", "restart the openvpn container, which sets owner and mode of the directory"},
		{"eperm", "not permitted, as with an immutable flag", "on the host, remove the immutable flag from the audit directory (chattr -i)"},
		{"erofs", "read-only file system", "mount the audit directory writable in the openvpn container"},
		{"enoent", "the directory does not exist", "restart the openvpn container, which makes the directory"},
	}
	for _, r := range dir {
		r := r
		out = append(out, auditRowCase{"ok", r[0], func(f, a string) string { return wantDir(f, a, r[1], r[2]) }})
	}
	out = append(out,
		auditRowCase{"noanswer", "noanswer", func(f, a string) string {
			return wantBlind("the write test did not answer "+a+" ago: it ran longer than 30 seconds or could not become the hook user", "the log of the openvpn container has the exit status, in a line that starts with 'audit probe:'")
		}},
		auditRowCase{"ok", "ok", func(f, a string) string { return wantPass(f, a) }},
	)
	return out
}

var auditAges = []struct {
	ago  time.Duration
	word string
}{{0, "under a minute"}, {59 * time.Second, "under a minute"}, {60 * time.Second, "1 min"}, {2*time.Minute + 30*time.Second, "2 min"}, {299 * time.Second, "4 min"}}

func TestAuditT9_EveryRowGivesTheStatusAndTheExactTextWithEachAgeWording(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	auditBaseName(t, "audit.tsv")
	for _, c := range auditRowCases() {
		for _, a := range auditAges {
			auditPutRecord(t, dir, auditJSON(now, a.ago, c.append, c.space))
			st, d := auditCheckAt(now)
			wantSt := selfTestFail
			if c.append == "ok" && c.space == "ok" {
				wantSt = selfTestPass
			}
			if st != wantSt || d != c.want("audit.tsv", a.word) {
				t.Errorf("append=%s space=%s age %v:\n got %s %q\nwant %s %q", c.append, c.space, a.ago, st, d, wantSt, c.want("audit.tsv", a.word))
			}
		}
	}
}

func TestAuditT9_TestOneWinsOverTestTwo(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	auditBaseName(t, "audit.tsv")
	auditPutRecord(t, dir, auditJSON(now, 0, "eacces", "enospc"))
	if _, d := auditCheckAt(now); d != wantStrong("audit.tsv", "under a minute", "permission denied", "restart the openvpn container, which sets owner and mode of the file and its directory") {
		t.Errorf("%q", d)
	}
	auditPutRecord(t, dir, auditJSON(now, 0, "eloop", "enospc"))
	if _, d := auditCheckAt(now); !strings.HasPrefix(d, "cannot prove that the connection hooks record events") {
		t.Errorf("%q", d)
	}
}

func TestAuditT9_ABlindRecordHasItsOwnTextForEachCase(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	auditBaseName(t, "audit.tsv")
	cases := []struct {
		name, content string
		want          string
	}{
		{"no record", "", wantBlind("there is no record audit-probe.json", "if the openvpn container is older than this release, upgrade and restart it; give both containers the same state directory (OVPN_STATE_DIR); a first start has no record until its first test")},
		{"a record that is not valid", "{}", wantBlind("the record audit-probe.json is not valid", "it is written again every minute; if this stays, look for lines 'audit probe:' in the log of the openvpn container")},
		{"a record cut short", "{", wantBlind("the openvpn container could not write the record audit-probe.json", "check that the disk of the state directory is not full (df) and that the openvpn container can write that directory; its log has lines 'audit probe:'")},
		{"a record 300 seconds old", auditJSON(now, 300*time.Second, "ok", "ok"), wantBlind("the record audit-probe.json is 5 min old", "check that the openvpn container runs and is not paused, and that the disk of the state directory is not full (df); its log has lines 'audit probe:'")},
	}
	for _, c := range cases {
		_ = os.Remove(filepath.Join(dir, "audit-probe.json"))
		if c.name != "no record" {
			auditPutRecord(t, dir, c.content)
		}
		if st, d := auditCheckAt(now); st != selfTestFail || d != c.want {
			t.Errorf("%s:\n got %s %q\nwant %q", c.name, st, d, c.want)
		}
	}
}

func TestAuditT9_AWordOfTheWeakClassNeverSaysEventsAreNotRecordedOrNamesLogins(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	auditBaseName(t, "audit.tsv")
	for _, w := range []string{"eloop", "notreg", "enxio", "enoent", "other"} {
		auditPutRecord(t, dir, auditJSON(now, 0, w, "ok"))
		_, d := auditCheckAt(now)
		for _, bad := range []string{"not recorded", "logins", "lose events", "no event is recorded"} {
			if strings.Contains(d, bad) {
				t.Errorf("%s: %q holds %q", w, d, bad)
			}
		}
	}
	// the strong class, and only it, says that no event is recorded
	for _, w := range []string{"eacces", "eperm", "erofs", "eisdir", "enotdir", "enospc", "edquot"} {
		auditPutRecord(t, dir, auditJSON(now, 0, w, "ok"))
		if _, d := auditCheckAt(now); !strings.Contains(d, "no event is recorded") {
			t.Errorf("%s: %q", w, d)
		}
	}
}

func TestAuditT9_NoTextIsLongerThan400CharactersAndEveryTextEndsWithItsWholeFix(t *testing.T) {
	now := stNow
	f := newStFixture(t)
	dir := f.state
	longest := 0
	for _, name := range []string{"audit.tsv", strings.Repeat("n", 64), strings.Repeat("n", 65), strings.Repeat("é", 255), strings.Repeat("x", 255) + ".tsv"} {
		auditBaseName(t, name)
		for _, c := range auditRowCases() {
			for _, ago := range []time.Duration{0, 4*time.Minute + 59*time.Second} {
				auditPutRecord(t, dir, auditJSON(now, ago, c.append, c.space))
				// the raw text, and the detail as the report has it (after the cut at 400)
				_, raw := auditCheckAt(now)
				if n := utf8.RuneCountInString(raw); n > 400 {
					t.Errorf("file %d characters, append=%s space=%s: %d characters", utf8.RuneCountInString(name), c.append, c.space, n)
				} else if n > longest && utf8.RuneCountInString(name) >= 64 {
					longest = n
				}
				st := f.st()
				st.auditProbeFn = nil // the record file
				got := st.Run().get(t, "audit_append").Detail
				if got != raw {
					t.Errorf("the report cut or changed the text (append=%s space=%s):\n got %q\nwant %q", c.append, c.space, got, raw)
				}
				// the file name in the text is at most 64 characters, the cut is its first 61 and "..."
				label := name
				if r := []rune(name); len(r) > 64 {
					label = string(r[:61]) + "..."
				}
				if c.append != "noanswer" && !(c.append == "ok" && c.space == "ok") {
					if want := c.want(label, "under a minute"); ago == 0 && raw != want {
						t.Errorf("long name, append=%s space=%s:\n got %q\nwant %q", c.append, c.space, raw, want)
					}
				}
			}
		}
	}
	t.Logf("the longest text, with a file name of 64 characters or more: %d characters (the cut is at 400)", longest)
	if longest < 1 {
		t.Errorf("no text was measured")
	}
}

func TestAuditT9_TheTextNeverHoldsAPathBeyondTheBaseName(t *testing.T) {
	now := stNow
	dir := auditStateDir(t)
	setFlag(t, auditPath, "/very/private/place/audit.tsv")
	for _, c := range auditRowCases() {
		auditPutRecord(t, dir, auditJSON(now, 0, c.append, c.space))
		_, d := auditCheckAt(now)
		for _, bad := range []string{"/very", "private", "place/", dir, "/etc/openvpn", "/var/lib"} {
			if strings.Contains(d, bad) {
				t.Errorf("append=%s space=%s: %q holds %q", c.append, c.space, d, bad)
			}
		}
		if !strings.Contains(d, "audit.tsv in the panel") && c.append != "noanswer" && c.append != "" {
			t.Errorf("append=%s space=%s: %q does not name the file as the panel's", c.append, c.space, d)
		}
	}
}

// ---- T10: independent of the hash scan -------------------------------------------------------------------------------------------------

func TestAuditT10_TheLineIsTheSameWhateverTheHashScanDoes(t *testing.T) {
	hc := newHcFix(t)
	dir := hc.state
	auditPutRecord(t, dir, auditJSON(stNow, 20*time.Second, "eperm", "ok"))
	auditBaseName(t, "audit.tsv")
	line := func() selfTestCheck {
		s := hc.st()
		s.auditProbeFn = nil // the record file
		return s.Run().get(t, "audit_append")
	}
	want := line()
	if want.Status != selfTestFail || want.Detail != wantStrong("audit.tsv", "under a minute", "not permitted, as with an immutable flag", "on the host, remove the immutable flag from the file or its directory (chattr -i)") {
		t.Fatalf("%+v", want)
	}
	// every account at cost 12
	hc.rows("alice", hcHash(12, 0), "bob", hcHash(12, 1))
	if got := line(); got != want {
		t.Errorf("every account at cost 12: %+v", got)
	}
	// accounts below the cost, with the probe and the witness of the hash check failing
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	hc.probe = probeView{state: probeFail, spoolFail: true, reportFail: true}
	if got := line(); got != want {
		t.Errorf("accounts below cost 12 with a failing probe: %+v", got)
	}
	// password authentication off
	setFlag(t, authByPassword, false)
	if got := line(); got != want {
		t.Errorf("password authentication off: %+v", got)
	}
	// the hash scan failing: the database cannot be read
	setFlag(t, authByPassword, true)
	setFlag(t, authDatabase, filepath.Join(hc.root, "no-such-users.db"))
	hc.tools.hashOut = ""
	if got := line(); got != want {
		t.Errorf("the hash scan failing: %+v", got)
	}
	// and a PASS stays a PASS in the same conditions
	auditPutRecord(t, dir, auditJSON(stNow, 20*time.Second, "ok", "ok"))
	if got := line(); got.Status != selfTestPass || got.Detail != wantPass("audit.tsv", "under a minute") {
		t.Errorf("a passing record: %+v", got)
	}
}

// ---- T11: the report ---------------------------------------------------------------------------------------------------------------------

func TestAuditT11_TheReportHas16ChecksTheFifteenOlderOnesInTheirOrder(t *testing.T) {
	f := newStFixture(t)
	r := f.report()
	var names []string
	for _, c := range r.Checks {
		names = append(names, c.Name)
	}
	// v0.5.0 appends handshake_wrap after hash_cost: the 15 older names keep their order
	const older = "admin_fence,ban_jail,crl_age,cert_expiry,key_modes,credentials,control_channel,audit_chain,audit_append,sync,versions,pki_readable,rehash_spool,rehash_drain,hash_cost"
	want := older + ",handshake_wrap"
	if strings.Join(names, ",") != want || len(names) != 16 {
		t.Errorf("checks and their order: %v", names)
	}
	if strings.Join(allChecks, ",") != want {
		t.Errorf("allChecks: %v", allChecks)
	}
}

// audit_chain and hash_cost give the same status and text as before: the new check is one more entry of the list and nothing in
// the others reads it. The same fixtures are run with the list as it was (without audit_append).
func TestAuditT11_AuditChainAndHashCostAreTheSameWithAndWithoutTheNewCheck(t *testing.T) {
	withOut := func(t *testing.T, run func() selfTestReport) map[string]selfTestCheck {
		t.Helper()
		full := map[string]selfTestCheck{}
		for _, c := range run().Checks {
			full[c.Name] = c
		}
		old := selfTestRegistry
		selfTestRegistry = func() []selfTestEntry {
			var keep []selfTestEntry
			for _, e := range old() {
				if e.name != "audit_append" {
					keep = append(keep, e)
				}
			}
			return keep
		}
		defer func() { selfTestRegistry = old }()
		got := map[string]selfTestCheck{}
		for _, c := range run().Checks {
			got[c.Name] = c
		}
		if _, ok := got["audit_append"]; ok || len(got) != 15 || len(full) != 16 {
			t.Fatalf("the list without the new check has %d entries, with it %d", len(got), len(full))
		}
		for name, c := range got {
			if full[name] != c {
				t.Errorf("%s differs:\n with    %+v\n without %+v", name, full[name], c)
			}
		}
		return got
	}
	// a healthy box
	f := newStFixture(t)
	got := withOut(t, f.report)
	if got["audit_chain"].Status != selfTestPass || got["hash_cost"].Status != selfTestPass {
		t.Errorf("healthy: %+v %+v", got["audit_chain"], got["hash_cost"])
	}
	// a tampered trail, and accounts below cost 12 with a failing probe
	hc := newHcFix(t)
	raw, err := os.ReadFile(hc.trail)
	stMust(t, err)
	stMust(t, os.WriteFile(hc.trail, bytes.Replace(raw, []byte("user.create"), []byte("user.delete"), 1), 0o600))
	hc.rows("alice", hcHash(4, 0))
	hc.probe = probeView{state: probeFail, spoolFail: true}
	got = withOut(t, hc.report_)
	if got["audit_chain"].Status != selfTestFail {
		t.Errorf("a tampered trail: %+v", got["audit_chain"])
	}
	if got["hash_cost"].Status != selfTestFail {
		t.Errorf("accounts below cost 12 with a failing probe: %+v", got["hash_cost"])
	}
}

// ---- T16: the route ------------------------------------------------------------------------------------------------------------------------

func auditAppendCall(t *testing.T, method string, creds bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/api/audit-append", nil)
	if creds {
		req.SetBasicAuth(honestAdminUser, honestAdminPass)
	}
	rec := httptest.NewRecorder()
	certTestAdmin().auditAppendHandler(rec, req)
	return rec
}

func auditAppendMoveClock(t *testing.T, now time.Time) {
	t.Helper()
	old := auditAppendNow
	auditAppendNow = func() time.Time { return now }
	t.Cleanup(func() { auditAppendNow = old })
}

func auditAnswerOf(t *testing.T) map[string]any {
	t.Helper()
	rec := auditAppendCall(t, http.MethodGet, true)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type %q", ct)
	}
	var m map[string]any
	stMust(t, json.Unmarshal(rec.Body.Bytes(), &m))
	return m
}

func TestAuditT16_EveryStateWithItsExactFields(t *testing.T) {
	asAdmin(t)
	now := stNow
	auditAppendMoveClock(t, now)
	dir := auditStateDir(t)
	tested := now.Add(-42 * time.Second).UTC().Format(time.RFC3339)
	cases := []struct {
		name    string
		content string
		want    map[string]any
	}{
		{"ok", auditJSON(now, 42*time.Second, "ok", "ok"), map[string]any{"state": "ok", "tested": tested, "ageSeconds": 42.0, "age": "under a minute", "append": "ok", "space": "ok"}},
		{"failing", auditJSON(now, 42*time.Second, "eperm", "ok"), map[string]any{"state": "failing", "tested": tested, "ageSeconds": 42.0, "age": "under a minute", "append": "eperm", "space": "ok",
			"reason": "not permitted, as with an immutable flag", "fix": "on the host, remove the immutable flag from the file or its directory (chattr -i)"}},
		{"unproven, a word of the weak class", auditJSON(now, 42*time.Second, "enxio", "ok"), map[string]any{"state": "unproven", "tested": tested, "ageSeconds": 42.0, "age": "under a minute", "append": "enxio", "space": "ok",
			"reason": "it is a FIFO with no reader, or a socket", "fix": "move it out of the audit directory: it has reserved names; the next event makes a file"}},
		{"unproven, space gone", auditJSON(now, 42*time.Second, "ok", "enospc"), map[string]any{"state": "unproven", "tested": tested, "ageSeconds": 42.0, "age": "under a minute", "append": "ok", "space": "enospc",
			"reason": "writing beside the event file failed: no space left on device, or no free inode", "fix": "free space in the host directory mounted as the audit directory"}},
		{"unproven, the directory", auditJSON(now, 42*time.Second, "ok", "erofs"), map[string]any{"state": "unproven", "tested": tested, "ageSeconds": 42.0, "age": "under a minute", "append": "ok", "space": "erofs",
			"reason": "the hook user cannot write the directory: read-only file system", "fix": "mount the audit directory writable in the openvpn container"}},
		{"unproven, noanswer", auditJSON(now, 42*time.Second, "noanswer", "noanswer"), map[string]any{"state": "unproven", "tested": tested, "ageSeconds": 42.0, "age": "under a minute", "append": "noanswer", "space": "noanswer",
			"reason": "it ran longer than 30 seconds or could not become the hook user", "fix": "the log of the openvpn container has the exit status, in a line that starts with 'audit probe:'"}},
		{"blind, no record", "", map[string]any{"state": "blind", "reason": "there is no record audit-probe.json",
			"fix": "if the openvpn container is older than this release, upgrade and restart it; give both containers the same state directory (OVPN_STATE_DIR); a first start has no record until its first test"}},
		{"blind, not valid", "{}", map[string]any{"state": "blind", "reason": "the record audit-probe.json is not valid", "fix": "it is written again every minute; if this stays, look for lines 'audit probe:' in the log of the openvpn container"}},
		{"blind, cut short", "{", map[string]any{"state": "blind", "reason": "the openvpn container could not write the record audit-probe.json",
			"fix": "check that the disk of the state directory is not full (df) and that the openvpn container can write that directory; its log has lines 'audit probe:'"}},
		{"blind, old, the record that was read is named", auditJSON(now, 7*time.Minute, "ok", "ok"), map[string]any{"state": "blind", "tested": now.Add(-7 * time.Minute).UTC().Format(time.RFC3339), "ageSeconds": 420.0, "age": "7 min", "append": "ok", "space": "ok",
			"reason": "the record audit-probe.json is 7 min old", "fix": "check that the openvpn container runs and is not paused, and that the disk of the state directory is not full (df); its log has lines 'audit probe:'"}},
		{"a time ahead of the clock: age 0", fmt.Sprintf("{\"version\": 1, \"time\": %d, \"append\": \"ok\", \"space\": \"ok\"}\n", now.Add(3*time.Minute).Unix()), map[string]any{"state": "ok", "tested": now.Add(3 * time.Minute).UTC().Format(time.RFC3339), "ageSeconds": 0.0, "age": "under a minute", "append": "ok", "space": "ok"}},
	}
	for _, c := range cases {
		_ = os.Remove(filepath.Join(dir, "audit-probe.json"))
		if c.content != "" {
			auditPutRecord(t, dir, c.content)
		}
		got := auditAnswerOf(t)
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s:\n got %v\nwant %v", c.name, got, c.want)
		}
	}
}

func TestAuditT16_TheStatesOfTheRouteAreTheClassesOfTheCheck(t *testing.T) {
	asAdmin(t)
	now := stNow
	auditAppendMoveClock(t, now)
	dir := auditStateDir(t)
	for _, c := range auditRowCases() {
		auditPutRecord(t, dir, auditJSON(now, 0, c.append, c.space))
		got := auditAnswerOf(t)
		want := "unproven"
		switch {
		case c.append == "ok" && c.space == "ok":
			want = "ok"
		case map[string]bool{"eacces": true, "eperm": true, "erofs": true, "eisdir": true, "enotdir": true, "enospc": true, "edquot": true}[c.append]:
			want = "failing"
		}
		if got["state"] != want {
			t.Errorf("append=%s space=%s: state %v, want %s", c.append, c.space, got["state"], want)
		}
		// the reason and the fix are those of the check's text for the same record
		_, text := auditCheckAt(now)
		if want != "ok" {
			if fix, _ := got["fix"].(string); !strings.HasSuffix(text, "Fix: "+fix) {
				t.Errorf("append=%s space=%s: the fix %q is not the end of the check's text %q", c.append, c.space, fix, text)
			}
			reason, _ := got["reason"].(string)
			for _, prefix := range []string{"writing beside the event file failed: ", "the hook user cannot write the directory: "} {
				reason = strings.TrimPrefix(reason, prefix)
			}
			if c.append != "noanswer" && !strings.Contains(text, "("+reason+")") {
				t.Errorf("append=%s space=%s: the reason %q is not in the check's text %q", c.append, c.space, reason, text)
			}
		}
	}
}

func TestAuditT16_GetAndHeadOnlyAndAdminOnly(t *testing.T) {
	asAdmin(t)
	auditAppendMoveClock(t, stNow)
	auditStateDir(t)
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		if rec := auditAppendCall(t, m, true); rec.Code != http.StatusOK {
			t.Errorf("%s: %d", m, rec.Code)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if rec := auditAppendCall(t, m, true); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d", m, rec.Code)
		}
	}
	if rec := auditAppendCall(t, http.MethodGet, false); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "state") {
		t.Errorf("without credentials: %d %s", rec.Code, rec.Body.String())
	}
	// wrong credentials
	req := httptest.NewRequest(http.MethodGet, "/api/audit-append", nil)
	req.SetBasicAuth(honestAdminUser, "wrong-password")
	rec := httptest.NewRecorder()
	certTestAdmin().auditAppendHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("wrong password: %d", rec.Code)
	}
	// no credentials configured: the answer is refused whatever the request carries
	setFlag(t, basicUsername, "")
	setFlag(t, basicPassword, "")
	if rec := auditAppendCall(t, http.MethodGet, true); rec.Code != http.StatusForbidden {
		t.Errorf("no credentials configured: %d", rec.Code)
	}
}

func TestAuditT16_A100RequestsWriteNothingAndDoNotTakeTheRunLock(t *testing.T) {
	asAdmin(t)
	now := stNow
	auditAppendMoveClock(t, now)
	dir := auditStateDir(t)
	auditPutRecord(t, dir, auditJSON(now, 5*time.Second, "eacces", "ok"))
	a := useAdminAudit(t, "")
	recs := len(auditActions(t, a))
	before := auditDirListing(t, dir)
	for i := 0; i < 100; i++ {
		if got := auditAnswerOf(t); got["state"] != "failing" {
			t.Fatalf("state %v", got["state"])
		}
	}
	if n := len(auditActions(t, a)); n != recs {
		t.Errorf("the audit trail grew by %d lines in 100 requests", n-recs)
	}
	after := auditDirListing(t, dir)
	if fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("the state directory changed: %v then %v", before, after)
	}
	// a slow self-test holds the run lock: the request does not wait for it
	selfTestMu.Lock()
	done := make(chan struct{})
	go func() { auditAppendCall(t, http.MethodGet, true); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("the request waited for the run lock")
	}
	selfTestMu.Unlock()
}

func auditDirListing(t *testing.T, dir string) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	stMust(t, err)
	out := map[string]string{}
	for _, e := range ents {
		fi, err := e.Info()
		stMust(t, err)
		out[e.Name()] = fmt.Sprintf("%d %v", fi.Size(), fi.ModTime().UnixNano())
	}
	return out
}

// An answered request writes no log line from the handler, as hashCostHandler writes none. The gate's own warning for a refused
// request stays.
func TestAuditT16_AnAnsweredRequestWritesNoLogLineAndARefusedOneKeepsTheGatesWarning(t *testing.T) {
	asAdmin(t)
	auditAppendMoveClock(t, stNow)
	auditStateDir(t)
	buf := captureLog(t)
	for i := 0; i < 20; i++ {
		auditAppendCall(t, http.MethodGet, true)
		auditAppendCall(t, http.MethodHead, true)
	}
	if got := strings.TrimSpace(buf.String()); got != "" {
		t.Errorf("an answered request wrote %d byte(s) of log:\n%s", len(got), got)
	}
	// the handler it was copied from writes none either, and the one it was not copied from does
	hashCostCall(t, http.MethodGet, true)
	if got := strings.TrimSpace(buf.String()); strings.Contains(got, "/api/audit-append") {
		t.Errorf("log: %s", got)
	}
	auditAppendCall(t, http.MethodGet, false)
	if got := buf.String(); !strings.Contains(got, "admin audit: GET /api/audit-append") || !strings.Contains(got, "refused with 403") {
		t.Errorf("the gate's warning for a refused request is gone: %q", got)
	}
}

func TestAuditT16_TheAnswerHoldsNoPathNoFileNameAndNothingOfTheEpisode(t *testing.T) {
	asAdmin(t)
	now := stNow
	auditAppendMoveClock(t, now)
	dir := auditStateDir(t)
	setFlag(t, auditPath, "/very/private/place/events-of-the-hooks.tsv")
	for _, c := range auditRowCases() {
		auditPutRecord(t, dir, auditJSON(now, 0, c.append, c.space))
		rec := auditAppendCall(t, http.MethodGet, true)
		body := rec.Body.String()
		for _, bad := range []string{"/very", "private", "events-of-the-hooks", dir, "audit.tsv", "since", "episode", "/etc/", "/var/"} {
			if strings.Contains(body, bad) {
				t.Errorf("append=%s space=%s: the answer holds %q: %s", c.append, c.space, bad, body)
			}
		}
		var m map[string]any
		stMust(t, json.Unmarshal(rec.Body.Bytes(), &m))
		for k := range m {
			switch k {
			case "state", "tested", "ageSeconds", "age", "append", "space", "reason", "fix":
			default:
				t.Errorf("an unexpected field %q", k)
			}
		}
	}
}

func TestAuditT16_TheRouteIsRegisteredAfterHashCost(t *testing.T) {
	panel := registerPanelRoutes(http.NewServeMux(), new(OvpnAdmin), "/", http.NotFoundHandler(), "/metrics", http.NotFoundHandler())
	hash, audit := -1, -1
	for i, p := range panel {
		if p == "/api/hash-cost" {
			hash = i
		}
		if p == "/api/audit-append" {
			audit = i
		}
	}
	if audit < 0 || hash < 0 || audit != hash+1 {
		t.Errorf("api/hash-cost at %d, api/audit-append at %d: the route stands right after hash-cost", hash, audit)
	}
}

func TestAuditT13_ARequestSendsNothingAndTheHandlerWritesNoRecord(t *testing.T) {
	f := newAfFix(t)
	f.strong()
	f.look()
	f.advance(10 * time.Minute)
	for i := 0; i < 5; i++ {
		auditAppendCall(t, http.MethodGet, true)
		hashCostCall(t, http.MethodGet, true)
	}
	if len(f.sent()) != 0 {
		t.Errorf("a request sent %q: only the loop of the alert moves the episode", f.sent())
	}
}
