package main

// Tests of the hash check, its severity and its notice (rehash-severity lane B, SPEC T1 to T35). The fixture is stFixture
// (selftest_test.go) with the seams of hash_cost made healthy: the spool and the report directory of the login hook exist as the panel
// wants them, the standing probe passed, the session witness sees and has seen nothing, and the clock is one the test moves.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// hcHash is a hash of the shape of bcrypt at the given cost; variant makes another value of the same cost. The check reads the
// shape and the cost, never the password.
func hcHash(cost, variant int) string {
	body := stHash4[7:]
	return fmt.Sprintf("$2a$%02d$%s%c", cost, body[:len(body)-1], "abcdefghijklmnopqrstuvwxyz"[variant%26])
}

type hcFix struct {
	*stFixture
	now    time.Time
	spool  string
	report string
	probe  probeView
	wit    witnessView
	witFn  func() witnessView // when set, the session witness the check reads (a witness under test)
	opens  int                // report files the check opened
	m      *tgMock
	// hookUID is the user the check takes for the login hook's
	hookUID int
}

// newHcFix: a healthy box (every check passes) whose hash_cost has everything it needs to decide between WARN and FAIL. Nothing is in
// debt yet: the tests put hashes in with rows.
func newHcFix(t *testing.T) *hcFix {
	t.Helper()
	f := newStFixture(t)
	resetHashNoticeState()
	resetHashObservation()
	t.Cleanup(func() {
		resetHashNoticeState()
		resetHashObservation()
		activeRehashWitness.Store(nil)
		activeRehashApplier.Store(nil)
	})
	activeRehashWitness.Store(nil)
	setFlag(t, auditPath, filepath.Join(f.root, "audit", "audit.tsv"))
	setFlag(t, selfTestHashReminderFlag, "7")
	hc := &hcFix{stFixture: f, now: stNow, probe: probeView{state: probeOK}, wit: witnessView{findings: map[string]witnessFinding{}}, hookUID: os.Getuid()}
	hc.spool = rehashSpoolDir()
	hc.report = rehashReportDir()
	for _, d := range []string{hc.spool, hc.report} {
		stMust(t, os.MkdirAll(d, 0o700))
		stMust(t, os.Chmod(d, 0o700))
	}
	hc.m = startTgMock(t)
	useTelegram(t, hc.m)
	hashCostNowSet(t, func() time.Time { return hc.now })
	return hc
}

func hashCostNowSet(t *testing.T, fn func() time.Time) {
	t.Helper()
	old := hashCostNow
	hashCostNow = fn
	t.Cleanup(func() { hashCostNow = old })
}

// st is the self-test of the fixture with the seams of hash_cost set and the clock of the test.
func (hc *hcFix) st() *selfTest {
	s := hc.stFixture.st()
	s.now = func() time.Time { return hc.now }
	s.hookOwnerFn = func() (int, int) { return hc.hookUID, os.Getgid() }
	s.probeFn = func() probeView { return hc.probe }
	s.witnessFn = func() witnessView {
		if hc.witFn != nil {
			return hc.witFn()
		}
		return hc.wit
	}
	s.readReportFile = func(path string, limit int64) ([]byte, bool, error) {
		hc.opens++
		return readStrictFile(path, limit)
	}
	return s
}

func (hc *hcFix) report_() selfTestReport { return hc.st().Run() }

func (hc *hcFix) rows(pairs ...string) {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString(pairs[i] + "|" + pairs[i+1] + "\n")
	}
	hc.tools.hashOut = b.String()
}

// sched registers the self-test of the fixture for the panel's own runs and returns the admin that runs them.
func (hc *hcFix) sched() *OvpnAdmin {
	useSelfTest(hc.t, hc.st())
	return certTestAdmin()
}

func (hc *hcFix) advance(d time.Duration) { hc.now = hc.now.Add(d) }

func (hc *hcFix) texts() []string { return hc.m.texts() }

func (hc *hcFix) noticePath() string { return filepath.Join(hc.state, hashNoticeFileName) }

func (hc *hcFix) notice() (hashNoticeRecord, bool) {
	hc.t.Helper()
	data, err := os.ReadFile(hc.noticePath())
	if err != nil {
		return hashNoticeRecord{}, false
	}
	var rec hashNoticeRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		hc.t.Fatalf("the notice file is not JSON: %v: %s", err, data)
	}
	return rec, true
}

func hcLogHook(t *testing.T) *logtest.Hook {
	t.Helper()
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	return hook
}

func hcLines(hook *logtest.Hook, level log.Level, contains string) int {
	n := 0
	for _, e := range hook.AllEntries() {
		if e.Level == level && strings.Contains(e.Message, contains) {
			n++
		}
	}
	return n
}

func hcDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	ents, err := os.ReadDir(dir)
	stMust(t, err)
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		out[e.Name()] = string(b)
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------
// severity: T1 to T5

func TestHashCostT1_ValidOldHashesAreWarnAndTheVerdictPasses(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", stHash12, "carol", hcHash(4, 1))
	r := hc.report_()
	c := expectStatus(t, r, "hash_cost", selfTestWarn, "2 of 3 accounts hold a password hash below bcrypt cost 12: alice (cost 4), carol (cost 4)",
		"A hash is raised after that user's next successful password login", "if rehash_spool or rehash_drain fail, fix that first")
	if strings.Contains(c.Detail, "at the next login") {
		t.Fatalf("the old clause is still there: %s", c.Detail)
	}
	if r.Verdict != selfTestPass || selfTestExitCode(r) != 0 {
		t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
	}
	if pass, warn, fail := r.counts(); pass != 14 || warn != 1 || fail != 0 {
		t.Fatalf("counts %d/%d/%d", pass, warn, fail)
	}
}

func TestHashCostT2_CostTwelveAndNoAccountsPass(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", stHash12, "bob", stHash12)
	expectStatus(t, hc.report_(), "hash_cost", selfTestPass, "all 2 accounts with a password hold a hash of bcrypt cost 12 or more")
	hc.rows()
	expectStatus(t, hc.report_(), "hash_cost", selfTestPass, "all 0 accounts with a password hold a hash of bcrypt cost 12 or more")
}

func TestHashCostT3_TheSixFailuresStayFailWithTheirTexts(t *testing.T) {
	cases := []struct {
		name  string
		setup func(hc *hcFix)
		want  string
	}{
		{"database absent with password auth on", func(hc *hcFix) { stMust(t, os.Remove(filepath.Join(hc.pki, "users.db"))) }, "cannot check: users.db does not exist but password authentication is on"},
		{"cannot be opened", func(hc *hcFix) {
			stMust(t, os.Remove(filepath.Join(hc.pki, "users.db")))
			stMust(t, os.WriteFile(filepath.Join(hc.pki, "users.db"), []byte("x"), 0o600))
			setFlag(t, authDatabase, filepath.Join(hc.pki, "users.db", "below"))
		}, "cannot check: users.db cannot be opened"},
		{"not an SQLite file", func(hc *hcFix) {
			stMust(t, os.WriteFile(filepath.Join(hc.pki, "users.db"), []byte("not a database, long enough to hold a header"), 0o640))
		}, "cannot check: users.db is not an SQLite database"},
		{"sqlite3 missing", func(hc *hcFix) { hc.tools.missing["sqlite3"] = true }, "cannot check: the sqlite3 command is not installed, so the password hashes cannot be read"},
		{"does not open read-only", func(hc *hcFix) {
			hc.tools.sqliteCode, hc.tools.hashOut = 1, "Error: unable to open database file\n"
		}, "cannot check: users.db does not open read-only: Error: unable to open database file"},
		{"a value that does not start as a bcrypt hash", func(hc *hcFix) { hc.rows("alice", stHash12, "mallory", "plain-text-secret") }, "cannot check 1 of 2 accounts: the stored value is not a bcrypt hash: mallory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hc := newHcFix(t)
			tc.setup(hc)
			r := hc.report_()
			c := expectStatus(t, r, "hash_cost", selfTestFail)
			if !strings.HasPrefix(c.Detail, tc.want) {
				t.Fatalf("detail %q, want it to start with %q", c.Detail, tc.want)
			}
			if r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
				t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
			}
		})
	}
}

func TestHashCostT4_AnInvalidValueAndALowAccountTogether(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "mallory", "plain-text-secret")
	c := expectStatus(t, hc.report_(), "hash_cost", selfTestFail, "cannot check 1 of 2 accounts: the stored value is not a bcrypt hash: mallory")
	out := selfTestHandlerCallWith(t, hc)
	var ans struct {
		HashCost struct {
			Outcome string
			Below   []struct {
				User string
				Cost int
			}
			Invalid []string
		}
	}
	stMust(t, json.Unmarshal([]byte(out), &ans))
	if ans.HashCost.Outcome != "complete" || len(ans.HashCost.Below) != 1 || ans.HashCost.Below[0].User != "alice" || len(ans.HashCost.Invalid) != 1 || ans.HashCost.Invalid[0] != "mallory" {
		t.Fatalf("the JSON answer: %s", out)
	}
	if strings.Contains(out, "plain-text-secret") || strings.Contains(c.Detail, "plain-text-secret") {
		t.Fatal("the stored value is in an answer")
	}
}

// selfTestHandlerCallWith calls GET /api/selftest with the self-test of the fixture and returns the body.
func selfTestHandlerCallWith(t *testing.T, hc *hcFix) string {
	t.Helper()
	useSelfTest(t, hc.st())
	rec := selfTestHandlerCall(t, "GET", true)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func TestHashCostT5_OldHashesDoNotSoftenTheSpoolOrTheDrain(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", stHash12)
	hc.addSpoolEntry(strings.Repeat("a", 64)+".json", 20*time.Second)
	expectStatus(t, hc.report_(), "rehash_spool", selfTestPass, "1 re-hash entries wait")
	hc.addSpoolEntry(strings.Repeat("b", 64)+".json", 20*time.Minute)
	expectStatus(t, hc.report_(), "rehash_spool", selfTestFail, "1 of 2 re-hash entries")
	stMust(t, os.Remove(filepath.Join(hc.spool, strings.Repeat("b", 64)+".json")))
	hc.applier.setLastError("openvpn-user: warning: rehash not applied user=\"alice\": disk I/O error")
	r := hc.report_()
	expectStatus(t, r, "rehash_drain", selfTestFail, "disk I/O error")
	expectStatus(t, r, "hash_cost", selfTestWarn) // the old hashes are still a WARN of their own; they soften neither of the two
	if r.Verdict != selfTestFail {
		t.Fatal("the failed drain must keep the verdict at FAIL")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the notice: T6 to T21

func TestHashCostT6_FirstWarningIsOneMessageAndTheStateHoldsKeysOnly(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "carol", stHash12)
	admin := hc.sched()
	if rep := admin.selfTestScheduled(); rep.Verdict != selfTestPass {
		t.Fatalf("verdict %s", rep.Verdict)
	}
	texts := hc.texts()
	if len(texts) != 1 {
		t.Fatalf("%d messages: %q", len(texts), texts)
	}
	for _, want := range []string{"ovpn-admin self-test WARNING: 2 of 3 accounts hold a password hash below bcrypt cost 12", "alice (cost 4), bob (cost 4)", hashNoticeAction} {
		if !strings.Contains(texts[0], want) {
			t.Fatalf("M1 lacks %q:\n%s", want, texts[0])
		}
	}
	if strings.Contains(texts[0], "FAILED") {
		t.Fatalf("a FAIL message:\n%s", texts[0])
	}
	fi, err := os.Stat(hc.noticePath())
	stMust(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	data, _ := os.ReadFile(hc.noticePath())
	rec, _ := hc.notice()
	if len(rec.Accounts) != 2 || strings.Contains(string(data), "alice") || strings.Contains(string(data), "bob") {
		t.Fatalf("the notice file: %s", data)
	}
	for k := range rec.Accounts {
		if len(k) != 64 {
			t.Fatalf("key %q", k)
		}
	}
}

func TestHashCostT7_T8_T9_RemindersFollowTheSetting(t *testing.T) {
	run := func(t *testing.T, days string, runs int) []string {
		hc := newHcFix(t)
		setFlag(t, selfTestHashReminderFlag, days)
		hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
		admin := hc.sched()
		for i := 0; i < runs; i++ {
			admin.selfTestScheduled()
			hc.advance(24 * time.Hour)
		}
		return hc.texts()
	}
	t.Run("T7 the next day: nothing", func(t *testing.T) {
		if got := run(t, "7", 2); len(got) != 1 {
			t.Fatalf("%d messages", len(got))
		}
	})
	t.Run("T8 days 2 to 6 are quiet, day 7 reminds once, day 8 is quiet", func(t *testing.T) {
		got := run(t, "7", 7) // days 0 to 6
		if len(got) != 1 {
			t.Fatalf("days 0 to 6: %d messages", len(got))
		}
		got = run(t, "7", 8) // day 7 is the eighth run
		if len(got) != 2 || !strings.Contains(got[1], "self-test reminder: 2 of 2 accounts still hold") || !strings.Contains(got[1], "first reported 2026-12-01 (7 days ago)") || !strings.Contains(got[1], "Next reminder in 7 days") {
			t.Fatalf("day 7: %q", got)
		}
		if got = run(t, "7", 9); len(got) != 2 {
			t.Fatalf("day 8: %d messages", len(got))
		}
	})
	t.Run("T9 interval 0 never reminds, interval 3 reminds on day 3 and day 6", func(t *testing.T) {
		if got := run(t, "0", 31); len(got) != 1 {
			t.Fatalf("interval 0 over 30 days: %d messages", len(got))
		}
		got := run(t, "3", 8)
		if len(got) != 3 || !strings.Contains(got[1], "reminder") || !strings.Contains(got[1], "(3 days ago)") || !strings.Contains(got[2], "reminder") {
			t.Fatalf("interval 3: %q", got)
		}
	})
}

func TestHashCostT10_ABadReminderSettingNeverStopsAnything(t *testing.T) {
	for _, bad := range []string{"-1", "400", "abc", ""} {
		t.Run(fmt.Sprintf("%q", bad), func(t *testing.T) {
			hc := newHcFix(t)
			setFlag(t, selfTestHashReminderFlag, bad)
			hc.rows("alice", hcHash(4, 0))
			hook := hcLogHook(t)
			// the command line: the report by its own exit code, and not a word about the setting
			var sb strings.Builder
			if code := runSelfTestCLI(&sb, hc.st()); code != 0 {
				t.Fatalf("the command line exited %d", code)
			}
			if hcLines(hook, log.WarnLevel, "OVPN_SELFTEST_HASH_REMINDER_DAYS") != 0 {
				t.Fatal("the command line logged about the setting")
			}
			admin := hc.sched()
			admin.selfTestScheduled()
			admin.selfTestScheduled()
			if n := hcLines(hook, log.WarnLevel, "OVPN_SELFTEST_HASH_REMINDER_DAYS"); n != 1 {
				t.Fatalf("%d log lines name the setting, want 1", n)
			}
			for i := 0; i < 7; i++ {
				hc.advance(24 * time.Hour)
				admin.selfTestScheduled()
			}
			if got := hc.texts(); len(got) != 2 || !strings.Contains(got[1], "reminder") || !strings.Contains(got[1], "Next reminder in 7 days") {
				t.Fatalf("reminders after 7 days: %q", got)
			}
		})
	}
	if d, ok := hashReminderDays("365"); d != 365 || !ok {
		t.Fatal("365 is the largest value")
	}
	if d, ok := hashReminderDays(" 0 "); d != 0 || !ok {
		t.Fatal("0 is allowed")
	}
}

func TestHashCostT11_ANewOrChangedAccountIsNewsOnce(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	admin := hc.sched()
	admin.selfTestScheduled()
	hc.advance(24 * time.Hour)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "dave", hcHash(4, 2))
	admin.selfTestScheduled()
	got := hc.texts()
	if len(got) != 2 || !strings.Contains(got[1], "1 new or changed account below bcrypt cost 12, 3 of 3 accounts in total") ||
		!strings.Contains(got[1], "New or changed: dave (cost 4)") || !strings.Contains(got[1], "Reported before: alice (cost 4), bob (cost 4)") {
		t.Fatalf("M2: %q", got)
	}
	hc.advance(24 * time.Hour)
	admin.selfTestScheduled()
	if len(hc.texts()) != 2 {
		t.Fatal("the run after an M2 sends nothing")
	}
	// a cost that changes: 4 to 10
	hc.advance(24 * time.Hour)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(10, 1), "dave", hcHash(4, 2))
	admin.selfTestScheduled()
	got = hc.texts()
	if len(got) != 3 || !strings.Contains(got[2], "New or changed: bob (cost 10)") {
		t.Fatalf("a changed cost: %q", got)
	}
	hc.advance(24 * time.Hour)
	admin.selfTestScheduled()
	if len(hc.texts()) != 3 {
		t.Fatal("the run after the second M2 sends nothing")
	}
	// the next reminder is 7 days after the M2, not after the first warning
	hc.advance(5 * 24 * time.Hour) // 6 days after the M2
	admin.selfTestScheduled()
	if len(hc.texts()) != 3 {
		t.Fatal("a reminder 6 days after the M2")
	}
	hc.advance(24 * time.Hour)
	admin.selfTestScheduled()
	if got = hc.texts(); len(got) != 4 || !strings.Contains(got[3], "reminder") {
		t.Fatalf("the reminder 7 days after the M2: %q", got)
	}
}

func TestHashCostT12_ARaisedAccountIsQuietAndALaterDropIsNews(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	admin := hc.sched()
	admin.selfTestScheduled()
	before, _ := hc.notice()
	hc.advance(24 * time.Hour)
	hc.rows("alice", stHash12, "bob", hcHash(4, 1))
	admin.selfTestScheduled()
	if len(hc.texts()) != 1 {
		t.Fatal("a raised account sends nothing")
	}
	after, _ := hc.notice()
	if len(after.Accounts) != 1 || after.LastMessage != before.LastMessage || after.FirstReported != before.FirstReported {
		t.Fatalf("the state: %+v, was %+v", after, before)
	}
	hc.advance(6 * 24 * time.Hour)
	admin.selfTestScheduled()
	if got := hc.texts(); len(got) != 2 || !strings.Contains(got[1], "1 of 2 accounts still hold") {
		t.Fatalf("the reminder says 1 of: %q", got)
	}
	hc.advance(24 * time.Hour)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	admin.selfTestScheduled()
	if got := hc.texts(); len(got) != 3 || !strings.Contains(got[2], "New or changed: alice (cost 4)") {
		t.Fatalf("alice drops back: %q", got)
	}
}

func TestHashCostT13_TheLastRaisedAccountClosesTheWarningOnce(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	admin := hc.sched()
	admin.selfTestScheduled()
	hc.advance(24 * time.Hour)
	hc.rows("alice", stHash12)
	admin.selfTestScheduled()
	got := hc.texts()
	if len(got) != 2 || !strings.Contains(got[1], "all 1 accounts with a password now hold a hash of bcrypt cost 12 or more") || !strings.Contains(got[1], "about password hashes only") {
		t.Fatalf("M4: %q", got)
	}
	if rec, ok := hc.notice(); !ok || len(rec.Accounts) != 0 || rec.FirstReported != "" || rec.Version != 1 {
		t.Fatalf("the state is not the closed record: %+v", rec)
	}
	hc.advance(24 * time.Hour)
	admin.selfTestScheduled()
	if len(hc.texts()) != 2 {
		t.Fatal("the run after M4 sends nothing")
	}
}

func TestHashCostT14_ARestartWithTheSameAccountsSendsNothing(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	admin := hc.sched()
	admin.selfTestScheduled()
	resetHashNoticeState() // a new process
	hc.advance(24 * time.Hour)
	admin.selfTestScheduled()
	if len(hc.texts()) != 1 {
		t.Fatalf("%d messages after a restart", len(hc.texts()))
	}
}

func TestHashCostT15_AnInvalidStateFileIsMovedAsideAndStartsOver(t *testing.T) {
	key := strings.Repeat("a", 64)
	good := func(extra string) string {
		return `{"version":1,"first_reported":"2026-12-01T00:00:00Z","last_message":"2026-12-01T12:00:00Z","accounts":{"` + key + `":4}` + extra + `}`
	}
	cases := map[string]string{
		"garbage":                "not json",
		"version 2":              strings.Replace(good(""), `"version":1`, `"version":2`, 1),
		"an unknown field":       good(`,"extra":1`),
		"trailing data":          good("") + good(""),
		"a cost of 12":           strings.Replace(good(""), `":4}`, `":12}`, 1),
		"a short key":            strings.Replace(good(""), key, "abc", 1),
		"last_message a year on": strings.Replace(good(""), "2026-12-01T12:00:00Z", "2027-12-01T12:00:00Z", 1),
		"first after last":       strings.Replace(good(""), "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", 1),
		"2 MiB":                  strings.Repeat("x", 2<<20),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			hc := newHcFix(t)
			hc.rows("alice", hcHash(4, 0))
			stMust(t, os.WriteFile(hc.noticePath(), []byte(content), 0o600))
			admin := hc.sched()
			admin.selfTestScheduled()
			asides, _ := filepath.Glob(hc.noticePath() + ".corrupt-*")
			if len(asides) != 1 {
				t.Fatalf("moved aside: %v", asides)
			}
			if got := hc.texts(); len(got) != 1 || !strings.Contains(got[0], "WARNING") {
				t.Fatalf("the first run: %q", got)
			}
			if rec, ok := hc.notice(); !ok || len(rec.Accounts) != 1 {
				t.Fatalf("a new file: %+v %v", rec, ok)
			}
			hc.advance(time.Hour)
			admin.selfTestScheduled()
			if len(hc.texts()) != 1 {
				t.Fatal("the run after that sends nothing")
			}
		})
	}
}

func TestHashCostT16_ARefusedMessageDoesNotAdvanceTheState(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	admin := hc.sched()
	hc.m.setStatus(500)
	admin.selfTestScheduled()
	if _, ok := hc.notice(); ok {
		t.Fatal("a state file after a refused M1")
	}
	hc.m.setStatus(0)
	admin.selfTestScheduled()
	if got := hc.texts(); len(got) != 2 || !strings.Contains(got[1], "WARNING") {
		t.Fatalf("M1 is sent again: %q", got)
	}
	admin.selfTestScheduled()
	if len(hc.texts()) != 2 {
		t.Fatal("quiet after the 200")
	}
	// the same for M4
	hc.rows("alice", stHash12)
	hc.m.setStatus(500)
	admin.selfTestScheduled()
	if rec, _ := hc.notice(); len(rec.Accounts) != 1 {
		t.Fatalf("the state closed before M4 was accepted: %+v", rec)
	}
	hc.m.setStatus(0)
	admin.selfTestScheduled()
	if rec, _ := hc.notice(); len(rec.Accounts) != 0 {
		t.Fatalf("the state is still open: %+v", rec)
	}
	if got := hc.texts(); !strings.Contains(got[len(got)-1], "now hold a hash of bcrypt cost 12") {
		t.Fatalf("%q", got)
	}
}

func TestHashCostT17_WithoutTelegramNothingIsSentOrSaved(t *testing.T) {
	hc := newHcFix(t)
	clearTelegram(t)
	hc.rows("alice", hcHash(4, 0))
	hook := hcLogHook(t)
	admin := hc.sched()
	admin.selfTestScheduled()
	if _, ok := hc.notice(); ok || len(hc.texts()) != 0 {
		t.Fatal("something was sent or saved with Telegram off")
	}
	if hcLines(hook, log.WarnLevel, "hash_cost WARN") != 1 {
		t.Fatal("the WARN line is not in the log")
	}
	useTelegram(t, hc.m)
	admin.selfTestScheduled()
	if got := hc.texts(); len(got) != 1 || !strings.Contains(got[0], "WARNING") {
		t.Fatalf("switched on: %q", got)
	}
	// an open state, Telegram off, a complete clean scan: closed, in the log, no message
	clearTelegram(t)
	hc.rows("alice", stHash12)
	admin.selfTestScheduled()
	if rec, _ := hc.notice(); len(rec.Accounts) != 0 {
		t.Fatalf("not closed: %+v", rec)
	}
	if len(hc.texts()) != 1 || hcLines(hook, log.InfoLevel, "now hold a hash of bcrypt cost 12") != 1 {
		t.Fatalf("the recovery text is not in the log, or a message was sent: %q", hc.texts())
	}
}

func TestHashCostT18_AFailDoesNotCloseAnOpenWarning(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	admin := hc.sched()
	admin.selfTestScheduled()
	before, _ := os.ReadFile(hc.noticePath())
	hc.tools.sqliteCode, hc.tools.hashOut = 1, "Error: unable to open database file\n"
	rep := admin.selfTestScheduled()
	if rep.Verdict != selfTestFail {
		t.Fatal("not a FAIL")
	}
	got := hc.texts()
	if len(got) != 2 || !strings.Contains(got[1], "self-test FAILED") || !strings.Contains(got[1], "hash_cost: cannot check") {
		t.Fatalf("%q", got)
	}
	if after, _ := os.ReadFile(hc.noticePath()); string(after) != string(before) {
		t.Fatal("the state file changed")
	}
}

func TestHashCostT19_AFailAndOldHashesInOneRun(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	hook := hcLogHook(t)
	hc.tools.fence4 = false
	admin := hc.sched()
	admin.selfTestScheduled()
	got := hc.texts()
	if len(got) != 2 || !strings.Contains(got[0], "self-test FAILED: 1 of 15 checks") || strings.Contains(got[0], "below bcrypt cost") || !strings.Contains(got[1], "WARNING: 2 of 2 accounts") {
		t.Fatalf("%q", got)
	}
	if hcLines(hook, log.WarnLevel, "self-test: hash_cost: 2 of 2 accounts below bcrypt cost 12") != 1 {
		t.Fatal("the lifecycle's own warn line is missing or repeated")
	}
	// an open state, a complete clean scan, and a failed fence: the FAIL message and M4, which does not call the self-test a pass
	hc.rows("alice", stHash12, "bob", stHash12)
	admin.selfTestScheduled()
	got = hc.texts()
	if len(got) != 4 || !strings.Contains(got[2], "self-test FAILED") || !strings.Contains(got[3], "now hold a hash of bcrypt cost 12") {
		t.Fatalf("%q", got)
	}
	if strings.Contains(got[3], "passed") || strings.Contains(got[3], "PASS") {
		t.Fatalf("M4 speaks of the self-test as a pass: %s", got[3])
	}
}

func TestHashCostT20_NoOtherWarnSends(t *testing.T) {
	hc := newHcFix(t)
	st := hc.st()
	st.rehashApplier = func() *rehashSpoolApplier { return nil } // the command-line WARN of rehash_drain
	useSelfTest(t, st)
	rep := certTestAdmin().selfTestScheduled()
	expectStatus(t, rep, "rehash_drain", selfTestWarn, "cannot check")
	if len(hc.texts()) != 0 {
		t.Fatalf("a WARN sent: %q", hc.texts())
	}
	if _, ok := hc.notice(); ok {
		t.Fatal("a notice state for another WARN")
	}
}

func TestHashCostT21_TheFailMessageIsByteForByteTheOldOne(t *testing.T) {
	hc := newHcFix(t)
	hc.applier.setLastError("openvpn-user rehash-apply failed: exit status 1")
	rep := hc.report_()
	want := "\u26d4 ovpn-admin self-test FAILED: 1 of 15 checks\nrehash_drain: the re-hash spool drain failed under a minute ago and has not succeeded since: openvpn-user rehash-apply failed: exit status 1. " + selfTestRehashFix
	if got := selfTestMessage(rep); got != want {
		t.Fatalf("%q\nwant\n%q", got, want)
	}
}

func TestHashCostT22_TheMessagesAreBoundedAndNameAtMostTen(t *testing.T) {
	var accts []hashAccount
	for i := 0; i < 5000; i++ {
		accts = append(accts, hashAccount{name: fmt.Sprintf("user%04d", i), cost: 4})
	}
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	now := first.Add(48 * time.Hour)
	names := func(s string) int { return strings.Count(s, "(cost ") }
	for name, msg := range map[string]string{
		"M1": hashMessageM1(5000, accts),
		"M2": hashMessageM2(5000, accts, accts[:8], accts[8:]),
		"M3": hashMessageM3(5000, accts, first, now, 7),
		"M4": hashMessageM4(5000, first),
	} {
		if n := len([]rune(msg)); n > telegramMaxText {
			t.Errorf("%s has %d characters", name, n)
		}
		if names(msg) > 10 {
			t.Errorf("%s names %d accounts", name, names(msg))
		}
	}
	if m := hashMessageM1(5000, accts); !strings.Contains(m, "and 4990 more") {
		t.Errorf("M1: %s", m)
	}
	// M2 with 8 new and 8 old: 8 new and 2 old are named
	m2 := hashMessageM2(16, accts[:16], accts[:8], accts[8:16])
	if !strings.Contains(m2, "New or changed: "+hashNamesCapped(accts[:8], 8)+"\n") || !strings.Contains(m2, "Reported before: "+hashNamesCapped(accts[8:10], 2)+" and 6 more\n") {
		t.Errorf("M2 8+8:\n%s", m2)
	}
	// a name of 500 characters is cut to 32, a name with a line break adds no line
	long := hashAccount{name: strings.Repeat("n", 500), cost: 4}
	ln := hashAccount{name: "bad\nname\r\nx", cost: 4}
	m1 := hashMessageM1(2, []hashAccount{long, ln})
	if strings.Contains(m1, strings.Repeat("n", 33)) || !strings.Contains(m1, strings.Repeat("n", 29)+"... (cost 4)") {
		t.Errorf("a long name: %s", m1)
	}
	if n := len(strings.Split(m1, "\n")); n != 3 || !strings.Contains(m1, "bad?name??x (cost 4)") {
		t.Errorf("a name with a line break gives %d lines: %q", n, m1)
	}
}

func TestHashCostT23_TheCommandLineAndTheEndpointWriteAndSendNothing(t *testing.T) {
	hc := newHcFix(t)
	var pairs []string
	for i := 0; i < 12; i++ {
		pairs = append(pairs, fmt.Sprintf("user%02d", i), hcHash(4, i))
	}
	hc.rows(pairs...)
	before := hcDir(t, hc.state)
	var sb strings.Builder
	if code := runSelfTestCLI(&sb, hc.st()); code != 0 {
		t.Fatalf("exit %d", code)
	}
	body := selfTestHandlerCallWith(t, hc)
	var ans struct {
		HashCost struct {
			Outcome      string
			Accounts     int
			Below        []map[string]any
			RehashFailed []map[string]any
		}
	}
	stMust(t, json.Unmarshal([]byte(body), &ans))
	if ans.HashCost.Outcome != "complete" || len(ans.HashCost.Below) != 12 || ans.HashCost.Accounts != 12 || len(ans.HashCost.RehashFailed) != 0 {
		t.Fatalf("hashCost: %s", body)
	}
	after := hcDir(t, hc.state)
	if len(after) != len(before) {
		t.Fatalf("files in the state directory: %v, were %v", after, before)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	if len(hc.texts()) != 0 {
		t.Fatal("a message was sent")
	}
}

func TestHashCostT24_ASlaveShowsTheWarnAndSendsNothing(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	useSelfTest(t, hc.st())
	slave := &OvpnAdmin{role: "slave"}
	rep := slave.selfTestScheduled()
	expectStatus(t, rep, "hash_cost", selfTestWarn)
	if len(hc.texts()) != 0 {
		t.Fatalf("a slave sent: %q", hc.texts())
	}
	if _, ok := hc.notice(); ok {
		t.Fatal("a slave wrote the notice state")
	}
	if _, err := os.Stat(filepath.Join(hc.state, hashSnapshotFileName)); err != nil {
		t.Fatalf("no snapshot on the slave: %v", err)
	}
}

func TestHashCostT25_AStateDirectoryThatCannotBeTrustedSendsOnceAndWarns(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	stMust(t, os.Chmod(hc.state, 0o775)) // group writable: no state file is read or written
	t.Cleanup(func() { _ = os.Chmod(hc.state, 0o700) })
	hook := hcLogHook(t)
	admin := hc.sched()
	for i := 0; i < 3; i++ {
		hc.advance(time.Hour)
		admin.selfTestScheduled()
	}
	if got := hc.texts(); len(got) != 1 {
		t.Fatalf("%d messages: %q", len(got), got)
	}
	if hcLines(hook, log.WarnLevel, "memory only") < 3 {
		t.Fatal("no warn line at each run")
	}
	for _, e := range hook.AllEntries() {
		if e.Level <= log.ErrorLevel {
			t.Fatalf("an error line: %s", e.Message)
		}
	}
	if _, err := os.Stat(hc.noticePath()); err == nil {
		t.Fatal("a state file was written")
	}
}

func TestHashCostT26_OneAuditRecordPerMessageAttempted(t *testing.T) {
	hc := newHcFix(t)
	a := useAdminAudit(t, "")
	hc.rows("alice", hcHash(4, 0))
	admin := hc.sched()
	hc.m.setStatus(500)
	admin.selfTestScheduled()
	hc.m.setStatus(0)
	admin.selfTestScheduled()
	var n, ok, fail int
	for _, r := range auditActions(t, a) {
		if r.Action != "selftest.notify" {
			continue
		}
		n++
		if r.Target != "hash_cost" || strings.Contains(r.Detail, "alice") {
			t.Fatalf("%+v", r)
		}
		if r.Result == adminAuditResultOK {
			ok++
		} else {
			fail++
		}
	}
	if n != 2 || ok != 1 || fail != 1 || len(hc.texts()) != 2 {
		t.Fatalf("%d records (%d ok, %d fail) for %d messages", n, ok, fail, len(hc.texts()))
	}
}

func TestHashCostT27_OnlyTheWholeShapeOfAHashCounts(t *testing.T) {
	hc := newHcFix(t)
	expectStatus(t, hc.reportWith("alice", stHash4), "hash_cost", selfTestWarn)
	expectStatus(t, hc.reportWith("alice", stHash12), "hash_cost", selfTestPass)
	bad := map[string]string{
		"a cost-4 hash cut to 30":  stHash4[:30],
		"a cost-12 hash cut to 30": stHash12[:30],
		"cost 03":                  "$2a$03$" + stHash4[7:],
		"cost 32":                  "$2a$32$" + stHash4[7:],
		"a character outside":      stHash4[:40] + "!" + stHash4[41:],
	}
	for name, v := range bad {
		t.Run(name, func(t *testing.T) {
			hc := newHcFix(t)
			r := hc.reportWith("alice", v)
			expectStatus(t, r, "hash_cost", selfTestFail, "cannot check 1 of 1 accounts: the stored value is not a bcrypt hash: alice")
			res := r.hash
			if res == nil || len(res.invalid) != 1 || len(res.below) != 0 {
				t.Fatalf("below/invalid: %+v", res)
			}
		})
	}
}

func (hc *hcFix) reportWith(name, value string) selfTestReport {
	hc.rows(name, value)
	return hc.report_()
}

func TestHashCostT28_ACutCostTwelveValueDoesNotCloseTheWarning(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	admin := hc.sched()
	admin.selfTestScheduled()
	before, _ := os.ReadFile(hc.noticePath())
	hc.rows("alice", stHash12[:30])
	rep := admin.selfTestScheduled()
	expectStatus(t, rep, "hash_cost", selfTestFail)
	if len(hc.texts()) != 2 || strings.Contains(hc.texts()[1], "now hold") {
		t.Fatalf("%q", hc.texts())
	}
	if after, _ := os.ReadFile(hc.noticePath()); string(after) != string(before) {
		t.Fatal("the state changed")
	}
}

func TestHashCostT29_AnIncompleteScanIsFailAndNeverClear(t *testing.T) {
	check := func(t *testing.T, hc *hcFix, out string) {
		t.Helper()
		hc.rows("alice", hcHash(4, 0))
		admin := hc.sched()
		admin.selfTestScheduled()
		before, _ := os.ReadFile(hc.noticePath())
		hc.tools.hashOut = out
		rep := admin.selfTestScheduled()
		c := expectStatus(t, rep, "hash_cost", selfTestFail, "the answer of sqlite3 was cut off or is not in the expected form, so the scan is not complete")
		_ = c
		if rep.hash.outcome != hashOutcomeFailed {
			t.Fatalf("outcome %s", rep.hash.outcome)
		}
		if after, _ := os.ReadFile(hc.noticePath()); string(after) != string(before) {
			t.Fatal("the state changed")
		}
		for _, m := range hc.texts() {
			if strings.Contains(m, "now hold") {
				t.Fatal("an M4 after an incomplete scan")
			}
		}
	}
	t.Run("1 MiB of rows", func(t *testing.T) {
		hc := newHcFix(t)
		var b strings.Builder
		for b.Len() < 1<<20 {
			b.WriteString("user|" + stHash12 + "\n")
		}
		check(t, hc, b.String())
	})
	t.Run("a line without the delimiter", func(t *testing.T) {
		hc := newHcFix(t)
		check(t, hc, "alice|"+stHash12+"\ngarbage without a delimiter\n")
	})
	t.Run("a scan that panics", func(t *testing.T) {
		hc := newHcFix(t)
		hc.rows("alice", hcHash(4, 0))
		st := hc.st()
		run := st.run
		st.run = func(ctx_ context.Context, name string, args ...string) (string, int, error) {
			if name == "sqlite3" && strings.Contains(args[len(args)-1], "password") {
				panic("boom")
			}
			return run(ctx_, name, args...)
		}
		rep := st.Run()
		expectStatus(t, rep, "hash_cost", selfTestFail, "internal error")
		if !rep.internal || selfTestExitCode(rep) != 2 || rep.hash == nil || rep.hash.outcome != hashOutcomeFailed {
			t.Fatalf("internal=%v exit=%d hash=%+v", rep.internal, selfTestExitCode(rep), rep.hash)
		}
	})
}

func TestHashCostT30_SkippedIsNotClear(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	admin := hc.sched()
	admin.selfTestScheduled()
	before, _ := os.ReadFile(hc.noticePath())
	setFlag(t, authByPassword, false)
	stMust(t, os.Remove(filepath.Join(hc.pki, "users.db")))
	rep := admin.selfTestScheduled()
	expectStatus(t, rep, "hash_cost", selfTestPass, "no hash to check")
	if rep.hash.outcome != hashOutcomeSkipped {
		t.Fatalf("outcome %s", rep.hash.outcome)
	}
	if after, _ := os.ReadFile(hc.noticePath()); string(after) != string(before) {
		t.Fatal("the state changed")
	}
	for _, m := range hc.texts() {
		if strings.Contains(m, "now hold") {
			t.Fatal("an M4 for a skipped scan")
		}
	}
	if a := hashEndpointAnswerFor(hc.now); a.State != "off" {
		t.Fatalf("the endpoint says %q", a.State)
	}
}

func TestHashCostT31_AGenuineZeroGivesOneRecovery(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	admin := hc.sched()
	admin.selfTestScheduled()
	var pairs []string
	for i := 0; i < 41; i++ {
		pairs = append(pairs, fmt.Sprintf("user%02d", i), stHash12)
	}
	hc.rows(pairs...)
	admin.selfTestScheduled()
	admin.selfTestScheduled()
	got := hc.texts()
	if len(got) != 2 || !strings.Contains(got[1], "all 41 accounts with a password now hold a hash of bcrypt cost 12 or more") {
		t.Fatalf("%q", got)
	}
}

func TestHashCostT32_ASpoolTheHookCannotUseKeepsFail(t *testing.T) {
	cases := map[string]func(hc *hcFix){
		"the directory is missing": func(hc *hcFix) { stMust(t, os.Remove(hc.spool)) },
		"a plain file in its place": func(hc *hcFix) {
			stMust(t, os.Remove(hc.spool))
			stMust(t, os.WriteFile(hc.spool, []byte("x"), 0o600))
		},
		"a symlink": func(hc *hcFix) {
			other := filepath.Join(hc.root, "elsewhere")
			stMust(t, os.Mkdir(other, 0o700))
			stMust(t, os.Remove(hc.spool))
			stMust(t, os.Symlink(other, hc.spool))
		},
		"mode 0755":         func(hc *hcFix) { stMust(t, os.Chmod(hc.spool, 0o755)) },
		"another owner":     func(hc *hcFix) { hc.hookUID = os.Getuid() + 1 },
		"password auth off": func(hc *hcFix) { setFlag(t, authByPassword, false) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			hc := newHcFix(t)
			hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			setup(hc)
			admin := hc.sched()
			rep := admin.selfTestScheduled()
			c := expectStatus(t, rep, "hash_cost", selfTestFail, "Not a warning:")
			if !strings.HasPrefix(c.Detail, "2 of 2 accounts hold a password hash below bcrypt cost 12: alice (cost 4), bob (cost 4). Not a warning:") {
				t.Fatalf("%s", c.Detail)
			}
			if got := hc.texts(); len(got) != 1 || strings.Contains(got[0], "WARNING") || !strings.Contains(got[0], "hash_cost: 2 of 2 accounts hold") {
				t.Fatalf("%q", got)
			}
		})
	}
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	expectStatus(t, hc.report_(), "hash_cost", selfTestWarn)
}

func TestHashCostT33_NoSecretIsInAnyOutput(t *testing.T) {
	hc := newHcFix(t)
	a := useAdminAudit(t, "")
	token := "777888:FILETOKEN_abcdefghij"
	tokenFile := filepath.Join(hc.root, "token")
	stMust(t, os.WriteFile(tokenFile, []byte(token+"\n"), 0o600))
	t.Setenv("OVPN_TELEGRAM_BOT_TOKEN_FILE", tokenFile)
	// the file wins: the mock accepts any token in the path
	setFlag(t, masterSyncToken, "sync-token-ABC123-never")
	secrets := []string{honestAdminPass, "sync-token-ABC123-never", token}
	longSecret := strings.Repeat("x", 40) + honestAdminPass
	hc.rows(honestAdminPass, hcHash(4, 0), "sync-token-ABC123-never", hcHash(4, 1), token, hcHash(4, 2), longSecret, hcHash(4, 3), "carol", hcHash(4, 4))
	hook := hcLogHook(t)
	admin := hc.sched()
	admin.selfTestScheduled()
	body := selfTestHandlerCallWith(t, hc)
	snap, _ := os.ReadFile(filepath.Join(hc.state, hashSnapshotFileName))
	endpoint := hashEndpointJSON(t)
	var all strings.Builder
	all.WriteString(body + string(snap) + endpoint)
	for _, m := range hc.texts() {
		all.WriteString(m)
	}
	for _, e := range hook.AllEntries() {
		all.WriteString(e.Message)
	}
	for _, r := range auditActions(t, a) {
		all.WriteString(r.Detail)
	}
	for _, s := range append(secrets, longSecret) {
		if strings.Contains(all.String(), s) {
			t.Fatalf("the secret %q is in an output", s[:8])
		}
	}
	m := hc.texts()[0]
	if strings.Count(m, hashNameWithheld) != 4 || !strings.Contains(m, "5 of 5 accounts hold") || !strings.Contains(m, "carol (cost 4)") {
		t.Fatalf("M1:\n%s", m)
	}
}

func hashEndpointJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(hashEndpointAnswerFor(hashCostNow()))
	stMust(t, err)
	return string(b)
}

func TestHashCostT34_TwoNamesOneDisplayAreTwoAccounts(t *testing.T) {
	hc := newHcFix(t)
	n1, n2 := strings.Repeat("n", 40)+"1", strings.Repeat("n", 40)+"2"
	hc.rows(n1, hcHash(4, 0), n2, hcHash(4, 1))
	admin := hc.sched()
	admin.selfTestScheduled()
	if got := hc.texts(); len(got) != 1 || !strings.Contains(got[0], "2 of 2 accounts") {
		t.Fatalf("%q", got)
	}
	if rec, _ := hc.notice(); len(rec.Accounts) != 2 {
		t.Fatalf("%d keys", len(rec.Accounts))
	}
	hc.rows(n1, stHash12, n2, hcHash(4, 1))
	admin.selfTestScheduled()
	if rec, _ := hc.notice(); len(rec.Accounts) != 1 || len(hc.texts()) != 1 {
		t.Fatalf("one raised: %d keys, %d messages", len(rec.Accounts), len(hc.texts()))
	}
	hc.rows(n1, stHash12, n2, stHash12)
	admin.selfTestScheduled()
	if got := hc.texts(); len(got) != 2 || !strings.Contains(got[1], "now hold") {
		t.Fatalf("%q", got)
	}
}

func TestHashCostT35_TheLifecycleCannotBlockOrPreemptTheFailMessage(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0))
	hc.tools.fence4 = false // a FAIL in the same run
	stMust(t, syscall.Mkfifo(hc.noticePath(), 0o600))
	admin := hc.sched()
	done := make(chan struct{})
	go func() { admin.selfTestScheduled(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the run blocked on a FIFO in place of the state file")
	}
	got := hc.texts()
	if len(got) != 2 || !strings.Contains(got[0], "self-test FAILED") || !strings.Contains(got[1], "WARNING") {
		t.Fatalf("the FAIL message comes first: %q", got)
	}
	// a lifecycle that panics: the run returns its report and the next run works
	old := hashLifecycleRun
	hashLifecycleRun = func(*OvpnAdmin, time.Time, selfTestReport) { panic("boom") }
	rep := admin.selfTestScheduled()
	hashLifecycleRun = old
	if rep.Verdict != selfTestFail || len(rep.Checks) != 15 {
		t.Fatal("the report was lost")
	}
	admin.selfTestScheduled()
}
