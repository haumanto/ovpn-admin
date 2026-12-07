package main

// Tests of the three re-hash checks of the self-test (rehash_spool, rehash_drain, hash_cost). Each one is shown FAILing on a real
// fault and PASSing on a clean state, and the report is shown to change nothing: no entry removed, no drain run, users.db untouched.

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

func (f *stFixture) spoolDir() string { return rehashSpoolDir() }

// addSpoolEntry puts a file in the spool and sets its age.
func (f *stFixture) addSpoolEntry(name string, age time.Duration) {
	f.t.Helper()
	dir := f.spoolDir()
	stMust(f.t, os.MkdirAll(dir, 0o700))
	p := filepath.Join(dir, name)
	stMust(f.t, os.WriteFile(p, []byte("{}"), 0o600))
	stMust(f.t, os.Chtimes(p, stNow.Add(-age), stNow.Add(-age)))
}

func fileSum(t *testing.T, p string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(p)
	stMust(t, err)
	return sha256.Sum256(b)
}

// ---------------------------------------------------------------------------------------------------------------
// rehash_spool

func TestSelfTestRehashSpoolCleanStatesPass(t *testing.T) {
	f := newStFixture(t)
	// absent
	expectStatus(t, f.report(), "rehash_spool", selfTestPass, "no re-hash spool directory")
	// present and empty
	stMust(t, os.Mkdir(f.spoolDir(), 0o700))
	expectStatus(t, f.report(), "rehash_spool", selfTestPass, "empty")
	// an entry that is young is a drain in progress, not a backlog
	f.addSpoolEntry(strings.Repeat("a", 64)+".json", 20*time.Second)
	expectStatus(t, f.report(), "rehash_spool", selfTestPass, "1 re-hash entries wait", "under a minute")
}

func TestSelfTestRehashSpoolAgedEntryFails(t *testing.T) {
	f := newStFixture(t)
	f.addSpoolEntry(strings.Repeat("a", 64)+".json", 20*time.Minute)
	f.addSpoolEntry(strings.Repeat("b", 64)+".json", 40*time.Minute)
	f.addSpoolEntry(strings.Repeat("c", 64)+".json", 10*time.Second)
	r := f.report()
	c := expectStatus(t, r, "rehash_spool", selfTestFail,
		"2 of 3 re-hash entries", f.spoolDir(), "older than 5 min", "the oldest is 40 min old", "not draining", "openvpn-user rehash-apply")
	t.Logf("rehash_spool FAIL detail: %s", c.Detail)
	if r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
		t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
	}
	// the report is a report: all three entries are still there
	if ents, err := os.ReadDir(f.spoolDir()); err != nil || len(ents) != 3 {
		t.Fatalf("the self-test touched the spool: %v %v", ents, err)
	}
	// every other check still passes
	for _, name := range allChecks {
		if name != "rehash_spool" {
			expectStatus(t, r, name, selfTestPass)
		}
	}
}

func TestSelfTestRehashSpoolUnreadableIsFailNotPass(t *testing.T) {
	f := newStFixture(t)
	// a file where the directory should be: ReadDir fails with something other than "not exist"
	stMust(t, os.WriteFile(f.spoolDir(), []byte("x"), 0o600))
	expectStatus(t, f.report(), "rehash_spool", selfTestFail, "cannot check")
}

// ---------------------------------------------------------------------------------------------------------------
// rehash_drain

func TestSelfTestRehashDrainAccessorSetAndClear(t *testing.T) {
	f := newStFixture(t)
	expectStatus(t, f.report(), "rehash_drain", selfTestPass, "without an error")

	f.applier.setLastError("openvpn-user: warning: rehash not applied user=\"alice\": disk I/O error: operation not permitted")
	c := expectStatus(t, f.report(), "rehash_drain", selfTestFail,
		"drain failed under a minute ago", "disk I/O error: operation not permitted", "openvpn-user rehash-apply")
	t.Logf("rehash_drain FAIL detail: %s", c.Detail)

	f.applier.setLastError("")
	expectStatus(t, f.report(), "rehash_drain", selfTestPass, "without an error")
}

func TestSelfTestRehashDrainFailureStaysVisibleWhenTheWarnIsThrottled(t *testing.T) {
	f := newStFixture(t)
	hook := logtest.NewGlobal()
	defer hook.Reset()
	old := log.StandardLogger().Level
	log.SetLevel(log.WarnLevel)
	defer log.SetLevel(old)

	clock := stNow
	spool := t.TempDir()
	stMust(t, os.WriteFile(filepath.Join(spool, strings.Repeat("a", 64)+".json"), []byte("{}"), 0o600))
	var out atomic.Value
	out.Store("openvpn-user: warning: rehash not applied user=\"alice\": disk I/O error: operation not permitted\n") // exit 0, as the real command does
	a := &rehashSpoolApplier{
		dir: spool,
		run: func(ctx context.Context) (string, error) { return out.Load().(string), nil },
		now: func() time.Time { return clock },
	}
	f.applier = a

	a.drainOnce()
	clock = clock.Add(5 * time.Second)
	a.drainOnce() // within the minute: no second log line
	clock = clock.Add(5 * time.Second)
	a.drainOnce()
	warns := 0
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel && strings.Contains(e.Message, "rehash not applied") {
			warns++
		}
	}
	if warns != 1 {
		t.Fatalf("the warn is throttled to one a minute, got %d lines", warns)
	}
	// ... and the self-test still sees a failure, with the clock of the applier
	f.applier.now = func() time.Time { return stNow }
	a.lastErrorAt = stNow.Add(-3 * time.Minute)
	expectStatus(t, f.report(), "rehash_drain", selfTestFail, "failed 3 min ago", "rehash not applied", "disk I/O error")

	// a drain that ends cleanly (the command exits 0 and prints nothing about the entry) clears it
	out.Store("")
	a.drainOnce()
	expectStatus(t, f.report(), "rehash_drain", selfTestPass)

	// a non-zero exit is a failure too, and an empty spool clears it
	a.run = func(ctx context.Context) (string, error) { return "", errors.New("exit status 1") }
	a.drainOnce()
	expectStatus(t, f.report(), "rehash_drain", selfTestFail, "rehash-apply failed", "exit status 1")
	stMust(t, os.Remove(filepath.Join(spool, strings.Repeat("a", 64)+".json")))
	a.drainOnce()
	expectStatus(t, f.report(), "rehash_drain", selfTestPass)
}

func TestSelfTestRehashDrainOnTheCommandLine(t *testing.T) {
	f := newStFixture(t)
	st := f.st()
	st.rehashApplier = func() *rehashSpoolApplier { return nil } // no applier in this process
	// password authentication on: the state cannot be read, which is WARN and never PASS
	expectStatus(t, st.Run(), "rehash_drain", selfTestWarn, "cannot check", "panel process")
	// off: there is no applier to ask
	setFlag(t, authByPassword, false)
	expectStatus(t, st.Run(), "rehash_drain", selfTestPass, "no re-hash applier")
}

// ---------------------------------------------------------------------------------------------------------------
// hash_cost, on the stub of sqlite3

// D16 (rehash-severity): valid hashes below cost 12, on a database that was read completely, with the re-hash able to work, are WARN. This
// test said FAIL until then; it is changed on purpose. The hash_cost fixture of hashcost_test.go supplies what "able to work" needs.
func TestSelfTestHashCostLowCostWarnsAndTwelvePasses(t *testing.T) {
	f := newHcFix(t)
	f.tools.hashOut = "alice|" + stHash4 + "\nbob|" + stHash12 + "\ncarol|" + stHash4 + "\ndave|\n"
	r := f.report_()
	c := expectStatus(t, r, "hash_cost", selfTestWarn, "2 of 3 accounts", "below bcrypt cost 12", "alice (cost 4)", "carol (cost 4)", "rehash_spool")
	t.Logf("hash_cost WARN detail: %s", c.Detail)
	if strings.Contains(c.Detail, stHash4) || strings.Contains(c.Detail, "$2a$") {
		t.Fatalf("a hash is in the detail: %s", c.Detail)
	}
	// the route is the one of pki_readable: read-only, the exact schema, deleted accounts left out
	if !f.tools.ran("sqlite3 -readonly " + filepath.Join(f.pki, "users.db") + " SELECT username, password FROM users WHERE deleted = 0;") {
		t.Fatalf("the hashes were not read the expected way: %q", f.tools.called())
	}

	f.tools.hashOut = "alice|" + stHash12 + "\nbob|" + stHash12 + "\ndave|\n"
	expectStatus(t, f.report_(), "hash_cost", selfTestPass, "all 2 accounts", "cost 12 or more")
	// no accounts at all, or only accounts without a password, has nothing below cost 12
	f.tools.hashOut = ""
	expectStatus(t, f.report_(), "hash_cost", selfTestPass, "all 0 accounts")
}

func TestSelfTestHashCostThatCannotRunIsFail(t *testing.T) {
	// the command is missing: no header-only pass, the header says nothing of a cost
	f := newStFixture(t)
	f.tools.missing["sqlite3"] = true
	expectStatus(t, f.report(), "hash_cost", selfTestFail, "cannot check", "sqlite3 command is not installed")

	// the database does not open read-only
	f = newStFixture(t)
	f.tools.sqliteCode, f.tools.hashOut = 1, "Error: unable to open database file\n"
	expectStatus(t, f.report(), "hash_cost", selfTestFail, "cannot check", "unable to open database file")

	// not an SQLite file
	f = newStFixture(t)
	stMust(t, os.WriteFile(filepath.Join(f.pki, "users.db"), []byte("not a database, long enough to hold a header"), 0o640))
	expectStatus(t, f.report(), "hash_cost", selfTestFail, "cannot check", "not an SQLite database")

	// absent, with password authentication on
	f = newStFixture(t)
	stMust(t, os.Remove(filepath.Join(f.pki, "users.db")))
	expectStatus(t, f.report(), "hash_cost", selfTestFail, "cannot check", "does not exist")
	// absent, with it off: nothing to check
	setFlag(t, authByPassword, false)
	expectStatus(t, f.report(), "hash_cost", selfTestPass, "no hash to check")

	// a stored value that is not a bcrypt hash cannot be judged
	f = newStFixture(t)
	f.tools.hashOut = "alice|" + stHash12 + "\nmallory|plain-text-secret\n"
	c := expectStatus(t, f.report(), "hash_cost", selfTestFail, "cannot check 1 of 2 accounts", "not a bcrypt hash", "mallory")
	if strings.Contains(c.Detail, "plain-text-secret") {
		t.Fatalf("the stored value is in the detail: %s", c.Detail)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// hash_cost, on a real SQLite database read by the real sqlite3 command

func TestSelfTestHashCostReadsARealDatabase(t *testing.T) {
	bin, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Skip("the sqlite3 command is not installed: the stub tests above cover the check, this one needs a real database")
	}
	hc := newHcFix(t) // the seams of hash_cost made healthy; the database and the sqlite3 command are real
	f := hc.stFixture
	db := filepath.Join(f.pki, "users.db")
	stMust(t, os.Remove(db))
	sql := func(stmt string) {
		t.Helper()
		if out, err := exec.Command(bin, db, stmt).CombinedOutput(); err != nil {
			t.Fatalf("sqlite3 %q: %v: %s", stmt, err, out)
		}
	}
	// the exact schema of third_party/openvpn-user/src/commands.go
	sql("CREATE TABLE users(id integer not null primary key autoincrement, username string UNIQUE, password string, revoked integer default 0, deleted integer default 0);")
	sql("INSERT INTO users(username, password) VALUES ('alice', '" + stHash12 + "'), ('erin', '');")
	st := hc.st()
	st.run = selfTestExec // the real command, not the stub

	// a clean database
	expectStatus(t, st.Run(), "hash_cost", selfTestPass, "all 1 accounts")
	expectStatus(t, st.Run(), "pki_readable", selfTestPass)

	// a cost 4 hash
	sql("INSERT INTO users(username, password) VALUES ('bob', '" + stHash4 + "');")
	// a deleted account with a cost 4 hash is not an account
	sql("INSERT INTO users(username, password, deleted) VALUES ('old', '" + stHash4 + "', 1);")
	before := fileSum(t, db)
	r := st.Run()
	c := expectStatus(t, r, "hash_cost", selfTestWarn, "1 of 2 accounts", "bob (cost 4)", "below bcrypt cost 12") // D16: WARN, was FAIL
	t.Logf("real database, cost 4: %s %s", c.Status, c.Detail)
	if strings.Contains(c.Detail, "old") && strings.Contains(c.Detail, "old (cost") {
		t.Fatalf("a deleted account was counted: %s", c.Detail)
	}
	if after := fileSum(t, db); after != before {
		t.Fatalf("the self-test changed users.db")
	}
	var sb strings.Builder
	printSelfTestReport(&sb, r)
	t.Logf("a real report, 15 checks:\n%s", sb.String())

	// the same account at cost 12
	sql("UPDATE users SET password = '" + stHash12 + "' WHERE username = 'bob';")
	c = expectStatus(t, st.Run(), "hash_cost", selfTestPass, "all 2 accounts")
	t.Logf("real database, cost 12: %s %s", c.Status, c.Detail)
}
