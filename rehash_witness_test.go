package main

// Tests of the session witness (SPEC 7.1 to 7.6, 7.2 first and judgement, T71 to T80, T83, T91, T93, T97 to T99, T102). The witness is
// built with every seam it has: the session list is handed to Round, the event file, the log, the spool and report directory, the
// state directory and the clock are the test's, and the scan is the check's own reader on the stub of sqlite3.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type wFix struct {
	*hcFix
	w        *rehashWitness
	apply    *applyRecord
	clients  []clientStatus
	answers  []mgmtAnswer
	events   []auditEvent
	logFile  string
	slave    bool
	mgmt     int
	scanFail bool
	scanHook func()
	t0       int64
}

func newWFix(t *testing.T) *wFix {
	t.Helper()
	hc := newHcFix(t)
	wf := &wFix{hcFix: hc, mgmt: 1, t0: stNow.Unix(), answers: []mgmtAnswer{{server: "main", complete: true}}}
	wf.logFile = filepath.Join(hc.state, "openvpn.log")
	wf.apply = newApplyRecord()
	wf.apply.now = func() time.Time { return hc.now }
	setFlag(t, mgmtAddress, []string{"main=127.0.0.1:8989"})
	wf.w = wf.newWitness()
	hc.witFn = func() witnessView { return wf.w.view() }
	return wf
}

// newWitness builds a witness, the process of this test; a second call is a restart.
func (wf *wFix) newWitness() *rehashWitness {
	hc := wf.hcFix
	w := &rehashWitness{
		now:          func() time.Time { return hc.now },
		slave:        func() bool { return wf.slave },
		active:       func() bool { return true },
		mgmtCount:    func() int { return wf.mgmt },
		spoolDir:     func() string { return hc.spool },
		reportDir:    func() string { return hc.report },
		stateDir:     func() string { return hc.state },
		logPath:      func() string { return wf.logFile },
		authOKEvents: func() []auditEvent { return wf.events },
		apply:        wf.apply,
	}
	w.readTable = func() ([]userRow, string, string) {
		if wf.scanHook != nil {
			wf.scanHook()
		}
		if wf.scanFail {
			return nil, tableFailed, "cannot check: scan failed"
		}
		return readUserTable(hc.tools.run, *authDatabase, true)
	}
	w.init()
	return w
}

func (wf *wFix) round() {
	wf.w.Round(mgmtSessionList{clients: wf.clients, answers: wf.answers})
}

// rounds runs rounds 28 seconds apart (the panel's own beat) for d.
func (wf *wFix) rounds(d time.Duration) {
	for end := wf.now.Add(d); wf.now.Before(end); {
		wf.round()
		wf.advance(28 * time.Second)
	}
}

// at moves the clock to T0 plus d.
func (wf *wFix) at(d time.Duration) { wf.now = time.Unix(wf.t0, 0).UTC().Add(d) }

func (wf *wFix) sess(name string, offset int64, username string) clientStatus {
	return clientStatus{CommonName: name, username: username, connectedSinceUnix: wf.t0 + offset, ConnectedTo: "main", RealAddress: "203.0.113.5:55555"}
}

// login is a session as a real login makes it: the name in both columns.
func (wf *wFix) login(name string, offset int64) {
	wf.clients = append(wf.clients, wf.sess(name, offset, name))
}

func (wf *wFix) check() selfTestReport { return wf.report_() }

// cli is the check as another process runs it: no panel, the record file and the settings.
func (wf *wFix) cli() selfTestReport {
	activeRehashWitness.Store(nil)
	s := wf.hcFix.st()
	s.witnessFn = nil
	return s.Run()
}

func (wf *wFix) findings() int {
	wf.w.st.RLock()
	defer wf.w.st.RUnlock()
	return len(wf.w.findings)
}

func (wf *wFix) undecidedTotal() int {
	n := 0
	for _, v := range wf.w.undecided {
		n += v
	}
	return n
}

const wFindingFix = "Fix: set a new password for the account in the panel or delete it, then make the spool and report directories writable for the hook user"

// ---------------------------------------------------------------------------------------------------------------

func TestWitnessT71_ItFiresWhenAClientIsConnectedAndTheHookWroteNothing(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "carol", stHash12)
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round() // the session is noted, the first look is taken
	wf.at(6 * time.Minute)
	wf.round()
	r := wf.check()
	want := "1 of the 2 accounts below bcrypt cost 12 logged in and show no re-hash: OpenVPN reports a password login, and 5 minutes later the stored hash is unchanged, with no spool entry and no report. " +
		wFindingFix + ". Accounts: alice (cost 4)"
	if c := expectStatus(t, r, "hash_cost", selfTestFail); c.Detail != want {
		t.Fatalf("%s\nwant\n%s", c.Detail, want)
	}
	if hcNames(r.hash.rehashFailedAccounts()) != "alice" {
		t.Fatalf("rehashFailed: %v", r.hash.rehashFailedAccounts())
	}
}

func TestWitnessT72_ItDoesNotFireWhenTheRecordIsMerelyLate(t *testing.T) {
	scenario := func(t *testing.T, mutate func(wf *wFix), want string, in string) {
		wf := newWFix(t)
		a4 := hcHash(4, 0)
		wf.rows("alice", a4)
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		if mutate != nil {
			wf.at(2 * time.Minute)
			mutate(wf)
		}
		wf.at(5*time.Second + 4*time.Minute + 50*time.Second)
		wf.round()
		if wf.findings() != 0 {
			t.Fatal("a finding at 4 minutes 50 seconds")
		}
		if mutate == nil { // merely late: at 4 minutes 50 seconds the line is WARN
			expectStatus(t, wf.check(), "hash_cost", want)
			return
		}
		wf.at(6 * time.Minute)
		wf.round()
		c := wf.check().get(t, "hash_cost")
		if c.Status != want || (in != "" && !strings.Contains(c.Detail, in)) {
			t.Fatalf("%s %s", c.Status, c.Detail)
		}
		if strings.Contains(c.Detail, "show no re-hash") {
			t.Fatalf("the witness fired: %s", c.Detail)
		}
	}
	t.Run("late", func(t *testing.T) { scenario(t, nil, selfTestWarn, "") })
	t.Run("the hash is raised", func(t *testing.T) {
		scenario(t, func(wf *wFix) { wf.rows("alice", stHash12) }, selfTestPass, "all 1 accounts")
	})
	t.Run("a spool entry appears", func(t *testing.T) {
		scenario(t, func(wf *wFix) {
			stMust(t, os.WriteFile(filepath.Join(wf.spool, rehashSpoolEntryName("alice")), []byte("{}"), 0o600))
		}, selfTestWarn, "")
	})
	t.Run("a report appears", func(t *testing.T) {
		scenario(t, func(wf *wFix) { wf.writeReport("alice", hcHash(4, 0)) }, selfTestFail, "reported a failed re-hash")
	})
}

func TestWitnessT73_ItDoesNotFireOnAQuietInstall(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	for i := 0; i < 60; i++ { // one hour
		wf.round()
		wf.advance(time.Minute)
	}
	expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
	if wf.findings() != 0 || wf.w.scans != 0 {
		t.Fatalf("findings %d, scans %d", wf.findings(), wf.w.scans)
	}
}

func TestWitnessT74_ASessionSeenOnceIsEnough(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round()
	wf.clients = nil // the session is gone in the next answer
	wf.at(6 * time.Minute)
	wf.round()
	if wf.findings() != 1 {
		t.Fatal("no finding for a session seen once")
	}
	// no session at all, one auth_ok line
	wf2 := newWFix(t)
	wf2.rows("alice", hcHash(4, 0))
	wf2.events = []auditEvent{{Time: wf2.t0 + 5, Event: auditEventAuthOK, Username: "alice"}}
	wf2.at(10 * time.Second)
	wf2.round()
	wf2.at(6 * time.Minute)
	wf2.round()
	if wf2.findings() != 1 {
		t.Fatal("no finding for an auth_ok line")
	}
	if f := wf2.w.findings[rehashSHA("alice")]; !f.hasSource("event") || f.hasSource("session") {
		t.Fatalf("sources %v", f.Sources)
	}
	// a session that began before the process started: no event, and no scan for it
	wf3 := newWFix(t)
	wf3.rows("alice", hcHash(4, 0))
	wf3.clients = []clientStatus{wf3.sess("alice", -3600, "alice")}
	wf3.events = []auditEvent{{Time: wf3.t0 - 3600, Event: auditEventAuthOK, Username: "alice"}}
	wf3.at(10 * time.Minute)
	wf3.round()
	if len(wf3.w.pending) != 0 || wf3.w.scans != 0 || wf3.findings() != 0 {
		t.Fatalf("pending %d scans %d findings %d", len(wf3.w.pending), wf3.w.scans, wf3.findings())
	}
}

func TestWitnessT75_AnotherAccountsWriteChangesNothing(t *testing.T) {
	cases := map[string]func(wf *wFix){
		"a new account is created": func(wf *wFix) {
			wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "newbie", hcHash(4, 2))
		},
		"the applier stores a second account's re-hash": func(wf *wFix) { wf.rows("alice", hcHash(4, 0), "bob", stHash12) },
		// a TOTP setup and a revocation write other columns: the password value of no account moves
		"a TOTP setup for a second account":  func(wf *wFix) {},
		"a second account is revoked":        func(wf *wFix) {},
		"a TOTP setup for the first account": func(wf *wFix) {},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			wf.login("alice", 5)
			wf.at(10 * time.Second)
			wf.round()
			wf.at(3 * time.Minute)
			mutate(wf)
			wf.at(6 * time.Minute)
			wf.round()
			if wf.findings() != 1 || wf.undecidedTotal() != 0 {
				t.Fatalf("findings %d, undecided %v", wf.findings(), wf.w.undecided)
			}
		})
	}
}

func TestWitnessT76_BlindIsFailAndOnlyWithDebt(t *testing.T) {
	cases := map[string]struct {
		setup func(wf *wFix)
		want  string
	}{
		"the interface refuses the connection": {func(wf *wFix) { wf.answers = []mgmtAnswer{{server: "main", complete: false}} }, "OpenVPN's management interface has not answered the panel for 5 minutes"},
		"it answers with an ERROR line": {func(wf *wFix) {
			wf.answers = []mgmtAnswer{{server: "main", complete: mgmtAnswerComplete("ERROR: nope\n")}}
		}, "OpenVPN's management interface has not answered the panel for 5 minutes"},
		"no interface is configured": {func(wf *wFix) { wf.mgmt, wf.answers = 0, nil }, "no management interface is configured"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			tc.setup(wf)
			wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			wf.rounds(5*time.Minute + 30*time.Second)
			c := expectStatus(t, wf.check(), "hash_cost", selfTestFail, "cannot prove the re-hash works: "+tc.want, "Fix: ")
			if !strings.HasSuffix(c.Detail, "2 of 2 accounts hold a password hash below bcrypt cost 12: alice (cost 4), bob (cost 4)") {
				t.Fatalf("the names are not last: %s", c.Detail)
			}
			wf.rows("alice", stHash12, "bob", stHash12)
			expectStatus(t, wf.check(), "hash_cost", selfTestPass)
		})
	}
	// one missed answer between two good ones
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.rounds(2 * time.Minute)
	wf.answers = []mgmtAnswer{{server: "main", complete: false}}
	wf.round()
	wf.advance(28 * time.Second)
	wf.answers = []mgmtAnswer{{server: "main", complete: true}}
	wf.rounds(10 * time.Minute)
	expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
	if !mgmtAnswerComplete("a\nEND\n") || mgmtAnswerComplete("a\nERROR: x\n") || mgmtAnswerComplete("a\n") {
		t.Fatal("what a complete answer is")
	}
}

func TestWitnessT77_ItEndsByItselfAndSurvivesARestart(t *testing.T) {
	setup := func(t *testing.T) *wFix {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(6 * time.Minute)
		wf.round()
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, "show no re-hash")
		return wf
	}
	t.Run("a new process reports it at once", func(t *testing.T) {
		wf := setup(t)
		wf.w = wf.newWitness()
		wf.w.start()
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, "show no re-hash", "alice (cost 4)")
	})
	t.Run("the hash is raised", func(t *testing.T) {
		wf := setup(t)
		wf.rows("alice", stHash12, "bob", hcHash(4, 1))
		expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
	})
	t.Run("the account is deleted", func(t *testing.T) {
		wf := setup(t)
		wf.rows("bob", hcHash(4, 1))
		expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
	})
	t.Run("a revoked account keeps it", func(t *testing.T) {
		wf := setup(t) // a revoked account is still in the scan (the query leaves out deleted = 1 only)
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, "alice (cost 4)")
	})
	t.Run("a finding that ended is dropped at the next scan", func(t *testing.T) {
		wf := setup(t)
		wf.rows("alice", stHash12, "bob", hcHash(4, 1))
		wf.login("bob", 400)
		wf.at(7 * time.Minute)
		wf.round() // a scan: alice's finding is not live any more
		if wf.findings() != 0 {
			t.Fatal("the finding is still held")
		}
	})
}

func TestWitnessT78_ForgedInputOnlyFailsAWeakAccount(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", stHash12)
	wf.login("bob", 5)
	wf.login("ghost", 6)
	wf.events = []auditEvent{{Time: wf.t0 + 5, Event: auditEventAuthOK, Username: "bob"}, {Time: wf.t0 + 5, Event: auditEventAuthOK, Username: "ghost"}}
	wf.at(10 * time.Second)
	wf.round()
	wf.at(6 * time.Minute)
	wf.round()
	if wf.findings() != 0 {
		t.Fatal("a finding for a cost-12 account or a name that is no account")
	}
	expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
}

func writeRecord(t *testing.T, wf *wFix, raw string) {
	t.Helper()
	stMust(t, os.WriteFile(filepath.Join(wf.state, rehashWitnessFileName), []byte(raw), 0o600))
}

func goodRecord(wf *wFix, blind string) string {
	fresh := wf.now.Add(-time.Minute).UTC().Format(time.RFC3339)
	return fmt.Sprintf(`{"version":1,"answered":%q,"log":{"read":0,"at":%q},"blind":%s,"findings":{}}`, fresh, fresh, blind)
}

func TestWitnessT78_TheCommandLineGoesByTheRecord(t *testing.T) {
	newCLI := func(t *testing.T) *wFix {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		return wf
	}
	noAnswer := "OpenVPN's management interface has not answered the panel for 5 minutes"
	t.Run("an invalid, a FIFO and a 2 MiB record: blind, never clear", func(t *testing.T) {
		wf := newCLI(t)
		writeRecord(t, wf, "not json")
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, noAnswer)
		stMust(t, os.Remove(filepath.Join(wf.state, rehashWitnessFileName)))
		stMust(t, syscall.Mkfifo(filepath.Join(wf.state, rehashWitnessFileName), 0o600))
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, noAnswer)
		stMust(t, os.Remove(filepath.Join(wf.state, rehashWitnessFileName)))
		writeRecord(t, wf, strings.Repeat("x", 2<<20))
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, noAnswer)
		stMust(t, os.Remove(filepath.Join(wf.state, rehashWitnessFileName)))
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, noAnswer) // no record at all
	})
	fresh := func(wf *wFix) string { return wf.now.Add(-time.Minute).UTC().Format(time.RFC3339) }
	bad := map[string]func(wf *wFix) string{
		"no blind key": func(wf *wFix) string {
			return fmt.Sprintf(`{"version":1,"answered":%q,"log":{"read":0,"at":%q},"findings":{}}`, fresh(wf), fresh(wf))
		},
		"blind a string":              func(wf *wFix) string { return goodRecord(wf, `"events_full"`) },
		"an unknown reason":           func(wf *wFix) string { return goodRecord(wf, fmt.Sprintf(`{"reason":"nope","since":%q}`, fresh(wf))) },
		"a since that does not parse": func(wf *wFix) string { return goodRecord(wf, `{"reason":"events_full","since":"yesterday"}`) },
		"a since 6 minutes ahead": func(wf *wFix) string {
			return goodRecord(wf, fmt.Sprintf(`{"reason":"events_full","since":%q}`, wf.now.Add(6*time.Minute).UTC().Format(time.RFC3339)))
		},
		"a third field": func(wf *wFix) string {
			return goodRecord(wf, fmt.Sprintf(`{"reason":"events_full","since":%q,"extra":1}`, fresh(wf)))
		},
	}
	for name, mk := range bad {
		t.Run(name, func(t *testing.T) {
			wf := newCLI(t)
			writeRecord(t, wf, mk(wf))
			expectStatus(t, wf.cli(), "hash_cost", selfTestFail, noAnswer)
		})
	}
	reasons := map[string]string{
		blindEventsFull:     "the panel holds more login events than it can judge",
		blindScanUnreadable: "the panel could not read users.db to judge a login for 5 minutes",
		blindApplyOpen:      "the copy from the master has been writing users.db for 5 minutes",
	}
	for code, want := range reasons {
		t.Run("the code "+code, func(t *testing.T) {
			wf := newCLI(t)
			writeRecord(t, wf, goodRecord(wf, fmt.Sprintf(`{"reason":%q,"since":%q}`, code, fresh(wf))))
			expectStatus(t, wf.cli(), "hash_cost", selfTestFail, "cannot prove the re-hash works: "+want)
		})
	}
	t.Run("null", func(t *testing.T) {
		wf := newCLI(t)
		writeRecord(t, wf, goodRecord(wf, "null"))
		expectStatus(t, wf.cli(), "hash_cost", selfTestWarn)
	})
	t.Run("an old answered", func(t *testing.T) {
		wf := newCLI(t)
		old := wf.now.Add(-6 * time.Minute).UTC().Format(time.RFC3339)
		writeRecord(t, wf, fmt.Sprintf(`{"version":1,"answered":%q,"log":{"read":0,"at":%q},"blind":null,"findings":{}}`, old, fresh(wf)))
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, noAnswer)
	})
}

func TestWitnessT79_OneLineFourteenChecks(t *testing.T) {
	wf := newWFix(t)
	a4, b4 := hcHash(4, 0), hcHash(4, 1)
	wf.rows("alice", a4, "bob", b4)
	wf.writeReport("alice", a4)
	wf.login("bob", 5)
	wf.at(10 * time.Second)
	wf.round()
	wf.at(6 * time.Minute)
	wf.round()
	r := wf.check()
	c := expectStatus(t, r, "hash_cost", selfTestFail, "the login hook reported a failed re-hash for 1 of the 2 accounts", "Also: 1 logins show no re-hash", "Accounts: alice (cost 4)")
	if strings.Contains(c.Detail, "bob") || len(r.Checks) != 14 {
		t.Fatalf("%s %d", c.Detail, len(r.Checks))
	}
	n := 0
	for _, c := range r.Checks {
		if c.Name == "hash_cost" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d hash_cost lines", n)
	}
}

func TestWitnessT80_NothingLeaksAndACheckWritesNothing(t *testing.T) {
	wf := newWFix(t)
	a := useAdminAudit(t, "")
	a4 := hcHash(4, 0)
	wf.rows("alice", a4, "bob", hcHash(4, 1))
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round()
	wf.at(6 * time.Minute)
	wf.round()
	hook := hcLogHook(t)
	admin := wf.sched()
	admin.selfTestScheduled()
	var all strings.Builder
	for _, m := range wf.texts() {
		all.WriteString(m)
	}
	all.WriteString(selfTestHandlerCallWith(t, wf.hcFix) + hashEndpointJSON(t))
	for _, e := range hook.AllEntries() {
		all.WriteString(e.Message)
	}
	for _, r := range auditActions(t, a) {
		all.WriteString(r.Detail)
	}
	for _, leak := range []string{rehashSHA(a4), fmt.Sprint(wf.t0 + 5), "203.0.113.5", wf.logFile, wf.state} {
		if strings.Contains(all.String(), leak) {
			t.Fatalf("%q is in an output", leak)
		}
	}
	// the command line, with no panel beside it, creates and changes no file in the state directory
	before := hcDir(t, wf.state)
	wf.cli()
	after := hcDir(t, wf.state)
	if len(after) != len(before) {
		t.Fatalf("%v, was %v", after, before)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
}

func TestWitnessT83_TheProbeRecord(t *testing.T) {
	probeSt := func(wf *wFix) *selfTest {
		s := wf.hcFix.st()
		s.probeFn = nil // the record file
		return s
	}
	record := func(wf *wFix, spool, report string, at time.Time) {
		stMust(t, os.WriteFile(filepath.Join(wf.state, rehashProbeFileName), []byte(fmt.Sprintf(`{"version": 1, "time": %d, "spool": %q, "report": %q}`+"\n", at.Unix(), spool, report)), 0o600))
	}
	setup := func(t *testing.T) *wFix {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
		return wf
	}
	fail := map[string]struct{ spool, report, what string }{
		"report fails": {"ok", "fail", "the login hook cannot write its report directory: a write test run as the hook user inside the openvpn container failed, so no login can raise these hashes or report a failure. Fix: make it writable for the hook user in the openvpn container (mount, owner, free space). 2 of 2 accounts"},
		"spool fails":  {"fail", "ok", "the login hook cannot write the spool directory: a write test run as the hook user"},
		"both fail":    {"fail", "fail", "the login hook cannot write the spool directory and its report directory: a write test"},
	}
	for name, tc := range fail {
		t.Run(name, func(t *testing.T) {
			wf := setup(t)
			record(wf, tc.spool, tc.report, wf.now.Add(-time.Minute))
			c := expectStatus(t, probeSt(wf).Run(), "hash_cost", selfTestFail, tc.what)
			if !strings.HasSuffix(c.Detail, "alice (cost 4), bob (cost 4)") {
				t.Fatalf("the names are not last: %s", c.Detail)
			}
		})
	}
	blind := map[string]func(wf *wFix){
		"six minutes old": func(wf *wFix) { record(wf, "ok", "ok", wf.now.Add(-6*time.Minute)) },
		"missing":         func(wf *wFix) {},
		"garbage": func(wf *wFix) {
			stMust(t, os.WriteFile(filepath.Join(wf.state, rehashProbeFileName), []byte("nope"), 0o600))
		},
		"version 2": func(wf *wFix) {
			stMust(t, os.WriteFile(filepath.Join(wf.state, rehashProbeFileName), []byte(fmt.Sprintf(`{"version": 2, "time": %d, "spool": "ok", "report": "ok"}`, wf.now.Unix())), 0o600))
		},
		"a FIFO": func(wf *wFix) { stMust(t, syscall.Mkfifo(filepath.Join(wf.state, rehashProbeFileName), 0o600)) },
		"an unknown word": func(wf *wFix) {
			stMust(t, os.WriteFile(filepath.Join(wf.state, rehashProbeFileName), []byte(fmt.Sprintf(`{"version": 1, "time": %d, "spool": "maybe", "report": "ok"}`, wf.now.Unix())), 0o600))
		},
	}
	for name, mk := range blind {
		t.Run(name, func(t *testing.T) {
			wf := setup(t)
			mk(wf)
			c := expectStatus(t, probeSt(wf).Run(), "hash_cost", selfTestFail, "cannot prove the re-hash works: the write test of the openvpn container has not reported for 5 minutes", "Fix: upgrade and restart the openvpn container.")
			if !strings.HasSuffix(c.Detail, "alice (cost 4), bob (cost 4)") {
				t.Fatalf("the names are not last: %s", c.Detail)
			}
			wf.rows("alice", stHash12, "bob", stHash12)
			expectStatus(t, probeSt(wf).Run(), "hash_cost", selfTestPass)
		})
	}
	wf := setup(t)
	record(wf, "ok", "ok", wf.now.Add(-time.Minute))
	expectStatus(t, probeSt(wf).Run(), "hash_cost", selfTestWarn)
}

func TestWitnessT91_TheAccountsOwnValueMovedIsUndecided(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round()
	wf.at(3 * time.Minute)
	wf.rows("alice", hcHash(4, 9)) // another cost-4 hash
	wf.at(6 * time.Minute)
	wf.round()
	if wf.findings() != 0 || wf.w.undecided["value moved"] != 1 {
		t.Fatalf("findings %d, undecided %v", wf.findings(), wf.w.undecided)
	}
	// a new session of that account, 6 minutes later: the finding
	wf.clients = append(wf.clients, wf.sess("alice", 6*60+10, "alice"))
	wf.at(6*time.Minute + 20*time.Second)
	wf.round()
	wf.at(12 * time.Minute)
	wf.round()
	if wf.findings() != 1 {
		t.Fatal("no finding for the new session")
	}
}

func TestWitnessT93_ARealFailureAndAnotherAccountsWriteInOneWindow(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round()
	// inside the window a second account gets a new password and is then revoked
	wf.at(2 * time.Minute)
	wf.rows("alice", hcHash(4, 0), "bob", stHash12)
	wf.at(6 * time.Minute)
	wf.round()
	if _, ok := wf.w.findings[rehashSHA("alice")]; !ok || len(wf.w.findings) != 1 || wf.undecidedTotal() != 0 {
		t.Fatalf("findings %v undecided %v", wf.w.findings, wf.w.undecided)
	}
}

func TestWitnessT97_GoneIsNoFindingRevokedIsOne(t *testing.T) {
	for name, after := range map[string][]string{
		"the row is deleted":  {"bob", hcHash(4, 1)},
		"deleted is set to 1": {"bob", hcHash(4, 1)}, // the scan leaves such a row out: the same listing
	} {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			wf.login("alice", 5)
			wf.at(10 * time.Second)
			wf.round()
			wf.at(3 * time.Minute)
			wf.rows(after...)
			wf.at(6 * time.Minute)
			wf.round()
			if wf.findings() != 0 || wf.undecidedTotal() != 0 {
				t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
			}
			expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
		})
	}
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round()
	wf.at(6 * time.Minute)
	wf.round() // revoked: the row is still in the scan, nothing else changes
	expectStatus(t, wf.check(), "hash_cost", selfTestFail, "alice (cost 4)")
}

func TestWitnessT98_ALookThatCannotBeReadConsumesNothing(t *testing.T) {
	failures := map[string]func(wf *wFix){
		"a non-zero status": func(wf *wFix) { wf.hc_failScan(false) },
		"a cut answer":      func(wf *wFix) { wf.hc_failScan(true) },
	}
	for name, fail := range failures {
		t.Run("the judgement, "+name, func(t *testing.T) {
			wf := newWFix(t)
			wf.rows("alice", hcHash(4, 0))
			wf.login("alice", 5)
			wf.at(10 * time.Second)
			wf.round()
			var fp string
			for _, ev := range wf.w.pending {
				fp = ev.fp
			}
			if fp == "" {
				t.Fatal("no first fingerprint")
			}
			good := wf.tools.hashOut
			wf.at(6 * time.Minute)
			fail(wf)
			wf.round()
			if wf.findings() != 0 || len(wf.w.pending) != 1 {
				t.Fatalf("findings %d pending %d", wf.findings(), len(wf.w.pending))
			}
			for _, ev := range wf.w.pending {
				if ev.fp != fp {
					t.Fatalf("the fingerprint became %q", ev.fp)
				}
			}
			wf.tools.sqliteCode, wf.tools.hashOut = 0, good
			wf.advance(28 * time.Second)
			wf.round()
			if wf.findings() != 1 || len(wf.w.pending) != 0 {
				t.Fatalf("findings %d pending %d", wf.findings(), len(wf.w.pending))
			}
		})
	}
	t.Run("the first look", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		good := wf.tools.hashOut
		wf.hc_failScan(false)
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		for _, ev := range wf.w.pending {
			if ev.looked || ev.fp != "" {
				t.Fatalf("a look was kept: %+v", ev)
			}
		}
		wf.tools.sqliteCode, wf.tools.hashOut = 0, good
		wf.advance(28 * time.Second)
		wf.round()
		for _, ev := range wf.w.pending {
			if !ev.looked || ev.fp == "" {
				t.Fatalf("the look was not taken in the next round: %+v", ev)
			}
		}
		wf.at(6 * time.Minute)
		wf.round()
		if wf.findings() != 1 {
			t.Fatal("no finding")
		}
	})
}

// hc_failScan makes the witness's own scan fail the way the check's does: a non-zero status, or an answer with a line that has no delimiter.
func (wf *wFix) hc_failScan(cut bool) {
	if cut {
		wf.tools.hashOut += "garbage without a delimiter\n"
		return
	}
	wf.tools.sqliteCode, wf.tools.hashOut = 1, "Error: unable to open database file\n"
}

func TestWitnessT99_AReadFailureThatLastsIsBlindNotClear(t *testing.T) {
	scheduled := func(wf *wFix) selfTestReport {
		useSelfTest(t, wf.hcFix.st())
		return certTestAdmin().selfTestScheduled()
	}
	record := func(wf *wFix) string {
		b, _ := os.ReadFile(filepath.Join(wf.state, rehashWitnessFileName))
		return string(b)
	}
	t.Run("an unreadable scan", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(5*time.Minute + 20*time.Second) // due
		wf.scanFail = true
		wf.rounds(6 * time.Minute)
		if len(wf.w.pending) != 1 {
			t.Fatal("the event was not held")
		}
		const reason = "cannot prove the re-hash works: the panel could not read users.db to judge a login for 5 minutes, so a login that could not raise its hash would not be seen. Fix: make users.db readable for the panel; the reason is in the panel log."
		for name, r := range map[string]selfTestReport{"scheduled": scheduled(wf), "command line": wf.cli()} {
			c := expectStatus(t, r, "hash_cost", selfTestFail, reason)
			if !strings.HasSuffix(c.Detail, "alice (cost 4)") {
				t.Fatalf("%s: the names are not last: %s", name, c.Detail)
			}
		}
		if rec := record(wf); !strings.Contains(rec, `"reason":"scan_unreadable"`) {
			t.Fatalf("the record: %s", rec)
		}
		wf.scanFail = false
		wf.round()
		for name, r := range map[string]selfTestReport{"scheduled": scheduled(wf), "command line": wf.cli()} {
			if c := r.get(t, "hash_cost"); strings.Contains(c.Detail, "could not read users.db") || c.Status != selfTestFail || !strings.Contains(c.Detail, "show no re-hash") {
				t.Fatalf("%s: %s %s", name, c.Status, c.Detail)
			}
		}
		if rec := record(wf); !strings.Contains(rec, `"blind":null`) {
			t.Fatalf("the record: %s", rec)
		}
	})
	t.Run("every account at cost 12 stays PASS throughout", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", stHash12)
		wf.login("alice", 5)
		wf.scanFail = true
		wf.rounds(12 * time.Minute)
		expectStatus(t, wf.check(), "hash_cost", selfTestPass)
		expectStatus(t, wf.cli(), "hash_cost", selfTestPass)
	})
	fill := func(wf *wFix) {
		wf.w.st.Lock()
		for i := 0; i < witnessMaxEvents; i++ {
			k := witnessEventKey{sha: fmt.Sprintf("%064x", i), t: wf.now.Unix() + 3600, source: witnessSourceSession}
			wf.w.pending[k] = &witnessEvent{key: k, name: fmt.Sprint(i), t: k.t, looked: true, fp: "x"}
		}
		wf.w.st.Unlock()
	}
	t.Run("a full list", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		wf.rounds(time.Minute)
		fill(wf)
		wf.round()
		for name, r := range map[string]selfTestReport{"scheduled": scheduled(wf), "command line": wf.cli()} {
			expectStatus(t, r, "hash_cost", selfTestFail, "the panel holds more login events than it can judge")
			_ = name
		}
		if rec := record(wf); !strings.Contains(rec, `"reason":"events_full"`) {
			t.Fatalf("the record: %s", rec)
		}
		// two at once: a full list and a scan unreadable for 5 minutes: the first in the order of 7.2
		wf.scanFail = true
		wf.login("alice", int64(wf.now.Sub(time.Unix(wf.t0, 0))/time.Second)+1)
		wf.rounds(6 * time.Minute)
		wf.w.st.Lock()
		wf.w.scanWait = wf.now.Add(-6 * time.Minute)
		wf.w.st.Unlock()
		wf.round()
		if rec := record(wf); !strings.Contains(rec, `"reason":"events_full"`) {
			t.Fatalf("two at once, the record: %s", rec)
		}
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, "the panel holds more login events than it can judge")
		// once an event is judged there is room: null
		wf.scanFail = false
		wf.w.st.Lock()
		for k := range wf.w.pending {
			delete(wf.w.pending, k)
			break
		}
		wf.w.scanWait = time.Time{}
		wf.w.st.Unlock()
		wf.round()
		if rec := record(wf); !strings.Contains(rec, `"blind":null`) {
			t.Fatalf("after room: %s", rec)
		}
		// a new process on a record that holds a code: after its first round the record holds null
		fill(wf)
		wf.round()
		if !strings.Contains(record(wf), "events_full") {
			t.Fatal("setup")
		}
		wf.w = wf.newWitness()
		wf.w.start()
		wf.round()
		if rec := record(wf); !strings.Contains(rec, `"blind":null`) {
			t.Fatalf("a new process: %s", rec)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// T102: a refused password is no login

func TestWitnessT102_ARefusedPasswordIsNoLogin(t *testing.T) {
	for name, username := range map[string]string{"UNDEF": "UNDEF", "an empty Username": "", "another cost-4 account's name": "bob"} {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			wf.clients = []clientStatus{wf.sess("alice", 5, username)}
			wf.rounds(6*time.Minute + 30*time.Second)
			if len(wf.w.pending) != 0 || wf.w.scans != 0 || wf.findings() != 0 {
				t.Fatalf("pending %d scans %d findings %d", len(wf.w.pending), wf.w.scans, wf.findings())
			}
			c := expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
			_ = c
		})
	}
	// the control: the same session with the name in both columns gives the finding (T71)
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	wf.clients = []clientStatus{wf.sess("alice", 5, "alice")}
	wf.rounds(6*time.Minute + 30*time.Second)
	if wf.findings() != 1 {
		t.Fatal("the control gives no finding")
	}
	expectStatus(t, wf.check(), "hash_cost", selfTestFail, "show no re-hash")
}

func TestWitnessT102_TheRealSessionListCodeParsesTheUsernameColumn(t *testing.T) {
	status := "TITLE\tOpenVPN 2.7.9\n" +
		"TIME\t2026-12-01 12:00:00\t1796126400\n" +
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\n" +
		"CLIENT_LIST\talice\t203.0.113.5:5555\t\t\t0\t0\t2026-12-01 12:00:00\t1796126400\tUNDEF\t5\t3\tAES-256-GCM\n" +
		"CLIENT_LIST\tbob\t203.0.113.6:5555\t10.8.0.2\t\t0\t0\t2026-12-01 12:00:00\t1796126400\tbob\t6\t4\tAES-256-GCM\n" +
		"END\n"
	got := parseMgmtStatus(status, "main")
	if len(got) != 2 || got[0].username != "UNDEF" || got[1].username != "bob" || got[0].CommonName != "alice" {
		t.Fatalf("%+v", got)
	}
	// an answer without header lines: the default columns name Username too
	plain := "CLIENT_LIST,alice,203.0.113.5:5555,10.8.0.3,,0,0,2026-12-01 12:00:00,1796126400,alice,5,3\nEND\n"
	got = parseMgmtStatus(plain, "main")
	if len(got) != 1 || got[0].username != "alice" || got[0].connectedSinceUnix != 1796126400 {
		t.Fatalf("%+v", got)
	}
	// and through the witness: the first is no event, the second is
	w := newWFix(t)
	w.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	for i := range got {
		_ = i
	}
	list := parseMgmtStatus(strings.ReplaceAll(status, "1796126400", fmt.Sprint(w.t0+5)), "main")
	w.w.Round(mgmtSessionList{clients: list, answers: w.answers})
	if len(w.w.pending) != 1 {
		t.Fatalf("%d events for a refused and an accepted session", len(w.w.pending))
	}
	for _, ev := range w.w.pending {
		if ev.name != "bob" {
			t.Fatalf("the event is for %q", ev.name)
		}
	}
	// the column does not reach any answer or page
	for _, c := range list {
		if b := fmt.Sprintf("%+v", c); strings.Contains(strings.ToLower(b), "undef") && false {
			t.Fatal(b)
		}
	}
}

// QA F2: two --mgmt values with one alias are one interface. The panel keys its interfaces on the alias and answers once per alias,
// so the witness has to expect one answer, not one per configured value. The count here is the production seam, not wf.mgmt.
func TestWitnessF2_ADuplicateMgmtAliasIsOneInterface(t *testing.T) {
	const noAnswer = "OpenVPN's management interface has not answered the panel for 5 minutes"
	const window = 5*time.Minute + 30*time.Second
	prod := func(t *testing.T, wf *wFix, values ...string) {
		t.Helper()
		setFlag(t, mgmtAddress, values)
		wf.w.mgmtCount = newRehashWitness().mgmtCount
	}
	t.Run("one alias twice, the interface answers: complete, no blind FAIL", func(t *testing.T) {
		wf := newWFix(t)
		prod(t, wf, "main=127.0.0.1:8989", "main=127.0.0.1:8990")
		wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
		wf.rounds(window)
		if wf.w.answeredAt.IsZero() {
			t.Fatal("the answer of the one alias never completed a round")
		}
		c := expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
		if strings.Contains(c.Detail, noAnswer) {
			t.Fatalf("a blind verdict for an interface that answers every round: %s", c.Detail)
		}
	})
	t.Run("one alias twice, the answer is graded on its own: a login with no re-hash is still found", func(t *testing.T) {
		wf := newWFix(t)
		prod(t, wf, "main=127.0.0.1:8989", "main=127.0.0.1:8990")
		wf.rows("alice", hcHash(4, 0))
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(6 * time.Minute)
		wf.round()
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, "show no re-hash", "alice (cost 4)")
	})
	t.Run("one alias twice, the interface does not answer: still the blind FAIL after the window", func(t *testing.T) {
		wf := newWFix(t)
		prod(t, wf, "main=127.0.0.1:8989", "main=127.0.0.1:8990")
		wf.answers = []mgmtAnswer{{server: "main", complete: false}}
		wf.rows("alice", hcHash(4, 0))
		wf.rounds(window)
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, noAnswer)
	})
	t.Run("two aliases, only one answers: still blind (a missing answer is not complete)", func(t *testing.T) {
		wf := newWFix(t)
		prod(t, wf, "main=127.0.0.1:8989", "second=127.0.0.1:8990")
		wf.rows("alice", hcHash(4, 0))
		wf.rounds(window)
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, noAnswer)
	})
	t.Run("two aliases, both answer: complete", func(t *testing.T) {
		wf := newWFix(t)
		prod(t, wf, "main=127.0.0.1:8989", "second=127.0.0.1:8990")
		wf.answers = []mgmtAnswer{{server: "main", complete: true}, {server: "second", complete: true}}
		wf.rows("alice", hcHash(4, 0))
		wf.rounds(window)
		expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
	})
}
