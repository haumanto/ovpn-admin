package main

// Tests of the log source of the session witness (SPEC 7.9): T85 to T90, the log parts of T93, T96, T98 and T100.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	wLineSpool = "openvpn-user: warning: the password hash of %q was not re-made at cost 12: attempt to write a readonly database; it could not be spooled either: open /etc/openvpn/easyrsa/pki/users.db.rehash/.tmp-2040026001: read-only file system\n"
	wLineHash  = "openvpn-user: warning: the password hash of %q was not re-made at cost 12: bcrypt: password length exceeds 72 bytes\n"
)

func (wf *wFix) appendLog(s string) {
	wf.t.Helper()
	f, err := os.OpenFile(wf.logFile, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	stMust(wf.t, err)
	_, err = f.WriteString(s)
	stMust(wf.t, err)
	stMust(wf.t, f.Close())
}

func (wf *wFix) logSize() int64 {
	fi, err := os.Stat(wf.logFile)
	stMust(wf.t, err)
	return fi.Size()
}

const wLogFinding = "the login hook warned that it could not raise the hash of 1 of the 1 accounts below bcrypt cost 12, and there is no raised hash, no spool entry and no report. The reason is in OpenVPN's log, line 'openvpn-user: warning'. " +
	wFindingFix + ". Accounts: alice (cost 4)"

func TestWitnessT85_AWarningLineProducesAFinding(t *testing.T) {
	for name, line := range map[string]string{"both writes failed": wLineSpool, "the new hash could not be made": wLineHash} {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			wf.rows("alice", hcHash(4, 0))
			wf.at(10 * time.Second)
			wf.round() // the first read of the log
			wf.appendLog(fmt.Sprintf(line, "alice"))
			wf.at(40 * time.Second)
			wf.round() // no session, no wait: judged in the round that reads the line
			c := expectStatus(t, wf.check(), "hash_cost", selfTestFail)
			if c.Detail != wLogFinding {
				t.Fatalf("%s\nwant\n%s", c.Detail, wLogFinding)
			}
			if f := wf.w.findings[rehashSHA("alice")]; len(f.Sources) != 1 || f.Sources[0] != "log" {
				t.Fatalf("sources %v", f.Sources)
			}
		})
	}
	// on the hook side: both format strings of the vendored tool start with the words the panel matches
	for _, file := range []string{"commands.go", "rehash_spool.go"} {
		src, err := os.ReadFile(filepath.Join("third_party", "openvpn-user", "src", file))
		stMust(t, err)
		if !strings.Contains(string(src), `"`+witnessLogPrefix+`%q`+witnessLogMiddle+`%d: `) {
			t.Errorf("%s does not hold the warning line the witness matches", file)
		}
	}
}

func TestWitnessT86_SeenTwiceIsOneFinding(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	// the current file and the copy .1 hold the line; .2 is the older copy that gives the line of .1 its time
	line := fmt.Sprintf(wLineSpool, "alice")
	stMust(t, os.WriteFile(wf.logFile+".2", nil, 0o600))
	stMust(t, os.WriteFile(wf.logFile+".1", []byte(line), 0o600))
	stMust(t, os.WriteFile(wf.logFile, []byte(line), 0o600))
	old := time.Unix(wf.t0, 0).Add(-3 * time.Hour)
	stMust(t, os.Chtimes(wf.logFile+".2", old, old))
	stMust(t, os.Chtimes(wf.logFile+".1", old.Add(time.Hour), old.Add(time.Hour)))
	wf.login("alice", 5)
	wf.events = []auditEvent{{Time: wf.t0 + 5, Event: auditEventAuthOK, Username: "alice"}}
	wf.at(10 * time.Second)
	wf.round()
	if wf.findings() != 1 {
		t.Fatalf("%d findings after the replay", wf.findings())
	}
	wf.at(6 * time.Minute)
	wf.round()
	if wf.findings() != 1 {
		t.Fatalf("%d findings", wf.findings())
	}
	f := wf.w.findings[rehashSHA("alice")]
	if len(f.Sources) != 3 {
		t.Fatalf("sources %v", f.Sources)
	}
	r := wf.check()
	c := expectStatus(t, r, "hash_cost", selfTestFail)
	if strings.Count(c.Detail, "alice") != 1 || len(r.hash.rehashFailedAccounts()) != 1 {
		t.Fatalf("%s", c.Detail)
	}
}

func TestWitnessT87_ARaisedHashGivesNothing(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", stHash12)
	stMust(t, os.WriteFile(filepath.Join(wf.spool, rehashSpoolEntryName("alice")), []byte("{}"), 0o600)) // an entry waits for alice
	wf.at(10 * time.Second)
	wf.round()
	wf.appendLog(fmt.Sprintf(wLineSpool, "bob") + fmt.Sprintf(wLineSpool, "alice"))
	wf.at(40 * time.Second)
	wf.round()
	if wf.findings() != 0 {
		t.Fatal("a finding for a raised hash or an account whose entry waits")
	}
	expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
}

func TestWitnessT88_ARotatedCopyIsStillRead(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.at(10 * time.Second)
	wf.round()
	wf.appendLog(fmt.Sprintf(wLineSpool, "alice"))
	// the rotation: copy, then empty (setup/configure.sh)
	data, _ := os.ReadFile(wf.logFile)
	stMust(t, os.WriteFile(wf.logFile+".1", data, 0o600))
	stMust(t, os.Truncate(wf.logFile, 0))
	wf.at(40 * time.Second)
	wf.round()
	if wf.findings() != 1 {
		t.Fatal("the line in the rotated copy was lost")
	}
	// a last line with no line break gives nothing until the break comes
	wf2 := newWFix(t)
	wf2.rows("alice", hcHash(4, 0))
	wf2.at(10 * time.Second)
	wf2.round()
	wf2.appendLog(strings.TrimSuffix(fmt.Sprintf(wLineSpool, "alice"), "\n"))
	wf2.at(40 * time.Second)
	wf2.round()
	if wf2.findings() != 0 {
		t.Fatal("a line without a line break was read")
	}
	wf2.appendLog("\n")
	wf2.at(70 * time.Second)
	wf2.round()
	if wf2.findings() != 1 {
		t.Fatal("the finished line was not read")
	}
}

func TestWitnessT89_AMissingLogIsFailWithDebt(t *testing.T) {
	cases := map[string]struct {
		setup func(wf *wFix)
		what  string
	}{
		"no path":             {func(wf *wFix) { wf.logFile = "" }, "none is configured"},
		"the file is missing": {func(wf *wFix) { wf.logFile = filepath.Join(wf.state, "no-such.log") }, "it does not exist"},
		"the file cannot be read": {func(wf *wFix) {
			wf.logFile = filepath.Join(wf.state, "dir.log")
			stMust(t, os.Mkdir(wf.logFile, 0o700))
		}, "it cannot be read"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			tc.setup(wf)
			wf.rows("alice", hcHash(4, 0))
			wf.rounds(5*time.Minute + 30*time.Second)
			c := expectStatus(t, wf.check(), "hash_cost", selfTestFail,
				"cannot prove the re-hash works: the panel cannot read OpenVPN's log ("+tc.what+"), so a warning of the login hook would not be seen",
				"Fix: set --state.dir (OVPN_STATE_DIR) or --selftest.openvpn-log to the log of the openvpn container.")
			if !strings.HasSuffix(c.Detail, "1 of 1 accounts hold a password hash below bcrypt cost 12: alice (cost 4)") {
				t.Fatalf("the names are not last: %s", c.Detail)
			}
			wf.rows("alice", stHash12)
			expectStatus(t, wf.check(), "hash_cost", selfTestPass)
		})
	}
	// the record carries it to the command line
	wf := newWFix(t)
	wf.logFile = filepath.Join(wf.state, "no-such.log")
	wf.rows("alice", hcHash(4, 0))
	wf.rounds(5*time.Minute + 30*time.Second)
	expectStatus(t, wf.cli(), "hash_cost", selfTestFail, "cannot prove the re-hash works")
}

func TestWitnessT90_ANameThatMimicsTheLineFailsNobody(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", stHash12, "bob", stHash12)
	hook := hcLogHook(t)
	inner := fmt.Sprintf(wLineSpool, "bob")
	wf.at(10 * time.Second)
	wf.round()
	// once inside a line of OpenVPN, once as a line of its own (a client chose the name)
	wf.appendLog("2026-12-01 12:00:05 203.0.113.5:5555 TLS Auth Error: user name '" + strings.TrimSuffix(inner, "\n") + "' failed\n" + inner)
	wf.at(40 * time.Second)
	wf.round()
	if wf.findings() != 0 {
		t.Fatal("a finding for an account at cost 12")
	}
	expectStatus(t, wf.check(), "hash_cost", selfTestPass)
	for _, e := range hook.AllEntries() {
		if strings.Contains(e.Message, "was not re-made") {
			t.Fatalf("a byte of the line is in the log: %s", e.Message)
		}
	}
	// 100,000 matching lines: the round ends and reads at most 4 MiB
	var b strings.Builder
	for i := 0; i < 100000; i++ {
		b.WriteString(fmt.Sprintf(wLineSpool, fmt.Sprintf("ghost%06d", i)))
	}
	before := wf.logSize()
	wf.appendLog(b.String())
	pos := func() int64 { wf.w.st.RLock(); defer wf.w.st.RUnlock(); return wf.w.logRead }
	start := pos()
	wf.at(70 * time.Second)
	done := make(chan struct{})
	go func() { wf.round(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the round did not end")
	}
	if read := pos() - start; read > witnessLogRoundBytes || read <= 0 || wf.logSize()-before <= witnessLogRoundBytes {
		t.Fatalf("the round read %d bytes of %d", read, wf.logSize()-before)
	}
	// the rest is read in the next rounds, which also end
	for i := 0; i < 8 && pos() < wf.logSize(); i++ {
		wf.advance(28 * time.Second)
		wf.round()
	}
	if pos() != wf.logSize() {
		t.Fatalf("the log was not read to its end: %d of %d", pos(), wf.logSize())
	}
}

func TestWitnessT93_AWarningLineIsJudgedAtOnceWhateverElseWasWritten(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.at(10 * time.Second)
	wf.round()
	wf.rows("alice", hcHash(4, 0), "newbie", hcHash(4, 3)) // a new account between the previous read and this one
	wf.appendLog(fmt.Sprintf(wLineSpool, "alice"))
	wf.at(40 * time.Second)
	wf.round()
	if _, ok := wf.w.findings[rehashSHA("alice")]; !ok || len(wf.w.findings) != 1 || wf.undecidedTotal() != 0 {
		t.Fatalf("findings %v undecided %v", wf.w.findings, wf.w.undecided)
	}
}

func TestWitnessT98_AWarningLineIsReadAgainWithTheSameT(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.at(10 * time.Second)
	wf.round()
	prevAt := wf.now.Unix()
	posBefore := wf.logSize()
	wf.appendLog("some other line\n" + fmt.Sprintf(wLineSpool, "alice"))
	wf.at(40 * time.Second)
	good := wf.tools.hashOut
	wf.hc_failScan(false)
	wf.round()
	if wf.findings() != 0 {
		t.Fatal("a finding from a scan that failed")
	}
	wf.w.st.RLock()
	read, at := wf.w.logRead, wf.w.logAt
	wf.w.st.RUnlock()
	if read != posBefore+int64(len("some other line\n")) || at.Unix() != prevAt {
		t.Fatalf("the saved position %d (want %d), time %v (want %d): it moved past the line", read, posBefore+int64(len("some other line\n")), at, prevAt)
	}
	wf.tools.sqliteCode, wf.tools.hashOut = 0, good
	wf.at(70 * time.Second)
	wf.round()
	f, ok := wf.w.findings[rehashSHA("alice")]
	if !ok || f.T != prevAt {
		t.Fatalf("finding %+v, want t %d", f, prevAt)
	}
}

func TestWitnessT100_ARestartLosesWhatWasPendingAndSaysSo(t *testing.T) {
	for _, slave := range []bool{false, true} {
		t.Run(fmt.Sprintf("slave=%v", slave), func(t *testing.T) {
			wf := newWFix(t)
			wf.slave = slave
			wf.rows("alice", hcHash(4, 0))
			wf.login("alice", 5)
			wf.at(10 * time.Second)
			wf.round()                                     // the session is noted with its first look; the record is written, the log position with it
			wf.appendLog(fmt.Sprintf(wLineSpool, "alice")) // a warning line before the restart that no round has read
			hook := hcLogHook(t)
			wf.at(60 * time.Second)
			wf.w = wf.newWitness() // the restart
			wf.w.start()
			starts := 0
			longLine := false
			for _, e := range hook.AllEntries() {
				if strings.Contains(e.Message, "rehash witness: logins before this start are not judged by session or event line") {
					starts++
					longLine = strings.Contains(e.Message, "warning line")
				}
			}
			if starts != 1 || longLine != slave {
				t.Fatalf("start lines %d, mentions the warning line %v (slave %v)", starts, longLine, slave)
			}
			wf.at(3 * time.Minute)
			wf.round() // the same session is still up: it began before this process, so it is no event
			wf.at(6 * time.Minute)
			wf.round()
			if len(wf.w.pending) != 0 {
				t.Fatalf("%d events held", len(wf.w.pending))
			}
			if slave {
				if wf.findings() != 0 || wf.w.undecided["before the apply record"] != 1 {
					t.Fatalf("slave: findings %d undecided %v", wf.findings(), wf.w.undecided)
				}
				expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
			} else {
				f := wf.w.findings[rehashSHA("alice")]
				if len(f.Sources) != 1 || f.Sources[0] != "log" {
					t.Fatalf("master: sources %v", f.Sources)
				}
				expectStatus(t, wf.check(), "hash_cost", selfTestFail)
			}
		})
	}
	// the session alone, with no warning line: a restart makes it WARN and not FAIL
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0))
	wf.login("alice", 5)
	wf.at(10 * time.Second)
	wf.round()
	wf.at(60 * time.Second)
	wf.w = wf.newWitness()
	wf.w.start()
	wf.at(6 * time.Minute)
	wf.round()
	expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
}
