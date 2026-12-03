package main

// Tests of the first read of OpenVPN's log (SPEC 7.9, "Only what is new"): a process with no saved position reads the copies and the
// current file once. A warning line that was in the log before that read is judged on a master and given up on a slave. Stage B of the
// spec (Platform card t_ee25b03a, B1 to B3) found that a master did not judge it: the one file of a log that was never rotated is the
// oldest file, and the full read dropped the oldest file.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// wStageBLines are the two lines Stage B found in OpenVPN's log (log lines 98 and 99 of diag-b2-1.txt, byte for byte): the first is the
// warning line the witness reads, the second is the line of the failed report, which it does not.
func wStageBLines(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/rehash_log_stageB_b2_lines.txt")
	stMust(t, err)
	s := string(b)
	if strings.Count(s, "\n") != 2 || !strings.HasPrefix(s, "openvpn-user: warning: the password hash of \"alice\" was not re-made at cost 12: ") {
		t.Fatalf("the Stage B lines are not what they were: %q", s)
	}
	return s
}

// wOpenvpnNoise is what OpenVPN's own lines look like in front of the hook's: they must not match.
const wOpenvpnNoise = "Thu Dec  3 22:39:50 2026 TCP connection established with [AF_INET]172.18.0.4:51234\n" +
	"Thu Dec  3 22:39:50 2026 172.18.0.4:51234 TLS: Initial packet from [AF_INET]172.18.0.4:51234, sid=0a1b2c3d 4e5f6071\n"

// wFirstRead puts the lines in a log that no witness has read and runs the first round of a fresh witness: no record, no saved position.
func wFirstRead(t *testing.T, slave bool, accounts ...string) *wFix {
	t.Helper()
	wf := newWFix(t)
	wf.slave = slave
	wf.rows(accounts...)
	stMust(t, os.WriteFile(wf.logFile, []byte(wOpenvpnNoise+wStageBLines(t)+wOpenvpnNoise), 0o600))
	if wf.w.logHave {
		t.Fatal("the fixture's witness has a saved position")
	}
	wf.at(10 * time.Second)
	wf.round()
	return wf
}

func TestWitnessFirstRead_MasterJudgesAWarningLineThatWasInTheLogBeforeTheFirstRead(t *testing.T) {
	wf := wFirstRead(t, false, "alice", hcHash(4, 0))
	if wf.findings() != 1 {
		t.Fatalf("%d findings after the first round; the line was in the log before it", wf.findings())
	}
	f := wf.w.findings[rehashSHA("alice")]
	if len(f.Sources) != 1 || f.Sources[0] != "log" {
		t.Fatalf("sources %v, want [log]", f.Sources)
	}
	// t is a lower bound and is not made up from the line or the clock: it is valid in the record (above zero) and no later than the read
	if f.T <= 0 || f.T > wf.t0 {
		t.Fatalf("t %d: not a lower bound of the line (first read at %d)", f.T, wf.t0)
	}
	c := expectStatus(t, wf.check(), "hash_cost", selfTestFail)
	if c.Detail != wLogFinding {
		t.Fatalf("%s\nwant\n%s", c.Detail, wLogFinding)
	}
	// the record the round saved is valid for every other process, and it says FAIL there too
	wf.w.save(wf.now, true)
	wf.w.st.RLock()
	read := wf.w.logRead
	wf.w.st.RUnlock()
	if read != wf.logSize() {
		t.Fatalf("saved position %d, the log is %d bytes", read, wf.logSize())
	}
	expectStatus(t, wf.cli(), "hash_cost", selfTestFail)
}

func TestWitnessFirstRead_SlaveStillGivesUpALineOlderThanItsStart(t *testing.T) {
	wf := wFirstRead(t, true, "alice", hcHash(4, 0))
	if wf.findings() != 0 {
		t.Fatal("a slave made a finding from a line that was in the log before its first read")
	}
	if wf.w.undecided["before the apply record"] != 1 || wf.undecidedTotal() != 1 {
		t.Fatalf("undecided %v, want one 'before the apply record'", wf.w.undecided)
	}
	expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
	// what is written after that first read is read as before: judged, with the slave's own rules
	wf.appendLog(fmt.Sprintf(wLineSpool, "alice"))
	wf.at(40 * time.Second)
	wf.round()
	if wf.findings() != 1 {
		t.Fatalf("%d findings for a line written after the first read", wf.findings())
	}
}

func TestWitnessFirstRead_TheOtherRulesHold(t *testing.T) {
	t.Run("an account at cost 12 gives no finding", func(t *testing.T) {
		wf := wFirstRead(t, false, "alice", stHash12)
		if wf.findings() != 0 || wf.undecidedTotal() != 0 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
		expectStatus(t, wf.check(), "hash_cost", selfTestPass)
	})
	t.Run("an account that no longer exists gives none", func(t *testing.T) {
		wf := wFirstRead(t, false, "bob", hcHash(4, 0))
		if wf.findings() != 0 || wf.undecidedTotal() != 0 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	t.Run("an entry that waits for the account gives none", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(filepath.Join(wf.spool, rehashSpoolEntryName("alice")), []byte("{}"), 0o600))
		stMust(t, os.WriteFile(wf.logFile, []byte(wStageBLines(t)), 0o600))
		wf.at(10 * time.Second)
		wf.round()
		if wf.findings() != 0 {
			t.Fatal("a finding for an account whose entry waits")
		}
	})
	t.Run("the line of the failed report is no event", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		lines := strings.SplitAfter(wStageBLines(t), "\n")
		stMust(t, os.WriteFile(wf.logFile, []byte(lines[1]), 0o600))
		wf.at(10 * time.Second)
		wf.round()
		if wf.findings() != 0 {
			t.Fatal("the failed-report line made a finding")
		}
	})
	t.Run("the log is not read again from its start in the next round", func(t *testing.T) {
		wf := wFirstRead(t, false, "alice", hcHash(4, 0))
		scans := wf.w.scans
		wf.at(40 * time.Second)
		wf.round()
		wf.at(68 * time.Second)
		wf.round()
		if wf.w.scans != scans {
			t.Fatalf("scans %d, was %d: the old line was read again", wf.w.scans, scans)
		}
		// a line for another account, written after the first read, is the only one the next round reads
		wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
		wf.appendLog(fmt.Sprintf(wLineHash, "bob"))
		wf.at(100 * time.Second)
		wf.round()
		if wf.findings() != 2 || wf.w.scans != scans+1 {
			t.Fatalf("findings %d scans %d (was %d)", wf.findings(), wf.w.scans, scans)
		}
	})
	t.Run("a scan that fails does not move the position past the line", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(wf.logFile, []byte(wOpenvpnNoise+wStageBLines(t)), 0o600))
		good := wf.tools.hashOut
		wf.at(10 * time.Second)
		wf.hc_failScan(false)
		wf.round()
		wf.w.st.RLock()
		have, read := wf.w.logHave, wf.w.logRead
		wf.w.st.RUnlock()
		if wf.findings() != 0 || have || read != 0 {
			t.Fatalf("findings %d, position kept %v at %d: the line was passed unjudged", wf.findings(), have, read)
		}
		wf.tools.sqliteCode, wf.tools.hashOut = 0, good
		wf.at(40 * time.Second)
		wf.round()
		if wf.findings() != 1 {
			t.Fatalf("%d findings: the line was not read again", wf.findings())
		}
		wf.w.st.RLock()
		read = wf.w.logRead
		wf.w.st.RUnlock()
		if read != wf.logSize() {
			t.Fatalf("position %d, the log is %d bytes", read, wf.logSize())
		}
	})
}

func TestWitnessFirstRead_TheCopiesAreReadOldestFirstAndTheOldestIsJudgedOnAMaster(t *testing.T) {
	// .2 holds a line for alice, .1 one for bob, the current file one for carol; .2 is the oldest file and has no older copy to date it
	build := func(t *testing.T, slave bool) *wFix {
		wf := newWFix(t)
		wf.slave = slave
		wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "carol", hcHash(4, 2))
		stMust(t, os.WriteFile(wf.logFile+".2", []byte(fmt.Sprintf(wLineSpool, "alice")), 0o600))
		stMust(t, os.WriteFile(wf.logFile+".1", []byte(fmt.Sprintf(wLineSpool, "bob")), 0o600))
		stMust(t, os.WriteFile(wf.logFile, []byte(fmt.Sprintf(wLineSpool, "carol")), 0o600))
		old := time.Unix(wf.t0, 0).Add(-3 * time.Hour)
		stMust(t, os.Chtimes(wf.logFile+".2", old, old))
		stMust(t, os.Chtimes(wf.logFile+".1", old.Add(time.Hour), old.Add(time.Hour)))
		wf.at(10 * time.Second)
		return wf
	}
	t.Run("master", func(t *testing.T) {
		wf := build(t, false)
		hits, _, _, ok := wf.w.readLog(wf.now)
		if !ok || len(hits) != 3 {
			t.Fatalf("ok %v, hits %+v", ok, hits)
		}
		// oldest first: the copies .9 to .1, then the current file; times: no bound, the time of .2, the time of .1
		want := []string{"alice", "bob", "carol"}
		for i, h := range hits {
			if h.name != want[i] {
				t.Fatalf("hit %d is %q, want %q (%+v)", i, h.name, want[i], hits)
			}
		}
		if !(hits[0].t > 0 && hits[0].t < hits[1].t && hits[1].t < hits[2].t) || hits[1].t != wf.t0-3*3600 || hits[2].t != wf.t0-2*3600 {
			t.Fatalf("times %d %d %d: a line of a copy is dated by the copy before it, and the oldest has no date, not an invented one", hits[0].t, hits[1].t, hits[2].t)
		}
		if hits[0].off != -1 || hits[1].off != -1 || hits[2].off != 0 {
			t.Fatalf("offsets %d %d %d", hits[0].off, hits[1].off, hits[2].off)
		}
		// (readLog above took its lock and did not commit: a real round does)
		wf.w.logHave = false
		wf.round()
		if wf.findings() != 3 {
			t.Fatalf("%d findings, want 3", wf.findings())
		}
	})
	t.Run("slave", func(t *testing.T) {
		wf := build(t, true)
		wf.round()
		if wf.findings() != 0 || wf.w.undecided["before the apply record"] != 3 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
}

func TestWitnessFirstRead_TheBudgetOf4MiBStillHolds(t *testing.T) {
	filler := strings.Repeat("Thu Dec  3 22:39:50 2026 a line of OpenVPN that is of no interest to the witness, padded.....\n", 1)
	n := (witnessLogRoundBytes + 4096) / len(filler)
	pad := strings.Repeat(filler, n)
	line := fmt.Sprintf(wLineSpool, "alice")
	t.Run("a line beyond the newest 4 MiB is not read", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(wf.logFile, []byte(line+pad), 0o600))
		wf.at(10 * time.Second)
		wf.round()
		if wf.findings() != 0 {
			t.Fatal("a line outside the budget was read")
		}
	})
	t.Run("a line inside it is", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(wf.logFile, []byte(pad+line), 0o600))
		wf.at(10 * time.Second)
		wf.round()
		if wf.findings() != 1 {
			t.Fatal("a line inside the budget was not read")
		}
	})
}
