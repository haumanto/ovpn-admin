package main

// Two more rules of the first read of OpenVPN's log (SPEC 7.9), found by QA on 9c40966 (t_282c6161, F2 and O1): a line that is still being
// written waits for the next round, and a file that cannot be dated dates nothing (it never gives a line a t of zero).

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// witnessPos is the saved position of the log witness.
func witnessPos(wf *wFix) (bool, int64) {
	wf.w.st.RLock()
	defer wf.w.st.RUnlock()
	return wf.w.logHave, wf.w.logRead
}

// A first read keeps a line that is still being written for the next round (SPEC 7.9, "Bounds": a last line with no line break waits
// for the next round). It saves the end of the last whole line of the current file, not the file's size: the rest of the line is then
// read with its start, once.
func TestWitnessFirstRead_APartlyWrittenLastLineWaitsForTheNextRound(t *testing.T) {
	partial := strings.TrimSuffix(strings.SplitAfter(wStageBLines(t), "\n")[0], "\n")
	run := func(t *testing.T, wf *wFix) {
		t.Helper()
		wf.at(10 * time.Second)
		wf.round()
		have, read := witnessPos(wf)
		if !have || read != int64(len(wOpenvpnNoise)) {
			t.Fatalf("after the first round: position kept %v at %d, want the end of the last whole line, %d (the file is %d bytes)", have, read, len(wOpenvpnNoise), wf.logSize())
		}
		if wf.findings() != 0 || wf.w.scans != 0 {
			t.Fatalf("a line with no line break was judged: findings %d scans %d", wf.findings(), wf.w.scans)
		}
		wf.appendLog("\n") // the writer finishes the line
		wf.at(40 * time.Second)
		wf.round()
		if wf.findings() != 1 || wf.w.scans != 1 {
			t.Fatalf("after the line was finished: findings %d scans %d, want the line judged once", wf.findings(), wf.w.scans)
		}
		if _, read := witnessPos(wf); read != wf.logSize() {
			t.Fatalf("position %d, the log is %d bytes", read, wf.logSize())
		}
		wf.at(68 * time.Second)
		wf.round()
		wf.at(96 * time.Second)
		wf.round()
		if wf.findings() != 1 || wf.w.scans != 1 {
			t.Fatalf("findings %d scans %d after two more rounds: the line was judged again", wf.findings(), wf.w.scans)
		}
	}
	t.Run("a log that was never rotated", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(wf.logFile, []byte(wOpenvpnNoise+partial), 0o600))
		run(t, wf)
	})
	t.Run("a log with a copy", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(wf.logFile+".1", []byte(wOpenvpnNoise), 0o600))
		old := time.Unix(wf.t0, 0).Add(-time.Hour)
		stMust(t, os.Chtimes(wf.logFile+".1", old, old))
		stMust(t, os.WriteFile(wf.logFile, []byte(wOpenvpnNoise+partial), 0o600))
		run(t, wf)
	})
	t.Run("a log that is only a line with no line break", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		stMust(t, os.WriteFile(wf.logFile, []byte(partial), 0o600))
		wf.at(10 * time.Second)
		wf.round()
		if have, read := witnessPos(wf); !have || read != 0 {
			t.Fatalf("position kept %v at %d, want 0: the line is not read yet", have, read)
		}
		wf.appendLog("\n")
		wf.at(40 * time.Second)
		wf.round()
		if wf.findings() != 1 || wf.w.scans != 1 {
			t.Fatalf("findings %d scans %d", wf.findings(), wf.w.scans)
		}
	})
}

// A copy that cannot be dated (a rotation took it away between the listing and the dating) dates nothing: the lines of the file after
// it get no bound, never a t of zero, which the record refuses (the whole record is then invalid and the command line says FAIL).
func TestWitnessFirstRead_ACopyThatCannotBeDatedGivesNoBoundNotZero(t *testing.T) {
	wf := newWFix(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "carol", hcHash(4, 2))
	stMust(t, os.WriteFile(wf.logFile+".2", []byte(fmt.Sprintf(wLineSpool, "alice")), 0o600))
	stMust(t, os.WriteFile(wf.logFile+".1", []byte(fmt.Sprintf(wLineSpool, "bob")), 0o600))
	stMust(t, os.WriteFile(wf.logFile, []byte(fmt.Sprintf(wLineSpool, "carol")), 0o600))
	old := time.Unix(wf.t0, 0).Add(-3 * time.Hour)
	stMust(t, os.Chtimes(wf.logFile+".2", old, old))
	stMust(t, os.Chtimes(wf.logFile+".1", old.Add(time.Hour), old.Add(time.Hour)))
	wf.at(10 * time.Second)

	// .1 is listed, then it is gone when it is dated: the stat of it fails; every other stat is the real one
	vanished := wf.logFile + ".1"
	real := witnessDateStat
	witnessDateStat = func(p string) (os.FileInfo, error) {
		if p == vanished {
			return nil, &os.PathError{Op: "stat", Path: p, Err: os.ErrNotExist}
		}
		return real(p)
	}
	t.Cleanup(func() { witnessDateStat = real })

	hits, _, _, ok := wf.w.readLog(wf.now)
	if !ok || len(hits) != 3 {
		t.Fatalf("ok %v, hits %+v", ok, hits)
	}
	// alice (.2): no older copy, no bound. bob (.1): dated by .2, which is fine. carol (current): dated by .1, which cannot be: no bound
	if hits[0].t != witnessNoBound || hits[1].t != wf.t0-3*3600 || hits[2].t != witnessNoBound {
		t.Fatalf("times %d %d %d, want %d %d %d", hits[0].t, hits[1].t, hits[2].t, witnessNoBound, wf.t0-3*3600, witnessNoBound)
	}

	// the round that made the record: it is valid, it loads, and the command line reads the findings from it
	wf.w.logHave = false
	wf.round()
	if wf.findings() != 3 {
		t.Fatalf("%d findings, want 3", wf.findings())
	}
	wf.w.save(wf.now, true)
	rec, ok := readWitnessRecord(wf.state, wf.now)
	if !ok || len(rec.findings) != 3 {
		t.Fatalf("the record did not load: ok %v", ok)
	}
	for k, f := range rec.findings {
		if f.T <= 0 {
			t.Fatalf("finding %s has t %d", k, f.T)
		}
	}
	expectStatus(t, wf.cli(), "hash_cost", selfTestFail)
}
