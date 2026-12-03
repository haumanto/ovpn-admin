package main

// Tests of the apply interval of a slave (SPEC 7.2 and 7.4): T92, T94, T95 and T96.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// useApplyRecord makes the witness and the import code share one record, the way the process does.
func useApplyRecord(t *testing.T, wf *wFix) {
	t.Helper()
	old := rehashApply
	rehashApply = wf.apply
	t.Cleanup(func() { rehashApply = old })
	wf.w = wf.newWitness()
}

func useExtractFn(t *testing.T, fn func(archive, dir string) error) {
	t.Helper()
	old := extractCertsArchiveFn
	extractCertsArchiveFn = fn
	t.Cleanup(func() { extractCertsArchiveFn = old })
}

func (wf *wFix) slaveWith(rows ...string) {
	wf.slave = true
	wf.rows(rows...)
}

func TestWitnessT92_ARestoreAndASlavesApplyGiveNoFinding(t *testing.T) {
	t.Run("the value moved back", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", stHash12)
		wf.login("alice", 5)
		wf.at(10 * time.Second) // the first look sees cost 12
		wf.round()
		wf.at(3 * time.Minute)
		wf.rows("alice", hcHash(4, 0)) // a copy of the older database puts the cost-4 hash back
		wf.at(6 * time.Minute)
		wf.round()
		if wf.findings() != 0 || wf.w.undecided["value moved"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	apply := func(t *testing.T, at func(wf *wFix)) *wFix {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		at(wf)
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(6 * time.Minute)
		wf.round()
		return wf
	}
	t.Run("an apply closed at or after t", func(t *testing.T) {
		wf := apply(t, func(wf *wFix) { wf.at(7 * time.Second); wf.apply.begin(); wf.at(8 * time.Second); wf.apply.end() })
		if wf.findings() != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	t.Run("the control: an apply that closed in a second before t", func(t *testing.T) {
		wf := apply(t, func(wf *wFix) { wf.at(2 * time.Second); wf.apply.begin(); wf.at(4 * time.Second); wf.apply.end() })
		if wf.findings() != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, "show no re-hash")
	})
	t.Run("an apply that closes between the first look and the judgement", func(t *testing.T) {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(2 * time.Minute)
		wf.apply.begin()
		wf.apply.end()
		wf.at(6 * time.Minute)
		wf.round()
		if wf.findings() != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	// the log event: t is the time of the previous read, a lower bound
	logCase := func(t *testing.T, withApply bool) *wFix {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.at(10 * time.Second)
		wf.round() // the first read of the log
		if withApply {
			wf.at(20 * time.Second)
			wf.apply.begin()
			wf.at(21 * time.Second)
			wf.apply.end()
		}
		wf.appendLog(fmt.Sprintf(wLineSpool, "alice"))
		wf.at(40 * time.Second)
		wf.round()
		return wf
	}
	t.Run("a log line, an apply closed after the previous read", func(t *testing.T) {
		wf := logCase(t, true)
		if wf.findings() != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	t.Run("the control: a log line with no apply around", func(t *testing.T) {
		if wf := logCase(t, false); wf.findings() != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	t.Run("a master has no such rule", func(t *testing.T) {
		wf := newWFix(t)
		wf.rows("alice", hcHash(4, 0))
		wf.at(7 * time.Second)
		wf.apply.begin()
		wf.apply.end()
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(6 * time.Minute)
		wf.round()
		if wf.findings() != 1 {
			t.Fatal("a master ignored a login because of an apply record")
		}
	})
}

func TestWitnessT94_TheIntervalIsPublishedAtTheWriteNotAtTheReturn(t *testing.T) {
	failing := map[string]error{
		"the extraction fails half way":               errors.New("unexpected EOF"),
		"the verification after the extraction fails": errors.New("the rebuild is not confirmed"),
	}
	for name, e := range failing {
		t.Run(name, func(t *testing.T) {
			wf := newWFix(t)
			useApplyRecord(t, wf)
			useExtractFn(t, func(a, d string) error { return e })
			wf.slaveWith("alice", hcHash(4, 0))
			before := wf.apply.read()
			if err := extractCertsArchive("x", "y"); !errors.Is(err, e) {
				t.Fatalf("the error is %v", err)
			}
			after := wf.apply.read()
			if after.open != 0 || after.counter != before.counter+2 || after.newestEnd.IsZero() {
				t.Fatalf("%+v after %+v", after, before)
			}
		})
	}
	t.Run("a panic in the extraction closes the interval", func(t *testing.T) {
		wf := newWFix(t)
		useApplyRecord(t, wf)
		useExtractFn(t, func(a, d string) error { panic("boom") })
		func() {
			defer func() { _ = recover() }()
			_ = extractCertsArchive("x", "y")
		}()
		if r := wf.apply.read(); r.open != 0 || r.counter != 2 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("the judgement falls while the extraction has not returned", func(t *testing.T) {
		wf := newWFix(t)
		useApplyRecord(t, wf)
		wf.slaveWith("alice", hcHash(4, 0))
		release := make(chan struct{})
		inside := make(chan struct{})
		useExtractFn(t, func(a, d string) error { close(inside); <-release; return nil })
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		done := make(chan struct{})
		go func() { _ = extractCertsArchive("x", "y"); close(done) }()
		<-inside
		wf.at(6 * time.Minute)
		wf.round()
		if wf.findings() != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
		close(release)
		<-done
		if r := wf.apply.read(); r.open != 0 {
			t.Fatalf("%+v", r)
		}
	})
	// inside the scan: the scan seam fires the import seam while the scan runs
	scan := func(t *testing.T, around bool, fail bool, first bool) *wFix {
		wf := newWFix(t)
		useApplyRecord(t, wf)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.login("alice", 5)
		fire := func() {
			if around {
				wf.apply.begin()
				wf.apply.end()
			}
			wf.scanFail = fail
		}
		wf.at(10 * time.Second)
		if first {
			wf.scanHook = fire
		}
		wf.round()
		wf.scanHook = nil
		wf.scanFail = false
		wf.at(6 * time.Minute)
		if !first {
			wf.scanHook = fire
		}
		wf.round()
		return wf
	}
	t.Run("an apply inside the judgement scan", func(t *testing.T) {
		wf := scan(t, true, false, false)
		if wf.findings() != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
	})
	t.Run("an apply inside the first-look scan", func(t *testing.T) {
		wf := scan(t, true, false, true)
		if len(wf.w.pending) != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("pending %d undecided %v", len(wf.w.pending), wf.w.undecided)
		}
		wf.at(12 * time.Minute)
		wf.round()
		if wf.findings() != 0 {
			t.Fatal("a judgement was made 5 minutes later for an event that was undecided at once")
		}
		// a new session of that account is a new event
		wf.clients = append(wf.clients, wf.sess("alice", 13*60, "alice"))
		wf.at(13*time.Minute + 5*time.Second)
		wf.round()
		if len(wf.w.pending) != 1 {
			t.Fatalf("%d events for the new session", len(wf.w.pending))
		}
	})
	t.Run("a scan that fails while the apply is inside it", func(t *testing.T) {
		wf := scan(t, true, true, true)
		if len(wf.w.pending) != 0 || wf.w.undecided["apply interval"] != 1 || !wf.w.scanWait.IsZero() {
			t.Fatalf("pending %d undecided %v scanWait %v", len(wf.w.pending), wf.w.undecided, wf.w.scanWait)
		}
	})
	t.Run("the control: no apply around the two scans", func(t *testing.T) {
		wf := scan(t, false, false, true)
		wf2 := scan(t, false, false, false)
		if wf.findings() != 1 || wf2.findings() != 1 {
			t.Fatalf("findings %d and %d", wf.findings(), wf2.findings())
		}
	})
}

// the import: an attempt that never wrote opens nothing (T95); a sync that wrote moves the counter once, in and out (T94)
func TestWitnessT95_AnAttemptThatNeverWroteOpensNothing(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	setup := func(t *testing.T, corrupt bool, manifest string) (*f5Fix, *applyRecord) {
		f := f5Setup(t, []string{"alice"}, master, manifest, corrupt, map[string]string{"alice": "old\n"})
		rec := newApplyRecord()
		old := rehashApply
		rehashApply = rec
		t.Cleanup(func() { rehashApply = old })
		return f, rec
	}
	moved := func(t *testing.T, name string, rec *applyRecord) {
		t.Helper()
		if r := rec.read(); r.counter != 0 || r.open != 0 || !r.newestEnd.IsZero() {
			t.Fatalf("%s: the apply record moved: %+v", name, r)
		}
	}
	t.Run("the archives are not both downloaded", func(t *testing.T) {
		f, rec := setup(t, false, f5Manifest(master))
		setFlag(t, masterHost, "http://127.0.0.1:1")
		f.slave.syncDataFromMaster()
		if f.succeeded() {
			t.Fatal("a sync with no master was recorded as a success")
		}
		moved(t, "download", rec)
	})
	t.Run("an archive fails its verification", func(t *testing.T) {
		f, rec := setup(t, true, f5Manifest(master))
		f.slave.syncDataFromMaster()
		moved(t, "verification", rec)
	})
	t.Run("the policy is refused", func(t *testing.T) {
		f, rec := setup(t, false, "")
		f.slave.syncDataFromMaster()
		moved(t, "policy", rec)
	})
	t.Run("a user lock is taken", func(t *testing.T) {
		f, rec := setup(t, false, f5Manifest(master))
		if !aclTryLockUser("alice") {
			t.Fatal("the lock is taken already")
		}
		defer aclUnlockUser("alice")
		f.slave.syncDataFromMaster()
		moved(t, "lock", rec)
	})
	t.Run("the control: a sync that writes moves the counter in and out", func(t *testing.T) {
		f, rec := setup(t, false, f5Manifest(master))
		f.slave.syncDataFromMaster()
		if r := rec.read(); r.counter != 2 || r.open != 0 || r.newestEnd.IsZero() {
			t.Fatalf("the sync did not publish its interval at the write: %+v (succeeded %v)", r, f.succeeded())
		}
	})
	_ = os.Getpid
	_ = filepath.Join
}

func TestWitnessT96_OverlapAHungWriteAndAFullReplay(t *testing.T) {
	t.Run("two applies that overlap", func(t *testing.T) {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.login("alice", 5)
		wf.at(10 * time.Second)
		wf.round()
		wf.at(time.Minute)
		wf.apply.begin()
		wf.at(2 * time.Minute)
		wf.apply.begin()
		wf.at(3 * time.Minute)
		wf.apply.end()
		wf.at(6 * time.Minute) // the judgement: the second is still open
		wf.round()
		if wf.findings() != 0 || wf.w.undecided["apply interval"] != 1 {
			t.Fatalf("findings %d undecided %v", wf.findings(), wf.w.undecided)
		}
		wf.apply.end()
		if r := wf.apply.read(); r.open != 0 {
			t.Fatalf("an apply stays open: %+v", r)
		}
	})
	t.Run("a hung write is blind, in the scheduled run and on the command line, and clears when it closes", func(t *testing.T) {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.apply.begin()
		open := wf.now
		wf.rounds(6*time.Minute + 30*time.Second)
		want := "cannot prove the re-hash works: the copy from the master has been writing users.db for 5 minutes"
		expectStatus(t, wf.check(), "hash_cost", selfTestFail, want)
		expectStatus(t, wf.cli(), "hash_cost", selfTestFail, want)
		rec, err := os.ReadFile(filepath.Join(wf.state, rehashWitnessFileName))
		stMust(t, err)
		if !strings.Contains(string(rec), `"reason":"apply_open"`) || !strings.Contains(string(rec), open.Add(5*time.Minute).UTC().Format(time.RFC3339)) {
			t.Fatalf("the record: %s", rec)
		}
		wf.apply.end()
		wf.round()
		rec, _ = os.ReadFile(filepath.Join(wf.state, rehashWitnessFileName))
		if !strings.Contains(string(rec), `"blind":null`) {
			t.Fatalf("the record: %s", rec)
		}
		expectStatus(t, wf.check(), "hash_cost", selfTestWarn)
		expectStatus(t, wf.cli(), "hash_cost", selfTestWarn)
	})
	t.Run("continuous time: overlapping applies are one open stretch", func(t *testing.T) {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.apply.begin() // A at 0
		wf.at(4 * time.Minute)
		wf.apply.begin() // B at 4, A closes at 8: B is open for 4 minutes, the count was above 0 for 8
		wf.at(8 * time.Minute)
		wf.apply.end()
		wf.at(9 * time.Minute)
		wf.round()
		if code, _ := wf.w.blindCode(wf.now); code != blindApplyOpen {
			t.Fatalf("not blind after %q", code)
		}
	})
	t.Run("an apply open for 4 minutes, a count back at 0, then a second one for 4 minutes: not blind", func(t *testing.T) {
		wf := newWFix(t)
		wf.slaveWith("alice", hcHash(4, 0))
		wf.apply.begin()
		wf.at(4 * time.Minute)
		wf.apply.end()
		wf.at(4*time.Minute + 10*time.Second)
		wf.apply.begin()
		wf.at(8*time.Minute + 10*time.Second)
		if code, _ := wf.w.blindCode(wf.now); code != "" {
			t.Fatalf("blind with %q", code)
		}
	})
	t.Run("a new process: the record is empty", func(t *testing.T) {
		if r := newApplyRecord().read(); r.open != 0 || r.counter != 0 || !r.newestEnd.IsZero() {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a replay: a slave judges neither line from before its start, a master judges both", func(t *testing.T) {
		for _, slave := range []bool{true, false} {
			wf := newWFix(t)
			wf.slave = slave
			wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			line := func(n string) string { return fmt.Sprintf(wLineSpool, n) }
			old := time.Unix(wf.t0, 0).Add(-2 * time.Hour)
			stMust(t, os.WriteFile(wf.logFile+".2", nil, 0o600)) // the oldest copy: it gives the line of .1 its time
			stMust(t, os.Chtimes(wf.logFile+".2", old, old))
			stMust(t, os.WriteFile(wf.logFile+".1", []byte(line("alice")), 0o600))
			stMust(t, os.Chtimes(wf.logFile+".1", old.Add(30*time.Minute), old.Add(30*time.Minute)))
			stMust(t, os.WriteFile(wf.logFile, []byte(line("bob")), 0o600))
			stMust(t, os.Chtimes(wf.logFile, old.Add(time.Hour), old.Add(time.Hour)))
			wf.at(10 * time.Second)
			wf.round()
			if slave {
				if wf.findings() != 0 || wf.w.undecided["before the apply record"] != 2 {
					t.Fatalf("slave: findings %d undecided %v", wf.findings(), wf.w.undecided)
				}
				wf.appendLog(line("alice")) // a line written after the first read: the finding
				wf.at(40 * time.Second)
				wf.round()
				if wf.findings() != 1 {
					t.Fatalf("slave: the new line gave %d findings", wf.findings())
				}
			} else if wf.findings() != 2 {
				t.Fatalf("master: %d findings, undecided %v", wf.findings(), wf.w.undecided)
			}
		}
	})
}
