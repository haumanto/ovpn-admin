package main

// Tests of the fast fault alert (SPEC 5, T44 to T54): the applier loop with a stub command, a stub clock and the Telegram mock.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

const rfErrorText = "secret-stub-error /etc/very/private/path"

type rfFix struct {
	*hcFix
	a    *rehashSpoolApplier
	dir  string
	fail bool
	runs int
}

func newRfFix(t *testing.T) *rfFix {
	t.Helper()
	hc := newHcFix(t)
	r := &rfFix{hcFix: hc, dir: filepath.Join(hc.root, "spool-fault")}
	stMust(t, os.MkdirAll(r.dir, 0o700))
	r.a = &rehashSpoolApplier{dir: r.dir, now: func() time.Time { return hc.now }}
	r.a.run = func(ctx context.Context) (string, error) {
		r.runs++
		if r.fail {
			return rfErrorText, errors.New("exit status 1")
		}
		return "", nil
	}
	r.entry(true)
	return r
}

// entry puts one spool entry in the spool, or takes it out
func (r *rfFix) entry(present bool) {
	p := filepath.Join(r.dir, strings.Repeat("a", 64)+".json")
	if present {
		stMust(r.t, os.WriteFile(p, []byte("{}"), 0o600))
	} else {
		_ = os.Remove(p)
	}
}

// round is one round of the loop: the drain, what follows it, and five seconds of the clock.
func (r *rfFix) round() {
	r.a.drainOnce()
	r.a.afterDrain()
	r.advance(rehashSpoolInterval)
}

func (r *rfFix) rounds(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.round()
	}
}

func (r *rfFix) faultPath() string { return filepath.Join(r.state, rehashFaultFileName) }

func (r *rfFix) faultRecord() (rehashFaultRecord, bool) {
	data, err := os.ReadFile(r.faultPath())
	if err != nil {
		return rehashFaultRecord{}, false
	}
	var rec rehashFaultRecord
	stMust(r.t, json.Unmarshal(data, &rec))
	return rec, true
}

func TestRehashFaultT44_ATransientFailureIsNoMessage(t *testing.T) {
	r := newRfFix(t)
	r.fail = true
	r.round()
	r.fail = false
	r.round()
	if open, _ := r.a.faultEpisode(); open || len(r.texts()) != 0 {
		t.Fatalf("a one-off failure: open=%v messages=%q", open, r.texts())
	}
	r.fail = true
	r.rounds(4*time.Minute + 50*time.Second)
	if open, _ := r.a.faultEpisode(); !open {
		t.Fatal("the episode is not open during the failures")
	}
	r.fail = false
	r.round()
	if open, _ := r.a.faultEpisode(); open || len(r.texts()) != 0 {
		t.Fatalf("4 minutes 50 seconds: open=%v messages=%q", open, r.texts())
	}
	if _, ok := r.faultRecord(); ok {
		t.Fatal("a state file for a transient failure")
	}
}

func TestRehashFaultT45_T46_APersistentFaultIsOneMessageAndOneRecovery(t *testing.T) {
	r := newRfFix(t)
	hook := hcLogHook(t)
	r.advance(3 * time.Minute)
	first := r.now
	r.fail = true
	r.rounds(5 * time.Minute) // the failures of the first 4 minutes 55 seconds (60 rounds)
	if len(r.texts()) != 0 {
		t.Fatalf("a message before 5 minutes: %q", r.texts())
	}
	r.round() // the round at 5 minutes: the 61st attempt
	got := r.texts()
	if len(got) != 1 || !strings.Contains(got[0], "re-hash FAULT") || !strings.Contains(got[0], "not drained for 5 min") {
		t.Fatalf("MF1: %q", got)
	}
	if !strings.Contains(got[0], "Every drain since "+first.UTC().Format("2006-01-02 15:04 UTC")+" failed (") || !strings.HasSuffix(got[0], selfTestRehashFix) {
		t.Fatalf("MF1 names the first failure and ends with the fix:\n%s", got[0])
	}
	r.rounds(30 * time.Minute)
	if len(r.texts()) != 1 {
		t.Fatalf("%d messages after 30 more minutes of failures", len(r.texts()))
	}
	rec, ok := r.faultRecord()
	if !ok || rec.Version != 1 || rec.Since == "" || rec.Announced == "" {
		t.Fatalf("the state file: %+v %v", rec, ok)
	}
	if fi, _ := os.Stat(r.faultPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// T53: the throttled warn still logs at most once a minute
	if n := hcLines(hook, log.WarnLevel, "rehash spool: "); n < 30 || n > 36 {
		t.Fatalf("%d warn lines in 35 minutes", n)
	}
	// T46: the recovery, once, with the duration; the state is the closed record
	r.fail = false
	r.round()
	got = r.texts()
	if len(got) != 2 || !strings.Contains(got[1], "the spool drains again") || !strings.Contains(got[1], "first seen "+first.UTC().Format("2006-01-02 15:04 UTC")+" lasted 35 min") {
		t.Fatalf("MF2: %q", got)
	}
	if rec, _ := r.faultRecord(); rec.Version != 1 || rec.Since != "" || rec.Announced != "" {
		t.Fatalf("not the closed record: %+v", rec)
	}
	r.rounds(10 * time.Minute)
	if len(r.texts()) != 2 {
		t.Fatal("rounds after the recovery send nothing")
	}
	r.fail = true
	r.rounds(6 * time.Minute)
	if got = r.texts(); len(got) != 3 || !strings.Contains(got[2], "re-hash FAULT") {
		t.Fatalf("a new fault sends a new MF1: %q", got)
	}
}

func TestRehashFaultT47_UnknownIsNotARecovery(t *testing.T) {
	r := newRfFix(t)
	r.fail = true
	r.rounds(6 * time.Minute)
	if len(r.texts()) != 1 {
		t.Fatalf("%q", r.texts())
	}
	// the spool cannot be read: a file where the directory was
	good := r.a.dir
	r.a.dir = filepath.Join(r.root, "not-a-directory")
	stMust(t, os.WriteFile(r.a.dir, []byte("x"), 0o600))
	r.a.setLastError(rfErrorText) // what the failures left
	r.rounds(10 * time.Minute)
	if len(r.texts()) != 1 {
		t.Fatalf("a message while the spool could not be read: %q", r.texts())
	}
	if open, _ := r.a.faultEpisode(); !open {
		t.Fatal("the episode was closed by a spool that could not be read")
	}
	// rehash_drain behaves as before for that state: a spool that cannot be opened looks empty, so the error is cleared
	if msg, _ := r.a.LastError(); msg != "" {
		t.Fatalf("the last error was kept: %q", msg)
	}
	// readable and empty: one recovery
	r.a.dir = good
	r.entry(false)
	r.round()
	r.rounds(time.Minute)
	if got := r.texts(); len(got) != 2 || !strings.Contains(got[1], "the spool drains again") {
		t.Fatalf("%q", got)
	}
}

func TestRehashFaultT48_ARestartIsNotAFault(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	t.Run("a healthy process started and stopped ten times", func(t *testing.T) {
		r := newRfFix(t)
		r.entry(false)
		for i := 0; i < 10; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { r.a.loop(ctx, 5*time.Millisecond, uid, gid); close(done) }()
			time.Sleep(20 * time.Millisecond)
			cancel()
			<-done
		}
		if len(r.texts()) != 0 {
			t.Fatalf("%q", r.texts())
		}
	})
	openRecord := func(r *rfFix) {
		since := r.now.Add(-20 * time.Minute)
		stMust(t, os.WriteFile(r.faultPath(), []byte(fmt.Sprintf(`{"version":1,"since":%q,"announced":%q}`, since.UTC().Format(time.RFC3339), since.Add(5*time.Minute).UTC().Format(time.RFC3339))), 0o600))
	}
	t.Run("an open record and a failing stub: no second fault message", func(t *testing.T) {
		r := newRfFix(t)
		openRecord(r)
		r.a.loadFaultState()
		r.fail = true
		r.rounds(30 * time.Minute)
		if len(r.texts()) != 0 {
			t.Fatalf("%q", r.texts())
		}
	})
	t.Run("an open record and a working stub: exactly one recovery", func(t *testing.T) {
		r := newRfFix(t)
		openRecord(r)
		r.a.loadFaultState()
		r.rounds(time.Minute)
		if got := r.texts(); len(got) != 1 || !strings.Contains(got[0], "the spool drains again") {
			t.Fatalf("%q", got)
		}
		if rec, _ := r.faultRecord(); rec.Since != "" {
			t.Fatalf("the record is still open: %+v", rec)
		}
	})
	t.Run("no record and a stub that fails for the first 30 seconds", func(t *testing.T) {
		r := newRfFix(t)
		r.fail = true
		r.rounds(30 * time.Second)
		r.fail = false
		r.rounds(10 * time.Minute)
		if len(r.texts()) != 0 {
			t.Fatalf("%q", r.texts())
		}
	})
}

func TestRehashFaultT49_ARefusedMessageIsRetriedNoSoonerThanFiveMinutes(t *testing.T) {
	r := newRfFix(t)
	r.fail = true
	r.m.setStatus(500)
	r.rounds(5 * time.Minute)
	r.round() // the first attempt, at 5 minutes
	if n := len(r.texts()); n != 1 {
		t.Fatalf("%d requests at the first attempt", n)
	}
	if _, ok := r.faultRecord(); ok {
		t.Fatal("a state file after a refused message")
	}
	r.rounds(5*time.Minute - rehashSpoolInterval) // until just before the retry
	if n := len(r.texts()); n != 1 {
		t.Fatalf("a request between the attempts: %d", n)
	}
	r.m.setStatus(0)
	r.round() // 5 minutes after the first attempt
	if n := len(r.texts()); n != 2 {
		t.Fatalf("the retry: %d requests", n)
	}
	if _, ok := r.faultRecord(); !ok {
		t.Fatal("no state file after a delivered message")
	}
	r.rounds(20 * time.Minute)
	if n := len(r.texts()); n != 2 {
		t.Fatalf("%d requests: one MF1 in total", n)
	}
	// the same for the recovery, and a failure that arrives while it is undelivered sends no second fault message
	r.fail = false
	r.m.setStatus(500)
	r.round()
	if n := len(r.texts()); n != 3 {
		t.Fatalf("%d requests at the recovery", n)
	}
	r.fail = true
	r.rounds(10 * time.Minute)
	if n := len(r.texts()); n != 3 {
		t.Fatalf("%d requests: a second MF1 or a retry in the middle of a failure", n)
	}
	if open, _ := r.a.faultEpisode(); !open {
		t.Fatal("the episode was closed with the recovery undelivered")
	}
	r.fail = false
	r.m.setStatus(0)
	r.round()
	if got := r.texts(); len(got) != 4 || !strings.Contains(got[3], "the spool drains again") {
		t.Fatalf("%q", got)
	}
	if open, _ := r.a.faultEpisode(); open {
		t.Fatal("the episode is still open after the recovery was delivered")
	}
}

func TestRehashFaultT50_WithoutTelegramOneErrorLineAndOneInfoLine(t *testing.T) {
	r := newRfFix(t)
	clearTelegram(t)
	hook := hcLogHook(t)
	r.fail = true
	r.rounds(40 * time.Minute)
	if len(r.texts()) != 0 {
		t.Fatal("a message with Telegram off")
	}
	if _, ok := r.faultRecord(); ok {
		t.Fatal("a state file with Telegram off")
	}
	if n := hcLines(hook, log.ErrorLevel, "every drain since"); n != 1 {
		t.Fatalf("%d error lines", n)
	}
	r.fail = false
	r.rounds(time.Minute)
	if n := hcLines(hook, log.InfoLevel, "the spool drains again"); n != 1 {
		t.Fatalf("%d info lines", n)
	}
	if _, ok := r.faultRecord(); ok {
		t.Fatal("a state file at the recovery with Telegram off")
	}
}

func TestRehashFaultT51_NothingARequestDoesMovesTheEpisode(t *testing.T) {
	r := newRfFix(t)
	r.fail = true
	r.rounds(4 * time.Minute)
	if open, _ := r.a.faultEpisode(); !open {
		t.Fatal("no open episode")
	}
	activeRehashApplier.Store(r.a)
	useSelfTest(t, r.st())
	for i := 0; i < 100; i++ {
		if i%20 == 0 {
			r.advance(24 * time.Second)
		}
		hashCostCall(t, http.MethodGet, true)
		selfTestHandlerCall(t, http.MethodGet, true)
	}
	r.advance(2 * time.Minute)
	hashCostCall(t, http.MethodGet, true)
	selfTestHandlerCall(t, http.MethodGet, true)
	if len(r.texts()) != 0 {
		t.Fatalf("a request sent: %q", r.texts())
	}
	// drainOnce called directly never sends either
	for i := 0; i < 5; i++ {
		r.a.drainOnce()
		r.advance(time.Minute)
	}
	if len(r.texts()) != 0 {
		t.Fatalf("drainOnce sent: %q", r.texts())
	}
}

func TestRehashFaultT52_TheMessagesCarryNothingButNumbersAndFixedSentences(t *testing.T) {
	r := newRfFix(t)
	a := useAdminAudit(t, "")
	r.fail = true
	r.rounds(6 * time.Minute)
	r.fail = false
	r.round()
	got := r.texts()
	if len(got) != 2 {
		t.Fatalf("%q", got)
	}
	for _, m := range got {
		for _, bad := range []string{"alice", "secret-stub-error", "/etc/very", r.dir, honestAdminPass, testBotToken, "exit status"} {
			if strings.Contains(m, bad) {
				t.Fatalf("%q is in a message:\n%s", bad, m)
			}
		}
		if n := len([]rune(m)); n > telegramMaxText {
			t.Fatalf("%d characters", n)
		}
	}
	n := 0
	for _, rec := range auditActions(t, a) {
		if rec.Action == "rehash.notify" {
			n++
			if rec.Target != "rehash_spool" || rec.Result != adminAuditResultOK {
				t.Fatalf("%+v", rec)
			}
		}
	}
	if n != 2 {
		t.Fatalf("%d rehash.notify records for 2 messages", n)
	}
}

func TestRehashFaultT54_AnInvalidFaultFileIsMovedAsideAndSendsNothing(t *testing.T) {
	cases := map[string]string{
		"garbage":       "not json",
		"in the future": `{"version":1,"since":"2026-12-01T11:00:00Z","announced":"2026-12-01T18:00:00Z"}`,
		"since after":   `{"version":1,"since":"2026-12-01T11:00:00Z","announced":"2026-12-01T10:00:00Z"}`,
		"one time only": `{"version":1,"since":"2026-12-01T11:00:00Z"}`,
		"version 2":     `{"version":2}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRfFix(t)
			stMust(t, os.WriteFile(r.faultPath(), []byte(content), 0o600))
			r.a.loadFaultState()
			if asides, _ := filepath.Glob(r.faultPath() + ".corrupt-*"); len(asides) != 1 {
				t.Fatalf("moved aside: %v", asides)
			}
			r.rounds(2 * time.Minute)
			if open, _ := r.a.faultEpisode(); open || len(r.texts()) != 0 {
				t.Fatalf("open=%v messages=%q", open, r.texts())
			}
		})
	}
}
