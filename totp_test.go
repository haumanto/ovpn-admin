package main

// T-U1, T-U2, T-N2b, T-N3, T-N3b, T-N3c and the start floor of the v0.5.0 TOTP spec (D6, D7), at the
// function level. The rows that need the login endpoint, the state file, the session or the lock (T-N1,
// T-N1b, T-N2, T-N2c, T-N2d) are not here: they belong to steps 4, 5 and 6.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rfcSecret is the RFC 6238 Appendix B SHA-1 test secret.
var rfcSecret = []byte("12345678901234567890")

func atStep(step int64) time.Time { return time.Unix(step*totpStepSeconds+5, 0) }

// T-U1: RFC 6238 Appendix B, SHA-1 rows.
func TestTOTPRFC6238Vectors(t *testing.T) {
	rows := []struct {
		unix  int64
		code8 string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, r := range rows {
		step := totpStepOf(time.Unix(r.unix, 0))
		if got := totpCode(rfcSecret, step, 8); got != r.code8 {
			t.Errorf("t=%d 8 digits: got %s want %s", r.unix, got, r.code8)
		}
		want6 := r.code8[2:]
		if got := totpCode(rfcSecret, step, totpDigits); got != want6 {
			t.Errorf("t=%d 6 digits: got %s want %s", r.unix, got, want6)
		}
		// the checker accepts the 6-digit form at that time (the rule started an hour earlier)
		rp := newTOTPReplay(0, time.Unix(r.unix-3600, 0), nil)
		if res := totpCheck(rfcSecret, want6, time.Unix(r.unix, 0), rp); !res.OK || res.Step != step {
			t.Errorf("t=%d: checker refused the RFC code %s: %+v", r.unix, want6, res)
		}
	}
}

// T-U2: leading zero, spaces, 5 or 7 digits, letters. No panic on any of them.
func TestTOTPCodeShapes(t *testing.T) {
	now := time.Unix(1111111109, 0) // code 081804, leading zero
	fresh := func() *totpReplay { return newTOTPReplay(0, time.Unix(0, 0), nil) }

	if res := totpCheck(rfcSecret, "081804", now, fresh()); !res.OK {
		t.Errorf("leading zero refused: %+v", res)
	}
	if res := totpCheck(rfcSecret, "  081804\t\n", now, fresh()); !res.OK {
		t.Errorf("surrounding spaces not trimmed: %+v", res)
	}
	for _, bad := range []string{
		"", " ", "08180", "0818045", "81804", "08 1804", "081 804", "08180a", "abcdef", "０８１８０４",
		"-81804", "+81804", "08180\x00", strings.Repeat("0", 4096), "081804081804",
	} {
		rp := fresh()
		res := totpCheck(rfcSecret, bad, now, rp)
		if res.OK {
			t.Errorf("%q accepted", bad)
		}
		if res.Reason != totpReasonMalformed {
			t.Errorf("%q: reason %q, want %q", bad, res.Reason, totpReasonMalformed)
		}
		if res.DriftSteps != 0 {
			t.Errorf("%q: drift hint on a malformed code", bad)
		}
		// a refused code must not have moved the replay value
		if rp.value() != totpStepOf(time.Unix(0, 0))+1 {
			t.Errorf("%q moved the replay value", bad)
		}
	}
}

// T-N3, T-N3b, T-N3c at the function level.
func TestTOTPWindowAndDrift(t *testing.T) {
	const T = int64(50000000)
	now := atStep(T)
	fresh := func() *totpReplay { return newTOTPReplay(0, time.Unix(0, 0), nil) }

	// T-N3: T-1, T, T+1 accepted.
	for _, d := range []int64{-1, 0, 1} {
		res := totpCheck(rfcSecret, totpCode(rfcSecret, T+d, totpDigits), now, fresh())
		if !res.OK || res.Step != T+d {
			t.Errorf("step %+d refused: %+v", d, res)
		}
	}
	// T-N3b: T-2 and T+2 refused, distance reported, still a refusal.
	for _, d := range []int64{-2, 2, -10, 10} {
		rp := fresh()
		res := totpCheck(rfcSecret, totpCode(rfcSecret, T+d, totpDigits), now, rp)
		if res.OK {
			t.Errorf("step %+d accepted", d)
		}
		if res.Reason != totpReasonDrift || res.DriftSteps != d {
			t.Errorf("step %+d: reason %q drift %d", d, res.Reason, res.DriftSteps)
		}
		abs := d
		if abs < 0 {
			abs = -abs
		}
		want := fmt.Sprintf("matches a step %d away, clock drift of about %d x 30 s suspected", abs, abs)
		if !strings.Contains(res.Detail(), want) {
			t.Errorf("step %+d: detail %q lacks %q", d, res.Detail(), want)
		}
		// a drifted match must not be consumed
		if rp.value() != 1 {
			t.Errorf("step %+d: replay value moved to %d", d, rp.value())
		}
	}
	// T-N3c: +11 and -11 refused, no drift hint.
	for _, d := range []int64{-11, 11, 500} {
		res := totpCheck(rfcSecret, totpCode(rfcSecret, T+d, totpDigits), now, fresh())
		if res.OK || res.DriftSteps != 0 || res.Reason != totpReasonWrong {
			t.Errorf("step %+d: %+v", d, res)
		}
		if strings.Contains(res.Detail(), "drift") {
			t.Errorf("step %+d: detail names drift: %q", d, res.Detail())
		}
	}
}

// T-N2b: accept the code of step T+1, then the valid code of step T is refused. And the same code twice.
func TestTOTPReplayRule(t *testing.T) {
	const T = int64(50000000)
	now := atStep(T)
	rp := newTOTPReplay(0, time.Unix(0, 0), nil)

	next := totpCode(rfcSecret, T+1, totpDigits)
	cur := totpCode(rfcSecret, T, totpDigits)
	if res := totpCheck(rfcSecret, next, now, rp); !res.OK {
		t.Fatalf("T+1 refused: %+v", res)
	}
	res := totpCheck(rfcSecret, cur, now, rp)
	if res.OK || res.Reason != totpReasonReplayed {
		t.Errorf("T after T+1: %+v", res)
	}
	if res := totpCheck(rfcSecret, next, now, rp); res.OK || res.Reason != totpReasonReplayed {
		t.Errorf("T+1 twice: %+v", res)
	}
	if res := totpCheck(rfcSecret, totpCode(rfcSecret, T-1, totpDigits), now, rp); res.OK {
		t.Errorf("T-1 after T+1 accepted")
	}
	// A replayed code is not a drift match.
	if res.DriftSteps != 0 {
		t.Errorf("drift hint on a replay: %+v", res)
	}
	// Strictly greater: the step after T+1 is accepted later.
	if res := totpCheck(rfcSecret, totpCode(rfcSecret, T+2, totpDigits), atStep(T+1), rp); !res.OK {
		t.Errorf("T+2 refused at T+1: %+v", res)
	}
}

// The start floor: value = max(stored, current step + 1).
func TestTOTPStartFloor(t *testing.T) {
	const T = int64(50000000)
	now := atStep(T)

	// stored far in the past: the floor wins
	rp := newTOTPReplay(7, now, nil)
	if rp.value() != T+1 {
		t.Fatalf("stored far in the past: value %d, want %d", rp.value(), T+1)
	}
	// So no code that existed before the start can be accepted: the whole window at the start (T-1, T,
	// T+1) is refused, and the first code that works is the one of step T+2, once the clock reaches T+1.
	for _, d := range []int64{-1, 0, 1} {
		if res := totpCheck(rfcSecret, totpCode(rfcSecret, T+d, totpDigits), now, rp); res.OK {
			t.Errorf("step %+d accepted after the start floor", d)
		}
	}
	if res := totpCheck(rfcSecret, totpCode(rfcSecret, T+2, totpDigits), atStep(T+1), rp); !res.OK {
		t.Errorf("T+2 refused at T+1 after the start floor: %+v", res)
	}
	// stored in the future (restored backup is not a roll-back, a future value is kept)
	rp = newTOTPReplay(T+40, now, nil)
	if rp.value() != T+40 {
		t.Errorf("stored in the future: value %d, want %d", rp.value(), T+40)
	}
	// stored equal to current+1: unchanged
	if rp = newTOTPReplay(T+1, now, nil); rp.value() != T+1 {
		t.Errorf("stored = current+1: value %d", rp.value())
	}
	// stored below the floor by one
	if rp = newTOTPReplay(T, now, nil); rp.value() != T+1 {
		t.Errorf("stored = current: value %d", rp.value())
	}
	// negative stored (garbage) never lowers the floor
	if rp = newTOTPReplay(-5, now, nil); rp.value() != T+1 {
		t.Errorf("negative stored: value %d", rp.value())
	}
}

// The value is written through the seam when an accept happens, and a failing write does not refuse a code.
func TestTOTPReplayPersistSeam(t *testing.T) {
	const T = int64(50000000)
	now := atStep(T)
	var saved []totpReplaySnapshot
	rp := newTOTPReplay(0, time.Unix(0, 0), func(s totpReplaySnapshot) error { saved = append(saved, s); return nil })
	res := totpCheck(rfcSecret, totpCode(rfcSecret, T+1, totpDigits), now, rp)
	if !res.OK || res.PersistErr != nil {
		t.Fatalf("%+v", res)
	}
	if len(saved) != 1 || saved[0].Step != T+1 {
		t.Fatalf("saved %+v", saved)
	}
	// refused codes write nothing
	totpCheck(rfcSecret, totpCode(rfcSecret, T, totpDigits), now, rp)
	totpCheck(rfcSecret, "12345", now, rp)
	if len(saved) != 1 {
		t.Errorf("a refusal wrote: %+v", saved)
	}

	// unwritable file: the step is kept in memory, the code is accepted, the error is reported
	boom := errors.New("read-only file system")
	rp = newTOTPReplay(0, time.Unix(0, 0), func(totpReplaySnapshot) error { return boom })
	res = totpCheck(rfcSecret, totpCode(rfcSecret, T+1, totpDigits), now, rp)
	if !res.OK || !errors.Is(res.PersistErr, boom) {
		t.Errorf("unwritable: %+v", res)
	}
	if res := totpCheck(rfcSecret, totpCode(rfcSecret, T+1, totpDigits), now, rp); res.OK {
		t.Errorf("replay accepted after a failed write")
	}
}

// Recovery codes ride the same rule: single use, and the use is stored before it counts.
func TestTOTPRecoveryCodesSingleUse(t *testing.T) {
	var saved []totpReplaySnapshot
	var fail atomic.Bool
	rp := newTOTPReplay(0, time.Unix(0, 0), func(s totpReplaySnapshot) error {
		if fail.Load() {
			return errors.New("disk full")
		}
		saved = append(saved, s)
		return nil
	})
	ok, err := rp.consume("hash-a")
	if !ok || err != nil {
		t.Fatalf("first use: %v %v", ok, err)
	}
	if ok, _ := rp.consume("hash-a"); ok {
		t.Errorf("second use accepted")
	}
	if ok, err := rp.consume("hash-b"); !ok || err != nil {
		t.Errorf("another code: %v %v", ok, err)
	}
	if len(saved) != 2 || len(saved[1].Used) != 2 {
		t.Errorf("saved %+v", saved)
	}
	// write fails: the login is refused and the code is not burned in memory, so it still works once later
	fail.Store(true)
	ok, err = rp.consume("hash-c")
	if ok || err == nil {
		t.Errorf("accepted although the write failed: %v %v", ok, err)
	}
	fail.Store(false)
	if ok, err := rp.consume("hash-c"); !ok || err != nil {
		t.Errorf("code lost by a failed write: %v %v", ok, err)
	}
	if ok, _ := rp.consume(""); ok {
		t.Errorf("empty key accepted")
	}
}

// Many goroutines, one code: exactly one wins (the T-N2d rule, at the function level).
func TestTOTPConcurrentSameCode(t *testing.T) {
	const T = int64(50000000)
	now := atStep(T)
	rp := newTOTPReplay(0, time.Unix(0, 0), nil)
	code := totpCode(rfcSecret, T, totpDigits)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if totpCheck(rfcSecret, code, now, rp).OK {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d winners, want 1", wins.Load())
	}
}

func TestTOTPSecretBase32(t *testing.T) {
	s, err := newTOTPSecret()
	if err != nil || len(s) != 20 {
		t.Fatalf("secret: %d bytes, %v", len(s), err)
	}
	s2, _ := newTOTPSecret()
	if string(s) == string(s2) {
		t.Errorf("two secrets equal")
	}
	enc := totpSecretBase32(s)
	if len(enc) != 32 || strings.ContainsAny(enc, "=18 ") {
		t.Errorf("base32 form %q", enc)
	}
	back, err := parseTOTPSecret(strings.ToLower(enc[:8] + " " + enc[8:]))
	if err != nil || string(back) != string(s) {
		t.Errorf("round trip: %v", err)
	}
	if _, err := parseTOTPSecret("not base32 !!"); err == nil {
		t.Errorf("garbage parsed")
	}
	if _, err := parseTOTPSecret(totpSecretBase32([]byte("short"))); err == nil {
		t.Errorf("short secret parsed")
	}
	// the RFC secret in base32 is the well known GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	if got := totpSecretBase32(rfcSecret); got != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Errorf("rfc secret base32 %s", got)
	}
}
