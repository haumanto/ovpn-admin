package main

// The TOTP code checker and the replay rule (SPEC D6, D7).
//
// D6: RFC 6238, HMAC-SHA-1, 6 digits, 30-second step, a secret of 160 random bits shown as base32. A code
// is accepted for the current step, the one before and the one after, and for nothing wider. A code that
// fails is also tested against the ten steps on each side, only to say so: a match there is still a
// refusal and still a failure, and the result carries the distance so that the audit line and the login
// page can name a clock that is off. No drift learning. Standard library only.
//
// D7: the highest accepted step is kept; a code is accepted only if its step is strictly greater. At start
// the value is max(stored, current step + 1). The value lives in memory; whoever owns the state file
// (D13, a later step) hands totpReplay a persist function and the stored value, and nothing here knows
// about the file. Recovery codes (D12) go through the same object: consume() makes a key single-use.
//
// Nothing in this file touches a request, the lock or the audit trail. The login handler calls totpCheck
// and decides what to do with the result.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 base algorithm, chosen for authenticator compatibility (SPEC D6)
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	totpStepSeconds = 30
	totpDigits      = 6
	totpSecretBytes = 20 // 160 bits
	// totpAcceptWindow is how many steps either side of the current one are accepted. Not a setting.
	totpAcceptWindow = 1
	// totpDriftProbe is how many steps either side are tested after a failure, to diagnose clock drift.
	totpDriftProbe = 10
)

// Reasons of a refused code, as the audit detail and the login handler name them.
const (
	totpReasonOK        = "ok"
	totpReasonMalformed = "malformed"
	totpReasonWrong     = "wrong"
	totpReasonReplayed  = "replayed"
	totpReasonDrift     = "drift"
	// totpReasonStale: the code matched, but the enrollment it matched was replaced before the code was spent.
	totpReasonStale = "stale"
)

// errEnrollmentReplaced is what a persist function says when the enrollment its replay rule belongs to is no
// longer the current one. accept turns it into a refusal: a login that matched an old secret must not succeed.
var errEnrollmentReplaced = errors.New("the enrollment was replaced")

// totpStepOf is the time step of an instant.
func totpStepOf(t time.Time) int64 { return t.Unix() / totpStepSeconds }

// totpCode is the HOTP value (RFC 4226) of the counter `step` under `secret`, with `digits` digits
// (RFC 6238 uses the time step as the counter).
func totpCode(secret []byte, step int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// newTOTPSecret is 160 random bits.
func newTOTPSecret() ([]byte, error) {
	s := make([]byte, totpSecretBytes)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpSecretBase32 is the text form of a secret: 32 characters for 160 bits, upper case, no padding.
func totpSecretBase32(secret []byte) string { return totpBase32.EncodeToString(secret) }

// parseTOTPSecret reads the text form back. Spaces and case are ignored; anything that is not exactly 160
// bits of base32 is an error.
func parseTOTPSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.Join(strings.Fields(s), ""))
	b, err := totpBase32.DecodeString(s)
	if err != nil {
		return nil, errors.New("the secret is not base32")
	}
	if len(b) != totpSecretBytes {
		return nil, errors.New("the secret is not 160 bits")
	}
	return b, nil
}

// normalizeTOTPCode trims surrounding white space and accepts exactly six ASCII digits. Anything else
// (5 or 7 digits, letters, inner spaces, non-ASCII digits) is not a code.
func normalizeTOTPCode(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) != totpDigits {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	return s, true
}

// totpReplaySnapshot is what the persist function is given: the whole stored state of the rule.
type totpReplaySnapshot struct {
	Step int64    // highest accepted step
	Used []string // consumed single-use keys (recovery code hashes), in order of use
}

// totpReplay is the replay rule (D7) and the single-use set of the recovery codes (D12). It is safe for
// concurrent use; the check and the update of one code happen under one lock, so two logins with the same
// code cannot both win.
type totpReplay struct {
	mu      sync.Mutex
	highest int64
	used    map[string]bool
	order   []string
	persist func(totpReplaySnapshot) error // may be nil: memory only
}

// newTOTPReplay starts the rule. The value is max(stored, current step + 1): no code that existed before
// the start is accepted afterwards, whatever the stored value says. persist may be nil.
func newTOTPReplay(stored int64, now time.Time, persist func(totpReplaySnapshot) error) *totpReplay {
	floor := totpStepOf(now) + 1
	if stored > floor {
		floor = stored
	}
	return &totpReplay{highest: floor, used: map[string]bool{}, persist: persist}
}

// loadUsed marks keys as already consumed, for the stored state read at start. It writes nothing.
func (p *totpReplay) loadUsed(keys []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, k := range keys {
		if k != "" && !p.used[k] {
			p.used[k] = true
			p.order = append(p.order, k)
		}
	}
}

// value is the highest accepted step (or the start floor, until a code is accepted).
func (p *totpReplay) value() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.highest
}

func (p *totpReplay) snapshotLocked() totpReplaySnapshot {
	return totpReplaySnapshot{Step: p.highest, Used: append([]string(nil), p.order...)}
}

// fresh says whether a code of this step would still be accepted: the step is strictly greater than the highest
// so far. It changes nothing; accept is the one that spends the step.
func (p *totpReplay) fresh(step int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return step > p.highest
}

// accept takes the step of a code that matched, if it is strictly greater than the highest so far. The new
// value is kept in memory even when the write fails; the error is returned for the caller to log, and it
// is not a reason to refuse the code (D13: logins keep working when the file turns unwritable). The one
// write failure that is a reason to refuse is errEnrollmentReplaced: the rule belongs to an old secret, the
// step is not taken and the answer is false.
func (p *totpReplay) accept(step int64) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if step <= p.highest {
		return false, nil
	}
	if p.persist == nil {
		p.highest = step
		return true, nil
	}
	prev := p.highest
	p.highest = step
	if err := p.persist(p.snapshotLocked()); err != nil {
		if errors.Is(err, errEnrollmentReplaced) {
			p.highest = prev
			return false, err
		}
		return true, err
	}
	return true, nil
}

// consume makes key single-use (a recovery code hash). Unlike accept, the use is stored before it counts:
// if the write fails the key is not marked and the answer is false with the error (D12: the login is
// refused). An empty key is never accepted.
func (p *totpReplay) consume(key string) (bool, error) {
	if key == "" {
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used[key] {
		return false, nil
	}
	p.used[key] = true
	p.order = append(p.order, key)
	if p.persist != nil {
		if err := p.persist(p.snapshotLocked()); err != nil {
			delete(p.used, key)
			p.order = p.order[:len(p.order)-1]
			return false, err
		}
	}
	return true, nil
}

// totpResult is the outcome of one check.
type totpResult struct {
	OK     bool
	Step   int64  // the step that matched, when OK
	Reason string // one of the totpReason* values
	// DriftSteps is the signed distance (matched step minus current step) of a code that failed the window
	// but matches a step within the drift probe; 0 otherwise. Only Reason "drift" sets it.
	DriftSteps int64
	// PersistErr is set when the code was accepted and the new value could not be written.
	PersistErr error
	// enr is the enrollment the code was compared with (totpStore.verify), so that the spend (totpStore.commit)
	// goes to the same one. nil for a result that was not made by the store.
	enr *totpEnrollment
}

// Detail is the text for the audit line.
func (r totpResult) Detail() string {
	switch r.Reason {
	case totpReasonOK:
		return "code accepted"
	case totpReasonMalformed:
		return "code is not six digits"
	case totpReasonReplayed:
		return "replayed"
	case totpReasonStale:
		return "the second factor was re-enrolled while this login was in flight"
	case totpReasonDrift:
		n := r.DriftSteps
		if n < 0 {
			n = -n
		}
		return fmt.Sprintf("wrong code, matches a step %d away, clock drift of about %d x %d s suspected", n, n, totpStepSeconds)
	}
	return "wrong code"
}

// ClockHint is true when the login page may say "check the clock of your phone": only after a drift match.
func (r totpResult) ClockHint() bool { return r.Reason == totpReasonDrift }

// totpCheck tests code against secret at time now and applies the replay rule: totpMatch, then totpSpend. A code
// is accepted for the current step and one either side, if its step is greater than the highest accepted so far.
// A refused code changes nothing, and a drift match is a refusal like any other. The login does NOT call this:
// it compares first (totpStore.verify) and spends only once the password is right (totpStore.commit).
func totpCheck(secret []byte, code string, now time.Time, replay *totpReplay) totpResult {
	res := totpMatch(secret, code, now, replay)
	if !res.OK {
		return res
	}
	return totpSpend(replay, res)
}

// totpSpend takes the step of a matched result under the replay lock (accept re-tests it there, so two requests
// that matched the same code cannot both spend it) and says what became of it. The result keeps its enrollment.
func totpSpend(replay *totpReplay, res totpResult) totpResult {
	accepted, err := replay.accept(res.Step)
	switch {
	case errors.Is(err, errEnrollmentReplaced):
		return totpResult{Reason: totpReasonStale, enr: res.enr}
	case !accepted:
		return totpResult{Reason: totpReasonReplayed, enr: res.enr}
	}
	res.PersistErr = err
	return res
}

// totpMatch is the comparison half of totpCheck: it changes nothing. OK means a code of the accepted window
// matched a step that is still fresh; Step is that step, which totpSpend then takes.
func totpMatch(secret []byte, code string, now time.Time, replay *totpReplay) totpResult {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return totpResult{Reason: totpReasonMalformed}
	}
	cur := totpStepOf(now)
	matches := func(step int64) bool {
		if step < 0 {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(code), []byte(totpCode(secret, step, totpDigits))) == 1
	}

	matchedInWindow := false
	for d := int64(totpAcceptWindow); d >= -totpAcceptWindow; d-- {
		step := cur + d
		if !matches(step) {
			continue
		}
		matchedInWindow = true
		if replay.fresh(step) {
			return totpResult{OK: true, Step: step, Reason: totpReasonOK}
		}
	}
	if matchedInWindow {
		return totpResult{Reason: totpReasonReplayed}
	}
	for n := int64(totpAcceptWindow + 1); n <= totpDriftProbe; n++ {
		if matches(cur + n) {
			return totpResult{Reason: totpReasonDrift, DriftSteps: n}
		}
		if matches(cur - n) {
			return totpResult{Reason: totpReasonDrift, DriftSteps: -n}
		}
	}
	return totpResult{Reason: totpReasonWrong}
}
