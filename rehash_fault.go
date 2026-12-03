package main

// The fast fault alert (SPEC 5): one message when every drain of the re-hash spool has failed, with no good drain between, for 5
// minutes, and one when the spool drains again. It lives on the applier and is moved only by the applier's loop (afterDrain, called
// right after each drainOnce and by nothing else): not by the HTTP handler, not by the self-test, not by a test that calls
// drainOnce. LastError and the throttled warn line are not touched.
//
// Each round ends in one of four outcomes:
//
//	failed   the command ran and left a failure
//	ok       the command ran and left none
//	empty    the directory was opened and read, and holds nothing
//	unknown  the directory could not be opened or read, a missing directory included
//
//	outcome   no episode          episode open, not announced        episode open, announced
//	failed    open it (since=now) count+1; 5 min or more: fault due     count+1; a recovery not yet delivered is dropped
//	ok/empty  nothing             drop it in silence (it was transient) the recovery is due
//	unknown   nothing             nothing                                nothing: never a recovery
//
// A file never causes a fault message; a restart that finds an open record restores the episode as announced.

import (
	"context"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	rehashOutcomeFailed  = "drain failed"
	rehashOutcomeOK      = "drain ok"
	rehashOutcomeEmpty   = "spool empty"
	rehashOutcomeUnknown = "unknown"

	// D14: constants, beside the applier's other three (rehashSpoolInterval, rehashApplyTimeout, rehashWarnEvery)
	rehashFaultAfter = 5 * time.Minute // the same number rehash_spool uses for "the spool is not draining" (selfTestSpoolMaxAge)
	rehashSendRetry  = 5 * time.Minute

	rehashNotifyAuditAction = "rehash.notify"
	rehashNotifyAuditTarget = "rehash_spool"
)

type rehashEpisode struct {
	open        bool
	since       time.Time // the time of the first failed drain
	count       int       // failed drains
	announced   bool      // the fault message was delivered, or logged where Telegram is off
	delivered   bool      // ... and delivered: a state file holds the episode
	fromFile    bool      // restored from the state file of an earlier process
	errLogged   bool
	recoveryDue bool
	lastSend    time.Time // the last attempt to send, for the retry rule
}

// faultEpisode says whether an episode is open and when it began; the panel view and the endpoint read it.
func (a *rehashSpoolApplier) faultEpisode() (open bool, since time.Time) {
	a.epMu.Lock()
	defer a.epMu.Unlock()
	return a.ep.open, a.ep.since
}

func (a *rehashSpoolApplier) faultStateDir() string {
	if a.stateDirFn != nil {
		return a.stateDirFn()
	}
	return authStateDirFromFlags()
}

// ---------------------------------------------------------------------------------------------------------------
// the messages: pure, numbers, times and fixed sentences only (no account name, no error text, no path)

func rehashMessageMF1(since time.Time, attempts int) string {
	return splitTelegramText(fmt.Sprintf("\u26d4 ovpn-admin re-hash FAULT: the password re-hash spool has not drained for %d min\nEvery drain since %s failed (%d attempts). Passwords waiting in the spool stay below bcrypt cost %d until it drains. The reason is in the panel log (lines \"rehash spool:\") and in the rehash_drain line of the self-test.\n%s",
		int(rehashFaultAfter/time.Minute), since.UTC().Format("2006-01-02 15:04 UTC"), attempts, selfTestHashCost, selfTestRehashFix), telegramMaxText)[0]
}

func rehashMessageMF2(since time.Time, lasted time.Duration) string {
	return splitTelegramText(fmt.Sprintf("\u2705 ovpn-admin re-hash: the spool drains again. The fault first seen %s lasted %d min.",
		since.UTC().Format("2006-01-02 15:04 UTC"), int(lasted/time.Minute)), telegramMaxText)[0]
}

// ---------------------------------------------------------------------------------------------------------------
// the state file: rehash-fault-notify.json

type rehashFaultRecord struct {
	Version   int    `json:"version"`
	Since     string `json:"since,omitempty"`
	Announced string `json:"announced,omitempty"`
}

func (r *rehashFaultRecord) validate(now time.Time) error {
	if r.Version != 1 {
		return fmt.Errorf("version %d", r.Version)
	}
	if r.Since == "" && r.Announced == "" {
		return nil
	}
	since, err1 := parseRehashTime(r.Since)
	announced, err2 := parseRehashTime(r.Announced)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("a time does not parse")
	}
	if since.After(announced) || announced.After(now.Add(rehashStateFutureSlack)) {
		return fmt.Errorf("the times are not in order")
	}
	return nil
}

// loadFaultState is read once, in loop before the first drain. An invalid file is moved aside and treated as closed. An open record
// restores the episode as announced: the same episode, no second message.
func (a *rehashSpoolApplier) loadFaultState() {
	now := a.now()
	var rec rehashFaultRecord
	if !loadStateFile(a.faultStateDir(), rehashFaultFileName, &rec, func() error { return rec.validate(now) }, now) {
		return
	}
	if rec.Since == "" {
		return // closed
	}
	since, _ := parseRehashTime(rec.Since)
	a.epMu.Lock()
	a.ep = rehashEpisode{open: true, since: since, count: 0, announced: true, delivered: true, fromFile: true, errLogged: true}
	a.epMu.Unlock()
}

func (a *rehashSpoolApplier) saveFaultState(rec rehashFaultRecord) {
	if err := saveStateFile(a.faultStateDir(), rehashFaultFileName, rec); err != nil {
		log.Warnf("rehash spool: the fault state %s was not saved: %v", rehashFaultFileName, err)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the episode

func (a *rehashSpoolApplier) takeOutcome() string {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	o := a.outcome
	a.outcome = ""
	return o
}

func (a *rehashSpoolApplier) send(cfg telegramConfig, text string) error {
	if a.sendFn != nil {
		return a.sendFn(context.Background(), cfg, text)
	}
	return telegramSend(context.Background(), cfg, text)
}

// afterDrain moves the episode by the outcome of the drain that just ended, and sends when a message is due. It is called by loop
// and by nothing else. The send is bounded by the sender's own 10 seconds.
func (a *rehashSpoolApplier) afterDrain() {
	outcome := a.takeOutcome()
	now := a.now()
	a.epMu.Lock()
	defer a.epMu.Unlock()
	ep := &a.ep
	switch outcome {
	case rehashOutcomeFailed:
		switch {
		case !ep.open:
			*ep = rehashEpisode{open: true, since: now, count: 1}
		case ep.announced:
			ep.count++
			ep.recoveryDue = false // a recovery that was due and not yet delivered is dropped
		default:
			ep.count++
		}
		if ep.open && !ep.announced && now.Sub(ep.since) >= rehashFaultAfter {
			a.sendFaultLocked(now)
		}
	case rehashOutcomeOK, rehashOutcomeEmpty:
		switch {
		case !ep.open:
		case !ep.announced:
			*ep = rehashEpisode{} // transient: dropped in silence
		default:
			ep.recoveryDue = true
			a.sendRecoveryLocked(now)
		}
	}
	// unknown (or no outcome): not a failure, not a success
}

func (a *rehashSpoolApplier) retryDue(now time.Time) bool {
	return a.ep.lastSend.IsZero() || now.Sub(a.ep.lastSend) >= rehashSendRetry
}

func (a *rehashSpoolApplier) sendFaultLocked(now time.Time) {
	ep := &a.ep
	if !ep.errLogged {
		ep.errLogged = true
		log.Errorf("rehash spool: every drain since %s has failed (%d attempts, %d min): the passwords in the spool stay below bcrypt cost %d until it drains; the reason is in the lines \"rehash spool:\" and in the rehash_drain line of the self-test",
			ep.since.UTC().Format("2006-01-02 15:04 UTC"), ep.count, int(now.Sub(ep.since)/time.Minute), selfTestHashCost)
	}
	cfg, _ := telegramConfigFromEnv()
	if !cfg.enabled {
		ep.announced = true // logged; no message and no file
		return
	}
	if !a.retryDue(now) {
		return
	}
	ep.lastSend = now
	minutes := int(now.Sub(ep.since) / time.Minute)
	if err := a.send(cfg, rehashMessageMF1(ep.since, ep.count)); err != nil {
		log.Warnf("rehash spool: the fault message was not delivered: %v", err)
		_ = adminAudit.system(rehashNotifyAuditAction, rehashNotifyAuditTarget, false, fmt.Sprintf("fault: %d min, delivery failed: %v", minutes, err))
		return
	}
	_ = adminAudit.system(rehashNotifyAuditAction, rehashNotifyAuditTarget, true, fmt.Sprintf("fault: %d min, sent", minutes))
	ep.announced, ep.delivered = true, true
	ep.lastSend = time.Time{} // the retry rule is about a send that failed: a delivered message holds nothing back
	a.saveFaultState(rehashFaultRecord{Version: 1, Since: ep.since.UTC().Format(time.RFC3339), Announced: now.UTC().Format(time.RFC3339)})
}

func (a *rehashSpoolApplier) sendRecoveryLocked(now time.Time) {
	ep := &a.ep
	lasted := now.Sub(ep.since)
	closeIt := func() {
		file := ep.delivered
		*ep = rehashEpisode{}
		if file {
			a.saveFaultState(rehashFaultRecord{Version: 1})
		}
	}
	cfg, why := telegramConfigFromEnv()
	if !cfg.enabled {
		log.Infof("rehash spool: the spool drains again; the fault first seen %s lasted %d min (no message: %s)", ep.since.UTC().Format("2006-01-02 15:04 UTC"), int(lasted/time.Minute), why)
		closeIt()
		return
	}
	if !a.retryDue(now) {
		return
	}
	ep.lastSend = now
	minutes := int(lasted / time.Minute)
	if err := a.send(cfg, rehashMessageMF2(ep.since, lasted)); err != nil {
		log.Warnf("rehash spool: the recovery message was not delivered: %v", err)
		_ = adminAudit.system(rehashNotifyAuditAction, rehashNotifyAuditTarget, false, fmt.Sprintf("recovery: %d min, delivery failed: %v", minutes, err))
		return
	}
	_ = adminAudit.system(rehashNotifyAuditAction, rehashNotifyAuditTarget, true, fmt.Sprintf("recovery: %d min, sent", minutes))
	log.Infof("rehash spool: the spool drains again; the fault first seen %s lasted %d min", ep.since.UTC().Format("2006-01-02 15:04 UTC"), minutes)
	closeIt()
}
