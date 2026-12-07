package main

// The fast alert for the connection hooks' event file (SPEC 6): one message when the standing append proof has failed or been
// blind for long enough, and one when it passes again. The scheduled self-test alone would tell an operator up to 24 hours late,
// and a lost event cannot be made again. It follows the rules of the fast alert of the re-hash work (rehash_fault.go) in a file of
// its own, and edits nothing of it.
//
// One loop of the panel process, on master and slave alike (each node has its own event file). It is not gated on the
// self-test, on password authentication or on the role. It reads the record by the rule of the design (readAuditProbe) and
// nothing else: it runs no check and takes no lock of the self-test. The first look is 5 minutes after the start (after a stop of
// both containers the record on disk is old until the openvpn container has reached its probe), then every 30 seconds.
//
// A look has one of three outcomes:
//
//	ok       a fresh record with two "ok"
//	failed   a fresh record with a word that is not "ok" ("noanswer" included)
//	blind    no fresh valid record: missing, cut short, not valid, 300 seconds old or more, or the state directory not trusted
//
//	outcome   no episode        episode open, not announced                    episode open, announced
//	failed    open it (since    lastBad=now; a fault message is due when the   lastBad=now; a recovery not yet
//	          = now, lastBad)   episode has been open 2 minutes or more         delivered is dropped
//	blind     open it           lastBad=now; the fault message is due at once  lastBad=now; as above
//	ok        nothing           nothing before 5 minutes after lastBad; then   nothing before 5 minutes after lastBad;
//	                            dropped in silence                              then the recovery is due
//
// A send that failed is tried again every 5 minutes. A restart that finds an open record restores the episode as announced, with
// lastBad set to the time of the restart, and sends nothing. Telegram off (the default): one line at error level when the fault
// message would be due, one at info level for the recovery, no file, no message.
//
// No setting: 5 minutes, 30 seconds, 2 minutes and the two 5 minutes are constants.

import (
	"context"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	auditFaultFirstLook = 5 * time.Minute
	auditFaultInterval  = 30 * time.Second
	auditFaultAfter     = 2 * time.Minute // a failed look: the fault message is due when the episode has been open this long
	auditFaultQuiet     = 5 * time.Minute // an episode closes when the looks have been ok for this long
	auditFaultRetry     = 5 * time.Minute

	auditFaultFileName = "audit-fault-notify.json"

	auditNotifyAuditAction = "eventfile.notify"
	auditNotifyAuditTarget = "audit_append"

	auditOutcomeOK     = "ok"
	auditOutcomeFailed = "failed"
	auditOutcomeBlind  = "blind"
)

type auditEpisode struct {
	open        bool
	since       time.Time // the time of the look that opened it
	lastBad     time.Time // the time of the last look that was not ok
	announced   bool      // the fault message was delivered, or logged where Telegram is off
	delivered   bool      // ... and delivered: a state file holds the episode
	fromFile    bool      // restored from the state file of an earlier process
	errLogged   bool
	recoveryDue bool
	strong      bool      // the fault message sent was the first form (kept in memory only: after a restart it is unknown)
	lastSend    time.Time // the last attempt to send, for the retry rule
}

type auditFaultWatcher struct {
	mu         sync.Mutex
	ep         auditEpisode
	now        func() time.Time
	read       func(now time.Time) auditProbeView
	sendFn     func(ctx context.Context, cfg telegramConfig, text string) error
	stateDirFn func() string
}

func newAuditFaultWatcher() *auditFaultWatcher {
	return &auditFaultWatcher{now: time.Now, read: func(now time.Time) auditProbeView { return readAuditProbe(authStateDirFromFlags(), now) }}
}

func (w *auditFaultWatcher) stateDir() string {
	if w.stateDirFn != nil {
		return w.stateDirFn()
	}
	return authStateDirFromFlags()
}

func (w *auditFaultWatcher) send(cfg telegramConfig, text string) error {
	if w.sendFn != nil {
		return w.sendFn(context.Background(), cfg, text)
	}
	return telegramSend(context.Background(), cfg, text)
}

// episode says whether an episode is open and when it began (for a test and for a view; the route does not read it).
func (w *auditFaultWatcher) episode() (open bool, since time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ep.open, w.ep.since
}

// ---------------------------------------------------------------------------------------------------------------
// the messages: plain text, numbers, times and fixed sentences. No user name, no address, no path.

func auditFaultTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// auditFaultMessage is the fault message of the look at which it is sent. Only a word of the strong class says that events are
// not recorded; every other fault says "cannot prove", because that is all the record shows.
func auditFaultMessage(since time.Time, v auditProbeView, j auditJudgement) string {
	var text string
	if j.class == "strong" {
		text = fmt.Sprintf("\u26d4 ovpn-admin audit FAULT: the connection hooks cannot append to their event file\nFirst seen %s, last tested %s ago: opening the file for appending failed (%s). While that lasts, VPN logins work but no connect, disconnect or login event is recorded, and a ban loses its user name. For each event they lose, the hooks print one line \"audit: cannot write to\" into the log of the openvpn container. The reason and the fix are in the audit_append line of the self-test and in the banner of the panel.",
			auditFaultTime(since), selfTestAgo(v.age), j.row)
	} else {
		var state string
		switch j.class {
		case "weak":
			state = fmt.Sprintf("the write test could not use the event file, last tested %s ago (%s)", selfTestAgo(v.age), j.row)
		case "spacelose", "spacedir":
			state = fmt.Sprintf("a write beside the event file failed, last tested %s ago (%s)", selfTestAgo(v.age), j.row)
		default: // noanswer and every blind case
			state = j.what
		}
		text = fmt.Sprintf("\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen %s: %s. The reason and the fix are in the audit_append line of the self-test and in the banner of the panel.",
			auditFaultTime(since), state)
	}
	return splitTelegramText(text, telegramMaxText)[0]
}

// auditRecoveryMessage is the recovery after the first form of the fault message (strong) or after the second. minutes is the
// whole minutes from the start of the episode to its last look that was not ok; the 5 quiet minutes are not counted.
func auditRecoveryMessage(since time.Time, minutes int, strong bool) string {
	if strong {
		return splitTelegramText(fmt.Sprintf("\u2705 ovpn-admin audit: the write test passes again, the event file opens for appending. A fault was seen from %s for about %d min. Connection events of about that time may be missing; after a full disk the first event that follows may be missing too. The test runs once a minute, so neither end is known to better than about 2 minutes. To count the lost events, count the lines \"audit: cannot write to\" in the log of the openvpn container.",
			auditFaultTime(since), minutes), telegramMaxText)[0]
	}
	return splitTelegramText(fmt.Sprintf("\u2705 ovpn-admin audit: the write test passes again. A fault was seen from %s for about %d min.", auditFaultTime(since), minutes), telegramMaxText)[0]
}

// ---------------------------------------------------------------------------------------------------------------
// the state file: audit-fault-notify.json, with the fields of the re-hash alert's record

// loadFaultState is read once, before the first look. An invalid file is moved aside and treated as closed. An open record
// restores the episode as announced, with lastBad at the time of the restart: the same episode, no second message.
func (w *auditFaultWatcher) loadFaultState() {
	now := w.now()
	var rec rehashFaultRecord
	if !loadStateFile(w.stateDir(), auditFaultFileName, &rec, func() error { return rec.validate(now) }, now) {
		return
	}
	if rec.Since == "" {
		return // closed
	}
	since, _ := parseRehashTime(rec.Since)
	w.mu.Lock()
	w.ep = auditEpisode{open: true, since: since, lastBad: now, announced: true, delivered: true, fromFile: true, errLogged: true}
	w.mu.Unlock()
}

func (w *auditFaultWatcher) saveFaultState(rec rehashFaultRecord) {
	if err := saveStateFile(w.stateDir(), auditFaultFileName, rec); err != nil {
		log.Warnf("audit append: the fault state %s was not saved: %v", auditFaultFileName, err)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the episode

func (w *auditFaultWatcher) retryDue(now time.Time) bool {
	return w.ep.lastSend.IsZero() || now.Sub(w.ep.lastSend) >= auditFaultRetry
}

// look makes one look at the record and moves the episode by its outcome. It is called by loop and by nothing else (a test calls
// it with a clock of its own).
func (w *auditFaultWatcher) look() {
	now := w.now()
	v := w.read(now)
	j := judgeAudit(v)
	outcome := auditOutcomeFailed
	switch {
	case v.blind != "":
		outcome = auditOutcomeBlind
	case j.state == auditStateOK:
		outcome = auditOutcomeOK
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ep := &w.ep
	switch outcome {
	case auditOutcomeFailed, auditOutcomeBlind:
		switch {
		case !ep.open:
			*ep = auditEpisode{open: true, since: now}
		case ep.announced:
			ep.recoveryDue = false // a recovery that was due and not yet delivered is dropped
		}
		ep.lastBad = now
		if !ep.announced && (outcome == auditOutcomeBlind || now.Sub(ep.since) >= auditFaultAfter) {
			w.sendFaultLocked(now, v, j)
		}
	default: // ok
		if !ep.open || now.Sub(ep.lastBad) < auditFaultQuiet {
			return
		}
		if !ep.announced {
			*ep = auditEpisode{} // it was never announced: closed in silence
			return
		}
		ep.recoveryDue = true
		w.sendRecoveryLocked(now)
	}
}

func (w *auditFaultWatcher) sendFaultLocked(now time.Time, v auditProbeView, j auditJudgement) {
	ep := &w.ep
	if !ep.errLogged {
		ep.errLogged = true
		log.Errorf("audit append: %s", auditCheckText(v, j, auditFileLabel()))
	}
	cfg, _ := telegramConfigFromEnv()
	if !cfg.enabled {
		ep.announced = true // logged; no message and no file
		return
	}
	if !w.retryDue(now) {
		return
	}
	ep.lastSend = now
	minutes := int(now.Sub(ep.since) / time.Minute)
	if err := w.send(cfg, auditFaultMessage(ep.since, v, j)); err != nil {
		log.Warnf("audit append: the fault message was not delivered: %v", err)
		_ = adminAudit.system(auditNotifyAuditAction, auditNotifyAuditTarget, false, fmt.Sprintf("fault: %d min, delivery failed: %v", minutes, err))
		return
	}
	_ = adminAudit.system(auditNotifyAuditAction, auditNotifyAuditTarget, true, fmt.Sprintf("fault: %d min, sent", minutes))
	ep.announced, ep.delivered, ep.strong = true, true, j.class == "strong"
	ep.lastSend = time.Time{} // the retry rule is about a send that failed: a delivered message holds nothing back
	w.saveFaultState(rehashFaultRecord{Version: 1, Since: ep.since.UTC().Format(time.RFC3339), Announced: now.UTC().Format(time.RFC3339)})
}

func (w *auditFaultWatcher) sendRecoveryLocked(now time.Time) {
	ep := &w.ep
	minutes := int(ep.lastBad.Sub(ep.since) / time.Minute)
	closeIt := func() {
		file := ep.delivered
		*ep = auditEpisode{}
		if file {
			w.saveFaultState(rehashFaultRecord{Version: 1})
		}
	}
	cfg, why := telegramConfigFromEnv()
	if !cfg.enabled {
		log.Infof("audit append: the write test passes again; a fault was seen from %s for about %d min (no message: %s)", auditFaultTime(ep.since), minutes, why)
		closeIt()
		return
	}
	if !w.retryDue(now) {
		return
	}
	ep.lastSend = now
	if err := w.send(cfg, auditRecoveryMessage(ep.since, minutes, ep.strong)); err != nil {
		log.Warnf("audit append: the recovery message was not delivered: %v", err)
		_ = adminAudit.system(auditNotifyAuditAction, auditNotifyAuditTarget, false, fmt.Sprintf("recovery: %d min, delivery failed: %v", minutes, err))
		return
	}
	_ = adminAudit.system(auditNotifyAuditAction, auditNotifyAuditTarget, true, fmt.Sprintf("recovery: %d min, sent", minutes))
	log.Infof("audit append: the write test passes again; a fault was seen from %s for about %d min", auditFaultTime(ep.since), minutes)
	closeIt()
}

// loop looks first after `first` and then every `every`, until stop is closed (a nil stop never ends). The state file is read
// once, before the first look.
func (w *auditFaultWatcher) loop(stop <-chan struct{}, first, every time.Duration) {
	w.loadFaultState()
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			w.look()
			timer.Reset(every)
		case <-stop:
			return
		}
	}
}

// startAuditFaultWatcher starts the loop of the panel process. It is one of the loops that always start.
func startAuditFaultWatcher() {
	w := newAuditFaultWatcher()
	go w.loop(nil, auditFaultFirstLook, auditFaultInterval)
}
