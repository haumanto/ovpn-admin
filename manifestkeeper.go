package main

// The master's policy manifest must exist whenever a slave asks for it, without a restart of the panel.
//
// The manifest is a product of two inputs: the certificate index and the ccd directory. A publish can fail for a reason
// that goes away by itself, and the one that mattered is a fresh master: the panel starts before easy-rsa has made
// pki/index.txt, the publish at start fails with "cannot read the certificate index", and nothing published the manifest
// again until the next restart. A slave then asks for the archive, import.go refuses an archive without a manifest (that
// refusal is right and stays), and the slave waits for ever.
//
// The shape, and why:
//
//   - A publish is made after every user creation. A user's ccd file and the manifest that authorises it are then
//     written by the same call and cannot drift. It is the cheapest hook: the creation already holds the user lock.
//   - A publish that fails, at start or after a creation, is not the end of it. It marks the manifest as pending and
//     a retry loop (backoff from 5 s to 60 s) publishes again until it succeeds. That covers the case no request ever
//     comes for: a fresh master where nobody has created a user yet, or one whose index appears late.
//   - The retry is the same publishPolicyManifest as a request makes: same pass of the ccd directory, same policy-drop
//     guard (a current user's block going from non-empty to empty without a request is refused), same refusal when the
//     manifest on disk cannot be read. Nothing here bypasses a guard; a refused retry stays pending and says so.
//   - A permanent failure is never silent: the first retries are logged, then every tenth one says how long the manifest
//     has been missing: nothing new is published meanwhile, so the policy this master serves has not changed.
//     The line speaks only about the master, because every sentence about what a slave gets has been measured false in
//     some configuration: what a slave gets depends on the slave. The master keeps serving its archives while a publish
//     is pending, and the manifest on disk is byte-identical, so "nothing new is published" and "the policy this master
//     serves has not changed" hold in every state (older manifest, none yet, or one that cannot be read). The one
//     slave clause is scoped to a slave that checks the manifest (client-config-dir on): it refuses the archive whole
//     (an archive without a manifest, a ccd file the older manifest does not authorise, an index that cannot be read),
//     so it imports nothing new. A slave without client-config-dir does not check it, and the line says nothing about
//     what that slave gets (with no manifest ever published there is nothing to refuse, QA's OVPN_CCD=false slave took
//     the change). So the line must not claim what a slave receives, that a slave imports the last manifest, that no
//     slave can sync, or that a sync now will not bring the change. The loop does not give up, because giving up is the
//     defect.
//   - Nothing is published on a timer when nothing failed. A steady master writes nothing here, and publishPolicyManifest
//     itself returns the serial in force without a write when nothing but the serial would change.
//
// A slave never writes a manifest: userCreate does not publish on a slave, and the start block that calls this is the
// master branch of main().

import (
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	manifestRetryBase = 5 * time.Second
	manifestRetryMax  = 60 * time.Second
)

// manifestKeeper publishes a manifest and, when that fails, keeps trying until it has succeeded.
type manifestKeeper struct {
	publish func() (uint64, error)
	base    time.Duration
	max     time.Duration

	pendingSince atomic.Int64 // unix nanoseconds of the first failure not yet repaired; 0: nothing is pending
	kick         chan struct{}
	stop         chan struct{}
	startOnce    sync.Once
	stopOnce     sync.Once
}

func newManifestKeeper(publish func() (uint64, error), base, max time.Duration) *manifestKeeper {
	return &manifestKeeper{publish: publish, base: base, max: max, kick: make(chan struct{}, 1), stop: make(chan struct{})}
}

// masterManifest is the keeper of this panel's own manifest.
var masterManifest = newManifestKeeper(publishMasterManifest, manifestRetryBase, manifestRetryMax)

// publishMasterManifest is one verified publication on the configured storage backend.
func publishMasterManifest() (uint64, error) {
	if *storageBackend == "kubernetes.secrets" {
		return 0, app.ccdPassAndPublish()
	}
	return publishPolicyManifest(nil)
}

// Pending: a publish failed and none has succeeded since.
func (k *manifestKeeper) Pending() bool { return k.pendingSince.Load() != 0 }

// Publish makes one publication. On failure it returns the error, marks the manifest pending and starts (or wakes) the
// retry loop; the caller decides what to tell its own client. reason says who asked, for the log.
func (k *manifestKeeper) Publish(reason string) (uint64, error) {
	serial, err := k.publish()
	if err != nil {
		log.Errorf("policy manifest not published (%s): %v; the panel keeps trying until it is", reason, err)
		k.pendingSince.CompareAndSwap(0, time.Now().UnixNano())
		k.startOnce.Do(func() { go k.loop() })
		select {
		case k.kick <- struct{}{}:
		default:
		}
		return 0, err
	}
	if since := k.pendingSince.Swap(0); since != 0 {
		log.Infof("policy manifest published (%s), serial %d; it had been missing for %s", reason, serial,
			time.Since(time.Unix(0, since)).Round(time.Second))
	}
	return serial, nil
}

// Stop ends the retry loop (tests; a panel never stops it).
func (k *manifestKeeper) Stop() { k.stopOnce.Do(func() { close(k.stop) }) }

func (k *manifestKeeper) loop() {
	for {
		select {
		case <-k.kick:
		case <-k.stop:
			return
		}
		if !k.retryUntilPublished() {
			return
		}
	}
}

// retryUntilPublished returns true when the manifest is no longer pending, false when the keeper was stopped.
func (k *manifestKeeper) retryUntilPublished() bool {
	delay := k.base
	for retries := 1; k.Pending(); retries++ {
		select {
		case <-time.After(delay):
		case <-k.stop:
			return false
		}
		if !k.Pending() {
			break
		}
		if _, err := k.publish(); err != nil {
			if retries <= 3 || retries%10 == 0 {
				since := time.Unix(0, k.pendingSince.Load())
				log.Errorf("policy manifest still not published after %d retries over %s: %v; nothing new is published until it is, so the policy this master serves has not changed, and a slave that checks it imports nothing new",
					retries, time.Since(since).Round(time.Second), err)
			}
			if delay *= 2; delay > k.max {
				delay = k.max
			}
			continue
		}
		since := k.pendingSince.Swap(0)
		if since != 0 {
			log.Infof("policy manifest published after %d retries; it had been missing for %s",
				retries, time.Since(time.Unix(0, since)).Round(time.Second))
		}
	}
	return true
}
