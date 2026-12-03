package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// Root-side applier of the password re-hash spool.
//
// The OpenVPN login hook runs as nobody and cannot write users.db (root's), so a login with a hash below bcrypt cost
// 12 leaves the new hash as a small file in users.db.rehash/ (see third_party/openvpn-user/src/rehash_spool.go).
// The panel creates that directory (owned by the hook user, mode 0700) and drains it: once at start and then every
// rehashSpoolInterval. An idle panel reads nothing but one directory entry per round; the openvpn-user command
// "rehash-apply" runs only when the directory is not empty. The command stores a hash only where the row still holds the
// hash the entry replaces; a stale entry is dropped. Nothing is ever written about a password or a hash: one info line
// per applied entry carries the user name and the costs.

const (
	rehashSpoolInterval = 5 * time.Second
	rehashApplyTimeout  = 90 * time.Second
	rehashWarnEvery     = time.Minute
)

// rehashAppliedRe and rehashDroppedRe read the lines "openvpn-user rehash-apply" prints. The user name arrives
// quoted (%q) from a file the hook user wrote: it is unquoted and checked before it is used for anything.
var (
	rehashAppliedRe = regexp.MustCompile(`^openvpn-user: rehash applied user=("(?:[^"\\]|\\.)*") cost ([0-9]{1,2}) -> 12$`)
	rehashDroppedRe = regexp.MustCompile(`^openvpn-user: rehash dropped user=("(?:[^"\\]|\\.)*"): (.{0,200})$`)
)

func rehashSpoolDir() string { return *authDatabase + ".rehash" }

// rehashHookOwner is the user the OpenVPN hooks run as ("user nobody" in setup/openvpn.conf).
func rehashHookOwner() (uid, gid int) {
	uid, gid = 65534, 65534
	if u, err := user.Lookup("nobody"); err == nil {
		if n, err := strconv.Atoi(u.Uid); err == nil {
			uid = n
		}
		if n, err := strconv.Atoi(u.Gid); err == nil {
			gid = n
		}
	}
	return uid, gid
}

// ensureRehashSpoolDir creates the spool directory (0700, owned by the hook user) or checks the one that is there.
// A symlink or a plain file in its place is an error. When the panel may not chown, the directory stays the panel's own
// and the hook warns once per login that it cannot spool: the login itself is never affected.
func ensureRehashSpoolDir(dir string, uid, gid int) error {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	case err != nil:
		return err
	case !fi.IsDir():
		return fmt.Errorf("%s exists and is not a directory (a symlink or a file)", dir)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		return fmt.Errorf("%s was made but could not be handed to the hook user %d:%d, the login hook cannot spool a re-hash: %w", dir, uid, gid, err)
	}
	return nil
}

// rehashSpoolNonEmpty reads one entry of the directory. err is set when the directory could not be opened or read (a missing
// directory included): such a directory still looks empty to the drain (nothing waits that can be seen), but the fast alert of
// rehash_fault.go must tell "could not read" apart from "empty", because only an empty spool proves a recovery.
func rehashSpoolNonEmpty(dir string) (nonEmpty bool, err error) {
	d, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	names, err := d.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	return err == nil && len(names) > 0, err
}

type rehashLine struct {
	user    string
	oldCost int
	dropped string // non-empty: the entry was dropped, and why
}

// parseRehashApplyOutput reads the lines of "openvpn-user rehash-apply". Lines it does not know, and lines whose user
// name is not a valid user name, are ignored: the output comes from a command that read files the hook user wrote.
func parseRehashApplyOutput(out string) (applied, dropped []rehashLine, other []string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := rehashAppliedRe.FindStringSubmatch(line); m != nil {
			u, err := strconv.Unquote(m[1])
			c, cerr := strconv.Atoi(m[2])
			if err == nil && cerr == nil && validateLegacyUsername(u) == nil {
				applied = append(applied, rehashLine{user: u, oldCost: c})
				continue
			}
		}
		if m := rehashDroppedRe.FindStringSubmatch(line); m != nil {
			u, err := strconv.Unquote(m[1])
			if err == nil && (u == "?" || validateLegacyUsername(u) == nil) {
				dropped = append(dropped, rehashLine{user: u, dropped: m[2]})
				continue
			}
		}
		other = append(other, truncateRunes(line, 200))
	}
	return applied, dropped, other
}

// rehashSpoolApplier drains the spool.
type rehashSpoolApplier struct {
	dir      string
	run      func(ctx context.Context) (string, error) // runs "openvpn-user rehash-apply"
	lastWarn time.Time
	now      func() time.Time

	// lastError and lastErrorAt are what the last drain that failed said and when. They are set on every failure (the
	// warn below is throttled to one a minute, so the log alone can hide a drain that fails every five seconds) and
	// cleared by the next drain that ends without one. --selftest reads them through LastError and writes nothing.
	errMu       sync.Mutex
	lastError   string
	lastErrorAt time.Time
	// outcome is what the last drain ended in, for the fast fault alert (rehash_fault.go); drainOnce records it, afterDrain reads it
	outcome string

	// the fast fault alert: the episode, moved only by the loop (afterDrain), and its two seams
	epMu       sync.Mutex
	ep         rehashEpisode
	stateDirFn func() string
	sendFn     func(ctx context.Context, cfg telegramConfig, text string) error
}

// LastError is the failure of the last drain ("" when it had none) and the time it happened.
func (a *rehashSpoolApplier) LastError() (string, time.Time) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	return a.lastError, a.lastErrorAt
}

func (a *rehashSpoolApplier) setOutcome(o string) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	a.outcome = o
}

func (a *rehashSpoolApplier) setLastError(msg string) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	if msg == "" {
		a.lastError, a.lastErrorAt = "", time.Time{}
		return
	}
	a.lastError, a.lastErrorAt = truncateRunes(msg, 300), a.now()
}

// activeRehashApplier is the applier the panel started; nil in a process that has none (the --selftest command line).
var activeRehashApplier atomic.Pointer[rehashSpoolApplier]

func newRehashSpoolApplier() *rehashSpoolApplier {
	return &rehashSpoolApplier{
		dir: rehashSpoolDir(),
		run: func(ctx context.Context) (string, error) {
			var stdout, stderr bytes.Buffer
			cmd := exec.CommandContext(ctx, "openvpn-user", "rehash-apply", "--db.path="+*authDatabase)
			cmd.Stdout = io.Writer(&stdout)
			cmd.Stderr = io.Writer(&stderr)
			err := cmd.Run()
			if err != nil {
				return stdout.String() + stderr.String(), err
			}
			return stdout.String(), nil
		},
		now: time.Now,
	}
}

func (a *rehashSpoolApplier) warn(format string, args ...any) {
	if now := a.now(); now.Sub(a.lastWarn) >= rehashWarnEvery {
		a.lastWarn = now
		log.Warnf(format, args...)
	}
}

// drainOnce applies what is in the spool. It does nothing when the directory is empty or missing.
func (a *rehashSpoolApplier) drainOnce() {
	nonEmpty, rerr := rehashSpoolNonEmpty(a.dir)
	if !nonEmpty {
		a.setLastError("") // nothing waits, so nothing is failing (a spool that cannot be read looks empty here, as it always did)
		if rerr != nil {
			a.setOutcome(rehashOutcomeUnknown)
		} else {
			a.setOutcome(rehashOutcomeEmpty)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), rehashApplyTimeout)
	defer cancel()
	out, err := a.run(ctx)
	applied, dropped, other := parseRehashApplyOutput(out)
	failure := ""
	for _, l := range applied {
		log.Infof("rehash applied: user=%s cost %d -> 12", l.user, l.oldCost)
		auditRehashNotice(l.user, fmt.Sprintf("%scost %d -> 12", rehashNoticePrefix, l.oldCost))
	}
	for _, l := range dropped {
		log.Warnf("rehash dropped: user=%s: %s", l.user, l.dropped)
	}
	// A line the parser does not know is where "openvpn-user rehash-apply" reports an entry it could not store: it
	// prints "warning: rehash not applied user=...: <sqlite error>" and still exits 0, so the lines count as a
	// failure of the drain next to a non-zero exit.
	for _, line := range other {
		failure = line
		a.warn("rehash spool: %s", line)
	}
	if err != nil {
		failure = fmt.Sprintf("openvpn-user rehash-apply failed: %v", err)
		a.warn("rehash spool: openvpn-user rehash-apply failed (the entries stay and are tried again): %v", err)
	}
	a.setLastError(failure)
	if failure != "" {
		a.setOutcome(rehashOutcomeFailed)
	} else {
		a.setOutcome(rehashOutcomeOK)
	}
}

// loop drains once at start, then on a ticker. It stops when ctx ends.
func (a *rehashSpoolApplier) loop(ctx context.Context, interval time.Duration, uid, gid int) {
	if err := ensureRehashSpoolDir(a.dir, uid, gid); err != nil {
		log.Warnf("rehash spool: %v", err)
	}
	a.loadFaultState() // before the first drain: an open record of an earlier process is the same episode
	a.drainOnce()
	a.afterDrain()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := os.Lstat(a.dir); errors.Is(err, os.ErrNotExist) { // the database directory may have appeared since the start
				if err := ensureRehashSpoolDir(a.dir, uid, gid); err != nil {
					a.warn("rehash spool: %v", err)
				}
			}
			a.drainOnce()
			a.afterDrain()
		}
	}
}

// startRehashSpoolApplier is called once at start when password authentication is on.
func startRehashSpoolApplier() {
	uid, gid := rehashHookOwner()
	a := newRehashSpoolApplier()
	activeRehashApplier.Store(a)
	go a.loop(context.Background(), rehashSpoolInterval, uid, gid)
}
