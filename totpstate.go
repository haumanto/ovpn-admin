package main

// The TOTP state file (SPEC D13): where the second factor of the panel login lives.
//
// One file, admin-totp.json, in the state directory (--state.dir / OVPN_STATE_DIR, F21), beside the lock
// file (auth-throttle.json) and written the same way (writeFileAtomic0600: directory 0700, temporary file
// 0600, fsync, rename). It holds the secret, the recovery code hashes with their used marks, and the highest
// accepted step.
//
// THE SECRET IS STORED IN THE CLEAR, ON PURPOSE. The server has to compute the code from it, so it cannot be
// kept as a hash, and encrypting it with a key kept next to it would be decoration. Nobody should "fix" that.
// What follows from it, named: a backup of the state directory contains the second factor, and under compose
// the VPN container mounts the same directory and can read it. Both already hold the CA key or sit next to
// it. The file carries the same warning in its own "comment" field, for whoever opens it.
//
// The file is NOT part of the slave sync and must stay out of it. The archives are built from pki/ under the
// easy-rsa path and from the CCD directory (F27), so it is outside them; checkTOTPStateDir refuses a state
// directory that would sit inside one of those two trees, and a test builds both archives to prove it.
//
// Failure rules (D13), all fail closed:
//   - absent file: a first run (or a reset directory; the two cannot be told apart). Bootstrap.
//   - damaged file (unreadable, not JSON, wrong version, a secret or a hash that is not what it should be):
//     moved aside, so the evidence stays, and the panel goes to bootstrap. It is never read as "no second
//     factor needed": a store without a secret accepts no code at all. The report names which of the two
//     happened, so the log can tell a first run from a damaged file.
//   - not writable at start: in session-totp mode the panel refuses to start (checkTOTPStateDir gives the
//     sentence; the mode switch of step 5 calls it).
//   - not writable later: a login with a code keeps working (the replay value is in memory, and the start
//     floor of D7 covers a restart). A recovery code and a re-enrollment are refused with a clear message,
//     because both must be stored before they count.
//
// Nothing here touches a request, the lock or the audit trail.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	totpStateFileName = "admin-totp.json"
	totpStateVersion  = 1
	totpStateMaxBytes = 1 << 20
)

// totpStateComment is written into the file itself (field "comment").
const totpStateComment = "THE SECRET BELOW IS STORED IN THE CLEAR ON PURPOSE: the server must compute the code from it, so it cannot be hashed, and encrypting it with a key kept next to it would be decoration. A backup of this directory contains the second factor. This file is not part of the slave sync and must stay out of it. To start over (lost phone and lost recovery codes): stop the panel, delete this file, start the panel; it comes up in bootstrap and prints a setup code in its log."

type totpStateJSON struct {
	Version     int                `json:"version"`
	Comment     string             `json:"comment"`
	Secret      string             `json:"secret"` // base32, the text form the operator saw at enrollment
	Recovery    []totpRecoveryJSON `json:"recovery"`
	HighestStep int64              `json:"highest_step"`
}

type totpRecoveryJSON struct {
	Hash string `json:"hash"` // sha256, hex, of the recovery code; the code itself is never stored
	Used bool   `json:"used"`
}

// totpDisk is the content of a valid file.
type totpDisk struct {
	secret []byte
	hashes []string // every recovery hash, in file order
	used   []string // the ones marked used
	step   int64
}

// totpRecoveryHash is the stored form of a recovery code: sha256, lower-case hex, of the string given. What
// a code looks like and how it is normalised before this call is the business of the recovery step (D12).
func totpRecoveryHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func validTOTPRecoveryHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validTOTPRecoveryHashes(hashes []string) error {
	seen := map[string]bool{}
	for _, h := range hashes {
		if !validTOTPRecoveryHash(h) {
			return errors.New("a recovery hash is not 64 lower-case hex characters")
		}
		if seen[h] {
			return errors.New("a recovery hash appears twice")
		}
		seen[h] = true
	}
	return nil
}

func totpStatePath(dir string) string { return filepath.Join(dir, totpStateFileName) }

// encodeTOTPState is the bytes of the file. used lists the recovery hashes to mark used; a key that is not
// one of the hashes is ignored.
func encodeTOTPState(secret []byte, hashes, used []string, step int64) ([]byte, error) {
	isUsed := make(map[string]bool, len(used))
	for _, u := range used {
		isUsed[u] = true
	}
	f := totpStateJSON{
		Version:     totpStateVersion,
		Comment:     totpStateComment,
		Secret:      totpSecretBase32(secret),
		Recovery:    make([]totpRecoveryJSON, 0, len(hashes)),
		HighestStep: step,
	}
	for _, h := range hashes {
		f.Recovery = append(f.Recovery, totpRecoveryJSON{Hash: h, Used: isUsed[h]})
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// parseTOTPState reads the bytes of a file. Anything that is not exactly what encodeTOTPState writes in
// shape (one JSON value, version 1, a 160-bit secret, valid unique hashes, a step that is not negative) is
// an error: the file is then damaged.
func parseTOTPState(data []byte) (totpDisk, error) {
	var d totpDisk
	dec := json.NewDecoder(strings.NewReader(string(data)))
	var f totpStateJSON
	if err := dec.Decode(&f); err != nil {
		return d, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return d, errors.New("data after the JSON value")
	}
	if f.Version != totpStateVersion {
		return d, fmt.Errorf("unknown version %d", f.Version)
	}
	secret, err := parseTOTPSecret(f.Secret)
	if err != nil {
		return d, err
	}
	if f.HighestStep < 0 {
		return d, errors.New("the highest step is negative")
	}
	d.secret = secret
	d.step = f.HighestStep
	for _, r := range f.Recovery {
		d.hashes = append(d.hashes, r.Hash)
		if r.Used {
			d.used = append(d.used, r.Hash)
		}
	}
	if err := validTOTPRecoveryHashes(d.hashes); err != nil {
		return totpDisk{}, err
	}
	return d, nil
}

// totpStateWriteError is a state file that cannot be written. Its text is the message the operator gets
// when a recovery code or a re-enrollment is refused for that reason.
type totpStateWriteError struct {
	path string
	err  error
}

func (e *totpStateWriteError) Error() string {
	return fmt.Sprintf("the TOTP state file %s cannot be written (%v): recovery codes and re-enrollment are refused until the state directory is writable again", e.path, e.err)
}

func (e *totpStateWriteError) Unwrap() error { return e.err }

// totpOutcome says what start found.
type totpOutcome int

const (
	// totpStateFirstRun: no file. A first run, or a state directory that was reset; the panel cannot tell
	// which. Bootstrap.
	totpStateFirstRun totpOutcome = iota
	// totpStateLoaded: a valid file. Enrolled.
	totpStateLoaded
	// totpStateDamaged: a file that could not be used, now moved aside. Bootstrap, and not the same thing as
	// a first run: the log says so.
	totpStateDamaged
)

func (o totpOutcome) String() string {
	switch o {
	case totpStateFirstRun:
		return "first run"
	case totpStateLoaded:
		return "loaded"
	case totpStateDamaged:
		return "damaged, moved aside"
	}
	return "unknown"
}

// totpOpenReport is what openTOTPStore found, for the log (and later for the audit line of D10).
type totpOpenReport struct {
	Outcome   totpOutcome
	AsidePath string // totpStateDamaged: where the damaged file went
	Notice    string // one line for the log; empty when there is nothing to say
	// Unsafe marks a Notice that tells the operator the second-factor seed is exposed (a state file readable beyond its
	// owner). That line must reach the operator at every --log.level, so report() prints it with logAlways.
	Unsafe bool
}

// totpEnrollment is one secret with its recovery hashes and its replay rule. It is never changed after it
// is published: a re-enrollment makes a new one.
type totpEnrollment struct {
	secret []byte
	hashes []string
	replay *totpReplay
	// gen is the generation: 1 for the enrollment read at start, then one more for every re-enrollment of this
	// process. A ticket of a begun re-enrollment holds the generation it was issued against (enrollTicket.gen).
	gen uint64
}

// remaining is the number of recovery codes not yet used.
func (e *totpEnrollment) remaining() int {
	e.replay.mu.Lock()
	defer e.replay.mu.Unlock()
	n := 0
	for _, h := range e.hashes {
		if !e.replay.used[h] {
			n++
		}
	}
	return n
}

// totpStore is the second factor as the panel holds it: the secret, the recovery hashes, the replay rule and
// the file that keeps them. A store without an enrollment (first run, damaged file, reset directory)
// accepts no code of any kind.
type totpStore struct {
	path    string
	writeMu sync.Mutex // every write of the file, and the swap of the enrollment; taken after the replay lock, never before
	cur     atomic.Pointer[totpEnrollment]
}

// openTOTPStore reads the state directory at start. It never returns a store that skips the second factor:
// a missing or damaged file gives a store that is not enrolled. An error is returned only when a damaged
// file cannot be moved aside, because then the panel cannot say what state it is in.
func openTOTPStore(dir string, now time.Time) (*totpStore, totpOpenReport, error) {
	s := &totpStore{path: totpStatePath(dir)}
	rep := totpOpenReport{}

	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		rep.Outcome = totpStateFirstRun
		return s, rep, nil
	}
	var d totpDisk
	var mode os.FileMode
	if err == nil {
		var data []byte
		if fi, serr := f.Stat(); serr == nil {
			mode = fi.Mode().Perm()
		}
		data, err = io.ReadAll(&limitedFile{f: f, left: totpStateMaxBytes})
		_ = f.Close()
		if err == nil {
			d, err = parseTOTPState(data)
		}
	}
	if err != nil {
		aside := s.path + ".corrupt-" + strconv.FormatInt(now.Unix(), 10)
		if rerr := os.Rename(s.path, aside); rerr != nil {
			return nil, rep, fmt.Errorf("the TOTP state file %s is not usable (%v) and cannot be moved aside (%v): the panel cannot tell whether a second factor is set, so it does not start", s.path, err, rerr)
		}
		rep.Outcome = totpStateDamaged
		rep.AsidePath = aside
		rep.Notice = fmt.Sprintf("the TOTP state file %s was not usable (%v), moved aside to %s: the panel goes to bootstrap and accepts no code until a new enrollment", s.path, err, aside)
		return s, rep, nil
	}

	rep.Outcome = totpStateLoaded
	if mode&0o077 != 0 {
		rep.Notice = fmt.Sprintf("the TOTP state file %s has mode %04o, expected 0600: it holds the secret in the clear; fix it with: chmod 600 %q", s.path, mode, s.path)
		rep.Unsafe = true
	}
	enr := &totpEnrollment{secret: d.secret, hashes: d.hashes, gen: 1}
	enr.replay = newTOTPReplay(d.step, now, s.persistFor(enr))
	enr.replay.loadUsed(d.used)
	s.cur.Store(enr)
	return s, rep, nil
}

// persistFor is the persist function of one enrollment's replay rule. It writes the whole file: the secret
// and the hashes of that enrollment, and the snapshot it is given. A write for an enrollment that has been
// replaced is refused (errEnrollmentReplaced, which totpReplay.accept turns into a refusal of the code), so a
// login in flight cannot put an old secret back and cannot succeed on it.
func (s *totpStore) persistFor(enr *totpEnrollment) func(totpReplaySnapshot) error {
	return func(snap totpReplaySnapshot) error {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		if s.cur.Load() != enr {
			return errEnrollmentReplaced
		}
		return s.writeLocked(enr.secret, enr.hashes, snap.Used, snap.Step)
	}
}

func (s *totpStore) writeLocked(secret []byte, hashes, used []string, step int64) error {
	data, err := encodeTOTPState(secret, hashes, used, step)
	if err != nil {
		return &totpStateWriteError{path: s.path, err: err}
	}
	if err := writeFileAtomic0600(s.path, data); err != nil {
		return &totpStateWriteError{path: s.path, err: err}
	}
	return nil
}

// Enrolled says whether a second factor is set. When it is false the panel is in bootstrap.
func (s *totpStore) Enrolled() bool { return s.cur.Load() != nil }

// generation is the generation of the current enrollment, 0 when none is enrolled.
func (s *totpStore) generation() uint64 {
	if enr := s.cur.Load(); enr != nil {
		return enr.gen
	}
	return 0
}

// verify compares a six-digit code with the current secret and changes NOTHING: a match is not yet spent. The
// result remembers the enrollment it was compared with. A store that is not enrolled refuses every code: an
// empty secret would otherwise be a key like any other, and anyone could compute its codes.
func (s *totpStore) verify(code string, now time.Time) totpResult {
	enr := s.cur.Load()
	if enr == nil {
		return totpResult{Reason: totpReasonWrong}
	}
	res := totpMatch(enr.secret, code, now, enr.replay)
	res.enr = enr
	return res
}

// commit spends the code of a verify that matched. The login calls it only when the password is right and
// before the session is issued. The replay rule is applied again under its own lock (accept), so of two
// requests that matched one code exactly one wins; and a result of an enrollment that has been replaced
// since is refused (stale), not accepted.
func (s *totpStore) commit(res totpResult) totpResult {
	if !res.OK {
		return res
	}
	if res.enr == nil || s.cur.Load() != res.enr {
		return totpResult{Reason: totpReasonStale, enr: res.enr}
	}
	return totpSpend(res.enr.replay, res)
}

// current says whether res was made against the enrollment that is current now.
func (s *totpStore) current(res totpResult) bool { return s.currentEnrollment(res.enr) }

// currentEnrollment says whether enr is the enrollment that is current now. nil never is. It is the one test of "the
// second factor was replaced since" for BOTH proof kinds: a six-digit code carries the enrollment verify compared it
// with, a recovery code the enrollment consumeRecoveryFor spent it in.
func (s *totpStore) currentEnrollment(enr *totpEnrollment) bool {
	return enr != nil && s.cur.Load() == enr
}

// check is verify and commit in one step, for callers whose proof of identity is the code alone.
func (s *totpStore) check(code string, now time.Time) totpResult {
	return s.commit(s.verify(code, now))
}

// replayValue is the highest accepted step (or the start floor), for tests and for the log.
func (s *totpStore) replayValue() int64 {
	if enr := s.cur.Load(); enr != nil {
		return enr.replay.value()
	}
	return 0
}

// recoveryRemaining is the number of recovery codes not yet used.
func (s *totpStore) recoveryRemaining() int {
	if enr := s.cur.Load(); enr != nil {
		return enr.remaining()
	}
	return 0
}

// consumeRecovery uses one recovery code, given as its hash (totpRecoveryHash). The use is written before
// it counts (D12): when the file cannot be written the answer is false with an error that says why, and the
// code is not consumed. ok is true once, for a hash of this enrollment that is still unused; remaining is
// the number of recovery codes left after the call.
func (s *totpStore) consumeRecovery(hash string) (ok bool, remaining int, err error) {
	_, ok, remaining, err = s.consumeRecoveryFor(hash)
	return ok, remaining, err
}

// consumeRecoveryFor is consumeRecovery that also returns the enrollment the code was compared with and spent in
// (nil when none is enrolled). A caller that goes on to issue something (a session) must check, just before it hands
// it out, that this enrollment is still current (currentEnrollment): a rotation that committed after the spend has
// ended every session it could see, and one made later than that is not among them.
func (s *totpStore) consumeRecoveryFor(hash string) (enr *totpEnrollment, ok bool, remaining int, err error) {
	enr = s.cur.Load()
	if enr == nil {
		return nil, false, 0, nil
	}
	var match string
	for _, h := range enr.hashes { // no early exit: the time does not tell which one matched
		if subtle.ConstantTimeCompare([]byte(h), []byte(hash)) == 1 {
			match = h
		}
	}
	if match == "" {
		return enr, false, enr.remaining(), nil
	}
	ok, err = enr.replay.consume(match)
	return enr, ok, enr.remaining(), err
}

// enroll replaces the second factor: a new secret and new recovery hashes, none used (D11, D12). The file is
// written first; only when that worked does the new enrollment take effect, so a failed write changes
// nothing and the error says why. The replay value carries over (and is at least the start floor of the
// moment), so the code that proved the enrollment cannot be used again.
func (s *totpStore) enroll(secret []byte, hashes []string, now time.Time) error {
	if len(secret) != totpSecretBytes {
		return errors.New("the secret is not 160 bits")
	}
	if err := validTOTPRecoveryHashes(hashes); err != nil {
		return err
	}
	var carried int64
	if old := s.cur.Load(); old != nil {
		carried = old.replay.value() // read before the write lock: the replay lock is taken first, always
	}
	enr := &totpEnrollment{secret: append([]byte(nil), secret...), hashes: append([]string(nil), hashes...)}
	enr.replay = newTOTPReplay(carried, now, s.persistFor(enr))

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.writeLocked(enr.secret, enr.hashes, nil, enr.replay.value()); err != nil {
		return err
	}
	enr.gen = 1
	if old := s.cur.Load(); old != nil {
		enr.gen = old.gen + 1
	}
	s.cur.Store(enr)
	return nil
}

// ---- the start check ----

// totpStateRefusal is the one sentence of a panel that cannot start in session-totp mode because the state
// directory is not usable.
func totpStateRefusal(dir string, cause error) error {
	return fmt.Errorf("the panel cannot start in session-totp mode: the state directory %s is not writable (%v), and enrollment, recovery codes and the replay value all need to write there", dir, cause)
}

// checkTOTPStateDir is the start check of D13. It returns nil when the TOTP state file can be written in
// dir, and otherwise an error whose text is the one sentence the panel prints before it exits non-zero. It
// creates the directory (0700) when it is missing, as the first write would, and tries a file of its own
// (never the state file). It also refuses a directory inside the tree of a sync archive. The mode switch
// (step 5) calls it when the mode is session-totp.
func checkTOTPStateDir(dir string) error {
	if tree := totpStateInSyncTree(dir); tree != "" {
		return fmt.Errorf("the panel cannot start in session-totp mode: the state directory %s lies inside %s, which the slave sync archives, and the TOTP secret must stay out of the sync", dir, tree)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return totpStateRefusal(dir, err)
	}
	probe, err := os.CreateTemp(dir, "."+totpStateFileName+".probe-*") // 0600
	if err != nil {
		return totpStateRefusal(dir, err)
	}
	name := probe.Name()
	werr := probe.Sync()
	cerr := probe.Close()
	_ = os.Remove(name)
	if werr != nil {
		return totpStateRefusal(dir, werr)
	}
	if cerr != nil {
		return totpStateRefusal(dir, cerr)
	}
	return nil
}

// totpStateInSyncTree returns the root of the sync tree that would hold the state file if dir were used,
// or "". The sync archives are built from pki/ under the easy-rsa path and from the CCD directory (F27).
func totpStateInSyncTree(dir string) string {
	file := resolveLoose(totpStatePath(dir))
	for _, tree := range []string{filepath.Join(*easyrsaDirPath, "pki"), *ccdDir} {
		if tree == "" {
			continue
		}
		root := resolveLoose(tree)
		rel, err := filepath.Rel(root, file)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return tree
		}
	}
	return ""
}

// resolveLoose is an absolute path with symlinks resolved as far as the path exists.
func resolveLoose(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	rest := ""
	for cur := abs; ; {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}
