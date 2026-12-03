package main

// The strict reader of the small state files of the re-hash work (D4): hash-cost-notify.json, hash-cost-last.json,
// rehash-fault-notify.json, and the two records the session witness and the openvpn container leave in the state directory,
// rehash-witness.json and rehash-probe.json. It follows the spool's reader (third_party/openvpn-user/src/rehash_spool.go): opened
// with no symlink following and non-blocking, refused unless it is a regular file under a size limit, read through a limit,
// decoded with unknown fields refused, then the end of the file is required. The login-lock loader is not used and not edited.
//
// The writer is writeFileAtomic0600 (authguard.go).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// the largest state file the panel reads, a size above this is refused (SPEC Q3); the witness record has its own limit
	rehashStateMaxBytes = 1 << 20
	// a time in a state file may be this far ahead of the clock
	rehashStateFutureSlack = 5 * time.Minute

	hashNoticeFileName     = "hash-cost-notify.json"
	hashSnapshotFileName   = "hash-cost-last.json"
	rehashFaultFileName    = "rehash-fault-notify.json"
	rehashWitnessFileName  = "rehash-witness.json"
	rehashProbeFileName    = "rehash-probe.json"
	rehashReportDirName    = "rehash-failed"
	rehashReportMaxBytes   = 4096
	rehashStateOwnerFailed = "the state directory is not a real directory owned by the panel's own user and closed to group and others"
)

// rehashSHA is the SHA-256 of a string in lower case hex: the key of an account in the state files (never its name) and the
// fingerprint of a stored hash.
func rehashSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// rehashSpoolEntryName is the file name the hook gives the entry and the report of a user: sha256(user name) in hex plus .json
// (third_party/openvpn-user/src/rehash_spool.go spoolFileName).
func rehashSpoolEntryName(user string) string { return rehashSHA(user) + ".json" }

// rehashStateDirTrusted says whether the state directory may hold state files: a real directory (not a symlink), owned by the
// user the panel runs as, not writable by group or others. Anything else and no file is read or written there.
func rehashStateDirTrusted(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case err != nil:
		return err
	case !fi.IsDir():
		return errors.New(rehashStateOwnerFailed)
	case fi.Mode().Perm()&0o022 != 0:
		return errors.New(rehashStateOwnerFailed)
	}
	if uid, ok := fileOwner(fi); ok && uid != os.Geteuid() {
		return errors.New(rehashStateOwnerFailed)
	}
	return nil
}

// readStrictFile reads a regular file of at most limit bytes without following a symlink and without blocking on a FIFO.
// found is false and the error nil when it does not exist.
func readStrictFile(path string, limit int64) (data []byte, found bool, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, true, err
	}
	if !fi.Mode().IsRegular() {
		return nil, true, errors.New("not a regular file")
	}
	if fi.Size() > limit {
		return nil, true, fmt.Errorf("larger than %d bytes", limit)
	}
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, true, err
	}
	if int64(len(data)) > limit {
		return nil, true, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, true, nil
}

// decodeStrictJSON decodes one JSON value into dst: unknown fields refused, trailing data refused.
func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the JSON value")
	}
	return nil
}

// readStrictJSON is readStrictFile and decodeStrictJSON together.
func readStrictJSON(path string, limit int64, dst any) (found bool, err error) {
	data, found, err := readStrictFile(path, limit)
	if err != nil || !found {
		return found, err
	}
	return true, decodeStrictJSON(data, dst)
}

// rehashMovedAside is the list of files that could be neither moved aside nor deleted: they are ignored for the life of the process.
var (
	rehashIgnoredMu sync.Mutex
	rehashIgnored   = map[string]bool{}
)

func rehashFileIgnored(path string) bool {
	rehashIgnoredMu.Lock()
	defer rehashIgnoredMu.Unlock()
	return rehashIgnored[path]
}

// rehashMoveAside takes an invalid state file out of the way: moved to <name>.corrupt-<unix time>; when that fails the file is
// deleted; when that fails too it is ignored for the life of the process. Every step is logged. now is the clock of the caller.
func rehashMoveAside(path string, now time.Time, why error) {
	aside := path + ".corrupt-" + strconv.FormatInt(now.Unix(), 10)
	if err := os.Rename(path, aside); err == nil {
		log.Warnf("%s is not valid (%v): moved aside to %s", filepath.Base(path), why, filepath.Base(aside))
		return
	} else {
		log.Warnf("%s is not valid (%v) and could not be moved aside: %v", filepath.Base(path), why, err)
	}
	if err := os.Remove(path); err == nil {
		log.Warnf("%s was deleted", filepath.Base(path))
		return
	} else {
		log.Warnf("%s could not be deleted: %v: it is ignored until the panel restarts", filepath.Base(path), err)
	}
	rehashIgnoredMu.Lock()
	rehashIgnored[path] = true
	rehashIgnoredMu.Unlock()
}

// loadStateFile reads a state file the panel writes, for the lifecycle, the snapshot and the fault record. ok is true when a valid
// record was decoded into dst; an invalid file is moved aside and ok is false (treated as absent). trusted is false when the state
// directory cannot be trusted: nothing is read then.
func loadStateFile(dir, name string, dst any, validate func() error, now time.Time) (ok bool) {
	if err := rehashStateDirTrusted(dir); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Warnf("%s: %v: no state is read or written, it lives in memory only", name, err)
		}
		return false
	}
	path := filepath.Join(dir, name)
	if rehashFileIgnored(path) {
		return false
	}
	found, err := readStrictJSON(path, rehashStateMaxBytes, dst)
	if err == nil && found && validate != nil {
		err = validate()
	}
	switch {
	case !found:
		return false
	case err != nil:
		rehashMoveAside(path, now, err)
		return false
	}
	return true
}

// saveStateFile writes a state file with writeFileAtomic0600, only into a trusted directory.
func saveStateFile(dir, name string, v any) error {
	if err := rehashStateDirTrusted(dir); err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic0600(filepath.Join(dir, name), append(data, '\n'))
}

// parseRehashTime parses an RFC 3339 time of a state file.
func parseRehashTime(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }
