package src

// LOCAL PATCH (ovpn-admin), sixth modification: the hook-side failure report.
//
// A successful password login whose hash stays below cost 12 and leaves nothing behind (the new hash could not be made, or
// the update failed and staging failed too) used to be invisible: one line on the hook's stderr, no entry for the applier,
// so the panel's spool and drain checks were green. Now the hook also leaves a report, in a directory of its own that the
// layout step of the openvpn container makes for the hook user (setup/layout.sh; this tool never makes it, for the reason
// the spool directory is not made here either), and the panel's hash_cost check reads it.
//
//   - Only with --rehash-report-dir (OpenvpnUser.ReportDir). Without it nothing is reported and nothing is cleared, so every
//     other caller of this tool behaves as before.
//   - One file per user, named like a spool entry (sha256(user name) in hex plus .json), written the way a spool entry is
//     written (writeFileAtomic). Content: {"version":1,"user":...,"old_sha256":<sha256 of the stored hash string the failed
//     login saw>,"time":<unix>}. No hash, no password, no error text.
//   - If any step of that write fails, an empty file is left under the final name instead (create or truncate only, no data
//     write, no symlink followed, mode 0600), so that an older report for another hash cannot survive and the file name alone
//     tells the panel which account it is about. An empty report counts as live there.
//   - If that fails too, one more line goes to stderr with the user name and the error. The login succeeds in every case; no
//     step of this file can fail it.
//   - The report of a user is removed at the end of every successful password login that did not end in a failing exit: the
//     hash was stored, an entry was staged, an entry was already waiting, the row changed meanwhile, or the hash is already at
//     cost 12. A missing file is the normal case and a failed removal is ignored: the panel does not depend on the removal,
//     a report stops counting when the stored hash is no longer the one it names.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const rehashReportVersion = 1

// generateHash makes the cost 12 hash of the password just verified. It is a variable only so that a test can make that step fail.
var generateHash = bcrypt.GenerateFromPassword

type rehashReport struct {
	Version   int    `json:"version"`
	User      string `json:"user"`
	OldSHA256 string `json:"old_sha256"`
	Time      int64  `json:"time"`
}

// reportFile is the path of the report of a user, "" when no report directory was given.
func (oUser *OpenvpnUser) reportFile(user string) string {
	if oUser.ReportDir == "" {
		return ""
	}
	return filepath.Join(oUser.ReportDir, spoolFileName(user))
}

// reportRehashFailure records that the re-hash of user failed while the stored hash was storedHash. It never fails the login.
func (oUser *OpenvpnUser) reportRehashFailure(user, storedHash string) {
	path := oUser.reportFile(user)
	if path == "" {
		return
	}
	sum := sha256.Sum256([]byte(storedHash))
	data, err := json.Marshal(rehashReport{Version: rehashReportVersion, User: user, OldSHA256: hex.EncodeToString(sum[:]), Time: time.Now().Unix()})
	if err == nil {
		err = writeFileAtomic(oUser.ReportDir, spoolFileName(user), data)
	}
	if err == nil {
		return
	}
	if terr := truncateReportFile(path); terr != nil {
		fmt.Fprintf(rehashLog, "openvpn-user: warning: the failed re-hash of %q could not be reported: %v; an empty report could not be made either: %v\n", user, err, terr)
	}
}

// clearRehashReport removes the report of user, if there is one. A failure is ignored.
func (oUser *OpenvpnUser) clearRehashReport(user string) {
	if path := oUser.reportFile(user); path != "" {
		_ = os.Remove(path)
	}
}

// truncateReportFile leaves an empty regular file of mode 0600 under path: created, or emptied in place. It follows no symlink
// and writes no data.
func truncateReportFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	_ = f.Chmod(0600)
	return nil
}
