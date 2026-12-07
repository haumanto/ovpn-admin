package src

// LOCAL PATCH (ovpn-admin), eighth modification: the append probe ("audit-probe").
//
// The connection hooks of the openvpn container append one line per event to the event file (setup/audit.sh: a shell redirection
// ">>" inside a subshell with umask 077). When that append fails the login still works, the event is lost for good, and nothing
// tells anybody. This command asks from the hook's side the question the hook asks: can this file be opened for appending? The
// start script of the openvpn container runs it as root, once a minute (setup/audit-probe.sh). It first becomes the user and group
// OpenVPN drops to (BecomeUser, the function the "rehash-probe" command uses; it does not copy it) and ends with an error, having
// opened nothing, when it cannot. Then it makes two tests and prints one line:
//
//	openvpn-user: audit probe user=<number> append=<word> space=<word>
//
// Test 1, "append": open(path, O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, 0600), fstat on the descriptor, a write
// of length 0 through the raw system call, close. No byte is written into the file. An absent file in a writable directory is
// made, empty, as the hook's first event would make it. O_NOFOLLOW and O_NONBLOCK are stricter than the hook on purpose: a link
// is refused, and a FIFO with no reader must not hold the probe.
//
// Test 2, "space": in the directory of the file, unlink .audit-probe (a name that is not there is no error), open it with
// O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, write 4096 random bytes, fsync, close, unlink. Random bytes, because a small or compressible
// file can be stored with no data block. O_EXCL, so that a link, a FIFO or a directory left at that name can neither be followed
// nor waited on. The file is removed on every path, and test 2 runs whether test 1 passed or not.
//
// When a field is not "ok" the system's error text goes to stderr, for an operator who runs the command by hand; the loop does not
// record it. The result is written by the caller as root; this command writes no record of its own.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const (
	// auditProbeSpaceName is the transient file of test 2, beside the event file.
	auditProbeSpaceName = ".audit-probe"
	// auditProbeSpaceBytes is the size of the file of test 2.
	auditProbeSpaceBytes = 4096
)

// auditAppendWord maps the errno of test 1 to its word. A nil error is "ok". Anything not listed is "other".
func auditAppendWord(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.EACCES):
		return "eacces"
	case errors.Is(err, syscall.EPERM):
		return "eperm"
	case errors.Is(err, syscall.EROFS):
		return "erofs"
	case errors.Is(err, syscall.EISDIR):
		return "eisdir"
	case errors.Is(err, syscall.ENOTDIR):
		return "enotdir"
	case errors.Is(err, syscall.ENOSPC):
		return "enospc"
	case errors.Is(err, syscall.EDQUOT):
		return "edquot"
	case errors.Is(err, syscall.ELOOP):
		return "eloop"
	case errors.Is(err, syscall.ENXIO):
		return "enxio"
	case errors.Is(err, syscall.ENOENT):
		return "enoent"
	}
	return "other"
}

// auditSpaceWord maps the errno of test 2 to its word. A nil error is "ok". Anything not listed is "other".
func auditSpaceWord(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.ENOSPC):
		return "enospc"
	case errors.Is(err, syscall.EDQUOT):
		return "edquot"
	case errors.Is(err, syscall.EACCES):
		return "eacces"
	case errors.Is(err, syscall.EPERM):
		return "eperm"
	case errors.Is(err, syscall.EROFS):
		return "erofs"
	case errors.Is(err, syscall.ENOENT):
		return "enoent"
	}
	return "other"
}

// errNotRegular is test 1's "the open worked and what it opened is not a regular file": the word "notreg".
var errNotRegular = errors.New("not a regular file")

// auditAppendError runs test 1 and returns what failed. The word is auditAppendWord(err), except for errNotRegular.
func auditAppendError(path string) error {
	fd, err := auditOpen(path, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat: %w", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return errNotRegular
	}
	// the zero-length write, through the raw call: it costs nothing, and no fault shape rests on it
	if _, err := auditWrite(fd, nil); err != nil {
		return &auditOtherError{fmt.Errorf("zero-length write: %w", err)}
	}
	return nil
}

// auditOtherError is an error that is the word "other" whatever its errno (an error of the zero-length write).
type auditOtherError struct{ err error }

func (e *auditOtherError) Error() string { return e.err.Error() }

// auditAppendWordOf is the word of test 1 for what auditAppendError returned.
func auditAppendWordOf(err error) string {
	var o *auditOtherError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, errNotRegular):
		return "notreg"
	case errors.As(err, &o):
		return "other"
	}
	return auditAppendWord(err)
}

// auditSpaceError runs test 2 in dir. The file is removed on every path.
func auditSpaceError(dir string) error {
	name := filepath.Join(dir, auditProbeSpaceName)
	// a file left by a killed probe is removed first; a name that is not there is no error. A directory left there cannot be
	// removed by unlink and ends the test at once.
	if err := syscall.Unlink(name); err != nil && !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("unlink %s: %w", auditProbeSpaceName, err)
	}
	data := make([]byte, auditProbeSpaceBytes)
	if _, err := rand.Read(data); err != nil {
		return &auditOtherError{fmt.Errorf("random bytes: %w", err)}
	}
	fd, err := auditOpen(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("create %s: %w", auditProbeSpaceName, err)
	}
	werr := auditWriteAll(fd, data)
	if werr == nil {
		if err := auditFsync(fd); err != nil {
			werr = fmt.Errorf("fsync: %w", err)
		}
	}
	_ = syscall.Close(fd)
	uerr := syscall.Unlink(name)
	if uerr != nil && errors.Is(uerr, syscall.ENOENT) {
		uerr = nil
	}
	switch {
	case werr != nil:
		return werr
	case uerr != nil:
		return fmt.Errorf("unlink %s: %w", auditProbeSpaceName, uerr)
	}
	return nil
}

// auditOpen, auditWrite and auditFsync retry on EINTR: a raw system call is not retried by the runtime.
func auditOpen(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Open(path, flags, mode)
		if !errors.Is(err, syscall.EINTR) {
			return fd, err
		}
	}
}

func auditWrite(fd int, p []byte) (int, error) {
	for {
		n, err := syscall.Write(fd, p)
		if !errors.Is(err, syscall.EINTR) {
			return n, err
		}
	}
}

func auditFsync(fd int) error {
	for {
		err := syscall.Fsync(fd)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// auditWriteAll writes all of p; a write that stores nothing and reports no error is an error.
func auditWriteAll(fd int, p []byte) error {
	for len(p) > 0 {
		n, err := auditWrite(fd, p)
		if err != nil {
			return fmt.Errorf("write: %w", err)
		}
		if n <= 0 {
			return fmt.Errorf("write: stored no byte")
		}
		p = p[n:]
	}
	return nil
}

// AuditProbeLine runs both tests in the current process, as whoever it is now, and returns the one line it prints and the
// system's error text of each field that is not "ok" (for stderr).
func AuditProbeLine(path string) (line string, details []string) {
	aerr := auditAppendError(path)
	serr := auditSpaceError(filepath.Dir(path))
	if aerr != nil {
		details = append(details, fmt.Sprintf("openvpn-user: audit probe: append: %v", aerr))
	}
	if serr != nil {
		details = append(details, fmt.Sprintf("openvpn-user: audit probe: space: %v", serr))
	}
	line = fmt.Sprintf("openvpn-user: audit probe user=%d append=%s space=%s", os.Geteuid(), auditAppendWordOf(aerr), auditSpaceWordOf(serr))
	return line, details
}

// auditSpaceWordOf is the word of test 2 for what auditSpaceError returned.
func auditSpaceWordOf(err error) string {
	var o *auditOtherError
	if errors.As(err, &o) {
		return "other"
	}
	return auditSpaceWord(err)
}
