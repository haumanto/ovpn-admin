package main

// The one reader of the hooks' event file and of its newest archive (SCOPE-V080 4.5). The audit directory belongs to the hook user of
// the openvpn container, so no name in it is trusted: the directory is opened part by part without following a link, a file is opened
// relative to that descriptor, and only a regular file with one link is read, from the descriptor that was checked. There is no stat of
// a path followed by an open, and no fallback to one. Linux only, as the product is.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// the reserved name of an archive (4.3): the same grammar as `openvpn-user audit-rotate`
	auditArchivePrefix = "ovpn-admin-audit.v1."
	auditArchiveStamp  = "20060102T150405Z"

	auditMaxDirEntries = 4096 // more than this and the scan is incomplete: no archive
	auditScanBatch     = 256
	auditChurnRetries  = 2

	auditOpenPath = 0x200000 // O_PATH, which package syscall does not have on every architecture; amd64 and arm64 agree
)

// auditShippedPath is the --audit.path of both compose files. Archives are looked for only when the flag is exactly this; every other
// path is the live file alone. A variable only so that a test can move it.
var auditShippedPath = "/mnt/audit/audit.tsv"

// auditReaderStep is called between the steps of a look at the directory; a test changes the directory there.
var auditReaderStep = func(step string) {}

// isAuditArchiveName reports whether the whole name is a reserved archive name: the prefix and a real UTC second that prints as the
// same bytes again. Those names sort by time.
func isAuditArchiveName(name string) bool {
	stamp, ok := strings.CutPrefix(name, auditArchivePrefix)
	if !ok {
		return false
	}
	t, err := time.Parse(auditArchiveStamp, stamp)
	return err == nil && t.Format(auditArchiveStamp) == stamp
}

// auditFileID is one input of the cache key; the zero value is a file that is not there.
type auditFileID struct {
	present  bool
	name     string
	dev, ino uint64
	mtime    int64 // nanoseconds
	size     int64
}

func (id auditFileID) sameFile(o auditFileID) bool {
	return id.present == o.present && id.dev == o.dev && id.ino == o.ino
}

// auditFile is an open file that passed the check; the zero value is a file that is not there.
type auditFile struct {
	f  *os.File
	id auditFileID
}

// auditInputs is one look at the directory. problem says why an archive that may be there is not in it.
type auditInputs struct {
	live, archive auditFile
	problem       string
}

func (in *auditInputs) close() {
	in.live.f.Close() // both are only read; Close of a nil file is harmless
	in.archive.f.Close()
}

func auditOpenat(dir int, name string, flags int) (int, error) {
	for {
		fd, err := syscall.Openat(dir, name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

// openAuditDir opens a directory part by part. A symbolic link in any part is refused.
func openAuditDir(dir string) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	start := "."
	if filepath.IsAbs(dir) {
		start = "/"
	}
	fd, err := syscall.Open(start, flags, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(dir, "/") {
		if part == "" || part == "." {
			continue
		}
		next, err := auditOpenat(fd, part, flags)
		syscall.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), dir), nil
}

// auditFileCheck is the gate, on an open descriptor: a regular file with exactly one link. Owner and mode are rules of the retention in
// the openvpn container, not of the panel, which cannot know the hook user's IDs.
func auditFileCheck(fd int, name string) (auditFileID, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return auditFileID{}, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return auditFileID{}, errors.New("it is not a regular file")
	}
	if st.Nlink != 1 {
		return auditFileID{}, fmt.Errorf("it has %d links, not one", st.Nlink)
	}
	return auditFileID{present: true, name: name, dev: st.Dev, ino: st.Ino, mtime: st.Mtim.Nano(), size: st.Size}, nil
}

// lookAuditFile checks a name without opening what it names.
func lookAuditFile(dir *os.File, name string) (auditFileID, error) {
	fd, err := auditOpenat(int(dir.Fd()), name, auditOpenPath)
	if err != nil {
		return auditFileID{}, err
	}
	defer syscall.Close(fd)
	return auditFileCheck(fd, name)
}

// openAuditFile opens one name of the directory for reading. The look before the open keeps a device or a FIFO closed when nothing
// races; the gate is the check of the descriptor that is read.
func openAuditFile(dir *os.File, name string) (auditFile, error) {
	if _, err := lookAuditFile(dir, name); err != nil {
		return auditFile{}, err
	}
	auditReaderStep("checked " + name)
	fd, err := auditOpenat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return auditFile{}, err
	}
	id, err := auditFileCheck(fd, name)
	if err != nil {
		syscall.Close(fd)
		return auditFile{}, err
	}
	return auditFile{f: os.NewFile(uintptr(fd), name), id: id}, nil
}

// newestAuditArchive returns the reserved name that sorts last, or "" when there is none. It is one pass with constant memory; an error
// says that the pass is incomplete, and then no archive is read.
func newestAuditArchive(dir *os.File) (string, error) {
	newest, seen := "", 0
	for {
		names, err := dir.Readdirnames(min(auditScanBatch, auditMaxDirEntries+1-seen))
		if seen += len(names); seen > auditMaxDirEntries {
			return "", fmt.Errorf("the directory has more than %d entries", auditMaxDirEntries)
		}
		for _, n := range names {
			if n > newest && isAuditArchiveName(n) {
				newest = n
			}
		}
		if err == io.EOF {
			return newest, nil
		}
		if err != nil {
			return "", err
		}
	}
}

// openAuditInputs opens the live file and, at the shipped path, the newest archive. A file that is genuinely missing is not an error; a
// live file or a directory that is unsafe is one, and then nothing may be shown. When a rotation runs between the two opens the look is
// repeated, at most auditChurnRetries times; one inode is never in both inputs.
func openAuditInputs(path string) (auditInputs, error) {
	for try := 0; ; try++ {
		in, moved, err := lookAuditInputs(path)
		if err != nil {
			in.close()
			return auditInputs{}, err
		}
		if !moved {
			return in, nil
		}
		if try == auditChurnRetries {
			if in.live.id.present && in.live.id.sameFile(in.archive.id) {
				in.live.f.Close() // the archive's check is the later one: it knows what was written in between
				in.live = auditFile{}
			}
			return in, nil
		}
		in.close()
	}
}

// lookAuditInputs is one look; moved says that the names changed under it.
func lookAuditInputs(path string) (in auditInputs, moved bool, err error) {
	dirName, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return in, false, errors.New("the path does not name a file")
	}
	dir, err := openAuditDir(dirName)
	if errors.Is(err, fs.ErrNotExist) {
		return in, false, nil
	}
	if err != nil {
		return in, false, fmt.Errorf("its directory cannot be opened (a symbolic link in the path is refused): %w", err)
	}
	defer dir.Close()

	in.live, err = openAuditFile(dir, base)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return in, false, err
	}
	if path != auditShippedPath {
		return in, false, nil
	}
	auditReaderStep("live")

	newest, err := newestAuditArchive(dir)
	if err != nil {
		in.problem = fmt.Sprintf("no archive is read, the scan is incomplete: %v", err)
		return in, false, nil
	}
	if newest == "" {
		return in, false, nil
	}
	auditReaderStep("selected")
	in.archive, err = openAuditFile(dir, newest)
	if err != nil {
		in.problem = fmt.Sprintf("the newest archive %s is not read: %v", newest, err)
		return in, errors.Is(err, fs.ErrNotExist), nil
	}
	auditReaderStep("archive")
	now, err := lookAuditFile(dir, base)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return in, false, err
	}
	return in, !now.sameFile(in.live.id) || in.archive.id.sameFile(in.live.id), nil
}

// tail returns the whole lines of the last max bytes of the file, as it was when it was checked; the partial first line is dropped.
func (a auditFile) tail(max int64) ([]byte, error) {
	if !a.id.present || max <= 0 {
		return nil, nil
	}
	start := a.id.size - max
	if start <= 0 {
		buf := make([]byte, a.id.size)
		n, err := a.f.ReadAt(buf, 0)
		if err != nil && err != io.EOF {
			return nil, err
		}
		return buf[:n], nil
	}
	// one byte more, before the window, tells whether the window starts on a line; it is not payload
	buf := make([]byte, max+1)
	n, err := a.f.ReadAt(buf, start-1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	_, lines, _ := bytes.Cut(buf[:n], []byte("\n"))
	return lines, nil
}
