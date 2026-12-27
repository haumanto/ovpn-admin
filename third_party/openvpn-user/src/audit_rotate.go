package src

// LOCAL PATCH (ovpn-admin), ninth modification: rotation and retention of the event file ("audit-rotate").
//
// The connection hooks of the openvpn container append one line per event to /etc/openvpn/audit/audit.tsv and nothing bounded that
// file. This command makes one rotation round. The start script of the openvpn container runs it as root, once at the start and then
// in a loop (setup/audit-rotate.sh). It checks its own arguments, becomes the hook user (BecomeUser, the function the two probe
// commands use; it does not copy it), verifies that nothing of root is left, and only then looks at the audit directory. It is
// dispatched before the password database is set up and never touches it.
//
// Archive names (the panel reads the same grammar, keep the two in step):
//
//	ovpn-admin-audit.v1.<YYYYMMDD>T<hhmmss>Z        exactly 36 bytes, a real UTC second
//
// Every name of this form in the audit directory belongs to the product and may be deleted by it. Three kinds of entry:
//
//	eligible archive  a reserved name that is a regular file with one link, of the hook user and group, mode exactly 0600
//	unsafe match      a reserved name that is anything else: never opened, renamed or deleted, takes no retention slot
//	foreign name      everything else: never opened, renamed or deleted
//
// The live file is neither: it is the one fixed name this command renames, and it is never a candidate for deletion.
//
// One round, in this order. Only the rename is atomic, and nothing is ever rolled back:
//
//	A  scan the whole directory (at most 4096 entries), make a missing live file, decide, check the clock
//	B  the live file is larger than the limit: renameat2(RENAME_NOREPLACE) to the archive name of this second. There is no other
//	   way to rename in this file, no copy and no truncation: a host that refuses the call gets no rotation
//	C  make the new live file exclusively. A file that a hook or the append probe made first is checked and kept with its data
//	D  delete the oldest eligible archives beyond the number to keep, at most 100 per round. The newest is never deleted
//
// Nothing is deleted when the scan was incomplete, the live file is missing or unsafe, the clock is ambiguous (the newest archive is
// of this second or later) or the rename failed. A later round starts from a fresh scan and repairs what an interrupted one left.
// The checks before a rename or an unlink are not one atomic step with it: another process of the hook user can swap an entry in
// between. What is promised is that no operation leaves the pinned directory and no link is followed.
//
// Output, on stdout, one line for each thing that happened, written when it happened, and one final line:
//
//	openvpn-user: audit rotate rotated size=<bytes> limit=<bytes> name=<archive>
//	openvpn-user: audit rotate deleted name=<archive>
//	openvpn-user: audit rotate live-created
//	openvpn-user: audit rotate unsafe-archives count=<number>
//	openvpn-user: audit rotate status=<word> errno=<word>
//
// The exit status is 0 for status=ok and 1 for every other status. An explanation for an operator goes to stderr.

import (
	"errors"
	"fmt"
	"io"
	"os/user"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	// auditRotateDir and auditRotateLive are the hooks' directory and event file (the default in setup/audit.sh). The command takes
	// no other path.
	auditRotateDir  = "/etc/openvpn/audit"
	auditRotateLive = "audit.tsv"
	// auditRotateUser and auditRotateGroup are the "user" and "group" of setup/openvpn.conf. The command becomes nobody else.
	auditRotateUser  = "nobody"
	auditRotateGroup = "nogroup"

	auditArchivePrefix = "ovpn-admin-audit.v1."
	auditArchiveStamp  = "20060102T150405"

	auditRotateMinBytes   = 4096
	auditRotateMaxBytes   = 1 << 40 // 1 TiB
	auditRotateMaxEntries = 4096    // directory entries one scan reads
	auditRotateMaxDeletes = 100     // deletions of one round
)

// The status words. The start script knows the same list.
const (
	rotateOK              = "ok"
	rotateArgs            = "args"
	rotateDrop            = "drop"
	rotateUnsafeDir       = "unsafe-dir"
	rotateScanIncomplete  = "scan-incomplete"
	rotateUnsafeLive      = "unsafe-live"
	rotateClock           = "clock"
	rotateCollision       = "collision"
	rotateUnsupported     = "unsupported"
	rotateRenameFailed    = "rename-failed"
	rotateCreateFailed    = "create-failed"
	rotatePruneIncomplete = "prune-incomplete"
)

var (
	auditArchiveRe    = regexp.MustCompile(`^ovpn-admin-audit\.v1\.[0-9]{8}T[0-9]{6}Z$`)
	auditRotateMaxRe  = regexp.MustCompile(`^(0|[1-9][0-9]{3,12})$`)
	auditRotateKeepRe = regexp.MustCompile(`^[1-9][0-9]?$`)

	errRotateTooMany = errors.New("more directory entries than one scan reads")
	errRotateChanged = errors.New("the entry is not the regular file with one link, the owner and the mode it must be")
)

// AuditArchiveNameValid says whether name, the whole basename byte for byte, is a reserved archive name: the pattern, and 14 digits
// that are a real UTC second.
func AuditArchiveNameValid(name string) bool {
	if !auditArchiveRe.MatchString(name) {
		return false
	}
	t, err := time.Parse(auditArchiveStamp, name[len(auditArchivePrefix):len(name)-1])
	return err == nil && auditArchiveName(t) == name
}

func auditArchiveName(t time.Time) string {
	return auditArchivePrefix + t.UTC().Format(auditArchiveStamp) + "Z"
}

// auditRotateErrno is the errno word of the final line: a fixed list, "none" for no error and "other" for anything not listed.
func auditRotateErrno(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, errRotateTooMany) {
		return "toomany"
	}
	if errors.Is(err, errRotateChanged) {
		return "changed"
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		switch e {
		case syscall.EACCES:
			return "eacces"
		case syscall.EPERM:
			return "eperm"
		case syscall.EROFS:
			return "erofs"
		case syscall.ENOSPC:
			return "enospc"
		case syscall.EDQUOT:
			return "edquot"
		case syscall.ENOENT:
			return "enoent"
		case syscall.EEXIST:
			return "eexist"
		case syscall.ELOOP:
			return "eloop"
		case syscall.ENOTDIR:
			return "enotdir"
		case syscall.EISDIR:
			return "eisdir"
		case syscall.EBUSY:
			return "ebusy"
		case syscall.EXDEV:
			return "exdev"
		case syscall.EINVAL:
			return "einval"
		case syscall.ENOSYS:
			return "enosys"
		case syscall.EOPNOTSUPP:
			return "eopnotsupp"
		case syscall.EIO:
			return "eio"
		}
	}
	return "other"
}

// ---- system calls -------------------------------------------------------------------------------------------------------------

// auditRotateSys is what a round asks of the system. The shipped command uses auditRotateOS; a test replaces a member to make one
// step fail.
type auditRotateSys struct {
	ids    func(userName, groupName string) (uid, gid int, err error)
	become func(userName, groupName string) error
	verify func(uid, gid int) error
	now    func() time.Time
	list   func(dir, max int) ([]string, error)
	stat   func(dir int, name string, st *syscall.Stat_t) error
	rename func(dir int, from, to string) error
	create func(dir int, name string) (int, error)
	fstat  func(fd int, st *syscall.Stat_t) error
	unlink func(dir int, name string) error
}

var auditRotateOS = auditRotateSys{
	ids:    auditRotateIDs,
	become: BecomeUser,
	verify: auditRotateVerify,
	now:    time.Now,
	list:   auditRotateList,
	stat:   auditRotateStat,
	rename: auditRotateRename,
	create: auditRotateCreate,
	fstat:  syscall.Fstat,
	unlink: syscall.Unlinkat, // unlinkat(dir, name, 0): it cannot remove a directory
}

// The standard syscall package has no renameat2 number for amd64 and names fstatat differently on the two architectures the images
// are built for. The numbers are the kernel's (asm/unistd_64.h, asm-generic/unistd.h). An architecture without an entry is
// "unsupported" before the first look at the directory's entries.
type auditRotateNumbers struct{ renameat2, fstatat uintptr }

var auditRotateNumbersOf = map[string]auditRotateNumbers{
	"amd64": {renameat2: 316, fstatat: 262},
	"arm64": {renameat2: 276, fstatat: 79},
}

const (
	auditRenameNoReplace   = 0x1
	auditAtSymlinkNofollow = 0x100
)

// auditRotateIDs resolves the two names to numbers, as BecomeUser does.
func auditRotateIDs(userName, groupName string) (int, int, error) {
	uid, err := idOf(userName, func(n string) (string, error) {
		u, err := user.Lookup(n)
		if err != nil {
			return "", err
		}
		return u.Uid, nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("cannot find the user %q: %w", userName, err)
	}
	gid, err := idOf(groupName, func(n string) (string, error) {
		g, err := user.LookupGroup(n)
		if err != nil {
			return "", err
		}
		return g.Gid, nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("cannot find the group %q: %w", groupName, err)
	}
	return uid, gid, nil
}

// auditRotateVerify is asked after BecomeUser and before the first look at the audit directory, on the thread that makes every later
// call: the real, effective and saved IDs are the hook user's and none is zero, no supplementary group is left, the permitted and
// effective capability sets are empty, and no descriptor of the caller is open.
func auditRotateVerify(uid, gid int) error {
	for _, c := range []struct {
		what string
		call uintptr
		want int
	}{{"user", syscall.SYS_GETRESUID, uid}, {"group", syscall.SYS_GETRESGID, gid}} {
		var r, e, s uint32
		if _, _, errno := syscall.RawSyscall(c.call, uintptr(unsafe.Pointer(&r)), uintptr(unsafe.Pointer(&e)), uintptr(unsafe.Pointer(&s))); errno != 0 {
			return fmt.Errorf("cannot read the %s ids: %w", c.what, errno)
		}
		w := uint32(c.want)
		if w == 0 || r != w || e != w || s != w {
			return fmt.Errorf("the real, effective and saved %s ids are %d, %d and %d, not the hook's %d", c.what, r, e, s, w)
		}
	}
	groups, err := syscall.Getgroups()
	if err != nil {
		return fmt.Errorf("cannot read the supplementary groups: %w", err)
	}
	if len(groups) != 0 {
		return fmt.Errorf("%d supplementary group(s) are left", len(groups))
	}
	hdr := struct {
		version uint32
		pid     int32
	}{version: 0x20080522}
	var caps [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&caps[0])), 0); errno != 0 {
		return fmt.Errorf("cannot read the capabilities: %w", errno)
	}
	for _, c := range caps {
		if c.effective != 0 || c.permitted != 0 {
			return fmt.Errorf("a capability is left")
		}
	}
	return auditRotateVerifyDescriptors()
}

// auditRotateVerifyDescriptors refuses a descriptor that could carry a right of the caller. One that was open when this program was
// started cannot have the close-on-exec flag, so every descriptor above 2 without it was inherited. What this process opened itself
// before the drop is the Go runtime's: event descriptors (anonymous inodes) and the CPU limit files of its cgroup, read-only. The
// first three are the caller's input and output; none may be a directory.
func auditRotateVerifyDescriptors() error {
	self, err := syscall.Open("/proc/self/fd", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cannot read the open descriptors: %w", err)
	}
	defer syscall.Close(self)
	names, err := auditRotateList(self, auditRotateMaxEntries)
	if err != nil {
		return fmt.Errorf("cannot read the open descriptors: %w", err)
	}
	fcntl := func(fd, cmd int) (int, syscall.Errno) {
		v, _, errno := syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(cmd), 0)
		return int(v), errno
	}
	for _, n := range names {
		fd, err := strconv.Atoi(n)
		if err != nil {
			return fmt.Errorf("cannot read the open descriptors: %w", err)
		}
		if fd == self {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == syscall.EBADF {
			continue // closed since the listing
		} else if err != nil {
			return fmt.Errorf("descriptor %d: %w", fd, err)
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
			return fmt.Errorf("descriptor %d is a directory opened before the drop", fd)
		}
		if fd <= 2 {
			continue
		}
		flags, errno := fcntl(fd, syscall.F_GETFD)
		if errno != 0 {
			return fmt.Errorf("descriptor %d: %w", fd, errno)
		}
		if flags&syscall.FD_CLOEXEC == 0 {
			return fmt.Errorf("descriptor %d was inherited", fd)
		}
		mode, errno := fcntl(fd, syscall.F_GETFL)
		if errno != 0 {
			return fmt.Errorf("descriptor %d: %w", fd, errno)
		}
		if mode&syscall.O_ACCMODE == syscall.O_RDONLY {
			continue
		}
		buf := make([]byte, 64)
		if k, err := syscall.Readlink("/proc/self/fd/"+n, buf); err != nil || !strings.HasPrefix(string(buf[:k]), "anon_inode:") {
			return fmt.Errorf("descriptor %d was opened for writing before the drop", fd)
		}
	}
	return nil
}

// auditRotatePin opens dir from the root, one component at a time, and follows no link in any of them.
func auditRotatePin(dir string) (int, error) {
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		next, err := auditOpenat(fd, part, flags, 0)
		_ = syscall.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

func auditOpenat(dir int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dir, name, flags, mode)
		if !errors.Is(err, syscall.EINTR) {
			return fd, err
		}
	}
}

// auditRotateList returns the name of every entry of the directory, or an error: never a part of it. More than max entries is an error.
func auditRotateList(dir, max int) ([]string, error) {
	var names []string
	buf := make([]byte, 32*1024)
	for {
		n, err := syscall.ReadDirent(dir, buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n <= 0 {
			return names, nil
		}
		used, _, more := syscall.ParseDirent(buf[:n], -1, names)
		if used != n {
			return nil, fmt.Errorf("a directory record could not be read")
		}
		if names = more; len(names) > max {
			return nil, errRotateTooMany
		}
	}
}

// auditRotateStat is fstatat with AT_SYMLINK_NOFOLLOW: a look at the entry itself. It opens nothing.
func auditRotateStat(dir int, name string, st *syscall.Stat_t) error {
	nr := auditRotateNumbersOf[runtime.GOARCH].fstatat
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall6(nr, uintptr(dir), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(st)), auditAtSymlinkNofollow, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

// auditRotateRename is renameat2 with RENAME_NOREPLACE inside one directory. It is the only rename of this command.
func auditRotateRename(dir int, from, to string) error {
	nr := auditRotateNumbersOf[runtime.GOARCH].renameat2
	f, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}
	t, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(nr, uintptr(dir), uintptr(unsafe.Pointer(f)), uintptr(dir), uintptr(unsafe.Pointer(t)), auditRenameNoReplace, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func auditRotateCreate(dir int, name string) (int, error) {
	return auditOpenat(dir, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
}

// ---- one round ----------------------------------------------------------------------------------------------------------------

type auditRotateRound struct {
	sys      auditRotateSys
	dir      int // the pinned audit directory
	uid, gid uint32
	max      int64
	keep     int
	out      io.Writer
}

func (r *auditRotateRound) say(format string, a ...interface{}) {
	fmt.Fprintf(r.out, "openvpn-user: audit rotate "+format+"\n", a...)
}

// safe is the test of the live file and of an archive alike: a regular file, one link, the hook's user and group, mode exactly 0600.
func (r *auditRotateRound) safe(st *syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&07777 == 0600 && st.Nlink == 1 && st.Uid == r.uid && st.Gid == r.gid
}

// makeLive makes the live file exclusively. A file that somebody else made first is checked and kept as it is. An empty word is
// success: the live file is there and safe.
func (r *auditRotateRound) makeLive() (made bool, word string, err error) {
	var st syscall.Stat_t
	fd, err := r.sys.create(r.dir, auditRotateLive)
	if errors.Is(err, syscall.EEXIST) {
		if err := r.sys.stat(r.dir, auditRotateLive, &st); err != nil {
			return false, rotateCreateFailed, err
		}
		if !r.safe(&st) {
			return false, rotateUnsafeLive, nil
		}
		return false, "", nil
	}
	if err != nil {
		return false, rotateCreateFailed, err
	}
	err = r.sys.fstat(fd, &st)
	_ = syscall.Close(fd)
	if err == nil && !r.safe(&st) {
		err = errRotateChanged // a default ACL of the directory, say. It is reported, never repaired by path
	}
	if err != nil {
		return false, rotateCreateFailed, err
	}
	return true, "", nil
}

func (r *auditRotateRound) run() (string, error) {
	if _, ok := auditRotateNumbersOf[runtime.GOARCH]; !ok {
		return rotateUnsupported, syscall.ENOSYS
	}
	// phase A: the whole directory, or nothing
	names, err := r.sys.list(r.dir, auditRotateMaxEntries)
	if err != nil {
		return rotateScanIncomplete, err
	}
	var archives []string // eligible ones only
	unsafeCount := 0
	seen := map[string]bool{}
	var st syscall.Stat_t
	for _, n := range names {
		if !AuditArchiveNameValid(n) || seen[n] {
			continue
		}
		seen[n] = true
		if err := r.sys.stat(r.dir, n, &st); errors.Is(err, syscall.ENOENT) {
			continue // gone since the listing
		} else if err != nil {
			return rotateScanIncomplete, err
		}
		if r.safe(&st) {
			archives = append(archives, n)
		} else {
			unsafeCount++
		}
	}
	sort.Strings(archives) // by name, byte by byte: the stamp has a fixed width, so this is the order in time
	if unsafeCount > 0 {
		r.say("unsafe-archives count=%d", unsafeCount)
	}

	// the live name: missing, safe or unsafe
	err = r.sys.stat(r.dir, auditRotateLive, &st)
	if errors.Is(err, syscall.ENOENT) {
		made, word, err := r.makeLive()
		if word != "" {
			return word, err
		}
		if made {
			r.say("live-created")
		}
		if err := r.sys.stat(r.dir, auditRotateLive, &st); err != nil {
			return rotateUnsafeLive, err
		}
	} else if err != nil {
		return rotateUnsafeLive, err
	}
	if !r.safe(&st) {
		return rotateUnsafeLive, nil
	}

	// the clock: a new archive must sort after every eligible one
	archive := auditArchiveName(r.sys.now())
	if !AuditArchiveNameValid(archive) || (len(archives) > 0 && archives[len(archives)-1] >= archive) {
		return rotateClock, nil
	}

	if st.Size > r.max {
		// phase B: the commit
		if err := r.sys.rename(r.dir, auditRotateLive, archive); err != nil {
			return r.renameWord(err), err
		}
		r.say("rotated size=%d limit=%d name=%s", st.Size, r.max, archive)
		// phase C: the archive stays whatever happens from here on
		if _, word, err := r.makeLive(); word != "" {
			return word, err
		}
		if err := r.sys.stat(r.dir, archive, &st); err != nil {
			return rotatePruneIncomplete, err
		}
		if !r.safe(&st) {
			return rotatePruneIncomplete, errRotateChanged
		}
		archives = append(archives, archive)
	}
	return r.prune(archives)
}

// renameWord tells a host that refuses the call from a rename that failed. EPERM is both the answer of a seccomp profile that does not
// know the call and an answer of the file system: the same call with an empty name, which can rename nothing, tells the two apart.
func (r *auditRotateRound) renameWord(err error) string {
	switch {
	case errors.Is(err, syscall.EEXIST):
		return rotateCollision
	case errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.EOPNOTSUPP):
		return rotateUnsupported
	case errors.Is(err, syscall.EPERM) && errors.Is(r.sys.rename(r.dir, "", ""), syscall.EPERM):
		return rotateUnsupported
	}
	return rotateRenameFailed
}

// prune is phase D: archives are the eligible ones, oldest first. Every one is checked again right before its unlink.
func (r *auditRotateRound) prune(archives []string) (string, error) {
	if len(archives) <= r.keep {
		return rotateOK, nil
	}
	var st syscall.Stat_t
	if err := r.sys.stat(r.dir, auditRotateLive, &st); err != nil {
		return rotatePruneIncomplete, err
	}
	if !r.safe(&st) {
		return rotateUnsafeLive, nil
	}
	deleted := 0
	for _, n := range archives[:len(archives)-r.keep] {
		if deleted == auditRotateMaxDeletes {
			break // the rest follows in the next rounds
		}
		if err := r.sys.stat(r.dir, n, &st); errors.Is(err, syscall.ENOENT) {
			continue
		} else if err != nil {
			return rotatePruneIncomplete, err
		}
		if !r.safe(&st) {
			continue // not an eligible archive any more: left alone
		}
		if err := r.sys.unlink(r.dir, n); err != nil {
			return rotatePruneIncomplete, err
		}
		deleted++
		r.say("deleted name=%s", n)
	}
	return rotateOK, nil
}

// ---- the command --------------------------------------------------------------------------------------------------------------

// AuditRotateArgs are the values of the command line, unchecked.
type AuditRotateArgs struct{ AuditLog, AsUser, AsGroup, MaxBytes, Keep string }

// AuditRotateMain is the command: one round in the hooks' directory. It returns the exit status.
func AuditRotateMain(a AuditRotateArgs, stdout, stderr io.Writer) int {
	return auditRotateMain(a, auditRotateDir, auditRotateOS, stdout, stderr)
}

// auditRotateMain takes the directory apart from the arguments only for the tests: the command line is held to the one path either way.
func auditRotateMain(a AuditRotateArgs, dir string, sys auditRotateSys, stdout, stderr io.Writer) int {
	word, err := auditRotate(a, dir, sys, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "openvpn-user: audit rotate: %s: %v\n", word, err)
	}
	fmt.Fprintf(stdout, "openvpn-user: audit rotate status=%s errno=%s\n", word, auditRotateErrno(err))
	if word != rotateOK {
		return 1
	}
	return 0
}

func auditRotate(a AuditRotateArgs, dir string, sys auditRotateSys, stdout io.Writer) (string, error) {
	r := auditRotateRound{sys: sys, out: stdout}
	var err error
	if want := auditRotateDir + "/" + auditRotateLive; a.AuditLog != want {
		return rotateArgs, fmt.Errorf("the event file must be %s", want)
	}
	if a.AsUser != auditRotateUser || a.AsGroup != auditRotateGroup {
		return rotateArgs, fmt.Errorf("the user and the group must be %s and %s", auditRotateUser, auditRotateGroup)
	}
	if auditRotateMaxRe.MatchString(a.MaxBytes) {
		r.max, err = strconv.ParseInt(a.MaxBytes, 10, 64)
	}
	if err != nil || r.max < auditRotateMinBytes || r.max > auditRotateMaxBytes {
		return rotateArgs, fmt.Errorf("the size limit must be a whole number from %d to %d (0, rotation off, is not a round)", auditRotateMinBytes, int64(auditRotateMaxBytes))
	}
	if auditRotateKeepRe.MatchString(a.Keep) {
		r.keep, err = strconv.Atoi(a.Keep)
	}
	if err != nil || r.keep < 1 {
		return rotateArgs, fmt.Errorf("the number of archives to keep must be a whole number from 1 to 99")
	}

	uid, gid, err := sys.ids(a.AsUser, a.AsGroup)
	if err != nil {
		return rotateDrop, err
	}
	if uid <= 0 || gid <= 0 {
		return rotateArgs, fmt.Errorf("the user %s has the id %d and the group %s the id %d on this system: neither may be 0", a.AsUser, uid, a.AsGroup, gid)
	}
	runtime.LockOSThread() // the thread that is verified is the thread that works
	defer runtime.UnlockOSThread()
	if err := sys.become(a.AsUser, a.AsGroup); err != nil {
		return rotateDrop, err
	}
	if err := sys.verify(uid, gid); err != nil {
		return rotateDrop, err
	}
	r.uid, r.gid = uint32(uid), uint32(gid)

	defer syscall.Umask(syscall.Umask(077))
	if r.dir, err = auditRotatePin(dir); err != nil {
		return rotateUnsafeDir, err
	}
	defer syscall.Close(r.dir)
	var st syscall.Stat_t
	if err := sys.fstat(r.dir, &st); err != nil {
		return rotateUnsafeDir, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != r.uid || st.Gid != r.gid {
		return rotateUnsafeDir, fmt.Errorf("the directory must belong to %s:%s with mode 0700", a.AsUser, a.AsGroup)
	}
	return r.run()
}
