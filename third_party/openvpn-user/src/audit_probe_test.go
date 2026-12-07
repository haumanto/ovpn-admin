package src

// Tests T1 to T3 of the audit-append design: the command's two tests (append and space), the mapping from errno to word, and the
// promise that no byte ever reaches the event file. They run the functions in this process, as whoever runs the suite (root in
// the container). The shapes that need another user (a file the hook user may not write) are in openvpn_user_test.go, which runs
// the real command as a subprocess.

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var auditLineRe = regexp.MustCompile(`^openvpn-user: audit probe user=([0-9]+) append=(ok|eacces|eperm|erofs|eisdir|enotdir|enospc|edquot|eloop|notreg|enxio|enoent|other) space=(ok|enospc|edquot|eacces|eperm|erofs|enoent|other)$`)

// auditRun runs the probe against path and returns the two words, after checking the line's shape.
func auditRun(t *testing.T, path string) (appendWord, spaceWord string) {
	t.Helper()
	type res struct{ line string }
	ch := make(chan res, 1)
	go func() {
		line, _ := AuditProbeLine(path)
		ch <- res{line}
	}()
	select {
	case r := <-ch:
		m := auditLineRe.FindStringSubmatch(r.line)
		if m == nil {
			t.Fatalf("the line %q is not the one line of the command", r.line)
		}
		if m[1] != strconv.Itoa(os.Geteuid()) {
			t.Errorf("user=%s, want %d", m[1], os.Geteuid())
		}
		return m[2], m[3]
	case <-time.After(10 * time.Second):
		t.Fatalf("the probe did not return within 10 seconds (a FIFO must not hold it)")
	}
	return "", ""
}

func auditDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "audit-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func auditNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// ---- T1: each word -----------------------------------------------------------------------------------------------------------

func TestAuditT1_AHealthyFileIsOkAndOk(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if err := os.WriteFile(p, []byte("auth_ok\tx\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if a, s := auditRun(t, p); a != "ok" || s != "ok" {
		t.Errorf("append=%s space=%s, want ok ok", a, s)
	}
}

func TestAuditT1_AnAbsentFileIsMadeEmptyWithMode0600(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if a, s := auditRun(t, p); a != "ok" || s != "ok" {
		t.Fatalf("append=%s space=%s, want ok ok", a, s)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("the absent file was not made: %v", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != 0 {
		t.Errorf("the made file is %v, size %d: want an empty regular file", fi.Mode(), fi.Size())
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600 (what the hook's umask 077 gives)", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		t.Errorf("the made file belongs to %v, want the user of the probe", fi.Sys())
	}
	if got := auditNames(t, d); len(got) != 1 || got[0] != "audit.tsv" {
		t.Errorf("the directory holds %v, want audit.tsv alone", got)
	}
}

func TestAuditT1_ADirectoryIsEisdir(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if a, s := auditRun(t, p); a != "eisdir" || s != "ok" {
		t.Errorf("append=%s space=%s, want eisdir ok", a, s)
	}
}

func TestAuditT1_ALinkIsEloopAndNothingBehindItIsTouched(t *testing.T) {
	d := auditDir(t)
	target := filepath.Join(d, "target")
	if err := os.WriteFile(target, []byte("keep\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{"to a file": target, "dangling": filepath.Join(d, "nowhere")} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(d, "audit-"+strings.ReplaceAll(name, " ", "-"))
			if err := os.Symlink(to, p); err != nil {
				t.Fatal(err)
			}
			if a, s := auditRun(t, p); a != "eloop" || s != "ok" {
				t.Errorf("append=%s space=%s, want eloop ok", a, s)
			}
			if _, err := os.Lstat(filepath.Join(d, "nowhere")); !os.IsNotExist(err) {
				t.Errorf("the probe made the file behind a dangling link: %v", err)
			}
		})
	}
	if b, _ := os.ReadFile(target); string(b) != "keep\n" {
		t.Errorf("the target changed: %q", b)
	}
}

func TestAuditT1_AFifoWithNoReaderReturnsAtOnceAndIsEnxio(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if err := syscall.Mkfifo(p, 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	a, s := auditRun(t, p)
	if a != "enxio" || s != "ok" {
		t.Errorf("append=%s space=%s, want enxio ok", a, s)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("the probe took %v on a FIFO with no reader", time.Since(start))
	}
}

func TestAuditT1_AUnixSocketIsEnxio(t *testing.T) {
	d, err := os.MkdirTemp("", "ap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	p := filepath.Join(d, "a.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Skipf("no unix socket here: %v", err)
	}
	defer l.Close()
	if a, s := auditRun(t, p); a != "enxio" || s != "ok" {
		t.Errorf("append=%s space=%s, want enxio ok", a, s)
	}
}

func TestAuditT1_AFifoWithAReaderIsNotregAndNothingArrivesInThePipe(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if err := syscall.Mkfifo(p, 0600); err != nil {
		t.Fatal(err)
	}
	rfd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(rfd)
	if a, s := auditRun(t, p); a != "notreg" || s != "ok" {
		t.Errorf("append=%s space=%s, want notreg ok", a, s)
	}
	buf := make([]byte, 64)
	n, _ := syscall.Read(rfd, buf)
	if n != 0 {
		t.Errorf("%d byte(s) arrived in the pipe: %q", n, buf[:n])
	}
}

func TestAuditT1_AMissingDirectoryIsEnoent(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "no-such-dir", "audit.tsv")
	if a, s := auditRun(t, p); a != "enoent" || s != "enoent" {
		t.Errorf("append=%s space=%s, want enoent enoent", a, s)
	}
	if _, err := os.Stat(filepath.Join(d, "no-such-dir")); !os.IsNotExist(err) {
		t.Errorf("the probe made a directory: %v", err)
	}
}

func TestAuditT1_APathPartThatIsAFileIsEnotdir(t *testing.T) {
	d := auditDir(t)
	f := filepath.Join(d, "afile")
	if err := os.WriteFile(f, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if a, s := auditRun(t, filepath.Join(f, "audit.tsv")); a != "enotdir" || s != "other" {
		t.Errorf("append=%s space=%s, want enotdir other (the directory is a file: its word list has no enotdir)", a, s)
	}
}

// ---- T2: the mapping ---------------------------------------------------------------------------------------------------------

func TestAuditT2_EveryWordOfBothListsIsMapped(t *testing.T) {
	wrap := func(e error) error { return fmt.Errorf("open: %w", &os.PathError{Op: "open", Path: "x", Err: e}) }
	appendCases := map[syscall.Errno]string{
		syscall.EACCES: "eacces", syscall.EPERM: "eperm", syscall.EROFS: "erofs", syscall.EISDIR: "eisdir",
		syscall.ENOTDIR: "enotdir", syscall.ENOSPC: "enospc", syscall.EDQUOT: "edquot", syscall.ELOOP: "eloop",
		syscall.ENXIO: "enxio", syscall.ENOENT: "enoent", syscall.EIO: "other", syscall.EBUSY: "other", syscall.EFBIG: "other",
	}
	seen := map[string]bool{}
	for errno, want := range appendCases {
		for _, e := range []error{errno, wrap(errno)} {
			if got := auditAppendWordOf(e); got != want {
				t.Errorf("append: %v maps to %q, want %q", errno, got, want)
			}
		}
		seen[want] = true
	}
	seen["ok"], seen["notreg"] = auditAppendWordOf(nil) == "ok", auditAppendWordOf(errNotRegular) == "notreg"
	for _, w := range strings.Fields("ok eacces eperm erofs eisdir enotdir enospc edquot eloop notreg enxio enoent other") {
		if !seen[w] {
			t.Errorf("no case yields the append word %q", w)
		}
	}
	if got := auditAppendWordOf(&auditOtherError{syscall.ENOSPC}); got != "other" {
		t.Errorf("an error of the zero-length write is %q, want other whatever its errno", got)
	}

	spaceCases := map[syscall.Errno]string{
		syscall.ENOSPC: "enospc", syscall.EDQUOT: "edquot", syscall.EACCES: "eacces", syscall.EPERM: "eperm",
		syscall.EROFS: "erofs", syscall.ENOENT: "enoent",
		// not in the list for space: other
		syscall.EISDIR: "other", syscall.ENOTDIR: "other", syscall.ELOOP: "other", syscall.ENXIO: "other", syscall.EEXIST: "other",
		syscall.EIO: "other", syscall.EFBIG: "other",
	}
	seen = map[string]bool{"ok": auditSpaceWordOf(nil) == "ok"}
	for errno, want := range spaceCases {
		for _, e := range []error{errno, wrap(errno)} {
			if got := auditSpaceWordOf(e); got != want {
				t.Errorf("space: %v maps to %q, want %q", errno, got, want)
			}
		}
		seen[want] = true
	}
	for _, w := range strings.Fields("ok enospc edquot eacces eperm erofs enoent other") {
		if !seen[w] {
			t.Errorf("no case yields the space word %q", w)
		}
	}
	if got := auditSpaceWordOf(&auditOtherError{syscall.ENOSPC}); got != "other" {
		t.Errorf("a space error that is not an errno of the list is %q", got)
	}
}

// ---- T3: no byte into the event file, and nothing left beside it ---------------------------------------------------------------

func TestAuditT3_NoByteReachesTheEventFileIn100Runs(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	content := []byte("auth_ok\t2026-12-07T00:00:00Z\talice\t10.0.0.1\n")
	if err := os.WriteFile(p, content, 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(p)
	for i := 0; i < 100; i++ {
		if a, s := auditRun(t, p); a != "ok" || s != "ok" {
			t.Fatalf("run %d: append=%s space=%s", i, a, s)
		}
	}
	after, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, content) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the event file changed: size %d -> %d, mtime %v -> %v, content %q", before.Size(), after.Size(), before.ModTime(), after.ModTime(), got)
	}
	if names := auditNames(t, d); len(names) != 1 {
		t.Errorf("the directory holds %v after 100 runs, want audit.tsv alone", names)
	}
}

func TestAuditT3_ALinkAFifoAndAFileLeftAtTheNameAreRemovedAndDoNotHoldTheCommand(t *testing.T) {
	for _, kind := range []string{"file", "link", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			d := auditDir(t)
			p := filepath.Join(d, "audit.tsv")
			if err := os.WriteFile(p, nil, 0600); err != nil {
				t.Fatal(err)
			}
			left := filepath.Join(d, auditProbeSpaceName)
			elsewhere := filepath.Join(d, "elsewhere")
			switch kind {
			case "file":
				if err := os.WriteFile(left, []byte("left by a killed probe"), 0600); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.WriteFile(elsewhere, []byte("keep\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(elsewhere, left); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(left, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if a, s := auditRun(t, p); a != "ok" || s != "ok" {
				t.Errorf("append=%s space=%s, want ok ok", a, s)
			}
			if _, err := os.Lstat(left); !os.IsNotExist(err) {
				t.Errorf("%s is still there: %v", auditProbeSpaceName, err)
			}
			if kind == "link" {
				if b, _ := os.ReadFile(elsewhere); string(b) != "keep\n" {
					t.Errorf("the probe wrote through the link: %q", b)
				}
			}
		})
	}
}

func TestAuditT3_ADirectoryLeftAtTheNameGivesSpaceOtherAtOnce(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(d, auditProbeSpaceName)
	if err := os.Mkdir(left, 0700); err != nil {
		t.Fatal(err)
	}
	if a, s := auditRun(t, p); a != "ok" || s != "other" {
		t.Errorf("append=%s space=%s, want ok other", a, s)
	}
	if fi, err := os.Lstat(left); err != nil || !fi.IsDir() {
		t.Errorf("the directory is gone or changed: %v, %v", fi, err)
	}
}

// A write that fails after the file was made must still remove it: the file-size limit of the process makes the 4096-byte write
// fail (EFBIG), a failing path of test 2 that needs no privilege.
func TestAuditT3_AFailingWriteOfTest2LeavesNoFile(t *testing.T) {
	d := auditDir(t)
	p := filepath.Join(d, "audit.tsv")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skipf("no rlimit: %v", err)
	}
	// the signal for a write over the limit must not end the test binary
	ignoreSIGXFSZ(t)
	lim := syscall.Rlimit{Cur: 1000, Max: old.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Skipf("cannot lower the file size limit: %v", err)
	}
	a, s := func() (string, string) {
		defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) }()
		return auditRun(t, p)
	}()
	if a != "ok" || s != "other" {
		t.Errorf("append=%s space=%s, want ok other (EFBIG is not in the list)", a, s)
	}
	if names := auditNames(t, d); len(names) != 1 || names[0] != "audit.tsv" {
		t.Errorf("the directory holds %v after a failed write, want audit.tsv alone", names)
	}
}

func TestAuditT3_AFailingCreateLeavesNothing(t *testing.T) {
	d := auditDir(t)
	sub := filepath.Join(d, "gone")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(sub, "audit.tsv")
	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	if a, s := auditRun(t, p); a != "enoent" || s != "enoent" {
		t.Errorf("append=%s space=%s, want enoent enoent", a, s)
	}
	if names := auditNames(t, d); len(names) != 0 {
		t.Errorf("the directory holds %v", names)
	}
}

func TestAuditErrorTextIsOnlyForTheDetails(t *testing.T) {
	d := auditDir(t)
	line, details := AuditProbeLine(filepath.Join(d, "audit.tsv"))
	if strings.Contains(line, "\n") || len(details) != 0 {
		t.Errorf("a healthy run gave line %q and details %q, want one line and no details", line, details)
	}
	p := filepath.Join(d, "dir")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	line, details = AuditProbeLine(p)
	if len(details) != 1 || !strings.Contains(details[0], "is a directory") || strings.Contains(line, "is a directory") {
		t.Errorf("line %q details %q: want the error text in the details only", line, details)
	}
}

// ignoreSIGXFSZ keeps the signal that a write over the file size limit raises from ending the test binary.
func ignoreSIGXFSZ(t *testing.T) {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })
}
