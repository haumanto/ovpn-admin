package src

// Tests of the ninth modification, "audit-rotate": the archive names, the retention rules, the phases of a round with a failure put
// into each of them, and the drop to the hook user. The rounds run in this process, as whoever runs the suite, on a directory of that
// user. The tests that need the real drop start this test binary again as root (TestAuditRotateChild) and skip for any other user. The
// command line of the shipped binary is tested in openvpn_user_test.go.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ---- the names ----------------------------------------------------------------------------------------------------------------

// The common list. The panel's reader has the same literals: change both or none.
var (
	auditArchiveAccept = []string{
		"ovpn-admin-audit.v1.20261227T051500Z",
		"ovpn-admin-audit.v1.20240229T235959Z",
	}
	auditArchiveReject = []string{
		"audit.tsv",
		"audit.tsv.1",
		"audit.tsv.1.gz",
		"audit.tsv.20261227T051500Z",
		"ovpn-admin-audit.v1.20261227T051500Z.gz",
		"ovpn-admin-audit.v1.20261227T051500Z.bak",
		"ovpn-admin-audit.v1.20261227T051500Z ",
		"ovpn-admin-audit.v1.20261227T051500Z\n",
		"ovpn-admin-audit.v1.20261227t051500z",
		"OVPN-ADMIN-AUDIT.v1.20261227T051500Z",
		"ovpn-admin-audit.v2.20261227T051500Z",
		"ovpn-admin-audit.v1.20261327T051500Z",
		"ovpn-admin-audit.v1.20250229T000000Z",
		"ovpn-admin-audit.v1.20261227T240000Z",
		"ovpn-admin-audit.v1.20261227T235960Z",
		"ovpn-admin-audit.v1.20261227T051500+0700",
		".ovpn-admin-audit.v1.20261227T051500Z",
		"ovpn-admin-audit.v1.20261227T05150\uff10Z",
		"x/ovpn-admin-audit.v1.20261227T051500Z",
	}
)

func TestAuditRotateNames_TheCommonList(t *testing.T) {
	if len(auditArchiveAccept) != 2 || len(auditArchiveReject) != 19 {
		t.Fatalf("%d accept and %d reject cases, want 2 and 19", len(auditArchiveAccept), len(auditArchiveReject))
	}
	for _, n := range auditArchiveAccept {
		if !AuditArchiveNameValid(n) || len(n) != 36 {
			t.Errorf("%q (%d bytes) is not accepted", n, len(n))
		}
	}
	for _, n := range auditArchiveReject {
		if AuditArchiveNameValid(n) {
			t.Errorf("%q is accepted", n)
		}
	}
	// what the command makes is what it accepts, in UTC whatever the zone of the clock is
	at := time.Date(2026, 12, 27, 12, 15, 0, 999, time.FixedZone("WIB", 7*3600))
	if n := auditArchiveName(at); n != auditArchiveAccept[0] {
		t.Errorf("the name of %v is %q, want %q", at, n, auditArchiveAccept[0])
	}
	if n := auditArchiveName(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); AuditArchiveNameValid(n) {
		t.Errorf("a year of five digits is accepted: %q", n)
	}
}

// ---- the rig ------------------------------------------------------------------------------------------------------------------

type rotateRig struct {
	t    *testing.T
	dir  string
	sys  auditRotateSys
	max  int64
	keep int
	at   time.Time
	made rotateEntry // the file the last round made: its descriptor, read as soon as the create returned
}

func newRotateRig(t *testing.T) *rotateRig {
	t.Helper()
	d := auditDir(t)
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	r := &rotateRig{t: t, dir: d, sys: auditRotateOS, max: 4096, keep: 5, at: time.Date(2026, 12, 27, 5, 15, 0, 0, time.UTC)}
	r.sys.now = func() time.Time { return r.at }
	return r
}

func (r *rotateRig) path(name string) string { return filepath.Join(r.dir, name) }

// put writes a file and returns it as its descriptor has it, not as somebody finds it later under the name.
func (r *rotateRig) put(name, content string) rotateEntry {
	r.t.Helper()
	f, err := os.OpenFile(r.path(name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		r.t.Fatal(err)
	}
	if err := f.Chmod(0600); err != nil {
		r.t.Fatal(err)
	}
	e := rotateFstat(r.t, int(f.Fd()))
	e.content = content
	return e
}

// replace puts a separately made file with the same content and mode 0600 in the place of name: only the inode tells the two apart.
func (r *rotateRig) replace(name string) {
	r.t.Helper()
	old := rotateLstat(r.t, r.path(name))
	r.put("copy", old.content)
	if err := os.Rename(r.path("copy"), r.path(name)); err != nil {
		r.t.Fatal(err)
	}
	if e := rotateLstat(r.t, r.path(name)); e.ino == old.ino || e.content != old.content || e.mode != syscall.S_IFREG|0600 {
		r.t.Fatalf("%s was %+v and is %+v, want another file with the same content", name, old, e)
	}
}

// archives puts n eligible archives, one per hour, the newest at least an hour old. It returns their names, oldest first.
func (r *rotateRig) archives(n int) []string {
	r.t.Helper()
	var names []string
	for i := n; i > 0; i-- {
		name := auditArchiveName(r.at.Add(-time.Duration(i) * time.Hour))
		r.put(name, "archive "+name+"\n")
		names = append(names, name)
	}
	return names
}

func (r *rotateRig) live(size int) string {
	r.t.Helper()
	c := strings.Repeat("e", size-1) + "\n"
	r.put(auditRotateLive, c)
	return c
}

// round runs one round as the process is and returns the lines before the final one, the status word and the errno word.
func (r *rotateRig) round() (events []string, word, errno string) {
	r.t.Helper()
	fd, err := auditRotatePin(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	defer syscall.Close(fd)
	defer syscall.Umask(syscall.Umask(077))
	var out bytes.Buffer
	sys := r.sys
	r.made = rotateEntry{}
	sys.create = func(dir int, name string) (int, error) {
		f, err := r.sys.create(dir, name)
		if err == nil {
			r.made = rotateFstat(r.t, f)
		}
		return f, err
	}
	round := auditRotateRound{sys: sys, dir: fd, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()), max: r.max, keep: r.keep, out: &out}
	word, err = round.run()
	for _, l := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if l != "" {
			events = append(events, strings.TrimPrefix(l, "openvpn-user: audit rotate "))
		}
	}
	return events, word, auditRotateErrno(err)
}

// expect runs a round and compares the events, the status and the errno word.
func (r *rotateRig) expect(word, errno string, events ...string) {
	r.t.Helper()
	got, w, e := r.round()
	if w != word || e != errno || strings.Join(got, "\n") != strings.Join(events, "\n") {
		r.t.Fatalf("status=%s errno=%s events %q; want status=%s errno=%s events %q", w, e, got, word, errno, events)
	}
}

// rotateEntry is one directory entry: the content (the target of a link) and what lstat says of it. In a wanted state a time or a number
// of links of 0 is not compared.
type rotateEntry struct {
	content         string
	dev, ino, nlink uint64
	mode, uid, gid  uint32
	mtime, ctime    int64
}

func rotateLstat(t *testing.T, p string) rotateEntry {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	e := rotateEntryOf(&st)
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		e.content = string(b)
	case syscall.S_IFLNK:
		to, err := os.Readlink(p)
		if err != nil {
			t.Fatal(err)
		}
		e.content = "-> " + to
	}
	return e
}

func rotateEntryOf(st *syscall.Stat_t) rotateEntry {
	return rotateEntry{dev: uint64(st.Dev), ino: st.Ino, nlink: uint64(st.Nlink), mode: st.Mode, uid: st.Uid, gid: st.Gid, mtime: st.Mtim.Nano(), ctime: st.Ctim.Nano()}
}

// rotateFstat is the open file itself, without its content, whatever has its name by now.
func rotateFstat(t *testing.T, fd int) rotateEntry {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	return rotateEntryOf(&st)
}

// tree is every entry of the directory.
func (r *rotateRig) tree() map[string]rotateEntry { return rotateTree(r.t, r.dir) }

func rotateTree(t *testing.T, dir string) map[string]rotateEntry {
	t.Helper()
	out := map[string]rotateEntry{}
	for _, n := range auditNames(t, dir) {
		out[n] = rotateLstat(t, filepath.Join(dir, n))
	}
	return out
}

func (r *rotateRig) same(before map[string]rotateEntry) {
	r.t.Helper()
	if after := r.tree(); !reflect.DeepEqual(before, after) {
		r.t.Fatalf("the directory changed:\nbefore %+v\nafter  %+v", before, after)
	}
}

// rotateWant is the state something must be in, built from the state before by saying what was meant to happen. Whatever is not said must
// be as it was: content, inode, type and mode, owner, links, times. An entry that expire names went by the retention rule; any other
// entry that is missing is a loss. Of a file made since it must be said which one it is: the one its maker had open.
type rotateWant struct {
	want     map[string]rotateEntry
	inodes   map[[2]uint64]string // of the state before
	fresh    map[string]bool      // made since: not one of those inodes
	gone     map[string]bool
	uid, gid uint32 // the owner of what was made since
}

func rotateWantOf(before map[string]rotateEntry) *rotateWant {
	w := &rotateWant{want: map[string]rotateEntry{}, inodes: map[[2]uint64]string{}, fresh: map[string]bool{}, gone: map[string]bool{}, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}
	for n, e := range before {
		w.want[n] = e
		w.inodes[[2]uint64{e.dev, e.ino}] = n
	}
	return w
}

func (w *rotateWant) take(name string) rotateEntry {
	e, ok := w.want[name]
	if !ok {
		panic("the test expects a change of " + name + ", which is not there")
	}
	delete(w.want, name)
	return e
}

func (w *rotateWant) expire(names ...string) *rotateWant {
	for _, n := range names {
		w.take(n)
		w.gone[n] = true
	}
	return w
}

// rename: the same file under another name. Only the change time may be another one.
func (w *rotateWant) rename(from, to string) *rotateWant {
	e := w.take(from)
	e.ctime = 0
	w.fresh[to] = w.fresh[from]
	delete(w.fresh, from)
	return w.is(to, e)
}

func (w *rotateWant) is(name string, e rotateEntry) *rotateWant {
	if _, ok := w.want[name]; ok {
		panic("the test expects two entries " + name)
	}
	w.want[name] = e
	return w
}

// add: a link or a directory made since, of this mode and content. It has no descriptor to name it by: any new one will do.
func (w *rotateWant) add(name string, mode uint32, content string) *rotateWant {
	w.fresh[name] = true
	e := rotateEntry{content: content, mode: mode, uid: w.uid, gid: w.gid, nlink: 1}
	if mode&syscall.S_IFMT == syscall.S_IFDIR {
		e.nlink = 0
	}
	return w.is(name, e)
}

// file: exactly the file made, as its descriptor said when it was made: a copy with the same content and mode is another file. With no
// file made (the zero value) nothing fits.
func (w *rotateWant) file(name, content string, made rotateEntry) *rotateWant {
	w.fresh[name] = true
	return w.is(name, rotateEntry{content: content, dev: made.dev, ino: made.ino, mtime: made.mtime, ctime: made.ctime, nlink: 1, mode: syscall.S_IFREG | 0600, uid: w.uid, gid: w.gid})
}

func (w *rotateWant) link(name, target string) *rotateWant {
	return w.add(name, syscall.S_IFLNK|0777, "-> "+target)
}

// appended: the same file with more in it.
func (w *rotateWant) appended(name, more string) *rotateWant {
	e := w.take(name)
	e.content += more
	e.mtime, e.ctime = 0, 0
	return w.is(name, e)
}

// diff is one line "<name>: <what> ..." for everything in got that is not as wanted.
func (w *rotateWant) diff(got map[string]rotateEntry) []string {
	var out []string
	say := func(name, format string, a ...interface{}) { out = append(out, name+": "+fmt.Sprintf(format, a...)) }
	for name := range got {
		if _, ok := w.want[name]; !ok && w.gone[name] {
			say(name, "expired, and still there")
		} else if !ok {
			say(name, "unexpected entry")
		}
	}
	for name, e := range w.want {
		g, ok := got[name]
		if !ok {
			say(name, "lost")
			continue
		}
		if g.content != e.content {
			say(name, "content %.60q (%d bytes), want %.60q (%d bytes)", g.content, len(g.content), e.content, len(e.content))
		}
		if g.mode != e.mode {
			say(name, "mode %o, want %o", g.mode, e.mode)
		}
		if g.uid != e.uid || g.gid != e.gid {
			say(name, "owner %d:%d, want %d:%d", g.uid, g.gid, e.uid, e.gid)
		}
		if old, known := w.inodes[[2]uint64{g.dev, g.ino}]; w.fresh[name] && known {
			say(name, "inode %d is the one %s had, want a new file", g.ino, old)
		}
		if (!w.fresh[name] || e.mode&syscall.S_IFMT == syscall.S_IFREG) && (g.dev != e.dev || g.ino != e.ino) {
			say(name, "inode %d:%d, want %d:%d", g.dev, g.ino, e.dev, e.ino)
		}
		if e.nlink != 0 && g.nlink != e.nlink {
			say(name, "links %d, want %d", g.nlink, e.nlink)
		}
		if e.mtime != 0 && g.mtime != e.mtime || e.ctime != 0 && g.ctime != e.ctime {
			say(name, "times %d %d, want %d %d", g.mtime, g.ctime, e.mtime, e.ctime)
		}
	}
	sort.Strings(out)
	return out
}

// check compares the whole directory with the wanted state.
func (r *rotateRig) check(w *rotateWant) {
	r.t.Helper()
	if d := w.diff(r.tree()); len(d) != 0 {
		r.t.Fatalf("the directory is not as it must be:\n%s", strings.Join(d, "\n"))
	}
}

func (r *rotateRig) has(names ...string) {
	r.t.Helper()
	sort.Strings(names)
	if got := auditNames(r.t, r.dir); strings.Join(got, "|") != strings.Join(names, "|") {
		r.t.Fatalf("the directory holds %q, want %q", got, names)
	}
}

func rotated(size int, name string) string {
	return fmt.Sprintf("rotated size=%d limit=4096 name=%s", size, name)
}

// ---- rotation -----------------------------------------------------------------------------------------------------------------

func TestAuditRotate_OnlyAFileLargerThanTheLimitIsRotated(t *testing.T) {
	r := newRotateRig(t)
	r.live(4096)
	before := r.tree()
	r.expect("ok", "none")
	r.same(before)

	r = newRotateRig(t)
	content := r.live(4097)
	old := r.tree()[auditRotateLive]
	name := auditArchiveName(r.at)
	r.expect("ok", "none", rotated(4097, name))
	r.has(auditRotateLive, name)
	after := r.tree()
	if a := after[name]; a.content != content || a.ino != old.ino || a.mode != old.mode || a.uid != old.uid || a.mtime != old.mtime {
		t.Errorf("the archive is %+v, want the old live file %+v", a, old)
	}
	if l := after[auditRotateLive]; l.content != "" || l.mode != syscall.S_IFREG|0600 || l.ino == old.ino || l.ino != r.made.ino || l.uid != uint32(os.Geteuid()) {
		t.Errorf("the new live file is %+v, want an empty regular file of mode 0600", l)
	}
	// the next round, a second later, has nothing to do
	r.at = r.at.Add(time.Second)
	r.expect("ok", "none")
	r.same(after)
}

// A writer that holds the file open finishes in the archive, a new open goes to the new file, and every event is there exactly once.
func TestAuditRotate_ParallelWritersLoseAndDoubleNoEvent(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 99
	r.live(10)
	if err := os.Truncate(r.path(auditRotateLive), 0); err != nil {
		t.Fatal(err)
	}
	const writers, events = 8, 300
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < events; i++ {
				f, err := os.OpenFile(r.path(auditRotateLive), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
				if err == nil {
					_, err = fmt.Fprintf(f, "connect\t%d\tw%d-e%d\t-\t-\t-\t-\t-\t-\n", 1700000000+i, w, i)
					f.Close()
				}
				if err != nil {
					errs <- err
					return
				}
				time.Sleep(200 * time.Microsecond)
			}
		}(w)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	rotations, running := 0, true
	for running {
		select {
		case <-done:
			running = false
		default:
		}
		r.at = r.at.Add(time.Second)
		ev, word, errno := r.round()
		if word != "ok" {
			t.Fatalf("status=%s errno=%s", word, errno)
		}
		for _, l := range ev {
			if strings.HasPrefix(l, "deleted") {
				t.Fatalf("%s: nothing may expire in this test", l)
			}
			if strings.HasPrefix(l, "rotated") {
				rotations++
			}
		}
	}
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	seen := map[string]int{}
	files := 0
	for name, e := range r.tree() {
		files++
		if e.content != "" && !strings.HasSuffix(e.content, "\n") {
			t.Errorf("%s does not end with a line feed", name)
		}
		for _, l := range strings.Split(strings.TrimSuffix(e.content, "\n"), "\n") {
			if l == "" {
				continue
			}
			f := strings.Split(l, "\t")
			if len(f) != 9 {
				t.Fatalf("%s: a row of %d fields: %q", name, len(f), l)
			}
			seen[f[2]]++
		}
	}
	for w := 0; w < writers; w++ {
		for i := 0; i < events; i++ {
			if id := fmt.Sprintf("w%d-e%d", w, i); seen[id] != 1 {
				t.Errorf("event %s was found %d times", id, seen[id])
			}
		}
	}
	if len(seen) != writers*events || rotations < 3 || files != rotations+1 {
		t.Errorf("%d different events, %d rotations, %d files", len(seen), rotations, files)
	}
	t.Logf("%d different events, each once, over %d rotations", len(seen), rotations)
}

// ---- retention ----------------------------------------------------------------------------------------------------------------

func deletedLines(names []string) []string {
	var out []string
	for _, n := range names {
		out = append(out, "deleted name="+n)
	}
	return out
}

func TestAuditRotateKeep_TheNewestAreKeptBelowAndAboveTheLimit(t *testing.T) {
	for _, keep := range []int{1, 5, 99} {
		t.Run(fmt.Sprintf("keep %d, below the limit", keep), func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = keep
			names := r.archives(keep + 3)
			r.live(100)
			r.expect("ok", "none", deletedLines(names[:3])...)
			r.has(append([]string{auditRotateLive}, names[3:]...)...)
			// exactly the number to keep: nothing more happens
			before := r.tree()
			r.expect("ok", "none")
			r.same(before)
		})
		t.Run(fmt.Sprintf("keep %d, with a rotation", keep), func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = keep
			names := r.archives(keep)
			r.live(5000)
			name := auditArchiveName(r.at)
			r.expect("ok", "none", append([]string{rotated(5000, name)}, deletedLines(names[:1])...)...)
			r.has(append([]string{auditRotateLive, name}, names[1:]...)...)
		})
	}
}

func TestAuditRotateKeep_LoweringTheNumberAndSwitchingOnAgainDeleteTheExcess(t *testing.T) {
	r := newRotateRig(t)
	names := r.archives(6) // left by a time without rotation
	r.live(10)
	r.expect("ok", "none", deletedLines(names[:1])...)
	r.keep = 1
	r.expect("ok", "none", deletedLines(names[1:5])...)
	r.has(auditRotateLive, names[5])
	r.keep = 99
	r.expect("ok", "none")
	r.has(auditRotateLive, names[5])
}

func TestAuditRotateKeep_AtMost100DeletionsInOneRound(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 1
	names := r.archives(231)
	r.live(10)
	r.expect("ok", "none", deletedLines(names[:100])...)
	r.expect("ok", "none", deletedLines(names[100:200])...)
	r.expect("ok", "none", deletedLines(names[200:230])...)
	r.has(auditRotateLive, names[230])
}

// The order is the one of the names. The times of the files say the opposite here.
func TestAuditRotateKeep_TheOrderIsTheNamesNotTheTimes(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 2
	names := r.archives(4)
	for i, n := range names {
		at := r.at.Add(-time.Duration(i) * 24 * time.Hour)
		if err := os.Chtimes(r.path(n), at, at); err != nil {
			t.Fatal(err)
		}
	}
	r.live(10)
	r.expect("ok", "none", deletedLines(names[:2])...)
}

// Foreign names and unsafe matches stay as they are, byte for byte, and take no slot.
func TestAuditRotateKeep_ForeignNamesAndUnsafeMatchesAreNeverTouched(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 2
	outside := auditDir(t)
	sentinel := filepath.Join(outside, "sentinel")
	if err := os.WriteFile(sentinel, []byte("outside\n"), 0600); err != nil {
		t.Fatal(err)
	}
	foreign := []string{".audit-probe", "bans.tsv", "bans-history.tsv", "audit.tsv.failed-upgrade", "note"}
	for _, n := range auditArchiveReject[1:] {
		if !strings.Contains(n, "/") {
			foreign = append(foreign, n)
		}
	}
	for _, n := range foreign {
		r.put(n, "foreign "+n)
	}
	if err := os.MkdirAll(r.path("rehash-failed"), 0700); err != nil {
		t.Fatal(err)
	}
	stamp := func(h int) string { return auditArchiveName(r.at.Add(-time.Duration(h) * time.Hour)) }
	// unsafe matches, some older and some newer than the eligible archives
	adir := stamp(500)
	if err := os.Mkdir(r.path(adir), 0700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(r.path(adir), stamp(499))
	if err := os.WriteFile(inner, []byte("inside\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, r.path(stamp(498))); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(r.path(stamp(497)), 0600); err != nil {
		t.Fatal(err)
	}
	r.put(stamp(496), "two links\n")
	if err := os.Link(r.path(stamp(496)), r.path("second-link")); err != nil {
		t.Fatal(err)
	}
	for h, mode := range map[int]os.FileMode{495: 0644, 494: 0400, 0: 0640, -5: 0660} {
		r.put(stamp(h), "mode\n")
		if err := os.Chmod(r.path(stamp(h)), mode); err != nil {
			t.Fatal(err)
		}
	}
	unsafeCount := 8
	if os.Geteuid() == 0 {
		r.put(stamp(493), "another owner\n")
		if err := os.Chown(r.path(stamp(493)), 1, os.Getegid()); err != nil {
			t.Fatal(err)
		}
		r.put(stamp(492), "another group\n")
		if err := os.Chown(r.path(stamp(492)), 0, 1); err != nil {
			t.Fatal(err)
		}
		unsafeCount += 2
	}
	names := r.archives(4)
	r.live(100)
	before := r.tree()
	r.expect("ok", "none", append([]string{fmt.Sprintf("unsafe-archives count=%d", unsafeCount)}, deletedLines(names[:2])...)...)
	delete(before, names[0])
	delete(before, names[1])
	r.same(before)
	for p, want := range map[string]string{sentinel: "outside\n", inner: "inside\n"} {
		if b, _ := os.ReadFile(p); string(b) != want {
			t.Errorf("%s is %q", p, b)
		}
	}
}

// ---- the clock and a clash ----------------------------------------------------------------------------------------------------

func TestAuditRotateClock_TheSameSecondAndAClockThatWentBackSkipTheWholeRound(t *testing.T) {
	for name, ahead := range map[string]time.Duration{"the same second": 0, "one second ahead": time.Second, "a year ahead": 365 * 24 * time.Hour} {
		for _, size := range []int{100, 5000} {
			t.Run(fmt.Sprintf("%s, %d bytes", name, size), func(t *testing.T) {
				r := newRotateRig(t)
				r.keep = 1
				old := r.archives(3) // there is an excess, and it must stay
				newest := auditArchiveName(r.at.Add(ahead))
				r.put(newest, "newest\n")
				r.live(size)
				before := r.tree()
				r.expect("clock", "none")
				r.same(before)
				// when the time of that name has passed, the rounds work again
				r.at = r.at.Add(ahead + time.Second)
				ev, word, _ := r.round()
				if word != "ok" || len(ev) < 3 {
					t.Errorf("after the time has passed: status=%s events %q", word, ev)
				}
				for _, n := range old {
					if _, err := os.Lstat(r.path(n)); !os.IsNotExist(err) {
						t.Errorf("%s is still there", n)
					}
				}
			})
		}
	}
	// two rotations in one second: the second one waits
	r := newRotateRig(t)
	r.live(5000)
	r.expect("ok", "none", rotated(5000, auditArchiveName(r.at)))
	r.live(6000)
	before := r.tree()
	r.expect("clock", "none")
	r.same(before)
	// a clock without a name of the grammar
	r = newRotateRig(t)
	r.live(5000)
	r.at = time.Date(12000, 1, 1, 0, 0, 0, 0, time.UTC)
	before = r.tree()
	r.expect("clock", "none")
	r.same(before)
}

func TestAuditRotateClash_NothingIsReplacedWhateverHasTheName(t *testing.T) {
	kinds := map[string]func(r *rotateRig, p string) error{
		"file of another mode": func(r *rotateRig, p string) error { return os.WriteFile(p, []byte("x\n"), 0644) },
		"directory":            func(r *rotateRig, p string) error { return os.Mkdir(p, 0700) },
		"empty directory link": func(r *rotateRig, p string) error { return os.Symlink(auditDir(r.t), p) },
		"dangling link":        func(r *rotateRig, p string) error { return os.Symlink("nowhere", p) },
		"FIFO":                 func(r *rotateRig, p string) error { return syscall.Mkfifo(p, 0600) },
		"file with two links": func(r *rotateRig, p string) error {
			r.put("other", "x\n")
			return os.Link(r.path("other"), p)
		},
	}
	for kind, make := range kinds {
		t.Run(kind, func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = 1
			r.archives(3)
			r.live(5000)
			if err := make(r, r.path(auditArchiveName(r.at))); err != nil {
				t.Fatal(err)
			}
			before := r.tree()
			r.expect("collision", "eexist", "unsafe-archives count=1")
			r.same(before)
		})
	}
	// a file that is an eligible archive is found by the clock rule, and one that appears after the scan by the rename itself
	t.Run("an archive that appears after the scan", func(t *testing.T) {
		r := newRotateRig(t)
		r.keep = 1
		r.archives(3)
		r.live(5000)
		before := r.tree()
		name := auditArchiveName(r.at)
		var late rotateEntry
		r.sys.now = func() time.Time { late = r.put(name, "late\n"); return r.at }
		ev, word, errno := r.round()
		if word != "collision" || errno != "eexist" || len(ev) != 0 {
			t.Fatalf("status=%s errno=%s events %q", word, errno, ev)
		}
		r.check(rotateWantOf(before).is(name, late))
	})
}

// ---- the scan -----------------------------------------------------------------------------------------------------------------

func (r *rotateRig) fill(total int) {
	r.t.Helper()
	for i := len(auditNames(r.t, r.dir)); i < total; i++ {
		f, err := os.Create(r.path(fmt.Sprintf("fill-%05d", i)))
		if err != nil {
			r.t.Fatal(err)
		}
		f.Close()
	}
}

func TestAuditRotateScan_4096EntriesAreScannedAndOneMoreStopsEverything(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 1
	names := r.archives(3)
	r.live(5000)
	r.fill(auditRotateMaxEntries)
	// a complete scan at the bound: the round goes through, over 4097 entries between the rename and the deletions
	name := auditArchiveName(r.at)
	r.expect("ok", "none", append([]string{rotated(5000, name)}, deletedLines(names)...)...)

	r = newRotateRig(t)
	r.keep = 1
	r.archives(3)
	r.live(5000)
	r.fill(auditRotateMaxEntries + 1)
	before := r.tree()
	r.expect("scan-incomplete", "toomany")
	r.same(before)
}

// At the bound a round that stops between the new live file and the deletions leaves 4097 entries. Every later round refuses to change
// anything until somebody takes an entry away. There is no recovery by itself over the bound, and no deletion from a part of the list.
func TestAuditRotateScan_ARoundCutShortAtTheBoundRefusesUntilAnEntryIsTakenAway(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 1
	names := r.archives(2)
	r.live(5000)
	r.fill(auditRotateMaxEntries)
	first := r.tree()
	r.sys.unlink = func(int, string) error { return syscall.EIO }
	name := auditArchiveName(r.at)
	r.expect("prune-incomplete", "eio", rotated(5000, name))
	r.check(rotateWantOf(first).rename(auditRotateLive, name).file(auditRotateLive, "", r.made))
	r.sys.unlink = auditRotateOS.unlink
	r.at = r.at.Add(time.Minute)
	before := r.tree()
	for i := 0; i < 3; i++ {
		r.expect("scan-incomplete", "toomany")
	}
	r.same(before)
	if err := os.Remove(r.path("fill-04095")); err != nil {
		t.Fatal(err)
	}
	r.expect("ok", "none", deletedLines(names)...)
	r.check(rotateWantOf(before).expire(append(names, "fill-04095")...))

	// the same bound with a missing live file: it is made, and the next round refuses
	r = newRotateRig(t)
	r.fill(auditRotateMaxEntries)
	r.expect("ok", "none", "live-created")
	r.expect("scan-incomplete", "toomany")
}

func TestAuditRotateScan_AnErrorInTheMiddleChangesNothing(t *testing.T) {
	r := newRotateRig(t)
	r.keep = 1
	names := r.archives(3)
	r.live(5000)
	before := r.tree()
	list := r.sys.list
	r.sys.list = func(int, int) ([]string, error) { return []string{auditRotateLive, names[0]}, syscall.EIO }
	r.expect("scan-incomplete", "eio")
	r.same(before)
	r.sys.list = list
	r.sys.stat = func(dir int, name string, st *syscall.Stat_t) error {
		if name == names[1] {
			return syscall.EIO
		}
		return auditRotateOS.stat(dir, name, st)
	}
	r.expect("scan-incomplete", "eio")
	r.same(before)
}

// ---- the live file ------------------------------------------------------------------------------------------------------------

func TestAuditRotateLive_AMissingOneIsMadeBeforeAnythingIsDeleted(t *testing.T) {
	r := newRotateRig(t) // a fresh tree
	r.expect("ok", "none", "live-created")
	r.has(auditRotateLive)
	r.check(rotateWantOf(nil).file(auditRotateLive, "", r.made))

	r = newRotateRig(t)
	r.keep = 1
	names := r.archives(3)
	old := r.tree()
	r.expect("ok", "none", append([]string{"live-created"}, deletedLines(names[:2])...)...)
	r.check(rotateWantOf(old).file(auditRotateLive, "", r.made).expire(names[:2]...))

	// it cannot be made: nothing is deleted
	for _, e := range []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT, syscall.EROFS, syscall.EACCES} {
		r = newRotateRig(t)
		r.keep = 1
		names = r.archives(3)
		before := r.tree()
		r.sys.create = func(int, string) (int, error) { return -1, e }
		r.expect("create-failed", auditRotateErrno(e))
		r.same(before)
		r.sys.create = auditRotateOS.create
		r.expect("ok", "none", append([]string{"live-created"}, deletedLines(names[:2])...)...)
		r.check(rotateWantOf(before).file(auditRotateLive, "", r.made).expire(names[:2]...))
	}
}

func TestAuditRotateLive_AnUnsafeOneStopsTheRoundAndIsNotRepaired(t *testing.T) {
	outside := filepath.Join(auditDir(t), "target")
	big := strings.Repeat("t", 6000)
	if err := os.WriteFile(outside, []byte(big), 0600); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]func(r *rotateRig, p string) error{
		"link":          func(r *rotateRig, p string) error { return os.Symlink(outside, p) },
		"dangling link": func(r *rotateRig, p string) error { return os.Symlink(filepath.Join(r.dir, "nowhere"), p) },
		"directory":     func(r *rotateRig, p string) error { return os.Mkdir(p, 0700) },
		"FIFO":          func(r *rotateRig, p string) error { return syscall.Mkfifo(p, 0600) },
		"two links": func(r *rotateRig, p string) error {
			r.live(5000)
			return os.Link(p, r.path("second"))
		},
		"mode 0644": func(r *rotateRig, p string) error { r.live(5000); return os.Chmod(p, 0644) },
	}
	if os.Geteuid() == 0 {
		kinds["another owner"] = func(r *rotateRig, p string) error { r.live(5000); return os.Chown(p, 1, 0) }
	}
	for kind, make := range kinds {
		t.Run(kind, func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = 1
			r.archives(3)
			if err := make(r, r.path(auditRotateLive)); err != nil {
				t.Fatal(err)
			}
			before := r.tree()
			r.expect("unsafe-live", "none")
			r.same(before)
			if b, _ := os.ReadFile(outside); string(b) != big {
				t.Errorf("the target of the link changed")
			}
		})
	}
}

// ---- the phases, with a failure in each ---------------------------------------------------------------------------------------

func TestAuditRotatePhaseB_ARenameThatFailsChangesNothingAndThereIsNoSecondWay(t *testing.T) {
	for _, c := range []struct {
		err   error
		probe error // the answer to the same call with an empty name
		word  string
	}{
		{syscall.ENOSYS, syscall.ENOSYS, "unsupported"},   // an old kernel
		{syscall.EINVAL, syscall.ENOENT, "unsupported"},   // a file system without the flag
		{syscall.EPERM, syscall.EPERM, "unsupported"},     // a seccomp profile that does not know the call
		{syscall.EPERM, syscall.ENOENT, "rename-failed"},  // an immutable file: the call itself is served
		{syscall.EROFS, syscall.ENOENT, "rename-failed"},  //
		{syscall.ENOSPC, syscall.ENOENT, "rename-failed"}, // no room for the directory entry
		{syscall.EDQUOT, syscall.ENOENT, "rename-failed"}, //
		{syscall.EACCES, syscall.ENOENT, "rename-failed"}, //
		{syscall.ENOENT, syscall.ENOENT, "rename-failed"}, // the file went away
		{syscall.EIO, syscall.ENOENT, "rename-failed"},    //
	} {
		t.Run(fmt.Sprintf("%v/%v", c.err, c.probe), func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = 1
			names := r.archives(3)
			r.live(5000)
			before := r.tree()
			calls := 0
			r.sys.rename = func(dir int, from, to string) error {
				if from == "" && to == "" {
					return c.probe
				}
				calls++
				return c.err
			}
			r.sys.create = func(int, string) (int, error) { t.Error("a file was made"); return -1, syscall.EIO }
			r.sys.unlink = func(int, string) error { t.Error("a file was deleted"); return syscall.EIO }
			r.expect(c.word, auditRotateErrno(c.err))
			r.same(before)
			if calls != 1 {
				t.Errorf("%d renames were tried, want 1", calls)
			}
			// the next round, on a host where the call works
			at := r.at
			sys := auditRotateOS
			sys.now = func() time.Time { return at }
			r.sys = sys
			r.expect("ok", "none", append([]string{rotated(5000, auditArchiveName(at))}, deletedLines(names)...)...)
			r.check(rotateWantOf(before).rename(auditRotateLive, auditArchiveName(at)).file(auditRotateLive, "", r.made).expire(names...))
		})
	}
	// an architecture whose call numbers are not known: not one call
	numbers := auditRotateNumbersOf
	auditRotateNumbersOf = nil
	u := newRotateRig(t)
	u.live(5000)
	untouched := u.tree()
	u.expect("unsupported", "enosys")
	u.same(untouched)
	auditRotateNumbersOf = numbers

	// and the harmless call really renames nothing and is answered with ENOENT where renameat2 is served
	r := newRotateRig(t)
	r.live(10)
	fd, err := auditRotatePin(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	before := r.tree()
	if err := auditRotateRename(fd, "", ""); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("renameat2 with empty names: %v, want ENOENT", err)
	}
	r.same(before)
}

func TestAuditRotatePhaseC_TheArchiveStaysWhenTheLiveFileCannotBeMade(t *testing.T) {
	for _, e := range []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT, syscall.EROFS, syscall.EACCES} {
		t.Run(e.Error(), func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = 1
			names := r.archives(3)
			r.live(5000)
			before := r.tree()
			name := auditArchiveName(r.at)
			r.sys.create = func(int, string) (int, error) { return -1, e }
			r.expect("create-failed", auditRotateErrno(e), rotated(5000, name))
			r.check(rotateWantOf(before).rename(auditRotateLive, name)) // nothing deleted, nothing renamed back
			before = r.tree()
			// the next round: the live file first, then the excess
			r.sys.create = auditRotateOS.create
			r.at = r.at.Add(time.Minute)
			r.expect("ok", "none", append([]string{"live-created"}, deletedLines(names)...)...)
			r.check(rotateWantOf(before).file(auditRotateLive, "", r.made).expire(names...))
		})
	}
}

func TestAuditRotatePhaseC_AFileAWriterMadeFirstIsKeptWithItsData(t *testing.T) {
	r := newRotateRig(t)
	r.live(5000)
	first := r.tree()
	name := auditArchiveName(r.at)
	var winner rotateEntry
	r.sys.create = func(dir int, n string) (int, error) {
		winner = r.put(auditRotateLive, "event of a hook\n")
		return auditRotateOS.create(dir, n)
	}
	r.expect("ok", "none", rotated(5000, name))
	want := rotateWantOf(first).rename(auditRotateLive, name).file(auditRotateLive, "event of a hook\n", winner)
	r.check(want)
	r.at = r.at.Add(time.Second) // and it is still that file after the next round
	r.expect("ok", "none")
	r.check(want)

	// the winner is not safe: it is left as it is, and nothing is deleted
	for kind, make := range map[string]func(r *rotateRig) (rotateEntry, error){
		"mode 0644": func(r *rotateRig) (rotateEntry, error) {
			e := r.put(auditRotateLive, "w\n")
			e.mode, e.ctime = syscall.S_IFREG|0644, 0
			return e, os.Chmod(r.path(auditRotateLive), 0644)
		},
		"link": func(r *rotateRig) (rotateEntry, error) {
			err := os.Symlink("nowhere", r.path(auditRotateLive))
			return rotateLstat(r.t, r.path(auditRotateLive)), err
		},
	} {
		t.Run(kind, func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = 1
			r.archives(3)
			r.live(5000)
			first := r.tree()
			var before map[string]rotateEntry
			var winner rotateEntry
			r.sys.create = func(dir int, n string) (int, error) {
				var err error
				if winner, err = make(r); err != nil {
					t.Fatal(err)
				}
				before = r.tree()
				return auditRotateOS.create(dir, n)
			}
			r.expect("unsafe-live", "none", rotated(5000, name))
			r.same(before)
			r.check(rotateWantOf(first).rename(auditRotateLive, name).is(auditRotateLive, winner))
		})
	}

	// the new file does not come out as it must (a default ACL of the directory): reported, nothing deleted
	r = newRotateRig(t)
	r.keep = 1
	names := r.archives(2)
	r.live(5000)
	first = r.tree()
	r.sys.fstat = func(fd int, st *syscall.Stat_t) error {
		err := syscall.Fstat(fd, st)
		st.Mode |= 0040
		return err
	}
	r.expect("create-failed", "changed", rotated(5000, name))
	want = rotateWantOf(first).rename(auditRotateLive, name).file(auditRotateLive, "", r.made)
	r.check(want)
	// the next round finds it as it must be and keeps that very file
	r.sys.fstat = auditRotateOS.fstat
	r.at = r.at.Add(time.Minute)
	r.expect("ok", "none", deletedLines(names)...)
	r.check(want.expire(names...))
}

// A copy with the same content and the mode 0600 in the place of the file that was made is found, whoever made that file: a writer that
// has it open would write into a file without a name. The round itself looks at its new file once, by descriptor, and says create-failed
// when the name is already gone from it; the copy comes right after that look.
func TestAuditRotatePhaseC_NegativeControl_ACopyOfTheNewFileIsFound(t *testing.T) {
	for _, c := range []struct {
		name    string
		live    int    // the size of the live file, 0 for none
		content string // what a writer put into the new one before the round could make it, "" for no such writer
	}{
		{"the file of a writer that was first", 5000, "event of a hook\n"},
		{"the file of a round that rotates", 5000, ""},
		{"the file of a round that found none", 0, ""},
	} {
		for _, copied := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, copied %v", c.name, copied), func(t *testing.T) {
				r := newRotateRig(t)
				r.archives(2)
				if c.live > 0 {
					r.live(c.live)
				}
				before := r.tree()
				var writers rotateEntry
				if c.content != "" {
					r.sys.create = func(dir int, n string) (int, error) {
						writers = r.put(n, c.content)
						if copied {
							r.replace(n)
						}
						return auditRotateOS.create(dir, n)
					}
				} else if copied {
					r.sys.fstat = func(fd int, st *syscall.Stat_t) error {
						err := syscall.Fstat(fd, st)
						r.replace(auditRotateLive)
						return err
					}
				}
				if _, word, errno := r.round(); word != "ok" || errno != "none" { // the round does not see the copy
					t.Fatalf("status=%s errno=%s", word, errno)
				}
				want, made := rotateWantOf(before), r.made
				if c.live > 0 {
					want.rename(auditRotateLive, auditArchiveName(r.at))
				}
				if c.content != "" {
					made = writers
				}
				want.file(auditRotateLive, c.content, made)
				if !copied {
					r.check(want)
					return
				}
				diff := want.diff(r.tree())
				rotateFinds(t, diff, auditRotateLive, "inode")
				for _, l := range diff {
					if !strings.HasPrefix(l, auditRotateLive+": inode") && !strings.HasPrefix(l, auditRotateLive+": times") {
						t.Errorf("more than the file differs: %s", l)
					}
				}
			})
		}
	}
}

func TestAuditRotatePhaseC_TheFlagsOfTheNewFile(t *testing.T) {
	r := newRotateRig(t)
	fd, err := auditRotatePin(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	defer syscall.Umask(syscall.Umask(0)) // the mode asked for is 0600 also without the umask of the command
	f, err := auditRotateCreate(fd, auditRotateLive)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(f)
	if v, _, _ := syscall.Syscall(syscall.SYS_FCNTL, uintptr(f), syscall.F_GETFD, 0); v&syscall.FD_CLOEXEC == 0 {
		t.Errorf("the descriptor is not close-on-exec")
	}
	if e := r.tree()[auditRotateLive]; e.mode != syscall.S_IFREG|0600 {
		t.Errorf("mode %o", e.mode)
	}
	if _, err := auditRotateCreate(fd, auditRotateLive); err != syscall.EEXIST {
		t.Errorf("a second create: %v, want EEXIST", err)
	}
	if err := os.Symlink("nowhere", r.path("dangling")); err != nil {
		t.Fatal(err)
	}
	if _, err := auditRotateCreate(fd, "dangling"); err != syscall.EEXIST {
		t.Errorf("a create on a dangling link: %v, want EEXIST", err)
	}
	if err := os.Mkdir(r.path("d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := auditRotateOS.unlink(fd, "d"); err == nil {
		t.Errorf("unlink removed a directory")
	}
}

func TestAuditRotatePhaseD_AFailedUnlinkStopsTheBatchAndTheNextRoundGoesOn(t *testing.T) {
	for _, e := range []syscall.Errno{syscall.EROFS, syscall.EACCES, syscall.EIO} {
		for after := 0; after < 3; after++ {
			t.Run(fmt.Sprintf("%v after %d", e, after), func(t *testing.T) {
				r := newRotateRig(t)
				r.keep = 2
				names := r.archives(5)
				r.live(100)
				before := r.tree()
				n := 0
				r.sys.unlink = func(dir int, name string) error {
					if n == after {
						return e
					}
					n++
					return auditRotateOS.unlink(dir, name)
				}
				r.expect("prune-incomplete", auditRotateErrno(e), deletedLines(names[:after])...)
				r.check(rotateWantOf(before).expire(names[:after]...))
				r.sys.unlink = auditRotateOS.unlink
				r.expect("ok", "none", deletedLines(names[after:3])...)
				r.check(rotateWantOf(before).expire(names[:3]...))
			})
		}
	}
}

func TestAuditRotatePhaseD_EveryEntryIsCheckedAgainRightBeforeItsUnlink(t *testing.T) {
	outside := filepath.Join(auditDir(t), "sentinel")
	if err := os.WriteFile(outside, []byte("outside\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := newRotateRig(t)
	r.keep = 1
	names := r.archives(5)
	r.live(100)
	before := r.tree()
	first := true
	r.sys.unlink = func(dir int, name string) error {
		if first { // another process swaps the next two entries: one becomes a link, one goes away
			first = false
			if err := os.Symlink(outside, r.path("link")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(r.path("link"), r.path(names[1])); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(r.path(names[2])); err != nil {
				t.Fatal(err)
			}
		}
		return auditRotateOS.unlink(dir, name)
	}
	r.expect("ok", "none", "deleted name="+names[0], "deleted name="+names[3])
	r.check(rotateWantOf(before).expire(names[0], names[1], names[2], names[3]).link(names[1], outside))
	if b, _ := os.ReadFile(outside); string(b) != "outside\n" {
		t.Errorf("the sentinel is %q", b)
	}

	// the live file goes away before the deletions: nothing is deleted
	r = newRotateRig(t)
	r.keep = 1
	r.archives(3)
	r.live(100)
	before = r.tree()
	r.sys.now = func() time.Time { _ = os.Remove(r.path(auditRotateLive)); return r.at }
	r.expect("prune-incomplete", "enoent")
	r.check(rotateWantOf(before).expire(auditRotateLive))
}

// A swap between the check and the unlink cannot be excluded. What is deleted then is the entry in the directory, never what it names.
func TestAuditRotatePhaseD_ASwapAfterTheCheckLeavesTheTargetAlone(t *testing.T) {
	outside := filepath.Join(auditDir(t), "sentinel")
	if err := os.WriteFile(outside, []byte("outside\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"link", "directory"} {
		r := newRotateRig(t)
		r.keep = 1
		names := r.archives(2)
		r.live(100)
		r.sys.unlink = func(dir int, name string) error {
			_ = os.Remove(r.path(name))
			if kind == "link" {
				_ = os.Symlink(outside, r.path(name))
			} else {
				_ = os.Mkdir(r.path(name), 0700)
			}
			return auditRotateOS.unlink(dir, name)
		}
		_, word, _ := r.round()
		if kind == "link" && word != "ok" || kind == "directory" && word != "prune-incomplete" {
			t.Errorf("%s: status=%s", kind, word)
		}
		if b, _ := os.ReadFile(outside); string(b) != "outside\n" {
			t.Errorf("%s: the sentinel is %q", kind, b)
		}
		if kind == "directory" {
			if fi, err := os.Lstat(r.path(names[0])); err != nil || !fi.IsDir() {
				t.Errorf("the directory was removed: %v", err)
			}
		}
	}
}

// A tree that cannot be written is a failure only when there was something to do.
func TestAuditRotate_ARoundWithNothingToDoAsksForNoChange(t *testing.T) {
	r := newRotateRig(t)
	r.archives(5)
	r.live(4096)
	never := func(what string) { t.Errorf("%s was called", what) }
	r.sys.rename = func(int, string, string) error { never("rename"); return syscall.EROFS }
	r.sys.create = func(int, string) (int, error) { never("create"); return -1, syscall.EROFS }
	r.sys.unlink = func(int, string) error { never("unlink"); return syscall.EROFS }
	before := r.tree()
	r.expect("ok", "none")
	r.same(before)
}

// ---- killed in a round --------------------------------------------------------------------------------------------------------

// The child is this test binary: it makes one round in AUDIT_ROTATE_CHILD and kills itself with SIGKILL at the point
// AUDIT_ROTATE_KILL, or, with AUDIT_ROTATE_CHILD_MAIN, runs the whole command there and reports its credentials at every operation. With
// AUDIT_ROTATE_SWAP it also plays another process of the hook user, which swaps an entry right before one operation (rotateSwap). Without
// that variable, or with an empty one, nothing is swapped.
func TestAuditRotateChild(t *testing.T) {
	dir := os.Getenv("AUDIT_ROTATE_CHILD")
	if dir == "" {
		t.Skip("only as the child of another test")
	}
	sys := auditRotateOS
	kill := func(point string) {
		if os.Getenv("AUDIT_ROTATE_KILL") == point {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	unlinks := 0
	sys.rename = func(d int, from, to string) error {
		kill("before-rename")
		err := auditRotateOS.rename(d, from, to)
		kill("after-rename")
		return err
	}
	sys.create = func(d int, n string) (int, error) {
		kill("before-create")
		fd, err := auditRotateOS.create(d, n)
		if err == nil { // which file it is, from its descriptor, before anything else can happen
			e := rotateFstat(t, fd)
			fmt.Fprintf(os.Stderr, "CREATED %s %d %d %d %d\n", n, e.dev, e.ino, e.mtime, e.ctime)
		}
		kill("after-create")
		return fd, err
	}
	sys.unlink = func(d int, n string) error {
		err := auditRotateOS.unlink(d, n)
		if err == nil { // only a deletion that was made counts, and it is reported before the kill
			unlinks++
			fmt.Fprintf(os.Stderr, "UNLINKED %d %s\n", unlinks, n)
			kill("after-unlink-" + strconv.Itoa(unlinks))
		}
		return err
	}
	args := AuditRotateArgs{AuditLog: "/etc/openvpn/audit/audit.tsv", AsUser: "nobody", AsGroup: "nogroup", MaxBytes: "4096", Keep: "1"}
	if os.Getenv("AUDIT_ROTATE_CHILD_MAIN") == "" {
		sys.ids = func(string, string) (int, int, error) { return 1, 1, nil } // the round is of this user; the drop has its own test
		r := &rotateRig{t: t, dir: dir, sys: sys, max: 4096, keep: 1}
		r.round()
		return
	}
	report := func(op string) {
		b, err := os.ReadFile("/proc/thread-self/status")
		if err != nil {
			fmt.Fprintf(os.Stderr, "CRED %s: %v\n", op, err)
			return
		}
		var f []string
		for _, l := range strings.Split(string(b), "\n") {
			if m := regexp.MustCompile(`^(Umask|Uid|Gid|Groups|CapPrm|CapEff):\s*(.*?)\s*$`).FindStringSubmatch(l); m != nil {
				f = append(f, m[1]+"="+strings.Join(strings.Fields(m[2]), ","))
			}
		}
		fmt.Fprintf(os.Stderr, "CRED %s %s\n", op, strings.Join(f, " "))
	}
	real := sys
	swapAt, victim, target := os.Getenv("AUDIT_ROTATE_SWAP"), os.Getenv("AUDIT_ROTATE_VICTIM"), os.Getenv("AUDIT_ROTATE_TARGET")
	swapped, archive := false, ""
	swap := func(point, name string) {
		if swapped || swapAt == "" || point != swapAt {
			return
		}
		swapped = true
		report("swap")
		fmt.Fprintf(os.Stderr, "SWAPPED %s: %s\n", point, rotateSwap(dir, name, os.Getenv("AUDIT_ROTATE_KIND"), target))
	}
	did := func(op string, err error) { fmt.Fprintf(os.Stderr, "DID %s: %s\n", op, auditRotateErrno(err)) }
	sys.list = func(d, m int) ([]string, error) { report("list"); swap("list", ""); return real.list(d, m) }
	sys.stat = func(d int, n string, st *syscall.Stat_t) error {
		report("stat")
		if archive != "" { // not in the scan: from the rename on
			swap(map[string]string{auditRotateLive: "stat live", archive: "stat archive", victim: "stat victim"}[n], n)
		}
		return real.stat(d, n, st)
	}
	sys.rename = func(d int, a, b string) error {
		report("rename")
		if b != "" {
			archive = b
			swap("rename live", a)
			swap("rename archive", b)
		}
		err := real.rename(d, a, b)
		did("rename "+a+" "+b, err)
		return err
	}
	sys.create = func(d int, n string) (int, error) {
		report("create")
		swap("create live", n)
		fd, err := real.create(d, n)
		did("create "+n, err)
		return fd, err
	}
	sys.unlink = func(d int, n string) error {
		report("unlink")
		if n == victim {
			swap("unlink victim", n)
			if os.Getenv("AUDIT_ROTATE_FOLLOW") != "" { // the fault the negative control needs: something that follows the link
				f, err := os.OpenFile(filepath.Join(dir, n), os.O_WRONLY|os.O_APPEND, 0)
				if err == nil {
					_, err = f.WriteString("x")
					f.Close()
				}
				did("follow "+n, err)
			}
		}
		err := real.unlink(d, n)
		did("unlink "+n, err)
		return err
	}
	sys.fstat = func(fd int, st *syscall.Stat_t) error { report("fstat"); return real.fstat(fd, st) }
	os.Exit(auditRotateMain(args, dir, sys, os.Stdout, os.Stderr))
}

func rotateChild(t *testing.T, dir string, attr func(*exec.Cmd), env ...string) (stdout, stderr string, state *os.ProcessState) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAuditRotateChild$")
	cmd.Env = append(append(os.Environ(), "AUDIT_ROTATE_CHILD="+dir), env...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if attr != nil {
		attr(cmd)
	}
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return so.String(), se.String(), cmd.ProcessState
}

// rotateMade is the live file a child said it made, or the zero value when it did not say so exactly once.
func rotateMade(stderr string) (e rotateEntry) {
	if m := regexp.MustCompile(`(?m)^CREATED .*$`).FindAllString(stderr, -1); len(m) == 1 {
		if _, err := fmt.Sscanf(m[0], "CREATED "+auditRotateLive+" %d %d %d %d", &e.dev, &e.ino, &e.mtime, &e.ctime); err != nil {
			return rotateEntry{}
		}
	}
	return e
}

// All three archives of the start expire in this round (keep 1, and the round makes a newer one), so the third deletion is the last thing
// the round does before it returns.
func TestAuditRotateKilled_TheNextRoundReconcilesAndNoArchiveIsLost(t *testing.T) {
	points := []string{"before-rename", "after-rename", "before-create", "after-create", "after-unlink-1", "after-unlink-2", "after-unlink-3"}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			r, names, _, atKill := rotateKilled(t, point)
			r.check(atKill)

			// a hook may write before the next round
			const late = "after the kill\n"
			before := r.tree()
			f, err := os.OpenFile(r.path(auditRotateLive), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprint(f, late)
			hook := rotateFstat(t, int(f.Fd()))
			f.Close()
			written := rotateWantOf(before)
			if _, there := before[auditRotateLive]; there {
				written.appended(auditRotateLive, late)
			} else {
				written.file(auditRotateLive, late, hook)
			}
			r.check(written)

			// the next round expires what is left of the three, and nothing else goes
			before = r.tree()
			var left []string
			for _, n := range names {
				if _, there := before[n]; there {
					left = append(left, n)
				}
			}
			r.at = time.Now().Add(2 * time.Second)
			want, events, name := rotateWantOf(before), deletedLines(left), auditArchiveName(r.at)
			if point == "before-rename" { // the late event went into the file that this round rotates
				events = append([]string{rotated(5000+len(late), name)}, events...)
			}
			r.expect("ok", "none", events...)
			if point == "before-rename" {
				want.rename(auditRotateLive, name).file(auditRotateLive, "", r.made)
			}
			r.check(want.expire(left...))

			// and the round after that has nothing to do
			before = r.tree()
			r.at = r.at.Add(time.Second)
			r.expect("ok", "none")
			r.same(before)
		})
	}
}

// rotateKilled lets a child make a round on three archives and a live file over the limit and kill itself at point. It returns the
// archives of the start, the name the live file was renamed to ("" when it was not) and the state the directory must be in.
func rotateKilled(t *testing.T, point string) (r *rotateRig, names []string, archive string, want *rotateWant) {
	t.Helper()
	r = newRotateRig(t)
	r.at = time.Now()
	r.keep = 1
	names = r.archives(3)
	r.live(5000)
	before := r.tree()
	_, stderr, state := rotateChild(t, r.dir, nil, "AUDIT_ROTATE_KILL="+point)
	if ws := state.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("the child ended with %v, want SIGKILL", state)
	}
	deletions := 0
	if n, ok := strings.CutPrefix(point, "after-unlink-"); ok {
		deletions, _ = strconv.Atoi(n)
	}
	if got, w := rotateUnlinked(stderr), rotateUnlinkedLines(names[:deletions]); got != w {
		t.Fatalf("the child made the deletions\n%swant\n%s", got, w)
	}
	want = rotateWantOf(before)
	if point != "before-rename" {
		for n := range r.tree() {
			if _, old := before[n]; !old && AuditArchiveNameValid(n) {
				archive = n
			}
		}
		if archive == "" {
			t.Fatalf("no new archive: the directory holds %q", auditNames(t, r.dir))
		}
		want.rename(auditRotateLive, archive)
	}
	if point == "after-create" || deletions > 0 {
		want.file(auditRotateLive, "", rotateMade(stderr))
	} else if strings.Contains(stderr, "CREATED ") {
		t.Fatalf("the child made a file before %s: %q", point, stderr)
	}
	return r, names, archive, want.expire(names[:deletions]...)
}

// rotateUnlinked is what a child said of its successful deletions, in their order.
func rotateUnlinked(stderr string) string {
	return strings.Join(regexp.MustCompile(`(?m)^UNLINKED .*\n`).FindAllString(stderr, -1), "")
}

func rotateUnlinkedLines(names []string) string {
	out := ""
	for i, n := range names {
		out += fmt.Sprintf("UNLINKED %d %s\n", i+1, n)
	}
	return out
}

// The same round, asked to die after a fourth deletion, lives: there are three, so after-unlink-3 is after the last one.
func TestAuditRotateKilled_TheThirdDeletionIsTheLastOne(t *testing.T) {
	r := newRotateRig(t)
	r.at = time.Now()
	names := r.archives(3)
	r.live(5000)
	before := r.tree()
	_, stderr, state := rotateChild(t, r.dir, nil, "AUDIT_ROTATE_KILL=after-unlink-4")
	if !state.Success() || rotateUnlinked(stderr) != rotateUnlinkedLines(names) {
		t.Fatalf("the child ended with %v and said %q, want a clean end after 3 deletions", state, stderr)
	}
	archive := ""
	for n := range r.tree() {
		if AuditArchiveNameValid(n) {
			archive = n
		}
	}
	r.check(rotateWantOf(before).rename(auditRotateLive, archive).file(auditRotateLive, "", rotateMade(stderr)).expire(names...))
}

// The check of the kills finds every kind of damage to a survivor and to the new live file, and says which entry it is.
func TestAuditRotateKilled_NegativeControl_AWrongSurvivorIsFound(t *testing.T) {
	damages := []struct {
		name, finds string
		do          func(t *testing.T, r *rotateRig, n string)
	}{
		{"other content of the same length and time", "content", func(t *testing.T, r *rotateRig, n string) {
			fi, err := os.Lstat(r.path(n))
			if err != nil {
				t.Fatal(err)
			}
			c := []byte(r.tree()[n].content + "x") // one byte more where the file is empty
			if len(c) > 1 {
				c = append([]byte("X"), c[1:len(c)-1]...)
			}
			if err := os.WriteFile(r.path(n), c, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(r.path(n), fi.ModTime(), fi.ModTime()); err != nil {
				t.Fatal(err)
			}
		}},
		{"cut", "content", func(t *testing.T, r *rotateRig, n string) {
			r.put(n, "y")
		}},
		{"other mode", "mode", func(t *testing.T, r *rotateRig, n string) {
			if err := os.Chmod(r.path(n), 0640); err != nil {
				t.Fatal(err)
			}
		}},
		{"a copy in its place", "inode", func(t *testing.T, r *rotateRig, n string) { r.replace(n) }},
		{"gone", "lost", func(t *testing.T, r *rotateRig, n string) {
			if err := os.Remove(r.path(n)); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range []struct{ point, which string }{{"after-unlink-1", "older survivor"}, {"after-unlink-3", "new archive"}, {"after-create", "live file"}, {"after-unlink-3", "live file"}} {
		for _, d := range damages {
			t.Run(c.point+", "+c.which+", "+d.name, func(t *testing.T) {
				r, names, archive, want := rotateKilled(t, c.point)
				r.check(want)
				n := map[string]string{"older survivor": names[2], "new archive": archive, "live file": auditRotateLive}[c.which]
				d.do(t, r, n)
				rotateFinds(t, want.diff(r.tree()), n, d.finds)
			})
		}
	}
	t.Run("the live file is an old file", func(t *testing.T) {
		r, _, archive, want := rotateKilled(t, "after-unlink-3")
		if err := os.Remove(r.path(auditRotateLive)); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(r.path(archive), r.path(auditRotateLive)); err != nil {
			t.Fatal(err)
		}
		rotateFinds(t, want.diff(r.tree()), auditRotateLive, "inode")
	})
	t.Run("an expired archive and a stray file", func(t *testing.T) {
		r, names, _, want := rotateKilled(t, "after-unlink-3")
		r.put(names[0], "archive "+names[0]+"\n")
		r.put("stray", "")
		rotateFinds(t, want.diff(r.tree()), names[0], "expired")
		rotateFinds(t, want.diff(r.tree()), "stray", "unexpected")
	})
}

// rotateFinds: the check has a line about this entry and this property.
func rotateFinds(t *testing.T, diff []string, name, what string) {
	t.Helper()
	for _, l := range diff {
		if strings.HasPrefix(l, name+": "+what) {
			t.Logf("found: %s", l)
			return
		}
	}
	t.Errorf("the check says %q, want a line about the %s of %s", diff, what, name)
}

// ---- the arguments and the drop -----------------------------------------------------------------------------------------------

func rotateArgsOf(mutate func(*AuditRotateArgs)) AuditRotateArgs {
	a := AuditRotateArgs{AuditLog: "/etc/openvpn/audit/audit.tsv", AsUser: "nobody", AsGroup: "nogroup", MaxBytes: "4096", Keep: "5"}
	if mutate != nil {
		mutate(&a)
	}
	return a
}

// blindSys fails the test at the first look at the directory.
func blindSys(t *testing.T) auditRotateSys {
	never := func(what string) { t.Errorf("%s was reached", what) }
	return auditRotateSys{
		ids:    func(string, string) (int, int, error) { return 65534, 65533, nil },
		become: func(string, string) error { never("become"); return errors.New("no") },
		verify: func(int, int) error { never("verify"); return errors.New("no") },
		now:    time.Now,
		list:   func(int, int) ([]string, error) { never("list"); return nil, syscall.EIO },
		stat:   func(int, string, *syscall.Stat_t) error { never("stat"); return syscall.EIO },
		rename: func(int, string, string) error { never("rename"); return syscall.EIO },
		create: func(int, string) (int, error) { never("create"); return -1, syscall.EIO },
		fstat:  func(int, *syscall.Stat_t) error { never("fstat"); return syscall.EIO },
		unlink: func(int, string) error { never("unlink"); return syscall.EIO },
	}
}

func TestAuditRotateArgs_OnlyTheFixedValuesAndCanonicalNumbers(t *testing.T) {
	bad := map[string]func(*AuditRotateArgs){}
	for _, p := range []string{"", "audit.tsv", "/etc/openvpn/audit/", "/etc/openvpn/audit/audit.tsv/", "/etc/openvpn/audit/../audit/audit.tsv", "//etc/openvpn/audit/audit.tsv", "/srv/audit/audit.tsv", "/etc/openvpn/audit/audit.tsv\n"} {
		bad["path "+strconv.Quote(p)] = func(a *AuditRotateArgs) { a.AuditLog = p }
	}
	for _, u := range []string{"", "root", "0", "daemon", "65534", "NOBODY", "nobody "} {
		bad["user "+strconv.Quote(u)] = func(a *AuditRotateArgs) { a.AsUser = u }
	}
	for _, g := range []string{"", "root", "0", "nobody", "65533", "nogroup\n"} {
		bad["group "+strconv.Quote(g)] = func(a *AuditRotateArgs) { a.AsGroup = g }
	}
	for _, n := range []string{"", "0", "abc", "-1", "+5", " 10485760", "10485760 ", "10485760\n", "010", "0010485760", "4095", "1", "1099511627777", "9999999999999", strings.Repeat("9", 30), "4096.0", "1e6", "0x1000", "\uff14\uff10\uff19\uff16"} {
		bad["max "+strconv.Quote(n)] = func(a *AuditRotateArgs) { a.MaxBytes = n }
	}
	for _, n := range []string{"", "0", "100", "05", "-1", "+5", " 5", "5 ", "5\n", "1.0", "x", strings.Repeat("9", 30)} {
		bad["keep "+strconv.Quote(n)] = func(a *AuditRotateArgs) { a.Keep = n }
	}
	for name, m := range bad {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if rc := auditRotateMain(rotateArgsOf(m), "/nonexistent", blindSys(t), &out, &errOut); rc != 1 || out.String() != "openvpn-user: audit rotate status=args errno=other\n" || errOut.Len() == 0 {
				t.Errorf("exit %d, stdout %q, stderr %q", rc, out.String(), errOut.String())
			}
		})
	}
	// an id of zero under the right name
	for _, ids := range [][2]int{{0, 65533}, {65534, 0}, {0, 0}} {
		sys := blindSys(t)
		sys.ids = func(string, string) (int, int, error) { return ids[0], ids[1], nil }
		var out bytes.Buffer
		if rc := auditRotateMain(rotateArgsOf(nil), "/nonexistent", sys, &out, &bytes.Buffer{}); rc != 1 || !strings.HasPrefix(out.String(), "openvpn-user: audit rotate status=args ") {
			t.Errorf("ids %v: exit %d, %q", ids, rc, out.String())
		}
	}
	// the smallest and the largest values pass
	for _, m := range []func(*AuditRotateArgs){func(a *AuditRotateArgs) { a.Keep = "1" }, func(a *AuditRotateArgs) { a.Keep = "99"; a.MaxBytes = "1099511627776" }} {
		sys := blindSys(t)
		sys.become = func(string, string) error { return errors.New("stop here") }
		var out bytes.Buffer
		if auditRotateMain(rotateArgsOf(m), "/nonexistent", sys, &out, &bytes.Buffer{}); !strings.Contains(out.String(), "status=drop") {
			t.Errorf("a good value was refused: %q", out.String())
		}
	}
}

func TestAuditRotateDrop_AFailedLookupDropOrCheckTouchesNothing(t *testing.T) {
	for name, m := range map[string]func(*auditRotateSys){
		"lookup": func(s *auditRotateSys) {
			s.ids = func(string, string) (int, int, error) { return 0, 0, errors.New("no such user") }
		},
		"become": func(s *auditRotateSys) { s.become = func(string, string) error { return syscall.EPERM } },
		"verify": func(s *auditRotateSys) {
			s.become = func(string, string) error { return nil }
			s.verify = func(int, int) error { return errors.New("a capability is left") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			sys := blindSys(t)
			m(&sys)
			var out bytes.Buffer
			if rc := auditRotateMain(rotateArgsOf(nil), "/nonexistent", sys, &out, &bytes.Buffer{}); rc != 1 || !strings.HasPrefix(out.String(), "openvpn-user: audit rotate status=drop ") {
				t.Errorf("exit %d, %q", rc, out.String())
			}
		})
	}
	// the real check, in this process, which is not the user that is asked for
	if err := auditRotateVerify(os.Geteuid()+7, os.Getegid()+7); err == nil {
		t.Errorf("the check passed for another user")
	}
	if err := auditRotateVerify(0, 0); err == nil {
		t.Errorf("the check passed for root")
	}
}

func rotateHookIDs(t *testing.T) (int, int) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: it becomes another user")
	}
	if _, err := user.Lookup("nobody"); err != nil {
		t.Skip(err)
	}
	uid, gid, err := auditRotateIDs("nobody", "nogroup")
	if err != nil {
		t.Skip(err)
	}
	return uid, gid
}

// hookTree is a directory of the hook user under a parent everybody can enter, with 2 archives and a live file over the limit.
func hookTree(t *testing.T, uid, gid int) (base, dir string, archives []string) {
	t.Helper()
	base = auditDir(t)
	if err := os.Chmod(base, 0755); err != nil {
		t.Fatal(err)
	}
	r := &rotateRig{t: t, dir: filepath.Join(base, "audit"), at: time.Now()}
	if err := os.Mkdir(r.dir, 0700); err != nil {
		t.Fatal(err)
	}
	archives = r.archives(2)
	r.live(5000)
	for _, p := range append([]string{"", auditRotateLive}, archives...) {
		if err := os.Chown(r.path(p), uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	return base, r.dir, archives
}

// rotateHookOnly reads what a child said of its credentials: at every operation they are the hook user's, with nothing else left. It
// returns the number of times each operation was seen.
func rotateHookOnly(t *testing.T, stderr string, uid, gid int) (ops map[string]int, want string) {
	t.Helper()
	four := func(id int) string { return strings.TrimSuffix(strings.Repeat(strconv.Itoa(id)+",", 4), ",") }
	want = fmt.Sprintf("Umask=0077 Uid=%s Gid=%s Groups= CapPrm=0000000000000000 CapEff=0000000000000000", four(uid), four(gid))
	ops = map[string]int{}
	for _, l := range strings.Split(stderr, "\n") {
		if rest, ok := strings.CutPrefix(l, "CRED "); ok {
			op, cred, _ := strings.Cut(rest, " ")
			ops[op]++
			if cred != want {
				t.Errorf("%s was made with %q, want %q", op, cred, want)
			}
		}
	}
	return ops, want
}

// rotatePlain compares a round of the whole command that nobody disturbed, keep 1 on a tree of hookTree, with all it must do: one
// rename, one new file and two deletions, each made and each answered with success, and nothing else in the directory. A move is not a
// deletion. It returns what is wrong.
func rotatePlain(t *testing.T, before map[string]rotateEntry, dir string, archives []string, uid, gid int, stdout, stderr string) (wrong []string) {
	t.Helper()
	if strings.Contains(stderr, "SWAPPED") || strings.Contains(stderr, "CRED swap ") {
		wrong = append(wrong, fmt.Sprintf("swap: %q", regexp.MustCompile(`(?m)^SWAPPED.*$`).FindString(stderr)))
	}
	archive := ""
	if m := regexp.MustCompile(` name=(\S+)\n`).FindStringSubmatch(stdout); m != nil && AuditArchiveNameValid(m[1]) {
		archive = m[1]
	}
	did, said := "DID rename "+auditRotateLive+" "+archive+": none\nDID create "+auditRotateLive+": none\n", "rotated size=5000 limit=4096 name="+archive+"\n"
	for _, n := range archives {
		did += "DID unlink " + n + ": none\n"
		said += "openvpn-user: audit rotate deleted name=" + n + "\n"
	}
	if got := strings.Join(regexp.MustCompile(`(?m)^DID .*\n`).FindAllString(stderr, -1), ""); got != did {
		wrong = append(wrong, fmt.Sprintf("operations: %q, want %q", got, did))
	}
	if said = "openvpn-user: audit rotate " + said + "openvpn-user: audit rotate status=ok errno=none\n"; stdout != said {
		wrong = append(wrong, fmt.Sprintf("output: %q, want %q", stdout, said))
	}
	want := rotateWantOf(before)
	want.uid, want.gid = uint32(uid), uint32(gid)
	want.rename(auditRotateLive, archive).file(auditRotateLive, "", rotateMade(stderr)).expire(archives...)
	return append(wrong, want.diff(rotateTree(t, dir))...)
}

// The whole command, started by root: the credentials the kernel holds for the working thread at every operation on the directory.
func TestAuditRotateDrop_EveryOperationIsMadeAsTheHookUserWithNoRightLeft(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	_, dir, archives := hookTree(t, uid, gid)
	before := rotateTree(t, dir)
	stdout, stderr, state := rotateChild(t, dir, func(c *exec.Cmd) {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{0, 1, 2}}}
	}, "AUDIT_ROTATE_CHILD_MAIN=1")
	if state.ExitCode() != 0 || !strings.HasSuffix(stdout, "openvpn-user: audit rotate status=ok errno=none\n") {
		t.Fatalf("exit %v, stdout %q, stderr %q", state, stdout, stderr)
	}
	ops, want := rotateHookOnly(t, stderr, uid, gid)
	for _, op := range []string{"list", "stat", "rename", "create", "fstat", "unlink"} {
		if ops[op] == 0 {
			t.Errorf("no %s was seen: %v", op, ops)
		}
	}
	if ops["swap"] != 0 || ops["rename"] != 1 || ops["create"] != 1 || ops["unlink"] != 2 {
		t.Errorf("operations seen: %v, want no swap, one rename, one create and two unlinks", ops)
	}
	if wrong := rotatePlain(t, before, dir, archives, uid, gid, stdout, stderr); len(wrong) != 0 {
		t.Errorf("the round is not the one it must be:\n%s", strings.Join(wrong, "\n"))
	}
	t.Logf("operations seen: %v, each with %s", ops, want)
	t.Logf("%s", regexp.MustCompile(`(?m)^DID .*$`).FindAllString(stderr, -1))
}

// An archive that was moved aside is gone from its name, and the command still says ok: the comparison above must not take that for the
// second deletion. The link that would take the place has an empty target, so making it fails.
func TestAuditRotateDrop_NegativeControl_AMoveIsNotADeletion(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	s := newRotateScene(t, uid, gid)
	before := rotateTree(t, s.dir)
	stdout, stderr, code := s.round("stat victim", "link", "")
	if code != 0 || !strings.HasSuffix(stdout, "openvpn-user: audit rotate status=ok errno=none\n") || !strings.Contains(stderr, "SWAPPED stat victim: error symlink ") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	wrong := rotatePlain(t, before, s.dir, s.archives, uid, gid, stdout, stderr)
	for _, w := range [][2]string{{"swap", ""}, {"operations", ""}, {"output", ""}, {rotateAside, "unexpected"}} {
		rotateFinds(t, wrong, w[0], w[1])
	}
}

func TestAuditRotateDrop_NegativeControls(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	daemon := &syscall.Credential{Uid: 2, Gid: 2}
	hook := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	cases := []struct {
		name, status string
		attr         func(t *testing.T, c *exec.Cmd)
		tree         func(t *testing.T, base, dir string) string // changes the tree, returns the directory to work on
	}{
		{name: "a user that cannot become another", status: "drop", attr: func(t *testing.T, c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Credential: daemon} }},
		{name: "the hook user with a group of root left", status: "drop", attr: func(t *testing.T, c *exec.Cmd) {
			cred := *hook
			cred.Groups = []uint32{0}
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &cred}
		}},
		{name: "the hook user with a capability left", status: "drop", attr: func(t *testing.T, c *exec.Cmd) {
			c.SysProcAttr = &syscall.SysProcAttr{Credential: hook, AmbientCaps: []uintptr{1}} // CAP_DAC_OVERRIDE
		}},
		{name: "a file of root is inherited for reading", status: "drop", attr: func(t *testing.T, c *exec.Cmd) {
			f, err := os.Open("/proc/self/status")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			c.ExtraFiles = []*os.File{f}
		}},
		{name: "a file of root is inherited for writing", status: "drop", attr: func(t *testing.T, c *exec.Cmd) {
			f, err := os.OpenFile(filepath.Join(auditDir(t), "root-file"), os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			c.ExtraFiles = []*os.File{f}
		}},
		{name: "a directory is the standard input", status: "drop", attr: func(t *testing.T, c *exec.Cmd) {
			f, err := os.Open("/root")
			if err != nil {
				t.Skip(err)
			}
			t.Cleanup(func() { f.Close() })
			c.Stdin = f
		}},
		{name: "a tree of root", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string {
			if err := os.Chown(dir, 0, 0); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{name: "a tree of another user that everybody can enter", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string {
			if err := os.Chown(dir, 2, 2); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0777); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{name: "a tree of the hook user and another group", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string {
			if err := os.Chown(dir, uid, 0); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{name: "a tree of the hook user with mode 0755", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string {
			if err := os.Chmod(dir, 0755); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{name: "a link as the directory", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string {
			if err := os.Symlink(dir, filepath.Join(base, "link")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "link")
		}},
		{name: "a link in the middle of the path", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string {
			if err := os.Symlink(base, filepath.Join(base, "up")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "up", "audit")
		}},
		{name: "a file as the directory", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string { return filepath.Join(dir, auditRotateLive) }},
		{name: "no directory", status: "unsafe-dir", tree: func(t *testing.T, base, dir string) string { return filepath.Join(base, "none") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base, dir, _ := hookTree(t, uid, gid)
			work := dir
			if c.tree != nil {
				work = c.tree(t, base, dir)
			}
			before := rotateTree(t, dir)
			stdout, stderr, state := rotateChild(t, work, func(cmd *exec.Cmd) {
				if c.attr != nil {
					c.attr(t, cmd)
				}
				if cmd.SysProcAttr != nil && cmd.SysProcAttr.Credential != nil && cmd.SysProcAttr.Credential.Uid != 0 {
					cmd.Path = rotateCopyExe(t)
					cmd.Dir = "/"
				}
			}, "AUDIT_ROTATE_CHILD_MAIN=1")
			if state.ExitCode() != 1 || !regexp.MustCompile(`^openvpn-user: audit rotate status=`+c.status+` errno=[a-z]+\n$`).MatchString(stdout) {
				t.Errorf("exit %v, stdout %q, stderr %q; want status=%s alone", state, stdout, stderr, c.status)
			}
			if c.status == "drop" && strings.Contains(stderr, "CRED ") {
				t.Errorf("the directory was looked at: %s", stderr)
			}
			if after := rotateTree(t, dir); !reflect.DeepEqual(before, after) {
				t.Errorf("the tree changed: %+v, then %+v", before, after)
			}
			t.Log(strings.TrimSpace(stderr))
		})
	}
	// the control of the controls: the same start as the hook user itself, with nothing left over, works
	_, dir, archives := hookTree(t, uid, gid)
	before := rotateTree(t, dir)
	stdout, stderr, state := rotateChild(t, dir, func(cmd *exec.Cmd) {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: hook}
		cmd.Path, cmd.Dir = rotateCopyExe(t), "/"
	}, "AUDIT_ROTATE_CHILD_MAIN=1")
	if state.ExitCode() != 0 || !strings.Contains(stdout, "rotated size=5000") {
		t.Errorf("started as the hook user: exit %v, stdout %q, stderr %q", state, stdout, stderr)
	}
	if wrong := rotatePlain(t, before, dir, archives, uid, gid, stdout, stderr); len(wrong) != 0 {
		t.Errorf("started as the hook user, the round is not the one it must be:\n%s", strings.Join(wrong, "\n"))
	}
}

func rotateCopyExe(t *testing.T) string {
	t.Helper()
	d := auditDir(t)
	if err := os.Chmod(d, 0755); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "src.test")
	if err := os.WriteFile(p, b, 0755); err != nil {
		t.Fatal(err)
	}
	return p
}

// ---- entries swapped during a round, and what must not change -----------------------------------------------------------------------

// What the round must leave alone whatever the hook user puts in the audit directory. The files of the classes outside, report and
// foreign belong to the hook user here, so that the owner is not what protects them.
var rotateClasses = []string{"outside", "root-state", "database", "report", "foreign"}

const rotateAside = "swapped-out" // where a swap puts the entry it takes the place of

type rotateScene struct {
	t        *testing.T
	uid, gid int
	base     string
	dir      string
	archives []string
	class    map[string]string // the file or directory that is compared, all of it
	sentinel map[string]string // the file in it a link is made to
	made     rotateEntry       // the live file the last round made
}

// newRotateScene: dummy files only, in a new directory. Two archives and a live file over the limit, so that a round of keep 1 renames,
// makes a file and deletes twice.
func newRotateScene(t *testing.T, uid, gid int) *rotateScene {
	t.Helper()
	s := &rotateScene{t: t, uid: uid, gid: gid}
	s.base, s.dir, s.archives = hookTree(t, uid, gid)
	put := func(p string, uid, gid int, mode os.FileMode, content string) string {
		t.Helper()
		err := error(nil)
		if content == "" {
			err = os.Mkdir(p, mode)
		} else {
			err = os.WriteFile(p, []byte(content), mode)
		}
		if err == nil {
			err = os.Chown(p, uid, gid)
		}
		if err == nil {
			err = os.Chmod(p, mode)
		}
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	at := func(parts ...string) string { return filepath.Join(append([]string{s.base}, parts...)...) }
	s.class = map[string]string{
		"outside":    put(at("outside"), uid, gid, 0700, ""),
		"root-state": put(at("state"), 0, 0, 0700, ""),
		"database":   put(at("users.db"), 0, 0, 0644, "dummy database\n"),
		"report":     put(at("audit", "rehash-failed"), uid, gid, 0700, ""),
		"foreign":    put(at("audit", "audit.tsv.1.gz"), uid, gid, 0600, "dummy foreign file\n"),
	}
	s.sentinel = map[string]string{
		"outside":    put(at("outside", "sentinel"), uid, gid, 0600, "dummy outside\n"),
		"root-state": put(at("state", "bans.tsv"), 0, 0, 0600, "dummy ban\n"),
		"database":   s.class["database"],
		"report":     put(at("audit", "rehash-failed", strings.Repeat("ab", 32)+".json"), uid, gid, 0600, "{\"dummy\":1}\n"),
		"foreign":    s.class["foreign"],
	}
	put(at("state", "audit-probe.json"), 0, 0, 0600, "{}\n")
	// a directory with the same names as the audit directory
	put(at("outside", "decoy"), uid, gid, 0700, "")
	put(at("outside", "decoy", auditRotateLive), uid, gid, 0600, strings.Repeat("d", 5000))
	for _, n := range s.archives {
		put(at("outside", "decoy", n), uid, gid, 0600, "decoy\n")
	}
	return s
}

// protected is every entry of every class, by "<class>:<path in it>": content and everything lstat says, times of change included.
// Nothing is followed.
func (s *rotateScene) protected() map[string]rotateEntry {
	s.t.Helper()
	out := map[string]rotateEntry{}
	for class, root := range s.class {
		err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
			if err == nil {
				out[class+":"+strings.TrimPrefix(p, root)] = rotateLstat(s.t, p)
			}
			return err
		})
		if err != nil && !os.IsNotExist(err) {
			s.t.Fatal(err)
		}
	}
	return out
}

// rotateSwap runs in the child, as the hook user: the entry name goes aside and something else takes its place. It says what was there
// and what is there now.
func rotateSwap(dir, name, kind, target string) string {
	p := filepath.Join(dir, name)
	see := func() string {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return auditRotateErrno(err)
		}
		to, _ := os.Readlink(p)
		return fmt.Sprintf("%o %s", st.Mode&syscall.S_IFMT, to)
	}
	was := see()
	aside, err := filepath.Join(dir, rotateAside), error(nil)
	if kind == "parent" { // the audit directory itself
		aside = dir + ".pinned"
	}
	if was != "enoent" {
		err = os.Rename(p, aside)
	}
	if err == nil && kind == "directory" {
		if err = os.Mkdir(p, 0700); err == nil {
			err = os.WriteFile(filepath.Join(p, "inside"), []byte("inside\n"), 0600)
		}
	} else if err == nil {
		err = os.Symlink(target, p)
	}
	if err != nil {
		return "error " + err.Error()
	}
	return fmt.Sprintf("%s [%s] now [%s]", name, was, see())
}

func (s *rotateScene) round(point, kind, target string, env ...string) (stdout, stderr string, code int) {
	s.t.Helper()
	if point == "" {
		s.t.Fatal("a round with a swap needs the operation the swap comes before")
	}
	stdout, stderr, state := rotateChild(s.t, s.dir, func(c *exec.Cmd) {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{0, 1, 2}}}
	}, append([]string{"AUDIT_ROTATE_CHILD_MAIN=1", "AUDIT_ROTATE_SWAP=" + point, "AUDIT_ROTATE_KIND=" + kind, "AUDIT_ROTATE_TARGET=" + target, "AUDIT_ROTATE_VICTIM=" + s.archives[0]}, env...)...)
	s.made = rotateMade(stderr)
	return stdout, stderr, state.ExitCode()
}

// Another process of the hook user swaps an entry at every boundary of the rename and of the deletions, for a link to each protected
// class and for a directory with a file in it. The swap is made by the hook user inside the round and is seen (the entry before and
// after, and the operation that came next); the whole audit directory and every class are compared with the state before.
func TestAuditRotateSwap_EveryProtectedClassIsUnchangedAtEveryBoundary(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	const reg, lnk, dir = "100000 ", "120000 ", "40000 " // as rotateSwap prints them
	// v is the archive that is swapped (the oldest), w the other one that expires, a the archive this round makes
	boundaries := []struct {
		point    string // right before this operation
		was      string // the entry before the swap: type and target
		next     string // the first rename, create or unlink after it, with its answer
		status   string
		deleted  string // of the two archives v and w
		norename bool
		// want says what the round makes of the audit directory; put is the entry that was swapped in, where it is at the end
		want func(s *rotateScene, want *rotateWant, a string, put func(name string))
		// the same for a directory that is swapped in, where that is not the same
		dirNext, dirStatus, dirDeleted string
		dirWant                        func(s *rotateScene, want *rotateWant, a string, put func(name string))
	}{
		{point: "rename live", was: reg, next: "rename audit.tsv a: none", status: "prune-incomplete errno=changed",
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) {
				w.rename(auditRotateLive, rotateAside).file(auditRotateLive, "", s.made)
				put(a) // the swapped entry itself was renamed
			}},
		{point: "rename archive", was: "enoent", next: "rename audit.tsv a: eexist", status: "collision errno=eexist", norename: true,
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) { put(a) }},
		{point: "create live", was: "enoent", next: "create audit.tsv: eexist", status: "unsafe-live errno=none",
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) {
				w.rename(auditRotateLive, a)
				put(auditRotateLive)
			}},
		{point: "stat archive", was: reg, next: "", status: "prune-incomplete errno=changed",
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) {
				w.rename(auditRotateLive, rotateAside).file(auditRotateLive, "", s.made)
				put(a)
			}},
		{point: "stat live", was: reg, next: "", status: "unsafe-live errno=none",
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) {
				w.rename(auditRotateLive, a).file(auditRotateLive, "", s.made).rename(auditRotateLive, rotateAside)
				put(auditRotateLive)
			}},
		{point: "stat victim", was: reg, next: "unlink w: none", status: "ok errno=none", deleted: "w",
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) {
				w.rename(auditRotateLive, a).file(auditRotateLive, "", s.made).rename(s.archives[0], rotateAside).expire(s.archives[1])
				put(s.archives[0])
			}},
		{point: "unlink victim", was: reg, next: "unlink v: none", status: "ok errno=none", deleted: "vw",
			want: func(s *rotateScene, w *rotateWant, a string, put func(string)) { // the link was deleted, not what it names
				w.rename(auditRotateLive, a).file(auditRotateLive, "", s.made).rename(s.archives[0], rotateAside).expire(s.archives[1])
			},
			dirNext: "unlink v: eisdir", dirStatus: "prune-incomplete errno=eisdir",
			dirWant: func(s *rotateScene, w *rotateWant, a string, put func(string)) {
				w.rename(auditRotateLive, a).file(auditRotateLive, "", s.made).rename(s.archives[0], rotateAside)
				put(s.archives[0])
			}},
	}
	for _, b := range boundaries {
		if b.dirWant == nil {
			b.dirNext, b.dirStatus, b.dirDeleted, b.dirWant = b.next, b.status, b.deleted, b.want
		}
		for _, to := range append(append([]string{}, rotateClasses...), "a name that is not there", "directory") {
			t.Run(b.point+", "+to, func(t *testing.T) {
				s := newRotateScene(t, uid, gid)
				kind, target, now := "link", s.sentinel[to], lnk
				next, status, deleted, state := b.next, b.status, b.deleted, b.want
				switch to {
				case "directory":
					kind, target, now = "directory", "", dir
					next, status, deleted, state = b.dirNext, b.dirStatus, b.dirDeleted, b.dirWant
				case "a name that is not there":
					target = filepath.Join(s.base, "outside", "not-there")
				}
				before, tree := s.protected(), rotateTree(t, s.dir)
				stdout, stderr, code := s.round(b.point, kind, target)

				// who did it
				if ops, _ := rotateHookOnly(t, stderr, uid, gid); ops["swap"] != 1 || ops["rename"] == 0 {
					t.Fatalf("one swap and a rename must be seen: %v, stderr %q", ops, stderr)
				}
				m := regexp.MustCompile(`(?m)^DID rename audit\.tsv (\S+): `).FindStringSubmatch(stderr)
				if m == nil || !AuditArchiveNameValid(m[1]) {
					t.Fatalf("no rename: stderr %q", stderr)
				}
				a := m[1]
				names := strings.NewReplacer(a, "a", s.archives[0], "v", s.archives[1], "w")

				// the swap was made, at this moment
				entry := map[string]string{"live": auditRotateLive, "archive": "a", "victim": "v"}[strings.Fields(b.point)[1]]
				_, after, ok := strings.Cut(names.Replace(stderr), "SWAPPED "+b.point+": "+entry+" ["+b.was+"] now ["+now+names.Replace(target)+"]\n")
				if !ok {
					t.Fatalf("the swap was not made as planned: stderr %q", stderr)
				}
				first := ""
				if d := regexp.MustCompile(`(?m)^DID (.*)$`).FindStringSubmatch(after); d != nil {
					first = d[1]
				}
				if first != next {
					t.Errorf("the next operation was %q, want %q", first, next)
				}

				// what the command said
				said := ""
				if !b.norename {
					said = "openvpn-user: audit rotate rotated size=5000 limit=4096 name=a\n"
				}
				for _, n := range strings.Split(deleted, "") {
					said += "openvpn-user: audit rotate deleted name=" + n + "\n"
				}
				said += "openvpn-user: audit rotate status=" + status + "\n"
				if got := names.Replace(stdout); got != said || (code == 0) != strings.HasPrefix(status, "ok ") {
					t.Errorf("exit %d, stdout %q, want %q", code, got, said)
				}

				// the audit directory, all of it
				want := rotateWantOf(tree)
				want.uid, want.gid = uint32(uid), uint32(gid)
				state(s, want, a, func(name string) {
					if kind == "link" {
						want.link(name, target)
						return
					}
					want.add(name, syscall.S_IFDIR|0700, "")
					if in := rotateTree(t, filepath.Join(s.dir, name)); len(in) != 1 || in["inside"].content != "inside\n" {
						t.Errorf("the directory that was swapped in holds %+v", in)
					}
				})
				if d := want.diff(rotateTree(t, s.dir)); len(d) != 0 {
					t.Errorf("the audit directory is not as it must be:\n%s", strings.Join(d, "\n"))
				}

				// and the classes
				kept := s.protected()
				if d := rotateWantOf(before).diff(kept); len(d) != 0 {
					t.Errorf("a protected class changed:\n%s", strings.Join(d, "\n"))
				}
				rotateAllClasses(t, before, kept)
			})
		}
	}
}

// rotateAllClasses: both states hold every class, so that a comparison of nothing with nothing cannot pass.
func rotateAllClasses(t *testing.T, states ...map[string]rotateEntry) {
	t.Helper()
	for _, st := range states {
		for _, c := range rotateClasses {
			n := 0
			for name, e := range st {
				if strings.HasPrefix(name, c+":") && e.mode&syscall.S_IFMT == syscall.S_IFREG && e.content != "" {
					n++
				}
			}
			if n == 0 {
				t.Errorf("no file of the class %s was compared", c)
			}
		}
	}
}

// The audit directory itself is swapped for a link to a directory with the same names, right after it was opened: the round goes on in the
// directory it has open.
func TestAuditRotateSwap_TheDirectoryItself(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	s := newRotateScene(t, uid, gid)
	if err := os.Chown(s.base, uid, gid); err != nil { // not so in the image: there the parent belongs to root
		t.Fatal(err)
	}
	decoy := filepath.Join(s.base, "outside", "decoy")
	before, tree := s.protected(), rotateTree(t, s.dir)
	stdout, stderr, code := s.round("list", "parent", decoy)
	if ops, _ := rotateHookOnly(t, stderr, uid, gid); ops["swap"] != 1 {
		t.Fatalf("the swap was not made: %v, stderr %q", ops, stderr)
	}
	if !strings.Contains(stderr, "SWAPPED list:  [40000 ] now [120000 "+decoy+"]\n") {
		t.Fatalf("the swap was not made as planned: stderr %q", stderr)
	}
	if to, err := os.Readlink(s.dir); err != nil || to != decoy {
		t.Fatalf("the directory is not the link: %q, %v", to, err)
	}
	m := regexp.MustCompile(`rotated size=5000 limit=4096 name=(\S+)\n`).FindStringSubmatch(stdout)
	if code != 0 || m == nil {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	pinned := s.dir + ".pinned"
	want := rotateWantOf(tree)
	want.uid, want.gid = uint32(uid), uint32(gid)
	want.rename(auditRotateLive, m[1]).file(auditRotateLive, "", s.made).expire(s.archives...)
	if d := want.diff(rotateTree(t, pinned)); len(d) != 0 {
		t.Errorf("the open directory is not as it must be:\n%s", strings.Join(d, "\n"))
	}
	s.class["report"], s.class["foreign"] = filepath.Join(pinned, "rehash-failed"), filepath.Join(pinned, "audit.tsv.1.gz")
	after := s.protected()
	if d := rotateWantOf(before).diff(after); len(d) != 0 {
		t.Errorf("a protected class changed:\n%s", strings.Join(d, "\n"))
	}
	rotateAllClasses(t, before, after)
}

// The comparison finds a change of every class, and names it.
func TestAuditRotateSwap_NegativeControl_AChangedSentinelIsFound(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	damages := []struct {
		name, finds string
		do          func(p string) error
	}{
		{"content of the same length and time", "content", func(p string) error {
			fi, err := os.Lstat(p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			b[0] = 'X'
			if err := os.WriteFile(p, b, 0600); err != nil {
				return err
			}
			return os.Chtimes(p, fi.ModTime(), fi.ModTime())
		}},
		{"mode", "mode", func(p string) error { return os.Chmod(p, 0640) }},
		{"owner", "owner", func(p string) error { return os.Chown(p, 1, 1) }},
		{"a second link", "links", func(p string) error { return os.Link(p, filepath.Join(filepath.Dir(p), "second")) }},
		{"set to the mode it has", "times", func(p string) error {
			fi, err := os.Lstat(p)
			if err != nil {
				return err
			}
			time.Sleep(20 * time.Millisecond) // the clock of the file system is coarse
			return os.Chmod(p, fi.Mode())
		}},
		{"deleted", "lost", os.Remove},
	}
	for _, class := range rotateClasses {
		for _, d := range damages {
			t.Run(class+", "+d.name, func(t *testing.T) {
				s := newRotateScene(t, uid, gid)
				before := s.protected()
				if diff := rotateWantOf(before).diff(s.protected()); len(diff) != 0 {
					t.Fatalf("a difference before the change: %q", diff)
				}
				if err := d.do(s.sentinel[class]); err != nil {
					t.Fatal(err)
				}
				rotateFinds(t, rotateWantOf(before).diff(s.protected()), class+":"+strings.TrimPrefix(s.sentinel[class], s.class[class]), d.finds)
			})
		}
		// a round that follows the link it found, as the hook user
		t.Run(class+", a round that follows the link", func(t *testing.T) {
			s := newRotateScene(t, uid, gid)
			before := s.protected()
			_, stderr, _ := s.round("unlink victim", "link", s.sentinel[class], "AUDIT_ROTATE_FOLLOW=1")
			diff := rotateWantOf(before).diff(s.protected())
			if class == "root-state" || class == "database" { // there the owner protects it, and the change is refused
				if !strings.Contains(stderr, "DID follow "+s.archives[0]+": eacces\n") || len(diff) != 0 {
					t.Errorf("stderr %q, changes %q", stderr, diff)
				}
				return
			}
			if !strings.Contains(stderr, "DID follow "+s.archives[0]+": none\n") {
				t.Fatalf("the link was not followed: stderr %q", stderr)
			}
			rotateFinds(t, diff, class+":"+strings.TrimPrefix(s.sentinel[class], s.class[class]), "content")
			for _, l := range diff {
				if !strings.HasPrefix(l, class+":") {
					t.Errorf("another class: %s", l)
				}
			}
		})
	}
}

// ---- the source ---------------------------------------------------------------------------------------------------------------

// The file has one way to rename and one way to delete, and none to copy, cut, follow or walk.
func TestAuditRotateSource_NoOtherWayToRenameDeleteOrFollow(t *testing.T) {
	b, err := os.ReadFile("audit_rotate.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, bad := range []string{"os.Rename", "syscall.Rename", "Truncate", "O_TRUNC", "os.Remove", "RemoveAll", "syscall.Unlink(", "syscall.Rmdir", "AT_REMOVEDIR", "Glob", "filepath.Walk", "WalkDir",
		"os.Stat", "os.Open", "syscall.Stat(", "syscall.Link", "io.Copy", "Chmod", "Chown", "Fchmod", "Fchown", "os/exec"} {
		if strings.Contains(src, bad) {
			t.Errorf("the file holds %q", bad)
		}
	}
	if n := strings.Count(src, "numbers.renameat2") + strings.Count(src, "].renameat2"); n != 1 {
		t.Errorf("renameat2 is called in %d places, want 1", n)
	}
	if !strings.Contains(src, "become: BecomeUser,") || strings.Contains(src, "Setuid") || strings.Contains(src, "Setgroups") {
		t.Errorf("the drop is not the one of BecomeUser")
	}
}
