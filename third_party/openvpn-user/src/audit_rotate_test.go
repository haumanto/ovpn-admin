package src

// Tests of the ninth modification, "audit-rotate": the archive names, the retention rules, the phases of a round with a failure put
// into each of them, and the drop to the hook user. The rounds run in this process, as whoever runs the suite, on a directory of that
// user. The tests that need the real drop start this test binary again as root (TestAuditRotateChild) and skip for any other user. The
// command line of the shipped binary is tested in openvpn_user_test.go.

import (
	"bytes"
	"errors"
	"fmt"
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

func (r *rotateRig) put(name, content string) {
	r.t.Helper()
	if err := os.WriteFile(r.path(name), []byte(content), 0600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Chmod(r.path(name), 0600); err != nil {
		r.t.Fatal(err)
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
	round := auditRotateRound{sys: r.sys, dir: fd, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()), max: r.max, keep: r.keep, out: &out}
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

type rotateEntry struct {
	content string
	ino     uint64
	mode    uint32
	uid     uint32
	mtime   int64
	ctime   int64
}

// tree is every entry of the directory: content (of a regular file), inode, type and mode, owner, times.
func (r *rotateRig) tree() map[string]rotateEntry { return rotateTree(r.t, r.dir) }

func rotateTree(t *testing.T, dir string) map[string]rotateEntry {
	t.Helper()
	out := map[string]rotateEntry{}
	for _, n := range auditNames(t, dir) {
		var st syscall.Stat_t
		p := filepath.Join(dir, n)
		if err := syscall.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		e := rotateEntry{ino: st.Ino, mode: st.Mode, uid: st.Uid, mtime: st.Mtim.Nano(), ctime: st.Ctim.Nano()}
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			e.content = string(b)
		}
		out[n] = e
	}
	return out
}

func (r *rotateRig) same(before map[string]rotateEntry) {
	r.t.Helper()
	if after := r.tree(); !reflect.DeepEqual(before, after) {
		r.t.Fatalf("the directory changed:\nbefore %+v\nafter  %+v", before, after)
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
	if l := after[auditRotateLive]; l.content != "" || l.mode != syscall.S_IFREG|0600 || l.ino == old.ino || l.uid != uint32(os.Geteuid()) {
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
		name := auditArchiveName(r.at)
		r.sys.now = func() time.Time { r.put(name, "late\n"); return r.at }
		ev, word, errno := r.round()
		if word != "collision" || errno != "eexist" || len(ev) != 0 {
			t.Fatalf("status=%s errno=%s events %q", word, errno, ev)
		}
		if got := r.tree(); got[name].content != "late\n" || len(got[auditRotateLive].content) != 5000 || len(got) != 5 {
			t.Errorf("the directory is %+v", got)
		}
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
	r.sys.unlink = func(int, string) error { return syscall.EIO }
	name := auditArchiveName(r.at)
	r.expect("prune-incomplete", "eio", rotated(5000, name))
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
	if e := r.tree()[auditRotateLive]; e.mode != syscall.S_IFREG|0600 || e.content != "" {
		t.Errorf("the live file is %+v", e)
	}

	r = newRotateRig(t)
	r.keep = 1
	names := r.archives(3)
	r.expect("ok", "none", append([]string{"live-created"}, deletedLines(names[:2])...)...)
	r.has(auditRotateLive, names[2])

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
			content := r.live(5000)
			ino := r.tree()[auditRotateLive].ino
			name := auditArchiveName(r.at)
			r.sys.create = func(int, string) (int, error) { return -1, e }
			r.expect("create-failed", auditRotateErrno(e), rotated(5000, name))
			r.has(append([]string{name}, names...)...) // nothing deleted, nothing renamed back
			if a := r.tree()[name]; a.content != content || a.ino != ino {
				t.Errorf("the archive is %d bytes, inode %d", len(a.content), a.ino)
			}
			// the next round: the live file first, then the excess
			r.sys.create = auditRotateOS.create
			r.at = r.at.Add(time.Minute)
			r.expect("ok", "none", append([]string{"live-created"}, deletedLines(names)...)...)
			if a := r.tree()[name]; a.content != content || a.ino != ino {
				t.Errorf("the archive changed in the round after")
			}
		})
	}
}

func TestAuditRotatePhaseC_AFileAWriterMadeFirstIsKeptWithItsData(t *testing.T) {
	r := newRotateRig(t)
	r.live(5000)
	name := auditArchiveName(r.at)
	r.sys.create = func(dir int, n string) (int, error) {
		r.put(auditRotateLive, "event of a hook\n")
		return auditRotateOS.create(dir, n)
	}
	r.expect("ok", "none", rotated(5000, name))
	if got := r.tree()[auditRotateLive].content; got != "event of a hook\n" {
		t.Errorf("the live file is %q", got)
	}

	// the winner is not safe: it is left as it is, and nothing is deleted
	for kind, make := range map[string]func(r *rotateRig) error{
		"mode 0644": func(r *rotateRig) error {
			r.put(auditRotateLive, "w\n")
			return os.Chmod(r.path(auditRotateLive), 0644)
		},
		"link": func(r *rotateRig) error { return os.Symlink("nowhere", r.path(auditRotateLive)) },
	} {
		t.Run(kind, func(t *testing.T) {
			r := newRotateRig(t)
			r.keep = 1
			names := r.archives(3)
			r.live(5000)
			var before map[string]rotateEntry
			r.sys.create = func(dir int, n string) (int, error) {
				if err := make(r); err != nil {
					t.Fatal(err)
				}
				before = r.tree()
				return auditRotateOS.create(dir, n)
			}
			r.expect("unsafe-live", "none", rotated(5000, name))
			r.same(before)
			r.has(append([]string{auditRotateLive, name}, names...)...)
		})
	}

	// the new file does not come out as it must (a default ACL of the directory): reported, nothing deleted
	r = newRotateRig(t)
	r.keep = 1
	names := r.archives(2)
	r.live(5000)
	r.sys.fstat = func(fd int, st *syscall.Stat_t) error {
		err := syscall.Fstat(fd, st)
		st.Mode |= 0040
		return err
	}
	r.expect("create-failed", "changed", rotated(5000, name))
	r.has(append([]string{auditRotateLive, name}, names...)...)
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
				n := 0
				r.sys.unlink = func(dir int, name string) error {
					if n == after {
						return e
					}
					n++
					return auditRotateOS.unlink(dir, name)
				}
				r.expect("prune-incomplete", auditRotateErrno(e), deletedLines(names[:after])...)
				r.has(append([]string{auditRotateLive}, names[after:]...)...)
				r.sys.unlink = auditRotateOS.unlink
				r.expect("ok", "none", deletedLines(names[after:3])...)
				r.has(auditRotateLive, names[3], names[4])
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
	first := true
	r.sys.unlink = func(dir int, name string) error {
		if first { // another process swaps the next two entries: one becomes a link, one goes away
			first = false
			if err := os.Remove(r.path(names[1])); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, r.path(names[1])); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(r.path(names[2])); err != nil {
				t.Fatal(err)
			}
		}
		return auditRotateOS.unlink(dir, name)
	}
	r.expect("ok", "none", "deleted name="+names[0], "deleted name="+names[3])
	r.has(auditRotateLive, names[1], names[4])
	if b, _ := os.ReadFile(outside); string(b) != "outside\n" {
		t.Errorf("the sentinel is %q", b)
	}

	// the live file goes away before the deletions: nothing is deleted
	r = newRotateRig(t)
	r.keep = 1
	names = r.archives(3)
	r.live(100)
	r.sys.now = func() time.Time { _ = os.Remove(r.path(auditRotateLive)); return r.at }
	r.expect("prune-incomplete", "enoent")
	r.has(names...)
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
// AUDIT_ROTATE_KILL, or, with AUDIT_ROTATE_CHILD_MAIN, runs the whole command there and reports its credentials at every operation.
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
		kill("after-create")
		return fd, err
	}
	sys.unlink = func(d int, n string) error {
		err := auditRotateOS.unlink(d, n)
		unlinks++
		kill("after-unlink-" + strconv.Itoa(unlinks))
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
	sys.list = func(d, m int) ([]string, error) { report("list"); return real.list(d, m) }
	sys.stat = func(d int, n string, st *syscall.Stat_t) error { report("stat"); return real.stat(d, n, st) }
	sys.rename = func(d int, a, b string) error { report("rename"); return real.rename(d, a, b) }
	sys.create = func(d int, n string) (int, error) { report("create"); return real.create(d, n) }
	sys.unlink = func(d int, n string) error { report("unlink"); return real.unlink(d, n) }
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

func TestAuditRotateKilled_TheNextRoundReconcilesAndNoArchiveIsLost(t *testing.T) {
	for _, point := range []string{"before-rename", "after-rename", "before-create", "after-create", "after-unlink-1", "after-unlink-2"} {
		t.Run(point, func(t *testing.T) {
			r := newRotateRig(t)
			r.at = time.Now()
			r.keep = 1
			names := r.archives(3)
			content := r.live(5000)
			ino := r.tree()[auditRotateLive].ino
			_, _, state := rotateChild(t, r.dir, nil, "AUDIT_ROTATE_KILL="+point)
			if ws := state.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatalf("the child ended with %v, want SIGKILL", state)
			}
			find := func() (archive string) {
				for n, e := range r.tree() {
					if e.ino == ino {
						if e.content != content || e.mode != syscall.S_IFREG|0600 {
							t.Fatalf("%s changed", n)
						}
						return n
					}
				}
				t.Fatal("the file with the events is gone")
				return ""
			}
			at := find()
			_, err := os.Lstat(r.path(auditRotateLive))
			switch point {
			case "before-rename":
				if at != auditRotateLive {
					t.Fatalf("the events are in %s before the rename", at)
				}
			case "after-rename", "before-create":
				if !AuditArchiveNameValid(at) || !os.IsNotExist(err) {
					t.Fatalf("the events are in %s, the live file: %v", at, err)
				}
			default:
				if !AuditArchiveNameValid(at) || err != nil {
					t.Fatalf("the events are in %s, the live file: %v", at, err)
				}
			}
			for i, n := range names { // only the deletions already made are made
				_, err := os.Lstat(r.path(n))
				gone := point == "after-unlink-1" && i < 1 || point == "after-unlink-2" && i < 2
				if os.IsNotExist(err) != gone {
					t.Errorf("%s: %v", n, err)
				}
			}
			// a hook may write before the next round
			f, err := os.OpenFile(r.path(auditRotateLive), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprint(f, "after the kill\n")
			f.Close()
			r.at = time.Now().Add(2 * time.Second)
			if _, word, errno := r.round(); word != "ok" {
				t.Fatalf("the next round: status=%s errno=%s", word, errno)
			}
			late, live := "after the kill\n", "after the kill\n"
			if point == "before-rename" {
				content, live = content+late, "" // the late event went into the file that this round rotated
			}
			kept := find()
			if !AuditArchiveNameValid(kept) {
				t.Errorf("the events are in %s after the next round", kept)
			}
			r.has(auditRotateLive, kept)
			if got := r.tree()[auditRotateLive].content; got != live {
				t.Errorf("the live file after the next round is %q, want %q", got, live)
			}
		})
	}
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

// The whole command, started by root: the credentials the kernel holds for the working thread at every operation on the directory.
func TestAuditRotateDrop_EveryOperationIsMadeAsTheHookUserWithNoRightLeft(t *testing.T) {
	uid, gid := rotateHookIDs(t)
	_, dir, archives := hookTree(t, uid, gid)
	stdout, stderr, state := rotateChild(t, dir, func(c *exec.Cmd) {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{0, 1, 2}}}
	}, "AUDIT_ROTATE_CHILD_MAIN=1")
	if state.ExitCode() != 0 || !strings.HasSuffix(stdout, "openvpn-user: audit rotate status=ok errno=none\n") {
		t.Fatalf("exit %v, stdout %q, stderr %q", state, stdout, stderr)
	}
	four := func(id int) string { return strings.TrimSuffix(strings.Repeat(strconv.Itoa(id)+",", 4), ",") }
	want := fmt.Sprintf("Umask=0077 Uid=%s Gid=%s Groups= CapPrm=0000000000000000 CapEff=0000000000000000", four(uid), four(gid))
	ops := map[string]int{}
	for _, l := range strings.Split(stderr, "\n") {
		if rest, ok := strings.CutPrefix(l, "CRED "); ok {
			op, cred, _ := strings.Cut(rest, " ")
			ops[op]++
			if cred != want {
				t.Errorf("%s was made with %q, want %q", op, cred, want)
			}
		}
	}
	for _, op := range []string{"list", "stat", "rename", "create", "fstat", "unlink"} {
		if ops[op] == 0 {
			t.Errorf("no %s was seen: %v", op, ops)
		}
	}
	tree := rotateTree(t, dir)
	if live := tree[auditRotateLive]; live.uid != uint32(uid) || live.content != "" || live.mode != syscall.S_IFREG|0600 {
		t.Errorf("the new live file is %+v", live)
	}
	for _, n := range archives {
		if _, ok := tree[n]; ok {
			t.Errorf("%s was not deleted (keep 1)", n)
		}
	}
	t.Logf("operations seen: %v, each with %s", ops, want)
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
	_, dir, _ := hookTree(t, uid, gid)
	stdout, stderr, state := rotateChild(t, dir, func(cmd *exec.Cmd) {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: hook}
		cmd.Path, cmd.Dir = rotateCopyExe(t), "/"
	}, "AUDIT_ROTATE_CHILD_MAIN=1")
	if state.ExitCode() != 0 || !strings.Contains(stdout, "rotated size=5000") {
		t.Errorf("started as the hook user: exit %v, stdout %q, stderr %q", state, stdout, stderr)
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
