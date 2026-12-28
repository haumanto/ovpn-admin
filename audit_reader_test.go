package main

// Tests of the safe reader of the hooks' event file and its newest archive (SCOPE-V080 4.5, proof list P3, and the grammar of 4.3, P1).
// They go through the two APIs and through the witness's own instance; auditShippedPath is moved to a directory of the test.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	arOld = "ovpn-admin-audit.v1.20261226T051500Z"
	arNew = "ovpn-admin-audit.v1.20261227T051500Z"
	// a line of the file every unsafe name points at or is: no answer may ever hold it
	arSentinel = "203.0.113.66"
)

func arRow(event string, ts int64, user, ip string) string {
	return auditLine(event, ts, user, ip, "1", "-", "-", "-", "-") + "\n"
}

// arRow64 is a row of exactly 64 bytes.
func arRow64(t *testing.T, ts int64, user string) string {
	t.Helper()
	short := auditLine("auth_ok", ts, user, "192.0.2.9", "", "-", "-", "-", "-") + "\n"
	row := auditLine("auth_ok", ts, user, "192.0.2.9", strings.Repeat("7", 64-len(short)), "-", "-", "-", "-") + "\n"
	if len(row) != 64 {
		t.Fatalf("row of %d bytes", len(row))
	}
	return row
}

func arPut(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func arMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// arShipped makes an empty directory the shipped audit directory and points the handlers at it.
func arShipped(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setFlag(t, &auditShippedPath, filepath.Join(dir, "audit.tsv"))
	useAudit(t, filepath.Join(dir, "audit.tsv"))
	return dir
}

// arSteps sets the seam between the steps of one look at the directory.
func arSteps(t *testing.T, f func(step string)) {
	t.Helper()
	setFlag(t, &auditReaderStep, f)
}

type arHook struct{ lines *[]string }

func (h arHook) Levels() []log.Level { return []log.Level{log.WarnLevel, log.ErrorLevel} }
func (h arHook) Fire(e *log.Entry) error {
	if strings.HasPrefix(e.Message, "audit: ") {
		*h.lines = append(*h.lines, e.Message)
	}
	return nil
}

// arWarnings collects the warnings of the reader.
func arWarnings(t *testing.T) *[]string {
	t.Helper()
	lines := &[]string{}
	hooks := log.LevelHooks{}
	hooks.Add(arHook{lines})
	old := log.StandardLogger().ReplaceHooks(hooks)
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(old) })
	return lines
}

// arPrompt runs f and fails when it has no answer in 5 seconds: a FIFO without a peer must not hold a reader.
func arPrompt(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader is blocked")
	}
}

// arAPIs asks both APIs about one user: the address of the last login and the addresses of the events, newest first.
func arAPIs(t *testing.T, user string) (last, events string) {
	t.Helper()
	arPrompt(t, func() {
		rec := httptest.NewRecorder()
		(&OvpnAdmin{clients: []OpenvpnClient{{Identity: user}}}).userListHandler(rec, httptest.NewRequest(http.MethodGet, "/api/users/list", nil))
		var list []OpenvpnClient
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 {
			t.Errorf("users/list: %v %s", err, rec.Body.String())
			return
		}
		last = list[0].LastLoginIP
		if (list[0].LastLogin == "") != (last == "") {
			t.Errorf("LastLogin %q with LastLoginIP %q", list[0].LastLogin, last)
		}
		code, resp, body := getAudit(t, "?limit=500&username="+user)
		if code != http.StatusOK || !strings.Contains(body, `"events":[`) {
			t.Errorf("user/audit: %d %s", code, body)
		}
		var ips []string
		for _, e := range resp.Events {
			ips = append(ips, e.IP)
		}
		events = strings.Join(ips, " ")
	})
	return last, events
}

func arExpect(t *testing.T, user, last, events string) {
	t.Helper()
	if l, e := arAPIs(t, user); l != last || e != events {
		t.Errorf("%s: last login %q, events %q; want %q, %q", user, l, e, last, events)
	}
}

func arExpectWarnings(t *testing.T, got *[]string, n int) {
	t.Helper()
	if len(*got) != n {
		t.Errorf("%d warning(s) %q, want %d", len(*got), *got, n)
	}
	for _, l := range *got {
		if strings.Contains(l, arSentinel) || strings.Contains(l, "sentinel") {
			t.Errorf("a warning names the target: %s", l)
		}
	}
}

// arUnsafe makes one unsafe entry at path. Where it leads to a file, that file holds a good row of alice with the sentinel address.
var arUnsafe = []struct {
	name string
	make func(t *testing.T, path string)
}{
	{"a link out of the directory", func(t *testing.T, path string) {
		target := filepath.Join(t.TempDir(), "sentinel.tsv")
		arPut(t, target, arRow("connect", 900, "alice", arSentinel))
		arMust(t, os.Symlink(target, path))
	}},
	{"a link inside the directory", func(t *testing.T, path string) {
		arPut(t, filepath.Join(filepath.Dir(path), "sentinel.tsv"), arRow("connect", 900, "alice", arSentinel))
		arMust(t, os.Symlink("sentinel.tsv", path))
	}},
	{"a dangling link", func(t *testing.T, path string) { arMust(t, os.Symlink("nowhere", path)) }},
	{"a second hard link", func(t *testing.T, path string) {
		target := filepath.Join(filepath.Dir(path), "sentinel.tsv")
		arPut(t, target, arRow("connect", 900, "alice", arSentinel))
		arMust(t, os.Link(target, path))
	}},
	{"a FIFO without a peer", func(t *testing.T, path string) { arMust(t, syscall.Mkfifo(path, 0o600)) }},
	{"a directory", func(t *testing.T, path string) { arMust(t, os.Mkdir(path, 0o700)) }},
	{"a socket", func(t *testing.T, path string) {
		// a socket address is at most 108 bytes: bind it under a short name, then rename it
		short := filepath.Join(filepath.Dir(path), "s")
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: short, Net: "unix"})
		if err != nil {
			t.Skipf("no socket here: %v", err)
		}
		l.SetUnlinkOnClose(false)
		t.Cleanup(func() { l.Close() })
		arMust(t, os.Rename(short, path))
	}},
}

// ---------------------------------------------------------------------------------------------------------------
// the name (P1): the list both code bases run, word for word

func TestAuditArchiveNameVectors(t *testing.T) {
	accept := []string{
		"ovpn-admin-audit.v1.20261227T051500Z",
		"ovpn-admin-audit.v1.20240229T235959Z",
	}
	reject := []string{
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
	if len(accept) != 2 || len(reject) != 19 {
		t.Fatalf("%d accept and %d reject vectors, want 2 and 19", len(accept), len(reject))
	}
	for _, n := range accept {
		if len(n) != 36 || !isAuditArchiveName(n) {
			t.Errorf("%q (%d bytes) is refused", n, len(n))
		}
	}
	for _, n := range reject {
		if isAuditArchiveName(n) {
			t.Errorf("%q is accepted", n)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// missing and unsafe

func TestAuditReaderUnsafeLiveFileFailsClosed(t *testing.T) {
	for _, u := range arUnsafe {
		t.Run(u.name, func(t *testing.T) {
			dir := arShipped(t)
			warned := arWarnings(t)
			arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1"))
			u.make(t, filepath.Join(dir, "audit.tsv"))
			arExpect(t, "alice", "", "")
			arExpectWarnings(t, warned, 1)
		})
		t.Run(u.name+", custom path", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.tsv")
			useAudit(t, path)
			warned := arWarnings(t)
			u.make(t, path)
			arExpect(t, "alice", "", "")
			arExpectWarnings(t, warned, 1)
		})
	}
}

func TestAuditReaderUnsafeArchiveLeavesTheLiveFileAlone(t *testing.T) {
	for _, u := range arUnsafe {
		t.Run(u.name, func(t *testing.T) {
			dir := arShipped(t)
			warned := arWarnings(t)
			live := filepath.Join(dir, "audit.tsv")
			// a safe older archive: the reader never walks back to it
			arPut(t, filepath.Join(dir, arOld), arRow("connect", 50, "alice", "192.0.2.50"))
			u.make(t, filepath.Join(dir, arNew))
			arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
			arExpect(t, "alice", "192.0.2.2", "192.0.2.2")
			arExpectWarnings(t, warned, 1)

			arMust(t, os.Remove(live))
			arExpect(t, "alice", "", "")
		})
	}
}

func TestAuditReaderMissingFiles(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	live, archive := filepath.Join(dir, "audit.tsv"), filepath.Join(dir, arNew)

	arExpect(t, "alice", "", "")
	if _, _, body := getAudit(t, "?username=alice"); body != `{"username":"alice","events":[]}` {
		t.Errorf("both missing: %s", body)
	}
	arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2")
	arPut(t, archive, arRow("connect", 100, "alice", "192.0.2.1"))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")
	// between the rename of a rotation and the new live file
	arMust(t, os.Remove(live))
	arExpect(t, "alice", "192.0.2.1", "192.0.2.1")
	arExpectWarnings(t, warned, 0)
}

func TestAuditReaderParentDirectories(t *testing.T) {
	row := arRow("connect", 100, "alice", arSentinel)
	for _, c := range []struct {
		name  string
		make  func(t *testing.T, root string) string // the path of the event file
		warns int
	}{
		{"the directory is a link", func(t *testing.T, root string) string {
			arMust(t, os.Mkdir(filepath.Join(root, "real"), 0o700))
			arPut(t, filepath.Join(root, "real", "audit.tsv"), row)
			arMust(t, os.Symlink("real", filepath.Join(root, "audit")))
			return filepath.Join(root, "audit", "audit.tsv")
		}, 1},
		{"a directory above it is a link", func(t *testing.T, root string) string {
			arMust(t, os.MkdirAll(filepath.Join(root, "real", "audit"), 0o700))
			arPut(t, filepath.Join(root, "real", "audit", "audit.tsv"), row)
			arMust(t, os.Symlink("real", filepath.Join(root, "mnt")))
			return filepath.Join(root, "mnt", "audit", "audit.tsv")
		}, 1},
		{"the directory is a file", func(t *testing.T, root string) string {
			arPut(t, filepath.Join(root, "audit"), row)
			return filepath.Join(root, "audit", "audit.tsv")
		}, 1},
		{"the directory is a FIFO", func(t *testing.T, root string) string {
			arMust(t, syscall.Mkfifo(filepath.Join(root, "audit"), 0o600))
			return filepath.Join(root, "audit", "audit.tsv")
		}, 1},
		{"the path ends in a slash", func(t *testing.T, root string) string {
			arPut(t, filepath.Join(root, "audit.tsv"), row)
			return filepath.Join(root, "audit.tsv") + "/"
		}, 1},
		{"the directory is missing", func(t *testing.T, root string) string {
			return filepath.Join(root, "audit", "audit.tsv")
		}, 0},
	} {
		for _, shipped := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, shipped=%v", c.name, shipped), func(t *testing.T) {
				path := c.make(t, t.TempDir())
				if shipped {
					setFlag(t, &auditShippedPath, path)
				}
				useAudit(t, path)
				warned := arWarnings(t)
				arExpect(t, "alice", "", "")
				arExpectWarnings(t, warned, c.warns)
			})
		}
	}
}

func TestAuditReaderRelativeCustomPath(t *testing.T) {
	root := t.TempDir()
	arMust(t, os.MkdirAll(filepath.Join(root, "a", "b"), 0o700))
	arPut(t, filepath.Join(root, "a", "audit.tsv"), arRow("connect", 100, "alice", "192.0.2.1"))
	t.Chdir(filepath.Join(root, "a", "b"))
	for _, p := range []string{"../audit.tsv", "./../b/..//audit.tsv"} {
		useAudit(t, p)
		arExpect(t, "alice", "192.0.2.1", "192.0.2.1")
	}
}

// An unsafe name that appears between the type check and the open is refused by the check of the open descriptor.
func TestAuditReaderSwapBetweenTheCheckAndTheOpen(t *testing.T) {
	for _, u := range arUnsafe {
		for _, which := range []string{"audit.tsv", arNew} {
			t.Run(u.name+" at "+which, func(t *testing.T) {
				dir := arShipped(t)
				warned := arWarnings(t)
				arPut(t, filepath.Join(dir, "audit.tsv"), arRow("connect", 200, "alice", "192.0.2.2"))
				arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1"))
				swapped := false
				arSteps(t, func(step string) {
					if step == "checked "+which && !swapped {
						swapped = true
						arMust(t, os.Remove(filepath.Join(dir, which)))
						u.make(t, filepath.Join(dir, which))
					}
				})
				want := 0
				if which == arNew {
					want = 1 // the live row
				}
				arPrompt(t, func() {
					evs := defaultAuditLog.index().byUser["alice"]
					if len(evs) != want || want == 1 && evs[0].IP != "192.0.2.2" {
						t.Errorf("%+v, want %d event(s)", evs, want)
					}
				})
				if !swapped {
					t.Error("the seam was not reached")
				}
				arExpectWarnings(t, warned, 1)
			})
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// which archive, and where

func TestAuditReaderArchivesOnlyAtTheShippedPath(t *testing.T) {
	const shipped = "/mnt/audit/audit.tsv"
	if auditShippedPath != shipped {
		t.Errorf("auditShippedPath = %q, want %q", auditShippedPath, shipped)
	}
	for _, f := range []string{"docker-compose.yaml", "docker-compose-slave.yaml"} {
		b, err := os.ReadFile(f)
		arMust(t, err)
		if !strings.Contains(string(b), shipped) {
			t.Errorf("%s does not give the panel %s", f, shipped)
		}
	}

	dir := t.TempDir()
	live := filepath.Join(dir, "audit.tsv")
	arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
	arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1"))
	useAudit(t, live)
	arSteps(t, func(step string) {
		if step == "live" || strings.Contains(step, arNew) {
			t.Errorf("a custom path came to the step %q of the archive", step)
		}
	})
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2")
	arMust(t, os.Remove(live))
	arExpect(t, "alice", "", "")
}

func TestAuditReaderTakesTheNameThatSortsLast(t *testing.T) {
	dir := arShipped(t)
	arPut(t, filepath.Join(dir, "audit.tsv"), arRow("connect", 300, "alice", "192.0.2.3"))
	arPut(t, filepath.Join(dir, arNew), arRow("connect", 200, "alice", "192.0.2.2"))
	arPut(t, filepath.Join(dir, arOld), arRow("connect", 100, "alice", "192.0.2.1")) // the newer time, the older name
	for _, n := range []string{"zz", arNew + ".bak", "ovpn-admin-audit.v1.20261327T051500Z", "ovpn-admin-audit.v2.20261227T051500Z", "audit.tsv.1"} {
		arPut(t, filepath.Join(dir, n), arRow("connect", 400, "alice", arSentinel))
	}
	arExpect(t, "alice", "192.0.2.3", "192.0.2.3 192.0.2.2")
}

// F1: owner and mode are rules of the retention, not of the panel.
func TestAuditReaderReadsAnArchiveOfAnotherOwnerAndMode(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	arPut(t, filepath.Join(dir, arOld), arRow("connect", 50, "alice", "192.0.2.50"))
	p := filepath.Join(dir, arNew)
	arPut(t, p, arRow("connect", 100, "alice", "192.0.2.1"))
	arMust(t, os.Chmod(p, 0o644))
	if os.Geteuid() == 0 {
		arMust(t, os.Chown(p, 12345, 12345))
	}
	arExpect(t, "alice", "192.0.2.1", "192.0.2.1")
	arExpectWarnings(t, warned, 0)
}

// F3: 4096 entries, the live file among them, are a complete scan; one more and no archive is read, also after a restart.
func TestAuditReaderScanBound(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	arPut(t, filepath.Join(dir, "audit.tsv"), arRow("connect", 200, "alice", "192.0.2.2"))
	arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1"))
	for i := 2; i < 4096; i++ {
		arPut(t, filepath.Join(dir, fmt.Sprintf("foreign-%d", i)), "")
	}
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")
	arExpectWarnings(t, warned, 0)

	extra := filepath.Join(dir, "one-more")
	arPut(t, extra, "")
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2")
	arExpectWarnings(t, warned, 1)
	useAudit(t, filepath.Join(dir, "audit.tsv")) // a new process
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2")
	arExpectWarnings(t, warned, 2)

	arMust(t, os.Remove(filepath.Join(dir, "audit.tsv"))) // 4096 again, and no live file
	arExpect(t, "alice", "192.0.2.1", "192.0.2.1")
	arMust(t, os.Remove(extra))
	arPut(t, filepath.Join(dir, "audit.tsv"), arRow("connect", 200, "alice", "192.0.2.2"))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")
}

// A scan that fails half way gives no name, whatever it has seen.
func TestAuditReaderScanThatFails(t *testing.T) {
	d, err := os.Open(t.TempDir())
	arMust(t, err)
	d.Close()
	if name, err := newestAuditArchive(d); err == nil || name != "" {
		t.Errorf("%q, %v", name, err)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the budget and the two buffers

// The byte before the window tells whether the window starts on a line; it is not payload (v0.7.5 returned 2 MiB and one byte).
func TestAuditTailLookBehindByteIsNotPayload(t *testing.T) {
	row := arRow64(t, 2, "noise")
	data, _, err := readAuditTail(writeAudit(t, strings.Repeat(row, auditMaxReadBytes/64+3)))
	arMust(t, err)
	if len(data) != auditMaxReadBytes || string(data[:64]) != row {
		t.Errorf("payload of %d bytes that starts with %q, want %d", len(data), data[:1], auditMaxReadBytes)
	}
}

func TestAuditReaderCombinedBudget(t *testing.T) {
	const rows = auditMaxReadBytes / 64
	count := func(t *testing.T, user string) int {
		t.Helper()
		return len(defaultAuditLog.index().byUser[user])
	}
	for _, c := range []struct {
		name           string
		live, archive  int // rows of 64 bytes
		junk           int // bytes of a broken line at the start of the live file, with its line break
		wantL, wantArc int
	}{
		{"both fit", 10, 20, 0, 10, 20},
		{"live first, the archive gets the rest", 1000, rows + 500, 0, 1000, rows - 1000},
		{"the rest starts inside a line, which is dropped", 1000, rows + 500, 10, 1000, rows - 1000 - 1},
		{"the live file fills it", rows, 10, 0, rows, 0},
		{"the live file is larger", rows + 7, 10, 0, rows, 0},
		{"the live file is larger and its window starts inside a line", rows + 7, 10, 10, rows, 0},
		{"one byte is left", rows - 1, 10, 63, rows - 1, 0},
		{"no live file: the archive has the whole budget", 0, rows + 7, 0, 0, rows},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := arShipped(t)
			if c.live > 0 {
				junk := ""
				if c.junk > 0 {
					junk = strings.Repeat("x", c.junk-1) + "\n"
				}
				arPut(t, filepath.Join(dir, "audit.tsv"), junk+strings.Repeat(arRow64(t, 200, "live"), c.live))
			}
			arPut(t, filepath.Join(dir, arNew), strings.Repeat(arRow64(t, 100, "arch"), c.archive))
			if l, a := count(t, "live"), count(t, "arch"); l != c.wantL || a != c.wantArc {
				t.Errorf("%d live and %d archive rows, want %d and %d", l, a, c.wantL, c.wantArc)
			}
		})
	}
}

// The example of 4.5: 8194 bytes in view before a rotation, 4097 right after it, because one archive is read.
func TestAuditReaderShowsOneGenerationOnly(t *testing.T) {
	dir := arShipped(t)
	live := filepath.Join(dir, "audit.tsv")
	arPut(t, filepath.Join(dir, arOld), strings.Repeat(arRow64(t, 100, "older"), 64)+"\n")
	arPut(t, live, strings.Repeat(arRow64(t, 200, "newer"), 64)+"\n")
	idx := defaultAuditLog.index()
	if len(idx.byUser["older"]) != 64 || len(idx.byUser["newer"]) != 64 {
		t.Errorf("before: %d and %d", len(idx.byUser["older"]), len(idx.byUser["newer"]))
	}
	arMust(t, os.Rename(live, filepath.Join(dir, arNew)))
	arPut(t, live, "")
	idx = defaultAuditLog.index()
	if len(idx.byUser["older"]) != 0 || len(idx.byUser["newer"]) != 64 {
		t.Errorf("after: %d and %d", len(idx.byUser["older"]), len(idx.byUser["newer"]))
	}
}

func TestAuditReaderNeverJoinsTheTwoFiles(t *testing.T) {
	dir := arShipped(t)
	whole := arRow("connect", 150, "alice", arSentinel)
	cut := strings.Index(whole, "ice")
	// a row cut in two, one half at each side of the border: neither half is an event, and they are not put together
	arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1")+whole[:cut])
	arPut(t, filepath.Join(dir, "audit.tsv"), whole[cut:]+arRow("connect", 200, "alice", "192.0.2.2"))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")

	// a last row without its line break counts at the end of each file, as in v0.7.5, and takes nothing of the other file
	arPut(t, filepath.Join(dir, arNew), strings.TrimSuffix(arRow("connect", 100, "alice", "192.0.2.3"), "\n"))
	arPut(t, filepath.Join(dir, "audit.tsv"), strings.TrimSuffix(arRow("connect", 200, "alice", "192.0.2.4"), "\n"))
	arExpect(t, "alice", "192.0.2.4", "192.0.2.4 192.0.2.3")
}

func TestAuditReaderOrderAndLastLoginAcrossBothFiles(t *testing.T) {
	dir := arShipped(t)
	arPut(t, filepath.Join(dir, arNew),
		arRow("connect", 100, "alice", "192.0.2.1")+
			arRow("connect", 200, "tie", "192.0.2.11")+arRow("connect", 200, "tie", "192.0.2.12")+
			arRow("connect", 305, "late", "192.0.2.21"))
	arPut(t, filepath.Join(dir, "audit.tsv"),
		arRow("auth_ok", 300, "alice", "192.0.2.2")+
			arRow("connect", 200, "tie", "192.0.2.13")+arRow("connect", 200, "tie", "192.0.2.14")+
			arRow("connect", 301, "late", "192.0.2.22"))
	arExpect(t, "alice", "192.0.2.1", "192.0.2.2 192.0.2.1") // a connect of the archive wins over a newer auth_ok
	arExpect(t, "tie", "192.0.2.14", "192.0.2.14 192.0.2.13 192.0.2.12 192.0.2.11")
	arExpect(t, "late", "192.0.2.21", "192.0.2.21 192.0.2.22") // by time, whichever file holds it

	var old, cur strings.Builder
	for i := 0; i < 400; i++ {
		old.WriteString(arRow("connect", int64(1000+i), "busy", "192.0.2.1"))
		cur.WriteString(arRow("connect", int64(2000+i), "busy", "192.0.2.2"))
	}
	arPut(t, filepath.Join(dir, arNew), old.String())
	arPut(t, filepath.Join(dir, "audit.tsv"), cur.String())
	for q, want := range map[string]int{"": 50, "&limit=500": 500, "&limit=9999": 500, "&limit=401": 401} {
		_, resp, _ := getAudit(t, "?username=busy"+q)
		if len(resp.Events) != want || resp.Events[0].Time != auditTimeString(2399) {
			t.Errorf("limit %q: %d events, want %d", q, len(resp.Events), want)
		}
	}
	_, resp, _ := getAudit(t, "?username=busy&limit=401")
	if len(resp.Events) != 401 {
		t.Fatalf("%d events, want 401", len(resp.Events))
	}
	if resp.Events[399].Time != auditTimeString(2000) || resp.Events[400].Time != auditTimeString(1399) {
		t.Errorf("the border: %+v %+v", resp.Events[399], resp.Events[400])
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the cache

func TestAuditReaderCacheKey(t *testing.T) {
	stamp := time.Unix(1_800_000_000, 0)
	put := func(t *testing.T, path, content string) {
		t.Helper()
		arPut(t, path+".tmp", content)
		arMust(t, os.Chtimes(path+".tmp", stamp, stamp))
		arMust(t, os.Rename(path+".tmp", path))
	}
	type fix struct{ live, archive string }
	for _, c := range []struct {
		name   string
		change func(t *testing.T, dir string, f fix)
		want   string
		reads  int
	}{
		{"nothing changed", func(t *testing.T, dir string, f fix) {}, "192.0.2.2 192.0.2.1", 1},
		{"the live file is replaced, same size and time", func(t *testing.T, dir string, f fix) {
			put(t, f.live, arRow("connect", 200, "alice", "192.0.2.7"))
		}, "192.0.2.7 192.0.2.1", 2},
		{"the archive is replaced, same size and time", func(t *testing.T, dir string, f fix) {
			put(t, f.archive, arRow("connect", 100, "alice", "192.0.2.7"))
		}, "192.0.2.2 192.0.2.7", 2},
		{"the live file is gone", func(t *testing.T, dir string, f fix) { arMust(t, os.Remove(f.live)) }, "192.0.2.1", 2},
		{"the archive is gone", func(t *testing.T, dir string, f fix) { arMust(t, os.Remove(f.archive)) }, "192.0.2.2", 2},
		{"a newer archive", func(t *testing.T, dir string, f fix) {
			put(t, filepath.Join(dir, "ovpn-admin-audit.v1.20261228T000000Z"), arRow("connect", 150, "alice", "192.0.2.8"))
		}, "192.0.2.2 192.0.2.8", 2},
		{"the archive has a newer name", func(t *testing.T, dir string, f fix) {
			arMust(t, os.Rename(f.archive, filepath.Join(dir, "ovpn-admin-audit.v1.20261228T000000Z")))
		}, "192.0.2.2 192.0.2.1", 2},
		{"a late append to the archive", func(t *testing.T, dir string, f fix) {
			h, err := os.OpenFile(f.archive, os.O_APPEND|os.O_WRONLY, 0)
			arMust(t, err)
			_, err = h.WriteString(arRow("disconnect", 110, "alice", "192.0.2.9"))
			arMust(t, err)
			arMust(t, h.Close())
			arMust(t, os.Chtimes(f.archive, stamp, stamp))
		}, "192.0.2.2 192.0.2.9 192.0.2.1", 2},
		{"another time of the archive", func(t *testing.T, dir string, f fix) {
			arMust(t, os.Chtimes(f.archive, stamp, stamp.Add(time.Nanosecond)))
		}, "192.0.2.2 192.0.2.1", 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := arShipped(t)
			clock := stamp
			defaultAuditLog.now = func() time.Time { return clock }
			f := fix{filepath.Join(dir, "audit.tsv"), filepath.Join(dir, arNew)}
			put(t, f.live, arRow("connect", 200, "alice", "192.0.2.2"))
			put(t, f.archive, arRow("connect", 100, "alice", "192.0.2.1"))
			if _, e := arAPIs(t, "alice"); e != "192.0.2.2 192.0.2.1" || defaultAuditLog.reads != 1 {
				t.Fatalf("first: %q, %d reads", e, defaultAuditLog.reads)
			}
			c.change(t, dir, f)
			clock = clock.Add(4 * time.Second)
			if _, e := arAPIs(t, "alice"); e != c.want || defaultAuditLog.reads != c.reads {
				t.Errorf("%q with %d reads, want %q with %d", e, defaultAuditLog.reads, c.want, c.reads)
			}
			clock = clock.Add(5 * time.Second)
			if _, e := arAPIs(t, "alice"); e != c.want || defaultAuditLog.reads != c.reads+1 {
				t.Errorf("after the TTL: %q with %d reads", e, defaultAuditLog.reads)
			}
		})
	}
}

// A failed check is never answered from the cache, and the files that come back are read again.
func TestAuditReaderCacheDoesNotBypassAFailedCheck(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	live, aside := filepath.Join(dir, "audit.tsv"), filepath.Join(dir, "aside")
	arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
	arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1"))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")

	arMust(t, os.Rename(live, aside))
	arMust(t, os.Symlink("aside", live))
	arExpect(t, "alice", "", "")
	arExpectWarnings(t, warned, 1) // two requests, one warning
	arMust(t, os.Remove(live))
	arMust(t, os.Rename(aside, live))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")

	arMust(t, os.Rename(filepath.Join(dir, arNew), aside))
	arMust(t, os.Symlink("aside", filepath.Join(dir, arNew)))
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2")
	arExpectWarnings(t, warned, 2)
}

// The warning is given when the state changes and again after an hour, not at every request.
func TestAuditReaderWarnsOnChangeAndHourly(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	clock := time.Unix(1_800_000_000, 0)
	defaultAuditLog.now = func() time.Time { return clock }
	arMust(t, os.Mkdir(filepath.Join(dir, "audit.tsv"), 0o700))
	for i := 0; i < 5; i++ {
		arExpect(t, "alice", "", "")
		clock = clock.Add(10 * time.Minute)
	}
	arExpectWarnings(t, warned, 1)
	clock = clock.Add(10 * time.Minute)
	arExpect(t, "alice", "", "")
	arExpectWarnings(t, warned, 2)
}

// ---------------------------------------------------------------------------------------------------------------
// a rotation while the reader looks

func TestAuditReaderRotationBetweenTheTwoOpens(t *testing.T) {
	for _, newLive := range []bool{false, true} {
		t.Run(fmt.Sprintf("the new live file is there=%v", newLive), func(t *testing.T) {
			dir := arShipped(t)
			warned := arWarnings(t)
			live := filepath.Join(dir, "audit.tsv")
			arPut(t, filepath.Join(dir, arOld), arRow("connect", 50, "alice", "192.0.2.50"))
			arPut(t, live, arRow("connect", 100, "alice", "192.0.2.1"))
			looks := 0
			arSteps(t, func(step string) {
				if step != "live" {
					return
				}
				if looks++; looks == 1 {
					arMust(t, os.Rename(live, filepath.Join(dir, arNew)))
					if newLive {
						arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
					}
				}
			})
			if newLive {
				arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")
			} else {
				arExpect(t, "alice", "192.0.2.1", "192.0.2.1")
			}
			if looks != 3 { // two for the first request, one for the second
				t.Errorf("%d looks, want 3", looks)
			}
			arExpectWarnings(t, warned, 0)
		})
	}
}

// The live name moves after the archive was opened: the pair is taken again.
func TestAuditReaderLiveNameChangesAfterTheArchiveWasOpened(t *testing.T) {
	dir := arShipped(t)
	live := filepath.Join(dir, "audit.tsv")
	arPut(t, filepath.Join(dir, arOld), arRow("connect", 50, "alice", "192.0.2.50"))
	arPut(t, live, arRow("connect", 100, "alice", "192.0.2.1"))
	done := false
	arSteps(t, func(step string) {
		if step == "archive" && !done {
			done = true
			arMust(t, os.Rename(live, filepath.Join(dir, arNew)))
			arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
		}
	})
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.1")
}

// One inode is never counted twice, also when every look finds the live file under the archive's name.
func TestAuditReaderOneInodeIsCountedOnce(t *testing.T) {
	dir := arShipped(t)
	live, archive := filepath.Join(dir, "audit.tsv"), filepath.Join(dir, arNew)
	arPut(t, live, arRow("connect", 100, "alice", "192.0.2.1"))
	looks := 0
	arSteps(t, func(step string) {
		switch step {
		case "live":
			looks++
			arMust(t, os.Rename(live, archive))
		case "archive":
			arMust(t, os.Rename(archive, live))
		}
	})
	idx := defaultAuditLog.index()
	if n := len(idx.byUser["alice"]); n != 1 || looks != 3 {
		t.Errorf("%d events after %d looks, want 1 after 3", n, looks)
	}

	// what a hook writes into it between the two opens is in the answer
	rows := 1
	arSteps(t, func(step string) {
		switch step {
		case "live":
			arMust(t, os.Rename(live, archive))
			f, err := os.OpenFile(archive, os.O_APPEND|os.O_WRONLY, 0)
			arMust(t, err)
			_, err = f.WriteString(arRow("connect", int64(200+rows), "alice", "192.0.2.1"))
			arMust(t, err)
			f.Close()
			rows++
		case "archive":
			arMust(t, os.Rename(archive, live))
		}
	})
	if n := len(defaultAuditLog.index().byUser["alice"]); n != rows {
		t.Errorf("%d events of the %d in the file", n, rows)
	}
}

// The live name turns unsafe after both files were opened: nothing is shown.
func TestAuditReaderLiveNameTurnsUnsafeDuringTheLook(t *testing.T) {
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprintf("a live file before=%v", before), func(t *testing.T) {
			dir := arShipped(t)
			warned := arWarnings(t)
			live := filepath.Join(dir, "audit.tsv")
			if before {
				arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
			}
			arPut(t, filepath.Join(dir, arNew), arRow("connect", 100, "alice", "192.0.2.1"))
			arSteps(t, func(step string) {
				if step == "archive" {
					arMust(t, os.RemoveAll(live))
					arMust(t, os.Symlink(arNew, live))
				}
			})
			arExpect(t, "alice", "", "")
			arExpectWarnings(t, warned, 1)
		})
	}
}

// A real rotation beside the reader: no event is ever in the index twice, and no look fails.
func TestAuditReaderBesideRunningRotations(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	live := filepath.Join(dir, "audit.tsv")
	arPut(t, live, arRow("connect", 1, "alice", "192.0.2.1"))
	const rotations = 400
	done := make(chan error, 1)
	go func() {
		stamp := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
		var err error
		for i := int64(1); i <= rotations && err == nil; i++ {
			archive := "ovpn-admin-audit.v1." + stamp.Add(time.Duration(i)*time.Second).Format("20060102T150405Z")
			if err = os.Rename(live, filepath.Join(dir, archive)); err != nil {
				break
			}
			var f *os.File
			if f, err = os.OpenFile(live, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
				break
			}
			_, err = f.WriteString(arRow("connect", i+1, "alice", "192.0.2.1"))
			f.Close()
		}
		done <- err
	}()
	looks := 0
	for running := true; running; looks++ {
		select {
		case err := <-done:
			arMust(t, err)
			running = false
		default:
		}
		evs := defaultAuditLog.index().byUser["alice"]
		for i := 1; i < len(evs); i++ {
			if evs[i].Time == evs[i-1].Time {
				t.Fatalf("look %d: one event twice: %+v", looks, evs)
			}
		}
		if len(evs) == 0 || len(evs) > 2 {
			t.Fatalf("look %d: %d events, want 1 or 2", looks, len(evs))
		}
	}
	t.Logf("%d looks beside %d rotations, warnings: %q", looks, rotations, *warned)
	if evs := defaultAuditLog.index().byUser["alice"]; len(evs) != 2 || evs[1].Time != rotations+1 {
		t.Errorf("at the end: %+v", evs)
	}
}

// Every way out of a look closes what it opened.
func TestAuditReaderLeavesNoDescriptorOpen(t *testing.T) {
	open := func() int {
		names, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skipf("no /proc here: %v", err)
		}
		return len(names)
	}
	dir := arShipped(t)
	live, archive := filepath.Join(dir, "audit.tsv"), filepath.Join(dir, arNew)
	arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
	arPut(t, archive, arRow("connect", 100, "alice", "192.0.2.1"))
	look := func() {
		for i := 0; i < 20; i++ {
			defaultAuditLog.index()
		}
	}
	look()
	before := open()
	look() // hits
	arSteps(t, func(step string) {
		if step == "archive" { // churn at every look
			arMust(t, os.Rename(live, live+".x"))
			arPut(t, live, arRow("connect", 200, "alice", "192.0.2.2"))
		}
	})
	look()
	arSteps(t, func(step string) {
		if step == "archive" { // unsafe at the last check
			arMust(t, os.Remove(live))
			arMust(t, os.Mkdir(live, 0o700))
		}
	})
	look()
	arSteps(t, func(string) {})
	look() // an unsafe live file
	arMust(t, os.Remove(live))
	look() // the archive alone
	arMust(t, os.Remove(archive))
	arMust(t, os.Symlink("x", archive))
	look()
	if after := open(); after > before {
		t.Errorf("%d descriptors open, %d before", after, before)
	}
}

func TestAuditReaderArchiveGoneBetweenTheScanAndTheOpen(t *testing.T) {
	dir := arShipped(t)
	warned := arWarnings(t)
	archive := filepath.Join(dir, arNew)
	arPut(t, filepath.Join(dir, "audit.tsv"), arRow("connect", 200, "alice", "192.0.2.2"))
	arPut(t, filepath.Join(dir, arOld), arRow("connect", 50, "alice", "192.0.2.50"))
	arPut(t, archive, arRow("connect", 100, "alice", "192.0.2.1"))
	looks, always := 0, false
	arSteps(t, func(step string) {
		switch step {
		case "live":
			looks++
			if always {
				arPut(t, archive, arRow("connect", 100, "alice", "192.0.2.1"))
			}
		case "selected":
			if looks == 1 || always {
				arMust(t, os.Remove(archive))
			}
		}
	})
	defaultAuditLog.index()
	arExpect(t, "alice", "192.0.2.2", "192.0.2.2 192.0.2.50") // a new, complete look, not a walk back
	arExpectWarnings(t, warned, 0)
	looks, always = 0, true
	if n := len(defaultAuditLog.index().byUser["alice"]); n != 1 || looks != 3 {
		t.Errorf("%d events after %d looks, want the live one after 3", n, looks)
	}
	arExpectWarnings(t, warned, 1)
}

// ---------------------------------------------------------------------------------------------------------------
// the witness: its own instance of the same reader

func TestAuditReaderWitnessReadsBothFilesAndNotesEachLoginOnce(t *testing.T) {
	wf := newWFix(t)
	dir := arShipped(t)
	wf.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	wf.w.authOKEvents = newRehashWitness().authOKEvents // the wiring of the panel process
	live := filepath.Join(dir, "audit.tsv")
	arPut(t, filepath.Join(dir, arNew),
		arRow("auth_ok", wf.t0-1, "alice", "192.0.2.1")+ // before the start: not judged
			arRow("auth_ok", wf.t0+1, "alice", "192.0.2.1"))
	arPut(t, live, arRow("auth_ok", wf.t0+2, "bob", "192.0.2.2")+arRow("connect", wf.t0+2, "bob", "192.0.2.2"))
	seen := func(want int) {
		t.Helper()
		wf.round()
		if len(wf.w.seen) != want {
			t.Errorf("%d events noted, want %d: %v", len(wf.w.seen), want, wf.w.seen)
		}
	}
	wf.at(10 * time.Second)
	seen(2)
	seen(2)
	// a rotation: bob's login is read again, from the archive this time
	arMust(t, os.Rename(live, filepath.Join(dir, "ovpn-admin-audit.v1.20261228T000000Z")))
	arPut(t, live, arRow("auth_ok", wf.t0+3, "bob", "192.0.2.2"))
	seen(3)
}

func TestAuditReaderWitnessIsNotHeldByAnUnsafeFile(t *testing.T) {
	for _, u := range arUnsafe {
		t.Run(u.name, func(t *testing.T) {
			dir := arShipped(t)
			arPut(t, filepath.Join(dir, arNew), arRow("auth_ok", 100, "alice", "192.0.2.1"))
			u.make(t, filepath.Join(dir, "audit.tsv"))
			arPrompt(t, func() {
				if evs := newRehashWitness().authOKEvents(); len(evs) != 0 {
					t.Errorf("events of an unsafe file: %v", evs)
				}
			})
		})
	}
}
