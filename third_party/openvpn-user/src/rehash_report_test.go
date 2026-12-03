package src

// Tests T55 to T60, T82 (the applier half), T85 (the hook half) and T101 of the rehash-severity design (section 6, 7.7, 7.9
// and D28): the hook-side failure report and the applier's split branch. The names carry the T-number of the spec's table.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type reportRig struct {
	*spoolRig
	reportDir string
}

// newReportRig is the spool rig plus a report directory next to the spool directory. The login user cannot write the
// database (read-only handle) and has the report directory set, like the hook with --rehash-report-dir.
func newReportRig(t *testing.T) *reportRig {
	t.Helper()
	r := &reportRig{spoolRig: newSpoolRig(t)}
	r.reportDir = filepath.Join(filepath.Dir(r.dir), "rehash-failed")
	if err := os.Mkdir(r.reportDir, 0700); err != nil {
		t.Fatal(err)
	}
	r.login.ReportDir = r.reportDir
	return r
}

func (r *reportRig) files(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(r.reportDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// breakSpool makes staging fail: the spool path does not exist.
func (r *reportRig) breakSpool() {
	r.login.SpoolDir = filepath.Join(r.dir, "does", "not", "exist")
}

// readReport reads and decodes the report of a user strictly, like the panel will.
func readReport(t *testing.T, dir, user string) (rehashReport, []byte, os.FileInfo) {
	t.Helper()
	path := filepath.Join(dir, spoolFileName(user))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no report for %q: %v", user, err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep rehashReport
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("report of %q is not valid: %v: %q", user, err, raw)
	}
	return rep, raw, fi
}

// The two existing warning lines, as e26a71b prints them (the spool error carries a random temporary name).
var (
	bothWritesWarnRe = regexp.MustCompile(`^openvpn-user: warning: the password hash of "alice" was not re-made at cost 12: attempt to write a readonly database; it could not be spooled either: open .*/does/not/exist/\.tmp-[0-9]+: no such file or directory\n$`)
	noHashWarnLine   = "openvpn-user: warning: the password hash of \"alice\" was not re-made at cost 12: the hash step is made to fail\n"
)

// T55: written when both writes failed.
func TestT55_ReportWrittenWhenBothWritesFailed(t *testing.T) {
	r := newReportRig(t)
	r.breakSpool()
	const pw = "t55-plaintext-must-not-be-written"
	before := insertHash(t, r.rw, "alice", pw, 4, false)
	start := time.Now().Unix()

	ok, err := r.login.AuthUser("alice", pw, "")
	if !ok || err != nil {
		t.Fatalf("the login must succeed: %v, %v", ok, err)
	}
	if got := r.files(t); len(got) != 1 || got[0] != spoolFileName("alice") {
		t.Fatalf("report directory holds %v, want exactly %s and no temporary file", got, spoolFileName("alice"))
	}
	rep, raw, fi := readReport(t, r.reportDir, "alice")
	if fi.Mode().Perm() != 0600 {
		t.Errorf("report mode %v, want 0600", fi.Mode().Perm())
	}
	if rep.Version != 1 || rep.User != "alice" || rep.OldSHA256 != sha256Hex(before) {
		t.Errorf("report = %+v, want version 1, user alice, old_sha256 %s", rep, sha256Hex(before))
	}
	if rep.Time < start-1 || rep.Time > time.Now().Unix()+1 {
		t.Errorf("report time %d is not now (%d)", rep.Time, start)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(rep.OldSHA256) {
		t.Errorf("old_sha256 %q is not 64 lowercase hex characters", rep.OldSHA256)
	}
	after := storedHash(t, r.rw, "alice")
	if after != before {
		t.Fatalf("the read-only login changed the stored hash")
	}
	for _, secret := range []string{before, pw, "$2a$12$", "$2a$04$"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
	// both existing stderr lines are unchanged, and nothing more is printed
	if !bothWritesWarnRe.MatchString(r.log.String()) {
		t.Errorf("stderr = %q, want the one warning line of e26a71b", r.log.String())
	}
}

// T56: written when the hash cannot be made, and when RowsAffected fails after an update that returned no error.
func TestT56_ReportWrittenWhenTheHashCannotBeMadeOrTheRowCountCannotBeRead(t *testing.T) {
	t.Run("the hash step fails", func(t *testing.T) {
		r := newReportRig(t)
		before := insertHash(t, r.rw, "alice", "pw-56a", 4, false)
		old := generateHash
		generateHash = func([]byte, int) ([]byte, error) { return nil, errors.New("the hash step is made to fail") }
		t.Cleanup(func() { generateHash = old })

		ok, err := r.login.AuthUser("alice", "pw-56a", "")
		if !ok || err != nil {
			t.Fatalf("the login must succeed: %v, %v", ok, err)
		}
		rep, _, _ := readReport(t, r.reportDir, "alice")
		if rep.User != "alice" || rep.Version != 1 || rep.OldSHA256 != sha256Hex(before) || rep.Time == 0 {
			t.Errorf("report = %+v", rep)
		}
		if r.log.String() != noHashWarnLine {
			t.Errorf("stderr = %q, want %q", r.log.String(), noHashWarnLine)
		}
		if n := len(r.entries(t)); n != 0 {
			t.Errorf("%d spool entries after a hash that could not be made", n)
		}
	})
	t.Run("RowsAffected fails after an update without error", func(t *testing.T) {
		r := newReportRig(t)
		rw := &OpenvpnUser{Database: r.rw.Database, SpoolDir: r.dir, ReportDir: r.reportDir} // a login that may write
		before := insertHash(t, r.rw, "alice", "pw-56b", 4, false)
		// an older report, for another hash, is already there
		older := []byte(`{"version":1,"user":"alice","old_sha256":"` + strings.Repeat("a", 64) + `","time":1}`)
		if err := os.WriteFile(filepath.Join(r.reportDir, spoolFileName("alice")), older, 0600); err != nil {
			t.Fatal(err)
		}
		old := rowsAffected
		rowsAffected = func(sql.Result) (int64, error) { return 0, errors.New("the row count is made to fail") }
		t.Cleanup(func() { rowsAffected = old })

		ok, err := rw.AuthUser("alice", "pw-56b", "")
		if !ok || err != nil {
			t.Fatalf("the login must succeed: %v, %v", ok, err)
		}
		if got := r.files(t); len(got) != 1 {
			t.Fatalf("report directory holds %v: the older report must not be removed and no other file made", got)
		}
		rep, _, _ := readReport(t, r.reportDir, "alice")
		if rep.OldSHA256 != sha256Hex(before) {
			t.Errorf("the report holds %q, want the fingerprint of the hash the login saw", rep.OldSHA256)
		}
		if strings.Contains(r.log.String(), "rehash cost") {
			t.Errorf("an error from RowsAffected was treated as a changed row: %q", r.log.String())
		}
		// the update did land: the stored hash is not the one the report names, so the report is not live for the panel
		if storedHash(t, r.rw, "alice") == before {
			t.Errorf("the update did not land, the test does not show the case it names")
		}
	})
}

// T57: no flag, no change.
func TestT57_NoReportDirectoryNoChange(t *testing.T) {
	// the same login with and without the directory: stderr is identical, and without it no file is made anywhere
	run := func(withDir bool) (string, []string) {
		r := newReportRig(t)
		r.breakSpool()
		if !withDir {
			r.login.ReportDir = ""
		}
		insertHash(t, r.rw, "alice", "pw-57", 4, false)
		ok, err := r.login.AuthUser("alice", "pw-57", "")
		if !ok || err != nil {
			t.Fatalf("withDir=%v: %v, %v", withDir, ok, err)
		}
		return r.log.String(), r.files(t)
	}
	with, filesWith := run(true)
	without, filesWithout := run(false)
	if len(filesWith) != 1 {
		t.Fatalf("with a report directory the report is missing: %v", filesWith)
	}
	if len(filesWithout) != 0 {
		t.Errorf("without a report directory a file was made: %v", filesWithout)
	}
	// the path and the random temporary name differ between the two rigs; the rest of the line must be the same
	norm := func(s string) string { return regexp.MustCompile(`open \S+: `).ReplaceAllString(s, "open X: ") }
	if !bothWritesWarnRe.MatchString(without) || norm(without) != norm(with) {
		t.Errorf("stderr differs: with %q, without %q", with, without)
	}
	// and nothing is cleared without the flag
	r := newReportRig(t)
	insertHash(t, r.rw, "bob", "pw-57b", 12, false)
	path := filepath.Join(r.reportDir, spoolFileName("bob"))
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	r.login.ReportDir = ""
	if ok, _ := r.login.AuthUser("bob", "pw-57b", ""); !ok {
		t.Fatal("login")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("a login without --rehash-report-dir removed a report: %v", err)
	}
}

// T58: cleared on a later success; a wrong password removes nothing.
func TestT58_ReportClearedOnALaterSuccess(t *testing.T) {
	plant := func(t *testing.T, r *reportRig, user string) string {
		t.Helper()
		p := filepath.Join(r.reportDir, spoolFileName(user))
		if err := os.WriteFile(p, []byte(`{"version":1,"user":"`+user+`","old_sha256":"`+strings.Repeat("b", 64)+`","time":1}`), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gone := func(t *testing.T, p, what string) {
		t.Helper()
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s: the report is still there (%v)", what, err)
		}
	}
	t.Run("a login that stages an entry", func(t *testing.T) {
		r := newReportRig(t)
		insertHash(t, r.rw, "alice", "pw", 4, false)
		p := plant(t, r, "alice")
		if ok, _ := r.login.AuthUser("alice", "pw", ""); !ok {
			t.Fatal("login")
		}
		if n := len(r.entries(t)); n != 1 {
			t.Fatalf("%d entries, want 1", n)
		}
		gone(t, p, "staged")
	})
	t.Run("a login that finds an entry already waiting", func(t *testing.T) {
		r := newReportRig(t)
		insertHash(t, r.rw, "alice", "pw", 4, false)
		if ok, _ := r.login.AuthUser("alice", "pw", ""); !ok {
			t.Fatal("login 1")
		}
		p := plant(t, r, "alice")
		if ok, _ := r.login.AuthUser("alice", "pw", ""); !ok {
			t.Fatal("login 2")
		}
		gone(t, p, "already waiting")
	})
	t.Run("a login whose direct update works", func(t *testing.T) {
		r := newReportRig(t)
		insertHash(t, r.rw, "alice", "pw", 4, false)
		rw := &OpenvpnUser{Database: r.rw.Database, SpoolDir: r.dir, ReportDir: r.reportDir}
		p := plant(t, r, "alice")
		if ok, _ := rw.AuthUser("alice", "pw", ""); !ok {
			t.Fatal("login")
		}
		if !cost12Prefix.MatchString(storedHash(t, r.rw, "alice")) {
			t.Fatal("the update did not land")
		}
		gone(t, p, "stored")
	})
	t.Run("a login with a stored hash at cost 12", func(t *testing.T) {
		r := newReportRig(t)
		insertHash(t, r.rw, "alice", "pw", 12, false)
		p := plant(t, r, "alice")
		if ok, _ := r.login.AuthUser("alice", "pw", ""); !ok {
			t.Fatal("login")
		}
		gone(t, p, "cost 12")
	})
	t.Run("a login with a wrong password removes nothing", func(t *testing.T) {
		r := newReportRig(t)
		insertHash(t, r.rw, "alice", "pw", 4, false)
		insertHash(t, r.rw, "bob", "pw", 12, false)
		pa, pb := plant(t, r, "alice"), plant(t, r, "bob")
		for _, u := range []string{"alice", "bob"} {
			if ok, _ := r.login.AuthUser(u, "wrong", ""); ok {
				t.Fatalf("%s: a wrong password logged in", u)
			}
		}
		for _, p := range []string{pa, pb} {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("a wrong password removed %s: %v", p, err)
			}
		}
	})
}

// T59: the report cannot fail a login.
func TestT59_TheReportCannotFailALogin(t *testing.T) {
	plain := filepath.Join(t.TempDir(), "plain-file")
	if err := os.WriteFile(plain, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing":      filepath.Join(t.TempDir(), "no", "such", "dir"),
		"a plain file": plain,
		// the proc filesystem refuses every file creation, for root too
		"not writable": "/proc/self",
	}
	for name, dir := range cases {
		t.Run(name, func(t *testing.T) {
			r := newReportRig(t)
			r.breakSpool()
			r.login.ReportDir = dir
			insertHash(t, r.rw, "alice", "pw-59", 4, false)
			ok, err := r.login.AuthUser("alice", "pw-59", "")
			if !ok || err != nil {
				t.Fatalf("the login must succeed: %v, %v", ok, err)
			}
			lines := strings.Split(strings.TrimSuffix(r.log.String(), "\n"), "\n")
			if len(lines) != 2 {
				t.Fatalf("stderr has %d lines, want the warning and one more: %q", len(lines), r.log.String())
			}
			if !bothWritesWarnRe.MatchString(lines[0] + "\n") {
				t.Errorf("the first line is not the unchanged warning: %q", lines[0])
			}
			if !strings.Contains(lines[1], `"alice"`) || !strings.Contains(lines[1], "could not be reported") {
				t.Errorf("the second line names no user or does not say the failure could not be reported: %q", lines[1])
			}
			if strings.Contains(r.log.String(), "$2") || strings.Contains(r.log.String(), "pw-59") {
				t.Errorf("a secret reached stderr: %q", r.log.String())
			}
		})
	}
}

// T60: the empty-file fallback.
func TestT60_FallbackEmptyFileWhenTheDataWriteFails(t *testing.T) {
	failReportData := func(t *testing.T, dir string) {
		t.Helper()
		old := writeTempData
		writeTempData = func(f *os.File, data []byte) (int, error) {
			if filepath.Dir(f.Name()) == dir {
				return 0, errors.New("the data write is made to fail")
			}
			return old(f, data)
		}
		t.Cleanup(func() { writeTempData = old })
	}
	t.Run("an empty file with the final name", func(t *testing.T) {
		r := newReportRig(t)
		r.breakSpool()
		failReportData(t, r.reportDir)
		insertHash(t, r.rw, "alice", "pw-60", 4, false)
		if ok, err := r.login.AuthUser("alice", "pw-60", ""); !ok || err != nil {
			t.Fatalf("the login must succeed: %v, %v", ok, err)
		}
		if got := r.files(t); len(got) != 1 || got[0] != spoolFileName("alice") {
			t.Fatalf("report directory holds %v, want the one empty file and no temporary file", got)
		}
		fi, _ := os.Lstat(filepath.Join(r.reportDir, spoolFileName("alice")))
		if !fi.Mode().IsRegular() || fi.Size() != 0 || fi.Mode().Perm() != 0600 {
			t.Errorf("fallback file: mode %v, size %d; want an empty regular file of mode 0600", fi.Mode(), fi.Size())
		}
		if !bothWritesWarnRe.MatchString(r.log.String()) {
			t.Errorf("a fallback that worked printed more than the unchanged warning: %q", r.log.String())
		}
	})
	t.Run("an older valid report does not survive", func(t *testing.T) {
		r := newReportRig(t)
		r.breakSpool()
		failReportData(t, r.reportDir)
		insertHash(t, r.rw, "alice", "pw-60", 4, false)
		p := filepath.Join(r.reportDir, spoolFileName("alice"))
		older := `{"version":1,"user":"alice","old_sha256":"` + strings.Repeat("c", 64) + `","time":1}`
		if err := os.WriteFile(p, []byte(older), 0644); err != nil {
			t.Fatal(err)
		}
		if ok, _ := r.login.AuthUser("alice", "pw-60", ""); !ok {
			t.Fatal("login")
		}
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) != 0 {
			t.Fatalf("the older report survived the fallback: %q, %v", raw, err)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
			t.Errorf("mode %v after the fallback, want 0600", fi.Mode().Perm())
		}
	})
	t.Run("no symlink is followed", func(t *testing.T) {
		r := newReportRig(t)
		r.breakSpool()
		failReportData(t, r.reportDir)
		insertHash(t, r.rw, "alice", "pw-60", 4, false)
		target := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(target, []byte("keep me"), 0600); err != nil {
			t.Fatal(err)
		}
		// the data write fails, the temporary file is removed, and the final name is a symlink to a file that must survive
		if err := os.Symlink(target, filepath.Join(r.reportDir, spoolFileName("alice"))); err != nil {
			t.Fatal(err)
		}
		if ok, _ := r.login.AuthUser("alice", "pw-60", ""); !ok {
			t.Fatal("login")
		}
		if raw, _ := os.ReadFile(target); string(raw) != "keep me" {
			t.Errorf("the fallback wrote through a symlink: %q", raw)
		}
		if !strings.Contains(r.log.String(), "could not be reported") {
			t.Errorf("a failed fallback must say so: %q", r.log.String())
		}
	})
}

// T82 (the applier half): a probe file is never an entry.
func TestT82_ApplierIgnoresAProbeFile(t *testing.T) {
	r := newSpoolRig(t)
	p := filepath.Join(r.dir, probeFileName)
	if err := os.WriteFile(p, []byte("probe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	insertHash(t, r.rw, "alice", "pw", 4, false)
	before := storedHash(t, r.rw, "alice")
	res, err := r.rw.ApplySpool()
	if err != nil || len(res) != 0 {
		t.Fatalf("ApplySpool = %+v, %v; want nothing", res, err)
	}
	var out strings.Builder
	PrintSpoolResults(&out, res)
	if out.String() != "" {
		t.Errorf("printed %q, want nothing", out.String())
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("a fresh probe file was removed by the applier: %v", err)
	}
	if storedHash(t, r.rw, "alice") != before {
		t.Errorf("the applier stored something")
	}
}

// T85 (the hook half): both warning lines start with the words the panel matches in OpenVPN's log (section 7.9).
func TestT85_BothWarningLinesStartWithTheWordsThePanelMatches(t *testing.T) {
	start := regexp.MustCompile(`^openvpn-user: warning: the password hash of ("(?:[^"\\]|\\.)*") was not re-made at cost `)
	t.Run("both writes failed", func(t *testing.T) {
		r := newReportRig(t)
		r.breakSpool()
		insertHash(t, r.rw, "alice", "pw", 4, false)
		if ok, _ := r.login.AuthUser("alice", "pw", ""); !ok {
			t.Fatal("login")
		}
		if m := start.FindStringSubmatch(r.log.String()); m == nil || m[1] != `"alice"` {
			t.Errorf("line %q does not start as the panel reads it", r.log.String())
		}
	})
	t.Run("the hash could not be made", func(t *testing.T) {
		r := newReportRig(t)
		insertHash(t, r.rw, "al\"ice", "pw", 4, false)
		old := generateHash
		generateHash = func([]byte, int) ([]byte, error) { return nil, errors.New("no") }
		t.Cleanup(func() { generateHash = old })
		if ok, _ := r.login.AuthUser("al\"ice", "pw", ""); !ok {
			t.Fatal("login")
		}
		if m := start.FindStringSubmatch(r.log.String()); m == nil || m[1] != `"al\"ice"` {
			t.Errorf("line %q does not start as the panel reads it (a name is quoted as %%q writes it)", r.log.String())
		}
	})
}

// T101: the applier keeps an entry when the row count cannot be read (D28).
func TestT101_ApplierKeepsTheEntryWhenTheRowCountCannotBeRead(t *testing.T) {
	r := newSpoolRig(t)
	insertHash(t, r.rw, "alice", "pw-101", 4, false)
	if ok, _ := r.login.AuthUser("alice", "pw-101", ""); !ok {
		t.Fatal("login")
	}
	if n := len(r.entries(t)); n != 1 {
		t.Fatalf("%d entries, want 1", n)
	}
	old := rowsAffected
	rowsAffected = func(sql.Result) (int64, error) { return 0, errors.New("the row count is made to fail") }
	res, err := r.rw.ApplySpool()
	rowsAffected = old
	if err != nil || len(res) != 1 || res[0].Err == nil || res[0].Applied || res[0].Dropped != "" {
		t.Fatalf("ApplySpool = %+v, %v; want one error result, not applied and not dropped", res, err)
	}
	if n := len(r.entries(t)); n != 1 {
		t.Fatalf("%d entries after the failed read, the entry must stay", n)
	}
	var out strings.Builder
	PrintSpoolResults(&out, res)
	if !strings.HasPrefix(out.String(), "openvpn-user: warning: rehash not applied user=\"alice\": ") || strings.Contains(out.String(), "rehash dropped") {
		t.Errorf("printed %q, want the 'rehash not applied' warning and no 'rehash dropped'", out.String())
	}

	// the update had landed: the next run finds no row that matches, and drops the entry
	res, err = r.rw.ApplySpool()
	if err != nil || len(res) != 1 || res[0].Dropped == "" || res[0].Err != nil {
		t.Fatalf("next run (update had landed) = %+v, %v; want a dropped entry", res, err)
	}
	if n := len(r.entries(t)); n != 0 {
		t.Errorf("%d entries left", n)
	}

	// the update had not landed: a second rig, the same failing run, then the old hash is put back to stand for "never landed"
	r3 := newSpoolRig(t)
	before3 := insertHash(t, r3.rw, "carol", "pw-101c", 4, false)
	if ok, _ := r3.login.AuthUser("carol", "pw-101c", ""); !ok {
		t.Fatal("login carol")
	}
	rowsAffected = func(sql.Result) (int64, error) { return 0, errors.New("the row count is made to fail") }
	res, err = r3.rw.ApplySpool()
	rowsAffected = old
	if err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("setup: %+v, %v", res, err)
	}
	if _, err := r3.rw.Database.Exec("UPDATE users SET password = ? WHERE username = ?", before3, "carol"); err != nil {
		t.Fatal(err)
	}
	res, err = r3.rw.ApplySpool()
	if err != nil || len(res) != 1 || !res[0].Applied {
		t.Fatalf("next run (update had not landed) = %+v, %v; want applied", res, err)
	}
	if !cost12Prefix.MatchString(storedHash(t, r3.rw, "carol")) {
		t.Errorf("the hash was not stored")
	}

	// the control, as at e26a71b: a count of 0 with no error drops the entry with today's text
	r2 := newSpoolRig(t)
	insertHash(t, r2.rw, "bob", "old-pw", 4, false)
	if ok, _ := r2.login.AuthUser("bob", "old-pw", ""); !ok {
		t.Fatal("login bob")
	}
	if _, err := r2.rw.ChangeUserPassword("bob", "new-password-2"); err != nil {
		t.Fatal(err)
	}
	res, _ = r2.rw.ApplySpool()
	var out2 strings.Builder
	PrintSpoolResults(&out2, res)
	if out2.String() != "openvpn-user: rehash dropped user=\"bob\": the stored hash is not the one the entry replaces (password changed, or user gone)\n" {
		t.Errorf("control: printed %q", out2.String())
	}
}
