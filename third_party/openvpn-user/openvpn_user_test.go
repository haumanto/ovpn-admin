package main

// Tests T81 (the probe command) and the command-line half of T59 and T55/T57 (the --rehash-report-dir flag of "auth") of the
// rehash-severity design. The real command is run: the test binary starts itself with OPENVPN_USER_TEST_MAIN=1 and runs main(),
// so the flags, the exit status, the privilege drop and the output are the ones of the shipped binary.

import (
	"bytes"
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/pashcovich/openvpn-user/src"
	"golang.org/x/crypto/bcrypt"
)

func TestMain(m *testing.M) {
	if os.Getenv("OPENVPN_USER_TEST_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type cmdResult struct {
	stdout, stderr string
	code           int
}

// runMain runs the command, as the current user or, with cred, as another one (the binary is copied to a place that user can
// execute).
func runMain(t *testing.T, cred *syscall.Credential, stdin string, args ...string) cmdResult {
	t.Helper()
	exe := os.Args[0]
	if cred != nil {
		exe = copyExe(t)
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), "OPENVPN_USER_TEST_MAIN=1")
	cmd.Stdin = strings.NewReader(stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
		cmd.Dir = "/"
	}
	err := cmd.Run()
	res := cmdResult{stdout: so.String(), stderr: se.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		res.code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running the command: %v", err)
	}
	return res
}

// worldDir is a directory every user can enter (t.TempDir is 0700 for the owner only).
func worldDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ovpn-user-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func copyExe(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(worldDir(t), "openvpn-user.test")
	in, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return dst
}

func lookupIDs(t *testing.T, userName, groupName string) (int, int) {
	t.Helper()
	u, err := user.Lookup(userName)
	if err != nil {
		t.Skipf("no user %q on this host: %v", userName, err)
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		t.Skipf("no group %q on this host: %v", groupName, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(g.Gid)
	return uid, gid
}

// probeTree makes <base>/users.db.rehash and <base>/rehash-failed, mode 0700, owned by uid:gid.
func probeTree(t *testing.T, uid, gid int) (db, spool, report string) {
	t.Helper()
	base := worldDir(t)
	db = filepath.Join(base, "users.db")
	spool, report = src.SpoolDirFor(db), filepath.Join(base, "rehash-failed")
	for _, d := range []string{spool, report} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(d, uid, gid); err != nil {
				t.Fatal(err)
			}
		}
	}
	return
}

func names(t *testing.T, dir string) []string {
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

var probeLineRe = regexp.MustCompile(`^openvpn-user: rehash probe user=([0-9]+) spool=(ok|fail) report=(ok|fail)\n$`)

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: it becomes another user")
	}
}

// T81: run as root with a spool and a report directory the hook user can write.
func TestT81_ProbeAsRootWritesAsTheHookUserAndLeavesNothing(t *testing.T) {
	needRoot(t)
	uid, gid := lookupIDs(t, "nobody", "nogroup")
	db, spool, report := probeTree(t, uid, gid)
	res := runMain(t, nil, "", "rehash-probe", "--db.path="+db, "--rehash-report-dir="+report, "--as-user=nobody", "--as-group=nogroup")
	want := "openvpn-user: rehash probe user=" + strconv.Itoa(uid) + " spool=ok report=ok\n"
	if res.code != 0 || res.stdout != want {
		t.Fatalf("exit %d, stdout %q (stderr %q); want exit 0 and %q", res.code, res.stdout, res.stderr, want)
	}
	for _, d := range []string{spool, report} {
		if got := names(t, d); len(got) != 0 {
			t.Errorf("%s holds %v after the probe, want nothing (not even the temporary file)", d, got)
		}
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("the probe touched the database path: %v", err)
	}
}

// T81: each directory alone owned by root with mode 0700.
func TestT81_ProbeSaysWhichDirectoryItCannotWrite(t *testing.T) {
	needRoot(t)
	uid, gid := lookupIDs(t, "nobody", "nogroup")
	for _, which := range []string{"spool", "report"} {
		t.Run(which+" is root's", func(t *testing.T) {
			db, spool, report := probeTree(t, uid, gid)
			bad := map[string]string{"spool": spool, "report": report}[which]
			if err := os.Chown(bad, 0, 0); err != nil {
				t.Fatal(err)
			}
			res := runMain(t, nil, "", "rehash-probe", "--db.path="+db, "--rehash-report-dir="+report, "--as-user=nobody", "--as-group=nogroup")
			m := probeLineRe.FindStringSubmatch(res.stdout)
			if res.code != 0 || m == nil {
				t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
			}
			if m[1] != strconv.Itoa(uid) {
				t.Errorf("user=%s, want the hook user %d", m[1], uid)
			}
			gotSpool, gotReport := m[2], m[3]
			wantSpool, wantReport := "ok", "ok"
			if which == "spool" {
				wantSpool = "fail"
			} else {
				wantReport = "fail"
			}
			if gotSpool != wantSpool || gotReport != wantReport {
				t.Errorf("spool=%s report=%s, want spool=%s report=%s", gotSpool, gotReport, wantSpool, wantReport)
			}
			if got := names(t, bad); len(got) != 0 {
				t.Errorf("%s holds %v", bad, got)
			}
		})
	}
	t.Run("a missing directory is a fail", func(t *testing.T) {
		db, spool, report := probeTree(t, uid, gid)
		if err := os.Remove(report); err != nil {
			t.Fatal(err)
		}
		res := runMain(t, nil, "", "rehash-probe", "--db.path="+db, "--rehash-report-dir="+report, "--as-user=nobody", "--as-group=nogroup")
		if m := probeLineRe.FindStringSubmatch(res.stdout); res.code != 0 || m == nil || m[2] != "ok" || m[3] != "fail" {
			t.Errorf("exit %d, stdout %q", res.code, res.stdout)
		}
		if got := names(t, spool); len(got) != 0 {
			t.Errorf("%s holds %v", spool, got)
		}
	})
}

// T81: started by a user that cannot become the hook user: a non-zero exit, no probe line, nothing written.
func TestT81_ProbeFailsWhenItCannotBecomeTheHookUser(t *testing.T) {
	var cred *syscall.Credential
	asUser, asGroup := "root", "root"
	var uid, gid int
	if os.Geteuid() == 0 {
		// the command runs as nobody and is asked to become daemon
		uid, gid = lookupIDs(t, "nobody", "nogroup")
		cred = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
		lookupIDs(t, "daemon", "daemon")
		asUser, asGroup = "daemon", "daemon"
	} else {
		uid, gid = os.Geteuid(), os.Getegid()
	}
	db, spool, report := probeTree(t, uid, gid)
	res := runMain(t, cred, "", "rehash-probe", "--db.path="+db, "--rehash-report-dir="+report, "--as-user="+asUser, "--as-group="+asGroup)
	if res.code == 0 {
		t.Errorf("exit 0, stdout %q: a process that cannot become the user must fail", res.stdout)
	}
	if strings.Contains(res.stdout, "rehash probe") || res.stdout != "" {
		t.Errorf("stdout %q: no probe line may be printed when the user was not reached", res.stdout)
	}
	if !strings.Contains(res.stderr, "cannot") {
		t.Errorf("stderr %q does not say what failed", res.stderr)
	}
	for _, d := range []string{spool, report} {
		if got := names(t, d); len(got) != 0 {
			t.Errorf("%s holds %v", d, got)
		}
	}
	// an unknown user fails the same way
	res = runMain(t, nil, "", "rehash-probe", "--db.path="+db, "--rehash-report-dir="+report, "--as-user=no-such-user-ovpn", "--as-group="+asGroup)
	if res.code == 0 || res.stdout != "" {
		t.Errorf("unknown user: exit %d, stdout %q", res.code, res.stdout)
	}
}

// T81: a process that already is the user and the group needs no privilege and runs the probe as it is.
func TestT81_ProbeAsTheSameUserNeedsNoPrivilege(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Skip(err)
	}
	db, spool, report := probeTree(t, os.Geteuid(), os.Getegid())
	res := runMain(t, nil, "", "rehash-probe", "--db.path="+db, "--rehash-report-dir="+report, "--as-user="+u.Username, "--as-group="+g.Name)
	want := "openvpn-user: rehash probe user=" + strconv.Itoa(os.Geteuid()) + " spool=ok report=ok\n"
	if res.code != 0 || res.stdout != want {
		t.Fatalf("exit %d, stdout %q (stderr %q), want %q", res.code, res.stdout, res.stderr, want)
	}
	for _, d := range []string{spool, report} {
		if got := names(t, d); len(got) != 0 {
			t.Errorf("%s holds %v", d, got)
		}
	}
}

// the three flags of the probe are required
func TestT81_ProbeRequiresItsFlags(t *testing.T) {
	d := worldDir(t)
	for _, args := range [][]string{
		{"rehash-probe", "--db.path=" + filepath.Join(d, "u.db"), "--as-user=root", "--as-group=root"},
		{"rehash-probe", "--db.path=" + filepath.Join(d, "u.db"), "--rehash-report-dir=" + d, "--as-group=root"},
		{"rehash-probe", "--db.path=" + filepath.Join(d, "u.db"), "--rehash-report-dir=" + d, "--as-user=root"},
	} {
		if res := runMain(t, nil, "", args...); res.code == 0 || !strings.Contains(res.stderr, "required flag") {
			t.Errorf("%v: exit %d, stderr %q; want a non-zero exit that names the missing flag", args, res.code, res.stderr)
		}
	}
}

// authRig is a users.db with one cost-4 account whose hash cannot be updated (a trigger refuses it): the update fails for any
// user, so the hook's two writes fail when the spool directory is missing, as in the field case.
func authRig(t *testing.T, name, password string) (db string) {
	t.Helper()
	db = filepath.Join(worldDir(t), "users.db")
	conn, err := sql.Open("sqlite3", db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	u := &src.OpenvpnUser{Database: conn}
	u.InitDb()
	u.MigrateDb()
	h, err := bcrypt.GenerateFromPassword([]byte(password), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec("INSERT INTO users(username, password, secret, revoked, deleted, app_configured) VALUES (?, ?, '', 0, 0, 0)", name, string(h)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec("CREATE TRIGGER no_update BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'refused for the test'); END"); err != nil {
		t.Fatal(err)
	}
	return db
}

// T59 (the exit status) and T55 (the flag): the auth command with a report directory.
func TestT59_AuthExitStatusIsZeroWhateverTheReportDoes(t *testing.T) {
	plain := filepath.Join(worldDir(t), "plain")
	if err := os.WriteFile(plain, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"missing":      filepath.Join(worldDir(t), "no", "dir"),
		"a plain file": plain,
		"not writable": "/proc/self",
	} {
		t.Run(name, func(t *testing.T) {
			db := authRig(t, "alice", "pw-59-cli")
			res := runMain(t, nil, "pw-59-cli\n", "auth", "--db.path="+db, "--user=alice", "--password-stdin", "--rehash-report-dir="+dir)
			if res.code != 0 || res.stdout != "Authorization successful\n" {
				t.Fatalf("exit %d, stdout %q, stderr %q; a report that cannot be written must not change the login", res.code, res.stdout, res.stderr)
			}
			lines := strings.Split(strings.TrimSuffix(res.stderr, "\n"), "\n")
			if len(lines) != 2 || !strings.HasPrefix(lines[0], `openvpn-user: warning: the password hash of "alice" was not re-made at cost 12: `) ||
				!strings.Contains(lines[1], `"alice"`) || !strings.Contains(lines[1], "could not be reported") {
				t.Errorf("stderr = %q, want the unchanged warning and one more line naming the user", res.stderr)
			}
		})
	}
}

func TestT55_AuthCommandWritesTheReportWhereTheFlagSays(t *testing.T) {
	db := authRig(t, "alice", "pw-55-cli")
	report := filepath.Join(worldDir(t), "rehash-failed")
	if err := os.Mkdir(report, 0700); err != nil {
		t.Fatal(err)
	}
	res := runMain(t, nil, "pw-55-cli\n", "auth", "--db.path="+db, "--user=alice", "--password-stdin", "--rehash-report-dir="+report)
	if res.code != 0 || res.stdout != "Authorization successful\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
	}
	got := names(t, report)
	if len(got) != 1 || !regexp.MustCompile(`^[0-9a-f]{64}\.json$`).MatchString(got[0]) {
		t.Fatalf("report directory holds %v, want one <sha256>.json", got)
	}
	raw, _ := os.ReadFile(filepath.Join(report, got[0]))
	if !strings.Contains(string(raw), `"user":"alice"`) || !strings.Contains(string(raw), `"version":1`) {
		t.Errorf("report %q", raw)
	}
	// without the flag: the same login makes no report anywhere
	db2 := authRig(t, "alice", "pw-55-cli")
	report2 := filepath.Join(worldDir(t), "rehash-failed")
	if err := os.Mkdir(report2, 0700); err != nil {
		t.Fatal(err)
	}
	res = runMain(t, nil, "pw-55-cli\n", "auth", "--db.path="+db2, "--user=alice", "--password-stdin")
	if res.code != 0 || res.stdout != "Authorization successful\n" {
		t.Fatalf("no flag: exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
	}
	if got := names(t, report2); len(got) != 0 {
		t.Errorf("no flag, yet %v appeared", got)
	}
	if n := strings.Count(res.stderr, "\n"); n != 1 || !strings.Contains(res.stderr, "was not re-made at cost 12") {
		t.Errorf("no flag: stderr %q, want the one unchanged warning line", res.stderr)
	}
}

// ---- audit-probe (the eighth modification): T1 and T4 of the audit-append design, the real command as a subprocess -------------

var auditProbeLineRe = regexp.MustCompile(`^openvpn-user: audit probe user=([0-9]+) append=([a-z]+) space=([a-z]+)\n$`)

// auditTree makes <base>/audit/ owned by uid:gid, mode 0700, and returns the event file's path in it.
func auditTree(t *testing.T, uid, gid int) (dir, file string) {
	t.Helper()
	base := worldDir(t)
	dir = filepath.Join(base, "audit")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	return dir, filepath.Join(dir, "audit.tsv")
}

func auditWords(t *testing.T, res cmdResult) (uid int, appendWord, spaceWord string) {
	t.Helper()
	m := auditProbeLineRe.FindStringSubmatch(res.stdout)
	if res.code != 0 || m == nil {
		t.Fatalf("exit %d, stdout %q, stderr %q: want exit 0 and the one line of the command", res.code, res.stdout, res.stderr)
	}
	uid, _ = strconv.Atoi(m[1])
	return uid, m[2], m[3]
}

// T1: run as root, the command becomes the hook user, finds a healthy file and leaves the tree as it was.
func TestAuditT1_ProbeAsRootBecomesTheHookUserAndSaysOkOk(t *testing.T) {
	needRoot(t)
	uid, gid := lookupIDs(t, "nobody", "nogroup")
	dir, file := auditTree(t, uid, gid)
	if err := os.WriteFile(file, []byte("auth_ok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, uid, gid); err != nil {
		t.Fatal(err)
	}
	res := runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user=nobody", "--as-group=nogroup")
	gotUID, a, s := auditWords(t, res)
	if gotUID != uid || a != "ok" || s != "ok" {
		t.Errorf("user=%d append=%s space=%s, want user=%d ok ok", gotUID, a, s, uid)
	}
	if res.stderr != "" {
		t.Errorf("stderr %q, want nothing when both fields are ok", res.stderr)
	}
	if b, _ := os.ReadFile(file); string(b) != "auth_ok\n" {
		t.Errorf("the event file is %q", b)
	}
	if got := names(t, dir); len(got) != 1 || got[0] != "audit.tsv" {
		t.Errorf("the directory holds %v", got)
	}
}

// T1: the open creates an absent file, owned by the hook user, empty, mode 0600.
func TestAuditT1_ProbeMakesAnAbsentFileAsTheHookUser(t *testing.T) {
	needRoot(t)
	uid, gid := lookupIDs(t, "nobody", "nogroup")
	_, file := auditTree(t, uid, gid)
	res := runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user=nobody", "--as-group=nogroup")
	if _, a, s := auditWords(t, res); a != "ok" || s != "ok" {
		t.Fatalf("append=%s space=%s, want ok ok", a, s)
	}
	fi, err := os.Lstat(file)
	if err != nil || fi.Size() != 0 || fi.Mode().Perm() != 0600 {
		t.Fatalf("the made file: %v, %v", fi, err)
	}
	if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != uid || int(st.Gid) != gid {
		t.Errorf("the made file belongs to %d:%d, want %d:%d", st.Uid, st.Gid, uid, gid)
	}
}

// T1: an unwritable file (root's, 0600) and an unwritable directory, which need another user than root.
func TestAuditT1_ProbeSaysEaccesForAFileAndADirectoryTheHookUserCannotWrite(t *testing.T) {
	needRoot(t)
	uid, gid := lookupIDs(t, "nobody", "nogroup")
	t.Run("root's file in the hook user's directory", func(t *testing.T) {
		_, file := auditTree(t, uid, gid)
		if err := os.WriteFile(file, []byte("keep\n"), 0600); err != nil { // owned by root
			t.Fatal(err)
		}
		res := runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user=nobody", "--as-group=nogroup")
		if _, a, s := auditWords(t, res); a != "eacces" || s != "ok" {
			t.Errorf("append=%s space=%s, want eacces ok", a, s)
		}
		if !strings.Contains(res.stderr, "permission denied") {
			t.Errorf("stderr %q does not carry the error text", res.stderr)
		}
		if b, _ := os.ReadFile(file); string(b) != "keep\n" {
			t.Errorf("the file changed: %q", b)
		}
	})
	t.Run("an absent file in root's directory", func(t *testing.T) {
		dir, file := auditTree(t, 0, 0)
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
		res := runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user=nobody", "--as-group=nogroup")
		if _, a, s := auditWords(t, res); a != "eacces" || s != "eacces" {
			t.Errorf("append=%s space=%s, want eacces eacces", a, s)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("the directory holds %v", got)
		}
	})
}

// T1: the three flags are required.
func TestAuditT1_ProbeRequiresItsFlags(t *testing.T) {
	d := worldDir(t)
	for _, args := range [][]string{
		{"audit-probe", "--as-user=root", "--as-group=root"},
		{"audit-probe", "--audit-log=" + filepath.Join(d, "a.tsv"), "--as-group=root"},
		{"audit-probe", "--audit-log=" + filepath.Join(d, "a.tsv"), "--as-user=root"},
	} {
		if res := runMain(t, nil, "", args...); res.code == 0 || !strings.Contains(res.stderr, "required flag") {
			t.Errorf("%v: exit %d, stderr %q; want a non-zero exit that names the missing flag", args, res.code, res.stderr)
		}
	}
	if got := names(t, d); len(got) != 0 {
		t.Errorf("a command refused for its flags left %v", got)
	}
}

// T1: a process that already is the user and the group needs no privilege.
func TestAuditT1_ProbeAsTheSameUserNeedsNoPrivilege(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Skip(err)
	}
	_, file := auditTree(t, os.Geteuid(), os.Getegid())
	res := runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user="+u.Username, "--as-group="+g.Name)
	gotUID, a, s := auditWords(t, res)
	if gotUID != os.Geteuid() || a != "ok" || s != "ok" {
		t.Errorf("user=%d append=%s space=%s", gotUID, a, s)
	}
}

// T4: started by a user that cannot become the hook user, or asked for one that does not exist: a non-zero exit, no line,
// nothing opened and nothing written.
func TestAuditT4_ProbeThatCannotBecomeTheUserOpensAndWritesNothing(t *testing.T) {
	var cred *syscall.Credential
	asUser, asGroup := "root", "root"
	var uid, gid int
	if os.Geteuid() == 0 {
		uid, gid = lookupIDs(t, "nobody", "nogroup")
		cred = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
		lookupIDs(t, "daemon", "daemon")
		asUser, asGroup = "daemon", "daemon"
	} else {
		uid, gid = os.Geteuid(), os.Getegid()
	}
	dir, file := auditTree(t, uid, gid)
	check := func(name string, res cmdResult) {
		t.Helper()
		if res.code == 0 || res.stdout != "" {
			t.Errorf("%s: exit %d, stdout %q: a process that cannot become the user must fail and print no line", name, res.code, res.stdout)
		}
		if !strings.Contains(res.stderr, "cannot") {
			t.Errorf("%s: stderr %q does not say what failed", name, res.stderr)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("%s: the directory holds %v: nothing may be opened or made", name, got)
		}
	}
	check("not allowed to change user", runMain(t, cred, "", "audit-probe", "--audit-log="+file, "--as-user="+asUser, "--as-group="+asGroup))
	check("unknown user", runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user=no-such-user-ovpn", "--as-group="+asGroup))
	check("unknown group", runMain(t, nil, "", "audit-probe", "--audit-log="+file, "--as-user="+asUser, "--as-group=no-such-group-ovpn"))
}

// ---- audit-rotate (the ninth modification): the real command as a subprocess ---------------------------------------------------

func rotateCmdArgs(change map[string]string) []string {
	args := []string{"audit-rotate"}
	for _, f := range [][2]string{{"audit-log", "/etc/openvpn/audit/audit.tsv"}, {"as-user", "nobody"}, {"as-group", "nogroup"}, {"max-bytes", "4096"}, {"keep", "2"}} {
		v, ok := change[f[0]]
		if !ok {
			v = f[1]
		}
		if v != "-" { // "-" leaves the flag out
			args = append(args, "--"+f[0]+"="+v)
		}
	}
	return args
}

// The command works in /etc/openvpn/audit and nowhere else, so these tests need that path. They use it only when the person who starts
// them has mounted an empty tmpfs on /etc/openvpn for them alone (docker run --tmpfs /etc/openvpn) and says so with
// OPENVPN_USER_TEST_ETC=tmpfs. Without the variable they skip; with it, anything else than such a mount is a failure. They never make or
// remove /etc/openvpn, and they remove only what they made.
const hooksBase = "/etc/openvpn"

// emptyTmpfs: dir is a real directory, the root of a tmpfs of its own, of this user, with nothing in it.
func emptyTmpfs(dir string) error {
	var st, up syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		return err
	}
	if err := syscall.Lstat(filepath.Dir(dir), &up); err != nil {
		return err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	const tmpfsMagic = 0x01021994
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Dev == up.Dev || int64(fs.Type) != tmpfsMagic {
		return fmt.Errorf("%s is not a tmpfs mounted there for the test", dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s belongs to user %d", dir, st.Uid)
	}
	ents, err := os.ReadDir(dir)
	if err == nil && len(ents) != 0 {
		err = fmt.Errorf("%s is not empty (%s ...): somebody else uses it", dir, ents[0].Name())
	}
	return err
}

// claimDir makes base/audit, which must not exist: mkdir is the claim, and of two claimants one gets it. release takes away the files
// that may says belong to the test, one by one, and then the directory, if it is empty. The test makes no directory in there, so one is
// somebody else's whatever its name is. Whatever else is there stays and is an error, found before the first removal, and so is a
// directory that is not the one that was made.
func claimDir(base string, may func(name string) bool) (dir string, release func() error, err error) {
	dir = filepath.Join(base, "audit")
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", nil, err
	}
	made, err := os.Lstat(dir)
	if err != nil {
		return "", nil, err
	}
	return dir, func() error {
		if now, err := os.Lstat(dir); err != nil || !os.SameFile(made, now) {
			return fmt.Errorf("%s is not the directory the test made (%v): nothing was removed", dir, err)
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if e.IsDir() {
				return fmt.Errorf("%s holds the directory %q, which the test did not make: nothing was removed", dir, e.Name())
			}
			if !may(e.Name()) {
				return fmt.Errorf("%s holds %q, which the test did not make: nothing was removed", dir, e.Name())
			}
		}
		for _, e := range ents { // unlink and rmdir, not os.Remove, which takes either: a directory that is there by now stays
			if err := syscall.Unlink(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("cannot remove the file %q in %s: %w", e.Name(), dir, err)
			}
		}
		if err := syscall.Rmdir(dir); err != nil {
			return fmt.Errorf("cannot remove %s: %w", dir, err)
		}
		return nil
	}, nil
}

// hooksTree makes the one directory the command works on, with a live file over the limit.
func hooksTree(t *testing.T) (dir string, uid, gid int) {
	t.Helper()
	switch v := os.Getenv("OPENVPN_USER_TEST_ETC"); v {
	case "":
		t.Skip("needs an empty tmpfs of its own on " + hooksBase + " and OPENVPN_USER_TEST_ETC=tmpfs, see README.md")
	case "tmpfs":
	default:
		t.Fatalf("OPENVPN_USER_TEST_ETC is %q, want tmpfs", v)
	}
	needRoot(t)
	uid, gid = lookupIDs(t, "nobody", "nogroup")
	if err := emptyTmpfs(hooksBase); err != nil {
		t.Fatal(err)
	}
	files := map[string]int{"audit.tsv": 5000, "ovpn-admin-audit.v1.20240101T000000Z": 1, "ovpn-admin-audit.v1.20240102T000000Z": 2, "audit.tsv.1.gz": 3}
	dir, release, err := claimDir(hooksBase, func(n string) bool { return files[n] != 0 || src.AuditArchiveNameValid(n) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	for name, size := range files {
		if err := os.WriteFile(filepath.Join(dir, name), bytes.Repeat([]byte("x"), size), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(filepath.Join(dir, name), uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	return dir, uid, gid
}

// The guards of the fixture, in directories of this test: a directory that is no mount, a claim that comes second, an entry of somebody
// else and a directory that was replaced. Nothing that the claimant did not make is removed.
func TestAuditRotateFixture_ACollisionIsAnErrorAndNothingOfOthersIsRemoved(t *testing.T) {
	mine := func(n string) bool { return n == "mine" }
	put := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("x\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	base := worldDir(t)
	if err := emptyTmpfs(base); err == nil {
		t.Errorf("a directory that is not a mount of its own was accepted")
	}
	if err := emptyTmpfs(filepath.Join(base, "none")); err == nil {
		t.Errorf("a missing directory was accepted")
	}
	if err := emptyTmpfs("/proc"); err == nil {
		t.Errorf("a mount that is no tmpfs was accepted")
	}

	dir, release, err := claimDir(base, mine)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := claimDir(base, mine); !os.IsExist(err) {
		t.Errorf("a second claim: %v, want \"exists\"", err)
	}
	put(filepath.Join(dir, "mine"))
	put(filepath.Join(dir, "of somebody else"))
	if err := release(); err == nil || strings.Join(names(t, dir), "|") != "mine|of somebody else" {
		t.Errorf("release with an entry of somebody else: %v, left %q", err, names(t, dir))
	}
	if err := os.Remove(filepath.Join(dir, "of somebody else")); err != nil {
		t.Fatal(err)
	}

	aside := filepath.Join(base, "aside")
	if err := os.Rename(dir, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	put(filepath.Join(dir, "mine"))
	if err := release(); err == nil || len(names(t, dir)) != 1 || len(names(t, aside)) != 1 {
		t.Errorf("release of a directory that was replaced: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "mine")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(aside, dir); err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil || len(names(t, base)) != 0 {
		t.Errorf("release: %v, left %q", err, names(t, base))
	}
}

// A directory with a name the cleanup may remove is somebody else's all the same, empty or not. It stays, and so does every file next to
// it; one that takes the place of a file after the check stays too, because files are removed with unlink.
func TestAuditRotateFixture_ADirectoryWithAnArchiveNameIsNotRemoved(t *testing.T) {
	const older, other, newer = "ovpn-admin-audit.v1.20240102T000000Z", "ovpn-admin-audit.v1.20240103T000000Z", "ovpn-admin-audit.v1.20240104T000000Z"
	claim := func(t *testing.T, may func(string) bool, files ...string) (dir string, release func() error) {
		t.Helper()
		dir, release, err := claimDir(worldDir(t), may)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range files {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dir, release
	}
	state := func(t *testing.T, dir string) (out []string) {
		t.Helper()
		if err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			st := fi.Sys().(*syscall.Stat_t)
			out = append(out, fmt.Sprintf("%s inode %d %v links %d times %d %d", strings.TrimPrefix(p, dir), st.Ino, fi.Mode(), st.Nlink, st.Mtim.Nano(), st.Ctim.Nano()))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, inside := range []string{"", "file"} {
		t.Run(map[string]string{"": "empty", "file": "with a file in it"}[inside], func(t *testing.T) {
			dir, release := claim(t, src.AuditArchiveNameValid, older, newer)
			if err := os.Mkdir(filepath.Join(dir, other), 0700); err != nil {
				t.Fatal(err)
			}
			if inside != "" {
				if err := os.WriteFile(filepath.Join(dir, other, inside), []byte("x\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := state(t, dir)
			err := release()
			if err == nil || !strings.Contains(err.Error(), "the directory \""+other+"\"") {
				t.Errorf("release: %v, want an error that names the directory", err)
			}
			if after := state(t, dir); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("before\n%s\nafter\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
			}
		})
	}
	t.Run("in the place of a file after the check", func(t *testing.T) {
		dir := ""
		dir, release := claim(t, func(n string) bool {
			p := filepath.Join(dir, n)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0700); err != nil {
				t.Fatal(err)
			}
			return true
		}, other)
		if err := release(); err == nil {
			t.Errorf("release removed a directory")
		}
		if fi, err := os.Lstat(filepath.Join(dir, other)); err != nil || !fi.IsDir() {
			t.Errorf("the directory is gone: %v", err)
		}
	})
	// the control: the same files without the directory are removed, and the claimed directory with them
	dir, release := claim(t, src.AuditArchiveNameValid, older, newer)
	if err := release(); err != nil {
		t.Errorf("release: %v", err)
	}
	if left := names(t, filepath.Dir(dir)); len(left) != 0 {
		t.Errorf("left %q", left)
	}
}

func TestAuditRotateCommand_RotatesAsTheHookUserAndTouchesNoDatabase(t *testing.T) {
	dir, uid, gid := hooksTree(t)
	db := filepath.Join(worldDir(t), "users.db")
	res := runMain(t, nil, "", append(rotateCmdArgs(nil), "--db.path="+db)...)
	m := regexp.MustCompile(`^openvpn-user: audit rotate rotated size=5000 limit=4096 name=(ovpn-admin-audit\.v1\.[0-9]{8}T[0-9]{6}Z)\n` +
		`openvpn-user: audit rotate deleted name=ovpn-admin-audit\.v1\.20240101T000000Z\nopenvpn-user: audit rotate status=ok errno=none\n$`).FindStringSubmatch(res.stdout)
	if res.code != 0 || m == nil || res.stderr != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
	}
	if got := strings.Join(names(t, dir), " "); got != "audit.tsv audit.tsv.1.gz ovpn-admin-audit.v1.20240102T000000Z "+m[1] {
		t.Errorf("the directory holds %s", got)
	}
	for name, size := range map[string]int64{"audit.tsv": 0, m[1]: 5000} {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != uid || int(st.Gid) != gid || fi.Mode() != 0600 || fi.Size() != size {
			t.Errorf("%s: %d:%d %v, %d bytes", name, st.Uid, st.Gid, fi.Mode(), fi.Size())
		}
	}
	if _, err := os.Lstat(db); !os.IsNotExist(err) {
		t.Errorf("the command touched the database path: %v", err)
	}
	// it ends before the database is set up
	src, err := os.ReadFile("openvpn-user.go")
	if err != nil {
		t.Fatal(err)
	}
	if i, j := strings.Index(string(src), "auditRotateCommand.FullCommand()"), strings.Index(string(src), "sql.Open("); i < 0 || j < 0 || i > j {
		t.Errorf("audit-rotate is dispatched at %d, the database is opened at %d", i, j)
	}
}

// The same command with a link to a sentinel of each kind under a reserved name, and the database it is told of: contents, inodes, modes,
// owners, links and times are the same after the round. The swaps during a round are in src/audit_rotate_test.go (TestAuditRotateSwap).
func TestAuditRotateCommand_EverySentinelBehindALinkIsUnchanged(t *testing.T) {
	dir, uid, gid := hooksTree(t)
	base := worldDir(t)
	sentinels := []struct {
		name     string
		uid, gid int
		mode     os.FileMode
	}{{"outside", uid, gid, 0600}, {"root-state", 0, 0, 0600}, {"users.db", 0, 0, 0644}, {"report.json", uid, gid, 0600}}
	paths := []string{filepath.Join(dir, "audit.tsv.1.gz")} // the foreign file
	for i, s := range sentinels {
		p := filepath.Join(base, s.name)
		if err := os.WriteFile(p, []byte("dummy "+s.name+"\n"), s.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, s.uid, s.gid); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "ovpn-admin-audit.v1.2023010"+strconv.Itoa(i+1)+"T000000Z") // older than the others: first to go
		if err := os.Symlink(p, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(link, uid, gid); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p, link)
	}
	state := func() map[string]string {
		out := map[string]string{}
		for _, p := range append([]string{base}, paths...) {
			var st syscall.Stat_t
			if err := syscall.Lstat(p, &st); err != nil {
				t.Fatal(err)
			}
			content := ""
			if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				content = string(b)
			} else if to, err := os.Readlink(p); err == nil {
				content = "-> " + to
			}
			out[p] = fmt.Sprintf("%q dev %d inode %d mode %o links %d owner %d:%d times %d %d", content, st.Dev, st.Ino, st.Mode, st.Nlink, st.Uid, st.Gid, st.Mtim.Nano(), st.Ctim.Nano())
		}
		return out
	}
	before := state()
	res := runMain(t, nil, "", append(rotateCmdArgs(nil), "--db.path="+filepath.Join(base, "users.db"))...)
	if res.code != 0 || !strings.HasPrefix(res.stdout, "openvpn-user: audit rotate unsafe-archives count=4\nopenvpn-user: audit rotate rotated size=5000 ") ||
		!strings.HasSuffix(res.stdout, "openvpn-user: audit rotate deleted name=ovpn-admin-audit.v1.20240101T000000Z\nopenvpn-user: audit rotate status=ok errno=none\n") {
		t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
	}
	changed := func() (out []string) {
		after := state()
		for p, b := range before {
			if after[p] != b {
				out = append(out, p+"\n"+b+"\n"+after[p])
			}
		}
		return out
	}
	if d := changed(); len(d) != 0 {
		t.Errorf("changed:\n%s", strings.Join(d, "\n"))
	}
	// the control: a changed sentinel is found, whichever it is
	for _, s := range sentinels {
		p := filepath.Join(base, s.name)
		before = state()
		if err := os.Chmod(p, 0640); err != nil {
			t.Fatal(err)
		}
		if d := changed(); len(d) != 1 || !strings.HasPrefix(d[0], p+"\n") {
			t.Errorf("a changed %s: the comparison says %q", s.name, d)
		}
	}
}

func TestAuditRotateCommand_AWrongValueByHandIsRefusedAndTouchesNothing(t *testing.T) {
	dir, _, _ := hooksTree(t)
	state := func() string {
		var out []string
		for _, n := range append([]string{"."}, names(t, dir)...) {
			var st syscall.Stat_t
			if err := syscall.Lstat(filepath.Join(dir, n), &st); err != nil {
				t.Fatal(err)
			}
			out = append(out, n+" "+strconv.FormatUint(st.Ino, 10)+" "+strconv.FormatInt(st.Size, 10)+" "+strconv.FormatInt(st.Ctim.Nano(), 10))
		}
		return strings.Join(out, "\n")
	}
	before := state()
	for _, c := range []map[string]string{
		{"audit-log": "/etc/openvpn/audit/audit.tsv.1.gz"}, {"audit-log": "/etc/openvpn/audit/../audit/audit.tsv"}, {"audit-log": ""},
		{"as-user": "root"}, {"as-user": "0"}, {"as-user": "daemon"}, {"as-group": "root"}, {"as-group": "0"}, {"as-group": "nobody"},
		{"max-bytes": "0"}, {"max-bytes": "4095"}, {"max-bytes": "1099511627777"}, {"max-bytes": "010"}, {"max-bytes": "-1"}, {"max-bytes": ""},
		{"keep": "0"}, {"keep": "100"}, {"keep": "05"}, {"keep": ""},
	} {
		if res := runMain(t, nil, "", rotateCmdArgs(c)...); res.code != 1 || res.stdout != "openvpn-user: audit rotate status=args errno=other\n" || res.stderr == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c, res.code, res.stdout, res.stderr)
		}
	}
	for _, f := range []string{"audit-log", "as-user", "as-group", "max-bytes", "keep"} {
		if res := runMain(t, nil, "", rotateCmdArgs(map[string]string{f: "-"})...); res.code == 0 || res.stdout != "" || !strings.Contains(res.stderr, "required flag") {
			t.Errorf("without --%s: exit %d, stdout %q, stderr %q", f, res.code, res.stdout, res.stderr)
		}
	}
	if after := state(); after != before {
		t.Errorf("the tree changed:\n%s\nthen\n%s", before, after)
	}
}
