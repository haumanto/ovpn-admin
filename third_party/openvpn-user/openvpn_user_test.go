package main

// Tests T81 (the probe command) and the command-line half of T59 and T55/T57 (the --rehash-report-dir flag of "auth") of the
// rehash-severity design. The real command is run: the test binary starts itself with OPENVPN_USER_TEST_MAIN=1 and runs main(),
// so the flags, the exit status, the privilege drop and the output are the ones of the shipped binary.

import (
	"bytes"
	"database/sql"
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
