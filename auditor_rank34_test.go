package main

// Auditor residuals 3 and 4.
//
// 3: the loader's notice that the TOTP state file is readable beyond its owner ("it holds the secret in the clear")
//    went through log.Warn, so --log.level=error filtered away the one line that tells the operator the second-factor
//    seed is exposed. It now goes through logAlways, once per start; an ordinary notice (a damaged file) still follows
//    the level.
// 4: the 401 of a login said "check the clock of your phone" for a code that matched a nearby step even when the
//    password was wrong, which README promises is the same text for every wrong combination. The hint is now given only
//    when the user name and password were right; the drift is in the audit line whatever the password was.

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// writeStateWithMode writes a valid TOTP state file with the given mode into a fresh directory and returns the directory.
func writeStateWithMode(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	secret := make([]byte, totpSecretBytes)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	hashes := []string{totpRecoveryHash("a"), totpRecoveryHash("b")}
	data, err := encodeTOTPState(secret, hashes, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	path := totpStatePath(dir)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // not subject to the umask
		t.Fatal(err)
	}
	return dir
}

// openAndReport does what main does with the store at start: open it, write its notice to the process log.
func openAndReport(t *testing.T, dir string) {
	t.Helper()
	_, rep, err := openTOTPStore(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rep.report()
}

func TestUnsafeStateModeWarningSurvivesAQuietLevelExactlyOnce(t *testing.T) {
	for _, lvl := range []log.Level{log.ErrorLevel, log.FatalLevel, log.WarnLevel} {
		buf := captureLogAtLevel(t, lvl)
		openAndReport(t, writeStateWithMode(t, 0o644))
		out := buf.String()
		if n := strings.Count(out, "has mode 0644"); n != 1 {
			t.Errorf("--log.level=%s: the unsafe-mode warning appears %d times, want exactly 1: %q", lvl, n, out)
		}
		if !strings.Contains(out, "holds the secret in the clear") || !strings.Contains(out, "chmod 600") {
			t.Errorf("--log.level=%s: the warning does not say what is wrong and how to fix it: %q", lvl, out)
		}
		if !strings.Contains(out, "level=warning") {
			t.Errorf("--log.level=%s: the line is not a warning-class line: %q", lvl, out)
		}
	}
}

func TestUnsafeStateModeWarningKeepsTheFormat(t *testing.T) {
	buf := captureLogAtLevel(t, log.ErrorLevel)
	log.SetFormatter(&log.JSONFormatter{})
	openAndReport(t, writeStateWithMode(t, 0o640))
	if out := buf.String(); !strings.HasPrefix(out, "{") || strings.Count(out, "has mode 0640") != 1 {
		t.Errorf("json output at error level: %q", out)
	}
}

func TestSafeStateModeSaysNothingAtAnyLevel(t *testing.T) {
	for _, lvl := range []log.Level{log.ErrorLevel, log.WarnLevel, log.DebugLevel} {
		buf := captureLogAtLevel(t, lvl)
		openAndReport(t, writeStateWithMode(t, 0o600))
		if buf.Len() != 0 {
			t.Errorf("--log.level=%s, mode 0600: something was logged: %q", lvl, buf.String())
		}
	}
}

// Only the exposed-secret line is level-independent: the notice of a damaged file is still an ordinary warning.
func TestADamagedStateNoticeStillFollowsTheLevel(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(totpStatePath(dir), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := captureLogAtLevel(t, log.ErrorLevel)
	openAndReport(t, dir)
	if buf.Len() != 0 {
		t.Errorf("a damaged-file notice was written at --log.level=error: %q", buf.String())
	}
	buf = captureLogAtLevel(t, log.WarnLevel)
	dir = t.TempDir()
	if err := os.WriteFile(totpStatePath(dir), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	openAndReport(t, dir)
	if !strings.Contains(buf.String(), "was not usable") {
		t.Errorf("a damaged-file notice is missing at --log.level=warn: %q", buf.String())
	}
}

// ---- residual 4 ----

func TestAWrongPasswordGetsNoClockHintAndTheAuditLineKeepsTheDrift(t *testing.T) {
	a := d10Trail(t)
	r := ceilRig(t, sxOpts{})
	a.now = r.clock.now
	src1, src2, src3 := ceilAddr(), ceilAddr(), ceilAddr()

	drifted := r.codeAt(3)
	rec := r.postLogin(src1, honestAdminUser, "wrong-password-xyz", drifted)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Errorf("wrong password, drifted code: %d %q, want the generic body only", rec.Code, rec.Body.String())
	}
	// the same for a wrong user name with the right password
	rec = r.postLogin(src2, "mallory", honestAdminPass, drifted)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody {
		t.Errorf("wrong user name, drifted code: %d %q, want the generic body only", rec.Code, rec.Body.String())
	}
	// the answer is byte for byte the one of a plainly wrong code with a wrong password
	plain := r.postLogin(src3, honestAdminUser, "wrong-password-xyz", r.wrongCode())
	if plain.Body.String() != rec.Body.String() || plain.Code != rec.Code {
		t.Errorf("a drifted code and a plain wrong code answer differently: %q vs %q", rec.Body.String(), plain.Body.String())
	}

	lines := d10Lines(t, a, auditActSessionLoginFail)
	if len(lines) != 3 {
		t.Fatalf("%d login.fail lines, want 3: %+v", len(lines), lines)
	}
	for _, i := range []int{0, 1} {
		if !strings.Contains(lines[i].Detail, "user name or password rejected") || !strings.Contains(lines[i].Detail, "matches a step 3 away") {
			t.Errorf("line %d does not record the drift: %q", i, lines[i].Detail)
		}
	}
	if strings.Contains(lines[2].Detail, "step") {
		t.Errorf("a plainly wrong code is recorded as a drift: %q", lines[2].Detail)
	}
	for _, l := range lines {
		if strings.Contains(l.Detail, drifted) || strings.Contains(l.Detail, "wrong-password-xyz") {
			t.Errorf("a typed secret is in the line: %q", l.Detail)
		}
	}
}

func TestARightPasswordStillGetsTheClockHint(t *testing.T) {
	a := d10Trail(t)
	r := ceilRig(t, sxOpts{})
	a.now = r.clock.now
	rec := r.postLogin(ceilAddr(), honestAdminUser, honestAdminPass, r.codeAt(3))
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminLoginFailedBody+adminClockHintLine {
		t.Errorf("right password, drifted code: %d %q, want the generic body and the hint", rec.Code, rec.Body.String())
	}
	if lines := d10Lines(t, a, auditActTOTPFail); len(lines) != 1 || !strings.Contains(lines[0].Detail, "matches a step 3 away") {
		t.Errorf("auth.totp.fail does not record the drift: %+v", lines)
	}
}

// The re-enrollment asks for the password again; its 401 follows the same rule.
func TestReenrollmentGivesTheClockHintOnlyAfterThePasswordIsRight(t *testing.T) {
	r := newEnRig(t, true)
	a := r.logIn()
	drifted := func() string { return totpCode(r.secret, totpStepOf(r.clock.now())+3, totpDigits) }
	rec := r.reenrollBegin(a, "wrong", drifted())
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminReenrollFailedBody {
		t.Errorf("wrong password, drifted code: %d %q, want the generic body only", rec.Code, rec.Body.String())
	}
	rec = r.reenrollBegin(a, honestAdminPass, drifted())
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != adminReenrollFailedBody+adminClockHintLine {
		t.Errorf("right password, drifted code: %d %q, want the hint", rec.Code, rec.Body.String())
	}
}
