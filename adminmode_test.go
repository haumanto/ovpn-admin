package main

import (
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kingpin/v2"
)

// D1: the mode switch and its settings. The proof that `basic` changes nothing is the rest of the suite, unedited.

func adminModeCheck(mode, user, pass string, insecureNoAuth bool, idle, max time.Duration, allowHTTP bool) error {
	return validateAdminAuthMode(mode, user, pass, insecureNoAuth, idle, max, allowHTTP)
}

func TestAdminAuthModeBasicDefaultsAreAccepted(t *testing.T) {
	for _, c := range []struct {
		name       string
		user, pass string
		insecure   bool
	}{
		{"credentials", "u", "p", false},
		{"insecure-no-auth", "", "", true},
		{"nothing set (validateNoAuthConfig refuses that one, not this check)", "", "", false},
	} {
		if err := adminModeCheck("basic", c.user, c.pass, c.insecure, adminSessionIdleDefault, adminSessionMaxDefault, false); err != nil {
			t.Errorf("basic with the defaults and %s refused: %v", c.name, err)
		}
	}
}

func TestAdminAuthModeFlagsDeclared(t *testing.T) {
	want := map[string]struct{ env, def string }{
		"admin.auth-mode":           {"OVPN_ADMIN_AUTH_MODE", "basic"},
		"admin.session-idle":        {"OVPN_ADMIN_SESSION_IDLE", "30m0s"},
		"admin.session-max":         {"OVPN_ADMIN_SESSION_MAX", "12h0m0s"},
		"admin.allow-insecure-http": {"OVPN_ADMIN_ALLOW_INSECURE_HTTP", "false"},
	}
	seen := 0
	for _, f := range kingpin.CommandLine.Model().Flags {
		w, ok := want[f.Name]
		if !ok {
			continue
		}
		seen++
		if f.Envar != w.env {
			t.Errorf("--%s: environment %q, want %q", f.Name, f.Envar, w.env)
		}
		if len(f.Default) != 1 || f.Default[0] != w.def {
			t.Errorf("--%s: default %v, want %q", f.Name, f.Default, w.def)
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of the %d flags", seen, len(want))
	}
}

// The help text names the default in the words of its neighbours (--log.level: "(default info)").
func TestAdminAuthModeHelpNamesTheDefault(t *testing.T) {
	want := map[string]string{
		"admin.auth-mode":           "(default basic)",
		"admin.session-idle":        "(default 30m)",
		"admin.session-max":         "(default 12h)",
		"admin.allow-insecure-http": "(default false)",
	}
	seen := 0
	for _, f := range kingpin.CommandLine.Model().Flags {
		if w, ok := want[f.Name]; ok {
			seen++
			if !strings.Contains(f.Help, w) {
				t.Errorf("--%s help %q does not say %q", f.Name, f.Help, w)
			}
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of the %d flags", seen, len(want))
	}
	if adminSessionIdleDefault != 30*time.Minute || adminSessionMaxDefault != 12*time.Hour {
		t.Error("the defaults in the help text and in the constants differ")
	}
}

func TestAdminAuthModeUnknownValueNamesBothModes(t *testing.T) {
	for _, mode := range []string{"", "Basic", "totp", "session", "session-only", "none"} {
		err := adminModeCheck(mode, "u", "p", false, adminSessionIdleDefault, adminSessionMaxDefault, false)
		if err == nil {
			t.Errorf("mode %q accepted", mode)
			continue
		}
		for _, want := range []string{"--admin.auth-mode", `"basic"`, `"session-totp"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("mode %q: %q does not name %s", mode, err, want)
			}
		}
	}
}

func TestAdminAuthModeBasicRefusesTheSessionSettings(t *testing.T) {
	for _, c := range []struct {
		name  string
		idle  time.Duration
		max   time.Duration
		http  bool
		names []string
	}{
		{"idle", time.Hour, adminSessionMaxDefault, false, []string{"--admin.session-idle"}},
		{"max", adminSessionIdleDefault, time.Hour, false, []string{"--admin.session-max"}},
		{"http", adminSessionIdleDefault, adminSessionMaxDefault, true, []string{"--admin.allow-insecure-http"}},
		{"idle zero", 0, adminSessionMaxDefault, false, []string{"--admin.session-idle"}},
		{"all three", time.Hour, time.Hour, true, []string{"--admin.session-idle", "--admin.session-max", "--admin.allow-insecure-http"}},
	} {
		err := adminModeCheck("basic", "u", "p", false, c.idle, c.max, c.http)
		if err == nil {
			t.Errorf("%s: basic with a session setting changed was accepted", c.name)
			continue
		}
		for _, want := range append(c.names, "--admin.auth-mode=session-totp") {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not name %s", c.name, err, want)
			}
		}
		// one paragraph (QA F1, the second trap): it says that the mode change alone is not enough; see
		// TestBasicRefusalIsOneActionableParagraph in authguard_mode_test.go
		if strings.Count(err.Error(), "\n") != 0 {
			t.Errorf("%s: not one paragraph: %q", c.name, err)
		}
	}
	// a setting changed in basic mode is refused even without credentials, and --insecure-no-auth does not excuse it
	if err := adminModeCheck("basic", "", "", true, time.Hour, adminSessionMaxDefault, false); err == nil {
		t.Error("--insecure-no-auth excused a session setting in basic mode")
	}
}

func TestAdminAuthModeSessionTOTPWithoutCredentialsRefuses(t *testing.T) {
	err := adminModeCheck("session-totp", "", "", false, adminSessionIdleDefault, adminSessionMaxDefault, false)
	if err == nil {
		t.Fatal("session-totp without credentials accepted")
	}
	for _, want := range []string{"--admin.auth-mode=session-totp", "--basic.username", "--basic.password", "BASIC_USERNAME", "BASIC_PASSWORD", "--admin.auth-mode=basic"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not name %s", err, want)
		}
	}
	if strings.Contains(err.Error(), "not served by this build") {
		t.Error("the refusal is the retired not-served gate, not the credentials sentence")
	}
	// the advice of the basic mode would mislead here: it must not point at --insecure-no-auth
	if strings.Contains(err.Error(), "pass --insecure-no-auth") {
		t.Errorf("the sentence recommends --insecure-no-auth: %q", err)
	}
}

func TestAdminAuthModeSessionTOTPWithInsecureNoAuthRefuses(t *testing.T) {
	for _, creds := range [][2]string{{"", ""}, {"u", "p"}} {
		err := adminModeCheck("session-totp", creds[0], creds[1], true, adminSessionIdleDefault, adminSessionMaxDefault, false)
		if err == nil {
			t.Fatalf("session-totp with --insecure-no-auth (credentials %q) accepted", creds)
		}
		for _, want := range []string{"--admin.auth-mode=session-totp", "--insecure-no-auth", "OVPN_INSECURE_NO_AUTH", "BASIC_USERNAME", "BASIC_PASSWORD"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q does not name %s", err, want)
			}
		}
		if strings.Contains(err.Error(), "not served by this build") {
			t.Error("the refusal is the retired not-served gate")
		}
	}
}

func TestAdminAuthModeSessionTOTPRefusesNonPositiveLimits(t *testing.T) {
	if err := adminModeCheck("session-totp", "u", "p", false, 0, adminSessionMaxDefault, false); err == nil || !strings.Contains(err.Error(), "--admin.session-idle") {
		t.Errorf("idle 0: %v", err)
	}
	if err := adminModeCheck("session-totp", "u", "p", false, adminSessionIdleDefault, -time.Second, false); err == nil || !strings.Contains(err.Error(), "--admin.session-max") {
		t.Errorf("max -1s: %v", err)
	}
}

// 5b replaced the gate of 5a: a valid session-totp configuration passes every refusal and the mode serves. This is
// the test 5a marked as the one 5b edits; it keeps its place and now asserts the opposite of what it asserted.
func TestAdminAuthModeSessionTOTPValidConfigIsAccepted(t *testing.T) {
	for _, allowHTTP := range []bool{false, true} {
		if err := adminModeCheck("session-totp", "u", "p", false, adminSessionIdleDefault, adminSessionMaxDefault, allowHTTP); err != nil {
			t.Errorf("a valid session-totp configuration (allow-insecure-http=%v) is refused: %v", allowHTTP, err)
		}
	}
}

// The self-test reports a panel that would refuse to start as a FAIL line. The report keeps its checks (credentials stays one of them).
func TestAdminAuthModeSelfTestReportsTheRefusal(t *testing.T) {
	oldMode, oldIdle, oldUser, oldPass, oldNoAuth := adminAuthMode, adminSessionIdle, *basicUsername, *basicPassword, *insecureNoAuth
	defer func() {
		adminAuthMode, adminSessionIdle, *basicUsername, *basicPassword, *insecureNoAuth = oldMode, oldIdle, oldUser, oldPass, oldNoAuth
	}()
	s := &selfTest{}

	adminAuthMode, adminSessionIdle, *basicUsername, *basicPassword, *insecureNoAuth = "basic", adminSessionIdleDefault, "u", "p", false
	if st, detail := s.checkCredentials(); st != selfTestPass {
		t.Errorf("default mode: %s %q", st, detail)
	}
	adminAuthMode = "session-totp"
	*insecureNoAuth = true
	if st, detail := s.checkCredentials(); st != selfTestFail || !strings.Contains(detail, "would refuse to start") || !strings.Contains(detail, "--insecure-no-auth") {
		t.Errorf("session-totp with --insecure-no-auth: %s %q", st, detail)
	}
	adminAuthMode, *insecureNoAuth, adminSessionIdle = "basic", false, time.Hour
	if st, detail := s.checkCredentials(); st != selfTestFail || !strings.Contains(detail, "--admin.session-idle") {
		t.Errorf("basic with --admin.session-idle: %s %q", st, detail)
	}
	adminAuthMode = "nonsense"
	adminSessionIdle = adminSessionIdleDefault
	if st, detail := s.checkCredentials(); st != selfTestFail || !strings.Contains(detail, `"session-totp"`) {
		t.Errorf("unknown mode: %s %q", st, detail)
	}
}
