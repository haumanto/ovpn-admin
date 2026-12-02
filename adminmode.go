package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/alecthomas/kingpin/v2"
)

// D1 of the v0.3.0 TOTP work: one switch, two modes, default unchanged.
//
//   - --admin.auth-mode basic (default): the panel answers exactly as it did before this file existed.
//   - --admin.auth-mode session-totp: the second factor for the operator's panel login (adminsession.go, adminlogin.go).
//
// The other three settings belong to session-totp (D2, D9). They are declared here so that setting one of them in
// `basic` mode is a refusal at start rather than a silent no-op. validateAdminAuthMode is the one refusal function;
// main() calls it with the others ("the refusals come first") and the self-test reads it, so a panel that would
// refuse to start is a FAIL line there.

const (
	adminAuthModeBasic       = "basic"
	adminAuthModeSessionTOTP = "session-totp"

	adminSessionIdleDefault = 30 * time.Minute
	adminSessionMaxDefault  = 12 * time.Hour
)

// The values are set here as well as by .Default(): the flags are parsed by main() only, and a value that is read
// without a parse (the self-test of a test binary, a helper that calls a handler) must be the default, not a zero.
var (
	adminAuthMode          = adminAuthModeBasic
	adminSessionIdle       = adminSessionIdleDefault
	adminSessionMax        = adminSessionMaxDefault
	adminAllowInsecureHTTP = false
)

func init() {
	kingpin.Flag("admin.auth-mode", "how the operator logs in to the panel: basic (HTTP Basic Auth, as before) or session-totp (password plus a TOTP code, then a login session; the way back is basic and a restart) (default basic)").Default(adminAuthModeBasic).Envar("OVPN_ADMIN_AUTH_MODE").StringVar(&adminAuthMode)
	kingpin.Flag("admin.session-idle", "session-totp only: a session with no request for this long ends (default 30m). Refused at start with --admin.auth-mode=basic when changed").Default(adminSessionIdleDefault.String()).Envar("OVPN_ADMIN_SESSION_IDLE").DurationVar(&adminSessionIdle)
	kingpin.Flag("admin.session-max", "session-totp only: a session ends this long after the login, however busy it is (default 12h). Refused at start with --admin.auth-mode=basic when changed").Default(adminSessionMaxDefault.String()).Envar("OVPN_ADMIN_SESSION_MAX").DurationVar(&adminSessionMax)
	kingpin.Flag("admin.allow-insecure-http", "session-totp only: accept the login and the session cookie over plain HTTP from a non-loopback address, for a lab (default false). Refused at start with --admin.auth-mode=basic when set").Default("false").Envar("OVPN_ADMIN_ALLOW_INSECURE_HTTP").BoolVar(&adminAllowInsecureHTTP)
}

// validateAdminAuthMode refuses the configurations that make no sense. It performs no I/O and starts nothing.
// It runs after validateBasicAuthConfig (half of the credentials) and before validateNoAuthConfig, so that a
// session-totp panel without credentials gets the sentence that names its own fix and not the --insecure-no-auth
// advice of the basic mode.
func validateAdminAuthMode(mode, username, password string, insecureNoAuth bool, idle, max time.Duration, allowInsecureHTTP bool) error {
	switch mode {
	case adminAuthModeBasic:
		var set, setEnv []string
		if idle != adminSessionIdleDefault {
			set = append(set, "--admin.session-idle")
			setEnv = append(setEnv, "--admin.session-idle (OVPN_ADMIN_SESSION_IDLE)")
		}
		if max != adminSessionMaxDefault {
			set = append(set, "--admin.session-max")
			setEnv = append(setEnv, "--admin.session-max (OVPN_ADMIN_SESSION_MAX)")
		}
		if allowInsecureHTTP {
			set = append(set, "--admin.allow-insecure-http")
			setEnv = append(setEnv, "--admin.allow-insecure-http (OVPN_ADMIN_ALLOW_INSECURE_HTTP)")
		}
		if len(set) > 0 {
			// One paragraph for an operator who is locked out and following the way back (README, UPGRADING). It must
			// say that the mode change alone is not enough, which settings still stand in the way, and what is true of
			// the lock afterwards. Do not shorten it back to a flag list.
			return fmt.Errorf("the panel is in mode basic (--admin.auth-mode=basic) and %s still set, so it does not start: "+
				"those settings belong to session-totp and do nothing in basic. Changing the mode is not enough on its own. "+
				"To get back in with the panel password: remove %s from the command line or the environment, then start again "+
				"(or set --admin.auth-mode=session-totp, OVPN_ADMIN_AUTH_MODE, to keep them). "+
				"A login lock earned with wrong codes in session-totp does not carry over into mode basic; "+
				"a lock earned by wrong HTTP Basic passwords still holds for the time the 429 answer names (Retry-After), "+
				"and a source inside --admin.allow-cidr is never locked",
				joinFlagNames(set), strings.Join(setEnv, ", "))
		}
		return nil
	case adminAuthModeSessionTOTP:
		if insecureNoAuth {
			return errors.New("--admin.auth-mode=session-totp and --insecure-no-auth cannot be used together: " +
				"a login with a second factor needs a password to protect; remove --insecure-no-auth (OVPN_INSECURE_NO_AUTH) and set BASIC_USERNAME and BASIC_PASSWORD")
		}
		if username == "" && password == "" {
			return errors.New("--admin.auth-mode=session-totp needs the panel password: --basic.username and --basic.password are both empty, " +
				"set both (BASIC_USERNAME and BASIC_PASSWORD) or set --admin.auth-mode=basic")
		}
		if idle <= 0 {
			return errors.New("--admin.session-idle must be longer than zero")
		}
		if max <= 0 {
			return errors.New("--admin.session-max must be longer than zero")
		}
		return nil
	}
	return fmt.Errorf("--admin.auth-mode=%q is not a mode: the two values are %q (HTTP Basic Auth, the default) and %q (password plus TOTP code, then a session)",
		mode, adminAuthModeBasic, adminAuthModeSessionTOTP)
}

func joinFlagNames(names []string) string {
	out := ""
	for i, n := range names {
		switch {
		case i == 0:
			out = n
		case i == len(names)-1:
			out += " and " + n
		default:
			out += ", " + n
		}
	}
	if len(names) > 1 {
		out += " are"
	} else {
		out += " is"
	}
	return out
}

// validateAdminAuthModeFromFlags is validateAdminAuthMode on the flags of this process.
func validateAdminAuthModeFromFlags() error {
	return validateAdminAuthMode(adminAuthMode, *basicUsername, *basicPassword, *insecureNoAuth,
		adminSessionIdle, adminSessionMax, adminAllowInsecureHTTP)
}
