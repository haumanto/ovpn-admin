package main

// The audit names of mode session-totp (SPEC D10). No change to the record format (F12): these are new action
// names, written with the writer that already exists (adminAuditLog.Record) and the redaction list that already
// exists (the secrets argument of Record, F28). There is no second writer and no second list.
//
//	auth.totp.unenrolled     at start, mode on, no secret                                    not throttled
//	auth.totp.enroll         enrollment or re-enrollment, ok and fail                        not throttled
//	auth.session.login.ok    every successful login; "totp" or "recovery" in the detail      NOT throttled
//	auth.session.login.fail  wrong password or user name, wrong setup code                   throttled, F13
//	auth.totp.fail           password right, code wrong, replayed or drifted (detail says)   NOT throttled
//	auth.totp.locked         the ceiling stopped code checking                               not throttled
//	auth.recovery.used       a recovery code was consumed; the detail holds how many remain  not throttled
//	auth.session.logout      Log out                                                         not throttled
//	auth.transport.refused   a request refused by the transport rule (426)                   throttled, the refusal recorder
//
// The throttles differ on purpose and are not to be made equal. A code failure is affordable unthrottled because the
// ceiling (D8 rule 2) bounds it: at most authCeilingAttempts of them per window, then auth.totp.locked. A password
// failure is throttled by the existing rule (one line per source per adminAuditLoginFailWindow, the next line says how
// many were left out) because nothing bounds a flood of them from different source addresses. The one place the
// ceiling does not bound a code failure is a wrong RECOVERY code during a stop (it is still checked, and not counted):
// there auth.totp.fail takes the throttle too, for the reason the unthrottled rule rests on.
//
// WHICH FACTOR FAILED goes into the detail and nowhere else. The HTTP answer says nothing about it (D3): the owner
// learns it from the trail, the attacker does not learn it from the wire.
//
// NO CODE IS EVER WRITTEN. The details below are fixed texts and the kind of failure; no function here is handed a
// code to put in a line. As a second line of defence every submitted value (the six-digit code or recovery code, the
// setup code, the password) goes to Record in its secrets list, so that it is masked even if a later change lets one
// reach a detail, a target or an actor. Values shorter than auditMinSecretLen are not listed: a code that short is
// not any code of this panel, and masking "a" would only garble the line.

import (
	"fmt"
	"strings"

	log "github.com/sirupsen/logrus"
)

const (
	auditActTOTPUnenrolled   = "auth.totp.unenrolled"
	auditActTOTPEnroll       = "auth.totp.enroll"
	auditActSessionLoginOK   = "auth.session.login.ok"
	auditActSessionLoginFail = "auth.session.login.fail"
	auditActTOTPFail         = "auth.totp.fail"
	auditActTOTPLocked       = "auth.totp.locked"
	auditActRecoveryUsed     = "auth.recovery.used"
	auditActSessionLogout    = "auth.session.logout"
	auditActTransportRefused = "auth.transport.refused"

	auditMinSecretLen = 6

	auditTOTPTarget = "totp"

	// adminAuditRequiredLoginBody is the answer of a login (or an enrollment that would have started a session) whose
	// audit line could not be written while --admin-audit.required is on. Nothing was issued. It is only ever sent to
	// someone who passed both factors, so it can say what happened.
	adminAuditRequiredLoginBody = "Login refused: its audit record could not be written and --admin-audit.required is on. No session was started. The reason is in the panel's log.\n"
	adminAuditRecoverySpentNote = "The recovery code you used is spent. "
)

// auditSecrets is the list given to the writer for the values a request submitted. See the note at the top.
func auditSecrets(values ...string) []string {
	var out []string
	add := func(s string) {
		if len(s) >= auditMinSecretLen {
			out = append(out, s)
		}
	}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if len(v) < auditMinSecretLen {
			continue
		}
		add(v)
		// the forms the panel reads a typed value as: a recovery code grouped, a setup code without its hyphens
		if n := normalizeRecoveryCode(v); n != v {
			add(n)
		}
		if n := normalizeSetupCode(v); n != v {
			add(n)
		}
		if n, ok := normalizeTOTPCode(v); ok && n != v {
			add(n)
		}
	}
	return out
}

// recordTOTPLine writes one line of D10 with the writer of the trail. A trail that is not configured (a unit test of
// something else) is no error. The error is the writer's: the line is NOT in the file.
func recordTOTPLine(actor, action, target, src string, ok bool, detail string, secrets []string) error {
	if adminAudit == nil {
		return nil
	}
	result := adminAuditResultFail
	if ok {
		result = adminAuditResultOK
	}
	if _, err := adminAudit.Record(actor, action, target, src, result, detail, secrets...); err != nil {
		log.Errorf("admin audit: %s %s was NOT recorded: %v", action, result, err)
		return err
	}
	return nil
}

// recordTOTPLineThrottled is recordTOTPLine under the existing rule of F13: one line per source per
// adminAuditLoginFailWindow, and the next one says how many were left out. The throttle is the one the trail already
// has (a.throttle, with its cap on keys); the key carries the action so that a flood of one action does not hide the
// other.
func recordTOTPLineThrottled(actor, action, target, src, detail string, secrets []string) {
	if adminAudit == nil {
		return
	}
	rec, skipped := adminAudit.throttle.shouldRecordFail(action+"\x00"+src, adminAudit.now())
	if !rec {
		return
	}
	if skipped > 0 {
		detail = fmt.Sprintf("%s; %d more from this source in the last %s not recorded", detail, skipped, adminAuditLoginFailWindow)
	}
	_ = recordTOTPLine(actor, action, target, src, false, detail, secrets)
}

// sessionActor is the actor of a user who holds, or is just being given, a login session.
func sessionActor(user string) string {
	return authWho{Kind: authKindSession, User: auditText(user, 64, nil)}.actor()
}

// claimedActor is the actor of someone whose identity this line does not prove: a failed login says what was typed.
func claimedActor(user string) string { return adminAuditUnauthActorMark + auditText(user, 64, nil) }

// codeFailureDetail says which way a code failed, for auth.totp.fail and the enrollment lines. A six-digit code is
// told wrong, replayed or drifted by the checker; anything else was offered as a recovery code and is only "not
// accepted" (wrong, or already used: the panel does not say, on purpose).
func codeFailureDetail(sixDigits bool, res totpResult) string {
	if !sixDigits {
		return "recovery code not accepted (wrong, or already used)"
	}
	return res.Detail()
}

// auditLoginFailure writes the line of a login that was refused for a wrong factor (D10). credsOK is the user name
// and password together; the code was wrong or replayed or drifted whenever credsOK is true and this is called.
func (sa *sessionAuth) auditLoginFailure(user, pass, code, src string, credsOK, enrolled, sixDigits bool, f secondFactorResult) {
	secrets := auditSecrets(code, pass)
	switch {
	case !credsOK:
		detail := "user name or password rejected"
		if f.res.ClockHint() {
			// the answer to the caller is the generic text (the hint is only for a request whose password was right);
			// the operator still sees that the code was a near miss in time
			detail += "; the code also failed: " + f.res.Detail()
		}
		recordTOTPLineThrottled(claimedActor(user), auditActSessionLoginFail, user, src, detail, secrets)
	case !enrolled:
		// there is no code to guess before an enrollment, so this is a password-only event and not a code failure
		recordTOTPLineThrottled(claimedActor(user), auditActSessionLoginFail, user, src,
			"password right, but no second factor is enrolled: the panel is closed until it is", secrets)
	default:
		detail := codeFailureDetail(sixDigits, f.res)
		if !sixDigits && sa.guard != nil {
			if stopped, _ := sa.guard.ceilingStopped(); stopped {
				// a recovery code is still checked during a stop and is not counted: nothing bounds these, so they take the throttle
				recordTOTPLineThrottled(claimedActor(user), auditActTOTPFail, user, src, detail, secrets)
				return
			}
		}
		_ = recordTOTPLine(claimedActor(user), auditActTOTPFail, user, src, false, detail, secrets)
	}
}

// auditRecoveryUsed writes auth.recovery.used: the code was consumed, and the detail says how many are left.
func (sa *sessionAuth) auditRecoveryUsed(user, src, where string, remaining int, secrets []string) error {
	return recordTOTPLine(sessionActor(user), auditActRecoveryUsed, user, src, true,
		fmt.Sprintf("recovery code used %s; %s remaining", where, plural(remaining, "recovery code")), secrets)
}

// enrollActor is the actor of a line about a begun enrollment: a re-enrollment is the logged-in operator's, a
// bootstrap enrollment has no session yet and is only the claim of the ticket.
func enrollActor(tk enrollTicket) string {
	if tk.reenroll {
		return sessionActor(tk.user)
	}
	return claimedActor(tk.user)
}
