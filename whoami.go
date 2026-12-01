package main

// The "who is this" value of a request (SPEC D5).
//
// The auth chain puts one value in the request context: the kind of proof (a login session or the
// password-only Basic comparison) and the user name. The two admin gates (auditEndpointGate,
// certAdminGate) and the audit actor read that value and nothing else decides who a request is.
//
// This file is also the only place outside the authenticators (basicAuthMiddleware, the lock key of
// authGuard.middleware, which runs before any proof exists) that looks at the Basic header. In mode
// "basic" the gates keep their present second comparison, here, unchanged. In mode "session-totp" that
// comparison is switched off: the gates accept kind "session" only, and a Basic header is not read.
//
// syncauth.go is not part of this: it reads "Authorization: Bearer" for the slave token on purpose.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
)

type authKind string

const (
	// authKindSession: the request carries a valid login session (password, code, cookie).
	authKindSession authKind = "session"
	// authKindBasic: the request passed the Basic comparison on a password-only path.
	authKindBasic authKind = "basic"
)

// authWho is the value in the request context.
type authWho struct {
	Kind authKind
	User string
}

type authWhoKey struct{}

// actor is the audit actor string of a proven request: "session:<user>" or "basic-auth:<user>".
func (w authWho) actor() string {
	if w.Kind == authKindSession {
		return "session:" + w.User
	}
	return "basic-auth:" + w.User
}

// withAuthWho returns r with the who-is-this value in its context. Only the authenticators call it, after
// they proved the request.
func withAuthWho(r *http.Request, kind authKind, user string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authWhoKey{}, authWho{Kind: kind, User: user}))
}

// authWhoFrom is the value an authenticator put in the context, if one did.
func authWhoFrom(r *http.Request) (authWho, bool) {
	w, ok := r.Context().Value(authWhoKey{}).(authWho)
	return w, ok
}

// adminSessionMode is true in mode "session-totp". It is false until the mode switch (SPEC D1) sets it at
// start; nothing sets it yet, so the panel is in mode "basic" and behaves as before.
var adminSessionMode bool

// auditAdminProven is the answer of the admin gates: true for a request the auth chain vouched for as a
// session; in mode "basic" also for one that carries exactly the configured credentials (the second
// comparison, unchanged). In mode "session-totp" a Basic request is never accepted here.
func auditAdminProven(r *http.Request) bool {
	if w, ok := authWhoFrom(r); ok && w.Kind == authKindSession {
		return true
	}
	if adminSessionMode {
		return false
	}
	return basicHeaderProven(r)
}

// auditActor names the actor of a request: "session:<user>" for a session, "basic-auth:<user>" for a
// request that proved the configured credentials, "unverified:<user>" for a Basic user name that nothing
// checked (the panel runs without credentials), "system" for none of these. The source says where it came from.
func auditActor(r *http.Request) string {
	if w, ok := authWhoFrom(r); ok {
		if w.Kind == authKindSession {
			return w.actor()
		}
		if adminSessionMode {
			return w.actor() // vouched for by the Basic middleware on a password-only path
		}
	}
	if adminSessionMode {
		return adminAuditSystemActor
	}
	if user, _, ok := r.BasicAuth(); ok && user != "" {
		if basicHeaderProven(r) {
			return authWho{Kind: authKindBasic, User: user}.actor()
		}
		return adminAuditUnauthActorMark + user
	}
	return adminAuditSystemActor
}

// basicHeaderProven: the request carries exactly the configured credentials. It is the same comparison as
// the middleware makes (hashed first, constant time), repeated so that a gate does not rest on the
// middleware alone. Mode "basic" only.
func basicHeaderProven(r *http.Request) bool {
	if !auditAdminConfigured() {
		return false
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	wantUser, wantPass := sha256.Sum256([]byte(*basicUsername)), sha256.Sum256([]byte(*basicPassword))
	gotUser, gotPass := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(gotUser[:], wantUser[:])&subtle.ConstantTimeCompare(gotPass[:], wantPass[:]) == 1
}

// requestCredentialSecrets lists whatever the request carried as credentials, so that the trail keeps it
// out of a record whatever the detail says. It is redaction and says nothing about who the request is, and
// it covers a Basic or Bearer header in either mode.
func requestCredentialSecrets(r *http.Request) []string {
	var secrets []string
	if _, pass, has := r.BasicAuth(); has {
		secrets = append(secrets, pass)
	}
	if h := r.Header.Get("Authorization"); h != "" {
		secrets = append(secrets, h)
		if _, tok, found := strings.Cut(h, " "); found {
			secrets = append(secrets, tok)
		}
	}
	return secrets
}
