package main

// The format of a lock key (Auditor residual 2). The behaviour tests are in authguard_keyspace_test.go; these name the
// parser the fix added (parseLockKey) and pin the two shapes.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestLockKeyShapesAreDisjointForAnyUserName(t *testing.T) {
	src := "198.51.100.1"
	users := []string{"admin", "", "ops", "alice", "session-totp", "session-totp\x00", "session-totp|", "|", "a|b",
		"session-totp\x00admin", "session-totp\x00session-totp\x00admin", "session-totp|0123456789abcdef", "\x00admin"}
	basicKeys, sessionKeys := map[string]string{}, map[string]string{}
	for _, u := range users {
		b, s := lockKeyIn("", src, u), lockKeyIn(sessionKeySpace, src, u)
		basicKeys[b], sessionKeys[s] = u, u
		if _, space, ok := parseLockKey(b); !ok || space != "" {
			t.Errorf("basic key of %q = %q parses as space %q ok %v, want basic", u, b, space, ok)
		}
		if _, space, ok := parseLockKey(s); !ok || space != sessionKeySpace {
			t.Errorf("session key of %q = %q parses as space %q ok %v, want %q", u, s, space, ok, sessionKeySpace)
		}
		if !validSourceKey(b) || !validSourceKey(s) {
			t.Errorf("a key of %q is not valid for load(): %q %q", u, b, s)
		}
	}
	for k, u := range basicKeys {
		if su, clash := sessionKeys[k]; clash {
			t.Errorf("basic user %q and session user %q have the same key %q", u, su, k)
		}
	}
	// The old collision, by name: the basic preimage of a session key of the old scheme.
	for _, u := range []string{"admin", "alice", "ops"} {
		if lockKeyIn("", src, "session-totp\x00"+u) == lockKeyIn(sessionKeySpace, src, u) {
			t.Errorf("the basic name aimed at the session key of %q still collides", u)
		}
	}
}

func TestLockKeyFormats(t *testing.T) {
	sum := sha256.Sum256([]byte("admin"))
	h := hex.EncodeToString(sum[:8])
	if got, want := lockKeyIn("", "198.51.100.1", "admin"), "198.51.100.1|"+h; got != want {
		t.Errorf("basic key %q, want the v0.2.1 form %q", got, want)
	}
	if got, want := lockKeyIn(sessionKeySpace, "198.51.100.1", "admin"), "198.51.100.1|session-totp|"+h; got != want {
		t.Errorf("session key %q, want %q", got, want)
	}
	for _, good := range []string{"198.51.100.1|" + h, "unknown|" + h, "2001:db8::1|" + h, "198.51.100.1|session-totp|" + h, "unknown|session-totp|" + h} {
		if !validSourceKey(good) {
			t.Errorf("a good key is refused: %q", good)
		}
	}
	for _, bad := range []string{"", "198.51.100.1", "198.51.100.1|", "198.51.100.1|" + h[:15], "198.51.100.1|session-totp", "198.51.100.1|session-totp|",
		"198.51.100.1|session-totp|" + h[:15], "198.51.100.1|other|" + h, "198.51.100.1|session-totp|" + h + "|x", "198.51.100.1||" + h,
		"not-an-address|" + h, "not-an-address|session-totp|" + h, "198.51.100.1|" + strings.ToUpper("session-totp") + "|" + h, "198.51.100.1|session-totp|zzzzzzzzzzzzzzzz"} {
		if validSourceKey(bad) {
			t.Errorf("a bad key is accepted: %q", bad)
		}
	}
	if keySource("198.51.100.1|session-totp|"+h) != "198.51.100.1" || keySource("198.51.100.1|"+h) != "198.51.100.1" {
		t.Error("keySource no longer yields the address of both shapes")
	}
}
