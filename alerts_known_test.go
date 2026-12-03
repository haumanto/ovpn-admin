package main

// A known source is forgotten when it has been unused for 90 days, and not before (design: "a known source unused for
// 90 days is forgotten"). Use renews it: `last` is saved when the stored value is more than a day old.

import (
	"testing"
	"time"
)

func TestAlertsKnownSourceIsForgottenAfterNinetyDaysUnused(t *testing.T) {
	const day = 24 * time.Hour
	addr := "203.0.113.7:4000"

	t.Run("89 days: still known, 90 days: forgotten", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		h := r.basicChain()
		r.login(h, addr)
		if got := r.sent(); len(got) != 1 {
			t.Fatalf("first login: %q", got)
		}
		r.clock.advance(89 * day)
		r.login(h, addr)
		if got := r.sent(); len(got) != 1 {
			t.Fatalf("a source unused for 89 days fired: %q", got[1:])
		}
		// that use renewed it: 89 more days is fine, because it was used 89 days ago, not 178
		r.clock.advance(89 * day)
		r.login(h, addr)
		if got := r.sent(); len(got) != 1 {
			t.Fatalf("use did not renew the source: %q", got[1:])
		}
		r.clock.advance(90 * day)
		r.login(h, addr)
		got := r.sent()
		if len(got) != 2 || got[1] != alLoginLine("203.0.113.7", 0) {
			t.Fatalf("a source unused for 90 days must fire again, with the forgotten one not counted:\n%q", got)
		}
	})

	t.Run("the sync lists forget the same way, one per archive", func(t *testing.T) {
		s := newAlSync(t)
		s.get("PKI", "198.51.100.9")
		s.get("CCD", "198.51.100.9")
		s.clock.advance(90 * day)
		s.get("PKI", "198.51.100.9")
		if got := s.sentWith("ovpn-admin: sync archive (PKI)"); len(got) != 2 {
			t.Fatalf("PKI after 90 days: %q", got)
		}
		// the CCD list was not touched by the PKI request: it is forgotten on its own use
		s.get("CCD", "198.51.100.9")
		if got := s.sentWith("ovpn-admin: sync archive (CCD)"); len(got) != 2 {
			t.Fatalf("CCD after 90 days: %q", got)
		}
	})
}
