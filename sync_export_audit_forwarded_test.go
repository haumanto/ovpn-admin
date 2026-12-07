package main

// The sync export records of the admin audit trail and the forwarded address.
//
// Behind the sync proxy (docker-compose.sync-proxy.yaml) every sync reaches the panel from 127.0.0.1, so the record's source is
// the proxy for every slave and for anyone else. auditSource must stay the TCP peer (a direct caller could write anything into
// X-Forwarded-For); the two sync export handlers add the address the lock and the alerts use to the DETAIL, and only when it
// differs from the peer, so that a direct caller's record keeps its shape.

import (
	"net/http"
	"strings"
	"testing"
)

const (
	syncFwdPKIDetail = "PKI archive served to the caller [caller-release=none]" // no X-OVPN-Release is sent by these requests
	syncFwdCCDDetail = "client-config-dir archive served to the caller"
)

type syncFwdCase struct {
	name, archive, path, served string
}

var syncFwdCases = []syncFwdCase{
	{"PKI", "PKI", certsPath, syncFwdPKIDetail},
	{"CCD", "CCD", ccdPath, syncFwdCCDDetail},
}

func syncFwdRig(t *testing.T, proxy bool) *alSync {
	t.Helper()
	r := newAlRig(t, alOpts{proxy: proxy})
	oAdmin := syncMaster(t)
	setFlag(t, masterAllowInsecureHTTP, true) // lets a test name a non-loopback peer
	return &alSync{alRig: r, oAdmin: oAdmin}
}

// syncFwdRecord is the one ok record the request wrote.
func syncFwdRecord(t *testing.T, s *alSync) adminAuditRecord {
	t.Helper()
	rows := syncExportRows(s)
	if len(rows) != 1 {
		t.Fatalf("%d sync export records, want exactly 1: %+v", len(rows), rows)
	}
	if rows[0].Result != adminAuditResultOK {
		t.Fatalf("record is not an ok one: %+v", rows[0])
	}
	return rows[0]
}

// a trusted X-Forwarded-For from the proxy (a loopback peer): the record's source stays the peer, its detail names the caller.
func TestSyncExportAuditNamesTheForwardedAddress(t *testing.T) {
	for _, c := range syncFwdCases {
		t.Run(c.name, func(t *testing.T) {
			s := syncFwdRig(t, true)
			rec := callHandler(s.handler(c.archive), syncRequest(c.path, "127.0.0.1:4000",
				map[string]string{"X-OVPN-Token": syncTestToken, "X-Forwarded-For": "203.0.113.10"}))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
			row := syncFwdRecord(t, s)
			if row.Source != "127.0.0.1" {
				t.Errorf("source %q: auditSource must stay the TCP peer", row.Source)
			}
			if want := c.served + " (forwarded for 203.0.113.10)"; row.Detail != want {
				t.Errorf("detail %q, want %q", row.Detail, want)
			}
		})
	}
}

// the last value is the one the nearest proxy appended, the same one the lock and the alerts use; IPv6 is written in its short form.
func TestSyncExportAuditForwardedAddressIsTheLastValue(t *testing.T) {
	for _, c := range []struct{ xff, want string }{
		{"198.51.100.99, 203.0.113.10", "203.0.113.10"},
		{"2001:db8:0:0:0:0:0:7", "2001:db8::7"},
		{"::ffff:203.0.113.10", "203.0.113.10"},
	} {
		s := syncFwdRig(t, true)
		callHandler(s.handler("PKI"), syncRequest(certsPath, "127.0.0.1:4000",
			map[string]string{"X-OVPN-Token": syncTestToken, "X-Forwarded-For": c.xff}))
		row := syncFwdRecord(t, s)
		if want := syncFwdPKIDetail + " (forwarded for " + c.want + ")"; row.Detail != want {
			t.Errorf("X-Forwarded-For %q: detail %q, want %q", c.xff, row.Detail, want)
		}
	}
}

// no header: the record has the shape it always had, with the proxy trust on and off.
func TestSyncExportAuditWithoutTheHeaderKeepsItsShape(t *testing.T) {
	for _, proxy := range []bool{true, false} {
		for _, c := range syncFwdCases {
			s := syncFwdRig(t, proxy)
			rec := callHandler(s.handler(c.archive), syncRequest(c.path, "127.0.0.1:4000", map[string]string{"X-OVPN-Token": syncTestToken}))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s proxy=%v: status %d", c.name, proxy, rec.Code)
			}
			row := syncFwdRecord(t, s)
			if row.Detail != c.served || row.Source != "127.0.0.1" {
				t.Errorf("%s proxy=%v: source %q detail %q, want 127.0.0.1 and %q", c.name, proxy, row.Source, row.Detail, c.served)
			}
		}
	}
}

// a header that is the peer itself adds nothing: the detail names an address only when it differs from the source.
func TestSyncExportAuditForwardedAddressEqualToThePeerAddsNothing(t *testing.T) {
	s := syncFwdRig(t, true)
	callHandler(s.handler("CCD"), syncRequest(ccdPath, "198.51.100.20:4000",
		map[string]string{"X-OVPN-Token": syncTestToken, "X-Forwarded-For": "198.51.100.20"}))
	if row := syncFwdRecord(t, s); row.Detail != syncFwdCCDDetail || row.Source != "198.51.100.20" {
		t.Errorf("source %q detail %q", row.Source, row.Detail)
	}
}

// Without --admin.trust-proxy the header is not read: a direct caller cannot put an address of its choice into the detail, and
// the source is the peer. With the trust on, the source is still the peer, never the header: auditSource was not changed.
func TestSyncExportAuditDirectCallerCannotForgeTheTrail(t *testing.T) {
	for _, proxy := range []bool{false, true} {
		s := syncFwdRig(t, proxy)
		callHandler(s.handler("PKI"), syncRequest(certsPath, "198.51.100.20:4000",
			map[string]string{"X-OVPN-Token": syncTestToken, "X-Forwarded-For": "10.9.9.9"}))
		row := syncFwdRecord(t, s)
		if row.Source != "198.51.100.20" {
			t.Errorf("proxy=%v: source %q, want the peer 198.51.100.20: the header must never become the source", proxy, row.Source)
		}
		if !proxy && row.Detail != syncFwdPKIDetail {
			t.Errorf("proxy off: detail %q, want %q (the header is not read)", row.Detail, syncFwdPKIDetail)
		}
		if proxy && !strings.HasSuffix(row.Detail, "(forwarded for 10.9.9.9)") {
			t.Errorf("proxy on: detail %q does not name the forwarded address", row.Detail)
		}
	}
}

// auditSource itself: the peer, whatever the request says.
func TestAuditSourceIgnoresXForwardedFor(t *testing.T) {
	req := syncRequest(certsPath, "198.51.100.20:4000", map[string]string{"X-Forwarded-For": "10.9.9.9"})
	if got := auditSource(req); got != "198.51.100.20" {
		t.Errorf("auditSource = %q, want 198.51.100.20", got)
	}
}
