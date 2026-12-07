package main

// T13, T19 and T22 to T24 of the anomaly alerts: signal 2, a sync archive sent to an address that is not known for it.
// What counts as delivered is what the counting writer measured on the response http.ServeFile wrote, not the audit
// row and not the fact that ServeFile returned: complete, nothing, or part. The tests drive the real sync handlers.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	alPKIAction  = "Not your slave? Change OVPN_MASTER_TOKEN; every client key was in it."
	alCCDAction  = "Not your slave? Change OVPN_MASTER_TOKEN; whoever holds it can take the PKI archive too."
	alPKIPartEnd = "Not your slave? Change OVPN_MASTER_TOKEN; treat every client key as copied."
)

func alServedLine(archive, addr string, known int) string {
	action := alPKIAction
	if archive == "CCD" {
		action = alCCDAction
	}
	return "ovpn-admin: sync archive (" + archive + ") served to a new source " + addr + " (" + fmtInt(known) + " known). " + action
}

func alPartLine(archive, addr string, known, bytes, status int) string {
	action := alPKIPartEnd
	if archive == "CCD" {
		action = alCCDAction
	}
	return "ovpn-admin: sync archive (" + archive + ") sent in part to a new source " + addr + " (" + fmtInt(known) + " known), " +
		fmtInt(bytes) + " bytes with status " + fmtInt(status) + ". " + action
}

var alToken = map[string]string{"X-OVPN-Token": syncTestToken}

// alSync is a master with servable archives, the alerts, and the way to ask for an archive from an address.
type alSync struct {
	*alRig
	oAdmin *OvpnAdmin
}

func newAlSync(t *testing.T) *alSync {
	t.Helper()
	r := newAlRig(t, alOpts{})
	oAdmin := syncMaster(t)
	setFlag(t, masterAllowInsecureHTTP, true) // plain HTTP from a non-loopback peer, so that a test can name any address
	return &alSync{alRig: r, oAdmin: oAdmin}
}

func (s *alSync) handler(archive string) http.HandlerFunc {
	if archive == "CCD" {
		return s.oAdmin.downloadCcdHandler
	}
	return s.oAdmin.downloadCertsHandler
}

func alPath(archive string) string {
	if archive == "CCD" {
		return ccdPath
	}
	return certsPath
}

// get is a plain GET with a good token, as a slave sends it.
func (s *alSync) get(archive, addr string, extra ...string) *httptest.ResponseRecorder {
	s.t.Helper()
	hdr := map[string]string{"X-OVPN-Token": syncTestToken}
	for i := 0; i+1 < len(extra); i += 2 {
		hdr[extra[i]] = extra[i+1]
	}
	return callHandler(s.handler(archive), syncRequest(alPath(archive), addr+":4000", hdr))
}

func (s *alSync) rangeGet(archive, addr string) *httptest.ResponseRecorder {
	return s.get(archive, addr, "Range", "bytes=0-0")
}

// alBreakingWriter is a connection that breaks after limit bytes.
type alBreakingWriter struct {
	hdr         http.Header
	code, n     int
	limit       int
	wroteHeader bool
}

func (w *alBreakingWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}

func (w *alBreakingWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader, w.code = true, code
	}
}

func (w *alBreakingWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	room := w.limit - w.n
	if room <= 0 {
		return 0, errors.New("broken pipe")
	}
	if len(p) > room {
		w.n += room
		return room, errors.New("broken pipe")
	}
	w.n += len(p)
	return len(p), nil
}

func syncExportRows(s *alSync) []adminAuditRecord {
	return d10Lines(s.t, s.trail, auditActSyncExport)
}

// T13: a served sync archive from a new address is one line that says PKI or CCD; a refused token is no line and nothing learned.
func TestAlertsT13ServedArchiveFromANewAddressFiresAndARefusedTokenDoesNot(t *testing.T) {
	s := newAlSync(t)
	if rec := s.get("PKI", "198.51.100.9"); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("PKI: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if got := s.sent(); len(got) != 1 || got[0] != alServedLine("PKI", "198.51.100.9", 0) {
		t.Fatalf("PKI line:\n got %q\nwant %q", got, alServedLine("PKI", "198.51.100.9", 0))
	}
	if rec := s.get("CCD", "198.51.100.9"); rec.Code != http.StatusOK {
		t.Fatalf("CCD: %d", rec.Code)
	}
	if got := s.sent(); len(got) != 2 || got[1] != alServedLine("CCD", "198.51.100.9", 0) {
		t.Fatalf("CCD line:\n got %q\nwant %q", got, alServedLine("CCD", "198.51.100.9", 0))
	}
	// the same slave again: nothing
	s.get("PKI", "198.51.100.9")
	s.get("CCD", "198.51.100.9")
	if got := s.sent(); len(got) != 2 {
		t.Errorf("a known source fired again: %q", got[2:])
	}
	// a refused token: no line, nothing learned, and no record of the alerts
	for _, arch := range []string{"PKI", "CCD"} {
		rec := callHandler(s.handler(arch), syncRequest(alPath(arch), "203.0.113.200:4000", map[string]string{"X-OVPN-Token": "wrong"}))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s with a wrong token: %d", arch, rec.Code)
		}
		rec = callHandler(s.handler(arch), syncRequest(alPath(arch), "203.0.113.200:4000", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s with no token: %d", arch, rec.Code)
		}
	}
	setFlag(t, masterAllowInsecureHTTP, false)
	if rec := callHandler(s.handler("PKI"), syncRequest(certsPath, "203.0.113.200:4000", alToken)); rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("plain HTTP: %d", rec.Code)
	}
	if got := s.sent(); len(got) != 2 {
		t.Errorf("a refused request fired: %q", got[2:])
	}
	for _, arch := range []string{"PKI", "CCD"} {
		if k := s.knownSync(arch); len(k) != 1 || k[0] != "198.51.100.9" {
			t.Errorf("%s known %v: a refused request was learned", arch, k)
		}
	}
	if n := len(s.notifyAbout("203.0.113.200")); n != 0 {
		t.Errorf("a refused request wrote %d alert.notify records", n)
	}
	recs := s.records(auditActAlertNotify)
	d10Check(t, recs[0], "system", auditActAlertNotify, alertSignalSync, "local", "ok", "archive=PKI source=198.51.100.9 complete")
}

// T19: what counts as delivered. Each from a new address with a good token.
func TestAlertsT19WhatCountsAsDelivered(t *testing.T) {
	s := newAlSync(t)
	rows := 0
	checkRows := func(when string) {
		t.Helper()
		got := syncExportRows(s)
		if len(got) != rows {
			t.Errorf("%s: %d sync.export rows, want %d: the row is written for every request that passed the gate, as today", when, len(got), rows)
		}
		for _, g := range got {
			if g.Result != "ok" || g.Detail != "PKI archive served to the caller [caller-release=none]" {
				t.Errorf("%s: sync.export row %+v is not the row of today", when, g)
			}
		}
	}

	// a HEAD: headers and no body: no line, no record, not learned; a full GET after it sends the ordinary line
	head := syncRequest(certsPath, "198.51.100.1:4000", alToken)
	head.Method = http.MethodHead
	if rec := callHandler(s.handler("PKI"), head); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	rows++
	if got := s.sent(); len(got) != 0 {
		t.Errorf("a HEAD fired: %q", got)
	}
	if n := len(s.notifyAbout("198.51.100.1")); n != 0 || len(s.knownSync("PKI")) != 0 {
		t.Errorf("a HEAD wrote %d records and learned %v", n, s.knownSync("PKI"))
	}
	checkRows("after the HEAD")
	if rec := s.get("PKI", "198.51.100.1"); rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	rows++
	if got := s.sent(); len(got) != 1 || got[0] != alServedLine("PKI", "198.51.100.1", 0) {
		t.Errorf("the full GET after a HEAD: %q", got)
	}

	// a 304: nothing handed over
	ims := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	if rec := s.get("PKI", "198.51.100.2", "If-Modified-Since", ims); rec.Code != http.StatusNotModified {
		t.Fatalf("If-Modified-Since: %d, want 304", rec.Code)
	}
	rows++
	if got := s.sent(); len(got) != 1 {
		t.Errorf("a 304 fired: %q", got[1:])
	}
	if n := len(s.notifyAbout("198.51.100.2")); n != 0 {
		t.Errorf("a 304 wrote %d records", n)
	}
	checkRows("after the 304")
	if rec := s.get("PKI", "198.51.100.2"); rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	rows++
	if got := s.sent(); len(got) != 2 || got[1] != alServedLine("PKI", "198.51.100.2", 1) {
		t.Errorf("the full GET after a 304: %q", got)
	}

	// Range: bytes=0-0 is a part: the line with the bytes and the status; not learned; the same request is an event again
	if rec := s.rangeGet("PKI", "198.51.100.3"); rec.Code != http.StatusPartialContent || rec.Body.Len() != 1 {
		t.Fatalf("Range: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	rows++
	if got := s.sent(); len(got) != 3 || got[2] != alPartLine("PKI", "198.51.100.3", 2, 1, 206) {
		t.Fatalf("the part line:\n got %q\nwant %q", got, alPartLine("PKI", "198.51.100.3", 2, 1, 206))
	}
	for _, k := range s.knownSync("PKI") {
		if k == "198.51.100.3" {
			t.Errorf("a one-byte Range request taught the list")
		}
	}
	s.rangeGet("PKI", "198.51.100.3")
	rows++
	if got := s.sent(); len(got) != 4 || got[3] != alPartLine("PKI", "198.51.100.3", 2, 1, 206) {
		t.Errorf("the same Range request again must be an event again: %q", got)
	}
	checkRows("after the Range requests")
	if rec := s.get("PKI", "198.51.100.3"); rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	rows++
	if got := s.sent(); len(got) != 5 || got[4] != alServedLine("PKI", "198.51.100.3", 2) {
		t.Errorf("a full GET after the parts: %q", got)
	}
	s.rangeGet("PKI", "198.51.100.3") // known now: a part from a known source sends nothing
	rows++
	if got := s.sent(); len(got) != 5 {
		t.Errorf("a part from a known source fired: %q", got[5:])
	}

	// a connection that breaks half way: the part line with the bytes written and status 200; not learned
	w := &alBreakingWriter{limit: 7}
	s.handler("PKI")(w, syncRequest(certsPath, "198.51.100.4:4000", alToken))
	rows++
	if got := s.sent(); len(got) != 6 || got[5] != alPartLine("PKI", "198.51.100.4", 3, 7, 200) {
		t.Fatalf("a broken connection:\n got %q\nwant %q", got, alPartLine("PKI", "198.51.100.4", 3, 7, 200))
	}
	for _, k := range s.knownSync("PKI") {
		if k == "198.51.100.4" {
			t.Errorf("a transfer that broke taught the list")
		}
	}
	s.handler("PKI")(&alBreakingWriter{limit: 7}, syncRequest(certsPath, "198.51.100.4:4000", alToken))
	rows++
	if got := s.sent(); len(got) != 7 {
		t.Errorf("the same broken transfer again must be an event again: %d lines", len(got))
	}
	if rec := s.get("PKI", "198.51.100.4"); rec.Code != http.StatusOK {
		t.Fatalf("the retry: %d", rec.Code)
	}
	rows++
	if got := s.sent(); len(got) != 8 || got[7] != alServedLine("PKI", "198.51.100.4", 3) {
		t.Errorf("the ordinary line when the retry completes: %q", got[7:])
	}
	checkRows("at the end")
}

// The classification itself, on what the counting writer can record.
func TestAlertsClassifyDelivery(t *testing.T) {
	ok := alertsDelivery{status: 200, contentLength: "100", bytes: 100}
	cases := []struct {
		name   string
		method string
		d      alertsDelivery
		want   alertsOutcome
	}{
		{"complete", http.MethodGet, ok, alertsComplete},
		{"HEAD with the headers of a 200", http.MethodHead, alertsDelivery{status: 200, contentLength: "100"}, alertsNothing},
		{"HEAD even with bytes", http.MethodHead, ok, alertsNothing},
		{"304", http.MethodGet, alertsDelivery{status: 304}, alertsNothing},
		{"416", http.MethodGet, alertsDelivery{status: 416, bytes: 20}, alertsNothing},
		{"500 with a body", http.MethodGet, alertsDelivery{status: 500, bytes: 20}, alertsNothing},
		{"200 and no byte", http.MethodGet, alertsDelivery{status: 200, contentLength: "100"}, alertsNothing},
		{"206", http.MethodGet, alertsDelivery{status: 206, contentLength: "1", bytes: 1}, alertsPart},
		{"206 of the whole file", http.MethodGet, alertsDelivery{status: 206, contentLength: "100", bytes: 100}, alertsPart},
		{"short", http.MethodGet, alertsDelivery{status: 200, contentLength: "100", bytes: 50}, alertsPart},
		{"a write failed", http.MethodGet, alertsDelivery{status: 200, contentLength: "100", bytes: 100, err: errors.New("x")}, alertsPart},
		{"no length", http.MethodGet, alertsDelivery{status: 200, bytes: 100}, alertsPart},
		{"length zero", http.MethodGet, alertsDelivery{status: 200, contentLength: "0", bytes: 100}, alertsPart},
		{"length not a number", http.MethodGet, alertsDelivery{status: 200, contentLength: "x", bytes: 100}, alertsPart},
		{"POST", http.MethodPost, ok, alertsPart},
		{"PUT", http.MethodPut, ok, alertsPart},
	}
	for _, c := range cases {
		if got := classifyDelivery(c.method, c.d); got != c.want {
			t.Errorf("%s: outcome %d, want %d", c.name, got, c.want)
		}
	}
}

// The counting writer records what http.ServeFile did: the status, the length at that moment, the bytes, the first error.
func TestAlertsCountingWriterMeasuresWhatServeFileWrote(t *testing.T) {
	s := newAlSync(t)
	rec := httptest.NewRecorder()
	cw := &alertsCountingWriter{ResponseWriter: rec}
	s.handler("CCD")(cw, syncRequest(ccdPath, "198.51.100.9:4000", alToken))
	d := cw.outcome()
	if d.status != 200 || d.err != nil || d.bytes != int64(rec.Body.Len()) || d.contentLength != rec.Header().Get("Content-Length") || d.bytes == 0 {
		t.Errorf("outcome %+v for %d bytes, Content-Length %q", d, rec.Body.Len(), rec.Header().Get("Content-Length"))
	}
	if classifyDelivery(http.MethodGet, d) != alertsComplete {
		t.Errorf("a whole archive is not complete: %+v", d)
	}
}

// T22: one state per archive. A new address takes CCD completely and then PKI completely: two lines. The same two
// requests 288 more times: none. A baseline call for the source makes both fire again. Six CCD parts do not hold a PKI part.
func TestAlertsT22OneStatePerArchive(t *testing.T) {
	s := newAlSync(t)
	s.fastSave()
	s.get("CCD", "198.51.100.9")
	s.get("PKI", "198.51.100.9")
	got := s.sent()
	if len(got) != 2 || got[0] != alServedLine("CCD", "198.51.100.9", 0) || got[1] != alServedLine("PKI", "198.51.100.9", 0) {
		t.Fatalf("a new slave's first cycle: %q", got)
	}
	for i := 0; i < 288; i++ {
		s.get("CCD", "198.51.100.9")
		s.get("PKI", "198.51.100.9")
	}
	if got := s.sent(); len(got) != 2 {
		t.Fatalf("288 more cycles sent %d lines", len(got)-2)
	}
	rec := s.postAlerts("/api/alerts/baseline", "192.0.2.1:5000", map[string][]string{"name": {alertSignalSync}, "source": {"198.51.100.9"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("baseline: %d %q", rec.Code, rec.Body.String())
	}
	s.get("CCD", "198.51.100.9")
	s.get("PKI", "198.51.100.9")
	served := s.sentWith("ovpn-admin: sync archive")
	if len(served) != 4 || served[2] != alServedLine("CCD", "198.51.100.9", 0) || served[3] != alServedLine("PKI", "198.51.100.9", 0) {
		t.Errorf("after the baseline both archives must fire again: %q", served)
	}

	// six CCD parts open the CCD storm; a PKI part from a new address is still its own event
	s2 := newAlSync(t)
	for i := 0; i < 6; i++ {
		s2.rangeGet("CCD", "198.51.100.50")
	}
	ccd := s2.sentWith("ovpn-admin: sync archive (CCD)")
	if len(ccd) != 5 {
		t.Fatalf("%d CCD part lines, want 5", len(ccd))
	}
	storm := s2.sentWith("ovpn-admin: more than 5 part deliveries of the sync archive (CCD)")
	if len(storm) != 1 || strings.Contains(storm[0], "Treat every client key as copied") {
		t.Errorf("the CCD storm line: %q", storm)
	}
	s2.rangeGet("PKI", "198.51.100.60")
	pki := s2.sentWith("ovpn-admin: sync archive (PKI)")
	if len(pki) != 1 || pki[0] != alPartLine("PKI", "198.51.100.60", 0, 1, 206) {
		t.Errorf("the PKI part after six CCD parts: %q", pki)
	}
}

// T23: in a storm. Six Range requests for PKI from one new address are five part lines and one storm line. Then a complete
// GET from that address, from a second new address, and from a third with the held set at its cap each sends its PKI line at
// once, with the held count, and is learned. A part from a fourth address: no line, one record. Six complete deliveries to
// six new addresses and no part: six lines, no storm line.
func TestAlertsT23ACompleteDeliveryIsOutsideTheStormRule(t *testing.T) {
	s := newAlSync(t)
	s.fastSave()
	a := "198.51.100.9"
	for i := 0; i < 6; i++ {
		s.rangeGet("PKI", a)
	}
	lines := s.sent()
	wantStorm := "ovpn-admin: more than 5 part deliveries of the sync archive (PKI) to new sources within 15m0s. " +
		"Part lines for it are held until the count drops; a complete delivery is still announced. Treat every client key as copied."
	if len(lines) != 6 || lines[5] != wantStorm {
		t.Fatalf("five part lines and a storm line:\n%q", lines)
	}
	pkiView := func() map[string]any {
		return s.viewSignal(alertSignalSync)["archives"].(map[string]any)["PKI"].(map[string]any)
	}
	if v := pkiView(); v["storm"] != true || v["held"] != float64(1) {
		t.Fatalf("view of PKI: %v", v)
	}

	// fill the held set to its cap with part deliveries from other addresses, and one more that is only counted
	part := alertsDelivery{status: 206, contentLength: "1", bytes: 1}
	addr := func(i int) string { return "10." + fmtInt(i/250) + "." + fmtInt(i%250) + ".1" }
	for i := 0; i < 1023; i++ {
		s.a.syncServed(alertArchivePKI, addr(i), http.MethodGet, part)
	}
	pastCap := "10.200.0.1"
	s.a.syncServed(alertArchivePKI, pastCap, http.MethodGet, part)
	if v := pkiView(); v["held"] != float64(1025) {
		t.Fatalf("held set at its cap and one more: %v, want 1025 (1024 held and 1 counted)", v["held"])
	}
	if got := s.sent(); len(got) != 6 {
		t.Fatalf("held parts sent lines: %d", len(got)-6)
	}
	if n := len(s.notifyAbout("source=" + pastCap + " ")); n != 0 {
		t.Errorf("a source past the cap got %d records, want none until the storm ends", n)
	}

	// the complete deliveries
	heldBefore := int(pkiView()["held"].(float64))
	if rec := s.get("PKI", a); rec.Code != http.StatusOK { // the held source itself
		t.Fatalf("GET: %d", rec.Code)
	}
	lines = s.sent()
	if len(lines) != 7 || !strings.HasPrefix(lines[6], "ovpn-admin: sync archive (PKI) served to a new source 198.51.100.9 (0 known).") ||
		!strings.Contains(lines[6], "sources held for part deliveries, see the audit trail") {
		t.Fatalf("the complete delivery to a held source: %q", lines[6:])
	}
	if k := s.knownSync("PKI"); len(k) != 1 || k[0] != a {
		t.Errorf("the held source must be known after a complete delivery: %v", k)
	}
	if v := pkiView(); v["held"] != float64(heldBefore-1) {
		t.Errorf("a complete delivery must take its source out of the held set: held %v, was %d", v["held"], heldBefore)
	}
	b := "198.51.100.200"
	heldNow := int(pkiView()["held"].(float64))
	s.get("PKI", b)
	lines = s.sent()
	want := "; " + fmtInt(heldNow) + " sources held for part deliveries, see the audit trail"
	if len(lines) != 8 || !strings.HasPrefix(lines[7], "ovpn-admin: sync archive (PKI) served to a new source "+b+" (1 known).") || !strings.HasSuffix(lines[7], want) {
		t.Fatalf("the second new address (want the ending %q):\n%q", want, lines[7:])
	}
	s.get("PKI", pastCap) // the third, a source past the cap
	lines = s.sent()
	if len(lines) != 9 || !strings.HasPrefix(lines[8], "ovpn-admin: sync archive (PKI) served to a new source "+pastCap+" (2 known).") || !strings.HasSuffix(lines[8], want) {
		t.Fatalf("a source past the cap of the held set:\n%q", lines[8:])
	}
	if k := s.knownSync("PKI"); len(k) != 3 {
		t.Errorf("known after three complete deliveries: %v", k)
	}
	// a part from a fourth address: no line, one record (the slot A freed)
	d := "203.0.113.99"
	s.rangeGet("PKI", d)
	if got := s.sent(); len(got) != 9 {
		t.Errorf("a part during the storm sent a line: %q", got[9:])
	}
	if recs := s.notifyAbout("source=" + d + " "); len(recs) != 1 || !strings.Contains(recs[0].Detail, "held: storm") || !strings.Contains(recs[0].Detail, "archive=PKI") {
		t.Errorf("records of the part from a fourth address: %+v", recs)
	}
	s.rangeGet("PKI", d) // and its later requests are not events
	if recs := s.notifyAbout("source=" + d + " "); len(recs) != 1 {
		t.Errorf("a held source got %d records", len(recs))
	}
}

func TestAlertsT23SixCompleteDeliveriesAreSixLinesAndNoStorm(t *testing.T) {
	s := newAlSync(t)
	for i := 1; i <= 6; i++ {
		s.get("PKI", "198.51.100."+fmtInt(i))
	}
	lines := s.sent()
	if len(lines) != 6 {
		t.Fatalf("%d lines for six complete deliveries: %q", len(lines), lines)
	}
	for i, l := range lines {
		if strings.Contains(l, "more than 5 part deliveries") || strings.Contains(l, "held") {
			t.Errorf("line %d is a storm line: %q", i, l)
		}
		if l != alServedLine("PKI", "198.51.100."+fmtInt(i+1), i) {
			t.Errorf("line %d: %q", i, l)
		}
	}
	if v := s.viewSignal(alertSignalSync)["archives"].(map[string]any)["PKI"].(map[string]any); v["storm"] != false {
		t.Errorf("a storm was opened by complete deliveries: %v", v)
	}
}

// T24: with 32 PKI lines waiting for Telegram a complete PKI delivery to a new address is a log line, a fail record and not
// learned; its next delivery, with room, sends the line. 32 waiting CCD lines do not turn a PKI line away, and the other
// way round.
func TestAlertsT24SendBoundPerArchive(t *testing.T) {
	complete := func(s *alSync, archive, addr string) {
		s.a.syncServed(archive, addr, http.MethodGet, alertsDelivery{status: 200, contentLength: "10", bytes: 10})
	}
	addr := func(i int) string { return "198.51.100." + fmtInt(i) }
	// block makes the lines of one archive wait for Telegram until the gate is closed
	block := func(s *alSync, archive string) (release func()) {
		gate := make(chan struct{})
		s.a.send = func(ctx context.Context, text string) error {
			if strings.Contains(text, "("+archive+")") {
				select {
				case <-gate:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return s.send(ctx, text)
		}
		return func() { close(gate) }
	}
	sentNow := func(s *alSync) []string {
		s.mu.Lock()
		defer s.mu.Unlock()
		return append([]string(nil), s.lines...)
	}
	for _, c := range []struct{ blocked, other string }{{"PKI", "CCD"}, {"CCD", "PKI"}} {
		t.Run(c.blocked+" waiting", func(t *testing.T) {
			s := newAlSync(t)
			s.fastSave()
			release := block(s, c.blocked)
			released := false
			defer func() {
				if !released {
					release()
				}
			}()
			for i := 1; i <= 32; i++ {
				complete(s, c.blocked, addr(i))
			}
			hook := hookLog(t)
			complete(s, c.blocked, addr(33)) // finds 32 waiting
			if k := s.knownSync(c.blocked); len(k) != 32 {
				t.Errorf("%d sources known, want the 32 that are waiting, not the 33rd: %v", len(k), k)
			}
			recs := d10Lines(t, s.trail, auditActAlertNotify)
			var refused []adminAuditRecord
			for _, r := range recs {
				if strings.Contains(r.Detail, "source="+addr(33)+" ") {
					refused = append(refused, r)
				}
			}
			if len(refused) != 1 || refused[0].Result != "fail" || !strings.Contains(refused[0].Detail, "archive="+c.blocked) || !strings.Contains(refused[0].Detail, "not sent") {
				t.Errorf("the record of the refused line: %+v", refused)
			}
			if !strings.Contains(logText(hook), "sync archive ("+c.blocked+") served to a new source "+addr(33)) {
				t.Errorf("the refused delivery wrote no log line:\n%s", logText(hook))
			}
			// the other archive is not turned away by them
			complete(s, c.other, addr(40))
			if k := s.knownSync(c.other); len(k) != 1 {
				t.Errorf("%s was turned away by 32 waiting %s lines: known %v", c.other, c.blocked, k)
			}
			alEventually(t, "a "+c.other+" line while 32 "+c.blocked+" lines wait", func() bool {
				for _, l := range sentNow(s) {
					if strings.Contains(l, "sync archive ("+c.other+") served to a new source "+addr(40)) {
						return true
					}
				}
				return false
			})
			// room again: the 33rd's next delivery sends the line and is learned
			release()
			released = true
			s.a.wait()
			complete(s, c.blocked, addr(33))
			s.a.wait()
			var sent33 bool
			for _, l := range sentNow(s) {
				sent33 = sent33 || strings.Contains(l, "sync archive ("+c.blocked+") served to a new source "+addr(33)+" (32 known)")
			}
			if !sent33 {
				t.Errorf("the next delivery, with room, did not send the line: %q", sentNow(s))
			}
			if k := s.knownSync(c.blocked); len(k) != 33 {
				t.Errorf("known after the retry: %d, want 33", len(k))
			}
		})
	}
}

// A6: in mode basic a slave that sends Basic credentials to its master is a login too: three lines once per new slave,
// one of signal 1 and two of signal 2.
func TestAlertsA6SlaveWithBasicCredentialsIsThreeLinesOnce(t *testing.T) {
	s := newAlSync(t)
	h := s.basicChain(func(m *http.ServeMux) {
		m.HandleFunc(certsPath, s.oAdmin.downloadCertsHandler)
		m.HandleFunc(ccdPath, s.oAdmin.downloadCcdHandler)
	})
	cycle := func() {
		for _, p := range []string{ccdPath, certsPath} {
			rec := s.serve(h, s.basicReq(http.MethodGet, "198.51.100.30:4000", p, nil, "X-OVPN-Token", syncTestToken))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %q", p, rec.Code, rec.Body.String())
			}
		}
	}
	cycle()
	lines := s.sent()
	if len(lines) != 3 {
		t.Fatalf("a new slave in mode basic: %d lines, want 3: %q", len(lines), lines)
	}
	var login, syncs int
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "ovpn-admin: panel login from a new source"):
			login++
		case strings.HasPrefix(l, "ovpn-admin: sync archive"):
			syncs++
		}
	}
	if login != 1 || syncs != 2 {
		t.Errorf("%d login lines and %d sync lines, want 1 and 2", login, syncs)
	}
	cycle()
	if got := s.sent(); len(got) != 3 {
		t.Errorf("the second cycle fired: %q", got[3:])
	}
}
