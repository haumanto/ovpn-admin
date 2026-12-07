package main

// T1 to T6, T9 to T12 and T14 of the anomaly alerts: signal 1 (a correct panel login from a new address) in mode basic,
// the storm rule, the switches, the sender and its failures. Every test drives the handler chain of main() or the
// handler itself and reads the lines the operator would get, the records of the trail and the answers.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	alLoginAction = "Not you? Change BASIC_PASSWORD and read the audit trail."
)

func alLoginLine(addr string, known int) string {
	return "ovpn-admin: panel login from a new source " + addr + " (" + strconv.Itoa(known) + " known). " + alLoginAction
}

func fmtInt(n int) string { return strconv.Itoa(n) }

// T1: the first correct login from an address is one line with the address in it; the second request is none.
func TestAlertsT1FirstLoginFromANewAddressFiresOnce(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()

	r.login(h, "203.0.113.7:4000")
	lines := r.sent()
	if len(lines) != 1 || lines[0] != alLoginLine("203.0.113.7", 0) {
		t.Fatalf("first login: %q", lines)
	}
	r.login(h, "203.0.113.7:4001")
	r.login(h, "203.0.113.7:4002")
	if got := r.sent(); len(got) != 1 {
		t.Errorf("the second request from a known address sent a line: %q", got)
	}
	// a second new address names how many were known before it
	r.login(h, "203.0.113.8:4000")
	if got := r.sent(); len(got) != 2 || got[1] != alLoginLine("203.0.113.8", 1) {
		t.Errorf("second address: %q", got)
	}
	// what is not a correct login is not an event: wrong password, no credentials
	bad := sxReq(http.MethodGet, "/api/alerts", "198.51.100.77:4000", nil)
	bad.SetBasicAuth(honestAdminUser, "wrong-password")
	if rec := r.serve(h, bad); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := r.serve(h, sxReq(http.MethodGet, "/api/alerts", "198.51.100.78:4000", nil)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", rec.Code)
	}
	if got := r.sent(); len(got) != 2 {
		t.Errorf("a refused request sent a line: %q", got)
	}
	for _, a := range r.knownLogin() {
		if strings.HasPrefix(a, "198.51.100.") {
			t.Errorf("a refused request was learned: %v", r.knownLogin())
		}
	}
	// one record per line, ok, system, with the address and the word sent
	recs := r.records(auditActAlertNotify)
	if len(recs) != 2 {
		t.Fatalf("%d alert.notify records, want 2: %+v", len(recs), recs)
	}
	d10Check(t, recs[0], "system", auditActAlertNotify, alertSignalLogin, "local", "ok", "source=203.0.113.7")
	if !strings.Contains(recs[0].Detail, "sent") {
		t.Errorf("detail %q does not say sent", recs[0].Detail)
	}
}

// T2: with trust-proxy on, the address in the line is the last X-Forwarded-For value and not the peer; with it off, the peer.
func TestAlertsT2AddressIsTheLastForwardedValueOnlyWithTrustProxy(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		r := newAlRig(t, alOpts{proxy: true})
		h := r.basicChain()
		r.serve(h, r.basicReq(http.MethodGet, "198.51.100.20:5000", "/api/alerts", nil, "X-Forwarded-For", "10.9.9.9, 203.0.113.7"))
		lines := r.sent()
		if len(lines) != 1 || lines[0] != alLoginLine("203.0.113.7", 0) {
			t.Fatalf("trust-proxy on: %q", lines)
		}
		if strings.Contains(lines[0], "198.51.100.20") || strings.Contains(lines[0], "10.9.9.9") {
			t.Errorf("the peer or an earlier hop is in the line: %q", lines[0])
		}
	})
	t.Run("off", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		h := r.basicChain()
		r.serve(h, r.basicReq(http.MethodGet, "198.51.100.20:5000", "/api/alerts", nil, "X-Forwarded-For", "203.0.113.7"))
		lines := r.sent()
		if len(lines) != 1 || lines[0] != alLoginLine("198.51.100.20", 0) {
			t.Fatalf("trust-proxy off: %q", lines)
		}
		if strings.Contains(lines[0], "203.0.113.7") {
			t.Errorf("a client-written header reached the line: %q", lines[0])
		}
	})
}

// T3: an address inside --admin.allow-cidr: no line for signal 1; a line for signal 2.
func TestAlertsT3AllowedNetworkIsExemptFromLoginButNotFromSync(t *testing.T) {
	r := newAlRig(t, alOpts{allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	h := r.basicChain()
	r.login(h, "192.0.2.5:4000")
	if got := r.sent(); len(got) != 0 {
		t.Fatalf("a login from the allowed network sent %q", got)
	}
	if k := r.knownLogin(); len(k) != 0 {
		t.Errorf("a source inside the allowlist was learned: %v", k)
	}
	// outside the list the allowlist refuses first, nothing is evaluated
	if rec := r.serve(h, r.basicReq(http.MethodGet, "198.51.100.20:5000", "/api/alerts", nil)); rec.Code != http.StatusForbidden {
		t.Fatalf("outside the allowlist: %d", rec.Code)
	}
	if got := r.sent(); len(got) != 0 {
		t.Errorf("a refused request sent %q", got)
	}
	// signal 2 does not exempt the allowed network: a slave is a server with a fixed address
	oAdmin := syncMaster(t)
	setFlag(t, masterAllowInsecureHTTP, true)
	rec := callHandler(oAdmin.downloadCertsHandler, syncRequest(certsPath, "192.0.2.5:4000", map[string]string{"X-OVPN-Token": syncTestToken}))
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d", rec.Code)
	}
	lines := r.sent()
	if len(lines) != 1 || !strings.Contains(lines[0], "sync archive (PKI) served to a new source 192.0.2.5") {
		t.Errorf("sync from the allowed network: %q", lines)
	}
}

// T4: two addresses of one IPv6 /64 are one source; two IPv4 addresses of one /24 are two.
func TestAlertsT4IPv6IsASlash64AndIPv4IsTheExactAddress(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.login(h, "[2001:db8:1:2::1]:4000")
	r.login(h, "[2001:db8:1:2:ffff:ffff:ffff:ffff]:4000")
	if got := r.sent(); len(got) != 1 || !strings.Contains(got[0], "2001:db8:1:2::1 (0 known)") {
		t.Fatalf("two addresses of one /64: %q", got)
	}
	r.login(h, "[2001:db8:1:3::1]:4000") // the next /64
	if got := r.sent(); len(got) != 2 {
		t.Errorf("another /64 did not fire: %q", got)
	}
	r.login(h, "192.0.2.10:4000")
	r.login(h, "192.0.2.11:4000")
	if got := r.sent(); len(got) != 4 {
		t.Errorf("two IPv4 addresses of one /24: %d lines in all, want 4 (2 + 2)", len(got))
	}
}

// T5: after a restart a known address stays quiet; a corrupt file is moved aside and the next login fires.
func TestAlertsT5RestartKeepsKnownAndACorruptFileFailsLoud(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.login(h, "203.0.113.7:4000")
	if got := r.sent(); len(got) != 1 {
		t.Fatalf("setup: %q", got)
	}
	if err := r.restart(true); err != nil {
		t.Fatalf("restart: %v", err)
	}
	r.login(h, "203.0.113.7:4000")
	if got := r.sent(); len(got) != 1 {
		t.Errorf("a known address fired after a restart: %q", got)
	}
	// a hard stop keeps it too: a new source is saved at once
	if err := r.restart(false); err != nil {
		t.Fatalf("restart: %v", err)
	}
	r.login(h, "203.0.113.7:4000")
	if got := r.sent(); len(got) != 1 {
		t.Errorf("a known address fired after a hard stop: %q", got)
	}

	if err := os.WriteFile(r.statePath(), []byte(`{"version":1,"signals":{"login-new-source":{"known":`), 0600); err != nil {
		t.Fatal(err)
	}
	err := r.restart(false)
	if err == nil || !strings.Contains(err.Error(), "moved aside") {
		t.Fatalf("load of a corrupt file: %v", err)
	}
	if n := len(r.asides()); n != 1 {
		t.Fatalf("%d aside files, want 1", n)
	}
	r.login(h, "203.0.113.7:4000")
	if got := r.sent(); len(got) != 2 || got[1] != alLoginLine("203.0.113.7", 0) {
		t.Errorf("the next login after a corrupt file: %q", got)
	}
}

// T6: six new sources in 15 minutes are five lines, one storm line and nothing for the seventh; the sixth and seventh
// are held, not known, and have one record each however many requests they send. After the window the next unknown or
// held source gets its line with the held count.
func TestAlertsT6StormFiveLinesOneStormLineThenHeld(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	for i := 1; i <= 5; i++ {
		r.login(h, "203.0.113."+fmtInt(i)+":4000")
	}
	r.login(h, "203.0.113.6:4000")
	lines := r.sent()
	if len(lines) != 6 {
		t.Fatalf("%d lines after six sources, want 5 and one storm line: %q", len(lines), lines)
	}
	want := "ovpn-admin: more than 5 new panel login sources within 15m0s. Lines for this signal are held until the count drops; the audit trail has each one."
	if lines[5] != want {
		t.Errorf("storm line:\n got %q\nwant %q", lines[5], want)
	}
	for i := 0; i < 4; i++ {
		r.login(h, "203.0.113.6:400"+fmtInt(i))
		r.login(h, "203.0.113.7:400"+fmtInt(i))
	}
	if got := r.sent(); len(got) != 6 {
		t.Fatalf("the seventh source or a repeat sent a line: %q", got[6:])
	}
	for _, src := range []string{"203.0.113.6", "203.0.113.7"} {
		recs := r.notifyAbout("source=" + src + " ")
		if len(recs) != 1 {
			t.Errorf("%s has %d alert.notify records, want exactly 1: %+v", src, len(recs), recs)
		} else if !strings.Contains(recs[0].Detail, "held: storm") || recs[0].Result != "fail" {
			// the result is ok only when Telegram accepted a line; a held source had no line
			t.Errorf("%s: record %q result %q, want a held: storm detail and result fail", src, recs[0].Detail, recs[0].Result)
		}
	}
	if k := r.knownLogin(); len(k) != 5 {
		t.Errorf("known sources %v: the held ones must not be known", k)
	}
	v := r.viewSignal(alertSignalLogin)
	if v["storm"] != true || v["held"] != float64(2) {
		t.Errorf("view: storm %v held %v, want true and 2", v["storm"], v["held"])
	}

	// after the window: a held source gets its line, with the number held
	r.clock.advance(16 * time.Minute)
	r.login(h, "203.0.113.6:4000")
	lines = r.sent()
	if len(lines) != 7 {
		t.Fatalf("%d lines after the window, want 7", len(lines))
	}
	if !strings.HasPrefix(lines[6], "ovpn-admin: panel login from a new source 203.0.113.6 (5 known).") ||
		!strings.HasSuffix(lines[6], "; 2 held during the storm, see the audit trail") {
		t.Errorf("the line after the storm: %q", lines[6])
	}
	// the other held source fires its own line at its next request, under the same limit
	r.login(h, "203.0.113.7:4000")
	lines = r.sent()
	if len(lines) != 8 || strings.Contains(lines[7], "held during the storm") || !strings.Contains(lines[7], "203.0.113.7 (6 known)") {
		t.Errorf("the second held source: %q", lines[7:])
	}
	if v := r.viewSignal(alertSignalLogin); v["storm"] != false || v["held"] != float64(0) {
		t.Errorf("view after the storm: %v", v)
	}
}

// A storm can come again, and a held source that sends requests all through it still has one record.
func TestAlertsT6bAStormComesBackAfterTheCountDropped(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	for i := 1; i <= 6; i++ {
		r.login(h, "203.0.113."+fmtInt(i)+":4000")
	}
	r.clock.advance(16 * time.Minute)
	for i := 11; i <= 16; i++ {
		r.login(h, "203.0.113."+fmtInt(i)+":4000")
	}
	storms := r.sentWith("ovpn-admin: more than 5 new panel login sources")
	if len(storms) != 2 {
		t.Errorf("%d storm lines over two storms, want 2", len(storms))
	}
}

// T9: the text builders. Each output is one line of at most 4000 runes, with what a hostile request carries in play none of
// it is in a line, a log line or the detail of an alert record, and a VPN user named as the Basic password is [redacted].
func TestAlertsT9BuildersAreOneLineAndHoldNoSecret(t *testing.T) {
	long := strings.Repeat("n", 500)
	names := alUsers(1, 25)
	names[0] = long[:40]
	builders := map[string]string{
		"login":        alertsLoginText("203.0.113.7", 4, false, 3),
		"login-s":      alertsLoginText("2001:db8:1:2::1", 1024, true, 0),
		"login storm":  alertsLoginStormText(),
		"sync":         alertsSyncServedText(alertArchivePKI, "198.51.100.9", 1, true, 1024),
		"sync ccd":     alertsSyncServedText(alertArchiveCCD, "198.51.100.9", 1, false, 0),
		"sync part":    alertsSyncPartText(alertArchivePKI, "198.51.100.9", 1, 20480, 206, 3),
		"sync storm":   alertsSyncStormText(alertArchivePKI),
		"sync storm c": alertsSyncStormText(alertArchiveCCD),
		"burst":        alertsBurstText(25, []string{"a", "b", "c", "d", "e"}, names, alT0, true),
		"config":       alertsConfigText(alertSignalLogin, "switched off", "203.0.113.7"),
	}
	for name, text := range builders {
		if strings.ContainsAny(text, "\r\n") {
			t.Errorf("%s: the line has a line break: %q", name, text)
		}
		if n := len([]rune(text)); n > 4000 {
			t.Errorf("%s: %d runes", name, n)
		}
	}
	// the mask: control characters, then the password (before the cut), then 32 runes
	pass := "panel-test-pass"
	got := alertsMaskName(strings.Repeat("x", 25)+pass+"\n"+long, pass)
	if strings.Contains(got, "panel") || strings.Contains(got, "pass") || strings.ContainsAny(got, "\r\n") {
		t.Errorf("mask of a name whose password straddles the cut: %q (a cut before the mask would leave a piece of it)", got)
	}
	if got := alertsMaskName("xxxxx"+pass+"\n"+long, pass); !strings.HasPrefix(got, "xxxxx"+adminAuditRedacted+" nnn") || strings.ContainsAny(got, "\r\n") {
		t.Errorf("mask of a name holding the password: %q", got)
	}
	if got := alertsMaskName(long, pass); len([]rune(got)) > alertNameRunes+3 {
		t.Errorf("a 500-rune name is %d runes in a line", len([]rune(got)))
	}
	if got := alertsMaskName("a\x00b\tc\nd", ""); strings.ContainsAny(got, "\x00\t\n") {
		t.Errorf("control characters survive: %q", got)
	}
}

func TestAlertsT9NothingTheRequestCarriesReachesALineALogLineOrARecord(t *testing.T) {
	const (
		token  = syncTestToken
		cookie = "cookie-C00KIE-value-xyz"
		code   = "482913"
	)
	hostile := strings.Repeat("H", 500)
	r := newAlRig(t, alOpts{})
	hook := hookLog(t)
	oAdmin := syncMaster(t)
	setFlag(t, masterAllowInsecureHTTP, true)
	h := r.basicChain()
	hdr := []string{"X-OVPN-Token", token, "Cookie", "__Secure-ovpn-admin-session=" + cookie, "User-Agent", hostile}

	// signal 1: the Basic password is in the request, and so is everything else
	req := r.basicReq(http.MethodGet, "203.0.113.7:4000", "/api/alerts?code="+code+"&"+hostile+"=1", nil, hdr...)
	req.Header.Set("X-Forwarded-For", hostile)
	r.serve(h, req)
	// signal 2: a complete and a part delivery with the token
	rq := syncRequest(certsPath+"?"+hostile+"=1", "198.51.100.9:4000", map[string]string{"X-OVPN-Token": token, "User-Agent": hostile})
	callHandler(oAdmin.downloadCertsHandler, rq)
	rq = syncRequest(ccdPath, "198.51.100.10:4000", map[string]string{"X-OVPN-Token": token, "Range": "bytes=0-0"})
	callHandler(oAdmin.downloadCcdHandler, rq)
	// a switch call, with the password as a form value as well
	r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "enabled": {"false"}, "password": {honestAdminPass}, "code": {code}}, hdr...)

	lines := r.sent()
	if len(lines) < 4 {
		t.Fatalf("only %d lines: %q", len(lines), lines)
	}
	var recs strings.Builder
	for _, rec := range r.records(auditActAlertNotify) {
		recs.WriteString(rec.Detail + "\n")
	}
	for _, rec := range r.records(auditActAlertConfig) {
		recs.WriteString(rec.Detail + "\n" + rec.Target + "\n")
	}
	var logs strings.Builder
	for _, e := range hook.AllEntries() {
		if strings.Contains(e.Message, "ovpn-admin:") || strings.Contains(e.Message, "alerts:") {
			logs.WriteString(e.Message + "\n")
		}
	}
	all := map[string]string{"the lines": strings.Join(lines, "\n"), "the log": logs.String(), "the alert records": recs.String()}
	for what, text := range all {
		for _, secret := range []string{honestAdminPass, honestAdminUser + ":", token, cookie, code, hostile[:40]} {
			if strings.Contains(text, secret) {
				t.Errorf("%s hold %q", what, secret)
			}
		}
	}
	if !strings.Contains(logs.String(), "panel login from a new source 203.0.113.7") {
		t.Errorf("the log line of signal 1 is missing:\n%s", logs.String())
	}
}

// T10: switched off, the next new source sends nothing and is not learned; switched on again it fires. One alert.config
// record and one Telegram line per change. A cross-site POST is refused.
func TestAlertsT10SwitchOffAndOn(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.login(h, "203.0.113.7:4000")
	if got := r.sent(); len(got) != 1 {
		t.Fatalf("setup: %q", got)
	}

	rec := r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "enabled": {"false"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("switch off: %d %q", rec.Code, rec.Body.String())
	}
	lines := r.sent()
	if len(lines) != 2 || lines[1] != "ovpn-admin: alert login-new-source switched off from 198.51.100.20." {
		t.Fatalf("the line of a switch: %q", lines)
	}
	if recs := r.records(auditActAlertConfig); len(recs) != 1 {
		t.Fatalf("%d alert.config records after one change", len(recs))
	} else {
		d10Check(t, recs[0], "basic-auth:"+honestAdminUser, auditActAlertConfig, alertSignalLogin, "198.51.100.20", "ok", "switched off")
	}

	r.login(h, "203.0.113.8:4000") // off: nothing at all
	if got := r.sent(); len(got) != 2 {
		t.Errorf("a switched-off signal sent: %q", got[2:])
	}
	if k := r.knownLogin(); len(k) != 1 {
		t.Errorf("a source was learned in the dark: %v", k)
	}
	if n := len(r.records(auditActAlertNotify)); n != 1 {
		t.Errorf("a switched-off signal wrote %d alert.notify records, want the 1 of the first login", n)
	}
	if v := r.viewSignal(alertSignalLogin); v["enabled"] != false {
		t.Errorf("view: %v", v)
	}

	// to the state it already has: 200, nothing changes
	rec = r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "enabled": {"false"}})
	if rec.Code != http.StatusOK || len(r.sent()) != 2 || len(r.records(auditActAlertConfig)) != 1 {
		t.Errorf("a switch to the same state: %d, %d lines, %d records", rec.Code, len(r.sent()), len(r.records(auditActAlertConfig)))
	}

	// cross-site: refused, and nothing changed
	rec = r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "enabled": {"true"}}, "Origin", "https://evil.example")
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site POST: %d", rec.Code)
	}
	if v := r.viewSignal(alertSignalLogin); v["enabled"] != false {
		t.Errorf("a cross-site POST switched the signal on")
	}

	rec = r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "enabled": {"true"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("switch on: %d", rec.Code)
	}
	lines = r.sent()
	if len(lines) != 3 || lines[2] != "ovpn-admin: alert login-new-source switched on from 198.51.100.20." {
		t.Fatalf("the line of switching on: %q", lines)
	}
	r.login(h, "203.0.113.8:4000")
	lines = r.sent()
	if len(lines) != 4 || lines[3] != alLoginLine("203.0.113.8", 1) {
		t.Errorf("an address first used in the dark must fire when the signal is back: %q", lines)
	}
	if n := len(r.records(auditActAlertConfig)); n != 2 {
		t.Errorf("%d alert.config records after two changes", n)
	}

	// bad calls change nothing
	for name, form := range map[string]url.Values{
		"unknown name":  {"name": {"nope"}, "enabled": {"false"}},
		"bad enabled":   {"name": {alertSignalLogin}, "enabled": {"maybe"}},
		"no enabled":    {"name": {alertSignalLogin}},
		"empty request": {},
	} {
		if rec := r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", form); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
	if n := len(r.records(auditActAlertConfig)); n != 2 || len(r.sent()) != 4 {
		t.Errorf("a bad call changed something: %d records, %d lines", n, len(r.sent()))
	}
	// the method check
	rec = httptest.NewRecorder()
	(&OvpnAdmin{}).alertsSignalHandler(rec, r.basicReq(http.MethodGet, loopback, "/api/alerts/signal?name="+alertSignalLogin+"&enabled=false", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET on a switch: %d", rec.Code)
	}
}

// T11: baseline with one source, with all, with a bad source and for signal 3.
func TestAlertsT11Baseline(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.login(h, "203.0.113.7:4000")
	r.login(h, "203.0.113.8:4000")
	r.login(h, "[2001:db8:1:2::1]:4000")
	if got := r.sent(); len(got) != 3 {
		t.Fatalf("setup: %q", got)
	}

	rec := r.postAlerts("/api/alerts/baseline", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "source": {"203.0.113.7"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("baseline of one: %d %q", rec.Code, rec.Body.String())
	}
	if k := r.knownLogin(); len(k) != 2 {
		t.Errorf("known after forgetting one: %v", k)
	}
	if recs := r.records(auditActAlertConfig); len(recs) != 1 {
		t.Errorf("%d alert.config records", len(recs))
	}
	if got := r.sentWith("ovpn-admin: alert login-new-source"); len(got) != 1 {
		t.Errorf("one Telegram line per change: %q", got)
	}
	r.login(h, "203.0.113.8:4000") // still known
	r.login(h, "203.0.113.7:4000") // forgotten: fires
	lines := r.sentWith("ovpn-admin: panel login")
	if len(lines) != 4 || !strings.Contains(lines[3], "203.0.113.7") {
		t.Errorf("after forgetting 203.0.113.7: %q", lines)
	}

	// an IPv6 source is forgotten by any address of its /64 or by the /64 as the view prints it
	rec = r.postAlerts("/api/alerts/baseline", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "source": {"2001:db8:1:2::99"}})
	if rec.Code != http.StatusOK || len(r.knownLogin()) != 2 {
		t.Errorf("forgetting an IPv6 source by another address of its /64: %d, known %v", rec.Code, r.knownLogin())
	}

	// a source that is not known: 200, nothing changed, no record
	before := len(r.records(auditActAlertConfig))
	rec = r.postAlerts("/api/alerts/baseline", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "source": {"192.0.2.99"}})
	if rec.Code != http.StatusOK || len(r.records(auditActAlertConfig)) != before {
		t.Errorf("forgetting an unknown source: %d, %d records (was %d)", rec.Code, len(r.records(auditActAlertConfig)), before)
	}

	rec = r.postAlerts("/api/alerts/baseline", "198.51.100.20:5000", url.Values{"name": {alertSignalLogin}, "source": {"all"}})
	if rec.Code != http.StatusOK || len(r.knownLogin()) != 0 {
		t.Fatalf("baseline all: %d, known %v", rec.Code, r.knownLogin())
	}
	r.clock.advance(16 * time.Minute) // the earlier events are out of the window: this is the one-per-address rule, not the storm rule
	for _, a := range []string{"203.0.113.7:4000", "203.0.113.8:4000"} {
		r.login(h, a) // after all, the next login from every address fires, the operator's own included
	}
	if got := r.sentWith("ovpn-admin: panel login"); len(got) != 6 {
		t.Errorf("after source=all both addresses must fire: %d login lines in all, want 6", len(got))
	}

	n := len(r.records(auditActAlertConfig))
	for name, form := range map[string]url.Values{
		"bad source":      {"name": {alertSignalLogin}, "source": {"not an address"}},
		"no source":       {"name": {alertSignalLogin}},
		"signal 3":        {"name": {alertSignalBurst}, "source": {"all"}},
		"unknown signal":  {"name": {"nope"}, "source": {"all"}},
		"source with url": {"name": {alertSignalLogin}, "source": {"http://203.0.113.7/"}},
	} {
		if rec := r.postAlerts("/api/alerts/baseline", "198.51.100.20:5000", form); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
	if len(r.records(auditActAlertConfig)) != n {
		t.Errorf("a refused baseline call wrote a record")
	}
	rec = httptest.NewRecorder()
	cross := r.basicReq(http.MethodPost, loopback, "/api/alerts/baseline", url.Values{"name": {alertSignalLogin}, "source": {"all"}}, "Referer", "https://evil.example/x")
	(&OvpnAdmin{}).alertsBaselineHandler(rec, cross)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site baseline: %d", rec.Code)
	}
}

// the Telegram API of a test: it answers what the test says and counts the calls.
func alTelegram(t *testing.T, status int) (calls *atomic.Int32, lastText *atomic.Value) {
	t.Helper()
	calls, lastText = new(atomic.Int32), new(atomic.Value)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(req.Body).Decode(&body)
		lastText.Store(body.Text)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OVPN_TELEGRAM_ENABLED", "true")
	t.Setenv("OVPN_TELEGRAM_BOT_TOKEN", "123456:ABCdef_ghi")
	t.Setenv("OVPN_TELEGRAM_BOT_TOKEN_FILE", "")
	t.Setenv("OVPN_TELEGRAM_CHAT_ID", "-100123")
	t.Setenv("OVPN_TELEGRAM_THREAD_ID", "")
	t.Setenv("OVPN_TELEGRAM_ALLOW_HTTP", "true")
	t.Setenv("OVPN_TELEGRAM_API_BASE", srv.URL)
	return calls, lastText
}

// T12: with Telegram off nothing is sent, an error log line is written, the source is learned and the record is a fail.
func TestAlertsT12TelegramOffLearnsAndRecordsAFailure(t *testing.T) {
	r := newAlRig(t, alOpts{})
	r.a.send = alertsTelegramSend // the real sender, with the real environment
	t.Setenv("OVPN_TELEGRAM_ENABLED", "false")
	hook := hookLog(t)
	h := r.basicChain()
	r.login(h, "203.0.113.7:4000")
	r.a.wait()
	var errLine, warned bool
	for _, e := range hook.AllEntries() {
		if e.Level == log.ErrorLevel && strings.Contains(e.Message, "panel login from a new source 203.0.113.7") {
			errLine = true
		}
		if e.Level == log.WarnLevel && strings.Contains(e.Message, "no Telegram line sent") {
			warned = true
		}
	}
	if !errLine || !warned {
		t.Errorf("error line %v, warning that no line was sent %v:\n%s", errLine, warned, logText(hook))
	}
	if k := r.knownLogin(); len(k) != 1 || k[0] != "203.0.113.7" {
		t.Errorf("with Telegram off the source must be learned: %v", k)
	}
	recs := r.records(auditActAlertNotify)
	if len(recs) != 1 || recs[0].Result != "fail" || !strings.Contains(recs[0].Detail, "source=203.0.113.7") || !strings.Contains(recs[0].Detail, "not sent") {
		t.Fatalf("the record: %+v", recs)
	}
	// switching Telegram on later does not start with a storm: the known list was kept
	calls, last := alTelegram(t, http.StatusOK)
	r.login(h, "203.0.113.7:4000")
	r.a.wait()
	if calls.Load() != 0 {
		t.Errorf("a known address sent a line after Telegram came on")
	}
	r.login(h, "203.0.113.8:4000")
	r.a.wait()
	if calls.Load() != 1 || !strings.Contains(last.Load().(string), "203.0.113.8 (1 known)") {
		t.Errorf("Telegram on: %d calls, last %v", calls.Load(), last.Load())
	}
	if recs := r.notifyAbout("source=203.0.113.8 "); len(recs) != 1 || recs[0].Result != "ok" || !strings.Contains(recs[0].Detail, "sent") {
		t.Errorf("record of an accepted line: %+v", recs)
	}
}

// T12: with Telegram failing the line is tried three times and then one fail record is written.
func TestAlertsT12TelegramFailingThreeAttemptsThenOneFailRecord(t *testing.T) {
	r := newAlRig(t, alOpts{})
	r.a.send = alertsTelegramSend
	calls, _ := alTelegram(t, http.StatusInternalServerError)
	old := alertsRetryDelays
	alertsRetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { r.a.wait(); alertsRetryDelays = old })
	h := r.basicChain()
	r.login(h, "203.0.113.7:4000")
	r.a.wait()
	if calls.Load() != 3 {
		t.Errorf("%d attempts, want 3 (the first and two retries)", calls.Load())
	}
	recs := r.records(auditActAlertNotify)
	if len(recs) != 1 || recs[0].Result != "fail" || !strings.Contains(recs[0].Detail, "failed after 3 attempts") || !strings.Contains(recs[0].Detail, "HTTP 500") {
		t.Errorf("records: %+v", recs)
	}
	if strings.Contains(recs[0].Detail, "123456:ABCdef_ghi") || strings.Contains(recs[0].Detail, "http://") {
		t.Errorf("the bot token or a URL is in the record: %q", recs[0].Detail)
	}
	if k := r.knownLogin(); len(k) != 1 {
		t.Errorf("a failed send must not un-learn the source: %v", k)
	}
	// a send that fails once and then works: two attempts, one ok record
	calls2, _ := alTelegramFlaky(t, 1)
	r.login(h, "203.0.113.8:4000")
	r.a.wait()
	if calls2.Load() != 2 {
		t.Errorf("flaky Telegram: %d attempts, want 2", calls2.Load())
	}
	if recs := r.notifyAbout("source=203.0.113.8 "); len(recs) != 1 || recs[0].Result != "ok" {
		t.Errorf("flaky Telegram, records: %+v", recs)
	}
}

// alTelegramFlaky fails the first n calls with 500 and then answers ok.
func alTelegramFlaky(t *testing.T, n int32) (calls *atomic.Int32, _ *atomic.Value) {
	t.Helper()
	calls = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if calls.Add(1) <= n {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OVPN_TELEGRAM_API_BASE", srv.URL)
	return calls, nil
}

var alTLSCryptV2Block = regexp.MustCompile(`(?s)<tls-crypt-v2>.*?</tls-crypt-v2>`)

// T14: the request is answered the same with the state file unwritable.
func TestAlertsT14AnswersAreTheSameWithTheStateUnwritable(t *testing.T) {
	r := newAlRig(t, alOpts{})
	oAdmin := syncMaster(t)
	alWriteIndex(t, "alice")
	setFlag(t, masterAllowInsecureHTTP, true)
	h := r.basicChain(func(m *http.ServeMux) {
		m.HandleFunc("/probe", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("probe-ok")) })
		m.HandleFunc("/api/user/config/show", oAdmin.userShowConfigHandler)
	})
	type answer struct {
		code int
		body string
	}
	shot := func(remote, user string) (probe, cfg, view answer, sync int) {
		rec := r.serve(h, r.basicReq(http.MethodGet, remote, "/probe", nil))
		probe = answer{rec.Code, rec.Body.String()}
		rec = r.serve(h, r.basicReq(http.MethodGet, remote, "/api/user/config/show?username="+user, nil))
		// v0.5.0: every download holds a client key of its own (SPEC 3), so the key block is the one part that may differ between two answers
		cfg = answer{rec.Code, alTLSCryptV2Block.ReplaceAllString(rec.Body.String(), "<tls-crypt-v2>KEY</tls-crypt-v2>")}
		rec = r.serve(h, r.basicReq(http.MethodGet, remote, "/api/alerts", nil))
		view = answer{rec.Code, ""}
		rec = httptest.NewRecorder()
		oAdmin.downloadCertsHandler(rec, syncRequest(certsPath, remote, map[string]string{"X-OVPN-Token": syncTestToken}))
		return probe, cfg, view, rec.Code
	}
	p1, c1, v1, s1 := shot("203.0.113.7:4000", "alice")
	r.clock.advance(time.Minute)
	repair := r.failSaves()
	p2, c2, v2, s2 := shot("203.0.113.8:4000", "alice") // new address: signal 1 and 2 want to save; alice again: signal 3 wants to save
	repair()
	if p1 != p2 || c1 != c2 || v1 != v2 || s1 != s2 {
		t.Errorf("answers differ with the state unwritable:\nprobe %v / %v\nconfig %v / %v\nview %v / %v\nsync %d / %d", p1, p2, c1, c2, v1, v2, s1, s2)
	}
	if p2.code != 200 || c2.code != 200 || s2 != 200 || c2.body == "" {
		t.Errorf("setup: %v %v %d", p2, c2, s2)
	}
	if got := r.sentWith("ovpn-admin: panel login from a new source 203.0.113.8"); len(got) != 1 {
		t.Errorf("a failed save must not stop the line: %q", got)
	}
}
