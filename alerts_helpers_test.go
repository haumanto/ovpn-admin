package main

// The rig of the tests of the anomaly alerts (alerts.go). One alRig is a panel's alerts: a state over a temporary
// directory, a trail, a fake clock shared with whatever else the test builds, and a sender that records every line
// instead of calling Telegram. The tests read what the operator would see: the lines, the records of the trail, the
// answers of the handlers.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// alT0 is the clock at which a rig's state is made.
var alT0 = time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)

type alOpts struct {
	proxy bool
	allow []netip.Prefix
	clock *fakeClock // share the clock of another rig (the session rig)
}

type alRig struct {
	t     *testing.T
	opts  alOpts
	clock *fakeClock
	dir   string
	trail *adminAuditLog
	a     *alertsState

	mu       sync.Mutex
	lines    []string
	sendErr  error
	attempts int
	mux      *http.ServeMux
}

func newAlRig(t *testing.T, o alOpts) *alRig {
	t.Helper()
	asAdmin(t)
	setFlag(t, &adminSessionMode, false)
	r := &alRig{t: t, opts: o, clock: o.clock, dir: t.TempDir()}
	if r.clock == nil {
		r.clock = &fakeClock{t: alT0}
	}
	r.trail = d10Trail(t)
	r.a = r.newState()
	if err := r.a.load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	r.a.flush()
	old := panelAlerts
	panelAlerts = r.a
	t.Cleanup(func() { r.a.wait(); panelAlerts = old })
	r.mux = http.NewServeMux()
	oa := &OvpnAdmin{}
	r.mux.HandleFunc("/api/alerts", oa.alertsViewHandler)
	r.mux.HandleFunc("/api/alerts/signal", oa.alertsSignalHandler)
	r.mux.HandleFunc("/api/alerts/baseline", oa.alertsBaselineHandler)
	r.mux.HandleFunc("/api/alerts/downloads", oa.alertsDownloadsHandler)
	return r
}

func (r *alRig) newState() *alertsState {
	a := newAlertsState(authConfig{maxFailures: 5, window: 15 * time.Minute, allow: r.opts.allow, trustProxy: r.opts.proxy}, honestAdminPass, r.dir)
	a.now = r.clock.now
	a.send = r.send
	return a
}

// send is the alert hook: every try of every line.
func (r *alRig) send(_ context.Context, text string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempts++
	if r.sendErr != nil {
		return r.sendErr
	}
	r.lines = append(r.lines, text)
	return nil
}

// sent is every line sent so far (after every delivery in flight has finished).
func (r *alRig) sent() []string {
	r.t.Helper()
	r.a.wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

// sentWith is the lines that start with prefix.
func (r *alRig) sentWith(prefix string) []string {
	r.t.Helper()
	var out []string
	for _, l := range r.sent() {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

func (r *alRig) statePath() string { return filepath.Join(r.dir, alertsStateFileName) }

// alEventually waits (up to 3 seconds) for something that happens in a goroutine of the alerts.
func alEventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// useClock makes the rig's state read another rig's clock (the session rig and the enrollment rig have their own).
func (r *alRig) useClock(c *fakeClock) {
	r.clock = c
	r.a.now = c.now
}

// restart is a new process over the same directory: the state is loaded again from the file and the first save follows.
// clean is a clean stop first (the stop save). It returns what the load reported.
func (r *alRig) restart(clean bool) error {
	r.t.Helper()
	r.a.wait()
	if clean {
		r.a.stopSave(false)
	}
	r.a = r.newState()
	err := r.a.load()
	r.a.flush()
	panelAlerts = r.a
	return err
}

// records is the records of one action in the trail.
func (r *alRig) records(action string) []adminAuditRecord {
	r.t.Helper()
	r.a.wait()
	return d10Lines(r.t, r.trail, action)
}

// notifyAbout is the alert.notify records whose detail mentions what.
func (r *alRig) notifyAbout(what string) []adminAuditRecord {
	r.t.Helper()
	var out []adminAuditRecord
	for _, rec := range r.records(auditActAlertNotify) {
		if strings.Contains(rec.Detail, what) {
			out = append(out, rec)
		}
	}
	return out
}

// fastSave makes a save cost nothing (no fsync), for the tests that save a thousand times; the file is not written.
func (r *alRig) fastSave() { r.a.writeFile = func(string, []byte) error { return nil } }

// failSaves makes every save fail, as a full disk does, whoever runs the test (root included). The returned function
// puts it right again.
func (r *alRig) failSaves() (repair func()) {
	old := r.a.writeFile
	r.a.writeFile = func(string, []byte) error { return fmt.Errorf("injected: no space left on device") }
	return func() { r.a.writeFile = old }
}

// ---- requests ----

func (r *alRig) basicReq(method, remote, target string, form url.Values, hdr ...string) *http.Request {
	req := sxReq(method, target, remote, form, hdr...)
	req.SetBasicAuth(honestAdminUser, honestAdminPass)
	return req
}

func (r *alRig) serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// basicChain is the chain of mode basic of main(), with the alerts' routes behind it.
func (r *alRig) basicChain(extra ...func(*http.ServeMux)) http.Handler {
	for _, f := range extra {
		f(r.mux)
	}
	app := http.Handler(r.mux)
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute, allow: r.opts.allow, trustProxy: r.opts.proxy}
	return buildAuthChain(app, honestAdminUser, honestAdminPass, nil, cfg, "/ping")
}

// login is a correct Basic request from remote (host:port).
func (r *alRig) login(h http.Handler, remote string) *httptest.ResponseRecorder {
	r.t.Helper()
	rec := r.serve(h, r.basicReq(http.MethodGet, remote, "/api/alerts", nil))
	if rec.Code != http.StatusOK {
		r.t.Fatalf("a correct Basic request from %s: %d %q", remote, rec.Code, rec.Body.String())
	}
	return rec
}

// view is GET /api/alerts as JSON, straight to the handler.
func (r *alRig) view() map[string]any {
	r.t.Helper()
	rec := httptest.NewRecorder()
	// proven the way the chain proves a session, so that it reads the same in either mode
	req := withAuthWho(r.basicReq(http.MethodGet, loopback, "/api/alerts", nil), authKindSession, honestAdminUser)
	(&OvpnAdmin{}).alertsViewHandler(rec, req)
	if rec.Code != http.StatusOK {
		r.t.Fatalf("GET /api/alerts: %d %q", rec.Code, rec.Body.String())
	}
	return decodeJSON(r.t, rec)
}

func (r *alRig) viewSignal(name string) map[string]any {
	r.t.Helper()
	return r.view()["signals"].(map[string]any)[name].(map[string]any)
}

// knownLogin is the known sources of signal 1 as the view shows them.
func (r *alRig) knownLogin() []string {
	r.t.Helper()
	var out []string
	for _, s := range r.viewSignal(alertSignalLogin)["sources"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

func (r *alRig) knownSync(archive string) []string {
	r.t.Helper()
	var out []string
	l := r.viewSignal(alertSignalSync)["archives"].(map[string]any)[archive].(map[string]any)
	for _, s := range l["sources"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

// postAlerts is a POST to one of the two switch endpoints, straight to the handler, from remote.
func (r *alRig) postAlerts(path, remote string, form url.Values, hdr ...string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := r.basicReq(http.MethodPost, remote, path, form, hdr...)
	oa := &OvpnAdmin{}
	switch path {
	case "/api/alerts/signal":
		oa.alertsSignalHandler(rec, req)
	case "/api/alerts/baseline":
		oa.alertsBaselineHandler(rec, req)
	default:
		r.t.Fatalf("no such switch endpoint %s", path)
	}
	return rec
}

// ---- signal 3 ----

// download is one successful render of name's configuration, from address src.
func (r *alRig) download(name, src string) { r.a.configDownloaded(name, src, nil) }

// users is n names user01 to userNN.
func alUsers(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("user%03d", from+i)
	}
	return out
}

// readSince is GET /api/alerts/downloads?since=<since> straight to the handler: the status and the answer as JSON.
func (r *alRig) readSince(since time.Time) (int, map[string]any, string) {
	r.t.Helper()
	rec := httptest.NewRecorder()
	target := "/api/alerts/downloads?since=" + url.QueryEscape(since.UTC().Format(time.RFC3339))
	(&OvpnAdmin{}).alertsDownloadsHandler(rec, r.basicReq(http.MethodGet, loopback, target, nil))
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m, rec.Body.String()
}

// wantNoList checks an answer that must be "complete": false with exactly this sentence and no users and no downloads.
func wantNoList(t *testing.T, what string, code int, m map[string]any, raw, why string) {
	t.Helper()
	if code != http.StatusOK || m["complete"] != false || m["why"] != why {
		t.Errorf("%s: %d %s\nwant complete false with %q", what, code, raw, why)
	}
	if _, has := m["users"]; has {
		t.Errorf("%s: a no-list answer carries users: %s", what, raw)
	}
	if _, has := m["downloads"]; has {
		t.Errorf("%s: a no-list answer carries downloads: %s", what, raw)
	}
}

// wantList checks a complete answer and returns its users.
func wantList(t *testing.T, what string, code int, m map[string]any, raw string, users []string) {
	t.Helper()
	if code != http.StatusOK || m["complete"] != true {
		t.Fatalf("%s: %d %s\nwant a complete list of %d names", what, code, raw, len(users))
	}
	got, _ := m["users"].([]any)
	if len(got) != len(users) || m["downloads"] != float64(len(users)) {
		t.Errorf("%s: %d users, downloads %v, want %d: %s", what, len(got), m["downloads"], len(users), raw)
		return
	}
	for i, g := range got {
		if g != users[i] {
			t.Errorf("%s: user %d is %v, want %s", what, i, g, users[i])
			return
		}
	}
}

// stateFile is the parsed alerts-state.json (the file, not memory).
func (r *alRig) stateFile() alertsFile {
	r.t.Helper()
	raw, err := os.ReadFile(r.statePath())
	if err != nil {
		r.t.Fatal(err)
	}
	var f alertsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		r.t.Fatalf("%s: %v", r.statePath(), err)
	}
	return f
}

// asides is the aside files of the state file, sorted.
func (r *alRig) asides() []string {
	r.t.Helper()
	m, err := filepath.Glob(r.statePath() + ".corrupt-*")
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

// alWriteIndex makes the users exist for the panel: an index.txt of a fake easy-rsa that lists them, so that a
// configuration renders. The serials are unique hex numbers.
func alWriteIndex(t *testing.T, names ...string) {
	t.Helper()
	var b strings.Builder
	for i, n := range names {
		fmt.Fprintf(&b, "V	351231235959Z		A%03X	unknown	/CN=%s\n", i+1, n)
	}
	if err := os.WriteFile(*indexTxtPath, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}
}

// alAddUsers is a panel with a fake easy-rsa and these users.
func alAddUsers(t *testing.T, names ...string) *OvpnAdmin {
	t.Helper()
	oAdmin, _ := setupFakeEasyrsa(t)
	alWriteIndex(t, names...)
	return oAdmin
}
