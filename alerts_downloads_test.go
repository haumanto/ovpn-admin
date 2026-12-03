package main

// T26 of the anomaly alerts: GET /api/alerts/downloads, on a clock the test moves. T is the first download. Every
// "complete" false answer is checked for its whole sentence and for having no users and no downloads. The cases (a) to (z)
// are the ones of the design, one to a function; each one starts from a fresh state and a fresh directory.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// the sentences are written out here, whole, and not read from the code: a reworded sentence is a change of the contract.
const (
	t26File    = "state file: alerts-state.json is missing, unreadable or not what this build writes. No list: rotate every user."
	t26Unsaved = "not saved: the last save of alerts-state.json failed, so the file is behind. No list: rotate every user."
	t26Off     = "signal off: config-download-burst is switched off and records no download. No list: rotate every user."
	t26Record  = "record starts later: the state began recording at or after since. No list: rotate every user."
	t26Stale   = "stale window: since is 15 minutes or more before the newest download in the state, so names are already dropped. No list: rotate every user."
	t26Limit   = "name limit: the list would hold 256 names, the limit of the state, so names may be missing. No list: rotate every user."
	t26Odd     = "odd name: a download is recorded under a name the state cannot hold exactly. No list: rotate every user."
)

// setClock moves the alerts clock to t (forward or back).
func (r *alRig) setClock(t time.Time) { r.clock.advance(t.Sub(r.clock.now())) }

// twenty is case (a)'s setup: 20 users, one a second from T. It returns T; the clock is then at T+20.
func (r *alRig) twenty() time.Time {
	T := r.startAt()
	r.downloads("203.0.113.7", alUsers(1, 20)...)
	return T
}

// readQuery is a read with a hand-written query string.
func (r *alRig) readQuery(query string) (int, map[string]any, string) {
	r.t.Helper()
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).alertsDownloadsHandler(rec, r.basicReq(http.MethodGet, loopback, "/api/alerts/downloads?"+query, nil))
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m, rec.Body.String()
}

func (r *alRig) wantNoListAt(what string, since time.Time, why string) {
	r.t.Helper()
	code, m, raw := r.readSince(since)
	wantNoList(r.t, what, code, m, raw, why)
}

func (r *alRig) wantListAt(what string, since time.Time, users []string) {
	r.t.Helper()
	code, m, raw := r.readSince(since)
	wantList(r.t, what, code, m, raw, users)
}

func names(from, to int) []string { return alUsers(from, to-from+1) } // user<from> to user<to>, sorted

func TestAlertsT26DownloadsRead(t *testing.T) {
	cases := []struct {
		id string
		fn func(t *testing.T)
	}{
		{"a", t26a}, {"b", t26b}, {"c", t26c}, {"d", t26d}, {"e", t26e}, {"f", t26f}, {"g", t26g}, {"h", t26h}, {"i", t26i},
		{"j", t26j}, {"k", t26k}, {"l", t26l}, {"m", t26m}, {"n", t26n}, {"o", t26o}, {"p", t26p}, {"q", t26q}, {"r", t26r},
		{"s", t26s}, {"t", t26t}, {"u", t26u}, {"v", t26v}, {"w", t26w}, {"x", t26x}, {"y", t26y}, {"z", t26z},
	}
	for _, c := range cases {
		t.Run("("+c.id+")", c.fn)
	}
}

// (a) 20 users, one a second from T; since=T: complete, 20 names, sorted. A full window is listed.
func t26a(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	r.wantListAt("since=T", T, names(1, 20))
	// the answer is one JSON object with exactly these keys in this order
	_, _, raw := r.readSince(T)
	want := `{"since":"` + T.UTC().Format(time.RFC3339) + `","complete":true,"downloads":20,"users":["user001"`
	if !strings.HasPrefix(raw, want) || !strings.HasSuffix(raw, `"user020"]}`) {
		t.Errorf("the shape of the answer: %s", raw)
	}
}

// (b) Then a 21st user at T+899: 21 names. A 22nd at T+900: the name of T is dropped, since=T gets the stale window
// sentence from then on, since=T+1 gets complete and 21 names. The compare is that of step 1: 899 in, 900 out.
func t26b(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	r.setClock(T.Add(899 * time.Second))
	r.download("user021", "203.0.113.7")
	r.wantListAt("21 names at T+899", T, names(1, 21))
	r.setClock(T.Add(900 * time.Second))
	r.download("user022", "203.0.113.7")
	r.wantNoListAt("since=T after the 22nd", T, t26Stale)
	r.wantListAt("since=T+1", T.Add(time.Second), names(2, 22))
}

// (c) After (a) and no download, an hour later: a GET /api/alerts, then a login from a new address, which makes signal 1
// save, then the read with since=T: complete, 20 names. Neither a view nor a save takes a name out (S1).
func t26c(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	r.clock.advance(time.Hour)
	if users := r.viewSignal(alertSignalBurst)["users"].([]any); len(users) != 20 {
		t.Fatalf("the view an hour later shows %d names", len(users))
	}
	r.a.loginNewSource("203.0.113.50")
	r.wait()
	r.wantListAt("since=T an hour later", T, names(1, 20))
}

func (r *alRig) wait() { r.a.wait() }

// (d) After (a), in a state begun two hours before, since=T-3600: the stale window sentence.
func t26d(t *testing.T) {
	r := newAlRig(t, alOpts{})
	r.clock.advance(2 * time.Hour)
	T := r.twenty()
	r.wantNoListAt("since an hour before T", T.Add(-time.Hour), t26Stale)
}

// (e) since one second after the alerts clock, and one that does not parse: 400, no audit.read record.
func t26e(t *testing.T) {
	r := newAlRig(t, alOpts{})
	r.twenty()
	for name, q := range map[string]string{
		"one second ahead": "since=" + r.clock.now().Add(time.Second).UTC().Format(time.RFC3339),
		"not a time":       "since=yesterday",
		"no since":         "",
		"a date only":      "since=2026-12-02",
		"unix seconds":     "since=" + strconv.FormatInt(r.clock.now().Unix(), 10),
	} {
		code, _, raw := r.readQuery(q)
		if code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, raw)
		}
	}
	if n := len(r.records(auditActAuditRead)); n != 0 {
		t.Errorf("a 400 wrote %d audit.read records", n)
	}
	// the clock itself is not in the future: since = the clock lists the names from 10 seconds before it
	r.wantListAt("since = the clock", r.clock.now(), names(11, 20))
}

// (f) The file removed: the state file sentence. The file cut in half, and one with "version": 2: the same sentence, and the
// file is now alerts-state.json.corrupt-<time>, the time from the alerts clock. A symlink in its place: the same sentence,
// its target not read, and the symlink still there, because the read moves nothing it could not open.
func t26f(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.twenty()
		if err := os.Remove(r.statePath()); err != nil {
			t.Fatal(err)
		}
		r.wantNoListAt("file removed", T, t26File)
		if len(r.asides()) != 0 {
			t.Errorf("a missing file was moved aside: %v", r.asides())
		}
	})
	for name, damage := range map[string]func(string) string{
		"cut in half": func(s string) string { return s[:len(s)/2] },
		"version 2":   func(s string) string { return strings.Replace(s, `"version":1`, `"version":2`, 1) },
	} {
		damage := damage
		t.Run(name, func(t *testing.T) {
			r := newAlRig(t, alOpts{})
			T := r.twenty()
			raw, err := os.ReadFile(r.statePath())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(r.statePath(), []byte(damage(string(raw))), 0600); err != nil {
				t.Fatal(err)
			}
			r.wantNoListAt(name, T, t26File)
			want := r.statePath() + ".corrupt-" + strconv.FormatInt(r.clock.now().Unix(), 10)
			if got := r.asides(); len(got) != 1 || got[0] != want {
				t.Errorf("aside files %v, want exactly %s (the time of the alerts clock)", got, want)
			}
			if _, err := os.Lstat(r.statePath()); err == nil {
				t.Errorf("the damaged file is still at its path")
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.twenty()
		target := r.dir + "/elsewhere.json"
		raw, _ := os.ReadFile(r.statePath())
		if err := os.WriteFile(target, raw, 0600); err != nil { // a good file: if the read followed the link it would answer complete
			t.Fatal(err)
		}
		if err := os.Remove(r.statePath()); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, r.statePath()); err != nil {
			t.Fatal(err)
		}
		r.wantNoListAt("symlink", T, t26File)
		if fi, err := os.Lstat(r.statePath()); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the symlink was moved or replaced: %v %v", fi, err)
		}
		if len(r.asides()) != 0 {
			t.Errorf("a file the read could not open was moved aside: %v", r.asides())
		}
	})
}

// (g) After (a) the save is made to fail and a new user is downloaded, answered as ever: the not saved sentence. Saves work
// again and one more user: complete, with both.
func t26g(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	repair := r.failSaves()
	r.download("user021", "203.0.113.7")
	r.wantNoListAt("save failing", T, t26Unsaved)
	repair()
	r.clock.advance(time.Second)
	r.download("user022", "203.0.113.7")
	r.wantListAt("saves work again", T, names(1, 22))
}

// (h) Signal 3 switched off: the signal off sentence. On again at T2: since=T, T2-1 and T2 get the record starts later
// sentence, since=T2+1 gets complete, downloads 0, users []. Switched on once more while it is on: 200, from is still T2, no
// record, no line.
func t26h(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	post := func(on string) int {
		return r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", map[string][]string{"name": {alertSignalBurst}, "enabled": {on}}).Code
	}
	if code := post("false"); code != http.StatusOK {
		t.Fatalf("off: %d", code)
	}
	r.wantNoListAt("switched off", T, t26Off)
	r.clock.advance(10 * time.Second)
	T2 := r.clock.now()
	if code := post("true"); code != http.StatusOK {
		t.Fatalf("on: %d", code)
	}
	r.clock.advance(2 * time.Second)
	for name, since := range map[string]time.Time{"since=T": T, "since=T2-1": T2.Add(-time.Second), "since=T2": T2} {
		r.wantNoListAt(name, since, t26Record)
	}
	code, m, raw := r.readSince(T2.Add(time.Second))
	want := `{"since":"` + T2.Add(time.Second).UTC().Format(time.RFC3339) + `","complete":true,"downloads":0,"users":[]}`
	if code != 200 || m["complete"] != true || raw != want {
		t.Errorf("since=T2+1:\n got %s\nwant %s", raw, want)
	}
	configs, lines := len(r.records(auditActAlertConfig)), len(r.sent())
	if code := post("true"); code != http.StatusOK {
		t.Fatalf("on again: %d", code)
	}
	if got := r.stateFile().Signals.Burst.From; got != T2.Unix() {
		t.Errorf("from moved to %d, want %d", got, T2.Unix())
	}
	if n := len(r.records(auditActAlertConfig)); n != configs || len(r.sent()) != lines {
		t.Errorf("switching on while on wrote %d records (was %d) and sent %d lines (was %d)", n, configs, len(r.sent()), lines)
	}
	if code, m, raw := r.readSince(T2.Add(time.Second)); code != 200 || m["complete"] != true {
		t.Errorf("after the redundant switch: %s", raw)
	}
}

// (i) After (a): the stop save, the clock moved on an hour, then a new state object: the answer of (a), byte for byte. A load
// that drops old names fails here. The same with the file removed first: since=T gets the record starts later sentence.
func t26i(t *testing.T) {
	stop := func(r *alRig) {
		r.wait()
		r.a.stopSave(false)
		r.clock.advance(time.Hour)
	}
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	_, _, before := r.readSince(T)
	stop(r)
	if err := r.restart(false); err != nil {
		t.Fatal(err)
	}
	_, _, after := r.readSince(T)
	if before != after {
		t.Errorf("the answer changed over a clean stop:\n before %s\n after  %s", before, after)
	}
	r.wantListAt("after the restart", T, names(1, 20))

	r2 := newAlRig(t, alOpts{})
	T = r2.twenty()
	stop(r2)
	if err := os.Remove(r2.statePath()); err != nil {
		t.Fatal(err)
	}
	if err := r2.restart(false); err != nil {
		t.Fatal(err)
	}
	r2.wantNoListAt("file removed before the restart", T, t26Record)
}

// (j) 255 users, one a second from T: 255 names. One more: the name limit sentence; with since=T+11, complete and 255 names.
func t26j(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.startAt()
	r.downloads("203.0.113.7", alUsers(1, 255)...)
	r.wantListAt("255 names", T, names(1, 255))
	r.download("user256", "203.0.113.7")
	r.wantNoListAt("256 names", T, t26Limit)
	r.wantListAt("since=T+11", T.Add(11*time.Second), names(2, 256))
}

// (k) One user five times: one name, downloads 1. A repeat 5 seconds after its save, read at once with since at the repeat:
// the name is listed, though the file holds the older time. That is the 10 seconds.
func t26k(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.startAt()
	for i := 0; i < 5; i++ {
		r.download("alice", "203.0.113.7")
		r.clock.advance(time.Second)
	}
	r.wantListAt("one user five times", T, []string{"alice"})
	r.setClock(T.Add(5 * time.Second))
	r.download("alice", "203.0.113.7")
	if got := r.stateFile().Signals.Burst.Recent["alice"].T; got != T.Unix() {
		t.Fatalf("the file holds %d for alice, want the older time %d", got, T.Unix())
	}
	r.wantListAt("since at the repeat", T.Add(5*time.Second), []string{"alice"})
}

// (l) A certificate name with a space, in range: the odd name sentence, and signal 3 still counts it. A user named as the
// Basic password: listed under that name by the read, and shown as [redacted] in the line of signal 3 and its log line.
func t26l(t *testing.T) {
	t.Run("a name with a space", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.startAt()
		r.downloads("203.0.113.7", append(alUsers(1, 10), "bob smith")...)
		lines := r.burstLines()
		if len(lines) != 1 || !strings.Contains(lines[0], "of 11 users") {
			t.Fatalf("a name with a space must still count: %q", lines)
		}
		if strings.Contains(lines[0], "bob smith") || !strings.Contains(lines[0], "sha256:") {
			t.Errorf("a name outside the panel's rules is printed as its digest key: %q", lines[0])
		}
		r.wantNoListAt("odd name", T, t26Odd)
	})
	t.Run("a user named as the Basic password", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		hook := hookLog(t)
		T := r.startAt()
		r.downloads("203.0.113.7", append(alUsers(1, 10), honestAdminPass)...)
		lines := r.burstLines()
		if len(lines) != 1 || strings.Contains(lines[0], honestAdminPass) || !strings.Contains(lines[0], "[redacted]") {
			t.Fatalf("the line must show [redacted] for a user named as the password: %q", lines)
		}
		var logged bool
		for _, e := range hook.AllEntries() {
			if strings.Contains(e.Message, honestAdminPass) {
				t.Errorf("the password is in a log line: %q", e.Message)
			}
			logged = logged || (e.Level == log.ErrorLevel && strings.Contains(e.Message, "[redacted]"))
		}
		if !logged {
			t.Errorf("the log line of signal 3 does not show [redacted]:\n%s", logText(hook))
		}
		code, m, raw := r.readSince(T)
		wantList(t, "the read lists the name as it is", code, m, raw, append([]string{honestAdminPass}, alUsers(1, 10)...))
		for _, rec := range r.records(auditActAlertNotify) {
			if strings.Contains(rec.Detail, honestAdminPass) {
				t.Errorf("the password is in an alert.notify detail: %q", rec.Detail)
			}
		}
	})
}

// (m) The since of a signal 3 line, read in the same second: complete and all 11 names, also when the oldest was 899
// seconds old at the line. On test 5 the line and the read agree. They can differ on the side of no list: with the save
// failing when the line fires, the same read gets the not saved sentence; with a name with a space among the 11, the odd
// name sentence.
func t26m(t *testing.T) {
	line := func(r *alRig) time.Time {
		t.Helper()
		got := r.burstLines()
		if len(got) != 1 {
			t.Fatalf("%d lines", len(got))
		}
		m := alSinceInLine.FindStringSubmatch(got[0])
		if m == nil {
			t.Fatalf("no since in %q", got[0])
		}
		since, err := time.Parse(time.RFC3339, m[1])
		if err != nil {
			t.Fatal(err)
		}
		return since
	}
	fill := func(r *alRig, extra func()) time.Time {
		T := r.startAt()
		r.download("user001", "203.0.113.7")
		r.setClock(T.Add(899 * time.Second))
		if extra != nil {
			extra()
		}
		for _, n := range alUsers(2, 10) { // the other ten, all in the second 899 after the oldest
			r.download(n, "203.0.113.7")
		}
		return T
	}
	t.Run("agree", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := fill(r, nil)
		since := line(r)
		if !since.Equal(T) {
			t.Fatalf("the since of the line is %s, want the oldest download %s", since, T)
		}
		// the clock is still in the second of the last download; the oldest was 899 seconds old at the line
		code, m, raw := r.readSince(since)
		wantList(t, "the read with the since of the line", code, m, raw, names(1, 11))
	})
	t.Run("save failing when the line fires", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := fill(r, func() { r.failSaves() })
		since := line(r)
		if !since.Equal(T) {
			t.Fatalf("since %s", since)
		}
		r.wantNoListAt("the read of a line whose save failed", since, t26Unsaved)
	})
	t.Run("a name with a space among the 11", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.startAt()
		r.download("user001", "203.0.113.7")
		r.setClock(T.Add(899 * time.Second))
		for _, n := range append(alUsers(2, 9), "bob smith") {
			r.download(n, "203.0.113.7")
		}
		since := line(r)
		r.wantNoListAt("the read of a line with an odd name", since, t26Odd)
	})
}

// (n) Two causes at once give the earlier sentence: the file removed and the signal off, the state file one; the save
// failing and since an hour back, the not saved one.
func t26n(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", map[string][]string{"name": {alertSignalBurst}, "enabled": {"false"}})
	if err := os.Remove(r.statePath()); err != nil {
		t.Fatal(err)
	}
	r.wantNoListAt("file removed and signal off", T, t26File)

	r2 := newAlRig(t, alOpts{})
	T = r2.twenty()
	r2.failSaves()
	r2.download("user021", "203.0.113.7")
	r2.wantNoListAt("save failing and since an hour back", T.Add(-time.Hour), t26Unsaved)
}

// (o) From an allowed, unlocked source, refused with no audit.read record: no credentials in mode basic (401), none
// configured (403), no session or only a correct Basic header in mode session-totp (401), the handler called with an
// unproven request in either mode (403). An answered call, complete or not, writes one record; a HEAD gets no body and one.
func t26o(t *testing.T) {
	const target = "/api/alerts/downloads?since=2026-12-02T13:00:00Z"
	allow := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	remote := "192.0.2.10:4000"
	noRecord := func(r *alRig, what string) {
		t.Helper()
		if n := len(r.records(auditActAuditRead)); n != 0 {
			t.Errorf("%s: %d audit.read records, want none", what, n)
		}
	}
	t.Run("basic, no credentials", func(t *testing.T) {
		r := newAlRig(t, alOpts{allow: allow})
		r.twenty()
		h := r.basicChain()
		if rec := r.serve(h, sxReq(http.MethodGet, target, remote, nil)); rec.Code != http.StatusUnauthorized {
			t.Errorf("no credentials: %d, want 401", rec.Code)
		}
		bad := sxReq(http.MethodGet, target, remote, nil)
		bad.SetBasicAuth(honestAdminUser, "wrong-password")
		if rec := r.serve(h, bad); rec.Code != http.StatusUnauthorized {
			t.Errorf("wrong credentials: %d, want 401", rec.Code)
		}
		noRecord(r, "mode basic, refused")
	})
	t.Run("basic, none configured", func(t *testing.T) {
		r := newAlRig(t, alOpts{allow: allow})
		r.twenty()
		setFlag(t, basicUsername, "")
		setFlag(t, basicPassword, "")
		h := buildAuthChain(r.mux, "", "", nil, authConfig{maxFailures: 5, window: 15 * time.Minute, allow: allow}, "/ping")
		if rec := r.serve(h, sxReq(http.MethodGet, target, remote, nil)); rec.Code != http.StatusForbidden {
			t.Errorf("no credentials configured: %d, want 403", rec.Code)
		}
		noRecord(r, "no credentials configured")
	})
	t.Run("session-totp", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/alerts/downloads", (&OvpnAdmin{}).alertsDownloadsHandler)
		r, sx := alSession(t, sxOpts{allowHTTP: true, allow: allow, app: mux})
		r.twenty()
		if rec := sx.do(sxReq(http.MethodGet, target, remote, nil)); rec.Code != http.StatusUnauthorized {
			t.Errorf("no session: %d, want 401", rec.Code)
		}
		if rec := sx.do(sxBasic(sxReq(http.MethodGet, target, remote, nil))); rec.Code != http.StatusUnauthorized {
			t.Errorf("only a correct Basic header: %d, want 401", rec.Code)
		}
		noRecord(r, "mode session-totp, refused")
	})
	t.Run("an unproven request that reaches a handler", func(t *testing.T) {
		for _, session := range []bool{false, true} {
			r := newAlRig(t, alOpts{})
			r.twenty()
			setFlag(t, &adminSessionMode, session)
			oa := &OvpnAdmin{}
			for name, c := range map[string]struct {
				h      http.HandlerFunc
				method string
				form   map[string][]string
			}{
				"view":      {oa.alertsViewHandler, http.MethodGet, nil},
				"downloads": {oa.alertsDownloadsHandler, http.MethodGet, nil},
				"signal":    {oa.alertsSignalHandler, http.MethodPost, map[string][]string{"name": {alertSignalBurst}, "enabled": {"false"}}},
				"baseline":  {oa.alertsBaselineHandler, http.MethodPost, map[string][]string{"name": {alertSignalLogin}, "source": {"all"}}},
			} {
				rec := httptest.NewRecorder()
				req := sxReq(c.method, target, remote, c.form) // no credentials
				c.h(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Errorf("%s with no proof (session mode %v): %d, want 403", name, session, rec.Code)
				}
				if session { // a correct Basic header is not a proof in mode session-totp
					rec = httptest.NewRecorder()
					req = sxBasic(sxReq(c.method, target, remote, c.form))
					c.h(rec, req)
					if rec.Code != http.StatusForbidden {
						t.Errorf("%s with only Basic (session mode): %d, want 403", name, rec.Code)
					}
				}
			}
			noRecord(r, "an unproven request")
			if n := len(r.records(auditActAlertConfig)); n != 0 {
				t.Errorf("an unproven request wrote %d alert.config records", n)
			}
			if v := r.viewSignal(alertSignalBurst); v["enabled"] != true {
				t.Errorf("an unproven request switched the signal off")
			}
		}
	})
	t.Run("an answered call writes one record", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.twenty()
		r.readSince(T) // complete
		if recs := r.records(auditActAuditRead); len(recs) != 1 || recs[0].Target != alertsStateFileName || !strings.Contains(recs[0].Detail, "users=20") ||
			!strings.Contains(recs[0].Detail, "since="+T.UTC().Format(time.RFC3339)) {
			t.Fatalf("records after a complete answer: %+v", recs)
		}
		r.readSince(T.Add(-time.Hour)) // not complete: this is before the state began
		if recs := r.records(auditActAuditRead); len(recs) != 2 || !strings.Contains(recs[1].Detail, "no list: record starts later") {
			t.Fatalf("records after an answer with no list: %+v", recs)
		}
		rec := httptest.NewRecorder()
		(&OvpnAdmin{}).alertsDownloadsHandler(rec, r.basicReq(http.MethodHead, loopback, "/api/alerts/downloads?since="+T.UTC().Format(time.RFC3339), nil))
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Errorf("HEAD: %d with %d bytes of body", rec.Code, rec.Body.Len())
		}
		if n := len(r.records(auditActAuditRead)); n != 3 {
			t.Errorf("%d audit.read records after three answered calls (one a HEAD), want 3", n)
		}
		rec = httptest.NewRecorder()
		(&OvpnAdmin{}).alertsDownloadsHandler(rec, r.basicReq(http.MethodPost, loopback, "/api/alerts/downloads?since="+T.UTC().Format(time.RFC3339), nil))
		if rec.Code != http.StatusMethodNotAllowed || len(r.records(auditActAuditRead)) != 3 {
			t.Errorf("POST on the read: %d, %d records", rec.Code, len(r.records(auditActAuditRead)))
		}
	})
}

// (p) After (a): the stop save, a new state object an hour later, a GET /api/alerts and a login from a new address (a save by
// signal 1), then since=T: complete, 20 names.
func t26p(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	r.wait()
	r.a.stopSave(false)
	r.clock.advance(time.Hour)
	if err := r.restart(false); err != nil {
		t.Fatal(err)
	}
	r.view()
	r.a.loginNewSource("203.0.113.50")
	r.wait()
	r.wantListAt("since=T", T, names(1, 20))
}

// (q) One user at T and again every 9 seconds for 60 seconds, the last time at T+54, no restart. After the repeat at T+45
// the file holds T+36 for the name, and after the last it holds T+54. since=T+54: the name is listed.
func t26q(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.startAt()
	held := func() int64 { return r.stateFile().Signals.Burst.Recent["alice"].T }
	for s := 0; s <= 54; s += 9 {
		r.setClock(T.Add(time.Duration(s) * time.Second))
		r.download("alice", "203.0.113.7")
		if s == 45 && held() != T.Unix()+36 {
			t.Errorf("after the repeat at T+45 the file holds T+%d, want T+36", held()-T.Unix())
		}
	}
	if held() != T.Unix()+54 {
		t.Errorf("after the last repeat the file holds T+%d, want T+54", held()-T.Unix())
	}
	r.wantListAt("since=T+54", T.Add(54*time.Second), []string{"alice"})
}

// (r) The flag and the file. After (a) the save fails and user N is downloaded: the flag is set and the file lacks N. A
// read with since=T runs; at the seam saves work again and one more user is downloaded, which clears the flag. That read
// answers the not saved sentence, because it copied the flag before it opened the file. The next read: complete, N among
// the names.
func t26r(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	repair := r.failSaves()
	r.download("user021", "203.0.113.7")
	if _, in := r.stateFile().Signals.Burst.Recent["user021"]; in {
		t.Fatal("the file has user021 although the save failed")
	}
	r.a.readSeam = func() {
		repair()
		r.clock.advance(time.Second)
		r.download("user022", "203.0.113.7")
	}
	r.wantNoListAt("the read that straddles the repair", T, t26Unsaved)
	r.a.readSeam = nil
	r.wantListAt("the next read", T, names(1, 22))
}

// (s) After (j), a 257th user at T+256: the cap pushes out the name of T. since=T: the name limit sentence. since=T+21:
// complete, 246 names, the 257th among them. The oldest name goes out, not the newest.
func t26s(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.startAt()
	r.downloads("203.0.113.7", alUsers(1, 256)...)
	r.download("user257", "203.0.113.7")
	r.wantNoListAt("257 users", T, t26Limit)
	r.wantListAt("since=T+21", T.Add(21*time.Second), names(12, 257))
	if _, in := r.stateFile().Signals.Burst.Recent["user001"]; in {
		t.Errorf("the name of T is still in the state at the cap")
	}
}

// (t) Moving aside. A corrupt file is read and, at the seam, replaced by a good one: the state file sentence, and the good file
// is not moved. Two reads in one second of one corrupt file: the first moves it aside, the second moves nothing, one aside file
// exists. A second corrupt file written and read in that same second gets the second aside name and both are kept.
func t26t(t *testing.T) {
	t.Run("replaced at the seam", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.twenty()
		good, err := os.ReadFile(r.statePath())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.statePath(), []byte("garbage"), 0600); err != nil {
			t.Fatal(err)
		}
		r.a.readSeam = func() { // a new file, a new inode, at the same path
			if err := writeFileAtomic0600(r.statePath(), good); err != nil {
				t.Error(err)
			}
		}
		r.wantNoListAt("the corrupt file that was replaced", T, t26File)
		r.a.readSeam = nil
		if got := r.asides(); len(got) != 0 {
			t.Errorf("the good file that took the path was moved aside: %v", got)
		}
		r.wantListAt("the good file that took the path", T, names(1, 20))
	})
	t.Run("two reads and a second corrupt file in one second", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		T := r.twenty()
		aside := r.statePath() + ".corrupt-" + strconv.FormatInt(r.clock.now().Unix(), 10)
		if err := os.WriteFile(r.statePath(), []byte("garbage one"), 0600); err != nil {
			t.Fatal(err)
		}
		r.wantNoListAt("first read", T, t26File)
		r.wantNoListAt("second read", T, t26File)
		if got := r.asides(); len(got) != 1 || got[0] != aside {
			t.Fatalf("aside files after two reads: %v, want exactly %s", got, aside)
		}
		if err := os.WriteFile(r.statePath(), []byte("garbage two"), 0600); err != nil {
			t.Fatal(err)
		}
		r.wantNoListAt("third read", T, t26File)
		got := r.asides()
		if len(got) != 2 {
			t.Fatalf("aside files after a second corrupt file: %v", got)
		}
		first, _ := os.ReadFile(aside)
		second, _ := os.ReadFile(aside + ".2")
		if string(first) != "garbage one" || string(second) != "garbage two" {
			t.Errorf("the two aside files hold %q and %q, want both kept in order", first, second)
		}
	})
}

// (u) A clock set back. User A at T, B at T+10, X at T+905, which drops A. The clock is set back 600 seconds and X is
// downloaded again at T+310: X keeps T+905, and since=T gets the stale window sentence.
func t26u(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.startAt()
	r.download("userA", "203.0.113.7")
	r.setClock(T.Add(10 * time.Second))
	r.download("userB", "203.0.113.7")
	r.setClock(T.Add(905 * time.Second))
	r.download("userX", "203.0.113.7")
	r.setClock(T.Add(310 * time.Second)) // set back by 595: the clock of the case
	r.download("userX", "203.0.113.7")
	if got := r.stateFile().Signals.Burst.Recent["userX"].T; got != T.Unix()+905 {
		t.Errorf("X holds T+%d after the refresh with a clock set back, want T+905 (a refresh never lowers a time)", got-T.Unix())
	}
	r.wantNoListAt("since=T after the clock was set back", T, t26Stale)
	// the memory must hold the same: a new name saves the whole state at once, and X must still be T+905 in the file
	r.setClock(T.Add(320 * time.Second))
	r.download("userY", "203.0.113.7")
	if got := r.stateFile().Signals.Burst.Recent["userX"].T; got != T.Unix()+905 {
		t.Errorf("after a later save X holds T+%d, want T+905: the refresh lowered the time in memory", got-T.Unix())
	}
	r.wantNoListAt("since=T after a save made with the clock set back", T, t26Stale)
}

// (v) The edges. After (a), since=T+19, which is newest: complete, the 11 names from T+9 on. In a state whose from is F:
// since=F-1 and since=F get the record starts later sentence, since=F+1 does not.
func t26v(t *testing.T) {
	r := newAlRig(t, alOpts{})
	F := r.clock.now()
	T := r.twenty()
	r.wantListAt("since = newest", T.Add(19*time.Second), names(10, 20))
	r.wantNoListAt("since=F-1", F.Add(-time.Second), t26Record)
	r.wantNoListAt("since=F", F, t26Record)
	r.wantListAt("since=F+1", F.Add(time.Second), names(1, 20))
}

// (w) A hard stop. After (a) a new state object with no stop save: one error log line at the load, since=T gets the record
// starts later sentence, and GET /api/alerts still shows the 20 names, which still count for the line. A read made before that
// stop: the answer of (a).
func t26w(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	_, _, before := r.readSince(T)
	wantA := `{"since":"` + T.UTC().Format(time.RFC3339) + `","complete":true,"downloads":20,"users":["user001"`
	if !strings.HasPrefix(before, wantA) {
		t.Fatalf("the read before the stop is not the answer of (a): %s", before)
	}
	hook := hookLog(t)
	r.wait()
	if err := r.restart(false); err != nil {
		t.Fatal(err)
	}
	var errLines int
	for _, e := range hook.AllEntries() {
		if e.Level == log.ErrorLevel && e.Message == "alerts: the last stop was not clean, so config-download-burst can list downloads from now on only" {
			errLines++
		}
	}
	if errLines != 1 {
		t.Errorf("%d error lines at the load of an unclean file, want 1:\n%s", errLines, logText(hook))
	}
	r.wantNoListAt("since=T after a hard stop", T, t26Record)
	v := r.viewSignal(alertSignalBurst)
	if users := v["users"].([]any); len(users) != 20 || v["count"] != float64(20) || v["active"] != true {
		t.Errorf("the view after a hard stop: %v", v)
	}
	// the count and the lines are as before: a new user at once is no second line
	r.download("user021", "203.0.113.7")
	if got := r.burstLines(); len(got) != 1 {
		t.Errorf("a hard stop made the next download send a line: %d lines in all", len(got))
	}
	if got := r.sentWith("ovpn-admin: "); len(got) != 1 {
		t.Errorf("a start after a hard stop sends no Telegram line, but %d lines were sent", len(got))
	}
}

// (x) A failed save and a stop. After (a) the save fails and a new user is downloaded; saves work again, the stop save, a new
// state object: since=T gets complete and 21 names. The same with the stop save failing too and the new state object on a
// directory that works: the record starts later sentence.
func t26x(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	repair := r.failSaves()
	r.download("user021", "203.0.113.7")
	repair()
	r.wait()
	r.a.stopSave(false)
	if err := r.restart(false); err != nil {
		t.Fatal(err)
	}
	r.wantListAt("the stop save made the file whole", T, names(1, 21))

	r2 := newAlRig(t, alOpts{})
	T = r2.twenty()
	r2.failSaves()
	r2.download("user021", "203.0.113.7")
	r2.wait()
	r2.a.stopSave(false) // fails too
	if err := r2.restart(false); err != nil {
		t.Fatal(err)
	}
	r2.wantNoListAt("the stop save failed too", T, t26Record)
}

// (y) The stop save. Told that Shutdown gave up, it saves with clean false, and a new state object answers since=T with the
// record starts later sentence. Called before the state is loaded, it writes nothing. A save after the stop save writes clean
// false again.
func t26y(t *testing.T) {
	r := newAlRig(t, alOpts{})
	T := r.twenty()
	r.wait()
	r.a.stopSave(true)
	if r.stateFile().Clean {
		t.Errorf("a stop save after a Shutdown that gave up wrote clean true")
	}
	if err := r.restart(false); err != nil {
		t.Fatal(err)
	}
	r.wantNoListAt("after a stop that gave up", T, t26Record)

	dir := t.TempDir()
	fresh := newAlertsState(authConfig{}, "x", dir)
	fresh.stopSave(false)
	fresh.stopSave(true)
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("a stop save before the state was loaded wrote %d files", len(ents))
	}
	var nilState *alertsState
	nilState.stopSave(false) // no state at all: nothing happens

	r2 := newAlRig(t, alOpts{})
	r2.twenty()
	r2.wait()
	r2.a.stopSave(false)
	if !r2.stateFile().Clean {
		t.Fatalf("a clean stop save wrote clean false")
	}
	r2.download("user021", "203.0.113.7")
	if r2.stateFile().Clean {
		t.Errorf("a save after the stop save left clean true")
	}
}

// (z) What a load cannot keep. A file with from 0, one with no from, one with an entry whose t is 0, one with 257 entries:
// each loads, from is the clock of the load, a since before it gets the record starts later sentence and a since a second
// after it gets complete.
func t26z(t *testing.T) {
	base := func(t *testing.T) (*alRig, time.Time, map[string]any) {
		r := newAlRig(t, alOpts{})
		T := r.twenty()
		r.wait()
		r.a.stopSave(false) // a clean stop: the only reason to set from is what the case changes
		raw, err := os.ReadFile(r.statePath())
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return r, T, m
	}
	burst := func(m map[string]any) map[string]any {
		return m["signals"].(map[string]any)["config-download-burst"].(map[string]any)
	}
	restart := func(t *testing.T, r *alRig, m map[string]any) time.Time {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.statePath(), raw, 0600); err != nil {
			t.Fatal(err)
		}
		r.clock.advance(time.Hour)
		if err := r.restart(false); err != nil {
			t.Fatalf("the load must not fail: %v", err)
		}
		return r.clock.now()
	}
	t.Run("control: a clean file keeps from", func(t *testing.T) {
		r, T, m := base(t)
		restart(t, r, m)
		r.wantListAt("since=T", T, names(1, 20))
	})
	for name, change := range map[string]func(b map[string]any){
		"from 0":       func(b map[string]any) { b["from"] = 0 },
		"no from":      func(b map[string]any) { delete(b, "from") },
		"an entry t 0": func(b map[string]any) { b["recent"].(map[string]any)["user001"] = map[string]any{"t": 0, "src": ""} },
		"257 entries": func(b map[string]any) {
			rc := b["recent"].(map[string]any)
			for i := 0; i < 257; i++ {
				rc["many"+strconv.Itoa(1000+i)] = map[string]any{"t": 1700000000 + i, "src": ""}
			}
		},
		"a key that is no name": func(b map[string]any) {
			b["recent"].(map[string]any)["bob smith"] = map[string]any{"t": 1700000000, "src": ""}
		},
	} {
		change := change
		t.Run(name, func(t *testing.T) {
			r, T, m := base(t)
			change(burst(m))
			L := restart(t, r, m)
			r.wantNoListAt("since before the load", T, t26Record)
			r.wantNoListAt("since = the clock of the load", L, t26Record)
			r.clock.advance(2 * time.Second)
			code, body, raw := r.readSince(L.Add(time.Second))
			if code != 200 || body["complete"] != true {
				t.Errorf("since a second after the load: %d %s", code, raw)
			}
			if got := r.stateFile().Signals.Burst.From; got != L.Unix() {
				t.Errorf("from is %d, want the clock of the load %d", got, L.Unix())
			}
			if n := len(r.stateFile().Signals.Burst.Recent); n > alertRecentMax {
				t.Errorf("%d entries kept, the limit is %d", n, alertRecentMax)
			}
		})
	}
}
