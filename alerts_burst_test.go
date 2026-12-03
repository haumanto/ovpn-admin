package main

// T7, T8, T18, T20, T21 and T25 of the anomaly alerts: signal 3, client configurations of more than 10 different users
// downloaded within 15 minutes. The decision function runs on a clock the test moves; the handler is the real
// userShowConfigHandler where the point is what the operator sees of a render.

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

var alSinceInLine = regexp.MustCompile(`listed by /api/alerts/downloads\?since=(\S+?),`)

const alBurstPrefix = "ovpn-admin: client configurations of "

func (r *alRig) burstLines() []string { return r.sentWith(alBurstPrefix) }

// downloads is a download of each name, a second apart, from src.
func (r *alRig) downloads(src string, names ...string) {
	for _, n := range names {
		r.download(n, src)
		r.clock.advance(time.Second)
	}
}

// startAt moves the clock a minute past the start of the state: a download at the second the state began cannot be listed.
func (r *alRig) startAt() time.Time {
	r.clock.advance(time.Minute)
	return r.clock.now()
}

// T7: ten different users send no line, the 11th one line, the 12th none; one user twenty times none; after 15 quiet
// minutes eleven more are one line again.
func TestAlertsT7ElevenDifferentUsersInFifteenMinutes(t *testing.T) {
	r := newAlRig(t, alOpts{})
	r.startAt()
	names := alUsers(1, 12)
	r.downloads("203.0.113.7", names[:10]...)
	if got := r.burstLines(); len(got) != 0 {
		t.Fatalf("ten users sent a line: %q", got)
	}
	r.downloads("203.0.113.7", names[10])
	if got := r.burstLines(); len(got) != 1 {
		t.Fatalf("the 11th user: %d lines, want 1", len(got))
	}
	r.downloads("203.0.113.7", names[11])
	if got := r.burstLines(); len(got) != 1 {
		t.Errorf("the 12th user sent a line: %q", got[1:])
	}
	recs := r.records(auditActAlertNotify)
	if len(recs) != 1 || recs[0].Target != alertSignalBurst || recs[0].Result != "ok" {
		t.Errorf("records: %+v", recs)
	}
	for _, n := range names {
		if strings.Contains(recs[0].Detail, n) {
			t.Errorf("a user name is in the audit detail: %q", recs[0].Detail)
		}
	}

	// after 15 minutes of quiet, eleven more: one line again
	r.clock.advance(15 * time.Minute)
	more := alUsers(101, 11)
	r.downloads("203.0.113.7", more[:10]...)
	if got := r.burstLines(); len(got) != 1 {
		t.Fatalf("ten users after the quiet sent a line: %d lines", len(got))
	}
	r.downloads("203.0.113.7", more[10])
	if got := r.burstLines(); len(got) != 2 || !strings.Contains(got[1], "of 11 users") {
		t.Errorf("eleven more after 15 quiet minutes: %q", got)
	}

	// one user twenty times: one name
	r2 := newAlRig(t, alOpts{})
	r2.startAt()
	for i := 0; i < 20; i++ {
		r2.downloads("203.0.113.7", "alice")
	}
	if got := r2.burstLines(); len(got) != 0 {
		t.Errorf("one user twenty times sent a line: %q", got)
	}
	if v := r2.viewSignal(alertSignalBurst); v["count"] != float64(1) {
		t.Errorf("one user twenty times counts as %v", v["count"])
	}
}

// T8: a render that fails (an unknown user, a name that is no file name, a template that fails) is not counted.
func TestAlertsT8AFailedRenderIsNotCounted(t *testing.T) {
	r := newAlRig(t, alOpts{})
	oAdmin := alAddUsers(t, "alice")
	h := r.basicChain(func(m *http.ServeMux) { m.HandleFunc("/api/user/config/show", oAdmin.userShowConfigHandler) })
	get := func(user string) int {
		return r.serve(h, r.basicReq(http.MethodGet, "203.0.113.7:4000", "/api/user/config/show?username="+user, nil)).Code
	}
	count := func() float64 { return r.viewSignal(alertSignalBurst)["count"].(float64) }
	for _, bad := range []string{"ghost", "..", "%2e%2e%2fetc", "", "a%2fb"} {
		get(bad)
	}
	if count() != 0 {
		t.Fatalf("a failed render was counted: %v", r.viewSignal(alertSignalBurst))
	}
	bad := t.TempDir() + "/bad.tpl"
	if err := os.WriteFile(bad, []byte("remote {{.NoSuchField}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	setFlag(t, clientConfigTemplatePath, bad)
	get("alice")
	if count() != 0 {
		t.Errorf("a template failure was counted: %v", r.viewSignal(alertSignalBurst))
	}
	setFlag(t, clientConfigTemplatePath, "")
	if code := get("alice"); code != http.StatusOK {
		t.Fatalf("a good render: %d", code)
	}
	if count() != 1 {
		t.Errorf("a good render was not counted: %v", r.viewSignal(alertSignalBurst))
	}
	if users := r.viewSignal(alertSignalBurst)["users"].([]any); len(users) != 1 || users[0] != "alice" {
		t.Errorf("users %v", users)
	}
}

// T18: signal 3 in mode session-totp is T7 through a session. The address in the line is the one of the downloading
// request, not the one the session was started from.
func TestAlertsT18ThroughASessionTheLineNamesTheDownloadingAddress(t *testing.T) {
	names := alUsers(1, 11)
	oAdmin := alAddUsers(t, names...)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/user/config/show", oAdmin.userShowConfigHandler)
	al, sx := alSession(t, sxOpts{allowHTTP: true, app: mux})
	rec := sx.postLogin("203.0.113.7:4000", honestAdminUser, honestAdminPass, sx.code())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("login: %d", rec.Code)
	}
	c := rec.Result().Cookies()[0]
	for i, n := range names {
		rec := sx.do(sxWithCookie(sxReq(http.MethodGet, "/api/user/config/show?username="+n, "198.51.100.9:4000", nil), c))
		if rec.Code != http.StatusOK {
			t.Fatalf("download %d: %d", i, rec.Code)
		}
		if got := al.burstLines(); len(got) != 0 && i < 10 {
			t.Fatalf("a line after %d users: %q", i+1, got)
		}
		sx.clock.advance(time.Second)
	}
	lines := al.burstLines()
	if len(lines) != 1 {
		t.Fatalf("%d signal 3 lines, want 1", len(lines))
	}
	l := lines[0]
	if !strings.HasPrefix(l, alBurstPrefix+"11 users downloaded within 15m0s from 198.51.100.9: user001, ") || strings.Contains(l, "203.0.113.7") {
		t.Errorf("the line must name the address of the downloading request, not the one the session began from: %q", l)
	}
	if !strings.Contains(l, "Not you? Change BASIC_PASSWORD, re-enroll the second factor, then rotate every user listed by /api/alerts/downloads?since=") {
		t.Errorf("the session-totp action sentence: %q", l)
	}
	if !strings.HasSuffix(l, ", not only these.") {
		t.Errorf("the ending: %q", l)
	}
}

// T20: at the 11th user the line names all 11, has no "and N more", and carries the time of the oldest download as its
// since. The builder given 25 names prints 20 and "and 5 more". After the line 30 more users inside the same 15 minutes: no
// line, and GET /api/alerts/downloads with the time in the line returns all 41 names. GET /api/alerts shows the names.
func TestAlertsT20TheLineNamesAllElevenAndTheReadListsAll(t *testing.T) {
	r := newAlRig(t, alOpts{})
	first := r.startAt()
	names := alUsers(1, 41)
	r.downloads("203.0.113.7", names[:11]...)
	lines := r.burstLines()
	if len(lines) != 1 {
		t.Fatalf("%d lines at the 11th user", len(lines))
	}
	since := first.UTC().Format(time.RFC3339)
	want := alBurstPrefix + "11 users downloaded within 15m0s from 203.0.113.7: " + strings.Join(names[:11], ", ") +
		". Later downloads get no line while the count stays above 10. Not you? Change BASIC_PASSWORD, then rotate every user listed by " +
		"/api/alerts/downloads?since=" + since + ", not only these."
	if lines[0] != want {
		t.Fatalf("the line:\n got %q\nwant %q", lines[0], want)
	}
	if strings.Contains(lines[0], "more") {
		t.Errorf("the line says 'and N more' for 11 names: %q", lines[0])
	}
	// the builder bounds a list it was not meant to get
	text := alertsBurstText(25, []string{"203.0.113.7"}, alUsers(1, 25), first, false)
	if !strings.Contains(text, "user020 and 5 more.") || strings.Contains(text, "user021") || !strings.Contains(text, "of 25 users") {
		t.Errorf("the builder given 25 names: %q", text)
	}
	if n := len([]rune(alertsBurstText(1000, []string{"a", "b", "c", "d", "e"}, alUsers(1, 1000), first, true))); n > 1200 {
		t.Errorf("a bounded line is %d runes", n)
	}
	// five addresses are three and "and 2 more"
	five := alertsBurstText(11, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}, names[:11], first, false)
	if !strings.Contains(five, " from 192.0.2.1, 192.0.2.2, 192.0.2.3 and 2 more: ") {
		t.Errorf("addresses: %q", five)
	}

	r.downloads("203.0.113.7", names[11:]...)
	if got := r.burstLines(); len(got) != 1 {
		t.Errorf("30 more users sent a line: %q", got[1:])
	}
	m := alSinceInLine.FindStringSubmatch(lines[0])
	if m == nil {
		t.Fatalf("no since in %q", lines[0])
	}
	st, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		t.Fatal(err)
	}
	code, body, raw := r.readSince(st)
	wantList(t, "the read with the time of the line", code, body, raw, names)
	v := r.viewSignal(alertSignalBurst)
	users := v["users"].([]any)
	if len(users) != 41 || v["count"] != float64(41) {
		t.Errorf("GET /api/alerts shows %d names, count %v, want 41", len(users), v["count"])
	}
}

// T21: the count. Ten users and one of them 300 times and then one new user is one line. Ten users, a new state object from
// the same file with no wait and then one new user is one line. Two names that share their first 32 runes are two. An
// address that is no address: the name is counted, its src is empty and the line prints no address for it.
func TestAlertsT21Count(t *testing.T) {
	t.Run("a repeat pushes no name out", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		r.startAt()
		names := alUsers(1, 11)
		r.downloads("203.0.113.7", names[:10]...)
		for i := 0; i < 300; i++ {
			r.download(names[0], "203.0.113.7")
		}
		if v := r.viewSignal(alertSignalBurst); v["count"] != float64(10) {
			t.Fatalf("count after 300 repeats: %v", v["count"])
		}
		r.download(names[10], "203.0.113.7")
		if got := r.burstLines(); len(got) != 1 {
			t.Errorf("%d lines, want 1", len(got))
		}
	})
	t.Run("a stop loses no name", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		r.startAt()
		names := alUsers(1, 11)
		r.downloads("203.0.113.7", names[:10]...)
		if err := r.restart(false); err != nil { // no stop save, no wait
			t.Fatal(err)
		}
		r.download(names[10], "203.0.113.7")
		if got := r.burstLines(); len(got) != 1 {
			t.Errorf("a hard stop lost a name: %d lines, want 1", len(got))
		}
	})
	t.Run("names that share 32 runes are two", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		r.startAt()
		prefix := strings.Repeat("x", 32)
		names := append(alUsers(1, 9), prefix+"a", prefix+"b")
		r.downloads("203.0.113.7", names...)
		got := r.burstLines()
		if len(got) != 1 || !strings.Contains(got[0], "of 11 users") {
			t.Errorf("two names with one first 32 runes: %q", got)
		}
	})
	t.Run("an address that is not an address", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		r.startAt()
		r.downloads("unknown", alUsers(1, 11)...)
		got := r.burstLines()
		if len(got) != 1 || strings.Contains(got[0], " from ") || !strings.Contains(got[0], "of 11 users downloaded within 15m0s: user001") {
			t.Errorf("the line of names with no address: %q", got)
		}
		for name, e := range r.stateFile().Signals.Burst.Recent {
			if e.Src != "" {
				t.Errorf("%s has src %q, want empty", name, e.Src)
			}
		}
	})
}

// T25: the crossing. Eleven users, the first of them 14 minutes before the rest: one line. Two minutes later a new user: a
// second line, naming the 11 then in the window. One more user at once: none. The same steps with a new state object from
// the same file before the new user: the same two lines. Switched off and on, the count starts at zero.
func TestAlertsT25Crossing(t *testing.T) {
	steps := func(t *testing.T, restart bool) {
		r := newAlRig(t, alOpts{})
		r.startAt()
		names := alUsers(1, 13)
		r.download(names[0], "203.0.113.7")
		r.clock.advance(14 * time.Minute)
		r.downloads("203.0.113.7", names[1:11]...)
		got := r.burstLines()
		if len(got) != 1 || !strings.Contains(got[0], "user001, user002") {
			t.Fatalf("11 users, the first 14 minutes before the rest: %q", got)
		}
		r.clock.advance(2 * time.Minute) // user001 is now past 15 minutes
		if restart {
			if err := r.restart(false); err != nil {
				t.Fatal(err)
			}
		}
		r.download(names[11], "203.0.113.7")
		got = r.burstLines()
		if len(got) != 2 {
			t.Fatalf("a new user after the count dropped to 10: %d lines, want 2: %q", len(got), got)
		}
		if strings.Contains(got[1], "user001") || !strings.Contains(got[1], "of 11 users") || !strings.Contains(got[1], "user012") {
			t.Errorf("the second line must name the 11 in the window (user002 to user012): %q", got[1])
		}
		r.download(names[12], "203.0.113.7")
		if got := r.burstLines(); len(got) != 2 {
			t.Errorf("one more user at once sent a line: %q", got[2:])
		}
	}
	t.Run("same process", func(t *testing.T) { steps(t, false) })
	t.Run("new state object from the same file", func(t *testing.T) { steps(t, true) })
	t.Run("switched off and on", func(t *testing.T) {
		r := newAlRig(t, alOpts{})
		r.startAt()
		r.downloads("203.0.113.7", alUsers(1, 11)...)
		if got := r.burstLines(); len(got) != 1 {
			t.Fatalf("setup: %q", got)
		}
		for _, on := range []string{"false", "true"} {
			rec := r.postAlerts("/api/alerts/signal", "198.51.100.20:5000", map[string][]string{"name": {alertSignalBurst}, "enabled": {on}})
			if rec.Code != http.StatusOK {
				t.Fatalf("switch %s: %d", on, rec.Code)
			}
		}
		if v := r.viewSignal(alertSignalBurst); v["count"] != float64(0) || len(v["users"].([]any)) != 0 || v["active"] != false {
			t.Fatalf("after off and on: %v", v)
		}
		r.clock.advance(time.Second)
		r.downloads("203.0.113.7", alUsers(1, 10)...)
		if got := r.burstLines(); len(got) != 1 {
			t.Errorf("ten users after off and on sent a line: %q", got[1:])
		}
		r.downloads("203.0.113.7", alUsers(11, 1)...)
		if got := r.burstLines(); len(got) != 2 {
			t.Errorf("the 11th after off and on: %d lines, want 2", len(got))
		}
	})
}
