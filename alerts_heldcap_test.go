package main

// T27 and T28 of the anomaly alerts (v0.4.1, HELD-CAP.md): what a request past the cap of the held set may do.
// While `storm` is set and the held set holds 1024 sources, a request from a source that is neither known nor held is
// counted (held_more), is not an event, and can end the storm. T27 is signal 1, T28 is signal 2.
//
// "The fill" is 1024 held sources at one clock time T. Every test reads the event times of the state after the
// counted requests: they must still be the six of the fill, because a counted request is no event. The requests are
// spaced in time on purpose, so that a build that makes a counted request an event shows it in those times.

import (
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const alHcPastCap = "10.200.0.1"

// alHcAddr is the i-th source of the fill (past the first six).
func alHcAddr(i int) string { return "10." + fmtInt(i/250) + "." + fmtInt(i%250) + ".1" }

func alHcClauseText(n int) string {
	return "; " + fmtInt(n) + " held during the storm, see the audit trail"
}

// alHcListState is what memory holds about one list of sources.
type alHcListState struct {
	storm  bool
	held   int // sources in the held set
	more   int // held_more
	events []int64
	known  int
	inHeld map[string]bool
	inKnow map[string]bool
}

func alHcSnap(r *alRig, pick func(*alertsFile) *alertsSrcList) alHcListState {
	r.a.mu.Lock()
	defer r.a.mu.Unlock()
	l := pick(&r.a.file)
	st := alHcListState{storm: l.Storm, held: len(l.Held), more: l.HeldMore, events: append([]int64(nil), l.Events...),
		known: len(l.Known), inHeld: map[string]bool{}, inKnow: map[string]bool{}}
	for k := range l.Held {
		st.inHeld[k] = true
	}
	for k := range l.Known {
		st.inKnow[k] = true
	}
	return st
}

func alHcLogin(r *alRig) alHcListState {
	return alHcSnap(r, func(f *alertsFile) *alertsSrcList { return &f.Signals.Login.alertsSrcList })
}

func alHcSync(r *alRig, archive string) alHcListState {
	return alHcSnap(r, func(f *alertsFile) *alertsSrcList { return f.Signals.Sync.archiveList(archive) })
}

func alHcKey(addr string) string { return alertsSourceKey(netip.MustParseAddr(addr)) }

// alHcGoto moves the fake clock to to.
func alHcGoto(c *fakeClock, to time.Time) { c.advance(to.Sub(c.now())) }

// alHcFillLogin is the fill of signal 1: five sources with lines, the sixth with the storm line, 1023 more held. It
// calls the state directly. It returns the time T of the fill.
func alHcFillLogin(t *testing.T, r *alRig) time.Time {
	t.Helper()
	T := r.clock.now()
	for i := 1; i <= 6; i++ {
		r.a.loginNewSource("203.0.113." + fmtInt(i))
	}
	for i := 0; i < 1023; i++ {
		r.a.loginNewSource(alHcAddr(i))
	}
	alHcWantFilled(t, r, alHcLogin(r), 5)
	if got := r.sent(); len(got) != 6 {
		t.Fatalf("the fill sent %d lines, want 5 and a storm line: %q", len(got), got)
	}
	return T
}

// alHcFillSync is the fill of signal 2 for one archive, as alerts_sync_test.go does it: six Range requests from one
// address (five part lines and a storm line), then 1023 more sources by part.
func alHcFillSync(t *testing.T, s *alSync, archive string) time.Time {
	t.Helper()
	T := s.clock.now()
	for i := 0; i < 6; i++ {
		s.rangeGet(archive, "198.51.100.9")
	}
	part := alertsDelivery{status: 206, contentLength: "1", bytes: 1}
	for i := 0; i < 1023; i++ {
		s.a.syncServed(archive, alHcAddr(i), http.MethodGet, part)
	}
	alHcWantFilled(t, s.alRig, alHcSync(s.alRig, archive), 0)
	if got := s.sent(); len(got) != 6 {
		t.Fatalf("the fill sent %d lines, want 5 and a storm line: %q", len(got), got)
	}
	return T
}

func alHcWantFilled(t *testing.T, r *alRig, st alHcListState, known int) {
	t.Helper()
	if !st.storm || st.held != 1024 || st.more != 0 || len(st.events) != 6 || st.known != known {
		t.Fatalf("after the fill: storm %v, held %d, held_more %d, %d events, %d known; want true, 1024, 0, 6, %d",
			st.storm, st.held, st.more, len(st.events), st.known, known)
	}
	for _, e := range st.events {
		if e != st.events[0] {
			t.Fatalf("the six events of the fill are not at one time: %v", st.events)
		}
	}
}

// alHcWantState checks storm, the held count as the view reads it (held set plus held_more), and that the event times are the fill's.
func alHcWantState(t *testing.T, when string, st alHcListState, storm bool, held int, events []int64) {
	t.Helper()
	if st.storm != storm || st.held+st.more != held {
		t.Errorf("%s: storm %v, held %d + held_more %d, want storm %v and %d held", when, st.storm, st.held, st.more, storm, held)
	}
	if !reflect.DeepEqual(st.events, events) {
		t.Errorf("%s: the event times are %v, want the six of the fill %v: a request past the cap is no event", when, st.events, events)
	}
}

// the offsets of the repeat: five requests, the last one second short of the window
var alHcRepeat = []int{180, 360, 540, 720, 899}

// alHcNoRecord fails when the trail has any alert.notify record about source.
func alHcNoRecord(t *testing.T, r *alRig, when, source string) {
	t.Helper()
	if n := len(r.notifyAbout("source=" + source + " ")); n != 0 {
		t.Errorf("%s: %s has %d alert.notify records, want none until the storm ends", when, source, n)
	}
}

// ---- T27: signal 1 ----

func TestAlertsT27ARequestPastTheCapIsCountedAndIsNoEvent(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.fastSave()
	T := alHcFillLogin(t, r)
	fill := alHcLogin(r).events

	for i := 1; i <= 3; i++ {
		alHcGoto(r.clock, T.Add(time.Duration(10*i)*time.Second))
		r.login(h, alHcPastCap+":4000")
	}
	if got := r.sent(); len(got) != 6 {
		t.Fatalf("a request past the cap sent a line: %q", got[6:])
	}
	alHcNoRecord(t, r, "three logins past the cap", alHcPastCap)
	st := alHcLogin(r)
	key := alHcKey(alHcPastCap)
	if st.inKnow[key] || st.inHeld[key] {
		t.Errorf("pastCap is known %v or held %v: nothing is kept about a source past the cap", st.inKnow[key], st.inHeld[key])
	}
	for _, k := range r.knownLogin() {
		if k == alHcPastCap {
			t.Errorf("pastCap is in the known list of the view")
		}
	}
	alHcWantState(t, "three logins past the cap", st, true, 1027, fill)
	if v := r.viewSignal(alertSignalLogin); v["held"] != float64(1027) || v["storm"] != true {
		t.Errorf("view: storm %v held %v, want true and 1027", v["storm"], v["held"])
	}

	// a held source's request stays quiet, is not counted twice and keeps its one record
	held := alHcAddr(0)
	alHcGoto(r.clock, T.Add(40*time.Second))
	r.login(h, held+":4000")
	alHcWantState(t, "a held source's request", alHcLogin(r), true, 1027, fill)
	if recs := r.notifyAbout("source=" + held + " "); len(recs) != 1 {
		t.Errorf("the held source has %d records, want 1: %+v", len(recs), recs)
	}
	if got := r.sent(); len(got) != 6 {
		t.Errorf("a held source sent a line: %q", got[6:])
	}
}

func TestAlertsT27OneSourcePastTheCapCannotHoldTheStormOpen(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.fastSave()
	T := alHcFillLogin(t, r)
	fill := alHcLogin(r).events

	for i, off := range alHcRepeat {
		alHcGoto(r.clock, T.Add(time.Duration(off)*time.Second))
		r.login(h, alHcPastCap+":4000")
		if got := r.sent(); len(got) != 6 {
			t.Fatalf("T+%d: a request past the cap sent a line: %q", off, got[6:])
		}
		alHcWantState(t, "T+"+fmtInt(off), alHcLogin(r), true, 1024+i+1, fill)
	}
	alHcGoto(r.clock, T.Add(900*time.Second))
	r.login(h, alHcPastCap+":4000")
	got := r.sent()
	if len(got) != 7 {
		t.Fatalf("T+900: %d lines, want 7 (the storm must end at the first request after the window): %q", len(got), got[6:])
	}
	want := strings.TrimSuffix(alLoginLine(alHcPastCap, 5), ".") + alHcClauseText(1029)
	if got[6] != want {
		t.Errorf("T+900:\n got %q\nwant %q", got[6], want)
	}
	if st := alHcLogin(r); st.storm || st.held != 0 || st.more != 0 || !st.inKnow[alHcKey(alHcPastCap)] {
		t.Errorf("T+900: storm %v held %d held_more %d known %v, want the storm over, nothing held and pastCap known", st.storm, st.held, st.more, st.inKnow[alHcKey(alHcPastCap)])
	}
	if v := r.viewSignal(alertSignalLogin); v["storm"] != false || v["held"] != float64(0) {
		t.Errorf("view at T+900: %v", v)
	}
	r.login(h, alHcPastCap+":4001")
	if got := r.sent(); len(got) != 7 {
		t.Errorf("the next request of pastCap sent a line: %q", got[7:])
	}
}

func TestAlertsT27ANewSourcePastTheCapEndsTheStormOnceTheWindowIsShort(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	r.fastSave()
	T := alHcFillLogin(t, r)
	fill := alHcLogin(r).events

	alHcGoto(r.clock, T.Add(899*time.Second))
	r.login(h, "10.201.0.1:4000")
	if got := r.sent(); len(got) != 6 {
		t.Fatalf("T+899: a source past the cap sent a line: %q", got[6:])
	}
	alHcWantState(t, "T+899", alHcLogin(r), true, 1025, fill)

	alHcGoto(r.clock, T.Add(900*time.Second))
	r.login(h, "10.201.0.2:4000")
	got := r.sent()
	if len(got) != 7 {
		t.Fatalf("T+900: %d lines, want 7: %q", len(got), got[6:])
	}
	want := strings.TrimSuffix(alLoginLine("10.201.0.2", 5), ".") + alHcClauseText(1025)
	if got[6] != want {
		t.Errorf("T+900:\n got %q\nwant %q", got[6], want)
	}
	// a source that was held is unknown after the storm: its own line, and no clause (the storm is over)
	r.login(h, alHcAddr(0)+":4000")
	got = r.sent()
	if len(got) != 8 || got[7] != alLoginLine(alHcAddr(0), 6) || strings.Contains(got[7], "held during the storm") {
		t.Errorf("a source that was held, after the storm:\n got %q\nwant %q", got[7:], alLoginLine(alHcAddr(0), 6))
	}
}

func TestAlertsT27SessionModeALoginPastTheCapIsCountedAndIsNoEvent(t *testing.T) {
	al, sx := alSession(t, sxOpts{allowHTTP: true})
	al.fastSave()
	T := sx.clock.now()
	for i := 1; i <= 6; i++ {
		al.a.sessionLogin("203.0.113." + fmtInt(i))
	}
	for i := 0; i < 1023; i++ {
		al.a.sessionLogin(alHcAddr(i))
	}
	alHcWantFilled(t, al, alHcLogin(al), 5)
	if got := al.sent(); len(got) != 6 {
		t.Fatalf("the fill sent %d lines: %q", len(got), got)
	}
	fill := alHcLogin(al).events

	login := func(when string) {
		t.Helper()
		if rec := sx.postLogin(alHcPastCap+":4000", honestAdminUser, honestAdminPass, alHcCode(sx)); rec.Code != http.StatusNoContent {
			t.Fatalf("%s: login: %d %q", when, rec.Code, rec.Body.String())
		}
	}
	for i, off := range alHcRepeat {
		alHcGoto(sx.clock, T.Add(time.Duration(off)*time.Second))
		login("T+" + fmtInt(off))
		if got := al.sent(); len(got) != 6 {
			t.Fatalf("T+%d: a granted session past the cap sent a line: %q", off, got[6:])
		}
		alHcNoRecord(t, al, "T+"+fmtInt(off), alHcPastCap)
		alHcWantState(t, "T+"+fmtInt(off), alHcLogin(al), true, 1024+i+1, fill)
	}
	alHcGoto(sx.clock, T.Add(900*time.Second))
	login("T+900")
	got := al.sent()
	if len(got) != 7 {
		t.Fatalf("T+900: %d lines, want 7: %q", len(got), got[6:])
	}
	want := strings.TrimSuffix(alSessionLine(alHcPastCap, 5), ".") + alHcClauseText(1029)
	if got[6] != want || !strings.Contains(got[6], "re-enroll the second factor") {
		t.Errorf("T+900:\n got %q\nwant %q", got[6], want)
	}
	if st := alHcLogin(al); st.storm || st.held != 0 || st.more != 0 {
		t.Errorf("T+900: storm %v held %d held_more %d, want the storm over", st.storm, st.held, st.more)
	}
	if st := alHcLogin(al); !st.inKnow[alHcKey(alHcPastCap)] {
		t.Errorf("T+900: pastCap is not known, want it known after the storm ended")
	}
	if v := al.viewSignal(alertSignalLogin); v["storm"] != false || v["held"] != float64(0) {
		t.Errorf("view at T+900: %v", v)
	}
	login("T+900 next")
	if got := al.sent(); len(got) != 7 {
		t.Errorf("the next request of pastCap sent a line: %q", got[7:])
	}
}

// alHcCode is a code the checker accepts now, without moving the clock: the smallest step within one of the current one
// that is past the replay value, so that two logins in one step both get a code.
func alHcCode(sx *sxRig) string {
	sx.t.Helper()
	step := totpStepOf(sx.clock.now())
	for d := int64(-1); d <= 1; d++ {
		if step+d > sx.store.replayValue() {
			return totpCode(sx.secret, step+d, totpDigits)
		}
	}
	sx.t.Fatalf("no code within one step of %d is past the replay value %d", step, sx.store.replayValue())
	return ""
}

func TestAlertsT27AStormHeldOpenInAV040FileEndsAfterTheUpgrade(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	E := r.clock.now()

	// the file as v0.4.0 writes it: storm, 1024 held, held_more 33, six event times, all E
	r.a.mu.Lock()
	l := &r.a.file.Signals.Login
	for i := 1; i <= 5; i++ {
		l.Known[alHcKey("203.0.113."+fmtInt(i))] = &alertsSrcEntry{First: E.Unix(), Last: E.Unix()}
	}
	l.Storm, l.HeldMore = true, 33
	l.Held = map[string]*alertsSrcEntry{}
	l.Held[alHcKey("203.0.113.6")] = &alertsSrcEntry{First: E.Unix(), Last: E.Unix()}
	for i := 0; i < 1023; i++ {
		l.Held[alHcKey(alHcAddr(i))] = &alertsSrcEntry{First: E.Unix(), Last: E.Unix()}
	}
	l.Events = []int64{E.Unix(), E.Unix(), E.Unix(), E.Unix(), E.Unix(), E.Unix()}
	ok := r.a.saveLocked(true)
	r.a.mu.Unlock()
	if !ok {
		t.Fatal("the file of v0.4.0 was not written")
	}
	if f := r.stateFile(); f.Version != 1 || !f.Signals.Login.Storm || len(f.Signals.Login.Held) != 1024 || f.Signals.Login.HeldMore != 33 {
		t.Fatalf("the file as written: version %d storm %v held %d held_more %d", f.Version, f.Signals.Login.Storm, len(f.Signals.Login.Held), f.Signals.Login.HeldMore)
	}
	// a new state object, a new process over the file
	if err := r.restart(false); err != nil {
		t.Fatalf("load: %v", err)
	}
	fill := alHcLogin(r).events
	if st := alHcLogin(r); !st.storm || st.held != 1024 || st.more != 33 || len(fill) != 6 {
		t.Fatalf("after the load: storm %v held %d held_more %d events %d", st.storm, st.held, st.more, len(fill))
	}
	for i, off := range alHcRepeat {
		alHcGoto(r.clock, E.Add(time.Duration(off)*time.Second))
		r.login(h, alHcPastCap+":4000")
		if got := r.sent(); len(got) != 0 {
			t.Fatalf("E+%d: a request past the cap sent a line: %q", off, got)
		}
		alHcWantState(t, "E+"+fmtInt(off), alHcLogin(r), true, 1024+33+i+1, fill)
	}
	alHcGoto(r.clock, E.Add(900*time.Second))
	r.login(h, alHcPastCap+":4000")
	got := r.sent()
	want := strings.TrimSuffix(alLoginLine(alHcPastCap, 5), ".") + alHcClauseText(1062)
	if len(got) != 1 || got[0] != want {
		t.Errorf("E+900:\n got %q\nwant [%q]", got, want)
	}
	if st := alHcLogin(r); st.storm || st.held != 0 || st.more != 0 {
		t.Errorf("E+900: storm %v held %d held_more %d, want the storm over", st.storm, st.held, st.more)
	}
}

// The save of a counted request. The fill is written to the file by one real save, the counted requests save
// themselves, and then the process is stopped hard: restart(false) makes no stop save, so the file holds only what the
// three requests saved. A build whose new arm does not set `changed` leaves the count in memory and reads 1024 here.
func TestAlertsT27ACountedRequestPastTheCapIsInTheFileAfterAHardStop(t *testing.T) {
	r := newAlRig(t, alOpts{})
	h := r.basicChain()
	realWrite := r.a.writeFile
	r.fastSave() // a fill under fastSave writes no file
	T := alHcFillLogin(t, r)
	fill := alHcLogin(r).events
	r.a.writeFile = realWrite
	r.a.flush() // the one real save after the fill: it is in the file before the next step
	if f := r.stateFile(); !f.Signals.Login.Storm || len(f.Signals.Login.Held) != 1024 || f.Signals.Login.HeldMore != 0 {
		t.Fatalf("the fill is not in the file: storm %v held %d held_more %d", f.Signals.Login.Storm, len(f.Signals.Login.Held), f.Signals.Login.HeldMore)
	}

	for i := 1; i <= 3; i++ {
		alHcGoto(r.clock, T.Add(time.Duration(10*i)*time.Second))
		r.login(h, alHcPastCap+":4000")
	}
	if v := r.viewSignal(alertSignalLogin); v["held"] != float64(1027) {
		t.Fatalf("before the stop the view says held %v, want 1027", v["held"])
	}
	// the file as the three requests left it, read before anything else saves
	f := r.stateFile()
	if f.Signals.Login.HeldMore != 3 || len(f.Signals.Login.Held) != 1024 || !reflect.DeepEqual(f.Signals.Login.Events, fill) {
		t.Errorf("the file after the three requests: held_more %d (want 3), held %d (want 1024), events %v (want the fill's %v)",
			f.Signals.Login.HeldMore, len(f.Signals.Login.Held), f.Signals.Login.Events, fill)
	}

	// a hard stop: no stop save. The new state object is loaded from the file.
	if err := r.restart(false); err != nil {
		t.Logf("load after the hard stop: %v", err) // an unclean stop is reported by the load; the state is read all the same
	}
	if v := r.viewSignal(alertSignalLogin); v["storm"] != true || v["held"] != float64(1027) {
		t.Fatalf("after the hard stop: storm %v held %v, want true and 1027 (not 1024: the counted requests must be in the file)", v["storm"], v["held"])
	}
	alHcGoto(r.clock, T.Add(900*time.Second))
	r.login(h, alHcPastCap+":4000")
	got := r.sent()
	want := strings.TrimSuffix(alLoginLine(alHcPastCap, 5), ".") + alHcClauseText(1027)
	if len(got) != 7 || got[6] != want {
		t.Errorf("T+900 after the hard stop:\n got %q\nwant %q", got[len(got)-1:], want)
	}
}

// ---- T28: signal 2 ----

func TestAlertsT28PartsPastTheCapAreCountedAndCannotHoldTheArchiveStormOpen(t *testing.T) {
	for _, archive := range []string{alertArchivePKI, alertArchiveCCD} {
		t.Run(archive, func(t *testing.T) {
			s := newAlSync(t)
			s.fastSave()
			T := alHcFillSync(t, s, archive)
			fill := alHcSync(s.alRig, archive).events

			for i, off := range alHcRepeat {
				alHcGoto(s.clock, T.Add(time.Duration(off)*time.Second))
				if rec := s.rangeGet(archive, alHcPastCap); rec.Code != http.StatusPartialContent {
					t.Fatalf("T+%d: the Range request: %d", off, rec.Code)
				}
				if got := s.sent(); len(got) != 6 {
					t.Fatalf("T+%d: a part past the cap sent a line: %q", off, got[6:])
				}
				alHcNoRecord(t, s.alRig, "T+"+fmtInt(off), alHcPastCap)
				alHcWantState(t, "T+"+fmtInt(off), alHcSync(s.alRig, archive), true, 1024+i+1, fill)
			}
			alHcGoto(s.clock, T.Add(900*time.Second))
			s.rangeGet(archive, alHcPastCap)
			got := s.sent()
			if len(got) != 7 {
				t.Fatalf("T+900: %d lines, want 7 (the storm must end at the first part after the window): %q", len(got), got[6:])
			}
			want := strings.TrimSuffix(alPartLine(archive, alHcPastCap, 0, 1, 206), ".") + alHcClauseText(1029)
			if got[6] != want {
				t.Errorf("T+900:\n got %q\nwant %q", got[6], want)
			}
			if st := alHcSync(s.alRig, archive); st.storm || st.held != 0 || st.more != 0 {
				t.Errorf("T+900: storm %v held %d held_more %d, want the storm over", st.storm, st.held, st.more)
			}
			if k := s.knownSync(archive); len(k) != 0 {
				t.Errorf("a part makes no source known: %v", k)
			}
			// its next part is an event with its own line and no clause
			s.rangeGet(archive, alHcPastCap)
			got = s.sent()
			if len(got) != 8 || got[7] != alPartLine(archive, alHcPastCap, 0, 1, 206) {
				t.Errorf("the next part of pastCap:\n got %q\nwant %q", got[7:], alPartLine(archive, alHcPastCap, 0, 1, 206))
			}
		})
	}
}

func TestAlertsT28PartsPastTheCapOfOneArchiveLeaveTheOtherAlone(t *testing.T) {
	s := newAlSync(t)
	s.fastSave()
	T := alHcFillSync(t, s, alertArchivePKI)
	fill := alHcSync(s.alRig, alertArchivePKI).events
	for i := 1; i <= 2; i++ {
		alHcGoto(s.clock, T.Add(time.Duration(10*i)*time.Second))
		s.rangeGet("PKI", alHcPastCap)
	}
	alHcWantState(t, "PKI after two parts past the cap", alHcSync(s.alRig, alertArchivePKI), true, 1026, fill)
	before := s.viewSignal(alertSignalSync)["archives"].(map[string]any)["PKI"]

	alHcGoto(s.clock, T.Add(30*time.Second))
	s.rangeGet("CCD", alHcPastCap)
	got := s.sent()
	if len(got) != 7 || got[6] != alPartLine("CCD", alHcPastCap, 0, 1, 206) {
		t.Fatalf("the CCD part:\n got %q\nwant %q", got[6:], alPartLine("CCD", alHcPastCap, 0, 1, 206))
	}
	arch := s.viewSignal(alertSignalSync)["archives"].(map[string]any)
	if ccd := arch["CCD"].(map[string]any); ccd["storm"] != false || ccd["held"] != float64(0) {
		t.Errorf("the CCD view: %v, want storm false and held 0", ccd)
	}
	if !reflect.DeepEqual(arch["PKI"], before) {
		t.Errorf("the PKI view moved with a CCD part:\n was %v\n now %v", before, arch["PKI"])
	}
	alHcWantState(t, "PKI after the CCD part", alHcSync(s.alRig, alertArchivePKI), true, 1026, fill)
}

func TestAlertsT28ACompleteDeliveryPastTheCapIsStillOutsideTheStormRule(t *testing.T) {
	s := newAlSync(t)
	s.fastSave()
	T := alHcFillSync(t, s, alertArchivePKI)
	fill := alHcSync(s.alRig, alertArchivePKI).events
	for i := 1; i <= 2; i++ {
		alHcGoto(s.clock, T.Add(time.Duration(10*i)*time.Second))
		s.rangeGet("PKI", alHcPastCap)
	}
	alHcWantState(t, "PKI after two parts past the cap", alHcSync(s.alRig, alertArchivePKI), true, 1026, fill)

	alHcGoto(s.clock, T.Add(30*time.Second))
	if rec := s.get("PKI", alHcPastCap); rec.Code != http.StatusOK {
		t.Fatalf("the complete GET: %d", rec.Code)
	}
	got := s.sent()
	want := strings.TrimSuffix(alServedLine("PKI", alHcPastCap, 0), ".") + "; 1026 sources held for part deliveries, see the audit trail"
	if len(got) != 7 || got[6] != want {
		t.Fatalf("the complete delivery:\n got %q\nwant %q", got[6:], want)
	}
	if k := s.knownSync("PKI"); len(k) != 1 || k[0] != alHcPastCap {
		t.Errorf("a source past the cap that completes becomes known: %v", k)
	}
	alHcWantState(t, "PKI after the complete delivery", alHcSync(s.alRig, alertArchivePKI), true, 1026, fill)
	if v := s.viewSignal(alertSignalSync)["archives"].(map[string]any)["PKI"].(map[string]any); v["storm"] != true || v["held"] != float64(1026) {
		t.Errorf("the PKI view: %v, want storm true and held 1026", v)
	}
}

func TestAlertsT28ASlotFreedByACompleteDeliveryIsTakenByTheNextSource(t *testing.T) {
	s := newAlSync(t)
	s.fastSave()
	T := alHcFillSync(t, s, alertArchivePKI)
	fill := alHcSync(s.alRig, alertArchivePKI).events
	pkiHeld := func() any {
		return s.viewSignal(alertSignalSync)["archives"].(map[string]any)["PKI"].(map[string]any)["held"]
	}

	alHcGoto(s.clock, T.Add(10*time.Second))
	s.rangeGet("PKI", alHcPastCap)
	if pkiHeld() != float64(1025) {
		t.Fatalf("pastCap counted once: held %v, want 1025", pkiHeld())
	}
	alHcNoRecord(t, s.alRig, "pastCap counted once", alHcPastCap)
	alHcWantState(t, "pastCap counted once", alHcSync(s.alRig, alertArchivePKI), true, 1025, fill)

	// the source that opened the storm takes a complete delivery: its slot is free
	alHcGoto(s.clock, T.Add(20*time.Second))
	if rec := s.get("PKI", "198.51.100.9"); rec.Code != http.StatusOK {
		t.Fatalf("the complete GET: %d", rec.Code)
	}
	if pkiHeld() != float64(1024) {
		t.Fatalf("after the complete delivery: held %v, want 1024", pkiHeld())
	}
	lines := len(s.sent()) // five part lines, the storm line, and the complete delivery's line

	// pastCap takes the slot: one event, one record, no line
	alHcGoto(s.clock, T.Add(30*time.Second))
	s.rangeGet("PKI", alHcPastCap)
	if recs := s.notifyAbout("source=" + alHcPastCap + " "); len(recs) != 1 || !strings.Contains(recs[0].Detail, "held: storm") || !strings.Contains(recs[0].Detail, "archive=PKI") {
		t.Errorf("records of pastCap after the slot was freed: %+v", recs)
	}
	if got := s.sent(); len(got) != lines {
		t.Errorf("a held part sent a line: %q", got[lines:])
	}
	if pkiHeld() != float64(1025) {
		t.Errorf("pastCap in the freed slot: held %v, want 1025", pkiHeld())
	}
	// its next part is quiet: no second record
	alHcGoto(s.clock, T.Add(40*time.Second))
	s.rangeGet("PKI", alHcPastCap)
	if recs := s.notifyAbout("source=" + alHcPastCap + " "); len(recs) != 1 {
		t.Errorf("a held source got %d records, want 1", len(recs))
	}
	if pkiHeld() != float64(1025) {
		t.Errorf("pastCap's next part: held %v, want 1025", pkiHeld())
	}
	// a third address finds the set full again: counted, no record
	third := "203.0.113.99"
	alHcGoto(s.clock, T.Add(50*time.Second))
	s.rangeGet("PKI", third)
	alHcNoRecord(t, s.alRig, "a third address past the cap", third)
	if pkiHeld() != float64(1026) {
		t.Errorf("a third address: held %v, want 1026", pkiHeld())
	}
	if got := s.sent(); len(got) != lines {
		t.Errorf("a counted part sent a line: %q", got[lines:])
	}
}
