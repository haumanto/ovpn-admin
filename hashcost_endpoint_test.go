package main

// Tests of the panel view (SPEC 4): GET api/hash-cost and the snapshot behind it (T36 to T42; T43 belongs to the frontend card).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hashCostCall(t *testing.T, method string, creds bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/api/hash-cost", nil)
	if creds {
		req.SetBasicAuth(honestAdminUser, honestAdminPass)
	}
	rec := httptest.NewRecorder()
	certTestAdmin().hashCostHandler(rec, req)
	return rec
}

type hcAnswer struct {
	State      string `json:"state"`
	CheckedAt  string `json:"checkedAt"`
	AgeSeconds *int64 `json:"ageSeconds"`
	Stale      bool   `json:"stale"`
	Scheduled  bool   `json:"scheduled"`
	Accounts   int    `json:"accounts"`
	BelowTotal int    `json:"belowTotal"`
	Below      []struct {
		User         string `json:"user"`
		Cost         int    `json:"cost"`
		RehashFailed bool   `json:"rehashFailed"`
	} `json:"below"`
	Detail  string `json:"detail"`
	Applier struct {
		State string `json:"state"`
		Since string `json:"since"`
	} `json:"applier"`
}

func hashCostAnswerOf(t *testing.T) hcAnswer {
	t.Helper()
	rec := hashCostCall(t, http.MethodGet, true)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var a hcAnswer
	stMust(t, json.Unmarshal(rec.Body.Bytes(), &a))
	return a
}

func TestHashCostEndpointT36_ARequestRunsNothingAndWritesNothing(t *testing.T) {
	hc := newHcFix(t)
	a := useAdminAudit(t, "")
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
	hc.sched().selfTestScheduled()
	calls := len(hc.tools.called())
	recs := len(auditActions(t, a))
	files := hcDir(t, hc.state)
	for i := 0; i < 50; i++ {
		if got := hashCostAnswerOf(t); got.State != "debt" {
			t.Fatalf("state %q", got.State)
		}
	}
	if n := len(hc.tools.called()); n != calls {
		t.Fatalf("the stub command runner was called %d more times", n-calls)
	}
	if n := len(auditActions(t, a)); n != recs {
		t.Fatalf("the audit trail grew by %d lines", n-recs)
	}
	after := hcDir(t, hc.state)
	if len(after) != len(files) {
		t.Fatalf("files: %v, were %v", after, files)
	}
	for k, v := range files {
		if after[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	// a slow self-test holds the run lock: the request does not wait for it
	selfTestMu.Lock()
	done := make(chan struct{})
	go func() { hashCostCall(t, http.MethodGet, true); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("the request waited for the run lock")
	}
	selfTestMu.Unlock()
}

func TestHashCostEndpointT37_AdminOnlyGetOnlyAndListed(t *testing.T) {
	hc := newHcFix(t)
	_ = hc
	if rec := hashCostCall(t, http.MethodGet, false); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "state") {
		t.Fatalf("without credentials: %d %s", rec.Code, rec.Body.String())
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if rec := hashCostCall(t, m, true); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: %d", m, rec.Code)
		}
	}
	panel := registerPanelRoutes(http.NewServeMux(), new(OvpnAdmin), "/", http.NotFoundHandler(), "/metrics", http.NotFoundHandler())
	found := false
	for _, p := range panel {
		found = found || p == "/api/hash-cost"
	}
	if !found {
		t.Fatalf("the route is not in the list registerPanelRoutes returns: %v", panel)
	}
	// session mode: Basic alone is refused, a session is let in
	setFlag(t, &adminSessionMode, true)
	req := httptest.NewRequest(http.MethodGet, "/api/hash-cost", nil)
	req.SetBasicAuth(honestAdminUser, honestAdminPass)
	rec := httptest.NewRecorder()
	certTestAdmin().hashCostHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Basic in session mode: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	certTestAdmin().hashCostHandler(rec, sessionRequest(httptest.NewRequest(http.MethodGet, "/api/hash-cost", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("a session: %d %s", rec.Code, rec.Body.String())
	}
}

func TestHashCostEndpointT38_NeverRunIsNeverClear(t *testing.T) {
	hc := newHcFix(t)
	a := hashCostAnswerOf(t)
	if a.State != "never" || a.CheckedAt != "" || a.AgeSeconds != nil || a.Stale {
		t.Fatalf("%+v", a)
	}
	setFlag(t, selfTestEnabledFlag, "false")
	a = hashCostAnswerOf(t)
	if a.State != "never" || a.Scheduled {
		t.Fatalf("scheduled run off: %+v", a)
	}
	setFlag(t, selfTestEnabledFlag, "true")
	if !hashCostAnswerOf(t).Scheduled {
		t.Fatal("scheduled is false while the run is on")
	}
	_ = hc
}

func TestHashCostEndpointT39_DebtAndARestart(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1), "carol", stHash12)
	hc.sched().selfTestScheduled()
	hc.advance(3 * time.Hour)
	a := hashCostAnswerOf(t)
	if a.State != "debt" || a.BelowTotal != 2 || a.Accounts != 3 || len(a.Below) != 2 || a.Below[0].User != "alice" || a.Below[1].User != "bob" || a.AgeSeconds == nil || *a.AgeSeconds != 10800 || a.Stale {
		t.Fatalf("%+v", a)
	}
	// a restart: a new process, the same directory; the answer is read from the snapshot
	resetHashObservation()
	loadHashSnapshot(hc.now)
	b := hashCostAnswerOf(t)
	if b.State != "debt" || b.BelowTotal != 2 || len(b.Below) != 2 || b.AgeSeconds == nil || *b.AgeSeconds != 10800 {
		t.Fatalf("after a restart: %+v", b)
	}
	// even before the loader ran, the answer is the file's: the endpoint reads it and writes nothing
	resetHashObservation()
	if c := hashCostAnswerOf(t); c.State != "debt" {
		t.Fatalf("read straight from the snapshot: %+v", c)
	}
}

func TestHashCostEndpointT40_NoStaleAllClear(t *testing.T) {
	hc := newHcFix(t)
	hc.rows("alice", stHash12)
	admin := hc.sched()
	admin.selfTestScheduled()
	if a := hashCostAnswerOf(t); a.State != "clear" || a.Stale {
		t.Fatalf("%+v", a)
	}
	// (c) an open episode of the applier: the answer says so, whatever the last observation says
	ap := &rehashSpoolApplier{now: func() time.Time { return hc.now }}
	ap.ep = rehashEpisode{open: true, since: hc.now.Add(-3 * time.Minute), count: 5}
	activeRehashApplier.Store(ap)
	if a := hashCostAnswerOf(t); a.State != "clear" || a.Applier.State != "failing" || a.Applier.Since == "" {
		t.Fatalf("(c) %+v", a)
	}
	activeRehashApplier.Store(nil)
	if a := hashCostAnswerOf(t); a.Applier.State != "none" {
		t.Fatalf("no applier: %+v", a)
	}
	// (b) the endpoint of the self-test finds the database unreadable: the next answer is a fail without a scheduled run in between
	snapBefore, _ := os.ReadFile(filepath.Join(hc.state, hashSnapshotFileName))
	hc.tools.sqliteCode, hc.tools.hashOut = 1, "Error: unable to open database file\n"
	hc.advance(time.Hour)
	useSelfTest(t, hc.st())
	if rec := selfTestHandlerCall(t, http.MethodGet, true); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	a := hashCostAnswerOf(t)
	if a.State != "fail" || !strings.Contains(a.Detail, "cannot check") {
		t.Fatalf("(b) %+v", a)
	}
	if snapAfter, _ := os.ReadFile(filepath.Join(hc.state, hashSnapshotFileName)); string(snapAfter) != string(snapBefore) {
		t.Fatal("(b) the request wrote the snapshot")
	}
	// (a) a clear observation and 37 hours: stale
	hc.tools.sqliteCode, hc.tools.hashOut = 0, "alice|"+stHash12+"\n"
	admin.selfTestScheduled()
	hc.advance(37 * time.Hour)
	if a := hashCostAnswerOf(t); a.State != "clear" || !a.Stale {
		t.Fatalf("(a) %+v", a)
	}
	hc.advance(-2 * time.Hour) // 35 hours: not stale
	if a := hashCostAnswerOf(t); a.Stale {
		t.Fatalf("35 hours is not stale: %+v", a)
	}
}

func TestHashCostEndpointT41_AnInvalidSnapshotIsMovedAsideAndTheAnswerIsNever(t *testing.T) {
	good := func(extra, at string) string {
		return `{"version":1,"checkedAt":"` + at + `","outcome":"complete","status":"WARN","detail":"d","accounts":1,"belowTotal":1,"below":[{"user":"alice","cost":4}]` + extra + `}`
	}
	cases := map[string]string{
		"garbage":          "not json",
		"in the future":    good("", "2026-12-01T13:00:00Z"),
		"an unknown field": good(`,"x":1`, "2026-12-01T11:00:00Z"),
		"trailing data":    good("", "2026-12-01T11:00:00Z") + "{}",
		"a cost of 12":     strings.Replace(good("", "2026-12-01T11:00:00Z"), `"cost":4`, `"cost":12`, 1),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			hc := newHcFix(t)
			p := filepath.Join(hc.state, hashSnapshotFileName)
			stMust(t, os.WriteFile(p, []byte(content), 0o600))
			loadHashSnapshot(hc.now)
			if a := hashCostAnswerOf(t); a.State != "never" {
				t.Fatalf("%+v", a)
			}
			if asides, _ := filepath.Glob(p + ".corrupt-*"); len(asides) != 1 {
				t.Fatalf("moved aside: %v", asides)
			}
			if _, err := os.Stat(p); err == nil {
				t.Fatal("the invalid file is still in place")
			}
		})
	}
	hc := newHcFix(t)
	stMust(t, os.WriteFile(filepath.Join(hc.state, hashSnapshotFileName), []byte(good("", "2026-12-01T11:00:00Z")), 0o600))
	loadHashSnapshot(hc.now)
	if a := hashCostAnswerOf(t); a.State != "debt" {
		t.Fatalf("the control, a valid file: %+v", a)
	}
}

func TestHashCostEndpointT42_SixHundredAccountsFiveHundredEntries(t *testing.T) {
	hc := newHcFix(t)
	var pairs []string
	for i := 0; i < 600; i++ {
		pairs = append(pairs, fmt.Sprintf("user%03d", i), hcHash(4, i))
	}
	hc.rows(pairs...)
	hc.sched().selfTestScheduled()
	a := hashCostAnswerOf(t)
	if a.BelowTotal != 600 || len(a.Below) != 500 || a.Accounts != 600 {
		t.Fatalf("belowTotal %d, below %d, accounts %d", a.BelowTotal, len(a.Below), a.Accounts)
	}
	// the snapshot holds the same
	data, _ := os.ReadFile(filepath.Join(hc.state, hashSnapshotFileName))
	var snap hashSnapshot
	stMust(t, json.Unmarshal(data, &snap))
	if snap.BelowTotal != 600 || len(snap.Below) != 500 {
		t.Fatalf("snapshot: %d of %d", len(snap.Below), snap.BelowTotal)
	}
}
