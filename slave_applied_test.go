package main

// A fresh slave leaves its first-start wait once the panel has applied and verified an import, not once the VPN server has
// confirmed the rule rebuild (there is no VPN server before that start, so the confirm cannot be given and the wait never
// ended). The new fact is lastAppliedSyncTime, served at api/sync/last/applied. lastSuccessfulSyncTime keeps its strict meaning
// (applied, verified AND confirmed): TestF5_UnconfirmedRebuildIsNotASuccess stays as it is.

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const appliedPath = "/api/sync/last/applied"

// appliedSlave is the slave of f5Setup with both facts as main() starts them.
func appliedSlave(f *f5Fix) *OvpnAdmin {
	f.slave.lastAppliedSyncTime = "unknown"
	f.slave.lastSuccessfulSyncTime = "unknown"
	return f.slave
}

func withUnconfirmedRebuild(t *testing.T, reason string) {
	t.Helper()
	old := importConfirmSync
	importConfirmSync = func(uint64) string { return reason }
	t.Cleanup(func() { importConfirmSync = old })
}

func assertTime(t *testing.T, what, got string) {
	t.Helper()
	if _, err := time.ParseInLocation(stringDateFormat, got, time.Local); err != nil {
		t.Errorf("%s = %q, want a time in %q", what, got, stringDateFormat)
	}
}

// T1: applied and verified, the VPN server did not confirm: applied is a time, successful is not, the reason is kept.
func TestApplied_UnconfirmedRebuildIsAppliedButNotASuccess(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, nil)
	s := appliedSlave(f)
	withUnconfirmedRebuild(t, "the VPN server did not answer in time")
	s.syncDataFromMaster()
	assertTime(t, "lastAppliedSyncTime", s.lastAppliedSyncTime)
	if s.lastSuccessfulSyncTime != "unknown" {
		t.Errorf("lastSuccessfulSyncTime = %q, an unconfirmed import is not a success", s.lastSuccessfulSyncTime)
	}
	if !strings.Contains(s.lastSyncError, "did not confirm the rebuild") {
		t.Errorf("lastSyncError = %q", s.lastSyncError)
	}
	if got, _ := f.read(t, "alice"); got != f5Restricted {
		t.Errorf("the files were not applied: %q", got)
	}
}

// T2: an import the policy refuses and a download that fails are not "applied": both facts stay unknown.
func TestApplied_RefusedImportAndFailedDownloadSetNeither(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}

	// the policy refuses: no manifest, nobody is imported
	f := f5Setup(t, []string{"alice"}, master, "", false, nil)
	s := appliedSlave(f)
	s.syncDataFromMaster()
	if s.lastAppliedSyncTime != "unknown" || s.lastSuccessfulSyncTime != "unknown" {
		t.Errorf("refused import: applied=%q successful=%q, want both unknown (error %q)", s.lastAppliedSyncTime, s.lastSuccessfulSyncTime, s.lastSyncError)
	}
	if s.lastSyncError == "" {
		t.Error("a refused import left no lastSyncError")
	}

	// the master cannot be reached: nothing is downloaded
	f = f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, nil)
	s = appliedSlave(f)
	setFlag(t, masterHost, "http://127.0.0.1:1")
	s.syncDataFromMaster()
	if s.lastAppliedSyncTime != "unknown" || s.lastSuccessfulSyncTime != "unknown" {
		t.Errorf("failed download: applied=%q successful=%q, want both unknown", s.lastAppliedSyncTime, s.lastSuccessfulSyncTime)
	}
	if !strings.Contains(s.lastSyncError, "could not both be downloaded") {
		t.Errorf("lastSyncError = %q", s.lastSyncError)
	}
}

// T3: a full success sets both, to the same value.
func TestApplied_FullSuccessSetsBothToTheSameTime(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, nil)
	s := appliedSlave(f)
	s.syncDataFromMaster()
	if s.lastSyncError != "" {
		t.Fatalf("not a success: %s", s.lastSyncError)
	}
	assertTime(t, "lastSuccessfulSyncTime", s.lastSuccessfulSyncTime)
	if s.lastAppliedSyncTime != s.lastSuccessfulSyncTime {
		t.Errorf("applied %q, successful %q: one import, one timestamp", s.lastAppliedSyncTime, s.lastSuccessfulSyncTime)
	}
}

// T4: the plain import of a master without a policy, client-config-dir off (the setup of r3f5_test.go): both are set.
func TestApplied_PlainImportWithCcdOffSetsBoth(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, "", false, nil)
	setFlag(t, ccdEnabled, false)
	s := appliedSlave(f)
	s.syncDataFromMaster()
	if s.lastSyncError != "" {
		t.Fatalf("the plain import failed: %s", s.lastSyncError)
	}
	assertTime(t, "lastSuccessfulSyncTime", s.lastSuccessfulSyncTime)
	if s.lastAppliedSyncTime != s.lastSuccessfulSyncTime {
		t.Errorf("applied %q, successful %q", s.lastAppliedSyncTime, s.lastSuccessfulSyncTime)
	}
}

// T5: applied once, then an import the policy refuses: applied keeps its value and is not cleared, successful stays unknown.
func TestApplied_AppliedIsNeverResetByALaterRefusedImport(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, nil)
	s := appliedSlave(f)
	withUnconfirmedRebuild(t, "the VPN server did not answer in time")
	s.syncDataFromMaster()
	first := s.lastAppliedSyncTime
	assertTime(t, "lastAppliedSyncTime after the first import", first)

	f2 := f5Setup(t, []string{"alice"}, master, "", false, nil) // the master now publishes no manifest: refused
	f2.slave = s
	s.syncDataFromMaster()
	if s.lastAppliedSyncTime != first {
		t.Errorf("lastAppliedSyncTime = %q after a refused import, want %q unchanged", s.lastAppliedSyncTime, first)
	}
	if s.lastSuccessfulSyncTime != "unknown" {
		t.Errorf("lastSuccessfulSyncTime = %q", s.lastSuccessfulSyncTime)
	}
	if !strings.Contains(s.lastSyncError, "no policy manifest") {
		t.Errorf("lastSyncError = %q, want the refusal of the second import", s.lastSyncError)
	}
}

// T6: the route answers GET and HEAD with Basic, 401 without; in mode session-totp it is password-only for GET and HEAD and
// nothing else, and is no panel login for the alerts.
func TestApplied_RouteAndItsPlaceOnThePasswordOnlyList(t *testing.T) {
	oAdmin := &OvpnAdmin{role: "slave", lastSyncTime: "2026-12-01 12:00:00", lastAppliedSyncTime: "2026-12-01 11:58:00", lastSuccessfulSyncTime: "unknown"}
	mux := http.NewServeMux()
	registerPanelRoutes(mux, oAdmin, "/", http.NotFoundHandler(), "/metrics", http.NotFoundHandler())

	al, r := alSession(t, sxOpts{allowHTTP: true, app: mux})
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec := r.do(sxBasic(sxReq(m, appliedPath, loopback, nil)))
		if rec.Code != http.StatusOK {
			t.Errorf("%s %s with Basic: %d, want 200", m, appliedPath, rec.Code)
		}
		if m == http.MethodGet && rec.Body.String() != "2026-12-01 11:58:00" {
			t.Errorf("GET body %q, want the field", rec.Body.String())
		}
		// the same from a remote address: it is no panel login
		if rec := r.do(sxBasic(sxReq(m, appliedPath, "203.0.113.50:4000", nil))); rec.Code != http.StatusOK {
			t.Errorf("%s %s with Basic from a remote address: %d, want 200", m, appliedPath, rec.Code)
		}
		if rec := r.do(sxReq(m, appliedPath, loopback, nil)); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without credentials: %d, want 401", m, appliedPath, rec.Code)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := r.do(sxBasic(sxReq(m, appliedPath, loopback, nil)))
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s %s with Basic: %d %q, want 401 without a challenge", m, appliedPath, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
	// the list is closed: the paths next to it are not on it
	for _, p := range []string{appliedPath + "/", appliedPath + "x", "/api/sync/last/applied2"} {
		if rec := r.do(sxBasic(sxReq(http.MethodGet, p, loopback, nil))); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with Basic: %d, it is not on the list", p, rec.Code)
		}
	}
	if got := al.sent(); len(got) != 0 {
		t.Errorf("a Basic request to the password-only path fired a login alert: %q", got)
	}
	if k := al.knownLogin(); len(k) != 0 {
		t.Errorf("a slave's wait loop was learned as a login source: %v", k)
	}
}

// T7: the wait polls the applied fact. The strict one is not named in the script: the wait must not be able to fall back on it.
func TestApplied_ConfigureShWaitsOnTheAppliedFact(t *testing.T) {
	cfg, err := os.ReadFile("setup/configure.sh")
	if err != nil {
		t.Fatal(err)
	}
	lib, err := os.ReadFile("setup/slave-wait.sh") // the wait loop lives here since the F1/F3/F4 change; configure.sh calls it
	if err != nil {
		t.Fatal(err)
	}
	text := string(cfg) + "\n" + string(lib)
	if strings.Contains(text, "/api/sync/last/successful") {
		t.Error("configure.sh or slave-wait.sh still names /api/sync/last/successful: the first-start wait releases on an import the VPN server confirmed, which a fresh slave never gets")
	}
	// the poll is one GET of the applied route, made by bash itself over /dev/tcp (nothing is executed to send it, so the panel login
	// has no argv to sit in: slave_wait_test.go proves that with a real wait)
	if !strings.Contains(string(lib), `GET /api/sync/last/applied HTTP/1.0`) || !strings.Contains(string(lib), `/dev/tcp/127.0.0.1/`) {
		t.Error(`slave-wait.sh does not send "GET /api/sync/last/applied" over /dev/tcp/127.0.0.1/<port>`)
	}
	// the release condition: the panel's own time, exactly (8104cff said not empty and not "unknown"; F-F made it exact: the panel writes
	// one of two things, so anything else is not an answer. slave_wait_test.go proves the behaviour with a real wait)
	if !regexp.MustCompile(`(?m)^\s+if \[\[ "\$\{out\}" =~ \^\[0-9\]\{4\}-\[0-9\]\{2\}-\[0-9\]\{2\}\\ \[0-9\]\{2\}:\[0-9\]\{2\}:\[0-9\]\{2\}\$ \]\]; then\s*$`).MatchString(string(lib)) {
		t.Error(`slave-wait.sh does not release on a body that is exactly YYYY-MM-DD HH:MM:SS`)
	}
	// the poll is called from the slave's first-start branch, before the unset of the panel login
	lines := strings.Split(string(cfg), "\n")
	poll1, unset := -1, -1
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "slave_wait_first_sync") && poll1 < 0 {
			poll1 = i
		}
		if l == "unset BASIC_USERNAME BASIC_PASSWORD" {
			unset = i
		}
	}
	if poll1 < 0 || unset < 0 || poll1 > unset {
		t.Errorf("the wait (line %d) must come before the unset (line %d)", poll1+1, unset+1)
	}
	// the compose comment names the path the wait really polls
	comp, err := os.ReadFile("docker-compose-slave.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(comp), "/api/sync/last/successful") {
		t.Error("docker-compose-slave.yaml names /api/sync/last/successful as the path the wait polls")
	}
	if !strings.Contains(string(comp), "/api/sync/last/applied") {
		t.Error("docker-compose-slave.yaml does not name /api/sync/last/applied as the path the wait polls")
	}
}
