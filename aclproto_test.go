package main

// Tests of the change protocol of SPEC.md 3.7 (aclproto.go). The row ids of SPEC.md section 9 are in the test names:
// H1, H2, H5, H6, H7, H8, H11, H12, H13, H14, H15, H21, and T1 to T6 (section 5).
//
// The VPN server is a fake: a goroutine that claims the request files of the queue like the watcher does, writes down what
// it saw (the requests, in order, with the manifest, the ccd files and the journal as they were at that moment) and answers
// with the `ovpn-acl-result` fields. Nothing is mocked inside the panel: the queue, the manifest, the journal and the ccd
// files are the real ones, in a temporary directory.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// useChangeProtocol turns the protocol on for one test and gives a request 1.5 s to be answered.
func useChangeProtocol(t *testing.T) {
	t.Helper()
	old, oldWait, oldStop, oldGrace := aclChangeProtocol, banControlWait, aclStopBeforeStep, aclRetireGrace
	aclChangeProtocol, banControlWait, aclStopBeforeStep = true, 1500*time.Millisecond, ""
	t.Cleanup(func() {
		aclChangeProtocol, banControlWait, aclStopBeforeStep, aclRetireGrace = old, oldWait, oldStop, oldGrace
		aclUserLocks.Lock()
		aclUserLocks.held = map[string]bool{}
		aclUserLocks.Unlock()
	})
}

func shortWait(t *testing.T) {
	t.Helper()
	banControlWait = 250 * time.Millisecond
}

// seenReq is one request as the fake VPN server saw it, with the state of the disk at that moment.
type seenReq struct {
	Action       string
	Keys         []string
	Req          map[string]any
	Manifest     policyManifest
	HaveManifest bool
	Ccd          map[string]string // user -> text of its ccd file
	JournalStep  string
	JournalMode  os.FileMode
	JournalDir   os.FileMode
}

func (s seenReq) serial() uint64 {
	f, _ := s.Req["serial"].(float64)
	return uint64(f)
}

func (s seenReq) hold(user string) (aclHold, bool) {
	for _, h := range s.Manifest.Holds {
		if h.Name == user {
			return h, true
		}
	}
	return aclHold{}, false
}

type fakeVPN struct {
	t    *testing.T
	dir  string
	mu   sync.Mutex
	seen []seenReq
	boot string
	held map[string]bool
	// per action
	silent map[string]bool
	delay  map[string]time.Duration
	tweak  map[string]func(res *banControlResult, req map[string]any)
	// after is called once a request of that action was answered
	after map[string]func(v *fakeVPN)

	handled map[string]bool
	stop    chan struct{}
	done    chan struct{}
}

func startFakeVPN(t *testing.T) *fakeVPN {
	t.Helper()
	v := &fakeVPN{t: t, dir: banControlDir(), boot: "B1", held: map[string]bool{},
		silent: map[string]bool{}, delay: map[string]time.Duration{}, tweak: map[string]func(*banControlResult, map[string]any){},
		after: map[string]func(*fakeVPN){}, handled: map[string]bool{}, stop: make(chan struct{}), done: make(chan struct{})}
	if err := os.MkdirAll(v.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	go v.loop()
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(v.stop); <-v.done }) })
	return v
}

func (v *fakeVPN) loop() {
	defer close(v.done)
	for {
		select {
		case <-v.stop:
			return
		case <-time.After(5 * time.Millisecond):
		}
		items, err := os.ReadDir(v.dir)
		if err != nil {
			continue
		}
		for _, it := range items {
			name := it.Name()
			if !strings.HasSuffix(name, ".req") {
				continue
			}
			id := strings.TrimSuffix(name, ".req")
			v.mu.Lock()
			already := v.handled[id]
			v.handled[id] = true
			v.mu.Unlock()
			if already {
				continue
			}
			v.handle(id)
		}
	}
}

func (v *fakeVPN) classOf(user string) string {
	data, err := os.ReadFile(filepath.Join(*ccdDir, user))
	if err != nil {
		// F9: a name with no file has no record, and a rebuild reports that as "-" (SPEC.md 3.5 step 10). The fake used to
		// say "u" here, which is the answer the panel wrongly accepted as a completed retirement.
		return "-"
	}
	c, _ := classifyPolicyBlock(policyBlockLines(string(data)))
	return string(c)
}

func (v *fakeVPN) handle(id string) {
	path := filepath.Join(v.dir, id+".req")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var req map[string]any
	if err := json.Unmarshal(data, &req); err != nil {
		v.t.Errorf("fake VPN: unreadable request %s: %v", data, err)
		return
	}
	s := seenReq{Req: req, Ccd: map[string]string{}}
	s.Action, _ = req["action"].(string)
	for k := range req {
		s.Keys = append(s.Keys, k)
	}
	sort.Strings(s.Keys)
	if mdata, err := os.ReadFile(manifestPath()); err == nil {
		if m, err := parseManifest(mdata); err == nil {
			s.Manifest, s.HaveManifest = m, true
		}
	}
	if items, err := os.ReadDir(*ccdDir); err == nil {
		for _, it := range items {
			if it.Type().IsRegular() && !strings.HasPrefix(it.Name(), "+") {
				b, _ := os.ReadFile(filepath.Join(*ccdDir, it.Name()))
				s.Ccd[it.Name()] = string(b)
			}
		}
	}
	user, _ := req["user"].(string)
	if jp, err := aclJournalPath(user); err == nil && user != "" {
		if st, err := os.Stat(jp); err == nil {
			s.JournalMode = st.Mode().Perm()
			if e, found, _ := aclJournalRead(user); found {
				s.JournalStep = e.Step
			}
		}
		if st, err := os.Stat(filepath.Dir(jp)); err == nil {
			s.JournalDir = st.Mode().Perm()
		}
	}

	v.mu.Lock()
	v.seen = append(v.seen, s)
	silent := v.silent[s.Action]
	delay := v.delay[s.Action]
	tweak := v.tweak[s.Action]
	after := v.after[s.Action]
	if silent {
		// not claimed, not answered, nothing done: the panel withdraws the request after its wait
		v.mu.Unlock()
		return
	}
	// the answer, built like the rule script's line
	manifestSerial := s.Manifest.Serial
	switch s.Action {
	case "acl-hold":
		v.held[user] = true
	case "acl-release":
		delete(v.held, user)
	}
	held := "no"
	if v.held[user] {
		held = "yes"
	}
	msg := fmt.Sprintf("sync serial=%d gen=g%d boot=%s rules=ok users=0 broken=0 holds=%d user=%s held=%s", manifestSerial, manifestSerial, v.boot, len(v.held), v.classOf(user), held)
	v.mu.Unlock()

	res := banControlResult{OK: true, Message: msg}
	if tweak != nil {
		tweak(&res, req)
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	_ = os.Remove(path) // claimed
	body, _ := json.Marshal(res)
	tmp := filepath.Join(v.dir, ".tmp-r-"+id)
	if err := os.WriteFile(tmp, body, 0o644); err == nil {
		_ = os.Rename(tmp, filepath.Join(v.dir, id+".result"))
	}
	if after != nil {
		after(v)
	}
}

func (v *fakeVPN) setSilent(action string, on bool) {
	v.mu.Lock()
	v.silent[action] = on
	v.mu.Unlock()
}

func (v *fakeVPN) setTweak(action string, f func(res *banControlResult, req map[string]any)) {
	v.mu.Lock()
	v.tweak[action] = f
	v.mu.Unlock()
}

func (v *fakeVPN) setAfter(action string, f func(v *fakeVPN)) {
	v.mu.Lock()
	v.after[action] = f
	v.mu.Unlock()
}

// restart is a restart of the VPN container: a new boot id, the hold files are gone.
func (v *fakeVPN) restart(newBoot string) {
	v.mu.Lock()
	v.boot = newBoot
	v.held = map[string]bool{}
	v.mu.Unlock()
}

func (v *fakeVPN) isHeld(user string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.held[user]
}

func (v *fakeVPN) snapshot() []seenReq {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]seenReq(nil), v.seen...)
}

func (v *fakeVPN) actions() []string {
	var out []string
	for _, s := range v.snapshot() {
		out = append(out, s.Action)
	}
	return out
}

// waitFor polls until cond is true.
func aclWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// protoEnv: users alice, bob, carol, dots.user; an empty ccd directory with a published manifest (serial 1); an empty state
// directory; the protocol on; a healthy fake VPN server.
func protoEnv(t *testing.T) (dir string, v *fakeVPN) {
	t.Helper()
	dir = setupACLTest(t, false)
	if _, err := publishPolicyManifest(nil); err != nil {
		t.Fatal(err)
	}
	useChangeProtocol(t)
	v = startFakeVPN(t)
	return dir, v
}

const (
	aclFirstList = `{"User":"alice","ClientAddress":"` + aclAddr4 + `","AccessList":[{"Network":"10.0.5.0/24"}]}`
)

func readManifestT(t *testing.T, dir string) policyManifest {
	t.Helper()
	m, err := parseManifest([]byte(readT(t, filepath.Join(dir, aclManifestName))))
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	return m
}

func journalFiles(t *testing.T) []string {
	t.Helper()
	items, err := os.ReadDir(aclJournalDir())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, it := range items {
		out = append(out, it.Name())
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------

// H2 (Rev 4): first list on a user, everything confirmed. The fakes saw, in this order: the manifest with the hold line;
// acl-hold with the addresses and that serial; ccd and manifest written; acl-sync with the serial; the manifest without the
// hold line; acl-release. No kill, no status. 200.
func TestH2_FirstListEverythingConfirmed(t *testing.T) {
	dir, v := protoEnv(t)
	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
	out.Finish(true)
	if out.Status != http.StatusOK || !out.Saved || out.Enforcement != "confirmed" {
		t.Fatalf("= %d %q saved=%v enforcement=%s, want 200 saved confirmed", out.Status, out.Message, out.Saved, out.Enforcement)
	}

	seen := v.snapshot()
	var acts []string
	for _, s := range seen {
		acts = append(acts, s.Action)
	}
	// C3 is gone: the panel ends no session and reads no status
	if got := strings.Join(acts, ","); got != "acl-hold,acl-sync,acl-release" {
		t.Fatalf("requests = %s, want acl-hold,acl-sync,acl-release (no kill, no status)", got)
	}
	hold, sync, rel := seen[0], seen[1], seen[2]

	// the key sets are exactly the ones of the table in SPEC.md 3.7
	for i, want := range []string{"action,addrs,change,id,serial,user", "action,id,serial,user", "action,change,id,serial,user"} {
		if got := strings.Join(seen[i].Keys, ","); got != want {
			t.Errorf("%s keys = %s, want %s", seen[i].Action, got, want)
		}
	}

	// C2: the manifest carries the hold line before acl-hold is queued, with the same serial and addresses; no ccd yet
	h, ok := hold.hold("alice")
	if !ok || !hold.HaveManifest {
		t.Fatalf("at acl-hold the manifest has no hold line: %+v", hold.Manifest)
	}
	if hold.serial() != hold.Manifest.Serial {
		t.Errorf("acl-hold serial %d != manifest serial %d", hold.serial(), hold.Manifest.Serial)
	}
	if got := strings.Join(h.Addrs, ","); got != aclAddr4 || fmt.Sprint(hold.Req["addrs"]) != "["+aclAddr4+"]" {
		t.Errorf("hold addresses = %v / %v, want [%s]", h.Addrs, hold.Req["addrs"], aclAddr4)
	}
	if _, has := hold.Ccd["alice"]; has {
		t.Errorf("a ccd file existed at the hold: %q", hold.Ccd["alice"])
	}
	// C1: the journal was there, panel only: directory 0700, file 0600
	if hold.JournalStep != aclStepHold || hold.JournalDir != 0o700 || hold.JournalMode != 0o600 {
		t.Errorf("journal at acl-hold: step %q dir %o file %o, want hold 700 600", hold.JournalStep, hold.JournalDir, hold.JournalMode)
	}
	if strings.HasPrefix(aclJournalDir(), banControlDir()+string(filepath.Separator)) || aclJournalDir() == banControlDir() {
		t.Errorf("the journal %s is inside the queue directory %s", aclJournalDir(), banControlDir())
	}

	// C4 and C5: the file is written, the manifest lists it and still holds, acl-sync carries that serial
	if !strings.Contains(sync.Ccd["alice"], "# ovpn-admin-acl allow 10.0.5.0/24") {
		t.Errorf("at acl-sync the ccd file has no list: %q", sync.Ccd["alice"])
	}
	if _, ok := sync.hold("alice"); !ok {
		t.Errorf("at acl-sync the manifest lost the hold line")
	}
	if sync.serial() != sync.Manifest.Serial || sync.Manifest.Serial <= hold.Manifest.Serial {
		t.Errorf("serials: hold %d, sync request %d, manifest %d: want h < n and the request carries n", hold.Manifest.Serial, sync.serial(), sync.Manifest.Serial)
	}
	if len(sync.Manifest.Entries) != 1 || sync.Manifest.Entries[0].Name != "alice" {
		t.Errorf("manifest entries at acl-sync = %+v", sync.Manifest.Entries)
	}
	if sync.Req["user"] != "alice" {
		t.Errorf("acl-sync user = %v", sync.Req["user"])
	}
	if sync.JournalStep != aclStepSync {
		t.Errorf("journal at acl-sync = %q, want sync", sync.JournalStep)
	}

	// C7: the manifest without the hold line, serial r, then acl-release with r and the same change id
	if _, ok := rel.hold("alice"); ok {
		t.Errorf("at acl-release the manifest still has the hold line")
	}
	if rel.serial() != rel.Manifest.Serial || rel.Manifest.Serial <= sync.Manifest.Serial {
		t.Errorf("release serial %d, manifest %d, sync manifest %d: want n < r", rel.serial(), rel.Manifest.Serial, sync.Manifest.Serial)
	}
	if rel.Req["change"] != hold.Req["change"] || rel.Req["user"] != "alice" {
		t.Errorf("acl-release change/user = %v/%v, hold = %v", rel.Req["change"], rel.Req["user"], hold.Req["change"])
	}

	// C8: the entry is removed once the answer is recorded, and nothing of the journal was in the queue directory
	if got := journalFiles(t); len(got) != 0 {
		t.Errorf("journal files after a finished change: %v", got)
	}
	for _, n := range dirNames(t, banControlDir()) {
		if strings.HasSuffix(n, ".json") {
			t.Errorf("a journal file %s in the queue directory", n)
		}
	}
	if v.isHeld("alice") {
		t.Errorf("alice is still held")
	}
	if m := readManifestT(t, dir); len(m.Holds) != 0 {
		t.Errorf("the final manifest still holds: %+v", m.Holds)
	}
}

// H1: a route-only save (block unchanged) sends no request, writes no journal and leaves the manifest as it is.
func TestH1_RouteOnlySaveSendsNothing(t *testing.T) {
	dir, v := protoEnv(t)
	if status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`); status != 200 {
		t.Fatalf("first save = %d %q", status, msg)
	}
	nBefore := len(v.snapshot())
	manifestBefore := readT(t, filepath.Join(dir, aclManifestName))
	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","CustomRoutes":[{"Address":"10.9.0.0","Mask":"255.255.0.0","Description":"lan"}]}`)
	if status != 200 {
		t.Fatalf("route-only save = %d %q", status, msg)
	}
	if got := len(v.snapshot()); got != nBefore {
		t.Errorf("a route-only save queued %d request(s)", got-nBefore)
	}
	if readT(t, filepath.Join(dir, aclManifestName)) != manifestBefore {
		t.Errorf("a route-only save changed the manifest")
	}
	if got := journalFiles(t); len(got) != 0 {
		t.Errorf("journal files: %v", got)
	}
	// and it does not depend on the watcher
	v.setSilent("acl-hold", true)
	v.setSilent("acl-sync", true)
	if status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","CustomRoutes":[{"Address":"10.8.0.0","Mask":"255.255.0.0"}]}`); status != 200 {
		t.Errorf("route-only save with a silent watcher = %d %q, want 200", status, msg)
	}
}

// H5 (Rev 3): watcher silent at C2. 503, Saved: no, ccd byte-identical. The manifest's entries are unchanged; it differs
// from before only by its serial, because the hold line was published and the abort published its removal. Journal step
// abort; recovery later sends acl-release.
func TestH5_WatcherSilentAtC2(t *testing.T) {
	dir, v := protoEnv(t)
	shortWait(t)
	// alice has a file already (a fixed address, no list)
	if status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`); status != 200 {
		t.Fatalf("setup save = %d %q", status, msg)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "alice"))
	mBefore := readManifestT(t, dir)
	v.setSilent("acl-hold", true)
	nBefore := len(v.snapshot())

	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
	if out.Status != http.StatusServiceUnavailable || out.Saved || out.Enforcement != "unknown" {
		t.Fatalf("= %d %q saved=%v enforcement=%s, want 503 Saved no unknown", out.Status, out.Message, out.Saved, out.Enforcement)
	}
	if !strings.HasPrefix(out.Message, "Not saved: ") {
		t.Errorf("message = %q", out.Message)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "alice"))
	if string(before) != string(after) {
		t.Errorf("ccd changed:\n%s\n---\n%s", before, after)
	}
	mAfter := readManifestT(t, dir)
	if fmt.Sprint(mAfter.Entries, mAfter.Files, mAfter.Holds) != fmt.Sprint(mBefore.Entries, mBefore.Files, mBefore.Holds) || mAfter.Serial != mBefore.Serial+2 {
		t.Errorf("manifest before %+v, after %+v: want the same entries, files and holds, serial +2 (hold published, then its removal)", mBefore, mAfter)
	}
	e, found, err := aclJournalRead("alice")
	if err != nil || !found || e.Step != aclStepAbort {
		t.Fatalf("journal = %+v found=%v err=%v, want step abort", e, found, err)
	}
	out.Finish(false) // the lock goes, the entry stays (the lock is released by Finish)

	// the second save of that user: the entry is open, 409
	if status, msg := saveJSON(t, aclFirstList); status != http.StatusConflict || msg != "A change for alice is still being applied" {
		t.Errorf("second save = %d %q, want 409", status, msg)
	}

	// the watcher is back: recovery sends acl-release with the change id and clears the entry
	v.setSilent("acl-hold", false)
	if n := aclRecoverOnce(); n != 1 {
		t.Fatalf("recovery finished %d entries, want 1", n)
	}
	seen := v.snapshot()
	if len(seen) != nBefore+2 { // the silent acl-hold (seen, never answered) and the release
		t.Fatalf("requests after recovery = %v", v.actions())
	}
	if last := seen[len(seen)-1]; last.Action != "acl-release" || last.Req["change"] != e.Change {
		t.Errorf("last request = %s %v, want acl-release of change %s", last.Action, last.Req, e.Change)
	}
	if got := journalFiles(t); len(got) != 0 {
		t.Errorf("journal files after recovery: %v", got)
	}
}

// H6: watcher silent at C5. 503, Enforced unknown, no release; Saved yes. The sentence of SPEC.md:618, character for
// character. When the watcher returns, recovery confirms and releases, and the trail gets the new facts.
func TestH6_WatcherSilentAtC5(t *testing.T) {
	dir, v := protoEnv(t)
	shortWait(t)
	a := useAdminAudit(t, "")
	v.setSilent("acl-sync", true)

	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(aclFirstList)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("= %d %q, want 503", rec.Code, rec.Body.String())
	}
	var body ccdFailureBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want618 := "Saved, but enforcement is not confirmed: the VPN server did not answer in time. alice cannot connect, and the affected addresses are closed, until the VPN server confirms. The panel keeps trying."
	if body.Saved != "yes" || body.Enforcement != "unknown" || body.Message != want618 {
		t.Errorf("body = %+v\nwant Saved yes, Enforcement unknown, %q", body, want618)
	}
	for _, act := range v.actions() {
		if act == "acl-release" {
			t.Errorf("acl-release was queued without a confirmation")
		}
	}
	if !strings.Contains(readT(t, filepath.Join(dir, "alice")), "# ovpn-admin-acl allow 10.0.5.0/24") {
		t.Errorf("the file is not saved")
	}
	if m := readManifestT(t, dir); len(m.Holds) != 1 || m.Holds[0].Name != "alice" {
		t.Errorf("the hold line must stay in the manifest: %+v", m.Holds)
	}
	if !v.isHeld("alice") {
		t.Errorf("alice must stay held")
	}
	e, found, _ := aclJournalRead("alice")
	if !found || e.Step != aclStepSync {
		t.Fatalf("journal = %+v, want step sync", e)
	}
	// the admin trail got the two facts, no network, no "disconnected"
	trail := strings.Join(readAuditFile(t, a.path), "\n")
	if !strings.Contains(trail, "saved: yes; enforcement: unknown; released: no") || strings.Contains(trail, "10.0.5.0") || strings.Contains(strings.ToLower(trail), "disconnect") {
		t.Errorf("trail = %s", trail)
	}

	// the watcher returns; recovery confirms and releases; the trail gets the new facts
	v.setSilent("acl-sync", false)
	if n := aclRecoverOnce(); n != 1 {
		t.Fatalf("recovery finished %d entries, want 1", n)
	}
	acts := strings.Join(v.actions(), ",")
	if !strings.HasSuffix(acts, "acl-sync,acl-sync,acl-release") {
		t.Errorf("requests = %s, want the sync again and then the release", acts)
	}
	if v.isHeld("alice") {
		t.Errorf("alice is still held after the recovery")
	}
	if m := readManifestT(t, dir); len(m.Holds) != 0 {
		t.Errorf("the hold line is still in the manifest: %+v", m.Holds)
	}
	if got := journalFiles(t); len(got) != 0 {
		t.Errorf("journal after recovery: %v", got)
	}
	trail = strings.Join(readAuditFile(t, a.path), "\n")
	if !strings.Contains(trail, "recovered after the answer: ") || !strings.Contains(trail, "saved: yes; enforcement: confirmed; released: yes") {
		t.Errorf("the trail did not get the new facts: %s", trail)
	}
}

// H6, H7, H8: `Enforced: confirmed` only from a real read-back. A 200 is NOT returned when the acl-sync answer is missing,
// is not ok, says rules other than ok, carries no serial or a lower one than n (H7), or names another class than the one the
// panel expects, class x included (H8). Each of those is a 503 with Saved yes and Enforcement unknown, with no release, and
// the user stays held. The last two cases are the positive controls: the same save answers 200 when the answer is right.
func TestH6_H7_H8_NoEnforcedConfirmedWithoutARealReadBack(t *testing.T) {
	cases := []struct {
		name      string
		row       string
		silent    bool
		tweak     func(res *banControlResult, req map[string]any)
		wantReaso string // "" = a 200
	}{
		{"H6 no answer at all", "H6", true, nil, "the VPN server did not answer in time"},
		{"H6 ok false", "H6", false, func(r *banControlResult, q map[string]any) { r.OK = false }, "the VPN server answered: sync serial="},
		{"H6 ok false and no text", "H6", false, func(r *banControlResult, q map[string]any) { r.OK, r.Message = false, "" }, "the VPN server refused the request"},
		{"H6 ok true but rules=failed", "H6", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, "rules=ok", "rules=failed", 1)
		}, "the rules are not confirmed (rules=failed)"},
		{"H6 ok true but rules missing", "H6", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, " rules=ok", "", 1)
		}, "the rules are not confirmed (rules=missing)"},
		{"H6 ok true but rules=changing", "H6", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, "rules=ok", "rules=changing", 1)
		}, "the rules are not confirmed (rules=changing)"},
		{"H6 ok true but no serial", "H6", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, "serial=", "xserial=", 1)
		}, "the answer carries no serial"},
		{"H6 an empty message", "H6", false, func(r *banControlResult, q map[string]any) { r.Message = "" }, "the answer carries no serial"},
		{"H7 serial lower than n", "H7", false, func(r *banControlResult, q map[string]any) {
			n := uint64(q["serial"].(float64))
			r.Message = strings.Replace(r.Message, fmt.Sprintf("serial=%d", n), fmt.Sprintf("serial=%d", n-1), 1)
		}, "the answer is for serial "},
		{"H8 class x", "H8", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, "user=r", "user=x", 1)
		}, "the VPN server calls the access list of alice broken"},
		{"H8 class u while the panel expects r", "H8", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, "user=r", "user=u", 1)
		}, "the answer says class u for alice, the panel expects r"},
		{"H8 no class", "H8", false, func(r *banControlResult, q map[string]any) {
			r.Message = strings.Replace(r.Message, " user=r", "", 1)
		}, "the answer says class none for alice, the panel expects r"},
		{"control: ok, rules=ok, serial n, class r", "H2", false, nil, ""},
		{"control: serial higher than n is fine", "H2", false, func(r *banControlResult, q map[string]any) {
			n := uint64(q["serial"].(float64))
			r.Message = strings.Replace(r.Message, fmt.Sprintf("serial=%d", n), fmt.Sprintf("serial=%d", n+7), 1)
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, v := protoEnv(t)
			shortWait(t)
			v.setSilent("acl-sync", tc.silent)
			if tc.tweak != nil {
				v.setTweak("acl-sync", tc.tweak)
			}
			out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
			defer out.Finish(false)
			if tc.wantReaso == "" {
				if out.Status != 200 || out.Enforcement != "confirmed" {
					t.Fatalf("%s: = %d %q enforcement=%s, want 200 confirmed", tc.row, out.Status, out.Message, out.Enforcement)
				}
				return
			}
			if out.Status == http.StatusOK {
				t.Fatalf("%s: a 200 was returned for %q: %q", tc.row, tc.name, out.Message)
			}
			if out.Status != 503 || out.Enforcement != "unknown" || !out.Saved {
				t.Errorf("%s: = %d saved=%v enforcement=%s, want 503 saved unknown", tc.row, out.Status, out.Saved, out.Enforcement)
			}
			wantStart := "Saved, but enforcement is not confirmed: " + tc.wantReaso
			if !strings.HasPrefix(out.Message, wantStart) ||
				!strings.HasSuffix(out.Message, ". alice cannot connect, and the affected addresses are closed, until the VPN server confirms. The panel keeps trying.") {
				t.Errorf("%s: message = %q, want it to start with %q", tc.row, out.Message, wantStart)
			}
			for _, act := range v.actions() {
				if act == "acl-release" {
					t.Errorf("%s: acl-release without a confirmation", tc.row)
				}
			}
			if m := readManifestT(t, dir); len(m.Holds) != 1 {
				t.Errorf("%s: the hold line must stay: %+v", tc.row, m.Holds)
			}
			if !v.isHeld("alice") {
				t.Errorf("%s: alice must stay held", tc.row)
			}
			if e, _, _ := aclJournalRead("alice"); e.Step != aclStepSync || e.Enforced {
				t.Errorf("%s: journal step %q enforced %v, want sync, not enforced", tc.row, e.Step, e.Enforced)
			}
		})
	}
}

// the same row through the handler: the body of the 503 for a lower serial
func TestH7_LowerSerialIsNotAConfirmationBody(t *testing.T) {
	_, v := protoEnv(t)
	useAdminAudit(t, "")
	v.setTweak("acl-sync", func(r *banControlResult, q map[string]any) {
		n := uint64(q["serial"].(float64))
		r.Message = strings.Replace(r.Message, fmt.Sprintf("serial=%d", n), fmt.Sprintf("serial=%d", n-1), 1)
	})
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(aclFirstList)))
	var b ccdFailureBody
	if rec.Code != 503 || json.Unmarshal(rec.Body.Bytes(), &b) != nil || b.Enforcement != "unknown" || b.Saved != "yes" {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
}

// H11 (case F): remove a list, the watcher silent at C5. 503 with the "may or may not still apply" text of SPEC.md:619,
// character for character; no kill.
func TestH11_ListRemovedWatcherSilent(t *testing.T) {
	_, v := protoEnv(t)
	if status, msg := saveJSON(t, aclFirstList); status != 200 {
		t.Fatalf("setup = %d %q", status, msg)
	}
	shortWait(t)
	v.setSilent("acl-sync", true)
	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[]}`))
	defer out.Finish(false)
	want := "Saved, but the VPN server did not confirm the change: the VPN server did not answer in time. The old restriction may or may not still apply."
	if out.Status != 503 || out.Message != want || !out.Saved || out.Enforcement != "unknown" {
		t.Errorf("= %d %q saved=%v %s\nwant %q", out.Status, out.Message, out.Saved, out.Enforcement, want)
	}
	for _, a := range v.actions() {
		if a != "acl-hold" && a != "acl-sync" && a != "acl-release" {
			t.Errorf("unexpected request %s", a)
		}
	}
}

// H12: the panel stopped between C2 and C4, then started. Recovery resumes at C2 (the hold is confirmed again), writes the
// file, rebuilds and releases: no hold is left behind.
func TestH12_PanelStoppedBetweenC2AndC4(t *testing.T) {
	dir, v := protoEnv(t)
	aclStopBeforeStep = aclStepWrite
	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
	out.Finish(false) // the panel is gone: its locks go with it
	aclStopBeforeStep = ""
	if out.Status == 200 {
		t.Fatalf("the stopped change answered 200")
	}
	if _, err := os.Stat(filepath.Join(dir, "alice")); err == nil {
		t.Fatalf("the file was written before the stop")
	}
	if !v.isHeld("alice") || len(readManifestT(t, dir).Holds) != 1 {
		t.Fatalf("the user must be held (hold file and manifest line) while the panel is down")
	}
	e, _, _ := aclJournalRead("alice")
	if e.Step != aclStepWrite {
		t.Fatalf("journal step = %q, want write", e.Step)
	}

	if n := aclRecoverOnce(); n != 1 { // "start"
		t.Fatalf("recovery finished %d entries, want 1", n)
	}
	if got := strings.Join(v.actions(), ","); got != "acl-hold,acl-sync,acl-release" {
		t.Errorf("requests = %s", got)
	}
	if !strings.Contains(readT(t, filepath.Join(dir, "alice")), "# ovpn-admin-acl allow 10.0.5.0/24") {
		t.Errorf("the change was not finished: the file has no list")
	}
	if v.isHeld("alice") || len(readManifestT(t, dir).Holds) != 0 || len(journalFiles(t)) != 0 {
		t.Errorf("a hold or an entry is left behind: held=%v manifest=%+v journal=%v", v.isHeld("alice"), readManifestT(t, dir).Holds, journalFiles(t))
	}
}

// H13: the panel stopped between C4 and C5, then started. Recovery sends acl-sync with the serial of the manifest it wrote
// and releases after the confirmation.
func TestH13_PanelStoppedBetweenC4AndC5(t *testing.T) {
	dir, v := protoEnv(t)
	aclStopBeforeStep = aclStepSync
	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
	out.Finish(false)
	aclStopBeforeStep = ""
	if got := strings.Join(v.actions(), ","); got != "acl-hold" {
		t.Fatalf("before the stop: requests = %s", got)
	}
	e, _, _ := aclJournalRead("alice")
	if e.Step != aclStepSync || !e.Saved || e.Serial == 0 {
		t.Fatalf("journal = %+v, want step sync, saved, serial n", e)
	}
	if n := aclRecoverOnce(); n != 1 {
		t.Fatalf("recovery finished %d entries, want 1", n)
	}
	seen := v.snapshot()
	if got := strings.Join(v.actions(), ","); got != "acl-hold,acl-sync,acl-release" {
		t.Fatalf("requests = %s", got)
	}
	if seen[1].serial() != e.Serial {
		t.Errorf("acl-sync serial = %d, want the n of the journal %d", seen[1].serial(), e.Serial)
	}
	if v.isHeld("alice") || len(readManifestT(t, dir).Holds) != 0 || len(journalFiles(t)) != 0 {
		t.Errorf("a hold or an entry is left behind")
	}
}

// H21 (Rev 3): the VPN container restarts between C2 and C4: its hold files are gone, a new boot id. The answer to acl-sync
// shows another boot and no hold, which is not a confirmation; the hold is made again in the new boot, then the change is
// confirmed and released. At no point is the user confirmed without the hold or the confirmed rules.
func TestH21_VpnContainerRestartedAfterTheHold(t *testing.T) {
	dir, v := protoEnv(t)
	v.setAfter("acl-hold", func(v *fakeVPN) {
		v.setAfter("acl-hold", nil)
		v.restart("B2") // after the first hold was confirmed
	})
	out := (&OvpnAdmin{}).modifyCcdOutcome(mustCcd(t, aclFirstList))
	defer out.Finish(true)
	if got := strings.Join(v.actions(), ","); got != "acl-hold,acl-sync,acl-hold,acl-sync,acl-release" {
		t.Fatalf("requests = %s, want the hold made again in the new boot", got)
	}
	if out.Status != 200 || out.Enforcement != "confirmed" {
		t.Fatalf("= %d %q", out.Status, out.Message)
	}
	seen := v.snapshot()
	if seen[2].Req["change"] != seen[0].Req["change"] {
		t.Errorf("the second hold has another change id")
	}
	if v.isHeld("alice") || len(readManifestT(t, dir).Holds) != 0 {
		t.Errorf("the hold is left behind")
	}
}

// H14: two saves for one user at once: the second gets 409; two saves for two users: both proceed.
func TestH14_SecondSaveForOneUserIs409DifferentUsersProceed(t *testing.T) {
	_, v := protoEnv(t)
	v.mu.Lock()
	v.delay["acl-sync"] = 400 * time.Millisecond
	v.mu.Unlock()

	var wg sync.WaitGroup
	var firstStatus, bobStatus int
	var firstMsg, bobMsg string
	wg.Add(1)
	go func() {
		defer wg.Done()
		firstStatus, firstMsg = saveJSON(t, aclFirstList)
	}()
	aclWaitFor(t, "the first save to reach acl-sync", func() bool {
		for _, a := range v.actions() {
			if a == "acl-sync" {
				return true
			}
		}
		return false
	})
	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"172.16.100.201","AccessList":[{"Network":"10.0.6.0/24"}]}`)
	if status != http.StatusConflict || msg != "A change for alice is still being applied" {
		t.Errorf("second save for alice = %d %q, want 409 \"A change for alice is still being applied\"", status, msg)
	}
	bobStatus, bobMsg = saveJSON(t, `{"User":"bob","ClientAddress":"172.16.100.202"}`)
	wg.Wait()
	if firstStatus != 200 {
		t.Errorf("first save = %d %q", firstStatus, firstMsg)
	}
	if bobStatus != 200 {
		t.Errorf("a save for another user = %d %q, want 200", bobStatus, bobMsg)
	}
}

// H15: the admin trail after H2 and H6: two separate facts, no network; no entry says a session ended.
func TestH15_TrailCarriesTwoFactsAndNoNetwork(t *testing.T) {
	_, v := protoEnv(t)
	a := useAdminAudit(t, "")
	post := func(js string) int {
		rec := httptest.NewRecorder()
		(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(js)))
		return rec.Code
	}
	if c := post(aclFirstList); c != 200 {
		t.Fatalf("H2 save = %d", c)
	}
	shortWait(t)
	v.setSilent("acl-sync", true)
	if c := post(`{"User":"bob","ClientAddress":"172.16.100.202","AccessList":[{"Network":"10.7.0.0/16"}]}`); c != 503 {
		t.Fatalf("H6 save = %d", c)
	}
	trail := strings.Join(readAuditFile(t, a.path), "\n")
	for _, want := range []string{"saved: yes; enforcement: confirmed; released: yes", "saved: yes; enforcement: unknown; released: no", "(access list: 1 entries)", "manifest serial "} {
		if !strings.Contains(trail, want) {
			t.Errorf("trail lacks %q:\n%s", want, trail)
		}
	}
	for _, bad := range []string{"10.0.5.0", "10.7.0.0", "disconnect", "offline", "session"} {
		if strings.Contains(strings.ToLower(trail), bad) {
			t.Errorf("trail contains %q:\n%s", bad, trail)
		}
	}
}

// With no ovpn-acl.sh reachable (no watcher at all) a save must answer 503 with Enforcement unknown, never 200.
func TestNoRuleScriptReachable_SaveAnswers503EnforcementUnknown(t *testing.T) {
	dir := setupACLTest(t, false)
	useChangeProtocol(t)
	shortWait(t)
	useAdminAudit(t, "")
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(aclFirstList)))
	t.Logf("HTTP %d %s | Content-Type: %s", rec.Code, strings.TrimSpace(rec.Body.String()), rec.Header().Get("Content-Type"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("= %d, want 503", rec.Code)
	}
	var b ccdFailureBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b.Enforcement != "unknown" || b.Saved != "no" || !strings.HasPrefix(b.Message, "Not saved: the VPN server did not answer in time") {
		t.Errorf("body = %+v", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "alice")); err == nil {
		t.Errorf("a file was written although the hold was not confirmed")
	}
}

// Case A is unchanged: a save that leaves the block as it is answers 200 without a watcher.
func TestCaseA_NoWatcherNeededWhenTheBlockIsUnchanged(t *testing.T) {
	setupACLTest(t, false)
	useChangeProtocol(t)
	shortWait(t)
	if status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"dynamic","CustomRoutes":[{"Address":"10.9.0.0","Mask":"255.255.0.0"}]}`); status != 200 {
		t.Errorf("= %d %q", status, msg)
	}
}

// the parser of the answer and the check of C5, one by one
func TestParseAclFactsAndConfirmSync(t *testing.T) {
	f := parseAclFacts("sync serial=12 gen=ab boot=B1 rules=ok users=1 broken=0 holds=1 user=r held=yes")
	if !f.HasSerial || f.Serial != 12 || f.Boot != "B1" || f.Rules != "ok" || f.Class != "r" || f.Held != "yes" {
		t.Errorf("facts = %+v", f)
	}
	f = parseAclFacts("rules=ok serial=abc")
	if f.HasSerial {
		t.Errorf("a serial that is not a number was taken: %+v", f)
	}
	e := &aclJournalEntry{Kind: aclKindChange, User: "alice", Expect: "r", Serial: 5, Boot: "B1"}
	good := aclAnswer{OK: true, Facts: aclFacts{HasSerial: true, Serial: 5, Rules: "ok", Class: "r", Boot: "B1"}}
	if r, _ := aclConfirmSync(good, e); r != "" {
		t.Errorf("a good answer was refused: %s", r)
	}
	moved := good
	moved.Facts.Boot = "B2"
	if r, rehold := aclConfirmSync(moved, e); r == "" || !rehold {
		t.Errorf("another boot without a hold must not confirm and asks for a new hold: %q %v", r, rehold)
	}
	moved.Facts.Held = "yes"
	if r, _ := aclConfirmSync(moved, e); r != "" {
		t.Errorf("another boot with the hold counted must confirm: %s", r)
	}
	retire := &aclJournalEntry{Kind: aclKindRetire, User: "alice", Expect: "u", Serial: 5}
	// F9: a retirement is confirmed only by "no record" (class -). Class u is a record: it was accepted here, which is the defect.
	for class, want := range map[string]bool{"u": false, "-": true, "r": false, "x": false} {
		a := good
		a.Facts.Class = class
		if r, _ := aclConfirmSync(a, retire); (r == "") != want {
			t.Errorf("retire, class %s: reason %q, confirmed should be %v", class, r, want)
		}
	}
}

// T1 to T6: delete retires a user's file, entry and hold in one pass.
func TestT1_T6_DeleteRetiresFileEntryAndHold(t *testing.T) {
	oAdmin, _ := setupFakeEasyrsa(t)
	setNetworks(t, "172.16.100.0/24", "")
	dir := setupCcdDir(t, nil)
	setFlag(t, ccdEnabled, true)
	setFlag(t, stateDir, t.TempDir())
	publishMatchingServerPlan(t, useAddressPlan(t, ""))
	if ok, msg := oAdmin.userCreate("alice", ""); !ok {
		t.Fatal(msg)
	}
	if ok, msg := oAdmin.userCreate("bob", ""); !ok {
		t.Fatal(msg)
	}
	useChangeProtocol(t)
	v := startFakeVPN(t)
	if status, msg := saveJSON(t, aclFirstList); status != 200 {
		t.Fatalf("setup save = %d %q", status, msg)
	}
	nBefore := len(v.snapshot())

	err, msg := oAdmin.userDelete("alice")
	if err != nil {
		t.Fatalf("userDelete: %v (%s)", err, msg)
	}
	if !strings.Contains(msg, `"Deleted":"yes"`) || !strings.Contains(msg, `"RulesRemoved":"confirmed"`) {
		t.Errorf("the answer lacks the facts: %s", msg)
	}
	seen := v.snapshot()[nBefore:]
	var acts []string
	for _, s := range seen {
		acts = append(acts, s.Action)
	}
	if got := strings.Join(acts, ","); got != "acl-hold,acl-sync,acl-release" {
		t.Fatalf("requests = %s", got)
	}
	hold, sync, rel := seen[0], seen[1], seen[2]
	// T1: the hold first, with every fixed address; the file is still there
	h, ok := hold.hold("alice")
	if !ok || strings.Join(h.Addrs, ",") != aclAddr4 || strings.Join(toStrings(hold.Req["addrs"]), ",") != aclAddr4 {
		t.Errorf("T1: hold %+v / %v", h, hold.Req["addrs"])
	}
	if _, has := hold.Ccd["alice"]; !has {
		t.Errorf("T1: the file was removed before the hold")
	}
	// T3, T4, T5: the file and the entry are gone, the hold line is still there, the sync carries the serial
	if _, has := sync.Ccd["alice"]; has {
		t.Errorf("T3: the file still exists at acl-sync")
	}
	if len(sync.Manifest.Entries) != 0 || len(sync.Manifest.Files) != 0 {
		t.Errorf("T4: manifest at acl-sync = %+v", sync.Manifest)
	}
	if _, ok := sync.hold("alice"); !ok {
		t.Errorf("T4: the hold line was dropped before the confirmation")
	}
	if sync.serial() != sync.Manifest.Serial || sync.Manifest.Serial <= hold.Manifest.Serial {
		t.Errorf("T5: serial %d / manifest %d / hold manifest %d", sync.serial(), sync.Manifest.Serial, hold.Manifest.Serial)
	}
	// T6: the manifest without the hold, then acl-release; the journal entry goes
	if _, ok := rel.hold("alice"); ok || rel.serial() != rel.Manifest.Serial {
		t.Errorf("T6: release at manifest %+v serial %d", rel.Manifest, rel.serial())
	}
	if len(journalFiles(t)) != 0 || v.isHeld("alice") {
		t.Errorf("T6: journal %v, held %v", journalFiles(t), v.isHeld("alice"))
	}
	if _, err := os.Stat(filepath.Join(dir, "alice")); err == nil {
		t.Errorf("the ccd file is still there")
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, fmt.Sprint(x))
		}
	}
	return out
}

// T5 not confirmed: the user is deleted and stays held; the name and the address stay reserved until T6; recovery finishes it.
func TestT5_DeleteRulesNotConfirmedKeepsTheHoldAndTheReservation(t *testing.T) {
	oAdmin, _ := setupFakeEasyrsa(t)
	setNetworks(t, "172.16.100.0/24", "")
	dir := setupCcdDir(t, nil)
	setFlag(t, ccdEnabled, true)
	setFlag(t, stateDir, t.TempDir())
	publishMatchingServerPlan(t, useAddressPlan(t, ""))
	for _, u := range []string{"alice", "bob"} {
		if ok, msg := oAdmin.userCreate(u, ""); !ok {
			t.Fatal(msg)
		}
	}
	useChangeProtocol(t)
	v := startFakeVPN(t)
	if status, msg := saveJSON(t, aclFirstList); status != 200 {
		t.Fatalf("setup save = %d %q", status, msg)
	}
	shortWait(t)
	v.setSilent("acl-sync", true)

	err, msg := oAdmin.userDelete("alice")
	if err == nil || userOpErrorStatus(err) != http.StatusServiceUnavailable ||
		!strings.Contains(msg, `is deleted, but the VPN server did not confirm that its rules are removed: the VPN server did not answer in time. The user stays held until it does.`) {
		t.Fatalf("userDelete = %v / %q, want a 503 that says the rules are not confirmed", err, msg)
	}
	if !v.isHeld("alice") || len(readManifestT(t, dir).Holds) != 1 {
		t.Errorf("the hold must stay")
	}
	e, found, _ := aclJournalRead("alice")
	if !found || e.Kind != aclKindRetire || e.Step != aclStepSync {
		t.Fatalf("journal = %+v", e)
	}
	// the name is reserved
	if ok, m := oAdmin.userCreate("alice", ""); ok || m != "alice is still being cleaned up after a deletion: waiting for the VPN server to confirm that the rules are gone" {
		t.Errorf("userCreate(alice) = %v %q", ok, m)
	}
	// and so is the address
	inUse, ierr := staticAddressesInUse("bob")
	if ierr != nil {
		t.Fatal(ierr)
	}
	owner := ""
	for a, u := range inUse {
		if a.String() == aclAddr4 {
			owner = u
		}
	}
	if owner != "alice" {
		t.Errorf("the address of the retiring user is not reserved: %v", inUse)
	}
	if status, m := saveJSON(t, `{"User":"bob","ClientAddress":"`+aclAddr4+`"}`); status != http.StatusUnprocessableEntity {
		t.Errorf("bob taking the old address = %d %q, want 422", status, m)
	}

	v.setSilent("acl-sync", false)
	if n := aclRecoverOnce(); n != 1 {
		t.Fatalf("recovery finished %d, want 1", n)
	}
	if v.isHeld("alice") || len(readManifestT(t, dir).Holds) != 0 || len(journalFiles(t)) != 0 {
		t.Errorf("a hold or an entry is left")
	}
	if ok, m := oAdmin.userCreate("alice", ""); !ok {
		t.Errorf("userCreate(alice) after T6 = %q", m)
	}
}

// Recovery of a retirement that stopped at the revocation: the user is let go after the grace, not held for ever.
func TestRecovery_RetirementStoppedAtTheRevocationIsLetGo(t *testing.T) {
	_, v := protoEnv(t)
	if status, msg := saveJSON(t, aclFirstList); status != 200 {
		t.Fatalf("setup = %d %q", status, msg)
	}
	old, err := readCcdOldState("alice")
	if err != nil {
		t.Fatal(err)
	}
	e, why := aclRetireBegin("alice", old) // takes the per-user lock, which the delete call keeps
	if e == nil || e.Step != aclStepRevoke {
		t.Fatalf("begin = %+v %q", e, why)
	}
	aclUnlockUser("alice") // the delete call stopped here (its panel died)
	if !v.isHeld("alice") {
		t.Fatalf("alice must be held after T1")
	}
	if n := aclRecoverOnce(); n != 0 { // inside the grace: the delete is retried by the operator
		t.Errorf("finished %d inside the grace", n)
	}
	if !v.isHeld("alice") {
		t.Fatalf("alice was let go inside the grace")
	}
	aclRetireGrace = 0
	time.Sleep(5 * time.Millisecond)
	if n := aclRecoverOnce(); n != 1 {
		t.Fatalf("finished %d after the grace, want 1", n)
	}
	if v.isHeld("alice") || len(journalFiles(t)) != 0 {
		t.Errorf("alice is held for ever: held=%v journal=%v", v.isHeld("alice"), journalFiles(t))
	}
}

// H2 on the Kubernetes backend: the ccd goes into the Secret, the same steps, the same 200 only after the read-back.
func TestH2_KubernetesBackendRunsTheSameProtocol(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice")
	_, dir := setupKubeTest(t, clientSecret("openvpn-pki-1", "alice", nil, false))
	setFlag(t, stateDir, t.TempDir())
	publishMatchingServerPlan(t, useAddressPlan(t, ""))
	useChangeProtocol(t)
	v := startFakeVPN(t)

	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24","Description":"build"}]}`)
	if status != 200 {
		t.Fatalf("= %d %q", status, msg)
	}
	if got := strings.Join(v.actions(), ","); got != "acl-hold,acl-sync,acl-release" {
		t.Errorf("requests = %s", got)
	}
	got, err := (&OvpnAdmin{}).getCcd("alice")
	if err != nil || got.AccessList == nil || len(*got.AccessList) != 1 {
		t.Fatalf("getCcd() = %+v, %v", got, err)
	}
	if !strings.Contains(readT(t, filepath.Join(dir, "alice")), "# ovpn-admin-acl allow 10.0.5.0/24 # build\n") {
		t.Errorf("the file on disk lacks the list")
	}

	// the same save, with the answer of acl-sync missing: not a 200
	shortWait(t)
	v.setSilent("acl-sync", true)
	status, msg = saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[]}`)
	if status != 503 || !strings.HasPrefix(msg, "Saved, but the VPN server did not confirm the change: ") {
		t.Errorf("list removed, no answer = %d %q, want 503 (case F)", status, msg)
	}
}

// The page reads the two facts of a 200 from the fields Saved and Enforcement (frontend successFacts). When the protocol ran
// and confirmed, the 200 carries them, so the page can say `Enforced: confirmed` from what the server sent and not from the
// status. A save that needed no protocol keeps its plain text.
func TestH2_The200CarriesTheTwoFacts(t *testing.T) {
	_, _ = protoEnv(t)
	useAdminAudit(t, "")
	post := func(js string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(js)))
		return rec
	}
	rec := post(aclFirstList)
	var b ccdFailureBody
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &b) != nil || b != (ccdFailureBody{Saved: "yes", Enforcement: "confirmed", Message: "ccd updated successfully"}) ||
		rec.Header().Get("Content-Type") != "application/json" {
		t.Errorf("= %d %q %s", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	// no protocol for a route-only save: plain text, as before
	rec = post(`{"User":"alice","ClientAddress":"` + aclAddr4 + `","AccessList":[{"Network":"10.0.5.0/24"}],"CustomRoutes":[{"Address":"10.9.0.0","Mask":"255.255.0.0"}]}`)
	if rec.Code != 200 || rec.Body.String() != "ccd updated successfully" {
		t.Errorf("route-only = %d %q", rec.Code, rec.Body.String())
	}
}
