package main

// The case B gate (PROTOCOL-NOTES.md, "The case B gate"): a save without an access list, before or after, against a VPN
// image that never published acl-capability, is the v0.1.x save. Nothing else takes the gate.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	gateAddrOnly   = `{"User":"alice","ClientAddress":"` + aclAddr4 + `"}`
	gateAddrOnly2  = `{"User":"alice","ClientAddress":"172.16.100.201"}`
	gateListKept   = `{"User":"alice","ClientAddress":"` + aclAddr4 + `","AccessList":[{"Network":"10.0.6.0/24"}]}`
	gateListMoved  = `{"User":"alice","ClientAddress":"172.16.100.201","AccessList":[{"Network":"10.0.5.0/24"}]}`
	gateListGone   = `{"User":"alice","ClientAddress":"` + aclAddr4 + `","AccessList":[]}`
	gatePlainBody  = "ccd updated successfully"
	gateTrailWords = "the VPN server has no access list support"
)

// gateEnv: the protocol env of protoEnv, then the capability file is made to read as the given state ("" = no file).
func gateEnv(t *testing.T, capability string) (dir string, v *fakeVPN) {
	t.Helper()
	dir, v = protoEnv(t)
	setCapability(t, capability)
	return dir, v
}

func setCapability(t *testing.T, content string) {
	t.Helper()
	if content == "" {
		// an older VPN image publishes neither file (WATCHER-NOTES, old-image-run.sh)
		for _, name := range []string{aclCapabilityTxt, addressPlanFileName} {
			if err := os.Remove(filepath.Join(banControlDir(), name)); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		return
	}
	writeControlFile(t, aclCapabilityTxt, content)
}

func gatePost(t *testing.T, js string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(js)))
	return rec
}

// what the page shows as Enforcement for this answer: the code of successFacts (frontend/src/main.js), field for field
func pageEnforcement(rec *httptest.ResponseRecorder) string {
	var data map[string]any
	if json.Unmarshal(rec.Body.Bytes(), &data) != nil {
		return "unknown" // not an object: no field
	}
	if s, ok := data["Enforcement"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return "unknown"
}

func manifestHas(t *testing.T, dir, user string) bool {
	t.Helper()
	for _, e := range readManifestT(t, dir).Entries {
		if e.Name == user {
			return true
		}
	}
	return false
}

// Row 1. Case B, capability absent: the save is the v0.1.x save. 200, plain text, no Saved, no Enforcement; the file is
// written, the manifest is published, nothing is sent to the VPN server, no journal entry, no hold line; the trail says the
// server has no access list support.
func TestCaseBGate_AbsentCapability_AddressOnlySaveIs200PlainText(t *testing.T) {
	dir, v := gateEnv(t, "")
	a := useAdminAudit(t, "")
	serialBefore := readManifestT(t, dir).Serial

	rec := gatePost(t, gateAddrOnly)
	t.Logf("HTTP %d | Content-Type: %q | body: %q | page Enforcement: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), pageEnforcement(rec))

	if rec.Code != 200 {
		t.Fatalf("= %d %q, want 200", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.HasPrefix(body, gatePlainBody) || strings.ContainsAny(body, "{}") ||
		strings.Contains(body, "Saved") || strings.Contains(body, "Enforcement") {
		t.Errorf("body = %q, want the plain text of the old save", body)
	}
	if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "json") {
		t.Errorf("Content-Type = %q, want no JSON", ct)
	}
	if got := pageEnforcement(rec); got != "unknown" {
		t.Errorf("the page would show Enforcement %q, want unknown", got)
	}
	// the file is written
	if text := readT(t, dir+"/alice"); !strings.Contains(text, "ifconfig-push "+aclAddr4) {
		t.Errorf("ccd of alice = %q", text)
	}
	// the manifest is published (alice is in it, the serial moved) and carries no hold
	m := readManifestT(t, dir)
	if !manifestHas(t, dir, "alice") || m.Serial <= serialBefore || len(m.Holds) != 0 {
		t.Errorf("manifest serial %d (was %d), alice in it: %v, holds %v", m.Serial, serialBefore, manifestHas(t, dir, "alice"), m.Holds)
	}
	// no journal, no request of any kind
	if j := journalFiles(t); len(j) != 0 {
		t.Errorf("journal = %v, want empty", j)
	}
	if acts := v.actions(); len(acts) != 0 {
		t.Errorf("requests sent to the VPN server: %v, want none (no hold, no acl-sync)", acts)
	}
	// the trail says why nobody may read it as an enforced change, and does not claim enforcement
	trail := strings.Join(readAuditFile(t, a.path), "\n")
	if !strings.Contains(trail, gateTrailWords) || strings.Contains(trail, "enforcement: confirmed") {
		t.Errorf("trail = %s", trail)
	}
}

// the gate also covers a save that changes the address of a user who had one (B, not D)
func TestCaseBGate_AbsentCapability_SecondAddressChangeIsStill200PlainText(t *testing.T) {
	_, v := gateEnv(t, "")
	if rec := gatePost(t, gateAddrOnly); rec.Code != 200 {
		t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
	}
	rec := gatePost(t, gateAddrOnly2)
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), gatePlainBody) || strings.Contains(rec.Body.String(), "{") {
		t.Errorf("= %d %q", rec.Code, rec.Body.String())
	}
	if len(v.actions()) != 0 || len(journalFiles(t)) != 0 {
		t.Errorf("requests %v, journal %v", v.actions(), journalFiles(t))
	}
}

// Row 2. Case D (first list), capability absent: 422 with a sentence a person can act on, before C1: no journal entry, no
// request, no file, the manifest unchanged.
func TestCaseBGate_AbsentCapability_FirstListIs422BeforeC1(t *testing.T) {
	dir, v := gateEnv(t, "")
	a := useAdminAudit(t, "")
	serialBefore := readManifestT(t, dir).Serial

	rec := gatePost(t, aclFirstList)
	t.Logf("HTTP %d | Content-Type: %q | body: %q | journal dir: %v", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), journalFiles(t))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("= %d %q, want 422 (not 503)", rec.Code, rec.Body.String())
	}
	body := strings.TrimSpace(rec.Body.String())
	if body != aclNoSupportMessage || !strings.Contains(body, "acl-capability") || !strings.Contains(body, "no access list support") ||
		!strings.Contains(body, "upgrade the VPN image") || strings.Contains(body, "request needs id") {
		t.Errorf("body = %q", body)
	}
	if j := journalFiles(t); len(j) != 0 {
		t.Errorf("journal = %v, want empty", j)
	}
	if acts := v.actions(); len(acts) != 0 {
		t.Errorf("requests = %v, want none", acts)
	}
	if _, err := os.Stat(dir + "/alice"); err == nil {
		t.Errorf("a ccd file was written")
	}
	if got := readManifestT(t, dir).Serial; got != serialBefore {
		t.Errorf("manifest serial %d, was %d", got, serialBefore)
	}
	if trail := strings.Join(readAuditFile(t, a.path), "\n"); strings.Contains(trail, "enforcement: confirmed") {
		t.Errorf("trail = %s", trail)
	}
}

// Rows 2 and 4 together, as a table: every save with a list after (C kept, D first, E moved) is refused before C1 when the
// capability is absent, with the file and the journal untouched. The list is first stored while the server was fine.
func TestCaseBGate_AbsentCapability_EveryListAfterIsRefused(t *testing.T) {
	for _, tc := range []struct{ name, js string }{
		{"C list kept, entries changed", gateListKept},
		{"E list kept, address moved", gateListMoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, v := gateEnv(t, "ok\nboot=B1\n")
			if rec := gatePost(t, aclFirstList); rec.Code != 200 {
				t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
			}
			before := readT(t, dir+"/alice")
			setCapability(t, "") // the server now reads as an older image
			sent := len(v.actions())

			rec := gatePost(t, tc.js)
			if rec.Code != http.StatusUnprocessableEntity || strings.TrimSpace(rec.Body.String()) != aclNoSupportMessage {
				t.Fatalf("= %d %q, want 422 and the sentence", rec.Code, rec.Body.String())
			}
			if after := readT(t, dir+"/alice"); after != before {
				t.Errorf("the file changed:\n%s\n--\n%s", before, after)
			}
			if j := journalFiles(t); len(j) != 0 {
				t.Errorf("journal = %v", j)
			}
			if n := len(v.actions()); n != sent {
				t.Errorf("%d new requests, want none", n-sent)
			}
		})
	}
}

// Row 4. The lowering risk. Case F (the list is removed) must NOT take the gate, whatever the capability reads: removing a
// restriction never succeeds silently. With the server not answering (what an older image's missing watcher looks like) the
// answer is 503 and the file keeps the list; the protocol was entered (acl-hold was asked for).
func TestCaseBGate_AbsentCapability_ListRemovedNeverTakesTheGate(t *testing.T) {
	dir, v := gateEnv(t, "ok\nboot=B1\n")
	if rec := gatePost(t, aclFirstList); rec.Code != 200 {
		t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
	}
	before := readT(t, dir+"/alice")
	setCapability(t, "") // downgraded image: the capability file is gone
	shortWait(t)
	v.setSilent("acl-hold", true) // an image without the rule script answers nothing the panel can use
	v.setSilent("acl-sync", true)

	rec := gatePost(t, gateListGone)
	t.Logf("HTTP %d | Content-Type: %q | body: %s", rec.Code, rec.Header().Get("Content-Type"), strings.TrimSpace(rec.Body.String()))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("= %d %q, want 503", rec.Code, rec.Body.String())
	}
	var b ccdFailureBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || b.Enforcement != "unknown" || b.Saved != "no" {
		t.Errorf("body = %q (%v)", rec.Body.String(), err)
	}
	if after := readT(t, dir+"/alice"); after != before {
		t.Errorf("the list was removed from the file although nothing confirmed it:\n%s", after)
	}
	asked := false
	for _, a := range v.actions() {
		if a == "acl-hold" {
			asked = true
		}
	}
	if !asked {
		t.Errorf("acl-hold was never asked for: case F did not enter the protocol (%v)", v.actions())
	}
}

// Row 4, third form: the answer an older image really gives to an acl-hold (WATCHER-NOTES, old-image-run.sh): ok false,
// "request needs id, action and ip ...". Case F is refused with the facts, the file keeps its list.
func TestCaseBGate_AbsentCapability_ListRemovedAgainstAnOldImageAnswerIsNotASilentSuccess(t *testing.T) {
	dir, v := gateEnv(t, "ok\nboot=B1\n")
	if rec := gatePost(t, aclFirstList); rec.Code != 200 {
		t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
	}
	before := readT(t, dir+"/alice")
	setCapability(t, "")
	for _, act := range []string{"acl-hold", "acl-sync", "acl-release"} {
		v.setTweak(act, func(res *banControlResult, req map[string]any) {
			res.OK, res.Message = false, "request needs id, action and ip (reason, force and minutes are optional); no other keys"
		})
	}
	rec := gatePost(t, gateListGone)
	t.Logf("HTTP %d | Content-Type: %q | body: %s", rec.Code, rec.Header().Get("Content-Type"), strings.TrimSpace(rec.Body.String()))
	if rec.Code != http.StatusServiceUnavailable || readT(t, dir+"/alice") != before {
		t.Errorf("= %d %q (the list must still be in the file)", rec.Code, rec.Body.String())
	}
	var b ccdFailureBody
	if json.Unmarshal(rec.Body.Bytes(), &b) != nil || b.Saved != "no" || b.Enforcement != "unknown" {
		t.Errorf("body = %q", rec.Body.String())
	}
}

// Row 4, second half: when the VPN server does answer, case F with the capability absent runs the whole protocol (it is the
// normal path, the gate is not in it): hold, sync, release.
func TestCaseBGate_AbsentCapability_ListRemovedRunsTheProtocolWhenTheServerAnswers(t *testing.T) {
	_, v := gateEnv(t, "ok\nboot=B1\n")
	if rec := gatePost(t, aclFirstList); rec.Code != 200 {
		t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
	}
	setCapability(t, "")
	sent := len(v.actions())
	rec := gatePost(t, gateListGone)
	got := strings.Join(v.actions()[sent:], ",")
	if got != "acl-hold,acl-sync,acl-release" {
		t.Errorf("requests = %q, want the whole protocol; HTTP %d %s", got, rec.Code, rec.Body.String())
	}
	if pageEnforcement(rec) == "unknown" && rec.Code == 200 {
		t.Errorf("a 200 of case F without a confirmation: %s", rec.Body.String())
	}
}

// Row 3. Case B with the capability present (ok): unchanged. The protocol runs, the answer carries the two facts.
func TestCaseBGate_CapabilityOk_AddressOnlySaveStillRunsTheProtocol(t *testing.T) {
	dir, v := gateEnv(t, "ok\nboot=B1\n")
	a := useAdminAudit(t, "")

	rec := gatePost(t, gateAddrOnly)
	t.Logf("HTTP %d | Content-Type: %q | body: %s | requests: %v", rec.Code, rec.Header().Get("Content-Type"), strings.TrimSpace(rec.Body.String()), v.actions())

	if got := strings.Join(v.actions(), ","); got != "acl-hold,acl-sync,acl-release" {
		t.Errorf("requests = %q, want acl-hold,acl-sync,acl-release", got)
	}
	var b ccdFailureBody
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &b) != nil ||
		b != (ccdFailureBody{Saved: "yes", Enforcement: "confirmed", Message: gatePlainBody}) {
		t.Errorf("= %d %q", rec.Code, rec.Body.String())
	}
	if got := pageEnforcement(rec); got != "confirmed" {
		t.Errorf("page Enforcement = %s", got)
	}
	if !strings.Contains(readT(t, dir+"/alice"), "ifconfig-push "+aclAddr4) {
		t.Errorf("file not written")
	}
	if j := journalFiles(t); len(j) != 0 {
		t.Errorf("journal = %v after a finished change", j)
	}
	trail := strings.Join(readAuditFile(t, a.path), "\n")
	if strings.Contains(trail, gateTrailWords) || !strings.Contains(trail, "enforcement: confirmed") {
		t.Errorf("trail = %s", trail)
	}
}

// Only the exact string "absent" opens the gate. A capability that is there and says unsupported, or cannot be read, or is
// not understood, keeps case B in the protocol: with the server silent it is the old 503 with Saved: no, not a 200.
func TestCaseBGate_OnlyExactAbsentOpensTheGate(t *testing.T) {
	for _, tc := range []struct{ name, capability string }{
		{"unsupported", "unsupported: the kernel data path is active\nboot=B1\n"},
		{"not understood (reads unreadable)", "gibberish\n"},
		{"ok", "ok\nboot=B1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, v := gateEnv(t, tc.capability)
			shortWait(t)
			v.setSilent("acl-hold", true)
			rec := gatePost(t, gateAddrOnly)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("= %d %q, want 503 (the protocol ran and nothing answered)", rec.Code, rec.Body.String())
			}
			if _, err := os.Stat(dir + "/alice"); err == nil {
				t.Errorf("a file was written although the hold was not confirmed")
			}
			if acts := v.actions(); len(acts) == 0 || acts[0] != "acl-hold" {
				t.Errorf("requests = %v, want acl-hold first", acts)
			}
		})
	}
}

// An unreadable capability file (a directory where the file should be) is "unreadable", never "absent".
func TestCaseBGate_UnreadableCapabilityDoesNotOpenTheGate(t *testing.T) {
	dir, v := gateEnv(t, "")
	if err := os.Mkdir(aclCapabilityPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if st := readAclCapability().State; st != "unreadable" {
		t.Fatalf("setup: state = %s", st)
	}
	shortWait(t)
	v.setSilent("acl-hold", true)
	rec := gatePost(t, gateAddrOnly)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("= %d %q, want 503", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(dir + "/alice"); err == nil {
		t.Errorf("a file was written")
	}
}

// A route-only save (case A) is not touched by the gate and not refused for a stored list: it sends nothing and depends on
// nothing, as before, whatever the capability reads.
func TestCaseBGate_AbsentCapability_RouteOnlySaveWithStoredListIsStillCaseA(t *testing.T) {
	_, v := gateEnv(t, "ok\nboot=B1\n")
	if rec := gatePost(t, aclFirstList); rec.Code != 200 {
		t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
	}
	setCapability(t, "")
	sent := len(v.actions())
	rec := gatePost(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}],"CustomRoutes":[{"Address":"10.9.0.0","Mask":"255.255.0.0"}]}`)
	if rec.Code != 200 || rec.Body.String() != gatePlainBody || len(v.actions()) != sent {
		t.Errorf("= %d %q, new requests %d", rec.Code, rec.Body.String(), len(v.actions())-sent)
	}
}

// The authoritative refusal in modifyCcdOutcome, the one the early check of the validation cannot replace: the request names
// the stored list and the stored address, so the early check sees no change, but the stored file holds a line the template does
// not render (a hand edit), so the policy block does change and the save is a list save that changes it: refused, 422.
func TestCaseBGate_AbsentCapability_ListKeptWhereTheRenderedBlockStillChangesIsRefused(t *testing.T) {
	dir, v := gateEnv(t, "ok\nboot=B1\n")
	if rec := gatePost(t, aclFirstList); rec.Code != 200 {
		t.Fatalf("setup = %d %q", rec.Code, rec.Body.String())
	}
	f, err := os.OpenFile(dir+"/alice", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("push \"dhcp-option DNS 10.1.1.1\"\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	before := readT(t, dir+"/alice")
	setCapability(t, "")
	sent := len(v.actions())

	rec := gatePost(t, aclFirstList)
	if rec.Code != http.StatusUnprocessableEntity || strings.TrimSpace(rec.Body.String()) != aclNoSupportMessage {
		t.Fatalf("= %d %q, want 422 and the sentence", rec.Code, rec.Body.String())
	}
	if readT(t, dir+"/alice") != before || len(journalFiles(t)) != 0 || len(v.actions()) != sent {
		t.Errorf("file, journal or requests changed")
	}
}
