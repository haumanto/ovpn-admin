package main

// Tests of the fix card for QA-GATE-V020-R2: F2, F4 (G9, G21, G23), F5, F9, F10.
//
// These tests use only symbols that exist on the parent commit dab4f06, so that the same file can be run against it: each of
// them is meant to FAIL there and PASS on the fix. The tests that need a symbol of the fix are in fixbackend_new_test.go.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// ---------------------------------------------------------------------------------------------------------------
// F9: a retirement is confirmed only by "no record"

func TestF9_RetirementIsNotConfirmedByAClassURecord(t *testing.T) {
	retire := &aclJournalEntry{Kind: aclKindRetire, User: "alice", Expect: "u", Serial: 5}
	a := aclAnswer{OK: true, Facts: aclFacts{HasSerial: true, Serial: 5, Rules: "ok", Class: "u"}}
	if r, _ := aclConfirmSync(a, retire); r == "" {
		t.Error("an answer that shows a class u record confirmed a retirement: the user still has a record on the VPN server")
	}
	a.Facts.Class = "-"
	if r, _ := aclConfirmSync(a, retire); r != "" {
		t.Errorf("an answer that shows no record was refused: %s", r)
	}
}

// the same through a delete: the fake VPN server answers class u (a record is still there) to the rebuild of the retirement
func TestF9_DeleteWhoseRebuildStillShowsARecordStaysHeld(t *testing.T) {
	oAdmin, _ := setupFakeEasyrsa(t)
	setNetworks(t, "172.16.100.0/24", "")
	setupCcdDir(t, nil)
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
	v.setTweak("acl-sync", func(res *banControlResult, req map[string]any) {
		res.Message = strings.Replace(res.Message, " user=-", " user=u", 1) // a record is still there
	})
	err, msg := oAdmin.userDelete("alice")
	if err == nil || userOpErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("userDelete = %v / %q: a record that is still there must keep the user held (503)", err, msg)
	}
	if !v.isHeld("alice") {
		t.Error("the hold was released although the VPN server still has a record of the user")
	}
	if e, found, _ := aclJournalRead("alice"); !found || e.Kind != aclKindRetire {
		t.Errorf("the retirement entry is gone: %+v found=%v", e, found)
	}
}

// the Kubernetes deletion runs the same retirement: hold, revoke, the Secret retired and the file gone, the manifest without the
// name, the rebuild read back, the release
func TestF9_KubernetesDeleteRunsTheRetirementProtocol(t *testing.T) {
	oAdmin, client := f4Env(t)
	restricted := f4Restricted
	if err := app.secretUpdateCcd("alice", []byte(restricted)); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	publishMatchingServerPlan(t, useAddressPlan(t, ""))
	useChangeProtocol(t)
	v := startFakeVPN(t)

	err, msg := oAdmin.userDelete("alice")
	if err != nil {
		t.Fatalf("userDelete: %v (%s)", err, msg)
	}
	if !strings.Contains(msg, `"Deleted":"yes"`) || !strings.Contains(msg, `"RulesRemoved":"confirmed"`) {
		t.Errorf("the answer lacks the facts of a retirement: %s", msg)
	}
	var actions []string
	for _, s := range v.snapshot() {
		actions = append(actions, s.Action)
	}
	if got := strings.Join(actions, ","); got != "acl-hold,acl-sync,acl-release" {
		t.Errorf("requests to the VPN server = %s, want acl-hold,acl-sync,acl-release", got)
	}
	secrets, _ := client.CoreV1().Secrets(namespace).List(t.Context(), metav1.ListOptions{LabelSelector: "name=alice"})
	if len(secrets.Items) != 0 {
		t.Errorf("a current Secret of alice is left")
	}
	if names := f4CcdNames(t); strings.Join(names, ",") != aclManifestName {
		t.Errorf("ccd directory = %v, want the manifest only: no file of the deleted user, no retired file", names)
	}
	m := readManifestT(t, *ccdDir)
	if len(m.Entries) != 0 || len(m.Files) != 0 || len(m.Holds) != 0 {
		t.Errorf("manifest = %+v, want no entry, no file, no hold", m)
	}
	if _, found, _ := aclJournalRead("alice"); found {
		t.Error("the journal entry of the retirement is left")
	}
	if v.isHeld("alice") {
		t.Error("the user is still held")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// F10: the reason keeps the cause

func TestF10_FailedReadBackShowsTheCauseNotTheProtocolTokens(t *testing.T) {
	_, v := protoEnv(t)
	shortWait(t)
	v.setTweak("acl-sync", func(res *banControlResult, req map[string]any) {
		res.OK = false
		// a head with real-length ids, as the tool prints them, so that 160 characters are used up before the cause
		res.Message = "acl-sync serial=9 gen=0123456789abcdef0123456789abcdef01234567 boot=4f1e7c1a-6f2b-4d0e-9a51-0c2f8f3d6b77 rules=failed users=3 broken=1 holds=1 user=u held=yes | the rules are not confirmed"
	})
	status, msg := saveJSON(t, aclFirstList)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status %d %q", status, msg)
	}
	want := "Saved, but enforcement is not confirmed: the VPN server answered: the rules are not confirmed. alice cannot connect, and the affected addresses are closed, until the VPN server confirms. The panel keeps trying."
	if msg != want {
		t.Errorf("answer = %q\nwant     %q", msg, want)
	}
	if strings.Contains(msg, "holds=") || strings.Contains(msg, "boot=") {
		t.Errorf("protocol tokens reached the client: %q", msg)
	}
}

func TestF10_ReasonOfEachCauseOfTheWatcher(t *testing.T) {
	head := "acl-sync serial=9 gen=0123456789abcdef0123456789abcdef01234567 boot=4f1e7c1a-6f2b-4d0e-9a51-0c2f8f3d6b77 rules=ok users=3 broken=0 holds=1 user=u held=yes"
	for _, tc := range []struct{ name, msg, want string }{
		{"rules not confirmed", head + " | the rules are not confirmed", "the VPN server answered: the rules are not confirmed"},
		{"stale serial", head + " | the answer is for serial 3, older than the 9 asked for", "the VPN server answered: the answer is for serial 3, older than the 9 asked for"},
		{"a broken list is named too", head + " | the rules are in place but an access list is broken | 2 user(s) have a broken access list, see the server log",
			"the VPN server answered: the rules are in place but an access list is broken; 2 user(s) have a broken access list, see the server log"},
		{"a message with no head", "the policy is unknown on the VPN server", "the VPN server answered: the policy is unknown on the VPN server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := aclNotOKReason(aclAnswer{OK: false, Message: tc.msg}); got != tc.want {
				t.Errorf("reason = %q\nwant     %q", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------
// F2: the self-test names the D4 conflict

func f2Plan(t *testing.T, files map[string]string) {
	t.Helper()
	setNetworks(t, "172.16.100.0/24", "")
	setupCcdDir(t, files)
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")
	setFlag(t, &selfTestRegistry, func() []selfTestEntry { return nil }) // only what this fix adds
}

func TestF2_SelfTestNamesEveryUserAndAddressOfTheD4Conflict(t *testing.T) {
	files := map[string]string{
		"alice": "ifconfig-push 172.16.100.50 255.255.255.0\n",
		"bob":   "ifconfig-push 172.16.100.200 255.255.255.0\n", // fixed range: no conflict
		".dot":  "ifconfig-push 172.16.100.51 255.255.255.0\n",
	}
	want := []string{"alice 172.16.100.50", ".dot 172.16.100.51"}
	for i := 1; i <= 9; i++ {
		files[fmt.Sprintf("c%02d", i)] = fmt.Sprintf("ifconfig-push 172.16.100.%d 255.255.255.0\n", 60+i)
		want = append(want, fmt.Sprintf("c%02d 172.16.100.%d", i, 60+i))
	}
	f2Plan(t, files)
	rep := newSelfTest(nil).Run()

	var all []string
	for _, c := range rep.Checks {
		if c.Name != "address_plan" {
			t.Errorf("unexpected check %q", c.Name)
			continue
		}
		if c.Status != selfTestWarn {
			t.Errorf("status %s: D4 names the conflict, it does not fail the self-test", c.Status)
		}
		all = append(all, c.Detail)
	}
	if len(all) == 0 {
		t.Fatalf("the self-test says nothing about the fixed addresses inside the automatic range: %+v", rep.Checks)
	}
	text := strings.Join(all, "\n")
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%q is not named in the self-test output:\n%s", w, text)
		}
	}
	if strings.Contains(text, "bob") {
		t.Errorf("a user with an address in the fixed range is named:\n%s", text)
	}
	if !strings.Contains(text, "kept") || !strings.Contains(text, "not changed") {
		t.Errorf("the output does not say that the address was kept and not changed:\n%s", text)
	}
	if rep.Verdict == selfTestFail {
		t.Error("the self-test failed because of a D4 conflict")
	}
	// and nothing was rewritten
	if got := readT(t, filepath.Join(*ccdDir, "alice")); got != files["alice"] {
		t.Errorf("alice's file was changed: %q", got)
	}
}

func TestF2_CleanPlanProducesNoLine(t *testing.T) {
	f2Plan(t, map[string]string{
		"bob":   "ifconfig-push 172.16.100.200 255.255.255.0\n",
		"carol": "push \"route 10.9.0.0 255.255.0.0\"\n",
	})
	rep := newSelfTest(nil).Run()
	if len(rep.Checks) != 0 {
		t.Errorf("a clean plan produced lines: %+v", rep.Checks)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// F5: the import

const f5Token = "a-sync-token-for-the-test"

type f5Fix struct {
	slave    *OvpnAdmin
	slaveCcd string
	slavePki string
}

func f5Manifest(files map[string]string) string {
	var m policyManifest
	m.Serial = 7
	for name, text := range files {
		m.Files = append(m.Files, name)
		if b := policyBlockLines(text); len(b) > 0 {
			m.Entries = append(m.Entries, manifestEntry{Name: name, Hash: policyBlockHash(b)})
		}
	}
	return string(renderManifest(m))
}

// f5Setup builds the master's archives, serves them over HTTP and returns a slave with its own directories. manifest: "" is
// no manifest, anything else is written as the master's manifest as it is. corruptCcd serves bytes that are not an archive.
func f5Setup(t *testing.T, users []string, masterCcd map[string]string, manifest string, corruptCcd bool, liveCcd map[string]string) *f5Fix {
	t.Helper()
	master, pki := setupFakeEasyrsa(t)
	writePki(t, pki)
	idx := ""
	for i, u := range users {
		idx += fmt.Sprintf("V\t351231235959Z\t\t%02d\tunknown\t/CN=%s\n", i+1, u)
	}
	if err := os.WriteFile(filepath.Join(pki, "index.txt"), []byte(idx), 0644); err != nil {
		t.Fatal(err)
	}
	master.role, master.masterSyncToken = "master", f5Token
	mccd := t.TempDir()
	for name, text := range masterCcd {
		if err := os.WriteFile(filepath.Join(mccd, name), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if manifest != "" {
		if err := os.WriteFile(filepath.Join(mccd, aclManifestName), []byte(manifest), 0644); err != nil {
			t.Fatal(err)
		}
	}
	setFlag(t, ccdDir, mccd)
	t.Setenv("TMPDIR", t.TempDir())
	certsFile, err := archiveCerts()
	if err != nil {
		t.Fatal(err)
	}
	ccdFile, err := archiveCcd()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/"+downloadCertsApiUrl, func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, certsFile) })
	mux.HandleFunc("/"+downloadCcdApiUrl, func(w http.ResponseWriter, r *http.Request) {
		if corruptCcd {
			_, _ = w.Write([]byte("this is not an archive"))
			return
		}
		http.ServeFile(w, r, ccdFile)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	f := &f5Fix{slaveCcd: t.TempDir(), slavePki: t.TempDir()}
	for name, text := range liveCcd {
		if err := os.WriteFile(filepath.Join(f.slaveCcd, name), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	dl := t.TempDir()
	setFlag(t, masterHost, srv.URL)
	setFlag(t, listenBaseUrl, "/")
	setFlag(t, easyrsaDirPath, f.slavePki)
	setFlag(t, ccdDir, f.slaveCcd)
	setFlag(t, &certsArchivePath, filepath.Join(dl, "certs.tar.gz"))
	setFlag(t, &ccdArchivePath, filepath.Join(dl, "ccd.tar.gz"))
	setFlag(t, ccdEnabled, true)
	setFlag(t, stateDir, t.TempDir())
	startFakeVPN(t) // the rule script of the slave, answering the rebuild
	f.slave = &OvpnAdmin{role: "slave", masterSyncToken: f5Token, createUserMutex: master.createUserMutex, lastSuccessfulSyncTime: "unknown"}
	return f
}

func (f *f5Fix) read(t *testing.T, name string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.slaveCcd, name))
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func (f *f5Fix) succeeded() bool { return f.slave.lastSuccessfulSyncTime != "unknown" }

const f5Restricted = "ifconfig-push 172.16.100.200 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n"

// H17 / H24: a master with no manifest, an unreadable one, and one that does not cover the user: no user is imported, the live
// files stay, and the run is not a success
func TestF5_ImportWithoutAnAuthorisingPolicyChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest func(map[string]string) string
	}{
		{"no manifest", func(map[string]string) string { return "" }},
		{"an unreadable manifest", func(map[string]string) string { return "ovpn-acl-manifest 1\nserial 7\nnot a line\n" }},
		{"a manifest without the end line", func(m map[string]string) string {
			s := f5Manifest(m)
			return s[:strings.LastIndex(s, "end ")]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master := map[string]string{"alice": f5Restricted}
			f := f5Setup(t, []string{"alice"}, master, tc.manifest(master), false, map[string]string{"alice": "old\n", "ghost": "x\n"})
			f.slave.syncDataFromMaster()
			if got, _ := f.read(t, "alice"); got != "old\n" {
				t.Errorf("alice's live file was changed although no policy authorised it: %q", got)
			}
			if _, ok := f.read(t, "ghost"); !ok {
				t.Error("a file was removed by an import that was not authorised")
			}
			if f.succeeded() {
				t.Error("the sync was recorded as a success")
			}
		})
	}
}

func TestF5_ImportThatDoesNotCoverAUserImportsNobody(t *testing.T) {
	master := map[string]string{"alice": f5Restricted, "bob": "ifconfig-push 172.16.100.201 255.255.255.0\n"}
	manifest := f5Manifest(map[string]string{"alice": f5Restricted}) // names alice only
	f := f5Setup(t, []string{"alice", "bob"}, master, manifest, false, map[string]string{"bob": "old\n"})
	f.slave.syncDataFromMaster()
	if got, _ := f.read(t, "bob"); got != "old\n" {
		t.Errorf("bob was imported although the policy does not name him: %q", got)
	}
	if _, ok := f.read(t, "alice"); ok {
		t.Error("alice was imported: the stage is thrown away as a whole")
	}
	if f.succeeded() {
		t.Error("the sync was recorded as a success")
	}
}

// H18 / H25: a file the master no longer has is removed, a routes-only one included
func TestF5_RemovalsHappen(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false,
		map[string]string{"alice": "old\n", "ghost": "ifconfig-push 172.16.100.99 255.255.255.0\n", "routes": "push \"route 10.9.0.0 255.255.0.0\"\n"})
	f.slave.syncDataFromMaster()
	if !f.succeeded() {
		t.Fatalf("the sync was not a success: %q", f.slave.lastSuccessfulSyncTime)
	}
	if got, _ := f.read(t, "alice"); got != f5Restricted {
		t.Errorf("alice = %q", got)
	}
	for _, gone := range []string{"ghost", "routes"} {
		if _, ok := f.read(t, gone); ok {
			t.Errorf("%s was removed by the master and its stale file is left on the slave", gone)
		}
	}
	// a second import of the same snapshot changes nothing and is a success
	f.slave.lastSuccessfulSyncTime = "unknown"
	f.slave.syncDataFromMaster()
	if !f.succeeded() {
		t.Error("the second import was not a success")
	}
}

// H26: a failure part way (here the certificate files cannot be applied: a directory is in the way of a file) leaves the
// previous files as they were
func TestF5_AFailurePartWayLeavesThePreviousFilesIntact(t *testing.T) {
	master := map[string]string{"alice": f5Restricted, "bob": "ifconfig-push 172.16.100.201 255.255.255.0\n"}
	f := f5Setup(t, []string{"alice", "bob"}, master, f5Manifest(master), false, map[string]string{"alice": "old\n", "ghost": "x\n"})
	if err := os.MkdirAll(filepath.Join(f.slavePki, "pki", "issued", "alice.crt"), 0755); err != nil {
		t.Fatal(err)
	}
	f.slave.syncDataFromMaster()
	if f.succeeded() {
		t.Error("the sync was recorded as a success")
	}
	if got, _ := f.read(t, "alice"); got != "old\n" {
		t.Errorf("alice = %q, the previous file must be back", got)
	}
	if _, ok := f.read(t, "ghost"); !ok {
		t.Error("ghost was removed and not put back")
	}
	if _, ok := f.read(t, "bob"); ok {
		t.Error("bob was left behind by a failed import")
	}
	if _, ok := f.read(t, aclManifestName); ok {
		t.Error("the manifest of a failed import is left")
	}
	for _, left := range dirNames(t, f.slaveCcd) {
		if strings.HasPrefix(left, "+") {
			t.Errorf("a leftover of the import: %s", left)
		}
	}
}

// the per-user lock: an import cannot race a panel save or a retirement of the same user
func TestF5_ImportTakesThePerUserLock(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, map[string]string{"alice": "old\n"})
	if !aclTryLockUser("alice") {
		t.Fatal("the lock is taken already")
	}
	defer aclUnlockUser("alice")
	f.slave.syncDataFromMaster()
	if got, _ := f.read(t, "alice"); got != "old\n" {
		t.Errorf("the import wrote the file of a user whose lock another change holds: %q", got)
	}
	if f.succeeded() {
		t.Error("the sync was recorded as a success")
	}
}

// an extraction error is returned, not logged and swallowed
func TestF5_ADamagedArchiveIsNotASuccessAndChangesNothing(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), true, map[string]string{"alice": "old\n"})
	f.slave.syncDataFromMaster()
	if f.succeeded() {
		t.Error("a damaged ccd archive was recorded as a success")
	}
	if got, _ := f.read(t, "alice"); got != "old\n" {
		t.Errorf("alice = %q", got)
	}
	if _, err := os.Stat(filepath.Join(f.slavePki, "pki", "issued", "alice.crt")); err == nil {
		t.Error("the certificates were applied although the ccd archive was damaged: both archives or none")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// F4: the Kubernetes backend

const f4Restricted = "ifconfig-push 172.16.100.200 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24 # build\n"

// f4Env: the kubernetes.secrets backend with a real CA, a fake API server, the user alice (a real certificate, no ccd) and
// the ccd feature on.
func f4Env(t *testing.T) (*OvpnAdmin, *fake.Clientset) {
	t.Helper()
	setNetworks(t, "172.16.100.0/24", "")
	oAdmin, _, _, _, _ := kubePKI(t)
	setFlag(t, stateDir, t.TempDir())
	setFlag(t, ccdEnabled, true)
	return oAdmin, app.KubeClient.(*fake.Clientset)
}

// f4CcdNames lists the names in the ccd directory, sorted.
func f4CcdNames(t *testing.T) []string {
	t.Helper()
	names := dirNames(t, *ccdDir)
	sort.Strings(names)
	return names
}

func f4SecretsBy(t *testing.T, client *fake.Clientset, selector string) []v1.Secret {
	t.Helper()
	l, err := client.CoreV1().Secrets(namespace).List(t.Context(), metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		t.Fatal(err)
	}
	return l.Items
}

func f4Entry(t *testing.T, name string) (string, bool) {
	t.Helper()
	m, present, _, err := readManifestFile()
	if err != nil || !present {
		return "", false
	}
	for _, e := range m.Entries {
		if e.Name == name {
			return e.Hash, true
		}
	}
	return "", false
}

// retireByHand does what a rotation does to the old Secret in its first call, with the marker of the spec (SPEC.md 5, K1,
// R3-6 point 2), spelled out as text so that the same test reads on the parent.
func f4RetireByHand(t *testing.T, client *fake.Clientset, user string) {
	t.Helper()
	items := f4SecretsBy(t, client, "name="+user)
	if len(items) != 1 {
		t.Fatalf("%d secrets of %s", len(items), user)
	}
	s := items[0].DeepCopy()
	s.Labels["name"] = "REVOKED" + user
	s.Labels["revokedForever"] = "true"
	s.Annotations["commonName"] = "REVOKED-" + user + "-0123456789abcdef"
	s.Annotations["ovpn-admin/rotated"] = "pending"
	s.Annotations["ovpn-admin/rotated-for"] = user
	if _, err := client.CoreV1().Secrets(namespace).Update(t.Context(), s, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// G9: a complete pass leaves a file for every current Secret and for no other
func TestG9_CompletePassLeavesNoRetiredOrStaleFile(t *testing.T) {
	_, client := f4Env(t)
	for _, u := range []string{"bob", "carol"} {
		if err := app.easyrsaBuildClient(u); err != nil {
			t.Fatal(err)
		}
	}
	for i, u := range []string{"alice", "bob", "carol"} {
		if err := app.secretUpdateCcd(u, []byte(fmt.Sprintf("ifconfig-push 172.16.100.%d 255.255.255.0\n", 200+i))); err != nil {
			t.Fatal(err)
		}
	}
	// bob is deleted (the Secret is retired, REVOKED-bob-<hash>) and carol's certificate was rotated (REVOKEDcarol)
	if err := app.easyrsaDelete("bob"); err != nil {
		t.Fatal(err)
	}
	f4RetireByHand(t, client, "carol")
	if err := app.easyrsaBuildClient("carol"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*ccdDir, "orphan"), []byte("ifconfig-push 172.16.100.250 255.255.255.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatalf("a complete pass failed: %v", err)
	}
	if names := f4CcdNames(t); strings.Join(names, ",") != "+ovpn-acl-manifest,alice" {
		t.Errorf("ccd directory = %v, want the file of alice and the manifest, nothing else", names)
	}
}

// G21: a current Secret with no ccd key and an old file under its name: the old file is removed in a complete pass; a link and a
// directory are left alone
func TestG21_StaleCurrentFileDoesNotSurviveItsSecret(t *testing.T) {
	f4Env(t) // alice has a certificate and no ccd
	stale := "ifconfig-push 172.16.100.55 255.255.255.0\n"
	if err := os.WriteFile(filepath.Join(*ccdDir, "alice"), []byte(stale), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("alice", filepath.Join(*ccdDir, "linkx")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(*ccdDir, "dirx"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatalf("a complete pass failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(*ccdDir, "alice")); err == nil {
		t.Error("the stale file of alice survived although her Secret has no ccd")
	}
	for _, kept := range []string{"linkx", "dirx"} {
		if _, err := os.Lstat(filepath.Join(*ccdDir, kept)); err != nil {
			t.Errorf("%s is not a regular file and must be left alone: %v", kept, err)
		}
	}
}

// the rotation that is cut after the old Secret was retired: the first call is allowed, nothing else is (a pod that is gone)
func f4CutRotation(t *testing.T, client *fake.Clientset, user string) {
	t.Helper()
	var armed atomic.Bool
	var updates atomic.Int32
	client.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if armed.Load() && updates.Add(1) > 1 {
			return true, nil, errors.New("injected: the pod is gone")
		}
		return false, nil, nil
	})
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if armed.Load() {
			return true, nil, errors.New("injected: the pod is gone")
		}
		return false, nil, nil
	})
	armed.Store(true)
	if err := app.easyrsaRotate(user, ""); err == nil {
		t.Fatal("the rotation was meant to be cut and returned no error")
	}
	armed.Store(false)
}

func f4Prepare(t *testing.T) (client *fake.Clientset, hash string) {
	t.Helper()
	_, client = f4Env(t)
	if err := app.secretUpdateCcd("alice", []byte(f4Restricted)); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	hash, ok := f4Entry(t, "alice")
	if !ok || hash != policyBlockHash(policyBlockLines(f4Restricted)) {
		t.Fatalf("the manifest before the rotation: %q %v", hash, ok)
	}
	return client, hash
}

func f4AssertRestrictedAgain(t *testing.T, want string) {
	t.Helper()
	if got, err := os.ReadFile(filepath.Join(*ccdDir, "alice")); err != nil || string(got) != f4Restricted {
		t.Errorf("the first pass of the new pod did not write the ccd file of alice: %q %v", got, err)
	}
	if h, ok := f4Entry(t, "alice"); !ok || h != want {
		t.Errorf("the manifest has no entry of alice with the same hash as before the rotation: %q %v", h, ok)
	}
	if names := f4CcdNames(t); strings.Join(names, ",") != "+ovpn-acl-manifest,alice" {
		t.Errorf("ccd directory = %v", names)
	}
}

// G23, first fixture: the old Secret was retired and the rotation stopped; the pod is replaced (no journal, no ccd directory, no manifest)
func TestG23_PodReplacedAfterTheOldSecretWasRetired(t *testing.T) {
	client, hash := f4Prepare(t)
	f4CutRotation(t, client, "alice")
	if n := len(f4SecretsBy(t, client, "name=alice")); n != 0 {
		t.Fatalf("the fixture is not the one meant: %d current secrets of alice", n)
	}
	newPodStart(t)
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatalf("the first pass of the new pod: %v", err)
	}
	f4AssertRestrictedAgain(t, hash)
}

// G23, second fixture: the new Secret exists but, by a fault injected for the test, without its ccd and without the policy marker
func TestG23_PodReplacedAfterTheNewSecretWasCreatedWithoutItsCcd(t *testing.T) {
	client, hash := f4Prepare(t)
	f4RetireByHand(t, client, "alice")
	if err := app.easyrsaBuildClient("alice"); err != nil {
		t.Fatal(err)
	}
	cur := f4SecretsBy(t, client, "name=alice")
	if len(cur) != 1 {
		t.Fatalf("%d current secrets", len(cur))
	}
	n := cur[0].DeepCopy()
	delete(n.Data, "ccd")
	delete(n.Annotations, "ovpn-admin/policy")
	if _, err := client.CoreV1().Secrets(namespace).Update(t.Context(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	newPodStart(t)
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatalf("the first pass of the new pod: %v", err)
	}
	f4AssertRestrictedAgain(t, hash)
	// recovery then puts the policy into the current Secret and sets done
	cur = f4SecretsBy(t, client, "name=alice")
	if len(cur) != 1 || string(cur[0].Data["ccd"]) != f4Restricted {
		t.Errorf("the policy was not put into the current Secret")
	}
	for _, r := range f4SecretsBy(t, client, "revokedForever=true") {
		if r.Annotations["ovpn-admin/rotated"] != "done" {
			t.Errorf("the retired secret %s is %q, want done", r.Name, r.Annotations["ovpn-admin/rotated"])
		}
	}
}

// F4 point 2: nothing is left retired when the run fails
func TestF4_FailedRotationLeavesNothingRetired(t *testing.T) {
	client, hash := f4Prepare(t)
	var armed atomic.Bool
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if armed.Load() {
			return true, nil, errors.New("injected: the new secret cannot be created")
		}
		return false, nil, nil
	})
	armed.Store(true)
	err := app.easyrsaRotate("alice", "")
	armed.Store(false)
	if err == nil {
		t.Fatal("the rotation was meant to fail")
	}
	if n := len(f4SecretsBy(t, client, "revokedForever=true")); n != 0 {
		t.Errorf("%d secrets are left retired after a failed rotation: %v", n, err)
	}
	cur := f4SecretsBy(t, client, "name=alice")
	if len(cur) != 1 || string(cur[0].Data["ccd"]) != f4Restricted {
		t.Fatalf("alice has no current Secret with her ccd after the failed rotation")
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	f4AssertRestrictedAgain(t, hash)
}

// the rotation that works carries the policy in the create call, leaves no retired file and keeps the manifest entry
func TestF4_RotationCarriesThePolicyAndLeavesNoRetiredFile(t *testing.T) {
	client, hash := f4Prepare(t)
	if err := app.easyrsaRotate("alice", ""); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	cur := f4SecretsBy(t, client, "name=alice")
	if len(cur) != 1 || string(cur[0].Data["ccd"]) != f4Restricted {
		t.Fatalf("the new Secret does not carry the ccd")
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	f4AssertRestrictedAgain(t, hash)
}

// G25: a current Secret whose policy marker disagrees with its own ccd data makes the pass incomplete: nothing removed,
// nothing published, an error
func TestG25_MarkerThatDisagreesWithTheDataMakesThePassIncomplete(t *testing.T) {
	client, _ := f4Prepare(t)
	manifestBefore := readT(t, filepath.Join(*ccdDir, aclManifestName))
	cur := f4SecretsBy(t, client, "name=alice")[0].DeepCopy()
	cur.Annotations["ovpn-admin/policy"] = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := client.CoreV1().Secrets(namespace).Update(t.Context(), cur, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*ccdDir, "stale"), []byte("x\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err == nil {
		t.Error("an inconsistent Secret did not make the pass incomplete")
	}
	if _, err := os.Stat(filepath.Join(*ccdDir, "stale")); err != nil {
		t.Error("a file was removed in an incomplete pass")
	}
	if got := readT(t, filepath.Join(*ccdDir, aclManifestName)); got != manifestBefore {
		t.Error("a manifest was published from an incomplete pass")
	}
}

// G24: a current Secret that legitimately has no ccd (marker none) next to a retired one that is done: no policy, and the
// retired Secret is not read as one
func TestG24_RetiredSecretThatIsDoneIsNotReadAsPolicy(t *testing.T) {
	_, client := f4Env(t)
	cur := f4SecretsBy(t, client, "name=alice")[0].DeepCopy()
	cur.Annotations["ovpn-admin/policy"] = "none"
	if _, err := client.CoreV1().Secrets(namespace).Update(t.Context(), cur, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	retired := clientSecret("openvpn-pki-77", "REVOKEDalice", &[]string{f4Restricted}[0], true)
	retired.Annotations = map[string]string{"ovpn-admin/rotated": "done", "ovpn-admin/rotated-for": "alice"}
	if _, err := client.CoreV1().Secrets(namespace).Create(t.Context(), retired, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	if names := f4CcdNames(t); strings.Join(names, ",") != aclManifestName {
		t.Errorf("ccd directory = %v, want the manifest only", names)
	}
	if _, ok := f4Entry(t, "alice"); ok {
		t.Error("alice is published with the policy of a rotation that is done")
	}
}
