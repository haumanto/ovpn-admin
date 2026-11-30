package main

// Tests of the fix card that need a symbol of the fix (the red/green pairs are in fixbackend_red_test.go).

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ---------------------------------------------------------------------------------------------------------------
// F5

// an import that a crash interrupted is rolled back at the next run
func TestF5_InterruptedImportIsRolledBack(t *testing.T) {
	ccd := setupCcdDir(t, nil)
	setFlag(t, stateDir, t.TempDir())
	undo := filepath.Join(ccd, importUndoDir)
	if err := os.MkdirAll(undo, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// the state after "alice replaced, bob added, manifest replaced", crashed before the verification
	write(filepath.Join(ccd, "alice"), "new\n")
	write(filepath.Join(ccd, "bob"), "new bob\n")
	write(filepath.Join(ccd, aclManifestName), "the new manifest\n")
	write(filepath.Join(undo, "alice"), "old\n")
	write(filepath.Join(undo, "ghost"), "ghost\n")
	write(filepath.Join(ccd, importUndoManif), "the old manifest\n")
	if err := importJournalSave(&importJournal{Added: []string{"bob"}, Replaced: []string{"alice"}, Removed: []string{"ghost"}, Manifest: true}); err != nil {
		t.Fatal(err)
	}
	importRecover()
	for name, want := range map[string]string{"alice": "old\n", "ghost": "ghost\n", aclManifestName: "the old manifest\n"} {
		if got := readT(t, filepath.Join(ccd, name)); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(ccd, "bob")); err == nil {
		t.Error("the file the import had added is left")
	}
	if _, err := os.Stat(undo); err == nil {
		t.Error("the undo directory is left")
	}
	if _, err := os.Stat(importJournalPath()); err == nil {
		t.Error("the import journal is left")
	}
}

func TestF5_JournalIsPrivateAndTheManifestHasNoMasterHolds(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	var m policyManifest
	m.Serial = 7
	m.Files = []string{"alice"}
	m.Entries = []manifestEntry{{Name: "alice", Hash: policyBlockHash(policyBlockLines(f5Restricted))}}
	m.Holds = []aclHold{{Name: "alice", Change: "c1", Addrs: []string{"172.16.100.200"}}}
	f := f5Setup(t, []string{"alice"}, master, string(renderManifest(m)), false, nil)
	f.slave.syncDataFromMaster()
	if !f.succeeded() {
		t.Fatalf("not a success: %s", f.slave.lastSyncError)
	}
	got, err := parseManifest([]byte(readT(t, filepath.Join(f.slaveCcd, aclManifestName))))
	if err != nil {
		t.Fatal(err)
	}
	if got.Serial != 7 || len(got.Holds) != 0 || len(got.Entries) != 1 || len(got.Files) != 1 {
		t.Errorf("slave manifest = %+v, want the master's serial and entries and none of its holds", got)
	}
	if f.slave.lastSyncError != "" {
		t.Errorf("lastSyncError = %q after a success", f.slave.lastSyncError)
	}
}

func TestF5_TheRunSaysWhichUsersAreNotImportedAndWhy(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, "", false, nil)
	f.slave.syncDataFromMaster()
	if f.succeeded() || !strings.Contains(f.slave.lastSyncError, "no policy manifest") || !strings.Contains(f.slave.lastSyncError, "nobody is imported") {
		t.Errorf("lastSyncError = %q", f.slave.lastSyncError)
	}
	f = f5Setup(t, []string{"alice", "bob"}, map[string]string{"alice": f5Restricted, "bob": "ifconfig-push 172.16.100.201 255.255.255.0\n"}, f5Manifest(master), false, nil)
	f.slave.syncDataFromMaster()
	if f.succeeded() || !strings.Contains(f.slave.lastSyncError, "bob: the policy does not authorise this user") {
		t.Errorf("lastSyncError = %q", f.slave.lastSyncError)
	}
	// a name the certificate index of the same snapshot does not know
	f = f5Setup(t, []string{"alice"}, map[string]string{"alice": f5Restricted, "mallory": "x\n"}, f5Manifest(map[string]string{"alice": f5Restricted, "mallory": "x\n"}), false, nil)
	f.slave.syncDataFromMaster()
	if f.succeeded() || !strings.Contains(f.slave.lastSyncError, "mallory: not a user of the certificate index") {
		t.Errorf("lastSyncError = %q", f.slave.lastSyncError)
	}
}

// the files and certificates are applied, the rebuild is not confirmed: the sync is not a success, and the next one asks again
func TestF5_UnconfirmedRebuildIsNotASuccess(t *testing.T) {
	master := map[string]string{"alice": f5Restricted}
	f := f5Setup(t, []string{"alice"}, master, f5Manifest(master), false, nil)
	old := importConfirmSync
	importConfirmSync = func(uint64) string { return "the VPN server did not answer in time" }
	defer func() { importConfirmSync = old }()
	f.slave.syncDataFromMaster()
	if f.succeeded() || !strings.Contains(f.slave.lastSyncError, "did not confirm the rebuild") {
		t.Errorf("success=%v lastSyncError=%q", f.succeeded(), f.slave.lastSyncError)
	}
	if got, _ := f.read(t, "alice"); got != f5Restricted {
		t.Errorf("the files were not applied: %q", got)
	}
	importConfirmSync = old
	f.slave.syncDataFromMaster()
	if !f.succeeded() {
		t.Errorf("the next import did not succeed: %s", f.slave.lastSyncError)
	}
}

func TestF5_ANonRegularFileInTheWayRefusesTheImportBeforeAnythingChanges(t *testing.T) {
	master := map[string]string{"alice": f5Restricted, "bob": "ifconfig-push 172.16.100.201 255.255.255.0\n"}
	f := f5Setup(t, []string{"alice", "bob"}, master, f5Manifest(master), false, map[string]string{"alice": "old\n"})
	if err := os.Mkdir(filepath.Join(f.slaveCcd, "bob"), 0755); err != nil {
		t.Fatal(err)
	}
	f.slave.syncDataFromMaster()
	if f.succeeded() || !strings.Contains(f.slave.lastSyncError, "bob is in the ccd directory and is not a regular file") {
		t.Errorf("lastSyncError = %q", f.slave.lastSyncError)
	}
	if got, _ := f.read(t, "alice"); got != "old\n" {
		t.Errorf("alice = %q", got)
	}
	if fi, err := os.Stat(filepath.Join(f.slaveCcd, "bob")); err != nil || !fi.IsDir() {
		t.Error("the directory was removed")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// F4

// the policy-drop guard runs before a file is removed: a current user's block that would go from non-empty to empty keeps its
// file, the manifest and the error
func TestF4_PolicyDropIsRefusedBeforeAnythingIsRemoved(t *testing.T) {
	client, _ := f4Prepare(t)
	manifestBefore := readT(t, filepath.Join(*ccdDir, aclManifestName))
	cur := client.CoreV1().Secrets(namespace)
	items := f4SecretsBy(t, client, "name=alice")
	n := items[0].DeepCopy()
	delete(n.Data, "ccd") // the data is lost, and so is the marker (a Secret that was never written by this version)
	delete(n.Annotations, annPolicy)
	if _, err := cur.Update(t.Context(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	err := app.ccdPassAndPublish()
	if err == nil || !strings.Contains(err.Error(), "alice") {
		t.Fatalf("pass = %v, want a refusal that names alice", err)
	}
	if got := readT(t, filepath.Join(*ccdDir, "alice")); got != f4Restricted {
		t.Errorf("the file of alice was removed or changed before the refusal: %q", got)
	}
	if got := readT(t, filepath.Join(*ccdDir, aclManifestName)); got != manifestBefore {
		t.Error("the manifest changed")
	}
}

// the local marker of a rotation: 0700 directory, 0600 file, and it is cleared when the rotation is settled
func TestF4_RotationMarkerIsPrivateAndClearedWhenSettled(t *testing.T) {
	client, _ := f4Prepare(t)
	f4CutRotation(t, client, "alice")
	p := kubeRotationMarkerPath("alice")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("no marker of the open rotation: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("marker mode %v", fi.Mode().Perm())
	}
	if di, _ := os.Stat(filepath.Dir(p)); di == nil || di.Mode().Perm() != 0o700 {
		t.Errorf("marker directory mode %v", di)
	}
	var m kubeRotationMarker
	if data, _ := os.ReadFile(p); json.Unmarshal(data, &m) != nil || m.Phase != "retired" || m.User != "alice" {
		t.Errorf("marker = %+v", m)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("the marker is left after the rotation was settled")
	}
	if got := f4SecretsBy(t, client, "revokedForever=true"); len(got) != 0 {
		t.Errorf("%d secrets are left retired", len(got))
	}
}

// rotation settled in each of the three cases: complete, rolled forward, rolled back (G22 to G24)
func TestF4_RecoveryOfARotationInEachCase(t *testing.T) {
	t.Run("complete: the current Secret carries the marker", func(t *testing.T) {
		client, _ := f4Prepare(t)
		f4RetireByHand(t, client, "alice")
		if err := app.easyrsaBuildClientWithCcd("alice", []byte(f4Restricted)); err != nil {
			t.Fatal(err)
		}
		if err := app.kubeRotationRecover(); err != nil {
			t.Fatal(err)
		}
		for _, r := range f4SecretsBy(t, client, "revokedForever=true") {
			if r.Annotations[annRotated] != rotatedDone {
				t.Errorf("retired secret %s = %q, want done", r.Name, r.Annotations[annRotated])
			}
		}
	})
	t.Run("rolled forward", func(t *testing.T) {
		// covered by TestG23_PodReplacedAfterTheNewSecretWasCreatedWithoutItsCcd, asserted here on the text of the Secrets
		client, _ := f4Prepare(t)
		f4RetireByHand(t, client, "alice")
		if err := app.easyrsaBuildClient("alice"); err != nil {
			t.Fatal(err)
		}
		cur := f4SecretsBy(t, client, "name=alice")[0].DeepCopy()
		delete(cur.Annotations, annPolicy)
		if _, err := client.CoreV1().Secrets(namespace).Update(t.Context(), cur, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := app.kubeRotationRecover(); err != nil {
			t.Fatal(err)
		}
		got := f4SecretsBy(t, client, "name=alice")
		if len(got) != 1 || string(got[0].Data["ccd"]) != f4Restricted || got[0].Annotations[annPolicy] != policyAnnotation([]byte(f4Restricted)) {
			t.Errorf("the policy was not carried into the current Secret")
		}
	})
	t.Run("rolled back", func(t *testing.T) {
		client, _ := f4Prepare(t)
		f4CutRotation(t, client, "alice")
		if err := app.kubeRotationRecover(); err != nil {
			t.Fatal(err)
		}
		got := f4SecretsBy(t, client, "name=alice")
		if len(got) != 1 || got[0].Annotations["commonName"] != "alice" || got[0].Labels["revokedForever"] != "" || got[0].Annotations[annRotated] != "" {
			t.Errorf("the previous Secret is not back as it was: %+v", got)
		}
	})
}

// F9, Kubernetes: an unconfirmed rebuild keeps the user held and the name reserved, as on the filesystem backend
func TestF9_KubernetesDeleteWithASilentWatcherStaysHeld(t *testing.T) {
	oAdmin, _ := f4Env(t)
	if err := app.secretUpdateCcd("alice", []byte(f4Restricted)); err != nil {
		t.Fatal(err)
	}
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatal(err)
	}
	publishMatchingServerPlan(t, useAddressPlan(t, ""))
	useChangeProtocol(t)
	v := startFakeVPN(t)
	shortWait(t)
	v.setSilent("acl-sync", true)
	err, msg := oAdmin.userDelete("alice")
	if err == nil || userOpErrorStatus(err) != http.StatusServiceUnavailable || !strings.Contains(msg, "is deleted, but the VPN server did not confirm that its rules are removed") {
		t.Fatalf("userDelete = %v / %q", err, msg)
	}
	if !v.isHeld("alice") || len(readManifestT(t, *ccdDir).Holds) != 1 {
		t.Error("the hold must stay")
	}
	if e, found, _ := aclJournalRead("alice"); !found || e.Kind != aclKindRetire || e.Step != aclStepSync {
		t.Errorf("journal = %+v", e)
	}
	// the file is gone and the manifest no longer names the user, as T3 and T4 say
	if names := f4CcdNames(t); strings.Join(names, ",") != aclManifestName {
		t.Errorf("ccd directory = %v", names)
	}
	// the watcher comes back: recovery finishes the retirement
	v.setSilent("acl-sync", false)
	if n := aclRecoverOnce(); n != 1 {
		t.Errorf("recovery finished %d entries, want 1", n)
	}
	if v.isHeld("alice") {
		t.Error("still held after recovery")
	}
}

// the other half of F9: a save that leaves a user unrestricted is confirmed by "u" and by "no record", a restricted one only by r
func TestF9_SaveThatLeavesAUserUnrestrictedAcceptsNoRecordAsWell(t *testing.T) {
	change := &aclJournalEntry{Kind: aclKindChange, User: "alice", Expect: "u", Serial: 5}
	for class, want := range map[string]bool{"u": true, "-": true, "r": false, "x": false} {
		a := aclAnswer{OK: true, Facts: aclFacts{HasSerial: true, Serial: 5, Rules: "ok", Class: class}}
		if r, _ := aclConfirmSync(a, change); (r == "") != want {
			t.Errorf("change expecting u, class %s: reason %q, confirmed should be %v", class, r, want)
		}
	}
	restricted := &aclJournalEntry{Kind: aclKindChange, User: "alice", Expect: "r", Serial: 5}
	a := aclAnswer{OK: true, Facts: aclFacts{HasSerial: true, Serial: 5, Rules: "ok", Class: "-"}}
	if r, _ := aclConfirmSync(a, restricted); r == "" {
		t.Error("a restricted user was confirmed by an answer that shows no record")
	}
}
