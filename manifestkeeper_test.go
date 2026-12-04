package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// a master set up for the manifest tests: fake easy-rsa PKI (with an index), an empty ccd directory, ccd on, role master.
func manifestMaster(t *testing.T) (oAdmin *OvpnAdmin, pki, ccd string) {
	t.Helper()
	oAdmin, pki = setupFakeEasyrsa(t)
	ccd = setupCcdDir(t, nil)
	setFlag(t, ccdEnabled, true)
	setFlag(t, serverRole, "master")
	setFlag(t, authByPassword, false)
	return oAdmin, pki, ccd
}

// useKeeper replaces the panel's keeper by one with short delays for the duration of the test.
func useKeeper(t *testing.T, base, max time.Duration) *manifestKeeper {
	t.Helper()
	old := masterManifest
	k := newManifestKeeper(publishMasterManifest, base, max)
	masterManifest = k
	t.Cleanup(func() { k.Stop(); masterManifest = old })
	return k
}

func readManifestOf(t *testing.T, ccd string) (policyManifest, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(ccd, aclManifestName))
	if err != nil {
		t.Fatalf("no manifest: %v", err)
	}
	m, err := parseManifest(data)
	if err != nil {
		t.Fatalf("the manifest does not parse: %v\n%s", err, data)
	}
	return m, data
}

func waitUntilManifest(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for !cond() {
		if time.Now().After(end) {
			t.Fatalf("timed out after %s waiting for %s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// logCollector collects what logrus writes during a test.
type logCollector struct {
	mu    sync.Mutex
	lines []string
}

func (c *logCollector) Levels() []log.Level { return log.AllLevels }
func (c *logCollector) Fire(e *log.Entry) error {
	c.mu.Lock()
	c.lines = append(c.lines, e.Level.String()+": "+e.Message)
	c.mu.Unlock()
	return nil
}
func (c *logCollector) has(sub string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
func (c *logCollector) dump() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.lines...)
}

func collectLogs(t *testing.T) *logCollector {
	t.Helper()
	c := &logCollector{}
	old := log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
	log.AddHook(c)
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(old) })
	return c
}

// slaveOutcomeClaim matches a sentence that says what a slave gets: "a slave gets", "a slave imports", "the slave is
// left", "slaves receive". What a slave gets depends on the slave (a panel without client-config-dir does not check the
// manifest and took the change in QA's run), so such a claim has been false in some configuration every time it was
// made. A claim scoped by a qualifier ("a slave that checks it imports nothing new") does not match: the verb must
// follow the noun directly. The modals are in the class too: "slaves cannot sync" (the create answer before this
// release) is a claim about what a slave can do, and a slave without client-config-dir did sync.
var slaveOutcomeClaim = regexp.MustCompile(`\bslaves? (only |never |also |still |then )?(gets?|imports?|receives?|takes?|applies|keeps|is left|are left|cannot|can not|can't|can|could not|will not|won't|will|must not|is unable|are unable)\b|\bleaves the slave\b`)

// assertCreateAnswerIsTrue checks what POST /api/user/create says when the manifest could not be published. Like the
// keeper line it speaks for the master (nothing new is authorised) and, scoped, for a slave that checks the manifest.
// It does not say what a slave in general can do: "slaves cannot sync until it is" was false for a slave without
// client-config-dir, whose import completed 12 s after the answer (QA, t_300f4383).
func assertCreateAnswerIsTrue(t *testing.T, msg string) {
	t.Helper()
	for _, want := range []string{
		"so nothing new is authorised until it is",
		", and a slave that checks it imports nothing new",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the create answer does not say %q: %q", want, msg)
		}
	}
	for _, bad := range []string{
		"slaves cannot sync", // false for a slave that does not check the manifest
		"slaves can",
		"no slave can",
	} {
		if strings.Contains(msg, bad) {
			t.Errorf("the create answer says %q, which is false for a slave that does not check the manifest: %q", bad, msg)
		}
	}
	if m := slaveOutcomeClaim.FindString(msg); m != "" {
		t.Errorf("the create answer claims what a slave receives or can do (%q) without saying which slave: %q", m, msg)
	}
}

// assertKeeperLineIsTrue checks the periodic "still not published" line. It speaks only about the master: nothing new
// is published and the policy it serves has not changed. The one slave clause is scoped to a slave that checks the
// manifest. The line carries none of the sentences QA measured to be false, and no unqualified claim about what a
// slave receives.
func assertKeeperLineIsTrue(t *testing.T, logs *logCollector) {
	t.Helper()
	if !logs.has("nothing new is published until it is") {
		t.Errorf("the log does not say that nothing new is published until the manifest is: %v", logs.dump())
	}
	if !logs.has("so the policy this master serves has not changed") {
		t.Errorf("the log does not say that the policy this master serves has not changed: %v", logs.dump())
	}
	if !logs.has("and a slave that checks it imports nothing new") {
		t.Errorf("the log does not carry the scoped slave clause: %v", logs.dump())
	}
	for _, bad := range []string{
		"imports the last manifest",                         // fresh slave imports were refused whole (QA, F-G)
		"a slave that syncs now imports the last manifest",  // the 45403f3 sentence, whole
		"no slave can sync",                                 // the master still serves its archives
		"nothing is authorised",                             // true in one state only
		"never published one",                               // same
		"a slave only gets what this master already serves", // the eaf21cd sentence: false for a slave without client-config-dir
		"a sync now will not bring the change",              // same: a slave without client-config-dir took the change
		"leaves the slave as it was",                        // same
	} {
		if logs.has(bad) {
			t.Errorf("the log says %q, which is not true in every state it is logged in: %v", bad, logs.dump())
		}
	}
	// the class, not the instance: no sentence may say what a slave gets unless it names which slave
	for _, line := range logs.dump() {
		if m := slaveOutcomeClaim.FindString(line); m != "" {
			t.Errorf("the log claims what a slave receives (%q) without saying which slave; it depends on the slave, so say only what holds for the master or scope the claim (\"a slave that checks it\"): %s", m, line)
		}
	}
}

// The timer path: a master with no index at start publishes by itself once the index exists, with nobody creating a user.
func TestManifestKeeperPublishesWhenTheIndexAppears(t *testing.T) {
	_, pki, ccd := manifestMaster(t)
	logs := collectLogs(t)
	k := useKeeper(t, 10*time.Millisecond, 40*time.Millisecond)
	index := filepath.Join(pki, "index.txt")
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}

	if _, err := k.Publish("at start"); err == nil {
		t.Fatal("the publish without an index succeeded")
	}
	if !k.Pending() {
		t.Fatal("a failed publish is not pending")
	}
	if !logs.has("error: policy manifest not published (at start)") {
		t.Errorf("the failure at start is not logged: %v", logs.dump())
	}
	time.Sleep(60 * time.Millisecond) // a few retries that fail
	// no manifest was ever published here: the line must be true in this state too
	waitUntilManifest(t, "the retry line", 5*time.Second, func() bool { return logs.has("policy manifest still not published after") })
	assertKeeperLineIsTrue(t, logs)
	if _, err := os.Stat(filepath.Join(ccd, aclManifestName)); err == nil {
		t.Fatal("a manifest was written without an index")
	}

	if err := os.WriteFile(index, nil, 0644); err != nil {
		t.Fatal(err)
	}
	waitUntilManifest(t, "the retry to publish", 5*time.Second, func() bool { return !k.Pending() })
	m, _ := readManifestOf(t, ccd)
	if m.Serial != 1 || len(m.Files) != 0 {
		t.Errorf("manifest = %+v, want serial 1 and no file", m)
	}
	if !logs.has("policy manifest published after") {
		t.Errorf("the repair is not logged: %v", logs.dump())
	}
}

// The user's ccd file and the manifest that authorises it are published by the same creation.
func TestUserCreatePublishesTheManifestWithTheUsersCcdFile(t *testing.T) {
	oAdmin, _, ccd := manifestMaster(t)
	useKeeper(t, time.Hour, time.Hour)
	// a file that is already there for the name (a restored ccd directory)
	if err := os.WriteFile(filepath.Join(ccd, "carol"), []byte("ifconfig-push 10.8.0.9 255.255.255.0\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if ok, msg, _ := oAdmin.userCreateStatus("carol", ""); !ok {
		t.Fatal(msg)
	}
	m, _ := readManifestOf(t, ccd)
	if len(m.Files) != 1 || m.Files[0] != "carol" || len(m.Entries) != 1 || m.Entries[0].Name != "carol" {
		t.Errorf("manifest = %+v, want carol as a file and an entry", m)
	}
}

// Nothing changed: nothing is written, the serial in force is returned. A steady master writes nothing here.
func TestManifestKeeperWritesNothingWhenNothingChanged(t *testing.T) {
	oAdmin, _, ccd := manifestMaster(t)
	k := useKeeper(t, time.Hour, time.Hour)
	if ok, msg, _ := oAdmin.userCreateStatus("alice", ""); !ok {
		t.Fatal(msg)
	}
	m1, data1 := readManifestOf(t, ccd)
	st1, err := os.Stat(filepath.Join(ccd, aclManifestName))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	for i := 0; i < 3; i++ {
		serial, err := k.Publish("test")
		if err != nil || serial != m1.Serial {
			t.Fatalf("publish %d = %d, %v; want serial %d and no error", i, serial, err, m1.Serial)
		}
	}
	m2, data2 := readManifestOf(t, ccd)
	st2, _ := os.Stat(filepath.Join(ccd, aclManifestName))
	if m2.Serial != m1.Serial || !bytes.Equal(data1, data2) || !os.SameFile(st1, st2) || !st1.ModTime().Equal(st2.ModTime()) {
		t.Errorf("the manifest was rewritten with nothing changed: serial %d -> %d", m1.Serial, m2.Serial)
	}
	if k.Pending() {
		t.Error("pending after successful publishes")
	}
}

// The policy-drop guard holds on the paths this change added: after a creation, and in the retry. A block that went from
// non-empty to empty without a request is refused, the old manifest stays, the creation succeeds and says so, the
// retry keeps refusing and keeps saying so, and it publishes once the cause is gone.
func TestPolicyDropGuardStillRefusesOnCreateAndOnRetry(t *testing.T) {
	oAdmin, _, ccd := manifestMaster(t)
	logs := collectLogs(t)
	k := useKeeper(t, 10*time.Millisecond, 20*time.Millisecond)
	if ok, msg, _ := oAdmin.userCreateStatus("alice", ""); !ok {
		t.Fatal(msg)
	}
	alice := filepath.Join(ccd, "alice")
	block := "ifconfig-push 10.8.0.5 255.255.255.0\n"
	if err := os.WriteFile(alice, []byte(block), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Publish("test"); err != nil {
		t.Fatal(err)
	}
	before, dataBefore := readManifestOf(t, ccd)
	if len(before.Entries) != 1 {
		t.Fatalf("setup: manifest = %+v", before)
	}

	// out of band, no request: alice's block is emptied
	if err := os.WriteFile(alice, nil, 0644); err != nil {
		t.Fatal(err)
	}
	ok, msg, _ := oAdmin.userCreateStatus("bob", "")
	if !ok {
		t.Fatalf("the creation of bob failed because the manifest was refused: %s", msg)
	}
	if !strings.Contains(msg, "policy manifest could not be published") {
		t.Errorf("the answer does not say that the manifest was not published: %q", msg)
	}
	assertCreateAnswerIsTrue(t, msg)
	if !k.Pending() {
		t.Error("a refused publish is not pending")
	}
	if _, data := readManifestOf(t, ccd); !bytes.Equal(data, dataBefore) {
		t.Fatalf("the refused publish changed the manifest:\n%s", data)
	}

	// the retry meets the same guard, and says so instead of retrying in silence
	waitUntilManifest(t, "a retry to be refused and logged", 5*time.Second, func() bool {
		return logs.has("policy manifest still not published after 3 retries") && logs.has("nothing new is published")
	})
	// F-G (QA, report of t_b737323f): the line must be true with and without an older manifest on disk. It says that
	// nothing new is published and that the policy this master serves has not changed. It must not say what a slave
	// receives: not that it imports the last manifest, not that no slave can sync, not that a sync will not bring the
	// change (a slave without client-config-dir does not check the manifest and took the change in QA's run).
	assertKeeperLineIsTrue(t, logs)
	if !logs.has("would go from non-empty to empty and no request asked for it") {
		t.Errorf("the refusal is not in the log: %v", logs.dump())
	}
	if _, data := readManifestOf(t, ccd); !bytes.Equal(data, dataBefore) {
		t.Fatal("a retry published over the guard")
	}

	// the cause goes away: the same block is back and the retry publishes
	if err := os.WriteFile(alice, []byte(block), 0644); err != nil {
		t.Fatal(err)
	}
	waitUntilManifest(t, "the retry to publish", 5*time.Second, func() bool { return !k.Pending() })
	if m, _ := readManifestOf(t, ccd); len(m.Entries) != 1 || m.Entries[0].Name != "alice" {
		t.Errorf("manifest = %+v", m)
	}
}

// A manifest on disk that cannot be read at all is never written over, on the creation path either.
func TestManifestKeeperRefusesAnUnreadableManifest(t *testing.T) {
	oAdmin, _, ccd := manifestMaster(t)
	k := useKeeper(t, time.Hour, time.Hour)
	// a directory where the file should be: os.ReadFile fails with something other than "not found"
	if err := os.Mkdir(filepath.Join(ccd, aclManifestName), 0755); err != nil {
		t.Fatal(err)
	}
	ok, msg, _ := oAdmin.userCreateStatus("alice", "")
	if !ok || !strings.Contains(msg, "policy manifest could not be published") {
		t.Errorf("create = %v %q", ok, msg)
	}
	if _, err := k.Publish("test"); err == nil || !strings.Contains(err.Error(), "cannot read the manifest") {
		t.Errorf("publish over an unreadable manifest = %v", err)
	}
	if fi, err := os.Stat(filepath.Join(ccd, aclManifestName)); err != nil || !fi.IsDir() {
		t.Errorf("the unreadable manifest was replaced: %v", err)
	}
}

// A slave writes no manifest, whatever it is asked to create.
func TestSlaveWritesNoManifestOnUserCreate(t *testing.T) {
	oAdmin, _, ccd := manifestMaster(t)
	setFlag(t, serverRole, "slave")
	useKeeper(t, time.Hour, time.Hour)
	if ok, msg, _ := oAdmin.userCreateStatus("alice", ""); !ok {
		t.Fatal(msg)
	}
	if _, err := os.Stat(filepath.Join(ccd, aclManifestName)); err == nil {
		t.Error("a slave wrote a manifest")
	}
}

// With ccd off nothing is published (the existing behaviour: the manifest belongs to ccd).
func TestUserCreateWithCcdOffPublishesNothing(t *testing.T) {
	oAdmin, _, ccd := manifestMaster(t)
	setFlag(t, ccdEnabled, false)
	useKeeper(t, time.Hour, time.Hour)
	if ok, msg, _ := oAdmin.userCreateStatus("alice", ""); !ok {
		t.Fatal(msg)
	}
	if _, err := os.Stat(filepath.Join(ccd, aclManifestName)); err == nil {
		t.Error("a manifest was written with ccd off")
	}
}
