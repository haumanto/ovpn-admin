package main

// The TOTP state file of the v0.5.0 spec (D13), step 4 of the order of work.
//
// Rows of SPEC.md "Bootstrap, recovery, storage, transport, session, gates" and what this file does with them:
//
//	T-S1  state directory not writable at start      DONE as far as the check goes: checkTOTPStateDir returns the
//	                                                 one sentence (TestTOTPStartCheck...). NOT DONE: "the panel
//	                                                 exits non-zero". There is no mode switch yet (step 5); it
//	                                                 calls this check and exits.
//	T-S2  damaged state file                         DONE at the store: moved aside, bootstrap, not "no second
//	                                                 factor" (TestTOTPDamagedFile...).
//	T-S3  the certs sync archive                     DONE: both archives are built by the existing code and
//	                                                 hold neither the name nor the bytes
//	                                                 (TestTOTPStateIsNotInTheSyncArchives).
//	T-R4  delete the state file, restart             DONE at the store: bootstrap, a code of the old secret is
//	                                                 refused (TestTOTPDeletedFile...). The login is step 5.
//	T-R2  recovery code, state file read-only        DONE at the store: the use is refused and the code is not
//	                                                 consumed (TestTOTPLaterUnwritable...). NOT DONE: the login
//	                                                 answer, no login endpoint yet.
//	T-B4  full enrollment                            DONE for "file mode 0600" only (TestTOTPStateWriteModes...).
//	                                                 NOT DONE: ten codes returned once, auth.totp.enroll, the
//	                                                 second use of the setup code: endpoints, steps 5 and 7.
//	T-N2c restart, replay the same code              DONE at the store, with a restored older file, which is
//	                                                 the harder case (TestTOTPStartFloorSurvives...).
//
//	NOT DONE, by ID, because each one needs an endpoint, a session, the lock or the audit trail that later
//	steps build: T-B1, T-B2, T-B3, T-B5, T-R1 (the audit line and the Telegram call; the single use and the
//	remaining count are tested here), T-R3 (re-enrollment from a session, other sessions ended), T-X*, T-C*,
//	T-G*, T-L*, T-M2, T-N1, T-N1b, T-N2, T-N2d at the endpoint (the same-instant case is tested here at the
//	store), T-N4*. T-M1 is the whole existing suite, unedited.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var tsT0 = time.Unix(1_800_000_000, 0)

// tsLater is far enough after tsT0 that the start floor (current step + 1) has passed: the code of the
// current step is then the first one that is accepted.
var tsLater = tsT0.Add(61 * time.Second)

func tsCode(secret []byte, at time.Time) string { return totpCode(secret, totpStepOf(at), totpDigits) }

func tsHashes(codes ...string) []string {
	var out []string
	for _, c := range codes {
		out = append(out, totpRecoveryHash(c))
	}
	return out
}

// tsEnrolled makes a state directory with one enrollment in it and returns the secret and the codes.
func tsEnrolled(t *testing.T, dir string) (secret []byte, codes []string) {
	t.Helper()
	secret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	codes = []string{"AAAA-1111-2222-3333", "BBBB-4444-5555-6666", "CCCC-7777-8888-9999"}
	s, _, err := openTOTPStore(dir, tsT0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.enroll(secret, tsHashes(codes...), tsT0); err != nil {
		t.Fatal(err)
	}
	return secret, codes
}

func tsOpen(t *testing.T, dir string, now time.Time) (*totpStore, totpOpenReport) {
	t.Helper()
	s, rep, err := openTOTPStore(dir, now)
	if err != nil {
		t.Fatalf("openTOTPStore: %v", err)
	}
	return s, rep
}

func tsReadState(t *testing.T, dir string) totpDisk {
	t.Helper()
	raw, err := os.ReadFile(totpStatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseTOTPState(raw)
	if err != nil {
		t.Fatalf("the file on disk does not parse: %v\n%s", err, raw)
	}
	return d
}

// ---- the write: mode 0600, directory 0700, nothing left behind ----

func TestTOTPStateWriteModesAndNoLeftovers(t *testing.T) {
	root := filepath.Join(t.TempDir(), "var", "lib", "state") // does not exist: the write creates it
	secret, _ := tsEnrolled(t, root)

	fi, err := os.Stat(totpStatePath(root))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("admin-totp.json mode %04o, want 0600", fi.Mode().Perm())
	}
	if di, err := os.Stat(root); err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("state directory %v %v, want 0700", di, err)
	}
	if filepath.Base(totpStatePath(root)) != "admin-totp.json" {
		t.Errorf("file name %q", filepath.Base(totpStatePath(root)))
	}
	ents, _ := os.ReadDir(root)
	if len(ents) != 1 || ents[0].Name() != "admin-totp.json" {
		t.Errorf("the directory holds %v, want just admin-totp.json (no temporary file left behind)", ents)
	}

	// a later write (a code accepted) keeps the mode, even over a file that someone loosened
	s, _ := tsOpen(t, root, tsT0)
	if err := os.Chmod(totpStatePath(root), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := s.check(tsCode(secret, tsLater), tsLater); !res.OK || res.PersistErr != nil {
		t.Fatalf("code refused or not stored: %+v", res)
	}
	if fi, _ := os.Stat(totpStatePath(root)); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %04o after a rewrite, want 0600", fi.Mode().Perm())
	}
	ents, _ = os.ReadDir(root)
	if len(ents) != 1 {
		t.Errorf("the directory holds %d entries after a rewrite, want 1", len(ents))
	}
}

// "beside the lock file": the same directory as auth-throttle.json, the same rule for the directory.
func TestTOTPStateSitsBesideTheLockFile(t *testing.T) {
	dir := t.TempDir()
	setFlag(t, stateDir, dir)
	g := newAuthGuard(authConfig{maxFailures: 5, window: time.Minute}, authStateDirFromFlags())
	if filepath.Dir(g.path) != filepath.Dir(totpStatePath(authStateDirFromFlags())) {
		t.Errorf("lock %s and TOTP state %s are not in one directory", g.path, totpStatePath(authStateDirFromFlags()))
	}
	setFlag(t, stateDir, "")
	if got := authStateDirFromFlags(); got != authThrottleDefaultDir {
		t.Errorf("default state directory %q, want %q", got, authThrottleDefaultDir)
	}
}

// ---- the content: what is stored, and that it reads back exactly ----

// Spec D13: "The secret is stored in the clear. It has to be: the server must compute the code."
func TestTOTPStateRoundTripAndTheSecretIsInTheClear(t *testing.T) {
	dir := t.TempDir()
	secret, codes := tsEnrolled(t, dir)

	raw, _ := os.ReadFile(totpStatePath(dir))
	if !strings.Contains(string(raw), totpSecretBase32(secret)) {
		t.Errorf("the secret is not in the file in the clear:\n%s", raw)
	}
	if !strings.Contains(string(raw), "IN THE CLEAR ON PURPOSE") || !strings.Contains(string(raw), "decoration") {
		t.Errorf("the file does not carry its own warning against encrypting the secret:\n%s", raw)
	}
	for _, c := range codes {
		if strings.Contains(string(raw), c) {
			t.Errorf("a recovery code is stored in the clear: %s", c)
		}
	}
	for _, h := range tsHashes(codes...) {
		if !strings.Contains(string(raw), h) {
			t.Errorf("recovery hash %s is not in the file", h)
		}
	}

	// use the second recovery code and accept a code: used marks and highest step go to disk
	s, _ := tsOpen(t, dir, tsT0)
	ok, left, err := s.consumeRecovery(totpRecoveryHash(codes[1]))
	if !ok || err != nil || left != 2 {
		t.Fatalf("consumeRecovery = %v, %d, %v; want true, 2, nil", ok, left, err)
	}
	res := s.check(tsCode(secret, tsLater), tsLater)
	if !res.OK {
		t.Fatalf("code refused: %+v", res)
	}

	d := tsReadState(t, dir)
	if !bytes.Equal(d.secret, secret) {
		t.Errorf("secret did not round-trip")
	}
	want := tsHashes(codes...)
	if strings.Join(d.hashes, ",") != strings.Join(want, ",") {
		t.Errorf("hashes %v, want %v", d.hashes, want)
	}
	if len(d.used) != 1 || d.used[0] != want[1] {
		t.Errorf("used marks %v, want only %s", d.used, want[1])
	}
	if d.step != totpStepOf(tsLater) {
		t.Errorf("highest step %d, want %d", d.step, totpStepOf(tsLater))
	}

	// and a new process reads the same thing back
	s2, rep := tsOpen(t, dir, tsLater)
	if rep.Outcome != totpStateLoaded || rep.Notice != "" || !s2.Enrolled() {
		t.Fatalf("reopen: %+v enrolled=%v", rep, s2.Enrolled())
	}
	if s2.recoveryRemaining() != 2 {
		t.Errorf("remaining after reopen %d, want 2", s2.recoveryRemaining())
	}
	if ok, _, _ := s2.consumeRecovery(totpRecoveryHash(codes[1])); ok {
		t.Errorf("a used recovery code was accepted again after a restart")
	}
	if ok, left, err := s2.consumeRecovery(totpRecoveryHash(codes[0])); !ok || left != 1 || err != nil {
		t.Errorf("an unused recovery code: %v %d %v", ok, left, err)
	}
	if ok, _, _ := s2.consumeRecovery(totpRecoveryHash("not a code")); ok {
		t.Errorf("an unknown recovery code was accepted")
	}
	if ok, _, _ := s2.consumeRecovery(""); ok {
		t.Errorf("an empty recovery code was accepted")
	}
	// the code that was accepted is replayed after a restart; the one after the start floor is not
	if res := s2.check(tsCode(secret, tsLater), tsLater); res.OK || res.Reason != totpReasonReplayed {
		t.Errorf("the same code after a restart: %+v", res)
	}
	next := tsLater.Add(60 * time.Second)
	if res := s2.check(tsCode(secret, next), next); !res.OK {
		t.Errorf("the next code after a restart: %+v", res)
	}
}

func TestTOTPStateRejectsWhatItWouldNotWrite(t *testing.T) {
	dir := t.TempDir()
	s, _ := tsOpen(t, dir, tsT0)
	good := make([]byte, totpSecretBytes)
	if err := s.enroll(good[:19], nil, tsT0); err == nil {
		t.Error("a 19 byte secret was enrolled")
	}
	if err := s.enroll(good, []string{"nothex"}, tsT0); err == nil {
		t.Error("a bad hash was enrolled")
	}
	h := totpRecoveryHash("x")
	if err := s.enroll(good, []string{h, h}, tsT0); err == nil {
		t.Error("a duplicate hash was enrolled")
	}
	if _, err := os.Stat(totpStatePath(dir)); !os.IsNotExist(err) || s.Enrolled() {
		t.Errorf("a refused enrollment left a file or a state: %v enrolled=%v", err, s.Enrolled())
	}
}

// a file that someone loosened is used, and the log is told
func TestTOTPStateLooseModeIsReported(t *testing.T) {
	dir := t.TempDir()
	tsEnrolled(t, dir)
	if err := os.Chmod(totpStatePath(dir), 0o644); err != nil {
		t.Fatal(err)
	}
	s, rep := tsOpen(t, dir, tsT0)
	if rep.Outcome != totpStateLoaded || !s.Enrolled() || !strings.Contains(rep.Notice, "0644") {
		t.Errorf("report %+v enrolled=%v", rep, s.Enrolled())
	}
}

// ---- T-S3: the slave sync does not carry it ----

func tsTarContents(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = string(body)
	}
}

// T-S3. The state directory sits beside pki/ inside the easy-rsa path, which is the worst case for an
// archive that is built "from the easy-rsa path": only pki/ is archived. The CCD directory is archived
// whole. Both archives are built by the code the sync handlers call.
func TestTOTPStateIsNotInTheSyncArchives(t *testing.T) {
	_, pki := setupFakeEasyrsa(t)
	writePki(t, pki)
	ccd := t.TempDir()
	setFlag(t, ccdDir, ccd)
	if err := os.WriteFile(filepath.Join(ccd, "alice"), []byte("ifconfig-push 10.8.0.2 255.255.255.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	state := filepath.Join(filepath.Dir(pki), "state")
	if !strings.HasPrefix(state, *easyrsaDirPath+string(filepath.Separator)) || filepath.Dir(state) != filepath.Dir(pki) {
		t.Fatalf("the test layout is wrong: state %s, pki %s, easyrsa %s", state, pki, *easyrsaDirPath)
	}
	secret, _ := tsEnrolled(t, state)
	raw, err := os.ReadFile(totpStatePath(state))
	if err != nil || len(raw) == 0 {
		t.Fatalf("no state file to look for: %v", err)
	}
	// the lock file next to it is not archived either (the same reason)
	if err := os.WriteFile(filepath.Join(state, authThrottleFileName), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	certs, err := archiveCerts()
	if err != nil {
		t.Fatal(err)
	}
	defer removeArchive(certs)
	ccdArchive, err := archiveCcd()
	if err != nil {
		t.Fatal(err)
	}
	defer removeArchive(ccdArchive)

	for label, path := range map[string]string{"certs": certs, "ccd": ccdArchive} {
		members := tsTarContents(t, path)
		if len(members) == 0 {
			t.Fatalf("%s archive is empty, the proof would be empty", label)
		}
		for name, body := range members {
			if strings.Contains(name, "admin-totp") || strings.Contains(name, "auth-throttle") || strings.HasPrefix(name, "state") {
				t.Errorf("%s archive member %q is state", label, name)
			}
			if strings.Contains(body, totpSecretBase32(secret)) || strings.Contains(body, "IN THE CLEAR ON PURPOSE") ||
				bytes.Contains([]byte(body), raw) {
				t.Errorf("%s archive member %q holds the TOTP state bytes", label, name)
			}
		}
	}
	if m := tsTarContents(t, certs); m["issued/alice.crt"] == "" {
		t.Errorf("the certs archive was not built from the fixture: %d members", len(m))
	}
	if m := tsTarContents(t, ccdArchive); m["alice"] == "" {
		t.Errorf("the ccd archive was not built from the fixture: %d members", len(m))
	}

	// and the default state directory is outside both default trees, so the check passes there
	if tree := totpStateInSyncTree(authThrottleDefaultDir); tree != "" {
		t.Errorf("the default state directory is inside %s", tree)
	}
}

// What the archives would do with the file if it were inside their trees, and the refusal that prevents it.
func TestTOTPStateInsideASyncTreeIsRefused(t *testing.T) {
	_, pki := setupFakeEasyrsa(t)
	writePki(t, pki)
	ccd := t.TempDir()
	setFlag(t, ccdDir, ccd)

	for label, dir := range map[string]string{
		"pki":      filepath.Join(pki, "state"),
		"pki root": pki,
		"ccd":      filepath.Join(ccd, "state"),
		"ccd root": ccd,
	} {
		err := checkTOTPStateDir(dir)
		if err == nil || !strings.Contains(err.Error(), "must stay out of the sync") || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: check = %v, want the refusal sentence", label, err)
		}
	}
	// a symlink into the tree does not get around it
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(pki, link); err != nil {
		t.Fatal(err)
	}
	if err := checkTOTPStateDir(link); err == nil {
		t.Error("a symlink into pki/ passed the check")
	}
	// it is a real risk, not a theoretical one: the archive does carry a file placed in pki/
	inPki := filepath.Join(pki, "state")
	tsEnrolled(t, inPki)
	certs, err := archiveCerts()
	if err != nil {
		t.Fatal(err)
	}
	defer removeArchive(certs)
	if _, found := tsTarContents(t, certs)["state/admin-totp.json"]; !found {
		t.Errorf("expected the archive to carry a file inside pki/, which is what the refusal exists for")
	}
	// next to the trees is fine
	if err := checkTOTPStateDir(filepath.Join(filepath.Dir(pki), "state")); err != nil {
		t.Errorf("a directory beside pki/ was refused: %v", err)
	}
}

// ---- T-S2: damaged is not absent ----

func TestTOTPDamagedFileIsMovedAsideAndIsNotAFirstRun(t *testing.T) {
	validDir := t.TempDir()
	tsEnrolled(t, validDir)
	valid, _ := os.ReadFile(totpStatePath(validDir))

	mutate := func(from, to string) []byte {
		if !strings.Contains(string(valid), from) {
			t.Fatalf("fixture has no %q", from)
		}
		return []byte(strings.Replace(string(valid), from, to, 1))
	}
	h := totpRecoveryHash("a")
	cases := map[string][]byte{
		"garbage":            []byte("not json at all"),
		"empty":              {},
		"truncated":          valid[:len(valid)/2],
		"wrong version":      mutate(`"version": 1`, `"version": 2`),
		"no version":         mutate(`"version": 1`, `"versio": 1`),
		"secret too short":   []byte(`{"version":1,"secret":"` + totpSecretBase32(make([]byte, 19)) + `","recovery":[],"highest_step":1}`),
		"secret not base32":  mutate(`"secret": "`, `"secret": "!!`),
		"empty secret":       []byte(`{"version":1,"secret":"","recovery":[],"highest_step":5}`),
		"bad hash":           mutate(`"hash": "`, `"hash": "zz`),
		"negative step":      mutate(`"highest_step": `, `"highest_step": -`),
		"trailing data":      append(append([]byte{}, valid...), []byte(`{"version":1}`)...),
		"trailing garbage":   append(append([]byte{}, valid...), []byte("x")...),
		"json array":         []byte(`[]`),
		"json null":          []byte(`null`),
		"too large":          append([]byte(strings.Repeat(" ", totpStateMaxBytes+10)), valid...),
		"duplicate hash":     []byte(`{"version":1,"secret":"` + totpSecretBase32(make([]byte, 20)) + `","recovery":[{"hash":"` + h + `","used":false},{"hash":"` + h + `","used":true}],"highest_step":1}`),
		"secret of 24 bytes": []byte(`{"version":1,"secret":"` + totpSecretBase32(make([]byte, 24)) + `","recovery":[],"highest_step":1}`),
	}

	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(totpStatePath(dir), content, 0o600); err != nil {
				t.Fatal(err)
			}
			s, rep, err := openTOTPStore(dir, tsT0)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if rep.Outcome != totpStateDamaged || rep.AsidePath == "" || !strings.Contains(rep.Notice, "moved aside") {
				t.Fatalf("report %+v, want damaged and moved aside", rep)
			}
			if _, err := os.Stat(totpStatePath(dir)); !os.IsNotExist(err) {
				t.Errorf("the damaged file is still in place: %v", err)
			}
			got, err := os.ReadFile(rep.AsidePath)
			if err != nil || !bytes.Equal(got, content) {
				t.Errorf("the evidence is not intact at %s: %v", rep.AsidePath, err)
			}
			if filepath.Dir(rep.AsidePath) != dir {
				t.Errorf("moved aside out of the state directory: %s", rep.AsidePath)
			}
			tsAssertBootstrap(t, s)
		})
	}

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "elsewhere.json")
		if err := os.WriteFile(target, valid, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, totpStatePath(dir)); err != nil {
			t.Fatal(err)
		}
		s, rep := tsOpen(t, dir, tsT0)
		if rep.Outcome != totpStateDamaged {
			t.Fatalf("a symlink at the state path: %+v", rep)
		}
		if fi, err := os.Lstat(rep.AsidePath); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link itself should be moved aside: %v %v", fi, err)
		}
		if _, err := os.Stat(target); err != nil {
			t.Errorf("the target was touched: %v", err)
		}
		tsAssertBootstrap(t, s)
	})

	// the difference the spec asks for
	t.Run("absent is a first run, damaged is not", func(t *testing.T) {
		absent := t.TempDir()
		s1, r1 := tsOpen(t, absent, tsT0)
		damaged := t.TempDir()
		if err := os.WriteFile(totpStatePath(damaged), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		s2, r2 := tsOpen(t, damaged, tsT0)

		if r1.Outcome != totpStateFirstRun || r1.AsidePath != "" || r1.Notice != "" {
			t.Errorf("absent: %+v", r1)
		}
		if r2.Outcome != totpStateDamaged || r2.AsidePath == "" || r2.Notice == "" {
			t.Errorf("damaged: %+v", r2)
		}
		if r1.Outcome == r2.Outcome || r1.Outcome.String() == r2.Outcome.String() {
			t.Errorf("the two outcomes cannot be told apart")
		}
		if ents, _ := os.ReadDir(absent); len(ents) != 0 {
			t.Errorf("a first run wrote something: %v", ents)
		}
		// both are bootstrap, and neither is "no second factor needed"
		tsAssertBootstrap(t, s1)
		tsAssertBootstrap(t, s2)
		// after the move the next start sees an absent file, and a new enrollment does not touch the evidence
		_, r3 := tsOpen(t, damaged, tsT0)
		if r3.Outcome != totpStateFirstRun {
			t.Errorf("start after the move: %+v", r3)
		}
		if err := s2.enroll(make([]byte, totpSecretBytes), nil, tsT0); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(r2.AsidePath); err != nil || string(b) != "{" {
			t.Errorf("the evidence changed: %q %v", b, err)
		}
	})
}

// a store that is not enrolled accepts nothing: not the code of an empty key, not the code of an all-zero
// key, not a recovery code
func tsAssertBootstrap(t *testing.T, s *totpStore) {
	t.Helper()
	if s.Enrolled() {
		t.Fatalf("a second factor is set after a missing or damaged file")
	}
	for _, key := range [][]byte{nil, {}, make([]byte, totpSecretBytes), []byte("12345678901234567890")} {
		for _, at := range []time.Time{tsT0, tsLater, tsLater.Add(time.Hour)} {
			if res := s.check(tsCode(key, at), at); res.OK {
				t.Errorf("a store without a secret accepted the code of key %q at %v", key, at)
			}
		}
	}
	if ok, _, err := s.consumeRecovery(totpRecoveryHash("anything")); ok || err != nil {
		t.Errorf("a store without a secret used a recovery code: %v %v", ok, err)
	}
	if s.recoveryRemaining() != 0 {
		t.Errorf("recovery codes without a secret")
	}
}

// the panel cannot say what state it is in, so it does not start
func TestTOTPDamagedFileThatCannotBeMovedAsideStopsTheStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(totpStatePath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	// the name it would be moved to is taken by a directory that is not empty
	blocker := totpStatePath(dir) + ".corrupt-" + "1800000000"
	if err := os.MkdirAll(filepath.Join(blocker, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	s, _, err := openTOTPStore(dir, tsT0)
	if err == nil || s != nil || !strings.Contains(err.Error(), "does not start") {
		t.Fatalf("open = %v, %v; want no store and an error", s, err)
	}
}

// T-R4: delete the file, restart
func TestTOTPDeletedFileGivesBootstrapAndTheOldSecretIsRefused(t *testing.T) {
	dir := t.TempDir()
	secret, codes := tsEnrolled(t, dir)
	s, _ := tsOpen(t, dir, tsLater)
	if !s.Enrolled() {
		t.Fatal("not enrolled")
	}
	if err := os.Remove(totpStatePath(dir)); err != nil {
		t.Fatal(err)
	}
	s2, rep := tsOpen(t, dir, tsLater.Add(time.Minute))
	if rep.Outcome != totpStateFirstRun {
		t.Fatalf("report %+v", rep)
	}
	at := tsLater.Add(time.Minute)
	if res := s2.check(tsCode(secret, at), at); res.OK {
		t.Errorf("a code of the old secret was accepted after the file was deleted")
	}
	if ok, _, _ := s2.consumeRecovery(totpRecoveryHash(codes[0])); ok {
		t.Errorf("an old recovery code was accepted after the file was deleted")
	}
	tsAssertBootstrap(t, s2)
}

// ---- D7 with the file: the start floor, a rolled-back file, and one winner among many ----

// T-N2c, with the harder case: the file is restored from an older backup, so the stored value is lower
// than what was accepted. The start floor still keeps the code out.
func TestTOTPStartFloorSurvivesARestoredBackup(t *testing.T) {
	dir := t.TempDir()
	secret, _ := tsEnrolled(t, dir)
	backup, err := os.ReadFile(totpStatePath(dir)) // highest step = the floor of the enrollment
	if err != nil {
		t.Fatal(err)
	}

	s, _ := tsOpen(t, dir, tsT0)
	code := tsCode(secret, tsLater)
	if res := s.check(code, tsLater); !res.OK {
		t.Fatalf("first use: %+v", res)
	}
	if res := s.check(code, tsLater); res.OK || res.Reason != totpReasonReplayed {
		t.Fatalf("second use in one process: %+v", res)
	}

	// restart, state file as it is: replay refused
	soon := tsLater.Add(5 * time.Second)
	s2, _ := tsOpen(t, dir, soon)
	if res := s2.check(code, soon); res.OK {
		t.Errorf("replay after a restart: %+v", res)
	}
	// restart with the older file put back: still refused, the floor is the current step plus one
	if err := os.WriteFile(totpStatePath(dir), backup, 0o600); err != nil {
		t.Fatal(err)
	}
	if d := tsReadState(t, dir); d.step >= totpStepOf(tsLater) {
		t.Fatalf("the backup is not older (%d)", d.step)
	}
	s3, _ := tsOpen(t, dir, soon)
	if res := s3.check(code, soon); res.OK {
		t.Errorf("replay after the file was rolled back: %+v", res)
	}
	if got, want := s3.replayValue(), totpStepOf(soon)+1; got != want {
		t.Errorf("replay value %d after a rolled-back file, want the floor %d", got, want)
	}
	// the cost of the floor, as the spec names it: the next code is the one that works
	next := tsLater.Add(60 * time.Second)
	if res := s3.check(tsCode(secret, next), next); !res.OK {
		t.Errorf("the code after the floor: %+v", res)
	}
}

// T-N2d at the store: two logins with one code at the same instant, and the file is written under them
func TestTOTPOneCodeOneWinnerWithTheFile(t *testing.T) {
	dir := t.TempDir()
	secret, _ := tsEnrolled(t, dir)
	s, _ := tsOpen(t, dir, tsT0)
	code := tsCode(secret, tsLater)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.check(code, tsLater).OK {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d logins won with one code, want 1", wins.Load())
	}
	if d := tsReadState(t, dir); d.step != totpStepOf(tsLater) {
		t.Errorf("stored step %d", d.step)
	}
}

// ---- D13: not writable at start ----

func TestTOTPStartCheckReturnsOneSentenceForAnUnwritableDirectory(t *testing.T) {
	_, pki := setupFakeEasyrsa(t) // the trees are somewhere else, so only writability is in question
	_ = pki
	setFlag(t, ccdDir, t.TempDir())

	// a directory that cannot be created or written, whoever runs the test (root included): its parent is a file
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(blocker, "state")
	err := checkTOTPStateDir(dir)
	if err == nil {
		t.Fatal("an unwritable state directory passed the start check")
	}
	msg := err.Error()
	if strings.Contains(msg, "\n") || strings.Count(msg, ". ") != 0 {
		t.Errorf("not one sentence: %q", msg)
	}
	for _, want := range []string{"the panel cannot start in session-totp mode", dir, "not writable", "enrollment, recovery codes and the replay value all need to write"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}

	// the same through a directory that exists but cannot take a file (a regular file where the directory is)
	if err := checkTOTPStateDir(blocker); err == nil || !strings.Contains(err.Error(), "cannot start in session-totp mode") {
		t.Errorf("a file as the state directory: %v", err)
	}

	// writable: nil, the directory is created 0700, and nothing is left behind (no state file, no probe)
	ok := filepath.Join(t.TempDir(), "a", "state")
	if err := checkTOTPStateDir(ok); err != nil {
		t.Fatalf("a writable directory was refused: %v", err)
	}
	if di, err := os.Stat(ok); err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("created directory %v %v, want 0700", di, err)
	}
	if ents, _ := os.ReadDir(ok); len(ents) != 0 {
		t.Errorf("the check left %v behind", ents)
	}
}

// ---- D13: becomes unwritable later ----

// breakDir makes the state directory unwritable for everyone including root: it is moved away and a regular
// file takes its place. The returned function puts it back.
func breakDir(t *testing.T, dir string) (restore func()) {
	t.Helper()
	moved := dir + ".moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(moved, dir); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTOTPLaterUnwritableKeepsCodeLoginsAndRefusesRecoveryAndReenrollment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	secret, codes := tsEnrolled(t, dir)
	s, _ := tsOpen(t, dir, tsT0)
	before, _ := os.ReadFile(totpStatePath(dir))

	restore := breakDir(t, dir)

	// a login with a code keeps working, and the replay rule still holds in memory
	res := s.check(tsCode(secret, tsLater), tsLater)
	if !res.OK {
		t.Fatalf("a login with a code stopped working when the directory became unwritable: %+v", res)
	}
	var we *totpStateWriteError
	if !errors.As(res.PersistErr, &we) {
		t.Errorf("the failed write is not reported to the caller: %v", res.PersistErr)
	}
	if res := s.check(tsCode(secret, tsLater), tsLater); res.OK || res.Reason != totpReasonReplayed {
		t.Errorf("replay while the file is unwritable: %+v", res)
	}
	next := tsLater.Add(30 * time.Second)
	if res := s.check(tsCode(secret, next), next); !res.OK {
		t.Errorf("the next code while unwritable: %+v", res)
	}

	// a recovery code is refused with the clear message, and not consumed
	ok, left, err := s.consumeRecovery(totpRecoveryHash(codes[0]))
	if ok || err == nil {
		t.Fatalf("a recovery code was accepted while the file cannot be written: %v %v", ok, err)
	}
	if !errors.As(err, &we) {
		t.Errorf("error %T, want *totpStateWriteError", err)
	}
	for _, want := range []string{"admin-totp.json", "cannot be written", "recovery codes and re-enrollment are refused"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message %q lacks %q", err, want)
		}
	}
	if left != 3 || s.recoveryRemaining() != 3 {
		t.Errorf("the refused code was consumed: remaining %d / %d, want 3", left, s.recoveryRemaining())
	}

	// re-enrollment is refused, and nothing changed: the old secret still works, the new one does not
	fresh, _ := newTOTPSecret()
	if err := s.enroll(fresh, tsHashes("new-1"), tsLater); err == nil || !errors.As(err, &we) {
		t.Fatalf("re-enrollment while unwritable: %v", err)
	}
	at := tsLater.Add(60 * time.Second)
	if res := s.check(tsCode(fresh, at), at); res.OK {
		t.Errorf("the secret of a refused enrollment works")
	}
	if res := s.check(tsCode(secret, at), at); !res.OK {
		t.Errorf("the old secret stopped working after a refused enrollment: %+v", res)
	}
	if ok, _, _ := s.consumeRecovery(totpRecoveryHash("new-1")); ok {
		t.Errorf("a recovery code of a refused enrollment works")
	}

	// the directory comes back: the same recovery code now works, once; the file never changed meanwhile
	restore()
	if b, _ := os.ReadFile(totpStatePath(dir)); !bytes.Equal(b, before) {
		t.Errorf("the file changed while the directory was unwritable")
	}
	ok, left, err = s.consumeRecovery(totpRecoveryHash(codes[0]))
	if !ok || err != nil || left != 2 {
		t.Errorf("after the directory came back: %v %d %v", ok, left, err)
	}
	if ok, _, _ := s.consumeRecovery(totpRecoveryHash(codes[0])); ok {
		t.Errorf("a recovery code worked twice")
	}
	// the write that follows carries the replay value that was only in memory
	if d := tsReadState(t, dir); d.step != totpStepOf(at) || len(d.used) != 1 {
		t.Errorf("stored after recovery: step %d used %d, want %d and 1", d.step, len(d.used), totpStepOf(at))
	}
	if err := s.enroll(fresh, tsHashes("new-1"), at); err != nil {
		t.Errorf("re-enrollment after the directory came back: %v", err)
	}
}

// a write that belongs to a replaced enrollment must not put the old secret back
func TestTOTPReplacedEnrollmentCannotWriteTheFile(t *testing.T) {
	dir := t.TempDir()
	secret, codes := tsEnrolled(t, dir)
	s, _ := tsOpen(t, dir, tsT0)
	old := s.cur.Load()

	fresh, _ := newTOTPSecret()
	if err := s.enroll(fresh, tsHashes("n1", "n2"), tsLater); err != nil {
		t.Fatal(err)
	}
	if err := old.replay.persist(totpReplaySnapshot{Step: totpStepOf(tsLater) + 100, Used: []string{totpRecoveryHash(codes[0])}}); err == nil {
		t.Error("an old enrollment wrote the file")
	}
	d := tsReadState(t, dir)
	if !bytes.Equal(d.secret, fresh) || len(d.used) != 0 || len(d.hashes) != 2 {
		t.Errorf("the file was changed by the old enrollment: %+v", d)
	}
	// the old codes are dead, the new ones live; the confirmation code of the moment cannot be used again
	at := tsLater.Add(60 * time.Second)
	if res := s.check(tsCode(secret, at), at); res.OK {
		t.Errorf("old secret accepted after re-enrollment")
	}
	if ok, _, _ := s.consumeRecovery(totpRecoveryHash(codes[1])); ok {
		t.Errorf("old recovery code accepted after re-enrollment")
	}
	if res := s.check(tsCode(fresh, tsLater), tsLater); res.OK {
		t.Errorf("the code of the enrollment moment was accepted again")
	}
	if res := s.check(tsCode(fresh, at), at); !res.OK {
		t.Errorf("the new secret does not work: %+v", res)
	}
	if ok, left, err := s.consumeRecovery(totpRecoveryHash("n1")); !ok || left != 1 || err != nil {
		t.Errorf("new recovery code: %v %d %v", ok, left, err)
	}
}
