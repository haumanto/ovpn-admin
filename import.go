package main

// The slave's import of the master's snapshot (SPEC.md 3.7, "Slave"; F5 of QA-GATE-V020-R2).
//
// What it did before: download the certificate archive and lay it over the live pki directory, download the ccd archive and
// lay it over the live ccd directory, log an extraction error and go on, and record a success when the two downloads
// worked. A master without a policy manifest changed the live files and was recorded as a success; a user the master had
// removed kept its file for ever.
//
// What it does now, when the ccd directory is in use (`--ccd`):
//
//  1. Both archives are downloaded and checked before anything live is touched. The ccd archive is unpacked into `+stage/`
//     inside the ccd directory (a name that starts with `+` is never a user, so the hook and the manifest never read it).
//  2. The staged set must be authorised by the master's policy manifest: the manifest is there, complete and with a correct
//     `end` line; every `file` line has its staged file; no staged file lacks a `file` line; every entry has the hash of
//     its file's policy block; no file with a non-empty block lacks an entry; every named user is a user the staged
//     certificate index knows. A user the policy does not authorise is NOT imported, and neither is anybody else: the stage
//     is thrown away, nothing changes, the run says which users and why, and it is not recorded as a success.
//  3. The per-user lock of the change protocol (aclTryLockUser) is taken for every user whose file will be written or
//     removed, and ccdMutex for the whole swap, so an import cannot race a panel save or a retirement.
//  4. Swap: every live file that will change or go is moved to `+undo/`, every staged file is moved in, the master's
//     manifest (its `hold` lines dropped: holds are the slave's own) is written, and only then are the certificates applied.
//     The plan is journaled first (`<state dir>/import-journal/import.json`, 0700 directory, 0600 file, temporary file,
//     fsync and rename, like the change protocol). A failure part way restores every file from `+undo/` and the previous
//     manifest, and the error is returned; a crash is rolled back by importRecover at the next run.
//  5. Removals happen: every regular file of the ccd directory whose name does not start with `+` and that has no `file`
//     line is removed, a routes-only file included.
//  6. Verified: every live file is byte-identical to its staged copy, nothing else is left, the manifest on disk is the one
//     that was meant. Then the rule script is asked to rebuild (acl-sync with the serial) and its answer is checked as for
//     any save. Only then is the sync a success.
//
// When the ccd directory is NOT in use (no `--ccd`) the slave cannot check a policy: an archive that carries the master's
// manifest is refused as a whole (nothing is changed, the run is not a success) instead of being laid over the live files
// unchecked. An archive without a manifest, from a master that has no policy, takes the plain path.
//
// Not built (listed in the handoff): the `+ovpn-sync-pair` file of both archives, which needs the master to build both from
// one snapshot, and a per-user hold during the swap (the hook already refuses a file whose block is newer than the
// generation, SPEC.md 3.6 lines 4 and 5).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	importStageDir   = "+stage"
	importUndoDir    = "+undo"
	importUndoManif  = "+undo-manifest"
	importJournalDir = "import-journal"
)

// importConfirmSync is the seam of the last step; the product asks the rule script through the queue.
var importConfirmSync = importAskForRebuild

type importJournal struct {
	Created  time.Time `json:"created"`
	Added    []string  `json:"added,omitempty"`    // files that did not exist before the import
	Replaced []string  `json:"replaced,omitempty"` // files that were moved to +undo and replaced
	Removed  []string  `json:"removed,omitempty"`  // files that were moved to +undo and not replaced
	Manifest bool      `json:"manifest"`           // a previous manifest was moved to +undo-manifest
	NewManif bool      `json:"newManifest"`        // there was no manifest before: a rollback removes the one this import wrote
	Serial   uint64    `json:"serial"`
}

func importJournalPath() string {
	base := banStateBase()
	if base == "" {
		return ""
	}
	return filepath.Join(base, importJournalDir, "import.json")
}

func importJournalSave(j *importJournal) error {
	p := importJournalPath()
	if p == "" {
		return nil // no state directory: the undo directory alone carries the rollback of this run
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return atomicWriteTemp(p, data, 0o600)
}

func importJournalRemove() {
	if p := importJournalPath(); p != "" {
		_ = os.Remove(p)
		if d, err := os.Open(filepath.Dir(p)); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// archives

// readArchiveFile returns one regular file of a gzip tar archive.
func readArchiveFile(archive, name string) ([]byte, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("the archive is not readable: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fs.ErrNotExist
		}
		if err != nil {
			return nil, fmt.Errorf("the archive is not readable: %w", err)
		}
		if h.Typeflag == tar.TypeReg && path.Clean(h.Name) == name {
			return io.ReadAll(tr)
		}
	}
}

// verifyArchive reads the whole archive and writes nothing: a damaged archive is found before anything live is changed.
func verifyArchive(archive string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("the archive is not readable: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("the archive is not readable: %w", err)
		}
		if !filepath.IsLocal(h.Name) {
			return fmt.Errorf("the archive has an illegal file path %q", h.Name)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return fmt.Errorf("the archive is not readable: %w", err)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// stage and check

type stagedCcd struct {
	files    map[string][]byte // regular files that are not `+` files, by name
	manifest []byte            // the master's +ovpn-acl-manifest, nil when the archive has none
}

// readStage reads the staged directory. Only regular files are accepted; anything else is a reason to throw the stage away.
func readStage(stage string) (*stagedCcd, error) {
	items, err := os.ReadDir(stage)
	if err != nil {
		return nil, err
	}
	st := &stagedCcd{files: map[string][]byte{}}
	for _, it := range items {
		name := it.Name()
		if !it.Type().IsRegular() {
			return nil, fmt.Errorf("the staged entry %q is not a regular file", name)
		}
		data, err := os.ReadFile(filepath.Join(stage, name))
		if err != nil {
			return nil, err
		}
		switch {
		case name == aclManifestName:
			st.manifest = data
		case strings.HasPrefix(name, "+"):
			// another `+` file of the master (an answer to nobody on a slave): never imported
		default:
			st.files[name] = data
		}
	}
	return st, nil
}

// checkStagedPolicy is rule 2 of the header. It returns the manifest to publish and, when the stage is not authorised, the
// users that are not imported and why. The names are sorted; an empty problem list means the whole set is authorised.
func checkStagedPolicy(st *stagedCcd, known map[string]bool) (policyManifest, []string) {
	var m policyManifest
	if st.manifest == nil {
		return m, []string{"the master's archive carries no policy manifest: no user is authorised, nobody is imported"}
	}
	m, err := parseManifest(st.manifest)
	if err != nil {
		return m, []string{"the master's policy manifest is not valid (" + err.Error() + "): no user is authorised, nobody is imported"}
	}
	var problems []string
	listed := map[string]bool{}
	for _, name := range m.Files {
		listed[name] = true
	}
	entries := map[string]string{}
	for _, e := range m.Entries {
		entries[e.Name] = e.Hash
	}
	names := map[string]bool{}
	for n := range st.files {
		names[n] = true
	}
	for n := range listed {
		names[n] = true
	}
	var all []string
	for n := range names {
		all = append(all, n)
	}
	sort.Strings(all)
	for _, name := range all {
		data, have := st.files[name]
		switch {
		case !usernameIsPathSafe(name):
			problems = append(problems, fmt.Sprintf("%s: not a name that is safe to use as a file name", name))
		case have && !listed[name]:
			problems = append(problems, fmt.Sprintf("%s: the policy does not authorise this user (no file line)", name))
		case !have:
			problems = append(problems, fmt.Sprintf("%s: the policy names the file and the archive does not carry it", name))
		case !known[name]:
			problems = append(problems, fmt.Sprintf("%s: not a user of the certificate index of the same snapshot", name))
		default:
			block := policyBlockLines(string(data))
			want, hasEntry := entries[name]
			switch {
			case len(block) > 0 && !hasEntry:
				problems = append(problems, fmt.Sprintf("%s: the file has a policy block and the policy has no entry", name))
			case len(block) > 0 && want != policyBlockHash(block):
				problems = append(problems, fmt.Sprintf("%s: the policy block of the file is not the one the policy describes", name))
			case len(block) == 0 && hasEntry:
				problems = append(problems, fmt.Sprintf("%s: the policy has an entry and the file has no policy block", name))
			}
		}
	}
	return m, problems
}

// indexUsersOfArchive: the current users of the certificate archive's index.txt, the same rule as policyUsers.
func indexUsersOfArchive(certsArchive string) (map[string]bool, error) {
	data, err := readArchiveFile(certsArchive, "index.txt")
	if err != nil {
		return nil, fmt.Errorf("the certificate archive has no readable index.txt: %w", err)
	}
	known := map[string]bool{}
	for _, u := range policyUsersFromIndexText(string(data)) {
		known[u] = true
	}
	return known, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the swap

type importPlan struct {
	add, replace, remove []string // sorted
	staged               *stagedCcd
	manifest             policyManifest
	skipped              []string // not regular files in the ccd directory (left alone, reported)
}

func sameBytes(path string, want []byte) bool {
	got, err := os.ReadFile(path)
	return err == nil && bytes.Equal(got, want)
}

func buildImportPlan(st *stagedCcd, m policyManifest) (*importPlan, error) {
	p := &importPlan{staged: st, manifest: m}
	items, err := os.ReadDir(*ccdDir)
	if err != nil {
		return nil, fmt.Errorf("the ccd directory cannot be read: %w", err)
	}
	live := map[string]bool{}
	for _, it := range items {
		name := it.Name()
		if strings.HasPrefix(name, "+") {
			continue
		}
		if !it.Type().IsRegular() {
			p.skipped = append(p.skipped, name)
			continue
		}
		live[name] = true
	}
	for _, name := range p.skipped {
		if _, ok := st.files[name]; ok {
			return nil, fmt.Errorf("%s is in the ccd directory and is not a regular file, so the policy's file cannot take its place", name)
		}
	}
	for name, data := range st.files {
		switch {
		case !live[name]:
			p.add = append(p.add, name)
		case !sameBytes(filepath.Join(*ccdDir, name), data):
			p.replace = append(p.replace, name)
		}
	}
	for name := range live {
		if _, ok := st.files[name]; !ok {
			p.remove = append(p.remove, name)
		}
	}
	sort.Strings(p.add)
	sort.Strings(p.replace)
	sort.Strings(p.remove)
	return p, nil
}

func (p *importPlan) touched() []string {
	var all []string
	all = append(all, p.add...)
	all = append(all, p.replace...)
	all = append(all, p.remove...)
	sort.Strings(all)
	return all
}

// importRollback puts every moved file back and removes what the swap created. It returns the problems it met.
func importRollback(j *importJournal) (problems []string) {
	undo := filepath.Join(*ccdDir, importUndoDir)
	for _, name := range j.Added {
		if err := os.Remove(filepath.Join(*ccdDir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("%s could not be removed again: %v", name, err))
		}
	}
	for _, name := range append(append([]string(nil), j.Replaced...), j.Removed...) {
		src := filepath.Join(undo, name)
		if _, err := os.Lstat(src); err != nil {
			continue // not moved yet
		}
		if err := os.Rename(src, filepath.Join(*ccdDir, name)); err != nil {
			problems = append(problems, fmt.Sprintf("%s could not be put back: %v", name, err))
		}
	}
	if j.Manifest {
		src := filepath.Join(*ccdDir, importUndoManif)
		if _, err := os.Lstat(src); err == nil {
			if err := os.Rename(src, manifestPath()); err != nil {
				problems = append(problems, fmt.Sprintf("the previous manifest could not be put back: %v", err))
			}
		}
	}
	if j.NewManif {
		if err := os.Remove(manifestPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("the manifest of the import could not be removed again: %v", err))
		}
	}
	return problems
}

// importRecover rolls back an import that a crash interrupted: its journal is open and its undo directory is there. Called
// before every import. It restores the previous files and manifest and clears the leftovers; with nothing open it does nothing.
func importRecover() {
	jp := importJournalPath()
	if jp == "" {
		return
	}
	data, err := os.ReadFile(jp)
	if err != nil {
		return
	}
	var j importJournal
	if err := json.Unmarshal(data, &j); err != nil {
		log.Errorf("import recovery: the journal is damaged, it is left for the operator: %v", err)
		return
	}
	ccdMutex.Lock()
	defer ccdMutex.Unlock()
	if problems := importRollback(&j); len(problems) > 0 {
		log.Errorf("import recovery: the previous state could not be restored completely: %s", strings.Join(problems, "; "))
		return
	}
	_ = os.RemoveAll(filepath.Join(*ccdDir, importUndoDir))
	_ = os.RemoveAll(filepath.Join(*ccdDir, importStageDir))
	importJournalRemove()
	log.Warnf("import recovery: an interrupted import was rolled back, the previous files and manifest are in place")
}

// importAskForRebuild asks the rule script to rebuild with the serial of the new manifest and reports the reason when it
// is not confirmed. With no queue there is nobody to ask: that is said, not hidden, and the files stay.
func importAskForRebuild(serial uint64) string {
	if banControlDir() == "" {
		log.Warnf("import: no state directory, so no queue to the VPN server: the rebuild of the rules is not confirmed")
		return ""
	}
	ans, reason := aclSend("acl-sync", "", "", nil, serial, true)
	if reason != "" {
		return reason
	}
	switch {
	case !ans.OK:
		return aclNotOKReason(ans)
	case !ans.Facts.HasSerial:
		return "the answer carries no serial"
	case ans.Facts.Serial < serial:
		return fmt.Sprintf("the answer is for serial %d, older than %d", ans.Facts.Serial, serial)
	case ans.Facts.Rules != "ok":
		return fmt.Sprintf("the rules are not confirmed (rules=%s)", ans.Facts.Rules)
	}
	return ""
}

// applyMasterSnapshot is the whole import. Both archives are already downloaded. A nil error is a complete, verified import.
func applyMasterSnapshot(certsArchive, ccdArchive string) error {
	if err := verifyArchive(certsArchive); err != nil {
		return fmt.Errorf("the certificate archive: %w; nothing was changed", err)
	}
	if err := verifyArchive(ccdArchive); err != nil {
		return fmt.Errorf("the ccd archive: %w; nothing was changed", err)
	}
	if !*ccdEnabled {
		// a slave without client-config-dir cannot check a policy. A master that publishes one is not served by this path: the
		// snapshot is refused, not applied unchecked (the old path took it and recorded a success)
		if _, err := readArchiveFile(ccdArchive, aclManifestName); err == nil {
			return fmt.Errorf("the master's archive carries a policy manifest and this slave cannot enforce it, because client-config-dir is not enabled (set OVPN_CCD=true or --ccd); nothing was changed")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the ccd archive: %w; nothing was changed", err)
		}
		// the ccd directory is not in use and the master has no policy: there is nothing to check, but an extraction error still counts
		if err := os.MkdirAll(*easyrsaDirPath+"/pki", 0755); err != nil {
			return fmt.Errorf("creating the pki directory: %w", err)
		}
		if err := extractCertsArchive(certsArchive, *easyrsaDirPath+"/pki"); err != nil {
			return fmt.Errorf("applying the certificate archive: %w", err)
		}
		if err := os.MkdirAll(*ccdDir, 0755); err != nil {
			return fmt.Errorf("creating the ccd directory: %w", err)
		}
		if err := extractFromArchive(ccdArchive, *ccdDir); err != nil {
			return fmt.Errorf("applying the ccd archive: %w", err)
		}
		return nil
	}

	known, err := indexUsersOfArchive(certsArchive)
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if err := os.MkdirAll(*ccdDir, 0755); err != nil {
		return fmt.Errorf("creating the ccd directory: %w", err)
	}
	serial, err := importSwap(certsArchive, ccdArchive, known)
	if err != nil {
		return err
	}
	// the rebuild is asked for outside the lock: a panel save must not wait for the answer of the VPN server
	if reason := importConfirmSync(serial); reason != "" {
		return &importUnconfirmedError{reason: reason}
	}
	return nil
}

// importUnconfirmedError is the one error of applyMasterSnapshot that leaves a whole import behind: the files and certificates
// are applied and verified (importSwap returned nil) and only the VPN server's confirmation of the rule rebuild is missing. The
// caller records that the import was applied and still does not count it as a success (F5).
type importUnconfirmedError struct{ reason string }

func (e *importUnconfirmedError) Error() string {
	return fmt.Sprintf("the files and certificates are applied and verified, the VPN server did not confirm the rebuild: %s. The next import asks again", e.reason)
}

// importSwap stages, checks, swaps and verifies under ccdMutex and the per-user locks. It returns the manifest serial that was
// applied.
func importSwap(certsArchive, ccdArchive string, known map[string]bool) (uint64, error) {
	ccdMutex.Lock()
	defer ccdMutex.Unlock()

	stage := filepath.Join(*ccdDir, importStageDir)
	undo := filepath.Join(*ccdDir, importUndoDir)
	_ = os.RemoveAll(stage)
	_ = os.RemoveAll(undo)
	defer os.RemoveAll(stage)
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return 0, fmt.Errorf("creating the stage: %w", err)
	}
	if err := extractFromArchive(ccdArchive, stage); err != nil {
		return 0, fmt.Errorf("unpacking the ccd archive into the stage: %w; nothing was changed", err)
	}
	st, err := readStage(stage)
	if err != nil {
		return 0, fmt.Errorf("reading the stage: %w; nothing was changed", err)
	}
	m, problems := checkStagedPolicy(st, known)
	if len(problems) > 0 {
		return 0, fmt.Errorf("the import is refused, nothing was changed. Not imported: %s", strings.Join(problems, "; "))
	}
	plan, err := buildImportPlan(st, m)
	if err != nil {
		return 0, fmt.Errorf("%w; nothing was changed", err)
	}
	for _, name := range plan.skipped {
		log.Warnf("import: %s in the ccd directory is not a regular file, it is left alone", name)
	}

	// the per-user lock of the change protocol, for every user whose file is written or removed
	var locked []string
	defer func() {
		for _, u := range locked {
			aclUnlockUser(u)
		}
	}()
	for _, u := range plan.touched() {
		if !aclTryLockUser(u) {
			return 0, fmt.Errorf("%s; the import will run again, nothing was changed", aclChangeInProgressMessage(u))
		}
		locked = append(locked, u)
	}

	// the manifest of the slave: the master's, without the master's hold lines
	m.Holds = nil
	newManifest := renderManifest(m)
	if _, err := parseManifest(newManifest); err != nil {
		return 0, fmt.Errorf("internal error, the manifest built for the slave is not valid: %w", err)
	}
	prevManifest, merr := os.ReadFile(manifestPath())
	havePrev := merr == nil
	manifestChanges := !havePrev || !bytes.Equal(prevManifest, newManifest)

	j := &importJournal{Created: time.Now().UTC(), Added: plan.add, Replaced: plan.replace, Removed: plan.remove, Manifest: havePrev && manifestChanges, NewManif: !havePrev, Serial: m.Serial}
	if err := os.MkdirAll(undo, 0o700); err != nil {
		return 0, fmt.Errorf("creating the undo directory: %w; nothing was changed", err)
	}
	if err := importJournalSave(j); err != nil {
		_ = os.RemoveAll(undo)
		return 0, fmt.Errorf("the import journal cannot be written: %w; nothing was changed", err)
	}
	fail := func(cause error) error {
		problems := importRollback(j)
		if len(problems) > 0 {
			return fmt.Errorf("%w. The previous state could NOT be restored completely (%s); the files are in %s and the next import repeats the restore", cause, strings.Join(problems, "; "), importUndoDir)
		}
		_ = os.RemoveAll(undo)
		importJournalRemove()
		return fmt.Errorf("%w. The previous files and manifest are in place", cause)
	}

	// move out, move in
	for _, name := range append(append([]string(nil), plan.replace...), plan.remove...) {
		if err := os.Rename(filepath.Join(*ccdDir, name), filepath.Join(undo, name)); err != nil {
			return 0, fail(fmt.Errorf("%s could not be moved aside: %w", name, err))
		}
	}
	for _, name := range append(append([]string(nil), plan.replace...), plan.add...) {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(*ccdDir, name)); err != nil {
			return 0, fail(fmt.Errorf("%s could not be moved in: %w", name, err))
		}
	}
	if j.Manifest {
		if err := os.Rename(manifestPath(), filepath.Join(*ccdDir, importUndoManif)); err != nil {
			return 0, fail(fmt.Errorf("the previous manifest could not be moved aside: %w", err))
		}
	}
	if manifestChanges {
		if err := atomicWriteTemp(manifestPath(), newManifest, 0644); err != nil {
			return 0, fail(fmt.Errorf("the manifest could not be written: %w", err))
		}
	}

	// the certificates, after the policy (SPEC.md 3.7). The archive was read whole above, so what is left to fail is the disk.
	if err := os.MkdirAll(*easyrsaDirPath+"/pki", 0755); err != nil {
		return 0, fail(fmt.Errorf("creating the pki directory: %w", err))
	}
	if err := extractCertsArchive(certsArchive, *easyrsaDirPath+"/pki"); err != nil {
		return 0, fail(fmt.Errorf("applying the certificate archive (the pki directory may be partly written): %w", err))
	}

	// reconcile and verify, before anything is released
	if err := verifyImport(st, newManifest); err != nil {
		return 0, fail(err)
	}
	_ = os.RemoveAll(undo)
	_ = os.Remove(filepath.Join(*ccdDir, importUndoManif))
	importJournalRemove()

	log.Infof("import: %d added, %d replaced, %d removed, manifest serial %d", len(plan.add), len(plan.replace), len(plan.remove), m.Serial)
	return m.Serial, nil
}

// verifyImport: every live file is byte-identical to its staged copy, nothing else is left, the manifest on disk is the one
// that was meant and every file line has its file.
func verifyImport(st *stagedCcd, manifest []byte) error {
	items, err := os.ReadDir(*ccdDir)
	if err != nil {
		return fmt.Errorf("verifying: the ccd directory cannot be read: %w", err)
	}
	seen := map[string]bool{}
	for _, it := range items {
		name := it.Name()
		if strings.HasPrefix(name, "+") || !it.Type().IsRegular() {
			continue
		}
		want, ok := st.files[name]
		if !ok {
			return fmt.Errorf("verifying: %s is still in the ccd directory and the policy does not name it", name)
		}
		if sha256.Sum256(want) != sha256.Sum256(mustRead(filepath.Join(*ccdDir, name))) {
			return fmt.Errorf("verifying: %s is not the file of the snapshot", name)
		}
		seen[name] = true
	}
	for name := range st.files {
		if !seen[name] {
			return fmt.Errorf("verifying: %s is not in the ccd directory", name)
		}
	}
	got, err := os.ReadFile(manifestPath())
	if err != nil || !bytes.Equal(got, manifest) {
		return errors.New("verifying: the manifest on disk is not the one that was meant")
	}
	return nil
}

func mustRead(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}
