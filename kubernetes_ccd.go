package main

// Kubernetes backend: the reconciliation of the ccd directory with the Secrets (K1) and the rotation of a certificate
// (SPEC.md section 5, "K1", Rev 2 and Rev 3 R3-6; F4 and F9 of QA-GATE-V020-R2).
//
// What was wrong: the rotation retired the old Secret, created the new one without its ccd, copied the ccd over later
// (transferRoutes) and returned on the first error, so an interruption left a user with no ccd and no marker. The pass over
// the Secrets wrote the file of every Secret, retired ones included, never removed one, and skipped a Secret without ccd
// data, so a stale file kept its name. A new pod that met a half-done rotation published a manifest without the user.
//
// What is true now:
//
//   - The evidence of a rotation is kept in the Secrets, where the policy is, because the journal and the previous manifest
//     do not survive the pod (R3-6). Every client Secret that is written carries `ovpn-admin/policy` (`none`, or the hash of
//     its policy block), set in the same update as its ccd data. The update that retires a Secret for a rotation sets
//     `ovpn-admin/rotated: pending` (and `ovpn-admin/rotated-for: <user>`) in that one update, together with the new labels.
//   - The new Secret is created WITH the ccd in the one create call, so there is no gap in which it exists without it. The
//     retired Secret becomes `done` only after the new one was read back with the same policy.
//   - Either the whole rotation completes or the previous state is restored, and the error says which. A rotation that is
//     interrupted (the pod is replaced) is settled by kubeRotationRecover, in this order of cases: the current Secret carries the
//     policy marker (the rotation is complete: the retired one becomes `done`); the current Secret has none (it is completed
//     from the retired one: roll FORWARD); there is no current Secret (the retired one is put back: roll BACK).
//   - A pass writes the files of the current Secrets only, takes the policy of a user from the retired Secret while a rotation
//     of that user is pending, and removes every other regular file of the directory (not the `+` files) in a complete pass.
//     A pass that is not complete (a listing, a write, a marker that disagrees with its data) changes nothing and returns the
//     error. A manifest is published only from a complete pass, and only after every file it names was checked on disk.
//   - A small local marker (`<state dir>/k8s-rotation/<user>.json`, 0700 directory, 0600 file, temporary file, fsync, rename:
//     the pattern of the change protocol) records the phase of a rotation in this process. It is advice for the log and for
//     the registry of users whose rotation is open; the Secrets are the evidence.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	annPolicy     = "ovpn-admin/policy"
	annRotated    = "ovpn-admin/rotated"
	annRotatedFor = "ovpn-admin/rotated-for"

	rotatedPending = "pending"
	rotatedDone    = "done"

	kubeRotationDirName = "k8s-rotation"
)

// policyAnnotation is the value of `ovpn-admin/policy` for a ccd: `none` for no policy block, else the hash of the block.
func policyAnnotation(ccd []byte) string {
	block := policyBlockLines(string(ccd))
	if len(block) == 0 {
		return "none"
	}
	return policyBlockHash(block)
}

// kubeRotateMu: one rotation or recovery at a time in this process.
var kubeRotateMu sync.Mutex

// the users whose rotation is open: the manifest keeps them as users while their current Secret does not exist yet
var kubePending = struct {
	sync.Mutex
	users map[string]bool
}{users: map[string]bool{}}

func kubePendingRotationUsers() []string {
	if *storageBackend != "kubernetes.secrets" {
		return nil
	}
	kubePending.Lock()
	defer kubePending.Unlock()
	var out []string
	for u := range kubePending.users {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func kubeSetPending(users map[string]bool) {
	kubePending.Lock()
	kubePending.users = users
	kubePending.Unlock()
}

func kubeAddPending(user string) {
	kubePending.Lock()
	kubePending.users[user] = true
	kubePending.Unlock()
}

func kubeDropPending(user string) {
	kubePending.Lock()
	delete(kubePending.users, user)
	kubePending.Unlock()
}

// ---------------------------------------------------------------------------------------------------------------
// the local marker of a rotation

type kubeRotationMarker struct {
	User    string    `json:"user"`
	Phase   string    `json:"phase"` // retired, created
	Retired string    `json:"retired"`
	Updated time.Time `json:"updated"`
}

func kubeRotationMarkerPath(user string) string {
	base := banStateBase()
	if base == "" || !usernameIsPathSafe(user) {
		return ""
	}
	return filepath.Join(base, kubeRotationDirName, user+".json")
}

func kubeRotationMarkerSave(user, phase, retired string) {
	p := kubeRotationMarkerPath(user)
	if p == "" {
		return
	}
	data, err := json.Marshal(kubeRotationMarker{User: user, Phase: phase, Retired: retired, Updated: time.Now().UTC()})
	if err == nil {
		err = os.MkdirAll(filepath.Dir(p), 0o700)
	}
	if err == nil {
		err = os.Chmod(filepath.Dir(p), 0o700)
	}
	if err == nil {
		err = atomicWriteTemp(p, data, 0o600)
	}
	if err != nil {
		log.Warnf("rotation of %s: the local marker could not be written (the Secrets carry the evidence): %v", user, err)
	}
}

func kubeRotationMarkerRead(user string) (kubeRotationMarker, bool) {
	var m kubeRotationMarker
	p := kubeRotationMarkerPath(user)
	if p == "" {
		return m, false
	}
	data, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(data, &m) != nil {
		return m, false
	}
	return m, true
}

func kubeRotationMarkerClear(user string) {
	if p := kubeRotationMarkerPath(user); p != "" {
		_ = os.Remove(p)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the rotation

// easyrsaRotate replaces the certificate of a user. Either the whole rotation completes or the previous state is restored;
// the error names which. The policy (the ccd) is never without a Secret: it is read first, retired with the old Secret and
// created with the new one.
func (openVPNPKI *OpenVPNPKI) easyrsaRotate(commonName, newPassword string) (err error) {
	kubeRotateMu.Lock()
	defer kubeRotateMu.Unlock()

	// an older rotation of this name that was left open is settled first
	if rerr := openVPNPKI.kubeRotationRecoverLocked(); rerr != nil {
		return fmt.Errorf("an earlier rotation could not be settled, nothing was changed: %w", rerr)
	}

	// 1. read the old Secret, with its ccd, before anything changes: an error here stops the rotation
	secret, err := openVPNPKI.secretGetByLabels("name=" + commonName)
	if err != nil {
		return fmt.Errorf("reading the secret of %s: %w", commonName, err)
	}
	oldCcd, hadCcd := secret.Data["ccd"]
	origLabels := copyStringMap(secret.Labels)
	origAnnotations := copyStringMap(secret.Annotations)
	retiredName := secret.Name

	// 2. retire it: the new names, the marker and the policy marker in ONE update
	uniqHash := strings.Replace(uuid.New().String(), "-", "", -1)
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	if secret.Labels == nil {
		secret.Labels = map[string]string{}
	}
	secret.Annotations["commonName"] = "REVOKED-" + commonName + "-" + uniqHash
	secret.Annotations[annRotated] = rotatedPending
	secret.Annotations[annRotatedFor] = commonName
	if hadCcd {
		secret.Annotations[annPolicy] = policyAnnotation(oldCcd)
	}
	secret.Labels["name"] = "REVOKED" + commonName
	secret.Labels["revokedForever"] = "true"
	if _, err = openVPNPKI.KubeClient.CoreV1().Secrets(namespace).Update(context.TODO(), secret, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("the old secret could not be retired, nothing was changed: %w", err)
	}
	kubeAddPending(commonName)
	kubeRotationMarkerSave(commonName, "retired", retiredName)

	// restore puts the retired Secret back as it was; the text says what is true afterwards
	restore := func(cause error) error {
		if rerr := openVPNPKI.kubeRestoreRetired(retiredName, origLabels, origAnnotations); rerr != nil {
			log.Errorf("rotation of %s: the previous state could not be restored: %v", commonName, rerr)
			return fmt.Errorf("%w. The previous state could NOT be restored (%v): the retired secret %s is marked rotated=pending and keeps the policy; the next pass puts it back or completes the rotation", cause, rerr, retiredName)
		}
		kubeDropPending(commonName)
		kubeRotationMarkerClear(commonName)
		return fmt.Errorf("%w. The rotation was undone: the previous certificate and its policy are back", cause)
	}

	// 3. the new Secret, created with the ccd
	var carry []byte
	if hadCcd {
		carry = oldCcd
	}
	if err = openVPNPKI.easyrsaBuildClientWithCcd(commonName, carry); err != nil {
		// easyrsaBuildClient may have created the Secret and failed after it (the index refresh): a Secret that exists and
		// carries the policy marker is rolled forward, anything else is undone
		cur, gerr := openVPNPKI.secretGetByLabels("name=" + commonName)
		if gerr != nil || cur == nil || cur.Annotations[annPolicy] == "" {
			return restore(fmt.Errorf("the new certificate could not be issued: %w", err))
		}
	}
	kubeRotationMarkerSave(commonName, "created", retiredName)

	// 4. read the new Secret back: its policy must be the old one's
	{
		cur, gerr := openVPNPKI.secretGetByLabels("name=" + commonName)
		if gerr != nil {
			return openVPNPKI.kubeUndoNew(commonName, retiredName, origLabels, origAnnotations, fmt.Errorf("the new secret could not be read back: %w", gerr))
		}
		got, has := cur.Data["ccd"]
		if has != hadCcd || (hadCcd && policyAnnotation(got) != policyAnnotation(oldCcd)) || cur.Annotations[annPolicy] != policyAnnotation(carry) {
			return openVPNPKI.kubeUndoNew(commonName, retiredName, origLabels, origAnnotations, errors.New("the new secret does not carry the policy of the old one"))
		}
	}
	if merr := openVPNPKI.kubeMarkRotated(retiredName, rotatedDone); merr != nil {
		// the new Secret carries the marker, so the next pass settles it as complete
		log.Warnf("rotation of %s: the retired secret could not be marked done, the next pass does it: %v", commonName, merr)
	} else {
		kubeDropPending(commonName)
		kubeRotationMarkerClear(commonName)
	}

	// 5. the rest of the artefacts, all derived from the Secrets
	if err = openVPNPKI.indexTxtUpdate(); err != nil {
		return rotatedButNot(err)
	}
	if err = openVPNPKI.updateIndexTxtOnDisk(); err != nil {
		return rotatedButNot(err)
	}
	if err = openVPNPKI.easyrsaGenCRL(); err != nil {
		return rotatedButNot(fmt.Errorf("rebuilding the CRL: %w", err))
	}
	if err = openVPNPKI.updateCRLOnDisk(); err != nil {
		return rotatedButNot(err)
	}
	// the file of the new Secret, and no file of the retired one
	if err = openVPNPKI.updateCcdOnDisk(); err != nil {
		return rotatedButNot(fmt.Errorf("the ccd files: %w", err))
	}
	return nil
}

func rotatedButNot(err error) error {
	return fmt.Errorf("the rotation is complete (the new certificate and its policy are in place), but a derived file could not be refreshed and the next pass repeats it: %w", err)
}

// kubeUndoNew: the new Secret exists and is wrong: delete it and put the old one back.
func (openVPNPKI *OpenVPNPKI) kubeUndoNew(user, retiredName string, labels, annotations map[string]string, cause error) error {
	cur, err := openVPNPKI.secretGetByLabels("name=" + user)
	if err == nil && cur != nil {
		if derr := openVPNPKI.KubeClient.CoreV1().Secrets(namespace).Delete(context.TODO(), cur.Name, metav1.DeleteOptions{}); derr != nil {
			return fmt.Errorf("%w. The new secret %s could not be deleted (%v), the retired secret keeps the policy and the next pass settles the rotation", cause, cur.Name, derr)
		}
	}
	if rerr := openVPNPKI.kubeRestoreRetired(retiredName, labels, annotations); rerr != nil {
		return fmt.Errorf("%w. The previous state could NOT be restored (%v): the retired secret %s keeps the policy and the next pass puts it back", cause, rerr, retiredName)
	}
	kubeDropPending(user)
	kubeRotationMarkerClear(user)
	return fmt.Errorf("%w. The rotation was undone: the previous certificate and its policy are back", cause)
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// kubeRestoreRetired writes the labels and annotations of a Secret as they were before its retirement.
func (openVPNPKI *OpenVPNPKI) kubeRestoreRetired(name string, labels, annotations map[string]string) error {
	s, err := openVPNPKI.secretGetByName(name)
	if err != nil {
		return err
	}
	s.Labels = copyStringMap(labels)
	s.Annotations = copyStringMap(annotations)
	_, err = openVPNPKI.KubeClient.CoreV1().Secrets(namespace).Update(context.TODO(), s, metav1.UpdateOptions{})
	return err
}

func (openVPNPKI *OpenVPNPKI) kubeMarkRotated(name, state string) error {
	s, err := openVPNPKI.secretGetByName(name)
	if err != nil {
		return err
	}
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
	s.Annotations[annRotated] = state
	_, err = openVPNPKI.KubeClient.CoreV1().Secrets(namespace).Update(context.TODO(), s, metav1.UpdateOptions{})
	return err
}

// kubeRotationRecover settles every rotation that is still `pending`, whatever stopped it: a failed call, a restart of the
// panel, a replaced pod. Cases, per retired Secret `rotated=pending`:
//
//	the current Secret of the user carries `ovpn-admin/policy`  -> complete: mark the retired one `done`.
//	the current Secret has none                                 -> roll FORWARD: copy the policy into it, read it back, `done`.
//	there is no current Secret                                  -> roll BACK: the retired Secret is put back as it was.
//
// A step that fails leaves the evidence as it is (the retired Secret stays pending) and is returned.
func (openVPNPKI *OpenVPNPKI) kubeRotationRecover() error {
	kubeRotateMu.Lock()
	defer kubeRotateMu.Unlock()
	return openVPNPKI.kubeRotationRecoverLocked()
}

func (openVPNPKI *OpenVPNPKI) kubeRotationRecoverLocked() error {
	secrets, err := openVPNPKI.secretsGetByLabels("index.txt=,type=clientAuth")
	if err != nil {
		return err
	}
	current := map[string][]*v1.Secret{}
	var pending []*v1.Secret
	for i := range secrets.Items {
		s := &secrets.Items[i]
		if s.Labels["revokedForever"] == "true" {
			if s.Annotations[annRotated] == rotatedPending {
				pending = append(pending, s)
			}
			continue
		}
		current[s.Labels[labelKeyName]] = append(current[s.Labels[labelKeyName]], s)
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].Name < pending[j].Name })
	var errs []string
	changed := false
	defer func() {
		if !changed {
			return
		}
		// the Secrets changed: what is derived from them follows (best effort, the Secrets are the evidence)
		if err := openVPNPKI.indexTxtUpdate(); err != nil {
			log.Warnf("rotation recovery: the certificate index could not be rebuilt: %v", err)
		} else if err := openVPNPKI.updateIndexTxtOnDisk(); err != nil {
			log.Warnf("rotation recovery: index.txt could not be written: %v", err)
		}
		if err := openVPNPKI.easyrsaGenCRL(); err != nil {
			log.Warnf("rotation recovery: the CRL could not be rebuilt: %v", err)
		} else if err := openVPNPKI.updateCRLOnDisk(); err != nil {
			log.Warnf("rotation recovery: crl.pem could not be written: %v", err)
		}
	}()
	for _, r := range pending {
		user := r.Annotations[annRotatedFor]
		if user == "" || !usernameIsPathSafe(user) {
			errs = append(errs, fmt.Sprintf("the retired secret %s names no user", r.Name))
			continue
		}
		if m, ok := kubeRotationMarkerRead(user); ok {
			log.Infof("rotation of %s: settling an open rotation (local marker: %s)", user, m.Phase)
		}
		cur := current[user]
		switch {
		case len(cur) > 1:
			errs = append(errs, fmt.Sprintf("%s has more than one current secret", user))
		case len(cur) == 1 && cur[0].Annotations[annPolicy] != "":
			if err := openVPNPKI.kubeMarkRotated(r.Name, rotatedDone); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", user, err))
				continue
			}
			log.Infof("rotation of %s: complete, the retired secret is marked done", user)
			kubeDropPending(user)
			kubeRotationMarkerClear(user)
		case len(cur) == 1:
			ccd, has := r.Data["ccd"]
			n := cur[0].DeepCopy()
			if n.Data == nil {
				n.Data = map[string][]byte{}
			}
			if n.Annotations == nil {
				n.Annotations = map[string]string{}
			}
			if has {
				n.Data["ccd"] = ccd
			}
			n.Annotations[annPolicy] = policyAnnotation(ccd)
			if _, err := openVPNPKI.KubeClient.CoreV1().Secrets(namespace).Update(context.TODO(), n, metav1.UpdateOptions{}); err != nil {
				errs = append(errs, fmt.Sprintf("%s: the policy could not be copied into the new secret: %v", user, err))
				continue
			}
			back, err := openVPNPKI.secretGetByName(n.Name)
			if err != nil || back.Annotations[annPolicy] != policyAnnotation(ccd) || (has && string(back.Data["ccd"]) != string(ccd)) {
				errs = append(errs, fmt.Sprintf("%s: the new secret did not read back with the policy", user))
				continue
			}
			if err := openVPNPKI.kubeMarkRotated(r.Name, rotatedDone); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", user, err))
				continue
			}
			changed = true
			log.Infof("rotation of %s: rolled FORWARD, the policy was copied into the new secret", user)
			kubeDropPending(user)
			kubeRotationMarkerClear(user)
		default:
			labels := copyStringMap(r.Labels)
			labels[labelKeyName] = user
			delete(labels, "revokedForever")
			ann := copyStringMap(r.Annotations)
			ann["commonName"] = user
			delete(ann, annRotated)
			delete(ann, annRotatedFor)
			if err := openVPNPKI.kubeRestoreRetired(r.Name, labels, ann); err != nil {
				errs = append(errs, fmt.Sprintf("%s: the retired secret could not be put back: %v", user, err))
				continue
			}
			changed = true
			log.Warnf("rotation of %s: rolled BACK, no new certificate existed; the previous certificate and policy are back", user)
			kubeDropPending(user)
			kubeRotationMarkerClear(user)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------------------------------------------
// the pass (K1)

type kubeCcdPlan struct {
	wanted  map[string][]byte // file name -> content
	pending map[string]bool   // users whose policy is taken from a retired Secret
	current map[string]bool   // users that have a current Secret
}

// kubeCcdPlanFor reads the Secrets and decides, per user, what the file is. An error is an incomplete pass.
func (openVPNPKI *OpenVPNPKI) kubeCcdPlanFor() (*kubeCcdPlan, error) {
	secrets, err := openVPNPKI.secretsGetByLabels("index.txt=,type=clientAuth")
	if err != nil {
		return nil, err
	}
	plan := &kubeCcdPlan{wanted: map[string][]byte{}, pending: map[string]bool{}, current: map[string]bool{}}
	retired := map[string]*v1.Secret{} // pending rotations, by user (the newest wins)
	current := map[string]*v1.Secret{}
	for i := range secrets.Items {
		s := &secrets.Items[i]
		if s.Labels["revokedForever"] == "true" {
			if s.Annotations[annRotated] == rotatedPending {
				user := s.Annotations[annRotatedFor]
				if user == "" {
					continue
				}
				if old, ok := retired[user]; !ok || old.CreationTimestamp.Before(&s.CreationTimestamp) {
					retired[user] = s
				}
			}
			continue
		}
		name := s.Labels[labelKeyName]
		if !usernameIsPathSafe(name) {
			log.Warnf("ccd pass: skipping secret %s with unsafe name label %q", s.Name, name)
			continue
		}
		if _, dup := current[name]; dup {
			return nil, fmt.Errorf("ccd pass incomplete: more than one current secret for %s", name)
		}
		current[name] = s
	}
	names := make([]string, 0, len(current))
	for n := range current {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		plan.current[name] = true
		s := current[name]
		ccd, has := s.Data["ccd"]
		marker, hasMarker := s.Annotations[annPolicy]
		switch {
		case has:
			if hasMarker && marker != policyAnnotation(ccd) {
				return nil, fmt.Errorf("ccd pass incomplete: the secret of %s says its policy is %s and its ccd data is another", name, shortMarker(marker))
			}
			plan.wanted[name] = ccd
		case hasMarker && marker != "none":
			return nil, fmt.Errorf("ccd pass incomplete: the secret of %s says it has a policy (%s) and carries no ccd data", name, shortMarker(marker))
		case !hasMarker && retired[name] != nil:
			// a rotation stopped after the new Secret was created and before it held the policy (R3-6): the retired one is the policy
			if rc, ok := retired[name].Data["ccd"]; ok {
				plan.wanted[name] = rc
				plan.pending[name] = true
			}
		}
	}
	for user, r := range retired {
		if _, ok := current[user]; ok {
			continue
		}
		// no current Secret at all: the policy and the reservation are kept from the retired one
		if !usernameIsPathSafe(user) {
			continue
		}
		if rc, ok := r.Data["ccd"]; ok {
			plan.wanted[user] = rc
		}
		plan.pending[user] = true
	}
	return plan, nil
}

func shortMarker(m string) string {
	if len(m) > 12 {
		return m[:12] + "..."
	}
	return m
}

// kubeReconcile is the pass: every wanted file is written, every other regular file that is not a `+` file is removed, in
// a complete pass only. guard asks for the policy-drop check BEFORE anything is removed (the explicit pass); the call that
// follows a save leaves that check to the publication the save does itself.
func (openVPNPKI *OpenVPNPKI) kubeReconcile(guard bool) (*kubeCcdPlan, error) {
	plan, err := openVPNPKI.kubeCcdPlanFor()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(*ccdDir, 0755); err != nil {
		return nil, err
	}
	// the users of the manifest on this backend: the current Secrets and the open rotations, next to what index.txt lists. The
	// index on disk is derived from the same Secrets, but a settled rotation changes them after it was written
	users := map[string]bool{}
	for u := range plan.pending {
		users[u] = true
	}
	for u := range plan.current {
		users[u] = true
	}
	kubeSetPending(users)
	if guard {
		if err := kubePolicyDropCheck(plan); err != nil {
			return nil, err
		}
	}
	var writeErr error
	names := make([]string, 0, len(plan.wanted))
	for n := range plan.wanted {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		target := filepath.Join(*ccdDir, name)
		if fi, lerr := os.Lstat(target); lerr == nil && !fi.Mode().IsRegular() {
			writeErr = fmt.Errorf("%s in the ccd directory is not a regular file", name)
			log.Error(writeErr)
			continue
		}
		if err := atomicWriteTemp(target, plan.wanted[name], 0644); err != nil {
			log.Error(err)
			writeErr = err
		}
	}
	if writeErr != nil {
		return nil, writeErr // nothing is removed after an incomplete write
	}
	items, err := os.ReadDir(*ccdDir)
	if err != nil {
		return nil, err
	}
	var removeErr error
	for _, it := range items {
		name := it.Name()
		if strings.HasPrefix(name, "+") {
			continue
		}
		if _, ok := plan.wanted[name]; ok {
			continue
		}
		if !it.Type().IsRegular() {
			log.Warnf("ccd pass: %s in the ccd directory is not a regular file, it is left alone", name)
			continue
		}
		if err := os.Remove(filepath.Join(*ccdDir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Errorf("ccd pass: %s could not be removed: %v", name, err)
			removeErr = err
			continue
		}
		log.Infof("ccd pass: removed %s, no Secret backs it", name)
	}
	if removeErr != nil {
		return nil, fmt.Errorf("ccd pass incomplete, a stale file could not be removed: %w", removeErr)
	}
	return plan, nil
}

// kubePolicyDropCheck: the pass would make the policy of a current user go from non-empty to empty. That is refused before a
// file is removed, as the publication refuses it (SPEC.md section 1).
func kubePolicyDropCheck(plan *kubeCcdPlan) error {
	prev, present, _, err := readManifestFile()
	if err != nil || !present {
		return nil
	}
	users, uerr := policyUsers()
	if uerr != nil {
		return nil
	}
	current := map[string]bool{}
	for _, u := range users {
		current[u] = true
	}
	var dropped []string
	for _, e := range prev.Entries {
		if !current[e.Name] {
			continue
		}
		data, ok := plan.wanted[e.Name]
		if !ok || len(policyBlockLines(string(data))) == 0 {
			dropped = append(dropped, e.Name)
		}
	}
	if len(dropped) > 0 {
		sort.Strings(dropped)
		return fmt.Errorf("ccd pass refused, nothing was removed: the policy of %s would go from non-empty to empty and no request asked for it", strings.Join(dropped, ", "))
	}
	return nil
}

// updateCcdOnDisk reconciles the ccd directory with the Secrets (K1). Retired Secrets get no file; a stale file goes.
func (openVPNPKI *OpenVPNPKI) updateCcdOnDisk() error {
	_, err := openVPNPKI.kubeReconcile(false)
	return err
}

// ccdPassAndPublish is one verified pass: open rotations are settled, the directory is reconciled with the Secrets, and only
// when that completed is the manifest published. A published manifest implies the files it names: after the publication
// every `file` line is checked against the disk, and every entry against the hash of its file.
func (openVPNPKI *OpenVPNPKI) ccdPassAndPublish() error {
	if err := openVPNPKI.kubeRotationRecover(); err != nil {
		log.Errorf("ccd pass: an open rotation could not be settled, its retired secret is kept as the policy: %v", err)
	}
	if _, err := openVPNPKI.kubeReconcile(true); err != nil {
		return fmt.Errorf("ccd pass incomplete, the policy manifest was not published: %w", err)
	}
	if _, err := publishPolicyManifest(nil); err != nil {
		return err
	}
	return verifyManifestAgainstDisk()
}

// verifyManifestAgainstDisk: every file line of the published manifest has its file, and every entry its block hash.
func verifyManifestAgainstDisk() error {
	m, present, _, err := readManifestFile()
	if err != nil || !present {
		return fmt.Errorf("the published manifest cannot be read back: %v", err)
	}
	hashes := map[string]string{}
	for _, e := range m.Entries {
		hashes[e.Name] = e.Hash
	}
	for _, name := range m.Files {
		data, rerr := os.ReadFile(filepath.Join(*ccdDir, name))
		if rerr != nil {
			return fmt.Errorf("the manifest names the file of %s and it is not on disk: %w", name, rerr)
		}
		if h, ok := hashes[name]; ok && h != policyBlockHash(policyBlockLines(string(data))) {
			return fmt.Errorf("the manifest entry of %s is not the policy of its file", name)
		}
	}
	return nil
}
