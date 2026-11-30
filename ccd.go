package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"unicode"

	log "github.com/sirupsen/logrus"
)

const ccdDynamicAddress = "dynamic"

type ccdRoute struct {
	Address     string `json:"Address"`
	Mask        string `json:"Mask"`
	Description string `json:"Description"`
}

// IsIPv6 reports whether the route is an IPv6 route (rendered as route-ipv6).
// The family is decided by Address.
func (r ccdRoute) IsIPv6() bool {
	return strings.Contains(r.Address, ":")
}

type Ccd struct {
	User              string     `json:"User"`
	ClientAddress     string     `json:"ClientAddress"`
	ClientAddressIPv6 string     `json:"ClientAddressIPv6"`
	CustomRoutes      []ccdRoute `json:"CustomRoutes"`
	// AccessList is the per-user allow list (SPEC.md section 1). A pointer, so that a request that leaves the field out
	// (or sends null) means "leave the list as it is" and `[]` means "remove it". GET always sends an array.
	AccessList *[]ccdAccessEntry `json:"AccessList,omitempty"`
}

// ccdTemplateData is passed to ccd.tpl. It embeds Ccd so custom templates
// using .ClientAddress/.CustomRoutes keep working.
type ccdTemplateData struct {
	Ccd
	// Netmask is the dotted netmask of --ovpn.network
	Netmask string
	// IPv6PrefixLen is the prefix length of --ovpn.network.ipv6 (0 when IPv6 is disabled)
	IPv6PrefixLen int
}

// userNotFoundError is returned when a username is syntactically valid but does not exist
type userNotFoundError struct {
	username string
}

func (e userNotFoundError) Error() string {
	return fmt.Sprintf("User \"%s\" not found", e.username)
}

// ccdMutex serializes ccd modifications so concurrent requests cannot assign the same static address
var ccdMutex sync.Mutex

// checkCcdUser makes sure username is safe to use as a file name and exists.
func checkCcdUser(username string) error {
	if err := validateLegacyUsername(username); err != nil {
		return err
	}
	if !checkUserExist(username) {
		return userNotFoundError{username: username}
	}
	return nil
}

func getCcdTemplate() (*template.Template, error) {
	if *ccdTemplatePath != "" {
		return template.ParseFiles(*ccdTemplatePath)
	}
	ccdTplBytes, err := templateFiles.ReadFile("templates/ccd.tpl")
	if err != nil {
		return nil, fmt.Errorf("ccdTpl not found in embedded templates: %w", err)
	}
	return template.New("ccd").Parse(string(ccdTplBytes))
}

// renderCcd renders a validated ccd with ccd.tpl
func renderCcd(ccd Ccd) (string, error) {
	t, err := getCcdTemplate()
	if err != nil {
		return "", err
	}

	data := ccdTemplateData{Ccd: ccd}
	if ovpnNetworkV4.IsValid() {
		data.Netmask = ipv4Netmask(ovpnNetworkV4.Bits())
	}
	if ovpnNetworkV6.IsValid() {
		data.IPv6PrefixLen = ovpnNetworkV6.Bits()
	}

	var out bytes.Buffer
	if err := t.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

// readCcdText returns the raw ccd of a user; username must be validated by the caller.
func readCcdText(username string) string {
	if *storageBackend == "kubernetes.secrets" {
		return app.secretGetCcd(username)
	}
	path := filepath.Join(*ccdDir, username)
	if fExist(path) {
		return fRead(path)
	}
	return ""
}

// removeCcdFile deletes the ccd file of a user; a missing file is not an error. username must be
// path safe.
func removeCcdFile(username string) error {
	if !usernameIsPathSafe(username) {
		return fmt.Errorf("username %q is not safe to use as a file name", username)
	}
	ccdMutex.Lock()
	defer ccdMutex.Unlock()
	if err := os.Remove(filepath.Join(*ccdDir, username)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove ccd of user %s: %w", username, err)
	}
	return nil
}

// ccdStateError: the old state of a user's ccd could not be read, or its list is damaged. The call stops with HTTP 503,
// writes nothing and queues nothing (SPEC.md section 1, "Reading the old state").
type ccdStateError struct {
	user  string
	cause error
}

func (e ccdStateError) Error() string {
	return fmt.Sprintf("Cannot read the current settings of %s. Nothing was changed.", e.user)
}

func (e ccdStateError) Unwrap() error { return e.cause }

// ccdOldState is the answer of the three-answer read of SPEC.md section 1: present (with its text), absent, or an error
// (returned as ccdStateError, never as this value). ListErr is set when the file is readable but a list line in it is
// damaged: that is an error for every save that leaves the list alone, and never "no list".
type ccdOldState struct {
	Present bool
	Text    string
	Ccd     Ccd
	List    []ccdAccessEntry
	ListErr error
}

// readCcdOldState reads the stored ccd of a user; username must be validated by the caller. On the file backend a file
// that exists and is not a regular file, or cannot be read, is an error. On Kubernetes an error of the Secret lookup is
// an error, and a Secret that has no ccd data is absent.
func readCcdOldState(username string) (ccdOldState, error) {
	var text string
	present := false
	if *storageBackend == "kubernetes.secrets" {
		if app.KubeClient == nil {
			return ccdOldState{}, ccdStateError{username, errors.New("kubernetes client is not initialized")}
		}
		secrets, err := app.secretsGetByLabels("name=" + username)
		if err != nil {
			return ccdOldState{}, ccdStateError{username, err}
		}
		switch len(secrets.Items) {
		case 0:
		case 1:
			if data, ok := secrets.Items[0].Data["ccd"]; ok {
				text, present = string(data), true
			}
		default:
			return ccdOldState{}, ccdStateError{username, fmt.Errorf("found more than one secret named %s", username)}
		}
	} else {
		path := filepath.Join(*ccdDir, username)
		fi, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return ccdOldState{}, ccdStateError{username, err}
		case !fi.Mode().IsRegular():
			return ccdOldState{}, ccdStateError{username, errors.New("not a regular file")}
		default:
			data, err := os.ReadFile(path)
			if err != nil {
				return ccdOldState{}, ccdStateError{username, err}
			}
			text, present = string(data), true
		}
	}
	old := ccdOldState{Present: present, Text: text, Ccd: parseCcdText(username, text)}
	old.List, old.ListErr = parseCcdAccessList(text)
	return old, nil
}

func (oAdmin *OvpnAdmin) getCcd(username string) (Ccd, error) {
	if err := checkCcdUser(username); err != nil {
		return Ccd{}, err
	}
	old, err := readCcdOldState(username)
	if err != nil {
		return Ccd{}, err
	}
	if old.ListErr != nil {
		// a damaged list line is an error, never "no list"
		log.Errorf("ccd of %s: %v", username, old.ListErr)
		return Ccd{}, ccdStateError{username, old.ListErr}
	}
	out := old.Ccd
	list := old.List
	out.AccessList = &list
	return out, nil
}

func (oAdmin *OvpnAdmin) modifyCcd(ccd Ccd) (bool, string) {
	status, msg := oAdmin.modifyCcdStatus(ccd)
	return status == http.StatusOK, msg
}

// storedAddrs are the fixed addresses the stored file holds, as addresses (zero Addr for dynamic).
func storedFixedAddrs(old ccdOldState) []netip.Addr {
	var out []netip.Addr
	for _, s := range []string{old.Ccd.ClientAddress, old.Ccd.ClientAddressIPv6} {
		if isDynamicAddress(s) {
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// modifyCcdStatus applies a ccd and answers with an HTTP status: 200, 422 (the request is refused, nothing changed),
// or 503 (the old state could not be read, or the policy manifest could not be published).
func (oAdmin *OvpnAdmin) modifyCcdStatus(ccd Ccd) (int, string) {
	status, msg, _ := oAdmin.modifyCcdResult(ccd)
	return status, msg
}

// ccdOutcome is everything a save has to say: the HTTP status, the sentence, the two facts, the text of the trail entry
// (C8) and Finish, which the caller must call exactly once: with recorded=true when the trail entry was written (or none
// is wanted), so that the journal entry goes; with false when it could not be written, so that the entry stays (SPEC.md
// 3.7 C8). Finish also releases the per-user lock.
type ccdOutcome struct {
	Status      int
	Message     string
	Saved       bool
	Enforcement string // "confirmed" | "unknown"
	AuditDetail string // set when the change protocol ran
	AuditNote   string // set when a case B save took the gate: the trail says the VPN server has no access list support
	Finish      func(recorded bool)
}

// The case B gate (see modifyCcdOutcome). aclNoSupportMessage is the 422 for a save that adds or keeps an access list while the
// VPN server has published no acl-capability; aclGatedAuditDetail is what the trail says about a gated case B save.
const (
	aclNoSupportMessage = "Access lists cannot be enforced: the VPN server has not published acl-capability, so it has no access list support (its image is older than this panel). Remove the access list, or upgrade the VPN image to the same version as the panel, then save again. Nothing was changed."

	aclGatedAuditDetail = "the VPN server has no access list support (acl-capability is absent): no policy was sent, no enforcement is claimed"
)

// ccdFailureBody is the body of a 503 (SHARED INTERFACE CONTRACT with the frontend, SPEC.md 3.7 "Answer"): the two facts
// as separate fields next to the sentence, so that the page never parses English.
type ccdFailureBody struct {
	Saved       string `json:"Saved"`       // "yes" | "no"
	Enforcement string `json:"Enforcement"` // "confirmed" | "unknown"
	Message     string `json:"Message"`
}

// modifyCcdResult is modifyCcdStatus that also says whether the file was written (the first of the two facts).
//
// It is for callers that have no trail entry to write (the tests): the journal entry goes as soon as the change is done.
func (oAdmin *OvpnAdmin) modifyCcdResult(ccd Ccd) (status int, msg string, saved bool) {
	out := oAdmin.modifyCcdOutcome(ccd)
	out.Finish(true)
	return out.Status, out.Message, out.Saved
}

// modifyCcdOutcome applies a ccd. A save that changes the policy block runs the change protocol of SPEC.md 3.7 (aclproto.go):
// journal, hold, write, rebuild with read-back, release. It answers 200 only when the file is saved AND the VPN server
// confirmed the rules AND the hold is released. Otherwise 503, with the two facts. A save that leaves the block as it was
// (case A, a route-only save) sends nothing and depends on nothing, as before. A second change for a user with an open
// journal entry gets 409.
func (oAdmin *OvpnAdmin) modifyCcdOutcome(ccd Ccd) (res ccdOutcome) {
	res = ccdOutcome{Enforcement: "unknown", Finish: func(bool) {}}
	fail := func(status int, msg string, saved bool) ccdOutcome {
		res.Status, res.Message, res.Saved = status, msg, saved
		return res
	}

	// one change per user at a time: the per-user lock, then ccdMutex (the same order everywhere)
	userLocked := false
	if aclChangeProtocol && usernameIsPathSafe(ccd.User) {
		if !aclTryLockUser(ccd.User) {
			return fail(http.StatusConflict, aclChangeInProgressMessage(ccd.User), false)
		}
		userLocked = true
		defer func() {
			if userLocked {
				aclUnlockUser(ccd.User)
			}
		}()
		if _, found, err := aclJournalRead(ccd.User); found || (err != nil && !errors.Is(err, errAclNoStateDir)) {
			if err != nil {
				log.Errorf("modify ccd for user %q: journal: %v", ccd.User, err)
				return fail(http.StatusServiceUnavailable, fmt.Sprintf("Cannot read the journal of %s. Nothing was changed.", ccd.User), false)
			}
			return fail(http.StatusConflict, aclChangeInProgressMessage(ccd.User), false)
		}
	}

	ccdMutex.Lock()
	ccdHeld := true
	defer func() {
		if ccdHeld {
			ccdMutex.Unlock()
		}
	}()

	// the capability of the VPN server is read at most once in this call, by whoever asks first (the validation V12, the
	// early refusal, the gate below); every question of this save gets that one answer
	capab := sync.OnceValue(readAclCapability)

	normalized, old, err := validateCcdFullCap(ccd, capab)
	if err != nil {
		var stateErr ccdStateError
		if errors.As(err, &stateErr) {
			log.Errorf("modify ccd for user %q: %v: %v", ccd.User, err, stateErr.cause)
			return fail(http.StatusServiceUnavailable, err.Error(), false)
		}
		log.Debugf("modify ccd for user %q: %s", ccd.User, err)
		return fail(http.StatusUnprocessableEntity, err.Error(), false)
	}

	// the list after this save: the one in the request, or, when the request leaves it out, the stored one
	list := old.List
	if normalized.AccessList != nil {
		list = *normalized.AccessList
	}
	if list == nil {
		list = []ccdAccessEntry{}
	}
	normalized.AccessList = &list

	text, err := renderCcd(normalized)
	if err != nil {
		log.Errorf("modifyCcd: render ccd for user %s: %v", normalized.User, err)
		return fail(http.StatusUnprocessableEntity, "failed to render ccd", false)
	}
	text = appendAccessList(text, list) // by code, after the template, never by the template

	// a policy manifest is published when the policy block changed or the set of files did; a route-only save
	// changes neither, sends nothing and does not depend on anything else
	oldBlock, newBlock := policyBlockLines(old.Text), policyBlockLines(text)
	blockChanged := policyBlockHash(oldBlock) != policyBlockHash(newBlock)
	publish := !old.Present || blockChanged
	if publish {
		// the manifest is only ever written after a complete pass: look before the file is changed
		if _, err := readPolicyPass(); err != nil {
			log.Errorf("modifyCcd: policy pass for %s: %v", normalized.User, err)
			return fail(http.StatusServiceUnavailable, fmt.Sprintf("Cannot read the ccd files of all users (%v). Nothing was changed.", err), false)
		}
	}

	note := unconfirmedAddressNote(normalized, old, len(list) > 0)

	// The case B gate (PROTOCOL-NOTES.md, "The case B gate"). A VPN image that never published acl-capability is an
	// older image: it has no hook, no rules and no rule script, so a save without a list has no policy for the protocol to
	// confirm and is the v0.1.x save. The capability is read ONCE, here, and this one read decides everything below. Only
	// the exact state "absent" counts (not "unreadable", not "unsupported", not "ok"), and only case B takes the gate: no
	// list before AND no list after. A list after (C, D, E) is refused with a sentence before C1; a list that is removed
	// (F) stays in the protocol and stays 503, because removing a restriction must never succeed silently.
	gatedCaseB := false
	if aclChangeProtocol && blockChanged {
		kase, _ := aclChangeCase(old, text, list)
		if capab().State == "absent" {
			if len(list) > 0 {
				return fail(http.StatusUnprocessableEntity, aclNoSupportMessage, false)
			}
			gatedCaseB = kase == "B" && len(old.List) == 0 && old.ListErr == nil
		}
	}
	if gatedCaseB {
		res.AuditNote = aclGatedAuditDetail
	}

	if aclChangeProtocol && blockChanged && !gatedCaseB {
		// cases B to F of SPEC.md 3.7: the change protocol. C1: the journal.
		e, err := aclNewChangeEntry(old, normalized.User, text, list)
		if err != nil {
			return fail(http.StatusServiceUnavailable, "Not saved: no change id could be made. Nothing was changed.", false)
		}
		if err := aclJournalSave(e); err != nil {
			log.Errorf("modifyCcd: journal of %s: %v", normalized.User, err)
			return fail(http.StatusServiceUnavailable, "Not saved: the journal of the change could not be written. Nothing was changed.", false)
		}
		// C2 to C7. aclAdvance owns ccdMutex from here and gives it back before the rebuild is asked for.
		ccdHeld = false
		o := aclAdvance(e, true)
		res.Saved = o.Saved
		res.AuditDetail = aclAuditDetail(e, o)
		if o.Enforced {
			res.Enforcement = "confirmed"
		}
		user := normalized.User
		userLocked = false // the lock goes with Finish
		res.Finish = func(recorded bool) {
			defer aclUnlockUser(user)
			if o.Done && recorded {
				if err := aclJournalRemove(user); err != nil {
					log.Errorf("modifyCcd: the journal entry of %s cannot be removed: %v", user, err)
				}
			}
		}
		if o.Saved && o.Enforced && o.Released {
			res.Status, res.Message = http.StatusOK, "ccd updated successfully"
			if note != "" {
				res.Message += "; " + note
			}
			return res
		}
		log.Warnf("modifyCcd: the change of %s is not finished (saved %v, enforced %v, released %v): %s", user, o.Saved, o.Enforced, o.Released, o.Reason)
		res.Status, res.Message = http.StatusServiceUnavailable, aclFailureMessage(e, o)
		aclRecoveryKick()
		return res
	}

	if *storageBackend == "kubernetes.secrets" {
		if err := app.secretUpdateCcd(normalized.User, []byte(text)); err != nil {
			log.Errorf("modifyCcd: %v", err)
			return fail(http.StatusUnprocessableEntity, "failed to write ccd", false)
		}
	} else {
		if err := os.MkdirAll(*ccdDir, 0755); err != nil {
			log.Errorf("modifyCcd: create ccd dir: %v", err)
			return fail(http.StatusUnprocessableEntity, "failed to write ccd", false)
		}
		// temporary file and rename: a reader (OpenVPN, the hook) never sees a truncated file
		if err := atomicWriteTemp(filepath.Join(*ccdDir, normalized.User), []byte(text), 0644); err != nil {
			log.Errorf("modifyCcd: write ccd: %v", err)
			return fail(http.StatusUnprocessableEntity, "failed to write ccd", false)
		}
	}

	msg := "ccd updated successfully"
	if publish {
		// a block that went from non-empty to empty is what this very call asked for: it built the new file
		allowDrop := map[string]bool{}
		if len(oldBlock) > 0 && len(newBlock) == 0 {
			allowDrop[normalized.User] = true
		}
		if _, err := publishPolicyManifest(allowDrop); err != nil {
			log.Errorf("modifyCcd: publish the policy manifest after the change of %s: %v", normalized.User, err)
			// the sentence of SPEC.md 3.7 "Answer", character for character; the file is saved, enforcement is not confirmed
			return fail(http.StatusServiceUnavailable, fmt.Sprintf("Saved, but enforcement is not confirmed: %v. %s cannot connect, and the affected addresses are closed, until the VPN server confirms. The panel keeps trying.", err, normalized.User), true)
		}
	}
	if note != "" {
		msg += "; " + note
	}
	res.Status, res.Message, res.Saved = http.StatusOK, msg, true
	return res
}

// aclListSaveMovesBlock: a save with a list after it (len(listAfter) > 0) that changes what the policy block holds, as far as
// the request and the stored state can tell before the file is rendered: another list, or other fixed addresses. It is the
// early form of blockChanged for the list cases C, D and E (never B or F, which have no list after).
func aclListSaveMovesBlock(old ccdOldState, listAfter []ccdAccessEntry, addrs []netip.Addr) bool {
	if len(listAfter) == 0 {
		return false
	}
	if len(old.List) != len(listAfter) {
		return true
	}
	for i := range listAfter {
		if old.List[i] != listAfter[i] {
			return true
		}
	}
	return strings.Join(aclAddrStrings(storedFixedAddrs(old)), ",") != strings.Join(aclAddrStrings(addrs), ",")
}

// unconfirmedAddressNote: a new fixed address for a user without a list is accepted against the panel's own plan when the
// VPN server's plan is not confirmed, and the answer says so (RANGE-SPLIT.md 4.1).
func unconfirmedAddressNote(saved Ccd, old ccdOldState, hasList bool) string {
	plan := activeAddressPlan()
	if plan == nil || hasList {
		return ""
	}
	stored := storedFixedAddrs(old)
	var fresh []string
	for _, s := range []string{saved.ClientAddress, saved.ClientAddressIPv6} {
		if isDynamicAddress(s) {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		known := false
		for _, o := range stored {
			if canonicalAddr(o) == canonicalAddr(a) {
				known = true
			}
		}
		if !known {
			fresh = append(fresh, a.String())
		}
	}
	if len(fresh) == 0 {
		return ""
	}
	if st := serverPlanStatus(plan); st.State == planIncomplete {
		return strings.Join(fresh, ", ") + " not confirmed against the VPN server (" + st.Reason + ")"
	}
	return ""
}

// parseCcdText parses a ccd file. It understands ifconfig-push, ifconfig-ipv6-push,
// push "route ..." and push "route-ipv6 ..." and ignores everything else.
func parseCcdText(username, text string) Ccd {
	ccd := Ccd{
		User:              username,
		ClientAddress:     ccdDynamicAddress,
		ClientAddressIPv6: ccdDynamicAddress,
		CustomRoutes:      []ccdRoute{},
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		switch fields[0] {
		case "ifconfig-push":
			if len(fields) >= 2 {
				ccd.ClientAddress = fields[1]
			}
		case "ifconfig-ipv6-push":
			if len(fields) >= 2 {
				addr, _, _ := strings.Cut(fields[1], "/")
				ccd.ClientAddressIPv6 = addr
			}
		case "push":
			if route, ok := parseCcdPushRoute(line); ok {
				ccd.CustomRoutes = append(ccd.CustomRoutes, route)
			}
		}
	}

	return ccd
}

// parseCcdPushRoute parses `push "route ADDR MASK" # description` and
// `push "route-ipv6 ADDR/BITS" # description` lines.
func parseCcdPushRoute(line string) (ccdRoute, bool) {
	start := strings.IndexAny(line, `"'`)
	if start < 0 {
		return ccdRoute{}, false
	}
	quote := line[start]
	length := strings.IndexByte(line[start+1:], quote)
	if length < 0 {
		return ccdRoute{}, false
	}
	inner := strings.Fields(line[start+1 : start+1+length])
	tail := strings.TrimSpace(line[start+1+length+1:])

	description := ""
	if strings.HasPrefix(tail, "#") || strings.HasPrefix(tail, ";") {
		description = strings.TrimSpace(tail[1:])
	}

	if len(inner) < 2 {
		return ccdRoute{}, false
	}

	switch inner[0] {
	case "route":
		mask := "255.255.255.255"
		if len(inner) >= 3 {
			mask = inner[2]
		}
		return ccdRoute{Address: inner[1], Mask: mask, Description: description}, true
	case "route-ipv6":
		addr, bits, ok := strings.Cut(inner[1], "/")
		if !ok {
			bits = "128"
		}
		return ccdRoute{Address: addr, Mask: bits, Description: description}, true
	}

	return ccdRoute{}, false
}

// validateCcd checks a ccd received from the API and returns its normalized form.
// Syntax and range checks go first, uniqueness of static addresses is checked last.
func validateCcd(ccd Ccd) (Ccd, error) {
	out, _, err := validateCcdFull(ccd)
	return out, err
}

// validateCcdFull is validateCcd that also returns the old state it read, for the caller that writes the file. The old
// state is read once the user name is known to be safe, and an error of that read ends the call before any other check
// (ccdStateError, HTTP 503).
func validateCcdFull(ccd Ccd) (Ccd, ccdOldState, error) {
	return validateCcdFullCap(ccd, readAclCapability)
}

// validateCcdFullCap is validateCcdFull with the reader of the capability file given by the caller. A caller that decides
// on the capability itself (modifyCcdOutcome, the case B gate) passes one memoized reader, so that the validation and the
// decision use the same single read.
func validateCcdFullCap(ccd Ccd, capab func() aclCapability) (Ccd, ccdOldState, error) {
	if err := validateUsername(ccd.User); err != nil {
		return Ccd{}, ccdOldState{}, err
	}
	if err := checkCcdUser(ccd.User); err != nil {
		return Ccd{}, ccdOldState{}, err
	}
	old, err := readCcdOldState(ccd.User)
	if err != nil {
		return Ccd{}, ccdOldState{}, err
	}
	out, err := validateCcdAgainstCap(ccd, old, capab)
	if err != nil {
		return Ccd{}, ccdOldState{}, err
	}
	return out, old, nil
}

func validateCcdAgainst(ccd Ccd, old ccdOldState) (Ccd, error) {
	return validateCcdAgainstCap(ccd, old, readAclCapability)
}

func validateCcdAgainstCap(ccd Ccd, old ccdOldState, capabilityOf func() aclCapability) (Ccd, error) {
	out := Ccd{User: ccd.User, CustomRoutes: []ccdRoute{}}

	var staticAddrs []netip.Addr

	v4, err := normalizeClientAddressIPv4(ccd.ClientAddress)
	if err != nil {
		return Ccd{}, err
	}
	out.ClientAddress = ccdDynamicAddress
	if v4.IsValid() {
		out.ClientAddress = v4.String()
		staticAddrs = append(staticAddrs, v4)
	}

	v6, err := normalizeClientAddressIPv6(ccd.ClientAddressIPv6)
	if err != nil {
		return Ccd{}, err
	}
	out.ClientAddressIPv6 = ccdDynamicAddress
	if v6.IsValid() {
		out.ClientAddressIPv6 = v6.String()
		staticAddrs = append(staticAddrs, v6)
	}

	for _, route := range ccd.CustomRoutes {
		normalized, err := normalizeCcdRoute(route)
		if err != nil {
			return Ccd{}, err
		}
		out.CustomRoutes = append(out.CustomRoutes, normalized)
	}

	// the access list: the one in the request, or, when the request leaves it out (absent or null), the stored one.
	// Validation runs on the whole object, so a stored list holds a user's address in place even for an old client.
	var listAfter []ccdAccessEntry
	if ccd.AccessList != nil {
		list, err := normalizeAccessList(*ccd.AccessList) // V1 to V7
		if err != nil {
			return Ccd{}, err
		}
		out.AccessList = &list
		listAfter = list
	} else {
		if old.ListErr != nil {
			// a damaged list line is an error and the save does not rewrite the file (H2)
			return Ccd{}, ccdStateError{ccd.User, old.ListErr}
		}
		listAfter = old.List
	}
	if len(listAfter) > 0 {
		if !v4.IsValid() { // V8
			return Ccd{}, aclValidationError("An access list needs a static IPv4 address. Set ClientAddress or remove the access list")
		}
		if ovpnNetworkV6.IsValid() && !v6.IsValid() { // V9
			return Ccd{}, aclValidationError("An access list needs a static IPv6 address on this server. Set ClientAddressIPv6 or remove the access list")
		}
		capab := capabilityOf()
		if capab.State == "unsupported" || capab.State == "unreadable" { // V12
			return Ccd{}, aclValidationError("Access lists cannot be enforced on this server: %s. Nothing was changed", capab.Reason)
		}
		// the case B gate, the refusal half: a list that is added or kept in a save that changes the policy block cannot be
		// enforced by a VPN server that never published acl-capability. This comes before V10, whose sentence names the
		// address plan and not the missing support. The authoritative check is in modifyCcdOutcome, on the same read.
		if capab.State == "absent" && aclChangeProtocol && aclListSaveMovesBlock(old, listAfter, staticAddrs) {
			return Ccd{}, inputError{aclNoSupportMessage}
		}
	}
	// V10: the rules FA1 to FA4 of the address plan
	if err := checkAddressPlanRules(ccd.User, staticAddrs, storedFixedAddrs(old), len(listAfter) > 0, len(listAfter) > 0 && len(old.List) == 0); err != nil {
		return Ccd{}, err
	}

	if len(staticAddrs) > 0 {
		inUse, err := staticAddressesInUse(ccd.User)
		if err != nil {
			log.Errorf("checking static addresses for user %s: %v", ccd.User, err)
			return Ccd{}, errors.New("cannot verify that the static address is not assigned to another user")
		}
		for _, addr := range staticAddrs {
			if owner, taken := inUse[canonicalAddr(addr)]; taken {
				log.Warnf("IP %s already assigned to user %s", addr, owner)
				field := "ClientAddress"
				if addr.Is6() {
					field = "ClientAddressIPv6"
				}
				return Ccd{}, fmt.Errorf("%s \"%s\" already assigned to another user", field, addr)
			}
		}
	}

	return out, nil
}

func isDynamicAddress(s string) bool {
	return s == "" || strings.EqualFold(s, ccdDynamicAddress)
}

// normalizeClientAddressIPv4 returns the zero Addr for "dynamic".
func normalizeClientAddressIPv4(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if isDynamicAddress(s) {
		return netip.Addr{}, nil
	}

	if !ovpnNetworkV4.IsValid() {
		return netip.Addr{}, errors.New("OpenVPN IPv4 network (--ovpn.network) is not configured")
	}

	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("ClientAddress \"%s\" is not a valid IPv4 address", s)
	}

	network := ovpnNetworkV4
	switch {
	case !network.Contains(addr):
		return netip.Addr{}, fmt.Errorf("ClientAddress \"%s\" does not belong to the OpenVPN network %s", s, network)
	case addr == network.Addr():
		return netip.Addr{}, fmt.Errorf("ClientAddress \"%s\" is the network address of %s", s, network)
	case addr == ipv4Broadcast(network):
		return netip.Addr{}, fmt.Errorf("ClientAddress \"%s\" is the broadcast address of %s", s, network)
	}
	if err := checkOvpnServerAddr("ClientAddress", s, addr, network); err != nil {
		return netip.Addr{}, err
	}

	return addr, nil
}

// checkOvpnServerAddr rejects the tunnel address of an OpenVPN server. The addresses come from
// the management interfaces ("state"), so a server with its own address (e.g. "ifconfig" of a
// tap server) is protected as well; while no address of this family is known, network+1 is
// assumed, the address OpenVPN takes with --server / --server-ipv6.
func checkOvpnServerAddr(field, s string, addr netip.Addr, network netip.Prefix) error {
	server, familyKnown := lookupOvpnServerAddr(addr)
	switch {
	case server != "":
		return fmt.Errorf("%s \"%s\" is the address of the OpenVPN server %q", field, s, server)
	case !familyKnown && addr == serverAddress(network):
		return fmt.Errorf("%s \"%s\" is reserved for the OpenVPN server", field, s)
	}
	return nil
}

// normalizeClientAddressIPv6 returns the zero Addr for "dynamic".
func normalizeClientAddressIPv6(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if isDynamicAddress(s) {
		return netip.Addr{}, nil
	}

	if !ovpnNetworkV6.IsValid() {
		return netip.Addr{}, fmt.Errorf("ClientAddressIPv6 \"%s\": IPv6 is not enabled on this server (--ovpn.network.ipv6 is not set)", s)
	}

	network := ovpnNetworkV6

	addrStr, bitsStr, hasBits := strings.Cut(s, "/")
	if hasBits {
		bits, err := parseIPv6PrefixLen(bitsStr)
		if err != nil || bits != network.Bits() {
			return netip.Addr{}, fmt.Errorf("ClientAddressIPv6 \"%s\": prefix length must be omitted or equal to /%d", s, network.Bits())
		}
	}

	addr, err := netip.ParseAddr(addrStr)
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("ClientAddressIPv6 \"%s\" is not a valid IPv6 address", s)
	}

	switch {
	case !network.Contains(addr):
		return netip.Addr{}, fmt.Errorf("ClientAddressIPv6 \"%s\" does not belong to the OpenVPN IPv6 network %s", s, network)
	case addr == network.Addr():
		return netip.Addr{}, fmt.Errorf("ClientAddressIPv6 \"%s\" is the network address of %s", s, network)
	}
	if err := checkOvpnServerAddr("ClientAddressIPv6", s, addr, network); err != nil {
		return netip.Addr{}, err
	}

	return addr, nil
}

// normalizeCcdRoute validates a route and converts it to canonical form:
// IPv4 -> dotted netmask, IPv6 -> prefix length; "fd00:1::/64" with an empty Mask
// becomes Address "fd00:1::", Mask "64".
func normalizeCcdRoute(route ccdRoute) (ccdRoute, error) {
	addrStr := strings.TrimSpace(route.Address)
	maskStr := strings.TrimSpace(route.Mask)
	description := strings.TrimSpace(route.Description)

	if strings.IndexFunc(description, unicode.IsControl) >= 0 {
		return ccdRoute{}, fmt.Errorf("CustomRoute.Description for \"%s\" must not contain line breaks or control characters", addrStr)
	}

	var addr netip.Addr
	cidrBits := -1
	if strings.Contains(addrStr, "/") {
		prefix, err := netip.ParsePrefix(addrStr)
		if err != nil {
			return ccdRoute{}, fmt.Errorf("CustomRoute.Address \"%s\" must be a valid IP address or network in CIDR notation", addrStr)
		}
		addr = prefix.Addr()
		cidrBits = prefix.Bits()
	} else {
		var err error
		addr, err = netip.ParseAddr(addrStr)
		if err != nil {
			return ccdRoute{}, fmt.Errorf("CustomRoute.Address \"%s\" must be a valid IP address", addrStr)
		}
	}
	if addr.Zone() != "" {
		return ccdRoute{}, fmt.Errorf("CustomRoute.Address \"%s\" must not contain a zone", addrStr)
	}

	var bits int
	if addr.Is4() {
		if maskStr != "" {
			b, err := parseIPv4Netmask(maskStr)
			if err != nil {
				return ccdRoute{}, fmt.Errorf("CustomRoute.Mask \"%s\" must be a valid IPv4 netmask, e.g. 255.255.255.0", maskStr)
			}
			if cidrBits >= 0 && b != cidrBits {
				return ccdRoute{}, fmt.Errorf("CustomRoute.Mask \"%s\" conflicts with the prefix length in Address \"%s\"", maskStr, addrStr)
			}
			bits = b
		} else if cidrBits >= 0 {
			bits = cidrBits
		} else {
			return ccdRoute{}, fmt.Errorf("CustomRoute.Mask for \"%s\" must be a valid IPv4 netmask, e.g. 255.255.255.0", addrStr)
		}
	} else {
		if maskStr != "" {
			b, err := parseIPv6PrefixLen(maskStr)
			if err != nil {
				return ccdRoute{}, fmt.Errorf("CustomRoute.Mask \"%s\" must be an IPv6 prefix length between 0 and 128", maskStr)
			}
			if cidrBits >= 0 && b != cidrBits {
				return ccdRoute{}, fmt.Errorf("CustomRoute.Mask \"%s\" conflicts with the prefix length in Address \"%s\"", maskStr, addrStr)
			}
			bits = b
		} else if cidrBits >= 0 {
			bits = cidrBits
		} else {
			return ccdRoute{}, fmt.Errorf("CustomRoute.Mask for \"%s\" must be an IPv6 prefix length between 0 and 128", addrStr)
		}
	}

	network := netip.PrefixFrom(addr, bits).Masked()
	if network.Addr() != addr {
		return ccdRoute{}, fmt.Errorf("CustomRoute.Address \"%s\" has host bits set for prefix length /%d (did you mean %s?)", addr, bits, network.Addr())
	}

	if addr.Is4() {
		return ccdRoute{Address: addr.String(), Mask: ipv4Netmask(bits), Description: description}, nil
	}
	return ccdRoute{Address: addr.String(), Mask: strconv.Itoa(bits), Description: description}, nil
}

// canonicalAddr makes addresses comparable regardless of their textual form.
func canonicalAddr(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}

// checkStaticAddressIsFree reports whether staticAddress (IPv4 or IPv6) is not
// assigned statically to any user other than username.
func checkStaticAddressIsFree(staticAddress string, username string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(staticAddress))
	if err != nil {
		return false
	}

	inUse, err := staticAddressesInUse(username)
	if err != nil {
		log.Error(err)
		return false
	}

	if owner, taken := inUse[canonicalAddr(addr)]; taken {
		log.Warnf("IP %s already assigned to user %s", staticAddress, owner)
		return false
	}
	return true
}

// staticAddressesInUse returns the static client addresses of both families
// assigned to users other than username, mapped to their owner.
func staticAddressesInUse(username string) (map[netip.Addr]string, error) {
	inUse, err := staticAddressesInUseFiles(username)
	if err != nil {
		return nil, err
	}
	// an address of a user whose retirement is still open is not free (SPEC.md section 5, "The reservation outlives the user until T6")
	aclRetireAddressesInUse(inUse, username)
	return inUse, nil
}

func staticAddressesInUseFiles(username string) (map[netip.Addr]string, error) {
	inUse := map[netip.Addr]string{}

	add := func(ccd Ccd) {
		for _, s := range []string{ccd.ClientAddress, ccd.ClientAddressIPv6} {
			if isDynamicAddress(s) {
				continue
			}
			if addr, err := netip.ParseAddr(s); err == nil {
				inUse[canonicalAddr(addr)] = ccd.User
			}
		}
	}

	if *storageBackend == "kubernetes.secrets" {
		if app.KubeClient == nil {
			return nil, errors.New("kubernetes client is not initialized")
		}

		// the same secrets updateCcdOnDisk writes to the ccd dir of OpenVPN
		labelSelector := fmt.Sprintf("%s=,%s=%s", labelKeyIndexTxt, labelKeyType, labelValueClientAuth)

		secrets, err := app.secretsGetByLabels(labelSelector)
		if err != nil {
			return nil, err
		}

		for _, secret := range secrets.Items {
			otherUser := secret.Labels[labelKeyName]
			// rotated and deleted certificates keep a copy of the ccd
			if otherUser == username || secret.Labels["revokedForever"] == "true" {
				continue
			}
			dataCCD, ok := secret.Data["ccd"]
			if !ok || len(dataCCD) == 0 {
				continue
			}
			add(parseCcdText(otherUser, string(dataCCD)))
		}
		return inUse, nil
	}

	entries, err := os.ReadDir(*ccdDir)
	if errors.Is(err, fs.ErrNotExist) {
		return inUse, nil
	}
	if err != nil {
		return nil, err
	}

	for _, entry := range entries {
		if entry.Name() == username || entry.IsDir() || strings.HasPrefix(entry.Name(), "+") {
			continue
		}
		if !entry.Type().IsRegular() && entry.Type()&fs.ModeSymlink == 0 {
			continue
		}
		content, err := os.ReadFile(filepath.Join(*ccdDir, entry.Name()))
		if err != nil {
			// a file that cannot be read is an error, not a skip (SPEC.md section 2, H2)
			return nil, fmt.Errorf("checking static addresses: %w", err)
		}
		add(parseCcdText(entry.Name(), string(content)))
	}

	return inUse, nil
}
