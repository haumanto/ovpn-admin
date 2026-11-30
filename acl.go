package main

// Per-user network access list (v0.2.0, SPEC.md section 1): list lines in the ccd file, the policy block and its
// hash, the policy manifest `+ovpn-acl-manifest`, and the capability file of the VPN server.
//
// What this file does NOT do: it builds no firewall rule and queues nothing. The rule script, the hook and the
// watcher belong to other cards. The panel only stores the list and publishes what it stored.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

const (
	aclMarker        = "ovpn-admin-acl"
	aclListLinePfx   = "# ovpn-admin-acl allow "
	aclMaxEntries    = 64
	aclMaxDescRunes  = 120
	aclManifestName  = "+ovpn-acl-manifest"
	aclManifestHead  = "ovpn-acl-manifest 1"
	aclTmpPrefix     = "+tmp-"
	aclCapabilityTxt = "acl-capability"
)

// ccdAccessEntry is one line of the access list: a canonical network and a free text.
type ccdAccessEntry struct {
	Network     string `json:"Network"`
	Description string `json:"Description"`
}

// ---------------------------------------------------------------------------------------------------------------
// the policy block (SPEC.md section 1)

// aclBlank: an empty line or a line of spaces and tabs only.
func aclBlank(line string) bool { return strings.Trim(line, " \t") == "" }

// policyBlockLines is the policy block of a ccd text: every line, in file order, except blank lines, route pushes and
// comment lines (first non-blank character # or ;) that do not contain "ovpn-admin-acl". The lines are kept as they
// are in the file.
func policyBlockLines(text string) []string {
	var block []string
	for _, line := range strings.Split(text, "\n") {
		if aclBlank(line) {
			continue
		}
		first := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(first, `push "route `) || strings.HasPrefix(first, `push "route-ipv6 `) {
			continue
		}
		if (first[0] == '#' || first[0] == ';') && !strings.Contains(line, aclMarker) {
			continue
		}
		block = append(block, line)
	}
	return block
}

// policyBlockHash is the SHA-256 of the lines of a block, each ended by one line feed (hex, lower case).
func policyBlockHash(block []string) string {
	h := sha256.New()
	for _, line := range block {
		h.Write([]byte(line))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ---------------------------------------------------------------------------------------------------------------
// list lines

func accessListLine(e ccdAccessEntry) string {
	line := aclListLinePfx + e.Network
	if e.Description != "" {
		line += " # " + e.Description
	}
	return line
}

// appendAccessList appends the list lines after the rendered template text. Never done by the template.
func appendAccessList(text string, list []ccdAccessEntry) string {
	if len(list) == 0 {
		return text
	}
	var b strings.Builder
	b.WriteString(text)
	if text != "" && !strings.HasSuffix(text, "\n") {
		b.WriteByte('\n')
	}
	for _, e := range list {
		b.WriteString(accessListLine(e))
		b.WriteByte('\n')
	}
	return b.String()
}

func descriptionOK(desc string) bool {
	return strings.IndexFunc(desc, unicode.IsControl) < 0 && utf8.RuneCountInString(desc) <= aclMaxDescRunes
}

// parseAccessLine parses one stored list line. The format is exact: the three literal tokens at the start of the line,
// a canonical CIDR, and an optional " # " description. Anything else is not a list line.
func parseAccessLine(line string) (ccdAccessEntry, bool) {
	rest, ok := strings.CutPrefix(line, aclListLinePfx)
	if !ok {
		return ccdAccessEntry{}, false
	}
	cidr, desc := rest, ""
	if i := strings.Index(rest, " # "); i >= 0 {
		cidr, desc = rest[:i], rest[i+3:]
		if desc == "" || desc != strings.TrimSpace(desc) || !descriptionOK(desc) {
			return ccdAccessEntry{}, false
		}
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() || prefix.Bits() == 0 ||
		prefix.Masked() != prefix || prefix.String() != cidr {
		return ccdAccessEntry{}, false
	}
	return ccdAccessEntry{Network: cidr, Description: desc}, true
}

// parseCcdAccessList reads the list of a ccd text. A comment line that mentions the marker, or any other line of the
// policy block that mentions it, must be a well-formed list line: a damaged line is an error, never "no list" (H2).
// The stored list is held to the API rules V3, V4 and V5 as well.
func parseCcdAccessList(text string) ([]ccdAccessEntry, error) {
	list := []ccdAccessEntry{}
	seen := map[string]bool{}
	for _, line := range policyBlockLines(text) {
		if !strings.Contains(line, aclMarker) {
			continue
		}
		e, ok := parseAccessLine(line)
		if !ok {
			return nil, errors.New("damaged access list line")
		}
		if seen[e.Network] {
			return nil, errors.New("access list entry listed twice")
		}
		seen[e.Network] = true
		list = append(list, e)
	}
	if len(list) > aclMaxEntries {
		return nil, errors.New("access list holds too many entries")
	}
	return list, nil
}

// classifyPolicyBlock is the class of a block, SPEC.md section 1: u unrestricted, r restricted, x broken. Only the
// structural part: the checks that need the server's address plan are the rule script's.
func classifyPolicyBlock(block []string) (class byte, reason string) {
	mentioned := false
	for _, line := range block {
		if strings.Contains(line, aclMarker) {
			mentioned = true
			break
		}
	}
	if !mentioned {
		return 'u', ""
	}
	lists, pushes, pushes6 := 0, 0, 0
	seen := map[string]bool{}
	for _, line := range block {
		if strings.Contains(line, aclMarker) {
			e, ok := parseAccessLine(line)
			if !ok {
				return 'x', "damaged access list line"
			}
			if seen[e.Network] {
				return 'x', "access list entry listed twice"
			}
			seen[e.Network] = true
			lists++
			continue
		}
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 2 && fields[0] == "ifconfig-push":
			if a, err := netip.ParseAddr(fields[1]); err != nil || !a.Is4() {
				return 'x', "ifconfig-push is not an IPv4 address"
			}
			pushes++
		case len(fields) >= 2 && fields[0] == "ifconfig-ipv6-push":
			addr, _, _ := strings.Cut(fields[1], "/")
			if a, err := netip.ParseAddr(addr); err != nil || !a.Is6() || a.Is4In6() {
				return 'x', "ifconfig-ipv6-push is not an IPv6 address"
			}
			pushes6++
		default:
			return 'x', "a directive other than an address and list lines"
		}
	}
	switch {
	case lists > aclMaxEntries:
		return 'x', "access list holds too many entries"
	case pushes != 1:
		return 'x', "an access list needs exactly one ifconfig-push"
	case pushes6 > 1:
		return 'x', "more than one ifconfig-ipv6-push"
	}
	return 'r', ""
}

// ---------------------------------------------------------------------------------------------------------------
// API list: V1 to V7 (V8, V9, V12 and V10 need the rest of the save, see ccd.go)

func aclValidationError(format string, a ...any) error { return inputError{fmt.Sprintf(format, a...)} }

// normalizeAccessList validates a list received from the API and returns it in canonical form, order kept.
// Messages are the ones of SPEC.md section 2, word for word.
func normalizeAccessList(in []ccdAccessEntry) ([]ccdAccessEntry, error) {
	if len(in) > aclMaxEntries {
		return nil, aclValidationError("AccessList may hold at most %d networks", aclMaxEntries)
	}
	seen := map[netip.Prefix]bool{}
	out := make([]ccdAccessEntry, 0, len(in))
	for _, e := range in {
		raw := strings.TrimSpace(e.Network)
		prefix, err := parseAccessNetwork(raw)
		if err != nil {
			return nil, err
		}
		// V6: the routes rule for control characters (the raw text, a trailing line break counts), then the length
		if strings.IndexFunc(e.Description, unicode.IsControl) >= 0 {
			return nil, aclValidationError("AccessList.Description for \"%s\" must be one line of at most %d characters", raw, aclMaxDescRunes)
		}
		desc := strings.TrimSpace(e.Description)
		if utf8.RuneCountInString(desc) > aclMaxDescRunes {
			return nil, aclValidationError("AccessList.Description for \"%s\" must be one line of at most %d characters", raw, aclMaxDescRunes)
		}
		// V7
		if prefix.Addr().Is6() && !ovpnNetworkV6.IsValid() {
			return nil, aclValidationError("AccessList.Network \"%s\": IPv6 is not enabled on this server", raw)
		}
		// V4
		if seen[prefix] {
			return nil, aclValidationError("AccessList.Network \"%s\" is listed twice", raw)
		}
		seen[prefix] = true
		out = append(out, ccdAccessEntry{Network: prefix.String(), Description: desc})
	}
	return out, nil
}

// parseAccessNetwork is V1 to V3: an IPv4 or IPv6 network in CIDR notation or a single address (stored as /32 or /128).
func parseAccessNetwork(raw string) (netip.Prefix, error) {
	v1 := aclValidationError("AccessList.Network \"%s\" must be an IPv4 or IPv6 network in CIDR notation or a single address", raw)
	if raw == "" || strings.ContainsAny(raw, "% \t\r\n") {
		return netip.Prefix{}, v1
	}
	var prefix netip.Prefix
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, v1
		}
		prefix = p
	} else {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Prefix{}, v1
		}
		prefix = netip.PrefixFrom(a, a.BitLen())
	}
	if prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
		return netip.Prefix{}, v1
	}
	// V2
	if masked := prefix.Masked(); masked != prefix {
		return netip.Prefix{}, aclValidationError("AccessList.Network \"%s\" has host bits set (did you mean %s?)", raw, masked)
	}
	// V3
	if prefix.Bits() == 0 {
		return netip.Prefix{}, aclValidationError("AccessList.Network \"%s\" would allow everything. Remove the access list instead", raw)
	}
	return prefix, nil
}

// ---------------------------------------------------------------------------------------------------------------
// the capability file of the VPN server (V12)

// aclCapability is what the panel reads from <queue directory>/acl-capability.
//
// ASSUMED FORMAT, the spec names the file and the words but not the layout (SPEC.md 3.5 step 2): the first line that is
// not a key=value line is `ok` or `unsupported: <reason>`; a line `boot=<id>` carries the boot id.
type aclCapability struct {
	State  string // "ok", "unsupported", "absent", "unreadable"
	Reason string
	Boot   string
}

func aclCapabilityPath() string {
	dir := banControlDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, aclCapabilityTxt)
}

func readAclCapability() aclCapability {
	path := aclCapabilityPath()
	if path == "" {
		return aclCapability{State: "absent", Reason: "no state directory is configured"}
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return aclCapability{State: "absent", Reason: "the VPN server has not published acl-capability"}
	}
	if err != nil {
		return aclCapability{State: "unreadable", Reason: "acl-capability cannot be read: " + err.Error()}
	}
	c := aclCapability{}
	status := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "boot="):
			c.Boot = strings.TrimPrefix(line, "boot=")
		case status == "" && !strings.Contains(line, "="):
			status = line
		}
	}
	switch {
	case status == "ok":
		c.State = "ok"
	case status == "unsupported" || strings.HasPrefix(status, "unsupported:"):
		c.State = "unsupported"
		c.Reason = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(status, "unsupported"), ":"))
		if c.Reason == "" {
			c.Reason = "no reason given"
		}
	default:
		// a file that is there and not understood is not "ok"
		c.State = "unreadable"
		c.Reason = "acl-capability is not understood"
	}
	return c
}

// ---------------------------------------------------------------------------------------------------------------
// the policy manifest (SPEC.md section 1, "The policy manifest")

type aclHold struct {
	Name   string
	Change string
	Addrs  []string
}

type manifestEntry struct {
	Name string
	Hash string
}

type policyManifest struct {
	Serial  uint64
	Files   []string
	Holds   []aclHold
	Entries []manifestEntry
}

// renderManifest writes the manifest text. Order: version, serial, every file line sorted by name, every hold line
// sorted by name, every entry line sorted by name, `end <count> <sha256 of every byte before it>`.
func renderManifest(m policyManifest) []byte {
	files := append([]string(nil), m.Files...)
	sort.Strings(files)
	holds := append([]aclHold(nil), m.Holds...)
	sort.Slice(holds, func(i, j int) bool { return holds[i].Name < holds[j].Name })
	entries := append([]manifestEntry(nil), m.Entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	var b bytes.Buffer
	b.WriteString(aclManifestHead + "\n")
	fmt.Fprintf(&b, "serial %d\n", m.Serial)
	for _, f := range files {
		fmt.Fprintf(&b, "file %s\n", f)
	}
	for _, h := range holds {
		fmt.Fprintf(&b, "hold %s %s", h.Name, h.Change)
		for _, a := range h.Addrs {
			b.WriteString(" " + a)
		}
		b.WriteByte('\n')
	}
	for _, e := range entries {
		fmt.Fprintf(&b, "entry %s %s\n", e.Name, e.Hash)
	}
	sum := sha256.Sum256(b.Bytes())
	fmt.Fprintf(&b, "end %d %s\n", len(entries), hex.EncodeToString(sum[:]))
	return b.Bytes()
}

// parseManifest accepts only a complete manifest: the version line, a serial, a correct `end` line that is the last
// line and covers every byte before it, as many entries as `end` says, and a `file` line for every entry. Anything
// else is not a manifest.
func parseManifest(data []byte) (policyManifest, error) {
	var m policyManifest
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return m, errors.New("no final line feed")
	}
	endPos := bytes.LastIndex(data[:len(data)-1], []byte("\n")) + 1 // start of the last line
	last := strings.TrimSuffix(string(data[endPos:]), "\n")
	fields := strings.Fields(last)
	if len(fields) != 3 || fields[0] != "end" {
		return m, errors.New("no end line")
	}
	count, err := strconv.Atoi(fields[1])
	if err != nil || count < 0 {
		return m, errors.New("end line: bad count")
	}
	sum := sha256.Sum256(data[:endPos])
	if hex.EncodeToString(sum[:]) != fields[2] {
		return m, errors.New("end line: hash does not match")
	}

	sc := bufio.NewScanner(bytes.NewReader(data[:endPos]))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	n := 0
	files := map[string]bool{}
	names := map[string]bool{}
	for sc.Scan() {
		line := sc.Text()
		n++
		f := strings.Fields(line)
		switch {
		case n == 1:
			if line != aclManifestHead {
				return m, errors.New("wrong first line")
			}
		case n == 2:
			if len(f) != 2 || f[0] != "serial" {
				return m, errors.New("no serial line")
			}
			s, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				return m, errors.New("bad serial")
			}
			m.Serial = s
		case len(f) == 2 && f[0] == "file":
			if files[f[1]] {
				return m, errors.New("file listed twice")
			}
			files[f[1]] = true
			m.Files = append(m.Files, f[1])
		case len(f) >= 3 && f[0] == "hold":
			m.Holds = append(m.Holds, aclHold{Name: f[1], Change: f[2], Addrs: append([]string(nil), f[3:]...)})
		case len(f) == 3 && f[0] == "entry":
			if names[f[1]] {
				return m, errors.New("entry listed twice")
			}
			names[f[1]] = true
			m.Entries = append(m.Entries, manifestEntry{Name: f[1], Hash: f[2]})
		default:
			return m, fmt.Errorf("line %d not understood", n)
		}
	}
	if n < 2 {
		return m, errors.New("too short")
	}
	if len(m.Entries) != count {
		return m, errors.New("end line: entry count differs")
	}
	for _, e := range m.Entries {
		if !files[e.Name] {
			return m, fmt.Errorf("entry %s has no file line", e.Name)
		}
	}
	return m, nil
}

// manifestMutex serialises publications. The serial goes up by one under it.
var manifestMutex sync.Mutex

func manifestPath() string { return filepath.Join(*ccdDir, aclManifestName) }

// policyUsers are the current users: every certificate of index.txt that is not a server certificate and not retired.
// index.txt is read with its error: an index that cannot be read says nothing about who the users are.
func policyUsers() ([]string, error) {
	data, err := os.ReadFile(*indexTxtPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read the certificate index: %w", err)
	}
	users := policyUsersFromIndexText(string(data))
	// Kubernetes backend: the users of the current Secrets and of the open rotations (kubeReconcile). A user whose rotation
	// stopped before the new certificate exists has no current line in the index; the retired Secret still holds its policy and
	// its reservation (SPEC.md section 5, K1, Rev 3 R3-6), so the name stays a policy user
	have := map[string]bool{}
	for _, u := range users {
		have[u] = true
	}
	for _, u := range kubePendingRotationUsers() {
		if !have[u] && validateLegacyUsername(u) == nil {
			users = append(users, u)
		}
	}
	sort.Strings(users)
	return users, nil
}

// policyUsersFromIndexText is the rule of policyUsers on the text of an index.txt.
func policyUsersFromIndexText(text string) []string {
	seen := map[string]bool{}
	var users []string
	for _, line := range indexTxtParser(text) {
		if isServerCertificate(line) || strings.Contains(line.Identity, "REVOKED") {
			continue
		}
		if validateLegacyUsername(line.Identity) != nil || seen[line.Identity] {
			continue
		}
		seen[line.Identity] = true
		users = append(users, line.Identity)
	}
	sort.Strings(users)
	return users
}

// policyPass is one complete reading of the ccd directory for the current users.
type policyPass struct {
	files   []string            // current users that have a regular file
	blocks  map[string][]string // policy block per file
	entries []manifestEntry     // users whose block is not empty
}

// readPolicyPass reads the ccd file of every current user. A file that cannot be read, or that is not a regular file,
// makes the pass incomplete: it returns an error and no manifest may be published from it.
func readPolicyPass() (*policyPass, error) {
	users, err := policyUsers()
	if err != nil {
		return nil, err
	}
	pass := &policyPass{blocks: map[string][]string{}}
	for _, name := range users {
		path := filepath.Join(*ccdDir, name)
		fi, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read the ccd file of %s: %w", name, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("the ccd file of %s is not a regular file", name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read the ccd file of %s: %w", name, err)
		}
		block := policyBlockLines(string(data))
		pass.files = append(pass.files, name)
		pass.blocks[name] = block
		if len(block) > 0 {
			pass.entries = append(pass.entries, manifestEntry{Name: name, Hash: policyBlockHash(block)})
		}
	}
	return pass, nil
}

// manifestReadError: the manifest file exists and could not be read (not "invalid", not "absent").
type manifestReadError struct{ err error }

func (e manifestReadError) Error() string { return "cannot read the manifest: " + e.err.Error() }
func (e manifestReadError) Unwrap() error { return e.err }

// readManifestFile reads the published manifest. present=false: the store answered that there is none. An invalid file
// is returned as present with err set, together with whatever serial can be salvaged.
func readManifestFile() (m policyManifest, present bool, salvaged uint64, err error) {
	data, rerr := os.ReadFile(manifestPath())
	if errors.Is(rerr, fs.ErrNotExist) {
		return m, false, 0, nil
	}
	if rerr != nil {
		return m, true, 0, manifestReadError{rerr}
	}
	m, perr := parseManifest(data)
	if perr == nil {
		return m, true, m.Serial, nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "serial" {
			if s, e := strconv.ParseUint(f[1], 10, 64); e == nil && s > salvaged {
				salvaged = s
			}
		}
	}
	return m, true, salvaged, fmt.Errorf("the manifest on disk is not valid: %w", perr)
}

// publishPolicyManifest publishes the manifest from a complete pass of the ccd directory.
//
//   - allowDrop names users whose block went from non-empty to empty because the same API call asked for it.
//   - It refuses to publish, leaving the previous manifest as it is, when the pass is incomplete or when a current
//     user's block went from non-empty to empty without such a request (the policy-drop guard).
//   - When nothing but the serial would differ, it publishes nothing and returns the serial in force.
//   - Open `hold` lines of the previous manifest are carried over untouched, unless edit (the change protocol, aclproto.go) changes them.
func publishPolicyManifest(allowDrop map[string]bool) (uint64, error) {
	return publishPolicyManifestHolds(allowDrop, nil)
}

// publishPolicyManifestHolds is publishPolicyManifest with the one thing the change protocol of SPEC.md 3.7 needs: edit
// receives the hold lines in force (a copy) and returns the hold lines to publish. A hold line enters the manifest in C2
// and leaves it only in C7 or in an abort. A nil edit carries them over untouched.
func publishPolicyManifestHolds(allowDrop map[string]bool, edit func([]aclHold) []aclHold) (uint64, error) {
	manifestMutex.Lock()
	defer manifestMutex.Unlock()

	pass, err := readPolicyPass()
	if err != nil {
		return 0, err
	}
	prev, prevPresent, salvaged, prevErr := readManifestFile()
	var mre manifestReadError
	if errors.As(prevErr, &mre) {
		// the old manifest cannot be read at all: its serial and its holds are unknown, so nothing is written over it
		return 0, prevErr
	}
	var holds []aclHold
	if prevPresent && prevErr == nil {
		holds = prev.Holds
		now := map[string]bool{}
		for _, e := range pass.entries {
			now[e.Name] = true
		}
		current := map[string]bool{}
		users, uerr := policyUsers()
		if uerr != nil {
			return 0, uerr
		}
		for _, u := range users {
			current[u] = true
		}
		var dropped []string
		for _, e := range prev.Entries {
			if current[e.Name] && !now[e.Name] && !allowDrop[e.Name] {
				dropped = append(dropped, e.Name)
			}
		}
		if len(dropped) > 0 {
			sort.Strings(dropped)
			return 0, fmt.Errorf("refused: the policy of %s would go from non-empty to empty and no request asked for it", strings.Join(dropped, ", "))
		}
	}
	if prevPresent && prevErr != nil {
		log.Warnf("policy manifest: %v; publishing a new one", prevErr)
	}
	if edit != nil {
		holds = edit(append([]aclHold(nil), holds...))
	}

	var serial uint64
	switch {
	case !prevPresent:
		serial = 1
	case prevErr == nil:
		serial = prev.Serial + 1
	case salvaged > 0:
		serial = salvaged + 1
	default:
		// nothing readable to count from: a serial that is above any counter a panel could have reached
		serial = uint64(time.Now().Unix())
	}
	next := policyManifest{Serial: serial, Files: pass.files, Holds: holds, Entries: pass.entries}
	if prevPresent && prevErr == nil {
		same := next
		same.Serial = prev.Serial
		if bytes.Equal(renderManifest(same), renderManifest(prev)) {
			return prev.Serial, nil
		}
	}
	data := renderManifest(next)
	if _, err := parseManifest(data); err != nil {
		return 0, fmt.Errorf("internal error, the manifest just built is not valid: %w", err)
	}
	if err := atomicWriteTemp(manifestPath(), data, 0644); err != nil {
		return 0, fmt.Errorf("cannot write the manifest: %w", err)
	}
	// read back: what is on disk must be the manifest that was built
	back, rerr := os.ReadFile(manifestPath())
	if rerr != nil || !bytes.Equal(back, data) {
		return 0, errors.New("the manifest read back from disk differs from the one written")
	}
	return serial, nil
}

// atomicWriteTemp writes a file with a temporary file in the same directory (name starts with `+tmp-`: no user name can
// start with `+`) and a rename, so that a reader sees the old file or the new one and never an empty or partial one.
func atomicWriteTemp(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, aclTmpPrefix+"*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
