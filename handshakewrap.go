package main

// The 16th self-test check, handshake_wrap (SPEC.md of v0.5.0, section 9): what wraps the handshake packets of the VPN port before TLS. Not the log:
// at the product's verb 3 the daemon logs nothing about its wrap. It reads
//
//  1. the record handshake-wrap that configure.sh writes into the state directory (the one that holds acl-capability) after its start gate passed;
//  2. the server key file, pki/tls-crypt-v2-server.key, and its sha256 against the record's;
//  3. on a master with a sync token, the last hour of the admin audit trail: the sync.export records of a served PKI archive, whose detail
//     carries the release marker of the caller ([caller-release=...]).
//
// It does not probe the port (an active probe would look like an attack to the ban engine, decision D6) and it does not see another server's daemon.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	handshakeWrapRecordName = "handshake-wrap"
	tlsCryptV2ServerHeader  = "-----BEGIN OpenVPN tls-crypt-v2 server key-----"

	// how far back the master looks for a sync without a release marker: six default sync periods (--master.sync-frequency 600 s), so that one
	// missed sync does not clear the signal
	handshakeWrapLookBack = time.Hour
	// how long a caller without a marker is WARN before it is FAIL, counted from the cut time (the mtime of the server key)
	handshakeWrapFailAfter = 24 * time.Hour
	// from this age of the cut a ta.key still on a master's disk is a WARN
	handshakeWrapTaKeyWarn = 30 * 24 * time.Hour

	hsNoRecord      = "there is no record handshake-wrap: the openvpn container is older than v0.5.0 (tls-auth with the SHA1 default), did not pass its start check, or is a slave still waiting for the master's key. Fix: upgrade and restart the openvpn container; for a waiting slave, upgrade the master"
	hsOtherBoot     = "the record handshake-wrap belongs to another start of the VPN server: the running one did not write it. Fix: restart the openvpn container; if it is older than v0.5.0, upgrade it"
	hsKeyChanged    = "pki/tls-crypt-v2-server.key changed after the VPN server started: the running server unwraps with the old key and refuses every config the panel makes now. Fix: restart the openvpn container"
	hsNoCapability  = "the record cannot be tied to the running VPN server yet: acl-capability is not published"
	hsNoStateDir    = "no state directory is configured (--state.dir): the handshake wrap cannot be shown"
	hsTrailUnread   = "the slaves cannot be shown: the admin audit trail cannot be read (see audit_chain)"
	hsTaKeyOnDisk   = "pki/ta.key is still on disk (only a rollback to v0.4.4 reads it)"
	hsTaKeyTooOld   = "pki/ta.key is still on disk 30 days after the upgrade: only a rollback to v0.4.4 reads it. Delete it here and on every slave once you will not roll back"
	hsNoMarkerQuiet = "; no sync without a release marker in the last hour"
)

var hsForwardedRe = regexp.MustCompile(`\(forwarded for ([^)]+)\)\s*$`)

// handshakeRecord is the record of configure.sh: five key=value lines.
type handshakeRecord struct {
	wrap, tlsAuth, auth, keySHA, boot string
}

// readHandshakeRecord returns the record, whether the file exists, and an error when it is there and cannot be read or understood.
func readHandshakeRecord(dir string) (rec handshakeRecord, exists bool, err error) {
	data, err := os.ReadFile(filepath.Join(dir, handshakeWrapRecordName))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, false, nil
	}
	if err != nil {
		return rec, true, fmt.Errorf("cannot be read: %v", pathErr(err))
	}
	if len(data) > 4096 {
		return rec, true, errors.New("cannot be parsed: it is longer than 4096 bytes")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || seen[k] {
			return rec, true, errors.New("cannot be parsed: a line that is not key=value, or a key twice")
		}
		seen[k] = true
		switch k {
		case "wrap":
			rec.wrap = v
		case "tls_auth":
			rec.tlsAuth = v
		case "auth":
			rec.auth = v
		case "server_key_sha256":
			rec.keySHA = v
		case "boot":
			rec.boot = v
		}
	}
	for _, k := range []string{"wrap", "tls_auth", "auth", "server_key_sha256", "boot"} {
		if !seen[k] {
			return rec, true, fmt.Errorf("cannot be parsed: it has no %s line", k)
		}
	}
	return rec, true, nil
}

// hsPrintable names a value of the record in a detail: short, printable, never a surprise.
func hsPrintable(v string) string {
	if v == "" {
		return "(empty)"
	}
	if len(v) > 40 {
		v = v[:40] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, v)
}

func (s *selfTest) checkHandshakeWrap() (string, string) {
	if selfTestKubernetes() {
		return selfTestWarn, selfTestK8sDetail
	}
	dir := banControlDir()
	if dir == "" {
		return selfTestWarn, hsNoStateDir
	}
	now := s.now()
	master := *serverRole != "slave"
	var fails, warns []string
	var passNotes []string

	// 1. the record
	rec, exists, recErr := readHandshakeRecord(dir)
	recOK := false
	switch {
	case !exists:
		fails = append(fails, hsNoRecord)
	case recErr != nil:
		fails = append(fails, "the record handshake-wrap "+recErr.Error())
	default:
		recOK = true
		if rec.wrap != "tls-crypt-v2" {
			fails = append(fails, fmt.Sprintf("the record handshake-wrap says wrap=%s, not tls-crypt-v2", hsPrintable(rec.wrap)))
			recOK = false
		}
		if rec.tlsAuth != "absent" {
			fails = append(fails, fmt.Sprintf("the record handshake-wrap says tls_auth=%s: the shared-key handshake wrap is on", hsPrintable(rec.tlsAuth)))
			recOK = false
		}
		switch strings.ToUpper(rec.auth) {
		case "SHA256", "SHA384", "SHA512":
		default:
			fails = append(fails, fmt.Sprintf("the record handshake-wrap says auth=%s: SHA256 or stronger is required", hsPrintable(rec.auth)))
			recOK = false
		}
	}

	// the boot id of this start
	if recOK {
		capab := readAclCapability()
		switch {
		case capab.Boot == "":
			warns = append(warns, hsNoCapability)
		case capab.Boot != rec.boot:
			fails = append(fails, hsOtherBoot)
			recOK = false
		}
	}

	// 2. the server key file
	keyPath := pkiFile(tlsCryptV2ServerKeyFile)
	keyGood, keyMode, cutTime := s.checkServerKeyFile(keyPath, &fails)
	if keyGood && exists && recErr == nil && recOK {
		if sum, err := sha256OfFile(keyPath); err != nil {
			fails = append(fails, fmt.Sprintf("pki/%s cannot be read: %v", tlsCryptV2ServerKeyFile, pathErr(err)))
		} else if sum != rec.keySHA {
			fails = append(fails, hsKeyChanged)
		}
	}

	// ta.key: named in the PASS line while it is there; a master warns from day 30 after the cut
	_, taErr := os.Stat(pkiFile("ta.key"))
	taKey := taErr == nil
	if taKey && master && keyGood && now.Sub(cutTime) >= handshakeWrapTaKeyWarn {
		warns = append(warns, hsTaKeyTooOld)
	}

	// 3. a master with a sync token: the release marker of the callers of the last hour
	withToken := master && strings.TrimSpace(*masterSyncToken) != ""
	if withToken {
		syncRec, err := s.recentSyncWithoutMarker(now)
		switch {
		case err != nil:
			warns = append(warns, hsTrailUnread)
		case syncRec != nil:
			addr := syncRec.Source
			if m := hsForwardedRe.FindStringSubmatch(syncRec.Detail); m != nil {
				addr = m[1]
			}
			stale := !keyGood
			old := keyGood && (now.Sub(cutTime) >= handshakeWrapFailAfter || cutTime.After(now))
			switch {
			case old:
				text := fmt.Sprintf("a caller with no release marker fetched the PKI archive at %s from %s, and the cut time is %s, not within the last day. Fix: upgrade or stop the slave at that address; if it is a script of yours, let it send X-OVPN-Release",
					syncRec.Ts, addr, cutTime.UTC().Format(time.RFC3339))
				if taKey {
					text += ". Until then the shared ta.key stays reachable on that slave"
				}
				fails = append(fails, text)
			case stale:
				// no usable server key: the key file's own FAIL says it; the cut time is not known
				warns = append(warns, fmt.Sprintf("a caller with no release marker fetched the PKI archive at %s from %s: a slave older than v0.5.0, or a script that holds the sync token. Upgrade the slave; let a script send X-OVPN-Release", syncRec.Ts, addr))
			default:
				text := fmt.Sprintf("a caller with no release marker fetched the PKI archive at %s from %s: a slave older than v0.5.0, or a script that holds the sync token. Upgrade the slave; let a script send X-OVPN-Release.", syncRec.Ts, addr)
				if taKey {
					text += " Such a slave still takes the shared ta.key, and old configs connect to it."
				}
				text += " This turns FAIL on " + cutTime.Add(handshakeWrapFailAfter).UTC().Format(time.RFC3339)
				warns = append(warns, text)
			}
		}
	}

	switch {
	case len(fails) > 0:
		return selfTestFail, strings.Join(append(fails, warns...), "; ")
	case len(warns) > 0:
		return selfTestWarn, strings.Join(warns, "; ")
	}
	passNotes = append(passNotes, fmt.Sprintf("the VPN port takes tls-crypt-v2 only, auth %s; %s %04o root, the key the server loaded", strings.ToUpper(rec.auth), tlsCryptV2ServerKeyFile, keyMode))
	detail := passNotes[0]
	if withToken {
		detail += hsNoMarkerQuiet
	}
	if taKey {
		detail += "; " + hsTaKeyOnDisk
	}
	return selfTestPass, detail
}

// checkServerKeyFile looks at the key file as key_modes looks at a private key. It appends one FAIL text per problem; good is true only when
// the file is a regular, non-empty file of the server key header, 0600 or 0400, owned by root.
func (s *selfTest) checkServerKeyFile(path string, fails *[]string) (good bool, mode os.FileMode, mtime time.Time) {
	name := "pki/" + tlsCryptV2ServerKeyFile
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		*fails = append(*fails, name+" does not exist")
		return false, 0, time.Time{}
	case err != nil:
		*fails = append(*fails, fmt.Sprintf("%s: %v", name, pathErr(err)))
		return false, 0, time.Time{}
	case !fi.Mode().IsRegular():
		*fails = append(*fails, name+" is not a regular file")
		return false, 0, time.Time{}
	case fi.Size() == 0:
		*fails = append(*fails, name+" is empty")
		return false, 0, time.Time{}
	}
	good = true
	if first, err := firstLineOfFile(path); err != nil {
		*fails = append(*fails, fmt.Sprintf("%s cannot be read: %v", name, pathErr(err)))
		good = false
	} else if first != tlsCryptV2ServerHeader {
		*fails = append(*fails, name+" does not start with the tls-crypt-v2 server key header: it is another kind of file")
		good = false
	}
	uid, ok := fileOwner(fi)
	switch {
	case fi.Mode().Perm()&0o177 != 0:
		*fails = append(*fails, fmt.Sprintf("%s has mode %04o, expected 0600", name, fi.Mode().Perm()))
		good = false
	case !ok:
		*fails = append(*fails, name+": the owner cannot be read")
		good = false
	case uid != s.ownerUID:
		*fails = append(*fails, fmt.Sprintf("%s is owned by uid %d, expected root", name, uid))
		good = false
	}
	return good, fi.Mode().Perm(), fi.ModTime()
}

func firstLineOfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	line, err := bufio.NewReaderSize(f, 512).ReadString('\n')
	if err != nil && err != io.EOF && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// sha256OfFile reads at most 1 MiB: a server key is 269 bytes.
func sha256OfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 1<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// recentSyncWithoutMarker is the newest sync.export record of a served PKI archive within the last hour whose detail says
// [caller-release=none]; nil when there is none. The trail files are read the way audit_chain reads them from another process: the files of the
// live trail, or of the path of --admin-audit.file on the command line. An error means the trail cannot be read.
func (s *selfTest) recentSyncWithoutMarker(now time.Time) (*adminAuditRecord, error) {
	var a *adminAuditLog
	if s.audit != nil {
		a = s.audit
	} else {
		path := strings.TrimSpace(*adminAuditFileFlag)
		if path == "" {
			return nil, errors.New("no admin audit trail is configured")
		}
		a = selfTestAuditView(path)
	}
	since := now.Add(-handshakeWrapLookBack)
	var newest *adminAuditRecord
	files := a.files()
	for i := len(files) - 1; i >= 0; i-- {
		oldestInFile := time.Time{}
		err := eachAuditLine(files[i], func(line []byte, _ bool) bool {
			r, perr := parseAdminAuditLine(line)
			if perr != nil {
				return true
			}
			ts, terr := time.Parse(time.RFC3339, r.Ts)
			if terr != nil {
				return true
			}
			if oldestInFile.IsZero() {
				oldestInFile = ts
			}
			if ts.Before(since) || ts.After(now.Add(time.Minute)) {
				return true
			}
			if r.Action == auditActSyncExport && r.Target == certsArchiveFileName && r.Result == adminAuditResultOK &&
				strings.Contains(r.Detail, "[caller-release=none]") {
				cp := r
				if newest == nil || cp.Seq > newest.Seq {
					newest = &cp
				}
			}
			return true
		})
		if err != nil {
			return nil, err
		}
		// a file whose first record is already older than the window has older files behind it that are older still
		if !oldestInFile.IsZero() && oldestInFile.Before(since) {
			break
		}
	}
	return newest, nil
}
