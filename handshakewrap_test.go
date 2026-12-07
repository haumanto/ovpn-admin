package main

// SPEC.md of v0.5.0, section 9: the check handshake_wrap. The healthy fixture of selftest_test.go carries the server key, the record of a start
// that passed its gate and the acl-capability of the same start; each test here spoils one thing.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hsCheck runs the one check against the fixture (clock at stNow).
func hsCheck(f *stFixture) (string, string) { return f.st().checkHandshakeWrap() }

func hsExpect(t *testing.T, f *stFixture, status string, in ...string) string {
	t.Helper()
	st, detail := hsCheck(f)
	if st != status {
		t.Fatalf("status %s, want %s: %s", st, status, detail)
	}
	for _, want := range in {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail %q does not contain %q", detail, want)
		}
	}
	return detail
}

func hsNotIn(t *testing.T, detail string, not ...string) {
	t.Helper()
	for _, n := range not {
		if strings.Contains(detail, n) {
			t.Errorf("detail %q contains %q", detail, n)
		}
	}
}

func (f *stFixture) keyPath() string { return filepath.Join(f.pki, "tls-crypt-v2-server.key") }

func (f *stFixture) setKeyTime(ago time.Duration) {
	f.t.Helper()
	at := stNow.Add(-ago)
	stMust(f.t, os.Chtimes(f.keyPath(), at, at))
}

// a master with a sync token, and a sync.export record written at stNow-ago with the given detail and source
func (f *stFixture) withToken() { setFlag(f.t, masterSyncToken, "sync-token-for-the-test") }

func (f *stFixture) syncRecord(ago time.Duration, source, detail string, result string, target string) {
	f.t.Helper()
	a, err := openAdminAuditLog(f.trail, "")
	stMust(f.t, err)
	a.now = func() time.Time { return stNow.Add(-ago) }
	_, err = a.Record("basic-auth:sync", auditActSyncExport, target, source, result, detail)
	stMust(f.t, err)
	a.Close()
}

const (
	hsNoneDetail = "PKI archive served to the caller [caller-release=none]"
	hsOKDetail   = "PKI archive served to the caller [caller-release=0.5.0]"
)

func TestHandshakeWrap_PassOnAHealthyStart(t *testing.T) {
	f := newStFixture(t)
	d := hsExpect(t, f, selfTestPass, "the VPN port takes tls-crypt-v2 only, auth SHA256; tls-crypt-v2-server.key 0600 root, the key the server loaded")
	hsNotIn(t, d, "ta.key", "release marker")
}

func TestHandshakeWrap_PassNamesTheTaKeyWhileItIsThere(t *testing.T) {
	f := newStFixture(t)
	stMust(t, os.WriteFile(filepath.Join(f.pki, "ta.key"), []byte("TA"), 0o600))
	hsExpect(t, f, selfTestPass, "pki/ta.key is still on disk (only a rollback to v0.4.4 reads it)")
	// a slave names it too
	setFlag(t, serverRole, "slave")
	hsExpect(t, f, selfTestPass, "pki/ta.key is still on disk")
}

func TestHandshakeWrap_APassAddsThatNoSyncWentWithoutAMarkerOnAMasterWithAToken(t *testing.T) {
	f := newStFixture(t)
	f.withToken()
	hsExpect(t, f, selfTestPass, "; no sync without a release marker in the last hour")
	f.syncRecord(10*time.Minute, "198.51.100.7", hsOKDetail, adminAuditResultOK, certsArchiveFileName)
	hsExpect(t, f, selfTestPass, "no sync without a release marker")
}

func TestHandshakeWrap_Warns(t *testing.T) {
	t.Run("kubernetes.secrets: the not checked sentence", func(t *testing.T) {
		f := newStFixture(t)
		setFlag(t, storageBackend, "kubernetes.secrets")
		hsExpect(t, f, selfTestWarn, selfTestK8sDetail)
	})
	t.Run("no state directory", func(t *testing.T) {
		f := newStFixture(t)
		setFlag(t, stateDir, "")
		setFlag(t, auditPath, "")
		hsExpect(t, f, selfTestWarn, "no state directory is configured (--state.dir): the handshake wrap cannot be shown")
	})
	t.Run("acl-capability is not published yet", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Remove(filepath.Join(f.state, "control", "acl-capability")))
		hsExpect(t, f, selfTestWarn, "the record cannot be tied to the running VPN server yet: acl-capability is not published")
	})
	t.Run("the audit trail cannot be read", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		stMust(t, os.RemoveAll(f.trail))
		stMust(t, os.Mkdir(f.trail, 0o700))
		hsExpect(t, f, selfTestWarn, "the slaves cannot be shown: the admin audit trail cannot be read (see audit_chain)")
	})
	t.Run("ta.key 30 days after the cut, on a master", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.WriteFile(filepath.Join(f.pki, "ta.key"), []byte("TA"), 0o600))
		f.setKeyTime(31 * 24 * time.Hour)
		hsExpect(t, f, selfTestWarn, "pki/ta.key is still on disk 30 days after the upgrade: only a rollback to v0.4.4 reads it. Delete it here and on every slave once you will not roll back")
		f.setKeyTime(29 * 24 * time.Hour)
		hsExpect(t, f, selfTestPass)
		// deleted: PASS, whatever the age
		f.setKeyTime(31 * 24 * time.Hour)
		stMust(t, os.Remove(filepath.Join(f.pki, "ta.key")))
		hsExpect(t, f, selfTestPass)
	})
	t.Run("ta.key 31 days on a slave is no warning: a slave has no cut time", func(t *testing.T) {
		f := newStFixture(t)
		setFlag(t, serverRole, "slave")
		stMust(t, os.WriteFile(filepath.Join(f.pki, "ta.key"), []byte("TA"), 0o600))
		f.setKeyTime(31 * 24 * time.Hour)
		hsExpect(t, f, selfTestPass)
	})
}

func TestHandshakeWrap_FailsWithNoRecord(t *testing.T) {
	f := newStFixture(t)
	stMust(t, os.Remove(filepath.Join(f.state, "control", "handshake-wrap")))
	hsExpect(t, f, selfTestFail, "there is no record handshake-wrap: the openvpn container is older than v0.5.0 (tls-auth with the SHA1 default), did not pass its start check, or is a slave still waiting for the master's key. Fix: upgrade and restart the openvpn container; for a waiting slave, upgrade the master")
}

func TestHandshakeWrap_FailsWhenTheRecordBelongsToAnotherStart(t *testing.T) {
	f := newStFixture(t)
	f.writeRecord("wrap=tls-crypt-v2", "tls_auth=absent", "auth=SHA256", "server_key_sha256="+f.keySHA(), "boot=ffffffffffffffffffffffffffffffff")
	hsExpect(t, f, selfTestFail, "the record handshake-wrap belongs to another start of the VPN server: the running one did not write it. Fix: restart the openvpn container; if it is older than v0.5.0, upgrade it")
}

func TestHandshakeWrap_FailsOnWhatTheRecordSays(t *testing.T) {
	good := func(f *stFixture) []string {
		return []string{"wrap=tls-crypt-v2", "tls_auth=absent", "auth=SHA256", "server_key_sha256=" + f.keySHA(), "boot=" + stBoot}
	}
	for name, c := range map[string]struct {
		edit func(l []string) []string
		want string
	}{
		"tls_auth present":         {func(l []string) []string { l[1] = "tls_auth=present"; return l }, "tls_auth=present"},
		"another wrap":             {func(l []string) []string { l[0] = "wrap=tls-auth"; return l }, "wrap=tls-auth"},
		"auth SHA1":                {func(l []string) []string { l[2] = "auth=SHA1"; return l }, "auth=SHA1"},
		"auth unknown":             {func(l []string) []string { l[2] = "auth=MD5"; return l }, "auth=MD5"},
		"auth empty":               {func(l []string) []string { l[2] = "auth="; return l }, "auth=(empty)"},
		"auth missing":             {func(l []string) []string { return append(l[:2:2], l[3:]...) }, "has no auth line"},
		"a line that is no pair":   {func(l []string) []string { l[1] = "nonsense"; return l }, "cannot be parsed"},
		"a key twice":              {func(l []string) []string { return append(l, "wrap=tls-crypt-v2") }, "cannot be parsed"},
		"no boot line":             {func(l []string) []string { return l[:4] }, "has no boot line"},
		"a value that is not text": {func(l []string) []string { l[0] = "wrap=tls\x01crypt"; return l }, "wrap=tls?crypt"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStFixture(t)
			f.writeRecord(c.edit(good(f))...)
			hsExpect(t, f, selfTestFail, c.want)
		})
	}
	// SHA384 and SHA512 are not a regression
	for _, a := range []string{"SHA384", "SHA512", "sha256"} {
		f := newStFixture(t)
		l := good(f)
		l[2] = "auth=" + a
		f.writeRecord(l...)
		hsExpect(t, f, selfTestPass, "auth "+strings.ToUpper(a))
	}
	// an unreadable record (a directory in its place)
	f := newStFixture(t)
	p := filepath.Join(f.state, "control", "handshake-wrap")
	stMust(t, os.Remove(p))
	stMust(t, os.Mkdir(p, 0o755))
	hsExpect(t, f, selfTestFail, "the record handshake-wrap cannot be read")
}

func TestHandshakeWrap_FailsOnTheKeyFile(t *testing.T) {
	cases := map[string]struct {
		spoil func(f *stFixture)
		want  string
	}{
		"missing": {func(f *stFixture) { stMust(t, os.Remove(f.keyPath())) }, "pki/tls-crypt-v2-server.key does not exist"},
		"empty":   {func(f *stFixture) { stMust(t, os.WriteFile(f.keyPath(), nil, 0o600)) }, "pki/tls-crypt-v2-server.key is empty"},
		"not a regular file": {func(f *stFixture) {
			stMust(t, os.Remove(f.keyPath()))
			stMust(t, os.Mkdir(f.keyPath(), 0o700))
		}, "is not a regular file"},
		"a ta.key in its place": {func(f *stFixture) {
			stMust(t, os.WriteFile(f.keyPath(), []byte("-----BEGIN OpenVPN Static key V1-----\nAA\n-----END OpenVPN Static key V1-----\n"), 0o600))
		}, "does not start with the tls-crypt-v2 server key header"},
		"mode 0644":     {func(f *stFixture) { stMust(t, os.Chmod(f.keyPath(), 0o644)) }, "has mode 0644, expected 0600"},
		"mode 0660":     {func(f *stFixture) { stMust(t, os.Chmod(f.keyPath(), 0o660)) }, "has mode 0660, expected 0600"},
		"another owner": {func(f *stFixture) { f.ownerUID = os.Getuid() + 1 }, "is owned by uid"},
		"changed after the start": {func(f *stFixture) {
			stMust(t, os.WriteFile(f.keyPath(), []byte(tlsCryptV2ServerHeader+"\nBBBB\n-----END OpenVPN tls-crypt-v2 server key-----\n"), 0o600))
		}, "pki/tls-crypt-v2-server.key changed after the VPN server started: the running server unwraps with the old key and refuses every config the panel makes now. Fix: restart the openvpn container"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newStFixture(t)
			c.spoil(f)
			hsExpect(t, f, selfTestFail, c.want)
		})
	}
	t.Run("0400 is stricter and accepted", func(t *testing.T) {
		f := newStFixture(t)
		stMust(t, os.Chmod(f.keyPath(), 0o400))
		hsExpect(t, f, selfTestPass, "0400 root")
	})
}

func TestHandshakeWrap_NoRecordAndNoKeyNamesBoth(t *testing.T) {
	f := newStFixture(t)
	stMust(t, os.Remove(filepath.Join(f.state, "control", "handshake-wrap")))
	stMust(t, os.Remove(f.keyPath()))
	d := hsExpect(t, f, selfTestFail, "there is no record handshake-wrap", "pki/tls-crypt-v2-server.key does not exist")
	if strings.Index(d, "no record") > strings.Index(d, "does not exist") {
		t.Errorf("the record comes first: %q", d)
	}
}

// ---- the master and the release marker of the slaves ----

func TestHandshakeWrap_ACallerWithoutAMarkerIsWarnThenFail(t *testing.T) {
	const fwd = " (forwarded for 198.51.100.7)"
	t.Run("a day old cut or younger: WARN with the time, the slave's own address and when it turns FAIL", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		f.setKeyTime(2 * time.Hour)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail+fwd, adminAuditResultOK, certsArchiveFileName)
		cut := stNow.Add(-2 * time.Hour).UTC()
		d := hsExpect(t, f, selfTestWarn,
			"a caller with no release marker fetched the PKI archive at "+stNow.Add(-10*time.Minute).UTC().Format(time.RFC3339)+" from 198.51.100.7: a slave older than v0.5.0, or a script that holds the sync token. Upgrade the slave; let a script send X-OVPN-Release.",
			"This turns FAIL on "+cut.Add(24*time.Hour).Format(time.RFC3339))
		hsNotIn(t, d, "127.0.0.1", "ta.key")
	})
	t.Run("with ta.key still on the master the sentence is added", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		stMust(t, os.WriteFile(filepath.Join(f.pki, "ta.key"), []byte("TA"), 0o600))
		f.setKeyTime(2 * time.Hour)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail+fwd, adminAuditResultOK, certsArchiveFileName)
		d := hsExpect(t, f, selfTestWarn, "Such a slave still takes the shared ta.key, and old configs connect to it. This turns FAIL on")
		if strings.Index(d, "Such a slave") > strings.Index(d, "This turns FAIL") {
			t.Errorf("the ta.key sentence stands before the last: %q", d)
		}
	})
	t.Run("without the forwarded part the record's own source is named", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		f.setKeyTime(time.Hour)
		f.syncRecord(5*time.Minute, "203.0.113.5", hsNoneDetail, adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestWarn, "from 203.0.113.5:")
	})
	t.Run("a day old or older: FAIL, with the cut time", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		f.setKeyTime(25 * time.Hour)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail+fwd, adminAuditResultOK, certsArchiveFileName)
		cut := stNow.Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		d := hsExpect(t, f, selfTestFail, "a caller with no release marker fetched the PKI archive at", "from 198.51.100.7, and the cut time is "+cut+", not within the last day. Fix: upgrade or stop the slave at that address; if it is a script of yours, let it send X-OVPN-Release")
		hsNotIn(t, d, "ta.key")
	})
	t.Run("FAIL with ta.key names it", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		stMust(t, os.WriteFile(filepath.Join(f.pki, "ta.key"), []byte("TA"), 0o600))
		f.setKeyTime(25 * time.Hour)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail+fwd, adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestFail, ". Until then the shared ta.key stays reachable on that slave")
	})
	t.Run("a key time later than now is FAIL", func(t *testing.T) {
		f := newStFixture(t)
		f.withToken()
		f.setKeyTime(-3 * time.Hour)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail+fwd, adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestFail, "not within the last day")
	})
}

func TestHandshakeWrap_WhatTheMarkerSignalIgnores(t *testing.T) {
	setup := func(t *testing.T) *stFixture {
		f := newStFixture(t)
		f.withToken()
		f.setKeyTime(25 * time.Hour)
		return f
	}
	t.Run("a marker of 0.5.0 or backup", func(t *testing.T) {
		f := setup(t)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsOKDetail, adminAuditResultOK, certsArchiveFileName)
		f.syncRecord(9*time.Minute, "127.0.0.1", "PKI archive served to the caller [caller-release=backup]", adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestPass)
	})
	t.Run("a record older than the hour", func(t *testing.T) {
		f := setup(t)
		f.syncRecord(61*time.Minute, "127.0.0.1", hsNoneDetail, adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestPass)
	})
	t.Run("the same record 59 minutes old still counts", func(t *testing.T) {
		f := setup(t)
		f.syncRecord(59*time.Minute, "127.0.0.1", hsNoneDetail, adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestFail)
	})
	t.Run("the ccd archive", func(t *testing.T) {
		f := setup(t)
		f.syncRecord(10*time.Minute, "127.0.0.1", "client-config-dir archive served to the caller", adminAuditResultOK, ccdArchiveFileName)
		hsExpect(t, f, selfTestPass)
	})
	t.Run("a refused or failed export", func(t *testing.T) {
		f := setup(t)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail, adminAuditResultFail, certsArchiveFileName)
		hsExpect(t, f, selfTestPass)
	})
	t.Run("a slave: it has no master's trail and no cut time", func(t *testing.T) {
		f := setup(t)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail, adminAuditResultOK, certsArchiveFileName)
		setFlag(t, serverRole, "slave")
		hsExpect(t, f, selfTestPass)
		hsNotIn(t, mustDetail(hsCheck(f)), "release marker")
	})
	t.Run("a master without a sync token", func(t *testing.T) {
		f := newStFixture(t)
		f.setKeyTime(25 * time.Hour)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail, adminAuditResultOK, certsArchiveFileName)
		hsExpect(t, f, selfTestPass)
	})
}

func mustDetail(_, detail string) string { return detail }

func TestHandshakeWrap_ANewestOldCallerIsNamedAndTheAnswerIsOnePassAtTheNextLook(t *testing.T) {
	f := newStFixture(t)
	f.withToken()
	f.setKeyTime(2 * time.Hour)
	f.syncRecord(50*time.Minute, "127.0.0.1", hsNoneDetail+" (forwarded for 198.51.100.7)", adminAuditResultOK, certsArchiveFileName)
	f.syncRecord(20*time.Minute, "127.0.0.1", hsNoneDetail+" (forwarded for 198.51.100.8)", adminAuditResultOK, certsArchiveFileName)
	hsExpect(t, f, selfTestWarn, "from 198.51.100.8:")
}

func TestHandshakeWrap_AFailIsWrittenBeforeAWarn(t *testing.T) {
	f := newStFixture(t)
	f.withToken()
	f.setKeyTime(2 * time.Hour)
	f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail, adminAuditResultOK, certsArchiveFileName)
	stMust(t, os.Chmod(f.keyPath(), 0o644))
	d := hsExpect(t, f, selfTestFail, "has mode 0644", "a caller with no release marker")
	if strings.Index(d, "has mode") > strings.Index(d, "a caller with no release marker") {
		t.Errorf("a FAIL text must stand before a WARN text: %q", d)
	}
}

// the texts of a caller without a marker fit the 400 characters of a detail, at their longest address and time and with the ta.key sentence
func TestHandshakeWrap_TheCallerTextsFitTheDetailAtTheirLongest(t *testing.T) {
	long6 := "2001:db8:abcd:ef01:2345:6789:abcd:ef01"
	for _, old := range []time.Duration{2 * time.Hour, 25 * time.Hour} {
		f := newStFixture(t)
		f.withToken()
		stMust(t, os.WriteFile(filepath.Join(f.pki, "ta.key"), []byte("TA"), 0o600))
		f.setKeyTime(old)
		f.syncRecord(10*time.Minute, "127.0.0.1", hsNoneDetail+" (forwarded for "+long6+")", adminAuditResultOK, certsArchiveFileName)
		_, d := hsCheck(f)
		if n := len([]rune(selfTestSanitize(d))); n > selfTestMaxDetail || strings.HasSuffix(selfTestSanitize(d), "...") {
			t.Errorf("cut cut %v: %d characters, the end is cut: %q", old, n, selfTestSanitize(d))
		}
		if !strings.Contains(selfTestSanitize(d), long6) {
			t.Errorf("the address is not in the detail")
		}
	}
}

func TestHandshakeWrap_DetailNeverHoldsKeyMaterial(t *testing.T) {
	f := newStFixture(t)
	r := f.report()
	c := r.get(t, "handshake_wrap")
	if strings.Contains(c.Detail, "-----") || strings.Contains(c.Detail, "AAAA") {
		t.Errorf("detail %q", c.Detail)
	}
	if r.Checks[len(r.Checks)-1].Name != "handshake_wrap" {
		t.Errorf("handshake_wrap must come last, after hash_cost: %v", r.statuses())
	}
}

func TestSelfTestHeaderNamesHandshakeWrap(t *testing.T) {
	b, err := os.ReadFile("selftest.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"//\thandshake_wrap   the record handshake-wrap of the openvpn container (this start's boot id; tls-crypt-v2 only, no tls-auth, auth SHA256 or", "stronger), pki/tls-crypt-v2-server.key (0600, root-owned, the key the server loaded) and, on a master, the release"} {
		if !strings.Contains(strings.ReplaceAll(s, "//\t                 stronger", "stronger"), want) {
			t.Errorf("the header comment lacks %q", want)
		}
	}
}
