package main

// SPEC.md of v0.5.0, section 8: the release marker of the sync (X-OVPN-Release, [caller-release=...] in the sync.export record of the PKI
// archive) and the 0600 import of the two key files (extractCertsArchive).

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestVersionIsTheReleaseTheMarkerSends(t *testing.T) {
	if version != "0.5.0" {
		t.Errorf("version = %q, want 0.5.0: the marker a slave sends is this constant", version)
	}
	h := syncRequestHeader("tok")
	if h.Get("X-OVPN-Token") != "tok" || h.Get("X-OVPN-Release") != version {
		t.Errorf("header %v: want the token and X-OVPN-Release %s", h, version)
	}
}

func TestSyncCallerRelease(t *testing.T) {
	for _, c := range []struct {
		name   string
		values []string
		want   string
	}{
		{"absent", nil, "none"},
		{"empty", []string{""}, "none"},
		{"a release", []string{"0.5.0"}, "0.5.0"},
		{"backup", []string{"backup"}, "backup"},
		{"every allowed character", []string{"aZ09._-+"}, "aZ09._-+"},
		{"32 bytes", []string{strings.Repeat("a", 32)}, strings.Repeat("a", 32)},
		{"33 bytes", []string{strings.Repeat("a", 33)}, "none"},
		{"a space", []string{"0.5 0"}, "none"},
		{"a bracket", []string{"0.5.0]"}, "none"},
		{"a semicolon", []string{"a;b"}, "none"},
		{"a non-ASCII letter", []string{"caf\u00e9"}, "none"},
	} {
		req := syncRequest(certsPath, loopback, nil)
		for _, v := range c.values {
			req.Header.Set("X-OVPN-Release", v)
		}
		if got := syncCallerRelease(req); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSyncExportRecordOfThePKIArchiveCarriesTheMarkerBeforeTheForwardedPart(t *testing.T) {
	for _, c := range []struct {
		name, header, want string
		proxy              bool
	}{
		{"a v0.5.0 slave", "0.5.0", "PKI archive served to the caller [caller-release=0.5.0]", false},
		{"a v0.4.4 slave sends none", "", "PKI archive served to the caller [caller-release=none]", false},
		{"a script that says backup", "backup", "PKI archive served to the caller [caller-release=backup]", false},
		{"a bad value reads as none", "x y", "PKI archive served to the caller [caller-release=none]", false},
		{"behind the proxy: the marker, then the address", "0.5.0", "PKI archive served to the caller [caller-release=0.5.0] (forwarded for 203.0.113.10)", true},
		{"behind the proxy, no marker: none, then the address", "", "PKI archive served to the caller [caller-release=none] (forwarded for 203.0.113.10)", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := syncFwdRig(t, c.proxy)
			headers := map[string]string{"X-OVPN-Token": syncTestToken}
			if c.header != "" {
				headers["X-OVPN-Release"] = c.header
			}
			remote := "198.51.100.20:4000"
			if c.proxy {
				remote = "127.0.0.1:4000"
				headers["X-Forwarded-For"] = "203.0.113.10"
			}
			if rec := callHandler(s.handler("PKI"), syncRequest(certsPath, remote, headers)); rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
			row := syncFwdRecord(t, s)
			if row.Detail != c.want {
				t.Errorf("detail %q\n want   %q", row.Detail, c.want)
			}
			if len([]rune(row.Detail)) > adminAuditMaxDetail {
				t.Errorf("the detail is %d runes, the record keeps %d", len([]rune(row.Detail)), adminAuditMaxDetail)
			}
		})
	}
}

func TestSyncExportRecordOfTheCCDArchiveHasNoMarker(t *testing.T) {
	s := syncFwdRig(t, false)
	callHandler(s.handler("CCD"), syncRequest(ccdPath, "198.51.100.20:4000", map[string]string{"X-OVPN-Token": syncTestToken, "X-OVPN-Release": "0.5.0"}))
	if row := syncFwdRecord(t, s); row.Detail != syncFwdCCDDetail {
		t.Errorf("detail %q, want %q", row.Detail, syncFwdCCDDetail)
	}
}

// ---- extractCertsArchive: the two key files are 0600 before the first byte and after ----

type archFile struct {
	name, body string
}

func writeCertsArchive(t *testing.T, files []archFile) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "certs.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, af := range files {
		// the mode in the archive is 0644 on purpose: the extraction ignores it, which is the reason for the two steps
		if err := tw.WriteHeader(&tar.Header{Name: af.name, Mode: 0o644, Size: int64(len(af.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(af.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func certsFiles() []archFile {
	return []archFile{
		{"ca.crt", "CA"},
		{"crl.pem", "CRL"},
		{"private/server.key", "SERVERKEY"},
		{"tls-crypt-v2-server.key", fakeServerKey},
	}
}

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestExtractCertsArchive_TheKeyFilesAreMode0600OnAFreshSlave(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := t.TempDir()
	pki := filepath.Join(dir, "pki")
	if err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls-crypt-v2-server.key", "private/server.key"} {
		if m := modeOf(t, filepath.Join(pki, f)); m != 0o600 {
			t.Errorf("%s has mode %04o, want 0600", f, m)
		}
	}
	for _, f := range []string{"ca.crt", "crl.pem"} {
		if m := modeOf(t, filepath.Join(pki, f)); m != 0o644 {
			t.Errorf("%s has mode %04o: the other files are written as before (0644 under umask 022)", f, m)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(pki, "tls-crypt-v2-server.key")); string(b) != fakeServerKey {
		t.Errorf("the key was not written whole: %q", b)
	}
}

// a file that a v0.4.4 panel wrote at 0644 is repaired by the next import, and no byte of a key is ever written into a wider file
func TestExtractCertsArchive_AnExistingFileAt0644IsMade0600BeforeTheFirstByte(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	pki := filepath.Join(t.TempDir(), "pki")
	for _, f := range wrapKeyFiles {
		p := filepath.Join(pki, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("OLD"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// the extraction itself is replaced by one that records the modes at the moment it starts, then does the real work
	seen := map[string]os.FileMode{}
	oldFn := extractCertsArchiveFn
	extractCertsArchiveFn = func(archive, dir string) error {
		for _, f := range wrapKeyFiles {
			seen[f] = modeOf(t, filepath.Join(dir, f))
		}
		return extractFromArchive(archive, dir)
	}
	t.Cleanup(func() { extractCertsArchiveFn = oldFn })

	if err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki); err != nil {
		t.Fatal(err)
	}
	for _, f := range wrapKeyFiles {
		if seen[f] != 0o600 {
			t.Errorf("%s had mode %04o when the extraction began: key bytes would land in a wider file", f, seen[f])
		}
		if m := modeOf(t, filepath.Join(pki, f)); m != 0o600 {
			t.Errorf("%s has mode %04o after the import", f, m)
		}
	}
}

func TestExtractCertsArchive_ARefusalBeforeTheExtractionChangesNothingAndOpensNoInterval(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	if err := os.MkdirAll(pki, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(outside, []byte("TARGET"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, mk := range map[string]func(p string){
		"a symbolic link": func(p string) { _ = os.Symlink(outside, p) },
		"a directory":     func(p string) { _ = os.Mkdir(p, 0o755) },
	} {
		p := filepath.Join(pki, tlsCryptV2ServerKeyFile)
		_ = os.RemoveAll(p)
		mk(p)
		called := false
		oldFn := extractCertsArchiveFn
		extractCertsArchiveFn = func(string, string) error { called = true; return nil }
		err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki)
		extractCertsArchiveFn = oldFn
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: err %v", name, err)
		}
		if called {
			t.Errorf("%s: the extraction ran although a key file is not regular", name)
		}
		if b, _ := os.ReadFile(outside); string(b) != "TARGET" || modeOf(t, outside) != 0o644 {
			t.Errorf("%s: the target of the link was changed", name)
		}
	}
}

func TestExtractCertsArchive_AnArchiveWithoutTheKeyFilesMakesNone(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	if err := extractCertsArchive(writeCertsArchive(t, []archFile{{"ca.crt", "CA"}}), pki); err != nil {
		t.Fatal(err)
	}
	for _, f := range wrapKeyFiles {
		if _, err := os.Lstat(filepath.Join(pki, f)); err == nil {
			t.Errorf("%s was created from an archive that does not hold it", f)
		}
	}
}

func TestExtractCertsArchive_AWiderModeAfterTheExtractionIsNotASuccess(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	oldFn := extractCertsArchiveFn
	extractCertsArchiveFn = func(archive, dir string) error {
		if err := extractFromArchive(archive, dir); err != nil {
			return err
		}
		return os.Chmod(filepath.Join(dir, "private/server.key"), 0o644)
	}
	t.Cleanup(func() { extractCertsArchiveFn = oldFn })
	err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki)
	if err == nil || !strings.Contains(err.Error(), "private/server.key has mode 0644, expected 0600") {
		t.Errorf("err %v", err)
	}
	// and a key file that became something else
	extractCertsArchiveFn = func(archive, dir string) error {
		p := filepath.Join(dir, tlsCryptV2ServerKeyFile)
		_ = os.Remove(p)
		return os.Mkdir(p, 0o755)
	}
	if err := extractCertsArchive(writeCertsArchive(t, certsFiles()), t.TempDir()); err == nil {
		t.Errorf("a directory in the key's place was a success")
	}
}

func TestExtractCertsArchive_ExtractionErrorsStillCome(t *testing.T) {
	boom := errors.New("boom")
	oldFn := extractCertsArchiveFn
	extractCertsArchiveFn = func(string, string) error { return boom }
	t.Cleanup(func() { extractCertsArchiveFn = oldFn })
	if err := extractCertsArchive(writeCertsArchive(t, certsFiles()), t.TempDir()); !errors.Is(err, boom) {
		t.Errorf("err %v", err)
	}
}
