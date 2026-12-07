package main

// v0.5.0 F9 and F10: one rule for a symbolic link at the server key path (refused by the start of the openvpn container, by the mint and by the
// import), and a refusal of the import that says what the step had already done.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMint_ASymbolicLinkAtTheServerKeyPathIsRefusedAndOpenvpnIsNotRun(t *testing.T) {
	oAdmin, dir, argsLog := tcvPanel(t)
	key := filepath.Join(dir, "pki", tlsCryptV2ServerKeyFile)
	real := filepath.Join(dir, "elsewhere.key")
	if err := os.Rename(key, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, key); err != nil {
		t.Fatal(err)
	}
	conf, err := oAdmin.renderClientConfigChecked("alice")
	if err == nil {
		t.Fatalf("a config was made with a server key that is a link: %q", conf)
	}
	un, ok := err.(configUnavailableError)
	if !ok || un.Public() != configMsgNoServerKey {
		t.Errorf("error %T %v, want configUnavailableError with %q", err, err, configMsgNoServerKey)
	}
	if !strings.Contains(un.Error(), "symbolic link") {
		t.Errorf("the audit text does not say why: %q", un.Error())
	}
	if _, err := os.Stat(argsLog); err == nil {
		t.Errorf("openvpn was run with a server key that is a link")
	}
}

func TestExtractCertsArchive_ALinkAtEitherKeyPathIsRefused(t *testing.T) {
	for _, name := range wrapKeyFiles {
		pki := filepath.Join(t.TempDir(), "pki")
		target := filepath.Join(pki, name)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		real := filepath.Join(t.TempDir(), "real")
		if err := os.WriteFile(real, []byte("X"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, target); err != nil {
			t.Fatal(err)
		}
		err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: a link was not refused: %v", name, err)
		}
	}
}

func TestPrepareWrapKeyFiles_TheRefusalAfterACreateNamesWhatWasCreated(t *testing.T) {
	// the first key file is absent and is created empty; the second is a directory and is refused. "Nothing was changed" would be false.
	pki := filepath.Join(t.TempDir(), "pki")
	if err := os.MkdirAll(filepath.Join(pki, "private", "server.key"), 0o755); err != nil {
		t.Fatal(err)
	}
	called := false
	old := extractCertsArchiveFn
	extractCertsArchiveFn = func(string, string) error { called = true; return nil }
	defer func() { extractCertsArchiveFn = old }()
	err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki)
	if err == nil {
		t.Fatal("the import was not refused")
	}
	for _, want := range []string{"private/server.key is not a regular file", "the empty file " + tlsCryptV2ServerKeyFile + " was created with mode 0600 and is still there"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("the message says nothing was changed, and a file was created: %v", err)
	}
	if called {
		t.Errorf("the extraction ran")
	}
	if fi, statErr := os.Lstat(filepath.Join(pki, tlsCryptV2ServerKeyFile)); statErr != nil || fi.Size() != 0 {
		t.Errorf("the created file is not there, empty: %v", statErr)
	}
}

func TestPrepareWrapKeyFiles_TheRefusalAfterAModeChangeNamesIt(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	if err := os.MkdirAll(filepath.Join(pki, "private", "server.key"), 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(pki, tlsCryptV2ServerKeyFile)
	if err := os.WriteFile(key, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki)
	if err == nil || !strings.Contains(err.Error(), "the mode of "+tlsCryptV2ServerKeyFile+" was set to 0600") || strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("%v", err)
	}
}

func TestPrepareWrapKeyFiles_ARefusalThatChangedNothingStillSaysSo(t *testing.T) {
	pki := filepath.Join(t.TempDir(), "pki")
	if err := os.MkdirAll(filepath.Join(pki, tlsCryptV2ServerKeyFile), 0o755); err != nil {
		t.Fatal(err)
	}
	err := extractCertsArchive(writeCertsArchive(t, certsFiles()), pki)
	if err == nil || !strings.Contains(err.Error(), "the import is refused and nothing was changed") {
		t.Errorf("%v", err)
	}
}
