package main

// The CRL file OpenVPN reads from v0.6.0 on (SPEC.md 3.1, D6, 5.1): pki/crl-bundle.pem, named by "crl-verify" in setup/openvpn.conf.
// easy-rsa's pki/crl.pem keeps its meaning (gen-crl writes it) and is no longer read by OpenVPN, so every rebuild of the CRL must put a new
// bundle in place, or a revoke would not reach the daemon: it reads the bundle at every connection and nothing else.
//
// What the bundle holds (3.1): crl.pem, then root-crl.pem, the root's own CRL from the ceremony (D8: without it nothing the root says about an
// issuing certificate reaches the server). An install with none of the root files has one authority and its bundle is crl.pem alone. The three
// root files (root-ca.crt, root-crl.pem, root-ca.id) are all there or none is: with one or two of them nothing is published, and the bundle
// stays as it was; it is never written as the single-authority bundle while a root is half there. The start script of the openvpn container
// writes the same file in the same way at every start of a master (setup/pki-generated.sh).

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// crlBundleName is the file OpenVPN's crl-verify reads, in pki/.
const crlBundleName = "crl-bundle.pem"

// crlBundlePath is pki/crl-bundle.pem.
func crlBundlePath() string {
	return *easyrsaDirPath + "/pki/" + crlBundleName
}

// rootFilesState is true when all three root files are in pki/, false when none is, and an error that names the missing ones otherwise.
func rootFilesState() (bool, error) {
	var missing []string
	for _, f := range rootFileNames {
		if _, err := os.Lstat(pkiFile(f)); err != nil {
			missing = append(missing, "pki/"+f)
		}
	}
	switch len(missing) {
	case 0:
		return true, nil
	case len(rootFileNames):
		return false, nil
	}
	return false, fmt.Errorf("the root files in pki/ are incomplete: %s", strings.Join(missing, ", "))
}

// clientConfigCAFile is what a client config's <ca> holds (D5): the root certificate once a root is installed, the CA certificate before.
func clientConfigCAFile() string {
	if _, err := os.Lstat(pkiFile("root-ca.crt")); err == nil {
		return pkiFile("root-ca.crt")
	}
	return pkiFile("ca.crt")
}

// readOneCrl reads a file that must hold exactly one CRL that parses, and returns its bytes.
func readOneCrl(path, name string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "X509 CRL" {
		return nil, errors.New(name + " does not start with a CRL")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New(name + " holds more than one CRL")
	}
	if _, err := x509.ParseRevocationList(block.Bytes); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", name, err)
	}
	return data, nil
}

// publishCrlBundle puts pki/crl.pem, and on an install with a root pki/root-crl.pem after it, into place as pki/crl-bundle.pem: a temp file in
// pki/, then a rename (D6: the file crl-verify names is read at every connection and must never be seen half written). It fails closed and
// leaves the bundle as it was when a CRL cannot be read or is not exactly one CRL that parses, and when the root files are incomplete: a bundle
// is never replaced by something that is not the set. A bundle that already holds these bytes is not written again. On a slave nothing calls
// it: the bundle comes with the sync from the master (SPEC.md 6.4).
func publishCrlBundle() error {
	rooted, err := rootFilesState()
	if err != nil {
		return fmt.Errorf("the CRL bundle was not rebuilt: %w", err)
	}
	data, err := readOneCrl(pkiFile("crl.pem"), "crl.pem")
	if err != nil {
		return fmt.Errorf("the CRL bundle was not rebuilt: %w", err)
	}
	if rooted {
		rootCrl, err := readOneCrl(pkiFile("root-crl.pem"), "root-crl.pem")
		if err != nil {
			return fmt.Errorf("the CRL bundle was not rebuilt: %w", err)
		}
		data = rootJoin(data, rootCrl)
	}
	if old, err := os.ReadFile(crlBundlePath()); err == nil && bytes.Equal(old, data) {
		return os.Chmod(crlBundlePath(), 0644)
	}
	if err := atomicWriteFile(crlBundlePath(), data, 0644); err != nil {
		return fmt.Errorf("the CRL bundle was not rebuilt: %w", err)
	}
	return nil
}

// readServedCrl reads the CRL of the issuing CA from the file OpenVPN reads (pki/crl-bundle.pem): its first PEM block (3.1: crl.pem comes
// first in the bundle). Every check that says what the VPN server refuses reads this, not crl.pem.
func readServedCrl() (*x509.RevocationList, error) {
	return readCrlFile(crlBundlePath(), crlBundleName)
}

// readCrlPem reads pki/crl.pem, the CRL as easy-rsa wrote it (crlNextUpdate, while no bundle exists yet).
func readCrlPem() (*x509.RevocationList, error) {
	return readCrlFile(pkiFile("crl.pem"), "crl.pem")
}

func readCrlFile(path, name string) (*x509.RevocationList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the CRL: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New(name + " holds no PEM block")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing the CRL: %w", err)
	}
	return crl, nil
}
