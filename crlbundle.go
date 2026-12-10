package main

// The CRL file OpenVPN reads from v0.6.0 on (SPEC.md 3.1, D6, 5.1): pki/crl-bundle.pem, named by "crl-verify" in setup/openvpn.conf.
// easy-rsa's pki/crl.pem keeps its meaning (gen-crl writes it) and is no longer read by OpenVPN, so every rebuild of the CRL must put a new
// bundle in place, or a revoke would not reach the daemon: it reads the bundle at every connection and nothing else.
//
// This release has one authority (the offline root is a later card): the bundle is exactly crl.pem, byte for byte. The start script of the
// openvpn container writes the same file in the same way at every start of a master (setup/pki-generated.sh).

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// crlBundleName is the file OpenVPN's crl-verify reads, in pki/.
const crlBundleName = "crl-bundle.pem"

// crlBundlePath is pki/crl-bundle.pem.
func crlBundlePath() string {
	return *easyrsaDirPath + "/pki/" + crlBundleName
}

// publishCrlBundle puts pki/crl.pem into place as pki/crl-bundle.pem: a temp file in pki/, then a rename (D6: the file crl-verify names is
// read at every connection and must never be seen half written). It fails closed and leaves the bundle as it was when crl.pem cannot be
// read, or is not exactly one CRL that parses: a bundle is never replaced by something that is not a CRL. A bundle that already holds these
// bytes is not written again. On a slave nothing calls it: the bundle comes with the sync from the master (SPEC.md 6.4).
func publishCrlBundle() error {
	data, err := os.ReadFile(pkiFile("crl.pem"))
	if err != nil {
		return fmt.Errorf("the CRL bundle was not rebuilt: reading the CRL: %w", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "X509 CRL" {
		return errors.New("the CRL bundle was not rebuilt: crl.pem does not start with a CRL")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("the CRL bundle was not rebuilt: crl.pem holds more than one CRL")
	}
	if _, err := x509.ParseRevocationList(block.Bytes); err != nil {
		return fmt.Errorf("the CRL bundle was not rebuilt: parsing crl.pem: %w", err)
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
