package main

// After the close of the transition (SPEC.md 7.4, decision D22) an unrevoke of a certificate issued before the root is refused. The close
// itself is made by the start of the openvpn container (setup/transition.sh): it renames pki/legacy-ca.crt to pki/legacy-ca.crt.closed and
// writes pki/ca-chain.crt without it. From then on the server accepts only client certificates that chain to the root, so a certificate from
// before the root that the panel made valid again would be a user the panel shows as working and the server refuses.
//
// The rule, in the order it is asked (the first that decides, decides):
//   - no pki/root-ca.crt: there is no root and no transition; nothing is refused here (the v0.5.x behaviour).
//   - the transition is open while pki/ca-chain.crt holds a self-signed certificate with the key of pki/ca.crt (7.4 reads it from the CA
//     file, not from the presence of legacy-ca.crt): nothing is refused here.
//   - otherwise it is closed, and the certificate is asked "openssl verify -no_check_time -CAfile root-ca.crt -untrusted ca.crt", the
//     structure test of the count of 7.4. A certificate that does not chain to the root is refused with the design's sentence.
// Every "cannot tell" refuses (a file that cannot be read, a certificate that cannot be found, openssl failing): an unrevoke lets a user in
// again, and it is not made on a guess. The refusal comes before anything is changed.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const transitionUnrevokeRefused = "this certificate was issued before the root and can no longer be accepted by the server: rotate the user instead"

// transitionOpen reports whether pki/ca-chain.crt holds a self-signed certificate with the key of pki/ca.crt (SPEC.md 7.4).
func transitionOpen() (bool, error) {
	issuing, err := rootReadOneCert(pkiFile("ca.crt"))
	if err != nil {
		return false, fmt.Errorf("pki/ca.crt cannot be read: %v", err)
	}
	data, err := os.ReadFile(pkiFile("ca-chain.crt"))
	if err != nil {
		return false, fmt.Errorf("pki/ca-chain.crt cannot be read: %v", err)
	}
	n := 0
	for _, b := range pemBlocks(data) {
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return false, fmt.Errorf("pki/ca-chain.crt: certificate %d does not parse: %v", n+1, err)
		}
		n++
		if bytes.Equal(c.RawSubject, c.RawIssuer) && bytes.Equal(c.RawSubjectPublicKeyInfo, issuing.RawSubjectPublicKeyInfo) &&
			c.CheckSignatureFrom(c) == nil {
			return true, nil
		}
	}
	if n == 0 {
		return false, errors.New("pki/ca-chain.crt holds no certificate")
	}
	return false, nil
}

// transitionUnrevokeCheck is asked before an unrevoke changes anything. line is the index.txt line of the revoked certificate. nil: the
// unrevoke may go on. An inputError: refused by the rule (the transition is closed and the certificate is from before the root). Another
// error: the rule could not be asked, and the unrevoke is refused all the same.
func transitionUnrevokeCheck(line indexTxtLine) error {
	if _, err := os.Lstat(pkiFile("root-ca.crt")); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("the unrevoke is refused: whether the transition to the root is closed cannot be told: pki/root-ca.crt: %v", err)
	}
	open, err := transitionOpen()
	if err != nil {
		return fmt.Errorf("the unrevoke is refused: whether the transition to the root is closed cannot be told: %v", err)
	}
	if open {
		return nil
	}
	cert := readIndexTxtCertificate(line)
	if cert == nil {
		return fmt.Errorf("the unrevoke is refused: the transition to the root is closed, and the certificate of serial %s cannot be found to tell whether it was issued before the root", line.SerialNumber)
	}
	dir, err := os.MkdirTemp("", "ovpn-unrevoke-")
	if err != nil {
		return fmt.Errorf("the unrevoke is refused: the check of the certificate could not be made: %v", err)
	}
	defer os.RemoveAll(dir)
	leaf := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		return fmt.Errorf("the unrevoke is refused: the check of the certificate could not be made: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), rootCheckLimit)
	defer cancel()
	ok, out, err := rootVerifyOK(ctx, leaf, "-no_check_time", "-CAfile", pkiFile("root-ca.crt"), "-untrusted", pkiFile("ca.crt"))
	if err != nil {
		return fmt.Errorf("the unrevoke is refused: the check of the certificate could not be made: %v (%s)", err, out)
	}
	if ok {
		return nil
	}
	// a refusal only on openssl's own words for a chain it could not build; anything else is a check that could not be made
	if !strings.Contains(out, "error "+leaf+": verification failed") {
		return fmt.Errorf("the unrevoke is refused: the check of the certificate could not be made: openssl verify answered: %s", out)
	}
	return inputError{transitionUnrevokeRefused}
}
