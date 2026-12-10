#!/usr/bin/env bash
# What `openssl crl -verify` says, and ends with, on the OpenSSL in this environment, for the four cases the check has to tell apart. This is
# the evidence behind the way setup/crl-set-check.sh reads that command (text and status together, never the status alone). Usage:
#
#   testdata/crlset/probe-verify-surface.sh [fixture directory]
#
# Output: the version line, then one block per case: the command, its output, its exit status.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
D=${1:-$HERE}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W"
# ca-good.pem is root, issuing; crl-good.pem is root's CRL, issuing's CRL
awk '/BEGIN CERTIFICATE/{n++} {print > ("cert" n ".pem")}' "$D/ca-good.pem"
awk '/BEGIN X509 CRL/{n++} {print > ("good" n ".crl")}' "$D/crl-good.pem"
awk '/BEGIN X509 CRL/{n++} {print > ("impsame" n ".crl")}' "$D/crl-imposter-instead-of-issuing.pem"
awk '/BEGIN X509 CRL/{n++} {print > ("impother" n ".crl")}' "$D/crl-imposter-ec-instead-of-issuing.pem"
openssl x509 -in cert2.pem -noout -pubkey >issuing.pub
show() {
  echo
  echo "\$ openssl crl -in $1 -noout -verify $2   # $3"
  out=$(openssl crl -in "$1" -noout -verify $2 2>&1 </dev/null)
  rc=$?
  printf '%s\n' "$out" | sed -e 's/^[0-9A-Fa-f]\{12,\}:error:/<id>:error:/' -e 's/:\.\.\/crypto\/[^:]*:[0-9]*:/:<src>:/' | cut -c1-200
  echo "exit status: $rc"
}
openssl version
show good2.crl "-CAfile cert2.pem" "the issuing CRL, the issuing certificate: must verify"
show impsame2.crl "-CAfile cert2.pem" "same name and key identifier, another RSA key: must not verify"
show impother2.crl "-CAfile cert2.pem" "same name and key identifier, an EC key against an RSA key: must not verify"
show good1.crl "-CAfile cert2.pem" "the root's CRL against the issuing certificate: other name, no issuer found"
show good2.crl "-key issuing.pub" "-key does not verify (it names a signing key)"
