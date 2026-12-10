#!/usr/bin/env bash
# Makes the fixtures of crl_set_check_test.go. Run once; the output is committed beside this script. Usage:
#
#   testdata/crlset/make-fixtures.sh [output directory]      (default: the directory of this script)
#
# Every key is made here and thrown away: no private key is written to the output directory. A rerun therefore makes the same SHAPES with
# new keys and new bytes; to compare, regenerate into another directory and run the suite against it:
#
#   testdata/crlset/make-fixtures.sh /tmp/crlset-again && CRLSET_FIXTURES=/tmp/crlset-again go test -count=1 -run CRLSet ./
#
# Hierarchy (the product's, SPEC.md 5.3): a root (EC P-256, "CN=Test Root CA") signs the issuing certificate (RSA 2048, "CN=Test Issuing CA").
# On an upgraded install the old self-signed certificate (same key and same subject as the issuing one) sits beside them. The kinds of key
# differ on purpose: a CRL signed by a key of another kind makes openssl say "wrong public key type" instead of "verify failure", and the
# check has to read both as "not signed by this key".
#
# Every good CRL has lastUpdate 2026-01-01 and nextUpdate 2099-12-31, so that the committed files do not expire while the suite is in use;
# the expired ones have nextUpdate 2020-02-01.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT=${1:-$HERE}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W"

LAST=20260101000000Z
NEXT=20991231000000Z
OLD_LAST=20200101000000Z
OLD_NEXT=20200201000000Z

genkey() { # name kind
  if [ "$2" = ec ]; then openssl ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null; else openssl genrsa -out "$1.key" 2048 2>/dev/null; fi
}

ski_of() { openssl x509 -in "$1" -noout -ext subjectKeyIdentifier | tail -n 1 | tr -d ' '; }

# self-signed CA: name, subject CN, key (existing name), optional SKI to force
selfsigned() {
  local name=$1 cn=$2 key=$3 ski=${4:-hash}
  cat >"$name.cnf" <<EOF
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=$cn
[v3]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=$ski
EOF
  openssl req -x509 -new -key "$key.key" -config "$name.cnf" -days 36500 -out "$name.crt"
}

# CA signed by another: name, subject CN, key name, signer name
signed() {
  local name=$1 cn=$2 key=$3 signer=$4
  cat >"$name.ext" <<EOF
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
  openssl req -new -key "$key.key" -subj "/CN=$cn" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA "$signer.crt" -CAkey "$signer.key" -set_serial 2 -days 36500 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
}

# a CRL: crl <cert name whose subject+key issue it> <out name> <lastUpdate> <nextUpdate>. State (crlnumber) is kept per cert name.
crl() {
  local name=$1 out=$2 last=$3 next=$4
  if [ ! -d "db.$name" ]; then
    mkdir "db.$name"
    : >"db.$name/index.txt"
    echo 01 >"db.$name/crlnumber"
    cat >"$name.ca.cnf" <<EOF
[ca]
default_ca=c
[c]
database=db.$name/index.txt
crlnumber=db.$name/crlnumber
default_md=sha256
default_crl_days=30
crl_extensions=ce
[ce]
authorityKeyIdentifier=keyid:always
EOF
  fi
  openssl ca -gencrl -config "$name.ca.cnf" -keyfile "$name.key" -cert "$name.crt" -crl_lastupdate "$last" -crl_nextupdate "$next" -out "$out" 2>/dev/null
}

# ---- the hierarchy
genkey root ec
genkey issuing rsa
genkey unrelated rsa
genkey imposter-rsa rsa
genkey imposter-ec ec

selfsigned root "Test Root CA" root
signed issuing "Test Issuing CA" issuing root
selfsigned legacy "Test Issuing CA" issuing "$(ski_of issuing.crt)"
selfsigned unrelated "Unrelated CA" unrelated
# renamed: the issuing key under another subject (one key, two subjects)
signed renamed "Renamed Issuing CA" issuing root

# a client certificate (not a CA), signed by the issuing certificate
genkey leaf ec
openssl req -new -key leaf.key -subj "/CN=client1" -out leaf.csr
printf 'basicConstraints=CA:FALSE\n' >leaf.ext
openssl x509 -req -in leaf.csr -CA issuing.crt -CAkey issuing.key -set_serial 7 -days 36500 -extfile leaf.ext -out leaf.crt 2>/dev/null

# imposters: the subject and the key identifier of the real thing, another key
selfsigned imp-issuing-rsa "Test Issuing CA" imposter-rsa "$(ski_of issuing.crt)"
selfsigned imp-issuing-ec "Test Issuing CA" imposter-ec "$(ski_of issuing.crt)"
selfsigned imp-root-ec "Test Root CA" imposter-ec "$(ski_of root.crt)"
# the imposters' CRLs: crl() wants <name>.key beside <name>.crt
cp imposter-rsa.key imp-issuing-rsa.key
cp imposter-ec.key imp-issuing-ec.key
cp imposter-ec.key imp-root-ec.key

# the old self-signed certificate signs for the same key, so its CRL is the issuing one: crl() uses issuing.crt
# ---- CRLs, one PEM each
crl root root.crl "$LAST" "$NEXT"
crl issuing issuing.crl "$LAST" "$NEXT"
crl issuing issuing-2.crl "$LAST" "$NEXT"      # a second CRL of the same key (crlnumber 02)
crl unrelated unrelated.crl "$LAST" "$NEXT"
crl issuing issuing-expired.crl "$OLD_LAST" "$OLD_NEXT"
crl root root-expired.crl "$OLD_LAST" "$OLD_NEXT"
crl imp-issuing-rsa imp-issuing-rsa.crl "$LAST" "$NEXT"
crl imp-issuing-ec imp-issuing-ec.crl "$LAST" "$NEXT"
crl imp-root-ec imp-root-ec.crl "$LAST" "$NEXT"

# the imposters' CRLs carry the right issuer name and the right authorityKeyIdentifier; nothing but the signature tells them from the real one.
# This is checked here, so that a rerun that makes a CRL which is not an imposter stops.
for f in imp-issuing-rsa imp-issuing-ec; do
  test "$(openssl crl -in "$f.crl" -noout -issuer -nameopt RFC2253)" = "$(openssl crl -in issuing.crl -noout -issuer -nameopt RFC2253)"
  test "$(openssl crl -in "$f.crl" -noout -text | grep -A1 'Authority Key Identifier' | tail -n 1 | tr -d ' ')" = \
    "$(openssl crl -in issuing.crl -noout -text | grep -A1 'Authority Key Identifier' | tail -n 1 | tr -d ' ')"
done
# and "openssl crl -verify" must say it is not issuing.crt's: a self-check of the fixture, with the real certificate
if openssl crl -in imp-issuing-rsa.crl -noout -verify -CAfile issuing.crt >/dev/null 2>&1; then echo "fixture error: imposter verifies" >&2; exit 1; fi
if openssl crl -in imp-issuing-ec.crl -noout -verify -CAfile issuing.crt >/dev/null 2>&1; then echo "fixture error: ec imposter verifies" >&2; exit 1; fi
openssl crl -in issuing.crl -noout -verify -CAfile issuing.crt >/dev/null 2>&1
openssl crl -in root.crl -noout -verify -CAfile root.crt >/dev/null 2>&1

# ---- the CA files
cat root.crt issuing.crt >"$OUT/ca-good.pem"
cat issuing.crt root.crt >"$OUT/ca-good-reversed.pem"
cat root.crt issuing.crt legacy.crt >"$OUT/ca-upgraded.pem"
cat root.crt issuing.crt issuing.crt >"$OUT/ca-duplicate.pem"
cat root.crt issuing.crt unrelated.crt >"$OUT/ca-extra-ca.pem"
cat root.crt issuing.crt renamed.crt >"$OUT/ca-one-key-two-subjects.pem"
cat root.crt issuing.crt leaf.crt >"$OUT/ca-with-leaf.pem"
cat root.crt issuing.crt root.crl >"$OUT/ca-with-crl.pem"
: >"$OUT/ca-empty.pem"
{ printf 'This is the chain of my CA.\n'; cat root.crt issuing.crt; } >"$OUT/ca-stray-text.pem"
# a certificate whose body is damaged (valid base64, not a certificate)
awk 'NR==3 { gsub(/[A-Za-z0-9]/, "A") } { print }' issuing.crt >issuing-damaged.crt
cat root.crt issuing-damaged.crt >"$OUT/ca-damaged.pem"
# cut off inside a PEM block
{ cat root.crt; head -n 5 issuing.crt; } >"$OUT/ca-cut.pem"
# a second begin line before the end line, and an end line that does not match the begin line
{ head -n 3 root.crt; cat issuing.crt; } >"$OUT/ca-nested.pem"
{ cat root.crt; sed 's/END CERTIFICATE/END X509 CRL/' issuing.crt; } >"$OUT/ca-mismatch.pem"

# ---- the CRL files
cat root.crl issuing.crl >"$OUT/crl-good.pem"
cat issuing.crl root.crl >"$OUT/crl-good-reversed.pem"
cp root.crl "$OUT/crl-root-only.pem"                                     # (a)
cp issuing.crl "$OUT/crl-issuing-only.pem"                               # (b)
cat root.crl unrelated.crl >"$OUT/crl-unrelated-instead-of-issuing.pem"  # (c)
cat root.crl issuing.crl unrelated.crl >"$OUT/crl-unrelated-third.pem"   # (d)
: >"$OUT/crl-empty.pem"                                                  # (e)
{ cat root.crl; head -n 4 issuing.crl; } >"$OUT/crl-cut.pem"             # (f)
cat root.crl issuing.crl issuing-2.crl >"$OUT/crl-two-of-one-key.pem"    # (g)
cat root.crl issuing-expired.crl >"$OUT/crl-expired-issuing.pem"         # (h)
cat root-expired.crl issuing.crl >"$OUT/crl-expired-root.pem"            # (h)
# (h) with a valid CRL of the issuing key already in the file: the genuine expired issuing CRL beside the valid one, in both orders. Two CRLs are
# signed by one key, so the file is refused for that (naming both), and an expired one must not be waved through for being the second (or the first).
cat root.crl issuing.crl issuing-expired.crl >"$OUT/crl-good-then-expired-issuing.pem"
cat root.crl issuing-expired.crl issuing.crl >"$OUT/crl-expired-then-good-issuing.pem"
cat root.crl imp-issuing-rsa.crl >"$OUT/crl-imposter-instead-of-issuing.pem"      # (j) same kind of key as the issuing one
cat root.crl issuing.crl imp-issuing-rsa.crl >"$OUT/crl-imposter-third.pem"       # (j) as a third
cat root.crl imp-issuing-ec.crl >"$OUT/crl-imposter-ec-instead-of-issuing.pem"    # (j) another kind of key
cat imp-root-ec.crl issuing.crl >"$OUT/crl-imposter-instead-of-root.pem"          # (j) for the root: a key of the same kind
cat root.crl issuing.crl issuing.crl >"$OUT/crl-third-copy.pem"          # the right two plus a third copy of one
cat root.crl issuing.crl root.crt >"$OUT/crl-with-cert.pem"              # a certificate in the CRL file
{ printf 'crl bundle, made by hand\n'; cat root.crl issuing.crl; } >"$OUT/crl-stray-text.pem"
awk 'NR==3 { gsub(/[A-Za-z0-9]/, "A") } { print }' issuing.crl >issuing-damaged.crl
cat root.crl issuing-damaged.crl >"$OUT/crl-damaged.pem"
{ cat root.crl; head -n 3 issuing.crl; cat issuing.crl; } >"$OUT/crl-nested.pem"
{ cat root.crl; sed 's/END X509 CRL/END CERTIFICATE/' issuing.crl; } >"$OUT/crl-mismatch.pem"

# a CRL signed by the issuing KEY under another NAME: the renamed certificate has the issuing key and another subject. Rule 3 wants the issuer
# name to be the subject of the key's certificates, so this CRL does not serve the key.
cp issuing.key renamed.key
crl renamed renamed.crl "$LAST" "$NEXT"
cat root.crl renamed.crl >"$OUT/crl-right-key-wrong-name.pem"

# ---- a CA file of 32 certificates (root, issuing, and 30 more CAs of 30 keys), for the position in the message and for the cost
: >"$OUT/ca-many.pem"
: >"$OUT/crl-many.pem"
: >"$OUT/crl-many-missing-17.pem"
cat root.crt issuing.crt >>"$OUT/ca-many.pem"
cat root.crl issuing.crl >>"$OUT/crl-many.pem"
cat root.crl issuing.crl >>"$OUT/crl-many-missing-17.pem"
for n in $(seq 1 30); do
  genkey "extra$n" ec
  selfsigned "extra$n" "Extra CA $n" "extra$n"
  crl "extra$n" "extra$n.crl" "$LAST" "$NEXT"
  cat "extra$n.crt" >>"$OUT/ca-many.pem"
  cat "extra$n.crl" >>"$OUT/crl-many.pem"
  if [ "$n" != 17 ]; then cat "extra$n.crl" >>"$OUT/crl-many-missing-17.pem"; fi
done

ls "$OUT" | wc -l
