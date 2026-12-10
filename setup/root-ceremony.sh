#!/usr/bin/env bash
# The root ceremony of v0.6.0 (SPEC.md section 8, decision D14): the one script an operator runs to make the offline root once and to have it
# sign the request of the issuing CA. It runs in the project's own openvpn image, with --network none, on a computer that is not the VPN host.
# It wraps easy-rsa. It never takes the passphrase as an argument: easy-rsa asks for it (EASYRSA_PASSIN / EASYRSA_PASSOUT, easy-rsa's own
# settings, are honoured by easy-rsa itself and are not read here).
#
#   root-ceremony.sh init [--name "<common name>"]      make the root on /root-ca (ROOT-A), once
#   root-ceremony.sh sign <request> [--days N] [--replace-issuing-key]
#                                                       sign the issuing request; write the bundle to /transfer/root-bundle/
#   root-ceremony.sh copy                               copy /root-ca to /root-b (ROOT-B), after every signing
#
# Where the root key lives: /root-ca/pki/private/ca.key, on the medium mounted at /root-ca, encrypted with the passphrase (AES-256, easy-rsa's
# default for a key with a passphrase), mode 0600. It is never written anywhere else by this script, and never into the bundle: the bundle holds
# only public files (root-ca.crt, ca.crt, root-crl.pem, root-ca.id and a manifest of their SHA-256 sums). The VPN server never needs the root
# key: a start, a revoke and every panel action read root-ca.crt and root-crl.pem only.
#
# Environment for the paths (the defaults are the mounts of SPEC.md 8.4): ROOT_CA_DIR (/root-ca), ROOT_B_DIR (/root-b), TRANSFER_DIR (/transfer).
set -euo pipefail
umask 077

ROOT_CA_DIR=${ROOT_CA_DIR:-/root-ca}
ROOT_B_DIR=${ROOT_B_DIR:-/root-b}
TRANSFER_DIR=${TRANSFER_DIR:-/transfer}
ROOT_PKI=${ROOT_CA_DIR}/pki
DEFAULT_NAME="ovpn-admin offline root"
DEFAULT_DAYS=1095 # D15: the issuing certificate and the root's CRL, 365 to 1825 by option
ROOT_DAYS=7300    # D15: the root itself
ROOT_KEY_SIZE=4096

die() {
  echo "root-ceremony: $*" >&2
  exit 1
}

rsa() { # easy-rsa on the root's own PKI, never on a VPN server's
  easyrsa --pki="${ROOT_PKI}" "$@"
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# body_hashes FILE: the SHA-256 of the DER body of every PEM block of FILE, one line, separated by one space (root-ca.id line 2, SPEC.md 3.1).
body_hashes() {
  local f=$1 out="" line b64="" inblock=0 h
  while IFS= read -r line || [ -n "${line}" ]; do
    case ${line} in
      "-----BEGIN "*) inblock=1; b64="" ;;
      "-----END "*)
        h=$(printf '%s' "${b64}" | base64 -d | sha256sum | cut -d' ' -f1)
        out="${out:+${out} }${h}"
        inblock=0
        ;;
      *) if [ "${inblock}" = 1 ]; then case ${line} in *:*) ;; *) b64="${b64}${line}" ;; esac; fi ;;
    esac
  done <"${f}"
  printf '%s\n' "${out}"
}

subject_of_req() { openssl req -in "$1" -noout -subject -nameopt RFC2253 | sed 's/^subject=//'; }
subject_of_crt() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253 | sed 's/^subject=//'; }
pubkey_of_req() { openssl req -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
pubkey_of_crt() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }

cmd_init() {
  local name=${DEFAULT_NAME}
  while [ $# -gt 0 ]; do
    case $1 in
      --name) [ $# -ge 2 ] || die "--name needs a value"; name=$2; shift 2 ;;
      --name=*) name=${1#--name=}; shift ;;
      *) die "init: unknown argument $1" ;;
    esac
  done
  [ -d "${ROOT_CA_DIR}" ] || die "${ROOT_CA_DIR} is not mounted (the ROOT-A medium)"
  # once: a medium that holds a root keeps it; init never makes a second root and never rewrites a root key
  if [ -e "${ROOT_PKI}" ]; then
    die "${ROOT_PKI} exists: this medium holds a root already. init makes a root once and changed nothing. Use sign."
  fi
  rsa --batch init-pki >/dev/null
  # the root's own CA type file: easy-rsa's, unchanged; the root signs one issuing CA at a time
  rsa --batch --keysize="${ROOT_KEY_SIZE}" --days="${ROOT_DAYS}" --req-cn="${name}" build-ca >/dev/null
  chmod 0600 "${ROOT_PKI}/private/ca.key"
  if ! head -1 "${ROOT_PKI}/private/ca.key" | grep -q 'ENCRYPTED'; then
    die "the root key was written without a passphrase; it must be encrypted (SPEC.md D14). Remove ${ROOT_PKI} and run init again."
  fi
  echo "root made on ${ROOT_CA_DIR}: ${name}"
  echo "root fingerprint (SHA-256 of root-ca.crt), write it on paper: $(sha256_of "${ROOT_PKI}/ca.crt")"
}

cmd_sign() {
  local req="" days=${DEFAULT_DAYS} replace=0
  while [ $# -gt 0 ]; do
    case $1 in
      --days) [ $# -ge 2 ] || die "--days needs a value"; days=$2; shift 2 ;;
      --days=*) days=${1#--days=}; shift ;;
      --replace-issuing-key) replace=1; shift ;;
      -*) die "sign: unknown option $1" ;;
      *) [ -z "${req}" ] || die "sign: one request only"; req=$1; shift ;;
    esac
  done
  [ -n "${req}" ] || die "sign: name the request, for example /transfer/ca.req"
  case ${days} in '' | *[!0-9]*) die "--days must be a number from 365 to 1825" ;; esac
  [ "${days}" -ge 365 ] && [ "${days}" -le 1825 ] || die "--days must be a number from 365 to 1825"
  [ -f "${ROOT_PKI}/ca.crt" ] && [ -f "${ROOT_PKI}/private/ca.key" ] || die "no root on ${ROOT_CA_DIR}: run init first (once)"
  [ -f "${req}" ] || die "the request ${req} does not exist"
  openssl req -in "${req}" -noout -verify >/dev/null 2>&1 || die "${req} is not a request whose signature verifies"
  [ -d "${TRANSFER_DIR}" ] || die "${TRANSFER_DIR} is not mounted (the TRANSFER medium)"

  local subj rootsubj key prev renewal=0 other=() n
  subj=$(subject_of_req "${req}")
  rootsubj=$(subject_of_crt "${ROOT_PKI}/ca.crt")
  [ "${subj}" != "${rootsubj}" ] || die "the request's subject (${subj}) is the root's own name; the two must differ (D15). Nothing was signed."
  key=$(pubkey_of_req "${req}")
  # what the root has signed before: a renewal signs the same key again (D16); a different key is refused unless it replaces the old one
  for prev in "${ROOT_PKI}"/issued/*.crt; do
    [ -f "${prev}" ] || continue
    if [ "$(pubkey_of_crt "${prev}")" = "${key}" ]; then
      renewal=1
    else
      other+=("${prev}")
    fi
  done
  if [ "${#other[@]}" -gt 0 ] && [ "${renewal}" = 0 ] && [ "${replace}" = 0 ]; then
    die "this root has signed a different issuing key before (${other[*]}). Signing a new key is a recovery (docs/ROOT-CA.md); run sign with --replace-issuing-key to revoke the earlier one. Nothing was signed."
  fi

  echo "this computer's date and time: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  echo "SHA-256 of the request: $(sha256_of "${req}")"
  if [ "${renewal}" = 1 ]; then echo "renewal: this root has signed this key before"; fi
  printf 'Compare it with your paper, character by character. Is it the same? (yes/no) '
  local answer=""
  read -r answer || true
  [ "${answer}" = "yes" ] || die "not confirmed; nothing was signed"

  if [ "${replace}" = 1 ]; then
    for prev in "${other[@]}"; do
      n=$(basename "${prev}" .crt)
      rsa --batch revoke "${n}" superseded >/dev/null
    done
  fi
  n="issuing-$(date -u +%Y%m%d%H%M%S)"
  [ ! -e "${ROOT_PKI}/reqs/${n}.req" ] || die "a request named ${n} exists already; wait one second and run sign again"
  rsa --batch import-req "${req}" "${n}" >/dev/null
  rsa --batch --days="${days}" --subca-len=0 sign-req ca "${n}" preserve >/dev/null
  EASYRSA_CRL_DAYS=${days} rsa --batch gen-crl >/dev/null

  local out=${TRANSFER_DIR}/root-bundle tmp
  tmp=$(mktemp -d "${TRANSFER_DIR}/.root-bundle.XXXXXX")
  cp "${ROOT_PKI}/ca.crt" "${tmp}/root-ca.crt"
  # the PEM block alone: easy-rsa's issued file starts with a text dump, and the start check refuses text outside PEM blocks (SPEC.md 5.5)
  openssl x509 -in "${ROOT_PKI}/issued/${n}.crt" -out "${tmp}/ca.crt"
  cp "${ROOT_PKI}/crl.pem" "${tmp}/root-crl.pem"
  {
    sha256_of "${tmp}/root-ca.crt"
    body_hashes "${ROOT_PKI}/private/ca.key"
    date -u +%Y-%m-%dT%H:%M:%SZ
  } >"${tmp}/root-ca.id"
  (cd "${tmp}" && sha256sum root-ca.crt ca.crt root-crl.pem root-ca.id >manifest)
  chmod 0644 "${tmp}"/*
  chmod 0755 "${tmp}"
  if [ -e "${out}" ]; then
    mv "${out}" "${out}.previous-$(date -u +%Y%m%d%H%M%S)"
  fi
  mv "${tmp}" "${out}"
  echo "bundle written: ${out}"
  echo "root fingerprint: $(sha256_of "${out}/root-ca.crt")"
  echo "signed-until date, write it on paper: $(openssl x509 -in "${out}/ca.crt" -noout -enddate | sed 's/^notAfter=//')"
}

cmd_copy() {
  [ -d "${ROOT_PKI}" ] || die "no root on ${ROOT_CA_DIR}"
  [ -d "${ROOT_B_DIR}" ] || die "${ROOT_B_DIR} is not mounted (the ROOT-B medium)"
  cp -a "${ROOT_CA_DIR}/." "${ROOT_B_DIR}/"
  echo "copied ${ROOT_CA_DIR} to ${ROOT_B_DIR}"
}

[ $# -ge 1 ] || die "usage: root-ceremony.sh init|sign|copy"
sub=$1
shift
case ${sub} in
  init) cmd_init "$@" ;;
  sign) cmd_sign "$@" ;;
  copy) cmd_copy "$@" ;;
  *) die "usage: root-ceremony.sh init|sign|copy" ;;
esac
