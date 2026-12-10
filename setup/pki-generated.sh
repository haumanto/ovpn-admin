#!/usr/bin/env bash
# The three generated files of v0.6.0 (SPEC.md 3.1, decision D6), as the start script of a master writes them: what OpenVPN's "ca",
# "extra-certs" and "crl-verify" options read (setup/openvpn.conf) and what the start check (setup/crl-set-check.sh, run by configure.sh right
# after this) examines. Sourced by setup/configure.sh; it defines functions only and changes nothing when it is sourced.
#
#   pki_generated_assemble <pki directory>
#
# What is written (3.1). With a root (root-ca.crt, root-crl.pem and root-ca.id all in pki/, put there by the installer, 7.3):
#   server-chain.crt  ca.crt, and nothing else                         (3.1: "ca.crt, and nothing else")
#   ca-chain.crt      root-ca.crt, then legacy-ca.crt while it is there, else root-ca.crt, then ca.crt (Conductor ruling 1 on t_1f0fe656)
#   crl-bundle.pem    crl.pem, then root-crl.pem
# Why ca-chain.crt never holds ca.crt and legacy-ca.crt together: both carry the subject of the issuing CA, and OpenVPN 2.6.23 and 2.7.10
# refuse such a CA file at start ("Cannot load CA certificate file ... (entry 3 did not validate)", then "Exiting due to fatal error").
# legacy-ca.crt takes the place of ca.crt while it is there: a client from before the root sends the old self-signed certificate with its
# own and names it by serial, so the server needs that certificate as an anchor; with root-ca.crt + ca.crt the server refuses it
# ("self-signed certificate in certificate chain"). Measured on both daemons with an old, a new, and two revoked clients.
# With none of the three root files (one authority, an install that has no root yet): server-chain.crt and ca-chain.crt are ca.crt, and
# crl-bundle.pem is crl.pem, byte for byte. With one or two of them nothing is written (all or none).
# Nothing is signed or regenerated here: each file is a join of what easy-rsa and the installer already wrote. The root key is never read.
#
# The order is the one of SPEC.md 7.3, step 6: every file is first written whole to a temp file in pki/ and then renamed into place, and
# the CRL bundle is renamed last. 7.3 step 4 (the candidates are checked before anything OpenVPN reads is replaced) is, at a start, the start
# check that configure.sh runs right after this: OpenVPN is not started before it passes (7.1, S2: gen-crl, assemble the three generated
# files, run 5.5 and 5.3, the gates, start).
# What a stop leaves (a kill, power, an error): any of the three may be the old file or missing; a temp file .<name>.tmp may be left in pki/.
# None of that starts OpenVPN: the start check reads ca-chain.crt and crl-bundle.pem and refuses, naming the file or the cause, while the
# pair does not match; and the next start of the master writes all three again before the check (a temp file left over is overwritten).
#
# Idempotent: a file whose content would not change is not written again (its temp file is removed and the file keeps its inode and its
# time). So a second run over the same ca.crt and crl.pem changes no file.
#
# Returns 0 when all three are in place; otherwise 1 and one line on stderr that names what failed. It never exits the caller: configure.sh
# goes on to the start check, which then refuses and waits (D24) with its own sentence.

# pki_generated_put <pki> <name> <source file>...: the sources joined in order into pki/.<name>.tmp, then renamed to pki/<name> (0644), or
# the temp file removed when pki/<name> already holds exactly those bytes.
pki_generated_put() {
  local pki=$1 name=$2 tmp src
  shift 2
  tmp="${pki}/.${name}.tmp"
  for src in "$@"; do
    if [ ! -f "${src}" ] || [ ! -s "${src}" ]; then
      echo "ERROR: ${name} is not written: ${src} is missing or empty" >&2
      return 1
    fi
  done
  if ! cat -- "$@" >"${tmp}"; then
    rm -f -- "${tmp}"
    echo "ERROR: ${name} is not written: the temp file ${tmp} could not be written" >&2
    return 1
  fi
  if [ -f "${pki}/${name}" ] && [ ! -L "${pki}/${name}" ] && cmp -s -- "${tmp}" "${pki}/${name}"; then
    rm -f -- "${tmp}"
    chmod 0644 "${pki}/${name}" || return 1
    return 0
  fi
  if ! chmod 0644 "${tmp}" || ! mv -f -- "${tmp}" "${pki}/${name}"; then
    echo "ERROR: ${name} is not written: ${tmp} could not be renamed to ${pki}/${name}" >&2
    return 1
  fi
}

pki_generated_assemble() {
  local pki=$1 f have=() missing=() chain=()
  # the three root files (7.1): all of them or none. With one or two, nothing is written and the start check refuses on its own; the files
  # are never assembled as the single-authority set while a root is half there (the start's root-state block names the missing ones first).
  for f in root-ca.crt root-crl.pem root-ca.id; do
    if [ -e "${pki}/${f}" ] || [ -L "${pki}/${f}" ]; then have+=("${f}"); else missing+=("pki/${f}"); fi
  done
  if [ "${#have[@]}" -ne 0 ] && [ "${#missing[@]}" -ne 0 ]; then
    echo "ERROR: the generated files are not written: the root files in pki/ are incomplete: ${missing[*]}" >&2
    return 1
  fi
  pki_generated_put "${pki}" server-chain.crt "${pki}/ca.crt" || return 1
  if [ "${#have[@]}" -eq 0 ]; then
    # one authority: no root yet
    pki_generated_put "${pki}" ca-chain.crt "${pki}/ca.crt" || return 1
    pki_generated_put "${pki}" crl-bundle.pem "${pki}/crl.pem" || return 1
    return 0
  fi
  # a root: root-ca.crt, then legacy-ca.crt while it is there, else ca.crt (never both, see the head of this file); crl.pem, then root-crl.pem
  if [ -e "${pki}/legacy-ca.crt" ] || [ -L "${pki}/legacy-ca.crt" ]; then
    chain=("${pki}/root-ca.crt" "${pki}/legacy-ca.crt")
  else
    chain=("${pki}/root-ca.crt" "${pki}/ca.crt")
  fi
  pki_generated_put "${pki}" ca-chain.crt "${chain[@]}" || return 1
  # last: the file OpenVPN reads at every connection (7.3 step 6, "the CRL bundle last")
  pki_generated_put "${pki}" crl-bundle.pem "${pki}/crl.pem" "${pki}/root-crl.pem" || return 1
}
