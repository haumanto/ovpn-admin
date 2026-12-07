#!/usr/bin/env bash
# The init command of v0.5.0 (SPEC.md 1.2): makes the tls-crypt-v2 server key on a master whose PKI already exists. It is the ONE act that ends
# every client config issued before it, so it is a command the operator runs, once, and nothing else creates the key on an existing PKI:
#
#   docker compose -p openvpn-master run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn
#
# It needs the easy-rsa mount and the openvpn binary, nothing else. It does not run configure.sh.
#
# It IGNORES ITS ARGUMENTS: "docker compose run --entrypoint X service" keeps the service's command: as arguments, so this script may be
# started with /etc/openvpn/setup/configure.sh as $1. Nothing below reads "$@".
#
#   OVPN_ROLE=slave          refuses, changes nothing (the key comes from the master by the sync)
#   no PKI yet               ERROR, exit 1 (a fresh install makes the key by itself, no init is needed)
#   key present and valid    says so, exit 0, changes nothing (valid: the whole key, and KEY.sha256 matches it; tcv2_key_ok)
#   key present, not valid   ERROR, exit 1, changes nothing (never regenerated: that would be a silent second re-issue; a key with no
#                            KEY.sha256 is not valid, and the digest is not made here either)
#   key missing              creates it (umask 077, KEY.new, whole-key check, KEY.sha256, mv), prints the sentence below, exit 0
#
# TCV2_EASYRSA_DIR is for the tests only: the directory that holds pki/ (default /etc/openvpn/easyrsa, the mount of the image).
set -eu

# shellcheck source=tls-crypt-v2.sh
. "$(dirname "${BASH_SOURCE[0]}")/tls-crypt-v2.sh"

EASY_RSA_LOC="${TCV2_EASYRSA_DIR:-/etc/openvpn/easyrsa}"
SERVER_CERT="${EASY_RSA_LOC}/pki/issued/server.crt"
KEY="${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key"

if [ "${OVPN_ROLE:-master}" = "slave" ]; then
  echo "ERROR: this is a slave (OVPN_ROLE=slave): the tls-crypt-v2 server key comes from the master with the sync, a slave never creates it. Run this command on the master. Nothing was changed." >&2
  exit 1
fi

if [ ! -e "${SERVER_CERT}" ]; then
  echo "ERROR: there is no PKI under ${EASY_RSA_LOC}/pki yet (no ${SERVER_CERT}): a fresh install makes the key by itself at its first start, no init command is needed. Nothing was changed." >&2
  exit 1
fi

if [ -e "${KEY}" ] || [ -L "${KEY}" ]; then
  if tcv2_key_ok "${KEY}"; then
    echo "the tls-crypt-v2 server key is there and valid (${KEY}): nothing was changed."
    exit 0
  fi
  echo "ERROR: ${KEY} ${TCV2_KEY_WHY}. It is not replaced here: a new key would end every config handed out since the upgrade. Nothing was changed. Restore the key file, and ${KEY}.sha256 beside it, from a backup; only if the key is lost for good, move it away by hand and run this command again." >&2
  exit 1
fi

if ! tcv2_create "${KEY}"; then
  echo "ERROR: the tls-crypt-v2 server key could not be created (openvpn --genkey tls-crypt-v2-server failed or wrote no key). No key was left behind." >&2
  exit 1
fi
echo "tls-crypt-v2 server key created: every client config issued before now is refused once the server starts. Download a new one for every user from the panel."
