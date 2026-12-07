#!/usr/bin/env bash
# The tls-crypt-v2 functions of the openvpn image, sourced by configure.sh and by tls-crypt-v2-init.sh (not run on its own). A file of
# functions, like slave-wait.sh, so that a test can run the real code (tls_crypt_v2_test.go). SPEC.md of v0.5.0, sections 1.2, 1.3 and 9.
#
#   tcv2_create KEY                  make the server key (umask 077, KEY.new, whole-key check, KEY.sha256, rename). Used by a fresh master and by the init command.
#   tcv2_key_ok FILE                 the ONE check of the server key, used at every call site (creation, the init command, the master's start,
#                                    the slave's wait, the gate): layer 1 reads the whole key, layer 2 compares its sha256 with KEY.sha256.
#                                    On failure TCV2_KEY_WHY holds the reason, a text that follows the path.
#   tcv2_quiet CMD ARGS...           run CMD with tracing off, and put the caller's trace state back (K1: the key must never be traced)
#   tcv2_remove_record               remove the record handshake-wrap of an earlier start; non-zero when it cannot be removed
#   tcv2_master_key_block KEY        a master with no key, or with a key that is not one: ERROR text, non-zero. Never creates or replaces a key
#   tcv2_slave_wait_key KEY          a slave without the key: waits, never exits, never creates
#   tcv2_chmod_keys PKI              chmod 600 on the server key and on private/server.key, each when it exists
#   tcv2_gate CONF                   the start gate: refuses what it cannot read, and a config that is not tls-crypt-v2 with auth SHA256 or stronger
#   tcv2_write_record KEY AUTH       the record of section 9, written after the gate passed
#
# No function here uses "set -e": the callers test the results, and every step that can fail says so with an explicit return.

TCV2_KEY_HEADER='-----BEGIN OpenVPN tls-crypt-v2 server key-----'
TCV2_KEY_FOOTER='-----END OpenVPN tls-crypt-v2 server key-----'
TCV2_INIT_COMMAND='docker compose -p openvpn-master run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn'

# ---- the server key check (v0.5.0 F1, F8, F9) --------------------------------------------------------------------------------------
# One function, two layers; there is no weaker check anywhere.
#
# Layer 1, the whole file (tcv2_key_layer1): a regular file, not a symbolic link (F9: a link can be repointed under a running server, and
# the panel's import and mint refuse one too); no NUL byte; exactly 5 lines, the last one ending in a newline: the BEGIN line, three lines of
# base64 text, the END line; the three body lines are only [A-Za-z0-9+/=], 172 characters together, and they decode to exactly 128 bytes
# (measured on real server keys of both pinned images, openvpn 2.6 and 2.7: 128 bytes, 5 lines). It sees a key that is cut, emptied, has a
# line removed (F8: a body line removed with the END line kept still loads silently in the daemon, so the count of lines matters) or has
# text after the END line.
#
# Layer 2, the digest (tcv2_key_layer2): KEY.sha256, written at creation from the same bytes by tcv2_create ("<sha256>  <file name>", the
# line sha256sum prints), must equal the sha256 of the key on every check. It sees what layer 1 cannot: one character of the body changed
# to another base64 character. The daemon loads such a key without a word, as a different key, and then every client key made from the real
# one is refused while the self-test says PASS (QA F1). A missing digest file is a failure, never created from the key that is there (that
# would let a garbled key vouch for itself); the message names the one command that records it. The file travels with the key: the sync
# archive of the master holds everything of pki/ but the CA key, so a slave has both.
#
# Known limits, said here so that nobody reads more into the check than it does:
#  - a key that was already corrupt BEFORE its digest was written is not caught by layer 2. tcv2_create runs layer 1 on the new key first,
#    so what layer 1 can see is caught at creation; a one-character garble before the digest exists is seen by nothing;
#  - truncation and F8 (one body line removed, the END line kept; QA measured that the daemon loads this one silently) are refused here by
#    layer 1 (count of lines, decoded size) and, once a digest exists, by layer 2. That is true of those shapes, not of every possible
#    damage: a change that keeps the lines, the alphabet and the size is layer 2's alone;
#  - a key and its digest file both replaced by another consistent pair is a different key that passes, as it must;
#  - the check is of the file at the moment it is made: a change after the gate and before openvpn reads it is not seen (the record
#    handshake-wrap carries the digest of the key at the gate, and the self-test compares it with the file later).
TCV2_KEY_BODY_CHARS=172
TCV2_KEY_BODY_BYTES=128
TCV2_KEY_WHY=""
# which layer refused the last tcv2_key_ok: 1 (the file) or 2 (the digest)
TCV2_KEY_LAYER=1
# the one command that records the digest of a key the operator knows to be the good one (UPGRADING.md, v0.4.4 to v0.5.0)
TCV2_RECORD_COMMAND="docker compose -p openvpn-master run --rm --no-deps --entrypoint /bin/sh openvpn -c 'cd /etc/openvpn/easyrsa/pki && sha256sum tls-crypt-v2-server.key > tls-crypt-v2-server.key.sha256'"

# ---- no trace of the key (K1) --------------------------------------------------------------------------------------------------------
# configure.sh runs under "set -x". The key check builds the body of the server key in a shell variable (body="${body}${line}"), and a
# traced run prints every expansion of that line: the whole 172-character body went into the container log, and so into every log
# collected from it. The functions that hold the key, or the key's digest next to its name, run through tcv2_quiet: tracing is switched
# off before the function starts and put back, as the caller had it, before the call returns. It sits in the functions and not at the call
# sites, so that no caller can bring the leak back by wrapping a call in "set -x"; and one helper restores it on every return, the failures
# included. What a quiet function prints itself (an echo, TCV2_KEY_WHY) is not trace and is not touched.
#   tcv2_quiet CMD ARGS...   run CMD with tracing off; the trace state of the caller and CMD's return status come back unchanged
tcv2_quiet() {
  local _xt=""
  case "$-" in *x*) _xt=1; { set +x; } 2>/dev/null ;; esac
  "$@"
  local _rc=$?
  if [ -n "${_xt}" ]; then set -x; fi
  return "${_rc}"
}

# tcv2_key_layer1 FILE: sets TCV2_KEY_WHY on failure
tcv2_key_layer1() {
  tcv2_quiet _tcv2_key_layer1 "$@"
}

_tcv2_key_layer1() {
  local LC_ALL=C f="$1" line n=0 body="" size nonul decoded b64re='^[A-Za-z0-9+/=]+$'
  TCV2_KEY_WHY=""
  if [ -L "${f}" ]; then
    TCV2_KEY_WHY="is a symbolic link: the server key must be a regular file at its own path"
    return 1
  fi
  if [ ! -f "${f}" ]; then
    TCV2_KEY_WHY="is not a regular file"
    return 1
  fi
  if [ ! -s "${f}" ]; then
    TCV2_KEY_WHY="is empty"
    return 1
  fi
  size="$(wc -c <"${f}" 2>/dev/null)" || size=""
  nonul="$(tr -d '\000' <"${f}" 2>/dev/null | wc -c)" || nonul=""
  if [ -z "${size}" ] || [ "${size}" != "${nonul}" ]; then
    TCV2_KEY_WHY="holds a NUL byte or cannot be read"
    return 1
  fi
  if [ "$(tail -c 1 "${f}" 2>/dev/null | od -An -tx1 | tr -d ' \n')" != "0a" ]; then
    TCV2_KEY_WHY="does not end in a line end (it is cut short)"
    return 1
  fi
  while IFS= read -r line || [ -n "${line}" ]; do
    n=$((n + 1))
    case "${n}" in
      1)
        if [ "${line}" != "${TCV2_KEY_HEADER}" ]; then
          TCV2_KEY_WHY="does not start with the line ${TCV2_KEY_HEADER}"
          return 1
        fi
        ;;
      2 | 3 | 4)
        if ! [[ "${line}" =~ ${b64re} ]]; then
          TCV2_KEY_WHY="has a line ${n} that is not base64 text (the body of the key is damaged)"
          return 1
        fi
        body="${body}${line}"
        ;;
      5)
        if [ "${line}" != "${TCV2_KEY_FOOTER}" ]; then
          TCV2_KEY_WHY="has a line 5 that is not the line ${TCV2_KEY_FOOTER}"
          return 1
        fi
        ;;
      *)
        TCV2_KEY_WHY="has more than 5 lines: text after the END line"
        return 1
        ;;
    esac
  done <"${f}"
  if [ "${n}" -ne 5 ]; then
    TCV2_KEY_WHY="has ${n} lines, a server key has 5 (it is cut short or has a line removed)"
    return 1
  fi
  if [ "${#body}" -ne "${TCV2_KEY_BODY_CHARS}" ]; then
    TCV2_KEY_WHY="has a body of ${#body} characters, a server key has ${TCV2_KEY_BODY_CHARS} (the body of the key is damaged)"
    return 1
  fi
  decoded="$(
    set -o pipefail
    printf '%s' "${body}" | base64 -d 2>/dev/null | wc -c
  )" || decoded=""
  if [ "${decoded}" != "${TCV2_KEY_BODY_BYTES}" ]; then
    TCV2_KEY_WHY="has a body that does not decode to ${TCV2_KEY_BODY_BYTES} bytes (the body of the key is damaged)"
    return 1
  fi
}

# tcv2_key_digest FILE: prints the sha256 of FILE in hex; non-zero when it cannot be taken
tcv2_key_digest() {
  tcv2_quiet _tcv2_key_digest "$@"
}

_tcv2_key_digest() {
  local sha
  sha="$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1)" || return 1
  case "${sha}" in
    *[!0-9a-f]* | "") return 1 ;;
  esac
  [ "${#sha}" -eq 64 ] || return 1
  printf '%s' "${sha}"
}

# tcv2_key_layer2 FILE: sets TCV2_KEY_WHY on failure. Never creates the digest file.
tcv2_key_layer2() {
  tcv2_quiet _tcv2_key_layer2 "$@"
}

_tcv2_key_layer2() {
  local f="$1" side="$1.sha256" got want
  TCV2_KEY_WHY=""
  if [ ! -e "${side}" ] && [ ! -L "${side}" ]; then
    TCV2_KEY_WHY="has no recorded digest (${side} does not exist), so a change of the key since it was made cannot be told. This start does not record it: if you know this key is the good one, record it once with: ${TCV2_RECORD_COMMAND}"
    return 1
  fi
  if [ -L "${side}" ] || [ ! -f "${side}" ]; then
    TCV2_KEY_WHY="has a digest file (${side}) that is not a regular file"
    return 1
  fi
  if ! got="$(tcv2_key_digest "${f}")"; then
    TCV2_KEY_WHY="cannot be read to take its sha256"
    return 1
  fi
  want="$(head -c 201 "${side}" 2>/dev/null)" || want=""
  if [ "${want}" != "${got}  ${f##*/}" ]; then
    TCV2_KEY_WHY="does not match its recorded digest (${side}): the key was changed or damaged after it was made, or the digest file is not the key's. A damaged key can load without a word as a different key, and every client config is then refused"
    return 1
  fi
}

# tcv2_key_ok FILE: layer 1, then layer 2. On failure TCV2_KEY_WHY holds the reason; a caller prints "ERROR: FILE ${TCV2_KEY_WHY}".
tcv2_key_ok() {
  TCV2_KEY_LAYER=1
  tcv2_key_layer1 "$1" || return 1
  TCV2_KEY_LAYER=2
  tcv2_key_layer2 "$1"
}

# _tcv2_write_digest NEW KEY SIDENEW SIDE: the digest of NEW, in the form sha256sum prints for the name KEY has, into SIDENEW, then SIDE. Run
# through tcv2_quiet by tcv2_create: the line that writes it holds the sha256 of the key and the key's name together.
_tcv2_write_digest() {
  local new="$1" key="$2" sidenew="$3" side="$4" sha
  sha="$(_tcv2_key_digest "${new}")" || return 1
  { printf '%s  %s\n' "${sha}" "${key##*/}" >"${sidenew}" && chmod 0644 "${sidenew}"; } || return 1
  mv -f "${sidenew}" "${side}"
}

# Creation, exactly: umask 077, openvpn --genkey tls-crypt-v2-server KEY.new, layer 1 on KEY.new, the digest of those same bytes into
# KEY.sha256, mv -f, and the whole check on the result. Not a fallback to tls-auth in any case; a failure leaves no half key (the .new
# files and the key are removed) and returns non-zero.
tcv2_create() {
  local key="$1" new="$1.new" side="$1.sha256" sidenew="$1.sha256.new" sha
  rm -f "${new}" "${sidenew}" || return 1
  if ! (umask 077 && openvpn --genkey tls-crypt-v2-server "${new}"); then
    rm -f "${new}"
    return 1
  fi
  if ! tcv2_key_layer1 "${new}"; then
    echo "ERROR: the key openvpn made (${new}) ${TCV2_KEY_WHY}" >&2
    rm -f "${new}"
    return 1
  fi
  if ! tcv2_quiet _tcv2_write_digest "${new}" "${key}" "${sidenew}" "${side}"; then
    echo "ERROR: the digest of the new key cannot be written to ${side}" >&2
    rm -f "${new}" "${sidenew}" "${side}"
    return 1
  fi
  if ! mv -f "${new}" "${key}"; then
    rm -f "${new}" "${side}"
    return 1
  fi
  if ! tcv2_key_ok "${key}"; then
    echo "ERROR: the new key ${key} ${TCV2_KEY_WHY}" >&2
    rm -f "${key}" "${side}"
    return 1
  fi
}

# the directory that holds acl-capability (setup/ovpn-acl.sh, OVPN_ACL_QUEUE_DIR): configure.sh knows it as STATE_CONTROL_DIR once the layout
# is prepared; before that the same value is derived the way layout.sh derives it
tcv2_record_dir() {
  printf '%s' "${STATE_CONTROL_DIR:-${OVPN_STATE_DIR:-/var/lib/ovpn-admin}/control}"
}

tcv2_remove_record() {
  local rec
  rec="$(tcv2_record_dir)/handshake-wrap"
  if ! rm -f "${rec}"; then
    echo "ERROR: the record ${rec} of an earlier start cannot be removed: it would say a wrap this start has not checked. Stopping the container." >&2
    return 1
  fi
}

tcv2_master_key_block() {
  local key="$1"
  if [ ! -e "${key}" ] && [ ! -L "${key}" ]; then
    echo "ERROR: ${key} does not exist. This release takes tls-crypt-v2 only, and it does not create the server key by itself on a PKI that already has clients: creating it ends every client config issued before now, and every user then needs a new one (UPGRADING.md, v0.4.4 to v0.5.0). When you have read that, run once: ${TCV2_INIT_COMMAND} . Stopping the container." >&2
    return 1
  fi
  if ! tcv2_key_ok "${key}"; then
    echo "ERROR: ${key} ${TCV2_KEY_WHY}. It is not regenerated here: a new key would end every config handed out since the upgrade. Restore the key file, and the file ${key}.sha256 beside it, from a backup that has them. Only if the key is lost for good, move it away and run: ${TCV2_INIT_COMMAND} (every config is then refused and every user needs a new one). Stopping the container." >&2
    return 1
  fi
}

# test seam, as slave_wait_sleep is
tcv2_sleep() {
  sleep "$1"
}

# The slave's wait. The slave's panel is what fetches the key, and it lives in the network namespace of this container: an exit would
# leave a slave that can never get the key. So this never exits. A plain poll of the file every 5 seconds, not slave_wait_first_sync (that
# one polls the panel with a login that is unset by now). The caller switches the trace off around it.
tcv2_slave_wait_key() {
  local key="$1" n=0
  # A key that is not whole and checked yet (half copied, or its digest file not arrived) is a reason to keep waiting, never to exit: the
  # sync writes the key and tls-crypt-v2-server.key.sha256 one after the other.
  while ! tcv2_key_ok "${key}"; do
    if [ $((n % 12)) -eq 0 ]; then
      echo "slave: waiting for pki/tls-crypt-v2-server.key from the master (the master is older than v0.5.0, or no sync has brought the key yet); the VPN port stays closed until it arrives"
      if [ -e "${key}" ] || [ -L "${key}" ]; then
        if [ "${TCV2_KEY_LAYER}" = "2" ]; then
          echo "slave: the key file is there, but its digest file pki/tls-crypt-v2-server.key.sha256 is missing or does not match it: both come from the master with the sync; still waiting"
        else
          echo "slave: the key file that is there is not a whole server key (it ${TCV2_KEY_WHY}); still waiting"
        fi
      fi
    fi
    n=$((n + 1))
    tcv2_sleep 5
  done
}

tcv2_chmod_keys() {
  local pki="$1" f
  for f in "${pki}/tls-crypt-v2-server.key" "${pki}/private/server.key"; do
    if [ -e "${f}" ]; then
      if ! chmod 600 "${f}"; then
        echo "ERROR: cannot set mode 600 on ${f}. Stopping the container." >&2
        return 1
      fi
    fi
  done
}

# ---- the start gate (SPEC.md 1.3) ---------------------------------------------------------------------------------------------------
# It refuses; it does not interpret. A line is read only if the file is plain ASCII with no quote, backslash or angle bracket in its first
# token; anything else is refused. The numbers are the reading rules of the spec.

tcv2_gate_fail() {
  echo "ERROR: start gate: $*. Stopping the container (SPEC.md 1.3: setup/openvpn.conf takes tls-crypt-v2 and auth SHA256, nothing else of the wrap)." >&2
}

# tcv2_gate_locate FILE: "line N holds the byte 0xHH" for the first byte rule 1 refuses (a slow loop, run only after a refusal)
tcv2_gate_locate() {
  local n=1 pending=0 pend_line=0 h
  local -a bytes
  while read -r -a bytes; do
    for h in "${bytes[@]}"; do
      if [ "${pending}" -eq 1 ]; then
        pending=0
        if [ "${h}" != "0a" ]; then
          printf 'line %d holds a carriage return that is not directly before a line end (byte 0x0d)' "${pend_line}"
          return 0
        fi
      fi
      case "${h}" in
        0a) n=$((n + 1)) ;;
        09) ;;
        0d) pending=1; pend_line=${n} ;;
        [2-6][0-9a-f] | 7[0-9a-e])
          # 0x20 to 0x7e; 0x2f..0x7e are all printable too
          ;;
        *) printf 'line %d holds the byte 0x%s' "${n}" "${h}"; return 0 ;;
      esac
    done
  done < <(od -An -v -tx1 "$1")
  if [ "${pending}" -eq 1 ]; then
    printf 'line %d ends in a carriage return with no newline after it (byte 0x0d)' "${pend_line}"
    return 0
  fi
  printf 'a byte that is not printable ASCII, a tab or a line end'
}

# tcv2_gate CONF: sets TCV2_GATE_KEY (the path of the server key) and TCV2_GATE_AUTH (the digest, upper case) on success.
tcv2_gate() {
  local LC_ALL=C
  local conf="$1" bad where lineno line rc total tok name rest ws=$' \t'
  local -a words
  local n_v2=0 v2_nargs=0 v2_path="" n_auth=0 auth_nargs=0 auth_arg=""
  TCV2_GATE_KEY="" TCV2_GATE_AUTH=""
  if [ ! -f "${conf}" ] || [ ! -r "${conf}" ]; then
    tcv2_gate_fail "${conf} cannot be read"
    return 1
  fi

  # rule 1: bytes, on the whole file, before any line is read
  bad="$(tr -d '\011\012\015\040-\176' <"${conf}" | head -c 1 | od -An -tx1 | tr -d ' \n')"
  if [ -n "${bad}" ] || grep -q $'\r.' "${conf}" || [ "$(tail -c 1 "${conf}" | od -An -tx1 | tr -d ' \n')" = "0d" ]; then
    where="$(tcv2_gate_locate "${conf}")"
    tcv2_gate_fail "rule 1 (bytes): ${where}. Only printable ASCII, a tab and a line end (a newline, or a carriage return directly before it) may stand anywhere in the file, a comment too; a byte order mark, a form feed, a vertical tab, a carriage return inside a line, a NUL and every non-ASCII character are refused"
    return 1
  fi

  # rule 2: length, line end included. read returns 1 for a last line with no newline: that line has no line end to count
  lineno=0
  while :; do
    IFS= read -r line
    rc=$?
    if [ "${rc}" -ne 0 ] && [ -z "${line}" ]; then
      break
    fi
    lineno=$((lineno + 1))
    total=${#line}
    [ "${rc}" -eq 0 ] && total=$((total + 1))
    if [ "${total}" -gt 255 ]; then
      tcv2_gate_fail "rule 2 (length): line ${lineno} is ${total} bytes, line end included; at most 255 are read"
      return 1
    fi
    [ "${rc}" -eq 0 ] || break
  done <"${conf}"

  # rules 3 to 7, a line at a time
  lineno=0
  while :; do
    IFS= read -r line
    rc=$?
    if [ "${rc}" -ne 0 ] && [ -z "${line}" ]; then
      break
    fi
    lineno=$((lineno + 1))
    # rule 3: the carriage return of a CRLF line end is not part of the line; spaces and tabs at both ends are dropped
    line="${line%$'\r'}"
    while [ "${line:0:1}" = " " ] || [ "${line:0:1}" = $'\t' ]; do line="${line:1}"; done
    while [ "${line: -1}" = " " ] || [ "${line: -1}" = $'\t' ]; do line="${line%?}"; done
    if [ -n "${line}" ] && [ "${line:0:1}" != "#" ] && [ "${line:0:1}" != ";" ]; then
      # rule 4: the first token
      tok="${line%%[ ${ws}]*}"
      case "${tok}" in
        *\"* | *\'* | *\\* | *"<"* | *">"*)
          tcv2_gate_fail "rule 4 (first token): line ${lineno} has a quote, a backslash or an angle bracket in its first word, so it is not read (no inline block of any name, and no quoted option name, is accepted in a mounted file: name the file by its path)"
          return 1
          ;;
      esac
      # rule 5: only now is the name taken: the first token less one leading "--"
      name="${tok}"
      case "${name}" in --*) name="${name#--}" ;; esac
      rest="${line#"${tok}"}"
      words=()
      IFS="${ws}" read -r -a words <<<"${rest}" || true
      # rule 6: the two indirections
      if [ "${name}" = "config" ]; then
        tcv2_gate_fail "rule 6 (indirection): line ${lineno} is a config line, which includes another file; the gate does not read an included file (option config)"
        return 1
      fi
      if [ "${name}" = "setenv" ] && [ "${#words[@]}" -gt 0 ] && [ "${words[0]}" = "opt" ]; then
        tcv2_gate_fail "rule 6 (indirection): line ${lineno} is a setenv opt line, whose rest the daemon runs as an option of its own"
        return 1
      fi
      # rule 7: a quote or a backslash anywhere on the line of an option the gate looks for
      case "${name}" in
        tls-crypt-v2 | tls-auth | tls-crypt | auth | config | setenv)
          case "${line}" in
            *\"* | *\'* | *\\*)
              tcv2_gate_fail "rule 7 (quoting): line ${lineno} is a ${name} line with a quote or a backslash in it; write it plainly"
              return 1
              ;;
          esac
          ;;
      esac
      case "${name}" in
        tls-crypt-v2)
          n_v2=$((n_v2 + 1))
          v2_nargs=${#words[@]}
          v2_path="${words[0]:-}"
          ;;
        tls-auth | tls-crypt)
          tcv2_gate_fail "line ${lineno} is a ${name} option: the shared-key handshake wrap is gone from this release (option ${name})"
          return 1
          ;;
        auth)
          n_auth=$((n_auth + 1))
          auth_nargs=${#words[@]}
          auth_arg="${words[0]:-}"
          ;;
      esac
    fi
    [ "${rc}" -eq 0 ] || break
  done <"${conf}"

  # the conditions
  if [ "${n_v2}" -ne 1 ]; then
    tcv2_gate_fail "there must be exactly one tls-crypt-v2 option, found ${n_v2} (option tls-crypt-v2)"
    return 1
  fi
  if [ "${v2_nargs}" -ne 1 ]; then
    tcv2_gate_fail "the tls-crypt-v2 option must have exactly one argument, the path of the server key, found ${v2_nargs}"
    return 1
  fi
  if ! tcv2_key_ok "${v2_path}"; then
    tcv2_gate_fail "the tls-crypt-v2 path ${v2_path} ${TCV2_KEY_WHY}"
    return 1
  fi
  if [ "${n_auth}" -ne 1 ]; then
    tcv2_gate_fail "there must be exactly one auth option, found ${n_auth} (option auth)"
    return 1
  fi
  if [ "${auth_nargs}" -ne 1 ]; then
    tcv2_gate_fail "the auth option must have exactly one argument, found ${auth_nargs} (option auth)"
    return 1
  fi
  case "${auth_arg^^}" in
    SHA256 | SHA384 | SHA512) ;;
    *)
      tcv2_gate_fail "the auth option names ${auth_arg}: only SHA256, SHA384 or SHA512 are accepted (option auth)"
      return 1
      ;;
  esac
  TCV2_GATE_KEY="${v2_path}"
  TCV2_GATE_AUTH="${auth_arg^^}"
}

# tcv2_write_record KEY AUTH: the record of section 9, five lines. server_key_sha256 is the sha256 of the key file the gate checked, taken
# now, right before exec openvpn; boot is the boot id of this start (the one acl-capability carries, written by "ovpn-acl.sh sync --boot").
tcv2_write_record() {
  local key="$1" auth="$2" dir rec tmp sha boot=""
  dir="$(tcv2_record_dir)"
  rec="${dir}/handshake-wrap"
  sha="$(sha256sum "${key}" | cut -d' ' -f1)" || return 1
  case "${sha}" in
    *[!0-9a-f]* | "")
      echo "ERROR: cannot take the sha256 of ${key}. Stopping the container." >&2
      return 1
      ;;
  esac
  [ "${#sha}" -eq 64 ] || { echo "ERROR: cannot take the sha256 of ${key}. Stopping the container." >&2; return 1; }
  IFS= read -r boot 2>/dev/null <"${OVPN_ACL_DIR:-/run/ovpn-acl}/boot" || true
  case "${boot}" in
    *[!0-9a-f]*) boot="" ;;
  esac
  if [ -z "${boot}" ]; then
    # the record then names no start, and the self-test says so (FAIL); the VPN is not stopped for the sake of the access list's id
    echo "ERROR: no boot id of this start was found in ${OVPN_ACL_DIR:-/run/ovpn-acl}/boot: the record handshake-wrap will not match acl-capability and the self-test will say FAIL" >&2
  fi
  tmp="${rec}.new.$$"
  if ! { printf 'wrap=tls-crypt-v2\ntls_auth=absent\nauth=%s\nserver_key_sha256=%s\nboot=%s\n' "${auth}" "${sha}" "${boot}" >"${tmp}" && chmod 0644 "${tmp}" && mv -f "${tmp}" "${rec}"; }; then
    rm -f "${tmp}"
    echo "ERROR: cannot write the record ${rec}. Stopping the container." >&2
    return 1
  fi
}
