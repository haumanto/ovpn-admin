#!/usr/bin/env bash
# The tls-crypt-v2 functions of the openvpn image, sourced by configure.sh and by tls-crypt-v2-init.sh (not run on its own). A file of
# functions, like slave-wait.sh, so that a test can run the real code (tls_crypt_v2_test.go). SPEC.md of v0.5.0, sections 1.2, 1.3 and 9.
#
#   tcv2_create KEY                  make the server key (umask 077, KEY.new, header check, rename). Used by a fresh master and by the init command.
#   tcv2_key_header_ok FILE          a regular, non-empty file whose first line is the server key header (the check of a master and of the gate)
#   tcv2_key_whole_ok FILE           the same, and the last line is the matching END line (the check of a slave that waits for the key)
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

# first line of FILE, without its line end; empty when the file cannot be read
tcv2_first_line() {
  local l=""
  IFS= read -r l 2>/dev/null <"$1" || true
  printf '%s' "${l}"
}

tcv2_key_header_ok() {
  [ -f "$1" ] && [ -s "$1" ] && [ "$(tcv2_first_line "$1")" = "${TCV2_KEY_HEADER}" ]
}

tcv2_key_whole_ok() {
  tcv2_key_header_ok "$1" && [ "$(tail -n 1 "$1" 2>/dev/null)" = "${TCV2_KEY_FOOTER}" ]
}

# Creation, exactly: umask 077, openvpn --genkey tls-crypt-v2-server KEY.new, the first line is the header, mv -f. Not a fallback to
# tls-auth in any case; a failure leaves no half key (the .new file is removed) and returns non-zero.
tcv2_create() {
  local key="$1" new="$1.new"
  rm -f "${new}" || return 1
  if ! (umask 077 && openvpn --genkey tls-crypt-v2-server "${new}"); then
    rm -f "${new}"
    return 1
  fi
  if ! tcv2_key_header_ok "${new}"; then
    rm -f "${new}"
    return 1
  fi
  if ! mv -f "${new}" "${key}"; then
    rm -f "${new}"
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
  if ! tcv2_key_header_ok "${key}"; then
    echo "ERROR: ${key} is empty, is not a regular file or does not start with the line ${TCV2_KEY_HEADER}. It is not regenerated here: a new key would end every config handed out since the upgrade. Restore the file from a backup that has it. Only if it is lost for good, move it away and run: ${TCV2_INIT_COMMAND} (every config is then refused and every user needs a new one). Stopping the container." >&2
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
  while ! tcv2_key_whole_ok "${key}"; do
    if [ $((n % 12)) -eq 0 ]; then
      echo "slave: waiting for pki/tls-crypt-v2-server.key from the master (the master is older than v0.5.0, or no sync has brought the key yet); the VPN port stays closed until it arrives"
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
  if ! tcv2_key_header_ok "${v2_path}"; then
    tcv2_gate_fail "the tls-crypt-v2 path ${v2_path} is not a regular, non-empty file whose first line is ${TCV2_KEY_HEADER}"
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
