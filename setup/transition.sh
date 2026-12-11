#!/usr/bin/env bash
# The close of the transition (SPEC.md 7.4, decision D22) and the two checks of the CA file at a start (SPEC.md 7.2, revision 8: the old
# anchor's end date, and two certificates of one subject), as setup/configure.sh runs them: after the three generated files are assembled
# and before the CRL set check and the gates, on a master and on a slave. Sourced by setup/configure.sh; it defines functions only and changes
# nothing when it is sourced.
#
#   transition_wait <pki directory> <role>      the whole block: runs transition_eval until it says go on (the wait of D24)
#   transition_eval <pki directory> <role>      one pass: the close (master only), then the checks of pki/ca-chain.crt
#
# The order is the design's: the close has its turn first, and the end-date check comes after it (7.2: "The check comes after the close has
# had its turn"). A start that closes the transition leaves pki/legacy-ca.crt out of the CA file, and then there is nothing for the end-date
# check to refuse. The end-date check without the close would refuse with no way out; with it, its message names the way out.
#
# 1. The close (D22; master only; only while pki/legacy-ca.crt exists on a PKI with a root). The count of 7.4: a pre-root certificate is a
#    line of pki/index.txt marked V whose certificate (pki/certs_by_serial/<serial>.pem)
#      - has not passed its own end date                                            (openssl x509 -checkend 0, on that certificate alone)
#      - is refused by  openssl verify -no_check_time -CAfile root-ca.crt -untrusted ca.crt
#      - is accepted by openssl verify -no_check_time -CAfile legacy-ca.crt
#    while pki/legacy-ca.crt itself has not passed its end date                    (openssl x509 -checkend 0, on that certificate alone)
#    The structure is tested with -no_check_time and each date by itself (R1-11, X11): counted with the dates checked, every certificate
#    issued since the root would turn "pre-root" on the day the issuing certificate expires. An expired legacy-ca.crt makes the count zero.
#    At zero: pki/legacy-ca.crt is renamed pki/legacy-ca.crt.closed, the three generated files are assembled again (pki_generated_assemble,
#    setup/pki-generated.sh: the CA file is then root-ca.crt, then ca.crt), and one line says, once, that the transition closed and what that
#    means. After that the panel refuses an unrevoke of a pre-root certificate (transition.go). A count that cannot be made (a file that cannot
#    be read, an openssl that fails or answers what it does not answer) closes nothing: the transition stays open and a WARNING line says why.
#
# 2. The checks of pki/ca-chain.crt (master and slave; a failure is a failed start check in the sense of D24: OpenVPN is not started and the
#    start waits):
#    a. the old anchor's end date (7.2, revision 8; N12). On a PKI with a root, a CA file that holds a self-signed certificate with the
#       issuing key (the key of pki/ca.crt) is a CA file of an open transition (7.4). The start refuses when that certificate's end date has
#       passed or is less than 30 days (2592000 seconds) ahead. The line names the file, the date and the way out.
#    b. two certificates of one subject (7.2, revision 8). OpenVPN 2.7.10-r0 and 2.6.23-r1 do not load a CA file in which two certificates
#       carry one subject: "Cannot load CA certificate file ... (entry 3 did not validate)", then "Exiting due to fatal error" (table X of the
#       design, row X14; the logs are rev7-evidence/shape-6b-2710-r2.log and rev7-evidence/shape-6b-2623-r2.log). The daemon compares names
#       with OpenSSL's X509_NAME_cmp, which compares the canonical encoding of the name; the subject hash of "openssl x509 -subject_hash" is
#       taken from that same canonical encoding, so two names the daemon calls one name always have one hash. (Two different names with one
#       hash, a collision of 32 bits, would be refused too: a false refusal, never a false pass.)
#    A CA file that is missing, or holds no certificate block, is left to the CRL set check that comes next: it refuses such a file with its
#    own line. A block that openssl cannot read here is a refusal ("could not decide"), never a pass.
#
# Every openssl call runs with an empty configuration (OPENSSL_CONF=/dev/null), without the default trust store, and under "timeout" (when the
# tool is there) of transition_call_limit seconds: a call that does not end is a "cannot tell". Nothing here reads a private key.
# Nothing here exits: every function returns. The script that sources this runs under "set -e", so every call that may fail is written
# "|| rc=$?".

transition_call_limit=60 # seconds: one openssl call
transition_window=2592000 # seconds: 30 days (7.2, revision 8)

# transition_ossl <args>: openssl with an empty configuration, bounded in time when timeout is there.
transition_ossl() {
  if command -v timeout >/dev/null 2>&1; then
    OPENSSL_CONF=/dev/null timeout -s KILL "${transition_call_limit}" openssl "$@"
  else
    OPENSSL_CONF=/dev/null openssl "$@"
  fi
}

# transition_clean <text>: one line, printable, at most 300 characters.
transition_clean() {
  local s=${1//$'\n'/ }
  s=${s//[^[:print:]]/?}
  printf '%s' "${s:0:300}"
}

# transition_verify <certificate> <openssl verify arguments>: 0 the answer is "<certificate>: OK", 1 openssl says "verification failed",
# 2 cannot tell (transition_why says why).
transition_verify() {
  local leaf=$1 out rc=0
  shift
  out=$(transition_ossl verify -no-CApath -no-CAstore "$@" "${leaf}" 2>&1 </dev/null) || rc=$?
  if [ "${rc}" = 0 ] && [ "${out}" = "${leaf}: OK" ]; then
    return 0
  fi
  if [ "${rc}" = 2 ] && [[ "${out}" == *"error ${leaf}: verification failed"* ]]; then
    return 1
  fi
  transition_why="openssl verify ended with status ${rc} for ${leaf##*/pki/}: $(transition_clean "${out}")"
  return 2
}

# transition_x509 <certificate> <openssl x509 arguments>: openssl x509 -noout on a file, or on the PEM text itself when the first argument
# begins with "-----BEGIN" (a certificate of the CA file, given on stdin: nothing is written for it).
transition_x509() {
  local src=$1
  shift
  if [[ ${src} == "-----BEGIN"* ]]; then
    printf '%s' "${src}" | transition_ossl x509 -noout "$@"
  else
    transition_ossl x509 -noout "$@" -in "${src}" </dev/null
  fi
}

# transition_name <certificate>: how a line names it (the path below pki/, or "a certificate of pki/ca-chain.crt").
transition_name() {
  if [[ $1 == "-----BEGIN"* ]]; then
    printf '%s' "a certificate of pki/ca-chain.crt"
  else
    printf '%s' "${1##*/pki/}"
  fi
}

# transition_ends_within <certificate> <seconds>: 0 the certificate ends within that many seconds from now (0: has ended), 1 it does not,
# 2 cannot tell. The answer is openssl's own (-checkend), matched as text.
transition_ends_within() {
  local f=$1 secs=$2 out rc=0
  out=$(transition_x509 "${f}" -checkend "${secs}" 2>&1) || rc=$?
  if [ "${rc}" = 1 ] && [ "${out}" = "Certificate will expire" ]; then
    return 0
  fi
  if [ "${rc}" = 0 ] && [ "${out}" = "Certificate will not expire" ]; then
    return 1
  fi
  transition_why="openssl x509 -checkend ended with status ${rc} for $(transition_name "${f}"): $(transition_clean "${out}")"
  return 2
}

# transition_count <pki>: the count of 7.4 into transition_n. 0 counted, 2 cannot tell (transition_why says why).
transition_count() {
  local pki=$1 line rest flag serial f rc
  transition_n=0
  transition_why=""
  rc=0
  transition_ends_within "${pki}/legacy-ca.crt" 0 || rc=$?
  case ${rc} in
    0) return 0 ;; # legacy-ca.crt has ended: nothing chains to it any more, the count is zero
    1) ;;
    *) return 2 ;;
  esac
  if [ ! -f "${pki}/index.txt" ] || [ ! -r "${pki}/index.txt" ]; then
    transition_why="pki/index.txt cannot be read"
    return 2
  fi
  while IFS= read -r line || [ -n "${line}" ]; do
    # index.txt: flag, end date, revocation date (empty on a V line), serial, file name, subject; separated by one tab each
    flag=${line%%$'\t'*}
    [ "${flag}" = V ] || continue
    rest=${line#*$'\t'}
    rest=${rest#*$'\t'}
    rest=${rest#*$'\t'}
    serial=${rest%%$'\t'*}
    if ! [[ ${serial} =~ ^[0-9A-Fa-f]+$ ]]; then
      transition_why="a valid line of pki/index.txt has no serial that can be read: $(transition_clean "${line}")"
      return 2
    fi
    f="${pki}/certs_by_serial/${serial^^}.pem"
    if [ ! -f "${f}" ] || [ ! -r "${f}" ]; then
      transition_why="the certificate of serial ${serial^^}, valid in pki/index.txt, is not in pki/certs_by_serial/"
      return 2
    fi
    rc=0
    transition_ends_within "${f}" 0 || rc=$?
    case ${rc} in
      0) continue ;; # its own end date has passed
      1) ;;
      *) return 2 ;;
    esac
    rc=0
    transition_verify "${f}" -no_check_time -CAfile "${pki}/root-ca.crt" -untrusted "${pki}/ca.crt" || rc=$?
    case ${rc} in
      0) continue ;; # chains to the root: issued since the root
      1) ;;
      *) return 2 ;;
    esac
    rc=0
    transition_verify "${f}" -no_check_time -CAfile "${pki}/legacy-ca.crt" || rc=$?
    case ${rc} in
      0) transition_n=$((transition_n + 1)) ;;
      1) ;; # chains to neither: not a certificate of this transition
      *) return 2 ;;
    esac
  done <"${pki}/index.txt"
  return 0
}

# transition_rooted <pki>: 0 when any of the three root files is in pki/ (the rule of the start check: crl_set_run in configure.sh).
transition_rooted() {
  local f
  for f in root-ca.crt root-crl.pem root-ca.id; do
    if [ -e "$1/${f}" ] || [ -L "$1/${f}" ]; then
      return 0
    fi
  done
  return 1
}

# transition_enddate <certificate>: the notAfter text of openssl ("Dec 21 05:00:00 2026 GMT") into transition_end, and its Unix time into
# transition_end_s (computed here from that text, for the number of days in the line only; the decision is openssl's -checkend). 0 or 2.
transition_enddate() {
  local out rc=0 mon day hms year tz h m s mi y doy era yoe days
  out=$(transition_x509 "$1" -enddate 2>&1) || rc=$?
  if [ "${rc}" != 0 ] || [[ ${out} != notAfter=* ]]; then
    transition_why="openssl x509 -enddate ended with status ${rc} for $(transition_name "$1"): $(transition_clean "${out}")"
    return 2
  fi
  transition_end=${out#notAfter=}
  transition_end_s=""
  read -r mon day hms year tz <<<"${transition_end}" || true
  case ${mon} in
    Jan) mi=1 ;; Feb) mi=2 ;; Mar) mi=3 ;; Apr) mi=4 ;; May) mi=5 ;; Jun) mi=6 ;;
    Jul) mi=7 ;; Aug) mi=8 ;; Sep) mi=9 ;; Oct) mi=10 ;; Nov) mi=11 ;; Dec) mi=12 ;;
    *) return 0 ;;
  esac
  if [[ ${day} =~ ^[0-9]{1,2}$ ]] && [[ ${year} =~ ^[0-9]{4}$ ]] && [[ ${hms} =~ ^([0-9]{2}):([0-9]{2}):([0-9]{2})$ ]] && [ "${tz}" = GMT ]; then
    h=$((10#${BASH_REMATCH[1]})) m=$((10#${BASH_REMATCH[2]})) s=$((10#${BASH_REMATCH[3]}))
    # days from 1970-01-01 to the date (the civil-from-days algorithm, proleptic Gregorian calendar)
    y=$((10#${year}))
    [ "${mi}" -gt 2 ] || y=$((y - 1))
    era=$(((y >= 0 ? y : y - 399) / 400))
    yoe=$((y - era * 400))
    doy=$(((153 * (mi > 2 ? mi - 3 : mi + 9) + 2) / 5 + 10#${day} - 1))
    days=$((era * 146097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719468))
    transition_end_s=$((days * 86400 + h * 3600 + m * 60 + s))
  fi
  return 0
}

# transition_close <pki>: legacy-ca.crt out of the CA file, by the rename and a new assembly; then the line, once. 0 closed, 1 not closed
# (transition_why says why).
transition_close() {
  local pki=$1 to="$1/legacy-ca.crt.closed" why=$2
  if [ -e "${to}" ] || [ -L "${to}" ]; then
    # a legacy-ca.crt.closed of an earlier close is kept: this one gets the time of this start in its name
    to="${to}.$(printf '%(%s)T' -1)"
  fi
  if ! mv -- "${pki}/legacy-ca.crt" "${to}"; then
    transition_why="pki/legacy-ca.crt could not be renamed to ${to##*/pki/}"
    return 1
  fi
  if ! declare -F pki_generated_assemble >/dev/null || ! pki_generated_assemble "${pki}"; then
    # the file is renamed: the next assembly (every start of a master) writes the CA file without it
    transition_why="pki/legacy-ca.crt was renamed to ${to##*/pki/}, and pki/ca-chain.crt could not be written again (the line above)"
    return 1
  fi
  printf '%s\n' "The transition is closed (SPEC.md D22): ${why}. pki/legacy-ca.crt is now ${to##*/pki/}, and pki/ca-chain.crt holds the root and the issuing certificate only. From now on this server accepts only client certificates that chain to the root: a config file made before the root no longer connects, and the panel refuses to unrevoke a certificate issued before the root (rotate the user instead). This cannot be undone without a re-issue."
  return 0
}

# transition_cafile <pki> <role>: the checks of pki/ca-chain.crt. 0 pass, 1 refuse (transition_line says why).
transition_cafile() {
  local pki=$1 role=$2 file="$1/ca-chain.crt" line block="" in=0 blocks=() i j out rc issuing="" hashes=() now left way
  transition_line=""
  if [ ! -f "${file}" ] || [ ! -r "${file}" ]; then
    return 0 # the CRL set check refuses it, with its own line
  fi
  while IFS= read -r line || [ -n "${line}" ]; do
    line=${line%$'\r'}
    if [ "${line}" = "-----BEGIN CERTIFICATE-----" ]; then
      in=1
      block=${line}$'\n'
    elif [ "${in}" = 1 ]; then
      block+=${line}$'\n'
      if [ "${line}" = "-----END CERTIFICATE-----" ]; then
        blocks+=("${block}")
        in=0
      fi
    fi
  done <"${file}"
  [ "${#blocks[@]}" -gt 0 ] || return 0 # left to the CRL set check
  # b. two certificates of one subject
  for i in "${!blocks[@]}"; do
    rc=0
    out=$(transition_x509 "${blocks[i]}" -subject_hash 2>&1) || rc=$?
    if [ "${rc}" != 0 ] || ! [[ ${out} =~ ^[0-9a-f]{8}$ ]]; then
      transition_line="ERROR: the check of pki/ca-chain.crt could not decide: certificate $((i + 1)) gives no subject hash (openssl status ${rc}: $(transition_clean "${out}")). It is not started."
      return 1
    fi
    hashes+=("${out}")
  done
  for i in "${!hashes[@]}"; do
    for ((j = i + 1; j < ${#hashes[@]}; j++)); do
      if [ "${hashes[i]}" = "${hashes[j]}" ]; then
        transition_line="ERROR: pki/ca-chain.crt holds two certificates with one subject, certificates $((i + 1)) and $((j + 1)). OpenVPN does not load such a CA file. It is not started."
        return 1
      fi
    done
  done
  # a. the old anchor's end date: only on a PKI with a root (without one there is no transition, and pki/ca.crt is the one authority)
  transition_rooted "${pki}" || return 0
  rc=0
  issuing=$(transition_x509 "${pki}/ca.crt" -pubkey 2>&1) || rc=$?
  if [ "${rc}" != 0 ] || [[ ${issuing} != "-----BEGIN PUBLIC KEY-----"* ]]; then
    transition_line="ERROR: the check of pki/ca-chain.crt could not decide: the key of pki/ca.crt cannot be read (openssl status ${rc}: $(transition_clean "${issuing}")). It is not started."
    return 1
  fi
  for i in "${!blocks[@]}"; do
    rc=0
    out=$(transition_x509 "${blocks[i]}" -issuer_hash 2>&1) || rc=$?
    if [ "${rc}" != 0 ] || ! [[ ${out} =~ ^[0-9a-f]{8}$ ]]; then
      transition_line="ERROR: the check of pki/ca-chain.crt could not decide: certificate $((i + 1)) gives no issuer hash (openssl status ${rc}: $(transition_clean "${out}")). It is not started."
      return 1
    fi
    [ "${out}" = "${hashes[i]}" ] || continue # not self-issued
    rc=0
    out=$(transition_x509 "${blocks[i]}" -pubkey 2>&1) || rc=$?
    if [ "${rc}" != 0 ] || [[ ${out} != "-----BEGIN PUBLIC KEY-----"* ]]; then
      transition_line="ERROR: the check of pki/ca-chain.crt could not decide: the key of certificate $((i + 1)) cannot be read (openssl status ${rc}). It is not started."
      return 1
    fi
    [ "${out}" = "${issuing}" ] || continue # a self-signed certificate of another key: the root
    # the old self-signed certificate of the issuing key: the transition is open (7.4)
    rc=0
    transition_ends_within "${blocks[i]}" "${transition_window}" || rc=$?
    [ "${rc}" != 1 ] || continue # it ends 30 days from now or later
    if [ "${rc}" = 0 ]; then
      rc=0
      transition_enddate "${blocks[i]}" || rc=$?
    fi
    if [ "${rc}" = 0 ]; then
      rc=0
      transition_ends_within "${blocks[i]}" 0 || rc=$?
    fi
    if [ "${rc}" = 2 ]; then
      transition_line="ERROR: the check of pki/ca-chain.crt could not decide: ${transition_why}. It is not started."
      return 1
    fi
    now=$(printf '%(%s)T' -1)
    if [ "${role}" = slave ]; then
      way="Close the transition on the master first: renew there, in the panel (Users, Renew), each certificate issued before the root that is still valid and let its grace end, or revoke it; the master's next start then closes the transition, and this slave goes on by itself once the sync has brought the new CA file (docs/ROOT-CA.md)."
    elif [ -n "${transition_counted:-}" ]; then
      way="Close the transition first: renew in the panel (Users, Renew) each of the ${transition_counted} certificate(s) issued before the root that are still valid and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md)."
    else
      way="Close the transition first: renew in the panel (Users, Renew) each certificate issued before the root that is still valid and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md)."
    fi
    if [ "${rc}" = 0 ]; then
      left=""
      [ -z "${transition_end_s}" ] || left=" ($(((now - transition_end_s) / 86400)) days ago)"
      transition_line="ERROR: pki/legacy-ca.crt ended on ${transition_end}${left}. This server validates every client against it, and from that date every client would be refused. It is not started. ${way}"
    else
      left=""
      [ -z "${transition_end_s}" ] || left=" ($(((transition_end_s - now) / 86400)) days)"
      transition_line="ERROR: pki/legacy-ca.crt ends on ${transition_end}${left}. This server validates every client against it, and from that date every client is refused. It is not started. ${way}"
    fi
    return 1
  done
  return 0
}

# transition_eval <pki> <role>: the close (master), then the checks of the CA file. Sets transition_line (the refusal) and transition_note
# (a WARNING that does not stop the start). 0 go on, 1 wait.
transition_eval() {
  local pki=$1 role=$2 rc why
  transition_line=""
  transition_note=""
  transition_counted=""
  if [ "${role}" != slave ] && transition_rooted "${pki}" && { [ -e "${pki}/legacy-ca.crt" ] || [ -L "${pki}/legacy-ca.crt" ]; }; then
    rc=0
    transition_count "${pki}" || rc=$?
    if [ "${rc}" != 0 ]; then
      transition_note="WARNING: the certificates issued before the root could not be counted (${transition_why}): the transition stays open (SPEC.md 7.4, D22)."
    elif [ "${transition_n}" = 0 ]; then
      why="no certificate issued before the root is still valid"
      rc=0
      transition_ends_within "${pki}/legacy-ca.crt" 0 || rc=$?
      if [ "${rc}" = 0 ]; then
        transition_enddate "${pki}/legacy-ca.crt" || true
        why="pki/legacy-ca.crt ended on ${transition_end:-its end date}, and since then no certificate issued before the root can be accepted"
      fi
      rc=0
      transition_close "${pki}" "${why}" || rc=$?
      if [ "${rc}" != 0 ]; then
        transition_note="WARNING: the transition could not be closed: ${transition_why}."
      fi
    else
      transition_counted=${transition_n}
    fi
  fi
  rc=0
  transition_cafile "${pki}" "${role}" || rc=$?
  return "${rc}"
}

# transition_wait <pki> <role>: runs transition_eval until it passes. The refusal (and a WARNING with it) is printed at the first failure and
# then at most once every transition_period seconds; the check is asked again every transition_retry seconds (the wait of D24, 7.2). A
# WARNING of a pass is printed once.
transition_wait() {
  local said=0 last=0 rc
  while :; do
    rc=0
    transition_eval "$1" "$2" || rc=$?
    if [ "${rc}" = 0 ]; then
      if [ -n "${transition_note}" ] && { [ "${said}" = 0 ] || [ "$((SECONDS - last))" -ge "${transition_period:-120}" ]; }; then
        printf '%s\n' "${transition_note}" >&2
      fi
      # the record start-wait of configure.sh (SPEC.md 7.2), when the caller keeps one: removed when this wait passes
      if declare -F start_wait_clear >/dev/null; then start_wait_clear || true; fi
      return 0
    fi
    # and written while it waits: the state and the refusal
    if declare -F start_wait_set >/dev/null; then start_wait_set transition "${transition_line}"; fi
    if [ "${said}" = 0 ] || [ "$((SECONDS - last))" -ge "${transition_period:-120}" ]; then
      [ -z "${transition_note}" ] || printf '%s\n' "${transition_note}" >&2
      printf '%s\n' "${transition_line}" >&2
      said=1
      last=${SECONDS}
    fi
    sleep "${transition_retry:-5}"
  done
}
