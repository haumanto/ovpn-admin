#!/usr/bin/env bash
# The close of the transition (SPEC.md 7.4, decision D22) and the two checks of the CA file at a start (SPEC.md 7.2, revision 8: the old
# anchor's end date, and two certificates of one subject), as setup/configure.sh runs them: after the three generated files are assembled
# and before the CRL set check and the gates, on a master and on a slave; and item 5 of 7.2, the check of pki/legacy-ca.crt itself. Sourced by
# setup/configure.sh; it defines functions only and changes nothing when it is sourced.
#
#   transition_wait <pki directory> <role>      the whole block: runs transition_eval until it says go on (the wait of D24)
#   transition_eval <pki directory> <role> [<sum>]
#                                               one pass: the close (master only), then the checks of pki/ca-chain.crt, then item 5 (slave only).
#                                               On a slave it only reads, and the wait of the CRL set check (crl_set_wait in configure.sh) asks it
#                                               again, of the files a sync has brought meanwhile, with <sum>, the SHA-256 of pki/ca-chain.crt that
#                                               the wait goes by: then every read of that file must be a read of those bytes, whole. Whether the
#                                               transition is open is asked once or twice: transition_decided holds the answers (0 open, 1 not
#                                               open; a 2 refuses), for the caller to compare
#   transition_legacy_check <pki> <role>        item 5 of 7.2. A master asks it earlier, in the root-state block of configure.sh
#   transition_legacy_slave <pki>               the same item on a slave, with its two conditions: the file is there, the transition is open
#   transition_open <pki directory> [<sum>]     is the transition open? The one shell form of the test of 7.4, for every check that asks it: the
#                                               end-date check and item 5 below, and the second verify of the CRL set check (crl_set_run in
#                                               configure.sh)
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
#       passed or is less than 30 days (2592000 seconds) ahead. The line names the file, the date and the way out. On a master the way out names
#       the server certificate and Confirm too, when pki/server-renewal.json says that the server's previous certificate is one of the counted
#       (transition_confirm). That record chooses words only: whether the start waits is decided before it is read.
#    b. two certificates of one subject (7.2, revision 8). OpenVPN 2.7.10-r0 and 2.6.23-r1 do not load a CA file in which two certificates
#       carry one subject: "Cannot load CA certificate file ... (entry 3 did not validate)", then "Exiting due to fatal error" (table X of the
#       design, row X14; the logs are rev7-evidence/shape-6b-2710-r2.log and rev7-evidence/shape-6b-2623-r2.log). The daemon compares names
#       with OpenSSL's X509_NAME_cmp, which compares the canonical encoding of the name; the subject hash of "openssl x509 -subject_hash" is
#       taken from that same canonical encoding, so two names the daemon calls one name always have one hash. (Two different names with one
#       hash, a collision of 32 bits, would be refused too: a false refusal, never a false pass.)
#    A CA file that is missing, holds no certificate block or is cut inside one is left to the CRL set check that comes next: it refuses such a
#    file with its own line. That holds only where the set check still comes. In its own wait it has already passed, and the panel's import writes
#    a file by emptying it and copying into it, so a read can find it empty or cut although the set check has just read it whole. There (<sum>
#    given) such a read is a refusal, and so is one of other bytes than <sum>: a file cut between two certificates looks like a whole one.
#    A block that openssl cannot read here is a refusal ("could not decide"), never a pass.
#
# 3. Item 5 of 7.2 (v0.7.0): pki/legacy-ca.crt is self-signed and has the public key, the subject and the subject key identifier of pki/ca.crt.
#    On a master it is asked whenever the file is there on a PKI with a root, before the CA file is assembled, because the assembly takes the
#    file by its presence: a wrong file never reaches pki/ca-chain.crt, and no wrong file makes the count of 1 close a transition. On a slave it
#    is asked while the transition is open, after the first sync: a copy left behind by a close is no anchor and is not asked. A slave whose copy
#    is missing has nothing to ask here; the wait of the CRL set check asks again, of the file that a sync brings back. No date is looked
#    at: the genuine file that has ended passes, and the start closes the transition. A failure is a failed start check (D24): the start waits.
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

# transition_serial <serial>: a serial of index.txt or of the panel's records in one form (upper case, no leading zeros), into transition_id.
transition_serial() {
  transition_id=${1^^}
  transition_id=${transition_id#"${transition_id%%[!0]*}"}
  transition_id=${transition_id:-0}
}

# transition_count <pki>: the count of 7.4 into transition_n, and the serials it counted into transition_serials (each between two spaces).
# 0 counted, 2 cannot tell (transition_why says why).
transition_count() {
  local pki=$1 line rest flag serial f rc
  transition_n=0
  transition_serials=" "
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
      0)
        transition_n=$((transition_n + 1))
        transition_serial "${serial}"
        transition_serials+="${transition_id} "
        ;;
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

# transition_read_blocks <file> [<sum>]: the PEM certificates of a file into transition_blocks, one element each. 0, or 1 when the file was not
# read whole, and then transition_blocks is empty and transition_why says why, for a sentence that begins with the file: it cannot be read; it
# ends inside a certificate, or a second one begins there; or, with <sum>, the bytes read here do not have that SHA-256.
transition_read_blocks() {
  local line block="" in=0 text="" nl=$'\n' cut=0 got
  transition_blocks=()
  transition_why="cannot be read"
  if [ ! -f "$1" ] || [ ! -r "$1" ]; then
    return 1
  fi
  {
    while [ -n "${nl}" ]; do
      IFS= read -r line || nl="" # the end of the file: line is what follows the last line end
      text+=${line}${nl}
      line=${line%$'\r'}
      if [ "${line}" = "-----BEGIN CERTIFICATE-----" ]; then
        [ "${in}" = 0 ] || break
        in=1
        block=${line}$'\n'
      elif [ "${in}" = 1 ]; then
        block+=${line}$'\n'
        if [ "${line}" = "-----END CERTIFICATE-----" ]; then
          transition_blocks+=("${block}")
          in=0
        fi
      fi
    done <"$1"
  } 2>/dev/null || {
    transition_blocks=()
    return 1
  }
  if [ "${in}" = 1 ]; then
    cut=$((${#transition_blocks[@]} + 1))
    transition_why="is cut off: certificate ${cut} has no end line"
  elif [ -n "${2:-}" ] && [ "${#transition_blocks[@]}" -gt 0 ]; then # a file without a certificate is the caller's to refuse, by that name
    got=$(printf '%s' "${text}" | sha256sum 2>/dev/null) || got=""
    if [ "${got%% *}" != "$2" ]; then
      cut=1
      transition_why="was read with another SHA-256 than at the start of this look: it was written meanwhile, or read in part"
    fi
  fi
  if [ "${cut}" != 0 ]; then
    transition_blocks=()
    return 1
  fi
  transition_why=""
  return 0
}

# transition_open <pki> [<sum>]: the test of 7.4. The transition is open while pki/ca-chain.crt holds a self-signed certificate with the issuing key (the
# key of pki/ca.crt), whatever lies in pki/legacy-ca.crt: a slave keeps its copy of that file long after its master has closed. 0 open
# (transition_old holds each such certificate, as PEM text), 1 not open, 2 cannot tell (transition_why says why). A caller must never read 2 as
# "not open".
# A PKI with no root file has no transition: its CA file is a copy of the one self-signed pki/ca.crt, which holds the issuing key too.
# "Self-signed" is asked of the names (subject and issuer are one name) and the key, not of the signature: OpenSSL takes a certificate of the CA
# file as an anchor without checking its own signature, so this never says "not open" of one the daemon takes as its anchor.
transition_open() {
  local pki=$1 i out rc issuing
  transition_old=()
  transition_why=""
  transition_rooted "${pki}" || return 1
  if ! transition_read_blocks "${pki}/ca-chain.crt" "${2:-}"; then
    transition_why="pki/ca-chain.crt ${transition_why}"
    return 2
  fi
  if [ "${#transition_blocks[@]}" = 0 ]; then
    transition_why="pki/ca-chain.crt holds no certificate"
    return 2
  fi
  rc=0
  issuing=$(transition_x509 "${pki}/ca.crt" -pubkey 2>&1) || rc=$?
  if [ "${rc}" != 0 ] || [[ ${issuing} != "-----BEGIN PUBLIC KEY-----"* ]]; then
    transition_why="the key of pki/ca.crt cannot be read (openssl status ${rc}: $(transition_clean "${issuing}"))"
    return 2
  fi
  for i in "${!transition_blocks[@]}"; do
    rc=0
    out=$(transition_x509 "${transition_blocks[i]}" -subject_hash -issuer_hash 2>&1) || rc=$?
    if [ "${rc}" != 0 ] || ! [[ ${out} =~ ^([0-9a-f]{8})$'\n'([0-9a-f]{8})$ ]]; then
      transition_why="certificate $((i + 1)) gives no issuer hash (openssl status ${rc}: $(transition_clean "${out}"))"
      return 2
    fi
    [ "${BASH_REMATCH[1]}" = "${BASH_REMATCH[2]}" ] || continue # not self-issued
    rc=0
    out=$(transition_x509 "${transition_blocks[i]}" -pubkey 2>&1) || rc=$?
    if [ "${rc}" != 0 ] || [[ ${out} != "-----BEGIN PUBLIC KEY-----"* ]]; then
      transition_why="the key of certificate $((i + 1)) cannot be read (openssl status ${rc})"
      return 2
    fi
    [ "${out}" = "${issuing}" ] || continue # a self-signed certificate of another key: the root
    transition_old+=("${transition_blocks[i]}")
  done
  [ "${#transition_old[@]}" -gt 0 ]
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

# transition_renewal_read: prints what the panel's record of the last renewal of the server certificate says (the file is its argument;
# cert_lifecycle.go, serverRenewalState): "none" when there is no record or nothing is pending, "pending <previousSerial>" while the renewal waits
# for Confirm. Any other end is a record that cannot be read or does not parse.
transition_renewal_read='
import json, re, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        st = json.load(f)
except FileNotFoundError:
    print("none")
    sys.exit(0)
pending = st.get("restartPending", False)
if pending is False:
    print("none")
elif pending is True and re.fullmatch("[0-9A-Fa-f]+", st["previousSerial"]):
    print("pending", st["previousSerial"])
else:
    sys.exit(1)
'

# transition_confirm <pki>: may the refusal of a master name the server certificate and Confirm? Until Confirm in the panel the server's previous
# certificate is a valid certificate from before the root, and no work on the users ends the wait (7.2; 11.1 step 10). Into transition_server:
#   fact    a renewal is pending and its previousSerial is one of the serials counted
#   maybe   it cannot be told, and transition_why says why: the record cannot be read or does not parse, or it is pending and there is no count
#   (empty) no record, nothing pending (Confirm would refuse), or the previous certificate is not one of the counted
# It chooses words and decides nothing: it is asked once the start is known to wait, and always returns 0.
transition_confirm() {
  local out rc=0 bound=()
  transition_server=""
  ! command -v timeout >/dev/null 2>&1 || bound=(timeout -s KILL "${transition_call_limit}")
  out=$("${bound[@]}" python3 -I -c "${transition_renewal_read}" "$1/server-renewal.json" 2>/dev/null </dev/null) || rc=$?
  if [ "${rc}" = 0 ] && [ "${out}" = none ]; then
    return 0
  elif [ "${rc}" != 0 ] || [[ ${out} != "pending "* ]]; then
    transition_server=maybe
    transition_why="pki/server-renewal.json, which would say so, cannot be read"
  elif [ -z "${transition_serials}" ]; then
    transition_server=maybe
    transition_why="they could not be counted"
  else
    transition_serial "${out#pending }"
    [[ ${transition_serials} != *" ${transition_id} "* ]] || transition_server=fact
  fi
  return 0
}

# transition_cafile <pki> <role> [<sum>]: the checks of pki/ca-chain.crt. 0 pass, 1 refuse (transition_line says why).
transition_cafile() {
  local pki=$1 role=$2 sum=${3:-} old i j out rc hashes=() now left way which
  transition_line=""
  rc=0
  transition_read_blocks "${pki}/ca-chain.crt" "${sum}" || rc=$?
  if [ "${#transition_blocks[@]}" = 0 ]; then
    [ -n "${sum}" ] || return 0 # the CRL set check comes next and refuses it, with its own line
    [ "${rc}" != 0 ] || transition_why="holds no certificate"
    transition_line="ERROR: the check of pki/ca-chain.crt could not decide: pki/ca-chain.crt ${transition_why}. It is not started."
    return 1
  fi
  # b. two certificates of one subject
  for i in "${!transition_blocks[@]}"; do
    rc=0
    out=$(transition_x509 "${transition_blocks[i]}" -subject_hash 2>&1) || rc=$?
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
  # a. the old anchor's end date, while the transition is open (7.4; never on a PKI without a root, where pki/ca.crt is the one authority)
  rc=0
  transition_open "${pki}" "${sum}" || rc=$?
  transition_decided+=${rc}
  if [ "${rc}" = 1 ]; then
    return 0
  elif [ "${rc}" != 0 ]; then
    transition_line="ERROR: the check of pki/ca-chain.crt could not decide: ${transition_why}. It is not started."
    return 1
  fi
  for old in "${transition_old[@]}"; do
    rc=0
    transition_ends_within "${old}" "${transition_window}" || rc=$?
    [ "${rc}" != 1 ] || continue # it ends 30 days from now or later
    if [ "${rc}" = 0 ]; then
      rc=0
      transition_enddate "${old}" || rc=$?
    fi
    if [ "${rc}" = 0 ]; then
      rc=0
      transition_ends_within "${old}" 0 || rc=$?
    fi
    if [ "${rc}" = 2 ]; then
      transition_line="ERROR: the check of pki/ca-chain.crt could not decide: ${transition_why}. It is not started."
      return 1
    fi
    now=$(printf '%(%s)T' -1)
    if [ "${role}" = slave ]; then
      way="Close the transition on the master first: renew there, in the panel (Users, Renew), each certificate issued before the root that is still valid and let its grace end, or revoke it; the master's next start then closes the transition, and this slave goes on by itself once the sync has brought the new CA file (docs/ROOT-CA.md)."
    else
      which="certificate issued before the root that is still valid"
      [ -z "${transition_counted}" ] || which="of the ${transition_counted} certificate(s) issued before the root that are still valid"
      transition_confirm "${pki}"
      case ${transition_server} in
        fact) way="Close the transition first: one ${which} is the server's previous certificate: confirm the server certificate in the panel (Server certificate, Confirm) while this start waits, which revokes that one. Renew there (Users, Renew) each other one, if any, and let its grace end, or revoke it; once" ;;
        maybe) way="Close the transition first: renew in the panel (Users, Renew) each ${which} and let its grace end, or revoke it. One of them may be the server's previous certificate (${transition_why}): if it is, confirm the server certificate in the panel (Server certificate, Confirm) while this start waits. Once" ;;
        *) way="Close the transition first: renew in the panel (Users, Renew) each ${which} and let its grace end, or revoke it; once" ;;
      esac
      way+=" none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md)."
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

# transition_skid <certificate>: its subject key identifier into transition_id, empty when it has none. 0, or 2 when it cannot be told. openssl
# ends 0 and prints nothing on stdout for a certificate without the extension: "none" is that answer with that status, and nothing else is.
transition_skid() {
  local out rc=0 re=$'^X509v3 Subject Key Identifier:[^\n]*\n +([0-9A-F]{2}(:[0-9A-F]{2})*) *$'
  transition_id=""
  out=$(transition_x509 "$1" -ext subjectKeyIdentifier 2>/dev/null) || rc=$?
  if [ "${rc}" = 0 ] && [ -z "${out}" ]; then
    return 0
  fi
  if [ "${rc}" = 0 ] && [[ ${out} =~ ${re} ]]; then
    transition_id=${BASH_REMATCH[1]}
    return 0
  fi
  transition_why="the subject key identifier of ${1##*/} cannot be read (openssl status ${rc})"
  return 2
}

# transition_field <certificate> <what> <prefix> <openssl x509 arguments>: the answer, which begins with prefix, into transition_answer. 0, or 2
# when it cannot be told.
transition_field() {
  local f=$1 what=$2 prefix=$3 rc=0
  shift 3
  transition_answer=$(transition_x509 "${f}" "$@" 2>&1) || rc=$?
  if [ "${rc}" != 0 ] || [[ ${transition_answer} != "${prefix}"* ]]; then
    transition_why="the ${what} of ${f##*/} cannot be read (openssl status ${rc}: $(transition_clean "${transition_answer}"))"
    return 2
  fi
  transition_answer=${transition_answer#"${prefix}"}
}

# transition_legacy_differs <pki>: the comparison of item 5. 0: pki/legacy-ca.crt is the old certificate of pki/ca.crt; 1: it is not
# (transition_why says what differs); 2: it cannot be told (transition_why says why); 3: the same, and the cause is pki/ca.crt.
#   - one PEM block, a certificate: the assembly joins the whole file, and openssl reads the first certificate of a file only
#   - self-signed: its signature verifies under its own key, dates not looked at (equal names alone do not say so)
#   - the subject: the encoded bytes, string types and case among them, as the installer compares them (rootca.go), not OpenSSL's canonical form
#   - the subject key identifier: equal, or none in both
transition_legacy_differs() {
  local pki=$1 old="$1/legacy-ca.crt" ca="$1/ca.crt" text rest n rc differs="" key subject id
  local name=(-subject -nameopt oid,dump_all,dump_der,sep_comma_plus)
  if ! transition_read_blocks "${old}"; then
    transition_why="the file ${transition_why}"
    [ ! -L "${old}" ] || [ -e "${old}" ] || transition_why="${transition_why} (a link that points to no file here)"
    return 2
  fi
  { text=$(<"${old}"); } 2>/dev/null || text=""
  rest=${text//-----BEGIN /}
  n=$(((${#text} - ${#rest}) / 11))
  if [ "${n}" -gt 1 ]; then
    transition_why="it holds ${n} PEM blocks and must hold one certificate"
    return 1
  elif [ "${#transition_blocks[@]}" != 1 ]; then
    transition_why="the file cannot be read as a certificate"
    return 2
  fi
  transition_field "${ca}" "public key" "-----BEGIN PUBLIC KEY-----" -pubkey || return 3
  key=${transition_answer}
  transition_field "${ca}" subject subject= "${name[@]}" || return 3
  subject=${transition_answer}
  transition_skid "${ca}" || return 3
  id=${transition_id}
  rc=0
  transition_verify "${old}" -no_check_time -check_ss_sig -CAfile "${old}" || rc=$?
  case ${rc} in
    0) ;;
    1) differs="it is not self-signed" ;;
    *) return 2 ;;
  esac
  transition_field "${old}" "public key" "-----BEGIN PUBLIC KEY-----" -pubkey || return 2
  [ "${transition_answer}" = "${key}" ] || differs="${differs:+${differs}; }it has another public key"
  transition_field "${old}" subject subject= "${name[@]}" || return 2
  [ "${transition_answer}" = "${subject}" ] ||
    differs="${differs:+${differs}; }its subject is $(transition_clean "${transition_answer}") and the one of pki/ca.crt is $(transition_clean "${subject}"), compared byte for byte"
  transition_skid "${old}" || return 2
  if [ "${transition_id}" != "${id}" ]; then
    if [ -z "${transition_id}" ]; then
      rest="it has no subject key identifier and pki/ca.crt has one"
    elif [ -z "${id}" ]; then
      rest="it has a subject key identifier and pki/ca.crt has none"
    else
      rest="its subject key identifier is $(transition_clean "${transition_id}") and the one of pki/ca.crt is $(transition_clean "${id}")"
    fi
    differs="${differs:+${differs}; }${rest}"
  fi
  transition_why=${differs}
  [ -z "${differs}" ]
}

# transition_legacy_check <pki> <role>: item 5 of 7.2, asked by a caller that has seen that pki/legacy-ca.crt is there (a link that points nowhere
# is there). 0 pass, 1 refuse (transition_line: the file, what differs, and the way out, which is the genuine file and never the removal alone).
transition_legacy_check() {
  local rc=0 way
  transition_line=""
  transition_legacy_differs "$1" || rc=$?
  if [ "$2" = slave ]; then
    way="It is not started. The next successful sync writes the master's file here again, and this start then goes on by itself; if this line comes back after that, look at pki/legacy-ca.crt on the master. The genuine file is the old self-signed CA certificate that pki/ca-chain.crt holds. Do not only remove pki/legacy-ca.crt: this start then waits for the file until a sync brings it."
  else
    way="This start would take it into the server's CA file. It is not started. Put the genuine file back first: it is the old self-signed CA certificate, usually still the second certificate in pki/ca-chain.crt, which this start has not written, or the pki/ca.crt of a backup from before the root. This start then goes on by itself. Do not only remove pki/legacy-ca.crt: the server then starts without the old certificate and refuses every client whose certificate was issued before the root."
  fi
  case ${rc} in
    0) return 0 ;;
    1) transition_line="ERROR: pki/legacy-ca.crt is not the old CA certificate that belongs to pki/ca.crt: ${transition_why}. ${way}" ;;
    3) transition_line="ERROR: the check of pki/legacy-ca.crt could not decide: ${transition_why}. It is not started." ;;
    *) transition_line="ERROR: the check of pki/legacy-ca.crt could not decide: ${transition_why}. ${way}" ;;
  esac
  return 1
}

# transition_legacy_slave <pki> [<sum>]: item 5 on a slave, asked when the file is there and the transition is open. 0 pass or not asked, 1 refuse
# (transition_line).
transition_legacy_slave() {
  local pki=$1 sum=${2:-} rc=0
  transition_line=""
  [ -e "${pki}/legacy-ca.crt" ] || [ -L "${pki}/legacy-ca.crt" ] || return 0
  transition_open "${pki}" "${sum}" || rc=$?
  transition_decided+=${rc}
  if [ "${rc}" = 0 ]; then
    transition_legacy_check "${pki}" slave || return 1
  elif [ "${rc}" != 1 ] && { [ -n "${sum}" ] || [ "${#transition_blocks[@]}" -gt 0 ]; }; then # without <sum>, a CA file that gave no certificate is left to the CRL set check
    transition_line="ERROR: the check of pki/ca-chain.crt could not decide: ${transition_why}. It is not started."
    return 1
  fi
  return 0
}

# transition_eval <pki> <role> [<sum>]: the close (master), then the checks of the CA file, then item 5 (slave). Sets transition_line (the refusal)
# and transition_note (a WARNING that does not stop the start). 0 go on, 1 wait.
transition_eval() {
  local pki=$1 role=$2 sum=${3:-} rc why
  transition_line=""
  transition_note=""
  transition_counted=""
  transition_serials="" # empty: no count was made
  transition_decided=""
  if [ "${role}" != slave ] && transition_rooted "${pki}" && { [ -e "${pki}/legacy-ca.crt" ] || [ -L "${pki}/legacy-ca.crt" ]; }; then
    rc=0
    transition_count "${pki}" || rc=$?
    if [ "${rc}" != 0 ]; then
      transition_serials=""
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
  transition_cafile "${pki}" "${role}" "${sum}" || return 1
  if [ "${role}" = slave ]; then
    transition_legacy_slave "${pki}" "${sum}" || return 1
  fi
  return 0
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
