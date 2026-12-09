#!/usr/bin/env bash
# The CRL-set check of v0.6.0 (SPEC.md 5.5, decision D25), as a standalone script. It is not called by anything yet: a later card runs it at
# every start of the openvpn container, in the publish gate and in the slave's import.
#
#   crl-set-check.sh --ca <CA file> --crl <CRL file>
#
#   exit 0  the set is consistent. Nothing at all is printed.
#   exit 1  a rule failed. One line on stderr: ERROR: the CRL file does not match the CA file: <cause>
#   exit 2  the check could not tell. One line on stderr: ERROR: the CRL-to-CA check could not decide: <cause>
#           This is a refusal, never a pass.
#
# The whole run is bounded in time (CHECK_LIMIT seconds of wall clock, below). A wedged openssl must not leave the caller waiting with nothing
# said: when the limit passes, the check kills what it is waiting for and exits 2 with the one line "ERROR: the CRL-to-CA check could not decide:
# the check did not finish within <N> seconds". How: the script runs with job control (set -m), so every openssl it starts is its own process
# group; a watchdog, at the limit, kills the process group of the child the script waits for and tells the script (a signal, and a file), and
# the script refuses. The waits are the builtin "wait", which a signal interrupts at once. The tools used for this are bash builtins (set, trap,
# wait, kill, read) and sleep.
#
# The rule (5.5): every certificate in the CA file can issue a client certificate, so each distinct public key among them needs a CRL of its own
# key in the CRL file.
#   1. every PEM block of the CA file is a certificate that parses and is a CA (basicConstraints CA:TRUE);
#   2. every PEM block of the CRL file is a CRL that parses; the file holds at least one;
#   3. for each distinct public key of point 1 there is EXACTLY ONE CRL whose signature verifies under that key, whose issuer name is the
#      subject of every certificate holding that key, and whose nextUpdate has not passed;
#   4. no CRL verifies under none of those keys, and no key has a second CRL.
#
# How a signature is verified: `openssl crl -verify -CAfile <one certificate>`. That is the subcommand of OpenSSL 3.0 to 3.5 that checks the
# signature of a CRL (its -key option names a signing key and does not verify). It looks the issuer up in the CAfile BY NAME and takes the first
# match, so the CAfile handed to it holds exactly one certificate, the first holder of the key being tried: the name lookup cannot pick another key.
# A name or a key identifier that matches is never read as "signed by": only "verify OK" counts.
#
# Exit 2 ("could not tell") is: a file that cannot be read; text outside the PEM blocks or a block that is not closed; a block that is not a
# certificate in the CA file or not a CRL in the CRL file; a block that does not parse; a certificate that is not a CA; a CRL without nextUpdate;
# a tool that is missing; openssl ending with a status the check does not expect, or giving an answer from which no verdict can be read; more
# than MAX_BLOCKS blocks in a file; a wrong argument. A verdict is only ever read from text that was positively matched: an exit status alone is
# never a pass, and an openssl that prints nothing is never a pass.
#
# There is no date exception here and no argument that makes one: an unknown argument is exit 2. (The publish gate and the slave's import admit
# one date exception of 5.3, a later card; it does not belong to this script.)
#
# No environment variable changes a verdict, with one exception that cannot be avoided: PATH decides which openssl and which tools run. The
# OpenSSL variables that change what a call does (OPENSSL_CONF and the like) are removed, and every call gets an empty configuration. TMPDIR only
# decides where the temp directory is. The script writes nowhere else, and removes the temp directory on every way out.
set -Eeuo pipefail
# Job control: each background command is its own process group, so that the deadline can kill an openssl AND anything it started. The one
# line of an exit goes to fd 9, a copy of stderr taken here: the handler of the deadline runs inside the group that silences "Killed" notices.
set -m
exec 9>&2

LC_ALL=C
export LC_ALL
# Nothing of the caller's OpenSSL setup may change what an openssl call does (configuration, provider paths, default trust store).
unset OPENSSL_CONF_INCLUDE OPENSSL_MODULES OPENSSL_ENGINES OPENSSL_MALLOC_FAILURES OPENSSL_MALLOC_FD OPENSSL_ia32cap OPENSSL_FIPS \
  SSL_CERT_FILE SSL_CERT_DIR OPENSSL_TRACE 2>/dev/null || true
OPENSSL_CONF=/dev/null
export OPENSSL_CONF

MAX_BLOCKS=200
# The wall-clock limit of the whole run, in seconds. Measured (testdata/crlset/runs/timing-e1f4ee2-plus-deadline.txt, under a host load of 3 to 5 on
# 6 CPUs): the largest fixture (32 certificates, 32 CRLs) takes 1.9 to 4.0 s, and the most the 200-block limit allows (200 certificates and 200
# CRLs, about 600 openssl calls) takes 10.8 to 22.3 s, on the host, in the Go test container and on the shipped alpine:3.24. 120 s is 5 times the
# slowest of those and 30 times the largest fixture: a cold container on a slow host still passes, a wedged openssl is a refusal within two minutes.
CHECK_LIMIT=120
P1='ERROR: the CRL file does not match the CA file: '
P2='ERROR: the CRL-to-CA check could not decide: '

WORK=''
MAIN=$$
CHILD=0   # the pid (and process group) of the one openssl or awk the script is waiting for, 0 when none
WD=0      # the pid (and process group) of the watchdog, 0 when none

# Kill what is still running that the script started: the child it waits for (its whole process group: a wrapper that started something else
# leaves nothing behind) and the watchdog. Prints nothing, and never fails.
stop_children() {
  local p
  for p in "$CHILD" "$WD"; do
    if [ "$p" != 0 ]; then
      kill -KILL -- "-$p" 2>/dev/null || true
      kill -KILL "$p" 2>/dev/null || true
    fi
  done
  CHILD=0
  WD=0
}

cleanup() {
  stop_children
  if [ -n "$WORK" ]; then
    rm -rf -- "$WORK" 2>/dev/null || true
  fi
}

# A string that goes into the one line: printable ASCII only, at most 200 characters (a subject can hold a newline or an escape).
clean() {
  local s=$1
  s=${s//[^[:print:]]/?}
  printf '%s' "${s:0:200}"
}

# fail <status> <prefix> <cause>: the one line, then out. Everything that is printed passes through here. Once it runs, no signal may start a
# second line.
fail() {
  local status=$1 prefix=$2 cause=$3
  trap - ERR
  trap '' INT TERM HUP USR1
  printf '%s%s\n' "$prefix" "$cause" >&9
  exit "$status"
}
refuse() { fail 1 "$P1" "$1"; }
cannot() { fail 2 "$P2" "$1"; }

# The limit has passed (the watchdog sent SIGUSR1): kill the child, then refuse.
deadline() {
  stop_children
  cannot "the check did not finish within $CHECK_LIMIT seconds"
}

trap 'cleanup' EXIT
trap 'cannot "interrupted"' INT TERM HUP
trap 'deadline' USR1
trap 'cannot "the check failed inside itself (line $LINENO) and gave no verdict"' ERR

# ---- arguments: exactly --ca <file> --crl <file>, nothing else
CA=''
CRL=''
HAVE_CA=0
HAVE_CRL=0
while [ $# -gt 0 ]; do
  case $1 in
    --ca)
      [ $# -ge 2 ] || cannot "--ca needs a file (usage: crl-set-check.sh --ca <CA file> --crl <CRL file>)"
      [ "$HAVE_CA" = 0 ] || cannot "--ca was given twice"
      CA=$2
      HAVE_CA=1
      shift 2
      ;;
    --crl)
      [ $# -ge 2 ] || cannot "--crl needs a file (usage: crl-set-check.sh --ca <CA file> --crl <CRL file>)"
      [ "$HAVE_CRL" = 0 ] || cannot "--crl was given twice"
      CRL=$2
      HAVE_CRL=1
      shift 2
      ;;
    *)
      cannot "unknown argument \"$(clean "$1")\" (usage: crl-set-check.sh --ca <CA file> --crl <CRL file>)"
      ;;
  esac
done
{ [ "$HAVE_CA" = 1 ] && [ "$HAVE_CRL" = 1 ] && [ -n "$CA" ] && [ -n "$CRL" ]; } ||
  cannot "both --ca and --crl need a file (usage: crl-set-check.sh --ca <CA file> --crl <CRL file>)"
CA_S=$(clean "$CA")
CRL_S=$(clean "$CRL")

# ---- tools
for tool in awk mktemp mkdir date rm sleep; do
  command -v "$tool" >/dev/null 2>&1 || cannot "the tool \"$tool\" is not available on PATH"
done
command -v openssl >/dev/null 2>&1 || cannot "the openssl tool is not available on PATH"

WORK=$(mktemp -d 2>/dev/null) || cannot "cannot make a temporary directory"
[ -d "$WORK" ] || cannot "cannot make a temporary directory"

# ---- the deadline: from here the run has CHECK_LIMIT seconds. The watchdog is a background job (its own process group, so that its sleep dies with
# it) that looks once a second, goes away at once when this script is gone, and when the limit has passed does three things, none of which
# prints: it writes $WORK/deadline, kills the process group named in $WORK/child (the openssl or awk the script is waiting for), and sends this
# script SIGUSR1. The signal interrupts a wait at once, even on a child that will not die; the file is what a script that was started with
# SIGUSR1 ignored (it cannot be trapped then) finds when its wait ends. Either way the way out is the same: deadline().
(
  trap - ERR EXIT INT TERM HUP USR1
  set +e
  end=$((SECONDS + CHECK_LIMIT))
  while [ "$SECONDS" -lt "$end" ]; do
    sleep 1
    kill -0 "$MAIN" 2>/dev/null || exit 0
  done
  : >"$WORK/deadline"
  p=''
  read -r p <"$WORK/child" 2>/dev/null
  if [ -n "$p" ]; then
    kill -KILL -- "-$p" 2>/dev/null
    kill -KILL "$p" 2>/dev/null
  fi
  kill -USR1 "$MAIN" 2>/dev/null
  exit 0
) >/dev/null 2>&1 </dev/null 9>&- &
WD=$!
disown "$WD" 2>/dev/null || true

NOW=$(date -u +%Y%m%d%H%M%S 2>/dev/null) || cannot "cannot read the clock"
[[ $NOW =~ ^[0-9]{14}$ ]] || cannot "cannot read the clock"

# The one background child (CHILD) was just started: record it for the watchdog, and see that the limit has not passed already.
spawned() {
  CHILD=$1
  printf '%s\n' "$CHILD" >"$WORK/child"
  [ ! -e "$WORK/deadline" ] || deadline
}

# Wait for CHILD and give back its status. A signal interrupts the builtin "wait" at once: that is how the deadline gets through. The group's
# 2>/dev/null is for bash itself: it prints "Killed" for a child that died of a signal, and that is not the one line.
wait_child() {
  local rc=0
  { wait "$CHILD"; } 2>/dev/null || rc=$?
  CHILD=0
  [ ! -e "$WORK/deadline" ] || deadline
  return "$rc"
}

# ---- openssl, one call, output (stdout and stderr together) into a file. Sets SSL_RC. It never triggers errexit and never reads stdin.
SSL_RC=0
run_ssl() {
  local out=$1
  shift
  SSL_RC=0
  openssl "$@" >"$out" 2>&1 </dev/null 9>&- &
  spawned $!
  wait_child || SSL_RC=$?
}

# ---- split a file into its PEM blocks: $2/1.pem, $2/2.pem, ... one block each, and $2/count. A single pass, nothing is read into a variable.
# $1 path, $2 directory, $3 what the file is called in a message ("CA file" / "CRL file")
split_pem() {
  local path=$1 dir=$2 kind=$3 rc=0
  mkdir -p -- "$dir"
  [ -f "$path" ] && [ -r "$path" ] || cannot "the $kind $(clean "$path") cannot be read"
  # the 2>/dev/null belongs to the group, not to the shell: a plain "exec 3<file 2>/dev/null" would silence stderr for good
  if ! { exec 3<"$path"; } 2>/dev/null; then
    cannot "the $kind $(clean "$path") cannot be read"
  fi
  awk -v dir="$dir" -v max="$MAX_BLOCKS" '
    function problem(msg) { print msg > (dir "/problem"); close(dir "/problem"); bad = 1; exit }
    { sub(/\r$/, "") }
    inblk == 0 {
      if ($0 ~ /^-----BEGIN [A-Z0-9 ]+-----$/) {
        n++
        if (n > max) problem("toomany " max)
        label = substr($0, 12, length($0) - 16)
        file = dir "/" n ".pem"
        print $0 > file
        inblk = 1
        next
      }
      if ($0 ~ /^[ \t]*$/) next
      problem("stray " NR)
    }
    inblk == 1 {
      print $0 > file
      if ($0 ~ /^-----END [A-Z0-9 ]+-----$/) {
        if (substr($0, 10, length($0) - 14) != label) problem("mismatch " n)
        close(file)
        inblk = 0
        next
      }
      if ($0 ~ /^-----BEGIN /) problem("nested " n)
    }
    END {
      if (bad) exit 1
      if (inblk) problem("unterminated " n)
      print n + 0 > (dir "/count")
      close(dir "/count")
    }
  ' <&3 >/dev/null 2>&1 9>&- &
  spawned $!
  wait_child || rc=$?
  exec 3<&-
  if [ -s "$dir/problem" ]; then
    local word num
    read -r word num <"$dir/problem" || true
    case $word in
      stray) cannot "the $kind $(clean "$path") has text outside its PEM blocks (line $(clean "$num"))" ;;
      unterminated) cannot "the $kind $(clean "$path") is cut off: PEM block $(clean "$num") has no end line" ;;
      nested) cannot "the $kind $(clean "$path") is damaged: PEM block $(clean "$num") has a second begin line before its end" ;;
      mismatch) cannot "the $kind $(clean "$path") is damaged: the begin and end lines of PEM block $(clean "$num") do not match" ;;
      toomany) cannot "the $kind $(clean "$path") has more than $(clean "$num") PEM blocks" ;;
      *) cannot "the $kind $(clean "$path") could not be split into PEM blocks" ;;
    esac
  fi
  [ "$rc" = 0 ] && [ -s "$dir/count" ] || cannot "the $kind $(clean "$path") could not be read to its end"
}

# bound the answer of a call that is read back: the first lines only
MAX_LINES=400

# ---- the CA file
CA_DIR=$WORK/ca
split_pem "$CA" "$CA_DIR" "CA file"
read -r CA_N <"$CA_DIR/count"
[[ $CA_N =~ ^[0-9]+$ ]] || cannot "the CA file $CA_S could not be read to its end"

declare -A KEY_OF_BODY=()   # public-key body -> key number
declare -a CERT_SUBJ=() CERT_KEY=()
declare -a KEY_FIRST=() KEY_SUBJ=() KEY_HOLDERS=()
NKEYS=0

i=1
while [ "$i" -le "$CA_N" ]; do
  f=$CA_DIR/$i.pem
  read -r first <"$f" || true
  lbl=${first#-----BEGIN }
  lbl=${lbl%-----}
  [ "$first" = "-----BEGIN CERTIFICATE-----" ] ||
    cannot "block $i of the CA file $CA_S is \"$(clean "$lbl")\" and not a certificate"
  run_ssl "$WORK/o" x509 -in "$f" -noout -subject -nameopt RFC2253 -ext basicConstraints -pubkey
  case $SSL_RC in
    0) ;;
    1) cannot "certificate $i of the CA file $CA_S does not parse as a certificate" ;;
    *) cannot "openssl ended with status $SSL_RC on certificate $i of the CA file $CA_S, which the check does not expect" ;;
  esac
  subj=''
  have_subj=0
  is_ca=0
  inpub=0
  havepub=0
  body=''
  n=0
  while IFS= read -r line && [ "$n" -lt "$MAX_LINES" ]; do
    n=$((n + 1))
    case $line in
      subject=*)
        if [ "$have_subj" = 0 ]; then
          subj=${line#subject=}
          have_subj=1
        fi
        ;;
      "-----BEGIN PUBLIC KEY-----") inpub=1 ;;
      "-----END PUBLIC KEY-----")
        if [ "$inpub" = 1 ]; then havepub=1; fi
        inpub=0
        ;;
      [[:space:]]*CA:TRUE*) is_ca=1 ;;
      *) if [ "$inpub" = 1 ]; then body+=$line; fi ;;
    esac
  done <"$WORK/o"
  { [ "$have_subj" = 1 ] && [ -n "$subj" ] && [ "$havepub" = 1 ] && [ -n "$body" ]; } ||
    cannot "no subject and public key can be read from the answer of openssl for certificate $i of the CA file $CA_S"
  [ "$is_ca" = 1 ] || cannot "certificate $i of the CA file $CA_S (\"$(clean "$subj")\") is not a CA"
  CERT_SUBJ[i]=$subj
  if [ -z "${KEY_OF_BODY[$body]:-}" ]; then
    NKEYS=$((NKEYS + 1))
    KEY_OF_BODY[$body]=$NKEYS
    KEY_FIRST[NKEYS]=$i
    KEY_SUBJ[NKEYS]=$subj
    KEY_HOLDERS[NKEYS]=$i
    CERT_KEY[i]=$NKEYS
  else
    k=${KEY_OF_BODY[$body]}
    CERT_KEY[i]=$k
    KEY_HOLDERS[k]="${KEY_HOLDERS[k]} $i"
  fi
  i=$((i + 1))
done

# ---- the CRL file
CRL_DIR=$WORK/crl
split_pem "$CRL" "$CRL_DIR" "CRL file"
read -r CRL_N <"$CRL_DIR/count"
[[ $CRL_N =~ ^[0-9]+$ ]] || cannot "the CRL file $CRL_S could not be read to its end"

declare -a CRL_ISSUER=() CRL_NEXT=() CRL_NEXT_S=()

month_number() {
  case $1 in
    Jan) echo 01 ;; Feb) echo 02 ;; Mar) echo 03 ;; Apr) echo 04 ;; May) echo 05 ;; Jun) echo 06 ;;
    Jul) echo 07 ;; Aug) echo 08 ;; Sep) echo 09 ;; Oct) echo 10 ;; Nov) echo 11 ;; Dec) echo 12 ;;
    *) return 1 ;;
  esac
}

j=1
while [ "$j" -le "$CRL_N" ]; do
  f=$CRL_DIR/$j.pem
  read -r first <"$f" || true
  lbl=${first#-----BEGIN }
  lbl=${lbl%-----}
  [ "$first" = "-----BEGIN X509 CRL-----" ] ||
    cannot "block $j of the CRL file $CRL_S is \"$(clean "$lbl")\" and not a CRL"
  run_ssl "$WORK/o" crl -in "$f" -noout -issuer -nextupdate -nameopt RFC2253
  case $SSL_RC in
    0) ;;
    1) cannot "CRL $j of the CRL file $CRL_S does not parse as a CRL" ;;
    *) cannot "openssl ended with status $SSL_RC on CRL $j of the CRL file $CRL_S, which the check does not expect" ;;
  esac
  issuer=''
  have_issuer=0
  next=''
  n=0
  while IFS= read -r line && [ "$n" -lt "$MAX_LINES" ]; do
    n=$((n + 1))
    case $line in
      issuer=*)
        if [ "$have_issuer" = 0 ]; then
          issuer=${line#issuer=}
          have_issuer=1
        fi
        ;;
      nextUpdate=*) next=${line#nextUpdate=} ;;
    esac
  done <"$WORK/o"
  { [ "$have_issuer" = 1 ] && [ -n "$issuer" ]; } ||
    cannot "no issuer can be read from the answer of openssl for CRL $j of the CRL file $CRL_S"
  [ -n "$next" ] || cannot "CRL $j of the CRL file $CRL_S has no nextUpdate that can be read"
  # nextUpdate=Jan  8 03:44:27 2027 GMT
  if [[ $next =~ ^([A-Z][a-z]{2})\ +([0-9]{1,2})\ ([0-9]{2}):([0-9]{2}):([0-9]{2})\ ([0-9]{4})\ GMT$ ]]; then
    mon=$(month_number "${BASH_REMATCH[1]}") || cannot "the nextUpdate of CRL $j of the CRL file $CRL_S is not a date the check can read"
    day=$((10#${BASH_REMATCH[2]}))
    printf -v stamp '%s%s%02d%s%s%s' "${BASH_REMATCH[6]}" "$mon" "$day" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}"
  else
    cannot "the nextUpdate of CRL $j of the CRL file $CRL_S is not a date the check can read"
  fi
  CRL_ISSUER[j]=$issuer
  CRL_NEXT[j]=$stamp
  CRL_NEXT_S[j]=$next
  j=$((j + 1))
done

# ---- which CRL verifies under which key. Only a CRL whose issuer name is the subject of the key is tried; "openssl crl -verify" would find
# no issuer for any other.
declare -A SIGNED=()      # "j,k" -> 1 when the signature verifies under key k
declare -A NAMED=()       # "j,k" -> 1 when the issuer name equals the subject of key k (signature or not)
j=1
while [ "$j" -le "$CRL_N" ]; do
  k=1
  while [ "$k" -le "$NKEYS" ]; do
    if [ "${CRL_ISSUER[j]}" = "${KEY_SUBJ[k]}" ]; then
      NAMED["$j,$k"]=1
      run_ssl "$WORK/o" crl -in "$CRL_DIR/$j.pem" -noout -verify -CAfile "$CA_DIR/${KEY_FIRST[k]}.pem" -no-CApath -no-CAstore
      # The answer is read, and the status is read with it, never alone. What each OpenSSL says when the signature does NOT verify differs:
      # 3.0 prints "verify failure" and ends 0 (a pass if the status were trusted), 3.5 prints it with the error queue and ends 1, and a CRL
      # signed with another kind of key than the one tried gives "wrong public key type" and 1 on both. So:
      #   yes   "verify OK", status 0, and nothing that says no
      #   no    "verify failure" with status 0 or 1, or "wrong public key type" with status 1, and no "verify OK"
      #   else  no verdict: exit 2 (any other status, no line that matches, a line of each kind)
      saw_ok=0
      saw_bad=0
      saw_type=0
      n=0
      while IFS= read -r line && [ "$n" -lt "$MAX_LINES" ]; do
        n=$((n + 1))
        case $line in
          "verify OK") saw_ok=1 ;;
          "verify failure") saw_bad=1 ;;
          *"wrong public key type"*) saw_type=1 ;;
        esac
      done <"$WORK/o"
      if [ "$SSL_RC" != 0 ] && [ "$SSL_RC" != 1 ]; then
        cannot "openssl ended with status $SSL_RC while it checked the signature of CRL $j of the CRL file $CRL_S, which the check does not expect"
      elif [ "$saw_ok" = 1 ] && [ "$saw_bad" = 0 ] && [ "$saw_type" = 0 ] && [ "$SSL_RC" = 0 ]; then
        SIGNED["$j,$k"]=1
      elif [ "$saw_ok" = 0 ] && [ "$saw_bad" = 1 ]; then
        :
      elif [ "$saw_ok" = 0 ] && [ "$saw_bad" = 0 ] && [ "$saw_type" = 1 ] && [ "$SSL_RC" = 1 ]; then
        :
      else
        cannot "no verdict can be read from openssl for the signature of CRL $j of the CRL file $CRL_S (status $SSL_RC)"
      fi
    fi
    k=$((k + 1))
  done
  j=$((j + 1))
done

# ---- the rule. The first failure is the one line.
[ "$CA_N" -ge 1 ] || refuse "the CA file $CA_S holds no certificate"
[ "$CRL_N" -ge 1 ] || refuse "the CRL file $CRL_S holds no CRL"

k=1
while [ "$k" -le "$NKEYS" ]; do
  first=${KEY_FIRST[k]}
  subj_s=$(clean "${KEY_SUBJ[k]}")
  # point 3: the issuer name is the subject of EVERY certificate that holds the key
  for h in ${KEY_HOLDERS[k]}; do
    if [ "${CERT_SUBJ[h]}" != "${KEY_SUBJ[k]}" ]; then
      refuse "certificates $first and $h of $CA_S hold one key but have different subjects (\"$subj_s\" and \"$(clean "${CERT_SUBJ[h]}")\"), so no CRL can carry the name of both"
    fi
  done
  count=0
  which=''
  imposter=''
  j=1
  while [ "$j" -le "$CRL_N" ]; do
    if [ -n "${SIGNED["$j,$k"]:-}" ]; then
      count=$((count + 1))
      which="$which $j"
    elif [ -n "${NAMED["$j,$k"]:-}" ] && [ -z "$imposter" ]; then
      imposter=$j
    fi
    j=$((j + 1))
  done
  if [ "$count" -eq 0 ]; then
    hint=''
    if [ -n "$imposter" ]; then
      hint="; CRL $imposter names that issuer, but its signature is not from that key"
    fi
    refuse "no CRL in $CRL_S is signed by the key of \"$subj_s\" ($CA_S, certificate $first)$hint"
  fi
  if [ "$count" -gt 1 ]; then
    set -- $which
    refuse "$CRL_S holds $count CRLs signed by the key of \"$subj_s\" ($CA_S, certificate $first): CRL $1 and CRL $2; a key has exactly one"
  fi
  j=${which# }
  if [ "${CRL_NEXT[j]}" -lt "$NOW" ]; then
    refuse "the CRL signed by the key of \"$subj_s\" ($CA_S, certificate $first) has expired: its nextUpdate was $(clean "${CRL_NEXT_S[j]}") ($CRL_S, CRL $j)"
  fi
  k=$((k + 1))
done

# point 4: a CRL that verifies under none of the keys
j=1
while [ "$j" -le "$CRL_N" ]; do
  signed=0
  k=1
  while [ "$k" -le "$NKEYS" ]; do
    if [ -n "${SIGNED["$j,$k"]:-}" ]; then signed=1; fi
    k=$((k + 1))
  done
  if [ "$signed" = 0 ]; then
    refuse "CRL $j in $CRL_S (issuer \"$(clean "${CRL_ISSUER[j]}")\") is signed by none of the keys of the certificates in $CA_S"
  fi
  j=$((j + 1))
done

trap - ERR
exit 0
