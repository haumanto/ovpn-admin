#!/usr/bin/env bash
# The CRL-set check of v0.6.0 (SPEC.md 5.5, decision D25, and 5.3 point 2), as a standalone script. setup/configure.sh runs it at every start of
# the openvpn container, on a master and on a slave, and does not start OpenVPN while it fails (it waits, D24). The publish gate, the installer,
# the slave's import and the self-test are later cards.
#
#   crl-set-check.sh --ca <CA file> [--ca-sha256 <SHA-256>] --crl <CRL file> [--leaf <certificate> --chain <file>[:<file>...] [--chain ...]]
#
#   exit 0  the set is consistent (and, with --leaf, every chain says OK). Nothing at all is printed.
#   exit 1  a rule failed. One line on stderr: ERROR: the CRL file does not match the CA file: <cause>, or, for the chain check (half 2),
#           ERROR: openssl verify -crl_check_all does not say OK for <certificate> through <chain> with <CRL file>: <openssl's own error lines>
#   exit 2  the check could not tell. One line on stderr: ERROR: the CRL-to-CA check could not decide: <cause>
#           This is a refusal, never a pass.
#   exit 3  only with --ca-sha256: the CA file was not read whole as the file of that SHA-256, or that cannot be told. The line is one of exit 2.
#
# --ca-sha256 is for a caller that has other checks of the same CA file and goes by one SHA-256 for all of them (the wait of a slave in
# configure.sh). The panel's import empties a file and copies into it, and a read that ends between two PEM blocks looks like a whole, shorter file.
# The CA file is then read once, into the temporary directory: the SHA-256 is taken of that copy, and the copy is what is split and judged.
#
# The causes of exit 1 are the lines of the table of SPEC.md 5.5 (revision 6b), a key named by the positions of its certificates in the CA file
# and never by a common name. Two causes the table does not list keep a line of their own: a CA file that holds no certificate, and two
# certificates of one key with different subjects. The line of a start adds the operator's next step after the cause (configure.sh does that).
#
# The whole run is bounded in time (CHECK_LIMIT seconds of wall clock, below), from the moment the temporary directory exists until the verdict.
# A wedged openssl must not leave the caller waiting with nothing said: when the limit passes, the check kills what it is waiting for and exits 2
# with the one line "ERROR: the CRL-to-CA check could not decide: the check did not finish within <N> seconds". How: the script runs with job
# control (set -m), so every openssl it starts is its own process group; a watchdog, at the limit, kills the process group of the child the
# script waits for and tells the script (a signal, and a file), and the script refuses. The waits are the builtin "wait", which a signal
# interrupts at once. The tools used for this are bash builtins (set, trap, wait, kill, read) and sleep. What is outside that bound: making the
# temporary directory (mktemp) before it, and removing it (rm) after the line; configure.sh puts a bound of its own around the whole run.
#
# Half 1, the rule (5.5): every certificate in the CA file can issue a client certificate, so each distinct public key among them needs a CRL
# of its own key in the CRL file.
#   1. every PEM block of the CA file is a certificate that parses and is a CA (basicConstraints CA:TRUE; a certificate without
#      basicConstraints is a "cannot tell");
#   2. every PEM block of the CRL file is a CRL that parses; the file holds at least one;
#   3. for each distinct public key of point 1 there is EXACTLY ONE CRL whose signature verifies under that key, whose issuer name is the
#      subject of every certificate holding that key, whose thisUpdate has passed and whose nextUpdate has not passed;
#   4. no CRL verifies under none of those keys, and no key has a second CRL.
#
# Half 2, the chain check (5.3 point 2), only with --leaf: for every --chain, the files of that chain joined in the order given are the
# -CAfile of "openssl verify -crl_check_all -CRLfile <the CRLs half 1 read> <certificate>", and the answer must be "<certificate>: OK". It
# runs only when half 1 passed. This is what refuses a set that half 1 passes and OpenSSL does not apply: a CRL that names its issuer by
# serial gives error 3 on the chain of the old self-signed certificate (SPEC.md 5.5). The CRLs it is given are the blocks half 1 read, not the
# file read a second time, so both halves judge the same bytes. -no-CApath and -no-CAstore keep the default trust store out of the chain.
#
# How a signature is verified: `openssl crl -verify -CAfile <one certificate>`. That is the subcommand of OpenSSL 3.0 to 3.5 that checks the
# signature of a CRL (its -key option names a signing key and does not verify). It looks the issuer up in the CAfile BY NAME and takes the first
# match, so the CAfile handed to it holds exactly one certificate, the first holder of the key being tried: the name lookup cannot pick another key.
# A name or a key identifier that matches is never read as "signed by": only "verify OK" counts.
#
# Exit 2 ("could not tell") is: a file that cannot be read; text outside the PEM blocks or a block that is not closed; a block that is not a
# certificate in the CA file or not a CRL in the CRL file; a block that does not parse; a certificate without basicConstraints, or one that is
# not a CA; a CRL without nextUpdate, or a date that cannot be read; a tool that is missing; openssl ending with a status the check does not
# expect, or giving an answer from which no verdict can be read; more than MAX_BLOCKS blocks in a file; a wrong argument; the time limit. A
# verdict is only ever read from text that was positively matched: an exit status alone is never a pass, and an openssl that prints nothing is
# never a pass.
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
# The clock is read by bash itself (printf %()T), in UTC whatever the caller's TZ is.
TZ=UTC0
export TZ
# Nothing of the caller's OpenSSL setup may change what an openssl call does (configuration, provider paths, default trust store).
unset OPENSSL_CONF_INCLUDE OPENSSL_MODULES OPENSSL_ENGINES OPENSSL_MALLOC_FAILURES OPENSSL_MALLOC_FD OPENSSL_ia32cap OPENSSL_FIPS \
  SSL_CERT_FILE SSL_CERT_DIR OPENSSL_TRACE 2>/dev/null || true
OPENSSL_CONF=/dev/null
export OPENSSL_CONF

MAX_BLOCKS=200
# The wall-clock limit of the whole run, in seconds. Measured (testdata/crlset/runs/timing-e1f4ee2-plus-deadline.txt, under a host load of 3 to 5 on
# 6 CPUs): the largest fixture (32 certificates, 32 CRLs) takes 1.9 to 4.0 s, and the most the 200-block limit allows (200 certificates and 200
# CRLs, about 600 openssl calls) takes 10.8 to 22.3 s, on the host, in the Go test container and on the shipped alpine:3.24. 120 s is 5 times the
# slowest of those and 30 times the largest fixture. A wedged openssl is refused when the watchdog sees the limit has passed; the kill and the
# cleanup that follow take time of their own, which this script does not bound.
CHECK_LIMIT=120
P1='ERROR: the CRL file does not match the CA file: '
P2='ERROR: the CRL-to-CA check could not decide: '
P3='ERROR: openssl verify -crl_check_all does not say OK for '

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

# A string that goes into the one line: printable ASCII only, cut to its first 200 characters (a subject can hold a newline or an escape).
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
unbound() { fail 3 "$P2" "$1"; }

# The limit has passed (the watchdog sent SIGUSR1): kill the child, then refuse.
deadline() {
  stop_children
  cannot "the check did not finish within $CHECK_LIMIT seconds"
}

trap 'cleanup' EXIT
trap 'cannot "interrupted"' INT TERM HUP
trap 'deadline' USR1
trap 'cannot "the check failed inside itself (line $LINENO) and gave no verdict"' ERR

# ---- arguments: exactly --ca <file> --crl <file>, and either no --leaf and no --chain or one --leaf and at least one --chain
USAGE='usage: crl-set-check.sh --ca <CA file> [--ca-sha256 <SHA-256>] --crl <CRL file> [--leaf <certificate> --chain <file>[:<file>...] [--chain ...]]'
CA=''
CA_SUM=''
CRL=''
LEAF=''
HAVE_CA=0
HAVE_CRL=0
HAVE_LEAF=0
CHAINS=()
while [ $# -gt 0 ]; do
  case $1 in
    --ca)
      [ $# -ge 2 ] || cannot "--ca needs a file ($USAGE)"
      [ "$HAVE_CA" = 0 ] || cannot "--ca was given twice"
      CA=$2
      HAVE_CA=1
      shift 2
      ;;
    --ca-sha256)
      [ $# -ge 2 ] && [[ $2 =~ ^[0-9a-f]{64}$ ]] || cannot "--ca-sha256 needs a SHA-256 of 64 hexadecimal digits ($USAGE)"
      [ -z "$CA_SUM" ] || cannot "--ca-sha256 was given twice"
      CA_SUM=$2
      shift 2
      ;;
    --crl)
      [ $# -ge 2 ] || cannot "--crl needs a file ($USAGE)"
      [ "$HAVE_CRL" = 0 ] || cannot "--crl was given twice"
      CRL=$2
      HAVE_CRL=1
      shift 2
      ;;
    --leaf)
      [ $# -ge 2 ] && [ -n "$2" ] || cannot "--leaf needs a file ($USAGE)"
      [ "$HAVE_LEAF" = 0 ] || cannot "--leaf was given twice"
      LEAF=$2
      HAVE_LEAF=1
      shift 2
      ;;
    --chain)
      # a chain is one or more files, joined by ":" in the order given (a file name with a ":" cannot be named here)
      [ $# -ge 2 ] && [ -n "$2" ] || cannot "--chain needs a file ($USAGE)"
      case $2 in :* | *: | *::*) cannot "--chain \"$(clean "$2")\" names an empty file ($USAGE)" ;; esac
      CHAINS+=("$2")
      shift 2
      ;;
    *)
      cannot "unknown argument \"$(clean "$1")\" ($USAGE)"
      ;;
  esac
done
{ [ "$HAVE_CA" = 1 ] && [ "$HAVE_CRL" = 1 ] && [ -n "$CA" ] && [ -n "$CRL" ]; } ||
  cannot "both --ca and --crl need a file ($USAGE)"
if [ "$HAVE_LEAF" = 1 ] && [ "${#CHAINS[@]}" = 0 ]; then cannot "--leaf needs at least one --chain ($USAGE)"; fi
if [ "$HAVE_LEAF" = 0 ] && [ "${#CHAINS[@]}" != 0 ]; then cannot "--chain needs --leaf ($USAGE)"; fi
CA_S=$(clean "$CA")
CRL_S=$(clean "$CRL")

# ---- tools
for tool in awk mktemp mkdir rm sleep; do
  command -v "$tool" >/dev/null 2>&1 || cannot "the tool \"$tool\" is not available on PATH"
done
if [ -n "$CA_SUM" ]; then
  for tool in cat sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || cannot "the tool \"$tool\" is not available on PATH"
  done
fi
command -v openssl >/dev/null 2>&1 || cannot "the openssl tool is not available on PATH"

WORK=$(mktemp -d 2>/dev/null) || cannot "cannot make a temporary directory"
[ -d "$WORK" ] || cannot "cannot make a temporary directory"
# the two directories split_pem fills, made by one call
mkdir -- "$WORK/ca" "$WORK/crl" 2>/dev/null || cannot "cannot make a temporary directory"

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

NOW=''
printf -v NOW '%(%Y%m%d%H%M%S)T' -1 2>/dev/null || cannot "cannot read the clock"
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

# ---- split a file into its PEM blocks: $2/1.pem, $2/2.pem, ... one block each, $2/all.pem (every block, in order: the file without anything
# between its blocks), and $2/count. A single pass, nothing is read into a variable.
# $1 path, $2 directory, $3 what the file is called in a message ("CA file" / "CRL file"), $4 the SHA-256 it must have (empty: not asked)
split_pem() {
  local path=$1 dir=$2 kind=$3 sum=${4:-} got='' rc=0
  [ -d "$dir" ] || mkdir -p -- "$dir"
  [ -f "$path" ] && [ -r "$path" ] || cannot "the $kind $(clean "$path") cannot be read"
  # the 2>/dev/null belongs to the group, not to the shell: a plain "exec 3<file 2>/dev/null" would silence stderr for good
  if ! { exec 3<"$path"; } 2>/dev/null; then
    cannot "the $kind $(clean "$path") cannot be read"
  fi
  if [ -n "$sum" ]; then
    # one read, into a copy; from here on the copy is the file (fd 3)
    cat <&3 >"$dir/whole" 2>/dev/null 9>&- &
    spawned $!
    wait_child || rc=$?
    exec 3<&-
    [ "$rc" = 0 ] || unbound "the $kind $(clean "$path") could not be read to its end"
    sha256sum <"$dir/whole" >"$WORK/o" 2>/dev/null 9>&- &
    spawned $!
    wait_child || rc=$?
    read -r got <"$WORK/o" || true
    got=${got%% *}
    [ "$rc" = 0 ] && [[ $got =~ ^[0-9a-f]{64}$ ]] || unbound "the SHA-256 of the $kind $(clean "$path") cannot be told (sha256sum status $rc)"
    [ "$got" = "$sum" ] ||
      unbound "the $kind $(clean "$path") was read with another SHA-256 than at the start of this look: it was written meanwhile, or read in part"
    exec 3<"$dir/whole"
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
        print $0 > (dir "/all.pem")
        inblk = 1
        next
      }
      if ($0 ~ /^[ \t]*$/) next
      problem("stray " NR)
    }
    inblk == 1 {
      print $0 > file
      print $0 > (dir "/all.pem")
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
split_pem "$CA" "$CA_DIR" "CA file" "$CA_SUM"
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
  have_bc=0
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
      "X509v3 Basic Constraints:"*) have_bc=1 ;;
      [[:space:]]*CA:TRUE*) is_ca=1 ;;
      *) if [ "$inpub" = 1 ]; then body+=$line; fi ;;
    esac
  done <"$WORK/o"
  { [ "$have_subj" = 1 ] && [ -n "$subj" ] && [ "$havepub" = 1 ] && [ -n "$body" ]; } ||
    cannot "no subject and public key can be read from the answer of openssl for certificate $i of the CA file $CA_S"
  # clause 1 cannot read whether a certificate without the extension is a CA (5.5, revision 4 ruling D7): its own sentence
  [ "$have_bc" = 1 ] || cannot "certificate $i of $CA_S has no basicConstraints"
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

declare -a CRL_ISSUER=() CRL_NEXT=() CRL_NEXT_S=() CRL_THIS=() CRL_THIS_S=()

# A date of openssl's answer ("Jan  8 03:44:27 2027 GMT") as YYYYMMDDhhmmss in STAMP; returns 1 when it is not of that form. No process.
STAMP=''
MONTHS=JanFebMarAprMayJunJulAugSepOctNovDec
read_date() {
  local before day
  STAMP=''
  [[ $1 =~ ^([A-Z][a-z]{2})\ +([0-9]{1,2})\ ([0-9]{2}):([0-9]{2}):([0-9]{2})\ ([0-9]{4})\ GMT$ ]] || return 1
  [[ $MONTHS == *"${BASH_REMATCH[1]}"* ]] || return 1
  before=${MONTHS%%"${BASH_REMATCH[1]}"*}
  [ $((${#before} % 3)) = 0 ] || return 1
  day=$((10#${BASH_REMATCH[2]}))
  printf -v STAMP '%s%02d%02d%s%s%s' "${BASH_REMATCH[6]}" "$((${#before} / 3 + 1))" "$day" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}"
}

j=1
while [ "$j" -le "$CRL_N" ]; do
  f=$CRL_DIR/$j.pem
  read -r first <"$f" || true
  lbl=${first#-----BEGIN }
  lbl=${lbl%-----}
  [ "$first" = "-----BEGIN X509 CRL-----" ] ||
    cannot "block $j of the CRL file $CRL_S is \"$(clean "$lbl")\" and not a CRL"
  run_ssl "$WORK/o" crl -in "$f" -noout -issuer -lastupdate -nextupdate -nameopt RFC2253
  case $SSL_RC in
    0) ;;
    1) cannot "CRL $j of the CRL file $CRL_S does not parse as a CRL" ;;
    *) cannot "openssl ended with status $SSL_RC on CRL $j of the CRL file $CRL_S, which the check does not expect" ;;
  esac
  issuer=''
  have_issuer=0
  this=''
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
      lastUpdate=*) this=${line#lastUpdate=} ;;
      nextUpdate=*) next=${line#nextUpdate=} ;;
    esac
  done <"$WORK/o"
  { [ "$have_issuer" = 1 ] && [ -n "$issuer" ]; } ||
    cannot "no issuer can be read from the answer of openssl for CRL $j of the CRL file $CRL_S"
  # openssl prints "nextUpdate=NONE" for a CRL without the field: clause 3 has no date to compare (5.5, revision 3)
  [ -n "$next" ] || cannot "CRL $j of the CRL file $CRL_S has no nextUpdate that can be read"
  [ "$next" != NONE ] || cannot "CRL $j of the CRL file $CRL_S has no nextUpdate"
  read_date "$next" || cannot "the nextUpdate of CRL $j of the CRL file $CRL_S is not a date the check can read"
  CRL_NEXT[j]=$STAMP
  # lastUpdate is openssl's name for thisUpdate, a field every CRL has
  read_date "$this" || cannot "the thisUpdate of CRL $j of the CRL file $CRL_S is not a date the check can read"
  CRL_THIS[j]=$STAMP
  CRL_ISSUER[j]=$issuer
  CRL_NEXT_S[j]=$next
  CRL_THIS_S[j]=$this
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

# ---- the rule (half 1). The first failure is the one line. The lines are those of the table of SPEC.md 5.5: a key is named by the positions
# of its certificates in the CA file ("certificate 2", "certificates 2 and 3"), never by a common name.
NOT_STARTED='It is not started.'
REFUSE_ALL="OpenVPN would refuse every client whose certificate is checked against that CRL. $NOT_STARTED"
NOT_EXACT='The set is not exact; this start refuses it by rule.'

# "certificate 2" / "certificates 2 and 3" / "certificates 1, 2 and 3": the holders of key $1, into WORDS; ITS is "its" or "their"
WORDS=''
ITS=''
holders() {
  local list=(${KEY_HOLDERS[$1]}) n i
  n=${#list[@]}
  if [ "$n" = 1 ]; then
    WORDS="certificate ${list[0]}"
    ITS=its
    return 0
  fi
  WORDS="certificates ${list[0]}"
  i=1
  while [ "$i" -lt "$((n - 1))" ]; do
    WORDS="$WORDS, ${list[i]}"
    i=$((i + 1))
  done
  WORDS="$WORDS and ${list[n - 1]}"
  ITS=their
}

# "CRL 2 and CRL 3" / "CRL 2, CRL 3 and CRL 4": the CRLs numbered in $@, into WORDS
crl_list() {
  local n=$# i=0 c
  WORDS=''
  for c in "$@"; do
    i=$((i + 1))
    if [ "$i" = 1 ]; then
      WORDS="CRL $c"
    elif [ "$i" = "$n" ]; then
      WORDS="$WORDS and CRL $c"
    else
      WORDS="$WORDS, CRL $c"
    fi
  done
}

[ "$CA_N" -ge 1 ] || refuse "the CA file $CA_S holds no certificate"
[ "$CRL_N" -ge 1 ] || refuse "$CRL_S holds no CRL. OpenVPN would refuse every client. $NOT_STARTED"

k=1
while [ "$k" -le "$NKEYS" ]; do
  first=${KEY_FIRST[k]}
  # point 3: the issuer name is the subject of EVERY certificate that holds the key (a cause the table of 5.5 does not list: its own line)
  for h in ${KEY_HOLDERS[k]}; do
    if [ "${CERT_SUBJ[h]}" != "${KEY_SUBJ[k]}" ]; then
      refuse "certificates $first and $h of $CA_S hold one key but have different subjects, so no CRL can carry the name of both. $NOT_STARTED"
    fi
  done
  holders "$k"
  who=$WORDS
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
    # the row "a CRL with a wrong signature" holds for this key, so the row "no CRL for a key" is not the one (5.5)
    if [ -n "$imposter" ]; then
      refuse "CRL $imposter in $CRL_S names $who of $CA_S as its issuer and is not signed by $ITS key. $REFUSE_ALL"
    fi
    refuse "no CRL in $CRL_S is signed by the key of $who of $CA_S. OpenVPN would accept a revoked certificate of that CA, so it is not started."
  fi
  if [ "$count" -gt 1 ]; then
    crl_list $which
    refuse "$CRL_S holds $count CRLs signed by the key of $who of $CA_S: $WORDS. $NOT_EXACT"
  fi
  j=${which# }
  if [ "${CRL_THIS[j]}" -gt "$NOW" ]; then
    refuse "CRL $j in $CRL_S, signed by the key of $who of $CA_S, is not valid before $(clean "${CRL_THIS_S[j]}"). $REFUSE_ALL"
  fi
  if [ "${CRL_NEXT[j]}" -lt "$NOW" ]; then
    refuse "CRL $j in $CRL_S, signed by the key of $who of $CA_S, expired on $(clean "${CRL_NEXT_S[j]}"). $REFUSE_ALL"
  fi
  k=$((k + 1))
done

# point 4: a CRL that verifies under none of the keys. If it names a certificate of the CA file as its issuer, its signature is a wrong one (the
# row "a CRL with a wrong signature"); if it names none, it is an extra CRL.
j=1
while [ "$j" -le "$CRL_N" ]; do
  signed=0
  named=0
  k=1
  while [ "$k" -le "$NKEYS" ]; do
    if [ -n "${SIGNED["$j,$k"]:-}" ]; then signed=1; fi
    if [ "$named" = 0 ] && [ -n "${NAMED["$j,$k"]:-}" ]; then named=$k; fi
    k=$((k + 1))
  done
  if [ "$signed" = 0 ]; then
    if [ "$named" != 0 ]; then
      holders "$named"
      refuse "CRL $j in $CRL_S names $WORDS of $CA_S as its issuer and is not signed by $ITS key. $REFUSE_ALL"
    fi
    refuse "CRL $j in $CRL_S is signed by no key of $CA_S. $NOT_EXACT"
  fi
  j=$((j + 1))
done

# ---- the chain check (half 2, 5.3 point 2), only with --leaf, only after half 1 passed. The CRLs are the blocks half 1 read ($CRL_DIR/all.pem).
if [ "$HAVE_LEAF" = 1 ]; then
  LEAF_S=$(clean "$LEAF")
  [ -f "$LEAF" ] && [ -r "$LEAF" ] || cannot "the certificate $LEAF_S cannot be read"
  [ -s "$CRL_DIR/all.pem" ] || cannot "the CRLs of $CRL_S could not be kept for the chain check"
  # join_files OUT FILE...: the files one after the other into OUT, by bash builtins (no process; a read that hangs is ended by the deadline's
  # signal, which a read builtin does not hold back)
  join_files() {
    local out=$1 f line
    shift
    : >"$out" || return 1
    for f in "$@"; do
      while IFS= read -r line || [ -n "$line" ]; do
        printf '%s\n' "${line%$'\r'}"
      done <"$f" >>"$out" || return 1
    done
  }
  c=0
  for chain in "${CHAINS[@]}"; do
    c=$((c + 1))
    IFS=: read -r -a parts <<<"$chain"
    chain_s=''
    for f in "${parts[@]}"; do
      [ -f "$f" ] && [ -r "$f" ] || cannot "the certificate file $(clean "$f") cannot be read"
      chain_s="${chain_s:+$chain_s + }$(clean "$f")"
    done
    if [ "${#parts[@]}" = 1 ]; then
      cafile=${parts[0]}
    else
      cafile=$WORK/chain$c.pem
      join_files "$cafile" "${parts[@]}" || cannot "the chain $chain_s could not be read"
    fi
    run_ssl "$WORK/o" verify -no-CApath -no-CAstore -crl_check_all -CAfile "$cafile" -CRLfile "$CRL_DIR/all.pem" "$LEAF"
    # The answer is read, and the status with it. OK: status 0 and the line "<certificate>: OK", no error line. Not OK: status 2, at least one
    # line "error <n> at <depth> depth lookup: <reason>" and the line "error <certificate>: verification failed", no OK line (OpenSSL 3.0
    # and 3.5 alike). Anything else (a file that does not load ends 1 or 2 without those lines) gives no verdict.
    ok=0
    failed=0
    errs=''
    n=0
    while IFS= read -r line && [ "$n" -lt "$MAX_LINES" ]; do
      n=$((n + 1))
      case $line in
        "$LEAF: OK") ok=1 ;;
        "error $LEAF: verification failed") failed=1 ;;
        error\ [0-9]*\ at\ [0-9]*\ depth\ lookup:\ *) errs="${errs:+$errs; }${line}" ;;
      esac
    done <"$WORK/o"
    if [ "$SSL_RC" = 0 ] && [ "$ok" = 1 ] && [ "$failed" = 0 ] && [ -z "$errs" ]; then
      :
    elif [ "$SSL_RC" = 2 ] && [ "$ok" = 0 ] && [ "$failed" = 1 ] && [ -n "$errs" ]; then
      fail 1 "$P3" "$LEAF_S through $chain_s with $CRL_S: $(clean "$errs"). $NOT_STARTED"
    else
      cannot "no verdict can be read from openssl verify for $LEAF_S through $chain_s (status $SSL_RC)"
    fi
  done
fi

trap - ERR
exit 0
