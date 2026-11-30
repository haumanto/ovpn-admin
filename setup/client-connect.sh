#!/usr/bin/env sh
# OpenVPN client-connect hook. Logs a "connect" event and, since v0.2.0, REFUSES a client (exit 1) that the access list state does not
# clear. Spec: SPEC.md 3.6. The check runs BEFORE audit.sh is sourced, so a missing helper cannot skip it.
# trusted_ip6 is the real address of clients that connect over IPv6.
#
# The decision, in the order of SPEC.md 3.6 (line numbers are the lines of that listing):
#   0. a name that is empty, ".", "..", has a "/" or starts with "+": refuse
#   1. ONE generation: /run/ovpn-acl/ready names it, the namespace is this one, the directory and its index are there and verify (the
#      SHA-256 of the index is the one ready carries), the manifest in the ccd directory is valid and not older than the generation.
#      Nobody is admitted otherwise. Every lookup after this reads that generation again and nothing else.
#   2. a hold file for the name, or an unreadable hold directory: refuse
#   3-5. the ccd file of the name against the verified index and the record of the generation: no entry and no block = unrestricted
#      (refused only when DEFAULT is class x); no entry and a block, a missing or differing record, class x: refuse; class u: go to 9
#   6. class r: rules must be ok and the lease (OVPN_ACL_LEASE seconds, default 120) not expired
#   7, 8. class r: the assigned IPv4 (and IPv6) address must be the reserved one, in both families
#   9. ready is read again; it must still name the same generation
# Refuse = one line "ovpn-acl: refused <user>: <reason>" on stderr, no audit line, exit 1. Any error while reading the state is a refusal:
# unknown never means allowed (a trap turns every unexpected failure into one).
#
# Environment: OVPN_ACL_DIR (state, default /run/ovpn-acl), OVPN_ACL_CCD (default /etc/openvpn/ccd), OVPN_ACL_LEASE (default 120).
# Tests only: OVPN_ACL_TEST_POINT=after-line1|before-line9 together with OVPN_ACL_TEST_DIR pauses the hook at that point (it creates
# <dir>/<point>.reached and waits up to 120 s for <dir>/<point>.go). Without both variables nothing here reacts to them.
set -eu
LC_ALL=C
export LC_ALL

ACL="${OVPN_ACL_DIR:-/run/ovpn-acl}"
CCD="${OVPN_ACL_CCD:-/etc/openvpn/ccd}"
LEASE="${OVPN_ACL_LEASE:-120}"
name="${common_name:-}"
SAID=0
nl='
'

say_refusal() {
  SAID=1
  # the name is printed with every character outside a safe set replaced (no control character reaches the log)
  printf 'ovpn-acl: refused %s: %s\n' "$(printf '%s' "$name" | tr -c 'A-Za-z0-9._@:=+-' '?')" "$1" >&2
}

refuse() {
  say_refusal "$1"
  exit 1
}

# any unexpected failure is a refusal, never an admission
trap 'rc=$?; if [ "$rc" -ne 0 ] && [ "$SAID" -eq 0 ]; then say_refusal "the access list state could not be read (status $rc)"; fi' EXIT

test_point() {
  [ -n "${OVPN_ACL_TEST_POINT:-}" ] && [ -n "${OVPN_ACL_TEST_DIR:-}" ] || return 0
  [ "$OVPN_ACL_TEST_POINT" = "$1" ] || return 0
  : >"$OVPN_ACL_TEST_DIR/$1.reached"
  tp_n=0
  while [ ! -e "$OVPN_ACL_TEST_DIR/$1.go" ] && [ "$tp_n" -lt 600 ]; do
    tp_n=$((tp_n + 1))
    sleep 0.2
  done
  return 0
}

is_hex() { # is_hex LENGTH VALUE
  case "$2" in '' | *[!0-9a-f]*) return 1 ;; esac
  [ "${#2}" -eq "$1" ]
}

sha_of() { sha256sum | cut -d' ' -f1; }

# the policy block of a file (SPEC.md section 1), one line per kept line: not blank, not push "route / route-ipv6, not a comment without
# ovpn-admin-acl. The same definition as ovpn-acl.sh (python) and the panel (Go).
block_of() {
  awk '
    {
      s = $0
      sub(/^[ \t]+/, "", s)
      if (s == "") next
      if (index(s, "push \"route ") == 1 || index(s, "push \"route-ipv6 ") == 1) next
      c = substr(s, 1, 1)
      if ((c == "#" || c == ";") && index(s, "ovpn-admin-acl") == 0) next
      print $0
    }'
}

# block_hash BLOCK: SHA-256 of the lines, each ended by one line feed; the hash of nothing for an empty block
block_hash() {
  if [ -n "$1" ]; then printf '%s\n' "$1" | sha_of; else printf '' | sha_of; fi
}

canon6() { # the 8 groups of an IPv6 address, lowercase, no leading zeros; "?" when it is not a plain IPv6 address
  printf '%s\n' "$1" | awk '
    function canon(a,   i, left, right, nl, nr, n, k, out, g, L, R, G) {
      a = tolower(a)
      if (a == "" || a ~ /[^0-9a-f:]/) return "?"
      i = index(a, "::")
      if (i == 0) {
        n = split(a, L, ":")
        if (n != 8) return "?"
        for (k = 1; k <= 8; k++) G[k] = L[k]
      } else {
        left = substr(a, 1, i - 1)
        right = substr(a, i + 2)
        if (index(right, "::") > 0) return "?"
        nl = (left == "") ? 0 : split(left, L, ":")
        nr = (right == "") ? 0 : split(right, R, ":")
        if (nl + nr > 7) return "?"
        for (k = 1; k <= nl; k++) G[k] = L[k]
        for (k = nl + 1; k <= 8 - nr; k++) G[k] = "0"
        for (k = 1; k <= nr; k++) G[8 - nr + k] = R[k]
      }
      out = ""
      for (k = 1; k <= 8; k++) {
        g = G[k]
        if (g == "" || length(g) > 4) return "?"
        sub(/^0+/, "", g)
        if (g == "") g = "0"
        out = out (k > 1 ? ":" : "") g
      }
      return out
    }
    { print canon($0) }'
}

# read_whole FILE: the content of a regular file, trailing line feeds kept, in $WHOLE; fails when it cannot be read
read_whole() {
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  WHOLE=$(cat "$1"; echo x) || return 1
  WHOLE=${WHOLE%x}
}

# framed CONTENT KIND: the last line is "end <count> <sha256 of every byte before it>", <count> is the number of lines that start with KIND
framed() {
  case "$1" in *"$nl") ;; *) return 1 ;; esac
  fr_last=$(printf '%s' "$1" | tail -n 1)
  IFS=' ' read -r fr_e fr_n fr_h fr_x <<EOF
$fr_last
EOF
  [ "$fr_e" = "end" ] && [ -z "$fr_x" ] && is_hex 64 "$fr_h" || return 1
  [ "$(printf '%s' "$1" | grep -c "^$2 " || true)" = "$fr_n" ] || return 1
  [ "$(printf '%s' "$1" | sed '$d' | sha_of)" = "$fr_h" ]
}

# line 0 (and a name with a control character or a line break: it can be no certificate name of this server)
case "$name" in
  '' | . | .. | */* | +*) refuse "not a valid user name" ;;
  *"$nl"*) refuse "not a valid user name" ;;
esac
printf '%s\n' "$name" | awk '$0 !~ /^[ -~]*$/ { bad = 1 } END { exit bad }' || refuse "not a valid user name"

# line 1: ONE generation
READY="$ACL/ready"
[ -f "$READY" ] && [ ! -L "$READY" ] || refuse "no published generation"
rd=$(cat "$READY") || refuse "ready is not readable"
R_GEN=; R_SERIAL=; R_NETNS=; R_RULES=; R_INDEX=
while IFS== read -r k v; do
  case "$k" in
    gen) R_GEN="$v" ;;
    serial) R_SERIAL="$v" ;;
    netns) R_NETNS="$v" ;;
    rules) R_RULES="$v" ;;
    index) R_INDEX="$v" ;;
  esac
done <<EOF
$rd
EOF
is_hex 64 "$R_GEN" && is_hex 64 "$R_INDEX" || refuse "ready is malformed"
case "$R_SERIAL" in '' | *[!0-9]*) refuse "ready is malformed" ;; esac
case "$R_RULES" in ok | changing | failed) ;; *) refuse "ready is malformed" ;; esac
own_ns=$(readlink /proc/self/ns/net 2>/dev/null) || refuse "the network namespace cannot be read"
[ "$R_NETNS" = "$own_ns" ] || refuse "ready belongs to another network namespace"
G="$ACL/gen/$R_GEN"

# load_index: the index of the selected generation, read from disk and verified: SHA-256 as ready says, a correct end line
load_index() {
  [ -d "$G" ] && [ -r "$G" ] && [ -x "$G" ] || return 1
  read_whole "$G/index" || return 1
  IDX="$WHOLE"
  [ "$(printf '%s' "$IDX" | sha_of)" = "$R_INDEX" ] || return 1
  framed "$IDX" name || return 1
}
load_index || refuse "generation not readable"

read_whole "$CCD/+ovpn-acl-manifest" || refuse "the policy manifest is missing or not a regular file"
MAN="$WHOLE"
[ "$(printf '%s' "$MAN" | sed -n '1p')" = "ovpn-acl-manifest 1" ] || refuse "the policy manifest is not valid"
framed "$MAN" entry || refuse "the policy manifest is not valid"
m_serial=$(printf '%s' "$MAN" | awk '$1 == "serial" { print $2; exit }')
case "$m_serial" in '' | *[!0-9]*) refuse "the policy manifest has no serial" ;; esac
[ "$m_serial" -ge "$R_SERIAL" ] || refuse "the policy manifest is older than the generation"
test_point after-line1

# line 2: a hold
[ -d "$ACL/hold" ] && [ -r "$ACL/hold" ] && [ -x "$ACL/hold" ] || refuse "the hold directory cannot be read"
if [ -e "$ACL/hold/$name" ] || [ -L "$ACL/hold/$name" ]; then refuse "a change for this user is being applied (held)"; fi

# line 3: the file, its block, the entry, the record
ccd_file="$CCD/$name"
block=
if [ -e "$ccd_file" ] || [ -L "$ccd_file" ]; then
  read_whole "$ccd_file" || refuse "the ccd file is not a regular file or cannot be read"
  block=$(printf '%s' "$WHOLE" | block_of)
else
  # absent is only what a readable directory answers
  [ -d "$CCD" ] && [ -r "$CCD" ] && [ -x "$CCD" ] || refuse "the ccd directory cannot be read"
fi

# lookup NAME: the index line of NAME, read from the generation again; empty when the verified index does not list it
lookup() {
  load_index || return 1
  printf '%s' "$IDX" | NAME="$1" awk '$1 == "name" && $2 == ENVIRON["NAME"] { print; exit }'
}
entry=$(lookup "$name") || refuse "generation not readable"

# line 4
if [ -z "$entry" ]; then
  [ -z "$block" ] || refuse "the policy is newer than the generation"
  dentry=$(lookup DEFAULT) || refuse "generation not readable"
  if [ -n "$dentry" ]; then
    IFS=' ' read -r dk dn dc dh <<EOF
$dentry
EOF
    [ "$dc" != "x" ] || refuse "the DEFAULT file of the ccd directory is broken"
  fi
else
  # line 5
  IFS=' ' read -r ek en ec eh <<EOF
$entry
EOF
  read_whole "$G/id/$name" || refuse "generation not readable"
  rec="$WHOLE"
  rec_class=$(printf '%s' "$rec" | sed -n '1p')
  rec_block=$(printf '%s' "$rec" | sed '1d')
  [ "$rec_class" = "class $ec" ] || refuse "the record does not match the index"
  [ "$(block_hash "$rec_block")" = "$eh" ] || refuse "the record does not match the index"
  [ "$block" = "$rec_block" ] || refuse "the policy block differs from the generation"
  case "$ec" in
    x) refuse "the access list of this user is broken (see the server log)" ;;
    u) ;;
    r)
      # line 6
      [ "$R_RULES" = "ok" ] || refuse "the rules are not confirmed (rules=$R_RULES)"
      now=$(date +%s)
      mtime=$(stat -c %Y "$READY")
      [ $((now - mtime)) -le "$LEASE" ] || refuse "the rules were not confirmed within the lease"
      # line 7
      rec_v4=$(printf '%s\n' "$rec_block" | awk '$1 == "ifconfig-push" { print $2; exit }')
      [ -n "$rec_v4" ] && [ "${ifconfig_pool_remote_ip:-}" = "$rec_v4" ] || refuse "the assigned IPv4 address is not the reserved one"
      # line 8
      rec_v6=$(printf '%s\n' "$rec_block" | awk '$1 == "ifconfig-ipv6-push" { split($2, a, "/"); print a[1]; exit }')
      if [ -n "$rec_v6" ]; then
        got6="${ifconfig_pool_remote_ip6:-}"
        [ -n "$got6" ] || refuse "no IPv6 address was assigned, the reserved one is required"
        c_rec=$(canon6 "$rec_v6")
        c_got=$(canon6 "$got6")
        case "$c_rec" in '?') refuse "the reserved IPv6 address cannot be compared" ;; esac
        [ "$c_rec" = "$c_got" ] || refuse "the assigned IPv6 address is not the reserved one"
      else
        [ -z "${ifconfig_pool_remote_ip6:-}" ] || refuse "an IPv6 address was assigned, none is reserved"
      fi
      ;;
    *) refuse "the record has an unknown class" ;;
  esac
fi

# line 9: the generation must not have turned over meanwhile
test_point before-line9
rd2=$(cat "$READY") || refuse "ready is gone"
R2_GEN=$(printf '%s\n' "$rd2" | sed -n 's/^gen=//p' | head -n 1)
[ "$R2_GEN" = "$R_GEN" ] || refuse "the generation changed during the check, try again"

# admitted: from here on the hook is what it was before, it never fails on the audit log
set +eu
trap - EXIT

# shellcheck disable=SC1091
[ -r "$(dirname "$0")/audit.sh" ] || exit 0
. "$(dirname "$0")/audit.sh" || exit 0

audit_log connect "${common_name:-}" "${trusted_ip:-${trusted_ip6:-}}" "${trusted_port:-}" \
  "${ifconfig_pool_remote_ip:-}" "${ifconfig_pool_remote_ip6:-}" "" ""

exit 0
