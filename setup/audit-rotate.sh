#!/usr/bin/env bash
# Rotation and retention of the connection hooks' event file (audit.tsv) in the openvpn container. Sourced by configure.sh (and by the
# tests); it does nothing when sourced. configure.sh has checked AUDIT_MAX_BYTES, AUDIT_KEEP and LOG_ROTATE_INTERVAL before.
#
# When audit.tsv is larger than OVPN_AUDIT_MAX_BYTES it is renamed, in its own directory, to ovpn-admin-audit.v1.<YYYYMMDD>T<hhmmss>Z (UTC)
# and a new audit.tsv is made. The OVPN_AUDIT_KEEP newest archives are kept, older ones are DELETED, in every round, also when nothing is
# renamed. Names of that form in the audit directory are reserved for this. OVPN_AUDIT_MAX_BYTES=0 switches all of it off: the command
# is never started, nothing is renamed or deleted.
#
# Once at the start (in the foreground, after the layout step and before the first append probe, so that the probe tests the resulting
# file) and then every OVPN_LOG_ROTATE_INTERVAL seconds, in a loop of its own, root runs
#
#   openvpn-user audit-rotate --audit-log=/etc/openvpn/audit/audit.tsv --as-user=nobody --as-group=nogroup --max-bytes=<n> --keep=<n>
#
# ROOT ONLY STARTS IT. The command becomes nobody:nogroup and verifies that before it looks at the directory (see
# third_party/openvpn-user/src/audit_rotate.go). Nothing in this file touches the audit directory, and nothing of the command's output is
# used as a path, an argument or a command: a line that matches one of the fixed patterns below is printed again, anything else is not.
#
# A round that fails never stops the start and never stops the VPN; the next round starts from what is there. This is not the append
# probe: its "append=ok" says that the hooks can write, not that this rotation works, that history is kept or that events are on disk.
#
# The path, the user and the group are the ones of the hooks, constants: OVPN_AUDIT_LOG and OVPN_AUDIT_OWNER are ignored here.
AUDIT_ROTATE_BIN=/usr/local/bin/openvpn-user
AUDIT_ROTATE_PATH=/etc/openvpn/audit/audit.tsv
# keep in step with setup/openvpn.conf ("user", "group")
AUDIT_ROTATE_USER=nobody
AUDIT_ROTATE_GROUP=nogroup
# a round is killed after this many seconds
AUDIT_ROTATE_TIMEOUT=30
# a round prints at most about 8 KiB (100 deletions); more than this is not its output
AUDIT_ROTATE_OUTPUT_MAX=16384
# a failure that does not change is printed again after this many seconds of elapsed time
AUDIT_ROTATE_REMIND=3600

# what the rounds before left, for the lines that are printed on a change
AUDIT_ROTATE_LAST=ok
AUDIT_ROTATE_LAST_TIME=0
AUDIT_ROTATE_UNSAFE=0
AUDIT_ROTATE_UNSAFE_TIME=0

audit_rotate_say() { printf 'audit rotation: %s\n' "$1" >&2; }

# audit_rotate_clock: seconds since the host started, for the reminders: setting the clock does not move it
audit_rotate_clock() {
  local up=""
  read -r up _ 2>/dev/null </proc/uptime || true
  up="${up%%.*}"
  [[ "${up}" =~ ^[0-9]+$ ]] || up="${SECONDS}"
  AUDIT_ROTATE_NOW="${up}"
}

# audit_rotate_once: one round
audit_rotate_once() {
  local LC_ALL=C
  local out rc=0 line status="" errno="" unsafe="" note="" bad=0
  local name='ovpn-admin-audit\.v1\.[0-9]{8}T[0-9]{6}Z'
  local re_rotated="^openvpn-user: audit rotate (rotated size=[0-9]{1,19} limit=[0-9]{1,13} name=${name})\$"
  local re_deleted="^openvpn-user: audit rotate (deleted name=${name})\$"
  local re_unsafe='^openvpn-user: audit rotate unsafe-archives count=([0-9]{1,5})$'
  local words='ok|args|drop|unsafe-dir|scan-incomplete|unsafe-live|clock|collision|unsupported|rename-failed|create-failed|prune-incomplete'
  local re_status="^openvpn-user: audit rotate status=(${words}) errno=([a-z]{2,12})\$"

  # one byte more than the maximum is read, so that an output that is too long is seen and not taken for a whole one. pipefail: the
  # status is the one of the command. Its stderr (an explanation for an operator who runs it by hand) is not repeated every minute, nor
  # is the shell's own line about a killed command.
  out="$(
    exec 2>/dev/null
    set -o pipefail
    timeout -s KILL "${AUDIT_ROTATE_TIMEOUT}" "${AUDIT_ROTATE_BIN}" audit-rotate --audit-log="${AUDIT_ROTATE_PATH}" \
      --as-user="${AUDIT_ROTATE_USER}" --as-group="${AUDIT_ROTATE_GROUP}" \
      --max-bytes="${AUDIT_MAX_BYTES}" --keep="${AUDIT_KEEP}" </dev/null | head -c "$((AUDIT_ROTATE_OUTPUT_MAX + 1))"
  )" || rc=$?
  if [ "${#out}" -gt "${AUDIT_ROTATE_OUTPUT_MAX}" ]; then
    out=""
    bad=1
  fi

  # what happened is printed also when the round was killed after it
  while IFS= read -r line; do
    if [ -n "${status}" ]; then
      bad=1 # something after the final line
    elif [[ "${line}" =~ ${re_rotated} ]] || [[ "${line}" =~ ${re_deleted} ]]; then
      audit_rotate_say "${BASH_REMATCH[1]}"
    elif [ "${line}" = "openvpn-user: audit rotate live-created" ]; then
      audit_rotate_say "live-created"
    elif [[ "${line}" =~ ${re_unsafe} ]]; then
      unsafe="${BASH_REMATCH[1]}"
    elif [[ "${line}" =~ ${re_status} ]]; then
      status="${BASH_REMATCH[1]}"
      errno="${BASH_REMATCH[2]}"
    elif [ -n "${line}" ]; then
      bad=1
    fi
  done <<<"${out}"
  if [ "${bad}" -ne 0 ] || [ -z "${status}" ] || { [ "${status}" = "ok" ] && [ "${rc}" -ne 0 ]; } || { [ "${status}" != "ok" ] && [ "${rc}" -ne 1 ]; }; then
    status=noanswer
    errno=none
    note=" (exit status ${rc})"
  fi

  audit_rotate_clock
  # the final word: a failure when it begins or changes, and again after AUDIT_ROTATE_REMIND seconds; the return to ok once
  line="status=${status} errno=${errno}${note}"
  [ "${status}" != "ok" ] || line=ok
  if [ "${line}" != "${AUDIT_ROTATE_LAST}" ] || { [ "${line}" != "ok" ] && [ $((AUDIT_ROTATE_NOW - AUDIT_ROTATE_LAST_TIME)) -ge "${AUDIT_ROTATE_REMIND}" ]; }; then
    if [ "${line}" = "ok" ]; then audit_rotate_say "status=ok"; else audit_rotate_say "${line}"; fi
    AUDIT_ROTATE_LAST="${line}"
    AUDIT_ROTATE_LAST_TIME="${AUDIT_ROTATE_NOW}"
  fi
  # the number of reserved names that are not safe archives, the same way. No line of it in a round that ended well: there is none
  if [ -z "${unsafe}" ] && [ "${status}" = "ok" ]; then unsafe=0; fi
  if [ -n "${unsafe}" ]; then
    if [ "${unsafe}" != "${AUDIT_ROTATE_UNSAFE}" ] || { [ "${unsafe}" != "0" ] && [ $((AUDIT_ROTATE_NOW - AUDIT_ROTATE_UNSAFE_TIME)) -ge "${AUDIT_ROTATE_REMIND}" ]; }; then
      audit_rotate_say "unsafe-archives count=${unsafe}"
      AUDIT_ROTATE_UNSAFE="${unsafe}"
      AUDIT_ROTATE_UNSAFE_TIME="${AUDIT_ROTATE_NOW}"
    fi
  fi
  return 0
}

# audit_rotate_loop: for the life of the container, one round after the other. It sleeps first: the first round of a start was made in
# the foreground.
audit_rotate_loop() {
  set +ex
  while :; do
    sleep "${LOG_ROTATE_INTERVAL}"
    audit_rotate_once
  done
}

# audit_rotate_start: say whether rotation is on, make the first round in the foreground, start the loop in the background. Not gated on
# password authentication, the role or the ban engine. Called under "set -ex": tracing is off for its lines and back on for the
# caller's, and nothing that fails in here ends the start.
audit_rotate_start() {
  local traced=0
  case "$-" in *x*) traced=1 ;; esac
  { set +x; } 2>/dev/null
  if [ "${AUDIT_MAX_BYTES}" = "0" ]; then
    audit_rotate_say "off"
  else
    audit_rotate_say "on limit=${AUDIT_MAX_BYTES} keep=${AUDIT_KEEP} interval=${LOG_ROTATE_INTERVAL}; names of the form ovpn-admin-audit.v1.<YYYYMMDD>T<hhmmss>Z beside ${AUDIT_ROTATE_PATH} are reserved, all but the newest ${AUDIT_KEEP} are deleted"
    if [ "${AUDIT_LOG_FILE:-${AUDIT_ROTATE_PATH}}" != "${AUDIT_ROTATE_PATH}" ] || [ "${LAYOUT_AUDIT_OWNER:-${AUDIT_ROTATE_USER}:${AUDIT_ROTATE_GROUP}}" != "${AUDIT_ROTATE_USER}:${AUDIT_ROTATE_GROUP}" ]; then
      audit_rotate_say "WARNING: OVPN_AUDIT_LOG or OVPN_AUDIT_OWNER is set to something else than ${AUDIT_ROTATE_PATH} and ${AUDIT_ROTATE_USER}:${AUDIT_ROTATE_GROUP}; the rotation ignores both and works on that file as that user only"
    fi
    audit_rotate_once || true
  fi
  [ "${traced}" -eq 0 ] || set -x
  if [ "${AUDIT_MAX_BYTES}" != "0" ]; then audit_rotate_loop & fi
}
