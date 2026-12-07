#!/usr/bin/env bash
# The standing append probe of the openvpn container: "can the connection hooks append to their event file?", seen from the hook's
# side. Sourced by configure.sh (and by the tests); it does nothing when sourced.
#
# The hooks (audit.sh) write one line per event into the event file with a shell redirection, as the user and group OpenVPN drops
# to. When that fails the login still works and the event is lost for good. This loop asks the hook's question. Once at the start
# (in the foreground, so that the start waits for it, at most AUDIT_PROBE_TIMEOUT seconds, and goes on whatever it answers) and then
# every AUDIT_PROBE_INTERVAL seconds, as root, it runs
#
#   openvpn-user audit-probe --audit-log=<path> --as-user=nobody --as-group=nogroup
#
# which becomes that user and group, opens the event file for appending and writes no byte into it, writes and removes 4096 bytes
# beside it, and prints one line:
#
#   openvpn-user: audit probe user=<number> append=<word> space=<word>
#
# ROOT writes the result, not the hook user: ${STATE_DIR}/audit-probe.json, {"version": 1, "time": <unix>, "append": "<word>",
# "space": "<word>"}, through a temporary name and a rename, root:root 0600 (the state tree is root only). A command that fails, runs
# longer than AUDIT_PROBE_TIMEOUT seconds, or prints anything but that one line with a listed word in each field, is recorded as
# "noanswer" for both. When the record cannot be written (a full or broken state tree), the loop cuts the record that is there down
# to one byte, so that the panel is blind at its next read and says so; a record shorter than 2 bytes is never a record the writer
# made. A link, a FIFO, a directory or nothing at the record's name is left alone. The panel's check audit_append reads the record.
#
# The path is the one the hooks write, a constant: the hooks do not see OVPN_AUDIT_LOG (OpenVPN gives a script its own set of
# variables), so the layout's AUDIT_LOG_FILE is not the hooks' file when an operator sets one. See audit.sh, line "AUDIT_LOG=".
#
# The numbers are constants, not settings.
AUDIT_PROBE_INTERVAL=60
AUDIT_PROBE_TIMEOUT=30
# the user and group of the OpenVPN process after it dropped its privileges: keep in step with setup/openvpn.conf ("user", "group")
AUDIT_PROBE_USER=nobody
AUDIT_PROBE_GROUP=nogroup
# the file the hooks write: keep equal to the default in setup/audit.sh ("AUDIT_LOG=")
AUDIT_PROBE_PATH=/etc/openvpn/audit/audit.tsv
# a line about a state that does not change is printed again at every Nth run in a row in that state (about once an hour)
AUDIT_PROBE_REPEAT=60

# what the previous runs left, for the lines on stderr (the first run of a start has none, so it always prints)
AUDIT_PROBE_LAST=""
AUDIT_PROBE_SAME=0
AUDIT_PROBE_WRITE_STATE=""
AUDIT_PROBE_WRITE_SAME=0

# audit_probe_record APPEND SPACE: write ${STATE_DIR}/audit-probe.json atomically, mode 0600. When it cannot, remove the temporary
# file, cut the record to one byte if it is a regular file and not a link, and return 1. AUDIT_PROBE_CUT says what happened.
audit_probe_record() {
  local rec="${STATE_DIR}/audit-probe.json" tmp
  tmp="${rec}.tmp.$$"
  AUDIT_PROBE_CUT=""
  rm -f "${tmp}"
  # a directory at the record's name would take the file in (mv into it) and report success: that is a failed write. The shell's own
  # error text of a failed write (it names the full disk every minute) is not printed: the loop says it once, in its own line.
  if ! [ -d "${rec}" ] && (
    umask 077
    printf '{"version": 1, "time": %s, "append": "%s", "space": "%s"}\n' "$(date +%s)" "$1" "$2" >"${tmp}"
  ) 2>/dev/null && chmod 0600 "${tmp}" 2>/dev/null && mv -f "${tmp}" "${rec}" 2>/dev/null; then
    return 0
  fi
  rm -f "${tmp}"
  # one byte and not none: a file of one byte keeps its block, one cut to nothing gives it back (see the spec, "A full disk")
  if [ -f "${rec}" ] && [ ! -L "${rec}" ] && truncate -s 1 "${rec}" 2>/dev/null; then
    AUDIT_PROBE_CUT=cut
  else
    AUDIT_PROBE_CUT=nocut
  fi
  return 1
}

# audit_probe_once: run the probe once, record what it said, and say on stderr what changed
audit_probe_once() {
  local out rc=0 append=noanswer space=noanswer status="" key bad=0 wrote=0
  local words_a='ok|eacces|eperm|erofs|eisdir|enotdir|enospc|edquot|eloop|notreg|enxio|enoent|other'
  local words_s='ok|enospc|edquot|eacces|eperm|erofs|enoent|other'
  local re="^openvpn-user: audit probe user=[0-9]+ append=(${words_a}) space=(${words_s})\$"
  # the command's own stderr (the system's error text, for an operator who runs it by hand) is not recorded and not repeated
  # every minute in the container log
  out="$(timeout -s KILL "${AUDIT_PROBE_TIMEOUT}" openvpn-user audit-probe --audit-log="${AUDIT_PROBE_PATH}" \
    --as-user="${AUDIT_PROBE_USER}" --as-group="${AUDIT_PROBE_GROUP}" 2>/dev/null)" || rc=$?
  if [ "${rc}" -eq 0 ] && [[ "${out}" =~ ${re} ]]; then
    append="${BASH_REMATCH[1]}"
    space="${BASH_REMATCH[2]}"
  else
    status=" (exit status ${rc})"
  fi
  audit_probe_record "${append}" "${space}" || wrote=1

  # the result: a line when it differs from the run before, and again at every AUDIT_PROBE_REPEAT-th run in a row while it is
  # not two "ok"
  key="${append} ${space}"
  if [ "${key}" != "${AUDIT_PROBE_LAST}" ]; then
    AUDIT_PROBE_SAME=1
    echo "audit probe: append=${append} space=${space}${status}" >&2
  else
    AUDIT_PROBE_SAME=$((AUDIT_PROBE_SAME + 1))
    if [ "${key}" != "ok ok" ] && [ $((AUDIT_PROBE_SAME % AUDIT_PROBE_REPEAT)) -eq 0 ]; then
      echo "audit probe: append=${append} space=${space}${status}" >&2
    fi
  fi
  AUDIT_PROBE_LAST="${key}"

  # the record that could not be written: a line when it begins, and again at every AUDIT_PROBE_REPEAT-th run in a row
  if [ "${wrote}" -eq 0 ]; then
    AUDIT_PROBE_WRITE_STATE=""
    AUDIT_PROBE_WRITE_SAME=0
  else
    if [ "${AUDIT_PROBE_CUT}" != "${AUDIT_PROBE_WRITE_STATE}" ]; then
      AUDIT_PROBE_WRITE_SAME=1
      bad=1
    else
      AUDIT_PROBE_WRITE_SAME=$((AUDIT_PROBE_WRITE_SAME + 1))
      if [ $((AUDIT_PROBE_WRITE_SAME % AUDIT_PROBE_REPEAT)) -eq 0 ]; then bad=1; fi
    fi
    AUDIT_PROBE_WRITE_STATE="${AUDIT_PROBE_CUT}"
    if [ "${bad}" -eq 1 ]; then
      if [ "${AUDIT_PROBE_CUT}" = "cut" ]; then
        echo "audit probe: cannot write ${STATE_DIR}/audit-probe.json; cut it short" >&2
      else
        echo "audit probe: cannot write ${STATE_DIR}/audit-probe.json and cannot cut it short" >&2
      fi
    fi
  fi
  return 0
}

# audit_probe_loop: for the life of the container (tracing off, so that it does not write a line per run). It sleeps before each
# run: the first run of a start was made in the foreground.
audit_probe_loop() {
  set +ex
  while :; do
    sleep "${AUDIT_PROBE_INTERVAL}"
    audit_probe_once
  done
}

# audit_probe_start: say so when the layout's path is not the hooks' file, make the first run in the foreground, then start the
# loop in the background. Not gated on password authentication, the role or the ban engine. Called under "set -ex": the first run
# is caught at its own call and every failure of it is ignored, and tracing is off for its lines (and back on for the caller's).
audit_probe_start() {
  local traced=0
  case "$-" in *x*) traced=1 ;; esac
  set +x
  if [ "${AUDIT_LOG_FILE:-${AUDIT_PROBE_PATH}}" != "${AUDIT_PROBE_PATH}" ]; then
    echo "audit probe: OVPN_AUDIT_LOG is set to ${AUDIT_LOG_FILE}, but the connection hooks do not see that variable and write ${AUDIT_PROBE_PATH}; the write test tests that file. Remove the override." >&2
  fi
  audit_probe_once || true
  [ "${traced}" -eq 0 ] || set -x
  audit_probe_loop &
}
