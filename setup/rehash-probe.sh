#!/usr/bin/env bash
# The standing write probe of the openvpn container: "ready", seen from the login hook's side. Sourced by configure.sh (and by the
# tests); it does nothing when sourced.
#
# The panel judges whether the hook can write its spool directory (<users.db>.rehash) and its report directory
# (<audit dir>/rehash-failed) from its own side: its mount and its user table. This loop asks from the side that matters. Once at
# the start and then every REHASH_PROBE_INTERVAL seconds, as root, it runs
#
#   openvpn-user rehash-probe --db.path=... --rehash-report-dir=... --as-user=nobody --as-group=nogroup
#
# which becomes the user and group OpenVPN drops to (openvpn.conf: "user nobody", "group nogroup"), writes and removes one small
# file in each of the two directories through the same write steps the hook uses, and prints one line:
#
#   openvpn-user: rehash probe user=<number> spool=ok|fail report=ok|fail
#
# ROOT writes the result, not the hook user: ${STATE_DIR}/rehash-probe.json, {"version": 1, "time": <unix>, "spool": "ok|fail",
# "report": "ok|fail"}, through a temporary name and a rename, root:root 0600 (the state tree is root only, so a hook that can write
# nowhere does not stop the record). A command that fails, runs longer than REHASH_PROBE_TIMEOUT seconds, or prints anything but
# that one line with the two words in each field, is recorded as "fail" for both. The panel's hash_cost check reads the record; a
# record that is missing, invalid or 5 minutes old is a FAIL there too.
#
# Both numbers are constants, not settings.
REHASH_PROBE_INTERVAL=60
REHASH_PROBE_TIMEOUT=30
# the user and group of the OpenVPN process after it dropped its privileges: keep in step with setup/openvpn.conf ("user", "group")
REHASH_PROBE_USER=nobody
REHASH_PROBE_GROUP=nogroup

# rehash_probe_record SPOOL REPORT: write ${STATE_DIR}/rehash-probe.json atomically, mode 0600
rehash_probe_record() {
  local rec="${STATE_DIR}/rehash-probe.json" tmp
  tmp="${rec}.tmp.$$"
  rm -f "${tmp}"
  if ! (
    umask 077
    printf '{"version": 1, "time": %s, "spool": "%s", "report": "%s"}\n' "$(date +%s)" "$1" "$2" >"${tmp}"
  ) || ! chmod 0600 "${tmp}" || ! mv -f "${tmp}" "${rec}"; then
    rm -f "${tmp}"
    echo "rehash probe: cannot write ${rec}" >&2
    return 1
  fi
}

# rehash_probe_once: run the probe once and record what it said
rehash_probe_once() {
  local out rc=0 spool=fail report=fail
  local re='^openvpn-user: rehash probe user=[0-9]+ spool=(ok|fail) report=(ok|fail)$'
  out="$(timeout -s KILL "${REHASH_PROBE_TIMEOUT}" openvpn-user rehash-probe --db.path="${EASY_RSA_LOC}/pki/users.db" \
    --rehash-report-dir="${AUDIT_LOG_DIR}/rehash-failed" --as-user="${REHASH_PROBE_USER}" --as-group="${REHASH_PROBE_GROUP}")" || rc=$?
  if [ "${rc}" -eq 0 ] && [[ "${out}" =~ ${re} ]]; then
    spool="${BASH_REMATCH[1]}"
    report="${BASH_REMATCH[2]}"
  fi
  rehash_probe_record "${spool}" "${report}"
}

# rehash_probe_loop: for the life of the container (tracing off, so that it does not write a line per run)
rehash_probe_loop() {
  set +ex
  while :; do
    rehash_probe_once
    sleep "${REHASH_PROBE_INTERVAL}"
  done
}

# rehash_probe_start: a background loop of its own, only with password authentication on
rehash_probe_start() {
  [ "${OVPN_PASSWD_AUTH:-false}" = "true" ] || return 0
  rehash_probe_loop &
}
