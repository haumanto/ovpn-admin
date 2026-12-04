#!/usr/bin/env bash
# The slave's first-start wait, sourced by configure.sh (not run on its own). It is a file of functions so that a test can run the real
# loop with a fake wget and a sleep that only records its argument (slave_wait_test.go).
#
# configure.sh calls slave_wait_first_sync on a fresh slave (no server certificate yet), with BASIC_USERNAME and BASIC_PASSWORD set as
# plain shell variables (the hand-over block at the top of configure.sh reads them; they are not in the environment). ovpn-admin shares
# the network namespace of the openvpn container and listens on ${OVPN_LISTEN_PORT:-8080}; the wait polls the panel's own api/sync/last/applied
# until it has applied and verified the first import from the master. Not until the VPN server confirmed the rebuild of the access rules
# (the strict sync fact, lastSuccessfulSyncTime): that confirm is answered by OpenVPN's own watcher, which does not run before this wait ends, so waiting for it
# never ends. ovpn-acl.sh sync --boot builds the rules from the same manifest before OpenVPN starts.
#
# The release condition is the one of 8104cff and does not change: the answer is not empty and is not "unknown". Everything else is a
# reason to poll again, and the reason decides how long to sleep and whether to say something:
#
#   notready      the panel does not answer yet (connection refused), answers nothing, or says "unknown": poll every 5 s. This is the
#                 ordinary start of a healthy slave (QA measured 20 s) and it costs the panel nothing.
#   unauthorized  HTTP 401: the openvpn service's BASIC_USERNAME/BASIC_PASSWORD are not the panel's. Not "not ready yet": every poll is one
#                 more failed login, and the panel (authguard.go) locks the source address when the --auth.max-failures-th (default 5)
#                 failure falls into --auth.fail-window (default 15 m), for 15 min, then 1 h, 4 h, 24 h for repeats within 24 h. The lock is
#                 checked before the credentials are compared, so a corrected password does not clear it. So: two quick retries (2 s, 4 s),
#                 a line naming the cause at the third answer, then one poll per SLAVE_WAIT_AUTH_HOLD seconds. With the default policy that
#                 can never put 5 failures into one 15 min window (the third failure is at about 6 s, the fifth would be at 906 s). With a
#                 lower OVPN_AUTH_MAX_FAILURES on the panel the third answer can already lock; the line says so. The wait does not exit: an
#                 operator may fix the compose file and recreate the service, and a hard exit would turn a typo into a crash loop that hides the line.
#   locked        HTTP 429: the address is locked already. The panel does not count a request it refuses, so polling is free: every 30 s,
#                 one line. The count of 401 answers is kept, so a still wrong login does not get its quick retries again after the lock.
#   skew          HTTP 404: the panel has no api/sync/last/applied, so its image is older than this openvpn image. It will not fix itself:
#                 a line from the third answer, then every 12th (once a minute at the 5 s poll). No fallback on the strict fact:
#                 that would bring back the deadlock of a new pair.

SLAVE_WAIT_AUTH_HOLD=450

# seconds to sleep; a function of its own so that the test can replace it
slave_wait_sleep() {
  sleep "$1"
}

# slave_wait_classify OUT ERR: one word for what one poll saw. OUT is the standard output of wget, ERR its standard error. The release
# condition looks at OUT only, as before.
slave_wait_classify() {
  local out="$1" err="$2"
  if [ -n "${out}" ] && [ "${out}" != "unknown" ]; then
    echo ready
    return 0
  fi
  case "${err}" in
    *" 401 "* | *" 401") echo unauthorized ;;
    *" 404 "* | *" 404") echo skew ;;
    *" 429 "* | *" 429") echo locked ;;
    *) echo notready ;;
  esac
}

# slave_wait_interval CLASS COUNT: seconds to sleep after a poll of that class. COUNT is the number of 401 answers seen so far (this wait),
# only used by "unauthorized".
slave_wait_interval() {
  case "$1" in
    unauthorized)
      case "$2" in
        1) echo 2 ;;
        2) echo 4 ;;
        *) echo "${SLAVE_WAIT_AUTH_HOLD}" ;;
      esac
      ;;
    locked) echo 30 ;;
    *) echo 5 ;;
  esac
}

# slave_wait_first_sync: returns when the panel has applied and verified the first import; the answer is left in last_sync.
# The caller switches the trace off around it (the Basic header carries the panel password).
slave_wait_first_sync() {
  local auth_args=() port="${OVPN_LISTEN_PORT:-8080}" err_file err class interval auth_n=0 skew_n=0 lock_n=0
  if [ -n "${BASIC_USERNAME:-}" ] && [ -n "${BASIC_PASSWORD:-}" ]; then
    auth_args=(--header "Authorization: Basic $(printf '%s:%s' "${BASIC_USERNAME}" "${BASIC_PASSWORD}" | base64 | tr -d '\n')")
  fi
  err_file="$(mktemp)"
  while :; do
    last_sync="$(wget -q "${auth_args[@]}" http://127.0.0.1:"${port}"/api/sync/last/applied -O - 2>"${err_file}" || true)"
    err="$(cat "${err_file}")"
    class="$(slave_wait_classify "${last_sync}" "${err}")"
    case "${class}" in
      ready)
        break
        ;;
      unauthorized)
        auth_n=$((auth_n + 1))
        if [ "${auth_n}" -eq 3 ]; then
          echo "WARNING: the slave openvpn service cannot log in to its panel (HTTP 401 from 127.0.0.1:${port}): check BASIC_USERNAME and BASIC_PASSWORD on the openvpn service, they must be the ones of the ovpn-admin service. The panel locks 127.0.0.1 after OVPN_AUTH_MAX_FAILURES failed logins (default 5) and a corrected password does not clear a lock, so from now on this wait tries once every ${SLAVE_WAIT_AUTH_HOLD} s. It does not stop: fix the compose file and recreate the openvpn service." >&2
        fi
        ;;
      locked)
        lock_n=$((lock_n + 1))
        if [ "${lock_n}" -eq 1 ]; then
          echo "WARNING: the panel has locked 127.0.0.1 after failed logins (HTTP 429). The lock ends by itself (15 min for the first one) and a poll it refuses is not counted: this wait looks again every 30 s. If it ends in 401, the login is wrong: see BASIC_USERNAME and BASIC_PASSWORD on the openvpn service." >&2
        fi
        ;;
      skew)
        skew_n=$((skew_n + 1))
        if [ "${skew_n}" -ge 3 ] && [ $(((skew_n - 3) % 12)) -eq 0 ]; then
          echo "WARNING: the panel answers 404 for /api/sync/last/applied: the panel image is older than this openvpn image (it has no api/sync/last/applied), so this wait cannot end. Both slave images must come from the same release: rebuild both (docker compose -f docker-compose-slave.yaml up -d --build)." >&2
        fi
        ;;
    esac
    interval="$(slave_wait_interval "${class}" "${auth_n}")"
    slave_wait_sleep "${interval}"
  done
  rm -f "${err_file}"
}
