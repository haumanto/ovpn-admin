#!/usr/bin/env bash
# The slave's first-start wait, sourced by configure.sh (not run on its own). It is a file of functions so that a test can run the real
# loop against a stub panel with a sleep that only records its argument (slave_wait_test.go).
#
# configure.sh calls slave_wait_first_sync on a fresh slave (no server certificate yet), with BASIC_USERNAME and BASIC_PASSWORD set as
# plain shell variables (the hand-over block at the top of configure.sh reads them; they are not in the environment). ovpn-admin shares
# the network namespace of the openvpn container and listens on ${OVPN_LISTEN_PORT:-8080}; the wait polls the panel's own api/sync/last/applied
# until it has applied and verified the first import from the master. Not until the VPN server confirmed the rebuild of the access rules
# (the strict sync fact, lastSuccessfulSyncTime): that confirm is answered by OpenVPN's own watcher, which does not run before this wait ends, so waiting for it
# never ends. ovpn-acl.sh sync --boot builds the rules from the same manifest before OpenVPN starts.
#
# The request is made by bash itself over /dev/tcp: nothing is executed to send it, so the panel login (the Basic header) never is in the
# argument vector of any process (/proc/<pid>/cmdline is readable by every user of the host; QA read it from the wget this wait used to run),
# never in an environment block, and never in a file. The one process that touches the encoded login is the pipeline that encodes it, once,
# before the loop: base64 and tr get it on a pipe (stdin), not as an argument. The request goes over plain HTTP to 127.0.0.1, the namespace
# the panel shares with this container, exactly as before; no TLS, no flag, no second path.
#
# The release condition is exact: the answer is a 2xx whose body is a time in the panel's own format, YYYY-MM-DD HH:MM:SS (main.go
# stringDateFormat "2006-01-02 15:04:05"), and nothing else. Why: the panel writes one of two things, that time or "unknown", so anything
# else is not an answer of the panel (an HTML page, a word, another time format: whatever else listens on the port, or a proxy in front
# of it) and must not satisfy a slave. 8104cff released on "not empty and not unknown"; that let those through. A chunked answer (a
# Transfer-Encoding header that contains "chunked") is refused as well: its body is the chunk framing ("7\nunknown\n0"), the wait does
# not de-chunk, and a panel that answers chunked is not one that answers like this one. No body is read for it. Everything else is a
# reason to poll again, and the reason decides how long to sleep and whether to say something:
#
#   notready      the panel does not answer yet (connection refused), answers nothing, answers something that is not HTTP, says "unknown",
#                 answers chunked, or answers anything that is not the time above: poll every 5 s. This is the ordinary start of a healthy slave (QA measured 20 s) and it costs the panel nothing.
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

# Seconds one poll may take, from the connect to the last byte of the answer. A panel that accepts the connection and then says nothing
# (or one byte a minute) costs one poll this long and then counts as "notready"; it cannot hold the wait. Every read below is bounded by
# what is left of it.
SLAVE_WAIT_POLL_TIMEOUT=10

# seconds to sleep; a function of its own so that the test can replace it
slave_wait_sleep() {
  sleep "$1"
}

# slave_wait_get PORT BASIC: one GET of /api/sync/last/applied on 127.0.0.1:PORT, with the Authorization header "Basic BASIC" when BASIC is
# not empty. Prints the HTTP status code (0: no HTTP answer: refused, reset, silent, not HTTP) on the first line and, for a 2xx answer
# only, the body after it (what wget -q printed on its standard output: nothing for an error status). Always returns 0.
#
# HTTP/1.0 with Connection: close: the answer has no chunked framing and the server closes after it, so a body without a
# Content-Length ends at the end of the stream; with a Content-Length exactly that many bytes are read and the wait does not depend on the
# close. The function body is a subshell (a fork of this shell, not an exec: same argument vector as the script, not the login), so the
# descriptor is closed and SIGPIPE is ignored for this one poll only.
slave_wait_get() (
  local port="$1" basic="$2" fd line status="" clen="" chunked="" body="" n=0 rc deadline left
  trap '' PIPE
  deadline=$((SECONDS + SLAVE_WAIT_POLL_TIMEOUT))
  if ! { exec {fd}<>"/dev/tcp/127.0.0.1/${port}"; } 2>/dev/null; then
    echo 0
    exit 0
  fi
  {
    printf 'GET /api/sync/last/applied HTTP/1.0\r\nHost: 127.0.0.1:%s\r\n' "${port}"
    if [ -n "${basic}" ]; then
      printf 'Authorization: Basic %s\r\n' "${basic}"
    fi
    printf 'Connection: close\r\n\r\n'
  } >&"${fd}" 2>/dev/null || true
  # one bounded read: 0 when it got what it asked for, 142 when the time of the poll is up, another status at the end of the stream or on a
  # read error. After a failure the variable holds what was read so far: only the caller knows if that can be used.
  slave_wait_read() {
    left=$((deadline - SECONDS))
    [ "${left}" -ge 1 ] || return 142
    IFS= read -r -t "${left}" -u "${fd}" "$@" 2>/dev/null
  }
  if ! slave_wait_read line; then
    echo 0
    exit 0
  fi
  line="${line%$'\r'}"
  if [[ "${line}" =~ ^HTTP/1\.[01]\ ([0-9]{3})(\ .*)?$ ]]; then
    status="${BASH_REMATCH[1]}"
  else
    echo 0
    exit 0
  fi
  # the headers, to the blank line (at most 100 of them); a cut-off or endless header block keeps the status it already gave and has no body
  while :; do
    n=$((n + 1))
    if [ "${n}" -gt 100 ] || ! slave_wait_read line; then
      echo "${status}"
      exit 0
    fi
    line="${line%$'\r'}"
    [ -n "${line}" ] || break
    line="${line,,}"
    if [[ "${line}" =~ ^content-length:[\ $'\t']*([0-9]+)[\ $'\t']*$ ]]; then
      clen="${BASH_REMATCH[1]}"
    fi
    if [[ "${line}" =~ ^transfer-encoding:.*chunked ]]; then
      chunked=1
    fi
  done
  # a chunked answer is never trusted and never read: the status stands, there is no body (the wait does not de-chunk)
  if [ -n "${chunked}" ]; then
    echo "${status}"
    exit 0
  fi
  # a body only counts for a 2xx answer, as it did for wget; at most 4 KiB of it
  if [[ "${status}" != 2* ]]; then
    echo "${status}"
    exit 0
  fi
  if [ -n "${clen}" ]; then
    # exactly Content-Length bytes, or no body: a short read (the stream ended or the time ran out) is a cut-off answer, not an answer
    if [ "${#clen}" -le 4 ] && [ "${clen}" -gt 0 ] && [ "${clen}" -le 4096 ]; then
      slave_wait_read -N "${clen}" body && rc=0 || rc=$?
      [ "${rc}" -eq 0 ] || body=""
    fi
  else
    # no Content-Length: the body is what comes until the server closes the connection
    n=0
    while [ "${n}" -lt 64 ] && [ "${#body}" -lt 4096 ]; do
      n=$((n + 1))
      line=""
      slave_wait_read line && rc=0 || rc=$?
      if [ "${rc}" -eq 0 ]; then
        body+="${line}"$'\n'
      else
        # the end of the stream: the last line, when it has no newline, is in line already; a timeout: what is there is cut off, drop it
        if [ "${rc}" -le 128 ]; then
          body+="${line}"
        fi
        break
      fi
    done
  fi
  body="${body//$'\r'/}"
  printf '%s\n%s\n' "${status}" "${body}"
  exit 0
)

# slave_wait_classify OUT STATUS: one word for what one poll saw. OUT is the body of a 2xx answer (empty for anything else), STATUS the HTTP
# status code (0 for no answer). The release condition looks at OUT only: it must be exactly a time in the panel's format. The anchors of
# the pattern are the ends of the whole string, so a second line, a trailing word or another shape (2026-12-04T11:38:04Z) is not a match.
# "unknown" and the empty string are not a match either, so they fall through to the status like any other non-answer.
slave_wait_classify() {
  local out="$1" status="$2"
  if [[ "${out}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}:[0-9]{2}$ ]]; then
    echo ready
    return 0
  fi
  case "${status}" in
    401) echo unauthorized ;;
    404) echo skew ;;
    429) echo locked ;;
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
# The caller switches the trace off around it (the Basic value is the panel password).
slave_wait_first_sync() {
  local basic="" port="${OVPN_LISTEN_PORT:-8080}" reply status out class interval auth_n=0 skew_n=0 lock_n=0
  if [ -n "${BASIC_USERNAME:-}" ] && [ -n "${BASIC_PASSWORD:-}" ]; then
    basic="$(printf '%s:%s' "${BASIC_USERNAME}" "${BASIC_PASSWORD}" | base64 | tr -d '\n')"
  fi
  while :; do
    reply="$(slave_wait_get "${port}" "${basic}")"
    status="${reply%%$'\n'*}"
    out=""
    case "${reply}" in
      *$'\n'*) out="${reply#*$'\n'}" ;;
    esac
    [[ "${status}" =~ ^[0-9]+$ ]] || status=0
    last_sync="${out}"
    class="$(slave_wait_classify "${out}" "${status}")"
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
}
