#!/usr/bin/env bash
set -ex

# --- panel login hand-over: begin ---
# A slave's compose file gives this container the panel's own login (BASIC_USERNAME, BASIC_PASSWORD) for one purpose: the wait for the
# first sync below logs in to the panel with it. Unsetting them later is not enough to keep them from the processes this script forks
# (supervise_ban_control, the log rotation): a forked bash keeps the environment block of its own execve in /proc/<pid>/environ. So the
# script re-executes itself once, here, before it has forked anything, without the two variables in its environment. The login is passed
# to the second run through a descriptor (a here-string: a pipe, or a file that is unlinked on opening, never a name on disk and never
# in argv) and read into plain shell variables that are not exported. _OVPN_LOGIN_HANDED=1 is what the second run looks for: it reads the
# descriptor and goes on, it never executes again, so there is no loop. A restart starts the container's command afresh, with the login
# in the environment again, and takes the same single re-execution. A container without the login (a master) is not re-executed.
# Tracing is off here: set -x would print the login into the container log.
{ set +x; } 2>/dev/null
if [ "${_OVPN_LOGIN_HANDED:-}" = "1" ]; then
  IFS= read -r BASIC_USERNAME <&3 || BASIC_USERNAME=""
  IFS= read -r BASIC_PASSWORD <&3 || BASIC_PASSWORD=""
  exec 3<&-
  unset _OVPN_LOGIN_HANDED
elif [ -n "${BASIC_USERNAME:-}" ] || [ -n "${BASIC_PASSWORD:-}" ]; then
  exec 3<<<"${BASIC_USERNAME:-}"$'\n'"${BASIC_PASSWORD:-}"
  unset BASIC_USERNAME BASIC_PASSWORD
  export _OVPN_LOGIN_HANDED=1
  exec "${BASH}" "$0" "$@"
fi
set -x
# --- panel login hand-over: end ---

EASY_RSA_LOC="/etc/openvpn/easyrsa"
SERVER_CERT="${EASY_RSA_LOC}/pki/issued/server.crt"

# IPv4 pool for VPN clients (OpenVPN --server)
OVPN_SRV_NET="${OVPN_SERVER_NET:-172.16.100.0}"
OVPN_SRV_MASK="${OVPN_SERVER_MASK:-255.255.255.0}"
# IPv6 network for VPN clients in CIDR format, e.g. fd00:16:100::/64; empty = IPv6 disabled. OpenVPN gets it as the
# options printed by "ovpn-pool.sh openvpn-args" (see the address plan block below), not as the one option that expands to them
OVPN_SRV_NET6="${OVPN_SERVER_NET6:-}"
# Listener transport (OpenVPN --proto): tcp = IPv4 only, tcp6 = dual-stack (IPv4 and IPv6 clients)
OVPN_SRV_PROTO="${OVPN_PROTO:-tcp}"
# OpenVPN listener port inside the container (--port at the end of this script). One value feeds the openvpn command line
# and the ban jumps; the published host port (right side of the compose "ports" mapping) must point at it
OVPN_SRV_PORT="${OVPN_SERVER_PORT:-1194}"
# Optional automatic address range FIRST-LAST inside the VPN network (RANGE-SPLIT.md 2.2); empty = the default split (the first
# three quarters automatic, the rest fixed). Exported, together with the resolved network settings, so that ovpn-pool.sh (here),
# ovpn-acl.sh, the watcher and the supervisor all compute the plan from the same values.
export OVPN_POOL_RANGE="${OVPN_POOL_RANGE:-}"
export OVPN_SERVER_NET="${OVPN_SRV_NET}" OVPN_SERVER_MASK="${OVPN_SRV_MASK}" OVPN_SERVER_NET6="${OVPN_SRV_NET6}"

# Ban engine (fail2ban, see start_fail2ban below). Every value is validated here, before anything is changed:
# a bad value stops the container at startup instead of producing a broken fail2ban config.
BAN_ENABLED="${OVPN_BAN_ENABLED:-true}"
BAN_REQUIRED="${OVPN_BAN_REQUIRED:-true}"
BAN_MAXRETRY="${OVPN_BAN_MAXRETRY:-3}"
BAN_FINDTIME="${OVPN_BAN_FINDTIME:-600}"
BAN_BANTIME="${OVPN_BAN_BANTIME:-}"
# Ban length: OVPN_BAN_ESCALATION, comma separated steps by offence number (10m, 1h, 24h, then 0 = permanent; whole number with an
# optional unit s, m, h or d). OVPN_BAN_BANTIME and OVPN_BAN_REPEAT_COUNT (the earlier single-duration policy: BANTIME seconds, the Nth
# ban permanent) are still accepted: only when OVPN_BAN_ESCALATION is empty and either is set. ovpn-ban.sh decides and validates the list.
BAN_ESCALATION="${OVPN_BAN_ESCALATION:-}"
# the Nth ban of the same address is permanent (never expires; kept across restarts in bans-history.tsv); 1 = every ban is permanent
BAN_REPEAT_COUNT="${OVPN_BAN_REPEAT_COUNT:-}"
# days without an offence after which the offence count of an address starts again; IPv6 bans cover the prefix of this length (48..128);
# at most this many active bans (the oldest temporary ban is dropped when the list is full; a permanent ban never is)
BAN_DECAY_DAYS="${OVPN_BAN_DECAY_DAYS:-30}"
BAN_IPV6_PREFIX="${OVPN_BAN_IPV6_PREFIX:-64}"
BAN_MAX_ENTRIES="${OVPN_BAN_MAX_ENTRIES:-500}"
# seconds between two runs of the expiry of temporary bans (the watcher, and the supervisor while the watcher is down)
BAN_SWEEP_SECONDS="${OVPN_BAN_SWEEP_SECONDS:-30}"
export OVPN_BAN_SWEEP_SECONDS="${BAN_SWEEP_SECONDS}"
# seconds between two runs of "ovpn-acl.sh sync" by the watcher while no request is waiting (F1): it reads a manifest that was published
# without a request and it renews the lease of the connect hook (OVPN_ACL_LEASE, default 120 s; a restricted user is refused when the last run
# is older). The supervisor runs one sync too, whenever it found the watcher down. Not 0: the periodic sync is not something to switch off here.
ACL_SYNC_SECONDS="${OVPN_ACL_SYNC_SECONDS:-30}"
export OVPN_ACL_SYNC_SECONDS="${ACL_SYNC_SECONDS}"
# the Telegram ban message carries the address and the user name unless this is false (default true since v0.1.12; v0.1.11 left both out)
TG_INCLUDE_ADDRESS="${OVPN_TELEGRAM_INCLUDE_ADDRESS:-true}"
# The enforced port and transport are derived below from OVPN_SERVER_PORT and OVPN_PROTO, the values of the openvpn command
# line. OVPN_BAN_PORT is only an optional assertion: when set it must equal the derived listener port or the container stops.
BAN_PORT_ASSERT="${OVPN_BAN_PORT:-}"
# true (default): with IPv6 on (OVPN_PROTO tcp6/udp6 or OVPN_SERVER_NET6) the container stops when the IPv6 ban chain cannot be
# created. false is the single opt-out: loud warning, IPv6 sources are then not banned
BAN_IPV6_REQUIRED="${OVPN_BAN_IPV6_REQUIRED:-true}"
# openvpn.log and fail2ban.log are rotated (copy, then empty the original in place, so OpenVPN, fail2ban and tail keep following
# the same file) when they exceed LOG_MAX_BYTES; checked every LOG_ROTATE_INTERVAL seconds and at start; LOG_KEEP rotated copies
LOG_MAX_BYTES="${OVPN_LOG_MAX_BYTES:-10485760}"
LOG_KEEP="${OVPN_LOG_KEEP:-3}"
LOG_ROTATE_INTERVAL="${OVPN_LOG_ROTATE_INTERVAL:-60}"
# the event file of the connection hooks (audit.tsv) is rotated by a rename when it is larger than AUDIT_MAX_BYTES, checked at start and
# every LOG_ROTATE_INTERVAL seconds; the AUDIT_KEEP newest archives are kept, older ones are deleted (setup/audit-rotate.sh). 0 = off
AUDIT_MAX_BYTES="${OVPN_AUDIT_MAX_BYTES:-10485760}"
AUDIT_KEEP="${OVPN_AUDIT_KEEP:-5}"
# hosts and networks that are never banned: loopback and the Docker bridge subnet of the compose files, nothing else by default
BAN_IGNOREIP="${OVPN_BAN_IGNOREIP:-127.0.0.0/8 ::1 172.20.0.0/24}"
for ban_bool in OVPN_BAN_ENABLED:"${BAN_ENABLED}" OVPN_BAN_REQUIRED:"${BAN_REQUIRED}" OVPN_BAN_IPV6_REQUIRED:"${BAN_IPV6_REQUIRED}" OVPN_TELEGRAM_INCLUDE_ADDRESS:"${TG_INCLUDE_ADDRESS}"; do
  if [ "${ban_bool#*:}" != "true" ] && [ "${ban_bool#*:}" != "false" ]; then
    echo "ERROR: ${ban_bool%%:*} must be true or false, got \"${ban_bool#*:}\"" >&2
    exit 1
  fi
done
for ban_num in OVPN_BAN_MAXRETRY:"${BAN_MAXRETRY}" OVPN_BAN_FINDTIME:"${BAN_FINDTIME}" OVPN_BAN_BANTIME:"${BAN_BANTIME:-3600}" OVPN_BAN_REPEAT_COUNT:"${BAN_REPEAT_COUNT:-2}" OVPN_BAN_DECAY_DAYS:"${BAN_DECAY_DAYS}" OVPN_BAN_MAX_ENTRIES:"${BAN_MAX_ENTRIES}" OVPN_BAN_SWEEP_SECONDS:"${BAN_SWEEP_SECONDS}" OVPN_ACL_SYNC_SECONDS:"${ACL_SYNC_SECONDS}" OVPN_LOG_MAX_BYTES:"${LOG_MAX_BYTES}" OVPN_LOG_KEEP:"${LOG_KEEP}" OVPN_LOG_ROTATE_INTERVAL:"${LOG_ROTATE_INTERVAL}"; do
  if ! [[ "${ban_num#*:}" =~ ^[1-9][0-9]{0,9}$ ]]; then
    echo "ERROR: ${ban_num%%:*} must be a positive integer, got \"${ban_num#*:}\"" >&2
    exit 1
  fi
done
# a periodic sync that is slower than half the lease leaves restricted users refused between two runs (validated above: both are numbers)
ACL_LEASE_SECONDS="${OVPN_ACL_LEASE:-120}"
if [[ "${ACL_LEASE_SECONDS}" =~ ^[1-9][0-9]{0,9}$ ]] && [ $((ACL_SYNC_SECONDS * 2)) -gt "${ACL_LEASE_SECONDS}" ]; then
  echo "WARNING: OVPN_ACL_SYNC_SECONDS=${ACL_SYNC_SECONDS} is more than half of OVPN_ACL_LEASE=${ACL_LEASE_SECONDS}: a missed run leaves users with an access list refused until the next one. Use at most $((ACL_LEASE_SECONDS / 2))." >&2
fi
if ! [[ "${BAN_IPV6_PREFIX}" =~ ^[0-9]{2,3}$ ]] || [ "${BAN_IPV6_PREFIX}" -lt 48 ] || [ "${BAN_IPV6_PREFIX}" -gt 128 ]; then
  echo "ERROR: OVPN_BAN_IPV6_PREFIX must be a whole number from 48 to 128, got \"${BAN_IPV6_PREFIX}\"" >&2
  exit 1
fi
if [ "${LOG_KEEP}" -gt 99 ]; then
  echo "ERROR: OVPN_LOG_KEEP must be 1 to 99, got \"${LOG_KEEP}\"" >&2
  exit 1
fi
# --- audit rotation settings: begin ---
# exactly 0, or 4096 to 1099511627776 (1 TiB), in plain decimal digits. The pattern limits the length before any arithmetic, so that no
# value overflows. The number to keep is checked with the rotation off too. "openvpn-user audit-rotate" checks the same rules again.
if ! [[ "${AUDIT_MAX_BYTES}" =~ ^(0|[1-9][0-9]{3,12})$ ]] || { [ "${AUDIT_MAX_BYTES}" != "0" ] && { [ "${AUDIT_MAX_BYTES}" -lt 4096 ] || [ "${AUDIT_MAX_BYTES}" -gt 1099511627776 ]; }; }; then
  echo "ERROR: OVPN_AUDIT_MAX_BYTES must be 0 (rotation off) or a whole number from 4096 to 1099511627776, got \"${AUDIT_MAX_BYTES}\"" >&2
  exit 1
fi
if ! [[ "${AUDIT_KEEP}" =~ ^[1-9][0-9]?$ ]]; then
  echo "ERROR: OVPN_AUDIT_KEEP must be a whole number from 1 to 99, got \"${AUDIT_KEEP}\"" >&2
  exit 1
fi
# --- audit rotation settings: end ---
# listener port: a valid port that is not the ovpn-admin port (shared network namespace) or the management port
ADMIN_PORT="${OVPN_LISTEN_PORT:-8080}"
if ! [[ "${OVPN_SRV_PORT}" =~ ^[1-9][0-9]{0,4}$ ]] || [ "${OVPN_SRV_PORT}" -gt 65535 ]; then
  echo "ERROR: OVPN_SERVER_PORT must be a port number from 1 to 65535, got \"${OVPN_SRV_PORT}\"" >&2
  exit 1
fi
if [ "${OVPN_SRV_PORT}" = "${ADMIN_PORT}" ] || [ "${OVPN_SRV_PORT}" = "8989" ]; then
  echo "ERROR: OVPN_SERVER_PORT ${OVPN_SRV_PORT} is the ovpn-admin or OpenVPN management port; the OpenVPN listener needs its own port" >&2
  exit 1
fi
# Extra fenced ports (OVPN_ADMIN_FENCE_EXTRA_PORTS): comma separated TCP ports that get the same tunnel fence as the panel port, for a
# listener that shares this network namespace and must not be reached by VPN clients (the TLS sync proxy on 8443, see
# docker-compose.sync-proxy.yaml, which sets it). Default empty: no extra rule, an install without the variable starts as before.
# Validated here, before anything is changed: a bad entry stops the container at startup, it is never skipped. Refused: an entry that is
# not a port number (1 to 65535, no sign, no leading zero), an empty entry ("8443,,"), a port named twice, and the panel port (it has
# its own rule above). The result is FENCE_EXTRA_PORTS, one port per element.
FENCE_EXTRA_PORTS=()
fence_extra_parse() {
  local list="$1" rest entry
  FENCE_EXTRA_PORTS=()
  [ -n "${list//[[:space:]]/}" ] || return 0
  rest="${list},"
  while [ -n "${rest}" ]; do
    entry="${rest%%,*}"
    rest="${rest#*,}"
    entry="${entry//[[:space:]]/}"
    if [ -z "${entry}" ]; then
      echo "ERROR: OVPN_ADMIN_FENCE_EXTRA_PORTS has an empty entry in \"${list}\"; give comma separated TCP port numbers from 1 to 65535, or leave it empty" >&2
      exit 1
    fi
    if ! [[ "${entry}" =~ ^[1-9][0-9]{0,4}$ ]] || [ "${entry}" -gt 65535 ]; then
      echo "ERROR: OVPN_ADMIN_FENCE_EXTRA_PORTS entry \"${entry}\" is not a TCP port number from 1 to 65535 (list: \"${list}\")" >&2
      exit 1
    fi
    if [ "${entry}" = "${ADMIN_PORT}" ]; then
      echo "ERROR: OVPN_ADMIN_FENCE_EXTRA_PORTS entry \"${entry}\" is the admin panel port, which has its own fence rule; list other ports only" >&2
      exit 1
    fi
    if [[ " ${FENCE_EXTRA_PORTS[*]} " == *" ${entry} "* ]]; then
      echo "ERROR: OVPN_ADMIN_FENCE_EXTRA_PORTS lists \"${entry}\" more than once (list: \"${list}\")" >&2
      exit 1
    fi
    FENCE_EXTRA_PORTS+=("${entry}")
  done
}
fence_extra_parse "${OVPN_ADMIN_FENCE_EXTRA_PORTS:-}"

# transport and family of the listener, from OVPN_PROTO (the openvpn --proto value): the ban jumps cover exactly these
case "${OVPN_SRV_PROTO}" in
  tcp | tcp4 | tcp6 | tcp-server | tcp4-server | tcp6-server) BAN_PROTOS="tcp" ;;
  udp | udp4 | udp6) BAN_PROTOS="udp" ;;
  *)
    echo "ERROR: OVPN_PROTO must be one of tcp, tcp4, tcp6, tcp-server, tcp4-server, tcp6-server, udp, udp4, udp6, got \"${OVPN_SRV_PROTO}\"" >&2
    exit 1
    ;;
esac
# IPv6 is on when the listener is IPv6 capable (tcp6/udp6) or the tunnel has an IPv6 pool
BAN_IPV6="false"
if [ -n "${OVPN_SRV_NET6}" ] || [[ "${OVPN_SRV_PROTO}" == *6* ]]; then
  BAN_IPV6="true"
fi
# the optional OVPN_BAN_PORT assertion must agree with the listener; it can never choose the port
if [ -n "${BAN_PORT_ASSERT}" ] && [ "${BAN_PORT_ASSERT}" != "${OVPN_SRV_PORT}" ]; then
  echo "ERROR: OVPN_BAN_PORT=\"${BAN_PORT_ASSERT}\" does not match the OpenVPN listener port ${OVPN_SRV_PORT} (OVPN_SERVER_PORT): refusing to start with bans scoped to another port. Unset OVPN_BAN_PORT or make both agree." >&2
  exit 1
fi
BAN_PORT="${OVPN_SRV_PORT}"
# one line of IPv4/IPv6 addresses or CIDR networks separated by single spaces; no host names, no other characters
if ! [[ "${BAN_IGNOREIP}" =~ ^[0-9A-Fa-f:./]+( [0-9A-Fa-f:./]+)*$ ]]; then
  echo "ERROR: OVPN_BAN_IGNOREIP must be IP addresses or CIDR networks separated by single spaces" >&2
  exit 1
fi

# --- Address plan (RANGE-SPLIT.md 2.5), still the validation block: nothing has been changed yet ----------------------------------
# ovpn-pool.sh owns all address arithmetic. "plan" and "openvpn-args" fail on the same bad settings (OVPN_POOL_RANGE, the network,
# the mask, the IPv6 network) and say why on stderr; a failure stops the container here, with that message, before the first change
# and before any plan line is printed. The helper is read from the setup directory because /usr/local/sbin is installed later.
POOL_SOURCE="/etc/openvpn/setup/ovpn-pool.sh"
if ! OVPN_POOL_PLAN="$(sh "${POOL_SOURCE}" plan)"; then
  echo "ERROR: the address plan cannot be computed (message above); check OVPN_POOL_RANGE, OVPN_SERVER_NET, OVPN_SERVER_MASK and OVPN_SERVER_NET6. Stopping before anything is changed." >&2
  exit 1
fi
if ! OVPN_POOL_ARGS_TEXT="$(sh "${POOL_SOURCE}" openvpn-args)"; then
  echo "ERROR: the pool options of OpenVPN cannot be computed (message above). Stopping before anything is changed." >&2
  exit 1
fi
# the options after "nopool", one line per element: an element is never split or joined again
OVPN_POOL_ARGS=()
while IFS= read -r pool_arg; do
  OVPN_POOL_ARGS+=("${pool_arg}")
done <<<"${OVPN_POOL_ARGS_TEXT}"

# plan_get KEY: the value of a "key=value" line of the plan (empty when the key is absent, as the IPv6 keys are without IPv6)
plan_get() {
  printf '%s\n' "${OVPN_POOL_PLAN}" | sed -n "s/^$1=//p"
}
# plan_ranges "A-B C-D": "A to B and C to D", "none" for an empty list
plan_ranges() {
  ap_out=""
  for ap_r in $1; do
    ap_out="${ap_out:+${ap_out} and }${ap_r%%-*} to ${ap_r#*-}"
  done
  printf '%s' "${ap_out:-none}"
}
# the one line printed at every start (RANGE-SPLIT.md 2.5, change 5)
address_plan_line() {
  ap_auto="$(plan_get auto4)"
  ap_count="$(plan_get auto4_count)"
  ap_cap="$(plan_get auto_capacity)"
  ap_line="address plan: automatic ${ap_auto%%-*} to ${ap_auto#*-} (${ap_count}), fixed $(plan_ranges "$(plan_get fixed4)") ($(plan_get fixed4_count))"
  ap_auto6="$(plan_get auto6)"
  if [ -n "${ap_auto6}" ]; then
    ap_line="${ap_line}; IPv6 automatic ${ap_auto6%%-*} to ${ap_auto6#*-}"
  fi
  if [ -n "${ap_cap}" ] && [ "${ap_cap}" -lt "${ap_count}" ]; then
    ap_line="${ap_line}; at most ${ap_cap} automatic clients at once"
  fi
  printf '%s (source: %s)\n' "${ap_line}" "$(plan_get source)"
}


# --- Telegram ban notifications ---------------------------------------------------------------------------------
# A new ban sends one Telegram message (ovpn-ban.sh calls the notifier after the DROP rule and the ban list row are written).
# OVPN_TELEGRAM_ENABLED=true needs the bot token (OVPN_TELEGRAM_BOT_TOKEN, or OVPN_TELEGRAM_BOT_TOKEN_FILE: the path of a regular
# readable file whose first line is the token; the file wins over the variable) and OVPN_TELEGRAM_CHAT_ID; optional
# OVPN_TELEGRAM_THREAD_ID (forum topic) and OVPN_TELEGRAM_API_BASE (default https://api.telegram.org). The API base must be
# https://; http:// is accepted only with OVPN_TELEGRAM_ALLOW_HTTP=true (default false, local mock tests only). The base is
# validated by the notifier itself ("--check-api-base"), the same validator as the send path. Availability comes first: a
# missing or malformed value logs one ERROR, notifications stay off and the VPN starts anyway.
# The token is a secret: this block runs without "set -x" (the trace would print it), the value is kept in a shell variable that
# is not exported, and it is removed from the environment so that openvpn and its hooks do not inherit it. Only the fail2ban
# server gets it (and with it the notifier, started by the ban action), through a one-command environment in start_fail2ban,
# never through an argument, a file or the log. Nothing here prints the token or the chat id.
# It runs before the first child process of this script, so that no later process (openvpn, its hooks, the log tails) inherits the token.
TELEGRAM_TOOL="/usr/local/sbin/ovpn-telegram-notify"
install -D -m 0755 /etc/openvpn/setup/ovpn-telegram-notify.py "${TELEGRAM_TOOL}"
{ set +x; } 2>/dev/null
TG_TOKEN="${OVPN_TELEGRAM_BOT_TOKEN:-}"
TG_CHAT_ID="${OVPN_TELEGRAM_CHAT_ID:-}"
TG_THREAD_ID="${OVPN_TELEGRAM_THREAD_ID:-}"
TG_API_BASE="${OVPN_TELEGRAM_API_BASE:-https://api.telegram.org}"
TG_ALLOW_HTTP="${OVPN_TELEGRAM_ALLOW_HTTP:-false}"
TG_TOKEN_FILE="${OVPN_TELEGRAM_BOT_TOKEN_FILE:-}"
unset OVPN_TELEGRAM_BOT_TOKEN OVPN_TELEGRAM_BOT_TOKEN_FILE
TG_ENABLED="false"
case "${OVPN_TELEGRAM_ENABLED:-false}" in
  true)
    tg_problems=()
    tg_token_src="OVPN_TELEGRAM_BOT_TOKEN"
    tg_token_ok="true"
    if [ -n "${TG_TOKEN_FILE}" ]; then
      # the file wins over OVPN_TELEGRAM_BOT_TOKEN; an unusable file is an error, never a silent fallback to the variable.
      # First line only (at most 300 characters, the trailing newline and carriage return are dropped); the content is never printed.
      tg_token_src="OVPN_TELEGRAM_BOT_TOKEN_FILE"
      TG_TOKEN=""
      if [ -f "${TG_TOKEN_FILE}" ] && [ -r "${TG_TOKEN_FILE}" ]; then
        IFS= read -r -n 300 TG_TOKEN < "${TG_TOKEN_FILE}" || true
        TG_TOKEN="${TG_TOKEN%$'\r'}"
      else
        tg_token_ok="false"
        tg_problems+=("OVPN_TELEGRAM_BOT_TOKEN_FILE is not a readable regular file")
      fi
    fi
    if [ "${tg_token_ok}" = "true" ]; then
      if [ -z "${TG_TOKEN}" ]; then
        tg_problems+=("${tg_token_src} is not set or the file is empty")
      elif ! [[ "${TG_TOKEN}" =~ ^[0-9]{1,20}:[A-Za-z0-9_-]{1,128}$ ]]; then
        tg_problems+=("${tg_token_src} does not hold a bot token (<digits>:<characters>)")
      fi
    fi
    if [ -z "${TG_CHAT_ID}" ]; then
      tg_problems+=("OVPN_TELEGRAM_CHAT_ID is not set")
    elif ! [[ "${TG_CHAT_ID}" =~ ^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,63})$ ]]; then
      tg_problems+=("OVPN_TELEGRAM_CHAT_ID must be an integer or @channelname")
    fi
    if [ -n "${TG_THREAD_ID}" ] && ! [[ "${TG_THREAD_ID}" =~ ^[1-9][0-9]{0,15}$ ]]; then
      tg_problems+=("OVPN_TELEGRAM_THREAD_ID must be a positive integer")
    fi
    case "${TG_ALLOW_HTTP}" in
      true|false) ;;
      *) tg_problems+=("OVPN_TELEGRAM_ALLOW_HTTP must be true or false"); TG_ALLOW_HTTP="false" ;;
    esac
    # the same validator as the send path (api_base in the notifier): https:// (http:// only with ALLOW_HTTP=true), host,
    # a numeric port 1-65535, no user info, query or fragment. The reason it prints never contains the value.
    if ! tg_base_err="$(OVPN_TELEGRAM_ALLOW_HTTP="${TG_ALLOW_HTTP}" "${TELEGRAM_TOOL}" --check-api-base "${TG_API_BASE}" 2>&1)"; then
      tg_problems+=("${tg_base_err%%$'\n'*}")
    fi
    if [ "${#tg_problems[@]}" -eq 0 ]; then
      TG_ENABLED="true"
    else
      tg_joined="$(printf '%s; ' "${tg_problems[@]}")"
      echo "ERROR: OVPN_TELEGRAM_ENABLED=true but ${tg_joined%; }: Telegram notifications are disabled, the VPN starts anyway" >&2
    fi
    ;;
  false) ;;
  *) echo "ERROR: OVPN_TELEGRAM_ENABLED must be true or false: Telegram notifications are disabled, the VPN starts anyway" >&2 ;;
esac
if [ "${TG_ENABLED}" = "true" ]; then
  echo "telegram notifications: enabled"
  if [ "${BAN_ENABLED}" != "true" ]; then
    echo "WARNING: OVPN_BAN_ENABLED=false: no address is banned, so no Telegram notification is ever sent" >&2
  fi
else
  TG_TOKEN=""
  echo "telegram notifications: disabled"
fi
set -x


cd "${EASY_RSA_LOC}"

# --- tls-crypt-v2 (v0.5.0, SPEC.md 1.2, 1.3 and 9) ---
# The functions of the server key, the start gate and the record live in tls-crypt-v2.sh. The record of an earlier start goes first, before a
# slave's wait and before anything else can stop this start: a start that waits, or stops at the gate, must leave no record (the self-test
# reads the record as "this start passed its gate"). A record that cannot be removed stops the container, as ovpn-acl.sh does with its own
# old state.
# shellcheck source=tls-crypt-v2.sh
. "$(dirname "${BASH_SOURCE[0]}")/tls-crypt-v2.sh"
tcv2_remove_record || exit 1

# --- the record start-wait (SPEC.md 7.2, D24) ---
# While a failed start check makes this start wait (the root state, the transition and the CA file, the CRL set check: the three waits
# below), the record start-wait beside handshake-wrap holds one line: the state and the sentence of the wait. scripts/upgrade.sh reads it
# through "docker compose exec" while it waits for the management interface, and says at once that the start failed and why, instead of
# waiting out its timeout. It is removed here, at the beginning of every start (a record that cannot be removed stops the container, as for
# handshake-wrap: it would report a wait that this start is not in), removed when a wait passes, and gone before exec openvpn. It is written
# only where the state tree already exists and is no link (layout.sh makes it further down); without it there is no record, and the script
# waits out its timeout as before. Only a failed check writes it: the silent wait of an install at work (S4) removes it.
start_wait_file="$(tcv2_record_dir)/start-wait"
start_wait_last=""
start_wait_clear() { # removes the record; non-zero when it cannot be removed
  start_wait_last=""
  rm -f -- "${start_wait_file}"
}
start_wait_set() { # start_wait_set STATE SENTENCE: the record, written when it changes; a write that fails is said once, and the wait goes on
  local dir=${start_wait_file%/*} text tmp
  text="$1 $2"
  text=${text//[[:cntrl:]]/ }
  [ -d "${dir}" ] && [ ! -L "${dir}" ] && [ ! -L "${dir%/*}" ] || return 0
  if [ "${text}" = "${start_wait_last}" ] && [ -f "${start_wait_file}" ]; then
    return 0
  fi
  tmp="${start_wait_file}.new.$$"
  if { printf '%s\n' "${text}" >"${tmp}" && chmod 0644 "${tmp}" && mv -f "${tmp}" "${start_wait_file}"; } 2>/dev/null; then
    start_wait_last=${text}
  else
    rm -f -- "${tmp}"
    [ "${start_wait_last}" = "-" ] || echo "ERROR: cannot write the record ${start_wait_file}: scripts/upgrade.sh then waits out its timeout before it says that this start waits" >&2
    start_wait_last="-"
  fi
}
if ! start_wait_clear; then
  echo "ERROR: the record ${start_wait_file} of an earlier start cannot be removed: it would say a wait this start is not in. Stopping the container." >&2
  exit 1
fi

# --- root state: begin ---
# v0.6.0, the offline root (SPEC.md 7.1, the rows S4 and "root files incomplete"; 7.2 item 2; D24 for the wait). Read before anything below
# writes into pki/ (gen-crl, the generated files, a first start), so that a state this block refuses is left as it was found.
#   S4, master only: root-install.journal beside pki/ exists. An install of a root bundle (the panel binary's --root-install, 7.3) was stopped,
#     or is at work. OpenVPN is not started. The line names the step and the command from the journal; a journal younger than
#     root_state_quiet seconds is an install at work, and the wait prints nothing. A journal of any age holds the wait (7.2, ruling D4).
#   The root files, master and slave: root-ca.crt, root-crl.pem and root-ca.id are all in pki/ or none is. With one or two of them OpenVPN is
#     not started and the line names the missing ones; the start never falls back to the set of one authority while a root is half there.
#   7.2 item 2: with all three, the SHA-256 of root-ca.crt is the first line of root-ca.id (the root the ceremony recorded).
#   7.2 item 5, master only here (v0.7.0): with all three, a pki/legacy-ca.crt that is there (a link that points nowhere is there) is self-signed
#     and has the public key, the subject and the subject key identifier of pki/ca.crt, whatever its end date (transition_legacy_check in
#     setup/transition.sh). The assembly below takes that file into the CA file by its presence, so the check stands before it. Without a root
#     the assembly does not take the file, and nothing is asked. A slave asks it in the transition block below: on its first start the file
#     comes with the sync, after this block.
# The root key is never read and never needed here: a start reads the root certificate and the root CRL only.
# A refusal is a WAIT, never an exit (D24): the table is read again every root_state_retry seconds and the line is printed at the first
# failure and then at most once every root_state_period seconds; the start goes on by itself when the state is good. Tracing is off for the
# block, as for the start check below.
{ set +x; } 2>/dev/null
root_state_period=120 # seconds between two printed lines while the start waits (D24, ruling C4)
root_state_retry=5    # seconds between two reads of the table (the wait procedure of 7.2)
root_state_quiet=60   # seconds: a journal younger than this is an install at work (S4)
# shellcheck source=transition.sh
. "$(dirname "${BASH_SOURCE[0]}")/transition.sh"
root_state_eval() { # sets root_state_line; returns 0: go on, 1: wait and say why, 2: wait in silence
  local pki="${EASY_RSA_LOC}/pki" journal="${EASY_RSA_LOC}/root-install.journal" f line step="" cmd="" name have=0 missing=() want got age
  root_state_line=""
  if [ "${OVPN_ROLE:-master}" != "slave" ] && { [ -e "${journal}" ] || [ -L "${journal}" ]; }; then
    if [ -r "${journal}" ]; then
      while IFS= read -r line || [ -n "${line}" ]; do
        case ${line} in
          "step "*) step=${line#step } ;;
          "command "*) cmd=${line#command } ;;
        esac
      done <"${journal}"
    fi
    case ${step} in
      1) name="the root files" ;;
      2) name="the old CA certificate and the key-only lines" ;;
      3) name="the renewal of the server certificate" ;;
      4) name="the candidates and their checks" ;;
      5) name="the commit of pki/ca.crt" ;;
      6) name="the three generated files" ;;
      7) name="the summary" ;;
      *) step="?" name="the journal names no step that can be read" ;;
    esac
    cmd=${cmd//[[:cntrl:]]/}
    root_state_line="ERROR: an install of a root bundle was interrupted at step ${step} (${name}). Run the same command again to finish it: ${cmd:-<the command you ran>} --root-fingerprint=<yours>."
    if [ "${step}" = 3 ]; then
      root_state_line="${root_state_line} If that command refuses and names a backup directory, step 3 was stopped half way: stop the stack, restore that directory over pki/ and remove the leftover files the refusal lists, then run the same command again. Do not remove the backup directory."
    fi
    root_state_line="${root_state_line} To go back instead: UPGRADING.md, v0.5.0 to v0.6.0, step 14."
    age=$(($(printf '%(%s)T' -1) - $(stat -c %Y -- "${journal}" 2>/dev/null || echo 0)))
    if [ "${age}" -lt "${root_state_quiet}" ]; then
      return 2
    fi
    return 1
  fi
  for f in root-ca.crt root-crl.pem root-ca.id; do
    if [ -e "${pki}/${f}" ] || [ -L "${pki}/${f}" ]; then
      have=$((have + 1))
    else
      missing+=("pki/${f}")
    fi
  done
  if [ "${have}" -ne 0 ] && [ "${#missing[@]}" -ne 0 ]; then
    if [ "${OVPN_ROLE:-master}" = "slave" ]; then
      root_state_line="ERROR: the root files in pki/ are incomplete: ${missing[*]}. A slave gets them with the sync from its master: wait for the next sync, then look at the master."
    else
      root_state_line="ERROR: the root files in pki/ are incomplete: ${missing[*]}. Only the installer writes them. Run it again with your bundle: docs/ROOT-CA.md."
    fi
    return 1
  fi
  if [ "${have}" -ne 0 ]; then
    want=""
    if [ -r "${pki}/root-ca.id" ]; then
      IFS= read -r want <"${pki}/root-ca.id" || true
    fi
    want=${want//[[:space:]]/}
    got=$(sha256sum <"${pki}/root-ca.crt" 2>/dev/null) || got=""
    got=${got%% *}
    if [ -z "${got}" ] || [ "${got}" != "${want}" ]; then
      root_state_line="ERROR: pki/root-ca.crt is not the root that pki/root-ca.id names (the SHA-256 of root-ca.crt is ${got:-unreadable}, the first line of root-ca.id says ${want:-nothing}). Only the installer writes them. Run it again with your bundle: docs/ROOT-CA.md."
      return 1
    fi
    if [ "${OVPN_ROLE:-master}" != "slave" ] && { [ -e "${pki}/legacy-ca.crt" ] || [ -L "${pki}/legacy-ca.crt" ]; }; then
      if ! transition_legacy_check "${pki}" master; then
        root_state_line=${transition_line}
        return 1
      fi
    fi
  fi
  return 0
}
root_state_wait() { # reads the table until it says go on; prints its line at the first failure and then at most once every root_state_period s
  local said=0 last=0 rc
  while :; do
    rc=0
    root_state_eval || rc=$?
    # the record start-wait (above; guarded, because the Go rows run this block without it): the state while a check fails, gone otherwise
    if [ "${rc}" = 1 ]; then
      if declare -F start_wait_set >/dev/null; then start_wait_set root-state "${root_state_line}"; fi
    elif declare -F start_wait_clear >/dev/null; then
      start_wait_clear || true
    fi
    if [ "${rc}" = 0 ]; then
      return 0
    fi
    if [ "${rc}" = 1 ] && { [ "${said}" = 0 ] || [ "$((SECONDS - last))" -ge "${root_state_period}" ]; }; then
      printf '%s\n' "${root_state_line}" >&2
      said=1
      last=${SECONDS}
    fi
    sleep "${root_state_retry}"
  done
}
root_state_wait
set -x
# --- root state: end ---

if [ -e "${SERVER_CERT}" ]; then
  echo "Found existing certs - reusing"
else
  if [ "${OVPN_ROLE:-master}" = "slave" ]; then
    echo "Waiting for initial sync data from master"
    # slave_wait_first_sync (setup/slave-wait.sh) polls the panel's api/sync/last/applied until it has applied and verified the first
    # import from the master; it logs in with BASIC_USERNAME/BASIC_PASSWORD, which the hand-over block at the top of this script left as
    # plain shell variables. Tracing is off while they are handled so that they do not end up in the container log.
    . "$(dirname "${BASH_SOURCE[0]}")/slave-wait.sh"
    set +x
    slave_wait_first_sync
    set -x
    echo "Initial sync data from master is applied and verified (panel reported ${last_sync}); the panel confirms the rebuild of the access rules on a later sync"
  else
    echo "Generating new certs"
    easyrsa --batch init-pki
    cp -R /usr/share/easy-rsa/* "${EASY_RSA_LOC}/pki"
    echo "ca" | easyrsa build-ca nopass
    easyrsa --batch build-server-full server nopass
    easyrsa gen-dh
    # the server key of tls-crypt-v2, with the PKI. No ta.key is made: nothing in v0.5.0 reads it (SPEC.md D7)
    # Tracing is off around the call (as around the slave's wait and the gate): the key's body and its digest are in variables in there.
    # The library is quiet by itself (tcv2_quiet); this is the second lock. The status is kept with "|| tcv2_rc=$?" because this script runs
    # under set -e: a bare failing call would stop it before tracing is back on and before the ERROR line below.
    { set +x; } 2>/dev/null
    tcv2_rc=0; tcv2_create "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key" || tcv2_rc=$?
    set -x
    if [ "${tcv2_rc}" -ne 0 ]; then
      echo "ERROR: the tls-crypt-v2 server key could not be created (openvpn --genkey tls-crypt-v2-server failed or wrote no key); stopping. The next start finds the PKI and no key, and stops with the command that creates it." >&2
      exit 1
    fi
  fi
fi
# The slave panel's own login (plain shell variables since the hand-over at the top, never in the environment of this process or of any
# process it starts), used only by the wait above. Outside the slave branch, so a restart (which skips the wait) drops it too. Before the
# first child process: whatever this script forks or executes from here on never saw it, in its variables or in /proc/<pid>/environ.
unset BASIC_USERNAME BASIC_PASSWORD
if [ "${OVPN_ROLE:-master}" = "slave" ]; then
  # The sync archive of the master does not carry the CA private key (audit H3), and gen-crl needs it. A slave never issues or
  # revokes anything: its CRL is the pki/crl.pem it received from the master, which rebuilds it on every revoke and once a day.
  if [ ! -s "${EASY_RSA_LOC}/pki/crl.pem" ]; then
    echo "ERROR: slave without pki/crl.pem: the sync from the master did not bring the CRL, OpenVPN would refuse every client" >&2
    exit 1
  fi
  # A slave without the server key WAITS, with the VPN port closed, and never exits: its panel lives in the network namespace of this
  # container, and an exited container leaves a panel that cannot sync, so the key could never arrive (SPEC.md 1.2). A plain poll of the file,
  # not slave_wait_first_sync (it polls the panel with a login that is unset by now). Tracing is off around the loop: a traced look every
  # 5 seconds would push the once-a-minute line out of a log capped by size.
  { set +x; } 2>/dev/null
  tcv2_slave_wait_key "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key"
  set -x
else
  easyrsa gen-crl
  # v0.6.0 (SPEC.md 3.1, D6; 7.1 S2: gen-crl, then the three generated files, then the start check): pki/server-chain.crt, pki/ca-chain.crt
  # and pki/crl-bundle.pem, each by the rename of a finished temp file and the CRL bundle last (the order of 7.3 step 6), on every start of a
  # master, a fresh install and an existing one alike. A failure here does not stop the script: the start check below then refuses and waits,
  # with its own sentence (D24). A slave generates nothing: the three files come with the sync from its master (6.4).
  # shellcheck source=pki-generated.sh
  . "$(dirname "${BASH_SOURCE[0]}")/pki-generated.sh"
  pki_generated_assemble "${EASY_RSA_LOC}/pki" || echo "ERROR: the generated files of pki/ were not all written (line above); the start check below decides" >&2
  # A master: the key is made with the PKI (above) or by the init command and by nothing else. Missing, or present and not a key: stop.
  # Never created here on an existing PKI, never replaced (SPEC.md 1.2).
  { set +x; } 2>/dev/null
  tcv2_rc=0; tcv2_master_key_block "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key" || tcv2_rc=$?
  set -x
  [ "${tcv2_rc}" -eq 0 ] || exit 1
fi
# --- the transition and the CA file: begin ---
# v0.6.0 (SPEC.md 7.4, decision D22; 7.2, revision 8: the old anchor's end date and two certificates of one subject; D24 for the wait). After
# the three generated files are assembled and before the CRL set check and the gates, on a master and on a slave, in the design's order:
#   1. the close of the transition (master only): the certificates issued before the root are counted (setup/transition.sh says how: the
#      structure with -no_check_time, each date by itself). At zero, pki/legacy-ca.crt becomes pki/legacy-ca.crt.closed, the generated files are
#      assembled again without it, and one line says that the transition closed and what that means. A slave does not close: it gets the CA
#      file of its master with the sync.
#   2. the checks of pki/ca-chain.crt: it holds no two certificates of one subject (OpenVPN does not load such a file, X14), and while it holds
#      the old self-signed certificate (an open transition) that certificate does not end within 30 days. The refusal names the file, the date
#      and the way out: the close of step 1, reached by renewing or revoking the certificates from before the root.
#   3. on a slave, while the transition is open: item 5 of 7.2 on its pki/legacy-ca.crt, when the file is there (a master asked it above, before
#      the assembly). When it is not there, the CRL set check below waits for it.
# On a slave a sync can bring new files at any moment after this block has passed, so the wait of the CRL set check below asks 2 and 3 again.
# A failure is a WAIT, never an exit (D24): nothing below runs, the line is printed at the first failure and then at most once every
# transition_period seconds, and every transition_retry seconds the whole of it is asked again, the close included, so that a wait on the end
# date ends by itself once the last certificate from before the root has been renewed or revoked in the panel. Tracing is off for the block.
{ set +x; } 2>/dev/null
transition_period=120 # seconds between two printed lines while the start waits (D24, ruling C4)
transition_retry=5    # seconds between two runs of the block while the start waits (the wait procedure of 7.2)
# shellcheck source=transition.sh
. "$(dirname "${BASH_SOURCE[0]}")/transition.sh"
transition_wait "${EASY_RSA_LOC}/pki" "${OVPN_ROLE:-master}"
set -x
# --- the transition and the CA file: end ---
# the server key and private/server.key at 0600, on every start, master and slave, before the start gate. On a slave this also repairs a
# file that a v0.4.4 panel wrote at 0644 (SPEC.md 1.2, 8)
tcv2_chmod_keys "${EASY_RSA_LOC}/pki" || exit 1

# --- CRL set check: begin ---
# v0.6.0 (SPEC.md 5.5, decision D25, and 5.3 point 2; D24 for the wait): OpenVPN is not started while the CRL file it is to read does not
# match the CA file it is to read. OpenVPN fails OPEN on revocation when the CRL file holds no CRL of the issuer of a client's certificate but
# holds another CRL (SPEC.md 5.2, X1, X2, X4): the revoked client is admitted, and the only trace is a VERIFY WARNING line that nothing reads.
# This replaces the warning of v0.5.1, which only warned. Both halves of the start check are one run of setup/crl-set-check.sh:
#   half 1, the set rule (5.5): for every key among the certificates of pki/ca-chain.crt exactly one CRL in pki/crl-bundle.pem that is signed
#     by that key, carries the issuer name of its certificates, and whose thisUpdate has passed and nextUpdate has not; no other CRL. Every
#     "cannot tell" (a file that cannot be read or does not parse, a tool that is missing or fails, the time limit, ...) refuses too.
#   half 2, the chain check (5.3 point 2): "openssl verify -crl_check_all" of pki/issued/server.crt with the CRLs of half 1, through
#     pki/root-ca.crt + pki/ca.crt (through pki/ca.crt alone on an install with no root file, which has that one authority) and, while the
#     transition is open, through pki/legacy-ca.crt, must say OK on every chain. It refuses the
#     set that half 1 passes and OpenSSL does not apply: a CRL that names its issuer by serial gives error 3 on the chain of legacy-ca.crt.
#     Open is what pki/ca-chain.crt says (7.4; transition_open in setup/transition.sh), not the presence of pki/legacy-ca.crt: a slave keeps its
#     copy of that file after its master has closed, and the copy is then no anchor and is not asked, whatever its key or end date. While the
#     transition is open the chain is asked even if the file is gone: the check then cannot decide, and the start waits until the file is back (on
#     a slave the next sync writes it). A test that cannot tell counts as open: the second verify is never dropped on a guess.
# On a slave the start does not go on from here before the checks of the transition block above have been asked again (v0.7.0; transition_eval in
# setup/transition.sh, with that block's own conditions): a sync can bring a new pki/ca-chain.crt or pki/legacy-ca.crt at any moment after that
# block has passed, and the two halves do not see everything it refuses. They are asked after a run that passed, and after a refusal that names
# pki/legacy-ca.crt, where their line says what is wrong; every other refusal of the set check keeps its own line. The start goes on only when
# both passed on the same files: crl_set_files takes the SHA-256 of each file they read, before the set check and after the transition checks, and
# every read of pki/ca-chain.crt, the one the set check splits among them, must be a read of the bytes of the first of the two (the panel's import
# empties a file and copies into it, so a read can find it empty or cut). A SHA-256 that cannot be told, and files that changed in between, are a wait
# like every other: the state "files" and a line of its own, in the record too, and the next look after crl_set_retry seconds.
# Whether the transition is open is asked in the run of the set check first (crl_set_open). "Cannot tell" is a wait of its own on a slave, also when
# both halves pass: the state "transition" and the line of that question. So is an answer that the transition checks after it do not repeat.
# pki/legacy-ca.crt is one of the files only while the answer is "open": a slave whose master has closed keeps a copy that nothing asks and nothing
# sends again, and it is not even read here. "Not open" is never a guess: it is the answer of a whole read of the pki/ca-chain.crt of this look, or of
# a pki/ with no root file.
# There is no date exception at a start (5.5). A pass prints nothing.
# A failure is a WAIT, never an exit (D24): nothing below this block runs (no iptables rule, no openvpn), so the VPN port stays closed; the
# cause is printed on stderr at most once every crl_set_period seconds; the check is run again every crl_set_retry seconds; and the start
# goes on by itself as soon as both halves pass. Every line is the check's own (the table of 5.5); a rule line gets the operator's next step
# (crl_set_hint) after it. Nothing in this block exits.
# Time: crl-set-check.sh bounds its own run (CHECK_LIMIT, 120 s, the same number as crl_set_period, from the moment its temporary directory
# exists to the verdict): at the limit it kills the call it waits for and refuses with "ERROR: the CRL-to-CA check could not decide: the
# check did not finish within 120 seconds". Making and removing its temporary directory fall outside that bound, so this block puts one more
# around the whole run, as the warning of v0.5.1 had its temporary directory inside its bound: a run that has not ended crl_set_grace seconds
# after crl_set_period is sent TERM, then KILL one second later, and the same sentence is printed (with the number crl_set_period). The run
# is a job of its own process group (set -m), and so is that timer; the openssl calls of the run are process groups of their own too, which
# the run itself kills. Limits, stated: a process in uninterruptible sleep cannot be killed by anything, and a child that leaves its process
# group (setsid) is not reached by a group kill. Neither ends the wait: the line still comes, and the check is still asked again.
# Secrets: the check reads public files only (certificates and CRLs) and prints no key material. Tracing is off for the whole block: a traced
# run every crl_set_retry seconds would push the line out of a log capped by size.
{ set +x; } 2>/dev/null
crl_set_period=120 # seconds: the check's own bound, and the period of the printed line while the start waits (5.5, D24, ruling C4)
crl_set_retry=5    # seconds between two runs of the check while the start waits (the wait procedure of 7.2)
crl_set_grace=5    # seconds past crl_set_period before this block ends a run that the check's own bound did not end
crl_set_ask=3      # seconds: one openssl call of the test whether the transition is open; below crl_set_grace, so that with an openssl that hangs the check's own bound still ends the run
crl_set_tool=${BASH_SOURCE[0]%/*} # the directory of this script, made absolute (the check runs in ${EASY_RSA_LOC}), without a process
[ "${crl_set_tool}" != "${BASH_SOURCE[0]}" ] || crl_set_tool=.
case ${crl_set_tool} in /*) ;; *) crl_set_tool=${PWD}/${crl_set_tool} ;; esac
crl_set_tool=${crl_set_tool}/crl-set-check.sh
crl_set_ca="" # the SHA-256 of pki/ca-chain.crt that this look goes by (a slave only, crl_set_files)
crl_set_hint=' On a master: docker compose -p <project> exec ovpn-admin /app/ovpn-admin --selftest says what is wrong with the bundle. On a slave: wait for the next sync, then look at the master.'
# crl_set_run: one run of both halves. 0 on a pass only; else crl_set_state and crl_set_line. Also sets crl_set_open, the answer of transition_open
# (0 open, 1 not open, 2 cannot tell and crl_set_open_why, empty when the run ended before it), and, on a slave with 0, crl_set_copy: the value of
# pki/legacy-ca.crt (crl_set_sum) from before the halves, empty when it cannot be told (crl_set_open_why).
crl_set_run() {
  local args=(--ca pki/ca-chain.crt --crl pki/crl-bundle.pem --leaf pki/issued/server.crt) out rc text f rooted=0
  local answer='^open=([012]) copy=([0-9a-f]{64}|none|no-file|) why=(.*)$'
  [ -z "${crl_set_ca}" ] || args+=(--ca-sha256 "${crl_set_ca}")
  # The chain of the issuing certificate (5.3 point 2): pki/root-ca.crt + pki/ca.crt as soon as any root file is in pki/ (7.1: root-ca.crt,
  # root-crl.pem, root-ca.id), so that a rooted PKI that lost pki/root-ca.crt is refused as before. An install with none of them has one
  # authority, the self-signed pki/ca.crt, and that is its one chain; it is what pki/ca-chain.crt holds there (setup/pki-generated.sh).
  for f in root-ca.crt root-crl.pem root-ca.id; do
    if [ -e "${EASY_RSA_LOC}/pki/${f}" ] || [ -L "${EASY_RSA_LOC}/pki/${f}" ]; then
      rooted=1
    fi
  done
  if [ "${rooted}" = 1 ]; then
    args+=(--chain pki/root-ca.crt:pki/ca.crt)
  else
    args+=(--chain pki/ca.crt)
  fi
  # The chain of the old certificate is added inside the run below, so that the openssl calls of that test are inside its bound too.
  # The run writes on stderr, which is the only thing that reaches this substitution: a first line with the answer of that test, then the one line
  # of the check; its status follows as a last line.
  # Everything else of the substitution (job notices of the shell, the timer) goes to /dev/null.
  out=$(
    {
      start=${SECONDS}
      set -m
      (
        cd "${EASY_RSA_LOC}" || exit
        open=0 transition_call_limit=${crl_set_ask}
        transition_open "${EASY_RSA_LOC}/pki" "${crl_set_ca}" 2>/dev/null || open=$?
        [ "${open}" = 1 ] || args+=(--chain pki/legacy-ca.crt)
        crl_set_value="" crl_set_why=${transition_why}
        if [ "${open}" = 0 ] && [ "${OVPN_ROLE:-master}" = "slave" ]; then
          crl_set_sum legacy-ca.crt || true
        fi
        printf 'open=%s copy=%s why=%s\n' "${open}" "${crl_set_value}" "${crl_set_why//$'\n'/ }" >&2
        exec "${BASH}" "${crl_set_tool}" "${args[@]}"
      ) 2>&1 >/dev/null </dev/null &
      pid=$!
      ( sleep "$((crl_set_period + crl_set_grace))"; kill -TERM -- "-${pid}"; sleep 1; kill -KILL -- "-${pid}" ) >/dev/null 2>&1 </dev/null &
      tpid=$!
      set +m
      rc=0
      wait "${pid}" || rc=$?
      kill -KILL -- "-${tpid}" || true
      wait "${tpid}" || true
      # a run that took the whole bound and the grace did not finish within crl_set_period seconds, whatever it printed when the timer ended it
      [ "$((SECONDS - start))" -lt "$((crl_set_period + crl_set_grace))" ] || rc=fired
      printf '\n%s' "${rc}"
    } 2>/dev/null
  )
  rc=${out##*$'\n'}
  text=${out%$'\n'*}
  crl_set_open="" crl_set_copy="" crl_set_open_why=""
  if [[ "${text%%$'\n'*}" =~ ${answer} ]]; then
    crl_set_open=${BASH_REMATCH[1]} crl_set_copy=${BASH_REMATCH[2]} crl_set_open_why=${BASH_REMATCH[3]//[[:cntrl:]]/}
    text=${text#*$'\n'}
  fi
  text=${text%%$'\n'*}
  text=${text//[[:cntrl:]]/}
  crl_set_line="" crl_set_state=crl-set
  if [ "${rc}" = fired ]; then
    crl_set_line="ERROR: the CRL-to-CA check could not decide: the check did not finish within ${crl_set_period} seconds"
  elif [ "${rc}" = 0 ] && [ -z "${text}" ] && [ -n "${crl_set_open}" ]; then
    return 0
  elif [ "${rc}" = 1 ] && [[ "${text}" == "ERROR: the CRL file does not match the CA file: "* ]]; then
    crl_set_line="${text}${crl_set_hint}"
  elif { [ "${rc}" = 1 ] && [[ "${text}" == "ERROR: openssl verify -crl_check_all does not say OK for "* ]]; } ||
    { [ "${rc}" = 2 ] && [[ "${text}" == "ERROR: the CRL-to-CA check could not decide: "* ]]; }; then
    crl_set_line="${text}"
  elif [ "${rc}" = 3 ] && [[ "${text}" == "ERROR: the CRL-to-CA check could not decide: "* ]]; then
    crl_set_state=files crl_set_line="${text}" # not the pki/ca-chain.crt of this look
  else
    # killed, ended in a way it does not end, or printed what it does not print: no verdict, and never a pass
    crl_set_line="ERROR: the CRL-to-CA check could not decide: setup/crl-set-check.sh ended with status ${rc} and gave no verdict"
  fi
  return 1
}
# crl_set_sum FILE: the value of pki/FILE into crl_set_value: its SHA-256, "none" when nothing is there, "no-file" when what is there is no file (a link
# that points nowhere). 0, or 1 when it cannot be told (crl_set_why), and then the value is empty: a sample that failed equals nothing.
crl_set_sum() {
  local p="${EASY_RSA_LOC}/pki/$1" rc=0
  crl_set_value=none crl_set_why=""
  if [ -f "${p}" ]; then
    crl_set_value=$(sha256sum "${p}" 2>/dev/null) || rc=$?
    if [ "${rc}" != 0 ] || ! [[ "${crl_set_value%% *}" =~ ^[0-9a-f]{64}$ ]] || [ "${crl_set_value#* }" != " ${p}" ]; then
      crl_set_value="" crl_set_why="the SHA-256 of pki/$1 cannot be told (sha256sum status ${rc})"
      return 1
    fi
    crl_set_value=${crl_set_value%% *}
  elif [ -e "${p}" ] || [ -L "${p}" ]; then
    crl_set_value=no-file
  fi
  return 0
}
# crl_set_files: the public files that the set check and the transition checks of a slave read whatever the state of the transition, the three that
# say whether there is a root among them, into crl_set_sums: one line per file, its name and its value. Four must be there and hold something. The
# others may be missing (no root). 0, or 1 when one of them cannot be told (crl_set_why). The copy of the old certificate is not among them: it is a
# file of an open transition only (crl_set_run, crl_set_same).
crl_set_files() {
  local f
  crl_set_sums="" crl_set_ca=""
  for f in ca-chain.crt crl-bundle.pem ca.crt issued/server.crt root-ca.crt root-crl.pem root-ca.id; do
    crl_set_sum "${f}" || return 1
    case ${f} in
      ca-chain.crt | crl-bundle.pem | ca.crt | issued/server.crt)
        case ${crl_set_value} in
          none | no-file) crl_set_why="pki/${f} is not there" ;;
          e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) crl_set_why="pki/${f} is empty" ;; # the SHA-256 of no bytes
        esac
        [ -z "${crl_set_why}" ] || return 1
        ;;
    esac
    [ "${f}" != ca-chain.crt ] || crl_set_ca=${crl_set_value}
    crl_set_sums+="${f} ${crl_set_value}"$'\n'
  done
  return 0
}
# crl_set_same SUMS: takes the value of the files again, and of the copy of the old certificate unless the transition is not open; 0 when they are SUMS
# and crl_set_copy, 1 when not (crl_set_line)
crl_set_same() {
  local before=$'\n'$1 row names=""
  if ! crl_set_files || { [ "${crl_set_open}" != 1 ] && ! crl_set_sum legacy-ca.crt; }; then
    crl_set_line="ERROR: the check of the files in pki/ could not decide: ${crl_set_why}. It is not started."
    return 1
  fi
  while IFS= read -r row; do
    [ -z "${row}" ] || [[ "${before}" == *$'\n'"${row}"$'\n'* ]] || names+="${names:+, }pki/${row%% *}"
  done <<<"${crl_set_sums}"
  if [ "${crl_set_open}" != 1 ] && [ "${crl_set_value}" != "${crl_set_copy}" ]; then
    names+="${names:+, }pki/legacy-ca.crt"
  fi
  [ -n "${names}" ] || return 0
  crl_set_line="ERROR: ${names} changed while this start checked the files in pki/, so the checks did not all see the same files. It is not started. They run again every ${crl_set_retry} seconds, and this start goes on by itself once the files stay as they are."
  return 1
}
crl_set_wait() { # runs the check, and the transition checks on a slave, until both pass; each prints its line at its first failure and then at most once every crl_set_period seconds
  local state line files why
  local -A last=() # per state: when its line was last printed
  while :; do
    state="" line="" files="" why=""
    if [ "${OVPN_ROLE:-master}" = "slave" ]; then
      if crl_set_files; then files=${crl_set_sums}; else why=${crl_set_why}; fi
    fi
    if ! crl_set_run; then
      state=${crl_set_state} line=${crl_set_line}
    fi
    if [ "${OVPN_ROLE:-master}" = "slave" ]; then
      if [ -z "${state}" ] && [ "${crl_set_open}" = 2 ]; then # both halves pass, but their first question has no answer
        state=transition line="ERROR: the check of pki/ca-chain.crt could not decide: ${crl_set_open_why}. It is not started."
      elif [ -n "${why}" ] || { [ -z "${state}" ] && [ "${crl_set_open}" = 0 ] && [ -z "${crl_set_copy}" ]; }; then
        # no sample to go by: the line of the set check first, when it has one
        [ -n "${state}" ] || state=files line="ERROR: the check of the files in pki/ could not decide: ${why:-${crl_set_open_why}}. It is not started."
      elif { [ -z "${state}" ] || [[ "${line}" == *pki/legacy-ca.crt* ]]; } && ! transition_eval "${EASY_RSA_LOC}/pki" slave "${crl_set_ca}"; then
        state=transition line=${transition_line}
      elif [ -z "${state}" ] && ! crl_set_same "${files}"; then
        state=files line=${crl_set_line}
      elif [ -z "${state}" ] && [ -n "${transition_decided//${crl_set_open}/}" ]; then
        state=transition line="ERROR: the check of pki/ca-chain.crt could not decide: two reads of one look did not agree whether the transition is open, so a file in pki/ was written meanwhile. It is not started."
      fi
    fi
    [ -n "${state}" ] || break
    # the record start-wait (guarded, because the Go rows run this block without it)
    if declare -F start_wait_set >/dev/null; then start_wait_set "${state}" "${line}"; fi
    if [ -z "${last[${state}]:-}" ] || [ "$((SECONDS - ${last[${state}]}))" -ge "${crl_set_period}" ]; then
      printf '%s\n' "${line}" >&2
      last[${state}]=${SECONDS}
    fi
    sleep "${crl_set_retry}"
  done
  if declare -F start_wait_clear >/dev/null; then start_wait_clear || true; fi
}
crl_set_wait
set -x
# --- CRL set check: end ---

# Select iptables backend.
# Default: system iptables
# iptables-legacy: for a host kernel without nf_tables support (old netfilter, for example CentOS 7 with kernel 3.10), not for an old Docker
IPTABLES_BIN="${OVPN_IPTABLES_BIN:-iptables}"

command -v "$IPTABLES_BIN" >/dev/null 2>&1 || {
    echo "ERROR: iptables binary not found: $IPTABLES_BIN" >&2
    exit 1
}

"$IPTABLES_BIN" -t nat -D POSTROUTING \
    -s "${OVPN_SRV_NET}/${OVPN_SRV_MASK}" \
    ! -d "${OVPN_SRV_NET}/${OVPN_SRV_MASK}" \
    -j MASQUERADE || true

"$IPTABLES_BIN" -t nat -A POSTROUTING \
    -s "${OVPN_SRV_NET}/${OVPN_SRV_MASK}" \
    ! -d "${OVPN_SRV_NET}/${OVPN_SRV_MASK}" \
    -j MASQUERADE

# Admin panel fence (audit H1). ovpn-admin shares this network namespace (network_mode: service:openvpn) and listens on all
# interfaces, so without this rule every connected VPN client reaches the panel through the tunnel (no TLS, no rate limit, no
# ban). Drop TCP to the admin port that arrives on a tun device. Nothing else is touched: loopback (the host's published port
# and the nginx upstream arrive on lo or on the bridge, never on tun) and the bridge interface keep working. The rule is
# inserted at position 1, only when it is not there yet (restart safe, no duplicates). admin_fence_ok is the startup check:
# the container refuses to run when the rule is missing, see the call before "exec openvpn" below.
ADMIN_FENCE_ARGS=(-i "tun+" -p tcp --dport "${ADMIN_PORT}" -j DROP)
admin_fence_add() {
  "$1" -C INPUT "${ADMIN_FENCE_ARGS[@]}" >/dev/null 2>&1 || "$1" -I INPUT 1 "${ADMIN_FENCE_ARGS[@]}"
}
admin_fence_ok() {
  "$1" -C INPUT "${ADMIN_FENCE_ARGS[@]}" >/dev/null 2>&1
}
admin_fence_add "$IPTABLES_BIN"

# The same rule for every extra port (FENCE_EXTRA_PORTS, from OVPN_ADMIN_FENCE_EXTRA_PORTS, see fence_extra_parse above): a parallel
# list, the panel rule above is not touched. Same pattern: inserted at position 1 only when it is not there yet (restart safe), a failed
# insert stops the container (set -e). admin_fence_extra_check is the startup check, called next to admin_fence_ok below.
admin_fence_extra_add() {
  local port
  for port in ${FENCE_EXTRA_PORTS[@]+"${FENCE_EXTRA_PORTS[@]}"}; do
    "$1" -C INPUT -i "tun+" -p tcp --dport "${port}" -j DROP >/dev/null 2>&1 || "$1" -I INPUT 1 -i "tun+" -p tcp --dport "${port}" -j DROP
  done
}
admin_fence_extra_fail() {
  echo "ERROR: admin panel fence missing: $1 INPUT has no rule \"-i tun+ -p tcp --dport $2 -j DROP\" for the extra port $2 of OVPN_ADMIN_FENCE_EXTRA_PORTS; VPN clients could reach it. Stopping the container." >&2
  exit 1
}
admin_fence_extra_check() {
  local port
  for port in ${FENCE_EXTRA_PORTS[@]+"${FENCE_EXTRA_PORTS[@]}"}; do
    "$1" -C INPUT -i "tun+" -p tcp --dport "${port}" -j DROP >/dev/null 2>&1 || admin_fence_extra_fail "$1" "${port}"
  done
}
admin_fence_extra_add "$IPTABLES_BIN"

# IPv6 counterpart of the selector above (default ip6tables; ip6tables-legacy together with iptables-legacy)
IP6TABLES_BIN="${OVPN_IP6TABLES_BIN:-ip6tables}"

# IPv6 capable listener (tcp6/udp6) without an IPv6 pool: the panel also listens on IPv6, so the rule is required there too
if [ -z "${OVPN_SRV_NET6}" ] && [[ "${OVPN_SRV_PROTO}" == *6* ]]; then
  command -v "$IP6TABLES_BIN" >/dev/null 2>&1 || {
    echo "ERROR: ip6tables binary not found: $IP6TABLES_BIN" >&2
    exit 1
  }
  admin_fence_add "$IP6TABLES_BIN"
  admin_fence_extra_add "$IP6TABLES_BIN"
fi
if [ -n "${OVPN_SRV_NET6}" ]; then
  command -v "$IP6TABLES_BIN" >/dev/null 2>&1 || {
    echo "ERROR: ip6tables binary not found: $IP6TABLES_BIN" >&2
    exit 1
  }
  "$IP6TABLES_BIN" -t nat -D POSTROUTING -s "${OVPN_SRV_NET6}" ! -d "${OVPN_SRV_NET6}" -j MASQUERADE || true
  "$IP6TABLES_BIN" -t nat -A POSTROUTING -s "${OVPN_SRV_NET6}" ! -d "${OVPN_SRV_NET6}" -j MASQUERADE
  admin_fence_add "$IP6TABLES_BIN"
  admin_fence_extra_add "$IP6TABLES_BIN"

  if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" != "1" ]; then
    if ! sysctl -w net.ipv6.conf.all.forwarding=1; then
      echo "WARNING: cannot enable IPv6 forwarding (/proc/sys is read-only?)." \
        "Set net.ipv6.conf.all.forwarding=1 for this container (e.g. docker compose 'sysctls'), otherwise IPv6 traffic of VPN clients is not routed." >&2
    fi
  fi
fi

mkdir -p /dev/net
if [ ! -c /dev/net/tun ]; then
    mknod /dev/net/tun c 10 200
fi

cp -f /etc/openvpn/setup/openvpn.conf /etc/openvpn/openvpn.conf

# connection audit log: the hooks append one line per connect, disconnect and password-auth result
# (format and path: audit.sh, env OVPN_AUDIT_LOG; ovpn-admin reads the same file)
mkdir -p /etc/openvpn/scripts/
for script in audit.sh client-connect.sh client-disconnect.sh; do
  cp -f "/etc/openvpn/setup/${script}" "/etc/openvpn/scripts/${script}"
  chmod 0755 "/etc/openvpn/scripts/${script}"
done
echo "script-security 2" | tee -a /etc/openvpn/openvpn.conf
echo "client-connect /etc/openvpn/scripts/client-connect.sh" | tee -a /etc/openvpn/openvpn.conf
echo "client-disconnect /etc/openvpn/scripts/client-disconnect.sh" | tee -a /etc/openvpn/openvpn.conf
# The hooks run as the unprivileged "user nobody" of openvpn.conf, so only the event file, its archives (see audit-rotate.sh), its transient
# .audit-probe (the write test of the append probe, see audit-probe.sh) and the reports of the login hook (rehash-failed/, see layout.sh)
# live in a tree nobody owns (/etc/openvpn/audit, 0700, audit.tsv 0600 from the umask 077 in audit.sh).
# Everything that drives bans, locks or the admin audit is
# in the root-only tree /var/lib/ovpn-admin (0700): a compromised VPN process cannot rewrite it. layout.sh creates both trees, refuses
# symbolic links, copies the ban state of an older deployment once, and does nothing on a second run (see the header of layout.sh).
# Both trees are bind mounts of ./audit_<role> and ./state_<role> in the compose files.
# shellcheck source=layout.sh
. "$(dirname "${BASH_SOURCE[0]}")/layout.sh"
ovpn_layout_prepare
# the standing write probe (functions only; the loop is started below, beside the log rotation loop)
# shellcheck source=rehash-probe.sh
. "$(dirname "${BASH_SOURCE[0]}")/rehash-probe.sh"
# rotation and retention of the event file, as the hook user: one round here, in the foreground (at most 30 seconds, and the start goes on
# whatever it answers), before the append probe tests the file that results from it; then a loop of its own. Not gated on password
# authentication, the role or the ban engine. OVPN_AUDIT_MAX_BYTES=0: one line and nothing else.
# shellcheck source=audit-rotate.sh
. "$(dirname "${BASH_SOURCE[0]}")/audit-rotate.sh"
audit_rotate_start
# the standing append probe: can the connection hooks append to their event file? Its first run is made here, in the foreground (the start
# waits for it, at most 30 seconds, and goes on whatever it answers), then a loop of its own runs it every minute. Not gated on password
# authentication, the role or the ban engine.
# shellcheck source=audit-probe.sh
. "$(dirname "${BASH_SOURCE[0]}")/audit-probe.sh"
audit_probe_start

if [ "${OVPN_PASSWD_AUTH:-false}" = "true" ]; then
  cp -f /etc/openvpn/setup/auth.sh /etc/openvpn/scripts/auth.sh
  chmod 0755 /etc/openvpn/scripts/auth.sh
  echo "auth-user-pass-verify /etc/openvpn/scripts/auth.sh via-file" | tee -a /etc/openvpn/openvpn.conf
  echo "verify-client-cert require" | tee -a /etc/openvpn/openvpn.conf
  # db-init also creates the "migrations" table that openvpn-user >= 1.0.5 needs for db-migrate on a database created by <= 1.0.4
  openvpn-user db-init --db.path="${EASY_RSA_LOC}/pki/users.db" && openvpn-user db-migrate --db.path="${EASY_RSA_LOC}/pki/users.db"
  # the migration adds the column "secret" without a default: users created by openvpn-user <= 1.0.4 get NULL there,
  # and "openvpn-user auth" of 1.0.9 fails for them, so NULL is replaced by an empty string (what 1.0.9 writes for new users)
  sqlite3 "${EASY_RSA_LOC}/pki/users.db" "UPDATE users SET secret = '' WHERE secret IS NULL;"
fi

[ -d "${EASY_RSA_LOC}/pki" ] && chmod 755 "${EASY_RSA_LOC}/pki"
[ -f "${EASY_RSA_LOC}/pki/crl.pem" ] && chmod 644 "${EASY_RSA_LOC}/pki/crl.pem"

mkdir -p /etc/openvpn/ccd

# --- OpenVPN log, ban engine -------------------------------------------------------------------------------
# OpenVPN writes its log to a file (--log-append below) that fail2ban watches; tail -F mirrors the file to stdout
# so "docker compose logs" still shows it. The file is created before OpenVPN so that the jail can open it.
OPENVPN_LOG="${STATE_DIR}/openvpn.log"
FAIL2BAN_LOG="/var/log/fail2ban.log"

# rotate_log FILE: when FILE is larger than OVPN_LOG_MAX_BYTES, FILE.(N-1) becomes FILE.N (N = OVPN_LOG_KEEP, the oldest is
# dropped), FILE is copied to FILE.1 and FILE itself is emptied in place (same inode). OpenVPN (--log-append) and fail2ban
# write in append mode, so they keep writing at the new end; "tail -F" and the fail2ban polling backend notice the file shrank
# and read from the start. Lines written between the copy and the emptying are lost (milliseconds); that is the price of not
# having to signal the writers. Runs at start and every OVPN_LOG_ROTATE_INTERVAL seconds (rotate_loop below).
rotate_log() {
  local f="$1" size i
  [ -f "$f" ] || return 0
  size="$(stat -c %s "$f")" || { echo "log rotation: cannot read the size of $f" >&2; return 1; }
  [ "${size}" -gt "${LOG_MAX_BYTES}" ] || return 0
  echo "log rotation: $f is ${size} bytes (limit ${LOG_MAX_BYTES}), rotated to $f.1 (keeping ${LOG_KEEP})"
  rm -f "$f.${LOG_KEEP}" || return 1
  for ((i = LOG_KEEP - 1; i >= 1; i--)); do
    if [ -e "$f.$i" ]; then mv -f "$f.$i" "$f.$((i + 1))" || return 1; fi
  done
  cp -p "$f" "$f.1" || return 1
  : > "$f" || return 1
}
rotate_log "${OPENVPN_LOG}" || true
rotate_log "${FAIL2BAN_LOG}" || true
# root-owned: OpenVPN opens its log (--log-append) as root before it drops to "nobody", fail2ban and tail run as root
[ ! -L "${OPENVPN_LOG}" ] || { echo "ERROR: ${OPENVPN_LOG} is a symbolic link; refusing to continue" >&2; exit 1; }
touch "${OPENVPN_LOG}"
chown -h root:root "${OPENVPN_LOG}"
chmod 600 "${OPENVPN_LOG}"
tail -n 0 -F "${OPENVPN_LOG}" &

# ban list and enforcement, see ovpn-ban.sh (installed fresh at every start). The ban history (bans-history.tsv, same directory) keeps
# the offences and the permanent bans across restarts; "init" below leaves it alone and "setup" restores the permanent bans.
BAN_STATE_FILE="${STATE_DIR}/bans.tsv"
export OVPN_BAN_STATE="${BAN_STATE_FILE}" OVPN_BAN_LOG="${OPENVPN_LOG}" OVPN_BAN_ESCALATION="${BAN_ESCALATION}" OVPN_BAN_BANTIME="${BAN_BANTIME}" OVPN_BAN_REPEAT_COUNT="${BAN_REPEAT_COUNT}" OVPN_IPTABLES_BIN="${IPTABLES_BIN}" OVPN_IP6TABLES_BIN="${IP6TABLES_BIN}"
export OVPN_BAN_DECAY_DAYS="${BAN_DECAY_DAYS}" OVPN_BAN_IPV6_PREFIX="${BAN_IPV6_PREFIX}" OVPN_BAN_MAX_ENTRIES="${BAN_MAX_ENTRIES}" OVPN_TELEGRAM_INCLUDE_ADDRESS="${TG_INCLUDE_ADDRESS}"
# the manual ban guard refuses these unless the request carries force: the ignore list and the VPN client networks
export OVPN_BAN_IGNOREIP="${BAN_IGNOREIP}" OVPN_BAN_OWN_NETS="${OVPN_SRV_NET}/${OVPN_SRV_MASK} ${OVPN_SRV_NET6}"
# the enforced scope, derived above from the same variables as the openvpn command line (never taken from OVPN_BAN_PORT)
export OVPN_BAN_NOTIFY_LOG="${FAIL2BAN_LOG}"
export OVPN_BAN_PORT="${BAN_PORT}" OVPN_BAN_PROTOS="${BAN_PROTOS}" OVPN_BAN_IPV6="${BAN_IPV6}" OVPN_BAN_IPV6_REQUIRED="${BAN_IPV6_REQUIRED}" OVPN_LISTEN_PORT="${ADMIN_PORT}"
BAN_TOOL="/usr/local/sbin/ovpn-ban.sh"
install -D -m 0755 /etc/openvpn/setup/ovpn-ban.sh "${BAN_TOOL}"
# the address plan helper and the access list rule script, installed the same way (fresh at every start). ovpn-acl.sh finds
# ovpn-pool.sh next to itself. The queue directory is the one layout.sh created above: ovpn-acl.sh publishes acl-capability and
# address-plan there (it is the only writer of address-plan; this script writes no plan file).
POOL_TOOL="/usr/local/sbin/ovpn-pool.sh"
ACL_TOOL="/usr/local/sbin/ovpn-acl.sh"
install -D -m 0755 /etc/openvpn/setup/ovpn-pool.sh "${POOL_TOOL}"
install -D -m 0755 /etc/openvpn/setup/ovpn-acl.sh "${ACL_TOOL}"
export OVPN_ACL_QUEUE_DIR="${STATE_CONTROL_DIR}"
# manual ban/unban queue shared with the ovpn-admin container: a directory next to bans.tsv, owned by root, mode 0700 (the admin
# container runs as root too); the watcher (started below, only with the ban engine) executes the requests through ovpn-ban.sh
BAN_CONTROL_TOOL="/usr/local/sbin/ovpn-ban-control"
BAN_CONTROL_DIR="${STATE_CONTROL_DIR}"
install -D -m 0755 /etc/openvpn/setup/ovpn-ban-control.py "${BAN_CONTROL_TOOL}"
export OVPN_BAN_TOOL="${BAN_TOOL}" OVPN_BAN_CONTROL_DIR="${BAN_CONTROL_DIR}" OVPN_BAN_EVENTS_LOG="${STATE_AUDIT_DIR}/ban-events.log"
# the jail bantime is the first escalation step: fail2ban only schedules its own unban with it, the length of a ban is decided by
# ovpn-ban.sh and enforced by its "expire" (also run every 30 s by the watcher); a bad OVPN_BAN_ESCALATION stops the container here
BAN_JAIL_BANTIME="$("${BAN_TOOL}" jail-bantime)"
# the list in force and its source, for the start line: asked of ovpn-ban.sh, which resolved and validated it (this script keeps no copy of the rule)
BAN_ESCALATION_OUT="$("${BAN_TOOL}" escalation)"
BAN_ESCALATION_USED="${BAN_ESCALATION_OUT%%$'\n'*}"
BAN_ESCALATION_SOURCE="${BAN_ESCALATION_OUT#*$'\n'}"
# Clear the ban list once, before fail2ban starts: a fresh network namespace has no bans, so no stale rows. init also migrates the ban
# history of an earlier release and fails (the file named on stderr) when the history of the PERMANENT bans is not known: unreadable,
# not in a recognised format, or an earlier-release file that could not be converted. A fresh installation (no history anywhere) is
# fine, and so is a history file that is readable and empty. With the ban engine required the container stops here: it never serves
# with a set of permanent bans that is empty only because it could not be read.
if ! "${BAN_TOOL}" init; then
  if [ "${BAN_ENABLED}" != "true" ]; then
    echo "WARNING: the ban engine state could not be initialised (see above); OVPN_BAN_ENABLED=false, so no ban is enforced anyway" >&2
  elif [ "${BAN_REQUIRED}" = "true" ]; then
    echo "################################################################################" >&2
    echo "ERROR: the ban engine cannot start: the history of the permanent bans is unreadable, not in a recognised format or untrusted (the file is named above). OVPN_BAN_REQUIRED=true, stopping the container instead of serving without the bans of the operator. Fix or move the file named above, then start again." >&2
    echo "################################################################################" >&2
    exit 1
  else
    echo "################################################################################" >&2
    echo "ERROR: the ban engine cannot start (see above): permanent bans are NOT enforced. OVPN_BAN_REQUIRED=false, continuing without the ban engine." >&2
    echo "################################################################################" >&2
    BAN_ENABLED=false
  fi
fi

# start_ban_control: the queue watcher of the manual ban control (see ovpn-ban-control.py), in the background for the life of the
# container. Started with the Telegram settings in its environment (the notification of a manual ban comes from ovpn-ban.sh, like
# the one of fail2ban), set the same way as for the fail2ban server: one-command environment, no trace while the token is expanded.
# A watcher that does not come up is an error line, not a reason to stop the VPN.
#
# The watcher is the queue of two jobs, the manual bans and the access list (SPEC.md 3.7), so it runs whether or not the ban engine does.
# BAN_ENGINE_UP says which: it is set to true below, only after the jail started and the readiness check passed. Without the engine the
# watcher gets OVPN_BAN_CONTROL_BANS=false (ban and unban are refused, no expiry sweep: nothing of the ban engine is touched) and no Telegram
# settings at all (it can never send a ban message). The access list actions work either way and do not depend on fail2ban.
BAN_ENGINE_UP="false"
start_ban_control() {
  local wtg_on wtg_token wtg_bans
  # never a second copy: a watcher that is alive is the watcher
  if ban_control_alive "${BAN_CONTROL_PID:-}"; then
    echo "ban control: the watcher is already running (pid ${BAN_CONTROL_PID}), not started again" >&2
    return 0
  fi
  mkdir -p "${BAN_CONTROL_DIR}" && chown -h root:root "${BAN_CONTROL_DIR}" && chmod 0700 "${BAN_CONTROL_DIR}" || {
    echo "ERROR: cannot create the ban control directory ${BAN_CONTROL_DIR}: manual ban control is NOT available" >&2
    return 1
  }
  { set +x; } 2>/dev/null
  if [ "${BAN_ENGINE_UP}" = "true" ]; then
    wtg_bans="true" wtg_on="${TG_ENABLED}" wtg_token="${TG_TOKEN}"
  else
    wtg_bans="false" wtg_on="false" wtg_token=""
  fi
  OVPN_BAN_CONTROL_BANS="${wtg_bans}" OVPN_TELEGRAM_ENABLED="${wtg_on}" OVPN_TELEGRAM_BOT_TOKEN="${wtg_token}" OVPN_TELEGRAM_CHAT_ID="${TG_CHAT_ID}" \
    OVPN_TELEGRAM_THREAD_ID="${TG_THREAD_ID}" OVPN_TELEGRAM_API_BASE="${TG_API_BASE}" OVPN_TELEGRAM_ALLOW_HTTP="${TG_ALLOW_HTTP}" \
    OVPN_ACL_TOOL="${ACL_TOOL}" \
    "${BAN_CONTROL_TOOL}" "${BAN_CONTROL_DIR}" &
  BAN_CONTROL_PID=$!
  set -x
  sleep 1
  if ! kill -0 "${BAN_CONTROL_PID}" 2>/dev/null; then
    echo "ERROR: the ban control watcher did not start: manual ban control is NOT available" >&2
    return 1
  fi
  if [ "${BAN_ENGINE_UP}" = "true" ]; then
    echo "ban control: watching ${BAN_CONTROL_DIR}"
  else
    echo "ban control: watching ${BAN_CONTROL_DIR} (access list only: the ban engine is not running)"
  fi
}

# ban_control_alive PID: the watcher process exists and is not a zombie (the container's init does not reap a child that died)
ban_control_alive() {
  local st
  [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null || return 1
  st="$(sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | cut -c1)"
  [ -n "${st}" ] && [ "${st}" != "Z" ]
}

# supervisor_acl_sync: one "ovpn-acl.sh sync" (what the watcher does every OVPN_ACL_SYNC_SECONDS). Run by the supervisor when it found the watcher
# down: the rules and the lease were not refreshed while it was gone, and the manifest may have changed. The rule script has its own lock, so it
# is safe next to a watcher that is already back. Bounded (timeout, where the image has it) so that a stuck run cannot stop the supervisor.
supervisor_acl_sync() {
  local out rc=0
  if command -v timeout >/dev/null 2>&1; then
    out="$(timeout 30 "${ACL_TOOL}" sync)" || rc=$?
  else
    out="$("${ACL_TOOL}" sync)" || rc=$?
  fi
  case "${rc}" in
    0) echo "access list: the supervisor ran ovpn-acl.sh sync after the watcher was down: ${out}" ;;
    1) echo "access list: the supervisor ran ovpn-acl.sh sync after the watcher was down, rules ok but an access list is broken (see the lines above): ${out}" >&2 ;;
    3) echo "WARNING: the supervisor ran ovpn-acl.sh sync after the watcher was down: exit 3, policy unknown (no valid manifest): the connect hook admits nobody who has an access list until one is published" >&2 ;;
    124) echo "ERROR: the supervisor's ovpn-acl.sh sync did not finish in 30 s and was stopped" >&2 ;;
    *) echo "ERROR: the supervisor's ovpn-acl.sh sync failed (exit ${rc}, 2 = rules not confirmed): see the lines above: ${out}" >&2 ;;
  esac
  return "${rc}"
}

# supervise_ban_control: background loop for the life of the container. When the watcher is not running it says so (an error line each
# time), runs the expiry of the temporary bans itself (ovpn-ban.sh expire: lifts what ran out, reconciles rules and ban list), starts
# the watcher again and then runs one access list sync (the watcher's own periodic sync is what keeps the rules and the lease fresh, and it
# is not running). Runs without a trace (a line per check would drown the log).
supervise_ban_control() {
  set +ex
  while :; do
    sleep "${BAN_SWEEP_SECONDS}"
    ban_control_alive "${BAN_CONTROL_PID:-}" && continue
    if [ "${BAN_ENGINE_UP}" = "true" ]; then
      echo "ERROR: the ban control watcher is not running: running the expiry of temporary bans from the supervisor and starting it again" >&2
      "${BAN_TOOL}" expire >/dev/null || echo "ERROR: the expiry of temporary bans failed" >&2
    else
      # no ban engine: nothing to expire, and nothing of it is touched; the watcher is the queue of the access list
      echo "ERROR: the ban control watcher is not running: starting it again (access list only, the ban engine is not running)" >&2
    fi
    start_ban_control >/dev/null || echo "ERROR: the ban control watcher could not be started again" >&2
    { set +x; } 2>/dev/null
    # the access list is the supervisor's job too, with or without the ban engine; the outcome is a line in the log, never a stop of the loop
    supervisor_acl_sync || true
    { set +x; } 2>/dev/null
  done
}

# start_fail2ban: writes the fail2ban config from the validated values above (always rebuilt, so nothing stale
# survives a restart), starts the server and checks that the jail is running. Returns non-zero on any failure;
# no "set -e" inside, because the caller tests the result.
start_fail2ban() {
  # a container restart keeps the filesystem: remove the previous server's socket, pid file and ban database
  rm -f /run/fail2ban/fail2ban.sock /run/fail2ban/fail2ban.pid /var/lib/fail2ban/fail2ban.sqlite3 || return 1
  mkdir -p /etc/fail2ban/fail2ban.d /etc/fail2ban/filter.d /etc/fail2ban/action.d /etc/fail2ban/jail.d /run/fail2ban || return 1

  # server log to a file (a daemonized server has no usable stderr), mirrored to stdout below; no ban database
  cat > /etc/fail2ban/fail2ban.d/ovpn-admin.local <<EOF || return 1
[Definition]
loglevel = INFO
logtarget = ${FAIL2BAN_LOG}
dbfile = None
EOF

  # only these two OpenVPN log lines count. After the timestamp (which fail2ban strips) OpenVPN 2.7 starts the line with the
  # listener's --proto name and the source, "<proto>:IP:port": tcp-server, tcp4-server, tcp6-server for TCP and udp, udp4,
  # udp6 for UDP (not udp-server; the AUTH_FAILED pattern accepts it anyway). An IPv6 source is written in brackets,
  # "<proto>:[IPv6]:port". Old-style lines have no proto name and may carry [AF_INET] or [AF_INET6] in front of the address.
  # Real lines of OpenVPN 2.7.7, default image:
  #   2026-11-17 19:11:47 tcp6-server:172.20.0.50:54768 VERIFY ERROR: depth=0, error=certificate revoked: CN=x, serial=N
  #   2026-11-17 20:07:41 tcp6-server:172.30.14.50:54826 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)
  #   2026-11-17 20:07:41 tcp6-server:172.30.14.50:54826 SENT CONTROL [user]: 'AUTH_FAILED' (status=1)
  #   2026-11-17 19:48:29 udp6:[fd00:172:20::61]:49031 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)
  # The proto name is optional and "IP:port" must follow it directly (an unknown prefix makes the line a miss).
  # One wrong password writes TWO AUTH_FAILED lines with the same source and port, one right after the other: "[UNDEF]"
  # (sent before the common name is known) and "[<common name>]". They have the same shape, so a pattern for the shape
  # counts every attempt twice and the ban (OVPN_BAN_MAXRETRY=3) lands on the second attempt. Only the "[UNDEF]" line is
  # counted: it is written first, for every failed login, whatever the common name. TLS handshake failures, expired
  # certificates and network errors do not match. <HOST> matches IPv4 and IPv6 sources.
  cat > /etc/fail2ban/filter.d/ovpn-admin.conf <<'EOF' || return 1
[Definition]
failregex = ^\s*(?:(?:tcp[46]?-server|udp[46]?):)?(?:\[AF_INET6?\])?\[?<HOST>\]?:\d+ VERIFY ERROR: .*certificate revoked
            ^\s*(?:(?:tcp[46]?-server|udp[46]?(?:-server)?):)?(?:\[AF_INET6?\])?\[?<HOST>\]?:\d+ SENT CONTROL \[UNDEF\]: 'AUTH_FAILED'
ignoreregex =
EOF

  # actionban/actionunban go through ovpn-ban.sh: DROP rule in the OVPN_BAN (IPv4) or OVPN_BAN6 (IPv6) chain plus the
  # ban list for the UI. Chains and the INPUT jumps (tcp and udp, port ${BAN_PORT} only) are created at jail start (only what
  # is missing: action-start keeps the live rules) and removed at jail stop (teardown). The iptables binary is the backend selector.
  # actionstart is NON-DESTRUCTIVE (action-start): a jail start or an in-place action restart must not unenforce the bans in force.
  # actionstop is DESTRUCTIVE on purpose (teardown): a real stop or a disabled engine leaves no rule behind.
  cat > /etc/fail2ban/action.d/ovpn-admin.conf <<EOF || return 1
[Definition]
# non-destructive: keeps every live DROP rule, adds only what is missing
actionstart = ${BAN_TOOL} action-start
# destructive: real shutdown only
actionstop = ${BAN_TOOL} teardown
actioncheck = ${BAN_TOOL} check
actionban = ${BAN_TOOL} ban <ip> <failures>
actionunban = ${BAN_TOOL} unban <ip>
EOF

  cat > /etc/fail2ban/jail.d/ovpn-admin.local <<EOF || return 1
[ovpn-admin]
enabled = true
filter = ovpn-admin
action = ovpn-admin
backend = polling
logpath = ${OPENVPN_LOG}
maxretry = ${BAN_MAXRETRY}
findtime = ${BAN_FINDTIME}
bantime = ${BAN_JAIL_BANTIME}
ignoreip = ${BAN_IGNOREIP}
usedns = no

# the Alpine package enables sshd jails (jail.d/alpine-ssh.conf) that read /var/log/messages: not used in this container
[sshd]
enabled = false

[sshd-ddos]
enabled = false
EOF

  : >> "${FAIL2BAN_LOG}" || return 1
  tail -n 0 -F "${FAIL2BAN_LOG}" &

  # started in the background and polled: with a broken runtime directory the forking parent never returns on its own
  # the Telegram settings go to this one command only (see the Telegram block above); no trace while the token is expanded
  { set +x; } 2>/dev/null
  OVPN_TELEGRAM_ENABLED="${TG_ENABLED}" OVPN_TELEGRAM_BOT_TOKEN="${TG_TOKEN}" OVPN_TELEGRAM_CHAT_ID="${TG_CHAT_ID}" \
    OVPN_TELEGRAM_THREAD_ID="${TG_THREAD_ID}" OVPN_TELEGRAM_API_BASE="${TG_API_BASE}" OVPN_TELEGRAM_ALLOW_HTTP="${TG_ALLOW_HTTP}" \
    fail2ban-server -b -x >/dev/null 2>&1 &
  set -x
  for _ in $(seq 1 30); do
    fail2ban-client ping >/dev/null 2>&1 && break
    sleep 1
  done
  if ! fail2ban-client ping >/dev/null 2>&1; then
    pkill -9 -f '[f]ail2ban-server' >/dev/null 2>&1 || true
    return 1
  fi
  # the server answers ping even when a jail failed to load
  fail2ban-client status ovpn-admin >/dev/null 2>&1 || return 1
}

# ban_check_wait: the readiness check of the ban engine, repeated for a bounded time. start_fail2ban returns as soon as the jail answers
# "status", which is BEFORE the jail start action (actionstart: action-start, which keeps the live rules; an earlier release ran teardown,
# then setup) has finished, and "ovpn-ban.sh check" reads the chains
# and the INPUT jumps once, without the state lock. The old teardown-then-setup action, read between its two steps, left the jumps gone and a
# healthy site refuses its own start (QA W1 item 5: 3 of 81 healthy starts). So a failed check is repeated every half second until
# BAN_CHECK_WAIT seconds have passed since the first read, and only the answer of the LAST attempt counts: a site whose chains never come back
# is refused exactly as before, with the exit status of the check (3 = required IPv6 enforcement missing), after at most BAN_CHECK_WAIT
# seconds plus the last attempt. The wait is visible in the log: the first failure, then one line every two seconds, and a line for a pass that
# needed more than one attempt.
BAN_CHECK_WAIT=10
ban_check_wait() {
  local start="${SECONDS}" out rc n=0
  while :; do
    n=$((n + 1))
    rc=0
    out="$("${BAN_TOOL}" check 2>&1)" || rc=$?
    if [ "${rc}" -eq 0 ]; then
      if [ "${n}" -gt 1 ]; then
        echo "ovpn-ban: readiness passed on attempt ${n} after $((SECONDS - start))s: the jail start action was still running when the chains were first read" >&2
      fi
      BAN_CHECK_OUT="${out}"
      printf '%s\n' "${out}"
      return 0
    fi
    if [ $((SECONDS - start)) -ge "${BAN_CHECK_WAIT}" ]; then
      printf '%s\n' "${out}" >&2
      echo "ovpn-ban: readiness still failing after ${n} attempts over $((SECONDS - start))s (exit ${rc}); refusing" >&2
      return "${rc}"
    fi
    # the first failure and then every fourth attempt (about every two seconds) are logged: visible, not a wall of text
    if [ "${n}" -eq 1 ] || [ $((n % 4)) -eq 0 ]; then
      echo "ovpn-ban: readiness attempt ${n} failed (exit ${rc}); the jail start action may still be running, trying again (limit ${BAN_CHECK_WAIT}s). Answer: $(printf '%s' "${out}" | head -n 1)" >&2
    fi
    sleep 0.5
  done
}

if [ "${BAN_ENABLED}" = "true" ]; then
  # fail closed on IPv6 (before fail2ban): with IPv6 on and OVPN_BAN_IPV6_REQUIRED not false, an IPv6 ban chain that cannot be
  # created stops the container (ovpn-ban.sh exit 3), whatever OVPN_BAN_REQUIRED says. Other setup failures (IPv4) go through
  # start_fail2ban and OVPN_BAN_REQUIRED below. setup is idempotent; the jail start repeats it.
  if "${BAN_TOOL}" setup; then
    :
  else
    ban_rc=$?
    if [ "${ban_rc}" -eq 3 ]; then
      echo "ERROR: IPv6 is enabled (OVPN_PROTO=${OVPN_SRV_PROTO} OVPN_SERVER_NET6=${OVPN_SRV_NET6:-<empty>}) but IPv6 bans cannot be enforced; stopping the container. Fix ip6tables or set OVPN_BAN_IPV6_REQUIRED=false to accept running without IPv6 bans." >&2
      "${BAN_TOOL}" teardown || true
      exit 1
    fi
  fi
  if start_fail2ban && ban_check_wait; then
    echo "fail2ban: jail ovpn-admin running (maxretry=${BAN_MAXRETRY} findtime=${BAN_FINDTIME}s jail-bantime=${BAN_JAIL_BANTIME}s escalation=\"${BAN_ESCALATION_USED}\" (${BAN_ESCALATION_SOURCE}) decay-days=${BAN_DECAY_DAYS} ipv6-prefix=/${BAN_IPV6_PREFIX} max-entries=${BAN_MAX_ENTRIES})"
    # after the jail start (its start action rebuilt the chains and restored the permanent bans), before OpenVPN. The watcher is what lifts
    # a 1 h or 24 h ban when it runs out (nothing in the kernel does). It is started below, after this whole block, so that it also runs
    # when the ban engine does not (see start_ban_control).
    BAN_ENGINE_UP="true"
    # IPv6 is on, no IPv6 ban chain exists, and the container runs anyway: only OVPN_BAN_IPV6_REQUIRED=false allows that (with
    # the default true ovpn-ban.sh exits 3 above). Say so, as its own line: this is the operator's setting, not a missing ip6tables
    # on an IPv6-off host (that case is the NOTICE before the admin panel fence line). The text is the "check" answer of ovpn-ban.sh.
    case "${BAN_CHECK_OUT}" in
      *"IPv6 is NOT enforced (OVPN_BAN_IPV6_REQUIRED=false)"*)
        echo "NOTICE: running WITHOUT IPv6 bans by your own setting OVPN_BAN_IPV6_REQUIRED=false: IPv6 is enabled (OVPN_PROTO=${OVPN_SRV_PROTO} OVPN_SERVER_NET6=${OVPN_SRV_NET6:-<empty>}) but no IPv6 ban chain could be created with ${IP6TABLES_BIN}, so IPv6 sources are not banned. IPv4 bans are enforced." >&2
        ;;
    esac
  else
    ban_rc=$?
    if [ "${ban_rc}" -eq 3 ]; then
      echo "ERROR: required IPv6 ban enforcement is missing after the jail start; stopping the container" >&2
      exit 1
    fi
    echo "################################################################################" >&2
    echo "ERROR: fail2ban did not start: failed OpenVPN logins and revoked certificates are NOT banned." >&2
    echo "################################################################################" >&2
    tail -n 20 "${FAIL2BAN_LOG}" >&2 2>/dev/null || true
    if [ "${BAN_REQUIRED}" = "true" ]; then
      echo "ERROR: OVPN_BAN_REQUIRED=true, stopping the container" >&2
      exit 1
    fi
    echo "WARNING: OVPN_BAN_REQUIRED=false, continuing without the ban engine" >&2
    # no half-started ban engine: stop a server that came up without a working jail, drop chain and jump
    fail2ban-client stop >/dev/null 2>&1 || true
    "${BAN_TOOL}" teardown || true
  fi
else
  echo "fail2ban: disabled (OVPN_BAN_ENABLED=false)"
  # a restarted container may still carry the chain of a previous run
  "${BAN_TOOL}" teardown || true
fi

# The watcher and its supervisor, in every case (the ban engine up, off, or off after a failed jail with OVPN_BAN_REQUIRED=false). Here
# the ban gates above have all passed: with bans required and a jail or IPv6 failure the container has already stopped. A start that
# fails is a loud error, a watcher that dies is restarted, and with the ban engine up the expiry runs from the supervisor while it is
# down. Whether the expiry gates readiness is the owner's decision (open): the container keeps running, as before.
if ! start_ban_control; then
  if [ "${BAN_ENGINE_UP}" = "true" ]; then
    echo "################################################################################" >&2
    echo "ERROR: the ban control watcher is not running: temporary bans are lifted by the supervisor every ${BAN_SWEEP_SECONDS}s, manual ban control is NOT available." >&2
    echo "################################################################################" >&2
  else
    echo "################################################################################" >&2
    echo "ERROR: the watcher is not running: every access list save will be refused (503) until the supervisor starts it again (every ${BAN_SWEEP_SECONDS}s)." >&2
    echo "################################################################################" >&2
  fi
fi
supervise_ban_control &

# ongoing log bound: check the size of both logs every OVPN_LOG_ROTATE_INTERVAL seconds for the life of the container
# (a background loop like the tail processes above; no cron). Tracing is off in the loop so that it does not write a line per check.
(
  set +ex
  while :; do
    sleep "${LOG_ROTATE_INTERVAL}"
    rotate_log "${OPENVPN_LOG}" || echo "log rotation of ${OPENVPN_LOG} failed" >&2
    rotate_log "${FAIL2BAN_LOG}" || echo "log rotation of ${FAIL2BAN_LOG} failed" >&2
  done
) &

# the write probe of the login hook (setup/rehash-probe.sh): once now and then every minute, as root, in a loop of its own; only with
# password authentication on. It runs "openvpn-user rehash-probe" as the user OpenVPN drops to and writes ${STATE_DIR}/rehash-probe.json
# itself, so that the result does not depend on the hook user being able to write anything.
rehash_probe_start

# --- Address plan, access list rules, start order (RANGE-SPLIT.md 2.5 and 5, SPEC.md 3.7) --------------------------------------
# Steps before this point: the plan was computed in the validation block, nothing else was changed before it. From here: print the
# plan line, write "launch" (the exact arguments OpenVPN is started with, one per line), run "ovpn-acl.sh sync --boot" before
# OpenVPN starts, then run "ovpn-pool.sh check" once so that it can use the inventory the boot run has read. ovpn-acl.sh writes the
# files acl-capability and address-plan itself; nothing here writes them.
address_plan_line

# one array for both uses, so that "launch" and the exec line below can never differ
OPENVPN_ARGS=(--config /etc/openvpn/openvpn.conf --client-config-dir /etc/openvpn/ccd --port "${OVPN_SRV_PORT}" --proto "${OVPN_SRV_PROTO}" --management 127.0.0.1 8989 --dev tun0 --server "${OVPN_SRV_NET}" "${OVPN_SRV_MASK}" nopool "${OVPN_POOL_ARGS[@]}" --log-append "${OPENVPN_LOG}")
ACL_STATE_DIR="${OVPN_ACL_DIR:-/run/ovpn-acl}"
# a failure here is loud but does not stop the container (SPEC.md 3.7): without "launch" the rule script reports the server as
# unsupported, so users without a list connect and restricted users are refused
if mkdir -p "${ACL_STATE_DIR}" && chmod 0755 "${ACL_STATE_DIR}" \
  && printf '%s\n' "${OPENVPN_ARGS[@]}" >"${ACL_STATE_DIR}/launch.new" && chmod 0644 "${ACL_STATE_DIR}/launch.new" \
  && mv -f "${ACL_STATE_DIR}/launch.new" "${ACL_STATE_DIR}/launch"; then
  echo "access list: launch written to ${ACL_STATE_DIR}/launch"
else
  echo "################################################################################" >&2
  echo "ERROR: cannot write ${ACL_STATE_DIR}/launch: the rule script cannot confirm the server configuration, access lists are refused" >&2
  echo "################################################################################" >&2
fi

# sync --boot: exit 4 is the only status that stops the container (the old state cannot be removed or the lock is not free). 3 on a
# fresh start (no manifest yet) is normal; 1 (a broken user) and 2 (rules not confirmed) are results that the hook enforces.
# Any other status is a loud error and the container still starts.
if "${ACL_TOOL}" sync --boot; then
  acl_rc=0
else
  acl_rc=$?
fi
case "${acl_rc}" in
  0) echo "access list: ovpn-acl.sh sync --boot finished, rules ok" ;;
  3)
    echo "WARNING: ovpn-acl.sh sync --boot exited 3: policy unknown (no valid manifest yet). Normal on a first start: the connect hook admits nobody until the manifest is published and a sync has read it." >&2
    ;;
  4)
    echo "ERROR: ovpn-acl.sh sync --boot exited 4: the old access list state could not be removed or the lock was not free; stopping the container" >&2
    exit 1
    ;;
  *)
    echo "################################################################################" >&2
    echo "ERROR: ovpn-acl.sh sync --boot exited ${acl_rc} (1 broken user, 2 rules not confirmed, other: the script failed): see the lines above. The container starts; the connect hook refuses the users the rules do not cover." >&2
    echo "################################################################################" >&2
    ;;
esac

# the address check: lists fixed addresses that lie inside the automatic range. Its result never stops the container.
if "${POOL_TOOL}" check; then
  :
else
  pool_check_rc=$?
  echo "WARNING: ovpn-pool.sh check exited ${pool_check_rc}: fixed addresses inside the automatic range, or entries that could not be checked (named above). Nothing was changed; the container starts." >&2
fi

# Startup check (audit H1): the admin panel fence must be in place right before OpenVPN starts, after everything above (the ban
# engine included) has run. A missing rule stops the container: a future edit cannot silently reopen the panel to the tunnel.
admin_fence_fail() {
  echo "ERROR: admin panel fence missing: $1 INPUT has no rule \"-i tun+ -p tcp --dport ${ADMIN_PORT} -j DROP\"; VPN clients could reach the admin panel. Stopping the container." >&2
  exit 1
}
admin_fence_ok "$IPTABLES_BIN" || admin_fence_fail "$IPTABLES_BIN"
admin_fence_extra_check "$IPTABLES_BIN"
if [ "${BAN_IPV6}" = "true" ]; then
  admin_fence_ok "$IP6TABLES_BIN" || admin_fence_fail "$IP6TABLES_BIN"
  admin_fence_extra_check "$IP6TABLES_BIN"
else
  # IPv6 off: no IPv6 packet enters the tunnel; still fence it when ip6tables works, never fail on it. When it does not work
  # the container still starts (same verdict as before), but the operator is told so: one line, which says why.
  if ! admin_fence_add "$IP6TABLES_BIN" >/dev/null 2>&1; then
    if command -v "$IP6TABLES_BIN" >/dev/null 2>&1; then
      ip6_skip_why="the call failed"
    else
      ip6_skip_why="binary not found"
    fi
    echo "NOTICE: IPv6 firewall rules are NOT enforced: $IP6TABLES_BIN cannot be used (${ip6_skip_why}), so the IPv6 admin panel fence was skipped. IPv6 is off for this container (OVPN_PROTO=${OVPN_SRV_PROTO}, OVPN_SERVER_NET6=<empty>), so no IPv6 traffic enters the tunnel; the container starts without IPv6 rules." >&2
  fi
  # the extra ports follow the panel rule: fenced when ip6tables works, never a reason to stop (the NOTICE above says it was skipped)
  admin_fence_extra_add "$IP6TABLES_BIN" >/dev/null 2>&1 || true
fi
echo "admin panel fence: verified, tcp/${ADMIN_PORT} from tun+ is dropped"
if [ "${#FENCE_EXTRA_PORTS[@]}" -gt 0 ]; then
  fence_extra_listing="$(printf 'tcp/%s ' "${FENCE_EXTRA_PORTS[@]}")"
  echo "admin panel fence: extra ports verified (OVPN_ADMIN_FENCE_EXTRA_PORTS), ${fence_extra_listing% } from tun+ is dropped"
fi

# Start gate (SPEC.md 1.3), on the final /etc/openvpn/openvpn.conf (the file copied above and the lines appended to it): it refuses what it
# cannot read, and unless the file has exactly one tls-crypt-v2 option, no tls-auth, no tls-crypt, no config include and exactly one auth
# option that names SHA256, SHA384 or SHA512, the container stops with one ERROR line. The key that option names must pass tcv2_key_ok (the whole
# key, its digest file beside it, and not a link: setup/tls-crypt-v2.sh). Only a start that passed writes the record that the
# self-test reads (handshake_wrap): the sha256 is of the key file the daemon is about to load, so the record says the key is intact and
# will load. The trace is off: the gate is a loop over the
# lines of the file.
{ set +x; } 2>/dev/null
tcv2_gate /etc/openvpn/openvpn.conf || exit 1
tcv2_write_record "${TCV2_GATE_KEY}" "${TCV2_GATE_AUTH}" || exit 1
# the record start-wait is gone before exec openvpn (SPEC.md 7.2): every wait above removed it when it passed; this is the last word on it
if ! start_wait_clear; then
  echo "ERROR: the record ${start_wait_file} cannot be removed: it would say that this start waits. Stopping the container." >&2
  exit 1
fi
set -x
echo "start gate: tls-crypt-v2 only, auth ${TCV2_GATE_AUTH}; record handshake-wrap written"

exec openvpn "${OPENVPN_ARGS[@]}"
