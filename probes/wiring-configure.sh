#!/bin/sh
# Runs inside the container (see wiring-run.sh). One scenario per container: the real setup/configure.sh of the worktree is run with
# the real ovpn-pool.sh, ovpn-acl.sh, easyrsa, iptables and python3 of the product image. Only "openvpn" is replaced, by a stub that
# prints the arguments it was started with (one per line, then as one command line) and exits; "openvpn --genkey" still reaches the
# real program, because configure.sh needs it for ta.key.
#
# Scenarios:
#   v4          default network 172.16.100.0/255.255.255.0, IPv4 only (the D5 /24 figures)
#   v6          the same with OVPN_SERVER_NET6=fd00:16:100::/64
#   range       OVPN_POOL_RANGE=172.16.100.100-172.16.100.150 (fixed range in two pieces), IPv4 only
#   badrange    OVPN_POOL_RANGE=bad: must stop with the helper's message before anything is changed
#   badmask     OVPN_SERVER_MASK=255.255.255.252: the helper refuses the network, same stop
#   acl4        sync --boot cannot clear the old state (ready is a non-empty directory): exit 4 must stop the container
# The scenario v4 also covers "sync --boot exits 3 (no manifest) and the container still starts".
set -u
S=$1
OUT=/tmp/configure.out

# the openvpn stub
cat >/usr/local/bin/openvpn <<'STUB'
#!/bin/sh
if [ "${1:-}" = "--genkey" ]; then exec /usr/sbin/openvpn "$@"; fi
i=0
for a in "$@"; do
  printf 'OPENVPN-ARG[%s]=%s\n' "$i" "$a"
  i=$((i + 1))
done
printf 'OPENVPN-COMMAND-LINE: openvpn'
for a in "$@"; do printf ' %s' "$a"; done
printf '\n'
exit 0
STUB
chmod 0755 /usr/local/bin/openvpn

export OVPN_BAN_ENABLED=false
export OVPN_TELEGRAM_ENABLED=false
# in compose this is a bind mount (./easyrsa); the image has no such directory
mkdir -p /etc/openvpn/easyrsa
case "$S" in
  v4) ;;
  v6) export OVPN_SERVER_NET6=fd00:16:100::/64 ;;
  range) export OVPN_POOL_RANGE=172.16.100.100-172.16.100.150 ;;
  badrange) export OVPN_POOL_RANGE=bad ;;
  badmask) export OVPN_SERVER_MASK=255.255.255.252 ;;
  acl4) mkdir -p /run/ovpn-acl/ready/x ;;
  *) echo "unknown scenario $S" >&2; exit 64 ;;
esac

timeout 600 bash /etc/openvpn/setup/configure.sh >"$OUT" 2>&1
rc=$?
echo "=== scenario $S: configure.sh exit=$rc"
echo "--- last 12 lines of the log"
tail -n 12 "$OUT" | cut -c1-300
echo "--- lines of interest"
grep -E '^(address plan:|access list:|OPENVPN-ARG|OPENVPN-COMMAND-LINE|ovpn-acl|ovpn-pool|ERROR|WARNING)' "$OUT" || true
echo "--- the same lines as they come out of the script, ordered (line number of the log, text)"
grep -nE '^(address plan:|access list:|OPENVPN-COMMAND-LINE|ERROR|WARNING|ovpn-acl-result|ovpn-pool-result)|^\+ (exec openvpn|/usr/local/sbin/ovpn-acl.sh sync --boot|/usr/local/sbin/ovpn-pool.sh check|install -D -m 0755 /etc/openvpn/setup/ovpn-(pool|acl).sh)' "$OUT" | cut -c1-200 || true
echo "--- launch file"
if [ -f /run/ovpn-acl/launch ]; then cat /run/ovpn-acl/launch; ls -l /run/ovpn-acl/launch; else echo "(none)"; fi
echo "--- installed tools"
ls -l /usr/local/sbin/ovpn-pool.sh /usr/local/sbin/ovpn-acl.sh 2>&1 || true
echo "--- queue directory"
ls -la /var/lib/ovpn-admin/control 2>&1 || true
for f in address-plan acl-capability; do
  if [ -f "/var/lib/ovpn-admin/control/$f" ]; then echo "--- $f"; cat "/var/lib/ovpn-admin/control/$f"; fi
done
echo "--- iptables nat POSTROUTING and filter INPUT (what the script changed)"
iptables -t nat -S POSTROUTING 2>&1 || true
iptables -S INPUT 2>&1 || true
exit 0
