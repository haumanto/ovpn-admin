#!/bin/sh
# Runs INSIDE a disposable container of the product image (see ban-lifecycle-run.sh). The REAL setup/configure.sh, ovpn-ban.sh and fail2ban run;
# only "openvpn" is a stub (as in watcher-inner.sh). /etc/openvpn/setup is overlaid by the caller with the setup directory under test
# (the repo, or the export of e26a71b), so the action file written by that configure.sh is the one fail2ban executes.
#   F1 the action file as written, and as fail2ban parsed it (actionstart / actionstop)
#   F2 ten permanent bans enforced after the real start
#   F3 an in-place start of the action by fail2ban itself ("set ovpn-admin action ovpn-admin start"), measured with complete listings
#   F4 the real stop (fail2ban-client stop: actionstop) leaves no rule behind
# usage: ban-lifecycle-f2b-inner.sh LABEL [reps]
set -u
LABEL=$1
REPS=${2:-4}
IPS="93.184.216.11 93.184.216.12 93.184.216.13 93.184.216.14 93.184.216.15 93.184.216.16 93.184.216.17 93.184.216.18 93.184.216.19 93.184.216.20"
EXP=/tmp/expected-ips
: > "$EXP"; for ip in $IPS; do echo "$ip" >> "$EXP"; done
fails=0
verdict() { if [ "$2" = 0 ]; then echo "VERDICT PASS: $1"; else echo "VERDICT FAIL: $1"; fails=$((fails + 1)); fi; }
nrules() { iptables -w 5 -S OVPN_BAN 2>/dev/null | grep -c -- '-j DROP$'; }

cat >/usr/local/bin/openvpn <<'STUB'
#!/bin/sh
if [ "${1:-}" = "--genkey" ]; then exec /usr/sbin/openvpn "$@"; fi
printf 'OPENVPN-STUB-STARTED\n'
exit 0
STUB
chmod 0755 /usr/local/bin/openvpn
export OVPN_TELEGRAM_ENABLED=false OVPN_BAN_SWEEP_SECONDS=3 OVPN_BAN_ENABLED=true OVPN_BAN_REQUIRED=true
mkdir -p /etc/openvpn/easyrsa
python3 /probes/acl_fixture.py build /tmp/fx clean || exit 99
export OVPN_ACL_CONF=/tmp/fx/openvpn.conf

echo "=== [$LABEL] setup directory under test: $(md5sum /etc/openvpn/setup/ovpn-ban.sh | cut -c1-12) ovpn-ban.sh; actionstart line in configure.sh:"
grep -n '^actionstart\|^actionstop' /etc/openvpn/setup/configure.sh

# seed: ten permanent bans through the engine of the setup directory under test (the history is what survives a container restart)
mkdir -p -m 0700 /var/lib/ovpn-admin/audit
SEEDENV="OVPN_BAN_PORT=1194 OVPN_BAN_PROTOS=tcp OVPN_BAN_IPV6=false OVPN_BAN_IPV6_REQUIRED=false OVPN_BAN_EVENTS_LOG=/tmp/seed-events.log"
env $SEEDENV bash /etc/openvpn/setup/ovpn-ban.sh init || exit 98
env $SEEDENV bash /etc/openvpn/setup/ovpn-ban.sh setup || exit 98
for ip in $IPS; do env $SEEDENV bash /etc/openvpn/setup/ovpn-ban.sh ban-manual "$ip" probe >/dev/null 2>&1 || { echo "seed ban $ip failed"; exit 98; }; done
echo "seeded history rows: $(grep -c . /var/lib/ovpn-admin/bans-history.tsv)"

timeout 300 bash /etc/openvpn/setup/configure.sh >/tmp/configure.out 2>&1
rc=$?
echo "=== [$LABEL] configure.sh exit=$rc"
grep -E '^(fail2ban:|ban control:|ERROR|WARNING|OPENVPN-STUB-STARTED)|readiness|ovpn-ban:' /tmp/configure.out | grep -v '^+' | cut -c1-220 | head -20
[ "$rc" = 0 ]; verdict "configure.sh with the real fail2ban started the jail and the engine (exit 0)" $?

echo
echo "=== F1 the action file as written, and as parsed by fail2ban"
sed -n '/^\[Definition\]/,$p' /etc/fail2ban/action.d/ovpn-admin.conf
echo "--- fail2ban-client get ovpn-admin action ovpn-admin actionstart:"; fail2ban-client get ovpn-admin action ovpn-admin actionstart
echo "--- ... actionstop:"; fail2ban-client get ovpn-admin action ovpn-admin actionstop

echo
echo "=== F2 state after the real start"
echo "DROP rules=$(nrules) rows=$(grep -c . /var/lib/ovpn-admin/bans.tsv) jumps=$(iptables -w 5 -S INPUT | grep -c -- '-j OVPN_BAN')"
iptables -w 5 -S INPUT | grep OVPN_BAN
[ "$(nrules)" = 10 ]; verdict "ten DROP rules enforced after the real start" $?

echo
echo "=== F3 fail2ban runs its start action again in place ($REPS repetitions, complete listings)"
fail2ban-client set ovpn-admin action ovpn-admin start; echo "single call exit=$?"
python3 /probes/ban-action-measure.py "$LABEL-f2b-start" "$EXP" "$REPS" fail2ban-client set ovpn-admin action ovpn-admin start
echo "after: DROP rules=$(nrules) rows=$(grep -c . /var/lib/ovpn-admin/bans.tsv) jumps=$(iptables -w 5 -S INPUT | grep -c -- '-j OVPN_BAN')"

echo
echo "=== F4 the real stop: fail2ban-client stop (actionstop)"
fail2ban-client stop; echo "stop exit=$?"
sleep 2
echo "after the stop: DROP rules=$(nrules) jumps=$(iptables -w 5 -S INPUT | grep -c -- '-j OVPN_BAN') chain=$(iptables -w 5 -n -L OVPN_BAN >/dev/null 2>&1 && echo present || echo absent) rows=$(grep -c . /var/lib/ovpn-admin/bans.tsv)"
iptables -w 5 -S | grep OVPN_BAN || echo "(no OVPN_BAN line in iptables -S)"
echo "=== [$LABEL] SUMMARY failed verdicts=$fails"
exit "$fails"
