#!/bin/sh
# Runs INSIDE a disposable container of the product image (see ban-lifecycle-run.sh). Proofs for the non-destructive jail start action:
#   P1 before/after  : the old action (teardown, setup of e26a71b) against the new one (action-start), 6 repetitions each, ten permanent bans
#   P2 idempotence   : action-start twice in a row: rules, list and history compared
#   P3 control       : a rule removed by hand is re-added by the normal sweep (the real ovpn-ban-control watcher), no restart
#   P4 repair        : a rule removed by hand is re-added by action-start itself, the list untouched
#   P5 scope change  : another port/transport: the new jump is added BEFORE the old one is removed (call order of the firewall)
#   P6 actionstop    : teardown still removes jumps, rules, chains and empties the list
# usage: ban-lifecycle-inner.sh [reps]
set -u
REPS=${1:-6}
export OVPN_BAN_PORT=1194 OVPN_BAN_PROTOS=udp OVPN_BAN_IPV6=false OVPN_BAN_IPV6_REQUIRED=false
export OVPN_BAN_STATE=/var/lib/ovpn-admin/bans.tsv OVPN_BAN_EVENTS_LOG=/tmp/ban-events.log OVPN_BAN_LEGACY_DIR=/var/lib/ovpn-admin/no-legacy
export OVPN_AUDIT_LOG=/tmp/no-audit.tsv OVPN_BAN_LOG=/tmp/no-openvpn.log OVPN_TELEGRAM_ENABLED=false
NEW=/opt/setup/ovpn-ban.sh
BASE=/opt/setup-base/ovpn-ban.sh
EXP=/tmp/expected-ips
HIST=/var/lib/ovpn-admin/bans-history.tsv
IPS="93.184.216.11 93.184.216.12 93.184.216.13 93.184.216.14 93.184.216.15 93.184.216.16 93.184.216.17 93.184.216.18 93.184.216.19 93.184.216.20"
fails=0
verdict() { if [ "$2" = 0 ]; then echo "VERDICT PASS: $1"; else echo "VERDICT FAIL: $1"; fails=$((fails + 1)); fi; }
nrules() { iptables -w 5 -S OVPN_BAN 2>/dev/null | grep -c -- '-j DROP$'; }
rows() { grep -c . "$OVPN_BAN_STATE" 2>/dev/null || true; }
fresh() {
  iptables -w 5 -F; iptables -w 5 -X; ip6tables -w 5 -F; ip6tables -w 5 -X
  rm -rf /var/lib/ovpn-admin; mkdir -p -m 0700 /var/lib/ovpn-admin
  : > "$EXP"; for ip in $IPS; do echo "$ip" >> "$EXP"; done
}
seed() {
  bash "$BASE" init || return 1
  bash "$BASE" setup || return 1
  for ip in $IPS; do bash "$BASE" ban-manual "$ip" probe >/dev/null 2>&1 || { echo "ban-manual $ip failed"; return 1; }; done
}

echo "=== environment: $(iptables --version), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
fresh
seed || { echo "SEED FAILED"; exit 99; }
echo "seeded: DROP rules=$(nrules) rows=$(rows) history rows=$(grep -c . $HIST)"
iptables -w 5 -S INPUT | grep OVPN_BAN

echo
echo "=== P1 BEFORE: the old action (teardown || true; setup), the ovpn-ban.sh of e26a71b, $REPS repetitions"
python3 /probes/ban-action-measure.py old "$EXP" "$REPS" sh /probes/ban-action-old.sh
echo "after the old action: DROP rules=$(nrules) rows=$(rows)"
echo
echo "=== P1 AFTER: the new action (action-start), the ovpn-ban.sh of the repo, $REPS repetitions"
python3 /probes/ban-action-measure.py new "$EXP" "$REPS" sh /probes/ban-action-new.sh
echo "after the new action: DROP rules=$(nrules) rows=$(rows)"
[ "$(nrules)" = 10 ] && [ "$(rows)" = 10 ]; verdict "ten DROP rules and ten rows after the repetitions" $?

echo
echo "=== P2 idempotence: action-start twice in a row"
iptables -w 5 -S > /tmp/fw.0; python3 /probes/ban-state-dump.py "$OVPN_BAN_STATE" $HIST > /tmp/st.0
bash "$NEW" action-start 2>/tmp/as1.err; echo "run 1 exit=$?"
iptables -w 5 -S > /tmp/fw.1; python3 /probes/ban-state-dump.py "$OVPN_BAN_STATE" $HIST > /tmp/st.1; cp "$OVPN_BAN_STATE" /tmp/list.1
bash "$NEW" action-start 2>/tmp/as2.err; echo "run 2 exit=$?"
iptables -w 5 -S > /tmp/fw.2; python3 /probes/ban-state-dump.py "$OVPN_BAN_STATE" $HIST > /tmp/st.2
echo "--- state before run 1:"; cat /tmp/st.0
echo "--- state after run 1:";  cat /tmp/st.1
echo "--- state after run 2:";  cat /tmp/st.2
echo "--- run 1 stderr:"; cat /tmp/as1.err; echo "--- run 2 stderr:"; cat /tmp/as2.err
cmp /tmp/fw.1 /tmp/fw.2; verdict "run 2: full 'iptables -S' identical to run 1 (cmp)" $?
cmp /tmp/fw.0 /tmp/fw.1; verdict "run 1 on a healthy chain: full 'iptables -S' identical to before (cmp)" $?
cmp /tmp/st.1 /tmp/st.2 >/dev/null 2>&1; echo "(full state dump of run 1 and run 2 differ only in the history inode/mtime: the prune step of the restore replaces the history file with identical content)"
[ "$(sed -n 1p /tmp/st.1)" = "$(sed -n 1p /tmp/st.2)" ]; verdict "run 2: ban list (inode, mtime_ns, size, content hash) identical to run 1" $?
[ "$(sed -n 1p /tmp/st.0)" = "$(sed -n 1p /tmp/st.2)" ]; verdict "ban list file never rewritten by either run (same inode, mtime_ns and hash as before run 1)" $?
cmp "$OVPN_BAN_STATE" /tmp/list.1; verdict "ban list content unchanged by run 2 (cmp)" $?
[ "$(sed -n 2p /tmp/st.0 | sed 's/.*sha256=//')" = "$(sed -n 2p /tmp/st.2 | sed 's/.*sha256=//')" ]; verdict "history content hash identical before and after both runs" $?

echo
echo "=== P3 control: a rule deleted by hand, re-added by the normal sweep (real ovpn-ban-control watcher, sweep every 5 s), no restart"
VICTIM=93.184.216.15
mkdir -p -m 0700 /var/lib/ovpn-admin/control
OVPN_BAN_CONTROL_DIR=/var/lib/ovpn-admin/control OVPN_BAN_TOOL=$NEW OVPN_BAN_SWEEP_SECONDS=5 OVPN_ACL_SYNC_SECONDS=0 OVPN_ACL_TOOL=/bin/true \
  python3 /opt/setup/ovpn-ban-control.py > /tmp/watcher.log 2>&1 &
WPID=$!
sleep 2
echo "watcher pid=$WPID, alive: $(kill -0 $WPID 2>/dev/null && echo yes || echo NO)"; head -3 /tmp/watcher.log
echo "rules before the deletion: $(nrules)"
iptables -w 5 -D OVPN_BAN -s "$VICTIM" -j DROP; echo "deleted by hand: iptables -D OVPN_BAN -s $VICTIM -j DROP (exit=$?)"
echo "rules right after: $(nrules)  (rule for $VICTIM present: $(iptables -w 5 -S OVPN_BAN | grep -c -- "-s $VICTIM/32 -j DROP"))"
t=0; back=0
while [ "$t" -lt 30 ]; do
  sleep 1; t=$((t + 1))
  if [ "$(nrules)" = 10 ]; then back=$t; break; fi
done
echo "re-added after about $back s (sweep cadence 5 s); rules now: $(nrules), rows: $(rows); watcher still pid $WPID alive: $(kill -0 $WPID 2>/dev/null && echo yes || echo NO)"
grep -E 'put the DROP rule' /tmp/watcher.log /dev/null | head -2
[ "$back" -gt 0 ] && [ "$back" -le 10 ]; verdict "the deleted rule came back within the sweep cadence (<= 2 sweeps) with no action start and no restart" $?
iptables -w 5 -S OVPN_BAN | grep -c -- "-s $VICTIM/32 -j DROP" | grep -qx 1; verdict "exactly one rule for $VICTIM" $?
kill $WPID 2>/dev/null; sleep 1

echo
echo "=== P4 repair: a rule deleted by hand, restored by action-start itself (only what is missing), list untouched"
python3 /probes/ban-state-dump.py "$OVPN_BAN_STATE" > /tmp/st.p4a
iptables -w 5 -D OVPN_BAN -s "$VICTIM" -j DROP
echo "rules after the hand deletion: $(nrules)"
bash "$NEW" action-start 2>&1 | sed 's/^/   /'; echo "action-start exit=${?}"
echo "rules after action-start: $(nrules), rows: $(rows)"
python3 /probes/ban-state-dump.py "$OVPN_BAN_STATE" > /tmp/st.p4b
cmp /tmp/st.p4a /tmp/st.p4b; verdict "ban list not rewritten while a missing rule was restored" $?
[ "$(nrules)" = 10 ]; verdict "ten DROP rules again" $?

echo
echo "=== P5 listener-scope change: udp/1194 -> udp+tcp/1195 (order of firewall calls, and the jump never absent)"
mkdir -p /tmp/w
for b in iptables ip6tables; do
  printf '%s\n' '#!/bin/sh' 'n=$(wc -l < /tmp/ipt.log 2>/dev/null || echo 0)' 'echo "$((n + 1)) '"$b"' $*" >> /tmp/ipt.log' 'exec /usr/sbin/'"$b"' "$@"' > /tmp/w/$b
  chmod 0755 /tmp/w/$b
done
: > /tmp/ipt.log
echo "INPUT before:"; iptables -w 5 -S INPUT | grep OVPN_BAN
python3 /probes/ban-action-measure.py scope "$EXP" 1 env "PATH=/tmp/w:$PATH" OVPN_BAN_PORT=1195 "OVPN_BAN_PROTOS=udp tcp" sh /probes/ban-action-new.sh
echo "INPUT after:"; iptables -w 5 -S INPUT | grep OVPN_BAN
echo "--- firewall calls that CHANGE the INPUT jumps, in order:"
grep -E ' (-I|-A|-D) INPUT' /tmp/ipt.log
first_add=$(grep -n -E ' -I INPUT 1 .* --dport 1195' /tmp/ipt.log | head -1 | cut -d: -f1)
first_del=$(grep -n -E ' -D INPUT .* --dport 1194' /tmp/ipt.log | head -1 | cut -d: -f1)
echo "first add of a 1195 jump: call line $first_add; first delete of the 1194 jump: call line $first_del"
[ -n "$first_add" ] && [ -n "$first_del" ] && [ "$first_add" -lt "$first_del" ]; verdict "the new jump is added before the old one is removed" $?
[ "$(iptables -w 5 -S INPUT | grep -c -- '--dport 1194')" = 0 ] && [ "$(iptables -w 5 -S INPUT | grep -c -- '-j OVPN_BAN')" = 2 ]; verdict "only the two jumps of the new scope remain (udp and tcp, 1195)" $?
[ "$(nrules)" = 10 ]; verdict "the ten DROP rules stayed through the scope change" $?
echo "--- IPv6 switched off: a leftover IPv6 jump of an earlier configuration (OVPN_BAN_IPV6=false now)"
ip6tables -w 5 -N OVPN_BAN6 && ip6tables -w 5 -I INPUT 1 -p udp --dport 1195 -j OVPN_BAN6 && echo "left an IPv6 chain and jump: $(ip6tables -w 5 -S INPUT | grep -c OVPN_BAN6) jump"
OVPN_BAN_PORT=1195 OVPN_BAN_PROTOS="udp tcp" bash "$NEW" action-start 2>&1 | sed 's/^/   /'
echo "IPv6 INPUT jumps to OVPN_BAN6 now: $(ip6tables -w 5 -S INPUT | grep -c OVPN_BAN6)"
[ "$(ip6tables -w 5 -S INPUT | grep -c OVPN_BAN6)" = 0 ]; verdict "the IPv6 jump of an earlier configuration is removed when IPv6 is off" $?
# restore the original scope for the next step
ip6tables -w 5 -F OVPN_BAN6; ip6tables -w 5 -X OVPN_BAN6
bash "$NEW" action-start >/dev/null 2>&1
[ "$(iptables -w 5 -S INPUT | grep -c -- '--dport 1194')" = 1 ] && [ "$(iptables -w 5 -S INPUT | grep -c -- '--dport 1195')" = 0 ]; verdict "back to udp/1194: only that jump" $?

echo
echo "=== P6 actionstop: teardown still removes everything"
echo "before: DROP rules=$(nrules) rows=$(rows) jumps=$(iptables -w 5 -S INPUT | grep -c -- '-j OVPN_BAN') chain=$(iptables -w 5 -n -L OVPN_BAN >/dev/null 2>&1 && echo present || echo absent)"
bash "$NEW" teardown; echo "teardown exit=$?"
echo "after:  DROP rules=$(nrules) rows=$(rows) jumps=$(iptables -w 5 -S INPUT | grep -c -- '-j OVPN_BAN') chain=$(iptables -w 5 -n -L OVPN_BAN >/dev/null 2>&1 && echo present || echo absent)"
iptables -w 5 -S | grep -i ovpn_ban || echo "(no OVPN_BAN line anywhere in iptables -S)"
[ "$(iptables -w 5 -S | grep -c OVPN_BAN)" = 0 ]; verdict "no OVPN_BAN chain, rule or jump left after teardown" $?
[ "$(rows)" = 0 ]; verdict "ban list emptied by teardown (history kept: $(grep -c . $HIST) rows)" $?
echo "--- and the restart path after a real stop: action-start rebuilds from the history"
bash "$NEW" action-start 2>&1 | sed 's/^/   /'
echo "rebuilt: DROP rules=$(nrules) rows=$(rows)"
[ "$(nrules)" = 10 ] && [ "$(rows)" = 10 ]; verdict "after a real stop, action-start restores all ten bans and their rows from the history" $?

echo
echo "=== SUMMARY: failed verdicts=$fails"
exit "$fails"
