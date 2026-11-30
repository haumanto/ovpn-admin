#!/bin/sh
# S29: a tunnel without an IPv6 pool. Run with docker --sysctl net.ipv6.conf.all.disable_ipv6=1 (IPv6 off in the namespace) and, in a
# second run, with IPv6 on and ip6tables failing. Inside the disposable container.
. /probes/acl-env.sh
fwsetup
echo "disable_ipv6 in this namespace: $(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)"
scenario rules4
sh "$ACL" sync --boot 2>&1 | sed 's/^/    /'
kernel
if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 1 ]; then
  [ "$(readyfield rules)" = ok ] && ! "$REAL6" -S | grep -q OVPN_ACL; verdict "S29 IPv6 off in the namespace: no IPv6 chain, rules=ok, nothing failed" $?
  echo "    ready: $(tr '\n' ' ' <"$OVPN_ACL_DIR/ready")"
else
  [ "$("$REAL6" -S OVPN_ACL_OUT6 | grep -c '^-A')" = 1 ] && "$REAL6" -S OVPN_ACL_OUT6 | grep -q -- '-A OVPN_ACL_OUT6 -j DROP' && "$REAL6" -S OVPN_ACL_IN6 | grep -q -- '-A OVPN_ACL_IN6 -j DROP'; verdict "S29 IPv6 on, no pool, one restricted user: each 6 chain holds exactly one DROP" $?
  echo "--- ip6tables-restore failing (IPv6 on): rules=failed, restricted refused"
  scenario rules4; touch /tmp/fw/fail-commit-ip6tables-restore
  sh "$ACL" sync --boot >/dev/null 2>&1; echo "exit=$?"
  [ "$(readyfield rules)" = failed ]; verdict "S29 ip6tables failing with IPv6 on: rules=failed" $?
  hookrun alice 172.16.100.200 ""; [ "$rc" = 1 ]; verdict "S29 restricted user refused: $err" $?
  hookrun carol 172.16.100.210 ""; [ "$rc" = 0 ]; verdict "S29 unrestricted user connects" $?
fi
echo
if [ "$FAILS" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAILS"; fi
