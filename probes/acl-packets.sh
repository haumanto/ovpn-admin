#!/bin/sh
# Real packets through the real rules (acceptance 3). Inside the disposable container, which gets SYS_ADMIN only so that it can build
# private network namespaces: the "router" is the container's own namespace (it holds the OVPN_ACL chains), the "clients" and the "server"
# are namespaces behind veth pairs. Interfaces tunA.. match the tun+ of the jumps. No packet leaves the container.
#   ca alice  172.16.100.200  restricted to 10.0.5.0/24     cc carol 172.16.100.210 unrestricted, fixed (rule S)
#   cd dave   172.16.100.202  broken list (Q)               ce erin  172.16.100.203 held (Q)
#   cn dynamic 172.16.100.50  automatic range (rule A)      cf nobody 172.16.100.250 unowned fixed address (rule F)
#   srv: 10.0.5.10 (listed), 10.0.9.10 (not listed), 1.1.1.1 (the pushed resolver)
. /probes/acl-env.sh
scenario rules4
echo 1 >/proc/sys/net/ipv4/ip_forward 2>/dev/null; echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
for ns in ca cc cd ce cn cf srv; do ip netns add $ns; done
mkclient() { # NS IFACE ADDR
  ip link add "$2" type veth peer name eth0 netns "$1"
  ip link set "$2" up; ip addr add 172.16.100.1/32 dev "$2"; ip route add "$3/32" dev "$2"
  ip -n "$1" link set lo up; ip -n "$1" link set eth0 up; ip -n "$1" addr add "$3/32" dev eth0
  ip -n "$1" route add 172.16.100.1 dev eth0; ip -n "$1" route add default via 172.16.100.1
}
mkclient ca tunA 172.16.100.200; mkclient cc tunC 172.16.100.210; mkclient cd tunD 172.16.100.202
mkclient ce tunE 172.16.100.203; mkclient cn tunN 172.16.100.50;  mkclient cf tunF 172.16.100.250
ip link add lan0 type veth peer name eth0 netns srv
ip link set lan0 up; ip addr add 192.0.2.1/30 dev lan0
ip -n srv link set lo up; ip -n srv link set eth0 up; ip -n srv addr add 192.0.2.2/30 dev eth0
for a in 10.0.5.10 10.0.9.10 1.1.1.1; do ip -n srv addr add "$a/32" dev lo; done
ip -n srv route add 172.16.100.0/24 via 192.0.2.1
for n in 10.0.5.0/24 10.0.9.0/24 1.1.1.1/32; do ip route add "$n" via 192.0.2.2; done
(ip netns exec srv sh -c "while true; do echo hi | nc -l -p 80; done" >/dev/null 2>&1 &)
sleep 1
echo "--- before the rules: every client reaches both networks (FORWARD policy ACCEPT, no OVPN_ACL chain yet)"
for c in ca cc cd; do printf '    %s -> 10.0.9.10: ' $c; ip netns exec $c ping -c 1 -W 1 10.0.9.10 >/dev/null 2>&1 && echo reached || echo blocked; done
echo "--- sync --boot"
sh "$ACL" sync --boot 2>&1 | sed 's/^/    /'
hits() { # the rules that counted a packet since the last zero
  for ch in OVPN_ACL_OUT OVPN_ACL_IN; do "$REAL4" -w 5 -S "$ch" -v | grep '^-A' | grep -v -- '-c 0 0' | sed 's/^/        /'; done
}
zero() { "$REAL4" -w 5 -Z OVPN_ACL_OUT; "$REAL4" -w 5 -Z OVPN_ACL_IN; }
EXPECT_FAIL=0
t() { # t LABEL EXPECT(reached|blocked) NS COMMAND...  (a ping unless the command is given)
  label=$1; want=$2; ns=$3; shift 3
  zero
  if ip netns exec "$ns" "$@" >/dev/null 2>&1; then got=reached; else got=blocked; fi
  res=PASS; [ "$got" = "$want" ] || { res=FAIL; EXPECT_FAIL=$((EXPECT_FAIL + 1)); }
  echo "$res  $label: $got (expected $want). Rules that counted packets:"
  hits
}
p() { echo "$1"; }
t "alice -> 10.0.5.10 (listed network)"            reached ca ping -c 1 -W 1 10.0.5.10
t "alice -> 10.0.9.10 (not listed)"                blocked ca ping -c 1 -W 1 10.0.9.10
t "alice -> 1.1.1.1 udp/53 (pushed resolver, D1)"  reached ca sh -c 'echo q | nc -u -w 1 1.1.1.1 53'
t "alice -> 1.1.1.1 tcp/80 (same host, not DNS)"   blocked ca sh -c "nc -w 2 1.1.1.1 80 </dev/null | grep -q hi"
t "carol (unrestricted, rule S) -> 10.0.9.10"      reached cc ping -c 1 -W 1 10.0.9.10
t "dynamic client (rule A) -> 10.0.9.10"           reached cn ping -c 1 -W 1 10.0.9.10
t "dave (broken, quarantine Q) -> 10.0.5.10"       blocked cd ping -c 1 -W 1 10.0.5.10
t "erin (held, quarantine Q) -> 10.0.5.10"         blocked ce ping -c 1 -W 1 10.0.5.10
t "unowned fixed address .250 (rule F) -> 10.0.5.10" blocked cf ping -c 1 -W 1 10.0.5.10
t "server (source 10.0.5.10, listed) -> alice"     reached srv ping -I 10.0.5.10 -c 1 -W 1 172.16.100.200
t "server (source 10.0.9.10, not listed) -> alice" blocked srv ping -I 10.0.9.10 -c 1 -W 1 172.16.100.200
t "server (source 10.0.9.10) -> carol"             reached srv ping -I 10.0.9.10 -c 1 -W 1 172.16.100.210
echo
echo "--- the rule lines these verdicts come from, with their line numbers (iptables -S):"
"$REAL4" -w 5 -S OVPN_ACL_OUT | grep -n -E 'dport 53|10.0.5.0/24|-s 172.16.100.200/32 -j|-s 172.16.100.202/32|-s 172.16.100.203/32|-s 172.16.100.210/32|172.16.100.0/24 -j' | sed 's/^/    OUT /'
"$REAL4" -w 5 -S OVPN_ACL_IN | grep -n -E '10.0.5.0/24|-d 172.16.100.200/32 -j DROP' | sed 's/^/    IN  /'
echo
if [ "$EXPECT_FAIL" = 0 ]; then echo "ALL PACKET CHECKS PASSED"; else echo "PACKET CHECKS FAILED: $EXPECT_FAIL"; fi
