#!/bin/sh
# Runs INSIDE the disposable container (own network namespace, no network). Exploration of iptables-restore behaviour for ovpn-acl.sh.
# usage: fw-explore.sh iptables|iptables-legacy ip6tables|ip6tables-legacy
set -u
T4=$1
T6=$2
R4="$T4-restore"
R6="$T6-restore"
echo "== versions"; "$T4" --version; "$T6" --version
echo "== empty table"; "$T4" -w 5 -S
cat > /tmp/r1.txt <<EOF
*filter
:OVPN_ACL_OUT - [0:0]
:OVPN_ACL_IN - [0:0]
-I FORWARD 1 -i tun+ -j OVPN_ACL_OUT
-I FORWARD 2 -o tun+ -j OVPN_ACL_IN
-A OVPN_ACL_OUT -s 10.0.0.5/32 -j DROP
-A OVPN_ACL_OUT -s 10.0.0.6/32 -d 1.1.1.1/32 -p udp -m udp --dport 53 -j RETURN
-A OVPN_ACL_OUT -s 10.0.0.6/32 -d 1.1.1.1/32 -p tcp -m tcp --dport 53 -j RETURN
-A OVPN_ACL_IN -s 1.1.1.1/32 -d 10.0.0.6/32 -p udp -m udp --sport 53 -m conntrack --ctstate ESTABLISHED -j RETURN
-A OVPN_ACL_IN -d 10.0.0.6/32 -p icmp -m conntrack --ctstate RELATED -j RETURN
-A OVPN_ACL_IN -d 10.0.0.0/24 -j DROP
COMMIT
EOF
echo "== restore --noflush --wait 5 (separate arg)"; "$R4" --noflush --wait 5 < /tmp/r1.txt; echo "rc=$?"
echo "== restore --noflush --wait=5"; "$R4" --noflush --wait=5 < /tmp/r1.txt; echo "rc=$?"
echo "== restore --noflush -w 5"; "$R4" --noflush -w 5 < /tmp/r1.txt; echo "rc=$?"
echo "== -S after (declared chain flushed and rebuilt; jumps doubled expected from reruns)"; "$T4" -w 5 -S
cat > /tmp/r2.txt <<EOF
*filter
:OVPN_ACL_OUT - [0:0]
:OVPN_ACL_IN - [0:0]
-D FORWARD -i tun+ -j OVPN_ACL_OUT
-D FORWARD -i tun+ -j OVPN_ACL_OUT
-D FORWARD -o tun+ -j OVPN_ACL_IN
-D FORWARD -o tun+ -j OVPN_ACL_IN
-I FORWARD 1 -i tun+ -j OVPN_ACL_OUT
-I FORWARD 2 -o tun+ -j OVPN_ACL_IN
-A OVPN_ACL_OUT -s 10.0.0.9/32 -j DROP
-A OVPN_ACL_IN -d 10.0.0.9/32 -j DROP
COMMIT
EOF
echo "== rebuild with -D x2 then -I (heals doubled jumps)"; "$R4" --noflush --test < /tmp/r2.txt; echo "test rc=$?"; "$R4" --noflush --wait 5 < /tmp/r2.txt; echo "rc=$?"; "$T4" -w 5 -S
cat > /tmp/r3.txt <<EOF
*filter
:OVPN_ACL_OUT - [0:0]
:OVPN_ACL_IN - [0:0]
-D FORWARD -i tun+ -j OVPN_ACL_OUT
-D FORWARD -o tun+ -j OVPN_ACL_IN
-X OVPN_ACL_OUT
-X OVPN_ACL_IN
COMMIT
EOF
echo "== removal in one transaction"; "$R4" --noflush --test < /tmp/r3.txt; echo "test rc=$?"; "$R4" --noflush --wait 5 < /tmp/r3.txt; echo "rc=$?"; "$T4" -w 5 -S
echo "== removal again (chains absent) with declare+X"; "$R4" --noflush --wait 5 < /tmp/r3.txt; echo "rc=$?"; "$T4" -w 5 -S
echo "== -S of a missing chain"; "$T4" -w 5 -S OVPN_ACL_OUT; echo "rc=$?"
echo "== IPv6"
cat > /tmp/r6.txt <<EOF
*filter
:OVPN_ACL_OUT6 - [0:0]
:OVPN_ACL_IN6 - [0:0]
-I FORWARD 1 -i tun+ -j OVPN_ACL_OUT6
-I FORWARD 2 -o tun+ -j OVPN_ACL_IN6
-A OVPN_ACL_OUT6 -s fd00::5/128 -d 2606:4700:4700::1111/128 -p udp -m udp --dport 53 -j RETURN
-A OVPN_ACL_IN6 -d fd00::5/128 -p ipv6-icmp -m conntrack --ctstate RELATED -j RETURN
-A OVPN_ACL_IN6 -s fd00:192:168:100::1080/123 -j RETURN
-A OVPN_ACL_IN6 -d fd00:192:168:100::/64 -j DROP
-A OVPN_ACL_OUT6 -j DROP
COMMIT
EOF
"$R6" --noflush --test < /tmp/r6.txt; echo "test rc=$?"; "$R6" --noflush --wait 5 < /tmp/r6.txt; echo "rc=$?"; "$T6" -w 5 -S
echo "== sysctl ipv6"; ls /proc/sys/net/ipv6 2>&1 | head -2; cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>&1
