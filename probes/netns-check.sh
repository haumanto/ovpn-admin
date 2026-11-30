#!/bin/sh
# Can this container create network namespaces and veth pairs? (needs SYS_ADMIN inside the disposable container)
ip netns add probe-a 2>&1; echo "ip netns add rc=$?"
ip netns list 2>&1
ip link add vethx type veth peer name vethy 2>&1; echo "veth rc=$?"
ip link set vethy netns probe-a 2>&1; echo "move rc=$?"
ip netns exec probe-a ip link 2>&1 | head -5
cat /proc/sys/net/ipv4/ip_forward
which ping nc 2>&1
