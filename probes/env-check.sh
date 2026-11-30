#!/usr/bin/env sh
# Environment check for Shell B tests: which firewall tools and namespace tricks are available.
set -u
id
for b in iptables ip6tables iptables-restore ip6tables-restore iptables-legacy iptables-nft ip6tables-legacy ip6tables-nft flock python3 unshare ip sha256sum docker podman busybox sudo; do
  printf '%s: ' "$b"; command -v "$b" || echo missing
done
iptables --version 2>&1 || true
python3 --version
echo "--- unshare -Urn test"
unshare -Urn /usr/bin/env sh -c 'id -u; ip link; iptables -S 2>&1; ip6tables -S 2>&1' 2>&1 || echo "unshare failed rc=$?"
ls -l /proc/self/ns/net
