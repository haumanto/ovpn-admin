#!/usr/bin/env sh
# Inspect the product image tools (no network, no privileges). Container is named and removed by explicit docker rm.
set -u
IMG=ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13
NAME=acl-inspect-$$
docker run --name "$NAME" --network none --entrypoint /bin/sh "$IMG" -c 'ls -l /sbin/iptables /sbin/ip6tables /sbin/iptables-restore /usr/sbin/iptables* /usr/sbin/ip6tables* 2>&1; for b in flock python3 sha256sum awk stat readlink od sed grep sort cmp mktemp setpriv su ip; do printf "%s: " $b; command -v $b || echo missing; done; ls -l /bin/sh; head -2 /etc/os-release; iptables --version; iptables-legacy --version; python3 --version; stat -c %Y /; id nobody; flock --help 2>&1 | head -5'
echo "exit=$?"
docker rm -f "$NAME" >/dev/null
