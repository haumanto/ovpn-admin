#!/usr/bin/env sh
# Card t_aba998a6, acceptance 4: measurement only, nothing is changed. What does the product image's OpenVPN do about DCO,
# and what does the host kernel offer? Prints version, DCO build feature, host ovpn module state, and the tun naming the rule script relies on.
set -u
export DOCKER_CONFIG=${TMPDIR:-/tmp}/no-docker-config
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
echo "--- host kernel: $(uname -r)"
echo "--- host: ovpn module loaded? (/sys/module/ovpn)"; ls -d /sys/module/ovpn 2>&1
echo "--- host: ovpn module available? (modinfo)"; modinfo ovpn 2>&1 | head -3
echo "--- image openvpn --version"
docker run --rm --entrypoint /bin/sh "$IMG" -c 'openvpn --version | head -3; echo "--- DCO lines:"; openvpn --version | grep -i dco; echo "--- (end)"; openvpn --help 2>&1 | grep -i -c "disable-dco"'
exit 0
