#!/usr/bin/env sh
# Host-side driver for the start-order probes of setup/configure.sh (Shell C). Runs one scenario of wiring-configure.sh inside a
# disposable container of the product image: own network namespace, no network, NET_ADMIN only inside it. The host's firewall is never
# touched. The repo's setup/ replaces /etc/openvpn/setup of the image (read-only), probes/ is mounted at /probes (read-only).
# usage: wiring-run.sh SCENARIO      (scenarios: see wiring-configure.sh)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
NAME=wiring-test-$$
SCENARIO=$1
docker run --name "$NAME" --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$REPO/setup:/etc/openvpn/setup:ro" -v "$HERE:/probes:ro" \
  --entrypoint /bin/sh "$IMG" /probes/wiring-configure.sh "$SCENARIO"
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
exit $rc
