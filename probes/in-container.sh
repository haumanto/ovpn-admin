#!/usr/bin/env sh
# Host-side driver: run a probe script inside a disposable container of the product image (own network namespace, no network,
# NET_ADMIN only inside it). The host's real iptables is never touched. usage: in-container.sh PROBE.sh [args...]
# The repo's setup/ and probes/ are mounted read-only; container is removed by name after the run.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
NAME=acl-test-$$
PROBE=$1
shift
docker run --name "$NAME" --network none --cap-add NET_ADMIN --device /dev/net/tun ${ACL_DOCKER_ARGS:-} \
  -v "$REPO/setup:/opt/setup:ro" -v "$REPO/probes:/probes:ro" \
  --entrypoint /bin/sh "$IMG" "/probes/$PROBE" "$@"
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
exit $rc
