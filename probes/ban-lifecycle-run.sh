#!/usr/bin/env sh
# Host-side driver for the ban action-start probes: run a probe script inside a disposable container of the product image
# (own network namespace, --network none, NET_ADMIN only inside it, no-new-privileges, default seccomp profile). The host's real
# iptables is never touched. usage: ban-lifecycle-run.sh PROBE.sh [args...]
# BASE_SETUP: a directory with the ovpn-ban.sh of the commit to compare against (mounted read-only at /opt/setup-base); the repo's
# setup/ is mounted read-only at /opt/setup. The container is removed by name after the run.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${BAN_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.2.1}
BASE_SETUP=${BASE_SETUP:-$REPO/setup}
NAME=ban-lifecycle-$$
PROBE=$1
shift
docker run --name "$NAME" --network none --cap-add NET_ADMIN --security-opt no-new-privileges ${BAN_DOCKER_ARGS:-} \
  -v "$REPO/setup:/opt/setup:ro" -v "$BASE_SETUP:/opt/setup-base:ro" -v "$REPO/probes:/probes:ro" \
  --entrypoint /bin/sh "$IMG" "/probes/$PROBE" "$@"
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
exit $rc
