#!/usr/bin/env sh
# Host-side driver: run a RENDERED chart entrypoint (helm template output cut out by wiring-extract.py) in a disposable container of the
# product image (own network namespace, no network, NET_ADMIN only inside it). The repo's setup/ replaces /etc/openvpn/setup (read-only).
# usage: wiring-chart-run.sh RENDERED_DIR [acl4]    (RENDERED_DIR holds openvpn.conf and entrypoint.sh)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
NAME=wiring-chart-$$
DIR=$(cd "$1" && pwd)
EXTRA=${2:-}
docker run --name "$NAME" --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$REPO/setup:/etc/openvpn/setup:ro" -v "$HERE:/probes:ro" -v "$DIR:/rendered:ro" \
  --entrypoint /bin/sh "$IMG" /probes/wiring-chart.sh "$EXTRA"
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
exit $rc
