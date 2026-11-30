#!/usr/bin/env sh
# Host-side driver: run a RENDERED chart entrypoint (helm template output cut out by wiring-extract.py) in a disposable container of the
# product image (own network namespace, no network): the capability set of the chart's openvpn container (deployment.yaml: drop ALL, add
# NET_ADMIN NET_RAW MKNOD SETGID SETUID), then probe the watcher it started (card t_d35dc564).
# usage: watcher-chart-run.sh RENDERED_DIR      (RENDERED_DIR holds openvpn.conf and entrypoint.sh)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
NAME=watcher-chart-$$
DIR=$(cd "$1" && pwd)
SETUP=${2:-$REPO/setup}
docker run --name "$NAME" --network none --cap-drop ALL ${WATCHER_CAPS:---cap-add NET_ADMIN --cap-add NET_RAW --cap-add MKNOD --cap-add SETGID --cap-add SETUID} --device /dev/net/tun \
  -v "$SETUP:/etc/openvpn/setup:ro" -v "$HERE:/probes:ro" -v "$DIR:/rendered:ro" \
  --entrypoint /bin/sh "$IMG" /probes/watcher-chart-inner.sh
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
exit $rc
