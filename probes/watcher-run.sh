#!/usr/bin/env sh
# Host-side driver for the watcher probes of the compose start script (card t_d35dc564). One scenario per disposable container of the
# product image (own network namespace, no network, NET_ADMIN only inside it: the host firewall is never touched). The setup directory
# that is mounted over /etc/openvpn/setup is the repo's by default, or the one named as 2nd argument (a copy of the old tree for before/after runs).
# usage: watcher-run.sh SCENARIO [SETUP_DIR]       scenarios: see watcher-inner.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
NAME=watcher-test-$$
SCENARIO=$1
SETUP=${2:-$REPO/setup}
docker run --name "$NAME" --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$SETUP:/etc/openvpn/setup:ro" -v "$HERE:/probes:ro" \
  --entrypoint /bin/sh "$IMG" /probes/watcher-inner.sh "$SCENARIO"
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
exit $rc
