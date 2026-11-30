#!/usr/bin/env sh
# Card t_0d2b8b7a. Two real containers that share the "control" volume the way the chart's pod does, one run per mode:
#   after   the chart as it is now: panel has --state.dir and the control volume, the VPN entrypoint (RENDERED, not hand-copied) uses the same path
#   before  the chart as of HEAD (git archive): no --state.dir, no control volume (the defect)
# VPN container: product image of the chart's openvpn container, the capabilities of deployment.yaml (drop ALL, add NET_ADMIN NET_RAW MKNOD
# SETGID SETUID), no network, no tun; "openvpn" itself is a sleeping stub. PANEL container: alpine:3.23 (the base of Dockerfile.ovpn-admin),
# default container capabilities, the panel binary BUILT FROM THIS TREE (the v0.1.13 release image has no access list code), real HTTP.
# NOT proved here: kubelet volume handling, a pod, a real OpenVPN process, the released image (see WIRING-NOTES.md).
# usage: sh probes/shared-control-run.sh after|before        (leaves containers and volumes up; clean with shared-control-clean.sh)
set -u
MODE=${1:-after}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
VPN_IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
PANEL_BASE=${PANEL_BASE:-alpine:3.23}
HELM_IMG=${HELM_IMAGE:-alpine/helm:latest}
if [ "$MODE" = after ]; then PORT=${PANEL_PORT:-18080}; else PORT=${PANEL_PORT:-18081}; fi
ADDR=${CLIENT_ADDR:-172.16.200.200}
P=sc-$MODE
WORK=${TMPDIR:-/tmp}/shared-control/$MODE
BIN=${TMPDIR:-/tmp}/shared-control/bin
mkdir -p "$WORK" "$BIN"
CTL=/var/lib/ovpn-admin/control
export DOCKER_CONFIG=${TMPDIR:-/tmp}/no-docker-config

echo "##### mode=$MODE"
if [ ! -x "$BIN/ovpn-admin" ]; then
  echo "--- building the panel from $REPO (golang:1.26-alpine)"
  docker run --rm -v "$REPO:/src:ro" -v /home/hermes/.hermes/scratch/gomod:/go/pkg/mod -v /home/hermes/.hermes/scratch/gobuild:/root/.cache/go-build -v "$BIN:/out" \
    -w /src -e GOFLAGS=-mod=mod -e CGO_ENABLED=0 golang:1.26-alpine go build -trimpath -buildvcs=false -o /out/ovpn-admin . || { echo "BUILD FAILED"; exit 2; }
fi
ls -l "$BIN/ovpn-admin"

echo "--- render the chart ($MODE)"
if [ "$MODE" = after ]; then
  CHART_DIR=$REPO/charts/openvpn-admin
else
  rm -rf "$WORK/old"; mkdir -p "$WORK/old"
  git -C "$REPO" archive HEAD charts | tar -x -C "$WORK/old"
  CHART_DIR=$WORK/old/charts/openvpn-admin
fi
docker run --rm -v "$CHART_DIR:/chart:ro" "$HELM_IMG" template t /chart --set ingress.basicAuth.user=tu --set ingress.basicAuth.password=tp123456 >"$WORK/r.yaml" || { echo "HELM FAILED"; exit 2; }
echo "helm template ok: $(wc -l <"$WORK/r.yaml") lines; occurrences of state.dir: $(grep -c -- '--state.dir' "$WORK/r.yaml")"
python3 "$HERE/wiring-extract.py" "$WORK/r.yaml" "$WORK/rendered"
if [ "${TEST_DISABLE_DCO:-0}" = 1 ]; then
  # TEST ONLY, never committed to the chart. The rule script refuses a server that has client-to-client (the chart sets it) and one whose data
  # path is not shown to be user space (needs disable-dco). Both are separate findings (WIRING-NOTES.md). This variant lifts both refusals in the
  # RENDERED copy only, so the queue round trip of a real policy save can be shown end to end.
  grep -v '^client-to-client' "$WORK/rendered/openvpn.conf" >"$WORK/rendered/openvpn.conf.new" && mv "$WORK/rendered/openvpn.conf.new" "$WORK/rendered/openvpn.conf"
  printf 'disable-dco\n' >>"$WORK/rendered/openvpn.conf"
  echo "TEST VARIANT: client-to-client removed and disable-dco added in the rendered openvpn.conf"
fi

echo "--- volumes (emptyDir is 0777 root, as the kubelet makes it)"
docker rm -f $P-vpn $P-panel >/dev/null 2>&1
for v in certs ccd audit control; do docker volume rm -f $P-$v >/dev/null 2>&1; docker volume create $P-$v >/dev/null; done
docker run --rm -v $P-certs:/v/certs -v $P-ccd:/v/ccd -v $P-audit:/v/audit -v $P-control:/v/control "$PANEL_BASE" sh -c '
  chmod 0777 /v/certs /v/ccd /v/audit /v/control
  mkdir -p /v/certs/pki
  printf "V\t351231235959Z\t\t01\tunknown\t/CN=alice\n" > /v/certs/pki/index.txt'

CTLMOUNT_VPN=""; CTLMOUNT_PANEL=""; STATEFLAG=""
if [ "$MODE" = after ]; then
  CTLMOUNT_VPN="-v $P-control:$CTL"; CTLMOUNT_PANEL="-v $P-control:$CTL"; STATEFLAG="--state.dir=/var/lib/ovpn-admin"
fi

echo "--- start the VPN container (rendered entrypoint)"
docker run -d --name $P-vpn --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add MKNOD --cap-add SETGID --cap-add SETUID --device /dev/net/tun \
  -v "$REPO/setup:/etc/openvpn/setup:ro" -v "$HERE:/probes:ro" -v "$WORK/rendered:/rendered:ro" \
  -v $P-certs:/etc/openvpn/certs -v $P-ccd:/etc/openvpn/ccd -v $P-audit:/etc/openvpn/audit $CTLMOUNT_VPN \
  --entrypoint /bin/sh "$VPN_IMG" /probes/shared-control-vpn-inner.sh >/dev/null
i=0
while [ $i -lt 90 ]; do
  docker logs $P-vpn 2>&1 | grep -q 'access list: watcher started' && break
  docker logs $P-vpn 2>&1 | grep -q 'the access list watcher is not running' && break
  i=$((i+1)); sleep 1
done
echo "--- VPN container log, access list lines"
docker logs $P-vpn 2>&1 | grep -E '^(access list:|address plan:|ERROR|WARNING|OPENVPN-STUB|ovpn-ban-control:|ovpn-acl)' | cut -c1-260
echo "--- is the VPN container up: $(docker inspect -f '{{.State.Status}}' $P-vpn)"

echo "--- start the PANEL container"
docker run -d --name $P-panel -p 127.0.0.1:$PORT:8000 \
  -e BASIC_USERNAME=demo -e BASIC_PASSWORD=demo-password -e OVPN_AUDIT_PATH=/mnt/audit/audit.tsv \
  -v "$BIN:/app:ro" -v "$HERE:/probes:ro" -v $P-certs:/mnt/certs -v $P-ccd:/mnt/ccd -v $P-audit:/mnt/audit $CTLMOUNT_PANEL \
  "$PANEL_BASE" /app/ovpn-admin --listen.port=8000 --role=master --ovpn.network=172.16.200.0/255.255.255.0 --ccd --ccd.path=/mnt/ccd --easyrsa.path=/mnt/certs $STATEFLAG >/dev/null
i=0
while [ $i -lt 60 ]; do python3 "$HERE/shared-control-post.py" $PORT GET /ping >/dev/null 2>&1 && break; i=$((i+1)); sleep 1; done
echo "--- panel /ping:"; python3 "$HERE/shared-control-post.py" $PORT GET /ping
echo "--- panel command line, as the container runs it"
docker inspect -f '{{json .Config.Cmd}}' $P-panel

POST=$HERE/shared-control-post.py
echo
echo "##### A. policy save: POST /api/user/ccd/apply (alice, fixed address $ADDR, one access list entry)"
python3 "$POST" $PORT POST /api/user/ccd/apply application/json "{\"User\":\"alice\",\"ClientAddress\":\"$ADDR\",\"AccessList\":[{\"Network\":\"10.0.5.0/24\",\"Description\":\"office\"}]}"
echo "--- ccd directory seen from the VPN container:"; docker exec $P-vpn ls -l /etc/openvpn/ccd
echo
echo "##### B. ban request through the same queue: POST /api/ban/manual (this chart has no ban engine, so the watcher must ANSWER that it is not running)"
python3 "$POST" $PORT POST /api/ban/manual application/x-www-form-urlencoded 'ip=198.51.100.77&reason=probe&force=true&minutes=5'
echo
echo "##### panel log (acl and ban control lines)"
docker logs $P-panel 2>&1 | grep -iE 'acl|ban control|control|state' | tail -15 | cut -c1-260
echo "##### watcher side: requests it handled (stderr of the watcher in the VPN container log)"
docker logs $P-vpn 2>&1 | grep -E '^ovpn-ban-control:' | tail -15 | cut -c1-200
exit 0
