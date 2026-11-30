#!/usr/bin/env sh
# Card t_aba998a6, acceptance 4: what does a chart install do when DCO is active in the image? Measurement only; nothing is edited.
# One container of the product image with the capabilities of deployment.yaml, the RENDERED entrypoint and openvpn.conf (output of c2c-render.sh,
# unedited), the REAL openvpn (kernel DCO available on this host), a throwaway PKI. After openvpn is up, the rule script is asked for its
# verdict (sync, into a scratch queue dir) and the real device is looked at. usage: sh probes/c2c-render.sh; sh probes/c2c-dco-run.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${ACL_TEST_IMAGE:-ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13}
RENDERED=${TMPDIR:-/tmp}/c2c/rendered
export DOCKER_CONFIG=${TMPDIR:-/tmp}/no-docker-config
N=c2c-dco
docker rm -f $N >/dev/null 2>&1
docker run -d --name $N --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add MKNOD --cap-add SETGID --cap-add SETUID --device /dev/net/tun \
  -v "$REPO/setup:/etc/openvpn/setup:ro" -v "$HERE:/probes:ro" -v "$RENDERED:/rendered:ro" \
  --entrypoint /bin/sh "$IMG" /probes/c2c-dco-inner.sh >/dev/null
i=0
while [ $i -lt 40 ]; do
  docker logs $N 2>&1 | grep -qE 'Initialization Sequence Completed|Exiting due to fatal error|NO-OPENSSL' && break
  i=$((i+1)); sleep 1
done
sleep 2
echo "--- container state: $(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' $N)"
echo "--- openvpn log lines about DCO, device, options"
docker logs $N 2>&1 | grep -v '^+' | grep -iE 'dco|ovpn|TUN/TAP|Initialization Sequence|fatal|Options error|DEPRECATED|disabling|error' | cut -c1-240 | head -30
echo "--- access list lines of the entrypoint (sync --boot, capability)"
docker logs $N 2>&1 | grep -E '^(access list:|ovpn-acl:|WARNING|ERROR|address plan)' | cut -c1-240
echo "--- real network device in the container"
docker exec $N sh -c 'ip -d link show 2>&1 | grep -iE "^[0-9]+: |ovpn|tun" | head; echo "--- /sys/class/net:"; ls /sys/class/net; echo "--- tun0 tun_flags:"; cat /sys/class/net/tun0/tun_flags 2>&1'
echo "--- the rule script's verdict NOW, openvpn running, same rendered conf (sync into a scratch state and queue dir, exit status then the capability file)"
docker exec -e OVPN_ACL_DIR=/tmp/acl-now -e OVPN_ACL_QUEUE_DIR=/tmp/q-now -e OVPN_SERVER_NET=172.16.200.0 -e OVPN_SERVER_MASK=255.255.255.0 $N sh -c 'mkdir -p /tmp/q-now /tmp/acl-now; cp /run/ovpn-acl/launch /tmp/acl-now/launch; sh /etc/openvpn/setup/ovpn-acl.sh sync >/tmp/sync.out 2>&1; echo "sync exit=$?"; cat /tmp/sync.out | cut -c1-300; echo "--- acl-capability:"; cat /tmp/q-now/acl-capability'
echo "--- MEASUREMENT ONLY, scratch copy of the conf inside the container (the chart is not changed): same verdict with the line 'dev tun' replaced by 'dev tun0' (the name of the real device)"
docker exec -e OVPN_ACL_DIR=/tmp/acl-b -e OVPN_ACL_QUEUE_DIR=/tmp/q-b -e OVPN_SERVER_NET=172.16.200.0 -e OVPN_SERVER_MASK=255.255.255.0 -e OVPN_ACL_CONF=/tmp/conf-tun0 $N sh -c 'mkdir -p /tmp/q-b /tmp/acl-b; sed "s/^dev tun$/dev tun0/" /etc/openvpn/openvpn.conf >/tmp/conf-tun0; grep -n "^dev" /tmp/conf-tun0; cp /run/ovpn-acl/launch /tmp/acl-b/launch; sh /etc/openvpn/setup/ovpn-acl.sh sync >/dev/null 2>&1; cat /tmp/q-b/acl-capability'
exit 0
