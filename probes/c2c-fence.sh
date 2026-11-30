#!/usr/bin/env sh
# Card t_aba998a6, acceptance 2: the fence at setup/ovpn-acl.sh (check_server, "client-to-client is set") still holds.
# Uses the container left up by c2c-dco-run.sh (product image, the repo's setup/, real openvpn running with the RENDERED conf).
# For each conf the rule script's sync is run into a scratch state and queue dir, and the acl-capability it publishes is printed:
#   A  the rendered chart conf, unedited                       -> must NOT name client-to-client
#   B  the rendered chart conf + one line "client-to-client"    -> must name client-to-client
#   C  synthetic: rendered conf + "disable-dco" + "client-to-client" (so the DCO reason is out of the way) -> exactly client-to-client
#   D  synthetic: rendered conf + "disable-dco" only            -> ok (shows that after this card, with DCO handled, nothing else refuses)
# usage: sh probes/c2c-dco-run.sh; sh probes/c2c-fence.sh
set -u
export DOCKER_CONFIG=${TMPDIR:-/tmp}/no-docker-config
N=c2c-dco
docker exec -e OVPN_SERVER_NET=172.16.200.0 -e OVPN_SERVER_MASK=255.255.255.0 $N sh -c '
cp /run/ovpn-acl/launch /tmp/launch.src
run() { # NAME CONFFILE
  mkdir -p /tmp/acl-$1 /tmp/q-$1; cp /tmp/launch.src /tmp/acl-$1/launch
  OVPN_ACL_DIR=/tmp/acl-$1 OVPN_ACL_QUEUE_DIR=/tmp/q-$1 OVPN_ACL_CONF=$2 sh /etc/openvpn/setup/ovpn-acl.sh sync >/dev/null 2>&1
  echo "[$1] conf=$2  client-to-client lines in it: $(grep -c "^client-to-client" $2)  disable-dco lines: $(grep -c "^disable-dco" $2)"
  echo "[$1] acl-capability: $(head -1 /tmp/q-$1/acl-capability)"
  echo "[$1] mentions client-to-client: $(grep -c "client-to-client is set" /tmp/q-$1/acl-capability)"
}
C=/etc/openvpn/openvpn.conf
run A $C
cp $C /tmp/confB; echo "client-to-client" >>/tmp/confB;                       run B /tmp/confB
cp $C /tmp/confC; printf "disable-dco\nclient-to-client\n" >>/tmp/confC;      run C /tmp/confC
cp $C /tmp/confD; printf "disable-dco\n" >>/tmp/confD;                        run D /tmp/confD
'
exit 0
