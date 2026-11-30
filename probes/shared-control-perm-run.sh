#!/usr/bin/env sh
# Card t_0d2b8b7a: permission proof from INSIDE both running containers of shared-control-run.sh (after mode), as the container user and as
# a third user (uid 1234, no relation to either container). usage: sh probes/shared-control-perm-run.sh after
MODE=${1:-after}
P=sc-$MODE
for c in vpn panel; do
  docker exec $P-$c sh /probes/shared-control-perm.sh "$c container, its own user"
  echo
done
for c in vpn panel; do
  docker exec -u 1234:1234 $P-$c sh /probes/shared-control-perm.sh "$c container, THIRD user 1234"
  echo
done
echo "=== files in the queue directory as the VPN container sees them (numeric owner, mode)"
docker exec $P-vpn ls -lan /var/lib/ovpn-admin/control
echo "=== the same directory as the panel container sees it"
docker exec $P-panel ls -lan /var/lib/ovpn-admin/control
exit 0
