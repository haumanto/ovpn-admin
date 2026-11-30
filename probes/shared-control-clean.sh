#!/usr/bin/env sh
# Card t_0d2b8b7a: remove the containers and volumes of shared-control-run.sh for one mode. usage: sh probes/shared-control-clean.sh after|before
MODE=${1:-after}
P=sc-$MODE
docker rm -f $P-vpn $P-panel
for v in certs ccd audit control; do docker volume rm -f $P-$v; done
