#!/usr/bin/env sh
# Card t_aba998a6: remove the container of c2c-dco-run.sh and list anything left over from this card's probes.
export DOCKER_CONFIG=${TMPDIR:-/tmp}/no-docker-config
docker rm -f c2c-dco
echo "leftover containers (c2c-/sc-):"; docker ps -a --format '{{.Names}}' | grep -E '^(c2c|sc-)'
echo "leftover volumes (sc-):"; docker volume ls --format '{{.Name}}' | grep -E '^sc-'
exit 0
