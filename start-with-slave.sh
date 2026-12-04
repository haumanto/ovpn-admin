#!/usr/bin/env bash

# See start.sh about 'docker compose' (plugin) vs. standalone 'docker-compose'
# The master starts with the sync proxy as a second file: without it a slave cannot sync (the master answers 426 to a plain
# request from the Docker bridge). It needs OVPN_MASTER_TOKEN, OVPN_SYNC_PROXY_CONF and OVPN_SYNC_TLS_DIR, see
# docker-compose.sync-proxy.yaml. The slave also needs OVPN_MASTER_HOST, see docker-compose-slave.yaml.
docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml up -d --build
docker compose -p openvpn-slave -f docker-compose-slave.yaml up -d
