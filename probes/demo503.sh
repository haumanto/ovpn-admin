#!/bin/sh
# Run the 503 demonstration of the change protocol in golang:1.26-alpine. Usage: sh probes/demo503.sh
export DOCKER_CONFIG=/home/hermes/.hermes/profiles/conductor/cache/scratch/no-docker-config
docker run --rm -v /home/hermes/projects/ovpn-admin:/src -v /home/hermes/.hermes/scratch/gomod:/go/pkg/mod -v /home/hermes/.hermes/scratch/gobuild:/root/.cache/go-build -w /src -e GOFLAGS=-mod=mod golang:1.26-alpine sh -c 'apk add --no-cache python3 >/dev/null 2>&1; sh /src/probes/demo503_inside.sh'
