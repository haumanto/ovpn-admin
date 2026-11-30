#!/bin/sh
# Run selected Go tests of /home/hermes/projects/ovpn-admin in golang:1.26-alpine (bash and python3 installed).
# Usage: sh probes/gotest.sh '<go test -run regex>'
export DOCKER_CONFIG=/home/hermes/.hermes/profiles/conductor/cache/scratch/no-docker-config
docker run --rm -v /home/hermes/projects/ovpn-admin:/src -v /home/hermes/.hermes/scratch/gomod:/go/pkg/mod -v /home/hermes/.hermes/scratch/gobuild:/root/.cache/go-build -w /src -e GOFLAGS=-mod=mod golang:1.26-alpine sh -c "apk add --no-cache bash python3 >/dev/null 2>&1; go vet . && go test -count=1 -v -run '$1' . 2>&1 | grep -v '^time=' | tail -150"
