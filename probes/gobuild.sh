#!/bin/sh
# Build, vet and format check of the tree in /home/hermes/projects/ovpn-admin inside golang:1.26-alpine (the host has no go).
# Usage: sh probes/gobuild.sh
export DOCKER_CONFIG=/home/hermes/.hermes/profiles/conductor/cache/scratch/no-docker-config
docker run --rm -v /home/hermes/projects/ovpn-admin:/src -v /home/hermes/.hermes/scratch/gomod:/go/pkg/mod -v /home/hermes/.hermes/scratch/gobuild:/root/.cache/go-build -w /src -e GOFLAGS=-mod=mod golang:1.26-alpine sh -c 'go build ./... ; echo "go build exit=$?"; go vet . ; echo "go vet exit=$?"; echo "gofmt -l:"; gofmt -l *.go'
