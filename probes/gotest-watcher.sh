#!/bin/sh
# Run selected Go tests of the repo in golang:1.26-alpine (bash and python3 installed), plus gofmt and go vet.
# Usage: sh probes/gotest-watcher.sh '<go test -run regex>'
REPO=$(cd "$(dirname "$0")/.." && pwd)
docker run --rm -v "$REPO:/src" -v /home/hermes/.hermes/scratch/gomod:/go/pkg/mod -v /home/hermes/.hermes/scratch/gobuild:/root/.cache/go-build -w /src -e GOFLAGS=-mod=mod golang:1.26-alpine sh -c "apk add --no-cache bash python3 >/dev/null 2>&1; echo gofmt-list: \$(gofmt -l ban_control_nobans_test.go); go vet . && echo VET-OK; go test -count=1 -v -run '$1' . 2>&1 | grep -v '^time=' | grep -E '^(=== RUN|--- |PASS|FAIL|ok|panic)|_test.go' | grep -v '=== RUN' | tail -80"
