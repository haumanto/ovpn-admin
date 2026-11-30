#!/bin/sh
# Mutation check of TestWatcherNoBans_*: a scratch COPY of the repo (the checkout is never touched) in which the watcher ignores
# OVPN_BAN_CONTROL_BANS (bans is always true). The test of the "false" case must FAIL there. usage: sh probes/mutate-nobans.sh
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=${TMPDIR:-/tmp}/mutate-nobans
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$REPO" && tar --exclude=.git --exclude=node_modules --exclude=bin --exclude=ovpn-admin -cf - .) | tar -xf - -C "$WORK"
sed -i 's/^    bans = os.environ.get("OVPN_BAN_CONTROL_BANS", "true").strip().lower() != "false"$/    bans = True  # MUTANT/' "$WORK/setup/ovpn-ban-control.py"
grep -n 'MUTANT' "$WORK/setup/ovpn-ban-control.py" || { echo "mutation did not apply"; exit 99; }
docker run --rm -v "$WORK:/src" -v /home/hermes/.hermes/scratch/gomod:/go/pkg/mod -v /home/hermes/.hermes/scratch/gobuild:/root/.cache/go-build -w /src -e GOFLAGS=-mod=mod golang:1.26-alpine sh -c "apk add --no-cache bash python3 >/dev/null 2>&1; go test -count=1 -v -run 'TestWatcherNoBans' . 2>&1 | grep -v '^time=' | grep -E '(^|\s)(--- |PASS|FAIL|ok)|_test.go' | head -30"
