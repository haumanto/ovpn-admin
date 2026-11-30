#!/bin/sh
# Real demonstration, run inside golang:1.26-alpine by probes/demo503.sh: build the panel, start it
# (master, --ccd, a state directory, NO rule script and NO watcher anywhere), and save a first access list for alice.
# Expected: HTTP 503 with Saved/Enforcement fields, never 200.
set -u
cd /src
go build -o /tmp/ovpn-admin-demo . || exit 1
D=/tmp/demo
mkdir -p $D/ccd $D/easyrsa/pki $D/state
printf 'V\t351231235959Z\t\t01\tunknown\t/CN=alice\n' > $D/easyrsa/pki/index.txt
FLAGS="--ccd --ccd.path=$D/ccd --easyrsa.path=$D/easyrsa --state.dir=$D/state --listen.port=18080 --audit.path=$D/audit.tsv --log.level=info --basic.username=demo --basic.password=demo-password"
BODY='{"User":"alice","ClientAddress":"172.16.100.200"}'
LISTBODY='{"User":"alice","ClientAddress":"172.16.100.200","AccessList":[{"Network":"10.0.5.0/24","Description":"office"}]}'

echo "=== A. a state directory, queue directory made by nobody: no VPN container, so no ovpn-acl.sh and no watcher"
/tmp/ovpn-admin-demo $FLAGS > $D/panel.log 2>&1 &
PID=$!
for i in $(seq 1 120); do python3 /src/probes/demo_post.py 18080 '{}' >/dev/null 2>&1 && break; sleep 1; done
echo "--- POST an access list (needs the server's address plan, which only ovpn-acl.sh publishes): refused before anything is written"
python3 /src/probes/demo_post.py 18080 "$LISTBODY"
echo "--- POST /api/user/ccd/apply: a new fixed address for alice (the policy block changes, so the change protocol runs)"
python3 /src/probes/demo_post.py 18080 "$BODY"
echo "--- the ccd file after the answer:"; ls -l $D/ccd
echo "--- the journal after the answer:"; ls -l $D/state/acl-journal 2>&1; cat $D/state/acl-journal/alice.json 2>&1; echo
echo "--- panel log:"; tail -15 $D/panel.log
kill $PID 2>/dev/null; wait $PID 2>/dev/null

echo
echo "=== B. the queue directory exists (the VPN container made it) but nothing answers in it"
rm -rf $D/ccd/* $D/state/acl-journal $D/ccd/+ovpn-acl-manifest
mkdir -p $D/state/control && chmod 700 $D/state/control
/tmp/ovpn-admin-demo $FLAGS > $D/panel.log 2>&1 &
PID=$!
for i in $(seq 1 120); do python3 /src/probes/demo_post.py 18080 '{}' >/dev/null 2>&1 && break; sleep 1; done
echo "--- POST /api/user/ccd/apply"
python3 /src/probes/demo_post.py 18080 "$BODY"
echo "--- the ccd file after the answer:"; ls -l $D/ccd
echo "--- panel log (acl lines):"; grep -i 'acl\|modifyCcd' $D/panel.log | tail -5
kill $PID 2>/dev/null; wait $PID 2>/dev/null
