#!/bin/sh
# Runs INSIDE a disposable container of the product image (see watcher-chart-run.sh): the rendered chart entrypoint with the real
# ovpn-pool.sh, ovpn-acl.sh, ovpn-ban-control.py, iptables and python3 of the image. PKI files are placeholders, "openvpn" is a stub that
# exits (so the entrypoint reaches its last line), and the chart's /usr/local/sbin is NOT populated (compose installs the tools there, the chart does not).
set -u
OUT=/tmp/entrypoint.out
CTL=/var/lib/ovpn-admin/control
ln -s /etc/openvpn/setup /opt/setup

cat >/usr/local/bin/openvpn <<'STUB'
#!/bin/sh
printf 'OPENVPN-STUB-STARTED\n'
exit 0
STUB
chmod 0755 /usr/local/bin/openvpn

python3 /probes/acl_fixture.py build /tmp/fx clean || exit 99
export OVPN_ACL_CONF=/tmp/fx/openvpn.conf
cp /rendered/openvpn.conf /etc/openvpn/openvpn.conf
mkdir -p /etc/openvpn/ccd /etc/openvpn/certs/pki/private /etc/openvpn/certs/pki/issued
for f in ca.crt private/server.key issued/server.crt ta.key dh.pem crl.pem; do : >"/etc/openvpn/certs/pki/$f"; done

timeout 120 sh /rendered/entrypoint.sh >"$OUT" 2>&1
rc=$?
echo "=== chart entrypoint exit=$rc"
echo "--- log lines about the access list, in order"
grep -nE '^(access list:|OPENVPN-STUB-STARTED|ERROR|WARNING|ovpn-ban-control:)' "$OUT" | cut -c1-240
echo "--- the tool path: the chart installs nothing in /usr/local/sbin, the watcher is told the image path"
ls -l /usr/local/sbin/ovpn-acl.sh 2>&1 | cut -c1-200
ls -l /etc/openvpn/setup/ovpn-acl.sh | cut -c1-200
WPIDS=$(ps -o pid,args | awk '/[o]vpn-ban-control.py/ && !/awk/ {print $1}')
echo "--- watcher processes (ps): count=$(printf '%s' "$WPIDS" | grep -c .)"
ps -o pid,ppid,stat,args | grep -E '[o]vpn-ban-control|sleep 2' | cut -c1-200
WPID=$(printf '%s\n' "$WPIDS" | head -n 1)
if [ -z "$WPID" ]; then echo "NO WATCHER RUNNING"; exit 1; fi
echo "--- watcher environment (pid $WPID)"
tr '\0' '\n' </proc/"$WPID"/environ | grep -E '^OVPN_(BAN_CONTROL_BANS|ACL_TOOL|ACL_QUEUE_DIR)=' | sort
echo "--- queue directory"
ls -ld "$CTL"

cp -a /tmp/fx/ccd/. /etc/openvpn/ccd/
echo "--- requests (hand-written, through $CTL)"
R=/probes/watcher-req.py
python3 $R $CTL req-sync-all '{"action":"acl-sync","serial":1}' || true
python3 $R $CTL req-hold '{"action":"acl-hold","user":"carol","change":"chg1","addrs":["172.16.100.210"],"serial":1}' || true
python3 $R $CTL req-sync '{"action":"acl-sync","user":"carol","serial":1}' || true
python3 $R $CTL req-release '{"action":"acl-release","user":"carol","change":"chg1","serial":1}' || true
python3 $R $CTL req-ban '{"action":"ban","ip":"198.51.100.77","reason":"probe","force":true,"minutes":5}' || true
echo "--- iptables: no ban chain"
iptables -S | grep -iE 'ovpn-ban|OVPN_BAN|f2b' || echo "(no ban chain, no ban jump)"

echo "--- the restart loop: kill -9 the watcher, look 4 s later"
kill -9 "$WPID"
sleep 4
NEW=$(ps -o pid,args | awk '/[o]vpn-ban-control.py/ && !/awk/ {print $1}')
echo "watcher pid(s) now: $NEW (count $(printf '%s' "$NEW" | grep -c .))"
grep -E '^ERROR: the access list watcher exited' "$OUT" | cut -c1-200
python3 $R $CTL req-after-restart '{"action":"acl-sync","serial":1}' || true
exit 0
