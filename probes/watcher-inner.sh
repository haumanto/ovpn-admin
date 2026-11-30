#!/bin/sh
# Runs INSIDE a disposable container of the product image (see watcher-run.sh). The REAL setup/configure.sh runs with the real
# ovpn-ban.sh, ovpn-acl.sh, ovpn-ban-control.py, fail2ban, iptables and python3 of the image; only "openvpn" is a stub that prints its
# arguments and exits (so configure.sh reaches its last line). After it, the watcher it started is probed: processes, environment and
# hand-written requests through the queue directory, answered by the real rule script on the fixture of probes/acl_fixture.py.
#
# Scenarios (all set OVPN_TELEGRAM_ENABLED=false):
#   off           OVPN_BAN_ENABLED=false
#   on            bans on and required, healthy jail
#   onfail        bans on, OVPN_BAN_REQUIRED=true, fail2ban-server fails: the container must STOP (exit 1)
#   onfail-opt    bans on, OVPN_BAN_REQUIRED=false, fail2ban-server fails: the container continues without the ban engine
set -u
S=$1
OUT=/tmp/configure.out
CTL=/var/lib/ovpn-admin/control
ln -s /etc/openvpn/setup /opt/setup

cat >/usr/local/bin/openvpn <<'STUB'
#!/bin/sh
if [ "${1:-}" = "--genkey" ]; then exec /usr/sbin/openvpn "$@"; fi
printf 'OPENVPN-STUB-STARTED\n'
exit 0
STUB
chmod 0755 /usr/local/bin/openvpn

export OVPN_TELEGRAM_ENABLED=false
export OVPN_BAN_SWEEP_SECONDS=3
mkdir -p /etc/openvpn/easyrsa
# the fixture of the access list probes: users in a ccd directory, the manifest of the panel, a config the rule script accepts
python3 /probes/acl_fixture.py build /tmp/fx clean || exit 99
export OVPN_ACL_CONF=/tmp/fx/openvpn.conf

case "$S" in
  off | off-supervise) export OVPN_BAN_ENABLED=false ;;
  off-unguarded) export OVPN_BAN_ENABLED=false ;;
  on | on-supervise) export OVPN_BAN_ENABLED=true OVPN_BAN_REQUIRED=true ;;
  onfail | onfail-opt)
    # a jail that cannot start: fail2ban-server exits 1 at once (first in PATH)
    printf '%s\n' '#!/bin/sh' 'echo "stub fail2ban-server: refusing to start" >&2' 'exit 1' >/usr/local/bin/fail2ban-server
    chmod 0755 /usr/local/bin/fail2ban-server
    export OVPN_BAN_ENABLED=true
    if [ "$S" = "onfail" ]; then export OVPN_BAN_REQUIRED=true; else export OVPN_BAN_REQUIRED=false; fi
    ;;
  *) echo "unknown scenario $S" >&2; exit 64 ;;
esac

timeout 300 bash /etc/openvpn/setup/configure.sh >"$OUT" 2>&1
rc=$?
echo "=== scenario $S: configure.sh exit=$rc"
echo "--- configure.sh log, lines about the ban engine, the watcher and the stub"
grep -E '^(fail2ban:|ban control:|ERROR|WARNING|OPENVPN-STUB-STARTED|ovpn-ban-control:)|OVPN_BAN_REQUIRED|^#+$' "$OUT" | grep -v '^+' | cut -c1-260 || true

WPIDS=$(ps -o pid,args | awk '/[o]vpn-ban-control/ && !/awk/ {print $1}')
echo "--- watcher processes (ps): count=$(printf '%s' "$WPIDS" | grep -c .)"
ps -o pid,ppid,stat,args | grep -E '[o]vpn-ban-control|[f]ail2ban-server' | cut -c1-200 || echo "(none)"
if [ "$rc" != 0 ]; then
  echo "--- configure.sh stopped the container: no OpenVPN stub line above, no watcher started"
  exit 0
fi
WPID=$(printf '%s\n' "$WPIDS" | head -n 1)
if [ -z "$WPID" ]; then echo "NO WATCHER RUNNING"; exit 1; fi
echo "--- watcher environment (pid $WPID)"
tr '\0' '\n' </proc/"$WPID"/environ | grep -E '^OVPN_(BAN_CONTROL_BANS|TELEGRAM_ENABLED|ACL_TOOL)=' | sort
echo "--- iptables before any request"
iptables -S | grep -iE 'ovpn-ban|OVPN_BAN|f2b' || echo "(no ban chain, no ban jump)"

case "$S" in
  *-supervise)
    # the supervisor: kill -9 the watcher and wait for the next check of the supervisor (OVPN_BAN_SWEEP_SECONDS=3 below)
    kill -9 "$WPID"
    sleep 9
    NEW=$(ps -o pid,args | awk '/[o]vpn-ban-control/ && !/awk/ {print $1}')
    echo "--- after kill -9 of watcher $WPID and 9 s: watcher pid(s) now: $NEW (count $(printf '%s' "$NEW" | grep -c .))"
    echo "--- supervisor messages in the log"
    grep -E 'ERROR: the ban control watcher|ovpn-ban-control: watching' "$OUT" | cut -c1-220
    python3 /probes/watcher-req.py $CTL req-after-restart '{"action":"acl-sync","serial":1}' || true
    exit 0
    ;;
esac
if [ "$S" = "off-unguarded" ]; then
  # NOT the product: the watcher restarted WITHOUT the switch (OVPN_BAN_CONTROL_BANS=true), to show what the ban engine would do behind a watcher that
  # always serves bans while OVPN_BAN_ENABLED=false (the tools and state are the ones configure.sh set up)
  python3 /probes/watcher-restart-env.py "$WPID" OVPN_BAN_CONTROL_BANS=true
  python3 /probes/watcher-req.py $CTL req-ban-unguarded '{"action":"ban","ip":"198.51.100.77","reason":"probe","force":true,"minutes":5}' || true
  echo "--- iptables after the ban request of the UNGUARDED watcher"
  iptables -S | grep -iE 'ovpn-ban|OVPN_BAN|f2b' || echo "(no ban chain, no ban jump)"
  echo "--- bans.tsv"
  cat /var/lib/ovpn-admin/bans.tsv 2>&1 | head -5
  exit 0
fi

# the panel publishes its manifest and the users: put the fixture ccd where the rule script reads it (OVPN_ACL_CCD default /etc/openvpn/ccd)
cp -a /tmp/fx/ccd/. /etc/openvpn/ccd/
echo "--- requests (hand-written, through $CTL)"
R=/probes/watcher-req.py
python3 $R $CTL req-sync-all '{"action":"acl-sync","serial":1}' || true
python3 $R $CTL req-hold '{"action":"acl-hold","user":"carol","change":"chg1","addrs":["172.16.100.210"],"serial":1}' || true
python3 $R $CTL req-sync '{"action":"acl-sync","user":"carol","serial":1}' || true
python3 $R $CTL req-release '{"action":"acl-release","user":"carol","change":"chg1","serial":1}' || true
echo "--- ban and unban requests (a ban address that the guard accepts, forced)"
python3 $R $CTL req-ban '{"action":"ban","ip":"198.51.100.77","reason":"probe","force":true,"minutes":5}' || true
python3 $R $CTL req-unban '{"action":"unban","ip":"198.51.100.77"}' || true
echo "--- a ban request with a bad shape (the refusal is the old one, in both modes)"
python3 $R $CTL req-bad '{"action":"ban"}' || true
echo "--- iptables after the requests: ban chains"
iptables -S | grep -iE 'ovpn-ban|OVPN_BAN|f2b' || echo "(no ban chain, no ban jump)"
echo "--- watcher still one process, still alive: $(ps -o args | grep -c '[o]vpn-ban-control')"
echo "--- watcher log lines in configure.out (its stderr)"
grep -E '^ovpn-ban-control:' "$OUT" | cut -c1-200 || true
exit 0
