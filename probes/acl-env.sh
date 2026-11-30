#!/bin/sh
# Common setup for the probes that run INSIDE the disposable container (see in-container.sh). Source it: . /probes/acl-env.sh
T=/tmp/t
export OVPN_ACL_DIR=/run/ovpn-acl
export OVPN_ACL_CCD=$T/ccd
export OVPN_ACL_CONF=$T/openvpn.conf
export OVPN_ACL_QUEUE_DIR=$T/control
export OVPN_AUDIT_LOG=$T/audit.tsv
export OVPN_SERVER_NET=172.16.100.0
export OVPN_SERVER_MASK=255.255.255.0
ACL=/opt/setup/ovpn-acl.sh
HOOK=/opt/setup/client-connect.sh
IPT=${OVPN_IPTABLES_BIN:-iptables}
IPT6=${OVPN_IP6TABLES_BIN:-ip6tables}
REAL4=/usr/sbin/iptables
REAL6=/usr/sbin/ip6tables

# scenario NAME: a fresh fixture. rules6 = IPv6 pool on, rules4 = no IPv6 pool, clean = no list at all
scenario() {
  # a clean firewall first: the OVPN_ACL chains and whatever earlier scenarios left in FORWARD
  for fr_t in "$REAL4" "$REAL6"; do
    "$fr_t" -w 5 -F; "$fr_t" -w 5 -X
  done
  rm -rf "$T" "$OVPN_ACL_DIR"
  mkdir -p "$T" "$OVPN_ACL_DIR"
  case "$1" in
    *6) export OVPN_SERVER_NET6=fd00:16:100::/64 ;;
    *) export OVPN_SERVER_NET6= ;;
  esac
  python3 /probes/acl_fixture.py build "$T" "$1" || exit 99
  cp "$T/launch.src" "$OVPN_ACL_DIR/launch"
}

# kernel: the rules of this feature as the kernel prints them (always through the real binaries)
kernel() {
  echo "--- iptables -S (FORWARD and the OVPN_ACL chains)"
  "$REAL4" -w 5 -S | grep -E 'OVPN_ACL|^-P FORWARD|^-A FORWARD' || echo "(none)"
  echo "--- ip6tables -S (FORWARD and the OVPN_ACL chains)"
  "$REAL6" -w 5 -S | grep -E 'OVPN_ACL|^-P FORWARD|^-A FORWARD' || echo "(none)"
}

state() {
  echo "--- ready"; cat "$OVPN_ACL_DIR/ready" 2>&1
  echo "--- ls -l $OVPN_ACL_DIR"; ls -lA "$OVPN_ACL_DIR"
}

# fwsetup: wrappers that log every firewall call and can be told to fail (touch /tmp/fw/fail-test-<tool>-restore or
# /tmp/fw/fail-commit-<tool>-restore). The wrappers exec the real binaries. Sets OVPN_IPTABLES_BIN and OVPN_IP6TABLES_BIN.
fwsetup() {
  mkdir -p /tmp/fw
  printf '%s\n' '#!/bin/sh' \
    'b=$(basename "$0")' \
    'echo "$b $*" >>/tmp/fw/calls.log' \
    'case "$b" in' \
    '  *-restore)' \
    '    cat >"/tmp/fw/in.$b"' \
    '    { echo "== $b $*"; cat "/tmp/fw/in.$b"; } >>/tmp/fw/restore.log' \
    '    case " $* " in' \
    '      *" --test "*) [ -e "/tmp/fw/fail-test-$b" ] && { echo "forced failure of --test" >&2; exit 1; } ;;' \
    '      *) [ -e "/tmp/fw/fail-commit-$b" ] && { echo "forced failure of the commit" >&2; exit 1; } ;;' \
    '    esac' \
    '    exec "/usr/sbin/$b" "$@" <"/tmp/fw/in.$b" ;;' \
    '  *) exec "/usr/sbin/$b" "$@" ;;' \
    'esac' >/tmp/fw/wrap
  chmod 0755 /tmp/fw/wrap
  for n in iptables iptables-restore ip6tables ip6tables-restore; do ln -sf /tmp/fw/wrap "/tmp/fw/$n"; done
  rm -f /tmp/fw/calls.log /tmp/fw/restore.log /tmp/fw/fail-*
  : >/tmp/fw/calls.log
  export OVPN_IPTABLES_BIN=/tmp/fw/iptables OVPN_IP6TABLES_BIN=/tmp/fw/ip6tables
}

# hookrun NAME V4 V6 [env...]: the hook as nobody; sets rc, err
hookrun() {
  hr_n=$1; hr_4=$2; hr_6=$3; shift 3
  mkdir -p /tmp/audit; chown 65534:65534 /tmp/audit; : >/tmp/audit/audit.tsv; chown 65534:65534 /tmp/audit/audit.tsv
  mkdir -p /tmp/hookdir; cp /opt/setup/client-connect.sh /opt/setup/audit.sh /tmp/hookdir/; chmod 0755 /tmp/hookdir /tmp/hookdir/*.sh
  err=$(env -i PATH="$PATH" common_name="$hr_n" ifconfig_pool_remote_ip="$hr_4" ifconfig_pool_remote_ip6="$hr_6" \
    OVPN_ACL_DIR="$OVPN_ACL_DIR" OVPN_ACL_CCD="$OVPN_ACL_CCD" OVPN_AUDIT_LOG=/tmp/audit/audit.tsv "$@" \
    su -s /bin/sh nobody -c "sh /tmp/hookdir/client-connect.sh" 2>&1 >/dev/null)
  rc=$?
}

# readyfield KEY: one field of ready
readyfield() { sed -n "s/^$1=//p" "$OVPN_ACL_DIR/ready" 2>/dev/null; }

# PASS/FAIL accounting: ok LABEL CONDITION-RESULT(0 = pass)
FAILS=0
verdict() { # verdict LABEL STATUS
  if [ "$2" = 0 ]; then echo "PASS  $1"; else echo "FAIL  $1"; FAILS=$((FAILS + 1)); fi
}
