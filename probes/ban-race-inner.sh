#!/bin/sh
# Runs INSIDE a disposable container of the product image (see ban-lifecycle-run.sh): installs the fault shim and runs the race probe.
# usage: ban-race-inner.sh new|base [scenario ...]    new = /opt/setup (the repo), base = /opt/setup-base (the commit to compare with)
set -u
which=$1
shift
case "$which" in
  new) dir=/opt/setup ;;
  base) dir=/opt/setup-base ;;
  *) echo "usage: $0 new|base [scenario ...]" >&2; exit 2 ;;
esac
mkdir -p /fixture /usr/local/sbin
cp /probes/ban-race-ipt.sh /usr/local/sbin/race-iptables
chmod 0755 /usr/local/sbin/race-iptables
exec python3 /probes/ban-race.py "$which:$(sha256sum "$dir/ovpn-ban.sh" | cut -c1-12)" "$dir" "$@"
