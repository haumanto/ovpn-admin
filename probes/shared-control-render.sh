#!/usr/bin/env sh
# Card t_0d2b8b7a. Renders the chart (helm in a container, throwaway credentials) and prints the lines that must name ONE queue path:
# the panel's --state.dir, the "control" volume mount of both containers, and the watcher directory of the VPN entrypoint.
# Fails (exit 1) when any of them is missing or when a second, different queue path is present.
# usage: sh probes/shared-control-render.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${TMPDIR:-/tmp}/shared-control-render.yaml
sh "$HERE/wiring-helm.sh" "$OUT" --set ingress.basicAuth.user=tu --set ingress.basicAuth.password=tp123456 || { cat "$OUT.err"; exit 2; }
rc=0
echo "--- panel container: state dir flag"
grep -n -- '--state.dir' "$OUT" || rc=1
echo "--- volumeMounts named control (both containers) with their mountPath"
grep -n -A1 -- '- name: control' "$OUT" || rc=1
echo "--- volumes: control"
grep -n -B1 -A1 -- '^      - name: control' "$OUT" || rc=1
echo "--- VPN entrypoint: watcher directory, queue variable, watcher command"
grep -nE "ovpn_watcher_dir=|OVPN_ACL_QUEUE_DIR=|ovpn-ban-control.py" "$OUT" | cut -c1-230 || rc=1
echo "--- every occurrence of /var/lib/ovpn-admin in the manifest (must all be the one tree)"
grep -n '/var/lib/ovpn-admin' "$OUT" | cut -c1-200
echo "--- distinct paths that start with /var/lib/ovpn-admin"
grep -o "/var/lib/ovpn-admin[A-Za-z0-9_./-]*" "$OUT" | sort | uniq -c
n=$(grep -o "/var/lib/ovpn-admin[A-Za-z0-9_./-]*" "$OUT" | sort -u | grep -vc -x -e '/var/lib/ovpn-admin' -e '/var/lib/ovpn-admin/control')
[ "$n" = 0 ] || { echo "UNEXPECTED second path"; rc=1; }
echo "render probe exit=$rc"
exit $rc
