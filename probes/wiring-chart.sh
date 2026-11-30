#!/bin/sh
# Runs inside the container (see wiring-chart-run.sh): the rendered chart entrypoint with the real ovpn-pool.sh, ovpn-acl.sh, iptables and
# python3 of the product image. The six PKI files that the entrypoint waits for are placeholders and "openvpn" is a stub that prints the
# arguments it was started with. The rendered openvpn.conf is put where the chart mounts it.
set -u
EXTRA=${1:-}
OUT=/tmp/entrypoint.out

cat >/usr/local/bin/openvpn <<'STUB'
#!/bin/sh
i=0
for a in "$@"; do
  printf 'OPENVPN-ARG[%s]=%s\n' "$i" "$a"
  i=$((i + 1))
done
printf 'OPENVPN-COMMAND-LINE: openvpn'
for a in "$@"; do printf ' %s' "$a"; done
printf '\n'
exit 0
STUB
chmod 0755 /usr/local/bin/openvpn

cp /rendered/openvpn.conf /etc/openvpn/openvpn.conf
mkdir -p /etc/openvpn/ccd /etc/openvpn/certs/pki/private /etc/openvpn/certs/pki/issued
for f in ca.crt private/server.key issued/server.crt ta.key dh.pem crl.pem; do : >"/etc/openvpn/certs/pki/$f"; done
[ "$EXTRA" = "acl4" ] && mkdir -p /run/ovpn-acl/ready/x

timeout 120 sh /rendered/entrypoint.sh >"$OUT" 2>&1
rc=$?
echo "=== chart entrypoint exit=$rc"
echo "--- lines of interest, in log order (log line number, text)"
grep -nE '^(address plan:|access list:|OPENVPN-COMMAND-LINE|ERROR|WARNING|ovpn-acl|ovpn-pool)|^\+ (openvpn|sh /etc/openvpn/setup/ovpn-acl.sh sync --boot|sh /etc/openvpn/setup/ovpn-pool.sh)|^\+\+ sh /etc/openvpn/setup/ovpn-pool.sh|^\+ wait_file|^wait ' "$OUT" | cut -c1-330
echo "--- every OPENVPN-ARG"
grep -E '^OPENVPN-ARG' "$OUT" || true
echo "--- launch file"
if [ -f /run/ovpn-acl/launch ]; then cat /run/ovpn-acl/launch; ls -l /run/ovpn-acl/launch; else echo "(none)"; fi
echo "--- queue directory /var/lib/ovpn-admin/control (the chart does not mount one yet)"
ls -la /var/lib/ovpn-admin/control 2>&1 || true
echo "--- iptables nat POSTROUTING"
iptables -t nat -S POSTROUTING 2>&1 || true
echo "--- does the rule script agree that launch and the config file fit the plan? (extra sync with a scratch queue directory, the chart has none yet)"
mkdir -p /tmp/q && chmod 0700 /tmp/q
# the entrypoint exported these for its children; this separate run needs the same values (the watcher of a later card gets them by inheritance)
eval "$(grep -E '^export OVPN_(SERVER_NET|SERVER_MASK|SERVER_NET6|POOL_RANGE)=' /rendered/entrypoint.sh)"
OVPN_ACL_QUEUE_DIR=/tmp/q sh /etc/openvpn/setup/ovpn-acl.sh sync 2>&1 | cut -c1-200
tail -n 3 /tmp/q/address-plan 2>&1 || true
cat /tmp/q/acl-capability 2>&1 || true
exit 0
