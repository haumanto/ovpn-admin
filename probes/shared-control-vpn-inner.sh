#!/bin/sh
# Runs INSIDE the VPN container (card t_0d2b8b7a, started by shared-control-run.sh): the RENDERED chart entrypoint with the real image tools.
# PKI files are placeholders, "openvpn" is a stub that sleeps (so the container stays up and the watcher keeps running), and the rule
# script reads the RENDERED openvpn.conf (the chart's own), not a fixture. Volumes are mounted by the driver as the chart mounts them.
set -u
ln -s /etc/openvpn/setup /opt/setup
cat >/usr/local/bin/openvpn <<'STUB'
#!/bin/sh
printf 'OPENVPN-STUB-STARTED\n'
exec sleep 86400
STUB
chmod 0755 /usr/local/bin/openvpn
cp /rendered/openvpn.conf /etc/openvpn/openvpn.conf
mkdir -p /etc/openvpn/certs/pki/private /etc/openvpn/certs/pki/issued
for f in ca.crt private/server.key issued/server.crt ta.key dh.pem crl.pem; do : >"/etc/openvpn/certs/pki/$f"; done
export OVPN_ACL_CONF=/etc/openvpn/openvpn.conf
exec sh /rendered/entrypoint.sh
