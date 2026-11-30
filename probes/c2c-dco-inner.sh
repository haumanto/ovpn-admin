#!/bin/sh
# Runs INSIDE the VPN container (card t_aba998a6, started by c2c-dco-run.sh): the RENDERED chart entrypoint and openvpn.conf with the
# REAL openvpn binary of the product image (no stub) and a throwaway PKI made here with openssl. Nothing in the rendered files is edited.
set -u
ln -s /etc/openvpn/setup /opt/setup
command -v openssl >/dev/null 2>&1 || { echo "NO-OPENSSL in the image"; exit 9; }
P=/etc/openvpn/certs/pki
mkdir -p $P/private $P/issued /tmp/ca /etc/openvpn/ccd
cd /tmp/ca
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out $P/ca.crt -subj /CN=throwaway-ca -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout $P/private/server.key -out server.csr -subj /CN=server >/dev/null 2>&1
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >srv.ext
openssl x509 -req -in server.csr -CA $P/ca.crt -CAkey ca.key -CAcreateserial -out $P/issued/server.crt -days 2 -extfile srv.ext >/dev/null 2>&1
openssl dhparam -dsaparam -out $P/dh.pem 2048 >/dev/null 2>&1
: >index.txt; echo 01 >crlnumber
printf '[ca]\ndefault_ca=c\n[c]\ndatabase=/tmp/ca/index.txt\ncrlnumber=/tmp/ca/crlnumber\ndefault_md=sha256\ndefault_crl_days=2\nprivate_key=/tmp/ca/ca.key\ncertificate=%s/ca.crt\n' "$P" >ca.cnf
openssl ca -gencrl -config ca.cnf -out $P/crl.pem >/dev/null 2>&1
openvpn --genkey tls-auth $P/ta.key >/dev/null 2>&1 || openvpn --genkey secret $P/ta.key
ls -l $P $P/private $P/issued | cut -c1-120
cp /rendered/openvpn.conf /etc/openvpn/openvpn.conf
chown -R nobody:nogroup /etc/openvpn/ccd 2>/dev/null
exec sh /rendered/entrypoint.sh
