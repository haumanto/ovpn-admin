#!/usr/bin/env bash
# The container side of probes/rootca-o1.sh, run in the openvpn image with no network. usage:
#   rootca-o1-inner.sh client USER CAFILE   a client certificate, its tls-crypt-v2 key and a config with <ca> = CAFILE, in clients/USER
#   rootca-o1-inner.sh installed            what the installer left: the journal, the CA file, the bundle, an encrypted key under pki/
#   rootca-o1-inner.sh revoke USER...       revoke by the issuing CA, then gen-crl
#   rootca-o1-inner.sh rootrevoke           the root (a copy of /root-ca, read-only) revokes the issuing certificate; its CRL into pki/
set -u
cd /etc/openvpn/easyrsa || exit 1
case ${1:-} in
  client)
    u=$2 ca=$3
    easyrsa --batch build-client-full "$u" nopass >/dev/null 2>&1 || { echo "build-client-full $u failed"; exit 1; }
    mkdir -p "clients/$u"
    openvpn --tls-crypt-v2 pki/tls-crypt-v2-server.key --genkey tls-crypt-v2-client "clients/$u/$u.tc2" >/dev/null 2>&1 || { echo "tls-crypt-v2 key of $u failed"; exit 1; }
    cp "$ca" "clients/$u/ca.crt" && cp "pki/issued/$u.crt" "pki/private/$u.key" "clients/$u/" || exit 1
    printf 'client\nnobind\ndev tun\nproto tcp\nremote 127.0.0.1 1194\nverb 3\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nauth SHA256\ntls-client\nremote-cert-tls server\nca /cfg/ca.crt\ncert /cfg/%s.crt\nkey /cfg/%s.key\ntls-crypt-v2 /cfg/%s.tc2\nconnect-retry 2 2\n' "$u" "$u" "$u" >"clients/$u/$u.conf"
    printf '%s: <ca> = %s; AKI %s\n' "$u" "$ca" "$(openssl x509 -in "pki/issued/$u.crt" -noout -ext authorityKeyIdentifier | tail -n +2 | tr -d ' \n')"
    ;;
  installed)
    for f in root-install.journal root-install.tmp; do [ -e "$f" ] && echo "left over: $f"; done
    cd pki || exit 1
    printf 'ca-chain.crt subjects: %s\n' "$(openssl crl2pkcs7 -nocrl -certfile ca-chain.crt | openssl pkcs7 -print_certs -noout | grep subject | tr '\n' ' ')"
    cat root-ca.crt legacy-ca.crt | cmp -s - ca-chain.crt && echo "ca-chain.crt == root-ca.crt + legacy-ca.crt"
    printf 'crl-bundle.pem: %s CRLs; server-chain.crt == ca.crt: %s; files under pki/ holding an encrypted private key: %s\n' \
      "$(grep -c 'BEGIN X509 CRL' crl-bundle.pem)" "$(cmp -s server-chain.crt ca.crt && echo yes || echo no)" "$(grep -rl 'ENCRYPTED PRIVATE KEY' . | wc -l)"
    ;;
  revoke)
    shift
    for u in "$@"; do
      out=$(easyrsa --batch revoke "$u" 2>&1) || { echo "revoke $u failed: $(printf '%s' "$out" | tail -2)"; exit 1; }
      echo "revoked $u"
    done
    if ! easyrsa gen-crl >/dev/null 2>&1 || ! chmod 644 pki/crl.pem; then echo "gen-crl failed"; exit 1; fi
    ;;
  rootrevoke)
    want=$(openssl x509 -in pki/ca.crt -noout -serial | cut -d= -f2)
    cp -a /root-ca/pki /out/pki || exit 1
    n=""
    for f in /out/pki/issued/issuing-*.crt; do
      s=$(openssl x509 -in "$f" -noout -serial | cut -d= -f2)
      [ "${s^^}" = "${want^^}" ] && n=$(basename "$f" .crt)
    done
    [ -n "$n" ] || { echo "the root has no issued certificate with serial $want"; exit 1; }
    easyrsa --batch --pki=/out/pki revoke "$n" keyCompromise >/dev/null 2>&1 || { echo "the root's revoke failed"; exit 1; }
    EASYRSA_CRL_DAYS=1095 easyrsa --batch --pki=/out/pki gen-crl >/dev/null 2>&1 || { echo "the root's gen-crl failed"; exit 1; }
    cp /out/pki/crl.pem pki/.root-crl.new && chmod 644 pki/.root-crl.new && mv -f pki/.root-crl.new pki/root-crl.pem || exit 1
    echo "the root revoked $n (serial $want); pki/root-crl.pem lists $(openssl crl -in pki/root-crl.pem -noout -text | grep -c 'Serial Number') certificate(s)"
    ;;
  *) echo "usage: rootca-o1-inner.sh client|installed|revoke|rootrevoke"; exit 2 ;;
esac
