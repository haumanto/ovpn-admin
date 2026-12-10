#!/usr/bin/env bash
# v0.6.0, the offline root: O1 (existing clients keep working), measured on the real daemon. A v0.5.1 install upgraded in place to a root,
# then the start of this tree over that PKI, with real OpenVPN servers and clients. Measurement only; nothing in the repository is changed.
#
#   WORK=<empty dir> IMG=<openvpn image> [IMG_B=<second openvpn image>] bash probes/rootca-o1.sh
#
#   1. old:     the v0.5.1 start (setup/ of v0.5.1, git ref V051, default ffd13bf) makes the PKI; olduser and oldrev are issued with
#               <ca> = the v0.5.1 self-signed ca.crt; olduser connects (3 pings).
#   2. root:    the panel binary of this tree (built here from HEAD) runs --root-request; setup/root-ceremony.sh init and sign, with no
#               network, the root on a directory of its own (never under pki/); --root-install with the fingerprint.
#   3. clients: newuser and newrev issued after the root (key-only AKI, D4), <ca> = pki/root-ca.crt (D5); oldrev and newrev revoked by the
#               issuing CA; gen-crl. Done in IMG, whose easy-rsa must revoke a key-only certificate (3.2.5 or later).
#   4. for IMG and IMG_B: this tree's setup/ starts OpenVPN over a copy of the upgraded PKI; the four clients connect with the same image.
#      Pass: olduser and newuser tunnel up with 3 of 3 pings; oldrev and newrev refused with "certificate revoked".
#   5. root revocation, per image: the root revokes the issuing certificate; the running server (it reads the CRL at every connection),
#      then a new start over the same files.
# Every container is started with --rm, --init and "timeout -s KILL", so it ends by itself; this script stops or removes no container.
# The test passphrase below protects a throwaway root and is not a secret.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to an empty directory}
IMG=${IMG:?set IMG to the openvpn image (easy-rsa 3.2.5 or later)}
IMG_B=${IMG_B:-}
V051=${V051:-ffd13bf}
GO_IMG=${GO_IMG:-golang:1.26-alpine}
N=${NAME:-o1}
P=$WORK/base
[ -z "$(find "$WORK" -mindepth 1 -maxdepth 1 2>/dev/null)" ] || { echo "WORK $WORK is not empty"; exit 2; }
export DOCKER_CONFIG=$WORK/no-docker-config
mkdir -p "$DOCKER_CONFIG"
PASSENV=(-e EASYRSA_PASSIN=env:RP -e EASYRSA_PASSOUT=env:RP -e "RP=probe passphrase of a throwaway root")
ipof() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
waitfile() { # waitfile FILE REGEX SECONDS [CONTAINER]: 0 when FILE has a line matching REGEX in time (stops early when CONTAINER is gone)
  local i=0
  while [ $i -lt "$3" ]; do
    grep -qE "$2" "$1" 2>/dev/null && return 0
    if [ -n "${4:-}" ] && ! docker ps --format '{{.Names}}' | grep -qx "$4"; then sleep 1; grep -qE "$2" "$1" 2>/dev/null; return; fi
    i=$((i + 1)); sleep 1
  done
  return 1
}
server() { # server NAME IMAGE PKIDIR SETUPDIR CCDDIR STATEDIR SECONDS: configure.sh as in the image, its log in STATEDIR/../NAME.log
  docker run -d --rm --init --name "$1" --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
    -e OVPN_BAN_IGNOREIP='127.0.0.0/8 ::1 172.16.0.0/12' \
    -v "$3:/etc/openvpn/easyrsa" -v "$4:/etc/openvpn/setup:ro" -v "$5:/etc/openvpn/ccd" -v "$6:/var/lib/ovpn-admin" \
    --entrypoint timeout "$2" -s KILL "$7" bash /etc/openvpn/setup/configure.sh >/dev/null
  docker logs -f "$1" >"$WORK/$1.log" 2>&1 &
}
client() { # client NAME IMAGE CFGDIR CONF SECONDS
  docker run -d --rm --init --name "$1" --cap-add NET_ADMIN --device /dev/net/tun -v "$3:/cfg:ro" \
    --entrypoint timeout "$2" -s KILL "$5" openvpn --config "/cfg/$4" >/dev/null
  docker logs -f "$1" >"$WORK/$1.log" 2>&1 &
}
ovpnlog() { docker run --rm --network none -v "$1:/st:ro" --entrypoint cat "$IMG" /st/openvpn.log; }
# ccd: an empty, valid policy manifest (the panel publishes one; without it the connect hook admits nobody)
ccd_dir() {
  local body sha
  mkdir -p "$1"
  body=$'ovpn-acl-manifest 1\nserial 1\n'
  sha=$(printf '%s' "$body" | sha256sum | cut -d' ' -f1)
  printf '%send 0 %s\n' "$body" "$sha" >"$1/+ovpn-acl-manifest"
}
# a client in the PKI: easy-rsa certificate, tls-crypt-v2 key, config with <ca> = CAFILE; run in IMG with no network
mkclient() { # mkclient USER CAFILE
  docker run --rm --network none -v "$P/easyrsa:/etc/openvpn/easyrsa" -v "$HERE:/probes:ro" --entrypoint bash "$IMG" /probes/rootca-o1-inner.sh client "$1" "$2"
}

mkdir -p "$P/easyrsa" "$P/ccd" "$P/v051" "$P/transfer" "$P/root-ca" "$P/state" "$WORK/bin" "$WORK/src"
ccd_dir "$P/ccd"
git -C "$REPO" archive "$V051" setup | tar -x -C "$P/v051"
git -C "$REPO" archive HEAD | tar -x -C "$WORK/src"
echo "### tree $(git -C "$REPO" rev-parse --short HEAD); v0.5.1 setup from $V051; images: $IMG ${IMG_B}"

echo "### 1. old: the v0.5.1 start, $(date -u +%FT%TZ)"
server "$N-old" "$IMG" "$P/easyrsa" "$P/v051/setup" "$P/ccd" "$P/state" 240
waitfile "$WORK/$N-old.log" 'Initialization Sequence Completed|Exiting due to fatal error' 220 "$N-old" || { echo "the v0.5.1 server did not start"; exit 1; }
mkclient olduser pki/ca.crt && mkclient oldrev pki/ca.crt || exit 1
ip=$(ipof "$N-old")
docker exec "$N-old" sed -i "s/^remote .*/remote $ip 1194/" /etc/openvpn/easyrsa/clients/olduser/olduser.conf
client "$N-old-olduser" "$IMG" "$P/easyrsa/clients/olduser" olduser.conf 60
if waitfile "$WORK/$N-old-olduser.log" 'Initialization Sequence Completed' 40; then
  echo "v0.5.1: olduser tunnel up; $(docker exec "$N-old-olduser" ping -c 3 -W 2 172.16.100.1 2>&1 | grep 'packets transmitted')"
else
  echo "v0.5.1: olduser NO tunnel"; exit 1
fi
echo "### waiting for the v0.5.1 server to end by itself"
while docker ps --format '{{.Names}}' | grep -qx "$N-old"; do sleep 5; done

echo "### 2. root: the panel binary of this tree, --root-request, the ceremony (no network), --root-install, $(date -u +%FT%TZ)"
# shellcheck disable=SC2086 # GO_VOLS: optional extra -v options (module and build caches)
docker run --rm -v "$WORK/src:/src" -w /src -v "$WORK/bin:/out" ${GO_VOLS:-} "$GO_IMG" sh -c 'CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /out/ovpn-admin .' || exit 1
panel() { docker run --rm --network none -v "$P/easyrsa:/etc/openvpn/easyrsa" -v "$WORK/bin:/bin-panel:ro" --entrypoint /bin-panel/ovpn-admin "$IMG" --easyrsa.path=/etc/openvpn/easyrsa "$@"; }
panel --root-request || exit 1
docker run --rm --network none -v "$P/easyrsa:/etc/openvpn/easyrsa:ro" -v "$P/transfer:/transfer" --entrypoint cp "$IMG" /etc/openvpn/easyrsa/pki/reqs/ca.req /transfer/ca.req
docker run --rm --network none "${PASSENV[@]}" -v "$P/root-ca:/root-ca" -v "$REPO/setup:/etc/openvpn/setup:ro" --entrypoint bash "$IMG" /etc/openvpn/setup/root-ceremony.sh init 2>&1 | grep -v '^[.+*]*$'
echo yes | docker run --rm -i --network none "${PASSENV[@]}" -v "$P/root-ca:/root-ca" -v "$P/transfer:/transfer" -v "$REPO/setup:/etc/openvpn/setup:ro" --entrypoint bash "$IMG" \
  /etc/openvpn/setup/root-ceremony.sh sign /transfer/ca.req 2>&1 | grep -E 'fingerprint|signed-until|bundle'
fp=$(sha256sum "$P/transfer/root-bundle/root-ca.crt" 2>/dev/null | cut -d' ' -f1)
[ -n "$fp" ] || { echo "no root bundle"; exit 1; }
docker run --rm --network none -v "$P/transfer:/transfer:ro" -v "$P/easyrsa:/e" --entrypoint cp "$IMG" -a /transfer/root-bundle /e/root-in-bundle
panel --root-install=/etc/openvpn/easyrsa/root-in-bundle --root-fingerprint="$fp"
echo "install status: $?"
docker run --rm --network none -v "$P/easyrsa:/etc/openvpn/easyrsa" -v "$HERE:/probes:ro" --entrypoint bash "$IMG" /probes/rootca-o1-inner.sh installed

echo "### 3. clients after the root; revocations by the issuing CA, $(date -u +%FT%TZ)"
mkclient newuser pki/root-ca.crt && mkclient newrev pki/root-ca.crt || exit 1
docker run --rm --network none -v "$P/easyrsa:/etc/openvpn/easyrsa" -v "$HERE:/probes:ro" --entrypoint bash "$IMG" /probes/rootca-o1-inner.sh revoke oldrev newrev || exit 1

fails=0
k=0
for img in "$IMG" $IMG_B; do
  k=$((k + 1)); s="$N-s$k"; D=$WORK/s$k
  mkdir -p "$D/state"
  docker run --rm --network none -v "$P:/p:ro" -v "$D:/dst" --entrypoint cp "$IMG" -a /p/easyrsa /p/ccd /dst/
  echo "### 4. this tree's start on $(docker run --rm --network none --entrypoint openvpn "$img" --version | head -1 | cut -d' ' -f1-2), $(date -u +%FT%TZ)"
  server "$s" "$img" "$D/easyrsa" "$REPO/setup" "$D/ccd" "$D/state" 420
  if ! waitfile "$WORK/$s.log" 'Initialization Sequence Completed|Exiting due to fatal error' 200 "$s" || ! grep -q 'Initialization Sequence Completed' "$WORK/$s.log"; then
    echo "FAIL: the server did not start"; ovpnlog "$D/state" | grep -E 'Cannot load|did not validate|Exiting' | cut -c1-240
    grep -E '^ERROR' "$WORK/$s.log" | head -2 | cut -c1-240
    fails=$((fails + 1)); continue
  fi
  ip=$(ipof "$s")
  for u in olduser newuser oldrev newrev; do
    docker exec "$s" sh -c "sed 's/^remote .*/remote $ip 1194/' /etc/openvpn/easyrsa/clients/$u/$u.conf > /etc/openvpn/easyrsa/clients/$u/$u-s$k.conf"
    client "$s-$u" "$img" "$D/easyrsa/clients/$u" "$u-s$k.conf" 240
  done
  for u in olduser newuser oldrev newrev; do
    cip=$(ipof "$s-$u")
    ca=$(docker exec "$s" sh -c "cd /etc/openvpn/easyrsa && for f in pki/legacy-ca.crt pki/root-ca.crt pki/ca.crt; do cmp -s clients/$u/ca.crt \$f && { echo \$f; break; }; done")
    if waitfile "$WORK/$s-$u.log" 'Initialization Sequence Completed' 40; then
      pings=$(docker exec "$s-$u" ping -c 3 -W 2 172.16.100.1 2>&1 | grep 'packets transmitted')
      echo "$u (<ca> = $ca): tunnel up; $pings"
      case $u in *rev) fails=$((fails + 1)); echo "  FAIL: a revoked client connected" ;; esac
      case $pings in *"3 packets received"*) ;; *) case $u in *user) fails=$((fails + 1)); echo "  FAIL: not 3 of 3 pings" ;; esac ;; esac
    else
      line=$(ovpnlog "$D/state" | grep -F "$cip:" | grep 'VERIFY ERROR' | tail -1 | cut -c1-220)
      echo "$u (<ca> = $ca): NO tunnel; server: ${line:-no VERIFY ERROR line}"
      case $u in
        *user) fails=$((fails + 1)); echo "  FAIL: a valid client was refused" ;;
        *rev) case $line in *"certificate revoked"*) ;; *) fails=$((fails + 1)); echo "  FAIL: refused, but not for the revocation" ;; esac ;;
      esac
    fi
  done
  echo "server lines with error 20 (unable to get local issuer certificate): $(ovpnlog "$D/state" | grep -c 'unable to get local issuer')"
  echo "### 5. the root revokes the issuing certificate (a copy of the root directory, no network), then a new start"
  mkdir -p "$D/rootrev"
  docker run --rm --network none "${PASSENV[@]}" -v "$P/root-ca:/root-ca:ro" -v "$D/rootrev:/out" -v "$D/easyrsa:/etc/openvpn/easyrsa" -v "$HERE:/probes:ro" \
    --entrypoint bash "$IMG" /probes/rootca-o1-inner.sh rootrevoke || { fails=$((fails + 1)); continue; }
  docker exec "$s" bash -c '. /etc/openvpn/setup/pki-generated.sh && pki_generated_assemble /etc/openvpn/easyrsa/pki && echo "the bundle re-assembled: $(grep -c "BEGIN X509 CRL" /etc/openvpn/easyrsa/pki/crl-bundle.pem) CRLs"'
  client "$s-newuser-rr" "$img" "$D/easyrsa/clients/newuser" "newuser-s$k.conf" 60
  if waitfile "$WORK/$s-newuser-rr.log" 'Initialization Sequence Completed' 30; then
    echo "running server, newuser after the root's revocation: tunnel up (anchored at legacy-ca.crt while it is in the CA file: SPEC 1.3, 9.4)"
  else
    echo "running server, newuser after the root's revocation: NO tunnel"
  fi
  mkdir -p "$D/state-restart"
  server "$s-restart" "$img" "$D/easyrsa" "$REPO/setup" "$D/ccd" "$D/state-restart" 60
  waitfile "$WORK/$s-restart.log" 'Initialization Sequence Completed|^ERROR: ' 55 "$s-restart"
  echo "a new start: $(grep -E '^ERROR: |Initialization Sequence Completed' "$WORK/$s-restart.log" | head -1 | cut -c1-260)"
  grep -q '^ERROR: openssl verify -crl_check_all .* certificate revoked' "$WORK/$s-restart.log" || { fails=$((fails + 1)); echo "  FAIL: the new start did not refuse"; }
done
echo "### end $(date -u +%FT%TZ): $fails failure(s)"
[ "$fails" = 0 ]
