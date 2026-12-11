#!/usr/bin/env bash
# v0.6.0, "Before a tag" item 3 (RELEASE-v0.6.0.md): a slave on v0.6.0, on real containers, with the shipped compose files
# (docker-compose.yaml + docker-compose.sync-proxy.yaml for a master, docker-compose-slave.yaml for a slave) and a small override per
# stack (the images by variable, no published host port, a subnet of its own, the master's address on a pinned IP; for a slave also the
# master's network, the name of the master, the QA CA of the sync proxy's certificate and a sync every 20 s). Measurement only; nothing in
# the repository changes.
#
#   WORK=<empty dir> IMG051_OVPN=.. IMG051_PANEL=.. IMG060_OVPN=.. IMG060_PANEL=.. bash probes/slave-v060.sh
#
#   A.  master M on v0.5.1 with the sync proxy; users olduser and revuser.
#   B.  slave S1 on v0.5.1, first sync from M; olduser through S1 (the baseline).
#   B2. row 3b (SPEC 7.5, the row "v0.5.0 master, v0.6.0 slave"; 6.4; D24): S4, a fresh v0.6.0 slave of the v0.5.1 master, whose archive
#       has no root and none of the three generated files. Pass (the design): it waits, the container runs, no VPN port, no tunnel; then
#       (C5) once the master has its root it serves by itself, with no hand on S4, and olduser and newuser get 3 of 3. Recorded: its line
#       (the design's 6.4 sentence for a missing root is not built; the start's CRL-set line says the CA file cannot be read).
#   C.  row 1 (SPEC 6.4, 7.2, 7.5 D19): M upgraded to v0.6.0 with the root by hand (the two-file list; scripts/upgrade.sh refuses a master
#       that runs the sync proxy), then S1 syncs on v0.5.1 and is upgraded in place, and S2 is a fresh v0.6.0 slave. Pass: both slaves
#       serve; olduser (v0.5.1 file), newuser (made after the root) and revuser get a tunnel and 3 of 3 pings through each slave; the three
#       generated files and the root files on each slave equal the master's.
#   D.  row 2 (SPEC 5.1, 5.5, 6.4): revuser revoked on M. Pass: each slave's crl-bundle.pem becomes the master's by the sync; after the
#       slave's next start revuser is refused there (the slave's log says certificate revoked) and olduser still gets 3 of 3.
#   E.  row 4 (SPEC 5.5 D25, 7.2, D24): bad states on S2, its openvpn started alone (the panel stopped, so no sync repairs them): the bundle
#       without the root's CRL, the bundle without the issuing CRL, root-crl.pem gone, root-ca.id gone, root-ca.crt gone. Pass: the start
#       waits (the container runs), its first ERROR line since this start names the file, it writes the record start-wait, opens no VPN
#       port, never serves (45 s), the client gets no tunnel; then the panel is started, its sync puts the master's files back, and the start
#       goes on by itself, in the same run of the container, and serves. Every log read uses the container's StartedAt as --since: a stop and
#       a start keep the container and its log. Recorded, not counted: pki/crl.pem gone (the v0.5.0 rule of the slave, an exit).
#   F.  row 3: master N = the v0.5.1 data of M from before the root, started on v0.6.0 images without a root (the plain path, by hand);
#       S3 a fresh v0.6.0 slave of N. Pass: S3 serves and olduser gets 3 of 3 through it.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to an empty directory}
V051=${V051:-0f664e7}
[ -z "$(find "$WORK" -mindepth 1 -maxdepth 1 2>/dev/null)" ] || { echo "WORK $WORK is not empty"; exit 2; }
# shellcheck source=probes/rootca-upgrade-lib.sh
. "$HERE/rootca-upgrade-lib.sh"
PASSENV=(-e EASYRSA_PASSIN=env:RP -e EASYRSA_PASSOUT=env:RP -e "RP=probe passphrase of a throwaway root")
fails=0
fail() { fails=$((fails + 1)); echo "  FAIL: $*"; }
CFG=$WORK/clientcfg
mkdir -p "$CFG" "$WORK/transfer" "$WORK/root-ca" "$WORK/tls"
M=$WORK/m; N=$WORK/n; S1=$WORK/s1; S2=$WORK/s2; S3=$WORK/s3; S4=$WORK/s4
PM=t56m; PN=t56n; PS1=t56s1; PS2=t56s2; PS3=t56s3; PS4=t56s4
MIP=10.231.61.5; NIP=10.231.64.5
S1IP=10.231.61.21; S2IP=10.231.61.22; S3IP=10.231.64.23; S4IP=10.231.61.24

# ---- the lab's sync token and the TLS certificate of the sync proxy (a QA CA made here; throwaway, not secrets)
openssl rand -hex 32 >"$WORK/token"
export OVPN_MASTER_TOKEN; OVPN_MASTER_TOKEN=$(cat "$WORK/token")
export OVPN_MASTER_USER=$BASIC_USERNAME OVPN_MASTER_PASSWORD=$BASIC_PASSWORD OVPN_MASTER_HOST=https://vpn-master.probe:8443
export OVPN_SYNC_TLS_DIR=$WORK/tls
(
  cd "$WORK/tls" || exit 1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=t56 probe CA" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout privkey.pem -out srv.csr -subj "/CN=vpn-master.probe" 2>/dev/null
  printf 'subjectAltName=DNS:vpn-master.probe\nextendedKeyUsage=serverAuth\n' >ext.cnf
  openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out fullchain.pem -days 2 -extfile ext.cnf 2>/dev/null
  chmod 644 fullchain.pem ca.pem privkey.pem
)
nginxconf() { # nginxconf OUT IP...: the repo's example, server_name changed and one allow line per slave before "deny all;"
  local out=$1 allow="" ip
  shift
  for ip in "$@"; do allow="$allow    allow $ip;\n"; done
  sed -e 's/server_name vpn-master.example.com;/server_name vpn-master.probe;/' -e "s/^    deny all;/${allow}    deny all;/" \
    "$REPO/docs/hardening/nginx-ovpn-sync.conf.example" >"$out"
  echo "nginx conf $(basename "$out"): $(diff "$REPO/docs/hardening/nginx-ovpn-sync.conf.example" "$out" | grep -c '^>') lines differ from the example"
}
nginxconf "$WORK/nginx-m.conf" "$S1IP" "$S2IP" "$S4IP"
nginxconf "$WORK/nginx-n.conf" "$S3IP"

cat >"$WORK/override-m.yaml" <<'EOF'
services:
  openvpn:
    image: ${UP_OVPN_IMG:?}
    pull_policy: never
    ports: !reset []
    networks:
      ovpn:
        ipv4_address: ${UP_MIP:?}
  ovpn-admin:
    image: ${UP_PANEL_IMG:?}
    pull_policy: never
  sync-proxy:
    pull_policy: never
networks:
  ovpn:
    ipam:
      config: !override
        - subnet: ${UP_NET4:?}
        - subnet: ${UP_NET6:?}
EOF
cat >"$WORK/override-s.yaml" <<'EOF'
services:
  openvpn:
    image: ${UP_OVPN_IMG:?}
    pull_policy: never
    ports: !reset []
    extra_hosts:
      - "vpn-master.probe:${UP_MIP:?}"
    networks:
      ovpn: {}
      master:
        ipv4_address: ${UP_SIP:?}
  ovpn-admin:
    image: ${UP_PANEL_IMG:?}
    pull_policy: never
    environment:
      SSL_CERT_FILE: /probe-ca/ca.pem
      OVPN_MASTER_SYNC_FREQUENCY: "20"
    volumes:
      - ${UP_TLS_CA:?}:/probe-ca/ca.pem:ro
networks:
  ovpn:
    ipam:
      config: !override
        - subnet: ${UP_NET4:?}
        - subnet: ${UP_NET6:?}
  master:
    external: true
    name: ${UP_MNET:?}
EOF
# dcm PROJECT DIR K MIP CONF OVPN_IMG PANEL_IMG ARGS...: a master, docker-compose.yaml + docker-compose.sync-proxy.yaml + override
dcm() {
  local p=$1 d=$2 k=$3 ip=$4 conf=$5 o=$6 a=$7
  shift 7
  UP_OVPN_IMG=$o UP_PANEL_IMG=$a UP_NET4=10.231.$k.0/24 UP_NET6=fd00:231:$k::/64 UP_MIP=$ip OVPN_SYNC_PROXY_CONF=$conf \
    docker compose -p "$p" --project-directory "$d" -f "$d/docker-compose.yaml" -f "$d/docker-compose.sync-proxy.yaml" -f "$WORK/override-m.yaml" "$@"
}
# dcs PROJECT DIR K MASTERNET MIP SIP OVPN_IMG PANEL_IMG ARGS...: a slave, docker-compose-slave.yaml + override
dcs() {
  local p=$1 d=$2 k=$3 mnet=$4 mip=$5 sip=$6 o=$7 a=$8
  shift 8
  UP_OVPN_IMG=$o UP_PANEL_IMG=$a UP_NET4=10.231.$k.0/24 UP_NET6=fd00:231:$k::/64 UP_MNET=$mnet UP_MIP=$mip UP_SIP=$sip UP_TLS_CA=$WORK/tls/ca.pem \
    docker compose -p "$p" --project-directory "$d" -f "$d/docker-compose-slave.yaml" -f "$WORK/override-s.yaml" "$@"
}
m060() { dcm "$PM" "$M" 61 "$MIP" "$WORK/nginx-m.conf" "$IMG060_OVPN" "$IMG060_PANEL" "$@"; }
m051() { dcm "$PM" "$M" 61 "$MIP" "$WORK/nginx-m.conf" "$IMG051_OVPN" "$IMG051_PANEL" "$@"; }
n060() { dcm "$PN" "$N" 64 "$NIP" "$WORK/nginx-n.conf" "$IMG060_OVPN" "$IMG060_PANEL" "$@"; }
s1_051() { dcs "$PS1" "$S1" 62 "${PM}_ovpn" "$MIP" "$S1IP" "$IMG051_OVPN" "$IMG051_PANEL" "$@"; }
s1_060() { dcs "$PS1" "$S1" 62 "${PM}_ovpn" "$MIP" "$S1IP" "$IMG060_OVPN" "$IMG060_PANEL" "$@"; }
s2_060() { dcs "$PS2" "$S2" 63 "${PM}_ovpn" "$MIP" "$S2IP" "$IMG060_OVPN" "$IMG060_PANEL" "$@"; }
s3_060() { dcs "$PS3" "$S3" 65 "${PN}_ovpn" "$NIP" "$S3IP" "$IMG060_OVPN" "$IMG060_PANEL" "$@"; }
s4_060() { dcs "$PS4" "$S4" 66 "${PM}_ovpn" "$MIP" "$S4IP" "$IMG060_OVPN" "$IMG060_PANEL" "$@"; }
cleanup() {
  echo "### cleanup $(date -u +%FT%TZ)"
  s4_060 down 2>&1 | tail -1; s3_060 down 2>&1 | tail -1; s2_060 down 2>&1 | tail -1; s1_060 down 2>&1 | tail -1
  n060 down 2>&1 | tail -1; m060 down 2>&1 | tail -1
  docker ps -a --format '{{.Names}}' | grep -E '^t56' | sed 's/^/  left: /'
  docker network ls --format '{{.Name}}' | grep -E '^t56' | sed 's/^/  network left: /'
  # the bind directories are root's (made by the containers): give them to the user of WORK, so that the scratch dir can be pruned
  docker run --rm --network none -v "$WORK:$WORK" --entrypoint chown "$IMG060_OVPN" -R "$(id -u):$(id -g)" "$WORK"
  echo "### end $(date -u +%FT%TZ): $fails failure(s)"
}
trap cleanup EXIT

api() { # api CONTAINER METHOD PATH [DATA]: a panel's API through the namespace of its openvpn container
  local auth
  auth=$(printf '%s:%s' "$BASIC_USERNAME" "$BASIC_PASSWORD" | base64 -w0)
  if [ "$2" = POST ]; then
    docker run --rm --network "container:$1" --entrypoint wget "$IMG051_OVPN" -q -O- --header "Authorization: Basic $auth" --post-data "$4" "http://127.0.0.1:8080/$3"
  else
    docker run --rm --network "container:$1" --entrypoint wget "$IMG051_OVPN" -q -O- --header "Authorization: Basic $auth" "http://127.0.0.1:8080/$3"
  fi
}
waitping() { local i; for i in $(seq 60); do api "$1" GET ping >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
mkuser() { # mkuser CONTAINER USER: create on the master's panel and download the config
  echo "create $2: $(api "$1" POST api/user/create "username=$2&password=$UP_USER_PASS" 2>&1 | head -c 160)"
  api "$1" GET "api/user/config/show?username=$2" >"$CFG/$2.ovpn" || fail "no config download for $2"
}
# vclient NAME NETWORK USER IP: USER's config, unchanged but for its remote line and the file of its password; tunnel up and 3 pings to
# the server's tunnel address, or the reason. Prints one line, 0 on 3 of 3. The client is the openvpn of the v0.5.1 image.
vclient() {
  local n=$1 net=$2 u=$3 ip=$4 out
  sed -e "s/^remote .*/remote $ip 1194 tcp/" -e "s/^auth-user-pass.*/auth-user-pass \/cfg\/up-$u.txt/" "$CFG/$u.ovpn" >"$CFG/$u-$n.ovpn"
  printf '%s\n%s\n' "$u" "$UP_USER_PASS" >"$CFG/up-$u.txt"
  docker run -d --rm --init --name "$n" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun -v "$CFG:/cfg:ro" \
    --entrypoint timeout "$IMG051_OVPN" -s KILL 90 openvpn --config "/cfg/$u-$n.ovpn" >/dev/null || { echo "client $n: not started"; return 1; }
  if waitlog "$n" 'Initialization Sequence Completed' 40; then
    out=$(docker exec "$n" ping -c 3 -W 2 192.168.100.1 2>&1 | grep 'packets transmitted')
    docker kill "$n" >/dev/null 2>&1
    echo "tunnel up; $out"
    case $out in *"3 packets received"*) return 0 ;; esac
    return 1
  fi
  out=$(docker logs "$n" 2>&1 | grep -E 'VERIFY|AUTH_FAILED|Connection refused|TLS Error|error|Connection reset' | tail -2 | sed -E 's/^[0-9-]+ [0-9:]+ //' | tr '\n' ' ' | cut -c1-220)
  docker kill "$n" >/dev/null 2>&1
  echo "NO tunnel; client: ${out:-no line}"
  return 1
}
startlines() { # the start script's own lines and the serve line of a container
  docker logs "$1" 2>&1 | grep -E '^(ERROR|WARN)|Initialization Sequence Completed|^Found existing certs|^Waiting for initial sync|^Initial sync data|slave' |
    grep -v '^+' | cut -c1-400 | sed 's/^/  | /'
}
record() { docker exec "$1" sh -c 'f=/var/lib/ovpn-admin/control/start-wait; if [ -e "$f" ]; then echo "record start-wait: $(cat "$f")"; else echo "record start-wait: none"; fi' 2>&1 | cut -c1-400; }
listening() { docker exec "$1" sh -c 'netstat -ltn 2>/dev/null | grep -cE ":1194[[:space:]]"; true' 2>/dev/null || echo "?"; }
# startedat CONTAINER: the start of the container's current run. Every log read of a row after a stop, a start or a restart of the same
# container uses it as --since, so that a line of an earlier run (the same container keeps its log) is never counted for this one.
startedat() { docker inspect -f '{{.State.StartedAt}}' "$1"; }
# servedsince CONTAINER SINCE SECONDS: 0 when a serve line was written since SINCE, within SECONDS
servedsince() {
  local i=0
  while [ "$i" -lt "$3" ]; do
    docker logs --since "$2" "$1" 2>&1 | grep -q 'Initialization Sequence Completed' && return 0
    sleep 2; i=$((i + 2))
  done
  return 1
}
hashof() { asroot "sha256sum '$1' 2>/dev/null" | cut -c1-64; }
# waitsame SLAVEDIR FILE SECONDS: until the slave's pki/FILE equals the master's (M)
waitsame() {
  local i=0 a b
  while [ "$i" -lt "$3" ]; do
    a=$(hashof "$1/easyrsa_slave/pki/$2"); b=$(hashof "$M/easyrsa_master/pki/$2")
    [ -n "$a" ] && [ "$a" = "$b" ] && { echo "$i"; return 0; }
    sleep 5; i=$((i + 5))
  done
  echo "$i"; return 1
}
samefiles() { # samefiles SLAVEDIR MASTERDIR WHAT: the root files and the three generated files of the slave equal the master's
  local f a b bad=""
  for f in root-ca.crt root-crl.pem root-ca.id ca-chain.crt server-chain.crt crl-bundle.pem legacy-ca.crt ca.crt crl.pem issued/server.crt; do
    a=$(hashof "$1/easyrsa_slave/pki/$f"); b=$(hashof "$2/easyrsa_master/pki/$f")
    if [ -z "$b" ] && [ -z "$a" ]; then continue; fi
    [ "$a" = "$b" ] || bad="$bad $f(${a:0:8}/${b:0:8})"
  done
  echo "$3: slave files equal to the master's: ${bad:+NOT}${bad:-yes} $bad"
  [ -z "$bad" ] || fail "$3: slave files differ:$bad"
}

echo "### tree $(git -C "$REPO" rev-parse --short HEAD); v0.5.1 = $V051; images $IMG051_OVPN $IMG051_PANEL -> $IMG060_OVPN $IMG060_PANEL; $(date -u +%FT%TZ)"
for d in "$M" "$S1"; do mkdir -p "$d"; git -C "$REPO" archive "$V051" | tar -x -C "$d"; done
for d in "$S2" "$S3" "$S4" "$N"; do mkdir -p "$d"; git -C "$REPO" archive HEAD | tar -x -C "$d"; done
m051 config -q || { echo "the master's compose config does not render"; exit 1; }
s1_051 config -q || { echo "the slave's compose config does not render"; exit 1; }
echo "the master's services: $(m051 config --services | tr '\n' ' '); the slave's: $(s1_051 config --services | tr '\n' ' ')"

echo "### A. master M on v0.5.1 with the sync proxy, $(date -u +%FT%TZ)"
m051 up -d --no-build 2>&1 | tail -1
MO=$PM-openvpn-1
waitlog "$MO" 'Initialization Sequence Completed' 240 || { echo "the v0.5.1 master did not serve"; docker logs "$MO" 2>&1 | tail -20; exit 1; }
waitping "$MO" || fail "the v0.5.1 master's panel does not answer"
mkuser "$MO" olduser
mkuser "$MO" revuser
r=$(vclient t56c-a "${PM}_ovpn" olduser "$MIP") || fail "olduser on the v0.5.1 master"
echo "v0.5.1 master, olduser: $r"
asroot "mkdir -p '$WORK/base-v051' && cp -a '$M/easyrsa_master' '$M/ccd_master' '$M/audit_master' '$WORK/base-v051/'"

echo "### B. slave S1 on v0.5.1, first sync, $(date -u +%FT%TZ)"
s1_051 up -d --no-build 2>&1 | tail -1
SO1=$PS1-openvpn-1
waitlog "$SO1" 'Initialization Sequence Completed|^ERROR' 300
startlines "$SO1"
docker logs "$SO1" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "the v0.5.1 slave does not serve"
S1VIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PS1}_ovpn\").IPAddress}}" "$SO1")
r=$(vclient t56c-b "${PS1}_ovpn" olduser "$S1VIP") || fail "olduser through the v0.5.1 slave"
echo "v0.5.1 slave S1, olduser: $r"
docker logs "$PM-sync-proxy-1" 2>&1 | grep -c 'certs/download' | sed 's/^/sync proxy: certs downloads so far: /'

echo "### B2. row 3b (SPEC 7.5, last row of the table; 6.4): S4, a fresh v0.6.0 slave of the v0.5.1 master (no root in its archive), $(date -u +%FT%TZ)"
s4_060 up -d --no-build 2>&1 | tail -1
SO4=$PS4-openvpn-1
waitlog "$SO4" 'Initialization Sequence Completed|^ERROR|^slave:' 300
st4=$(startedat "$SO4")
sleep 45
echo "S4 start:"; startlines "$SO4"; echo "  $(record "$SO4")"
echo "S4 root files: $(asroot "cd '$S4/easyrsa_slave/pki' && ls root-ca.crt root-crl.pem root-ca.id 2>/dev/null | wc -l") of 3; crl-bundle.pem CRLs: $(asroot "grep -c 'BEGIN X509 CRL' '$S4/easyrsa_slave/pki/crl-bundle.pem' 2>/dev/null"); ca-chain.crt certs: $(asroot "grep -c 'BEGIN CERTIFICATE' '$S4/easyrsa_slave/pki/ca-chain.crt' 2>/dev/null")"
echo "S4 after 45 s: container $(docker inspect -f '{{.State.Status}}' "$SO4"); serve lines: $(docker logs --since "$st4" "$SO4" 2>&1 | grep -c 'Initialization Sequence Completed'); listeners on 1194: $(listening "$SO4"); openvpn processes: $(docker exec "$SO4" sh -c 'pgrep -x openvpn | wc -l' 2>/dev/null)"
S4VIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PS4}_ovpn\").IPAddress}}" "$SO4")
# the design (7.5, D19): a v0.6.0 slave of a v0.5.x master waits, port closed, and says why; it does not serve and does not exit
[ "$(docker inspect -f '{{.State.Status}}' "$SO4")" = running ] || fail "S4 (v0.6.0 slave of the v0.5.1 master) ended; 7.5 says it waits"
docker logs --since "$st4" "$SO4" 2>&1 | grep -q 'Initialization Sequence Completed' && echo "  S4 serves (7.5 says it waits: recorded)"
r=$(vclient t56c-b2 "${PS4}_ovpn" olduser "$S4VIP"); echo "S4 (v0.6.0 slave of a v0.5.1 master, waiting), olduser: $r"

echo "### C. row 1: the master upgraded to v0.6.0 with the root (by hand, the two-file list), $(date -u +%FT%TZ)"
git -C "$REPO" archive HEAD | tar -x -C "$M"
m060 run --rm --no-deps ovpn-admin /app/ovpn-admin --root-request 2>&1 | grep -v '^time=' | grep -v Container | sed 's/^/  /'
asroot "cp '$M/easyrsa_master/pki/reqs/ca.req' '$WORK/transfer/ca.req'" || exit 1
docker run --rm --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$M/setup:/etc/openvpn/setup:ro" --entrypoint bash "$IMG060_OVPN" \
  /etc/openvpn/setup/root-ceremony.sh init 2>&1 | grep -v '^[.+*]*$' | tail -2 | sed 's/^/  ceremony: /'
echo yes | docker run --rm -i --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$WORK/transfer:/transfer" -v "$M/setup:/etc/openvpn/setup:ro" \
  --entrypoint bash "$IMG060_OVPN" /etc/openvpn/setup/root-ceremony.sh sign /transfer/ca.req 2>&1 | grep -E 'fingerprint|signed-until' | sed 's/^/  ceremony: /'
fp=$(asroot "sha256sum '$WORK/transfer/root-bundle/root-ca.crt'" | cut -d' ' -f1)
[ -n "$fp" ] || { echo "no root bundle"; exit 1; }
asroot "mkdir -p '$M/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$M/easyrsa_master/root-in/'"
m051 stop ovpn-admin 2>&1 | tail -1
m060 run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint="$fp" >"$WORK/install.out" 2>&1
st=$?
grep -v '^time=' "$WORK/install.out" | grep -v Container | tail -6 | sed 's/^/  /'
echo "install status: $st"
[ "$st" = 0 ] || fail "the install did not end with status 0"
m060 up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy 2>&1 | tail -1
waitlog "$MO" 'Initialization Sequence Completed|^ERROR' 240
echo "v0.6.0 master start:"; startlines "$MO"
docker logs "$MO" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "the v0.6.0 master does not serve"
for s in ovpn-admin sync-proxy; do
  echo "  $s network: $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$PM-$s-1" | cut -c1-22) (openvpn: $(docker inspect -f '{{.Id}}' "$MO" | cut -c1-12))"
done
waitping "$MO" || fail "the v0.6.0 master's panel does not answer"
r=$(vclient t56c-c1 "${PM}_ovpn" olduser "$MIP") || fail "olduser on the v0.6.0 master"
echo "v0.6.0 master, olduser: $r"
mkuser "$MO" newuser
grep -q 'BEGIN CERTIFICATE' "$CFG/newuser.ovpn" && echo "newuser.ovpn <ca> is the root: $(sed -n '/<ca>/,/<\/ca>/p' "$CFG/newuser.ovpn" | sed '1d;$d' | cmp -s - <(asroot "cat '$M/easyrsa_master/pki/root-ca.crt'") && echo yes || echo no)"

echo "--- C2. S1 (still v0.5.1) syncs the rooted archive"
w=$(waitsame "$S1" crl-bundle.pem 180) && echo "S1 has the master's crl-bundle.pem after ~${w}s" || fail "S1 did not get the master's crl-bundle.pem in 180 s"
w=$(waitsame "$S1" root-ca.crt 60) || fail "S1 did not get root-ca.crt"
echo "--- C3. S1 upgraded in place: openvpn and ovpn-admin recreated on the v0.6.0 images"
git -C "$REPO" archive HEAD | tar -x -C "$S1"
s1_060 up -d --no-build --force-recreate openvpn ovpn-admin 2>&1 | tail -1
waitlog "$SO1" 'Initialization Sequence Completed|^ERROR' 240
sleep 3
echo "S1 v0.6.0 start:"; startlines "$SO1"; record "$SO1"
docker logs "$SO1" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "S1 on v0.6.0 does not serve"
w=$(waitsame "$S1" crl-bundle.pem 120) || fail "S1 (v0.6.0) has not the master's bundle"
samefiles "$S1" "$M" "S1"
S1VIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PS1}_ovpn\").IPAddress}}" "$SO1")
for u in olduser newuser revuser; do
  r=$(vclient "t56c-c3-$u" "${PS1}_ovpn" "$u" "$S1VIP") || fail "$u through S1 on v0.6.0"
  echo "S1 v0.6.0, $u: $r"
done
echo "--- C4. S2, a fresh v0.6.0 slave"
s2_060 up -d --no-build 2>&1 | tail -1
SO2=$PS2-openvpn-1
waitlog "$SO2" 'Initialization Sequence Completed|^ERROR' 300
sleep 3
echo "S2 start:"; startlines "$SO2"; record "$SO2"
docker logs "$SO2" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "S2 does not serve"
samefiles "$S2" "$M" "S2"
S2VIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PS2}_ovpn\").IPAddress}}" "$SO2")
for u in olduser newuser revuser; do
  r=$(vclient "t56c-c4-$u" "${PS2}_ovpn" "$u" "$S2VIP") || fail "$u through S2"
  echo "S2, $u: $r"
done

echo "--- C5. S4 (started in B2 on v0.6.0 under the v0.5.1 master, waiting since): the master has its root now; no hand on S4"
if servedsince "$SO4" "$st4" 180; then
  echo "S4 served by itself in the run started $st4 (container started $(startedat "$SO4")); $(record "$SO4")"
  samefiles "$S4" "$M" "S4"
  for u in olduser newuser; do
    r=$(vclient "t56c-c5-$u" "${PS4}_ovpn" "$u" "$S4VIP") || fail "$u through S4 after the master's root"
    echo "S4 after the master's root, $u: $r"
  done
else
  fail "S4 did not serve within 180 s of the master's root"
  docker logs --since "$st4" "$SO4" 2>&1 | grep -E '^ERROR' | tail -2 | cut -c1-300 | sed 's/^/  | /'
fi
s4_060 down 2>&1 | tail -1

echo "### D. row 2: revuser revoked on the master, $(date -u +%FT%TZ)"
echo "revoke: $(api "$MO" POST api/user/revoke "username=revuser" 2>&1 | head -c 200)"
echo "master crl-bundle.pem: $(asroot "grep -c 'BEGIN X509 CRL' '$M/easyrsa_master/pki/crl-bundle.pem'") CRLs; revuser serial in it: $(asroot "openssl crl -in '$M/easyrsa_master/pki/crl-bundle.pem' -noout -text" | grep -c 'Serial Number')"
for s in S1 S2; do
  if [ "$s" = S1 ]; then d=$S1; c=$SO1; vip=$S1VIP; net=${PS1}_ovpn; else d=$S2; c=$SO2; vip=$S2VIP; net=${PS2}_ovpn; fi
  w=$(waitsame "$d" crl-bundle.pem 150) && echo "$s has the master's new crl-bundle.pem after ~${w}s" || fail "$s did not get the new bundle"
  r=$(vclient "t56c-d0-$s" "$net" revuser "$vip"); echo "$s, revuser before the slave's next start (recorded, not counted): $r"
  if [ "$s" = S1 ]; then s1_060 restart openvpn 2>&1 | tail -1; else s2_060 restart openvpn 2>&1 | tail -1; fi
  st0=$(startedat "$c")
  # the restart keeps the container and its log: only the lines since this run's start count
  if servedsince "$c" "$st0" 150; then
    echo "$s restarted at $st0: served again; start-script ERROR lines since: $(docker logs --since "$st0" "$c" 2>&1 | grep -c '^ERROR'); $(record "$c")"
  else
    fail "$s did not serve again within 150 s of its restart"
    docker logs --since "$st0" "$c" 2>&1 | grep -E '^ERROR' | tail -2 | cut -c1-300 | sed 's/^/  | /'
  fi
  r=$(vclient "t56c-d1-$s" "$net" revuser "$vip") && fail "revuser connected through $s after its next start"
  echo "$s after its next start, revuser: $r"
  echo "  $s log: $(docker logs --since "$st0" "$c" 2>&1 | grep -E 'certificate revoked' | tail -1 | cut -c1-220)"
  docker logs --since "$st0" "$c" 2>&1 | grep -q 'certificate revoked' || fail "$s's log has no 'certificate revoked' line since its restart"
  r=$(vclient "t56c-d2-$s" "$net" olduser "$vip") || fail "olduser through $s after the revoke"
  echo "$s after its next start, olduser: $r"
done

echo "### E. row 4: bad states on S2, its openvpn alone (the panel stopped), $(date -u +%FT%TZ)"
P=$S2/easyrsa_slave/pki
badstate() { # badstate NAME SHELL-MUTATION EXPECTED-LINE-PREFIX
  local name=$1 mut=$2 want=$3 line st0 a
  echo "--- E.$name"
  s2_060 stop 2>&1 | tail -1
  asroot "cd '$P' && $mut" || fail "E.$name: the mutation failed"
  s2_060 up -d --no-build --no-deps openvpn 2>&1 | tail -1
  st0=$(startedat "$SO2")
  for _ in $(seq 45); do docker logs --since "$st0" "$SO2" 2>&1 | grep -qE '^ERROR' && break; sleep 2; done
  sleep 5
  line=$(docker logs --since "$st0" "$SO2" 2>&1 | grep -E '^ERROR' | head -1 | cut -c1-600)
  echo "  line: $line"
  case $line in "$want"*) ;; *) fail "E.$name: the line is not the expected one ($want...)" ;; esac
  echo "  $(record "$SO2")"
  sleep 40
  echo "  after 45 s: container $(docker inspect -f '{{.State.Status}}' "$SO2"); serve lines since this start ($st0): $(docker logs --since "$st0" "$SO2" 2>&1 | grep -c 'Initialization Sequence Completed'); listeners on 1194: $(listening "$SO2"); openvpn processes: $(docker exec "$SO2" sh -c 'pgrep -x openvpn | wc -l' 2>/dev/null)"
  [ "$(docker inspect -f '{{.State.Status}}' "$SO2")" = running ] || fail "E.$name: the container ended (D24 says wait)"
  docker logs --since "$st0" "$SO2" 2>&1 | grep -q 'Initialization Sequence Completed' && fail "E.$name: the slave served"
  r=$(vclient "t56c-e-$name" "${PS2}_ovpn" olduser "$S2VIP") && fail "E.$name: olduser got a tunnel"
  echo "  olduser: $r"
  # the way out of 6.4 for a slave: the next sync. The panel is started; the import writes the master's files; the wait goes on by itself.
  a=$(date +%s)
  s2_060 up -d --no-build ovpn-admin 2>&1 | tail -1
  if servedsince "$SO2" "$st0" 180; then
    echo "  the panel's sync repaired it: served $(( $(date +%s) - a )) s after the panel's start, in the same run of the container (started $(startedat "$SO2")); $(record "$SO2")"
    samefiles "$S2" "$M" "E.$name after the repair"
    r=$(vclient "t56c-e2-$name" "${PS2}_ovpn" olduser "$S2VIP") || fail "E.$name: olduser after the repair"
    echo "  olduser after the repair: $r"
  else
    fail "E.$name: not served 180 s after the panel's start"
    docker logs --since "$st0" "$SO2" 2>&1 | grep -E '^ERROR' | tail -2 | cut -c1-300 | sed 's/^/  | /'
  fi
}
badstate bundle-without-root-crl "cp crl.pem crl-bundle.pem" "ERROR: the CRL file does not match the CA file: no CRL in pki/crl-bundle.pem is signed by the key of certificate 1 of pki/ca-chain.crt."
badstate bundle-without-issuing-crl "cp root-crl.pem crl-bundle.pem" "ERROR: the CRL file does not match the CA file: no CRL in pki/crl-bundle.pem is signed by the key of certificate 2 of pki/ca-chain.crt."
badstate root-crl-gone "rm root-crl.pem" "ERROR: the root files in pki/ are incomplete: pki/root-crl.pem."
badstate root-id-gone "rm root-ca.id" "ERROR: the root files in pki/ are incomplete: pki/root-ca.id."
badstate root-crt-gone "rm root-ca.crt" "ERROR: the root files in pki/ are incomplete: pki/root-ca.crt."
echo "--- E.crl-pem-gone (recorded, not counted: the v0.5.0 rule of a slave)"
s2_060 stop 2>&1 | tail -1
asroot "cd '$P' && rm crl.pem"
s2_060 up -d --no-build --no-deps openvpn 2>&1 | tail -1
st0=$(startedat "$SO2")
sleep 20
echo "  line: $(docker logs --since "$st0" "$SO2" 2>&1 | grep -E '^ERROR' | head -1 | cut -c1-300)"
echo "  container: $(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' "$SO2"); serve lines since: $(docker logs --since "$st0" "$SO2" 2>&1 | grep -c 'Initialization Sequence Completed')"
a=$(date +%s)
s2_060 up -d --no-build ovpn-admin 2>&1 | tail -2
sleep 60
echo "  'up -d ovpn-admin' (the way out by the sync): openvpn $(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}} started={{.State.StartedAt}}' "$SO2"); panel $(docker inspect -f '{{.State.Status}}' "$PS2-ovpn-admin-1" 2>&1); crl.pem back: $(asroot "[ -s '$P/crl.pem' ] && echo yes || echo no")"
docker logs --since "$st0" "$SO2" 2>&1 | grep -E '^ERROR|Initialization Sequence Completed' | tail -2 | cut -c1-300 | sed 's/^/  | /'

echo "### F. row 3: a master without a root (the plain v0.6.0 path, by hand) and a fresh v0.6.0 slave of it, $(date -u +%FT%TZ)"
asroot "cp -a '$WORK/base-v051/easyrsa_master' '$WORK/base-v051/ccd_master' '$WORK/base-v051/audit_master' '$N/'"
n060 up -d --no-build 2>&1 | tail -1
NO=$PN-openvpn-1
waitlog "$NO" 'Initialization Sequence Completed|^ERROR' 240
echo "N (v0.6.0, no root) start:"; startlines "$NO"
docker logs "$NO" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "the rootless master N does not serve"
echo "N's root files: $(asroot "cd '$N/easyrsa_master/pki' && ls root-ca.crt root-crl.pem root-ca.id 2>/dev/null | wc -l") of 3; crl-bundle.pem CRLs: $(asroot "grep -c 'BEGIN X509 CRL' '$N/easyrsa_master/pki/crl-bundle.pem'")"
waitping "$NO" || fail "N's panel does not answer"
s3_060 up -d --no-build 2>&1 | tail -1
SO3=$PS3-openvpn-1
waitlog "$SO3" 'Initialization Sequence Completed|^ERROR' 300
sleep 3
echo "S3 start:"; startlines "$SO3"; record "$SO3"
echo "S3 root files: $(asroot "cd '$S3/easyrsa_slave/pki' && ls root-ca.crt root-crl.pem root-ca.id 2>/dev/null | wc -l") of 3; crl-bundle.pem CRLs: $(asroot "grep -c 'BEGIN X509 CRL' '$S3/easyrsa_slave/pki/crl-bundle.pem' 2>/dev/null"); ca-chain.crt certs: $(asroot "grep -c 'BEGIN CERTIFICATE' '$S3/easyrsa_slave/pki/ca-chain.crt' 2>/dev/null")"
docker logs "$SO3" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "S3 (the slave of a master without a root) does not serve"
samefiles "$S3" "$N" "S3"
S3VIP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PS3}_ovpn\").IPAddress}}" "$SO3")
r=$(vclient t56c-f "${PS3}_ovpn" olduser "$S3VIP") || fail "olduser through S3"
echo "S3, olduser: $r"
[ "$fails" = 0 ]
