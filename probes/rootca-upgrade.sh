#!/usr/bin/env bash
# v0.6.0, the upgrade path from v0.5.1 in place (SPEC.md 7.3, 11.1 steps 4 to 8), on the shipped docker-compose.yaml and real images.
# Measurement only; nothing in the repository is changed.
#
#   WORK=<empty dir> IMG051_OVPN=.. IMG051_PANEL=.. IMG060_OVPN=.. IMG060_PANEL=.. bash probes/rootca-upgrade.sh
#
# IMG051_*: the two images built from the tree of the tag v0.5.1 (V051, default 0f664e7); IMG060_*: the two images built from this tree.
#   A. install:  the v0.5.1 tree (git archive V051) is started with docker compose; the panel of v0.5.1 creates olduser (password auth on,
#                as the shipped file sets it) and its config is downloaded from the panel; olduser connects (3 pings). A copy of the
#                easy-rsa, ccd, state and audit directories is kept in WORK/base-v051 for probes/rootca-upgrade-kill.sh.
#   B. upgrade:  in place: this tree (git archive HEAD) over the same directory; --root-request with the panel image of this tree by
#                "docker compose run --no-deps" while the v0.5.1 stack runs; the ceremony (setup/root-ceremony.sh, no network); the panel
#                stopped, --root-install while the v0.5.1 VPN still runs; olduser again on the v0.5.1 server; then openvpn and ovpn-admin
#                recreated on this tree's images. Pass: the install ends with status 0; the start prints no ERROR or WARN line and serves;
#                the root, the chain and the bundle are on disk in the shape of SPEC.md 3.1 (rev. 7); olduser, with the v0.5.1 file
#                unchanged, connects with 3 of 3 pings.
#   C. a second upgrade: the panel stopped, the same --root-install again, the two services recreated again. Pass: status 0, the start
#                silent, olduser 3 of 3, and no file under easyrsa_master changes but the CRL that every run and every start makes again
#                (crl.pem, crl-bundle.pem and easy-rsa's own bookkeeping of gen-crl); the list is printed.
#   D. all or nothing: for each of root-ca.crt, root-crl.pem, root-ca.id, a copy of the upgraded install without that one file, started
#                with the shipped compose file and this tree's image. Pass: the start waits and names exactly that file, never serves
#                (no "Initialization Sequence Completed" in 45 s), and olduser gets no tunnel. Two more starts are recorded: the upgraded
#                install without all three root files (pass: it does not serve), and a v0.5.1 install that never got a root (not counted:
#                7.1 S3, D12, is not built).
#   E. refusals with nothing changed (7.3's list; P16 "Also"), on a copy of the v0.5.1 install started with the v0.5.1 images: the
#                installer run by "docker compose run" while the v0.5.1 panel answers on its port; then a server renewal made by the v0.5.1
#                panel (api/server/renew), the panel stopped, the installer again. Pass: both refuse with their texts and change no file.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to an empty directory}
V051=${V051:-0f664e7}
PJ=${NAME:-ta3fup}
[ -z "$(find "$WORK" -mindepth 1 -maxdepth 1 2>/dev/null)" ] || { echo "WORK $WORK is not empty"; exit 2; }
# shellcheck source=probes/rootca-upgrade-lib.sh
. "$HERE/rootca-upgrade-lib.sh"
PASSENV=(-e EASYRSA_PASSIN=env:RP -e EASYRSA_PASSOUT=env:RP -e "RP=probe passphrase of a throwaway root")
D=$WORK/proj
OV=$PJ-openvpn-1
NET=${PJ}_ovpn
fails=0
fail() { fails=$((fails + 1)); echo "  FAIL: $*"; }
mkdir -p "$D" "$WORK/clientcfg" "$WORK/transfer" "$WORK/root-ca"
up_override
api() { # api METHOD PATH [DATA]: the panel's API through the namespace of the openvpn container (the panel shares it)
  local auth
  auth=$(printf '%s:%s' "$BASIC_USERNAME" "$BASIC_PASSWORD" | base64 -w0)
  if [ "$1" = POST ]; then
    docker run --rm --network "container:${APIC:-$OV}" --entrypoint wget "$IMG051_OVPN" -q -O- --header "Authorization: Basic $auth" --post-data "$3" "http://127.0.0.1:8080/$2"
  else
    docker run --rm --network "container:${APIC:-$OV}" --entrypoint wget "$IMG051_OVPN" -q -O- --header "Authorization: Basic $auth" "http://127.0.0.1:8080/$2"
  fi
}
servedline() { docker logs "$OV" 2>&1 | grep -E 'Initialization Sequence Completed|^ERROR' | head -1 | cut -c1-200; }
silent() { # silent CONTAINER WHAT: the start script printed no ERROR or WARNING line; OpenVPN printed no WARNING that v0.5.1's start did not
  local n extra
  n=$(scriptnoise "$1" | wc -l)
  extra=$(ovpnwarn "$1" | grep -vxF -f "$WORK/ovpnwarn-v051.txt")
  echo "$2: start-script ERROR/WARNING lines: $n; OpenVPN WARNING lines not in the v0.5.1 start: $(printf '%s' "$extra" | grep -c .) (in both: $(grep -c . "$WORK/ovpnwarn-v051.txt"))"
  scriptnoise "$1" | head -3 | cut -c1-220 | sed 's/^/  /'
  printf '%s' "$extra" | head -3 | cut -c1-220 | sed 's/^/  /'
  [ "$n" = 0 ] && [ -z "$extra" ] || fail "$2 is not silent"
}

git -C "$REPO" archive "$V051" | tar -x -C "$D"
echo "### tree $(git -C "$REPO" rev-parse --short HEAD); v0.5.1 = $V051; images $IMG051_OVPN $IMG051_PANEL -> $IMG060_OVPN $IMG060_PANEL"
echo "### A. install v0.5.1 with docker compose, $(date -u +%FT%TZ)"
dc "$PJ" "$D" "$IMG051_OVPN" "$IMG051_PANEL" up -d --no-build 2>&1 | tail -2
waitlog "$OV" 'Initialization Sequence Completed' 240 || { echo "the v0.5.1 server did not serve"; docker logs "$OV" 2>&1 | tail -20; exit 1; }
ovpnwarn "$OV" >"$WORK/ovpnwarn-v051.txt"
echo "v0.5.1 start: start-script ERROR/WARNING lines: $(scriptnoise "$OV" | wc -l); OpenVPN WARNING lines: $(tr '\n' '|' <"$WORK/ovpnwarn-v051.txt" | cut -c1-200)"
for _ in $(seq 60); do api GET ping >/dev/null 2>&1 && break; sleep 2; done
echo "v0.5.1 panel /ping: $(api GET ping 2>&1 | head -c 80)"
echo "create olduser: $(api POST api/user/create "username=olduser&password=$UP_USER_PASS" 2>&1 | head -c 200)"
api GET 'api/user/config/show?username=olduser' >"$WORK/clientcfg/olduser.ovpn" || { echo "no config download"; exit 1; }
sed -n '/<ca>/,/<\/ca>/p' "$WORK/clientcfg/olduser.ovpn" | sed '1d;$d' >"$WORK/clientcfg/olduser-ca.pem"
ca051=$(asroot "sha256sum '$D/easyrsa_master/pki/ca.crt'" | cut -d' ' -f1)
echo "olduser.ovpn: $(wc -l <"$WORK/clientcfg/olduser.ovpn") lines; <ca> sha256 $(sha256sum <"$WORK/clientcfg/olduser-ca.pem" | cut -d' ' -f1); v0.5.1 pki/ca.crt sha256 $ca051"
r=$(client "$PJ-c-a" "$NET" "$WORK/clientcfg" "$(ipof "$OV")") || fail "olduser on v0.5.1"
echo "v0.5.1, olduser: $r"
asroot "mkdir -p '$WORK/base-v051' && cp -a '$D/easyrsa_master' '$D/ccd_master' '$D/state_master' '$D/audit_master' '$WORK/base-v051/'"

echo "### B. upgrade in place to this tree, $(date -u +%FT%TZ)"
git -C "$REPO" archive HEAD | tar -x -C "$D"
echo "--root-request (docker compose run --no-deps, the v0.5.1 stack running):"
dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-request 2>&1 | grep -v '^time=' | sed 's/^/  /'
asroot "cp '$D/easyrsa_master/pki/reqs/ca.req' '$WORK/transfer/ca.req'" || exit 1
docker run --rm --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$D/setup:/etc/openvpn/setup:ro" --entrypoint bash "$IMG060_OVPN" \
  /etc/openvpn/setup/root-ceremony.sh init 2>&1 | grep -v '^[.+*]*$' | tail -3 | sed 's/^/  ceremony: /'
echo yes | docker run --rm -i --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$WORK/transfer:/transfer" -v "$D/setup:/etc/openvpn/setup:ro" \
  --entrypoint bash "$IMG060_OVPN" /etc/openvpn/setup/root-ceremony.sh sign /transfer/ca.req 2>&1 | grep -E 'fingerprint|signed-until|bundle' | sed 's/^/  ceremony: /'
fp=$(asroot "sha256sum '$WORK/transfer/root-bundle/root-ca.crt'" | cut -d' ' -f1)
[ -n "$fp" ] || { echo "no root bundle"; exit 1; }
echo "$fp" >"$WORK/fp"
asroot "mkdir -p '$D/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$D/easyrsa_master/root-in/'"
dc "$PJ" "$D" "$IMG051_OVPN" "$IMG051_PANEL" stop ovpn-admin 2>&1 | tail -1
echo "--root-install (the panel stopped, the v0.5.1 VPN running):"
dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle \
  --root-fingerprint="$fp" >"$WORK/install-1.out" 2>&1
st=$?
grep -v '^time=' "$WORK/install-1.out" | sed 's/^/  /'
echo "install status: $st"
[ "$st" = 0 ] || fail "the install did not end with status 0"
r=$(client "$PJ-c-b1" "$NET" "$WORK/clientcfg" "$(ipof "$OV")") || fail "olduser on the v0.5.1 server after the install, before the recreation"
echo "v0.5.1 server still running after the install, olduser: $r"
dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" up -d --no-build --force-recreate openvpn ovpn-admin 2>&1 | tail -1
waitlog "$OV" 'Initialization Sequence Completed|^ERROR' 240
echo "v0.6.0 start: $(servedline)"
docker logs "$OV" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "the v0.6.0 start does not serve"
silent "$OV" "v0.6.0 start"
asroot "cd '$D/easyrsa_master' && for f in root-install.journal root-install.tmp; do [ -e \$f ] && echo \"left over: \$f\"; done; cd pki &&
  for f in root-ca.crt root-crl.pem root-ca.id ca-chain.crt server-chain.crt crl-bundle.pem legacy-ca.crt; do [ -s \$f ] || echo \"MISSING \$f\"; done
  cat root-ca.crt legacy-ca.crt | cmp -s - ca-chain.crt && echo 'ca-chain.crt == root-ca.crt + legacy-ca.crt' || echo 'MISMATCH ca-chain.crt'
  cmp -s server-chain.crt ca.crt && echo 'server-chain.crt == ca.crt (the root-signed issuing certificate)' || echo 'MISMATCH server-chain.crt'
  cmp -s ca.crt '$WORK/transfer/root-bundle/ca.crt' && echo 'ca.crt == the bundle ca.crt' || echo 'MISMATCH ca.crt'
  cmp -s legacy-ca.crt '$WORK/base-v051/easyrsa_master/pki/ca.crt' && echo 'legacy-ca.crt == the v0.5.1 ca.crt' || echo 'MISMATCH legacy-ca.crt'
  echo \"crl-bundle.pem: \$(grep -c 'BEGIN X509 CRL' crl-bundle.pem) CRLs; the 2nd is root-crl.pem: \$(sed -n '/BEGIN X509 CRL/,/END X509 CRL/p' crl-bundle.pem | tail -n +\$(( \$(sed -n '1,/END X509 CRL/p' crl-bundle.pem | wc -l) + 1 )) | cmp -s - root-crl.pem && echo yes || echo no)\"
  echo \"root-ca.id first line names root-ca.crt: \$( [ \"\$(head -1 root-ca.id)\" = \"\$(sha256sum root-ca.crt | cut -d' ' -f1)\" ] && echo yes || echo no)\"
  echo \"files under pki/ holding an encrypted private key: \$(grep -rl 'ENCRYPTED PRIVATE KEY' . | wc -l)\"" >"$WORK/files-b.txt"
sed 's/^/  /' "$WORK/files-b.txt"
grep -qE 'MISSING|MISMATCH|left over|: no$' "$WORK/files-b.txt" && fail "the files of the upgraded install"
r=$(client "$PJ-c-b2" "$NET" "$WORK/clientcfg" "$(ipof "$OV")") || fail "olduser on v0.6.0"
echo "v0.6.0, olduser with the v0.5.1 file unchanged: $r"
for _ in $(seq 60); do api GET ping >/dev/null 2>&1 && break; sleep 2; done
echo "v0.6.0 panel /ping: $(api GET ping 2>&1 | head -c 80)"

echo "### C. a second upgrade over the upgraded install, $(date -u +%FT%TZ)"
treestate "$D/easyrsa_master" >"$WORK/tree-c-before.txt"
nb=$(grep -c 'server-backup-[0-9]*/$' "$WORK/tree-c-before.txt")
dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" stop ovpn-admin 2>&1 | tail -1
dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle \
  --root-fingerprint="$fp" >"$WORK/install-2.out" 2>&1
st=$?
grep -v '^time=' "$WORK/install-2.out" | sed 's/^/  /'
echo "second install status: $st"
[ "$st" = 0 ] || fail "the second install did not end with status 0"
treestate "$D/easyrsa_master" >"$WORK/tree-c-mid.txt"
dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" up -d --no-build --force-recreate openvpn ovpn-admin 2>&1 | tail -1
waitlog "$OV" 'Initialization Sequence Completed|^ERROR' 240
echo "second v0.6.0 start: $(servedline)"
silent "$OV" "second v0.6.0 start"
docker logs "$OV" 2>&1 | grep -q 'Initialization Sequence Completed' || fail "the second start does not serve"
r=$(client "$PJ-c-c" "$NET" "$WORK/clientcfg" "$(ipof "$OV")") || fail "olduser after the second upgrade"
echo "after the second upgrade, olduser: $r"
treestate "$D/easyrsa_master" >"$WORK/tree-c-after.txt"
na=$(grep -c 'server-backup-[0-9]*/$' "$WORK/tree-c-after.txt")
echo "backup directories before/after: $nb/$na"
[ "$nb" = "$na" ] || fail "a backup directory was added or lost"
for pair in "before mid installer" "before after installer+start"; do
  read -r from to what <<<"$pair"
  ch=$(diff <(awk '{print $NF, $1}' "$WORK/tree-c-$from.txt" | sort) <(awk '{print $NF, $1}' "$WORK/tree-c-$to.txt" | sort) | grep -E '^[<>]' | awk '{print $2}' | sort -u | tr '\n' ' ')
  echo "changed by the second $what: ${ch:-nothing}"
  for f in $ch; do
    case $f in ./pki/crl.pem | ./pki/crl.der | ./pki/crl-bundle.pem | ./pki/crlnumber | ./pki/crlnumber.old | ./pki/index.txt.attr.old | ./pki/index.txt.old) ;;
      *) fail "the second upgrade changed $f" ;;
    esac
  done
done
for f in ca.crt legacy-ca.crt root-ca.crt root-crl.pem root-ca.id issued/server.crt private/server.key private/ca.key index.txt ca-chain.crt server-chain.crt; do
  a=$(grep " ./pki/$f\$" "$WORK/tree-c-before.txt" | cut -d' ' -f1) b=$(grep " ./pki/$f\$" "$WORK/tree-c-after.txt" | cut -d' ' -f1)
  [ -n "$a" ] && [ "$a" = "$b" ] || fail "pki/$f changed or is missing ($a -> $b)"
done
echo "unchanged by the second upgrade: ca.crt legacy-ca.crt root-ca.crt root-crl.pem root-ca.id issued/server.crt private/server.key private/ca.key index.txt ca-chain.crt server-chain.crt (sha256 compared)"

echo "### D. all or nothing: one root file removed at a time, $(date -u +%FT%TZ)"
k=0
for f in root-ca.crt root-crl.pem root-ca.id; do
  k=$((k + 1)); p=${PJ}aon$k; A=$WORK/aon-$k
  asroot "mkdir -p '$A' && cp '$D/docker-compose.yaml' '$A/' && cp -a '$D/easyrsa_master' '$D/ccd_master' '$D/audit_master' '$A/' && mkdir -p '$A/state_master' && rm '$A/easyrsa_master/pki/$f'"
  NETK=$((10 + k)) dc "$p" "$A" "$IMG060_OVPN" "$IMG060_PANEL" up -d --no-build openvpn 2>&1 | tail -1
  waitlog "$p-openvpn-1" '^ERROR|Initialization Sequence Completed' 120
  line=$(docker logs "$p-openvpn-1" 2>&1 | grep -E '^ERROR|Initialization Sequence Completed' | head -1 | cut -c1-240)
  echo "without pki/$f: $line"
  [ "$line" = "ERROR: the root files in pki/ are incomplete: pki/$f. Only the installer writes them. Run it again with your bundle: docs/ROOT-CA.md." ] || fail "the start did not refuse naming pki/$f"
  sleep 45
  docker logs "$p-openvpn-1" 2>&1 | grep -q 'Initialization Sequence Completed' && fail "the start without pki/$f served"
  echo "  after 45 s more: $(docker logs "$p-openvpn-1" 2>&1 | grep -c 'Initialization Sequence Completed') 'Initialization Sequence Completed' lines; container $(docker inspect -f '{{.State.Status}}' "$p-openvpn-1")"
  r=$(client "$p-c" "${p}_ovpn" "$WORK/clientcfg" "$(ipof "$p-openvpn-1")") && fail "olduser connected to a start without pki/$f"
  echo "  olduser: $r"
  NETK=$((10 + k)) dc "$p" "$A" "$IMG060_OVPN" "$IMG060_PANEL" down 2>&1 | tail -1
done
# Recorded, outside the card's rows: all three root files gone (the upgraded install), and a v0.5.1 install that never got a root, both
# started by this tree. 7.1 says neither serves: the first is "ca.crt missing"/S3 territory, the second is S3 (D12, "not started"). The
# second is not built (S3 needs S0 and S1, D11, which are not built either); the row says what the start does today. Pass for the first:
# it does not serve (never a silent single-authority fallback). The second is printed and not counted.
for row in "upgraded-without-all-three" "v051-never-rooted"; do
  k=$((k + 1)); p=${PJ}aon$k; A=$WORK/aon-$k
  if [ "$row" = upgraded-without-all-three ]; then
    asroot "mkdir -p '$A' && cp '$D/docker-compose.yaml' '$A/' && cp -a '$D/easyrsa_master' '$D/ccd_master' '$D/audit_master' '$A/' && mkdir -p '$A/state_master' && rm '$A/easyrsa_master/pki/root-ca.crt' '$A/easyrsa_master/pki/root-crl.pem' '$A/easyrsa_master/pki/root-ca.id'"
  else
    asroot "mkdir -p '$A' && cp '$D/docker-compose.yaml' '$A/' && cp -a '$WORK/base-v051/easyrsa_master' '$WORK/base-v051/ccd_master' '$WORK/base-v051/audit_master' '$A/' && mkdir -p '$A/state_master'"
  fi
  NETK=$((10 + k)) dc "$p" "$A" "$IMG060_OVPN" "$IMG060_PANEL" up -d --no-build openvpn 2>&1 | tail -1
  waitlog "$p-openvpn-1" '^ERROR|Initialization Sequence Completed' 120
  sleep 20
  line=$(docker logs "$p-openvpn-1" 2>&1 | grep -E '^ERROR|Initialization Sequence Completed' | head -1 | cut -c1-300)
  r=$(client "$p-c" "${p}_ovpn" "$WORK/clientcfg" "$(ipof "$p-openvpn-1")")
  echo "$row: $line; olduser: $r"
  if [ "$row" = upgraded-without-all-three ]; then
    docker logs "$p-openvpn-1" 2>&1 | grep -q 'Initialization Sequence Completed' && fail "the upgraded install without its three root files served"
  else
    echo "  (recorded, not counted: 7.1 row S3 / D12 says not started; S3 is not built)"
  fi
  NETK=$((10 + k)) dc "$p" "$A" "$IMG060_OVPN" "$IMG060_PANEL" down 2>&1 | tail -1
done

echo "### E. refusals with nothing changed: the panel answering, a pending renewal, $(date -u +%FT%TZ)"
p=${PJ}pe; E=$WORK/pe; APIC=$p-openvpn-1
asroot "mkdir -p '$E' && cp '$D/docker-compose.yaml' '$E/' && cp -a '$WORK/base-v051/easyrsa_master' '$WORK/base-v051/ccd_master' '$WORK/base-v051/audit_master' '$WORK/base-v051/state_master' '$E/' &&
  mkdir -p '$E/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$E/easyrsa_master/root-in/'"
NETK=20 dc "$p" "$E" "$IMG051_OVPN" "$IMG051_PANEL" up -d --no-build 2>&1 | tail -1
waitlog "$APIC" 'Initialization Sequence Completed' 240 || fail "the v0.5.1 copy did not serve"
for _ in $(seq 60); do api GET ping >/dev/null 2>&1 && break; sleep 2; done
treestate "$E/easyrsa_master" >"$WORK/tree-e-0.txt"
NETK=20 dc "$p" "$E" "$IMG060_OVPN" "$IMG060_PANEL" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle \
  --root-fingerprint="$fp" >"$WORK/install-e1.out" 2>&1
st=$?
echo "the panel answering: status $st: $(grep -v '^time=' "$WORK/install-e1.out" | grep -v Container | tr '\n' ' ' | cut -c1-300)"
treestate "$E/easyrsa_master" >"$WORK/tree-e-1.txt"
if [ "$st" = 1 ] && grep -q "something answers on the panel's port" "$WORK/install-e1.out"; then :; else fail "no refusal while the panel answers"; fi
if cmp -s "$WORK/tree-e-0.txt" "$WORK/tree-e-1.txt"; then echo "  nothing changed under easyrsa_master"; else fail "the refusal changed files"; fi
echo "the v0.5.1 panel renews the server certificate: $(api POST api/server/renew '' 2>&1 | head -c 200)"
NETK=20 dc "$p" "$E" "$IMG051_OVPN" "$IMG051_PANEL" stop ovpn-admin 2>&1 | tail -1
echo "  server-renewal.json: $(asroot "cat '$E/easyrsa_master/pki/server-renewal.json'" | tr -d '\n' | cut -c1-120)"
treestate "$E/easyrsa_master" >"$WORK/tree-e-2.txt"
NETK=20 dc "$p" "$E" "$IMG060_OVPN" "$IMG060_PANEL" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle \
  --root-fingerprint="$fp" >"$WORK/install-e2.out" 2>&1
st=$?
echo "a pending renewal: status $st: $(grep -v '^time=' "$WORK/install-e2.out" | grep -v Container | tr '\n' ' ' | cut -c1-300)"
treestate "$E/easyrsa_master" >"$WORK/tree-e-3.txt"
if [ "$st" = 1 ] && grep -q "a server certificate renewal is pending. Finish it first (restart openvpn, then Confirm in the panel), then run this command again. Nothing was changed." "$WORK/install-e2.out"; then :; else
  fail "no refusal of a pending renewal"
fi
if cmp -s "$WORK/tree-e-2.txt" "$WORK/tree-e-3.txt"; then echo "  nothing changed under easyrsa_master"; else fail "the refusal changed files"; fi
NETK=20 dc "$p" "$E" "$IMG051_OVPN" "$IMG051_PANEL" down 2>&1 | tail -1

dc "$PJ" "$D" "$IMG060_OVPN" "$IMG060_PANEL" down 2>&1 | tail -1
echo "### end $(date -u +%FT%TZ): $fails failure(s)"
[ "$fails" = 0 ]
