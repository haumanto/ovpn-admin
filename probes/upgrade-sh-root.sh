#!/usr/bin/env bash
# v0.6.0: scripts/upgrade.sh, the owner's command, on a real v0.5.1 install upgraded in place (SPEC.md 7.3, 11.1 steps 6 to 8). The same
# sequence as probes/rootca-upgrade.sh, driven through the script instead of by hand. Measurement only; nothing in the repository changes.
#
#   WORK=<empty dir> IMG051_OVPN=.. IMG051_PANEL=.. IMG060_OVPN=<name> IMG060_PANEL=<name> [UPSH=<file>] bash probes/upgrade-sh-root.sh
#
# IMG051_*: the images built from the tree of v0.5.1 (V051, default 0f664e7). IMG060_*: the names the new images get; the script builds them
# (--root-request runs "build --pull" on the compose file, which names them). UPSH: a scripts/upgrade.sh to test instead of the one of HEAD
# (its sha256 is printed). Every run of the script is as root in the runner container (probes/upgrade-sh-lib.sh), as under sudo.
#   A. install:  the v0.5.1 tree started with docker compose; its panel makes olduser; the config is downloaded; olduser 3 of 3 pings. A copy
#                of the data directories is kept in WORK/base-v051 for probes/upgrade-sh-kill.sh.
#   B. upgrade:  this tree over the same directory (the owner's checkout of v0.6.0). Then, with olduser connected all the time:
#                --root-request --dry-run, --root-request, the ceremony (setup/root-ceremony.sh, no network), the bundle copied to
#                easyrsa_master/root-in/, --root-bundle --dry-run, --root-bundle. Pass: each dry run changes no file under the project and
#                no container; --root-request leaves the stack running on v0.5.1 and olduser connected; --root-bundle ends with status 0,
#                the start is silent, the files are the upgraded install's, olduser (the v0.5.1 file unchanged) 3 of 3 pings after it, and
#                the live client saw its tunnel drop once and come back.
#   C. a second run of the same --root-bundle on the upgraded install. Pass: status 0, the start silent, olduser 3 of 3, no backup directory
#                added under pki/, and no file under easyrsa_master changed but the CRL files that every run and every start write again.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to an empty directory}
V051=${V051:-0f664e7}
PJ=${NAME:-tbe19up}
K=${NETK:-1}
PORT=${PANELPORT:-18301}
[ -z "$(find "$WORK" -mindepth 1 -maxdepth 1 2>/dev/null)" ] || { echo "WORK $WORK is not empty"; exit 2; }
# shellcheck source=probes/upgrade-sh-lib.sh
. "$HERE/upgrade-sh-lib.sh"
PASSENV=(-e EASYRSA_PASSIN=env:RP -e EASYRSA_PASSOUT=env:RP -e "RP=probe passphrase of a throwaway root")
D=$WORK/proj
OV=$PJ-openvpn-1
NET=${PJ}_ovpn

fails=0
fail() { fails=$((fails + 1)); echo "  FAIL: $*"; }
mkdir -p "$D" "$WORK/clientcfg" "$WORK/transfer" "$WORK/root-ca"
api() { # api METHOD PATH [DATA]: the panel's API through the namespace of the openvpn container (the panel shares it)
  local auth
  auth=$(printf '%s:%s' "$BASIC_USERNAME" "$BASIC_PASSWORD" | base64 -w0)
  if [ "$1" = POST ]; then
    docker run --rm --network "container:$OV" --entrypoint wget "$IMG051_OVPN" -q -O- --header "Authorization: Basic $auth" --post-data "$3" "http://127.0.0.1:8080/$2"
  else
    docker run --rm --network "container:$OV" --entrypoint wget "$IMG051_OVPN" -q -O- --header "Authorization: Basic $auth" "http://127.0.0.1:8080/$2"
  fi
}
silent() { # silent CONTAINER WHAT: no ERROR/WARN line of the start script; no OpenVPN WARNING that the v0.5.1 start did not print
  local n extra
  n=$(scriptnoise "$1" | wc -l)
  extra=$(ovpnwarn "$1" | grep -vxF -f "$WORK/ovpnwarn-v051.txt")
  echo "$2: start-script ERROR/WARNING lines: $n; OpenVPN WARNING lines not in the v0.5.1 start: $(printf '%s' "$extra" | grep -c .)"
  scriptnoise "$1" | head -3 | cut -c1-220 | sed 's/^/  /'
  [ "$n" = 0 ] && [ -z "$extra" ] || fail "$2 is not silent"
}
# projstate: every file under the project dir, with its sha256, but the files that the running v0.5.1 stack writes by itself (the VPN's and
# the panel's own logs and records under state_master/, the connection audit audit_master/audit.tsv, the panel's expiry-notice record
# pki/cert-notify-state.json), and the project's containers (id, image, state). dryrun_events T0 T1: what docker reports for the
# project's containers between two times (create, start, stop, die, exec...); a dry run must make none.
projstate() {
  asroot "cd '$D' && find . -type d | sed 's|\$|/|' | sort; find . -type f ! -path './state_master/*' ! -path './audit_master/audit.tsv' ! -path './easyrsa_master/pki/cert-notify-state.json' -print0 | sort -z | xargs -0 sha256sum"
  docker ps -a --filter "label=com.docker.compose.project=$PJ" --format '{{.ID}} {{.Image}} {{.State}} {{.Names}}' | sort
}
dryrun_events() { docker events --since "$1" --until "$2" --filter "label=com.docker.compose.project=$PJ" --format '{{.Type}} {{.Action}} {{.Actor.Attributes.name}}'; }
showrun() { # showrun WHAT: the output of the last upsh, without the panel's log lines, indented
  echo "$1: status $st"
  printf '%s\n' "$out" | grep -v '^time=' | sed 's/^/  | /'
}

UPSHFILE=${UPSH:-}
echo "### tree $(git -C "$REPO" rev-parse --short HEAD); v0.5.1 = $V051; images $IMG051_OVPN $IMG051_PANEL -> (built by the script) $IMG060_OVPN $IMG060_PANEL; runner $RUNNER"
echo "### A. install v0.5.1 with docker compose, $(date -u +%FT%TZ)"
echo "compose file of v0.5.1: $(mkproj "$D" "$V051" "$IMG051_OVPN" "$IMG051_PANEL" "$K" "$PORT") lines differ from the shipped file (image names, published ports, subnets)"
pc "$PJ" "$D" up -d --no-build 2>&1 | tail -1
waitlog "$OV" 'Initialization Sequence Completed' 240 || { echo "the v0.5.1 server did not serve"; docker logs "$OV" 2>&1 | tail -20; exit 1; }
ovpnwarn "$OV" >"$WORK/ovpnwarn-v051.txt"
for _ in $(seq 60); do api GET ping >/dev/null 2>&1 && break; sleep 2; done
echo "v0.5.1 panel /ping: $(api GET ping 2>&1 | head -c 80)"
echo "create olduser: $(api POST api/user/create "username=olduser&password=$UP_USER_PASS" 2>&1 | head -c 200)"
api GET 'api/user/config/show?username=olduser' >"$WORK/clientcfg/olduser.ovpn" || { echo "no config download"; exit 1; }
echo "create liveuser (the live client's own user): $(api POST api/user/create "username=liveuser&password=$UP_USER_PASS" 2>&1 | head -c 200)"
api GET 'api/user/config/show?username=liveuser' >"$WORK/clientcfg/liveuser.ovpn" || { echo "no config download"; exit 1; }
echo "olduser.ovpn: $(wc -l <"$WORK/clientcfg/olduser.ovpn") lines; v0.5.1 pki/ca.crt sha256 $(asroot "sha256sum '$D/easyrsa_master/pki/ca.crt'" | cut -d' ' -f1)"
r=$(oclient "$PJ-c-a" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser on v0.5.1"
echo "v0.5.1, olduser (remote: the service name openvpn, port 1194): $r"
asroot "mkdir -p '$WORK/base-v051' && cp -a '$D/easyrsa_master' '$D/ccd_master' '$D/state_master' '$D/audit_master' '$WORK/base-v051/'"

echo "### B. the owner's checkout of this tree over the same directory, then scripts/upgrade.sh, $(date -u +%FT%TZ)"
echo "compose file of this tree: $(mkproj "$D" HEAD "$IMG060_OVPN" "$IMG060_PANEL" "$K" "$PORT") lines differ from the shipped file"
if [ -n "$UPSHFILE" ]; then cp "$UPSHFILE" "$D/scripts/upgrade.sh"; fi
echo "scripts/upgrade.sh under test: sha256 $(sha256sum <"$D/scripts/upgrade.sh" | cut -c1-16); HEAD's: $(git -C "$REPO" show HEAD:scripts/upgrade.sh | sha256sum | cut -c1-16)"
liveclient_start "$PJ-live" "$NET" "$WORK/clientcfg" openvpn 1194 2400 liveuser
waitlog "$PJ-live" ' ok$' 60 && echo "live client (liveuser, a v0.5.1 download): connected, one ping a second from now on"
c0=$(docker ps --filter "label=com.docker.compose.project=$PJ" --format '{{.ID}} {{.Image}}' | sort | tr '\n' ' ')

projstate >"$WORK/state-b0.txt"
e0=$(date +%s)
upsh "$PJ-run-req-dry" "$D" "$PJ" "$PORT" -- --root-request --dry-run --yes
e1=$(date +%s)
showrun "--root-request --dry-run"
projstate >"$WORK/state-b1.txt"
[ "$st" = 0 ] || fail "--root-request --dry-run"
if cmp -s "$WORK/state-b0.txt" "$WORK/state-b1.txt"; then echo "  the dry run changed no file under the project and no container"; else fail "the dry run of --root-request changed something"; diff "$WORK/state-b0.txt" "$WORK/state-b1.txt" | head -5; fi
ev=$(dryrun_events "$e0" "$((e1 + 1))")
echo "  docker events of the project's containers during the dry run: $(printf '%s' "$ev" | grep -c .) $(printf '%s' "$ev" | tr '\n' ';' | cut -c1-200)"
[ -z "$ev" ] || fail "the dry run of --root-request made docker events"

upsh "$PJ-run-req" "$D" "$PJ" "$PORT" -- --root-request --yes
echo "--root-request: status $st"
printf '%s\n' "$out" | grep -v '^time=' | grep -vE '^#[0-9]+ |^ *[=>-]|naming to|exporting|DONE|CACHED|resolve|transferring|load ' | sed 's/^/  | /'
[ "$st" = 0 ] || fail "--root-request"
c1=$(docker ps --filter "label=com.docker.compose.project=$PJ" --format '{{.ID}} {{.Image}}' | sort | tr '\n' ' ')
echo "  containers before: $c0"
echo "  containers after:  $c1"
[ "$c0" = "$c1" ] || fail "--root-request changed the running containers"
echo "  images the script built: $(docker image inspect -f '{{.Id}}' "$IMG060_OVPN" | cut -c8-19) $IMG060_OVPN, $(docker image inspect -f '{{.Id}}' "$IMG060_PANEL" | cut -c8-19) $IMG060_PANEL"
asroot "cp '$D/easyrsa_master/pki/reqs/ca.req' '$WORK/transfer/ca.req'" || exit 1
echo "  ca.req sha256: $(asroot "sha256sum '$WORK/transfer/ca.req'" | cut -d' ' -f1) (the script printed: $(printf '%s' "$out" | grep -o 'write it on paper: [0-9a-f]*' | cut -d' ' -f5))"
r=$(oclient "$PJ-c-b0" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser after --root-request"
echo "  olduser after --root-request (the v0.5.1 stack): $r"

docker run --rm --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$D/setup:/etc/openvpn/setup:ro" --entrypoint bash "$IMG060_OVPN" \
  /etc/openvpn/setup/root-ceremony.sh init 2>&1 | grep -v '^[.+*]*$' | tail -3 | sed 's/^/  ceremony: /'
echo yes | docker run --rm -i --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$WORK/transfer:/transfer" -v "$D/setup:/etc/openvpn/setup:ro" \
  --entrypoint bash "$IMG060_OVPN" /etc/openvpn/setup/root-ceremony.sh sign /transfer/ca.req 2>&1 | grep -E 'fingerprint|signed-until|bundle' | sed 's/^/  ceremony: /'
fp=$(asroot "sha256sum '$WORK/transfer/root-bundle/root-ca.crt'" | cut -d' ' -f1)
[ -n "$fp" ] || { echo "no root bundle"; exit 1; }
echo "$fp" >"$WORK/fp"
asroot "mkdir -p '$D/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$D/easyrsa_master/root-in/'"

projstate >"$WORK/state-b2.txt"
e0=$(date +%s)
upsh "$PJ-run-inst-dry" "$D" "$PJ" "$PORT" -- --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint "$fp" --dry-run --yes
e1=$(date +%s)
showrun "--root-bundle --dry-run"
projstate >"$WORK/state-b3.txt"
[ "$st" = 0 ] || fail "--root-bundle --dry-run"
if cmp -s "$WORK/state-b2.txt" "$WORK/state-b3.txt"; then echo "  the dry run changed no file under the project and no container"; else fail "the dry run of --root-bundle changed something"; diff "$WORK/state-b2.txt" "$WORK/state-b3.txt" | head -5; fi
ev=$(dryrun_events "$e0" "$((e1 + 1))")
echo "  docker events of the project's containers during the dry run: $(printf '%s' "$ev" | grep -c .) $(printf '%s' "$ev" | tr '\n' ';' | cut -c1-200)"
[ -z "$ev" ] || fail "the dry run of --root-bundle made docker events"
asroot "ls '$D/backups' 2>/dev/null | wc -l" | sed 's/^/  backup archives after the dry run: /'

t0=$(date +%s)
upsh "$PJ-run-inst" "$D" "$PJ" "$PORT" -- --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint "$fp" --yes
t1=$(date +%s)
showrun "--root-bundle"
[ "$st" = 0 ] || fail "--root-bundle did not end with status 0"
waitlog "$OV" 'Initialization Sequence Completed|^ERROR' 60
echo "v0.6.0 start: $(docker logs "$OV" 2>&1 | grep -E 'Initialization Sequence Completed|^ERROR' | head -1 | cut -c1-200)"
silent "$OV" "v0.6.0 start"
asroot "cd '$D/easyrsa_master' && for f in root-install.journal root-install.tmp; do [ -e \$f ] && echo \"left over: \$f\"; done; cd pki &&
  for f in root-ca.crt root-crl.pem root-ca.id ca-chain.crt server-chain.crt crl-bundle.pem legacy-ca.crt; do [ -s \$f ] || echo \"MISSING \$f\"; done
  cat root-ca.crt legacy-ca.crt | cmp -s - ca-chain.crt && echo 'ca-chain.crt == root-ca.crt + legacy-ca.crt' || echo 'MISMATCH ca-chain.crt'
  cmp -s server-chain.crt ca.crt && echo 'server-chain.crt == ca.crt (the root-signed issuing certificate)' || echo 'MISMATCH server-chain.crt'
  cmp -s ca.crt '$WORK/transfer/root-bundle/ca.crt' && echo 'ca.crt == the bundle ca.crt' || echo 'MISMATCH ca.crt'
  cmp -s legacy-ca.crt '$WORK/base-v051/easyrsa_master/pki/ca.crt' && echo 'legacy-ca.crt == the v0.5.1 ca.crt' || echo 'MISMATCH legacy-ca.crt'
  echo \"crl-bundle.pem: \$(grep -c 'BEGIN X509 CRL' crl-bundle.pem) CRLs\"
  echo \"backup directories under pki/: \$(ls -d server-backup-* 2>/dev/null | wc -l)\"
  echo \"backup archives: \$(ls ../../backups | tr '\n' ' ')\"" >"$WORK/files-b.txt"
sed 's/^/  /' "$WORK/files-b.txt"
grep -qE 'MISSING|MISMATCH|left over' "$WORK/files-b.txt" && fail "the files of the upgraded install"
r=$(oclient "$PJ-c-b2" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser on v0.6.0"
echo "v0.6.0, olduser with the v0.5.1 file unchanged: $r"
echo "live client during the whole of --root-bundle ($((t1 - t0)) s): $(docker logs "$PJ-live" 2>&1 | awk -v a="$t0" -v b="$t1" '$1 >= a && $1 <= b {n[$2]++} END {printf "ok %d, lost %d", n["ok"], n["lost"]}')"
docker logs "$PJ-live" 2>&1 | awk -v a="$t0" -v b="$t1" '$1 >= a && $1 <= b' | awk 'p != $2 {print "  live client from " $1 ": " $2; p = $2}' | head -8

echo "### C. the same --root-bundle a second time over the upgraded install, $(date -u +%FT%TZ)"
treestate "$D/easyrsa_master" >"$WORK/tree-c-before.txt"
nb=$(grep -c 'server-backup-[0-9]*/$' "$WORK/tree-c-before.txt")
na0=$(asroot "ls '$D/backups' | wc -l")
upsh "$PJ-run-inst2" "$D" "$PJ" "$PORT" -- --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint "$fp" --yes
showrun "second --root-bundle"
[ "$st" = 0 ] || fail "the second --root-bundle did not end with status 0"
waitlog "$OV" 'Initialization Sequence Completed|^ERROR' 60
silent "$OV" "second v0.6.0 start"
r=$(oclient "$PJ-c-c" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser after the second run"
echo "after the second run, olduser: $r"
treestate "$D/easyrsa_master" >"$WORK/tree-c-after.txt"
na=$(grep -c 'server-backup-[0-9]*/$' "$WORK/tree-c-after.txt")
echo "backup directories under pki/ before/after: $nb/$na; backup archives of the script before/after: $na0/$(asroot "ls '$D/backups' | wc -l")"
[ "$nb" = "$na" ] || fail "a backup directory under pki/ was added or lost"
ch=$(diff <(awk '{print $NF, $1}' "$WORK/tree-c-before.txt" | sort) <(awk '{print $NF, $1}' "$WORK/tree-c-after.txt" | sort) | grep -E '^[<>]' | awk '{print $2}' | sort -u | tr '\n' ' ')
echo "changed under easyrsa_master by the second run and its start: ${ch:-nothing}"
for f in $ch; do
  case $f in ./pki/crl.pem | ./pki/crl.der | ./pki/crl-bundle.pem | ./pki/crlnumber | ./pki/crlnumber.old | ./pki/index.txt.attr.old | ./pki/index.txt.old) ;;
    *) fail "the second run changed $f" ;;
  esac
done
for f in ca.crt legacy-ca.crt root-ca.crt root-crl.pem root-ca.id issued/server.crt private/server.key private/ca.key index.txt ca-chain.crt server-chain.crt; do
  a=$(grep " ./pki/$f\$" "$WORK/tree-c-before.txt" | cut -d' ' -f1) b=$(grep " ./pki/$f\$" "$WORK/tree-c-after.txt" | cut -d' ' -f1)
  [ -n "$a" ] && [ "$a" = "$b" ] || fail "pki/$f changed or is missing ($a -> $b)"
done
echo "unchanged by the second run (sha256): ca.crt legacy-ca.crt root-ca.crt root-crl.pem root-ca.id issued/server.crt private/server.key private/ca.key index.txt ca-chain.crt server-chain.crt"
docker logs "$PJ-live" 2>/dev/null | awk 'p != $2 {print "  live client from " $1 ": " $2; p = $2}' | head -12
echo "live client over B and C: $(liveclient_report "$PJ-live")"

pc "$PJ" "$D" down 2>&1 | tail -1
for c in $(docker ps -a --format '{{.Names}}' | grep "^$PJ-"); do docker rm -f "$c" >/dev/null; done
echo "### end $(date -u +%FT%TZ): $fails failure(s)"
[ "$fails" = 0 ]
