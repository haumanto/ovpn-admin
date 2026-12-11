#!/usr/bin/env bash
# v0.6.0, "Before a tag" items 4 and 5 (RELEASE-v0.6.0.md) on the real path: scripts/upgrade.sh, the owner's command, on a real v0.5.1 install
# upgraded in place with the shipped compose file and real images (the rig of probes/upgrade-sh-root.sh). Measurement only; nothing in the
# repository changes.
#
#   WORK=<empty dir> IMG051_OVPN=.. IMG051_PANEL=.. IMG060_OVPN=<name> IMG060_PANEL=<name> [TIP_UPSH=<file>] bash probes/upgrade-sh-gate.sh
#
# IMG051_*: the images built from the tree of v0.5.1 (V051, default 0f664e7). IMG060_*: the names the new images get; the script builds them.
# TIP_UPSH: a scripts/upgrade.sh from before this change, run once more on row D to measure how long it took to say the same thing.
#   A.  install: the v0.5.1 tree started with docker compose; olduser 3 of 3 pings.
#   B1. no root, no v0.6.0 master: this tree over the same directory, then the upgrade of every release (no root flag), as --dry-run and as a
#       real run. Pass: status non-zero, the refusal names docs/ROOT-CA.md and the root flags, no file under the project changed (but those
#       the running v0.5.1 stack writes by itself), the containers the same, 0 docker events of the project's containers.
#   B2. the same install with the root flags: --root-request, the ceremony, --root-bundle. Pass: status 0, no failed-start line, olduser 3/3.
#   C.  a healthy start on the path of every release: the stack stopped, then the plain command. Pass: status 0, the management interface
#       answered, no failed-start line, no record start-wait in the container, olduser 3 of 3.
#   D.  a start forced to wait: pki/root-crl.pem moved aside (the root files incomplete: the start waits, SPEC.md 7.1, D24), the stack stopped,
#       the plain command. Pass: status non-zero within 30 s, the record's sentence and "the VPN is NOT serving" printed. Then the file put
#       back: the waiting container goes on by itself, serves, and the record is gone.
#   E.  a start forced to end: easy-rsa's lock file pki/lock.file left behind (the release note's "stale easy-rsa lock file"), the stack
#       stopped, the plain command. Pass: status non-zero within 30 s, the exit status and the lock-file line printed. Then the lock file
#       removed and the plain command again: status 0, olduser 3 of 3.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to an empty directory}
V051=${V051:-0f664e7}
PJ=${NAME:-tbdgate}
K=${NETK:-1}
PORT=${PANELPORT:-18321}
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
# projstate and dryrun_events: as in probes/upgrade-sh-root.sh (every file under the project with its sha256, but what the running stack writes
# by itself; the project's containers; docker's events of the project's containers between two times)
projstate() {
  asroot "cd '$D' && find . -type d | sed 's|\$|/|' | sort; find . -type f ! -path './state_master/*' ! -path './audit_master/audit.tsv' ! -path './easyrsa_master/pki/cert-notify-state.json' -print0 | sort -z | xargs -0 sha256sum"
  docker ps -a --filter "label=com.docker.compose.project=$PJ" --format '{{.ID}} {{.Image}} {{.State}} {{.Names}}' | sort
}
dryrun_events() { docker events --since "$1" --until "$2" --filter "label=com.docker.compose.project=$PJ" --format '{{.Type}} {{.Action}} {{.Actor.Attributes.name}}'; }
showrun() { # showrun WHAT: the output of the last upsh, without the panel's log lines and the build's lines, indented
  echo "$1: status $st, $2 s"
  printf '%s\n' "$out" | grep -v '^time=' | grep -vE '^#[0-9]+ |^ *[=>-]|naming to|exporting|DONE|CACHED|resolve|transferring|load |^\+ ' | sed 's/^/  | /'
}
record() { docker exec "$OV" sh -c 'f=/var/lib/ovpn-admin/control/start-wait; if [ -e "$f" ]; then echo "record start-wait: $(cat "$f")"; else echo "record start-wait: none"; fi' 2>&1 | cut -c1-260; }
failedline() { printf '%s\n' "$out" | grep -E 'the start of the openvpn container FAILED|the VPN is NOT serving' | head -3 | cut -c1-400; }
plain() { # plain NAME: the stack stopped (so that the plain command makes a real start), then the upgrade of every release; sets st, out, secs
  pc "$PJ" "$D" stop >/dev/null 2>&1
  local a
  a=$(date +%s)
  upsh "$1" "$D" "$PJ" "$PORT" -- --yes --mgmt-timeout 180
  secs=$(($(date +%s) - a))
}

echo "### tree $(git -C "$REPO" rev-parse --short HEAD); v0.5.1 = $V051; images $IMG051_OVPN $IMG051_PANEL -> (built by the script) $IMG060_OVPN $IMG060_PANEL; runner $RUNNER"
echo "### A. install v0.5.1 with docker compose, $(date -u +%FT%TZ)"
echo "compose file of v0.5.1: $(mkproj "$D" "$V051" "$IMG051_OVPN" "$IMG051_PANEL" "$K" "$PORT") lines differ from the shipped file"
pc "$PJ" "$D" up -d --no-build 2>&1 | tail -1
waitlog "$OV" 'Initialization Sequence Completed' 240 || { echo "the v0.5.1 server did not serve"; docker logs "$OV" 2>&1 | tail -20; exit 1; }
for _ in $(seq 60); do api GET ping >/dev/null 2>&1 && break; sleep 2; done
echo "create olduser: $(api POST api/user/create "username=olduser&password=$UP_USER_PASS" 2>&1 | head -c 200)"
api GET 'api/user/config/show?username=olduser' >"$WORK/clientcfg/olduser.ovpn" || { echo "no config download"; exit 1; }
r=$(oclient "$PJ-c-a" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser on v0.5.1"
echo "v0.5.1, olduser: $r"

echo "### B1. this tree over the same directory; the upgrade of every release without a root, $(date -u +%FT%TZ)"
echo "compose file of this tree: $(mkproj "$D" HEAD "$IMG060_OVPN" "$IMG060_PANEL" "$K" "$PORT") lines differ from the shipped file"
echo "scripts/upgrade.sh under test: sha256 $(sha256sum <"$D/scripts/upgrade.sh" | cut -c1-16)"
for mode in dry-run real; do
  args=(--yes)
  [ "$mode" = real ] || args+=(--dry-run)
  projstate >"$WORK/state-b1-$mode-0.txt"
  e0=$(date +%s)
  upsh "$PJ-b1-$mode" "$D" "$PJ" "$PORT" -- "${args[@]}"
  e1=$(date +%s)
  showrun "B1 plain path ($mode)" "$((e1 - e0))"
  projstate >"$WORK/state-b1-$mode-1.txt"
  [ "$st" != 0 ] || fail "B1 ($mode): a master without a root was upgraded (status 0)"
  printf '%s\n' "$out" | grep -q 'ERROR: this master has no root .*docs/ROOT-CA.md.*--root-request.*--root-bundle DIR --root-fingerprint HEX' || fail "B1 ($mode): no refusal sentence"
  if cmp -s "$WORK/state-b1-$mode-0.txt" "$WORK/state-b1-$mode-1.txt"; then
    echo "  files under the project changed: 0; containers changed: 0"
  else
    fail "B1 ($mode): the refusal changed something"
    diff "$WORK/state-b1-$mode-0.txt" "$WORK/state-b1-$mode-1.txt" | head -5
  fi
  ev=$(dryrun_events "$e0" "$((e1 + 1))")
  echo "  docker events of the project's containers during the run: $(printf '%s' "$ev" | grep -c .) $(printf '%s' "$ev" | tr '\n' ';' | cut -c1-200)"
  [ -z "$ev" ] || fail "B1 ($mode): docker events"
  echo "  backup archives: $(asroot "ls '$D/backups' 2>/dev/null | wc -l")"
done
r=$(oclient "$PJ-c-b1" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser after the refusal"
echo "  olduser after the refusals (the v0.5.1 stack, untouched): $r"

echo "### B2. the same install with the root flags, $(date -u +%FT%TZ)"
upsh "$PJ-b2-req" "$D" "$PJ" "$PORT" -- --root-request --yes
echo "--root-request: status $st"
[ "$st" = 0 ] || { fail "--root-request"; printf '%s\n' "$out" | tail -20; }
asroot "cp '$D/easyrsa_master/pki/reqs/ca.req' '$WORK/transfer/ca.req'" || exit 1
docker run --rm --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$D/setup:/etc/openvpn/setup:ro" --entrypoint bash "$IMG060_OVPN" \
  /etc/openvpn/setup/root-ceremony.sh init 2>&1 | grep -v '^[.+*]*$' | tail -2 | sed 's/^/  ceremony: /'
echo yes | docker run --rm -i --network none "${PASSENV[@]}" -v "$WORK/root-ca:/root-ca" -v "$WORK/transfer:/transfer" -v "$D/setup:/etc/openvpn/setup:ro" \
  --entrypoint bash "$IMG060_OVPN" /etc/openvpn/setup/root-ceremony.sh sign /transfer/ca.req 2>&1 | grep -E 'fingerprint|signed-until' | sed 's/^/  ceremony: /'
fp=$(asroot "sha256sum '$WORK/transfer/root-bundle/root-ca.crt'" | cut -d' ' -f1)
[ -n "$fp" ] || { echo "no root bundle"; exit 1; }
asroot "mkdir -p '$D/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$D/easyrsa_master/root-in/'"
a=$(date +%s)
upsh "$PJ-b2-inst" "$D" "$PJ" "$PORT" -- --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint "$fp" --yes
showrun "B2 --root-bundle" "$(($(date +%s) - a))"
[ "$st" = 0 ] || fail "B2: --root-bundle did not end with status 0"
[ -z "$(failedline)" ] || fail "B2: a failed start was reported for a start that served"
r=$(oclient "$PJ-c-b2" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser on v0.6.0"
echo "  olduser on v0.6.0 with its v0.5.1 file: $r; $(record)"

echo "### C. a healthy start on the path of every release (the master has its root), $(date -u +%FT%TZ)"
plain "$PJ-c"
showrun "C plain path" "$secs"
[ "$st" = 0 ] || fail "C: the plain command on a master with its root did not end with status 0"
[ -z "$(failedline)" ] || fail "C: a failed start was reported for a start that served"
echo "  $(printf '%s\n' "$out" | grep -E 'management interface answered|root: .* is there' | tr '\n' ' ')"
r=$(oclient "$PJ-c-c" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser after C"
echo "  olduser after C: $r; $(record)"

forced_wait() { # forced_wait LABEL: pki/root-crl.pem aside, the plain command; the file back afterwards, and the container goes on by itself
  asroot "mv '$D/easyrsa_master/pki/root-crl.pem' '$D/easyrsa_master/root-crl.pem.aside'"
  plain "$PJ-$1"
  showrun "D plain path, root-crl.pem aside ($1)" "$secs"
  echo "  while it waits: $(record)"
  echo "  the failed-start lines: $(failedline | tr '\n' ' ')"
  asroot "mv '$D/easyrsa_master/root-crl.pem.aside' '$D/easyrsa_master/pki/root-crl.pem'"
  back=$(date +%s)
}
served_since() { # served_since UNIXTIME: the container has logged a serve line since then (its log keeps the lines of its earlier starts)
  local i=0
  while [ "$i" -lt 60 ]; do
    docker logs --since "$1" "$OV" 2>&1 | grep -q 'Initialization Sequence Completed' && return 0
    i=$((i + 1))
    sleep 1
  done
  return 1
}
if [ -n "${TIP_UPSH:-}" ]; then
  echo "### D0. the same forced wait with the script from before this change ($(sha256sum <"$TIP_UPSH" | cut -c1-16)), $(date -u +%FT%TZ)"
  cp "$D/scripts/upgrade.sh" "$WORK/upgrade-under-test.sh"
  cp "$TIP_UPSH" "$D/scripts/upgrade.sh"
  forced_wait d0-tip
  [ "$st" != 0 ] || fail "D0: the script from before ended with status 0"
  echo "  D0 (before this change): status $st after $secs s; $(printf '%s\n' "$out" | grep -E 'NOT ready|NOT serving' | head -2 | tr '\n' ' ' | cut -c1-300)"
  cp "$WORK/upgrade-under-test.sh" "$D/scripts/upgrade.sh"
  served_since "$back" || echo "  D0: the container did not serve again after the file was put back"
fi

echo "### D. a start forced to wait (the root files incomplete), $(date -u +%FT%TZ)"
forced_wait d
[ "$st" != 0 ] || fail "D: status 0 for a start that waits"
[ "$secs" -le 30 ] || fail "D: said after $secs s, not within 30"
printf '%s\n' "$out" | grep -q 'the start of the openvpn container FAILED, so the VPN is NOT serving .*record start-wait, state root-state.*the root files in pki/ are incomplete: pki/root-crl.pem' || fail "D: the reason is not printed"
if served_since "$back"; then
  echo "  the file put back: the waiting container went on by itself and serves; $(record)"
else
  fail "D: the container did not go on after the file was put back"
fi
record | grep -q 'none$' || fail "D: the record start-wait is still there after the start went on"

echo "### E. a start forced to end (a stale easy-rsa lock file), $(date -u +%FT%TZ)"
asroot "echo 999999 > '$D/easyrsa_master/pki/lock.file'"
plain "$PJ-e"
showrun "E plain path, pki/lock.file left behind" "$secs"
[ "$st" != 0 ] || fail "E: status 0 for a start that ended"
[ "$secs" -le 30 ] || fail "E: said after $secs s, not within 30"
printf '%s\n' "$out" | grep -q 'the start of the openvpn container FAILED, so the VPN is NOT serving .*the openvpn container has ended (exited, exit status [0-9]*); its last ERROR line: ' || fail "E: the reason is not printed"
echo "  the failed-start lines: $(failedline | tr '\n' ' ')"
echo "  docker: $(docker inspect -f '{{.State.Status}} exit {{.State.ExitCode}}' "$OV")"
asroot "rm -f '$D/easyrsa_master/pki/lock.file'"
plain "$PJ-e2"
showrun "E2 plain path, lock file removed" "$secs"
[ "$st" = 0 ] || fail "E2: the plain command after the repair did not end with status 0"
[ -z "$(failedline)" ] || fail "E2: a failed start was reported for a start that served"
r=$(oclient "$PJ-c-e2" "$NET" "$WORK/clientcfg" openvpn 1194) || fail "olduser after E2"
echo "  olduser after E2: $r; $(record)"

pc "$PJ" "$D" down 2>&1 | tail -1
for c in $(docker ps -a --format '{{.Names}}' | grep "^$PJ-"); do docker rm -f "$c" >/dev/null; done
echo "### end $(date -u +%FT%TZ): $fails failure(s)"
[ "$fails" = 0 ]
