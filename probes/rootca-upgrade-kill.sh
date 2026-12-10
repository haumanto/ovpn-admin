#!/usr/bin/env bash
# v0.6.0, the installer of SPEC.md 7.3 stopped by a real SIGKILL at each stop point of 7.3 and P16, over copies of a real v0.5.1 install
# (WORK/base-v051, left by probes/rootca-upgrade.sh in the same WORK), with the shipped docker-compose.yaml and real images.
# Measurement only; nothing in the repository is changed.
#
#   WORK=<the WORK of rootca-upgrade.sh> IMG051_OVPN=.. IMG051_PANEL=.. IMG060_OVPN=.. IMG060_PANEL=.. bash probes/rootca-upgrade-kill.sh [POINT...]
#
# Per stop point, on its own copy of the v0.5.1 install:
#   1. kill:    the panel binary of this tree runs --root-install with the bundle of rootca-upgrade.sh, in a container of the panel image in
#               which it is process 1, with the test seam OVPN_ROOT_INSTALL_PAUSE_AT=<point> (the process writes "<pid> <point>" to a file and
#               sleeps there). Then "docker kill --signal KILL": the kernel's SIGKILL from outside, no handler can run. The exit code must be
#               137 and the log must show no step after the point. What the kill left on disk is recorded.
#   2. S4:      61 seconds later (a journal younger than 60 s is "an install at work" and the start is silent), this tree's openvpn service
#               is started by docker compose. Pass: it waits, prints "interrupted at step N (<name>)" and never serves; pki/ unchanged.
#   3. v0.5.1:  before the commit of step 5 only, the v0.5.1 openvpn service is started, and olduser (the v0.5.1 download) tries to connect.
#               Recorded; asked to pass before step 3 begins (P16, ruling C2). Inside step 3 it is recorded only.
#   4. next run: the same command from a new container (a clean shell). Pass: status 0 ("finishes in one run"), or, at the three points of
#               P16 inside step 3, status 1 with the refusal that names the backup directory; then the restore that the refusal asks for
#               (copy server.crt, server.key, server.req back; remove the leftover files it lists) and the same command again: status 0,
#               one more backup directory, and every earlier one unchanged.
#   5. end:     this tree's openvpn service started again. Pass: it serves silently, olduser connects (3 of 3 pings), the files are the
#               upgraded install's (no journal, no root-install.tmp, ca.crt = the bundle's, ca-chain.crt = root-ca.crt + legacy-ca.crt).
# And once, for the way back (P16, K2; 11.1 step 14): a stop between the routine's two renames, the command once more, the restore it
# names, legacy-ca.crt over ca.crt, the journal and root-install.tmp/ removed, the v0.5.1 images started: olduser must connect.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to the directory of a finished probes/rootca-upgrade.sh run}
PJ=${NAME:-ta3fk}
PAR=${PAR:-6}
# shellcheck source=probes/rootca-upgrade-lib.sh
. "$HERE/rootca-upgrade-lib.sh"
[ -d "$WORK/base-v051/easyrsa_master/pki" ] && [ -s "$WORK/fp" ] || { echo "no base-v051 or fp in $WORK: run probes/rootca-upgrade.sh first"; exit 2; }
fp=$(cat "$WORK/fp")
KD=$WORK/kill-$PJ
[ ! -e "$KD" ] || { echo "$KD exists: give another NAME"; exit 2; }
mkdir -p "$KD"
git -C "$REPO" show HEAD:docker-compose.yaml >"$KD/docker-compose.yaml"

# point step expectation (refuse = the next run refuses and names the backup directory; P16's first three points inside step 3)
POINTS="step-1:1:finish step-1-before-root-crl.pem:1:finish step-1-before-root-ca.id:1:finish step-2:2:finish step-2-lines:2:finish
step-3:3:finish step-3-backup-named:3:finish step-3-journal-serial:3:refuse step-3-between-renames:3:refuse step-3-before-save:3:refuse
step-3-before-confirm:3:finish step-4:4:finish step-5:5:finish step-6:6:finish step-6-before-ca-chain.crt:6:finish
step-6-before-crl-bundle.pem:6:finish step-7:7:finish step-7-before-remove:7:finish"
STEPNAME=([1]="the root files" [2]="the old CA certificate and the key-only lines" [3]="the renewal of the server certificate" [4]="the candidates and their checks" [5]="the commit of pki/ca.crt" [6]="the three generated files" [7]="the summary")

# diskstate R: one line per fact of what is on disk
diskstate() {
  asroot "cd '$1/easyrsa_master' || exit 1
    if [ -e root-install.journal ]; then printf 'journal: %s\n' \"\$(grep -E '^(step|backup|confirmed)' root-install.journal | tr '\n' ';')\"; else echo 'journal: none'; fi
    [ -d root-install.tmp ] && echo \"root-install.tmp: \$(ls root-install.tmp | tr '\n' ' ')\" || echo 'root-install.tmp: none'
    cd pki
    echo \"root files: \$(for f in root-ca.crt root-crl.pem root-ca.id legacy-ca.crt; do [ -e \$f ] && printf '%s ' \$f; done)\"
    echo \"ca.crt: \$(cmp -s ca.crt '$WORK/transfer/root-bundle/ca.crt' && echo 'the bundle (root-signed)' || { cmp -s ca.crt '$WORK/base-v051/easyrsa_master/pki/ca.crt' && echo 'the v0.5.1 self-signed' || echo other; })\"
    echo \"generated: \$(for f in ca-chain.crt server-chain.crt crl-bundle.pem; do [ -e \$f ] && printf '%s=%s ' \$f \$(sha256sum \$f | cut -c1-8); done)\"
    echo \"backups: \$(ls -d server-backup-* 2>/dev/null | tr '\n' ' ')\"
    echo \"renew-tmp: \$(find . -name 'server.renew-tmp*' | tr '\n' ' ')\"
    a=\$(openssl x509 -in issued/server.crt -noout -pubkey 2>/dev/null | sha256sum | cut -c1-12); b=\$(openssl pkey -in private/server.key -pubout 2>/dev/null | sha256sum | cut -c1-12)
    echo \"server.crt serial \$(openssl x509 -in issued/server.crt -noout -serial | cut -d= -f2 | cut -c1-12); pair fits: \$([ \"\$a\" = \"\$b\" ] && echo yes || echo NO); issued after the v0.5.1 install: \$(cmp -s issued/server.crt '$WORK/base-v051/easyrsa_master/pki/issued/server.crt' && echo no || echo yes)\"
    echo \"server-renewal.json: \$(cat server-renewal.json 2>/dev/null | tr -d '\n' | cut -c1-160)\"
    echo \"x509-types/server key-only: \$(grep -q 'authorityKeyIdentifier *= *keyid\$' x509-types/server && echo yes || echo no)\""
}

# restore R TEXT: what the refusal asks, in a new container: copy (not move) the three files of the backup directory it names, remove the
# leftover files it lists. Prints what it did.
restore() {
  local R=$1 text=$2 dir left
  dir=$(printf '%s' "$text" | grep -oE 'Copy \(do not move\) from the backup directory pki/server-backup-[0-9]+' | grep -oE 'server-backup-[0-9]+')
  left=$(printf '%s' "$text" | sed -n 's/.*Then remove these leftover files of the stopped renewal: \(.*\)\. Do not remove.*/\1/p' | tr -d ',')
  [ -n "$dir" ] || { echo "restore: the refusal names no backup directory"; return 1; }
  asroot "cd '$R/easyrsa_master' && cp pki/$dir/server.crt pki/issued/server.crt && cp pki/$dir/server.key pki/private/server.key &&
    { [ ! -e pki/$dir/server.req ] || cp pki/$dir/server.req pki/reqs/server.req; } && for f in $left; do rm \"\$f\" || exit 1; done" || return 1
  echo "restored from pki/$dir; removed: ${left:-nothing}"
}

# svc R P K IMAGE SECONDS: start the openvpn service of R by docker compose; wait for a serve or an ERROR line
svc() { NETK=$3 dc "$2" "$1" "$4" "$IMG060_PANEL" up -d --no-build openvpn >/dev/null 2>&1; waitlog "$2-openvpn-1" 'Initialization Sequence Completed|^ERROR|Exiting due to fatal error' "$5"; }
svcdown() { NETK=$3 dc "$2" "$1" "$IMG060_OVPN" "$IMG060_PANEL" down >/dev/null 2>&1; }
firstline() { docker logs "$1" 2>&1 | grep -E 'Initialization Sequence Completed|^ERROR|Exiting due to fatal error|Private key does not match|Cannot load' | head -1 | cut -c1-1200; }
# install060 R: the same command, from a new container; sets out (its output without log lines) and st (its real exit status)
install060() {
  local o
  o=$KD/$(basename "$1").run.out
  panel060 "$1/easyrsa_master" --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint="$fp" >"$o" 2>&1
  st=$?
  out=$(grep -v '^time=' "$o")
}

krow() { # krow K POINT STEP EXPECT
  local k=$1 point=$2 step=$3 expect=$4 R=$KD/$1 p=${PJ}$1 c out st t0 line r pre before after nfail=0
  rf() { nfail=$((nfail + 1)); echo "  FAIL: $*"; }
  echo "## $point (step $step, $expect)"
  asroot "mkdir -p '$R/pause' && cp '$KD/docker-compose.yaml' '$R/' && cp -a '$WORK/base-v051/easyrsa_master' '$WORK/base-v051/ccd_master' '$WORK/base-v051/audit_master' '$WORK/base-v051/state_master' '$R/' &&
    mkdir -p '$R/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$R/easyrsa_master/root-in/' && chmod 777 '$R/pause'"
  c=$p-inst
  docker run -d --name "$c" --network none -v "$R/easyrsa_master:/mnt/easyrsa" -v "$R/pause:/pause" \
    -e OVPN_ROOT_INSTALL_PAUSE_AT="$point" -e OVPN_ROOT_INSTALL_PAUSE_FILE=/pause/at --entrypoint /app/ovpn-admin "$IMG060_PANEL" \
    --easyrsa.path=/mnt/easyrsa --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint="$fp" >/dev/null
  t0=0
  until docker exec "$c" cat /pause/at 2>/dev/null | grep -q " $point\$"; do
    t0=$((t0 + 1)); [ "$t0" -gt 600 ] && { rf "the installer never reached $point"; docker logs "$c" 2>&1 | tail -3; docker rm -f "$c" >/dev/null; return; }
    sleep 0.2
  done
  echo "  paused: $(docker exec "$c" cat /pause/at) (pid in the container's namespace)"
  docker kill --signal KILL "$c" >/dev/null
  st=$(docker wait "$c")
  echo "  kill: docker kill --signal KILL; exit code $st; OOMKilled $(docker inspect -f '{{.State.OOMKilled}}' "$c"); installer output before the kill: $(docker logs "$c" 2>&1 | grep -v '^time=' | tr '\n' ' ' | cut -c1-160)"
  [ "$st" = 137 ] || rf "the installer did not end by SIGKILL (exit $st)"
  docker rm "$c" >/dev/null
  diskstate "$R" | sed 's/^/  left: /'
  sleep 61
  before=$(treestate "$R/easyrsa_master" | sha256sum)
  svc "$R" "$p" "$k" "$IMG060_OVPN" 90
  sleep 10
  line=$(firstline "$p-openvpn-1")
  echo "  S4, v0.6.0 start 61 s after the kill: $line; serves: $(docker logs "$p-openvpn-1" 2>&1 | grep -c 'Initialization Sequence Completed')"
  case $line in "ERROR: an install of a root bundle was interrupted at step $step (${STEPNAME[$step]}). Run the same command again to finish it: "*) ;; *) rf "S4 line" ;; esac
  case $step in 3) case $line in *"If that command refuses and names a backup directory, step 3 was stopped half way"*) ;; *) rf "the S4 line at step 3 lacks the restore sentence" ;; esac ;; esac
  svcdown "$R" "$p" "$k"
  after=$(treestate "$R/easyrsa_master" | sha256sum)
  if [ "$before" = "$after" ]; then echo "  S4 start changed nothing under easyrsa_master"; else rf "the S4 start changed files"; fi
  if [ "$step" -lt 5 ]; then
    svc "$R" "$p" "$k" "$IMG051_OVPN" 120
    line=$(firstline "$p-openvpn-1")
    if docker logs "$p-openvpn-1" 2>&1 | grep -q 'Initialization Sequence Completed'; then
      r=$(client "$p-c51" "${p}_ovpn" "$WORK/clientcfg" "$(ipof "$p-openvpn-1")") && pre=pass || pre=fail
    else
      r="v0.5.1 server: ${line:-no serve line}; container $(docker inspect -f '{{.State.Status}} exit {{.State.ExitCode}}' "$p-openvpn-1" 2>/dev/null); last lines: $(docker logs "$p-openvpn-1" 2>&1 | grep -v '^[.+*]*$' | tail -3 | tr '\n' ' ' | cut -c1-400)"
      pre=fail
    fi
    echo "  v0.5.1 restart before the commit: olduser: $r"
    case $point in step-1* | step-2* | step-3 | step-3-backup-named) [ "$pre" = pass ] || rf "v0.5.1 does not serve before step 3 began" ;; esac
    svcdown "$R" "$p" "$k"
  fi
  install060 "$R"
  echo "  next run (new container): status $st: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-700)"
  if [ "$expect" = refuse ]; then
    case $out in *"step 3 of this install, the renewal of the server certificate, was stopped half way. Nothing was repaired, and this run changed nothing."*) ;; *) rf "no refusal of a leftover of step 3" ;; esac
    case $out in *"restart openvpn, then Confirm"*) rf "the refusal gives the panel's advice" ;; esac
    local bk1 bk2
    bk1=$(asroot "cd '$R/easyrsa_master/pki' && for d in server-backup-*; do echo \"\$d \$(cat \$d/* | sha256sum | cut -c1-16)\"; done")
    restore "$R" "$out" | sed 's/^/  /'
    install060 "$R"
    echo "  run after the restore: status $st: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
    [ "$st" = 0 ] || rf "the run after the restore did not finish"
    bk2=$(asroot "cd '$R/easyrsa_master/pki' && for d in server-backup-*; do echo \"\$d \$(cat \$d/* | sha256sum | cut -c1-16)\"; done")
    echo "  backups before the run: $(echo "$bk1" | tr '\n' ' '); after: $(echo "$bk2" | tr '\n' ' ')"
    [ "$(echo "$bk2" | grep -cxF -f <(echo "$bk1"))" = "$(echo "$bk1" | wc -l)" ] || rf "a backup directory changed or went away"
    [ "$(echo "$bk2" | wc -l)" = "$(($(echo "$bk1" | wc -l) + 1))" ] || rf "not exactly one more backup directory"
    echo "  N3, index.txt lines for /CN=server: $(asroot "grep '/CN=server\$' '$R/easyrsa_master/pki/index.txt' | cut -f1,4 | tr '\t\n' ': '")"
  else
    [ "$st" = 0 ] || rf "the next run did not finish in one run"
  fi
  svc "$R" "$p" "$k" "$IMG060_OVPN" 120
  line=$(firstline "$p-openvpn-1")
  echo "  end, v0.6.0 start: $line; start-script ERROR/WARNING lines: $(scriptnoise "$p-openvpn-1" | wc -l); OpenVPN WARNING lines: $(ovpnwarn "$p-openvpn-1" | tr '\n' '|' | cut -c1-160)"
  docker logs "$p-openvpn-1" 2>&1 | grep -q 'Initialization Sequence Completed' || rf "the end start does not serve"
  [ "$(scriptnoise "$p-openvpn-1" | wc -l)" = 0 ] || rf "the end start is not silent"
  r=$(client "$p-c60" "${p}_ovpn" "$WORK/clientcfg" "$(ipof "$p-openvpn-1")") || rf "olduser at the end"
  echo "  end, olduser: $r"
  svcdown "$R" "$p" "$k"
  diskstate "$R" | grep -E '^(journal|root-install.tmp|ca.crt|backups|server.crt)' | sed 's/^/  end: /'
  asroot "cd '$R/easyrsa_master/pki' && cat root-ca.crt legacy-ca.crt | cmp -s - ca-chain.crt && cmp -s ca.crt server-chain.crt && [ ! -e ../root-install.journal ] && [ ! -e ../root-install.tmp ] && cmp -s ca.crt '$WORK/transfer/root-bundle/ca.crt'" ||
    rf "the end state is not the upgraded install"
  echo "  RESULT $point: $([ "$nfail" = 0 ] && echo PASS || echo "FAIL ($nfail)")"
}

k2row() { # the way back of 11.1 step 14 after a stop between the routine's two renames (P16, K2)
  local k=40 point=step-3-between-renames R=$KD/k2 p=${PJ}k2 c out r
  echo "## K2: the way back after a stop at $point"
  asroot "mkdir -p '$R/pause' && cp '$KD/docker-compose.yaml' '$R/' && cp -a '$WORK/base-v051/easyrsa_master' '$WORK/base-v051/ccd_master' '$WORK/base-v051/audit_master' '$WORK/base-v051/state_master' '$R/' &&
    mkdir -p '$R/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$R/easyrsa_master/root-in/' && chmod 777 '$R/pause'"
  c=$p-inst
  docker run -d --name "$c" --network none -v "$R/easyrsa_master:/mnt/easyrsa" -v "$R/pause:/pause" \
    -e OVPN_ROOT_INSTALL_PAUSE_AT="$point" -e OVPN_ROOT_INSTALL_PAUSE_FILE=/pause/at --entrypoint /app/ovpn-admin "$IMG060_PANEL" \
    --easyrsa.path=/mnt/easyrsa --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint="$fp" >/dev/null
  until docker exec "$c" cat /pause/at 2>/dev/null | grep -q " $point\$"; do sleep 0.2; done
  docker kill --signal KILL "$c" >/dev/null
  echo "  kill: exit code $(docker wait "$c")"
  docker rm "$c" >/dev/null
  install060 "$R"
  echo "  step 14: the command once more: status $st: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
  restore "$R" "$out" | sed 's/^/  step 14: /'
  asroot "cd '$R/easyrsa_master' && cp pki/legacy-ca.crt pki/ca.crt && rm -f root-install.journal && rm -rf root-install.tmp" && echo "  step 14: legacy-ca.crt copied over ca.crt; the journal and root-install.tmp/ removed"
  svc "$R" "$p" "$k" "$IMG051_OVPN" 120
  echo "  v0.5.1 start: $(firstline "$p-openvpn-1")"
  r=$(client "$p-c51" "${p}_ovpn" "$WORK/clientcfg" "$(ipof "$p-openvpn-1")") && echo "  RESULT K2: PASS; olduser: $r" || echo "  RESULT K2: FAIL; olduser: $r"
  svcdown "$R" "$p" "$k"
  echo "  N3, index.txt lines for /CN=server: $(asroot "grep '/CN=server\$' '$R/easyrsa_master/pki/index.txt' | cut -f1,4 | tr '\t\n' ': '")"
}

echo "### tree $(git -C "$REPO" rev-parse --short HEAD); images $IMG051_OVPN -> $IMG060_OVPN $IMG060_PANEL; fingerprint $fp; $(date -u +%FT%TZ)"
sel=("$@")
k=0
n=0
for e in $POINTS; do
  k=$((k + 1))
  IFS=: read -r point step expect <<<"$e"
  if [ "${#sel[@]}" -gt 0 ]; then case " ${sel[*]} " in *" $point "*) ;; *) continue ;; esac; fi
  krow $((100 + k)) "$point" "$step" "$expect" >"$KD/row-$k.log" 2>&1 &
  n=$((n + 1))
  [ $((n % PAR)) = 0 ] && wait
done
case " ${sel[*]:-K2} " in *" K2 "*) k2row >"$KD/row-k2.log" 2>&1 & ;; esac
wait
cat "$KD"/row-*.log
fails=$(cat "$KD"/row-*.log | grep -c 'RESULT .*FAIL')
echo "### end $(date -u +%FT%TZ): $(cat "$KD"/row-*.log | grep -c 'RESULT .*PASS') pass, $fails fail"
[ "$fails" = 0 ]
