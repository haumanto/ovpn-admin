#!/usr/bin/env bash
# v0.6.0: the kill table of probes/rootca-upgrade-kill.sh, driven through scripts/upgrade.sh, the owner's command. Per stop point of SPEC.md
# 7.3 and P16, on its own copy of the v0.5.1 install of probes/upgrade-sh-root.sh (WORK/base-v051), started with the shipped compose file and
# the v0.5.1 images, then the owner's checkout of this tree over it. Measurement only; nothing in the repository changes.
#
#   WORK=<the WORK of upgrade-sh-root.sh> IMG051_OVPN=.. IMG051_PANEL=.. IMG060_OVPN=.. IMG060_PANEL=.. [UPSH=<file>] bash probes/upgrade-sh-kill.sh [POINT...|K2]
#
#   1. kill:    scripts/upgrade.sh --root-bundle, as root in a runner container (the owner's shell), with the test seam of P16 in its
#               environment (OVPN_ROOT_INSTALL_PAUSE_AT=<point>; the script forwards it to the installer only). When the installer, process 1
#               of the panel container that "compose run" made, has written that it stands at the point, both are killed from outside
#               with "docker kill --signal KILL": first the runner (the script and the compose client: the owner's shell is gone), then
#               the installer. Both exit codes must be 137. What the kill left on disk is recorded.
#   2. live:    the VPN of v0.5.1, which the script never stopped, still serves: olduser (the v0.5.1 download) gets 3 of 3 pings.
#   3. next run: the same command from a new runner, no seam. Pass: status 0 ("finishes in one run"), or, at the three points of P16
#               inside step 3, a refusal that names the backup directory; then what the refusal asks (stop the stack; copy server.crt,
#               server.key, server.req back; remove the leftover files it lists) and the same command again: status 0, one more backup
#               directory, every earlier one unchanged. With the stack stopped and the journal there, that run starts the new openvpn
#               first (it waits while the journal is there), runs the installer beside it, and starts the panel after its start.
#   4. end:     the stack runs on the new images. Pass: the new start serves with no ERROR/WARNING line of the start script but the S4 line
#               a start first printed while the journal was there, olduser connects (3 of 3 pings), the files are the upgraded install's
#               (no journal, no root-install.tmp, ca.crt = the bundle's, ca-chain.crt = root-ca.crt + legacy-ca.crt).
# And once, for the way back (P16, K2; 11.1 step 14) after a stop between the routine's two renames: the command once more, the restore it
# names, legacy-ca.crt over ca.crt, the journal and root-install.tmp/ removed, the v0.5.1 checkout and images started: olduser must connect.
# Not repeated here (rows of probes/rootca-upgrade-kill.sh, on the same disk states): the S4 start of the new openvpn 61 s after the kill
# and the restart of the v0.5.1 openvpn before the commit; both are the start script's, which the script does not run at those points.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${WORK:?set WORK to the directory of a finished probes/upgrade-sh-root.sh run}
V051=${V051:-0f664e7}
PJ=${NAME:-tbe19k}
PAR=${PAR:-6}
# shellcheck source=probes/upgrade-sh-lib.sh
. "$HERE/upgrade-sh-lib.sh"
[ -d "$WORK/base-v051/easyrsa_master/pki" ] && [ -s "$WORK/fp" ] || { echo "no base-v051 or fp in $WORK: run probes/upgrade-sh-root.sh first"; exit 2; }
fp=$(cat "$WORK/fp")
KD=$WORK/kill-$PJ
[ ! -e "$KD" ] || { echo "$KD exists: give another NAME"; exit 2; }
mkdir -p "$KD"
UPSHFILE=${UPSH:-}
CMD=(--root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint "$fp" --yes)

# the same points and expectations as probes/rootca-upgrade-kill.sh
POINTS="step-1:1:finish step-1-before-root-crl.pem:1:finish step-1-before-root-ca.id:1:finish step-2:2:finish step-2-lines:2:finish
step-3:3:finish step-3-backup-named:3:finish step-3-journal-serial:3:refuse step-3-between-renames:3:refuse step-3-before-save:3:refuse
step-3-before-confirm:3:finish step-4:4:finish step-5:5:finish step-6:6:finish step-6-before-ca-chain.crt:6:finish
step-6-before-crl-bundle.pem:6:finish step-7:7:finish step-7-before-remove:7:finish"

# diskstate R: one line per fact of what is on disk (the function of probes/rootca-upgrade-kill.sh)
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

# restore R TEXT: what the refusal asks, by hand: copy (not move) the three files of the backup directory it names, remove the leftover files
# it lists (the function of probes/rootca-upgrade-kill.sh)
restore() {
  local R=$1 text=$2 dir left
  dir=$(printf '%s' "$text" | grep -oE 'Copy \(do not move\) from the backup directory pki/server-backup-[0-9]+' | grep -oE 'server-backup-[0-9]+' | head -1)
  left=$(printf '%s' "$text" | sed -n 's/.*Then remove these leftover files of the stopped renewal: \(.*\)\. Do not remove.*/\1/p' | head -1 | tr -d ',')
  [ -n "$dir" ] || { echo "restore: the refusal names no backup directory"; return 1; }
  asroot "cd '$R/easyrsa_master' && cp pki/$dir/server.crt pki/issued/server.crt && cp pki/$dir/server.key pki/private/server.key &&
    { [ ! -e pki/$dir/server.req ] || cp pki/$dir/server.req pki/reqs/server.req; } && for f in $left; do rm \"\$f\" || exit 1; done" || return 1
  echo "restored from pki/$dir; removed: ${left:-nothing}"
}
backupsums() { asroot "cd '$1/easyrsa_master/pki' && for d in server-backup-*; do echo \"\$d \$(cat \$d/* | sha256sum | cut -c1-16)\"; done"; }
archives() { asroot "ls '$1/backups' 2>/dev/null | wc -l"; }

# setup R P K PORT: a running v0.5.1 install (a copy of base-v051), then the owner's checkout of this tree and the bundle over it
setup() {
  local R=$1 p=$2 k=$3 port=$4
  mkproj "$R" "$V051" "$IMG051_OVPN" "$IMG051_PANEL" "$k" "$port" >/dev/null
  asroot "for d in easyrsa_master ccd_master state_master audit_master; do mkdir -p '$R/'\$d && cp -a '$WORK/base-v051/'\$d/. '$R/'\$d/ || exit 1; done"
  pc "$p" "$R" up -d --no-build >/dev/null 2>&1
  waitlog "$p-openvpn-1" 'Initialization Sequence Completed' 180 || { echo "  the v0.5.1 copy did not serve"; return 1; }
  mkproj "$R" HEAD "$IMG060_OVPN" "$IMG060_PANEL" "$k" "$port" >/dev/null
  if [ -n "$UPSHFILE" ]; then cp "$UPSHFILE" "$R/scripts/upgrade.sh"; fi
  asroot "mkdir -p '$R/easyrsa_master/root-in' && cp -a '$WORK/transfer/root-bundle' '$R/easyrsa_master/root-in/'"
}

# killat R P PORT POINT: the script with the seam, the pause, both SIGKILLs; sets rs and is (exit codes) and inst (the installer container)
killat() {
  local R=$1 p=$2 port=$3 point=$4 t=0 c wpid
  inst=""
  upsh_start "$p-run1" "$R" "$p" "$port" OVPN_ROOT_INSTALL_PAUSE_AT="$point" OVPN_ROOT_INSTALL_PAUSE_FILE=/tmp/root-install-pause -- "${CMD[@]}"
  while [ -z "$inst" ]; do
    for c in $(docker ps -q --filter "label=com.docker.compose.project=$p" --filter label=com.docker.compose.oneoff=True); do
      docker exec "$c" cat /tmp/root-install-pause 2>/dev/null | grep -q " $point\$" && inst=$c
    done
    [ -n "$inst" ] && break
    t=$((t + 1))
    [ "$t" -gt 900 ] && { echo "  the installer never reached $point; the script said: $(docker logs "$p-run1" 2>&1 | grep -v '^time=' | tail -4 | tr '\n' ' ' | cut -c1-400)"; docker rm -f "$p-run1" >/dev/null; return 1; }
    sleep 0.2
  done
  echo "  paused: $(docker exec "$inst" cat /tmp/root-install-pause) (pid in the installer container's namespace; container $(docker inspect -f '{{.Name}}' "$inst"))"
  # compose run --rm makes the daemon remove the installer's container when it exits: its exit code is read by a wait that runs before the kill
  docker wait "$inst" >"$KD/$p.instwait" 2>&1 &
  wpid=$!
  sleep 0.5
  docker kill --signal KILL "$p-run1" >/dev/null
  docker kill --signal KILL "$inst" >/dev/null
  rs=$(docker wait "$p-run1")
  wait "$wpid"
  is=$(head -1 "$KD/$p.instwait")
  echo "  kill: docker kill --signal KILL, the runner (scripts/upgrade.sh and its compose client) exit $rs, the installer exit $is; the script's last lines before the kill: $(docker logs "$p-run1" 2>&1 | grep -v '^time=' | grep -v '^ *$' | tail -2 | tr '\n' ' ' | cut -c1-300)"
  docker rm "$p-run1" >/dev/null
}

keylines() { printf '%s\n' "$1" | grep -v '^time=' | grep -E '^ERROR|^FAILED during|^Upgrade to|^The root is installed|^== |test seam|^WARNING' | tr '\n' ' ' | cut -c1-1500; }

krow() { # krow K POINT STEP EXPECT
  local k=$1 point=$2 step=$3 expect=$4 R=$KD/$1 p=${PJ}$1 port=$((18300 + $1)) nfail=0 out st r a0 a1 bk1 bk2 line rs is inst
  local net=${p}_ovpn
  rf() { nfail=$((nfail + 1)); echo "  FAIL: $*"; }
  echo "## $point (step $step, $expect)"
  setup "$R" "$p" "$k" "$port" || { rf "setup"; return; }
  killat "$R" "$p" "$port" "$point" || { rf "kill"; pc "$p" "$R" down >/dev/null 2>&1; return; }
  [ "$rs" = 137 ] && [ "$is" = 137 ] || rf "not both ended by SIGKILL (runner $rs, installer $is)"
  diskstate "$R" | sed 's/^/  left: /'
  echo "  after the kill: openvpn $(docker inspect -f '{{.Config.Image}} {{.State.Status}}' "$p-openvpn-1"), panel $(docker inspect -f '{{.Config.Image}} {{.State.Status}}' "$p-ovpn-admin-1")"
  r=$(oclient "$p-c-live" "$net" "$WORK/clientcfg" openvpn 1194) || rf "olduser on the still-running v0.5.1 VPN after the kill"
  echo "  the v0.5.1 VPN after the kill, olduser: $r"
  a0=$(archives "$R")
  upsh "$p-run2" "$R" "$p" "$port" -- "${CMD[@]}"
  a1=$(archives "$R")
  echo "  next run (new runner, no seam): status $st; backup archives $a0 -> $a1; $(keylines "$out")"
  if [ "$expect" = refuse ]; then
    case $out in *"step 3 of this install, the renewal of the server certificate, was stopped half way. Nothing was repaired, and this run changed nothing."*) ;; *) rf "no refusal of a leftover of step 3" ;; esac
    case $out in *"restart openvpn, then Confirm"*) rf "the refusal gives the panel's advice" ;; esac
    [ "$st" != 0 ] || rf "the refusal ended with status 0"
    line=$(printf '%s\n' "$out" | grep -m1 'step 3 of this install' | cut -c1-900)
    echo "  refusal: $line"
    bk1=$(backupsums "$R")
    echo "  what the refusal asks: stop the stack: $(pc "$p" "$R" stop 2>&1 | grep -c Stopped) containers stopped"
    restore "$R" "$out" | sed 's/^/  /'
    upsh "$p-run3" "$R" "$p" "$port" -- "${CMD[@]}"
    echo "  run after the restore: status $st; $(keylines "$out")"
    [ "$st" = 0 ] || rf "the run after the restore did not finish"
    case $out in *"start the new openvpn first"*) echo "  (the openvpn container was stopped and the journal there: the script started the new openvpn first)" ;; esac
    bk2=$(backupsums "$R")
    echo "  backups before the run: $(echo "$bk1" | tr '\n' ' '); after: $(echo "$bk2" | tr '\n' ' ')"
    [ "$(echo "$bk2" | grep -cxF -f <(echo "$bk1"))" = "$(echo "$bk1" | wc -l)" ] || rf "a backup directory changed or went away"
    [ "$(echo "$bk2" | wc -l)" = "$(($(echo "$bk1" | wc -l) + 1))" ] || rf "not exactly one more backup directory"
  else
    [ "$st" = 0 ] || rf "the next run did not finish in one run"
  fi
  waitlog "$p-openvpn-1" 'Initialization Sequence Completed|^ERROR' 60
  # after a restore the openvpn that ends the row is the one the script started first: while the journal was there it printed the S4 line
  # (7.1), which is counted apart; any other ERROR/WARNING line of the start script fails the row
  local s4n noise
  s4n=$(docker logs "$p-openvpn-1" 2>&1 | grep -c '^ERROR: an install of a root bundle was interrupted at step')
  noise=$(scriptnoise "$p-openvpn-1" | grep -vc '^ERROR: an install of a root bundle was interrupted at step')
  echo "  end, the start of the new openvpn: $(docker logs "$p-openvpn-1" 2>&1 | grep -E 'Initialization Sequence Completed|^ERROR' | grep -v 'interrupted at step' | head -1 | cut -c1-200); image $(docker inspect -f '{{.Config.Image}}' "$p-openvpn-1"); start-script ERROR/WARNING lines: $noise (and S4 lines while the journal was there: $s4n)"
  docker logs "$p-openvpn-1" 2>&1 | grep -q 'Initialization Sequence Completed' || rf "the end start does not serve"
  [ "$noise" = 0 ] || rf "the end start is not silent"
  r=$(oclient "$p-c-end" "$net" "$WORK/clientcfg" openvpn 1194) || rf "olduser at the end"
  echo "  end, olduser: $r"
  diskstate "$R" | grep -E '^(journal|root-install.tmp|ca.crt|backups|server.crt)' | sed 's/^/  end: /'
  asroot "cd '$R/easyrsa_master/pki' && cat root-ca.crt legacy-ca.crt | cmp -s - ca-chain.crt && cmp -s ca.crt server-chain.crt && [ ! -e ../root-install.journal ] && [ ! -e ../root-install.tmp ] && cmp -s ca.crt '$WORK/transfer/root-bundle/ca.crt'" ||
    rf "the end state is not the upgraded install"
  pc "$p" "$R" down >/dev/null 2>&1
  for c in $(docker ps -a --format '{{.Names}}' | grep "^$p-"); do docker rm -f "$c" >/dev/null; done
  echo "  RESULT $point: $([ "$nfail" = 0 ] && echo PASS || echo "FAIL ($nfail)")"
}

k2row() { # the way back of 11.1 step 14 after a stop between the routine's two renames (P16, K2), through the script
  local k=140 point=step-3-between-renames R=$KD/k2 p=${PJ}k2 port=18440 out st r rs is inst
  local net=${PJ}k2_ovpn
  echo "## K2: the way back after a stop at $point"
  setup "$R" "$p" "$k" "$port" || { echo "  RESULT K2: FAIL (setup)"; return; }
  killat "$R" "$p" "$port" "$point" || { echo "  RESULT K2: FAIL (kill)"; pc "$p" "$R" down >/dev/null 2>&1; return; }
  diskstate "$R" | grep -E '^(journal|renew-tmp|server.crt)' | sed 's/^/  left: /'
  upsh "$p-run2" "$R" "$p" "$port" -- "${CMD[@]}"
  echo "  step 14: the command of step 8 once more: status $st; $(keylines "$out")"
  echo "  step 14: stop the stack: $(pc "$p" "$R" stop 2>&1 | grep -c Stopped) containers stopped"
  restore "$R" "$out" | sed 's/^/  step 14: /'
  asroot "cd '$R/easyrsa_master' && cp pki/legacy-ca.crt pki/ca.crt && rm -f root-install.journal && rm -rf root-install.tmp" && echo "  step 14: legacy-ca.crt copied over ca.crt; the journal and root-install.tmp/ removed"
  mkproj "$R" "$V051" "$IMG051_OVPN" "$IMG051_PANEL" "$k" "$port" >/dev/null
  pc "$p" "$R" up -d --no-build >/dev/null 2>&1
  waitlog "$p-openvpn-1" 'Initialization Sequence Completed|Exiting due to fatal error' 120
  echo "  step 14: the v0.5.1 checkout and images started: $(docker logs "$p-openvpn-1" 2>&1 | grep -E 'Initialization Sequence Completed|Exiting due to fatal error' | tail -1 | cut -c1-120); image $(docker inspect -f '{{.Config.Image}}' "$p-openvpn-1")"
  r=$(oclient "$p-c51" "$net" "$WORK/clientcfg" openvpn 1194) && echo "  RESULT K2: PASS; olduser: $r" || echo "  RESULT K2: FAIL; olduser: $r"
  pc "$p" "$R" down >/dev/null 2>&1
  for c in $(docker ps -a --format '{{.Names}}' | grep "^$p-"); do docker rm -f "$c" >/dev/null; done
}

echo "### tree $(git -C "$REPO" rev-parse --short HEAD); scripts/upgrade.sh under test sha256 $(if [ -n "$UPSHFILE" ]; then sha256sum <"$UPSHFILE"; else git -C "$REPO" show HEAD:scripts/upgrade.sh | sha256sum; fi | cut -c1-16) (HEAD's $(git -C "$REPO" show HEAD:scripts/upgrade.sh | sha256sum | cut -c1-16)); images $IMG051_OVPN -> $IMG060_OVPN $IMG060_PANEL; runner $RUNNER; fingerprint $fp; $(date -u +%FT%TZ)"
sel=("$@")
k=100
n=0
for e in $POINTS; do
  k=$((k + 1))
  IFS=: read -r point step expect <<<"$e"
  if [ "${#sel[@]}" -gt 0 ]; then case " ${sel[*]} " in *" $point "*) ;; *) continue ;; esac; fi
  krow "$k" "$point" "$step" "$expect" >"$KD/row-$k.log" 2>&1 &
  n=$((n + 1))
  [ $((n % PAR)) = 0 ] && wait
done
case " ${sel[*]:-K2} " in *" K2 "*) k2row >"$KD/row-k2.log" 2>&1 & ;; esac
wait
cat "$KD"/row-*.log
fails=$(cat "$KD"/row-*.log | grep -c 'RESULT .*FAIL')
echo "### end $(date -u +%FT%TZ): $(cat "$KD"/row-*.log | grep -c 'RESULT .*PASS') pass, $fails fail"
[ "$fails" = 0 ]
