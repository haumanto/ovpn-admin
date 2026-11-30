#!/bin/sh
# Rule script tests, part 1 (SPEC.md section 9, shell rule script): S3, S4, S5, S10, S16, S22, S26, S27, S30, the lock, inertness.
# Inside the disposable container; real iptables (nft backend). The firewall is called through logging wrappers (fwsetup).
. /probes/acl-env.sh
fwsetup
run() { sh "$ACL" "$@"; rc=$?; echo "exit=$rc"; }
calls() { cat /tmp/fw/calls.log | sed 's/^/    call: /'; }
nkern() { kernel | grep -v "^---" | grep -c OVPN_ACL; }
fwd() { echo "    FORWARD (v4):"; "$REAL4" -w 5 -S FORWARD | grep '^-A' | sed 's/^/      /'; echo "    FORWARD (v6):"; "$REAL6" -w 5 -S FORWARD | grep '^-A' | sed 's/^/      /'; }

echo "######## S26 + S3: a second sync with nothing changed: no restore, one pair of jumps"
scenario rules6; run sync --boot >/dev/null 2>&1
M1=$(stat -c %Y "$OVPN_ACL_DIR/ready"); : >/tmp/fw/calls.log; sleep 2
run sync 2>&1 | tail -n 2
M2=$(stat -c %Y "$OVPN_ACL_DIR/ready")
calls
echo "    ready mtime moved: $M1 -> $M2"
[ "$M2" -gt "$M1" ]; verdict "S26 lease renewed (mtime of ready moved)" $?
! grep -q -- '-restore' /tmp/fw/calls.log; verdict "S26 no restore tool was invoked" $?
fwd
[ "$("$REAL4" -S FORWARD | grep -c ' -j OVPN_ACL')" = 2 ]; verdict "S3 exactly the two IPv4 jumps after two runs" $?

echo; echo "######## S27: a jump removed by hand after publication"
"$REAL4" -D FORWARD -i tun+ -j OVPN_ACL_OUT; "$REAL6" -D FORWARD -o tun+ -j OVPN_ACL_IN6
echo "    FORWARD after the hand edit:"; fwd
: >/tmp/fw/calls.log; : >/tmp/fw/restore.log
run sync 2>&1 | tail -n 2
calls
echo "    restore text of the v4 repair (FORWARD lines only):"; grep -A12 '== iptables-restore --noflush --wait' /tmp/fw/restore.log | grep -E 'FORWARD|^==' | head -8 | sed 's/^/      /'
fwd
[ "$(readyfield rules)" = ok ]; verdict "S27 ready says rules=ok again" $?
[ "$("$REAL4" -S FORWARD | sed -n 2p)" = "-A FORWARD -i tun+ -j OVPN_ACL_OUT" ] && [ "$("$REAL6" -S FORWARD | grep -c ' -j OVPN_ACL')" = 2 ]; verdict "S27 jumps repaired in both families" $?

echo; echo "######## S22: jumps at rules 3 and 4, and doubled, healed by ONE restore transaction per family"
"$REAL4" -I FORWARD 1 -s 192.0.2.1 -j ACCEPT; "$REAL4" -I FORWARD 1 -s 192.0.2.2 -j ACCEPT
"$REAL4" -A FORWARD -i tun+ -j OVPN_ACL_OUT
echo "    FORWARD before (v4), jumps at 3,4 and a doubled first jump at the end:"; "$REAL4" -S FORWARD | grep '^-A' | sed 's/^/      /'
: >/tmp/fw/calls.log; : >/tmp/fw/restore.log
run sync 2>&1 | tail -n 2
calls
echo "    the restore text FORWARD lines of the v4 transaction:"; awk '/== iptables-restore --noflush --wait/{f=1} f&&/FORWARD/{print "      " $0}' /tmp/fw/restore.log
echo "    FORWARD after (v4):"; "$REAL4" -S FORWARD | grep '^-A' | sed 's/^/      /'
[ "$("$REAL4" -S FORWARD | sed -n 2p)" = "-A FORWARD -i tun+ -j OVPN_ACL_OUT" ] && [ "$("$REAL4" -S FORWARD | sed -n 3p)" = "-A FORWARD -o tun+ -j OVPN_ACL_IN" ]; verdict "S22 rules 1 and 2 of FORWARD (lines 2 and 3 of -S, after -P) are the jumps; the foreign rules kept behind them" $?
true
! grep -E '^iptables .*( -D | -I | -A )' /tmp/fw/calls.log; verdict "S22 no separate delete or insert command was ever run (only -S reads and -restore)" $?
[ "$("$REAL4" -S FORWARD | grep -c ' -j OVPN_ACL_OUT$')" = 1 ] && [ "$("$REAL4" -S FORWARD | grep -c ' -j OVPN_ACL_IN$')" = 1 ]; verdict "S22 each jump exactly once" $?

echo; echo "######## S4 + S5: no list anywhere: no chain and no jump; last list removed: chains and jumps removed in one transaction"
scenario rules4; run sync --boot >/dev/null 2>&1
echo "    OVPN_ACL lines in the kernel after boot: $(nkern)"
: >/tmp/fw/calls.log; : >/tmp/fw/restore.log
printf 'ifconfig-push 172.16.100.200 255.255.255.0\n' >"$OVPN_ACL_CCD/alice"
printf 'ifconfig-push 172.16.100.202 255.255.255.0\n' >"$OVPN_ACL_CCD/dave"
python3 /probes/acl_fixture.py remanifest "$T" 2
run release erin c1; echo "    (the manifest no longer lists the hold, so release removes the hold file and its sync removes the rules)"
run sync
calls
echo "    restore text (removal):"; sed 's/^/      /' /tmp/fw/restore.log
kernel
[ "$(nkern)" = 0 ]; verdict "S5 no OVPN_ACL chain or jump left" $?
[ "$(readyfield rules)" = ok ]; verdict "S4/S5 ready published with rules=ok" $?
echo "    S4: a site that never had a list:"
scenario clean; run sync --boot
kernel
[ "$(nkern)" = 0 ]; verdict "S4 no chain, no jump on a site without lists" $?
echo "    S20: a valid manifest with no entries and an empty directory"
rm -f "$OVPN_ACL_CCD"/*; python3 /probes/acl_fixture.py remanifest "$T" 3; run sync; cat "$OVPN_ACL_DIR"/gen/*/index | tail -n 2

echo; echo "######## S10 / S34: --test fails: exit 2, kernel untouched, the classification IS published (u connects, r does not); later good run keeps the generation id"
scenario rules6; touch /tmp/fw/fail-test-iptables-restore
run sync --boot 2>&1 | tail -n 3
echo "    ready:"; sed 's/^/      /' "$OVPN_ACL_DIR/ready"
G1=$(readyfield gen)
[ "$(readyfield rules)" = failed ]; verdict "S10 ready names the new generation with rules=failed" $?
[ "$(nkern)" = 0 ]; verdict "S10 kernel unchanged (no chain)" $?
hookrun carol 172.16.100.210 fd00:16:100::210; [ "$rc" = 0 ]; verdict "S10 class u (carol) is admitted" $?
hookrun alice 172.16.100.200 fd00:16:100::200; [ "$rc" = 1 ]; verdict "S10 class r (alice) is refused: $err" $?
hookrun zed "" ""; [ "$rc" = 0 ]; verdict "S34 a user with no file is admitted" $?
rm -f /tmp/fw/fail-test-iptables-restore
run sync 2>&1 | tail -n 1
[ "$(readyfield rules)" = ok ] && [ "$(readyfield gen)" = "$G1" ]; verdict "S34 a later good run sets rules=ok without changing the generation id" $?

echo; echo "######## S16: IPv4 commit succeeds, IPv6 fails: exit 2, rules=failed; a later good run publishes"
scenario rules6; touch /tmp/fw/fail-commit-ip6tables-restore
run sync --boot 2>&1 | tail -n 3
[ "$(readyfield rules)" = failed ]; verdict "S16 ready says rules=failed" $?
echo "    v4 chains present, v6 chains absent:"; kernel | grep -E '^-N'
rm -f /tmp/fw/fail-commit-ip6tables-restore
run sync 2>&1 | tail -n 1
[ "$(readyfield rules)" = ok ] && [ "$(kernel | grep -c '^-N')" = 4 ]; verdict "S16 a later good run publishes rules=ok and both families" $?

echo; echo "######## S30: hold, release with a wrong change id, release"
scenario rules4; python3 /probes/acl_fixture.py remanifest "$T" 2; run sync --boot >/dev/null 2>&1
run hold zed c1 172.16.100.250 2001:db8::5 2>&1 | tail -n 2
echo "    hold file:"; sed 's/^/      /' "$OVPN_ACL_DIR/hold/zed"
echo "    first rules of both chains (Q):"; "$REAL4" -S OVPN_ACL_OUT | sed -n 2,3p | sed 's/^/      /'; "$REAL4" -S OVPN_ACL_IN | sed -n 2,3p | sed 's/^/      /'
"$REAL4" -S OVPN_ACL_OUT | sed -n 2,3p | grep -q -- '-j DROP' && "$REAL4" -S OVPN_ACL_OUT | sed -n 3p | grep -q -- '-s 172.16.100.250/32 -j DROP'; verdict "S30 the quarantine rules of the held addresses are the FIRST rules of OVPN_ACL_OUT (sorted by address, dave's .202 is the other)" $?
hookrun zed "" ""; [ "$rc" = 1 ]; verdict "S30 the hook refuses the held name: $err" $?
run release zed c2 2>&1 | tail -n 1
[ -e "$OVPN_ACL_DIR/hold/zed" ]; verdict "S30 release with another change id changes nothing" $?
run release zed c1 2>&1 | tail -n 1
[ ! -e "$OVPN_ACL_DIR/hold/zed" ] && ! "$REAL4" -S | grep -q 172.16.100.250; verdict "S30 hold file and quarantine rules are gone after release c1" $?
hookrun zed "" ""; [ "$rc" = 0 ]; verdict "S30 the name connects again" $?

echo; echo "######## the lock: a second run while one is paused, and the ban lock is never taken"
scenario rules4; run sync --boot >/dev/null 2>&1
printf 'ifconfig-push 172.16.100.200 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n# ovpn-admin-acl allow 10.0.8.0/24\n' >"$OVPN_ACL_CCD/alice"
python3 /probes/acl_fixture.py remanifest "$T" 2 hold erin c1 172.16.100.203
mkdir -p /tmp/tp; rm -f /tmp/tp/*
OVPN_ACL_TEST_POINT=after-withdraw OVPN_ACL_TEST_DIR=/tmp/tp sh "$ACL" sync >/tmp/first.out 2>&1 &
FIRST=$!
n=0; while [ ! -e /tmp/tp/after-withdraw.reached ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
echo "    first run paused at after-withdraw: $([ -e /tmp/tp/after-withdraw.reached ] && echo yes || echo NO)"
OVPN_ACL_LOCK_WAIT=1 sh "$ACL" sync; rc=$?; echo "    second run exit=$rc (want 4: lock not free in time)"
[ "$rc" = 4 ]; verdict "lock: a second run waits and gives up with exit 4, state untouched" $?
touch /tmp/tp/after-withdraw.go; wait $FIRST; echo "    first run finished: exit=$?"
mkdir -p /var/lib/ovpn-admin
flock -x /var/lib/ovpn-admin/bans.tsv.lock sleep 6 &
sleep 0.5
S0=$(date +%s); run sync >/dev/null 2>&1; S1=$(date +%s)
[ $((S1 - S0)) -le 3 ]; verdict "the ban lock is held by someone else, sync still completes in $((S1 - S0)) s (it never takes it)" $?
grep -n 'bans.tsv.lock\|STATE.lock\|OVPN_BAN_STATE' /opt/setup/ovpn-acl.sh | grep -v '^[0-9]*:#' ; echo "    (no non-comment reference to the ban lock in ovpn-acl.sh: $?)"
wait

echo; echo "######## inertness of the test points: without BOTH variables nothing reacts"
scenario rules4; rm -f /tmp/tp/*
T0=$(date +%s)
OVPN_ACL_TEST_POINT=after-withdraw sh "$ACL" sync --boot >/dev/null 2>&1; r1=$?
OVPN_ACL_TEST_DIR=/tmp/tp sh "$ACL" sync >/dev/null 2>&1; r2=$?
OVPN_ACL_TEST_POINT=before-confirm:exit sh "$ACL" sync >/dev/null 2>&1; r3=$?
OVPN_ACL_TEST_POINT=nonexistent OVPN_ACL_TEST_DIR=/tmp/tp sh "$ACL" sync >/dev/null 2>&1; r4=$?
T1=$(date +%s)
echo "    exits: point only=$r1  dir only=$r2  exit-mode point without dir=$r3  unknown point with dir=$r4   elapsed=$((T1 - T0))s   files in /tmp/tp: $(ls /tmp/tp | wc -l)"
[ "$r1" = 1 ] && [ "$r2" = 1 ] && [ "$r3" = 1 ] && [ "$r4" = 1 ] && [ "$(ls /tmp/tp | wc -l)" = 0 ] && [ $((T1 - T0)) -le 8 ]; verdict "script test points are inert without both variables (all runs finished normally: exit 1 = dave broken)" $?
hookrun zed "" "" OVPN_ACL_TEST_POINT=after-line1; r5=$rc
hookrun zed "" "" OVPN_ACL_TEST_DIR=/tmp/tp; r6=$rc
echo "    hook, point without dir: exit=$r5; dir without point: exit=$r6; files in /tmp/tp: $(ls /tmp/tp | wc -l)"
[ "$r5" = 0 ] && [ "$r6" = 0 ] && [ "$(ls /tmp/tp | wc -l)" = 0 ]; verdict "hook test points are inert without both variables" $?

echo
if [ "$FAILS" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAILS"; fi
