#!/bin/sh
# Rule script and hook tests, part 2: S9, S11, S14, S15, S19, S21, S23, S28, S33, S35 and the hook pause points C18 and C19.
# Inside the disposable container; real iptables.
. /probes/acl-env.sh
run() { sh "$ACL" "$@"; rc=$?; echo "exit=$rc"; }
cls() { awk -v n="$1" '$1 == "name" && $2 == n { print $3 }' "$OVPN_ACL_DIR"/gen/"$(readyfield gen)"/index; }
mkdir -p /tmp/tp

echo "######## S35: sync --boot with a manifest hold line and no hold file; a stale hold file the manifest does not list; release while still listed"
scenario rules4
sh "$ACL" sync --boot >/dev/null 2>&1                       # first life: hold/erin exists from the manifest line
mkdir -p "$OVPN_ACL_DIR/hold"; printf 'change old\naddr 172.16.100.99\n' >"$OVPN_ACL_DIR/hold/stale"
rm -f "$OVPN_ACL_DIR/hold/erin"                              # the manifest still lists erin; the file is gone
rm -f /tmp/tp/*
OVPN_ACL_TEST_POINT=after-holds OVPN_ACL_TEST_DIR=/tmp/tp sh "$ACL" sync --boot >/tmp/boot.out 2>&1 &
BP=$!
n=0; while [ ! -e /tmp/tp/after-holds.reached ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
echo "    paused between the hold files and the first publication:"
echo "      hold/erin exists: $([ -e "$OVPN_ACL_DIR/hold/erin" ] && echo yes || echo NO)   hold/stale exists: $([ -e "$OVPN_ACL_DIR/hold/stale" ] && echo yes || echo no)   ready exists: $([ -e "$OVPN_ACL_DIR/ready" ] && echo YES || echo no)"
[ -e "$OVPN_ACL_DIR/hold/erin" ] && [ ! -e "$OVPN_ACL_DIR/ready" ] && [ ! -e "$OVPN_ACL_DIR/hold/stale" ]; verdict "S35 the listed hold file exists before ready is written; the stale file is gone" $?
touch /tmp/tp/after-holds.go; wait $BP; echo "    boot run finished: exit=$?"; tail -n 1 /tmp/boot.out
run release erin c1 | tail -n 1
[ -e "$OVPN_ACL_DIR/hold/erin" ]; verdict "S35 release changes nothing while the manifest still lists the hold" $?
sh "$ACL" sync | tail -n 1 | grep -o 'holds=[0-9]*'

echo; echo "######## S11: sync --boot with a stale ready, stale records, stale holds and an empty firewall"
scenario rules4; sh "$ACL" sync --boot >/dev/null 2>&1
OLD=$(readyfield gen); OLDBOOT=$(readyfield boot)
"$REAL4" -F; "$REAL4" -X; "$REAL6" -F; "$REAL6" -X                        # a new namespace in compose: empty firewall
printf 'change stale\n' >"$OVPN_ACL_DIR/hold/ghost"
mkdir -p "$OVPN_ACL_DIR/gen/deadbeef/id"; printf 'class u\n' >"$OVPN_ACL_DIR/gen/deadbeef/id/ghost"
run sync --boot 2>&1 | tail -n 1
echo "    gen dirs: $(ls "$OVPN_ACL_DIR/gen" | tr '\n' ' ')  hold files: $(ls "$OVPN_ACL_DIR/hold" | tr '\n' ' ')"
[ ! -e "$OVPN_ACL_DIR/hold/ghost" ] && [ ! -e "$OVPN_ACL_DIR/gen/deadbeef" ] && [ "$(readyfield boot)" != "$OLDBOOT" ] && [ "$(readyfield rules)" = ok ]; verdict "S11 stale hold and generation removed, new boot id, rules rebuilt and published" $?

echo; echo "######## S33: three publications in a row: exactly the current and the previous gen/ directory"
for s in 2 3 4; do
  printf 'ifconfig-push 172.16.100.200 255.255.255.0\n# ovpn-admin-acl allow 10.0.%s.0/24\n' "$s" >"$OVPN_ACL_CCD/alice"
  python3 /probes/acl_fixture.py remanifest "$T" "$s" hold erin c1 172.16.100.203
  sh "$ACL" sync >/dev/null 2>&1
  echo "    after publication $s: gen dirs = $(ls "$OVPN_ACL_DIR/gen" | wc -l), ready names $(readyfield gen | cut -c1-12), index= $(readyfield index | cut -c1-12), sha256(index)= $(sha256sum <"$OVPN_ACL_DIR/gen/$(readyfield gen)/index" | cut -c1-12)"
  [ "$(ls "$OVPN_ACL_DIR/gen" | wc -l)" = 2 ] && [ "$(sha256sum <"$OVPN_ACL_DIR/gen/$(readyfield gen)/index" | cut -d' ' -f1)" = "$(readyfield index)" ]; verdict "S33 publication $s" $?
done

echo; echo "######## S28: configurations the rule script cannot enforce: restricted users become broken, the others connect (the data-path variant was removed in v0.2.1: see below)"
for variant in client-to-client dev-tap other-ccd; do
  scenario rules4
  case "$variant" in
    client-to-client) echo "client-to-client" >>"$OVPN_ACL_CONF" ;;
    dev-tap) sed -i 's/^tun0$/tap0/' "$OVPN_ACL_DIR/launch" ;;
    other-ccd) sed -i "s#^$OVPN_ACL_CCD\$#/etc/other-ccd#" "$OVPN_ACL_DIR/launch" ;;
  esac
  sh "$ACL" sync --boot >/tmp/s28.out 2>/tmp/s28.err; rc=$?
  echo "    [$variant] exit=$rc  alice=$(cls alice) carol=$(cls carol)  ready rules=$(readyfield rules)"
  echo "      acl-capability: $(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability" | cut -c1-200)"
  [ "$(cls alice)" = x ] && [ "$(cls carol)" = u ] && head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability" | grep -q '^unsupported: '; verdict "S28 $variant: capability unsupported, alice class x, carol class u" $?
  hookrun carol 172.16.100.210 ""; [ "$rc" = 0 ]; verdict "S28 $variant: the unrestricted user connects" $?
  hookrun alice 172.16.100.200 ""; [ "$rc" = 1 ]; verdict "S28 $variant: the restricted user is refused" $?
done
echo "    [no-disable-dco] (v0.2.1: the kernel-path refusal is gone; before v0.2.1 this variant was refused with a disable-dco reason)"
scenario rules4
sed -i '/^disable-dco$/d' "$OVPN_ACL_CONF"
sh "$ACL" sync --boot >/tmp/s28.out 2>/tmp/s28.err; rc=$?
echo "    [no-disable-dco] exit=$rc  alice=$(cls alice) carol=$(cls carol)  ready rules=$(readyfield rules)"
echo "      acl-capability: $(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability" | cut -c1-200)"
[ "$(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability")" = ok ]; verdict "S28 no-disable-dco: capability ok (no data-path reason)" $?
head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability" | grep -q 'disable-dco'; [ $? -ne 0 ]; verdict "S28 no-disable-dco: acl-capability does not mention disable-dco" $?
[ "$(cls alice)" = r ] && [ "$(cls carol)" = u ]; verdict "S28 no-disable-dco: alice class r, carol class u" $?
echo "    (base: with the shipped-style files the capability is ok):"
scenario rules4; sh "$ACL" sync --boot >/dev/null 2>&1; head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability"

echo; echo "######## S9, S15, S19, S21, S14: broken users and file kinds"
scenario rules4
printf 'ifconfig-push 172.16.100.220 255.255.255.0\n# ovpn-admin-acl allow 10.0.1.0/24\n' >"$OVPN_ACL_CCD/gus"
printf 'ifconfig-push 172.16.100.220 255.255.255.0\n' >"$OVPN_ACL_CCD/hank"
printf 'ifconfig-push 172.16.100.221 255.255.255.0\niroute 10.1.0.0 255.255.0.0\n# ovpn-admin-acl allow 10.0.2.0/24\n' >"$OVPN_ACL_CCD/ivan"
printf 'ifconfig-push 172.16.100.222 255.255.255.0\n# ovpn-admin-acl allow 10.0.3.0/24\n' >"$OVPN_ACL_CCD/jill"
printf 'ifconfig-push 172.16.100.223 255.255.255.0\n# ovpn-admin-acl allow 10.0.4.0/24\n' >"$OVPN_ACL_CCD/lena"
printf 'ifconfig-push 172.16.100.224 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n' >"$OVPN_ACL_CCD/mike"
printf 'ifconfig-push 172.16.100.225 255.255.255.0\n# ovpn-admin-acl allow 10.0.6.0/24\n' >"$OVPN_ACL_CCD/.alice"
printf 'ifconfig-push 172.16.100.226 255.255.255.0\n# ovpn-admin-acl allow 10.0.7.0/24\n' >"$OVPN_ACL_CCD/+tmp-x"
python3 /probes/acl_fixture.py remanifest "$T" 2 hold erin c1 172.16.100.203
printf 'ifconfig-push 172.16.100.227 255.255.255.0\n' >"$OVPN_ACL_CCD/kate"           # a block, no entry (S19)
rm -f "$OVPN_ACL_CCD/jill"                                                           # an entry, no file (S19)
rm -f "$OVPN_ACL_CCD/lena"; ln -s /etc/passwd "$OVPN_ACL_CCD/lena"                   # a listed name that is a link (S21)
rm -f "$OVPN_ACL_CCD/mike"; mkfifo "$OVPN_ACL_CCD/mike"                              # a listed name that is a fifo (S21)
sh "$ACL" sync --boot 2>&1 | sed 's/^/    /'; echo "    exit=$?"
echo "    index:"; sed 's/^/      /' "$OVPN_ACL_DIR"/gen/*/index
for u in gus hank ivan jill kate lena mike; do [ "$(cls $u)" = x ] || echo "NOT x: $u"; done
[ "$(cls gus)" = x ] && [ "$(cls hank)" = x ]; verdict "S9 two files claim one address: both class x" $?
[ "$(cls ivan)" = x ]; verdict "S15 a list with an iroute line: class x" $?
[ "$(cls jill)" = x ] && [ "$(cls kate)" = x ]; verdict "S19 an entry whose file is missing, and a block with no entry: class x" $?
[ "$(cls lena)" = x ] && [ "$(cls mike)" = x ]; verdict "S21 a listed link and a listed fifo: class x (never opened: the fifo run did not hang)" $?
[ "$(cls .alice)" = r ] && [ -z "$(cls +tmp-x)" ]; verdict "S14 .alice handled as a user (class r); +tmp-x ignored (no record)" $?
echo "    the Q rules of the broken users (first rules of the OUT chain):"; "$REAL4" -S OVPN_ACL_OUT | sed -n 2,9p | sed 's/^/      /'
echo "    stderr reasons are above; other users intact:  alice=$(cls alice) carol=$(cls carol)"

echo; echo "######## S23: the script stopped at each interruption point; the next run recovers"
for p in after-holds after-withdraw after-v4-commit after-v6-commit before-confirm; do
  scenario rules6; sh "$ACL" sync --boot >/dev/null 2>&1
  G0=$(readyfield gen)
  printf 'ifconfig-push 172.16.100.200 255.255.255.0\nifconfig-ipv6-push fd00:16:100::200/64\n# ovpn-admin-acl allow 10.0.5.0/24\n# ovpn-admin-acl allow 10.0.9.0/24\n' >"$OVPN_ACL_CCD/alice"
  python3 /probes/acl_fixture.py remanifest "$T" 2 hold erin c1 172.16.100.203 fd00:16:100::203
  OVPN_ACL_TEST_POINT="$p:exit" OVPN_ACL_TEST_DIR=/tmp/tp sh "$ACL" sync >/dev/null 2>&1; rc=$?
  v4=no; "$REAL4" -S OVPN_ACL_OUT | grep -q '10.0.9.0/24' && v4=yes
  v6=no; "$REAL6" -S OVPN_ACL_OUT6 | grep -q 'fd00:16:100::200/128 -j DROP' && v6=same
  hookrun alice 172.16.100.200 fd00:16:100::200; ra=$rc; hookrun carol 172.16.100.210 fd00:16:100::210; rc_u=$rc
  echo "    [$p] exit=$rc ready: gen=$([ "$(readyfield gen)" = "$G0" ] && echo OLD || echo NEW) rules=$(readyfield rules) | v4 has new network: $v4 | hook alice=$ra carol=$rc_u"
  sh "$ACL" sync >/dev/null 2>&1; r2=$?
  [ "$(readyfield rules)" = ok ] && "$REAL4" -S OVPN_ACL_OUT | grep -q '10.0.9.0/24'; verdict "S23 [$p] the next run recovers: rules=ok, new network in the kernel (exit $r2)" $?
done

echo; echo "######## C18: the selected generation is lost mid-lookup (pause point after line 1)"
scenario rules6; sh "$ACL" sync --boot >/dev/null 2>&1
mkdir -p /tmp/audit; chown 65534:65534 /tmp/audit
mkdir -p /tmp/hookdir; cp /opt/setup/client-connect.sh /opt/setup/audit.sh /tmp/hookdir/; chmod 0755 /tmp/hookdir /tmp/hookdir/*.sh
# pausehook NAME V4 V6 POINT: starts the hook as nobody, paused at POINT; sets PH_PID, files /tmp/ph.err /tmp/ph.rc
pausehook() {
  rm -f /tmp/tp/* /tmp/ph.err /tmp/ph.rc
  env -i PATH="$PATH" common_name="$1" ifconfig_pool_remote_ip="$2" ifconfig_pool_remote_ip6="$3" OVPN_ACL_DIR="$OVPN_ACL_DIR" OVPN_ACL_CCD="$OVPN_ACL_CCD" \
    OVPN_AUDIT_LOG=/tmp/audit/audit.tsv OVPN_ACL_TEST_POINT="$4" OVPN_ACL_TEST_DIR=/tmp/tp \
    su -s /bin/sh nobody -c "sh /tmp/hookdir/client-connect.sh; echo \$? >/tmp/ph.rc" 2>/tmp/ph.err >/dev/null &
  PH_PID=$!
  n=0; while [ ! -e "/tmp/tp/$4.reached" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
}
finishhook() { touch "/tmp/tp/$1.go"; wait $PH_PID; PH_RC=$(cat /tmp/ph.rc 2>/dev/null); PH_ERR=$(cat /tmp/ph.err); }
GD=$OVPN_ACL_DIR/gen/$(readyfield gen)
chmod 0777 /tmp/tp
for who in "zed||" "carol|172.16.100.210|fd00:16:100::210" "alice|172.16.100.200|fd00:16:100::200"; do
  IFS='|' read -r u a4 a6 <<EOF
$who
EOF
  for how in "dir removed" "index removed" "dir unreadable"; do
    pausehook "$u" "$a4" "$a6" after-line1
    case "$how" in
      "dir removed") mv "$GD" /tmp/gen.aside ;;
      "index removed") mv "$GD/index" /tmp/index.aside ;;
      "dir unreadable") chmod 000 "$GD" ;;
    esac
    finishhook after-line1
    case "$how" in
      "dir removed") mv /tmp/gen.aside "$GD" ;;
      "index removed") mv /tmp/index.aside "$GD/index" ;;
      "dir unreadable") chmod 0755 "$GD" ;;
    esac
    [ "$PH_RC" = 1 ] && echo "$PH_ERR" | grep -q 'generation not readable'; verdict "C18 $u, $how: exit=$PH_RC  $PH_ERR" $?
  done
done

echo; echo "######## C19: generation turnover (pause point before line 9): a new ready names another generation while the old directory is still there"
for who in "carol|172.16.100.210|fd00:16:100::210" "alice|172.16.100.200|fd00:16:100::200"; do
  IFS='|' read -r u a4 a6 <<EOF
$who
EOF
  scenario rules6; sh "$ACL" sync --boot >/dev/null 2>&1; GA=$(readyfield gen)
  pausehook "$u" "$a4" "$a6" before-line9
  printf 'ifconfig-push 172.16.100.200 255.255.255.0\nifconfig-ipv6-push fd00:16:100::200/64\n# ovpn-admin-acl allow 10.0.5.0/24\n# ovpn-admin-acl allow 10.0.9.0/24\n' >"$OVPN_ACL_CCD/alice"
  python3 /probes/acl_fixture.py remanifest "$T" 2 hold erin c1 172.16.100.203 fd00:16:100::203
  sh "$ACL" sync >/dev/null 2>&1
  echo "      ready now names $(readyfield gen | cut -c1-12) (was $(echo $GA | cut -c1-12)); old directory still there: $([ -d "$OVPN_ACL_DIR/gen/$GA" ] && echo yes || echo no)"
  finishhook before-line9
  [ "$PH_RC" = 1 ] && echo "$PH_ERR" | grep -q 'generation changed'; verdict "C19 $u: exit=$PH_RC  $PH_ERR" $?
done
echo "    the retry decides from the new generation alone:"
hookrun carol 172.16.100.210 fd00:16:100::210; echo "      carol exit=$rc"

echo
if [ "$FAILS" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAILS"; fi
