#!/bin/sh
# Acceptance 5 and the hook tests C1 to C20 of SPEC.md section 9 that this card can run: hook exit statuses for class u, r, x, held and
# unreadable state, with the stderr line and the audit line. The hook runs as nobody (the user of the OpenVPN hooks). Inside the container.
. /probes/acl-env.sh
FAIL=0
AUD=/tmp/audit
mkdir -p "$AUD"; chown 65534:65534 "$AUD"; chmod 0700 "$AUD"
HOOKDIR=/tmp/hookdir          # a copy of the hook next to audit.sh, writable for the tests that remove audit.sh
mkdir -p "$HOOKDIR"; cp /opt/setup/client-connect.sh /opt/setup/audit.sh "$HOOKDIR/"; chmod 0755 "$HOOKDIR"/*.sh
HK=$HOOKDIR/client-connect.sh

# hook NAME V4 V6 [extra env assignments...]: runs as nobody, sets $rc, $err, $nAudit
hook() {
  h_name=$1; h_v4=$2; h_v6=$3; shift 3
  : >"$AUD/audit.tsv"; chown 65534:65534 "$AUD/audit.tsv"
  err=$(env -i PATH="$PATH" common_name="$h_name" ifconfig_pool_remote_ip="$h_v4" ifconfig_pool_remote_ip6="$h_v6" trusted_ip=203.0.113.9 trusted_port=1194 \
    OVPN_ACL_DIR="$OVPN_ACL_DIR" OVPN_ACL_CCD="$OVPN_ACL_CCD" OVPN_AUDIT_LOG="$AUD/audit.tsv" "$@" \
    su -s /bin/sh nobody -c "sh $HK" 2>&1 >/dev/null)
  rc=$?
  nAudit=$(wc -l <"$AUD/audit.tsv")
}
# check LABEL WANT_RC: prints one line, counts failures
check() {
  want=$2
  res=PASS; [ "$rc" = "$want" ] || { res=FAIL; FAIL=$((FAIL + 1)); }
  [ "$want" = 0 ] && [ "$nAudit" != 1 ] && { res=FAIL; FAIL=$((FAIL + 1)); }
  [ "$want" != 0 ] && [ "$nAudit" != 0 ] && { res=FAIL; FAIL=$((FAIL + 1)); }
  printf '%-4s %-52s exit=%s want=%s audit_lines=%s stderr=%s\n' "$res" "$1" "$rc" "$want" "$nAudit" "${err:--}"
}

scenario rules6
sh "$ACL" sync --boot >/dev/null 2>&1
echo "published: $(cat "$OVPN_ACL_DIR/ready" | tr '\n' ' ')"
echo
echo "=== ACCEPTANCE 5: one hook run per class, as nobody"
hook carol 172.16.100.210 fd00:16:100::210;  check "class u  (carol, reserved addresses)" 0
hook alice 172.16.100.200 fd00:16:100::200;  check "class r  (alice, reserved addresses, rules=ok, lease fresh)" 0
hook dave  172.16.100.202 fd00:16:100::202;  check "class x  (dave, broken list)" 1
hook erin  172.16.100.203 fd00:16:100::203;  check "held     (erin, hold file)" 1
echo "--- the audit line of the class u run (existing logging kept):"
hook carol 172.16.100.210 fd00:16:100::210; cat "$AUD/audit.tsv"
echo
echo "=== unreadable state: ready removed, then ready garbage, then the generation directory unreadable (all users, also the one with no file)"
mv "$OVPN_ACL_DIR/ready" /tmp/ready.saved
hook carol 172.16.100.210 fd00:16:100::210;  check "unreadable: no ready, class u user" 1
hook zed   "" "";                              check "unreadable: no ready, user with no file" 1
printf 'garbage\n' >"$OVPN_ACL_DIR/ready"
hook carol 172.16.100.210 fd00:16:100::210;  check "unreadable: ready malformed, class u user" 1
mv /tmp/ready.saved "$OVPN_ACL_DIR/ready"
echo "=== the same state restored"
hook carol 172.16.100.210 fd00:16:100::210;  check "restored: class u" 0
echo
echo "=== C-tests"
hook zed "" "";                                check "C1  valid generation, no entry, no file" 0
hook frank "" "";                              check "C1b routes-only file (empty block), no entry" 0
hook alice 172.16.100.200 FD00:16:100:0:0:0:0:200; check "C14 same IPv6 address, other spelling" 0
hook alice 172.16.100.200 fd00:16:100::201;  check "C14 different IPv6 address" 1
hook alice 172.16.100.201 fd00:16:100::200;  check "C5  assigned IPv4 differs from ifconfig-push" 1
hook alice 172.16.100.200 "";                  check "C13 record has an IPv6 line, none assigned" 1
hook bob 172.16.100.201 fd00:16:100::201;    check "C2  class r with IPv4 and IPv6 networks" 0
hook "" "" "";                                 check "C17 name empty" 1
hook .. "" "";                                 check "C17 name .." 1
hook ../x "" "";                               check "C17 name with /" 1
hook +ovpn-acl-manifest "" "";                 check "C17 name starting with +" 1
hook "$(printf 'a\tb')" "" "";                 check "C17 name with a tab (control character)" 1
hook "$(printf 'a\nb')" "" "";                 check "C17 name with a line break" 1
hook .alice "" "";                             check "C17 .alice (no file, no entry: handled like any user)" 0
hook ann@example.org "" "";                    check "C17 ann@example.org (no file, no entry)" 0
hook alice 172.16.100.200 fd00:16:100::200 OVPN_ACL_LEASE=0; sleep 1; hook alice 172.16.100.200 fd00:16:100::200 OVPN_ACL_LEASE=0; check "C16 lease expired, class r" 1
hook carol 172.16.100.210 fd00:16:100::210 OVPN_ACL_LEASE=0; check "C16 lease expired, class u" 0

echo "--- C3: rules=changing and rules=failed (the ready file rewritten by hand with the same index hash)"
cp "$OVPN_ACL_DIR/ready" /tmp/ready.ok
for st in changing failed; do
  sed "s/^rules=.*/rules=$st/" /tmp/ready.ok >"$OVPN_ACL_DIR/ready"
  hook alice 172.16.100.200 fd00:16:100::200; check "C3  rules=$st, class r" 1
  hook carol 172.16.100.210 fd00:16:100::210; check "C3  rules=$st, class u" 0
done
cp /tmp/ready.ok "$OVPN_ACL_DIR/ready"

echo "--- C4: block differs from the record by one byte"
cp "$OVPN_ACL_CCD/alice" /tmp/alice.saved
printf '# ovpn-admin-acl allow 10.0.9.0/24\n' >>"$OVPN_ACL_CCD/alice"
hook alice 172.16.100.200 fd00:16:100::200; check "C4  file changed after the generation" 1
cp /tmp/alice.saved "$OVPN_ACL_CCD/alice"
echo "--- C10: no entry but the file has a block"
printf 'ifconfig-push 172.16.100.230 255.255.255.0\n' >"$OVPN_ACL_CCD/newbie"
hook newbie 172.16.100.230 ""; check "C10 no index entry, file has a block" 1
rm -f "$OVPN_ACL_CCD/newbie"
echo "--- C10: an entry but no file"
mv "$OVPN_ACL_CCD/carol" /tmp/carol.saved
hook carol 172.16.100.210 fd00:16:100::210; check "C10 index entry, file removed" 1
mv /tmp/carol.saved "$OVPN_ACL_CCD/carol"
echo "--- C10: record missing"
mv "$OVPN_ACL_DIR"/gen/*/id/carol /tmp/carol.rec
hook carol 172.16.100.210 fd00:16:100::210; check "C10 index entry, record file missing" 1
mv /tmp/carol.rec "$(ls -d "$OVPN_ACL_DIR"/gen/*)/id/carol"
echo "--- C9: manifest missing / bad end / lower serial"
cp "$OVPN_ACL_CCD/+ovpn-acl-manifest" /tmp/man.saved
rm -f "$OVPN_ACL_CCD/+ovpn-acl-manifest"
hook carol 172.16.100.210 fd00:16:100::210; check "C9  manifest missing" 1
hook zed "" ""; check "C9  manifest missing, user with no file" 1
sed '$d' /tmp/man.saved >"$OVPN_ACL_CCD/+ovpn-acl-manifest"
hook zed "" ""; check "C9  manifest without end line" 1
sed 's/^end 5 /end 6 /' /tmp/man.saved >"$OVPN_ACL_CCD/+ovpn-acl-manifest"
hook zed "" ""; check "C9  manifest with a wrong count" 1
sed 's/^serial 1$/serial 2/' /tmp/man.saved >"$OVPN_ACL_CCD/+ovpn-acl-manifest"
hook zed "" ""; check "C9  manifest edited (hash no longer matches)" 1
cp /tmp/man.saved "$OVPN_ACL_CCD/+ovpn-acl-manifest"
hook zed "" ""; check "C9  manifest restored" 0

echo "--- C20: index cut off / ready without index"
GD=$(ls -d "$OVPN_ACL_DIR"/gen/*); cp "$GD/index" /tmp/index.saved
head -n 3 /tmp/index.saved >"$GD/index"
hook zed "" ""; check "C20 index cut off in the middle" 1
cp /tmp/index.saved "$GD/index"
grep -v '^index=' /tmp/ready.ok >"$OVPN_ACL_DIR/ready"
hook zed "" ""; check "C20 ready without index=" 1
cp /tmp/ready.ok "$OVPN_ACL_DIR/ready"
echo "--- C11: ready names another namespace"
sed 's/^netns=.*/netns=net:[1]/' /tmp/ready.ok >"$OVPN_ACL_DIR/ready"
hook carol 172.16.100.210 fd00:16:100::210; check "C11 other network namespace" 1
cp /tmp/ready.ok "$OVPN_ACL_DIR/ready"
echo "--- C11: nobody reads /proc/self/ns/net:"
su -s /bin/sh nobody -c "readlink /proc/self/ns/net"

echo "--- C7: audit.sh missing"
mv "$HOOKDIR/audit.sh" /tmp/audit.sh.saved
hook alice 172.16.100.200 fd00:16:100::200; printf 'INFO C7  audit.sh missing, class r, rules=ok: exit=%s (admitted as before; no audit helper, so no audit line)\n' "$rc"
sed "s/^rules=.*/rules=failed/" /tmp/ready.ok >"$OVPN_ACL_DIR/ready"
: >"$AUD/audit.tsv"
err=$(env -i PATH="$PATH" common_name=alice ifconfig_pool_remote_ip=172.16.100.200 ifconfig_pool_remote_ip6=fd00:16:100::200 OVPN_ACL_DIR="$OVPN_ACL_DIR" OVPN_ACL_CCD="$OVPN_ACL_CCD" sh "$HK" 2>&1 >/dev/null); rc=$?; nAudit=0
check "C7  audit.sh missing, class r, rules=failed" 1
cp /tmp/ready.ok "$OVPN_ACL_DIR/ready"
mv /tmp/audit.sh.saved "$HOOKDIR/audit.sh"

echo "--- C12: DEFAULT file with an address line"
printf 'ifconfig-push 172.16.100.231 255.255.255.0\n' >"$OVPN_ACL_CCD/DEFAULT"
python3 /probes/acl_fixture.py remanifest "$T" 2
sh "$ACL" sync >/dev/null 2>&1; echo "sync after DEFAULT: exit=$?"
hook zed "" ""; check "C12 DEFAULT broken, user with no file" 1
hook carol 172.16.100.210 fd00:16:100::210; check "C12 DEFAULT broken, user with an entry (class u)" 0
rm -f "$OVPN_ACL_CCD/DEFAULT"
python3 /probes/acl_fixture.py remanifest "$T" 3 hold erin c1 172.16.100.203 fd00:16:100::203
sh "$ACL" sync >/dev/null 2>&1
hook zed "" ""; check "C12 DEFAULT removed, user with no file" 0

echo "--- block parity: a file full of edge cases (CRLF, tabs, ; comments, push route lines, no final newline)"
printf 'ifconfig-push 172.16.100.240 255.255.255.0\r\n\t# a comment\n  ; another\n\n   \npush "route 10.1.1.0 255.255.255.0"\n  push "route-ipv6 fd00::/64"\npush "dhcp-option DNS 8.8.8.8"\n\tpush "route-ipv6 x"\n;ovpn-admin-acl note' >"$OVPN_ACL_CCD/gina"
python3 /probes/acl_fixture.py remanifest "$T" 4 hold erin c1 172.16.100.203 fd00:16:100::203
sh "$ACL" sync >/dev/null 2>&1; echo "sync with the parity file: exit=$? (1 = dave still broken, as expected)"
grep '^name gina' "$OVPN_ACL_DIR"/gen/*/index
hook gina 172.16.100.240 ""; check "parity: the awk block of the hook equals the python block (gina = class x here: the comment names ovpn-admin-acl)" 1
echo "--- the same file without the ovpn-admin-acl comment (class u): hook must accept"
printf 'ifconfig-push 172.16.100.240 255.255.255.0\r\n\t# a comment\n  ; another\n\n   \npush "route 10.1.1.0 255.255.255.0"\n  push "route-ipv6 fd00::/64"\npush "dhcp-option DNS 8.8.8.8"\n\tpush "route-ipv6 x"\n;note' >"$OVPN_ACL_CCD/gina"
python3 /probes/acl_fixture.py remanifest "$T" 5 hold erin c1 172.16.100.203 fd00:16:100::203
sh "$ACL" sync >/dev/null 2>&1
grep '^name gina' "$OVPN_ACL_DIR"/gen/*/index
hook gina 172.16.100.240 ""; check "parity: class u with edge-case content, record hash equals the awk hash" 0

echo
if [ "$FAIL" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAIL"; fi
exit 0
