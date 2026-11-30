#!/bin/sh
# Resolver list (SPEC.md 3.4), command line behaviour, `sync --user`, status. Inside the disposable container.
. /probes/acl-env.sh
run() { sh "$ACL" "$@"; rc=$?; echo "exit=$rc"; }

echo "######## resolver list: uncommented push dhcp-option DNS/DNS6 lines of the server config plus OVPN_ACL_DNS, nothing else"
scenario rules6
printf '#push "dhcp-option DNS 7.7.7.7"\n  ; push "dhcp-option DNS 6.6.6.6"\npush "dhcp-option DOMAIN example.org"\npush "dhcp-option DNS 4.4.4.4"\n' >>"$OVPN_ACL_CONF"
OVPN_ACL_DNS="8.8.8.8 notanaddress 2001:db8::53 1.1.1.1 fe80::1%eth0" sh "$ACL" sync --boot 2>&1 | sed 's/^/    /'
echo "    D1 lines of alice, IPv4 chain:"; "$REAL4" -S OVPN_ACL_OUT | grep -- '-s 172.16.100.200/32 -d .*dport 53' | sed 's/^/      /'
echo "    D1 lines of alice, IPv6 chain:"; "$REAL6" -S OVPN_ACL_OUT6 | grep -- '-s fd00:16:100::200/128 -d .*dport 53' | sed 's/^/      /'
for r in 1.1.1.1 4.4.4.4 8.8.8.8; do "$REAL4" -S OVPN_ACL_OUT | grep -q -- "-d $r/32 -p udp"; verdict "resolver $r has D1 rules" $?; done
for r in 7.7.7.7 6.6.6.6; do ! "$REAL4" -S | grep -q "$r"; verdict "commented resolver $r has none" $?; done
"$REAL6" -S OVPN_ACL_OUT6 | grep -q -- '-d 2606:4700:4700::1111/128 -p udp' && "$REAL6" -S OVPN_ACL_OUT6 | grep -q -- '-d 2001:db8::53/128 -p udp'; verdict "DNS6 and OVPN_ACL_DNS IPv6 resolvers are in the IPv6 chain" $?
[ "$("$REAL4" -S OVPN_ACL_OUT | grep -c -- '-s 172.16.100.200/32 -d 1.1.1.1/32 -p udp')" = 1 ]; verdict "a resolver named twice is one rule set" $?

echo; echo "######## command line"
scenario rules6; run sync --boot >/dev/null 2>&1
for args in "bogus" "sync --user" "sync --user ../x" "sync --boot --user alice" "hold alice" "hold alice bad/change" "hold alice c1 notanaddress" "release alice" "release alice c1 x" "status x"; do
  sh "$ACL" $args >/dev/null 2>/tmp/err; rc=$?; echo "    ovpn-acl.sh $args -> exit=$rc $(head -n 1 /tmp/err | cut -c1-100)"
  [ "$rc" = 64 ]; verdict "usage error exits 64: $args" $?
done
echo "    isolate was removed (Rev 4): "; sh "$ACL" isolate >/dev/null 2>/tmp/err; echo "    ovpn-acl.sh isolate -> exit=$? $(head -n 1 /tmp/err | cut -c1-90)"

echo; echo "######## sync --user: the status is about that user, the line carries user= and held="
run sync --user alice | sed 's/^/    /'
run sync --user dave | sed 's/^/    /'
run sync --user erin | sed 's/^/    /'
run sync --user carol | sed 's/^/    /'
run sync --user zed | sed 's/^/    /'
sh "$ACL" sync --user alice >/dev/null 2>&1; [ $? = 0 ]; verdict "--user alice: exit 0 although dave is broken (broken=1 in the line)" $?
sh "$ACL" sync --user dave >/dev/null 2>&1; [ $? = 1 ]; verdict "--user dave: exit 1 (her own list is broken)" $?
sh "$ACL" sync --user erin 2>&1 | grep -q 'held=yes'; verdict "--user erin: held=yes" $?
sh "$ACL" sync --user zed 2>&1 | grep -q 'user=u held=no'; verdict "--user zed (no file): user=u held=no" $?

echo; echo "######## status (changes nothing)"
cp -r "$OVPN_ACL_DIR" /tmp/acl.before
run status | sed 's/^/    /'
diff -r /tmp/acl.before "$OVPN_ACL_DIR" >/dev/null 2>&1; verdict "status changed nothing in the state directory" $?

echo; echo "######## files: modes, owners, temp-file-and-rename"
find "$OVPN_ACL_DIR" -maxdepth 3 -printf '%m %u %y %P\n' | sort -k4 | sed 's/^/    /' | head -30
BAD=$(find "$OVPN_ACL_DIR" -type d ! -perm 755 | wc -l); BADF=$(find "$OVPN_ACL_DIR" -type f ! -perm 644 | wc -l)
[ "$BAD" = 0 ] && [ "$BADF" = 0 ]; verdict "every directory is 0755 and every file 0644" $?
echo "    leftovers (.tmp, .work): $(find "$OVPN_ACL_DIR" -name '*.tmp*' -o -name '.work*' | wc -l)"
[ "$(find "$OVPN_ACL_DIR" -name '*.tmp*' -o -name '.work*' | wc -l)" = 0 ]; verdict "no temporary file or work directory is left behind" $?
echo "    static: the script writes state only through put_file (temp file + rename):"
grep -n '>"\?\$ACL/\|>>"\?\$ACL/' /opt/setup/ovpn-acl.sh | grep -v '^[0-9]*:#' | sed 's/^/      /'
echo
if [ "$FAILS" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAILS"; fi
