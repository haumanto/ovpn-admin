#!/bin/sh
# Acceptance 4: "policy unknown" fails closed. Rules in place, then the manifest is removed (and, in more runs, cut off, given a wrong hash,
# or the ccd directory made unreadable): sync must exit 3, remove "ready", and leave the kernel rules exactly as they were. Inside the container.
. /probes/acl-env.sh
FAIL=0
snap() { # snap TAG: the whole ruleset of both families, as the kernel prints it
  "$IPT" -w 5 -S >"/tmp/k4.$1" 2>&1
  "$IPT6" -w 5 -S >"/tmp/k6.$1" 2>&1
}
same() { # same TAG1 TAG2
  if cmp -s "/tmp/k4.$1" "/tmp/k4.$2" && cmp -s "/tmp/k6.$1" "/tmp/k6.$2"; then echo "kernel rules after == before: IDENTICAL ($(wc -l <"/tmp/k4.$1") IPv4 lines, $(wc -l <"/tmp/k6.$1") IPv6 lines compared)"; else echo "KERNEL RULES CHANGED"; diff "/tmp/k4.$1" "/tmp/k4.$2"; diff "/tmp/k6.$1" "/tmp/k6.$2"; FAIL=$((FAIL + 1)); fi
}
expect3() { # expect3 LABEL: runs sync, shows exit, ready, kernel
  echo "--- $1"
  sh "$ACL" sync; rc=$?
  echo "exit=$rc (want 3)"; [ "$rc" = 3 ] || FAIL=$((FAIL + 1))
  if [ -e "$OVPN_ACL_DIR/ready" ]; then echo "ready: STILL THERE"; FAIL=$((FAIL + 1)); else echo "ready: gone"; fi
  snap after; same before after
  echo "acl-capability published by step 2 even with the policy unknown: $(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability")"
}

scenario rules6
echo "=== setup: a published generation with rules in the kernel"
sh "$ACL" sync --boot; echo "exit=$? (1 = dave is broken, by design)"
echo "ready before:"; cat "$OVPN_ACL_DIR/ready"
snap before
kernel | head -12
cp "$OVPN_ACL_CCD/+ovpn-acl-manifest" /tmp/man.good

echo; echo "=== ACCEPTANCE 4: the manifest is removed"
rm -f "$OVPN_ACL_CCD/+ovpn-acl-manifest"
expect3 "manifest removed"
echo "--- the hook now refuses everybody (carol class u, zed no file):"
for u in carol zed; do su -s /bin/sh nobody -c "env common_name=$u OVPN_ACL_DIR=$OVPN_ACL_DIR OVPN_ACL_CCD=$OVPN_ACL_CCD OVPN_AUDIT_LOG=/tmp/x.tsv sh /opt/setup/client-connect.sh"; echo "hook $u: exit=$?"; done

echo; echo "=== S18: manifest without end line, wrong count, wrong hash, cut off in the middle"
sed '$d' /tmp/man.good >"$OVPN_ACL_CCD/+ovpn-acl-manifest";  expect3 "no end line"
sed 's/^end 5 /end 4 /' /tmp/man.good >"$OVPN_ACL_CCD/+ovpn-acl-manifest";  expect3 "wrong count"
sed 's/^serial 1$/serial 7/' /tmp/man.good >"$OVPN_ACL_CCD/+ovpn-acl-manifest";  expect3 "content edited, hash no longer matches"
head -c 120 /tmp/man.good >"$OVPN_ACL_CCD/+ovpn-acl-manifest";  expect3 "cut off in the middle"
printf 'not a manifest\n' >"$OVPN_ACL_CCD/+ovpn-acl-manifest"; expect3 "wrong first line"
rm -f "$OVPN_ACL_CCD/+ovpn-acl-manifest"; mkdir "$OVPN_ACL_CCD/+ovpn-acl-manifest"; expect3 "manifest is a directory"
rmdir "$OVPN_ACL_CCD/+ovpn-acl-manifest"
ln -s /tmp/man.good "$OVPN_ACL_CCD/+ovpn-acl-manifest"; expect3 "manifest is a symbolic link"
rm -f "$OVPN_ACL_CCD/+ovpn-acl-manifest"

echo; echo "=== S6: the ccd directory cannot be read"
cp /tmp/man.good "$OVPN_ACL_CCD/+ovpn-acl-manifest"
SAVE=$OVPN_ACL_CCD
OVPN_ACL_CCD=/tmp/t/not-a-directory; export OVPN_ACL_CCD
expect3 "ccd path is not a directory"
OVPN_ACL_CCD=$SAVE; export OVPN_ACL_CCD

echo; echo "=== recovery: the good manifest is back"
cp /tmp/man.good "$OVPN_ACL_CCD/+ovpn-acl-manifest"
sh "$ACL" sync; echo "exit=$? (1: dave broken)"
echo "ready after:"; cat "$OVPN_ACL_DIR/ready"
snap after; same before after
echo
if [ "$FAIL" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAIL"; fi
