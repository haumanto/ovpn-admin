#!/bin/sh
# Cost with many users (SPEC.md 3.6: "Not tested how long that takes with many users"). 1000 unrestricted users with a fixed address and a
# block. Times one sync, a repeated sync, and the hook for a class u user and for a user with no file. Inside the container.
. /probes/acl-env.sh
scenario clean
rm -f "$OVPN_ACL_CCD"/*
python3 /probes/acl_fixture.py manyusers "$T" 1000
python3 /probes/acl_fixture.py remanifest "$T" 1
echo "1000 files and a manifest of $(grep -c '^entry ' "$OVPN_ACL_CCD/+ovpn-acl-manifest") entries written"
echo "sync --boot:"; python3 /probes/timeit.py sh "$ACL" sync --boot
echo "second sync (read-back and lease only):"; python3 /probes/timeit.py sh "$ACL" sync
echo "index lines: $(wc -l <"$OVPN_ACL_DIR/gen/$(readyfield gen)/index"); ready: $(tr '\n' ' ' <"$OVPN_ACL_DIR/ready" | cut -c1-90)"
mkdir -p /tmp/audit /tmp/hookdir; chown 65534:65534 /tmp/audit; cp /opt/setup/client-connect.sh /opt/setup/audit.sh /tmp/hookdir/; chmod 0755 /tmp/hookdir /tmp/hookdir/*.sh
echo "hook, class u user, 1000-entry index and manifest (as nobody):"
python3 /probes/timeit.py env -i PATH="$PATH" common_name=u0007 ifconfig_pool_remote_ip=172.16.101.8 OVPN_ACL_DIR="$OVPN_ACL_DIR" OVPN_ACL_CCD="$OVPN_ACL_CCD" OVPN_AUDIT_LOG=/tmp/audit/audit.tsv su -s /bin/sh nobody -c "sh /tmp/hookdir/client-connect.sh"
echo "hook, user with no file:"
python3 /probes/timeit.py env -i PATH="$PATH" common_name=nobodyhere OVPN_ACL_DIR="$OVPN_ACL_DIR" OVPN_ACL_CCD="$OVPN_ACL_CCD" OVPN_AUDIT_LOG=/tmp/audit/audit.tsv su -s /bin/sh nobody -c "sh /tmp/hookdir/client-connect.sh"
