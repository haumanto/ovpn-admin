#!/bin/sh
# S28 extra (v0.2.1): the rule script no longer refuses a server because the kernel data path might be active. Without disable-dco and with no
# tunnel device yet (the boot run, before OpenVPN starts) the capability is ok; a plain tun device (it has tun_flags) is still accepted. Before
# v0.2.1 the first case was "unsupported: the data path is not shown to be user space: set disable-dco" (setup/ovpn-acl.sh:369-372).
# Needs /dev/net/tun (in-container.sh passes it). NOT tested: a real DCO device (the host kernel has none in this container).
. /probes/acl-env.sh
scenario rules4
sed -i '/^disable-dco$/d' "$OVPN_ACL_CONF"
echo "--- no disable-dco, no tun0 device yet (the boot run, before OpenVPN starts)"
ls /sys/class/net/tun0 2>&1 | head -n 1
sh "$ACL" sync --boot >/dev/null 2>&1; echo "capability: $(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability" | cut -c1-160)"
[ "$(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability")" = ok ]; verdict "no device and no disable-dco: capability ok" $?
head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability" | grep -q 'disable-dco'; [ $? -ne 0 ]; verdict "no device and no disable-dco: no disable-dco reason" $?
echo "--- the same, after OpenVPN created a plain tun device"
ip tuntap add dev tun0 mode tun 2>&1; echo "ip tuntap rc=$?"; ls /sys/class/net/tun0/tun_flags 2>&1
sh "$ACL" sync >/dev/null 2>&1; echo "capability: $(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability")"
[ "$(head -n 1 "$OVPN_ACL_QUEUE_DIR/acl-capability")" = ok ]; verdict "plain tun device: capability ok (generation re-published, alice class r again)" $?
awk '$2 == "alice" { print "alice class " $3 }' "$OVPN_ACL_DIR"/gen/*/index
if [ "$FAILS" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAILED CHECKS: $FAILS"; fi
