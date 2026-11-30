#!/bin/sh
# Runs INSIDE a container with the control volume (card t_0d2b8b7a), by explicit path, as the user the container runs as, or as another
# user (docker exec -u). usage: shared-control-perm.sh LABEL
# Prints who this is, the capabilities, the directory mode and owner, and what this user can do in it.
CTL=${CTL:-/var/lib/ovpn-admin/control}
echo "=== $1: uid=$(id -u) gid=$(id -g) ($(id -un 2>/dev/null))"
grep -E '^Cap(Eff|Bnd):' /proc/self/status
echo "--- directory (numeric owner, octal mode)"
stat -c '%u:%g %a %n' "$CTL" 2>&1
echo "--- is it a mount point of its own (a volume, not the container layer)"
grep -F " $CTL " /proc/self/mountinfo | cut -d' ' -f5,9- | cut -c1-120 || echo "(none)"
echo "--- list"
ls -ln "$CTL" 2>&1
echo "--- read the first file in it (by full path)"
first=$(ls -A "$CTL" 2>/dev/null | head -n 1)
if [ -n "$first" ]; then cat "$CTL/$first" >/dev/null 2>&1 && echo "READ OK: $first" || echo "READ DENIED: $first"; else echo "(cannot list, so cannot pick a file)"; cat "$CTL/acl-capability" >/dev/null 2>&1 && echo "READ OK: acl-capability" || echo "READ DENIED: acl-capability"; fi
echo "--- write a file, then remove it"
t="$CTL/.permprobe-$$-$(id -u)"
if (umask 077; : >"$t") 2>/dev/null; then echo "WRITE OK"; stat -c '%u:%g %a %n' "$t"; rm -f "$t" && echo "REMOVE OK"; else echo "WRITE DENIED"; fi
exit 0
