#!/bin/sh
# Static checks on the two scripts: sh -n (host sh and busybox ash), bashisms, set -x, secrets. Host side, no privileges.
set -u
D=$(cd "$(dirname "$0")/../setup" && pwd)
for f in ovpn-acl.sh client-connect.sh; do
  sh -n "$D/$f"; echo "sh -n $f (sh = $(readlink -f /bin/sh)): exit $?"
  if command -v dash >/dev/null 2>&1; then dash -n "$D/$f"; echo "dash -n $f: exit $?"; fi
  if command -v busybox >/dev/null 2>&1; then busybox sh -n "$D/$f"; echo "busybox sh -n $f: exit $?"; fi
done
echo "--- bashism patterns (each should print nothing):"
for f in ovpn-acl.sh client-connect.sh; do
  # the python program of ovpn-acl.sh is inside single quotes; its lines are excluded by looking only at the shell parts
  awk -v F="$f" '
    /^PYLIB=/ { py = 1; next }
    py && /^\x27$/ { py = 0; next }
    !py { print FNR ": " $0 }' "$D/$f" >/tmp/shellpart.$$
  for pat in '\[\[' '^[[:space:]]*local ' '<<<' '\$\x27' '^[[:space:]]*function ' 'echo -e' '\[ [^]]* == ' '\bsource ' '\$\{[A-Za-z_]*//' '\$\{[A-Za-z_]*,,' 'declare ' 'read -a' '\$RANDOM' 'set -o pipefail' '<\(' '\bset -x\b'; do
    grep -n -E -- "$pat" /tmp/shellpart.$$ | grep -v -E '^[0-9]+: *#' | sed "s|^|$f [$pat] |"
  done
done
rm -f /tmp/shellpart.$$
echo "--- secrets: any token, key or password assignment in the two files (should print nothing):"
grep -n -i -E 'token|passw|secret|api[_-]?key|BEGIN [A-Z ]*KEY' "$D/ovpn-acl.sh" "$D/client-connect.sh" | grep -v -E '^[^:]+:[0-9]+: *#' | head
echo "--- set -x anywhere:"; grep -n 'set -x\|set -o xtrace' "$D/ovpn-acl.sh" "$D/client-connect.sh" || echo "none"
echo "--- shebangs and set lines:"; head -n 1 "$D/ovpn-acl.sh" "$D/client-connect.sh"; grep -n '^set -' "$D/ovpn-acl.sh" "$D/client-connect.sh"
echo "--- git: files untouched by this card (must be empty):"
cd "$D/.." && git status --short -- '*.go' frontend setup/configure.sh chart setup/ovpn-pool.sh setup/ovpn-ban.sh setup/audit.sh 2>&1
