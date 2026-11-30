#!/bin/sh
# Acceptance 2 and 3: the rule set for a restricted user (one IPv4 network), a restricted user with IPv4 and IPv6, an unrestricted user,
# a broken user and a held user. Runs inside the disposable container. Real iptables output.
. /probes/acl-env.sh
for sc in rules6 rules4; do
  echo "=================== scenario $sc"
  scenario "$sc"
  echo "--- ccd files:"; for f in "$OVPN_ACL_CCD"/*; do echo "[$(basename "$f")]"; cat "$f"; done
  echo "--- sync --boot"
  sh "$ACL" sync --boot; echo "exit=$?"
  kernel
  state
  echo "--- status"; sh "$ACL" status; echo "exit=$?"
  echo "--- gen index"; cat "$OVPN_ACL_DIR"/gen/*/index
  echo "--- hold files"; for f in "$OVPN_ACL_DIR"/hold/*; do [ -e "$f" ] && { echo "[$(basename "$f")]"; cat "$f"; }; done
  echo "--- queue files"; for f in "$OVPN_ACL_QUEUE_DIR"/*; do echo "[$(basename "$f")]"; cat "$f"; done
  echo "--- second sync (idempotent, lease only)"
  sh "$ACL" sync; echo "exit=$?"
  echo "--- verdict and state-match audit of the kernel rules (no ACCEPT, no general ESTABLISHED accept)"
  ALLR=$( { "$REAL4" -w 5 -S; "$REAL6" -w 5 -S; } | grep -- '-A OVPN_ACL')
  echo "    OVPN_ACL rules: $(printf '%s\n' "$ALLR" | wc -l)   with -j ACCEPT: $(printf '%s\n' "$ALLR" | grep -c -- '-j ACCEPT' || true)   with a verdict other than RETURN or DROP: $(printf '%s\n' "$ALLR" | grep -v -E -- '-j (RETURN|DROP)$' | wc -l)"
  echo "    rules that match on connection state: $(printf '%s\n' "$ALLR" | grep -c -- 'ctstate' || true)"
  printf '%s\n' "$ALLR" | grep -- 'ctstate' | sed 's/^/      /'
  [ "$(printf '%s\n' "$ALLR" | grep -c -- '-j ACCEPT' || true)" = 0 ]; verdict "no rule of this feature accepts: the verdicts are RETURN and DROP only" $?
  [ "$(printf '%s\n' "$ALLR" | grep -- 'ctstate ESTABLISHED' | grep -v -- '--sport 53' | wc -l)" = 0 ]; verdict "every ESTABLISHED match is a D2 rule (source port 53); there is no general ESTABLISHED accept" $?
  [ "$(printf '%s\n' "$ALLR" | grep -- 'ctstate' | grep -v -E -- 'ctstate (ESTABLISHED|RELATED)' | wc -l)" = 0 ]; verdict "the only state matches are D2 (ESTABLISHED, sport 53) and D3 (RELATED, icmp)" $?
  echo "--- teardown"
  sh "$ACL" teardown; echo "exit=$?"
  kernel
done
