#!/bin/sh
# Runs INSIDE a disposable container (see ban-lifecycle-run.sh): which firewall backends work here, and what the image provides.
echo "--- iptables version / backend"
iptables --version
ip6tables --version
echo "--- iptables -S (default binary)"
iptables -w 5 -S; echo "exit=$?"
echo "--- iptables-legacy -S"
iptables-legacy -S; echo "exit=$?"
echo "--- tools"
for t in bash python3 flock fail2ban-server awk; do printf '%s: ' "$t"; command -v "$t" || echo "MISSING"; done
python3 --version
echo "--- no-new-privileges / caps"
grep -E '^(NoNewPrivs|CapEff|Seccomp)' /proc/self/status
