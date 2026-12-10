#!/usr/bin/env bash
# Helpers of probes/upgrade-sh-root.sh and probes/upgrade-sh-kill.sh (sourced, not run): scripts/upgrade.sh, the owner's command, driven on a
# real v0.5.1 install with the shipped compose file and real images. They reuse the proven helpers of probes/rootca-upgrade-lib.sh (waitlog,
# ipof, treestate, scriptnoise, ovpnwarn) and add:
#   mkproj     a project directory as an owner has it: a git archive of a tree, its docker-compose.yaml changed in four kinds of line only
#              (the two image names, so that the images under test are named; the VPN port published on the network's own gateway address
#              instead of every host address; the panel's published port; the network's subnets), each project on its own subnet.
#   upsh       scripts/upgrade.sh of the project, run as root (as under sudo) in a container of the runner image (docker CLI with the Compose
#              plugin, bash, curl, coreutils, python3 for the address check) on the host's network, with the docker socket and the work directory at their own paths.
#   oclient    the v0.5.1 download olduser.ovpn, unchanged but for its remote line and the file of its password: tunnel up and 3 pings to the
#              server's tunnel address. The remote is the service name "openvpn" on the project's network, port 1194: a name that stays
#              right when the container is recreated, as a published host port does for a real client (on this host a container cannot
#              reach a port published on the bridge gateway).
#   liveclient the same file, connected for a whole run, one ping a second, each answer or loss logged with its time.

: "${RUNNER:=tbe19-runner:2}"
# shellcheck source=probes/rootca-upgrade-lib.sh
. "$HERE/rootca-upgrade-lib.sh"
# asroot with the v0.5.1 openvpn image: the files under easyrsa_master are root's, and this image exists before the script builds the new ones
asroot() { docker run --rm --network none -v "$WORK:$WORK" --entrypoint sh "$IMG051_OVPN" -c "$1"; }

# mkproj DIR REF OVPN_IMG PANEL_IMG K PANELPORT: git archive REF over DIR, then the compose file's four kinds of line (see above). Prints the
# number of lines that differ from the shipped file of REF.
mkproj() {
  local d=$1 ref=$2 o=$3 a=$4 k=$5 port=$6
  mkdir -p "$d"
  git -C "$REPO" archive "$ref" | tar -x -C "$d"
  sed -i -e "s|^    image: openvpn:local\$|    image: $o|" -e "s|^    image: ovpn-admin:local\$|    image: $a|" \
    -e "s|^      - 7777:\${OVPN_SERVER_PORT:-1194} |      - 10.233.$k.1:7777:\${OVPN_SERVER_PORT:-1194} |" \
    -e "s|^      - 127.0.0.1:8080:8080 |      - 127.0.0.1:$port:8080 |" \
    -e "s|172\.20\.0\.0/24|10.233.$k.0/24|g" -e "s|172\.20\.0\.1\b|10.233.$k.1|g" -e "s|fd00:172:20::/64|fd00:233:$k::/64|g" -e "s|fd00:172:20::1\b|fd00:233:$k::1|g" \
    "$d/docker-compose.yaml"
  diff <(git -C "$REPO" show "$ref:docker-compose.yaml") "$d/docker-compose.yaml" | grep -c '^>'
}

# pc PROJECT DIR ARGS...: docker compose of the project with its own (one) compose file, from the host
pc() { local p=$1 d=$2; shift 2; docker compose -p "$p" --project-directory "$d" -f "$d/docker-compose.yaml" "$@"; }

# upsh NAME DIR PROJECT PORT [ENV=VAL...] -- ARGS...: the project's scripts/upgrade.sh as root in the runner container NAME (left for the
# caller to wait for, read and remove), detached. The script's own flags are the owner's; --health-url names the project's panel port.
upsh_start() {
  local n=$1 d=$2 p=$3 port=$4 e=()
  shift 4
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do e+=(-e "$1"); shift; done
  shift
  docker run -d --name "$n" --network host -v /var/run/docker.sock:/var/run/docker.sock -v "$WORK:$WORK" \
    -e BASIC_USERNAME -e BASIC_PASSWORD ${e[@]+"${e[@]}"} -w "$d" "$RUNNER" \
    bash "$d/scripts/upgrade.sh" --project-dir "$d" --project-name "$p" --target-version v0.6.0 --health-url "http://127.0.0.1:$port/ping" "$@" >/dev/null
}
# upsh NAME DIR PROJECT PORT [ENV=VAL...] -- ARGS...: the same, waited for; sets st (the script's exit status) and out (its whole output,
# also kept in $WORK/NAME.out)
# shellcheck disable=SC2034 # st and out are read by the caller
upsh() {
  local n=$1
  upsh_start "$@" || { st=125; out="runner not started"; return; }
  st=$(docker wait "$n")
  docker logs "$n" >"$WORK/$n.out" 2>&1
  out=$(cat "$WORK/$n.out")
  docker rm "$n" >/dev/null
}

# oclient NAME NETWORK CFGDIR HOST PORT: tunnel up and 3 pings, or the reason; prints one line, 0 on 3 of 3
oclient() {
  local n=$1 net=$2 cfg=$3 host=$4 port=$5 out
  sed -e "s/^remote .*/remote $host $port tcp/" -e 's/^auth-user-pass.*/auth-user-pass \/cfg\/up.txt/' "$cfg/olduser.ovpn" >"$cfg/olduser-$n.ovpn"
  printf 'olduser\n%s\n' "$UP_USER_PASS" >"$cfg/up.txt"
  docker run -d --rm --init --name "$n" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun -v "$cfg:/cfg:ro" \
    --entrypoint timeout "$IMG051_OVPN" -s KILL 90 openvpn --config "/cfg/olduser-$n.ovpn" >/dev/null || { echo "client $n: not started"; return 1; }
  if waitlog "$n" 'Initialization Sequence Completed' 45; then
    out=$(docker exec "$n" ping -c 3 -W 2 192.168.100.1 2>&1 | grep 'packets transmitted')
    docker kill "$n" >/dev/null 2>&1
    echo "tunnel up; $out"
    case $out in *"3 packets received"*) return 0 ;; esac
    return 1
  fi
  out=$(docker logs "$n" 2>&1 | grep -E 'VERIFY|AUTH_FAILED|Connection refused|TLS Error|error' | tail -2 | tr '\n' ' ' | cut -c1-220)
  docker kill "$n" >/dev/null 2>&1
  echo "NO tunnel; client: ${out:-no line}"
  return 1
}

# liveclient_start NAME NETWORK CFGDIR HOST PORT SECONDS [USER]: USER's v0.5.1 download (default olduser; a user of its own, so that the
# 3-ping clients of olduser do not take over its session), connected for SECONDS, one ping a second: "<unix time> ok|lost" per line in its
# log; OpenVPN's own log in /tmp/ovpn.log of the container
liveclient_start() {
  local n=$1 net=$2 cfg=$3 host=$4 port=$5 secs=$6 u=${7:-olduser}
  sed -e "s/^remote .*/remote $host $port tcp/" -e "s/^auth-user-pass.*/auth-user-pass \/cfg\/up-$u.txt/" "$cfg/$u.ovpn" >"$cfg/$u-$n.ovpn"
  printf '%s\n%s\n' "$u" "$UP_USER_PASS" >"$cfg/up-$u.txt"
  docker run -d --init --name "$n" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun -v "$cfg:/cfg:ro" \
    --entrypoint timeout "$IMG051_OVPN" -s KILL $((secs + 30)) sh -c "openvpn --config /cfg/$u-$n.ovpn --log /tmp/ovpn.log & i=0
      while [ \$i -lt $secs ]; do if ping -c 1 -W 1 192.168.100.1 >/dev/null 2>&1; then r=ok; else r=lost; fi; echo \"\$(date +%s) \$r\"; i=\$((i + 1)); sleep 1; done" >/dev/null
}
# liveclient_report NAME: what the live client saw, one line; the container is removed
liveclient_report() {
  local n=$1 log ok lost first last gaps conn
  log=$(docker logs "$n" 2>&1)
  ok=$(grep -c ' ok$' <<<"$log")
  lost=$(grep -c ' lost$' <<<"$log")
  first=$(grep -m1 ' ok$' <<<"$log" | cut -d' ' -f1)
  last=$(grep ' ok$' <<<"$log" | tail -1 | cut -d' ' -f1)
  # the losses after the first answer and before the last one: the time the tunnel was down in between
  gaps=$(awk -v f="${first:-0}" -v l="${last:-0}" '$1 > f && $1 < l && $2 == "lost" {n++} END {print n + 0}' <<<"$log")
  conn=$(docker exec "$n" grep -c 'Initialization Sequence Completed' /tmp/ovpn.log 2>/dev/null || docker cp "$n:/tmp/ovpn.log" - 2>/dev/null | grep -ac 'Initialization Sequence Completed')
  echo "pings answered $ok, lost $lost (of which $gaps between the first and the last answer); tunnels made: ${conn:-?}"
  docker rm -f "$n" >/dev/null 2>&1
}
