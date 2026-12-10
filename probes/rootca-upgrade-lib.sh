#!/usr/bin/env bash
# Helpers of probes/rootca-upgrade.sh and probes/rootca-upgrade-kill.sh (sourced, not run). They drive the shipped docker-compose.yaml with
# a small override (the images by variable, no published host port) and run the panel binary, the start script and the clients in the
# images under test. Every helper container is --rm and ends by itself ("timeout -s KILL"); a compose project is ended by "down" in the
# script that made it, and nothing else is stopped or removed.

# the images: v0.5.1 (built from the tag's tree) and this tree (built from HEAD)
: "${IMG051_OVPN:?set IMG051_OVPN (openvpn image built from v0.5.1)}"
: "${IMG051_PANEL:?set IMG051_PANEL (panel image built from v0.5.1)}"
: "${IMG060_OVPN:?set IMG060_OVPN (openvpn image built from this tree)}"
: "${IMG060_PANEL:?set IMG060_PANEL (panel image built from this tree)}"
# throwaway credentials of a throwaway lab stack; not secrets
export BASIC_USERNAME=probe-admin BASIC_PASSWORD=probe-admin-password-not-a-secret
UP_USER_PASS=probe-user-password-1
export DOCKER_CONFIG=${WORK:?}/no-docker-config
mkdir -p "$DOCKER_CONFIG"

up_override() { # the compose override: images by variable, no host port, never pulled or built
  cat >"$WORK/override.yaml" <<'EOF'
services:
  openvpn:
    image: ${UP_OVPN_IMG:?}
    pull_policy: never
    ports: !reset []
  ovpn-admin:
    image: ${UP_PANEL_IMG:?}
    pull_policy: never
networks:
  ovpn:
    ipam:
      config: !override
        - subnet: ${UP_NET4:?}
        - subnet: ${UP_NET6:?}
EOF
}

# NETK=<1..250> dc PROJECT DIR OVPN_IMG PANEL_IMG ARGS...: docker compose with the shipped file of DIR and the override. The shipped network
# 172.20.0.0/24 is replaced by 10.231.NETK.0/24 (and fd00:231:NETK::/64), one per project, so that projects run side by side on one host.
dc() {
  local p=$1 d=$2 o=$3 a=$4 k=${NETK:-1}
  shift 4
  UP_OVPN_IMG=$o UP_PANEL_IMG=$a UP_NET4=10.231.$k.0/24 UP_NET6=fd00:231:$k::/64 \
    docker compose -p "$p" --project-directory "$d" -f "$d/docker-compose.yaml" -f "$WORK/override.yaml" "$@"
}

ipof() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }

# waitlog CONTAINER REGEX SECONDS: 0 when the container's log has a line matching REGEX in time; 1 otherwise (also when it is gone)
waitlog() {
  local i=0
  while [ "$i" -lt "$3" ]; do
    docker logs "$1" 2>&1 | grep -qE "$2" && return 0
    docker inspect "$1" >/dev/null 2>&1 || return 1
    i=$((i + 1))
    sleep 1
  done
  return 1
}

# asroot IMAGE ARGS...: a shell command over WORK as root, no network (the files under easyrsa_master are root's)
asroot() { docker run --rm --network none -v "$WORK:$WORK" --entrypoint sh "$IMG060_OVPN" -c "$1"; }

# treestate DIR: "sha256  path" of every file under DIR, sorted (directories by name with a trailing slash)
treestate() {
  asroot "cd '$1' && find . -type d | sed 's|\$|/|' | sort; find . -type f -print0 | sort -z | xargs -0 sha256sum"
}

# client NAME NETWORK CFGDIR SERVERIP: the v0.5.1 download olduser.ovpn, unchanged but for the remote line (the published port is not used
# here) and the file of its password; tunnel up and 3 pings to the server's tunnel address, or the reason. Prints one line, 0 on 3 of 3.
client() {
  local n=$1 net=$2 cfg=$3 ip=$4 out
  sed -e "s/^remote .*/remote $ip 1194 tcp/" -e 's/^auth-user-pass.*/auth-user-pass \/cfg\/up.txt/' "$cfg/olduser.ovpn" >"$cfg/olduser-$n.ovpn"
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

# "Silent", for a start: the start script prints no ERROR or WARNING line of its own (its lines begin in column 0). OpenVPN's own WARNING
# lines (after a time stamp) are listed apart and compared with the v0.5.1 start's: the management line is in both.
scriptnoise() { docker logs "$1" 2>&1 | grep -E '^(ERROR|WARN)'; }
ovpnwarn() { docker logs "$1" 2>&1 | grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} .*WARNING' | cut -d' ' -f3- | sort -u; }

# panel060 EASYRSADIR ARGS...: the panel binary of this tree, one-shot, the panel stopped, no network (the panel port then answers nothing)
panel060() {
  local d=$1
  shift
  docker run --rm --network none -v "$d:/mnt/easyrsa" --entrypoint /app/ovpn-admin "$IMG060_PANEL" --easyrsa.path=/mnt/easyrsa "$@"
}
