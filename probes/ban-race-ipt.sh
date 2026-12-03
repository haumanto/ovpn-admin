#!/usr/bin/env bash
# Fault shim for the action-start race probes (ban-race.py). Installed in the probe container as /usr/local/sbin/race-iptables and selected
# for ONE start with OVPN_IPTABLES_BIN=race-iptables; every other start uses the real iptables. All real work is done by the real binary
# (the kernel nft backend of the image); the shim only (a) logs each call, (b) pauses or refuses selected calls. It never fabricates a rule.
# RACE_MODE:
#   pause    : after the first REAL insert of the UDP/1196 jump, wait for /fixture/release (the start is paused there, up to 15 s)
#   refuse   : as pause, and every LATER insert of the UDP/1196 jump is refused (exit 97)
#   deny     : every insert of the UDP/1196 jump is refused (exit 97)
#   vanish-s : just before the first "-S INPUT" of this start (the listing the stale deletion reads), the UDP/1196 jump is removed from the
#              firewall (an outside actor), and from then on every insert of it is refused
#   vanish-c : the same, just before the SECOND "-C" of the UDP/1196 jump (the re-check of jumps_ok), if the start makes one
#   create | insert | scope | partial : the four single-start injections of the review (exit 97), see the cases below
real=/usr/sbin/iptables
F=/fixture
printf '%s\n' "$*" >> $F/fw.calls
want_1196="-w 5 -I INPUT 1 -p udp --dport 1196 -j OVPN_BAN"
case "${RACE_MODE:-}:$*" in
  'create:-w 5 -n -L OVPN_BAN'|'create:-w 5 -N OVPN_BAN'|insert:'-w 5 -I INPUT '*|scope:'-w 5 -I INPUT '*' --dport 1195 -j OVPN_BAN'|partial:'-w 5 -I INPUT 1 -p tcp --dport 1195 -j OVPN_BAN')
    printf 'REFUSED %s\n' "$*" >> $F/fw.calls
    exit 97 ;;
  pause:"$want_1196"|refuse:"$want_1196")
    if [[ ! -e $F/first-insert ]]; then
      "$real" "$@"
      touch $F/first-insert
      for _ in {1..300}; do
        [[ ! -e $F/release ]] || exit 0
        sleep .05
      done
      exit 98
    elif [[ "$RACE_MODE" == refuse ]]; then
      printf 'REFUSED %s\n' "$*" >> $F/fw.calls
      exit 97
    fi ;;
  deny:"$want_1196")
    printf 'REFUSED %s\n' "$*" >> $F/fw.calls
    exit 97 ;;
  vanish-s:"$want_1196"|vanish-c:"$want_1196")
    if [[ -e $F/vanished ]]; then
      printf 'REFUSED %s\n' "$*" >> $F/fw.calls
      exit 97
    fi ;;
  vanish-s:'-w 5 -S INPUT')
    if [[ ! -e $F/vanished ]]; then
      "$real" -w 5 -D INPUT -p udp -m udp --dport 1196 -j OVPN_BAN
      printf 'VANISHED the UDP/1196 jump before this listing\n' >> $F/fw.calls
      touch $F/vanished
    fi ;;
  vanish-c:'-w 5 -C INPUT -p udp --dport 1196 -j OVPN_BAN')
    n=$(cat $F/c-count 2>/dev/null || echo 0)
    echo $((n + 1)) > $F/c-count
    if [[ $n -ge 1 && ! -e $F/vanished ]]; then
      "$real" -w 5 -D INPUT -p udp -m udp --dport 1196 -j OVPN_BAN
      printf 'VANISHED the UDP/1196 jump before this re-check\n' >> $F/fw.calls
      touch $F/vanished
    fi ;;
  pause:'-w 5 -D INPUT -p udp -m udp --dport 1195 -j OVPN_BAN'|refuse:'-w 5 -D INPUT -p udp -m udp --dport 1195 -j OVPN_BAN')
    "$real" "$@"
    "$real" -w 5 -S > $F/race-after-delete.rules
    exit 0 ;;
esac
exec "$real" "$@"
