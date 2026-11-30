#!/usr/bin/env python3
"""Fixture builder for the ovpn-acl.sh probes. Written independently of setup/ovpn-acl.sh (its own block and manifest code), so the
probes cross-check the script instead of echoing it.

usage: acl_fixture.py build DIR SCENARIO      builds DIR/ccd, DIR/openvpn.conf, DIR/launch.src, DIR/control
       acl_fixture.py remanifest DIR SERIAL [hold NAME CHANGE ADDR...]...   rewrites DIR/ccd/+ovpn-acl-manifest from the files present
"""
import hashlib
import os
import subprocess
import sys

CONF = """verb 3
topology subnet
script-security 2
client-connect /etc/openvpn/scripts/client-connect.sh
client-disconnect /etc/openvpn/scripts/client-disconnect.sh
disable-dco
push "topology subnet"
push "dhcp-option DNS 1.1.1.1"
#push "dhcp-option DNS 9.9.9.9"
"""
CONF6 = CONF + 'push "dhcp-option DNS6 2606:4700:4700::1111"\n'


def block(text):
    out = []
    for l in text.split("\n"):
        s = l.lstrip(" \t")
        if s == "":
            continue
        if s.startswith('push "route ') or s.startswith('push "route-ipv6 '):
            continue
        if s[:1] in "#;" and "ovpn-admin-acl" not in s:
            continue
        out.append(l)
    return "".join(l + "\n" for l in out)


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def manifest(ccd, serial, holds):
    names = sorted(n for n in os.listdir(ccd) if not n.startswith("+") and os.path.isfile(os.path.join(ccd, n)) and not os.path.islink(os.path.join(ccd, n)))
    entries = []
    for n in names:
        b = block(open(os.path.join(ccd, n), "rb").read().decode("latin-1"))
        if b:
            entries.append((n, sha(b)))
    body = "ovpn-acl-manifest 1\nserial %d\n" % serial
    body += "".join("file %s\n" % n for n in names)
    for h in sorted(holds):
        body += "hold %s\n" % " ".join(h)
    body += "".join("entry %s %s\n" % e for e in entries)
    body += "end %d %s\n" % (len(entries), sha(body))
    tmp = os.path.join(ccd, "+tmp-manifest")
    open(tmp, "w").write(body)
    os.rename(tmp, os.path.join(ccd, "+ovpn-acl-manifest"))


def ccd_text(v4=None, v6=None, nets=(), extra=(), routes=()):
    t = ""
    if v4:
        t += "ifconfig-push %s 255.255.255.0\n" % v4
    if v6:
        t += "ifconfig-ipv6-push %s/64\n" % v6
    for r in routes:
        t += 'push "route %s"\n' % r
    for n in extra:
        t += n + "\n"
    for n in nets:
        t += "# ovpn-admin-acl allow %s\n" % n
    return t


def build(d, scenario):
    ccd = os.path.join(d, "ccd")
    os.makedirs(ccd, exist_ok=True)
    os.makedirs(os.path.join(d, "control"), exist_ok=True)
    v6 = scenario.endswith("6")
    open(os.path.join(d, "openvpn.conf"), "w").write(CONF6 if v6 else CONF)
    env = dict(os.environ, OVPN_SERVER_NET="172.16.100.0", OVPN_SERVER_MASK="255.255.255.0", OVPN_SERVER_NET6="fd00:16:100::/64" if v6 else "")
    args = subprocess.run(["sh", "/opt/setup/ovpn-pool.sh", "openvpn-args"], env=env, capture_output=True, text=True, check=True).stdout
    launch = "--config\n/etc/openvpn/openvpn.conf\n--client-config-dir\n%s\n--dev\ntun0\n--server\n172.16.100.0\n255.255.255.0\nnopool\n" % ccd
    open(os.path.join(d, "launch.src"), "w").write(launch + args)
    files = {}
    holds = []
    if scenario in ("rules6", "rules4"):
        # alice: restricted, one IPv4 network (with an IPv6 pool she also needs her IPv6 address, which then lists no network)
        files["alice"] = ccd_text("172.16.100.200", "fd00:16:100::200" if v6 else None, nets=["10.0.5.0/24"], routes=["10.0.5.0 255.255.255.0"])
        # carol: unrestricted, fixed address outside the automatic range
        files["carol"] = ccd_text("172.16.100.210", "fd00:16:100::210" if v6 else None)
        # dave: broken (host bits set in a list line), claims .202
        files["dave"] = ccd_text("172.16.100.202", "fd00:16:100::202" if v6 else None, nets=["10.0.7.5/24"])
        # erin: unrestricted, held: the hold line is in the manifest, addresses .203
        files["erin"] = ccd_text("172.16.100.203", "fd00:16:100::203" if v6 else None)
        # frank: unrestricted, routes only (no policy block)
        files["frank"] = ccd_text(routes=["10.9.9.0 255.255.255.0"])
        if v6:
            # bob: restricted with IPv4 and IPv6 networks
            files["bob"] = ccd_text("172.16.100.201", "fd00:16:100::201", nets=["10.0.6.0/24", "fd00:5::/64"])
            holds.append(("hold", "erin", "c1", "172.16.100.203", "fd00:16:100::203"))
        else:
            holds.append(("hold", "erin", "c1", "172.16.100.203"))
    elif scenario == "clean":
        files["frank"] = ccd_text(routes=["10.9.9.0 255.255.255.0"])
        files["carol"] = ccd_text("172.16.100.210")
    else:
        raise SystemExit("unknown scenario " + scenario)
    for n, t in files.items():
        open(os.path.join(ccd, n), "w").write(t)
    manifest(ccd, 1, [tuple(h[1:]) for h in holds])


def main(argv):
    if argv[0] == "build":
        build(argv[1], argv[2])
    elif argv[0] == "manyusers":
        ccd = os.path.join(argv[1], "ccd")
        for i in range(int(argv[2])):
            open(os.path.join(ccd, "u%04d" % i), "w").write("ifconfig-push 172.16.%d.%d 255.255.0.0\n" % (101 + i // 250, 1 + i % 250))
    elif argv[0] == "remanifest":
        d = argv[1]
        holds = []
        rest = argv[3:]
        while rest:
            assert rest[0] == "hold"
            # hold NAME CHANGE ADDR... up to the next "hold" word
            j = 1
            while j < len(rest) and rest[j] != "hold":
                j += 1
            holds.append(tuple(rest[1:j]))
            rest = rest[j:]
        manifest(os.path.join(d, "ccd"), int(argv[2]), holds)
    else:
        raise SystemExit("usage")


main(sys.argv[1:])
