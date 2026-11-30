#!/bin/sh
# Address plan of the VPN container: the split of the VPN network into an automatic range (handed out by the server)
# and a fixed range (where the panel may reserve an address for one user). Spec: RANGE-SPLIT.md section 2 (v0.2.0),
# decisions D5 (three quarters automatic, one quarter fixed) and D6 (the setting OVPN_POOL_RANGE).
#
#   ovpn-pool.sh plan            key=value lines on stdout, in this order: net4 auto4 auto4_count auto4_nets fixed4 fixed4_count source
#                                auto_capacity and, with IPv6, net6 srv6_local srv6_remote pool6_base auto6 auto6_count auto6_nets
#                                fixed6_room. Exit 0, or 2 with "ovpn-pool: <message>" on stderr and nothing on stdout.
#   ovpn-pool.sh openvpn-args    the pool options that follow "nopool" on the openvpn command line, ONE ARGUMENT PER LINE (no
#                                quoting, no joining: the caller reads the lines into an argument list). Exit 0 or 2.
#   ovpn-pool.sh check [DIR]     scan the ccd directory (default /etc/openvpn/ccd) for fixed addresses inside the automatic range.
#                                Human text on stderr, one line on stdout:
#                                  ovpn-pool-result check users=<n> conflicts=<n> unchecked=<n> inventory=<manifest|directory>
#                                Exit 0: every entry was checked and none conflicts. 1: at least one conflict. 2: no conflict found,
#                                but the directory or at least one entry was NOT checked (never reported as clean).
#
# Input, from the environment (same defaults as configure.sh): OVPN_SERVER_NET (172.16.100.0), OVPN_SERVER_MASK (255.255.255.0),
# OVPN_SERVER_NET6 (empty = no IPv6), OVPN_POOL_RANGE (empty = the default split, else FIRST-LAST).
#
# Nothing here writes a file or opens a socket. The plan is computed and printed, never stored: in particular nothing is written to the
# panel's state directory (RANGE-SPLIT.md Revision 3). The arithmetic is python3 ipaddress, like the ban tool; nothing from a ccd file
# reaches a shell: names and contents are read and judged inside python3 only.
set -eu

PYLIB='
import hashlib
import ipaddress
import os
import stat
import sys

DEFAULT_CCD = "/etc/openvpn/ccd"
MANIFEST = b"+ovpn-acl-manifest"
FRAME = "#" * 80


class Bad(Exception):
    pass


def esc(v):
    # A value or a file name is printed for a human: no control character reaches the terminal.
    if isinstance(v, bytes):
        v = v.decode("utf-8", "backslashreplace")
    out = []
    for c in v:
        if c.isprintable():
            out.append(c)
        elif ord(c) < 256:
            out.append("\\x%02x" % ord(c))
        else:
            out.append("\\u%04x" % ord(c))
    return "".join(out)


def env(name, default=""):
    v = os.environ.get(name)
    return default if v is None or v == "" else v


def rng_first_last(first, last):
    return "%s-%s" % (first, last)


def parse_range(value, n, size, net):
    # RANGE-SPLIT.md 2.2: four checks, in this order, with these messages.
    q = esc(value)
    parts = value.split("-")
    try:
        if len(parts) != 2:
            raise ValueError("shape")
        first = ipaddress.IPv4Address(parts[0])
        last = ipaddress.IPv4Address(parts[1])
    except ValueError:
        raise Bad("OVPN_POOL_RANGE \"%s\" must be FIRST-LAST, two IPv4 addresses, for example 192.168.100.2-192.168.100.191" % q)
    lo = n + 2
    hi = n + size - 2
    for a in (first, last):
        if not lo <= int(a) <= hi:
            raise Bad("OVPN_POOL_RANGE \"%s\": %s is not a client address of %s (usable: %s to %s)"
                      % (q, a, net, ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)))
    if int(first) > int(last):
        raise Bad("OVPN_POOL_RANGE \"%s\": the first address is above the last" % q)
    count = int(last) - int(first) + 1
    if count < 2 or count > 65536:
        raise Bad("OVPN_POOL_RANGE \"%s\" holds %d address(es); the automatic range needs at least 2 and at most 65536" % (q, count))
    return int(first), int(last)


def nets(first, last):
    return " ".join(str(x) for x in ipaddress.summarize_address_range(first, last))


def make_plan():
    net_s = env("OVPN_SERVER_NET", "172.16.100.0")
    mask_s = env("OVPN_SERVER_MASK", "255.255.255.0")
    net6_s = env("OVPN_SERVER_NET6")
    range_s = os.environ.get("OVPN_POOL_RANGE", "")
    shape4 = ("OVPN_SERVER_NET \"%s\" and OVPN_SERVER_MASK \"%s\" must be an IPv4 network address and its netmask, for example 192.168.100.0 255.255.255.0"
              % (esc(net_s), esc(mask_s)))
    try:
        base = ipaddress.IPv4Address(net_s)
        mask = ipaddress.IPv4Address(mask_s)
    except ValueError:
        raise Bad(shape4)
    inv = ~int(mask) & 0xFFFFFFFF
    if inv & (inv + 1):
        raise Bad(shape4)
    n = int(base)
    if n & inv:
        raise Bad("OVPN_SERVER_NET \"%s\" is not the network address of OVPN_SERVER_MASK \"%s\"" % (esc(net_s), esc(mask_s)))
    size = inv + 1
    prefix = 32 - (size.bit_length() - 1)
    if prefix < 16 or prefix > 29:
        raise Bad("OVPN_SERVER_NET \"%s\" OVPN_SERVER_MASK \"%s\" is a /%d: OpenVPN runs a network from /16 to /29" % (esc(net_s), esc(mask_s), prefix))
    net = ipaddress.IPv4Network((n, prefix))
    lo = n + 2
    hi = n + size - 2
    if range_s == "":
        a_first = lo
        a_last = n + 3 * size // 4 - 1
        source = "default"
    else:
        a_first, a_last = parse_range(range_s, n, size, net)
        source = "OVPN_POOL_RANGE"
    count4 = a_last - a_first + 1
    fixed = []
    if a_first > lo:
        fixed.append((lo, a_first - 1))
    if a_last < hi:
        fixed.append((a_last + 1, hi))
    ip4 = ipaddress.IPv4Address
    p = {
        "net4": net, "mask": ip4(int(mask)), "a4": (a_first, a_last), "count4": count4, "fixed4": fixed,
        "source": source, "v6": None,
    }
    lines = [
        "net4=%s" % net,
        "auto4=%s" % rng_first_last(ip4(a_first), ip4(a_last)),
        "auto4_count=%d" % count4,
        "auto4_nets=%s" % nets(ip4(a_first), ip4(a_last)),
        "fixed4=%s" % " ".join(rng_first_last(ip4(f), ip4(l)) for f, l in fixed),
        "fixed4_count=%d" % sum(l - f + 1 for f, l in fixed),
        "source=%s" % source,
    ]
    capacity = count4
    v6lines = []
    if net6_s != "":
        shape6 = "OVPN_SERVER_NET6 \"%s\" must be an IPv6 network in CIDR form, for example fd00:192:168:100::/64" % esc(net6_s)
        if "/" not in net6_s:
            raise Bad(shape6)
        try:
            n6 = ipaddress.IPv6Network(net6_s, strict=True)
        except ValueError:
            raise Bad(shape6)
        pl = n6.prefixlen
        if pl < 64 or pl > 124:
            raise Bad("OVPN_SERVER_NET6 \"%s\" is a /%d: OpenVPN runs an IPv6 network from /64 to /124" % (esc(net6_s), pl))
        b6 = int(n6.network_address)
        ip6 = ipaddress.IPv6Address
        total = 1 << (128 - pl)
        if pl < 112:
            start = b6 + 0x1000
            count6 = count4
        else:
            start = b6 + 2
            count6 = min(count4, total - 2)
        last6 = start + count6 - 1
        capacity = min(count4, count6)
        p["v6"] = {"net": n6, "local": ip6(b6 + 1), "remote": ip6(b6 + 2), "base": ip6(start), "a6": (start, last6), "pl": pl}
        v6lines = [
            "net6=%s" % n6,
            "srv6_local=%s/%d" % (ip6(b6 + 1), pl),
            "srv6_remote=%s" % ip6(b6 + 2),
            "pool6_base=%s/%d" % (ip6(start), pl),
            "auto6=%s" % rng_first_last(ip6(start), ip6(last6)),
            "auto6_count=%d" % count6,
            "auto6_nets=%s" % nets(ip6(start), ip6(last6)),
            "fixed6_room=%s" % ("yes" if total - 2 - count6 > 0 else "no"),
        ]
    lines.append("auto_capacity=%d" % capacity)
    p["lines"] = lines + v6lines
    return p


def cmd_plan(p):
    sys.stdout.write("".join(l + "\n" for l in p["lines"]))


def cmd_args(p):
    ip4 = ipaddress.IPv4Address
    f, l = p["a4"]
    out = ["--ifconfig-pool", str(ip4(f)), str(ip4(l)), str(p["mask"])]
    v6 = p["v6"]
    if v6 is not None:
        out += ["--ifconfig-ipv6", "%s/%d" % (v6["local"], v6["pl"]), str(v6["remote"]),
                "--ifconfig-ipv6-pool", "%s/%d" % (v6["base"], v6["pl"]),
                "--push", "tun-ipv6"]
    sys.stdout.write("".join(a + "\n" for a in out))


# ---- check -------------------------------------------------------------------------------------------------------------------------

def read_regular(path):
    # Returns (bytes, None) or (None, reason). Links, directories and special files are never opened.
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, "missing"
    except OSError as e:
        return None, "unreadable (%s)" % e.strerror
    if stat.S_ISDIR(st.st_mode):
        return None, "is a directory"
    if stat.S_ISLNK(st.st_mode):
        return None, "is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return None, "is not a regular file"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        return None, "unreadable (%s)" % e.strerror
    try:
        st2 = os.fstat(fd)
        if not stat.S_ISREG(st2.st_mode) or (st2.st_ino, st2.st_dev) != (st.st_ino, st.st_dev):
            return None, "changed while it was being read"
        chunks = []
        while True:
            c = os.read(fd, 65536)
            if not c:
                break
            chunks.append(c)
        return b"".join(chunks), None
    except OSError as e:
        return None, "unreadable (%s)" % e.strerror
    finally:
        os.close(fd)


def manifest_files(path):
    # SPEC.md section 1: a manifest is valid with the right first line and a correct end line (count of entry lines, SHA-256 of every
    # byte before it), and every entry has a file line. Returns (names, None) or (None, why it is not valid).
    data, why = read_regular(path)
    if data is None:
        return None, why
    body = data[:-1] if data.endswith(b"\n") else data
    cut = body.rfind(b"\n") + 1
    last = body[cut:].split()
    lines = body.split(b"\n")
    if lines[0] != b"ovpn-acl-manifest 1":
        return None, "the first line is not \"ovpn-acl-manifest 1\""
    if len(last) != 3 or last[0] != b"end":
        return None, "there is no end line"
    entries = [l.split(b" ", 2)[1] for l in lines if l.startswith(b"entry ") and len(l.split(b" ")) >= 3]
    files = [l[5:] for l in lines if l.startswith(b"file ")]
    if last[1] != str(len([l for l in lines if l.startswith(b"entry ")])).encode() or last[2] != hashlib.sha256(data[:cut]).hexdigest().encode():
        return None, "the end line does not match the content"
    if any(e not in files for e in entries):
        return None, "an entry has no file line"
    return files, None


def judge(data, p):
    # Per family the address is the LAST matching directive; more than one directive of a family is ambiguous (which line OpenVPN honours
    # was not tested), so that family is not decided. Returns (conflicts [(family, address, range)], reasons [text]).
    d4 = []
    d6 = []
    for line in data.split(b"\n"):
        f = line.split()
        if not f:
            continue
        if f[0] == b"ifconfig-push":
            d4.append(f[1] if len(f) > 1 else None)
        elif f[0] == b"ifconfig-ipv6-push":
            d6.append(f[1].split(b"/")[0] if len(f) > 1 else None)
    conflicts = []
    reasons = []
    fams = [("ipv4", d4, "ifconfig-push", ipaddress.IPv4Address, p["a4"], ipaddress.IPv4Address)]
    if p["v6"] is not None:
        fams.append(("ipv6", d6, "ifconfig-ipv6-push", ipaddress.IPv6Address, p["v6"]["a6"], ipaddress.IPv6Address))
    for fam, found, word, parse, (lo, hi), mk in fams:
        if len(found) > 1:
            reasons.append("more than one %s line" % word)
        elif len(found) == 1:
            try:
                if found[0] is None:
                    raise ValueError("no address")
                a = parse(found[0].decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                reasons.append("address does not parse")
                continue
            if lo <= int(a) <= hi:
                conflicts.append((fam, str(a), "%s to %s" % (mk(lo), mk(hi))))
    return conflicts, reasons


def cmd_check(p, argv):
    dirarg = argv[0] if argv else DEFAULT_CCD
    d = os.fsencode(dirarg)
    err = []
    try:
        entries = sorted(os.listdir(d))
    except OSError:
        sys.stderr.buffer.write(("ERROR: cannot read %s: fixed addresses were NOT checked against the automatic range\n" % esc(dirarg)).encode("utf-8"))
        sys.stdout.write("ovpn-pool-result check users=0 conflicts=0 unchecked=1 inventory=directory\n")
        return 2
    present = [e for e in entries if not e.startswith(b"+")]
    inventory = "directory"
    names = present
    listed = None
    if MANIFEST in entries:
        files, why = manifest_files(os.path.join(d, MANIFEST))
        if files is None:
            err.append("ovpn-pool: the manifest is not valid (%s); the names come from the directory listing" % why)
        else:
            inventory = "manifest"
            listed = files
            names = sorted(set(files) | set(present))
    users = 0
    conflicts = []
    unchecked = []
    for name in names:
        if name in (b"", b".", b"..") or b"/" in name or b"\0" in name or name.startswith(b"+"):
            unchecked.append((name, "is not a valid file name"))
            continue
        path = os.path.join(d, name)
        data, why = read_regular(path)
        if why == "missing":
            unchecked.append((name, "listed in the manifest but missing" if listed is not None and name in listed else "unreadable (it vanished)"))
            continue
        if why is not None:
            if not why.startswith(("is a ", "is not a ")):
                users += 1
            unchecked.append((name, why))
            continue
        users += 1
        if listed is not None and name not in listed:
            unchecked.append((name, "present in the directory but not listed in the manifest"))
            continue
        c, r = judge(data, p)
        for fam, addr, span in c:
            conflicts.append((name, fam, addr, span))
        if r:
            unchecked.append((name, "; ".join(r)))
    rows = [(esc(n), a, "automatic range: " + s) for n, f, a, s in conflicts]
    out = []
    if conflicts:
        who = len(set(n for n, f, a, s in conflicts))
        fixed = " and ".join("%s to %s" % (ipaddress.IPv4Address(f), ipaddress.IPv4Address(l)) for f, l in p["fixed4"])
        w1 = max(len(r[0]) for r in rows) + 3
        w2 = max(len(r[1]) for r in rows) + 2
        out += [FRAME,
                "WARNING: %d user(s) have a fixed address inside the automatic range. Nothing was changed: each keeps the address." % who,
                "The server can give such an address to another user while its owner is offline. These users cannot get an access list."]
        out += ["  " + r[0].ljust(w1) + r[1].ljust(w2) + r[2] for r in rows]
        out += ["Fix, one of:",
                ("  1. In the panel, give each user an address in the fixed range: %s." % fixed) if fixed
                else "  1. There is no fixed range: the automatic range covers the whole network. Use choice 2.",
                "  2. Set OVPN_POOL_RANGE for both services so that the automatic range does not cover these addresses. See UPGRADING.md.",
                FRAME]
    if unchecked:
        w = max(len(esc(n)) for n, r in unchecked) + 2
        out += [FRAME,
                "NOT CHECKED: %d entry(ies) could not be checked and are NOT known to be clean:" % len(unchecked)]
        out += ["  " + esc(n).ljust(w) + r for n, r in unchecked]
        out += [FRAME]
    text = "".join(l + "\n" for l in err + out)
    if text:
        sys.stderr.buffer.write(text.encode("utf-8"))
    sys.stdout.write("ovpn-pool-result check users=%d conflicts=%d unchecked=%d inventory=%s\n" % (users, len(conflicts), len(unchecked), inventory))
    return 1 if conflicts else (2 if unchecked else 0)


def main(argv):
    cmd = argv[0] if argv else ""
    if not ((cmd in ("plan", "openvpn-args") and len(argv) == 1) or (cmd == "check" and len(argv) <= 2)):
        sys.stderr.write("ovpn-pool: usage: ovpn-pool.sh plan | openvpn-args | check [DIR]\n")
        return 2
    try:
        p = make_plan()
    except Bad as e:
        sys.stderr.write("ovpn-pool: %s\n" % e)
        return 2
    if cmd == "plan":
        cmd_plan(p)
        return 0
    if cmd == "openvpn-args":
        cmd_args(p)
        return 0
    return cmd_check(p, argv[1:])


sys.exit(main(sys.argv[1:]))
'

command -v python3 >/dev/null 2>&1 || {
  echo "ovpn-pool: python3 is required" >&2
  exit 2
}

exec python3 -I -c "$PYLIB" "$@"
