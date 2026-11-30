#!/bin/sh
# Access list rules of the VPN container: the owner of every OVPN_ACL_* rule. Spec: SPEC.md section 3 (v0.2.0), rule sets S, A and F:
# RANGE-SPLIT.md 4.4. POSIX sh for the Alpine image (busybox ash), like the other setup scripts; the validation and the rule text are one
# python3 program (python3 ipaddress, as ovpn-ban.sh and ovpn-pool.sh do). Nothing from a ccd file reaches a shell: names and contents are
# read and judged inside python3 only, and reach the firewall only as text on the stdin of <binary>-restore.
#
#   ovpn-acl.sh sync                 build the generation from the manifest and the ccd directory, change the kernel when it differs, read the
#                                    rules back, publish. Idempotent: with nothing changed it only renews the lease (the mtime of "ready").
#   ovpn-acl.sh sync --user NAME     the same; the exit status is about NAME (0 = rules ok and NAME is not broken)
#   ovpn-acl.sh sync --boot          first remove "ready", "gen/" and "hold/" and write a new boot id, then the same. Once, at container start,
#                                    before OpenVPN. Exit 4 when the old state cannot be removed (the entrypoint must stop the container).
#   ovpn-acl.sh hold NAME CHANGE [ADDR ...]   write the hold file of NAME (the hook refuses NAME, every ADDR is quarantined), then sync
#   ovpn-acl.sh release NAME CHANGE  remove the hold file when it carries CHANGE and the manifest no longer lists the hold, then sync
#   ovpn-acl.sh status               print the published generation, restricted and broken users, holds, chains and jumps. Changes nothing.
#   ovpn-acl.sh teardown             remove the jumps, the chains and all state. By hand only: nothing calls it.
#
# Exit status of sync (hold, release): 0 rules ok, nobody broken. 1 rules ok, at least one broken user. 2 the classification is published and
# the rules are not ok (users without a list connect, restricted users do not); 3 policy unknown (no valid manifest, unreadable ccd directory)
# or the classification could not be written: nobody connects. 4 the run did not start (the lock was not free in time, or --boot could not
# clear the old state): nothing changed. 64 usage error. With --user NAME the status is about that user (see SPEC.md 3.5).
# stdout, one line: ovpn-acl-result sync serial=<n> gen=<id> boot=<id> rules=<ok|failed> users=<n> broken=<n> holds=<n> user=<class or -> [held=<yes|no>]
#   users = restricted users (class r), broken = class x, holds = hold files in force.
#
# State, all under OVPN_ACL_DIR (default /run/ovpn-acl, root, 0755, files 0644): lock, ready, boot, gen/<id>/index, gen/<id>/id/<name>,
# hold/<name>, launch (written by the entrypoint: the arguments openvpn is started with, one argument per line). Every write is a temporary
# file and a rename.
#
# Environment (all optional):
#   OVPN_ACL_DIR            state directory (default /run/ovpn-acl)
#   OVPN_ACL_CCD            ccd directory (default /etc/openvpn/ccd)
#   OVPN_ACL_CONF           server configuration (default /etc/openvpn/openvpn.conf): read for the configuration check and the pushed resolvers
#   OVPN_ACL_DNS            more resolver addresses, space separated, for a resolver that is not pushed from that file
#   OVPN_ACL_QUEUE_DIR      queue directory that receives acl-capability and address-plan (default ${OVPN_STATE_DIR:-/var/lib/ovpn-admin}/control)
#   OVPN_IPTABLES_BIN, OVPN_IP6TABLES_BIN   firewall binaries (default iptables, ip6tables); the restore tool is <binary>-restore
#   OVPN_POOL_TOOL          the address plan helper (default ovpn-pool.sh next to this script)
#   OVPN_ACL_LOCK_WAIT      seconds to wait for the lock (default 30)
#   OVPN_ACL_HOOK           when set, the exact path the client-connect line must name (default: any path ending in /client-connect.sh)
#   OVPN_ACL_TEST_POINT, OVPN_ACL_TEST_DIR   tests only, see test_point. Without both, nothing in this script reacts to them.
#
# This script never takes the ban lock and never touches the OVPN_BAN chains.
set -eu
umask 022

ACL="${OVPN_ACL_DIR:-/run/ovpn-acl}"
CCD="${OVPN_ACL_CCD:-/etc/openvpn/ccd}"
CONF="${OVPN_ACL_CONF:-/etc/openvpn/openvpn.conf}"
QUEUE="${OVPN_ACL_QUEUE_DIR:-${OVPN_STATE_DIR:-/var/lib/ovpn-admin}/control}"
IPT4="${OVPN_IPTABLES_BIN:-iptables}"
IPT6="${OVPN_IP6TABLES_BIN:-ip6tables}"
POOL="${OVPN_POOL_TOOL:-$(dirname "$0")/ovpn-pool.sh}"
LOCK="$ACL/lock"
LOCK_WAIT="${OVPN_ACL_LOCK_WAIT:-30}"

PYLIB='
import hashlib
import ipaddress
import os
import re
import stat
import sys

CH = {4: ("OVPN_ACL_OUT", "OVPN_ACL_IN"), 6: ("OVPN_ACL_OUT6", "OVPN_ACL_IN6")}
MANIFEST = b"+ovpn-acl-manifest"
NAME_RE = re.compile(rb"[a-zA-Z0-9_.@-]+")
CHANGE_RE = re.compile(rb"[A-Za-z0-9_-]{1,64}")
LIST_RE = re.compile(rb"# ovpn-admin-acl allow (\S+)( # .*)?")
HEX64 = re.compile(rb"[0-9a-f]{64}")
DEFAULT_WORDS = (b"ifconfig-push", b"ifconfig-ipv6-push", b"iroute", b"iroute-ipv6")


class Unknown(Exception):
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


def say(msg):
    sys.stderr.write("ovpn-acl: %s\n" % msg)


def env(name, default=""):
    v = os.environ.get(name)
    return default if v is None else v


def sha(b):
    return hashlib.sha256(b).hexdigest()


def name_ok(n):
    # SPEC.md 3.5 step 5: the current or the legacy name rule, and path safe. The current rule (letters, digits, dot, underscore, hyphen,
    # first character alphanumeric, 1 to 64 bytes) is a subset of the legacy one (letters, digits, underscore, dot, hyphen, at sign), so the
    # legacy expression decides; only the path safety (not "." or "..") is added.
    return NAME_RE.fullmatch(n) is not None and n not in (b".", b"..") and len(n) <= 255


def read_regular(path):
    # Returns (bytes, None) or (None, reason). Links, directories and special files are never opened.
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, "is missing"
    except OSError as e:
        return None, "is unreadable (%s)" % e.strerror
    if stat.S_ISDIR(st.st_mode):
        return None, "is a directory"
    if stat.S_ISLNK(st.st_mode):
        return None, "is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return None, "is not a regular file"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        return None, "is unreadable (%s)" % e.strerror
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
        return None, "is unreadable (%s)" % e.strerror
    finally:
        os.close(fd)


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


# ---- manifest (SPEC.md section 1) --------------------------------------------------------------------------------------------------

def parse_manifest(data):
    if not data.endswith(b"\n"):
        raise Unknown("the manifest has no end line")
    lines = data[:-1].split(b"\n")
    if lines[0] != b"ovpn-acl-manifest 1":
        raise Unknown("the first line of the manifest is not \"ovpn-acl-manifest 1\"")
    last = lines[-1].split(b" ")
    if len(lines) < 3 or len(last) != 3 or last[0] != b"end":
        raise Unknown("the manifest has no correct end line")
    body = data[: len(data) - len(lines[-1]) - 1]
    entries = {}
    files = []
    holds = {}
    serial = None
    for l in lines[1:-1]:
        f = l.split(b" ")
        k = f[0]
        if k == b"serial" and len(f) == 2 and serial is None and re.fullmatch(rb"[0-9]{1,18}", f[1]):
            serial = int(f[1])
        elif k == b"file" and len(f) == 2 and name_ok(f[1]) and f[1] not in files:
            files.append(f[1])
        elif k == b"entry" and len(f) == 3 and name_ok(f[1]) and HEX64.fullmatch(f[2]) and f[1] not in entries:
            entries[f[1]] = f[2].decode()
        elif k == b"hold" and len(f) >= 3 and name_ok(f[1]) and CHANGE_RE.fullmatch(f[2]) and f[1] not in holds:
            addrs = []
            for a in f[3:]:
                try:
                    v = str(ipaddress.ip_address(a.decode("ascii")))
                except (ValueError, UnicodeDecodeError):
                    raise Unknown("a hold line of the manifest has an address that does not parse")
                if v not in addrs:
                    addrs.append(v)
            holds[f[1]] = (f[2].decode(), addrs)
        else:
            raise Unknown("the manifest has a line that is not part of version 1: \"%s\"" % esc(l[:60]))
    if serial is None:
        raise Unknown("the manifest has no serial line")
    if last[1] != str(len(entries)).encode() or last[2] != sha(body).encode():
        raise Unknown("the end line of the manifest does not match its content")
    for e in entries:
        if e not in files:
            raise Unknown("the manifest has an entry without a file line")
    return {"serial": serial, "entries": entries, "files": files, "holds": holds}


# ---- policy block (SPEC.md section 1) ----------------------------------------------------------------------------------------------

def policy_block(data):
    out = []
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    for l in lines:
        s = l.lstrip(b" \t")
        if s == b"":
            continue
        if s.startswith(b"push \"route ") or s.startswith(b"push \"route-ipv6 "):
            continue
        if s[:1] in (b"#", b";") and b"ovpn-admin-acl" not in s:
            continue
        out.append(l)
    return out


def block_bytes(block):
    return b"".join(l + b"\n" for l in block)


def claims_of(block):
    s = set()
    for l in block:
        t = l.split()
        if len(t) >= 2 and t[0] == b"ifconfig-push":
            try:
                s.add(ipaddress.IPv4Address(t[1].decode("ascii")))
            except (ValueError, UnicodeDecodeError):
                pass
        elif len(t) >= 2 and t[0] == b"ifconfig-ipv6-push":
            try:
                s.add(ipaddress.IPv6Address(t[1].split(b"/")[0].decode("ascii")))
            except (ValueError, UnicodeDecodeError):
                pass
    return s


# ---- the address plan (ovpn-pool.sh plan) ------------------------------------------------------------------------------------------

def read_plan(path):
    try:
        data = open(path, "rb").read().decode("ascii")
    except (OSError, UnicodeDecodeError):
        return None
    kv = {}
    for line in data.split("\n"):
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v
    try:
        p = {"kv": kv, "net4": ipaddress.IPv4Network(kv["net4"]), "v6": None}
        f, l = kv["auto4"].split("-")
        p["a4"] = (int(ipaddress.IPv4Address(f)), int(ipaddress.IPv4Address(l)))
        p["auto4_nets"] = [ipaddress.IPv4Network(x) for x in kv["auto4_nets"].split()]
        p["fixed4"] = []
        for r in kv["fixed4"].split():
            f, l = r.split("-")
            p["fixed4"].append((int(ipaddress.IPv4Address(f)), int(ipaddress.IPv4Address(l))))
        if "net6" in kv:
            n6 = ipaddress.IPv6Network(kv["net6"])
            f, l = kv["auto6"].split("-")
            p["v6"] = {
                "net": n6,
                "a6": (int(ipaddress.IPv6Address(f)), int(ipaddress.IPv6Address(l))),
                "auto6_nets": [ipaddress.IPv6Network(x) for x in kv["auto6_nets"].split()],
                "local": ipaddress.IPv6Interface(kv["srv6_local"]).ip,
                "base": kv["pool6_base"],
                "room": kv["fixed6_room"] == "yes",
            }
        return p
    except (KeyError, ValueError):
        return None


def in_auto(plan, a):
    if a.version == 4:
        return plan["a4"][0] <= int(a) <= plan["a4"][1]
    v6 = plan["v6"]
    return v6 is not None and v6["a6"][0] <= int(a) <= v6["a6"][1]


def usable_fixed(plan, a):
    # RANGE-SPLIT.md 4.1: the usable fixed set. IPv4: the addresses of fixed4. IPv6: the network minus the automatic range, minus the
    # network address, minus the server address, and empty when there is no room.
    if a.version == 4:
        return any(lo <= int(a) <= hi for lo, hi in plan["fixed4"])
    v6 = plan["v6"]
    return (v6 is not None and v6["room"] and a in v6["net"] and not in_auto(plan, a)
            and a != v6["net"].network_address and a != v6["local"])


# ---- step 2: the server configuration ----------------------------------------------------------------------------------------------

def load_options(conf, launch):
    opts = []
    problems = []
    data, why = read_regular(os.fsencode(conf))
    conf_text = ""
    if data is None:
        problems.append("the server configuration %s cannot be read (%s)" % (esc(conf), why))
    else:
        conf_text = data.decode("utf-8", "replace")
        for line in conf_text.splitlines():
            s = line.strip()
            if not s or s[0] in "#;":
                continue
            t = s.split()
            opts.append((t[0], t[1:], "conf"))
    ldata, lwhy = read_regular(os.fsencode(launch))
    if ldata is None:
        problems.append("the launch file %s cannot be read (%s)" % (esc(launch), lwhy))
    else:
        cur = None
        for line in ldata.decode("utf-8", "replace").split("\n"):
            if line == "":
                continue
            if line.startswith("--"):
                t = line[2:].split()
                if not t:
                    continue
                cur = [t[0], t[1:], "launch"]
                opts.append(cur)
            elif cur is not None:
                cur[1].append(line)
        opts = [(o[0], o[1], o[2]) for o in opts]
    return opts, problems, conf_text, ldata is not None


def last(opts, name):
    r = None
    for n, p, s in opts:
        if n == name:
            r = p
    return r


def check_server(opts, problems, plan, plan_err, ccd, launch_ok, have_conf):
    reasons = list(problems)
    if plan is None:
        reasons.append("address plan: %s" % (plan_err or "ovpn-pool.sh plan gave no usable answer"))
    dev = last(opts, "dev")
    devtype = last(opts, "dev-type")
    dname = dev[0] if dev else ""
    kind = devtype[0] if devtype else ("tun" if dname.startswith("tun") else ("tap" if dname.startswith("tap") else dname))
    if not dname:
        reasons.append("the configuration has no dev option")
    elif kind != "tun":
        reasons.append("the device is %s, not tun" % esc(kind or dname))
    topo = last(opts, "topology")
    if not topo or topo[:1] != ["subnet"]:
        reasons.append("topology subnet is not set")
    if any(n == "client-to-client" for n, p, s in opts):
        reasons.append("client-to-client is set")
    ss = last(opts, "script-security")
    try:
        ss_ok = ss is not None and int(ss[0]) >= 2
    except (ValueError, IndexError):
        ss_ok = False
    if not ss_ok:
        reasons.append("script-security is not 2 or higher")
    cc = last(opts, "client-connect")
    want = env("OVPN_ACL_HOOK")
    if cc is None or not cc:
        reasons.append("no client-connect line names the connect hook")
    elif (want and cc[0] != want) or (not want and os.path.basename(cc[0]) != "client-connect.sh"):
        reasons.append("client-connect names %s, not the hook of this image" % esc(cc[0]))
    ccdopt = last(opts, "client-config-dir")
    if not ccdopt or os.path.normpath(ccdopt[0]) != os.path.normpath(ccd):
        reasons.append("client-config-dir is not the directory this script reads (%s)" % esc(ccd))
    if not any(n == "disable-dco" for n, p, s in opts):
        # SB8 proved no kernel path, so DCO must be off: the option, or a tunnel device that is a plain tun device (it has tun_flags).
        if not (dname and "/" not in dname and os.path.exists("/sys/class/net/%s/tun_flags" % dname)):
            reasons.append("the data path is not shown to be user space: set disable-dco")
    agree = pool_agrees(opts, plan, launch_ok)
    if plan is not None and not agree[0]:
        reasons.append("the automatic pool differs from the address plan (%s)" % agree[1])
    return reasons, (plan is not None and agree[0])


def pool_agrees(opts, plan, launch_ok):
    if plan is None:
        return False, "no plan"
    if not launch_ok:
        return False, "no launch file"
    srv = [p for n, p, s in opts if n == "server"]
    if not any(len(p) >= 3 and p[2] == "nopool" for p in srv):
        return False, "no server line with nopool"
    try:
        net = ipaddress.IPv4Network("%s/%s" % (srv[-1][0], srv[-1][1]))
    except (ValueError, IndexError):
        return False, "the server line does not parse"
    if net != plan["net4"]:
        return False, "server network %s, plan %s" % (net, plan["net4"])
    for n, p, s in opts:
        if s == "conf" and n in ("server-ipv6", "ifconfig-pool", "ifconfig-ipv6-pool"):
            return False, "the configuration file has its own %s" % n
    pools = [p for n, p, s in opts if n == "ifconfig-pool" and s == "launch"]
    if len(pools) != 1 or len(pools[0]) < 2:
        return False, "not exactly one --ifconfig-pool"
    try:
        f = int(ipaddress.IPv4Address(pools[0][0]))
        l = int(ipaddress.IPv4Address(pools[0][1]))
    except ValueError:
        return False, "--ifconfig-pool does not parse"
    if (f, l) != plan["a4"]:
        return False, "--ifconfig-pool differs from auto4"
    pools6 = [p for n, p, s in opts if n == "ifconfig-ipv6-pool" and s == "launch"]
    if plan["v6"] is None:
        if pools6:
            return False, "--ifconfig-ipv6-pool without an IPv6 plan"
    else:
        if len(pools6) != 1 or len(pools6[0]) < 1:
            return False, "not exactly one --ifconfig-ipv6-pool"
        try:
            b = ipaddress.IPv6Interface(pools6[0][0])
            e = ipaddress.IPv6Interface(plan["v6"]["base"])
        except ValueError:
            return False, "--ifconfig-ipv6-pool does not parse"
        if b != e:
            return False, "--ifconfig-ipv6-pool differs from pool6_base"
    return True, ""


def resolvers(conf_text):
    out = []
    for line in conf_text.splitlines():
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        m = re.fullmatch(r"push\s+\"dhcp-option\s+DNS6?\s+([^\"\s]+)\"", s)
        if m:
            out.append(m.group(1))
    out += env("OVPN_ACL_DNS").split()
    res = []
    for tok in out:
        try:
            a = ipaddress.ip_address(tok)
        except ValueError:
            say("resolver %s is not an address, ignored" % esc(tok))
            continue
        if "%" in tok:
            say("resolver %s has a zone, ignored" % esc(tok))
            continue
        if a not in res:
            res.append(a)
    return res


# ---- classification (SPEC.md 3.5 steps 4 to 6) -------------------------------------------------------------------------------------

def analyse(name, block, plan, pool6):
    # Returns (class, reason, record dict). The record holds what the rules need for a restricted user.
    rec = {"nets": [], "v4": None, "v6": None}
    mention = [l for l in block if b"ovpn-admin-acl" in l]
    if name == b"DEFAULT":
        for l in block:
            t = l.split()
            if b"ovpn-admin-acl" in l or (t and t[0] in DEFAULT_WORDS):
                return "x", "the DEFAULT file holds an address, an iroute or an access list: every user without a file of their own is refused", rec
        return "u", "", rec
    if not mention:
        return "u", "", rec
    nets = []
    for l in mention:
        m = LIST_RE.fullmatch(l)
        if m is None:
            return "x", "a line that mentions ovpn-admin-acl is not a valid list line", rec
        tok = m.group(1).decode("ascii", "replace")
        try:
            if "%" in tok or "/" not in tok:
                raise ValueError("form")
            n = ipaddress.ip_network(tok, strict=True)
            if n.version == 6 and n.network_address.ipv4_mapped is not None:
                raise ValueError("mapped")
        except ValueError:
            return "x", "access list network \"%s\" is not a strict IPv4 or IPv6 network in CIDR form" % esc(tok), rec
        if str(n) != tok:
            return "x", "access list network \"%s\" is not in canonical form (%s)" % (esc(tok), n), rec
        if n.prefixlen == 0:
            return "x", "access list network \"%s\" would allow everything" % esc(tok), rec
        if n in nets:
            return "x", "access list network \"%s\" is listed twice" % esc(tok), rec
        nets.append(n)
    if len(nets) > 64:
        return "x", "the access list has %d entries, at most 64" % len(nets), rec
    v4 = []
    v6 = []
    for l in block:
        if b"ovpn-admin-acl" in l:
            continue
        t = l.split()
        if t[0] == b"ifconfig-push":
            v4.append(t)
        elif t[0] == b"ifconfig-ipv6-push":
            v6.append(t)
        else:
            return "x", "the directive \"%s\" is not allowed in the file of a restricted user" % esc(t[0]), rec
    if len(v4) != 1:
        return "x", "a restricted user needs exactly one ifconfig-push line", rec
    if pool6 and len(v6) != 1:
        return "x", "a restricted user needs exactly one ifconfig-ipv6-push line on a server with an IPv6 pool", rec
    if not pool6 and v6:
        return "x", "an ifconfig-ipv6-push line on a server without an IPv6 pool", rec
    try:
        a4 = ipaddress.IPv4Address(v4[0][1].decode("ascii"))
        if str(a4) != v4[0][1].decode("ascii"):
            raise ValueError("form")
    except (ValueError, IndexError, UnicodeDecodeError):
        return "x", "the ifconfig-push address is not a valid IPv4 address", rec
    addrs = [a4]
    if v6:
        try:
            txt = v6[0][1].decode("ascii")
            if "%" in txt:
                raise ValueError("zone")
            a6 = ipaddress.IPv6Address(txt.split("/")[0])
        except (ValueError, IndexError, UnicodeDecodeError):
            return "x", "the ifconfig-ipv6-push address is not a valid IPv6 address", rec
        addrs.append(a6)
        rec["v6"] = a6
    if plan is None:
        return "x", "there is no address plan to check the fixed addresses against", rec
    for a in addrs:
        if in_auto(plan, a):
            lo, hi = plan["a4"] if a.version == 4 else plan["v6"]["a6"]
            mk = ipaddress.IPv4Address if a.version == 4 else ipaddress.IPv6Address
            return "x", "fixed address %s is inside the automatic range %s to %s" % (a, mk(lo), mk(hi)), rec
        if not usable_fixed(plan, a):
            return "x", "fixed address %s is not a usable fixed address of the address plan" % a, rec
    rec["nets"] = nets
    rec["v4"] = a4
    return "r", "", rec


def addr_text(a):
    return "%s/%d" % (a, 32 if a.version == 4 else 128)


def hostrule(chain, flag, a):
    return "-A %s %s %s" % (chain, flag, addr_text(a))


def build_family(fam, plan, pool6, users, q_addrs, s_addrs, dns, need):
    # SPEC.md 3.3. The text is the form the kernel prints with -S, so the read-back is a text comparison.
    cout, cin = CH[fam]
    out = []
    inn = []
    if not need:
        return out, inn
    if fam == 6 and not pool6:
        return ["-A %s -j DROP" % cout], ["-A %s -j DROP" % cin]
    icmp = "icmp" if fam == 4 else "ipv6-icmp"
    for a in q_addrs:
        out.append("-A %s -s %s -j DROP" % (cout, addr_text(a)))
        inn.append("-A %s -d %s -j DROP" % (cin, addr_text(a)))
    for name, rec in users:
        a = rec["v4"] if fam == 4 else rec["v6"]
        if a is None:
            continue
        me = addr_text(a)
        for r in dns:
            if r.version != fam:
                continue
            for proto in ("udp", "tcp"):
                out.append("-A %s -s %s -d %s -p %s -m %s --dport 53 -j RETURN" % (cout, me, addr_text(r), proto, proto))
        for n in rec["nets"]:
            if n.version == fam:
                out.append("-A %s -s %s -d %s -j RETURN" % (cout, me, n))
        out.append("-A %s -s %s -j DROP" % (cout, me))
        for r in dns:
            if r.version != fam:
                continue
            for proto in ("udp", "tcp"):
                inn.append("-A %s -s %s -d %s -p %s -m %s --sport 53 -m conntrack --ctstate ESTABLISHED -j RETURN" % (cin, addr_text(r), me, proto, proto))
        inn.append("-A %s -d %s -p %s -m conntrack --ctstate RELATED -j RETURN" % (cin, me, icmp))
        for n in rec["nets"]:
            if n.version == fam:
                inn.append("-A %s -s %s -d %s -j RETURN" % (cin, n, me))
        inn.append("-A %s -d %s -j DROP" % (cin, me))
    if plan is not None:
        for a in s_addrs:
            out.append("-A %s -s %s -j RETURN" % (cout, addr_text(a)))
            inn.append("-A %s -d %s -j RETURN" % (cin, addr_text(a)))
        nets = plan["auto4_nets"] if fam == 4 else plan["v6"]["auto6_nets"]
        whole = plan["net4"] if fam == 4 else plan["v6"]["net"]
        for n in nets:
            out.append("-A %s -s %s -j RETURN" % (cout, n))
            inn.append("-A %s -d %s -j RETURN" % (cin, n))
        out.append("-A %s -s %s -j DROP" % (cout, whole))
        inn.append("-A %s -d %s -j DROP" % (cin, whole))
    return out, inn


def compute():
    acl = env("ACL_DIR")
    w = env("ACL_WORK")
    ccd = env("ACL_CCD")
    prev = env("ACL_PREV_GEN")
    v6off = env("ACL_V6OFF") == "yes"
    boot = env("ACL_BOOT")
    plan = read_plan(os.path.join(w, "plan"))
    plan_err = ""
    try:
        plan_err = open(os.path.join(w, "plan.err")).read().strip().split("\n")[0]
    except (OSError, IndexError):
        pass
    # step 2 comes first (SPEC.md 3.5): the configuration, and the two files for the panel, written whether or not the policy is known
    conf = env("ACL_CONF")
    launch = env("ACL_LAUNCH")
    opts, problems, conf_text, launch_ok = load_options(conf, launch)
    reasons, agree = check_server(opts, problems, plan, plan_err, ccd, launch_ok, True)
    cap = "ok" if not reasons else "unsupported: " + "; ".join(reasons)
    cap = cap.replace("\n", " ")[:400]
    pool6 = plan["v6"] is not None if plan is not None else bool(env("OVPN_SERVER_NET6"))
    launch_state = "agree" if agree else "differ"
    write_file(os.path.join(w, "cap"), (cap + "\n").encode())
    write_file(os.path.join(w, "acl-capability"), (cap + "\nboot=%s\n" % boot).encode())
    if plan is not None:
        write_file(os.path.join(w, "address-plan"), (open(os.path.join(w, "plan")).read() + "boot=%s\nlaunch=%s\n" % (boot, launch_state)).encode())
    # step 3: the manifest. Missing, not a regular file, unreadable, wrong first line, no correct end line: policy unknown.
    ccdb = os.fsencode(ccd)
    try:
        listing = sorted(os.listdir(ccdb))
    except OSError as e:
        raise Unknown("the ccd directory %s cannot be read (%s)" % (esc(ccd), e.strerror))
    mdata, why = read_regular(os.path.join(ccdb, MANIFEST))
    if mdata is None:
        raise Unknown("the manifest %s" % why)
    man = parse_manifest(mdata)
    # the holds: the files that exist, then the hold lines of the manifest (SPEC.md 3.5 step 3, R3-4)
    holds = {}
    hdir = os.path.join(acl, "hold")
    try:
        hnames = sorted(os.listdir(os.fsencode(hdir)))
    except FileNotFoundError:
        hnames = []
    except OSError as e:
        raise Unknown("the hold directory cannot be read (%s)" % e.strerror)
    for hn in hnames:
        if not name_ok(hn):
            continue
        hdata, hwhy = read_regular(os.path.join(os.fsencode(hdir), hn))
        if hdata is None:
            raise Unknown("the hold file of %s %s" % (esc(hn), hwhy))
        change = ""
        addrs = []
        for line in hdata.decode("utf-8", "replace").split("\n"):
            f = line.split(" ")
            if f[0] == "change" and len(f) == 2:
                change = f[1]
            elif f[0] == "addr" and len(f) == 2:
                try:
                    addrs.append(str(ipaddress.ip_address(f[1])))
                except ValueError:
                    say("hold %s: an address line does not parse, ignored" % esc(hn))
        holds[hn] = (change, addrs)
    newholds = {}
    for hn, (change, addrs) in man["holds"].items():
        cur = holds.get(hn)
        if cur is None or cur[0] != change:
            holds[hn] = (change, addrs)
            newholds[hn] = (change, addrs)
    os.makedirs(os.path.join(w, "hold-new"), exist_ok=True)
    for hn, (change, addrs) in newholds.items():
        write_file(os.path.join(w, "hold-new", hn.decode()), hold_text(change, addrs))
    # steps 4 to 6: read every ccd file, classify
    names = set(man["entries"]) | set(n for n in listing if not n.startswith(b"+"))
    info = {}
    bad = []
    for n in sorted(names):
        if n.startswith(b"+") or n in (b"", b".", b".."):
            continue
        entry = man["entries"].get(n)
        data, rwhy = read_regular(os.path.join(ccdb, n))
        block = policy_block(data) if data is not None else []
        if not name_ok(n):
            if block:
                bad.append((n, block))
            continue
        if data is None:
            if entry is not None:
                info[n] = {"cls": "x", "reason": "the file of a listed user %s" % rwhy, "block": block, "entry": entry}
            continue
        if entry is None and not block:
            continue
        if entry is None:
            info[n] = {"cls": "x", "reason": "a file with a policy block and no manifest entry", "block": block, "entry": None}
        elif sha(block_bytes(block)) != entry:
            info[n] = {"cls": "x", "reason": "the block differs from its manifest entry", "block": block, "entry": entry}
        else:
            cls, reason, rec = analyse(n, block, plan, pool6)
            if cls == "r" and cap != "ok":
                cls, reason = "x", "access lists are not enforced on this server (%s)" % cap
            info[n] = {"cls": cls, "reason": reason, "block": block, "entry": entry, "rec": rec}
    # no address is claimed by two files, with or without a list
    owners = {}
    for n, i in info.items():
        for a in claims_of(i["block"]):
            owners.setdefault(a, []).append(n)
    for n, blk in bad:
        for a in claims_of(blk):
            owners.setdefault(a, []).append(n)
    for a, ns in owners.items():
        if len(ns) > 1:
            for n in ns:
                if n in info and info[n]["cls"] != "x":
                    info[n]["cls"] = "x"
                    info[n]["reason"] = "address %s is claimed by %d files" % (a, len(ns))
    # broken users: every address claimed now or in the published generation goes into Q
    q = set()
    pgen = os.path.join(acl, "gen", prev) if prev else ""
    for n, i in info.items():
        if i["cls"] != "x":
            continue
        say("%s: %s" % (esc(n), i["reason"]))
        q |= claims_of(i["block"])
        if pgen:
            pdata, pwhy = read_regular(os.path.join(os.fsencode(pgen), b"id", n))
            if pdata is not None:
                q |= claims_of(pdata.split(b"\n")[1:])
    for n, blk in bad:
        say("%s: the file name is not a valid user name" % esc(n))
        q |= claims_of(blk)
    for hn, (change, addrs) in holds.items():
        for a in addrs:
            q.add(ipaddress.ip_address(a))
    restricted = sorted((n, i["rec"]) for n, i in info.items() if i["cls"] == "r")
    broken = [n for n, i in info.items() if i["cls"] == "x"] + [n for n, blk in bad]
    need = bool(restricted or broken or holds)
    # S: fixed addresses outside the automatic range of users without a list (class u)
    s_addrs = set()
    if plan is not None:
        for n, i in info.items():
            if i["cls"] == "u":
                for a in claims_of(i["block"]):
                    if a.version == 4 and a in plan["net4"] and not in_auto(plan, a):
                        s_addrs.add(a)
                    elif a.version == 6 and plan["v6"] is not None and a in plan["v6"]["net"] and not in_auto(plan, a):
                        s_addrs.add(a)
    dns = resolvers(conf_text)
    bodies = {}
    for fam in (4, 6):
        fq = sorted(a for a in q if a.version == fam)
        fs = sorted(a for a in s_addrs if a.version == fam)
        fneed = need and not (fam == 6 and not pool6 and v6off)
        bodies[fam] = build_family(fam, plan, pool6, restricted, fq, fs, dns, fneed)
    need4 = "yes" if need else "no"
    if fam6_state(need, pool6, v6off) == "skip":
        need6 = "skip"
    else:
        need6 = "yes" if need else "no"
    # records and index
    gdir = os.path.join(w, "g")
    os.makedirs(os.path.join(gdir, "id"), exist_ok=True)
    idx = []
    recs = []
    for n in sorted(info):
        i = info[n]
        rb = b"class " + i["cls"].encode() + b"\n" + block_bytes(i["block"])
        recs.append((n, rb))
        idx.append(b"name " + n + b" " + i["cls"].encode() + b" " + sha(block_bytes(i["block"])).encode() + b"\n")
        write_file(os.path.join(os.fsencode(gdir), b"id", n), rb)
    body = b"".join(idx) + b"serial " + str(man["serial"]).encode() + b"\n"
    index = body + b"end " + str(len(idx)).encode() + b" " + sha(body).encode() + b"\n"
    write_file(os.path.join(gdir, "index"), index)
    # the generation id (SPEC.md step 7): manifest, every record, every hold file, the step 2 answer, the rule text
    h = hashlib.sha256()

    def add(label, data):
        h.update(label + b"\0" + str(len(data)).encode() + b"\0" + data + b"\n")

    add(b"manifest", mdata)
    for n, rb in recs:
        add(b"record " + n, rb)
    for hn in sorted(holds):
        add(b"hold " + hn, hold_text(*holds[hn]))
    add(b"step2", (cap + "\nneed4=%s need6=%s dns=%s" % (need4, need6, " ".join(str(a) for a in dns))).encode())
    for fam in (4, 6):
        add(b"rules%d" % fam, "\n".join(bodies[fam][0] + ["--"] + bodies[fam][1]).encode())
    gen = h.hexdigest()
    for fam in (4, 6):
        write_file(os.path.join(w, "out%d" % fam), "".join(l + "\n" for l in bodies[fam][0]).encode())
        write_file(os.path.join(w, "in%d" % fam), "".join(l + "\n" for l in bodies[fam][1]).encode())
    write_file(os.path.join(w, "gen"), (gen + "\n").encode())
    meta = [
        "gen=%s" % gen, "serial=%d" % man["serial"], "need4=%s" % need4, "need6=%s" % need6,
        "users=%d" % len(restricted), "broken=%d" % len(broken), "holds=%d" % len(holds), "launch=%s" % launch_state,
    ]
    write_file(os.path.join(w, "meta"), "".join(m + "\n" for m in meta).encode())
    # for status: the holds in force
    write_file(os.path.join(w, "holds"), "".join(
        "%s %s %s\n" % (hn.decode(), c, " ".join(a)) for hn, (c, a) in sorted(holds.items())).encode())


def fam6_state(need, pool6, v6off):
    if not pool6 and v6off:
        return "skip"
    return "on"


def hold_text(change, addrs):
    return ("change %s\n" % change + "".join("addr %s\n" % a for a in addrs)).encode()


def cmd_addr(argv):
    out = []
    for a in argv:
        try:
            if "%" in a:
                raise ValueError("zone")
            out.append(str(ipaddress.ip_address(a)))
        except ValueError:
            say("\"%s\" is not an IPv4 or IPv6 address" % esc(a))
            return 64
    sys.stdout.write("".join(a + "\n" for a in out))
    return 0


def main(argv):
    cmd = argv[0] if argv else ""
    if cmd == "addr":
        return cmd_addr(argv[1:])
    if cmd == "compute":
        try:
            compute()
        except Unknown as e:
            say("policy unknown: %s" % e)
            return 3
        return 0
    return 64


sys.exit(main(sys.argv[1:]))
'

command -v python3 >/dev/null 2>&1 || {
  echo "ovpn-acl: python3 is required" >&2
  exit 3
}

pylib() { python3 -I -c "$PYLIB" "$@"; }

usage() {
  echo "usage: ovpn-acl.sh sync [--boot | --user NAME] | hold NAME CHANGE [ADDR ...] | release NAME CHANGE | status | teardown" >&2
  exit 64
}

# ---- small helpers -----------------------------------------------------------------------------------------------------------------

is_hex() { # is_hex LENGTH VALUE
  case "$2" in '' | *[!0-9a-f]*) return 1 ;; esac
  [ "${#2}" -eq "$1" ]
}

# put_file DEST: stdin to DEST through a temporary file in the same directory and a rename, never a truncate in place
put_file() {
  pf_tmp="$1.tmp.$$"
  if cat >"$pf_tmp" && mv -f "$pf_tmp" "$1"; then return 0; fi
  rm -f "$pf_tmp" 2>/dev/null || true
  return 1
}

# test_point NAME: for tests only (S23, S35). Inert unless BOTH OVPN_ACL_TEST_POINT and OVPN_ACL_TEST_DIR are set and the point is the
# named one. OVPN_ACL_TEST_POINT=<name> pauses here (creates $OVPN_ACL_TEST_DIR/<name>.reached, then waits up to 120 s for
# $OVPN_ACL_TEST_DIR/<name>.go); <name>:exit stops the script here with status 97, as a killed run would leave it.
test_point() {
  [ -n "${OVPN_ACL_TEST_POINT:-}" ] && [ -n "${OVPN_ACL_TEST_DIR:-}" ] || return 0
  case "$OVPN_ACL_TEST_POINT" in
    "$1") ;;
    "$1:exit") exit 97 ;;
    *) return 0 ;;
  esac
  : >"$OVPN_ACL_TEST_DIR/$1.reached"
  tp_n=0
  while [ ! -e "$OVPN_ACL_TEST_DIR/$1.go" ] && [ "$tp_n" -lt 600 ]; do
    tp_n=$((tp_n + 1))
    sleep 0.2
  done
  return 0
}

# the lock: the polling flock pattern of ovpn-ban.sh (the BusyBox flock of the Alpine image has no -w). The lock is the own lock of this
# script, /run/ovpn-acl/lock; the ban lock is never taken.
with_lock() {
  mkdir -p "$ACL" 2>/dev/null || { echo "ovpn-acl: cannot create $ACL" >&2; return 3; }
  chmod 0755 "$ACL" 2>/dev/null || true
  if [ -L "$LOCK" ]; then echo "ovpn-acl: the lock $LOCK is a symbolic link: refusing to run" >&2; return 4; fi
  (
    tries=0
    until flock -n -x 9; do
      tries=$((tries + 1))
      if [ "$tries" -gt $((LOCK_WAIT * 5)) ]; then echo "ovpn-acl: cannot take the lock $LOCK" >&2; exit 4; fi
      sleep 0.2
    done
    "$@"
  ) 9>>"$LOCK"
}

fam_set() { # fam_set 4|6: IPT RST COUT CIN
  if [ "$1" = "6" ]; then
    IPT="$IPT6"; COUT="OVPN_ACL_OUT6"; CIN="OVPN_ACL_IN6"
  else
    IPT="$IPT4"; COUT="OVPN_ACL_OUT"; CIN="OVPN_ACL_IN"
  fi
  RST="${IPT}-restore"
}

# snapshot FAM: the whole ruleset as "-S" prints it, into $W/snap.FAM, and its FORWARD rules into $W/fwd.FAM. Fails when the tool fails.
snapshot() {
  fam_set "$1"
  "$IPT" -w 5 -S >"$W/snap.$1" 2>"$W/snap.$1.err" || return 1
  grep '^-A FORWARD ' "$W/snap.$1" >"$W/fwd.$1" || true
}

jumps_found() { # lines of FORWARD that jump to one of the two chains of the family in $COUT $CIN
  grep -E -- " -j ($COUT|$CIN)\$" "$W/fwd.$1" || true
}

jumps_ok() { # rule 1 and rule 2 of FORWARD are the two jumps, each exactly once
  ju_l1=$(sed -n '1p' "$W/fwd.$1")
  ju_l2=$(sed -n '2p' "$W/fwd.$1")
  [ "$ju_l1" = "-A FORWARD -i tun+ -j $COUT" ] || return 1
  [ "$ju_l2" = "-A FORWARD -o tun+ -j $CIN" ] || return 1
  ju_a=$(grep -c -- " -j $COUT\$" "$W/fwd.$1" || true)
  ju_b=$(grep -c -- " -j $CIN\$" "$W/fwd.$1" || true)
  [ "$ju_a" = "1" ] && [ "$ju_b" = "1" ]
}

# verify_family FAM NEED: step 9, on a fresh snapshot. Compares text: rule for rule, in order.
verify_family() {
  snapshot "$1" || return 1
  if [ "$2" = "yes" ]; then
    [ "$(grep -cx -- "-N $COUT" "$W/snap.$1" || true)" = "1" ] || return 1
    [ "$(grep -cx -- "-N $CIN" "$W/snap.$1" || true)" = "1" ] || return 1
    grep -- "^-A $COUT " "$W/snap.$1" >"$W/got-out.$1" || true
    grep -- "^-A $CIN " "$W/snap.$1" >"$W/got-in.$1" || true
    cmp -s "$W/got-out.$1" "$W/out$1" || return 1
    cmp -s "$W/got-in.$1" "$W/in$1" || return 1
    jumps_ok "$1" || return 1
  else
    if grep -qx -- "-N $COUT" "$W/snap.$1" || grep -qx -- "-N $CIN" "$W/snap.$1"; then return 1; fi
    [ -z "$(jumps_found "$1")" ] || return 1
  fi
  return 0
}

# verify_or_skip FAM NEED: verify_family, except that an IPv6 family nobody wants rules in, and whose tool cannot read, counts as verified
verify_or_skip() {
  if verify_family "$1" "$2"; then return 0; fi
  if [ "$1" = "6" ] && [ "$2" = "no" ] && [ ! -s "$W/snap.6" ] && [ -s "$W/snap.6.err" ]; then return 0; fi
  return 1
}

# build_restore FAM NEED: $W/restore.FAM, the one transaction of the family (SPEC.md 3.2, 3.5 step 8). Returns 1 when nothing has to change
# (no rules wanted and no chain or jump present). Needs the snapshot of the family.
build_restore() {
  fam_set "$1"
  br_chain=no
  if grep -qx -- "-N $COUT" "$W/snap.$1" || grep -qx -- "-N $CIN" "$W/snap.$1"; then br_chain=yes; fi
  br_jumps=$(jumps_found "$1")
  if [ "$2" = "yes" ]; then
    {
      echo "*filter"
      echo ":$COUT - [0:0]"
      echo ":$CIN - [0:0]"
      if ! jumps_ok "$1"; then
        if [ -n "$br_jumps" ]; then printf '%s\n' "$br_jumps" | sed 's/^-A FORWARD /-D FORWARD /'; fi
        echo "-I FORWARD 1 -i tun+ -j $COUT"
        echo "-I FORWARD 2 -o tun+ -j $CIN"
      fi
      cat "$W/out$1" "$W/in$1"
      echo "COMMIT"
    } >"$W/restore.$1"
    return 0
  fi
  [ "$br_chain" = "yes" ] || [ -n "$br_jumps" ] || return 1
  {
    echo "*filter"
    echo ":$COUT - [0:0]"
    echo ":$CIN - [0:0]"
    if [ -n "$br_jumps" ]; then printf '%s\n' "$br_jumps" | sed 's/^-A FORWARD /-D FORWARD /'; fi
    echo "-X $COUT"
    echo "-X $CIN"
    echo "COMMIT"
  } >"$W/restore.$1"
  return 0
}

# write_ready GEN SERIAL RULES: "ready", with a rename. Its modification time is the lease.
write_ready() {
  {
    echo "gen=$1"
    echo "serial=$2"
    echo "netns=$NETNS"
    echo "rules=$3"
    echo "boot=$BOOT"
    echo "index=$INDEX_SHA"
  } | put_file "$ACL/ready"
}

# read_ready: R_GEN R_SERIAL R_NETNS R_RULES R_BOOT R_INDEX from "ready"; fails when it is missing or malformed
read_ready() {
  R_GEN=; R_SERIAL=; R_NETNS=; R_RULES=; R_BOOT=; R_INDEX=
  [ -f "$ACL/ready" ] && [ ! -L "$ACL/ready" ] || return 1
  rr_txt=$(cat "$ACL/ready" 2>/dev/null) || return 1
  while IFS== read -r rr_k rr_v; do
    case "$rr_k" in
      gen) R_GEN="$rr_v" ;;
      serial) R_SERIAL="$rr_v" ;;
      netns) R_NETNS="$rr_v" ;;
      rules) R_RULES="$rr_v" ;;
      boot) R_BOOT="$rr_v" ;;
      index) R_INDEX="$rr_v" ;;
    esac
  done <<EOF
$rr_txt
EOF
  is_hex 64 "$R_GEN" || return 1
  is_hex 64 "$R_INDEX" || return 1
  case "$R_SERIAL" in '' | *[!0-9]*) return 1 ;; esac
  case "$R_RULES" in ok | changing | failed) ;; *) return 1 ;; esac
  return 0
}

new_boot_id() {
  nb=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
  is_hex 32 "$nb" || return 1
  printf '%s' "$nb"
}

# publish_queue: acl-capability and address-plan into the queue directory (SPEC.md step 2). Never fatal: the panel reads their age.
publish_queue() {
  [ -d "$QUEUE" ] || return 0
  for pq in acl-capability address-plan; do
    [ -f "$W/$pq" ] || continue
    if ! put_file "$QUEUE/$pq" <"$W/$pq"; then echo "ovpn-acl: cannot write $QUEUE/$pq" >&2; fi
  done
  return 0
}

cleanup_gens() { # keep $1 and $2, remove every other generation directory and every half-written one
  [ -d "$ACL/gen" ] || return 0
  for cg in $(ls -A "$ACL/gen" 2>/dev/null); do
    [ "$cg" = "$1" ] && continue
    [ "$cg" = "$2" ] && continue
    rm -rf "$ACL/gen/$cg" || echo "ovpn-acl: cannot remove the old generation $cg" >&2
  done
  return 0
}

# ---- sync --------------------------------------------------------------------------------------------------------------------------

run_sync() { # run_sync MODE USER   (MODE: plain or boot)
  RS_MODE="$1"
  RS_USER="$2"
  W="$ACL/.work.$$"
  trap 'rm -rf "$W"' EXIT
  rm -rf "$W"
  if [ "$RS_MODE" = "boot" ]; then
    # old state that cannot be cleared must not be trusted: the caller stops the container
    rm -f "$ACL/ready" "$ACL/boot" && rm -rf "$ACL/gen" "$ACL/hold" || { echo "ovpn-acl: cannot clear the old state in $ACL" >&2; exit 4; }
    BOOT=$(new_boot_id) && printf '%s\n' "$BOOT" | put_file "$ACL/boot" || { echo "ovpn-acl: cannot write the boot id" >&2; exit 4; }
  fi
  for rs_d in "$ACL/gen" "$ACL/hold"; do
    mkdir -p "$rs_d" 2>/dev/null || { echo "ovpn-acl: cannot create $rs_d" >&2; rm -f "$ACL/ready"; exit 3; }
  done
  # half-written work of a run that died
  for rs_x in $(ls -A "$ACL" 2>/dev/null); do
    case "$rs_x" in .work.*) [ "$ACL/$rs_x" = "$W" ] || rm -rf "$ACL/$rs_x" ;; esac
  done
  mkdir "$W" "$W/hold-new" || { echo "ovpn-acl: cannot create the work directory" >&2; rm -f "$ACL/ready"; exit 3; }
  BOOT=$(cat "$ACL/boot" 2>/dev/null || true)
  if ! is_hex 32 "$BOOT"; then
    BOOT=$(new_boot_id) && printf '%s\n' "$BOOT" | put_file "$ACL/boot" || { echo "ovpn-acl: cannot write the boot id" >&2; rm -f "$ACL/ready"; exit 3; }
  fi
  NETNS=$(readlink /proc/self/ns/net 2>/dev/null) || NETNS="unreadable"
  # the published generation, when it is trustworthy: its boot and namespace are this one and its directory is there
  PREV_GEN=; PREV_RULES=; PREV_SERIAL=
  if read_ready && [ "$R_BOOT" = "$BOOT" ] && [ "$R_NETNS" = "$NETNS" ] && [ -f "$ACL/gen/$R_GEN/index" ]; then
    PREV_GEN="$R_GEN"; PREV_RULES="$R_RULES"; PREV_SERIAL="$R_SERIAL"
  fi
  if [ -x "$POOL" ]; then rs_prc=0; "$POOL" plan >"$W/plan" 2>"$W/plan.err" || rs_prc=$?; else rs_prc=0; sh "$POOL" plan >"$W/plan" 2>"$W/plan.err" || rs_prc=$?; fi
  [ "$rs_prc" -eq 0 ] || : >"$W/plan"
  RS_V6OFF=no
  if [ ! -d /proc/sys/net/ipv6 ] || [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || true)" = "1" ]; then RS_V6OFF=yes; fi
  # steps 2 to 7 in one program: it writes into $W and touches nothing else
  rs_rc=0
  ACL_DIR="$ACL" ACL_WORK="$W" ACL_CCD="$CCD" ACL_CONF="$CONF" ACL_LAUNCH="$ACL/launch" ACL_PREV_GEN="$PREV_GEN" ACL_V6OFF="$RS_V6OFF" ACL_BOOT="$BOOT" \
    pylib compute || rs_rc=$?
  if [ "$rs_rc" -ne 0 ]; then
    # policy unknown: remove ready first, leave the kernel alone, nobody is admitted. The panel files of step 2 are still published.
    rm -f "$ACL/ready" || echo "ovpn-acl: cannot remove $ACL/ready" >&2
    publish_queue
    echo "ovpn-acl: policy unknown: ready removed, the kernel rules are unchanged, nobody is admitted" >&2
    exit 3
  fi
  # step 3 (end): the hold files of the manifest exist before anything is published
  for rs_h in $(ls -A "$W/hold-new"); do
    put_file "$ACL/hold/$rs_h" <"$W/hold-new/$rs_h" || { echo "ovpn-acl: cannot write the hold file of $rs_h" >&2; rm -f "$ACL/ready"; exit 3; }
  done
  test_point after-holds
  publish_queue
  GEN=$(cat "$W/gen")
  META_serial=; META_need4=; META_need6=; META_users=; META_broken=; META_holds=
  while IFS== read -r rs_k rs_v; do
    case "$rs_k" in
      serial) META_serial="$rs_v" ;;
      need4) META_need4="$rs_v" ;;
      need6) META_need6="$rs_v" ;;
      users) META_users="$rs_v" ;;
      broken) META_broken="$rs_v" ;;
      holds) META_holds="$rs_v" ;;
    esac
  done <"$W/meta"
  INDEX_SHA=$(sha256sum <"$W/g/index" | cut -d' ' -f1)
  RS_FAMS="4"
  [ "$META_need6" = "skip" ] || RS_FAMS="4 6"
  RS_RULES=failed

  # step 7: same generation, rules ok: only the read-back (step 9) and the lease
  rs_same=no
  if [ "$GEN" = "$PREV_GEN" ] && [ "$PREV_RULES" = "ok" ]; then
    rs_same=yes
    for rs_f in $RS_FAMS; do
      rs_need=$META_need4
      [ "$rs_f" = "6" ] && rs_need=$META_need6
      verify_or_skip "$rs_f" "$rs_need" || rs_same=no
    done
  fi
  if [ "$rs_same" = "yes" ]; then
    RS_RULES=ok
    write_ready "$GEN" "$META_serial" ok || { echo "ovpn-acl: cannot renew $ACL/ready" >&2; exit 2; }
    finish_run
  fi

  # step 8: change. Snapshot, one restore file per family, --test, then the withdrawal and the publication in one rename
  RS_FAILED=no
  RS_TXN=
  for rs_f in $RS_FAMS; do
    rs_need=$META_need4
    [ "$rs_f" = "6" ] && rs_need=$META_need6
    if ! snapshot "$rs_f"; then
      if [ "$rs_f" = "6" ] && [ "$rs_need" = "no" ]; then
        echo "ovpn-acl: ip6tables cannot be read and no IPv6 rules are wanted: the IPv6 family is skipped" >&2
        continue
      fi
      echo "ovpn-acl: cannot read the $rs_f-family rules: $(head -n 1 "$W/snap.$rs_f.err")" >&2
      RS_FAILED=yes
      continue
    fi
    if build_restore "$rs_f" "$rs_need"; then
      if ! "$RST" --noflush --test <"$W/restore.$rs_f" 2>"$W/test.$rs_f.err"; then
        echo "ovpn-acl: the restore file of the $rs_f family does not pass --test: $(head -n 1 "$W/test.$rs_f.err")" >&2
        RS_FAILED=yes
      fi
      RS_TXN="$RS_TXN $rs_f"
    fi
  done
  # publish the classification and withdraw restricted admission in one rename
  if [ ! -d "$ACL/gen/$GEN" ]; then
    mv "$W/g" "$ACL/gen/$GEN" || rs_pub=no
  fi
  rs_first=changing
  [ "$RS_FAILED" = "yes" ] && rs_first=failed
  if [ "${rs_pub:-yes}" = "no" ] || ! write_ready "$GEN" "$META_serial" "$rs_first"; then
    echo "ovpn-acl: cannot publish the generation: nothing was changed" >&2
    if [ -n "$PREV_GEN" ]; then exit 2; fi
    rm -f "$ACL/ready"
    exit 3
  fi
  test_point after-withdraw
  if [ "$RS_FAILED" = "yes" ]; then
    RS_RULES=failed
    finish_run
  fi
  for rs_f in $RS_TXN; do
    fam_set "$rs_f"
    if ! "$RST" --noflush --wait 5 <"$W/restore.$rs_f" 2>"$W/commit.$rs_f.err"; then
      echo "ovpn-acl: the $rs_f-family transaction failed: $(head -n 1 "$W/commit.$rs_f.err")" >&2
      RS_FAILED=yes
      break
    fi
    test_point "after-v${rs_f}-commit"
  done
  if [ "$RS_FAILED" = "no" ]; then
    # step 9
    RS_RULES=ok
    for rs_f in $RS_FAMS; do
      rs_need=$META_need4
      [ "$rs_f" = "6" ] && rs_need=$META_need6
      if ! verify_or_skip "$rs_f" "$rs_need"; then
        echo "ovpn-acl: read-back of the $rs_f family does not match the expected rules" >&2
        RS_RULES=failed
      fi
    done
  else
    RS_RULES=failed
  fi
  test_point before-confirm
  # step 10
  write_ready "$GEN" "$META_serial" "$RS_RULES" || { echo "ovpn-acl: cannot confirm $ACL/ready" >&2; RS_RULES=failed; }
  finish_run
}

# finish_run: remove the old generations (keep this one and the previous), print the result line, exit with the status of SPEC.md 3.5
finish_run() {
  cleanup_gens "$GEN" "$PREV_GEN"
  fr_class="-"
  fr_extra=
  if [ -n "$RS_USER" ]; then
    fr_class=$(awk -v n="$RS_USER" '$1 == "name" && $2 == n { print $3; exit }' "$ACL/gen/$GEN/index" 2>/dev/null || true)
    [ -n "$fr_class" ] || fr_class=u
    if [ -e "$ACL/hold/$RS_USER" ]; then fr_extra=" held=yes"; else fr_extra=" held=no"; fi
  fi
  echo "ovpn-acl-result sync serial=$META_serial gen=$GEN boot=$BOOT rules=$RS_RULES users=$META_users broken=$META_broken holds=$META_holds user=$fr_class$fr_extra"
  [ "$RS_RULES" = "ok" ] || exit 2
  if [ -n "$RS_USER" ]; then
    [ "$fr_class" = "x" ] && exit 1
    exit 0
  fi
  [ "$META_broken" = "0" ] || exit 1
  exit 0
}

# ---- hold, release -----------------------------------------------------------------------------------------------------------------

check_name() { # a name that passes the user name rule and is path safe
  case "$1" in
    '' | . | .. | *[!A-Za-z0-9_.@-]*) return 1 ;;
  esac
  [ "${#1}" -le 255 ]
}

check_change() {
  case "$1" in '' | *[!A-Za-z0-9_-]*) return 1 ;; esac
  [ "${#1}" -le 64 ]
}

run_hold() { # NAME CHANGE ADDR...
  rh_name="$1"; rh_change="$2"; shift 2
  rh_addrs=
  # every address is validated (python3 ipaddress) and written in its canonical spelling before anything is written
  if [ "$#" -gt 0 ]; then rh_addrs=$(pylib addr "$@") || exit 64; fi
  mkdir -p "$ACL/hold" || { echo "ovpn-acl: cannot create $ACL/hold" >&2; exit 3; }
  {
    echo "change $rh_change"
    if [ -n "$rh_addrs" ]; then printf '%s\n' "$rh_addrs" | sed 's/^/addr /'; fi
  } | put_file "$ACL/hold/$rh_name" || { echo "ovpn-acl: cannot write the hold file of $rh_name" >&2; exit 3; }
  run_sync plain "$rh_name"
}

run_release() { # NAME CHANGE
  rl_name="$1"; rl_change="$2"
  rl_file="$ACL/hold/$rl_name"
  if [ -f "$rl_file" ]; then
    rl_cur=$(sed -n 's/^change //p' "$rl_file" | head -n 1)
    rl_listed=unknown
    rl_m="$CCD/+ovpn-acl-manifest"
    if [ -f "$rl_m" ] && [ ! -L "$rl_m" ]; then
      if awk -v n="$rl_name" '$1 == "hold" && $2 == n { f = 1 } END { exit !f }' "$rl_m"; then rl_listed=yes; else rl_listed=no; fi
    fi
    if [ "$rl_cur" = "$rl_change" ] && [ "$rl_listed" = "no" ]; then
      rm -f "$rl_file" || { echo "ovpn-acl: cannot remove the hold file of $rl_name" >&2; exit 3; }
    fi
  fi
  run_sync plain "$rl_name"
}

# ---- status, teardown --------------------------------------------------------------------------------------------------------------

run_status() {
  W="$ACL/.status.$$"
  rm -rf "$W"
  mkdir "$W" 2>/dev/null || W=
  [ -n "$W" ] || { echo "ovpn-acl: cannot create a work directory in $ACL" >&2; exit 3; }
  trap 'rm -rf "$W"' EXIT
  echo "state directory: $ACL"
  if read_ready; then
    rs_age=$(( $(date +%s) - $(stat -c %Y "$ACL/ready") ))
    echo "published generation: $R_GEN"
    echo "serial: $R_SERIAL  rules: $R_RULES  boot: $R_BOOT  lease age: ${rs_age}s"
    echo "netns: $R_NETNS (this process: $(readlink /proc/self/ns/net 2>/dev/null || echo unreadable))"
    if [ -f "$ACL/gen/$R_GEN/index" ]; then
      echo "restricted and broken users:"
      grep -E '^name [^ ]+ [rx] ' "$ACL/gen/$R_GEN/index" | while read -r st_k st_n st_c st_h; do
        st_a=$(grep -E '^ifconfig(-ipv6)?-push ' "$ACL/gen/$R_GEN/id/$st_n" 2>/dev/null | awk '{ printf "%s ", $2 }' || true)
        echo "  $st_n class $st_c ${st_a:+addresses $st_a}"
      done
    else
      echo "generation directory is missing"
    fi
  else
    echo "published generation: none (ready is absent or malformed: policy unknown, nobody is admitted)"
  fi
  echo "holds:"
  for st_h in $(ls -A "$ACL/hold" 2>/dev/null); do
    echo "  $st_h: $(tr '\n' ' ' <"$ACL/hold/$st_h")"
  done
  for st_f in 4 6; do
    fam_set "$st_f"
    if snapshot "$st_f"; then
      st_c=absent; grep -qx -- "-N $COUT" "$W/snap.$st_f" && st_c=present
      st_j=wrong; jumps_ok "$st_f" && st_j="at rules 1 and 2"
      [ "$st_c" = "absent" ] && [ -z "$(jumps_found "$st_f")" ] && st_j=absent
      echo "IPv$st_f: chains $COUT and $CIN $st_c, jumps $st_j"
    else
      echo "IPv$st_f: the rules cannot be read ($(head -n 1 "$W/snap.$st_f.err"))"
    fi
  done
  exit 0
}

run_teardown() {
  W="$ACL/.work.$$"
  rm -rf "$W"
  mkdir "$W" || { echo "ovpn-acl: cannot create a work directory in $ACL" >&2; exit 3; }
  trap 'rm -rf "$W"' EXIT
  td_rc=0
  for td_f in 4 6; do
    if ! snapshot "$td_f"; then
      [ "$td_f" = "6" ] && continue
      echo "ovpn-acl: cannot read the IPv$td_f rules" >&2; td_rc=2; continue
    fi
    if build_restore "$td_f" no; then
      "$RST" --noflush --wait 5 <"$W/restore.$td_f" || { echo "ovpn-acl: teardown of the IPv$td_f chains failed" >&2; td_rc=2; }
    fi
  done
  [ "$td_rc" -eq 0 ] || exit "$td_rc"
  for td_x in $(ls -A "$ACL" 2>/dev/null); do
    case "$td_x" in lock | .work.*) ;; *) rm -rf "$ACL/$td_x" ;; esac
  done
  echo "ovpn-acl: jumps, chains and state removed"
  exit 0
}

# ---- main --------------------------------------------------------------------------------------------------------------------------

cmd="${1:-}"
[ "$#" -gt 0 ] && shift
case "$cmd" in
  sync)
    mode=plain
    user=
    case "$#" in
      0) ;;
      1) [ "$1" = "--boot" ] || usage; mode=boot ;;
      2) [ "$1" = "--user" ] || usage; check_name "$2" || { echo "ovpn-acl: \"$2\" is not a valid user name" >&2; exit 64; }; user="$2" ;;
      *) usage ;;
    esac
    rc=0
    with_lock run_sync "$mode" "$user" || rc=$?
    exit "$rc"
    ;;
  hold)
    [ "$#" -ge 2 ] || usage
    check_name "$1" || { echo "ovpn-acl: \"$1\" is not a valid user name" >&2; exit 64; }
    check_change "$2" || { echo "ovpn-acl: the change id must be 1 to 64 characters of A-Za-z0-9_-" >&2; exit 64; }
    rc=0
    with_lock run_hold "$@" || rc=$?
    exit "$rc"
    ;;
  release)
    [ "$#" -eq 2 ] || usage
    check_name "$1" || { echo "ovpn-acl: \"$1\" is not a valid user name" >&2; exit 64; }
    check_change "$2" || { echo "ovpn-acl: the change id must be 1 to 64 characters of A-Za-z0-9_-" >&2; exit 64; }
    rc=0
    with_lock run_release "$1" "$2" || rc=$?
    exit "$rc"
    ;;
  status)
    [ "$#" -eq 0 ] || usage
    [ -d "$ACL" ] || { echo "state directory: $ACL (absent: policy unknown, nobody is admitted)"; exit 0; }
    run_status
    ;;
  teardown)
    [ "$#" -eq 0 ] || usage
    rc=0
    with_lock run_teardown || rc=$?
    exit "$rc"
    ;;
  *) usage ;;
esac
