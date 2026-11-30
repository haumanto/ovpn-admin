#!/usr/bin/env python3
"""Manual ban control queue of the ovpn-admin ban engine (started in the background by configure.sh, installed as
/usr/local/sbin/ovpn-ban-control).

    ovpn-ban-control [CONTROL_DIR]      default: $OVPN_BAN_CONTROL_DIR

The control directory is shared with the ovpn-admin container (a subdirectory "control" of the root-only state directory /var/lib/ovpn-admin). It is owned by
the user that runs this watcher (root) with mode 0700; the watcher refuses to start otherwise. A caller writes a request:

    <id>.req     {"id":"<id>","action":"ban"|"unban","ip":"<address>","reason":"<note>","force":true|false,"minutes":<1..525600>}

("reason", "force" and "minutes" are optional: force defaults to false, minutes to absent = permanent; "minutes" and "force" apply to "ban"
only; an unban may name the network a ban list row shows, "2001:db8:1:2::/64", as well as an address)
(a temporary file first, then a rename to <id>.req, so that a half written request is never read) and waits for

    <id>.result  {"ok":true|false,"message":"..."}

The access list protocol of the panel (SPEC.md 3.7) uses three more actions, each with its own closed key set (any other key, a missing
required key, a null or a wrong type is a bad request, answered like a bad ban request; the tool is not run):

    {"id":"<id>","action":"acl-hold","user":"<name>","change":"<change id>"[,"addrs":["<address>",...1 to 4]][,"serial":<n>]}
    {"id":"<id>","action":"acl-sync"[,"user":"<name>"][,"serial":<n>]}
    {"id":"<id>","action":"acl-release","user":"<name>","change":"<change id>"[,"serial":<n>]}

<name> is a user name of the legacy name rule [A-Za-z0-9_.@-]{1,255}, not "." or ".."; <change id> is 1 to 64 characters of [A-Za-z0-9_-];
an address matches the pattern of a ban address; <n> is a whole number from 0 to 2^64-1. Only "acl-hold" may carry addresses: it is the one
step that reserves (quarantines) addresses. They run ovpn-acl.sh (OVPN_ACL_TOOL, default /usr/local/sbin/ovpn-acl.sh) through subprocess
with a fixed argument vector, no shell:  hold NAME CHANGE [ADDR ...]   sync [--user NAME]   release NAME CHANGE.
The answer's "message" is only the fields of the "ovpn-acl-result" line of the tool (never text from the request), led by the name of the
subcommand:  "sync serial=5 gen=<id> boot=<id> rules=ok users=1 broken=0 holds=0 user=r held=no".  "ok" is true only when the tool exited 0,
printed its result line, the line says rules=ok and, when the request carried "serial", the line's serial is not lower. Anything else is
"ok":false with the fields (when there are any), then " | " and a fixed sentence: a missing, lower or unreadable serial is never a confirmation. A run
that takes longer than ACL_TIMEOUT seconds is killed. When the line says broken is not 0, an ok answer ends with " | <n> user(s) have a broken access list,
see the server log". The panel reads the message by splitting it at white space, so the fields are always followed by a space, never by a mark.

<id> is 1 to 64 characters of [A-Za-z0-9_-] and equals the "id" of the request. The result name comes from the file name, never
from the content. The watcher polls every 0.5 s and handles one request per poll:

  1. the request is claimed by renaming it to <id>.proc (a request is processed at most once: an interrupted one found at the next
     start gets an error result, it is never run again; a request whose id already has a result is dropped and logged),
  2. it is validated (size, JSON, keys, id, action, address pattern, reason pattern [A-Za-z0-9 ._:-]{0,120}, force, minutes),
  3. "ban" runs   ovpn-ban.sh ban-manual [--force] [--minutes N] IP [REASON]      "unban" runs   ovpn-ban.sh unban IP --force
     (ovpn-ban.sh refuses a loopback, ignore-listed, VPN network and private address unless "force" is true; the refusal reason is the
     result message and the ban is not applied)
     through subprocess with a fixed argument vector (no shell; IP and REASON are only ever arguments, never part of a command line),
  4. the result is written atomically (temporary file, rename), then <id>.proc is removed.

A malformed request gets {"ok":false,...}. Nothing a request contains can stop the watcher: every failure is one log line on stderr,
then the loop goes on. Result files older than 10 minutes are removed. All file access goes through the directory descriptor opened at
start (no symlink is followed, only regular files of the owner are read), so replacing the path later cannot redirect the watcher.

Between requests the watcher runs "ovpn-ban.sh expire" every OVPN_BAN_SWEEP_SECONDS (default 30) seconds: that is what lifts a temporary ban
whose time has passed (the escalation lengths are longer than the bantime of the fail2ban jail, which only schedules its own unban).

Two threads (F6): this one does the ban, unban and the expiry sweep exactly as before and never waits for the rule script. The three access
list actions are claimed and validated here, then handed to a second thread (AclWorker) that runs the rule script one run at a time. So a
ban is never queued behind a policy sync, and the two kinds of work never share a tool run. The worker also

  * coalesces: acl-sync requests that sit next to each other in its queue and name the same user (or none) are ONE tool run. Each of them is
    answered with its own result file, built from that one run: the message shows the serial the run reported, and a request that carried
    a "serial" is ok only when the run's serial is not lower (so a coalesced request is never confirmed by a run older than it asked for;
    only requests queued BEFORE the run started join it). A hold or release is never merged and ends a coalescing block, so the order of a
    user's hold, sync and release is kept;
  * refreshes the rules by itself (F1): every OVPN_ACL_SYNC_SECONDS (default 30, 0 = off) when no request is waiting it runs
    "ovpn-acl.sh sync", the same call the panel makes without a user. That is what reads a manifest the panel published without a request
    and what renews the lease (OVPN_ACL_LEASE, default 120 s, in client-connect.sh): without it a restricted user is refused as soon as
    the last run is older than the lease. It answers nothing: no result file, no queue entry. The watcher writes nothing for it; the rule
    script's own idle run only renews the lease and republishes its two files (it is idempotent, see ovpn-acl.sh). It logs a line only
    when its outcome differs from the one before (and every 10 minutes while that outcome is a failure), never one line per run. It does
    not start while a request is queued or waiting in the directory (the next poll looks again; one that is more than a whole interval
    late runs anyway), and it never runs next to another run of this watcher: the worker is one thread. It cannot see the panel's own
    per-user lock (aclproto.go): it is the same unnamed sync that the panel and its recovery send at any time, and the rule script's lock
    serialises every run.

Environment: OVPN_BAN_CONTROL_BANS (default true; "false" = no ban engine behind this watcher: it serves the three access list actions only,
answers a valid ban or unban with {"ok":false,"message":"the ban engine is not running"} without running the ban tool, and runs no expiry sweep;
the periodic access list sync runs either way),
OVPN_ACL_TOOL (default /usr/local/sbin/ovpn-acl.sh; it reads its own OVPN_ACL_* settings from the same environment), OVPN_ACL_SYNC_SECONDS,
OVPN_BAN_TOOL (default /usr/local/sbin/ovpn-ban.sh) and everything ovpn-ban.sh reads (OVPN_BAN_STATE, OVPN_BAN_PORT, ...,
and the OVPN_TELEGRAM_* settings for the notification of a new ban); OVPN_BAN_CONTROL_POLL (seconds, default 0.5, tests only).
"""

import json
import os
import re
import signal
import stat
import subprocess
import sys
import threading
import time

PROG = "ovpn-ban-control"
DEFAULT_TOOL = "/usr/local/sbin/ovpn-ban.sh"
POLL_SECONDS = 0.5
RESULT_MAX_AGE = 600
MAX_REQUEST_BYTES = 4096
TOOL_TIMEOUT = 60
SWEEP_SECONDS = 30
SWEEP_TIMEOUT = 30
MIN_MINUTES = 1
MAX_MINUTES = 525600
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REQ_RE = re.compile(r"^([A-Za-z0-9_-]{1,64})\.req$")
IP_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")
NET_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}(/[0-9]{1,3})?$")  # an unban may name the network of a ban list row
REASON_RE = re.compile(r"^[A-Za-z0-9 ._:-]{0,120}$")
KEYS = {"id", "action", "ip", "reason", "force", "minutes"}

# the access list actions (SPEC.md 3.7): closed key sets, each action its own
DEFAULT_ACL_TOOL = "/usr/local/sbin/ovpn-acl.sh"
ACL_TIMEOUT = 20  # SPEC.md section 10, M2: a run that takes longer is killed and counts as a failed run
ACL_SYNC_SECONDS = 30  # the periodic sync of the rules; a quarter of the lease of client-connect.sh (120 s), so a missed run is not yet an expiry
ACL_FAILURE_REPEAT = 600  # a periodic sync that keeps failing says so again after this many seconds
ACL_ACTIONS = ("acl-hold", "acl-sync", "acl-release")  # a tuple, never a set: a request may carry an unhashable "action"
ACL_REQUIRED = {"acl-hold": {"user", "change"}, "acl-sync": set(), "acl-release": {"user", "change"}}
ACL_OPTIONAL = {"acl-hold": {"addrs", "serial"}, "acl-sync": {"user", "serial"}, "acl-release": {"serial"}}
ACL_SUBCOMMAND = {"acl-hold": "hold", "acl-sync": "sync", "acl-release": "release"}
ACL_NAME_RE = re.compile(r"[A-Za-z0-9_.@-]{1,255}")  # the legacy user name rule, which contains the current one
ACL_CHANGE_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
ACL_MAX_ADDRS = 4
ACL_MAX_SERIAL = 2**64 - 1
# the fields of the "ovpn-acl-result" line that are passed on, in this order, each with the only form of value that is passed on
ACL_FIELDS = (("serial", re.compile(r"[0-9]{1,20}")), ("gen", re.compile(r"[A-Za-z0-9_.-]{1,64}")), ("boot", re.compile(r"[A-Za-z0-9_.-]{1,40}")),
              ("rules", re.compile(r"ok|failed")), ("users", re.compile(r"[0-9]{1,9}")), ("broken", re.compile(r"[0-9]{1,9}")),
              ("holds", re.compile(r"[0-9]{1,9}")), ("user", re.compile(r"[A-Za-z-]")), ("held", re.compile(r"yes|no")))
# what an exit status of the tool means (SPEC.md 3.5), in words that contain nothing of the request and no key=value pair
ACL_EXIT_TEXT = {
    1: "the rules are in place but an access list is broken",
    2: "the rules are not in place",
    3: "the policy is unknown on the VPN server",
    4: "the run did not start, nothing was changed",
    64: "the tool refused the request",
}

NO_BAN_ENGINE = "the ban engine is not running"  # the answer to ban and unban when OVPN_BAN_CONTROL_BANS=false

running = True


def log(msg):
    print(f"{PROG}: {msg}", file=sys.stderr, flush=True)


def stop(_signum, _frame):
    global running
    running = False


class BadRequest(Exception):
    """The request is not acceptable; the message goes into the result (never contains request content)."""


def write_result(dfd, stem, ok, message):
    """Atomic: temporary file in the directory, then rename to <stem>.result (mode 0600)."""
    tmp = f".tmp-{stem}-{os.getpid()}"
    body = json.dumps({"ok": bool(ok), "message": message[:300]}).encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, f"{stem}.result", src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise


def read_request(dfd, name):
    """Read at most MAX_REQUEST_BYTES of a regular file of ours without following a link; returns bytes."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        raise BadRequest("request file cannot be opened") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
            raise BadRequest("request is not a regular file of the control user")
        if time.time() - st.st_mtime > RESULT_MAX_AGE:
            raise BadRequest("request expired (older than 10 minutes), not run")
        data = os.read(fd, MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_REQUEST_BYTES:
        raise BadRequest("request is larger than 4096 bytes")
    return data


def parse_request(data, stem):
    try:
        req = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BadRequest("request is not valid JSON") from None
    if not isinstance(req, dict):
        raise BadRequest("request must be a JSON object")
    if req.get("action") in ACL_ACTIONS:
        return parse_acl_request(req, stem)
    if not set(req) <= KEYS or not {"id", "action", "ip"} <= set(req):
        raise BadRequest("request needs id, action and ip (reason, force and minutes are optional); no other keys")
    rid, action, ip, reason = req["id"], req["action"], req["ip"], req.get("reason", "")
    force, minutes = req.get("force", False), req.get("minutes")
    if not isinstance(rid, str) or not ID_RE.match(rid) or rid != stem:
        raise BadRequest("id must be [A-Za-z0-9_-]{1,64} and equal the request file name")
    if action not in ("ban", "unban"):
        raise BadRequest('action must be "ban" or "unban"')
    if not isinstance(ip, str) or not (IP_RE if action == "ban" else NET_RE).match(ip):
        raise BadRequest("ip is not an address")
    if reason is None:
        reason = ""
    if not isinstance(reason, str) or not REASON_RE.fullmatch(reason):
        raise BadRequest("reason must match [A-Za-z0-9 ._:-]{0,120}")
    if not isinstance(force, bool):
        raise BadRequest("force must be true or false")
    if minutes is not None and (isinstance(minutes, bool) or not isinstance(minutes, int) or not MIN_MINUTES <= minutes <= MAX_MINUTES):
        raise BadRequest(f"minutes must be a whole number from {MIN_MINUTES} to {MAX_MINUTES}")
    if action == "unban" and (force or minutes is not None):
        raise BadRequest("force and minutes apply to ban only")
    return action, ip, reason, force, minutes


def acl_whole_number(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= ACL_MAX_SERIAL


def parse_acl_request(req, stem):
    """An acl-hold, acl-sync or acl-release request (the key sets of SPEC.md 3.7). Returns (action, user, change, addrs, serial); what the
    request does not carry is None (addrs: an empty tuple). Strict like the ban path: no other key, nothing null, nothing of the wrong type."""
    action = req["action"]
    keys = set(req)
    if "id" not in keys or not keys <= {"id", "action"} | ACL_REQUIRED[action] | ACL_OPTIONAL[action] or not ACL_REQUIRED[action] <= keys:
        need = ", ".join(sorted(ACL_REQUIRED[action])) or "nothing else"
        may = ", ".join(sorted(ACL_OPTIONAL[action]))
        raise BadRequest(f"{action} needs id, action and {need} ({may} optional); no other keys")
    rid = req["id"]
    if not isinstance(rid, str) or not ID_RE.match(rid) or rid != stem:
        raise BadRequest("id must be [A-Za-z0-9_-]{1,64} and equal the request file name")
    user, change, addrs, serial = req.get("user"), req.get("change"), req.get("addrs", ()), req.get("serial")
    if "user" in req and (not isinstance(user, str) or not ACL_NAME_RE.fullmatch(user) or user in (".", "..")):
        raise BadRequest("user must be a user name of [A-Za-z0-9_.@-]{1,255}, not . or ..")
    if "change" in req and (not isinstance(change, str) or not ACL_CHANGE_RE.fullmatch(change)):
        raise BadRequest("change must be [A-Za-z0-9_-]{1,64}")
    if "addrs" in req:
        if not isinstance(addrs, list) or not 1 <= len(addrs) <= ACL_MAX_ADDRS or not all(isinstance(a, str) and IP_RE.fullmatch(a) for a in addrs):
            raise BadRequest(f"addrs must list 1 to {ACL_MAX_ADDRS} addresses")
        addrs = tuple(addrs)
    if "serial" in req and not acl_whole_number(serial):
        raise BadRequest("serial must be a whole number from 0 to 18446744073709551615")
    return action, user, change, addrs, serial


def duration_text(seconds):
    if seconds == 0:
        return "permanently"
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds % size == 0:
            n = seconds // size
            return f"for {n} {unit}{'' if n == 1 else 's'}"
    return f"for {seconds} seconds"


def result_fields(stdout, kind):
    """The key=value fields of the \"ovpn-ban-result KIND ...\" line the tool prints on success, or None."""
    for ln in stdout.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0] == "ovpn-ban-result" and parts[1] == kind:
            fields = dict(p.split("=", 1) for p in parts[2:] if "=" in p)
            return fields
    return None


def describe_result(action, ip, minutes, stdout):
    """The reply states what the tool ENFORCED (its result line), never what was requested: the whole prefix of an IPv6 address, the step
    and the end that the history decided (a permanent ban on record overrides the minutes asked for)."""
    f = result_fields(stdout, action)
    if f is None:
        # a tool without a result line: success is all that is known, and the reply says no more than that
        return f"{action} of {ip} succeeded; the ban tool gave no summary of what is enforced"
    entry = f.get("entry", "?")
    if action == "unban":
        had = f.get("had") == "1"
        still = f.get("still", "-")
        text = f"unbanned {entry}" if had else f"nothing was banned for {entry}: no rule, row or history to remove"
        if entry != ip:
            text += f" (requested {ip})"
        if still != "-":
            text += f"; NOTE {still} overlaps it and is still banned (its rule and history are untouched)"
        return text
    try:
        seconds, expires = int(f.get("seconds", "")), int(f.get("expires", ""))
    except ValueError:
        return f"ban of {ip} succeeded; the ban tool gave no usable summary of what is enforced"
    when = "" if seconds == 0 else " until " + time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(expires))
    text = f"banned {entry} {duration_text(seconds)}{when}"
    if f.get("requested") and f["requested"] != entry:
        text += f" (requested {f['requested']})"
    text += f", offence {f.get('offence', '?')}"
    status = f.get("status")
    if status == "unchanged":
        text += ", already banned: nothing changed"
    elif status == "renewed":
        text += ", already banned: recorded again"
    asked = None if minutes is None else minutes * 60
    if asked is not None and asked != seconds:
        text += f"; NOT the {minutes} minutes asked for: an earlier ban on record decides the length"
    return text


def run_tool(tool, action, ip, reason, force=False, minutes=None):
    """Fixed argument vectors, no shell. Returns (ok, message)."""
    if action == "ban":
        argv = [tool, "ban-manual"] + (["--force"] if force else []) + (["--minutes", str(minutes)] if minutes is not None else [])
        argv += [ip] + ([reason] if reason.strip() else [])
    else:
        argv = [tool, "unban", ip, "--force"]
    try:
        proc = subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=TOOL_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return False, f"{action} timed out after {TOOL_TIMEOUT} s"
    except OSError as exc:
        return False, f"cannot run the ban tool ({type(exc).__name__})"
    if proc.returncode == 0:
        return True, describe_result(action, ip, minutes, proc.stdout.decode("utf-8", "replace"))
    err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
    # the tool's own refusals ("ovpn-ban: ...") carry no secrets; anything else is reduced to the exit status
    line = next((ln for ln in err if ln.startswith("ovpn-ban: ")), "")
    return False, (line[len("ovpn-ban: "):][:200] if line else f"ban tool failed (exit {proc.returncode})")


def acl_answer(sub, stdout):
    """What the tool's result line says, reduced to the fields in ACL_FIELDS, each in its one accepted form. Returns (text, fields); both are
    None when there is no usable line: none at all, or one that names a field twice (which of the two is true is not for the watcher to guess).
    hold and release end in a sync run, so the tool prints one kind of line."""
    names = {k for k, _ in ACL_FIELDS}
    for ln in stdout.splitlines():
        parts = ln.split()
        if len(parts) < 2 or parts[0] != "ovpn-acl-result" or parts[1] != "sync":
            continue
        seen = {}
        for p in parts[2:]:
            k, sep, v = p.partition("=")
            if not sep:
                continue
            if k in names and k in seen:
                return None, None
            seen.setdefault(k, v)
        kept = {k: seen[k] for k, rx in ACL_FIELDS if k in seen and rx.fullmatch(seen[k])}
        return sub + " " + " ".join(f"{k}={kept[k]}" for k, _ in ACL_FIELDS if k in kept), kept
    return None, None


def acl_execute(tool, action, user, change, addrs, quiet=False):
    """One run of the rule script: fixed argument vectors, no shell, a process group that is killed after ACL_TIMEOUT. Returns
    (failure, returncode, stdout, first): failure is the finished answer text when the run could not be made or was stopped (the other
    three are then empty), else None; first is the first diagnostic line of the tool as printable ASCII. A failed run is a log line, unless
    quiet (the periodic sync reports for itself)."""
    sub = ACL_SUBCOMMAND[action]
    if action == "acl-hold":
        argv = [tool, "hold", user, change, *addrs]
    elif action == "acl-release":
        argv = [tool, "release", user, change]
    else:
        argv = [tool, "sync"] + (["--user", user] if user is not None else [])
    try:
        proc = subprocess.Popen(argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
    except OSError as exc:
        return f"cannot run the acl tool ({type(exc).__name__})", None, "", ""
    try:
        out, err = proc.communicate(timeout=ACL_TIMEOUT)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return f"{sub} timed out after {ACL_TIMEOUT} s and was stopped", None, "", ""
    stdout = out.decode("utf-8", "replace")
    # the first diagnostic of the tool goes to the log only, as printable ASCII: it may name files of the ccd directory
    first = re.sub(r"[^ -~]", "?", next(iter(err.decode("utf-8", "replace").strip().splitlines()), ""))[:200]
    if proc.returncode != 0 and not quiet:
        log(f"acl {sub} failed (exit {proc.returncode}): {first}")
    return None, proc.returncode, stdout, first


def acl_judge(action, run, serial):
    """The answer (ok, message) for ONE request from a run of the tool (acl_execute). ok means: exit status 0, a result line, rules=ok and,
    when the request carried a serial, a serial in the line that is not lower. Nothing else is a confirmation. Requests that share a run
    are each judged against their own serial."""
    failure, returncode, stdout, _first = run
    if failure is not None:
        return False, failure
    sub = ACL_SUBCOMMAND[action]
    head, fields = acl_answer(sub, stdout)
    why = ACL_EXIT_TEXT.get(returncode, f"the acl tool failed (exit {returncode})")
    if returncode != 0:
        return False, f"{head} | {why}" if head else why
    if fields is None:
        return False, "the acl tool printed no result line"
    head = head or sub
    if fields.get("rules") != "ok":
        return False, f"{head} | the rules are not confirmed"
    if serial is not None:
        got = int(fields["serial"]) if "serial" in fields else None
        if got is None:
            return False, f"{head} | the result line carries no serial"
        if got < serial:
            return False, f"{head} | the answer is for serial {got}, older than the {serial} asked for"
    if fields.get("broken", "0") not in ("0", ""):
        head += f" | {fields['broken']} user(s) have a broken access list, see the server log"
    return True, head


def run_acl(tool, action, user, change, addrs, serial):
    """One request, one run: acl_execute and acl_judge. Returns (ok, message)."""
    return acl_judge(action, acl_execute(tool, action, user, change, addrs), serial)


def periodic_summary(run):
    """What the periodic sync reports about its run: the fields of the result line, and for a status other than 0 the words of the exit
    status and the first diagnostic of the tool (printable ASCII, at most 200 characters)."""
    failure, returncode, stdout, first = run
    if failure is not None:
        return failure
    head, _ = acl_answer("sync", stdout)
    if returncode == 0:
        return head or "sync, no result line"
    text = f"exit {returncode}: " + (f"{head} | " if head else "") + ACL_EXIT_TEXT.get(returncode, "the acl tool failed")
    return text + (f": {first}" if first else "")


class AclWorker:
    """The second thread (F6): every access list request after it was claimed and validated by the main thread, and the periodic sync (F1).

    One tool run at a time, so two runs for the same user never overlap, and nothing here ever holds up a ban. Jobs are (stem, parsed)
    with parsed from parse_acl_request. It has a descriptor of its own for the control directory (a second open of the same directory,
    so that its listings do not move the directory offset of the main thread)."""

    def __init__(self, dfd, tool, sync_every, poll):
        self.dfd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
        self.tool, self.sync_every, self.poll = tool, sync_every, max(poll, 0.01)
        self.cv = threading.Condition()
        self.jobs = []
        self.stopping = False
        self.due = time.monotonic() + sync_every if sync_every > 0 else None
        self.sync_runs = 0  # its own counter
        self.last_text, self.last_logged = None, 0.0
        self.thread = threading.Thread(target=self.loop, name="acl-worker", daemon=True)

    def start(self):
        self.thread.start()

    def submit(self, jobs):
        with self.cv:
            self.jobs.extend(jobs)
            self.cv.notify_all()

    def stop(self, wait):
        with self.cv:
            self.stopping = True
            self.cv.notify_all()
        self.thread.join(wait)

    def request_waiting(self):
        try:
            return any(n.endswith(".req") for n in os.listdir(self.dfd))
        except OSError:
            return False

    def take_batch(self):
        """The next job; and when it is an acl-sync, every acl-sync that follows it directly (never past a hold or a release)."""
        batch = [self.jobs.pop(0)]
        if batch[0][1][0] == "acl-sync":
            while self.jobs and self.jobs[0][1][0] == "acl-sync":
                batch.append(self.jobs.pop(0))
        return batch

    def next_work(self):
        """Blocks. ("jobs", batch), ("periodic", None) or ("stop", the jobs that were not started)."""
        with self.cv:
            while True:
                if self.stopping:
                    left, self.jobs = self.jobs, []
                    return "stop", left
                if self.jobs:
                    return "jobs", self.take_batch()
                if self.due is None:
                    self.cv.wait()
                    continue
                now = time.monotonic()
                if now >= self.due:
                    # a request is about to be claimed (or queued): it goes first. Late by a whole interval: it runs anyway
                    if not self.request_waiting() or now - self.due >= self.sync_every:
                        return "periodic", None
                    self.cv.wait(self.poll)
                    continue
                self.cv.wait(self.due - now)

    def finish(self, stem, action, ok, message, shared=1):
        try:
            log(f"request {stem}: {action} -> {'ok' if ok else 'failed'}" + (f" (one tool run for {shared} requests)" if shared > 1 else ""))
            write_result(self.dfd, stem, ok, message)
        except OSError as exc:
            log(f"cannot write the result of request {stem} ({type(exc).__name__})")
        finally:
            remove_entry(self.dfd, f"{stem}.proc")

    def process(self, batch, answered):
        action = batch[0][1][0]
        if action != "acl-sync":
            stem, parsed = batch[0]
            ok, message = run_acl(self.tool, *parsed)
            answered.add(stem)
            self.finish(stem, action, ok, message)
            return
        groups = {}  # one tool run per user (None = no user), in the order the requests came
        for stem, parsed in batch:
            groups.setdefault(parsed[1], []).append((stem, parsed))
        for user, jobs in groups.items():
            run = acl_execute(self.tool, "acl-sync", user, None, ())
            for stem, parsed in jobs:
                ok, message = acl_judge("acl-sync", run, parsed[4])
                answered.add(stem)
                self.finish(stem, "acl-sync", ok, message, len(jobs))

    def periodic(self):
        self.sync_runs += 1
        run = acl_execute(self.tool, "acl-sync", None, None, (), quiet=True)
        text = periodic_summary(run)
        failing = run[0] is not None or run[1] != 0
        now = time.monotonic()
        if text != self.last_text or (failing and now - self.last_logged >= ACL_FAILURE_REPEAT):
            log(f"periodic acl sync (run {self.sync_runs}): {text}")
            self.last_text, self.last_logged = text, now

    def loop(self):
        while True:
            kind, work = self.next_work()
            if kind == "stop":
                for stem, parsed in work:
                    self.finish(stem, parsed[0], False, "the watcher was stopped before this request ran, it was not run")
                return
            answered = set()
            try:
                if kind == "jobs":
                    self.process(work, answered)
                else:
                    self.periodic()
            except Exception as exc:  # nothing a request contains, no failure of the tool, stops this thread
                log(f"acl worker error ({type(exc).__name__}), continuing")
                for stem, parsed in (work if kind == "jobs" else ()):
                    if stem not in answered:
                        self.finish(stem, parsed[0], False, "the acl run failed inside the watcher")
            if self.sync_every > 0:
                self.due = time.monotonic() + self.sync_every


def sweep(tool):
    """Lift the temporary bans that ran out and reconcile the rules with the ban list (ovpn-ban.sh expire). A failure is a log line with the
    first diagnostic of the tool, never an error of the watcher."""
    try:
        proc = subprocess.run([tool, "expire"], shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              timeout=SWEEP_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        log(f"expiry sweep timed out after {SWEEP_TIMEOUT} s")
        return
    except OSError as exc:
        log(f"expiry sweep cannot run the ban tool ({type(exc).__name__})")
        return
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        line = next((ln for ln in err if ln.startswith("ovpn-ban: ")), "")
        log(f"expiry sweep failed (exit {proc.returncode}){': ' + line[len('ovpn-ban: '):][:200] if line else ''}")


def remove_entry(dfd, name):
    """Remove a file, a link (never followed) or an empty directory; whatever else is there stays."""
    try:
        os.unlink(name, dir_fd=dfd)
    except IsADirectoryError:
        try:
            os.rmdir(name, dir_fd=dfd)
        except OSError:
            pass
    except OSError:
        pass


def handle(dfd, name, stem, tool, acl_tool=DEFAULT_ACL_TOOL, bans=True, acl_jobs=None):
    """One request. With acl_jobs (a list) an access list request that is valid is not run here: it is appended to the list as (stem, parsed)
    and True is returned; its .proc stays until the AclWorker has written the result. Without it the request is run here, as before."""
    claimed = f"{stem}.proc"
    try:
        os.stat(f"{stem}.result", dir_fd=dfd, follow_symlinks=False)
        os.unlink(name, dir_fd=dfd)
        log(f"request {stem}: a result for this id exists, request dropped")
        return
    except FileNotFoundError:
        pass
    os.rename(name, claimed, src_dir_fd=dfd, dst_dir_fd=dfd)  # claimed: it can never be picked up again
    handed_off = False
    try:
        try:
            parsed = parse_request(read_request(dfd, claimed), stem)
            action = parsed[0]
            if action in ACL_ACTIONS:
                if acl_jobs is not None:
                    acl_jobs.append((stem, parsed))
                    handed_off = True
                    return True
                ok, message = run_acl(acl_tool, *parsed)
            elif not bans:
                # OVPN_BAN_CONTROL_BANS=false: the ban engine is not running, so a (valid) ban or unban is refused and the ban tool is never run
                ok, message = False, NO_BAN_ENGINE
            else:
                ok, message = run_tool(tool, *parsed)
            log(f"request {stem}: {action} -> {'ok' if ok else 'failed'}")
        except BadRequest as exc:
            ok, message = False, str(exc)
            log(f"request {stem}: rejected: {exc}")
        write_result(dfd, stem, ok, message)
    finally:
        if not handed_off:
            remove_entry(dfd, claimed)


def drop_unnamed(dfd, name):
    """A *.req whose name is not a safe id cannot get a result: it is dropped (a link or directory is removed, never followed)."""
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            return
        os.unlink(name, dir_fd=dfd)
    except OSError:
        pass
    log("request with an invalid file name dropped")


def recover_interrupted(dfd):
    """A .proc left behind by an earlier watcher was started and not finished: error result, never run again."""
    for name in os.listdir(dfd):
        m = re.match(r"^([A-Za-z0-9_-]{1,64})\.proc$", name)
        if not m:
            continue
        try:
            os.stat(f"{m.group(1)}.result", dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            try:
                write_result(dfd, m.group(1), False, "interrupted by a restart of the ban engine, the request was not repeated")
            except OSError as exc:
                log(f"cannot write the result of interrupted request {m.group(1)} ({type(exc).__name__})")
        remove_entry(dfd, name)


def expire_results(dfd, now):
    for name in os.listdir(dfd):
        if not (name.endswith(".result") or name.startswith(".tmp-")):
            continue
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode) and now - st.st_mtime > RESULT_MAX_AGE:
                os.unlink(name, dir_fd=dfd)
        except OSError:
            pass


def open_control_dir(path):
    try:
        dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise SystemExit(f"{PROG}: cannot open the control directory ({type(exc).__name__}): refusing to start")
    st = os.fstat(dfd)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise SystemExit(f"{PROG}: the control directory must be owned by the user of this process with mode 0700: refusing to start")
    return dfd


def main(argv):
    path = argv[1] if len(argv) == 2 else os.environ.get("OVPN_BAN_CONTROL_DIR", "")
    if len(argv) > 2 or not path:
        print(f"usage: {PROG} [CONTROL_DIR]  (default $OVPN_BAN_CONTROL_DIR)", file=sys.stderr)
        return 2
    tool = os.environ.get("OVPN_BAN_TOOL", DEFAULT_TOOL)
    acl_tool = os.environ.get("OVPN_ACL_TOOL", DEFAULT_ACL_TOOL)
    try:
        poll = float(os.environ.get("OVPN_BAN_CONTROL_POLL", POLL_SECONDS))
    except ValueError:
        poll = POLL_SECONDS
    try:
        sweep_every = float(os.environ.get("OVPN_BAN_SWEEP_SECONDS", SWEEP_SECONDS))
    except ValueError:
        sweep_every = SWEEP_SECONDS
    try:
        acl_sync_every = float(os.environ.get("OVPN_ACL_SYNC_SECONDS", ACL_SYNC_SECONDS))
    except ValueError:
        acl_sync_every = ACL_SYNC_SECONDS
    # OVPN_BAN_CONTROL_BANS=false (any case): no ban engine behind this watcher. It then serves the access list actions only: ban and unban are
    # refused and the expiry sweep never runs. Unset or anything else = bans served, exactly as before this switch existed. The periodic
    # sync of the access list does not depend on it.
    bans = os.environ.get("OVPN_BAN_CONTROL_BANS", "true").strip().lower() != "false"
    if not bans:
        sweep_every = 0
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    dfd = open_control_dir(path)
    try:
        recover_interrupted(dfd)
    except OSError as exc:
        log(f"startup recovery failed ({type(exc).__name__})")
    log(f"watching {path} every {poll} s" + (f", access list sync every {acl_sync_every:g} s" if acl_sync_every > 0 else ", no periodic access list sync")
        + ("" if bans else " (access list only: OVPN_BAN_CONTROL_BANS=false, bans refused, no expiry sweep)"))
    # one sweep right at the start: what ran out while no watcher was running is lifted at once, and a rule left by an interrupted ban is
    # adopted or removed
    if bans:
        sweep(tool)
    last_sweep = time.monotonic()
    # the first periodic sync of the access list is one interval after the start, not at the start: configure.sh starts this watcher
    # before "ovpn-acl.sh sync --boot", which clears and rebuilds that state
    acl_worker = AclWorker(dfd, acl_tool, acl_sync_every, poll)
    acl_worker.start()
    while running:
        try:
            acl_jobs = []
            try:
                for name in sorted(n for n in os.listdir(dfd) if n.endswith(".req")):
                    m = REQ_RE.match(name)
                    if m:
                        if handle(dfd, name, m.group(1), tool, acl_tool, bans, acl_jobs):
                            continue  # an access list request: queued for the worker, the next one is looked at in this same poll
                        break  # one ban request per poll
                    drop_unnamed(dfd, name)
            finally:
                if acl_jobs:
                    acl_worker.submit(acl_jobs)  # all of this poll at once, so that they can be coalesced
            expire_results(dfd, time.time())
            if sweep_every > 0 and time.monotonic() - last_sweep >= sweep_every:
                last_sweep = time.monotonic()
                sweep(tool)
        except Exception as exc:  # a bad request or a full disk never stops the watcher
            log(f"error ({type(exc).__name__}), continuing")
        time.sleep(poll)
    acl_worker.stop(ACL_TIMEOUT + 10)  # a run in progress is finished (it is killed after ACL_TIMEOUT), requests not started are answered
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
