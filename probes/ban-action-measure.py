#!/usr/bin/env python3
"""Measure what an action start does to live enforcement. Runs INSIDE the disposable container.

usage: ban-action-measure.py LABEL EXPECTED_IPS_FILE REPS CMD [ARG...]

For each of REPS repetitions: a sampler thread takes COMPLETE firewall listings in a loop (one "iptables -w 5 -S" call each, the
whole ruleset; every snapshot is bracketed by a monotonic clock read before the call (t0) and after it (t1)). After a short lead-in the
command (the action start under test) runs once, bracketed by ta0/ta1; sampling goes on for a short tail. Every snapshot counts:
  ndrop = how many of the EXPECTED addresses have their "-A OVPN_BAN -s IP -j DROP" rule in it
  jump  = the INPUT jump "-j OVPN_BAN" for the listener is present
  rows  = rows of the ban list file at that moment (read right after the listing; the list is replaced atomically)
A snapshot is FULL when jump is present and ndrop == len(expected). Per repetition it prints the numbers; at the end the totals.

Suspension bounds (from complete listings only): a run of consecutive non-full snapshots is bracketed
  min = t0 of the LAST non-full snapshot - t1 of the FIRST non-full snapshot of the run (listings that really saw the gap),
  max = t1 of the first full snapshot after the run - t0 of the last full snapshot before it (it cannot be longer than this).
"""
import os
import subprocess
import sys
import threading
import time

BAN_LIST = os.environ.get("OVPN_BAN_STATE", "/var/lib/ovpn-admin/bans.tsv")
CHAIN = "OVPN_BAN"
IPT = os.environ.get("OVPN_IPTABLES_BIN", "iptables")


def listing():
    p = subprocess.run([IPT, "-w", "5", "-S"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p.returncode, p.stdout


def rows():
    try:
        with open(BAN_LIST) as f:
            return sum(1 for ln in f if ln.strip())
    except OSError:
        return -1


def sampler(expected, snaps, stop):
    while not stop.is_set():
        t0 = time.monotonic()
        rc, out = listing()
        t1 = time.monotonic()
        if rc != 0:
            snaps.append((t0, t1, -1, False, rows()))
            continue
        drops = set()
        jump = False
        for ln in out.splitlines():
            w = ln.split()
            if len(w) == 6 and w[0] == "-A" and w[1] == CHAIN and w[2] == "-s" and w[4] == "-j" and w[5] == "DROP":
                drops.add(w[3].split("/")[0])
            elif len(w) >= 4 and w[0] == "-A" and w[1] == "INPUT" and w[-2] == "-j" and w[-1] == CHAIN:
                jump = True
        snaps.append((t0, t1, len(drops & expected), jump, rows()))


def bounds(snaps, want):
    """(count of runs, longest min, longest max) of consecutive non-full snapshots"""
    runs = []
    i = 0
    n = len(snaps)
    while i < n:
        if snaps[i][2] == want and snaps[i][3]:
            i += 1
            continue
        j = i
        while j + 1 < n and not (snaps[j + 1][2] == want and snaps[j + 1][3]):
            j += 1
        lo = max(0.0, snaps[j][0] - snaps[i][1])
        before = snaps[i - 1][0] if i > 0 else snaps[i][0]
        after = snaps[j + 1][1] if j + 1 < n else snaps[j][1]
        runs.append((lo, after - before))
        i = j + 1
    return runs


def main():
    label, expfile, reps = sys.argv[1], sys.argv[2], int(sys.argv[3])
    cmd = sys.argv[4:]
    expected = set(l.strip() for l in open(expfile) if l.strip())
    want = len(expected)
    tot = dict(snaps=0, notfull=0, nine=0, nojump=0, minnd=want, longest_min=0.0, longest_max=0.0, listmismatch=0, rc_bad=0)
    for rep in range(1, reps + 1):
        snaps = []
        stop = threading.Event()
        th = threading.Thread(target=sampler, args=(expected, snaps, stop))
        th.start()
        time.sleep(0.4)
        ta0 = time.monotonic()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ta1 = time.monotonic()
        time.sleep(0.4)
        stop.set()
        th.join()
        base = snaps[0][0]
        during = [s for s in snaps if s[1] >= ta0 and s[0] <= ta1]
        notfull = [s for s in during if not (s[2] == want and s[3])]
        nine = [s for s in during if s[2] == want - 1 and s[3]]
        nojump = [s for s in during if not s[3]]
        mism = [s for s in during if s[4] == want and s[2] < want]
        runs = bounds(snaps, want)
        lmin = max([r[0] for r in runs], default=0.0)
        lmax = max([r[1] for r in runs], default=0.0)
        minnd = min([s[2] for s in during], default=want)
        print("%s rep %d: action exit=%d wall=%.0f ms [%.3f..%.3f s]; snapshots during action=%d (all=%d); NOT FULL=%d; "
              "exactly %d-of-%d with jump=%d; no jump=%d; list shows %d rows with a partial firewall=%d; fewest DROP rules seen=%d; "
              "suspension runs=%d longest: min %.0f ms, max %.0f ms"
              % (label, rep, p.returncode, (ta1 - ta0) * 1000, ta0 - base, ta1 - base, len(during), len(snaps), len(notfull),
                 want - 1, want, len(nine), len(nojump), want, len(mism), minnd, len(runs), lmin * 1000, lmax * 1000))
        if p.returncode != 0:
            tot["rc_bad"] += 1
            print("   action stderr tail: " + " | ".join(p.stderr.strip().splitlines()[-3:]))
        tot["snaps"] += len(during)
        tot["notfull"] += len(notfull)
        tot["nine"] += len(nine)
        tot["nojump"] += len(nojump)
        tot["minnd"] = min(tot["minnd"], minnd)
        tot["longest_min"] = max(tot["longest_min"], lmin)
        tot["longest_max"] = max(tot["longest_max"], lmax)
        tot["listmismatch"] += len(mism)
        time.sleep(0.3)
    print("%s TOTAL over %d reps: snapshots during the action=%d, NOT FULL=%d (nine-of-ten with jump=%d, jump missing=%d), "
          "fewest DROP rules ever seen=%d of %d, list-full-but-firewall-partial=%d, longest suspension: min %.0f ms, max %.0f ms, "
          "action failures=%d"
          % (label, reps, tot["snaps"], tot["notfull"], tot["nine"], tot["nojump"], tot["minnd"], want, tot["listmismatch"],
             tot["longest_min"] * 1000, tot["longest_max"] * 1000, tot["rc_bad"]))


main()
