#!/usr/bin/env python3
"""Count PASS/FAIL/SKIP (top level and with subtests) in two `go test -v` outputs and list what passed in the baseline and not in the final run."""
import re, sys

def read(p):
    top, allr = {}, {}
    for line in open(p, errors="replace"):
        m = re.match(r"^(\s*)--- (PASS|FAIL|SKIP): (\S+)", line)
        if m:
            allr[m.group(3)] = m.group(2)
            if not m.group(1):
                top[m.group(3)] = m.group(2)
    return top, allr

def counts(d):
    out = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for v in d.values():
        out[v] += 1
    return out

bt, ba = read(sys.argv[1])
ft, fa = read(sys.argv[2])
print("baseline  top level %s   with subtests %s" % (counts(bt), counts(ba)))
print("final     top level %s   with subtests %s" % (counts(ft), counts(fa)))
lost = sorted(n for n, v in ba.items() if v == "PASS" and fa.get(n) != "PASS")
print("passed in the baseline and not in the final run: %d %s" % (len(lost), lost[:10]))
new = sorted(n for n in ft if n not in bt)
print("new top-level tests: %d" % len(new))
for n in new:
    print("  %s %s" % (ft[n], n))
