#!/usr/bin/env python3
# Cut the openvpn.conf and entrypoint.sh blocks of the ConfigMap "openvpn" out of a rendered chart (plain text, no YAML library: the
# blocks are literal "|-" scalars indented by 4 spaces). usage: wiring-extract.py RENDERED.yaml OUTDIR
import os
import sys

src, outdir = sys.argv[1], sys.argv[2]
os.makedirs(outdir, exist_ok=True)
lines = open(src).read().split("\n")
for key in ("openvpn.conf", "entrypoint.sh"):
    start = None
    for i, l in enumerate(lines):
        if l == "  %s: |-" % key:
            start = i + 1
            break
    if start is None:
        sys.exit("no %s block" % key)
    body = []
    for l in lines[start:]:
        if l.startswith("    ") or l == "":
            body.append(l[4:] if l.startswith("    ") else "")
        else:
            break
    while body and body[-1] == "":
        body.pop()
    path = os.path.join(outdir, key)
    open(path, "w").write("\n".join(body) + "\n")
    print("wrote %s (%d lines)" % (path, len(body)))
