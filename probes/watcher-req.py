#!/usr/bin/env python3
"""Runs INSIDE a probe container: sends ONE hand-written request to the watcher's queue directory, the way the panel does (a temporary file,
then a rename to <id>.req), waits for <id>.result and prints it.

usage: watcher-req.py CONTROL_DIR ID 'JSON-WITHOUT-ID-KEY'   (the id is added to the JSON; pass {} fields only)
prints:  ANSWER <id> <the result file, verbatim>      or      NO ANSWER <id> after 15 s
"""
import json
import os
import sys
import time

ctl, rid, body = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
body["id"] = rid
tmp = os.path.join(ctl, ".tmp-%s" % rid)
with open(tmp, "w") as fh:
    json.dump(body, fh)
os.rename(tmp, os.path.join(ctl, rid + ".req"))
res = os.path.join(ctl, rid + ".result")
end = time.time() + 15
while time.time() < end:
    if os.path.exists(res):
        time.sleep(0.1)
        print("ANSWER %s %s" % (rid, open(res).read().strip()))
        sys.exit(0)
    time.sleep(0.2)
print("NO ANSWER %s" % rid)
sys.exit(1)
