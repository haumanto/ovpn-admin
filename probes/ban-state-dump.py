#!/usr/bin/env python3
"""Print inode, mtime (ns), size and sha256 of the ban engine state files: usage ban-state-dump.py FILE..."""
import hashlib
import os
import sys

for p in sys.argv[1:]:
    try:
        st = os.stat(p)
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
        print("%s inode=%d mtime_ns=%d size=%d sha256=%s" % (p, st.st_ino, st.st_mtime_ns, st.st_size, h))
    except OSError as e:
        print("%s %s" % (p, e.strerror))
