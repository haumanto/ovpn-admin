#!/usr/bin/env python3
"""Run a command, print its exit status and wall time in ms to stdout (the command's own output goes to stderr of this program)."""
import subprocess
import sys
import time

t = time.monotonic()
p = subprocess.run(sys.argv[1:], stdout=sys.stderr, stderr=sys.stderr)
print("exit=%d %d ms" % (p.returncode, (time.monotonic() - t) * 1000))
