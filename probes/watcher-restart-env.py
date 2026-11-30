#!/usr/bin/env python3
"""Runs INSIDE a probe container. usage: watcher-restart-env.py PID KEY=VALUE...
Takes the environment of the running watcher PID (as configure.sh gave it), stops that watcher, and starts a new one with the same
command line and environment plus the KEY=VALUE pairs. Used by the scenario "off-unguarded" of watcher-inner.sh to show what a watcher
WITHOUT the OVPN_BAN_CONTROL_BANS=false switch (the old behaviour: it always serves bans) does when the ban engine is off.
"""
import os
import signal
import subprocess
import sys
import time

pid = int(sys.argv[1])
env = dict(kv.split("=", 1) for kv in open("/proc/%d/environ" % pid).read().split("\0") if "=" in kv)
argv = open("/proc/%d/cmdline" % pid).read().split("\0")[:-1]
for kv in sys.argv[2:]:
    k, v = kv.split("=", 1)
    env[k] = v
os.kill(pid, signal.SIGTERM)
time.sleep(1.5)
log = open("/tmp/unguarded-watcher.log", "w")
child = subprocess.Popen(argv, env=env, stdout=log, stderr=log, start_new_session=True)
time.sleep(1)
print("restarted watcher pid %d: %s with OVPN_BAN_CONTROL_BANS=%s" % (child.pid, " ".join(argv), env.get("OVPN_BAN_CONTROL_BANS")))
