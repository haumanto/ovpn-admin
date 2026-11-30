#!/usr/bin/env python3
"""Probe client for card t_0d2b8b7a: one HTTP request to the panel on 127.0.0.1, prints the real status, content type and body.
usage: shared-control-post.py PORT METHOD PATH [CONTENT-TYPE BODY]      (Basic auth demo / demo-password, throwaway)"""
import base64
import sys
import urllib.error
import urllib.request

port, method, path = sys.argv[1], sys.argv[2], sys.argv[3]
data = sys.argv[5].encode() if len(sys.argv) > 5 else None
req = urllib.request.Request("http://127.0.0.1:%s%s" % (port, path), data=data, method=method)
if len(sys.argv) > 4:
    req.add_header("Content-Type", sys.argv[4])
req.add_header("Authorization", "Basic " + base64.b64encode(b"demo:demo-password").decode())
try:
    r = urllib.request.urlopen(req, timeout=60)
    status, ctype, body = r.status, r.headers.get("Content-Type"), r.read().decode()
except urllib.error.HTTPError as e:
    status, ctype, body = e.code, e.headers.get("Content-Type"), e.read().decode()
except Exception as e:  # not reachable yet
    print("NO ANSWER: %s" % type(e).__name__)
    sys.exit(3)
print("HTTP %d" % status)
print("Content-Type: %s" % ctype)
print(body.strip()[:1500])
