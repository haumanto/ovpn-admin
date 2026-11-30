#!/usr/bin/env python3
"""Probe: POST one ccd save to a running ovpn-admin and print the real answer (status, content type, body).
Usage: python3 probes/demo_post.py <port> '<json body>'"""
import sys, urllib.request, urllib.error

port, body = sys.argv[1], sys.argv[2]
req = urllib.request.Request("http://127.0.0.1:%s/api/user/ccd/apply" % port, data=body.encode(), method="POST")
req.add_header("Content-Type", "application/json")
import base64
req.add_header("Authorization", "Basic " + base64.b64encode(b"demo:demo-password").decode())
try:
    r = urllib.request.urlopen(req, timeout=60)
    status, ctype, data = r.status, r.headers.get("Content-Type"), r.read().decode()
except urllib.error.HTTPError as e:
    status, ctype, data = e.code, e.headers.get("Content-Type"), e.read().decode()
print("HTTP %d" % status)
print("Content-Type: %s" % ctype)
print(data)
