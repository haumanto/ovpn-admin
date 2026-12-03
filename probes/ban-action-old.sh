#!/bin/sh
# The old jail start action, exactly as configure.sh wrote it at e26a71b: "teardown || true" then "setup", with the ovpn-ban.sh of that commit
# (/opt/setup-base). The environment of the engine comes from the caller.
bash /opt/setup-base/ovpn-ban.sh teardown || true
bash /opt/setup-base/ovpn-ban.sh setup
