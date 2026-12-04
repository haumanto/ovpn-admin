package main

// The openvpn service must run under Docker's init. setup/configure.sh ends in `exec openvpn`, so without `init: true` OpenVPN is PID 1
// of the container and never calls wait(). setup/rehash-probe.sh runs `timeout -s KILL ... openvpn-user rehash-probe` every
// REHASH_PROBE_INTERVAL (60 s); busybox `timeout` forks a watcher that is orphaned when the command ends, is re-parented to PID 1 and
// stays a zombie. That was one permanent zombie per minute on a production host after v0.4.2 (501 after eight hours, check_procs
// CRITICAL, and no pids_limit on the container). `init: true` puts docker-init (tini) at PID 1, which reaps them.
//
// Narrow on purpose: only the openvpn service, only this key. The panel and the proxy do not need it.

import (
	"os"
	"regexp"
	"testing"
)

// a key of the service itself (four spaces of indent), not a comment and not a deeper key
var composeServiceInitTrue = regexp.MustCompile(`(?m)^    init:[ \t]+["']?true["']?[ \t]*(#.*)?$`)

func TestComposeOpenvpnServiceRunsUnderDockerInit(t *testing.T) {
	for _, file := range []string{"docker-compose.yaml", "docker-compose-slave.yaml"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !composeServiceInitTrue.MatchString(composeServiceBlock(t, string(data), "openvpn")) {
			t.Errorf("%s: the openvpn service has no `init: true`. Without it OpenVPN is PID 1 (configure.sh ends in `exec openvpn`) and reaps nothing, "+
				"so the busybox `timeout` in setup/rehash-probe.sh leaves one orphaned child behind per probe: one zombie process per minute, "+
				"forever, until the host runs out of PIDs (found in production after v0.4.2: 501 zombies in eight hours)", file)
		}
	}
}
