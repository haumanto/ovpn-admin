package main

// The slave's openvpn container waits for its own panel's first sync (configure.sh) and has to log in to do it: the shipped slave
// compose passes the panel's BASIC_* to the openvpn service (required, no default), and configure.sh removes them from the
// environment before the first child process, so that OpenVPN and its nobody hooks never inherit the panel password.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestSlaveCreds_ComposePassesTheRequiredPanelLoginToTheOpenvpnService(t *testing.T) {
	data, err := os.ReadFile("docker-compose-slave.yaml")
	if err != nil {
		t.Fatal(err)
	}
	block := composeServiceBlock(t, string(data), "openvpn")
	for _, name := range []string{"BASIC_USERNAME", "BASIC_PASSWORD"} {
		want := regexp.MustCompile(`(?m)^      ` + name + `: "\$\{` + name + `:\?set ` + name + `\}"\s*$`)
		if !want.MatchString(block) {
			t.Errorf(`the slave openvpn service has no line %s: "${%s:?set %s}" (required, no default): the wait for the first sync gets 401`, name, name, name)
		}
	}
	// the credentials are the panel's own, never the ones the panel sends to the master
	for _, name := range []string{"OVPN_MASTER_USER", "OVPN_MASTER_PASSWORD", "OVPN_MASTER_TOKEN"} {
		if strings.Contains(block, name+":") {
			t.Errorf("the slave openvpn service names %s: it belongs to the panel service", name)
		}
	}
	// a master never waits: its compose gives the openvpn service no panel login
	master, err := os.ReadFile("docker-compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if mb := composeServiceBlock(t, string(master), "openvpn"); strings.Contains(mb, "BASIC_USERNAME:") || strings.Contains(mb, "BASIC_PASSWORD:") {
		t.Error("the master openvpn service gets BASIC_*: a master never waits for a sync, it needs no panel login")
	}
}

func TestSlaveCreds_ConfigureShDropsThePanelLoginBeforeAnyChildProcessOutsideTheSlaveBranch(t *testing.T) {
	data, err := os.ReadFile("setup/configure.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	unset, firstChild, exec := -1, -1, -1
	for i, l := range lines {
		switch {
		case l == "unset BASIC_USERNAME BASIC_PASSWORD": // column 0: not inside the slave branch or any other block
			if unset >= 0 {
				t.Fatalf("two unset lines (%d and %d)", unset+1, i+1)
			}
			unset = i
		case firstChild < 0 && strings.HasPrefix(l, `tail -n 0 -F "${OPENVPN_LOG}" &`):
			firstChild = i
		case strings.HasPrefix(l, `exec openvpn "${OPENVPN_ARGS[@]}"`):
			exec = i
		}
	}
	if unset < 0 {
		t.Fatal("configure.sh has no top-level line `unset BASIC_USERNAME BASIC_PASSWORD`: the panel password reaches OpenVPN and its hooks")
	}
	if firstChild < 0 || exec < 0 {
		t.Fatalf("the test premise is gone: first child line %d, exec line %d", firstChild+1, exec+1)
	}
	if unset > firstChild || unset > exec {
		t.Errorf("the unset (line %d) comes after the first child process (line %d) or the exec (line %d)", unset+1, firstChild+1, exec+1)
	}
	// the wait still reads the variables (setup/slave-wait.sh, called from configure.sh), and the call sits before the unset
	call := -1
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "slave_wait_first_sync") {
			call = i
		}
	}
	if call < 0 || call > unset {
		t.Errorf("the wait (call at line %d) must come before the unset (line %d)", call+1, unset+1)
	}
	lib, err := os.ReadFile("setup/slave-wait.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lib), `-n "${BASIC_USERNAME:-}"`) {
		t.Error("setup/slave-wait.sh does not use BASIC_USERNAME: the wait would poll without the panel login and get 401")
	}
}
