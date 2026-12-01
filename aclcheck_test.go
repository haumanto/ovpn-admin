package main

// v0.2.1: the rule script no longer refuses a server because the kernel data path might be active (SB8 measured the kernel path
// and it binds source to session; the device fallback could never pass on a shipped config anyway). This file pins the removal and
// pins that every OTHER reason of check_server still refuses on its own.
//
// It runs the real configuration check of setup/ovpn-acl.sh: the embedded python library is cut out of the script and its `compute`
// entry is run with the same environment run_sync gives it, against a fixture in a temp directory. compute writes acl-capability
// before it looks at the manifest, so no manifest, no iptables and no root are needed. The address plan comes from the real
// setup/ovpn-pool.sh. Skipped when python3 is missing.
//
// OVPN_TEST_ACL_SCRIPT names another copy of the rule script (used once to prove this file is red on the v0.2.0 script, acbedb3).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const aclCheckBaseConf = `verb 3
topology subnet
script-security 2
client-connect /etc/openvpn/scripts/client-connect.sh
client-disconnect /etc/openvpn/scripts/client-disconnect.sh
push "topology subnet"
`

// aclCheckFixture is one variation of the shipped-style files.
type aclCheckFixture struct {
	conf   string // text of the server configuration
	dev    string // the --dev value on the launch line
	ccdArg string // the --client-config-dir value on the launch line ("" = the fixture's own ccd directory)
	server string // "net mask" on the --server launch line
}

func aclScriptPath(t *testing.T) string {
	t.Helper()
	p := os.Getenv("OVPN_TEST_ACL_SCRIPT")
	if p == "" {
		p = filepath.Join("setup", "ovpn-acl.sh")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// aclPylib cuts the embedded python library out of the rule script: the text between PYLIB=' and the closing quote line.
func aclPylib(t *testing.T, script string) string {
	t.Helper()
	b, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "\nPYLIB='\n")
	end := strings.Index(s, "\n'\n\ncommand -v python3")
	if start < 0 || end < 0 || end < start {
		t.Fatalf("%s: cannot find the embedded python library", script)
	}
	return s[start+len("\nPYLIB='") : end+1]
}

// capabilityOf runs the configuration check for the fixture and returns the first line of acl-capability.
func capabilityOf(t *testing.T, f aclCheckFixture) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required to run the rule script's configuration check")
	}
	script := aclScriptPath(t)
	pool, err := filepath.Abs(filepath.Join("setup", "ovpn-pool.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ccd := filepath.Join(dir, "ccd")
	work := filepath.Join(dir, "work")
	for _, d := range []string{ccd, work, filepath.Join(dir, "acl")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf := filepath.Join(dir, "openvpn.conf")
	if err := os.WriteFile(conf, []byte(f.conf), 0o644); err != nil {
		t.Fatal(err)
	}
	poolEnv := append(os.Environ(), "OVPN_SERVER_NET=172.16.100.0", "OVPN_SERVER_MASK=255.255.255.0", "OVPN_SERVER_NET6=", "OVPN_POOL_RANGE=")
	run := func(args ...string) string {
		cmd := exec.Command("sh", append([]string{pool}, args...)...)
		cmd.Env = poolEnv
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("ovpn-pool.sh %v: %v", args, err)
		}
		return string(out)
	}
	if err := os.WriteFile(filepath.Join(work, "plan"), []byte(run("plan")), 0o644); err != nil {
		t.Fatal(err)
	}
	carg := f.ccdArg
	if carg == "" {
		carg = ccd
	}
	srv := f.server
	if srv == "" {
		srv = "172.16.100.0\n255.255.255.0"
	}
	launch := "--config\n/etc/openvpn/openvpn.conf\n--client-config-dir\n" + carg + "\n--dev\n" + f.dev + "\n--server\n" + srv + "\nnopool\n" + run("openvpn-args")
	launchFile := filepath.Join(dir, "acl", "launch")
	if err := os.WriteFile(launchFile, []byte(launch), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-c", aclPylib(t, script), "compute")
	cmd.Env = append(poolEnv, "ACL_DIR="+filepath.Join(dir, "acl"), "ACL_WORK="+work, "ACL_CCD="+ccd, "ACL_CONF="+conf,
		"ACL_LAUNCH="+launchFile, "ACL_PREV_GEN=", "ACL_V6OFF=no", "ACL_BOOT=test")
	// exit 3 ("policy unknown": there is no manifest) is expected and is not the subject; the capability is written before it.
	out, _ := cmd.CombinedOutput()
	b, err := os.ReadFile(filepath.Join(work, "acl-capability"))
	if err != nil {
		t.Fatalf("compute wrote no acl-capability: %v\n%s", err, out)
	}
	return strings.SplitN(string(b), "\n", 2)[0]
}

// TestAclCheck_NoDataPathReason: no disable-dco and a device that is not a plain tun device (no tun_flags: there is no such device in
// this process at all, exactly as at `sync --boot`) must not produce a data-path reason. Fails on the v0.2.0 script, which answered
// "unsupported: the data path is not shown to be user space: set disable-dco".
func TestAclCheck_NoDataPathReason(t *testing.T) {
	for _, dev := range []string{"tun", "tun0", "tun-ovpn-admin-test-nodev"} {
		got := capabilityOf(t, aclCheckFixture{conf: aclCheckBaseConf, dev: dev})
		if got != "ok" {
			t.Errorf("dev %q, no disable-dco: capability = %q, want ok", dev, got)
		}
		if strings.Contains(got, "disable-dco") || strings.Contains(got, "data path") {
			t.Errorf("dev %q: a data-path reason is still published: %q", dev, got)
		}
	}
	// the option itself is harmless and stays accepted
	if got := capabilityOf(t, aclCheckFixture{conf: aclCheckBaseConf + "disable-dco\n", dev: "tun0"}); got != "ok" {
		t.Errorf("with disable-dco: capability = %q, want ok", got)
	}
}

// TestAclCheck_OtherReasonsStillRefuse: each remaining reason refuses on its own, with disable-dco absent, and the answer names that
// reason and no data-path reason.
func TestAclCheck_OtherReasonsStillRefuse(t *testing.T) {
	noLine := func(prefix string) string {
		var out []string
		for _, l := range strings.Split(aclCheckBaseConf, "\n") {
			if !strings.HasPrefix(l, prefix) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	cases := []struct {
		name string
		f    aclCheckFixture
		want string
	}{
		{"client-to-client", aclCheckFixture{conf: aclCheckBaseConf + "client-to-client\n", dev: "tun0"}, "client-to-client is set"},
		{"topology", aclCheckFixture{conf: noLine("topology"), dev: "tun0"}, "topology subnet is not set"},
		{"script-security", aclCheckFixture{conf: strings.Replace(aclCheckBaseConf, "script-security 2", "script-security 1", 1), dev: "tun0"}, "script-security is not 2 or higher"},
		{"no connect hook", aclCheckFixture{conf: noLine("client-connect"), dev: "tun0"}, "no client-connect line names the connect hook"},
		{"other connect hook", aclCheckFixture{conf: strings.Replace(aclCheckBaseConf, "client-connect /etc/openvpn/scripts/client-connect.sh", "client-connect /tmp/other.sh", 1), dev: "tun0"}, "client-connect names"},
		{"other ccd directory", aclCheckFixture{conf: aclCheckBaseConf, dev: "tun0", ccdArg: "/etc/other-ccd"}, "client-config-dir is not the directory this script reads"},
		{"pool disagrees", aclCheckFixture{conf: aclCheckBaseConf, dev: "tun0", server: "172.16.200.0\n255.255.255.0"}, "the automatic pool differs from the address plan"},
		{"dev tap", aclCheckFixture{conf: aclCheckBaseConf, dev: "tap0"}, "the device is tap, not tun"},
	}
	for _, c := range cases {
		got := capabilityOf(t, c.f)
		if !strings.HasPrefix(got, "unsupported: ") || !strings.Contains(got, c.want) {
			t.Errorf("%s: capability = %q, want unsupported naming %q", c.name, got, c.want)
		}
		if strings.Contains(got, "disable-dco") || strings.Contains(got, "data path") {
			t.Errorf("%s: a data-path reason is published: %q", c.name, got)
		}
	}
}
