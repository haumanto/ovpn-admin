package main

// The tunnel fence for ports other than the panel's (OVPN_ADMIN_FENCE_EXTRA_PORTS, default empty). The fence drops TCP to the panel
// port that arrives on a tun device; a listener on another port in the same network namespace (the sync proxy on 8443) is otherwise
// reachable by every connected VPN client. Three places have to agree: the compose files (the variable reaches the openvpn service,
// which adds the rules, and the panel service, whose self-test checks them), configure.sh (adds and verifies the rules, refuses a bad
// list), and the self-test (admin_fence names every extra port that has no rule).
//
// configure.sh cannot be started here (root, OpenVPN, fail2ban). The tests therefore RUN THE REAL TEXT of its functions, cut out by their
// own first lines, in bash, against a stand-in iptables that keeps the rules in a file and answers -C, -I and -S the way the real one does.
// The real iptables run is in the handoff of the card (a container with CAP_NET_ADMIN), not in this file.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const fenceExtraEnvName = "OVPN_ADMIN_FENCE_EXTRA_PORTS"

// ---------------------------------------------------------------------------------------------------------------
// compose

func TestFenceExtra_ComposeDefaultIsEmptyOnBothServicesAndTheProxyOverrideSetsTheProxyPort(t *testing.T) {
	base, err := os.ReadFile("docker-compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	over, err := os.ReadFile("docker-compose.sync-proxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// the openvpn service adds the rules, the panel service runs the self-test that checks them: both get the same value
	wantBase := regexp.MustCompile(`(?m)^      ` + fenceExtraEnvName + `: "\$\{` + fenceExtraEnvName + `:-\}"\s*$`)
	wantOver := regexp.MustCompile(`(?m)^      ` + fenceExtraEnvName + `: "8443"\s*$`)
	anyKey := regexp.MustCompile(`(?m)^\s+` + fenceExtraEnvName + `:`)
	for _, service := range []string{"openvpn", "ovpn-admin"} {
		b := composeServiceBlock(t, string(base), service)
		if n := len(anyKey.FindAllString(b, -1)); n != 1 {
			t.Errorf("docker-compose.yaml: service %s names %s %d times, want once", service, fenceExtraEnvName, n)
		}
		if !wantBase.MatchString(b) {
			t.Errorf(`docker-compose.yaml: service %s has no line %s: "${%s:-}" (empty default: an existing install renders and starts as before)`, service, fenceExtraEnvName, fenceExtraEnvName)
		}
		o := composeServiceBlock(t, string(over), service)
		if !wantOver.MatchString(o) {
			t.Errorf(`docker-compose.sync-proxy.yaml: service %s has no line %s: "8443" (a master that runs the proxy gets the fence without knowing the variable)`, service, fenceExtraEnvName)
		}
	}
	// the port the override fences is the port the override publishes
	if !regexp.MustCompile(`(?m)^\s+- "8443:8443"\s*$`).Match(over) {
		t.Error("docker-compose.sync-proxy.yaml no longer publishes 8443: the fenced port and the proxy port have drifted apart")
	}
	// the sync-proxy service is not given the variable: it does not run the fence
	if p := composeServiceBlock(t, string(over), "sync-proxy"); anyKey.MatchString(p) {
		t.Errorf("the sync-proxy service names %s: the fence belongs to the openvpn and panel services", fenceExtraEnvName)
	}
	// no new privilege for the panel container, in either file
	for name, text := range map[string]string{"docker-compose.yaml": string(base), "docker-compose.sync-proxy.yaml": string(over)} {
		b := regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(composeServiceBlock(t, text, "ovpn-admin"), "") // keys only, comments may name them
		if strings.Contains(b, "cap_add") || strings.Contains(b, "NET_ADMIN") || strings.Contains(b, "seccomp") || strings.Contains(b, "privileged") {
			t.Errorf("%s: the ovpn-admin service names cap_add, NET_ADMIN, seccomp or privileged: the panel container must not get CAP_NET_ADMIN", name)
		}
	}
	// the default is empty everywhere else: no port is fenced because of this card on an install without the proxy
	if strings.Contains(string(base), fenceExtraEnvName+`: "8`) {
		t.Error("docker-compose.yaml sets a non-empty list: the new rule must only exist where an operator asked for it")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// configure.sh, the real text

const fenceFakeIptables = `#!/bin/sh
# stand-in: keeps the INPUT rules of this binary name in $FENCE_FAKE_DIR/<name>.rules; answers -C, -I and -S like iptables
name=$(basename "$0")
file="$FENCE_FAKE_DIR/$name.rules"
op=$1
shift
case "$op" in
-C)
  shift # INPUT
  if grep -qxF -- "$*" "$file" 2>/dev/null; then exit 0; fi
  echo "$name: Bad rule (does a matching rule exist in that chain?)." >&2
  exit 1
  ;;
-I)
  shift 2 # INPUT 1
  { echo "$*"; cat "$file" 2>/dev/null; } > "$file.new"
  mv "$file.new" "$file"
  ;;
-S)
  echo "-P INPUT ACCEPT"
  while IFS= read -r l; do echo "-A INPUT $l"; done < "$file" 2>/dev/null
  ;;
esac
exit 0
`

type fenceTestRig struct {
	dir string
}

func newFenceTestRig(t *testing.T) *fenceTestRig {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	r := &fenceTestRig{dir: t.TempDir()}
	for _, n := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(r.dir, n), []byte(fenceFakeIptables), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *fenceTestRig) rules(bin string) []string {
	b, _ := os.ReadFile(filepath.Join(r.dir, bin+".rules"))
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// fenceBlocks is the real text of the list parser and of the three functions, cut out of configure.sh by their first lines.
func fenceBlocks(t *testing.T) (parse, funcs string) {
	t.Helper()
	cfg := filepath.Join("setup", "configure.sh")
	parse = scriptLines(t, cfg, "fence_extra_parse() {", "}")
	funcs = scriptLines(t, cfg, "admin_fence_extra_add() {", "}") +
		scriptLines(t, cfg, "admin_fence_extra_fail() {", "}") +
		scriptLines(t, cfg, "admin_fence_extra_check() {", "}")
	return parse, funcs
}

// runFence runs: the parser on list, then the add function for both binaries (twice, a restart), then the check for both binaries,
// then prints the rules. The calls are the lines configure.sh makes; a refusal of the parser stops the probe as set -e stops the script.
func (r *fenceTestRig) run(t *testing.T, list string, steps ...string) (stdout, stderr string, code int) {
	t.Helper()
	parse, funcs := fenceBlocks(t)
	call := scriptLine(t, filepath.Join("setup", "configure.sh"), `fence_extra_parse "`)
	var sb strings.Builder
	sb.WriteString("set -e\nADMIN_PORT=8080\nIPTABLES_BIN=" + filepath.Join(r.dir, "iptables") + "\nIP6TABLES_BIN=" + filepath.Join(r.dir, "ip6tables") + "\n")
	sb.WriteString(parse + funcs + call + "\n")
	for _, s := range steps {
		sb.WriteString(s + "\n")
	}
	probe := filepath.Join(r.dir, "probe.sh")
	if err := os.WriteFile(probe, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", probe)
	cmd.Env = append(os.Environ(), "FENCE_FAKE_DIR="+r.dir, fenceExtraEnvName+"="+list)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return o.String(), e.String(), code
}

const addBoth = `admin_fence_extra_add "$IPTABLES_BIN"
admin_fence_extra_add "$IP6TABLES_BIN"`

const checkBoth = `admin_fence_extra_check "$IPTABLES_BIN"
admin_fence_extra_check "$IP6TABLES_BIN"`

func TestFenceExtra_ConfigureEmptyListAddsNoRule(t *testing.T) {
	for _, list := range []string{"", "   "} {
		r := newFenceTestRig(t)
		_, stderr, code := r.run(t, list, addBoth, addBoth, checkBoth)
		if code != 0 {
			t.Fatalf("list %q: exit %d: %s", list, code, stderr)
		}
		for _, bin := range []string{"iptables", "ip6tables"} {
			if got := r.rules(bin); len(got) != 0 {
				t.Errorf("list %q: %s has rules %q, want none", list, bin, got)
			}
		}
	}
}

func TestFenceExtra_ConfigureAddsTheRuleForIPv4AndIPv6AndIsRestartSafe(t *testing.T) {
	r := newFenceTestRig(t)
	const rule = "-i tun+ -p tcp --dport 8443 -j DROP"
	// run twice: the second run is a container restart, no duplicate
	_, stderr, code := r.run(t, "8443", addBoth, addBoth, checkBoth)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		got := r.rules(bin)
		if len(got) != 1 || got[0] != rule {
			t.Errorf("%s rules after two runs: %q, want exactly [%q]", bin, got, rule)
		}
	}
	// two ports, whitespace around an entry is not an error
	r = newFenceTestRig(t)
	_, stderr, code = r.run(t, " 8443 , 9443", addBoth, checkBoth)
	if code != 0 {
		t.Fatalf("two ports: exit %d: %s", code, stderr)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if got := strings.Join(r.rules(bin), "|"); got != "-i tun+ -p tcp --dport 9443 -j DROP|-i tun+ -p tcp --dport 8443 -j DROP" {
			t.Errorf("%s rules: %q", bin, got)
		}
	}
}

func TestFenceExtra_ConfigureRefusesABadListAndNamesTheValue(t *testing.T) {
	cases := []struct{ list, named string }{
		{"abc", `"abc"`},
		{"70000", `"70000"`},
		{"8443,,", `"8443,,"`}, // the empty entry: the whole list is named
		{",8443", `",8443"`},
		{"0", `"0"`},
		{"-1", `"-1"`},
		{"08443", `"08443"`},
		{"8443;9443", `"8443;9443"`},
		{"8443,abc", `"abc"`},
		{"8443,8443", `"8443"`},         // duplicate
		{"8443, 8443", `"8443"`},        // duplicate with a blank
		{"8080", `"8080"`},              // the panel port has its own rule
		{"9443,8443,9443", `"9443"`},    // duplicate, not adjacent
		{"65536", `"65536"`},            // one above the range
		{"99999999999999999999", `"99`}, // does not overflow the comparison
	}
	for _, c := range cases {
		t.Run(c.list, func(t *testing.T) {
			r := newFenceTestRig(t)
			stdout, stderr, code := r.run(t, c.list, addBoth, "echo REACHED")
			if code == 0 {
				t.Fatalf("exit 0 for %q; stdout %q", c.list, stdout)
			}
			if !strings.Contains(stderr, "ERROR: "+fenceExtraEnvName) || !strings.Contains(stderr, c.named) {
				t.Errorf("stderr does not start with ERROR: %s and name %s: %q", fenceExtraEnvName, c.named, stderr)
			}
			if strings.Contains(stdout, "REACHED") {
				t.Error("the probe went on after the refusal")
			}
			for _, bin := range []string{"iptables", "ip6tables"} {
				if got := r.rules(bin); len(got) != 0 {
					t.Errorf("%s got rules %q although the list was refused", bin, got)
				}
			}
		})
	}
	// 65535 and 1 are ports
	for _, ok := range []string{"65535", "1", "1,65535"} {
		r := newFenceTestRig(t)
		if _, stderr, code := r.run(t, ok); code != 0 {
			t.Errorf("list %q refused: %s", ok, stderr)
		}
	}
}

func TestFenceExtra_ConfigureStopsWhenAListedPortHasNoRule(t *testing.T) {
	r := newFenceTestRig(t)
	// the check alone, after the rules were added for IPv4 only: IPv6 has none
	_, stderr, code := r.run(t, "8443,9443", `admin_fence_extra_add "$IPTABLES_BIN"`, checkBoth, "echo REACHED")
	if code == 0 || strings.Contains(stderr, "REACHED") {
		t.Fatalf("exit %d, the check passed with no IPv6 rule: %q", code, stderr)
	}
	for _, want := range []string{"ERROR: admin panel fence missing", "ip6tables", "--dport 8443", "Stopping the container"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %q", want, stderr)
		}
	}
	// nothing added and nothing checked is fine only when the list is empty
	r = newFenceTestRig(t)
	if _, stderr, code := r.run(t, "8443", checkBoth); code == 0 {
		t.Errorf("no rule at all and the check passed: %q", stderr)
	}
}

// The call sites inside configure.sh are not cut out by the tests above (they sit in branches that need the whole script): their
// presence, their order and the untouched panel rule are asserted on the text.
func TestFenceExtra_ConfigureCallSitesAndTheUntouchedPanelRule(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("setup", "configure.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	lines := strings.Split(text, "\n")
	idx := func(prefix string) []int {
		var out []int
		for i, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), prefix) {
				out = append(out, i)
			}
		}
		return out
	}
	// the panel rule and its startup check: character for character as before
	for _, want := range []string{
		`ADMIN_FENCE_ARGS=(-i "tun+" -p tcp --dport "${ADMIN_PORT}" -j DROP)`,
		`admin_fence_ok "$IPTABLES_BIN" || admin_fence_fail "$IPTABLES_BIN"`,
		`admin_fence_ok "$IP6TABLES_BIN" || admin_fence_fail "$IP6TABLES_BIN"`,
		`echo "admin panel fence: verified, tcp/${ADMIN_PORT} from tun+ is dropped"`,
		`echo "ERROR: admin panel fence missing: $1 INPUT has no rule \"-i tun+ -p tcp --dport ${ADMIN_PORT} -j DROP\"; VPN clients could reach the admin panel. Stopping the container." >&2`,
	} {
		if n := strings.Count(text, want); n != 1 {
			t.Errorf("the panel fence line changed or moved (%d times): %s", n, want)
		}
	}
	// the list is parsed once, before the first iptables rule of the script changes anything
	parseCall := idx(`fence_extra_parse "`)
	firstIpt := idx(`"$IPTABLES_BIN" -t nat -D POSTROUTING`)
	if len(parseCall) != 1 || len(firstIpt) != 1 || parseCall[0] > firstIpt[0] {
		t.Errorf("the list must be validated once, before the first firewall change: parse calls %v, first rule %v", parseCall, firstIpt)
	}
	// rules: IPv4 once, IPv6 in both IPv6 branches and in the IPv6-off tail; the checks: both families, before exec openvpn
	if got := idx(`admin_fence_extra_add "$IPTABLES_BIN"`); len(got) != 1 {
		t.Errorf("admin_fence_extra_add for IPv4 is called %d times, want once", len(got))
	}
	adds6 := idx(`admin_fence_extra_add "$IP6TABLES_BIN"`)
	if len(adds6) != 3 {
		t.Errorf("admin_fence_extra_add for IPv6 is called %d times, want 3 (two IPv6 branches, the tail of the IPv6-off case)", len(adds6))
	}
	execLine := idx(`exec openvpn "${OPENVPN_ARGS[@]}"`)
	check4 := idx(`admin_fence_extra_check "$IPTABLES_BIN"`)
	check6 := idx(`admin_fence_extra_check "$IP6TABLES_BIN"`)
	if len(execLine) != 1 || len(check4) != 1 || len(check6) != 1 || check4[0] > execLine[0] || check6[0] > execLine[0] {
		t.Errorf("the checks must run once per family before exec openvpn: ipv4 %v ipv6 %v exec %v", check4, check6, execLine)
	}
	// the IPv6 check sits inside the BAN_IPV6 = true branch, next to the panel's
	if len(check6) == 1 && !strings.Contains(strings.Join(lines[check6[0]-2:check6[0]+1], "\n"), `admin_fence_ok "$IP6TABLES_BIN"`) {
		t.Error("the IPv6 check of the extra ports is not next to the panel's IPv6 check")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// the self-test

func TestFenceExtra_ParseListLikeConfigureSh(t *testing.T) {
	ok := map[string]string{"": "", "  ": "", "8443": "8443", " 8443 , 9443": "8443,9443", "1,65535": "1,65535"}
	for in, want := range ok {
		got, err := parseFenceExtraPorts(in, "8080")
		if err != nil || strings.Join(got, ",") != want {
			t.Errorf("%q: %v, %v; want %q", in, got, err, want)
		}
	}
	bad := map[string]string{"abc": `"abc"`, "70000": `"70000"`, "8443,,": `"8443,,"`, "8443,8443": `"8443"`, "8080": `"8080"`, "0": `"0"`, "08443": `"08443"`}
	for in, named := range bad {
		got, err := parseFenceExtraPorts(in, "8080")
		if err == nil || !strings.Contains(err.Error(), named) {
			t.Errorf("%q: %v, %v; want an error naming %s", in, got, err, named)
		}
	}
}

// fenceExtraTools answers the -C of the extra ports from a table and hands everything else to the fixture's tools.
type fenceExtraTools struct {
	base    func(ctx context.Context, name string, args ...string) (string, int, error)
	present map[string]bool // "iptables 8443"
	asked   []string
}

func (f *fenceExtraTools) run(ctx context.Context, name string, args ...string) (string, int, error) {
	if len(args) == 10 && args[0] == "-C" && args[1] == "INPUT" && args[2] == "-i" && args[3] == "tun+" && args[6] == "--dport" && args[8] == "-j" && args[7] != "8080" && (name == "iptables" || name == "ip6tables") {
		f.asked = append(f.asked, name+" "+args[7])
		if f.present[name+" "+args[7]] {
			return "", 0, nil
		}
		return name + ": Bad rule (does a matching rule exist in that chain?).\n", 1, nil
	}
	return f.base(ctx, name, args...)
}

func fenceExtraFixture(t *testing.T, list string, present ...string) (*stFixture, *fenceExtraTools) {
	t.Helper()
	f := newStFixture(t)
	setFlag(t, selfTestFenceExtraPorts, list)
	ft := &fenceExtraTools{base: f.tools.run, present: map[string]bool{}}
	for _, p := range present {
		ft.present[p] = true
	}
	return f, ft
}

func (f *stFixture) reportWith(ft *fenceExtraTools) selfTestReport {
	s := f.st()
	s.run = ft.run
	return s.Run()
}

func TestFenceExtra_SelfTestPassesWhenEveryListedPortHasItsRules(t *testing.T) {
	f, ft := fenceExtraFixture(t, "8443", "iptables 8443", "ip6tables 8443")
	c := expectStatus(t, f.reportWith(ft), "admin_fence", selfTestPass,
		"iptables: INPUT drops tcp/8080 from tun+", // the panel wording, intact
		"iptables: INPUT drops tcp/8443 from tun+", "ip6tables: INPUT drops tcp/8443 from tun+")
	t.Logf("PASS detail: %s", c.Detail)
	if strings.Join(ft.asked, ",") != "iptables 8443,ip6tables 8443" {
		t.Errorf("the firewall was asked %q", ft.asked)
	}
}

func TestFenceExtra_SelfTestFailsNamingTheMissingPort(t *testing.T) {
	for name, present := range map[string][]string{
		"no IPv6 rule": {"iptables 8443"},
		"no IPv4 rule": {"ip6tables 8443"},
		"no rule":      {},
	} {
		t.Run(name, func(t *testing.T) {
			f, ft := fenceExtraFixture(t, "8443", present...)
			r := f.reportWith(ft)
			c := expectStatus(t, r, "admin_fence", selfTestFail, "8443", "no rule", "--dport 8443", "iptables: INPUT drops tcp/8080 from tun+")
			t.Logf("FAIL detail: %s", c.Detail)
			if r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
				t.Errorf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
			}
		})
	}
	// one of two ports missing: only that one is named as missing
	f, ft := fenceExtraFixture(t, "8443,9443", "iptables 8443", "ip6tables 8443", "iptables 9443")
	c := expectStatus(t, f.reportWith(ft), "admin_fence", selfTestFail, "ip6tables: INPUT has no rule \"-i tun+ -p tcp --dport 9443 -j DROP\"")
	if strings.Contains(c.Detail, "no rule \"-i tun+ -p tcp --dport 8443") {
		t.Errorf("a port that has its rules is named as missing: %s", c.Detail)
	}
	// the panel rule missing is still its own failure, with its own wording
	f, ft = fenceExtraFixture(t, "8443", "iptables 8443", "ip6tables 8443")
	f.tools.fence4 = false
	expectStatus(t, f.reportWith(ft), "admin_fence", selfTestFail, `no rule "-i tun+ -p tcp --dport 8080 -j DROP": VPN clients can reach the admin panel`)
}

func TestFenceExtra_SelfTestEmptyListIsExactlyToday(t *testing.T) {
	want := newStFixture(t).report().get(t, "admin_fence")
	for _, list := range []string{"", "  "} {
		f, ft := fenceExtraFixture(t, list)
		got := f.reportWith(ft).get(t, "admin_fence")
		if got.Status != want.Status || got.Detail != want.Detail {
			t.Errorf("list %q changed the check:\n got  %s %s\n want %s %s", list, got.Status, got.Detail, want.Status, want.Detail)
		}
		if len(ft.asked) != 0 {
			t.Errorf("list %q: the firewall was asked about extra ports: %q", list, ft.asked)
		}
	}
}

func TestFenceExtra_SelfTestIPv6OffAsksIPv4Only(t *testing.T) {
	f, ft := fenceExtraFixture(t, "8443", "iptables 8443")
	setNetworks(t, "192.168.100.0/24", "")
	expectStatus(t, f.reportWith(ft), "admin_fence", selfTestPass, "tcp/8443")
	if strings.Join(ft.asked, ",") != "iptables 8443" {
		t.Errorf("IPv6 is off, ip6tables must not be asked: %q", ft.asked)
	}
}

func TestFenceExtra_SelfTestWithoutCapNetAdminIsOneWarnNotAFalseFail(t *testing.T) {
	// the panel container: iptables answers "Permission denied" for every rule, the extra port included
	f := newStFixture(t)
	f.tools.denied = true
	setFlag(t, selfTestFenceExtraPorts, "8443")
	c := expectStatus(t, f.report(), "admin_fence", selfTestWarn, "CAP_NET_ADMIN")
	if strings.Count(c.Detail, "cannot read the firewall") != 1 || strings.Contains(c.Detail, "no rule") {
		t.Errorf("the same warning more than once, or a false claim that a rule is missing: %s", c.Detail)
	}
}

func TestFenceExtra_SelfTestBadListIsFailAndNamesTheValue(t *testing.T) {
	for _, c := range []struct{ list, named string }{{"abc", `"abc"`}, {"70000", `"70000"`}, {"8443,,", `"8443,,"`}, {"8443,8443", `"8443"`}, {"8080", `"8080"`}} {
		f, ft := fenceExtraFixture(t, c.list, "iptables 8443", "ip6tables 8443")
		expectStatus(t, f.reportWith(ft), "admin_fence", selfTestFail, fenceExtraEnvName, c.named)
	}
}
