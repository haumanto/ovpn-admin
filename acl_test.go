package main

// Tests of the v0.2.0 access list, panel half. The row ids of SPEC.md section 9 (G1 to G18) are in the test names.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// useAddressPlan makes the plan of the current networks the panel's plan for the duration of a test.
func useAddressPlan(t *testing.T, poolRange string) *addressPlan {
	t.Helper()
	p, err := computeAddressPlan(ovpnNetworkV4, ovpnNetworkV6, poolRange)
	if err != nil {
		t.Fatal(err)
	}
	old := currentAddrPlan
	currentAddrPlan = p
	t.Cleanup(func() { currentAddrPlan = old })
	return p
}

// setupACLTest: 172.16.100.0/24 (automatic .2 to .191, fixed .192 to .254), optionally fd00:16:100::/64 (automatic
// ::1000 to ::10bd), users alice, bob, carol and dots.user, an empty ccd directory, an empty state directory.
func setupACLTest(t *testing.T, ipv6 bool) string {
	t.Helper()
	v6 := ""
	if ipv6 {
		v6 = "fd00:16:100::/64"
	}
	setNetworks(t, "172.16.100.0/24", v6)
	setupUsers(t, "alice", "bob", "carol", "dots.user")
	dir := setupCcdDir(t, nil)
	setFlag(t, stateDir, t.TempDir())
	publishMatchingServerPlan(t, useAddressPlan(t, ""))
	return dir
}

// publishMatchingServerPlan makes the VPN server answer like a live one that runs exactly the panel's plan: capability ok,
// a fresh plan file with launch=agree and the same boot id.
func publishMatchingServerPlan(t *testing.T, p *addressPlan) {
	t.Helper()
	writeControlFile(t, "acl-capability", "ok\nboot=B1\n")
	writeControlFile(t, addressPlanFileName, planFileText(p, "B1", "agree"))
}

const (
	aclAddr4 = "172.16.100.200"
	aclAddr6 = "fd00:16:100::2000"
)

func mustCcd(t *testing.T, js string) Ccd {
	t.Helper()
	var c Ccd
	if err := json.Unmarshal([]byte(js), &c); err != nil {
		t.Fatalf("bad test json %s: %v", js, err)
	}
	return c
}

func saveJSON(t *testing.T, js string) (int, string) {
	t.Helper()
	return (&OvpnAdmin{}).modifyCcdStatus(mustCcd(t, js))
}

func mustSave(t *testing.T, js string) string {
	t.Helper()
	status, msg := saveJSON(t, js)
	if status != http.StatusOK {
		t.Fatalf("save %s = %d %q, want 200", js, status, msg)
	}
	return msg
}

func readT(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func writeControlFile(t *testing.T, name, content string) {
	t.Helper()
	dir := banControlDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func aliceJSON(extra string) string {
	return `{"User":"alice","ClientAddress":"` + aclAddr4 + `","ClientAddressIPv6":"` + aclAddr6 + `"` + extra + `}`
}

func listLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, aclMarker) {
			out = append(out, l)
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------
// G1 to G5: storage

func TestG1_SaveAListAndReadItBack(t *testing.T) {
	setupACLTest(t, true)
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24","Description":"build servers"},{"Network":"fd00:5::/64"},{"Network":"192.0.2.7","Description":"  host  "}]`))

	got, err := (&OvpnAdmin{}).getCcd("alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessList == nil {
		t.Fatal("AccessList is nil")
	}
	want := []ccdAccessEntry{
		{Network: "10.0.5.0/24", Description: "build servers"},
		{Network: "fd00:5::/64"},
		{Network: "192.0.2.7/32", Description: "host"}, // a single address is stored as /32, the text is trimmed
	}
	if len(*got.AccessList) != len(want) {
		t.Fatalf("AccessList = %+v, want %+v", *got.AccessList, want)
	}
	for i := range want {
		if (*got.AccessList)[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v (canonical form, order kept)", i, (*got.AccessList)[i], want[i])
		}
	}
	if got.ClientAddress != aclAddr4 || got.ClientAddressIPv6 != aclAddr6 {
		t.Errorf("addresses = %q %q", got.ClientAddress, got.ClientAddressIPv6)
	}
}

func TestG2_RenderedFileKeepsTheTemplateAndAppendsTheList(t *testing.T) {
	dir := setupACLTest(t, true)
	js := aliceJSON(`,"CustomRoutes":[{"Address":"10.1.0.0","Mask":"255.255.0.0","Description":"lan"}],"AccessList":[{"Network":"10.0.5.0/24","Description":"build servers"},{"Network":"fd00:5::/64"}]`)
	mustSave(t, js)

	c := mustCcd(t, js)
	norm, err := validateCcd(c)
	if err != nil {
		t.Fatal(err)
	}
	template, err := renderCcd(norm)
	if err != nil {
		t.Fatal(err)
	}
	want := "ifconfig-push 172.16.100.200 255.255.255.0\n" +
		"ifconfig-ipv6-push fd00:16:100::2000/64\n" +
		"push \"route 10.1.0.0 255.255.0.0\" # lan\n" +
		"# ovpn-admin-acl allow 10.0.5.0/24 # build servers\n" +
		"# ovpn-admin-acl allow fd00:5::/64\n"
	got := readT(t, filepath.Join(dir, "alice"))
	if got != want {
		t.Errorf("file =\n%q\nwant\n%q", got, want)
	}
	if !strings.HasPrefix(got, template) {
		t.Errorf("the rendered template %q is not the start of the file %q", template, got)
	}
	if strings.Contains(template, aclMarker) {
		t.Error("the template output holds list lines; the code must append them")
	}
}

func TestG3_CustomTemplateWithoutListSupportStillKeepsTheList(t *testing.T) {
	dir := setupACLTest(t, false)
	tpl := filepath.Join(t.TempDir(), "custom.tpl")
	if err := os.WriteFile(tpl, []byte("custom {{ .ClientAddress }}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	setFlag(t, ccdTemplatePath, tpl)

	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24","Description":"x"}]}`)
	want := "custom 172.16.100.200\n# ovpn-admin-acl allow 10.0.5.0/24 # x\n"
	if got := readT(t, filepath.Join(dir, "alice")); got != want {
		t.Errorf("file = %q, want %q", got, want)
	}
	got, err := (&OvpnAdmin{}).getCcd("alice")
	if err != nil || got.AccessList == nil || len(*got.AccessList) != 1 || (*got.AccessList)[0].Network != "10.0.5.0/24" {
		t.Errorf("getCcd() = %+v, %v; the list must read back", got, err)
	}
	// a save that leaves the list out keeps it through a template that knows nothing about it
	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)
	if got := readT(t, filepath.Join(dir, "alice")); got != want {
		t.Errorf("file after a save without AccessList = %q, want %q", got, want)
	}
}

func TestG4_AccessListAbsentOrNullLeavesTheListAlone(t *testing.T) {
	dir := setupACLTest(t, true)
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24","Description":"build servers"},{"Network":"fd00:5::/64"}]`))
	before := listLines(readT(t, filepath.Join(dir, "alice")))
	if len(before) != 2 {
		t.Fatalf("setup: %v", before)
	}

	for name, extra := range map[string]string{
		"absent": `,"CustomRoutes":[{"Address":"10.9.0.0","Mask":"255.255.0.0","Description":"lan"}]`,
		"null":   `,"AccessList":null,"CustomRoutes":[{"Address":"10.8.0.0","Mask":"255.255.0.0","Description":"lan"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			mustSave(t, aliceJSON(extra))
			text := readT(t, filepath.Join(dir, "alice"))
			after := listLines(text)
			if strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("list lines changed: %v, want %v", after, before)
			}
			if !strings.Contains(text, `push "route 10.`) {
				t.Errorf("the route of the save is missing: %q", text)
			}
		})
	}
}

func TestG5_EmptyArrayRemovesTheList(t *testing.T) {
	dir := setupACLTest(t, true)
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24"}]`))
	if len(listLines(readT(t, filepath.Join(dir, "alice")))) != 1 {
		t.Fatal("setup")
	}
	mustSave(t, aliceJSON(`,"AccessList":[]`))
	text := readT(t, filepath.Join(dir, "alice"))
	if len(listLines(text)) != 0 {
		t.Errorf("list lines are still there: %q", text)
	}
	if want := "ifconfig-push 172.16.100.200 255.255.255.0\nifconfig-ipv6-push fd00:16:100::2000/64\n"; text != want {
		t.Errorf("file = %q, want %q", text, want)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// G6: V1 to V9 and V12 (V10 is FA1 to FA4, in addrplan_test.go): 422 and the exact message

func TestG6_ValidationMessages(t *testing.T) {
	list := func(entries string) string { return aliceJSON(`,"AccessList":[` + entries + `]`) }
	var many []string
	for i := 0; i < 65; i++ {
		many = append(many, `{"Network":"10.`+itoa(i)+`.0.0/16"}`)
	}
	long := strings.Repeat("x", 121)

	cases := []struct {
		id    string
		ipv6  bool
		json  string
		want  string
		setup func(t *testing.T)
	}{
		{id: "V1 not a network", ipv6: true, json: list(`{"Network":"not-an-ip"}`),
			want: `AccessList.Network "not-an-ip" must be an IPv4 or IPv6 network in CIDR notation or a single address`},
		{id: "V1 empty", ipv6: true, json: list(`{"Network":""}`),
			want: `AccessList.Network "" must be an IPv4 or IPv6 network in CIDR notation or a single address`},
		{id: "V1 netmask form", ipv6: true, json: list(`{"Network":"10.0.0.0/255.255.255.0"}`),
			want: `AccessList.Network "10.0.0.0/255.255.255.0" must be an IPv4 or IPv6 network in CIDR notation or a single address`},
		{id: "V1 zone", ipv6: true, json: list(`{"Network":"fe80::1%eth0"}`),
			want: `AccessList.Network "fe80::1%eth0" must be an IPv4 or IPv6 network in CIDR notation or a single address`},
		{id: "V1 IPv4-mapped IPv6", ipv6: true, json: list(`{"Network":"::ffff:10.0.0.1"}`),
			want: `AccessList.Network "::ffff:10.0.0.1" must be an IPv4 or IPv6 network in CIDR notation or a single address`},
		{id: "V1 IPv4-mapped IPv6 network", ipv6: true, json: list(`{"Network":"::ffff:10.0.0.0/104"}`),
			want: `AccessList.Network "::ffff:10.0.0.0/104" must be an IPv4 or IPv6 network in CIDR notation or a single address`},
		{id: "V2 host bits", ipv6: true, json: list(`{"Network":"10.0.5.1/24"}`),
			want: `AccessList.Network "10.0.5.1/24" has host bits set (did you mean 10.0.5.0/24?)`},
		{id: "V2 host bits IPv6", ipv6: true, json: list(`{"Network":"fd00:5::1/64"}`),
			want: `AccessList.Network "fd00:5::1/64" has host bits set (did you mean fd00:5::/64?)`},
		{id: "V3 prefix 0", ipv6: true, json: list(`{"Network":"0.0.0.0/0"}`),
			want: `AccessList.Network "0.0.0.0/0" would allow everything. Remove the access list instead`},
		{id: "V3 prefix 0 IPv6", ipv6: true, json: list(`{"Network":"::/0"}`),
			want: `AccessList.Network "::/0" would allow everything. Remove the access list instead`},
		{id: "V4 twice", ipv6: true, json: list(`{"Network":"10.0.5.0/24"},{"Network":"10.0.5.0/24"}`),
			want: `AccessList.Network "10.0.5.0/24" is listed twice`},
		{id: "V4 twice after normalising", ipv6: true, json: list(`{"Network":"10.0.5.7"},{"Network":"10.0.5.7/32"}`),
			want: `AccessList.Network "10.0.5.7/32" is listed twice`},
		{id: "V5 more than 64", ipv6: true, json: list(strings.Join(many, ",")),
			want: `AccessList may hold at most 64 networks`},
		{id: "V6 line break", ipv6: true, json: list(`{"Network":"10.0.5.0/24","Description":"a\nb"}`),
			want: `AccessList.Description for "10.0.5.0/24" must be one line of at most 120 characters`},
		{id: "V6 control character", ipv6: true, json: list(`{"Network":"10.0.5.0/24","Description":"a\u0007b"}`),
			want: `AccessList.Description for "10.0.5.0/24" must be one line of at most 120 characters`},
		{id: "V6 trailing line break", ipv6: true, json: list(`{"Network":"10.0.5.0/24","Description":"abc\n"}`),
			want: `AccessList.Description for "10.0.5.0/24" must be one line of at most 120 characters`},
		{id: "V6 longer than 120", ipv6: true, json: list(`{"Network":"10.0.5.0/24","Description":"` + long + `"}`),
			want: `AccessList.Description for "10.0.5.0/24" must be one line of at most 120 characters`},
		{id: "V7 IPv6 entry, no IPv6 pool", ipv6: false, json: `{"User":"alice","ClientAddress":"` + aclAddr4 + `","AccessList":[{"Network":"fd00:5::/64"}]}`,
			want: `AccessList.Network "fd00:5::/64": IPv6 is not enabled on this server`},
		{id: "V8 list and dynamic IPv4", ipv6: true, json: `{"User":"alice","ClientAddress":"dynamic","ClientAddressIPv6":"` + aclAddr6 + `","AccessList":[{"Network":"10.0.5.0/24"}]}`,
			want: `An access list needs a static IPv4 address. Set ClientAddress or remove the access list`},
		{id: "V9 list, IPv6 pool, dynamic IPv6", ipv6: true, json: `{"User":"alice","ClientAddress":"` + aclAddr4 + `","ClientAddressIPv6":"dynamic","AccessList":[{"Network":"10.0.5.0/24"}]}`,
			want: `An access list needs a static IPv6 address on this server. Set ClientAddressIPv6 or remove the access list`},
		{id: "V12 server cannot enforce lists", ipv6: true, json: list(`{"Network":"10.0.5.0/24"}`),
			want: `Access lists cannot be enforced on this server: the kernel data path is active, add disable-dco. Nothing was changed`,
			setup: func(t *testing.T) {
				writeControlFile(t, "acl-capability", "unsupported: the kernel data path is active, add disable-dco\nboot=abc\n")
			}},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			dir := setupACLTest(t, tc.ipv6)
			if tc.setup != nil {
				tc.setup(t)
			}
			status, msg := saveJSON(t, tc.json)
			if status != http.StatusUnprocessableEntity || msg != tc.want {
				t.Errorf("save = %d %q\nwant   422 %q", status, msg, tc.want)
			}
			if names := dirNames(t, dir); len(names) != 0 {
				t.Errorf("a refused save left files behind: %v", names)
			}
		})
	}
}

func TestG6_V12DoesNotRefuseWhenTheServerIsOkOrSilent(t *testing.T) {
	setupACLTest(t, true)
	// no capability file: not "unsupported" (the spec refuses only on "unsupported")
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24"}]`))
	writeControlFile(t, "acl-capability", "ok\nboot=abc\n")
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.6.0/24"}]`))
	// a capability file that is there and not understood is not "ok": closed
	writeControlFile(t, "acl-capability", "gibberish\n")
	status, msg := saveJSON(t, aliceJSON(`,"AccessList":[{"Network":"10.0.7.0/24"}]`))
	if status != http.StatusUnprocessableEntity || !strings.HasPrefix(msg, "Access lists cannot be enforced on this server: ") {
		t.Errorf("save with a garbled capability file = %d %q", status, msg)
	}
	// removing the list is always allowed
	mustSave(t, aliceJSON(`,"AccessList":[]`))
}

func TestG7_ListThenDynamicIsRefusedAndTheFileIsUnchanged(t *testing.T) {
	dir := setupACLTest(t, true)
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24"}]`))
	before := readT(t, filepath.Join(dir, "alice"))
	manifest := readT(t, filepath.Join(dir, aclManifestName))

	// the request leaves the list out: validation runs on the whole object, the stored list counts
	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"dynamic","ClientAddressIPv6":"`+aclAddr6+`"}`)
	if status != 422 || msg != `An access list needs a static IPv4 address. Set ClientAddress or remove the access list` {
		t.Errorf("save = %d %q", status, msg)
	}
	status, msg = saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","ClientAddressIPv6":"dynamic"}`)
	if status != 422 || msg != `An access list needs a static IPv6 address on this server. Set ClientAddressIPv6 or remove the access list` {
		t.Errorf("save = %d %q", status, msg)
	}
	if got := readT(t, filepath.Join(dir, "alice")); got != before {
		t.Errorf("file changed: %q", got)
	}
	if got := readT(t, filepath.Join(dir, aclManifestName)); got != manifest {
		t.Error("manifest changed")
	}
	// removing the list and going dynamic in one save is allowed, and asked for
	mustSave(t, `{"User":"alice","ClientAddress":"dynamic","ClientAddressIPv6":"dynamic","AccessList":[]}`)
}

// ---------------------------------------------------------------------------------------------------------------
// G8 (the part that can run here): a Kubernetes round trip with the fake API server

func TestG8_KubernetesRoundTripOfAList(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice")
	client, dir := setupKubeTest(t, clientSecret("openvpn-pki-1", "alice", nil, false))
	setFlag(t, stateDir, t.TempDir())
	publishMatchingServerPlan(t, useAddressPlan(t, ""))

	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24","Description":"build"}]}`)
	got, err := (&OvpnAdmin{}).getCcd("alice")
	if err != nil || got.AccessList == nil || len(*got.AccessList) != 1 || (*got.AccessList)[0].Description != "build" {
		t.Fatalf("getCcd() = %+v, %v", got, err)
	}
	onDisk := readT(t, filepath.Join(dir, "alice"))
	if !strings.Contains(onDisk, "# ovpn-admin-acl allow 10.0.5.0/24 # build\n") {
		t.Errorf("ccd file on disk = %q", onDisk)
	}
	m, _, _, merr := readManifestFile()
	if merr != nil || len(m.Entries) != 1 || m.Entries[0].Name != "alice" {
		t.Errorf("manifest = %+v, %v", m, merr)
	}
	_ = client
}

// ---------------------------------------------------------------------------------------------------------------
// G10: the ccd write is atomic

func TestG10_ReaderNeverSeesAnEmptyOrPartialFile(t *testing.T) {
	dir := setupACLTest(t, false)
	path := filepath.Join(dir, "alice")
	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)

	var stop atomic.Bool
	var reads, bad atomic.Int64
	var firstBad atomic.Value
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				data, err := os.ReadFile(path)
				reads.Add(1)
				text := string(data)
				if err != nil || len(data) == 0 || !strings.HasPrefix(text, "ifconfig-push 172.16.100.200 255.255.255.0\n") || !strings.HasSuffix(text, "\n") {
					bad.Add(1)
					firstBad.CompareAndSwap(nil, text)
				}
			}
		}()
	}

	for i := 0; i < 200; i++ {
		entries := `{"Network":"10.0.5.0/24","Description":"build servers"}`
		if i%2 == 1 {
			var more []string
			for j := 0; j < 40; j++ {
				more = append(more, `{"Network":"10.`+itoa(j)+`.0.0/16","Description":"a longer description so that the file is much bigger than the other one"}`)
			}
			entries = strings.Join(more, ",")
		}
		js := `{"User":"alice","ClientAddress":"` + aclAddr4 + `","CustomRoutes":[{"Address":"10.1.` + itoa(i%250) + `.0","Mask":"255.255.255.0","Description":"r"}],"AccessList":[` + entries + `]}`
		if status, msg := saveJSON(t, js); status != 200 {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("rewrite %d = %d %q", i, status, msg)
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("%d reads during 200 rewrites, %d bad", reads.Load(), bad.Load())
	if bad.Load() != 0 {
		t.Errorf("a reader saw an empty or partial file %d times, first: %v", bad.Load(), firstBad.Load())
	}
	if reads.Load() == 0 {
		t.Error("the readers never ran")
	}
	for _, n := range dirNames(t, dir) {
		if strings.HasPrefix(n, aclTmpPrefix) {
			t.Errorf("temporary file left behind: %s", n)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// G11 to G15: reading

func TestG11_V01xFileParsesAsTodayAndTheListIsAnEmptyArray(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "fd00:16:100::/64")
	setupUsers(t, "alice")
	setupCcdDir(t, map[string]string{"alice": "ifconfig-push 172.16.100.50 255.255.255.0\nifconfig-ipv6-push fd00:16:100::50/64\npush \"route 10.0.0.0 255.0.0.0\" # lan\n"})

	got, err := (&OvpnAdmin{}).getCcd("alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientAddress != "172.16.100.50" || got.ClientAddressIPv6 != "fd00:16:100::50" || len(got.CustomRoutes) != 1 {
		t.Errorf("getCcd() = %+v", got)
	}
	if got.AccessList == nil || len(*got.AccessList) != 0 {
		t.Errorf("AccessList = %v, want an empty array", got.AccessList)
	}

	// over the wire: always an array, never null and never absent
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).userShowCcdHandler(rec, httptest.NewRequest(http.MethodGet, "/api/user/ccd?username=alice", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"AccessList":[]`) {
		t.Errorf("GET api/user/ccd = %d %s", rec.Code, rec.Body.String())
	}
}

func TestG12_UnreadableOldCcdIsA503AndNothingChanges(t *testing.T) {
	dir := setupACLTest(t, false)
	// a directory where the file should be: the lookup answers with an error, not with "absent"
	if err := os.Mkdir(filepath.Join(dir, "alice"), 0755); err != nil {
		t.Fatal(err)
	}
	before := dirNames(t, dir)

	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"dynamic"}`)
	if status != http.StatusServiceUnavailable || msg != "Cannot read the current settings of alice. Nothing was changed." {
		t.Errorf("save = %d %q", status, msg)
	}
	fi, err := os.Lstat(filepath.Join(dir, "alice"))
	if err != nil || !fi.IsDir() {
		t.Errorf("the path was changed: %v %v", fi, err)
	}
	if after := dirNames(t, dir); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("directory changed: %v, was %v (no manifest may be written)", after, before)
	}
	if _, err := os.Stat(filepath.Join(dir, aclManifestName)); err == nil {
		t.Error("a manifest was written")
	}
	// nothing was queued: the queue directory holds the two files the test put there and no request
	if names := dirNames(t, banControlDir()); strings.Join(names, ",") != "acl-capability,address-plan" {
		t.Errorf("the queue directory holds %v: nothing may be queued", names)
	}

	// the same through the handler: HTTP 503
	useAdminAudit(t, "")
	req := httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(`{"User":"alice","ClientAddress":"dynamic"}`))
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).userApplyCcdHandler(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("handler answered %d %q, want 503", rec.Code, rec.Body.String())
	}
}

func TestG13_KubernetesSecretLookupErrorIsA503AndNothingChanges(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice")
	stored := "ifconfig-push 172.16.100.200 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n"
	client, dir := setupKubeTest(t, clientSecret("openvpn-pki-1", "alice", &stored, false))
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")
	client.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("the API server is down")
	})

	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)
	if status != http.StatusServiceUnavailable || msg != "Cannot read the current settings of alice. Nothing was changed." {
		t.Errorf("save = %d %q", status, msg)
	}
	if names := dirNames(t, dir); len(names) != 0 {
		t.Errorf("files written: %v", names)
	}
	if _, err := os.Stat(banControlDir()); err == nil {
		t.Error("the queue directory exists: nothing may be queued")
	}
	s, err := client.CoreV1().Secrets(namespace).Get(t.Context(), "openvpn-pki-1", metav1.GetOptions{})
	if err != nil || string(s.Data["ccd"]) != stored {
		t.Errorf("the secret changed: %v %q", err, s.Data["ccd"])
	}
}

func TestG14_DamagedListLineIsAnErrorNotAnEmptyList(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice")
	damaged := "ifconfig-push 172.16.100.200 255.255.255.0\n# ovpn-admin-acl alow 10.0.0.0/8\n"
	dir := setupCcdDir(t, map[string]string{"alice": damaged})
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")

	if list, err := parseCcdAccessList(damaged); err == nil {
		t.Errorf("parseCcdAccessList() = %v, nil; a damaged line is an error", list)
	}
	if class, _ := classifyPolicyBlock(policyBlockLines(damaged)); class != 'x' {
		t.Errorf("class = %c, want x", class)
	}
	if _, err := (&OvpnAdmin{}).getCcd("alice"); err == nil {
		t.Error("getCcd() read a damaged list as an empty one")
	}
	// a save that leaves the list out does not rewrite the file
	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)
	if status != http.StatusServiceUnavailable || !strings.HasPrefix(msg, "Cannot read the current settings of alice.") {
		t.Errorf("save = %d %q", status, msg)
	}
	if got := readT(t, filepath.Join(dir, "alice")); got != damaged {
		t.Errorf("the file was rewritten: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, aclManifestName)); err == nil {
		t.Error("a manifest was written")
	}
}

// the strictness of a list line, and the classes of section 1
func TestG14_ListLineFormatIsExact(t *testing.T) {
	good := map[string]ccdAccessEntry{
		"# ovpn-admin-acl allow 10.0.5.0/24":                {Network: "10.0.5.0/24"},
		"# ovpn-admin-acl allow 10.0.5.0/24 # build":        {Network: "10.0.5.0/24", Description: "build"},
		"# ovpn-admin-acl allow fd00:5::/64 # a # b":        {Network: "fd00:5::/64", Description: "a # b"},
		"# ovpn-admin-acl allow 192.0.2.7/32":               {Network: "192.0.2.7/32"},
		"# ovpn-admin-acl allow 2001:db8::1/128 # one host": {Network: "2001:db8::1/128", Description: "one host"},
	}
	for line, want := range good {
		if got, ok := parseAccessLine(line); !ok || got != want {
			t.Errorf("parseAccessLine(%q) = %+v %v, want %+v", line, got, ok, want)
		}
	}
	for _, line := range []string{
		"# ovpn-admin-acl alow 10.0.0.0/8",
		"#ovpn-admin-acl allow 10.0.0.0/8",
		" # ovpn-admin-acl allow 10.0.0.0/8",
		"# ovpn-admin-acl allow  10.0.0.0/8",
		"# ovpn-admin-acl allow 10.0.0.0/8 ",
		"# ovpn-admin-acl allow 10.0.0.0/8 #",
		"# ovpn-admin-acl allow 10.0.0.0/8 # ",
		"# ovpn-admin-acl allow 10.0.0.0/8 #  two spaces",
		"# ovpn-admin-acl allow 10.0.0.1/8",
		"# ovpn-admin-acl allow 10.0.0.0",
		"# ovpn-admin-acl allow 0.0.0.0/0",
		"# ovpn-admin-acl allow FD00:5::/64",
		"# ovpn-admin-acl allow ::ffff:10.0.0.0/104",
		"# ovpn-admin-acl allow 10.0.0.0/8\r",
		"; ovpn-admin-acl allow 10.0.0.0/8",
		"# ovpn-admin-acl allow",
	} {
		if got, ok := parseAccessLine(line); ok {
			t.Errorf("parseAccessLine(%q) = %+v, want it refused", line, got)
		}
	}
	// the same file read as a list: two lines twice is an error, so is a line that mentions the marker anywhere in the block
	for _, text := range []string{
		"# ovpn-admin-acl allow 10.0.0.0/8\n# ovpn-admin-acl allow 10.0.0.0/8\n",
		"ifconfig-push 10.0.0.2 255.255.255.0 # ovpn-admin-acl\n",
		"  # note about ovpn-admin-acl\n",
	} {
		if _, err := parseCcdAccessList(text); err == nil {
			t.Errorf("parseCcdAccessList(%q) accepted it", text)
		}
	}
	// a route description that mentions the marker is not in the block at all
	if list, err := parseCcdAccessList("push \"route 10.0.0.0 255.0.0.0\" # ovpn-admin-acl\n"); err != nil || len(list) != 0 {
		t.Errorf("a route line is outside the block: %v %v", list, err)
	}
}

func TestG14_ClassesOfThePolicyBlock(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		class byte
	}{
		{"no list, an address, an unknown directive", "ifconfig-push 10.0.0.200 255.255.255.0\nfrobnicate\n", 'u'},
		{"nothing", "", 'u'},
		{"restricted", "ifconfig-push 10.0.0.200 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n", 'r'},
		{"restricted with IPv6", "ifconfig-push 10.0.0.200 255.255.255.0\nifconfig-ipv6-push fd00::2000/64\n# ovpn-admin-acl allow 10.0.5.0/24\n", 'r'},
		{"list and iroute", "ifconfig-push 10.0.0.200 255.255.255.0\niroute 10.9.0.0 255.255.0.0\n# ovpn-admin-acl allow 10.0.5.0/24\n", 'x'},
		{"list and an unknown directive", "ifconfig-push 10.0.0.200 255.255.255.0\nfrobnicate\n# ovpn-admin-acl allow 10.0.5.0/24\n", 'x'},
		{"list without an address", "# ovpn-admin-acl allow 10.0.5.0/24\n", 'x'},
		{"two ifconfig-push", "ifconfig-push 10.0.0.200 255.255.255.0\nifconfig-push 10.0.0.201 255.255.255.0\n# ovpn-admin-acl allow 10.0.5.0/24\n", 'x'},
		{"damaged line", "ifconfig-push 10.0.0.200 255.255.255.0\n# ovpn-admin-acl alow 10.0.5.0/24\n", 'x'},
		{"the marker in a directive line", "ifconfig-push 10.0.0.200 255.255.255.0 # ovpn-admin-acl\n", 'x'},
	}
	for _, tc := range cases {
		if got, why := classifyPolicyBlock(policyBlockLines(tc.text)); got != tc.class {
			t.Errorf("%s: class %c (%s), want %c", tc.name, got, why, tc.class)
		}
	}
}

const g15Fixture = "ifconfig-push 172.16.100.200 255.255.255.0\n" +
	"   ifconfig-ipv6-push fd00:16:100::2000/64\n" +
	"# ovpn-admin-acl allow 10.0.5.0/24 # build servers\n" +
	"iroute 10.9.0.0 255.255.0.0\n" +
	"frobnicate yes\n" +
	"push \"route 10.1.0.0 255.255.0.0\" # lan\n" +
	"  push \"route-ipv6 fd00:1::/64\"\n" +
	"# plain comment\n" +
	"; semicolon comment\n" +
	"\n" +
	" \t \n" +
	"  # note about ovpn-admin-acl here\n"

// the hash that the shell side and the hook must reproduce for g15Fixture
const g15FixtureHash = "5659814eb76fe4b3000621ae1a5d076a32527f39f8e006a1c95e8adec8b4a3a5"

func TestG15_PolicyBlockOneCasePerKindOfLine(t *testing.T) {
	want := []string{
		"ifconfig-push 172.16.100.200 255.255.255.0",         // address
		"   ifconfig-ipv6-push fd00:16:100::2000/64",         // address, leading spaces kept as they are
		"# ovpn-admin-acl allow 10.0.5.0/24 # build servers", // list
		"iroute 10.9.0.0 255.255.0.0",                        // iroute
		"frobnicate yes",                                     // unknown directive
		"  # note about ovpn-admin-acl here",                 // a comment that mentions the marker is in
	}
	got := policyBlockLines(g15Fixture)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("block =\n%q\nwant\n%q", got, want)
	}
	// route, plain comment, ';' comment, blank, spaces and tabs only: out (checked by the list above)

	h := sha256.New()
	for _, l := range want {
		h.Write([]byte(l + "\n"))
	}
	if sum := hex.EncodeToString(h.Sum(nil)); policyBlockHash(got) != sum || sum != g15FixtureHash {
		t.Errorf("hash = %s, independent sum %s, golden %s", policyBlockHash(got), sum, g15FixtureHash)
	}

	// a route-only edit leaves the hash unchanged
	edited := strings.ReplaceAll(g15Fixture, "10.1.0.0 255.255.0.0\" # lan", "10.77.0.0 255.255.0.0\" # other")
	edited += "push \"route 10.2.0.0 255.255.0.0\"\n# one more plain comment\n\n"
	if policyBlockHash(policyBlockLines(edited)) != g15FixtureHash {
		t.Error("a route-only edit changed the policy hash")
	}
	// a changed address line does
	if policyBlockHash(policyBlockLines(strings.Replace(g15Fixture, "172.16.100.200", "172.16.100.201", 1))) == g15FixtureHash {
		t.Error("a changed address kept the hash")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// G16 to G18: the manifest

func TestG16_ManifestAfterABlockChangeAndAfterARouteOnlySave(t *testing.T) {
	dir := setupACLTest(t, true)
	mpath := filepath.Join(dir, aclManifestName)

	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24"}]`))
	m1raw := readT(t, mpath)
	m1, err := parseManifest([]byte(m1raw))
	if err != nil {
		t.Fatalf("manifest 1 is not a manifest: %v\n%s", err, m1raw)
	}
	aliceBlock := policyBlockLines(readT(t, filepath.Join(dir, "alice")))
	if m1.Serial != 1 || len(m1.Entries) != 1 || m1.Entries[0] != (manifestEntry{"alice", policyBlockHash(aliceBlock)}) ||
		strings.Join(m1.Files, ",") != "alice" {
		t.Errorf("manifest 1 = %+v", m1)
	}

	// route-only save: byte-identical, no new serial
	mustSave(t, aliceJSON(`,"CustomRoutes":[{"Address":"10.1.0.0","Mask":"255.255.0.0","Description":"lan"}]`))
	if got := readT(t, mpath); got != m1raw {
		t.Errorf("a route-only save changed the manifest:\n%s", got)
	}

	// block change: the next serial, a correct end line, the new hash
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.6.0/24"}]`))
	m2raw := readT(t, mpath)
	m2, err := parseManifest([]byte(m2raw))
	if err != nil || m2.Serial != 2 || m2.Entries[0].Hash == m1.Entries[0].Hash {
		t.Errorf("manifest 2 = %+v, %v", m2, err)
	}
	// a second user, no list, with a fixed address: a block (the address), an entry and a class u record
	mustSave(t, `{"User":"bob","ClientAddress":"172.16.100.201"}`)
	m3, err := parseManifest([]byte(readT(t, mpath)))
	if err != nil || m3.Serial != 3 || len(m3.Entries) != 2 || strings.Join(m3.Files, ",") != "alice,bob" {
		t.Errorf("manifest 3 = %+v, %v", m3, err)
	}
	// a user with a routes-only file: a file line, no entry (and no hold)
	mustSave(t, `{"User":"carol","CustomRoutes":[{"Address":"10.3.0.0","Mask":"255.255.0.0"}]}`)
	m4, err := parseManifest([]byte(readT(t, mpath)))
	if err != nil || m4.Serial != 4 || len(m4.Entries) != 2 || strings.Join(m4.Files, ",") != "alice,bob,carol" {
		t.Errorf("manifest 4 = %+v, %v", m4, err)
	}

	// written by rename: no temporary file is left
	for _, n := range dirNames(t, dir) {
		if strings.HasPrefix(n, aclTmpPrefix) {
			t.Errorf("temporary file left behind: %s", n)
		}
	}
	if fi, err := os.Stat(mpath); err != nil || fi.Mode().Perm() != 0644 {
		t.Errorf("manifest mode: %v %v", fi, err)
	}
}

// case A of the change protocol: a route-only save depends on nothing but its own file. A ccd path of another user that
// cannot be read must not stop it (a save that changes the policy needs a complete pass, this one changes none).
func TestG16_RouteOnlySaveDependsOnNothingElse(t *testing.T) {
	dir := setupACLTest(t, false)
	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
	m1 := readT(t, filepath.Join(dir, aclManifestName))
	if err := os.Mkdir(filepath.Join(dir, "bob"), 0755); err != nil {
		t.Fatal(err)
	}
	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","CustomRoutes":[{"Address":"10.1.0.0","Mask":"255.255.0.0"}]}`)
	if got := readT(t, filepath.Join(dir, aclManifestName)); got != m1 {
		t.Error("the manifest changed")
	}
	if !strings.Contains(readT(t, filepath.Join(dir, "alice")), `push "route 10.1.0.0 255.255.0.0"`) {
		t.Error("the route was not saved")
	}
}

func TestG16_AManifestWithoutACorrectEndLineIsNotAManifest(t *testing.T) {
	good := renderManifest(policyManifest{
		Serial:  42,
		Files:   []string{"bob", "alice"},
		Holds:   []aclHold{{Name: "bob", Change: "c1", Addrs: []string{"172.16.100.201", "fd00::2001"}}},
		Entries: []manifestEntry{{"bob", strings.Repeat("b", 64)}, {"alice", strings.Repeat("a", 64)}},
	})
	sum := sha256.Sum256(good[:strings.LastIndex(string(good[:len(good)-1]), "\n")+1])
	want := "ovpn-acl-manifest 1\nserial 42\nfile alice\nfile bob\nhold bob c1 172.16.100.201 fd00::2001\n" +
		"entry alice " + strings.Repeat("a", 64) + "\nentry bob " + strings.Repeat("b", 64) + "\n" +
		"end 2 " + hex.EncodeToString(sum[:]) + "\n"
	if string(good) != want {
		t.Fatalf("manifest =\n%s\nwant\n%s", good, want)
	}
	m, err := parseManifest(good)
	if err != nil || m.Serial != 42 || len(m.Entries) != 2 || len(m.Holds) != 1 || len(m.Files) != 2 {
		t.Fatalf("parse = %+v, %v", m, err)
	}

	s := string(good)
	broken := map[string]string{
		"no end line":        s[:strings.LastIndex(s[:len(s)-1], "\n")+1],
		"a byte changed":     strings.Replace(s, "serial 42", "serial 43", 1),
		"entry changed":      strings.Replace(s, strings.Repeat("a", 64), strings.Repeat("c", 64), 1),
		"count wrong":        strings.Replace(s, "end 2 ", "end 3 ", 1),
		"no final line feed": strings.TrimSuffix(s, "\n"),
		"end hash truncated": s[:len(s)-10] + "\n",
		"empty":              "",
		"other first line":   strings.Replace(s, "ovpn-acl-manifest 1", "ovpn-acl-manifest 2", 1),
		"text after the end": s + "entry carol " + strings.Repeat("d", 64) + "\n",
	}
	for name, text := range broken {
		if _, err := parseManifest([]byte(text)); err == nil {
			t.Errorf("%s: parsed as a manifest", name)
		}
	}
	// an entry without a file line is not a manifest, even with a correct end line
	noFile := renderManifest(policyManifest{Serial: 1, Files: []string{"alice"}, Entries: []manifestEntry{{"bob", strings.Repeat("b", 64)}}})
	if _, err := parseManifest(noFile); err == nil {
		t.Error("an entry without a file line parsed")
	}
}

func TestG17_KubernetesPassWithAFailedListingAndWithAFailedWrite(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice", "bob")
	aliceCcd := "ifconfig-push 172.16.100.200 255.255.255.0\n"
	bobCcd := "ifconfig-push 172.16.100.201 255.255.255.0\n"
	client, dir := setupKubeTest(t,
		clientSecret("openvpn-pki-1", "alice", &aliceCcd, false),
		clientSecret("openvpn-pki-2", "bob", &bobCcd, false))
	mpath := filepath.Join(dir, aclManifestName)

	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatalf("a complete pass failed: %v", err)
	}
	m1 := readT(t, mpath)
	if m, err := parseManifest([]byte(m1)); err != nil || len(m.Entries) != 2 {
		t.Fatalf("manifest after a complete pass: %+v %v", m, err)
	}

	// something changed in the secrets, so that a successful pass WOULD change the manifest
	s, err := client.CoreV1().Secrets(namespace).Get(t.Context(), "openvpn-pki-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.Data["ccd"] = []byte(aliceCcd + "# ovpn-admin-acl allow 10.0.5.0/24\n")
	if _, err := client.CoreV1().Secrets(namespace).Update(t.Context(), s, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	filesBefore := map[string]string{"alice": readT(t, filepath.Join(dir, "alice")), "bob": readT(t, filepath.Join(dir, "bob"))}

	t.Run("a failed listing", func(t *testing.T) {
		client.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("the API server is down")
		})
		defer func() { client.ReactionChain = client.ReactionChain[1:] }()
		if err := app.ccdPassAndPublish(); err == nil {
			t.Error("a failed listing returned no error")
		}
		if got := readT(t, mpath); got != m1 {
			t.Error("the previous manifest changed")
		}
	})

	t.Run("one failed file write", func(t *testing.T) {
		// a directory in the way of the rename: the write of alice fails, the one of bob would not
		if err := os.Remove(filepath.Join(dir, "alice")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "alice"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := app.ccdPassAndPublish(); err == nil {
			t.Error("a failed write returned no error")
		}
		if got := readT(t, mpath); got != m1 {
			t.Error("the previous manifest changed")
		}
		if got := readT(t, filepath.Join(dir, "bob")); got != filesBefore["bob"] {
			t.Errorf("bob's file changed: %q", got)
		}
		_ = os.Remove(filepath.Join(dir, "alice"))
		if err := os.WriteFile(filepath.Join(dir, "alice"), []byte(filesBefore["alice"]), 0644); err != nil {
			t.Fatal(err)
		}
	})

	// and the same pass, complete, does publish the change
	if err := app.ccdPassAndPublish(); err != nil {
		t.Fatalf("a complete pass failed: %v", err)
	}
	m3, err := parseManifest([]byte(readT(t, mpath)))
	if err != nil || m3.Serial != 2 {
		t.Errorf("manifest after the complete pass = %+v %v", m3, err)
	}
}

func TestG18_PolicyDropWithoutARequestIsRefused(t *testing.T) {
	dir := setupACLTest(t, true)
	mpath := filepath.Join(dir, aclManifestName)
	mustSave(t, aliceJSON(`,"AccessList":[{"Network":"10.0.5.0/24"}]`))
	mustSave(t, `{"User":"bob","ClientAddress":"172.16.100.201"}`)
	m1 := readT(t, mpath)

	// alice's file is blanked (say, a half-done rotation): her block goes from non-empty to empty
	if err := os.WriteFile(filepath.Join(dir, "alice"), []byte("\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := publishPolicyManifest(nil); err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "alice") {
		t.Errorf("publish = %v, want a refusal naming alice", err)
	}
	if got := readT(t, mpath); got != m1 {
		t.Error("the manifest changed although the publication was refused")
	}
	// the file is gone altogether: the same
	if err := os.Remove(filepath.Join(dir, "alice")); err != nil {
		t.Fatal(err)
	}
	if _, err := publishPolicyManifest(nil); err == nil {
		t.Error("a missing file of a current user was published as an empty policy")
	}
	if got := readT(t, mpath); got != m1 {
		t.Error("the manifest changed although the publication was refused")
	}
	// the API call that asked for it may
	if _, err := publishPolicyManifest(map[string]bool{"alice": true}); err != nil {
		t.Errorf("publish with the request's permission: %v", err)
	}
	if m, err := parseManifest([]byte(readT(t, mpath))); err != nil || len(m.Entries) != 1 || m.Entries[0].Name != "bob" {
		t.Errorf("manifest = %+v %v", m, err)
	}
}

// the API call itself: clearing the address and sending [] is what drops the policy, and it is allowed
func TestG18_TheApiCallThatClearsAListMayDropThePolicy(t *testing.T) {
	dir := setupACLTest(t, false)
	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
	mustSave(t, `{"User":"alice","ClientAddress":"dynamic","AccessList":[]}`)
	m, err := parseManifest([]byte(readT(t, filepath.Join(dir, aclManifestName))))
	if err != nil || len(m.Entries) != 0 || strings.Join(m.Files, ",") != "alice" {
		t.Errorf("manifest = %+v %v", m, err)
	}
}

// an unreadable or foreign ccd file of another user makes the pass incomplete: nothing is written, not even the user's own file
func TestManifestNeedsACompletePass(t *testing.T) {
	dir := setupACLTest(t, false)
	mustSave(t, `{"User":"bob","ClientAddress":"172.16.100.201"}`)
	m1 := readT(t, filepath.Join(dir, aclManifestName))
	if err := os.Mkdir(filepath.Join(dir, "carol"), 0755); err != nil {
		t.Fatal(err)
	}
	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)
	if status != http.StatusServiceUnavailable || !strings.Contains(msg, "Nothing was changed") {
		t.Errorf("save = %d %q", status, msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "alice")); err == nil {
		t.Error("alice's file was written")
	}
	if got := readT(t, filepath.Join(dir, aclManifestName)); got != m1 {
		t.Error("the manifest changed")
	}
}

// Deleting a user changes the set of names: the manifest drops the user, so that a user created later with the same name
// is not mistaken for the old one whose policy "went from non-empty to empty".
func TestDeleteUserDropsTheManifestEntry(t *testing.T) {
	oAdmin, _ := setupFakeEasyrsa(t)
	setNetworks(t, "172.16.100.0/24", "")
	dir := setupCcdDir(t, nil)
	setFlag(t, ccdEnabled, true)
	setFlag(t, stateDir, t.TempDir())
	publishMatchingServerPlan(t, useAddressPlan(t, ""))

	if ok, msg := oAdmin.userCreate("alice", ""); !ok {
		t.Fatal(msg)
	}
	mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
	m, err := parseManifest([]byte(readT(t, filepath.Join(dir, aclManifestName))))
	if err != nil || len(m.Entries) != 1 {
		t.Fatalf("manifest before the delete = %+v %v", m, err)
	}

	if err, msg := oAdmin.userDelete("alice"); err != nil {
		t.Fatalf("userDelete: %v (%s)", err, msg)
	}
	m, err = parseManifest([]byte(readT(t, filepath.Join(dir, aclManifestName))))
	// serial 3: the creation of alice published serial 1 (a creation publishes), the save serial 2, the delete serial 3
	if err != nil || len(m.Entries) != 0 || len(m.Files) != 0 || m.Serial != 3 {
		t.Errorf("manifest after the delete = %+v %v, want no file and no entry, serial 3", m, err)
	}
	if ok, msg := oAdmin.userCreate("alice", ""); !ok {
		t.Fatal(msg)
	}
	if ok, msg := oAdmin.userCreate("bob", ""); !ok {
		t.Fatal(msg)
	}
	// the old address is free again, and a new alice has no list
	mustSave(t, `{"User":"bob","ClientAddress":"`+aclAddr4+`"}`)
	if got, err := oAdmin.getCcd("alice"); err != nil || got.AccessList == nil || len(*got.AccessList) != 0 {
		t.Errorf("getCcd(alice) = %+v %v", got, err)
	}
}

// the shared interface contract: a 503 carries the two facts as separate fields next to the spec sentence
func TestA503BodyCarriesSavedAndEnforcementAsFields(t *testing.T) {
	post := func(js string) (int, ccdFailureBody, string) {
		useAdminAudit(t, "")
		rec := httptest.NewRecorder()
		(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(js)))
		var b ccdFailureBody
		if rec.Code == http.StatusServiceUnavailable {
			if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
				t.Fatalf("503 body is not json: %v %q", err, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
		}
		return rec.Code, b, rec.Body.String()
	}

	t.Run("old state unreadable: nothing saved", func(t *testing.T) {
		dir := setupACLTest(t, false)
		if err := os.Mkdir(filepath.Join(dir, "alice"), 0755); err != nil {
			t.Fatal(err)
		}
		code, b, raw := post(`{"User":"alice","ClientAddress":"dynamic"}`)
		want := ccdFailureBody{Saved: "no", Enforcement: "unknown", Message: "Cannot read the current settings of alice. Nothing was changed."}
		if code != 503 || b != want || !strings.Contains(raw, `"Saved":"no"`) || !strings.Contains(raw, `"Enforcement":"unknown"`) {
			t.Errorf("= %d %+v %s", code, b, raw)
		}
	})
	t.Run("saved, manifest not published: Saved yes, the sentence of SPEC 3.7", func(t *testing.T) {
		dir := setupACLTest(t, false)
		if err := os.Mkdir(filepath.Join(dir, aclManifestName), 0755); err != nil { // the manifest cannot be read
			t.Fatal(err)
		}
		code, b, _ := post(`{"User":"alice","ClientAddress":"` + aclAddr4 + `"}`)
		if code != 503 || b.Saved != "yes" || b.Enforcement != "unknown" ||
			!strings.HasPrefix(b.Message, "Saved, but enforcement is not confirmed: ") ||
			!strings.HasSuffix(b.Message, ". alice cannot connect, and the affected addresses are closed, until the VPN server confirms. The panel keeps trying.") {
			t.Errorf("= %d %+v", code, b)
		}
		if _, err := os.Stat(filepath.Join(dir, "alice")); err != nil {
			t.Errorf("the file was not saved: %v", err)
		}
	})
	t.Run("a refusal is a 422, not a 503", func(t *testing.T) {
		setupACLTest(t, false)
		useAdminAudit(t, "")
		rec := httptest.NewRecorder()
		(&OvpnAdmin{}).userApplyCcdHandler(rec, httptest.NewRequest(http.MethodPost, "/api/user/ccd/apply", strings.NewReader(`{"User":"alice","ClientAddress":"dynamic","AccessList":[{"Network":"10.0.0.0/8"}]}`)))
		if rec.Code != 422 {
			t.Errorf("= %d %q", rec.Code, rec.Body.String())
		}
	})
}
