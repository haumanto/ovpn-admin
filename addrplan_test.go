package main

// Tests of the address plan (RANGE-SPLIT.md, panel half). Row ids: RS_G12 to RS_G23 are the rows G12 to G23 of the test
// table of RANGE-SPLIT.md section 9; they are told apart from the G rows of SPEC.md by the prefix.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func netipPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func netipPrefixOrZero(s string) netip.Prefix {
	if s == "" {
		return netip.Prefix{}
	}
	return netip.MustParsePrefix(s)
}

func fixed4Join(p *addressPlan) string {
	var parts []string
	for _, r := range p.Fixed4 {
		parts = append(parts, r.text())
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------------------------------------------------------
// RS_G12: the plan for the rows of 2.1 and 2.4 (values of range-split-probes/out/vectors.txt)

func TestRS_G12_PlanVectors(t *testing.T) {
	cases := []struct {
		name         string
		v4, v6, pool string
		auto4        string
		auto4Count   uint64
		fixed4       string
		fixed4Count  uint64
		source       string
		auto6        string
		auto6Count   uint64
		pool6Base    string
		room         bool
		capacity     uint64
	}{
		{name: "compose example, IPv6 /64", v4: "192.168.100.0/24", v6: "fd00:192:168:100::/64",
			auto4: "192.168.100.2-192.168.100.191", auto4Count: 190, fixed4: "192.168.100.192-192.168.100.254", fixed4Count: 63, source: "default",
			auto6: "fd00:192:168:100::1000-fd00:192:168:100::10bd", auto6Count: 190, pool6Base: "fd00:192:168:100::1000/64", room: true, capacity: 190},
		{name: "compose default", v4: "172.16.100.0/24",
			auto4: "172.16.100.2-172.16.100.191", auto4Count: 190, fixed4: "172.16.100.192-172.16.100.254", fixed4Count: 63, source: "default", capacity: 190},
		{name: "chart default", v4: "172.16.200.0/24", v6: "fd00:16:200::/64",
			auto4: "172.16.200.2-172.16.200.191", auto4Count: 190, fixed4: "172.16.200.192-172.16.200.254", fixed4Count: 63, source: "default",
			auto6: "fd00:16:200::1000-fd00:16:200::10bd", auto6Count: 190, pool6Base: "fd00:16:200::1000/64", room: true, capacity: 190},
		{name: "/16 with /64", v4: "10.9.0.0/16", v6: "fd00:9::/64",
			auto4: "10.9.0.2-10.9.191.255", auto4Count: 49150, fixed4: "10.9.192.0-10.9.255.254", fixed4Count: 16383, source: "default",
			auto6: "fd00:9::1000-fd00:9::cffd", auto6Count: 49150, pool6Base: "fd00:9::1000/64", room: true, capacity: 49150},
		{name: "/23", v4: "10.0.0.0/23",
			auto4: "10.0.0.2-10.0.1.127", auto4Count: 382, fixed4: "10.0.1.128-10.0.1.254", fixed4Count: 127, source: "default", capacity: 382},
		{name: "/25", v4: "10.9.8.0/25", auto4: "10.9.8.2-10.9.8.95", auto4Count: 94, fixed4: "10.9.8.96-10.9.8.126", fixed4Count: 31, source: "default", capacity: 94},
		{name: "/26", v4: "10.9.8.0/26", auto4: "10.9.8.2-10.9.8.47", auto4Count: 46, fixed4: "10.9.8.48-10.9.8.62", fixed4Count: 15, source: "default", capacity: 46},
		{name: "/27", v4: "10.9.8.0/27", auto4: "10.9.8.2-10.9.8.23", auto4Count: 22, fixed4: "10.9.8.24-10.9.8.30", fixed4Count: 7, source: "default", capacity: 22},
		{name: "/28", v4: "10.9.8.0/28", auto4: "10.9.8.2-10.9.8.11", auto4Count: 10, fixed4: "10.9.8.12-10.9.8.14", fixed4Count: 3, source: "default", capacity: 10},
		{name: "/29", v4: "10.9.8.0/29", auto4: "10.9.8.2-10.9.8.5", auto4Count: 4, fixed4: "10.9.8.6-10.9.8.6", fixed4Count: 1, source: "default", capacity: 4},
		{name: "/30 (arithmetic only)", v4: "10.9.8.0/30", auto4: "10.9.8.2-10.9.8.2", auto4Count: 1, fixed4: "", fixed4Count: 0, source: "default", capacity: 1},
		{name: "OVPN_POOL_RANGE .64-.254", v4: "192.168.100.0/24", v6: "fd00:192:168:100::/64", pool: "192.168.100.64-192.168.100.254",
			auto4: "192.168.100.64-192.168.100.254", auto4Count: 191, fixed4: "192.168.100.2-192.168.100.63", fixed4Count: 62, source: "OVPN_POOL_RANGE",
			auto6: "fd00:192:168:100::1000-fd00:192:168:100::10be", auto6Count: 191, pool6Base: "fd00:192:168:100::1000/64", room: true, capacity: 191},
		{name: "OVPN_POOL_RANGE in the middle", v4: "192.168.100.0/24", pool: "192.168.100.100-192.168.100.150",
			auto4: "192.168.100.100-192.168.100.150", auto4Count: 51, fixed4: "192.168.100.2-192.168.100.99 192.168.100.151-192.168.100.254", fixed4Count: 202, source: "OVPN_POOL_RANGE", capacity: 51},
		{name: "OVPN_POOL_RANGE covers the network", v4: "192.168.100.0/24", pool: "192.168.100.2-192.168.100.254",
			auto4: "192.168.100.2-192.168.100.254", auto4Count: 253, fixed4: "", fixed4Count: 0, source: "OVPN_POOL_RANGE", capacity: 253},
		{name: "IPv6 /112", v4: "192.168.100.0/24", v6: "fd00:192:168:100::/112",
			auto4: "192.168.100.2-192.168.100.191", auto4Count: 190, fixed4: "192.168.100.192-192.168.100.254", fixed4Count: 63, source: "default",
			auto6: "fd00:192:168:100::2-fd00:192:168:100::bf", auto6Count: 190, pool6Base: "fd00:192:168:100::2/112", room: true, capacity: 190},
		{name: "IPv6 /120", v4: "192.168.100.0/24", v6: "fd00:192:168:100::/120",
			auto4: "192.168.100.2-192.168.100.191", auto4Count: 190, fixed4: "192.168.100.192-192.168.100.254", fixed4Count: 63, source: "default",
			auto6: "fd00:192:168:100::2-fd00:192:168:100::bf", auto6Count: 190, pool6Base: "fd00:192:168:100::2/120", room: true, capacity: 190},
		{name: "IPv6 /124 leaves no fixed range, capacity 14", v4: "192.168.100.0/24", v6: "fd00:192:168:100::/124",
			auto4: "192.168.100.2-192.168.100.191", auto4Count: 190, fixed4: "192.168.100.192-192.168.100.254", fixed4Count: 63, source: "default",
			auto6: "fd00:192:168:100::2-fd00:192:168:100::f", auto6Count: 14, pool6Base: "fd00:192:168:100::2/124", room: false, capacity: 14},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v6 := netipPrefixOrZero(tc.v6)
			p, err := computeAddressPlan(netipPrefix(tc.v4), v6, tc.pool)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Auto4.text(); got != tc.auto4 {
				t.Errorf("auto4 = %s, want %s", got, tc.auto4)
			}
			if p.auto4Count() != tc.auto4Count || p.fixed4Count() != tc.fixed4Count {
				t.Errorf("counts = %d %d, want %d %d", p.auto4Count(), p.fixed4Count(), tc.auto4Count, tc.fixed4Count)
			}
			if got := fixed4Join(p); got != tc.fixed4 {
				t.Errorf("fixed4 = %q, want %q", got, tc.fixed4)
			}
			if p.Source != tc.source || p.AutoCapacity != tc.capacity {
				t.Errorf("source %s capacity %d, want %s %d", p.Source, p.AutoCapacity, tc.source, tc.capacity)
			}
			if tc.v6 != "" {
				if p.Auto6.text() != tc.auto6 || p.auto6Count() != tc.auto6Count || p.Pool6Base.String() != tc.pool6Base || p.Fixed6Room != tc.room {
					t.Errorf("v6: %s %d %s %v, want %s %d %s %v", p.Auto6.text(), p.auto6Count(), p.Pool6Base, p.Fixed6Room, tc.auto6, tc.auto6Count, tc.pool6Base, tc.room)
				}
			}
		})
	}
}

func TestRS_G12_LogLine(t *testing.T) {
	p, _ := computeAddressPlan(netipPrefix("192.168.100.0/24"), netipPrefix("fd00:192:168:100::/124"), "")
	want := "Address plan: automatic 192.168.100.2 to 192.168.100.191 (190), fixed 192.168.100.192 to 192.168.100.254 (63); IPv6 automatic fd00:192:168:100::2 to fd00:192:168:100::f (source: default); at most 14 automatic clients at once"
	if got := p.logLine(); got != want {
		t.Errorf("logLine() =\n%s\nwant\n%s", got, want)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// RS_G13: --ovpn.pool-range

func TestRS_G13_PoolRange(t *testing.T) {
	const usable = "(usable: 192.168.100.2 to 192.168.100.254)"
	shape := func(v string) string {
		return `OVPN_POOL_RANGE "` + v + `" must be FIRST-LAST, two IPv4 addresses, for example 192.168.100.2-192.168.100.191`
	}
	refused := map[string]string{
		"192.168.100.1-192.168.100.100": `OVPN_POOL_RANGE "192.168.100.1-192.168.100.100": 192.168.100.1 is not a client address of 192.168.100.0/24 ` + usable,
		"192.168.100.2-192.168.100.255": `OVPN_POOL_RANGE "192.168.100.2-192.168.100.255": 192.168.100.255 is not a client address of 192.168.100.0/24 ` + usable,
		"192.168.100.50-192.168.100.40": `OVPN_POOL_RANGE "192.168.100.50-192.168.100.40": the first address is above the last`,
		"192.168.100.7-192.168.100.7":   `OVPN_POOL_RANGE "192.168.100.7-192.168.100.7" holds 1 address(es); the automatic range needs at least 2 and at most 65536`,
		"192.168.101.2-192.168.101.9":   `OVPN_POOL_RANGE "192.168.101.2-192.168.101.9": 192.168.101.2 is not a client address of 192.168.100.0/24 ` + usable,
		"garbage":                       shape("garbage"),
		"192.168.100.2":                 shape("192.168.100.2"),
		"192.168.100.2-":                shape("192.168.100.2-"),
		"192.168.100.2-192.168.100.9-1": shape("192.168.100.2-192.168.100.9-1"),
		"192.168.100.2 - 192.168.100.9": shape("192.168.100.2 - 192.168.100.9"),
		"fd00::1-fd00::2":               shape("fd00::1-fd00::2"),
	}
	for v, want := range refused {
		_, err := computeAddressPlan(netipPrefix("192.168.100.0/24"), netipPrefixOrZero(""), v)
		if err == nil || err.Error() != want {
			t.Errorf("pool range %q: %v\nwant %s", v, err, want)
		}
	}

	// a bad value stops the panel at start: initNetworkConfig fails with the flag's name in front
	setFlag(t, openvpnNetwork, "192.168.100.0/24")
	setFlag(t, openvpnNetworkIPv6, "")
	setFlag(t, openvpnServer, []string{"vpn.example.com:1194:udp"})
	oldV4, oldV6, oldServers, oldPlan := ovpnNetworkV4, ovpnNetworkV6, ovpnServers, currentAddrPlan
	t.Cleanup(func() { ovpnNetworkV4, ovpnNetworkV6, ovpnServers, currentAddrPlan = oldV4, oldV6, oldServers, oldPlan })

	setFlag(t, openvpnPoolRange, "192.168.100.50-192.168.100.40")
	err := initNetworkConfig()
	if err == nil || err.Error() != `--ovpn.pool-range: OVPN_POOL_RANGE "192.168.100.50-192.168.100.40": the first address is above the last` {
		t.Errorf("initNetworkConfig() = %v", err)
	}
	setFlag(t, openvpnPoolRange, "192.168.100.64-192.168.100.254")
	if err := initNetworkConfig(); err != nil {
		t.Fatal(err)
	}
	if p := activeAddressPlan(); p == nil || p.Source != "OVPN_POOL_RANGE" || p.Auto4.text() != "192.168.100.64-192.168.100.254" {
		t.Errorf("active plan = %+v", p)
	}
	// a plan computed for other networks is no plan for these
	setNetworks(t, "10.8.0.0/24", "")
	if activeAddressPlan() != nil {
		t.Error("a plan of another network is active")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// RS_G14 to RS_G19: V10 = FA1 to FA4

const (
	fa1Fixed = "172.16.100.192 to 172.16.100.254"
)

func fa1(x string) string {
	return `ClientAddress "` + x + `" is in the automatic range (172.16.100.2 to 172.16.100.191), which the server hands out by itself. Fixed addresses on this server: ` + fa1Fixed
}

func TestRS_G14_IPv4Boundaries(t *testing.T) {
	cases := []struct {
		user, addr string
		status     int
		msg        string
	}{
		{"alice", "172.16.100.191", 422, fa1("172.16.100.191")},
		{"alice", "172.16.100.2", 422, fa1("172.16.100.2")},
		{"alice", "172.16.100.192", 200, ""},
		{"bob", "172.16.100.254", 200, ""},
		{"carol", "172.16.100.1", 422, `ClientAddress "172.16.100.1" is reserved for the OpenVPN server`},
		{"carol", "172.16.100.255", 422, `ClientAddress "172.16.100.255" is the broadcast address of 172.16.100.0/24`},
	}
	setupACLTest(t, false)
	for _, tc := range cases {
		status, msg := saveJSON(t, `{"User":"`+tc.user+`","ClientAddress":"`+tc.addr+`"}`)
		if status != tc.status || (tc.status != 200 && msg != tc.msg) {
			t.Errorf("%s: save = %d %q, want %d %q", tc.addr, status, msg, tc.status, tc.msg)
		}
	}
}

func TestRS_G15_IPv6Boundaries(t *testing.T) {
	fa2 := func(x string) string {
		return `ClientAddressIPv6 "` + x + `" is in the automatic range (fd00:16:100::1000 to fd00:16:100::10bd), which the server hands out by itself. Use any other address in fd00:16:100::/64`
	}
	setupACLTest(t, true)
	cases := []struct {
		user, addr string
		status     int
		msg        string
	}{
		{"alice", "fd00:16:100::1000", 422, fa2("fd00:16:100::1000")},
		{"alice", "fd00:16:100::10bd", 422, fa2("fd00:16:100::10bd")},
		{"alice", "fd00:16:100::fff", 200, ""},
		{"bob", "fd00:16:100::10be", 200, ""},
		{"carol", "fd00:16:100::2", 200, ""}, // Revision 4: ::2 (srv6_remote) is not refused
	}
	for _, tc := range cases {
		status, msg := saveJSON(t, `{"User":"`+tc.user+`","ClientAddressIPv6":"`+tc.addr+`"}`)
		if status != tc.status || (tc.status != 200 && msg != tc.msg) {
			t.Errorf("%s: save = %d %q, want %d %q", tc.addr, status, msg, tc.status, tc.msg)
		}
	}
}

func TestRS_G16_BoundariesWithAPoolRange(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice", "bob", "carol", "dots.user")
	setupCcdDir(t, nil)
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "172.16.100.100-172.16.100.150")

	both := `Fixed addresses on this server: 172.16.100.2 to 172.16.100.99 and 172.16.100.151 to 172.16.100.254`
	faMsg := func(x string) string {
		return `ClientAddress "` + x + `" is in the automatic range (172.16.100.100 to 172.16.100.150), which the server hands out by itself. ` + both
	}
	for user, tc := range map[string]struct {
		addr   string
		status int
	}{"alice": {"172.16.100.99", 200}, "bob": {"172.16.100.151", 200}, "carol": {"172.16.100.100", 422}, "dots.user": {"172.16.100.150", 422}} {
		status, msg := saveJSON(t, `{"User":"`+user+`","ClientAddress":"`+tc.addr+`"}`)
		if status != tc.status || (tc.status == 422 && msg != faMsg(tc.addr)) {
			t.Errorf("%s: save = %d %q", tc.addr, status, msg)
		}
	}
}

func TestRS_G17_LegacyAddress(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice")
	legacy := "ifconfig-push 172.16.100.50 255.255.255.0\n"
	dir := setupCcdDir(t, map[string]string{"alice": legacy})
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")
	path := filepath.Join(dir, "alice")

	// keeping is not assigning: routes with the stored address, the address line is byte-identical
	mustSave(t, `{"User":"alice","ClientAddress":"172.16.100.50","CustomRoutes":[{"Address":"10.0.0.0","Mask":"255.0.0.0"}]}`)
	if got := readT(t, path); !strings.HasPrefix(got, legacy) {
		t.Errorf("the address line changed: %q", got)
	}
	// a new address in the automatic range is refused
	if status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"172.16.100.60"}`); status != 422 || msg != fa1("172.16.100.60") {
		t.Errorf("save .60 = %d %q", status, msg)
	}
	// out of the automatic range: fine
	mustSave(t, `{"User":"alice","ClientAddress":"172.16.100.210"}`)
}

func TestRS_G18_LegacyAddressPlusAList(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice")
	legacy := "ifconfig-push 172.16.100.50 255.255.255.0\n"
	dir := setupCcdDir(t, map[string]string{"alice": legacy})
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")

	status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"172.16.100.50","AccessList":[{"Network":"10.0.5.0/24"}]}`)
	want := "An access list needs a fixed address outside the automatic range. alice has 172.16.100.50, which is inside it (172.16.100.2 to 172.16.100.191). Move the address to 172.16.100.192 to 172.16.100.254 first"
	if status != 422 || msg != want {
		t.Errorf("save = %d %q\nwant   422 %q", status, msg, want)
	}
	if got := readT(t, filepath.Join(dir, "alice")); got != legacy {
		t.Errorf("file changed: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, aclManifestName)); err == nil {
		t.Error("a manifest was written")
	}
}

func TestRS_G19_NoFixedRangeInAFamily(t *testing.T) {
	t.Run("IPv6 /124 with a /24", func(t *testing.T) {
		setNetworks(t, "172.16.100.0/24", "fd00:16:100::/124")
		setupUsers(t, "alice", "bob")
		stored := "ifconfig-push 172.16.100.200 255.255.255.0\nifconfig-ipv6-push fd00:16:100::5/124\n"
		dir := setupCcdDir(t, map[string]string{"alice": stored})
		setFlag(t, stateDir, t.TempDir())
		useAddressPlan(t, "")

		// a new address: FA4
		status, msg := saveJSON(t, `{"User":"bob","ClientAddressIPv6":"fd00:16:100::6"}`)
		if want := `ClientAddressIPv6 "fd00:16:100::6": this server has no fixed addresses, the automatic range covers the whole network fd00:16:100::/124`; status != 422 || msg != want {
			t.Errorf("new address = %d %q\nwant 422 %q", status, msg, want)
		}
		// the stored one, routes only, no list: 200 and the address line is byte-identical
		mustSave(t, `{"User":"alice","ClientAddress":"172.16.100.200","ClientAddressIPv6":"fd00:16:100::5","CustomRoutes":[{"Address":"10.0.0.0","Mask":"255.0.0.0"}]}`)
		if got := readT(t, filepath.Join(dir, "alice")); !strings.HasPrefix(got, stored) {
			t.Errorf("the address lines changed: %q", got)
		}
		// with a list: FA3
		status, msg = saveJSON(t, `{"User":"alice","ClientAddress":"172.16.100.200","ClientAddressIPv6":"fd00:16:100::5","AccessList":[{"Network":"10.0.5.0/24"}]}`)
		if want := "An access list needs a fixed address outside the automatic range. alice has fd00:16:100::5, which is inside it (fd00:16:100::2 to fd00:16:100::f). Move it to any other address in fd00:16:100::/124 first"; status != 422 || msg != want {
			t.Errorf("with a list = %d %q\nwant 422 %q", status, msg, want)
		}
	})
	t.Run("IPv4 with OVPN_POOL_RANGE covering the network", func(t *testing.T) {
		setNetworks(t, "172.16.100.0/24", "")
		setupUsers(t, "alice", "bob")
		stored := "ifconfig-push 172.16.100.50 255.255.255.0\n"
		dir := setupCcdDir(t, map[string]string{"alice": stored})
		setFlag(t, stateDir, t.TempDir())
		useAddressPlan(t, "172.16.100.2-172.16.100.254")

		status, msg := saveJSON(t, `{"User":"bob","ClientAddress":"172.16.100.60"}`)
		if want := `ClientAddress "172.16.100.60": this server has no fixed addresses, the automatic range covers the whole network 172.16.100.0/24`; status != 422 || msg != want {
			t.Errorf("new address = %d %q\nwant 422 %q", status, msg, want)
		}
		mustSave(t, `{"User":"alice","ClientAddress":"172.16.100.50","CustomRoutes":[{"Address":"10.0.0.0","Mask":"255.0.0.0"}]}`)
		if got := readT(t, filepath.Join(dir, "alice")); !strings.HasPrefix(got, stored) {
			t.Errorf("the address line changed: %q", got)
		}
		status, msg = saveJSON(t, `{"User":"alice","ClientAddress":"172.16.100.50","AccessList":[{"Network":"10.0.5.0/24"}]}`)
		if !strings.HasPrefix(msg, "An access list needs a fixed address outside the automatic range. alice has 172.16.100.50") || status != 422 {
			t.Errorf("with a list = %d %q", status, msg)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// RS_G20: GET api/address-plan

func getAddressPlan(t *testing.T) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	(&OvpnAdmin{}).addressPlanHandler(rec, httptest.NewRequest(http.MethodGet, "/api/address-plan", nil))
	var out map[string]any
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("not json: %v\n%s", err, rec.Body.String())
		}
	}
	return rec.Code, out
}

func conflictsOf(m map[string]any) []string {
	var out []string
	for _, c := range m["conflicts"].([]any) {
		e := c.(map[string]any)
		s := e["user"].(string) + "/" + e["family"].(string) + "/" + e["address"].(string)
		if r, ok := e["range"]; ok {
			s += "/" + r.(string)
		}
		out = append(out, s)
	}
	return out
}

func uncheckedOf(m map[string]any) map[string]string {
	out := map[string]string{}
	for _, c := range m["unchecked"].([]any) {
		e := c.(map[string]any)
		out[e["user"].(string)] = e["reason"].(string)
	}
	return out
}

func TestRS_G20_AddressPlanEndpoint(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	files := map[string]string{
		"alice":  "ifconfig-push 172.16.100.50 255.255.255.0\n",
		"bob":    "ifconfig-push 172.16.100.200 255.255.255.0\n",
		".dot":   "ifconfig-push 172.16.100.51 255.255.255.0\n",
		"dup":    "ifconfig-push 172.16.100.52 255.255.255.0\nifconfig-push 172.16.100.53 255.255.255.0\n",
		"+tmp-x": "ifconfig-push 172.16.100.54 255.255.255.0\n",
	}
	var want []string
	want = append(want, "alice/ipv4/172.16.100.50", ".dot/ipv4/172.16.100.51")
	for i := 1; i <= 23; i++ {
		files[fmt.Sprintf("c%02d", i)] = fmt.Sprintf("ifconfig-push 172.16.100.%d 255.255.255.0\n", 60+i)
		want = append(want, fmt.Sprintf("c%02d/ipv4/172.16.100.%d", i, 60+i))
	}
	setupCcdDir(t, files)
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")

	code, m := getAddressPlan(t)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	got := conflictsOf(m)
	if len(got) != 25 {
		t.Fatalf("%d conflicts, want 25: %v", len(got), got)
	}
	seen := map[string]bool{}
	for _, g := range got {
		seen[g] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("conflict %s is missing (a name starting with a dot is a user like any other)", w)
		}
	}
	if seen["bob/ipv4/172.16.100.200"] || strings.Contains(strings.Join(got, " "), "+tmp-x") {
		t.Errorf("a fixed address, or a name starting with +, is listed: %v", got)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1] > got[i] {
			t.Errorf("not sorted by user: %v", got)
			break
		}
	}
	if r := uncheckedOf(m)["dup"]; r != "more than one ifconfig-push line" {
		t.Errorf("unchecked = %v, want dup named with its reason", uncheckedOf(m))
	}
	if m["ipv6"] != nil || m["source"] != "default" || m["server"] != "incomplete" || m["serverAutomatic"] != nil || m["serverReason"] == "" {
		t.Errorf("shape: ipv6=%v source=%v server=%v serverAutomatic=%v reason=%v", m["ipv6"], m["source"], m["server"], m["serverAutomatic"], m["serverReason"])
	}
	v4 := m["ipv4"].(map[string]any)
	auto := v4["automatic"].(map[string]any)
	fixed := v4["fixed"].([]any)[0].(map[string]any)
	if v4["network"] != "172.16.100.0/24" || auto["first"] != "172.16.100.2" || auto["last"] != "172.16.100.191" || auto["count"] != float64(190) ||
		fixed["first"] != "172.16.100.192" || fixed["last"] != "172.16.100.254" || fixed["count"] != float64(63) || v4["capacity"] != float64(190) {
		t.Errorf("ipv4 = %v", v4)
	}

	// read-only: master and slave answer GET, nothing else
	rec := httptest.NewRecorder()
	(&OvpnAdmin{role: "slave"}).addressPlanHandler(rec, httptest.NewRequest(http.MethodGet, "/api/address-plan", nil))
	if rec.Code != 200 {
		t.Errorf("slave: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	(&OvpnAdmin{}).addressPlanHandler(rec, httptest.NewRequest(http.MethodPost, "/api/address-plan", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

func TestRS_G20_AddressPlanEndpointInventoryByManifestAndKubernetes(t *testing.T) {
	t.Run("manifest names the files, a missing one is not checked", func(t *testing.T) {
		setNetworks(t, "172.16.100.0/24", "fd00:16:100::/64")
		setupUsers(t, "alice", "ghost")
		dir := setupCcdDir(t, map[string]string{"alice": "ifconfig-push 172.16.100.50 255.255.255.0\nifconfig-ipv6-push fd00:16:100::1005/64\n", "orphan": "ifconfig-push 172.16.100.51 255.255.255.0\n"})
		setFlag(t, stateDir, t.TempDir())
		useAddressPlan(t, "")
		if err := os.WriteFile(filepath.Join(dir, aclManifestName), renderManifest(policyManifest{Serial: 1, Files: []string{"alice", "ghost"}, Entries: []manifestEntry{{"alice", strings.Repeat("a", 64)}}}), 0644); err != nil {
			t.Fatal(err)
		}
		_, m := getAddressPlan(t)
		got := conflictsOf(m)
		if strings.Join(got, ",") != "alice/ipv4/172.16.100.50,alice/ipv6/fd00:16:100::1005" {
			t.Errorf("conflicts = %v (the orphan has no file line and is not a user of the manifest)", got)
		}
		if r := uncheckedOf(m)["ghost"]; r != "listed in the manifest but missing" {
			t.Errorf("unchecked = %v", uncheckedOf(m))
		}
		if m["ipv6"] == nil || m["ipv6"].(map[string]any)["fixedAvailable"] != true {
			t.Errorf("ipv6 = %v", m["ipv6"])
		}
	})
	t.Run("kubernetes: a retired secret is not listed", func(t *testing.T) {
		setNetworks(t, "172.16.100.0/24", "")
		old := "ifconfig-push 172.16.100.50 255.255.255.0\n"
		fresh := "ifconfig-push 172.16.100.200 255.255.255.0\n"
		setupKubeTest(t,
			clientSecret("s1", "alice", &old, false),
			clientSecret("s2", "REVOKEDcarol", &old, true),
			clientSecret("s3", "bob", &fresh, false))
		setFlag(t, stateDir, t.TempDir())
		useAddressPlan(t, "")
		_, m := getAddressPlan(t)
		if got := conflictsOf(m); strings.Join(got, ",") != "alice/ipv4/172.16.100.50" {
			t.Errorf("conflicts = %v", got)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// RS_G21: the plan file of the server

// planFileText is what ovpn-pool.sh plan prints, with boot= and launch= after it (RANGE-SPLIT.md 4.1).
func planFileText(p *addressPlan, boot, launch string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "net4=%s\nauto4=%s\nauto4_count=%d\nfixed4=%s\nfixed4_count=%d\nsource=%s\n", p.Net4, p.Auto4.text(), p.auto4Count(), fixed4Join(p), p.fixed4Count(), p.Source)
	if p.Net6.IsValid() {
		room := "no"
		if p.Fixed6Room {
			room = "yes"
		}
		fmt.Fprintf(&b, "net6=%s\nsrv6_local=%s/%d\nsrv6_remote=%s\npool6_base=%s\nauto6=%s\nauto6_count=%d\nfixed6_room=%s\n",
			p.Net6, p.Srv6Local, p.Net6.Bits(), p.Srv6Remote, p.Pool6Base, p.Auto6.text(), p.auto6Count(), room)
	}
	fmt.Fprintf(&b, "boot=%s\nlaunch=%s\n", boot, launch)
	return b.String()
}

func TestRS_G21_PlanFileStates(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "fd00:16:100::/64")
	setupUsers(t, "alice")
	setupCcdDir(t, nil)
	setFlag(t, stateDir, t.TempDir())
	panel := useAddressPlan(t, "")
	planPath := filepath.Join(banControlDir(), addressPlanFileName)

	mk := func(v4, v6, pool string) *addressPlan {
		p, err := computeAddressPlan(netipPrefix(v4), netipPrefixOrZero(v6), pool)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	state := func() serverPlanState { return serverPlanStatus(panel) }

	if st := state(); st.State != planIncomplete || !strings.Contains(st.Reason, "has not published") {
		t.Errorf("no file: %+v", st)
	}
	writeControlFile(t, "acl-capability", "ok\nboot=B1\n")

	writeControlFile(t, addressPlanFileName, planFileText(panel, "B1", "agree"))
	if st := state(); st.State != planMatch {
		t.Errorf("equal: %+v", st)
	}
	// the same text, compared as parsed values: another spelling of the same addresses is still a match
	writeControlFile(t, addressPlanFileName, strings.Replace(planFileText(panel, "B1", "agree"), "fd00:16:100::1000-", "FD00:16:100:0:0:0:0:1000-", 1))
	if st := state(); st.State != planMatch {
		t.Errorf("another spelling: %+v", st)
	}

	writeControlFile(t, addressPlanFileName, planFileText(mk("172.16.100.0/24", "fd00:16:100::/64", "172.16.100.100-172.16.100.150"), "B1", "agree"))
	st := state()
	if st.State != planMismatch || !strings.Contains(st.Reason, "172.16.100.100 to 172.16.100.150") {
		t.Errorf("different range: %+v", st)
	}
	// same auto4 endpoints, another prefix: mismatch, not match
	other := mk("172.16.100.0/24", "fd00:16:100::/64", "")
	other.Net4 = netipPrefix("172.16.100.0/23")
	writeControlFile(t, addressPlanFileName, planFileText(other, "B1", "agree"))
	if st := state(); st.State != planMismatch {
		t.Errorf("other prefix: %+v", st)
	}
	// IPv6 on one side only
	writeControlFile(t, addressPlanFileName, planFileText(mk("172.16.100.0/24", "", ""), "B1", "agree"))
	if st := state(); st.State != planMismatch {
		t.Errorf("IPv6 on one side only: %+v", st)
	}

	writeControlFile(t, addressPlanFileName, planFileText(panel, "B1", "differ"))
	if st := state(); st.State != planIncomplete || !strings.Contains(st.Reason, "launch=differ") {
		t.Errorf("launch=differ: %+v", st)
	}
	writeControlFile(t, addressPlanFileName, planFileText(panel, "B2", "agree"))
	if st := state(); st.State != planIncomplete || !strings.Contains(st.Reason, "acl-capability") {
		t.Errorf("another boot id: %+v", st)
	}
	writeControlFile(t, addressPlanFileName, strings.Replace(planFileText(panel, "B1", "agree"), "auto4=", "autoX=", 1))
	if st := state(); st.State != planIncomplete || !strings.Contains(st.Reason, "auto4 is missing") {
		t.Errorf("key missing: %+v", st)
	}
	writeControlFile(t, addressPlanFileName, planFileText(panel, "B1", "agree"))
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(planPath, old, old); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.State != planIncomplete || !strings.Contains(st.Reason, "older than the lease") {
		t.Errorf("older than the lease: %+v", st)
	}
	t.Setenv("OVPN_ACL_LEASE", "3600")
	if st := state(); st.State != planMatch {
		t.Errorf("lease of an hour: %+v", st)
	}
}

func TestRS_G21_SavesInEachState(t *testing.T) {
	setup := func(t *testing.T) *addressPlan {
		setNetworks(t, "172.16.100.0/24", "")
		setupUsers(t, "alice")
		setupCcdDir(t, nil)
		setFlag(t, stateDir, t.TempDir())
		return useAddressPlan(t, "")
	}
	t.Run("incomplete: a list is refused, a plain assignment is accepted and says so", func(t *testing.T) {
		setup(t)
		status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
		want := "Cannot confirm that 172.16.100.200 is a fixed address on the running VPN server (the VPN server has not published its address plan). Nothing was changed."
		if status != 422 || msg != want {
			t.Errorf("list = %d %q\nwant 422 %q", status, msg, want)
		}
		status, msg = saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)
		if status != 200 || !strings.Contains(msg, "not confirmed against the VPN server") {
			t.Errorf("plain assignment = %d %q", status, msg)
		}
		// an existing list on unchanged addresses is not an assignment: edit allowed while incomplete
		writeControlFile(t, "acl-capability", "ok\nboot=B1\n")
		panel := currentAddrPlan
		writeControlFile(t, addressPlanFileName, planFileText(panel, "B1", "agree"))
		mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
		if err := os.Remove(filepath.Join(banControlDir(), addressPlanFileName)); err != nil {
			t.Fatal(err)
		}
		mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"},{"Network":"10.0.6.0/24"}]}`)
		// but a changed address with a list is refused
		if status, _ := saveJSON(t, `{"User":"alice","ClientAddress":"172.16.100.201","AccessList":[{"Network":"10.0.5.0/24"}]}`); status != 422 {
			t.Errorf("changed address with a list while incomplete: %d", status)
		}
	})
	t.Run("mismatch: an address that is not in both fixed sets is refused", func(t *testing.T) {
		panel := setup(t)
		writeControlFile(t, "acl-capability", "ok\nboot=B1\n")
		server, _ := computeAddressPlan(panel.Net4, netipPrefixOrZero(""), "172.16.100.2-172.16.100.254")
		writeControlFile(t, addressPlanFileName, planFileText(server, "B1", "agree"))
		status, msg := saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`"}`)
		if status != 422 || !strings.Contains(msg, "disagree about the address plan") {
			t.Errorf("save = %d %q", status, msg)
		}
		status, msg = saveJSON(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
		if status != 422 || !strings.Contains(msg, "inside it (172.16.100.2 to 172.16.100.254)") {
			t.Errorf("list = %d %q (the server's automatic range must be named)", status, msg)
		}
	})
	t.Run("match: a list is saved", func(t *testing.T) {
		panel := setup(t)
		writeControlFile(t, "acl-capability", "ok\nboot=B1\n")
		writeControlFile(t, addressPlanFileName, planFileText(panel, "B1", "agree"))
		msg := mustSave(t, `{"User":"alice","ClientAddress":"`+aclAddr4+`","AccessList":[{"Network":"10.0.5.0/24"}]}`)
		if msg != "ccd updated successfully" {
			t.Errorf("answer = %q", msg)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// RS_G23: the panel starts with ccd files in conflict and changes none of them

func TestRS_G23_PublishingChangesNoCcdFile(t *testing.T) {
	setNetworks(t, "172.16.100.0/24", "")
	setupUsers(t, "alice", "bob")
	files := map[string]string{
		"alice": "ifconfig-push 172.16.100.50 255.255.255.0\n",
		"bob":   "ifconfig-push 172.16.100.200 255.255.255.0\npush \"route 10.0.0.0 255.0.0.0\"\n",
	}
	dir := setupCcdDir(t, files)
	setFlag(t, stateDir, t.TempDir())
	useAddressPlan(t, "")
	past := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	for name := range files {
		if err := os.Chtimes(filepath.Join(dir, name), past, past); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := publishPolicyManifest(nil); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !fi.ModTime().Equal(past) || readT(t, filepath.Join(dir, name)) != content {
			t.Errorf("%s changed: %v %v", name, fi, err)
		}
	}
	m, err := parseManifest([]byte(readT(t, filepath.Join(dir, aclManifestName))))
	if err != nil || len(m.Entries) != 2 || m.Serial != 1 {
		t.Errorf("manifest = %+v %v (a legacy user has an entry too)", m, err)
	}
	// publishing again with nothing changed writes nothing and keeps the serial
	if serial, err := publishPolicyManifest(nil); err != nil || serial != 1 {
		t.Errorf("second publish = %d %v", serial, err)
	}
}
