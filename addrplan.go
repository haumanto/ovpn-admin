package main

// The address plan of the panel (RANGE-SPLIT.md sections 2 and 4): the VPN network is split into an automatic range,
// which the server hands out by itself, and a fixed range, where the panel may reserve an address for one user.
// This file holds the arithmetic, the rules FA1 to FA4 (V10 of SPEC.md), the reading of the server's own plan file
// and GET api/address-plan. It changes no ccd file and starts nothing.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	poolRangeSourceDefault = "default"
	poolRangeSourceSetting = "OVPN_POOL_RANGE"
	aclLeaseDefaultSeconds = 120
	addressPlanFileName    = "address-plan"
)

type addrRange struct {
	First, Last netip.Addr
}

func (r addrRange) contains(a netip.Addr) bool {
	return a.IsValid() && r.First.IsValid() && a.BitLen() == r.First.BitLen() &&
		a.Compare(r.First) >= 0 && a.Compare(r.Last) <= 0
}

func (r addrRange) text() string { return r.First.String() + "-" + r.Last.String() }

// count is the number of addresses in the range; the ranges of this file never exceed 2^64.
func (r addrRange) count() uint64 {
	if r.First.Is4() {
		return uint64(addrToU32(r.Last)) - uint64(addrToU32(r.First)) + 1
	}
	a, b := r.First.As16(), r.Last.As16()
	return binary.BigEndian.Uint64(b[8:]) - binary.BigEndian.Uint64(a[8:]) + 1
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func u32ToAddr(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// addrAdd6 adds n to an IPv6 address.
func addrAdd6(a netip.Addr, n uint64) netip.Addr {
	b := a.As16()
	lo := binary.BigEndian.Uint64(b[8:])
	hi := binary.BigEndian.Uint64(b[:8])
	sum := lo + n
	if sum < lo {
		hi++
	}
	binary.BigEndian.PutUint64(b[8:], sum)
	binary.BigEndian.PutUint64(b[:8], hi)
	return netip.AddrFrom16(b)
}

// addressPlan is the plan of `ovpn-pool.sh plan` (RANGE-SPLIT.md 2.5), as the panel computes it and as the server
// publishes it.
type addressPlan struct {
	Net4         netip.Prefix
	Auto4        addrRange
	Fixed4       []addrRange
	Source       string
	Net6         netip.Prefix // zero when IPv6 is off
	Srv6Local    netip.Addr
	Srv6Remote   netip.Addr
	Pool6Base    netip.Prefix
	Auto6        addrRange
	Fixed6Room   bool
	AutoCapacity uint64
}

func (p *addressPlan) auto4Count() uint64 { return p.Auto4.count() }
func (p *addressPlan) auto6Count() uint64 {
	if !p.Net6.IsValid() {
		return 0
	}
	return p.Auto6.count()
}
func (p *addressPlan) fixed4Count() (n uint64) {
	for _, r := range p.Fixed4 {
		n += r.count()
	}
	return
}

func (p *addressPlan) inAuto4(a netip.Addr) bool { return p.Auto4.contains(a) }
func (p *addressPlan) inAuto6(a netip.Addr) bool {
	return p.Net6.IsValid() && p.Auto6.contains(a)
}

// inFixed4 / inFixed6: membership in the usable fixed set (RANGE-SPLIT.md 4.1).
func (p *addressPlan) inFixed4(a netip.Addr) bool {
	for _, r := range p.Fixed4 {
		if r.contains(a) {
			return true
		}
	}
	return false
}

func (p *addressPlan) inFixed6(a netip.Addr) bool {
	if !p.Net6.IsValid() || !a.Is6() || !p.Net6.Contains(a) {
		return false
	}
	return a != p.Net6.Addr() && a != p.Srv6Local && !p.Auto6.contains(a)
}

// fixed4Text is `192.168.100.192 to 192.168.100.254`, or two ranges joined by ` and `.
func (p *addressPlan) fixed4Text() string {
	parts := make([]string, 0, len(p.Fixed4))
	for _, r := range p.Fixed4 {
		parts = append(parts, r.First.String()+" to "+r.Last.String())
	}
	return strings.Join(parts, " and ")
}

func poolRangeError(v, format string, a ...any) error {
	return fmt.Errorf("OVPN_POOL_RANGE \"%s\""+format, append([]any{v}, a...)...)
}

// parsePoolRange parses OVPN_POOL_RANGE for a network. Messages: RANGE-SPLIT.md 2.2, in the order of its table.
func parsePoolRange(v string, net4 netip.Prefix) (addrRange, error) {
	first, last, ok := strings.Cut(v, "-")
	var a, b netip.Addr
	var e1, e2 error
	if ok && !strings.Contains(last, "-") && !strings.ContainsAny(v, " \t") {
		a, e1 = netip.ParseAddr(first)
		b, e2 = netip.ParseAddr(last)
	}
	if !ok || strings.Contains(last, "-") || strings.ContainsAny(v, " \t") || e1 != nil || e2 != nil || !a.Is4() || !b.Is4() {
		return addrRange{}, fmt.Errorf("OVPN_POOL_RANGE \"%s\" must be FIRST-LAST, two IPv4 addresses, for example 192.168.100.2-192.168.100.191", v)
	}
	n := addrToU32(net4.Masked().Addr())
	size := uint64(1) << (32 - net4.Bits())
	lo, hi := uint64(n)+2, uint64(n)+size-2
	for _, x := range []netip.Addr{a, b} {
		if u := uint64(addrToU32(x)); u < lo || u > hi {
			return addrRange{}, poolRangeError(v, ": %s is not a client address of %s (usable: %s to %s)", x, net4, u32ToAddr(uint32(lo)), u32ToAddr(uint32(hi)))
		}
	}
	if a.Compare(b) > 0 {
		return addrRange{}, poolRangeError(v, ": the first address is above the last")
	}
	cnt := uint64(addrToU32(b)) - uint64(addrToU32(a)) + 1
	if cnt < 2 || cnt > 65536 {
		return addrRange{}, poolRangeError(v, " holds %d address(es); the automatic range needs at least 2 and at most 65536", cnt)
	}
	return addrRange{First: a, Last: b}, nil
}

// computeAddressPlan is the rule of RANGE-SPLIT.md 2: by default the first three quarters of the network are automatic
// (N+2 to N+3S/4-1) and the rest, up to N+S-2, is fixed; OVPN_POOL_RANGE names another automatic range; the IPv6
// automatic range starts where OpenVPN starts it and holds as many addresses as the IPv4 one.
func computeAddressPlan(v4, v6 netip.Prefix, poolRange string) (*addressPlan, error) {
	if !v4.IsValid() || !v4.Addr().Is4() || v4.Bits() < 1 || v4.Bits() > 30 {
		return nil, errors.New("the IPv4 network is not valid")
	}
	v4 = v4.Masked()
	p := &addressPlan{Net4: v4, Source: poolRangeSourceDefault}
	n := uint64(addrToU32(v4.Addr()))
	size := uint64(1) << (32 - v4.Bits())
	usableLo, usableHi := n+2, n+size-2
	var autoLo, autoHi uint64
	if poolRange == "" {
		autoLo, autoHi = n+2, n+3*size/4-1
	} else {
		r, err := parsePoolRange(poolRange, v4)
		if err != nil {
			return nil, err
		}
		p.Source = poolRangeSourceSetting
		autoLo, autoHi = uint64(addrToU32(r.First)), uint64(addrToU32(r.Last))
	}
	p.Auto4 = addrRange{First: u32ToAddr(uint32(autoLo)), Last: u32ToAddr(uint32(autoHi))}
	// the fixed range: the usable addresses minus the automatic ones, in at most two pieces
	if usableLo < autoLo {
		p.Fixed4 = append(p.Fixed4, addrRange{First: u32ToAddr(uint32(usableLo)), Last: u32ToAddr(uint32(autoLo - 1))})
	}
	if autoHi+1 <= usableHi {
		p.Fixed4 = append(p.Fixed4, addrRange{First: u32ToAddr(uint32(autoHi + 1)), Last: u32ToAddr(uint32(usableHi))})
	}
	p.AutoCapacity = p.auto4Count()

	if v6.IsValid() {
		v6 = v6.Masked()
		p.Net6 = v6
		p.Srv6Local = addrAdd6(v6.Addr(), 1)
		p.Srv6Remote = addrAdd6(v6.Addr(), 2)
		c4 := p.auto4Count()
		var start, c6 uint64
		var fixedRoom bool
		if v6.Bits() <= 111 {
			start, c6, fixedRoom = 0x1000, c4, true
		} else {
			start = 2
			host := uint64(1) << (128 - v6.Bits())
			c6 = host - 2
			if c4 < c6 {
				c6 = c4
			}
			fixedRoom = host-2 > c6
		}
		first := addrAdd6(v6.Addr(), start)
		p.Auto6 = addrRange{First: first, Last: addrAdd6(first, c6-1)}
		p.Pool6Base = netip.PrefixFrom(first, v6.Bits())
		p.Fixed6Room = fixedRoom
		if c6 < p.AutoCapacity {
			p.AutoCapacity = c6
		}
	}
	return p, nil
}

// logLine is the line the panel logs at start (RANGE-SPLIT.md 4.1).
func (p *addressPlan) logLine() string {
	fixed := p.fixed4Text()
	if fixed == "" {
		fixed = "none"
	}
	s := fmt.Sprintf("Address plan: automatic %s to %s (%d), fixed %s (%d)", p.Auto4.First, p.Auto4.Last, p.auto4Count(), fixed, p.fixed4Count())
	if p.Net6.IsValid() {
		s += fmt.Sprintf("; IPv6 automatic %s to %s", p.Auto6.First, p.Auto6.Last)
	}
	s += " (source: " + p.Source + ")"
	if p.AutoCapacity < p.auto4Count() {
		s += fmt.Sprintf("; at most %d automatic clients at once", p.AutoCapacity)
	}
	return s
}

// currentAddrPlan is the plan of the networks the panel was started with, set by initNetworkConfig.
var currentAddrPlan *addressPlan

// activeAddressPlan returns the plan for the networks the panel is using now, or nil when there is none (the panel always
// has one after initNetworkConfig; a plan computed for other networks is no plan for these).
func activeAddressPlan() *addressPlan {
	p := currentAddrPlan
	if p == nil || p.Net4 != ovpnNetworkV4 || p.Net6 != ovpnNetworkV6 {
		return nil
	}
	return p
}

// ---------------------------------------------------------------------------------------------------------------
// the server's own plan (RANGE-SPLIT.md 4.1): <queue directory>/address-plan

const (
	planMatch      = "match"
	planMismatch   = "mismatch"
	planIncomplete = "incomplete"
)

type serverPlanState struct {
	State  string
	Reason string
	Server *addressPlan // parsed plan file, set for match and mismatch
}

func aclLease() time.Duration {
	if v := strings.TrimSpace(os.Getenv("OVPN_ACL_LEASE")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return aclLeaseDefaultSeconds * time.Second
}

func parseRangeText(s string) (addrRange, error) {
	f, l, ok := strings.Cut(s, "-")
	if !ok {
		return addrRange{}, errors.New("not FIRST-LAST")
	}
	a, e1 := netip.ParseAddr(f)
	b, e2 := netip.ParseAddr(l)
	if e1 != nil || e2 != nil || a.BitLen() != b.BitLen() || a.Compare(b) > 0 {
		return addrRange{}, errors.New("not FIRST-LAST")
	}
	return addrRange{First: a, Last: b}, nil
}

// readServerPlan reads and parses the file. A key that is missing, or a value that does not parse, is an error.
func readServerPlanFile(path string) (plan *addressPlan, boot, launch string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", "", err
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	need := func(k string) (string, error) {
		v, ok := kv[k]
		if !ok {
			return "", fmt.Errorf("the key %s is missing", k)
		}
		return v, nil
	}
	plan = &addressPlan{}
	v, e := need("net4")
	if e != nil {
		return nil, "", "", e
	}
	if plan.Net4, e = netip.ParsePrefix(v); e != nil {
		return nil, "", "", errors.New("net4 does not parse")
	}
	plan.Net4 = plan.Net4.Masked()
	if v, e = need("auto4"); e != nil {
		return nil, "", "", e
	}
	if plan.Auto4, e = parseRangeText(v); e != nil {
		return nil, "", "", errors.New("auto4 does not parse")
	}
	if v, e = need("fixed4"); e != nil {
		return nil, "", "", e
	}
	for _, f := range strings.Fields(v) {
		r, pe := parseRangeText(f)
		if pe != nil {
			return nil, "", "", errors.New("fixed4 does not parse")
		}
		plan.Fixed4 = append(plan.Fixed4, r)
	}
	if v6, ok := kv["net6"]; ok {
		if plan.Net6, e = netip.ParsePrefix(v6); e != nil {
			return nil, "", "", errors.New("net6 does not parse")
		}
		plan.Net6 = plan.Net6.Masked()
		if v, e = need("srv6_local"); e != nil {
			return nil, "", "", e
		}
		lp, pe := netip.ParsePrefix(v)
		if pe != nil {
			return nil, "", "", errors.New("srv6_local does not parse")
		}
		plan.Srv6Local = lp.Addr()
		if v, e = need("srv6_remote"); e != nil {
			return nil, "", "", e
		}
		if plan.Srv6Remote, e = netip.ParseAddr(v); e != nil {
			return nil, "", "", errors.New("srv6_remote does not parse")
		}
		if v, e = need("pool6_base"); e != nil {
			return nil, "", "", e
		}
		if plan.Pool6Base, e = netip.ParsePrefix(v); e != nil {
			return nil, "", "", errors.New("pool6_base does not parse")
		}
		if v, e = need("auto6"); e != nil {
			return nil, "", "", e
		}
		if plan.Auto6, e = parseRangeText(v); e != nil {
			return nil, "", "", errors.New("auto6 does not parse")
		}
		if v, e = need("fixed6_room"); e != nil {
			return nil, "", "", e
		}
		switch v {
		case "yes":
			plan.Fixed6Room = true
		case "no":
		default:
			return nil, "", "", errors.New("fixed6_room is neither yes nor no")
		}
	}
	if boot, e = need("boot"); e != nil {
		return nil, "", "", e
	}
	if launch, e = need("launch"); e != nil {
		return nil, "", "", e
	}
	plan.Source = kv["source"]
	return plan, boot, launch, nil
}

func fixedRangesEqual(a, b []addrRange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// plansEqual compares every value of RANGE-SPLIT.md 4.1 as parsed networks and addresses. IPv6 on one side only differs.
func plansEqual(a, b *addressPlan) bool {
	if a.Net4 != b.Net4 || a.Auto4 != b.Auto4 || !fixedRangesEqual(a.Fixed4, b.Fixed4) || a.Net6 != b.Net6 {
		return false
	}
	if a.Net6.IsValid() {
		return a.Srv6Local == b.Srv6Local && a.Srv6Remote == b.Srv6Remote && a.Pool6Base == b.Pool6Base &&
			a.Auto6 == b.Auto6 && a.Fixed6Room == b.Fixed6Room
	}
	return true
}

// serverPlanStatus is read on each use and never cached. match: present, fresh, launch=agree, the boot id of
// acl-capability, and every value equal. mismatch: all of that but a value differs. incomplete: anything else.
func serverPlanStatus(panel *addressPlan) serverPlanState {
	dir := banControlDir()
	if dir == "" {
		return serverPlanState{State: planIncomplete, Reason: "no state directory is configured (--state.dir)"}
	}
	path := filepath.Join(dir, addressPlanFileName)
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return serverPlanState{State: planIncomplete, Reason: "the VPN server has not published its address plan"}
	}
	if err != nil {
		return serverPlanState{State: planIncomplete, Reason: "the server's address plan cannot be read: " + err.Error()}
	}
	server, boot, launch, err := readServerPlanFile(path)
	if err != nil {
		return serverPlanState{State: planIncomplete, Reason: "the server's address plan cannot be read: " + err.Error()}
	}
	if launch != "agree" {
		return serverPlanState{State: planIncomplete, Reason: "the VPN server was not started with this address plan (launch=" + launch + ")"}
	}
	if capab := readAclCapability(); capab.Boot == "" || capab.Boot != boot {
		return serverPlanState{State: planIncomplete, Reason: "the address plan belongs to another life of the VPN server than acl-capability"}
	}
	if time.Since(fi.ModTime()) > aclLease() {
		return serverPlanState{State: planIncomplete, Reason: "the server's address plan is older than the lease"}
	}
	if plansEqual(panel, server) {
		return serverPlanState{State: planMatch, Server: server}
	}
	return serverPlanState{State: planMismatch, Server: server,
		Reason: fmt.Sprintf("panel: %s automatic %s to %s, server: %s automatic %s to %s",
			panel.Net4, panel.Auto4.First, panel.Auto4.Last, server.Net4, server.Auto4.First, server.Auto4.Last)}
}

// ---------------------------------------------------------------------------------------------------------------
// validation of a save: V10 = FA1 to FA4 (RANGE-SPLIT.md 4.3)

func fieldName(a netip.Addr) string {
	if a.Is6() {
		return "ClientAddressIPv6"
	}
	return "ClientAddress"
}

// autoRangeText is `a to b` of the automatic range of the family of a.
func (p *addressPlan) autoRangeText(a netip.Addr) string {
	if a.Is6() {
		return p.Auto6.First.String() + " to " + p.Auto6.Last.String()
	}
	return p.Auto4.First.String() + " to " + p.Auto4.Last.String()
}

func notConfirmedMsg(a netip.Addr, reason string) error {
	return aclValidationError("Cannot confirm that %s is a fixed address on the running VPN server (%s). Nothing was changed.", a, reason)
}

// fa3Message is the message of FA3 for an address inside an automatic range.
func fa3Message(p *addressPlan, user string, a netip.Addr) error {
	if a.Is6() {
		return aclValidationError("An access list needs a fixed address outside the automatic range. %s has %s, which is inside it (%s). Move it to any other address in %s first",
			user, a, p.autoRangeText(a), p.Net6)
	}
	return aclValidationError("An access list needs a fixed address outside the automatic range. %s has %s, which is inside it (%s). Move the address to %s first",
		user, a, p.autoRangeText(a), p.fixed4Text())
}

// checkAddressPlanRules is V10. addrs are the addresses the save would store (the zero Addr for "dynamic"), stored are
// the ones the user's file holds now. listAfter says whether the list after this save is not empty and firstList whether
// this save gives a user without a list the first one.
//
// Order: FA3 first, then FA1, FA2 and FA4 with the exception that keeping a stored address is not assigning one (when
// the user has no list after the save), then the caller checks the duplicates.
func checkAddressPlanRules(user string, addrs, stored []netip.Addr, listAfter, firstList bool) error {
	plan := activeAddressPlan()
	if plan == nil {
		return nil
	}
	storedHas := func(a netip.Addr) bool {
		for _, s := range stored {
			if s.IsValid() && canonicalAddr(s) == canonicalAddr(a) {
				return true
			}
		}
		return false
	}
	var st serverPlanState
	if len(addrs) > 0 {
		st = serverPlanStatus(plan)
	}

	// FA3: a list needs both addresses to be positive members of the usable fixed set of the running server
	if listAfter {
		// first the plain case, an address inside an automatic range, for every family
		for _, a := range addrs {
			if a.IsValid() && ((a.Is4() && plan.inAuto4(a)) || (a.Is6() && plan.inAuto6(a))) {
				return fa3Message(plan, user, a)
			}
		}
		for _, a := range addrs {
			if !a.IsValid() {
				continue
			}
			member := (a.Is4() && plan.inFixed4(a)) || (a.Is6() && plan.inFixed6(a))
			if !member {
				return notConfirmedMsg(a, "it is not in the fixed range of this panel's address plan")
			}
			switch st.State {
			case planIncomplete:
				if !storedHas(a) || firstList {
					return notConfirmedMsg(a, st.Reason)
				}
			case planMismatch:
				if (a.Is4() && st.Server.inAuto4(a)) || (a.Is6() && st.Server.inAuto6(a)) {
					return fa3Message(st.Server, user, a)
				}
				if !((a.Is4() && st.Server.inFixed4(a)) || (a.Is6() && st.Server.inFixed6(a))) {
					return notConfirmedMsg(a, "the panel and the VPN server disagree about the address plan")
				}
			}
		}
	}

	// FA1, FA2, FA4: a new fixed address
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if storedHas(a) && !listAfter {
			continue // keeping is not assigning
		}
		v4 := a.Is4()
		noFixed := (v4 && len(plan.Fixed4) == 0) || (!v4 && !plan.Fixed6Room)
		switch {
		case noFixed:
			network := plan.Net4
			if !v4 {
				network = plan.Net6
			}
			return aclValidationError("%s \"%s\": this server has no fixed addresses, the automatic range covers the whole network %s", fieldName(a), a, network)
		case v4 && plan.inAuto4(a):
			return aclValidationError("ClientAddress \"%s\" is in the automatic range (%s to %s), which the server hands out by itself. Fixed addresses on this server: %s",
				a, plan.Auto4.First, plan.Auto4.Last, plan.fixed4Text())
		case !v4 && plan.inAuto6(a):
			return aclValidationError("ClientAddressIPv6 \"%s\" is in the automatic range (%s to %s), which the server hands out by itself. Use any other address in %s",
				a, plan.Auto6.First, plan.Auto6.Last, plan.Net6)
		}
		if st.State == planMismatch {
			ok := (v4 && st.Server.inFixed4(a)) || (!v4 && st.Server.inFixed6(a))
			if !ok {
				return aclValidationError("%s \"%s\" is not accepted: the panel and the VPN server disagree about the address plan (%s). Nothing was changed.", fieldName(a), a, st.Reason)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------------------------------------------
// GET api/address-plan (RANGE-SPLIT.md 4.2)

type planRangeJSON struct {
	First string `json:"first"`
	Last  string `json:"last"`
	Count uint64 `json:"count"`
}

type planV4JSON struct {
	Network   string          `json:"network"`
	Automatic planRangeJSON   `json:"automatic"`
	Fixed     []planRangeJSON `json:"fixed"`
	Capacity  uint64          `json:"capacity"`
}

type planV6JSON struct {
	Network        string        `json:"network"`
	Automatic      planRangeJSON `json:"automatic"`
	FixedAvailable bool          `json:"fixedAvailable"`
	Capacity       uint64        `json:"capacity"`
}

type planConflictJSON struct {
	User    string `json:"user"`
	Family  string `json:"family"`
	Address string `json:"address"`
	Range   string `json:"range,omitempty"`
}

type planUncheckedJSON struct {
	User   string `json:"user"`
	Reason string `json:"reason"`
}

type planServerAutoJSON struct {
	Auto4 string `json:"auto4"`
	Auto6 string `json:"auto6,omitempty"`
}

type addressPlanJSON struct {
	IPv4            planV4JSON          `json:"ipv4"`
	IPv6            *planV6JSON         `json:"ipv6"`
	Source          string              `json:"source"`
	Server          string              `json:"server"`
	ServerReason    string              `json:"serverReason,omitempty"`
	ServerAutomatic *planServerAutoJSON `json:"serverAutomatic"`
	Conflicts       []planConflictJSON  `json:"conflicts"`
	Unchecked       []planUncheckedJSON `json:"unchecked"`
}

func rangeJSON(r addrRange) planRangeJSON {
	return planRangeJSON{First: r.First.String(), Last: r.Last.String(), Count: r.count()}
}

// ccdInventoryItem is one ccd entry as the conflict scan reads it.
type ccdInventoryItem struct {
	Name string
	Text string
	Err  string // set: the entry could not be checked
}

// ccdInventory lists what the conflict scan reads, by the three rules of RANGE-SPLIT.md 2.5: every regular file whose
// name does not start with `+` (a name starting with `.` is a user like any other); the names of a valid manifest's `file`
// lines when there is one; an entry that cannot be read is "not checked", never "clean". On Kubernetes: the client
// secrets without the retired ones.
func ccdInventory() (items []ccdInventoryItem, global string) {
	if *storageBackend == "kubernetes.secrets" {
		if app.KubeClient == nil {
			return nil, "the Kubernetes client is not initialised, the secrets were NOT checked"
		}
		secrets, err := app.secretsGetByLabels(fmt.Sprintf("%s=,%s=%s", labelKeyIndexTxt, labelKeyType, labelValueClientAuth))
		if err != nil {
			return nil, "the client secrets cannot be listed, they were NOT checked: " + err.Error()
		}
		for _, s := range secrets.Items {
			if s.Labels["revokedForever"] == "true" {
				continue
			}
			data, ok := s.Data["ccd"]
			if !ok || len(data) == 0 {
				continue
			}
			items = append(items, ccdInventoryItem{Name: s.Labels[labelKeyName], Text: string(data)})
		}
		return items, ""
	}

	var names []string
	m, present, _, merr := readManifestFile()
	if present && merr == nil {
		names = m.Files
	} else {
		entries, err := os.ReadDir(*ccdDir)
		if err != nil {
			return nil, "the ccd directory cannot be read, fixed addresses were NOT checked: " + err.Error()
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "+") || !e.Type().IsRegular() {
				continue
			}
			names = append(names, e.Name())
		}
	}
	for _, name := range names {
		if strings.HasPrefix(name, "+") || !usernameIsPathSafe(name) {
			continue
		}
		path := filepath.Join(*ccdDir, name)
		fi, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			items = append(items, ccdInventoryItem{Name: name, Err: "listed in the manifest but missing"})
			continue
		case err != nil || !fi.Mode().IsRegular():
			items = append(items, ccdInventoryItem{Name: name, Err: "unreadable"})
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			items = append(items, ccdInventoryItem{Name: name, Err: "unreadable"})
			continue
		}
		items = append(items, ccdInventoryItem{Name: name, Text: string(data)})
	}
	return items, ""
}

// ccdFixedAddresses reads the fixed addresses of a ccd text for the scan. The address of a family is the one of the
// last matching directive (as parseCcdText keeps it); a file with more than one directive of a family is ambiguous and
// is reported as not checked.
func ccdFixedAddresses(text string) (v4, v6 netip.Addr, reason string) {
	n4, n6 := 0, 0
	var s4, s6 string
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "ifconfig-push":
			n4++
			s4 = f[1]
		case "ifconfig-ipv6-push":
			n6++
			s6, _, _ = strings.Cut(f[1], "/")
		}
	}
	switch {
	case n4 > 1:
		return v4, v6, "more than one ifconfig-push line"
	case n6 > 1:
		return v4, v6, "more than one ifconfig-ipv6-push line"
	}
	if n4 == 1 {
		a, err := netip.ParseAddr(s4)
		if err != nil || !a.Is4() {
			return v4, v6, "address does not parse"
		}
		v4 = a
	}
	if n6 == 1 {
		a, err := netip.ParseAddr(s6)
		if err != nil || !a.Is6() {
			return v4, v6, "address does not parse"
		}
		v6 = a
	}
	return v4, v6, ""
}

func buildAddressPlanJSON(plan *addressPlan) addressPlanJSON {
	st := serverPlanStatus(plan)
	out := addressPlanJSON{
		Source:       plan.Source,
		Server:       st.State,
		ServerReason: "",
		Conflicts:    []planConflictJSON{},
		Unchecked:    []planUncheckedJSON{},
	}
	if st.State != planMatch {
		out.ServerReason = st.Reason
	}
	out.IPv4 = planV4JSON{Network: plan.Net4.String(), Automatic: rangeJSON(plan.Auto4), Fixed: []planRangeJSON{}, Capacity: plan.AutoCapacity}
	for _, r := range plan.Fixed4 {
		out.IPv4.Fixed = append(out.IPv4.Fixed, rangeJSON(r))
	}
	if plan.Net6.IsValid() {
		out.IPv6 = &planV6JSON{Network: plan.Net6.String(), Automatic: rangeJSON(plan.Auto6), FixedAvailable: plan.Fixed6Room, Capacity: plan.AutoCapacity}
	}
	if st.State == planMismatch {
		sa := &planServerAutoJSON{Auto4: st.Server.Auto4.text()}
		if st.Server.Net6.IsValid() {
			sa.Auto6 = st.Server.Auto6.text()
		}
		out.ServerAutomatic = sa
	}

	items, global := ccdInventory()
	if global != "" {
		out.Unchecked = append(out.Unchecked, planUncheckedJSON{User: "", Reason: global})
	}
	for _, it := range items {
		if it.Err != "" {
			out.Unchecked = append(out.Unchecked, planUncheckedJSON{User: it.Name, Reason: it.Err})
			continue
		}
		v4, v6, reason := ccdFixedAddresses(it.Text)
		if reason != "" {
			out.Unchecked = append(out.Unchecked, planUncheckedJSON{User: it.Name, Reason: reason})
			continue
		}
		rangeOf := func(a netip.Addr) (string, bool) {
			panel := (a.Is4() && plan.inAuto4(a)) || (a.Is6() && plan.inAuto6(a))
			server := st.State == planMismatch && ((a.Is4() && st.Server.inAuto4(a)) || (a.Is6() && st.Server.inAuto6(a)))
			switch {
			case panel && server:
				return "both", true
			case panel:
				return "panel", st.State == planMismatch
			case server:
				return "server", true
			}
			return "", false
		}
		for _, a := range []netip.Addr{v4, v6} {
			if !a.IsValid() {
				continue
			}
			r, show := rangeOf(a)
			if r == "" {
				continue
			}
			c := planConflictJSON{User: it.Name, Family: "ipv4", Address: a.String()}
			if a.Is6() {
				c.Family = "ipv6"
			}
			if show {
				c.Range = r
			}
			out.Conflicts = append(out.Conflicts, c)
		}
	}
	sort.Slice(out.Conflicts, func(i, j int) bool {
		if out.Conflicts[i].User != out.Conflicts[j].User {
			return out.Conflicts[i].User < out.Conflicts[j].User
		}
		return out.Conflicts[i].Family < out.Conflicts[j].Family
	})
	sort.Slice(out.Unchecked, func(i, j int) bool { return out.Unchecked[i].User < out.Unchecked[j].User })
	return out
}

// addressPlanHandler is GET api/address-plan, read-only, served on master and slave.
func (oAdmin *OvpnAdmin) addressPlanHandler(w http.ResponseWriter, r *http.Request) {
	log.Info(r.RemoteAddr, " ", r.URL.Path)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	plan := activeAddressPlan()
	if plan == nil {
		http.Error(w, "the address plan is not initialised", http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(buildAddressPlanJSON(plan))
	if err != nil {
		http.Error(w, "cannot render the address plan", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
