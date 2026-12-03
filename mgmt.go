package main

import (
	"bufio"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	mgmtDialTimeout     = 5 * time.Second
	mgmtIOTimeout       = 10 * time.Second
	mgmtStartupAttempts = 10
	mgmtStartupDelay    = 2 * time.Second
)

type clientStatus struct {
	CommonName              string
	RealAddress             string
	BytesReceived           string
	BytesSent               string
	ConnectedSince          string
	VirtualAddress          string
	VirtualAddressIPv6      string
	LastRef                 string
	ConnectedSinceFormatted string
	LastRefFormatted        string
	ConnectedTo             string

	connectedSinceUnix int64
	lastRefUnix        int64
	// username is the "Username" column of status 3: the name OpenVPN took from the login. It is "UNDEF" for a client whose
	// password was refused and for one not authenticated yet. Like connectedSinceUnix it is kept out of every answer and page
	// (lower case, no JSON); only the session witness of the re-hash reads it (rehash_witness.go).
	username string
}

// Column layout of OpenVPN 2.4; used only if the status output has no HEADER lines.
var (
	defaultClientListColumns   = []string{"Common Name", "Real Address", "Virtual Address", "Virtual IPv6 Address", "Bytes Received", "Bytes Sent", "Connected Since", "Connected Since (time_t)", "Username", "Client ID", "Peer ID"}
	defaultRoutingTableColumns = []string{"Virtual Address", "Common Name", "Real Address", "Last Ref", "Last Ref (time_t)"}
)

// mgmtDial connects to a management interface and reads the welcome message.
func mgmtDial(addr string) (net.Conn, *bufio.Reader, error) {
	conn, err := net.DialTimeout("tcp", addr, mgmtDialTimeout)
	if err != nil {
		return nil, nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(mgmtIOTimeout)); err != nil {
		conn.Close()
		return nil, nil, err
	}

	reader := bufio.NewReader(conn)
	// >INFO:OpenVPN Management Interface Version 3 -- type 'help' for more info
	if _, err := mgmtReadUntil(reader, func(line string) bool { return strings.HasPrefix(line, ">INFO:") }); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("reading welcome message: %w", err)
	}

	return conn, reader, nil
}

// mgmtReadUntil reads lines until done returns true for one of them.
func mgmtReadUntil(reader *bufio.Reader, done func(line string) bool) (string, error) {
	var out strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			line = strings.TrimRight(line, "\r\n")
			out.WriteString(line)
			out.WriteByte('\n')
			if done(line) {
				return out.String(), nil
			}
		}
		if err != nil {
			return out.String(), err
		}
	}
}

// mgmtCommand sends one command to a management interface and returns the response.
func mgmtCommand(addr, command string, done func(line string) bool) (string, error) {
	conn, reader, err := mgmtDial(addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte(command + "\n")); err != nil {
		return "", err
	}

	return mgmtReadUntil(reader, done)
}

func isMgmtEnd(line string) bool {
	return line == "END" || strings.HasPrefix(line, "ERROR:")
}

func isMgmtResult(line string) bool {
	return strings.HasPrefix(line, "SUCCESS:") || strings.HasPrefix(line, "ERROR:")
}

func mgmtTableColumns(columns []string) map[string]int {
	m := make(map[string]int, len(columns))
	for i, name := range columns {
		// field 0 of a record is the record type (CLIENT_LIST, ROUTING_TABLE)
		m[strings.TrimSpace(name)] = i + 1
	}
	return m
}

func mgmtField(record []string, columns map[string]int, name string) string {
	i, ok := columns[name]
	if !ok || i >= len(record) {
		return ""
	}
	return strings.TrimSpace(record[i])
}

// mgmtTime returns unix time from a time_t column, falling back to the human readable column.
func mgmtTime(timeT, human string) int64 {
	if ts, err := strconv.ParseInt(timeT, 10, 64); err == nil && ts > 0 {
		return ts
	}
	for _, layout := range []string{stringDateFormat, time.ANSIC} {
		if t, err := time.ParseInLocation(layout, human, time.Local); err == nil {
			return t.Unix()
		}
	}
	return 0
}

func formatMgmtTime(ts int64, raw string) string {
	if ts > 0 {
		return time.Unix(ts, 0).Format(stringDateFormat)
	}
	return raw
}

func normalizeVirtualAddress(s string) string {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}

// normalizeRealAddress converts the "Real Address" column to netip.AddrPort/Addr
// string form. It strips "[AF_INET]"/"[AF_INET6]" prefixes, understands "[v6]:port",
// "v4:port", "v6:port" (the last colon is the port) and unmaps "::ffff:a.b.c.d".
// Unparseable values are returned unchanged.
func normalizeRealAddress(raw string) string {
	s := strings.TrimSpace(raw)
	for _, prefix := range []string{"[AF_INET6]", "[AF_INET]"} {
		s = strings.TrimPrefix(s, prefix)
	}

	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}

	// OpenVPN prints native IPv6 peers without a port; prefer that reading when the
	// value is a valid address on its own ("2001:db8::1:1194" is ambiguous).
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}

	if i := strings.LastIndex(s, ":"); i > 0 {
		host, portStr := s[:i], s[i+1:]
		port, perr := strconv.ParseUint(portStr, 10, 16)
		addr, aerr := netip.ParseAddr(host)
		if perr == nil && aerr == nil {
			return netip.AddrPortFrom(addr.Unmap(), uint16(port)).String()
		}
	}

	return raw
}

type mgmtRoute struct {
	virtualAddress string
	commonName     string
	realAddress    string
	lastRef        int64
	lastRefRaw     string
}

// parseMgmtStatus parses the output of the "status 3" (tab separated) management
// command. "status 2" (comma separated) output is understood as well.
// Columns are taken from the HEADER lines because they differ across OpenVPN versions.
func parseMgmtStatus(text, serverName string) []clientStatus {
	clientColumns := mgmtTableColumns(defaultClientListColumns)
	routeColumns := mgmtTableColumns(defaultRoutingTableColumns)

	var sessions []clientStatus
	var routes []mgmtRoute

scan:
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, ">") {
			continue
		}

		sep := "\t"
		if !strings.Contains(line, "\t") {
			sep = ","
		}
		record := strings.Split(line, sep)

		switch record[0] {
		case "END":
			break scan
		case "HEADER":
			if len(record) < 2 {
				continue
			}
			switch record[1] {
			case "CLIENT_LIST":
				clientColumns = mgmtTableColumns(record[2:])
			case "ROUTING_TABLE":
				routeColumns = mgmtTableColumns(record[2:])
			}
		case "CLIENT_LIST":
			connectedSinceRaw := mgmtField(record, clientColumns, "Connected Since")
			s := clientStatus{
				CommonName:         mgmtField(record, clientColumns, "Common Name"),
				RealAddress:        normalizeRealAddress(mgmtField(record, clientColumns, "Real Address")),
				BytesReceived:      mgmtField(record, clientColumns, "Bytes Received"),
				BytesSent:          mgmtField(record, clientColumns, "Bytes Sent"),
				VirtualAddress:     normalizeVirtualAddress(mgmtField(record, clientColumns, "Virtual Address")),
				VirtualAddressIPv6: normalizeVirtualAddress(mgmtField(record, clientColumns, "Virtual IPv6 Address")),
				ConnectedTo:        serverName,
				connectedSinceUnix: mgmtTime(mgmtField(record, clientColumns, "Connected Since (time_t)"), connectedSinceRaw),
				username:           mgmtField(record, clientColumns, "Username"),
			}
			s.ConnectedSince = formatMgmtTime(s.connectedSinceUnix, connectedSinceRaw)
			sessions = append(sessions, s)
		case "ROUTING_TABLE":
			lastRefRaw := mgmtField(record, routeColumns, "Last Ref")
			routes = append(routes, mgmtRoute{
				virtualAddress: mgmtField(record, routeColumns, "Virtual Address"),
				commonName:     mgmtField(record, routeColumns, "Common Name"),
				realAddress:    normalizeRealAddress(mgmtField(record, routeColumns, "Real Address")),
				lastRef:        mgmtTime(mgmtField(record, routeColumns, "Last Ref (time_t)"), lastRefRaw),
				lastRefRaw:     lastRefRaw,
			})
		}
	}

	for _, route := range routes {
		// iroute entries (networks behind a client) are printed as network/bits;
		// cached host routes to such networks get the "C" flag appended ("10.20.0.5C",
		// "fd00:1::5C" - addresses are printed in lower case, so "C" is always the flag)
		if strings.Contains(route.virtualAddress, "/") || strings.HasSuffix(route.virtualAddress, "C") {
			continue
		}
		vaddr, err := netip.ParseAddr(route.virtualAddress)
		if err != nil {
			continue
		}
		vaddr = vaddr.Unmap()

		i := matchMgmtSession(sessions, route.commonName, route.realAddress)
		if i < 0 {
			continue
		}
		s := &sessions[i]

		if s.LastRef == "" || route.lastRef > s.lastRefUnix {
			s.lastRefUnix = route.lastRef
			s.LastRef = formatMgmtTime(route.lastRef, route.lastRefRaw)
		}
		// CLIENT_LIST virtual addresses win; the routing table is a fallback for older versions
		if vaddr.Is4() && s.VirtualAddress == "" {
			s.VirtualAddress = vaddr.String()
		}
		if vaddr.Is6() && s.VirtualAddressIPv6 == "" {
			s.VirtualAddressIPv6 = vaddr.String()
		}
	}

	return sessions
}

// matchMgmtSession finds the session of a routing table entry by CommonName+RealAddress
// (safe for duplicate-cn); falls back to CommonName when it is unambiguous.
func matchMgmtSession(sessions []clientStatus, commonName, realAddress string) int {
	candidate := -1
	count := 0
	for i := range sessions {
		if sessions[i].CommonName != commonName {
			continue
		}
		if sessions[i].RealAddress == realAddress {
			return i
		}
		candidate = i
		count++
	}
	if count == 1 {
		return candidate
	}
	return -1
}

// updateConnectionMetrics exports per-connection metrics. Metric names and labels are unchanged;
// ovpn_client_connection_info has one series per virtual address (IPv4 and IPv6).
func updateConnectionMetrics(clients []clientStatus) {
	bytesSent := map[string]float64{}
	bytesReceived := map[string]float64{}

	for _, c := range clients {
		ovpnClientConnectionFrom.WithLabelValues(c.CommonName, c.RealAddress).Set(float64(c.connectedSinceUnix))

		lastRef := c.lastRefUnix
		if lastRef == 0 {
			lastRef = c.connectedSinceUnix
		}
		for _, virtualAddress := range []string{c.VirtualAddress, c.VirtualAddressIPv6} {
			if virtualAddress != "" {
				ovpnClientConnectionInfo.WithLabelValues(c.CommonName, virtualAddress).Set(float64(lastRef))
			}
		}

		sent, _ := strconv.ParseFloat(c.BytesSent, 64)
		received, _ := strconv.ParseFloat(c.BytesReceived, 64)
		bytesSent[c.CommonName] += sent
		bytesReceived[c.CommonName] += received
	}

	for name, v := range bytesSent {
		ovpnClientBytesSent.WithLabelValues(name).Set(v)
	}
	for name, v := range bytesReceived {
		ovpnClientBytesReceived.WithLabelValues(name).Set(v)
	}
}

// Tunnel addresses of the OpenVPN servers by management alias, learned from "state" together
// with the client list. A server that is not reachable keeps its last known addresses.
var (
	ovpnServerAddrsMu sync.RWMutex
	ovpnServerAddrs   = map[string][]netip.Addr{}
)

// parseMgmtState returns the tun/tap addresses of a server from the output of the "state"
// management command, e.g. "1792037878,CONNECTED,SUCCESS,172.29.11.10,,,,,fd78:29:12::10":
// field 4 is the local IPv4 address, field 9 the local IPv6 address (both from the server
// config: ifconfig/server and ifconfig-ipv6/server-ipv6). ok is false unless the server is CONNECTED.
func parseMgmtState(out string) (addrs []netip.Addr, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(strings.TrimRight(line, "\r"), ",")
		if len(fields) < 4 || fields[1] != "CONNECTED" {
			continue
		}
		ok = true
		for _, i := range []int{3, 8} {
			if i < len(fields) {
				if addr, err := netip.ParseAddr(fields[i]); err == nil {
					addrs = append(addrs, addr.Unmap())
				}
			}
		}
	}
	return addrs, ok
}

func setOvpnServerAddrs(server string, addrs []netip.Addr) {
	ovpnServerAddrsMu.Lock()
	defer ovpnServerAddrsMu.Unlock()
	ovpnServerAddrs[server] = addrs
}

// lookupOvpnServerAddr returns the server that uses addr (or "") and whether an address of
// the same family is known for any server.
func lookupOvpnServerAddr(addr netip.Addr) (server string, familyKnown bool) {
	ovpnServerAddrsMu.RLock()
	defer ovpnServerAddrsMu.RUnlock()
	for _, srv := range slices.Sorted(maps.Keys(ovpnServerAddrs)) {
		for _, a := range ovpnServerAddrs[srv] {
			if a.Is4() != addr.Is4() {
				continue
			}
			familyKnown = true
			if a == addr && server == "" {
				server = srv
			}
		}
	}
	return server, familyKnown
}

// mgmtAnswer says, for one management interface, whether it gave a complete answer to "status 3". A complete answer ends with
// the END line; an ERROR: line also ends the read (isMgmtEnd) and is not an answer.
type mgmtAnswer struct {
	server   string
	complete bool
}

// mgmtAnswerComplete is true when the text read from "status 3" ends with the END line.
func mgmtAnswerComplete(out string) bool {
	lines := strings.Split(strings.TrimRight(out, "\r\n"), "\n")
	return len(lines) > 0 && strings.TrimRight(lines[len(lines)-1], "\r") == "END"
}

// mgmtSessionList is the session list of every configured interface and, per interface, whether it answered completely.
type mgmtSessionList struct {
	clients []clientStatus
	answers []mgmtAnswer
}

func (oAdmin *OvpnAdmin) mgmtGetActiveClients() []clientStatus {
	return oAdmin.mgmtGetSessionList().clients
}

// mgmtInterfacesFromFlag is the panel's map of management interfaces, alias to address, from the --mgmt values. The alias is the
// key, so two values with one alias are one interface (the last wins). The panel asks, and answers, once per key of this map:
// everything that has to know how many interfaces the panel asks (the session witness of the re-hash) takes the count from here.
func mgmtInterfacesFromFlag(values []string) map[string]string {
	interfaces := make(map[string]string, len(values))
	for _, value := range values {
		parts := strings.SplitN(value, "=", 2)
		interfaces[parts[0]] = parts[len(parts)-1]
	}
	return interfaces
}

// mgmtGetSessionList is mgmtGetActiveClients that also hands over, per interface, whether it gave a complete answer (the session
// witness of the re-hash needs to know: an interface that did not answer is not "no session").
func (oAdmin *OvpnAdmin) mgmtGetSessionList() mgmtSessionList {
	var list mgmtSessionList

	for _, srv := range slices.Sorted(maps.Keys(oAdmin.mgmtInterfaces)) {
		addr := oAdmin.mgmtInterfaces[srv]
		out, err := mgmtCommand(addr, "status 3", isMgmtEnd)
		if err != nil {
			log.Warnf("openvpn mgmt interface for %s is not reachable by addr %s: %v", srv, addr, err)
			list.answers = append(list.answers, mgmtAnswer{server: srv})
			continue
		}
		log.Trace(out)
		list.clients = append(list.clients, parseMgmtStatus(out, srv)...)
		list.answers = append(list.answers, mgmtAnswer{server: srv, complete: mgmtAnswerComplete(out)})

		state, err := mgmtCommand(addr, "state", isMgmtEnd)
		if err != nil {
			log.Warnf("openvpn mgmt interface for %s: state: %v", srv, err)
			continue
		}
		if serverAddrs, ok := parseMgmtState(state); ok {
			setOvpnServerAddrs(srv, serverAddrs)
		}
	}

	updateConnectionMetrics(list.clients)

	return list
}

// mgmtKillNotFoundReply is the answer of OpenVPN to "kill <name>" when no client has that common name.
func mgmtKillNotFoundReply(username string) string {
	return "ERROR: common name '" + username + "' not found"
}

// mgmtKillUserConnection sends "kill <username>" to one management interface. A user that is not
// connected there is the wanted end state, not an error; an interface that cannot be reached, or
// that refuses the command for another reason, is.
func (oAdmin *OvpnAdmin) mgmtKillUserConnection(username, serverName string) error {
	_, err := oAdmin.mgmtKillUserConnectionN(username, serverName)
	return err
}

// mgmtKillCountRe finds the number in OpenVPN's answer "SUCCESS: common name 'x' found, 2 client(s) killed".
var mgmtKillCountRe = regexp.MustCompile(`(\d+) client\(s\) killed`)

// mgmtKillUserConnectionN is mgmtKillUserConnection that also tells how many sessions the server ended (0 for a
// user that has none there). A SUCCESS answer without a number counts as one session: OpenVPN only says SUCCESS
// when it found a client.
func (oAdmin *OvpnAdmin) mgmtKillUserConnectionN(username, serverName string) (int, error) {
	addr, ok := oAdmin.mgmtInterfaces[serverName]
	if !ok {
		return 0, fmt.Errorf("openvpn mgmt interface for %s is not configured", serverName)
	}
	// "kill" takes a common name or IP:port and splits its argument at blanks: such a name cannot be
	// told apart from another target, so the command is not sent at all
	if username == "" || strings.ContainsAny(username, " :\r\n\x09") {
		return 0, fmt.Errorf("refusing to kill the session of user %q: the name cannot be sent to the management interface", username)
	}

	out, err := mgmtCommand(addr, "kill "+username, isMgmtResult)
	if err != nil {
		return 0, fmt.Errorf("openvpn mgmt interface for %s is not reachable by addr %s: %w", serverName, addr, err)
	}
	result := strings.TrimSpace(out)
	if i := strings.LastIndex(result, "\n"); i >= 0 {
		result = result[i+1:]
	}
	killed := 0
	switch {
	case strings.HasPrefix(result, "SUCCESS:"):
		killed = 1
		if m := mgmtKillCountRe.FindStringSubmatch(result); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				killed = n
			}
		}
		log.Infof("Session for user \"%s\" killed on %s: %s", username, serverName, result)
	case result == mgmtKillNotFoundReply(username):
		// the user has no session on this server: the wanted end state. Only OpenVPN's own reply for
		// exactly this name counts; any other ERROR (a refused command, another name) is a failure
		log.Debugf("mgmt kill %s on %s: %s", username, serverName, result)
	default:
		return 0, fmt.Errorf("openvpn mgmt interface for %s did not kill the session of %q: %s", serverName, username, result)
	}
	return killed, nil
}

// mgmtKillUser ends every session of username on every configured management interface, whether or
// not the panel has seen the session (its list of active clients is up to 28 s old). All interfaces
// are tried; the error lists the ones that failed.
func (oAdmin *OvpnAdmin) mgmtKillUser(username string) error {
	_, err := oAdmin.mgmtKillUserCounted(username)
	return err
}

// mgmtKillUserCounted is mgmtKillUser that also returns how many sessions the servers ended in total (the
// sessions of the interfaces that did answer, also when another one failed).
func (oAdmin *OvpnAdmin) mgmtKillUserCounted(username string) (int, error) {
	if len(oAdmin.mgmtInterfaces) == 0 {
		// nothing was asked of any server: that is not "no session", the sessions may be alive
		err := fmt.Errorf("no openvpn mgmt interface is configured, the sessions of user %q cannot be killed", username)
		log.Errorf("mgmtKillUser: %v", err)
		return 0, err
	}
	var failed []string
	total := 0
	for _, srv := range slices.Sorted(maps.Keys(oAdmin.mgmtInterfaces)) {
		n, err := oAdmin.mgmtKillUserConnectionN(username, srv)
		total += n
		if err != nil {
			log.Errorf("mgmtKillUser: %v", err)
			failed = append(failed, err.Error())
		}
	}
	if len(failed) > 0 {
		return total, errors.New(strings.Join(failed, "; "))
	}
	return total, nil
}

// parseMgmtVersion extracts "2.6.12" from the output of the "version" command.
func parseMgmtVersion(out string) string {
	const marker = "OpenVPN Version:"
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, marker)
		if i < 0 {
			continue
		}
		fields := strings.Fields(line[i+len(marker):])
		if len(fields) >= 2 && fields[0] == "OpenVPN" {
			return fields[1]
		}
		if len(fields) >= 1 {
			return fields[0]
		}
	}
	return ""
}

// mgmtCheckVersions waits for the management interfaces to become available at
// startup and warns when servers run different OpenVPN versions.
func (oAdmin *OvpnAdmin) mgmtCheckVersions() {
	type serverVersion struct {
		name    string
		version string
	}

	var serverVersions []serverVersion

	for _, srv := range slices.Sorted(maps.Keys(oAdmin.mgmtInterfaces)) {
		addr := oAdmin.mgmtInterfaces[srv]

		var out string
		var err error
		for attempt := 1; attempt <= mgmtStartupAttempts; attempt++ {
			out, err = mgmtCommand(addr, "version", isMgmtEnd)
			if err == nil {
				log.Debugf("mgmtCheckVersions: successful connection to %s/%s", srv, addr)
				break
			}
			log.Warnf("mgmtCheckVersions: openvpn mgmt interface for %s is not reachable by addr %s: %v", srv, addr, err)
			if attempt < mgmtStartupAttempts {
				time.Sleep(mgmtStartupDelay)
			}
		}
		if err != nil {
			continue
		}

		log.Trace(out)

		if v := parseMgmtVersion(out); v != "" {
			serverVersions = append(serverVersions, serverVersion{srv, v})
		}
	}

	if len(serverVersions) == 0 {
		return
	}

	for _, v := range serverVersions[1:] {
		if v.version != serverVersions[0].version {
			log.Warn("mgmtCheckVersions: servers have different versions of openvpn")
			for _, sv := range serverVersions {
				log.Infof("server name: %s, version: %s", sv.name, sv.version)
			}
			return
		}
	}
}

func isUserConnected(username string, connectedUsers []clientStatus) (bool, []string) {
	var connections []string
	var connected = false

	for _, connectedUser := range connectedUsers {
		if connectedUser.CommonName == username {
			connected = true
			connections = append(connections, connectedUser.ConnectedTo)
		}
	}
	return connected, connections
}
