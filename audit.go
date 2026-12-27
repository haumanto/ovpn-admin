package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Audit log written by the OpenVPN connection hooks. One tab-separated event per line, append-only:
//
//	event  time_unix  username  real_ip  real_port  virtual_ip4  virtual_ip6  bytes_received  bytes_sent
//
// event is connect, disconnect, auth_ok or auth_fail; a missing value is "-".
const (
	auditFieldCount       = 9
	auditMaxReadBytes     = 2 << 20 // only the tail is read: one budget for the live file and the newest archive
	auditCacheTTL         = 5 * time.Second
	auditDefaultLimit     = 50
	auditMaxLimit         = 500
	auditEventConnect     = "connect"
	auditEventDisconnect  = "disconnect"
	auditEventAuthOK      = "auth_ok"
	auditEventAuthFail    = "auth_fail"
	auditMissingFieldMark = "-"
)

// auditEvent is one parsed line of the audit log.
type auditEvent struct {
	Time          int64
	Event         string
	Username      string
	IP            string
	VirtualIP     string
	BytesReceived int64
	BytesSent     int64
}

// auditEventJSON is the wire form of an event in GET /api/user/audit.
type auditEventJSON struct {
	Time          string `json:"Time"`
	Event         string `json:"Event"`
	IP            string `json:"IP"`
	VirtualIP     string `json:"VirtualIP"`
	BytesReceived int64  `json:"BytesReceived"`
	BytesSent     int64  `json:"BytesSent"`
}

type auditResponse struct {
	Username string           `json:"username"`
	Events   []auditEventJSON `json:"events"`
}

// auditIndex holds the events of the read window grouped by username, oldest first.
type auditIndex struct {
	byUser map[string][]auditEvent
}

func auditTimeString(unix int64) string {
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

// lastLogin returns the newest connect event of the user, or, if there is none, the newest auth_ok.
func (idx *auditIndex) lastLogin(username string) (auditEvent, bool) {
	if idx == nil {
		return auditEvent{}, false
	}
	events := idx.byUser[username]
	var authOK *auditEvent
	for i := len(events) - 1; i >= 0; i-- {
		switch events[i].Event {
		case auditEventConnect:
			return events[i], true
		case auditEventAuthOK:
			if authOK == nil {
				authOK = &events[i]
			}
		}
	}
	if authOK != nil {
		return *authOK, true
	}
	return auditEvent{}, false
}

// newest returns up to limit events of the user, newest first.
func (idx *auditIndex) newest(username string, limit int) []auditEvent {
	if idx == nil {
		return nil
	}
	events := idx.byUser[username]
	if len(events) < limit {
		limit = len(events)
	}
	out := make([]auditEvent, 0, limit)
	for i := len(events) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, events[i])
	}
	return out
}

func auditField(s string) string {
	if s == auditMissingFieldMark {
		return ""
	}
	return s
}

func auditBytesField(s string) (int64, error) {
	if s == auditMissingFieldMark || s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad byte count %q", s)
	}
	return n, nil
}

// parseAuditLine parses one line without its newline.
func parseAuditLine(line string) (auditEvent, error) {
	fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
	if len(fields) != auditFieldCount {
		return auditEvent{}, fmt.Errorf("want %d fields, got %d", auditFieldCount, len(fields))
	}
	var ev auditEvent
	switch fields[0] {
	case auditEventConnect, auditEventDisconnect, auditEventAuthOK, auditEventAuthFail:
		ev.Event = fields[0]
	default:
		return auditEvent{}, fmt.Errorf("unknown event %q", fields[0])
	}
	t, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || t < 0 {
		return auditEvent{}, fmt.Errorf("bad time %q", fields[1])
	}
	ev.Time = t
	ev.Username = auditField(fields[2])
	if ev.Username == "" {
		return auditEvent{}, errors.New("no username")
	}
	ev.IP = auditField(fields[3])
	// fields[4] is the real port, not exposed
	ev.VirtualIP = auditField(fields[5])
	if ev.VirtualIP == "" {
		ev.VirtualIP = auditField(fields[6])
	}
	if ev.BytesReceived, err = auditBytesField(fields[7]); err != nil {
		return auditEvent{}, err
	}
	if ev.BytesSent, err = auditBytesField(fields[8]); err != nil {
		return auditEvent{}, err
	}
	return ev, nil
}

// buildAuditIndex parses the files, the oldest first, each on its own: a line cut at the end of one is never joined with the start of
// the next. Malformed lines are skipped and counted.
func buildAuditIndex(files ...[]byte) (*auditIndex, int) {
	idx := &auditIndex{byUser: map[string][]auditEvent{}}
	skipped := 0
	for _, data := range files {
		for _, raw := range bytes.Split(data, []byte("\n")) {
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			ev, err := parseAuditLine(string(raw))
			if err != nil {
				skipped++
				log.Debugf("audit: skipping malformed line: %v", err)
				continue
			}
			idx.byUser[ev.Username] = append(idx.byUser[ev.Username], ev)
		}
	}
	// hooks of concurrent connections may append slightly out of order; stable sort keeps
	// file order for equal timestamps, so the later line counts as newer
	for _, events := range idx.byUser {
		sort.SliceStable(events, func(i, j int) bool { return events[i].Time < events[j].Time })
	}
	return idx, skipped
}

// auditCacheKey says which files an index was made from.
type auditCacheKey struct {
	path          string
	live, archive auditFileID
}

// auditLog reads the audit file and its newest archive (audit_reader.go) and caches the parsed index for auditCacheTTL, keyed by the
// identity of both files. The mutex guards the cache.
type auditLog struct {
	pathFn func() string
	now    func() time.Time

	mu        sync.Mutex
	key       auditCacheKey
	loadedAt  time.Time
	idx       *auditIndex
	reads     int    // number of times the files were read; observable by tests
	problem   string // the last look's, to warn when it changes
	problemAt time.Time
}

func newAuditLog(pathFn func() string) *auditLog {
	return &auditLog{pathFn: pathFn, now: time.Now}
}

// defaultAuditLog serves the handlers; it follows the --audit.path flag.
var defaultAuditLog = newAuditLog(func() string { return *auditPath })

// index returns the current parsed index. A missing file is an empty history. So is a live file that is unsafe or cannot be read,
// whatever the archive or the cache holds; an archive that is unsafe or cannot be read leaves the live file alone.
func (a *auditLog) index() *auditIndex {
	empty := &auditIndex{byUser: map[string][]auditEvent{}}
	path := a.pathFn()
	if path == "" {
		return empty
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	in, err := openAuditInputs(path)
	if err != nil {
		a.idx = nil
		a.report(fmt.Sprintf("the login history is empty, %s is not read: %v", path, err))
		return empty
	}
	defer in.close()
	key := auditCacheKey{path: path, live: in.live.id, archive: in.archive.id}
	if a.idx != nil && a.key == key && a.now().Sub(a.loadedAt) < auditCacheTTL {
		a.report(in.problem)
		return a.idx
	}
	a.idx = nil
	if !in.live.id.present && !in.archive.id.present {
		a.report(in.problem)
		return empty
	}

	a.reads++
	// one budget for both files, the live file first
	live, err := in.live.tail(auditMaxReadBytes)
	if err != nil {
		a.report(fmt.Sprintf("the login history is empty, reading %s failed: %v", path, err))
		return empty
	}
	old, err := in.archive.tail(auditMaxReadBytes - in.live.id.size)
	if err != nil {
		in.problem = fmt.Sprintf("reading the archive %s failed: %v", in.archive.id.name, err)
	}
	a.report(in.problem)
	idx, skipped := buildAuditIndex(old, live)
	if skipped > 0 {
		log.Debugf("audit: %s: skipped %d malformed line(s)", path, skipped)
	}
	if err == nil {
		a.idx, a.key, a.loadedAt = idx, key, a.now()
	}
	return idx
}

// report warns when the problem changes and again after an hour, not at every request.
func (a *auditLog) report(problem string) {
	if problem != "" && (problem != a.problem || a.now().Sub(a.problemAt) >= time.Hour) {
		log.Warn("audit: " + problem)
		a.problemAt = a.now()
	}
	a.problem = problem
}

// userAuditHandler serves GET /api/user/audit?username=<name>&limit=<n>.
func (oAdmin *OvpnAdmin) userAuditHandler(w http.ResponseWriter, r *http.Request) {
	log.Info(r.RemoteAddr, " ", r.URL.Path)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, `{"status":"error"}`, http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	if username == "" {
		http.Error(w, "username is required", http.StatusBadRequest)
		return
	}
	limit := auditDefaultLimit
	if raw := strings.TrimSpace(r.FormValue("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			http.Error(w, "limit must be a positive integer", http.StatusBadRequest)
			return
		}
		limit = n
	}
	if limit > auditMaxLimit {
		limit = auditMaxLimit
	}

	resp := auditResponse{Username: username, Events: []auditEventJSON{}}
	for _, ev := range defaultAuditLog.index().newest(username, limit) {
		resp.Events = append(resp.Events, auditEventJSON{
			Time:          auditTimeString(ev.Time),
			Event:         ev.Event,
			IP:            ev.IP,
			VirtualIP:     ev.VirtualIP,
			BytesReceived: ev.BytesReceived,
			BytesSent:     ev.BytesSent,
		})
	}
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, `{"status":"error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// withLastLogin returns a copy of clients with LastLogin and LastLoginIP filled from the audit log.
func withLastLogin(clients []OpenvpnClient, idx *auditIndex) []OpenvpnClient {
	if clients == nil {
		return nil
	}
	out := make([]OpenvpnClient, len(clients))
	copy(out, clients)
	for i := range out {
		out[i].LastLogin, out[i].LastLoginIP = "", ""
		if ev, ok := idx.lastLogin(out[i].Identity); ok {
			out[i].LastLogin = auditTimeString(ev.Time)
			out[i].LastLoginIP = ev.IP
		}
	}
	return out
}
