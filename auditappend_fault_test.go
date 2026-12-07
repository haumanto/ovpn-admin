package main

// Tests T12 and T13 of the audit-append design: the fast alert for the connection hooks' event file (auditappend_fault.go), run
// as rehash_fault_test.go runs the re-hash alert: a stub clock, a stub record, the Telegram mock and the admin trail. A test calls
// look() as the loop does and moves the clock itself.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

type afFix struct {
	*hcFix
	w    *auditFaultWatcher
	view auditProbeView
}

func newAfFix(t *testing.T) *afFix {
	t.Helper()
	hc := newHcFix(t)
	f := &afFix{hcFix: hc}
	f.ok()
	f.w = f.newWatcher()
	return f
}

func (f *afFix) newWatcher() *auditFaultWatcher {
	return &auditFaultWatcher{
		now:        func() time.Time { return f.now },
		read:       func(time.Time) auditProbeView { return f.view },
		stateDirFn: func() string { return f.state },
	}
}

func (f *afFix) record(a, s string) {
	f.view = auditProbeView{have: true, tested: f.now.Add(-90 * time.Second), age: 90 * time.Second, append: a, space: s}
}
func (f *afFix) ok()                       { f.record("ok", "ok") }
func (f *afFix) strong()                   { f.record("eacces", "ok") }
func (f *afFix) blindNow(kind string)      { f.view = auditProbeView{blind: kind} }
func (f *afFix) faultPath() string         { return filepath.Join(f.state, auditFaultFileName) }
func (f *afFix) look()                     { f.w.look() }
func (f *afFix) lookAfter(d time.Duration) { f.advance(d); f.w.look() }
func (f *afFix) sent() []string            { return f.texts() }
func (f *afFix) notifyRecords(a *adminAuditLog, t *testing.T) []adminAuditRecord {
	t.Helper()
	var out []adminAuditRecord
	for _, rec := range auditActions(t, a) {
		if rec.Action == "eventfile.notify" {
			out = append(out, rec)
		}
	}
	return out
}

func (f *afFix) fileExists() bool {
	_, err := os.Stat(f.faultPath())
	return err == nil
}

const afStrongFault = "\u26d4 ovpn-admin audit FAULT: the connection hooks cannot append to their event file\nFirst seen 2026-12-07 03:00 UTC, last tested 1 min ago: opening the file for appending failed (permission denied). While that lasts, VPN logins work but no connect, disconnect or login event is recorded, and a ban loses its user name. For each event they lose, the hooks print one line \"audit: cannot write to\" into the log of the openvpn container. The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."

// ---- T12: the messages ---------------------------------------------------------------------------------------------------------------

func TestAuditT12_TheMessagesAreWordForWord(t *testing.T) {
	since := time.Date(2026, 12, 7, 3, 0, 20, 0, time.UTC)
	view := func(a, s string) auditProbeView {
		return auditProbeView{have: true, age: 90 * time.Second, append: a, space: s}
	}
	cases := []struct {
		name string
		v    auditProbeView
		want string
	}{
		{"the strong class", view("eacces", "ok"), afStrongFault},
		{"the weak class", view("eloop", "ok"),
			"\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen 2026-12-07 03:00 UTC: the write test could not use the event file, last tested 1 min ago (it is a symbolic link). The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."},
		{"space gone", view("ok", "enospc"),
			"\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen 2026-12-07 03:00 UTC: a write beside the event file failed, last tested 1 min ago (no space left on device, or no free inode). The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."},
		{"the directory", view("ok", "eacces"),
			"\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen 2026-12-07 03:00 UTC: a write beside the event file failed, last tested 1 min ago (permission denied). The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."},
		{"noanswer", view("noanswer", "noanswer"),
			"\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen 2026-12-07 03:00 UTC: the write test did not answer 1 min ago: it ran longer than 30 seconds or could not become the hook user. The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."},
		{"blind, no record", auditProbeView{blind: auditBlindMissing},
			"\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen 2026-12-07 03:00 UTC: there is no record audit-probe.json. The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."},
		{"blind, cut short", auditProbeView{blind: auditBlindShort},
			"\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\nFirst seen 2026-12-07 03:00 UTC: the openvpn container could not write the record audit-probe.json. The reason and the fix are in the audit_append line of the self-test and in the banner of the panel."},
	}
	for _, c := range cases {
		if got := auditFaultMessage(since, c.v, judgeAudit(c.v)); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	if got, want := auditRecoveryMessage(since, 7, true),
		"\u2705 ovpn-admin audit: the write test passes again, the event file opens for appending. A fault was seen from 2026-12-07 03:00 UTC for about 7 min. Connection events of about that time may be missing; after a full disk the first event that follows may be missing too. The test runs once a minute, so neither end is known to better than about 2 minutes. To count the lost events, count the lines \"audit: cannot write to\" in the log of the openvpn container."; got != want {
		t.Errorf("recovery after the first form:\n got %q\nwant %q", got, want)
	}
	if got, want := auditRecoveryMessage(since, 7, false), "\u2705 ovpn-admin audit: the write test passes again. A fault was seen from 2026-12-07 03:00 UTC for about 7 min."; got != want {
		t.Errorf("recovery after the second form:\n got %q\nwant %q", got, want)
	}
}

// ---- T12: the episode ------------------------------------------------------------------------------------------------------------------

func TestAuditT12_AnOkLookWithNoEpisodeChangesNothing(t *testing.T) {
	f := newAfFix(t)
	for i := 0; i < 20; i++ {
		f.lookAfter(30 * time.Second)
	}
	if open, _ := f.w.episode(); open || len(f.sent()) != 0 || f.fileExists() {
		t.Errorf("open %v, sent %q, file %v", open, f.sent(), f.fileExists())
	}
}

func TestAuditT12_AFailedLookOf119SecondsSendsNothingAndOneOf120Sends(t *testing.T) {
	f := newAfFix(t)
	f.strong()
	f.look() // opens the episode: since = now
	if open, since := f.w.episode(); !open || !since.Equal(f.now) {
		t.Fatalf("open %v since %v", open, since)
	}
	if len(f.sent()) != 0 {
		t.Fatalf("a first failed look sent %q", f.sent())
	}
	f.lookAfter(119 * time.Second)
	if len(f.sent()) != 0 {
		t.Fatalf("a look 119 seconds after the episode opened sent %q", f.sent())
	}
	f.lookAfter(time.Second) // 120 seconds
	got := f.sent()
	if len(got) != 1 || !strings.HasPrefix(got[0], "\u26d4 ovpn-admin audit FAULT: the connection hooks cannot append to their event file\nFirst seen ") {
		t.Fatalf("a look 120 seconds after the episode opened sent %q", got)
	}
	// nothing more while the fault lasts
	for i := 0; i < 20; i++ {
		f.lookAfter(30 * time.Second)
	}
	if n := len(f.sent()); n != 1 {
		t.Errorf("%d messages for one steady fault", n)
	}
}

func TestAuditT12_ABlindLookSendsAtTheFirstLook(t *testing.T) {
	f := newAfFix(t)
	f.blindNow(auditBlindStale)
	f.look()
	got := f.sent()
	if len(got) != 1 || !strings.HasPrefix(got[0], "\u26d4 ovpn-admin audit FAULT: cannot prove that connection events are recorded\n") {
		t.Fatalf("sent %q", got)
	}
	// a record cut short is blind too, with no wait
	f = newAfFix(t)
	f.blindNow(auditBlindShort)
	f.look()
	if got := f.sent(); len(got) != 1 || !strings.Contains(got[0], "the openvpn container could not write the record audit-probe.json") {
		t.Fatalf("a record cut short sent %q", got)
	}
}

func TestAuditT12_AFaultThatEndsBeforeTwoMinutesAndStaysAwayFor5SendsNothingAndLeavesNoFile(t *testing.T) {
	f := newAfFix(t)
	f.strong()
	f.look()
	f.lookAfter(30 * time.Second) // lastBad = +30 s
	f.ok()
	f.lookAfter(30 * time.Second)
	// 4 min 59 s after the last bad look: the episode is still open
	f.lookAfter(4*time.Minute + 29*time.Second)
	if open, _ := f.w.episode(); !open {
		t.Errorf("the episode closed 4 minutes 59 seconds after the last bad look")
	}
	f.lookAfter(time.Second) // 5 minutes after lastBad
	if open, _ := f.w.episode(); open {
		t.Errorf("the episode is still open 5 minutes after the last bad look")
	}
	if len(f.sent()) != 0 || f.fileExists() {
		t.Errorf("sent %q, file %v: a fault that never reached 2 minutes must send nothing and leave no file", f.sent(), f.fileExists())
	}
}

func TestAuditT12_AFaultThatAlternatesSendsExactlyOneFaultMessageAndTheRecoveryIsSentOnceWithTheMinutesToTheLastBadLook(t *testing.T) {
	f := newAfFix(t)
	a := useAdminAudit(t, "")
	since := f.now
	f.strong()
	f.look()
	f.ok()
	f.lookAfter(30 * time.Second)
	f.strong()
	f.lookAfter(30 * time.Second)
	f.ok()
	f.lookAfter(30 * time.Second)
	if len(f.sent()) != 0 {
		t.Fatalf("sent %q before 2 minutes", f.sent())
	}
	f.strong()
	f.lookAfter(30 * time.Second) // 120 s after the episode opened: the first failed look that is old enough
	if n := len(f.sent()); n != 1 {
		t.Fatalf("%d messages after the alternating fault", n)
	}
	lastBad := f.now
	// the fault goes on alternating: still one message
	f.ok()
	f.lookAfter(30 * time.Second)
	f.strong()
	f.lookAfter(30 * time.Second)
	lastBad = f.now
	f.ok()
	f.lookAfter(30 * time.Second)
	if n := len(f.sent()); n != 1 {
		t.Fatalf("%d messages", n)
	}
	// 4 minutes 59 seconds after the last bad look closes nothing; 5 minutes closes
	f.advance(4*time.Minute + 59*time.Second - 30*time.Second)
	f.look()
	if open, _ := f.w.episode(); !open || len(f.sent()) != 1 {
		t.Fatalf("at 4:59 open %v, sent %q", open, f.sent())
	}
	f.lookAfter(time.Second)
	if open, _ := f.w.episode(); open {
		t.Fatalf("at 5:00 the episode is still open")
	}
	got := f.sent()
	if len(got) != 2 {
		t.Fatalf("%d messages, want the fault message and one recovery: %q", len(got), got)
	}
	minutes := int(lastBad.Sub(since) / time.Minute)
	want := auditRecoveryMessage(since, minutes, true)
	if got[1] != want || !strings.Contains(got[1], "for about "+strconv.Itoa(minutes)+" min") {
		t.Errorf("recovery %q, want %q", got[1], want)
	}
	// the recovery is sent once
	for i := 0; i < 10; i++ {
		f.lookAfter(30 * time.Second)
	}
	if n := len(f.sent()); n != 2 {
		t.Errorf("%d messages after the recovery", n)
	}
	// the recovery closed the record
	raw, err := os.ReadFile(f.faultPath())
	if err != nil || !regexp.MustCompile(`^\{"version":1\}\n?$`).Match(raw) {
		t.Errorf("the state file after the recovery: %q, %v", raw, err)
	}
	// each message left one record of the actor system
	recs := f.notifyRecords(a, t)
	if len(recs) != 2 {
		t.Fatalf("%d eventfile.notify records for 2 messages", len(recs))
	}
	for _, rec := range recs {
		if rec.Actor != adminAuditSystemActor || rec.Target != "audit_append" || rec.Result != adminAuditResultOK {
			t.Errorf("%+v", rec)
		}
	}
}

func TestAuditT12_TheFaultMessageFilesTheEpisodeAndAFailedSendIsRetriedAfter5MinutesNotBefore(t *testing.T) {
	f := newAfFix(t)
	a := useAdminAudit(t, "")
	f.m.setStatus(500)
	f.strong()
	f.look()
	f.lookAfter(2 * time.Minute) // the first attempt, which fails
	if n := len(f.m.bodies); n != 1 {
		t.Fatalf("%d attempts", n)
	}
	if f.fileExists() {
		t.Errorf("a state file for a message that was not delivered")
	}
	for i := 0; i < 9; i++ { // up to 4 min 30 s after the attempt
		f.lookAfter(30 * time.Second)
	}
	if n := len(f.m.bodies); n != 1 {
		t.Fatalf("%d attempts before the retry is due", n)
	}
	f.m.setStatus(0)
	f.lookAfter(30 * time.Second) // 5 minutes after the first attempt
	if n := len(f.m.bodies); n != 2 {
		t.Fatalf("%d attempts at 5 minutes, want the retry", n)
	}
	if !f.fileExists() {
		t.Errorf("no state file after the message was delivered")
	}
	recs := f.notifyRecords(a, t)
	if len(recs) != 2 || recs[0].Result != adminAuditResultFail || recs[1].Result != adminAuditResultOK {
		t.Errorf("records %+v: want one failed attempt and one sent", recs)
	}
	// no message after a delivered one
	for i := 0; i < 10; i++ {
		f.lookAfter(30 * time.Second)
	}
	if n := len(f.m.bodies); n != 2 {
		t.Errorf("%d messages", n)
	}
}

func TestAuditT12_ARestartWithAnOpenRecordSendsNothingAndTheRecoveryClosesTheRecord(t *testing.T) {
	f := newAfFix(t)
	f.strong()
	f.look()
	f.lookAfter(2 * time.Minute)
	if len(f.sent()) != 1 || !f.fileExists() {
		t.Fatalf("sent %q, file %v", f.sent(), f.fileExists())
	}
	// the panel restarts: a new watcher reads the state file
	f.advance(time.Minute)
	w2 := f.newWatcher()
	w2.loadFaultState()
	if open, _ := w2.episode(); !open {
		t.Fatalf("the open record was not restored")
	}
	f.w = w2
	for i := 0; i < 10; i++ {
		f.lookAfter(30 * time.Second)
	}
	if n := len(f.sent()); n != 1 {
		t.Fatalf("%d messages: a restart must send nothing", n)
	}
	// the fault ends; lastBad is the time of the restart's first bad look, 5 quiet minutes later the recovery is sent once
	f.ok()
	f.lookAfter(4*time.Minute + 59*time.Second)
	if n := len(f.sent()); n != 1 {
		t.Fatalf("closed at 4:59")
	}
	f.lookAfter(time.Second)
	got := f.sent()
	if len(got) != 2 || !strings.HasPrefix(got[1], "\u2705 ovpn-admin audit: the write test passes again") {
		t.Fatalf("sent %q", got)
	}
	raw, _ := os.ReadFile(f.faultPath())
	if !regexp.MustCompile(`^\{"version":1\}\n?$`).Match(raw) {
		t.Errorf("the record after the recovery: %q", raw)
	}
	// after a restart the kind of the fault is not known: the recovery is the second form, which claims nothing
	if strings.Contains(got[1], "event file opens for appending") {
		t.Errorf("a recovery after a restart claims what the alert no longer knows: %q", got[1])
	}
}

func TestAuditT12_ARestartThatFindsNothingOrAClosedRecordStartsClean(t *testing.T) {
	f := newAfFix(t)
	w2 := f.newWatcher()
	w2.loadFaultState()
	if open, _ := w2.episode(); open {
		t.Errorf("an episode from no file")
	}
	stMust(t, os.WriteFile(f.faultPath(), []byte(`{"version":1}`+"\n"), 0o600))
	w2.loadFaultState()
	if open, _ := w2.episode(); open {
		t.Errorf("an episode from a closed record")
	}
}

func TestAuditT12_AnInvalidStateFileIsMovedAsideAndSendsNothing(t *testing.T) {
	cases := map[string]string{
		"garbage":       "not json",
		"in the future": `{"version":1,"since":"2026-12-01T11:00:00Z","announced":"2026-12-01T18:00:00Z"}`,
		"since after":   `{"version":1,"since":"2026-12-01T11:00:00Z","announced":"2026-12-01T10:00:00Z"}`,
		"version 2":     `{"version":2}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			f := newAfFix(t)
			stMust(t, os.WriteFile(f.faultPath(), []byte(content), 0o600))
			f.w.loadFaultState()
			if asides, _ := filepath.Glob(f.faultPath() + ".corrupt-*"); len(asides) != 1 {
				t.Fatalf("moved aside: %v", asides)
			}
			if open, _ := f.w.episode(); open || len(f.sent()) != 0 {
				t.Errorf("open %v, sent %q", open, f.sent())
			}
		})
	}
}

func TestAuditT12_WithTelegramOffThereIsOneErrorLineOneInfoLineNoFileAndNoMessage(t *testing.T) {
	f := newAfFix(t)
	clearTelegram(t)
	buf := captureLog(t)
	f.strong()
	f.look()
	f.lookAfter(2 * time.Minute)
	for i := 0; i < 10; i++ {
		f.lookAfter(30 * time.Second)
	}
	errLines := 0
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "level=error") && strings.Contains(l, "audit append:") {
			errLines++
		}
	}
	if errLines != 1 {
		t.Errorf("%d error lines for one fault, want 1:\n%s", errLines, buf.String())
	}
	if f.fileExists() || len(f.sent()) != 0 {
		t.Errorf("file %v, sent %q", f.fileExists(), f.sent())
	}
	f.ok()
	f.lookAfter(5 * time.Minute)
	f.lookAfter(30 * time.Second)
	infoLines := 0
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "level=info") && strings.Contains(l, "audit append: the write test passes again") {
			infoLines++
		}
	}
	if infoLines != 1 {
		t.Errorf("%d info lines for the recovery, want 1:\n%s", infoLines, buf.String())
	}
	if open, _ := f.w.episode(); open || f.fileExists() || len(f.sent()) != 0 {
		t.Errorf("open %v, file %v, sent %q", open, f.fileExists(), f.sent())
	}
}

func TestAuditT12_AFaultThatJoinsAnOpenAnnouncedEpisodeSendsNoMessageOfItsOwn(t *testing.T) {
	f := newAfFix(t)
	f.strong()
	f.look()
	f.lookAfter(2 * time.Minute)
	f.ok()
	f.lookAfter(30 * time.Second)
	f.lookAfter(3 * time.Minute) // still inside the 5 quiet minutes
	f.blindNow(auditBlindStale)
	f.lookAfter(30 * time.Second) // a blind look joins the open episode: no message of its own
	if n := len(f.sent()); n != 1 {
		t.Errorf("%d messages: a fault that begins less than 5 minutes after the last bad look joins the episode", n)
	}
}

// ---- T12: the loop -------------------------------------------------------------------------------------------------------------------------

func TestAuditT12_TheLoopLooksFirstAfterTheFirstDelayThenEveryInterval(t *testing.T) {
	if auditFaultFirstLook != 5*time.Minute || auditFaultInterval != 30*time.Second || auditFaultAfter != 2*time.Minute || auditFaultQuiet != 5*time.Minute || auditFaultRetry != 5*time.Minute {
		t.Fatalf("the constants are %v %v %v %v %v, want 5m 30s 2m 5m 5m", auditFaultFirstLook, auditFaultInterval, auditFaultAfter, auditFaultQuiet, auditFaultRetry)
	}
	f := newAfFix(t)
	var looks []time.Time
	f.w.read = func(time.Time) auditProbeView { looks = append(looks, time.Now()); return f.view }
	stop := make(chan struct{})
	done := make(chan struct{})
	start := time.Now()
	go func() { f.w.loop(stop, 150*time.Millisecond, 50*time.Millisecond); close(done) }()
	time.Sleep(400 * time.Millisecond)
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop")
	}
	if len(looks) < 3 || looks[0].Sub(start) < 140*time.Millisecond {
		t.Errorf("%d looks, the first after %v: want the first after the first delay and the others each interval", len(looks), func() time.Duration {
			if len(looks) == 0 {
				return 0
			}
			return looks[0].Sub(start)
		}())
	}
}

func TestAuditT12_ThePanelStartsTheLoopWithTheLoopsThatAlwaysStart(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	stMust(t, err)
	src := string(raw)
	start := strings.Index(src, "\tstartAuditFaultWatcher()")
	selfLoop := strings.Index(src, "\tgo ovpnAdmin.selfTestLoop(")
	passwd := strings.Index(src, "\tif *authByPassword {\n\t\tif *storageBackend != \"kubernetes.secrets\" {")
	if start < 0 || selfLoop < 0 || passwd < 0 || start < selfLoop || start > passwd || strings.Count(src, "startAuditFaultWatcher()") != 1 {
		t.Errorf("startAuditFaultWatcher at %d, the self-test loop at %d, the block for password authentication at %d: it starts with the loops that always start, once", start, selfLoop, passwd)
	}
}

// ---- T13: what the messages hold -------------------------------------------------------------------------------------------------------------

func TestAuditT13_TheMessagesHoldNoUserNameNoAddressAndNoPathBeyondTheBaseName(t *testing.T) {
	setFlag(t, auditPath, "/very/private/place/audit.tsv")
	since := time.Date(2026, 12, 7, 3, 0, 20, 0, time.UTC)
	addr := regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]*:[0-9a-f]*:[0-9a-f:]+`)
	var views []auditProbeView
	for _, c := range auditRowCases() {
		views = append(views, auditProbeView{have: true, age: 90 * time.Second, append: c.append, space: c.space})
	}
	for _, k := range []string{auditBlindMissing, auditBlindShort, auditBlindInvalid, auditBlindStale, auditBlindUntrusted} {
		views = append(views, auditProbeView{blind: k, have: k == auditBlindStale, age: 6 * time.Minute})
	}
	for _, v := range views {
		j := judgeAudit(v)
		if j.state == auditStateOK {
			continue
		}
		for _, m := range []string{auditFaultMessage(since, v, j), auditRecoveryMessage(since, 3, true), auditRecoveryMessage(since, 3, false)} {
			for _, bad := range []string{"/very", "private", "place", "audit.tsv", "alice", "operator", honestAdminPass, testBotToken, "/etc/", "/var/", ".json "} {
				if strings.Contains(m, bad) && !(bad == ".json " && strings.Contains(m, "audit-probe.json")) {
					t.Errorf("%+v: %q is in the message:\n%s", v, bad, m)
				}
			}
			if addr.MatchString(m) {
				t.Errorf("%+v: an address is in the message:\n%s", v, m)
			}
			if n := len([]rune(m)); n > telegramMaxText {
				t.Errorf("%d characters", n)
			}
		}
	}
}
