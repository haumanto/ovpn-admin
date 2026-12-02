package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
)

// a typo in --log.level is refused by name, with the valid values; the old code took the zero value (PanicLevel).
func TestParseLogSettingsRefusesUnknownValues(t *testing.T) {
	for _, bad := range []string{"warning", "WARN", "fatal", "panic", "", "verbose", " info"} {
		_, _, err := parseLogSettings(bad, "text")
		if err == nil {
			t.Errorf("--log.level=%q was accepted", bad)
			continue
		}
		for _, want := range []string{"--log.level", `"` + bad + `"`, "trace, debug, info, warn, error"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("--log.level=%q: message %q lacks %q", bad, err, want)
			}
		}
	}
	if _, _, err := parseLogSettings("info", "yaml"); err == nil || !strings.Contains(err.Error(), "--log.format") || !strings.Contains(err.Error(), "json, text") {
		t.Errorf("a bad --log.format: %v", err)
	}
	for name, want := range logLevels {
		got, f, err := parseLogSettings(name, "json")
		if err != nil || got != want || f == nil {
			t.Errorf("%s: %v %v %v", name, got, f, err)
		}
	}
}

// FATAL IS NEVER FILTERED: every level the flag accepts, and the clamp for anything else, keeps Fatal enabled.
func TestFatalIsNeverFilteredByTheLevel(t *testing.T) {
	old := log.GetLevel()
	t.Cleanup(func() { log.SetLevel(old) })
	for name, lvl := range logLevels {
		setLogLevel(lvl)
		if !log.IsLevelEnabled(log.FatalLevel) {
			t.Errorf("--log.level=%s filters Fatal", name)
		}
	}
	setLogLevel(log.PanicLevel) // the zero value that an unknown name used to give
	if !log.IsLevelEnabled(log.FatalLevel) {
		t.Error("PanicLevel filters Fatal: setLogLevel does not clamp")
	}
}

// setLogLevel is the only place the process level is set (tests excepted), so nothing can bypass the clamp.
func TestOnlySetLogLevelSetsTheLevel(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "loglevel.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "log.SetLevel(") {
			t.Errorf("%s calls log.SetLevel directly; use setLogLevel", f)
		}
	}
}

func captureLogAtLevel(t *testing.T, lvl log.Level) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	oldOut, oldLevel, oldFmt := log.StandardLogger().Out, log.GetLevel(), log.StandardLogger().Formatter
	log.SetOutput(buf)
	log.SetFormatter(&log.TextFormatter{DisableColors: true})
	setLogLevel(lvl)
	t.Cleanup(func() { log.SetOutput(oldOut); log.SetLevel(oldLevel); log.SetFormatter(oldFmt) })
	return buf
}

func TestLogAlwaysIgnoresTheLevelAndKeepsTheFormat(t *testing.T) {
	buf := captureLogAtLevel(t, log.ErrorLevel)
	log.Warn("filtered")
	logAlways("kept %d", 1)
	if strings.Contains(buf.String(), "filtered") || !strings.Contains(buf.String(), "kept 1") {
		t.Errorf("log at error level: %q", buf.String())
	}
	buf.Reset()
	log.SetFormatter(&log.JSONFormatter{})
	logAlways("kept")
	if !strings.HasPrefix(buf.String(), "{") || !strings.Contains(buf.String(), `"level":"warning"`) {
		t.Errorf("json format not applied: %q", buf.String())
	}
}

// THE SETUP CODE AT --log.level=error: printed once, in the log; not in the trail, not in the Telegram text.
func TestSetupCodeSurvivesAQuietLevelAndStaysOutOfTrailAndTelegram(t *testing.T) {
	a := d10Trail(t)
	old := log.GetLevel()
	t.Cleanup(func() { log.SetLevel(old) })
	setLogLevel(log.ErrorLevel)
	r := newEnRig(t, false) // start() fails the test when the code is not in the log
	if r.setupCode == "" {
		t.Fatal("no setup code in the log at --log.level=error")
	}
	logText := r.logs.String()
	if n := strings.Count(logText, "SETUP CODE"); n != 1 {
		t.Errorf("SETUP CODE lines at error level: %d\n%s", n, logText)
	}
	if n := strings.Count(logText, r.setupCode); n != 1 {
		t.Errorf("the code is in the log %d times", n)
	}
	trail, err := os.ReadFile(a.Path())
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, _ := os.ReadFile(a.checkpointPath())
	telegram := strings.Join(r.notices, "\n")
	for _, form := range []string{r.setupCode, strings.ReplaceAll(r.setupCode, "-", "")} {
		if holds(append(trail, checkpoint...), form) || strings.Contains(telegram, form) {
			t.Errorf("the code (%q) reached the trail or a Telegram line", form)
		}
	}
	if len(d10Lines(t, a, auditActTOTPUnenrolled)) != 1 || len(r.notices) != 1 {
		t.Errorf("unenrolled lines / notices: %d / %d", len(d10Lines(t, a, auditActTOTPUnenrolled)), len(r.notices))
	}
}
