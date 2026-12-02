package main

import (
	"fmt"
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"
)

// The log level is an operator setting. It must never be able to silence the process when it explains why it will not
// start, or hands over the only way in. Three rules, all in this file:
//
//  1. An unknown --log.level / --log.format is refused by name, with the valid values (parseLogSettings). The refusal
//     does not go through the leveled logger: the setting it judges is the one that would filter it.
//  2. Fatal can never be filtered: setLogLevel is the only place that sets the level, and it clamps to Fatal or more
//     verbose. (An unknown name used to look up the zero value of log.Level, PanicLevel, which drops Fatal too.)
//  3. A message the operator must see regardless of the level (the setup code, the notice that the panel is closed)
//     goes through logAlways: same output, same format, no level filter.

// validLogLevels lists the accepted --log.level values, most verbose first.
func validLogLevels() []string {
	names := make([]string, 0, len(logLevels))
	for n := range logLevels {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return logLevels[names[i]] > logLevels[names[j]] })
	return names
}

func validLogFormats() []string {
	names := make([]string, 0, len(logFormats))
	for n := range logFormats {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// parseLogSettings checks the two flag values. The error names the flag, the value and the valid values.
func parseLogSettings(level, format string) (log.Level, log.Formatter, error) {
	lvl, ok := logLevels[level]
	if !ok {
		return 0, nil, fmt.Errorf("--log.level=%q is not a log level; valid values: %s", level, strings.Join(validLogLevels(), ", "))
	}
	f, ok := logFormats[format]
	if !ok {
		return 0, nil, fmt.Errorf("--log.format=%q is not a log format; valid values: %s", format, strings.Join(validLogFormats(), ", "))
	}
	return lvl, f, nil
}

// setLogLevel is the only call that sets the level of the process logger. It never goes below Fatal, so a fatal
// refusal always reaches the log whatever the operator set.
func setLogLevel(lvl log.Level) {
	if lvl < log.FatalLevel {
		lvl = log.FatalLevel
	}
	log.SetLevel(lvl)
}

// logHides reports whether the current level drops messages of level l.
func logHides(l log.Level) bool { return !log.IsLevelEnabled(l) }

// logAlways writes one warning-class line that no log level filters away. It uses the output and the format of the
// process logger (so --log.format=json and a redirected output still apply) on a logger whose level is open.
func logAlways(format string, args ...interface{}) {
	std := log.StandardLogger()
	l := log.New()
	l.SetOutput(std.Out)
	l.SetFormatter(std.Formatter)
	l.SetLevel(log.TraceLevel)
	l.Warnf(format, args...)
}

// report writes the Notice of an open to the process log, once. An ordinary notice is a warning and follows
// --log.level; an Unsafe one is written whatever the level is, because a quiet level must not be able to hide
// that the secret is world-readable (the same rule as the setup code and the bootstrap notice).
func (rep totpOpenReport) report() {
	switch {
	case rep.Notice == "":
	case rep.Unsafe:
		logAlways("%s", rep.Notice)
	default:
		log.Warn(rep.Notice)
	}
}

// refuseLogSettings prints the refusal of a bad --log.level / --log.format to stderr as a fatal line and exits 1. It is
// independent of the settings it refuses.
func refuseLogSettings(err error) {
	l := log.New()
	l.SetLevel(log.TraceLevel)
	l.Fatal(err)
}
