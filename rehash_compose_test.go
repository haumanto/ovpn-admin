package main

// The reminder setting of the hash_cost notice reaches the panel container in both shipped compose files (SPEC D8, Q4): the panel's
// reminder message names OVPN_SELFTEST_HASH_REMINDER_DAYS, and the ovpn-admin service gets an explicit environment list, so a
// variable that is not passed there does nothing.

import (
	"fmt"
	"os"
	"regexp"
	"testing"
)

func TestRehashCompose_BothFilesPassTheReminderDaysToThePanelService(t *testing.T) {
	const name = "OVPN_SELFTEST_HASH_REMINDER_DAYS"
	line := regexp.MustCompile(fmt.Sprintf(`(?m)^      %s: "\$\{%s:-%d\}"\s*$`, name, name, hashReminderDefault))
	anyKey := regexp.MustCompile(`(?m)^\s+` + name + `:`)
	for _, file := range []string{"docker-compose.yaml", "docker-compose-slave.yaml"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		admin := composeServiceBlock(t, string(data), "ovpn-admin")
		env := regexp.MustCompile(`(?m)^    environment:\s*$`).FindStringIndex(admin)
		if env == nil {
			t.Fatalf("%s: the ovpn-admin service has no environment block: the test premise is gone", file)
		}
		// the environment block ends at the next key of the service (volumes:, logging:, ...)
		block := admin[env[1]:]
		if end := regexp.MustCompile(`(?m)^    [a-z_]+:`).FindStringIndex(block); end != nil {
			block = block[:end[0]]
		}
		if n := len(anyKey.FindAllString(block, -1)); n != 1 {
			t.Errorf("%s: the ovpn-admin environment names %s %d times, want once", file, name, n)
		}
		if !line.MatchString(block) {
			t.Errorf("%s: the ovpn-admin environment has no line %s: \"${%s:-%d}\" (the default of --selftest.hash-reminder-days)", file, name, name, hashReminderDefault)
		}
		if other := composeServiceBlock(t, string(data), "openvpn"); anyKey.MatchString(other) {
			t.Errorf("%s: the openvpn service names %s: it is a setting of the panel", file, name)
		}
	}
}
