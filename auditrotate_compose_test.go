package main

// The two settings of the event file's rotation reach the openvpn service in both shipped compose files, with the default of the start
// script. The service gets an explicit environment list: a value in .env that is not named there does nothing, and with this setting that
// means a rotation that somebody switched off runs and deletes. The panel has no such setting.

import (
	"os"
	"regexp"
	"testing"
)

func TestAuditRotateCompose_BothFilesPassTheSettingsWithTheDefaultsOfTheScript(t *testing.T) {
	conf := readSetup(t, "configure.sh")
	for name, c := range map[string]struct{ variable, value string }{
		"OVPN_AUDIT_MAX_BYTES": {"AUDIT_MAX_BYTES", "10485760"},
		"OVPN_AUDIT_KEEP":      {"AUDIT_KEEP", "5"},
	} {
		script := regexp.MustCompile(`(?m)^`+c.variable+`="\$\{`+name+`:-([^}]*)\}"$`).FindAllStringSubmatch(conf, -1)
		if len(script) != 1 || script[0][1] != c.value {
			t.Errorf("configure.sh: the default of %s is %v, want %s", name, script, c.value)
		}
		anyKey := regexp.MustCompile(`(?m)^\s+` + name + `:`)
		line := regexp.MustCompile(`(?m)^      ` + name + `: "\$\{` + name + `:-([^}]*)\}"$`)
		for _, file := range []string{"docker-compose.yaml", "docker-compose-slave.yaml"} {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			service := composeServiceBlock(t, string(data), "openvpn")
			env := regexp.MustCompile(`(?m)^    environment:\s*$`).FindStringIndex(service)
			if env == nil {
				t.Fatalf("%s: the openvpn service has no environment block", file)
			}
			block := service[env[1]:]
			if end := regexp.MustCompile(`(?m)^    [a-z_]+:`).FindStringIndex(block); end != nil {
				block = block[:end[0]]
			}
			if m := line.FindAllStringSubmatch(block, -1); len(anyKey.FindAllString(block, -1)) != 1 || len(m) != 1 || m[0][1] != c.value {
				t.Errorf("%s: the openvpn environment must name %s once, with the default %s: %v", file, name, c.value, m)
			}
			if anyKey.MatchString(composeServiceBlock(t, string(data), "ovpn-admin")) {
				t.Errorf("%s: the ovpn-admin service names %s: it is a setting of the openvpn service", file, name)
			}
		}
	}
}
