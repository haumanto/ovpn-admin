package main

// v0.7.5: scripts/upgrade.sh needs the "docker compose" plugin v2.22.0 or newer. An older plugin (measured: v2.20.3 and v2.21.0) hands the engine
// the literal network "service:openvpn" at the last "up --no-deps" and leaves the panel and the proxy down; the standalone docker-compose (V1) is
// not supported. Both are refused in the preflight, with nothing changed. The rig is the one of upgrade_root_test.go; its stand-in answers
// "compose version" with SHIM_COMPOSE_VERSION here. That a version really recreates the containers is not visible to a stand-in.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const composeFloorWords = "Docker Compose plugin ('docker compose') v2.22.0 or newer"

// floorV1 is a docker-compose V1 that would answer every call: a script that falls back to it goes on
const floorV1 = `#!/bin/sh
echo "docker-compose $*" >> "$SHIM_CALLS"
case "$*" in
  version) echo "docker-compose version 1.29.2, build 5becea4" ;;
  *"config --services") printf 'openvpn\novpn-admin\n' ;;
esac
exit 0
`

func newFloorRig(t *testing.T, v1 bool) *upRig {
	t.Helper()
	r := newRootRig(t)
	r.write("easyrsa_master/pki/root-ca.crt", "ROOT")
	const fixed = `{ echo "Docker Compose version v2.29.0"; exit 0; }`
	if strings.Count(rootShim, fixed) != 1 {
		t.Fatalf("the stand-in does not answer \"compose version\" with %s", fixed)
	}
	files := map[string]string{"docker": strings.Replace(rootShim, fixed, `{ [ -z "$SHIM_COMPOSE_VERSION" ] || printf '%s\n' "$SHIM_COMPOSE_VERSION"; exit "${SHIM_COMPOSE_RC:-0}"; }`, 1)}
	if v1 {
		files["docker-compose"] = floorV1
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(r.shim, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func TestUpgradeSh_AComposeBelowTheFloorIsRefusedWithNothingChanged(t *testing.T) {
	noPlugin := []string{"SHIM_COMPOSE_VERSION=", "SHIM_COMPOSE_RC=1"}
	version := func(v string) []string { return []string{"SHIM_COMPOSE_VERSION=" + v} }
	for name, rw := range map[string]struct {
		env  []string
		v1   bool
		want string // what the refusal says it found
	}{
		"v2.20.3":                         {version("Docker Compose version v2.20.3"), false, "found 'Docker Compose version v2.20.3'"},
		"v2.21.0":                         {version("Docker Compose version v2.21.0"), false, "found 'Docker Compose version v2.21.0'"},
		"v2.21.0 beside a V1":             {version("Docker Compose version v2.21.0"), true, "found 'Docker Compose version v2.21.0'"},
		"v2.9.0, not compared as text":    {version("Docker Compose version v2.9.0"), false, "found 'Docker Compose version v2.9.0'"},
		"a pre-release of the floor":      {version("Docker Compose version v2.22.0-rc.1"), false, "found 'Docker Compose version v2.22.0-rc.1'"},
		"a major version below 2":         {version("Docker Compose version v1.29.2"), false, "found 'Docker Compose version v1.29.2'"},
		"malformed: no number":            {version("Docker Compose version dev"), false, "could not be read from 'Docker Compose version dev'"},
		"malformed: two parts":            {version("Docker Compose version v2.29"), false, "could not be read from 'Docker Compose version v2.29'"},
		"malformed: text after the patch": {version("Docker Compose version v2.29.0x"), false, "could not be read from 'Docker Compose version v2.29.0x'"},
		"empty":                           {version(""), false, "could not be read from ''"},
		"a V1 behind 'docker compose'":    {version("docker-compose version 1.29.2, build 5becea4"), false, "could not be read from 'docker-compose version 1.29.2, build 5becea4'"},
		"only a docker-compose V1":        {noPlugin, true, "'docker compose version' failed"},
		"no Compose at all":               {noPlugin, false, "'docker compose version' failed"},
	} {
		for mode, args := range map[string][]string{
			"upgrade":      {"--yes"},
			"dry run":      {"--dry-run"},
			"backup only":  {"--yes", "--backup-only"},
			"root request": {"--yes", "--root-request"},
			"root bundle":  append([]string{"--yes"}, rootInstallArgs...),
		} {
			t.Run(name+", "+mode, func(t *testing.T) {
				r := newFloorRig(t, rw.v1)
				before := gateTreeState(t, r.proj)
				rc, stdout, stderr, calls := r.run(rootEnv(rw.env...), args...)
				if rc != 1 {
					t.Errorf("rc %d, want 1\n%s\n%s", rc, stdout, stderr)
				}
				for _, w := range []string{composeFloorWords, rw.want, "The standalone docker-compose (V1) is not supported.", "Upgrade Compose and re-run.", "Nothing was changed.", "FAILED during stage: preflight", "No backup was taken"} {
					if !strings.Contains(stderr, w) {
						t.Errorf("the refusal lacks %q:\n%s", w, stderr)
					}
				}
				if strings.Contains(stdout, "== Plan") || strings.Contains(stderr, "ROLLBACK") {
					t.Errorf("the run went past the preflight:\n%s\n%s", stdout, stderr)
				}
				// the two reads and nothing else: no other compose command, and docker-compose is not called at all
				for _, c := range calls {
					if c != "docker compose version" && !strings.HasPrefix(c, "docker ps -a ") {
						t.Errorf("the refused run called %q", c)
					}
				}
				if callIndex(calls, "docker compose version") < 0 {
					t.Errorf("the version was not asked for: %v", calls)
				}
				if after := gateTreeState(t, r.proj); len(r.backups()) != 0 || strings.Join(after, "\n") != strings.Join(before, "\n") {
					t.Errorf("the refusal changed the project:\nbefore %v\nafter  %v", before, after)
				}
			})
		}
	}
}

func TestUpgradeSh_AComposeFromTheFloorOnIsAccepted(t *testing.T) {
	for _, v := range []string{"v2.22.0", "v2.24.7", "v5.4.0", "v3.0.0", "v2.100.0",
		"2.22.0-1ubuntu1", "2.24.6+ds1-0ubuntu2", "v2.29.7-desktop.1", "v2.23.0-rc.1"} { // as distributions and Docker Desktop print it
		t.Run(v, func(t *testing.T) {
			// the V1 beside the plugin is never called
			r := newFloorRig(t, true)
			before := gateTreeState(t, r.proj)
			rc, stdout, stderr, calls := r.run(rootEnv("SHIM_COMPOSE_VERSION=Docker Compose version "+v), "--dry-run")
			if rc != 0 {
				t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
			}
			for _, w := range []string{"== Preflight\nDocker Compose version " + v + "\n", "== Plan\n", "start:         docker compose -p uptest -f docker-compose.yaml up -d --no-deps openvpn\n", "Dry run finished: nothing was changed or started."} {
				if !strings.Contains(stdout, w) {
					t.Errorf("the dry run lacks %q:\n%s", w, stdout)
				}
			}
			noCall(t, calls, "dry run", "docker-compose ", " build", " pull", " run ", "up -d", " exec ", " stop")
			if after := gateTreeState(t, r.proj); len(r.backups()) != 0 || strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("the dry run changed the project:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
	// and a real run goes to its end with the plugin
	r := newFloorRig(t, true)
	rc, stdout, stderr, calls := r.run(rootEnv("SHIM_COMPOSE_VERSION=Docker Compose version v2.22.0"), "--yes")
	if rc != 0 || !strings.Contains(stdout, "Upgrade to v0.5.0 finished. Backup kept at: ") || callIndex(calls, composeWords("uptest", "docker-compose.yaml")+"up -d --no-deps ovpn-admin") < 0 {
		t.Errorf("v2.22.0, a real run: rc %d, calls %v\n%s\n%s", rc, calls, stdout, stderr)
	}
	noCall(t, calls, "a real run", "docker-compose version")
}
