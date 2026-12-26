package main

// v0.5.0 F5: without --accept-client-reissue a --dry-run prints no plan; the refusal now says how to see it, and that way does print it and
// runs nothing. The rig is the one of upgrade_v050_test.go.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestUpgradeSh_TheRefusalNamesTheWayToSeeThePlanAndThatWayRunsNothing(t *testing.T) {
	r := newUpRig(t, "", true)
	rc, _, stderr, _ := r.run(nil, "--dry-run")
	if rc == 0 {
		t.Fatalf("a dry run without the flag went on")
	}
	if !strings.Contains(stderr, "To see the plan first, run it again with --dry-run --accept-client-reissue: that prints the plan and every command and runs nothing") {
		t.Errorf("the refusal does not name the way to see the plan:\n%s", stderr)
	}
	// and the way it names does what it says: the plan, the init command as a line that is printed, and not one command run
	r2 := newUpRig(t, "", true)
	rc, stdout, stderr, calls := r2.run([]string{"SHIM_MAKE_KEY=1"}, "--dry-run", "--accept-client-reissue")
	if rc != 0 {
		t.Fatalf("--dry-run --accept-client-reissue: rc %d\n%s\n%s", rc, stdout, stderr)
	}
	if !strings.Contains(stdout, "== Plan") || !strings.Contains(stdout, "tls-crypt-v2-init.sh") {
		t.Errorf("no plan with the init command:\n%s", stdout)
	}
	for _, bad := range []string{"build", " run ", "up -d", " exec ", "stop"} {
		if callIndex(calls, bad) >= 0 {
			t.Errorf("the dry run called docker with %q: %v", bad, calls)
		}
	}
	if _, err := os.Stat(filepath.Join(r2.easy, "pki", "tls-crypt-v2-server.key")); err == nil {
		t.Errorf("the dry run made the key")
	}
	if len(r2.backups()) != 0 {
		t.Errorf("the dry run took a backup")
	}
}

func TestUpgradeSh_BackupOnlyIsStillRefusedWithoutTheFlag(t *testing.T) {
	// F5: --backup-only is not exempt: a backup taken under a flag that says "the re-issue is not accepted" is the wrong default
	r := newUpRig(t, "", true)
	rc, _, stderr, _ := r.run(nil, "--backup-only")
	if rc == 0 || !strings.Contains(stderr, "--accept-client-reissue") || len(r.backups()) != 0 {
		t.Errorf("rc %d, backups %v, stderr:\n%s", rc, r.backups(), stderr)
	}
}

// A one-file run on a stack without a sync proxy does what it did before several files were accepted: the same docker calls in the same order,
// the same stdout and the same stderr. testdata/upgrade_one_file_dry_run.golden was captured from the script of 44f7c37 (v0.7.3) with this
// rig; the paths of the run, the address of the health stand-in and the timestamp are masked.
func TestUpgradeSh_AOneFileDryRunPrintsWhatItPrintedBefore(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "upgrade_one_file_dry_run.golden"))
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no --compose-file":  {"--dry-run"},
		"one --compose-file": {"--dry-run", "--compose-file", "docker-compose.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRootRig(t)
			if err := os.WriteFile(filepath.Join(r.easy, "pki", "root-ca.crt"), []byte("ROOT"), 0o644); err != nil {
				t.Fatal(err)
			}
			rc, stdout, stderr, calls := r.run(rootEnv(), args...)
			if rc != 0 {
				t.Fatalf("rc %d\n%s\n%s", rc, stdout, stderr)
			}
			repo, err := filepath.Abs(".")
			if err != nil {
				t.Fatal(err)
			}
			got := "== docker calls\n" + strings.Join(calls, "\n") + "\n== stdout\n" + stdout + "== stderr\n" + stderr
			got = strings.NewReplacer(mustEvalSymlinks(t, r.proj), "{proj}", r.proj, "{proj}", r.health, "{health}", repo, "{repo}", "\x1f", "{us}").Replace(got)
			got = regexp.MustCompile(`\d{8}T\d{6}Z`).ReplaceAllString(got, "{time}")
			if got != string(golden) {
				t.Errorf("a one-file dry run changed. Got:\n%s\nwant:\n%s", got, golden)
			}
		})
	}
}
