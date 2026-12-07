package main

// v0.5.0 F5: without --accept-client-reissue a --dry-run prints no plan; the refusal now says how to see it, and that way does print it and
// runs nothing. The rig is the one of upgrade_v050_test.go.

import (
	"os"
	"path/filepath"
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
