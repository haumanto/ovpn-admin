package main

// Helpers of the tests of the fix card (F2, F4, F5, F9, F10 of QA-GATE-V020-R2).
//
// newPodStart is the part that is not shared with the parent tree: the parent tree has no registry of open rotations, so the
// copy of the tests that is run against it gets a shim with the same name and no registry (see the handoff).

import (
	"os"
	"path/filepath"
	"testing"
)

// newPodStart is the start of a new pod: an empty ccd directory (an emptyDir), no manifest, no journal, no registry.
func newPodStart(t *testing.T) {
	t.Helper()
	kubeSetPending(map[string]bool{})
	items, err := os.ReadDir(*ccdDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if err := os.RemoveAll(filepath.Join(*ccdDir, it.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if d := aclJournalDir(); d != "" {
		_ = os.RemoveAll(d)
	}
	if base := banStateBase(); base != "" {
		_ = os.RemoveAll(filepath.Join(base, kubeRotationDirName))
	}
}
