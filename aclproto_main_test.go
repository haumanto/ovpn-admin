package main

import (
	"os"
	"testing"
)

// TestMain turns the change protocol of SPEC.md 3.7 off for the test binary as a whole. The tests that were written before
// the protocol existed (G1 to G18, the ccd, kubernetes and user tests) check validation, storage and the manifest; they have
// no rule script behind the queue and would wait for an answer that cannot come. Every test of the protocol itself turns it
// on again with useChangeProtocol and restores the value. In the product the variable is true and nothing sets it.
//
// With OVPN_ADMIN_TEST_AS_MAIN=1 the test binary is the panel binary: it runs main() with its own arguments and exits. The rows of
// the offline root (rootca_test.go) run --root-request and --root-install this way, as separate processes they can kill.
func TestMain(m *testing.M) {
	if os.Getenv("OVPN_ADMIN_TEST_AS_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	aclChangeProtocol = false
	os.Exit(m.Run())
}
