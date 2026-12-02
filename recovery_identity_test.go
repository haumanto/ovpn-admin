package main

// Names the store API of the fix (consumeRecoveryFor, currentEnrollment); the behaviour tests are in recovery_rotation_test.go.

import "testing"

// The identity is the one the code was SPENT against, not one read later. consumeRecoveryFor names the enrollment of
// the spend, and a rotation after it makes that enrollment not current.
func TestConsumeRecoveryForNamesTheEnrollmentTheCodeWasSpentIn(t *testing.T) {
	r := newEnRig(t, true)
	before := r.store.cur.Load()
	enr, ok, _, err := r.store.consumeRecoveryFor(totpRecoveryHash(r.codes[0]))
	if err != nil || !ok || enr != before {
		t.Fatalf("consumeRecoveryFor: enr==current %v ok %v err %v", enr == before, ok, err)
	}
	if !r.store.currentEnrollment(enr) {
		t.Fatal("the enrollment of the spend is not current before any rotation")
	}
	other, _ := newTOTPSecret()
	_, hashes, _ := newRecoveryCodes(totpRecoveryCount)
	if err := r.store.enroll(other, hashes, r.clock.now()); err != nil {
		t.Fatal(err)
	}
	if r.store.currentEnrollment(enr) {
		t.Fatal("the enrollment of the spend is still current after a rotation")
	}
	if r.store.currentEnrollment(nil) {
		t.Fatal("a nil enrollment counts as current")
	}
}
