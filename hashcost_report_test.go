package main

// Tests of the hook-side failure report as the panel reads it (SPEC 6, T62 to T70) and of the report directory (T66, T67).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeReport leaves the report of the login hook for an account: version, name, the fingerprint of the stored value, a time.
func (hc *hcFix) writeReport(name, storedValue string) string {
	hc.t.Helper()
	data, err := json.Marshal(map[string]any{"version": 1, "user": name, "old_sha256": rehashSHA(storedValue), "time": 1796224790})
	stMust(hc.t, err)
	p := filepath.Join(hc.report, rehashSpoolEntryName(name))
	stMust(hc.t, os.WriteFile(p, data, 0o600))
	return p
}

func hcNames(accts []hashAccount) string {
	var out []string
	for _, a := range accts {
		out = append(out, a.name)
	}
	return strings.Join(out, ",")
}

func TestHashCostReportT62_ALiveReportIsFailWhileItExists(t *testing.T) {
	hc := newHcFix(t)
	a4, b4 := hcHash(4, 0), hcHash(4, 1)
	hc.rows("alice", a4, "bob", b4)
	hc.writeReport("alice", a4)
	r := hc.report_()
	want := "the login hook reported a failed re-hash for 1 of the 2 accounts below bcrypt cost 12: the password login succeeded but the hash could not be raised and stays at its old cost. " +
		selfTestRehashHookFix + ". Accounts: alice (cost 4)"
	c := expectStatus(t, r, "hash_cost", selfTestFail)
	if c.Detail != want {
		t.Fatalf("%s\nwant\n%s", c.Detail, want)
	}
	if strings.Contains(c.Detail, "bob") || r.Verdict != selfTestFail || selfTestExitCode(r) != 1 {
		t.Fatalf("verdict %s exit %d", r.Verdict, selfTestExitCode(r))
	}
	body := selfTestHandlerCallWith(t, hc)
	var ans struct {
		HashCost struct{ RehashFailed []struct{ User string } }
	}
	stMust(t, json.Unmarshal([]byte(body), &ans))
	if len(ans.HashCost.RehashFailed) != 1 || ans.HashCost.RehashFailed[0].User != "alice" {
		t.Fatalf("rehashFailed: %s", body)
	}
	// a scheduled run: one FAIL message in the unchanged shape, no M1, the notice state untouched
	admin := hc.sched()
	admin.selfTestScheduled()
	got := hc.texts()
	if len(got) != 1 || !strings.HasPrefix(got[0], "\u26d4 ovpn-admin self-test FAILED: 1 of 16 checks\nhash_cost: the login hook reported a failed re-hash for 1 of the 2 accounts") || strings.Contains(got[0], "WARNING") {
		t.Fatalf("%q", got)
	}
	if _, ok := hc.notice(); ok {
		t.Fatal("the notice state was touched")
	}
}

func TestHashCostReportT63_ClearedIsNotFail(t *testing.T) {
	setup := func(t *testing.T) (*hcFix, string, string, string) {
		hc := newHcFix(t)
		a4, b4 := hcHash(4, 0), hcHash(4, 1)
		hc.rows("alice", a4, "bob", b4)
		p := hc.writeReport("alice", a4)
		expectStatus(t, hc.report_(), "hash_cost", selfTestFail)
		return hc, a4, b4, p
	}
	t.Run("the file is removed", func(t *testing.T) {
		hc, _, _, p := setup(t)
		stMust(t, os.Remove(p))
		r := hc.report_()
		expectStatus(t, r, "hash_cost", selfTestWarn)
		if len(r.hash.rehashFailedAccounts()) != 0 {
			t.Fatal("rehashFailed is not empty")
		}
	})
	t.Run("the hash is raised with the file still there", func(t *testing.T) {
		hc, _, b4, _ := setup(t)
		hc.rows("alice", stHash12, "bob", b4)
		r := hc.report_()
		expectStatus(t, r, "hash_cost", selfTestWarn)
		if len(r.hash.rehashFailedAccounts()) != 0 {
			t.Fatal("rehashFailed is not empty")
		}
		hc.rows("alice", stHash12, "bob", stHash12)
		expectStatus(t, hc.report_(), "hash_cost", selfTestPass)
	})
	t.Run("the fingerprint is that of another hash", func(t *testing.T) {
		hc, _, b4, _ := setup(t)
		hc.rows("alice", hcHash(4, 7), "bob", b4)
		r := hc.report_()
		expectStatus(t, r, "hash_cost", selfTestWarn)
		if len(r.hash.rehashFailedAccounts()) != 0 {
			t.Fatal("rehashFailed is not empty")
		}
	})
}

func TestHashCostReportT64_AMalformedReportIsLiveUnderAWeakAccountAndNothingElse(t *testing.T) {
	variants := map[string]func(t *testing.T, path, name, value string){
		"an empty file": func(t *testing.T, p, n, v string) { stMust(t, os.WriteFile(p, nil, 0o600)) },
		"garbage":       func(t *testing.T, p, n, v string) { stMust(t, os.WriteFile(p, []byte("not json"), 0o600)) },
		"an unknown field": func(t *testing.T, p, n, v string) {
			stMust(t, os.WriteFile(p, []byte(fmt.Sprintf(`{"version":1,"user":%q,"old_sha256":%q,"time":1,"extra":1}`, n, rehashSHA(v))), 0o600))
		},
		"version 2": func(t *testing.T, p, n, v string) {
			stMust(t, os.WriteFile(p, []byte(fmt.Sprintf(`{"version":2,"user":%q,"old_sha256":%q,"time":1}`, n, rehashSHA(v))), 0o600))
		},
		"another account's name": func(t *testing.T, p, n, v string) {
			stMust(t, os.WriteFile(p, []byte(fmt.Sprintf(`{"version":1,"user":"someone-else","old_sha256":%q,"time":1}`, rehashSHA(v))), 0o600))
		},
		"a fingerprint that is not 64 hex characters": func(t *testing.T, p, n, v string) {
			stMust(t, os.WriteFile(p, []byte(fmt.Sprintf(`{"version":1,"user":%q,"old_sha256":"ABC","time":1}`, n)), 0o600))
		},
		"no time": func(t *testing.T, p, n, v string) {
			stMust(t, os.WriteFile(p, []byte(fmt.Sprintf(`{"version":1,"user":%q,"old_sha256":%q,"time":0}`, n, rehashSHA(v))), 0o600))
		},
		"1 MiB": func(t *testing.T, p, n, v string) {
			stMust(t, os.WriteFile(p, []byte(strings.Repeat("x", 1<<20)), 0o600))
		},
		"a symlink": func(t *testing.T, p, n, v string) {
			other := filepath.Join(filepath.Dir(p), "..", "target-"+filepath.Base(p))
			stMust(t, os.WriteFile(other, []byte(fmt.Sprintf(`{"version":1,"user":%q,"old_sha256":"%s","time":1}`, n, strings.Repeat("0", 64))), 0o600))
			stMust(t, os.Symlink(other, p))
		},
		"a FIFO":      func(t *testing.T, p, n, v string) { stMust(t, syscall.Mkfifo(p, 0o600)) },
		"a directory": func(t *testing.T, p, n, v string) { stMust(t, os.Mkdir(p, 0o700)) },
	}
	for name, mk := range variants {
		t.Run(name, func(t *testing.T) {
			hc := newHcFix(t)
			a4 := hcHash(4, 0)
			hc.rows("alice", a4, "bob", stHash12)
			mk(t, filepath.Join(hc.report, rehashSpoolEntryName("alice")), "alice", a4)
			done := make(chan selfTestReport, 1)
			go func() { done <- hc.report_() }()
			var r selfTestReport
			select {
			case r = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the run blocked")
			}
			expectStatus(t, r, "hash_cost", selfTestFail, "reported a failed re-hash for 1 of the 1 accounts", "alice (cost 4)")
			if hcNames(r.hash.rehashFailedAccounts()) != "alice" {
				t.Fatalf("rehashFailed: %v", r.hash.rehashFailedAccounts())
			}
			// the same file under the name of an account at cost 12 and under the name of no account: as if it were not there
			hc2 := newHcFix(t)
			hc2.rows("alice", a4, "bob", stHash12)
			mk(t, filepath.Join(hc2.report, rehashSpoolEntryName("bob")), "bob", stHash12)
			mk(t, filepath.Join(hc2.report, rehashSpoolEntryName("ghost")), "ghost", stHash12)
			r2 := hc2.report_()
			expectStatus(t, r2, "hash_cost", selfTestWarn)
			if len(r2.hash.rehashFailedAccounts()) != 0 {
				t.Fatal("a report of a cost-12 or unknown account counted")
			}
			if hc2.opens != 1 {
				t.Fatalf("%d files opened for 1 account below the cost", hc2.opens)
			}
		})
	}
}

func TestHashCostReportT65_ADeletedAccountDoesNotLinger(t *testing.T) {
	hc := newHcFix(t)
	a4 := hcHash(4, 0)
	p := hc.writeReport("alice", a4)
	hc.rows("alice", a4, "bob", stHash12) // alice is in the scan: a revoked account is too (the query leaves out only deleted = 1)
	expectStatus(t, hc.report_(), "hash_cost", selfTestFail, "reported a failed re-hash")
	hc.rows("bob", stHash12) // deleted (the row is gone, or deleted = 1: the scan leaves it out)
	expectStatus(t, hc.report_(), "hash_cost", selfTestPass)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("the file is gone: %v", err)
	}
	if !hc.tools.ran("sqlite3 -readonly " + filepath.Join(hc.pki, "users.db") + " SELECT username, password FROM users WHERE deleted = 0;") {
		t.Fatal("the query does not leave out deleted accounts only")
	}
}

func TestHashCostReportT66_TheReportDirectoryByItself(t *testing.T) {
	cases := map[string]func(hc *hcFix){
		"missing": func(hc *hcFix) { stMust(t, os.Remove(hc.report)) },
		"a plain file": func(hc *hcFix) {
			stMust(t, os.Remove(hc.report))
			stMust(t, os.WriteFile(hc.report, []byte("x"), 0o600))
		},
		"a symlink": func(hc *hcFix) {
			other := filepath.Join(hc.root, "elsewhere-report")
			stMust(t, os.Mkdir(other, 0o700))
			stMust(t, os.Remove(hc.report))
			stMust(t, os.Symlink(other, hc.report))
		},
		"another owner": func(hc *hcFix) {
			if os.Getuid() != 0 {
				t.Skip("handing a directory to another user needs root")
			}
			stMust(t, os.Chown(hc.report, 12345, 12345))
		},
		"mode 0777": func(hc *hcFix) { stMust(t, os.Chmod(hc.report, 0o777)) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			hc := newHcFix(t)
			hc.rows("alice", hcHash(4, 0), "bob", hcHash(4, 1))
			setup(hc)
			admin := hc.sched()
			rep := admin.selfTestScheduled()
			c := expectStatus(t, rep, "hash_cost", selfTestFail, "Not a warning: the login hook has no usable report directory (", "so a failed re-hash could not be reported", "upgrade and restart the openvpn container")
			if !strings.HasPrefix(c.Detail, "2 of 2 accounts hold a password hash below bcrypt cost 12: alice (cost 4), bob (cost 4). Not a warning:") {
				t.Fatalf("%s", c.Detail)
			}
			if got := hc.texts(); len(got) != 1 || strings.Contains(got[0], "WARNING") {
				t.Fatalf("%q", got)
			}
			// with no account below cost 12 the same directory is PASS
			hc.rows("alice", stHash12, "bob", stHash12)
			expectStatus(t, hc.report_(), "hash_cost", selfTestPass)
		})
	}
}

func TestHashCostReportT67_OneLineOneOrder(t *testing.T) {
	a4 := hcHash(4, 0)
	t.Run("the spool directory is not ready and a report is live", func(t *testing.T) {
		hc := newHcFix(t)
		hc.rows("alice", a4, "bob", hcHash(4, 1))
		hc.writeReport("alice", a4)
		stMust(t, os.Chmod(hc.spool, 0o755))
		r := hc.report_()
		c := expectStatus(t, r, "hash_cost", selfTestFail, "Not a warning:")
		// the clause is at the end of the detail, and a long detail can lose it to the cut of 400 characters (the spec says so); the
		// text before the cut has it, and the JSON list is complete either way
		_, raw := renderHashCost(r.hash)
		if !strings.HasSuffix(raw, "Also: the login hook reported a failed re-hash for 1 accounts") || !strings.HasPrefix(c.Detail, "2 of 2 accounts hold") {
			t.Fatalf("%s", raw)
		}
		if hcNames(r.hash.rehashFailedAccounts()) != "alice" || len(r.Checks) != 16 {
			t.Fatalf("rehashFailed %v, %d checks", r.hash.rehashFailedAccounts(), len(r.Checks))
		}
	})
	t.Run("an invalid value and a live report", func(t *testing.T) {
		hc := newHcFix(t)
		hc.rows("alice", a4, "mallory", "plain-text-secret")
		hc.writeReport("alice", a4)
		r := hc.report_()
		c := expectStatus(t, r, "hash_cost", selfTestFail)
		if !strings.HasPrefix(c.Detail, "cannot check 1 of 2 accounts: the stored value is not a bcrypt hash: mallory") || !strings.HasSuffix(c.Detail, "Also: the login hook reported a failed re-hash for 1 accounts") {
			t.Fatalf("%s", c.Detail)
		}
		if len(r.Checks) != 16 {
			t.Fatalf("%d checks", len(r.Checks))
		}
	})
	var names []string
	for _, c := range newHcFix(t).report_().Checks {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != strings.Join(allChecks, ",") {
		t.Fatalf("the list of checks changed: %v", names)
	}
}

func TestHashCostReportT68_NothingFromAReportLeaksAndAFloodCostsNothing(t *testing.T) {
	hc := newHcFix(t)
	a := useAdminAudit(t, "")
	a4 := hcHash(4, 0)
	hc.rows("alice", a4, "bob", stHash12)
	// a report of alice that names the panel password as its user, and 10,000 other files
	data, _ := json.Marshal(map[string]any{"version": 1, "user": honestAdminPass, "old_sha256": rehashSHA(a4), "time": 1})
	stMust(t, os.WriteFile(filepath.Join(hc.report, rehashSpoolEntryName("alice")), data, 0o600))
	for i := 0; i < 10000; i++ {
		stMust(t, os.WriteFile(filepath.Join(hc.report, fmt.Sprintf("%064x.json", i)), []byte("{}"), 0o600))
	}
	hook := hcLogHook(t)
	admin := hc.sched()
	admin.selfTestScheduled()
	body := selfTestHandlerCallWith(t, hc)
	snap, _ := os.ReadFile(filepath.Join(hc.state, hashSnapshotFileName))
	var all strings.Builder
	all.WriteString(body + string(snap) + hashEndpointJSON(t))
	for _, m := range hc.texts() {
		all.WriteString(m)
	}
	for _, e := range hook.AllEntries() {
		all.WriteString(e.Message)
	}
	for _, r := range auditActions(t, a) {
		all.WriteString(r.Detail)
	}
	if strings.Contains(all.String(), honestAdminPass) {
		t.Fatal("a byte of a report reached an output")
	}
	if hc.opens != 2 { // one file for the one account below the cost, in each of the two runs
		t.Fatalf("%d files opened in 2 runs for 1 account below the cost", hc.opens)
	}
}

func TestHashCostReportT69_TheViewKnowsTheReportWithoutReadingIt(t *testing.T) {
	hc := newHcFix(t)
	a4 := hcHash(4, 0)
	hc.rows("alice", a4, "bob", hcHash(4, 1))
	hc.writeReport("alice", a4)
	hc.sched().selfTestScheduled()
	ans := hashCostAnswerOf(t)
	check := func(a hcAnswer) {
		t.Helper()
		if a.State != "fail" || len(a.Below) != 2 || !a.Below[0].RehashFailed || a.Below[1].RehashFailed || a.Below[0].User != "alice" {
			t.Fatalf("%+v", a)
		}
	}
	check(ans)
	stMust(t, os.RemoveAll(hc.report))
	check(hashCostAnswerOf(t))
}

func TestHashCostReportT70_TheCheckOnlyReads(t *testing.T) {
	hc := newHcFix(t)
	a4 := hcHash(4, 0)
	hc.rows("alice", a4, "bob", hcHash(4, 1))
	hc.writeReport("alice", a4)
	before := hcDir(t, hc.report)
	hc.sched().selfTestScheduled()
	selfTestHandlerCallWith(t, hc)
	var sb strings.Builder
	runSelfTestCLI(&sb, hc.st())
	after := hcDir(t, hc.report)
	if len(after) != len(before) {
		t.Fatalf("%v, was %v", after, before)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	// the probe's file is never a report (T82, the panel's half)
	hc2 := newHcFix(t)
	hc2.rows("alice", a4, "bob", hcHash(4, 1))
	stMust(t, os.WriteFile(filepath.Join(hc2.report, ".tmp-probe"), []byte("probe"), 0o600))
	r := hc2.report_()
	expectStatus(t, r, "hash_cost", selfTestWarn)
	if hc2.opens != 2 {
		t.Fatalf("%d opens", hc2.opens)
	}
}
