package main

// v0.6.0, the third build card: the installer's journal, by a real kill (SPEC.md 7.3, "What a stop leaves", and row P16).
//
// Each row runs --root-install over a copy of a v0.5.1 install with the test seam OVPN_ROOT_INSTALL_PAUSE_AT naming one stop point; the
// process stops there, and the test sends it a real SIGKILL (syscall.Kill from this process; the exit status must say "signal: killed").
// Then: the journal names the step; the start waits and names that step (S4); and the next run does what 7.3 says:
//   - between two steps, and inside steps 1, 2, 6 and 7: the same command finishes in one run;
//   - inside step 3, at the first three of P16's four points (the journal's record of the new serial before the routine's first rename;
//     between the routine's two renames; between its last rename and saveServerRenewal): the next run refuses and names the backup
//     directory and the leftover files, and never says "restart openvpn, then Confirm in the panel"; after the restore the refusal asks for
//     (the files of that directory copied back, the leftovers removed), the same command finishes in one run, and every backup directory is
//     still there with its files unchanged;
//   - at the fourth point (between saveServerRenewal and the journal's confirmation) the next run finds step 3 done and goes on.
// The end state of every row is the whole install (rootWantInstalled).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

type rootStop struct {
	point  string
	step   int
	refuse bool // the next run refuses and names the backup directory (a stop inside step 3, ruling C1)
}

var rootStops = []rootStop{
	{"step-1", 1, false},
	{"step-1-before-root-crl.pem", 1, false},
	{"step-1-before-root-ca.id", 1, false},
	{"step-2", 2, false},
	{"step-2-lines", 2, false},
	{"step-3", 3, false},
	{"step-3-backup-named", 3, false},
	{"step-3-journal-serial", 3, true},
	{"step-3-between-renames", 3, true},
	{"step-3-before-save", 3, true},
	{"step-3-before-confirm", 3, false},
	{"step-4", 4, false},
	{"step-5", 5, false},
	{"step-6", 6, false},
	{"step-6-before-ca-chain.crt", 6, false},
	{"step-6-before-crl-bundle.pem", 6, false},
	{"step-7", 7, false},
	{"step-7-before-remove", 7, false},
}

// rootKillAt runs the installer until it stops at point, kills it with SIGKILL, and returns what the kill left (the exit status).
func rootKillAt(t *testing.T, e, bundle, point string) rootCLIResult {
	t.Helper()
	pause := filepath.Join(t.TempDir(), "paused")
	cmd := rootCLICmd(t, e, []string{"OVPN_ROOT_INSTALL_PAUSE_AT=" + point, "OVPN_ROOT_INSTALL_PAUSE_FILE=" + pause},
		"--root-install="+bundle, "--root-fingerprint="+rootFP(t, bundle))
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(180 * time.Second)
	for {
		if b, err := os.ReadFile(pause); err == nil && strings.HasSuffix(strings.TrimSpace(string(b)), " "+point) {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("the installer never reached the stop point %s; output:\n%s", point, out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	r := rootCLIResultOf([]byte(out.String()), err)
	if r.signal != syscall.SIGKILL {
		t.Fatalf("the installer at %s did not end by SIGKILL: status %d, signal %v (%v)", point, r.code, r.signal, err)
	}
	return r
}

func rootJournalStep(t *testing.T, e string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e, "root-install.journal"))
	if err != nil {
		t.Fatalf("the journal after the kill: %v", err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "step ") {
			return strings.TrimPrefix(l, "step ")
		}
	}
	return ""
}

func rootBackupStates(t *testing.T, e string) map[string]map[string]string {
	t.Helper()
	m := map[string]map[string]string{}
	dirs, _ := filepath.Glob(filepath.Join(e, "pki", "server-backup-*"))
	for _, d := range dirs {
		m[filepath.Base(d)] = rootTreeState(t, d)
	}
	return m
}

var (
	rootRefusalDir   = regexp.MustCompile(`Copy \(do not move\) from the backup directory pki/(server-backup-[0-9]+): `)
	rootRefusalLeft  = regexp.MustCompile(`Then remove these leftover files of the stopped renewal: (.*?)\. Do not remove`)
	rootServerLineRe = regexp.MustCompile(`(?m)^([VRE])\t[^\t]*\t[^\t]*\t([0-9A-F]+)\t[^\t]*\t/CN=server$`)
)

// rootRestore does what the refusal asks: copy (not move) server.crt, server.key and server.req from the named backup directory back, and
// remove the leftover files it lists.
func rootRestore(t *testing.T, e, refusal string) string {
	t.Helper()
	m := rootRefusalDir.FindStringSubmatch(refusal)
	if m == nil {
		t.Fatalf("the refusal names no backup directory:\n%s", refusal)
	}
	dir := filepath.Join(e, "pki", m[1])
	for src, dst := range map[string]string{"server.crt": "issued/server.crt", "server.key": "private/server.key", "server.req": "reqs/server.req"} {
		b, err := os.ReadFile(filepath.Join(dir, src))
		if err != nil {
			if src == "server.req" && os.IsNotExist(err) {
				continue
			}
			t.Fatalf("the backup %s: %v", m[1], err)
		}
		if err := os.WriteFile(filepath.Join(e, "pki", dst), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if l := rootRefusalLeft.FindStringSubmatch(refusal); l != nil {
		for _, rel := range strings.Split(l[1], ", ") {
			if err := os.Remove(filepath.Join(e, rel)); err != nil {
				t.Fatalf("removing the leftover %s the refusal lists: %v", rel, err)
			}
		}
	}
	return m[1]
}

func TestRootInstall_TheJournalByARealKillAtEachStopPoint(t *testing.T) {
	bundle := rootSharedBundle(t)
	for _, s := range rootStops {
		s := s
		t.Run(s.point, func(t *testing.T) {
			t.Parallel()
			e := rootV051(t)
			oldCA := rtRead(t, filepath.Join(e, "pki", "ca.crt"))
			k := rootKillAt(t, e, bundle, s.point)
			if got := rootJournalStep(t, e); got != fmt.Sprint(s.step) {
				t.Fatalf("after the kill at %s the journal says step %q, want %d", s.point, got, s.step)
			}
			j := filepath.Join(e, "root-install.journal")
			old := time.Now().Add(-2 * time.Minute)
			_ = os.Chtimes(j, old, old)
			rootWantWaitLine(t, rootStart(t, e, rootStartOpts{limit: 20 * time.Second}),
				fmt.Sprintf("ERROR: an install of a root bundle was interrupted at step %d (%s). Run the same command again to finish it: ", s.step, rtStepNames[s.step]))
			r := rootCLI(t, e, "--root-install="+bundle, "--root-fingerprint="+rootFP(t, bundle))
			t.Logf("kill at %s: %v (status %d); next run: status %d", s.point, k.signal, k.code, r.code)
			if s.refuse {
				if r.code != 1 || !strings.Contains(r.out, "step 3 of this install, the renewal of the server certificate, was stopped half way. Nothing was repaired, and this run changed nothing.") {
					t.Fatalf("the run after a stop at %s: status %d, want the refusal of a leftover of step 3:\n%s", s.point, r.code, r.out)
				}
				if strings.Contains(r.out, "restart openvpn, then Confirm") {
					t.Errorf("the refusal after a stop inside step 3 gives the advice for a renewal of the panel's:\n%s", r.out)
				}
				name := rootRestore(t, e, r.out)
				t.Logf("refusal named %s; leftovers listed: %v", name, rootRefusalLeft.FindStringSubmatch(r.out) != nil)
				backups := rootBackupStates(t, e)
				r = rootCLI(t, e, "--root-install="+bundle, "--root-fingerprint="+rootFP(t, bundle))
				if r.code != 0 {
					t.Fatalf("the run after the restore did not finish: status %d\n%s", r.code, r.out)
				}
				after := rootBackupStates(t, e)
				for n, st := range backups {
					if d := rootDiff(st, after[n]); after[n] == nil || len(d) != 0 {
						t.Errorf("the backup directory %s changed or went away after the run that finished: %v", n, d)
					}
				}
				if len(after) != len(backups)+1 {
					t.Errorf("the run after the restore made %d backup directories, want one more than the %d before", len(after)-len(backups), len(backups))
				}
				var lines []string
				for _, m := range rootServerLineRe.FindAllStringSubmatch(string(rtRead(t, filepath.Join(e, "pki", "index.txt"))), -1) {
					lines = append(lines, m[1]+" "+m[2])
				}
				t.Logf("N3, index.txt lines for /CN=server after the restore and the finished run: %v", lines)
			} else if r.code != 0 {
				t.Fatalf("the run after a stop at %s did not finish in one run: status %d\n%s", s.point, r.code, r.out)
			}
			rootWantInstalled(t, e, bundle, oldCA)
		})
	}
}

// The pending-renewal item of 7.3's list: a renewal of the panel's that waits for its restart and Confirm, or leftover files of one, is
// refused before anything is written. Before this card: no installer.
func TestRootInstall_APendingServerRenewalRefusesWithNothingChanged(t *testing.T) {
	bundle := rootSharedBundle(t)
	t.Run("pending", func(t *testing.T) {
		e := rootV051(t)
		if err := os.WriteFile(filepath.Join(e, "pki", "server-renewal.json"), []byte(`{"restartPending":true,"newSerial":"0ABC"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := rootTreeState(t, e)
		r := rootCLI(t, e, "--root-install="+bundle, "--root-fingerprint="+rootFP(t, bundle))
		if r.code != 1 || !strings.Contains(r.out, "a server certificate renewal is pending. Finish it first (restart openvpn, then Confirm in the panel), then run this command again. Nothing was changed.") {
			t.Fatalf("status %d, output:\n%s", r.code, r.out)
		}
		if d := rootDiff(before, rootTreeState(t, e)); len(d) != 0 {
			t.Errorf("the refusal changed files: %v", d)
		}
	})
	t.Run("leftover_only", func(t *testing.T) {
		e := rootV051(t)
		if err := os.WriteFile(filepath.Join(e, "pki", "issued", "server.renew-tmp.crt"), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := rootTreeState(t, e)
		r := rootCLI(t, e, "--root-install="+bundle, "--root-fingerprint="+rootFP(t, bundle))
		if r.code != 1 || !strings.Contains(r.out, "files of an interrupted renewal of the server certificate are left: pki/issued/server.renew-tmp.crt. Nothing is pending.") {
			t.Fatalf("status %d, output:\n%s", r.code, r.out)
		}
		if d := rootDiff(before, rootTreeState(t, e)); len(d) != 0 {
			t.Errorf("the refusal changed files: %v", d)
		}
	})
	t.Run("wrong_fingerprint", func(t *testing.T) {
		e := rootV051(t)
		before := rootTreeState(t, e)
		r := rootCLI(t, e, "--root-install="+bundle, "--root-fingerprint="+strings.Repeat("0", 64))
		if r.code != 1 || !strings.Contains(r.out, "not the fingerprint you gave") {
			t.Fatalf("a wrong fingerprint: status %d\n%s", r.code, r.out)
		}
		if d := rootDiff(before, rootTreeState(t, e)); len(d) != 0 {
			t.Errorf("the refusal changed files: %v", d)
		}
	})
}
