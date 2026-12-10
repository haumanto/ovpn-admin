package main

// The CRL-set check of v0.6.0 (SPEC.md 5.5, decision D25), setup/crl-set-check.sh. Every test here RUNS THE SCRIPT as a subprocess on committed
// fixture files (testdata/crlset/, made by testdata/crlset/make-fixtures.sh) and reads its exit status and its stderr. Nothing re-implements the
// rule in Go: a test that did would prove the Go code.
//
// The contract under test:
//   exit 0  nothing on stdout, nothing on stderr
//   exit 1  a rule failed: exactly one line on stderr, "ERROR: the CRL file does not match the CA file: <cause>" (the causes are the lines of the
//           table of SPEC.md 5.5, revision 6b: a key is named by the positions of its certificates in the CA file, never by a common name)
//   exit 2  could not tell: exactly one line on stderr, "ERROR: the CRL-to-CA check could not decide: <cause>"
//
// Rows are named after the rows of P18 (SPEC.md): "a_..." to "l_...", then the controls and the cases P18 assumes. CRLSET_FIXTURES names another
// directory of fixtures (a regeneration, to compare), CRLSET_SCRIPT another script (a mutated copy, for the mutation proof).

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	crlSetPrefix1 = "ERROR: the CRL file does not match the CA file: "
	crlSetPrefix2 = "ERROR: the CRL-to-CA check could not decide: "
)

func crlSetScript(t *testing.T) string {
	t.Helper()
	p := os.Getenv("CRLSET_SCRIPT")
	if p == "" {
		p = filepath.Join("setup", "crl-set-check.sh")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func crlSetFixture(t *testing.T, name string) string {
	t.Helper()
	dir := os.Getenv("CRLSET_FIXTURES")
	if dir == "" {
		dir = filepath.Join("testdata", "crlset")
	}
	abs, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("fixture %s is missing: %v", name, err)
	}
	return abs
}

type crlSetResult struct {
	code    int // -1: the harness had to kill it (it was still running at the harness's limit)
	stdout  string
	stderr  string
	elapsed time.Duration
}

// crlSetRun says which script to run and how long the harness waits for it. The zero value is the script under test and 60 s.
type crlSetRun struct {
	script  string
	timeout time.Duration
}

// runCRLSet runs the script with exactly the environment given (plus a TMPDIR of its own, which must be empty again afterwards, on every
// exit path: the script removes its temp directory when it passes and when it refuses).
func runCRLSet(t *testing.T, env []string, args ...string) crlSetResult {
	t.Helper()
	return runCRLSetWith(t, crlSetRun{}, env, args...)
}

func runCRLSetWith(t *testing.T, run crlSetRun, env []string, args ...string) crlSetResult {
	t.Helper()
	if run.script == "" {
		run.script = crlSetScript(t)
	}
	if run.timeout == 0 {
		run.timeout = 60 * time.Second
	}
	tmp := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), run.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, run.script, args...)
	cmd.Env = append(append([]string{}, env...), "TMPDIR="+tmp)
	// the harness's own limit kills the script's whole process group, so that a script with no deadline of its own leaves nothing behind
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	begin := time.Now()
	err := cmd.Run()
	elapsed := time.Since(begin)
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("cannot run %s: %v", run.script, err)
		}
		code = ee.ExitCode()
	}
	if ctx.Err() != nil {
		code = -1
	} else if left, _ := os.ReadDir(tmp); len(left) != 0 {
		var names []string
		for _, e := range left {
			names = append(names, e.Name())
		}
		t.Errorf("the script left %v in its temp directory (exit %d)", names, code)
	}
	return crlSetResult{code: code, stdout: so.String(), stderr: se.String(), elapsed: elapsed}
}

// defaultEnv is what a start would have: the real PATH and nothing else.
func crlSetEnv() []string { return []string{"PATH=" + os.Getenv("PATH")} }

// crlSetWant checks the contract for one result: the status, then the shape of the output, then the words of the cause.
func crlSetWant(t *testing.T, r crlSetResult, code int, words ...string) {
	t.Helper()
	if r.code != code {
		t.Fatalf("exit status %d, want %d\nstdout: %q\nstderr: %q", r.code, code, r.stdout, r.stderr)
	}
	if r.stdout != "" {
		t.Errorf("stdout is not empty: %q", r.stdout)
	}
	if code == 0 {
		if r.stderr != "" {
			t.Errorf("a pass printed on stderr: %q", r.stderr)
		}
		return
	}
	prefix := crlSetPrefix1
	if code == 2 {
		prefix = crlSetPrefix2
	}
	if !strings.HasSuffix(r.stderr, "\n") || strings.Count(r.stderr, "\n") != 1 {
		t.Errorf("stderr is not exactly one line: %q", r.stderr)
	}
	if !strings.HasPrefix(r.stderr, prefix) {
		t.Errorf("stderr does not start with %q: %q", prefix, r.stderr)
	}
	for _, w := range words {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("stderr does not contain %q: %q", w, r.stderr)
		}
	}
}

type crlSetRow struct {
	name  string
	ca    string
	crl   string
	code  int
	words func(ca, crl string) []string // the cause, by the paths as they were given
}

func crlSetNoWords(ca, crl string) []string { return nil }

// The ends of the lines of the table of SPEC.md 5.5.
const (
	crlSetAcceptsRevoked = ". OpenVPN would accept a revoked certificate of that CA, so it is not started."
	crlSetRefusesAll     = ". OpenVPN would refuse every client whose certificate is checked against that CRL. It is not started."
	crlSetNotExact       = ". The set is not exact; this start refuses it by rule."
)

func crlSetRows() []crlSetRow {
	noCRLFor := func(holders string) func(ca, crl string) []string {
		return func(ca, crl string) []string {
			return []string{"no CRL in " + crl + " is signed by the key of " + holders + " of " + ca + crlSetAcceptsRevoked}
		}
	}
	wrongSignature := func(n int, holders, its string) func(ca, crl string) []string {
		return func(ca, crl string) []string {
			return []string{"CRL " + crlSetItoa(n) + " in " + crl + " names " + holders + " of " + ca + " as its issuer and is not signed by " + its + " key" + crlSetRefusesAll}
		}
	}
	return []crlSetRow{
		// ---- controls: these pass, and print nothing
		{"control_two_crls_one_per_key", "ca-good.pem", "crl-good.pem", 0, crlSetNoWords},
		{"control_crl_order_does_not_matter", "ca-good.pem", "crl-good-reversed.pem", 0, crlSetNoWords},
		{"control_ca_order_does_not_matter", "ca-good-reversed.pem", "crl-good.pem", 0, crlSetNoWords},
		// an upgraded install: the old self-signed certificate (same key, same subject as the issuing one) beside the root and the issuing
		// certificate. Three certificates, two keys: the same two CRLs still pass.
		{"upgraded_install_three_certs_two_keys_two_crls", "ca-upgraded.pem", "crl-good.pem", 0, crlSetNoWords},
		// the same certificate twice is one key, not two
		{"same_certificate_twice_is_one_key", "ca-duplicate.pem", "crl-good.pem", 0, crlSetNoWords},
		{"many_certificates_many_keys", "ca-many.pem", "crl-many.pem", 0, crlSetNoWords},

		// ---- P18 (a) to (k)
		{"a_root_crl_only", "ca-good.pem", "crl-root-only.pem", 1, noCRLFor("certificate 2")},
		{"b_issuing_crl_only", "ca-good.pem", "crl-issuing-only.pem", 1, noCRLFor("certificate 1")},
		{"c_unrelated_crl_in_place_of_issuing", "ca-good.pem", "crl-unrelated-instead-of-issuing.pem", 1, noCRLFor("certificate 2")},
		{"d_unrelated_crl_as_a_third", "ca-good.pem", "crl-unrelated-third.pem", 1, func(ca, crl string) []string {
			return []string{"CRL 3 in " + crl + " is signed by no key of " + ca + crlSetNotExact}
		}},
		{"e_empty_crl_file", "ca-good.pem", "crl-empty.pem", 1, func(ca, crl string) []string {
			return []string{crl + " holds no CRL. OpenVPN would refuse every client. It is not started."}
		}},
		{"f_crl_file_cut_off_inside_a_pem_block", "ca-good.pem", "crl-cut.pem", 2, func(ca, crl string) []string {
			return []string{"the CRL file " + crl + " is cut off: PEM block 2 has no end line"}
		}},
		{"g_two_crls_of_one_key", "ca-good.pem", "crl-two-of-one-key.pem", 1, func(ca, crl string) []string {
			return []string{crl + " holds 2 CRLs signed by the key of certificate 2 of " + ca + ": CRL 2 and CRL 3" + crlSetNotExact}
		}},
		{"h_expired_issuing_crl", "ca-good.pem", "crl-expired-issuing.pem", 1, func(ca, crl string) []string {
			return []string{"CRL 2 in " + crl + ", signed by the key of certificate 2 of " + ca + ", expired on Feb  1 00:00:00 2020 GMT" + crlSetRefusesAll}
		}},
		{"h_expired_root_crl", "ca-good.pem", "crl-expired-root.pem", 1, func(ca, crl string) []string {
			return []string{"CRL 1 in " + crl + ", signed by the key of certificate 1 of " + ca + ", expired on "}
		}},
		// (h) with a valid CRL of the issuing key in the file as well: the genuine expired issuing CRL (the one of crl-expired-issuing.pem) beside
		// the valid one, in both orders. Two CRLs are signed by that key, so the refusal names both (CRL 2 and CRL 3), whichever comes first: an
		// expired CRL is not waved through for being the second one, or the first.
		{"h_expired_issuing_crl_after_the_valid_one_of_the_same_key", "ca-good.pem", "crl-good-then-expired-issuing.pem", 1, func(ca, crl string) []string {
			return []string{crl + " holds 2 CRLs signed by the key of certificate 2 of " + ca + ": CRL 2 and CRL 3" + crlSetNotExact}
		}},
		{"h_expired_issuing_crl_before_the_valid_one_of_the_same_key", "ca-good.pem", "crl-expired-then-good-issuing.pem", 1, func(ca, crl string) []string {
			return []string{crl + " holds 2 CRLs signed by the key of certificate 2 of " + ca + ": CRL 2 and CRL 3" + crlSetNotExact}
		}},
		{"i_one_more_ca_certificate_without_a_crl", "ca-extra-ca.pem", "crl-good.pem", 1, noCRLFor("certificate 3")},
		// (j) the right issuer name, the right key identifier, another key's signature. Four forms: in place of the issuing CRL (a key of the
		// same kind, and a key of another kind: openssl says "verify failure" for the first and "wrong public key type" for the second), in
		// place of the root's, and added as a third CRL beside the two real ones.
		{"j_imposter_in_place_of_issuing_same_kind_of_key", "ca-good.pem", "crl-imposter-instead-of-issuing.pem", 1, wrongSignature(2, "certificate 2", "its")},
		{"j_imposter_in_place_of_issuing_other_kind_of_key", "ca-good.pem", "crl-imposter-ec-instead-of-issuing.pem", 1, wrongSignature(2, "certificate 2", "its")},
		{"j_imposter_in_place_of_root", "ca-good.pem", "crl-imposter-instead-of-root.pem", 1, wrongSignature(1, "certificate 1", "its")},
		{"j_imposter_as_a_third_crl", "ca-good.pem", "crl-imposter-third.pem", 1, wrongSignature(3, "certificate 2", "its")},
		// the same with two certificates of the issuing key in the CA file (an upgraded install): both are named, and "their" key
		{"j_imposter_in_place_of_issuing_upgraded_install", "ca-upgraded.pem", "crl-imposter-instead-of-issuing.pem", 1, wrongSignature(2, "certificates 2 and 3", "their")},
		{"a_root_crl_only_upgraded_install_names_both_certificates_of_the_key", "ca-upgraded.pem", "crl-root-only.pem", 1, noCRLFor("certificates 2 and 3")},

		// ---- cases P18 assumes
		{"third_copy_of_one_of_the_two_crls", "ca-good.pem", "crl-third-copy.pem", 1, func(ca, crl string) []string {
			return []string{crl + " holds 2 CRLs signed by the key of certificate 2 of " + ca + ": CRL 2 and CRL 3" + crlSetNotExact}
		}},
		{"right_key_wrong_name_does_not_serve_the_key", "ca-good.pem", "crl-right-key-wrong-name.pem", 1, noCRLFor("certificate 2")},
		{"one_key_two_subjects", "ca-one-key-two-subjects.pem", "crl-good.pem", 1, func(ca, crl string) []string {
			return []string{"certificates 2 and 3 of " + ca + " hold one key but have different subjects, so no CRL can carry the name of both. It is not started."}
		}},
		{"empty_ca_file", "ca-empty.pem", "crl-good.pem", 1, func(ca, crl string) []string { return []string{"the CA file " + ca + " holds no certificate"} }},
		{"position_of_the_certificate_in_a_32_certificate_file", "ca-many.pem", "crl-many-missing-17.pem", 1, func(ca, crl string) []string {
			return []string{"no CRL in " + crl + " is signed by the key of certificate 19 of " + ca + crlSetAcceptsRevoked}
		}},

		// ---- cannot tell: exit 2
		{"ca_file_with_text_outside_pem_blocks", "ca-stray-text.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"the CA file " + ca + " has text outside its PEM blocks (line 1)"}
		}},
		{"crl_file_with_text_outside_pem_blocks", "ca-good.pem", "crl-stray-text.pem", 2, func(ca, crl string) []string {
			return []string{"the CRL file " + crl + " has text outside its PEM blocks (line 1)"}
		}},
		{"ca_file_cut_off_inside_a_pem_block", "ca-cut.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"the CA file " + ca + " is cut off: PEM block 2 has no end line"}
		}},
		{"ca_file_with_a_second_begin_line_before_the_end", "ca-nested.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"the CA file " + ca + " is damaged: PEM block 1 has a second begin line before its end"}
		}},
		{"ca_file_begin_and_end_lines_do_not_match", "ca-mismatch.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"the CA file " + ca + " is damaged: the begin and end lines of PEM block 2 do not match"}
		}},
		{"crl_file_with_a_second_begin_line_before_the_end", "ca-good.pem", "crl-nested.pem", 2, func(ca, crl string) []string {
			return []string{"the CRL file " + crl + " is damaged: PEM block 2 has a second begin line before its end"}
		}},
		{"crl_file_begin_and_end_lines_do_not_match", "ca-good.pem", "crl-mismatch.pem", 2, func(ca, crl string) []string {
			return []string{"the CRL file " + crl + " is damaged: the begin and end lines of PEM block 2 do not match"}
		}},
		{"ca_block_that_does_not_parse", "ca-damaged.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"certificate 2 of the CA file " + ca + " does not parse as a certificate"}
		}},
		{"crl_block_that_does_not_parse", "ca-good.pem", "crl-damaged.pem", 2, func(ca, crl string) []string {
			return []string{"CRL 2 of the CRL file " + crl + " does not parse as a CRL"}
		}},
		{"ca_file_block_that_is_a_crl", "ca-with-crl.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"block 3 of the CA file " + ca + ` is "X509 CRL" and not a certificate`}
		}},
		{"crl_file_block_that_is_a_certificate", "ca-good.pem", "crl-with-cert.pem", 2, func(ca, crl string) []string {
			return []string{"block 3 of the CRL file " + crl + ` is "CERTIFICATE" and not a CRL`}
		}},
		{"ca_file_certificate_that_is_not_a_ca", "ca-with-leaf.pem", "crl-good.pem", 2, func(ca, crl string) []string {
			return []string{"certificate 3 of the CA file " + ca + ` ("CN=client1") is not a CA`}
		}},
	}
}

func crlSetItoa(n int) string { return strconv.Itoa(n) }

func TestCRLSetFixtureRows(t *testing.T) {
	for _, row := range crlSetRows() {
		row := row
		t.Run(row.name, func(t *testing.T) {
			ca, crl := crlSetFixture(t, row.ca), crlSetFixture(t, row.crl)
			r := runCRLSet(t, crlSetEnv(), "--ca", ca, "--crl", crl)
			crlSetWant(t, r, row.code, row.words(ca, crl)...)
		})
	}
}

// (k) a CRL file that cannot be read, and the same for the CA file. A directory, a path that is not there, a link to nothing, and (when the
// test is not root, which reads everything) a file with no read permission.
func TestCRLSetUnreadableFiles(t *testing.T) {
	good := func(name string) string { return crlSetFixture(t, name) }
	dir := t.TempDir()
	missing := filepath.Join(dir, "not-there.pem")
	dangling := filepath.Join(dir, "dangling.pem")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	noperm := filepath.Join(dir, "noperm.pem")
	if err := os.WriteFile(noperm, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path string
		root       bool // a mode-000 file stops everyone but root
	}{
		{"missing", missing, false}, {"directory", dir, false}, {"dangling_link", dangling, false},
		{"no_read_permission", noperm, true},
	}
	for _, c := range cases {
		c := c
		t.Run("k_crl_file_"+c.name, func(t *testing.T) {
			if c.root && os.Geteuid() == 0 {
				t.Skip("NOT RUN under root: root reads a mode-000 file, so the file is readable and the case does not exist")
			}
			r := runCRLSet(t, crlSetEnv(), "--ca", good("ca-good.pem"), "--crl", c.path)
			crlSetWant(t, r, 2, "the CRL file "+c.path+" cannot be read")
		})
		t.Run("k_ca_file_"+c.name, func(t *testing.T) {
			if c.root && os.Geteuid() == 0 {
				t.Skip("NOT RUN under root: root reads a mode-000 file, so the file is readable and the case does not exist")
			}
			r := runCRLSet(t, crlSetEnv(), "--ca", c.path, "--crl", good("crl-good.pem"))
			crlSetWant(t, r, 2, "the CA file "+c.path+" cannot be read")
		})
	}
}

// toolDir makes a directory with the tools the script needs and NO openssl, so that PATH can be one the test controls and the real openssl
// cannot be found behind it. extra is a script to install as "openssl" (empty: none).
func crlSetToolDir(t *testing.T, opensslScript string) string {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"env", "bash", "awk", "mktemp", "mkdir", "date", "rm", "sleep"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s is not installed", tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	if opensslScript != "" {
		if err := os.WriteFile(filepath.Join(dir, "openssl"), []byte(opensslScript), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// (l) openssl taken away, openssl replaced by a stub that ends 0 and says nothing, and by one that ends 3. Each must be a refusal (exit 2) on a
// pair that PASSES with the real openssl (the control), so that the refusal is the stub's doing; a stub that ends 0 must not read as a pass.
func TestCRLSetOpenSSLTrouble(t *testing.T) {
	ca, crl := crlSetFixture(t, "ca-good.pem"), crlSetFixture(t, "crl-good.pem")
	// with the real tools and nothing else on PATH, the pair passes: the control for the three rows below
	t.Run("control_real_openssl_on_a_controlled_path", func(t *testing.T) {
		real, err := exec.LookPath("openssl")
		if err != nil {
			t.Skip("openssl is not installed")
		}
		dir := crlSetToolDir(t, "")
		if err := os.Symlink(real, filepath.Join(dir, "openssl")); err != nil {
			t.Fatal(err)
		}
		crlSetWant(t, runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl), 0)
	})
	t.Run("l_openssl_not_on_path", func(t *testing.T) {
		dir := crlSetToolDir(t, "")
		r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
		crlSetWant(t, r, 2, "the openssl tool is not available on PATH")
	})
	t.Run("l_openssl_stub_ends_0_and_prints_nothing", func(t *testing.T) {
		dir := crlSetToolDir(t, "#!/bin/sh\nexit 0\n")
		r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
		crlSetWant(t, r, 2, "no subject and public key can be read from the answer of openssl for certificate 1 of the CA file "+ca)
	})
	t.Run("l_openssl_stub_ends_3", func(t *testing.T) {
		dir := crlSetToolDir(t, "#!/bin/sh\nexit 3\n")
		r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
		crlSetWant(t, r, 2, "openssl ended with status 3 on certificate 1 of the CA file "+ca)
	})
	t.Run("l_openssl_stub_killed_by_a_signal", func(t *testing.T) {
		dir := crlSetToolDir(t, "#!/bin/sh\nkill -9 $$\n")
		r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
		crlSetWant(t, r, 2, "openssl ended with status 137")
	})
	// A stub that says what a pass would say, for every call, and ends 0: the certificate call still has no subject and no key in it.
	t.Run("l_openssl_stub_says_verify_OK_and_ends_0", func(t *testing.T) {
		dir := crlSetToolDir(t, "#!/bin/sh\necho 'verify OK'\nexit 0\n")
		r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
		crlSetWant(t, r, 2, "no subject and public key can be read")
	})
	// The same, one call later: a wrapper that is the real openssl for everything except the signature check, where it says nothing and ends 0,
	// then says "verify OK" with status 1, then ends 3. None of the three is a pass and none is a "no": each is "could not tell".
	real, err := exec.LookPath("openssl")
	if err != nil {
		return
	}
	// OpenSSL 3.0 says "verify failure" and ends 0 for a CRL that is not signed by the key (3.5 ends 1): that is a NO, and it must not be read as a
	// pass for its status. A wrapper that says it for every signature check turns the control into a refusal of the first key.
	t.Run("l_openssl_wrapper_says_verify_failure_and_ends_0_like_openssl_3_0", func(t *testing.T) {
		dir := crlSetToolDir(t, "#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = -verify ]; then echo 'verify failure' >&2; exit 0; fi; done\nexec "+real+" \"$@\"\n")
		r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
		crlSetWant(t, r, 1, "CRL 1 in "+crl+" names certificate 1 of "+ca+" as its issuer and is not signed by its key"+crlSetRefusesAll)
	})
	for _, c := range []struct {
		name, body, want string
	}{
		{"nothing_and_0", "exit 0", "no verdict can be read from openssl for the signature of CRL 1 of the CRL file " + crl + " (status 0)"},
		{"verify_OK_but_status_1", "echo 'verify OK'; exit 1", "no verdict can be read from openssl for the signature of CRL 1 of the CRL file " + crl + " (status 1)"},
		{"status_3", "echo 'verify OK'; exit 3", "openssl ended with status 3 while it checked the signature of CRL 1 of the CRL file " + crl},
		{"verify_OK_and_verify_failure_together", "echo 'verify OK'; echo 'verify failure'; exit 0", "no verdict can be read from openssl for the signature of CRL 1 of the CRL file " + crl + " (status 0)"},
		{"verify_failure_but_status_3", "echo 'verify failure'; exit 3", "openssl ended with status 3 while it checked the signature of CRL 1 of the CRL file " + crl},
		{"some_other_words_and_status_1", "echo 'Error getting CRL issuer certificate'; exit 1", "no verdict can be read from openssl for the signature of CRL 1 of the CRL file " + crl + " (status 1)"},
	} {
		c := c
		t.Run("l_openssl_wrapper_breaks_only_the_signature_check_"+c.name, func(t *testing.T) {
			dir := crlSetToolDir(t, "#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = -verify ]; then "+c.body+"; fi; done\nexec "+real+" \"$@\"\n")
			r := runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
			crlSetWant(t, r, 2, c.want)
		})
	}
}

// No date exception is reachable: not by an argument, not by an environment variable. An expired CRL is a refusal at every start.
func TestCRLSetNoDateException(t *testing.T) {
	ca, crl := crlSetFixture(t, "ca-good.pem"), crlSetFixture(t, "crl-expired-issuing.pem")
	t.Run("allow_expired_flag_is_not_an_argument", func(t *testing.T) {
		for _, flag := range []string{"--allow-expired", "--no-check-time", "--allow-expired=1"} {
			r := runCRLSet(t, crlSetEnv(), "--ca", ca, "--crl", crl, flag)
			crlSetWant(t, r, 2, `unknown argument "`+flag+`"`)
		}
	})
	t.Run("environment_cannot_admit_an_expired_crl", func(t *testing.T) {
		env := append(crlSetEnv(), "ALLOW_EXPIRED=1", "CRLSET_ALLOW_EXPIRED=1", "OVPN_ALLOW_EXPIRED_CRL=1", "FAKETIME=2020-01-15 00:00:00", "TZ=Pacific/Kiritimati")
		crlSetWant(t, runCRLSet(t, env, "--ca", ca, "--crl", crl), 1, ", expired on Feb  1 00:00:00 2020 GMT")
	})
}

// No environment variable changes a verdict (the OpenSSL ones are the ones that could): a pass stays a pass and a refusal stays the same refusal.
func TestCRLSetEnvironmentDoesNotChangeTheVerdict(t *testing.T) {
	bogus := filepath.Join(t.TempDir(), "no-such.cnf")
	// a configuration that makes every openssl call fail (it names a provider that does not exist): if the caller's OPENSSL_CONF reached openssl,
	// the pass below would be a refusal. (A path that is not there is not enough: OpenSSL 3 ignores that silently.)
	broken := filepath.Join(t.TempDir(), "broken.cnf")
	if err := os.WriteFile(broken, []byte("openssl_conf = init\n[init]\nproviders = provs\n[provs]\nnosuch = nosuch_sect\n[nosuch_sect]\nactivate = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := append(crlSetEnv(),
		"OPENSSL_CONF="+broken, "OPENSSL_CONF_INCLUDE=/nonexistent", "OPENSSL_MODULES=/nonexistent", "OPENSSL_ENGINES=/nonexistent",
		"SSL_CERT_FILE="+bogus, "SSL_CERT_DIR=/nonexistent", "TZ=Asia/Jakarta")
	t.Run("pass_stays_a_pass", func(t *testing.T) {
		r := runCRLSet(t, env, "--ca", crlSetFixture(t, "ca-good.pem"), "--crl", crlSetFixture(t, "crl-good.pem"))
		crlSetWant(t, r, 0)
	})
	t.Run("imposter_stays_refused", func(t *testing.T) {
		ca, crl := crlSetFixture(t, "ca-good.pem"), crlSetFixture(t, "crl-imposter-instead-of-issuing.pem")
		crlSetWant(t, runCRLSet(t, env, "--ca", ca, "--crl", crl), 1, "CRL 2 in "+crl+" names certificate 2 of "+ca+" as its issuer and is not signed by its key")
	})
}

func TestCRLSetArguments(t *testing.T) {
	ca, crl := crlSetFixture(t, "ca-good.pem"), crlSetFixture(t, "crl-good.pem")
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"none", nil, "both --ca and --crl need a file"},
		{"only_ca", []string{"--ca", ca}, "both --ca and --crl need a file"},
		{"only_crl", []string{"--crl", crl}, "both --ca and --crl need a file"},
		{"ca_without_value", []string{"--crl", crl, "--ca"}, "--ca needs a file"},
		{"ca_twice", []string{"--ca", ca, "--ca", ca, "--crl", crl}, "--ca was given twice"},
		{"crl_twice", []string{"--ca", ca, "--crl", crl, "--crl", crl}, "--crl was given twice"},
		{"empty_path", []string{"--ca", "", "--crl", crl}, "both --ca and --crl need a file"},
		{"positional", []string{"--ca", ca, "--crl", crl, "extra"}, `unknown argument "extra"`},
		{"equals_form", []string{"--ca=" + ca, "--crl", crl}, `unknown argument "--ca=`},
		{"leaf_without_chain", []string{"--ca", ca, "--crl", crl, "--leaf", ca}, "--leaf needs at least one --chain"},
		{"chain_without_leaf", []string{"--ca", ca, "--crl", crl, "--chain", ca}, "--chain needs --leaf"},
		{"leaf_twice", []string{"--ca", ca, "--crl", crl, "--leaf", ca, "--leaf", ca, "--chain", ca}, "--leaf was given twice"},
		{"leaf_without_value", []string{"--ca", ca, "--crl", crl, "--chain", ca, "--leaf"}, "--leaf needs a file"},
		{"chain_with_an_empty_part", []string{"--ca", ca, "--crl", crl, "--leaf", ca, "--chain", ca + "::" + ca}, "names an empty file"},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			crlSetWant(t, runCRLSet(t, crlSetEnv(), c.args...), 2, c.want)
		})
	}
	// A path with a newline or an escape in it must not make the message more than one line
	t.Run("path_with_a_newline_stays_one_line", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "a\nb\x1b[31m.pem")
		r := runCRLSet(t, crlSetEnv(), "--ca", ca, "--crl", p)
		crlSetWant(t, r, 2, "cannot be read")
	})
}

// The script is safe on a large CA file: 32 certificates (30 keys besides the root's and the issuing one) is one openssl call per block plus one
// signature check per CRL whose name matches, and it must stay in seconds. 40 copies of the issuing certificate are one key.
func TestCRLSetLargeCAFile(t *testing.T) {
	start := time.Now()
	crlSetWant(t, runCRLSet(t, crlSetEnv(), "--ca", crlSetFixture(t, "ca-many.pem"), "--crl", crlSetFixture(t, "crl-many.pem")), 0)
	t.Logf("32 certificates, 32 CRLs: %v", time.Since(start))

	root, _ := os.ReadFile(crlSetFixture(t, "ca-good.pem"))
	one := string(root)
	big := filepath.Join(t.TempDir(), "ca-forty.pem")
	if err := os.WriteFile(big, []byte(strings.Repeat(one, 40)), 0o644); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	crlSetWant(t, runCRLSet(t, crlSetEnv(), "--ca", big, "--crl", crlSetFixture(t, "crl-good.pem")), 0)
	t.Logf("80 certificates of 2 keys: %v", time.Since(start))

	// and more blocks than the bound is a refusal, not a long run
	huge := filepath.Join(t.TempDir(), "ca-huge.pem")
	if err := os.WriteFile(huge, []byte(strings.Repeat(one, 101)), 0o644); err != nil {
		t.Fatal(err)
	}
	crlSetWant(t, runCRLSet(t, crlSetEnv(), "--ca", huge, "--crl", crlSetFixture(t, "crl-good.pem")), 2, "has more than 200 PEM blocks")
}

// CRLF line endings (a file that went through a Windows editor) are the same file.
func TestCRLSetCRLFLineEndings(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile(crlSetFixture(t, n))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\n", "\r\n")
	}
	dir := t.TempDir()
	ca, crl := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "crl.pem")
	if err := os.WriteFile(ca, []byte(read("ca-good.pem")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crl, []byte(read("crl-good.pem")), 0o644); err != nil {
		t.Fatal(err)
	}
	crlSetWant(t, runCRLSet(t, crlSetEnv(), "--ca", ca, "--crl", crl), 0)
}

// ---- the deadline: the whole run is bounded in time, and a refusal arrives instead of a hang.
//
// The rows put a wrapper in place of openssl that hangs (or is slow) at one kind of call, then runs the real one. What each row asserts: exit 2
// with the one-line cause that names the limit, no stdout, the elapsed time inside [limit-1 s, limit+5 s] (it is printed with -v), and then that
// nothing the run started is left: every pid the wrapper wrote is gone, and no process has the script or the wrapper in its command line.

// crlSetShippedLimit is CHECK_LIMIT of the script as it ships (seconds).
const crlSetShippedLimit = 120

// crlSetLimitedScript returns the script under test with CHECK_LIMIT replaced by secs, in a copy: a row that must see the deadline pass cannot
// wait the shipped two minutes for every case (TestCRLSetDeadlineShippedLimit does that once, on the unchanged script). Only that one line
// differs. A script with no such line (one from before the deadline existed) is returned unchanged, so that its rows fail for what is wrong
// with it: it is still running when the harness gives up.
func crlSetLimitedScript(t *testing.T, secs int) string {
	t.Helper()
	orig := crlSetScript(t)
	b, err := os.ReadFile(orig)
	if err != nil {
		t.Fatal(err)
	}
	old := "\nCHECK_LIMIT=" + strconv.Itoa(crlSetShippedLimit) + "\n"
	if !bytes.Contains(b, []byte(old)) {
		t.Logf("%s has no CHECK_LIMIT=%d line: it is run unchanged", orig, crlSetShippedLimit)
		return orig
	}
	cp := filepath.Join(t.TempDir(), "crl-set-check.sh")
	repl := bytes.Replace(b, []byte(old), []byte("\nCHECK_LIMIT="+strconv.Itoa(secs)+"\n"), 1)
	if err := os.WriteFile(cp, repl, 0o755); err != nil {
		t.Fatal(err)
	}
	return cp
}

// crlSetShim returns a PATH directory whose openssl is a shell wrapper and the file that collects the pids of what the wrapper starts. For the
// calls of kind `when` ("x509": reading a certificate, "crl": reading a CRL, "verify": a signature check, "any") it first runs `action`; then
// it is the real openssl. The kind is read from the arguments the way the script's own calls are made.
func crlSetShim(t *testing.T, when, action string) (dir, pids string) {
	t.Helper()
	real, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}
	pids = filepath.Join(t.TempDir(), "pids")
	body := "#!/bin/sh\n" +
		"k=$1\n" +
		"for a in \"$@\"; do [ \"$a\" = -verify ] && k=verify; done\n" +
		"if [ \"$k\" = " + when + " ] || [ " + when + " = any ]; then\n" +
		strings.ReplaceAll(action, "PIDS", pids) + "\n" +
		"fi\n" +
		"exec " + real + " \"$@\"\n"
	return crlSetToolDir(t, body), pids
}

const (
	// the wrapper becomes a sleep of its own pid, for ever
	shimHang = "echo $$ >>PIDS; exec sleep 1000"
	// the wrapper starts a sleep and waits for it: killing the wrapper alone would leave the sleep behind
	shimHangWithChild  = "sleep 1000 & echo $$ >>PIDS; echo $! >>PIDS; wait"
	shimDelayOneSecond = "echo $$ >>PIDS; sleep 1"
)

// crlSetStray lists what is still alive of the recorded pids, and of every process whose command line holds one of the needles. A zombie is a
// dead process nobody has reaped yet (the Go container has no init to do it): not alive.
func crlSetStray(pidsFile string, needles ...string) []string {
	alive := func(pid int) (string, bool) {
		st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return "", false
		}
		s := string(st)
		if i := strings.LastIndex(s, ")"); i >= 0 && len(s) > i+2 && s[i+2] == 'Z' {
			return "", false
		}
		cmd, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		return strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")), true
	}
	var out []string
	if b, err := os.ReadFile(pidsFile); err == nil {
		for _, f := range strings.Fields(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil {
				if cmd, ok := alive(pid); ok {
					out = append(out, "recorded pid "+f+": "+cmd)
				}
			}
		}
	}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cmd, ok := alive(pid)
		if !ok {
			continue
		}
		for _, n := range needles {
			if strings.Contains(cmd, n) {
				out = append(out, "pid "+e.Name()+": "+cmd)
				break
			}
		}
	}
	return out
}

// crlSetReap kills whatever is left after a row, so that a script without a deadline leaves nothing running on the machine.
func crlSetReap(pidsFile string) {
	if b, err := os.ReadFile(pidsFile); err == nil {
		for _, f := range strings.Fields(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil && pid > 1 {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}
}

// crlSetDeadlineRun runs one pair under a wrapper and the limit, and checks the whole contract of the deadline for it. wantTimeout false is the
// control (a delay that stays inside the limit passes).
func crlSetDeadlineRun(t *testing.T, script string, limit int, when, action string, wantTimeout bool, ca, crl string) {
	t.Helper()
	crlSetDeadlineRunVia(t, script, script, limit, when, action, wantTimeout, ca, crl)
}

// crlSetDeadlineRunVia starts `start` (the script, or a wrapper that execs it); `script` is the script, which is what must not be left running.
func crlSetDeadlineRunVia(t *testing.T, start, script string, limit int, when, action string, wantTimeout bool, ca, crl string) {
	t.Helper()
	dir, pids := crlSetShim(t, when, action)
	t.Cleanup(func() { crlSetReap(pids) })
	r := runCRLSetWith(t, crlSetRun{script: start, timeout: time.Duration(limit+15) * time.Second}, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl)
	t.Logf("limit %d s: exit %d after %.3f s; stderr %q", limit, r.code, r.elapsed.Seconds(), r.stderr)
	if r.code == -1 {
		t.Fatalf("the script was still running %.1f s after it began, with %d s as its limit: no refusal came (killed by the harness)\nstdout: %q\nstderr: %q",
			r.elapsed.Seconds(), limit, r.stdout, r.stderr)
	}
	if wantTimeout {
		crlSetWant(t, r, 2, "the check did not finish within "+strconv.Itoa(limit)+" seconds")
		if lo, hi := time.Duration(limit-1)*time.Second, time.Duration(limit+5)*time.Second; r.elapsed < lo || r.elapsed > hi {
			t.Errorf("elapsed %.3f s is not within [%v, %v] of a %d s limit", r.elapsed.Seconds(), lo, hi, limit)
		}
	} else {
		crlSetWant(t, r, 0)
		if r.elapsed >= time.Duration(limit)*time.Second {
			t.Errorf("elapsed %.3f s is not inside the %d s limit", r.elapsed.Seconds(), limit)
		}
	}
	if b, _ := os.ReadFile(pids); len(strings.Fields(string(b))) == 0 {
		t.Errorf("the wrapper was never reached: no pid was recorded, so the row proved nothing")
	}
	time.Sleep(200 * time.Millisecond) // a killed process needs a moment to leave the table
	if stray := crlSetStray(pids, script, dir); len(stray) != 0 {
		t.Errorf("processes left running after the run: %q", stray)
	} else {
		b, _ := os.ReadFile(pids)
		t.Logf("no process left: recorded pids [%s] are all gone, and none has the script or the wrapper in its command line", strings.Join(strings.Fields(string(b)), " "))
	}
}

func TestCRLSetDeadline(t *testing.T) {
	const limit = 3
	ca, crl := crlSetFixture(t, "ca-good.pem"), crlSetFixture(t, "crl-good.pem")
	// a hang at each kind of call the script makes, and for the wrapper that hangs as a process of its own and as one with a child
	for _, c := range []struct{ name, when, action string }{
		{"openssl_hangs_on_the_signature_check", "verify", shimHang},
		{"openssl_hangs_on_the_signature_check_and_has_a_child", "verify", shimHangWithChild},
		{"openssl_hangs_on_reading_a_certificate", "x509", shimHang},
		{"openssl_hangs_on_reading_a_crl", "crl", shimHang},
		// no single call hangs: every call is a second late, and together they pass the limit (6 calls for this pair)
		{"every_call_is_late_and_together_they_pass_the_limit", "any", "sleep 1; echo $$ >>PIDS"},
	} {
		c := c
		t.Run("deadline_"+c.name, func(t *testing.T) {
			crlSetDeadlineRun(t, crlSetLimitedScript(t, limit), limit, c.when, c.action, true, ca, crl)
		})
	}
	// controls: a wrapper that is late but inside the limit passes, silently, and leaves nothing behind (the watchdog is gone too)
	t.Run("control_a_late_signature_check_inside_the_limit_passes", func(t *testing.T) {
		crlSetDeadlineRun(t, crlSetLimitedScript(t, 5), 5, "verify", shimDelayOneSecond, false, ca, crl)
	})
	t.Run("control_a_wrapper_that_adds_nothing_passes", func(t *testing.T) {
		crlSetDeadlineRun(t, crlSetLimitedScript(t, limit), limit, "verify", "echo $$ >>PIDS", false, ca, crl)
	})
	// a refusal of a rule is still a refusal of a rule when the limit is there: exit 1, the same line
	t.Run("control_a_rule_refusal_is_unchanged_by_the_deadline", func(t *testing.T) {
		r := runCRLSetWith(t, crlSetRun{script: crlSetLimitedScript(t, limit)}, crlSetEnv(), "--ca", ca, "--crl", crlSetFixture(t, "crl-root-only.pem"))
		crlSetWant(t, r, 1, "no CRL in "+crlSetFixture(t, "crl-root-only.pem")+" is signed by the key of certificate 2 of "+ca)
	})
	// sleep is a tool the deadline needs: without it the check says so (exit 2) and does not run unbounded
	t.Run("sleep_missing_is_cannot_tell", func(t *testing.T) {
		real, err := exec.LookPath("openssl")
		if err != nil {
			t.Skip("openssl is not installed")
		}
		dir := crlSetToolDir(t, "")
		if err := os.Remove(filepath.Join(dir, "sleep")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(dir, "openssl")); err != nil {
			t.Fatal(err)
		}
		crlSetWant(t, runCRLSet(t, []string{"PATH=" + dir}, "--ca", ca, "--crl", crl), 2, `the tool "sleep" is not available on PATH`)
	})
	// A script started with SIGUSR1 ignored cannot trap it. The deadline must not depend on that signal: the watchdog also kills the child's
	// group and leaves a file, and the script finds it when its wait ends.
	t.Run("deadline_when_the_caller_started_it_with_sigusr1_ignored", func(t *testing.T) {
		script := crlSetLimitedScript(t, limit)
		wrapper := filepath.Join(t.TempDir(), "ignore-usr1.sh")
		if err := os.WriteFile(wrapper, []byte("#!/bin/sh\ntrap '' USR1\nexec "+script+" \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		crlSetDeadlineRunVia(t, wrapper, script, limit, "verify", shimHang, true, ca, crl)
	})
	// Every way out leaves nothing running: here a TERM from outside while openssl hangs. The same one line as any refusal, exit 2, and the
	// wrapper and its child are gone.
	t.Run("terminated_from_outside_while_openssl_hangs_leaves_nothing_running", func(t *testing.T) {
		dir, pids := crlSetShim(t, "verify", shimHangWithChild)
		t.Cleanup(func() { crlSetReap(pids) })
		script := crlSetLimitedScript(t, 60)
		// the harness gives up after 30 s and kills the whole group: a script that does not leave on TERM must not hang the suite
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, script, "--ca", ca, "--crl", crl)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		cmd.Env = []string{"PATH=" + dir, "TMPDIR=" + t.TempDir()}
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if b, _ := os.ReadFile(pids); len(strings.Fields(string(b))) >= 2 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		begin := time.Now()
		_ = cmd.Process.Signal(syscall.SIGTERM)
		err := cmd.Wait()
		if ctx.Err() != nil {
			t.Fatalf("the script was still running 30 s after the TERM: it did not leave (killed by the harness)\nstderr: %q", se.String())
		}
		code := -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err == nil {
			code = 0
		}
		t.Logf("TERM sent; exit %d after %.3f s; stderr %q", code, time.Since(begin).Seconds(), se.String())
		crlSetWant(t, crlSetResult{code: code, stdout: so.String(), stderr: se.String()}, 2, "interrupted")
		time.Sleep(200 * time.Millisecond)
		if stray := crlSetStray(pids, script, dir); len(stray) != 0 {
			t.Errorf("processes left running after the run: %q", stray)
		}
	})
}

// The limit is a decision, taken from measurement (see the comment at CHECK_LIMIT in the script): a change of it is a change of this file too.
func TestCRLSetDeadlineLimitIsPinned(t *testing.T) {
	script := crlSetScript(t)
	src, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(src, []byte("\nCHECK_LIMIT="+strconv.Itoa(crlSetShippedLimit)+"\n")) {
		t.Fatalf("%s does not set CHECK_LIMIT=%d", script, crlSetShippedLimit)
	}
}

// The script as it ships, unchanged: the limit it says it has is the limit it keeps. One row, two minutes (the mutation proof leaves it out:
// run-mutations.sh passes -test.skip DeadlineShippedLimit, and the pinned limit above is what stands in for it there).
func TestCRLSetDeadlineShippedLimit(t *testing.T) {
	crlSetDeadlineRun(t, crlSetScript(t), crlSetShippedLimit, "verify", shimHang, true, crlSetFixture(t, "ca-good.pem"), crlSetFixture(t, "crl-good.pem"))
}
