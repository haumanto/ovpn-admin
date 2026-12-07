package main

// K1 of the v0.5.0 QA: configure.sh runs under "set -x", and the key check built the body of the server key in a shell variable
// (body="${body}${line}"), which the trace printed: the whole 172-character body went into the container log on every start. The
// functions of setup/tls-crypt-v2.sh that hold the key now switch tracing off inside themselves (tcv2_quiet) and put it back as they
// found it, so no caller can bring the leak back by wrapping a call in "set -x".
//
// These tests run the real library with tracing ON, as configure.sh does, and read everything the run printed. The number to watch is
// the count of the three body lines of the key found in that output: 3 of 3 before the fix, 0 after.
//
// TCV2_LIB names another copy of the library (the mutation checks), as in tls_crypt_v2_test.go.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tcvLeaks returns what of the key's secrets appears in out: the body lines (lines 2 to 4 of keyText), the whole body, and any line that
// holds the sha256 of the key together with the key's file name. wantDigests are the digests (hex) that count.
func tcvLeaks(out, keyText string, digests ...string) []string {
	var leaks []string
	lines := strings.Split(keyText, "\n")
	body := ""
	for i := 1; i <= 3 && i < len(lines); i++ {
		if len(lines[i]) >= 20 && strings.Contains(out, lines[i]) {
			leaks = append(leaks, "body line "+fmt.Sprint(i)+" of the key")
		}
		body += lines[i]
	}
	if len(body) >= 100 && strings.Contains(out, body) {
		leaks = append(leaks, "the whole body as one token")
	}
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, "tls-crypt-v2-server.key") {
			continue
		}
		for _, d := range digests {
			if d != "" && strings.Contains(l, d) {
				leaks = append(leaks, "the sha256 of the key on a line that names the key: "+l)
			}
		}
	}
	return leaks
}

// tcvTraced runs script with tracing on around it ("set -x" before, "set +x" after, both outside what is measured), the way
// configure.sh runs the calls. stdout carries "xtrace=on|off" lines the script prints for the state it finds.
func tcvTraced(t *testing.T, script string, env ...string) tcvResult {
	t.Helper()
	return tcvRun(t, "set -x\n"+script, env...)
}

func TestTcv2KeyOk_TracingOnNeverPrintsTheKeyBodyNorItsDigest(t *testing.T) {
	// the good key, and every damaged key (the refusals leave through the several return 1 paths: each must be silent too)
	cases := append([]tcvDamage{{name: "the good key", text: tcvKeyText()}}, tcvDamages()...)
	for _, d := range cases {
		p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
		d.place(t, p)
		text := d.text
		if d.symlink {
			text = tcvKeyText()
		}
		digests := []string{tcvSha(t, p)}
		if b, err := os.ReadFile(p + ".sha256"); err == nil && len(b) >= 64 {
			digests = append(digests, string(b[:64]))
		}
		r := tcvTraced(t, `tcv2_key_ok "$K"; rc=$?; { set +x; } 2>/dev/null; exit $rc`, "K="+p)
		if !strings.Contains(r.stderr, "tcv2_key_ok") {
			t.Fatalf("%s: the run was not traced (no trace of the call in stderr), the test measures nothing:\n%s", d.name, r.stderr)
		}
		if leaks := tcvLeaks(r.stdout+r.stderr, text, digests...); len(leaks) != 0 {
			t.Errorf("%s: tracing printed the key: %d leaks: %v", d.name, len(leaks), leaks)
		}
	}
}

// each function of the key, alone: a mutant that drops the silence from one of them must be caught by its own test
func TestTcv2KeyFunctions_EachOneIsQuietUnderTracing(t *testing.T) {
	good := tcvKeyText()
	p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
	tcvWriteKey(t, p, good, 0o600)
	for _, fn := range []string{"tcv2_key_layer1", "tcv2_key_layer2", "tcv2_key_digest"} {
		r := tcvTraced(t, fn+` "$K" >/dev/null; rc=$?; { set +x; } 2>/dev/null; exit $rc`, "K="+p)
		if r.rc != 0 {
			t.Errorf("%s: refused the good key (rc %d): %s", fn, r.rc, r.stderr)
		}
		if !strings.Contains(r.stderr, fn) {
			t.Fatalf("%s: the run was not traced:\n%s", fn, r.stderr)
		}
		if leaks := tcvLeaks(r.stderr, good, tcvSha(t, p)); len(leaks) != 0 {
			t.Errorf("%s: tracing printed the key: %v", fn, leaks)
		}
		// what the trace may show of a quiet function is its own call line, nothing from inside it
		for _, l := range strings.Split(r.stderr, "\n") {
			if strings.Contains(l, "body=") || strings.Contains(l, "sha=") || strings.Contains(l, "got=") {
				t.Errorf("%s: a line from inside the function is traced: %s", fn, l)
			}
		}
	}
}

// the trace state the caller had is the trace state it gets back, on the pass and on every refusal: configure.sh traces its own progress
// around these calls on purpose, and a caller that had tracing off (the slave's wait, the gate) must not find it switched on.
func TestTcv2KeyFunctions_RestoreTheTraceStateTheCallerHad(t *testing.T) {
	good := tcvKeyText()
	cases := append([]tcvDamage{{name: "the good key", text: good}}, tcvDamages()...)
	for _, d := range cases {
		p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
		d.place(t, p)
		for _, fn := range []string{"tcv2_key_ok", "tcv2_key_layer1", "tcv2_key_layer2", "tcv2_key_digest"} {
			state := `case "$-" in *x*) echo "xtrace=on" ;; *) echo "xtrace=off" ;; esac`
			// tracing on before the call
			r := tcvRun(t, "set -x\n"+fn+` "$K" >/dev/null 2>&1`+"\n{ "+state+"; } 2>/dev/null\n{ set +x; } 2>/dev/null\n", "K="+p)
			if !strings.Contains(r.stdout, "xtrace=on") {
				t.Errorf("%s on %s: tracing was on before the call and is not after it (%q)", fn, d.name, r.stdout)
			}
			// tracing off before the call: it stays off, and nothing is traced at all
			r = tcvRun(t, fn+` "$K" >/dev/null 2>&1`+"\n"+state+"\n", "K="+p)
			if !strings.Contains(r.stdout, "xtrace=off") {
				t.Errorf("%s on %s: tracing was off before the call and is on after it (%q)", fn, d.name, r.stdout)
			}
			if r.stderr != "" {
				t.Errorf("%s on %s: a call made with tracing off printed on stderr: %q", fn, d.name, r.stderr)
			}
		}
	}
}

// the verdict is the same with tracing on and off (the silence changes what is printed, never what is decided)
func TestTcv2KeyOk_TheVerdictIsTheSameWithTracingOnAndOff(t *testing.T) {
	cases := append([]tcvDamage{{name: "the good key", text: tcvKeyText()}}, tcvDamages()...)
	for _, d := range cases {
		p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
		d.place(t, p)
		script := `tcv2_key_ok "$K"; rc=$?; { set +x; } 2>/dev/null; echo "rc=$rc layer=$TCV2_KEY_LAYER why=$TCV2_KEY_WHY"`
		off := tcvRun(t, script, "K="+p)
		on := tcvTraced(t, script, "K="+p)
		if off.stdout != on.stdout {
			t.Errorf("%s: tracing on changes the verdict:\n off: %s on:  %s", d.name, off.stdout, on.stdout)
		}
	}
}

func TestTcv2Create_TracingOnNeverPrintsTheKeyBodyNorItsDigest(t *testing.T) {
	dir := t.TempDir()
	bin := tcvShim(t, dir)
	key := filepath.Join(dir, "pki", "tls-crypt-v2-server.key")
	if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
		t.Fatal(err)
	}
	r := tcvTraced(t, `tcv2_create "$KEY"; rc=$?; { set +x; } 2>/dev/null; exit $rc`, "PATH="+bin+":"+os.Getenv("PATH"), "KEY="+key)
	if r.rc != 0 {
		t.Fatalf("rc %d: %s", r.rc, r.stderr)
	}
	if !strings.Contains(r.stderr, "tcv2_create") {
		t.Fatalf("the run was not traced:\n%s", r.stderr)
	}
	made, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if leaks := tcvLeaks(r.stdout+r.stderr, string(made), tcvSha(t, key)); len(leaks) != 0 {
		t.Errorf("tcv2_create under tracing printed the key: %v\n%s", leaks, r.stderr)
	}
	// the digest itself, in any line of the trace, would be the digest of the key next to the writing of its file: it stays out
	if strings.Contains(r.stderr, tcvSha(t, key)) {
		t.Errorf("tcv2_create under tracing printed the sha256 of the key:\n%s", r.stderr)
	}
	// and what it prints for progress is still there: the call, and the genkey of openvpn
	if !strings.Contains(r.stderr, "openvpn --genkey tls-crypt-v2-server") {
		t.Errorf("tracing is switched off for the whole of tcv2_create, the progress of the genkey is gone:\n%s", r.stderr)
	}
}

// configure.sh: the two calls that touch the key are not traced around, as the slave's wait and the gate are not (the library is quiet
// by itself; the call sites say so too, so that no line that names the key path is traced here either). The line before the call is the
// switch-off, and tracing comes back on in the line after it, before anything can stop the start.
func TestConfigureSh_TheKeyCallsAreNotTraced(t *testing.T) {
	lines := strings.Split(readSetup(t, "configure.sh"), "\n")
	for _, call := range []string{
		`tcv2_create "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key"`,
		`tcv2_master_key_block "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key"`,
	} {
		found := false
		for i, l := range lines {
			tl := strings.TrimSpace(l)
			if strings.HasPrefix(tl, "#") || !strings.Contains(tl, call) {
				continue
			}
			found = true
			if !strings.HasPrefix(tl, "tcv2_rc=0; ") || !strings.HasSuffix(tl, "|| tcv2_rc=$?") {
				t.Errorf("%s: the status must be kept with \"tcv2_rc=0; CALL || tcv2_rc=$?\": configure.sh runs under set -e, a bare failing call stops it before tracing is back and before its ERROR line: %q", call, tl)
			}
			if i == 0 || strings.TrimSpace(lines[i-1]) != "{ set +x; } 2>/dev/null" {
				t.Errorf("%s: the line before the call is not the switch-off: %q", call, lines[i-1])
			}
			if i+1 >= len(lines) || strings.TrimSpace(lines[i+1]) != "set -x" {
				t.Errorf("%s: the line after the call is not set -x", call)
			}
		}
		if !found {
			t.Errorf("configure.sh has no line that starts with %s", call)
		}
	}
}

// the same three lines, as configure.sh has them, run under "set -ex" with a failing call: the status comes back, tracing is on again, and
// the script is still running (a bare call would have stopped it at the failure, before the ERROR line of configure.sh)
func TestConfigureSh_TheTracedCallBlockSurvivesAFailureUnderSetE(t *testing.T) {
	lines := strings.Split(readSetup(t, "configure.sh"), "\n")
	block := ""
	for i, l := range lines {
		if strings.Contains(l, `tcv2_create "${EASY_RSA_LOC}/pki/tls-crypt-v2-server.key"`) && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			block = strings.Join(lines[i-1:i+2], "\n")
		}
	}
	if block == "" {
		t.Fatal("no tcv2_create call in configure.sh")
	}
	dir := t.TempDir()
	bin := tcvShim(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "pki"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "set -ex\nEASY_RSA_LOC=\"$D\"\n" + block + "\n{ case \"$-\" in *x*) x=on ;; *) x=off ;; esac; } 2>/dev/null\necho \"AFTER rc=$tcv2_rc xtrace=$x\"\n"
	r := tcvRun(t, script, "PATH="+bin+":"+os.Getenv("PATH"), "SHIM_MODE=fail", "D="+dir)
	if r.rc != 0 || !strings.Contains(r.stdout, "AFTER rc=1 xtrace=on") {
		t.Errorf("a failing tcv2_create under set -e: rc %d, stdout %q (want the script to go on with rc=1 and tracing on)\n%s", r.rc, r.stdout, r.stderr)
	}
}

// Three refusals that another rule of the check also catches, so that a refusal alone does not show them: the reason does. (Found by the
// mutation check of K1: with each of these rules removed the refusal stayed, for another reason, and no test noticed.)
func TestTcv2KeyOk_ThreeRulesHaveTheirOwnReason(t *testing.T) {
	good := tcvKeyText()
	b := tcvBodyLines()
	why := func(path string) string {
		r := tcvRun(t, `tcv2_key_ok "$K"; echo "rc=$? why=$TCV2_KEY_WHY"`, "K="+path)
		return r.stdout
	}
	// a wrong END line, the rest whole
	p := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
	text := tcvHeader + "\n" + strings.Join(b, "\n") + "\n-----END OpenVPN Static key V1-----\n"
	tcvWriteKey(t, p, text, 0o600)
	if out := why(p); !strings.Contains(out, "rc=1") || !strings.Contains(out, "has a line 5 that is not the line "+tcvFooter) {
		t.Errorf("a wrong END line: %s", out)
	}
	// a directory at the key path
	d := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if out := why(d); !strings.Contains(out, "rc=1") || !strings.Contains(out, "is not a regular file") {
		t.Errorf("a directory at the key path: %s", out)
	}
	// the digest file is a directory, and a link to a good digest file
	for _, mk := range []func(string){
		func(side string) {
			if err := os.MkdirAll(side, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		func(side string) {
			real := side + ".real"
			tcvWrite(t, real, tcvDigestLine(good, "tls-crypt-v2-server.key"), 0o644)
			if err := os.Symlink(real, side); err != nil {
				t.Fatal(err)
			}
		},
	} {
		k := filepath.Join(t.TempDir(), "tls-crypt-v2-server.key")
		tcvWrite(t, k, good, 0o600)
		mk(k + ".sha256")
		if out := why(k); !strings.Contains(out, "rc=1") || !strings.Contains(out, "has a digest file") || !strings.Contains(out, "that is not a regular file") {
			t.Errorf("a digest file that is not a regular file: %s", out)
		}
	}
}
