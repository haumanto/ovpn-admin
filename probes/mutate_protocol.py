#!/usr/bin/env python3
"""Mutation check of the change protocol: apply one wrong change at a time to a scratch copy of the tree, run the tests
named for the row, and report whether the test went red (killed) or stayed green (survived).
Usage: python3 probes/mutate_protocol.py [name ...]   (no name = all)"""
import os, shutil, subprocess, sys

SRC = "/home/hermes/projects/ovpn-admin"
WORK = "/home/hermes/.hermes/scratch/mut"
GOMOD = "/home/hermes/.hermes/scratch/gomod"
GOBUILD = "/home/hermes/.hermes/scratch/gobuild"

# name: (file, old, new, -run regex of the tests that must catch it)
M = {
    "M1 lower serial accepted (H7)": ("aclproto.go", "\tcase f.Serial < e.Serial:\n\t\treturn fmt.Sprintf(\"the answer is for serial %d, older than %d\", f.Serial, e.Serial), false\n", "", "TestH6_H7_H8"),
    "M2 rules not looked at (H6)": ("aclproto.go", "\tcase f.Rules != \"ok\":", "\tcase false:", "TestH6_H7_H8"),
    "M3 class not looked at (H8)": ("aclproto.go", "\tclassOK := f.Class == e.Expect || (e.Kind == aclKindRetire && f.Class == \"-\")", "\tclassOK := true", "TestH6_H7_H8"),
    "M4 missing serial accepted (H6)": ("aclproto.go", "\tcase !f.HasSerial:\n\t\treturn \"the answer carries no serial\", false\n", "", "TestH6_H7_H8"),
    "M5 ok:false accepted at C5 (H6)": ("aclproto.go", "\tcase !a.OK:\n\t\treturn aclNotOKReason(a), false\n", "", "TestH6_H7_H8"),
    "M6 200 without the read-back (H6)": ("ccd.go", "if o.Saved && o.Enforced && o.Released {", "if o.Saved {", "TestH6_|TestH6_H7"),
    "M7 release although not confirmed (H6)": ("aclproto.go", "\t\t\tif !confirmed {\n\t\t\t\treturn finish(reason)\n\t\t\t}\n", "", "TestH6_|TestH6_H7"),
    "M8 hold line not published at C2 (H2)": ("aclproto.go", "publishPolicyManifestHolds(nil, aclHoldsWith(aclHold{Name: e.User, Change: e.Change, Addrs: e.Addrs}))", "publishPolicyManifestHolds(nil, nil)", "TestH2_"),
    "M9 journal directory 0755 (H2)": ("aclproto.go", "os.Chmod(dir, 0o700)", "os.Chmod(dir, 0o755)", "TestH2_"),
    "M10 no 409 (H14)": ("ccd.go", "\t\tif !aclTryLockUser(ccd.User) {\n\t\t\treturn fail(http.StatusConflict, aclChangeInProgressMessage(ccd.User), false)\n\t\t}\n", "", "TestH14_|TestH5_"),
    "M11 recovery skips an open entry (H12, H13)": ("aclproto.go", "\t\t\to := aclAdvance(&e, false)\n\t\t\tif !o.Done {", "\t\t\to := aclOutcome{}\n\t\t\tif !o.Done {", "TestH12_|TestH13_|TestH6_Watcher"),
    "M12 abort does not take the hold line out (H5)": ("aclproto.go", "\t\t\te.Aborted = true\n\t\t\taclSetStep(e, aclStepAbort)\n\t\t\t// the hold line may be in the manifest already: take it out at once; the release is the recovery's\n\t\t\tif _, err := publishPolicyManifestHolds(nil, aclHoldsWithout(e.User, e.Change)); err != nil {\n\t\t\t\tlog.Warnf(\"acl change %s: abort: %v\", e.User, err)\n\t\t\t}\n", "\t\t\te.Aborted = true\n\t\t\taclSetStep(e, aclStepAbort)\n", "TestH5_"),
    "M13 case F sentence changed (H11)": ("aclproto.go", "The old restriction may or may not still apply.", "The old restriction is still in force.", "TestH11_"),
    "M14 sentence :618 changed (H6)": ("aclproto.go", "The panel keeps trying.\", reason", "The panel will try.\", reason", "TestH6_Watcher"),
    "M15 a kill is queued (C3 is gone)": ("aclproto.go", "\t\tcase aclStepSync:\n\t\t\tunlock()\n", "\t\tcase aclStepSync:\n\t\t\tunlock()\n\t\t\taclSend(\"kill\", e.User, \"\", nil, 0, false)\n", "TestH2_"),
    "M16 rehold on another boot not asked (H21)": ("aclproto.go", "\t\treturn \"the VPN server started again and does not hold the user\", true", "\t\treturn \"the VPN server started again and does not hold the user\", false", "TestH21_"),
    "M18 route-only save journals (H1)": ("ccd.go", "if aclChangeProtocol && blockChanged {", "if aclChangeProtocol {", "TestH1_"),
}

def run(name):
    f, old, new, rx = M[name]
    if os.path.exists(WORK):
        shutil.rmtree(WORK)
    shutil.copytree(SRC, WORK, ignore=shutil.ignore_patterns(".git", "frontend", "charts", "bin", "ovpn-admin", "docs", "img", "dashboard"), symlinks=True)
    p = os.path.join(WORK, f)
    s = open(p).read()
    if old not in s:
        return "NOT APPLIED (pattern not found)"
    open(p, "w").write(s.replace(old, new, 1))
    cmd = ["docker", "run", "--rm", "-v", WORK + ":/src", "-v", GOMOD + ":/go/pkg/mod", "-v", GOBUILD + ":/root/.cache/go-build",
           "-w", "/src", "-e", "GOFLAGS=-mod=mod", "golang:1.26-alpine", "sh", "-c",
           "apk add --no-cache bash python3 >/dev/null 2>&1; go test -count=1 -run '%s' . 2>&1 | grep -v '^time=' | tail -25" % rx]
    env = dict(os.environ, DOCKER_CONFIG="/home/hermes/.hermes/profiles/conductor/cache/scratch/no-docker-config")
    out = subprocess.run(cmd, capture_output=True, text=True, env=env).stdout
    if "build failed" in out or "[build failed]" in out or "cannot use" in out or "undefined:" in out or "declared and not used" in out:
        return "BUILD ERROR\n" + out
    return ("KILLED" if ("FAIL" in out) else "SURVIVED") + "\n" + out[-600:]

names = sys.argv[1:] or list(M)
for n in names:
    r = run(n)
    print("%s: %s" % (n, r.split("\n")[0]))
    if not r.startswith("KILLED"):
        print(r)
    sys.stdout.flush()
