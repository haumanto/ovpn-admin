# v0.7.3: CI runs the easy-rsa tests, and the docs catch up with the code

Status: final text for v0.7.3.

This release changes no product behaviour except the version string. The work is in the tests and the docs: the CI job for the Go suite now installs easy-rsa, so the certificate tests run there, two unreliable tests are fixed, and several stale statements in the docs are corrected.

## What was wrong

- **CI skipped the easy-rsa tests.** The Go suite job had no easy-rsa. 28 tests that need it skipped, whole or in all their subtests, and the job was still green.
- **Two renewal tests were red wherever easy-rsa was installed.** The v0.7.2 note names them: `TestRenewFailuresLeaveTheOldCertificateLive` and `TestServerConfirmFailureKeepsThePreviousCertificateAndCanBeRepeated`. The fault was in a test helper, not in the panel.
- **Two other tests failed at random.** Both failed in the first CI run with easy-rsa and passed in the second attempt on the same commit.
- **The docs were behind the code.** The README still gave v0.4.2 as the current release, and three places counted one or two local changes to the vendored `openvpn-user` source. There are eight.

## What changed

### The version string

`version` (`main.go:118`) is now `0.7.3`, and the test that pins it (`syncmarker_test.go`) follows. You see it in the same four places as before:

- **`--version`** prints `0.7.3`, on stderr as before.
- **`--selftest`** says `ovpn-admin 0.7.3` in its header and gives the same version in its `versions` line.
- **The sync record on a master.** A slave's panel sends the string as the `X-OVPN-Release` header, and the master writes it down as `[caller-release=0.7.3]`.
- **The audit webhook's User-Agent** is now `ovpn-admin-audit/0.7.3`. If your receiver filters on the exact old value, change the filter.

### The CI job

- `.github/workflows/test.yaml` installs easy-rsa 3.2.5, the release that `Dockerfile.ovpn-admin` pins. The version and the sha256 are read from that file, and a wrong checksum fails the job.
- The tests still run as root, now with `go test -count=1 -timeout 2700s -v ./`. With `-v` the log shows each test that passed or skipped.
- The test limit goes from 1500 to 2700 seconds, and the job limit from 30 to 55 minutes.

### The tests

- **The two renewal tests.** They compare the PKI directory before and after a failed operation. The helper left out `crl.pem`, which the rollback rebuilds, but not `crl-bundle.pem`, which is copied from it. It now leaves out both. This is one line in `cert_lifecycle_test.go`.
- **The Docker order check** (`upgrade_guard_test.go`). On Docker 28.0.4, `docker stop` can return before `docker ps` shows the container as stopped. In a measurement, 99 of 100 stops were still listed as running, for 4 to 57 ms. The check now repeats its two `docker ps` reads for at most 10 seconds. The lists it expects are the same.
- **The ban watcher test** (`bans_gate_test.go`). The cleanup killed the watcher but not the process it had started, which could still write into the temporary directory while it was being removed. The cleanup now kills the whole process group and waits at most 2 seconds for it to be empty.
- `rootca_test.go` now passes `gofmt`.

### The docs

| File | Before | Now |
|---|---|---|
| `README.md`, status line | v0.4.2 | v0.7.3 |
| `README.md`, CI paragraph | non-root, no easy-rsa, 1500 s | root, easy-rsa installed, 2700 s |
| `COMPONENTS.md`, `openvpn-user` row | two local modifications | all eight, by name |
| `docs/components.md` | one local patch | eight |
| `third_party/openvpn-user/README.md` | incomplete list of the files that differ from upstream | full list |
| `third_party/openvpn-user/src/commands.go`, a comment | "first of two" | "first of eight" |

The eight modifications are not new. Only the text about them changed.

## The proof

All three workflows passed at the first attempt on commit `5c1f9e0`, on 2026-12-25:

| Workflow | Run | Result |
|---|---|---|
| Go suite | `51728973159` | success, `ok ovpn-admin 1534.177s` |
| Security scan | `51728973011` | success |
| Build and publish tags | `51728973167` | success |

- The Go suite log has 2927 PASS lines, subtests included, and 0 FAIL. No test skipped for want of easy-rsa. The two renewal tests and the two formerly unreliable tests all pass.
- The run before it, `51709108879` on commit `97eaecc`, failed at its first attempt on the two unreliable tests only. Its second attempt passed in 1317.853 s.

QA also checked the test fixes apart from CI:

- **Renewal tests:** with easy-rsa 3.2.5, 28 of 28 tests that need it pass. With the one-line fix taken out, exactly the two renewal tests fail.
- **Docker order check:** under disk load, 5 of 20 runs failed before the fix. After it, 100 of 100 passed, 40 of them under the same load. When QA made the expected list wrong on purpose, the check still failed.
- **Ban watcher test:** 1 of 180 runs failed before the fix. After it, 300 of 300 passed.

## Upgrading

- From `v0.7.2`: pull the new images, or swap the binaries. No config change, no data change, no ceremony step.
- From an older version: read `RELEASE-v0.7.2.md`, the notes before it and `UPGRADING.md` first.

## Not in this release

- **A CI run on the release commit.** The runs above are on `5c1f9e0` and `97eaecc`, before the version commit and the last doc commits of this release. The run on the tagged commit starts after the push, so its result is not in this note.
- **A live check of the version string.** `--version` was run on a build of this code. The self-test, sync and webhook values were read in the code or checked with tests, not taken from a running master and slave.
- **The served CRL file in the two renewal tests.** They read `crl.pem`, not `crl-bundle.pem`, which is the file OpenVPN reads.
- **A new component inventory.** Most rows in `COMPONENTS.md` are still the v0.1.9 measurement. For example, its easy-rsa row says 3.2.3, while the panel image installs 3.2.5.
- **Every test in CI.** Some tests still skip there for reasons other than easy-rsa, so a green job does not mean that every test ran.
- **The known limits** in `README.md` are unchanged.
