# ovpn-admin v0.3.1 release notes

**Status: released as `v0.3.1`.** Tag `v0.3.1` points at `06de79e5f62ce166b0971a0e0e9bb97bf73b827d`; this line was updated after the tag, which is why this commit is not the tagged one. Built on top of the `v0.3.0` tag. Nothing is deployed: publishing the release does not upgrade any server, and every upgrade step in [UPGRADING.md](UPGRADING.md#v030--v031) is yours to run.

**This is a base-image refresh, not a feature release.** In two verified runs of the `Security scan (SBOM, CVE, dependencies)` workflow, the `master` run `46855768545` and the `v0.3.0` tag run `46855883837` (both at the same commit), Trivy reported one HIGH advisory against `busybox` in both images, and the workflow went red. The Go code was scanned in the same runs and is clean. The finding sits in the Alpine base layer of both images.

- **No behaviour change.** No default, flag, environment variable, config file, compose file, login, address plan or database format changed.
- **No code change** apart from the version string: `main.go` `version` is `0.3.1` `[C]`.
- **The whole upgrade is a rebuild of both images and a restart.** Restarting the `openvpn` container drops every connected VPN tunnel. See `UPGRADING.md`.
- **Nothing in our code is fixed by this release,** because nothing in our code was wrong.

Source tags below: `[C]` = code, by file name. `[M]` = measured on the built images (see Verification).

## What changed

### busybox is upgraded in both images

The advisory is `CVE-2026-140044` in `busybox`, "Information disclosure via unconfigured HTTP daemon document root". The scan counts it three times per image, because one source package ships three installed packages: `busybox`, `busybox-binsh` and `ssl_client`.

| Image | Alpine base | busybox in the v0.3.0 image | fixed in |
|---|---|---|---|
| `ovpn-admin` (`Dockerfile.ovpn-admin`) | `alpine:3.23` (3.23.8) | `1.37.0-r30` | `1.37.0-r31` |
| `openvpn` (`Dockerfile.openvpn`) | `alpine:3.24` (3.24.4) | `1.37.0-r31` | `1.37.0-r32` |

- Both Dockerfiles now run `apk upgrade busybox` in the same `RUN` block that already ran `apk upgrade zlib` `[C] Dockerfile.openvpn, Dockerfile.ovpn-admin`. The reason is the same as for zlib: the base image snapshot can carry a package older than the branch, and `apk add` does not upgrade a package that is already installed.
- The `zlib` upgrade stays. The two are not merged into a bare `apk upgrade`, which would upgrade every package and make the image contents depend on whatever the branch holds on the day of the build.
- `ALPINE_VERSION` and the `alpine:3.23` pin of the admin image are not touched. No base-version change is part of this release.
- One named upgrade moves all three scanned packages together; no separate upgrade of `busybox-binsh` or `ssl_client` is needed `[M]`.

### Version

- `main.go` `version` is `0.3.1` (was `0.3.0`). `--version` and the `--selftest` header print it `[C] main.go`.

### What did not change

- Everything in the v0.3.0 release notes about the login, the enrolment QR code and the five legacy-kernel fixes is as it was.
- The `openvpn-user` builder stage is still pinned to `golang:1.26-alpine3.23`. The builder stage is not shipped in the final image.
- `docker-compose.yaml`, the workflows, the scan gate (`severity: CRITICAL,HIGH`, `ignore-unfixed: false`, `exit-code: 1` on `master` and tags) and the tests are not touched. The gate is correct; the base image was old. No ignore rule was added.
- `RELEASE-v0.3.0.md` is not edited.

## Upgrade notes

Full steps: [UPGRADING.md](UPGRADING.md#v030--v031).

- **Rebuild both images and restart them in order:** `openvpn` first, then `ovpn-admin`. The panel shares the network namespace of the `openvpn` container.
- **Restarting `openvpn` drops every connected VPN tunnel.** Do it in a quiet window. Clients stay down until they reconnect.
- **No config change, no migration, no data format change.** A compose file that ran v0.3.0 runs v0.3.1 as it is.
- **Check the fix in the running container,** not in your Dockerfile: `apk list -I busybox` in each container, and `--version`. The commands are in UPGRADING step 5.
- **The way back** is a rebuild from the `v0.3.0` tag. Those images carry the busybox advisory again.

## Known limitations

- **The images already published for v0.3.0 keep the advisory.** Rebuilding is the fix. A running v0.3.0 stack is not made safer by anything in this release until its images are rebuilt and restarted.
- **The scan result is a measurement of one day.** It was taken against the vulnerability database of the day of the run. A new advisory against the base image can turn the gate red again without any change here.
- **The revision is read at build time.** The images get whatever `busybox` revision the Alpine branch holds on the day of the build, and that is the point of the upgrade line. A later build may carry a newer revision than the one measured below.
- **Whether anyone was exposed was not assessed.** The advisory concerns the busybox HTTP daemon (`httpd`). Outside this note, the word `httpd` does not appear in the code, configuration or compose files of this repository, so the product does not start it by design; that was a search of tracked files, not a check of a running container. This release does not claim that any server was reachable through it. It removes a finding from the scan and puts the fixed package in the shipped bytes.
- **arm64 was not built or scanned.** The measurements below are `linux/amd64`, the platform the scan workflow builds.
- **The suite has two known slow or flaky tests, unchanged from v0.3.0:** `TestBanScriptUserNameEdges` can hang under heavy load (named-pipe test, needs `bash` and `python3`), and `TestBanGateWatcherSweepsAtStart` is a known teardown flake. This release causes neither and fixes neither.
- **Everything else in the v0.3.0 known limitations list is unchanged.**

## Verification

Measured on the local branch `wt/v031-busybox`, `linux/amd64`, with the same build command the scan workflow uses (`docker build --platform linux/amd64 -f <Dockerfile> -t scan/<image>:ci .`):

- **Both images build.** Exit 0 for both.
- **The fixed busybox is in the built image,** read from the running image, not from the Dockerfile:
  - `ovpn-admin` (Alpine 3.23.8): `apk list -I busybox` shows `busybox-1.37.0-r31`.
  - `openvpn` (Alpine 3.24.4): `apk list -I busybox` shows `busybox-1.37.0-r32`.
- **The scan gate is clean on both images** at the shipped setting (`--severity CRITICAL,HIGH`, unfixed findings counted, `--exit-code 1`), Trivy 0.77.0 with the database of 2026-12-02: `scan/ovpn-admin:ci` (alpine 3.23.8) 0 vulnerabilities in the OS packages and in both Go binaries, exit 0; `scan/openvpn:ci` (alpine 3.24.4) 0 and 0, exit 0. The same Trivy run on the unpatched `alpine:3.24` base (busybox `1.37.0-r31`) reports `CVE-2026-140044` HIGH on `busybox`, `busybox-binsh` and `ssl_client`, exit 1, so the scanner does see the advisory and the result above is not a blind scan. The workflow pins its own Trivy action version; this run used the `ghcr.io/aquasecurity/trivy:latest` container, not the workflow's. The CI run on the tag is the final word.
- **Version.** `/app/ovpn-admin --version` in the built `ovpn-admin` image prints `0.3.1`. The `--selftest` header reads `ovpn-admin 0.3.1 self-test`.
- **Go suite,** `go test ./...` in `golang:1.26-alpine` (with `bash` and `python3` added) from a clean export of the commit: `ok ovpn-admin 331.824s` and `ok ovpn-admin/third_party/qr/gf256 0.055s`, two packages without test files. A second run with `-v` (`ok ovpn-admin 314.831s`): top level 762 PASS, 27 SKIP, 0 FAIL, no panic; subtests 502 PASS, 7 SKIP, 0 FAIL. No test or test file changed in this release, and the suite was not run on the v0.3.0 tree in this environment, so no before and after comparison is claimed. The skip count differs from the 8 SKIP of the v0.3.0 QA sweep; the reason was not investigated.
