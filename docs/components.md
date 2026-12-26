# Components, SBOM and CVE tracking

The versions that ship in the two release images, `ovpn-admin` and `openvpn`, and in the sync-proxy image that a master with slaves builds are listed in [COMPONENTS.md](../COMPONENTS.md). This page explains how to read a vulnerability finding and what to change to fix it.

## What runs automatically

| What | Where | When | Result |
|---|---|---|---|
| SBOM (SPDX JSON) of each release image | Job `sbom` in [security-scan.yaml](../.github/workflows/security-scan.yaml) | push to master, tags `v*`, pull requests, weekly | Workflow artifacts `sbom-ovpn-admin.spdx.json` and `sbom-openvpn.spdx.json` (90 days). On tag builds also attached to the GitHub release when the release exists. |
| Trivy scan of each of the three images, sync-proxy included (`CRITICAL,HIGH`, unfixed included) | Job `scan` | same | Table in the job log. Pull requests never fail on findings. Master, tags and the weekly run fail the job. SARIF goes to the Security tab (code scanning) from master and the weekly run. |
| `govulncheck ./...` | Job `go-vuln` | same | Reports only vulnerabilities in code the binary can actually reach. |
| `npm audit --omit=dev --audit-level=high` | Job `npm-audit` | same | Production npm dependencies only. |
| Update pull requests | [dependabot.yml](../.github/dependabot.yml) | weekly | Go modules (`/` and `/third_party/openvpn-user`), npm (`/frontend`), Dockerfile base images, GitHub Actions, Helm chart dependencies. Minor and patch updates are grouped, majors come separately, 5 open PRs at most per ecosystem. |

The four jobs are independent, so one red job does not hide the others.

## Reading a Trivy finding

A finding looks like this:

```
usr/local/bin/openvpn-user (gobinary)
Library              Vulnerability   Severity  Status  Installed Version  Fixed Version  Title
golang.org/x/crypto  CVE-2024-45337  HIGH      fixed   v0.2.0             0.31.0         ...
```

1. **Target line** (`alpine 3.24.4`, `app/ovpn-admin (gobinary)`, `usr/local/bin/openvpn-user (gobinary)`): which layer owns the package. `alpine` means an apk package. `gobinary` means a Go module or the Go standard library compiled into that binary. This tells you which row of COMPONENTS.md and which file below applies.
2. **Library** and **Installed Version**: look the name up in [COMPONENTS.md](../COMPONENTS.md). `stdlib` means the Go toolchain that built the binary, not a module.
3. **Fixed Version**: the version that contains the fix. Empty with Status `affected` or `will_not_fix` means no fix exists yet.
4. **Is it reachable?** A Trivy match only says the vulnerable version is present. For Go code in this repository, `govulncheck ./...` says whether the vulnerable function is called. Alpine findings in tools that are only used for PKI work in the `ovpn-admin` image (OpenVPN, easy-rsa, sqlite) are lower risk than the same finding in the running `openvpn` server image; judge it from the "not the running server" note in COMPONENTS.md.
5. Decide: bump (below), or if there is no fix and the risk is accepted, record the decision in the pull request. Do not silence a finding without writing down why.

Open an SBOM to answer "do we ship package X at all?": `jq '.packages[] | select(.name=="openssl") | .versionInfo' sbom-openvpn.spdx.json`.

## Which file to change

| Component class | Example finding target | File to change | Command or edit |
|---|---|---|---|
| Alpine package (OpenSSL, musl, busybox, bash, sqlite, fail2ban, Python, iptables, and easy-rsa in the `openvpn` image) | `alpine 3.24.4` | `Dockerfile.openvpn` (`ARG ALPINE_VERSION`) or `Dockerfile.ovpn-admin` (`FROM alpine:3.23`) | Rebuild with `--pull --no-cache` first: Alpine usually has the fix in the same branch. If the fix only exists in a newer branch, change the tag (in `Dockerfile.openvpn` a new branch also needs an OpenVPN pin). Add `apk upgrade <package>` only if the fix is published but the base image is not rebuilt yet, as both files do for `zlib` and `busybox`. |
| OpenVPN (pinned apk) | `alpine 3.23.8`, `alpine 3.24.4` | `Dockerfile.ovpn-admin` (`openvpn=...`) **and** `Dockerfile.openvpn` (the `case` with one pin per Alpine branch) | A rebuild does not move it. Set the new version (`apk policy openvpn` in `alpine:<branch>`). When Alpine drops the pinned version, the build fails until you do. |
| easy-rsa in the `ovpn-admin` image (upstream release tarball) | none: Trivy and Syft do not see it | `Dockerfile.ovpn-admin` (`EASYRSA_VERSION`, `EASYRSA_SHA256`) | A rebuild does not move it. Set both lines, never lower than 3.2.5. Watch the easy-rsa releases by hand. |
| nginx and the Alpine packages of the sync-proxy image | `alpine 3.24.4` | `Dockerfile.sync-proxy` | nginx: set the new digest of `nginx:1.30-alpine`, and the version in the comments of that file and of `docker-compose.sync-proxy.yaml`. busybox: rebuild with `--no-cache`. Any other package: a new base digest, or add it to the `apk upgrade` line. |
| Go standard library (`stdlib`) in `ovpn-admin` | `app/ovpn-admin (gobinary)` | Five places, together: `Dockerfile.ovpn-admin` and `Dockerfile.openvpn` (`golang:1.26.12-alpine`), the `go-vuln` job of `security-scan.yaml`, and `go` in `go.mod` and in `third_party/openvpn-user/go.mod` | The tag is an exact patch release, so a rebuild does not move it. Set the new version in all five, never lower. |
| Go module in `ovpn-admin` | `app/ovpn-admin (gobinary)` | `go.mod`, `go.sum` | `go get <module>@<fixed-version> && go mod tidy`, run `go test ./...`. |
| npm package (production) | `npm audit` output | `frontend/package.json`, `frontend/package-lock.json` | `cd frontend && npm install <package>@<fixed-version>` or `npm audit fix --omit=dev`, then rebuild the UI. |
| openvpn-user binary (built from vendored source) | `usr/local/bin/openvpn-user (gobinary)` | `third_party/openvpn-user/go.mod` and `go.sum` (Go modules), `Dockerfile.ovpn-admin` **and** `Dockerfile.openvpn` (stage `openvpn-user-builder`: `alpine:3.23` on the build host, with the Go toolchain copied from `golang:1.26.12-alpine`; native `gcc`, or the unpinned Alpine package `zig` as C compiler when the target architecture differs from the build host, so no build runs under qemu) | Modules: `cd third_party/openvpn-user && go get <module>@<fixed-version> && go mod tidy`. Standard library: the Go toolchain row above. Do not edit the vendored `.go` files, except to carry forward the eight documented local modifications (marker `LOCAL PATCH`); see [third_party/openvpn-user/README.md](../third_party/openvpn-user/README.md) for the update rules and the checks to repeat. |
| GitHub Action used by CI | n/a | `.github/workflows/*.yaml` | Dependabot opens the PR. Actions pinned to a commit SHA keep the `# vX.Y.Z` comment next to it. |
| Helm chart dependency | n/a | `charts/openvpn-admin/Chart.yaml` | Dependabot opens the PR (none today). |

## Bump procedure

1. Find the component and its "How to bump" cell in [COMPONENTS.md](../COMPONENTS.md).
2. Make the change in the file from the table above, on a branch.
3. Build the images and run the scanners locally with the commands in COMPONENTS.md, "How to refresh this file". The finding should be gone and nothing new should appear.
4. Run the Go tests (`go test ./...`) for Go changes and `cd frontend && npm ci && npm run build` for frontend changes.
5. Update the version numbers and the "measured on" line in COMPONENTS.md in the same pull request.
6. Open the pull request. The `Security scan` workflow runs on it (report only). After the merge the same workflow runs on master with the gate on.
7. Release as usual. The tag build attaches fresh SBOMs to the release.

## Known limits

* Dependabot cannot update the Alpine tag in `Dockerfile.openvpn` (it is behind `ARG ALPINE_VERSION`), apk package versions (the OpenVPN pins included), `EASYRSA_VERSION` in `Dockerfile.ovpn-admin`, or `GOVULNCHECK_VERSION` in the workflow. Bump those by hand. The Go modules of the vendored openvpn-user (`/third_party/openvpn-user`) have their own Dependabot entry; a Dependabot pull request there changes only `go.mod` and `go.sum`, and still needs the old-versus-new command check from the README of that directory.
* `govulncheck ./...` of the `go-vuln` job runs in the repository root, and `third_party/openvpn-user` is a separate Go module, so it is not covered by that job. The Trivy scan of the images does cover the `openvpn-user` binary (the gate). To run `govulncheck` on the vendored module by hand: `cd third_party/openvpn-user && govulncheck ./...`.
* Trivy and Syft do not see easy-rsa in the `ovpn-admin` image: it is a release tarball there, not an apk package. An easy-rsa CVE does not show up in that scan or in that SBOM.
* The sync-proxy image has no SBOM. It is not released: `docker-compose.sync-proxy.yaml` builds it on the master's host.
* Trivy and Syft scan the `linux/amd64` images. The arm64 images use the same Dockerfiles and package names but are not scanned separately.
* Uploading SARIF to code scanning needs code scanning to be available for the repository (public repositories, or GitHub Advanced Security for private ones).
