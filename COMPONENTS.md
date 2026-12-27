# Components

What ships in the two release images (`ovpn-admin`, `openvpn`) and in the `sync-proxy` image that a master with slaves builds on its own host, where each component comes from and how to bump it. Use it to answer "are we affected by CVE-X?" and "which file do I change?".

**Measured** on 2026-12-26 on `linux/amd64`. The two release images were built with `--pull --no-cache` from `44f7c37` (v0.7.3), and every row of their tables was read again that day. The `sync-proxy` image was built from `bfd8be8`, the v0.7.4 branch. The Dockerfiles, the lockfiles and the product code of the two release images are the same in both commits. `linux/arm64` was not measured. **Read, not measured:** the "Where it comes from" and "How to bump" cells, from the Dockerfiles and the module files.

The versions are what the built images report. Some are fixed by the Dockerfiles and some are not:

- **Pinned:** the Go toolchain (`golang:1.26.12-alpine`), the `openvpn` package of both release images, easy-rsa in the `ovpn-admin` image, and nginx (by digest). A rebuild does not move these: edit the file that the row names.
- **Floating:** `alpine:3.23`, `alpine:3.24` and `node:24-alpine`, and every other apk package. A rebuild on another day can ship newer versions. Where a row says "Rebuild with `--pull`", add `--no-cache` as well: `--pull` renews the base image only, and with an unchanged base Docker reuses the old `apk add` layer.

Refresh the file with the commands at the end whenever a base image, an apk package or a dependency is bumped, and at every release.

The two release images contain no PHP, nginx, Node.js, npm or Go toolchain. nginx ships in the third image only, `sync-proxy`: it is not released, [docker-compose.sync-proxy.yaml](docker-compose.sync-proxy.yaml) builds it on the master's host. The nginx in front of the panel ([docs/hardening](docs/hardening/README.md)) is your own and is not listed here.

How these tables are tracked automatically: [.github/workflows/security-scan.yaml](.github/workflows/security-scan.yaml) builds all three images and scans them with Trivy, writes an SPDX SBOM for each of the two release images, and runs `govulncheck` and `npm audit`. [.github/dependabot.yml](.github/dependabot.yml) opens weekly update pull requests. How to read a finding and what to change: [docs/components.md](docs/components.md).

## Image `ovpn-admin` (`Dockerfile.ovpn-admin`)

Web UI and API. The running server process is the Go binary `/app/ovpn-admin`. The final stage is `alpine:3.23` plus the packages below.

OpenVPN, easy-rsa and sqlite in this image are **not the running VPN server**. They are PKI, key and user-database tooling that `ovpn-admin` shells out to (`easyrsa` for certificates, `openvpn` for the `tls-crypt-v2` client key of every config download, `openvpn-user` and `sqlite3` for the password database, `openssl` for certificate handling). The VPN server runs in the `openvpn` image. A CVE in the network side of `openvpn` therefore matters for the `openvpn` image; in this image `openvpn` only makes keys, unless someone runs it here by hand.

### Distro and system packages

| Component | Version | Where it comes from | How to bump |
|---|---|---|---|
| Alpine Linux | 3.23.8 | Base image `alpine:3.23` (final stage) | Rebuild with `--pull` for patch releases of 3.23. Change the tag in `Dockerfile.ovpn-admin` for a new Alpine branch. |
| musl libc | 1.2.5 (apk `musl-1.2.5-r24`) | apk, part of the Alpine base | Follows the base image (rebuild with `--pull`). |
| busybox | 1.37.0 (apk `busybox-1.37.0-r34`) | apk, part of the Alpine base, then `apk upgrade busybox` in the Dockerfile (for CVE-2026-140044): the base had r30 in this build | Rebuild with `--pull`. The newest package of the branch is taken. |
| OpenSSL | 3.5.10 (apk `openssl`, `libssl3`, `libcrypto3`, all `3.5.10-r0`) | apk `openssl` (explicit) | Rebuild with `--pull`. A fix that exists only in a newer Alpine branch needs a base image tag bump. |
| OpenVPN | 2.6.23 (apk `openvpn-2.6.23-r1`) | apk, **pinned**: `openvpn=2.6.23-r1` in `Dockerfile.ovpn-admin`. PKI and key tooling only, see above. | A rebuild does not move it, and the build fails once Alpine 3.23 has a newer one. Set the new version in `Dockerfile.ovpn-admin` **and** in the `3.23` line of the `case` in `Dockerfile.openvpn`. |
| easy-rsa | 3.2.5 (`easyrsa --version`) | **Pinned, not an apk:** the upstream release tarball, fetched by the stage `easyrsa-fetch` and checked against its sha256. In `/usr/share/easy-rsa`, symlinked to `/usr/local/bin/easyrsa`. Trivy and Syft do not see it. | A rebuild does not move it. Set `EASYRSA_VERSION` and `EASYRSA_SHA256` at the top of `Dockerfile.ovpn-admin`, never lower than 3.2.5. `.github/workflows/test.yaml` reads the same two lines. |
| sqlite | 3.54.1 (apk `sqlite-3.54.1-r1`) | apk `sqlite` (explicit). CLI used to repair `users.db`. | Rebuild with `--pull`. |
| bash | 5.3.3 (apk `bash-5.3.3-r1`) | apk `bash` (explicit) | Rebuild with `--pull`. |
| coreutils | 9.8 (apk `coreutils-9.8-r1`) | apk `coreutils` (explicit) | Rebuild with `--pull`. |
| iptables | 1.8.11, nf_tables backend (apk `iptables-1.8.11-r1`) | apk `iptables` (explicit; also provides `ip6tables`). For the self-test, which reads the firewall and changes no rule. | Rebuild with `--pull`. |
| openvpn-user | v1.0.9, upstream commit `5eefd1b` | Vendored upstream source in `third_party/openvpn-user/` (nine local modifications to the Go source: 72-byte password guard, bcrypt cost 12, re-hash at login, its spool, `--password-stdin`, hook-side failure report, write probe with its shared write helper, append probe, rotation of the event file; the rest of the Go source is unmodified, see its README), compiled by the stage `openvpn-user-builder` of `Dockerfile.ovpn-admin` (`alpine:3.23` on the build host, held at musl 1.2.5 on purpose, plus `gcc musl-dev` and `/usr/local/go` copied from `golang:1.26.12-alpine`; `CGO_ENABLED=1`, static, Go 1.26.12; native gcc with up to 3 attempts when target and build architecture match, `zig cc` cross build for the other architecture, see the vendored README) and copied to `/usr/local/bin/openvpn-user`. Modules: `github.com/mattn/go-sqlite3` v1.14.53, `golang.org/x/crypto` v0.59.0 (details in the table below). Nothing is downloaded as a binary. | Modules: `cd third_party/openvpn-user && go get <module>@<version> && go mod tidy`. Standard library: bump the Go toolchain (next table). Edit `Dockerfile.ovpn-admin` **and** `Dockerfile.openvpn` only to change the build stage. Rules and checks: [third_party/openvpn-user/README.md](third_party/openvpn-user/README.md). |
| apk packages, total | 42 | `apk info` in the final image | n/a |

### Go build and Go modules (compiled into `/app/ovpn-admin`)

| Component | Version | Where it comes from | How to bump |
|---|---|---|---|
| Go toolchain (and its standard library, linked into the binary) | 1.26.12 | **Pinned:** build stage image `golang:1.26.12-alpine`, an exact patch release; `go 1.26.12` in `go.mod` | A rebuild does not move it. Change five places together, never lower: the tag in `Dockerfile.ovpn-admin` (two stages) and in `Dockerfile.openvpn`, the `go-vuln` job of `.github/workflows/security-scan.yaml`, and `go` in `go.mod` and in `third_party/openvpn-user/go.mod`. (`govulncheck` and Trivy report the standard library as `stdlib`.) |
| `github.com/alecthomas/kingpin/v2` | v2.4.0 | Go module (direct) | `go get github.com/alecthomas/kingpin/v2@<version> && go mod tidy` |
| `github.com/google/uuid` | v1.6.0 | Go module (direct) | `go get github.com/google/uuid@<version> && go mod tidy` |
| `github.com/prometheus/client_golang` | v1.25.0 | Go module (direct) | `go get github.com/prometheus/client_golang@<version> && go mod tidy` |
| `github.com/sirupsen/logrus` | v1.10.2 | Go module (direct) | `go get github.com/sirupsen/logrus@<version> && go mod tidy` |
| `k8s.io/api` | v0.37.2 | Go module (direct) | `go get k8s.io/api@<version> k8s.io/apimachinery@<version> k8s.io/client-go@<version> && go mod tidy` (bump the three together) |
| `k8s.io/apimachinery` | v0.37.2 | Go module (direct) | same as above |
| `k8s.io/client-go` | v0.37.2 | Go module (direct) | same as above |
| `golang.org/x/net`, `golang.org/x/sys` (transitive, examples) | v0.64.0, v0.50.0 | Go modules (indirect) | `go get golang.org/x/net@<version> && go mod tidy` |
| Go modules in the binary, total | 56 | `go version -m /app/ovpn-admin` | n/a |

### Go modules compiled into `/usr/local/bin/openvpn-user` (both images)

Separate Go module `third_party/openvpn-user` (vendored upstream source plus our `go.mod` and `go.sum`), built by the stage `openvpn-user-builder` with Go 1.26.12 (`alpine:3.23` with the Go toolchain of `golang:1.26.12-alpine`). The binary is byte-identical in both images. Versions from `go version -m` of the built binary. Upstream v1.0.9 pinned `go-sqlite3` v1.14.16 and `golang.org/x/crypto` v0.2.0 and was built with Go 1.19.3.

| Component | Version | Where it comes from | How to bump |
|---|---|---|---|
| Go toolchain (standard library, linked in) | 1.26.12 | **Pinned:** copied from `golang:1.26.12-alpine` (stage `go-toolchain` of both Dockerfiles) | A rebuild does not move it. Change the five places of the Go toolchain row above. |
| `golang.org/x/crypto` (bcrypt) | v0.59.0 | `third_party/openvpn-user/go.mod` (direct) | `cd third_party/openvpn-user && go get golang.org/x/crypto@<version> && go mod tidy` |
| `github.com/mattn/go-sqlite3` (cgo, bundles SQLite) | v1.14.53 | same (direct) | `go get github.com/mattn/go-sqlite3@<version> && go mod tidy` |
| `github.com/dgryski/dgoogauth` | v0.0.0-20190221195224-5a805980a5f3 | same (direct, unchanged from upstream) | `go get github.com/dgryski/dgoogauth@<version> && go mod tidy` |
| `gopkg.in/alecthomas/kingpin.v2` | v2.2.6 | same (direct, unchanged from upstream) | `go get gopkg.in/alecthomas/kingpin.v2@<version> && go mod tidy` |
| `github.com/alecthomas/template`, `github.com/alecthomas/units` (transitive) | v0.0.0-20190718012654-fb15b899a751, v0.0.0-20201120081800-1786d5ef83d4 | same (indirect) | follow kingpin |
| Go modules in the binary, total | 6 | `go version -m /usr/local/bin/openvpn-user` | n/a |

### Web UI (webpack bundle served by the Go binary, built in a `node:24-alpine` stage)

The UI is compiled at build time and embedded in the binary. There is no Node.js or npm in the final image. Node 24.24.0 and npm 11.21.3 (from `node:24-alpine` at measurement time) exist only in the build stage.

| Component | Version | Where it comes from | How to bump |
|---|---|---|---|
| Vue | 3.5.44 | npm package `vue` (runtime dependency) | `cd frontend && npm install vue@<version>` (updates `package.json` and `package-lock.json`) |
| axios | 1.23.0 | npm package `axios` (runtime dependency) | `cd frontend && npm install axios@<version>` |
| bootstrap | 5.3.8 | npm package `bootstrap` (runtime dependency) | `cd frontend && npm install bootstrap@<version>` |
| vue-good-table-next | 0.2.2 | npm package (runtime dependency) | `cd frontend && npm install vue-good-table-next@<version>` |
| @kyvg/vue3-notification | 3.4.2 | npm package (runtime dependency) | `cd frontend && npm install @kyvg/vue3-notification@<version>` |
| normalize.css | 8.0.1 | npm package (runtime dependency) | `cd frontend && npm install normalize.css@<version>` |
| Build toolchain (webpack 5.111.1, babel, loaders) | see `frontend/package.json` | npm devDependencies, not shipped in the image | `cd frontend && npm update` (or Dependabot) |
| npm packages at build time | 468 in `package-lock.json` (61 production, 407 dev) | `npm ci` in the build stage | `cd frontend && npm update`, commit `package-lock.json` |

## Image `openvpn` (`Dockerfile.openvpn`)

The VPN server (`openvpn`), PKI tooling, the firewall and the fail2ban ban engine. The final stage is `alpine:${ALPINE_VERSION}` with the build argument default `3.24`.

### Distro and system packages

| Component | Version | Where it comes from | How to bump |
|---|---|---|---|
| Alpine Linux | 3.24.4 | Base image `alpine:${ALPINE_VERSION}`, `ARG ALPINE_VERSION=3.24` in `Dockerfile.openvpn` | Rebuild with `--pull` for patch releases. Change the `ARG` default for a new Alpine branch (or pass `--build-arg ALPINE_VERSION=...`); a new branch also needs its OpenVPN pin in the `case` of that file, or the build stops. Dependabot cannot see this tag (it sits behind an `ARG`). |
| musl libc | 1.2.6 (apk `musl-1.2.6-r3`) | apk, part of the Alpine base | Follows the base image. |
| busybox | 1.37.0 (apk `busybox-1.37.0-r35`) | apk, part of the Alpine base, then `apk upgrade busybox` in the Dockerfile (for CVE-2026-140044): the base had r31 in this build | Rebuild with `--pull`. The newest package of the branch is taken. |
| OpenVPN | 2.7.10 (apk `openvpn-2.7.10-r0`) | apk, **pinned** per Alpine branch by a `case` in `Dockerfile.openvpn`: `2.7.10-r0` for 3.24, `2.6.23-r1` for 3.23. This is the running VPN server. | A rebuild does not move it, and the build fails once Alpine has a newer one. Set the new version in the `case` (the `3.23` line together with `Dockerfile.ovpn-admin`). |
| OpenSSL | 3.5.10 (apk `openssl`, `libssl3`, `libcrypto3`, all `3.5.10-r0`) | apk, not named in the Dockerfile. The `openssl` command is a dependency of `easy-rsa`; the library `libssl3` is required by `openvpn`, `python3`, `openssl`, `libapk` and `ssl_client`. | Rebuild with `--pull`. A fix that exists only in a newer Alpine branch needs the `ARG ALPINE_VERSION` bump. |
| fail2ban | 1.1.0 (apk `fail2ban-1.1.0-r3`) | apk `fail2ban` (explicit) | Rebuild with `--pull`. |
| Python | 3.14.11 (apk `python3-3.14.11-r0`) | apk, dependency of `fail2ban` (not named in the Dockerfile) | Rebuild with `--pull`. |
| iptables | 1.8.13, nf_tables backend (apk `iptables-1.8.13-r0`) | apk `iptables` and `ip6tables` (both explicit, one package) | Rebuild with `--pull`. |
| iptables-legacy | 1.8.13 (apk `iptables-legacy-1.8.13-r0`) | apk `iptables-legacy` (explicit) | Rebuild with `--pull`. |
| easy-rsa | 3.2.5 (apk `easy-rsa-3.2.5-r0`) | apk `easy-rsa` (explicit). Symlinked to `/usr/local/bin/easyrsa`. `easyrsa --version` prints the placeholder `~VER~` here: read the version from apk. | Rebuild with `--pull`. |
| sqlite | 3.54.1 (apk `sqlite-3.54.1-r1`, `sqlite-libs-3.54.1-r1`) | apk `sqlite` (explicit) | Rebuild with `--pull`. |
| bash | 5.3.9 (apk `bash-5.3.9-r1`) | apk `bash` (explicit) | Rebuild with `--pull`. |
| openvpn-user | v1.0.9, upstream commit `5eefd1b` | The same vendored source as in the `ovpn-admin` image (`third_party/openvpn-user/`), built by the stage `openvpn-user-builder` of `Dockerfile.openvpn` with the same stage text (same flags, same gcc or zig selection). Go 1.26.12, `golang.org/x/crypto` v0.59.0, `go-sqlite3` v1.14.53. | See the `ovpn-admin` table. |
| apk packages, total | 60 | `apk info` in the final image | n/a |

## Image `sync-proxy` (`Dockerfile.sync-proxy`)

The TLS proxy through which slaves fetch the sync archives. Only a master that serves slaves runs it. `docker-compose.sync-proxy.yaml` builds it on that host as `sync-proxy:local`, `scripts/upgrade.sh` builds it with the other two, and no registry has it. CI scans it with Trivy and writes no SBOM for it. Up to v0.7.3 the compose file pulled an nginx image instead.

| Component | Version | Where it comes from | How to bump |
|---|---|---|---|
| nginx | 1.30.9 | **Pinned** base image `nginx:1.30-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce` | A rebuild does not move it. Read the new digest with `docker buildx imagetools inspect nginx:1.30-alpine` and set it in `Dockerfile.sync-proxy`. Correct the version in the comments of that file and of `docker-compose.sync-proxy.yaml`. |
| Alpine Linux | 3.24.4 | The nginx base image | Comes with the nginx digest. |
| busybox | 1.37.0 (apk `busybox-1.37.0-r35`, `busybox-binsh-1.37.0-r35`, `ssl_client-1.37.0-r35`) | The nginx base image has r31; `apk upgrade` in the Dockerfile raises the three packages (for CVE-2026-124747, CVE-2026-140044 and CVE-2026-38754) | Rebuild with `--no-cache`. The newest package of the branch is taken. |
| zlib | 1.3.2-r1 | The nginx base image, not upgraded (see "Known findings") | Comes with the nginx digest, or add `zlib` to the `apk upgrade` line. |
| apk packages, total | 71 | `apk info` in the final image | n/a |

## Known findings at measurement time

Trivy 0.70.0 on the rebuilt `linux/amd64` images, 2026-12-26, unfixed findings included:

| Image | CRITICAL | HIGH | Other severities |
|---|---|---|---|
| `ovpn-admin` (Alpine packages, `/app/ovpn-admin`, `openvpn-user`) | 0 | 0 | 0 |
| `openvpn` (Alpine packages, `openvpn-user`) | 0 | 0 | 0 |
| `sync-proxy` (Alpine packages) | 0 | 0 | 1 MEDIUM: CVE-2026-4738 in `zlib` 1.3.2-r1, fixed in 1.4-r0 |

The gate run (`--severity CRITICAL,HIGH --ignore-unfixed=false`) ended with exit code 0 for all three.

- **Why the Dockerfiles run `apk upgrade`.** `apk add` does not upgrade a package that the base image already carries. Both release Dockerfiles therefore upgrade `zlib` (1.3.2-r1 to 1.4-r0 in this build) and `busybox` (r30 to r34 on Alpine 3.23, r31 to r35 on 3.24). That changes versions, not the package count, which is 42 and 60. `Dockerfile.sync-proxy` upgrades the three busybox packages only, so the `zlib` finding stays there. It is below the gate.
- **nginx before v0.7.4.** The nginx 1.30.8 image that the compose file pulled up to v0.7.3 has 19 HIGH findings. The published 1.30.9 image has 9, all in the three busybox packages. The image built here has none.
- **Go.** `govulncheck` v1.10.0 (database of 2026-12-16) reports no vulnerabilities in this repository, in the vendored module `third_party/openvpn-user`, and in the two built binaries.
- **npm.** `npm audit` reports 0 vulnerabilities, with `--omit=dev --audit-level=high` and with the dev dependencies included.
- **What the scanners cannot see.** easy-rsa in the `ovpn-admin` image is a release tarball, not an apk package. It is in no Trivy result and not in that image's SBOM. Check the [easy-rsa releases](https://github.com/OpenVPN/easy-rsa/releases) by hand.
- **CI.** The runs on `44f7c37` (`51799615210` on master, `51896467260` on the tag v0.7.3) show the same zeros and the same 42 and 60 packages for the two release images. The scan of `sync-proxy` is new in v0.7.4: the result above is from a local run with the same flags.
- **History.** Before openvpn-user was built from source, the prebuilt v1.0.9 release binary (Go 1.19.3, `golang.org/x/crypto v0.2.0`) carried 129 findings in each image (4 CRITICAL, 54 HIGH, 66 MEDIUM, 4 LOW, 1 UNKNOWN).

## How to refresh this file

Run from the repository root. Needs Docker, and Node.js with npm for steps 4 and 5; nothing is pushed.

```bash
# 0. A directory outside the repository for the binaries and the SBOMs
OUT=$(mktemp -d)

# 1. Build the three images for amd64 (local only). --pull --no-cache is what a CI runner without cached images gets;
#    without them a host with an old cache measures old versions.
docker build --platform linux/amd64 --pull --no-cache -f Dockerfile.ovpn-admin -t ovpn-admin:scan .
docker build --platform linux/amd64 --pull --no-cache -f Dockerfile.openvpn    -t openvpn:scan .
docker build --platform linux/amd64 --pull --no-cache -f Dockerfile.sync-proxy -t sync-proxy:scan .

# 2. Distro and tool versions, the package count (42 and 60 on 2026-12-26) and the full apk list
for img in ovpn-admin openvpn; do
  echo "== $img"
  docker run --rm --entrypoint sh "$img:scan" -c '
    cat /etc/alpine-release; openvpn --version | head -1; openssl version; sqlite3 --version
    bash --version | head -1; busybox | head -1; iptables --version; apk info 2>/dev/null | wc -l
    apk info -v 2>/dev/null | sort'
done
# easy-rsa of ovpn-admin is not an apk: only this prints its version. In openvpn it is in the apk list above
# (easyrsa --version prints the placeholder ~VER~ there).
docker run --rm --entrypoint easyrsa ovpn-admin:scan --version
docker run --rm --entrypoint sh openvpn:scan -c \
  'python3 --version; fail2ban-client --version | head -1; iptables-legacy --version'
echo "== sync-proxy"   # 71 packages on 2026-12-26
docker run --rm --entrypoint sh sync-proxy:scan -c \
  'cat /etc/alpine-release; nginx -v; apk info 2>/dev/null | wc -l; apk info -v 2>/dev/null | sort'
# Node and npm of the frontend build stage
docker run --rm --pull always node:24-alpine sh -c 'node --version; npm --version'

# 3. Go version and modules of the two Go binaries, with the module count (56 and 6 on 2026-12-26).
#    Use the golang tag that the Dockerfiles pin, not a floating one.
c=$(docker create ovpn-admin:scan)
docker cp "$c:/app/ovpn-admin" "$OUT/ovpn-admin"
docker cp "$c:/usr/local/bin/openvpn-user" "$OUT/openvpn-user"
docker rm "$c"
docker run --rm -v "$OUT:/bins:ro" golang:1.26.12-alpine sh -c '
  for b in ovpn-admin openvpn-user; do
    go version -m "/bins/$b"; echo "modules in $b: $(go version -m "/bins/$b" | grep -c "^[[:space:]]*dep[[:space:]]")"
  done'

# 4. Frontend versions and package counts from the lockfile (what npm ci installs)
cd frontend
for p in vue axios bootstrap vue-good-table-next @kyvg/vue3-notification normalize.css webpack; do
  node -p "'$p ' + require('./package-lock.json').packages['node_modules/$p'].version"
done
node -p "const v = Object.entries(require('./package-lock.json').packages).filter(e => e[0]).map(e => e[1]); 'packages: ' + v.length + ', dev: ' + v.filter(p => p.dev).length"
cd ..

# 5. Vulnerabilities and SBOMs, same tools and flags as CI: Trivy on three images, SBOMs of the two release images.
#    syft v1.54.0 is what CI's anchore/sbom-action v0.24.3 installed on 2026-12-26; look in the job log after a bump of that action.
for img in ovpn-admin openvpn sync-proxy; do
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.70.0 \
    image --severity CRITICAL,HIGH --ignore-unfixed=false --exit-code 1 "$img:scan"
  echo "trivy $img: exit $?"   # 0 = no finding. Leave out --severity to see the lower ones too.
done
for img in ovpn-admin openvpn; do
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.54.0 \
    "docker:$img:scan" -o spdx-json > "$OUT/sbom-$img.spdx.json"
done
# govulncheck: this repository (the CI job), the vendored module (cgo, so it needs gcc), and the two built binaries
docker run --rm -v "$PWD:/src:ro" -v "$OUT:/bins:ro" -w /src golang:1.26.12-alpine sh -c '
  apk add --no-cache gcc musl-dev >/dev/null
  go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
  /go/bin/govulncheck ./...
  (cd third_party/openvpn-user && /go/bin/govulncheck ./...)
  /go/bin/govulncheck -mode=binary /bins/ovpn-admin
  /go/bin/govulncheck -mode=binary /bins/openvpn-user'
(cd frontend && npm audit --omit=dev --audit-level=high)
```

**Not covered by these scanners:** easy-rsa in the `ovpn-admin` image. Trivy and Syft do not see it, so compare the version of step 2 with the [easy-rsa releases](https://github.com/OpenVPN/easy-rsa/releases) by hand.

Then update the tables above, the "Measured" paragraph (date, commit, pinned and floating items) and the "Known findings" section, and delete the directory `$OUT`.
