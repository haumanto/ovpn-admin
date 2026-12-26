# v0.7.4: the upgrade script handles a sync-proxy master, and the proxy image is built here

Status: final text for v0.7.4.

This release is for masters that serve slaves. `scripts/upgrade.sh` now upgrades a master that runs the sync proxy, and the proxy's nginx image is built from this repository without the HIGH findings of the old one. The panel itself changes only in its version string. The rest is CI, tests and docs.

Words used below: **ran** means somebody ran it and kept the output; **reasoned** means nobody has run it.

## What was wrong

- **The script refused every master that runs the sync proxy.** It passed one compose file, so it also refused any stack started from several. Those masters had to be upgraded by hand, with a procedure that nobody has run end to end.
- **The proxy's nginx image had 19 HIGH findings.** v0.7.3 pins nginx 1.30.8, and no CI job scanned that image.
- **CI never ran seven test rows.** They are about unreadable files. The Go suite runs as root, root can read everything, so the rows skipped and the job stayed green.
- **Two renewal tests did not read the CRL file that OpenVPN reads.** They read `pki/crl.pem`; OpenVPN reads `pki/crl-bundle.pem`. The v0.7.3 note lists this as open.
- **`COMPONENTS.md` was out of date.** A new measurement found 20 stale figures, no row for `iptables` in the panel image, and gaps in the refresh procedure: followed to the letter, it never printed the panel's easy-rsa version.

## What changed

### The version string

`version` (`main.go:118`) is now `0.7.4`, and the test that pins it (`syncmarker_test.go`) follows. You see it in the same four places as before:

- **`--version`** prints `0.7.4`, on stderr as before.
- **`--selftest`** says `ovpn-admin 0.7.4` in its header and gives the same version in its `versions` line.
- **The sync record on a master.** A slave's panel sends the string as the `X-OVPN-Release` header, and the master writes it down as `[caller-release=0.7.4]`.
- **The audit webhook's User-Agent** is now `ovpn-admin-audit/0.7.4`. If your receiver filters on the exact old value, change the filter.

### The upgrade script

- **Several compose files.** Give `--compose-file` once per file, in the order the stack was started with. The files must be directly inside the project directory. Every compose command then carries the whole list.
- **The sync proxy.** The script takes the backup, builds the images, starts `openvpn` and waits for its management interface. Then it recreates `ovpn-admin` and `sync-proxy` together, so that both join the network namespace of `openvpn`.
- **The root modes.** `--root-request` and `--root-bundle` take both files too.
- **The backup** follows the merged files: when an overlay moves the PKI, the archive holds the moved directory.
- **One compose file, no proxy:** the script makes the same Docker calls and prints the same text as in v0.7.3. Only the `--compose-file` line of `--help` is different.

It refuses, before any backup or change:

- a list that is not the one Compose recorded on the containers: a file missing, a file too many, or another order. The message prints the flags to use when all the files are directly inside the project directory;
- a compose file that does not exist, is named twice, or has a comma in its name;
- a proxy container when none of the named files defines the service `sync-proxy`;
- in a stack of several files: a data directory mounted in the long form, two different PKI or ccd directories for `openvpn` and the panel, another service in the network namespace of `openvpn`, or a running `openvpn` that mounts another directory than the files name.

### The sync-proxy image

`docker-compose.sync-proxy.yaml` now builds the proxy on your host as `sync-proxy:local`, from the new `Dockerfile.sync-proxy`. The base is nginx 1.30.9, pinned by digest (`sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce`). The newer nginx alone was not enough, so the build also upgrades three busybox packages to 1.37.0-r35.

| Trivy 0.70.0, `linux/amd64` | nginx 1.30.8 (v0.7.3) | nginx 1.30.9 as published | built here |
|---|---|---|---|
| CRITICAL | 0 | 0 | 0 |
| HIGH | 19 | 9 | **0** |
| MEDIUM | 23 | 7 | 1 |
| LOW | 12 | 3 | 0 |
| CI gate (CRITICAL and HIGH) | fails | fails | passes |

- The one MEDIUM is CVE-2026-4738 in `zlib` 1.3.2-r1. It is below the gate.
- `scripts/upgrade.sh` builds this image with the other two and does not pull it. If your own overlay names a registry image for the proxy, the script still pulls that one. If only the proxy is built and the other two are registry images, it pulls those two.
- No registry has `sync-proxy:local`. An `up --no-build` without that image stopped the running containers and then failed with `No such image` (ran on a small stand-in stack).

### CI

- **A new step before the root step** in `.github/workflows/test.yaml` runs the seven rows as the runner user. It fails on any `--- SKIP` line and names it.
- **The root step still prints 12 SKIP lines:** the same seven rows, three evidence rows that run nowhere in CI, the seccomp row (`security-scan.yaml` runs the same script) and `TestFakeEasyrsa`, a helper process and not a test.
- **Trivy scans all three built images** in `.github/workflows/security-scan.yaml`: `ovpn-admin`, `openvpn` and `sync-proxy`. The SBOMs cover the two release images only.

### The renewal tests

`TestRenewFailuresLeaveTheOldCertificateLive` and `TestServerConfirmFailureKeepsThePreviousCertificateAndCanBeRepeated` now also check `pki/crl-bundle.pem`, after the failure and after the repeat. The older checks stay.

### The docs

- **`COMPONENTS.md`** is measured again and has a section for the `sync-proxy` image. The counts are 42 apk packages in `ovpn-admin`, 60 in `openvpn` and 71 in `sync-proxy`; 56 Go modules in the panel and 6 in `openvpn-user`; and 468 npm packages, 407 of them dev. The refresh commands are rewritten.
- **`UPGRADING.md`** has a new section, "v0.7.3 → v0.7.4". The by-hand steps for a proxy master now build `sync-proxy` too; with the new overlay the old steps would stop at `No such image`.
- **`docs/ROOT-CA.md`** gives the two `--compose-file` flags for a proxy master.
- `README.md`, `docs/components.md`, `third_party/openvpn-user/README.md` and a comment in `.github/dependabot.yml` follow the code.

## The proof

### The upgrade on real Docker

QA ran seven proofs at commit `bfd8be8`, with Docker 29.10.2 and Compose v5.4.0, and all seven passed (card `t_3c8cb5d9`). The script had sha256 `dbaa7e1c1eef9a6d5450213eb1cd76f87e00494c2e2db2d8b5aedae844413b90`, the same as in this release.

| # | What ran | Result |
|---|---|---|
| Q1 | A v0.7.3 proxy master with a slave syncing, upgraded twice | Pass. Panel and proxy joined the namespace of `openvpn`, port 8443 was published and fenced, and the slave's next sync got `200`. `openvpn` was replaced in one run and kept in the other |
| Q2 | The dry run on that master | Pass. 0 Docker events, 0 files changed |
| Q3 | Five wrong file lists, then the right one | Pass. Five refusals, each after one `docker ps -a` and no compose command; the right list went on |
| Q4 | A failed start of `openvpn`, then the printed rollback to v0.7.3 | Pass. Panel and proxy were not touched, and the rollback brought all three back in one namespace |
| Q5 | A one-file master without a proxy: this script against the v0.7.3 one, dry runs | Pass. Same output and same Docker calls, apart from the time |
| Q6 | `--root-request`, a ceremony and `--root-bundle` on a proxy master without a slave | Pass. The root is installed, and panel and proxy are in the new namespace |
| Q7 | `--backup-only` with an overlay that moves the PKI | Pass. The archive holds the moved directory; an overlay edited after the start is refused |

The commits after `bfd8be8` change docs, comments, the version string and the test that pins it. Q1 to Q7 were not repeated after them.

### The tests

- **Upgrade tests** at `bfd8be8`: 96 top-level tests and 183 subtests pass, with no failure and no skip. The tests caught all 16 deliberate faults in the file handling (made at `df0bfc4`) and all 6 in the image step. One of the 16, a missing `--force-recreate`, shows only in the command line there, not in its effect.
- **The full Go suite** at `bfd8be8` had no single green run: 1,317 top-level tests passed, 42 failed and 8 skipped. The 42 are ban-engine tests, and the cause was the tester's temporary directory. With `TMPDIR=/tmp` all 42 passed on the same commit.
- **Renewal tests**, with easy-rsa 3.2.5: both pass. With three deliberate faults in the bundle and a correct `crl.pem`, the old tests passed every time and the new ones failed every time.
- **The new CI step**, run locally as a normal user: 28 PASS lines, 0 FAIL, 0 SKIP. Run as root, it failed and named all seven skipped rows.
- **The version string:** the test that pins it passes, and `--version` prints `0.7.4`. The other three places were read in the code or covered by tests, not taken from a running master and slave.

### The images

The refresh commands in `COMPONENTS.md` ran once as written, on the v0.7.4 branch before the version commit. All three images built, and every version and count matched the tables. Trivy passed for all three, `govulncheck` was clean and `npm audit` found 0.

## Upgrading

The commands are in `UPGRADING.md`, section "v0.7.3 → v0.7.4". No config change and no data change. From `v0.7.3`:

- **A master with the sync proxy:** name both files. Run it with `--dry-run` first.

  ```bash
  sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.4
  ```

- **A master without it:** the same command without `--compose-file`, as before.
- **Slaves:** by hand, as before. The script does not upgrade a slave.

Before you start:

- **The master must already have its root.** Without one the command stops and changes nothing. A fresh v0.7.3 install has none: use `--root-request` and `--root-bundle`, with the ceremony between them.
- **Put your variables in `DIR/.env`** or on the command line after `sudo`, which drops exported variables.
- **Copy what the backup leaves out:** `state_master/`, the proxy's nginx file and its TLS directory.
- **Compose:** the script takes the `docker compose` plugin or docker-compose 1.25 and newer, as before. With several files it ran on Compose v5.4.0 only.

What to expect:

- **Tunnels may drop once, or not at all.** If the `openvpn` image comes out identical, Compose keeps the container.
- **One slave sync can fail** while the proxy is replaced. The next one succeeds, with the default setting up to 10 minutes later.
- **After a rollback, repeat the `/ping` command for up to a minute.** In the lab the panel answered after 12 seconds.

If you upgrade by hand, use the steps in this release's `UPGRADING.md`, not an older copy. From an older version, read `RELEASE-v0.7.3.md`, the notes before it and `UPGRADING.md` first.

## Not in this release

- **A CI run on the release commit.** When this note was written nothing had been pushed, so neither the new test step nor the scan of the proxy image had run on GitHub. That run starts after the push.
- **Upgrades that are reasoned, not run:** docker-compose V1 with several files, a Compose older than v5.4.0, and a slave on a second host.
- **Not run either:** `sudo` itself (the lab ran as root), a connected VPN client during the upgrade, the restore from the backup archive, `linux/arm64`, and a checkout that changes between `--root-request` and `--root-bundle`. Do not change it: the second run builds nothing.
- **Not covered by Q1 to Q7 either, and this list is not exhaustive:** a full upgrade of a stack whose overlay moves the PKI (Q7 was `--backup-only`); the resume after an interrupted root install on a proxy master; a start of `openvpn` that waits on a failed check or times out (in Q4 the container exited at once); the refusals of a long-form mount and of another service in the namespace of `openvpn` (tested only in the test rig, not on real Docker); and the confirmation prompt (every run that changes something had `--yes`).
- **Stacks still upgraded by hand:** for example a compose file or a data directory outside the project directory. `UPGRADING.md` has the full list. Nobody has run the by-hand procedure end to end yet.
- **A check of the names in the new CI step.** It lists its six tests by name. If one is renamed, the step runs fewer tests and stays green.
- **Old doc faults:** four dead links from older `UPGRADING.md` sections into `README.md`, and the Helm rows in `docs/components.md`, although the chart was removed in v0.2.1.
- **The known limits** in `README.md` stand, except that the script now recreates the proxy.
