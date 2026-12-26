# openvpn-user (vendored)

Command line tool that keeps the password database (`users.db`, SQLite) of the OpenVPN password authentication. `ovpn-admin` runs it for user create, delete, revoke, restore and change-password, and `setup/auth.sh` and `setup/configure.sh` of the `openvpn` image run it for `auth`, `db-init` and `db-migrate`.

| | |
|---|---|
| Upstream | https://github.com/pashcovich/openvpn-user |
| Version | v1.0.9 (the `version` constant in `openvpn-user.go`) |
| Commit | `5eefd1b4d304810718246d352912c0667232fbb3` (`5eefd1b`, tag `v1.0.9`) |
| License | Apache-2.0, see [LICENSE](LICENSE) (unchanged copy of the upstream file) |

## What is vendored and what is changed

Vendored: `openvpn-user.go`, `src/`, `go.mod`, `go.sum`, `LICENSE`. Everything else of the upstream repository (scripts, upstream Dockerfile, CI workflows, README) is not needed to build and is not copied.

The Go source (`openvpn-user.go`, `src/*.go`) is **unmodified, except for the local patches** (next section). The other change against upstream is the dependency versions in `go.mod` and `go.sum`, because upstream pins versions from 2022 with known vulnerabilities:

| Module | Upstream v1.0.9 | Here |
|---|---|---|
| `github.com/mattn/go-sqlite3` | v1.14.16 | v1.14.53 |
| `golang.org/x/crypto` | v0.2.0 | v0.59.0 |
| `go` directive | 1.14 | 1.26.12 (the pinned toolchain; `golang.org/x/crypto` v0.59.0 needs at least 1.26.0) |
| `github.com/dgryski/dgoogauth`, `gopkg.in/alecthomas/kingpin.v2` | unchanged | unchanged |

`go.mod` and `go.sum` were produced with `go get github.com/mattn/go-sqlite3@<version> golang.org/x/crypto@<version> && go mod tidy`. The `go.mod` file keeps the upstream module path `github.com/pashcovich/openvpn-user`, which the source imports (`github.com/pashcovich/openvpn-user/src`).

## Local patch (carry it forward)

There are **eight local modifications to the upstream Go source**: a 72-byte password guard and bcrypt cost 12 instead of `bcrypt.MinCost` (both in `src/commands.go`, the second one is described after the table), the re-hash at login, its spool, `--password-stdin`, the hook-side failure report, the write probe with its shared write helper, and the append probe (each described after the second). Upstream base: commit `5eefd1b4d304810718246d352912c0667232fbb3` (tag `v1.0.9`). Every `.go` file not named in this section, and `LICENSE`, is byte-identical to that commit.

| | |
|---|---|
| File | `src/commands.go` only (the 72-byte guard added `+12` lines and removed nothing; the cost change adds `+5` lines and changes the two `GenerateFromPassword` calls) |
| Change | New `var errPasswordTooLong`, and `if len(password) > 72 { return "", errPasswordTooLong }` at the top of `CreateUser` and `ChangeUserPassword`. Both sites carry the marker `LOCAL PATCH (ovpn-admin)`; `grep -rn "LOCAL PATCH" src/` finds all of them. |
| Why | bcrypt hashes at most 72 bytes. `golang.org/x/crypto/bcrypt` returns `ErrPasswordTooLong` for a longer password, and upstream drops that error (`hash, _ := bcrypt.GenerateFromPassword(...)`), so a direct `openvpn-user create --password=<73+ bytes>` reported "User created" with an empty hash stored, and `change-password` reported "Password changed" and replaced the existing hash with NULL (measured on the unpatched binary, exit code 0 both times). Now the command exits 1 with `openvpn-user: error: password is longer than 72 bytes (bcrypt limit)` and writes nothing. |
| Behaviour for 72 bytes or less | Unchanged. |
| Also enforced by | `ovpn-admin` itself (HTTP 400 for a password under 12 characters or over 72 bytes, `password_test.go`; the minimum of 12 characters lives in ovpn-admin only, the `openvpn-user` command line itself enforces the 72-byte maximum and no minimum); the patch closes the direct command line path. |

**Second modification: bcrypt cost 12.** Upstream hashes every password with `bcrypt.MinCost` (cost 4, a few milliseconds per guess, which makes a copied `users.db` cheap to brute force). `CreateUser` and `ChangeUserPassword` now use the constant `bcryptCost = 12` (about 250 ms per hash; each login check costs the same). A bcrypt hash carries its own cost, so existing cost-4 hashes keep verifying and stay valid until that user's password is changed; nothing is rehashed or reset. The marker `LOCAL PATCH (ovpn-admin), second modification` sits at the constant. Check after an import: create a user against a throwaway database and read the hash, it must start with `$2a$12$`.

**Third modification: re-hash at login** (`rehashAfterLogin` in `src/commands.go`). After a successful bcrypt comparison `AuthUser` reads the cost of the stored hash. Below cost 12 it makes a cost 12 hash of the password just verified and stores it with `UPDATE users SET password = <new> WHERE username = ? AND CAST(password AS TEXT) = <old hash>`, so a password changed in the meantime is never overwritten. After a stored re-hash it prints `openvpn-user: rehash cost <old> -> 12` on stderr. The password is never printed.

**Fourth modification: the re-hash spool** (`src/rehash_spool.go`, the `rehash-apply` command in `openvpn-user.go`, the `SpoolDir` field in `src/models.go`, marker `LOCAL PATCH (ovpn-admin), fourth modification`). The login hook runs as `nobody` and `users.db` belongs to root, so the update of the third modification fails with `attempt to write a readonly database`. When it fails, the new hash goes to a spool file instead: `<db.path>.rehash/<sha256 of the user name>.json` holds the user name, the old hash, the new hash and the time (never the password), written to a temporary name and renamed. A second login of the same user finds the entry and writes nothing. The directory is created by the panel (mode 0700, owned by the hook user), not by this tool. If it cannot be written, the login still succeeds and one warning per process is printed. The command `openvpn-user rehash-apply --db.path=<db>` (run as root by the panel at start and every few seconds while the spool is not empty) stores each entry with the same `WHERE CAST(password AS TEXT) = <old hash>` guard and deletes it; an entry whose row no longer matches is dropped. It refuses any entry that is not a regular file (no symlink), is larger than 4 KiB, does not carry bcrypt hashes of the right shape (old below cost 12, new exactly 12), or whose file name does not belong to the user name. It prints `openvpn-user: rehash applied user="<name>" cost <old> -> 12` or `rehash dropped user="<name>": <reason>`, never a hash. Tests: `src/rehash_spool_test.go` (cgo: gcc and musl-dev in `golang:1.26.12-alpine`). After an upstream import re-apply both modifications; `grep -rn "LOCAL PATCH" src/ openvpn-user.go` must also find the markers of the third and fourth.

**Fifth modification: `--password-stdin`** (`src/password_input.go`, the flag on `create`, `auth` and `change-password` in `openvpn-user.go`, marker `LOCAL PATCH (ovpn-admin), fifth modification`). A password given as `--password` is visible in the process list; the flag reads it as one line from stdin instead. Tests: `src/password_input_test.go`.

**Sixth modification: the hook-side failure report** (`src/rehash_report.go`, the `--rehash-report-dir` flag of `auth` in `openvpn-user.go`, the `ReportDir` field in `src/models.go`, the calls in `rehashAfterLogin` in `src/commands.go`, marker `LOCAL PATCH (ovpn-admin), sixth modification`). Before it, a successful login whose re-hash failed in the hook (the new hash could not be made, or the update failed and staging failed too) left one line on the hook's stderr and nothing the panel could read. With `--rehash-report-dir=<dir>` the hook now also writes `<dir>/<sha256 of the user name>.json`: `{"version":1,"user":...,"old_sha256":<SHA-256 of the stored hash the failed login saw>,"time":...}`, no hash, no password, no error text, written like a spool entry. If that write fails an empty file is left under the same name (create or truncate, no data write, no symlink followed, mode 0600); if that fails too one more stderr line names the user and the error. An `RowsAffected` error after an update that returned no error is not a changed row: it is reported like a failing exit and removes no older report. The report of a user is removed at the end of every successful password login that did not end in a failing exit. The login succeeds and the exit status does not change in every one of these cases. The directory is made by `setup/layout.sh` of the openvpn image, never by this tool. Without the flag nothing is reported and nothing is cleared. The two existing warning lines (`the password hash of "<user>" was not re-made at cost 12: ...`) are unchanged: the panel matches their start. Tests: `src/rehash_report_test.go`.

**Seventh modification: the write probe and the shared write helper** (`src/rehash_probe.go`, `writeFileAtomic` in `src/rehash_spool.go`, the `rehash-probe` command in `openvpn-user.go`, marker `LOCAL PATCH (ovpn-admin), seventh modification`). The write steps of the spool writer (temporary file of mode 0600, write, sync, close, rename) are one helper now, used by the spool writer, the report writer and the probe. `openvpn-user rehash-probe --db.path=<users.db> --rehash-report-dir=<dir> --as-user=<name> --as-group=<name>` becomes that user and group (an error and nothing written when it cannot), writes and removes `.tmp-probe` in the spool directory and in the report directory through that helper, and prints `openvpn-user: rehash probe user=<number> spool=ok|fail report=ok|fail`. It touches no row, no entry and no report (the applier skips every `.tmp-` file). The start script of the openvpn image runs it as root every 60 seconds (`setup/rehash-probe.sh`). The applier's shared branch in `ApplySpool` is split in the same modification: an error from `RowsAffected` keeps the entry and is reported as `rehash not applied`, no longer dropped as `rehash dropped`. Tests: `src/rehash_report_test.go`, `src/rehash_spool_test.go`, `openvpn_user_test.go` (the command, run as a subprocess).

**Eighth modification: the append probe** (`src/audit_probe.go`, the `audit-probe` command in `openvpn-user.go`, marker `LOCAL PATCH (ovpn-admin), eighth modification`). The connection hooks of the openvpn image append one line per event to their event file with a shell redirection; when that fails the login still works and the event is lost, with nothing to say so. `openvpn-user audit-probe --audit-log=<event file> --as-user=<name> --as-group=<name>` becomes that user and group (an error, nothing opened and nothing written when it cannot; it calls `BecomeUser` of the seventh modification and does not copy it), makes two tests, and prints one line: `openvpn-user: audit probe user=<number> append=<word> space=<word>`. Test 1 (`append`): `open(O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, 0600)`, `fstat`, a write of length 0 through the raw system call, `close`: no byte is written into the file, and an absent file in a writable directory is made empty, as the hook's first event would make it. Test 2 (`space`), in the directory of the file: `unlink` of `.audit-probe` (a name that is not there is no error), `open(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW)`, 4096 random bytes, `fsync`, `close`, `unlink`; the file is removed on every path. `append` is one of `ok eacces eperm erofs eisdir enotdir enospc edquot eloop notreg enxio enoent other`, `space` one of `ok enospc edquot eacces eperm erofs enoent other`. When a field is not `ok` the system's error text goes to stderr; nothing else is printed there. The exit status is 0 whatever the words are. It touches no row, no entry and no report of the password database. The start script of the openvpn image runs it as root once a minute (`setup/audit-probe.sh`) and writes the result as `audit-probe.json`; the panel's check `audit_append` reads that record. `src/rehash_probe.go` and `setup/rehash-probe.sh` are not edited. Tests: `src/audit_probe_test.go` (the two tests, the mapping from errno to word), `openvpn_user_test.go` (the command, run as a subprocess).

If upstream fixes this itself, drop the patch. Until then, **a new upstream import must re-apply it**: after step 2 of "How to update", check that `grep -rn "LOCAL PATCH" src/ openvpn-user.go` still finds the markers of all eight modifications (for the first, the comment above the guard, the comment at `bcryptCost`, and the two guards), and run the guard check (73 bytes must exit non-zero and leave `users.db` unchanged, 72 bytes must succeed) and the cost check above. To list the whole difference against upstream, diff this directory against a fresh clone of the base commit: expected are three changed `.go` files (`openvpn-user.go`, `src/commands.go`, `src/models.go`), 11 `.go` files that exist only here (`openvpn_user_test.go`, `src/audit_probe.go`, `src/audit_probe_test.go`, `src/commands_test.go`, `src/password_input.go`, `src/password_input_test.go`, `src/rehash_probe.go`, `src/rehash_report.go`, `src/rehash_report_test.go`, `src/rehash_spool.go`, `src/rehash_spool_test.go`), `go.mod`, `go.sum`, and this README; the upstream files that are not vendored (scripts, Dockerfile, CI) do not exist here.

## How it is built

`Dockerfile.ovpn-admin` and `Dockerfile.openvpn` have a stage `openvpn-user-builder` (`FROM --platform=$BUILDPLATFORM alpine:3.23`, plus `gcc musl-dev`, with `/usr/local/go` copied from the pinned `golang:1.26.12-alpine`; CGO is required by `go-sqlite3`). It stays on Alpine 3.23 on purpose: a static binary linked with the musl 1.2.6 of Alpine 3.24 cannot write `users.db` on a host with an old libseccomp (the comment in the Dockerfiles has the details). The stage runs, in this directory:

```sh
CGO_ENABLED=1 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags "-linkmode external -extldflags -static -s -w" -o /out/openvpn-user .
```

The stage runs on the build host, never under emulation. Which C compiler it uses depends on the target:

- Target architecture equals build architecture (for example amd64 on amd64, or a native arm64 builder): native `gcc`. The build is retried up to 3 times (5 s apart, every attempt is logged). If all 3 fail, the stage falls back to the zig path.
- Target differs from the build architecture (for example `linux/arm64` on an amd64 host): `CC="zig cc -target aarch64-linux-musl"` (zig from the Alpine package `zig`, installed only on this path; `x86_64-linux-musl` for amd64 targets). Reason: `gcc` segfaults intermittently when run under qemu, which broke multi-arch builds on amd64 runners. Only the C toolchain changes; the Go source and the module versions stay the same. The zig path adds `-s` to the external linker flags (zig's linker does not strip on its own: without it the arm64 binary is 14 MB instead of 6 MB) and `CGO_CFLAGS='-O2 -fno-sanitize=undefined'` (zig cc turns on UBSan traps by default, gcc does not).

The final stages copy `/out/openvpn-user` to `/usr/local/bin/openvpn-user`. The result is a static binary for the target platform. Nothing is downloaded as a prebuilt binary.

The module `third_party/openvpn-user` is a separate Go module. It is not part of the module in the repository root, so `go build ./...`, `go test ./...` and `govulncheck ./...` in the root do not touch it. [Dependabot](../../.github/dependabot.yml) tracks it with its own `gomod` entry.

## How to update

Dependency bump (the usual case):

```sh
cd third_party/openvpn-user
go get golang.org/x/crypto@<version> github.com/mattn/go-sqlite3@<version>
go mod tidy
go vet ./...
```

Then run the old-versus-new command comparison and `govulncheck ./...` as in the P19 evidence, rebuild both images, and update the row in [COMPONENTS.md](../../COMPONENTS.md). Dependabot pull requests need the same checks.

New upstream release (none exists after v1.0.9 at the time of writing):

1. Check out the upstream tag, note the full commit id.
2. Replace `openvpn-user.go`, `src/` and `LICENSE` with the upstream files, then re-apply the "Local patch" above (the replacement removes it). Keep (and re-bump) our `go.mod` and `go.sum`.
3. Update the version and commit id in this file and in COMPONENTS.md.
4. Re-run the checks above. Review the diff to upstream; the only local code change is the "Local patch" above, do not carry any other silently.
