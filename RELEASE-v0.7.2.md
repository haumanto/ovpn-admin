# v0.7.2: the panel reports its own release, and the full npm audit is clean

Status: final text for v0.7.2.

This release corrects the version string of the panel and updates packages that are used only to build and develop the frontend. It changes no feature. The frontend it ships is byte for byte the one in v0.7.1.

## What was wrong

- **The version string.** `version` in `main.go` stayed at `0.5.0` from v0.5.0 on, so every release up to v0.7.1 reported itself as 0.5.0.
- **The dev packages.** v0.7.1 passed the npm audit for production dependencies. The full audit, `npm audit --audit-level=high`, still exited 1 on 8 dev-only packages: 1 critical, 3 high, 4 moderate. Behind those 8 packages were 14 advisories: 1 critical, 5 high, 6 moderate, 2 low.

## What changed

### The version string

`version` (`main.go:118`) is now `0.7.2`, and the test that pins it (`syncmarker_test.go`) follows. You see it in four places:

- **`--version`** prints `0.7.2`. It prints on stderr and leaves stdout empty, as before, so a script that captures it needs `2>&1`.
- **`--selftest`** says `ovpn-admin 0.7.2` in its header and its `versions` line.
- **The sync record on a master.** A slave's panel sends the string as the `X-OVPN-Release` header, and the master writes it down as `[caller-release=0.7.2]`. An older record with `[caller-release=0.5.0]` can come from any release from v0.5.0 to v0.7.1.
- **The audit webhook's User-Agent** (`auditlog.go:2065`) is now `ovpn-admin-audit/0.7.2`. If your receiver filters on the exact old value, change the filter.

### The dev packages

`npm audit fix`, without `--force`, moved nine packages and removed one:

| Package | Old | New |
|---|---|---|
| `cross-spawn` | 7.0.6 | 7.1.2 |
| `body-parser` | 2.3.0 | 2.4.0 |
| `http-proxy-middleware` | 4.2.0 | 4.2.2 |
| `ws` | 8.22.0 | 8.23.4 |
| `fast-uri` | 3.1.8 | 3.1.9 |
| `postcss-selector-parser` | 7.1.6 | 7.2.1 |
| `semver` | 7.8.5 | 7.8.6 |
| `terser` | 5.51.2 | 5.51.4 |
| `httpxy` | 0.5.5 | 0.5.6 |
| `cssesc` | 3.0.0 | removed |

- All ten are marked `dev` in the lockfile. `httpxy` and `cssesc` had no advisory: the new `http-proxy-middleware` needs the newer `httpxy`, and the new `postcss-selector-parser` no longer uses `cssesc`.
- Only `frontend/package-lock.json` changed; `frontend/package.json` did not. The lockfile goes from 469 to 468 packages: production still 61, dev from 408 to 407.
- The production packages are identical, and `axios` stays at `1.23.0`.

## The proof

QA ran the npm checks on the lockfile before and after the fix:

- `npm audit --audit-level=high`: exit 1 before, exit 0 and "found 0 vulnerabilities" after. With `--omit=dev`: exit 0 both times.
- `npm ls --omit=dev --all` gives the same output on both.
- `npm ci` and `npm run build` succeed, and 24 of 24 unit tests pass.
- `bundle.min.js` is byte-identical at 430,624 bytes (sha256 `beaf0c7c…`).

QA also built the panel image from this code. `/app/ovpn-admin --version` prints `0.7.2` and exits 0.

The Go suite has red tests. QA ran it on this code and on v0.7.1, 1,353 top-level tests each, and no test is red here that is not also red on v0.7.1:

| Run on this release's Go code | Pass | Fail | Skip |
|---|---|---|---|
| QA's image | 1,283 | 25 | 45 |
| Platform's image, with easy-rsa | 1,343 | 2 | 8 |

Of QA's 25 failures, 23 belong to QA's own image. The other two are the same two that fail in Platform's run, and they fail on v0.7.1 there too. They are named below.

## Upgrading

- From `v0.7.1`: pull the new images, or swap the binaries. No config change, no data change, no ceremony step.
- From an older version: read `RELEASE-v0.7.1.md`, `RELEASE-v0.7.0.md` and `UPGRADING.md` first.

## Not in this release

- **Two red renewal tests.** `TestRenewFailuresLeaveTheOldCertificateLive` and `TestServerConfirmFailureKeepsThePreviousCertificateAndCanBeRepeated` still fail. They need easy-rsa, which CI does not have, so CI skips them and does not show the failure.
- **A workflow run.** The audits above were run locally, against the advisories known on 2026-12-24. When this note was written, nothing had been pushed, so no GitHub workflow had run on this code yet.
- **A live sync.** The new `[caller-release=0.7.2]` value was checked with tests, not with a running master and slave. The webhook's User-Agent was read in the code, not captured from a request.
