# v0.7.1: axios 1.23.0 closes two advisories in the panel's frontend

Status: final text for v0.7.1.

This release moves one runtime dependency of the frontend, `axios`. It changes no feature and no other behaviour.

## What was wrong

v0.7.0 ships `axios` `1.20.0`. Two advisories cover that version, one high and one moderate:

- [`GHSA-6746-99mh-37fc`](https://github.com/advisories/GHSA-6746-99mh-37fc), **high**.
- [`GHSA-26pv-57r2-4g6r`](https://github.com/advisories/GHSA-26pv-57r2-4g6r), **moderate** (GitHub calls it medium).

`npm audit` counts packages, not advisories, so it reports the two as one high.

## What changed

- `axios` `1.20.0` to `1.23.0` in `frontend`, lockfile included. Both advisories are closed.
- `proxy-from-env` `2.1.0` is gone from the lockfile, because axios no longer depends on it. The lockfile goes from 470 to 469 packages: production from 62 to 61, dev still 408.
- axios now asks for `follow-redirects` `^1.16.2` (was `^1.16.0`). The resolved version stays `1.16.3`.
- No other package changed.

## The proof

QA ran these on both trees, v0.7.0 (`59a769c`) and the fix (`12147b5a`):

- The Security scan job's own command, `npm audit --omit=dev --audit-level=high` in `frontend/`: exit 1 before, exit 0 and "found 0 vulnerabilities" after.
- `npm ci` and `npm run build` succeed, and 24 of 24 unit tests pass.
- `bundle.min.js` goes from 417,542 to 430,624 bytes.

The fix touches `frontend/package.json` and `frontend/package-lock.json` only (+7/-17).

QA ran the command locally. When this note was written, nothing had been pushed, so the GitHub workflow itself had not run on the fix yet.

## Upgrading

- From `v0.7.0`: pull the new images, or swap the binaries. No config change, no data change, no ceremony step.
- From an older version: read `RELEASE-v0.7.0.md` and `UPGRADING.md` first.

## Not in this release

- **Dev tooling.** The full audit, dev packages included, still reports 8 dev-only packages that were flagged before this change: 1 critical, 3 high, 4 moderate. The Security scan job checks production dependencies only.
- **The version string.** `--version` still prints `0.5.0`, unchanged since v0.5.0.
