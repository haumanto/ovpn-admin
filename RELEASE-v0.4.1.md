# ovpn-admin v0.4.1 release notes

**Status: release candidate on branch `wt/v041-heldcap`, not tagged, not pushed, not deployed.** Publishing a release does not upgrade any server; the one upgrade step below is yours to run.

**This is a one-rule fix: an anomaly storm can no longer be held open by sources past the held cap.** v0.4.0 named that case in its own known limitations and left it unfixed because the rule it needed was a design question. The rule is now settled: such a request is counted, is not an event, and can end the storm.

- **No new flag, no new environment variable, no compose edit, no migration, no state-file format change.** `alerts-state.json` keeps version 1.
- **Only the `ovpn-admin` image changes.** The `openvpn` container is the one v0.4.0 shipped. **Do not rebuild it and do not restart it:** restarting it drops live VPN sessions and gains nothing. The tag's workflow builds both images as it always does, but the `openvpn` image is built from the same `setup/` and `third_party/` tree as v0.4.0, so there is nothing in it to take.
- `main.go` `version` is `0.4.1` (was `0.4.0`).

Source tags below: `[C]` = code, by file name. `[M]` = measured (see Verification).

## What changed

### The rule `[C] alerts.go`

A storm is open and the held set is full (1024 sources). A request from an address that is neither known nor held, for a signal that has a storm rule:

| | v0.4.0 | v0.4.1 |
|---|---|---|
| The request | counted in `held_more`, and treated as a fresh event, which extends the 15-minute window | counted in `held_more`, adds no event |
| Its next request | the window had moved, so the storm stayed open | the window ages out, so the next request finds fewer than 6 events, ends the storm and is announced |
| The count on disk | written only when a line or a held entry changed | written with the count |

- **The order is the rule and it did not move:** the clear test first, the held arm second, the new arm third. A source already in the held set stays quiet, and it is never counted twice.
- **A complete delivery of signal 2 stays outside the storm rule** and is still announced at once.
- **Nothing else moves:** the cap stays 1024, the state file keeps version 1, the window, the six-line bound, the storm text and the held-quiet behaviour are untouched.

## Upgrade notes

- **Rebuild and restart the panel only.** `docker compose … build ovpn-admin`, then restart that one container. **The `openvpn` container is unchanged;** restarting it would drop live VPN sessions for no gain.
- **No migration.** An existing `alerts-state.json` is read as it is. A storm that is open when you upgrade is counted under the new rule from then on.
- **No new line on the first run.** Nothing is learned and nothing is announced by the upgrade itself.
- **The way back** is a rebuild from `v0.4.0`. The older panel reads the same file and ignores the new rule.

## Known limitations

- **`held_more` counts requests, not sources.** A source past the cap that keeps requesting is counted each time, so the number can be higher than the number of distinct addresses involved. The rule bounds it: the count stops when the storm ends.
- **The `; N sources held for part deliveries` clause of a complete delivery can be too high for the same reason.** It prints the same counter.
- **A source past the cap is still not remembered.** Its next request is treated as new. That is what lets it end the storm, and it also means it is never "known" afterwards.
- **The precondition is large.** This needs 1024 sources held before it changes anything, which is why the case was recorded rather than rushed.
- Two known slow or flaky tests are unchanged: `TestBanScriptUserNameEdges` can hang under heavy load, and `TestBanGateWatcherSweepsAtStart` is a known teardown flake.

## Verification

Measured on this tree, `linux/amd64`, `golang:1.26-bookworm` (the suite needs `bash`):

- **`go vet ./...`** exit 0.
- **`go test -count=1 -timeout 30m ./...`:** `ok ovpn-admin 430.038s`, `ok third_party/qr/gf256 0.046s`, **0 FAIL**, exit 0. Run on this tree with the version bump in place, on a loaded machine (another build was testing at the same time); the same suite took 276 s on an idle host for v0.4.0.
- **The rule's own tests:** 10 new top-level tests under T27 and T28 — both login modes, signal 2 for PKI and CCD, the complete delivery, the slot freed by a complete delivery, a state file as v0.4.0 writes it, and a hard stop. All ten fail on the base tree and pass on this one.
- **Independent QA, report-only, on `2f841cd`:** **PASS-WITH-FINDINGS.** It re-ran the red proof itself (10 of 10 fail on `9208eda` with only the test file added, 10 of 10 pass on the build), and it removed the save line: exactly one test failed, the hard-stop test, reporting 1024 held where 1027 was wanted. All five of its points held. Its findings were about test strength, not product behaviour; the one that mattered — the session test checked less than its design row — was closed in `15ce8c2` and re-checked by the conductor.
- **Not measured:** the real Telegram API, a built image, `arm64`, and any live host. These are unit-level checks with a fake clock, as the design's test table specifies.
