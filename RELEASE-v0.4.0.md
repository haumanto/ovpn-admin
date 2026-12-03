# ovpn-admin v0.4.0 release notes

**Status: local release candidate on branch `wt/v040-alerts`, not tagged, not pushed, not deployed.** Built on `e26a71bb2803b2b2eebc015947601813e3c45205` (master after `v0.3.1`) from the design in `alerts-design/SPEC.md` (sha256 `a4c729a2b1a48bfac7d0581faa695fa3545e54698b3291ced090ae21ca646082`). Publishing a release does not upgrade any server; every upgrade step in [UPGRADING.md](UPGRADING.md#v031--v040) is yours to run. **This note does not clear the release gate:** the release stays blocked on the O9 gate of the rehash design, which this change does not touch.

**This is a feature release: three anomaly alerts and four admin API calls.** Each alert is one plain-text Telegram line, sent once and then quiet. Nothing is locked, banned, blocked or delayed by them.

- **No new flag, no new environment variable, no compose edit, no migration.** A compose file that ran v0.3.1 runs v0.4.0 as it is. The alerts are on when the panel runs; lines are sent when Telegram is configured (the rule the flood alert and the certificate notices follow) and are logged at error level otherwise.
- **One new state file,** `alerts-state.json`, in `OVPN_STATE_DIR` next to `auth-throttle.json`. Mode 0600, written the way `auth-throttle.json` is (temporary file, sync, rename, directory sync), under 600 KB in the worst case.
- **Two new audit actions,** `alert.notify` (one per line sent, held source or failed send; actor `system`) and `alert.config` (one per switch or forgotten source; through the request).
- `main.go` `version` is `0.4.0` (was `0.3.1`).

Source tags below: `[C]` = code, by file name. `[M]` = measured (see Verification).

## What changed

### The three signals `[C] alerts.go`

| Signal | One event is | Line |
|---|---|---|
| `login-new-source` | a correct panel login from an address that is not known, not inside `--admin.allow-cidr` | `ovpn-admin: panel login from a new source <addr> (<n> known). Not you? Change BASIC_PASSWORD and read the audit trail.` (in mode `session-totp` the last sentence adds "re-enroll the second factor") |
| `sync-new-source` | a sync archive (PKI or CCD) handed to an address not known for that archive, measured on the response `http.ServeFile` wrote: complete, or part | `ovpn-admin: sync archive (PKI) served to a new source <addr> (<n> known). Not your slave? Change OVPN_MASTER_TOKEN; every client key was in it.` and the CCD and part variants |
| `config-download-burst` | the 11th different user whose configuration was rendered successfully within 15 minutes | `ovpn-admin: client configurations of 11 users downloaded within 15m0s from <addr>: <names>. ... rotate every user listed by /api/alerts/downloads?since=<time>, not only these.` |

- **Hooks.** Mode `basic`: the successful branch of the Basic middleware. Mode `session-totp`: where the session cookie is handed out, in the login and at the end of a first enrollment; a request that only presents a session is not a login, and a correct Basic header on a password-only path is not either. Signal 2: after each `http.ServeFile` in the two sync handlers. Signal 3: the successful branch of `userShowConfigHandler`. `[C] main.go, adminlogin.go, adminenroll.go`
- **Address.** `sessionSource(r, trustProxy)`: the last `X-Forwarded-For` value with `--admin.trust-proxy`, the TCP peer otherwise. IPv4 is the exact address, IPv6 its /64. Signal 1 never fires inside `--admin.allow-cidr`; signal 2 does.
- **Delivered means measured.** A HEAD, a 304, a status other than 200 or 206, or no byte written is nothing: no line, no record, nothing learned. A GET with status 200 and all `Content-Length` bytes written with no failed write is complete, and the only outcome that makes a source known. Everything else that wrote a byte (a `Range` request, a broken transfer, another method) is a part: the part line is sent and the source is not learned. The `sync.export` audit row is written as before for every request that passed the gate.
- **Storm rule** for signal 1 and for part deliveries of signal 2 (one state per archive): more than 5 events in 15 minutes send one storm line; further sources are held (cap 1024, then only counted) with one `alert.notify` record each; the storm clears at the first source that finds fewer than 6 events, whose line ends with the held count. A complete delivery is outside the storm rule and is announced at once; at most 32 such lines per archive wait for Telegram at once.
- **Signal 3** counts different users in a 15 minute window, fires when the count goes above 10, stays quiet until it has been at 10 or fewer, and then fires again. The line names all 11 users with the Basic password masked where a name holds it.
- **Known sources** are kept 1024 per list (oldest out first) and forgotten after 90 days unused.
- **A failed send** is retried twice (after 30 seconds and 5 minutes), then recorded as failed. A request is never blocked on Telegram.

### Four admin calls `[C] alerts.go, panelroutes.go`

For an authenticated admin only (each handler calls `auditEndpointGate`; a request that reaches one unproven gets 403 in either mode):

| Request | Does |
|---|---|
| `GET /api/alerts` | per signal: switch, known sources (signal 2: per archive), storm or active flag; for signal 3 the names in the window and their count. A view, not a list to rotate from. |
| `POST /api/alerts/signal` with `name`, `enabled=true\|false` | switches a signal. Announced on Telegram; one `alert.config` record. Switching to the state it already has changes nothing. Switching signal 3 off empties its window. |
| `POST /api/alerts/baseline` with `name`, `source=<address>\|all` | forgets one known source or all (signals 1 and 2). Signal 3 is a 400. |
| `GET /api/alerts/downloads?since=<RFC 3339 time>` | **new in this release: the recovery read for signal 3.** Lists the users downloaded since that time, or answers `complete: false` with a sentence saying why. |

### `GET /api/alerts/downloads`: what it can and cannot tell you

- It is for an authenticated admin only, and each answered call writes one `audit.read` record.
- **It lists from the alerts' own state file, not from the audit trail.** So it covers only the 15 minutes before the newest download and fewer than 256 users.
- **`complete: false` means no list: rotate every user.**
- **After a hard stop of the panel** (a kill, a crash, power loss, a restart that waited more than 10 seconds for a request) the read gives no list for a time before the restart. A clean stop loses nothing.
- **A run of a release without signal 3 between two runs of this one** (a downgrade and back) records no download and leaves a span the read cannot see. Rotate every user after a downgrade and back.
- **A read across a run on a state disk that was full or read-only** can answer `complete` without the names downloaded in that run. Rotate every user after such a run.
- A clock set forward ends in no list; a clock set back while the panel records can stamp a download before a `since` taken earlier.
- `GET /api/audit/admin` is unchanged and still has no filter.

### What did not change

- No existing endpoint, flag, default, login, address plan or data format changed. The `sync.export` row still says "served to the caller" for a HEAD; that is a fault of the trail itself and its fix is a separate decision (Q1 in the design's `HISTORY.md`), not part of this release.
- The six existing Telegram senders are untouched. The first-enrollment and recovery-code lines are still sent; from a new source the operator gets that line and the login line.
- The archive handlers copy through a buffer (the counting writer), so the kernel's file-to-socket shortcut is no longer used for the two sync downloads.

## Upgrade notes

Full steps: [UPGRADING.md](UPGRADING.md#v031--v040).

- **Rebuild the `ovpn-admin` image and restart the panel.** The `openvpn` container is not touched, so no tunnel drops.
- **You will see lines once:** the first panel login after the upgrade (nothing is known yet), and two lines (PKI and CCD) for each slave's first sync cycle. That is the state filling.
- **The way back** is a rebuild from `v0.3.1`; the older panel ignores `alerts-state.json`. See the downgrade-and-back rule above.

## Known limitations

- **Signal 1 limits.** (a) Behind a proxy without `--admin.trust-proxy` every client is the proxy address: it fires once and never again. (b) With `--admin.trust-proxy` and a proxy that does not overwrite `X-Forwarded-For`, a client can name a known address. (c) An attacker behind the same NAT or proxy as the operator has a known address. In mode `session-totp` also (d) a stolen cookie used from another address is not a login, and (e) a correct password sent to a password-only path is not either.
- **Signal 3 is a tripwire for a bulk copy,** not a guarantee: a reader who stays at 10 users per 15 minutes is never seen, and while the count stays above 10 no second line is sent.
- **Complete means the panel handed every byte to its own HTTP server.** It does not prove the far end kept them; that errs on the side of "served".
- **The state is per panel.** A slave has its own file and switches.
- **No panel page.** The four calls are the whole interface in this release.
- **The alerts file is only as good as its disk.** A failed save is logged at most once a minute and changes no answer but that of the signal 3 read.
- **Two known slow or flaky tests, unchanged:** `TestBanScriptUserNameEdges` can hang under heavy load and `TestBanGateWatcherSweepsAtStart` is a known teardown flake. Neither occurred in the runs below.

## Verification

Measured on the local branch, `linux/amd64`, `golang:1.26-bookworm` (the suite needs `bash`), `go test -v -count=1 ./...`:

- **Baseline on `e26a71b` with none of this change:** `ok ovpn-admin 423.706s`; top level 762 PASS, 27 SKIP, 0 FAIL; subtests 502 PASS, 7 SKIP, 0 FAIL; `ovpn-admin/third_party/qr/gf256` ok.
- **With this change:** `ok ovpn-admin 537.753s`; top level **799 PASS, 27 SKIP, 0 FAIL**; subtests **541 PASS, 7 SKIP, 0 FAIL**; `qr/gf256` ok. Delta: +37 top-level and +39 subtest passes (all new), no skip or failure added.
- **New tests:** 37 top-level `TestAlerts*` functions in `alerts_*_test.go`, covering T1 to T26 of the design, every case (a) to (z) of T26, and extra tests for the 90 day rule, the delivery classifier and the counting writer. They also pass with `-race` (no data race reported).
- **Mutation check.** 30 single-line changes to `alerts.go` (a refresh that lowers a time, a load that drops old names, a part that teaches the list, a held source learned, a stop that always writes clean, a cut before the mask, and so on) were each run against the new tests: all 30 fail at least one test. Three survived the first pass and each got a test: the refresh that lowers a time in memory, the 90 day rule, and the result of a held record.
- **`go vet ./...`:** exit 0, no output. **`gofmt -l .`:** lists only `third_party/openvpn-user/src/commands.go`, which it lists on `e26a71b` too.
- `TestNoRemoteResetExists` lists the four new paths; nothing else in it changed.
- **Not measured:** the real Telegram API (the sender is tested against a recording stub), a built image, the scan workflow, and `arm64`.
