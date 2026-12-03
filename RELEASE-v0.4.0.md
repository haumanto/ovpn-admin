# ovpn-admin v0.4.0 release notes

**Status: released as `v0.4.0`.** The release candidate was `wt/v040-release` at `1a3a49f`; the tag carries this note's own commit. The alerts work is built on `e26a71bb2803b2b2eebc015947601813e3c45205` (master after `v0.3.1`) from the design in `alerts-design/SPEC.md` (sha256 `a4c729a2b1a48bfac7d0581faa695fa3545e54698b3291ced090ae21ca646082`); the two ban fixes are merged in on top. Publishing a release does not upgrade any server; every upgrade step in [UPGRADING.md](UPGRADING.md#v031--v040) is yours to run. **The release gate is cleared by the owner's word of 2026-12-03.** The rehash design's O9 hold is untouched by this release and still stands for that work, which is not in it.

**This is a feature release: three anomaly alerts, four admin API calls, and two ban fixes.** Each alert is one plain-text Telegram line, sent once and then quiet. Nothing is locked, banned, blocked or delayed by them.

**Both images change.** The alerts are in the `ovpn-admin` image; the ban fixes are in `setup/ovpn-ban.sh`, which ships in the `openvpn` image. Both containers must be restarted. Restarting `openvpn` ends live VPN sessions. See [UPGRADING.md](UPGRADING.md#v031--v040), step 3.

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

- **Rebuild both images and restart both containers.** `ovpn-admin` carries the alerts, `openvpn` carries the ban fixes. **Restarting `openvpn` ends live VPN sessions.** Restart the panel first (no tunnels drop), then openvpn in a quiet moment.
- **Bans survive the openvpn restart.** The jail start action used to run `teardown` then `setup`: a start or an in-place action restart removed every live DROP rule and put it back, so permanent bans were unenforced for a moment and could be lost outright if the second half failed. It now keeps what is in force and adds only what is missing. An administrator's removal is still a removal.
- **A second ban fix, in the self-test.** `--selftest` used to report a ban as missing when the firewall could not be read at all. It now says the firewall could not be read, and distinguishes that from a jump that is genuinely absent. Nothing is removed on either.
- **You will see lines once:** the first panel login after the upgrade (nothing is known yet), and two lines (PKI and CCD) for each slave's first sync cycle. That is the state filling.
- **The way back** is a rebuild from `v0.3.1`; the older panel ignores `alerts-state.json`. See the downgrade-and-back rule above.

## Known limitations

- **Signal 1 limits.** (a) Behind a proxy without `--admin.trust-proxy` every client is the proxy address: it fires once and never again. (b) With `--admin.trust-proxy` and a proxy that does not overwrite `X-Forwarded-For`, a client can name a known address. (c) An attacker behind the same NAT or proxy as the operator has a known address. In mode `session-totp` also (d) a stolen cookie used from another address is not a login, and (e) a correct password sent to a password-only path is not either.
- **Signal 3 is a tripwire for a bulk copy,** not a guarantee: a reader who stays at 10 users per 15 minutes is never seen, and while the count stays above 10 no second line is sent.
- **Complete means the panel handed every byte to its own HTTP server.** It does not prove the far end kept them; that errs on the side of "served".
- **The state is per panel.** A slave has its own file and switches.
- **No panel page.** The four calls are the whole interface in this release.
- **The alerts file is only as good as its disk.** A failed save is logged at most once a minute and changes no answer but that of the signal 3 read.
- **A storm can be held open longer than it should by sources past the held cap.** The held set remembers 1024 sources; a source past that is only counted and not remembered as held (`alerts.go:796-804`). Because it is not in the held set, each of its further requests is treated as a fresh event and extends the window (`alerts.go:768-776`). While a storm is open no ordinary lines are sent for that signal, by design; so an address that keeps requesting past the cap can keep the storm open past the point where it would have cleared. What this costs: the "storm cleared, N held during" line is delayed and ordinary lines for that signal stay held while it lasts. What it does not cost: the storm line was already sent, the design says the audit trail has every held event, and nothing is silently dropped from the trail. The precondition is large (1024 sources already held). Fixing it needs a rule the design does not settle, so it is recorded here rather than changed.
- **Two known slow or flaky tests, unchanged:** `TestBanScriptUserNameEdges` can hang under heavy load and `TestBanGateWatcherSweepsAtStart` is a known teardown flake. Neither occurred in the runs below.

## Verification

Measured on this release, `linux/amd64`, `golang:1.26-bookworm` (the suite needs `bash`):

- **The alerts work alone, on `ab4cdbd`:** baseline on `e26a71b` `ok ovpn-admin 423.706s`, top level 762 PASS / 27 SKIP / 0 FAIL; with the alerts `ok ovpn-admin 537.753s`, top level **799 PASS / 27 SKIP / 0 FAIL**, subtests 541 PASS / 7 SKIP / 0 FAIL. Delta: +37 top-level and +39 subtest passes, all new, no skip or failure added. A separate conductor run of the same tree gave `ok ovpn-admin 546.648s`, exit 0, 0 FAIL.
- **The two ban lanes:** full suite on the merged ban tree `ok`, **1362 PASS lines / 34 SKIP / 0 FAIL**, verified twice (the builder's run and an independent conductor run of `-v ./...`, both 1362/34/0).
- **This release, both together:** `go vet ./...` exit 0; `go test -count=1 -timeout 30m ./...` gave **`ok ovpn-admin 276.827s`, 0 FAIL**, `qr/gf256` ok. Measured on the tagged tree, `66a2796`. An earlier run of the same code before the documentation commits (`c8a7d16`) gave `ok ovpn-admin 276.915s`, also 0 FAIL; the only difference between that commit and the tag is the wording of this note and of `UPGRADING.md`.
- **Two independent QA reviews, both report-only, both PASS:** the alerts build (`ab4cdbd`) read against the spec, S1-S9 and the Implementation Decisions all hold, the 899/900 boundary is right, 16 of 17 rule mutants killed; the merged ban tree (`16125c1`) with "SHIP", 49/51 assertions on the read-error path, the jump guard proven to bite by removing it, and 140 `--selftest` runs plus 138 overlapping action-starts on a real engine with 0 missing jumps or permanent rules across 7,417 samples.
- **New alert tests:** 37 top-level `TestAlerts*` functions covering T1 to T26, every case (a) to (z) of T26, the 90 day rule, the delivery classifier and the counting writer; they also pass with `-race`.
- **Mutation check:** 30 single-line changes to `alerts.go` were each run against the new tests and all 30 fail at least one test.
- **`go vet ./...`:** exit 0. **`gofmt -l .`:** lists only `third_party/openvpn-user/src/commands.go`, which it lists on `e26a71b` too.
- `TestNoRemoteResetExists` lists the four new paths; nothing else in it changed.
- **Not measured:** the real Telegram API (the sender is tested against a recording stub), a built image, the scan workflow, `arm64`, and the legacy iptables path for the ban fixes (the test host has no legacy tables).
- **A note on the suite length:** the full suite crossed Go's default 10-minute test timeout on a loaded machine. The alert tests add about 18 seconds, so they are not the cause; the ban tests are the slow part. Run it with `-timeout 30m`.
