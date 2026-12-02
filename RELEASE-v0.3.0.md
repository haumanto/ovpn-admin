# ovpn-admin v0.3.0 release notes

**Status: released.** Tag `v0.3.0` points at this commit. Nothing is deployed: publishing the release does not upgrade any server, and every upgrade step in [UPGRADING.md](UPGRADING.md#v021--v030) is yours to run.

This release has three parts:

1. **The panel operator can log in with a password and a TOTP code.** New, off by default.
2. **The enrolment page shows a QR code** for the operator's own authenticator app.
3. **Five fixes from a legacy-kernel report**, shipped in this same release.

**Nothing changes unless you ask for it, for the login.** The fixes change both images, so the upgrade is not panel-only. Restarting the `openvpn` container drops connected VPN tunnels. See `UPGRADING.md`.

Source tags below: `[C]` = code, by file name at commit `7fcf9ee`.

## What changed

### The panel login with a TOTP code (new, off by default)

- New flag `--admin.auth-mode` (env `OVPN_ADMIN_AUTH_MODE`): `basic` (default, the login of v0.2.1) or `session-totp` `[C] adminmode.go`.
- Settings for `session-totp` only: `--admin.session-idle` (default `30m`), `--admin.session-max` (default `12h`) and `--admin.allow-insecure-http` (default `false`). With mode `basic`, the panel refuses to start while one of them is changed from its default (`30m`, `12h`, `false`). A setting left at its default does not stop the start. The message names the setting to remove and says that changing the mode alone is not enough `[C] adminmode.go`.
- One login request carries the user name, the password and the code. A wrong user name, password or code gets the same message `[C] adminlogin.go`.
- A wrong password does not spend a good code. One code yields one session `[C] adminlogin.go, totp.go`.
- Sessions are held in memory. A restart ends every session. At most eight sessions are live `[C] adminsession.go`.
- The session cookie is `HttpOnly`, `SameSite=Strict`, with `Path` set to the base URL and no `Domain`. While `--admin.allow-insecure-http` is off it is also `Secure` and named `__Secure-ovpn-admin-session`. With the flag on it is named `ovpn-admin-session` `[C] adminsession.go`.
- Plain HTTP is refused with `426` unless the request counts as secure, or `--admin.allow-insecure-http` is set. The panel decides by the first rule that applies. (1) TLS: the panel has no TLS listener, so this never happens today. (2) With `--admin.trust-proxy` (the Compose default) and an `X-Forwarded-For` header, the request is secure only when the last `X-Forwarded-Proto` is `https`, whatever the peer. (3) Otherwise it is secure only when its TCP peer is loopback. So a real loopback client with no proxy headers gets `200` with the flag off. Through the published Compose port the peer is the bridge address, so the same request gets `426`. Reach the panel through an HTTPS proxy that sends the headers. Do not use `--admin.allow-insecure-http` to make a check pass: it is for a lab only `[C] adminsession.go, adminlogin.go`.
- Closed bootstrap: with no secret enrolled, the panel serves only the login page, the enrolment, `/ping` and the Basic Auth paths (`/metrics`, the sync endpoints). The log says so `[C] main.go, adminenroll.go`.
- Setup code: 128 random bits, printed once in the panel log. It is valid for 15 minutes or until an enrolment is written. A restart makes a new one. It is printed whatever `--log.level` is. It is not written to the audit trail, to Telegram or to any endpoint `[C] adminenroll.go, loglevel.go`.
- Enrolment: user name, password and setup code, then one code from the new app confirms it. Nothing is written until that code is right `[C] adminenroll.go`.
- Ten recovery codes, shown once. The panel stores their SHA-256 hashes, and each works once in place of the six-digit code `[C] adminenroll.go, totpstate.go`.
- Re-enrolment from a logged-in session needs the password and a current code or a recovery code. It ends every other session `[C] adminenroll.go`.
- Ceiling: on the tenth login with the right password and a wrong code, code checking stops for everyone: 15 minutes, then 1 hour, 4 hours and 24 hours for repeats. Recovery codes still work during a stop `[C] authguard.go`.
- Replay rule: after an enrolment and after every start, the codes of the 30-second step it happened in and of the next step are refused. A correct code can therefore get `401` for about a minute. Wait a minute and use the code the app shows then `[C] totp.go, totpstate.go`.
- Login locks are kept per mode. A lock earned in `session-totp` does not carry into `basic`. A lock earned by wrong Basic passwords still holds in `basic`, for the wait its `429` names in `Retry-After`. A source inside `--admin.allow-cidr` is never locked `[C] authguard.go`.
- A quiet `--log.level` cannot hide the setup code or a refusal at start. An unknown `--log.level` or `--log.format` is refused by name, with the valid values `[C] loglevel.go`.
- The secret is stored in `admin-totp.json` in the state directory, in clear, on purpose: the panel must compute the code from it `[C] totpstate.go`.

### The enrolment QR code is the operator's own enrolment

- The page shows a QR code next to the secret text and an "Open in the authenticator app" link. All three come from the same `otpauth://` string `[C] adminqr.go, adminloginpage.html`.
- It is an enrolment convenience for the panel login. It is not a VPN user's code. It is not a defence against a compromised browser or computer.
- Encoder: vendored `rsc.io/qr` v0.2.0 in `third_party/qr`, with its licence. `go.mod` and `go.sum` did not change, and nothing is fetched at runtime.

### The five legacy-kernel fixes

1. **Re-hash on old kernels (musl pin).** The `openvpn-user` builder stage is pinned to `golang:1.26-alpine3.23` (musl 1.2.5) in `Dockerfile.openvpn` and `Dockerfile.ovpn-admin`. The newer musl (1.2.6, Alpine 3.24) calls `pwritev2(RWF_NOAPPEND)`. An old libseccomp refuses that call with `EPERM`, and the re-hash failed with `disk I/O error: operation not permitted`. **The pin applies to the native amd64 build.** The arm64 image built on an amd64 host is a zig cross-build and does not get musl 1.2.5.
2. **Seccomp write check.** `scripts/seccomp-write-check.sh` checks, in a container under Docker's default seccomp profile, that writes to `users.db` and the re-hash work. It runs in the CI security-scan workflow against the `ovpn-admin` image, and it gates every run, pull requests included. A skip is not a pass. Nothing runs on your host, and the panel does not change.
3. **`--selftest` has 14 checks, not 11.** The new checks are `rehash_spool` (no re-hash spool entry older than five minutes), `rehash_drain` (the applier reports no failed drain) and `hash_cost` (no account holds a hash below bcrypt cost 12) `[C] selftest.go`. From the command line `rehash_drain` is WARN, because the applier runs in the panel process. The panel's scheduled run and `GET /api/selftest` read it.
4. **IPv6 notice.** The `openvpn` start log says plainly, with a `NOTICE` line, when IPv6 bans or the IPv6 panel fence are not enforced. The verdict does not change: with IPv6 on and no IPv6 ban chain, the container still stops unless `OVPN_BAN_IPV6_REQUIRED=false` `[C] setup/configure.sh`.
5. **Start line escalation.** The fail2ban start line prints the escalation list the ban engine enforces, and where it comes from (`OVPN_BAN_ESCALATION`, the legacy settings, or the built-in default). The list is asked of `ovpn-ban.sh escalation`, so the line cannot name a different list. The escalation rule itself is unchanged `[C] setup/configure.sh, setup/ovpn-ban.sh`.

### What did not change

- `basic` is the default, and it is the login of v0.2.1.
- The VPN user's one-time code in `openvpn-user` is still not supported. That is a different feature from the panel login.
- TLS is still the job of a reverse proxy. The panel has no TLS listener and is still published on `127.0.0.1:8080` in `docker-compose.yaml`.
- `docker-compose.yaml` does not pass the new variables. A compose file that is not edited runs in `basic`.

## Upgrade notes

Full steps, with the way back first: [UPGRADING.md](UPGRADING.md#v021--v030).

- **Both images change.** Rebuild `ovpn-admin` and `openvpn`, and start `openvpn` before `ovpn-admin`. Restarting `openvpn` drops every connected VPN tunnel. Do it in a quiet window.
- **To turn the login on under compose,** add `OVPN_ADMIN_AUTH_MODE: "session-totp"` to the `ovpn-admin` service and recreate that service. A plain restart does not read a changed environment.
- **The way back** is `basic`, with the session-only settings removed, and a recreate of `ovpn-admin`. It does not drop VPN tunnels.
- **Locked out, phone lost, no recovery code:** the way back as above. If a Basic Auth lock holds, wait for the `Retry-After` time or allow-list your own address with `--admin.allow-cidr`. The allow-list locks out every other source while it is set. Details in UPGRADING step 7.
- **After an enrolment or a restart,** wait a minute before the next login. The first code can be refused.
- **Back up `admin-totp.json` yourself.** `scripts/upgrade.sh` backs up `easyrsa_master`, `ccd_master` and `audit_master`, and not `state_master/`.
- **The self-test right after the upgrade** can show `hash_cost` as FAIL until each account with an old low-cost hash logs in once. See UPGRADING step 8.

## Known limitations

- **The panel login with TOTP has not been tested with a phone app, a browser or a reverse proxy.** QA's live probes used loopback HTTP, a synthetic operator and a built panel binary. Telegram was a local stub only.
- **The EPERM / `pwritev2` failure was not reproduced on the conductor's host** (modern libseccomp). The evidence that the pin helps is the reporting operator's own controlled before and after: 0 of 15 re-hashes succeeded, then 15 of 15.
- **arm64 does not get musl 1.2.5** through the zig cross-build. amd64 does. Do not read the pin as covering both architectures.
- **`TestBanScriptUserNameEdges` can hang under heavy load.** It is a named-pipe test. It needs `bash` and `python3`, and it failed in a container without them. The conductor's reference run dated 24 November shows the same 10-minute panic, and the test passes when run alone. It is pre-existing: v0.3.0 does not cause it, and it does not fix it.
- **Transport coverage of the test suite is narrow.** The tests cover `tcp` and `tcp4` only. Not covered: `udp4`, `udp6`, IPv6 outer connections and VPN traffic through a published host port.
- **`duplicate-cn` is untested.** The kernel refuses a second session of one user on one fixed address (`Address in use (-98)`, from a DCO netlink error on the test host).
- **Replay wait.** A correct code can return `401` for about a minute after an enrolment or a start.
- **The allow-list recovery is blunt.** `--admin.allow-cidr` locks out every other source while it is set.
- **The secret is stored in clear** in `admin-totp.json`. Anyone who can read that file, including a backup of `state_master/`, holds the second factor.
- **Sessions do not survive a restart,** by design.
- **`docker-compose.yaml` does not pass the new variables.** Operators add them by hand.
- **The nginx example's header** says the Basic Auth check stays in `ovpn-admin`. Under `session-totp` the web UI uses the login page instead. The file is not edited in this release; see [docs/hardening](docs/hardening/README.md).
- **The binary version** is `0.3.0` (`--version` and the `--selftest` header, verified by QA on a built binary).

## Verification

**By the conductor:** the five fixes were checked commit by commit. For each commit, every line it adds was found in the tree at `7fcf9ee`. The combined suite was green before the docs commit: `ok ovpn-admin 312.613s` in a throwaway merge worktree, and `ok third_party/qr/gf256 0.044s`.

**By QA, on `7fcf9ee`:**

- Lock recovery (the fix for the release gate's F1): five wrong codes with the right password gave `401`, and the next request gave `429` with `Retry-After=900`. After a restart in `basic` with the same state, the same source got `200` with correct Basic credentials. A lock earned by wrong Basic passwords still held with its `Retry-After`.
- Version: `--version` and the `--selftest` header print `0.3.0` from a built binary.
- Startup refusal: `session-totp` settings in `basic` refuse the start, and the message names the setting to remove and says the mode change alone is not enough. QA quoted the full text in its report. The refusal happens before any listener opens.
- Logging: a quiet `--log.level` still shows the setup code and the closed-panel notice. Unknown `--log.level` and `--log.format` values exit `1` and name the value.
- Full Go sweep: exit 0, top level 763 PASS, 8 SKIP, 0 FAIL. Main package `ok 682.761s`. QA notes that a known teardown flake, `TestBanGateWatcherSweepsAtStart`, passed once in its run and that no stability claim is made.
- The changed `openvpn` image was built by QA and its `--selftest` counted 14 checks.

**By the editor, for this documentation commit:** every flag, default, environment name, path, count and file name in the new text was read against the code at `7fcf9ee`. The internal links were checked by script. No `.go` file changed in this commit (`git diff --name-only 7fcf9ee..HEAD -- '*.go'` is empty in the commit). The editor ran no test suite, built no image and made no live login.

No `.go` file changed in this documentation commit.
