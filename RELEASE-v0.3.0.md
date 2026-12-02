# ovpn-admin v0.3.0 release notes

**Status: not tagged, not published, not ready to publish.** Local branch `wt/v050-totp`, commit on top of `e1ed273`. This file covers the **panel login with TOTP** only. The fixes from the legacy-kernel report are **not in this commit** (see Known limitations). The version string in `main.go` still reads `0.2.1` at this commit, so it must be bumped before any tag.

**Nothing changes unless you ask for it.** The new login is off by default (`--admin.auth-mode=basic`). Upgrading is a version bump plus an optional compose edit. See `UPGRADING.md`.

Source tags below: `[C]` = code, file and line at `e1ed273`.

## What changed

### The panel operator can log in with a password and a TOTP code (new, off by default)

- New flag `--admin.auth-mode` (env `OVPN_ADMIN_AUTH_MODE`): `basic` (default, HTTP Basic Auth, as before) or `session-totp` `[C] adminmode.go:39`.
- Settings for `session-totp` only: `--admin.session-idle` (default `30m`), `--admin.session-max` (default `12h`) and `--admin.allow-insecure-http` (default `false`). They are refused at start when the mode is `basic` and they were changed `[C] adminmode.go:40-42, 49-66`.
- One login request carries the user name, the password and the code. A wrong user name, password or code gets the same message `[C] adminlogin.go:53-58, 289-359`.
- The session is server-side and held in memory. A restart ends every session. At most eight sessions are live `[C] adminsession.go:1-13, 29`.
- The session cookie is `HttpOnly` and `SameSite=Strict`, with `Path` set to the base URL. While `--admin.allow-insecure-http` is off it is also `Secure` and named `__Secure-ovpn-admin-session` `[C] adminsession.go:179-193`.
- Plain HTTP is refused with `426` unless `--admin.allow-insecure-http` is set `[C] adminsession.go:228-262`, `adminlogin.go:174-177`.
- Closed bootstrap: with no secret enrolled the panel serves only the login page, the enrolment and the password-only paths. The log says so `[C] main.go:658-662`, `adminlogin.go:205-220`.
- One-time setup code: 128 random bits, printed once in the panel's log, valid 15 minutes or until an enrolment is written. A restart makes a new one. It is not written to the audit trail, Telegram or any endpoint `[C] adminenroll.go:10-15, 161-179`.
- Enrolment: user name, password and setup code, then a ticket, then one code from the new app to confirm. Nothing is written until that code is right `[C] adminenroll.go:17-25`.
- Enrolment page: a QR code, the secret as text, and an "Open in the authenticator app" link. The QR code is a PNG data URL made on the server from the same `otpauth://` string as the link `[C] adminqr.go:1-27`, `adminloginpage.html:88-91`. The QR code is an enrolment convenience. It is not a VPN user's code and not a defence against a compromised browser.
- Ten recovery codes, shown once, stored as SHA-256 hashes, each usable once in place of the six-digit code `[C] adminenroll.go:32-35, 75-76`.
- Re-enrolment from a logged-in session needs the password and a current code or a recovery code, and ends every other session `[C] adminenroll.go:19-20, 25`.
- Ceiling: on the tenth login with the right password and a wrong code, code checking stops for everyone for 15 minutes, then 1 hour, 4 hours and 24 hours for repeats. Recovery codes still work during a stop `[C] authguard.go:61-79`, `adminlogin.go:278-282`.
- Audit lines for enrolment, login, logout, recovery use and refused plain HTTP `[C] adminaudit.go:1-20`, `auditlog.go:104`.
- Secret storage: `admin-totp.json` in the state directory, with the secret in clear, on purpose, because the server computes the code from it `[C] totpstate.go:3-14, 59`.

Dependencies: `third_party/qr` is the vendored `rsc.io/qr` v0.2.0 with its licence. `go.mod` and `go.sum` did not change since v0.2.1 (checked against `996982b`). Nothing is fetched at runtime.

### What did not change

- `basic` is the default, and its code path is the one of v0.2.1 `[C] adminlogin.go:5-8, 103-108` (`buildPanelAuthChain`).
- The VPN user's one-time code in `openvpn-user` is still not supported.
- TLS is still the job of a reverse proxy. The panel has no TLS listener and is still published on `127.0.0.1:8080` in `docker-compose.yaml`.
- The `openvpn` image inputs (`Dockerfile.openvpn`, `setup/`, `scripts/`, `build.sh`) did not change since v0.2.1.
- The compose files do not pass the new variables. A compose file that is not edited runs in `basic`.

## Upgrade notes

Full steps, with the way back first: [UPGRADING.md](UPGRADING.md#v021--v030).

- A version bump and an optional compose edit. No address plan change, no config rewrite, no data format change in `easyrsa_master`, `ccd_master` or `audit_master`.
- To turn the new login on under compose, add `OVPN_ADMIN_AUTH_MODE: "session-totp"` to the `ovpn-admin` service and recreate it. A plain restart does not read a changed environment.
- The way back is `OVPN_ADMIN_AUTH_MODE=basic` and a recreate of `ovpn-admin`.
- `scripts/upgrade.sh` backs up `easyrsa_master`, `ccd_master` and `audit_master`, not `state_master/`. Back up `admin-totp.json` yourself once you use `session-totp`.

## Known limitations

- **The panel login with TOTP was not run against a live stack for this release.** Verified by the Go suite and by reading the code at `e1ed273`. No phone was enrolled, no browser login was made, no nginx proxy was run and no Telegram message was sent.
- **The legacy-kernel fixes are not in this commit.** The pin of the openvpn-user builder to Alpine 3.23, the seccomp write check, the `--selftest` rehash checks, the IPv6 ban notice and the start line's escalation are not in the tree. This file will be extended when they are merged.
- **`--selftest` keeps its checks as they are at this commit.** Nothing in this release adds a check.
- **The state file holds the TOTP secret in clear.** Anyone who can read `admin-totp.json`, including a backup of `state_master/`, holds the second factor. The VPN container mounts the same state directory under compose.
- **A lost phone with no recovery code has no remote way back.** The way back is `basic` and a restart. Re-enrolment after that needs the host, to delete `admin-totp.json`.
- **Sessions do not survive a restart** by design.
- **The test suite's named-pipe case, `TestBanScriptUserNameEdges`, is a host-sensitive test.** It needs `bash` and `python3`, and it failed in a container without them. It was not changed by this release (`bans_test.go` and `bans.go` are unchanged since v0.2.1). It was not seen to hang in the run recorded below.
- **Transport coverage of the measurement is narrow, as in v0.2.1.** Nothing in this release measures new transports. Not covered: `tcp`/`tcp4` listeners, `udp4`/`udp6`, IPv6 outer connections, and traffic through a published host port.
- **`duplicate-cn` is not tested.** The kernel path refused a second session of one user with `Address in use (-98)` on the test host (see [RELEASE-v0.2.1.md](RELEASE-v0.2.1.md#known-limitations)).

## Verification

Run on a copy of commit `e1ed273`, exported with `git archive`, in `golang:1.26-alpine` (`go1.26.11`), with `python3` installed in the container.

- `go vet .`: exit 0, no output.
- `go test -count=1 -timeout 1500s -skip TestBanScriptUserNameEdges .`: `ok  ovpn-admin  125.062s`, exit 0, no `--- FAIL` line.
- `go test -run '^TestBanScriptUserNameEdges$' -v .` with `bash` and `python3` present: exit 0.
- An earlier run without `python3` had 10 failures, all `exec: "python3": executable file not found`. They were a container setup problem, not code, and did not appear after `python3` was installed.

Documentation checks, done by hand against the source at `e1ed273`:

- Each flag, default, env name and line reference in the new text was read from the code.
- The internal links (`#panel-login-with-totp`, `#v021--v030`, `../../README.md#panel-login-with-totp`, `RELEASE-v0.3.0.md`) point at headings or files that exist in this commit.
- `docs/hardening/nginx-ovpn-admin.conf.example` was checked and not edited. It sets `X-Forwarded-For` and `X-Forwarded-Proto`, and it contains no line that hides, rewrites or strips `Set-Cookie` or `Cookie`.

No `.go` file changed in this commit: `git diff --name-only e1ed273..HEAD -- '*.go'` is empty.
