# Hardening guide for an internet-exposed ovpn-admin

This guide is for the operator of a Docker Compose deployment of ovpn-admin v0.1.11 that is reachable from the internet. It tells you what the application already protects, what you must put around it, and the exact steps to do that. Everything referenced here is in this directory:

| File | Purpose |
|---|---|
| [nginx-ovpn-admin.conf.example](nginx-ovpn-admin.conf.example) | TLS, HSTS, rate limit and access log for the admin panel |
| [fail2ban/filter.d/ovpn-admin-audit.conf](fail2ban/filter.d/ovpn-admin-audit.conf) | detects wrong VPN passwords in the audit log |
| [fail2ban/filter.d/ovpn-admin-http-401.conf](fail2ban/filter.d/ovpn-admin-http-401.conf) | detects wrong admin-panel credentials in the nginx log |
| [fail2ban/jail.d/ovpn-admin.local.example](fail2ban/jail.d/ovpn-admin.local.example) | two jails (5 failures in 10 minutes, ban for 1 hour) |
| [fail2ban/testdata/](fail2ban/testdata/README.md) | log samples to test the filters with `fail2ban-regex` |

## Threat model

Two things face the internet:

1. **The OpenVPN port** (7777 in `docker-compose.yaml`). A client needs a valid certificate from your CA to get past the TLS handshake (`verify-client-cert require`). With `OVPN_PASSWD_AUTH=true` it also needs the right user name and password.
2. **The admin panel** (HTTP on 8080, which controls certificates, users and routes). Whoever logs in can issue VPN access and read who connected from where.

What an attacker can try:

| Attack | Where it hits | Who stops it |
|---|---|---|
| Guess the admin password | admin panel | Basic Auth in ovpn-admin; nginx rate limit slows it; fail2ban bans the source address |
| Sniff the admin password | network path to the panel | TLS in nginx (the app speaks plain HTTP; compose publishes port 8080 on `127.0.0.1` only, `docker-compose.yaml:120`) |
| Reach the panel without the proxy | port 8080 | compose publishes it on `127.0.0.1` only; keep it closed in your firewall |
| Reach the panel from inside the tunnel | port 8080 | the openvpn container drops TCP to the panel port (`OVPN_LISTEN_PORT`, 8080) arriving on `tun+`, for IPv4 and IPv6 (iptables and ip6tables, `INPUT`, `setup/configure.sh:845, 875-894`); `configure.sh` checks the rule right before OpenVPN starts and stops the container when it is missing (`setup/configure.sh:1418-1466`) |
| Use a connected VPN client to reach the VPN host and the LAN behind it | the host and its LAN | Nothing. This is accepted for now (see Limits). Default-deny forwarding is deferred, not cancelled |
| Guess a VPN password with a stolen or leaked client certificate | OpenVPN | the ban engine in the openvpn container (on by default) counts `AUTH_FAILED` lines in `openvpn.log`; optionally a host jail on `audit.tsv` |
| Scan the VPN port, connect without a certificate | OpenVPN | the TLS handshake fails; OpenVPN logs it, the audit log does **not** (see Limits) |
| Flood the panel with requests | nginx, ovpn-admin | nginx `limit_req` answers 429 per client address |
| Click-jack or content-sniff the panel | browser | security headers set by ovpn-admin; HSTS set by nginx |

### What the application does itself

* Refuses to start without `BASIC_USERNAME` and `BASIC_PASSWORD` (compose). `OVPN_MASTER_TOKEN` is optional: without it the sync is off and the PKI and CCD download endpoints answer 403 (`docker-compose.yaml`, `main.go`: `validateSyncTokenConfig`, `syncTokenMatches`). It compares credentials in constant time (`main.go:985-986`).
* With `--admin.auth-mode=session-totp` the web UI and the API use a login page with a password and a six-digit code, and a session cookie, instead of Basic Auth. Basic Auth then covers `/metrics` and the sync endpoints only. Details: [README, Security](../../README.md#security). The way back: [RELEASE-v0.3.0.md](../../RELEASE-v0.3.0.md).
* Listens on port 8080 on all interfaces of the `openvpn` container's network namespace, because `--listen.host` is empty by default (`main.go:71`, `main.go:900`). Compose publishes it on the host only as `127.0.0.1:8080` (`docker-compose.yaml:120`). It is not bound to loopback inside the container, so the tunnel fence (see the threat model) is what keeps VPN clients off the panel.
* Writes `auth failed remote=<address> path=<path>` (warn level) when a request carries wrong credentials (`main.go:993`). Behind a proxy `remote` is the proxy address, so this line is for detection, not for banning.
* Sets `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, and `Cache-Control: no-store` on `/api/` answers (`main.go:1019-1024`).
* Writes one audit line per connect, disconnect and password check (`auth_ok`, `auth_fail`), with the real client address. Passwords are never passed to the audit helper or written (`setup/audit.sh:9`, `setup/auth.sh:28`).

### What is delegated

| To nginx | To fail2ban (host jails) |
|---|---|
| TLS and certificates | Banning addresses that fail logins repeatedly |
| HSTS | Firewall rules (`iptables`) for the ban |
| Per-client rate limit (HTTP 429) | |
| The access log that records failed logins with the real client address | |

ovpn-admin does not ban by itself. The ban engine runs in the `openvpn` container (see below). The master's **Banned IPs** tab offers manual ban and unban through `POST /api/ban/manual` and `POST /api/unban` (`panelroutes.go:41-42`). Without nginx, the ban engine and the host jails, an attacker can guess passwords with no rate limit and no ban.

## Install

Assumptions: a Linux host with Docker Compose, the repository checked out at `/opt/ovpn-admin` (change the paths if yours differs), nginx and fail2ban installed from your distribution (fail2ban 1.x; the files were tested with fail2ban 1.1.0 and nginx 1.30), a DNS name for the panel and a TLS certificate for it.

### 1. Start ovpn-admin

```bash
cd /opt/ovpn-admin
export BASIC_USERNAME=admin
export BASIC_PASSWORD="$(openssl rand -base64 24)"   # store it in your password manager
# optional, only for a slave: setting OVPN_MASTER_TOKEN turns the master/slave sync on
# export OVPN_MASTER_TOKEN="$(openssl rand -hex 32)"
./start.sh
```

Check: `ss -ltn | grep -E ':(8080|7777)\b'` shows `127.0.0.1:8080` and the VPN port on all interfaces, and `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/` prints `401`.

### 2. Put nginx in front

```bash
sudo cp /opt/ovpn-admin/docs/hardening/nginx-ovpn-admin.conf.example /etc/nginx/conf.d/ovpn-admin.conf
sudoedit /etc/nginx/conf.d/ovpn-admin.conf   # server_name (twice), ssl_certificate, ssl_certificate_key
sudo nginx -t && sudo systemctl reload nginx
```

Check from another machine:

```bash
curl -sI https://admin.example.com/ | grep -i -E '^(HTTP|strict-transport)'   # 401 and the HSTS header
curl -sI http://admin.example.com/ | head -1                                   # 301 to https
```

The access log `/var/log/nginx/ovpn-admin.access.log` now has lines like

```
203.0.113.50 - - [17/Nov/2026:09:19:06 +0000] "GET / HTTP/2.0" 401 179 "-" "Mozilla/5.0" auth=0
198.51.100.23 - - [17/Nov/2026:09:19:06 +0000] "GET /api/users HTTP/2.0" 401 179 "-" "curl/8.23.0" auth=1
```

`auth=0` is the normal browser challenge before the login prompt; `auth=1` means credentials were sent and were wrong. Only `auth=1` counts for fail2ban.

Notes on the nginx file:

* The rate limit is 10 requests per second per address with a burst of 30. The web UI loads a handful of files per page, so normal use stays far below it; lower `rate` if you want it tighter.
* If nginx itself is behind another proxy or CDN, `$remote_addr` is that proxy. Restore the client address first (`set_real_ip_from` plus `real_ip_header`) or fail2ban will ban your proxy.
* The upstream is `127.0.0.1:8080`. If nginx runs in a container, point it at an address that container can reach and keep 8080 closed to everything else.

### Session-totp and the reverse proxy

Only needed with `--admin.auth-mode=session-totp`. The proxy still terminates TLS, and nothing about that changes. Four things must stay true:

* **Forward the two headers the panel reads.** With `--admin.trust-proxy` (compose sets it to `true`) the panel takes the client address from the last `X-Forwarded-For` and decides whether a request is secure from the last `X-Forwarded-Proto`. The example sets both: `proxy_set_header X-Forwarded-For $remote_addr;` and `proxy_set_header X-Forwarded-Proto $scheme;`. Keep them. If the proxy does not send `X-Forwarded-Proto: https`, the panel refuses the login with `426`, even though the browser used HTTPS.
* **Do not strip or rewrite the session cookie.** On login the panel sends `Set-Cookie`, and the browser sends the cookie back in `Cookie`. The example does not hide `Set-Cookie`, does not rewrite it (`proxy_cookie_path`, `proxy_cookie_domain`) and does not change `Cookie`. Keep it that way. If you add such a line, test a login in a browser after the change.
* **Know the cookie.** It is `HttpOnly` and `SameSite=Strict`, its `Path` is the panel's base URL, and it has no `Domain`. While `--admin.allow-insecure-http` is off it is also `Secure` and named `__Secure-ovpn-admin-session`. With the flag on, it is neither, and it is named `ovpn-admin-session`.
* **Do not use `--admin.allow-insecure-http` behind a proxy that already does TLS.** The flag turns off two things together: the transport rule (the panel accepts the login and the session over plain HTTP from any address) and the cookie's `Secure` attribute and `__Secure-` name. It exists for a lab only.

### 3. Install the fail2ban filters and jails

```bash
sudo cp /opt/ovpn-admin/docs/hardening/fail2ban/filter.d/ovpn-admin-*.conf /etc/fail2ban/filter.d/
sudo cp /opt/ovpn-admin/docs/hardening/fail2ban/jail.d/ovpn-admin.local.example /etc/fail2ban/jail.d/ovpn-admin.local
sudoedit /etc/fail2ban/jail.d/ovpn-admin.local   # the two logpath lines, ignoreip, and the VPN port
```

Test the filters against your real logs before enabling anything:

```bash
sudo fail2ban-regex /opt/ovpn-admin/audit_master/audit.tsv ovpn-admin-audit
sudo fail2ban-regex /var/log/nginx/ovpn-admin.access.log ovpn-admin-http-401
```

`Lines: N lines, 0 ignored, M matched` must show M equal to the number of failed logins in the file (zero is fine on a fresh install). Then:

```bash
sudo fail2ban-client -t                      # configuration test, prints "OK: configuration test is successful"
sudo systemctl restart fail2ban              # or: sudo fail2ban-client reload
sudo fail2ban-client status ovpn-admin-audit
sudo fail2ban-client status ovpn-admin-http-401
```

To lift a ban: `sudo fail2ban-client set ovpn-admin-audit unbanip 198.51.100.23`.

### Why the VPN jail uses `DOCKER-USER`

Docker publishes the VPN port with NAT rules that take the traffic before the host's `INPUT` chain, so fail2ban's default action (a rule in `INPUT`) would have no effect. The jail bans in the `DOCKER-USER` chain, which Docker evaluates first for published ports. There the packet already has its container address, so the rule matches the container port (`1194`), not the published port `7777`. The jail file explains this next to the setting. If you use UDP, set `protocol = udp`.

### 4. Check that the audit log shows real addresses

Before relying on the VPN jail, make one failed login from outside and read the log:

```bash
sudo tail -n 3 /opt/ovpn-admin/audit_master/audit.tsv
```

The fourth column must be the client's public address. If it shows a Docker address (for example `172.20.0.1`), the container does not see real addresses (this can happen with IPv6 through Docker's userland proxy); banning would then block the gateway for everyone. Add the Docker subnet to `ignoreip` and fix the address path first, or leave the VPN jail disabled.

### 5. Keep the logs from growing

Nothing rotates the audit file. A `copytruncate` rule keeps it small; fail2ban follows truncation:

```
/opt/ovpn-admin/audit_master/audit.tsv {
    weekly
    rotate 8
    copytruncate
    missingok
    notifempty
    compress
}
```

(save as `/etc/logrotate.d/ovpn-admin-audit`). Debian and Ubuntu already rotate `/var/log/nginx/*.log`.

## The ban engine inside the OpenVPN container

The openvpn container runs its own fail2ban (jail `ovpn-admin`). It reads `openvpn.log`, bans a source address after `OVPN_BAN_MAXRETRY` failed logins (`AUTH_FAILED`) or revoked-certificate attempts within `OVPN_BAN_FINDTIME` seconds for `OVPN_BAN_BANTIME` seconds, and lists active bans in `bans.tsv` in the audit directory. The Nth ban of the same address is permanent, by default the fourth (`OVPN_BAN_ESCALATION`; see "Permanent bans, manual bans and Telegram"). `bans.tsv` is a view of the bans in force for the UI, not persisted state: it is emptied at every start. Bans live in the `OVPN_BAN` (iptables, IPv4) and `OVPN_BAN6` (ip6tables, IPv6) chains. A restart does not keep temporary bans: the engine starts empty and derives them again from the current `openvpn.log`, see "Restart behaviour". Permanent bans come back at a restart. It is independent of the host-level jails above. All variables are set in `docker-compose.yaml` and `docker-compose-slave.yaml`; every value is validated at start, and a bad value stops the container with a message instead of running half-configured.

| Variable | Default | Meaning |
|---|---|---|
| `OVPN_BAN_ENABLED` | `true` | `false` switches the engine off (and the checks below with it) |
| `OVPN_BAN_REQUIRED` | `true` | `true`: the container stops when fail2ban cannot start (`setup/configure.sh:52, 1315-1319`). `false`: OpenVPN runs without bans and logs an error. `docker-compose-slave.yaml` still defaults to `false` |
| `OVPN_BAN_IGNOREIP` | `127.0.0.0/8 ::1 172.20.0.0/24` | never banned: loopback and the compose bridge subnet only (`docker-compose.yaml:84`, `setup/configure.sh:89`). `docker-compose-slave.yaml` still has the old list with private ranges (`docker-compose-slave.yaml:67`) |
| `OVPN_BAN_REPEAT_COUNT` | empty | the earlier setting: the Nth ban of the same address is permanent; `1` makes every ban permanent. Used only when `OVPN_BAN_ESCALATION` is empty and this or `OVPN_BAN_BANTIME` is set. Otherwise `OVPN_BAN_ESCALATION` decides, by default 10 minutes, 1 hour, 24 hours, then permanent (`setup/configure.sh:55-61`). `docker-compose-slave.yaml` still defaults to `2` (`docker-compose-slave.yaml:62`) |
| `OVPN_BAN_IPV6_REQUIRED` | `true` | see "IPv6 fails closed" |
| `OVPN_SERVER_PORT` | `1194` | OpenVPN listener port inside the container; the single source for `openvpn --port`, the ban jumps and the right side of the compose `ports` mapping |
| `OVPN_PROTO` | `tcp` | OpenVPN `--proto`; decides the transport of the ban jumps and whether IPv6 is on |
| `OVPN_BAN_PORT` | unset | optional assertion only, see "The enforced port is derived" |
| `OVPN_LOG_MAX_BYTES`, `OVPN_LOG_KEEP`, `OVPN_LOG_ROTATE_INTERVAL` | `10485760`, `3`, `60` | log rotation, see "Log rotation" |

### IPv6 fails closed

IPv6 is on when `OVPN_PROTO` is `tcp6` or `udp6`, or when `OVPN_SERVER_NET6` is set. In that case the container must be able to create the `OVPN_BAN6` chain and its jump with `ip6tables`. If it cannot (no IPv6 support in the kernel namespace, missing binary, wrong backend), the container prints an `ERROR` line and exits with a non-zero status, whatever `OVPN_BAN_REQUIRED` says. Otherwise the host would look ban-protected while IPv6 sources could never be banned. The check runs again after the jail starts, so a missing jump is caught too.

The one opt-out is `OVPN_BAN_IPV6_REQUIRED=false`. With it the container still starts and prints a loud `WARNING` line (`IPv6 sources are NOT banned`); IPv4 bans keep working. Use it only when you accept unbanned IPv6 attackers, for example while you fix the IPv6 firewall backend (`OVPN_IP6TABLES_BIN=ip6tables-legacy` goes together with `OVPN_IPTABLES_BIN=iptables-legacy`). With IPv6 off (`OVPN_PROTO` `tcp`/`udp`/`tcp4`/`udp4`, no `OVPN_SERVER_NET6`) the IPv6 chain is not needed and not checked.

### The enforced port is derived

The ban jumps are not configured separately. `configure.sh` takes the listener port from `OVPN_SERVER_PORT` and the transport from `OVPN_PROTO` (`tcp*` gives a `tcp` jump, `udp*` a `udp` jump; the IPv4 and the IPv6 chain get the same jumps), the same values it puts on the `openvpn` command line. Consequences:

* A jump exists only for the listener's own port and transport; nothing else in the shared network namespace is behind a ban.
* The ovpn-admin port (`OVPN_LISTEN_PORT`, 8080) and the OpenVPN management port (8989) can never be the listener port: the container stops with an error if `OVPN_SERVER_PORT` is one of them, and `ovpn-ban.sh` refuses to build a jump for them.
* `OVPN_BAN_PORT` is kept only as an assertion. If it is set and differs from `OVPN_SERVER_PORT`, the container exits non-zero. Leave it unset unless you want that cross-check.
* If you change `OVPN_SERVER_PORT`, the published port in the compose file follows (`7777:${OVPN_SERVER_PORT:-1194}`); the host side stays as it is.
* `OVPN_PROTO` is limited to `tcp`, `tcp4`, `tcp6`, `tcp-server`, `tcp4-server`, `tcp6-server`, `udp`, `udp4`, `udp6`. An OpenVPN instance that listens on several ports or protocols at once is not supported by this container, and so not by the ban scope either.

### Permanent bans, manual bans and Telegram

* **Permanent bans.** The Nth ban of an address is permanent. `OVPN_BAN_ESCALATION` decides which: by default the bans last 10 minutes, 1 hour, 24 hours, and the fourth is permanent (`setup/configure.sh:55-61`). `OVPN_BAN_REPEAT_COUNT` is the earlier setting and is empty by default; when it is set and `OVPN_BAN_ESCALATION` is empty, `N` is its value, and `1` makes every ban permanent. `docker-compose-slave.yaml` still sets it to `2`, so on a slave started from that file the second ban is permanent by default. The counts are kept in `bans-history.tsv` in the state directory (`setup/ovpn-ban.sh:52-59`), so permanent bans survive a container restart. When the jail starts, each permanent entry is restored (`setup/ovpn-ban.sh:2147`, `restore_permanent`). Temporary bans are not kept; see "Restart behaviour".
* **Manual bans.** On the master, the **Banned IPs** tab has **Ban IP** and **Unban**. The API behind them is `POST /api/ban/manual` and `POST /api/unban` (`panelroutes.go:41-42`). Use the tab, or the API, for an address that should stay out.
* **Telegram.** Off by default (`OVPN_TELEGRAM_ENABLED=false`, `docker-compose.yaml:100`). When it is on, each new ban sends one message (`setup/ovpn-ban.sh:100-102`). A bad setting logs an `ERROR` at start, notifications stay off, and the VPN still starts (`setup/configure.sh:306, 310`). Keep the bot token in a file outside git and point `OVPN_TELEGRAM_BOT_TOKEN_FILE` at it. Setup and variables: [RELEASE-v0.1.5.md](../../RELEASE-v0.1.5.md). The short form is in [README, Health and observability](../../README.md#health-and-observability).

### Log rotation

The two logs the engine depends on, `openvpn.log` (audit directory) and `/var/log/fail2ban.log`, are bounded for the whole life of the container, not only at start. At start and every `OVPN_LOG_ROTATE_INTERVAL` seconds a background loop checks both; a file larger than `OVPN_LOG_MAX_BYTES` is rotated in place: `.N-1` becomes `.N` (the oldest, `.OVPN_LOG_KEEP`, is deleted), the file is copied to `.1`, and the original is then emptied (`copytruncate`). OpenVPN (`--log-append`) and fail2ban write in append mode, so they keep writing at the new end, and fail2ban reads from the start of the emptied file. Nothing has to be signalled or restarted.

* Worst case on disk per log: `(OVPN_LOG_KEEP + 1) x OVPN_LOG_MAX_BYTES` plus what is written between two checks. With the defaults that is 40 MiB plus one minute of log per file.
* Lines written between the copy and the emptying (milliseconds) are lost from the live file; they stay in `.1`. A failed login in that window is not counted.
* Rotated files are `<name>.1` to `<name>.N` next to the original, with the same owner and mode. They are not compressed.
* The container's own stdout (what `docker logs` shows) is bounded by the compose `logging` block: `json-file`, `max-size: 10m`, `max-file: 3`, on both services in both compose files.
* The audit log `audit.tsv` of ovpn-admin is not touched by this loop; see step 5.

### What the filter matches

The jail counts two kinds of line in `openvpn.log`, written by the OpenVPN 2.7 server of the image: `VERIFY ERROR: ... certificate revoked` and `SENT CONTROL [UNDEF]: 'AUTH_FAILED'`. OpenVPN starts every server line with the name of the listener's `--proto` and the source, and writes an IPv6 source in brackets. The shipped filter (written by `configure.sh` to `/etc/fail2ban/filter.d/ovpn-admin.conf`, always rebuilt at start) accepts all of these:

```text
2026-11-17 19:52:37 tcp6-server:172.20.0.50:50256 VERIFY ERROR: depth=0, error=certificate revoked: CN=p14d-rev2, serial=...
2026-11-17 20:07:41 tcp6-server:172.30.14.50:54826 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)
2026-11-17 19:48:29 udp6:[fd00:172:20::61]:49031 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)
```

One failed password writes two `AUTH_FAILED` lines with the same source address and port, one right after the other. The second is not counted:

```text
2026-11-17 20:07:41 tcp6-server:172.30.14.50:54826 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)       <- counted
2026-11-17 20:07:41 tcp6-server:172.30.14.50:54826 SENT CONTROL [p14e-user]: 'AUTH_FAILED' (status=1)   <- not counted
```

* The proto name is `tcp-server`, `tcp4-server` or `tcp6-server` for TCP and `udp`, `udp4` or `udp6` for UDP (what `OVPN_PROTO` selects). There is no `udp-server`. Lines from older OpenVPN versions without a proto name, with or without `[AF_INET]` / `[AF_INET6]`, still match.
* The address must follow the proto name directly. A line with another prefix (`tcp-client:`, an unknown name, or a `<common-name>/` instance prefix) is a miss, so a stray line cannot ban an address.
* **One wrong password counts once.** The two lines (`[UNDEF]`, written first before the common name is known, and `[<common name>]`) have the same shape, so the filter names the `[UNDEF]` line and ignores the other. With `OVPN_BAN_MAXRETRY=3` the ban lands on the third wrong password, not the second (measured with a real client: no ban after attempts 1 and 2, ban with `failures=3` after attempt 3). If a different OpenVPN version stops writing the `[UNDEF]` line, the jail counts nothing: run the `fail2ban-regex` check below after an OpenVPN upgrade. A revoked certificate writes one `VERIFY ERROR` line per attempt (the `Sent fatal SSL alert: certificate revoked` line is not counted) and needs `OVPN_BAN_MAXRETRY` attempts.
* Check the filter against your own log with `docker exec <openvpn container> fail2ban-regex /etc/openvpn/audit/openvpn.log /etc/fail2ban/filter.d/ovpn-admin.conf`. `Failregex: 0 total` on a log that holds failed logins means the filter does not fit your OpenVPN version.

### Restart behaviour

Temporary bans are not persisted, and nothing re-applies them from a file: `bans.tsv` is a view of the bans in force that is cleared at every start, and the temporary ban state is derived again from the current `openvpn.log` within `OVPN_BAN_FINDTIME`. Permanent bans are the exception. `bans-history.tsv` keeps them, and the jail start restores each permanent entry (`setup/ovpn-ban.sh:52-59`, `restore_permanent`, `setup/ovpn-ban.sh:2147`). At every container start (a restart or a recreate) `configure.sh` runs `ovpn-ban.sh init`, which empties both ban chains and `bans.tsv` but keeps the history (`setup/ovpn-ban.sh:2075-2102`), and then starts fail2ban without a ban database (`dbfile = None`, `setup/configure.sh:1156`). The jail reads the whole `openvpn.log` again (the file survives a restart), counts the failures that are still inside the findtime, and bans again whoever reaches `OVPN_BAN_MAXRETRY`. A restart can therefore re-ban a recent offender. So:

* **Restart inside `OVPN_BAN_FINDTIME`** of the last counted failure, and while `OVPN_BAN_BANTIME` since that failure has not yet run out: the failures are counted again and the jail bans the address again within seconds of the start. The DROP rule and the `bans.tsv` row come back (with a new `banned_at`), and the ban ends `OVPN_BAN_BANTIME` after the last counted failure, not after the restart. The `expires_at` in `bans.tsv` and in the Banned IPs view is computed at the moment of the re-ban, so for a re-derived ban it can show a later time than the real unban; the row disappears at the real unban. If the findtime is still open but the bantime since the last failure has already run out (a bantime shorter than the findtime), the failures are counted again but nothing is banned (measured: three revoked-certificate failures 100 to 112 seconds old, `OVPN_BAN_BANTIME=60`, restart: `Found` x3, no `Ban`, `bans.tsv` empty).
* **Restart after `OVPN_BAN_FINDTIME`**: the old failures are too old to count, nothing is banned, and the chains and `bans.tsv` are empty. The restart ended the temporary ban even if `OVPN_BAN_BANTIME` had not run out. Permanent bans come back.
* A restart is therefore not a way to escape a temporary ban that is still inside its findtime, and not a way to keep one past it. Permanent bans always come back. A ban that must survive a restart on its own needs a host firewall rule, not the jail.

## Limits you should know

* **The audit log only sees password failures.** A client without a valid certificate fails the TLS handshake and writes no `auth_fail` line, so the VPN jail does not react to port scans or to certificate-less connection attempts. That traffic is rejected by OpenVPN itself. If you need to react to it, add OpenVPN's own log as a third source.
* **The admin jail also bans a mistyped saved password.** A browser that keeps sending an old password produces `auth=1` failures. Put your own address in `ignoreip`.
* **Bans are per address.** Many attackers behind one NAT share a fate, and an attacker with many addresses is slowed down, not stopped. Use long, random passwords.
* **A connected VPN client reaches the VPN host and the LAN behind it.** The tunnel fence protects the panel port only. This is the owner's decision for now: default-deny forwarding (audit H2) is deferred, not cancelled, so a stolen client certificate still reaches the whole host and LAN. See [RELEASE-v0.1.11.md](../../RELEASE-v0.1.11.md#known-limitations).
* **The jail and filter files were tested** with `fail2ban-regex` and a real fail2ban 1.1.0 server in a container, including real iptables rules in a stand-in `DOCKER-USER` chain. They were not tested against a Docker host with live NAT traffic. Do step 4 on your host.
* **Fixtures are partly synthetic.** See [fail2ban/testdata/README.md](fail2ban/testdata/README.md).
* **Kubernetes is not supported.** The Helm chart was removed in v0.2.1 (see [RELEASE-v0.2.1.md](../../RELEASE-v0.2.1.md)). This guide covers Docker Compose only.
