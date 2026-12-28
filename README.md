# ovpn-admin

A web panel and API to manage OpenVPN users and certificates, shipped with an OpenVPN container that bans abusive sources. Go backend, Vue frontend, Docker Compose deployment.

**Status:** v0.8.0 (current release, [release notes](RELEASE-v0.8.0.md)). Maintained fork of [palark/ovpn-admin](https://github.com/palark/ovpn-admin); original authors are credited under [Authors](#authors). Linux only, `linux/amd64` and `linux/arm64`.

## What it does

**Users and certificates**
- Create, revoke, unrevoke, rotate and delete users. Download a ready-to-use client config for each one.
- Renew a client or the server certificate from the panel. A renewed client certificate keeps working for a grace window.
- Disconnect a connected user and read their login history.

**VPN-side security**
- Ban engine (fail2ban in the `openvpn` container, IPv4 and IPv6). Repeated wrong passwords or revoked-certificate attempts ban the source: 10 minutes, 1 hour, 24 hours, then permanent. Ban and unban by hand on the master.
- Second secret per user (`--auth.password`, stored by `openvpn-user`; the shipped compose turns it on). Old password hashes are raised to bcrypt cost 12 at the user's next login.
- Optional per-user network access list: a user with a list reaches only those networks.

**Panel security**
- Two login modes: HTTP Basic Auth (default) or password plus TOTP code with recovery codes.
- Login lock after repeated wrong secrets, a source allowlist, and a hash-chained admin audit trail.

**Observability**
- Prometheus metrics at `/metrics`.
- `--selftest`: 16 checks of the protections above, run on demand and once a day.
- Telegram messages for bans, three anomaly alerts, self-test failures and certificate expiry.

**Operations**
- Master/slave: a read-only slave syncs certificates and CCD from the master over TLS, through the master's sync proxy. A fresh slave started once the master already answers leaves its first-sync wait in about 20 seconds; started together with the master, it waits 600 s by default; the two-host path is not measured (see [Slave mode](#slave-mode)).
- Static IPv4 and IPv6 addresses and routes per user (CCD), an IPv6 pool, and an automatic/fixed split of the address range.
- Light, Dark and System themes. Cards on phones, a table on larger screens.

## Quick start

You need Docker with the Docker Compose plugin (`docker compose`) v2.22.0 or newer; the standalone `docker-compose` (V1) is not supported. The example network has IPv6 enabled, so the Docker host must support it (no IPv6: that is a separate setup, see [No IPv6 on the Docker host](#no-ipv6-on-the-docker-host) under Other setups).

```bash
git clone https://github.com/haumanto/ovpn-admin.git
cd ovpn-admin
export BASIC_USERNAME=admin BASIC_PASSWORD='<a long random password>'
./start.sh
```

`start.sh` runs `docker compose -p openvpn-master up -d --build`, so the first run builds both images from source. Compose refuses to start unless `BASIC_USERNAME` and `BASIC_PASSWORD` are set; the error reads `required variable BASIC_PASSWORD is missing a value: set BASIC_PASSWORD`.

A good start looks like this:

```bash
docker compose -p openvpn-master ps      # openvpn and ovpn-admin are running
curl -fsS http://127.0.0.1:8080/ping     # prints: pong (no login needed)
```

Open `http://127.0.0.1:8080` and log in. The panel shows an empty list (`No users yet.`). Use **Add user** (the dialog asks for a password of 12 or more characters), then **Download config**, but set the public address first (first bullet below). With the shipped compose (`OVPN_AUTH` and `OVPN_PASSWD_AUTH` are `true`) a user needs both the `.ovpn` file and that password; a client with only the file stops with `can't ask for 'Enter Auth Username:'`.

- **Set the public address first.** `OVPN_SERVER` of the `ovpn-admin` service in [docker-compose.yaml](docker-compose.yaml) is `127.0.0.1:7777:tcp`. Change it to `your.host:7777:tcp` before you download configs, or clients dial themselves.
- **Ports.** The VPN is published on host port 7777. The panel is published on `127.0.0.1:8080` only. Reach it through a TLS reverse proxy (see [Security](#security)).
- **Data** lives in `easyrsa_master/`, `ccd_master/`, `audit_master/` and `state_master/` next to the compose file. The connection log in `audit_master/` is rotated by default, and old history is deleted ([Connection log](#connection-log)).
- **Check the install:** `docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest`. On compose the result is PASS with WARN lines: 4 on a stock master with password authentication on, 5 until the first client has connected. Each has a known cause, listed under [Expected WARN](#health-and-observability). Do not add `CAP_NET_ADMIN` to the web-facing container to clear `admin_fence` and `ban_jail`.

## Other setups

### Full tunnel

Full tunnel is off. [templates/client.conf.tpl](templates/client.conf.tpl) has `redirect-gateway def1` commented out (line 13; line 15 adds IPv6). Compose passes neither the template mount nor the variable below, so you add both.

1. Copy the template.
2. Uncomment the `redirect-gateway` line.
3. Mount the copy into the `ovpn-admin` container.
4. Set `OVPN_TEMPLATES_CC_PATH` (`--templates.clientconfig-path`) on the `ovpn-admin` service.

### Slave mode

A slave is a read-only replica: it copies the PKI and the CCD files from a master and serves VPN clients with them. A fresh master and a fresh slave now work together, if you start the slave **after the master answers**. A new master publishes its policy manifest by itself, after each user is created, and retries a failed publish, so the master does not need a restart before the first sync.

**Start the slave after the master answers.** On the master's host, run `curl -fsS http://127.0.0.1:8080/ping`. It prints `pong` when the master's panel is serving (the sync proxy must be up too: `docker compose -p openvpn-master ps`). Then start the slave. A fresh slave started against a master that is already serving leaves its wait for the first sync in **about 20 seconds** (measured 20 to 25 s) and serves clients.

**If you start them together, the slave waits 600 s.** `./start-with-slave.sh` does that: it runs the master's `up -d` and then the slave's, with no pause.

- The slave's first sync reaches the proxy before the master's panel listens, so the proxy answers `502`.
- The slave then waits one full `--master.sync-frequency` (environment variable `OVPN_MASTER_SYNC_FREQUENCY`, in seconds, 600 by default) before it tries again. Measured twice in that order: 601.53 s and 602.61 s. In that time the `openvpn` log shows only `Waiting for initial sync data from master`.
- To shorten it on purpose, add `OVPN_MASTER_SYNC_FREQUENCY` to the `environment` block of the slave's `ovpn-admin` service in [docker-compose-slave.yaml](docker-compose-slave.yaml), which does not set it. It also sets how often the slave syncs afterwards.

**What is measured.** One Docker host: a master with the sync proxy in its network namespace, and a slave on the master's network. **The two-host path has not been measured**: a slave on another machine that reaches the master across a network, with a real certificate. This section does not claim that a remote deployment works. Try it on a test pair before you rely on it.

**The master must run the sync proxy.** The master's panel hands out the sync archives (every client key is in the PKI archive) only over TLS or to a loopback caller. The slave syncs over TLS on port 8443, through the nginx in [docker-compose.sync-proxy.yaml](docker-compose.sync-proxy.yaml). Setting the master address on the slave is not enough. Start the master with both files (it needs `OVPN_MASTER_TOKEN`, `OVPN_SYNC_PROXY_CONF`, your copy of [nginx-ovpn-sync.conf.example](docs/hardening/nginx-ovpn-sync.conf.example), and `OVPN_SYNC_TLS_DIR`):

```bash
docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml up -d
```

Three rules make the proxy safe. Each one, when broken, hands out every client key or stops the sync:

1. **TLS only.** Every listener has `ssl`. A listener without it that proxies to the panel would serve the archive over plain HTTP.
2. **Only the two sync paths.** `/api/data/certs/download` and `/api/data/ccd/download`; everything else answers 404.
3. **The upstream is loopback inside the master's network namespace.** The proxy runs with `network_mode: service:openvpn` and proxies to `127.0.0.1:8080`, so the panel sees a loopback caller. A proxy on the host or in its own network is a non-loopback caller and gets `426`. The proxy joins the network namespace of the `openvpn` container that is running: when `openvpn` is recreated, the proxy and the panel must be recreated with it (see [Known limits](#known-limits)).

Also list each slave's address with `allow` and keep `deny all`. `docker-compose.sync-proxy.yaml` closes port 8443 to tunnel clients (`admin_fence` checks it).

**On the slave** ([docker-compose-slave.yaml](docker-compose-slave.yaml)):

- **`OVPN_MASTER_HOST` is required.** Set it to `https://<name in the master's certificate>:8443`. A slave without it refuses to start: compose stops with `required variable OVPN_MASTER_HOST is missing a value`, naming the variable. Set `OVPN_MASTER_TOKEN`, `OVPN_MASTER_USER` and `OVPN_MASTER_PASSWORD` too.
- **Both slave images must come from the same release.** A panel older than the `openvpn` image has no `api/sync/last/applied`. The wait names that in the container log and keeps waiting; it does not fix it. Rebuild both: `docker compose -p openvpn-slave -f docker-compose-slave.yaml up -d --build`.
- **The wait logs in to the slave's own panel.** `BASIC_USERNAME` and `BASIC_PASSWORD` of the `openvpn` service must be the ones of the `ovpn-admin` service. The wait itself runs no program with the login in its arguments or its environment (the programs it runs are `base64`, `tr` and `sleep`), and it writes the login to no file. Two things outside the wait do hold it:
  - the slave panel's own process has `BASIC_PASSWORD` in its environment, because compose passes it (only root can read that);
  - the first `configure.sh` receives Docker's environment before it re-executes itself.

  A wrong login is named in the container log; it can lock the address, so the wait slows down instead of retrying.

**In the master's audit trail,** the source of every sync through the proxy is the proxy's own address, `127.0.0.1`. The address the proxy saw reaches the login lock and the alerts. For a served archive it is also written in the record's detail, as `(forwarded for <address>)`: read that to tell a listed slave from anyone else.

The detail repeats the address the caller claims in `X-Forwarded-For` whenever the panel trusts a proxy, so it is only as trustworthy as the caller being that proxy: a process that reaches the panel directly, inside the master's network namespace, can put any address there. The `source` field is the TCP peer and is never a claim.

### No IPv6 on the Docker host

The example network has IPv6 enabled. In `docker-compose.yaml`:

1. Under `networks`, remove `enable_ipv6: true`.
2. Under `networks`, remove the `fd00:172:20::/64` subnet.
3. Remove the `sysctls` block of `openvpn`.
4. Remove `OVPN_SERVER_NET6` from `openvpn`.
5. Remove `OVPN_NETWORK_IPV6` from `ovpn-admin`.
6. Set `OVPN_PROTO` to `tcp`.

## The panel

The panel is a single page with two tabs. Everything an operator does is a button on a user row or in the top bar.

| Tab | What it shows | What you can do |
|---|---|---|
| **Users** | Name, status, last login and address, certificate expiry with days left, active sessions. A server certificate card with days left. | Search, hide revoked and expired users, Add user, Download config, Renew, Disconnect, Edit routes (static address, routes, access list), Set password, Revoke, Unrevoke, Rotate, Delete, History. |
| **Banned IPs** | Address, reason, attempts, banned since, expiry or **Permanent**. | Ban IP and Unban (master only). |

The panel is mobile-first. Up to 768 px wide each user is a **card** with its actions; from 769 px up the users are a **table**. Dialogs are **sheets** on phones and centred dialogs on desktop.

The top bar has the theme button (Light, Dark, System; kept per browser) and Refresh. In TOTP mode it also has Log out and a new-authenticator button. A slave shows a **Read-only replica** banner and hides the buttons that change data. Alerts and the self-test have no tab: they arrive on Telegram and through `/api/alerts` and `/api/selftest`.

## Health and observability

**Self-test.** `ovpn-admin --selftest` runs every check, prints one line each and exits. It reads and never writes. Run it with the panel's environment: `docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest`. `GET /api/selftest` returns the same result as JSON to a logged-in admin.

| Result | Meaning | Exit code |
|---|---|---|
| PASS, WARN | No check failed. WARN is a notice, not an error. | `0` |
| FAIL | At least one check failed. | `1` |
| (internal error) | A check crashed. | `2` |

| Group | Checks |
|---|---|
| Firewall | `admin_fence` (tunnel clients cannot reach the panel port, nor any port listed in `OVPN_ADMIN_FENCE_EXTRA_PORTS`, which `docker-compose.sync-proxy.yaml` sets to 8443; FAIL names a listed port without its rule), `ban_jail` (every active ban has a DROP rule). Without `CAP_NET_ADMIN` these two report WARN. |
| Certificates | `crl_age`, `cert_expiry` (clients, server, CA: FAIL under 7 days, WARN under 30), `key_modes` (`ca.key`, `server.key`, `index.txt`, `users.db`). |
| Configuration | `credentials`, `control_channel` (TLS 1.2 or 1.3), `sync`, `versions`, `pki_readable`. |
| Audit | `audit_chain` (the admin audit trail is intact), `audit_append` (the connection hooks can open their event file for appending; see below). |
| Password re-hash | `rehash_spool`, `rehash_drain`, `hash_cost`. |
| VPN port wrap | `handshake_wrap` (the VPN port takes `tls-crypt-v2` only, `auth SHA256` or stronger: the record the `openvpn` container writes after its start check, the server key file, and on a master with a sync token the release marker of the slaves that synced in the last hour; not `control_channel`, which shows the TLS version). |

With `--selftest.enabled` (default on; `OVPN_SELFTEST_ENABLED=false` turns it off) the panel runs the checks 10 minutes after start and every 24 hours, and sends a Telegram message and an error log line on a FAIL. A fixed address inside the automatic range adds `address_plan` WARN lines.

**Expected WARN.** WARN never changes the exit code. Run through `docker compose exec` on a stock compose master (password authentication on, the shipped default), **4 checks WARN**, and **5 until the first client has connected**:

- `admin_fence` and `ban_jail`: the panel container has no `CAP_NET_ADMIN` (only the `openvpn` container is granted `NET_ADMIN`), so the panel cannot read the firewall (`admin_fence` also for each port in `OVPN_ADMIN_FENCE_EXTRA_PORTS`). `ban_jail` also WARNs when the ban engine is off (`OVPN_BAN_ENABLED=false`), when `bans.tsv` does not exist yet (no ban was ever written), and when it was not written for 30 days.
- `rehash_drain`: the command line is a second process and cannot ask the panel's re-hash applier. `GET /api/selftest` and the scheduled run can, and report PASS or FAIL.
- `key_modes`: `users.db has mode 0644`. That is the shipped state. The login hook runs as `nobody` and must read the file, and `configure.sh` leaves the file as `openvpn-user` made it. It WARNs for as long as `users.db` is readable by everybody.
- `control_channel`, the fifth, only until a client connects: no client has connected since the OpenVPN log started (it also WARNs when the log is missing).

With password authentication off (`OVPN_AUTH` and `OVPN_PASSWD_AUTH` false), `rehash_drain` is PASS (there is no re-hash applier) and `key_modes` is PASS while `users.db` does not exist. That leaves `admin_fence` and `ban_jail`: 2 WARN, and 3 until the first client connects.

Other checks WARN only in one configuration each. `credentials`: `--insecure-no-auth` with empty credentials. `crl_age` and `cert_expiry`: under 30 days left. `audit_chain`: an `audit.gap` record, or records not written since the start. `versions`: OpenVPN or easy-rsa version unknown. `hash_cost`: see below. With `--storage.backend=kubernetes.secrets` the file checks (`crl_age`, `cert_expiry`, `key_modes`, `pki_readable`) WARN "not checked". Do not expect a fixed number of WARN lines.

**Password re-hash (`hash_cost`).** A password hash below bcrypt cost 12 is raised at that user's next successful VPN login with a password. **WARN** means old hashes exist and the re-hash can still happen: nothing to do. **FAIL** means it cannot happen (the login hook cannot write, the write test is silent, a re-hash failed) or a login proved it did not. The panel sends a Telegram reminder every `OVPN_SELFTEST_HASH_REMINDER_DAYS` days (default 7). The same verdict is at `GET /api/hash-cost`. Details: [RELEASE-v0.4.2.md](RELEASE-v0.4.2.md).

**Connection events (`audit_append`).** The connection hooks write one line per login, connect and disconnect into the event file (`/etc/openvpn/audit/audit.tsv` in the `openvpn` container). When they cannot append to it, VPN logins keep working and the events are lost for good. Once a minute the `openvpn` container asks, as the hook user, the question the hook asks: can I open the file for appending? It writes no byte into the file. Beside it, it writes and removes 4096 bytes, to learn whether there is room. Root writes the two answers as `audit-probe.json` in the state directory. **PASS** means that the file opened for appending as the hook user and that 4096 bytes fitted beside it, in a record at most 4 minutes old. It does not mean that an event was written, and it proves nothing about the rotation of the file, about how much history is kept, or about whether an event is safe on disk ([Connection log](#connection-log)). **FAIL** names the file, the reason and the fix, or says "cannot prove" when there is no fresh record (the `openvpn` container is older than the panel, paused or dead, or its disk is full). There is no WARN. Both images must come from the same release. The same verdict is at `GET /api/audit-append` (admin only, read-only, no self-test, no audit record, no log line per request): `{"state": "ok|failing|unproven|blind", ...}`. The users view shows one banner while the state is not `ok`. With Telegram on, the panel also sends a message when the fault has lasted 2 minutes and one when it ends. Telegram is off by default; then the signals are the check, the banner and one error line in the panel log. To run the write test by hand, as the loop runs it:

```bash
docker compose -p openvpn-master exec openvpn openvpn-user audit-probe --audit-log=/etc/openvpn/audit/audit.tsv --as-user=nobody --as-group=nogroup
```

It prints one line, `openvpn-user: audit probe user=<number> append=<word> space=<word>`, and the system's error text on stderr for a field that is not `ok`. An absent event file in a writable directory is made, empty, as the hook's first event would make it. The loop's lines in the log of the `openvpn` container start with `audit probe:`: one per change of result, and one about every hour while the result is not two `ok`. In a line that ends `(exit status <n>)` the number is the exit status of the command: `1` it could not become the hook user or was refused its flags, `137` it ran longer than 30 seconds and was killed, `0` it printed something that is not its one line. A `PASS` is also not given while the loop is dead or the container is paused: the record is then old, and the check says so.

**Metrics.** `/metrics` (`--metrics.path`) needs the panel credentials. It exports `ovpn_clients_total`, `_revoked`, `_expired`, `_connected`, `ovpn_uniq_clients_connected`, `ovpn_client_cert_expire`, `ovpn_client_connection_info`, `ovpn_client_bytes_received`, `ovpn_client_bytes_sent`, `ovpn_server_cert_expire`, `ovpn_server_ca_cert_expire`, `ovpn_crl_expire_days`, `ovpn_certs_expiring_30d` and `ovpn_certs_expiring_7d`.

**Anomaly alerts.** Three one-line messages for events a normal day does not produce. They block nothing and have no flag. With Telegram off they are only logged. List, switch or reset them with `GET /api/alerts`, `POST /api/alerts/signal` and `POST /api/alerts/baseline`.

| Signal | Fires when |
|---|---|
| `login-new-source` | A correct panel login comes from an address not seen before. |
| `sync-new-source` | A sync archive (PKI or CCD) is handed to an address not known for it. |
| `config-download-burst` | Client configs of more than 10 different users are downloaded within 15 minutes. |

What to do for each, and the limits: [RELEASE-v0.4.0.md](RELEASE-v0.4.0.md).

**Telegram.** Off by default. Set `OVPN_TELEGRAM_ENABLED=true`, `OVPN_TELEGRAM_BOT_TOKEN_FILE` (or `OVPN_TELEGRAM_BOT_TOKEN`) and `OVPN_TELEGRAM_CHAT_ID`. Both services read them: the `openvpn` container sends ban messages, the panel sends the rest. Mount the token file into both. Setup steps: [RELEASE-v0.1.5.md](RELEASE-v0.1.5.md). A slave panel sends no Telegram messages ([RELEASE-v0.1.12.md](RELEASE-v0.1.12.md)).

**Certificate expiry.** The panel warns before client certificates and the server certificate run out. `OVPN_NOTIFY_CERT_DAYS` sets the marks (default `30,14,7,3,1`); each mark sends one Telegram notice. With Telegram off, only the badge in the panel shows.

## Security

Step-by-step guide with an nginx config and fail2ban jails: [docs/hardening/README.md](docs/hardening/README.md). Read it before you expose the panel.

| `--admin.auth-mode` | Login | Notes |
|---|---|---|
| `basic` (default) | HTTP Basic Auth on the UI, API and `/metrics`. `/ping` stays open. | The panel refuses to start without `--basic.username` and `--basic.password`, unless `--insecure-no-auth` is set. |
| `session-totp` | Login page: password plus a six-digit code, then a session (`--admin.session-idle` 30m, `--admin.session-max` 12h). | The panel starts closed. It prints a one-time setup code in its log (`docker compose -p openvpn-master logs ovpn-admin`), you enrol an authenticator, and it shows ten recovery codes once. Basic Auth still covers `/metrics` and the sync endpoints. Steps: [RELEASE-v0.3.0.md](RELEASE-v0.3.0.md), [UPGRADING.md](UPGRADING.md#v021--v030). |

- **Login lock.** `--auth.max-failures` (5) wrong secrets for one account from one address within `--auth.fail-window` (15m) lock it: `429` with `Retry-After`, for 15 minutes, then 1 hour, 4 hours, 24 hours. State is in `auth-throttle.json` in the state directory. To lift a lock, stop the panel first or it writes the state back: [UPGRADING.md](UPGRADING.md#login-lock-and-password-re-hash-new-in-v0112).
- **Source allowlist.** `--admin.allow-cidr` (repeatable; the environment variable is comma separated). Other sources get `403` before authentication. Listed sources are never locked.
- **Reverse proxy.** Set `--admin.trust-proxy` (compose sets it) only behind a proxy that overwrites `X-Forwarded-For`; the panel reads the last value.
- **Admin audit trail.** Every admin action is written to `--admin-audit.file` (hash-chained, 10 MiB per file, 5 generations). `--admin-audit.webhook` posts each line to a URL, `--admin-audit.sentinel` proves a trail existed, and `--admin-audit.required` makes an action answer `500` when its line cannot be written. Read it at `GET /api/audit/admin`, verify the chain at `GET /api/audit/verify`.
- **Sync.** The master serves no archive without `OVPN_MASTER_TOKEN`, and answers `426` to plain HTTP from a non-loopback address unless `--master.allow-insecure-http` is set. A master that slaves reach runs the TLS sync proxy of [docker-compose.sync-proxy.yaml](docker-compose.sync-proxy.yaml) (see [Slave mode](#slave-mode)).
- **TLS is the proxy's job.** The panel has no TLS listener. Basic Auth over plain HTTP exposes the password, and `session-totp` answers `426` to a login that is not secure (the proxy must send `X-Forwarded-Proto: https`). Compose binds the panel to `127.0.0.1:8080`: keep it there and publish it only through the proxy.

## Configuration

Every flag except `--selftest` has an environment variable, but the shipped compose passes the panel only the 29 variables of the `ovpn-admin` service's `environment` block.

To set any other one, add it to that block, unless you run the binary directly. These seven are not in the block:

- `OVPN_SELFTEST_ENABLED`
- `OVPN_NOTIFY_CERT_DAYS`
- `OVPN_CERT_DAYS`
- `OVPN_ADMIN_AUTH_MODE`
- `OVPN_ROLE`
- `OVPN_MASTER_HOST`
- `OVPN_LISTEN_*`

`ovpn-admin --help-long` prints the full list for the running version. In Docker: `docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --help-long`. The ones an operator usually sets:

| Flag | Environment | Default | Purpose |
|---|---|---|---|
| `--basic.username`, `--basic.password` | `BASIC_USERNAME`, `BASIC_PASSWORD` | empty | Panel login. Required. |
| `--admin.auth-mode` | `OVPN_ADMIN_AUTH_MODE` | `basic` | `basic` or `session-totp`. |
| `--admin.allow-cidr`, `--admin.trust-proxy` | `OVPN_ADMIN_ALLOW_CIDR`, `OVPN_ADMIN_TRUST_PROXY` | empty, `false` | Allowlist and proxy trust. |
| `--ovpn.server` | `OVPN_SERVER` | `127.0.0.1:7777:tcp` | `HOST:PORT:PROTOCOL` written into client configs. |
| `--ovpn.network`, `--ovpn.network.ipv6`, `--ovpn.pool-range` | `OVPN_NETWORK`, `OVPN_NETWORK_IPV6`, `OVPN_POOL_RANGE` | `172.16.100.0/24`, empty, empty | VPN pools. Must match the `openvpn` container. |
| `--ccd`, `--ccd.path` | `OVPN_CCD`, `OVPN_CCD_PATH` | `false`, `./ccd` | Per-user static addresses and routes. |
| `--auth.password`, `--auth.db` | `OVPN_AUTH`, `OVPN_AUTH_DB_PATH` | `false`, `./easyrsa/pki/users.db` | Second secret per user. |
| `--role`, `--master.host`, `--master.sync-token` | `OVPN_ROLE`, `OVPN_MASTER_HOST`, `OVPN_MASTER_TOKEN` | `master`, `http://127.0.0.1`, empty | Master/slave sync. A slave needs `OVPN_MASTER_HOST`: its compose file refuses to start without it. |
| `--state.dir`, `--audit.path` | `OVPN_STATE_DIR`, `OVPN_AUDIT_PATH` | empty, `/var/log/openvpn-audit/audit.tsv` | State files and the connection log. Compose sets the log to `/mnt/audit/audit.tsv`: only with that path does the panel also read the newest archive. |
| `--cert.days` | `OVPN_CERT_DAYS` | `825` | Validity of certificates the panel issues (1 to 3650). |
| `--listen.host`, `--listen.port` | `OVPN_LISTEN_HOST`, `OVPN_LISTEN_PORT` | all interfaces, `8080` | Panel listener. |

The `openvpn` container reads its own variables, set in [docker-compose.yaml](docker-compose.yaml):

- **IPv4 pool:** `OVPN_SERVER_NET` and `OVPN_SERVER_MASK` (must match the panel's `OVPN_NETWORK`), and `OVPN_POOL_RANGE`.
- **IPv6 pool:** `OVPN_SERVER_NET6`.
- **Protocol and password auth:** `OVPN_PROTO`, and `OVPN_PASSWD_AUTH` (`true` makes OpenVPN check each user's password).
- **Ban engine:** `OVPN_BAN_ENABLED`, `OVPN_BAN_MAXRETRY` (3), `OVPN_BAN_FINDTIME` (600 s), `OVPN_BAN_ESCALATION` (`10m,1h,24h,0`; `0` is permanent) and `OVPN_BAN_IGNOREIP` (replaces the default list `127.0.0.0/8 ::1 172.20.0.0/24`; keep `172.20.0.0/24`).
- **Rotation of the connection log:** `OVPN_AUDIT_MAX_BYTES` (`10485760`, 10 MiB; `0` switches it off, else 4096 to 1099511627776) and `OVPN_AUDIT_KEEP` (`5`, 1 to 99, checked also when it is off). Both compose files pass them to the `openvpn` service. A host with an old kernel or an old libseccomp (next two points) may refuse the rename that this needs: the log then says `audit rotation: status=unsupported` and the file grows as before. Which hosts do was not tested. See [Connection log](#connection-log).
- **Old kernel netfilter** (no nf_tables, for example CentOS 7 with kernel 3.10): set `OVPN_IPTABLES_BIN=iptables-legacy` and `OVPN_IP6TABLES_BIN=ip6tables-legacy` together (defaults `iptables`, `ip6tables`). The **kernel** decides this, not the Docker version.
- **Old libseccomp** (CentOS 7 has 2.3.1), even with a current Docker (reported with Docker 26.1.4): build the `openvpn` image on Alpine 3.23, not the default 3.24. The **libseccomp** decides this, not the Docker version. The musl 1.2.6 of Alpine 3.24 calls `pwritev2`, which such a host refuses with `EPERM`; SQLite writes in that image then fail with `disk I/O error`.
  - Build once, then start without `--build`: `docker compose -p openvpn-master build --build-arg ALPINE_VERSION=3.23 openvpn`, then `docker compose -p openvpn-master up -d`. Check the base: `docker compose -p openvpn-master exec openvpn cat /etc/alpine-release` prints `3.23.x`.
  - **Each of these rebuilds on 3.24 and undoes the pin:** `./start.sh`, `./start-with-slave.sh`, any `up -d --build`, and `scripts/upgrade.sh` unless it gets the variable: `ALPINE_VERSION=3.23 scripts/upgrade.sh --project-dir .` (with sudo: `sudo ALPINE_VERSION=3.23 scripts/upgrade.sh --project-dir .`). The plan the script prints shows `--build-arg ALPINE_VERSION=3.23`.

Ban details: [RELEASE-v0.1.4.md](RELEASE-v0.1.4.md).

### Connection log

The connection hooks write one line per login, connect and disconnect into `audit.tsv` (`audit_master/` on a master, `audit_slave/` on a slave). From v0.8.0 the `openvpn` container rotates this file, on both roles:

- **When:** once at the start, then every `OVPN_LOG_ROTATE_INTERVAL` seconds (60). A file larger than `OVPN_AUDIT_MAX_BYTES` is renamed to `ovpn-admin-audit.v1.<YYYYMMDD>T<hhmmss>Z` (UTC) in the same directory, and a new `audit.tsv` is made.
- **What is kept:** the `OVPN_AUDIT_KEEP` newest archives. **Older history is deleted for good.** With the defaults that is about 60 MiB on disk. This is a nominal size, not a hard limit.
- **What the panel shows:** the live file and the newest archive, at most 2 MiB together, the live file first. Older archives stay on disk, but the panel does not show them.
- **Reserved names:** names of that form in the audit directory belong to the product. When you move a file away, move it out of that directory.
- **When a round fails,** the VPN and the start go on. The log of the `openvpn` container has a line `audit rotation: status=<word> errno=<word>`, once when the failure begins or changes and then about every hour. Nothing else reports it: `audit_append` PASS does not cover the rotation.

What each word means, and what to do: [the hardening guide, step 5](docs/hardening/README.md#5-keep-the-logs-from-growing).

## Upgrading

**To v0.8.0: read this before the first start, on the master and on every slave.** The upgrade script starts the new container by itself. The commands for each point are in [UPGRADING.md](UPGRADING.md#v075--v080-the-connection-log-is-rotated-by-default).

1. **The connection log is rotated by default.** History older than the 5 newest archives is deleted for good.
2. **Names of the form `ovpn-admin-audit.v1.<stamp>Z` in the audit directory are reserved.** List them and move them out first, on each role, also when you switch the rotation off. Follow no link and overwrite nothing.
3. **Remove the host rule `/etc/logrotate.d/ovpn-admin-audit` first,** if you installed it. Never run both rotations.
4. **The optional host fail2ban jail on `audit.tsv` is not supported while the rotation is on.** Switch off one of the two. Do not widen the jail to a wildcard. The ban engine in the container goes on banning; right after a rotation a ban message can lack the user name.
5. **The off switch, `OVPN_AUDIT_MAX_BYTES=0`, must reach the `openvpn` service.** An old compose file does not pass it on, and then the rotation is on. Check the value that the service will get before any start, and stop if it is missing or not `0`. After the start, `docker compose -p openvpn-master exec openvpn printenv OVPN_AUDIT_MAX_BYTES` must print `0` and the log must have the line `audit rotation: off`. Never print the whole environment: it holds passwords.
6. **With a custom `--audit.path` the panel shows no history across a rotation.** It reads the live file only.
7. **A host whose kernel, file system or seccomp profile refuses the rename that never overwrites gets no rotation** (`status=unsupported` in the log). The file then grows as before.

For every upgrade:

- Follow the section for your version in [UPGRADING.md](UPGRADING.md). `scripts/upgrade.sh` backs up the PKI, ccd and audit directories its compose files mount (`easyrsa_master/`, `ccd_master/` and `audit_master/` in the shipped file), but **not `state_master/`**. Copy that directory yourself: it holds the TOTP secret (`admin-totp.json`), the permanent ban history, the admin audit trail and its sentinel, and the login-lock and alert state.
- **A master that runs the sync proxy, or any stack started from several compose files inside the project directory:** from v0.7.4 `scripts/upgrade.sh` upgrades it. Name every file, in the order the stack was started with, one `--compose-file` each:

  ```bash
  sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.8.0 --dry-run
  sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.8.0
  ```

  - The script compares your list with the stack and refuses, with nothing changed, when they differ.
  - Put `OVPN_SYNC_PROXY_CONF`, `OVPN_SYNC_TLS_DIR` and your other variables in `DIR/.env` or on the command line: `sudo` drops exported variables.
  - The proxy's nginx file and its TLS directory are not in the backup. Copy them yourself.
  - The script of v0.7.3 and older refuses such a stack, and a few stacks are still upgraded by hand: [the list](UPGRADING.md#v073--v074-the-script-upgrades-a-sync-proxy-master), [the by-hand procedure](UPGRADING.md#by-hand-upgrade-of-a-multi-file-master). The by-hand procedure ran on real Docker, its rollback (part F) included, up to v0.7.5; not to v0.8.0.
- Back up before you start, and check the backup. The one that the script takes is made while the stack runs, and it does not cover a slave. Both images can change, and restarting the `openvpn` container ends live VPN sessions.
- A slave's two images, `openvpn` and `ovpn-admin`, must come from the same release: the `openvpn` container waits for the panel's `api/sync/last/applied`, which an older panel image does not have (it answers 404 and the wait never ends; the container log says so). `docker compose -f docker-compose-slave.yaml up -d --build` builds both from the checkout and keeps them in step. Do not pin one image or reuse an old image of the other.
- On a host with an old libseccomp, `scripts/upgrade.sh` rebuilds the `openvpn` image on Alpine 3.24 unless you set `ALPINE_VERSION=3.23` for it (see [Configuration](#configuration)).
- Latest release: [RELEASE-v0.8.0.md](RELEASE-v0.8.0.md).

## Known limits

- **One panel per state directory.** Sessions, the login lock and alert state are local to the panel. A slave is a separate read-only replica, not a second master.
- **No TLS in the panel.** Terminate TLS in a reverse proxy.
- **`--storage.backend=kubernetes.secrets` is experimental** and not supported (the Helm chart is gone, see [RELEASE-v0.2.1.md](RELEASE-v0.2.1.md)). It cannot be combined with `--auth.password`: the panel exits at start. Master/slave sync is not supported with it. **From v0.5.0 config downloads fail with it** (HTTP 503): it keeps no `tls-crypt-v2` server key, and the panel never makes one. Stay on v0.4.4 if you use it.
- **Slave mode: the two-host path is not measured.** A fresh master and a fresh slave work together on one host, with the sync proxy in the master's network namespace; a slave on another machine has not been tried ([Slave mode](#slave-mode)). The master must run the sync proxy, and the slave needs `OVPN_MASTER_HOST`. A slave also lags the master by `--master.sync-frequency` (600 s by default), and a slave started together with its master waits one full period for its first sync ([Slave mode](#slave-mode)).
- **Recreating `openvpn` alone strands the panel and the sync proxy.**
  - **What you see:** every container is Up, the slave is refused at the proxy and cannot sync, and the panel's `--selftest` still says PASS. Nothing in the output names the cause.
  - **Why:** the panel (`ovpn-admin`) and the sync proxy (`sync-proxy`) run in the network namespace of `openvpn` (`network_mode: service:openvpn`). A new `openvpn` container gets a new namespace; the other two keep running in the old one, which has only `lo`.
  - **What to do:** after you recreate `openvpn`, recreate `ovpn-admin` **and** `sync-proxy` as well, with all your `-f` files in their original order, or recreate the whole stack. A panel from the old namespace does not notice.
  - **The upgrade script:** from v0.7.4 `scripts/upgrade.sh` recreates `ovpn-admin` and `sync-proxy` together after `openvpn`, when it is given both compose files ([Upgrading](#upgrading)).
- **No 32-bit builds.** Images and release binaries are `amd64` and `arm64` only.
- **The login history is bounded, and old history is deleted.** The container keeps `audit.tsv` and its 5 newest archives (defaults). The panel shows the live file and the newest archive only, at most 2 MiB together, so a user whose last login is older shows no last login. There is no screen for the other archives, no deletion by age and no compression ([Connection log](#connection-log)). `openvpn.log` and `fail2ban.log` are rotated in the container too, by their own settings.
- **The host fail2ban jail on `audit.tsv` is not supported while that rotation is on** ([docs/hardening/README.md](docs/hardening/README.md#3-install-the-fail2ban-filters-and-jails)).
- **A user without an access list is unrestricted** inside the tunnel ([RELEASE-v0.2.0.md](RELEASE-v0.2.0.md)).
- **TOTP covers the panel login only.** A VPN user's own one-time code in `openvpn-user` is not supported.

## Development

Build from source: Go 1.26 or newer and Node.js 22.18+ or 24.11+. The frontend is embedded in the binary; no C toolchain is needed.

```bash
./build.sh                                    # npm ci, frontend build, static binary ./ovpn-admin
GOARCH=arm64 ./build.sh                       # cross-compile
go test -count=1 -timeout 55m ./...           # needs bash, sqlite3, python3 and flock installed; the root package alone took 32.4 minutes in QA's last full run
```

CI: `.github/workflows/test.yaml` runs `go test -count=1 -timeout 2700s -v ./` as root (through `sudo`) on every push to master and every pull request (ubuntu-24.04, Docker present), after installing the easy-rsa release that `Dockerfile.ovpn-admin` pins, so the tests that need easy-rsa run there too. One test needs root and fails without it (`TestHashCostReportT66_TheReportDirectoryByItself/another_owner`: its `t.Skip` runs on the parent's `t`, so without root it fails the parent instead of skipping). Seven rows about unreadable files need the opposite, because root can read everything: a step before the root step runs their six tests as the runner user. It fails on any `--- SKIP` line, and also when one of the six has no `--- PASS` line of its own (a renamed or removed test, for example). The root step still prints 12 SKIP lines: those same seven, three evidence rows that run nowhere in CI, the seccomp row (`security-scan.yaml` runs the same script as a gate) and `TestFakeEasyrsa`, a helper process and not a test. Read `go test -v` for the SKIP lines: a green run does not mean every test ran.

Outside Docker the binary needs easy-rsa and a PKI on the host, and `openvpn-user` and `sqlite3` on `$PATH` for password auth. Build `openvpn-user` from [third_party/openvpn-user](third_party/openvpn-user/README.md): upstream hashes at bcrypt cost 4 and has no cost-12 re-hash. The images are the tested path. Components and how to bump them: [COMPONENTS.md](COMPONENTS.md), [docs/components.md](docs/components.md).

**Keeping the images patched.**

- [COMPONENTS.md](COMPONENTS.md) lists the components of the two release images (Alpine packages, OpenVPN, OpenSSL, easy-rsa, Go modules, npm packages) and of the sync-proxy image, and where each comes from.
- [`security-scan.yaml`](.github/workflows/security-scan.yaml) builds the two release images and the sync-proxy image and scans all three with Trivy, writes an SBOM for each release image, and runs `govulncheck` and `npm audit`. It runs every Monday at 03:17 UTC, and on pushes to master, tags and pull requests.
- [Dependabot](.github/dependabot.yml) opens update pull requests every week for Go modules, `frontend/` npm packages, Docker base images and GitHub Actions. It does not see Alpine packages (the pinned OpenVPN included), the panel image's pinned easy-rsa or the openvpn image's `ALPINE_VERSION`: bump those by hand.

## License

Apache License 2.0, see [LICENSE](LICENSE).

## Authors

ovpn-admin was originally created in [Flant](https://github.com/flant/) and used internally for years.

In March 2021, it [went public](https://medium.com/flant-com/introducing-ovpn-admin-a-web-interface-to-manage-openvpn-users-d81705ad8f23) and was still developed in Flant.
Namely, [@vitaliy-sn](https://github.com/vitaliy-sn) created its first version in Python, and [@pashcovich](https://github.com/pashcovich) rewrote it in Go.

In November 2024, this project was moved to Palark, which maintained it. This fork (v0.1.0) is maintained by [haumanto](https://github.com/haumanto/ovpn-admin).
