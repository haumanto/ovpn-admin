# ovpn-admin v0.4.3 release notes

**Status: released as `v0.4.3`.** Publishing a release does not upgrade any server; the upgrade step below is yours to run.

**This release makes a fresh slave work, and it makes an old host able to upgrade.** Until now a slave container started from the shipped files waited forever for its first sync and could not be made to work by editing the compose file. It now starts and serves clients. Separately, an upgrade run on an older Docker host rebuilt the `openvpn` image on an Alpine version that host's kernel refuses, so the container died on start with no useful message; the upgrade script now keeps the pin that was chosen for that host.

**Two defects found by the release gate are fixed before the tag.** A fresh master published its policy manifest once, at start, before its certificates existed; that publish failed, it was never retried, and every slave import was refused until the master was restarted by hand. And the slave's first-start wait passed its panel password as a command argument, where any user on the host could read it from `/proc`. Both are fixed here.

- **Both images change.** `ovpn-admin` (the applied-sync route, the manifest keeper, the fence self-test, the version) and `openvpn` (the first-start wait, the credential hand-over, the sync proxy override, the fence).
- **Two new environment variables**, both optional and both empty by default: `OVPN_ADMIN_FENCE_EXTRA_PORTS` (a list of extra ports the tunnel fence must cover) and `OVPN_MASTER_HOST` (**required** on a slave, which now refuses to start without it).
- **One new optional compose file**, `docker-compose.sync-proxy.yaml`, with a matching nginx example. A master that serves slaves needs it.
- **No database migration, no flag change.** `users.db` keeps its format. Existing masters behave as before when the new variables are unset.
- `main.go` `version` is `0.4.3` (was `0.4.2`).

## What changed

### The `openvpn` container no longer leaks a zombie process a minute `[C] docker-compose.yaml, docker-compose-slave.yaml`

**Found in production after v0.4.2.** `setup/configure.sh` ends in `exec openvpn`, so OpenVPN is PID 1 of the container and never reaps a child. The standing write probe added in v0.4.2 (`setup/rehash-probe.sh`) runs `timeout -s KILL … openvpn-user rehash-probe` every 60 seconds; busybox `timeout` leaves an orphaned child behind each time, it is re-parented to PID 1 and stays a zombie. One host showed 501 of them after eight hours and its process-count check went CRITICAL; with no `pids_limit` on the container the host runs out of PIDs in about three months.

The fix is `init: true` on the `openvpn` service in both compose files, so Docker's init (`tini`) is PID 1 and reaps them. The probe, its `timeout` guard and `configure.sh` are unchanged. **Because this changes the container's own definition, the `openvpn` container must be recreated; see step 3 of the upgrade notes.** A test fails if either file loses the line.

### A fresh slave now starts `[C] setup/configure.sh, setup/slave-wait.sh, import.go, main.go, panelroutes.go`

The first-start wait used to release only on a fully confirmed sync. A new master has nothing to confirm until a slave asks for it, and the slave would not ask until the wait released, so a fresh slave waited forever.

The wait now releases on **applied and verified** instead: the import completed, the files are on disk, the VPN server would start from them. A new route, `GET /api/sync/last/applied`, answers the question the wait actually needs. The existing `last/successful` is untouched and still means what it meant.

- Three fresh slaves built from nothing left the wait **by themselves in about 20 seconds** and served real clients, including a user whose access came from the master's imported manifest.
- A **wrong panel login** no longer spins silently. The wait distinguishes "not ready yet" from "cannot log in", backs off, and says which one it saw.
- **A panel older than the openvpn image** is named as the cause instead of looping.
- **The wait now runs no program that carries the login.** It used to call `wget` with the credentials in its arguments, where any user on the host could read them from `/proc/<pid>/cmdline`. The request is now sent by the shell itself over `/dev/tcp`. A full trace of a fresh slave start lists `base64`, `tr` and `sleep` and nothing else, and none of them holds the login in its arguments or its environment; the wait writes it to no file.
- **The wait reads the panel's answer exactly.** It releases only on a body that is a time in the panel's own format, `YYYY-MM-DD HH:MM:SS`, and refuses a chunked answer. A page, a word, another time format or a truncated stream is not an answer and does not satisfy a slave.
- **Starting the slave before the master answers costs 10 minutes.** The wait itself is unchanged here, but `start-with-slave.sh` starts both at once: the slave's first sync reaches the proxy before the master's panel listens, the proxy answers `502`, and the slave then waits one full `--master.sync-frequency` (600 s). Measured twice as 601.53 s and 602.61 s. Start the slave after `curl -fsS http://127.0.0.1:8080/ping` prints `pong`, or shorten the interval deliberately.

### A master can serve a slave over TLS `[C] docker-compose.sync-proxy.yaml, docs/hardening/nginx-ovpn-sync.conf.example`

The slave syncs every client certificate, every key and the tls-auth file under one static token. The panel refuses that payload over plain HTTP from anything but loopback, and that refusal is deliberate and stays.

The answer is a **TLS proxy inside the master's network namespace**, as a third compose service. It listens on 8443, serves **only** the two sync paths, and reaches the panel on `127.0.0.1:8080` inside that namespace.

- A caller on the allow list gets `200` and an `ok` line in the master's audit log.
- A caller that is not gets `403` and leaves **no** audit line.
- Plain HTTP on 8443 is served by nothing; the image's default port 80 server is not loaded either.
- The upstream address is literally loopback. A mutant that points it at the bridge address makes the panel answer `426`, which proves the rule is load-bearing.

### The tunnel fence covers the proxy port `[C] setup/configure.sh, selftest.go`

The fence drops traffic to the panel port on the tunnel interface, so a connected VPN client cannot reach the panel. A second listener on the same interface needs the same rule.

`OVPN_ADMIN_FENCE_EXTRA_PORTS` takes a comma-separated list of ports and fences each one on IPv4 and IPv6. The proxy override sets it to `8443`, so a master that runs the proxy is fenced without the operator setting anything. **Empty by default: an existing install is unchanged.**

Bad input stops the container at start rather than being skipped: an empty entry, a value that is not a number, a number above 65535, a duplicate, or the panel port itself.

### A master publishes its policy manifest without a restart `[C] manifestkeeper.go, main.go, acl.go`

A fresh master published its manifest once, at start, before its PKI existed. That publish failed, nothing retried it, and every slave import was refused with `the master's archive carries no policy manifest` until someone restarted the panel by hand. Creating a user did not publish either.

The manifest is now published **on every user creation**, in the same call that writes the ccd file, so the two cannot drift. A failed publish is retried on a 5 s to 60 s backoff until it succeeds, which covers the master where no user is ever created. It reuses the same publish function, so the existing rules (a policy drop refuses, an unreadable index refuses) apply unchanged.

- A fresh master whose start-time publish failed published on the first user creation, and a fresh slave synced **20.13 s** later with no restart.
- With no user ever created, the retry published after 4 attempts, and a slave starting afterwards synced in 25.38 s.
- A healthy master writes nothing and does not rewrite the manifest.
- A **slave never publishes**. Its manifest is the master's bytes.
- While a publish keeps failing, the answer to a user creation says the same thing in one line: `nothing new is authorised until it is, and a slave that checks it imports nothing new`. It used to say `slaves cannot sync until it is`, which was false for a slave whose panel has no client-config-dir: that slave imported the new user 12 s later.
- The retry line speaks only about the master: nothing new is published until the manifest is, so the policy this master serves has not changed, and a slave that checks it (client-config-dir on) imports nothing new. It does not say what any slave receives, because that depends on the slave: a panel without client-config-dir does not check the manifest and is not covered. It does **not** promise that a slave imports the last manifest, that no slave can sync, or that a sync now will not bring the change. A test fails if any of those claims, or any unqualified claim about what a slave receives, comes back.

### `scripts/upgrade.sh` refuses a master that runs the sync proxy `[C] scripts/upgrade.sh`

This script names one compose file and recreates `openvpn`, then `ovpn-admin`. On a master that runs the sync proxy that is wrong twice: the 8443 publish and `OVPN_ADMIN_FENCE_EXTRA_PORTS=8443` come from the override and are dropped, and the panel and proxy are left in the old network namespace, which now has only `lo`. The slave is then refused and the panel's self-test still says PASS.

A multi-file upgrade is not in this release. The script now **stops before it runs any compose command, stops anything or writes a backup**, and says why. With no proxy file present the script behaves exactly as before: the dry-run output is byte-identical to v0.4.2 apart from the backup filename's timestamp.

### An old host can upgrade again `[C] scripts/upgrade.sh, Dockerfile.openvpn, README.md`

`scripts/upgrade.sh` rebuilt the `openvpn` image with `--pull` and no build argument, so an upgrade silently moved an old host onto Alpine 3.24. On a kernel with libseccomp 2.3.1, musl 1.2.6 calls `pwritev2`, which that libseccomp refuses; SQLite then fails and the container dies.

The script now reads `ALPINE_VERSION` and passes it to the build. Unset, the command is byte-identical to before, which is proven by running the extracted logic both ways.

The README names the two separate causes: an old libseccomp needs Alpine 3.23, and an old kernel's netfilter needs `iptables-legacy`. It also lists every rebuild path that undoes the pin, including `./start.sh`, `start-with-slave.sh`, and `upgrade.sh` run without the variable.

## Upgrade notes

**Restarting the `openvpn` container ends live VPN sessions.** `ovpn-admin` can be recreated on its own.

1. **Back up first**, as for every release. No data format changes. Use `pre-v0.4.3` in the name.
2. **Update the checkout** once the `v0.4.3` tag exists: `git fetch --tags && git checkout v0.4.3`.
3. **Rebuild both images and recreate both containers:**
   ```bash
   docker compose -p openvpn-master build ovpn-admin openvpn
   docker compose -p openvpn-master up -d
   ```
   **If you recreate only part of the stack, recreate `ovpn-admin` together with `openvpn`.** This release changes the `openvpn` container (`init: true`, the zombie fix), so it is recreated, and `ovpn-admin` shares its network namespace (`network_mode: service:openvpn`). Recreated alone, `openvpn` leaves the panel in a dead namespace with only `lo`, and port 8080 resets connections:
   ```bash
   docker compose -p openvpn-master up -d openvpn ovpn-admin
   ```
   A master that runs the sync proxy must name all three, with both compose files, because `sync-proxy` shares that namespace too:
   ```bash
   docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml up -d openvpn ovpn-admin sync-proxy
   ```
4. **Check the version and the fence:**
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --version
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest | grep -E '^(admin_fence|sync)'
   ```
   Expect `0.4.3`. `admin_fence` FAILs naming any listed port that lacks its rule.
5. **On an older Docker host**, set `ALPINE_VERSION=3.23` in the checkout's `.env` before step 3, or the build returns to 3.24 and the container will not start.

**What to expect right after the upgrade.** A master that does not run the sync proxy behaves exactly as before: the new variables are unset and no rule is added. A slave that has not been given `OVPN_MASTER_HOST` now **refuses to start** with a message naming the variable, instead of waiting forever.

**The way back** is a rebuild from `v0.4.2`. The older images ignore the new files.

## Verification

Measured on the release commit, not read from the diff.

- **Root suite:** 1004 top-level tests passed, 0 failures, 26 skips (`go test -v ./...`, root package and `third_party/qr/gf256` both `ok`). Two of those tests exist because of this release's own defects: one fails if either compose file loses `init: true` on the `openvpn` service, one fails if the keeper's pending-publish line claims anything true in only one state.
- **The gate defect stays red:** the same fresh-master-and-slave order at the previous commit still ends with `the master's archive carries no policy manifest`, and never releases.
- **The credential leak stays red:** a full exec trace at the previous commit catches the login in the arguments of nine `wget` calls; on this commit it appears in none of the 106 execs after the hand-over.
- **The wait against a hostile panel:** a chunked answer, a page, a word, another time format, a silent port, a trickle, a truncated body and endless headers all fail to release it; it never hangs and writes no file.
- **The fence control still holds:** removing `deny all` from the proxy hands an unlisted caller the archive with `200` and an audit line; with it, `403` and no line.
- **`upgrade.sh`:** with a proxy file present and not named, it exits before any compose command with the message; with none, its dry-run output is byte-identical to the previous commit apart from the backup filename's timestamp.
- **The proxy in the master's namespace:** a real end-to-end sync through the pinned nginx image, `200` for a listed caller and `403` for a stranger, and a real VPN client cannot reach 8443 over IPv4 or IPv6.
- **Production:** four deployments ran the previous release; this one was not deployed to them.

## Known limitations

- **A slave still needs a master that runs the proxy.** Setting `OVPN_MASTER_HOST` alone is not enough; without the proxy the panel answers `403` or `426`.
- **Slave mode has not been run across two real hosts.** The proof is one host, with the proxy inside the master's network namespace. The published port and a real remote source address were not measured.
- **Build both slave images from the same release.** A panel older than the openvpn image is now named, not fixed.
- **An existing slave whose PKI is already present** still takes the old path; the first-start fix is scoped to a fresh slave.
- **A slave started before its master answers waits 10 minutes.** See the note under "A fresh slave now starts"; only `start-with-slave.sh` does this.
- **The sync proxy's audit cost is real:** every sync through it is recorded against the proxy's own address, because the panel records the socket address and does not trust a forwarded one. The lock and the alerts do use the forwarded address, and the record's detail now names it too, so a listed slave can be told apart; the trail's `source` field cannot. The detail repeats whatever address the caller claims, so it is only as trustworthy as the caller being a proxy.
- **Recreating `openvpn` alone strands the panel and the proxy.** They keep the old network namespace, which has only `lo`: the slave is refused and the panel's `--selftest` still says PASS. After recreating `openvpn`, recreate `ovpn-admin` and `sync-proxy` too, with both compose files, or recreate the whole stack. `scripts/upgrade.sh` now refuses to run on such a master rather than do this.
- **`key_modes` warns on a stock install** while `users.db` is world readable, which is the state `configure.sh` leaves it in because the login hook runs as `nobody`. A stock master with password authentication therefore shows **4 WARN**, and 5 until the first client connects.
- **A slave does not receive password re-hash notices**; the master owns them.
