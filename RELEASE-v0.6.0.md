# Release note: v0.6.0, the offline root

**Status: final text for v0.6.0. Not tagged, not released.** Whether and when to tag is the owner's call. This note describes branch `wt/v060gate` at `6f6ad3a`. If the owner tags, the tag goes on the newest of the commits on top of `6f6ad3a`; each of them changes documents only. No product file changed after `d432d38`: `6f6ad3a` adds a probe. **Read by someone other than its author: not as a whole.** Editor wrote it (cards `t_0fa9c1d2`, `t_ae4f2519` and `t_95ac9d65`). Backend read the lines its three later builds made wrong and named them (cards `t_1b6bba2f`, `t_bd048786` and `t_56cbbe15`). Nobody has reviewed the whole note. What is still open is listed under "Before a tag" at the end.

## Read these three things first

**1. Your server still checks every client against the old CA certificate, not against the new root.** The upgrade keeps your old self-signed CA certificate as `pki/legacy-ca.crt`. While that file is in use, the server validates every client against it: clients made before the upgrade and clients made after it. The root is the anchor for revocation, and only at a start: if the root's revocation list names your issuing certificate, the next start refuses. A server that is already running does not act on that until it is restarted. (The root has one other job: client files made from now on hold the root, and the client uses it to check the server.) `[S 3.2, N11]` `[B1]` `[B2]`

**2. Each connected user loses the VPN once, for about 15 seconds.** At the end of the upgrade the VPN container is recreated. A client that stays connected loses its tunnel once at that moment and then reconnects by itself. In the lab it was gone for 15 seconds, and 13 to 15 seconds over several runs. `[B4]`

**3. The old certificate has an end date. Before that date, every user from before the root must be renewed or revoked.** If `legacy-ca.crt` ends while the server still uses it, a running server refuses every client from that day, old files and new files alike, and the server itself does not say why (the design's limit N12; reasoned, not run). This version acts on that date, but only when the `openvpn` container starts:

- **It closes the transition by itself** at the first start at which no certificate from before the root is still valid. `legacy-ca.crt` leaves the CA file and is renamed `legacy-ca.crt.closed`, and the log says once that the transition is closed. From then on the server accepts only certificates that chain to the root, and the panel refuses to unrevoke a certificate from before the root. **The close cannot be undone without a new file for every user.** `[S D22, 11.3]` `[B5]`
- **It refuses to start** while the transition is open and `legacy-ca.crt` ends in less than 30 days or has ended. The VPN does not serve. The log names the file, the date and the way out: renew (Users, Renew) or revoke each user from before the root. When none is left, the waiting start closes the transition and goes on by itself, with no restart. `[S 7.2]` `[B5]`
- **A server that is already running acts on neither until it is restarted.** A server started more than 30 days before the date and left running into it refuses every client from that day and names no cause. N12 stands for it. `[S N12]` `[B5]`

Both ran as rows of the start script, not on a live server with clients (see "What was not measured"). Look the date up now (UPGRADING.md, v0.6.0 section, step 9) and renew or revoke your old users well before it. **If that date is less than 30 days away on the day you upgrade, the first v0.6.0 start refuses.** At that moment every user is from before the root, so the VPN stays down until each of them is renewed and its grace period has ended, or revoked. Nothing warns you before the upgrade (reasoned from the refusal's row, not run through the upgrade; see "Before a tag"). This risk is not new: on v0.5.x the same certificate is your only CA and ends on the same date. `[S 7.2, N12]` `[B5]`

## What changed

- **An offline root.** A new root certificate authority is made once, on a second computer that is not the VPN host, with `setup/root-ceremony.sh`. Its key stays on that computer's media, encrypted with a passphrase. It is not put on the VPN server, in the server's backups or in a slave's archive. After the upgrade no file under `pki/` held an encrypted key (measured). The ceremony runbook is `docs/ROOT-CA.md`. `[C setup/root-ceremony.sh]` `[B1]` `[B2]` `[B8]`
- **The key that signs your users' certificates is still on the server.** It has to be: the panel issues a certificate while you wait. The root signs a certificate for that same key, `pki/ca.crt`. No user gets a new certificate or a new file because of this upgrade. `[S 1.1, 7.4]`
- **The start refuses a bad revocation set.** In v0.5.1 the start only warned. Now the `openvpn` container does not start the VPN when `pki/crl-bundle.pem` does not hold exactly one CRL for each key in the CA file, or when `openssl verify` of the server certificate through the chain and the bundle does not say OK. The container does not exit: it waits with the VPN port closed, and its log names the cause. What this note may say about revocation is exactly this, and nothing wider: "The server refuses a revoked certificate while the CRL of the CA that issued it is in the CRL bundle the server reads. From this release the server does not start when that bundle lacks the CRL of a CA it trusts." `[S 5.5, D24, 11.4]` `[C setup/configure.sh]`
- **Three files that OpenVPN reads, made at every start.** `setup/openvpn.conf` now names `ca pki/ca-chain.crt`, `extra-certs pki/server-chain.crt` and `crl-verify pki/crl-bundle.pem`. Each is written to a temp file and renamed into place, the CRL bundle last. After the upgrade:
  - `ca-chain.crt` is `root-ca.crt`, then `legacy-ca.crt`;
  - `server-chain.crt` is the root-signed `ca.crt`, which the server sends to clients;
  - `crl-bundle.pem` is `crl.pem`, then `root-crl.pem`.

  The design first put three certificates in `ca-chain.crt` (root, `ca.crt` and `legacy-ca.crt`). Both OpenVPN versions this project ships refused that file and exited. Of the shapes tried, only root plus `legacy-ca.crt` kept old and new clients connected and revoked clients out, on both. `[C setup/openvpn.conf:8,9,13]` `[S 3.1]` `[B1]`
- **The root files are all there or none is.** If one of `root-ca.crt`, `root-crl.pem` or `root-ca.id` is missing, the start waits and names that file. It never falls back to a chain without the root. `[B3]`
- **The transition closes by itself, and a start refuses near the old certificate's end date** (point 3 above). `[S D22, 7.2]` `[B5]`
- **A CA file with two certificates of one subject is refused at the start**, with `ERROR: pki/ca-chain.crt holds two certificates with one subject, certificates <i> and <j>. OpenVPN does not load such a CA file. It is not started.` Before, such a file passed the check and OpenVPN then exited. The generated file is never like that; the check is for a file that got there another way. `[S 7.2]` `[B5]`
- **The panel can revoke the new kind of certificate.** From the upgrade on, new certificates and the CRL name their issuer by key only (D4). The easy-rsa the panel image had (3.2.3) cannot revoke such a certificate; it stops with `forbid_selfsign - signing_serial`. The panel image now installs easy-rsa 3.2.5, which can. `[B2]` `[C Dockerfile.ovpn-admin]`
- **The upgrade is two commands, with the ceremony between them.** Each command can be run first with `--dry-run`.
  - `scripts/upgrade.sh --root-request` builds the new images and writes the request for the ceremony. Nothing that runs is stopped or changed.
  - `scripts/upgrade.sh --root-bundle DIR --root-fingerprint HEX` checks the bundle, takes a backup, stops the panel, installs the root while the old VPN still serves, then recreates both containers on the new images.
  - If the second command stops for any reason, running the same command again finishes it. There are two exceptions: a stop while the server certificate is being renewed (UPGRADING.md step 8 says what to do then), and the design's limit N8 (below). `[C scripts/upgrade.sh]` `[B4]`
- **The plain upgrade refuses a master without a root.** `scripts/upgrade.sh` without the root flags stops before the plan, the backup or any change, with: `ERROR: this master has no root (none of root-ca.crt, root-crl.pem and root-ca.id is in <easyrsa>/pki), and this script does not upgrade a master to v0.6.0 without one, so it changed nothing: make the root first, as docs/ROOT-CA.md says, with --root-request and then --root-bundle DIR --root-fingerprint HEX.` A slave is not refused. `[B6]`
- **A start that fails is said at once.** While a start check makes the `openvpn` container wait, the container keeps a record, `start-wait`, with the reason. The upgrade script reads it, and the container's own state, while it waits for the VPN. When the start has failed it says so, with the reason, instead of waiting out `--mgmt-timeout` (180 seconds by default). A start that is only slow is still waited for. `[S 7.2]` `[B6]`

## What you must do

The full steps, with every command, are in UPGRADING.md, section "v0.5.x → v0.6.0". In short:

1. **Dry run, then the request.** `sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request --dry-run`, read the plan, then run it again without `--dry-run`.
2. **Hold the ceremony** on a second computer, as `docs/ROOT-CA.md` says. It gives you a `root-bundle` directory and a fingerprint on paper.
3. **Dry run, then the install.** Copy `root-bundle` into `easyrsa_master/root-in/`. Run `sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper> --dry-run`. The plan shows the backup path. Then run it without `--dry-run`. Every connected tunnel drops once at its last step.
4. **Keep the two backups it makes.** The script writes `DIR/backups/pre-v0.6.0-<UTC time>.tar.gz` (mode 600) with `easyrsa_master`, `ccd_master` and `audit_master` as they were just before the install. Not the state directory: copy that yourself. The installer also keeps your old server certificate and key in `easyrsa_master/pki/server-backup-<digits>/`.
5. **Confirm the server certificate in the panel** once you have seen a client connect. The installer renewed it.
6. **Write down two dates:** the signed-until date the installer prints at its end, and the end date of `legacy-ca.crt`. Renew or revoke every user from before the root well before the second date. The transition then closes at the next start (point 3 above).

**If your master runs the sync proxy, steps 1 and 3 do not work for you.** Every master with slaves runs it. `scripts/upgrade.sh` refuses such a master in these modes too, and changes nothing `[B9]`. Do the same steps by hand: UPGRADING.md, v0.6.0 section, "A master that runs the sync proxy". Its request, install and recreate are the commands the slave run used on its master `[B7]`. Its build, check, backup and rollback are the script's steps, read from its source, and were not run on such a master.

## What was measured

Each figure is quoted from the board card in its tag. "Old client" is a client made on v0.5.1 that keeps its v0.5.1 file unchanged. Every client in these rows was the Linux `openvpn` client of the same image as the server, except in the slave rows, where it was the client of the v0.5.1 image (2.7.10).

| What | Result | Measured on | Source |
|---|---|---|---|
| CA-file shape root + `legacy-ca.crt` (the one built) | old client 3/3 pings, new client 3/3, both revoked clients refused (`certificate revoked`) | OpenVPN 2.7.10-r0 and 2.6.23-r1 | `[B1]` |
| CA-file shape root + `ca.crt` + `legacy-ca.crt` (the first design) | the server exits at start: `Cannot load CA certificate file ... (entry 3 did not validate)` | OpenVPN 2.7.10-r0 and 2.6.23-r1 | `[B1]` |
| Mutations of the chain order and the bundle | 5 of 5 caught | Go rows on `75878cc`, easy-rsa 3.2.5 | `[B1]` |
| Root rows (Go) | 10 PASS, 0 FAIL, 33 of 33 subtests, including 18 installer stop points killed with SIGKILL | panel image of `2d59dc1` (easy-rsa 3.2.5) | `[B2]` |
| Revoke of a key-only certificate | FAIL on easy-rsa 3.2.3 (`forbid_selfsign - signing_serial`), PASS on 3.2.5 | panel images of `07d4e45` and `2d59dc1` | `[B2]` |
| Upgrade in place of a v0.5.1 install (O1 probe) | 0 failures; old client 3/3, new client 3/3, both revoked clients refused, 0 `error 20` lines | `2d59dc1`, OpenVPN 2.7.10 and 2.6.23 | `[B2]` |
| The root revokes the issuing certificate | the running server still let the new client in; the next start refused with `error 23 ... certificate revoked` | `2d59dc1`, OpenVPN 2.7.10 and 2.6.23 | `[B2]` |
| Full test suite | 1216 PASS, 0 FAIL, 69 SKIP (the root rows skip there: no easy-rsa in that image) | `2d59dc1` and `550ebef` | `[B2]` `[B3]` |
| Upgrade from a real v0.5.1 install (`0f664e7`), by hand with `docker compose` | old client 3/3 before, during and after; 0 start-script ERROR or WARNING lines | images built from `550ebef` | `[B3]` |
| Kill table, by hand | 19 of 19 pass: 18 stop points plus the way back (K2), each a real `docker kill --signal KILL` (exit 137) | images built from `550ebef` | `[B3]` |
| One root file removed at a time | the start waits naming that file; 0 serve lines after 45 s; the client is refused | images built from `550ebef` | `[B3]` |
| Upgrade through `scripts/upgrade.sh` from a real v0.5.1 install | 0 failures; old client 3/3 before, after the request, after the install and after a second run; `--root-bundle` took 28 s | `8235e1d` (script blob same as `703308a`), OpenVPN 2.7.10 | `[B4]` |
| A client connected through the whole upgrade | tunnel lost once, at the recreate, for 15 s (13 to 15 s over the runs); 3 tunnels made in all | `8235e1d`, OpenVPN 2.7.10 | `[B4]` |
| Kill table through the real script | 19 of 19 pass, SIGKILL on every row (exit 137); 18 of 18 rows left the same files and gave the same next result as the hand-run table | `703308a`, OpenVPN 2.7.10 | `[B4]` |
| The first kill table through the script | 9 of 19; one failure was a real defect (a recreate raced the first-started `openvpn` and left easy-rsa's lock file), fixed in `703308a`; the other nine were the test harness | `c7b9a0e` | `[B4]` |
| The two dry runs | 0 files changed, 0 containers changed, 0 docker events, 0 archives written | `8235e1d` | `[B4]` |
| A second `--root-bundle` run | only `crl.pem`, `crl.der` and `crl-bundle.pem` change; 11 trust files unchanged; no second server backup | `8235e1d` | `[B4]` |
| Full test suite | 1227 PASS, 0 FAIL, 69 SKIP | `703308a` | `[B4]` |
| The close of the transition and the end-date refusal, as rows of the start script | 13 new rows: 12 of 13 fail on `7f04afb`; on `b80f216` all 13 pass (one of them, the easy-rsa row, in the panel image only). Expired `legacy-ca.crt` with 2 valid clients from before the root: the start closes the transition and goes on. `legacy-ca.crt` ending in 10 days with such a client valid: the exact refusal, and no start for 2.5 s; once that client is revoked, the same start closes and goes on. After the close, an unrevoke of a certificate from before the root: refused, HTTP 400, files unchanged. Two certificates of one subject: refused, in 3 shapes | Go container; the same 13 rows in both `openvpn` images (OpenSSL 3.5.10), and with every root row in the panel image (easy-rsa 3.2.5) | `[B5]` |
| Mutations of the count | 5 of 5 caught: `-no_check_time` dropped, the dates checked together, the client's date dropped, the old certificate's date dropped, the refusal put before the close | `b80f216` | `[B5]` |
| Full test suite | 1239 PASS, 0 FAIL, 70 SKIP | `b80f216` | `[B5]` |
| The plain upgrade of a master without a root | refused: 0 files, 0 containers and 0 docker events changed, 0 backups; old client 3/3. With the root flags: status 0, old client 3/3 | `d432d38`, real containers (`probes/upgrade-sh-gate.sh`, 0 failures) | `[B6]` |
| A start forced to fail, through the script | a wait (a root file moved aside): said on attempt 3, about 11 s after the wait began (14 s in an earlier run), with its reason; before the change, 180 s and no reason. An exit (a stale easy-rsa lock file, exit 17): said in about 2 s, with `ERROR: lock-file exists!`; before, a false `'nc' tool is missing`. Healthy starts: status 0, no false report | `d432d38`, real containers, the plain path of a master that had its root | `[B6]` |
| Full test suite | 1243 PASS, 0 FAIL, 70 SKIP | `d432d38` | `[B6]` |
| Two slaves under a master with its root, one upgraded in place, one fresh | each served; the old client, the new client and the later-revoked client (before its revoke) 3/3 through each, 6 tunnels; 10 trust files equal to the master's | images of `d432d38`, the shipped compose files, sync every 20 s | `[B7]` |
| A revoke on the master reaches the slaves | the bundle arrived after about 10 s and about 0 s; the revoked client was refused (`certificate revoked`), already before the slave's restart; the old client 3/3 | the same | `[B7]` |
| A v0.6.0 slave of a v0.6.0 master without a root (that master started by hand) | it serves; old client 3/3 | the same | `[B7]` |
| A v0.6.0 slave of a v0.5.1 master | it waits with the port closed (`the CA file pki/ca-chain.crt cannot be read`); once the master had its root, it served by itself; old and new client 3/3 | the same | `[B7]` |
| Five bad states on a slave: the root's CRL or the issuing CRL missing from the bundle; `root-crl.pem`, `root-ca.id` or `root-ca.crt` gone | each: 0 listeners after 45 s, the line names the file, `start-wait` written, the client refused; the next sync repaired each in 9 to 13 s | the same | `[B7]` |
| The slave run of record | 0 failures; 19 tunnels, each 3 of 3 pings | probe `6f6ad3a` on the images of `d432d38` | `[B7]` |
| The ceremony, once, on throwaway folders, no network | `init`, `sign` answered `no` and `yes`, `copy`, a renewal `sign`, and the refusals, as `docs/ROOT-CA.md` lists them; the bundle holds no private key; the root key is encrypted (AES-256-CBC, PBKDF2) | an `openvpn` image whose `root-ceremony.sh` is byte for byte this tree's | `[B8]` |

## What was not measured

- **Client apps other than the Linux `openvpn` client.** OpenVPN Connect, Tunnelblick, and the Windows, macOS, iOS and Android apps were not run against a server that sends the issuing certificate. Neither was any client older than 2.6. `[S 11.1]` `[B4]`
- **OpenVPN 2.6.23 through the upgrade path.** The upgrade and the kill tables ran on OpenVPN 2.7.10 only. 2.6.23 ran in the shape rows and the O1 probe. `[B3]` `[B4]`
- **A slave in these cases:** OpenVPN 2.6.23; the default sync period of 600 s (the lab synced every 20 s); `scripts/upgrade.sh` on a slave; a slave on a second host; a v0.5.1 slave left under a v0.6.0 master and then restarted; the root CRL's date exception at the import. `[B7]`
- **The close and the end-date refusal on a live server with clients.** They ran as rows of the start script, in the Go container and inside the shipped images. No client connected through a server that had just closed its transition. The CA file after the close, root then issuing certificate, ran with a new client in the shape rows `[B1]`, not after a real close. `[B5]`
- **A failed start on the `--root-bundle` path.** The script's report of a failed start ran on real containers on the plain path of a master that had its root. On the root path it ran as a Go row only. The kill table was not run again after `d432d38`. `[B6]`
- **A finished upgrade rolled back.** UPGRADING.md step 14 ran once, after an install stopped inside step 3 (row K2, on v0.5.1). The rollback of a finished install is reasoned, not run (P13). `[B3]` `[B4]` `[S 11.1]`
- **The by-hand path of a master that runs the sync proxy, in full.** Its build, the installer's check, the backup, a stop in the middle of the install and the rollback did not run on such a master. Its request, install and recreate did `[B7]`. `[B9]`
- **Other ways to run the script:** the older `docker-compose` V1, registry images (the pull path), and an upgrade straight from v0.5.0. Every row started from v0.5.1. `[B4]`
- **A running server reaching the end date of `legacy-ca.crt`** with the transition open. Reasoned, not run. (A start with that certificate already expired ran as a row of the start script: it closes the transition. `[B5]`) `[S N11, N12]`
- **A theft of the issuing key.** Every sentence below about a stolen key is the design's reasoning. `[S 1.3]`

## Rollback

There are two ways back. Both are in UPGRADING.md, v0.6.0 section, step 14, with every command.

**Only before the transition has closed.** After the close (point 3) there is no way back without a new file for every user: the old certificate is no anchor any more, and v0.5.x would need it. The file is then named `legacy-ca.crt.closed`, so the copy in the first way finds no `legacy-ca.crt`. `[S 11.1, 11.3]` `[B5]`

- **The design's way (keeps what you did on v0.6.0):**

  ```bash
  docker compose -p openvpn-master stop
  sudo cp -p easyrsa_master/pki/legacy-ca.crt easyrsa_master/pki/ca.crt
  git checkout <your old version>
  docker compose -p openvpn-master up -d --build
  ```

  Old files work again. A file downloaded on v0.6.0 does not: download it again on v0.5.x. Certificates issued on v0.6.0 stay valid. After an interrupted install there is more to do first; step 14 says what. This way back ran once, after an install stopped inside step 3 (K2: the old client got 3 of 3 pings on v0.5.1). It has not been run after a finished install. `[S 11.1]` `[B3]` `[B4]`
- **Restore the backup archive (returns the data to the moment before the install):**

  ```bash
  docker compose -p openvpn-master stop
  sudo mv easyrsa_master easyrsa_master.failed-upgrade && sudo mv ccd_master ccd_master.failed-upgrade && sudo mv audit_master audit_master.failed-upgrade
  sudo tar -xzf backups/pre-v0.6.0-<UTC time>.tar.gz -C .
  git checkout <your old version>
  docker compose -p openvpn-master up -d --build
  ```

  Everything you did on v0.6.0 is lost from the PKI, revocations included: a user you revoked since is valid again. Use it only if the data itself is damaged. Not run for v0.6.0.

## What this release does not do

- **It does not take the signing key off the server.** "The key that signs your users' certificates is still on the server. It has to be: the panel issues a certificate while you wait." `[S 11.4]`
- **It does not spare you a re-issue after a theft.** "If that key is stolen, every user still needs a new file. The root does not save you that." "A stolen issuing key can be used to pose as your server until the signed-until date. The root cannot shorten that for clients." `[S 11.4]`
- **It does not let the root validate clients yet** (point 1 above). "Until the last certificate from before this release is renewed or expires, your server also trusts its old CA certificate." The design says the panel counts those certificates; that count is not built in the panel. The installer prints it at its end. `[S 11.4, 7.4]`
- **Its start does not refuse a master without a root.** Only `scripts/upgrade.sh` does. A v0.5.1 master started by hand on the v0.6.0 images, with no root, served its clients as v0.5.x does, and so did its v0.6.0 slave. The design wants that start to wait (D12). `[B6]` `[B7]`
- **It does not make a root on a fresh install.** That path is not built. `[B1]`
- **The panel shows nothing new about the root.** No signed-until date, no count, no `root_ca` line in the self-test. `[B1]`
- **No recovery commands yet.** `--replace-root`, `--root-stage`, `--root-unstage`, `--root-status` and `--new-issuing-key` refuse with a sentence and change nothing. `[B1]`

Two dates you must not miss, in the design's words: "If nobody holds a ceremony before the signed-until date, every client is refused that day." "If you lose the root, every user needs a new file before that date." The ceremony signs for 1095 days by default (`setup/root-ceremony.sh`). Renewing before that date (SPEC 9.0) has not been run in this build. `[S 11.4, 1.2]` `[C setup/root-ceremony.sh]`

## Known limits, quoted from the design

From SPEC.md, revision 8, section 7.3, "Known limits of the installer's crash safety":

> These eleven points are known and accepted, not open work: a builder must not treat any of them as a new requirement, and a reader must not take the installer for crash-proof.

The two that touch every owner:

> **N11. During the transition the server validates every client against the old self-signed certificate, not against the root.**

> **N12. The old anchor has an end date of its own, and a server that runs into it refuses every client.**

The other nine (N2, N4 to N10, K3) cover the installer's stop points and refusals, a slave's import, and a few missing messages. Read them in the design before you rely on the installer. One of them is an exception to "run the same command again": **N8.** "An old `ca.crt` without basicConstraints is refused at step 4, after steps 1 to 3 have written. Such an install is left interrupted (S4), the same command never finishes, and the way out is the way back, 11.1 step 14." The design accepts it on the reason that easy-rsa writes that extension into every CA certificate it makes (reasoned, not run).

One more, found by the build and not in the design's list: **a stale easy-rsa lock file stops a v0.6.0 start** (exit 17). It can happen when the `openvpn` container is stopped or killed while its start runs `easyrsa gen-crl`: a power cut, or a `docker compose restart` during a start. The upgrade script avoids it on its own path, and from `d432d38` it reports such a start at once, with `ERROR: lock-file exists!` `[B6]`. The start script does not handle it yet. `[B4]`

## Before a tag

These are open. Each one makes a sentence of this note, of UPGRADING.md or of `docs/ROOT-CA.md` weaker than the design's, or is a question the design does not answer. Each was found by the card in its tag. Where a card proposed a follow-up, it is named; this note does not say whether that follow-up exists.

1. **A master that runs the sync proxy has no scripted way to v0.6.0; it has a by-hand one.** `scripts/upgrade.sh` refuses such a master in every mode, the root modes included (ran against a stand-in container, not a real master `[B9]`). The by-hand path is in UPGRADING.md, v0.6.0 section, "A master that runs the sync proxy". Its request, install and recreate were proved on a real master in the slave run, `probes/slave-v060.sh` `[B7]`. Its build, the installer's check, the backup and the rollback are the script's steps, read from its source, and were not run on such a master. Every master with slaves takes this path.
2. **The slave's import of 6.4 is not built.** A slave writes the files of the master's archive in place, as v0.5.1 does, and checks nothing new. A bad pair from the master is caught only at the slave's next start. Follow-up proposed in `[B7]`.
3. **A slave without `pki/crl.pem` exits instead of waiting.** Its panel then cannot sync, so the sync cannot repair it (measured: `crl.pem` did not come back). It never serves, but it needs a hand. A decision for Conductor, proposed in `[B7]`.
4. **A v0.6.0 slave of a v0.5.x master** waits with `the CA file pki/ca-chain.crt cannot be read`, where the design's 6.4 has a line that names the missing root, and on a fresh slave that wait writes no `start-wait` record, so the script cannot see it. `[B7]`
5. **On a slave, the CRL set check picks its chain by the presence of `legacy-ca.crt`**, where 7.4 says the transition is read from `ca-chain.crt`. A slave keeps a stale `legacy-ca.crt` after its master has closed the transition, and is reasoned to wait once that certificate ends (reasoned, not run). Follow-up proposed in `[B5]`.
6. **The start does not refuse a master without a root (D12).** Only the script does ("What this release does not do"). `[B6]` `[B7]`
7. **Nothing warns before an upgrade whose old CA certificate ends within 30 days.** Its first v0.6.0 start refuses (point 3). Whether the script should refuse or warn first is not in the design. A question for Conductor, from `[B5]`.
8. **The panel does not read the `start-wait` record**; only the upgrade script does. The design has the page show a failed start (SPEC 7.2, section 10). `[B6]`
9. **The ceremony's `init` shows no passphrase prompt**, and a mistyped confirmation ends with no message and leaves the stick unusable until its `pki` folder is removed. `docs/ROOT-CA.md` tells the owner both. The design says `init` asks for the passphrase twice. Follow-up proposed in `[B8]`.
10. **No start check refuses a root key under `pki/`** (SPEC 7.2, item 7). No line of this tree carries that check (read). `[B8]`

## Legend of tags

| Tag | Source | Where |
|---|---|---|
| `[S x]` | the design, `SPEC.md` revision 8, section or limit `x` | `/home/hermes/projects/ovpn-admin-evidence/v060-rootca/SPEC.md` |
| `[C file]` | the code at `6f6ad3a` (its product files are those of `d432d38`) | this repository |
| `[B1]` | card `t_1f0fe656`, the root build, and Conductor's ruling 1 on the CA-file shape | board, comments 386 and after |
| `[B2]` | card `t_89f2d862`: the key-only revoke row, the O1 probe and the suite on `2d59dc1` | board |
| `[B3]` | card `t_a3f413df`: the upgrade from v0.5.1 by hand, the kill table, the all-or-nothing rows | board |
| `[B4]` | card `t_e190ed50`: `scripts/upgrade.sh`, its dry runs, its kill table, the 15-second drop, the lock-file fix | board, and `HANDOFF-t_e190ed50.md` |
| `[B5]` | card `t_1b6bba2f`: the close of the transition (D22), the end-date refusal and the one-subject refusal, commit `b80f216` | board, comment 404, and `HANDOFF-t_1b6bba2f.md` |
| `[B6]` | card `t_bd048786`: the refusal of a master without a root and the `start-wait` record, commit `d432d38` | board, comment 406, and `HANDOFF-t_bd048786.md` |
| `[B7]` | card `t_56cbbe15`: one real slave on v0.6.0, probe `6f6ad3a` | board, comment 407, and `HANDOFF-t_56cbbe15.md` |
| `[B8]` | card `t_e32384e5`: `docs/ROOT-CA.md` and its ceremony run, commit `13e4eb0` | board, comment 405 |
| `[B9]` | card `t_95ac9d65`: the by-hand path of a master that runs the sync proxy (UPGRADING.md), and the script's refusal of such a master, run in every mode against a running container labelled as the `sync-proxy` service of a throwaway project (exit status 1, no backup) | board |
