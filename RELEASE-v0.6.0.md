# Release note: v0.6.0, the offline root

**Status: DRAFT. Not released, not tagged.** Whether and when to tag is the owner's call. This note describes branch `wt/v060gate` at `8235e1d`. Some of what the design asks for is not built yet; each gap is named below, and the list "Before a tag" at the end collects them.

## Read these three things first

**1. Your server still checks every client against the old CA certificate, not against the new root.** The upgrade keeps your old self-signed CA certificate as `pki/legacy-ca.crt`. While that file is in use, the server validates every client against it: clients made before the upgrade and clients made after it. The root is the anchor for revocation, and only at a start: if the root's revocation list names your issuing certificate, the next start refuses. A server that is already running does not act on that until it is restarted. (The root has one other job: client files made from now on hold the root, and the client uses it to check the server.) `[S 3.2, N11]` `[B1]` `[B2]`

**2. Each connected user loses the VPN once, for about 15 seconds.** At the end of the upgrade the VPN container is recreated. A client that stays connected loses its tunnel once at that moment and then reconnects by itself. In the lab it was gone for 15 seconds, and 13 to 15 seconds over several runs. `[B4]`

**3. The old certificate has an end date, and the transition must be closed before it.** If `legacy-ca.crt` ends while the server still uses it, the server refuses every client from that day, old files and new files alike, and the server itself does not say why (the design's reasoning, not run). **This version cannot close the transition, and its start does not yet refuse when that date is near or has passed.** The design has both: a start that refuses when the date has passed or is less than 30 days away (SPEC 7.2), and the close of the transition (D22). Neither is built. This risk is not new: on v0.5.x the same certificate is your only CA and ends on the same date. Look the date up now (UPGRADING.md, v0.6.0 section, step 9) and make sure a later version has closed the transition before it. `[S 7.2, N12, D22]`

## What changed

- **An offline root.** A new root certificate authority is made once, on a second computer that is not the VPN host, with `setup/root-ceremony.sh`. Its key stays on that computer's media, encrypted with a passphrase. It is not put on the VPN server, in the server's backups or in a slave's archive. After the upgrade no file under `pki/` held an encrypted key (measured). `[C setup/root-ceremony.sh]` `[B1]` `[B2]`
- **The key that signs your users' certificates is still on the server.** It has to be: the panel issues a certificate while you wait. The root signs a certificate for that same key, `pki/ca.crt`. No user gets a new certificate or a new file because of this upgrade. `[S 1.1, 7.4]`
- **The start refuses a bad revocation set.** In v0.5.1 the start only warned. Now the `openvpn` container does not start the VPN when `pki/crl-bundle.pem` does not hold exactly one CRL for each key in the CA file, or when `openssl verify` of the server certificate through the chain and the bundle does not say OK. The container does not exit: it waits with the VPN port closed, and its log names the cause. What this note may say about revocation is exactly this, and nothing wider: "The server refuses a revoked certificate while the CRL of the CA that issued it is in the CRL bundle the server reads. From this release the server does not start when that bundle lacks the CRL of a CA it trusts." `[S 5.5, D24, 11.4]` `[C setup/configure.sh]`
- **Three files that OpenVPN reads, made at every start.** `setup/openvpn.conf` now names `ca pki/ca-chain.crt`, `extra-certs pki/server-chain.crt` and `crl-verify pki/crl-bundle.pem`. Each is written to a temp file and renamed into place, the CRL bundle last. After the upgrade:
  - `ca-chain.crt` is `root-ca.crt`, then `legacy-ca.crt`;
  - `server-chain.crt` is the root-signed `ca.crt`, which the server sends to clients;
  - `crl-bundle.pem` is `crl.pem`, then `root-crl.pem`.

  The design first put three certificates in `ca-chain.crt` (root, `ca.crt` and `legacy-ca.crt`). Both OpenVPN versions this project ships refused that file and exited. Of the shapes tried, only root plus `legacy-ca.crt` kept old and new clients connected and revoked clients out, on both. `[C setup/openvpn.conf:8,9,13]` `[S 3.1]` `[B1]`
- **The root files are all there or none is.** If one of `root-ca.crt`, `root-crl.pem` or `root-ca.id` is missing, the start waits and names that file. It never falls back to a chain without the root. `[B3]`
- **The panel can revoke the new kind of certificate.** From the upgrade on, new certificates and the CRL name their issuer by key only (D4). The easy-rsa the panel image had (3.2.3) cannot revoke such a certificate; it stops with `forbid_selfsign - signing_serial`. The panel image now installs easy-rsa 3.2.5, which can. `[B2]` `[C Dockerfile.ovpn-admin]`
- **The upgrade is two commands, with the ceremony between them.** Each command can be run first with `--dry-run`.
  - `scripts/upgrade.sh --root-request` builds the new images and writes the request for the ceremony. Nothing that runs is stopped or changed.
  - `scripts/upgrade.sh --root-bundle DIR --root-fingerprint HEX` checks the bundle, takes a backup, stops the panel, installs the root while the old VPN still serves, then recreates both containers on the new images.
  - If the second command stops for any reason, running the same command again finishes it. There are two exceptions: a stop while the server certificate is being renewed (UPGRADING.md step 8 says what to do then), and the design's limit N8 (below). `[C scripts/upgrade.sh]` `[B4]`

## What you must do

The full steps, with every command, are in UPGRADING.md, section "v0.5.x → v0.6.0". In short:

1. **Dry run, then the request.** `sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request --dry-run`, read the plan, then run it again without `--dry-run`.
2. **Hold the ceremony** on a second computer. It gives you a `root-bundle` directory and a fingerprint on paper.
3. **Dry run, then the install.** Copy `root-bundle` into `easyrsa_master/root-in/`. Run `sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper> --dry-run`. The plan shows the backup path. Then run it without `--dry-run`. Every connected tunnel drops once at its last step.
4. **Keep the two backups it makes.** The script writes `DIR/backups/pre-v0.6.0-<UTC time>.tar.gz` (mode 600) with `easyrsa_master`, `ccd_master` and `audit_master` as they were just before the install. Not the state directory: copy that yourself. The installer also keeps your old server certificate and key in `easyrsa_master/pki/server-backup-<digits>/`.
5. **Confirm the server certificate in the panel** once you have seen a client connect. The installer renewed it.
6. **Write down two dates:** the signed-until date the installer prints at its end, and the end date of `legacy-ca.crt`. The transition must be closed before the second date, and this version cannot close it (point 3 above).

## What was measured

Each figure is quoted from the board card in its tag. "Old client" is a client made on v0.5.1 that keeps its v0.5.1 file unchanged. Every client in these rows was the Linux `openvpn` client of the same image as the server.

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

## What was not measured

- **Client apps other than the Linux `openvpn` client.** OpenVPN Connect, Tunnelblick, and the Windows, macOS, iOS and Android apps were not run against a server that sends the issuing certificate. Neither was any client older than 2.6. `[S 11.1]` `[B4]`
- **OpenVPN 2.6.23 through the upgrade path.** The upgrade and the kill tables ran on OpenVPN 2.7.10 only. 2.6.23 ran in the shape rows and the O1 probe. `[B3]` `[B4]`
- **A slave.** No slave has been run on v0.6.0, in any row. `[B3]` `[B4]`
- **A finished upgrade rolled back.** UPGRADING.md step 14 ran once, after an install stopped inside step 3 (row K2, on v0.5.1). The rollback of a finished install is reasoned, not run (P13). `[B3]` `[B4]` `[S 11.1]`
- **Other ways to run the script:** the older `docker-compose` V1, registry images (the pull path), and an upgrade straight from v0.5.0. Every row started from v0.5.1. `[B4]`
- **The day `legacy-ca.crt` expires** with the transition open. Reasoned, not run. `[S N11, N12]`
- **A theft of the issuing key.** Every sentence below about a stolen key is the design's reasoning. `[S 1.3]`

## Rollback

There are two ways back. Both are in UPGRADING.md, v0.6.0 section, step 14, with every command.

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
- **It does not close the transition, and it does not refuse a start near the end date of `legacy-ca.crt`** (point 3 above). `[S 7.2, D22, N12]`
- **It does not yet refuse a master without a root.** The design wants a v0.6.0 master to wait until it has a root. That is not built. If you run `scripts/upgrade.sh` without the root flags, you get v0.6.0 without a root: one CA, as in v0.5.x, with the new start check. `[B3]` `[B4]`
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

One more, found by the build and not in the design's list: **a stale easy-rsa lock file stops a v0.6.0 start** (exit 17). It can happen when the `openvpn` container is stopped or killed while its start runs `easyrsa gen-crl`: a power cut, or a `docker compose restart` during a start. The upgrade script avoids it on its own path. The start script does not handle it yet. `[B4]`

## Before a tag

These are open, and each one makes a sentence of this note or of UPGRADING.md weaker than the design's:

1. **`docs/ROOT-CA.md` does not exist.** The ceremony runbook, which the script, the installer and the start's error lines point to, is not written.
2. **The close of the transition (D22) and the start refusal on the end date of `legacy-ca.crt` are not built** (point 3).
3. **A slave has not been run** on v0.6.0.
4. **The `start-wait` record is not built.** When the new `openvpn` does not serve after the recreate, the script waits the whole `--mgmt-timeout` (180 s by default) before it says `the VPN is NOT serving`, where the design says at once. `[B4]`
5. **A master without a root is not refused** (the plain path upgrades it without a root). `[B4]`

## Legend of tags

| Tag | Source | Where |
|---|---|---|
| `[S x]` | the design, `SPEC.md` revision 8, section or limit `x` | `/home/hermes/projects/ovpn-admin-evidence/v060-rootca/SPEC.md` |
| `[C file]` | the code at `8235e1d` | this repository |
| `[B1]` | card `t_1f0fe656`, the root build, and Conductor's ruling 1 on the CA-file shape | board, comments 386 and after |
| `[B2]` | card `t_89f2d862`: the key-only revoke row, the O1 probe and the suite on `2d59dc1` | board |
| `[B3]` | card `t_a3f413df`: the upgrade from v0.5.1 by hand, the kill table, the all-or-nothing rows | board |
| `[B4]` | card `t_e190ed50`: `scripts/upgrade.sh`, its dry runs, its kill table, the 15-second drop, the lock-file fix | board, and `HANDOFF-t_e190ed50.md` |
