# Release note: v0.5.0, the VPN port takes tls-crypt-v2 only, and every client config is re-issued once

**Status: not yet published.** Written before the tag; the tag and the push are what publish it. Both images change and ship in one release. The code is `94c2312` on `wt/v050spec` (13 commits on `eb86d0a`, the released v0.4.4, then the fix series, the key-leak fix `fc2ac43`, the `scripts/upgrade.sh` guard fixes `5da0e6b` and `94c2312`); this note is the commit on top of it, and it changes this one file only. It is built from the design in `SPEC.md` revision 3 (sha256 `c5b3e5134bd34ac53dc29940d43c2dad56ed970e8f072a168dbe56e91bd94fd3`). Publishing a release does not upgrade any server; every upgrade step in [UPGRADING.md](UPGRADING.md#v044--v050) is yours to run. Tags in square brackets point at a report: the legend is the last section.

## What this release is, and what it is not

**This release stops every client config you have handed out. Every existing client config stops working at the upgrade, and every user is offline until they get their new file. There is no overlap window: the owner decided a cut off at once, and no server accepts the old and the new wrap side by side** (the one exception is a slave left on v0.4.4: see Upgrade notes). `[DD D1]` `[SP 5]` A new file cannot be made before the upgrade, because the server key it needs does not exist before v0.5.0. How long a user is offline is how fast you deliver the new files. `[SP 5]`

Two changes on the VPN port, in one release because of the first: `tls-crypt-v2` forces the re-issue, and the second could not have shipped earlier on its own, because on the `tls-auth` server of v0.4.4 it would have broken every client. It rides with the release that re-issues every file anyway:

1. **`tls-crypt-v2` replaces `tls-auth`.** The server has a key of its own for it, which is generated, recorded and checked at every start. Each config download carries a fresh client key made with it, where before every config carried the same `ta.key`. `[C setup/openvpn.conf, templates/client.conf.tpl]` `[SP 1, 3]`
2. **`auth SHA256`** on the VPN port. `[C setup/openvpn.conf]` Said precisely: on the server of this release `auth SHA256` asks nothing of a client, because `tls-crypt-v2` always authenticates the handshake packets with HMAC-SHA256 whatever `auth` says (a new file with no `auth` line connects). The re-issue is for `tls-crypt-v2`, and for nothing else. The line is there so that a later edit which brings back an option that takes its digest from `auth` cannot bring SHA-1 back with it, and the start gate refuses a server config without it. On the old `tls-auth` server, `auth SHA256` alone would have refused every client until each file got a one-line edit; that is why the two were not scheduled apart. `[SP 4]`

With them: a start gate that refuses an unreadable or damaged key instead of interpreting it, a digest file beside the key (`tls-crypt-v2-server.key.sha256`), the `scripts/upgrade.sh` guard `--accept-client-reissue` (`--yes` does not stand in for it), and a 16th self-test check, `handshake_wrap`.

**What this release does NOT do, and a reader may assume it does:**

- **It does not add post-quantum key agreement and does not enforce it.** A client with OpenSSL 3.5 or newer already negotiated the hybrid `X25519MLKEM768` with a v0.4.4 server and still does; an older client falls back to a classical key agreement and still connects. There is no `tls-groups` line: the owner decided to allow the fallback and not enforce it. `[DD D2]` `[SP 13]` Measured live on a real connection (OpenVPN 2.7.9, no `tls-groups` line): `key agreement: X25519MLKEM768`. `[LP]`
- **It does not harden the data channel.** Data packets were AEAD in v0.4.4 and are AEAD now. `[SP 4]`
- **A client key is not a lock per user.** The server does not check whose key it is, and a revoked user is refused by the certificate, as before. One client's wrap key cannot be withdrawn alone: withdrawing all of them means a new server key, which is a full second re-issue. `[SP 3]`
- **It does not tell an old client why it is refused.** The wrap is refused before TLS, so no text of ours reaches the client. On TCP, the default, the Linux client is reset at once and retries about every 4 seconds without end; on UDP it waits out its handshake window and blames the network. Both measured with the Linux `openvpn` client only. `[SP 0, 5]` Tell your users before you upgrade: the note to send is step 1 of the section in [UPGRADING.md](UPGRADING.md#v044--v050).

## What changes

- **`tls-crypt-v2` on the VPN port, `tls-auth` and `key-direction` gone.** `setup/openvpn.conf` now has `tls-crypt-v2 /etc/openvpn/easyrsa/pki/tls-crypt-v2-server.key` and `auth SHA256`. `[C setup/openvpn.conf]` The shared `pki/ta.key` stays on disk, so that a rollback works; nothing in v0.5.0 reads it. `[SP 6]`
- **The server key is generated, not assumed.** A fresh install makes the CA, the server certificate, the DH, the v2 server key (`0600`) and its digest (`0644`), prints `start gate: tls-crypt-v2 only, auth SHA256; record handshake-wrap written`, and reaches `Initialization Sequence Completed`; the record's `server_key_sha256` equals the key's. `[LS]` `[Q3]` On an existing PKI the first start does **not** create the key: the container stops with one error line that says what the next step costs, and the operator runs the init command once (`setup/tls-crypt-v2-init.sh`, run with `docker compose run --rm --no-deps --entrypoint`; exact line in UPGRADING step 6). Run again on a good key it changes nothing and exits 0. It refuses on a slave. `[LS]` `[Q2]` The key is never regenerated for you: a new key would end every config handed out since the upgrade.
- **A damaged key stops the start.** Exit 1, the message names the digest mismatch, and the stale record is removed. `[LS]` `[Q2]` **A key whose body was damaged but whose digest was untouched is refused.** That is the reason this release carries the check: before it, such a key **loaded silently as a different key**, the server started, the self-test said PASS, and every new config was refused. `[LP]`
- **The key check reads the whole key, not just its header.** 7 of 7 damaged shapes refused, each with its own reason, and a good key passes. `[Q1]` QA re-measured 25 key shapes on OpenVPN 2.7.10, 2.6.23 and 2.7.9: **0 of 75** passed the check but were refused by the daemon. `[Q1]` Each start compares the key with `tls-crypt-v2-server.key.sha256`; the start never writes that file for you, because a damaged key would then vouch for itself. A key damaged before its digest was written is not caught. `[C setup/tls-crypt-v2.sh]` `[SP 1.2]`
- **The start gate refuses a server config it cannot read for certain.** A mounted `openvpn.conf` that still has `tls-auth`, has a `tls-crypt` line, has no or two `tls-crypt-v2` lines, or has an `auth` line that is missing, doubled or not SHA256, SHA384 or SHA512, stops the container with a named reason. The gate refuses a file in which its reading and the daemon's could differ. `[C setup/configure.sh]` `[SP 1.3]`
- **`scripts/upgrade.sh` refuses to start without `--accept-client-reissue`.** 0 backups, no key, nothing built, and the message names the flag and says `--yes` does not stand in for it. With `--dry-run --accept-client-reissue` it prints the plan and creates nothing. `[LS]` `[Q2]` Its failure text no longer tells you to restore the backup once the key exists: that restore would throw the key away. `[C scripts/upgrade.sh]` `[SP 6]`
- **The server key is never written to the container log.** Measured on a real master: 0 of 3 key body lines on a fresh install and on a restart, and 0 of 3 on every refused start (9 damaged shapes) and on both key-creation failures. Before the fix it was 3 of 3. **This was found in QA's verification and fixed in `fc2ac43` before any release, so no shipped version ever had it.** `[Q3]` `[Q2]`
- **A slave never makes the key.** It waits with its VPN port closed and logs once a minute that it waits for the master's key; the key and its digest arrive with the sync, and the slave opens its port by itself. The sync carries a release marker, and the master's self-test says WARN for a caller that sends none. `[C]` `[SP 8]` `[Q2]`
- **The panel makes the client key at each download and stores it nowhere.** With no usable server key a download answers 503 and no config; the panel image pins `openvpn=2.6.23-r1` for this. `[C tlscryptv2.go, Dockerfile.ovpn-admin]` **`--storage.backend=kubernetes.secrets` (experimental, unsupported): config downloads fail with HTTP 503 from v0.5.0.** Stay on v0.4.4 if you use it. `[C README.md]`
- **A 16th self-test check, `handshake_wrap`:** PASS when the VPN port takes `tls-crypt-v2` only with `auth SHA256` or stronger, from the record the `openvpn` container writes after its start check and the key file it loaded. `[C handshakewrap.go]` `[LS]`
- Compose: one comment of `docker-compose-slave.yaml` changes; no compose setting changes. `[C]`

## Known limits

These five are QA's final list at `fc2ac43` (`t_505bccb6`), in QA's words.

- **L1.** A start can refuse a GOOD key with a text that reads as damage: a `.sha256` written in another form (a path, upper case, CRLF) says "does not match its recorded digest … changed or damaged"; a key saved with Windows line ends says it "does not start with the line". Before you run the init command on a refused key, compare the key with your backup by `sha256sum`, and record a digest only with the documented command. The init command means a second re-issue for everybody.
  - Evidence: `[Q3]` `[Q1]`. The refusal is a stop, not a silent load.
- **L2.** Run `--selftest` with the container's environment (`docker compose exec`). Without `OVPN_STATE_DIR` it says `handshake_wrap FAIL there is no record`, even on a good server.
  - Evidence: `[Q3]` `[Q2]` (measured: `env -u OVPN_STATE_DIR` gives exit 1 with the record on disk).
- **L3.** Between the slave's upgrade and the master's: the slave's self-test says `handshake_wrap FAIL` (no record); its panel logs `the import is NOT a success … the VPN server did not confirm the rebuild` at every sync; a download from it is 503. After the master's cut the slave opens its port at its next sync: up to 10 minutes by default (425 s measured).
  - Evidence: `[Q3]` `[Q2]`.
- **L4.** Pre-existing, not this release, shown by the new step 7 and step 9 commands: on a slave the self-test verdict is FAIL from `key_modes … index.txt has mode 0644`; on a default master it is `key_modes WARN users.db has mode 0644`. Step 9 checks `handshake_wrap` only.
  - Evidence: `[Q3]` `[Q2]`.
- **L5.** The slave order was measured over TCP with the Linux client only. The UDP wait at a waiting slave listed first is not measured.
  - Evidence: `[Q3]` `[Q2]`.

Words used in L1 to L5: "the init command" is `setup/tls-crypt-v2-init.sh`; "step 7" and "step 9" are steps 7 and 9 of the v0.4.4 to v0.5.0 section of [UPGRADING.md](UPGRADING.md#v044--v050). None of the five is fixed in this release.

**Also not measured, and a reader may assume it was:**

- **OpenVPN Connect and Tunnelblick, on any system; any client older than 2.6; what any app other than the Linux `openvpn` client shows a user whose old config is refused.** A client needs OpenVPN 2.5 or newer to read a new file: reasoned, not run. `[SP 0, 12]`
- **The live stack runs were on the Alpine 3.24 build, OpenVPN 2.7.10.** The 3.23 build (2.6.23) was covered by key-shape and key-block runs, not by a live stack. `[LS]` `[Q1]`
- **The slave order ran as two stacks on one host.** A slave on another machine has not been tried. `[Q2]` `[C README.md, Slave mode]`
- **The live stack rows ran at `6f3e2d0`, not at `fc2ac43`.** `fc2ac43` changes only how the key is traced (`setup/tls-crypt-v2.sh`, `setup/configure.sh`) and adds a test file; QA re-measured the key leak, the start on every refusal path and the full suite there, and did not re-run the slave order, the panel or a real client. `[Q3]`
- **A hand edit of the server key after the start.** The panel reads no digest: a key with one character changed after the start was still minted with HTTP 200, and that config connected. `[Q2]`

## Upgrade notes

Full steps: [UPGRADING.md](UPGRADING.md#v044--v050). Read step 1 before anything else.

- **Building or testing the source: run the Go suite with `go test -count=1 -timeout 30m ./...`.** It runs about 27 minutes under load and Go's default timeout is 10 minutes, so at the default it fails with no useful error.
- **Tell your users first, and send the new files over a channel that does not need the VPN.** From the restart of the master's `openvpn` container, every config made before v0.5.0 is refused. Every tunnel drops at that restart, as at every restart of that container.
- **Upgrade every slave first, then the master.** The master's step is the one that ends every old config. A slave left on v0.4.4 after the master has moved still takes the old configs and refuses the new ones; the master's self-test says WARN and names its address. `[SP 8]` `[Q2]`
- **Both images are rebuilt and both containers restarted.** On a master, run the init command once after the build and before the start.
- **A project directory that is a git checkout of this repository no longer stops `scripts/upgrade.sh`.** Earlier builds (v0.4.3 up to `fc2ac43`) refused it at preflight and claimed your master "runs the sync proxy", because the guard tested whether the tracked `docker-compose.sync-proxy.yaml` file was there rather than whether the proxy was running. That was false for the documented `git clone` install. The guard now asks the running stack: it reads the project's containers with one read-only `docker ps -a` and refuses only when a service named `sync-proxy` exists in that project. A checkout without the proxy goes on to the plan. A master that really runs the proxy is still refused, before any backup, build or compose command, and the message says `Nothing was changed.`; a stopped proxy container is refused too, because a later start of it would come back in the old namespace, and the refusal names `docker rm` for it. **If you run the sync proxy, nothing changes for you.** `[C scripts/upgrade.sh]`
- **One narrow case still follows the old rule.** A proxy container named something other than `sync-proxy` is not seen, and a wrong `--project-name` is only a warning, after which the script goes on to the backup and the build. The refusal itself is safe: it stops before any backup, build or compose command.
- **Check it:** `handshake_wrap` must say PASS on the master and on every slave, with the commands and the flags given in steps 7 and 9, and see L2 and L4. Then download a new config for every user (step 8).
- **Back up the server key from now on, with its `.sha256` file.** Both are in `easyrsa_master`. If the key is lost or replaced, every config stops working again: a second re-issue.
- **Rollback:** check out `v0.4.4`, rebuild, start. **Do not restore the data backup and do not delete `tls-crypt-v2-server.key`.** Users with only a new config are refused by v0.4.4 and need a v0.4.4 file; that includes every user created on v0.5.0. Restoring the pre-upgrade backup and upgrading again makes a new key and ends every v0.5.0 config already handed out. `[SP 6]`
- When you are sure you will not roll back, delete `pki/ta.key` on the master and on every slave. From day 30 the master's self-test reminds you. `[SP 6]`

## Verification of this release

- **Full suite on the release code (`fc2ac43`)**: `ok ovpn-admin`, **1,167 PASS / 0 FAIL / 26 environment SKIP** (`go test -count=1 -timeout 90m -json ./...`, exit 0; QA's run took 1,025.8 s). The 26 skips are environment skips, judged from the test names: 19 need easy-rsa, 3 are read-only or unreadable-file tests that skip as root, 4 need host facilities. None is a `tls-crypt-v2` test. `[Q3]`
- **Full suite on the shipped code (`94c2312`, the guard fixes on top of `fc2ac43`)**: `ok ovpn-admin`, **0 FAIL**, 26 environment SKIP, exit 0, 1,480 s. It is slower than `fc2ac43` because the guard tests now start real containers.
- **The `scripts/upgrade.sh` guard change is proven on real Docker, not on a model of it.** A running proxy, a stopped proxy, and a proxy that is the only container are all refused; a checkout without the proxy reaches the plan. The tests that hold this were themselves proven able to fail: every weakened version of the guard QA built turns them red (8 to 16 failing tests each), and the unchanged guard is green. **The tests need a Docker daemon; without one they skip, and a green run there would prove nothing.**
- **A fresh install, end to end:** CA, server cert, DH, key `0600`, digest `0644`, the gate line above, `Initialization Sequence Completed`, record digest equal to key digest. `[LS]` `[Q2]` `[Q3]`
- **A damaged key:** exit 1, digest mismatch named, stale record removed, no `Initialization Sequence Completed`; at `fc2ac43` each of 9 damaged shapes also exits 1 with one `ERROR` line and 0 `Initialization Sequence Completed`. `[LS]` `[Q3]`
- **The master and slave order was run for real** (slave first, then the master): nine checkpoints, all held, the slave opening its port 425 s after the master's start, on the default 600 s sync period. The old file connected to the v0.4.4 master, was refused by the waiting slave and by the upgraded master, and the new file connected to both. `[Q2]`
- **A trace-level panel download** (`LOG_LEVEL=trace`): 0 key body lines and 0 `-----BEGIN` lines in the panel log, for the server key, the client wrap key and the user's private key. A failed mint answers 503 with no key part. `[Q2]`
- **The key check on other builds:** keys made by the key creation on OpenVPN 2.7.10, 2.6.23 and 2.7.9 pass the check and load on every other image, the panel image included (12 of 12). `[Q1]`
- **The start gate and the record, on the shipped `openvpn.conf`:** gate passes with `auth SHA256`; with the digest removed it stops. `[Q1]`
- **Not run:** the items under "Also not measured", above.

## Legend of tags

| Tag | Source | Where |
|---|---|---|
| `[C file]` | the code at `fc2ac43`, by file name | this repository |
| `[SP n]` | the design, `SPEC.md` revision 3, section n (sha256 `c5b3e513…94fd3`) | `ovpn-admin-evidence/v050-reissue/SPEC.md` |
| `[DD D1]`, `[DD D2]` | the owner's rulings D1 (cut off at once) and D2 (allow the post-quantum fallback, do not enforce) | `ovpn-admin-evidence/v050-reissue/DECIDED.md`, with `OPEN.md` |
| `[LP]` | the conductor's live proof: `--server` mode, the old profile refused, the key header-only defect | `ovpn-admin-evidence/v050-reissue/LIVE-PROOF.md` |
| `[LS]` | the conductor's live stack run on the pinned image (fresh install, damaged and missing key, init command, `upgrade.sh`) | `ovpn-admin-evidence/v050-reissue/LIVE-STACK.md` |
| `[Q1]` | QA `t_31773bde`, the fix series at `6f3e2d0` (key shapes, call sites, `--dry-run`) | `QA-t_31773bde-REPORT.md` |
| `[Q2]` | QA `t_bfaddc3e`, final verify at `6f3e2d0` (claims, the slave order, the trace-level download, the key leak found) | `QA-t_bfaddc3e-REPORT.md` |
| `[Q3]` | QA `t_505bccb6`, final verification at `fc2ac43` (the key leak closed, the full suite, the limit list L1 to L5) | `QA-t_505bccb6-REPORT.md` |
