# v0.7.0: the start reads the transition from the CA file

**Status: final text for v0.7.0.** This note describes the `v0.7.0` tag, on top of v0.6.1. The product files in the tag are those of `ea8c8f8`; every commit after it changes documents only. QA read the documents against the tree and ran the images, and the security reads ended in a sign-off with findings. The cards and reports are under "Checked before the tag" at the end.

This release is for servers with an offline root. It changes the start checks of the `openvpn` container, one log line, two texts of `scripts/upgrade.sh` and the documents. The panel's code does not change. There is no new command, no ceremony, no new file for any user and no config change.

Words used below: **ran** means somebody ran it and kept the output; **reasoned** means nobody has run it. The transition is the time in which your server still trusts the old CA certificate, `pki/legacy-ca.crt`, next to the root.

## Read this first: a master with a wrong `legacy-ca.crt` now waits

**A master whose `pki/legacy-ca.crt` is not the genuine old CA certificate no longer starts. It waits with the VPN port closed until the genuine file is back or the file is removed.** `[S 7.2]` `[B1]`

The file is wrong when it is not self-signed, or when its public key, its subject or its subject key identifier is not the one of `pki/ca.crt`. An ended file is not wrong for that reason: the check looks at no date.

| `pki/legacy-ca.crt` on a master | v0.6.1 | v0.7.0 |
|---|---|---|
| the genuine file, ended or not | goes on | goes on, the same |
| another key, another subject or another identifier; or not self-signed | starts, **closes the transition for good** and leaves the file out, even while users from before the root are still valid | waits |
| the right key and subject, but no subject key identifier | starts, and takes the file into its CA file | waits |
| the same, and the file has ended | starts, and closes the transition | waits |
| the same subject in another string type | starts, and takes the file into its CA file | waits |
| the same subject in other letter case | waits, on another check | waits |
| a link that points nowhere | waits, on another check | waits, and names the file |

The v0.6.1 column is for a server that still has a valid user from before the root. (With none left, v0.6.1 closes the transition in every row but the link.) It ran on the scripts of that version with throwaway certificates, with no daemon `[B2]`. In the v0.7.0 column, no identifier, another key, not self-signed and the link ran on a real master, on OpenVPN 2.7.10 and 2.6.23; the other cases ran as test rows in both images `[B7]`.

**What to do if it happens:** put the genuine file back. The log line says where it usually still is, and UPGRADING.md has the command. The waiting start then goes on by itself.

**Do not only remove the file.** That ends the wait too, but the server then starts without the old certificate and refuses every user from before the root.

An install whose file was written by the installer passes: the first start after an upgrade from v0.6.1 did not wait (ran) `[B7]`.

## What changed

- **A slave no longer stops on an old copy.** A sync never deletes a file, so a slave keeps its copy of `legacy-ca.crt` after its master has closed the transition. On v0.6.x the start still checked that copy, and once it had ended the slave waited with no end. Now a slave whose CA file holds only the root and the issuing certificate starts, whatever the copy is: valid, ended, of another key, or unreadable (ran, all four) `[S 5.3, 7.4]` `[B1]` `[B6]` `[B7]`.
- **A slave whose copy is missing while the transition is open waits for the next sync.** v0.6.1 skipped the check in that case and started. The next sync brings the file, and the same start goes on by itself (ran) `[B1]` `[B7]`.
- **The genuine-file check** of the part above. A slave asks it too, but only while the transition is open `[B1]`.
- **A slave starts only on files it has read whole.** A sync can write while a start is checking. A slave now waits over a CA file it could not read to its end, and over files that changed while it looked. It says so in its log and in the record `start-wait`, looks again every 5 seconds, and goes on by itself once the files stay as they are (ran). When a sync brings new files during a wait, all the checks are asked again of the new files `[B3]` `[B4]` `[B5]` `[B6]` `[B7]`.
- **The waiting master names the server certificate and Confirm.** When a master waits on the end date of `legacy-ca.crt`, the server's own previous certificate is one of those that keep it waiting, until you press Confirm. The old line named only the users. Now the line depends on the renewal record, `pki/server-renewal.json` (ran, all three) `[B8]` `[B7]`:
  - the record says that the server's previous certificate is counted: the line says so and tells you to press Confirm (Server certificate, Confirm);
  - the record cannot be read: the line names Confirm as a possibility;
  - there is no record: the line has its old words.

  The record never decides whether the start waits. The slave's line has not changed.
- **The texts name the exception to "Confirm it in the panel once you have seen a client connect".** While a start waits on that end date no client can connect, and the wait cannot end before Confirm. There you confirm while the start waits. `scripts/upgrade.sh` and UPGRADING.md (v0.6.0 section, step 10) say so `[S 11.1]` `[B8]`.
- **The step by hand for a slave that stays on v0.6.x** and waits on an ended copy is written down: `docs/ROOT-CA.md`, section 5.3. It ran on the v0.6.1 images: the waiting slave went on by itself 13 to 14 seconds after the removal, and the file stayed gone `[S N12]` `[B7]`. A slave on v0.7.0 needs no step.

An install without a root starts as before, on a master and on a slave (ran on 2.7.10) `[B7]`.

## Upgrading

The commands are in UPGRADING.md, section "v0.6.x → v0.7.0". In short:

1. **Compare `pki/legacy-ca.crt` with `pki/ca.crt`** on the master before you upgrade. UPGRADING.md has the command.
2. **Upgrade the master, then every slave.** The containers are recreated, so each connected tunnel drops once. `scripts/upgrade.sh` refuses a master that runs the sync proxy, as before; that master and every slave are upgraded by hand.
3. **From v0.5.x:** the v0.6.0 instructions apply, ceremony included. Read `RELEASE-v0.6.0.md` too.

To go back, check out v0.6.1, build and recreate (reasoned, not run as a rollback). A transition that has closed stays closed.

## What ran

All on images built from `ea8c8f8`, with a real master and a real slave, unless a row says otherwise `[B7]`. The commits after `ea8c8f8` change documents only.

| What | Result | OpenVPN |
|---|---|---|
| First start after v0.6.1, transition open and closed, master and slave | served after 10 to 15 s, no `ERROR` or `WARNING` line from the start script, no wait | 2.7.10 and 2.6.23 |
| The same without a root | the same | 2.7.10 |
| Closed master, slave with an old copy: valid, ended, of another key, unreadable | starts, 14 to 22 s | 2.7.10 and 2.6.23 |
| The same slave on the v0.6.1 image | starts with a valid copy, waits with an ended one and with another key | 2.7.10 and 2.6.23 |
| Open slave without its copy | waits; serves 22 to 23 s after its panel, and with it the sync, came back | 2.7.10 and 2.6.23 |
| Master, 29 days before the end of `legacy-ca.crt` | port closed; Confirm beside the waiting container: HTTP 200, count 2 to 1; after the last old user was revoked, the same start closed the transition and served 13 and 14 s later | 2.7.10 and 2.6.23 |
| Master, 31 days before | starts | 2.7.10 |
| A slave of that waiting master | went on by itself 26 s after the revoke on the master | 2.6.23 |
| Bad revocation sets and a broken `openssl` (the v0.6.0 checks) | 14 of 14 refused on a slave and 7 of 7 on a master, with the same record as v0.6.1; the good set starts | 2.7.10 and 2.6.23 |
| Go suite in the image | 1283 pass, 25 fail, 45 skip. 24 of the 25 fail on v0.6.1 in that image too. The other is a new row that runs `scripts/upgrade.sh`, which needs GNU `realpath`; it passes with GNU coreutils | 2.7.10 |
| Mutations of the new checks | 30 of 30 caught | 2.7.10 |

## Reasoned, not run

- The way out by renewing the users and letting the grace period end, while a start waits.
- A server that is left running into the end date of `legacy-ca.crt` with the transition open. It is reasoned to refuse every client and to name no cause, as on v0.6.x.
- The default sync period of 600 seconds. The lab synced every 20 seconds.
- `scripts/upgrade.sh` for this release against a real compose project. The lab started the containers from the shipped compose files with `docker run`.
- Mixed versions, in two cases: a v0.6.x slave under a v0.7.0 master while the transition is open, and a v0.7.0 slave under a v0.6.x master. This release changes no file that the sync carries. With the transition closed, a v0.6.1 slave under a v0.7.0 master did run (the table above).
- The refusal of two certificates of one subject in the CA file, in all the cases the design lists (its row P26). One such file ran on a slave and was refused.
- The design's check commands on the same files in the panel image and in the `openvpn` image (its row P24).
- A slave on a second host; the panel's page in a browser.

## Limits

- **The CRL file is sampled, not bound byte for byte.** A slave ties its checks to the exact bytes of the CA file. For `pki/crl-bundle.pem` it compares a checksum before and after. If a sync rewrites that file during a look, the check can judge a shorter version of it. The security read found no state in which this lets a start pass without the CRL of a CA it trusts. `[A L1]`
- **A very slow `openssl` keeps a slave waiting.** Each `openssl` call that asks whether the transition is open has 3 seconds. On a host where one call takes longer, the slave waits and tries again every 5 seconds. The log names a file and a status, not the 3 seconds. `[A L2]`
- **A `sha256sum` that hangs stops the start with no line.** Those calls have no time limit. It takes a file system that does not answer. The port stays closed. `[A L3]`
- **A sync after the last look is not seen.** OpenVPN starts a moment after the last check, so it can load files that are newer than the checked ones. `[A L4]`
- **The check of `legacy-ca.crt` compares fields, not a fingerprint.** It asks for a self-signed certificate with the same key, subject and identifier. It does not know which exact file the installer wrote. Somebody who holds the issuing key could make another file that passes; it would give them no trust they do not already have. Its dates do count: another self-signed certificate of the same key, subject and identifier with other dates passes this check, also when it was restored by mistake. Its own end date then decides when a start closes the transition and when a start refuses because of the end date (reasoned, not run). `[A F1]`
- **The panel can call a finished revoke "incomplete".** While a start waits there is no OpenVPN daemon. The panel can then answer a revoke with HTTP 500 and `incomplete, do not rely on it`, although the certificate is revoked, the CRL is published, and the waiting start closes the transition once the last old certificate is gone. Do not judge by that answer: look at the user in the panel or at `index.txt` (UPGRADING.md, v0.6.0 section, step 10). It ran on this build; the panel's code is that of v0.6.1. `[B7 Q2]`
- **A fresh slave whose first start waits has no `start-wait` record.** The directory for the record is made later in the start. Read the container log. In the lab that slave's panel also logged most of its syncs as `NOT a success`, and the slave still went on by itself. `[B7 Q4]`

The limits of v0.6.0 stand, apart from point 5 of its list "Before a tag" (the old copy on a slave), which this release fixes.

## Checked before the tag

- **The documents, read against the tree by QA** (cards `t_6ac70fa5` and `t_8778053f`; `QA-CARD7-REPORT.md`, `QA-CARD9-REPORT.md`): a pass with findings, then a pass on the commit that fixed them. The label commits, which made the text final, came after these two reads. They change documents only: in this note the title, the status, the line on the images and this list; in UPGRADING.md the table of contents and the status of the v0.7.0 section; the status of `docs/ROOT-CA.md`; and the latest release in README.md. They change no product file, and the product files in the tag are those of `ea8c8f8`.
- **The images, run by QA** at `ea8c8f8` (card `t_4bdbbc8d`; `QA-CARD4-REPORT.md`): a pass with findings. The results are under "What ran".
- **The security reads** (`AUDIT-v0.7.0-DIFF.md`, `AUDIT-v0.7.0-REREAD.md`, `AUDIT-v0.7.0-REREAD2.md`, `AUDIT-v0.7.0-REREAD3.md`): the first three held the sign-off. The fourth gave it, with findings, at `ea8c8f8`, for the part it read again: the wait of a slave's start. The limits that stay are under "Limits" (`[A L1]` to `[A L4]`, `[A F1]`).

## Legend of tags

Everything named here is kept outside this repository, on the project's board and in its evidence directory.

| Tag | Source |
|---|---|
| `[S x]` | the design, `SPEC.md` revision 13, section or limit `x` |
| `[A x]` | the security reads: limits L1 to L4 in `AUDIT-v0.7.0-REREAD3.md`, F1 in `AUDIT-v0.7.0-DIFF.md` |
| `[B1]` | card `t_a77ebdf8`, commit `b49c623`: the transition read from the CA file, and the check of `legacy-ca.crt` |
| `[B2]` | card `t_556470f9`: the reads before the build, `READS-v0.7.0.md` |
| `[B3]` | card `t_bcd0192c`, commit `594eaa7` |
| `[B4]` | card `t_0a1a4aa1`, commit `152ca5c` |
| `[B5]` | card `t_39ab75e0`, commit `5ec9166` |
| `[B6]` | card `t_39bfe690`, commit `ea8c8f8` |
| `[B7]` | card `t_4bdbbc8d`: the QA run on the images, `QA-CARD4-REPORT.md`; `Q2` and `Q4` are its findings |
| `[B8]` | card `t_4e536f2c`, commit `30d8560`: the waiting master's line and the two texts of `scripts/upgrade.sh` |
