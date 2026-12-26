# The offline root: ceremony runbook

**Status: final text for v0.6.0, which is tagged (`v0.6.0`), with the updates to section 5.3 that are part of v0.7.0.** Its author is the Editor (card `t_e32384e5`). QA read it against the tree for v0.7.0 (cards `t_6ac70fa5` and `t_8778053f`): the lines changed for v0.7.0 by hand, and every line reference; the older lines were searched by script, not read by hand. The security reads are of the product code, not of this document. Written at `b80f216`; its line references were moved to `wt/v060gate` at `6f6ad3a` on card `t_ae4f2519` (the product files of `6f6ad3a` are those of `d432d38`). For v0.7.0 (card `t_55bead54`) section 5.3 was brought to `ea8c8f8` and `SPEC.md` revision 13, and the line references to `scripts/upgrade.sh`, `setup/configure.sh` and `setup/transition.sh` were moved to that commit. For v0.7.4 (card `t_747e4466`) the text about a master that runs the sync proxy was updated, and the line references to `scripts/upgrade.sh` were moved to `bfd8be8`. The script it describes is `setup/root-ceremony.sh` (sha256 `5ebe039ac0df5add00b0d9e4d6c3fcba07d6197a98739f9dba485466c79120d6`). The design it follows is `SPEC.md` revision 8, sections 8 and 9 (kept outside this repository, in the evidence directory of the v0.6.0 design).

Each claim carries one of three marks, the ones the design uses:

- **ran**: somebody ran it and kept the output. For this runbook the ceremony was run once on throwaway folders, in a v0.6.0 `openvpn` image whose script is byte for byte the one in this tree, with no network: `init`, `sign`, `copy`, a renewal `sign`, and the refusals. The section "What was run for this runbook" at the end lists it.
- **read**: a line of the code or the design says it. That proves the line, not the behaviour.
- **reasoned**: an inference. Nothing proves it yet.

**Read this first: what this build can and cannot do.**

- It can make the root, sign the request of an **existing** install, and install the bundle with `scripts/upgrade.sh` (UPGRADING.md, "v0.5.x → v0.6.0", steps 6 to 8). On a master that runs the sync proxy, which every master with slaves does, this needs the script of v0.7.4 or newer and both `--compose-file` flags (ran on one lab master without a slave, card `t_3c8cb5d9`). The script of v0.6.0 to v0.7.3 refuses that master, and it is then upgraded by hand (UPGRADING.md, "A master that runs the sync proxy").
- It cannot make a root for a **fresh** install. That path is not built.
- **Renewal has not been run in this build.** The installer has a renewal kind (read: `rootca.go:616`); nobody has run it.
- **No recovery is built.** `--replace-root`, `--root-stage`, `--root-unstage` and `--new-issuing-key` refuse and change nothing. So a lost root, or a lost or stolen issuing key, cannot be repaired with this build (section 6).
- The panel shows nothing about the root: no signed-until date, no warning, no `root_ca` line in the self-test. **Your calendar is the only reminder.**

---

## The checklist (one page)

Follow it in order. Each line points at the section that explains it.

**Before (section 1)**

- [ ] A second computer with Docker. Not the VPN server. Not a machine other people log into.
- [ ] Three USB sticks, labelled **ROOT-A**, **ROOT-B** and **TRANSFER**.
- [ ] Paper and a pen. Two sheets: one for the passphrase, one for everything else.
- [ ] A passphrase of six or more random words, written on its own sheet.
- [ ] A second person, if you have one, to read numbers aloud.
- [ ] Never: the root key on the VPN server, in a cloud folder, or in the server's backups.

**On the server (section 2.1)**

- [ ] `sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request --dry-run`, then the same without `--dry-run`. A master that runs the sync proxy adds `--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml` (script of v0.7.4 or newer).
- [ ] Write on paper: **the SHA-256 of the request** it prints.
- [ ] Copy `easyrsa_master/pki/reqs/ca.req` to TRANSFER.

**On the ceremony computer (sections 2.2 to 2.5)**

- [ ] Online: `docker pull ghcr.io/haumanto/ovpn-admin/openvpn:v0.6.0`. Check the date and time of the computer.
- [ ] Disconnect it. Wi-Fi off, cable out.
- [ ] First time only: `init` with ROOT-A. **The screen shows no prompt.** Type the passphrase, Enter, the passphrase again, Enter.
- [ ] Write on paper: **the root fingerprint** it prints.
- [ ] `sign /transfer/ca.req` with ROOT-A and TRANSFER. Check the date it shows. **Compare the SHA-256 it shows with your paper, character by character.** Answer `yes` only if it is the same.
- [ ] It asks for the passphrase **twice**. Write on paper: **the signed-until date** it prints. Put a reminder in your calendar six months before it.
- [ ] `copy` with ROOT-A and ROOT-B. Every time you sign, not only the first.
- [ ] Unplug everything.

**Back on the server (section 3)**

- [ ] Copy `root-bundle` from TRANSFER to `easyrsa_master/root-in/root-bundle`.
- [ ] `sha256sum easyrsa_master/root-in/root-bundle/root-ca.crt`: it must match the root fingerprint on your paper.
- [ ] `sudo scripts/upgrade.sh ... --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper> --dry-run`, then without `--dry-run`. A master that runs the sync proxy adds `--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml` (script of v0.7.4 or newer).
- [ ] If it says `not the fingerprint you gave`: **stop**. Do not type the number it shows. Read section 3.3.

**After (sections 4 and 5)**

- [ ] ROOT-A in one place. ROOT-B in another building. The passphrase sheet in a third place.
- [ ] The sheet with the fingerprint, the dates and the request SHA-256 is not secret. Keep it where you keep server notes.
- [ ] Before the signed-until date: renew (section 5). Before the end date of `legacy-ca.crt`: close the transition (section 5.3).

---

## 1. Before the ceremony

### 1.1 What you need

From the design (SPEC 8.1), read:

- **A computer that runs Docker and that you can disconnect**: Wi-Fi off, cable out. Not the VPN server. Not a machine other people log into.
- **Three USB sticks.** Label them ROOT-A, ROOT-B and TRANSFER.
  - ROOT-A holds the root: its encrypted key and its records.
  - ROOT-B holds a copy of ROOT-A.
  - TRANSFER carries public files only: the request to the ceremony, the bundle back to the server.
- **Paper and a pen.**
- **A passphrase of six or more random words.** Write it on its own sheet. The script never takes it as an argument and never prints it; easy-rsa asks for it (read: `setup/root-ceremony.sh:4-5`). easy-rsa refuses fewer than 4 characters (read: easy-rsa's `get_passphrase`).
- **A second person, if you have one.** The design does not ask for one. This runbook suggests it for one moment only: while you read the request's SHA-256 on the screen, they read the paper aloud (section 2.4). Two people catch a swapped character more often than one.

**About the sticks (reasoned, not run).** The script sets the key file to mode 0600 (`setup/root-ceremony.sh:80`) and `copy` uses `cp -a`, which keeps modes and owners (`setup/root-ceremony.sh:171`). A stick formatted for Windows (FAT32, exFAT) may not keep Unix modes, and then `init` or `copy` may stop with an error. The run for this runbook used ordinary Linux folders, not real sticks. Nobody has run the ceremony on a real USB stick. If you can, use sticks formatted with a Linux file system.

### 1.2 What must never happen

- **The root key on the VPN server.** Not for a minute, not "to copy it". The VPN server never needs it: a start, a revoke and every panel action read `root-ca.crt` and `root-crl.pem` only (read: `setup/root-ceremony.sh:14-15`). If it ever was there, read section 6.4.
- **The root key in a cloud folder**, a synced folder, an e-mail, a chat, or a photo. The same for the passphrase.
- **The root key in the server's backups.** The upgrade backs up the whole easy-rsa directory (`easyrsa_master`). It holds the issuing key, not the root, "and must never" (UPGRADING.md, step 12). Never put ROOT-A or ROOT-B files under the project directory.
- **ROOT-A or ROOT-B plugged into a computer that is online**, or into the VPN server. TRANSFER is the only stick that goes to the server.

What the script makes sure of: the bundle it writes holds public files only (read: `setup/root-ceremony.sh:13-14`; ran: no private key in it). What nothing checks: whether the root key is somewhere on the server. The design asks a start to refuse when a file under `pki/` holds the root key (SPEC 7.2, item 7). I found no such check in this tree (read: no line carries its message). "Offline" is your discipline (SPEC 1.3).

### 1.3 Get the image, check the clock, disconnect

From the design (SPEC 8.2), on the ceremony computer, while it is still online:

```
docker pull ghcr.io/haumanto/ovpn-admin/openvpn:v0.6.0
```

**Note (read):** images are published to ghcr.io only when a release tag is pushed (`.github/workflows/publish-tag.yaml`). The tag `v0.6.0` exists. The pull was not run for this runbook. If it fails, this runbook gives no other way to get the image onto the ceremony computer.

Then:

1. **Check the date and time of that computer.** A wrong date makes a certificate that nobody accepts (SPEC 8.2). The installer refuses a bundle whose issuing certificate is "not valid before" its time, and says `was the clock of the ceremony computer wrong?` (read: `rootca.go:372`).
2. **Disconnect it.** It stays disconnected until the ceremony is done and the sticks are unplugged.

---

## 2. The ceremony

### 2.1 On the VPN server: fetch the request

The root signs a request made on the server, for the key the server already signs with. Get it first.

From UPGRADING.md, "v0.5.x → v0.6.0", step 6 (the script's mode, read: `scripts/upgrade.sh:168`):

```bash
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request --dry-run
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request
```

A master that runs the sync proxy adds `--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml` (script of v0.7.4 or newer).

The real run builds the new images and writes one file, `easyrsa_master/pki/reqs/ca.req`. Your stack keeps running the old version. It prints (read: `rootca.go:186`):

```
pki/reqs/ca.req written: the request of the issuing key (subject CN=...).
SHA-256 of the request, write it on paper: <64 hex characters>
```

If the request is there already for this key, it keeps it and prints `pki/reqs/ca.req is there already for this key and this subject, and was kept.` and the same SHA-256 line (read: `rootca.go:170`).

**Write the SHA-256 on paper.** Then copy `easyrsa_master/pki/reqs/ca.req` onto the TRANSFER stick, as `ca.req` at its top level. The commands of section 2.4 expect it at `/transfer/ca.req`.

**Until step 8 of UPGRADING.md has finished, do not run `docker compose up` yourself** (UPGRADING.md, step 6).

### 2.2 How the commands are built

Every command runs the script inside the project's `openvpn` image, with no network:

- `--network none`: the container has no network at all.
- `-it`: you type into it (the passphrase, and `yes` or `no`).
- `-v /media/ROOT-A:/root-ca` and the like: each stick, as the container sees it. The script looks for the root at `/root-ca`, the copy at `/root-b` and the transfer stick at `/transfer` (read: `setup/root-ceremony.sh:17,21-23`).

`/media/ROOT-A`, `/media/ROOT-B` and `/media/TRANSFER` are the design's names. Use the folder where your computer shows each stick. Only the left side of each `-v` changes; never the right side.

### 2.3 Make the root (first time only): `init`

Plug in **ROOT-A**. From the design (SPEC 8.4):

```
docker run --rm -it --network none -v /media/ROOT-A:/root-ca \
  ghcr.io/haumanto/ovpn-admin/openvpn:v0.6.0 /etc/openvpn/setup/root-ceremony.sh init
```

What it does (read: `setup/root-ceremony.sh:63-86`): makes a new root on ROOT-A, RSA 4096 bits, valid 7300 days, named `ovpn-admin offline root`. You may give another name with `--name "<common name>"` (`setup/root-ceremony.sh:7,67`). It runs once per stick: if ROOT-A already holds a root, it refuses and changes nothing.

**What you see (ran):**

1. **Nothing.** No prompt appears. The script is waiting for the passphrase. (easy-rsa prints its prompt, `Enter New CA Key Passphrase:`, but the script sends that output to nowhere, `setup/root-ceremony.sh:79`. See "Where the script and the design differ".)
2. Type the passphrase. Nothing shows as you type. Press Enter.
3. Type it again. Press Enter. (easy-rsa's hidden second prompt is `Confirm New CA Key Passphrase:`.)
4. Lines of dots and `+` signs: the key is being made. It can take a while.
5. Two lines (ran):

```
root made on /root-ca: ovpn-admin offline root
root fingerprint (SHA-256 of root-ca.crt), write it on paper: <64 hex characters>
```

**Write the root fingerprint on paper.** You will give it to the server in section 3.

**If you do not see `root made on /root-ca`** (ran, for a mismatch of the two passphrases): the command ends with no message at all. ROOT-A then holds a half-made `pki` folder with no key. After that, `init` says the stick "holds a root already" and `sign` says `no root on /root-ca: run init first (once)` (ran). To start over: look on ROOT-A for `pki/private/ca.key`. If it is **not** there, remove the `pki` folder from ROOT-A and run `init` again. That is the script's own advice for a failed `init` (`setup/root-ceremony.sh:82`, "Remove /root-ca/pki and run init again"). If `pki/private/ca.key` **is** there, do not remove anything: a root exists.

If the script ever says `the root key was written without a passphrase; it must be encrypted (SPEC.md D14). Remove /root-ca/pki and run init again.` (read: `setup/root-ceremony.sh:82`), do exactly that.

### 2.4 Sign the request: `sign`

Plug in **ROOT-A** and **TRANSFER**. From the design (SPEC 8.4):

```
docker run --rm -it --network none -v /media/ROOT-A:/root-ca -v /media/TRANSFER:/transfer \
  ghcr.io/haumanto/ovpn-admin/openvpn:v0.6.0 /etc/openvpn/setup/root-ceremony.sh sign /transfer/ca.req
```

**What you see, in order (ran):**

1. Checks that print only when they fail (read: `setup/root-ceremony.sh:99-123`). The table in 2.6 lists them.
2. The computer's clock (the dates and times in this section are from the run, as examples):

   ```
   this computer's date and time: 2026-12-11 00:15:27 UTC
   ```

   **Check it.** If it is wrong, answer `no` at the question below and fix the clock first.
3. The request's SHA-256:

   ```
   SHA-256 of the request: <64 hex characters>
   ```

4. Only when this root has signed this same key before (a renewal):

   ```
   renewal: this root has signed this key before
   ```

5. The question:

   ```
   Compare it with your paper, character by character. Is it the same? (yes/no)
   ```

   **Compare the SHA-256 on the screen with the one on your paper, all 64 characters.** If you have a second person, they read the paper aloud while you read the screen. **If one character differs, answer `no`.** The script then says `root-ceremony: not confirmed; nothing was signed` (ran). Only the exact word `yes` signs (read: `setup/root-ceremony.sh:131`).

   **This comparison is the one thing that keeps somebody else's key from being signed by your root** (SPEC 8.4). A `yes` to a wrong SHA-256 cannot be undone (SPEC 11.3): treat it as a stolen issuing key, section 6.3.
6. The passphrase, **twice** (ran). This prompt is visible:

   ```
   Enter pass phrase for /root-ca/pki/private/ca.key:
   ```

   The first is for signing the issuing certificate. Between the two you see openssl's own lines, among them:

   ```
   Certificate is to be certified until Dec 10 00:15:27 2029 GMT (1095 days)
   ```

   The second is for the root's revocation list. A wrong passphrase ends the command with `Could not find CA private key from /root-ca/pki/private/ca.key` and openssl's `maybe wrong password`. Nothing is signed then, and you can run the same command again (ran).
7. The result (ran):

   ```
   bundle written: /transfer/root-bundle
   root fingerprint: <64 hex characters>
   signed-until date, write it on paper: Dec 10 00:15:27 2029 GMT
   ```

**Check that the root fingerprint is the one already on your paper. Write the signed-until date on paper. Put a reminder in your calendar six months before it** (SPEC 8.4).

What `sign` does (read: `setup/root-ceremony.sh:88-166`): it signs the request as the issuing certificate, a CA that may sign certificates but not other CAs (`--subca-len=0`), for 1095 days by default. The root's revocation list gets the same number of days (`setup/root-ceremony.sh:142-143`). `--days N` changes both, from 365 to 1825 (`setup/root-ceremony.sh:100-101`). In the run, the issuing certificate and the root's revocation list ended on the same day (ran).

**Where the bundle goes.** `sign` writes `root-bundle` at the top of TRANSFER. It holds five public files (read: `setup/root-ceremony.sh:145-162`; ran):

| File | What it is |
|---|---|
| `root-ca.crt` | the root certificate. Its SHA-256 is the root fingerprint. |
| `ca.crt` | the issuing certificate the root just signed |
| `root-crl.pem` | the root's revocation list |
| `root-ca.id` | three lines: the root fingerprint, a SHA-256 of the root key file's encrypted body, the time of signing |
| `manifest` | the SHA-256 of the four files above |

No private key is in the bundle (ran). If TRANSFER already had a `root-bundle`, the old one is renamed `root-bundle.previous-<time>` (ran), never overwritten.

**`--replace-issuing-key` is for recovery only.** If this root has signed a different key before, `sign` refuses (section 2.6). That flag makes it revoke the earlier issuing certificates and sign the new key. Each revoke asks for the passphrase once more (reasoned: easy-rsa's `revoke` uses the root key; not run). Do not use it for a first ceremony or a renewal. The server side of that recovery is not built (section 6).

### 2.5 Copy the root to ROOT-B: `copy`

Plug in **ROOT-A** and **ROOT-B**. From the design (SPEC 8.4):

```
docker run --rm -it --network none -v /media/ROOT-A:/root-ca -v /media/ROOT-B:/root-b \
  ghcr.io/haumanto/ovpn-admin/openvpn:v0.6.0 /etc/openvpn/setup/root-ceremony.sh copy
```

It prints `copied /root-ca to /root-b` (ran). It copies everything on ROOT-A to ROOT-B (read: `setup/root-ceremony.sh:171`). It asks for no passphrase: the key stays encrypted on both sticks.

**Do this after every `sign`, not only the first.** The root's records change at each signing. A ROOT-B from last time is not a copy (SPEC 8.4). In the run, a ROOT-B copied before a second `sign` differed from ROOT-A afterwards in ten files (ran).

Then **unplug everything**. The ceremony computer may go back online once no stick is plugged in.

### 2.6 What the script may refuse, and what to do

Every line starts with `root-ceremony:` (read: `setup/root-ceremony.sh:31`).

| It says | Meaning | Do |
|---|---|---|
| `/root-ca is not mounted (the ROOT-A medium)` | the `-v .../ROOT-A:/root-ca` part is missing or wrong | fix the command |
| `/root-ca/pki exists: this medium holds a root already. init makes a root once and changed nothing. Use sign.` | `init` on a stick that has a root (ran) | use `sign`. If `init` failed before, read 2.3 |
| `no root on /root-ca: run init first (once)` | `sign` on a stick with no root (ran) | check you plugged ROOT-A, not TRANSFER |
| `/transfer is not mounted (the TRANSFER medium)` | the TRANSFER `-v` part is missing | fix the command |
| `the request /transfer/ca.req does not exist` | `ca.req` is not at the top of TRANSFER | copy it there (2.1) |
| `/transfer/ca.req is not a request whose signature verifies` | the file is damaged or not a request | fetch it again (2.1) |
| `--days must be a number from 365 to 1825` | a wrong `--days` | fix the number |
| `the request's subject (...) is the root's own name; the two must differ (D15). Nothing was signed.` | the root was made with the request's name | read: `setup/root-ceremony.sh:110`. This runbook has no fix for it; ask before you go on |
| `this root has signed a different issuing key before (...). Signing a new key is a recovery (docs/ROOT-CA.md); run sign with --replace-issuing-key to revoke the earlier one. Nothing was signed.` | the request is for another key than the one this root signed (ran) | **stop.** Did you bring the right `ca.req`? Compare its SHA-256 with your paper. A new key is a recovery (section 6), not built on the server in this build |
| `a request named issuing-<time> exists already; wait one second and run sign again` | two `sign` runs in one second | wait, run again |
| `not confirmed; nothing was signed` | you answered something other than `yes` (ran) | if the SHA-256 differed: do not sign. Fetch the request again on the server |

---

## 3. The handover to the server

### 3.1 Copy the bundle

Plug TRANSFER into the server. Copy the whole `root-bundle` folder to `easyrsa_master/root-in/root-bundle` in your project directory (UPGRADING.md, step 8). The installer runs in the panel container and sees only the easy-rsa directory, so the bundle must be inside it (read: `scripts/upgrade.sh:1108`).

### 3.2 Check the fingerprint by hand

Before you run anything, compare the bundle with your paper:

```
sha256sum easyrsa_master/root-in/root-bundle/root-ca.crt
```

(The script computes the fingerprint with this same `sha256sum`, `setup/root-ceremony.sh:39`; the upgrade probe reads it the same way, `probes/rootca-upgrade.sh:92`.) The 64 characters it prints must be the root fingerprint on your paper. If they are not, do not go on: read 3.4.

### 3.3 Install, and the refusal you must recognise

From UPGRADING.md, step 8:

```bash
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper> --dry-run
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper>
```

A master that runs the sync proxy adds `--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml` (script of v0.7.4 or newer).

Type the fingerprint **from your paper**, not from the screen of 3.2. That is the point of the paper: a bundle swapped on the way fails here (SPEC 7.3).

The first thing the real run does is the installer's check, which writes nothing. The dry run only prints the plan; it does not run the check (read: `scripts/upgrade.sh:215-220`).

**When the fingerprint does not match**, the installer prints (read: `rootca.go:570` and `rootca.go:121`; a test checks the words `not the fingerprint you gave`, `rootca_kill_test.go:241`):

```
ERROR: the SHA-256 of the bundle's root-ca.crt is <what the bundle has>, not the fingerprint you gave (<what you typed>). The bundle may have been swapped. Nothing was changed.
```

and the upgrade script then adds (read: `scripts/upgrade.sh:1156` and `scripts/upgrade.sh:366-373`):

```
ERROR: the installer's check refused (its message is above). This run changed nothing: it took no backup, stopped nothing and did not touch the VPN. If the message says that --root-install is an unknown flag, the panel image is still the old one: run --root-request first, it builds the new images.

FAILED during stage: root check (the installer's --root-check, nothing is written) (exit code 1)
No backup was taken, and this script changed no file of the install. Follow the message above.
```

The script's lines were read in the code. Nobody has run this mismatch through `scripts/upgrade.sh`.

A fingerprint of the wrong length or with a non-hex character is refused before that, by the script (read: `scripts/upgrade.sh:443`):

```
ERROR: --root-fingerprint must be the SHA-256 of root-ca.crt: 64 hex digits, as written on your paper
```

Capital or small letters do not matter (read: `rootca.go:556`; `scripts/upgrade.sh:443-444`).

### 3.4 What a mismatch means

**Never fix a mismatch by typing the number the bundle shows.** That defeats the check.

Find out which side is wrong:

1. **Read your paper again, against what you typed.** A typo in the command is the most likely cause. If you typed wrong, run the command again with the paper's value.
2. **If the paper and the command agree**, the bundle on the server is not the bundle the ceremony made, or the paper was copied wrong at the ceremony. The ceremony printed the fingerprint twice: at `init`, and at the end of `sign`. If both were written down and agree with each other, the bundle is wrong.
3. **A wrong bundle on the server:** do not install it. Run 3.2 on the TRANSFER stick itself. If TRANSFER matches the paper and the server copy does not, something changed the file on the server. Treat the server as suspect before you trust anything on it.
4. **If TRANSFER does not match the paper either:** go back to the ceremony computer, offline, and sign again (2.4). A new `sign` makes a new bundle; the root stays the same (ran: the renewal run printed the same root fingerprint).

### 3.5 What success looks like

At its end the installer prints (read: `rootca.go:1093`):

```
The root is installed.
  root fingerprint: <hex>
  issuing certificate serial: <hex>
  signed-until date: <date>
  certificates from before the root that keep the transition open: <count>
Restart the openvpn container in a window: OpenVPN reads the CA file only when it starts.
```

and the upgrade script ends with `Upgrade to v0.6.0 finished` (read: `scripts/upgrade.sh:1645`, and `scripts/upgrade.sh:1642` after a resumed install). The script recreates `openvpn` itself, so on the upgrade path there is nothing more to restart. Then follow UPGRADING.md steps 9 and 10.

**Check the signed-until date the installer prints against the one on your paper.** They should be the same day. The installer's date is the earlier of the issuing certificate's end and the root revocation list's end (read: `rootca.go:691-697`), and the ceremony makes both with the same number of days.

The design's last step, `--selftest` with `root_ca` PASS (SPEC 8.5), does not apply: that check is not built.

---

## 4. Storage after the ceremony

### 4.1 Where things live

| What | Where | Secret? |
|---|---|---|
| The root key | `pki/private/ca.key` on ROOT-A and on ROOT-B, nowhere else | **yes** |
| The root's records (what it signed, its revocation list) | the rest of `pki/` on ROOT-A and ROOT-B | not secret, but needed |
| The passphrase | its own sheet of paper | **yes** |
| The bundle and the request | TRANSFER, and the server | no |
| The root fingerprint, the signed-until date, the request SHA-256, where the sticks are | the other sheet of paper | no |

From the design (SPEC 8.5): **ROOT-A in one place, ROOT-B in another building, the passphrase sheet in a third place.** The sheet with the fingerprint and the date is not secret.

Whoever holds a root stick **and** the passphrase can sign for your root. Keep them apart.

### 4.2 How the key is protected

The root key file is encrypted with the passphrase. In the run it was a PKCS #8 file, `-----BEGIN ENCRYPTED PRIVATE KEY-----`, encrypted with **AES-256-CBC**, its key derived from the passphrase with PBKDF2 and HMAC-SHA256, file mode 0600 (ran). The script refuses to finish `init` if the key is not encrypted (read: `setup/root-ceremony.sh:81-83`).

The encryption is only as strong as the passphrase. Six or more random words is the design's rule (SPEC 8.1).

### 4.3 What a restore needs

To use the root again, for a renewal or anything else, you need all of:

1. **ROOT-A or ROOT-B**, whole and readable.
2. **The passphrase.**
3. **A computer with Docker and the `openvpn` image of the release**, offline. Any computer will do: if the ceremony computer dies, nothing is lost (SPEC 8.7).

If one of the first two is gone for good, the root is lost: section 6.1.

**ROOT-A dies:** use ROOT-B (SPEC 8.7). The commands are the same, with ROOT-B on the left of `-v ...:/root-ca`. Then make a new second copy the same day: `copy` with ROOT-B on the left of `-v ...:/root-ca` and a new stick on the left of `-v ...:/root-b`. (That is the design's `copy` command with the sticks swapped; not run.)

---

## 5. Renewal and the dates you must not miss

### 5.1 The signed-until date

From the design (SPEC 1.2, point 3):

> "The issuing certificate and the root's CRL expire on one date, the **signed-until date**, 1095 days after a ceremony by default (D15, owner question O3). If nobody holds a ceremony before that date, every client that holds a file from v0.6.0 on fails at once (9.3)."

The 1095 days are the script's default (read: `setup/root-ceremony.sh:26`). The design calls this number "the weakest-grounded number here" (D15).

The design says "The panel warns from 180 days out" (SPEC 1.2). **In this build it does not:** the panel shows nothing about the root. Your calendar reminder from 2.4 is the only warning.

### 5.2 How a renewal works, by the design

**Renewal has not been run in this build.** What follows is the design. The installer has the code path (read: `rootca.go:616`, `rootca.go:703`); nobody has run it, on a lab or anywhere.

From the design (SPEC 9.0, decision D16):

> "**Decision D16: a renewal keeps the issuing key.** The root signs a new certificate for the request already at `pki/reqs/ca.req`. [...] No user gets a new file."

> "**Do, any time in the last 180 days:** a ceremony (`sign` says "renewal"); stop the panel; `--root-install`; start the panel. The VPN is not touched by this."

> "**Then restart `openvpn` in a window, on the master and on every slave after its next sync.** OpenVPN keeps the old issuing certificate in memory until it restarts (reasoned, R16). **A renewal that is installed and never restarted helps nobody: the clients fail on the old date.**"

In practice:

1. **The request.** It is the same file as last time, so its SHA-256 is the one already on your paper. The request mode keeps a request that is there already for this key and prints its SHA-256 again (read: `rootca.go:170`).
2. **The ceremony.** Section 2.4 with ROOT-A and TRANSFER. `sign` prints `renewal: this root has signed this key before` (ran). Then 2.5: copy to ROOT-B.
3. **Install.** The design's command for the installer, from its waiting line (SPEC 7.1), not run for a renewal:

   ```
   docker compose -p <project> stop ovpn-admin && docker compose -p <project> run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint=<the fingerprint you wrote down>
   ```

   The panel must be stopped: the installer refuses while something answers on the panel's port (read: `rootca.go:561-563`). Then start the panel again.
4. **Restart `openvpn` in a window.** Every tunnel drops once (SPEC 9.0). The design names no command for this step.

What a renewal cannot do (SPEC 9.0): "it does not end a theft nobody noticed. A thief who has the issuing key gets the renewed certificate from any handshake."

### 5.3 The second date: the end of `legacy-ca.crt`

On an upgraded install the server keeps your old CA certificate as `pki/legacy-ca.crt`, and checks every client against it while the transition is open (SPEC N11). That certificate has its own end date. Write it down (UPGRADING.md, step 9 gives the command).

From the design (SPEC N12):

> "When that certificate expires with the transition still open, a running server refuses every client from then on [...]. **So the transition must be closed before that date.**"

What a start does with that date (read: `setup/transition.sh`, commit `ea8c8f8`; the refusal and the close ran on real containers of that commit, on OpenVPN 2.7.10 and 2.6.23, card `t_4bdbbc8d`):

- A start of the master closes the transition by itself once no certificate from before the root is still valid (D22).
- While the transition is open, a start **refuses** when `legacy-ca.crt` ends in less than 30 days or has ended. The VPN does not serve. The line names the date and the way out. After a standard upgrade a master on v0.7.0 prints this one, because the installer has renewed the server certificate and that renewal still waits for Confirm:

  ```
  ERROR: pki/legacy-ca.crt ends on <date> (<N> days). This server validates every client against it, and from that date every client is refused. It is not started. Close the transition first: one of the <K> certificate(s) issued before the root that are still valid is the server's previous certificate: confirm the server certificate in the panel (Server certificate, Confirm) while this start waits, which revokes that one. Renew there (Users, Renew) each other one, if any, and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md).
  ```

  (`setup/transition.sh:479,483,492`.) After the date it says `ended on` and `every client would be refused` (`setup/transition.sh:488`).

The way out in that line depends on the record of the renewal, `pki/server-renewal.json`. The record chooses the words only, never whether the start waits (ran):

| The record says | The master's way out |
|---|---|
| a renewal waits for Confirm, and the server's previous certificate is one of the counted | the line above |
| nothing: there is no record, or no renewal waits | `Close the transition first: renew in the panel (Users, Renew) each of the <K> certificate(s) issued before the root that are still valid and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md).` (`setup/transition.sh:481`). v0.6.0 and v0.6.1 know only this form, also when the server's previous certificate is one of the `<K>` |
| the record cannot be read | the users' way out, then `One of them may be the server's previous certificate (pki/server-renewal.json, which would say so, cannot be read): if it is, confirm the server certificate in the panel (Server certificate, Confirm) while this start waits.` (`setup/transition.sh:480`). When a renewal waits but the certificates could not be counted, the brackets say `they could not be counted` (test row only) |

**What to do, well before the 30 days:**

1. Renew each user from before the root in the panel (Users, Renew), send them the new file, and let the grace period end. Or revoke the ones nobody uses.
2. Confirm the server certificate (Server certificate, Confirm). Until then its previous certificate is counted. Normally you confirm once you have seen a client connect. While a start waits on this date nobody can connect, so there you confirm without that sight (UPGRADING.md, "v0.5.x → v0.6.0", step 10).
3. At the next start with none left, the transition closes by itself (SPEC 7.4, D22). A start that already waits closes it without a new start.

**The close cannot be undone without a new file for every user** (SPEC 11.3).

Ran with 29 days left, on both OpenVPN versions: Confirm beside the waiting container answered HTTP 200 and the count went from 2 to 1; once the last user from before the root was revoked, the same start closed the transition and served 13 and 14 seconds later. The panel can answer such a revoke with HTTP 500 and `incomplete, do not rely on it` although it is done: UPGRADING.md, step 10, says how to check. The other way out, to renew and let the grace period end, is reasoned, not run.

**On a slave** the line sends you to the master: `Close the transition on the master first: ...` (`setup/transition.sh:473`). A restart of the slave closes nothing. Once the master has closed and the sync has brought its new CA file, the waiting slave goes on by itself (ran on 2.6.23: 26 seconds after the last revoke on the master, with a sync every 20 seconds; the default is 600).

A start that waits also writes its line to the record `start-wait`, which `scripts/upgrade.sh` reads. A fresh slave whose first start waits has no such record, because the directory for it is made later in the start (ran on 2.6.23). Read that slave's container log.

A server that was started before the 30 days and is left running into the date is not stopped by this check: it refuses every client from that date and names no cause (SPEC N12; reasoned, not run).

#### A slave whose copy has ended (v0.6.0 and v0.6.1 only)

A sync never deletes a file, so a slave keeps its copy of `legacy-ca.crt` after its master has closed the transition. On v0.6.0 and v0.6.1 the start still checks that copy. Once it has ended, the slave waits with the port closed, and no sync ends the wait (ran on v0.6.1):

```
ERROR: openssl verify -crl_check_all does not say OK for pki/issued/server.crt through pki/legacy-ca.crt with pki/crl-bundle.pem: error 10 at 1 depth lookup: certificate has expired. It is not started.
```

**Who needs this step:** a slave on v0.6.0 or v0.6.1 whose copy has ended. **A slave on v0.7.0 needs no step:** it does not look at the copy once the master's new CA file is there (ran).

Do it in this order (SPEC N12):

1. **The master closes the transition.** Its log says `The transition is closed (SPEC.md D22): ...`, and its file is now `easyrsa_master/pki/legacy-ca.crt.closed`.
2. **The sync brings the master's new CA file to the slave.** Compare the two; the SHA-256 must be the same:

   ```bash
   sudo sha256sum easyrsa_master/pki/ca-chain.crt    # on the master
   sudo sha256sum easyrsa_slave/pki/ca-chain.crt     # on the slave
   ```

3. **Only then, remove the old copy on the slave, and start the slave:**

   ```bash
   sudo rm easyrsa_slave/pki/legacy-ca.crt
   ```

   A slave that is already waiting goes on by itself. If its `openvpn` container is not running, start the slave's stack as you normally do.

Ran on slaves with the v0.6.1 images, sync every 20 seconds, on OpenVPN 2.7.10 and 2.6.23: the waiting slave went on by itself 14 and 13 seconds after the removal, with no restart. The file was still gone after the next syncs, and a later restart served. Not run on the v0.6.0 images; their start scripts are the same files (read: v0.6.1 changed nothing under `setup/`).

**Too early, the step does not help:**

- **Before the master has closed:** the slave's CA file still holds the old certificate, so the slave still waits on its end date, and the next sync writes the file again (reasoned from the code, not run).
- **After the close, before the sync:** the file stays gone, but the slave waits on the end date until the sync brings the new CA file (reasoned, not run).
- **On v0.7.0, while the transition is open:** a slave whose copy is gone waits at its next start with `the certificate file pki/legacy-ca.crt cannot be read`, until the next sync brings the file back. It then goes on by itself (ran, with a sync every 20 seconds). With the default period that can be 10 minutes.

### 5.4 If nobody renews

From the design (SPEC 9.3, reasoned):

- **Breaks:** "every client whose config holds the root, which is every file handed out since v0.6.0: the client itself refuses the server's expired chain." Nothing can be issued.
- **Do:** "a ceremony with the request already at `pki/reqs/ca.req`; install; restart `openvpn`."
- "**Do not restart `openvpn` before the new certificate is installed.**"
- **Cost:** "an outage as long as the ceremony takes."

None of this has been run.

---

## 6. Loss and theft, in plain words

The root is not a spare key. It does not rescue you from losing it, and it does not rescue you from a theft of the key on the server. In both cases **every user needs a new config file** (SPEC 1.3, 11.4). Everything in this section is the design's reasoning; none of it has been run.

**In this build none of the recoveries below can be carried out.** The server-side commands they need (`--replace-root`, `--root-stage`, `--new-issuing-key`) refuse and change nothing. If one of these happens to you on this build, you need a later version before the signed-until date.

### 6.1 The root is lost (both sticks, or the passphrase)

- **Nothing breaks now.** The VPN runs. Users are created and revoked.
- **Everything breaks at the signed-until date**, and the lost root cannot sign again.
- **The way out, by the design (SPEC 9.1, D18):** a new root signs the same issuing key; the server holds both roots for a while; every user gets a new file; then the server switches to the new root. Not built in this build.
- **Cost:** a new file for every user, with months to deliver it.

The design says it once: "If you lose the root, every user needs a new file before that date" (SPEC 11.4).

### 6.2 The issuing key on the server is lost (`pki/private/ca.key` gone)

- **Do first: restore the file from a backup.** The upgrade's backup has it (SPEC 9.2). Nothing else is needed. This is the one recovery that needs no new code.
- **With no backup:** a new issuing key, a ceremony with `sign --replace-issuing-key`, and a new file for every user (SPEC 9.2). The server side is not built.
- The root does not save you this.

### 6.3 The issuing key is stolen, or may be

The issuing key lives on the server. It has to: the panel issues a certificate while you wait (SPEC 11.4).

- **Breaks now:** the thief can make certificates your server accepts, and can pose as your server (SPEC 9.4).
- **Do, by the design:** secure or rebuild the server first; then a new issuing key, a ceremony with `--replace-issuing-key`, and new server and tls-crypt-v2 keys in the same sitting (SPEC 9.4). Not built in this build.
- **In the design's words:** "If that key is stolen, every user still needs a new file. The root does not save you that." "A stolen issuing key can be used to pose as your server until the signed-until date. The root cannot shorten that for clients." (SPEC 11.4)

**If you answered `yes` at `sign` to a SHA-256 that was not yours**, your root has signed a stranger's key. Treat it as this case (SPEC 8.7).

### 6.4 The root key was on the server, or the passphrase leaked

A new root and a new issuing key: 6.3 with a new root (SPEC 9.5). The old root is worth nothing once no client holds it.

---

## When a message sends you here

| Message (where it is printed) | Read |
|---|---|
| `step 7: hold the ceremony with .../pki/reqs/ca.req and the SHA-256 above (docs/ROOT-CA.md).` (`scripts/upgrade.sh:1617`) | sections 1 and 2 |
| `ERROR: this master has no root (...) ... make the root first, as docs/ROOT-CA.md says, with --root-request and then --root-bundle DIR --root-fingerprint HEX.` (`scripts/upgrade.sh:1060`) | sections 1 to 3, from the checklist |
| `ERROR: the root files in pki/ are incomplete: ... Run it again with your bundle: docs/ROOT-CA.md.` (`setup/configure.sh:440`) | section 3: run the step 8 command again with the same bundle and your fingerprint |
| `ERROR: pki/root-ca.crt is not the root that pki/root-ca.id names (...). Only the installer writes them. Run it again with your bundle: docs/ROOT-CA.md.` (`setup/configure.sh:453`) | section 3, as above |
| `ERROR: pki/legacy-ca.crt ends on ...` or `ended on ...`, ending `(docs/ROOT-CA.md)` (`setup/transition.sh:473-492`) | section 5.3 |
| `root-ceremony: this root has signed a different issuing key before ...` (`setup/root-ceremony.sh:122`) | sections 2.6 and 6 |

---

## Where the script and the design differ

The card for this runbook says: write what the script does, and note the difference. Each row below is reported for a decision; none was changed here.

1. **`init` shows no passphrase prompt** (ran). The design says "It asks for the passphrase twice" (SPEC 8.4). The script sends easy-rsa's output to nowhere (`setup/root-ceremony.sh:79`, `>/dev/null`), and easy-rsa prints its passphrase prompts on that output. The owner sees a blank screen and must type blind. Section 2.3 says so.
2. **A mistyped confirmation at `init` fails with no message and leaves the stick stuck** (ran). easy-rsa's `Passphrase mismatch!` goes to the same nowhere. The half-made `pki` folder then makes `init` refuse ("holds a root already") while `sign` says there is no root. The script's advice "Remove /root-ca/pki and run init again" is printed only for an unencrypted key (`setup/root-ceremony.sh:82`). Section 2.3 gives the way out in words. A passphrase shorter than 4 characters is reasoned to make easy-rsa ask again, also invisibly (not run).
3. **`sign` asks for the passphrase twice, not once** (ran). The design says "It asks for the passphrase" (SPEC 8.4). The script calls easy-rsa twice with the root key: `sign-req` and `gen-crl` (`setup/root-ceremony.sh:142-143`), and once more per revoke with `--replace-issuing-key` (`:136`; reasoned).
4. **The check that the root's name differs from the request's subject is in `sign`, not in `init`** (read). The design says `init` "refuses a name equal to the request's subject (D15)" (SPEC 8.4). `init` never sees the request; `sign` refuses (`setup/root-ceremony.sh:110`).
5. **The `docker pull` was not run for this runbook.** The design's pull names `ghcr.io/haumanto/ovpn-admin/openvpn:v0.6.0`. Images are published on a tag push (read). v0.6.0 had no tag when this runbook was written; the tag exists now.
6. **Parts of the design's runbook are not built** (read: `RELEASE-v0.6.0.md`): the fresh-install path (SPEC 8.3, first bullet; 8.5 step 3), the `root_ca` self-test (SPEC 8.5 step 4), the panel's 180-day warning (SPEC 1.2), and every recovery of SPEC 9.1, 9.2 (without a backup), 9.4 and 9.5. The start check for a root key on the server (SPEC 7.2 item 7) was not found in this tree.

---

## What was run for this runbook

On 2026-12-11, in image `tbe19-openvpn:v060` (Alpine, OpenSSL 3.5.10; its `/etc/openvpn/setup/root-ceremony.sh` has the same sha256 as this tree's, `5ebe039a...`), with `docker run -it --network none` and the script path of the design, on throwaway folders standing for the sticks. The passphrase was typed on a pseudo-terminal by a small driver that logged every prompt it saw. The request was a test request made for the run, not a server's.

| Row | Result |
|---|---|
| `init` | no prompt on screen; after two blind passphrases, the key, `root made on /root-ca: ovpn-admin offline root` and the fingerprint line; exit 0 |
| `init` again | `root-ceremony: /root-ca/pki exists: ... Use sign.`; exit 1 |
| `sign`, answered `no` | `root-ceremony: not confirmed; nothing was signed`; exit 1 |
| `sign`, answered `yes` | date line, SHA-256 line, question, two visible passphrase prompts, `bundle written`, fingerprint, signed-until date 1095 days on; exit 0 |
| the bundle | five files, mode 0644; no private key; `root-ca.id` line 1 = the fingerprint; issuing certificate `CA:TRUE, pathlen:0`; its end and the root CRL's next update on the same day |
| the root key | `ENCRYPTED PRIVATE KEY`, PBES2, PBKDF2, hmacWithSHA256, aes-256-cbc, mode 0600 |
| `copy` | `copied /root-ca to /root-b`; exit 0 |
| `sign` again, same request | `renewal: this root has signed this key before`; same root fingerprint; the old bundle renamed `root-bundle.previous-<time>`; ROOT-B from before now differs in ten files |
| `sign`, another key | `this root has signed a different issuing key before (...) ... Nothing was signed.`; exit 1 |
| `init`, two different passphrases | no output at all; exit 1; a `pki` folder with no key; then `init` refuses and `sign` says `no root on /root-ca: run init first (once)` |
| `sign`, wrong passphrase | `Could not find CA private key ...`, `maybe wrong password`; exit 1; nothing signed; the next `sign` with the right passphrase worked |

Not run for this runbook: real USB sticks; the `docker pull`; the server side (`--root-request`, `--root-bundle`), which was run by the upgrade cards that `RELEASE-v0.6.0.md` cites; a fingerprint mismatch through `scripts/upgrade.sh`; `--replace-issuing-key`; a renewal installed on a server; any recovery.
