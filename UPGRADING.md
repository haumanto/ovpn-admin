# Upgrading ovpn-admin (docker compose)

One script covers every version of a master, with or without the sync proxy: `scripts/upgrade.sh`. From v0.7.4 it takes a stack started from several compose files: name each file with its own `--compose-file`, in the order the stack was started with ([v0.7.3 → v0.7.4](#v073--v074-the-script-upgrades-a-sync-proxy-master)). The script of an older checkout refuses such a master, and the sync proxy with it: for v0.5.0 see the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master), for v0.6.0 the [by-hand steps of a sync-proxy master](#a-master-that-runs-the-sync-proxy). The script backs up the PKI, ccd and audit directories, read from all the compose files you name (not the state directory, and not the proxy's nginx file and TLS directory), builds or pulls the images, starts `openvpn`, waits for its management interface, then starts `ovpn-admin` (together with `sync-proxy`, when the files define it) and waits for `/ping`. The version you upgrade to comes from the compose file and the checkout you are on; `--target-version` (default `v0.1.3`) only changes the text of the messages, the name of the backup archive and the rollback text.

**You need the `docker compose` plugin v2.22.0 or newer,** for the script and for the manual commands. The standalone `docker-compose` (V1) is not supported. Why, and what happens on an older one: [the requirements](#what-the-script-does-and-never-does).

Pick your section:

* [v0.5.x → v0.6.0: the offline root](#v05x--v060-the-offline-root) (it follows the v0.5.0 section)
  * [by hand, for a master that runs the sync proxy](#a-master-that-runs-the-sync-proxy) (script older than v0.7.4, or a stack the script refuses)
* [v0.6.x → v0.7.0: the start reads the transition from the CA file](#v06x--v070-the-start-reads-the-transition-from-the-ca-file) (it follows the v0.6.0 section)
* [v0.7.5 → v0.8.0: the connection log is rotated by default](#v075--v080-the-connection-log-is-rotated-by-default) (it follows the v0.7.0 section; **seven warnings to read before the first start**)
* [v0.7.4 → v0.7.5: the script needs Compose v2.22.0](#v074--v075-the-script-needs-compose-v2220) (it follows the v0.8.0 section)
* [v0.7.3 → v0.7.4: the script upgrades a sync-proxy master](#v073--v074-the-script-upgrades-a-sync-proxy-master) (it follows the v0.7.5 section)
* [v0.4.4 → v0.5.0](#v044--v050)
  * [by hand, for a master started from several compose files or running the sync proxy](#by-hand-upgrade-of-a-multi-file-master) (script older than v0.7.4, or a stack the script refuses)
* [v0.4.3 → v0.4.4](#v043--v044-the-connection-hooks-event-file-is-proven)
* [v0.4.1 → v0.4.2](#v041--v042)
* [v0.4.0 → v0.4.1](#v040--v041)
* [v0.3.1 → v0.4.0](#v031--v040)
* [v0.3.0 → v0.3.1](#v030--v031)
* [v0.2.1 → v0.3.0](#v021--v030)
* [v0.2.0 → v0.2.1](#v020--v021)
* [v0.1.13 → v0.2.0](#v0113--v020)
* [v0.1.12 → v0.1.13](#v0112--v0113)
* [v0.1.0 → v0.1.1](#v010--v011)
* [v0.1.1 → v0.1.2](#v011--v012)
* [v0.1.2 → v0.1.3](#v012--v013)
* [v0.1.3 → v0.1.4](#v013--v014)
* [v0.1.4 → v0.1.5](#v014--v015)
* [v0.1.5 → v0.1.6](#v015--v016)
* [v0.1.6 → v0.1.7](#v016--v017)
* [v0.1.7 → v0.1.8](#v017--v018)
* [v0.1.8 → v0.1.9](#v018--v019)
* [v0.1.9 → v0.1.10](#v019--v0110)
* [v0.1.10 → v0.1.11](#v0110--v0111)
* [v0.1.11 → v0.1.12](#v0111--v0112)
* [upstream → v0.1.x](#upstream--v01x)

Kubernetes/Helm deployments are no longer supported: **the Helm chart was removed in v0.2.1**. Use Docker Compose. The historical notes of the first release stay in `UPGRADING-v0.1.0.md`.

## v0.4.4 → v0.5.0

**Read step 1 before anything else. This release stops every client config you have handed out. Each user needs a new file, once.**

What changes: the VPN port now takes `tls-crypt-v2`. Every downloaded config carries a key of its own for the handshake packets, where before every config carried the same `ta.key`. That key is not a lock per user: the server does not check whose it is, and a revoked user is refused by the certificate, as before. The HMAC of the handshake packets is SHA-256 where it was SHA-1. The data channel is unchanged: it was AEAD and it is AEAD. Post-quantum key agreement is unchanged too: it was already on by default (step 12).

1. **Tell your users before you upgrade.** From the moment the server restarts, a config made before v0.5.0 does not connect, and the client does not say why. What it shows depends on how your server listens and on the app. On TCP, the default of this project, the server closes the connection at once and the client tries again every few seconds, without end. On UDP the client waits, a minute by default, and then blames the network (`TLS key negotiation failed ... check your network connectivity`). Both were measured with the Linux `openvpn` client only. **What OpenVPN Connect or Tunnelblick shows was not tested.** The server cannot send a better text. Send this, with your time in it:

   > On DAY at TIME the VPN gets a security upgrade. After that your current VPN profile stops working: it keeps trying to connect and never gets through, or it reports a connection or network error. That is this change, not your network. You will get a new profile file from me by HOW. Import it and connect with it. Keep the old profile until I tell you to delete it. The new profile needs an app built on OpenVPN 2.5 or newer. If it does not import or does not connect, tell me which app and which version you use.

   Pick a channel for the new files that does not need the VPN. Each user is without the VPN from the upgrade until they import their new file.
2. **Note your current version** (`git describe --tags --always`). You need it for a rollback.
3. **Update the checkout**: `git fetch --tags && git checkout v0.5.0`. **If your master was started from more than one compose file, or runs the sync proxy, do part A of the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master) first.** The checkout changes the files that describe your stack, and part A captures the running stack, and backs it up, before they change.
4. **If you mount your own `openvpn.conf`**: replace the `tls-auth` and `key-direction 0` lines by `tls-crypt-v2 /etc/openvpn/easyrsa/pki/tls-crypt-v2-server.key` and `auth SHA256`. The container refuses to start, and says why, with a `tls-auth` line left in, with a `tls-crypt` line, with no `tls-crypt-v2` line or more than one, and with an `auth` line that is missing, doubled or names anything but SHA256, SHA384 or SHA512. Write each of these options plainly: one per line, no `--` in front, no quotes. (The check takes one `--` in front; this advice is stricter on purpose.) The container also refuses, and names the line: a `config` line that includes another file; a `setenv opt` line, and any `setenv` line with a quote or a backslash in it; a quote, a backslash or an angle bracket in the first word of any line, so no quoted option name and no inline block such as `<ca>` (name the file by its path); a line longer than 255 bytes; and any character that is not a printable ASCII character, a tab or a line end, in a comment too. That last one refuses accented and other non-ASCII characters, and also control characters you cannot see: a form feed, a vertical tab, a carriage return in the middle of a line. A file saved with Windows line ends (CRLF) is fine. The invisible byte order mark some Windows editors put at the start of a file is not: save it as plain ASCII, or as UTF-8 without BOM.
5. **If you use your own client template**: replace `key-direction 1` by `auth SHA256`, and the `<tls-auth>` block by
   ```
   <tls-crypt-v2>
   {{ .TLSCryptV2 -}}
   </tls-crypt-v2>
   ```
   With the old block left in, every download answers 503 and says so.
6. **Upgrade every slave first, then the master. The master's step is the one that ends every old config.**
   - *Every slave first, by hand* (the script does not upgrade a slave): on each slave update the checkout as in steps 2 and 3, build both images, and recreate both together with the slave's own project name and compose files: `docker compose -p openvpn-slave -f docker-compose-slave.yaml build --pull openvpn ovpn-admin`, then `docker compose -p openvpn-slave -f docker-compose-slave.yaml up -d --force-recreate openvpn ovpn-admin` (the slave's panel runs in the network namespace of its `openvpn` container too, so recreating `openvpn` alone strands it; these two commands ran once, on a slave from v0.7.3 to v0.7.4, not for v0.5.0). The slave's VPN port stays closed and its log says once a minute that it waits for the master's key. That is the plan: from now on the slave serves nobody, so no old config can go on working through it after the master has moved. Your users stay on the master. If you run UDP, a user whose config lists a waiting slave first may wait about a minute there before the client moves on (reasoned, not measured). Do not run the key command on a slave: the key comes from the master, and the command refuses.
   - *With the script* (a master started from one compose file): `sudo scripts/upgrade.sh --project-dir DIR --target-version v0.5.0 --accept-client-reissue`. It takes the backup (the PKI, ccd and audit directories its compose file mounts, not the state directory: copy that yourself, see the README), builds, creates the server key, and starts `openvpn` and then `ovpn-admin`. Without the flag it stops before it changes anything and tells you what step 1 told you.
   - *By hand* (a master the script refuses: it runs the sync proxy, or it was started from more than one compose file): follow the [by-hand upgrade of a multi-file master](#by-hand-upgrade-of-a-multi-file-master). It gives the backup (part A, before step 3), the build, the key init, the recreation of every service that takes part, and the checks, each with your own project name, your own `-f` files in their order and your own environment. **Parts A to E ran once on real Docker, from v0.7.3 to v0.7.4, not for v0.5.0;** the procedure says what that run proved. The key init is part C. **If you skip it, the new `openvpn` container does not start, and its log tells you to run it.** A v0.7.4 or newer script accepts these stacks.

   The key is `pki/tls-crypt-v2-server.key` in the PKI directory that your stack mounts at `/etc/openvpn/easyrsa`: `easyrsa_master` in the shipped compose files, but an overlay can mount another directory there. Every tunnel drops at the restart.

   **The key has a file beside it: `tls-crypt-v2-server.key.sha256`, its sha256, written when the key is made.** Every start of the `openvpn` container reads the whole key and compares it with that file, on the master and on every slave. On the master it stops, and the log names the reason, and a slave keeps waiting with its VPN port closed, when the key is cut short, has a line missing, has text after the last line, has one character changed, is a symbolic link, or has no `.sha256` file. A key with one character changed is the case that matters: the server would load it without a word, as a different key, and every new config would be refused while the self-test said PASS. If the key is the good one and only the `.sha256` file is missing (a key made by hand, or restored without it), record it once and start again: `docker compose -p openvpn-master run --rm --no-deps --entrypoint /bin/sh openvpn -c 'cd /etc/openvpn/easyrsa/pki && sha256sum tls-crypt-v2-server.key > tls-crypt-v2-server.key.sha256'` (with your own project name and all your `-f` files, if they differ from this: part F of the by-hand procedure). The start never records it for you: a damaged key would then vouch for itself. A key that was already damaged before the `.sha256` file was written is not caught by this.
7. **Check it.** `docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest` shows 16 checks. (Use your own project name and your `-f` files here if they differ: on the by-hand route, `"${DC[@]}"` instead of `docker compose -p openvpn-master`.) `handshake_wrap` must say PASS. (`control_channel` is an older check with a similar name: it shows the TLS version, not this.) If it says `there is no record handshake-wrap`, the `openvpn` container was not recreated from the new image: rebuild and start it. If it says WARN for `a caller with no release marker`, a slave is still on the old version, or a script of yours fetches the sync archive: step 9.
8. **Download a new config for every user** in the panel ("Download config", one user at a time) and send each to its user. Two downloads for one user give two different files; both work.
9. **Check every slave.** After the master's first start on v0.5.0 each slave fetches the key with its next sync (at most 10 minutes with the default setting) and opens its VPN port by itself. Run the slave's self-test with the flags that the slave's compose file gives its panel (the self-test is a new process in the container and does not get the flags of the compose command, so without them it does not read the slave's role and paths): `docker compose -p openvpn-slave -f docker-compose-slave.yaml exec ovpn-admin /app/ovpn-admin --selftest --role=slave --easyrsa.path=/mnt/easyrsa --ccd.path=/mnt/ccd`. Use each slave's **own** project name, compose files and flags in that command: the ones shown are the shipped defaults, and the master's project name or overlay list is never right for a slave. `handshake_wrap` must say PASS. **If you upgraded the master before a slave:** that slave still takes the old configs and refuses the new ones, and it keeps the new key in a file that is readable beyond root. The master's self-test says WARN and names the address it saw; a day after the upgrade it says FAIL. Upgrade that slave now. If the address is not a slave but a script of your own that holds the sync token (a backup job), let it send the header `X-OVPN-Release` with a short word, for example `backup`: the warning is gone within the hour.
10. **Look for users you missed.** Each attempt with an old config writes `TLS Error: could not determine wrapping from <address>` to the OpenVPN log. The server knows the address, not the user. The admin audit trail lists every config you downloaded, with the user and the time.
11. **Keep the server key in your backups from now on, with the `.sha256` file beside it.** Both are in the PKI directory (`easyrsa_master` in the shipped compose files; an overlay can mount another one there). Your backups must list that directory: check it against the mounts of the running `openvpn` container (part A of the by-hand procedure shows how). The backup taken before this upgrade does not hold the key, because the key did not exist yet. If the key is lost or replaced, every config stops working again.
12. **Post-quantum.** Nothing to do. A client with OpenSSL 3.5 or newer already negotiated the hybrid key agreement `X25519MLKEM768` with a v0.4.4 server and still does; an older client falls back to a classical one and still connects. v0.5.0 does not add this and does not enforce it.
13. **Rollback.** Check out `v0.4.4`, rebuild both images, start `openvpn` and then `ovpn-admin`, on the master and on every slave. On a master started from more than one compose file, or running the sync proxy, use the rollback of part F of the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master): recreate `openvpn`, `ovpn-admin` and `sync-proxy` together, with the same ordered `-f` list. **Do not restore the data backup and do not delete `tls-crypt-v2-server.key`.** If `scripts/upgrade.sh` failed after it made the key, its own rollback text says the same. After a rollback the old configs work again, for every user who kept theirs. **A rollback cannot restore a user who has only a new config**, including every user created on v0.5.0: download a v0.4.4 config for them. If you do restore the backup and upgrade again later, you create a new server key and every v0.5.0 config already handed out stops working: you would re-issue a second time. The same holds if the key file is ever lost: the server then refuses to start, and the only way on is a new key and a new file for every user. When you are sure you will not roll back, delete `pki/ta.key` on the master and on every slave: the server does not use it for the handshake and no config carries it (the sync archive still copies it, and the self-test only checks that it is there), and from day 30 the master's self-test reminds you.
14. **`--storage.backend=kubernetes.secrets`** (experimental, unsupported): config downloads fail on v0.5.0. Stay on v0.4.4.

Not tested: OpenVPN Connect and Tunnelblick, on any system; any client older than 2.6; what any app other than the Linux `openvpn` client shows a user whose old config is refused.

### By-hand upgrade of a multi-file master

**Who this is for.** Three readers. (1) A checkout older than v0.7.4, whose `scripts/upgrade.sh` refuses a master that runs the sync proxy or was started from more than one compose file (a base file plus an overlay, such as `docker-compose.sync-proxy.yaml` or an overlay of your own that moves the PKI). (2) A stack that the script of v0.7.4 still refuses: the list is in [v0.7.3 → v0.7.4](#v073--v074-the-script-upgrades-a-sync-proxy-master), "Still by hand". (3) Anyone who wants to read, step by step, what an upgrade of such a stack does. It is the by-hand route of step 6. A slave is upgraded by hand too, with the first bullet of step 6; if a slave was started from several files, give it the same care, with its own project name and its own files.

**What has been run, and what has not.** QA ran parts A to E once, in this order, on real Docker, and every check passed (card `t_407eee7f`). The master was a v0.7.3 one with the sync proxy and an offline root, started from three compose files, one of them outside the project directory. The script of v0.7.4 refused it first, with nothing changed. It went to v0.7.4 by hand, and then one slave did. The `DC` form of part C picked the right mount and gave outcome 2: the key was already there. The lab was Docker 29.10.2 with Compose v5.4.0, on one x86_64 host, as root.

Later QA ran it on the released v0.7.5, in a lab of the same kind, again as root (card `t_b54a18eb`). Parts A to E took a master from v0.7.3 to v0.7.5, and another time from v0.7.3 to v0.7.4 and on to v0.7.5. Part F ran too: the digest file, the rollback to v0.7.3 and to v0.7.4, and the restore of damaged directories from the archive. The slave stayed on its old version and went on syncing.

**Not run:** a rollback to v0.4.4; outcomes 1 and 3 of part C through the `DC` form, and its literal `docker compose -p openvpn-master` form; the commands under a **Failure** in parts A to E, because no check failed; a connected VPN client; this procedure typed by a user that is not root (the script and its rollback did run that way: [v0.7.4 → v0.7.5](#v074--v075-the-script-needs-compose-v2220)); the other cases that go by hand; `linux/arm64`; the upgrade to v0.5.0 itself. All of these are written from the code and the shipped compose files. The init **script** of part C, `tls-crypt-v2-init.sh`, was run on a live one-file stack for v0.5.0 (the release note's `[LS]` and `[Q2]` rows), as a plain `docker run --init`, not through Compose. The file-list comparison of part A, step 5, was also run on a throwaway tree with the state directory left out, and it caught that.

The procedure does what it says only if you do what it says: each part ends with a check, and you do not go on to the next part until the check shows what it should. A check that fails is a stop, not a warning.

**One context for every command.** Everything below runs from the project directory, in one shell, as one user, with one project name, one ordered `-f` list and one environment. Compose merges the files in the order you give them, so the order matters, and a command with the wrong list or the wrong project name reads a different set of mounts and services than your stack runs with. Set them once in part A, and use `"${DC[@]}"` for every Compose command after that. The variables the files need (`BASIC_USERNAME`, `BASIC_PASSWORD`, and for the proxy overlay `OVPN_SYNC_PROXY_CONF` and `OVPN_SYNC_TLS_DIR`, `OVPN_MASTER_TOKEN` when you serve slaves, and any others your files list) must be the ones the running stack has: put them in `.env` in the project directory, or export them in this shell. `sudo` drops exported variables, so if you use it for Docker, use `.env` or `sudo -E`.

#### A. Capture and back up, before anything changes

Do part A **before step 3** (the checkout; for v0.7.4 it is step 1 of [its section](#v073--v074-the-script-upgrades-a-sync-proxy-master)) and before you edit any file. The checkout and your edits change the files that describe your stack; what you capture here is the description of the stack that is running.

1. **Read how the stack was really started**, from its containers, not from memory:

   ```bash
   docker ps -a --format '{{.Label "com.docker.compose.project"}}' | sort -u
   P=openvpn-master        # your project name, from the list above
   for c in $(docker ps -aq --filter "label=com.docker.compose.project=$P"); do
     docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}  dir={{index .Config.Labels "com.docker.compose.project.working_dir"}}  files={{index .Config.Labels "com.docker.compose.project.config_files"}}' "$c"
   done
   ```

   Every line shows the same `dir=` and the same `files=`. `files=` is the ordered list of `-f` files, comma separated, as absolute paths. Go to `dir=`, and set the context (put your own files, in this order):

   ```bash
   cd /the/dir/shown
   DC=(docker compose -p "$P" -f docker-compose.yaml -f docker-compose.sync-proxy.yaml)
   ```

   **Failure:** the lines disagree, or no container shows a `files=` value. Then the stack was not started by one command, or not by Compose, and this procedure cannot know what you run. Stop, and settle which files and which project are current before you go on. (A compose file whose own name contains a comma is split by this label: read the names yourself.)
2. **Capture the files, the environment and the rendered config** in a directory that is owner-only and outside the checkout (`git checkout` must not touch it). The rendered config and the environment file hold your passwords and tokens in clear: protect them like the CA key.

   ```bash
   CTX=$HOME/ovpn-upgrade-context-$(date -u +%Y%m%dT%H%M%SZ)
   install -d -m 700 "$CTX"
   cp -p docker-compose.yaml docker-compose.sync-proxy.yaml "$CTX"/   # every file of your -f list; also your own openvpn.conf and client template, if you mount or use them
   [ ! -f .env ] || cp -p .env "$CTX"/dotenv
   env | grep -E '^(COMPOSE_|OVPN_|BASIC_|ALPINE_)' > "$CTX/shell-env.txt"
   "${DC[@]}" config > "$CTX/config.rendered.yaml"
   git describe --tags --always > "$CTX/version.txt"
   chmod 600 "$CTX"/*
   ```

   **Failure:** `config` stops on a missing required variable. Then your environment is not the stack's environment; fix that first. Nothing after this is safe with a different environment.
3. **List the mounts the running containers actually have.** This is the list that defines the backup, not the compose files and not a fixed set of directories:

   ```bash
   for c in $(docker ps -aq --filter "label=com.docker.compose.project=$P"); do
     docker inspect --format '== {{index .Config.Labels "com.docker.compose.service"}}{{"\n"}}{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} {{if .RW}}rw{{else}}ro{{end}}{{"\n"}}{{end}}' "$c"
   done | tee "$CTX/live-mounts.txt"
   ```

   In the stock stack this shows `./easyrsa_master`, `./ccd_master`, `./audit_master` and `./state_master` as absolute paths, on `openvpn` and on `ovpn-admin`. An overlay can show others. Your own overlay may replace the PKI bind on both services with, say, `./alternate-pki`, and the shipped `docker-compose.sync-proxy.yaml` adds two bind sources that are normally **outside the checkout**: your copy of the nginx configuration (`OVPN_SYNC_PROXY_CONF`, a file) and the TLS directory (`OVPN_SYNC_TLS_DIR`, with the private key). Compare the list with `config.rendered.yaml`. **If a file was edited after the stack was started, the two differ**: the live mounts are what you back up, and the difference is something to understand before part D, because part D recreates the stack from the files, not from today's containers. A `volume` line is a named volume, not a directory: this procedure does not copy it, and if it holds your data it needs a copy of its own.

   Write one absolute path per line, once each, into `$CTX/backup-sources.txt`: every `bind` source that holds the PKI, the ccd files, the audit directory and the state directory, and every bind source that only an overlay adds (the nginx file and the TLS directory above) and that you could not recreate from the checkout. Leave out system paths you did not put there (for example `/etc/localtime`, a Docker socket). Start from this, and edit it (a path with a space in it is not handled by these commands):

   ```bash
   grep -h '^bind ' "$CTX/live-mounts.txt" | cut -d' ' -f2 | sort -u > "$CTX/backup-sources.txt"
   cat "$CTX/backup-sources.txt"
   ```

   Then name the four that must be there, by what they are mounted as in the `openvpn` container:

   ```bash
   OV=$(docker ps -q --filter "label=com.docker.compose.project=$P" --filter "label=com.docker.compose.service=openvpn")
   src() { docker inspect --format "{{range .Mounts}}{{if eq .Destination \"$1\"}}{{.Source}}{{end}}{{end}}" "$OV"; }
   PKI=$(src /etc/openvpn/easyrsa); CCD=$(src /etc/openvpn/ccd); AUDIT=$(src /etc/openvpn/audit); STATE=$(src /var/lib/ovpn-admin)
   echo "PKI=$PKI CCD=$CCD AUDIT=$AUDIT STATE=$STATE"
   for d in "$PKI" "$CCD" "$AUDIT" "$STATE"; do grep -Fxq "$d" "$CTX/backup-sources.txt" && echo "listed   $d" || echo "MISSING  $d"; done
   ```

   **Failure:** a value is empty, or a line says `MISSING`. Fix `backup-sources.txt` until all four are listed. The `PKI` path is also where the server key will be (part C). Before v0.7.4, `scripts/upgrade.sh --backup-only` is not a way round this: on a stack of several files the script refuses in its preflight (at `761db61`, line 415), and it calls `backup()` only later (line 860), so it takes no backup. From v0.7.4 it is, with every `--compose-file` named; it still leaves out `state_master`.
4. **Take the archive, owner-only.** It holds the CA private key.

   ```bash
   install -d -m 700 backups
   TARGET=v0.8.0           # the version you upgrade to; scripts/upgrade.sh names its archives the same way
   ARCHIVE="$PWD/backups/pre-$TARGET-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
   sed 's#^/##' "$CTX/backup-sources.txt" > "$CTX/backup-sources.rel"
   (umask 077; sudo tar -czpf "$ARCHIVE" -C / -T "$CTX/backup-sources.rel"); echo "tar exit status: $?"
   sudo chmod 600 "$ARCHIVE"; sudo stat -c '%a %U %n' "$ARCHIVE"
   ```

   **Failure:** a `tar` exit status other than 0, or a mode other than `600`. A `Permission denied` is the usual cause: the data of a running stack is owned by root. Remove the partial archive of this run and take it again.
5. **Check the archive against the live files. A backup that has not been checked is not a backup.** Compare the file lists, and look for the files that make the PKI worth restoring:

   ```bash
   sudo xargs -a "$CTX/backup-sources.txt" -d '\n' -I{} find {} \( -type f -o -type l \) | sed 's#^/##' | sort > "$CTX/live.list"
   sudo tar -tzf "$ARCHIVE" | grep -v '/$' | sort > "$CTX/archive.list"
   diff "$CTX/live.list" "$CTX/archive.list" && echo "the archive lists every live file"
   for p in pki/private/ca.key pki/ca.crt pki/issued/server.crt pki/index.txt; do
     grep -Fxq "${PKI#/}/$p" "$CTX/archive.list" && echo "ok       $p" || echo "MISSING  $p"
   done
   for d in "$PKI" "$CCD" "$AUDIT" "$STATE"; do
     echo "$d  on disk: $(sudo find "$d" \( -type f -o -type l \) | wc -l)  in archive: $(grep -c "^${d#/}/" "$CTX/archive.list")"
   done
   ```

   What you should see: no `diff` output, four `ok` lines, and equal counts on every line. **What a failure means:** a line starting `<` in the `diff` is a live file that is not in the archive, so it is not backed up; a line starting `>` is in the archive and gone from disk. On a running stack a file in the state directory can appear or go between the two commands: take the archive again once and compare again; any difference under the PKI directory you must be able to explain. A `MISSING` PKI file, or a count that is lower in the archive, means the backup does not hold your PKI: do not go on. Copy the checked archive off this host. Keep `$CTX` until the rollback window is over.

What comes between part A and part B depends on the version you go to:

- **To v0.5.0:** do steps 1 to 5 above, in that order: tell your users, note your version, update the checkout, and edit your own `openvpn.conf` and client template if you have them. Then upgrade every slave first (step 6, first bullet). Then come back here for part B.
- **From v0.7.3 to v0.7.4:** only note your version and check out v0.7.4. **Steps 1, 4 and 5 above do not apply:** they belong to the new client configs of v0.5.0, and here no user needs a new file. Then go on with part B. **The master goes first, then every slave,** after part E. This is the order that ran.
- **To v0.7.5, from v0.7.3 or v0.7.4:** the same as from v0.7.3 to v0.7.4, with v0.7.5 checked out. (Both ran on the master. The slave was not upgraded in those runs.)
- **To v0.8.0, from v0.7.3 or newer:** the same, with v0.8.0 checked out. **Before part D, do steps 1 to 7 of [v0.7.5 → v0.8.0](#v075--v080-the-connection-log-is-rotated-by-default) on the master, and before a slave is recreated do them there.** Part D is the first start of v0.8.0, and it can delete old login history. (Not run.)

#### B. Build both images, and compare the stack with what you captured

```bash
"${DC[@]}" build --pull openvpn ovpn-admin sync-proxy
diff "$CTX/config.rendered.yaml" <("${DC[@]}" config) && echo "the stack is described exactly as before the checkout"
```

**`sync-proxy` belongs in the build.** Leave the name out only if your stack has no such service. From v0.7.4 the shipped `docker-compose.sync-proxy.yaml` builds the proxy's image on this host (`sync-proxy:local`, from `Dockerfile.sync-proxy`), and no registry has it. If you do not build it, an `up --no-build` that names `sync-proxy` stops the running containers and then ends with `No such image` (ran on a small stand-in stack, card `t_10fd5580`: nothing was left running). Up to v0.7.3 the overlay names a registry image. There the name builds nothing and does no harm (ran on Compose v5.4.0: exit status 0), and Compose pulls the image when it is missing.

On a host with an old libseccomp, add `--build-arg ALPINE_VERSION=3.23` to the build, and never add `--build` to a later `up` (README, Configuration). The images must be built **before part C**: `setup/tls-crypt-v2-init.sh` is inside the built `openvpn` image, so the command in part C works only after this build.

**Failure:** the build fails. Stop. **A difference in the `diff`** means the checkout or your environment changed the stack: the files, a mount or a setting. Read every difference; the `diff` prints the values that differ, secrets included, so do not paste it anywhere. For a stack on the shipped files expect none: between v0.4.4 and this release the two master compose files do not change (`git diff --stat eb86d0a b459ded -- 'docker-compose*.yaml'` names only `docker-compose-slave.yaml`, one comment; `eb86d0a` is the v0.4.4 commit). If the checkout crosses from v0.7.3 or older to v0.7.4 or newer, expect one, in `sync-proxy`: a `build:` section and `image: sync-proxy:local` in place of the nginx image. If it crosses from v0.7.5 or older to v0.8.0, expect two new lines in `openvpn`: `OVPN_AUDIT_KEEP` and `OVPN_AUDIT_MAX_BYTES`. If they are missing, your compose files are the old ones, and a `0` in `.env` does not switch the rotation off. A difference you did not intend is a reason to stop and fix it here, not after the restart.

#### C. Create the server key, or confirm the one you have, with the real mount

**A master already on v0.5.0 or newer has its key. There the good outcome is outcome 2: the key is valid, and nothing is changed.** Outcome 1 is for a master that comes from v0.4.4 or older.

Run this, from the directory of your checkout (it is for a stack that runs under the project name `openvpn-master` from the base `docker-compose.yaml` alone):

```bash
docker compose -p openvpn-master run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn
echo "exit status: $?"
```

If your project has another name, or you run more than one `-f` file, use the form with the `DC` you set in part A, step 1. It is the same command, with your own project name and all your files in front of `run`:

```bash
"${DC[@]}" run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn
echo "exit status: $?"
```

The `DC` form carries your project name, all your files in their order, and your environment, so the container mounts your PKI, not the base file's. The literal form does that only if your stack is the one named above. Old client configs still work until part D restarts the `openvpn` container. There are three real outcomes:

1. **No v2 key yet, and `pki/issued/server.crt` exists** (the upgrade to v0.5.0): it creates `pki/tls-crypt-v2-server.key` and its digest `tls-crypt-v2-server.key.sha256`, prints `tls-crypt-v2 server key created: ...`, and exits 0.
2. **A good key is already there** (every master on v0.5.0 or newer, an earlier run of this part, or a key made by hand with its digest): it changes nothing, prints `the tls-crypt-v2 server key is there and valid (...): nothing was changed.`, and exits 0. It does **not** print the creation line. That is a success, not a sign that nothing worked.
3. **Anything else:** one `ERROR:` line and exit status 1, with nothing changed (a failed creation leaves no key behind). **Stop here, before any start.** What each message means: `there is no PKI under ... yet` says the command's mount is not your PKI, so your `-f` list, project name or directory is wrong; a key that is not valid is never replaced, and you restore the key and its `.sha256` from your backup (move a key away by hand only if it is lost for good, because a new key is a second re-issue); `this is a slave` says you are on the wrong host. A Docker message that the entrypoint is not found says the image is not the new one: repeat part B.

Check the outcome on the host, independent of what the command printed:

```bash
sudo ls -l "$PKI/pki/tls-crypt-v2-server.key" "$PKI/pki/tls-crypt-v2-server.key.sha256"
```

Expect the key at mode `-rw-------` and the digest at `-rw-r--r--`, both owned by root. **Failure:** the files are not there, or they are in another directory than `$PKI`: the command used a different mount than your stack. Stop. Do not run it again with another list until you know which mount it used.

#### D. Recreate every participating service, in one command

First list the services that share the namespace of `openvpn`:

```bash
"${DC[@]}" config --services
"${DC[@]}" config | grep -n 'network_mode'
```

The shipped `ovpn-admin` has `network_mode: service:openvpn` (in `docker-compose.yaml`), and so does `sync-proxy` in `docker-compose.sync-proxy.yaml`. Name `openvpn`, `ovpn-admin`, and every other service of yours that shows `network_mode: service:openvpn`. Then:

```bash
"${DC[@]}" up -d --force-recreate openvpn ovpn-admin sync-proxy
```

Leave out `sync-proxy` if your stack has none. Why every service, and why forced: a plain `start` keeps the old container and the old image, so nothing would be upgraded. And the panel and the proxy run in the network namespace of `openvpn`: a new `openvpn` container gets a new namespace, and a panel or proxy left running keeps the old one, which has only `lo`. Recreating `openvpn` alone strands them, and the panel's self-test still says PASS (README, Known limits). **Every tunnel drops here**. On the upgrade to v0.5.0, every client config made before it is refused from now on; from v0.7.3 to v0.7.4 no config changes. The stock stack has no `depends_on`, and `./start.sh` also starts everything with one `up -d`; part E shows whether the panel got there.

**Failure:** the command exits non-zero, or a container is missing from `"${DC[@]}" ps`. Read `"${DC[@]}" logs --tail 40 openvpn`: with no usable key the container stops and says why; fix the cause and run this command again, with the same three or four names.

#### E. Check the result

Wait for the first check up to about 3 minutes, the time `scripts/upgrade.sh` gives its own waits (180 s), and run every check.

1. **Every service is up, and in the namespace of the new `openvpn`:**

   ```bash
   "${DC[@]}" ps
   echo "openvpn container: $("${DC[@]}" ps -q openvpn)"
   for s in ovpn-admin sync-proxy; do echo "$s: $(docker inspect --format '{{.HostConfig.NetworkMode}}' "$("${DC[@]}" ps -q $s)")"; done
   ```

   Each service line should read `container:` followed by the id of the new `openvpn` container (in the run, both did). **A different id means that service sits in a dead namespace**: run part D again. An error from `docker inspect` means that service is not running. Drop the `sync-proxy` name if you have none.
2. **The management interface answers** (the probe the script uses):

   ```bash
   "${DC[@]}" exec -T openvpn sh -c "(printf 'version\n'; sleep 1; printf 'quit\n') | nc -w 2 127.0.0.1 8989" | grep 'OpenVPN Version'
   ```

   **Failure** (no line): OpenVPN did not finish its start. The panel cannot work and no client can connect. Read `"${DC[@]}" logs --tail 40 openvpn`; the start gate names a damaged key, a missing digest or a bad `openvpn.conf` line.
3. **The panel answers on the published port:** `curl -fsS http://127.0.0.1:8080/ping` prints `pong`. **Failure:** the panel is not up, or it is in a dead namespace (the published port belongs to the new `openvpn` container; a stranded panel in the lab gave `Recv failure: Connection reset by peer`). Check 1 tells which. If only the panel is unhealthy and check 1 passes, recreating the panel alone is safe: `"${DC[@]}" up -d --force-recreate ovpn-admin`. Recreating `openvpn` alone never is.
4. **`handshake_wrap`** (step 7): `"${DC[@]}" exec ovpn-admin /app/ovpn-admin --selftest | grep '^handshake_wrap'` must say PASS. It reads the record the `openvpn` container wrote and the key's digest: it is not a connection to the VPN port. **Failure:** `there is no record handshake-wrap` means the `openvpn` container was not recreated from the new image, or did not pass its start check; a FAIL that names the key means the key, the record or the digest disagree. Run it with `exec`: without the container's environment it says there is no record (L2 in the release note).
5. **Only when the sync proxy runs: the proxy serves the slaves.** (Ran with one slave and a sync every 30 seconds: every sync got 200. A 502 or a 403 did not come up.) After a slave's next sync (at most 10 minutes with the default setting) read `"${DC[@]}" logs --since 15m sync-proxy`. The stock nginx image writes its access log to the container log; if your copy of the configuration sends it elsewhere, read it there. Expect a line for `/api/data/certs/download` with status 200 for each slave. **A 502** means the proxy cannot reach the panel at `127.0.0.1:8080` in its namespace: check 1 or 3. **A 403** means the slave's address is not in the `allow` list of your nginx configuration. **No line at all** after a full sync period means the slave does not reach the proxy, or has not synced yet. Then run step 9 on each slave: its `handshake_wrap` PASS is the end-to-end proof that the key arrived.

#### F. The same context for the commands after the upgrade

- **The digest file.** If the key is the good one and only the `.sha256` file is missing (a key made by hand, or restored without it), record it with the same context: `"${DC[@]}" run --rm --no-deps --entrypoint /bin/sh openvpn -c 'cd /etc/openvpn/easyrsa/pki && sha256sum tls-crypt-v2-server.key > tls-crypt-v2-server.key.sha256'`. Then run part D again. It does not record a digest for a damaged key; see step 6, the paragraph after the by-hand bullet.
- **The self-test (step 7)** on the master: `"${DC[@]}" exec ovpn-admin /app/ovpn-admin --selftest`.
- **Each slave (step 9)** uses **its own** project name and **its own** compose files, never `"${DC[@]}"` of the master and never the master's overlay list: `docker compose -p SLAVE_PROJECT -f SLAVE_FILE [-f SLAVE_OVERLAY ...] exec ovpn-admin /app/ovpn-admin --selftest --role=slave --easyrsa.path=... --ccd.path=...`, with the flags that the slave's own compose file gives its panel.
- **Rollback.** Do not restore the data backup and do not delete `tls-crypt-v2-server.key` (step 13). **Put your own files back before you build and recreate, never after.** The `openvpn` container copies its config into place when it starts, so a file that you put back later is not in force. Part E, checks 1 to 3, pass in that state: a rollback with the files put back late, or never followed by a recreate, looks green and is not. (Ran on a rollback to v0.7.3: check 4 said PASS too, and the server still ran with the newer file.) On a rollback to v0.4.4 this locks your users out. The v0.4.4 `openvpn` container does not inspect the config it is given, and a v0.5.0 one still has its `tls-crypt-v2` line, so the server keeps the new wrap and refuses every old client config. The v0.4.4 panel cannot render a v0.5.0 client template either (`{{ .TLSCryptV2 }}` is not a field it has). Do not reorder these steps. Check out the version in `$CTX/version.txt`, put back the copies you made in part A, and compare the stack with what you captured:

  ```bash
  git checkout "$(cat "$CTX/version.txt")"
  cp -p "$CTX/NAME-OF-YOUR-OPENVPN-CONF" /the/path/your/stack/mounts/it/from
  cp -p "$CTX/NAME-OF-YOUR-CLIENT-TEMPLATE" /the/path/your/stack/mounts/it/from
  diff "$CTX/config.rendered.yaml" <("${DC[@]}" config) && echo "the stack is described as before the upgrade"
  ```

  Use only the `cp` lines for files you have. (On a rollback to v0.4.4 the server needs its `tls-auth` lines back, and the panel needs a template with `<tls-auth>` in it.) Put each file at the path your stack mounts it from (`$CTX/live-mounts.txt` lists the sources). A difference in the `diff` is something to understand before you go on, as in part B. Then rebuild and recreate with the same context, naming the same services:

  ```bash
  "${DC[@]}" build --pull openvpn ovpn-admin   # add sync-proxy only if the version you went back to builds it (v0.7.4 and newer)
  "${DC[@]}" up -d --force-recreate openvpn ovpn-admin sync-proxy
  ```

  `grep -n 'build:' docker-compose.sync-proxy.yaml`, after the `git checkout`, tells which: no line means the proxy is a registry image, as in v0.7.3 and older. Then look at the config the container started with, before you run part E:

  ```bash
  "${DC[@]}" exec -T openvpn grep -nE '^(tls-auth|tls-crypt-v2|key-direction)' /etc/openvpn/openvpn.conf
  ```

  What it must show depends on the version you went back to.

  - **To v0.5.0 or newer** (v0.7.3 and v0.7.4, for example): **expect** a `tls-crypt-v2` line and no `tls-auth` line. These versions use the same wrap as the one you left, so this is a good rollback, not a failed one. On the rollbacks to v0.7.3 and to v0.7.4 it printed:

    ```
    18:tls-crypt-v2 /etc/openvpn/easyrsa/pki/tls-crypt-v2-server.key
    ```

    `pki/ta.key` was not there in either run. These versions do not need it, so do not look for it.

    That line is the same before and after the rollback, so it does not show whether your **own** `openvpn.conf` is the old one again. If you mount your own, look for a line that only the old file has: `"${DC[@]}" exec -T openvpn grep -nF 'A LINE ONLY THE OLD FILE HAS' /etc/openvpn/openvpn.conf`. **Failure:** it prints nothing. The file was not in place when the container started: put it back and run the `up -d --force-recreate` again. (Ran: the old file was in force after that.) Then run part E, checks 1 to 4.
  - **To v0.4.4** (read from the code, not run): **expect** a `tls-auth` line, a `key-direction 0` line and no `tls-crypt-v2` line. `sudo ls -l "$PKI/pki/ta.key"` must still show the file (the old server reads it; step 13 says when it may go). **Failure:** a `tls-crypt-v2` line, or no `tls-auth` line: the files were not in place when the container started. Put them back and run the `up -d --force-recreate` again. Then run part E, checks 1 to 3. Then download one config in the panel and open it: it must carry `<tls-auth>` and no `<tls-crypt-v2>`. A download that fails, or a file with `<tls-crypt-v2>`, means the panel still has the v0.5.0 template.

  Restore the archive of part A only if the data itself is damaged, and then **only the damaged sources, never the whole archive**. Extracting everything puts the pre-upgrade copy of every tree back over the ones that were not damaged: for example `pki/index.txt` of an undamaged PKI goes back to the old version while the certificates issued since stay on disk, and the PKI contradicts itself. Stop the stack with `"${DC[@]}" stop`. Move each damaged source aside (`sudo mv SOURCE SOURCE.damaged`). Then extract only those members, named after `-C /` by their relative paths, which are the lines of `$CTX/backup-sources.rel` without the leading `/`:

  ```bash
  sudo tar -xzpf "$ARCHIVE" -C / home/you/openvpn/state_master [another/relative/path ...]
  ```

  A command with no path after `-C /` extracts every source: do not run it. `sudo tar -tzf "$ARCHIVE" | grep -F home/you/openvpn/state_master` shows that a path is a member of the archive (use your own path). **Before you restore the PKI, look whether the archive holds the server key:** `grep -F pki/tls-crypt-v2-server.key "$CTX/archive.list"` prints the key and its `.sha256` if it does. If the key was made during this upgrade (a master that came from v0.4.4 or older), the archive was taken before the key existed and does not have it: if you restore the PKI from it, the next upgrade makes a new key, and every config handed out since this upgrade is refused, a second re-issue. Only if the key existed before the upgrade (a master already on v0.5.0 or newer) does the archive hold it, and restoring it does not force another re-issue.

  **Then start the stack again.** After the extraction, start the containers you stopped, and run part E, checks 1 to 4 (checks 1 to 3 on v0.4.4):

  ```bash
  "${DC[@]}" start
  ```

  This starts the same containers, on the version they had when you stopped them. To go back to the old version as well, do the rollback above first: that is the order that ran. One sync of a slave can fail right after the start, and the next one succeeds.

  **Keep the `.damaged` directories until the stack runs and part E passes, then remove them by hand.** They are what the [Rollback](#rollback) section and the v0.6.0 section call `*.failed-upgrade`: only the name differs. The set-aside audit directory has the login history written after the backup; keep it if you want that history.

## v0.5.x → v0.6.0: the offline root

**Read steps 1 to 3 before anything else. This release needs a second computer and a ceremony away from the server. Your users keep their config files. Each connected tunnel drops once, for about 15 seconds.**

**If you run slaves, your master runs the sync proxy, and the `scripts/upgrade.sh` of v0.6.0 to v0.7.3 refuses it in every mode, the modes of steps 6 and 8 included.** From v0.7.4 the root modes take both files (`--compose-file` twice): the commands, and what ran, are in [v0.7.3 → v0.7.4](#v073--v074-the-script-upgrades-a-sync-proxy-master), "A master that has no root yet". With an older script, follow [A master that runs the sync proxy](#a-master-that-runs-the-sync-proxy), at the end of this section, in place of steps 4, 6 and 8. Its request, install and recreate are the commands that the slave rows of step 11 ran on their master. Its build, check, backup and rollback were not run on such a master.

**Before you begin, read the end date of your CA certificate.** On v0.5.x it is `pki/ca.crt`; after the upgrade the same certificate is `pki/legacy-ca.crt`:

```bash
docker compose -p openvpn-master exec openvpn openssl x509 -noout -enddate -in /etc/openvpn/easyrsa/pki/ca.crt
```

It prints one line, `notAfter=<date>`, and changes nothing. (This is the command of step 9 with `ca.crt`; this `exec` form has not been run on a live stack.) **If that date is less than 30 days away, the first v0.6.0 start refuses, and the VPN does not serve** until every user from before the root has been renewed and its grace period has ended, or has been revoked, and you have confirmed the server certificate (step 10). At the upgrade every user you have is from before the root. Nothing in the script warns you about this. (Ran on the v0.7.0 build, card `t_4bdbbc8d`: with 29 days left, the first start after the installer had installed the root refused. Not run through `scripts/upgrade.sh`. Step 9 explains the refusal.)

The script and the installer call this section "UPGRADING.md, v0.5.0 to v0.6.0" and cite its steps by number. Every measured upgrade started from v0.5.1 (`0f664e7`); an upgrade straight from v0.5.0 has not been run. `RELEASE-v0.6.0.md` lists what was measured, on which version, and what is not built.

What changes on the server: a root certificate authority, made on another computer, signs a certificate for the key your server already signs with. The server keeps your old CA certificate as `pki/legacy-ca.crt`, so that every file you handed out keeps working. **While that file is in use, the server checks every client against it, not against the root.** The root acts on the server at a start only: if the root's revocation list names your issuing certificate, the next start refuses. A running server does not act on that until it is restarted.

1. **Users who already have a config file keep it.** No user needs a new file because of this upgrade. Measured with the Linux `openvpn` client, 2.7.10 and 2.6.23: a file made on v0.5.1, unchanged, connected after the upgrade (3 of 3 pings). Not tested: OpenVPN Connect, Tunnelblick, any client older than 2.6.
2. **The plain upgrade refuses a master without a root.** `scripts/upgrade.sh --target-version v0.6.0` without the root flags of steps 6 and 8 stops before the plan, the backup or any change, and says: `ERROR: this master has no root (none of root-ca.crt, root-crl.pem and root-ca.id is in <easyrsa>/pki), and this script does not upgrade a master to v0.6.0 without one, so it changed nothing: make the root first, as docs/ROOT-CA.md says, with --root-request and then --root-bundle DIR --root-fingerprint HEX.` Measured: 0 files, 0 containers and 0 docker events changed, and no backup (card `t_bd048786`). Use steps 6 and 8. **The start itself does not refuse:** a v0.6.0 `openvpn` started by hand on a master with no root serves as v0.5.x does, with one CA (measured, card `t_56cbbe15`). The design wants that start to wait (D12). So do not start the new images by hand before step 8.
3. **Read the ceremony runbook, `docs/ROOT-CA.md`, once, to the end.** The script's messages and the start's error lines point to it. Step 7 is its short form.
4. **Note your current version** (`git describe --tags --always`). You need it for step 14. Update the checkout: `git fetch --tags && git checkout v0.6.0`.
5. **If you mount your own `openvpn.conf`:** change the `ca` and `crl-verify` lines and add the `extra-certs` line, as in the shipped `setup/openvpn.conf`:

   ```
   ca /etc/openvpn/easyrsa/pki/ca-chain.crt
   extra-certs /etc/openvpn/easyrsa/pki/server-chain.crt
   crl-verify /etc/openvpn/easyrsa/pki/crl-bundle.pem
   ```

   **This version does not check these lines for you** (the design's start gate for them is not built). The start check reads the generated files, not your lines, so it passes, and the server starts with your old lines (reasoned). What the old lines then do: with `ca pki/ca.crt` the server holds the issuing certificate alone, and in the lab that file refused every client, old and new, on both OpenVPN versions. With `crl-verify pki/crl.pem` the server works and leaves the root's CRL out without a word (the design's run X4).
6. **Fetch the request.** First the dry run, then the real run:

   ```bash
   sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request --dry-run
   sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-request
   ```

   Add `--project-name NAME` and `--compose-file NAME` if yours are not `openvpn-master` and `docker-compose.yaml`. (The script of v0.6.0 to v0.7.3 takes one file. From v0.7.4 a stack of several files gives `--compose-file` once per file, in the order it was started with, here and in step 8.) The dry run prints the plan and every command and changes nothing (measured: 0 files and 0 containers changed, 0 docker events). The real run builds the new images and writes one file, `easyrsa_master/pki/reqs/ca.req`, and prints its SHA-256. Write that down for the ceremony. Your stack keeps running the old version: nothing is stopped, recreated or backed up. **From now until step 8 has finished, do not run `docker compose up` yourself.** What that would do has not been run.
7. **Hold the ceremony**, on a computer that is not the VPN host and is off the network. Take `ca.req` and its SHA-256 with you. The tool is `setup/root-ceremony.sh`, run in the project's `openvpn` image with `--network none`: `init` makes the root once, `sign <request>` signs the request and writes the bundle to `/transfer/root-bundle/` (`root-ca.crt`, `ca.crt`, `root-crl.pem`, `root-ca.id` and a manifest), and `copy` copies the root to the second medium. Before you sign, check that the request is the one step 6 printed. Write down the SHA-256 of the bundle's `root-ca.crt` on paper: that is the fingerprint of step 8. The root key stays on the ceremony media; it never goes onto the server. Nothing on the server waits for you. (The full runbook is `docs/ROOT-CA.md`, section 2. Its section 2.3 says what the screen of `init` shows: no prompt at all, so you type the passphrase blind, twice.)
8. **Upgrade the master.** Copy the `root-bundle` directory to `easyrsa_master/root-in/root-bundle`. Then the dry run, then the real run:

   ```bash
   sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper> --dry-run
   sudo scripts/upgrade.sh --project-dir DIR --target-version v0.6.0 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper>
   ```

   The dry run prints the plan in order, with the path of the backup it would make, and changes nothing (measured: 0 files and 0 containers changed, 0 docker events, 0 archives). The real run does, in this order:

   1. **Check:** the installer's `--root-check`, in the image of step 6. It writes nothing. If the bundle, the fingerprint or the PKI is wrong, the run stops here with nothing changed and no backup.
   2. **Backup:** `DIR/backups/pre-v0.6.0-<UTC time>.tar.gz`, mode 600, with `easyrsa_master`, `ccd_master` and `audit_master` (when your compose file mounts it). The run prints its path, size and sha256. It does not hold the state directory: copy that yourself. (Without `--target-version v0.6.0` the file is named after the script's default version.)
   3. **Stop the panel.** The VPN keeps serving.
   4. **Install the root** while the old VPN still serves. The installer keeps a journal at `easyrsa_master/root-install.journal` while it works. It renews the server certificate, and keeps the old certificate and key in `easyrsa_master/pki/server-backup-<digits>/`. At its end it prints the root fingerprint, the issuing serial, the signed-until date, and how many certificates keep the transition open.
   5. **Recreate `openvpn` and `ovpn-admin`** on the new images. **Every connected tunnel drops once here** and reconnects by itself: about 15 seconds in the lab.

   The command is finished when it ends with status 0 and prints `Upgrade to v0.6.0 finished`. In the lab the whole run took 28 seconds.

   **If the script or the installer stops in the middle, for any reason, run the same command again. It finishes what was begun.** That is the design's promise, with two exceptions below (a stop inside step 3, and limit N8). It was measured: the run was killed with SIGKILL at each of 18 stop points, and each time the next run did what the design says (19 of 19 rows with the way back of step 14). Read the design's list of known limits before you rely on it: "a reader must not take the installer for crash-proof" (SPEC.md, 7.3).

   **If the upgrade refuses**, read the line. What to do:

   - **The check refuses** (a wrong fingerprint, a bundle that does not verify, a bundle for another key): nothing was changed and no backup was made. Fix what the line names and run the same command again.
   - **`a server certificate renewal is pending. Finish it first (restart openvpn, then Confirm in the panel), then run this command again. Nothing was changed.`** Do what it says. (This does not apply to the renewal that an interrupted run of this same command made: the installer knows it by its journal and goes on.)
   - **The step-3 exception: the refusal names a backup directory**, `pki/server-backup-<digits>`. The stop came while the server certificate was being renewed. The refusal begins `step 3 of this install, the renewal of the server certificate, was stopped half way.` Do what it says, with the directory it names:

     ```bash
     docker compose -p openvpn-master stop
     B=easyrsa_master/pki/server-backup-<digits>       # the directory the refusal names
     sudo cp -p "$B/server.crt" easyrsa_master/pki/issued/
     sudo cp -p "$B/server.key" easyrsa_master/pki/private/
     [ ! -f "$B/server.req" ] || sudo cp -p "$B/server.req" easyrsa_master/pki/reqs/
     sudo rm -f easyrsa_master/pki/<each leftover file the refusal lists>
     ```

     Then run the command of this step again. It starts the new `openvpn` first, which waits until the install has finished, then the panel. Copy, do not move. **Do not delete or rename the backup directory:** it is your copy of the old server certificate and key. Until you have done this, do not restart the old containers. The installer does not repair this by itself: a half-written key cannot be told from a new one. Measured: 3 of 3 such stops finished this way, each with exactly one more backup directory and every earlier one unchanged.
   - **`an install of another bundle was interrupted`**: finish that install with its own bundle, or go back by step 14.
   - **`... does not exist: this install is older than v0.5.0`**: upgrade to v0.5.x first (section v0.4.4 → v0.5.0).
   - **A refusal at step 4 because your old `ca.crt` has no basicConstraints extension.** This one does not finish with the same command: the install stays interrupted, and the way out is step 14. The design accepts it because easy-rsa writes that extension into every CA certificate it makes (its limit N8; reasoned, not run).

   **If the new `openvpn` does not serve after the recreation**, the script still starts the panel and ends with an error. It never reports success then. When the start has failed, the script says so at once, with the reason: the container waits on a failed start check (it keeps a record of that, `start-wait`), or it has ended. That line begins `ERROR: the start of the openvpn container FAILED, so the VPN is NOT serving`, and a later line, `ERROR: the VPN is NOT serving. The root is installed ...`, gives the same reason. A start that is only slow is waited for, up to `--mgmt-timeout` (180 seconds by default). Measured on the plain path of a master that had its root: a forced wait was said after about 11 seconds, a forced exit after about 2 (card `t_bd048786`). On this step's path that report ran as a test row only. If the root was installed, the script says so and gives the `docker compose ... up -d` command to use once you have fixed what the log names.
9. **Check.**
   - The script ended with status 0 and `Upgrade to v0.6.0 finished`.
   - A client with its old file connects.
   - Write down the signed-until date the installer printed. Before that date the root must sign the issuing certificate again.
   - **Write down the end date of the old CA certificate.** Every user from before the root must be renewed or revoked before it (see below). Read it with:

     ```bash
     docker compose -p openvpn-master exec openvpn openssl x509 -noout -enddate -in /etc/openvpn/easyrsa/pki/legacy-ca.crt
     ```

     It prints one line, `notAfter=<date>`, and changes nothing. (The `openssl` command ran in the shipped `openvpn` image; this `exec` form has not been run on a live stack.)
   - The self-test has no check for the root in this version (the design's `root_ca` line is not built).

   **The transition, and its end date.** The transition is the time `legacy-ca.crt` is in the server's CA file. In it, the server checks every client against `legacy-ca.crt`. When that certificate ends with the transition still open, a running server refuses every client from then on, old files and new files alike, and the server itself names no cause (the design's limit N12; reasoned, not run). This version acts on that date, at a start of the `openvpn` container only:

   - **The close.** At the first start at which no certificate from before the root is still valid, the start takes `legacy-ca.crt` out of the CA file, renames it `legacy-ca.crt.closed`, and says once `The transition is closed (SPEC.md D22): ...`. From then on the server accepts only certificates that chain to the root: a config file made before the root no longer connects, and the panel refuses to unrevoke a certificate issued before the root. **The close cannot be undone without a new file for every user**, and step 14 does not apply after it.
   - **The refusal.** While the transition is open, a start refuses when `legacy-ca.crt` ends in less than 30 days or has ended, and the VPN does not serve. The waiting start asks again every 5 seconds, so it goes on by itself once the last of the counted certificates is gone; it needs no restart. What the line says depends on the version:
     - **v0.7.0, after a standard upgrade.** The installer leaves a renewal of the server certificate that waits for Confirm, and the server's previous certificate is counted until then. The line is `ERROR: pki/legacy-ca.crt ends on <date> (<N> days). This server validates every client against it, and from that date every client is refused. It is not started. Close the transition first: one of the <K> certificate(s) issued before the root that are still valid is the server's previous certificate: confirm the server certificate in the panel (Server certificate, Confirm) while this start waits, which revokes that one. Renew there (Users, Renew) each other one, if any, and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md).`
     - **v0.6.0 and v0.6.1, and v0.7.0 when no renewal waits for Confirm.** The line is `ERROR: pki/legacy-ca.crt ends on <date> (<N> days). This server validates every client against it, and from that date every client is refused. It is not started. Close the transition first: renew in the panel (Users, Renew) each of the <K> certificate(s) issued before the root that are still valid and let its grace end, or revoke it; once none is left, this start closes the transition by itself and goes on (docs/ROOT-CA.md).` On v0.6.0 and v0.6.1 the count can include the server's previous certificate, and the line does not say so: do step 10 as well.
     - `docs/ROOT-CA.md`, section 5.3, has the third form (the record of the renewal cannot be read) and the line of a slave.
   - **A running server acts on neither until it is restarted.** A server started more than 30 days before the date and left running into it refuses every client that day.

   So: well before the date, renew (Users, Renew) or revoke each user from before the root, send each renewed user the new file, let the grace periods end, and confirm the server certificate (step 10). Then restart the `openvpn` container once, in a window: that start closes the transition. Until a start has closed it, a running server still meets the date with the transition open. Both the close and the refusal ran on real containers of the v0.7.0 build, on OpenVPN 2.7.10 and 2.6.23 (card `t_4bdbbc8d`): with 29 days left the start refused with the port closed, and after a close a client made since the root connected and a client from before it was refused. (That client's certificate had also been revoked, so that the transition could close, and the run cannot tell which of the two refused it.) The way out by renewing and letting the grace period end is reasoned, not run; the way out by Confirm and a revoke ran (step 10). The same date applies on v0.5.x, where this certificate is your only CA. `docs/ROOT-CA.md`, section 5.3, says the same.
10. **Confirm the server certificate** in the panel once you have seen a client connect (Server certificate, Confirm). The installer renewed it.

    **One exception.** While a start waits on the end date of the old CA certificate (step 9, "The refusal"), no client can connect, and the wait cannot end before this Confirm. There, confirm the server certificate in the panel of the master while the start waits. Once the start has gone on, the sentence above applies as written.

    This ran on OpenVPN 2.7.10 and 2.6.23 (card `t_4bdbbc8d`). Confirm beside the waiting container answered HTTP 200 and took the server's previous certificate out of the count. The port stayed closed while one user's certificate from before the root was still valid. Once that one was revoked, the same start closed the transition and served 13 and 14 seconds later, with no restart.

    **While a start waits, do not judge a revoke by the panel's answer alone.** There is no OpenVPN daemon then, and the panel can answer HTTP 500 with `Revoke of user "<name>" is incomplete, do not rely on it: the session of the user could not be killed. ...`. In the runs the certificate was revoked all the same, the CRL was published, and the waiting start went on once the last old certificate was gone. Look at the user in the panel, or at the certificate's line in `index.txt`, which begins with `R` once it is revoked:

    ```bash
    sudo grep '/CN=<name>' easyrsa_master/pki/index.txt
    ```

11. **Slaves.** Upgrade every slave the same day, after the master (the design's plan). What ran, on one host with the shipped compose files, a master given its root by hand, and a sync every 20 seconds instead of the default 600 (card `t_56cbbe15`):
    - A slave upgraded in place and a fresh slave both served. An old client, a new client and a client revoked later each connected through both (3 of 3 pings), and the slaves' trust files were equal to the master's.
    - A revoke on the master reached the slaves with the next sync, and the revoked client was refused.
    - A v0.6.0 slave of a master still on v0.5.1 does not serve. It waits with the port closed and says `the CA file pki/ca-chain.crt cannot be read`. Once the master had its root, it served by itself. So upgrade the master first.
    - A slave whose synced files are bad (a CRL missing from the bundle, a root file gone) waits with the port closed and names the file. The next sync repaired each one.
    - **A slave without `pki/crl.pem` exits.** Its panel then cannot sync, so the sync cannot repair it: it needs a hand.
    - **A slave whose master has closed the transition keeps its old copy of `legacy-ca.crt`.** Once that copy has ended, a slave on v0.6.1 waits with the port closed, and no sync ends that wait. A slave on v0.7.0 starts. Both ran on OpenVPN 2.7.10 and 2.6.23 (card `t_4bdbbc8d`). The way out on v0.6.0 and v0.6.1 is one step by hand: `docs/ROOT-CA.md`, section 5.3, "A slave whose copy has ended".
    - **A fresh slave whose first start waits has no `start-wait` record.** The directory for it is made later in the start. Read that slave's container log instead.

    Not run: a slave upgraded from v0.5.1 on OpenVPN 2.6.23 (a slave on 2.6.23 did run fresh on v0.6.1 and upgraded from there to v0.7.0, card `t_4bdbbc8d`); the default sync period; `scripts/upgrade.sh` on a slave; a slave on a second host; and **an old slave left on v0.5.1 under a v0.6.0 master and then restarted.** The design says: until a slave is upgraded, a user created after step 8, and any file downloaded again after step 8, fails on that slave, and **any restart of an old slave, a reboot of its host included, makes it refuse every client** (reasoned, not run).
12. **Keep `easyrsa_master` in your backups as before.** It holds the issuing key. It does not hold the root, and must never.
13. **Old backups hold your issuing key.** Every backup made before today contains the key that still signs. Keep them as safe as the server, or destroy them.
14. **Rollback.** Two ways. Neither has been run after a finished upgrade. **Both are for an open transition only.** After the transition has closed (step 9) there is no rollback without a new file for every user: the old CA certificate is no anchor any more, and the old version would need it. The file is then named `legacy-ca.crt.closed`, so the copy below finds no `legacy-ca.crt`.
    - **The design's way, which keeps what you did on v0.6.0.** Stop the stack, put the old CA certificate back as `ca.crt`, and start your old version:

      ```bash
      docker compose -p openvpn-master stop
      sudo cp -p easyrsa_master/pki/legacy-ca.crt easyrsa_master/pki/ca.crt
      git checkout <the version you noted in step 4>
      docker compose -p openvpn-master up -d --build
      curl -fsS http://127.0.0.1:8080/ping
      ```

      Old files work again. A config downloaded on v0.6.0 does not: download it again on the old version. Certificates issued on v0.6.0 stay valid. Do this on every slave you had already upgraded too.

      **If you go back after an interrupted install**, also remove `easyrsa_master/root-install.journal` and `easyrsa_master/root-install.tmp/`. **If that install stopped at step 3**, the renewal of the server certificate (the installer's last output names step 3, or the `openvpn` log says `interrupted at step 3`), do one thing first, before you remove the journal: copying `legacy-ca.crt` does not put the server certificate and key back, and after such a stop they may not fit each other. Run the command of step 8 once more, with the bundle that install used. If it refuses and names a backup directory, stop the stack, restore and remove what the refusal names (as in step 8), and do not run the command again. If it does not refuse that way, the certificate and key fit again. Then do this step. If you cannot tell at which step the install stopped, run the command once more anyway. Measured once: after a stop between the two renames of step 3, this way back started v0.5.1 and the old client connected (3 of 3 pings).
    - **The backup archive, which returns the data to the moment before the install.** It undoes everything you did on v0.6.0 in the PKI, revocations included: a user you revoked since is valid again. **After a resumed install, take the archive of the first run,** the one that the interrupted run named. The resume run takes a backup too, but of the half-installed state. Keep the first. From v0.7.5 the script says so at the end of a resume: `It holds the half-installed PKI with the installer's journal, not the data from before the install.` and `Keep the backup of the first run, the one that the interrupted run named: it is the only one from before the install.` Use the archive only if the data itself is damaged, and only with your old version:

      ```bash
      docker compose -p openvpn-master stop
      sudo mv easyrsa_master easyrsa_master.failed-upgrade && sudo mv ccd_master ccd_master.failed-upgrade && sudo mv audit_master audit_master.failed-upgrade
      sudo tar -xzf backups/pre-v0.6.0-<UTC time>.tar.gz -C .
      git checkout <the version you noted in step 4>
      docker compose -p openvpn-master up -d --build
      curl -fsS http://127.0.0.1:8080/ping
      ```

      Leave out the `audit_master` move if your compose file does not mount it. Keep the `*.failed-upgrade` directories until the old version runs. This is the [Rollback](#rollback) of every release, with this release's archive. Not run for v0.6.0.
15. **`--storage.backend=kubernetes.secrets`:** not supported, no root. Stay where you are.

Not tested: OpenVPN Connect and Tunnelblick, on any system; any client older than 2.6; a slave in the cases step 11 lists; OpenVPN 2.6.23 through the upgrade script; registry images with the root flags; an upgrade straight from v0.5.0; the rollback of step 14 after a finished upgrade; a server that is left running into the end date of step 9; the way out of step 9 by renewing and letting the grace period end. **Not supported: the standalone `docker-compose` (V1)** ([requirements](#what-the-script-does-and-never-does)). The `run` command behind the root flags was tried on it by hand and refused: `conflicting options: container type network can't be used with links` (card `t_a4616ebc`). The script itself was not run with the root flags on V1.

### A master that runs the sync proxy

**Who this is for.** A master that serves slaves, with the script of v0.6.0 to v0.7.3, or with a stack that a newer script refuses. **From v0.7.4 the script does these steps itself,** with both compose files named: see [v0.7.3 → v0.7.4](#v073--v074-the-script-upgrades-a-sync-proxy-master). There this section is the reference for what it does.

Such a master runs the `sync-proxy` service, started from `docker-compose.yaml` plus `docker-compose.sync-proxy.yaml`. Every master with slaves runs it. Do steps 1 to 3 above. Then follow H1 to H10 below: they take the place of steps 4, 6 and 8, and steps 5 and 7 come in where H1 and H3 say. Steps 9 to 15 stay as they are.

**Why the script of v0.6.0 to v0.7.3 refuses.** That script passes one compose file. Recreating `openvpn` from the base file alone would drop the proxy's port 8443 and its fence, and leave the panel and the proxy in the old network namespace (read at `v0.7.3`, lines 368 to 371 of the script). So it refuses such a master in every mode, `--root-request` and `--root-bundle` included. It refuses before it runs any compose command, stops anything or takes a backup. With the project name `openvpn-master` it prints:

```
ERROR: found a container of the compose project 'openvpn-master' for the service 'sync-proxy' (docker ps -a, label com.docker.compose.service), so this master runs the sync proxy, which needs both compose files (docker-compose.sync-proxy.yaml and the base file), and this script names only docker-compose.yaml. This script cannot upgrade a master that runs the sync proxy in this version: recreating openvpn without the proxy file would drop the proxy port and its fence and leave the panel and the proxy in the old network namespace. Nothing was changed. Follow README.md under "Upgrading" by hand.

FAILED during stage: preflight (exit code 1)
No backup was taken, and this script changed no file of the install. Follow the message above.
```

The text is that of those versions (lines 497 and 302 of the script at `v0.7.3`). It ran on card `t_95ac9d65` in both root modes, each with and without `--dry-run`, and in the plain mode. Each run ended with exit status 1 and made no backup directory. (In the plain mode the last line is `No backup was taken and nothing was changed, so there is nothing to roll back.`) It ran against a stand-in: a running container labelled as the `sync-proxy` service of a throwaway project. It has not run against a real master. The message sends you to README.md, "Upgrading". That points to this file. For v0.6.0 this section is the by-hand path, not the v0.5.0 by-hand procedure that README names.

This is the script of v0.6.0 to v0.7.3. From v0.7.4 the root modes take both files (`--compose-file` twice). Both modes ran through the script on a proxy master in a lab, on real Docker and without a slave (card `t_3c8cb5d9`, row Q6).

**What was run on a real master, and what was not.**

- **Run.** Card `t_56cbbe15` (the release note's `[B7]`) ran the commands of H1, H3, H4, H7, H8 and H9 below, in that order, and the log, namespace and client checks of H10, on a real master. That master was v0.5.1 (`0f664e7`), started from `docker-compose.yaml` and `docker-compose.sync-proxy.yaml`, with a slave syncing through the proxy. The probe is `probes/slave-v060.sh`, lines 275-303; its run of record used the images of `d432d38`. The installer ended with status 0 and the master served. `ovpn-admin` and `sync-proxy` were both in the namespace of the new `openvpn`. A client with its v0.5.1 file got 3 of 3 pings. A user created after the install got a file whose `<ca>` is the root. A slave still on v0.5.1 fetched the rooted files through the recreated proxy about 5 seconds later. What the slaves did next is step 11.
- **How the lab differs from your host.** One host. A small override file per stack: images named by variable, no published host port, a subnet of its own, a pinned address. A throwaway CA for the proxy's TLS certificate. A sync every 20 seconds. The ceremony on the same host, with a throwaway passphrase passed in the environment. Never do that: hold it as step 7 and `docs/ROOT-CA.md` say.
- **Not run on such a master.** The build (H2: the lab used images built beforehand). The installer's check (H5). The backup (H6). The management probe and `/ping` of H10 (the lab read the `openvpn` log and asked the panel from inside the container's namespace). The Confirm of step 10. A stop in the middle of the install, with the commands below. The rollback. These are the script's own steps, read from its source, with `"${DC[@]}"` in place of the script's `-f` arguments; each step names its line, in the script of v0.7.5. The check and the backup ran through the script on a master started from one file (card `t_e190ed50`), and the script's build, check, backup, management probe and `/ping` on a proxy master (card `t_3c8cb5d9`, row Q6). A stop in the middle of the install ran once through the script of v0.7.4 on a proxy master: the installer was killed at step 4 of its journal, and the same command finished the install (card `t_99e10128`, row 2). A stop at another step was not run on a proxy master.

**One context for every command.** Use the context of the v0.5.0 by-hand procedure ("One context for every command", and part A, step 1, which reads the project name and the file list from the running containers). Work from the project directory, in one shell. Put the variables your files need in `.env`: `BASIC_USERNAME`, `BASIC_PASSWORD`, `OVPN_SYNC_PROXY_CONF`, `OVPN_SYNC_TLS_DIR`, `OVPN_MASTER_TOKEN`, and any others your files list. Then set (with your own project name and files, if they differ):

```bash
P=openvpn-master
DC=(docker compose -p "$P" -f docker-compose.yaml -f docker-compose.sync-proxy.yaml)
```

The probe's `m051` and `m060` are this same list, plus the lab's override file (`probes/slave-v060.sh:124-138`). **From H1 until H9 has finished, do not run `"${DC[@]}" up` yourself** (step 2 says why).

**H1. Note your version and update the checkout** (step 4): `git describe --tags --always`, then `git fetch --tags && git checkout v0.6.0`. The stack keeps running the old version. (Probe line 276 put the v0.6.0 files into the master's directory with `git archive`.) If you mount your own `openvpn.conf`, do step 5 now.

**H2. Build the new images.**

```bash
"${DC[@]}" build --pull openvpn ovpn-admin sync-proxy
```

`sync-proxy` must be in this build from v0.7.4 on: H9 runs `up --no-build`, and without the image it stops the stack and ends with `No such image` (part B of the v0.5.0 by-hand procedure). On v0.6.0 to v0.7.3 the name builds nothing and does no harm.

This is part B of the v0.5.0 by-hand procedure, and the build the script's `--root-request` runs (`scripts/upgrade.sh:1435`; it names no service, so it builds every one that has a `build:` section). On a host with an old libseccomp, read part B first. The stack keeps running the old images. Not in the probe.

**H3. The request** (probe line 277; the script's form is `scripts/upgrade.sh:1145`, which adds `-T`):

```bash
"${DC[@]}" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-request
```

It runs the new panel image beside the running stack, in the namespace of the running `openvpn`. It writes `easyrsa_master/pki/reqs/ca.req` and prints:

```
pki/reqs/ca.req written: the request of the issuing key (subject CN=...).
SHA-256 of the request, write it on paper: <64 hex characters>
```

Write the SHA-256 on paper. Copy the request onto the TRANSFER stick, at its top level (probe line 278; `docs/ROOT-CA.md`, section 2.1). Put your own stick's path in place of `/media/TRANSFER`:

```bash
sudo cp easyrsa_master/pki/reqs/ca.req /media/TRANSFER/ca.req
```

**Step 7: hold the ceremony**, as `docs/ROOT-CA.md`, section 2, says. (Probe lines 279-282 ran `init` and `sign` in the v0.6.0 `openvpn` image with `--network none`.) Write the root fingerprint on paper.

**H4. Copy the bundle and check its fingerprint by hand** (probe lines 283 and 285; `docs/ROOT-CA.md`, sections 3.1 and 3.2):

```bash
sudo mkdir -p easyrsa_master/root-in
sudo cp -a /media/TRANSFER/root-bundle easyrsa_master/root-in/
sha256sum easyrsa_master/root-in/root-bundle/root-ca.crt
```

The 64 characters must be the root fingerprint on your paper. If they are not, stop: `docs/ROOT-CA.md`, section 3.4. Two differences from the probe. The probe read the fingerprint from the transfer folder, before the copy. Read it from the copy instead: that is the file the installer reads. And the probe handed the installer the fingerprint this command printed. You type it from your paper in H5 and H8. That is what makes a swapped bundle fail.

**H5. The installer's check** (the script's first step of `--root-bundle`, `scripts/upgrade.sh:1154-1155`; not in the probe):

```bash
"${DC[@]}" run -T --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-check --root-fingerprint=<from your paper>
echo "check status: $?"
```

`/mnt/easyrsa/root-in/root-bundle` is the copy of H4 as the panel container sees it. The check writes nothing, and it runs while the panel still runs (`scripts/upgrade.sh:1148-1149`). Go on only on status 0. If it refuses, nothing was changed: read its line, and the list "If the upgrade refuses" in step 8. The fingerprint refusal is quoted in `docs/ROOT-CA.md`, section 3.3.

**H6. The backup**, after the check passed and before the first write, as in the script (`scripts/upgrade.sh:1629-1632`). The commands are the script's backup (`scripts/upgrade.sh:1370`, `:1386-1388` and `:1393-1397`); not in the probe:

```bash
ARCHIVE="$PWD/backups/pre-v0.6.0-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
(umask 077 && sudo mkdir -p backups)
(umask 077 && sudo tar -czf "$ARCHIVE" -C "$PWD" easyrsa_master ccd_master audit_master); echo "tar exit status: $?"
sudo stat -c '%a %U %n' "$ARCHIVE"
sudo tar -tzf "$ARCHIVE" | wc -l
sudo sha256sum "$ARCHIVE"
```

Leave out `audit_master` if your compose file does not mount it. Expect `tar exit status: 0`, mode `600`, and more than 0 entries. If the mode is not `600`, run `sudo chmod 600 "$ARCHIVE"` (part A, step 4, of the v0.5.0 by-hand procedure). Write down the path and the sha256. This archive holds what the script's backup holds (step 8, item 2). It does not hold the state directory, nor the proxy's nginx file and TLS directory, which are normally outside the checkout. Copy those yourself, or define the backup by the mounts of the running containers, as part A, steps 3 to 5, of the v0.5.0 by-hand procedure does.

**H7. Stop the panel** (probe line 286; `scripts/upgrade.sh:1164`). The VPN keeps serving:

```bash
"${DC[@]}" stop ovpn-admin
```

**H8. Install the root** while the old VPN still serves (probe lines 287-290; the script's form is `scripts/upgrade.sh:1178-1179`, which adds `-T`):

```bash
"${DC[@]}" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint=<from your paper>
echo "install status: $?"
```

It does what step 8, item 4, says: the journal, the renewal of the server certificate, the backup directory `easyrsa_master/pki/server-backup-<digits>/`. In the lab it ended with status 0 and printed:

```
The root is installed.
  root fingerprint: <hex>
  issuing certificate serial: <hex>
  signed-until date: <date>
  certificates from before the root that keep the transition open: <count>
Restart the openvpn container in a window: OpenVPN reads the CA file only when it starts.
```

Write down the signed-until date. The restart it asks for is H9. Go on only on status 0.

**H9. Recreate all three services** (probe line 292). **Every connected tunnel drops once here** and reconnects by itself (step 8, item 5):

```bash
"${DC[@]}" up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy
```

From v0.7.4 the script runs this same command when its files define the proxy (`scripts/upgrade.sh:1204`, the words are at `:638`); an older one names `openvpn` and `ovpn-admin` only. `sync-proxy` is named because it lives in the network namespace of `openvpn`: part D of the v0.5.0 by-hand procedure says why. The probe named all three.

**H10. Check** (probe lines 293-303, and the script's two waits):

```bash
docker logs "$P-openvpn-1" 2>&1 | grep -E 'Initialization Sequence Completed|^ERROR'
for s in ovpn-admin sync-proxy; do
  echo "  $s network: $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$P-$s-1" | cut -c1-22) (openvpn: $(docker inspect -f '{{.Id}}' "$P-openvpn-1" | cut -c1-12))"
done
"${DC[@]}" exec -T openvpn sh -c "(printf 'version\n'; sleep 1; printf 'quit\n') | nc -w 2 127.0.0.1 8989" | grep 'OpenVPN Version'
curl -fsS http://127.0.0.1:8080/ping
```

- **The first line** (probe lines 293-295) must show `Initialization Sequence Completed` and no `ERROR` line. The start can take a while: repeat it. The script waits up to 180 seconds; the probe waited up to 240. `$P-openvpn-1` is the container name Compose V2 gives, the one the probe uses (`probes/slave-v060.sh:240`).
- **The loop** (probe lines 296-298) must print `container:` and the same 12 characters as `openvpn`, for both services. In the lab: `ovpn-admin network: container:a3515a06b636 (openvpn: a3515a06b636)`, and the same for `sync-proxy`. Another id means that service is in a dead namespace: part E, checks 1 and 3, of the v0.5.0 by-hand procedure say what to do.
- **The management probe** is the script's (`scripts/upgrade.sh:1446`; part E, check 2). It must print a line with `OpenVPN Version`. Not run on this path.
- **`/ping`** is the script's health check (`scripts/upgrade.sh:63`, `:1579`). It must answer with no error. Not run on this path: the lab asked the panel from inside the container's namespace (probe line 299).
- **A client with its old file connects** (probe line 300: 3 of 3 pings). Then a slave's next sync goes through the new proxy: part E, check 5, of the v0.5.0 by-hand procedure says what to read.

Then do steps 9 to 15 above. Step 9's first bullet means here: H8 ended with status 0, and H10 passed. **Step 10, the Confirm of the server certificate, was not done in the lab.** Step 11: upgrade every slave the same day, after this master.

**If H8 stops or refuses.** Run H8 again, with the same bundle and fingerprint: it finishes what was begun. That is the installer's promise, with the exceptions step 8 lists. Step 8's list "If the upgrade refuses" applies as written, with `"${DC[@]}" stop` in place of `docker compose -p openvpn-master stop`. After a restore of a stopped step 3, the stack is stopped. The script then starts the new `openvpn` first, which waits with its port closed while the journal is there, runs the installer beside it, and starts the panel once the management interface answers, without recreating `openvpn` (`scripts/upgrade.sh:1124-1135` and `:1187-1201`). By hand that is:

```bash
"${DC[@]}" up -d --no-build --no-deps openvpn
"${DC[@]}" run --rm --no-deps ovpn-admin /app/ovpn-admin --root-install=/mnt/easyrsa/root-in/root-bundle --root-fingerprint=<from your paper>
"${DC[@]}" up -d --no-build --no-deps --force-recreate ovpn-admin sync-proxy
```

Run the last line only after the management probe of H10 answers. Then run H10. The first and the last line are the commands of the script, from v0.7.4, on a proxy master (`scripts/upgrade.sh:1134` and `:1201`, the words of the last one are at `:639`); on such a master this resume is reasoned, not run. The script's kill table ran these resumes on a master started from one file (card `t_e190ed50`), not on this path.

**If the new `openvpn` does not serve after H9.** Read `"${DC[@]}" logs --tail 40 openvpn`. A start that waits on a failed check names the cause and goes on by itself once it is fixed: it reads its checks again every 5 seconds (read: `scripts/upgrade.sh:1452-1453`). The script reads the record of such a wait with `"${DC[@]}" exec -T openvpn sh -c 'f="${OVPN_STATE_DIR:-/var/lib/ovpn-admin}/control/start-wait"; if [ -f "$f" ]; then printf "start-wait: "; head -n 1 "$f"; fi'` (`scripts/upgrade.sh:1451`). If the container has ended, fix what the log names. The script's advice for a proxy master is then two commands (`scripts/upgrade.sh:1231`): `"${DC[@]}" up -d openvpn`, and `"${DC[@]}" up -d --no-deps --force-recreate ovpn-admin sync-proxy`. Then do H10 (reasoned, not run).

**Rollback on this path.** The two ways of step 14, with the same limits: only while the transition is open, and neither has been run after a finished upgrade, on any master. On this path neither has been run at all. Two changes from step 14. Every Compose command carries `"${DC[@]}"`. And the start is a build and a forced recreate of all three services, as in part F of the v0.5.0 by-hand procedure, not `up -d --build`, so that no service is left in the old namespace (the hazard of part D; the script's own rollback text does the same, read: `scripts/upgrade.sh:322-325`).

- **The design's way, which keeps what you did on v0.6.0** (step 14, first way):

  ```bash
  "${DC[@]}" stop
  sudo cp -p easyrsa_master/pki/legacy-ca.crt easyrsa_master/pki/ca.crt
  git checkout <the version you noted in H1>
  "${DC[@]}" build --pull openvpn ovpn-admin   # add sync-proxy only if that version builds it (v0.7.4 and newer)
  "${DC[@]}" up -d --force-recreate openvpn ovpn-admin sync-proxy
  curl -fsS http://127.0.0.1:8080/ping         # repeat it for up to a minute
  ```

  Then run the loop of H10: both services must show the id of the new `openvpn`. What step 14 says after its commands holds here too, and so does its paragraph for going back after an interrupted install (its "command of step 8" is H8 here). Do this on every slave you had already upgraded too.
- **The backup archive of H6, which returns the data to the moment before the install** (step 14, second way). Use it only if the data itself is damaged, and only with your old version:

  ```bash
  "${DC[@]}" stop
  sudo mv easyrsa_master easyrsa_master.failed-upgrade && sudo mv ccd_master ccd_master.failed-upgrade && sudo mv audit_master audit_master.failed-upgrade
  sudo tar -xzf backups/pre-v0.6.0-<UTC time>.tar.gz -C .
  git checkout <the version you noted in H1>
  "${DC[@]}" build --pull openvpn ovpn-admin   # add sync-proxy only if that version builds it (v0.7.4 and newer)
  "${DC[@]}" up -d --force-recreate openvpn ovpn-admin sync-proxy
  curl -fsS http://127.0.0.1:8080/ping         # repeat it for up to a minute
  ```

  Leave out the `audit_master` move if your compose file does not mount it. Keep the `*.failed-upgrade` directories until the old version runs. It undoes everything you did on v0.6.0 in the PKI, revocations included.

## v0.6.x → v0.7.0: the start reads the transition from the CA file

**Status: final text for v0.7.0, tagged as `v0.7.0`.** The `git checkout` of step 1 uses that tag. The `--target-version` value of step 2 is only a label: the script prints it and puts it in the backup's file name, and never checks it out. `RELEASE-v0.7.0.md` has the full list of changes and limits.

**What changes for you.** Only the start of the `openvpn` container changes. There is no ceremony, no new file for any user, and no change to your compose files, your `openvpn.conf` or your data. The upgrade recreates the containers, so each connected tunnel drops once.

- **A slave no longer stops on an old copy of `legacy-ca.crt`** after its master has closed the transition.
- **A slave whose copy is missing while the transition is open now waits** until the next sync brings it. v0.6.1 started without it.
- **A master checks `pki/legacy-ca.crt` before it uses it, and waits if it is not the genuine old CA certificate.** Read the next part before you upgrade a master.
- **A master that waits on the end date of `legacy-ca.crt` names the server certificate and Confirm** when that is what is left to do (v0.6.0 section, steps 9 and 10).

**Before you upgrade a master: look at `pki/legacy-ca.crt`.** A file that the installer wrote passes. One that was replaced by hand may not, and then the first v0.7.0 start waits with the port closed. Compare it with `pki/ca.crt`:

```bash
for f in ca.crt legacy-ca.crt; do
  docker compose -p openvpn-master exec -T openvpn openssl x509 -noout -subject -ext subjectKeyIdentifier -in "/etc/openvpn/easyrsa/pki/$f"
done
```

Both must print the same subject and the same identifier. The start also compares the public key and checks that the file is self-signed. This compare does not show how the subject is encoded: a subject written in another string type prints the same here, and the start still waits on that file. If `legacy-ca.crt` does not exist, your transition is closed or you have no root, and there is nothing to compare. (The `openssl` command ran in the `openvpn` image; this `exec` form has not been run on a live stack.)

**If the master waits on that file**, its log says:

```
ERROR: pki/legacy-ca.crt is not the old CA certificate that belongs to pki/ca.crt: <what differs>. This start would take it into the server's CA file. It is not started. Put the genuine file back first: it is the old self-signed CA certificate, usually still the second certificate in pki/ca-chain.crt, which this start has not written, or the pki/ca.crt of a backup from before the root. This start then goes on by itself. Do not only remove pki/legacy-ca.crt: the server then starts without the old certificate and refuses every client whose certificate was issued before the root.
```

Put the genuine file back. While the start waits, this takes it from the CA file of the last good start:

```bash
sudo sh -c "cd easyrsa_master/pki && awk '/BEGIN CERTIFICATE/{n++} n==2' ca-chain.crt > legacy-ca.crt.new && mv legacy-ca.crt.new legacy-ca.crt"
```

The start checks the new file within seconds and goes on by itself. (Ran in the lab on both OpenVPN versions with the same `awk`: the waiting start went on and served, and an old client connected.) If the line comes back, take `pki/ca.crt` from a backup made before the root.

**Removing the file also ends the wait, but it costs you the old clients.** The server then starts without the old certificate (its CA file holds the root and the issuing certificate), and every user whose certificate is from before the root is refused. Remove it only if no such user is left.

**Upgrade the master.**

1. Note your version (`git describe --tags --always`), then `git fetch --tags && git checkout v0.7.0`.
2. **A master started from one compose file, without the sync proxy:** the script, first with `--dry-run`. It takes the backup, builds and recreates.

   ```bash
   sudo scripts/upgrade.sh --project-dir DIR --target-version v0.7.0 --dry-run
   sudo scripts/upgrade.sh --project-dir DIR --target-version v0.7.0
   ```

   It still refuses a master without a root, and its message still names v0.6.0.
3. **A master that runs the sync proxy:** by hand. Set `P` and `DC` as in [its section](#a-master-that-runs-the-sync-proxy), make the backup of H6 (with `v0.7.0` in its name), then:

   ```bash
   "${DC[@]}" build --pull openvpn ovpn-admin sync-proxy
   "${DC[@]}" up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy
   ```

   (`sync-proxy` in the build: needed from v0.7.4 on, and it builds nothing on v0.7.0 to v0.7.3. See H2.) Then do the checks of H10.

**Then every slave**, both images together (use your own project name and files):

```bash
docker compose -p openvpn-slave -f docker-compose-slave.yaml build --pull openvpn ovpn-admin
docker compose -p openvpn-slave -f docker-compose-slave.yaml up -d --force-recreate openvpn ovpn-admin
```

The first import after this can log a timeout error (`the VPN server did not answer in time`); the next one succeeds, with the default setting up to 10 minutes later.

**If a slave on v0.6.0 or v0.6.1 already waits on a copy that has ended**, upgrading it is enough, once the sync has brought the master's new CA file. The step by hand of `docs/ROOT-CA.md`, section 5.3, is only for a slave that stays on the old version.

**What ran, and what did not** (card `t_4bdbbc8d`).

- **Ran:** a master and a slave of v0.6.1, their containers started again on the images of this build. Both served 10 to 15 seconds after the start, with no `ERROR` or `WARNING` line from the start script, with the transition open and with it closed, on OpenVPN 2.7.10 and 2.6.23. An install without a root did the same on 2.7.10.
- **Reasoned, not run:** the `docker compose` commands above; `scripts/upgrade.sh` for this release against a real compose project; a slave on v0.6.x under a master on v0.7.0 while the transition is open, and a slave on v0.7.0 under a master on v0.6.x (this release changes no file that the sync carries, so each is expected to behave as it does today; with the transition closed, a v0.6.1 slave under a v0.7.0 master did run, on both OpenVPN versions); the default sync period of 600 seconds; an upgrade straight from v0.5.x to v0.7.0. For that last one follow the v0.6.0 section, with `v0.7.0` as the version.

**Rollback.** Check out the version you noted and build and recreate the same way. This release writes nothing that v0.6.1 cannot read (reasoned, not run as a rollback). A slave whose copy of `legacy-ca.crt` has ended waits again on v0.6.x: `docs/ROOT-CA.md`, section 5.3, has the step by hand. A transition that has closed stays closed.

## v0.7.5 → v0.8.0: the connection log is rotated by default

**Read the seven warnings and do steps 1 to 7 before the first start of v0.8.0, on the master and on every slave. The first start can already delete files, and nothing brings them back.** The upgrade script starts the new `openvpn` container by itself, so for a master "before the first start" means before the real run of the script.

**What changes for you.** The connection log `audit.tsv` no longer grows without limit. When it is larger than 10 MiB, the `openvpn` container renames it to an archive beside it and starts a new file. It keeps the 5 newest archives and deletes the older ones. The panel shows the live file and the newest archive. There is no new screen, no data migration and no new file for any user. [RELEASE-v0.8.0.md](RELEASE-v0.8.0.md) has the changes and the limits.

Two new variables of the `openvpn` service set this, in `docker-compose.yaml` and in `docker-compose-slave.yaml`:

| Variable | Default | Valid values |
|---|---|---|
| `OVPN_AUDIT_MAX_BYTES` | `10485760` (10 MiB) | `0` (off), or a whole number from `4096` to `1099511627776` |
| `OVPN_AUDIT_KEEP` | `5` | a whole number from `1` to `99`; checked also when the rotation is off |

A bad value stops the container at the start, with an `ERROR` line that names the variable, before anything on disk is changed.

### The seven warnings

1. **The rotation is on by default, and it deletes history for good.** Only the 5 newest archives are kept. Whatever is older is deleted for good, and no backup of it is made for you. The deletion runs at every start and at every check, also when `audit.tsv` is small and also after you lowered `OVPN_AUDIT_KEEP`.
2. **Names of the form `ovpn-admin-audit.v1.<stamp>Z` in the audit directory are reserved for the product,** for example `ovpn-admin-audit.v1.20261227T051500Z`. A file of yours with such a name is taken for an archive: it can be deleted, it can stop the rotation, or it can hide the real archives from the panel. List such names and move them out before the first start (steps 3 and 4), **on each role, also when you switch the rotation off**. Never follow a link and never overwrite a file while you do it. Do not make names that start with `ovpn-admin-audit.` there later.
3. **Remove the host rule `/etc/logrotate.d/ovpn-admin-audit` first** (step 5). Earlier versions of the hardening guide told you to install it. Never run both: two rotations on one file are not supported.
4. **The optional host fail2ban jail on `audit.tsv` (`ovpn-admin-audit`) is not supported while the rotation is on.** Nobody has shown that it goes on counting when the file is renamed and a new one appears. Switch the jail off, or switch the rotation off (step 6). Do not widen the jail to a wildcard over the archives. The ban engine inside the `openvpn` container is not affected: it reads `openvpn.log`. Right after a rotation, a ban message can lack the user name. The ban itself is made.
5. **The off switch must reach the service.** `OVPN_AUDIT_MAX_BYTES=0` in `.env` does nothing with a compose file from before v0.8.0, because that file does not pass the variable on. The rotation is then on, whatever `.env` says. Check the value that the `openvpn` service will get **before any start** (step 7). If it is missing or is not `0`, stop: you have not switched it off.
6. **A custom `--audit.path` shows no history across a rotation.** The panel looks for archives only at the path of the shipped compose files, `/mnt/audit/audit.tsv`. With any other path it reads the live file alone, so the history starts again at each rotation. No part of the path may be a symbolic link: the history is then empty, and the panel log says why.
7. **On some hosts there is no rotation at all.** It needs a rename that never overwrites (`renameat2` with `RENAME_NOREPLACE`). Where the kernel, the file system or the seccomp profile refuses that call, the log says `status=unsupported`, `audit.tsv` grows as in v0.7.5, and the VPN runs. Which old hosts these are was not tested.

### Before the first start, on each role

Do this on the master and on each slave, each in its own project directory. Do not start v0.8.0 before the last step is good. The commands are for GNU tools, as on Debian, Ubuntu and CentOS.

1. **Note your version and make a backup of your own.** `git describe --tags --always` prints the version. Do not rely on the backup of `scripts/upgrade.sh` for this step: it is taken while the stack runs, so it is not a quiet copy; it does not cover a slave; and it does not hold `state_master/`. Take one with part A of the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master), which includes the state directory and compares the archive with the live files. For a quiet copy, stop the stack after its step 3 (`"${DC[@]}" stop`) and start it again after its step 5 (`"${DC[@]}" start`): the VPN is down in between. On a slave use its own project name and files. Keep the archive on another host: it holds the CA key.
2. **Check out the release:** `git fetch --tags && git checkout v0.8.0`. This needs the published tag `v0.8.0`: if `git` does not know it, the release is not out yet, so stop here. **Use its compose files.** If you keep a compose file of your own, add these two lines to the `environment` block of its `openvpn` service:

   ```yaml
         OVPN_AUDIT_MAX_BYTES: "${OVPN_AUDIT_MAX_BYTES:-10485760}"
         OVPN_AUDIT_KEEP: "${OVPN_AUDIT_KEEP:-5}"
   ```

3. **List the reserved names in the audit directory.** It is the host directory that is mounted at `/etc/openvpn/audit`: `audit_master` on a shipped master, `audit_slave` on a shipped slave.

   ```bash
   AUDIT="$PWD/audit_master"        # on a slave: "$PWD/audit_slave"; or the directory of your own mount
   sudo test -d "$AUDIT" && ! sudo test -L "$AUDIT" && echo "real directory: $AUDIT" || echo "STOP: not a real directory"
   sudo env LC_ALL=C find "$AUDIT" -mindepth 1 -maxdepth 1 -regextype posix-extended -regex '.*/ovpn-admin-audit\.v1\.[0-9]{8}T[0-9]{6}Z' -printf '%y %u:%g %m %n %f\n'
   ```

   `STOP` means that the path is wrong or is a link: `find` would print nothing there, and that would prove nothing. After `real directory`, no more output means that there is no reserved name: go on with step 5. Each other line is one hit: type (`f` file, `d` directory, `l` link, `p` FIFO), owner, mode, number of links, name.
4. **Move every hit to a new directory outside the audit directory,** in the same shell:

   ```bash
   Q="/root/ovpn-audit-quarantine-$(date -u +%Y%m%dT%H%M%SZ)"
   sudo mkdir -m 700 "$Q" && sudo env LC_ALL=C find "$AUDIT" -mindepth 1 -maxdepth 1 -regextype posix-extended -regex '.*/ovpn-admin-audit\.v1\.[0-9]{8}T[0-9]{6}Z' -exec mv -n -t "$Q" -- {} +
   sudo ls -lA "$Q"
   ```

   `mkdir` fails when the directory exists, and then nothing is moved. `mv -n` overwrites nothing, and a link is moved as a link. **Run the `find` of step 3 again: it must print nothing.** Do not move the files back later. Other names, such as `audit.tsv.1.gz`, are never touched by the product and can stay.
5. **Remove the host rule for `audit.tsv`:**

   ```bash
   sudo rm -f /etc/logrotate.d/ovpn-admin-audit
   sudo grep -rl 'audit\.tsv' /etc/logrotate.conf /etc/logrotate.d
   ```

   The second command must print nothing. A file that it names is a rule under another name: remove its `audit.tsv` part too. (To keep the host rule instead, switch the rotation off in step 7.)
6. **If you installed the host jail `ovpn-admin-audit`:** set `enabled = false` in its section of `/etc/fail2ban/jail.d/ovpn-admin.local`, then run `sudo systemctl restart fail2ban` and `sudo fail2ban-client status`. The list must not name it. The jail `ovpn-admin-http-401` reads the nginx log and can stay. To keep the audit jail, switch the rotation off in step 7.
7. **Look at the two values that the `openvpn` service will get.** Use the project name, the files and the order that your stack is started with, and `sudo` if you start it with `sudo`:

   ```bash
   DC=(sudo docker compose -p openvpn-master -f docker-compose.yaml)
   # with the sync proxy: DC=(sudo docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml)
   # on a slave:          DC=(sudo docker compose -p openvpn-slave -f docker-compose-slave.yaml)
   "${DC[@]}" config openvpn | grep -E '^ *OVPN_AUDIT_(MAX_BYTES|KEEP):'
   ```

   Keep the `grep`: without it the command prints your passwords.

   - **To use the rotation,** expect `OVPN_AUDIT_MAX_BYTES: "10485760"` and `OVPN_AUDIT_KEEP: "5"`, or your own values.
   - **To switch it off,** put `OVPN_AUDIT_MAX_BYTES=0` in `.env` of the project directory and run the command again. It must print `OVPN_AUDIT_MAX_BYTES: "0"`. **If the line is missing or shows another value, stop and do not start anything.** A missing line means an old compose file (step 2). Another value usually comes from a variable of your shell, which wins over `.env`.

### Upgrade

**The master,** with the script. Add `--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml` to both commands on a master that runs the sync proxy:

```bash
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.8.0 --dry-run
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.8.0
```

The script names its files with `-f`, so Compose does not read a `docker-compose.override.yaml`. If your two values are in such a file, they do not arrive. The rest is as in the [v0.7.4 section](#v073--v074-the-script-upgrades-a-sync-proxy-master): what to prepare, what to expect, the refusals and the stacks that are still upgraded by hand. For those, use the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master), with steps 1 to 7 above before its part D.

**Then every slave,** after its own steps 1 to 7, both images together, with the two commands of the [v0.7.0 section](#v06x--v070-the-start-reads-the-transition-from-the-ca-file).

**From v0.7.3 or v0.7.4** you can go straight to v0.8.0 in the same way (reasoned, not run). From an older version, read the sections in between first.

Both images of a stack must be v0.8.0. A v0.7.5 panel beside a v0.8.0 `openvpn` container does not read the archives.

**What the first start does.** Before OpenVPN starts, the container makes one round, for at most 30 seconds. An `audit.tsv` over the limit becomes one archive, whatever its size. An `audit.tsv` of the limit or less stays as it is. Archives beyond the number to keep are deleted. The panel can answer `/ping` before the VPN is up: `/ping` is the panel's own health, not the VPN's. `scripts/upgrade.sh` waits for the management interface of `openvpn` first and starts the panel after that.

### After the start

```bash
"${DC[@]}" exec openvpn printenv OVPN_AUDIT_MAX_BYTES
"${DC[@]}" logs openvpn | grep 'audit rotation:'
```

- **Rotation on:** the first prints the limit. The log has a line that starts with `audit rotation: on limit=10485760 keep=5 interval=60`.
- **Rotation off:** the first prints `0`, and the log has the line `audit rotation: off`. Nothing is renamed or deleted from then on.

Always name the one variable: `printenv` alone also prints passwords and tokens. This check confirms step 7. It does not replace it, because a first start with the rotation on has already deleted what it deletes.

Every line of the rotation, what each failure means and what to do about it: [the hardening guide, step 5](docs/hardening/README.md#5-keep-the-logs-from-growing).

### What to know when it runs

- **The panel shows the live file and the newest archive, nothing older.** Up to 5 archives are on disk, but there is no screen for the others. From the two files it reads at most 2 MiB together, the live file first. A user whose last login is older than that has no "last login" in the panel.
- **A live file that is not safe empties both views.** If `audit.tsv` is a link, a FIFO, a directory or has a second hard link, the panel shows no last login and no history, and does not read the archive either. If the newest reserved name is unsafe, the panel shows the live file only and does not look for an older archive. The panel log names the file and the reason.
- **When a message tells you to move a file away, move it out of the audit directory.** Never give it a reserved name in there.
- **`audit_append` PASS does not prove any of this.** It says that the hooks can open the file for appending. It says nothing about rotation, about how much history is kept, or about whether an event is safe on disk. Watch the lines `audit rotation:`, the free space and the free inodes yourself.
- **About 60 MiB is the nominal size, not a hard limit:** 5 archives and the live file, 10 MiB each. An archive can be larger, because the check runs once a minute (`OVPN_LOG_ROTATE_INTERVAL`, 60 seconds) and because the first archive takes the whole old file.

### Back to v0.7.5

Keep the data as it is, and go back with both images: `git checkout v0.7.5`, then the rollback block of the [v0.7.4 section](#v073--v074-the-script-upgrades-a-sync-proxy-master), with `v0.7.5` in its `git checkout` line. On a master of one compose file, use the first block under [Rollback](#rollback) without its `mv` and `tar` lines. On a slave, check out `v0.7.5` and run the two commands of the v0.7.0 section.

- The v0.7.5 panel shows only what is in `audit.tsv`. The archives stay on disk, untouched, and are not shown.
- History that was deleted does not come back.
- Nothing rotates `audit.tsv` on v0.7.5. If you had a host rule for it, put it back, and remove it again before you return to v0.8.0.
- When you return to v0.8.0, step 3 also lists the archives that v0.8.0 made itself. You can leave those. They count towards the number to keep.

### Restore the login history from a backup

This replaces the audit directory with the one in a backup. It is for lost history only: **do not restore `state_master/`** (or the PKI) to get history back. That would undo bans, login locks and the admin audit trail, or users and certificates.

1. Stop the writers: `"${DC[@]}" stop`.
2. Name the archive, and look whether it holds the file. The command must print `audit_master/audit.tsv`:

   ```bash
   ARCHIVE=backups/pre-v0.8.0-<timestamp>.tar.gz
   sudo tar -tzf "$ARCHIVE" | grep -Fx audit_master/audit.tsv
   ```

   This is the archive of `scripts/upgrade.sh`, on a master. For one from part A of the by-hand procedure, do step 3 only as far as the `mv`, then extract the audit directory alone as in its part F. On a slave the directory is `audit_slave`.
3. Move the current directory to a **new name that nothing uses yet**, and unpack only the audit directory:

   ```bash
   ASIDE="audit_master.before-restore-$(date -u +%Y%m%dT%H%M%SZ)"
   if sudo test -e "$ASIDE" || sudo test -L "$ASIDE"; then
     echo "STOP: $ASIDE exists"
   else
     sudo mv -T audit_master "$ASIDE" && sudo tar -xzpf "$ARCHIVE" --numeric-owner -C . audit_master
   fi
   ```

   **Never move it to an `audit_master.failed-upgrade` that is already there.** `mv` would put the directory inside the old one. The rollback text of `scripts/upgrade.sh` prints that fixed name: if you have such a directory from an earlier rollback, use a new name in its place.
4. Start again: `"${DC[@]}" start`. The rotation applies to the restored files too: archives beyond the number to keep are deleted at this start. To keep them all, set `OVPN_AUDIT_KEEP` higher first, check it as in step 7, and use `up -d --force-recreate` with all the services of part D of the by-hand procedure in place of `start`.
5. Check the history of a user in the panel. The directory you set aside has the events since the backup. Move it out of the project directory before you build an image again: `.dockerignore` does not name it, and it would go into the build.

### What ran, and what did not

QA ran this release at commit `c1a51f1` on real Docker 29.10.2 with Compose v5.4.0, on x86_64, in a test lab with the project directory on ext4 (card `t_e6b318fc`).

- **Ran, on a master of one compose file:**
  - steps 2 to 5 and step 7 as written, but step 2 with the commit in place of the tag, which did not exist yet;
  - the upgrade from v0.7.5 with `scripts/upgrade.sh`, as root and with `--yes`: with an `audit.tsv` over the limit, with one under it, with `OVPN_AUDIT_MAX_BYTES=0`, and with an old compose file, where the `0` in `.env` did nothing, as warning 5 says;
  - the way back to v0.7.5 with the data kept;
  - the restore of the login history, once, from the backup of the script, with an old `audit_master.failed-upgrade` in place.
- **Ran, on a master and on a slave:** the rotation, the deletion, the rotation switched off, the panel's reading, and unsafe files in place of the log. The slave also went to v0.7.5 and back on the same data, with images made beforehand and not with the documented commands.
- **Ran, on the images on Alpine 3.24 and 3.23:** the rotation, and a container killed while events were written.
- **Real VPN clients** logged in before and after rotations, on both roles. On the master, one stayed connected across a rotation, and each of its events was kept once.
- **Not run, of the steps above:** part A of the by-hand procedure for step 1 (QA made a plain `tar`); the host jail commands of step 6; the script as a user who is not root, with its question answered in a terminal; the upgrade of a slave from v0.7.5 with the documented commands; the upgrade of a master with the sync proxy; the by-hand procedure to v0.8.0, and a restore from its archive; a `docker-compose.override.yaml` with the script; an upgrade straight from v0.7.3 or v0.7.4.
- **Not run, of the hosts:** `linux/arm64`; an old kernel, an old Docker or an old seccomp profile (`status=unsupported` ran only with a made-up profile that refuses the rename); a real full disk or quota; a power loss; a host outside the lab, or another disk file system such as XFS, btrfs or NFS; the host fail2ban jail across a rename, which stays unsupported.
- **Not run, of the rest:**
  - client re-hash with real clients, Telegram messages, and the ban engine, across a rotation;
  - images from the registry: the tests used images built from the source, and no signature and no SBOM was made or checked;
  - CI does not run the tests of `openvpn-user`, where the rotation lives. They were run by hand.

## v0.7.4 → v0.7.5: the script needs Compose v2.22.0

**What changes for you.** `scripts/upgrade.sh` now checks your Compose version first, and two of its messages about the backup are corrected. The panel changes only in its version string. There is no data migration, no config change and no new file for any user. [RELEASE-v0.7.5.md](RELEASE-v0.7.5.md) has the full list of changes and limits.

- **You need the `docker compose` plugin v2.22.0 or newer.** Check it with `docker compose version` before you start. The script refuses an older plugin, a version it cannot read and a host with only the standalone `docker-compose` (V1). It does so in its preflight, before any backup or change. Upgrade Compose, or install the plugin, and run it again. Why: [the requirements](#what-the-script-does-and-never-does).
- **The rollback text tells you whether the backup holds the server key.** On a master from v0.5.0 or newer it does, and a restore causes no second re-issue. Still, restore only if the data itself is damaged.
- **After a resumed root install, the script tells you which backup to keep.** The archive it names, the resume-run archive, holds the half-installed PKI. Keep the backup of the first run, the only one from before the install.

**Upgrade the master.**

1. Note your version (`git describe --tags --always`), then `git fetch --tags && git checkout v0.7.5`.
2. **A master that runs the sync proxy:** first the dry run, then the real run:

   ```bash
   sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.5 --dry-run
   sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.5
   ```

3. **A master started from `docker-compose.yaml` alone:** the same two commands without `--compose-file`.

**The real run asks before it starts:** `Back up and upgrade now? [y/N]`. Answer `y`. The question needs a terminal. Without one (a cron job, a pipe) the script stops before the backup, with nothing changed: `ERROR: stdin is not a terminal; pass --yes to run without the confirmation prompt`. The option `--yes` leaves the question out. (The prompt and this stop ran on v0.7.5; that proof did not use `--yes`.)

Everything else is as in the [v0.7.4 section](#v073--v074-the-script-upgrades-a-sync-proxy-master): what to prepare, what to expect, the refusals, the stacks that are still upgraded by hand, and the rollback (go back to `v0.7.4` there). If the data itself is damaged, use [Rollback](#rollback) instead: it also restores the backup. **Then every slave,** after the master, both images together, with the two commands of the [v0.7.0 section](#v06x--v070-the-start-reads-the-transition-from-the-ca-file).

**From v0.7.3** go straight to v0.7.5: follow the v0.7.4 section and write `v0.7.5` where its commands say `v0.7.4`.

**What ran, and what did not.** QA ran the changed script on real Docker 29.10.2, on x86_64 (card `t_9d9c41a5`).

- **Ran:** the refusals on plugin v2.20.3, on v2.21.0 and on a host with V1 only, with nothing changed; the dry run on v2.22.0, v2.24.7 and v2.40.3; one full upgrade of a v0.7.3 proxy master on v2.22.0, before the version string became `0.7.5`.
- **Ran later, on the released v0.7.5** (card `t_b54a18eb`, the same Docker, Compose v5.4.0), typed by a user who is not root, with `sudo`:
  - the step from v0.7.4 to v0.7.5, on a proxy master with a slave syncing and on a master of one compose file;
  - the rollback to v0.7.4 with the data kept, on the proxy master;
  - the restore from the archive with the rollback to v0.7.4, on both masters, and on the proxy master the upgrade once more after it.
- **By hand, as root** (the same card): the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master) to v0.7.5, with the digest file, the rollback and the restore of its part F.
- **Not run:** `linux/arm64`; another Docker engine; a connected VPN client; the upgrade of a slave to v0.7.5; a `sudo` that asks for a password.

## v0.7.3 → v0.7.4: the script upgrades a sync-proxy master

**What changes for you.** `scripts/upgrade.sh` now upgrades a master that runs the sync proxy, and any stack started from several compose files inside the project directory. The proxy's image is new too: the shipped `docker-compose.sync-proxy.yaml` builds it on your host from `Dockerfile.sync-proxy` (nginx 1.30.9, with busybox upgraded for its CVEs), where v0.7.3 pulled an nginx image. No user needs a new file.

**Before you start.**

- **You need the `docker compose` plugin v2.22.0 or newer,** for the script and for the manual commands. Check it with `docker compose version`, and upgrade Compose first if yours is older. The script of v0.7.4 does not stop you: on v2.20.3 its final step removed the old panel and proxy and could not start the new ones, so the master was down. If that has happened, upgrade Compose and run the same command again (ran once, with v2.22.0). The standalone `docker-compose` (V1) is not supported ([requirements](#what-the-script-does-and-never-does)).
- **The master must already have its root** (v0.6.0 section). The command below stops without one, with nothing changed: `ERROR: this master has no root ...`. A fresh v0.7.3 install has none. Use "A master that has no root yet", further down.
- **Put your variables in `DIR/.env`, or on the command line after `sudo`.** `sudo` drops exported variables. The two shipped files require `BASIC_USERNAME`, `BASIC_PASSWORD`, `OVPN_SYNC_PROXY_CONF` and `OVPN_SYNC_TLS_DIR`, and the script stops when one is missing. Nothing stops you when an optional one is missing: without `OVPN_MASTER_TOKEN` the new panel starts and serves no slave.
- **Copy what the backup leaves out:** `state_master/`, the proxy's nginx file (`OVPN_SYNC_PROXY_CONF`) and its TLS directory (`OVPN_SYNC_TLS_DIR`). The script's archive holds the PKI, ccd and audit directories only.

**Before the checkout: does the script take your stack?** Read "Still by hand", further down, now. (Its last case, an older checkout, does not count here: step 1 ends it.) If one of the other cases is yours, do not start with step 1. The order is: part A of the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master) **with the old version still checked out**, then the checkout of step 1, then parts B to E, then every slave. If you learn it only from a refusal in step 2, nothing was changed, but your checkout is already v0.7.4. Go back to the version you noted (`git checkout <that version>`) before you do part A (going back this way is reasoned, not run).

**Upgrade the master.**

1. Note your version (`git describe --tags --always`), then `git fetch --tags && git checkout v0.7.4`. [RELEASE-v0.7.4.md](RELEASE-v0.7.4.md) has the full list of changes and limits.
2. **A master that runs the sync proxy:** name both files, in the order the stack was started with. First the dry run, then the real run:

   ```bash
   sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.4 --dry-run
   sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.4
   ```

   A stack with other overlays names each of them the same way. Add `--project-name NAME` if yours is not `openvpn-master`.
3. **A master started from `docker-compose.yaml` alone:** the same two commands without `--compose-file`, as before.

**What the plan shows** for the two shipped files (`DC` stands for `docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml`, which the script prints in full):

```
compose files: docker-compose.yaml, docker-compose.sync-proxy.yaml (merged in this order)
upgrade:       DC build --pull
start:         DC up -d --no-deps openvpn
               wait for the management interface for up to 180s (probe below)
               DC up -d --no-deps --force-recreate ovpn-admin sync-proxy
```

`build --pull` is the only image step: it builds the proxy with the other two. A second line, a pull by name, appears only when your own files mix built and registry images.

**What to expect while it runs.**

- **Tunnels may drop, or may not.** The `openvpn` image can come out identical to the one you run. Compose then keeps the container and its tunnels. If the image is new, the container is replaced and every tunnel drops once. Plan for the drop. On a proxy master the panel and the proxy are recreated in both cases.
- **One sync of a slave can fail** while the proxy is replaced (`connection refused`, `connection reset by peer` or `EOF` in the slave's log). The next one succeeds: with the default setting, up to 10 minutes later.

**When it refuses.** The script compares your list with the one Compose recorded on the containers. It wants the same files in the same order, and it stops before any backup or change when they differ. With one file named on a proxy master in `/srv/ovpn-admin` it prints:

```
ERROR: the containers of the compose project 'openvpn-master' were started from the compose files '/srv/ovpn-admin/docker-compose.yaml,/srv/ovpn-admin/docker-compose.sync-proxy.yaml' (Compose label com.docker.compose.project.config_files, in that order), and this run names '/srv/ovpn-admin/docker-compose.yaml'. The two lists must be the same files in the same order: Compose merges the files in order, so recreating the stack from another list would drop or change the bind mounts, ports and settings that the other files set, and the backup would be read from the wrong files. Name every file the stack was started from, in that order, one --compose-file for each: --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml. Nothing was changed.
```

Run it again with the flags at the end of the message. The same refusal comes for a wrong order, for a file too many and for the overlay alone. If a recorded file is not directly inside the project directory, the message sends you to the by-hand procedure instead. Its part A comes before the checkout: see "Before the checkout" above.

**If no container of the project exists, nothing checks your list.** The script warns and goes on, so make sure that the files are the right ones.

**A master that has no root yet.** Take the two root runs of the v0.6.0 section (steps 6 to 10), with both files named each time and the ceremony of `docs/ROOT-CA.md` between them:

```bash
sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.4 --root-request
sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.4 --root-bundle easyrsa_master/root-in/root-bundle --root-fingerprint <from your paper>
```

Run each with `--dry-run` first. The first run builds the images and touches no container. The second one stops the panel, installs the root and recreates all three services in one command: every tunnel drops once, and slaves get `502` from the proxy until then. Check out v0.7.4 before the first run, and do not change the checkout between the two: the second run builds nothing and needs the images of the first (read in the script; a changed checkout was not run).

**If the second run stops in the middle, run the same command again.** It finishes what was begun, with the exceptions of step 8 of the v0.6.0 section. Each run takes its own backup. The archive of the first run is the one from before the install. The archive of the resume run is from the half-installed state. **Keep the first.** From v0.7.5 the script says so when a resume ends:

```
The resume-run archive (the backup that this run took) is: PATH
It holds the half-installed PKI with the installer's journal, not the data from before the install.
Keep the backup of the first run, the one that the interrupted run named: it is the only one from before the install.
```

The script of v0.7.4 does not: its last line, `Backup kept at: ...`, names the archive of the resume run only.

**If the new `openvpn` does not start,** the script stops and leaves the panel and the proxy as they are. They still run, but in the network namespace of the old `openvpn` container, so neither can be reached. Fix what the log names and run the command again (ran once: a missing root file was put back, and the same command finished), or go back.

**Rollback.** After a failure the script prints these steps with your names filled in (add `--previous-ref v0.7.3` to its command, and the version is filled in too). By hand:

```bash
DC=(sudo docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml)
"${DC[@]}" stop
git checkout v0.7.3
"${DC[@]}" build
"${DC[@]}" up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy
curl -fsS http://127.0.0.1:8080/ping
```

**Repeat the last command for up to a minute.** Right after the start it can fail (`Recv failure: Connection reset by peer`); in the lab the panel answered 12 seconds later. Keep the data as it is, and do not restore the backup unless the data itself is damaged. If it is, use the block for a proxy master under [Rollback](#rollback) instead of this one. (v0.7.3 does not build the proxy, so there `build` makes two images and Compose uses the nginx image of v0.7.3.)

**Then every slave,** after the master (by script or by hand), both images together, with the two commands of the [v0.7.0 section](#v06x--v070-the-start-reads-the-transition-from-the-ca-file). The script does not upgrade a slave.

**Still by hand** (the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master)):

- a compose file outside the project directory, or one with a comma in its name;
- a project directory with a comma in its path: Compose records the files as a comma separated list, so the script takes the running stack for another one and refuses it (`were not started from this checkout`), with nothing changed;
- a PKI, ccd or audit directory outside the project directory;
- in a stack of several files, a mount of one of those directories in the long form (`type`/`source`/`target`), unless you rewrite it as `- SOURCE:TARGET`;
- in a stack of several files, one more service of yours with `network_mode: service:openvpn`: the script would leave it in the old namespace;
- a stack of several files that were edited, or whose variables changed, since it was started, so that `openvpn` mounts another directory than the files now name;
- a checkout older than v0.7.4, whose script refuses all of this.

A checkout that was moved or renamed is refused as well; the message names the two ways on. **In a stack of one file, a proxy whose service is not called `sync-proxy` is not seen:** the script goes on and leaves that proxy in the old namespace.

**What ran, and what did not.** QA ran seven proofs, Q1 to Q7, on real Docker at `bfd8be8`, and all passed (card `t_3c8cb5d9`, `QA-REAL-UPGRADE-REPORT.md` in the evidence directory of v0.7.4, outside this repository). The lab was Docker 29.10.2 with Compose v5.4.0, on one host.

- **Q1:** the real run above on a v0.7.3 proxy master with a slave syncing, twice. Once `openvpn` was replaced, once Compose kept it. Both times the panel and the proxy joined its namespace, port 8443 was published and fenced, and the slave's next sync got `200`.
- **Q2:** the dry run changed no file and no container.
- **Q3:** the refusals above, each after one read of Docker.
- **Q4:** a failed start of `openvpn`, then the printed rollback to v0.7.3, with the data kept.
- **Q5:** on a master of one file, the dry run and `--backup-only --dry-run` print what the v0.7.3 script printed, apart from the time.
- **Q6:** `--root-request`, a ceremony and `--root-bundle` on a proxy master without a slave.
- **Q7:** `--backup-only` with an overlay that moves the PKI: the archive holds the moved directory, and an overlay edited after the start is refused.

More paths ran later, on v0.7.4 and real Docker, on x86_64 (cards `t_407eee7f`, `t_99e10128` and `t_a4616ebc`):

- **An overlay that moves the PKI:** the full upgrade of a proxy master of three files. The archive and the server key came from the moved directory. One sync of the slave failed, and the next got `200`.
- **An interrupted root install on a proxy master:** the installer was killed at step 4 of its journal, and the same command finished it. There was one root, and the server certificate was renewed once.
- **A start of `openvpn` that does not serve:** one start hung, and the script stopped after its 180 seconds; the printed rollback brought v0.7.3 back. One start waited on a missing root file, and the script said so after about 12 seconds; with the file back, the same command finished.
- **By hand:** parts A to E of the by-hand procedure, for a stack with a compose file outside the project directory, then its slave.
- **A slave on a second host** (two Docker daemons on one physical host): it synced through the new proxy.
- **Older Compose:** the final step failed on plugin v2.20.3 and v2.21.0 and passed on v2.22.0, v2.23.3, v2.24.7 and v2.40.3. With `docker-compose` V1, as it comes, the build failed.
- **On v0.7.5** (card `t_b54a18eb`): `sudo` from a user who is not root, the restore from the archive, and the rollback of the by-hand procedure. See the [v0.7.5 section](#v074--v075-the-script-needs-compose-v2220).
- **Not run:** a connected VPN client; the other cases under "Still by hand"; an interruption at another step of the installer; `linux/arm64`.

## v0.4.3 → v0.4.4: the connection hooks' event file is proven

Status: shipped in v0.4.4. Nothing is deployed for you: these steps are yours to run.

**What it does.** The connection hooks write one line per login, connect and disconnect into one file (the event file, `/etc/openvpn/audit/audit.tsv` in the `openvpn` container). When they cannot append to it, VPN logins keep working and the events are lost for good, and until now nothing said so: the self-test was PASS and the page showed an old last login as if it were current. Now, once a minute, the `openvpn` container opens that file for appending as the hook user, writes no byte into it, and writes and removes 4096 bytes beside it. Root records the two answers. The new check `audit_append` of the self-test, a read-only route `GET /api/audit-append`, one banner on the users view and a Telegram alert read that record.

**Both images change and must be upgraded together.** `openvpn` carries the proof (a new command of `openvpn-user`, a loop, one change of the layout step). `ovpn-admin` carries the check, the alert, the route and the banner. **Restarting the `openvpn` container ends live VPN sessions.** Plan it for a quiet moment; clients reconnect on their own.

- **A new panel beside an old `openvpn` container reports FAIL, for good.** There is no record, so `audit_append` says `cannot prove that connection events are recorded: there is no record audit-probe.json` and what to do. `--selftest` exits 1, the banner says "not proven" on every load of the users view, and the scheduled run repeats the FAIL daily. It says that it cannot prove the events are kept, which is true. A panel-only upgrade is not possible for this release.
- **An old panel beside a new `openvpn` container reports nothing new and nothing wrong.** The blind spot stays open there.
- **A panel that does not share the state directory** (no `OVPN_STATE_DIR`) is the first case.
- **One stopped `openvpn` container can show two banners.** With password authentication on and an account below bcrypt cost 12, the password-hash block says the standing write test has not reported, and the new banner says it is not proven that events are recorded. They are about different things and show for one cause. The block shows the last scheduled observation, the new banner the last minute.

**What a default install sees.** Telegram is off by default in both shipped compose files, so **nothing is pushed**. The signals are the line `audit_append` of `--selftest` and `GET /api/selftest`, the banner on the users view (at the next load of the page or of the user list: a page that is already open shows nothing new), and one error line in the panel log. With Telegram on, the panel sends one message when the fault has lasted 2 minutes (at once when there is no fresh record) and one when it has been over for 5 minutes. A fault under 2 minutes sends nothing.

**What it does not prove, in operator words.**

- **A PASS means the file opened for appending, not that an event was written.** A write that is refused after a good open is not proven, other than lack of space: a file at its size limit, a media error, a security module that allows the open and refuses the write. The only trace of such a write is the line `audit: cannot write to` that a hook prints for each event it loses, into the log of the `openvpn` container (`docker compose -p openvpn-master logs openvpn | grep -c 'audit: cannot write to'`). That line is also the one count there is of lost events; the proof itself counts none.
- **After a full disk, the first connection event after the space is back can be lost too.** The hook's write is cut at the end of the space and leaves a line with no line end; the next event is appended to that line and the panel drops the joined line. The check and the banner say nothing of it, because the two tests pass once the space is free. The first recovery message says so.
- **It is a sample, once a minute.** A fault that starts and ends between two runs is never seen, and for up to a minute after a fault starts the record still says `ok`. Space can be gone between two runs. Space is proven beside the file, not in it, so the FAIL can come before the first lost line, and a filesystem with no free inode gives the same FAIL while appends to the existing file still work (the text says "may").
- **One mount is assumed.** If the event file is a mount of its own, the space test proves the directory's filesystem, not the file's. The shipped compose files mount the directory.
- **The hook user can spoil its own proof.** A process of the hook user can make a test fail or pass for a moment. It cannot write the record.
- **A single fault under 2 minutes sends no message.** It is a FAIL of the check and a banner while it lasts.
- **The proof opens the path the openvpn container is configured with; the panel reads the path it is configured with.** Nothing compares the two.
- **An `OVPN_AUDIT_LOG` other than the default `/etc/openvpn/audit/audit.tsv` does not move the hooks' file, and should be removed.** OpenVPN gives a hook its own set of variables, so the hooks always write the default file. The probe opens that file, so its answer is true of the file that matters. The layout, the ban engine's reader and the older `rehash-probe` still follow the variable and the hooks do not. The start prints the line `audit probe: OVPN_AUDIT_LOG is set to <value>, but the connection hooks do not see that variable ...` when the two differ. Both shipped compose files set the variable to the default, so a shipped install has one path. From v0.8.0 the rotation too works on the default file only, as `nobody:nogroup`: it ignores `OVPN_AUDIT_LOG` and `OVPN_AUDIT_OWNER`, and the start prints a `WARNING` line when one of them is set to something else.
- **With Telegram off nobody is pushed.** Somebody has to look.
- **The last-login column and the login history carry no mark.** With the event file frozen they show old data, and the banner above the list is what says they are old. The tooltip and the empty history now say that new logins "may" be missing while the banner reports a fault.
- **Not run by anybody:** a link, a FIFO or a socket at the path on a full production stack, a quota, slave mode and a full disk with both trees on one filesystem other than `tmpfs`.
- **A full disk can stop the record too.** Where both trees share a filesystem and root has no reserve left, the record cannot be replaced. The loop then cuts it to one byte, and the check and the banner are blind at once, with a fix that names the disk. Where the record cannot be cut either, they show the last record, with its age, for up to 5 minutes, and that record may say `ok`; after that they are blind. On a copy-on-write filesystem (btrfs, ZFS) the cut needs space and the line `audit probe: ... and cannot cut it short` is what you see.
- **A hook can block on a FIFO.** With a FIFO that has no reader at the path, the hook's own open waits for a reader. The probe returns at once and says `enxio`. Only the hook user or root can put a FIFO there.
- **The recovery message's minutes can include a restart of the panel.** After a restart inside an open fault the panel counts from the restart, so the minutes can include time in which the panel was down and the fault was already over. The text says "about".

**Also in this release.**

- **A directory at the event file's path no longer stops the start.** The layout step prints one line, `ERROR: audit event file: <path> exists and is not a regular file; the connection hooks cannot record events until it is moved away (the start continues)`, and goes on. A symbolic link at that path still stops the start, and so does an owner or mode the layout cannot set. Move such a file or directory **out of** the audit directory: from v0.8.0 some names in there are reserved ([v0.7.5 → v0.8.0](#v075--v080-the-connection-log-is-rotated-by-default), warning 2).
- **The first run of the write test is made in the foreground at the start**, under a 30 second limit, so the start can wait that long when the test hangs. It cannot stop the start.
- **While `audit_append` is FAIL, the scheduled log carries no WARN line of another check.** On a FAIL verdict the scheduled run logs only the failed checks. A new panel beside an old `openvpn` container keeps the verdict at FAIL, so a WARN of another check does not reach the scheduled log until the pair is whole. The check asked by hand shows every line as before.
- **An operator's own compose file without `init: true`** gets two orphan processes a minute instead of one (the write test's `timeout` leaves one, as the password probe's does). Keep `init: true` as the shipped files have it.
- **Three sentences of the page changed.** The "no last login" tooltip and the empty login history no longer give "before v0.1.1" as the only reason.

**No new environment variable, no flag, no migration, no compose change.** Three new files appear: `audit-probe.json` and `audit-fault-notify.json` in the state directory (`/var/lib/ovpn-admin/`), and, for a moment each minute, `.audit-probe` beside the event file. An older version does not read them. The route is new, read-only and admin only.

1. **Back up before you upgrade**, as for every release. No data format changes; the backup block of step 4 in [v0.2.1 → v0.3.0](#v021--v030) applies as it is.
2. **Update the checkout** to the release that carries this change: `git fetch --tags && git checkout <that tag>`.
3. **Rebuild both images and recreate both containers:**
   ```bash
   docker compose -p openvpn-master build ovpn-admin openvpn
   docker compose -p openvpn-master up -d
   ```
   **This is the step that ends live sessions.**
4. **Check that the proof speaks:**
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest | grep '^audit_append'
   docker compose -p openvpn-master logs openvpn | grep 'audit probe:'
   ```
   Expect an `audit_append` line that is PASS (`opened for appending as the hook user under a minute ago`), or a FAIL that names its reason and its fix. The log has the line `audit probe: append=ok space=ok` from the start, and no other `audit probe:` line while the answer does not change.
5. **Run the write test by hand** when a fix text sends you there (the command and what its line means are in the README, under "Connection events").

**The way back** is a rebuild from the earlier release. The older images ignore the new files and the new route.

## v0.4.1 → v0.4.2

Status: released as v0.4.2. Details: [RELEASE-v0.4.2.md](RELEASE-v0.4.2.md). Nothing is deployed for you: these steps are yours to run.

**The `hash_cost` check now separates "can still be fixed" from "cannot".** An old password hash with a working re-hash path is a **WARN**, not a FAIL: the hash is raised on that user's next successful login. A **FAIL** now means one of: the login hook cannot write the spool or its report directory, the standing write test has not reported for 5 minutes, the hook reported a failed re-hash that is still live, the witness cannot see logins, or a login proved that no re-hash happened. The cost stays 12; nothing is lowered.

**Both images change.** `ovpn-admin` carries the check, the route and the notice; `openvpn` carries the hook's failure report and the standing write test. **Restarting the `openvpn` container ends live VPN sessions.** Plan it for a quiet moment; clients reconnect on their own.

**Where to read the check.** At `GET /api/hash-cost` (behind the panel's existing authentication) and on the command line with `--selftest` (step 4). **The panel page does not show it in this release:** the page has no block for the check, so opening the page tells you nothing about old hashes.

**One new environment variable**, `OVPN_SELFTEST_HASH_REMINDER_DAYS` (default `7`), is read by both shipped compose files. If you keep your own, add the line in step 5.

**No new flag, no migration.** `users.db` keeps its format. Three new files appear under `/var/lib/ovpn-admin/`: `rehash-witness.json`, `rehash-probe.json` and `rehash-fault-notify.json`. An older version does not read them.

1. **Back up before you upgrade**, as for every release. No data format changes; the backup block of step 4 in [v0.2.1 → v0.3.0](#v021--v030) applies as it is. Use `pre-v0.4.2` in the name.
2. **Update the checkout** once the `v0.4.2` tag exists: `git fetch --tags && git checkout v0.4.2`.
3. **Rebuild both images and recreate both containers:**
   ```bash
   docker compose -p openvpn-master build ovpn-admin openvpn
   docker compose -p openvpn-master up -d
   ```
   `up -d` recreates only what changed; both did. **This is the step that ends live sessions.**
4. **Check that the panel is up and the check speaks:**
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --version
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest | grep '^hash_cost'
   ```
   Expect `0.4.2`, and a `hash_cost` line that is PASS, WARN, or a FAIL that names its reason. **WARN is the healthy result for an old hash with a working path.**
5. **If you keep your own compose file**, add this under the `ovpn-admin` service's environment, or the reminder falls back to 7 days:
   ```yaml
       environment:
         OVPN_SELFTEST_HASH_REMINDER_DAYS: "${OVPN_SELFTEST_HASH_REMINDER_DAYS:-7}"
   ```

**What to expect right after the upgrade.** On a master, the first check reads OpenVPN's log once from its start. If that log still holds an old line saying a hash could not be raised for an account that still holds that hash, the check reports it at once and stays FAIL until that user logs in. That is by design: the line is evidence of a real failure, and only a successful login clears it.

**The way back** is a rebuild from `v0.4.1`. The older images ignore the new files and read `users.db` as they always did.

## v0.4.0 → v0.4.1

Status: released as v0.4.1. Details: [RELEASE-v0.4.1.md](RELEASE-v0.4.1.md). Nothing is deployed for you: these steps are yours to run.

**One rule changes.** A request from an address past the cap of the held set used to count as a fresh event, which could hold an anomaly storm open past the point where it would have cleared. It is now counted, adds no event, and can end the storm. `alerts.go` is the only product file.

**Only the `ovpn-admin` image changes.** The `openvpn` image from `v0.4.0` is current. **Do not rebuild it and do not restart it:** restarting it drops live VPN sessions and gains nothing.

**Nothing to change in your config.** No flag, no environment variable, no compose edit, no migration. `alerts-state.json` keeps its format and is read as it is.

1. **Back up before you upgrade**, as for every release. No data format changes; the backup block of step 4 in [v0.2.1 → v0.3.0](#v021--v030) applies as it is. Use `pre-v0.4.1-` in the archive name.
2. **Update the checkout** once the `v0.4.1` tag exists: `git fetch --tags && git checkout v0.4.1`.
3. **Rebuild and restart the panel only.**
   ```bash
   docker compose -p openvpn-master build ovpn-admin
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   for i in $(seq 1 30); do
     curl -fsS --connect-timeout 2 --max-time 5 -o /dev/null http://127.0.0.1:8080/ping && break
     sleep 2
   done
   curl -fsS --connect-timeout 2 --max-time 5 http://127.0.0.1:8080/ping
   ```
   `scripts/upgrade.sh` is **not** the right tool here: it rebuilds and restarts `openvpn` too, which drops tunnels for a change that does not touch it.
4. **Check** the version, and that the alerts state file is still there:
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --version
   docker compose -p openvpn-master exec ovpn-admin ls -l /var/lib/ovpn-admin/alerts-state.json
   ```

**The way back** is a rebuild from `v0.4.0`. The older panel reads the same state file and ignores the new rule.

## v0.3.1 → v0.4.0

Status: released as v0.4.0. Details: [RELEASE-v0.4.0.md](RELEASE-v0.4.0.md). Nothing is deployed for you: these steps are yours to run.

**This release adds three anomaly alerts, four admin API calls, and two ban fixes.** A panel login from a new address, a sync archive handed to a new address, and more than 10 different users' configurations downloaded within 15 minutes each send one Telegram line. Nothing is locked, banned, blocked or delayed by them. See [README, Health and observability](README.md#health-and-observability).

**Both images change in this release, for the first time since v0.3.0.** The ban fixes live in `setup/ovpn-ban.sh`, which ships inside the `openvpn` image, so the `openvpn` image must be rebuilt **and its container restarted**. Restarting that container ends live VPN sessions. Read step 3 before you start.

**Nothing to change in your config.** No flag, no environment variable, no compose edit, no migration. A compose file that ran v0.3.1 runs v0.4.0 as it is. The alerts keep their state in one new file, `alerts-state.json`, in `OVPN_STATE_DIR` (`/var/lib/ovpn-admin` in both compose files), which the panel creates; it is mode 0600 and under 600 KB at its worst.

**What you will see once:** the first panel login after the upgrade comes from an address the panel does not know yet, so it fires one line, and so does each slave's first sync cycle (two lines: PKI and CCD). That is the state being filled, not an intrusion. Lines are sent only when Telegram is configured; otherwise they are logged.

1. **Back up before you upgrade**, as for every release. No existing data format changes, so the backup block of step 4 in [v0.2.1 → v0.3.0](#v021--v030) applies as it is. Use `pre-v0.4.0-` in the archive name.
2. **Update the checkout** once the `v0.4.0` tag exists: `git fetch --tags && git checkout v0.4.0`.
3. **Rebuild both images, then restart both containers.** The `ovpn-admin` image carries the alerts; the `openvpn` image carries the ban fixes in `setup/ovpn-ban.sh`. **Restarting the `openvpn` container ends live VPN sessions**, so pick a quiet moment. Restart the panel first, then openvpn:
   ```bash
   docker compose -p openvpn-master build ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   docker compose -p openvpn-master up -d --no-deps openvpn
   for i in $(seq 1 30); do
     curl -fsS --connect-timeout 2 --max-time 5 -o /dev/null http://127.0.0.1:8080/ping && break
     sleep 2
   done
   curl -fsS --connect-timeout 2 --max-time 5 http://127.0.0.1:8080/ping
   ```
   **Bans survive the openvpn restart.** That is one of the two ban fixes: the jail start action used to tear down the live rules and put them back, which left permanent bans unenforced for a moment and could lose them entirely if the second half failed. It now keeps what is in force and adds only what is missing. A ban removed by an administrator is still removed; a ban in force is still in force.
   `scripts/upgrade.sh` also works; it restarts `openvpn` too, which drops tunnels. A panel restart that waits more than 10 seconds for a request ends without a clean stop and costs the `config-download-burst` read its list for a time before the restart (see the release note).
4. **Check** that the panel is on the new version and the state file exists after the first login:
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --version
   docker compose -p openvpn-master exec ovpn-admin ls -l /var/lib/ovpn-admin/alerts-state.json
   ```
   `--version` prints `0.4.0`.
5. **Way back:** rebuild from the `v0.3.1` tag. The older panel ignores `alerts-state.json` and records nothing in it. **A run of the older panel leaves a span the `config-download-burst` read cannot see:** after a downgrade and back, rotate every user if a bulk download is suspected from that span.

## v0.3.0 → v0.3.1

Status: base-image refresh, local release candidate. Details: [RELEASE-v0.3.1.md](RELEASE-v0.3.1.md). Nothing is deployed for you: these steps are yours to run.

**This is a rebuild of both images and a restart, nothing else.** The code, the defaults, the flags, the login and the data formats are the same as in v0.3.0. Only the base-image layer changes: `busybox` is upgraded in both images (CVE-2026-140044), and the version string reads `0.3.1`. **Restarting the `openvpn` container drops every connected VPN tunnel.** Do it in a quiet window.

**Nothing to change in your config.** No flag, no environment variable, no compose edit and no migration. A compose file that ran v0.3.0 runs v0.3.1 as it is. The way back is the same rebuild from the `v0.3.0` tag (step 7).

1. **Nothing to check or migrate first.** No address plan change, no rewritten file. Your PKI, ccd files, audit trail and `state_master/` are not touched.
2. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
3. **Update the checkout** once the `v0.3.1` tag exists: `git fetch --tags && git checkout v0.3.1`.
4. **Back up before you upgrade**, as for every release. No data format changes here, so the backup block of step 4 in [v0.2.1 → v0.3.0](#v021--v030) applies as it is. Use `pre-v0.3.1-` in the archive name.
5. **Rebuild both images and restart them in order.** Both images change (the base layer):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   for i in $(seq 1 30); do
     curl -fsS --connect-timeout 2 --max-time 5 -o /dev/null http://127.0.0.1:8080/ping && break
     sleep 2
   done
   curl -fsS --connect-timeout 2 --max-time 5 http://127.0.0.1:8080/ping
   ```
   `up -d` returns before the panel is listening, so the loop waits for `/ping`; the wait is bounded as in step 5 of [v0.2.1 → v0.3.0](#v021--v030). **Restarting the `openvpn` container drops every connected VPN client.** Each client stays down until it reconnects. Start `ovpn-admin` after `openvpn`: the panel shares the network namespace of the `openvpn` container (`network_mode: service:openvpn`). `scripts/upgrade.sh` does the same ordered start.

   **Check that the fix is in the running image, not only in your Dockerfile.** Read the package version from each container:
   ```bash
   docker compose -p openvpn-master exec ovpn-admin apk list -I busybox
   docker compose -p openvpn-master exec openvpn apk list -I busybox
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --version
   ```
   The `ovpn-admin` image must show `busybox-1.37.0-r31` or newer, and the `openvpn` image `busybox-1.37.0-r32` or newer. `--version` prints `0.3.1`. If a service still shows the old version, its container was not recreated from the new image: check `docker compose -p openvpn-master ps`, rebuild that service and run `up -d --no-deps` for it again (for `openvpn` that drops tunnels again).
6. **Verify.** Run the self-test: `docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest; echo $?`. Exit 0 means no check failed; a WARN line is allowed. `rehash_drain` is WARN on the command line, as in v0.3.0.
7. **Rollback.** Check out your previous tag and rebuild and start both images as in step 5. Rolling back restarts `openvpn` too, so it drops tunnels again. The rolled-back images carry the busybox advisory again. Nothing in `easyrsa_master`, `ccd_master`, `audit_master` or `state_master/` changes format in this release.

## v0.2.1 → v0.3.0

Status: released as v0.3.0. Details: [RELEASE-v0.3.0.md](RELEASE-v0.3.0.md). Nothing is deployed for you: these steps are yours to run.

**This upgrade is not panel-only.** Both images change: `ovpn-admin` (the login and the fixes) and `openvpn` (the five legacy-kernel fixes, see below). **Restarting the `openvpn` container drops every connected VPN tunnel.** Do it in a quiet window. Your PKI, ccd files and audit trail do not change format.

**The new login is off by default.** No flag is required, no config file is rewritten, and a compose file you do not edit keeps the Basic Auth login of v0.2.1.

**The way back, first.** To leave the new login, set `OVPN_ADMIN_AUTH_MODE=basic` (or `--admin.auth-mode=basic`) in your compose file. Remove `OVPN_ADMIN_SESSION_IDLE`, `OVPN_ADMIN_SESSION_MAX` and `OVPN_ADMIN_ALLOW_INSECURE_HTTP` if you changed any of them from its default (`30m`, `12h`, `false`): the panel refuses to start in `basic` while one of them is changed from its default, and the message names it. Then run `docker compose -p openvpn-master up -d --no-deps ovpn-admin`. A plain `restart` does not read a changed environment. This command restarts only the panel, so no VPN tunnel drops. If the phone is lost, read step 7 first.

What changed for you:

- A new option, `--admin.auth-mode=session-totp`, for a login with the password and a six-digit code from an authenticator app. The default is `basic`, the login of v0.2.1.
- In `session-totp` only: the enrolment page shows a QR code for the panel operator's own authenticator app, next to the secret text and the link.
- **The five legacy-kernel fixes**, in one block. Detail in [RELEASE-v0.3.0.md](RELEASE-v0.3.0.md#what-changed):
  - **Password re-hash on old kernels.** The `openvpn-user` builder is pinned to `golang:1.26-alpine3.23` (musl 1.2.5) in `Dockerfile.openvpn` and `Dockerfile.ovpn-admin`. On an old libseccomp the newer musl's `pwritev2` call is refused with `EPERM`, and the re-hash failed with `disk I/O error: operation not permitted`. The operator who reported it measured 0 of 15 re-hashes succeeding before the pin and 15 of 15 after. **The pin applies to the native amd64 build.** An arm64 image built on an amd64 host is a zig cross-build and does not get musl 1.2.5. Do not read this as "musl pinned on both architectures".
  - **Seccomp write check.** `scripts/seccomp-write-check.sh` runs in the CI security-scan workflow against the `ovpn-admin` image. It checks that writes to `users.db` and the re-hash work under Docker's default seccomp profile. You do not run it on your host, and the panel does not change.
  - **`--selftest` has 14 checks, not 11.** Three are new: `rehash_spool`, `rehash_drain` and `hash_cost` (see step 8).
  - **IPv6 notice.** The `openvpn` start log now says plainly, with a `NOTICE` line, when IPv6 bans or the IPv6 panel fence are not enforced. The verdict does not change: with IPv6 on and no IPv6 ban chain, the container still stops unless `OVPN_BAN_IPV6_REQUIRED=false`.
  - **Start line escalation.** The fail2ban start line prints the escalation list the ban engine enforces, and where it comes from. The escalation rule itself is unchanged.

1. **Nothing to check or migrate first.** No address plan change, no rewritten file. Your ccd files, PKI and `openvpn.conf` are not touched.
2. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
3. **Update the checkout** once the `v0.3.0` tag exists: `git fetch --tags && git checkout v0.3.0`.
4. **Back up before you upgrade**, as for every release. On a running stack the data is root-owned: the `openvpn` container gives `audit_master/` to `nobody` (mode 700), and the PKI `private` directory is not readable by your user. So the backup runs with `sudo`, and the exit status decides whether it is good. The checksum is printed only if `tar` exits 0 and the archive lists the CA key and `audit_master/`. Only names are printed, never contents.
   ```bash
   install -d -m 700 backups \
     && ARCHIVE="backups/pre-v0.3.0-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" \
     && LIST="$(mktemp)" \
     && sudo tar -czf "$ARCHIVE" easyrsa_master ccd_master audit_master \
     && sudo chmod 600 "$ARCHIVE" \
     && sudo tar -tzf "$ARCHIVE" > "$LIST" \
     && grep -Fqx 'easyrsa_master/pki/private/ca.key' "$LIST" \
     && grep -Fqx 'audit_master/' "$LIST" \
     && sudo sha256sum "$ARCHIVE" \
     && rm -f "$LIST"
   ```
   `install -d -m 700` creates `backups/` or tightens it to 700, and it fails if it cannot (for example a root-owned `backups/` that you do not own). It is the first link of the chain, so a directory that is not owner-only ends the block with no checksum. The two `grep -Fqx` checks match the whole line as a fixed string, so `caXkey` is not taken for `ca.key`. `tar --mode` sets the modes of the files inside the archive, not the archive itself, so the `chmod 600` stays in the chain. If a line fails, the rest does not run, you get no checksum, and the listing file stays in the temp directory (it holds names only). A `tar` error names the path it could not read, and `Permission denied` is the usual cause. Fix it, remove the partial archive from this run, and run the block again. The archive holds the CA private key (`easyrsa_master/pki/private/ca.key`) and must stay owner-only: `backups/` at mode 700, the archive at mode 600, root-owned.

   `scripts/upgrade.sh` backs up the directories its compose file mounts for the PKI, ccd and audit (the same three here) and **not** `state_master/`. These are the three stock directories: a stack whose compose files mount others needs its list from the mounts of the running containers, see part A of the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master). Once you use `session-totp`, `state_master/admin-totp.json` holds the second factor in clear. Back it up separately and protect it like the CA key.
5. **Rebuild both images and restart them in order.** `openvpn` changes (the five fixes) and `ovpn-admin` changes (the login, the fixes):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   for i in $(seq 1 30); do
     curl -fsS --connect-timeout 2 --max-time 5 -o /dev/null http://127.0.0.1:8080/ping && break
     sleep 2
   done
   curl -fsS --connect-timeout 2 --max-time 5 http://127.0.0.1:8080/ping
   ```
   `up -d` returns before the panel is listening. The loop makes at most 30 attempts. Each attempt is capped at 5 seconds, and each failed attempt is followed by a 2-second sleep, so the loop ends in about 30 × (5 + 2) = 210 seconds; the final `curl` adds at most 5 more. That is about 215 seconds of waiting plus process and scheduling overhead, not a hard 215-second ceiling. A run against a peer that accepts the connection and never answers took 215.708 seconds (31 requests, each ending in `curl: (28)` after 5 seconds). A port with nothing listening refuses at once, so there the loop takes 30 × 2 = 60 seconds. QA measured the first `/ping` after `up -d` failing with exit 56, and the same URL answering `200` after 6.69 seconds. One failure in the first seconds after `up -d` is expected and is not a failed upgrade. Only the last `curl` failing means the panel did not come up: then read `docker compose -p openvpn-master logs ovpn-admin`.

   **Restarting the `openvpn` container drops every connected VPN client.** Each client stays down until it reconnects. Do this in a quiet window. Start `ovpn-admin` after `openvpn`: the panel shares the network namespace of the `openvpn` container (`network_mode: service:openvpn`). `scripts/upgrade.sh` does the same ordered start, and it restarts `openvpn` too.

   With the default `basic` mode the panel behaves as before. Check it with your usual Basic Auth login.
6. **Turn `session-totp` on (optional).** Add `OVPN_ADMIN_AUTH_MODE: "session-totp"` to the `environment` of the `ovpn-admin` service in your compose file, then recreate only the panel: `docker compose -p openvpn-master up -d --no-deps ovpn-admin`. No VPN tunnel drops.
   - Read the one-time setup code in the panel's log: `docker compose -p openvpn-master logs ovpn-admin`. Look for the line `SETUP CODE`. It lasts 15 minutes; a restart makes a new one. The line is printed whatever `--log.level` is.
   - While no secret is enrolled the panel is closed. Enrol on the login page with the user name, password and setup code. Scan the QR code, or enter the secret, and confirm with one code from the app.
   - Save the ten recovery codes that the panel shows once.
   - After enrolment you are logged in. If you log out, wait one minute before you log in again: a code of the step you enrolled in, or of the next step, is refused. The same applies after every restart of the panel.
   - Behind a reverse proxy, the proxy must send `X-Forwarded-For` and `X-Forwarded-Proto: https`, and must not strip or rewrite the session cookie. See [docs/hardening](docs/hardening/README.md#session-totp-and-the-reverse-proxy).
   - Description and limits: [README, Security](README.md#security) and [RELEASE-v0.3.0.md](RELEASE-v0.3.0.md).
7. **If you are locked out** (the phone is lost and you have no recovery code). Changing the mode alone is not always enough:
   - Remove `OVPN_ADMIN_SESSION_IDLE`, `OVPN_ADMIN_SESSION_MAX` and `OVPN_ADMIN_ALLOW_INSECURE_HTTP` if you changed any of them from its default (`30m`, `12h`, `false`). Then set `OVPN_ADMIN_AUTH_MODE=basic` in the compose file and run `docker compose -p openvpn-master up -d --no-deps ovpn-admin`.
   - Log in with Basic Auth. A lock earned in `session-totp` does not carry into `basic`. A lock earned by wrong Basic passwords still holds: the `429` answer names the wait in its `Retry-After` header.
   - If you cannot wait, set `OVPN_ADMIN_ALLOW_CIDR` to your own address with `/32` (for example `203.0.113.7/32`) and recreate the panel in `basic`. A source in the list is never locked. **The list is an allow-list:** every other source then gets `403`. Empty the setting when you are back in.
   - The second factor stays enrolled. To enrol a new phone later, stop the panel, delete `state_master/admin-totp.json` on the host (the directory is root-owned: use `sudo`), set `session-totp` again and start. The panel comes back closed and prints a new setup code. Deleting the file discards the old second factor. The login lock is kept in `auth-throttle.json`, not in that file, so the reset does not clear it. While the lock holds for your address, the enrolment request is refused with `429` and a `Retry-After` header, even with a new setup code. Waiting alone is not a recovery. A setup code lives 15 minutes, and a repeat lock lasts 1, 4 or 24 hours. So a code you got before the wait is expired when the lock lifts: the request then gets `401`. A restart is what prints a new code. Do this, in order:
     1. Wait until the `Retry-After` has passed (up to 24 hours for a repeat lock). Do not restart the panel before that: its code would expire during the wait.
     2. Restart the panel so it prints a new setup code: `docker compose -p openvpn-master restart ovpn-admin`. A plain `up -d` does not restart a container whose compose file has not changed.
     3. Read the `SETUP CODE` line in `docker compose -p openvpn-master logs ovpn-admin`. Enrol with that code within 15 minutes of the restart, from the same address.

     If you cannot wait, restart the panel and enrol within 15 minutes from an address that is not locked, such as another machine on another network. Use only the code that this restart printed.
   - Details: [README, Security](README.md#security).
8. **Verify.** In `session-totp`, `curl -fsS https://<panel-host>/api/session` answers the three fields `mode`, `enrolled` and `authenticated`. Use the HTTPS address your proxy serves the panel on, and add `--cacert <file>` if the host does not trust the proxy's certificate. The plain-HTTP form `http://127.0.0.1:8080/api/session` answers only when the request's TCP peer really is loopback. Under Compose the published port presents the bridge address as the peer, so that form returns `426` on the host. A `426` there does not mean the upgrade failed. Do not switch on `--admin.allow-insecure-http` to make this check pass. In `basic`, the Basic Auth login works as before. Then run the self-test, which has 14 checks:
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest; echo $?
   ```
   Exit 0 means no check failed. A WARN line is allowed. A FAIL names its check: read the detail and fix that check. `hash_cost` is WARN, not FAIL, while an account still holds a hash below bcrypt cost 12 and the re-hash can work: such a hash is raised at that user's next VPN login, so an account that never logs in keeps the old hash and the WARN stays. It is FAIL when the re-hash cannot work or has failed: the spool or the report directory of the login hook is not ready, the write test of the openvpn container failed or has not reported, a login hook reported a failed re-hash, or the panel saw a login with no trace of a re-hash (or cannot see logins), and when users.db cannot be read completely or holds a value that is not a bcrypt hash. A WARN does not fail the command-line exit code; the panel's scheduled run sends one Telegram notice about the old hashes (on a master), and `GET /api/hash-cost` shows them. `rehash_drain` is WARN when you run the command line, because the applier runs in the panel process; the panel's own scheduled run and `GET /api/selftest` read it.
9. **Rollback.** Before you roll back, set `OVPN_ADMIN_AUTH_MODE` back to `basic` or remove it, and remove the session-only settings (step 7), so the panel is not left in `session-totp` by accident. Then check out your previous tag and rebuild and start both images as in step 5. Rolling back restarts `openvpn` too, so it drops tunnels again. Nothing in `easyrsa_master`, `ccd_master` or `audit_master` changes format in this release.

## v0.2.0 → v0.2.1

Status: release candidate. This release changes **no address plan and no config file**. Upgrading is a **version bump**: rebuild, restart, check.

What changed for you: the rule script no longer refuses the per-user allow list because the kernel data path might be active. In v0.2.0 a
server without `disable-dco` published `acl-capability` as `unsupported: the data path is not shown to be user space: set disable-dco`, and
no list could be saved. In v0.2.1 that clause is gone. Every other reason (`client-to-client`, topology, script-security, the connect hook,
the ccd directory, the pool agreement, `dev tap`) still refuses as before. See [RELEASE-v0.2.1.md](RELEASE-v0.2.1.md).

1. **Nothing to check or migrate first.** There is no step 1 this time: no range split, no rewritten file. Your ccd files, PKI and
   `openvpn.conf` are not touched.
2. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
3. **Update the checkout** once the `v0.2.1` tag exists: `git fetch --tags && git checkout v0.2.1`.
4. **Back up before you upgrade**, as for every release:
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.2.1-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.2.1-*.tar.gz
   ```
5. **Rebuild both images and start them in order.** `openvpn` changes (`setup/ovpn-acl.sh`) and `ovpn-admin` changes (the version string):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window.
6. **`disable-dco`: you may drop it if you only set it for the v0.2.0 refusal.** If you added `disable-dco` to your server config only so
   that the allow list would be accepted, it is no longer needed for that. If you set it for throughput or any reason of your own, nothing
   requires you to remove it, and a config that has it is accepted exactly as before. Removing it changes the data path of the OpenVPN
   process (the kernel path is used where the host supports it); decide that on its own merits. The change takes effect when you restart
   the `openvpn` container.
7. **What the removal rests on, and what it does not.** The kernel data path was measured binding source to session on **one amd64 host,
   one image (`openvpn:v0.1.13`), the compose shape, UDP and TCP, IPv4 and IPv6**. The Helm chart no longer exists, so chart
   deployments are out of scope. The `duplicate-cn` case (two sessions of one user on one fixed address) could not be run: the kernel
   refuses the second session with `Address in use`. Do not treat the allow list as proven for every combination.
8. **Verify the rules are in force.** The watcher syncs them every 30 seconds. In the VPN container the rule script reports its verdict:
   `acl-capability` is `ok`, or a refusal naming its reason. Run the self-test: `docker compose exec ovpn-admin /ovpn-admin --selftest`, then
   `echo $?` (0 = no check failed).
9. **Helm chart removed.** The `charts/` directory, its two CI workflows and its Dependabot entry are gone. If you deployed with Helm,
   migrate to the Docker Compose files in this repository; the chart is not maintained and receives no further releases.
10. **Rollback.** Check out your previous tag, rebuild both images with the commands in step 5 and start them again. No data format
    changes, so your files stay as they are. On v0.2.0 the allow list is refused again on a server without `disable-dco`; a list already
    saved stays in its ccd file.

## v0.1.13 → v0.2.0

Status: ready to publish. This section is the first one in the file on purpose: this release changes the VPN address plan of
every installation, and step 1 is the question to answer before you upgrade. The per-user allow list travels with it and
changes nothing for a user who has no list.

1. **Check your address plan before you upgrade, then read the names it prints.** The VPN network is now split into an
   automatic range (the server hands these out) and a fixed range (the panel may reserve one address). For a `/24` the
   default is automatic `.2`–`.191` and fixed `.192`–`.254`. A user whose fixed address falls inside the new automatic
   range keeps that address and is named to you; such a user cannot be given an allow list until the address moves.
   ```bash
   scripts/upgrade.sh --project-dir . --dry-run
   ```
   The dry run changes nothing and prints the check's findings. The same check runs inside the upgrade, and the VPN log
   repeats the names at every start. See [RELEASE-v0.2.0.md](RELEASE-v0.2.0.md) and `DECISIONS.md` D4.
2. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
3. **Update the checkout** once the `v0.2.0` tag exists: `git fetch --tags && git checkout v0.2.0`.
4. **Back up before you upgrade:**
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.2.0-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.2.0-*.tar.gz
   ```
5. **Rebuild both images and start them in order.** `openvpn` changes (`setup/ovpn-pool.sh`, `setup/ovpn-acl.sh`, the
   hooks) and `ovpn-admin` changes (the allow list, the imports, the watcher):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window. Nothing rewrites your ccd
   files: if you move a conflicting address, you do it yourself in the panel.
6. **Optional: set the automatic range explicitly.** `OVPN_POOL_RANGE=FIRST-LAST` (two client addresses inside the
   network) must be set **identically** for the `openvpn` and the `ovpn-admin` services; the chart key is
   `openvpn.poolRange`. A mismatch is detected and shown, and it blocks the affected restricted users. Empty means the
   default split. Set to cover the whole network there is no fixed range and no allow list, which is allowed.
7. **Optional: the per-user allow list.** A user with a list may reach only the networks on it; a user with no list is
   unrestricted, as before. Before you rely on it, check your data path: on a server running OpenVPN's kernel data path
   the list is **refused** with a message telling you to set `disable-dco`, because source binding on that path was never
   proven. That refusal is deliberate. Turn `disable-dco` on only if you accept the throughput change; nothing sets it
   for you. (Superseded by v0.2.1: the refusal was removed, see the section above.)
8. **Verify the rules are in force.** The watcher syncs them every 30 seconds. In the panel, a restricted user shows an
   applied change with `(access list: N entries)`. In the VPN container the rule script reports its verdict, and a
   refusal names its reason.
9. **Run the self-test after the upgrade:** `docker compose exec ovpn-admin /ovpn-admin --selftest`, then `echo $?`. Exit
   0 means no check failed, 1 means a check found a defect, 2 means the tool could not run its checks. A new
   `address_plan` check names any user whose fixed address is inside the automatic range, as a WARN. `[D] D4`
10. **Helm.** The chart moves to `0.2.0`/`appVersion v0.2.0`, gains `openvpn.poolRange`, and **no longer sets
    `client-to-client`** so a restricted user cannot reach other clients directly. The chart still refuses to render
    without Basic Auth credentials. Its other gaps are unchanged, see `charts/openvpn-admin/README.md`.
11. **Rollback.** Check out your previous tag, rebuild both images with the commands in step 5 and start them again. No
    data format changes in this release, so your ccd files and PKI stay as they are. Two caveats: a user who received an
    allow list has that field in their ccd file, and v0.1.13 ignores it, so that user is unrestricted again; and if you
    moved a fixed address for step 1, the old version hands out the automatic range as one pool again, so the collision
    that motivated the split can come back. Move the address back only if you need to.

## v0.1.12 → v0.1.13

Status: ready to publish. This section is the first one in the file on purpose: the first change in this release breaks old clients, and step 1 is the one to read before you upgrade.

1. **Re-issue the client configs before you upgrade the server.** The server now accepts the AEAD data channel ciphers `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305` and nothing else. `AES-128-CBC` is gone from `setup/openvpn.conf` (it was in `data-ciphers`, and the `cipher` and `data-ciphers-fallback` lines are deleted), and from the Helm chart. A client that pinned CBC stops connecting: a config whose `data-ciphers` list has no AEAD cipher, or one that relies on `data-ciphers-fallback AES-128-CBC` or on a client too old to negotiate a cipher. The server answers it with `AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)` and logs `PUSH: No common cipher between server and client. Server data-ciphers: 'DEFAULT' (AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305), client supported ciphers 'AES-128-CBC'`. Download a new `.ovpn` for each user from the panel (the new template writes the AEAD list and no `cipher` line), or delete the `cipher AES-128-CBC` line and any `data-ciphers-fallback` line from the file you already gave out. What was tested: a client on OpenVPN 2.7.9 that offers only `AES-128-CBC` is refused, while a 2.7.9 client with a v0.1.12 config (`data-ciphers` with the AEAD list plus `cipher AES-128-CBC`) still connects and negotiates `AES-256-GCM`, because OpenVPN 2.5 and newer ignore `cipher` for negotiation. Clients older than 2.5 were not tested.
2. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
3. **Update the checkout** once the `v0.1.13` tag exists: `git fetch --tags && git checkout v0.1.13`. If you build the `openvpn` image from your own edited `setup/openvpn.conf`, apply the same change to it by hand: `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` and no `cipher` or `data-ciphers-fallback` line.
4. **Back up before you upgrade:**
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.13-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.13-*.tar.gz
   ```
5. **Rebuild both images.** `openvpn` changes (`setup/openvpn.conf`) and `ovpn-admin` changes (the embedded client template):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin openvpn
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window.
6. **Custom client template.** If you run your own `client.conf.tpl` (`--templates.clientconf.path`), remove `cipher AES-128-CBC` from it and make sure it has `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`. Your template is not changed by the upgrade.
7. **Verify the data channel cipher.** Connect one client and read the negotiated cipher from the server log, about a second after the connect: `docker compose -p openvpn-master logs openvpn | grep "Data Channel: cipher"`. The line ends in `Data Channel: cipher 'AES-256-GCM', peer-id: 0`. The management interface shows the same: `docker compose -p openvpn-master exec openvpn sh -c 'printf "status 3\n" | nc -w 2 127.0.0.1 8989'`, last column of the `CLIENT_LIST` line.
8. **Helm.** The chart's ConfigMap now sets `cipher AES-256-GCM` instead of `AES-128-CBC`, so a chart deployment also stops accepting CBC-only clients; with no `data-ciphers` line OpenVPN uses its default list, which is the same three AEAD ciphers. The chart's other gaps are unchanged, see `charts/openvpn-admin/README.md`.
9. **Rollback.** Check out your previous tag, rebuild both images with the command in step 5 and start them again. v0.1.12 accepts `AES-128-CBC` again, so the old configs work again. No data format changes in this item.

## What the script does and never does

* Preflight: docker compose, the compose files, required variables, bind-mount sources, a warning when there is no audit mount.
* Requirements: Bash 4.2 or newer, and the `docker compose` plugin v2.22.0 or newer, for the script and for the manual commands in this file. `docker compose version` shows yours. The standalone `docker-compose` (V1) is not supported.
  * **On an older plugin the final step can leave a proxy master down:** the old panel and proxy are removed, and the new ones do not start (`network service:openvpn not found`). Seen on v2.20.3 and v2.21.0; v2.22.0 passed. **Upgrade Compose first.**
  * V1 cannot recreate a container on a current Docker Engine (seen on 29.10.2: `KeyError: 'ContainerConfig'`).
  * From v0.7.5 the script refuses an older plugin, a version it cannot read and a host with V1 only, before any backup or change. The script of v0.7.4 does not refuse an older plugin.
* The address check (fixed addresses inside the automatic range) needs `python3` on the host. Without it the script prints `ovpn-pool: python3 is required` and `WARNING: address check NOT completed`, skips the check and goes on. (That warning suggests `sudo`, which does not help when `python3` is missing.)
* Backup (tar.gz, mode 600, in a mode 700 directory) of `easyrsa_master/`, `ccd_master/` and, when a compose file mounts it, `audit_master/`. These are the names of the shipped file: the script reads the real ones from all the compose files of the run. It prints path, size, entries and sha256. Not in it: `state_master/`, and the sync proxy's nginx file and TLS directory.
* `build --pull` (compose file with `build:`) or `pull` (registry images), then the ordered start (next paragraph), then `GET /ping`.
* It never runs `down`, `down -v`, a volume removal or a delete, and it never rolls back by itself. On a failure it prints the rollback steps with your paths filled in.

Options:

```
--project-dir DIR       compose file and data directories (required)
--compose-file NAME     default docker-compose.yaml; from v0.7.4 give it once per file, in the order the stack was started with
--project-name NAME     default openvpn-master, as in start.sh; it must match your running stack
--target-version VER    default v0.1.3; messages, backup file name and rollback text only
--backup-dir DIR        default <project-dir>/backups
--health-url URL        default http://127.0.0.1:8080/ping
--health-timeout SECS   default 180
--mgmt-timeout SECS     default 180; how long to wait for the OpenVPN management interface
--previous-ref REF      tag or commit you are leaving; fills in the rollback steps
--backup-only           preflight and backup, then stop (nothing is built or started)
--dry-run               print the plan and every command, change nothing
--yes                   no confirmation prompt; without it the real run asks ("Back up and upgrade now? [y/N]") and needs a terminal
```

**Ordered start.** The script runs `up -d --no-deps openvpn`, waits until the management interface answers inside the container (`nc` to `127.0.0.1:8989`, up to `--mgmt-timeout` seconds), and only then runs `up -d --no-deps ovpn-admin`. When the compose files define the sync proxy, that last command is `up -d --no-deps --force-recreate ovpn-admin sync-proxy`: both live in the network namespace of `openvpn` and must join the new one. (The probe holds the connection open for a second: BusyBox `nc` exits on end of input and would otherwise drop the reply.) ovpn-admin connects to that management interface, and on a first start OpenVPN can take ~20s to generate DH parameters before it listens; a single `up -d` starts both at once and the admin retries against a port that is not open yet. If the interface does not answer in time, the script does not start or recreate ovpn-admin or the sync proxy, prints the last 40 openvpn log lines and the rollback steps, and exits non-zero.

The data of a running stack is often root-owned (the openvpn container hands `audit_master/` to the `nobody` user, mode 700). If the backup fails with a permission error, re-run with `sudo`.

## The audit volume (`audit_master/`)

v0.1.1 adds a shared directory, `audit_master/` next to the compose file, mounted at `/etc/openvpn/audit` in the `openvpn` service and at `/mnt/audit` in `ovpn-admin`. The OpenVPN hooks write the connection audit log (`audit.tsv`) there and ovpn-admin reads it to show the exact login history per user.

* `audit_master/` **holds the login history. Deleting it erases the history**, and nothing else rebuilds it.
* The backup includes it, together with `easyrsa_master/` and `ccd_master/`.
* If it is missing, the script creates it with mode 0755 before the backup, so the first start does not leave a surprise root-owned directory. The openvpn container sets its own owner and mode (700) on start.
* The script never edits your compose file. If the compose file has no audit mount (`/etc/openvpn/audit` or `OVPN_AUDIT_PATH`) it prints a warning, and the upgrade goes on: login history will not persist until the v0.1.1 `docker-compose.yaml` is used.
* **From v0.8.0 the file is rotated by default,** at 10 MiB, and only the 5 newest archives (`ovpn-admin-audit.v1.<stamp>Z`, beside it) are kept. Older history is deleted for good. Read [v0.7.5 → v0.8.0](#v075--v080-the-connection-log-is-rotated-by-default) before the first start of v0.8.0. Up to v0.7.5 nothing rotates it.
* **When you move a file away, move it out of this directory.** Names that start with `ovpn-admin-audit.` belong to the product there.

## v0.1.0 → v0.1.1

No database migration. `easyrsa_master/`, `ccd_master/` and `users.db` are untouched; the new data is the new `audit_master/` directory.

1. **Note your current version**: `git describe --tags --always` (or write down the image tags). You need it for a rollback.
2. **Replace the compose file** with the v0.1.1 `docker-compose.yaml`: `git fetch --tags && git checkout v0.1.1` in the existing checkout, or copy the v0.1.1 file next to your data. Registry users: change the two `image:` lines to `ghcr.io/haumanto/ovpn-admin/ovpn-admin:v0.1.1` and `ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.1` (once the release images are published). Re-apply your own edits (network, ports, `OVPN_*` settings). Check that it contains `./audit_master:/etc/openvpn/audit` and `./audit_master:/mnt/audit`.
3. **Set `BASIC_USERNAME`, `BASIC_PASSWORD` and `OVPN_MASTER_TOKEN`** in `.env` next to the compose file (`chmod 600 .env`) or in the environment, if v0.1.0 did not already have them. The compose file refuses to start without them:
   ```
   BASIC_USERNAME=admin
   BASIC_PASSWORD=<a long random password>
   OVPN_MASTER_TOKEN=<output of: openssl rand -hex 32>
   ```
   If you run a slave (`docker-compose-slave.yaml`), it needs the same `OVPN_MASTER_TOKEN`, its own `BASIC_USERNAME` and `BASIC_PASSWORD`, and `OVPN_MASTER_USER` and `OVPN_MASTER_PASSWORD` (the master's Basic Auth user and password). The slave compose file refuses to start unless all five are set.
4. **Preview, then upgrade**:
   ```bash
   scripts/upgrade.sh --project-dir . --dry-run
   scripts/upgrade.sh --project-dir . --previous-ref <your old tag or commit>
   ```
   The dry run prints the plan, the backup file list, any warning, and starts nothing. `--target-version v0.1.1` gives the correct labels for this upgrade. The script's default label is now `v0.1.3`.
5. **Verify**: `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and connect one VPN client. Its `connect` line then shows up in the user's login history. `ls -l audit_master/` should list `audit.tsv`.

Manual equivalent, no script:
```bash
mkdir -p -m 700 backups
mkdir -p audit_master && chmod 0755 audit_master   # only if it does not exist yet
tar -czf backups/pre-v0.1.2-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
sha256sum backups/pre-v0.1.2-*.tar.gz
docker compose -p openvpn-master build --pull   # registry images: docker compose -p openvpn-master pull
docker compose -p openvpn-master up -d --no-deps openvpn
until docker compose -p openvpn-master exec -T openvpn sh -c "(printf 'version\n'; sleep 1; printf 'quit\n') | nc -w 2 127.0.0.1 8989" | grep -q 'OpenVPN Version'; do sleep 2; done   # wait for the management interface
docker compose -p openvpn-master up -d --no-deps ovpn-admin
curl -fsS http://127.0.0.1:8080/ping
```

## v0.1.1 → v0.1.2

Image rebuild, no database migration. The compose files and the volumes do not change. The base image moves from Alpine 3.24 to 3.23, so the OpenVPN package in the images changes from `openvpn-2.7.7-r0` to `openvpn-2.6.20-r0`. Release notes: `RELEASE-v0.1.2.md`. The v0.1.2 tag is published; the steps below apply now.

1. **Note your current version**: `git describe --tags --always` (or write down the image tags). You need it for a rollback.
2. **Keep your compose file.** `docker-compose.yaml` and `docker-compose-slave.yaml` are the same as in v0.1.1. Registry users: change the two `image:` lines to `ghcr.io/haumanto/ovpn-admin/ovpn-admin:v0.1.2` and `ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.2`.
3. **Get the v0.1.2 code**: `git fetch --tags && git checkout v0.1.2` in the existing checkout.
4. **Preview, then upgrade**. The script's default label is `v0.1.3`. For correct labels in this step, pass `--target-version v0.1.2`.
   ```bash
   scripts/upgrade.sh --project-dir . --dry-run
   scripts/upgrade.sh --project-dir . --previous-ref <your v0.1.1 tag or commit>
   ```
   The script runs `build --pull` (or `pull` for registry images), so the Alpine 3.23 base image is fetched. The dry run prints the plan and starts nothing.
5. **Verify**: `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and connect one VPN client. Its `connect` line then shows in the user's login history. `ls -l audit_master/` should list `audit.tsv`.

Manual equivalent, no script (the wait for the management interface is the loop in the v0.1.0 → v0.1.1 section):
```bash
mkdir -p -m 700 backups
tar -czf backups/pre-v0.1.2-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
sha256sum backups/pre-v0.1.2-*.tar.gz
docker compose -p openvpn-master build --pull   # registry images: docker compose -p openvpn-master pull
docker compose -p openvpn-master up -d --no-deps openvpn
# wait for the management interface (loop from the v0.1.0 → v0.1.1 section)
docker compose -p openvpn-master up -d --no-deps ovpn-admin
curl -fsS http://127.0.0.1:8080/ping
```

Not tested for v0.1.2: a real upgrade run (QA used the dry run only), older Docker hosts, and the arm64 build. See `RELEASE-v0.1.2.md`, Known limitations.

## v0.1.2 → v0.1.3

Image rebuild, no database migration. The volumes do not change. The compose files gain one optional variable, `OVPN_IPTABLES_BIN` (default `iptables`). The default OpenVPN image goes back to Alpine 3.24, so the OpenVPN package changes from `openvpn-2.6.20-r0` (v0.1.2) to `openvpn-2.7.7-r0`. Older Docker hosts can build the image on Alpine 3.23 instead. Release notes: `RELEASE-v0.1.3.md`. v0.1.3 is a release candidate. These steps apply once it is published.

1. **Note your current version**: `git describe --tags --always` (or write down the image tags). You need it for a rollback.
2. **Compose files.** `docker-compose.yaml` and `docker-compose-slave.yaml` in v0.1.3 add `OVPN_IPTABLES_BIN: "${OVPN_IPTABLES_BIN:-iptables}"` to the `openvpn` service. Hosts on nf_tables need no change. If you keep a v0.1.2 compose file and need `iptables-legacy`, add that line to the `openvpn` service's `environment`. Registry users: change the two `image:` lines to `ghcr.io/haumanto/ovpn-admin/ovpn-admin:v0.1.3` and `ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.3`.
3. **Get the v0.1.3 code**: `git fetch --tags && git checkout v0.1.3` in the existing checkout.
4. **Older Docker hosts: Alpine 3.23 image.** Build the OpenVPN image on Alpine 3.23 (OpenVPN 2.6.20):
   ```bash
   docker build --build-arg ALPINE_VERSION=3.23 -f Dockerfile.openvpn .
   ```
   QA ran this command on its test host. The compose build and `scripts/upgrade.sh` do not pass the build argument, and the way to make compose use this image on an older host is not tested. On such a host, do not run the `build --pull` steps below until that is settled. See `RELEASE-v0.1.3.md`, Known limitations.
5. **Preview, then upgrade.** For a legacy host, export the backend before the script runs (QA tested this export with `docker compose up`, not through `upgrade.sh`). The script's default label is `v0.1.3`. Pass `--previous-ref` with your v0.1.2 tag or commit.
   ```bash
   export OVPN_IPTABLES_BIN=iptables-legacy   # older hosts only; leave unset otherwise
   scripts/upgrade.sh --project-dir . --dry-run
   scripts/upgrade.sh --project-dir . --previous-ref <your v0.1.2 tag or commit>
   ```
   The dry run prints the plan and starts nothing. The backup is `backups/pre-v0.1.3-<time>.tar.gz`.
6. **Verify**: `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and connect one VPN client. Its `connect` line then shows up in the user's login history. `ls -l audit_master/` should list `audit.tsv`. On a legacy host, check the NAT rule in the legacy table: `docker compose -p openvpn-master exec -T openvpn iptables-legacy -t nat -S POSTROUTING`.

Manual equivalent, no script (the wait for the management interface is the loop in the v0.1.0 → v0.1.1 section):
```bash
mkdir -p -m 700 backups
tar -czf backups/pre-v0.1.3-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
sha256sum backups/pre-v0.1.3-*.tar.gz
docker compose -p openvpn-master build --pull   # registry images: docker compose -p openvpn-master pull
docker compose -p openvpn-master up -d --no-deps openvpn
# wait for the management interface (loop from the v0.1.0 → v0.1.1 section)
docker compose -p openvpn-master up -d --no-deps ovpn-admin
curl -fsS http://127.0.0.1:8080/ping
```

Known limits of this upgrade: a real upgrade run was not done (QA used the dry run only). Older Docker hosts were not tested, and the Alpine 3.23 path is not tested through compose. The arm64 build was not tested. See `RELEASE-v0.1.3.md`, Known limitations.

## v0.1.3 → v0.1.4

Status: release candidate. v0.1.4 is not tagged or published yet. The steps below apply once the images are built from the v0.1.4 checkout. Details: [RELEASE-v0.1.4.md](RELEASE-v0.1.4.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout and the compose file.** Use the v0.1.4 `docker-compose.yaml` (or `docker-compose-slave.yaml` on a slave). It carries the ban and log variables with their defaults. Re-apply your own edits (network, ports, `OVPN_*`, `BASIC_*`, `OVPN_MASTER_TOKEN`).
3. **Rebuild both images.** The ban engine (fail2ban and setup scripts) is in the `openvpn` image. The Banned IPs API and UI are in the `ovpn-admin` image. Use `scripts/upgrade.sh --target-version v0.1.4 --previous-ref <old ref> --project-dir <dir>` (it backs up first and builds with `--pull`), or run `docker compose up -d --build` by hand.
4. **No database migration.** `easyrsa_master/`, `ccd_master/` and `users.db` are not changed. The new state lives in files in the audit volume.
5. **Audit volume gets two new files:**
   * `openvpn.log` (`audit_master/openvpn.log`, or `audit_slave/` on a slave): the connection log the ban engine reads. It is mode 0600, owned by `nobody`. Rotated in the container; see step 8.
   * `bans.tsv`: the list of active bans that the UI shows. Root, mode 0600. It is emptied at every start.
   The backup from `scripts/upgrade.sh` already includes `audit_master/`.
6. **Optional ban settings** (all have defaults; no setting is required): `OVPN_BAN_ENABLED` (`true`), `OVPN_BAN_MAXRETRY` (`3`), `OVPN_BAN_FINDTIME` (`600`), `OVPN_BAN_BANTIME` (`3600`), `OVPN_BAN_IGNOREIP`, `OVPN_BAN_REQUIRED` (`false`), `OVPN_BAN_IPV6_REQUIRED` (`true`), `OVPN_SERVER_PORT` (`1194`). The full table is in [RELEASE-v0.1.4.md](RELEASE-v0.1.4.md#configuration). `OVPN_BAN_IPV6_REQUIRED=false` is the only way to run IPv6 without IPv6 bans, and it prints a warning on every start.
7. **Restarts clear the bans but re-derive recent ones.** At start, the ban rules, the ban chains and `bans.tsv` are emptied. Then the engine re-reads `openvpn.log` and bans again any source that still has `OVPN_BAN_MAXRETRY` failures inside `OVPN_BAN_FINDTIME`. Measured in QA: a restart within the findtime banned the same address again 9 seconds later. After the findtime has passed, nothing is banned.
8. **Log growth:** `openvpn.log` and `fail2ban.log` are rotated past `OVPN_LOG_MAX_BYTES` (10 MiB) and keep `OVPN_LOG_KEEP` (3) copies, checked every `OVPN_LOG_ROTATE_INTERVAL` (60 s). Worst case per log with the defaults: 40 MiB plus one minute of log. `audit.tsv` is not rotated in v0.1.4 (it is from v0.8.0 on).
9. **Check the ban engine after the start:**
   ```bash
   docker compose -p openvpn-master exec -T openvpn fail2ban-client status ovpn-admin
   docker compose -p openvpn-master exec -T openvpn fail2ban-regex /etc/openvpn/audit/openvpn.log /etc/fail2ban/filter.d/ovpn-admin.conf
   ```
   The jail should be running. `fail2ban-regex` should match lines on a log that holds failed logins. `Failregex: 0 total` on such a log means the filter does not fit your OpenVPN version.
10. **IPv4 and IPv6 are both banned, but IPv6 was measured for one client only.** Check your IPv6 setup with `ip6tables` before you rely on it. Use `OVPN_IP6TABLES_BIN` and `OVPN_IPTABLES_BIN` together for legacy backends.
11. **Default allowlist:** `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fe80::/10`. Unique-local IPv6 (`fd00::/8`, including the example compose subnet `fd00:172:20::/64`) is not on the list, so those sources can be banned. `OVPN_BAN_IGNOREIP` replaces the whole default list, so copy the entries you want to keep.

Rollback: as in the Rollback section below, with `--previous-ref` set to the old tag, and keep the audit volume so the login history is kept. A downgrade with the new `openvpn.log` and `bans.tsv` files in place was not tested.

## v0.1.4 → v0.1.5

Status: release candidate. v0.1.5 is not tagged or published yet. The steps below apply once the images are built from the v0.1.5 checkout. Details: [RELEASE-v0.1.5.md](RELEASE-v0.1.5.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout and the compose file.** Use the v0.1.5 `docker-compose.yaml` (or `docker-compose-slave.yaml` on a slave). It adds the seven `OVPN_TELEGRAM_*` variables with their defaults. Re-apply your own edits (network, ports, `OVPN_*`, `BASIC_*`, `OVPN_MASTER_TOKEN`).
3. **Rebuild the images.** The Telegram notifier is in the `openvpn` image, so rebuild it. The `ovpn-admin` image changed only in its version string; rebuild it from the same checkout. Use `scripts/upgrade.sh --target-version v0.1.5 --previous-ref <old ref> --project-dir <dir>` (it backs up first and builds with `--pull`), or run `docker compose up -d --build` by hand.
4. **No database migration.** `easyrsa_master/`, `ccd_master/` and `users.db` are not changed. The v0.1.4 to v0.1.5 diff has no schema or SQL change. No new files appear in the audit volume.
5. **Notifications are off by default.** Nothing is sent after the upgrade until you set `OVPN_TELEGRAM_ENABLED=true`. The variables, all optional until you enable notifications:
   * `OVPN_TELEGRAM_ENABLED` (`false`): `true` turns notifications on. It needs a token and a chat id.
   * `OVPN_TELEGRAM_BOT_TOKEN` (empty): the bot token from BotFather.
   * `OVPN_TELEGRAM_BOT_TOKEN_FILE` (empty): a file whose first line is the token. It wins over `OVPN_TELEGRAM_BOT_TOKEN`. Prefer it: mount it read-only and keep it out of the repository.
   * `OVPN_TELEGRAM_CHAT_ID` (empty): the chat id, or `@channelname`.
   * `OVPN_TELEGRAM_THREAD_ID` (empty): an optional forum topic id.
   * `OVPN_TELEGRAM_API_BASE` (`https://api.telegram.org`): keep it on `https://`.
   * `OVPN_TELEGRAM_ALLOW_HTTP` (`false`): accepts an `http://` base. For local mock tests only.

   Setup steps and the message format are in [RELEASE-v0.1.5.md](RELEASE-v0.1.5.md). The short form is in [README, Health and observability](README.md#health-and-observability).
6. **Verify.** Check the start log: `docker compose -p openvpn-master logs openvpn | grep -i telegram` should print `telegram notifications: disabled` (the default) or `telegram notifications: enabled`. A bad setting prints one `ERROR` line and the VPN still starts. Then run `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and check the ban engine as in the v0.1.4 section.

Known limits of this upgrade: a real upgrade run was not done (QA used a fresh stack with a local mock). The real Telegram API was not called. A downgrade was not tested. Restarts can send messages again for addresses still inside the find time. See `RELEASE-v0.1.5.md`, Known limitations.

## v0.1.5 → v0.1.6

Status: published. v0.1.6 is tagged and released. Details: [RELEASE-v0.1.6.md](RELEASE-v0.1.6.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout and the compose file.** Use the v0.1.6 `docker-compose.yaml` (or `docker-compose-slave.yaml` on a slave). It adds `OVPN_BAN_REPEAT_COUNT` (default `2`). Re-apply your own edits (network, ports, `OVPN_*`, `BASIC_*`, `OVPN_MASTER_TOKEN`, Telegram settings). If you keep your own compose file, you can skip the new variable: the default is the same in the script.
3. **Rebuild both images.** Both changed: the `openvpn` image (ban engine, manual ban watcher, notifier, start script) and the `ovpn-admin` image (API, UI, version). Run `docker compose -p openvpn-master build --pull`, then `up -d --no-deps openvpn`, then `up -d --no-deps ovpn-admin`, as in the manual steps of the upstream section. Or run `docker compose up -d --build`. `scripts/upgrade.sh` takes the same `--target-version`, `--previous-ref` and `--project-dir` options as in v0.1.5. It has not been run for this release.
4. **No database migration.** `easyrsa_master/`, `ccd_master/` and `users.db` are not changed. The v0.1.5 to v0.1.6 diff adds no schema or SQL change. Back up before you upgrade anyway, as always.
5. **Behavior change: repeat bans are on by default.** From v0.1.6 the second ban of an address is permanent. A permanent ban stays until someone unbans it in the UI or the API. Set `OVPN_BAN_REPEAT_COUNT` to change this:
   * `2` (default): the second ban is permanent.
   * a higher number delays permanence; `1` makes every ban permanent (not tested).
   * The history starts empty after the upgrade, so bans made before the upgrade do not count.
6. **Audit volume.** The upgrade adds files to `audit_master/` (`/etc/openvpn/audit` in the container):
   * `ban-history.tsv`: appears at the first ban, not at start. Root-owned, mode `0600`. It keeps the ban counts and the permanent bans. Do not delete it: deleting it forgets the permanent bans and resets the counts.
   * `control/`: created at start, owned by root, mode `0700`. It carries manual ban requests and their results. Old results are removed after 10 minutes.
   * `bans.tsv.boot`: written at start.
   * `bans.tsv.removals`: exists only while a forced unban is pending. A new ban of that address waits until it is gone.
7. **Verify.** Check the start log: `docker compose -p openvpn-master logs openvpn | grep -E "ban control|fail2ban: jail"`. It should print `ban control: watching /etc/openvpn/audit/control` and `fail2ban: jail ovpn-admin running (... repeat-count=2)`. Then run `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and check that the **Banned IPs** tab shows **Ban IP** (master only).

Known limits of this upgrade: no real upgrade run was done. QA used a fresh stack. The real Telegram API was not called. A rollback was not tested. v0.1.5 has no ban history, so after a rollback the permanent bans are not restored. If history is unreadable at start, the ban engine does not start with the default `OVPN_BAN_REQUIRED=false`: the VPN runs without bans. Fix the file and restart. See `RELEASE-v0.1.6.md`, Known limitations.

## v0.1.6 → v0.1.7

Status: published. v0.1.7 is tagged and released. The steps below apply now. Details: [RELEASE-v0.1.7.md](RELEASE-v0.1.7.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout.** Use `git fetch --tags && git checkout v0.1.7`. The compose files (`docker-compose.yaml`, `docker-compose-slave.yaml`) do not change in v0.1.7. Keep your own edits (network, ports, `OVPN_*`, `BASIC_*`, `OVPN_MASTER_TOKEN`, Telegram settings).
3. **Rebuild the `ovpn-admin` image only.** The `openvpn` image has no source change since v0.1.6, so it does not need a rebuild.
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Registry users: once the v0.1.7 images are published, change the `ovpn-admin` `image:` line to `ghcr.io/haumanto/ovpn-admin/ovpn-admin:v0.1.7` and run `docker compose -p openvpn-master pull ovpn-admin` instead of `build`. `scripts/upgrade.sh` can also be used, but it builds both images and was not run for this release.
4. **No database migration.** `easyrsa_master/`, `ccd_master/`, `users.db` and `audit_master/` are not changed by v0.1.7. Back up before you upgrade anyway, as always:
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.7-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.7-*.tar.gz
   ```
5. **The theme defaults to System.** Themes are a browser setting, not a server setting. v0.1.6 had no theme setting, so existing browsers have no stored choice and show System. Each user picks Light or Dark from the theme button in the top bar, and that choice is kept in that browser only.
6. **Verify.** Run `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and check the theme button in the top bar. Hover over it or focus it: its tooltip reads `Theme: System (Light)` or `Theme: System (Dark)`, depending on the device setting.

Known limits of this upgrade: no in-place upgrade from a running v0.1.6 with data was run. QA used a fresh stack. The Helm chart was not re-run; it has only its version changed. Firefox and Safari were not tested. A rollback was not tested. v0.1.6 does not read the browser's theme choice, so a rollback leaves that choice unused. See `RELEASE-v0.1.7.md`, Known limitations.

## v0.1.7 → v0.1.8

Status: published. v0.1.8 is tagged and released. The steps below apply now. Details: [RELEASE-v0.1.8.md](RELEASE-v0.1.8.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout.** Use `git fetch --tags && git checkout v0.1.8`. The compose files (`docker-compose.yaml`, `docker-compose-slave.yaml`) do not change in v0.1.8. Keep your own edits (network, ports, `OVPN_*`, `BASIC_*`, `OVPN_MASTER_TOKEN`, Telegram settings).
3. **Rebuild the `ovpn-admin` image only.** The `openvpn` image has no source change since v0.1.7, so it does not need a rebuild.
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin
   docker compose -p openvpn-master up -d --no-deps ovpn-admin
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Registry users: once the v0.1.8 images are published, change the `ovpn-admin` `image:` line to `ghcr.io/haumanto/ovpn-admin/ovpn-admin:v0.1.8` and run `docker compose -p openvpn-master pull ovpn-admin` instead of `build`.
4. **Nothing to configure.** There is no runtime or config change in v0.1.8. **No database migration.** `easyrsa_master/`, `ccd_master/`, `users.db` and `audit_master/` are not changed by v0.1.8. Back up before you upgrade anyway, as always:
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.8-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.8-*.tar.gz
   ```
5. **Scans run weekly from now on.** The security scan workflow runs every Monday at 03:17 UTC on master, and on every tag and pull request. It runs on GitHub, not on your server, so it does not change a running deployment. Its results are in the repository's Actions and Security tabs. How to read them: [docs/components.md](docs/components.md).
6. **Verify.** Run `curl -fsS http://127.0.0.1:8080/ping`, then log in to the UI with the Basic Auth user.

Helm: the chart moves to version 0.1.8 with `appVersion` v0.1.8, and its default image tags follow `appVersion`. Helm was not re-run for this release. See `charts/openvpn-admin/README.md`.

Known limits of this upgrade: no in-place upgrade from a running v0.1.7 with data was run. QA used a fresh stack. A rollback was not tested. The scan jobs of the security workflow are red on master, on tags and in the weekly run until the prebuilt `openvpn-user` binary is rebuilt. That does not affect the running deployment. See `RELEASE-v0.1.8.md`, Known limitations.

## v0.1.8 → v0.1.9

Status: candidate, not published. The steps below apply once v0.1.9 is tagged and released. Details: [RELEASE-v0.1.9.md](RELEASE-v0.1.9.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout.** Use `git fetch --tags && git checkout v0.1.9`. The compose files (`docker-compose.yaml`, `docker-compose-slave.yaml`) and `setup/` do not change in v0.1.9. Keep your own edits.
3. **Rebuild both images.** Unlike v0.1.8, the `openvpn` image changes in this release: it now carries the `openvpn-user` binary built from vendored source. Rebuild `ovpn-admin` and `openvpn`:
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin openvpn
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window.
   Registry users: once the v0.1.9 images are published, change the `image:` lines to the `:v0.1.9` tags and run `docker compose -p openvpn-master pull` instead of `build`.
4. **No config change, no data migration.** `users.db` has no schema change in v0.1.9 and no migration is added. The start-up steps `db-init` and `db-migrate` still run as before, so the file is not byte-for-byte untouched. Back up before you upgrade:
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.9-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.9-*.tar.gz
   ```
5. **Passwords.** A password over 72 bytes is now refused with a clear message on create, change-password and rotate in ovpn-admin. Passwords set under v0.1.8 keep working after the upgrade. Login still reads only the first 72 bytes of a password.
6. **Do not rotate an Active user.** A valid rotate fails in v0.1.9 (and in v0.1.8). The certificate is revoked and the password row is deleted, so the user cannot connect and shows as Revoked. This is not fixed in v0.1.9. See `RELEASE-v0.1.9.md`, Known limitations.
7. **Helm.** The chart's version fields move to 0.1.9 (`charts/openvpn-admin/Chart.yaml`). No chart template changed in this release. The chart was not deployed in QA.
8. **Verify.** Run `curl -fsS http://127.0.0.1:8080/ping`, then log in to the UI with the Basic Auth user.

Known limits of this upgrade: no in-place upgrade of a running v0.1.8 deployment with live data was run. QA used fresh stacks and databases written by each binary. A rollback was not part of QA. The refusal status codes are 422 (create), 500 (change-password) and 400 (rotate). See `RELEASE-v0.1.9.md`, Known limitations.

## v0.1.9 → v0.1.10

Status: candidate, not published. The steps below apply once v0.1.10 is tagged and released. Details: [RELEASE-v0.1.10.md](RELEASE-v0.1.10.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout** once the `v0.1.10` tag exists: `git fetch --tags && git checkout v0.1.10`. The compose files (`docker-compose.yaml`, `docker-compose-slave.yaml`) and `setup/` do not change in v0.1.10. Keep your own edits.
3. **Rebuild both images.** Both images change: `ovpn-admin` (zlib 1.4-r0 and the Go code) and `openvpn` (zlib 1.4-r0 and the `openvpn-user` binary, which now refuses passwords over 72 bytes):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin openvpn
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window.
   Registry users: once the v0.1.10 images are published, change the `image:` lines to the `:v0.1.10` tags and run `docker compose -p openvpn-master pull` instead of `build`.
4. **No config change, no data migration.** The release adds no flag, no environment variable and no schema change. The start-up steps `db-init` and `db-migrate` still run as before. Back up before you upgrade:
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.10-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.10-*.tar.gz
   ```
5. **Rotate works for active, revoked and expired users.** A rotate answers HTTP 200, revokes the old certificate and gives a new valid certificate with the new password you enter. A failed rotate keeps the old certificate and password. The warning "do not rotate an Active user" from v0.1.9 no longer applies after this upgrade, but see the next step.
6. **Check users that v0.1.9 left Revoked.** A failed rotate under v0.1.9 could leave a user Revoked and locked out. This was not tested on v0.1.10. After the upgrade, check these users in the UI before you rely on them.
7. **Passwords.** A password over 72 bytes is refused on create, change-password and rotate, with HTTP 400 and a clear message. A direct `openvpn-user create` or `change-password` with more than 72 bytes exits 1 and writes nothing. Passwords set under v0.1.9 keep working.
8. **Helm.** The chart's `version` and `appVersion` move to v0.1.10 (`charts/openvpn-admin/Chart.yaml`). No chart template changed in this release.
9. **Verify.** Run `curl -fsS http://127.0.0.1:8080/ping`, then log in to the UI with the Basic Auth user.

Known limits of this upgrade: no in-place upgrade of a running v0.1.9 deployment with live data was run. QA used fresh stacks. A rollback was not tested. arm64 images were not tested. Do not rotate a user on the `kubernetes.secrets` backend until it is tested. See `RELEASE-v0.1.10.md`, Known limitations.

## v0.1.10 → v0.1.11

Status: published. v0.1.11 was tagged and released on 2026-11-22. Details: [RELEASE-v0.1.11.md](RELEASE-v0.1.11.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Set the ban ignore list before you upgrade.** The default no longer has `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fe80::/10`. Add the networks your admins use, for example in your environment or compose file:
   ```bash
   export OVPN_BAN_IGNOREIP="127.0.0.0/8 ::1 172.20.0.0/24 10.0.0.0/8"
   ```
   Entries are IPs or CIDRs separated by single spaces.
3. **Decide about the ban engine.** `OVPN_BAN_REQUIRED` now defaults to `true`: if fail2ban cannot start, the container stops with `ERROR: OVPN_BAN_REQUIRED=true, stopping the container`. If you ran without bans on purpose, set `OVPN_BAN_REQUIRED=false` explicitly.
4. **Update the checkout** once the `v0.1.11` tag exists: `git fetch --tags && git checkout v0.1.11`. `docker-compose.yaml` changes in this release (the sync token is optional, and the ban defaults change). `docker-compose-slave.yaml` does not change. If you keep your own copy of the compose file, merge the changed defaults by hand. Keep your own edits.
5. **Back up before you upgrade:**
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.11-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.11-*.tar.gz
   ```
6. **Rebuild both images.** Both change: `ovpn-admin` (Go code, the 12-character minimum and cost-12 hashes) and `openvpn` (`setup/configure.sh`, the tunnel fence and the ban engine start-up, and `openvpn-user`):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin openvpn
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window. If the container stops at start with `ERROR: fail2ban did not start`, fix fail2ban in the container or set `OVPN_BAN_REQUIRED=false` explicitly, then start again.
7. **Sync is off unless you set a token.** If you run a slave, set `OVPN_MASTER_TOKEN` (`openssl rand -hex 32`) on the master and on the slave. Without it the download endpoints answer 403.
8. **Convert a hand-encrypted `ca.key` if it uses another cipher.** The sync export accepts AES-128, AES-192, AES-256 and DES-EDE3-CBC legacy PEM keys, and PKCS#8. Any other cipher (for example Camellia) answers 500. Convert the key with `openssl pkcs8 -topk8` first.
9. **Update scripts that read the old answers.** Revoke, rotate and delete answer 500 on a server failure, not 200. Change-password on a revoked user answers 400. The rotate failure text is new.
10. **Passwords.** Existing short passwords keep working. New and changed passwords must be at least 12 characters, and at most 72 bytes.
11. **Verify.** Run `curl -fsS http://127.0.0.1:8080/ping`, log in to the UI with the Basic Auth user, and check the CRL gauge with `curl -s -u <user>:<password> http://127.0.0.1:8080/metrics | grep ovpn_crl_expire_days`.
12. **Helm.** The chart's `version` and `appVersion` move to v0.1.11 (`charts/openvpn-admin/Chart.yaml`). No chart template changed. The chart is not hardened to the compose level, see `charts/openvpn-admin/README.md`.

Known limits of this upgrade: QA used fresh stacks, so no in-place upgrade of a running v0.1.10 deployment with live data was run. A rollback was not tested. arm64 images were not tested. The slave was not tested. See `RELEASE-v0.1.11.md`, Known limitations.

## v0.1.11 → v0.1.12

Status: published. v0.1.12 was tagged and released on 2026-11-24. Details: [RELEASE-v0.1.12.md](RELEASE-v0.1.12.md).

1. **Note your current version** (`git describe --tags --always`, or the image tags). You need it for a rollback.
2. **Update the checkout** once the `v0.1.12` tag exists: `git fetch --tags && git checkout v0.1.12`. `docker-compose.yaml` changes in this release (the four failed-login settings below). `docker-compose-slave.yaml` changes too (the same four settings). If you keep your own copy of either file, merge the changed defaults by hand and keep your own edits.
3. **Back up before you upgrade:**
   ```bash
   mkdir -p -m 700 backups
   tar -czf backups/pre-v0.1.12-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
   sha256sum backups/pre-v0.1.12-*.tar.gz
   ```
4. **Rebuild both images.** Both change: `ovpn-admin` (the certificate features, the panel controls, the lock and metrics fixes) and `openvpn` (the re-hash side of the login hook):
   ```bash
   docker compose -p openvpn-master build --pull ovpn-admin openvpn
   docker compose -p openvpn-master up -d --no-deps ovpn-admin openvpn
   curl -fsS http://127.0.0.1:8080/ping
   ```
   Restarting the `openvpn` container drops connected VPN clients. Do this in a quiet window.
5. **Set the certificate notice threshold if you want notices.** `OVPN_NOTIFY_CERT_DAYS` takes a comma-separated list of days, largest first (for example `30,14,7,1`), and the panel notifies Telegram when a client or the server certificate crosses one. Telegram delivery needs `OVPN_TELEGRAM_ENABLED=true` and the bot token and chat id, as before.
6. **Panel controls are new.** Each client now has an expiry badge and a Renew action, and there is a server certificate card with a restart banner. `RELEASE-v0.1.12.md` states plainly that **Disconnect does not end a session in this version**: it sends the request and shows a notice. Do not rely on it.
7. **Helm.** The chart's `version` and `appVersion` move to v0.1.12 (`charts/openvpn-admin/Chart.yaml`). No chart template changed. The chart is not hardened to the compose level, see `charts/openvpn-admin/README.md`.

### Login lock and password re-hash (new in v0.1.12)

1. **Login lock (new in this release).** Five wrong secrets for one account from one address lock that account from that address (429, 15 min, then 1 h, 4 h, 24 h). Both compose files now pass four settings through to the panel: `OVPN_ADMIN_TRUST_PROXY` (default `true`), `OVPN_ADMIN_ALLOW_CIDR` (default empty), `OVPN_AUTH_MAX_FAILURES` (default 5), `OVPN_AUTH_FAIL_WINDOW` (default 15m). Merge them into your own copy of the compose file.
    * **Put the panel behind the TLS reverse proxy and make the proxy overwrite `X-Forwarded-For`** with the address it saw (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`). The panel port is published to `127.0.0.1`, so without `OVPN_ADMIN_TRUST_PROXY=true` every client is the Docker bridge gateway and the lock is one lock for everybody. Set it to `false` only when the panel is exposed without a proxy.
    * **`OVPN_ADMIN_ALLOW_CIDR`** limits who may reach the panel (CIDR list, comma separated, `/32` for one host); other sources get 403. Sources on the list are never locked, so with a list set the lock does not engage.
    * **`/metrics` is counted like every other path** (it was exempt in the earlier candidate). A scraper with the right secret never fails; a source that is locked gets 429 there too, even with the right secret. A scraper inside `OVPN_ADMIN_ALLOW_CIDR` is exempt.
    * **Lift a lock by hand:** `docker compose -p openvpn-master stop ovpn-admin`, delete the entries whose key starts with the address from `state_master/auth-throttle.json` (or delete the file to lift every lock), `docker compose -p openvpn-master start ovpn-admin`. A restart alone does not lift it. Entries of the lock of the earlier candidate (keyed on the address alone) are ignored at start.
    * **Helm:** `ovpnAdmin.trustProxy` (default `false`), `ovpnAdmin.allowCidr`, `ovpnAdmin.authMaxFailures`, `ovpnAdmin.authFailWindow`.
    * Details: README, section "Login lock and source allowlist".
2. **Password re-hash at login.** A VPN login with a hash below bcrypt cost 12 leaves a small spool file (user name, old hash, new hash, never the password) in `users.db.rehash/` next to `users.db`, because the login hook runs as `nobody` and cannot write `users.db`. The panel creates that directory at start (mode 0700, owned by `nobody`) and applies the entries within a few seconds, with a compare-and-set on the old hash (an entry whose row changed meanwhile is dropped), then deletes them; each applied entry is one info line in the panel log (`rehash applied: user=<name> cost 4 -> 12`) and one `auth.rehash` line in the admin audit trail. `users.db` itself stays root-owned. Rebuild **both** images: the hook side is in the `openvpn` image, the applier in the `ovpn-admin` image. A spool entry that is left behind (panel stopped) is applied at the next panel start; deleting the directory loses only the pending re-hashes, the next login of the user makes a new one.

Known limits of this upgrade: no in-place upgrade of a running v0.1.11 deployment with live data was run. A rollback was not tested. arm64 images were not tested. The slave was not tested. The panel's Disconnect button does not end a session. In `docker-compose-slave.yaml` the `openvpn` service does not get `OVPN_TELEGRAM_INCLUDE_ADDRESS`, so a slave always sends the client address and user name in a ban message, and the slave's `ovpn-admin` service gets none of the `OVPN_TELEGRAM_*` settings, so its flood alert sends no Telegram message. Both are fixed in v0.1.13. See `RELEASE-v0.1.12.md`, Limits you need to know.

## upstream → v0.1.x

For deployments started with upstream `./start.sh` (images built locally with `docker compose up -d --build`) or with the upstream registry images.

### Why `docker compose pull` alone is not enough

* Upstream compose files use `ghcr.io/palark/...` images. This fork publishes `ghcr.io/haumanto/ovpn-admin/ovpn-admin` and `ghcr.io/haumanto/ovpn-admin/openvpn`. Pulling the old names gives you the old code; the script refuses to go on while the compose file still names them.
* Local-build compose files (the `start.sh` flow) have `build:` and no registry image: `pull` does nothing, you need `build --pull`. The script picks the right one.
* The compose file requires `BASIC_USERNAME`, `BASIC_PASSWORD` and `OVPN_MASTER_TOKEN` and refuses to start without them.

### Steps

1. **Note your current version**: `git describe --tags --always` (or write down the image tags).
2. **Get the new release next to your data**: `git fetch --tags && git checkout v0.1.1` in the existing checkout, or clone the repo and copy `easyrsa_master/` and `ccd_master/` next to its `docker-compose.yaml`. Registry users: change the two `image:` lines as in the section above. Re-apply your own edits to the new `docker-compose.yaml`. It mounts `./audit_master` (see [the audit volume](#the-audit-volume-audit_master)); keep those two lines.
3. **Set the credentials** `BASIC_USERNAME`, `BASIC_PASSWORD`, `OVPN_MASTER_TOKEN` as in the section above.
4. **Preview, then upgrade**:
   ```bash
   scripts/upgrade.sh --project-dir . --dry-run
   scripts/upgrade.sh --project-dir . --previous-ref <your old tag or commit>
   ```
   `audit_master/` does not exist on an upstream install: the script creates it (mode 0755) before the backup.
5. **Verify**: `curl -fsS http://127.0.0.1:8080/ping`, then log in to the UI with the Basic Auth user.

Manual equivalent, no script:
```bash
mkdir -p -m 700 backups
mkdir -p audit_master && chmod 0755 audit_master
tar -czf backups/pre-v0.1.2-$(date -u +%Y%m%dT%H%M%SZ).tar.gz easyrsa_master ccd_master audit_master
sha256sum backups/pre-v0.1.2-*.tar.gz
docker compose -p openvpn-master build --pull   # registry images: docker compose -p openvpn-master pull
docker compose -p openvpn-master up -d --no-deps openvpn
until docker compose -p openvpn-master exec -T openvpn sh -c "(printf 'version\n'; sleep 1; printf 'quit\n') | nc -w 2 127.0.0.1 8989" | grep -q 'OpenVPN Version'; do sleep 2; done   # wait for the management interface
docker compose -p openvpn-master up -d --no-deps ovpn-admin
curl -fsS http://127.0.0.1:8080/ping
```
Never use `down -v` and never delete `easyrsa_master/` (it holds your CA) or `audit_master/` (it holds the login history).

### Data migration

`easyrsa_master/` and `ccd_master/` are bind mounts and are not touched by the upgrade. On start the openvpn image (`setup/configure.sh`) and ovpn-admin run `openvpn-user db-init`, `db-migrate` and replace `NULL` in the `secret` column of `users.db` with an empty string, so password users created by old versions keep working. Backups are still mandatory: the `users.db` migration is not reversible, a rollback restores the archive.

### Behavior changes that can surprise

* 64-bit only: images are `linux/amd64` and `linux/arm64`, no 32-bit ARM.
* `GET api/user/ccd` answers `400` (invalid name) and `404` (unknown user) instead of `200` with an empty CCD; an invalid body of `POST api/user/ccd/apply` answers `422`.
* Rotate and delete revoke the certificate first. Deleting a user also removes its ccd file.
* The admin port is published as `127.0.0.1:8080`, no longer on all interfaces. Put a TLS reverse proxy in front for remote access. A slave that reaches the master on `172.20.0.1:8080` (`docker-compose-slave.yaml`) cannot use that path any more: put a TLS reverse proxy between them and give the slave the master token.
* The web UI and API need Basic Auth (`/ping` stays open).

## Rollback

`scripts/upgrade.sh` never rolls back by itself. On a failure after the backup it prints the steps for your stack, with your paths filled in.

**The two blocks below also restore the data from the backup. After an upgrade to v0.5.0 or newer, do that only if the data itself is damaged.** If the data is good, keep it, and use the rollback in the section of the version you upgraded to. For v0.7.4 and v0.7.5 on a master that runs the sync proxy, that is the rollback of [v0.7.3 → v0.7.4](#v073--v074-the-script-upgrades-a-sync-proxy-master). For those versions on a master of one compose file, it is the first block below without its `mv` and `tar` lines. For v0.8.0 it is [Back to v0.7.5](#back-to-v075), and to bring back login history alone, [Restore the login history from a backup](#restore-the-login-history-from-a-backup). If you came from v0.4.4 or older, read step 13 of [v0.4.4 → v0.5.0](#v044--v050) first: that archive does not hold the server key.

Before you start:

* **Work in the project directory, in one shell,** with your variables in `.env`: `sudo` drops exported variables.
* **The archive is `backups/pre-<target version>-<timestamp>.tar.gz`.** The target version is the one you upgraded to, as given with `--target-version`: a run to v0.7.5 makes `backups/pre-v0.7.5-<timestamp>.tar.gz`. The last line of the upgrade prints the exact name (`Upgrade to v0.7.5 finished. Backup kept at: ...`), and after a failure the rollback text does (`The backup is: ...`). `backups/` belongs to root: if you no longer have that line, use `sudo ls backups`.
* **`<previous tag or commit>`** is the version you noted before the upgrade.
* **The names `*.failed-upgrade` must be free.** Run `ls -d ./*.failed-upgrade` first. If it prints a name, an earlier rollback left that directory. **Never move into it:** `mv` would put the new directory inside the old one. Use a name that nothing uses yet in the `mv` line, for example `audit_master.failed-upgrade-2`. The same holds for the `mv` lines that the script prints, and for those of the v0.6.0 section.
* The `mv` line needs no `sudo` when you own the project directory. If you do not, put `sudo` in front of each `mv`. Leave out the `audit_master` move if your compose file does not mount it.

**A master started from `docker-compose.yaml` alone:**

```bash
sudo docker compose -p openvpn-master stop
mv easyrsa_master easyrsa_master.failed-upgrade && mv ccd_master ccd_master.failed-upgrade && mv audit_master audit_master.failed-upgrade
sudo tar -xzf backups/pre-<target version>-<timestamp>.tar.gz -C .
git checkout <previous tag or commit>
sudo docker compose -p openvpn-master up -d --build   # registry images: pull, then up -d
curl -fsS http://127.0.0.1:8080/ping                  # it can fail right after the start: repeat it for up to a minute
```

**A master that runs the sync proxy** (name every file the stack was started with, in that order):

```bash
DC=(sudo docker compose -p openvpn-master -f docker-compose.yaml -f docker-compose.sync-proxy.yaml)
"${DC[@]}" stop
mv easyrsa_master easyrsa_master.failed-upgrade && mv ccd_master ccd_master.failed-upgrade && mv audit_master audit_master.failed-upgrade
sudo tar -xzf backups/pre-<target version>-<timestamp>.tar.gz -C .
git checkout <previous tag or commit>
"${DC[@]}" build
"${DC[@]}" up -d --no-build --force-recreate openvpn ovpn-admin sync-proxy
curl -fsS http://127.0.0.1:8080/ping                  # it can fail right after the start: repeat it for up to a minute
```

The last `up` names all three services, because the panel and the proxy live in the network namespace of `openvpn`.

**What a restore undoes:** every change to users, certificates and ccd files since the backup. A user made since then is gone, and a user revoked since then is valid again. The archive does not hold `state_master/`, so that directory stays as it is.

Keep the `*.failed-upgrade` directories until the old version runs and `/ping` answers, then remove them by hand. `audit_master.failed-upgrade` has the login history written after the backup; keep it if you want that history. (Part F of the [by-hand procedure](#by-hand-upgrade-of-a-multi-file-master) names such directories `*.damaged`. The same rule holds.)

**What ran** (card `t_b54a18eb`): each block once, from v0.7.5 back to v0.7.4, typed by a user who is not root. The restored files were the files of the archive, with their modes and owners, `/ping` answered 12 seconds after the first try, and on the proxy master the slave's next sync got `200`. **Not run:** the first block between two versions whose `openvpn` image differs.
