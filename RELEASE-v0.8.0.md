# v0.8.0: the connection log is rotated by default, and old login history is deleted

Status: final text for v0.8.0, written after the release tests and before the release. It is not a release approval.

The connection log `audit.tsv` no longer grows without limit. The `openvpn` container now rotates it at 10 MiB and keeps the 5 newest archives. The panel reads the live file and the newest archive. **This is on by default, and history older than the kept archives is deleted for good. Read the seven warnings below before you start v0.8.0.**

## What changed

### The rotation

- **When.** The container looks at `audit.tsv` once at the start and then every `OVPN_LOG_ROTATE_INTERVAL` seconds (60). When the file is larger than the limit, it is renamed to `ovpn-admin-audit.v1.<YYYYMMDD>T<hhmmss>Z` (UTC) in the same directory, and a new `audit.tsv` is made. Nothing is copied or emptied.
- **What is deleted.** All archives but the newest 5, in every round.
- **Who does it.** Root only starts the command, `openvpn-user audit-rotate`. The command works as `nobody:nogroup`, the user of the connection hooks. It is a new local patch, the ninth, of the `openvpn-user` in this repository.
- **When it fails,** the VPN and the start go on. The log of the `openvpn` container says `audit rotation: status=<word> errno=<word>` when the failure begins or changes, and then about every hour. The next round tries again.
- **Both roles.** Master and slave do the same, each with its own file.

Two new variables of the `openvpn` service, in both compose files:

| Variable | Default | Valid values |
|---|---|---|
| `OVPN_AUDIT_MAX_BYTES` | `10485760` (10 MiB) | `0` (off), or 4096 to 1099511627776 |
| `OVPN_AUDIT_KEEP` | `5` | 1 to 99, checked also when the rotation is off |

A bad value stops the container at the start and names the variable.

### The panel

- **Login history and last login** come from the live file and the newest archive, at most 2 MiB together, the live file first. No screen changed.
- **A safer reader.** The panel follows no link on the way to these files, and it reads only a regular file with one link. If `audit.tsv` is anything else, the panel shows no history. If the newest archive is, it shows the live file only. The panel log says which.
- **Texts.** Where the check `audit_append` tells you to move a file away, it now says to move it out of the audit directory, because some names in there are reserved.
- **The version** is `0.8.0`. You see it in `--version`, in `--selftest`, in the sync record on a master (`[caller-release=0.8.0]`) and in the audit webhook's User-Agent, `ovpn-admin-audit/0.8.0`. If your receiver filters on the exact old value, change the filter.

### The docs

- `UPGRADING.md` has the section "v0.7.5 → v0.8.0": the warnings, the steps before the first start, the way back, and how to restore history from a backup.
- `docs/hardening/README.md`, step 5: the logrotate recipe is gone. In its place are the settings and every message of the rotation.
- `README.md` has a section "Connection log".

## Seven warnings before the first start

Do this on the master and on every slave. The upgrade script starts the new container by itself, so these steps come before the script. The commands are in `UPGRADING.md`, section "v0.7.5 → v0.8.0".

1. **The rotation is on by default.** History older than 5 archives is deleted for good.
2. **Names of the form `ovpn-admin-audit.v1.<stamp>Z` in the audit directory are reserved.** A file of yours with such a name can be deleted. List these names and move them to a new directory outside the audit directory first, on each role, also when you switch the rotation off. Follow no link and overwrite nothing.
3. **Remove the host rule `/etc/logrotate.d/ovpn-admin-audit` first,** if you installed it. Never run both rotations.
4. **The optional host fail2ban jail on `audit.tsv` is not supported while the rotation is on.** Switch the jail off, or switch the rotation off with `OVPN_AUDIT_MAX_BYTES=0`. Do not widen the jail to a wildcard. The ban engine in the container is not affected. Right after a rotation a ban message can lack the user name; the ban is still made.
5. **The off switch must reach the service.** A compose file from before v0.8.0 does not pass the new variables on: `OVPN_AUDIT_MAX_BYTES=0` in `.env` is then ignored, and the rotation is on. Check what the `openvpn` service will get before any start, by the script or by hand:

   ```bash
   sudo docker compose -p openvpn-master -f docker-compose.yaml config openvpn | grep -E '^ *OVPN_AUDIT_(MAX_BYTES|KEEP):'
   ```

   Use your own project name and all your files. If the first value is missing or is not `"0"`, stop: the rotation is not off. After the start, confirm it: `docker compose -p openvpn-master exec openvpn printenv OVPN_AUDIT_MAX_BYTES` prints `0`, and the log has the line `audit rotation: off`. Never print the whole environment: it holds passwords.
6. **A custom `--audit.path` shows no history across a rotation.** The panel then reads the live file only. A path that runs through a symbolic link now gives an empty history.
7. **Some hosts get no rotation.** Where the kernel, the file system or the seccomp profile refuses a rename that never overwrites, the log says `status=unsupported`, and the file grows as before.

## Upgrading

Take a backup of your own first, and check it. The backup of `scripts/upgrade.sh` is made while the stack runs, does not cover a slave, and does not hold `state_master/`. Then do the steps before the first start, and run the script:

```bash
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.8.0 --dry-run
sudo scripts/upgrade.sh --project-dir DIR --target-version v0.8.0
```

On a master with the sync proxy, add `--compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml` to both. Slaves are upgraded by hand, after the master, each after its own steps. Upgrade both images of a stack together. There is no data migration.

**The way back** to v0.7.5 keeps the data. The old panel shows only what is in `audit.tsv`. The archives stay on disk, and deleted history does not come back.

## Known limits

- **The panel shows one archive.** The others stay on disk without a screen or a download. A user whose last login is older than the newest archive shows no last login.
- **About 60 MiB is a nominal size, not a hard limit.** An archive can be larger than 10 MiB. The first one takes your whole old file.
- **`audit_append` PASS proves neither the rotation, nor how much history is kept, nor that an event is safe on disk.** No check of the self-test covers the rotation. Watch its log lines.
- **No deletion by age and no compression.**
- **A clock that was set back,** or an archive with a date in the future, stops rotation and deletion until the time has passed or the file is moved out. The log says `status=clock`.
- **Nothing is promised for a full disk or a power loss.** Events that the hooks cannot write are lost, as before.

## What was tested

The release tests ran at commit `c1a51f1`. Only this note and `UPGRADING.md` were updated after that, with the results.

**All 16 acceptance criteria of QA passed on real Docker** (29.10.2, Compose v5.4.0, x86_64, in a test lab). QA's result is PASS-WITH-FINDINGS. That is a test result, not a release approval.

- **On a master and on a slave:** the defaults, the rotation at the limit, the deletion, the off switch, what the panel shows, unsafe files in place of the log, and v0.7.5 started again on the data of v0.8.0.
- **On the default image (Alpine 3.24) and on the Alpine 3.23 image:** the rotation, 2,400 events from 8 writers with none lost, a container killed in the middle of the work, and the user that the command works as.
- **Upgrade and way back, on a master:** from v0.7.5 with `scripts/upgrade.sh`, with a log over the limit, with one under it, and with the rotation switched off; back to v0.7.5; and the restore of the login history from the backup of the script.
- **Real VPN clients** logged in before and after rotations. One stayed connected across a rotation, and each of its events was kept once. The 2,400 events above came from the shipped hook script, not from logins.
- **The main test suite,** on Alpine 3.24 with easy-rsa: 1385 tests pass, 1 fails, 40 are skipped. The one that fails is `TestAuditT5_ACommandThatRunsTooLongIsNoanswerTwice`. It is an old fault of the test setup on the Alpine test images: it fails on v0.7.5 too, and it passes on Debian. It is not a fault of this release. On Alpine 3.23 a second test fails, on v0.7.5 too, because that test image has an older easy-rsa than the panel image; with the panel's easy-rsa it passes.
- **The suite of `openvpn-user`,** on Alpine 3.24 and 3.23: 97 pass, none fails, 1 is skipped because it is a helper and not a test.

## Not covered by the release tests

- **`linux/arm64`.** Everything ran on x86_64.
- **An old kernel, an old Docker or an old seccomp profile.** `status=unsupported` was tested only with a made-up seccomp profile that refuses the rename.
- **A real full disk, a real quota, and a power loss.** An earlier test round only used up the inodes of a small file system in memory.
- **A host outside the test lab.** The audit directory was on ext4. Other file systems, such as XFS, btrfs and NFS, were not tried.
- **Some upgrade paths:** a slave from v0.7.5 with the documented commands, a master with the sync proxy, and the by-hand procedure to v0.8.0.
- **The host fail2ban jail across a rename.** The tests checked only that the documents call it unsupported and that the off switch works. It stays unsupported while the rotation is on, and so does a jail that you edited yourself.
- **Client re-hash with real clients, Telegram messages, and the ban engine, across a rotation.**
- **Images from the registry.** The tests used images built from the source. No signature and no SBOM was made or checked.
- **CI does not run the tests of `openvpn-user`,** where the rotation lives. They were run by hand.
