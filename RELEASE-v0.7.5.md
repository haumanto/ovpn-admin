# v0.7.5: the upgrade script needs Compose v2.22.0, and says the truth about its backup

Status: final text for v0.7.5.

This release corrects `scripts/upgrade.sh`, one CI step and the docs. The script now stops on a Docker Compose that would leave your master down, and two of its messages about the backup are right. The panel itself changes only in its version string. There is no new feature.

Words used below: **ran** means somebody ran it and kept the output; **reasoned** means nobody has run it.

## What was wrong

- **An older Compose could take a proxy master down.** The v0.7.4 script accepted any `docker compose` plugin. On v2.20.3 its last step removed the old panel and proxy and could not start the new ones.
- **The v0.7.4 note said that the script takes docker-compose V1, from 1.25 on.** With V1 as it comes, the upgrade fails.
- **The rollback text said that the backup has no `tls-crypt-v2-server.key`.** On a master from v0.5.0 or newer it has one.
- **A resumed root install named the wrong backup.** Its last line gave the archive of the second run, which holds a half-installed PKI. The archive from before the install is the one of the first run.
- **A renamed test could drop out of the non-root CI step,** and the step stayed green. The v0.7.4 note lists this as open.

## What changed

### Compose v2.22.0 or newer

**The script and the manual commands need the `docker compose` plugin v2.22.0 or newer. The standalone `docker-compose` (V1) is not supported.** This replaces the line in the v0.7.4 note that allowed docker-compose 1.25 and newer.

Why: on real Docker the final `up -d` fails on v2.20.3 and v2.21.0, and the panel and the proxy stay down. It works on v2.22.0, v2.23.3, v2.24.7 and v2.40.3. V1, as it comes, fails at the image build, and it refuses the command behind the root flags. On Docker 29.10.2 it cannot recreate a container either. One V1 upgrade did pass, with 1.27.4 on Docker 24.0.9 and BuildKit switched on by hand. V1 is not supported there either.

The script checks this first, before any backup or change. It refuses an older plugin, a version it cannot read, and a host with V1 only:

```
ERROR: this script needs the Docker Compose plugin ('docker compose') v2.22.0 or newer: found 'Docker Compose version v2.20.3'; with an older one the panel and the sync proxy can stay down after the upgrade. The standalone docker-compose (V1) is not supported. Upgrade Compose and re-run. Nothing was changed.
```

The code for V1 is gone from the script.

### Two messages of the script

- **The rollback text** now looks into the archive. If the server key was there before the run, as on every upgrade from v0.5.0 on, it says that the backup holds the same key and that a restore causes no second re-issue. If the key was made after the backup, the old warning stays: do not restore it. In both cases, keep the data as it is unless the data itself is damaged.
- **A resumed root install** now calls its own archive the resume-run archive and says that it holds the half-installed PKI. It tells you to keep the backup of the first run, the only one from before the install.

What goes into a backup has not changed.

### CI

- **The non-root step** in `.github/workflows/test.yaml` now fails, and names the test, when one of its six tests has no `--- PASS` line of its own. A renamed or removed test can no longer pass unseen. The check for `--- SKIP` lines stays.
- **A small limit:** the search is for a fixed string anywhere in a line. A test that prints such a PASS line itself would count. None of the six does.

### The version string

`version` (`main.go:118`) is now `0.7.5`. You see it in `--version`, in `--selftest`, in the sync record on a master (`[caller-release=0.7.5]`) and in the audit webhook's User-Agent, `ovpn-admin-audit/0.7.5`. If your receiver filters on the exact old value, change the filter.

### The docs

- **`UPGRADING.md`** has the Compose floor in its requirements and in the sections for v0.7.4 and v0.7.5. It now says what the runs below proved. The notes on the order of the steps, the archive name, the server key, the backup to keep and the slaves are corrected, and so are four dead links.
- **`docs/components.md`** no longer lists the Helm chart, which was removed in v0.2.1. `docs/ROOT-CA.md` and `UPGRADING.md` cite the right lines of the changed script.
- **`README.md`** gives the Compose floor, the PASS check of the CI step and the state of the by-hand procedure.
- **`docs/hardening/README.md`**: two dead links are fixed.
- **`RELEASE-v0.7.4.md` stays as it was published.** Where its lines on Compose, or its lists of what had not run, differ from this note, this note is right.

## The proof

The upgrades and refusals below ran on x86_64, as root, inside labs with their own Docker 29.10.2.

### Upgrades from v0.7.3 to v0.7.4, with the v0.7.4 script or by hand, on Compose v5.4.0

| What ran | Result |
|---|---|
| The by-hand procedure, parts A to E, once: a proxy master with a compose file outside the project directory, then its slave | Pass. Every check of the procedure passed, and the slave kept syncing |
| A full upgrade with an overlay that moves the PKI | Pass. The archive and the server key came from the moved directory. One slave sync failed, the next got `200` |
| A root install on a proxy master, killed at step 4 of 7, then the same command again | Pass. One root, one renewal of the server certificate |
| A start of `openvpn` that hung | Pass. The script stopped after its 180 seconds, and the printed rollback brought v0.7.3 back |
| A start that waited on a missing root file | Pass. The script said so after about 12 seconds. With the file back, the same command finished |
| A slave on a second host (two Docker daemons on one physical host) | Pass. It synced through the new proxy |

### The changed script

QA tested it at commit `5272470` (card `t_9d9c41a5`). Its sha256 there is `1aba00824291974b9f7d8dc419a80e7421d09a3f12438aa332315c81b3aa8de5`, the same as in this release.

- **Refusals:** with plugin v2.20.3, with v2.21.0 and with V1 only, five runs each. Every run stopped in the preflight. Containers, images, files and git state were the same before and after.
- **Accepted:** the dry run reached the plan on v2.22.0, v2.24.7 and v2.40.3.
- **A full upgrade on v2.22.0,** from v0.7.3 on a proxy master, ended with exit status 0. Panel, proxy and self-test answered.
- **The rollback text** for a key that was there before the run came from a failed run on real Docker. The text for a key made during the run, and all texts of a resumed install, were tested with a stand-in for Docker only.

The commits after `5272470` change the version string, the test that pins it, and docs. The runs above were not repeated after them.

### The tests

- **Upgrade tests** at `5272470`: 97 of 97 pass, with no skip. Three of the four new ones fail on the v0.7.4 script, as they should. The fourth checks that good versions are accepted, which the old script did too.
- **The full Go suite** has no single complete run. The runs at `6c9d5a7`, the commit of the script change, add up to 1,362 top-level tests with a pass, 9 that only skipped and 0 without a result. Three of the 1,362 failed once and passed when repeated: two because of the tester's temporary directory, one probably because of load.
- **The CI step,** run locally: 28 cases with a made-up test log all ended as expected, seven of them on the old step for comparison. With the real tests, as a user that is not root, all six passed.

## Upgrading

**Before you run the v0.7.5 script, check that `docker compose version` says v2.22.0 or newer.** If it is older, upgrade Compose first. If your host has only docker-compose V1, install the plugin first.

The change to the script touches no data and no PKI, and no config changes. From `v0.7.4`, check out `v0.7.5` and run the script. On a master with the sync proxy, start with the dry run:

```bash
sudo scripts/upgrade.sh --project-dir DIR --compose-file docker-compose.yaml --compose-file docker-compose.sync-proxy.yaml --target-version v0.7.5 --dry-run
```

Then run it without `--dry-run`. A master without the proxy uses the same command without `--compose-file`. Slaves are upgraded by hand, after the master.

`UPGRADING.md`, section "v0.7.4 → v0.7.5", has the steps. From v0.7.3, go straight to v0.7.5 with the steps of the section "v0.7.3 → v0.7.4". From an older version, read the notes before this one first.

## Not in this release

- **`linux/arm64`: not run.** Everything above ran on x86_64.
- **Other Docker engines: not run** with the changed script. Its upgrade and its refusals ran on 29.10.2 only.
- **`sudo` from a user who is not root: not run.** The labs ran as root.
- **A CI run on GitHub.** When this note was written nothing had been pushed, so GitHub had not run these commits. That run starts after the push.
- **The step from v0.7.4 to v0.7.5 itself: reasoned, not run.** The full upgrade with the changed script started from v0.7.3.
- **Not run either:** a connected VPN client during an upgrade; part F of the by-hand procedure (rollback and restore); the restore from a backup archive; a killed and resumed root install with the changed script on real Docker; a slave beside the changed script; a slave on another physical machine.
- **One old dead link** stays in `RELEASE-v0.4.2.md`, line 65, because that file is published history.
- **The known limits** in `README.md` stand.
