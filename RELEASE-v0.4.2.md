# ovpn-admin v0.4.2 release notes

**Status: released as `v0.4.2`.** Publishing a release does not upgrade any server; the upgrade step below is yours to run.

**This release makes the re-hash of old password hashes visible.** Until now a password hash below bcrypt cost 12 was either fixed silently on the next login or not fixed at all, and nothing said which. The `hash_cost` check now answers that: **WARN** while the re-hash can still happen, **FAIL** only when it cannot or when a login proved it did not. It also proves the hook can write before a login is needed, records a login that left no re-hash, and sends one message when the spool stops draining.

- **Both images change.** `ovpn-admin` (the check, the route, the notice, the alert) and `openvpn` (the hook's failure report and the standing write test). **Restarting the `openvpn` container ends live VPN sessions.** The upgrade step below is the one that costs downtime.
- **One new environment variable**, `OVPN_SELFTEST_HASH_REMINDER_DAYS` (default `7`), read by both shipped compose files. If you keep your own compose file, add the one line given below.
- **No new flag, no migration.** `users.db` keeps its format; there is no schema change. Three new state files appear under `/var/lib/ovpn-admin/` and none is read by an older version.
- `main.go` `version` is `0.4.2` (was `0.4.1`).

Source tags below: `[C]` = code, by file name. `[M]` = measured on this tree (see Verification). `[S]` = measured on real containers by Stage B of the design's section 8 (see Verification).

## What changed

### The check `[C] hashcost.go`

`hash_cost` used to be PASS or FAIL on the cost of the hashes alone. It now decides by this table, in this order:

| Case | Result |
|---|---|
| A read of `users.db` fails, the scan is not complete, or a stored value is not a complete bcrypt hash | **FAIL**, as before |
| Valid hashes below cost 12, and the spool or report directory of the login hook is not ready for it | **FAIL**: `Not a warning: … so no login can raise these hashes` |
| … and the standing write test failed or is blind | **FAIL**: `the login hook cannot write …` / `cannot prove the re-hash works: the write test … has not reported` |
| … and the hook reported a failed re-hash that is still live | **FAIL**: `the login hook reported a failed re-hash for N of the M accounts …` |
| … and the witness holds a live finding, or cannot see (management interface, log) | **FAIL**: `… show no re-hash` / `cannot prove the re-hash works: …` |
| Valid hashes below cost 12 and none of the above | **WARN**: `A hash is raised after that user's next successful password login` |
| Otherwise | **PASS** |

The cost stays 12. Nothing in this release lowers it, and nothing turns an old FAIL into a WARN except a complete read, a working path, and no reported failure.

`--selftest` still exits 1 on FAIL and 0 on WARN or PASS, so a script that gates on it keeps working.

### What the login hook does now `[C] setup/auth.sh, third_party/openvpn-user/src/rehash_report.go`

When the hook cannot raise a hash it writes a report: which account, why, and when. It reports the two cases that used to vanish: a database it may not write, and a spool entry it could not write. If it can write neither, it says so on its own stdout, which OpenVPN puts in its log, and the panel reads that line (below). The hook never fails a login over this: a user whose password is correct still gets in, with the old hash, and the report is what raises it.

### The standing write test `[C] setup/rehash-probe.sh`

Every 60 seconds, as the user the hooks run as, a probe writes and removes a file in both directories the hook needs. It records the result in `/var/lib/ovpn-admin/rehash-probe.json`. A probe that is older than 5 minutes makes the check FAIL on a database with old hashes: silence is not health.

### The witness `[C] rehash_witness.go`

The panel watches for a login that left no re-hash, from three sources: OpenVPN's management session list, the audit event file, and OpenVPN's log. It keeps what it saw in `/var/lib/ovpn-admin/rehash-witness.json`, so a finding survives a panel restart. A login is only judged while that account still holds the lower hash.

- On a **slave**, a line in OpenVPN's log from before the process start is given up rather than judged, because the slave's `users.db` is replaced by the master's copy every 600 seconds; the check says so.
- On a **master**, a line in the log is judged, including one written before the panel's first read. A line in the oldest rotated file has no time bound and is recorded as `1970-01-01T00:00:01Z`.

### The panel and the route `[C] panelroutes.go`

The same check is at `GET /api/hash-cost` (behind the panel's existing authentication), with the same verdict, the same reason and the accounts it names, and on the command line with `--selftest` (step 4 below shows the call). **The panel page does not show it in this release:** the page has no block for the check, so opening the page tells you nothing about old hashes. Nothing new is exposed to the internet that the panel did not already expose.

### The notice `[C] hashcost_notice.go`

One message when the warning first appears in a day, one when it changes, a reminder every `OVPN_SELFTEST_HASH_REMINDER_DAYS` days (default 7), and one when it clears. It is not a new alarm channel: it goes where the panel's messages already go, and on a slave it is silent (the master owns the notice).

### The fast alert `[C] rehash_fault.go`

The spool failing to drain has always been visible only in `rehash_spool`. Now, when every drain has failed for 5 minutes with no good drain between, one message is sent, and one more when the spool drains again. A single failed drain that recovers in silence sends nothing. A restart that finds the episode open restores it rather than announcing it again.

## Upgrade notes

**This release restarts the `openvpn` container, so live VPN sessions end.** That is the one real cost. Plan it for a quiet moment; clients reconnect on their own with their saved profiles.

1. **Back up first**, as for every release. No data format changes; the backup block of step 4 in [v0.2.1 → v0.3.0](#v021--v030) applies as it is. Use `pre-v0.4.2` in the name.
2. **Update the checkout** once the `v0.4.2` tag exists: `git fetch --tags && git checkout v0.4.2`.
3. **Rebuild both images and recreate both containers:**
   ```bash
   docker compose -p openvpn-master build ovpn-admin openvpn
   docker compose -p openvpn-master up -d
   ```
   `up -d` recreates only what changed; both did.
4. **Check that the panel is up and the check speaks:**
   ```bash
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --version
   docker compose -p openvpn-master exec ovpn-admin /app/ovpn-admin --selftest | grep '^hash_cost'
   ```
   Expect `0.4.2`, and a `hash_cost` line that is PASS, WARN or a FAIL that names its reason. **WARN is the healthy result for an old hash with a working path**; it is not an error.
5. **If you keep your own compose file**, add this under the `ovpn-admin` service's environment, or the reminder falls back to 7 days:
   ```yaml
       environment:
         OVPN_SELFTEST_HASH_REMINDER_DAYS: "${OVPN_SELFTEST_HASH_REMINDER_DAYS:-7}"
   ```

**What to expect right after the upgrade.** On a master, the first check reads OpenVPN's log once from its start. If that log still holds an old line saying a hash could not be raised for an account that still holds that hash, the check reports it at once and stays FAIL until that user logs in. That is by design: the line is evidence of a real failure, and it is cleared only by a successful login.

**The way back** is a rebuild from `v0.4.1`. The older images ignore the new files and read `users.db` as they always did.

## Known limitations

- **A user who only ever logs in through a slave is not covered.** Notices and the panel's verdict come from the master; whether such a user is ever re-hashed on the master is not designed and not measured (the design's O5, kept open by decision D-O4).
- **The log line has no time of its own.** Its time is a lower bound, not the time of the login, and a line in the oldest rotated file is recorded as `1970-01-01T00:00:01Z`.
- **A line cut by a log rotation can be lost** (the design's 7.8, loss b). The hook writes its line in one call, so this is not expected; it was not measured.
- **A forged log line can turn a WARN into a FAIL** for an account that really holds a weak hash. It cannot produce a finding for an account at cost 12 or better, and no byte of the line reaches any output except the account's display name.
- **A restart gives up some logins.** On a slave, a login whose window meets an apply interval is undecided; on both, a login that happened while the panel was down is judged only if the log still holds its line.
- **`rehash_drain` and the new check disagree under `--selftest` by design:** the command line cannot ask the applier, so `rehash_drain` prints WARN ("cannot check") there. It is not judged by this release.
- **One test gap is open:** no test holds the second half of the witness rule "a file time not above zero dates nothing" (`rehash_witness.go:977`). The code path was read and checked by hand; the test is missing.
- **Not measured:** delivery of the notice and of the fast alert to a real Telegram chat (unit-level with a fake sender), `arm64`, and any live host. Stage B ran on `linux/amd64` containers only.

## Verification

Measured on this tree, `linux/amd64`, `golang:1.26-bookworm` (the suite needs `bash` and `sqlite3`):

- **`go vet ./...`** exit 0.
- **`go test -count=1 -timeout 30m ./...`:** `ok ovpn-admin 358.607s`, `ok third_party/qr/gf256 0.049s`, **0 FAIL**, exit 0. Run on this exact tree, after the version line, with `sqlite3` present.
- **Stage B of the design (`SPEC.md` section 8), on real containers:** nine steps, **B1 to B9 PASS** with the exact strings, under the three runner rules as written and with no added wait. Two images built from the tree, `--network none --cap-add NET_ADMIN --device /dev/net/tun`, never `--privileged`.
  - The hard cases (spool and report directory read-only) give **FAIL** at 3 minutes and name `alice (cost 4)`; the healthy tree gives **WARN**; a real login raises the hash to `$2a$12$` and the check turns **PASS**; a refused password stays `$2a$04$` and gives **WARN**, not FAIL.
  - The witness's three blind cases (management interface, write test, log) each give **FAIL** with their own reason, against the same WARN control.
  - The record after a login that cannot be raised holds one finding whose sources are `log` at 3 minutes and `log`, `session` and `event` at 7 minutes.
- **Independent QA, report-only, on the build and its fixes:** `t_0daccf61` PASS-WITH-FINDINGS (two findings, both fixed), `t_11e7f5ce` PASS, `t_282c6161` PASS-WITH-FINDINGS (two findings, both fixed), `t_c4f1e7c7` PASS-WITH-FINDINGS (one test gap, recorded above). The two fixes were proven red before and green after, and 11 of 11 mutations of the compose test failed.
- **Not measured:** the real Telegram API, a built `arm64` image, and any live host.
