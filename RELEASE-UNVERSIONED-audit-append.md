# Release note (DRAFT): the connection hooks' event file is proven

**This file has no version in its name on purpose.** The version number, the tag and the release slot are not chosen (open question OQ4 of the design). Rename it `RELEASE-v<version>.md` and replace "Unreleased" below when they are. Nothing in this file was released, tagged, pushed or deployed.

Status: Unreleased. Built on `9e74289` (`master`). Both images change, and ship in one release.

## What changes

- **A standing proof that the connection hooks can append to their event file.** Once a minute the `openvpn` container opens the event file for appending as the hook user, writes no byte into it, writes and removes 4096 bytes beside it, and root records the two answers (`audit-probe.json`, state directory). New command `openvpn-user audit-probe` (the eighth local modification of the vendored tool), new loop `setup/audit-probe.sh`.
- **A new self-test check, `audit_append`**, after `audit_chain`: 15 checks now. PASS or FAIL, no WARN. A missing, cut-short, invalid or 5 minute old record is a FAIL that says "cannot prove".
- **A fast alert** (Telegram, off by default): one message when the fault has lasted 2 minutes (at once when there is no fresh record), one when it has been over for 5 minutes. With Telegram off: one error line in the panel log.
- **A read-only route `GET /api/audit-append`** and **one banner on the users view** while the state is not `ok`. Three sentences of the page no longer name "before v0.1.1" as the only reason for an empty result.
- **A start does not stop for a directory at the event file's path** (`layout_event_file`). A link, or an owner or mode that cannot be set, still stops it.
- No new setting, flag, environment variable or migration. No compose change. Upgrading steps and the mixed cases (a new panel beside an old `openvpn` container is FAIL for good) are in the first section of [UPGRADING.md](UPGRADING.md).

## Known limits (L1 to L17 of the design, in operator words)

1. **A sample, not a watch.** Once a minute. A fault that starts and ends between two runs is never seen; for up to a minute after a fault starts the record says `ok`.
2. **A PASS means the file opened for appending, not that an event was written.** The only trace of a write refused after a good open is the hook's own line `audit: cannot write to` in the `openvpn` container's log.
3. **Space is proven beside the file, not in it.** The FAIL can come before the first lost line; a filesystem with no free inode gives the same FAIL while appends still work (the text says "may").
4. **Space can be gone between two runs.**
5. **One mount is assumed.** A single file mounted into the directory is not covered.
6. **The hook user can spoil its own proof** for a moment. It cannot write the record.
7. **A single fault under 2 minutes sends no message.**
8. **Two paths, one assumption.** The proof opens the path the `openvpn` container is configured with, the panel reads the path it is configured with. Nothing compares them.
9. **An `OVPN_AUDIT_LOG` other than the default does not move the hooks' file, and the proof follows the hooks.** Remove the override. The layout, the ban engine's reader and the older `rehash-probe` still follow it.
10. **With Telegram off nobody is pushed**, and off is the default.
11. **The row and the history dialog carry no mark.** The banner above the list is what says they are old.
12. **Not run by anybody yet** (until the proof run): a link, a FIFO or a socket at the path, a full disk with both trees on one filesystem, a quota, an override with this probe, password authentication off, slave mode, the page.
13. **A full disk can stop the record too.** The loop cuts the record to one byte and the check goes blind at once; where the cut fails too, the last record shows for up to 5 minutes.
14. **A hook can block on a FIFO with no reader.** The probe returns at once and says `enxio`.
15. **The banner is as old as the page load.** Nothing pushes it to a page that is already open.
16. **The file name in the texts is the panel's.** The record holds no path.
17. **A full disk can cost one more event after the space is back.** Measured once on `tmpfs`: the hook's append was cut at the end of the space and the first event after it was appended to the torn line. Accepted as a published limit; the repair (a hook that starts every append on a new line) is a follow-up.

## For the release checklist

- **Run step B11 (a) of the proof run again whenever the `openvpn` package of the image changes.** The proof opens the default path because OpenVPN gives a hook its own set of variables and not its process environment. A package that handed the process environment to its scripts would make the hooks follow an override while the probe tests the default, which is the old false PASS, under an override only. `setup/` holds no `setenv` of `OVPN_AUDIT_LOG` (a test holds that), and no test can hold the other premise.
- The `truncate` of the cut (`[ -f rec ] && [ ! -L rec ] && truncate -s 1 rec`) is busybox's. It was checked in both builds of the `openvpn` image (Alpine 3.24, the default, and the 3.23 pin).
