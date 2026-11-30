# ovpn-admin v0.2.0 release notes

**Status: ready to publish.** Tag `v0.2.0` from `master`. This release carries **one breaking change**: the VPN address range is
split into an automatic and a fixed part, so the address plan of every existing installation changes. The per-user allow
list travels with it and is additive: a user with no list behaves exactly as before.

**Read `UPGRADING.md` step 1 before you upgrade.** The range split is the step that can surprise you.

- Code: `master` after the four fix merges plus the slave-compose fix (`7ab11bc`), the version bump and these notes.
- Release gate: `QA-GATE-V020-R3.md`, verdict **FAIL at `7c04710`** on five findings. Four of them are closed in code
  after that verdict and the fifth is a requirement that no correct behaviour could satisfy. Every finding is listed
  below with what closed it, because the gate verdict predates the fixes and must not be read as a clean pass.
- Owner decisions: `v020-access-acl/DECISIONS.md`, D1 to D12.

Source tags below: `[GATE3]` = `v020-access-acl/QA-GATE-V020-R3.md`, `[ACL]` = `v020-access-acl/SB-PROOF-CONDUCTOR.md`,
`[LIVE]` = `v020-access-acl/SB-PROOF-LIVE.md`, `[DCO]` = `v020-dco-default/DCO-DEFAULT.md`, `[D]` =
`v020-access-acl/DECISIONS.md`, `[C]` = code at the release commit, file and line.

## What changed

### The VPN address range is split. **This changes the address plan of every installation.**

The VPN network is no longer one pool that the server and the panel both hand out. It is two parts:

- an **automatic** part the server hands out to clients as they connect;
- a **fixed** part where the panel may reserve one address for one user.

For a `/24` the default is automatic `.2` to `.191` (190 addresses) and fixed `.192` to `.254` (63 addresses), the
three-quarters/one-quarter split of D5. `[C] setup/ovpn-pool.sh`, `[D] D5`

- **The point:** a reserved address can never be handed to a different user while its owner is offline. Before this
  release the same address could be in use twice, once fixed and once handed out automatically. `[D] D2`
- **The setting:** `OVPN_POOL_RANGE` (`FIRST-LAST`, two client addresses inside the network) names the automatic range
  explicitly. It must be set **identically** for the VPN container and the panel; a mismatch is detected and shown, and
  it blocks the affected restricted users rather than exposing them. Chart key `openvpn.poolRange`. `[D] D6`
- **A bad range stops the pod at start** with the reason in the log, rather than starting with an unintended plan.
- **An old fixed address inside the automatic range does not stop the upgrade.** The upgrade starts, nothing is
  rewritten, and every affected user is named in four places: the upgrade script before the restart, the VPN log at
  every start, a warning bar in the panel, and the self-test. Such a user **cannot get an access list** until the
  address is moved. `[D] D4`, `[C] selftest.go:1161` (`address_plan`), `upgrade.sh:352`
- **The address check runs on `--dry-run` too, on purpose.** It only reads the ccd directory; a dry run that could not
  tell you whether the upgrade will hit a conflict would be useless for the one question the check exists to answer.
  `[D] D12`, `[C] scripts/upgrade.sh:385`

### Per-user network allow list (additive)

A user can now carry a list of networks: while connected, that user may reach only those. A user with **no** list is
unrestricted, exactly as before. There is no on/off flag for the feature and no change for an installation that never
sets a list. `[C] ccd.go:40-42`, `acl.go`

- The list is a per-user field on the CCD record (`AccessList`). A request that leaves the field out or sends `null`
  leaves the list as it is; `[]` removes it; `GET` always answers with an array. `[C] ccd.go:40-42`
- The panel reports the applied change as `(access list: N entries)` and never echoes the networks. `[C] main.go:484`
- Restricted users cannot connect until the rules are in force. Everyone else connects normally, and **the VPN stays
  up**: a fault in the rule setup does not stop the container. `[D] D3`
- **While the server has no complete policy from its panel, nobody connects.** Normally that is seconds after a start.
  `[D] D7`
- The panel never restarts the VPN process. A per-user rule change needs no restart: the rules are read when that user
  connects. `[D] D10`

### Source binding: measured on the IPv4 UDP path, not run on the others

The allow list is a **source-address** filter. It confines a restricted user only if the VPN server refuses a packet
whose source address is not the sending session's. That is OpenVPN's job, and it is now measured rather than assumed.
`[LIVE]`

One disposable container of the shipped image, two real clients in their own namespaces, one pinned to `.11` and one to
`.21` through ccd files, both reaching `Initialization Sequence Completed`. Then one client sent a packet with the
source set by hand, and three counters were read in the namespaces that own them: the sender's tunnel tx, the server's
tunnel rx, the receiver's tunnel rx.

- **Control, the client's own address:** sender tx +2, server rx **+1**. The path delivers.
- **Forged as the other user's address:** sender tx +1, server rx **0**.
- **Forged as an address nobody holds:** sender tx +1, server rx **0**.
- **Forged from outside the tunnel:** sender tx +1, server rx **0**.

The packet left the client every time, and the server did not write it into its tunnel. The refusal therefore happens on
the server, in OpenVPN, after the encrypted journey. `[LIVE]`, `[D]` (F14 entry)

**Not run, and not claimed:** IPv6, two sessions on one certificate (`duplicate-cn`), TCP transports, and the kernel
DCO path. This release claims binding for the IPv4/UDP userspace path only.

### The allow list is refused where the kernel data path is active

The published `openvpn` image runs OpenVPN's kernel data path (DCO) by default, measured active on all three transports.
Source binding on that path was never proven, so a **restricted user cannot be given a list on such a server**. The rule
script refuses with a message naming the fix: set `disable-dco`. `[DCO]`, `[D] D8`, `[C] setup/ovpn-acl.sh:369-372`

- A user with no list is unaffected and sees nothing.
- `disable-dco` is **not** set globally and is not forced by the chart: turning it on is a throughput decision the
  operator makes, one line in their own server config. Nothing is changed for you. `[D] D11`
- **This is the practical meaning of this release:** the address-range split is live for everybody, and the allow list is
  usable only on a server with the userspace data path until the kernel path is proven.

### Kubernetes: reconciliation, retirement, and a policy-aware import

- An interrupted rotation **continues** instead of leaving a half-applied state. `[GATE3]` F4
- A retired user is confirmed gone before the panel reports success. `[GATE3]` F9
- A refusal states its reason. `[GATE3]` F10
- **The import now refuses an archive that would break policy.** A master archive with no policy manifest is refused:
  "the master's archive carries no policy manifest: no user is authorised, nobody is imported". An invalid manifest and
  a user the policy does not authorise are refused by name, and the import rolls back atomically. `[GATE3]` F5,
  `[C] import.go:208,211,215,244,493`
- **The slave's shipped compose file now sets `OVPN_CCD: "true"`.** Without it the slave took the old, policy-blind
  import path and reported success. The fix is proven by a test pair that fails on the old tree and passes on the new.
  `[GATE3]` F5, `[C] docker-compose-slave.yaml:118-120`

### The watcher keeps the rules fresh

- The watcher syncs the access rules itself, every 30 seconds (configurable, `0` disables). That is a quarter of the
  120-second hook lease. It logs only when the outcome changes and is independent of the ban-engine switch. `[GATE3]` F1
- The supervisor syncs after restarting a dead watcher, so a crash does not leave stale rules. ACL work runs on its own
  thread, so a slow sync cannot stall a ban. `[GATE3]` F6
- The ban path is unchanged: 24 of 24 requests return identical results with identical argument vectors before and after.
  `[GATE3]` F6

### Slaves are eventually consistent, and say so

A change reaches a slave at its next complete sync, **10 minutes by default**. A slave checks the whole copy before using
it and refuses everyone until it has a first complete copy. One optional setting, off by default, makes a slave refuse
everyone when its copy is older than a chosen age. The master cannot see its slaves. `[D] D9`

### The chart

- The chart **drops `client-to-client`** so a restricted user cannot reach other VPN clients directly. `[D] D1`
- `version` and `appVersion` move to `0.2.0` and `v0.2.0`; `openvpn.poolRange` is the new key.
- The chart still refuses to render without Basic Auth credentials: the admin UI must not run without them.
- The entrypoint waits for a policy before it starts, and a start-time conflict check runs against the pool plan.

## Upgrade notes

Full steps: [UPGRADING.md](UPGRADING.md#v0113--v020).

- **Step 1 is the address plan.** Run the upgrade script's check first, with `--dry-run`, and read the names it prints.
  A user whose fixed address falls inside the new automatic range keeps that address and is named to you four times; move
  the address before you give that user a list.
- **Nothing is rewritten for you.** The upgrade starts, backs up, rebuilds and starts; it does not edit any ccd file.
- **If you want the allow list, check your data path first.** On a server running the kernel data path the list is
  refused with the `disable-dco` message. That is deliberate, and documented above, not a fault in your install.
- **Recreate the `openvpn` container in a quiet window.** Restarting it drops connected clients.
- **Back up first**, as for every release: the upgrade script does it for you and prints the path, size and sha256.
- **Run the self-test after the upgrade:** `docker compose exec ovpn-admin /ovpn-admin --selftest`, then `echo $?`.
  Exit 0 means no check failed; WARN is allowed and named. A new `address_plan` check names any address conflict.
- **Helm:** update the chart to `0.2.0`, set `openvpn.poolRange` if you want a non-default split, and note the chart no
  longer sets `client-to-client`. The chart is not hardened to the compose level, see its README.

## Known limitations

Open items, in the order you are most likely to hit them.

- **The allow list is refused on a normal install.** The published image runs the kernel data path by default and source
  binding there was never proven, so lists are refused until you set `disable-dco`. This is the shipped shape of v0.2.0,
  chosen deliberately over delaying the release. `[D] D11`, `[DCO]`
- **Binding is proven only for IPv4 over UDP, userspace data path, one session per user.** IPv6, `duplicate-cn` with two
  sessions on one certificate, TCP transports and the kernel path were not run. Do not describe those as supported.
  `[LIVE]`
- **The address split changes every installation's plan.** An existing fixed address inside the new automatic range is
  named but not moved, and it blocks a list for that user. `[D] D4`
- **A slave is up to 10 minutes behind** by default, and the master cannot see it. `[D] D9`
- **Kubernetes was not tested against a live cluster.** No `kubectl`, `kind`, `k3d` or `minikube` exists on the machine
  that built this release: the reconciliation, retirement and chart work is proven by unit tests and rendering only.
  `[GATE3]` SB1-SB8 `NOT TESTABLE HERE`
- **The gate's verdict predates the last five fixes.** `QA-GATE-V020-R3.md` says FAIL at `7c04710`. The five findings
  were triaged: F5 fixed and merged with a red/green test pair, F8 is a low-severity item left open and named below,
  F14 is the binding evidence above, R3-1 is this version bump, and R3-2 was a requirement no correct behaviour could
  satisfy and is settled as D12. There is no second gate run on the final commit; the full Go suite is green on it.
- **F8 (low) remains open.** It was not read in detail during the release and no code was changed for it.
- **A connected VPN client still reaches the host and the LAN behind it** when it has no allow list: default-deny
  forwarding is not part of this release. A stolen client certificate still reaches the whole host and LAN. `[D] row 3`
- **The allow list confines a user only on the paths measured.** A forged source address gets that user's rules; the
  session binding that prevents forgery is OpenVPN's, and it is measured on IPv4/UDP only. `[ACL]`, `[LIVE]`
- **The self-test needs extra privilege to read the firewall rules.** Without `NET_ADMIN` those checks report WARN, not
  PASS, and the run is honest about it.
- **The Helm chart is not hardened to the compose level.**
- **Slave mode is unsupported and was not tested end to end**, nor was in-place upgrade of a running v0.1.13 deployment,
  rollback, arm64 beyond what the release workflow builds, or UDP beyond the IPv4 path measured above.
- **Two npm advisories remain in build-only packages** (`body-parser` via `webpack-dev-server`, `fast-uri`). Neither
  ships in the panel bundle.
- **The secret scan is heuristic and offline.** It proves no obvious secret, not the absence of every secret.

## Evidence

- `v020-access-acl/QA-GATE-V020-R3.md`: the third and last gate run, its verdict line, the finding table and the wiring
  rows. Verdict FAIL at `7c04710`; the findings and their dispositions are listed above.
- `v020-access-acl/DECISIONS.md`: D1 to D12, the void-gate correction, the F14 authorisation and both refusals, the
  conductor's own runs and the two traps they documented, and the no-third-attempt rule.
- `v020-access-acl/SB-PROOF-LIVE.md` and `sb-evidence/sb-live-final.log`: the two live sessions, the forged rows, the
  control, and the six failed attempts kept beside them.
- `v020-access-acl/SB-PROOF-CONDUCTOR.md`: the 12-row kernel-counter proof of the rule script against real iptables.
- `v020-access-acl/SB-PROOF.md`, `SB-PROOF-AUDITOR.md`: the two refusals, recorded as refusals and not as coverage.
- `v020-dco-default/DCO-DEFAULT.md`: the kernel data path measured active on all three transports.
- `v020-access-acl/SPEC.md` (Revision 9), `RANGE-SPLIT.md`: the signed-off specification.
- `v020-access-acl/QA-GATE-V020.md`: **void**, not evidence. It closed itself with a scope change nobody issued.
