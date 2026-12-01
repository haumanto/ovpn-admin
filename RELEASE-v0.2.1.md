# ovpn-admin v0.2.1 release notes

**Status: release candidate, not published.** Local branch `wt/v021-remove-dco-refusal` on top of the `v0.2.0` tag (`acbedb3`). Nothing here is
tagged, pushed or released; the owner merges and releases. This is a small release: **one behaviour change in the rule script**, a version
bump, and the documents that said the opposite.

**Nothing in this release changes the address plan or any config file.** Upgrading is a version bump. See `UPGRADING.md`.

- Owner decision (2026-12-01): remove the kernel-path refusal of v0.2.0. The proof that made it correct no longer holds; it is replaced by a
  measurement (SB8, below), not by hope.
- Code: `setup/ovpn-acl.sh` loses one clause of `check_server`. Nothing else in that function changed.

Source tags below: `[SB8]` = `v020-access-acl/SB8-KERNEL-PATH.md` (raw logs in `sb8-evidence/`), `[W]` = `WIRING-NOTES.md`, `[C]` = code, file and line.

## What changed

### The allow list is no longer refused because the kernel data path might be active

v0.2.0 shipped a working per-user allow list that no normal install could switch on. The rule script refused every list unless the server
config had `disable-dco`, or the tunnel device named in the `dev` option already existed and was a plain tun device. `[C]` v0.2.0
`setup/ovpn-acl.sh:369-372`. Two separate defects sat behind that refusal:

1. **The fact it rested on changed.** v0.2.0 refused because source binding on the kernel data path (DCO) had never been measured. It has
   now been measured on the shipped image: the kernel path **binds source to session**. Every forged source was dropped at the server while
   the control packet was delivered in the same run, with a counter on the server's wire interface showing the packet arrived encrypted and
   was discarded there, not inside the client. `[SB8]`
2. **The device test could never pass on a shipped config.** It looked up `/sys/class/net/<dev>/tun_flags` with the literal `dev` value. The
   chart says `dev tun`, so it looked for a device named `tun`, which never exists (the real one is `tun0`), and the check runs at
   `sync --boot`, before OpenVPN creates the device. Compose passes `--dev tun0`, so its name worked, but its kernel path is exactly what
   `[SB8]` measured. The clause rejected correct installs. `[W]`

The clause is deleted. Four lines:

```python
if not any(n == "disable-dco" for n, p, s in opts):
    # SB8 proved no kernel path, so DCO must be off: the option, or a tunnel device that is a plain tun device (it has tun_flags).
    if not (dname and "/" not in dname and os.path.exists("/sys/class/net/%s/tun_flags" % dname)):
        reasons.append("the data path is not shown to be user space: set disable-dco")
```

- **What no longer happens:** `acl-capability` no longer says `unsupported: the data path is not shown to be user space: set disable-dco`.
  An install that was refused only for that reason now publishes `ok`.
- **What still refuses, each on its own, unchanged:** `client-to-client` set, `topology subnet` missing, `script-security` below 2, no
  `client-connect` line naming the hook, a `client-config-dir` other than the directory the script reads, the automatic pool differing from
  the address plan, a server that is not `dev tun`, and the other reasons of `check_server`. A new test pins each of them.
- **The panel is unchanged.** `ccd.go` and the panel-side gate are not touched: a server that publishes `unsupported` for any other reason is
  still refused by the panel. The panel's test that shows an arbitrary server reason still uses the old `disable-dco` sentence as a fixture
  string only; it is not an assertion that the script emits it.
- `disable-dco` is still a legal option. A config that has it is accepted exactly as before.

### What the measurement covers, and what it does not

**Do not read this release as "the kernel path is proven for every combination".** `[SB8]` measured:

- **one amd64 host** (kernel 7.0.0-44-generic), **one image** (`ghcr.io/haumanto/ovpn-admin/openvpn:v0.1.13`), the **Docker Compose shape**;
- **UDP and TCP**, **IPv4 and IPv6**, forged sources dropped at the server on the kernel path in each case.

It did **not**:

- **run the chart.** The runs used a hand-built server config with the product's options, not the Helm chart's own start path.
- **run SB7** (`duplicate-cn`: two sessions of one user on one fixed address). The kernel path refused the second session outright, before
  any packet existed, with `dco_new_peer: failed to send netlink message: Address in use (-98)`. That refusal is recorded as a result, not as a
  pass of SB7. The chart sets `duplicate-cn`, so this case is open for the chart.
- cover other kernels or architectures. One host, one kernel version.
- leave an operator-visible log line for a dropped packet. It does not; the counters were the evidence.

### Version and documents

- `main.go` `version` is `0.2.1`. The chart's `version` is `0.2.1` and `appVersion` is `v0.2.1`; the chart README badges follow.
- The chart README (and its `README.md.gotmpl`, so the next `helm-docs` run does not bring the old sentence back) no longer says the access
  list is unusable without `disable-dco`; it states the bounded claim above. The comment in `templates/configmap.yaml` that said the check
  "still requires disable-dco" is rewritten.
- `RELEASE-v0.2.0.md` and `WIRING-NOTES.md` are not edited. They are the record of what was true when written; where they say lists are
  refused without `disable-dco`, this release supersedes them.

## Upgrade notes

Full steps: [UPGRADING.md](UPGRADING.md#v020--v021).

- **A version bump.** No address plan change, no config file change, no data format change. Rebuild and restart as for any release.
- **If you set `disable-dco` only to satisfy the v0.2.0 refusal, you may drop it.** If you set it for throughput or any other reason of
  your own, nothing requires you to remove it. Dropping it changes the data path of the OpenVPN process; that is your decision, not this
  release's.
- **Recreate the `openvpn` container in a quiet window.** Restarting it drops connected clients.

## Known limitations

- **The binding measurement is narrow:** one host, one image, compose shape, UDP and TCP, IPv4 and IPv6. See above.
- **The chart was not run against a live cluster for the kernel path.** Its rendered `openvpn.conf` (no `disable-dco`, `dev tun`, no tunnel
  device present) was run through the real rule script in a disposable container and the script published `ok`; that proves the refusal is
  gone for the chart's config, not that source binding holds on the chart's data path.
- **`duplicate-cn` with two sessions of one user is not measured** on the kernel path (the second session is refused, `Address in use`).
- **Everything else in the v0.2.0 known limitations list is unchanged**, including the address-range split, slave lag, no default-deny
  forwarding for users without a list, and the chart not being hardened to the compose level.

## Evidence

- `v020-access-acl/SB8-KERNEL-PATH.md` and `sb8-evidence/` (13 files, every run kept): the kernel-path measurement.
- `WIRING-NOTES.md`: how the device test failed on the chart config (section "The second blocker").
- The new Go test `aclcheck_test.go`: no data-path reason without `disable-dco` and without a device, and each other reason still refuses on
  its own. It fails on the v0.2.0 script and passes on this one.
- `probes/acl-dco.sh` and `probes/acl-more2.sh` (variant `no-disable-dco`): the same checks against real iptables in a disposable container.
