# ovpn-admin v0.2.1 release notes

**Status: ready to publish.** Tag `v0.2.1` from `master`, on top of the `v0.2.0` tag (`acbedb3`). This is a small release: **one behaviour change in the rule script**, a
version bump, the removal of the Helm chart, and the documents that said the opposite.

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
   chart said `dev tun`, so it looked for a device named `tun`, which never exists (the real one is `tun0`), and the check runs at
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

- **run anything on Kubernetes.** The runs used a hand-built server config with the product's options, not a cluster.
- **run SB7** (`duplicate-cn`: two sessions of one user on one fixed address). The kernel path refused the second session outright, before
  any packet existed, with `dco_new_peer: failed to send netlink message: Address in use (-98)`. That refusal is recorded as a result, not as a
  pass of SB7. The case stays open.
- cover other kernels or architectures. One host, one kernel version.
- leave an operator-visible log line for a dropped packet. It does not; the counters were the evidence.

### The same thing proven through the product, not only by measurement

`[SB8]` forged packets at the server. A second run went further and used the shipped Compose files on a fresh install, with no `disable-dco`
and the capability reporting `ok`:

- one real client connected, was given `192.168.100.192`, and its traffic went through `tun0`;
- the **allowed** destination answered: `qa-destination-ok`, and the server's `RETURN` rule counter moved `0 -> 7` packets;
- the **denied** destination timed out twice, and the server's `DROP` rule counter moved `0 -> 7` packets / `420` bytes;
- both probes ran in the **same** session (`Initialization Sequence Completed` once, no reconnect), and the denied destination was proven alive
  by fetching it from the VPN server itself, so the block is the rule and not a dead target.

IPv4 payloads on a `tcp6` listener are proven that way. A later run extended it to **IPv6 payloads**, on both a `tcp6` and a
`udp` listener, each on one DCO session with the denied fixture proven alive from the server:

- `tcp6`: allowed IPv6 destination answered, `OVPN_ACL_OUT6` RETURN moved `0 -> 7` packets / `619` bytes; the denied IPv6
  destination timed out, DROP moved `0 -> 4` packets / `320` bytes.
- `udp`: same pair, RETURN `0 -> 6` packets / `547` bytes, DROP `0 -> 4` packets / `320` bytes.

So the allow list is proven on the **IPv4 and IPv6 payloads** and on **`tcp6` and `udp` listeners**. It is **not** proven for
`tcp`/`tcp4`, `udp4`/`udp6` listeners, IPv6 outer connections, IPv4 payloads on `udp`, or published host-port traffic.
Evidence: `v021-compose-e2e/RESULT.md`, `ADDENDUM-TRAFFIC.md`, and `v021-gaps-redcap/RESULT.md`.

### Version and documents

- `main.go` `version` is `0.2.1`.
- **The Helm chart is removed.** `charts/`, the `chart-test` and `chart-release` workflows, the Dependabot `helm` entry, the `gh-pages`
  chart index and the 15 published `Helm chart` releases are all deleted. Docker Compose is the only supported deployment.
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

- **The measurement is narrow in the ways listed above:** one host, one kernel, one set of shipped images, IPv4 and IPv6 payloads on a
  `tcp6` and a `udp` listener, and not `tcp`/`tcp4`, `udp4`/`udp6`, IPv6 outer connections, or published host-port traffic. No transport
  beyond those should be assumed. Two sessions of one user on one fixed address cannot be measured at all: the kernel refuses the second
  session before any packet exists.
- **Kubernetes is no longer supported at all.** The chart is gone, so nothing is measured or maintained there. A cluster deployment of any
  earlier version is on its own from v0.2.1 on.
- **`duplicate-cn` with two sessions of one user is not measured** on the kernel path (the second session is refused, `Address in use`).
- **Everything else in the v0.2.0 known limitations list is unchanged**, including the address-range split, slave lag and no default-deny
  forwarding for users without a list.

## Evidence

- `v020-access-acl/SB8-KERNEL-PATH.md` and `sb8-evidence/` (13 files, every run kept): the kernel-path measurement.
- `WIRING-NOTES.md`: how the device test could never pass on a shipped config (section "The second blocker").
- The new Go test `aclcheck_test.go`: no data-path reason without `disable-dco` and without a device, and each other reason still refuses on
  its own. It fails on the v0.2.0 script and passes on this one.
- `probes/acl-dco.sh` and `probes/acl-more2.sh` (variant `no-disable-dco`): the same checks against real iptables in a disposable container.
