# WIRING-NOTES

## Card t_0d2b8b7a: the chart had no shared control directory (local only, no push, no tag)

### The defect, as found and as measured

The chart gave the panel no queue to the VPN server. Measured on the chart at `e405bbc`, in two real containers (probe
`probes/shared-control-run.sh before`, panel built from this tree):

- The rendered manifest has no `--state.dir` (`helm template ... | grep -c -- --state.dir` printed `0`).
- The two containers shared `certs`, `ccd` and `audit` only. The watcher ran on `/var/lib/ovpn-admin/control` inside the VPN container.
- **A correction to the card text.** The panel does not answer "no state directory is configured" here. The chart sets
  `OVPN_AUDIT_PATH=/mnt/audit/audit.tsv`, so `banStateBase()` falls back to the audit directory and the panel's queue was
  `/mnt/audit/control`, a path that exists in no container. The real answers, quoted:
  - ban: `HTTP 500 {"status":"error","message":"Could not reach the ban watcher: control directory not found"}`
    (panel log: `open /mnt/audit/control/.tmp-...: no such file or directory`)
  - policy save: `HTTP 422 ... (the VPN server has not published its address plan). Nothing was changed.`
  So a save was refused every time, as the card says, but with 422 or 500, not with the "no state directory" 503 text.
- A second drift found while reading `ovpn-acl.sh`: it publishes `acl-capability` and `address-plan` into `OVPN_ACL_QUEUE_DIR`
  **only if that directory already exists** (`publish_queue`: `[ -d "$QUEUE" ] || return 0`). The chart made the directory and
  exported the variable **after** `ovpn-acl.sh sync --boot`, so the boot-time publication always went nowhere. The panel reads
  both files, so a shared directory alone would still have left it "has not published its address plan" until the first sync.

### What changed (charts/openvpn-admin/ only; no Go, no Python, no setup/ file)

- `templates/_helpers.tpl`: two named templates, `openvpn-admin.stateDir` (`/var/lib/ovpn-admin`) and `openvpn-admin.controlDir`
  (`<stateDir>/control`). One definition; the three users below render from it. No new variable name: the VPN side keeps
  `OVPN_ACL_QUEUE_DIR` (what `ovpn-acl.sh` and `configure.sh` use) and the watcher keeps its first argument.
- `templates/deployment.yaml`:
  - panel args: `--state.dir="/var/lib/ovpn-admin"` (the flag of `bans.go:65`; the panel's queue is then `<state.dir>/control`).
  - new volume `control`, `emptyDir: {}`. **Style note:** the card says the other volumes are claim-or-emptyDir; in this chart
    `certs`, `ccd`, `audit`, `tmp`, `dev-net` are all plain `emptyDir: {}` (there is no claim option), so `control` copies that.
    A queue should not outlive the pod anyway.
  - `volumeMounts` of **both** containers: `control` at `/var/lib/ovpn-admin/control`. Only the queue is shared. The panel's
    other state under `--state.dir` (the login throttle file `auth-throttle.json`, which moves from
    `/var/lib/ovpn-admin/state/` to `/var/lib/ovpn-admin/`) stays in the panel container, as before not persisted.
- `templates/configmap.yaml` (VPN entrypoint): the queue directory is made, set to `0700` and `OVPN_ACL_QUEUE_DIR` exported
  **before** `launch` and `sync --boot` (so the boot-time publication lands in the shared directory); the watcher still starts after
  `sync --boot`, as before, on the same path. The container-local `/var/lib/ovpn-admin/control` literal is gone: the path comes
  from the helper.

### The rendered lines (`sh probes/shared-control-render.sh`, helm in a container, throwaway credentials, exit 0)

```
315:            --state.dir="/var/lib/ovpn-admin"                         panel container args
367:          - name: control                                             panel container volumeMounts
368:            mountPath: /var/lib/ovpn-admin/control
405:        - name: control                                               openvpn container volumeMounts
406:          mountPath: /var/lib/ovpn-admin/control
426:      - name: control                                                 pod volumes
427:        emptyDir: {}
153:    ovpn_watcher_dir='/var/lib/ovpn-admin/control'                    VPN entrypoint
157:      export OVPN_ACL_QUEUE_DIR="$ovpn_watcher_dir"
198:          OVPN_BAN_CONTROL_BANS=false OVPN_ACL_TOOL=/etc/openvpn/setup/ovpn-acl.sh python3 /etc/openvpn/setup/ovpn-ban-control.py "$ovpn_watcher_dir"
distinct paths that start with /var/lib/ovpn-admin:   1 /var/lib/ovpn-admin    3 /var/lib/ovpn-admin/control
```

One path for the queue. `--state.dir` names the parent because the flag means the state directory and the panel appends `control`
itself (`banControlDir()`); it is not a second directory.

### The real container test (`sh probes/shared-control-run.sh after`)

Two containers, one shared volume, the chart's rendered entrypoint, real HTTP to the panel. What it is:

- VPN container: the `openvpn:v0.1.13` product image, capabilities of `deployment.yaml` (drop ALL, add NET_ADMIN NET_RAW MKNOD
  SETGID SETUID), no network, `setup/` of this tree mounted over the image's, RENDERED `entrypoint.sh` and `openvpn.conf`
  run as they are. `openvpn` itself is a sleeping stub (no tun, no PKI), so the container stays up.
- Panel container: `alpine:3.23` (the base of `Dockerfile.ovpn-admin`), default container capabilities, the panel binary
  **built from this tree** (the `v0.1.13` release image has no access list code: `git ls-tree v0.1.13` has no `aclproto.go`), with the
  chart's panel args (`--storage.backend=kubernetes.secrets` and `--mgmt` left out: no cluster, no OpenVPN).
- Volumes `certs`, `ccd`, `audit`, `control` created `0777` root (what the kubelet makes of an emptyDir) and mounted on both sides.

Results, quoted:

```
VPN log:   access list: watcher started for /var/lib/ovpn-admin/control (no ban engine in this chart)
           ovpn-ban-control: watching /var/lib/ovpn-admin/control every 0.5 s (access list only: OVPN_BAN_CONTROL_BANS=false, ...)
panel cmd: ["/app/ovpn-admin","--listen.port=8000","--role=master","--ovpn.network=172.16.200.0/255.255.255.0","--ccd",
            "--ccd.path=/mnt/ccd","--easyrsa.path=/mnt/certs","--state.dir=/var/lib/ovpn-admin"]
ban (same queue, no ban engine in this chart, so a refusal IS the proof the watcher read and answered):
           HTTP 400 {"status":"error","message":"the ban engine is not running"}
           watcher: request 59bd...: ban -> failed
policy save, the chart's rendered openvpn.conf as it is:
           HTTP 422 Access lists cannot be enforced on this server: client-to-client is set. Nothing was changed     (see FINDING below)
policy save, TEST VARIANT (client-to-client removed and disable-dco added in the RENDERED copy only, never in the chart):
           HTTP 200 {"Saved":"yes","Enforcement":"confirmed","Message":"ccd updated successfully"}
           watcher: acl-hold -> ok, acl-sync -> ok, acl-release -> ok
           ccd seen from the VPN container: +ovpn-acl-manifest and alice written by the panel
```

The "before" run (same probe, chart of `e405bbc`) is quoted under "The defect" above.

### FINDING (not fixed here, outside the card): the chart's own `openvpn.conf` still makes every save a 422

With the queue wired, a save no longer fails for lack of a queue; the VPN server now answers honestly:
`client-to-client is set`. `setup/ovpn-acl.sh:351` refuses an access list on a server that has `client-to-client`
(client-to-client traffic never meets the firewall rules), and the chart sets `client-to-client` (and `duplicate-cn`) in
`templates/configmap.yaml`; its README already lists that. Before that line is lifted a save also needs `disable-dco`
(`the data path is not shown to be user space: set disable-dco`, seen in the first run). Removing `client-to-client` stops clients
reaching each other, a behaviour change, so it is a decision for Conductor or Hau, not a wiring fix. **Until it is made, on this chart
a policy save is a clean 422 by design.** Proposed follow-up: a chart value (for example `openvpn.clientToClient`, default as today)
and `disable-dco` when it is off, then a rerun of the probe without `TEST_DISABLE_DCO`.

### Permission proof (`sh probes/shared-control-perm-run.sh after`, from inside both containers)

```
vpn container, uid=0   CapEff 00000000080030c0 (no DAC_OVERRIDE)  dir 0:0 700 /var/lib/ovpn-admin/control (own mount)  list OK, READ OK, WRITE OK (file 0:0 600)
panel container, uid=0 CapEff 00000000a80425fb (default set)       dir 0:0 700 /var/lib/ovpn-admin/control (own mount)  list OK, READ OK, WRITE OK (file 0:0 600)
vpn container, uid=1234   CapEff 0   ls: can't open '/var/lib/ovpn-admin/control': Permission denied   READ DENIED   WRITE DENIED
panel container, uid=1234 CapEff 0   ls: can't open '/var/lib/ovpn-admin/control': Permission denied   READ DENIED   WRITE DENIED
files seen from both sides: drwx------ 0 0 .   acl-capability 0:0 0644   address-plan 0:0 0644
```

- The directory is `0700`, owner `0:0`, and is the same directory on both sides (the files `acl-capability` and `address-plan`
  written by the VPN container are listed by the panel container).
- The panel's user can write a request: the real save above wrote `acl-hold`, `acl-sync` and `acl-release` requests and the ban request,
  and the watcher accepted them (it only reads regular files owned by its own euid, `ovpn-ban-control.py:157`).
- The watcher's user can read the directory and write the answers: it answered all of them. It does this **without**
  `CAP_DAC_OVERRIDE` (dropped by the chart), as the owner of a `0700` directory.
- A third user (1234) cannot list, read or write it, in either container.

**The condition this rests on:** both containers run as the same user (uid 0 here). That is what the chart does today (no
`runAsUser` on either container; the image has no `USER`). The watcher refuses a directory or request file not owned by its own
euid, and without `DAC_OVERRIDE` root cannot read a `0700` directory of another user. If a deployer sets
`podSecurityContext.runAsUser`, it applies to both containers, so they stay the same user, but the `chmod 0700` of the
root-owned emptyDir then fails (not the owner) and the entrypoint prints `ERROR: cannot create ... the access list watcher will
not run`. The chart needs root in the VPN container for NET_ADMIN work anyway, so non-root is not a supported mode today.

### What a real cluster did not prove

No Kubernetes cluster ran this (no `kubectl`, `kind`, `k3d`, `minikube` on this host; `which` for all four found nothing).
Not proved: the kubelet's emptyDir creation and its `fsGroup` handling (a `podSecurityContext.fsGroup` makes the volume
`2777`-style; the watcher's check masks only `0o077`, so it should pass, untested), the pod's real startup order of the two
containers (the panel may start before the watcher; the panel's requests then wait up to `banControlWait` and answer
"did not answer in time"), the released panel image (v0.1.13 has no access list code, so the chart needs a new release before it works
on a cluster), a real OpenVPN process and tun, `--storage.backend=kubernetes.secrets`, and the ban engine under the chart (there is
none). The ban engine of the compose layout is untouched: `setup/` and the Go files are not changed, compose and `configure.sh` use their own
`<state dir>/control` as before.

### Commits

Chart change, probes and these notes: `407f866` on `master` (11 files, +404/-7), on top of `e405bbc`. This line was added by a second
commit that touches only this file.

## Card t_aba998a6: `client-to-client` removed from the chart (D1; local only, no push, no tag)

**Result in one line:** the line is gone and the fence still holds, but **a chart install still refuses every access list with a 422**, now for a
different reason: `the data path is not shown to be user space: set disable-dco`. Removing `client-to-client` alone does not make a chart save work.
Named below under "The second blocker". `disable-dco` was not added to the chart, as the card says.

### The line removed

`charts/openvpn-admin/templates/configmap.yaml`, the line `    client-to-client` (it was line 40, between `keepalive 10 60` and `persist-key`).
One deletion, nothing else in that file. `duplicate-cn` (line 45, now 44) is untouched. `setup/`, `aclproto.go`, `ccd.go`, `main.go`, `frontend/`
are untouched.

### Render proof (`sh probes/c2c-render.sh`, helm in `alpine/helm`, `--set ingress.basicAuth.user=tu --set ingress.basicAuth.password=tp123456`)

```
helm template exit=0 (stderr: 0 bytes)
--- grep -c client-to-client (must be 0), rendered openvpn.conf:            0
--- grep -c client-to-client (whole rendered manifest, comments included):  0
--- grep -c duplicate-cn (must be 1), rendered openvpn.conf:                1
--- helm lint:  [INFO] Chart.yaml: icon is recommended / 1 chart(s) linted, 0 chart(s) failed / helm lint exit=0
```

The rendered `openvpn.conf` (49 lines) runs `keepalive 10 60`, `persist-key`, `persist-tun`, `cipher AES-256-GCM`, `duplicate-cn`, `server 172.16.200.0
255.255.255.0 nopool` and has no `client-to-client`. The chart has no template tests (`charts/openvpn-admin/ci/` holds one values file); no Go test reads
the chart (`grep -ln "charts/" *_test.go` finds none), so nothing of the chart's own broke.

### The fence still holds (`sh probes/c2c-dco-run.sh; sh probes/c2c-fence.sh`)

`setup/ovpn-acl.sh` has no `check` verb; its server check is `check_server` (line 351 is still `reasons.append("client-to-client is set")`), run by every
`sync`, and its verdict is the first line of `acl-capability`. Product image `v0.1.13`, the repo's `setup/`, real `openvpn` running with the RENDERED conf,
each conf judged by `ovpn-acl.sh sync` into a scratch dir:

```
[A] rendered chart conf, unedited      client-to-client lines 0  -> unsupported: the data path is not shown to be user space: set disable-dco          (mentions client-to-client: 0)
[B] rendered conf + client-to-client   client-to-client lines 1  -> unsupported: client-to-client is set; the data path is not shown to be user space: set disable-dco   (mentions: 1)
[C] rendered + disable-dco + client-to-client                    -> unsupported: client-to-client is set                                           (mentions: 1)
[D] rendered + disable-dco                                       -> ok
```

B and C: the script still refuses a synthetic config that sets the line. A: the newly rendered chart config is not refused for that reason. D: with the
DCO reason out of the way, nothing else refuses the chart config (so `client-to-client` was the first of two blockers, not the only one).

### The save with no hand edit (`sh probes/shared-control-run.sh after`, chart rendered fresh, nothing edited)

```
HTTP 422  Content-Type: text/plain; charset=utf-8
Access lists cannot be enforced on this server: the data path is not shown to be user space: set disable-dco. Nothing was changed
ccd directory seen from the VPN container: +ovpn-acl-manifest only (no alice file: nothing was changed)
```

So with no edit a save is still a 422. The queue, watcher and panel work (the same run's ban probe is answered by the watcher). It is the second blocker.

For the record, the same run with exactly one edit, `TEST_DISABLE_DCO=1`, which appends the line `disable-dco` to the rendered copy and removes nothing
(the probe's `grep -v '^client-to-client'` now matches no line, the rendered conf has none):

```
HTTP 200  {"Saved":"yes","Enforcement":"confirmed","Message":"ccd updated successfully"}
watcher: acl-hold -> ok, acl-sync -> ok, acl-release -> ok      ccd: +ovpn-acl-manifest and alice
```

So the only edit a save needs on the chart config is now `disable-dco` (before this card: that plus removing `client-to-client`). This is a test variant, not the product.
Not run with a Kubernetes cluster (none on this host), as in the previous card.

### The second blocker, and the `disable-dco` measurement (`sh probes/c2c-dco-run.sh`)

Setup: the product image `v0.1.13` (OpenVPN 2.7.7, built with DCO), the pod's capabilities (drop ALL, add NET_ADMIN NET_RAW MKNOD SETGID SETUID), the
RENDERED `entrypoint.sh` and `openvpn.conf` unedited, the REAL `openvpn` (no stub), a throwaway PKI made with openssl, on this host (kernel 7.0.0-44, `ovpn`
module loaded, so kernel DCO is available). Measured:

```
openvpn log:  --user specified but lacking CAP_SETPCAP. Cannot retain CAP_NET_ADMIN. Disabling data channel offload
              disable_dco = ENABLED      TUN/TAP device tun0 opened      Initialization Sequence Completed
device:       tun0 ... "tun type tun"   /sys/class/net: eth0 lo tun0   tun0 tun_flags: 0x3001   (a plain user space tun device)
rule script, openvpn running, rendered conf:   acl-capability = unsupported: the data path is not shown to be user space: set disable-dco
same conf, line "dev tun" replaced by "dev tun0" in a scratch copy:   acl-capability = ok
```

**What a chart install does today when the image has DCO:** it refuses every access list, and the refusal is wrong about the data path. In the chart's own pod
OpenVPN switches DCO off by itself (the chart sets `user nobody` and does not grant `SETPCAP`, so OpenVPN cannot keep `CAP_NET_ADMIN` after dropping root and
logs "Disabling data channel offload"), and the real device is a plain `tun0`. The rule script cannot see that: the chart says `dev tun` (no number), the
script's fallback looks for `/sys/class/net/<name>/tun_flags` with `<name>` = `tun`, and no such device ever exists (the device is `tun0`; also that check runs at
`sync --boot`, before OpenVPN creates it). So the fallback can never pass for this conf, and only the literal `disable-dco` option passes it. Verdict: **refused,
and the refusal is conservative and unclear rather than a true statement about this pod**, since DCO is off here for another reason (a capability, not a setting). This
is measured on this host's kernel and OpenVPN 2.7.7 only; a different image (different OpenVPN) or a deployer who adds `SETPCAP` or removes `user nobody`
could get DCO on, and then the refusal would be true. Not measured: a client session or traffic (as D11 says of its own measurement). The decision (add `disable-dco`
to the chart, fix the device-name test in `ovpn-acl.sh`, or leave the refusal as D11 documents) is not made here. Note for whoever decides: D11 says v0.2.0 ships with
the DCO refusal on a normal install, and that is what this measurement shows for the chart too.

### Docs updated

`charts/openvpn-admin/README.md:7` and `docs/hardening/README.md:243` now say the chart sets `duplicate-cn` and no longer sets `client-to-client`. I also made
the same edit in `charts/openvpn-admin/README.md.gotmpl:7`, the template that generates the README (otherwise the next helm-docs run would put the stale sentence back).
Not edited: `RELEASE-v0.1.11.md:105`, a record of that release that was true then.

### Probes and commit

New: `probes/c2c-render.sh`, `probes/c2c-dco-run.sh` (+ `c2c-dco-inner.sh`), `probes/c2c-fence.sh`, `probes/c2c-dco-measure.sh`, `probes/c2c-clean.sh`. All
containers and volumes of this card were removed (`probes/c2c-clean.sh`: no leftovers). Commit: `355d5ea` on `master` (11 files, +229/-4; the chart change itself is one
deletion in `configmap.yaml`), on top of `466af5c`. This line was added by a second commit that touches only this file.
