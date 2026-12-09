# Release note: v0.5.1, one warning at start when an authority in `pki/ca.crt` has no CRL in `pki/crl.pem`

**Status: draft, not tagged, nothing pushed.** The code is `6d03215` on `wt/v051note`. The check came in with `1849d85` and was reworked in `809a6d3` and `ec3d037`; `f2917b4` and `6d03215` change only comments in `setup/configure.sh` (the diff between `f2917b4` and `6d03215` has no non-comment line in that file). QA re-checked `ec3d037` and `f2917b4`. Nobody re-ran QA on `6d03215`. Tags in square brackets point at a source: the legend is the last section.

## What this release does, and what it does not

**It warns. It never refuses, and it never changes the exit status of the start.** At every start of the `openvpn` container, master or slave, the check asks whether `pki/crl.pem` holds a CRL signed by each authority in `pki/ca.crt` that can issue client certificates. If one has none, the start prints one warning line and goes on. `[C setup/configure.sh]`

**This makes a condition visible. It does not close it.** A client of an authority with no CRL in the file cannot be revoked. OpenVPN does not say so loudly: its only trace is one `VERIFY WARNING` line at verb 3, which nobody reads. After this release the start says it once, at a level you do see. The refusal, a start that stops on this condition, belongs to v0.6.0 and is not in the v0.5 line. `[C setup/configure.sh]`

## The two lines the check can print

**1. The warning.** One line on stderr of the start, exactly (the text in the square brackets is the subject of each authority with no CRL; several are joined with `; `):

```
WARNING: pki/crl.pem holds no CRL from the CA in pki/ca.crt: no CRL signed by [CN=QA Root]; the clients that CA signed cannot be revoked while its CRL is absent (OpenVPN only logs a VERIFY WARNING at verb 3). Starting anyway.
```

What it means: nothing is blocked and the start continues. Clients of the named authority cannot be revoked until `pki/crl.pem` holds a CRL signed by that authority's key (the check reads every CRL in the file). `CN=QA Root` is the example from QA's test PKI. `[C setup/configure.sh]` `[Q ec3d037]`

**2. The "did not finish" line.** One line, exactly:

```
WARNING: the CRL/CA check did not finish within 30 seconds, so whether pki/crl.pem covers the CAs in pki/ca.crt is unknown. Starting anyway.
```

What it means: coverage is **unknown**. It is not a verdict and it names no authority. The start continues. `[C setup/configure.sh]` `[Q f2917b4]`

**Silence means the check ran and had nothing to report.** (It is also silent when it cannot tell: see the second list under "Limits".)

## What was measured

By QA on synthetic PKIs in the `openvpn` image, no daemon start, no client connection. Timings are the check's wall-clock time, which the start waits for. They are samples from a shared host, not guarantees.

- **Under heavy load the warning held.** With only the root's CRL missing and 30 busy loops running in the container: 20 of 20 runs named the authority, 0 timed out, 0 were silent (163 to 1,411 ms per run). `[Q ec3d037]`
- **Cost at a normal start.** A stock single-authority master: median 129.5 ms. A clean three-authority bundle: median 378 ms, about 0.4 s. An earlier draft of this check (`809a6d3`, never released) took about 0.8 s (845 ms) for the same bundle. v0.5.0 had no check, and nothing here measures a start without one: the figures are what the check itself takes. A later sample at `f2917b4` gave medians of 114 ms and 268.5 ms. `[Q ec3d037]` `[Q f2917b4]`
- **Ten authorities** (one root, four issuing CAs, five old self-signed CAs): decided in about 1.6 s with the root's CRL missing (1.606 s, named only `CN=QA Root`), 1.155 s when complete and silent. `[Q ec3d037]`
- **The check stops at 30 s and says so.** `crl_ca_match_limit=30` in `setup/configure.sh`. A stalled `openssl` held the caller for 30.15 to 30.20 s, then the "did not finish" line, then the start went on (exit status unchanged). `[C setup/configure.sh]` `[Q ec3d037]`
- **The start itself is unchanged by the check.** With the warning, the "did not finish" line, or silence, the start continued and kept its own exit status (6 of 6 runs, for exit statuses 0 and 42). Refusals that already existed, such as a slave with no `pki/crl.pem`, are unchanged. `[Q ec3d037]` `[Q f2917b4]`

## Limits

**Two limits of the check itself:**

- **A helper that detaches itself from the check's process group survives the check's cleanup.** The check kills the group; a child that calls `setsid` (or otherwise leaves the group) is outside it, and the check neither counts nor bounds what leaves. QA saw 3 survivors after 3 calls with a synthetic helper that leaves one child per call, and 6 with one that leaves two per call. Those are observations of a test helper, not a bound. Real `openssl` did not do this in QA's runs. `[C setup/configure.sh]` `[Q f2917b4]`
- **A bundle large enough to exceed 30 s ends in the "did not finish" line, not in a verdict.** On QA's image and host, a bundle of 200 authorities with the root's CRL missing finished in 26.150 s and warned; 300 took 30.201 s and printed the "did not finish" line. That is where QA's sweep happened to stop, not a cutoff of the product. A process in uninterruptible sleep cannot be killed by anything, and the code does not claim to. `[Q ec3d037]` `[C setup/configure.sh]`

**A stalled cleanup can leave one temporary directory behind.** After a timeout the check removes what the job left in a second job given a grace of at most 1 second, and then kills it. If that `rm` stalls too, the start waited 31.1 s (31.103 s and 31.324 s in QA's two runs), and one directory `crl-ca-check.<pid>.XXXXXX` stayed in `${TMPDIR:-/tmp}`. The start is not refused for it, and the directory holds public files only. `[C setup/configure.sh]` `[Q f2917b4]`

**When the check is silent although it has not decided anything:** it is silent when `pki/ca.crt` or `pki/crl.pem` is missing or empty; when `openssl`, `awk` or `mktemp` is not in the image; when `pki/crl.pem` holds no CRL that parses; when a certificate or CRL does not parse; and when `openssl` gives an answer that is neither a verification nor a failure for an authority. The reason is the code's own rule: a warning that is wrong on a healthy server is worse than none. In QA's synthetic tests a helper that answered a false `verify failure` could produce one false warning; stock `openssl` was not shown to do this. `[C setup/configure.sh]` `[Q ec3d037]`

## Upgrade notes

**There are no upgrade steps.** Nothing to do, nothing to reconfigure, no client config changes, no change to the PKI, the server key, the compose files or any setting. A client keeps its file.

The check is part of `setup/configure.sh`, which `Dockerfile.openvpn` copies into the `openvpn` image. You get it the way you get any release, with that image and a restart of that container, and a restart ends live VPN sessions as it always does. `[C Dockerfile.openvpn]`

If you see the warning after the restart: nothing was blocked and nothing changed for your users. Treat clients of the named authority as not revocable until its CRL is in `pki/crl.pem`. This note gives no procedure for producing that CRL.

## What this release does NOT do

- **It does not fix the missing-CRL condition.** It reports it. A server that had no CRL for an authority before this release has none after it.
- **It does not refuse the start on that condition.** That is v0.6.0.
- **It does not do the offline root work.** Nothing here changes how a root authority is kept or how its CRL is made.

## Legend of tags

| Tag | Source | Where |
|---|---|---|
| `[C file]` | the code and its comments at `6d03215` | this repository |
| `[Q ec3d037]` | QA re-check of `ec3d037` (card `t_d71c0303`): load, cost, ten authorities, bundle sweep, limits | `/home/hermes/projects/ovpn-admin-v060verify2/warn2/RECHECK-ec3d037.md` |
| `[Q f2917b4]` | QA re-check of `f2917b4` (card `t_069b0751`): the timeout line, the survivors, the cleanup | `/home/hermes/projects/ovpn-admin-v060verify2/warn2/RECHECK-f2917b4.md` |
