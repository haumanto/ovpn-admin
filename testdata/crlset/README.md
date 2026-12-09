# testdata/crlset

Fixtures of `crl_set_check_test.go`, for `setup/crl-set-check.sh` (v0.6.0 item 1, SPEC.md 5.5 / D25).

* `make-fixtures.sh [dir]` makes every `*.pem` here. No private key is kept: a rerun makes the same shapes with new keys, so compare by running
  the suite on the regeneration (`CRLSET_FIXTURES=<dir> go test -run CRLSet ./`), not by diffing bytes.
* `probe-verify-surface.sh` prints what `openssl crl -verify` says and ends with, on the OpenSSL of the environment it runs in.
* `runs/` holds the recorded runs of the suite and of the probe: `host*.txt`, `go-container*.txt` (the repo's Go test container, OpenSSL 3.0),
  `alpine-3.24*.txt` (the shipped base image, `apk add -q bash openssl`). The files named `*-nonroot.txt` are the same suite run as uid 1000
  (the two `no_read_permission` rows run only then: root reads a mode-000 file, and as root they print `SKIP ... NOT RUN under root`).
  `timing-e1f4ee2-plus-deadline.txt` is the measurement the time limit of the script (`CHECK_LIMIT`) was chosen from.
  `red-e1f4ee2.txt` is the new suite run against the script of e1f4ee2 (the red run of the deadline rows; the two new rule 4 rows pass there, because
  the script is right); `finding2-e1f4ee2-mutant.txt` is the rule 4 gap on the verifier's mutant: the suite of e1f4ee2 passes it, a new row
  refuses it. `verdicts-e1f4ee2-vs-new-host.txt` runs the 37 fixture rows of e1f4ee2 on both scripts and compares status and output.
* `mutations/` holds the mutation proof: `run-mutations.sh`, its recorded runs, and `MAPPING.md` (which test caught which variant, and which
  rows were run under which user). It is a list of the variants that were written, not a proof that no other mistake can get through: one
  that is not in the list did get through the first 24 (see MAPPING.md).
* The deadline rows (`TestCRLSetDeadline*`) put a wrapper in place of `openssl` that hangs or is slow, and check the exit status, the one line,
  the elapsed time and that no process is left. Most of them run a copy of the script whose `CHECK_LIMIT` is 3 seconds;
  `TestCRLSetDeadlineShippedLimit` runs the script as it ships and takes two minutes (the mutation runner leaves it out).

Hierarchy: root (EC P-256, `CN=Test Root CA`) signs the issuing certificate (RSA 2048, `CN=Test Issuing CA`). `legacy` is the old self-signed
certificate (same key, same subject as the issuing one). `unrelated` is another CA (RSA, `CN=Unrelated CA`). The imposters carry the issuing
(or the root's) subject and key identifier with another key: an RSA key (`openssl` says "verify failure") and an EC key (it says "wrong public
key type"). Good CRLs run 2026-01-01 to 2099-12-31; the expired ones end 2020-02-01.

| CA files | holds |
|---|---|
| `ca-good.pem` | root, issuing (the pass case; certificate 1 and 2) |
| `ca-good-reversed.pem` | issuing, root |
| `ca-upgraded.pem` | root, issuing, legacy (an upgraded install: three certificates, two keys) |
| `ca-duplicate.pem` | root, issuing, issuing again (one key, not two) |
| `ca-extra-ca.pem` | root, issuing, unrelated (a CA certificate with no CRL: P18 i) |
| `ca-one-key-two-subjects.pem` | root, issuing, the issuing key under another subject |
| `ca-with-leaf.pem` | root, issuing, a client certificate (not a CA) |
| `ca-with-crl.pem` | root, issuing, a CRL (not a certificate) |
| `ca-empty.pem` | zero bytes |
| `ca-stray-text.pem` | a line of text, then root, issuing |
| `ca-damaged.pem` | root, an issuing certificate whose body is damaged |
| `ca-cut.pem` | root, issuing cut off inside the block |
| `ca-nested.pem`, `ca-mismatch.pem` | a second begin line inside a block; an end line that is not the begin line's |
| `ca-many.pem` | root, issuing, 30 more CAs of 30 keys (32 certificates) |

| CRL files | holds | check |
|---|---|---|
| `crl-good.pem` (`-reversed`) | root's CRL, issuing's CRL | pass |
| `crl-root-only.pem` | root's | P18 a |
| `crl-issuing-only.pem` | issuing's | P18 b |
| `crl-unrelated-instead-of-issuing.pem` | root's, unrelated's | P18 c |
| `crl-unrelated-third.pem` | root's, issuing's, unrelated's | P18 d |
| `crl-empty.pem` | zero bytes | P18 e |
| `crl-cut.pem` | root's, issuing's cut off inside the block | P18 f |
| `crl-two-of-one-key.pem` | root's, issuing's, a second issuing CRL (crlnumber 2) | P18 g |
| `crl-expired-issuing.pem`, `crl-expired-root.pem` | one of the two expired | P18 h |
| `crl-good-then-expired-issuing.pem` | root's, issuing's, then the genuine expired issuing CRL (block 2 of `crl-expired-issuing.pem`) | P18 h with a valid CRL of the key already in the file: refused, naming CRL 2 and CRL 3 |
| `crl-expired-then-good-issuing.pem` | root's, the expired issuing CRL, then issuing's: the same two in the other order | the same refusal: position does not decide |
| `crl-imposter-instead-of-issuing.pem` | root's, an imposter (RSA key) with the issuing subject and key identifier | P18 j |
| `crl-imposter-ec-instead-of-issuing.pem` | the same with an EC key | P18 j |
| `crl-imposter-instead-of-root.pem` | an imposter of the root (EC key), issuing's | P18 j |
| `crl-imposter-third.pem` | root's, issuing's, the imposter | P18 j |
| `crl-third-copy.pem` | root's, issuing's, issuing's again | rule 4 |
| `crl-right-key-wrong-name.pem` | root's, a CRL signed by the issuing key under another name | rule 3 (name) |
| `crl-with-cert.pem`, `crl-stray-text.pem`, `crl-damaged.pem`, `crl-nested.pem`, `crl-mismatch.pem` | a certificate in the file; text outside the blocks; a damaged body; the two PEM damages | cannot tell |
| `crl-many.pem`, `crl-many-missing-17.pem` | the 32 CRLs of `ca-many.pem`; the same without the CRL of "Extra CA 17" (certificate 19) | pass; refusal naming certificate 19 |
