# Mutation record for setup/crl-set-check.sh

`run-mutations.sh <test binary>` changes ONE line of the script (a literal replacement, checked to differ), runs the `CRLSet` suite, records the
failing tests, and restores the script. **34 variants, listed in the table below, were run; the suite caught all 34 on each recorded run.**

This is a list of the variants that were written. It is not a measure of how many wrong implementations the suite catches, and it has been
wrong before: the first 24 variants (M1 to M5) were all caught, and an independent Rule 4 mutant written afterwards by the verifier
(`QA-v060.md`, Commit A, item 3: an expired CRL of a key is ignored once a signed CRL of that key has been counted) was **not** in the list and
got through. It is now M4c, and it is caught by one row, `h_expired_issuing_crl_after_the_valid_one_of_the_same_key` (the other two Rule 4
variants added with it, M4d and M4e, are caught too). Variants M6a to M6g are for the deadline of the check (CHECK_LIMIT).

Recorded runs (`../runs/`, same 34 variants each; `-test.skip DeadlineShippedLimit`, because that one row takes two minutes and the cheap row
`TestCRLSetDeadlineLimitIsPinned` stands in for it here, see M6b):

* `run-host.txt`: host, OpenSSL 3.5.5, bash 5.3.9, **not root**. Baseline 85 subtests passed, 0 skipped.
* `run-go-container.txt`: the repo's Go test container, OpenSSL 3.0.22, bash 5.2.15, **root**. Baseline 83 subtests passed, 2 skipped.
* `run-alpine-3.24.txt`: the shipped base image, OpenSSL 3.5.10, bash 5.3.9, **root**. Baseline 83 subtests passed, 2 skipped.

**Two rows are not run under root.** `k_crl_file_no_read_permission` and `k_ca_file_no_read_permission` need a file that its reader cannot read,
and root reads a mode-000 file. Since this revision the rows are always instantiated, and under root they report `SKIP ... NOT RUN under root`
(the "skipped: 2" above). They ran, and passed, in the host run and in the two non-root runs of the whole suite
(`../runs/go-container-nonroot.txt`, `../runs/alpine-3.24-nonroot.txt`, uid 1000 and `nobody`). In the root runs of this table they are **not
run, reasoned only**. No variant in the table depends on them. (The record of e1f4ee2 called them "skips when root" while the suite did not
instantiate them at all: 70 passes and no skip, not 72.)

After each run the script is restored from a copy; the run works in a scratch copy of `setup/` and `testdata/crlset/`, and the script of the
repository is byte-identical afterwards (`cmp`, in the report of the card).

| id | rule | the one-line break | caught by (first subtests; the full list is in the run files) |
|---|---|---|---|
| M1a | 1 | a certificate that is not a CA is accepted | `ca_file_certificate_that_is_not_a_ca` |
| M1b | 1 | a CA-file block is not turned away by its label | `ca_file_block_that_is_a_crl` |
| M1c | 1 | openssl failing on a certificate is not a refusal | `ca_block_that_does_not_parse` |
| M1d | 1 | openssl ending with an unexpected status on a certificate is not a refusal | `l_openssl_stub_ends_3`, `l_openssl_stub_killed_by_a_signal` |
| M1e | 1 | text outside the PEM blocks is tolerated | `ca_file_with_text_outside_pem_blocks`, `crl_file_with_text_outside_pem_blocks` |
| M2a | 2 | an empty CRL file is not refused | `e_empty_crl_file` |
| M2b | 2 | a CRL-file block is not turned away by its label | `crl_file_block_that_is_a_certificate` |
| M2c | 2 | a CRL block that does not parse is not a refusal | `crl_block_that_does_not_parse` |
| M2d | 2 | a cut-off PEM block is not noticed | `f_crl_file_cut_off_inside_a_pem_block`, `ca_file_cut_off_inside_a_pem_block` |
| M3a | 3 | **the signature is not verified**: issuer name alone counts as signed | `j_imposter_in_place_of_issuing_same_kind_of_key`, `..._other_kind_of_key`, `j_imposter_in_place_of_root`, `j_imposter_as_a_third_crl` and 6 more (10) |
| M3b | 3 | **the signature verdict is read from the exit status alone** | OpenSSL 3.0.22: the three `j_imposter_*` rows whose imposter has a key of the same kind as the real one, and 4 openssl-wrapper rows (7). OpenSSL 3.5.5: only 3 wrapper rows (3), because 3.5 ends 1 on a bad signature |
| M3c | 3 | the issuer name is not compared with the subject of the key | 33 rows, from `control_two_crls_one_per_key` on |
| M3d | 3 | the date is not checked | `h_expired_issuing_crl`, `h_expired_root_crl`, `environment_cannot_admit_an_expired_crl` |
| M3e | 3 | the date comparison turned round | 30 rows, the controls first |
| M3f | 3 | every certificate is its own key | `one_key_two_subjects` only (see below) |
| M3g | 3 | certificates of one key may have different subjects | `one_key_two_subjects` |
| M3h | 3 | a key with no CRL is not refused | `a_root_crl_only`, `b_issuing_crl_only`, `c_...`, `i_...`, the `j_imposter_*` rows (12) |
| M3i | 3 | the loop over the keys stops after the first | 16 rows, including `a_root_crl_only`, `g_two_crls_of_one_key` |
| M4a | 4 | a CRL signed by none of the keys is not refused | `d_unrelated_crl_as_a_third`, `j_imposter_as_a_third_crl` |
| M4b | 4 | a second CRL of one key is not refused | `g_two_crls_of_one_key`, `third_copy_of_one_of_the_two_crls`, both `h_expired_issuing_crl_*_the_valid_one_of_the_same_key` rows (4) |
| M4c | 4 | **the verifier's mutant**: an expired CRL of a key is ignored once a signed CRL of that key has been counted | `h_expired_issuing_crl_after_the_valid_one_of_the_same_key` only (1) |
| M4d | 4 | an expired CRL is never counted as a CRL of its key, so it is never a second one | `h_expired_issuing_crl`, `h_expired_root_crl`, both `h_expired_issuing_crl_*_the_valid_one_of_the_same_key` rows, `environment_cannot_admit_an_expired_crl` (5) |
| M4e | 4 | an expired CRL of a key is ignored unless it is the last CRL of the file: position decides, the other way round from M4c | `h_expired_issuing_crl_before_the_valid_one_of_the_same_key` and `h_expired_root_crl` (2). The "after" row does not catch it: this is why the row has both orders |
| M5a | - | the temp directory is not removed | 72 to 74 rows: the leftover check runs after every run |
| M5b | - | the caller's `OPENSSL_CONF` reaches openssl | `environment...pass_stays_a_pass`, `...imposter_stays_refused` |
| M5c | - | an unknown argument is ignored (a flag like `--allow-expired` could be added) | `allow_expired_flag_is_not_an_argument`, `positional`, `equals_form` |
| M5d | - | the status of the signature check is not looked at | `l_openssl_wrapper_breaks_only_the_signature_check_status_3`, `..._verify_failure_but_status_3` |
| M6a | deadline | the watchdog never fires (it waits for the script to end, not for the limit) | the five `deadline_*` hang and slow rows and `deadline_when_the_caller_started_it_with_sigusr1_ignored` (6) |
| M6b | deadline | the limit is ten times longer (1200 s) | the same 6, and `TestCRLSetDeadlineLimitIsPinned` (7). The two-minute row `TestCRLSetDeadlineShippedLimit` is not in these runs: the pinned limit stands in for it |
| M6c | deadline | a timeout is reported as a rule refusal (exit 1) | the same 6 |
| M6d | deadline | the child is killed alone, not with its process group | `deadline_openssl_hangs_on_the_signature_check_and_has_a_child`, `terminated_from_outside_while_openssl_hangs_leaves_nothing_running` (2) |
| M6e | deadline | no handler for SIGUSR1 (the signal would end the script with no line) | the five `deadline_*` rows other than the ignored-signal one (5) |
| M6f | deadline | the file the watchdog leaves is not looked at | `deadline_when_the_caller_started_it_with_sigusr1_ignored` only (1) |
| M6g | deadline | the watchdog is not stopped when the script ends | `control_a_late_signature_check_inside_the_limit_passes`, `control_a_wrapper_that_adds_nothing_passes`, `terminated_from_outside_while_openssl_hangs_leaves_nothing_running` (3) |

Things the runs showed that are worth saying:

1. **M3b is the real danger on OpenSSL 3.0.** There `openssl crl -verify` prints `verify failure` and ends **0** for a CRL that another key signed
   (`runs/go-container-verify-surface.txt`). A check that trusted the status would pass every imposter of the same kind of key. On 3.5 the same
   case ends 1, so the same mistake is invisible there; the suite catches it on 3.5 only through the openssl wrapper rows, and on 3.0 through the
   real fixture rows. The script reads the text and the status together.
2. **M3f is caught by one row only, and that is right.** With each certificate its own key, the upgraded install still passes: the legacy certificate
   shares the issuing key, so the one issuing CRL verifies under "both" keys. "Distinct key" and "distinct certificate" behave differently only when
   two certificates of one key carry different subjects (`one_key_two_subjects`), so that is the only row that can tell them apart.
3. **M4c and M4e are each caught by one order of the two new `h_expired_issuing_crl_*` rows and not by the other.** The verifier's mutant
   (M4c) counts an expired CRL only while no signed CRL has been counted yet; it refuses when the expired CRL comes first, so only the "after"
   file kills it. M4e is the opposite and only the "before" file kills it. A suite with one of the two orders is short by the other kind of mutant.
4. **The deadline is also tested by what it must not do.** M6g and the two controls (`control_a_late_signature_check_inside_the_limit_passes`,
   `control_a_wrapper_that_adds_nothing_passes`) show that a pass leaves no watchdog running and prints nothing; the suite finds a leftover
   watchdog by the script's own path in the command line of a live process.
