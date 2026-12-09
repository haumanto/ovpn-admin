# Mutation proof for setup/crl-set-check.sh

`run-mutations.sh <test binary>` changes ONE line of the script (a literal replacement, checked to differ), runs the `CRLSet` suite, records the
failing subtests, and restores the script. Two recorded runs, the same 24 mutations:

* `run-host.txt`: host, OpenSSL 3.5.5, baseline 72 subtests green.
* `run-go-container.txt`: the repo's Go test container, OpenSSL 3.0.22, baseline 70 subtests green (the 2 `no_read_permission` subtests skip when root).

**24 mutations run, 24 caught, on both.** After each run the script is restored from a copy; `git diff --stat setup/crl-set-check.sh` is empty and the
suite is green again: `../runs/after-mutations.txt` is the suite, run in the Go test container after both mutation runs, on the restored script.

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
| M3b | 3 | **the signature verdict is read from the exit status alone** | OpenSSL 3.0.22: the three `j_imposter_*` rows whose imposter has a key of the same kind as the real one, and 4 openssl-wrapper rows (7). OpenSSL 3.5.5: only 3 wrapper rows, because 3.5 ends 1 on a bad signature |
| M3c | 3 | the issuer name is not compared with the subject of the key | 26 rows, from `control_two_crls_one_per_key` on |
| M3d | 3 | the date is not checked | `h_expired_issuing_crl`, `h_expired_root_crl`, `environment_cannot_admit_an_expired_crl` |
| M3e | 3 | the date comparison turned round | 23 rows, the controls first |
| M3f | 3 | every certificate is its own key | `one_key_two_subjects` only (see below) |
| M3g | 3 | certificates of one key may have different subjects | `one_key_two_subjects` |
| M3h | 3 | a key with no CRL is not refused | `a_root_crl_only`, `b_issuing_crl_only`, `c_...`, `i_...`, the `j_imposter_*` rows (11) |
| M3i | 3 | the loop over the keys stops after the first | 13 rows, including `a_root_crl_only`, `i_one_more_ca_certificate_without_a_crl` |
| M4a | 4 | a CRL signed by none of the keys is not refused | `d_unrelated_crl_as_a_third`, `j_imposter_as_a_third_crl` |
| M4b | 4 | a second CRL of one key is not refused | `g_two_crls_of_one_key`, `third_copy_of_one_of_the_two_crls` |
| M5a | - | the temp directory is not removed | 59 to 61 rows: the leftover check runs after every run |
| M5b | - | the caller's `OPENSSL_CONF` reaches openssl | `environment...pass_stays_a_pass`, `...imposter_stays_refused` |
| M5c | - | an unknown argument is ignored (a flag like `--allow-expired` could be added) | `allow_expired_flag_is_not_an_argument`, `positional`, `equals_form` |
| M5d | - | the status of the signature check is not looked at | `l_openssl_wrapper_breaks_only_the_signature_check_status_3`, `..._verify_failure_but_status_3` |

Two things the runs showed that are worth saying:

1. **M3b is the real danger on OpenSSL 3.0.** There `openssl crl -verify` prints `verify failure` and ends **0** for a CRL that another key signed
   (`runs/go-container-verify-surface.txt`). A check that trusted the status would pass every imposter of the same kind of key. On 3.5 the same
   case ends 1, so the same mistake is invisible there; the suite catches it on 3.5 only through the openssl wrapper rows, and on 3.0 through the
   real fixture rows. The script reads the text and the status together.
2. **M3f is caught by one row only, and that is right.** With each certificate its own key, the upgraded install still passes: the legacy certificate
   shares the issuing key, so the one issuing CRL verifies under "both" keys. "Distinct key" and "distinct certificate" behave differently only when
   two certificates of one key carry different subjects (`one_key_two_subjects`), so that is the only row that can tell them apart. No row can show
   a difference in the pass/refuse answer for the upgraded install, because there is none to show.
