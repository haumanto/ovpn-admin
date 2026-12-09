#!/usr/bin/env bash
# The mutation proof for setup/crl-set-check.sh. Each mutation changes ONE line of the script on purpose (a literal replacement, checked to have
# changed the file), runs the CRLSet suite, records which tests failed, and puts the script back. A mutation that no test catches means that
# rule is not yet tested.
#
#   testdata/crlset/mutations/run-mutations.sh <test binary>
#
# <test binary> is the suite compiled once: CGO_ENABLED=0 go test -c -o crlset.test .   (in the Go test container; the binary is static and
# runs on the host, in the container and in alpine). Run it from the repository root, in the environment whose OpenSSL is to be tested. The script
# is restored from a copy on every exit path; run `git diff --stat` afterwards: it must be empty.
set -u
BIN=${1:?usage: run-mutations.sh <test binary>}
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
SCRIPT=setup/crl-set-check.sh
SAVED=$(mktemp)
cp "$SCRIPT" "$SAVED"
restore() { cp "$SAVED" "$SCRIPT"; rm -f "$SAVED"; }
trap restore EXIT

echo "openssl: $(openssl version)"
echo "baseline:"
"$BIN" -test.count=1 -test.v -test.run CRLSet -test.skip DeadlineShippedLimit >/tmp/crlset-base.out 2>&1
rc=$?; echo "  exit $rc  subtests passed: $(grep -c '^    --- PASS' /tmp/crlset-base.out)  skipped: $(grep -c '^    --- SKIP' /tmp/crlset-base.out)  failed: $(grep -c -e '--- FAIL' /tmp/crlset-base.out)"

caught=0
total=0
REPLACE_ALL=0
# the same, replacing every occurrence of the old text
mutate_all() {
  REPLACE_ALL=1
  mutate "$@"
  REPLACE_ALL=0
}
# id | rule | description | old text (one line of the script, literal) | new text
mutate() {
  local id=$1 rule=$2 desc=$3 old=$4 new=$5
  total=$((total + 1))
  cp "$SAVED" "$SCRIPT"
  local content
  content=$(cat "$SCRIPT")
  if [[ $content != *"$old"* ]]; then
    echo "$id: THE OLD TEXT IS NOT IN THE SCRIPT: $old"
    return
  fi
  if [ "${REPLACE_ALL:-0}" = 1 ]; then
    printf '%s\n' "${content//"$old"/"$new"}" >"$SCRIPT"
  else
    printf '%s\n' "${content/"$old"/"$new"}" >"$SCRIPT"
  fi
  if cmp -s "$SCRIPT" "$SAVED"; then echo "$id: the mutation changed nothing"; return; fi
  "$BIN" -test.count=1 -test.v -test.run CRLSet -test.skip DeadlineShippedLimit >/tmp/crlset-mut.out 2>&1
  local rc=$? failed
  # the failing subtests, and the failing top-level tests that have no subtest of their own
  failed=$(awk '/^--- FAIL:/ { top[$3] = 1 } /^    --- FAIL:/ { n = $3; print n; sub(/\/.*/, "", n); hassub[n] = 1 } END { for (t in top) if (!(t in hassub)) print t }' /tmp/crlset-mut.out)
  local n
  n=$(printf '%s' "$failed" | grep -c . || true)
  echo
  echo "== $id  [rule $rule]  $desc"
  echo "   was:  $old"
  echo "   now:  $new"
  if [ "$n" -gt 0 ]; then
    caught=$((caught + 1))
    echo "   CAUGHT: suite exit $rc, $n failing subtests:"
    printf '%s\n' "$failed" | head -12 | sed 's/^/     /'
    if [ "$n" -gt 12 ]; then echo "     ... and $((n - 12)) more"; fi
  else
    echo "   NOT CAUGHT: suite exit $rc, no failing subtest"
  fi
}

# ---- rule 1: every block of the CA file is a certificate that parses and is a CA
mutate M1a 1 "a certificate that is not a CA is accepted" \
  '[ "$is_ca" = 1 ] || cannot' 'true || cannot'
mutate M1b 1 "a block that is not a certificate is not turned away by its label" \
  '[ "$first" = "-----BEGIN CERTIFICATE-----" ] ||' 'true ||'
mutate M1c 1 "openssl failing on a certificate is not a refusal" \
  '1) cannot "certificate $i of the CA file $CA_S does not parse as a certificate" ;;' '1) : ;;'
mutate M1d 1 "openssl ending with an unexpected status on a certificate is not a refusal" \
  '*) cannot "openssl ended with status $SSL_RC on certificate $i of the CA file $CA_S, which the check does not expect" ;;' '*) : ;;'
mutate M1e 1 "text outside the PEM blocks is tolerated" \
  'problem("stray " NR)' 'next'

# ---- rule 2: every block of the CRL file is a CRL that parses; the file is not empty
mutate M2a 2 "an empty CRL file is not refused for being empty" \
  '[ "$CRL_N" -ge 1 ] || refuse' 'true || refuse'
mutate M2b 2 "a block of the CRL file that is not a CRL is not turned away by its label" \
  '[ "$first" = "-----BEGIN X509 CRL-----" ] ||' 'true ||'
mutate M2c 2 "a CRL block that does not parse is not a refusal" \
  '1) cannot "CRL $j of the CRL file $CRL_S does not parse as a CRL" ;;' '1) : ;;'
mutate M2d 2 "a cut-off PEM block is not noticed" \
  'if (inblk) problem("unterminated " n)' 'if (0) problem("unterminated " n)'

# ---- rule 3: for each distinct key, exactly one CRL, signed by it, issuer name = the subject, nextUpdate not passed
mutate M3a 3 "the signature is not verified: a CRL whose issuer name matches counts as signed" \
  '[ "$saw_ok" = 1 ] && [ "$saw_bad" = 0 ] && [ "$saw_type" = 0 ] && [ "$SSL_RC" = 0 ]; then' 'true; then'
mutate M3b 3 "the verdict of openssl crl -verify is read from the exit status alone (0 = signed)" \
  '[ "$saw_ok" = 1 ] && [ "$saw_bad" = 0 ] && [ "$saw_type" = 0 ] && [ "$SSL_RC" = 0 ]; then' '[ "$SSL_RC" = 0 ]; then'
mutate M3c 3 "the issuer name is not compared with the subject of the key" \
  'if [ "${CRL_ISSUER[j]}" = "${KEY_SUBJ[k]}" ]; then' 'if true; then'
mutate M3d 3 "the date is not checked: an expired CRL passes" \
  'if [ "${CRL_NEXT[j]}" -lt "$NOW" ]; then' 'if [ 1 -lt 0 ]; then'
mutate M3e 3 "a CRL that expires in the future is refused (the date comparison turned round)" \
  'if [ "${CRL_NEXT[j]}" -lt "$NOW" ]; then' 'if [ "${CRL_NEXT[j]}" -gt "$NOW" ]; then'
mutate M3f 3 "every certificate is its own key: a shared key demands one CRL per certificate" \
  'if [ -z "${KEY_OF_BODY[$body]:-}" ]; then' 'if true; then'
mutate M3g 3 "certificates of one key may have different subjects" \
  'if [ "${CERT_SUBJ[h]}" != "${KEY_SUBJ[k]}" ]; then' 'if false; then'
mutate M3h 3 "a key with no CRL is not refused" \
  'if [ "$count" -eq 0 ]; then' 'if false; then'
mutate M3i 3 "only the first certificate's key is looked at (the loop over the keys stops one short)" \
  'while [ "$k" -le "$NKEYS" ]; do
  first=${KEY_FIRST[k]}' 'while [ "$k" -le 1 ]; do
  first=${KEY_FIRST[k]}'

# ---- rule 4: no CRL signed by none of the keys, and no second CRL for a key
mutate M4a 4 "a CRL that is signed by none of the keys is not refused" \
  'if [ "$signed" = 0 ]; then' 'if false; then'
mutate M4b 4 "a second CRL of one key is not refused" \
  'if [ "$count" -gt 1 ]; then' 'if [ "$count" -gt 99 ]; then'

# ---- the refusal paths and the rest of the contract
mutate M5a "x" "the temp directory is not removed" \
  'rm -rf -- "$WORK" 2>/dev/null || true' ': '
mutate M5b "x" "the OpenSSL environment is not cleared (OPENSSL_CONF is the caller's)" \
  'OPENSSL_CONF=/dev/null' 'OPENSSL_CONF=${OPENSSL_CONF:-/dev/null}'
mutate M5c "x" "an unknown argument is ignored (so an --allow-expired could be added by a caller)" \
  '      cannot "unknown argument \"$(clean "$1")\" (usage: crl-set-check.sh --ca <CA file> --crl <CRL file>)"' '      shift'
mutate M5d "x" "the status of the signature check is not looked at" \
  'if [ "$SSL_RC" != 0 ] && [ "$SSL_RC" != 1 ]; then
        cannot "openssl ended with status $SSL_RC while it checked' 'if false; then
        cannot "openssl ended with status $SSL_RC while it checked'

# ---- rule 4, written after the verifier's independent mutant (QA-v060.md, Commit A, item 3) got through the first 24
mutate M4c 4 "an expired CRL of a key is ignored once a signed CRL of that key has been counted (the verifier's mutant)" \
  '    if [ -n "${SIGNED["$j,$k"]:-}" ]; then
      count=$((count + 1))' '    if [ -n "${SIGNED["$j,$k"]:-}" ] && { [ "$count" -eq 0 ] || [ "${CRL_NEXT[j]}" -ge "$NOW" ]; }; then
      count=$((count + 1))'
mutate M4d 4 "an expired CRL is never counted as a CRL of its key (so it is never a second one)" \
  '    if [ -n "${SIGNED["$j,$k"]:-}" ]; then
      count=$((count + 1))' '    if [ -n "${SIGNED["$j,$k"]:-}" ] && [ "${CRL_NEXT[j]}" -ge "$NOW" ]; then
      count=$((count + 1))'
mutate M4e 4 "an expired CRL of a key is ignored unless it is the last CRL of the file (position decides: the verifier's mutant the other way round)" \
  '    if [ -n "${SIGNED["$j,$k"]:-}" ]; then
      count=$((count + 1))' '    if [ -n "${SIGNED["$j,$k"]:-}" ] && { [ "${CRL_NEXT[j]}" -ge "$NOW" ] || [ "$j" -eq "$CRL_N" ]; }; then
      count=$((count + 1))'

# ---- the deadline
mutate M6a "x" "the watchdog never fires (it waits for the script to end instead of for the limit)" \
  '  while [ "$SECONDS" -lt "$end" ]; do' '  while true; do'
mutate M6b "x" "the limit is ten times longer" \
  'CHECK_LIMIT=120' 'CHECK_LIMIT=1200'
mutate M6c "x" "a timeout is reported as a rule refusal (exit 1) and not as cannot-tell" \
  'cannot "the check did not finish within $CHECK_LIMIT seconds"' 'refuse "the check did not finish within $CHECK_LIMIT seconds"'
mutate_all M6d "x" "the child is killed alone, not with its process group (the wrapper that started something leaves it behind)" \
  'kill -KILL -- "-$p" 2>/dev/null' ':'
mutate M6e "x" "the handler of SIGUSR1 is not there (the signal would end the script with no line)" \
  "trap 'deadline' USR1" ':'
mutate_all M6f "x" "the file the watchdog leaves is not looked at (a script that cannot trap SIGUSR1 learns nothing)" \
  '[ ! -e "$WORK/deadline" ] || deadline' ':'
mutate M6g "x" "the watchdog is not stopped when the script ends" \
  'for p in "$CHILD" "$WD"; do' 'for p in "$CHILD"; do'

echo
echo "SUMMARY: $total variants run, $caught caught, $((total - caught)) not caught (the variants listed in MAPPING.md; not a claim about every possible mistake)"
