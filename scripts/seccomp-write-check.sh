#!/bin/sh
# Does a WRITE to users.db still work under Docker's default seccomp profile? Run it where the policy applies: in a container.
#
#   usage: sh scripts/seccomp-write-check.sh
#   exit:  0 = the check ran and every control behaved (see below)
#          1 = the check ran and FAILED (a write failed under the default profile, or a control did not behave)
#          2 = SKIPPED: this host cannot run the check (no docker, no daemon, ...). A skip is NOT a pass: the reason is
#              printed on a line starting "SKIP:" and the exit status is not 0.
#
# Why: on a host with an old libseccomp (Docker 26 / libseccomp 2.3.1) the default profile did not allow pwritev2, which a newer
# musl issues for a write. EPERM came back, SQLite said "disk I/O error: operation not permitted", openvpn-user still exited 0
# and the password re-hash spool never drained (hashes stayed at bcrypt cost 4). `go test` cannot see this: it runs on the
# host's kernel, where the call succeeds, and seccomp is applied per container by the daemon.
#
# What it does (the real image, built here from Dockerfile.ovpn-admin; nothing pre-built is used or pushed):
#   POSITIVE   --security-opt seccomp=builtin   the daemon's own default profile, selected explicitly. In the container:
#              db-init, db-migrate, create a user, give the row a cost 4 hash, a login as nobody (leaves the re-hash in the
#              spool), rehash-apply, then READ BACK: the hash must be cost 12 and the spool empty. See the inner script.
#   PAIRED     --security-opt seccomp=<moby v28.0.0 default.json, as committed>   same check, must pass too.
#   NEGATIVE   the same file with exactly ONE line removed: "pwrite64" (EPERM for one syscall, the effect an old libseccomp has on
#              a syscall it does not know). The check must FAIL, with EPERM, and the script says which syscall was denied. If it
#              passes, or the container dies before the check runs, the control is invalid and the script exits 1: a check that
#              passes on every profile proves nothing.
#
# Which syscall the control denies, and why it is pwrite64 and not pwritev2 (the call that broke in the field):
#   The control only means something if the binary under test really makes the call it is denied. The builder is pinned to
#   golang:1.26-alpine3.23 (musl 1.2.5), which never calls pwritev2 (musl 1.2.6 does, see Dockerfile.ovpn-admin). Denying a
#   syscall nobody makes cannot break a write: the check passed with pwritev2 denied, "INVALID CONTROL". Observed instead of
#   assumed: strace -f -y over the inner script in the pinned image, default profile, showed 91 pwrite64 and 19 fsync calls
#   on /data/users.db and /data/users.db-journal (SQLite's page and journal writes), plus write/writev on other fds, and
#   0 pwritev2 calls. pwrite64 is where the page writes land, so removing it makes db-init fail with
#   "disk I/O error: operation not permitted" and the inner script ends in CHECK-FAIL.
#   The claim is narrow: this control proves the check sees EPERM for pwrite64 on amd64 with the pinned musl. It does not
#   prove the check would see pwritev2 (nothing in the pinned image calls it), and it does not replace running the check on
#   an old-libseccomp host. If the pin or the SQLite path changes, re-observe (strace) and re-pick DENIED.
#
# No docker run/create in this file uses seccomp=unconfined, --privileged or --cap-add (a Go test greps for it), and none lowers the bcrypt
# cost. seccomp=builtin needs Docker 25 or newer. The container is made, fed the inner script with `docker cp` and started
# (no bind mount), so a remote daemon works too.
#
# Profile source: https://github.com/moby/moby/blob/v28.0.0/profiles/seccomp/default.json (Apache-2.0),
# sha256 9c1025c88ccaa517b648da571961838744ea2137f176bfe6a48b21294cae9c76.

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
INNER="$HERE/seccomp-write-check-inner.sh"
PRISTINE="$HERE/seccomp/docker-default-v28.0.0.json"
PLATFORM=${SECCOMP_CHECK_PLATFORM:-linux/amd64}
DENIED=pwrite64

skip() {
	echo "SKIP: $*"
	echo "SKIP: the seccomp write check did NOT run, nothing was proven; exit status 2 is not a pass"
	exit 2
}

# ---- can this host run the check at all? -----------------------------------------------------------------------------
command -v docker >/dev/null 2>&1 || skip "the docker CLI is not installed here"
docker info >/dev/null 2>&1 || skip "no docker daemon answers (docker info failed; DOCKER_HOST=${DOCKER_HOST:-unset})"
ver=$(docker version --format '{{.Server.Version}}' 2>/dev/null)
major=${ver%%.*}
case "$major" in
'' | *[!0-9]*) skip "cannot read the docker server version (got: '$ver')" ;;
esac
[ "$major" -ge 25 ] || skip "docker server $ver is older than 25: --security-opt seccomp=builtin is not available"
docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q 'name=seccomp' ||
	skip "the docker daemon reports no seccomp support, the check would prove nothing"

# From here on a problem is a FAIL, not a skip: the environment can run containers.
[ -f "$INNER" ] || { echo "FAIL: $INNER is missing"; exit 1; }
[ -f "$PRISTINE" ] || { echo "FAIL: $PRISTINE is missing"; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/seccomp-check.XXXXXX") || { echo "FAIL: mktemp failed"; exit 1; }
IMG="seccomp-check/ovpn-admin:$$"
CONTAINERS=""

cleanup() {
	for c in $CONTAINERS; do docker rm -f "$c" >/dev/null 2>&1; done
	docker rmi -f "$IMG" >/dev/null 2>&1
	rm -f "$WORK"/*
	rmdir "$WORK" 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---- the negative-control profile: the pristine one minus exactly one line --------------------------------------------
DENY="$WORK/deny-$DENIED.json"
sed "/^[[:space:]]*\"$DENIED\",\$/d" "$PRISTINE" >"$DENY"
changed=$(( $(wc -l <"$PRISTINE") - $(wc -l <"$DENY") ))
if [ "$changed" != "1" ] || [ "$(grep -c "\"$DENIED\"" "$DENY")" != "0" ] || [ "$(grep -c "\"$DENIED\"" "$PRISTINE")" != "1" ]; then
	echo "FAIL: could not build the negative-control profile: expected to drop exactly one \"$DENIED\" line, $PRISTINE has $changed more lines than $DENY"
	exit 1
fi
echo "negative-control profile: $PRISTINE minus the one line containing \"$DENIED\":"
grep -n "\"$DENIED\"" "$PRISTINE" | sed 's/^/    removed line /'

# ---- build the real image --------------------------------------------------------------------------------------------
echo "building $IMG from Dockerfile.ovpn-admin (docker build --platform $PLATFORM) ..."
if ! docker build --platform "$PLATFORM" -f "$REPO/Dockerfile.ovpn-admin" -t "$IMG" "$REPO" >"$WORK/build.log" 2>&1; then
	echo "FAIL: the image did not build; last lines of the build log:"
	tail -n 30 "$WORK/build.log" | sed 's/^/    /'
	exit 1
fi
echo "built: $(docker image inspect --format '{{.Id}} {{.Size}} bytes' "$IMG")"

# ---- run one case ----------------------------------------------------------------------------------------------------
# run_case LABEL SECCOMP-VALUE  -> OUT (combined output), RC (exit status of the container).
OUT=""
RC=0
run_case() {
	cname="seccomp-check-$$-$1"
	CONTAINERS="$CONTAINERS $cname"
	if ! docker create --name "$cname" --network none --security-opt "seccomp=$2" --entrypoint /bin/sh "$IMG" /check.sh >"$WORK/create.out" 2>&1; then
		OUT=$(cat "$WORK/create.out")
		RC=125
		return
	fi
	if ! docker cp "$INNER" "$cname:/check.sh" >"$WORK/cp.out" 2>&1; then
		OUT=$(cat "$WORK/cp.out")
		RC=125
		return
	fi
	OUT=$(docker start -a "$cname" 2>&1)
	RC=$(docker inspect --format '{{.State.ExitCode}}' "$cname" 2>/dev/null || echo 125)
}

show() { printf '%s\n' "$OUT" | sed 's/^/    | /'; }

overall=0

# ---- POSITIVE --------------------------------------------------------------------------------------------------------
echo
echo "== POSITIVE: docker create --security-opt seccomp=builtin (the daemon's default profile) =="
run_case positive builtin
show
POS_OUT=$OUT
if [ "$RC" = "0" ] && printf '%s\n' "$OUT" | grep -q '^CHECK-PASS'; then
	echo "POSITIVE: PASS (container exit $RC)"
else
	overall=1
	echo "POSITIVE: FAIL (container exit $RC): a write to users.db did not work under this daemon's default seccomp profile"
	if printf '%s\n' "$OUT" | grep -qi 'operation not permitted'; then
		echo "POSITIVE: the failing write got EPERM, the same signature as the negative control below: a syscall the profile denies (the negative control denies $DENIED; the field case was pwritev2)"
	fi
fi

# ---- PAIRED ----------------------------------------------------------------------------------------------------------
echo
echo "== PAIRED: --security-opt seccomp=<moby v28.0.0 default.json as committed, $DENIED allowed> =="
run_case paired "$PRISTINE"
show
if [ "$RC" = "0" ] && printf '%s\n' "$OUT" | grep -q '^CHECK-PASS'; then
	echo "PAIRED: PASS (container exit $RC)"
else
	overall=1
	echo "PAIRED: FAIL (container exit $RC): the committed profile does not pass, so the negative control below cannot be compared with it"
fi

# ---- NEGATIVE --------------------------------------------------------------------------------------------------------
echo
echo "== NEGATIVE: the same profile with $DENIED removed (EPERM for that one syscall, everything else as before) =="
run_case negative "$DENY"
show
if [ "$RC" = "1" ] && printf '%s\n' "$OUT" | grep -q '^CHECK-FAIL' && printf '%s\n' "$OUT" | grep -qi 'operation not permitted'; then
	first=$(printf '%s\n' "$OUT" | grep -m1 '^CHECK-FAIL: step=')
	echo "NEGATIVE: OK, the check FAILED as required. Denied syscall: $DENIED. Failure: ${first#CHECK-FAIL: }"
elif [ "$RC" = "0" ] && printf '%s\n' "$OUT" | grep -q '^CHECK-PASS'; then
	overall=1
	echo "NEGATIVE: INVALID CONTROL: the check PASSED with $DENIED denied, so it cannot see a denied $DENIED. Do not trust the positive result."
elif ! printf '%s\n' "$OUT" | grep -q '^CHECK: seccomp filter active'; then
	overall=1
	echo "NEGATIVE: COULD NOT RUN: the container ended (exit $RC) before the check started; the profile may be too strict for this image. This is not a pass."
else
	overall=1
	echo "NEGATIVE: INVALID CONTROL: the check ended (exit $RC) without the EPERM failure the denied $DENIED should cause."
fi

# ---- verdict ---------------------------------------------------------------------------------------------------------
echo
if [ "$overall" = "0" ]; then
	echo "RESULT: PASS (positive and paired controls passed; the negative control failed with $DENIED named)"
else
	echo "RESULT: FAIL"
fi
exit "$overall"
