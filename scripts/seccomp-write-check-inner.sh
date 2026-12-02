#!/bin/sh
# Runs INSIDE the built ovpn-admin image, started by scripts/seccomp-write-check.sh. Not meant to be run by hand on a host.
#
# It does what the panel and the login hook do to users.db, in order, and proves each step by READING THE DATABASE BACK:
#   1. db-init, db-migrate            (writes)
#   2. create a user                  (write, cost 12)
#   3. put a cost 4 hash on the row   (write, sqlite3 shell: the fixture of a database made by upstream openvpn-user)
#   4. a login as "nobody"            (the hook user cannot write users.db, so it leaves the re-hash in users.db.rehash/)
#   5. openvpn-user rehash-apply      (write, as root: the panel's applier)
#   6. read back: the hash is cost 12, the spool directory is empty, the password still verifies.
#
# openvpn-user does NOT exit non-zero when a SQLite write fails ("disk I/O error: operation not permitted" is printed, the
# command still says "Database initialized" and exits 0), so no exit status and no message of the tool is believed: every
# step is judged from the database file.
#
# Exit status: 0 = every assertion held, 1 = an assertion failed (a CHECK-FAIL line says which), anything else = the
# script itself broke. A line "CHECK-PASS" is printed only on 0.
#
# The password and the cost 4 hash below are a public test fixture (bcrypt of "seccomp-check-pw", cost 4, generated once
# with golang.org/x/crypto/bcrypt). The cost is NOT lowered anywhere: cost 4 is the stale row the product must repair.

DB=/data/users.db
SPOOL=/data/users.db.rehash
NAME=alice
PW=seccomp-check-pw
H4='$2a$04$b8C7zL3Kt2ARN3YgThKST.MmQZz6BKe/P.J7NyqdlFbghMqCN/kuu'

LAST=""

say() { echo "CHECK: $*"; }

fail() {
	step=$1
	shift
	echo "CHECK-FAIL: step=$step: $*"
	if [ -n "$LAST" ]; then
		echo "CHECK-FAIL: output of the step: $LAST"
	fi
	case "$LAST" in
	*"operation not permitted"* | *"Operation not permitted"* | *EPERM*)
		echo "CHECK-FAIL: EPERM on a write is what a syscall denied by the seccomp profile looks like (the control denies pwrite64; the field case was pwritev2 on old libseccomp)"
		;;
	esac
	exit 1
}

# run STEP CMD...: runs a command, keeps its output (one line) in LAST, never trusts its exit status alone.
run() {
	LAST=$("$@" 2>&1 | tr '\n' ' ')
	say "$* -> $LAST"
}

# sql QUERY: reads or writes users.db through the sqlite3 shell.
sql() { sqlite3 "$DB" "$1" 2>&1; }

# 0. Refuse to run without a seccomp filter: a pass without one would prove nothing.
mode=$(sed -n 's/^Seccomp:[[:space:]]*//p' /proc/self/status)
if [ "$mode" != "2" ]; then
	LAST=""
	fail seccomp-active "/proc/self/status says Seccomp: ${mode:-unknown} (2 = a filter is applied); refusing to run, a pass would prove nothing"
fi
say "seccomp filter active (Seccomp: 2)"

mkdir -p /data || fail mkdir "cannot create /data"

# 1. db-init, db-migrate
run openvpn-user db-init --db.path="$DB"
n=$(sql "select count(*) from sqlite_master where name in ('users','migrations')")
[ "$n" = "2" ] || fail db-init "users.db has no users and migrations tables after db-init (found: $n)"
run openvpn-user db-migrate --db.path="$DB"
n=$(sql "select count(*) from pragma_table_info('users') where name in ('secret','app_configured')")
[ "$n" = "2" ] || fail db-migrate "the users table lacks the secret and app_configured columns after db-migrate (found: $n)"

# 2. create
LAST=$(printf '%s\n' "$PW" | openvpn-user create --db.path="$DB" --user "$NAME" --password-stdin 2>&1 | tr '\n' ' ')
say "openvpn-user create --user $NAME -> $LAST"
n=$(sql "select count(*) from users where username='$NAME'")
[ "$n" = "1" ] || fail create "no row for $NAME after create (found: $n)"
pre=$(sql "select substr(password,1,7) from users where username='$NAME'")
[ "$pre" = '$2a$12$' ] || fail create "the created hash is not at cost 12 (prefix: $pre)"

# 3. the stale cost 4 row
LAST=$(sql "update users set password='$H4' where username='$NAME'")
got=$(sql "select password from users where username='$NAME'")
[ "$got" = "$H4" ] || fail make-cost4 "the cost 4 hash was not stored (row holds prefix: $(printf %s "$got" | cut -c1-7))"
say "row holds a cost 4 hash (prefix $(printf %s "$got" | cut -c1-7))"

# 4. the hook user: the spool directory is what the panel makes (0700, owned by nobody), users.db stays root's
mkdir "$SPOOL" && chmod 0700 "$SPOOL" && chown nobody:nobody "$SPOOL" || fail spool-dir "cannot make the spool directory"
LAST=$(printf '%s\n' "$PW" | su -s /bin/sh nobody -c "openvpn-user auth --db.path=$DB --user $NAME --password-stdin" 2>&1 | tr '\n' ' ')
say "login as nobody -> $LAST"
case "$LAST" in
*"Authorization successful"*) ;;
*) fail login "the login as nobody did not succeed" ;;
esac
n=$(ls -A "$SPOOL" | wc -l)
[ "$n" = "1" ] || fail spool "the login left $n entries in $SPOOL, expected 1 (the hook could not write the re-hash)"
got=$(sql "select substr(password,1,7) from users where username='$NAME'")
[ "$got" = '$2a$04$' ] || fail login "the hook user changed the row itself (prefix now: $got); it must not be able to write users.db"
say "spool holds 1 entry, row still cost 4"

# 5. the applier
LAST=$(openvpn-user rehash-apply --db.path="$DB" 2>&1 | tr '\n' ' ')
say "openvpn-user rehash-apply -> $LAST"

# 6. read back
post=$(sql "select substr(password,1,7) from users where username='$NAME'")
left=$(ls -A "$SPOOL" | wc -l)
say "read back: hash prefix before=\$2a\$04\$ after=$post, spool entries left=$left"
[ "$post" = '$2a$12$' ] || fail rehash-apply "the row still holds prefix $post after rehash-apply, expected \$2a\$12\$ (the write did not land)"
[ "$left" = "0" ] || fail rehash-apply "$left entries are still in $SPOOL after rehash-apply, expected 0"
case "$LAST" in
*'rehash applied user="alice" cost 4 -> 12'*) ;;
*) fail rehash-apply "rehash-apply did not report the entry as applied" ;;
esac
LAST=$(printf '%s\n' "$PW" | openvpn-user auth --db.path="$DB" --user "$NAME" --password-stdin 2>&1 | tr '\n' ' ')
case "$LAST" in
*"Authorization successful"*) ;;
*) fail verify "the password no longer verifies against the re-made hash" ;;
esac
say "the password verifies against the cost 12 hash"
echo "CHECK-PASS: db-init, create, login spool, rehash-apply and read back all worked under this seccomp profile"
exit 0
