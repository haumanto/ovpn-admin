#!/usr/bin/env bash
# Upgrade a docker compose deployment of ovpn-admin (upstream ./start.sh, v0.1.0 or registry images)
# to a release of this fork (default: v0.1.3). One script for every version, see UPGRADING.md.
#
# What it does: preflight, a read-only check that names every user whose fixed address lies inside the automatic address range (D4: named,
# never rewritten, never a reason to stop), backup of the bind-mounted data (easyrsa_master, ccd_master and, when the
# compose file mounts it, audit_master), build --pull or pull, then an ordered start: openvpn first,
# wait until its management interface answers, only then ovpn-admin, then wait for /ping. It never
# runs "down", never touches volumes, never deletes anything and never rolls back by itself: on a
# failure it prints the rollback steps.
#
# v0.7.4: the stack may be started from several compose files, and it may run the TLS sync proxy (docker-compose.sync-proxy.yaml).
#   --compose-file is given once per file, in the order the stack was started with. The operator names the list, the script never picks it:
#   it compares the list with the one Compose recorded on the containers and refuses, with nothing changed, when they differ. Every compose
#   command below gets every file (F_ARGS). When the files define the service sync-proxy (WITH_PROXY), ovpn-admin and sync-proxy are recreated
#   together after openvpn answers, because both live in its network namespace. The backup is read from all the files (detect_sources); the
#   proxy's configuration file and TLS directory are not in it. The proxy's image: the shipped file builds it (Dockerfile.sync-proxy), so
#   build --pull makes it with the others; a file of your own that names a registry image for the proxy gets "pull sync-proxy" after the build.
#   Which of the two is read from the merged configuration (detect_proxy_build), never from a file name.
#
# v0.5.0 (UPGRADING.md, v0.4.4 to v0.5.0): the upgrade makes the tls-crypt-v2 server key, and from the first start of the new openvpn container
# every client config issued before is refused. So on a data directory that has a PKI and no pki/tls-crypt-v2-server.key the script stops
# BEFORE the backup unless --accept-client-reissue is given (--yes does not stand in for it); with it, the script runs the init command itself
# (setup/tls-crypt-v2-init.sh) after the backup and the build and before the ordered start.
#
# v0.6.0 (the offline root; UPGRADING.md, v0.5.0 to v0.6.0, steps 6 and 8): two more modes, each one command.
#   --root-request   builds the new images and runs the panel binary's --root-request in the new panel image beside the running stack: it
#                    writes pki/reqs/ca.req and prints its SHA-256 for the ceremony. Nothing is stopped, recreated or backed up.
#   --root-bundle DIR --root-fingerprint HEX
#                    installs the bundle of the ceremony, in this order: the installer's --root-check (nothing changes when it refuses), the
#                    backup, the panel stopped, the installer's --root-install while the VPN of the old version still runs, then openvpn and
#                    ovpn-admin (and sync-proxy, when the files define it) recreated together, the management interface and /ping.
#                    The installer (rootca.go, SPEC.md 7.3) keeps the journal, the backup directory of the server renewal and the step-3
#                    test; this script adds no step of its own between them. A stop at any point is finished by running the same command again; the one exception, a stop inside step 3, is
#                    refused by the installer with the backup directory named, and the restore it names is done by hand (SPEC.md 7.3, D13).
#
# Environment (optional): ALPINE_VERSION pins the Alpine base of the openvpn image (Dockerfile.openvpn ARG ALPINE_VERSION, default 3.24).
# A host with an old libseccomp (CentOS 7, libseccomp 2.3.1) needs ALPINE_VERSION=3.23: see README.md, Configuration. Set, it is passed as
# --build-arg to the build below and printed in the plan; unset or empty, the build command has no argument and is the same as in every
# earlier release. Under sudo pass it on the command line (sudo ALPINE_VERSION=3.23 ...), because sudo usually drops exported variables.
set -euo pipefail

PROG=$(basename "$0")
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# only used in messages, the backup file name and the rollback text; it does not select any code
TARGET_VERSION="v0.1.3"

PROJECT_DIR=""
# the compose files of this run, in the order Compose merges them; the first --compose-file replaces the default, each later one is added.
# Set from it once the arguments are read: N_FILES, F_ARGS and F_STR (the -f arguments, for a command and for a printed line), FILES_LIST
# ("a, b"), FILES_TXT (how a message names them: the one name, or "the compose files (a, b)"), WANT (absolute, resolved) and WANT_LIST.
COMPOSE_FILES=("docker-compose.yaml")
COMPOSE_FILES_GIVEN=0
N_FILES=1
F_ARGS=()
F_STR=""
FILES_LIST=""
FILES_TXT=""
WANT=()
WANT_LIST=""
PROJECT_NAME="openvpn-master"
BACKUP_DIR=""
HEALTH_URL="http://127.0.0.1:8080/ping"
HEALTH_TIMEOUT=180
MGMT_TIMEOUT=180
PREVIOUS_REF=""
DRY_RUN=0
ASSUME_YES=0
BACKUP_ONLY=0
# --accept-client-reissue: the operator has read step 1 of the v0.4.4 to v0.5.0 note and tells the script to end every old client config
ACCEPT_REISSUE=0
# the easy-rsa data directory (the bind mount of /etc/openvpn/easyrsa), absolute; set by detect_sources
EASYRSA_RAW=""
EASYRSA_DIR=""
# optional pin of the Alpine base of the openvpn image, read from the environment the way OVPN_POOL_RANGE is (there is no flag for it);
# empty = no build argument
ALPINE_PIN="${ALPINE_VERSION:-}"
# v0.6.0, the offline root: MODE is "" (the upgrade of every release), root-request (11.1 step 6) or root-install (11.1 step 8)
MODE=""
MODE_REQ=0
ROOT_BUNDLE_ARG=""
ROOT_FP=""
# the bundle directory: absolute on the host (ROOT_BUNDLE_DIR) and as the panel container sees it (ROOT_BUNDLE_IN), set by check_root_mode
ROOT_BUNDLE_DIR=""
ROOT_BUNDLE_IN=""
# where the ovpn-admin service mounts the easy-rsa directory; the panel binary's paths are inside it (EASYRSA_PATH of the shipped file)
PANEL_EASYRSA_TARGET="/mnt/easyrsa"
PANEL_EASYRSA_RAW=""
OVPN_EASYRSA_RAW=""

# bind-mount sources (relative to the project dir) that are backed up; detected from the compose file
SOURCES=()
# the ccd mount (the fixed addresses of the users live there): CCD_RAW as written in the compose file, CCD_DIR absolute; read by the D4 check only
CCD_RAW=""
CCD_DIR=""
PANEL_CCD_RAW=""
OVPN_CCD_RAW=""
# result of the D4 check (check_address_conflicts): the number of users with a fixed address inside the automatic range, -1 = not checked
ADDR_CONFLICTS=-1
# audit mount: AUDIT_SRC is the (relative) source of the shared audit directory, created 0755 when missing
AUDIT_SRC=""
AUDIT_MISSING_DIR=0
# the audit directory of the openvpn service that the backup holds, absolute; empty = none (read by check_live_mounts only)
AUDIT_DIR=""
HAS_BUILD=0
# the sync proxy. PROXY_SEEN: a container of the project is the service sync-proxy (the guard's read). PROXY_RUNNING: yes, no or unknown.
# WITH_PROXY: the compose files of this run define the service (compose config --services); this alone decides what is recreated.
SYNC_PROXY_FILE="docker-compose.sync-proxy.yaml"
SYNC_PROXY_SERVICE="sync-proxy"
PROXY_SEEN=0
PROXY_RUNNING=no
WITH_PROXY=0
# Read by detect_proxy_build from the merged configuration, for a proxy stack in which something is built (HAS_BUILD). PROXY_BUILD: the service
# sync-proxy has a build: section. PULL_BASE: it has one, and neither openvpn nor ovpn-admin has. PULL_ALSO: the services that are pulled by
# name after build --pull, because the build does not make their images; used by the plan and by the run, so that the two cannot differ.
PROXY_BUILD=0
PULL_BASE=0
PULL_ALSO=()
# the compose commands that start the panel (and the proxy), used by the plan and by the run, so that the two cannot differ; use_proxy adds
# the proxy. DEPS_UP: the main path, after openvpn answered. ROOT_UP: the root path. ROOT_DEPS_UP: the root path after root_vpn_first.
DEPS_UP=(up -d --no-deps ovpn-admin)
ROOT_UP=(up -d --no-build --force-recreate openvpn ovpn-admin)
ROOT_DEPS_UP=(up -d --no-build --no-deps ovpn-admin)
DEPS_TXT="ovpn-admin"
# the separator of the fields in a docker --format (not whitespace, so an empty field stays an empty field)
FIELD_SEP=$'\x1f'
# compose command: the plugin, checked by detect_compose()
COMPOSE_CMD=(docker compose)
COMPOSE_STR="docker compose"
BACKUP_FILE=""
BACKUP_DONE=0
# 1 when the archive of this run holds pki/tls-crypt-v2-server.key; set by backup(), read by print_rollback only
KEY_IN_BACKUP=0
TS=$(date -u +%Y%m%dT%H%M%SZ)
STAGE="preflight"

usage() {
  cat <<EOF
Usage: $PROG --project-dir DIR [options]

Upgrade a docker compose deployment of ovpn-admin to ${TARGET_VERSION}.

Options:
  --project-dir DIR       directory with the compose file and the easyrsa_master/, ccd_master/ and
                          audit_master/ bind mounts (required)
  --target-version VER    version you are upgrading to, used only in messages, the backup file name
                          and the rollback text (default: $TARGET_VERSION)
  --compose-file NAME     compose file inside the project dir; give it once per file, in the order the stack was started with (default: docker-compose.yaml)
  --project-name NAME     compose project name (default: openvpn-master, as in start.sh)
  --backup-dir DIR        where the backup archive is written (default: <project-dir>/backups)
  --health-url URL        URL that must answer 2xx after the upgrade (default: $HEALTH_URL)
  --health-timeout SECS   how long to wait for it (default: $HEALTH_TIMEOUT)
  --mgmt-timeout SECS     how long to wait for the OpenVPN management interface (127.0.0.1:8989 inside
                          the openvpn container) before ovpn-admin is started (default: $MGMT_TIMEOUT)
  --previous-ref REF      git tag or commit of the version you are leaving, only used to fill in
                          the rollback steps
  --backup-only           run the preflight and the backup, then stop (nothing is built or started)
  --dry-run               print the plan and every command, change nothing (no archive is written). While the server key has to be
                          made, the plan is printed only together with --accept-client-reissue: --dry-run --accept-client-reissue
                          shows it and makes no key
  --accept-client-reissue go on although this upgrade ends every client config issued before it: the tls-crypt-v2 server key is
                          made (setup/tls-crypt-v2-init.sh, after the backup and the build, before the start) and every user needs a
                          new config. Needed only while the data has a PKI and no pki/tls-crypt-v2-server.key. --yes does not stand in for it
  --yes                   do not ask for confirmation
  -h, --help              this text

v0.6.0, the offline root (UPGRADING.md, v0.5.0 to v0.6.0; docs/ROOT-CA.md). Two runs of this script, with the ceremony between them:
  --root-request          step 6: build the new images and write the request of the issuing key (pki/reqs/ca.req); its SHA-256
                          is printed for the ceremony. The stack keeps running on the old version: nothing is stopped,
                          recreated or backed up. Do not run "docker compose up" yourself until --root-bundle has finished.
  --root-bundle DIR       step 8: install the bundle of the ceremony. DIR is the root-bundle directory, copied inside the
                          easy-rsa directory first (easyrsa_master/root-in/root-bundle); a relative DIR is taken from the
                          project dir. Needs --root-fingerprint
  --root-fingerprint HEX  the SHA-256 of the bundle's root-ca.crt, from your paper (64 hex digits)

  What --root-bundle does, in this order: the installer's --root-check in the image of step 6 (it stops here, with
  nothing changed, if the bundle or the PKI is wrong); the backup; the panel stopped; the installer, while the VPN of
  the old version keeps serving; then openvpn and ovpn-admin recreated together on the new images.

  Your users keep their config files. A config file handed out before the upgrade is meant to keep working: the
  server keeps the old CA certificate as a second anchor. Each connected tunnel drops once, when openvpn is recreated
  at the end, and a client that retries (the downloaded files do) connects again. On the test lab an old client
  connected before, during and after the upgrade, and its tunnel was back about 15 seconds after the drop.

  The command is finished when it ends with status 0 and prints "Upgrade to <version> finished". If it stops before
  that, for any reason, run the same command again: it finishes what was begun. One exception: if that run refuses
  and names a backup directory (pki/server-backup-<digits>), the stop came while the server certificate was being
  renewed. Stop the stack, restore that directory as the refusal says, remove the leftover files it lists, and run
  the same command again. Do not delete or rename that backup directory. To go back instead: UPGRADING.md, step 14.

  The transition: after the upgrade the server still trusts the old self-signed CA certificate, so that the files
  from before the root keep working. The installer prints how many certificates keep it open. This script does not
  close it. The openvpn container closes it by itself at the first start at which no certificate from before the root
  is still valid (SPEC.md D22), and from then on accepts only certificates that chain to the root. While it is open, a
  start refuses, and the VPN does not serve, when the old CA certificate (pki/legacy-ca.crt) ends in less than 30 days:
  renew or revoke the users from before the root well before that date. The renewal of the server certificate that
  the installer made is closed by step 10 of the note: Confirm it in the panel once you have seen a client connect.
  One exception: while a start waits on the end date of the old CA certificate (pki/legacy-ca.crt), no client can
  connect, and the wait cannot end before this Confirm. There, confirm the server certificate in the panel of the
  master (Server certificate, Confirm) while the start waits.

Environment:
  ALPINE_VERSION          optional; the Alpine base of the openvpn image, passed to the build as
                          --build-arg ALPINE_VERSION=<value>. Needed on a host with an old libseccomp
                          (for example CentOS 7): ALPINE_VERSION=3.23. Unset or empty: the image default
                          (Alpine 3.24) and no build argument. Ignored when the compose file pulls images.
EOF
}

log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# print a command; run it unless this is a dry run
run() {
  printf '+ %s\n' "$*"
  if [[ $DRY_RUN -eq 0 ]]; then
    "$@"
  fi
}

compose() {
  "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "$@"
}

# the first word when one compose file is named, the second when there are several ("has"/"have" after FILES_TXT)
one_or_many() {
  if [[ $N_FILES -eq 1 ]]; then printf '%s' "$1"; else printf '%s' "$2"; fi
}

# in_list WORD ITEM...: is WORD one of the items
in_list() {
  local w=$1 i
  shift
  for i in "$@"; do [[ "$i" != "$w" ]] || return 0; done
  return 1
}

# the build argument of the Alpine pin as printed in a command line: " --build-arg ALPINE_VERSION=3.23", or nothing when no pin is set
pin_text() {
  [[ -z "$ALPINE_PIN" ]] || printf ' --build-arg ALPINE_VERSION=%s' "$ALPINE_PIN"
}

# v0.7.5: only the "docker compose" plugin, v2.22.0 or newer. Measured on real Docker: v2.20.3 and v2.21.0 hand the engine the literal network
# "service:openvpn" at the last "up -d --no-deps", so the panel and the sync proxy are removed and do not start again; v2.22.0 does not. The
# standalone docker-compose (V1) fails the build, the root flags and, on a current engine, every recreate. It is never called, also not as a
# fallback. A version that cannot be read is refused: the script does not guess.
detect_compose() {
  local out first major minor found=""
  local re='^Docker Compose version v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})([-+~,[:space:]].*)?$'
  if ! out=$(docker compose version 2>/dev/null); then
    found="'docker compose version' failed, so the plugin is not installed, or not for the user that runs this script"
  else
    first=${out%%$'\n'*}
    if [[ ! "$first" =~ $re ]]; then
      found="its version could not be read from '${first:0:120}'"
    else
      major=$((10#${BASH_REMATCH[1]}))
      minor=$((10#${BASH_REMATCH[2]}))
      # the floor has patch 0, so major and minor decide; only a pre-release of 2.22.0 itself is older than the floor
      if [[ $major -lt 2 || ( $major -eq 2 && $minor -lt 22 ) || "$major.$minor.${BASH_REMATCH[3]}${BASH_REMATCH[4]}" =~ ^2\.22\.0[-~](alpha|beta|rc) ]]; then
        found="found '$first'; with an older one the panel and the sync proxy can stay down after the upgrade"
      fi
    fi
  fi
  [[ -z "$found" ]] || die "this script needs the Docker Compose plugin ('docker compose') v2.22.0 or newer: ${found}. The standalone docker-compose (V1) is not supported. Upgrade Compose and re-run. Nothing was changed."
  docker compose version
}

# the key of tls-crypt-v2 is in the data directory at this moment: then the rollback keeps the data (print_rollback)
server_key_present() {
  [[ -n "$EASYRSA_DIR" ]] || return 1
  [[ -e "$EASYRSA_DIR/pki/tls-crypt-v2-server.key" || -L "$EASYRSA_DIR/pki/tls-crypt-v2-server.key" ]]
}

print_rollback() {
  local prev="${PREVIOUS_REF:-<previous tag or commit>}"
  local keep_data=0 s
  # v0.5.0 (SPEC.md section 6): once the key exists the text says to keep the data, and the restore is shown only for damaged data. When the
  # key was made after the backup, restoring the backup throws it away, and every config downloaded since this upgrade stops working: a second
  # re-issue. When it was there before (every upgrade from v0.5.0 on), the backup holds it (KEY_IN_BACKUP) and a restore costs no re-issue.
  # When the key does not exist at the failure (the script failed before the init command) there is nothing to lose yet and the text is the
  # one of every release.
  if server_key_present; then keep_data=1; fi
  cat >&2 <<EOF

================ ROLLBACK (nothing was rolled back automatically) ================
The backup is: ${BACKUP_FILE}
Run these steps by hand, in the project dir:

  cd ${PROJECT_DIR}
  # 1. stop the stack (no "down -v", volumes stay)
  ${COMPOSE_STR} -p ${PROJECT_NAME} ${F_STR} stop
EOF
  if [[ $keep_data -eq 1 && $KEY_IN_BACKUP -eq 1 ]]; then
    cat >&2 <<EOF
  # 2. keep the data as it is: this run did not touch the tls-crypt-v2 server key. The backup holds the same tls-crypt-v2-server.key; restore it only if the data itself is damaged (see below).
EOF
  elif [[ $keep_data -eq 1 ]]; then
    cat >&2 <<EOF
  # 2. keep the data as it is. Do NOT restore the backup: it has no tls-crypt-v2-server.key. Without that key every config downloaded since this upgrade stops working, and you re-issue all of them a second time.
EOF
  else
    cat >&2 <<EOF
  # 2. restore the data: move the current directories aside, then unpack the backup
EOF
    # the +"${arr[@]}" form keeps empty arrays safe under set -u on Bash < 4.4
    for s in "${SOURCES[@]+"${SOURCES[@]}"}"; do
      printf '  mv %s %s.failed-upgrade\n' "$s" "$s" >&2
    done
    cat >&2 <<EOF
  tar -xzf ${BACKUP_FILE} -C ${PROJECT_DIR}
EOF
  fi
  cat >&2 <<EOF
  # 3. go back to the previous version (if the project dir is a git checkout; also restore the previous compose file if you edited it in place)
  git checkout ${prev}
  # 4. start the previous version
EOF
  local dc="$COMPOSE_STR -p $PROJECT_NAME $F_STR"
  if [[ $WITH_PROXY -eq 1 && $HAS_BUILD -eq 1 ]]; then
    # the panel and the proxy live in the network namespace of openvpn: all three are recreated in one command, so that none is left behind
    printf '  %s build%s\n' "$dc" "$(pin_text)" >&2
    [[ $PULL_BASE -eq 0 ]] || printf '  %s pull %s\n' "$dc" "${PULL_ALSO[*]}" >&2
    printf '  %s up -d --no-build --force-recreate openvpn ovpn-admin %s\n' "$dc" "$SYNC_PROXY_SERVICE" >&2
  elif [[ $WITH_PROXY -eq 1 ]]; then
    printf '  %s pull\n  %s up -d --force-recreate openvpn ovpn-admin %s\n' "$dc" "$dc" "$SYNC_PROXY_SERVICE" >&2
  elif [[ $HAS_BUILD -eq 1 && -n "$ALPINE_PIN" ]]; then
    # "up -d --build" would build on the default Alpine and undo the pin: build with it first, then start without --build
    printf '  %s build%s\n  %s up -d\n' "$dc" "$(pin_text)" "$dc" >&2
  elif [[ $HAS_BUILD -eq 1 ]]; then
    printf '  %s up -d --build\n' "$dc" >&2
  else
    printf '  %s pull\n  %s up -d\n' "$dc" "$dc" >&2
  fi
  cat >&2 <<EOF
  # 5. check that it answers
  curl -fsS ${HEALTH_URL}
EOF
  if [[ $keep_data -eq 1 ]]; then
    if [[ $KEY_IN_BACKUP -eq 1 ]]; then
      cat >&2 <<EOF

Only if the data itself is damaged: restore the backup. It holds the tls-crypt-v2-server.key, so restoring it does not cause a second re-issue:
EOF
    else
      cat >&2 <<EOF

Only if the data itself is damaged: restore the backup, and know that it has no tls-crypt-v2-server.key, so the next upgrade makes a new one and every config downloaded since this upgrade stops working (a second re-issue):
EOF
    fi
    for s in "${SOURCES[@]+"${SOURCES[@]}"}"; do
      printf '  mv %s %s.failed-upgrade\n' "$s" "$s" >&2
    done
    cat >&2 <<EOF
  tar -xzf ${BACKUP_FILE} -C ${PROJECT_DIR}
EOF
  fi
  cat >&2 <<EOF
Rolling back from ${TARGET_VERSION}. The *.failed-upgrade directories (login history in audit_master included)
are kept: delete them by hand, only once the previous version runs.
===================================================================================
EOF
}

on_exit() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    printf '\nFAILED during stage: %s (exit code %s)\n' "$STAGE" "$rc" >&2
    if [[ "$MODE" == root-install && $BACKUP_DONE -eq 1 ]]; then
      print_root_resume
    elif [[ -n "$MODE" ]]; then
      log "No backup was taken, and this script changed no file of the install. Follow the message above." >&2
    elif [[ $BACKUP_DONE -eq 1 ]]; then
      print_rollback
    else
      log "No backup was taken and nothing was changed, so there is nothing to roll back." >&2
    fi
  fi
}
trap on_exit EXIT

# ---------------------------------------------------------------- arguments
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project-dir)    need_value "$@"; PROJECT_DIR=$2; shift 2 ;;
    --compose-file)
      need_value "$@"
      [[ $COMPOSE_FILES_GIVEN -eq 1 ]] || COMPOSE_FILES=()
      COMPOSE_FILES_GIVEN=1
      COMPOSE_FILES+=("$2")
      shift 2
      ;;
    --project-name)   need_value "$@"; PROJECT_NAME=$2; shift 2 ;;
    --target-version) need_value "$@"; TARGET_VERSION=$2; shift 2 ;;
    --backup-dir)     need_value "$@"; BACKUP_DIR=$2; shift 2 ;;
    --health-url)     need_value "$@"; HEALTH_URL=$2; shift 2 ;;
    --health-timeout) need_value "$@"; HEALTH_TIMEOUT=$2; shift 2 ;;
    --mgmt-timeout)   need_value "$@"; MGMT_TIMEOUT=$2; shift 2 ;;
    --previous-ref)   need_value "$@"; PREVIOUS_REF=$2; shift 2 ;;
    --backup-only)    BACKUP_ONLY=1; shift ;;
    --accept-client-reissue) ACCEPT_REISSUE=1; shift ;;
    --root-request)   MODE_REQ=1; shift ;;
    --root-bundle)    need_value "$@"; ROOT_BUNDLE_ARG=$2; shift 2 ;;
    --root-fingerprint) need_value "$@"; ROOT_FP=$2; shift 2 ;;
    --dry-run)        DRY_RUN=1; shift ;;
    --yes)            ASSUME_YES=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ -n "$PROJECT_DIR" ]] || { usage >&2; die "--project-dir is required"; }
[[ "$HEALTH_TIMEOUT" =~ ^[0-9]+$ ]] || die "--health-timeout must be a number of seconds"
[[ "$MGMT_TIMEOUT" =~ ^[0-9]+$ ]] || die "--mgmt-timeout must be a number of seconds"
[[ "$TARGET_VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "--target-version may only contain letters, digits, . _ and -"
[[ "$PROJECT_NAME" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "--project-name must be lowercase letters, digits, - or _"
N_FILES=${#COMPOSE_FILES[@]}
seen_files=("")
for f in "${COMPOSE_FILES[@]}"; do
  [[ "$f" != */* ]] || die "--compose-file is a file name inside the project dir, not a path"
  [[ "$f" != *,* ]] || die "--compose-file '$f' has a comma in it: Compose records the files of a stack as a comma separated list, so this script could not compare it. Rename the file, or upgrade by hand (UPGRADING.md)."
  ! in_list "$f" "${seen_files[@]}" || die "--compose-file '$f' is given twice: name each compose file once, in the order the stack was started with"
  seen_files+=("$f")
  F_ARGS+=(-f "$f")
  F_STR+="${F_STR:+ }-f $f"
  FILES_LIST+="${FILES_LIST:+, }$f"
done
FILES_TXT=$(one_or_many "$FILES_LIST" "the compose files ($FILES_LIST)")

# v0.6.0 modes: one of them per run, each with its own arguments; checked before anything is read from docker
if [[ $MODE_REQ -eq 1 && -n "$ROOT_BUNDLE_ARG" ]]; then
  die "--root-request and --root-bundle are two separate runs, with the ceremony between them (UPGRADING.md, v0.5.0 to v0.6.0, steps 6 to 8)"
fi
if [[ $MODE_REQ -eq 1 ]]; then
  MODE=root-request
  [[ -z "$ROOT_FP" ]] || die "--root-fingerprint belongs to --root-bundle, not to --root-request"
elif [[ -n "$ROOT_BUNDLE_ARG" ]]; then
  MODE=root-install
  [[ -n "$ROOT_FP" ]] || die "--root-bundle needs --root-fingerprint=<the SHA-256 of root-ca.crt from your paper>"
  [[ "$ROOT_FP" =~ ^[0-9A-Fa-f]{64}$ ]] || die "--root-fingerprint must be the SHA-256 of root-ca.crt: 64 hex digits, as written on your paper"
  ROOT_FP=$(tr 'A-F' 'a-f' <<<"$ROOT_FP")
elif [[ -n "$ROOT_FP" ]]; then
  die "--root-fingerprint needs --root-bundle DIR"
fi
if [[ -n "$MODE" ]]; then
  [[ $BACKUP_ONLY -eq 0 ]] || die "--backup-only is not a step of the root upgrade: --root-bundle takes its own backup before its first write"
  [[ $ACCEPT_REISSUE -eq 0 ]] || die "--accept-client-reissue belongs to the upgrade to v0.5.x; the root upgrade starts from a v0.5.x install that has its tls-crypt-v2 server key"
fi

[[ -d "$PROJECT_DIR" ]] || die "project dir does not exist: $PROJECT_DIR"
PROJECT_DIR=$(realpath "$PROJECT_DIR")
# the files as absolute paths, resolved: what the guard compares with the paths Compose recorded. Two names of one file are one file.
for f in "${COMPOSE_FILES[@]}"; do
  want=$(realpath -m -- "$PROJECT_DIR/$f")
  for i in "${!WANT[@]}"; do
    [[ "${WANT[i]}" != "$want" ]] || die "--compose-file '$f' (the same file as '${COMPOSE_FILES[i]}') is given twice: name each compose file once, in the order the stack was started with"
  done
  WANT+=("$want")
  WANT_LIST+="${WANT_LIST:+,}$want"
done

# The guard: whose containers are these, and from which files were they started? It decides from the RUNNING STACK, not from a file in the
# project dir, and it stays ONE read: one docker ps -a of the project's containers, with the service name and the two labels in which Compose
# records where it started a container (com.docker.compose.project.working_dir and com.docker.compose.project.config_files). No compose command
# may run here: compose reads files, and would give back the answer of the files. docker installed but not answering is not "no containers":
# the script then stops. Every refusal here comes before any compose command, backup or file written. With no container of the project there is
# nothing to compare: the list of files is then the operator's word, and preflight() warns.
#
# What it accepts is what it can PROVE is this checkout, and it does not guess:
#
# 1. The directory. A container whose working_dir label is an absolute path that is not this project dir (both through realpath, so a trailing
#    slash, a relative --project-dir or a symlink is the same directory) belongs to another stack: a mistyped --project-name would otherwise be
#    upgraded with THIS checkout's files and bind mounts.
#
# 2. The files, by EQUALITY: the recorded list must be this run's list (WANT), the same files in the same order. Compose merges the files in
#    order, so a run with one file less, one more, or another order would recreate the stack without some bind mounts, ports and settings (for
#    the proxy overlay: without the 8443 publish and its fence, with the panel and the proxy left in the old network namespace), and the backup
#    would be read from the wrong files. A list that shares no file with this run is the wrong target of point 1; any other difference is
#    the list refusal, which names the --compose-file arguments that match. The list is never adopted from the label: the operator names it.
#
# 3. A label that is missing or empty (a container that was not started by Compose, an old Compose), or a single entry that is not an absolute
#    path in a one-file run, says nothing about the target and never refuses. In a list of several, or when this run names several, a relative
#    entry is taken from the recorded directory (docker-compose V1 may record them so).
#
# 4. A checkout that was moved, renamed or restored from a copy is refused too, because its containers name the old directory, and the labels
#    cannot tell that old directory's stack from this one once the directory is gone: there is nothing left to compare, and a file of the
#    same name in another checkout proves nothing. There is no flag, variable or option that waves it through. The refusal teaches the two
#    deliberate routes instead: the old path put back as a symlink to this checkout (the operator saying "this is the same place": both
#    paths resolve to one directory and the run goes on with no flag), or the old containers removed (no container of the project, and
#    preflight() warns about that). A directory that cannot be checked (stat fails for a reason other than "no such file") is not called
#    gone either.
#
# The sync proxy is not refused here any more. The guard only remembers whether a container of the project is the service sync-proxy
# (PROXY_SEEN). Whether the files of this run define that service is a question only Compose can answer (a file name proves nothing: the tracked
# docker-compose.sync-proxy.yaml is in every checkout, and a self-contained file may have that name), so preflight() asks it.
if command -v docker >/dev/null 2>&1; then
  PS_FORMAT='{{.Label "com.docker.compose.service"}}'"$FIELD_SEP"'{{.Label "com.docker.compose.project.working_dir"}}'"$FIELD_SEP"'{{.Label "com.docker.compose.project.config_files"}}'
  PROJECT_ROWS=$(docker ps -a --filter "label=com.docker.compose.project=${PROJECT_NAME}" --format "$PS_FORMAT") \
    || die "could not read the containers of the compose project '$PROJECT_NAME' (docker ps -a failed, see the message above), so the script cannot tell whether this master runs the sync proxy. Nothing was changed. Check that docker answers and the user may use it, then run it again."
  PROJECT_SERVICES=$(cut -d "$FIELD_SEP" -f 1 <<<"$PROJECT_ROWS")
  if grep -qx "$SYNC_PROXY_SERVICE" <<<"$PROJECT_SERVICES"; then PROXY_SEEN=1; fi

  # gone | exists | unknown. "gone" is ONLY what stat reports as "No such file or directory": a directory that stat cannot look at (no
  # search permission on a parent, a symlink loop, an I/O error) is unknown, and is never called gone.
  path_state() {
    local err
    if err=$(LC_ALL=C stat -- "$1" 2>&1 >/dev/null); then
      echo exists
    elif [[ "$err" == *"No such file or directory"* ]]; then
      echo gone
    else
      echo "unknown:${err##*: }"
    fi
  }
  # row_list ROW_DIR ROW_FILES: the recorded files of one container, in REC: absolute entries resolved like this run's files, a repeated entry
  # once, relative entries taken from the recorded directory when a list is compared (point 3 above). REC_KNOWN: how many are resolved.
  REC=() REC_KNOWN=0
  row_list() {
    local f r i entries=()
    REC=() REC_KNOWN=0
    IFS=',' read -r -a entries <<<"$2"
    # the +"${arr[@]}" form keeps empty arrays safe under set -u on Bash < 4.4
    for f in "${entries[@]+"${entries[@]}"}"; do
      [[ -n "$f" ]] || continue
      if [[ "$f" == /* ]]; then r=$(realpath -m -- "$f" 2>/dev/null) || r=$f; f=$r; fi
      in_list "$f" "${REC[@]+"${REC[@]}"}" || REC+=("$f")
    done
    if [[ ( ${#REC[@]} -gt 1 || $N_FILES -gt 1 ) && "$1" == /* ]]; then
      for i in "${!REC[@]}"; do
        [[ "${REC[i]}" != /* ]] || continue
        r=$(realpath -m -- "$1/${REC[i]}" 2>/dev/null) || r="$1/${REC[i]}"
        REC[i]=$r
      done
    fi
    for f in "${REC[@]+"${REC[@]}"}"; do
      [[ "$f" != /* ]] || REC_KNOWN=$((REC_KNOWN + 1))
    done
  }
  # is REC this run's list: the same files, the same order (an unresolved entry is never equal, WANT holds absolute paths only)
  rec_is_want() {
    local i
    [[ ${#REC[@]} -eq $N_FILES ]] || return 1
    for i in "${!REC[@]}"; do [[ "${REC[i]}" == "${WANT[i]}" ]] || return 1; done
  }
  # does REC name one of this run's files
  rec_meets_want() {
    local f
    for f in "${REC[@]}"; do ! in_list "$f" "${WANT[@]}" || return 0; done
    return 1
  }
  # what to name instead: the arguments that match REC, or, when a recorded file cannot be named to this script, the by-hand procedure
  suggest_files() {
    local f args=""
    for f in "${REC[@]}"; do
      if [[ "$f" != /* || "${f%/*}" != "${PROJECT_DIR%/}" ]]; then
        printf '%s' " (a recorded file that is not directly inside '$PROJECT_DIR' cannot be named to this script: upgrade this stack by hand, UPGRADING.md, \"By-hand upgrade of a multi-file master\")"
        return 0
      fi
      args+=" --compose-file ${f##*/}"
    done
    printf ':%s' "$args"
  }

  FOREIGN_DIR="" FOREIGN_FILES="" FOREIGN=0 LIST_DIFFERS=0 LIST_FILES="" LIST_SUGGEST=""
  while IFS="$FIELD_SEP" read -r _ row_dir row_files; do
    if [[ "$row_dir" == /* ]] && [[ "$(realpath -m -- "$row_dir" 2>/dev/null)" != "$PROJECT_DIR" ]]; then
      FOREIGN=1; FOREIGN_DIR=$row_dir; FOREIGN_FILES=$row_files
      break
    fi
    row_list "$row_dir" "$row_files"
    # nothing recorded, or one entry that cannot be resolved: this container says nothing
    [[ ${#REC[@]} -gt 1 || $REC_KNOWN -gt 0 ]] || continue
    if [[ $REC_KNOWN -gt 0 ]] && ! rec_meets_want; then
      FOREIGN=1; FOREIGN_DIR=$row_dir; FOREIGN_FILES=$row_files
      break
    fi
    # another list: remembered, not refused here, because a container of another stack further down is the more important thing to say
    if [[ $LIST_DIFFERS -eq 0 ]] && ! rec_is_want; then
      LIST_DIFFERS=1; LIST_FILES=$row_files; LIST_SUGGEST=$(suggest_files)
    fi
  done <<<"$PROJECT_ROWS"
  if [[ $FOREIGN -eq 1 ]]; then
    # what to do about it depends on what the recorded directory is now
    DIR_ADVICE=""
    if [[ "$FOREIGN_DIR" == /* ]]; then
      DIR_STATE=$(path_state "$FOREIGN_DIR")
      case "$DIR_STATE" in
        gone)
          DIR_ADVICE=" The directory '$FOREIGN_DIR' no longer exists on this host. That can be a checkout that was moved, renamed or restored from a copy, but the labels cannot prove it: once the directory is gone there is nothing left to compare, and a compose file of the same name in this checkout proves nothing, so this script does not guess and has no flag for it. Two deliberate routes. (1) Put the old path back as a symlink to this checkout (ln -s '$PROJECT_DIR' '${FOREIGN_DIR%/}'; the parent of the old path must exist), then run the script again with the same arguments: both paths resolve to one directory, and the link is you saying that this is the same place. (2) Stop and remove the old containers yourself (docker ps -a --filter label=com.docker.compose.project=$PROJECT_NAME lists them), then run the script again: with no container of the project it goes on, and preflight warns that none exists. A running container keeps its bind mounts even when the directory it was started from is gone, so a moved checkout whose containers are still up is a live stack: stop it deliberately first, never assume it is stale. Either route clears only a wrong directory: --compose-file must still $(one_or_many "be the file the stack was started from." "name the files the stack was started from, in order.")"
          ;;
        exists)
          # the same directory with another compose file is not "another stack in another directory"
          if [[ "$(realpath -m -- "$FOREIGN_DIR" 2>/dev/null)" != "$PROJECT_DIR" ]]; then
            DIR_ADVICE=" The directory '$FOREIGN_DIR' still exists on this host, so these are the containers of another live stack or of a checkout that is still there, not of a moved one."
          fi
          ;;
        *)
          DIR_ADVICE=" The directory '$FOREIGN_DIR' cannot be checked from here (stat said: ${DIR_STATE#unknown:}), so the script cannot tell whether it still exists and does not treat it as gone. Make it reachable for the user that runs this script, then run it again."
          ;;
      esac
    fi
    die "the containers of the compose project '$PROJECT_NAME' were not started from this checkout, so this script will not upgrade them. They were started from the directory '${FOREIGN_DIR:-(not recorded)}' with the compose $(one_or_many file files) '${FOREIGN_FILES:-(not recorded)}' (Compose labels com.docker.compose.project.working_dir and com.docker.compose.project.config_files), and this run would use the directory '$PROJECT_DIR' and the compose $(one_or_many file files) '$WANT_LIST'. Recreating them from these files and bind mounts would be an upgrade of the wrong deployment. Check --project-name (a mistyped name can reach another stack), --project-dir and --compose-file.${DIR_ADVICE} Nothing was changed."
  fi
  if [[ $LIST_DIFFERS -eq 1 ]]; then
    die "the containers of the compose project '$PROJECT_NAME' were started from the compose files '$LIST_FILES' (Compose label com.docker.compose.project.config_files, in that order), and this run names '$WANT_LIST'. The two lists must be the same files in the same order: Compose merges the files in order, so recreating the stack from another list would drop or change the bind mounts, ports and settings that the other files set, and the backup would be read from the wrong files. Name every file the stack was started from, in that order, one --compose-file for each${LIST_SUGGEST}. Nothing was changed."
  fi
  # The claim "this stack does not use it" is true only when the stack exists: at least one container of the project, none of them the proxy.
  # With no container at all the script cannot know, and preflight() says so (the one voice about an empty project). Not said when the proxy
  # file is one of the named ones: the line would call a file in use "not in use".
  if [[ -n "$PROJECT_SERVICES" && $PROXY_SEEN -eq 0 ]] && ! in_list "$SYNC_PROXY_FILE" "${COMPOSE_FILES[@]}" \
    && [[ -e "$PROJECT_DIR/$SYNC_PROXY_FILE" || -L "$PROJECT_DIR/$SYNC_PROXY_FILE" ]]; then
    log "note: $SYNC_PROXY_FILE is in the project dir, but no container of the project '$PROJECT_NAME' is the $SYNC_PROXY_SERVICE service, so this stack does not use it: the script goes on, and $FILES_TXT $(one_or_many "is the file" "are the files") the stack uses."
  fi
fi
[[ -n "$BACKUP_DIR" ]] || BACKUP_DIR="$PROJECT_DIR/backups"
BACKUP_DIR=$(realpath -m "$BACKUP_DIR")

# ---------------------------------------------------------------- preflight
# PROXY_RUNNING, when a container of the project is the proxy: a second read-only docker ps, without -a. A read that fails is "unknown".
read_proxy_state() {
  local running
  [[ $PROXY_SEEN -eq 1 ]] || return 0
  if ! running=$(docker ps --filter "label=com.docker.compose.project=${PROJECT_NAME}" --format '{{.Label "com.docker.compose.service"}}' 2>/dev/null); then
    PROXY_RUNNING=unknown
  elif grep -qx "$SYNC_PROXY_SERVICE" <<<"$running"; then
    PROXY_RUNNING=yes
  fi
}

# the compose files define the sync proxy: it is recreated with the panel, always forced. A plain "up" leaves a container whose own
# configuration did not change alone on a Compose that does not notice that openvpn was replaced, and it would stay in the old namespace.
use_proxy() {
  WITH_PROXY=1
  DEPS_UP=(up -d --no-deps --force-recreate ovpn-admin "$SYNC_PROXY_SERVICE")
  ROOT_UP=(up -d --no-build --force-recreate openvpn ovpn-admin "$SYNC_PROXY_SERVICE")
  ROOT_DEPS_UP=(up -d --no-build --no-deps --force-recreate ovpn-admin "$SYNC_PROXY_SERVICE")
  DEPS_TXT="ovpn-admin and $SYNC_PROXY_SERVICE"
}

# a proxy container exists and the files of this run define no such service: recreating openvpn from them would strand it
refuse_unnamed_proxy() {
  local hint=""
  # said only when every proxy container is stopped; a running proxy is refused for a real reason and is never to be removed on this advice
  if [[ $PROXY_RUNNING == no ]]; then
    hint=" The $SYNC_PROXY_SERVICE container of this project is stopped, and that stopped container is what stopped this script: once you are sure you no longer need the sync proxy, 'docker rm' on it clears this refusal."
  fi
  die "found a container of the compose project '$PROJECT_NAME' for the service '$SYNC_PROXY_SERVICE' (docker ps -a, label com.docker.compose.service), so this master runs the sync proxy, and the compose files of this run ($FILES_LIST) define no service '$SYNC_PROXY_SERVICE'. Recreating openvpn without the file that defines the proxy would drop the proxy port and its fence and leave the panel and the proxy in the old network namespace. Name every compose file the stack was started from, in order, one --compose-file for each (the shipped files: --compose-file docker-compose.yaml --compose-file $SYNC_PROXY_FILE).${hint} Nothing was changed."
}

# several files only: a service of another file that shares the network namespace of openvpn would be left in the old one, because this script
# recreates openvpn, ovpn-admin and sync-proxy and names no other service
check_third_services() {
  [[ $N_FILES -gt 1 ]] || return 0
  local name
  RENDERED=$(compose config 2>/dev/null) || die "$COMPOSE_STR config failed for $FILES_TXT, so the script cannot tell which services share the network namespace of openvpn. Nothing was changed."
  name=$(awk '
    /^services:/ { ins = 1; next }
    /^[^[:space:]]/ { ins = 0 }
    ins && /^  [^[:space:]].*:[[:space:]]*$/ { svc = $1; sub(/:$/, "", svc); gsub(/["\047]/, "", svc); next }
    ins && /^    network_mode:/ {
      v = $2; gsub(/["\047]/, "", v)
      if (v == "service:openvpn" && svc != "ovpn-admin" && svc != "sync-proxy") { print svc; exit }
    }
  ' <<<"$RENDERED")
  RENDERED=""
  [[ -z "$name" ]] || die "the service '$name' shares the network namespace of openvpn (network_mode: service:openvpn), and this script recreates only openvpn, ovpn-admin and sync-proxy: '$name' would be left in the old namespace. Upgrade this stack by hand (UPGRADING.md, \"By-hand upgrade of a multi-file master\"). Nothing was changed."
}

# service_builds SERVICE: does the service have a build: section in the merged configuration (RENDERED, the output of compose config)
service_builds() {
  awk -v want="$1" '
    /^services:/ { ins = 1; next }
    /^[^[:space:]]/ { ins = 0 }
    ins && /^  [^[:space:]].*:[[:space:]]*$/ { svc = $1; sub(/:$/, "", svc); gsub(/["\047]/, "", svc); next }
    ins && svc == want && /^    build:/ { found = 1; exit }
    END { exit !found }
  ' <<<"$RENDERED"
}

# where the images of a proxy stack come from, when a compose file has a build: section (without one, everything is pulled in one command).
# Compose answers, from the merged configuration: a later file can add or remove a build: section, and a file name proves nothing.
#   the proxy is built (the shipped file):  build --pull makes it; its image is local, and a pull of it would fail
#   the proxy is a registry image:          build --pull does not touch it, so it is pulled by name
#   only the proxy is built:                openvpn and ovpn-admin are registry images; build --pull would leave them on the old ones, so they
#                                           are pulled by name. (When one of the two is built, the other is not pulled, as in every release.)
detect_proxy_build() {
  [[ $WITH_PROXY -eq 1 && $HAS_BUILD -eq 1 ]] || return 0
  RENDERED=$(compose config 2>/dev/null) || die "$COMPOSE_STR config failed for $FILES_TXT, so the script cannot tell whether the image of $SYNC_PROXY_SERVICE is built or pulled. Nothing was changed."
  if service_builds "$SYNC_PROXY_SERVICE"; then PROXY_BUILD=1; fi
  if [[ $PROXY_BUILD -eq 0 ]]; then
    PULL_ALSO=("$SYNC_PROXY_SERVICE")
  elif ! service_builds openvpn && ! service_builds ovpn-admin; then
    PULL_BASE=1
    PULL_ALSO=(openvpn ovpn-admin)
  fi
  RENDERED=""
}

preflight() {
  log "== Preflight"
  command -v docker >/dev/null 2>&1 || die "docker is not installed or not in PATH"
  detect_compose
  command -v tar >/dev/null 2>&1 || die "tar is not installed"
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is not installed"
  command -v curl >/dev/null 2>&1 || die "curl is not installed (needed for the health check)"

  local f
  for f in "${COMPOSE_FILES[@]}"; do
    [[ -f "$PROJECT_DIR/$f" ]] || die "compose file does not exist: $PROJECT_DIR/$f"
  done
  cd "$PROJECT_DIR"

  # the upstream registry images would be pulled again and nothing would be upgraded
  for f in "${COMPOSE_FILES[@]}"; do
    if grep -Eq 'ghcr\.io/palark/' "$f"; then
      die "$f still references the upstream images ghcr.io/palark/...; replace it with the docker-compose.yaml of ${TARGET_VERSION} first (see UPGRADING.md)"
    fi
  done

  # one file with a build: section is enough
  if grep -Eq '^[[:space:]]+build:' "${COMPOSE_FILES[@]}"; then
    HAS_BUILD=1
    log "compose file builds locally (build: section found): the images will be built with --pull"
  else
    log "compose file uses registry images (no build: section): the images will be pulled"
  fi

  detect_sources
  check_live_mounts
  check_required_variables

  # compose validates the file; -q prints nothing, so no interpolated secret reaches the terminal
  compose config -q || die "$COMPOSE_STR config failed for $FILES_TXT, see the message above"

  # the ordered start names both services; a compose file without them (the slave file, for one) is not for this script
  local svc
  svc=$(compose config --services) || die "$COMPOSE_STR config --services failed for $FILES_TXT"
  # what the files define, not what a file is called, decides whether this is a proxy master
  if grep -qx "$SYNC_PROXY_SERVICE" <<<"$svc"; then use_proxy; fi
  read_proxy_state
  [[ $PROXY_SEEN -eq 0 || $WITH_PROXY -eq 1 ]] || refuse_unnamed_proxy
  if ! { grep -qx 'openvpn' <<<"$svc" && grep -qx 'ovpn-admin' <<<"$svc"; }; then
    die "$FILES_TXT $(one_or_many has have) no 'openvpn' and 'ovpn-admin' services (found: $(tr '\n' ' ' <<<"$svc")). This script upgrades the master stack; a slave is upgraded by hand, see UPGRADING.md"
  fi
  check_third_services
  detect_proxy_build

  if docker ps -a --filter "label=com.docker.compose.project=${PROJECT_NAME}" -q 2>/dev/null | grep -q .; then
    log "project '${PROJECT_NAME}': existing containers found"
  else
    # one message, before the backup: what is wrong and what the script will do anyway (a stopped stack legitimately has no container, so no refusal)
    local fetch=pull
    [[ $HAS_BUILD -eq 1 ]] && fetch=build
    local consequence="so this script cannot tell whether the stack you mean runs the sync proxy, and it will back up ${SOURCES[*]} and then ${fetch} and start the project"
    [[ $WITH_PROXY -eq 0 ]] || consequence="so nothing proves that these compose files are the ones your stack was started from, and it will back up ${SOURCES[*]} and then ${fetch} and start openvpn, ovpn-admin and ${SYNC_PROXY_SERVICE}"
    warn "no containers belong to the compose project '${PROJECT_NAME}' (or docker is not reachable). This would be a fresh start, not an upgrade. Check --project-name. The consequence: no container of the project '${PROJECT_NAME}' exists, ${consequence} under the name '${PROJECT_NAME}'."
  fi
}

# bind-mount sources of the easyrsa and ccd directories, from "- ./src:/target" lines of the compose files, read in order. Per target the
# later file wins, as in Compose, which merges the volumes of a service by target: the sources that earlier files gave for a target are dropped
# when a later file names it. Not a union: with an overlay that moves the PKI, a union would back up the old directory too, or stop on it when
# it is gone. Within one file every line counts.
detect_sources() {
  local line src tgt have_easyrsa=0 have_ccd=0 s seen audit_raw="" ovpn_audit_raw="" i k
  local -a read_src=() read_tgt=() read_file=()
  local -A last_file=()
  local re='^[[:space:]]*-[[:space:]]*["'"'"']?([^:"'"'"'[:space:]]+):(/[^:"'"'"'[:space:]]+)'
  [[ $N_FILES -eq 1 ]] || refuse_long_form_mounts
  for i in "${!COMPOSE_FILES[@]}"; do
    # a last line without a newline is read too when there are several files (one file: read as in every earlier release)
    while IFS= read -r line || [[ $N_FILES -gt 1 && -n "$line" ]]; do
      [[ "$line" =~ $re ]] || continue
      src=${BASH_REMATCH[1]}
      tgt=${BASH_REMATCH[2]}
      [[ "$src" == .* || "$src" == /* ]] || continue # named volume
      case "$tgt" in
        /etc/openvpn/easyrsa|/mnt/easyrsa|/etc/openvpn/ccd|/mnt/ccd|/etc/openvpn/audit|/mnt/audit) ;;
        *) continue ;;
      esac
      [[ "$src" != *'$'* ]] || die "bind-mount source '$src' contains a variable; cannot decide what to back up"
      read_src+=("$src") read_tgt+=("$tgt") read_file+=("$i")
      last_file[$tgt]=$i
    done < "${COMPOSE_FILES[i]}"
  done
  for ((k = 0; k < ${#read_src[@]}; k++)); do
    src=${read_src[k]} tgt=${read_tgt[k]}
    [[ ${read_file[k]} -eq ${last_file[$tgt]} ]] || continue # a later file names this target
    case "$tgt" in
      /etc/openvpn/easyrsa|/mnt/easyrsa) have_easyrsa=1; EASYRSA_RAW=$src; [[ "$tgt" != "$PANEL_EASYRSA_TARGET" ]] || PANEL_EASYRSA_RAW=$src; [[ "$tgt" != /etc/openvpn/easyrsa ]] || OVPN_EASYRSA_RAW=$src ;;
      /etc/openvpn/ccd|/mnt/ccd)         have_ccd=1; CCD_RAW=$src; if [[ "$tgt" == /mnt/ccd ]]; then PANEL_CCD_RAW=$src; else OVPN_CCD_RAW=$src; fi ;;
      *)                                 audit_raw=$src; [[ "$tgt" != /etc/openvpn/audit ]] || ovpn_audit_raw=$src ;;
    esac
    seen=0
    # the +"${arr[@]}" form keeps empty arrays safe under set -u on Bash < 4.4
    for s in "${SOURCES[@]+"${SOURCES[@]}"}"; do [[ "$s" == "$src" ]] && seen=1; done
    [[ $seen -eq 1 ]] || SOURCES+=("$src")
  done
  [[ $have_easyrsa -eq 1 ]] || { warn "no easyrsa bind mount found in $FILES_TXT, assuming ./easyrsa_master"; SOURCES+=("./easyrsa_master"); }
  [[ $have_ccd -eq 1 ]] || { warn "no ccd bind mount found in $FILES_TXT, assuming ./ccd_master"; SOURCES+=("./ccd_master"); CCD_RAW="./ccd_master"; }

  # the audit directory (v0.1.1+) is optional: a v0.1.0 or upstream compose file has no such mount
  if [[ -n "$audit_raw" ]]; then
    seen=0
    # the +"${arr[@]}" form keeps empty arrays safe under set -u on Bash < 4.4
    for s in "${SOURCES[@]+"${SOURCES[@]}"}"; do [[ "$s" == "$audit_raw" ]] && seen=1; done
    [[ $seen -eq 1 ]] || SOURCES+=("$audit_raw")
  elif grep -Eq '^[[:space:]]*[^#[:space:]].*OVPN_AUDIT_PATH' "${COMPOSE_FILES[@]}"; then
    warn "$FILES_TXT $(one_or_many sets set) OVPN_AUDIT_PATH but the audit directory is not a bind mount of /etc/openvpn/audit or /mnt/audit; it is NOT part of the backup, back it up yourself"
  else
    warn "$FILES_TXT $(one_or_many has have) no audit mount (/etc/openvpn/audit or OVPN_AUDIT_PATH): login history will not persist until the ${TARGET_VERSION} docker-compose.yaml is used (see UPGRADING.md). The compose file is not edited."
    # an audit directory left by an earlier v0.1.1 compose file is still worth keeping in the backup
    if [[ -d "$PROJECT_DIR/audit_master" ]]; then
      SOURCES+=("./audit_master")
      AUDIT_DIR=$(realpath -m "$PROJECT_DIR/audit_master")
      log "found ./audit_master on disk: it is included in the backup"
    fi
  fi

  # normalise to paths relative to the project dir; refuse anything that leaves it
  local abs rel normalised=()
  # the +"${arr[@]}" form keeps empty arrays safe under set -u on Bash < 4.4
  for s in "${SOURCES[@]+"${SOURCES[@]}"}"; do
    abs=$(realpath -m "$PROJECT_DIR/$s")
    [[ "$abs" == "$PROJECT_DIR"/* ]] || die "bind-mount source '$s' is outside the project dir; this script only touches the project dir and the backup dir"
    rel=${abs#"$PROJECT_DIR"/}
    if [[ -n "$audit_raw" && "$(realpath -m "$PROJECT_DIR/$audit_raw")" == "$abs" ]]; then
      # created by backup() with mode 0755 so the first start does not leave a root-owned surprise
      AUDIT_SRC=$rel
      AUDIT_DIR=$abs
      [[ -d "$abs" ]] || AUDIT_MISSING_DIR=1
    else
      [[ -d "$abs" ]] || die "bind-mount source directory does not exist: $abs (wrong --project-dir?)"
    fi
    normalised+=("$rel")
  done
  SOURCES=("${normalised[@]}")
  CCD_DIR=$(realpath -m "$PROJECT_DIR/$CCD_RAW")
  [[ -n "$EASYRSA_RAW" ]] || EASYRSA_RAW="./easyrsa_master"
  EASYRSA_DIR=$(realpath -m "$PROJECT_DIR/$EASYRSA_RAW")
  [[ -z "$ovpn_audit_raw" ]] || AUDIT_DIR=$(realpath -m "$PROJECT_DIR/$ovpn_audit_raw")
  [[ $N_FILES -eq 1 ]] || check_both_sides
  log "data directories to back up: ${SOURCES[*]}"
}

# several files only: a long-form mount (type/source/target) of one of the six targets is not read above, and in an overlay it replaces the
# short-form mount of the base file, so the backup would silently hold the wrong directory
refuse_long_form_mounts() {
  local f line
  local re='^[[:space:]]*(-[[:space:]]+)?["'"'"']?target["'"'"']?:[[:space:]]*["'"'"']?(/etc/openvpn/easyrsa|/mnt/easyrsa|/etc/openvpn/ccd|/mnt/ccd|/etc/openvpn/audit|/mnt/audit)["'"'"']?[[:space:]]*(#.*)?$'
  for f in "${COMPOSE_FILES[@]}"; do
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ ! "$line" =~ $re ]] || die "$f mounts ${BASH_REMATCH[2]} in the long form (type/source/target), which this script does not read: it could not tell what to back up. Write that mount in the short form (- SOURCE:TARGET), or upgrade by hand (UPGRADING.md). Nothing was changed."
    done < "$f"
  done
}

# the two services must mount one easy-rsa directory and one ccd directory
two_easyrsa_dirs() {
  die "$FILES_TXT $(one_or_many mounts mount) two different easy-rsa directories, $1 into openvpn and $2 into ovpn-admin; the installer would write the one the VPN server does not read. Nothing was changed."
}

# several files only, in every mode (check_root_mode asks the first half for one file): an overlay that moves the mount of one service leaves
# the other one on the directory of the base file
check_both_sides() {
  local a b
  if [[ -n "$OVPN_EASYRSA_RAW" && -n "$PANEL_EASYRSA_RAW" ]]; then
    a=$(realpath -m "$PROJECT_DIR/$OVPN_EASYRSA_RAW") b=$(realpath -m "$PROJECT_DIR/$PANEL_EASYRSA_RAW")
    [[ "$a" == "$b" ]] || two_easyrsa_dirs "$a" "$b"
  fi
  if [[ -n "$OVPN_CCD_RAW" && -n "$PANEL_CCD_RAW" ]]; then
    a=$(realpath -m "$PROJECT_DIR/$OVPN_CCD_RAW") b=$(realpath -m "$PROJECT_DIR/$PANEL_CCD_RAW")
    [[ "$a" == "$b" ]] || die "$FILES_TXT $(one_or_many mounts mount) two different ccd directories, $a into openvpn and $b into ovpn-admin; the panel would write the one the VPN server does not read. Nothing was changed."
  fi
}

# several files only: the directories that the backup will hold must be the ones the openvpn container has mounted. It closes what the line
# reader above cannot see (a mount written in another form, a file or a variable changed since the start). Reads only.
check_live_mounts() {
  [[ $N_FILES -gt 1 ]] || return 0
  local ids mounts target live derived
  local -a id_list
  local failed="could not read the mounts of the openvpn container of the compose project '$PROJECT_NAME' (see the message above), so the script cannot tell whether the backup would hold the data the stack uses. Nothing was changed."
  ids=$(docker ps -a --filter "label=com.docker.compose.project=${PROJECT_NAME}" --filter "label=com.docker.compose.service=openvpn" --format '{{.ID}}') || die "$failed"
  [[ -n "$ids" ]] || return 0
  mapfile -t id_list <<<"$ids"
  mounts=$(docker inspect --format '{{range .Mounts}}{{if eq .Type "bind"}}{{.Destination}}'"$FIELD_SEP"'{{.Source}}{{println}}{{end}}{{end}}' "${id_list[@]}") || die "$failed"
  while IFS="$FIELD_SEP" read -r target live; do
    case "$target" in
      /etc/openvpn/easyrsa) derived=$EASYRSA_DIR ;;
      /etc/openvpn/ccd)     derived=$CCD_DIR ;;
      /etc/openvpn/audit)   derived=$AUDIT_DIR ;;
      *) continue ;;
    esac
    [[ "$(realpath -m -- "$live" 2>/dev/null)" == "$derived" ]] || die "the running openvpn container mounts '$live' at $target, and the compose files of this run give '${derived:-(no such mount)}'. The backup would not hold the data the stack uses. A compose file or a variable was changed since the stack was started, or a mount is written in a form this script does not read. Upgrade by hand (UPGRADING.md, \"By-hand upgrade of a multi-file master\", part A). Nothing was changed."
  done <<<"$mounts"
}

# ${VAR:?...} variables of the compose files must be set in the environment or in .env; only names are printed
check_required_variables() {
  local missing=() name
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    if [[ -n "${!name:-}" ]]; then continue; fi
    if [[ -f .env ]] && grep -Eq "^[[:space:]]*(export[[:space:]]+)?${name}=.+" .env; then continue; fi
    missing+=("$name")
  done < <(grep -Eoh '\$\{[A-Za-z_][A-Za-z0-9_]*:\?' "${COMPOSE_FILES[@]}" | sed -E 's/^\$\{//; s/:\?$//' | sort -u)
  if [[ -n "${missing[*]-}" ]]; then
    die "the compose file requires these variables and they are not set in the environment or in $PROJECT_DIR/.env: ${missing[*]} (see UPGRADING.md)"
  fi
}

# ---------------------------------------------------------------- v0.5.0: the client re-issue
# KEY_TO_MAKE=1 when this upgrade has to make the tls-crypt-v2 server key: the data has a PKI and no pki/tls-crypt-v2-server.key. Making it is
# the one act that ends every client config issued before it (UPGRADING.md, v0.4.4 to v0.5.0, step 1), so the script does not do it on its own
# nor on --yes: it stops here, before the backup and before anything is built or started, unless --accept-client-reissue is given.
KEY_TO_MAKE=0
check_client_reissue() {
  STAGE="client re-issue check"
  local pki="$EASYRSA_DIR/pki"
  if [[ ! -d "$EASYRSA_DIR" ]]; then
    return 0 # no data directory yet: a fresh install, it makes the key by itself
  fi
  if [[ ! -x "$EASYRSA_DIR" || ( -d "$pki" && ! -x "$pki" ) ]]; then
    die "cannot look into $EASYRSA_DIR (permission denied): the script must know whether the tls-crypt-v2 server key exists, and it does not guess. Re-run with sudo. Nothing was changed."
  fi
  if [[ ! -e "$pki/issued/server.crt" ]]; then
    return 0 # no PKI yet: a fresh install, it makes the key by itself
  fi
  if [[ -e "$pki/tls-crypt-v2-server.key" || -L "$pki/tls-crypt-v2-server.key" ]]; then
    log "tls-crypt-v2 server key: found $pki/tls-crypt-v2-server.key, not touched by this script"
    return 0
  fi
  KEY_TO_MAKE=1
  if [[ -n "$MODE" ]]; then
    die "${pki}/tls-crypt-v2-server.key does not exist: this install is older than v0.5.0. The root upgrade starts from a v0.5.x install. Upgrade it to v0.5.x first (UPGRADING.md, v0.4.4 to v0.5.0), then run this command again. Nothing was changed."
  fi
  if [[ $ACCEPT_REISSUE -eq 0 ]]; then
    die "this upgrade ends every client config issued before it. It makes the tls-crypt-v2 server key (${pki}/tls-crypt-v2-server.key does not exist yet): from the first start of the new openvpn container a config made by v0.4.4 or older is refused, it does not say why, and every user needs a new config, once. Read step 1 of the v0.4.4 to v0.5.0 section of UPGRADING.md, tell your users, then run this command again with --accept-client-reissue (--yes does not stand in for it). To see the plan first, run it again with --dry-run --accept-client-reissue: that prints the plan and every command and runs nothing, so the key is not made. Nothing was changed: no backup was taken, nothing was built or started."
  fi
}

# the init command, run after the backup and the build, before the ordered start. Only when the key is to be made.
make_server_key() {
  [[ $KEY_TO_MAKE -eq 1 ]] || return 0
  STAGE="create the tls-crypt-v2 server key"
  run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn
}

# ---------------------------------------------------------------- D4 address check
# D4: a user who already has a fixed address (ifconfig-push in the ccd directory) inside the AUTOMATIC range of the new address plan is NAMED
# before anything starts. The upgrade never refuses for it and never rewrites the address: the ccd files stay as they are. The check is
# setup/ovpn-pool.sh check, which only READS the ccd directory (it writes no file and opens no socket); the plan inputs (network, mask, IPv6
# network, pool range) are the values the compose file renders for the openvpn service, which is what the container will run with.

# value of one environment variable of the openvpn service in the rendered compose file; empty when it is not set there. RENDERED holds the
# whole rendered file (secrets included), so it is never printed: only the four plan variables are read from it.
RENDERED=""
rendered_env() {
  awk -v key="$1" '
    /^services:/ { ins = 1; next }
    /^[^[:space:]]/ { ins = 0 }
    ins && /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ { svc = $1; sub(/:$/, "", svc); next }
    ins && svc == "openvpn" && $1 == key ":" {
      v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/^["\047]|["\047]$/, "", v); print v; exit
    }
  ' <<<"$RENDERED"
}

check_address_conflicts() {
  STAGE="address check"
  log ""
  log "== Address check (D4: fixed addresses inside the automatic range)"
  local tool="" cand out="" rc=0 net mask net6 range range_from
  for cand in "$SCRIPT_DIR/../setup/ovpn-pool.sh" "$PROJECT_DIR/setup/ovpn-pool.sh"; do
    if [[ -f "$cand" ]]; then tool=$cand; break; fi
  done
  if [[ -z "$tool" ]]; then
    warn "address check NOT run: setup/ovpn-pool.sh was not found next to this script or in $PROJECT_DIR. Fixed addresses were NOT checked against the automatic range. The upgrade continues and changes no address."
    return 0
  fi
  if [[ ! -d "$CCD_DIR" ]]; then
    warn "address check NOT run: the ccd directory $CCD_DIR does not exist yet, so there are no fixed addresses to check. The upgrade continues."
    return 0
  fi
  RENDERED=$(compose config 2>/dev/null) || RENDERED=""
  net=$(rendered_env OVPN_SERVER_NET)
  mask=$(rendered_env OVPN_SERVER_MASK)
  net6=$(rendered_env OVPN_SERVER_NET6)
  range=$(rendered_env OVPN_POOL_RANGE)
  range_from="compose file"
  if [[ -z "$range" && -n "${OVPN_POOL_RANGE:-}" ]]; then
    # a compose file of an older release has no OVPN_POOL_RANGE line; the compose file of this release reads it from the environment
    range=$OVPN_POOL_RANGE
    range_from="the environment (OVPN_POOL_RANGE)"
  fi
  RENDERED=""
  log "ccd directory:  $CCD_DIR (read only)"
  log "network:        ${net:-default 172.16.100.0}/${mask:-default 255.255.255.0}${net6:+, IPv6 $net6}"
  log "pool range:     ${range:-not set, the default split: the first three quarters automatic} (${range_from})"
  log "tool:           $tool check"
  out=$(OVPN_SERVER_NET="$net" OVPN_SERVER_MASK="$mask" OVPN_SERVER_NET6="$net6" OVPN_POOL_RANGE="$range" sh "$tool" check "$CCD_DIR" 2>&1) || rc=$?
  [[ -z "$out" ]] || printf '%s\n' "$out"
  if [[ "$out" =~ ovpn-pool-result\ check\ users=([0-9]+)\ conflicts=([0-9]+)\ unchecked=([0-9]+) ]]; then
    ADDR_CONFLICTS=${BASH_REMATCH[2]}
    case "$rc" in
      0) log "address check: ${BASH_REMATCH[1]} user(s) checked, no fixed address inside the automatic range." ;;
      1)
        log "address check: ${ADDR_CONFLICTS} fixed address(es) inside the automatic range, named above."
        log "What the upgrade does about it: nothing. It does not stop, and it does not rewrite any ccd file or address (D4): each named user keeps the address."
        log "To fix it, choose one of the two ways printed above; either can be done after the upgrade, and OVPN_POOL_RANGE has to be the same for the openvpn and the ovpn-admin service."
        ;;
      *) log "address check: NOT every entry could be checked (status $rc, see above): the users listed there are not known to be clean. The upgrade continues and changes no address." ;;
    esac
  else
    ADDR_CONFLICTS=-1
    warn "address check NOT completed (status $rc, no result line): fixed addresses were NOT checked against the automatic range. If the ccd files are owned by root, re-run with sudo. The upgrade continues and changes no address."
  fi
  if [[ $DRY_RUN -eq 1 ]]; then
    log "Dry run: this check only READ $CCD_DIR. Nothing was changed: no file written, no address rewritten, nothing built, pulled or started."
  fi
}

# ---------------------------------------------------------------- v0.6.0: no root, no v0.6.0 master
# SPEC.md D12 (owner question O2: a v0.6.0 master does not run without a root) and its consequence for this script (SPEC.md 2, point 6: "The
# upgrade script refuses before it changes anything, so the stack keeps running v0.5.0 while the operator does the ceremony"). The upgrade of
# every release (no root flag) on a master whose PKI exists and holds none of the three root files would recreate the master on this version
# with one self-signed CA, as v0.5.x, and say nothing about it: it stops here, after the preflight's reads and before the plan, the backup, the
# build or any compose command that changes something. The decision is the start script's own (setup/configure.sh): the role is OVPN_ROLE of
# the openvpn service as the compose file renders it (empty is a master), and "has a root" is any of root-ca.crt, root-crl.pem, root-ca.id in
# pki/ (one or two of them is a half-written root, which the start itself refuses and names). Not refused: a slave (it gets its root with the
# sync from its master and never makes one), a data directory without a PKI (no CA to upgrade: the fresh start that preflight warns about),
# and --backup-only (it upgrades nothing). The root modes never come here.
check_master_root() {
  [[ -z "$MODE" && $BACKUP_ONLY -eq 0 ]] || return 0
  STAGE="root check of the master"
  local role pki f
  RENDERED=$(compose config 2>/dev/null) || die "$COMPOSE_STR config failed for $FILES_TXT, so the script cannot tell whether this stack is a master or a slave. Nothing was changed."
  role=$(rendered_env OVPN_ROLE)
  RENDERED=""
  if [[ "$role" == slave ]]; then
    log "role: slave (OVPN_ROLE of the openvpn service): a slave gets its root with the sync from its master, so this upgrade does not ask for one"
    return 0
  fi
  pki="$EASYRSA_DIR/pki"
  [[ -d "$EASYRSA_DIR" ]] || return 0
  if [[ ! -x "$EASYRSA_DIR" || ( -d "$pki" && ! -x "$pki" ) ]]; then
    die "cannot look into $EASYRSA_DIR (permission denied): the script must know whether this master has a root, and it does not guess. Re-run with sudo. Nothing was changed."
  fi
  [[ -e "$pki/ca.crt" || -L "$pki/ca.crt" ]] || return 0
  for f in root-ca.crt root-crl.pem root-ca.id; do
    if [[ -e "$pki/$f" || -L "$pki/$f" ]]; then
      log "root: $pki/$f is there; this master was given its root, and the upgrade goes on"
      return 0
    fi
  done
  die "this master has no root (none of root-ca.crt, root-crl.pem and root-ca.id is in $pki), and this script does not upgrade a master to v0.6.0 without one, so it changed nothing: make the root first, as docs/ROOT-CA.md says, with --root-request and then --root-bundle DIR --root-fingerprint HEX."
}

# ---------------------------------------------------------------- v0.6.0: the offline root (UPGRADING.md, v0.5.0 to v0.6.0, steps 6 and 8)
# The two modes run the panel binary's one-shot modes (rootca.go; SPEC.md 7.3, D13) in the new panel image with "compose run --no-deps",
# in the network namespace of the running openvpn container: the sequence of probes/rootca-upgrade.sh, which measured it on a v0.5.1
# install. The installer owns every step of the install (the journal, the backup directory of the server renewal, the step-3 test, the
# refusal that names that directory); this script orders the commands around it and adds no step of its own between them.

# set when the installer has ended with status 0 in this run
ROOT_INSTALLED=0
# set by check_root_mode when the journal of an interrupted install is there: this run is the resume, and the archive it takes holds the
# half-installed PKI. The backup from before the install is the one of the run that was interrupted.
ROOT_RESUMED=0

# the arguments of the root modes, read against the compose file: the panel's mount of the easy-rsa directory, the PKI of an existing
# install, and the bundle directory inside that mount. Only reads; refuses before the plan with nothing changed.
check_root_mode() {
  [[ -n "$MODE" ]] || return 0
  STAGE="root upgrade check"
  local pki panel_dir ovpn_dir b rel
  [[ -n "$PANEL_EASYRSA_RAW" ]] || die "$FILES_TXT $(one_or_many does do) not mount the easy-rsa directory into the ovpn-admin service at $PANEL_EASYRSA_TARGET, where the panel binary runs the installer. Use the docker-compose.yaml of ${TARGET_VERSION}. Nothing was changed."
  panel_dir=$(realpath -m "$PROJECT_DIR/$PANEL_EASYRSA_RAW")
  if [[ -n "$OVPN_EASYRSA_RAW" ]]; then
    ovpn_dir=$(realpath -m "$PROJECT_DIR/$OVPN_EASYRSA_RAW")
    [[ "$ovpn_dir" == "$panel_dir" ]] || two_easyrsa_dirs "$ovpn_dir" "$panel_dir"
  fi
  EASYRSA_DIR=$panel_dir
  pki="$EASYRSA_DIR/pki"
  if [[ ! -x "$EASYRSA_DIR" || ( -d "$pki" && ! -x "$pki" ) ]]; then
    die "cannot look into $EASYRSA_DIR (permission denied). Re-run with sudo. Nothing was changed."
  fi
  if [[ ! -e "$pki/ca.crt" || ! -e "$pki/issued/server.crt" ]]; then
    die "$pki has no ca.crt or no issued/server.crt. The root modes of this script upgrade an existing install that serves; a first root on a fresh install is not built in this version. Nothing was changed."
  fi
  # both modes run the panel binary in the network namespace of the openvpn container (the S1 line of SPEC.md 7.1; D24 says why that
  # container waits instead of exiting). Read only: is one running?
  VPN_RUNNING=$(docker ps --filter "label=com.docker.compose.project=${PROJECT_NAME}" --filter "label=com.docker.compose.service=openvpn" --format '{{.ID}}') \
    || die "could not ask docker whether the openvpn container of '$PROJECT_NAME' runs. Nothing was changed."
  if [[ "$MODE" == root-request && -z "$VPN_RUNNING" ]]; then
    die "no openvpn container of the compose project '$PROJECT_NAME' is running. The request is made beside the running stack, in its network namespace. Start the stack as it runs today, then run this command again. Nothing was changed."
  fi
  [[ "$MODE" == root-install ]] || return 0
  [[ ! -e "$EASYRSA_DIR/root-install.journal" ]] || ROOT_RESUMED=1
  b=$ROOT_BUNDLE_ARG
  [[ "$b" == /* ]] || b="$PROJECT_DIR/$b"
  b=$(realpath -m -- "$b")
  if [[ "$b" != "$EASYRSA_DIR"/* ]]; then
    die "the bundle directory $b is not inside the easy-rsa directory $EASYRSA_DIR. The installer runs in the panel container and sees only that directory (at $PANEL_EASYRSA_TARGET): copy root-bundle to $EASYRSA_DIR/root-in/ and name that copy. Nothing was changed."
  fi
  rel=${b#"$EASYRSA_DIR"/}
  [[ "$rel" =~ ^[A-Za-z0-9._/-]+$ ]] || die "the path of the bundle directory inside $EASYRSA_DIR may hold only letters, digits, '.', '_', '-' and '/': '$rel'. Nothing was changed."
  [[ -d "$b" ]] || die "the bundle directory does not exist: $b. Copy root-bundle from the ceremony there first. Nothing was changed."
  ROOT_BUNDLE_DIR=$b
  ROOT_BUNDLE_IN="$PANEL_EASYRSA_TARGET/$rel"
  if [[ -z "$VPN_RUNNING" ]]; then
    if [[ -e "$EASYRSA_DIR/root-install.journal" ]]; then
      VPN_START_FIRST=1
    else
      die "no openvpn container of the compose project '$PROJECT_NAME' is running. The installer runs beside the running VPN, in its network namespace, while the VPN of the old version keeps serving. Start the stack as it ran before this upgrade, then run this command again. Nothing was changed."
    fi
  fi
}

# set by check_root_mode: the openvpn container is not running and the journal of an interrupted install is there (the case after "stop the
# stack" and the restore that a refusal names). Then the openvpn service of the new image is started first: while the journal is there it
# does not serve and does not touch pki/ (SPEC.md 7.1 row S4, D24: it waits with the VPN port closed), and the installer runs beside it.
VPN_RUNNING=""
VPN_START_FIRST=0
root_vpn_first() {
  [[ $VPN_START_FIRST -eq 1 ]] || return 0
  STAGE="start the openvpn container that the installer runs beside"
  log ""
  log "== The openvpn container is not running and an install was interrupted: start the new openvpn first (it waits, port closed, while the journal is there)"
  run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" up -d --no-build --no-deps openvpn
}

# the panel binary, one-shot, in the panel image of this checkout, beside the running openvpn container (its network namespace: the installer
# asks the panel's port there). -T: no terminal, so the output is the same whether or not the script runs in one.
PANEL_RUN=(run -T --rm --no-deps)

root_request() {
  STAGE="the request (--root-request)"
  log ""
  log "== The request of the issuing key"
  run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "${PANEL_RUN[@]}" ovpn-admin /app/ovpn-admin --root-request
}

# 11.1 step 8, first: the installer's own check, which reads the bundle and the PKI and writes nothing. It runs while the panel still runs
# (the check does not ask the panel's port). A refusal here stops the script before the backup.
root_check() {
  STAGE="root check (the installer's --root-check, nothing is written)"
  log ""
  log "== Check of the bundle and the PKI"
  if ! run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "${PANEL_RUN[@]}" ovpn-admin /app/ovpn-admin \
    "--root-install=$ROOT_BUNDLE_IN" --root-check "--root-fingerprint=$ROOT_FP"; then
    die "the installer's check refused (its message is above). This run changed nothing: it took no backup, stopped nothing and did not touch the VPN. If the message says that --root-install is an unknown flag, the panel image is still the old one: run --root-request first, it builds the new images."
  fi
}

root_stop_panel() {
  STAGE="stop the panel"
  log ""
  log "== Stop the panel (the installer must be the only process that writes the PKI); the VPN keeps running"
  run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" stop ovpn-admin
}

root_install() {
  STAGE="install the root (the installer, --root-install)"
  log ""
  log "== Install the root while the VPN of the old version still runs"
  # The test seam of SPEC.md P16 (rootca.go, rootInstallPoint): with both variables set in this script's environment, the installer stops at
  # the named point so that a test can kill it there. Forwarded only when both are set; never set them on a real upgrade.
  local -a seam=()
  if [[ -n "${OVPN_ROOT_INSTALL_PAUSE_AT:-}" && -n "${OVPN_ROOT_INSTALL_PAUSE_FILE:-}" ]]; then
    seam=(-e OVPN_ROOT_INSTALL_PAUSE_AT -e OVPN_ROOT_INSTALL_PAUSE_FILE)
    log "test seam set: the installer pauses at ${OVPN_ROOT_INSTALL_PAUSE_AT} (a test of a stop; not an upgrade)"
  fi
  if ! run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "${PANEL_RUN[@]}" ${seam[@]+"${seam[@]}"} ovpn-admin /app/ovpn-admin \
    "--root-install=$ROOT_BUNDLE_IN" "--root-fingerprint=$ROOT_FP"; then
    die "the installer did not finish (its message is above). The VPN of the old version was not touched by this script and still runs; the panel stays stopped."
  fi
  [[ $DRY_RUN -eq 1 ]] || ROOT_INSTALLED=1
}

# openvpn and ovpn-admin recreated together on the new images (11.1 step 8; probes/rootca-upgrade.sh): the panel comes up even when the new
# openvpn waits on a failed start check (D24), and the script then says that the VPN is not serving and ends with an error.
# When this run started the new openvpn first (root_vpn_first), that container is already the new one, and it goes on by itself as soon as
# the installer has removed the journal (SPEC.md 7.2, the wait procedure: it reads the table again every 5 seconds). It is not recreated: a
# recreate can stop it in the middle of its own easy-rsa run, and the easy-rsa lock file left behind stops the next start (measured: the
# start of the recreated container ended with "ERROR: lock-file exists!"). Only the panel (and the proxy) is started then.
# With the sync proxy (WITH_PROXY) it is in the same command as the panel: both live in the network namespace of openvpn.
root_recreate() {
  STAGE="recreate openvpn and $DEPS_TXT"
  local served=0 wm=0
  log ""
  if [[ $VPN_START_FIRST -eq 1 ]]; then
    # the openvpn of step 0 finishes its start first (its own gen-crl among it), then the panel, as the ordered start of every release does
    log "== The new openvpn, started first by this run, goes on by itself now that the journal is gone; then $DEPS_TXT on the new $(if [[ $WITH_PROXY -eq 1 ]]; then echo images; else echo image; fi)"
    wait_management || wm=$?
    STAGE="start $DEPS_TXT"
    run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "${ROOT_DEPS_UP[@]}"
  else
    log "== Recreate openvpn and $DEPS_TXT on the new images (every tunnel drops once here and reconnects)"
    run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "${ROOT_UP[@]}"
    wait_management || wm=$?
  fi
  [[ $wm -ne 0 ]] || served=1
  if [[ $served -eq 0 ]]; then
    STAGE="wait for management interface"
    if [[ $wm -eq 2 ]]; then
      printf 'ERROR: the VPN is NOT serving. The root is installed (the installer ended with status 0) and the panel was started, but the start of the new openvpn container failed: %s\n' "$START_FAILED" | redact >&2
      exit 1
    fi
    printf 'ERROR: the VPN is NOT serving. The root is installed (the installer ended with status 0) and the panel was started, but the new openvpn container did not open its management interface within %ss. Its log above says why; a container that waits on a start check repeats the reason at most once every 120 seconds.\n' "$MGMT_TIMEOUT" >&2
    exit 1
  fi
}

# what the archive of a resumed root install is, and which backup is the one from before the install
root_resume_archive() {
  log "The resume-run archive (the backup that this run took) is: ${BACKUP_FILE}"
  log "It holds the half-installed PKI with the installer's journal, not the data from before the install."
  log "Keep the backup of the first run, the one that the interrupted run named: it is the only one from before the install."
}

# what to do after a stop of the root install, printed by on_exit (11.1 step 8 and step 14, in their words)
print_root_resume() {
  local cmd f files="" dc="$COMPOSE_STR -p $PROJECT_NAME $F_STR" start archive="The backup of this run is: ${BACKUP_FILE}"
  for f in "${COMPOSE_FILES[@]}"; do files+=" --compose-file $f"; done
  start="  $dc up -d openvpn ovpn-admin"
  [[ $WITH_PROXY -eq 0 ]] || start="  $dc up -d openvpn"$'\n'"  $dc ${DEPS_UP[*]}"
  cmd="$PROG --project-dir $PROJECT_DIR --project-name $PROJECT_NAME$files --target-version $TARGET_VERSION --root-bundle $ROOT_BUNDLE_ARG --root-fingerprint <yours>"
  [[ $ROOT_RESUMED -eq 0 ]] || archive=$(root_resume_archive)
  if [[ $ROOT_INSTALLED -eq 1 ]]; then
    cat >&2 <<EOF

================ THE ROOT IS INSTALLED; THE START DID NOT FINISH ================
The installer ended with status 0. What failed is the start of the new containers (stage above).
${archive}
Read the openvpn log (${dc} logs openvpn), fix what it names, then start it:
${start}
To go back instead: UPGRADING.md, v0.5.0 to v0.6.0, step 14.
=================================================================================
EOF
    return 0
  fi
  [[ $ROOT_RESUMED -eq 1 ]] || archive+=$'\n'"Keep it: it is the backup from before the install."
  cat >&2 <<EOF

================ THE ROOT INSTALL DID NOT FINISH (nothing was rolled back) ================
${archive}
Run the same command again. It finishes what was begun:
  ${cmd}
One exception: if that run refuses and names a backup directory (pki/server-backup-<digits>), the stop came while the
server certificate was being renewed. Then stop the stack, restore that directory over ${EASYRSA_DIR}/pki/ as the
refusal says, remove the leftover files it lists, and run the same command again. Do not delete or rename that backup
directory. Until then, do not restart the old containers.
To go back instead: UPGRADING.md, v0.5.0 to v0.6.0, step 14.
===========================================================================================
EOF
}

# ---------------------------------------------------------------- plan
print_plan() {
  log ""
  log "== Plan"
  [[ $DRY_RUN -eq 0 ]] || log "(dry run: nothing below is executed)"
  log "project dir:   $PROJECT_DIR"
  if [[ $N_FILES -eq 1 ]]; then
    log "compose file:  $FILES_LIST"
  else
    log "compose files: $FILES_LIST (merged in this order)"
  fi
  log "project name:  $PROJECT_NAME"
  log "target:        ${TARGET_VERSION}"
  if [[ $AUDIT_MISSING_DIR -eq 1 && "$MODE" != root-request ]]; then
    log "audit dir:     $AUDIT_SRC does not exist and will be created with mode 0755 before the backup"
  fi
  if [[ -z "$MODE" ]]; then
    log "backup:        $BACKUP_DIR/pre-${TARGET_VERSION}-${TS}.tar.gz  (${SOURCES[*]})"
  fi
  if [[ "$MODE" != root-request ]]; then
    log "address check: done above, read only (setup/ovpn-pool.sh check); it never stops the upgrade and never rewrites an address"
  fi
  if [[ $KEY_TO_MAKE -eq 1 ]]; then
    log "client re-issue: ${EASYRSA_DIR}/pki/tls-crypt-v2-server.key is made after the backup and the build (--accept-client-reissue); from the first start of the new openvpn container every client config issued before is refused and every user needs a new one"
  fi
  if [[ "$MODE" == root-request ]]; then
    log "mode:          --root-request (UPGRADING.md, v0.5.0 to v0.6.0, step 6). The stack keeps running; no backup, nothing stopped or recreated"
    if [[ $HAS_BUILD -eq 1 ]]; then
      log "1. build:      $COMPOSE_STR -p $PROJECT_NAME $F_STR build --pull$(pin_text)"
      [[ ${#PULL_ALSO[@]} -eq 0 ]] || log "               $COMPOSE_STR -p $PROJECT_NAME $F_STR pull ${PULL_ALSO[*]}"
    else
      log "1. pull:       $COMPOSE_STR -p $PROJECT_NAME $F_STR pull"
    fi
    log "2. request:    $COMPOSE_STR -p $PROJECT_NAME $F_STR ${PANEL_RUN[*]} ovpn-admin /app/ovpn-admin --root-request"
    log "               writes ${EASYRSA_DIR}/pki/reqs/ca.req (kept if it is there already for this key) and prints its SHA-256"
    log "never run:     stop, up, down, down -v, volume removal, rm"
    return 0
  fi
  if [[ "$MODE" == root-install ]]; then
    log "mode:          --root-bundle (UPGRADING.md, v0.5.0 to v0.6.0, step 8), in this order:"
    log "bundle:        ${ROOT_BUNDLE_DIR} (in the panel container: ${ROOT_BUNDLE_IN})"
    log "fingerprint:   ${ROOT_FP}"
    if [[ $VPN_START_FIRST -eq 1 ]]; then
      log "0. openvpn:    not running, and the journal of an interrupted install is there: started first from the new image, where it waits"
      log "               with the VPN port closed while the journal is there (SPEC.md 7.1 S4, D24):"
      log "               $COMPOSE_STR -p $PROJECT_NAME $F_STR up -d --no-build --no-deps openvpn"
    else
      log "0. openvpn:    running (${VPN_RUNNING}); it keeps serving until step 5"
    fi
    log "1. check:      $COMPOSE_STR -p $PROJECT_NAME $F_STR ${PANEL_RUN[*]} ovpn-admin /app/ovpn-admin --root-install=${ROOT_BUNDLE_IN} --root-check --root-fingerprint=${ROOT_FP}"
    log "               (writes nothing; a refusal stops here, before the backup)"
    log "2. backup:     $BACKUP_DIR/pre-${TARGET_VERSION}-${TS}.tar.gz  (${SOURCES[*]})"
    local keeps="(the VPN keeps running)"
    [[ $WITH_PROXY -eq 0 ]] || keeps="(the VPN and the sync proxy keep running; slaves get 502 until step 5)"
    log "3. stop panel: $COMPOSE_STR -p $PROJECT_NAME $F_STR stop ovpn-admin   $keeps"
    log "4. install:    $COMPOSE_STR -p $PROJECT_NAME $F_STR ${PANEL_RUN[*]} ovpn-admin /app/ovpn-admin --root-install=${ROOT_BUNDLE_IN} --root-fingerprint=${ROOT_FP}"
    log "               (the installer keeps its journal at ${EASYRSA_DIR}/root-install.journal; a stop is finished by running this command again)"
    if [[ $VPN_START_FIRST -eq 1 ]]; then
      log "5. panel:      $COMPOSE_STR -p $PROJECT_NAME $F_STR ${ROOT_DEPS_UP[*]}   (after the wait below: openvpn, the new one of step 0, goes on by itself)"
    else
      log "5. recreate:   $COMPOSE_STR -p $PROJECT_NAME $F_STR ${ROOT_UP[*]}   (every tunnel drops once)"
    fi
    log "               wait for the management interface for up to ${MGMT_TIMEOUT}s (probe below)"
    log "health:        GET $HEALTH_URL for up to ${HEALTH_TIMEOUT}s"
    log "never run:     down, down -v, volume removal, rm"
    return 0
  fi
  if [[ $BACKUP_ONLY -eq 1 ]]; then
    log "stop after the backup (--backup-only)"
  else
    if [[ $HAS_BUILD -eq 1 ]]; then
      log "upgrade:       $COMPOSE_STR -p $PROJECT_NAME $F_STR build --pull$(pin_text)"
      [[ ${#PULL_ALSO[@]} -eq 0 ]] || log "               $COMPOSE_STR -p $PROJECT_NAME $F_STR pull ${PULL_ALSO[*]}"
    else
      log "upgrade:       $COMPOSE_STR -p $PROJECT_NAME $F_STR pull"
      [[ -z "$ALPINE_PIN" ]] || warn "ALPINE_VERSION=$ALPINE_PIN is set but the compose file pulls registry images: nothing is built and the pin has no effect"
    fi
    if [[ $KEY_TO_MAKE -eq 1 ]]; then
      log "server key:    $COMPOSE_STR -p $PROJECT_NAME $F_STR run --rm --no-deps --entrypoint /etc/openvpn/setup/tls-crypt-v2-init.sh openvpn"
    fi
    log "start:         $COMPOSE_STR -p $PROJECT_NAME $F_STR up -d --no-deps openvpn"
    log "               wait for the management interface for up to ${MGMT_TIMEOUT}s (probe below)"
    log "               $COMPOSE_STR -p $PROJECT_NAME $F_STR ${DEPS_UP[*]}"
    if [[ $WITH_PROXY -eq 1 ]]; then
      log "sync proxy:    ovpn-admin and sync-proxy are recreated together after openvpn, so that both join its new network namespace. Not in the backup: the proxy's configuration file and TLS directory (OVPN_SYNC_PROXY_CONF, OVPN_SYNC_TLS_DIR)"
      [[ $PROXY_RUNNING != no ]] || log "               no running sync-proxy container was found: this run creates and starts it"
    fi
    log "health:        GET $HEALTH_URL for up to ${HEALTH_TIMEOUT}s"
  fi
  log "never run:     down, down -v, volume removal, rm"
}

confirm() {
  [[ $DRY_RUN -eq 0 && $ASSUME_YES -eq 0 ]] || return 0
  [[ -t 0 ]] || die "stdin is not a terminal; pass --yes to run without the confirmation prompt"
  local answer question="Back up and upgrade now? [y/N] "
  [[ "$MODE" != root-request ]] || question="Build the new images and write the request now? [y/N] "
  [[ "$MODE" != root-install ]] || question="Check the bundle, back up, stop the panel, install the root and recreate the stack now? [y/N] "
  read -r -p "$question" answer
  [[ "$answer" == "y" || "$answer" == "Y" || "$answer" == "yes" ]] || { log "Aborted, nothing was changed."; exit 0; }
}

# ---------------------------------------------------------------- backup
backup() {
  STAGE="backup"
  log ""
  log "== Backup"
  BACKUP_FILE="$BACKUP_DIR/pre-${TARGET_VERSION}-${TS}.tar.gz"

  if [[ $DRY_RUN -eq 1 ]]; then
    [[ $AUDIT_MISSING_DIR -eq 0 ]] || printf '+ mkdir -p %s && chmod 0755 %s\n' "$PROJECT_DIR/$AUDIT_SRC" "$PROJECT_DIR/$AUDIT_SRC"
    printf '+ mkdir -p %s\n' "$BACKUP_DIR"
    printf '+ tar -czf %s -C %s %s\n' "$BACKUP_FILE" "$PROJECT_DIR" "${SOURCES[*]}"
    log "(dry run) no archive written; a real run prints its path, size and sha256 here"
    return 0
  fi

  [[ ! -e "$BACKUP_FILE" ]] || die "backup file already exists: $BACKUP_FILE"
  if [[ $AUDIT_MISSING_DIR -eq 1 ]]; then
    printf '+ mkdir -p %s && chmod 0755 %s\n' "$PROJECT_DIR/$AUDIT_SRC" "$PROJECT_DIR/$AUDIT_SRC"
    { mkdir -p "$PROJECT_DIR/$AUDIT_SRC" && chmod 0755 "$PROJECT_DIR/$AUDIT_SRC"; } || die "could not create $PROJECT_DIR/$AUDIT_SRC. Nothing was changed."
  fi
  # the archive holds the CA private key: owner-only
  (umask 077 && mkdir -p "$BACKUP_DIR")
  printf '+ tar -czf %s -C %s %s\n' "$BACKUP_FILE" "$PROJECT_DIR" "${SOURCES[*]}"
  if ! (umask 077 && tar -czf "$BACKUP_FILE" -C "$PROJECT_DIR" "${SOURCES[@]}"); then
    die "tar failed (unreadable files? the data of a running stack is often owned by root: re-run with sudo). Nothing was changed."
  fi

  local size entries sum
  size=$(stat -c %s "$BACKUP_FILE")
  [[ "$size" -gt 0 ]] || die "backup archive is empty: $BACKUP_FILE"
  entries=$(tar -tzf "$BACKUP_FILE" | wc -l)
  [[ "$entries" -gt 0 ]] || die "backup archive has no entries: $BACKUP_FILE"
  sum=$(sha256sum "$BACKUP_FILE" | cut -d' ' -f1)
  # asked of the archive itself: a key can also be made after the backup without KEY_TO_MAKE (the first start of a directory without a PKI)
  if tar -tzf "$BACKUP_FILE" "${EASYRSA_DIR#"$PROJECT_DIR"/}/pki/tls-crypt-v2-server.key" >/dev/null 2>&1; then KEY_IN_BACKUP=1; fi
  BACKUP_DONE=1
  log "backup archive: $BACKUP_FILE"
  log "size (bytes):   $size"
  log "entries:        $entries"
  log "sha256:         $sum"
}

# ---------------------------------------------------------------- upgrade and health
upgrade() {
  STAGE="upgrade"
  log ""
  log "== Upgrade"
  fetch_images
  # v0.5.0: the tls-crypt-v2 server key, made by the init command of the new image, before the new openvpn container starts: without it that
  # container stops at its first check (setup/configure.sh) and serves nobody
  make_server_key
  # ordered start: ovpn-admin connects to the management interface of openvpn, which is not listening
  # until openvpn has finished its first-start work (DH parameters take ~20s), so openvpn goes first
  STAGE="start openvpn"
  run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" up -d --no-deps openvpn
  wait_management
  # with the sync proxy: ONE command for the panel and the proxy, forced. Since the start of the new openvpn both sit in the old network
  # namespace, still "running" with only lo; recreating them puts both into the new one
  STAGE="start $DEPS_TXT"
  run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" "${DEPS_UP[@]}"
}

# the new images: built with --pull from this checkout, or pulled when the compose file names registry images. build --pull builds every service
# that has a build: section, the shipped sync proxy among them; detect_proxy_build says what a proxy stack pulls by name after it
fetch_images() {
  STAGE="upgrade"
  if [[ $HAS_BUILD -eq 1 ]]; then
    local -a pin=()
    [[ -z "$ALPINE_PIN" ]] || pin=(--build-arg "ALPINE_VERSION=${ALPINE_PIN}")
    # the +"${arr[@]}" form keeps an empty array safe under set -u on Bash < 4.4: no pin = the same command as before
    run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" build --pull ${pin[@]+"${pin[@]}"}
    # a registry image next to built ones (a proxy that is not built here): before anything is recreated, not in the middle of the start
    [[ ${#PULL_ALSO[@]} -eq 0 ]] || run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" pull "${PULL_ALSO[@]}"
  else
    run "${COMPOSE_CMD[@]}" -p "$PROJECT_NAME" "${F_ARGS[@]}" pull
  fi
}

# the management interface listens on 127.0.0.1:8989 inside the openvpn container (setup/configure.sh).
# The sleep matters: BusyBox nc exits as soon as its stdin hits EOF, so "printf 'version\nquit\n' | nc"
# only ever shows the banner (">INFO:OpenVPN Management Interface Version 6") and loses the reply.
MGMT_PROBE="(printf 'version\\n'; sleep 1; printf 'quit\\n') | nc -w 2 127.0.0.1 8989"

# SPEC.md 7.2 (D24): while a failed start check makes the openvpn container wait, setup/configure.sh keeps the record start-wait in its state
# tree, one line: the state and the sentence of the wait. It is read here through the same "compose exec" as the probe (E33). The first word
# "start-wait:" is printed by the read itself, so an empty answer or an error of compose is never taken for a record.
START_WAIT_READ='f="${OVPN_STATE_DIR:-/var/lib/ovpn-admin}/control/start-wait"; if [ -f "$f" ]; then printf "start-wait: "; head -n 1 "$f"; fi'
# A record is believed when it is still there START_WAIT_CONFIRM seconds after it was first seen. The container reads its checks again every 5
# seconds (the wait procedure of 7.2) and removes the record when a wait passes, so a record that is that old is a check that failed again; one
# seen only once may be the last word of an earlier start (the state tree outlives the container) or of a wait that has just ended (the
# journal of an interrupted install, removed by the installer a moment before this wait began).
START_WAIT_CONFIRM=8
# the reason, set by start_failed when the start of the openvpn container has failed
START_FAILED=""

# start_failed: 0 (and START_FAILED set) when the start of the openvpn container has failed: the container has ended (exited, dead, or
# restarting after an exit), or it waits on a failed start check (the record start-wait, seen twice). 1 otherwise, also when it cannot be told:
# then the wait goes on to its timeout as before. Reads only. sw_seen is the caller's: when the record was first seen.
start_failed() {
  local cid="" st="" line="" rec=""
  cid=$(compose ps -a -q openvpn 2>/dev/null | head -n 1) || cid=""
  if [[ -n "$cid" ]]; then
    st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$cid" 2>/dev/null) || st=""
    case "${st%% *}" in
      exited | dead | restarting)
        line=$(docker logs --tail 200 "$cid" 2>&1 | grep -E '^ERROR' | tail -n 1) || line=""
        [[ -n "$line" ]] || { line=$(docker logs --tail 1 "$cid" 2>&1 | tail -n 1) || line=""; }
        START_FAILED="the openvpn container has ended (${st%% *}, exit status ${st#* }); its last ERROR line: ${line:-<none>}"
        return 0
        ;;
    esac
  fi
  rec=$(compose exec -T openvpn sh -c "$START_WAIT_READ" 2>/dev/null) || rec=""
  rec=$(grep -m 1 '^start-wait: ' <<<"$rec") || rec=""
  rec=${rec#start-wait: }
  if [[ -z "$rec" ]]; then
    sw_seen=""
    return 1
  fi
  if [[ -z "$sw_seen" ]]; then
    sw_seen=$SECONDS
    return 1
  fi
  [[ $((SECONDS - sw_seen)) -ge $START_WAIT_CONFIRM ]] || return 1
  START_FAILED="it waits on a failed start check with the VPN port closed (record start-wait, state ${rec%% *}): ${rec#* }"
  return 0
}

# 0: the management interface answered. 1: it did not answer within MGMT_TIMEOUT. 2: the start failed (start_failed), said at once.
wait_management() {
  STAGE="wait for management interface"
  if [[ $DRY_RUN -eq 1 ]]; then
    local after="ovpn-admin is started only after it passes"
    [[ "$MODE" != root-install ]] || after="in the root upgrade ovpn-admin is started whether or not this passes; it tells whether the VPN serves"
    printf '+ %s -p %s %s exec -T openvpn sh -c "%s" | grep -q %s   (every 2s, up to %ss; %s)\n' \
      "$COMPOSE_STR" "$PROJECT_NAME" "$F_STR" "$MGMT_PROBE" "'OpenVPN Version'" "$MGMT_TIMEOUT" "$after"
    printf '  and on every attempt that does not answer: the state of the openvpn container and its record start-wait (SPEC.md 7.2); a start that has failed ends the wait at once\n'
    return 0
  fi
  log "waiting up to ${MGMT_TIMEOUT}s for the OpenVPN management interface (127.0.0.1:8989 in the openvpn container)"
  local start=$SECONDS deadline=$((SECONDS + MGMT_TIMEOUT)) attempt=0 out="" nc_ok=0 nc_missing=0 rc sw_seen="" failed=0
  START_FAILED=""
  while :; do
    attempt=$((attempt + 1))
    # a missing nc must be a clear error, not a silent timeout: "command -v" prints nothing and exits 1
    # when nc is absent, while a container that is not running yet makes compose print an error
    if [[ $nc_ok -eq 0 ]]; then
      rc=0
      out=$(compose exec -T openvpn sh -c 'command -v nc' 2>&1) || rc=$?
      if [[ $rc -eq 0 ]]; then
        nc_ok=1
      elif [[ -z "$out" ]]; then
        # a container that ends while the exec runs answers like a missing nc (no output, a non-zero status; measured on a start that
        # ended with easy-rsa's lock-file error): its start state is asked first, and nc is called missing only when the same answer comes
        # twice from a container that has not failed
        if start_failed; then
          failed=1
          break
        fi
        nc_missing=$((nc_missing + 1))
        [[ $nc_missing -lt 2 ]] || die "the 'nc' tool is missing in the openvpn container, so the management interface cannot be probed. The v0.1.1 openvpn image provides BusyBox nc: rebuild it (build --pull) and re-run. ovpn-admin was NOT started."
      fi
    fi
    if [[ $nc_ok -eq 1 ]]; then
      out=$(compose exec -T openvpn sh -c "$MGMT_PROBE" 2>&1) || true
      if grep -q 'OpenVPN Version' <<<"$out"; then
        log "management interface answered on attempt ${attempt} after about $((SECONDS - start))s"
        return 0
      fi
    fi
    # SPEC.md 7.2, D24: a start that has failed is said now, with its reason, and not after the timeout; a slow start is waited for
    if start_failed; then
      failed=1
      break
    fi
    if [[ $attempt -eq 1 || $((attempt % 5)) -eq 0 ]]; then
      log "  attempt ${attempt} ($((SECONDS - start))s): management interface not answering yet"
    fi
    [[ $SECONDS -lt $deadline ]] || break
    sleep 2
  done
  {
    if [[ $failed -eq 1 ]]; then
      log "ERROR: the start of the openvpn container FAILED, so the VPN is NOT serving (seen on attempt ${attempt}, about $((SECONDS - start))s after the wait began; not waiting out the ${MGMT_TIMEOUT}s): ${START_FAILED}" | redact
    else
      log "NOT ready: the management interface did not answer within ${MGMT_TIMEOUT}s (${attempt} attempts)"
      log "last probe output (passwords and tokens redacted): ${out:-<none>}" | redact
    fi
    if [[ "$MODE" == root-install ]]; then
      log "ovpn-admin is started all the same: the root upgrade starts the panel also when the VPN does not serve."
    else
      log "ovpn-admin was NOT started or recreated."
    fi
    log "-- container status"
    compose ps -a || true
    log "-- last 40 openvpn log lines (passwords and tokens redacted)"
    compose logs --no-color --tail=40 openvpn 2>&1 | redact || true
  } >&2
  [[ $failed -eq 0 ]] || return 2
  return 1
}

redact() { sed -E 's/((password|passwd|token|secret)[=:] *)[^ &"]+/\1[redacted]/Ig'; }

health() {
  STAGE="health"
  log ""
  log "== Health"
  if [[ $DRY_RUN -eq 1 ]]; then
    printf '+ curl -fsS --max-time 5 %s   (every 3s, up to %ss)\n' "$HEALTH_URL" "$HEALTH_TIMEOUT"
    return 0
  fi
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  while :; do
    if curl -fsS --max-time 5 -o /dev/null "$HEALTH_URL" 2>/dev/null; then
      log "healthy: $HEALTH_URL answered 2xx after about $((SECONDS - (deadline - HEALTH_TIMEOUT)))s"
      compose ps
      return 0
    fi
    [[ $SECONDS -lt $deadline ]] || break
    sleep 3
  done
  {
    log "NOT healthy: $HEALTH_URL did not answer 2xx within ${HEALTH_TIMEOUT}s"
    log "-- container status"
    compose ps -a || true
    log "-- last 20 log lines (passwords and tokens redacted)"
    compose logs --no-color --tail=20 2>&1 | redact || true
  } >&2
  return 1
}

main() {
  preflight
  check_root_mode
  check_master_root
  check_client_reissue
  if [[ "$MODE" == root-request ]]; then
    print_plan
    STAGE="confirm"
    confirm
    log ""
    log "== Build the new images (the stack keeps running on the old ones)"
    fetch_images
    root_request
    STAGE="done"
    log ""
    if [[ $DRY_RUN -eq 1 ]]; then
      log "Dry run finished: nothing was changed or started."
      return 0
    fi
    log "The request is written; the stack still runs the old version and was not touched. Next (UPGRADING.md, v0.5.0 to v0.6.0):"
    log "  step 7: hold the ceremony with ${EASYRSA_DIR}/pki/reqs/ca.req and the SHA-256 above (docs/ROOT-CA.md)."
    log "  step 8: copy root-bundle to ${EASYRSA_DIR}/root-in/, then run this script again with"
    log "          --root-bundle ${EASYRSA_DIR}/root-in/root-bundle --root-fingerprint <the fingerprint on your paper>"
    log "Until then do not run \"docker compose up\" yourself: it would start the new openvpn without a root."
    return 0
  fi
  check_address_conflicts
  print_plan
  STAGE="confirm"
  confirm
  if [[ "$MODE" == root-install ]]; then
    root_vpn_first
    root_check
    backup
    root_stop_panel
    root_install
    root_recreate
    health
    STAGE="done"
    log ""
    if [[ $DRY_RUN -eq 1 ]]; then
      log "Dry run finished: nothing was changed or started."
      return 0
    fi
    if [[ $ROOT_RESUMED -eq 1 ]]; then
      log "Upgrade to ${TARGET_VERSION} finished: the root is installed and the stack runs on the new images."
      root_resume_archive
    else
      log "Upgrade to ${TARGET_VERSION} finished: the root is installed and the stack runs on the new images. Backup kept at: $BACKUP_FILE"
    fi
    log "Next (UPGRADING.md, v0.5.0 to v0.6.0): step 10, Confirm the server certificate in the panel once you have seen a client"
    log "connect (the installer renewed it); step 11, upgrade every slave the same day, after this master."
    log "One exception to step 10: while a start waits on the end date of the old CA certificate (pki/legacy-ca.crt), no client can"
    log "connect, and the wait cannot end before this Confirm. There, confirm the server certificate in the panel of the master"
    log "(Server certificate, Confirm) while the start waits."
    if [[ $ADDR_CONFLICTS -gt 0 ]]; then
      log "Reminder (D4): ${ADDR_CONFLICTS} fixed address(es) inside the automatic range were named above. No address was changed; each user keeps it."
    elif [[ $ADDR_CONFLICTS -lt 0 ]]; then
      log "Reminder (D4): fixed addresses were NOT fully checked against the automatic range, see the address check above."
    fi
    return 0
  fi
  backup
  if [[ $BACKUP_ONLY -eq 1 ]]; then
    log ""
    log "Backup only: nothing was built or started."
    return 0
  fi
  upgrade
  health
  STAGE="done"
  log ""
  if [[ $DRY_RUN -eq 1 ]]; then
    log "Dry run finished: nothing was changed or started."
  else
    log "Upgrade to ${TARGET_VERSION} finished. Backup kept at: $BACKUP_FILE"
  fi
  if [[ $ADDR_CONFLICTS -gt 0 ]]; then
    log "Reminder (D4): ${ADDR_CONFLICTS} fixed address(es) inside the automatic range were named above. No address was changed; each user keeps it."
  elif [[ $ADDR_CONFLICTS -lt 0 ]]; then
    log "Reminder (D4): fixed addresses were NOT fully checked against the automatic range, see the address check above."
  fi
}

main
