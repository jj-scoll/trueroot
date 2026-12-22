#!/bin/sh
# Install or upgrade trueroot on a systemd host, from an unpacked release
# archive (packaging/pack.sh). Safe to run again: with nothing to change it
# starts the daemon if it is stopped and checks its health.
#
# usage: install.sh [--expect-tier T2|T1|T0] [--config FILE]
#   --expect-tier  the lowest tier that counts as healthy (default T1)
#   --config       install FILE as /etc/trueroot/config.toml, unless the
#                  host has one: an existing config is never overwritten.
#                  profiles/ in the archive has some
#
# The archive's Sigma rule packs go to /etc/trueroot/sigma/<pack>/, whether
# or not the config uses them. Each is replaced as a whole, and one that a
# newer archive no longer has is removed. Rules at the top of that directory
# and packs with other names are the user's and are not touched. A pack of the
# user's whose name the archive also has is moved to
# /etc/trueroot/sigma.replaced/, which the daemon does not read and nothing
# here deletes, except `uninstall.sh --purge`.
#
# The new version must come up healthy within 60 s and stay so for 15 s
# with no restart. If it does not, the previous binary, units and packs are
# put back; on a first install, trueroot is removed again (event data is kept).
#
# Ctrl-C or SIGTERM once files are being replaced also puts the previous
# version back. A dropped SSH session does not stop the run: it goes on to
# its verdict, which is in the system log too (`journalctl -t
# trueroot-install`). SIGKILL or a power loss can leave the new version in
# place, unverified, with the previous one in
# /var/lib/trueroot-install/previous. Run install.sh again, from either
# archive: it installs that version if it gets healthy and otherwise puts
# the previous one back.
# Exit codes:
#   0   trueroot is healthy
#   1   it is not, or the run was interrupted, and what this run changed
#       was put back
#   2   refused before changing anything (not root, no systemd, NixOS, a
#       bad checksum, a binary this host cannot run, no such config file,
#       no space for the backup, another install.sh running)
#   3   what was there before could not be put back, or is not healthy
#       either
#   129, 130, 143   interrupted before changing anything
#   64  usage
set -eu
# The daemon refuses rules that group or others can write to.
umask 022

# The terminal may be gone: a failed write must not end the script.
trap '' PIPE
log() {
	echo "install: $*" >&2 || :
	logger -t trueroot-install -- "$*" 2>/dev/null || :
}
refuse() {
	log "$*; nothing was changed"
	exit 2
}
usage() {
	echo "usage: $0 [--expect-tier T2|T1|T0] [--config FILE]" >&2
	exit 64
}

TIER=T1
CONFIG=""
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || usage
	case $1 in
	--expect-tier) TIER=$2 ;;
	--config) CONFIG=$2 ;;
	*) usage ;;
	esac
	shift 2
done
case $TIER in T2 | T1 | T0) ;; *) usage ;; esac

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# Tests only: a directory that stands in for /.
ROOT=${TRUEROOT_INSTALL_ROOT:-}
# Self-protection and the units expect exactly these paths.
BIN=$ROOT/usr/local/bin/trueroot
UNIT_DIR=$ROOT/etc/systemd/system
UNITS="trueroot.service trueroot-watchdog.service trueroot-watchdog.timer"
ETC_CONFIG=$ROOT/etc/trueroot/config.toml
SIGMA_DIR=$ROOT/etc/trueroot/sigma
# The names of the packs this script put in SIGMA_DIR, one per line. Kept
# beside them, because an uninstall keeps the packs too.
PACK_LIST=$SIGMA_DIR.packs
# The user's packs that made way for shipped ones.
REPLACED=$SIGMA_DIR.replaced
# This script's own state:
#   previous/        the binary, units and Sigma rules before the last change
#   pending          a change was started and has not passed the health gate
#   new-config.toml  a copy of the config that change installed
#   uninstall.sh     the uninstaller, for when the archive is gone
STATE=$ROOT/var/lib/trueroot-install
PREV=$STATE/previous
PENDING=$STATE/pending
NEW_CONFIG=$STATE/new-config.toml
NEW_SIGMA=$STATE/sigma.new

# 1. Checks that change nothing.
[ "$(id -u)" = 0 ] || refuse "run as root"
[ -d "$ROOT/run/systemd/system" ] || refuse "systemd is not running this host"
[ ! -e "$ROOT/etc/NIXOS" ] || refuse "on NixOS use the flake's module (docs/usage.md)"
[ -z "$CONFIG" ] || [ -f "$CONFIG" ] || refuse "no config file $CONFIG"
if [ -L "$SIGMA_DIR" ] || { [ -e "$SIGMA_DIR" ] && [ ! -d "$SIGMA_DIR" ]; }; then
	refuse "/etc/trueroot/sigma is not a directory"
fi
[ -f "$HERE/SHA256SUMS" ] || refuse "$HERE/SHA256SUMS is missing; run install.sh from the unpacked release archive"
# `sha256sum --check` reads only the files the list names.
# shellcheck disable=SC2086 # $UNITS is a list
for f in trueroot uninstall.sh $(printf 'systemd/%s ' $UNITS); do
	grep -q "^[0-9a-f]\{64\}  \./$f\$" "$HERE/SHA256SUMS" || refuse "SHA256SUMS does not list $f"
done
# The files SHA256SUMS lists <depth> or more levels down in <dir>. Others are
# not listed, and so refused, and so are odd names: they become paths below.
listed() { # <dir> <depth>
	sed -n "s|^[0-9a-f]\{64\}  \./\($1\(/[A-Za-z0-9_-][A-Za-z0-9._-]*\)\{$2,\}\)\$|\1|p" "$HERE/SHA256SUMS" | LC_ALL=C sort
}
check_dir() { # <dir> <depth>
	files=$(listed "$1" "$2")
	[ -n "$files" ] || refuse "SHA256SUMS lists no files in $1/"
	[ "$files" = "$(cd "$HERE" && find "$1" ! -type d | LC_ALL=C sort)" ] ||
		refuse "SHA256SUMS does not match the files in $1/"
	odd=$(cd "$HERE" && find "$1" ! -type d ! -type f)
	[ -z "$odd" ] || refuse "not a regular file: $odd"
}
check_dir profiles 1
check_dir sigma 2 # sigma/<pack>/<file>: the top level is for the user's rules
PACKS=$(listed sigma 2 | cut -d/ -f2 | uniq)
(cd "$HERE" && sha256sum --check --strict --quiet SHA256SUMS >&2) || refuse "checksum mismatch"

exec 9>"$ROOT/run/trueroot-install.lock"
flock -n 9 || refuse "another install.sh is running"

trap 'rm -rf "${BIN:?}.new" "${UNIT_DIR:?}"/trueroot*.new "${ETC_CONFIG:?}.new" "${SIGMA_DIR:?}.new" "${PACK_LIST:?}.new" "${STATE:?}"/*.new' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$ROOT/usr/local/bin"
install -m 0755 "$HERE/trueroot" "$BIN.new" || refuse "cannot write $BIN.new"
version=$("$BIN.new" --version) || refuse "this host cannot run the binary (wrong architecture?)"

mkdir -p "$STATE"
chmod 0700 "$STATE"
# The packs with the owner and modes they get on the host, whatever those of
# the unpacked archive are.
stage_packs() {
	rm -rf "${NEW_SIGMA:?}" && cp -R "$HERE/sigma" "$NEW_SIGMA" &&
		chmod -R u=rwX,go=rX "$NEW_SIGMA"
}
stage_packs || refuse "cannot write to $STATE"
# The packs that may have to go in, out or back. The names become paths, so
# odd ones are left out here as they are in `listed`.
ALL_PACKS=$({
	echo "$PACKS"
	grep -x '[A-Za-z0-9_-][A-Za-z0-9._-]*' "$PACK_LIST" 2>/dev/null || :
} | sort -u)

# Both are missing, or are the same: contents, types, modes and owners.
tree() { find "$1" -printf '%P %y %m %U %l\n' 2>/dev/null | LC_ALL=C sort; }
same() { # <path> <path>
	[ "$(tree "$1")" = "$(tree "$2")" ] || return 1
	[ ! -e "$1" ] || diff -r "$1" "$2" >/dev/null 2>&1
}

# 2. What differs from the host.
changed=0
for p in $ALL_PACKS; do
	same "$NEW_SIGMA/$p" "$SIGMA_DIR/$p" || changed=1
done
cmp -s "$BIN.new" "$BIN" || changed=1
for u in $UNITS; do
	cmp -s "$HERE/systemd/$u" "$UNIT_DIR/$u" || changed=1
done
if [ -n "$CONFIG" ]; then
	if [ -e "$ETC_CONFIG" ] || [ -L "$ETC_CONFIG" ]; then
		log "keeping the existing /etc/trueroot/config.toml; $CONFIG is not installed"
		CONFIG=""
	else
		changed=1
	fi
fi

# <target> gets the content of <file> or stays as it was: a full disk or a
# power loss must not leave a partial file under its real name.
put() { # <mode> <file> <target>
	if install -m "$1" "$2" "$3.new" && cmp -s "$2" "$3.new" &&
		sync "$3.new" && mv -f "$3.new" "$3"; then
		return 0
	fi
	rm -f "${3:?}.new"
	return 1
}

name_packs() { # <names>
	echo "$1" >"$PACK_LIST.new" && sync "$PACK_LIST.new" &&
		mv -f "$PACK_LIST.new" "$PACK_LIST"
}
ours() { grep -qxF -e "$1" "$PACK_LIST" 2>/dev/null; } # <pack>
set_aside() { # <pack>
	to=$REPLACED/$1
	k=0
	while [ -e "$to" ] || [ -L "$to" ]; do
		k=$((k + 1))
		to=$REPLACED/$1.$k
	done
	log "/etc/trueroot/sigma/$1 is not from this script: moving it to ${to#"$ROOT"}"
	mkdir -p "$REPLACED" && mv "$SIGMA_DIR/$1" "$to"
}
# Said by each run, as one that was killed may have moved them.
say_replaced() {
	[ ! -d "$REPLACED" ] ||
		log "packs of yours that shipped ones replaced are in ${REPLACED#"$ROOT"}; the daemon does not load them"
}

# Every pack in ALL_PACKS becomes what it is in <dir>, or is removed if it is
# not there. As in put, a pack gets its real name only when it is complete.
# One that is not ours is moved, never deleted, and the name is ours only
# after that: a kill at any point leaves the user's pack in one of the places.
put_packs() { # <dir>
	mkdir -p "$SIGMA_DIR" || return 1
	for p in $ALL_PACKS; do
		! same "$1/$p" "$SIGMA_DIR/$p" || continue
		rm -rf "${SIGMA_DIR:?}.new"
		if [ -e "$1/$p" ] || [ -L "$1/$p" ]; then
			if ! cp -pdR "$1/$p" "$SIGMA_DIR.new" ||
				! same "$1/$p" "$SIGMA_DIR.new" || ! sync -f "$SIGMA_DIR"; then
				rm -rf "${SIGMA_DIR:?}.new"
				return 1
			fi
		fi
		if ! ours "$p"; then
			if [ -e "$SIGMA_DIR/$p" ] || [ -L "$SIGMA_DIR/$p" ]; then
				set_aside "$p" || return 1
			fi
			# `|| :` because dash applies `set -e` inside $( ) even here.
			name_packs "$(cat "$PACK_LIST" 2>/dev/null || :; echo "$p")" || return 1
		fi
		rm -rf "${SIGMA_DIR:?}/${p:?}" || return 1
		[ ! -e "$SIGMA_DIR.new" ] && [ ! -L "$SIGMA_DIR.new" ] ||
			mv "$SIGMA_DIR.new" "$SIGMA_DIR/$p" || return 1
	done
}

# 3. Back up. A killed run leaves PENDING: what is installed is then
# unverified, so the backup that run made is the one to keep.
back_up() {
	rm -rf "${PREV:?}.new" && mkdir "$PREV.new" || return 1
	if [ -e "$BIN" ]; then
		cp -p "$BIN" "$PREV.new/trueroot" || return 1
		for u in $UNITS; do
			[ ! -e "$UNIT_DIR/$u" ] || cp -p "$UNIT_DIR/$u" "$PREV.new/$u" || return 1
		done
	fi
	[ ! -d "$SIGMA_DIR" ] || cp -pdR "$SIGMA_DIR" "$PREV.new/sigma" || return 1
	[ ! -e "$PACK_LIST" ] || cp -p "$PACK_LIST" "$PREV.new/packs" || return 1
	rm -rf "${PREV:?}" "${NEW_CONFIG:?}" && mv "$PREV.new" "$PREV" &&
		touch "$PENDING" && sync -f "$STATE"
}
put 0755 "$HERE/uninstall.sh" "$STATE/uninstall.sh" || refuse "cannot write to $STATE"

# From here a signal must not end the script half way. The wait below sees
# `stop`, and the failure path puts everything back.
stop=""
trap '' HUP
trap 'stop=1' INT TERM
if [ -e "$PENDING" ]; then
	log "an earlier install did not finish; keeping its backup"
	changed=1
elif [ "$changed" = 1 ]; then
	back_up || {
		rm -f "${PENDING:?}"
		refuse "cannot back up the installed version to $STATE"
	}
fi

# The functions below run as conditions, where `set -e` is off: each step
# is chained or checked.
replace() {
	mkdir -p "$UNIT_DIR" "$ROOT/etc/trueroot" || return 1
	if [ -n "$CONFIG" ]; then
		put 0644 "$CONFIG" "$NEW_CONFIG" &&
			put 0644 "$NEW_CONFIG" "$ETC_CONFIG" || return 1
	fi
	put_packs "$NEW_SIGMA" || return 1
	for u in $UNITS; do
		put 0644 "$HERE/systemd/$u" "$UNIT_DIR/$u" || return 1
	done
	sync "$BIN.new" && mv -f "$BIN.new" "$BIN"
}

activate() { # start|restart
	# A daemon that keeps failing uses up the start limit of a unit without
	# StartLimitIntervalSec=0, such as an older one, and systemd would refuse
	# to start the version put back.
	systemctl reset-failed trueroot.service 2>/dev/null || true
	systemctl daemon-reload &&
		systemctl enable trueroot.service trueroot-watchdog.timer &&
		systemctl "$1" trueroot.service trueroot-watchdog.timer
}

# For a binary whose `status` has no `--expect-tier`: reads `status --json`
# (one key per line) as path=value and applies the rules `trueroot status`
# exits 0 by, with the tier asked for in place of T2. 30 s is the default
# heartbeat_timeout_s.
status_json_healthy() {
	timeout 10 "$BIN" status --json 2>/dev/null | awk -v want="$TIER" '
		function feed_ok(f) { return v[f ".open"] != "false" && v[f ".last_write_full"] != "true" }
		BEGIN { rank["T0"] = 1; rank["T1"] = 2; rank["T2"] = 3 }
		match($0, /^ *"[^"]*": /) {
			key = substr($0, 1, RLENGTH - 3)
			val = substr($0, RLENGTH + 1)
			depth = index(key, "\"") - 1
			key = substr(key, depth + 2)
			sub(/,$/, "", val)
			gsub(/^"|"$/, "", val)
			parent[depth + 2] = parent[depth] key "."
			v[parent[depth] key] = val
		}
		END {
			p = "status.pipeline."
			age = v["heartbeat_age_ns"]
			err = v[p "sigma.load_error"]
			scanner = v["status.scanner.state"]
			ok = v["running"] == "true" && rank[v["status.tier"]] >= rank[want]
			ok = ok && age ~ /^[0-9]+$/ && age / 1e9 < 31
			ok = ok && v[p "started"] == "true" && v[p "alive"] == "true"
			ok = ok && feed_ok(p "ecs") && feed_ok(p "forward")
			ok = ok && v[p "sigma.alive"] != "false" && v[p "sigma.rules_failed"] + 0 == 0
			ok = ok && (err == "" || err == "null")
			ok = ok && (scanner == "" || scanner == "running")
			exit !ok
		}'
}

healthy() {
	if timeout 10 "$BIN" status --help 2>/dev/null | grep -q -e --expect-tier; then
		timeout 10 "$BIN" status --expect-tier "$TIER" >/dev/null 2>&1
	else
		status_json_healthy
	fi
}

restarts() { systemctl show -p NRestarts --value trueroot.service; }

# One good poll does not catch a daemon that comes up and then crashes.
wait_healthy() {
	deadline=$(($(date +%s) + 60))
	until healthy; do
		[ -z "$stop" ] && [ "$(date +%s)" -lt "$deadline" ] || return 1
		sleep 1
	done
	n=$(restarts)
	i=0
	while [ $i -lt 15 ]; do
		sleep 1
		[ -z "$stop" ] && healthy || return 1
		i=$((i + 1))
	done
	[ "$(restarts)" = "$n" ]
}

put_previous_packs() {
	put_packs "$PREV/sigma" || return 1
	[ -d "$PREV/sigma" ] || rmdir "$SIGMA_DIR" 2>/dev/null || :
	if [ -e "$PREV/packs" ]; then
		cmp -s "$PREV/packs" "$PACK_LIST" || put 0644 "$PREV/packs" "$PACK_LIST" || return 1
	else
		rm -f "${PACK_LIST:?}"
	fi
	# The user's packs are back in place: drop the copies set aside.
	for p in $ALL_PACKS; do
		! ours "$p" || continue
		for d in "$REPLACED/$p" "$REPLACED/$p".[0-9]*; do
			[ ! -e "$d" ] || ! same "$d" "$SIGMA_DIR/$p" || rm -rf "${d:?}"
		done
	done
	rmdir "$REPLACED" 2>/dev/null || :
	say_replaced
}

# Writes only what differs, so that it works on a full disk when nothing had
# been replaced yet.
put_previous() {
	rm -f "${BIN:?}.new"
	cmp -s "$PREV/trueroot" "$BIN" || put 0755 "$PREV/trueroot" "$BIN" || return 1
	for u in $UNITS; do
		if [ -e "$PREV/$u" ]; then
			cmp -s "$PREV/$u" "$UNIT_DIR/$u" || put 0644 "$PREV/$u" "$UNIT_DIR/$u" || return 1
		else
			rm -f "${UNIT_DIR:?}/${u:?}"
		fi
	done
}

# 4. Replace, start and check.
log "installing $version; it must be healthy at $TIER or better"
if [ "$changed" = 1 ]; then
	replace && activate restart && wait_healthy && ok=1 || ok=0
else
	activate start && wait_healthy && ok=1 || ok=0
fi
if [ "$ok" = 1 ]; then
	trap '' INT TERM # a verdict is a verdict
	name_packs "$PACKS" || log "cannot write $PACK_LIST"
	rm -f "${PENDING:?}" "${NEW_CONFIG:?}"
	say_replaced
	log "$version is healthy"
	exit 0
fi
if [ -n "$stop" ]; then
	log "interrupted before $version was healthy"
else
	log "$version is not healthy at $TIER (60 s to come up, then 15 s with no restart)"
	timeout 10 "$BIN" status --json >&2 || true
	journalctl -u trueroot.service -n 50 --no-pager >&2 || true
fi
if [ "$changed" = 0 ]; then
	log "this run changed nothing, so there is nothing to put back"
	exit 1
fi

# 5. Put back what the host had. The config goes only if this change
# installed it and nobody has edited it since. Signals are ignored now, in
# the commands this starts too.
trap '' INT TERM
stop=""
if [ -e "$NEW_CONFIG" ] && cmp -s "$NEW_CONFIG" "$ETC_CONFIG"; then
	rm -f "${ETC_CONFIG:?}"
fi
put_previous_packs || {
	log "the previous Sigma packs could not be put back (full disk?); they are in $PREV/sigma. Make space and run install.sh again"
	exit 3
}
if [ ! -e "$PREV/trueroot" ]; then
	log "there was no previous version: removing trueroot"
	sh "$HERE/uninstall.sh" --keep-lsm || exit 3
	exit 1
fi
log "putting the previous version back"
put_previous || {
	log "the previous version could not be put back (full disk?); it is in $PREV. Make space and run install.sh again"
	exit 3
}
if activate restart && wait_healthy; then
	rm -f "${PENDING:?}" "${NEW_CONFIG:?}"
	log "the previous version is back and healthy: $("$BIN" --version)"
	exit 1
fi
log "the previous version is not healthy at $TIER either; see: journalctl -u trueroot, and for rules that do not load: trueroot sigma check /etc/trueroot/sigma"
exit 3
