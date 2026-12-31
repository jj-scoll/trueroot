#!/bin/sh
# Install or upgrade trueroot on a systemd host, from an unpacked release
# archive (packaging/pack.sh). Safe to run again: with nothing to change it
# starts the daemon if it is stopped and checks its health.
#
# usage: install.sh [--expect-tier T2|T1|T0] [--config FILE]
#   --expect-tier  the lowest tier that counts as healthy. Default: T2 if the
#                  installed version is at T2, which can block, or was when it
#                  last started, else T1
#   --config       install FILE as /etc/trueroot/config.toml, unless the
#                  host has one: an existing config is never overwritten.
#                  profiles/ in the archive has some
#
# The archive's Sigma rule packs go to /etc/trueroot/sigma/<pack>/, whether
# or not the config uses them. Each is replaced as a whole, and one that a
# newer archive no longer has is removed. A pack is this script's own only if
# the first line of the file `installed-by-trueroot` in it is the pack's name.
# Changes made in such a pack are lost, and the log says so. Everything else in
# that directory is the user's and is not touched. A pack of the user's
# whose name the archive also has is moved to /etc/trueroot/sigma.replaced/,
# which the daemon does not read and nothing here deletes, except
# `uninstall.sh --purge`. A rollback moves it back.
#
# The new version must come up healthy within 60 s, or 10 s if it crashes in an
# upgrade, and stay so for 15 s without a crash. If it does not, the previous
# binary, units and packs are put back; on a first install, trueroot is removed
# again (event data is kept). The same happens if the new version refuses the
# host's policy and the one before it takes it. If that one refuses it too, or
# that is not known, the log says so and the install goes on. So it does for a
# policy that is in force without some of its objects, and for a policy file of
# the host that does not fit the kernel maps. An upgrade to a version that runs
# without its BPF programs (tier Tx) is undone at once.
#
# Once the previous version is back, the log says to check the policy and then
# to reboot. This script does not reboot the host.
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
#   2   refused before installing anything (not root, no systemd, NixOS, a
#       bad checksum, a binary this host cannot run, no such config file,
#       no space for the backup, another install.sh running, a directory of
#       the daemon that is in use by another program or whose mode cannot be
#       changed, no answer from /proc about who uses them). Other users may
#       already have lost the right to list those directories.
#   3   what was there before could not all be put back, or is not healthy
#       either
#   129, 130, 143   interrupted before changing anything
#   64  usage
set -eu
# The daemon refuses rules that group or others can write to.
umask 022

# The terminal may be gone: a failed write must not end the script.
trap '' PIPE
log() {
	printf 'install: %s\n' "$*" >&2 || :
	logger -t trueroot-install -- "$*" 2>/dev/null || :
}
refuse() {
	log "$*; nothing was installed"
	exit 2
}
usage() {
	echo "usage: $0 [--expect-tier T2|T1|T0] [--config FILE]" >&2
	exit 64
}

TIER=""
CONFIG=""
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || usage
	case $1 in
	--expect-tier)
		case $2 in T2 | T1 | T0) TIER=$2 ;; *) usage ;; esac
		;;
	--config) CONFIG=$2 ;;
	*) usage ;;
	esac
	shift 2
done

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# Tests only: a directory that stands in for /.
ROOT=${TRUEROOT_INSTALL_ROOT:-}
# Self-protection and the units expect exactly these paths.
BIN=$ROOT/usr/local/bin/trueroot
UNIT_DIR=$ROOT/etc/systemd/system
UNITS="trueroot.slice trueroot.service trueroot-watchdog.service trueroot-watchdog.timer init.scope.d/10-trueroot.conf"
# Settings for PID 1's own unit. The host can have files of its own here.
SCOPE_DIR=$UNIT_DIR/init.scope.d
ETC_CONFIG=$ROOT/etc/trueroot/config.toml
SIGMA_DIR=$ROOT/etc/trueroot/sigma
# In each pack this script installs: the pack's name, and the digest of its
# files, which shows if somebody edited them.
MARK=installed-by-trueroot
# The user's packs that made way for shipped ones.
REPLACED=$SIGMA_DIR.replaced
# This script's own state:
#   previous/        the binary, units and Sigma rules before the last change,
#                    and what ask_host found (before)
#   pending          a change was started and has not passed the health gate
#   new-config.toml  a copy of the config that change installed
#   set-aside        the user's packs that change moved, the last one first:
#                    <name in REPLACED> <pack>
#   made-replaced    that change made REPLACED
#   uninstall.sh     the uninstaller, for when the archive is gone
STATE=$ROOT/var/lib/trueroot-install
PREV=$STATE/previous
PENDING=$STATE/pending
NEW_CONFIG=$STATE/new-config.toml
SET_ASIDE=$STATE/set-aside
MADE_REPLACED=$STATE/made-replaced
NEW_SIGMA=$STATE/sigma.new
# A file or pack is written under this name, in the directory it is for, before
# it gets its real one. Each run deletes these, so no other name will do: a
# `sigma.old` can be a backup somebody made.
SCRATCH=.trueroot-install.new
NEW_BIN=${BIN%/*}/$SCRATCH
NEW_PACK=$ROOT/etc/trueroot/$SCRATCH
OLD_PACK=$ROOT/etc/trueroot/.trueroot-install.old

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
(cd "$HERE" && sha256sum --check --strict --quiet SHA256SUMS >&2) || refuse "checksum mismatch"

# Whoever can open the lock can keep it. It has text in it once the host should
# be restarted, which empties /run.
LOCK=$ROOT/run/trueroot-install.lock
(umask 077 && : >>"$LOCK" && chmod 0600 "$LOCK") || refuse "cannot write /run/trueroot-install.lock"
exec 9>>"$LOCK"
flock -n 9 || refuse "another install.sh is running, or another program has locked /run/trueroot-install.lock"

clean_up() {
	rm -rf "${NEW_BIN:?}" "${UNIT_DIR:?}/$SCRATCH" "${SCOPE_DIR:?}/$SCRATCH" "${NEW_PACK:?}" "${OLD_PACK:?}" \
		"${STATE:?}/$SCRATCH" "${STATE:?}"/*.new
}
trap clean_up EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
clean_up || refuse "cannot remove what an earlier run left"
mkdir -p "$ROOT/usr/local/bin"
install -m 0755 "$HERE/trueroot" "$NEW_BIN" || refuse "cannot write $NEW_BIN"
version=$("$NEW_BIN" --version) || refuse "this host cannot run the binary (wrong architecture?)"

mkdir -p "$STATE"
chmod 0700 "$STATE"

# Runs a command for a time: its exit code, or 124. One that takes longer
# stays behind, without the lock and without the caller's output. In
# parentheses: around a function dash only sets them aside. The output file is
# made first, because the caller reads it even if the command came too late to.
within() { # <seconds> <output file> <command>...
	n=$(($1 * 10))
	out=$2
	shift 2
	: >"$out"
	("$@") </dev/null >"$out" 2>/dev/null 9>&- &
	while kill -0 "$!" 2>/dev/null; do
		[ "$n" -gt 0 ] || return 124
		n=$((n - 1))
		sleep 0.1
	done
	wait "$!"
}
limited() { within 10 "$@"; } # <output file> <command>...
in_config() { # <key> <config file>...
	key=$1
	shift
	sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*[\"']\([^\"']*\).*/\1/p" "$@" 2>/dev/null || :
}
# <key>'s default, and what the host's config and a new one say.
places() { # <key> <default>
	echo "$2"
	in_config "$1" "$ETC_CONFIG" ${CONFIG:+"$CONFIG"}
}
# The directories in which the daemon makes files at its start.
daemon_dirs() {
	places run_dir /run/trueroot | while read -r d; do
		printf '%s\n' "$d" "$d/fim"
	done
	places state_dir /var/lib/trueroot | while read -r d; do
		printf '%s\n' "$d" "$d/policy" "$d/av" "$d/sigs" "$d/sigs/staging"
	done
	echo /var/log/trueroot
	places ecs_dir /var/log/trueroot/ecs
	places forward_dir /var/log/trueroot/forward
}
listable() { case $(stat -c %A "$1") in ????r* | ???????r*) ;; *) return 1 ;; esac; }
# What processes have open under one of these names and can read: for each, a
# line on the process (its directory in /proc has its owner) and one on what is
# open. One on /. ends the list if the search was not cut short, and no path
# that was cut off reads like that; find's 1 and xargs' 123 are for processes
# that ended meanwhile. What only has the name, or cannot be read, is not a
# reason to stop: any user can have that. The user is a number: to look up a
# name can take longer than all the rest. Both ends of the pipe have a limit of
# their own, below that of `limited`, so that nothing stays behind.
# shellcheck disable=SC2329 # limited calls it
open_dirs() { # -o -lname <directory>...
	{
		timeout 9 find /proc/[0-9]*/fd -maxdepth 1 -perm /400 \( -false "$@" \) -printf '%h/..\0%p\0' ||
			[ $? = 1 ] && find /. -maxdepth 0 -print0
	} | timeout 9 xargs -0 stat -L -c '%d:%i %u %n' || [ $? = 123 ]
}
# The three users, root aside, who started the processes with room for the most
# open files: "<files> <uid>". A setuid program counts for who started it. With
# very many processes one command line does not hold all their files.
# shellcheck disable=SC2329 # limited calls it
most_open() {
	printf '%s\0' /proc/[0-9]*/status | timeout 9 xargs -0 grep -s -E '^(Uid|FDSize):' |
		awk '/Uid:/ { uid = $2 } /FDSize:/ && uid { n[uid] += $2 }
			END { for (uid in n) printf "%.0f %s\n", n[uid], uid }' |
		sort -rn | head -n 3
}
# Sets `who`. A name service that did not answer once is not asked again: each
# time takes 2 s. id's 1 is for a user without a name.
no_names=""
user() { # <uid>
	who="?"
	[ -n "$no_names" ] || who=$(timeout 2 id -un "$1" 2>/dev/null) || {
		[ $? = 1 ] || no_names=1
		who="?"
	}
	who="$who (uid $1)"
}
# Only root may list these directories, which an earlier version left open to
# everybody. The daemon does the same at each start. Here it is done while the
# installed version still runs, and if it cannot be done, that one stays.
close_directories() {
	give_up() { # <why> <what to do>
		log "$1, so nothing was installed. $2, then run install.sh again"
		[ ! -e "$PENDING" ] ||
			log "an earlier install did not finish, so the installed version has not passed the check, and it stays until then"
		[ ! -e "$UNIT_DIR/trueroot.service" ] || systemctl is-active --quiet trueroot.service ||
			log "no daemon is running, so this host is not protected. To start the installed version: systemctl start trueroot.service"
		exit 2
	}
	busy=""
	ids="|"
	set --
	while read -r d; do
		[ -d "$ROOT$d" ] && [ ! -L "$ROOT$d" ] || continue
		set -- "$@" -o -lname "$(cd "$ROOT$d" && pwd -P)"
		ids="$ids$(stat -c %d:%i "$ROOT$d") $d|"
		listable "$ROOT$d" || continue
		echo "$d" >&9 || :
		code=0
		limited /dev/null chmod go-r "$ROOT$d" || code=$?
		if [ "$code" = 124 ]; then
			busy=$d
			break
		fi
		! listable "$ROOT$d" ||
			give_up "cannot change the mode of $d" "See what 'chmod go-r $d' says"
	done <<-DIRS
		$(daemon_dirs)
	DIRS
	[ $# -gt 0 ] || return 0

	code=0
	limited "$STATE/open.new" open_dirs "$@" || code=$?
	whole=""
	found=0
	said=""
	pid=-
	while read -r id uid path; do
		case $path in
		/.) whole=1 ;;
		*/..)
			pid=${path#/proc/}
			pid=${pid%/fd/..}
			owner=$uid
			[ "$uid" != 0 ] || pid=-
			;;
		"/proc/$pid/fd/"*)
			d=${ids#*"|$id "}
			[ "$d" != "$ids" ] || continue
			d=${d%%|*}
			[ "$pid $d" != "$said" ] || continue
			said="$pid $d"
			user "$owner"
			log "process $pid of $who has $d open"
			found=$((found + 1))
			[ "$found" -lt 20 ] || break
			;;
		esac
	done <"$STATE/open.new"
	[ "$found" = 0 ] ||
		give_up "programs of other users have directories of the daemon open" "End them"
	[ -z "$busy" ] || give_up "$busy is in use by another program" "Restart the host"
	[ "$code" != 0 ] || [ -z "$whole" ] || return 0
	limited "$STATE/most.new" most_open || :
	while read -r n uid; do
		user "$uid"
		log "the processes of $who have room for $n open files"
	done <"$STATE/most.new"
	give_up "/proc does not say who has the daemon's directories open" \
		"End the processes of a user with room for very many files, or restart the host"
}
close_directories

# The names, types and contents in a pack, without the mark.
digest() { # <pack directory>
	(cd "$1" && {
		find . ! -path "./$MARK" -printf '%P %y %l\n'
		find . -type f ! -path "./$MARK" -exec sha256sum {} +
	} | LC_ALL=C sort | sha256sum)
}
# The packs with the owner and modes they get on the host, whatever those of
# the unpacked archive are.
stage_packs() {
	rm -rf "${NEW_SIGMA:?}" && cp -R "$HERE/sigma" "$NEW_SIGMA" || return 1
	for d in "$NEW_SIGMA"/*; do
		sum=$(digest "$d") && printf '%s\n' "${d##*/}" "$sum" >"$d/$MARK" || return 1
	done
	chmod -R u=rwX,go=rX "$NEW_SIGMA"
}
stage_packs || refuse "cannot write to $STATE"

present() { [ -e "$1" ] || [ -L "$1" ]; }
# This script installed it. A pack the user made has no mark, and a copy the
# user made of a shipped one has another name in it.
ours() { # <pack directory>
	[ ! -L "$1" ] && [ ! -L "$1/$MARK" ] && [ -f "$1/$MARK" ] &&
		[ "$(head -n 1 "$1/$MARK")" = "${1##*/}" ]
}
edited() { # <pack directory of ours>
	[ "$(sed -n 2p "$1/$MARK")" != "$(digest "$1")" ]
}

# Both are missing, or are the same: contents, types, modes and owners.
tree() { find "$1" -printf '%P %y %m %U %l\n' 2>/dev/null | LC_ALL=C sort; }
same() { # <path> <path>
	[ "$(tree "$1")" = "$(tree "$2")" ] || return 1
	[ ! -e "$1" ] || diff -r --no-dereference "$1" "$2" >/dev/null 2>&1
}

# 2. What differs from the host.
changed=0
for d in "$NEW_SIGMA"/* "$SIGMA_DIR"/*; do
	p=${d##*/}
	present "$NEW_SIGMA/$p" || ours "$d" || continue
	same "$NEW_SIGMA/$p" "$SIGMA_DIR/$p" || changed=1
done
cmp -s "$NEW_BIN" "$BIN" || changed=1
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
	new=${3%/*}/$SCRATCH
	if install -m "$1" "$2" "$new" && cmp -s "$2" "$new" &&
		sync "$new" && mv -f "$new" "$3"; then
		return 0
	fi
	rm -f "${new:?}"
	return 1
}

# The user's packs whose names the archive has make way. Each move is written
# down first, so that a rollback, after a kill too, can undo exactly these.
set_aside() {
	for d in "$NEW_SIGMA"/*; do
		p=${d##*/}
		if ! present "$SIGMA_DIR/$p" || ours "$SIGMA_DIR/$p"; then continue; fi
		to=$p
		k=0
		while present "$REPLACED/$to"; do
			k=$((k + 1))
			to=$p.$k
		done
		log "/etc/trueroot/sigma/$p is not from this script: moving it to ${REPLACED#"$ROOT"}/$to"
		{ echo "$to $p" && { [ ! -e "$SET_ASIDE" ] || cat "$SET_ASIDE"; }; } >"$SET_ASIDE.new" &&
			sync "$SET_ASIDE.new" && mv -f "$SET_ASIDE.new" "$SET_ASIDE" &&
			{ [ -d "$REPLACED" ] || touch "$MADE_REPLACED"; } && sync -f "$STATE" &&
			mkdir -p "$REPLACED" && mv "$SIGMA_DIR/$p" "$REPLACED/$to" || return 1
	done
}
is_name() { case $1 in "" | . | .. | */*) return 1 ;; esac; }
# Undoes set_aside. It only renames, so it works on a full disk. A pack that
# the user has put there since stays.
move_back() { # all|free: also where a shipped pack is, or only where none is
	[ -e "$SET_ASIDE" ] || return 0
	stuck=0
	while read -r from p; do
		if ! is_name "$from" || ! is_name "$p"; then
			log "ignoring a line in ${SET_ASIDE#"$ROOT"}, not a pack name: $from $p"
			continue
		fi
		present "$REPLACED/$from" || continue
		if ours "$SIGMA_DIR/$p" && [ "$1" = all ]; then
			drop "$p" || stuck=1
		fi
		present "$SIGMA_DIR/$p" || mv "$REPLACED/$from" "$SIGMA_DIR/$p" || stuck=1
	done <"$SET_ASIDE"
	[ "$stuck" = 0 ]
}
# Said by each run, as one that was killed may have moved them.
say_replaced() {
	[ -z "$(ls -A "$REPLACED/" 2>/dev/null)" ] ||
		log "packs of yours that shipped ones replaced are in ${REPLACED#"$ROOT"}; the daemon does not load them"
}

# Deletes a pack of ours. Renamed first: one deleted in part could have lost
# its mark.
drop() { # <pack>
	! edited "$SIGMA_DIR/$1" ||
		log "removing the edited shipped pack /etc/trueroot/sigma/$1"
	rm -rf "${OLD_PACK:?}" && mv "$SIGMA_DIR/$1" "$OLD_PACK" || return 1
	rm -rf "${OLD_PACK:?}" || :
}
# A pack becomes what it is in <dir>, or is removed if it is not there. As in
# put, it gets its real name only when it is complete. What is the user's in
# SIGMA_DIR stays, and so does a gap where a pack of the user's was.
put_pack() { # <dir> <pack>
	if present "$SIGMA_DIR/$2"; then
		ours "$SIGMA_DIR/$2" || return 0
	else
		ours "$1/$2" || return 0
	fi
	! same "$1/$2" "$SIGMA_DIR/$2" || return 0
	mkdir -p "$SIGMA_DIR" && rm -rf "${NEW_PACK:?}" || return 1
	if present "$1/$2"; then
		if ! cp -pdR "$1/$2" "$NEW_PACK" ||
			! same "$1/$2" "$NEW_PACK" || ! sync -f "$SIGMA_DIR"; then
			rm -rf "${NEW_PACK:?}"
			return 1
		fi
	fi
	! present "$SIGMA_DIR/$2" || drop "$2" || return 1
	! present "$NEW_PACK" || mv "$NEW_PACK" "$SIGMA_DIR/$2"
}

# From `status --json`, which has one key per line; nothing if no daemon runs.
status_tier() {
	sed -n 's/^    "tier": "\(T[0-2]\)",\{0,1\}$/\1/p'
}
# Whether the daemon runs without its programs. It writes no status before their
# load has ended, and does not try again: one look is enough.
at_tx() {
	grep '^    "tier": "Tx",\{0,1\}$' >/dev/null
}
policy_error() {
	sed -n 's/^      "last_error": "\(.*\)",\{0,1\}$/\1/p'
}
# true or false: whether the policy asked for is not in force. Nothing from a
# version that does not say.
policy_rejected() {
	sed -n 's/^      "rejected": \([a-z]*\),\{0,1\}$/\1/p'
}
# Whether the scanner has to do without imported rules whose file is gone or
# does not hold what was imported.
rules_lost() {
	grep -e '^      "rules_missing": \[$' -e '^      "rules_damaged": \[$' >/dev/null
}
# Whether the catalogue or the policy has to do without a directory that does
# not answer, or the network programs without the host's resolver file.
catalogue_waits() {
	grep '^      "unanswered": \[$' >/dev/null
}

# The tier in the record that the daemon's last start left. It counts only if
# that start was of the installed binary (the record is newer than it), since
# this boot and on this kernel.
last_tier() { # <state directory>
	boot=$(sed -n 's/^btime //p' /proc/stat)
	[ -n "$boot" ] &&
		[ -n "$(find "$1/last-probe.json" -newermc "$BIN" -newermt "@$boot" 2>/dev/null)" ] &&
		grep -q -x -F "  \"kernel_release\": \"$(uname -r)\"," "$1/last-probe.json" || return 0
	sed -n 's/^  "tier": "\(T[0-2]\)"$/\1/p' "$1/last-probe.json"
}

# What the installed version gives the host:
#   had   its tier, or unknown
#   took  whether it takes the host's policy as that is now: yes, no or unknown
# Both are none if no version is installed.
ask_host() {
	had=none
	took=none
	[ -e "$BIN" ] || return 0
	state=$(in_config state_dir "$ETC_CONFIG" | head -n 1)
	state=$ROOT${state:-/var/lib/trueroot}
	now=$(timeout 10 "$BIN" status --json 2>/dev/null || :)
	had=$(printf '%s\n' "$now" | status_tier)
	took=unknown
	if [ -e "$state/policy/active.toml" ]; then
		# Not `timeout`: it waits for a process that no signal ends, as one that
		# looks into a directory which a user holds.
		code=0
		within 60 /dev/null "$BIN" policy check "$state/policy/active.toml" || code=$?
		case $code in 0) took=yes ;; 2) took=no ;; esac
	elif [ -n "$had" ]; then # the shipped one, if it is in force
		case $(printf '%s\n' "$now" | policy_error) in
		"" | *": applied with excluded objects: "* | *": applied with objects left out: "* | \
			*": egress rules not applied: "*) took=yes ;;
		esac
	fi
	[ -n "$had" ] || had=$(last_tier "$state")
	had=${had:-unknown}
}

# 3. Back up. A killed run leaves PENDING: what is installed is then
# unverified, so the backup that run made is the one to keep.
ask_host
back_up() {
	rm -rf "${PREV:?}.new" && mkdir -p "$PREV.new/${SCOPE_DIR##*/}" &&
		echo "$had $took" >"$PREV.new/before" || return 1
	if [ -e "$BIN" ]; then
		cp -p "$BIN" "$PREV.new/trueroot" || return 1
		for u in $UNITS; do
			[ ! -e "$UNIT_DIR/$u" ] || cp -p "$UNIT_DIR/$u" "$PREV.new/$u" || return 1
		done
	fi
	[ ! -d "$SIGMA_DIR" ] || cp -pdR "$SIGMA_DIR" "$PREV.new/sigma" || return 1
	rm -rf "${PREV:?}" "${NEW_CONFIG:?}" "${SET_ASIDE:?}" "${MADE_REPLACED:?}" && mv "$PREV.new" "$PREV" &&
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
	if [ -e "$PREV/before" ]; then
		read -r had took <"$PREV/before" || { # cut short by a power loss
			had=unknown
			took=unknown
		}
	elif ! cmp -s "$BIN" "$PREV/trueroot"; then
		# An older script's run, and the version it left has answered.
		had=unknown
		took=unknown
	fi
	changed=1
elif [ "$changed" = 1 ]; then
	back_up || {
		rm -f "${PENDING:?}"
		refuse "cannot back up the installed version to $STATE"
	}
fi

if [ -z "$TIER" ]; then
	TIER=T1
	if [ "$had" = T2 ]; then
		TIER=T2
		log "the host had T2, so the new version must reach it; --expect-tier T1 accepts one that cannot block"
	elif [ "$had" = unknown ]; then
		log "the tier the host had is unknown (no daemon reports one, and there is no record of a start of it since the boot), so T1 is enough; if it must block, use --expect-tier T2"
	fi
fi

# The functions below run as conditions, where `set -e` is off: each step
# is chained or checked.
replace() {
	mkdir -p "$SCOPE_DIR" "$ROOT/etc/trueroot" || return 1
	if [ -n "$CONFIG" ]; then
		put 0644 "$CONFIG" "$NEW_CONFIG" &&
			put 0644 "$NEW_CONFIG" "$ETC_CONFIG" || return 1
	fi
	set_aside || return 1
	# The new packs first: if one does not fit, none has been removed.
	for d in "$NEW_SIGMA"/* "$SIGMA_DIR"/*; do
		put_pack "$NEW_SIGMA" "${d##*/}" || return 1
	done
	# Moved by a killed run whose archive had more packs than this one.
	move_back free || :
	for u in $UNITS; do
		put 0644 "$HERE/systemd/$u" "$UNIT_DIR/$u" || return 1
	done
	sync "$NEW_BIN" && mv -f "$NEW_BIN" "$BIN"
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
			ok = ok && v["status.canary.unproven"] + 0 < 10
			ok = ok && v["current"] != "false" && v["status.stuck"] == ""
			exit !ok
		}'
}

# `status` also fails for a policy that is not in force, which is for
# policy_kept to judge, for rule files that somebody deleted or damaged, which
# no version brings back, and for a directory that does not answer, which is up
# to its user. The rest is then read from the JSON.
healthy() {
	if timeout 10 "$BIN" status --help 2>/dev/null | grep -q -e --expect-tier; then
		timeout 10 "$BIN" status --expect-tier "$TIER" >/dev/null 2>&1 && return 0
		[ "$(timeout 10 "$BIN" status --json 2>/dev/null | policy_rejected)" = true ] ||
			timeout 10 "$BIN" status --json 2>/dev/null | rules_lost ||
			timeout 10 "$BIN" status --json 2>/dev/null | catalogue_waits || return 1
	fi
	status_json_healthy
}

# What systemd restarts by itself, not a `systemctl restart`.
restarts() { systemctl show -p NRestarts --value trueroot.service; }
# Not true if systemd does not answer, as on a very busy host.
crashed() { [ "$(restarts)" -gt "$n" ] 2>/dev/null; }

# A busy host can need most of the 60 s to load the programs of a good version,
# in one process. One that crashes instead may never come up, and nothing beats
# meanwhile: heartbeat_timeout_s (30) after the last beat of the version before,
# nothing is enforced any more. So it gets less time, and that version is back
# before then. One at tier Tx has already removed the programs of that version
# and does not load its own later, so it gets no time at all. Both are only for
# an upgrade: without a version to go back to, it is 60 s.
#
# One good poll does not catch a daemon that comes up and then crashes: 15 in
# a row, with no crash since the first. A short bad spell, such as a feed
# whose disk stalls, starts the 15 again, for up to 60 s after the first.
wait_healthy() { # <seconds to come up in if it crashes>
	n=$(restarts)
	begun=$(date +%s)
	until healthy; do
		waited=$(($(date +%s) - begun))
		[ -z "$stop" ] && [ "$waited" -lt 60 ] || return 1
		[ "$waited" -lt "$1" ] || ! crashed || return 1
		if [ "$1" -lt 60 ]; then
			look=$(timeout 10 "$BIN" status --json 2>/dev/null) || :
			if printf '%s\n' "$look" | at_tx; then
				why="it runs without its programs (tier Tx), so nothing is enforced"
				tx_run=_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value trueroot.service)
				return 1
			fi
		fi
		sleep 1
	done
	n=$(restarts)
	deadline=$(($(date +%s) + 60))
	i=0
	while [ $i -lt 15 ]; do
		sleep 1
		[ -z "$stop" ] || return 1
		if healthy; then
			i=$((i + 1))
		else
			[ "$(restarts)" = "$n" ] && [ "$(date +%s)" -lt "$deadline" ] || return 1
			i=0
		fi
	done
	[ "$(restarts)" = "$n" ]
}

# The host's own policy does not fit the kernel maps, which `policy check` of
# an older version does not see. The error of a shipped one names another file.
does_not_fit() {
	case $error in
	*"active.toml: policy map insert failed"* | *"active.toml: "*" rows of the kernel map "*) ;;
	*) return 1 ;;
	esac
}

# Logs the policy's error, if there is one, and sets `rejected`. Fails if the
# status cannot be read.
say_policy() {
	now=$(timeout 10 "$BIN" status --json 2>/dev/null || :)
	[ -n "$(printf '%s\n' "$now" | status_tier)" ] || return 1
	rejected=$(printf '%s\n' "$now" | policy_rejected)
	error=$(printf '%s\n' "$now" | policy_error)
	[ -n "$error" ] || return 0
	log "policy error: $error"
	case $rejected in
	true)
		if does_not_fit; then
			log "that policy is not in force: it does not fit the kernel maps"
		else
			log "that policy is not in force; test the file with: trueroot policy check FILE"
		fi
		;;
	false) log "the policy is in force, but not all of it" ;;
	*) log "this version does not say whether the policy is in force" ;;
	esac
}

# Fails if the new version refuses a policy that the one before it takes.
policy_kept() {
	say_policy || {
		why="its status could not be read"
		return 1
	}
	[ -z "$stop" ] || return 1
	[ "$rejected" = true ] && [ "$changed" = 1 ] || return 0
	if does_not_fit; then
		log "another version would most likely reject it too, so the install goes on"
		return 0
	fi
	case $took in
	yes)
		why="it refuses the policy, which the version before it takes"
		return 1
		;;
	no) log "the version before refuses it too, so this upgrade is not the cause" ;;
	unknown) log "whether the version before takes it is not known" ;;
	esac
}

# The copies in PREV are for shipped packs. The user's come back from where
# they were moved; a copy of one is used only if it is not there any more.
put_previous_packs() {
	back=1
	move_back all && rm -f "${SET_ASIDE:?}" || back=0
	# One that fails does not stop the others, and is tried again when those
	# that go have made space.
	for d in "$SIGMA_DIR"/*; do
		put_pack "$PREV/sigma" "${d##*/}" || :
	done
	for d in "$SIGMA_DIR"/* "$PREV/sigma"/*; do
		put_pack "$PREV/sigma" "${d##*/}" || back=0
	done
	[ -d "$PREV/sigma" ] || rmdir "$SIGMA_DIR" 2>/dev/null || :
	[ ! -e "$MADE_REPLACED" ] || rmdir "$REPLACED" 2>/dev/null || :
	say_replaced
	[ "$back" = 1 ]
}

# Writes only what differs, so that it works on a full disk when nothing had
# been replaced yet. Fails if the binary does not fit; `units` is 0 if a unit
# does not.
put_previous() {
	units=1
	rm -f "${NEW_BIN:?}"
	cmp -s "$PREV/trueroot" "$BIN" || put 0755 "$PREV/trueroot" "$BIN" || return 1
	for u in $UNITS; do
		if [ -e "$PREV/$u" ]; then
			cmp -s "$PREV/$u" "$UNIT_DIR/$u" || put 0644 "$PREV/$u" "$UNIT_DIR/$u" || units=0
		else
			rm -f "${UNIT_DIR:?}/${u:?}" || units=0
		fi
	done
	rmdir "$SCOPE_DIR" 2>/dev/null || : # only if it is empty
}

# The ids of the newer version can take the room of the previous one's in its
# self-protection until a reboot, which also empties the maps that hold the
# policy.
say_reboot() {
	log "now check the policy, then reboot. With an error other than 'applied with ...' in the policy: line of 'trueroot status', this version refuses the policy, and none is in force after the reboot: first load one that it takes with: trueroot policy apply. Until the reboot some of its own BPF programs and links can be without protection"
}

# What the new version said, if it ran at tier Tx. The previous one does not
# wait for this, so the log has to say whose words they are.
say_tx() {
	[ -n "$tx_run" ] || return 0
	log "status and journal of $version, which was not accepted (journalctl $tx_run):"
	printf '%s\n' "$look" >&2 || :
	timeout -k 1 3 journalctl "$tx_run" -n 50 --no-pager >&2 || true
}

# 4. Replace, start and check.
why=""
tx_run=""
# On a first install no version before waits to be put back.
up=60
[ ! -e "$PREV/trueroot" ] || up=10
log "installing $version; it must be healthy at $TIER or better"
if [ "$changed" = 1 ]; then
	replace && activate restart && wait_healthy "$up" && policy_kept && ok=1 || ok=0
else
	activate start && wait_healthy 60 && policy_kept && ok=1 || ok=0
fi
if [ "$ok" = 1 ]; then
	trap '' INT TERM # a verdict is a verdict
	rm -f "${PENDING:?}" "${NEW_CONFIG:?}"
	say_replaced
	! timeout 10 "$BIN" status --json 2>/dev/null | rules_lost ||
		log "the antivirus runs without some imported rules, because their files are gone or damaged; see: trueroot status"
	log "$version is healthy"
	[ ! -s "$LOCK" ] ||
		log "until now other users could list directories of the daemon: restart the host once, so that nobody has one open any more"
	exit 0
fi
if [ -n "$stop" ]; then
	log "interrupted before $version was healthy"
elif [ -n "$why" ]; then
	log "$version is not accepted: $why"
else
	log "$version is not healthy at $TIER (60 s to come up, or 10 s if it crashes in an upgrade, then 15 s without a crash)"
	# The previous version has to beat before heartbeat_timeout_s ends.
	timeout -k 1 3 "$BIN" status --json >&2 || true
	timeout -k 1 3 journalctl -u trueroot.service -n 50 --no-pager >&2 || true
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
# Neither packs nor units that stay behind may keep the bad version running.
# The daemon starts whatever the packs are: rules that do not load only show in
# its status. The binary and units go first, so that the packs cannot take
# their space, and again after the packs, which may have made some.
[ ! -e "$PREV/trueroot" ] || put_previous || :
packs=1
put_previous_packs || {
	packs=0
	log "the Sigma packs could not all be put back (full disk?)"
}
if [ ! -e "$PREV/trueroot" ]; then
	log "there was no previous version: removing trueroot"
	sh "$HERE/uninstall.sh" --keep-lsm && [ "$packs" = 1 ] || exit 3
	exit 1
fi
log "putting the previous version back"
put_previous || {
	say_tx
	log "the previous version could not be put back (full disk?); it is in $PREV. Make space and run install.sh again"
	exit 3
}
[ "$units" = 1 ] || log "the units could not all be put back (full disk?)"
# All its time: there is no other version to go back to.
activate restart && wait_healthy 60 && ok=1
say_tx
if [ "$ok" = 1 ]; then
	say_policy || log "its status could not be read, so whether it has a policy error is not known"
	if [ "$packs$units" != 11 ]; then
		log "the previous version is back and healthy: $("$BIN" --version), but not all its units and Sigma packs are; copies are in $PREV. Make space and run install.sh again"
		say_reboot
		exit 3
	fi
	rm -f "${PENDING:?}" "${NEW_CONFIG:?}"
	log "the previous version is back and healthy: $("$BIN" --version)"
	say_reboot
	exit 1
fi
log "the previous version is not healthy at $TIER either; see: journalctl -u trueroot, and for rules that do not load: trueroot sigma check /etc/trueroot/sigma"
say_reboot
exit 3
