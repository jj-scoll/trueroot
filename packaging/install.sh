#!/bin/sh
# Install or upgrade trueroot on a systemd host, from an unpacked release
# archive (packaging/pack.sh). Safe to run again: with nothing to change it
# starts the daemon if it is stopped and checks its health.
#
# usage: install.sh [--expect-tier T2|T1|T0] [--config FILE]
#   --expect-tier  the lowest tier that counts as healthy (default T1)
#   --config       install FILE as /etc/trueroot/config.toml, unless the
#                  host has one: an existing config is never overwritten
#
# The new version must come up healthy within 60 s and stay so for 15 s
# with no restart. If it does not, the previous binary and units are put
# back; on a first install, trueroot is removed again (event data is kept).
# Exit codes:
#   0   trueroot is healthy
#   1   it is not, and what this run changed was put back; or the run was
#       interrupted, and the next one finishes or undoes it
#   2   refused before changing anything (not root, no systemd, NixOS, a
#       bad checksum, a binary this host cannot run, no such config file)
#   3   what was there before could not be put back, or is not healthy
#       either
#   64  usage
set -eu

log() { echo "install: $*" >&2; }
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
# This script's own state:
#   previous/        the binary and units before the last change
#   pending          a change was started and has not passed the health gate
#   new-config.toml  a copy of the config that change installed
#   uninstall.sh     the uninstaller, for when the archive is gone
STATE=$ROOT/var/lib/trueroot-install
PREV=$STATE/previous
PENDING=$STATE/pending
NEW_CONFIG=$STATE/new-config.toml

# 1. Checks that change nothing.
[ "$(id -u)" = 0 ] || refuse "run as root"
[ -d "$ROOT/run/systemd/system" ] || refuse "systemd is not running this host"
[ ! -e "$ROOT/etc/NIXOS" ] || refuse "on NixOS use the flake's module (docs/usage.md)"
[ -z "$CONFIG" ] || [ -f "$CONFIG" ] || refuse "no config file $CONFIG"
[ -f "$HERE/SHA256SUMS" ] || refuse "$HERE/SHA256SUMS is missing; run install.sh from the unpacked release archive"
# `sha256sum --check` reads only the files the list names.
# shellcheck disable=SC2086 # $UNITS is a list
for f in trueroot uninstall.sh $(printf 'systemd/%s ' $UNITS); do
	grep -q "^[0-9a-f]\{64\}  \./$f\$" "$HERE/SHA256SUMS" || refuse "SHA256SUMS does not list $f"
done
(cd "$HERE" && sha256sum --check --strict --quiet SHA256SUMS >&2) || refuse "checksum mismatch"

trap 'rm -f "${BIN:?}.new" "${UNIT_DIR:?}"/trueroot*.new' EXIT
mkdir -p "$ROOT/usr/local/bin"
install -m 0755 "$HERE/trueroot" "$BIN.new"
version=$("$BIN.new" --version) || refuse "this host cannot run the binary (wrong architecture?)"

# 2. What differs from the host.
changed=0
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

# 3. Back up. An interrupted run leaves PENDING: what is installed is then
# unverified, so the backup that run made is the one to keep.
if [ -e "$PENDING" ]; then
	log "an earlier install did not finish; keeping its backup"
	changed=1
elif [ "$changed" = 1 ]; then
	rm -rf "${STATE:?}"
	mkdir -p "$PREV"
	chmod 0700 "$STATE"
	if [ -e "$BIN" ]; then
		cp -p "$BIN" "$PREV/trueroot"
		for u in $UNITS; do
			[ ! -e "$UNIT_DIR/$u" ] || cp -p "$UNIT_DIR/$u" "$PREV/$u"
		done
	fi
	touch "$PENDING"
fi
mkdir -p "$STATE"
install -m 0755 "$HERE/uninstall.sh" "$STATE/uninstall.sh"

# The functions below run as conditions, where `set -e` is off: each step
# is chained or checked.
put_unit() { # <file> <unit>
	install -m 0644 "$1" "$UNIT_DIR/$2.new" && mv -f "$UNIT_DIR/$2.new" "$UNIT_DIR/$2"
}

replace() {
	mkdir -p "$UNIT_DIR" "$ROOT/etc/trueroot" || return 1
	if [ -n "$CONFIG" ]; then
		install -m 0644 "$CONFIG" "$NEW_CONFIG" &&
			install -m 0644 "$NEW_CONFIG" "$ETC_CONFIG" || return 1
	fi
	for u in $UNITS; do
		put_unit "$HERE/systemd/$u" "$u" || return 1
	done
	mv -f "$BIN.new" "$BIN"
}

activate() { # start|restart
	# A daemon that keeps failing uses up the unit's start limit, and
	# systemd would refuse to start the version put back.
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
	i=0
	until healthy; do
		i=$((i + 1))
		[ $i -lt 60 ] || return 1
		sleep 1
	done
	n=$(restarts)
	i=0
	while [ $i -lt 15 ]; do
		sleep 1
		healthy || return 1
		i=$((i + 1))
	done
	[ "$(restarts)" = "$n" ]
}

put_previous() {
	cp -p "$PREV/trueroot" "$BIN.new" && mv -f "$BIN.new" "$BIN" || return 1
	for u in $UNITS; do
		if [ -e "$PREV/$u" ]; then
			put_unit "$PREV/$u" "$u" || return 1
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
	rm -f "${PENDING:?}" "${NEW_CONFIG:?}"
	log "$version is healthy"
	exit 0
fi
log "$version is not healthy at $TIER (60 s to come up, then 15 s with no restart)"
timeout 10 "$BIN" status --json >&2 || true
journalctl -u trueroot.service -n 50 --no-pager >&2 || true
if [ "$changed" = 0 ]; then
	log "this run changed nothing, so there is nothing to put back"
	exit 1
fi

# 5. Put back what the host had. The config goes only if this change
# installed it and nobody has edited it since.
if [ -e "$NEW_CONFIG" ] && cmp -s "$NEW_CONFIG" "$ETC_CONFIG"; then
	rm -f "${ETC_CONFIG:?}"
fi
if [ ! -e "$PREV/trueroot" ]; then
	log "there was no previous version: removing trueroot"
	sh "$HERE/uninstall.sh" --keep-lsm || exit 3
	exit 1
fi
log "putting the previous version back"
if put_previous && activate restart && wait_healthy; then
	rm -f "${PENDING:?}" "${NEW_CONFIG:?}"
	log "the previous version is back and healthy: $("$BIN" --version)"
	exit 1
fi
log "the previous version is not healthy at $TIER either; see: journalctl -u trueroot"
exit 3
