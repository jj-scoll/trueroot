#!/bin/sh
# Remove trueroot from a systemd host: stop its units, then remove its BPF
# pins (which detaches it from the kernel), units, binary and the backup
# install.sh keeps. Safe to run again.
#
# usage: uninstall.sh [--purge] [--keep-lsm]
#   --purge     also delete the config and all event data: /etc/trueroot,
#               /var/lib/trueroot (quarantined files too) and
#               /var/log/trueroot. A directory that config.toml moved
#               elsewhere is never deleted.
#   --keep-lsm  keep the boot parameter `trueroot enable-bpf-lsm` added
# Exit codes:
#   0   trueroot is removed
#   1   something could not be stopped or removed; the log says what
#   2   refused before changing anything (not root, no systemd)
#   64  usage
set -eu

# Losing the terminal must not stop it half way.
trap '' HUP PIPE
log() { echo "uninstall: $*" >&2 || :; }

PURGE=0
KEEP_LSM=0
for arg; do
	case $arg in
	--purge) PURGE=1 ;;
	--keep-lsm) KEEP_LSM=1 ;;
	*)
		echo "usage: $0 [--purge] [--keep-lsm]" >&2
		exit 64
		;;
	esac
done

# Tests only: a directory that stands in for /.
ROOT=${TRUEROOT_INSTALL_ROOT:-}
BIN=/usr/local/bin/trueroot
UNIT_DIR=/etc/systemd/system
UNITS="trueroot.service trueroot-watchdog.service trueroot-watchdog.timer trueroot.slice init.scope.d/10-trueroot.conf"
LSM_DROP_IN=/etc/default/grub.d/99-trueroot-lsm.cfg

# The only paths this script deletes. Each is fixed here: none comes from
# the config, an argument or the environment.
remove() {
	case $1 in
	/usr/local/bin/trueroot) ;;
	/etc/systemd/system/trueroot.service) ;;
	/etc/systemd/system/trueroot-watchdog.service) ;;
	/etc/systemd/system/trueroot-watchdog.timer) ;;
	/etc/systemd/system/trueroot.slice) ;;
	/etc/systemd/system/init.scope.d/10-trueroot.conf) ;;
	/sys/fs/bpf/trueroot | /run/trueroot | /var/lib/trueroot-install) ;;
	/etc/trueroot | /var/lib/trueroot | /var/log/trueroot)
		[ "$PURGE" = 1 ] || {
			log "refusing to delete $1 without --purge"
			return 1
		}
		;;
	*)
		log "refusing to delete $1: not one of trueroot's paths"
		return 1
		;;
	esac
	if [ -e "$ROOT$1" ] || [ -L "$ROOT$1" ]; then
		rm -rf --one-file-system -- "$ROOT${1:?}" || return 1
		log "removed $1"
	fi
}

[ "$(id -u)" = 0 ] || {
	log "run as root"
	exit 2
}
[ -d "$ROOT/run/systemd/system" ] || {
	log "systemd is not running this host"
	exit 2
}

# The timer first, so the watchdog does not start again meanwhile. The
# watchdog's service has no [Install] part, so it is only stopped: systemd
# answers a disable of it with twelve lines of advice.
for c in "disable --now trueroot-watchdog.timer" "stop trueroot-watchdog.service" \
	"disable --now trueroot.service"; do
	[ -e "$ROOT$UNIT_DIR/${c##* }" ] || continue
	# shellcheck disable=SC2086 # the words of one command
	systemctl $c || log "systemctl $c failed"
done
if systemctl is-active --quiet trueroot.service; then
	log "trueroot.service is still running; its units are disabled, but nothing was removed"
	exit 1
fi
# systemd keeps an empty slice. Not before this: it would stop what is in it.
[ ! -e "$ROOT$UNIT_DIR/trueroot.slice" ] ||
	systemctl stop trueroot.slice || log "systemctl stop trueroot.slice failed"

failed=0
if [ "$KEEP_LSM" = 0 ] && [ -e "$ROOT$LSM_DROP_IN" ]; then
	"$ROOT$BIN" enable-bpf-lsm --revert || {
		log "could not remove $LSM_DROP_IN; delete it and run update-grub"
		failed=1
	}
fi

# While pins are left, trueroot is still attached: keep the binary and the
# watchdog, which can also remove them.
remove /sys/fs/bpf/trueroot || {
	log "could not remove trueroot's BPF pins; its units and binary are kept. Run this again"
	exit 1
}
for u in $UNITS; do
	remove "$UNIT_DIR/$u" || failed=1
done
rmdir "$ROOT$UNIT_DIR/init.scope.d" 2>/dev/null || : # only if it is empty
systemctl daemon-reload || failed=1
for p in "$BIN" /run/trueroot /var/lib/trueroot-install; do
	remove "$p" || failed=1
done
if [ "$PURGE" = 1 ]; then
	for p in /etc/trueroot /var/lib/trueroot /var/log/trueroot; do
		remove "$p" || failed=1
	done
else
	log "kept /etc/trueroot, /var/lib/trueroot and /var/log/trueroot; --purge deletes them"
fi

[ "$failed" = 0 ] || {
	log "trueroot is not completely removed; see above and run again"
	exit 1
}
log "trueroot is removed"
