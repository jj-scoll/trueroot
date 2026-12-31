#!/bin/sh
# Install or upgrade trueroot on a Debian 12 host over ssh, idempotently.
# Run from the owner's machine after
#   cargo xtask dist --target x86_64-unknown-linux-musl
# See deploy/dogfood/README.md and
# docs/superpowers/specs/2026-12-02-dogfood-server-design.md.
#
# usage: setup.sh [-F ssh_config] <user@host>
#   TRUEROOT_BIN  binary to install (default: the dist build)
# Exit codes:
#   0   trueroot is healthy on the host and stayed healthy for 15 s
#   1   install or upgrade failed; the log says how (rolled back and
#       healthy, nothing to roll back to, sshd -t rejected the drop-in,
#       no5lvl missing after the reboot, or interrupted part-way: re-run)
#   2   refused before changing anything (no binary, host unreachable,
#       not Debian 12)
#   3   the rolled-back binary is not healthy either
#   64  usage
set -eu

usage() {
	echo "usage: $0 [-F ssh_config] <user@host>" >&2
	exit 64
}

SSH_CONFIG=""
while getopts F: opt; do
	case $opt in
	F) SSH_CONFIG=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
DEST=$1

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
UNITS=$REPO/packaging/systemd
BIN=${TRUEROOT_BIN:-$REPO/target/x86_64-unknown-linux-musl/release/trueroot}
[ -f "$BIN" ] || {
	echo "setup: $BIN not found; run: cargo xtask dist --target x86_64-unknown-linux-musl" >&2
	exit 2
}

log() { echo "setup: $*" >&2; }

# Every deliberate exit goes through finish; anything else (a failed ssh,
# a remote command failing under set -e) is reported here and exits 1.
installing=0
finish() {
	trap - EXIT
	exit "$1"
}
# shellcheck disable=SC2329 # called by the EXIT trap below
on_exit() {
	rc=$?
	if [ "$installing" = 1 ]; then
		log "stopped (exit $rc) after installing the new binary; re-run setup.sh: it finishes the upgrade or rolls back"
	else
		log "stopped (exit $rc) before changing the binary"
	fi
	exit 1
}
trap on_exit EXIT

# Run a command line on the host.
r() {
	if [ -n "$SSH_CONFIG" ]; then
		ssh -F "$SSH_CONFIG" -o BatchMode=yes -o ConnectTimeout=10 "$DEST" "$@"
	else
		ssh -o BatchMode=yes -o ConnectTimeout=10 "$DEST" "$@"
	fi
}

# Copy stdin-fed <src> to <dst> on the host with <mode>, replacing it atomically.
push() {
	r "$SUDO sh -c 'cat > $2.new && chmod $3 $2.new && mv -f $2.new $2'" <"$1"
}

# Wait up to 60 s for `trueroot status` to exit 0, then require 15 s more
# of exit-0 polls with no restart in between: one good poll does not catch
# a daemon that reaches T2 and then crashes.
wait_healthy() {
	r "$SUDO sh -s" <<'EOF'
i=0
until /usr/local/bin/trueroot status >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 60 ] || exit 1
	sleep 1
done
n=$(systemctl show -p NRestarts --value trueroot)
i=0
while [ $i -lt 15 ]; do
	sleep 1
	/usr/local/bin/trueroot status >/dev/null 2>&1 || exit 1
	i=$((i + 1))
done
[ "$(systemctl show -p NRestarts --value trueroot)" = "$n" ]
EOF
}

# 0. Reachable with key auth. BatchMode also refuses an unknown host key.
if ! r true; then
	log "cannot ssh to $DEST with key auth; on a new box accept its host key first: ssh $DEST true"
	finish 2
fi
if [ "$(r id -u)" = 0 ]; then SUDO=""; else SUDO="sudo"; fi

# 1. Debian 12 only.
if ! r 'grep -qx "ID=debian" /etc/os-release && grep -qx "VERSION_ID=\"12\"" /etc/os-release'; then
	log "$DEST is not Debian 12; refusing"
	finish 2
fi

# 1b. sshd key-only. A config sshd rejects is removed before any reload.
push "$HERE/sshd-dogfood.conf" /etc/ssh/sshd_config.d/01-trueroot-dogfood.conf 0644
if ! r "$SUDO sh -c 'sshd -t || { rm -f /etc/ssh/sshd_config.d/01-trueroot-dogfood.conf; exit 1; }; systemctl reload ssh'"; then
	log "sshd -t rejected the drop-in; it was removed and sshd was not reloaded"
	finish 1
fi

# 2. On a la57 CPU the launch guard is not armed unless 5-level paging is off.
if r 'grep -qw la57 /proc/cpuinfo && ! grep -qw no5lvl /proc/cmdline'; then
	log "la57 CPU without no5lvl: adding the grub drop-in and rebooting"
	r "$SUDO mkdir -p /etc/default/grub.d"
	push "$HERE/99-no5lvl.cfg" /etc/default/grub.d/99-no5lvl.cfg 0644
	r "$SUDO update-grub"
	r "$SUDO systemctl reboot" || true
	sleep 15
	waited=15
	until r true 2>/dev/null; do
		[ $waited -lt 300 ] || {
			log "$DEST did not come back within 300 s"
			finish 1
		}
		sleep 5
		waited=$((waited + 5))
	done
	r 'grep -qw no5lvl /proc/cmdline' || {
		log "rebooted, but no5lvl is not on the kernel command line"
		finish 1
	}
fi

# 3. Binary, config and units. A different installed binary is kept as
# trueroot.prev for the rollback in step 5, and PENDING marks the upgrade
# as unverified until the health gate passes. While it is set, a re-run
# keeps the trueroot.prev it has (the installed binary is the unverified
# one) and may still roll back to it.
PENDING=/var/lib/trueroot-dogfood/upgrade-pending
r "$SUDO mkdir -p /var/lib/trueroot-dogfood"
new_sum=$(sha256sum "$BIN" | cut -d' ' -f1)
old_sum=$(r "$SUDO sh -c 'sha256sum /usr/local/bin/trueroot 2>/dev/null | cut -d\" \" -f1'")
if [ -n "$old_sum" ] && [ "$old_sum" != "$new_sum" ]; then
	if r "$SUDO test -f $PENDING"; then
		log "an earlier upgrade did not finish; keeping its trueroot.prev"
	else
		r "$SUDO cp -p /usr/local/bin/trueroot /usr/local/bin/trueroot.prev"
		log "kept the installed binary as trueroot.prev"
	fi
	r "$SUDO touch $PENDING"
fi
installing=1
push "$BIN" /usr/local/bin/trueroot 0755
r "$SUDO mkdir -p /etc/trueroot"
push "$HERE/config.toml" /etc/trueroot/config.toml 0644
r "$SUDO mkdir -p /etc/systemd/system/init.scope.d"
for u in trueroot.slice trueroot.service trueroot-watchdog.service trueroot-watchdog.timer \
	init.scope.d/10-trueroot.conf; do
	push "$UNITS/$u" "/etc/systemd/system/$u" 0644
done

# 3b. Dogfood-only: daily security upgrades, a weekly reboot window, and a
# post-boot health record.
# `dpkg -s` alone also succeeds for a removed package that left its config
# files behind, so check the status line; update first in case the image
# ships with empty package lists.
r "$SUDO sh -s" <<'EOF'
dpkg -s unattended-upgrades 2>/dev/null | grep -qx 'Status: install ok installed' && exit 0
apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q unattended-upgrades
EOF
push "$HERE/52trueroot-dogfood" /etc/apt/apt.conf.d/52trueroot-dogfood 0644
r "$SUDO mkdir -p /usr/local/lib/trueroot-dogfood"
push "$HERE/postboot-check.sh" /usr/local/lib/trueroot-dogfood/postboot-check.sh 0755
for u in trueroot-postboot.service trueroot-weekly-reboot.service trueroot-weekly-reboot.timer; do
	push "$HERE/$u" "/etc/systemd/system/$u" 0644
done

# 4. Enable, and restart so a re-run picks up a new binary.
r "$SUDO systemctl daemon-reload"
r "$SUDO systemctl enable --now trueroot.service trueroot-watchdog.timer trueroot-weekly-reboot.timer"
r "$SUDO systemctl enable trueroot-postboot.service"
r "$SUDO systemctl restart trueroot.service"

running_sum() {
	r "$SUDO sha256sum /usr/local/bin/trueroot" | cut -d' ' -f1
}

# 5. Health gate. A failed upgrade rolls back to trueroot.prev and still
# exits 1: the upgrade failed even when the rollback worked.
if wait_healthy; then
	r "$SUDO rm -f $PENDING"
	# The unit runs at boot only; record the boot this run ends on (the
	# no5lvl reboot's, or a first install's) now. A failed check is in the
	# record and in `systemctl --failed`, not in the exit code.
	r "$SUDO systemctl start trueroot-postboot.service" ||
		log "post-boot check failed; see /var/log/trueroot-dogfood/postboot.jsonl"
	log "trueroot healthy on $DEST (sha256 $(running_sum))"
	finish 0
fi
log "trueroot not healthy (60 s to come up, then 15 s with no restart)"
r "$SUDO /usr/local/bin/trueroot status --json" || true
r "$SUDO journalctl -u trueroot -n 50 --no-pager" || true
if ! r "$SUDO sh -c 'test -f $PENDING && test -f /usr/local/bin/trueroot.prev'"; then
	log "no upgrade in progress, so nothing to roll back to"
	finish 1
fi
log "rolling back to trueroot.prev"
r "$SUDO sh -c 'cp -p /usr/local/bin/trueroot.prev /usr/local/bin/trueroot.new && mv -f /usr/local/bin/trueroot.new /usr/local/bin/trueroot && rm -f $PENDING && systemctl restart trueroot.service'"
if wait_healthy; then
	log "rolled back; trueroot healthy on $DEST (sha256 $(running_sum))"
	finish 1
fi
log "the rolled-back binary is not healthy either; use the console: systemctl stop trueroot && trueroot watchdog --once"
finish 3
