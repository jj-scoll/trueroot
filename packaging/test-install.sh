#!/bin/sh
# Tests for pack.sh, install.sh and uninstall.sh: archives packed around a
# fake trueroot are installed into a fake root, with the commands that touch
# the host, wait or can fail stubbed on PATH.
# usage: sh packaging/test-install.sh
set -eu

# The tests are in blocks, `if in_part N`, that do not need each other. Each
# block runs in a process of its own (`--part N`), which first makes everything
# that is outside of the blocks. A quarter as many run at once as there are
# threads: all of them on CI's boxes, one after another on a small machine.
PARTS=8
if [ "${1:-}" != --part ]; then
	LOGS=$(mktemp -d)
	trap 'rm -rf "${LOGS:?}"' EXIT
	at_once=$(($(nproc) / 4))
	[ "$at_once" -ge 1 ] || at_once=1
	# shellcheck disable=SC2016 # expanded by the inner shell
	seq "$PARTS" | xargs -P "$at_once" -I '{}' sh -c \
		'sh "$1" --part {} >"$2/{}" 2>&1 && echo ok >"$2/{}.ok"' sh "$0" "$LOGS" || :
	rc=0
	for p in $(seq "$PARTS"); do
		cat "$LOGS/$p"
		[ -e "$LOGS/$p.ok" ] || { echo "part $p of $PARTS failed" && rc=1; }
	done
	echo "$(cat "$LOGS"/? | grep -c '^PASS ') tests passed"
	exit "$rc"
fi
PART=$2
# A block that no process runs would be a test that nobody misses.
in_part() {
	[ "$1" -le "$PARTS" ] || { echo "block $1, but PARTS=$PARTS" && exit 1; }
	[ "$1" -eq "$PART" ]
}

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SIGMA_SRC=$HERE/../crates/trueroot/assets/sigma
umask 022
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
fails=0
export T
: >"$T/clock"

mkdir "$T/bin"
# NO_NAMES=1: the host's name service does not answer. USER_NAME=<name>: what
# it answers. `looked-up` has a line for each question.
cat >"$T/bin/id" <<'STUB'
#!/bin/sh
if [ "$1" = -un ]; then
	echo x >>"$T/looked-up"
	[ -z "${NO_NAMES:-}" ] || exec held
	printf '%s\n' "${USER_NAME:-some body}"
	exit
fi
echo "${FAKE_UID:-0}"
STUB
# Time passes only here. SIGNAL=<name>: the first sleep, which is during the
# health gate, sends the installer that signal. A tenth of a second is the
# wait for a command that runs beside the installer: it does not count, and
# is over at once if that command is the one that hangs (HELD). The installer
# then has no other child but this one. All others get the time they need.
SLEEP=$(command -v sleep)
cat >"$T/bin/sleep" <<STUB
#!/bin/sh
if [ "\$1" = 0.1 ]; then
	read -r children 2>/dev/null <"/proc/\$PPID/task/\$PPID/children"
	read -r held 2>/dev/null <"\$T/held"
	[ "\$children" != "\$held \$\$" ] || exit 0
	exec $SLEEP 0.1
fi
STUB
cat >>"$T/bin/sleep" <<'STUB'
echo x >>"$T/clock"
if [ -n "${SIGNAL:-}" ] && [ ! -e "$T/signalled" ]; then
	touch "$T/signalled"
	exec 9>&- # the installer's lock, which must go with it
	kill -s "$SIGNAL" "$PPID"
fi
STUB
cat >"$T/bin/date" <<'STUB'
#!/bin/sh
wc -l <"$T/clock"
STUB
cat >"$T/bin/logger" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$T/syslog"
STUB
cat >"$T/bin/sync" <<'STUB'
#!/bin/sh
STUB
# FULL=<path>: files at or under it cannot be written, as on a full disk:
# the file is created, empty, and the command fails. FULL_AT=<seconds>: only
# from then on. LAST_SPACE=<path>: once it is written, in that same time,
# nothing else fits in /etc. KILL_ON=<path>: the installer gets SIGKILL before
# it is written. The command gives up the installer's lock first and ends
# there, so that the next run finds neither the lock nor a writer.
for c in install cp; do
	cat >"$T/bin/$c" <<STUB
#!/bin/sh
for to; do :; done
if [ "\$to" = "\${KILL_ON:-}" ]; then
	exec 9>&-
	kill -s KILL "\$PPID"
	exit 1
fi
[ ! -e "\$T/no-space" ] || FULL=\$TRUEROOT_INSTALL_ROOT/etc/
if [ "\$(wc -l <"\$T/clock")" -lt "\${FULL_AT:-0}" ]; then
	FULL=""
elif [ "\$to" = "\${LAST_SPACE:-}" ]; then
	touch "\$T/no-space"
fi
case \$to in
"\${FULL:-/nonexistent}"*)
	: >"\$to"
	echo "$c: \$to: No space left on device" >&2
	exit 1
	;;
esac
exec $(command -v $c) "\$@"
STUB
done
# BUSY=<path>: it cannot be deleted. CTRL_C_ON=<path>: Ctrl-C while it is
# being deleted, which reaches the installer and this command.
cat >"$T/bin/rm" <<STUB
#!/bin/sh
for to; do :; done
[ "\$to" != "\${BUSY:-}" ] || exit 1
[ "\$to" != "\${CTRL_C_ON:-}" ] || kill -s INT "\$PPID" "\$\$"
exec $(command -v rm) "\$@"
STUB
# HELD=<path>: chmod waits there for another program and changes nothing. With
# /proc it is the search for open directories that waits, with `policy check`
# that command of the installed version. `held` has the pid of the one that
# waits. FIXED=<path>: its mode cannot be changed.
cat >"$T/bin/chmod" <<STUB
#!/bin/sh
for to; do :; done
[ "\$to" != "\${HELD:-}" ] || exec held
[ "\$to" != "\${FIXED:-}" ] || exit 1
exec $(command -v chmod) "\$@"
STUB
# NAMED=<path>: to the search, what has $T/elsewhere open has that path open, as
# a process with mounts of its own can. KILLED=<command>: that one, of those the
# search is made of, ends by SIGKILL. KILLED=find-later: find, after it has
# written one path and the first character of the next. MANY=1: so many processes
# run that their files in /proc do not fit in one command line.
cat >"$T/bin/find" <<STUB
#!/bin/sh
case "\$1" in
/proc/*)
	[ "\${HELD:-}" != /proc ] || exec held
	[ -z "\${MANY:-}" ] || exit 126
	[ "\${KILLED:-}" != find ] || kill -s KILL "\$\$"
	if [ "\${KILLED:-}" = find-later ]; then
		printf '%s\0/' "\$T"
		kill -s KILL "\$\$"
	fi
	if [ -n "\${NAMED:-}" ]; then
		for a; do
			[ "\$a" != "\$NAMED" ] || a=\$T/elsewhere
			set -- "\$@" "\$a"
			shift
		done
		$(command -v find) "\$@" | sed "s|\$T/elsewhere|\$NAMED|"
		exit
	fi
	;;
esac
exec $(command -v find) "\$@"
STUB
# It must not end by itself in a test. The 600 waits for `policy check` that are
# over at once took up to 55 s on a busy host.
cat >"$T/bin/held" <<STUB
#!/bin/sh
echo \$\$ >"\$T/held"
exec $SLEEP 300
STUB
# The tests may run as root or not. OWNER=<uid>: whose the processes are.
cat >"$T/bin/stat" <<STUB
#!/bin/sh
if [ "\$1 \$2" = "-L -c" ]; then
	[ "\${KILLED:-}" != stat ] || kill -s KILL "\$\$"
	format=\$3
	shift 3
	case \$format in *%U*) [ -z "\${NO_NAMES:-}" ] || exec held ;; esac
	case \$format in *%u*) format=\${format%%%u*}\${OWNER:-1000}\${format#*%u} ;; esac
	set -- -L -c "\$format" "\$@"
fi
exec $(command -v stat) "\$@"
STUB
cat >"$T/bin/xargs" <<STUB
#!/bin/sh
[ "\${KILLED:-}" != xargs ] || kill -s KILL "\$\$"
[ -z "\${MANY:-}" ] || set -- -n 20 "\$@"
exec $(command -v xargs) "\$@"
STUB
# ROOM="<real uid> <effective uid>": a process with those has room for more open
# files than all others.
cat >"$T/bin/grep" <<STUB
#!/bin/sh
case "\$*" in
*FDSize*)
	[ -z "\${MANY:-}" ] || [ "\$#" -le 25 ] || exit 126
	[ -z "\${ROOM:-}" ] ||
		printf '/proc/1/status:%s\n' "Uid: \$ROOM 0 0" "FDSize: 1000000000"
	;;
esac
exec $(command -v grep) "\$@"
STUB
# SLOW_LOOK=<command>: what it waits for. `journal` says how far it came.
# DEAF_LOOK=1: SIGTERM does not end it. It says when it was asked, and for what.
cat >"$T/bin/journalctl" <<'STUB'
#!/bin/sh
last=$(tail -n 1 "$T/starts")
echo "journal, $(($(wc -l <"$T/clock") - ${last:-0})) s after the start of $("$TRUEROOT_INSTALL_ROOT/usr/local/bin/trueroot" --version): $*"
[ -n "${SLOW_LOOK:-}" ] || exit 0
[ -z "${DEAF_LOOK:-}" ] || trap '' TERM
echo asked >"$T/journal"
$SLOW_LOOK
echo whole >"$T/journal"
STUB
# `active` exists while the fake service runs, and `starts` has the time of
# each start. A binary whose text says CRASHES restarts once more every time
# NRestarts is read; one with CRASH_AT=<n> does so once, after its <n>th
# `status`. With DEAF systemd gives no answer to every second of these
# questions while SLOW lasts. One that never
# comes up (tier T0 or Tx) uses up systemd's start limit: every later start is
# refused until reset-failed. Like the daemon, it loads the rules once, at the
# start: `rules-bad` is there when the config names a rules directory that is
# missing, that group or others can write to, or that has a rule saying FAILS.
# The policy it loaded is in `loaded`; `start` leaves a running one alone.
# REFUSED="<arguments>": that call fails. `disable` of a unit without an
# [Install] part succeeds with a long remark, as in systemd 259.
cat >"$T/bin/systemctl" <<'STUB'
#!/bin/sh
echo "$*" >>"$T/systemctl.log"
if [ "$*" = "${REFUSED:-}" ]; then
	echo "Failed to $1: Access denied" >&2
	exit 1
fi
if [ "$1" = disable ]; then
	for unit; do :; done
	grep -qx '\[Install\]' "$TRUEROOT_INSTALL_ROOT/etc/systemd/system/$unit" ||
		echo "The unit files have no installation config" >&2
fi
case "$*" in
"restart trueroot.service "* | "start trueroot.service "*)
	# shellcheck disable=SC2086 # a list
	(cd "$TRUEROOT_INSTALL_ROOT" && stat -c '%a %n' $DAEMON_DIRS 2>/dev/null) >"$T/modes"
	[ ! -e "$T/start-limit-hit" ] || exit 1
	if [ "${1#start}" = "$1" ] || [ ! -e "$T/active" ]; then
		cat "$TRUEROOT_INSTALL_ROOT/var/lib/trueroot/policy/active.toml" >"$T/loaded" 2>/dev/null
	fi
	touch "$T/active"
	wc -l <"$T/clock" >>"$T/starts"
	rm -f "$T/rules-bad" "$T/polls" "$T/crashed"
	etc=$TRUEROOT_INSTALL_ROOT/etc/trueroot
	rules=$(sed -n 's/^sigma_rules_dir = "\(.*\)"$/\1/p' "$etc/config.toml" 2>/dev/null)
	if [ -n "$rules" ]; then
		rules=$TRUEROOT_INSTALL_ROOT$rules
		[ -d "$rules" ] && [ -z "$(find "$etc" ! -type l -perm /022)" ] &&
			! grep -rq FAILS "$rules" || touch "$T/rules-bad"
	fi
	if grep -q '^tier=T[0x]' "$TRUEROOT_INSTALL_ROOT/usr/local/bin/trueroot"; then
		touch "$T/start-limit-hit"
	fi
	;;
"reset-failed trueroot.service") rm -f "$T/start-limit-hit" ;;
"disable --now trueroot.service") [ -n "${STUCK:-}" ] || rm -f "$T/active" ;;
"is-active --quiet trueroot.service") [ -e "$T/active" ] ;;
"show -p InvocationID --value trueroot.service") echo "run$(wc -l <"$T/starts")" ;;
"show -p NRestarts --value trueroot.service")
	flags=$(sed -n 2p "$TRUEROOT_INSTALL_ROOT/usr/local/bin/trueroot")
	polls=$(cat "$T/polls" 2>/dev/null | wc -l)
	case $flags in
	*CRASHES*) echo x >>"$T/restarts" ;;
	*CRASH_AT=*)
		at=${flags##*CRASH_AT=}
		if [ "$polls" -ge "${at%% *}" ] && [ ! -e "$T/crashed" ]; then
			touch "$T/crashed"
			echo x >>"$T/restarts"
		fi
		;;
	*DEAF*)
		slow=${flags##*SLOW=}
		[ "$polls" -gt "${slow%% *}" ] || [ $((polls % 2)) = 0 ] || exit 1
		;;
	esac
	wc -l <"$T/restarts"
	;;
esac
STUB
chmod +x "$T"/bin/*
export PATH="$T/bin:$PATH"

# fake_bin <file> <version> <tier> [flags]: a trueroot that is healthy at <tier>
# while its service runs. NO_FLAG: `status` lacks --expect-tier, as before that
# option existed. NO_FIELD: its JSON lacks policy.rejected, and a rejected
# policy does not change its exit code, as before that field existed. HANGS:
# `status` takes 10 s. BADPOLICY: it refuses every policy; the others refuse one
# that says BROKEN, and apply one that says SHARED or LEFT_OUT in part. One that
# says LARGE compiles but does not fit the kernel maps, and with ROWS the error
# counts the rows; LARGE_SHIPPED: its shipped policy is one. MUTE: `status --json` fails. CTRL_C: Ctrl-C while that runs, which reaches the process in
# `installer` too. CHECK_RC=<n>: what `policy check` exits with.
# BLIPS: the fifth and sixth `status` say unhealthy. FADES: every one from the
# fifth on. SLOW=<n>: the first <n>.
fake_bin() {
	cat >"$1" <<BIN
#!/bin/sh
# $*
tier=$3
version=$2
BIN
	cat >>"$1" <<'BIN'
flag() { grep -q "^# .*$1" "$0"; }
refuses() { flag BADPOLICY || grep -qs BROKEN "$1"; }
large() { grep -qs LARGE "$1" || { flag LARGE_SHIPPED && [ ! -s "$1" ]; }; }
case "$*" in
--version) echo "trueroot $version" ;;
"status --help") grep -q '^# .*NO_FLAG' "$0" || echo "  --expect-tier <T>" ;;
"status --expect-tier "*)
	! grep -q '^# .*NO_FLAG' "$0" || exit 2
	! grep -q '^# .*HANGS' "$0" || for i in 1 2 3 4 5 6 7 8 9 10; do echo x >>"$T/clock"; done
	[ -e "$T/active" ] || exit 3
	[ ! -e "$T/rules-bad" ] || exit 1
	echo x >>"$T/polls"
	polls=$(wc -l <"$T/polls")
	! grep -q '^# .*BLIPS' "$0" || [ "$polls" -lt 5 ] || [ "$polls" -gt 6 ] || exit 1
	! grep -q '^# .*FADES' "$0" || [ "$polls" -lt 5 ] || exit 1
	slow=$(sed -n '2s/.* SLOW=\([0-9]*\).*/\1/p' "$0")
	[ "$polls" -gt "${slow:-0}" ] || exit 1
	! grep -q -e rules_missing -e rules_damaged "${STATUS_JSON:-$T/status.json}" || exit 1
	flag NO_FIELD || { ! refuses "$T/loaded" && ! large "$T/loaded"; } || exit 1
	case $3:$tier in T0:T? | T1:T1 | T1:T2 | T2:T2) [ "$tier" != Tx ] ;; *) exit 1 ;; esac
	;;
"status --json")
	# Not in a pipe, the installer only shows it: as journalctl above.
	[ -z "${SLOW_LOOK:-}" ] || [ -p /dev/stdout ] || {
		[ -z "${DEAF_LOOK:-}" ] || trap '' TERM
		echo asked >"$T/shown"
		$SLOW_LOOK
		echo whole >"$T/shown"
	}
	[ -e "$T/active" ] || {
		echo '{"reason":"no status file","running":false}'
		exit 3
	}
	! flag MUTE || exit 70
	if flag CTRL_C && [ -e "$T/installer" ]; then
		kill -s INT "$(cat "$T/installer")"
		exit 130
	fi
	err=null
	rejected=false
	if refuses "$T/loaded"; then
		err='"active.toml: bad \\"names\\""'
		rejected=true
	elif large "$T/loaded"; then
		err='"active.toml: policy map insert failed: map full"'
		! grep -qs ROWS "$T/loaded" || err='"active.toml: bad a; the policy takes 5000 rows of the kernel map OBJ_CLASS, which has room for 4096"'
		[ -s "$T/loaded" ] || err='"<shipped policy.toml>: the policy takes 5000 rows of the kernel map OBJ_CLASS, which has room for 4096"'
		rejected=true
	elif grep -qs SHARED "$T/loaded"; then
		err='"active.toml: applied with excluded objects: a"'
	elif grep -qs LEFT_OUT "$T/loaded"; then
		err='"active.toml: applied with objects left out: a"'
	fi
	no_field='$^'
	! flag NO_FIELD || no_field='"rejected"'
	sed "s/@TIER@/$tier/; s/@ERR@/$err/; s/@REJECTED@/$rejected/; /$no_field/d" "${STATUS_JSON:-$T/status.json}"
	;;
"policy check "*)
	[ "${HELD:-}" != "policy check" ] || exec held
	[ -z "${CHECK_RC:-}" ] || exit "$CHECK_RC"
	! refuses "$3" || exit 2
	;;
"enable-bpf-lsm --revert") rm "$TRUEROOT_INSTALL_ROOT/etc/default/grub.d/99-trueroot-lsm.cfg" ;;
*) exit 64 ;;
esac
BIN
	chmod +x "$1"
}

# The keys the installer reads, laid out as `trueroot status --json` does.
cat >"$T/status.json" <<'JSON'
{
  "heartbeat_age_ns": 412345678,
  "running": true,
  "status": {
    "hooks_attached": [
      "file_open"
    ],
    "pipeline": {
      "alive": true,
      "ecs": {
        "error": null,
        "last_write_full": false,
        "open": true
      },
      "started": true
    },
    "policy": {
      "generation": 1,
      "last_error": @ERR@,
      "rejected": @REJECTED@,
      "untagged_entries": 0
    },
    "scanner": null,
    "tier": "@TIER@"
  },
  "tier_line": "tier: @TIER@"
}
JSON

# archive <name> <version> <tier> [flags]: packs and unpacks to $T/<name>.
archive() {
	name=$1
	shift
	fake_bin "$T/$name.bin" "$@"
	sh "$HERE/pack.sh" "$T/$name.bin" "$name" "$T/out" >/dev/null
	tar -C "$T" -xzf "$T/out/$name.tar.gz"
}
archive v1 1.0.0 T1
archive v2 2.0.0 T1
archive bad 3.0.0 T0
archive blind 3.2.0 Tx
archive blindslow 3.3.0 Tx HANGS
archive crashes 4.0.0 T1 CRASHES
archive never 3.1.0 T1 SLOW=99 CRASHES
archive slow 4.4.0 T1 SLOW=50 DEAF
archive slowonce 4.5.0 T1 SLOW=6 CRASH_AT=3
archive slowcrash 4.6.0 T1 SLOW=99 CRASH_AT=20
archive slowold 0.9.2 T1 SLOW=30 CRASH_AT=3
archive slowfirst 4.7.0 T1 SLOW=15 CRASH_AT=3
archive old 0.9.0 T1 NO_FLAG
archive oldbad 0.9.1 Tx NO_FLAG
archive hangs 5.0.0 T0 HANGS
archive blips 4.1.0 T1 BLIPS
archive blipcrash 4.2.0 T1 BLIPS CRASHES
archive fades 4.3.0 T1 FADES
archive blocks 1.1.0 T2
archive blocks2 1.2.0 T2
archive badpolicy 6.0.0 T1 BADPOLICY
archive badpolicy2 6.1.0 T1 BADPOLICY
archive nofield 1.0.1 T1 NO_FIELD
archive largeshipped 6.4.0 T1 LARGE_SHIPPED
archive mute 6.2.0 T1 MUTE
archive ctrlc 6.3.0 T1 CTRL_C

# One this host cannot run.
printf '#!/nonexistent\n' >"$T/alien.bin"
sh "$HERE/pack.sh" "$T/alien.bin" alien "$T/out" >/dev/null
tar -C "$T" -xzf "$T/out/alien.tar.gz"

# reseal <name>: SHA256SUMS again, after an edit of the unpacked archive.
reseal() {
	(cd "$T/$1" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum >"$T/sums" &&
		mv "$T/sums" SHA256SUMS)
}
# v2 with one rule and one pack fewer.
cp -r "$T/v2" "$T/fewer"
rm -rf "$T/fewer/sigma/linux/miner.yml" "$T/fewer/sigma/web"
reseal fewer
# v2 with a rule that does not load, a new pack and one pack fewer.
cp -r "$T/v2" "$T/badrule"
echo '# FAILS' >>"$T/badrule/sigma/linux/miner.yml"
mv "$T/badrule/sigma/web" "$T/badrule/sigma/extra"
reseal badrule
# `fewer` with another edited rule.
cp -r "$T/fewer" "$T/edited"
echo '# edited' >>"$T/edited/sigma/linux/log_wipe.yml"
reseal edited
echo 'retention_days = 1' >"$T/given.toml"

# PID 1's scope is not trueroot's: others can have settings beside this file.
SCOPE_DIR=/etc/systemd/system/init.scope.d
UNITS="trueroot-watchdog.service trueroot-watchdog.timer trueroot.service trueroot.slice
init.scope.d/10-trueroot.conf"

# new_root: an empty host.
new_root() {
	n=$((${n:-0} + 1))
	R=$T/root$n
	export TRUEROOT_INSTALL_ROOT="$R"
	mkdir -p "$R/run/systemd/system" "$R/etc/systemd/system" "$R/var/log" "$R/usr/local/bin"
	echo keep >"$R/etc/systemd/system/other.service"
	echo keep >"$R/usr/local/bin/other"
	rm -f "$T/active" "$T/loaded" "$T/installer" "$T/start-limit-hit" "$T/rules-bad" "$T/no-space"
	: >"$T/restarts"
	: >"$T/starts"
	: >"$T/systemctl.log"
	: >"$T/clock"
	: >"$T/syslog"
}

# run <archive> <script> [args]: sets rc; the log is in $T/err.
run() {
	dir=$1
	script=$2
	shift 2
	rc=0
	sh "$T/$dir/$script" "$@" >"$T/err" 2>&1 || rc=$?
}

# snapshot [dir]: every path of the fake root, or of one directory in it,
# with its contents' hash. The installer's lock is not part of what it installs.
snapshot() {
	(cd "$R${1:-}" && find . ! -path ./run/trueroot-install.lock | LC_ALL=C sort | while read -r p; do
		if [ -f "$p" ]; then sha256sum "$p"; else echo "$p"; fi
	done)
}

# begin <test>, check <what> <command...>, end: one PASS or FAIL per test.
begin() {
	name=$1
	bad=""
}
check() {
	what=$1
	shift
	"$@" || bad="$bad; $what"
}
end() {
	if [ -z "$bad" ]; then
		echo "PASS $name"
	else
		echo "FAIL $name: ${bad#; }"
		cat "$T/err"
		fails=$((fails + 1))
	fi
}
rc_is() { [ "$rc" -eq "$1" ]; }
absent() { [ ! -e "$R$1" ] && [ ! -L "$R$1" ]; }
present() { [ -e "$R$1" ]; }
installed_is() { cmp -s "$T/$1/trueroot" "$R/usr/local/bin/trueroot"; }
units_are_shipped() {
	for u in $UNITS; do cmp -s "$HERE/systemd/$u" "$R/etc/systemd/system/$u" || return 1; done
}
# packs_are <archive>: every pack is that archive's, as the daemon wants it:
# files 0644 in directories 0755.
MARK=installed-by-trueroot
packs_are() {
	for d in "$T/$1"/sigma/*; do
		to=$R/etc/trueroot/sigma/${d##*/}
		diff -r -x "$MARK" "$d" "$to" >&2 || return 1
		[ -z "$(find "$to" ! \( -type d -perm 0755 -o -type f -perm 0644 \))" ] || return 1
	done
}
# A rule at the top of the rules directory, and a pack of the user's own.
add_user_rules() {
	mkdir -p "$R/etc/trueroot/sigma/mypack"
	echo 'title: mine' >"$R/etc/trueroot/sigma/mine.yml"
	echo 'title: mine too' >"$R/etc/trueroot/sigma/mypack/rule.yml"
}
user_rules_kept() {
	grep -qx 'title: mine' "$R/etc/trueroot/sigma/mine.yml" &&
		grep -qx 'title: mine too' "$R/etc/trueroot/sigma/mypack/rule.yml"
}
no_leftovers() { [ -z "$(find "$R" -name '*.new' -o -name '.trueroot-install*' -o -name pending -o -name new-config.toml)" ]; }
said() { grep -q -e "$1" "$T/err"; }
# titled <version>: what a version at tier Tx said is shown under a line that
# says whose it is.
titled() {
	[ "$(grep -A 1 "^install: status and journal of trueroot $1, which was not accepted " "$T/err" | tail -n 1)" = "{" ]
}
# The policy comes first: the reboot ends what is in force from before.
said_to_reboot() { said 'check the policy, then reboot.*policy: line.*trueroot policy apply'; }
called() { grep -q -x -e "$1" "$T/systemctl.log"; }
# set_aside_is <dir> <title>: a pack of the user's that made way for a
# shipped one, where neither script deletes it.
REPLACED=/etc/trueroot/sigma.replaced
set_aside_is() { grep -qx "title: $2" "$R$REPLACED/$1/own.yml"; }
# own_pack <pack> <title>: a pack of the user's own.
own_pack() {
	mkdir -p "$R/etc/trueroot/sigma/$1"
	echo "title: $2" >"$R/etc/trueroot/sigma/$1/own.yml"
}
own_pack_is() { grep -qx "title: $2" "$R/etc/trueroot/sigma/$1/own.yml"; }
others_kept() { present /etc/systemd/system/other.service && present /usr/local/bin/other; }

# The directories in which the daemon makes files at its start.
export DAEMON_DIRS="run/trueroot run/trueroot/fim var/lib/trueroot var/lib/trueroot/policy var/lib/trueroot/av
var/lib/trueroot/sigs var/lib/trueroot/sigs/staging var/log/trueroot var/log/trueroot/ecs
var/log/trueroot/forward"
# old_dirs <mode>: those, as an earlier version made them.
old_dirs() {
	for dir in $DAEMON_DIRS; do
		mkdir -p "$R/$dir"
		chmod "$1" "$R/$dir"
	done
}
# modes_are <mode>: all of them had it when the service was restarted.
modes_are() {
	for dir in $DAEMON_DIRS; do echo "$1 $dir"; done | cmp -s - "$T/modes"
}
mode_is() { [ "$(stat -c %a "$R$1")" = "$2" ]; }
# upgrade_refused <message>: what is installed stays, and stays as it runs.
upgrade_refused() {
	check "exit $rc" rc_is 2
	check message said "$1"
	check "what is installed changed" [ "$(snapshot)" = "$(cat "$T/before")" ]
	check "the service was touched" [ -z "$(grep -v '^is-active ' "$T/systemctl.log")" ]
}
gone() { ! kill -0 "$1" 2>/dev/null; }
# until_open <pid> <directory>: goes on when that process has it open, and fails
# the case after 30 s. An upgrade that starts too early finds nobody, and a case
# that expects just that would pass whatever the installer does.
until_open() {
	for _ in $(seq 300); do
		[ ! "/proc/$1/fd/0" -ef "$2" ] || return 0
		"$SLEEP" 0.1
	done
	bad="$bad; process $1 never had $2 open"
}
# old_install: v1, with the directories of an earlier version.
old_install() {
	new_root
	run v1 install.sh
	old_dirs 0755
	snapshot >"$T/before"
	: >"$T/systemctl.log"
}
# held_up <path> <message>: an upgrade with HELD, and with a reader that waits for the end
# of its output. One more works while what was held up is still there: it kept
# neither the output nor the lock.
held_up() {
	export HELD="$1"
	{
		rc=0
		sh "$T/v2/install.sh" 2>&1 || rc=$?
		echo "$rc" >"$T/rc"
	} | cat >"$T/err"
	unset HELD
	rc=$(cat "$T/rc")
	upgrade_refused "$2"
	check "somebody waited" kill -0 "$(cat "$T/held")"
	run v2 install.sh
	check "exit $rc afterwards" rc_is 0
	check version installed_is v2
	kill "$(cat "$T/held")" || :
}

if in_part 1; then
new_root
begin a_first_install_makes_no_daemon_directories
run v1 install.sh
check "exit $rc" rc_is 0
check directories [ ! -s "$T/modes" ]
end

begin an_upgrade_stops_others_from_listing_the_daemons_directories
old_dirs 0755
run v2 install.sh
check "exit $rc" rc_is 0
check "modes at the restart: $(xargs <"$T/modes")" modes_are 711
end

begin an_upgrade_only_takes_rights_away
old_dirs 0750
run v1 install.sh
check "exit $rc" rc_is 0
check "modes at the restart: $(xargs <"$T/modes")" modes_are 710
old_dirs 0700
run v2 install.sh
check "exit $rc" rc_is 0
check "modes at the restart: $(xargs <"$T/modes")" modes_are 700
end

# Those of the host's config, and of the one that comes with the upgrade.
begin an_upgrade_closes_the_directories_a_config_names
old_install
mkdir -p "$R/srv/state dir/sigs/staging" "$R/srv/run/fim" "$R/srv/ecs" "$R/srv/feed" "$R/srv/other"
chmod -R 0755 "$R/srv"
printf '%s\n' 'state_dir = "/srv/state dir" # "here"' "run_dir = '/srv/run'" \
	'#ecs_dir = "/srv/other"' >"$R/etc/trueroot/config.toml"
printf '%s\n' 'ecs_dir="/srv/ecs"' '  forward_dir = "/srv/feed"' >"$T/moved.toml"
run v2 install.sh --config "$T/moved.toml"
check "exit $rc" rc_is 0
for d in "state dir" "state dir/sigs" "state dir/sigs/staging" run run/fim ecs feed; do
	check "mode of $d" mode_is "/srv/$d" 711
done
check "closed another directory" mode_is /srv/other 755
end

# The daemon takes no link for a directory of its own. The one above the feeds
# can be a link.
begin an_upgrade_leaves_the_mode_of_what_a_link_points_to
old_install
mv "$R/var/log/trueroot" "$R/srv-logs"
ln -s "$R/srv-logs" "$R/var/log/trueroot"
run v2 install.sh
check "exit $rc" rc_is 0
check "mode of the target" mode_is /srv-logs 755
check "mode of the feed in it" mode_is /srv-logs/ecs 711
end

for d in run/trueroot var/lib/trueroot var/lib/trueroot/policy var/lib/trueroot/av var/log/trueroot/ecs; do
	begin "an_upgrade_stops_at_a_directory_in_use_$(echo "$d" | tr / _)"
	old_install
	held_up "$R/$d" "^install: /$d is in use by another program.*Restart the host"
	end
done

begin an_upgrade_stops_at_a_directory_it_cannot_close
old_install
export FIXED="$R/var/lib/trueroot/av"
run v2 install.sh
unset FIXED
upgrade_refused '^install: cannot change the mode of /var/lib/trueroot/av, so nothing was installed'
end

# To close a directory does not end what has it open. A link on the way to it
# does not hide that.
for d in run/trueroot var/log/trueroot/ecs; do
	begin "an_upgrade_names_the_process_that_has_a_directory_open_$(echo "$d" | tr / _)"
	old_install
	mv "$R/var/log" "$R/logs"
	ln -s "$R/logs" "$R/var/log"
	snapshot >"$T/before"
	"$SLEEP" 60 <"$R/$d" &
	pid=$!
	until_open "$pid" "$R/$d"
	for i in 1 2; do # the second time the directory is closed already
		run v2 install.sh
		upgrade_refused "^install: .*so nothing was installed. End them, then run install.sh again"
		check "pid, run $i" said "^install: process $pid of some body (uid 1000) has /$d open"
	done
	export OWNER=0
	run v2 install.sh
	unset OWNER
	check "exit $rc with a process of root" rc_is 0
	run v1 install.sh
	check "exit $rc with the process still there" rc_is 2
	check "process $pid ended too early" kill "$pid"
	wait "$pid" 2>/dev/null || :
	run v1 install.sh
	check "exit $rc afterwards" rc_is 0
	check version installed_is v1
	end
done

# Nobody needs a right to the directory for either of these, so they must not
# stop an upgrade.
begin an_upgrade_goes_on_beside_a_descriptor_that_reads_nothing
old_install
old_dirs 0711
D="$R/run/trueroot" python3 -c 'import os, time
os.dup2(os.open(os.environ["D"], os.O_PATH), 0)
time.sleep(60)' &
pid=$!
until_open "$pid" "$R/run/trueroot"
run v2 install.sh
check "exit $rc" rc_is 0
check version installed_is v2
check "process $pid ended too early" kill "$pid"
end

begin an_upgrade_goes_on_beside_another_directory_of_the_same_name
old_install
mkdir -p "$T/elsewhere"
"$SLEEP" 60 <"$T/elsewhere" &
pid=$!
until_open "$pid" "$T/elsewhere"
export NAMED="$R/run/trueroot"
run v2 install.sh
unset NAMED
check "exit $rc" rc_is 0
check version installed_is v2
check "process $pid ended too early" kill "$pid"
end

fi
if in_part 2; then
# The message has a name to start from, and nothing of the search stays behind.
begin an_upgrade_ends_a_search_that_takes_too_long
old_install
rm -f "$T/held"
export HELD=/proc
run v2 install.sh
unset HELD
upgrade_refused '^install: /proc does not say.*so nothing was installed.*restart the host'
[ "$(stat -c %u "$T")" = 0 ] || # the processes of root are not counted
	check "no user" said '^install: the processes of some body (uid [0-9]*) have room for [0-9]* open files$'
check "it did not search" [ -s "$T/held" ]
check "the search goes on" gone "$(cat "$T/held")"
run v2 install.sh
check "exit $rc afterwards" rc_is 0
check version installed_is v2
end

# As when the disk is slow: a command beside the installer has not even made its
# output file when its time is up, and the installer reads that file. In this
# copy such a command never comes that far: `held` is there in its place.
begin an_upgrade_stops_if_a_search_does_not_even_start
cp -r "$T/v2" "$T/late"
# shellcheck disable=SC2016 # expanded by that copy
sed -i 's|^\t\(("$@") .*\) &$|\t{ [ "$out" != "$LATE" ] \|\| exec held 9>\&-; \1; } \&|' "$T/late/install.sh"
reseal late
check "it is not a copy that starts late" [ "$(grep -c 'exec held' "$T/late/install.sh")" = 1 ]
for f in open most; do
	old_install
	rm -f "$T/held"
	export LATE="$R/var/lib/trueroot-install/$f.new"
	[ "$f" = open ] || export KILLED=find # only then it searches for the users
	run late install.sh
	unset LATE KILLED
	upgrade_refused '^install: /proc does not say.*so nothing was installed'
	check "$f: it was not late" kill -0 "$(cat "$T/held")"
	kill "$(cat "$T/held")" || :
done
end

# The search fails at once here, so that the users are named.
begin an_upgrade_names_who_started_a_setuid_program
old_install
export KILLED=find ROOM="4242 0"
run v2 install.sh
unset KILLED ROOM
upgrade_refused '^install: /proc does not say'
check "not the user" said '^install: the processes of some body (uid 4242) have room for 1000000000 open files$'
end

begin an_upgrade_names_users_beside_very_many_processes
old_install
export MANY=1 ROOM="4242 4242"
run v2 install.sh
unset MANY ROOM
upgrade_refused '^install: /proc does not say'
check "no user" said '^install: the processes of some body (uid 4242) have room for [0-9]* open files$'
end

# As winbind gives them. The echo of some shells takes \c for the end and \n
# for a new line.
for u in 'CORP\carl' 'CORP\nick'; do
	begin "an_upgrade_names_a_user_with_a_backslash_${u#?????}"
	old_install
	: >"$T/syslog"
	"$SLEEP" 60 <"$R/run/trueroot" &
	pid=$!
	until_open "$pid" "$R/run/trueroot"
	export USER_NAME="$u"
	run v2 install.sh
	unset USER_NAME
	upgrade_refused "^install: .*so nothing was installed. End them, then run install.sh again"
	line="process $pid of $u (uid 1000) has /run/trueroot open"
	check "not in the output" grep -qxF "install: $line" "$T/err"
	check "not in the system log" grep -qF "$line" "$T/syslog"
	check "process $pid ended too early" kill "$pid"
	end
done

# With many descriptors and a slow name service, that is what takes long.
begin an_upgrade_looks_up_only_the_names_it_logs
old_install
mkdir -p "$T/elsewhere"
"$SLEEP" 60 <"$T/elsewhere" &
pid=$!
until_open "$pid" "$T/elsewhere"
export NO_NAMES=1 NAMED="$R/run/trueroot"
run v2 install.sh
unset NAMED
check "exit $rc beside another directory" rc_is 0
check "process $pid ended too early" kill "$pid"
"$SLEEP" 60 <"$R/run/trueroot" &
pid=$!
until_open "$pid" "$R/run/trueroot"
run v1 install.sh
unset NO_NAMES
check "exit $rc with it open" rc_is 2
check message said "^install: process $pid of ? (uid 1000) has /run/trueroot open"
check "process $pid ended too early" kill "$pid"
end

# Each of up to 20 look-ups would take 2 s.
begin an_upgrade_asks_a_name_service_that_does_not_answer_only_once
old_install
pids=""
for i in 1 2 3; do
	"$SLEEP" 60 <"$R/run/trueroot" &
	pids="$pids $!"
	until_open "$!" "$R/run/trueroot"
done
rm -f "$T/looked-up"
export NO_NAMES=1
run v2 install.sh
unset NO_NAMES
upgrade_refused "^install: .*so nothing was installed. End them, then run install.sh again"
for pid in $pids; do
	check "process $pid" said "^install: process $pid of ? (uid 1000) has /run/trueroot open"
	check "process $pid ended too early" kill "$pid"
done
check "$(wc -l <"$T/looked-up") look-ups" [ "$(wc -l <"$T/looked-up")" = 1 ]
end

begin an_upgrade_that_stops_says_if_no_daemon_runs
old_install
"$SLEEP" 60 <"$R/run/trueroot" &
pid=$!
until_open "$pid" "$R/run/trueroot"
run v2 install.sh
check "exit $rc" rc_is 2
check "said so of one that runs" [ -z "$(grep 'no daemon' "$T/err")" ]
rm "$T/active"
run v2 install.sh
upgrade_refused '^install: no daemon is running, so this host is not protected.*systemctl start trueroot.service'
check "process $pid ended too early" kill "$pid"
end

# The version that a killed run left has not passed the check, and it stays.
begin an_upgrade_that_stops_says_if_what_is_installed_was_never_checked
old_install
"$SLEEP" 60 <"$R/run/trueroot" &
pid=$!
until_open "$pid" "$R/run/trueroot"
run v2 install.sh
check "exit $rc" rc_is 2
check "said so of one that was checked" [ -z "$(grep 'did not finish' "$T/err")" ]
touch "$R/var/lib/trueroot-install/pending"
snapshot >"$T/before"
run v2 install.sh
upgrade_refused '^install: an earlier install did not finish.*has not passed the check'
check "process $pid ended too early" kill "$pid"
end

# As when memory runs out.
for c in find find-later xargs stat; do
	begin "an_upgrade_stops_if_the_search_is_cut_short_$c"
	old_install
	export KILLED=$c
	run v2 install.sh
	unset KILLED
	upgrade_refused '^install: /proc does not say.*so nothing was installed'
	end
done

# Until the next start of the host, which empties /run.
begin an_upgrade_from_open_directories_says_to_restart_the_host_once
old_install
"$SLEEP" 60 <"$R/run/trueroot" &
pid=$!
until_open "$pid" "$R/run/trueroot"
run v2 install.sh
check "exit $rc with it open" rc_is 2
check "process $pid ended too early" kill "$pid"
wait "$pid" 2>/dev/null || :
for i in 1 2; do
	run v2 install.sh
	check "exit $rc, run $i" rc_is 0
	check "message, run $i" said 'install: .*[Rr]estart the host once'
done
rm "$R/run/trueroot-install.lock"
run v2 install.sh
check "exit $rc after a restart" rc_is 0
check "message after a restart" [ -z "$(grep -i 'restart the host' "$T/err")" ]
end

# Whoever can open the lock can take it.
begin only_root_can_open_the_lock
new_root
run v1 install.sh
check "exit $rc" rc_is 0
check "mode of a new one" mode_is /run/trueroot-install.lock 600
chmod 0644 "$R/run/trueroot-install.lock"
run v2 install.sh
check "exit $rc" rc_is 0
check "mode of an old one" mode_is /run/trueroot-install.lock 600
end

fi
if in_part 3; then
# Both scripts name the units one by one; a new unit file must reach them.
begin scripts_name_every_packaged_unit
: >"$T/err"
shipped=$(cd "$HERE/systemd" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | xargs)
for s in install.sh uninstall.sh; do
	named=$(sed -n 's/^UNITS="\(.*\)"$/\1/p' "$HERE/$s" | xargs -n1 | LC_ALL=C sort | xargs)
	check "$s names '$named', packaging/systemd has '$shipped'" [ "$named" = "$shipped" ]
done
# Those who copy them by hand need all of them too: systemd makes up a slice
# that has no file, and then none of the daemon's memory is kept.
for f in README.md docs/usage.md deploy/dogfood/setup.sh; do
	for u in $shipped; do check "$f: $u" grep -q "$u" "$HERE/../$f"; done
done
end

# The host's MALLOC_CONF is meant for other programs' jemalloc; with some
# values ours aborts at start.
begin units_drop_the_hosts_malloc_conf
for u in "$HERE"/systemd/*.service; do
	grep -q '^ExecStart=/usr/local/bin/trueroot ' "$u" || continue
	check "${u##*/}" grep -qx 'UnsetEnvironment=MALLOC_CONF' "$u"
done
end

# Not -1000: at MemoryMax= the kernel must still find something to kill.
# MemoryMin= holds only as far as the cgroup above grants it, so the slice has
# to name the same amount.
begin units_spare_the_daemon_when_memory_runs_out
u=$HERE/systemd/trueroot.service
check "${u##*/}" grep -qx 'OOMScoreAdjust=-999' "$u"
check slice grep -qx 'Slice=trueroot.slice' "$u"
min=$(sed -n 's/^MemoryMin=//p' "$u")
check "MemoryMin=$min" [ -n "$min" ]
check trueroot.slice grep -qx "MemoryMin=$min" "$HERE/systemd/trueroot.slice"
end

# systemd takes the last setting in the order of the files' names, whatever
# directory they are in: what `systemctl set-property` (50-MemoryMin.conf) and
# docs/usage.md (override.conf) write must come after ours.
begin the_hosts_own_setting_for_pid_1_wins
: >"$T/err"
ours=$(cd "$HERE/systemd" && find . -path './init.scope.d/*' -type f)
check "'$ours'" [ "$(printf '%s\n' "${ours##*/}" 50-MemoryMin.conf override.conf | LC_ALL=C sort | head -n 1)" = 10-trueroot.conf ]
check "more than one setting" [ "$(grep -v '^#' "$HERE/systemd/$ours" | xargs)" = "[Scope] MemoryMin=64M" ]
end

# The daemon reads the packs where the profile says.
begin packs_go_where_the_profile_looks
want=$(sed -n 's/^sigma_rules_dir = "\(.*\)"$/\1/p' "$HERE/profiles/server.toml")
got=$(sed -n 's/^SIGMA_DIR=[$]ROOT//p' "$HERE/install.sh")
check "install.sh has '$got', server.toml '$want'" [ "$got" = "${want:-none}" ]
end

begin pack_ships_every_profile_and_rule
diff -r "$HERE/profiles" "$T/v1/profiles" >"$T/err" 2>&1 || bad="; profiles differ"
diff -r "$SIGMA_SRC" "$T/v1/sigma" >>"$T/err" 2>&1 || bad="$bad; packs differ"
end

begin pack_is_complete_and_reproducible
sum=$(sha256sum "$T/out/v1.tar.gz")
sh "$HERE/pack.sh" "$T/v1.bin" v1 "$T/out" >"$T/err"
check "same inputs, different archive" [ "$sum" = "$(sha256sum "$T/out/v1.tar.gz")" ]
for f in trueroot install.sh uninstall.sh LICENSE-MIT LICENSE-GPL-2.0 NOTICE \
	THIRD-PARTY-LICENSES SHA256SUMS; do
	check "no $f" [ -f "$T/v1/$f" ]
done
end

# An archive without the licence texts must not be made. pack.sh takes the
# repository from its own path, so this one packs a copy of what it reads.
begin pack_refuses_missing_or_empty_licence_texts
mkdir -p "$T/repo/crates/trueroot/assets" "$T/repo/crates/trueroot-ebpf"
cp -R "$HERE" "$T/repo/packaging"
cp -R "$SIGMA_SRC" "$T/repo/crates/trueroot/assets/sigma"
cp "$HERE/../crates/trueroot-ebpf/LICENSE-GPL-2.0" "$T/repo/crates/trueroot-ebpf/"
cp "$HERE/../LICENSE-MIT" "$HERE/../NOTICE" "$T/repo/"
repack() { sh "$T/repo/packaging/pack.sh" "$T/v1.bin" v1 "$T/repo/out" >"$T/err" 2>&1; }
# shellcheck disable=SC2329 # check calls it
refused() { ! repack && [ ! -e "$T/repo/out/v1.tar.gz" ] && said THIRD-PARTY-LICENSES; }
check "packed without the file" refused
: >"$T/repo/THIRD-PARTY-LICENSES"
check "packed an empty file" refused
echo texts >"$T/repo/THIRD-PARTY-LICENSES"
check "refused a file with texts" repack
end

new_root
begin fresh_install
run v1 install.sh
check "exit $rc" rc_is 0
check binary installed_is v1
check units units_are_shipped
check "wrote a config" absent /etc/trueroot/config.toml
check packs packs_are v1
check enable called "enable trueroot.service trueroot-watchdog.timer"
check restart called "restart trueroot.service trueroot-watchdog.timer"
check leftovers no_leftovers
end

begin rerun_changes_nothing
snapshot >"$T/before"
: >"$T/systemctl.log"
run v1 install.sh
snapshot >"$T/after"
check "exit $rc" rc_is 0
check "files changed" cmp -s "$T/before" "$T/after"
check "restarted the daemon" [ -z "$(grep '^restart' "$T/systemctl.log")" ]
end

begin rerun_with_a_higher_tier_reports_and_keeps
run v1 install.sh --expect-tier T2
snapshot >"$T/after"
check "exit $rc" rc_is 1
check "files changed" cmp -s "$T/before" "$T/after"
end

begin upgrade_keeps_the_previous_binary_and_the_config
echo 'retention_days = 7' >"$R/etc/trueroot/config.toml"
run v2 install.sh --config "$T/given.toml"
check "exit $rc" rc_is 0
check binary installed_is v2
check previous cmp -s "$T/v1/trueroot" "$R/var/lib/trueroot-install/previous/trueroot"
check "config overwritten" grep -qx 'retention_days = 7' "$R/etc/trueroot/config.toml"
check "did not say so" said 'keeping the existing /etc/trueroot/config.toml'
check leftovers no_leftovers
end

begin failed_upgrade_rolls_back
echo '# older unit' >"$R/etc/systemd/system/trueroot.service"
rm -f "$R/etc/systemd/system/trueroot.slice" # 0.1.0-rc.4 has none
rm -rf "${R:?}$SCOPE_DIR"                 # nor has 0.1.0-rc.5 this
run bad install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
check unit grep -qx '# older unit' "$R/etc/systemd/system/trueroot.service"
check slice absent /etc/systemd/system/trueroot.slice
check "PID 1's memory" absent "$SCOPE_DIR"
check config present /etc/trueroot/config.toml
check "not running" [ -e "$T/active" ]
check leftovers no_leftovers
end

begin failed_upgrade_puts_back_what_was_set_for_pid_1
mkdir -p "$R$SCOPE_DIR"
echo '# older' >"$R$SCOPE_DIR/10-trueroot.conf"
echo '# the host' >"$R$SCOPE_DIR/override.conf"
run bad install.sh
check "exit $rc" rc_is 1
check ours grep -qx '# older' "$R$SCOPE_DIR/10-trueroot.conf"
check "the host's" grep -qx '# the host' "$R$SCOPE_DIR/override.conf"
rm "$R$SCOPE_DIR/10-trueroot.conf"
run bad install.sh
check "without ours: exit $rc" rc_is 1
check "without ours: ours" absent "$SCOPE_DIR/10-trueroot.conf"
check "without ours: the host's" grep -qx '# the host' "$R$SCOPE_DIR/override.conf"
check leftovers no_leftovers
end

begin crash_loop_rolls_back
run crashes install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
end

# apart: the seconds between the last two starts, that of a new version and
# that of the one put back in its place.
apart() { tail -n 2 "$T/starts" | xargs | awk '{ print $2 - $1 }'; }
# since_start: the seconds from the last start to the end of the run.
since_start() { echo $(($(wc -l <"$T/clock") - $(tail -n 1 "$T/starts"))); }

# In 30 s without a heartbeat enforcement ends, and the version put back needs
# some of them for its own start.
begin a_version_that_never_starts_is_put_back_in_time
run never install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
check message said '^install: trueroot 3.1.0 is not healthy at T1 (60 s to come up, or 10 s if it crashes in an upgrade,'
check "back after $(apart) s" [ "$(apart)" -le 12 ]
end

# What it shows of the failed version comes before that. `timeout` does not
# know the clock of these tests, so this takes 6 s, and 8 s for the deaf ones.
for kind in slow deaf; do
	begin "a_${kind}_status_or_journal_does_not_delay_the_rollback"
	rm -f "$T/shown" "$T/journal"
	export SLOW_LOOK="$SLEEP 6"
	[ "$kind" = slow ] || export DEAF_LOOK=1
	run never install.sh
	unset SLOW_LOOK DEAF_LOOK
	check "exit $rc" rc_is 1
	check binary installed_is v2
	for f in shown journal; do
		check "$f: $(cat "$T/$f")" [ "$(cat "$T/$f")" = asked ]
	done
	end
done

# It has removed the programs of the version before, and does not load its own
# later. What it said is shown once the previous version is healthy.
begin a_version_that_runs_at_tier_tx_is_put_back_at_once
run blind install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
check message said '^install: trueroot 3.2.0 is not accepted: it runs without its programs (tier Tx)'
check "back after $(apart) s" [ "$(apart)" -le 2 ]
check status said '"tier": "Tx"'
check "whose status it is" titled 3.2.0
check "$(grep '^journal' "$T/err")" said "^journal, 1[0-9] s after the start of trueroot 2.0.0: _SYSTEMD_INVOCATION_ID=run$(($(wc -l <"$T/starts") - 1)) "
end

# The first look is at second 0, so its twentieth, the last one before it
# crashes, is at second 19.
begin a_version_that_crashes_after_a_slow_start_is_put_back_at_once
run slowcrash install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
check "back after $(apart) s" [ "$(apart)" -ge 19 ]
check "back after $(apart) s" [ "$(apart)" -le 21 ]
end

# A busy host loads the programs for that long, and systemd does not always
# answer.
cp -r "$R" "$T/before-slow"
for a in slow slowonce; do
	begin "a_version_that_comes_up_in_time_is_kept_$a"
	run "$a" install.sh
	check "exit $rc" rc_is 0
	check binary installed_is "$a"
	end
	rm -rf "${R:?}"
	cp -r "$T/before-slow" "$R"
done

# There is no other version to go back to.
begin a_previous_version_has_all_the_time_to_come_up_again
cp "$T/slowold/trueroot" "$R/usr/local/bin/trueroot"
run never install.sh
check "exit $rc" rc_is 1
check binary installed_is slowold
check message said '^install: the previous version is back and healthy: trueroot 0.9.2'
check "it did not crash" [ -e "$T/crashed" ]
end

# Such as after an update of the kernel.
begin a_host_at_tier_tx_gets_only_a_version_that_does_better
cp "$T/oldbad/trueroot" "$R/usr/local/bin/trueroot"
run blind install.sh
check "exit $rc" rc_is 3
check binary installed_is oldbad
check "it had $(since_start) s" [ "$(since_start)" -ge 60 ]
run v2 install.sh
check "then exit $rc" rc_is 0
check "then binary" installed_is v2
end
rm -rf "${R:?}"
mv "$T/before-slow" "$R"

# Crashed while unhealthy, and healthy again after systemd's restart.
begin crash_behind_a_blip_rolls_back
run blipcrash install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
end

begin lasting_unhealthiness_rolls_back
run fades install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
end

# Such as a feed whose disk stalls for 2 s.
begin short_unhealthiness_keeps_the_new_version
cp -r "$R" "$T/before-blips"
run blips install.sh
check "exit $rc" rc_is 0
check binary installed_is blips
# As it was, for the tests below.
rm -rf "${R:?}"
mv "$T/before-blips" "$R"
end

# Killed after the new binary went in: the next run must not take the
# unverified binary for the one to go back to.
begin interrupted_upgrade_keeps_its_backup
cp "$T/crashes/trueroot" "$R/usr/local/bin/trueroot"
rm -rf "${R:?}/var/lib/trueroot-install/previous"
mkdir "$R/var/lib/trueroot-install/previous"
cp "$T/v2/trueroot" "$R/var/lib/trueroot-install/previous/trueroot"
touch "$R/var/lib/trueroot-install/pending"
run bad install.sh
check "exit $rc" rc_is 1
check binary installed_is v2
check leftovers no_leftovers
end

begin unhealthy_previous_version_exits_3
run bad install.sh --expect-tier T2
check "exit $rc" rc_is 3
check binary installed_is v2
check "no hint about the user's rules" said 'trueroot sigma check /etc/trueroot/sigma'
check "no word of the reboot" said_to_reboot
end

begin ctrl_c_after_the_verdict_changes_nothing
export CTRL_C_ON="$R/var/lib/trueroot-install/new-config.toml"
rc=0
env --default-signal=INT sh "$T/v2/install.sh" >"$T/err" 2>&1 || rc=$?
unset CTRL_C_ON
check "exit $rc" rc_is 0
end

# No version waits to be put back.
new_root
begin a_first_install_that_crashes_once_has_all_the_time_to_come_up
run slowfirst install.sh
check "exit $rc" rc_is 0
check binary installed_is slowfirst
end

new_root
begin failed_first_install_is_removed
mkdir -p "$R/etc/default/grub.d" "$R/var/lib/trueroot"
echo lsm >"$R/etc/default/grub.d/99-trueroot-lsm.cfg"
echo event >"$R/var/lib/trueroot/store"
run blind install.sh --config "$T/given.toml"
check "exit $rc" rc_is 1
check "it had $(since_start) s" [ "$(since_start)" -ge 60 ]
check binary absent /usr/local/bin/trueroot
for u in $UNITS; do check "$u" absent "/etc/systemd/system/$u"; done
check "PID 1's memory" absent "$SCOPE_DIR"
check config absent /etc/trueroot/config.toml
check state absent /var/lib/trueroot-install
check "event data" present /var/lib/trueroot/store
check "boot parameter" present /etc/default/grub.d/99-trueroot-lsm.cfg
check running [ ! -e "$T/active" ]
check others others_kept
end

# The server profile and the Sigma packs it needs, from an archive that was
# unpacked with other modes.
cp -r "$T/v1" "$T/loose"
chmod -R g+w,o= "$T/loose"
for mask in 022 002 077; do
	new_root
	begin "server_profile_on_a_fresh_host_umask_$mask"
	rmdir "$R/etc/trueroot" 2>/dev/null || :
	old=$(umask)
	umask "$mask"
	run loose install.sh --config "$T/loose/profiles/server.toml"
	umask "$old"
	check "exit $rc" rc_is 0
	check config cmp -s "$HERE/profiles/server.toml" "$R/etc/trueroot/config.toml"
	check packs packs_are v1
	check leftovers no_leftovers
	end
done

begin upgrade_drops_a_rule_and_keeps_the_users
add_user_rules
run fewer install.sh
check "exit $rc" rc_is 0
check packs packs_are fewer
check "a dropped rule is left" absent /etc/trueroot/sigma/linux/miner.yml
check "a dropped pack is left" absent /etc/trueroot/sigma/web
check "the user's rules" user_rules_kept
check "no backup" present /var/lib/trueroot-install/previous/sigma/linux/miner.yml
check leftovers no_leftovers
end

begin a_changed_rule_alone_is_an_upgrade
: >"$T/systemctl.log"
run edited install.sh
check "exit $rc" rc_is 0
check packs packs_are edited
check restart called "restart trueroot.service trueroot-watchdog.timer"
end

begin a_rule_with_wrong_modes_is_put_right
check "no rule" chmod 0666 "$R/etc/trueroot/sigma/linux/log_wipe.yml"
run edited install.sh
check "exit $rc" rc_is 0
check packs packs_are edited
end

new_root
run v1 install.sh --config "$T/v1/profiles/server.toml"
add_user_rules
snapshot /etc >"$T/before"
fi
# rolled_back: /etc is as it was, and v1 runs.
rolled_back() {
	check "exit $rc" rc_is 1
	snapshot /etc >"$T/after"
	check "files changed" cmp -s "$T/before" "$T/after"
	check packs packs_are v1
	check binary installed_is v1
	check "not running" [ -e "$T/active" ]
	check leftovers no_leftovers
	end
}
if in_part 3; then
begin a_rule_that_does_not_load_rolls_the_packs_back
run badrule install.sh
rolled_back

begin a_full_etc_keeps_the_packs
export FULL="$R/etc/trueroot/"
run badrule install.sh
unset FULL
rolled_back

begin a_full_var_keeps_the_packs
export FULL="$R/var/lib/trueroot-install/"
run badrule install.sh
unset FULL
check "exit $rc" rc_is 2
rc=1
rolled_back

# Killed in the gate, then run from another archive, which does not know the
# pack that the first one added.
begin rerun_after_a_kill_puts_the_packs_back
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/badrule/install.sh" >"$T/err" 2>&1 || :
check "the kill did not leave the new packs" present /etc/trueroot/sigma/extra
run bad install.sh
rolled_back

new_root
begin failed_first_install_removes_its_packs
run bad install.sh --config "$T/v1/profiles/server.toml"
check "exit $rc" rc_is 1
check binary absent /usr/local/bin/trueroot
check packs absent /etc/trueroot/sigma
end

begin failed_first_install_puts_the_users_packs_back
add_user_rules
mkdir -p "$R/etc/trueroot/sigma/linux"
echo 'title: by hand' >"$R/etc/trueroot/sigma/linux/old.yml"
run bad install.sh
check "exit $rc" rc_is 1
check "the user's rules" user_rules_kept
check "the pack from before" grep -qx 'title: by hand' "$R/etc/trueroot/sigma/linux/old.yml"
check "a shipped rule is left" absent /etc/trueroot/sigma/linux/miner.yml
check "a shipped pack is left" absent /etc/trueroot/sigma/web
check "a second copy is left" absent "$REPLACED"
end

# A pack of the user's with a shipped name: its only copy must outlive the
# backup, which the next upgrade and an uninstall delete.
new_root
begin a_users_pack_with_a_shipped_name_is_set_aside
own_pack linux 'by hand'
run v1 install.sh --config "$T/v1/profiles/server.toml"
check "exit $rc" rc_is 0
check packs packs_are v1
check "not set aside" set_aside_is linux 'by hand'
check "did not say where" said "$REPLACED/linux"
check leftovers no_leftovers
run edited install.sh
check "upgrade: exit $rc" rc_is 0
check "upgrade: packs" packs_are edited
check "upgrade: lost" set_aside_is linux 'by hand'
check "upgrade: a shipped pack was set aside" absent "$REPLACED/linux.1"
end

begin a_pack_set_aside_earlier_is_not_overwritten
own_pack extra 'second'
mkdir -p "$R$REPLACED/extra"
echo 'title: first' >"$R$REPLACED/extra/own.yml"
cp -r "$T/v2" "$T/added"
cp -r "$T/v2/sigma/web" "$T/added/sigma/extra"
reseal added
run added install.sh
check "exit $rc" rc_is 0
check packs packs_are added
check first set_aside_is extra first
check second set_aside_is extra.1 second
end

begin a_rollback_leaves_no_second_copy_of_a_pack
own_pack web2 mine
cp -r "$T/bad" "$T/badadded"
cp -r "$T/v2/sigma/web" "$T/badadded/sigma/web2"
reseal badadded
snapshot /etc >"$T/before"
run badadded install.sh
snapshot /etc >"$T/after"
check "exit $rc" rc_is 1
check "files changed" cmp -s "$T/before" "$T/after"
end

begin uninstall_keeps_the_packs_set_aside
run v1 uninstall.sh
check "exit $rc" rc_is 0
check linux set_aside_is linux 'by hand'
check extra set_aside_is extra.1 second
end

# The next archive drops a pack that was installed before the uninstall.
new_root
begin install_after_an_uninstall_knows_its_packs
run v1 install.sh
run v1 uninstall.sh
run fewer install.sh
check "exit $rc" rc_is 0
check packs packs_are fewer
check "a dropped pack is left" absent /etc/trueroot/sigma/web
check "a shipped pack was set aside" absent "$REPLACED"
end

# killed_upgrade <env assignment>: installs v1 beside the user's pack
# `extra`, kills the upgrade to badrule, which has a pack of that name, and
# runs v1, which has none.
killed_upgrade() {
	run v1 install.sh
	own_pack extra mine
	rm -f "$T/signalled"
	sh -c 'env "$1" sh "$2"' sh "$1" "$T/badrule/install.sh" >"$T/err" 2>&1 || :
	check "it was not killed" present /var/lib/trueroot-install/pending
	run v1 install.sh
	check "exit $rc" rc_is 0
	check packs packs_are v1
	check leftovers no_leftovers
}
new_root
begin a_kill_before_a_pack_is_replaced_leaves_it
killed_upgrade "KILL_ON=$R/etc/trueroot/.trueroot-install.new"
check "the user's pack is gone" grep -qx 'title: mine' "$R/etc/trueroot/sigma/extra/own.yml"
end

new_root
begin a_kill_after_a_pack_is_replaced_brings_it_back
killed_upgrade SIGNAL=KILL
check "the user's pack is not in use" own_pack_is extra mine
end

# Ownership goes with the directory: a name alone is not enough.
new_root
begin a_pack_written_after_an_uninstall_is_the_users
run v1 install.sh
run v1 uninstall.sh
rm -rf "${R:?}/etc/trueroot/sigma"
own_pack linux 'by hand'
run v2 install.sh
check "exit $rc" rc_is 0
check packs packs_are v2
check "did not say where" said "$REPLACED/linux"
run edited install.sh
check "upgrade: exit $rc" rc_is 0
check "the user's pack is gone" set_aside_is linux 'by hand'
end

new_root
begin a_pack_put_in_place_of_a_shipped_one_is_the_users
run v1 install.sh
rm -rf "${R:?}/etc/trueroot/sigma/web" "${R:?}/etc/trueroot/sigma/linux"
own_pack web mine
# A copy of a shipped pack says the name of that one.
cp -R "$R/etc/trueroot/sigma/agent" "$R/etc/trueroot/sigma/linux"
echo 'title: mine too' >"$R/etc/trueroot/sigma/linux/own.yml"
cp -R "$R/etc/trueroot/sigma/agent" "$R/etc/trueroot/sigma/agent2"
run fewer install.sh
check "exit $rc" rc_is 0
check packs packs_are fewer
check "a pack the archive has not" own_pack_is web mine
check "a copy under a shipped name" set_aside_is linux 'mine too'
check "a copy under another name" present /etc/trueroot/sigma/agent2/ruleset.toml
end

# A mark that is a link is not one this script made.
new_root
begin a_pack_whose_mark_is_a_symlink_is_the_users
own_pack linux mine
echo linux >"$T/linux.mark"
ln -s "$T/linux.mark" "$R/etc/trueroot/sigma/linux/$MARK"
run v1 install.sh
check "exit $rc" rc_is 0
check packs packs_are v1
check "not set aside" set_aside_is linux mine
end

fi
if in_part 4; then
new_root
begin an_edited_shipped_pack_is_replaced_with_a_message
run v1 install.sh
run edited install.sh
check "upgrade: exit $rc" rc_is 0
check "said so of a pack nobody edited" [ -z "$(grep 'edited shipped pack' "$T/err")" ]
own_pack linux mine
echo '# mine' >>"$R/etc/trueroot/sigma/agent/ruleset.toml"
run v1 install.sh
check "exit $rc" rc_is 0
check packs packs_are v1
check "an added rule: did not say so" said 'edited shipped pack /etc/trueroot/sigma/linux$'
check "a changed file: did not say so" said 'edited shipped pack /etc/trueroot/sigma/agent$'
check "one line each" [ "$(grep -c 'edited shipped pack' "$T/err")" -eq 2 ]
own_pack web mine
run fewer install.sh
check "dropped: exit $rc" rc_is 0
check "dropped: did not say so" said 'edited shipped pack /etc/trueroot/sigma/web$'
end

fi
# v2 with one more pack, `extra`, and another `linux`; bad with the same.
cp -r "$T/edited/sigma/linux" "$T/linux.edited"
for a in v2 bad; do
	cp -r "$T/$a" "$T/$a.extra"
	cp -r "$T/$a/sigma/web" "$T/$a.extra/sigma/extra"
	reseal "$a.extra"
	cp -r "$T/$a.extra" "$T/$a.both"
	rm -r "$T/$a.both/sigma/linux"
	cp -r "$T/linux.edited" "$T/$a.both/sigma/linux"
	reseal "$a.both"
done
# bad with another unit and one pack fewer.
cp -r "$T/bad" "$T/bad.unit"
echo '# newer unit' >>"$T/bad.unit/systemd/trueroot.service"
rm -r "$T/bad.unit/sigma/web"
reseal bad.unit
# little_space <archive>: installs it. From the health gate on there is no
# space for another copy of a pack.
little_space() {
	: >"$T/clock"
	export FULL="$R/etc/trueroot/.trueroot-install.new" FULL_AT=30
	run "$1" install.sh
	unset FULL FULL_AT
}

# beside_extra: v1 runs, and the user has a pack `extra`.
beside_extra() {
	new_root
	run v1 install.sh --config "$T/v1/profiles/server.toml"
	own_pack extra mine
}

if in_part 4; then
beside_extra
begin a_rollback_needs_no_space_for_the_users_pack
snapshot /etc >"$T/before"
little_space bad.extra
rolled_back

beside_extra
begin a_rollback_brings_back_a_pack_with_a_dangling_symlink
ln -s /nonexistent "$R/etc/trueroot/sigma/extra/link"
snapshot /etc >"$T/before"
run bad.extra install.sh
check link [ -L "$R/etc/trueroot/sigma/extra/link" ]
rolled_back

beside_extra
begin a_rollback_brings_back_a_pack_with_a_fifo
mkfifo "$R/etc/trueroot/sigma/extra/fifo"
snapshot /etc >"$T/before"
run bad.extra install.sh
check fifo [ -p "$R/etc/trueroot/sigma/extra/fifo" ]
rolled_back

# Nothing is set aside any more, so the copy in previous/ is all there is.
beside_extra
begin a_rollback_uses_the_copy_when_nothing_is_set_aside
ln -s /nonexistent "$R/etc/trueroot/sigma/extra/link"
snapshot /etc >"$T/before"
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/bad.extra/install.sh" >"$T/err" 2>&1 || :
check "it was not killed" present /var/lib/trueroot-install/pending
rm -rf "${R:?}$REPLACED"
run bad.extra install.sh
rolled_back

# Only names go in the record of what was moved; a path in it is not followed.
beside_extra
begin a_path_in_the_record_is_not_followed
mkdir "$R/etc/foo"
snapshot /etc >"$T/before"
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/bad.extra/install.sh" >"$T/err" 2>&1 || :
check "not set aside" set_aside_is extra mine
record=$R/var/lib/trueroot-install/set-aside
cp "$record" "$T/record"
printf '%s\n' '../../foo ../../bar' '../../foo bar' 'extra ../../bar' '.. bar' '. bar' 'extra ..' 'extra .' |
	cat - "$T/record" >"$record"
run bad.extra install.sh
check "did not say so" said 'not a pack name'
rolled_back

# beside_older: and an entry of the user's own already has the name that
# `extra` gets when it is set aside.
beside_older() {
	beside_extra
	mkdir -p "$R$REPLACED/extra"
	echo 'title: older' >"$R$REPLACED/extra/own.yml"
	snapshot /etc >"$T/before"
}
beside_older
begin a_rollback_leaves_an_older_pack_set_aside
little_space bad.extra
rolled_back

beside_older
begin a_rollback_after_a_kill_leaves_an_older_pack_set_aside
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/bad.extra/install.sh" >"$T/err" 2>&1 || :
check "the kill did not leave the new pack" present /etc/trueroot/sigma/extra/ruleset.toml
check "not set aside" set_aside_is extra.1 mine
run bad.extra install.sh
rolled_back

beside_older
begin a_rollback_does_not_take_an_older_pack_into_use
rm -r "${R:?}/etc/trueroot/sigma/extra"
snapshot /etc >"$T/before"
run bad.extra install.sh
rolled_back

# Something else fills the disk during the health gate, up to the last copy
# of a pack.
new_root
run v1 install.sh --config "$T/v1/profiles/server.toml"
snapshot /etc >"$T/before"
begin a_pack_does_not_take_the_space_of_a_unit_in_a_rollback
: >"$T/clock"
export LAST_SPACE="$R/etc/trueroot/.trueroot-install.new" FULL_AT=30
run bad.unit install.sh
unset LAST_SPACE FULL_AT
check "the disk did not fill" [ -e "$T/no-space" ]
rolled_back
rm -f "$T/no-space"

# Not even a unit fits: the previous binary must run all the same.
begin a_unit_that_cannot_be_put_back_does_not_keep_the_bad_version
: >"$T/clock"
: >"$T/systemctl.log"
export FULL="$R/etc/systemd/system/" FULL_AT=30
run bad.unit install.sh
unset FULL FULL_AT
check "exit $rc" rc_is 3
check binary installed_is v1
check packs packs_are v1
check "not restarted" [ "$(grep -c '^restart' "$T/systemctl.log")" -eq 2 ]
check "did not say so" said 'units could not all be put back'
check "no word of the reboot" said_to_reboot
check "no pending mark" present /var/lib/trueroot-install/pending
run bad.unit install.sh
check "second run: exit $rc" rc_is 1
check "second run: units" units_are_shipped
check "second run: leftovers" no_leftovers
end

# No space for the shipped packs of before either.
beside_extra
begin packs_that_cannot_be_put_back_do_not_keep_the_bad_version
little_space bad.both
check "exit $rc" rc_is 3
check binary installed_is v1
check units units_are_shipped
check "not running" [ -e "$T/active" ]
check "the user's pack" own_pack_is extra mine
check "did not say so" said 'Sigma packs could not all be put back'
check "no pending mark" present /var/lib/trueroot-install/pending
end

# As after the message of an exit 3: the copy in previous/ is taken and
# edited.
begin a_pack_copied_back_and_edited_after_exit_3_is_kept
rm -rf "${R:?}/etc/trueroot/sigma/extra"
cp -R "$R/var/lib/trueroot-install/previous/sigma/extra" "$R/etc/trueroot/sigma/extra"
echo 'title: edited' >"$R/etc/trueroot/sigma/extra/own.yml"
run v1 install.sh
check "exit $rc" rc_is 0
check packs packs_are v1
check "the user's pack" own_pack_is extra edited
check leftovers no_leftovers
end

fi
if in_part 5; then
# The backup is older than the pack: an upgrade ended in exit 3 before.
new_root
begin a_pack_newer_than_the_backup_comes_back
run v1 install.sh --config "$T/v1/profiles/server.toml"
own_pack mypack FAILS
run bad install.sh
check "exit $rc" rc_is 3
own_pack mypack fixed
own_pack extra mine
run bad.extra install.sh
check "second run: exit $rc" rc_is 1
check extra own_pack_is extra mine
check mypack own_pack_is mypack fixed
check "still set aside" absent "$REPLACED"
end

new_root
begin packs_that_cannot_be_put_back_do_not_keep_a_bad_first_install
run v1 install.sh
run v1 uninstall.sh
own_pack extra mine
little_space bad.both
check "exit $rc" rc_is 3
check binary absent /usr/local/bin/trueroot
check running [ ! -e "$T/active" ]
check "the user's pack" own_pack_is extra mine
end

new_root
begin an_empty_replaced_directory_is_not_mentioned
mkdir -p "$R$REPLACED"
run v1 install.sh
check "exit $rc" rc_is 0
check "said packs are there" [ -z "$(grep 'packs of yours' "$T/err")" ]
end

# Names next to the installed files that a person, or another tool, may use for
# a copy. No run may touch them.
NEIGHBOURS="/etc/trueroot/sigma.old /etc/trueroot/sigma.new /etc/trueroot/config.toml.new
/etc/trueroot/config.toml.old /usr/local/bin/trueroot.new /etc/systemd/system/trueroot.service.new
/etc/systemd/system/trueroot-mine.service.new $SCOPE_DIR/override.conf
$SCOPE_DIR/10-trueroot.conf.new"
beside_neighbours() {
	new_root
	run v1 install.sh --config "$T/v1/profiles/server.toml"
	for p in $NEIGHBOURS; do
		case $p in
		*/sigma.*) mkdir -p "$R$p/mypack" && echo "$p" >"$R$p/mypack/rule.yml" ;;
		*) echo "$p" >"$R$p" ;;
		esac
	done
	snapshot >"$T/neighbours"
}
neighbours_kept() {
	for p in $NEIGHBOURS; do
		f=$R$p
		[ ! -d "$f" ] || f=$f/mypack/rule.yml
		check "$p is gone" grep -qsx "$p" "$f"
	done
}
beside_neighbours
begin an_upgrade_keeps_the_users_neighbours
run edited install.sh
check "exit $rc" rc_is 0
check packs packs_are edited
neighbours_kept
end

begin a_rerun_keeps_the_users_neighbours
run edited install.sh
check "exit $rc" rc_is 0
neighbours_kept
end

beside_neighbours
begin a_refused_run_keeps_the_users_neighbours
run alien install.sh
check "exit $rc" rc_is 2
neighbours_kept
snapshot >"$T/after"
check "files changed" cmp -s "$T/neighbours" "$T/after"
end

beside_neighbours
begin a_rollback_keeps_the_users_neighbours
run bad.both install.sh
check "exit $rc" rc_is 1
check binary installed_is v1
check packs packs_are v1
neighbours_kept
end

beside_neighbours
begin an_uninstall_keeps_the_users_neighbours
run v1 uninstall.sh
check "exit $rc" rc_is 0
neighbours_kept
end

# A kill during a copy can leave a directory where the next run needs a file.
beside_neighbours
begin a_run_recovers_from_its_own_leftovers
for p in /etc/trueroot /usr/local/bin /etc/systemd/system "$SCOPE_DIR" /var/lib/trueroot-install; do
	mkdir -p "$R$p/.trueroot-install.new/linux"
	echo half >"$R$p/.trueroot-install.new/linux/rule.yml"
done
mkdir -p "$R/etc/trueroot/.trueroot-install.old/linux"
rm "$R/etc/trueroot/config.toml"
run edited install.sh --config "$T/given.toml"
check "exit $rc" rc_is 0
check binary installed_is edited
check units units_are_shipped
check packs packs_are edited
check config cmp -s "$T/given.toml" "$R/etc/trueroot/config.toml"
check "a leftover" [ -z "$(find "$R" -name '.trueroot-install*')" ]
neighbours_kept
end

# An empty sigma.replaced/ goes in a rollback only if that change made it.
beside_extra
begin a_users_empty_replaced_directory_is_kept
mkdir "$R$REPLACED"
snapshot /etc >"$T/before"
run bad.extra install.sh
rolled_back

begin a_good_run_keeps_the_users_empty_replaced_directory
run edited install.sh
check "exit $rc" rc_is 0
check "it is gone" present "$REPLACED"
end

# interrupted <test> <signal> <archive>: installs <archive> over v1 and
# signals the installer during the health gate. `env` undoes a SIGINT that is
# ignored because the tests run in the background.
interrupted() {
	begin "$1"
	new_root
	run v1 install.sh
	rm -f "$T/signalled"
	export SIGNAL="$2"
	rc=0
	env --default-signal=INT,TERM,HUP sh "$T/$3/install.sh" >"$T/err" 2>&1 || rc=$?
	unset SIGNAL
	check "no signal was sent" [ -e "$T/signalled" ]
	check leftovers no_leftovers
	check "not running" [ -e "$T/active" ]
}
for sig in INT TERM; do
	interrupted "sig${sig}_during_the_gate_rolls_back" "$sig" v2
	check "exit $rc" rc_is 1
	check binary installed_is v1
	check "did not say so" said 'interrupted'
	end
done
# A dropped SSH session: nobody is left to run it again, so it goes on to a
# verdict and leaves that in the system log.
interrupted hangup_does_not_stop_a_good_upgrade HUP v2
check "exit $rc" rc_is 0
check binary installed_is v2
check "not in the system log" grep -q 'is healthy' "$T/syslog"
end
interrupted hangup_does_not_stop_a_rollback HUP bad
check "exit $rc" rc_is 1
check binary installed_is v1
check "not in the system log" grep -q 'previous version is back' "$T/syslog"
check "the reboot is not in the system log" grep -q 'check the policy, then reboot' "$T/syslog"
end

fi
if in_part 6; then
new_root
run v1 install.sh
begin a_rollback_says_to_check_the_policy_and_reboot
run bad install.sh
check "exit $rc" rc_is 1
check "no word of the reboot" said_to_reboot
check "not after the verdict" [ "$(tail -n 1 "$T/err" | grep -c reboot)" -eq 1 ]
end

begin only_a_rollback_says_to_reboot
run v1 install.sh
check "same version: exit $rc" rc_is 0
check "same version" [ "$(grep -ci reboot "$T/err")" -eq 0 ]
run v2 install.sh
check "upgrade: exit $rc" rc_is 0
check "upgrade" [ "$(grep -ci reboot "$T/err")" -eq 0 ]
new_root
run bad install.sh
check "first install: exit $rc" rc_is 1
check "first install" [ "$(grep -ci reboot "$T/err")" -eq 0 ]
end

new_root
run v1 install.sh
begin rollback_survives_a_dead_terminal
rc=0
sh "$T/bad/install.sh" >/dev/full 2>&1 || rc=$?
check "exit $rc" rc_is 1
check binary installed_is v1
check leftovers no_leftovers
end

begin rerun_after_a_kill_undoes_a_bad_upgrade
# SIGKILL in the gate: the new version is in place, nothing cleaned up.
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/bad/install.sh" >"$T/err" 2>&1 || :
check "the kill did not leave the new version" installed_is bad
check "no pending mark" present /var/lib/trueroot-install/pending
run bad install.sh
check "exit $rc" rc_is 1
check binary installed_is v1
check leftovers no_leftovers
end

begin a_hanging_status_does_not_stretch_the_gate
: >"$T/clock"
run hangs install.sh
check "exit $rc" rc_is 1
check binary installed_is v1
spent=$(wc -l <"$T/clock")
check "took $spent s" [ "$spent" -lt 100 ]
end

begin a_second_installer_is_refused
flock "$R/run/trueroot-install.lock" sh "$T/v2/install.sh" >"$T/err" 2>&1 && rc=0 || rc=$?
check "exit $rc" rc_is 2
check binary installed_is v1
check "did not say so" said 'another install'
end

# Full disks. Each leaves what was there, or nothing, never an empty file.
new_root
begin full_etc_leaves_no_empty_config
export FULL="$R/etc/trueroot/"
run v1 install.sh --config "$T/given.toml"
unset FULL
check "exit $rc" rc_is 1
check "left a config" absent /etc/trueroot/config.toml
check binary absent /usr/local/bin/trueroot
run v1 install.sh --config "$T/given.toml"
check "second run: exit $rc" rc_is 0
check "second run: config" cmp -s "$T/given.toml" "$R/etc/trueroot/config.toml"
check leftovers no_leftovers
end

begin full_var_changes_nothing
export FULL="$R/var/lib/trueroot-install/"
: >"$T/systemctl.log"
run v2 install.sh
check "exit $rc" rc_is 2
check binary installed_is v1
check "called systemctl" [ ! -s "$T/systemctl.log" ]
check "an empty uninstaller" cmp -s "$T/v1/uninstall.sh" "$R/var/lib/trueroot-install/uninstall.sh"
check "pending" absent /var/lib/trueroot-install/pending
unset FULL
end

begin full_unit_dir_keeps_the_units
echo '# older unit' >"$R/etc/systemd/system/trueroot.service"
export FULL="$R/etc/systemd/system/"
run v2 install.sh
unset FULL
check "exit $rc" rc_is 1
check binary installed_is v1
check unit grep -qx '# older unit' "$R/etc/systemd/system/trueroot.service"
check "not running" [ -e "$T/active" ]
end

begin a_rollback_on_a_full_disk_can_be_repeated
: >"$T/clock"
export FULL="$R/usr/local/bin/" FULL_AT=30
run bad install.sh
unset FULL FULL_AT
check "exit $rc" rc_is 3
check "wrong cause" said 'could not be put back'
check "an empty binary" installed_is bad
run bad install.sh
check "second run: exit $rc" rc_is 1
check "second run: binary" installed_is v1
check leftovers no_leftovers
end

# It answers after 10 s, so the disk is full only once it has been installed.
begin a_version_at_tier_tx_that_stays_on_a_full_disk_says_why
: >"$T/clock"
export FULL="$R/usr/local/bin/" FULL_AT=5
run blindslow install.sh
unset FULL FULL_AT
check "exit $rc" rc_is 3
check binary installed_is blindslow
check "wrong cause" said 'could not be put back'
check status said '"tier": "Tx"'
check "whose status it is" titled 3.3.0
check "$(grep '^journal' "$T/err")" said "start of trueroot 3.3.0: _SYSTEMD_INVOCATION_ID=run$(wc -l <"$T/starts") "
run bad install.sh
check "second run: exit $rc" rc_is 1
check "second run: binary" installed_is v1
check leftovers no_leftovers
end

new_root
begin config_is_installed_when_there_is_none
run v1 install.sh --config "$T/given.toml"
check "exit $rc" rc_is 0
check config cmp -s "$T/given.toml" "$R/etc/trueroot/config.toml"
end

# refused <test> <archive> <message> [args]: exit 2 and no file changed.
refused() {
	begin "$1"
	arc=$2
	msg=$3
	shift 3
	snapshot >"$T/before"
	: >"$T/systemctl.log"
	run "$arc" install.sh "$@"
	snapshot >"$T/after"
	check "exit $rc" rc_is 2
	check "files changed" cmp -s "$T/before" "$T/after"
	check "called systemctl" [ ! -s "$T/systemctl.log" ]
	check "no '$msg'" said "$msg"
	end
}
new_root
run v1 install.sh
cp -r "$T/v2" "$T/flipped"
echo '# one more line' >>"$T/flipped/trueroot"
refused bad_checksum_changes_nothing flipped 'checksum mismatch'
cp -r "$T/v2" "$T/unlisted"
grep -v '  ./trueroot$' "$T/v2/SHA256SUMS" >"$T/unlisted/SHA256SUMS"
refused unlisted_binary_changes_nothing unlisted 'does not list trueroot'
cp -r "$T/v2" "$T/unlistedrule"
echo 'title: planted' >"$T/unlistedrule/sigma/linux/planted.yml"
refused unlisted_rule_changes_nothing unlistedrule 'does not match the files in sigma'
# The top level belongs to the user's rules.
cp -r "$T/v2" "$T/flatrule"
echo 'title: flat' >"$T/flatrule/sigma/mine.yml"
reseal flatrule
refused rule_outside_a_pack_changes_nothing flatrule 'does not match the files in sigma'
# The daemon does not load a rule that is a symlink.
cp -r "$T/v2" "$T/linkedrule"
mv "$T/linkedrule/sigma/linux/miner.yml" "$T/miner.yml"
ln -s "$T/miner.yml" "$T/linkedrule/sigma/linux/miner.yml"
refused symlinked_rule_changes_nothing linkedrule 'not a regular file'
for d in sigma profiles; do
	cp -r "$T/v2" "$T/no$d"
	rm -r "$T/no$d/$d"
	reseal "no$d"
	refused "archive_without_${d}_changes_nothing" "no$d" "lists no files in $d"
done
cp -r "$T/v2" "$T/nosums"
rm "$T/nosums/SHA256SUMS"
refused missing_checksums_change_nothing nosums 'SHA256SUMS is missing'
refused binary_that_cannot_run_changes_nothing alien 'cannot run the binary'
refused missing_config_file_changes_nothing v2 'no config file' --config "$T/nope.toml"
mv "$R/etc/trueroot/sigma" "$R/srv"
ln -s "$R/srv" "$R/etc/trueroot/sigma"
refused symlinked_rules_dir_changes_nothing v2 'is not a directory'
export FAKE_UID=1000
refused not_root_changes_nothing v2 'run as root'
unset FAKE_UID

begin unknown_tier_is_a_usage_error
run v2 install.sh --expect-tier T9
check "exit $rc" rc_is 64
end

fi
if in_part 7; then
# The gate for a binary whose `status` has no --expect-tier.
new_root
begin json_gate_accepts_a_healthy_daemon
run old install.sh
check "exit $rc" rc_is 0
end
begin json_gate_applies_the_tier
run old install.sh --expect-tier T2
check "exit $rc" rc_is 1
end
begin json_gate_rejects_a_bad_upgrade
run oldbad install.sh
check "exit $rc" rc_is 1
check binary installed_is old
end
# json_gate_rejects <test> <sed script on the healthy status>
json_gate_rejects() {
	begin "$1"
	sed "$2" "$T/status.json" >"$T/sick.json"
	check "the edit changed nothing" [ -n "$(cmp "$T/status.json" "$T/sick.json" 2>&1)" ]
	export STATUS_JSON="$T/sick.json"
	run old install.sh
	unset STATUS_JSON
	check "exit $rc" rc_is 1
	end
}
json_gate_rejects json_gate_stale_heartbeat 's/412345678/45000000000/'
json_gate_rejects json_gate_no_heartbeat 's/412345678/null/'
json_gate_rejects json_gate_dead_pipeline 's/"alive": true/"alive": false/'
json_gate_rejects json_gate_closed_feed 's/"open": true/"open": false/'
json_gate_rejects json_gate_full_disk 's/"last_write_full": false/"last_write_full": true/'
json_gate_rejects json_gate_stopped_scanner 's/"scanner": null,/"scanner": {\n      "state": "failed"\n    },/'

# A rule file that somebody deleted or damaged is no reason to undo an upgrade.
for lost in missing damaged; do
	begin "${lost}_rule_files_do_not_undo_an_upgrade"
	new_root
	run v1 install.sh
	sed 's/"scanner": null,/"scanner": {\n      "rules_'$lost'": [\n        "gone"\n      ],\n      "state": "running"\n    },/' "$T/status.json" >"$T/gone.json"
	export STATUS_JSON="$T/gone.json"
	run v2 install.sh
	check "exit $rc" rc_is 0
	check binary installed_is v2
	check "did not say so" said 'without some imported rules'
	sed 's/"state": "running"/"state": "down"/' "$T/gone.json" >"$T/sick.json"
	export STATUS_JSON="$T/sick.json"
	run blocks install.sh
	unset STATUS_JSON
	check "accepted a scanner that is down: exit $rc" [ "$rc" != 0 ]
	end
done

# An upgrade must not take away what the host had: the tier that blocks, and a
# policy that compiles.
new_root
run blocks install.sh
begin an_upgrade_that_no_longer_blocks_rolls_back
run v2 install.sh
check "exit $rc" rc_is 1
check binary installed_is blocks
check "did not say why" said 'the host had T2'
check leftovers no_leftovers
end

begin an_upgrade_that_still_blocks_is_accepted
run blocks2 install.sh
check "exit $rc" rc_is 0
check binary installed_is blocks2
end

# The version that a kill left in place is not what the host had.
begin rerun_after_a_kill_knows_the_tier_from_before
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/v2/install.sh" >"$T/err" 2>&1 || :
check "the kill did not leave the new version" installed_is v2
run v2 install.sh
check "exit $rc" rc_is 1
check binary installed_is blocks2
check leftovers no_leftovers
end

begin a_lower_tier_can_be_asked_for
run v2 install.sh --expect-tier T1
check "exit $rc" rc_is 0
check binary installed_is v2
end

fi
if in_part 8; then
# A killed run of an older script left no record of the host. The version from
# before is still installed, so its daemon can say.
begin rerun_after_an_older_script_asks_the_daemon
new_root
run blocks install.sh
rm -f "$R/var/lib/trueroot-install/previous/before"
cp "$T/blocks/trueroot" "$R/var/lib/trueroot-install/previous/trueroot"
touch "$R/var/lib/trueroot-install/pending"
run v2 install.sh
check "exit $rc" rc_is 1
check binary installed_is blocks
end

# last_start <tier> <kernel> [state directory]: the record a start of the
# daemon leaves.
last_start() {
	mkdir -p "$R${3:-/var/lib/trueroot}"
	printf '{\n  "kernel_release": "%s",\n  "tier": "%s"\n}' "$2" "$1" \
		>"$R${3:-/var/lib/trueroot}/last-probe.json"
}
begin a_stopped_daemon_had_the_tier_of_its_last_start
last_start T2 "$(uname -r)"
rm "$T/active"
run v2 install.sh
check "exit $rc" rc_is 1
check binary installed_is blocks
check "did not say why" said 'the host had T2'
end

begin the_last_start_is_looked_up_where_the_config_says
echo 'state_dir = "/srv/trueroot" # "here"' >"$R/etc/trueroot/config.toml"
last_start T1 "$(uname -r)"
last_start T2 "$(uname -r)" /srv/trueroot
rm "$T/active"
run v2 install.sh
check "exit $rc" rc_is 1
rm "$R/etc/trueroot/config.toml"
end

begin a_last_start_that_proves_nothing_is_not_used
for why in kernel boot binary; do
	new_root
	run blocks install.sh
	last_start T2 "$(uname -r)"
	case $why in
	kernel) last_start T2 0.0.0 ;;
	boot) touch -d @1 "$R/var/lib/trueroot/last-probe.json" ;;
	binary) cp "$T/blocks2/trueroot" "$R/usr/local/bin/trueroot" ;;
	esac
	rm "$T/active"
	run v2 install.sh
	check "$why: exit $rc" rc_is 0
	check "$why: did not say so" said 'tier the host had is unknown'
done
end

# As a power loss can leave it.
begin a_record_that_was_cut_short_does_not_stop_the_rerun
for record in "" "T1 yes"; do
	new_root
	run v1 install.sh
	printf %s "$record" >"$R/var/lib/trueroot-install/previous/before"
	touch "$R/var/lib/trueroot-install/pending"
	run v2 install.sh
	check "'$record': exit $rc" rc_is 0
	check "'$record': binary" installed_is v2
done
end

# active <text>: the host's own policy.
active() {
	mkdir -p "$R/var/lib/trueroot/policy"
	echo "$1" >"$R/var/lib/trueroot/policy/active.toml"
}
begin an_upgrade_that_loses_the_policy_rolls_back
for own in "" own; do
	new_root
	run v1 install.sh
	[ -z "$own" ] || active "$own"
	run badpolicy install.sh
	check "'$own': exit $rc" rc_is 1
	check "'$own': binary" installed_is v1
	check "'$own': did not name the error" said 'policy error: active.toml: bad .*names'
	check "'$own': did not say why" said "it refuses the policy, which"
	check "'$own': leftovers" no_leftovers
done
end

begin rerun_after_a_kill_knows_the_policy_from_before
rm -f "$T/signalled"
SIGNAL=KILL sh -c 'sh "$1"' sh "$T/badpolicy/install.sh" >"$T/err" 2>&1 || :
check "the kill did not leave the new version" installed_is badpolicy
run badpolicy install.sh
check "exit $rc" rc_is 1
check binary installed_is v1
end

# The file has changed since the old daemon read it. With NO_FIELD, that is an
# older version, whose status says less.
begin a_policy_the_old_version_refuses_too_does_not_undo_an_upgrade
for old in v1 nofield; do
	new_root
	active own
	run "$old" install.sh
	active BROKEN
	run v2 install.sh
	check "$old: exit $rc" rc_is 0
	check "$old: binary" installed_is v2
	check "$old: did not name the error" said 'policy error: active.toml: bad .*names'
	check "$old: did not say whose it is" said 'refuses it too'
done
end

# A user can hold a directory that the policy names files in.
begin an_upgrade_does_not_wait_for_a_policy_check_that_does_not_end
old_install
active own
rm -f "$T/held"
export HELD="policy check"
run v2 install.sh
unset HELD
check "exit $rc" rc_is 0
check version installed_is v2
check "it did not go on without the check" kill -0 "$(cat "$T/held")"
kill "$(cat "$T/held")" || :
end

# `policy check` only compiles, so the old version seems to take it.
begin a_policy_that_does_not_fit_the_kernel_maps_does_not_undo_an_upgrade
for own in LARGE 'LARGE ROWS'; do
	new_root
	active own
	run v1 install.sh
	active "$own"
	run v2 install.sh
	check "'$own': exit $rc" rc_is 0
	check "'$own': binary" installed_is v2
	check "'$own': did not name the error" said 'policy error: active.toml: '
	check "'$own': did not say why it goes on" said 'does not fit the kernel maps'
done
end

# That one came with the new version, so going back helps.
begin a_shipped_policy_that_does_not_fit_undoes_the_upgrade
new_root
run v1 install.sh
run largeshipped install.sh
check "exit $rc" rc_is 1
check binary installed_is v1
end

begin a_shipped_policy_in_force_in_part_can_be_lost_too
for old in v1 nofield; do
	for part in SHARED LEFT_OUT; do
		new_root
		run "$old" install.sh
		echo "$part" >"$T/loaded"
		run badpolicy install.sh
		check "$old, $part: exit $rc" rc_is 1
		check "$old, $part: binary" installed_is "$old"
	done
done
end

begin a_policy_in_force_in_part_does_not_undo_an_upgrade
new_root
active own
run v1 install.sh
active SHARED
run v2 install.sh
check "exit $rc" rc_is 0
check binary installed_is v2
check "did not name the error" said 'policy error: .*excluded'
check "did not say that it is in force" said 'the policy is in force'
end

begin a_policy_the_old_version_cannot_check_is_said_to_be_unknown
new_root
active own
run v1 install.sh
CHECK_RC=70 run badpolicy install.sh
check "exit $rc" rc_is 0
check "did not name the error" said 'policy error: active.toml: bad .*names'
check "did not say so" said 'not known'
end

# It could be one that the old version refuses too, so going back may not help.
begin a_policy_check_that_ran_out_of_time_is_said_to_be_unknown
new_root
active own
run v1 install.sh
rm -f "$T/held"
export HELD="policy check"
run badpolicy install.sh
unset HELD
check "exit $rc" rc_is 0
check binary installed_is badpolicy
check "did not name the error" said 'policy error: active.toml: bad .*names'
check "did not say so" said 'not known'
check "the check had ended" kill -0 "$(cat "$T/held")"
kill "$(cat "$T/held")" || :
end

# A policy that was refused while the installed version ran.
begin installing_the_same_version_again_only_says_the_policy_error
new_root
run v1 install.sh
echo BROKEN >"$T/loaded"
run v1 install.sh
check "exit $rc" rc_is 0
check "did not name the error" said 'policy error: active.toml: bad .*names'
end

# There was no policy to lose, or the host's daemon could not load it either.
new_root
begin a_policy_error_on_a_first_install_is_said
run badpolicy install.sh
check "exit $rc" rc_is 0
check "did not name the error" said 'policy error: active.toml: bad .*names'
check "unknown tier on a first install" [ -z "$(grep 'is unknown' "$T/err")" ]
end

begin a_policy_error_from_before_the_upgrade_is_said
run badpolicy2 install.sh
check "exit $rc" rc_is 0
check binary installed_is badpolicy2
check "did not name the error" said 'policy error: active.toml: bad .*names'
end

begin a_status_that_cannot_be_read_is_not_no_error
new_root
run v1 install.sh
run mute install.sh
check "exit $rc" rc_is 1
check binary installed_is v1
check "did not say why" said 'status could not be read'
end

begin ctrl_c_while_the_status_is_read_rolls_back
rc=0
# shellcheck disable=SC2016 # expanded by the inner shell
env --default-signal=INT sh -c 'echo $$ >"$T/installer"; exec sh "$1"' sh "$T/ctrlc/install.sh" >"$T/err" 2>&1 || rc=$?
check "exit $rc" rc_is 1
check binary installed_is v1
check "did not say so" said 'interrupted'
end

# systemd goes on with the unit files it knows until it is told to read them again.
begin the_unit_files_are_read_before_every_start
new_root
run v1 install.sh
run v2 install.sh
run mute install.sh
check "exit $rc" rc_is 1
check "not put back" installed_is v2
starts=$(grep -c '^enable ' "$T/systemctl.log")
check "$starts starts, not 4: two installs, one that failed, the one put back" [ "$starts" -eq 4 ]
check "a start without daemon-reload right before it" \
	[ "$(grep -B1 '^enable ' "$T/systemctl.log" | grep -cx daemon-reload)" -eq "$starts" ]
end

# A host with data, pins and a symlinked log directory.
populate() {
	new_root
	run v1 install.sh --config "$T/given.toml"
	mkdir -p "$R/sys/fs/bpf/trueroot/links" "$R/sys/fs/bpf/other" "$R/run/trueroot" \
		"$R/var/lib/trueroot/store" "$R/etc/default/grub.d" "$R/srv/logs"
	touch "$R/sys/fs/bpf/trueroot/links/file_open" "$R/srv/logs/events"
	echo lsm >"$R/etc/default/grub.d/99-trueroot-lsm.cfg"
	ln -s "$R/srv/logs" "$R/var/log/trueroot"
}
program_gone() {
	absent /usr/local/bin/trueroot && absent /var/lib/trueroot-install &&
		absent /sys/fs/bpf/trueroot && absent /run/trueroot &&
		absent /etc/default/grub.d/99-trueroot-lsm.cfg || return 1
	for u in $UNITS; do absent "/etc/systemd/system/$u" || return 1; done
	absent "$SCOPE_DIR"
}

populate
begin uninstall_keeps_config_and_data
run v1 uninstall.sh
check "exit $rc" rc_is 0
check program program_gone
check config present /etc/trueroot/config.toml
check packs packs_are v1
check store present /var/lib/trueroot/store
check log present /var/log/trueroot/events
check others others_kept
check "others' pins" present /sys/fs/bpf/other
stop=$(grep -n 'disable --now trueroot.service' "$T/systemctl.log" | cut -d: -f1)
check "service not stopped" [ -n "$stop" ]
# systemd keeps an empty slice until somebody stops it.
slice=$(grep -n 'stop trueroot.slice' "$T/systemctl.log" | cut -d: -f1)
check "service stopped in line '$stop', its slice in '$slice'" [ "${slice:-0}" -gt "${stop:-0}" ]
end

begin uninstall_twice
run v1 uninstall.sh
check "exit $rc" rc_is 0
end

populate
begin uninstall_disables_only_what_was_enabled
run v1 uninstall.sh
check "exit $rc" rc_is 0
check "disabled a unit without [Install]" [ "$(grep -c 'no installation config' "$T/err")" -eq 0 ]
check "timer not disabled" called 'disable --now trueroot-watchdog.timer'
check "watchdog not stopped after its timer" \
	[ "$(grep -A1 'trueroot-watchdog.timer' "$T/systemctl.log" | tail -n 1)" = "stop trueroot-watchdog.service" ]
check program program_gone
end

for call in "disable --now trueroot-watchdog.timer" "stop trueroot-watchdog.service"; do
	populate
	begin "uninstall_shows_a_failed_${call%% *}"
	export REFUSED="$call"
	run v1 uninstall.sh
	unset REFUSED
	check "systemd's own message" said "^Failed to ${call%% *}: Access denied"
	check "no line of its own" said "^uninstall: systemctl $call failed"
	end
done

populate
begin purge_removes_config_and_data
# The copy install.sh leaves on the host, which deletes itself.
rc=0
sh "$R/var/lib/trueroot-install/uninstall.sh" --purge >"$T/err" 2>&1 || rc=$?
check "exit $rc" rc_is 0
check program program_gone
for p in /etc/trueroot /var/lib/trueroot /var/log/trueroot; do check "$p" absent "$p"; done
check "followed a symlink" present /srv/logs/events
check others others_kept
end

populate
begin uninstall_stops_if_the_daemon_will_not
export STUCK=1
run v1 uninstall.sh --purge
unset STUCK
check "exit $rc" rc_is 1
check binary present /usr/local/bin/trueroot
check pins present /sys/fs/bpf/trueroot/links/file_open
check config present /etc/trueroot/config.toml
check "it stopped the slice" [ -z "$(grep 'trueroot.slice' "$T/systemctl.log")" ]
end

populate
begin uninstall_stops_if_the_pins_stay
export BUSY="$R/sys/fs/bpf/trueroot"
run v1 uninstall.sh
unset BUSY
check "exit $rc" rc_is 1
check binary present /usr/local/bin/trueroot
check watchdog present /etc/systemd/system/trueroot-watchdog.timer
end

begin uninstall_survives_a_dead_terminal
rc=0
sh "$T/v1/uninstall.sh" >/dev/full 2>&1 || rc=$?
check "exit $rc" rc_is 0
check program program_gone
end

populate
# remove() is the only thing that deletes; call it with other paths.
begin uninstall_refuses_other_paths
sed -n '/^log()/p; /^remove() {$/,/^}$/p' "$HERE/uninstall.sh" >"$T/remove.sh"
for p in / /etc /var/lib /etc/trueroot/../passwd /var/lib/trueroot/ "" /etc/systemd/system/other.service \
	"$SCOPE_DIR" "$SCOPE_DIR/override.conf"; do
	rc=0
	# shellcheck disable=SC2016 # expanded by the inner shell
	ROOT="$R" PURGE=1 sh -c '. "$1"; remove "$2"' sh "$T/remove.sh" "$p" >"$T/err" 2>&1 || rc=$?
	check "'$p' exit $rc" rc_is 1
	check "'$p' not refused" said refusing
done
rc=0
# shellcheck disable=SC2016 # expanded by the inner shell
ROOT="$R" PURGE=0 sh -c '. "$1"; remove /etc/trueroot' sh "$T/remove.sh" >"$T/err" 2>&1 || rc=$?
check "/etc/trueroot without --purge" rc_is 1
check config present /etc/trueroot/config.toml
end
fi

[ "$fails" -eq 0 ]
