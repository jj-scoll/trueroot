#!/bin/sh
# Tests for setup.sh with a fake ssh on PATH: it logs each remote command
# and answers as a healthy Debian 12 box without la57 and nothing installed.
# usage: sh deploy/dogfood/test-setup.sh
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0

mkdir "$T/bin"
cat >"$T/bin/ssh" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	case $1 in
	-F | -o) shift 2 ;;
	*) break ;;
	esac
done
shift # the destination
echo "$*" >>"$SSH_LOG"
cat >/dev/null
case $* in
"id -u") echo 0 ;;
*"grep -qw la57"*) exit 1 ;;
*"sha256sum /usr/local/bin/trueroot 2>/dev/null"*) ;;
*sha256sum*) echo "0000  /usr/local/bin/trueroot" ;;
*"start trueroot-postboot.service"*) exit "$POSTBOOT_EXIT" ;;
esac
exit 0
EOF
chmod +x "$T/bin/ssh"
echo fake >"$T/trueroot"

# run_setup <postboot check exit>: runs setup.sh, sets rc.
run_setup() {
	rm -f "$T/ssh.log"
	rc=0
	PATH="$T/bin:$PATH" SSH_LOG="$T/ssh.log" POSTBOOT_EXIT=$1 \
		TRUEROOT_BIN="$T/trueroot" sh "$HERE/setup.sh" root@box </dev/null 2>"$T/err" || rc=$?
}

# fail <name> <why>: reports a failure with setup's log.
fail() {
	echo "FAIL $1: $2"
	cat "$T/err" "$T/ssh.log"
	fails=$((fails + 1))
}

# The boot setup ends on gets a postboot record, after the health gate.
run_setup 0
gate=$(grep -n 'rm -f /var/lib/trueroot-dogfood/upgrade-pending' "$T/ssh.log" | tail -n 1 | cut -d: -f1)
record=$(grep -n 'systemctl start trueroot-postboot.service' "$T/ssh.log" | tail -n 1 | cut -d: -f1)
if [ "$rc" -ne 0 ]; then
	fail postboot_record_after_gate "exit $rc"
elif [ -n "$record" ] && [ -n "$gate" ] && [ "$record" -gt "$gate" ]; then
	echo "PASS postboot_record_after_gate"
else
	fail postboot_record_after_gate "gate line '$gate', record line '$record'"
fi

# A failed check is logged; trueroot itself passed the gate, so exit 0.
run_setup 1
if [ "$rc" -ne 0 ]; then
	fail postboot_check_failed "exit $rc"
elif grep -q 'post-boot check failed' "$T/err"; then
	echo "PASS postboot_check_failed"
else
	fail postboot_check_failed "no 'post-boot check failed' line"
fi

[ "$fails" -eq 0 ]
