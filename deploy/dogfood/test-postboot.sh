#!/bin/sh
# Fixture tests for postboot-check.sh: feeds it a fake cmdline, cpuinfo and
# `trueroot status`, and checks the line it appends.
# usage: sh deploy/dogfood/test-postboot.sh
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0

# fake_status <tier> <exit>: a `trueroot status --json` stand-in, pretty
# printed like the real one, with tier nested under "status".
fake_status() {
	cat >"$T/status" <<EOF
#!/bin/sh
cat <<'JSON'
{
  "running": true,
  "tier_line": "tier: $1 — fixture",
  "status": {
    "pid": 1,
    "tier": "$1"
  }
}
JSON
exit $2
EOF
	chmod +x "$T/status"
}

# run_case <name> <cmdline> <cpu flags> [virtual address bits]: runs the
# check, prints its line. The kernel lists `la57` only while it runs 5-level
# paging (no5lvl clears it); the address sizes line keeps the CPU's bits.
run_case() {
	echo "BOOT_IMAGE=/vmlinuz $2" >"$T/cmdline"
	echo "flags : fpu sse $3" >"$T/cpuinfo"
	[ -z "${4:-}" ] || echo "address sizes : 46 bits physical, $4 bits virtual" >>"$T/cpuinfo"
	rm -f "$T/out.jsonl"
	PROC_CMDLINE="$T/cmdline" PROC_CPUINFO="$T/cpuinfo" \
		STATUS_CMD="$T/status" OUT="$T/out.jsonl" WAIT_S=1 \
		sh "$HERE/postboot-check.sh" || true # exits 1 when ok is false
	tail -1 "$T/out.jsonl"
}

# expect <name> <line> <fragment>...: every fragment appears in the line.
expect() {
	name=$1 line=$2
	shift 2
	for f in "$@"; do
		case $line in
		*"$f"*) ;;
		*)
			echo "FAIL $name: missing $f in $line"
			fails=$((fails + 1))
			return
			;;
		esac
	done
	echo "PASS $name"
}

fake_status T2 0
line=$(run_case healthy "ro no5lvl quiet" "" 57)
expect healthy "$line" '"tier":"T2"' '"no5lvl":true' '"la57_paging":false' '"cpu_va_bits":57' '"status_exit":0' '"ok":true' '"boot_id":' '"at":' '"kernel":'

fake_status T2 0
line=$(run_case no5lvl_lost "ro quiet" la57 57)
expect no5lvl_lost "$line" '"no5lvl":false' '"la57_paging":true' '"cpu_va_bits":57' '"ok":false'

fake_status T1 1
line=$(run_case degraded "ro no5lvl" "" 57)
expect degraded "$line" '"tier":"T1"' '"status_exit":1' '"ok":false'

fake_status T2 0
line=$(run_case no_la57_needs_no_no5lvl "ro quiet" "" 48)
expect no_la57_needs_no_no5lvl "$line" '"no5lvl":false' '"la57_paging":false' '"cpu_va_bits":48' '"ok":true'

fake_status T2 0
line=$(run_case no_address_sizes "ro quiet" "")
expect no_address_sizes "$line" '"cpu_va_bits":null' '"ok":true'

[ "$fails" -eq 0 ]
