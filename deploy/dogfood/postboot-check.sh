#!/bin/sh
# After each boot, record whether trueroot came back fully: tier T2,
# `trueroot status` exit 0, and no5lvl on the kernel command line unless
# the kernel runs 4-level paging anyway. Appends one JSON line to $OUT,
# healthy or not; the weekly report (cargo xtask dogfood-report) reads it.
# Run by trueroot-postboot.service, and by setup.sh for the boot it ends
# on. Inputs are overridable for deploy/dogfood/test-postboot.sh.
set -u

PROC_CMDLINE=${PROC_CMDLINE:-/proc/cmdline}
PROC_CPUINFO=${PROC_CPUINFO:-/proc/cpuinfo}
STATUS_CMD=${STATUS_CMD:-/usr/local/bin/trueroot status --json}
OUT=${OUT:-/var/log/trueroot-dogfood/postboot.jsonl}
WAIT_S=${WAIT_S:-120}

# Wait for the daemon to report healthy, up to WAIT_S seconds.
waited=0
while :; do
	status_json=$($STATUS_CMD 2>/dev/null)
	status_exit=$?
	[ "$status_exit" -eq 0 ] && break
	[ "$waited" -ge "$WAIT_S" ] && break
	sleep 1
	waited=$((waited + 1))
done

# `"tier": "T2"` (nested under "status"); "tier_line" does not match.
tier=$(printf '%s\n' "$status_json" | sed -n 's/.*"tier": *"\([^"]*\)".*/\1/p' | head -n 1)
if grep -qw no5lvl "$PROC_CMDLINE"; then no5lvl=true; else no5lvl=false; fi
# The kernel lists `la57` only while it runs 5-level paging (no5lvl clears
# it), so this is the paging mode. The CPU's own width is in address sizes.
if grep -qw la57 "$PROC_CPUINFO"; then la57_paging=true; else la57_paging=false; fi
va_bits=$(sed -n 's/^address sizes.* \([0-9][0-9]*\) bits virtual.*/\1/p' "$PROC_CPUINFO" | head -n 1)

ok=false
if [ "$tier" = T2 ] && [ "$status_exit" -eq 0 ] &&
	{ [ "$no5lvl" = true ] || [ "$la57_paging" = false ]; }; then
	ok=true
fi

if [ -n "$tier" ]; then tier_json="\"$tier\""; else tier_json=null; fi
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)

mkdir -p "$(dirname "$OUT")"
printf '{"boot_id":"%s","at":"%s","kernel":"%s","tier":%s,"no5lvl":%s,"la57_paging":%s,"cpu_va_bits":%s,"status_exit":%d,"ok":%s}\n' \
	"$boot_id" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(uname -r)" "$tier_json" \
	"$no5lvl" "$la57_paging" "${va_bits:-null}" "$status_exit" "$ok" >>"$OUT"

[ "$ok" = true ]
