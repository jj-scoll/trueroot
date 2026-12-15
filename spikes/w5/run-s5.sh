#!/usr/bin/env bash
# Runs spike S5 in one already-running Lima instance (created as in
# run-leg.sh) and saves the output under spikes/w5/raw/.
#
#   nix develop -c spikes/w5/run-s5.sh <leg> <tag>
set -u
leg=$1
tag=$2
inst="trueroot-$leg-$tag"
here=$(cd "$(dirname "$0")" && pwd)
bin="$here/target/x86_64-unknown-linux-musl/release/w5spike"
sh() { limactl shell --workdir / "$inst" "$@"; }

limactl copy "$bin" "$inst:/tmp/w5spike" || exit 1
limactl copy "$here/s5-systemd.sh" "$inst:/tmp/s5-systemd.sh" || exit 1
sh sudo install -m 0755 /tmp/w5spike /tmp/s5-systemd.sh /usr/local/bin/ || exit 1

out="$here/raw/$leg-s5.txt"
sh sudo /usr/local/bin/w5spike s5 >"$out" 2>&1
echo "exit status: $?" >>"$out"

# A real login session for the logind part.
sh sleep 611 &
bg=$!
sleep 3
out="$here/raw/$leg-s5-systemd.txt"
sh sudo systemd-run --wait --collect --quiet --unit=w5s5-driver /usr/local/bin/s5-systemd.sh >"$out" 2>&1
echo "driver exit status: $?" >>"$out"
sh sudo cat /var/tmp/s5-systemd.out >>"$out" 2>&1
kill "$bg" 2>/dev/null
sh sudo pkill -x sleep
echo "done: $here/raw/$leg-s5.txt $out"
