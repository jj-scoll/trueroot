#!/usr/bin/env bash
# Runs the W5 spikes in one already-running Lima instance and saves each
# spike's output under spikes/w5/raw/.
#
#   cd spikes/w5 && nix develop -c cargo zigbuild --release --target x86_64-unknown-linux-musl -p w5spike
#   TRUEROOT_VM_TAG=<tag> nix develop -c cargo xtask vmtest --distro <leg> --scenario smoke --keep
#   nix develop -c spikes/w5/run-leg.sh <leg> <tag> [s1 s2 s3 s4]
#
# The vmtest run creates the instance and installs /usr/local/bin/trueroot,
# which S2 part B starts. Only the instance trueroot-<leg>-<tag> is touched.
set -u
leg=$1
tag=$2
shift 2
[ $# -eq 0 ] && set -- s1 s2 s3 s4
inst="trueroot-$leg-$tag"
here=$(cd "$(dirname "$0")" && pwd)
bin="$here/target/x86_64-unknown-linux-musl/release/w5spike"
mkdir -p "$here/raw"

limactl copy "$bin" "$inst:/tmp/w5spike" || exit 1
limactl shell --workdir / "$inst" sudo install -m 0755 /tmp/w5spike /usr/local/bin/w5spike || exit 1

for s in "$@"; do
  args=$s
  [ "$s" = s2 ] && args="s2 --daemon"
  out="$here/raw/$leg-$s.txt"
  # shellcheck disable=SC2086
  limactl shell --workdir / "$inst" sudo /usr/local/bin/w5spike $args >"$out" 2>&1
  echo "exit status: $?" >>"$out"
  echo "=== $leg $s -> $out"
  cat "$out"
done
