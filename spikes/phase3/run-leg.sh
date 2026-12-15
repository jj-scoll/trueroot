#!/usr/bin/env bash
# Runs the Phase 3 spikes in a fresh Lima instance and saves each spike's
# output under spikes/phase3/raw/.
#
#   cd spikes/phase3 && nix develop -c cargo zigbuild --release --target x86_64-unknown-linux-musl -p p3spike
#   nix develop -c spikes/phase3/run-leg.sh <leg> [s1 s2 s3]
#
# Creates the instance p3spike-<leg> from vm/lima/<leg>.yaml, runs, and
# deletes it again. Only that instance is touched.
set -u
leg=$1
shift
[ $# -eq 0 ] && set -- s1 s2 s3
inst="p3spike-$leg"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
bin="$here/target/x86_64-unknown-linux-musl/release/p3spike"
mkdir -p "$here/raw"

limactl create --tty=false --name "$inst" "$root/vm/lima/$leg.yaml" || exit 1
limactl start --tty=false "$inst" || exit 1
# ubuntu2404 ships without bpf in lsm= (xtask's leg table: enable_bpf_lsm).
# Same change `trueroot enable-bpf-lsm --apply` makes, done by hand.
if [ "$leg" = ubuntu2404 ]; then
  limactl shell --workdir / "$inst" sudo sh -c \
    'grep -q bpf /sys/kernel/security/lsm || { echo "GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT lsm=$(cat /sys/kernel/security/lsm),bpf\"" > /etc/default/grub.d/99-p3spike-bpf-lsm.cfg && update-grub; }' \
    >"$here/raw/$leg-lsm.txt" 2>&1
  limactl stop "$inst" && limactl start --tty=false "$inst" || exit 1
fi
limactl copy "$bin" "$inst:/tmp/p3spike" || exit 1
limactl shell --workdir / "$inst" sudo install -m 0755 /tmp/p3spike /usr/local/bin/p3spike || exit 1
# git for S3's hook case.
limactl shell --workdir / "$inst" sudo sh -c \
  'command -v git >/dev/null || { command -v apt-get >/dev/null && apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq -y install git; } || dnf -q -y install git' \
  >"$here/raw/$leg-setup.txt" 2>&1

for s in "$@"; do
  args=$s
  # Disk-backed and tmpfs directories.
  [ "$s" = s1 ] && args="s1 /var/tmp/p3s1 /dev/shm/p3s1"
  out="$here/raw/$leg-$s.txt"
  # shellcheck disable=SC2086
  limactl shell --workdir / "$inst" sudo /usr/local/bin/p3spike $args >"$out" 2>&1
  echo "exit status: $?" >>"$out"
  echo "=== $leg $s -> $out"
  cat "$out"
done

limactl delete -f "$inst"
