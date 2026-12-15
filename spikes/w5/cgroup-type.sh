#!/usr/bin/env bash
# Prints the cgroup filesystem type of one already-running Lima instance.
#   nix develop -c spikes/w5/cgroup-type.sh <leg> <tag>
set -u
inst="trueroot-$1-$2"
# shellcheck disable=SC2016
limactl shell --workdir / "$inst" sh -c '
echo "leg '"$1"': kernel $(uname -r); $(systemctl --version | head -1)"
echo "  /sys/fs/cgroup type: $(stat -fc %T /sys/fs/cgroup)"
echo "  cgroup mounts: $(grep -c " cgroup " /proc/mounts) v1, $(grep -c " cgroup2 " /proc/mounts) v2"
echo "  cgroup.freeze present: $(ls /sys/fs/cgroup/system.slice/cgroup.freeze 2>&1)"
'
