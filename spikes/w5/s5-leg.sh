#!/usr/bin/env bash
# One whole S5 leg: create the instance with the existing vmtest runner, run
# S5, delete the instance. One instance at a time.
#   nix develop -c spikes/w5/s5-leg.sh <leg> <tag>
set -u
here=$(cd "$(dirname "$0")" && pwd)
TRUEROOT_VM_TAG=$2 cargo xtask vmtest --distro "$1" --scenario smoke --keep 2>&1 | tail -2
"$here/run-s5.sh" "$1" "$2" 2>&1 | tail -1
limactl delete -f "trueroot-$1-$2" 2>&1 | tail -1
