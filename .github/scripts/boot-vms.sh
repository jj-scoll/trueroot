#!/usr/bin/env bash
# Boots the VMs of a leg while the build job still compiles what will run in
# them. `cargo xtask vmtest` makes the same VMs under the same names (`Plan::
# instance`, `create_args`), so it finds these running and goes on from there.
#
# Nothing here can fail a leg: a VM that does not come up is deleted, and
# xtask makes it again, with its own retries and its own report.
#
# usage: boot-vms.sh <leg> <VMs>. Env: TRUEROOT_VM_TAG, and
# TRUEROOT_IMAGE_MIRROR (empty: none), both as xtask reads them.
set -uo pipefail

: "${TRUEROOT_VM_TAG:?}"
leg=$1 vms=$2
lima=$(cd "$(dirname "$0")/../.." && pwd)/vm/lima
args=()
if [ -n "${TRUEROOT_IMAGE_MIRROR:-}" ]; then
  set_images=$(<"$lima/mirror.yq")
  args+=(--set "${set_images/@MIRROR@/${TRUEROOT_IMAGE_MIRROR%/}}")
fi

logs=$(mktemp -d)
start() { # its output goes to a file: what it leaves running keeps that open
  limactl start --tty=false "$1" > "$logs/$1" 2>&1 < /dev/null && return
  echo "$1 did not start; xtask makes it again"
  limactl delete -f "$1"
}
for k in $(seq "$vms"); do
  vm=trueroot-$leg-$TRUEROOT_VM_TAG
  [ "$vms" = 1 ] || vm+=-s$k
  # In turn: the first one writes Lima's ssh key.
  if limactl create --tty=false "--name=$vm" "${args[@]}" "$lima/${leg%-nolsm}.yaml"; then
    start "$vm" &
  else
    echo "$vm could not be made; xtask tries again"
    limactl delete -f "$vm"
  fi
done
wait
cat "$logs"/* 2> /dev/null
rm -rf "$logs"
exit 0
