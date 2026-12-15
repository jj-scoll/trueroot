#!/bin/bash
# EC2 user-data for one single-use (JIT) GitHub Actions runner on a trueroot
# CI box. launch.sh replaces the two placeholders below before RunInstances;
# cloud-init runs the result once, as root, on first boot.
#
# The box powers itself off when the runner exits (or when this script
# fails), and the launch template's InstanceInitiatedShutdownBehavior is
# terminate, so powering off deletes the box. The `shutdown -h` (60 minutes
# for ci.yml, longer for bench.yml) is the
# backstop in case nothing else ends it; the CI cleanup job is the other.
#
# No `set -x`: the JIT config must not reach the console log.
set -euo pipefail

shutdown -h +@LIFETIME_MIN@ 'trueroot-ci self-destruct'
trap 'poweroff' EXIT

# Bump both together; the sha256 is the one in the release notes for
# actions-runner-linux-x64-<version>.tar.gz.
RUNNER_VERSION=2.338.2
RUNNER_SHA256=baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40
JIT='@JIT_CONFIG@'

# Lima and QEMU run as the runner user, which needs the KVM device.
chmod 666 /dev/kvm

# The user and group are both `runner`, as on GitHub's hosted runners:
# cache-nix-action runs `sudo chown -R runner:runner /nix/var/nix/db`.
# Passwordless sudo for the jobs' `sudo udevadm` and the Nix installer.
RUNNER_USER=runner
getent group kvm >/dev/null || groupadd --system kvm
useradd --create-home --home-dir "/home/$RUNNER_USER" --user-group \
  --groups kvm --shell /bin/bash "$RUNNER_USER"
echo "$RUNNER_USER ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$RUNNER_USER"
chmod 440 "/etc/sudoers.d/90-$RUNNER_USER"
visudo -cf "/etc/sudoers.d/90-$RUNNER_USER"
home=/home/$RUNNER_USER
dir="$home/actions-runner"

mkdir -p "$dir"
cd "$dir"
curl -fsSL --retry 5 -o runner.tar.gz \
  "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz"
echo "${RUNNER_SHA256}  runner.tar.gz" | sha256sum -c -
tar xzf runner.tar.gz
rm runner.tar.gz
# installdependencies.sh runs apt-get update. From these boxes
# security.ubuntu.com took 57-99 s on half of them; the in-region EC2 mirror,
# which also carries noble-security, answers in under 1 s. Fail loudly if the
# AMI's sources file moves, rather than silently losing the speedup.
sed -i 's#http://security.ubuntu.com/ubuntu#http://ca-central-1.ec2.archive.ubuntu.com/ubuntu#' \
  /etc/apt/sources.list.d/ubuntu.sources
# List services needing a restart instead of restarting networkd, resolved
# and journald in the middle of setup (the upgrades below trigger it).
export NEEDRESTART_MODE=l
./bin/installdependencies.sh
# Tools GitHub's hosted image has and the jobs use (installdependencies.sh
# has just run apt-get update): sqlite3 (cache-nix-action checkpoints the Nix
# database), zstd (actions/cache compression; without it caches saved by
# hosted runs miss), file (dist's static check).
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y \
  --no-install-recommends sqlite3 zstd file
chown -R "$RUNNER_USER:" "$dir"

# A JIT runner takes exactly one job and then exits; the EXIT trap then
# powers the box off. runuser, not sudo: sudo would log the command line,
# JIT config included, to the auth log.
runuser -u "$RUNNER_USER" -- env -C "$dir" HOME="$home" ./run.sh --jitconfig "$JIT"
