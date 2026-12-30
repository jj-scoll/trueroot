#!/usr/bin/env bash
# `cargo test` with the test binaries side by side. cargo runs them one after
# another: 130 s of the check job, on a box with 32 threads, where the longest
# of them takes 25 s.
#
# cargo builds them and calls this script as the "runner" for each one, which
# only writes down the command, its folder and its environment. Then they run,
# a quarter as many at once as there are threads: 8 on an EC2 box, and one
# after another on GitHub's own runners, as before.
#
# Fails when cargo fails, when a binary does not exit 0 with a "test result:
# ok" line, and when the binaries that ran are not those that cargo named.
# One that fails does not stop the others.
#
# Usage: cargo-test.sh [arguments of cargo test]
# Env: TEST_JOBS, how many test binaries to run at once.
set -euo pipefail

case ${1:-} in
--record) # cargo calls this with a test binary and its arguments
  shift
  dir=$CARGO_TEST_DIR target=$CARGO_TEST_TARGET
  unset CARGO_TEST_DIR CARGO_TEST_TARGET CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER
  # rustdoc uses the runner too. It builds a doctest in a temporary folder
  # and wants the result now.
  case $1 in "$target"/*) ;; *) exec "$@" ;; esac
  job=$dir/jobs/${1##*/}
  mkdir "$job"
  pwd > "$job/cwd"
  env -0 > "$job/env"
  printf '%s\0' "$@" > "$job/argv"
  exit
  ;;
--run) # one recorded binary
  job=$2 rc=0 start=$SECONDS
  mapfile -d '' -t vars < "$job/env"
  mapfile -d '' -t argv < "$job/argv"
  cd "$(cat "$job/cwd")"
  env -i "${vars[@]}" timeout -k 10 1200 "${argv[@]}" > "$job/log" 2>&1 < /dev/null || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "exit $rc" > "$job/verdict"
  elif ! grep -aq '^test result: ok\.' "$job/log"; then
    echo "exit 0, but no test result" > "$job/verdict"
  else
    echo ok > "$job/verdict"
  fi
  # One at a time, so that the outputs do not mix.
  exec 9> "$job/../../lock"
  flock 9
  echo
  echo "     Ran ${job##*/} in $((SECONDS - start)) s: $(cat "$job/verdict")"
  cat "$job/log"
  exit
  ;;
esac

self="$(cd "$(dirname "$0")" && pwd)/${0##*/}"
at_once=${TEST_JOBS:-$(($(nproc) / 4))}
[ "$at_once" -ge 1 ] || at_once=1
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/jobs"

failed=()
CARGO_TEST_DIR=$dir CARGO_TEST_TARGET=$(realpath -m "${CARGO_TARGET_DIR:-target}") \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="bash $self --record" \
  cargo test --color never "$@" 2>&1 | tee "$dir/cargo.log" || failed+=("cargo test, see above")

find "$dir/jobs" -mindepth 1 -maxdepth 1 -print0 | sort -z |
  xargs -0 -r -n 1 -P "$at_once" bash "$self" --run || failed+=("xargs")

# "     Running tests/cli.rs (target/debug/deps/cli-324b293ef289c7d7)"
named=$(sed -nE 's|^ +Running .*[(/]([^()/]+)\)$|\1|p' "$dir/cargo.log")
count=0
for b in $named; do
  verdict=$(cat "$dir/jobs/$b/verdict" 2> /dev/null || echo "named by cargo, but did not run")
  count=$((count + 1))
  [ "$verdict" = ok ] || failed+=("$b: $verdict")
done
ran=$(find "$dir/jobs" -mindepth 1 -maxdepth 1 | wc -l)
[ "$count" -gt 0 ] || failed+=("no test binary")
[ "$count" -eq "$ran" ] || failed+=("cargo named $count test binaries, $ran ran")

echo
if [ "${#failed[@]}" -gt 0 ]; then
  printf '::error::%s\n' "${failed[@]}"
  exit 1
fi
echo "$count test $([ "$count" -eq 1 ] && echo binary || echo binaries) passed, $at_once at once"
