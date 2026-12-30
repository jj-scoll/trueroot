#!/usr/bin/env bash
# changed.sh in small repositories: what a run has to build and test.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
bad=0
g() { git -C "$T/r" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@"; }

# expect WHAT EVENT CODE DISTROS: the outputs for what HEAD changes.
expect() {
  (cd "$T/r" && EVENT=$2 GITHUB_OUTPUT=$T/out bash "$here/changed.sh") > "$T/log" 2>&1
  local rc=$? got
  got=$(cat "$T/out" 2> /dev/null)
  if [ "$rc" = 0 ] && [ "$got" = "code=$3"$'\n'"distros=$4" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: exit $rc, $got"; sed 's/^/     /' "$T/log"; bad=1
  fi
  rm -f "$T/out"
}
# merge COMMAND...: HEAD becomes a merge of a branch on which COMMAND ran,
# as GitHub makes one of a pull request.
merge() {
  g checkout -q -B pr main && (cd "$T/r" && "$@") && g add -A && g commit -qm pr &&
    g checkout -q -B test main && g merge -q --no-ff -m merge pr
}

git init -q -b main "$T/r"
mkdir -p "$T/r/docs" "$T/r/crates"
echo a > "$T/r/docs/a.md"; echo a > "$T/r/README.md"; seq 40 > "$T/r/crates/a.rs"
g add -A && g commit -qm main

pr='["ubuntu2404"]'
merge sh -c 'echo b > docs/a.md; echo b > README.md; echo b > docs/x.py'
expect "docs alone need no build" pull_request false "$pr"
expect "a push builds always" push true '["ubuntu2404","debian12","alma9"]'
# Every leg that vmtest knows; one that changed.sh leaves out never runs in CI.
legs=$(sed -n '/^pub const LEGS: /,/^];/s/^ *\("[a-z0-9-]*"\),$/\1/p' "$here/../../xtask/src/vmtest.rs")
[ -n "$legs" ] || { echo "FAIL no list LEGS in xtask/src/vmtest.rs"; exit 1; }
all="[$(paste -sd, <<< "$legs")]"
expect "so does the nightly" schedule true "$all"
expect "and a run by hand" workflow_dispatch true "$all"
merge sh -c 'echo b > docs/a.md; echo b >> crates/a.rs'
expect "a code file beside docs" pull_request true "$pr"
merge rm crates/a.rs
expect "a code file that is gone" pull_request true "$pr"
merge git mv crates/a.rs docs/a.rs
expect "a code file moved to docs" pull_request true "$pr"
merge sh -c 'echo b > "crates/ü b.rs"'
expect "a name that git quotes" pull_request true "$pr"

[ "$bad" = 0 ] && echo "all cases passed"
exit "$bad"
