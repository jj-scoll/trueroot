#!/usr/bin/env bash
# ci-gate.sh against hand-written `needs` contexts: every way a run can end
# that must pass the gate, and every way that must fail it.
set -euo pipefail

gate="$(cd "$(dirname "$0")" && pwd)/ci-gate.sh"
fails=0

# needs CODE LAUNCH CHECK BUILD VM DIST NIXOS [CHANGES]: a `needs` context as
# ci.yml's ci-ok job sees it.
needs() {
  jq -n --arg code "$1" --arg launch "$2" --arg check "$3" --arg build "$4" \
    --arg vm "$5" --arg dist "$6" --arg nixos "$7" --arg changes "${8:-success}" '{
      changes: {result: $changes, outputs: {code: $code}},
      launch: {result: $launch, outputs: {}},
      check: {result: $check, outputs: {}},
      build: {result: $build, outputs: {}},
      vm: {result: $vm, outputs: {}},
      dist: {result: $dist, outputs: {}},
      nixos: {result: $nixos, outputs: {}}
    }'
}

# expect pass|fail NAME NEEDS_JSON
expect() {
  local want=$1 name=$2 got
  if NEEDS=$3 bash "$gate" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want $want, got $got"
    fails=$((fails + 1))
  fi
}

S=success K=skipped F=failure C=cancelled
#                                       code   launch check build vm  dist nixos changes
expect pass "PR, code changed"           "$(needs true  $S $S $S $S $K $K)"
expect pass "PR, docs only"              "$(needs false $S $S $K $K $K $K)"
expect pass "fork PR on hosted runners"  "$(needs true  $K $S $S $S $K $K)"
expect pass "nightly, everything ran"    "$(needs true  $S $S $S $S $S $S)"
expect fail "launch failed, rest skipped" "$(needs true  $F $K $K $K $K $K)"
expect fail "a vm leg failed"            "$(needs true  $S $S $S $F $K $K)"
expect fail "build skipped, code changed" "$(needs true  $S $S $K $K $K $K)"
expect fail "vm skipped, code changed"   "$(needs true  $S $S $S $K $K $K)"
expect fail "check skipped"              "$(needs false $S $K $K $K $K $K)"
expect fail "check cancelled"            "$(needs true  $S $C $S $S $K $K)"
expect fail "dist failed"                "$(needs true  $S $S $S $S $F $S)"
expect fail "nixos cancelled"            "$(needs true  $S $S $S $S $S $C)"
expect fail "changes failed"             "$(needs ''    $K $S $K $K $K $K $F)"
expect fail "needs missing"              ""
expect fail "a job missing from needs"   "$(needs true $S $S $S $S $K $K | jq -c 'del(.vm)')"

if [ "$fails" -gt 0 ]; then
  echo "$fails case(s) failed"
  exit 1
fi
echo "all cases passed"
