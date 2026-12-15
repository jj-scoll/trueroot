#!/usr/bin/env bash
# The ci-ok job's verdict: the one required check on main. GitHub counts a
# skipped required check as passing, so requiring the jobs themselves let a
# run whose launch failed (every job skipped) look green, and left a
# docs-only PR waiting forever for `vm (ubuntu2404)`, which a skipped matrix
# never reports. This passes only when each job ran and succeeded, or was
# skipped for a reason ci.yml intends.
#
# Env: NEEDS, the ci-ok job's `needs` context as JSON (toJSON(needs)).
# Exits 0 to pass, 1 to fail; prints each job's result and the reason.
set -euo pipefail

: "${NEEDS:?NEEDS must hold the needs context as JSON}"

# result JOB: the job's result, or "missing" when it is not in NEEDS.
result() { jq -r --arg j "$1" '.[$j].result // "missing"' <<< "$NEEDS"; }

code=$(jq -r '.changes.outputs.code // ""' <<< "$NEEDS")
bad=0

# want JOB ALLOWED...: fail unless the job's result is one of ALLOWED.
want() {
  local job=$1 got
  shift
  got=$(result "$job")
  for ok in "$@"; do
    if [ "$got" = "$ok" ]; then
      echo "ok   $job: $got"
      return 0
    fi
  done
  echo "FAIL $job: $got (allowed: $*)"
  bad=1
}

want changes success
# Skipped only where no box is wanted: a fork's PR, or another repository.
want launch success skipped
want check success
# build and the vm legs skip only on a docs-only PR (changes says code=false).
if [ "$code" = false ]; then
  want build success skipped
  want vm success skipped
else
  want build success
  want vm success
fi
# dist and nixos run on the nightly and dispatches only.
want dist success skipped
want nixos success skipped

if [ "$bad" -ne 0 ]; then
  echo "::error::ci-ok: a required job did not succeed (see above)"
  exit 1
fi
echo "ci-ok: every job succeeded or was skipped as intended"
