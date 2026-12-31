#!/bin/bash
# Decides whether a failed ci run failed only because AWS reclaimed its spot
# boxes, and which boxes a re-run needs. Called by
# .github/workflows/ci-reclaimed.yml.
#
# Env: RUN_ID, REPO (owner/name), GH_TOKEN (actions: read), GITHUB_OUTPUT,
# and AWS credentials that may describe instances.
#
# Writes `labels`, a JSON object job key -> runs-on label, to GITHUB_OUTPUT:
# {} when there is nothing to re-run, or when any job failed on a box that
# was not reclaimed (that failure is real, and the run stays red).
set -euo pipefail

: "${RUN_ID:?}" "${REPO:?}" "${GH_TOKEN:?}" "${GITHUB_OUTPUT:?}"

# ci-ok fails whenever another job does, and cleanup tests nothing. `waited`:
# a vm leg that ended while it waited for the binaries of build (the step of
# ci.yml that runs wait-build.sh), so before any test.
jobs=$(gh api "repos/$REPO/actions/runs/$RUN_ID/attempts/1/jobs?per_page=100" --paginate \
  --jq '.jobs[] | select(.name != "ci-ok" and .name != "cleanup")
    | {name, conclusion, label: .labels[0],
       waited: any(.steps[]?; .name == "wait for the binaries" and .conclusion == "failure")}')
# Each attempt 1 box as [state reason, job key, runner label]; those are the
# labels a re-run asks for. AWS lists a terminated
# box for about an hour.
# shellcheck disable=SC2016 # the backticks are JMESPath literals
boxes=$(aws ec2 describe-instances \
  --filters Name=tag:project,Values=trueroot-ci "Name=tag:gh-run-id,Values=$RUN_ID" \
    Name=tag:gh-run-attempt,Values=1 \
  --query 'Reservations[].Instances[].[StateReason.Code, Tags[?Key==`gh-job`]|[0].Value, Tags[?Key==`Name`]|[0].Value]' \
  --output json)

# Every box whose job did not succeed is needed again: the reclaimed ones,
# those of jobs skipped because a job they need was lost, and those of the vm
# legs that got no binaries because build was lost, which says nothing about
# the tests. A leg that had them failed by itself: build can be lost after its
# upload.
labels=$(jq -nc --slurpfile jobs <(printf '%s\n' "$jobs") --argjson boxes "$boxes" '
  [$boxes[] | select(.[0] == "Server.SpotInstanceTermination") | .[2]] as $lost
  | [$jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | .label] as $failed
  | [$jobs[] | select(.conclusion == "success") | .label] as $passed
  | (if any($jobs[]; .name == "build" and (.label | IN(($failed - ($failed - $lost))[])))
     then [$jobs[] | select(.waited) | .label] else [] end) as $waited
  | if ($failed | length) > 0 and ($failed - $lost - $waited | length) == 0
    then [$boxes[] | select(.[2] | IN($passed[]) | not) | {(.[1]): .[2]}] | add
    else {} end')

if [ "$labels" = '{}' ]; then
  echo "not re-running: no job was lost to a reclaim, or another job failed too"
else
  echo "lost to a spot reclaim; boxes needed again: $(jq -r 'keys | join(" ")' <<< "$labels")"
fi
echo "labels=$labels" >> "$GITHUB_OUTPUT"
