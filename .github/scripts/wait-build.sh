#!/usr/bin/env bash
# Waits for the binaries of this run's build job, so that a VM leg can get
# ready while they are compiled. Ends in an error as soon as they cannot come
# any more; the job's own timeout is the only other limit.
#
# Env: REPO (owner/name), RUN_ID, GH_TOKEN (actions: read).
set -euo pipefail

: "${REPO:?}" "${RUN_ID:?}" "${GH_TOKEN:?}"
run=repos/$REPO/actions/runs/$RUN_ID

while :; do
  # The jobs first: binaries that a build uploads right after this look are
  # seen by the next one, and a build that has passed has uploaded them.
  # `jobs` lists the latest attempt of each job. A failed look is no answer.
  build=$(gh api "$run/jobs?per_page=100" \
    --jq '.jobs[] | select(.name == "build") | [.conclusion // "running", .started_at // ""] | join(" ")') || build=
  uploaded=$(gh api "$run/artifacts?name=vm-binaries" \
    --jq '[.artifacts[].created_at] | max // ""') || uploaded=unknown
  read -r result started <<< "$build" || true
  case ${result:-} in
    success)
      if [ -z "$uploaded" ]; then
        echo "::error::the build job passed without uploading vm-binaries"
        exit 1
      fi
      if [ "$uploaded" != unknown ]; then break; fi
      ;;
    running)
      # Not those of an earlier attempt. Both are UTC in one format.
      if [ -n "$started" ] && [ "$uploaded" != unknown ] && [[ $uploaded > $started ]]; then break; fi
      ;;
    "") ;;
    *)
      echo "::error::no binaries to test: the build job ended with $result"
      exit 1
      ;;
  esac
  sleep 3
done
echo "vm-binaries: uploaded $uploaded"
