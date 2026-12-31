#!/usr/bin/env bash
# Waits for the binaries of this run's build job, so that a VM leg can get
# ready while they are compiled. Ends in an error as soon as they cannot come
# any more, or when GitHub has said nothing about the job for five minutes.
#
# One request per look, because every leg of every run asks: the token has
# 1,000 requests an hour for the whole repository.
#
# Env: REPO (owner/name), RUN_ID, GH_TOKEN (actions: read).
set -euo pipefail

: "${REPO:?}" "${RUN_ID:?}" "${GH_TOKEN:?}"
pause=10
unanswered=0
passed=

while :; do
  # The latest attempt of each job. The upload is a step of ci.yml, listed as
  # soon as it has ended.
  build=$(gh api "repos/$REPO/actions/runs/$RUN_ID/jobs?per_page=100" \
    --jq '.jobs[] | select(.name == "build") | [.conclusion // "running",
      any(.steps[]?; .name == "upload the binaries" and .conclusion == "success")] | join(" ")') || build=
  case $build in
    "running true" | "success true") break ;;
    "running false") unanswered=0 ;;
    "")
      unanswered=$((unanswered + 1))
      if [ $((unanswered * pause)) -ge 300 ]; then
        echo "::error::no answer from GitHub about the build job in $unanswered looks, $pause s apart (its errors, if any, are above)"
        exit 1
      fi
      ;;
    "success false")
      # A second look, in case the step is listed a moment after the job.
      if [ -n "$passed" ]; then
        echo "::error::the build job passed without uploading vm-binaries"
        exit 1
      fi
      passed=1
      ;;
    *)
      echo "::error::no binaries to test: the build job ended with ${build% *}"
      exit 1
      ;;
  esac
  sleep "$pause"
done
echo "vm-binaries: uploaded"
