#!/usr/bin/env bash
# What this run has to build and test. `changes` and `launch` both ask, each
# for itself, so that no box waits for the other job.
#
# Env: EVENT (github.event_name), GITHUB_OUTPUT. On a pull request the
# checkout needs two commits: HEAD is its merge commit, whose first parent is
# the base.
# Writes `code` (false: only docs changed) and `distros`, the vm legs of the
# event as a JSON list.
set -euo pipefail

: "${EVENT:?}" "${GITHUB_OUTPUT:?}"
code=true
case $EVENT in
  pull_request)
    distros='["ubuntu2404"]'
    # Without rename detection, so a file moved into docs/ counts at its old
    # place too.
    files=$(git diff --no-renames --name-only HEAD^1 HEAD)
    code=false
    while IFS= read -r f; do
      case "$f" in
        docs/* | *.md) ;;
        *) code=true ;;
      esac
    done <<< "$files"
    echo "$files"
    ;;
  push) distros='["ubuntu2404","debian12","alma9"]' ;;
  *) distros='["fedora","debian12","ubuntu2404","ubuntu2404-nolsm","alma9","ubuntu2604","al2023","debian13"]' ;;
esac
{ echo "code=$code"; echo "distros=$distros"; } | tee -a "$GITHUB_OUTPUT"
