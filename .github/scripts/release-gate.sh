#!/usr/bin/env bash
# Stops a release unless the checked-out commit is on main, CI passed on
# exactly that commit, and the tag is its version. Anything it cannot find
# out also stops it.
#
# Env: GITHUB_REF_NAME (the tag), GITHUB_REPOSITORY, GH_TOKEN (actions:
# read). Needs the full history and origin/main.
set -euo pipefail

die() {
  echo "release gate: $*" >&2
  exit 1
}

commit=$(git rev-parse HEAD)
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)
[ "$GITHUB_REF_NAME" = "v$version" ] || die "tag $GITHUB_REF_NAME, but Cargo.toml has version $version"
git merge-base --is-ancestor "$commit" refs/remotes/origin/main || die "$commit is not on main"

# A dispatched run may have run a few scenarios only, so it does not count.
runs=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs?head_sha=$commit&branch=main&status=success" \
  --jq '[.workflow_runs[] | select(.event == "push" or .event == "schedule")] | length') ||
  die "cannot read the CI runs of $commit"
[ "$runs" -ge 1 ] || die "ci.yml has not passed on $commit"
echo "release gate: $GITHUB_REF_NAME is $commit, on main, and CI passed"
