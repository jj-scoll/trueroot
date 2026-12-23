#!/usr/bin/env bash
# release-gate.sh in a scratch repository with a stub `gh`: only a reviewed,
# tested commit under its own version's tag may become a release.
set -euo pipefail

gate="$(cd "$(dirname "$0")" && pwd)/release-gate.sh"
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
fails=0

mkdir "$T/bin"
# RUNS: what the API answers, "<head sha> <event>" per successful ci.yml run
# on main; FAIL: the call fails.
cat >"$T/bin/gh" <<'STUB'
#!/usr/bin/env bash
[ "$RUNS" != FAIL ] || exit 1
query="" jq=""
while [ $# -gt 0 ]; do
  case $1 in
    --jq) jq=$2; shift ;;
    repos/o/r/actions/workflows/ci.yml/runs\?*) query=${1#*\?} ;;
  esac
  shift
done
[[ "&$query&" == *"&branch=main&"* && "&$query&" == *"&status=success&"* ]] || exit 1
sha=$(sed -n 's/.*head_sha=\([0-9a-f]*\).*/\1/p' <<<"$query")
awk -v s="$sha" '$1 == s { print $2 }' <<<"$RUNS" |
  jq -Rn '{workflow_runs: [inputs | {event: .}]}' | jq -r "$jq"
STUB
chmod +x "$T/bin/gh"
export PATH="$T/bin:$PATH" GITHUB_REPOSITORY=o/r

export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.org
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.org
git init -q -b main "$T/repo"
cd "$T/repo"
printf '[workspace.package]\nversion = "1.2.0-rc.1"\n\n[workspace.dependencies]\nx = { version = "9" }\n' >Cargo.toml
git add . && git commit -qm one
main=$(git rev-parse HEAD)
git update-ref refs/remotes/origin/main HEAD
git checkout -q -b side && git commit -q --allow-empty -m two
side=$(git rev-parse HEAD)

# expect pass|fail NAME COMMIT TAG RUNS
expect() {
  local want=$1 name=$2 got
  git checkout -q "$3"
  if GITHUB_REF_NAME=$4 RUNS=$5 bash "$gate" >"$T/out" 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want $want, got $got"
    cat "$T/out"
    fails=$((fails + 1))
  fi
}

V=v1.2.0-rc.1
expect pass "on main, CI passed"             "$main" "$V" "$main push"
expect pass "on main, the nightly passed"    "$main" "$V" "$main schedule"
expect fail "tag is not the version"         "$main" v9 "$main push"
expect fail "commit is not on main"          "$side" "$V" "$side push"
expect fail "CI has not passed"              "$main" "$V" ""
expect fail "CI passed on another commit"    "$main" "$V" "$side push"
expect fail "only a dispatched run passed"   "$main" "$V" "$main workflow_dispatch"
expect fail "the API call failed"            "$main" "$V" FAIL
git update-ref -d refs/remotes/origin/main
expect fail "main is not known"              "$main" "$V" "$main push"

if [ "$fails" -gt 0 ]; then
  echo "$fails case(s) failed"
  exit 1
fi
echo "all cases passed"
