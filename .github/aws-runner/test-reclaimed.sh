#!/usr/bin/env bash
# reclaimed.sh against fake gh and aws: which boxes a failed run needs again.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

# gh api ... --jq FILTER: the filter over the jobs fixture.
cat > "$tmp/bin/gh" <<'SH'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  if [ "$1" = --jq ]; then exec jq -c "$2" "$FAKE_STATE/jobs"; fi
  shift
done
echo "fake gh: no --jq" >&2
exit 2
SH
# aws ec2 describe-instances: the boxes fixture, cut to the attempt asked for.
cat > "$tmp/bin/aws" <<'SH'
#!/usr/bin/env bash
attempt=null
for a in "$@"; do
  case "$a" in Name=tag:gh-run-attempt,Values=*) attempt=${a##*=} ;; esac
done
jq -c --argjson a "$attempt" 'map(select($a == null or .[3] == $a) | .[0:3])' "$FAKE_STATE/boxes"
SH
chmod +x "$tmp/bin/"*

SPOT=Server.SpotInstanceTermination
DONE=Client.InstanceInitiatedShutdown

# The step of a vm leg that ends in an error when build is lost.
WAIT="wait for the binaries"
grep -qxF "      - name: $WAIT" "$here/../workflows/ci.yml" ||
  { echo "FAIL: ci.yml has no step '$WAIT'"; exit 1; }

# job NAME CONCLUSION LABEL [WAITED] and box REASON KEY [ATTEMPT]: one entry of
# a fixture. WAITED: how the wait for build ended; the tests follow it.
job() {
  jq -nc --arg n "$1" --arg c "$2" --arg l "$3" --arg w "${4:-success}" --arg wait "$WAIT" \
    '{name: $n, conclusion: $c, labels: [$l], steps: (if $n | startswith("vm (") then
      [{name: $wait, conclusion: $w},
       {name: "vmtest", conclusion: (if $w == "success" then $c else "skipped" end)}] else [] end)}'
}
box() { jq -nc --arg r "$1" --arg k "$2" --argjson a "${3:-1}" '[$r, $k, "tr-7-\($a)-\($k)-abc", $a]'; }

# expect WHAT WANT: run the script on the fixtures; WANT is its labels output.
expect() {
  jq -s '{jobs: .}' "$tmp/jobs.l" > "$tmp/jobs"
  jq -s . "$tmp/boxes.l" > "$tmp/boxes"
  : > "$tmp/out"
  if ! PATH="$tmp/bin:$PATH" FAKE_STATE="$tmp" RUN_ID=7 REPO=o/r GH_TOKEN=x \
    GITHUB_OUTPUT="$tmp/out" bash "$here/reclaimed.sh" > "$tmp/log" 2>&1; then
    cat "$tmp/log"; echo "FAIL: $1: exited non-zero"; exit 1
  fi
  if [ "$(cat "$tmp/out")" != "labels=$2" ]; then
    cat "$tmp/log" "$tmp/out"; echo "FAIL: $1: want labels=$2"; exit 1
  fi
  echo "ok: $1"
}

{ job launch success ubuntu-latest; job check success tr-7-1-check-abc
  job nixos failure tr-7-1-nixos-abc; job cleanup success ubuntu-latest
  job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $DONE check; box $SPOT nixos; } > "$tmp/boxes.l"
expect "a job on a reclaimed box gets a new box" '{"nixos":"tr-7-1-nixos-abc"}'

{ box $DONE check; box $DONE nixos; } > "$tmp/boxes.l"
expect "a real failure is not rerun" '{}'

{ job nixos failure tr-7-1-nixos-abc; job check failure tr-7-1-check-abc
  job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $DONE check; box $SPOT nixos; } > "$tmp/boxes.l"
expect "a real failure beside a reclaim is not rerun" '{}'

# build lost: its vm legs were skipped (one job, not on a box label), and
# cleanup terminated their boxes, so they need new ones too.
{ job check success tr-7-1-check-abc; job build failure tr-7-1-build-abc
  job vm skipped ubuntu-latest; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $DONE check; box $SPOT build; box Client.UserInitiatedShutdown vm-alma9; } > "$tmp/boxes.l"
expect "jobs skipped after a lost build get boxes too" \
  '{"build":"tr-7-1-build-abc","vm-alma9":"tr-7-1-vm-alma9-abc"}'

# The vm legs do not wait for build to end, so one that was lost fails them
# too, on boxes that are fine.
{ job check success tr-7-1-check-abc; job build failure tr-7-1-build-abc
  job "vm (alma9)" failure tr-7-1-vm-alma9-abc failure; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $DONE check; box $SPOT build; box $DONE vm-alma9; } > "$tmp/boxes.l"
expect "a vm leg without a build is rerun with it" \
  '{"build":"tr-7-1-build-abc","vm-alma9":"tr-7-1-vm-alma9-abc"}'

# build can be lost after its upload: the legs had their binaries then, and
# what failed is the tests.
{ job check success tr-7-1-check-abc; job build failure tr-7-1-build-abc
  job "vm (alma9)" failure tr-7-1-vm-alma9-abc; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
expect "a real vm failure before build was lost is not rerun" '{}'

{ job build failure tr-7-1-build-abc; job "vm (alma9)" failure tr-7-1-vm-alma9-abc failure
  job "vm (debian12)" failure tr-7-1-vm-debian12-abc; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $SPOT build; box $DONE vm-alma9; box $DONE vm-debian12; } > "$tmp/boxes.l"
expect "nor beside a leg that got no binaries" '{}'

{ job build failure tr-7-1-build-abc; job "vm (alma9)" success tr-7-1-vm-alma9-abc
  job "vm (debian12)" failure tr-7-1-vm-debian12-abc failure; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
expect "a leg that passed before build was lost is not rerun" \
  '{"build":"tr-7-1-build-abc","vm-debian12":"tr-7-1-vm-debian12-abc"}'

{ box $DONE check; box $DONE build; box $DONE vm-alma9; } > "$tmp/boxes.l"
expect "a vm leg after a build that failed is not rerun" '{}'

{ job check failure tr-7-1-check-abc; job build failure tr-7-1-build-abc
  job "vm (alma9)" failure tr-7-1-vm-alma9-abc failure; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $DONE check; box $SPOT build; box $DONE vm-alma9; } > "$tmp/boxes.l"
expect "a real failure beside a lost build is not rerun" '{}'

{ job build success tr-7-1-build-abc; job "vm (alma9)" failure tr-7-1-vm-alma9-abc
  job "vm (debian12)" failure tr-7-1-vm-debian12-abc; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $DONE build; box $SPOT vm-alma9; box $DONE vm-debian12; } > "$tmp/boxes.l"
expect "a real vm failure beside a lost vm leg is not rerun" '{}'

{ job launch failure ubuntu-latest; job check skipped ubuntu-latest
  job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
: > "$tmp/boxes.l"
expect "a failed launch is not rerun" '{}'

# A box reclaimed after its job passed leaves nothing to rerun.
{ job check success tr-7-1-check-abc; job cleanup failure ubuntu-latest
  job ci-ok success ubuntu-latest; } > "$tmp/jobs.l"
box $SPOT check > "$tmp/boxes.l"
expect "a reclaim after the job passed is not rerun" '{}'

# ci-reclaimed itself re-run by hand: the boxes of its first try are listed
# too, but the lost job still waits for its attempt 1 label.
{ job nixos failure tr-7-1-nixos-abc; job ci-ok failure ubuntu-latest; } > "$tmp/jobs.l"
{ box $SPOT nixos; box Client.UserInitiatedShutdown nixos 2; } > "$tmp/boxes.l"
expect "boxes of an earlier relaunch are ignored" '{"nixos":"tr-7-1-nixos-abc"}'
