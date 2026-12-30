#!/bin/bash
# Starts one EC2 box per job key, each running a single-use (JIT) GitHub
# Actions runner, then waits until every runner is online. Called by the
# `launch` jobs in .github/workflows/ci.yml and bench.yml and by
# ci-reclaimed.yml, which have already assumed the trueroot-ci-runner role.
#
# Env: KEYS (space-separated job keys, e.g. "check build vm-debian12"; empty
# launches nothing), LIFETIME_MIN (minutes after boot at which a box powers
# itself off whatever it is doing; default 60), RUNNER_LAUNCH_TEMPLATE (the
# launch template id), RUNNER_SUBNETS (space-separated subnet ids, tried in
# order; both from repo secrets), RUN_ID, RUN_ATTEMPT, REPO
# (owner/name), MARKETS (the markets to try, in order; default "spot
# on-demand"), LABELS (JSON object job key -> the runs-on label its runner
# must carry; a key without one gets its runner's name; default {}),
# GH_TOKEN (the RUNNER_PAT: used only by `gh api` here, never printed),
# GITHUB_OUTPUT, RUNNER_TEMP.
#
# Writes `labels`, a JSON object job key -> runs-on label, to GITHUB_OUTPUT.
# Each label ends in a random nonce, so it cannot be predicted from the run
# id and no other workflow's `runs-on` can be aimed at one of these boxes.
set -euo pipefail

: "${KEYS?}" "${RUN_ID:?}" "${RUN_ATTEMPT:?}" "${REPO:?}" "${GH_TOKEN:?}" "${GITHUB_OUTPUT:?}" "${RUNNER_TEMP:?}"
: "${RUNNER_LAUNCH_TEMPLATE:?}" "${RUNNER_SUBNETS:?}"

LAUNCH_TEMPLATE=$RUNNER_LAUNCH_TEMPLATE
# Space-separated, tried in order (default VPC, ca-central-1a, 1d, 1b).
read -r -a SUBNETS <<< "$RUNNER_SUBNETS"
SPOT='MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate}'
# How long the runners get to come online (boot, download, register).
ONLINE_TIMEOUT_S=600
LIFETIME_MIN=${LIFETIME_MIN:-60}
if ! [[ $LIFETIME_MIN =~ ^[1-9][0-9]*$ ]]; then
  echo "::error::LIFETIME_MIN must be a positive integer, got '$LIFETIME_MIN'"
  exit 1
fi

MARKETS=${MARKETS:-spot on-demand}
LABELS=${LABELS:-'{}'}

here=$(cd "$(dirname "$0")" && pwd)
template=$(<"$here/user-data.sh")
template=${template//@LIFETIME_MIN@/$LIFETIME_MIN}
nonce=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
work=$(mktemp -d "$RUNNER_TEMP/launch.XXXXXX")
trap 'rm -rf "$work"' EXIT

# launch KEY NAME: each market of MARKETS in turn, in each subnet. Fails
# only when every attempt fails.
launch() {
  local key=$1 name=$2 market subnet id err
  local userdata=$work/$1.user-data errfile=$work/$1.err
  local tags="ResourceType=instance,Tags=[{Key=project,Value=trueroot-ci},{Key=managed-by,Value=manual},{Key=Name,Value=$name},{Key=gh-run-id,Value=$RUN_ID},{Key=gh-run-attempt,Value=$RUN_ATTEMPT},{Key=gh-job,Value=$key}]"
  for market in $MARKETS; do
    for subnet in "${SUBNETS[@]}"; do
      local args=(ec2 run-instances
        --launch-template "LaunchTemplateId=$LAUNCH_TEMPLATE"
        --subnet-id "$subnet"
        --user-data "file://$userdata"
        --tag-specifications "$tags"
        --query 'Instances[0].InstanceId' --output text)
      if [ "$market" = spot ]; then args+=(--instance-market-options "$SPOT"); fi
      if id=$(aws "${args[@]}" 2>"$errfile"); then
        echo "$key: launched $id ($market, $subnet)"
        return 0
      fi
      err=$(tail -n 3 "$errfile")
      echo "$key: $market in $subnet failed: $err"
    done
  done
  echo "::error::$key: no box could be launched ($MARKETS, all subnets)"
  return 1
}

# box KEY: a runner and the box for it. Leaves its name and label in $work.
box() {
  local key=$1 name label resp jit rlabels
  # At most 62 characters for the longest key (dist-aarch64-unknown-linux-musl).
  name="tr-$RUN_ID-$RUN_ATTEMPT-$key-$nonce"
  label=$(jq -r --arg k "$key" --arg n "$name" '.[$k] // $n' <<< "$LABELS")
  # One call returns the JIT config and the labels GitHub gave the runner
  # (tab-separated); only the labels are printed.
  # work_folder ../work puts the workspace at /home/runner/work/<repo>/<repo>,
  # GitHub's hosted depth. actions/cache stores paths relative to the
  # workspace, so at the default (actions-runner/_work, one level deeper)
  # a hosted-saved Nix cache unpacks beside /nix instead of into it.
  resp=$(gh api -X POST "repos/$REPO/actions/runners/generate-jitconfig" \
    -f "name=$name" -F runner_group_id=1 -f "labels[]=$label" -f work_folder=../work \
    --jq '[.encoded_jit_config, (.runner.labels | map(.name) | join(","))] | @tsv')
  jit=${resp%%$'\t'*}
  echo "::add-mask::$jit"
  rlabels=${resp#*$'\t'}
  [ "$rlabels" != "$resp" ] || rlabels='(none returned)'
  echo "$key: runner $name, labels: $rlabels"
  # It is spliced into a single-quoted shell string: base64 only.
  if ! [[ $jit =~ ^[A-Za-z0-9+/=]+$ ]]; then
    echo "::error::$key: unexpected JIT config format"
    exit 1
  fi
  (umask 077 && printf '%s\n' "${template//@JIT_CONFIG@/"$jit"}" > "$work/$key.user-data")
  launch "$key" "$name"
  rm -f "$work/$key.user-data"
  printf '%s\n' "$label" > "$work/$key.label"
  printf '%s\n' "$name" > "$work/$key.name"
}

# Side by side: one after another, five boxes took 12 s to ask for.
pids=()
for key in $KEYS; do
  box "$key" &
  pids+=("$!")
done
failed=
for pid in "${pids[@]}"; do
  wait "$pid" || failed=1
done
# The cleanup job deletes the boxes of a launch that failed.
[ -z "$failed" ] || exit 1

labels='{}'
names=()
for key in $KEYS; do
  labels=$(jq -c --arg k "$key" --arg v "$(<"$work/$key.label")" '. + {($k): $v}' <<< "$labels")
  names+=("$(<"$work/$key.name")")
done

if [ "${#names[@]}" -eq 0 ]; then
  echo "no job needs a box"
  echo "labels=$labels" >> "$GITHUB_OUTPUT"
  exit 0
fi

# A runner that never comes online would leave its job queued (for up to
# 24 h) instead of failing, so fail here instead.
deadline=$((SECONDS + ONLINE_TIMEOUT_S))
while :; do
  # A failed listing (a transient 403 has been seen) is tried again until
  # the deadline, not fatal.
  if ! online=$(gh api "repos/$REPO/actions/runners?per_page=100" --paginate \
    --jq ".runners[] | select(.name | endswith(\"-$nonce\")) | select(.status == \"online\") | .name"); then
    echo "::warning::listing runners failed; trying again"
    online=
  fi
  missing=()
  for n in "${names[@]}"; do
    grep -qxF "$n" <<< "$online" || missing+=("$n")
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    echo "all ${#names[@]} runners online"
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "::error::runners not online after ${ONLINE_TIMEOUT_S}s: ${missing[*]}"
    exit 1
  fi
  sleep 3
done

echo "labels=$labels" >> "$GITHUB_OUTPUT"
