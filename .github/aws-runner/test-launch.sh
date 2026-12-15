#!/usr/bin/env bash
# launch.sh against fake gh, aws and sleep: a runner listing that fails
# once (a transient 403) must not fail the launch.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

cat > "$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
# generate-jitconfig: remember the runner's name. The runner listing:
# fail the first time, then list every remembered name.
state=$FAKE_STATE
case "$*" in
  *generate-jitconfig*)
    for a in "$@"; do
      case "$a" in name=*) echo "${a#name=}" >> "$state/names" ;; esac
    done
    printf 'QUJD\tself-hosted\n'
    ;;
  *actions/runners*)
    if [ ! -e "$state/listed" ]; then
      touch "$state/listed"
      echo "gh: Resource not accessible by integration (HTTP 403)" >&2
      exit 1
    fi
    cat "$state/names"
    ;;
  *) echo "fake gh: unexpected: $*" >&2; exit 2 ;;
esac
EOF
cat > "$tmp/bin/aws" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE_STATE/aws-args"
echo i-0123456789abcdef0
EOF
printf '#!/bin/sh\n:\n' > "$tmp/bin/sleep"
chmod +x "$tmp/bin/"*

# The launch template and subnets come from the environment (repo
# secrets), never from this repository: without them, launch fails.
if PATH="$tmp/bin:$PATH" FAKE_STATE="$tmp" KEYS="a" RUN_ID=1 RUN_ATTEMPT=1 \
  REPO=o/r GH_TOKEN=x GITHUB_OUTPUT="$tmp/unused" RUNNER_TEMP="$tmp" \
  bash "$here/launch.sh" > "$tmp/log" 2>&1; then
  cat "$tmp/log"
  echo "FAIL: launch.sh ran without RUNNER_LAUNCH_TEMPLATE and RUNNER_SUBNETS"
  exit 1
fi
rm -f "$tmp/aws-args" "$tmp/names" "$tmp/listed"

out=$tmp/github-output
if ! PATH="$tmp/bin:$PATH" FAKE_STATE="$tmp" KEYS="a b" RUN_ID=1 RUN_ATTEMPT=1 \
  REPO=o/r GH_TOKEN=x GITHUB_OUTPUT="$out" RUNNER_TEMP="$tmp" \
  RUNNER_LAUNCH_TEMPLATE=lt-test RUNNER_SUBNETS="subnet-x subnet-y" \
  bash "$here/launch.sh" > "$tmp/log" 2>&1; then
  cat "$tmp/log"
  echo "FAIL: launch.sh exited non-zero after one failed runner listing"
  exit 1
fi
grep -q 'all 2 runners online' "$tmp/log" || { cat "$tmp/log"; echo "FAIL: runners not reported online"; exit 1; }
grep -q '^labels=' "$out" || { echo "FAIL: no labels output"; exit 1; }
grep -q 'LaunchTemplateId=lt-test' "$tmp/aws-args" || { cat "$tmp/aws-args"; echo "FAIL: launch template not taken from RUNNER_LAUNCH_TEMPLATE"; exit 1; }
grep -q -- '--subnet-id subnet-x' "$tmp/aws-args" || { cat "$tmp/aws-args"; echo "FAIL: subnet not taken from RUNNER_SUBNETS"; exit 1; }
echo "ok: launch template and subnets come from the environment"
echo "ok: a failed runner listing is retried"
