#!/usr/bin/env bash
# boot-vms.sh and wait-build.sh against fake limactl, gh and sleep.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export T
mkdir "$T/bin"
REAL_SLEEP=$(command -v sleep)
export REAL_SLEEP
bad=0
ok() { # WHAT, then the command that must hold
  local what=$1
  shift
  if "$@"; then echo "ok   $what"; else echo "FAIL $what"; sed 's/^/     /' "$T/log"; bad=1; fi
}

# limactl: notes its arguments. `start` answers once $TOGETHER are starting.
cat > "$T/bin/limactl" <<'EOF2'
#!/usr/bin/env bash
line=$(printf '%s|' "$@"); echo "$line" >> "$T/calls" # one write: they run side by side
[ "$1" != create ] || [ "$*" = "${*/$NO_CREATE/}" ] || exit 1
[ "$1" != start ] || [ "$*" = "${*/$NO_START/}" ] || exit 1
[ "$1" = start ] || exit 0
for _ in $(seq 50); do
  [ "$(grep -c '^start' "$T/calls")" -lt "$TOGETHER" ] || exit 0
  "$REAL_SLEEP" 0.1
done
exit 1
EOF2
# gh: line N of $T/jobs at the Nth call, the last one from then on.
cat > "$T/bin/gh" <<'EOF2'
#!/usr/bin/env bash
echo x >> "$T/asked"
case "$*" in *jobs*) ;; *) exit 2 ;; esac
line=$(head -n "$(wc -l < "$T/asked")" "$T/jobs" | tail -n 1)
[ "$line" != fail ] || { echo "HTTP 403: API rate limit exceeded" >&2; exit 1; }
while [ $# -gt 0 ]; do
  if [ "$1" = --jq ]; then exec jq -r "$2" <<< "$line"; fi
  shift
done
exit 2
EOF2
# shellcheck disable=SC2016 # the fake expands it
printf '#!/bin/sh\necho "$1" >> "$T/slept"\n' > "$T/bin/sleep"
chmod +x "$T/bin/"*

boot() { # MIRROR ARGS...
  : > "$T/calls"
  PATH="$T/bin:$PATH" TRUEROOT_VM_TAG=ci TRUEROOT_IMAGE_MIRROR=$1 \
    NO_CREATE=${NO_CREATE:-none} NO_START=${NO_START:-none} TOGETHER=${TOGETHER:-1} \
    bash "$here/boot-vms.sh" "${@:2}" > "$T/log" 2>&1
}
calls() { grep -cE -- "$1" "$T/calls"; }

TOGETHER=3 boot "" ubuntu2404 3
ok "it ends well" [ $? = 0 ]
ok "one VM per shard, by xtask's names" [ "$(calls '^create\|--tty=false\|--name=trueroot-ubuntu2404-ci-s[123]\|.*/vm/lima/ubuntu2404\.yaml\|$')" = 3 ]
ok "all start at once" [ "$(calls '^delete')" = 0 ]
boot "" ubuntu2404-nolsm 1
ok "one VM has no number, and the T1 leg uses the same image" \
  [ "$(calls '^create\|--tty=false\|--name=trueroot-ubuntu2404-nolsm-ci\|.*/vm/lima/ubuntu2404\.yaml\|$')" = 1 ]
boot "https://m.example/" alma9 1
ok "the mirror is asked first" [ "$(calls 'create.*--set\|\.images .*"https://m\.example/" \+ .*alma9\.yaml')" = 1 ]
NO_START=ci-s2 boot "" alma9 3
ok "a VM that does not start is left to xtask" [ "$?$(calls '^delete\|-f\|trueroot-alma9-ci-s2\|')$(calls '^delete')" = 011 ]
NO_CREATE=ci-s2 boot "" alma9 3
ok "so is one that cannot be made" [ "$?$(calls '^start.*ci-s2')$(calls '^start')" = 002 ]

# The step of ci.yml, with a nix that leaves a helper behind, as the real one
# does (its crash handler lives as long as the VMs) with the step's output open.
cat > "$T/bin/nix" <<'EOF2'
#!/usr/bin/env bash
"$REAL_SLEEP" 6 &
while [ "$1" != -c ]; do shift; done
exec "${@:2}"
EOF2
chmod +x "$T/bin/nix"
awk '/^      - / { on = 0 } /^      - id: boot$/ { on = 1 }
  on && sub(/^        run: */, "") { run = 1; if ($0 != "|") print; next } on && run { sub(/^ */, ""); print }' \
  "$here/../workflows/ci.yml" > "$T/step"
ok "ci.yml has the step" grep -q 'boot-vms\.sh' "$T/step"
step() {
  : > "$T/calls"
  (cd "$here/../.." && PATH="$T/bin:$PATH" TRUEROOT_VM_TAG=ci DISTRO=alma9 SHARDS=2 RUNNER_TEMP=$T \
    NO_CREATE=none NO_START=ci-s2 TOGETHER=1 bash -e "$T/step") 2>&1 | cat > "$T/log"
}
t0=$SECONDS
step
ok "the step ends although nix leaves a helper behind" [ $((SECONDS - t0)) -lt 5 ]
ok "and shows what the script said" grep -q 'ci-s2 did not start' "$T/log"

wait_build() { # `timeout`: a wait without an end is a failed case
  rm -f "$T"/{asked,slept}
  PATH="$T/bin:$PATH" REPO=o/r RUN_ID=7 GH_TOKEN=x timeout 30 bash "$here/wait-build.sh" > "$T/log" 2>&1
}
looks() { wc -l < "$T/asked"; }
job() { # CONCLUSION [UPLOAD]: the build job, and how its upload ended
  echo '{"jobs":[{"name":"check","conclusion":"failure"},{"name":"build","conclusion":'"$1"',"steps":[
    {"name":"build","conclusion":null},{"name":"upload the binaries","conclusion":'"${2:-null}"'}]}]}' | tr -d '\n'
  echo
}
upload=$(awk '/^      - / { name = "" } sub(/^      - name: /, "") { name = $0 } /uses: actions\/upload-artifact@/ { u = name }
  u && /^ *name: vm-binaries$/ { print u; exit }' "$here/../workflows/ci.yml")
ok "ci.yml has the step with that name" [ "$upload" = "upload the binaries" ]
{ job null; job null; job null '"success"'; } > "$T/jobs"
ok "it waits until the binaries are there" wait_build
ok "it looked three times, with one request each" [ "$(looks)$(wc -l < "$T/slept")" = 32 ]
ok "and at most six times a minute" [ "$(sort -n "$T/slept" | head -n 1)" -ge 10 ]
{ job null; job '"failure"'; } > "$T/jobs"
wait_build
ok "a build that failed ends the wait" [ $? = 1 ]
ok "and is named" grep -q '::error::.*build.*failure' "$T/log"
for c in cancelled skipped timed_out; do
  job "\"$c\"" > "$T/jobs"
  wait_build
  ok "so does one that is $c" [ $? = 1 ]
done
job '"success"' > "$T/jobs"
wait_build
ok "a build that passed without binaries is an error" [ $? = 1 ]
{ job '"success"'; job '"success"' '"success"'; } > "$T/jobs"
ok "but not when the step is listed a moment after the job" wait_build
job '"success"' '"success"' > "$T/jobs"
ok "a rerun leg takes the binaries of a build that passed before" wait_build
{ echo fail; echo '{"jobs":[]}'; job null '"success"'; } > "$T/jobs"
ok "a failed look is tried again" wait_build

echo fail > "$T/jobs"
wait_build
ok "without any answer it gives up" [ $? = 1 ]
ok "after some minutes" [ "$(awk '{ s += $1 } END { print (s >= 240 && s <= 600) }' "$T/slept")" = 1 ]
ok "and says so" grep -q '::error::no answer from GitHub about the build job' "$T/log"
ok "with what GitHub said" grep -q 'rate limit exceeded' "$T/log"
echo '{"jobs":[]}' > "$T/jobs"
wait_build
ok "the same when GitHub never lists a build job" [ $? = 1 ]
{ for _ in 1 2 3; do for _ in $(seq 20); do echo fail; done; job null; done; job null '"success"'; } > "$T/jobs"
ok "one answer starts the count again" wait_build

[ "$bad" = 0 ] && echo "all cases passed"
exit "$bad"
