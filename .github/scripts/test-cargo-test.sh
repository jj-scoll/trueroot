#!/usr/bin/env bash
# cargo-test.sh against a fake cargo and fake test binaries: every way a test
# run can go wrong must fail it, and each binary must run once, in the folder
# and with the environment and arguments that cargo gave it.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/cargo-test.sh"
T=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$T"' EXIT
fails=0
export T

# As cargo does with a runner set: name each test binary, then call the runner
# with it from the package's folder. Last a doctest, which rustdoc builds in a
# temporary folder and whose result it wants at once.
mkdir -p "$T/bin" "$T/tmp"
cat > "$T/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "$*" > "$T/cargo-args"
echo "   Compiling fake v0.1.0"
[ ! -e "$T/no-compile" ] || { echo "error: could not compile"; exit 101; }
echo "    Finished test profile"
runner=$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER
export CARGO_PKG_NAME=fake CARGO_PKG_DESCRIPTION=$'two\nlines "quoted" $HOME'
for b in "$T"/ws/target/debug/deps/*; do
  [ -e "$b" ] || continue
  echo "     Running tests/$(basename "$b").rs (target/debug/deps/$(basename "$b"))"
  [ "$(cat "$T/forget" 2>/dev/null)" != "$(basename "$b")" ] || continue
  (cd "$T/ws/crate" && $runner "$b" --nocapture 'two words') || exit 101
done
echo "   Doc-tests fake"
if [ -e "$T/tmp/doctest" ]; then
  (cd "$T/ws/crate" && $runner "$T/tmp/doctest") || { echo "error: doctest failed"; exit 101; }
fi
EOF
chmod +x "$T/bin/cargo"

# binary NAME [PATH]: a test binary with the body from stdin.
binary() {
  local f=${2:-$T/ws/target/debug/deps/$1}
  # shellcheck disable=SC2016 # the new script expands it, not this one
  { echo '#!/usr/bin/env bash'; echo 'echo "$(basename "$0")" >> "$T/ran"'; cat; } > "$f"
  chmod +x "$f"
}
ok='echo "test result: ok. 1 passed; 0 failed"'

# begin: an empty workspace.
begin() {
  rm -rf "$T/ws" "$T"/tmp/* "$T/ran" "$T/forget" "$T/no-compile" "$T"/seen* "$T/cargo-args"
  mkdir -p "$T/ws/target/debug/deps" "$T/ws/crate"
}

# expect pass|fail NAME [TEXT]: runs the script; TEXT must be in its output.
expect() {
  local want=$1 name=$2 text=${3:-} got
  if (cd "$T/ws" && PATH=$T/bin:$PATH TEST_JOBS=${jobs:-4} bash "$script" --workspace) > "$T/out" 2>&1; then
    got=pass
  else
    got=fail
  fi
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: want $want, got $got"
  elif [ -n "$text" ] && ! grep -qF -- "$text" "$T/out"; then
    echo "FAIL $name: no '$text' in the output"
  else
    echo "ok   $name"
    return 0
  fi
  sed 's/^/     | /' "$T/out"
  fails=$((fails + 1))
}

# also NAME COMMAND...: one more condition on the run before.
also() {
  local name=$1
  shift
  if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fails=$((fails + 1)); fi
}
ran() { [ "$(sort "$T/ran" 2>/dev/null | xargs)" = "$*" ]; }

begin
binary a <<< "$ok"
binary b <<< "$ok"
binary c <<< "pwd > '$T/seen'; echo \"\$CARGO_PKG_DESCRIPTION\" >> '$T/seen'; printf '%s\n' \"\$@\" >> '$T/seen'
env | grep -E '^(CARGO_TARGET_X86|CARGO_TEST_)' >> '$T/seen'; $ok"
expect pass "all pass" "3 test binaries passed"
also "each ran once" ran a b c
also "cargo got the arguments" grep -q -- '--workspace' "$T/cargo-args"
also "the folder, environment and arguments are cargo's" \
  diff - "$T/seen" <<< "$T/ws/crate"$'\ntwo\nlines "quoted" $HOME\n--nocapture\ntwo words'

begin
binary a <<< "echo 'test one ... FAILED'; exit 101"
binary b <<< "$ok"
expect fail "a failed binary" "a: exit 101"
also "the others still ran" ran a b
also "its output is shown" grep -q 'test one ... FAILED' "$T/out"

begin
binary a <<< "$ok"
binary b <<< "exit 0"
expect fail "exit 0 without a result" "b: exit 0, but no test result"

begin
binary a <<< "$ok; kill -9 \$\$"
binary b <<< "$ok"
expect fail "killed after its result" "a: exit 137"

begin
binary a <<< "$ok"
touch "$T/no-compile"
expect fail "the build fails" "could not compile"
also "nothing ran" ran

begin
binary a <<< "$ok"
binary b <<< "$ok"
echo b > "$T/forget"
expect fail "cargo names a binary and does not hand it over" "b: named by cargo, but did not run"

begin
expect fail "no test binary at all" "no test binary"

begin
binary a <<< "$ok"
binary doctest "$T/tmp/doctest" <<< "exit 1"
expect fail "a failed doctest" "doctest failed"
also "the binaries still ran" ran a doctest

begin
binary a <<< "$ok"
binary doctest "$T/tmp/doctest" <<< "$ok"
expect pass "a good doctest is not counted as a binary" "1 test binary passed"

# Each needs to see the other at work within a second.
together() {
  begin
  binary a <<< "touch '$T/seen-a'; for i in \$(seq 20); do [ ! -e '$T/seen-b' ] || { $ok; exit; }; sleep 0.05; done; exit 3"
  binary b <<< "touch '$T/seen-b'; for i in \$(seq 20); do [ ! -e '$T/seen-a' ] || { $ok; exit; }; sleep 0.05; done; exit 3"
}
together
jobs=2 expect pass "two at once"
together
jobs=1 expect fail "one at a time with TEST_JOBS=1" "a: exit 3"

if [ "$fails" -gt 0 ]; then
  echo "$fails case(s) failed"
  exit 1
fi
echo "all cases passed"
