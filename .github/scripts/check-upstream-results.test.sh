#!/usr/bin/env bash
#
# Hermetic tests for .github/scripts/check-upstream-results.sh, the test gate's
# verdict over its `needs` results, plus guards that ci.yml states the PR exemption
# for the macOS legs in exactly two places and that every site depending on it reads
# the shared value.

set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TARGET="$script_dir/check-upstream-results.sh"
readonly CI="$script_dir/../workflows/ci.yml"

work="$(mktemp -d)" || { echo "cannot create temp dir" >&2; exit 1; }
trap 'rm -rf "$work"' EXIT

pass=0
fail=0

report() {
  local label="$1" ok="$2" detail="${3:-}"
  if [ "$ok" -eq 0 ]; then
    echo "ok   $label"
    pass=$((pass + 1))
  else
    echo "FAIL $label${detail:+ — $detail}"
    fail=$((fail + 1))
  fi
}

# needs as toJSON(needs) renders it: one object per upstream job, result and outputs.
needs() { # job=result ...
  local first=1 pair
  printf '{'
  for pair in "$@"; do
    [ "$first" -eq 1 ] || printf ','
    first=0
    printf '"%s":{"result":"%s","outputs":{}}' "${pair%%=*}" "${pair#*=}"
  done
  printf '}'
}

out="$work/out"
verdict() { # MACOS_LEGS NEEDS
  if [ "$#" -ge 2 ]; then
    MACOS_LEGS="$1" NEEDS="$2" bash "$TARGET" > "$out" 2>&1
  else
    env -u NEEDS MACOS_LEGS="$1" bash "$TARGET" > "$out" 2>&1
  fi
  rc=$?
}

expect() { # label want-rc MACOS_LEGS [NEEDS]
  local label="$1" want="$2"
  shift 2
  verdict "$@"
  if [ "$rc" -eq "$want" ]; then report "$label" 0
  else report "$label" 1 "rc=$rc want=$want out=$(cat "$out")"; fi
}

readonly ALL_OK=(gate-cli=success test-ts=success test-go=success test-go-race=success)

expect "every job succeeded, legs run: pass" 0 true "$(needs "${ALL_OK[@]}" test-archive-macos=success)"
expect "every job succeeded, legs exempt: pass" 0 false "$(needs "${ALL_OK[@]}" test-archive-macos=success)"
expect "macOS skipped on a pull request: pass" 0 false "$(needs "${ALL_OK[@]}" test-archive-macos=skipped)"
expect "macOS skipped where the legs should run: fail" 1 true "$(needs "${ALL_OK[@]}" test-archive-macos=skipped)"
expect "another job skipped while macOS is exempt: fail" 1 false \
  "$(needs gate-cli=success test-ts=skipped test-go=success test-go-race=success test-archive-macos=skipped)"
expect "macOS failed on a pull request: fail" 1 false "$(needs "${ALL_OK[@]}" test-archive-macos=failure)"
expect "macOS refused (cancelled) on a pull request: fail" 1 false "$(needs "${ALL_OK[@]}" test-archive-macos=cancelled)"
expect "a test job failed: fail" 1 true "$(needs gate-cli=success test-ts=success test-go=failure test-go-race=success test-archive-macos=success)"
expect "a test job was cancelled: fail" 1 true "$(needs gate-cli=success test-ts=cancelled test-go=success test-go-race=success test-archive-macos=success)"
expect "an unknown result: fail" 1 true "$(needs "${ALL_OK[@]}" test-archive-macos=neutral)"
expect "a job with no result: fail" 1 true '{"gate-cli":{"outputs":{}}}'
expect "empty needs object: fail" 1 true '{}'
expect "needs is not JSON: fail" 1 true 'not json'
expect "needs is a JSON array: fail" 1 true '[]'
expect "needs is unset: fail" 1 true
expect "MACOS_LEGS is neither true nor false: fail" 1 "" "$(needs "${ALL_OK[@]}" test-archive-macos=skipped)"

verdict true "$(needs gate-cli=success test-ts=success test-go=failure test-go-race=skipped test-archive-macos=success)"
if grep -q '^::error::.*test-go failure' "$out" && grep -q '^::error::.*test-go-race skipped' "$out" \
  && ! grep -q 'gate-cli' "$out"; then
  report "names each job that did not succeed, and only those" 0
else report "names each job that did not succeed, and only those" 1 "$(cat "$out")"; fi

# --- guards: the rule is stated in two places in ci.yml, and its readers use it ---
job_block() { awk -v j="$1" '$0 == "  " j ":" {f = 1; print; next} f && /^  [A-Za-z0-9_-]+:$/ {exit} f' "$CI"; }
step_block() { job_block "$1" | awk -v s="      - name: $2" '$0 == s {f = 1; next} f && /^      - / {exit} f'; }
readonly RULE="github.event_name != 'pull_request'"

env_line="$(awk '/^env:$/ {f = 1; next} f && /^[^ #]/ {exit} f && /^  MACOS_LEGS:/' "$CI")"
if [ "$env_line" = "  MACOS_LEGS: \${{ $RULE }}" ]; then report "guard: workflow env states the rule once" 0
else report "guard: workflow env states the rule once" 1 "got: $env_line"; fi

macos_if="$(job_block test-archive-macos | grep '^    if:')"
if [ "$macos_if" = "    if: $RULE" ]; then report "guard: the macOS job's if states the same rule" 0
else report "guard: the macOS job's if states the same rule" 1 "got: $macos_if"; fi

if job_block test-archive-macos | grep -B1 -x '    if: .*' | grep -q '^    #'; then
  report "guard: the macOS job's if says why" 0
else report "guard: the macOS job's if says why" 1; fi

count="$(grep -cE "github\.event_name|'pull_request'|github\.(base_ref|head_ref|event\.pull_request|event\.number)|refs/pull|GITHUB_EVENT_NAME" "$CI")"
if [ "$count" -eq 2 ]; then report "guard: no third copy of the rule, in any spelling" 0
else report "guard: no third copy of the rule, in any spelling" 1 "a pull-request test appears on $count lines"; fi

if job_block gate-hdf-tests | grep -q '^    needs: \[.*test-archive-macos.*\]$'; then
  report "guard: the gate still needs the macOS job" 0
else report "guard: the gate still needs the macOS job" 1; fi

verdict_step="$(step_block gate-hdf-tests 'Fail if any upstream test job did not succeed')"
if printf '%s\n' "$verdict_step" | grep -qxF "          NEEDS: \${{ toJSON(needs) }}" \
  && printf '%s\n' "$verdict_step" | grep -q '^          bash \.github/scripts/check-upstream-results\.sh && exit 0$' \
  && ! printf '%s\n' "$verdict_step" | grep -q '^        if:'; then
  report "guard: the gate's verdict comes from the script, on every run" 0
else report "guard: the gate's verdict comes from the script, on every run" 1 "$verdict_step"; fi

# Splits a site's lines on macOS mentions inside and outside its `if [ "$MACOS_LEGS" =
# true ]` block (one-line or multi-line, ended by the fi at the if's indentation). An
# else or elif in the block counts as outside: its branch runs when the legs did not.
macos_split() {
  awk '
    index($0, "if [ \"$MACOS_LEGS\" = true ]; then") {
      blocks++
      if ($0 ~ /; fi$/) { if (tolower($0) ~ /macos/) inside++; next }
      depth = match($0, /[^ ]/); f = 1; next
    }
    f && match($0, /[^ ]/) == depth && $0 ~ /^ *fi$/ { f = 0; next }
    f && $0 ~ /^ *(else|elif)( |$)/ { branches++ }
    tolower($0) ~ /macos/ { if (f) inside++; else outside++ }
    END { printf "%d %d %d\n", blocks, inside + 0, outside + branches }
  '
}
check_site() { # label text
  local blocks inside outside
  read -r blocks inside outside <<<"$(printf '%s\n' "$2" | macos_split)"
  if [ "$blocks" -eq 1 ] && [ "$inside" -gt 0 ] && [ "$outside" -eq 0 ]; then
    report "guard: $1 names macOS only inside its MACOS_LEGS block" 0
  else report "guard: $1 names macOS only inside its MACOS_LEGS block" 1 "blocks=$blocks inside=$inside outside=$outside"; fi
}
check_site "'Every test leg must have reported'" "$(step_block gate-hdf-tests 'Every test leg must have reported')"
check_site "'Apply the test policy'" "$(step_block gate-hdf-tests 'Apply the test policy')"
check_site "package-evidence's completeness check" \
  "$(job_block package-evidence | awk '/check_nonempty_glob\(\) \{/ {f = 1} f')"

if step_block gate-hdf-tests 'Apply the test policy' | grep -q 'shopt -s failglob'; then
  report "guard: the test policy still fails on a missing leg's documents" 0
else report "guard: the test policy still fails on a missing leg's documents" 1; fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
