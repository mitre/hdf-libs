#!/usr/bin/env bash
#
# Hermetic tests for .github/scripts/explain-refused-runners.sh against a fake gh
# that serves fixture JSON and applies --jq with real jq, plus wiring checks on how
# gate-hdf-tests calls it. Annotation messages are GitHub's own, captured verbatim.

set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TARGET="$script_dir/explain-refused-runners.sh"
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

readonly REPO=mitre/hdf-libs RUN=51378995183 ATTEMPT=2
readonly JOBS_KEY="repos_${REPO//\//_}_actions_runs_${RUN}_attempts_${ATTEMPT}_jobs"
readonly REFUSED_MSG='The job was not acquired by Runner of type hosted even after multiple attempts'
readonly CAPACITY_MSG='Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.'
readonly SUPERSEDED_MSG='Canceling since a higher priority waiting request for ci-refs/pull/685/merge exists'

setup_case() {
  case_dir="$work/$1"
  bin="$case_dir/bin"
  fixtures="$case_dir/fixtures"
  gh_log="$case_dir/gh.log"
  out="$case_dir/stdout"
  mkdir -p "$bin" "$fixtures"
  : > "$gh_log"

  cat > "$bin/gh" <<'GH'
#!/usr/bin/env bash
# Serves $FAKE_GH_DIR/<path with / as _>.json, or fails if a matching .fail exists.
[ "${1:-}" = api ] || { echo "fake gh: unexpected: $*" >&2; exit 2; }
shift
url="" jq_expr=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --paginate) ;;
    --jq) shift; jq_expr="$1" ;;
    *) url="$1" ;;
  esac
  shift
done
printf '%s\n' "$url" >> "$FAKE_GH_LOG"
path="${url%%\?*}"
key="${path//\//_}"
[ -e "$FAKE_GH_DIR/$key.fail" ] && exit 1
file="$FAKE_GH_DIR/$key.json"
[ -f "$file" ] || { echo "fake gh: no fixture for $url" >&2; exit 1; }
if [ -n "$jq_expr" ]; then jq -r "$jq_expr" "$file"; else cat "$file"; fi
GH
  chmod +x "$bin/gh"
}

# One job object as the jobs endpoint returns it, reduced to the fields read.
job() { # id name conclusion steps runner
  local runner="null"
  [ -n "$5" ] && runner="\"$5\""
  printf '{"id":%s,"name":"%s","conclusion":"%s","steps":%s,"runner_name":%s}' "$1" "$2" "$3" "$4" "$runner"
}

jobs_fixture() {
  local IFS=,
  printf '{"total_count":%s,"jobs":[%s]}\n' "$#" "$*" > "$fixtures/$JOBS_KEY.json"
}

annotations_fixture() { # id message...
  local id="$1" first=1 m
  shift
  {
    printf '['
    for m in "$@"; do
      [ "$first" -eq 1 ] || printf ','
      first=0
      case "$m" in
        "$CAPACITY_MSG") printf '{"annotation_level":"notice","message":"%s"}' "$m" ;;
        *) printf '{"annotation_level":"failure","message":"%s"}' "$m" ;;
      esac
    done
    printf ']\n'
  } > "$fixtures/repos_${REPO//\//_}_check-runs_${id}_annotations.json"
}

run_case() {
  PATH="$bin:$PATH" FAKE_GH_DIR="$fixtures" FAKE_GH_LOG="$gh_log" \
    GITHUB_REPOSITORY="${CASE_REPO-$REPO}" GITHUB_RUN_ID="${CASE_RUN-$RUN}" \
    GITHUB_RUN_ATTEMPT="${CASE_ATTEMPT-$ATTEMPT}" \
    bash "$TARGET" > "$out" 2>&1
  rc=$?
}

ok_steps='[{"name":"Set up job"}]'

# --- 1. a refused leg is named, and the script still exits 0 ---
setup_case refused
jobs_fixture "$(job 11 'Test archive access (macos-15)' cancelled '[]' '')" \
  "$(job 12 'Test archive access (macos-15-intel)' success "$ok_steps" 'GitHub Actions 7')"
annotations_fixture 11 "$REFUSED_MSG" "$CAPACITY_MSG"
run_case
if [ "$rc" -eq 0 ] && grep -qF '::error::Test archive access (macos-15) was never given a runner' "$out"; then
  report "refused leg: named in an error, exit 0" 0
else report "refused leg: named in an error, exit 0" 1 "rc=$rc out=$(cat "$out")"; fi
if ! grep -q 'macos-15-intel' "$out"; then report "refused leg: the leg that ran is not named" 0
else report "refused leg: the leg that ran is not named" 1 "$(cat "$out")"; fi

# --- 2. a job cancelled because the run was superseded is not called refused ---
setup_case superseded
jobs_fixture "$(job 21 'Test TypeScript (windows-latest)' cancelled "$ok_steps" 'GitHub Actions 3')"
annotations_fixture 21 "$SUPERSEDED_MSG"
run_case
if [ "$rc" -eq 0 ] && ! grep -q 'never given a runner' "$out"; then report "superseded run: not reported as refused" 0
else report "superseded run: not reported as refused" 1 "rc=$rc out=$(cat "$out")"; fi

# --- 3. zero steps, no runner, no annotation: the shape of a refusal, but not one ---
setup_case shape-only
jobs_fixture "$(job 31 "Package this run's HDF evidence" cancelled '[]' '')"
annotations_fixture 31
run_case
if [ "$rc" -eq 0 ] && ! grep -q 'never given a runner' "$out"; then
  report "refusal-shaped cancel with no annotation: not reported as refused" 0
else report "refusal-shaped cancel with no annotation: not reported as refused" 1 "rc=$rc out=$(cat "$out")"; fi

# --- 4. mixed: only the refused job is named ---
setup_case mixed
jobs_fixture "$(job 41 'Test archive access (macos-15)' cancelled '[]' '')" \
  "$(job 42 'Test TypeScript (windows-latest)' cancelled "$ok_steps" 'GitHub Actions 3')"
annotations_fixture 41 "$REFUSED_MSG" "$CAPACITY_MSG"
annotations_fixture 42 "$SUPERSEDED_MSG"
run_case
if grep -qF 'Test archive access (macos-15) was never given a runner' "$out" && ! grep -q 'Test TypeScript' "$out"; then
  report "mixed cancellations: names the refused job only" 0
else report "mixed cancellations: names the refused job only" 1 "$(cat "$out")"; fi

# --- 5. nothing cancelled: silent, and no annotation is fetched ---
setup_case none-cancelled
jobs_fixture "$(job 51 'Test Go (ubuntu-latest)' success "$ok_steps" 'GitHub Actions 1')"
run_case
if [ "$rc" -eq 0 ] && [ ! -s "$out" ] && ! grep -q 'check-runs' "$gh_log"; then
  report "no cancelled job: silent, no annotation lookup" 0
else report "no cancelled job: silent, no annotation lookup" 1 "rc=$rc out=$(cat "$out") log=$(cat "$gh_log")"; fi

# --- 6. reads this attempt's jobs, not the run's first attempt ---
if grep -q "/actions/runs/$RUN/attempts/$ATTEMPT/jobs" "$gh_log"; then report "reads the current attempt's jobs" 0
else report "reads the current attempt's jobs" 1 "$(cat "$gh_log")"; fi

# --- 7. listing the jobs fails: a notice, still exit 0 ---
setup_case list-fails
touch "$fixtures/$JOBS_KEY.fail"
run_case
if [ "$rc" -eq 0 ] && grep -q '^::notice::could not list' "$out"; then report "jobs listing fails: notice, exit 0" 0
else report "jobs listing fails: notice, exit 0" 1 "rc=$rc out=$(cat "$out")"; fi

# --- 8. one job's annotations are unreadable: the others are still checked ---
setup_case annotations-fail
jobs_fixture "$(job 81 'Test archive access (macos-15-intel)' cancelled '[]' '')" \
  "$(job 82 'Test archive access (macos-15)' cancelled '[]' '')"
touch "$fixtures/repos_${REPO//\//_}_check-runs_81_annotations.fail"
annotations_fixture 82 "$REFUSED_MSG"
run_case
if [ "$rc" -eq 0 ] && grep -qF 'Test archive access (macos-15) was never given a runner' "$out" \
  && grep -q '^::notice::.*could not be read' "$out"; then
  report "unreadable annotations: others still named, notice, exit 0" 0
else report "unreadable annotations: others still named, notice, exit 0" 1 "rc=$rc out=$(cat "$out")"; fi

# --- 9. run identity missing: a notice, exit 0, no API call ---
setup_case no-env
CASE_RUN="" run_case
if [ "$rc" -eq 0 ] && grep -q '^::notice::GITHUB_RUN_ID is unset' "$out" && [ ! -s "$gh_log" ]; then
  report "missing run id: notice, exit 0, no API call" 0
else report "missing run id: notice, exit 0, no API call" 1 "rc=$rc out=$(cat "$out") log=$(cat "$gh_log")"; fi

# --- wiring: how gate-hdf-tests uses the script ---
job_block() { awk -v j="$1" '$0 == "  " j ":" {f = 1; print; next} f && /^  [A-Za-z0-9_-]+:$/ {exit} f' "$CI"; }
step_run() { # job, step name: the step's lines up to the next step
  job_block "$1" | awk -v s="      - name: $2" '$0 == s {f = 1; next} f && /^      - / {exit} f'
}
gate="$(job_block gate-hdf-tests)"
step="$(step_run gate-hdf-tests 'Fail if any upstream test job did not succeed')"

if printf '%s\n' "$gate" | grep -qx '    name: Gate test results on HDF thresholds'; then
  report "wiring: the required check keeps its exact name" 0
else report "wiring: the required check keeps its exact name" 1; fi

if printf '%s\n' "$gate" | grep -qx '    if: always() && !cancelled()'; then
  report "wiring: the gate does not run on a cancelled run" 0
else report "wiring: the gate does not run on a cancelled run" 1 "$(printf '%s\n' "$gate" | grep '^    if:')"; fi

perms="$(printf '%s\n' "$gate" | awk '/^    permissions:$/ {f = 1; next} f && /^      #/ {next} f && /^      / {sub(/ +#.*/, ""); print; next} f {exit}' | sort | tr '\n' ' ')"
if [ "$perms" = "      actions: read       checks: read       contents: read " ]; then
  report "wiring: the gate's token reads jobs and annotations, writes nothing" 0
else report "wiring: the gate's token reads jobs and annotations, writes nothing" 1 "got: $perms"; fi

if printf '%s\n' "$step" | grep -qxF "          GH_TOKEN: \${{ github.token }}"; then
  report "wiring: the failing step passes the token to gh" 0
else report "wiring: the failing step passes the token to gh" 1; fi

tail2="$(printf '%s\n' "$step" | grep -v -e '^[[:space:]]*$' -e '^[[:space:]]*#' | tail -n 2)"
expected_tail='          bash .github/scripts/explain-refused-runners.sh || echo "::notice::could not check for refused runners"
          exit 1'
if [ "$tail2" = "$expected_tail" ]; then
  report "wiring: the explanation cannot skip the failure that follows it" 0
else report "wiring: the explanation cannot skip the failure that follows it" 1 "got: $tail2"; fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
