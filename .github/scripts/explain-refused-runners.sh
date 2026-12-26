#!/usr/bin/env bash
#
# Names each job in this run attempt that GitHub cancelled because no hosted runner
# would take it, so a failing gate says why. It explains and never decides: it exits
# 0 whatever it finds or fails to find, and its caller fails on its own.

set -uo pipefail

# GitHub's annotation prose, not an API field. If it is ever reworded nothing
# matches, and the gate keeps only its generic message — it still fails.
readonly REFUSED='not acquired by Runner of type hosted'

for var in GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_RUN_ATTEMPT; do
  if [ -z "${!var:-}" ]; then
    echo "::notice::$var is unset, so refused runners cannot be looked up"
    exit 0
  fi
done

if ! cancelled="$(gh api --paginate \
  "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100" \
  --jq '.jobs[] | select(.conclusion == "cancelled") | "\(.id)\t\(.name)"')"; then
  echo "::notice::could not list this run's jobs, so refused runners cannot be named"
  exit 0
fi

unreadable=0
while IFS=$'\t' read -r id name; do
  [ -n "$id" ] || continue
  if ! messages="$(gh api "repos/$GITHUB_REPOSITORY/check-runs/$id/annotations" --jq '.[].message')"; then
    unreadable=1
    continue
  fi
  case "$messages" in
    *"$REFUSED"*)
      echo "::error::$name was never given a runner: GitHub reports it was not acquired by a hosted runner. That is runner capacity, not a test result; re-run failed jobs."
      ;;
  esac
done <<EOF
$cancelled
EOF

if [ "$unreadable" -ne 0 ]; then
  echo "::notice::some cancelled jobs' annotations could not be read, so a refused runner may go unnamed"
fi
exit 0
