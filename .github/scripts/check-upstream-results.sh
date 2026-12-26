#!/usr/bin/env bash
#
# The test gate's verdict over its upstream jobs, read from NEEDS (toJSON(needs)).
# Every job must have succeeded. The one exception is the macOS archive job being
# skipped when MACOS_LEGS is false, which is how CI runs it on pull requests. The
# job list comes from NEEDS itself, so a job added to the gate's needs is covered
# without an edit here.

set -uo pipefail

readonly EXEMPT_JOB=test-archive-macos

case "${MACOS_LEGS:-}" in
  true | false) ;;
  *)
    echo "::error::MACOS_LEGS must be true or false, got '${MACOS_LEGS:-}'"
    exit 1
    ;;
esac

if [ -z "${NEEDS:-}" ]; then
  echo "::error::NEEDS is unset or empty, so the upstream results cannot be judged"
  exit 1
fi

if ! jq -e 'type == "object" and length > 0' <<<"$NEEDS" >/dev/null 2>&1; then
  echo "::error::NEEDS is not a non-empty JSON object of job results"
  exit 1
fi

bad="$(jq -r --arg exempt "$EXEMPT_JOB" --argjson legs "$MACOS_LEGS" '
  to_entries[]
  | (.value.result // "missing") as $r
  | select($r != "success")
  | select(($r == "skipped" and .key == $exempt and ($legs | not)) | not)
  | "\(.key) \($r)"
' <<<"$NEEDS")" || { echo "::error::could not read the upstream results"; exit 1; }

[ -z "$bad" ] && exit 0

while IFS= read -r line; do
  echo "::error::upstream test job did not succeed: $line"
done <<<"$bad"
exit 1
