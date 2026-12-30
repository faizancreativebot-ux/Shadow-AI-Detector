#!/usr/bin/env bash
set -euo pipefail
: "${SHADOW_AI_BASE:?}" "${SHADOW_AI_CANDIDATE:?}" "${SHADOW_AI_APPROVED:?}" "${SHADOW_AI_ACTION_PATH:?}" "${RUNNER_TEMP:?}" "${GITHUB_OUTPUT:?}"
case "${SHADOW_AI_FAIL_ON_ADDED:-false}" in
  true) extra=(--fail-on-added);;
  false) extra=();;
  *) echo "Invalid fail-on-added setting" >&2; exit 2;;
esac
# Never source or execute target files. Keep arbitrary paths out of workflow logs.
umask 077
report_dir="$(mktemp -d "$RUNNER_TEMP/shadow-ai.XXXXXXXX")"
report="$report_dir/report.json"
status=0
node "$SHADOW_AI_ACTION_PATH/src/cli.js" pr-check "$SHADOW_AI_BASE" "$SHADOW_AI_CANDIDATE" --approved "$SHADOW_AI_APPROVED" --json "${extra[@]}" > "$report" || status=$?
printf 'report-path=%s\n' "$report" >> "$GITHUB_OUTPUT"
if [[ -s "$report" ]]; then
  node -e 'const r=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"));console.log("Shadow AI review: "+r.status+" | Unapproved evidence: "+r.approval.unapproved.length+" | Added: "+(r.changes?.counts.added??"unknown")+" | Removed: "+(r.changes?.counts.removed??"unknown"))' "$report"
else
  echo "Shadow AI review could not produce a report."
fi
exit "$status"
