#!/usr/bin/env bash
# Check the headers that landed on main (CI, push to main). A squash header may end with ` (#n)`;
# Forgejo merge commits pass. Range: GUARDRAILS_BEFORE_SHA..HEAD (CI: github.event.before), else
# HEAD only (with a warning).
#   check-main.sh [RANGE]
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/guardrails/common.sh
. scripts/guardrails/common.sh
py="$(gr_python)" || exit 1

range="${1:-}"
before="${GUARDRAILS_BEFORE_SHA:-}"
case "$before" in *[!0]*) ;; *) before="" ;; esac # empty or all zeros (a new branch): no range
if [ -z "$range" ] && [ -n "$before" ]; then
  git cat-file -e "$before^{commit}" 2>/dev/null \
    || git fetch -q --no-tags --deepen=200 origin 2>/dev/null || true
  git cat-file -e "$before^{commit}" 2>/dev/null && range="$before..HEAD"
fi
if [ -n "$range" ]; then
  mapfile -t shas < <(git rev-list "$range")
  echo "  range $range"
else
  echo "  WARN no previous commit known - checking HEAD only"
  shas=("$(git rev-parse HEAD)")
fi

fail=0
for sha in "${shas[@]}"; do
  "$py" scripts/guardrails/commit_convention.py main "$(git log -1 --format=%s "$sha")" | sed "s/^/  ${sha:0:9} /" \
    || fail=1
done
if [ "$fail" -ne 0 ]; then echo "main: FAIL"; exit 1; fi
echo "main: PASS (${#shas[@]} commits)"
