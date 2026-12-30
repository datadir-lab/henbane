#!/usr/bin/env bash
# Check the pull request title (CI). The squash merge makes it the commit on main, so it must be a
# valid commit header, max 90 chars: `feat(pow): add a difficulty ramp`. This repo is public, so the
# issue key is optional (external contributors have none); a trailing key ` (ABC-12)` must be well
# formed (docs/guardrails/workflow.md).
#   check-pr-title.sh [TITLE]
# Without an argument it reads GUARDRAILS_PR_TITLE, which .github/workflows/pr-title.yml (job pr-title,
# also on a title edit) and .github/workflows/ci.yml (job guardrails) set from
# github.event.pull_request.title (an env var, never inlined into the script).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/guardrails/common.sh
. scripts/guardrails/common.sh

if [ "$#" -gt 0 ]; then
  title="$1"; src="argument"
else
  title="${GUARDRAILS_PR_TITLE:-}"; src="GUARDRAILS_PR_TITLE"
fi
title="$(printf '%s\n' "$title" | sed -n '1p')"
echo "  title from $src"
if [ -z "$title" ]; then
  echo "pr-title: FAIL - no title (pass it as an argument, or set GUARDRAILS_PR_TITLE)"
  exit 1
fi
py="$(gr_python)" || exit 1
exec "$py" scripts/guardrails/commit_convention.py pr-title-public "$title"
