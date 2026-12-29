#!/usr/bin/env bash
# Check one commit message against the shared convention (docs/guardrails/workflow.md).
#   check-commit-msg.sh FILE     (the commit-msg hook passes .git/COMMIT_EDITMSG)
#   check-commit-msg.sh -        (read the message from stdin)
# The rules live in commit_convention.py (summary: docs/guardrails/workflow.md).
# Git's own Merge/Revert and fixup!/squash!/amend! pass.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/guardrails/common.sh
. scripts/guardrails/common.sh
py="$(gr_python)" || exit 1
exec "$py" scripts/guardrails/commit_convention.py commit "${1:?usage: check-commit-msg.sh FILE|-}"
