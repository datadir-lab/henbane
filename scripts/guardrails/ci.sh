#!/usr/bin/env bash
# Every guardrail, in one run (.github/workflows/ci.yml, job guardrails). The same checks as the
# pre-push hook except the Go unit tests, the build and govulncheck (the test and vuln jobs run
# those), plus the pull request's commit messages. It reads the tree only: no secrets, no network
# except a `git fetch` of the base branch, no release.
# The workflow sets GUARDRAILS_EVENT, GUARDRAILS_BASE_BRANCH and GUARDRAILS_BEFORE_SHA from the
# event, and GUARDRAILS_REQUIRE_TOOLS=1 (a missing linter fails). The PR title has its own job
# (.github/workflows/pr-title.yml), which re-runs on a title edit; ci.yml does not. So ci.yml sets
# no GUARDRAILS_PR_TITLE and the title check here runs only when a local run sets it.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# CI may check out as another user than the step runs as; let git read the tree.
git config --global --get-all safe.directory 2>/dev/null | grep -qxF "$PWD" || git config --global --add safe.directory "$PWD"

fail=0
run() {
  echo "==> $*"
  "$@" || { echo "<== FAILED: $*"; fail=1; }
}

run bash scripts/guardrails/lint.sh all
run bash scripts/guardrails/check-size.sh
run bash scripts/guardrails/check-toolchain.sh
run bash scripts/guardrails/adr-tests.sh
run bash scripts/guardrails/check-agent-config.sh
if [ "${GUARDRAILS_EVENT:-}" = "pull_request" ]; then
  run bash scripts/guardrails/check-commits.sh
  if [ -n "${GUARDRAILS_PR_TITLE:-}" ]; then
    run bash scripts/guardrails/check-pr-title.sh
  else
    echo "==> check-pr-title.sh: SKIP (GUARDRAILS_PR_TITLE unset; the pr-title job checks it)"
  fi
elif [ "${GUARDRAILS_EVENT:-}" = "push" ]; then
  run bash scripts/guardrails/check-main.sh
fi

if [ "$fail" -ne 0 ]; then echo "guardrails: FAIL"; exit 1; fi
echo "guardrails: PASS"
