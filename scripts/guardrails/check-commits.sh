#!/usr/bin/env bash
# Check every commit message of a pull request (CI). Range: merge-base(target branch, HEAD)..HEAD.
#   check-commits.sh [BASE_BRANCH]   default: $GUARDRAILS_BASE_BRANCH (CI: the PR target), else main
# CI clones are shallow and have no origin/<base>: fetch the base into refs/remotes/origin/<base>
# and deepen until the merge base is reachable. If that fails, check HEAD only and say so.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

base="${1:-${GUARDRAILS_BASE_BRANCH:-main}}"
ref="refs/remotes/origin/$base"
if ! git rev-parse -q --verify "$ref" >/dev/null; then
  git fetch -q --no-tags origin "+refs/heads/$base:$ref" 2>/dev/null || true
fi
if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then
  git fetch -q --no-tags --unshallow origin "+refs/heads/$base:$ref" 2>/dev/null || true
fi

if git rev-parse -q --verify "$ref" >/dev/null && mb="$(git merge-base "$ref" HEAD 2>/dev/null)"; then
  mapfile -t shas < <(git rev-list --no-merges "$mb..HEAD")
  echo "  range ${mb:0:9}..HEAD (base $base)"
else
  echo "  WARN base '$base' not reachable - checking HEAD only"
  shas=("$(git rev-parse HEAD)")
fi

fail=0
tmp="$(mktemp)"
for sha in "${shas[@]}"; do
  git log -1 --format=%B "$sha" | bash scripts/guardrails/check-commit-msg.sh - >"$tmp" 2>&1 \
    || { echo "  ${sha:0:9}:"; sed 's/^/    /' "$tmp"; fail=1; }
done
rm -f "$tmp"
if [ "$fail" -ne 0 ]; then echo "commits: FAIL"; exit 1; fi
echo "commits: PASS (${#shas[@]} commits)"
