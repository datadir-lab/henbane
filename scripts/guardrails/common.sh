#!/usr/bin/env bash
# Shared helpers for scripts/guardrails/*.sh. Source it; do not run it.
# Tool policy (docs/guardrails/gates.md): a missing optional tool is a SKIP with a warning in a
# local hook, and a FAIL in CI, where GUARDRAILS_REQUIRE_TOOLS=1.

gr_have() { command -v "$1" >/dev/null 2>&1; }

# gr_missing <tool> <install hint>: report a missing tool. Returns 1 only when tools are required.
gr_missing() {
  if [ "${GUARDRAILS_REQUIRE_TOOLS:-0}" = 1 ]; then
    echo "  FAIL $1 is required here but not installed ($2)" >&2
    return 1
  fi
  echo "  SKIP $1 not installed - install it to run this check ($2)" >&2
  return 0
}

# gr_python: print the name of a working Python 3.8+ interpreter, or fail.
gr_python() {
  local p
  for p in python3 python; do
    if "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
      echo "$p"
      return 0
    fi
  done
  echo "  FAIL no python3 (3.8+) on PATH" >&2
  return 1
}
