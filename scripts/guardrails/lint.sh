#!/usr/bin/env bash
# Linters (docs/guardrails/gates.md).
#   lint.sh go-fmt FILE...   gofmt -l on the given Go files (a listed file fails)
#   lint.sh shell FILE...    bash -n + shellcheck -S warning on the given shell scripts
#   lint.sh all              gofmt + go vet over the module, and shell on every tracked *.sh
# A missing shellcheck is a SKIP locally and a FAIL in CI (GUARDRAILS_REQUIRE_TOOLS=1).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/guardrails/common.sh
. scripts/guardrails/common.sh

go_fmt() {
  [ "$#" -gt 0 ] || return 0
  local out
  out="$(gofmt -l "$@")" || return 1
  if [ -n "$out" ]; then
    echo "  gofmt needed on:"; printf '    %s\n' "$out"
    return 1
  fi
}

shell() {
  [ "$#" -gt 0 ] || return 0
  local f rc=0
  for f in "$@"; do bash -n "$f" || rc=1; done
  if gr_have shellcheck; then
    shellcheck -S warning -x "$@" || rc=1
  else
    gr_missing shellcheck "https://github.com/koalaman/shellcheck#installing" || rc=1
  fi
  return "$rc"
}

mode="${1:?usage: lint.sh go-fmt|shell FILE... | lint.sh all}"
shift
case "$mode" in
  go-fmt) go_fmt "$@" || { echo "lint go-fmt: FAIL"; exit 1; } ;;
  shell) shell "$@" || { echo "lint shell: FAIL"; exit 1; } ;;
  all)
    rc=0
    mapfile -t gofiles < <(git ls-files '*.go')
    mapfile -t shfiles < <(git ls-files '*.sh')
    go_fmt "${gofiles[@]}" || rc=1
    go vet ./... || rc=1
    shell "${shfiles[@]}" || rc=1
    if [ "$rc" -ne 0 ]; then echo "lint: FAIL"; exit 1; fi
    echo "lint: PASS (${#gofiles[@]} go files, ${#shfiles[@]} shell scripts)"
    ;;
  *) echo "lint.sh: unknown mode $mode"; exit 2 ;;
esac
