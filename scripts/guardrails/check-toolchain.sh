#!/usr/bin/env bash
# Toolchain pins agree everywhere (ADR 0010, docs/guardrails/gates.md):
#   - every go.mod (the main module and the caddy, h2capture and jsprobe modules) has the same
#     exact `go X.Y.Z` line;
#   - the Dockerfile build stage uses golang:X.Y (same minor as go.mod);
#   - every workflow that sets up Go reads a go.mod (go-version-file), never a literal go-version;
#   - the local go is at least the go.mod version (else Go fetches the pinned toolchain itself).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

fail=0
bad() { echo "  $*"; fail=1; }
exact() { sed -n 's/^go \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' "$1"; }

go_line="$(exact go.mod)"
if [ -z "$go_line" ]; then
  bad "go.mod: the go line must be an exact version (go X.Y.Z)"
else
  minor="${go_line%.*}"
  for mod in caddy/go.mod h2capture/go.mod jsprobe/go.mod; do
    [ "$(exact "$mod")" = "$go_line" ] || bad "$mod: the go line must be 'go $go_line' (as go.mod)"
  done
  grep -Eq "^FROM golang:${minor//./\.}(@sha256:[0-9a-f]{64}|-[^ ]+)? AS build$" Dockerfile \
    || bad "Dockerfile: build stage must use golang:${minor} (go.mod says $go_line)"
fi

for wf in .github/workflows/*.yml; do
  grep -q 'actions/setup-go@' "$wf" || continue
  grep -Eq 'go-version-file: ([a-z0-9]+/)?go\.mod' "$wf" || bad "$wf: setup-go must use go-version-file: <module>/go.mod"
  if grep -Eq '^\s+go-version:' "$wf"; then bad "$wf: a literal go-version is not allowed (read go.mod)"; fi
done

if command -v go >/dev/null 2>&1 && [ -n "$go_line" ]; then
  local_go="$(go env GOVERSION 2>/dev/null | sed 's/^go//')"
  if [ "$(printf '%s\n%s\n' "$go_line" "$local_go" | sort -V | head -1)" != "$go_line" ]; then
    echo "  WARN local go $local_go is older than go.mod ($go_line); Go will download the pinned toolchain"
  fi
fi

if [ "$fail" -ne 0 ]; then echo "toolchain: FAIL"; exit 1; fi
echo "toolchain: PASS (go $go_line)"
