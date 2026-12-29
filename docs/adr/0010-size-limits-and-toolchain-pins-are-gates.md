# 0010. Size limits and toolchain pins are gates

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Large files are hard to review and hard for agents to read in one go. Go versions that differ
between `go.mod`, extra modules, the Dockerfile and CI make "works here, fails there" bugs.

## Decision

- A code file has max 400 lines. `docs/guardrails/size-baseline.json` lists the files that
  were over the limit when the ratchet started. They may only shrink. New files must fit.
- `AGENTS.md` has max 40 lines, each `docs/guardrails/*.md` max 150.
- Go is pinned by the exact `go X.Y.Z` line in `go.mod`. The extra modules carry the same
  line, the Dockerfile build stage uses the same minor, and every workflow reads a `go.mod`
  (`go-version-file`).
- `check-size.sh` and `check-toolchain.sh` run in pre-push and CI.

## Consequences

- Files can only get smaller over time.
- A Go upgrade is one PR that changes every pin.
