# 0001. Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Henbane grew slice by slice: denylist, honeypot, labyrinth, poison, proof of work, scoring,
fingerprints, federation, a Caddy module and a sidecar. Each slice has a dated design doc in
`docs/design/`. The decisions that hold across slices (zero dependencies, pure core, fail safe,
supply chain) were spread over those docs, `CONTRIBUTING.md` and tests. People and AI agents
change this repo. They need the reasons, not only the code.

## Decision

- We record each cross-cutting decision as one Markdown file in `docs/adr/`, named
  `NNNN-kebab-slug.md`, numbered from 0001 with no gaps.
- Each ADR has its Status on line 3, then Context, Decision and Consequences.
- An Accepted ADR is not rewritten. A new ADR supersedes it; the old one gets the status
  `Superseded by NNNN`.
- Every ADR has a Go test, `tests/adr/NNNN-<slug>_test.go`. The coverage gate
  `tests/adr/coverage_test.go` fails when an ADR has no test or the index misses it.

## Consequences

- The "why" is in one greppable place next to the code. Design docs keep the "how" of a slice.
- Drift fails `go test ./...` instead of passing silently.
- Each decision costs a file, an index row and a test.
