# Architecture Decision Records

The cross-cutting decisions of **Henbane**. Why and how:
[ADR 0001](0001-record-architecture-decisions.md) and
[`docs/guardrails/adr.md`](../guardrails/adr.md). Feature designs stay in `docs/design/`; an
ADR records a decision that holds across features.

## Status values

- **Proposed** — under discussion, not yet committed.
- **Accepted** — committed; the code conforms.
- **Superseded by NNNN** — replaced by a later decision.
- **Deprecated** — no longer relevant, not replaced.

Line 3 of every ADR is exactly `- **Status:** <value>`. Every ADR is enforced by
`tests/adr/NNNN-<slug>_test.go`. `tests/adr/coverage_test.go` checks this index.

## Index

| # | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-the-main-module-depends-only-on-the-standard-library-and-one-config-library.md) | The main module depends only on the standard library and one config library | Accepted |
| [0003](0003-the-core-is-transport-pure.md) | The core is transport-pure | Accepted |
| [0004](0004-heavy-integrations-are-separate-go-modules.md) | Heavy integrations are separate Go modules | Accepted |
| [0005](0005-config-and-trust-fail-closed.md) | Config and trust fail closed | Accepted |
| [0006](0006-a-version-tag-builds-a-signed-release.md) | A version tag builds a signed release | Accepted |
| [0007](0007-github-actions-are-pinned-to-commit-shas.md) | GitHub Actions are pinned to commit SHAs | Accepted |
| [0008](0008-commits-and-pr-titles-follow-the-shared-convention.md) | Commits and PR titles follow the shared convention | Accepted |
| [0009](0009-agent-config-lives-in-the-repo.md) | Agent config lives in the repo | Accepted |
| [0010](0010-size-limits-and-toolchain-pins-are-gates.md) | Size limits and toolchain pins are gates | Accepted |
