# 0007. GitHub Actions are pinned to commit SHAs

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

A tag of a third-party action can be moved to malicious code. OpenSSF Scorecard
(`scorecard.yml`) rates pinned dependencies.

## Decision

- Every `uses:` of a third-party action is pinned to a full 40-character commit SHA with a
  trailing version comment.
- The exception is the SLSA generator reusable workflows, referenced by tag: their
  provenance verification requires a tag reference.
- Dependabot (`.github/dependabot.yml`, ecosystem `github-actions`) proposes the bumps.
- Workflows default to least privilege (`permissions:` at the top).

## Consequences

- A moved tag upstream cannot change what runs here.
- Bumps arrive as reviewable PRs.
