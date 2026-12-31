# 0008. Commits and PR titles follow the shared convention

- **Status:** Accepted
- **Date:** 2026-12-28
- **Relationship:** Replaces the earlier `conform` setup (`.conform.yaml`) with one checker.

## Context

A PR is squash-merged, so its title becomes the commit on `main`. The maintainers use one
commit convention in all their repos, with shared test cases in `commit-vectors.json`. Two
checkers (conform here, another elsewhere) drift apart.

## Decision

- This repo vendors `commit-vectors.json` byte-identical at `docs/guardrails/commit-vectors.json`.
- `scripts/guardrails/commit_convention.py` implements the convention. Every hook and CI check
  of a commit message, PR title or main header goes through it.
- Every vector passes through that checker in the ADR suite: valid cases pass, invalid fail.
- CI checks the PR title and every PR commit on `pull_request`, and the landed headers on
  `push` to `main`.
- The repo is public: the PR title check uses `pr-title-public`, where the issue key is
  optional, but a trailing key must be well formed.
- Merges are squash only; the squash commit title is the PR title.

## Consequences

- This repo accepts and rejects exactly what the maintainers' other repos do.
- External contributors do not need a tracker key.
- A convention change arrives as a new copy of the vectors file and the checker.

## As built

- 2026-12-31: the PR title is checked only by the `pr-title` job (`pr-title.yml`), which re-runs
  when the title is edited. The `guardrails` job no longer checks it: a retitle does not re-run
  `ci.yml`, so its stale title result could block a PR whose title was already fixed.
