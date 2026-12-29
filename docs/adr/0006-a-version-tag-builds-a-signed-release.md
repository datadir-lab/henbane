# 0006. A version tag builds a signed release

- **Status:** Accepted
- **Date:** 2026-12-28
- **Status note:** Records `docs/design/2026-11-14-release-engineering.md` as a decision.

## Context

Operators run Henbane in front of production sites. They need to verify that a binary or
image was built from this repo, by this workflow, from a given tag.

## Decision

- Only a pushed `v*` tag runs `.github/workflows/release.yml`. No other workflow publishes.
- goreleaser (`.goreleaser.yaml`) builds the binaries and a multi-arch image, signs the
  checksums with cosign keyless, and ships SBOMs.
- SLSA level 3 provenance is generated for the binaries and the image.
- `ci.yml` job `release-dryrun` runs `goreleaser check` and a snapshot on every PR.

## Consequences

- Every release is verifiable with cosign and slsa-verifier (README "Verifying releases").
- A broken release config fails on a PR, not on a tag.
- The release workflow needs write permissions; every other workflow stays read-only.
