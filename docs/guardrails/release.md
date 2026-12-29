# Release and supply chain

## How a release happens (ADR 0006)

1. A maintainer pushes a tag `vX.Y.Z` (a `-rc.N` suffix makes a pre-release). Nothing else releases.
2. `.github/workflows/release.yml` runs goreleaser (`.goreleaser.yaml`): binaries for every
   target, a multi-arch image on GHCR (`Dockerfile.goreleaser`), checksums.
3. The release ships a syft SBOM, a cosign keyless signature (Sigstore bundle) and SLSA L3
   provenance for binaries and the image. README "Verifying releases" shows how to check them.
4. `ci.yml` job `release-dryrun` runs `goreleaser check` and a snapshot on every PR, so a broken
   config fails before a tag.

## Rules

1. Do not edit `release.yml`, `.goreleaser.yaml` or the Dockerfiles in a PR about something
   else. A release change is its own PR, with a snapshot run as proof.
2. Never push a tag from a branch other than `main`, and never move or delete a published tag.
3. Third-party actions are pinned to a full commit SHA with a version comment
   (`uses: owner/action@<40 hex> # vX.Y.Z`). Dependabot proposes the bumps (ADR 0007).
4. The one exception: the SLSA generator reusable workflows are referenced by tag
   (`@v2.1.0`), because their provenance verification requires a tag reference.
5. Workflows start with least privilege (`permissions: contents: read` or `{}`). A job opts into
   more only where it needs it, with a comment.
6. Never put `${{ }}` event data inside a `run:` script. Pass it through `env:`.
7. Container base images are pinned by digest (`FROM golang:1.27@sha256:...`).
8. `scorecard.yml` (OpenSSF Scorecard) reports supply-chain posture. Do not lower its findings.

## Versioning

1. Semantic versioning. The project is pre-1.0: a minor bump may break the API or config.
2. A breaking change uses `!` or a `BREAKING CHANGE:` footer in its commit and PR title.
