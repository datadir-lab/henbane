# 0002. The main module depends only on the standard library and one config library

- **Status:** Accepted
- **Date:** 2026-12-28
- **Status note:** Records the rule in force since the first design (2026-11-13).

## Context

Henbane is a security tool that sits in front of other people's sites. Every third-party
module compiled into it is code an operator has to trust and a supply-chain risk of its own.

## Decision

- The main module `github.com/datadir-lab/henbane` builds on the Go standard library plus one
  allowlisted module: `gopkg.in/yaml.v3` (config).
- `internal/arch/deps_test.go` lists the allowlist and fails on any other module in the
  dependency graph of `./...`.
- Dev and CI tools (staticcheck, govulncheck) run with `go run tool@version`. They are not
  required by `go.mod`.

## Consequences

- An operator audits one module plus the standard library.
- Features that need a big library go into a separate Go module (ADR 0004).
- Some code (fingerprint parsers, Markov models) is written by hand instead of imported.
