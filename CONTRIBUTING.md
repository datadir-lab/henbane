# Contributing to Henbane

Thanks for your interest in Henbane. This project has a few firm constraints;
reading them first will save a round-trip in review.

## Ground rules

- **Zero third-party runtime dependencies.** The module must build on the Go
  standard library alone, plus the single allowlisted config dependency
  (`gopkg.in/yaml.v3`). New imports outside the allowlist fail an architecture
  test by design. Dev/CI tools invoked via `go run`/`go install` are fine;
  they are not compiled into the binary.
- **Hexagonal architecture.** `internal/ports` and the domain/core packages stay
  transport-pure: no `net/http`, no adapters, no config, no client-IP code.
  `internal/arch` enforces this.
- **Zero-trust mindset.** Validate and bound every external input, fail
  closed/safe, and never let untrusted data into logs or decisions unsanitized.
  Anything attacker-sized needs an explicit bound.
- **TDD.** Write the failing test first, then the minimal code to pass it.

## Workflow

1. Branch from `main`.
2. Make focused changes with tests.
3. Run the local checks below. They mirror CI.
4. Open a PR into `main`. Keep it scoped to one logical change.

## Local checks

```sh
gofmt -l .                                   # must print nothing
go vet ./...
go test -race -count=1 ./...
go test -count=1 ./internal/arch/...          # architecture + dependency allowlist
go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...
go build ./...
```

`bash scripts/guardrails/ci.sh` runs the repo guardrails (lint, size limits, Go version
pins, ADR tests, agent config) exactly as CI does.

[Lefthook](https://github.com/evilmartians/lefthook) runs the fast subset on
`pre-commit`, the commit-message check on `commit-msg`, and the full suite plus
`govulncheck` and the guardrails on `pre-push`:

```sh
lefthook install
```

What runs where: [`docs/guardrails/gates.md`](docs/guardrails/gates.md).

## Commit messages and PR titles

Commits follow **[Conventional Commits](https://www.conventionalcommits.org/)**,
checked by `scripts/guardrails/commit_convention.py` (hook and CI):

- Header `type(scope)!: subject`, max 100 characters. Types: `feat`, `fix`,
  `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`, `revert`,
  `style`, `deps`, `release`, `ops`, `content`, `ux`, `seo`.
- Scope is optional and lower case. The subject has no final `.` and is not
  ALL CAPS; any other case is fine.
- One blank line before the body. No AI attribution lines.
- The PR title follows the same header rules, max 90 characters. PRs are
  squash-merged, so the title becomes the commit on `main`.

Full rules: [`docs/guardrails/workflow.md`](docs/guardrails/workflow.md).

## License

By contributing, you agree that your contributions are licensed under the
project's [GNU AGPL-3.0 License](LICENSE).
