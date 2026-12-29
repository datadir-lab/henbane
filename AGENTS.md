# AGENTS.md

**Henbane** is an anti-AI-scraper gateway in Go: a reverse proxy, a `net/http` middleware, a
Caddy module and a ForwardAuth sidecar. It classifies requests, then challenges (proof of work),
tarpits (labyrinth, poison) or blocks them. Public repo, AGPL-3.0. Overview: `README.md`.
Design: `docs/design/`. Contributor rules: `CONTRIBUTING.md`.

- YOU MUST READ `docs/guardrails/workflow.md` when you start an issue, branch, commit or open
  a PR.
- YOU MUST READ `docs/guardrails/gates.md` when you commit, push, change `lefthook.yml`, a
  script in `scripts/guardrails/` or a workflow, or claim work done.
- YOU MUST READ `docs/guardrails/go.md` when you change Go code, add an import, read config or
  handle a request, header or other untrusted input.
- YOU MUST READ `docs/guardrails/layout.md` when you look for where something lives, or add,
  move or rename a file, package or Go module.
- YOU MUST READ `docs/guardrails/naming.md` when you name a file, package, config key, metric,
  branch or ADR.
- YOU MUST READ `docs/guardrails/testing.md` when you write or change a test or a check.
- YOU MUST READ `docs/guardrails/release.md` when you tag a release, touch `.goreleaser.yaml`,
  a Dockerfile, `.github/workflows/release.yml` or a GitHub Action pin.
- YOU MUST READ `docs/guardrails/adr.md` when you add, change or supersede an ADR.
- YOU MUST READ `docs/guardrails/agent-config.md` when you add a skill, MCP server, plugin or
  hook.

ADRs: before an architecture change, read the relevant `docs/adr/NNNN-*.md`.
Every ADR has a test, `tests/adr/NNNN-<slug>_test.go`. Adding or changing an ADR means adding
or changing its test in the same change. `bash scripts/guardrails/adr-tests.sh` runs them all.
