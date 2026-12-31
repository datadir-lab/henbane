# Gates — what runs when

Hooks live in `lefthook.yml`. CI lives in `.github/workflows/`: `ci.yml` (Go tests, lint, vuln,
CodeQL, guardrails, image, release dry run), `pr-title.yml` (the PR title) and one workflow per extra Go module (`caddy.yml`,
`h2capture.yml`, `jsprobe.yml`). The guardrail checks are bash or Python scripts in
`scripts/guardrails/` plus `go` itself.

## Install

1. Install lefthook, the standalone binary: <https://github.com/evilmartians/lefthook/releases>
   (or `go install github.com/evilmartians/lefthook@latest`).
2. In the clone, run `lefthook install` once.
   - If a global `core.hooksPath` dispatcher already runs the repo's lefthook, do not run
     `lefthook install`: it writes into the global hooks directory.
3. You need `go` (the version in `go.mod`), `bash`, `git`, `python3` (3.8+) and `shellcheck`.
4. A missing `shellcheck` is a SKIP with a warning in a hook. CI requires it.

## Hooks

| Hook | Command | What it enforces |
| --- | --- | --- |
| pre-commit | `gofmt -l -w {staged}` | staged Go files are formatted (fixed and re-staged) |
| pre-commit | `lint.sh shell {staged}` | `bash -n` + `shellcheck -S warning` on staged `*.sh` |
| pre-commit | `go vet ./...` | vet is clean |
| pre-commit | `go test ./internal/arch/...` | architecture + dependency allowlist |
| pre-commit | `go test -short ./...` | fast unit tests |
| commit-msg | `check-commit-msg.sh {1}` | the commit convention ([workflow.md](workflow.md#commits-and-pr-titles)) |
| pre-push | `lint.sh all` | `gofmt -l` on every Go file, `go vet ./...`, shell lint on every `*.sh` |
| pre-push | `go build ./...` | the main module builds |
| pre-push | `go test -race -cover <all but research/>` | tests with the race detector (includes the ADR tests; CI also runs `research/`) |
| pre-push | `govulncheck ./...` | no reachable known vulnerability |
| pre-push | `adr-tests.sh` | the ADR coverage gate and every ADR test |
| pre-push | `check-size.sh` | size limits and the ratchet (below) |
| pre-push | `check-toolchain.sh` | Go pins agree everywhere (ADR 0010) |
| pre-push | `check-agent-config.sh` | the vendored agent-config checker ([agent-config.md](agent-config.md)) |

1. Only pre-commit `gofmt` changes files. Every other finding is yours to fix.
2. `staticcheck` and CodeQL run in CI only. Run staticcheck by hand when you touch much code:
   `go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...`.
3. The extra modules (`caddy/`, `h2capture/`, `jsprobe/`) are not in `./...` of the main module.
   When you change one, run `go vet ./... && go test ./...` inside it.

## CI

1. `ci.yml` (push to `main`, every pull request): `test` (gofmt, vet, arch, `go test -race`,
   build), `lint` (staticcheck), `vuln` (govulncheck), `codeql`, `image` (build + Trivy, report
   only), `release-dryrun` (goreleaser check + snapshot) and `guardrails`.
2. `guardrails` runs `scripts/guardrails/ci.sh`: lint, size, toolchain, ADR tests, agent-config.
   On a pull request it also checks every commit message (`check-commits.sh`). It does not check
   the PR title: a retitle does not re-run `ci.yml`, so `pr-title` is the one title gate. On a
   push to `main` it checks the landed headers
   (`check-main.sh`; a squash ` (#n)` suffix and merge commits pass).
3. `pr-title.yml` (job `pr-title`) runs `check-pr-title.sh` on `opened`, `edited`,
   `synchronize` and `reopened`. A title edited in the GitHub UI pushes nothing, so `ci.yml`
   does not re-run; this job does. The squash commit on `main` is the PR title.
4. The workflows pass event data as env vars (`GUARDRAILS_EVENT`, `GUARDRAILS_PR_TITLE` in
   `pr-title.yml` only, `GUARDRAILS_BASE_BRANCH`, `GUARDRAILS_BEFORE_SHA`), never inlined into a script.
5. CI sets `GUARDRAILS_REQUIRE_TOOLS=1`. A missing linter fails there.
6. `guardrails` and `pr-title` use no secrets and only `contents: read`. `release.yml` keeps its
   own trigger (`v*` tags).

## Rules

1. **Never bypass a hook.** No `--no-verify`, no `LEFTHOOK=0`. If a hook fails, fix the cause.
2. Before you claim work done, run `lefthook run pre-push` (or `bash scripts/guardrails/ci.sh`
   plus `go test -race ./...`) and show the output.
3. A change to a hook command changes this file and `lefthook.yml` in the same commit.

## Size limits and the ratchet

1. A code file (`go sh py js mjs cjs ts tsx jsx tf css`) has max 400 lines.
2. Exempt: generated files (`*.generated.*`, `*.min.js`, or a `generated ... DO NOT EDIT`
   header, such as `data_gen.go`), lockfiles, and files under `fixtures/`, `vendor/`,
   `node_modules/`, `migrations/`, `__snapshots__/`.
3. `AGENTS.md` has max 40 lines. Each `docs/guardrails/*.md` has max 150 lines. `CLAUDE.md` is
   exactly one line: `@AGENTS.md`. These caps have no baseline.
4. `docs/guardrails/size-baseline.json` lists the code files that were over 400 lines when the
   ratchet started (4 files, e.g. `cmd/henbane/app_test.go` at 976).
5. A listed file may not grow. A new or unlisted file must fit the limit.
6. A listed file that shrank, fell under the limit or was deleted fails the check. Run
   `bash scripts/guardrails/check-size.sh --update` and commit the baseline.
7. `--update` only lowers or removes entries. It never adds a file. To fit a file, split it.

## Toolchain pins

1. Go: the exact `go X.Y.Z` line in `go.mod`. `caddy/go.mod`, `h2capture/go.mod` and
   `jsprobe/go.mod` carry the same line.
2. Every workflow that sets up Go uses `go-version-file: <module>/go.mod`, never a literal
   `go-version`.
3. The `Dockerfile` build stage uses `golang:X.Y` (pinned by digest).
4. An upgrade changes every pin in one PR. `check-toolchain.sh` fails on a mismatch.
