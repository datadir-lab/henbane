# Testing

## Rules

1. **TDD.** Write the failing test first, then the minimal code to pass it.
2. Tests sit next to the code: `foo.go` + `foo_test.go`, same package unless the test needs the
   public API only (`package foo_test`, `example_test.go`).
3. Every fail-safe invariant has a named test (see `docs/design/2026-11-17-fail-safe-audit.md`).
   A fix for a security finding lands with the test that pins it.
4. A bound (byte cap, hop cap, clamp) has a test that feeds input over the bound.
5. No network in unit tests. Use `httptest`, fake resolvers and fixed clocks.
6. Mark slow tests with `testing.Short()` so the pre-commit `go test -short ./...` stays fast.
7. Never skip a test to make CI green. Fix it or delete it with a reason in the commit.

## Running

1. `go test ./...` — the main module (includes `tests/adr/` and `internal/arch/`).
2. `go test -race -cover ./...` — what pre-push and CI run.
3. `go test -count=1 ./internal/arch/...` — architecture purity + dependency allowlist.
4. `bash scripts/guardrails/adr-tests.sh [NNNN]` — the ADR coverage gate and ADR tests.
5. Extra modules: `cd caddy && go test ./...` (same for `h2capture/`, `jsprobe/`).
6. `research/` benchmarks are not gates. Run them when you change a generator or the classifier.

## ADR tests

1. One file per ADR: `tests/adr/NNNN-<slug>_test.go`, package `adr`, stdlib only (the
   dependency allowlist applies to tests too).
2. The file contains `ADR NNNN — <title>` and defines `func TestADRNNNN(t *testing.T)`.
3. One `t.Run` per enforceable decision, titled with the decision. Each subtest calls at least
   one assert (`assertFile`, `assertContains`, `assertMatch`, `assertNoMatch`, `assertEqual`,
   `t.Error*`, `t.Fatal*`). `t.Skip` is not allowed.
4. Use the kit in `tests/adr/lib_test.go`: `read`, `exists`, `tracked`, `run`, `python`.
   Paths are relative to the repository root.
5. Map each decision to the cheapest real check: a file exists, a line in code, a pattern that
   must not appear, a checker that must pass.
6. A test that needs Python (the commit and size checkers) fails without it. It never skips.

## Guardrail checks

1. Each check in `scripts/guardrails/` prints `<name>: PASS` or `<name>: FAIL` and exits 0 or 1.
2. A change to a check is proven both ways: it passes on the repo, and it fails on a planted
   violation (revert the plant before you commit).
