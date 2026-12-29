# ADRs and their tests

Why ADRs: [ADR 0001](../adr/0001-record-architecture-decisions.md). Index and status values:
[`docs/adr/README.md`](../adr/README.md).

## ADR or design doc

1. A design doc (`docs/design/YYYY-MM-DD-*.md`) plans one slice or feature.
2. An ADR records a decision that holds across features and can be checked by a test.

## When

1. Before an architecture change, read the relevant `docs/adr/NNNN-*.md`.
2. A new structural decision gets a new ADR before the work starts.
3. An Accepted ADR is not rewritten. Supersede it with a new ADR, and set the old status to
   `Superseded by NNNN`. A small as-built note is fine.

## File and template

`docs/adr/NNNN-kebab-title.md`, numbered with no gaps, and listed in the README index as
`| [NNNN](NNNN-slug.md) | Title | Status |`.

```markdown
# NNNN. Title in sentence case

- **Status:** Proposed
- **Date:** YYYY-MM-DD
- **Status note:** optional qualifier (what is deferred, what resolved it)
- **Relationship:** optional (Amends / Refines / Supersedes NNNN)

## Context

The forces at play.

## Decision

What we decided, in active voice — one bullet per enforceable decision.

## Consequences

What gets easier and harder.
```

1. The Status line is mandatory, on line 3, exactly `- **Status:** <value>`. The value is one
   of `Proposed`, `Accepted`, `Superseded by NNNN`, `Deprecated`. Nothing else goes on the line.
2. Put a qualifier on a separate `- **Status note:**` line.
3. Name no third-party product in the title when you can avoid it ([naming.md](naming.md)).

## Every ADR has a test

1. The test is `tests/adr/NNNN-<same slug>_test.go` (package `adr`). It contains the text
   `ADR NNNN — <title>` and defines `func TestADRNNNN(t *testing.T)`.
2. One `t.Run` per enforceable decision, titled with the decision.
3. Adding or changing an ADR means adding or changing its test in the same change.
4. Map each decision to the cheapest real check: a file exists, a line in code, a pattern that
   must not appear, a checker that must pass.
5. `tests/adr/coverage_test.go` fails when an ADR has no test, a test names no ADR, a subtest
   has no real assert or skips, a Status line is malformed, numbering has a gap, or the README
   index misses an ADR or shows the wrong title or status. There is no exemption list.
6. How to write the test: [testing.md](testing.md).
