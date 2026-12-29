package adr

import "testing"

// ADR 0001 — Record architecture decisions

func TestADR0001(t *testing.T) {
	t.Run("ADRs live in docs/adr with a README index", func(t *testing.T) {
		assertFile(t, "docs/adr/README.md")
		assertContains(t, "docs/adr/README.md", "| # | Title | Status |")
	})
	t.Run("every ADR has a Go test and a coverage gate checks it", func(t *testing.T) {
		assertFile(t, "tests/adr/coverage_test.go")
		assertContains(t, "tests/adr/coverage_test.go", "func TestADRCoverage(t *testing.T)")
	})
	t.Run("the ADR rules are written down and AGENTS.md points to them", func(t *testing.T) {
		assertFile(t, "docs/guardrails/adr.md")
		assertContains(t, "AGENTS.md", "docs/guardrails/adr.md")
		assertContains(t, "AGENTS.md", "tests/adr/NNNN-<slug>_test.go")
	})
}
