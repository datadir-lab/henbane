package adr

import (
	"strings"
	"testing"
)

// ADR 0005 — Config and trust fail closed

func TestADR0005(t *testing.T) {
	t.Run("config decodes strictly and a test pins the unknown-key error", func(t *testing.T) {
		assertContains(t, "internal/config/config.go", "KnownFields(true)")
		assertContains(t, "internal/config/config_test.go", "func TestLoadFileRejectsUnknownKey(t *testing.T)")
	})
	t.Run("the core has no recover(), so a panic is never an allow", func(t *testing.T) {
		for _, f := range tracked(t, "internal/core/*.go", "internal/ports/*.go", "internal/pow/*.go", "internal/detect/**/*.go") {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			assertNoMatch(t, f, `\brecover\(\)`)
		}
	})
	t.Run("the fail-safe audit is kept and its pinned tests exist", func(t *testing.T) {
		assertFile(t, "docs/design/2026-11-17-fail-safe-audit.md")
		assertContains(t, "internal/generate/labyrinth/labyrinth_test.go", "func TestLongPathDoesNotAmplifyOutput(")
		assertContains(t, "internal/pow/pow_test.go", "func TestForgedChallengeRejected(")
	})
}
