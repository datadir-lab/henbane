package adr

import (
	"strings"
	"testing"
)

// ADR 0006 — A version tag builds a signed release

func TestADR0006(t *testing.T) {
	t.Run("only a v* tag triggers the release workflow", func(t *testing.T) {
		assertContains(t, ".github/workflows/release.yml", "on:\n  push:\n    tags: [\"v*\"]\n")
		assertNoMatch(t, ".github/workflows/release.yml", `(?m)^\s+(pull_request|branches):`)
	})
	t.Run("no other workflow publishes (no packages or contents write)", func(t *testing.T) {
		for _, f := range tracked(t, ".github/workflows/*.yml") {
			if strings.HasSuffix(f, "/release.yml") {
				continue
			}
			assertNoMatch(t, f, `(?m)^\s+(packages|contents): write`)
		}
	})
	t.Run("goreleaser signs with cosign and ships SBOMs", func(t *testing.T) {
		assertMatch(t, ".goreleaser.yaml", `(?m)^signs:`)
		assertMatch(t, ".goreleaser.yaml", `(?m)^sboms:`)
		assertMatch(t, ".goreleaser.yaml", `(?m)^docker_signs:`)
	})
	t.Run("SLSA provenance is generated for binaries and the image", func(t *testing.T) {
		assertContains(t, ".github/workflows/release.yml", "generator_generic_slsa3.yml")
		assertContains(t, ".github/workflows/release.yml", "generator_container_slsa3.yml")
	})
	t.Run("every PR runs a goreleaser check and snapshot", func(t *testing.T) {
		assertContains(t, ".github/workflows/ci.yml", "release-dryrun:")
		assertContains(t, ".github/workflows/ci.yml", "args: check")
		assertContains(t, ".github/workflows/ci.yml", "args: release --snapshot")
	})
}
