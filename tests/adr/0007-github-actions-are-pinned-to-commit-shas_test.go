package adr

import (
	"regexp"
	"strings"
	"testing"
)

// ADR 0007 — GitHub Actions are pinned to commit SHAs

var (
	usesRE    = regexp.MustCompile(`(?m)^\s*(?:- )?uses: (\S+)(.*)$`)
	pinnedRE  = regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	slsaRE    = regexp.MustCompile(`^slsa-framework/slsa-github-generator/\.github/workflows/[a-z0-9_]+\.yml@v\d+\.\d+\.\d+$`)
	commentRE = regexp.MustCompile(`^\s+# v\d`)
)

func TestADR0007(t *testing.T) {
	t.Run("every third-party action is pinned to a full SHA with a version comment", func(t *testing.T) {
		n := 0
		for _, f := range tracked(t, ".github/workflows/*.yml") {
			for _, m := range usesRE.FindAllStringSubmatch(read(t, f), -1) {
				ref := m[1]
				if strings.HasPrefix(ref, "./") || slsaRE.MatchString(ref) {
					continue
				}
				n++
				if !pinnedRE.MatchString(ref) {
					t.Errorf("%s: %s is not pinned to a 40-character commit SHA", f, ref)
				} else if !commentRE.MatchString(m[2]) {
					t.Errorf("%s: %s has no trailing '# vX' version comment", f, ref)
				}
			}
		}
		if n == 0 {
			t.Error("no action references found in .github/workflows")
		}
	})
	t.Run("only the SLSA generator reusable workflows are referenced by tag", func(t *testing.T) {
		for _, f := range tracked(t, ".github/workflows/*.yml") {
			for _, m := range usesRE.FindAllStringSubmatch(read(t, f), -1) {
				if strings.Contains(m[1], "@v") && !slsaRE.MatchString(m[1]) {
					t.Errorf("%s: %s is referenced by tag", f, m[1])
				}
			}
		}
	})
	t.Run("Dependabot proposes action bumps", func(t *testing.T) {
		assertContains(t, ".github/dependabot.yml", "package-ecosystem: github-actions")
	})
	t.Run("every workflow sets top-level permissions", func(t *testing.T) {
		for _, f := range tracked(t, ".github/workflows/*.yml") {
			assertMatch(t, f, `(?m)^permissions:`)
		}
	})
}
