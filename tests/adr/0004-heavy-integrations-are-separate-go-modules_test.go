package adr

import (
	"strings"
	"testing"
)

// ADR 0004 — Heavy integrations are separate Go modules

var extraModules = []string{"caddy", "h2capture", "jsprobe"}

func TestADR0004(t *testing.T) {
	t.Run("each integration has its own go.mod that replaces the parent with ../", func(t *testing.T) {
		for _, m := range extraModules {
			f := m + "/go.mod"
			assertContains(t, f, "module github.com/datadir-lab/henbane/"+m+"\n")
			assertContains(t, f, "replace github.com/datadir-lab/henbane => ../")
		}
	})
	t.Run("each integration has its own path-filtered CI workflow", func(t *testing.T) {
		for _, m := range extraModules {
			f := ".github/workflows/" + m + ".yml"
			assertContains(t, f, "paths: ["+m+"/**")
			assertContains(t, f, "working-directory: "+m)
		}
	})
	t.Run("the main module never imports an integration module", func(t *testing.T) {
		for _, f := range tracked(t, "*.go") {
			if strings.HasPrefix(f, "caddy/") || strings.HasPrefix(f, "h2capture/") || strings.HasPrefix(f, "jsprobe/") {
				continue
			}
			for _, m := range extraModules {
				assertNoMatch(t, f, `"github\.com/datadir-lab/henbane/`+m+`[/"]`)
			}
		}
	})
}
