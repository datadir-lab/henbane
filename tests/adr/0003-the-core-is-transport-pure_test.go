package adr

import "testing"

// ADR 0003 — The core is transport-pure

func TestADR0003(t *testing.T) {
	t.Run("ports hold the contract and adapters live under internal/adapters", func(t *testing.T) {
		assertFile(t, "internal/ports/ports.go")
		for _, a := range []string{"proxy", "authz", "challenge", "metrics", "sink"} {
			if len(tracked(t, "internal/adapters/"+a+"/*.go")) == 0 {
				t.Errorf("internal/adapters/%s: no Go files", a)
			}
		}
	})
	t.Run("TestCorePurity forbids transport, adapters, config and clientip in the core", func(t *testing.T) {
		const f = "internal/arch/arch_test.go"
		assertContains(t, f, "func TestCorePurity(t *testing.T)")
		for _, want := range []string{`dep == "net/http"`, `"/internal/adapters"`, `"/internal/config"`, `"/internal/clientip"`} {
			assertContains(t, f, want)
		}
	})
	t.Run("the core package list covers ports, core, pow and the fingerprint parsers", func(t *testing.T) {
		for _, p := range []string{"/internal/ports\"", "/internal/core\"", "/internal/pow\"", "/h2fp\"", "/tlsfp\""} {
			assertContains(t, "internal/arch/arch_test.go", "mainModule + \""+p)
		}
	})
	t.Run("the CLI and the embeddable API both wire through internal/assembly", func(t *testing.T) {
		assertContains(t, "henbane.go", `"github.com/datadir-lab/henbane/internal/assembly"`)
		assertContains(t, "cmd/henbane/app.go", `"github.com/datadir-lab/henbane/internal/assembly"`)
	})
}
