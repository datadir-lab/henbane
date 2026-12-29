package adr

import (
	"regexp"
	"strings"
	"testing"
)

// ADR 0002 — The main module depends only on the standard library and one config library

var requireRE = regexp.MustCompile(`(?m)^(?:require\s+|\t)([a-z0-9.\-/]+\.[a-z]+/\S+) v\S+`)

func TestADR0002(t *testing.T) {
	t.Run("go.mod requires only gopkg.in/yaml.v3", func(t *testing.T) {
		var mods []string
		for _, m := range requireRE.FindAllStringSubmatch(read(t, "go.mod"), -1) {
			mods = append(mods, m[1])
		}
		assertEqual(t, strings.Join(mods, ","), "gopkg.in/yaml.v3", "go.mod requires")
	})
	t.Run("the allowlist test exists and allows only yaml.v3", func(t *testing.T) {
		const f = "internal/arch/deps_test.go"
		assertContains(t, f, "func TestDependencyAllowlist(t *testing.T)")
		assertMatch(t, f, `(?m)^\t"gopkg\.in/yaml\.v3": true,$`)
		assertNoMatch(t, f, `(?m)^\t"[^"]+": true,\n\t"[^"]+": true,`)
	})
	t.Run("dev tools run via go run, not as module requirements", func(t *testing.T) {
		assertContains(t, ".github/workflows/ci.yml", "go run honnef.co/go/tools/cmd/staticcheck@")
		assertContains(t, ".github/workflows/ci.yml", "go run golang.org/x/vuln/cmd/govulncheck@")
		assertNoMatch(t, "go.mod", `honnef\.co|golang\.org/x/vuln`)
	})
}
