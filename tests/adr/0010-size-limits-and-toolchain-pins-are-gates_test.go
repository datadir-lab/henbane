package adr

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// ADR 0010 — Size limits and toolchain pins are gates

var (
	goLineRE     = regexp.MustCompile(`(?m)^go (\d+)\.(\d+)\.(\d+)$`)
	golangBaseRE = regexp.MustCompile(`(?m)^FROM golang:(\d+)\.(\d+)(?:@sha256:[0-9a-f]{64}|-\S+)? AS build$`)
)

func TestADR0010(t *testing.T) {
	t.Run("the size check passes and its baseline only lists oversize files", func(t *testing.T) {
		var b struct {
			Limit int            `json:"limit"`
			Files map[string]int `json:"files"`
		}
		if err := json.Unmarshal([]byte(read(t, "docs/guardrails/size-baseline.json")), &b); err != nil {
			t.Fatalf("size-baseline.json: %v", err)
		}
		if b.Limit != 400 {
			t.Errorf("size-baseline.json: limit %d, want 400", b.Limit)
		}
		for f, n := range b.Files {
			if n <= 400 {
				t.Errorf("size-baseline.json: %s has %d lines, under the limit (remove it)", f, n)
			}
		}
		if out := run(t, python(t), "scripts/guardrails/check-size.py"); !strings.Contains(out, "size: PASS") {
			t.Errorf("check-size: %s", out)
		}
	})
	t.Run("the size check caps AGENTS.md at 40 and guardrail docs at 150 lines", func(t *testing.T) {
		assertContains(t, "scripts/guardrails/check-size.py", `DOC_LIMITS = [("AGENTS.md", 40), ("CLAUDE.md", 1)]`)
		assertContains(t, "scripts/guardrails/check-size.py", "GUARDRAIL_DOC_LIMIT = 150")
		assertContains(t, "scripts/guardrails/check-size.py", "CODE_LIMIT = 400")
	})
	t.Run("every go.mod has the same exact go line and the Dockerfile uses its minor", func(t *testing.T) {
		g := goLineRE.FindStringSubmatch(read(t, "go.mod"))
		if g == nil {
			t.Fatal("go.mod: the go line must be an exact version, go X.Y.Z")
		}
		for _, m := range []string{"caddy", "h2capture", "jsprobe"} {
			assertContains(t, m+"/go.mod", "\n"+g[0]+"\n")
		}
		c := golangBaseRE.FindStringSubmatch(read(t, "Dockerfile"))
		if c == nil || c[1] != g[1] || c[2] != g[2] {
			t.Errorf("Dockerfile: build stage must be golang:%s.%s (by digest)", g[1], g[2])
		}
	})
	t.Run("every workflow that sets up Go reads a go.mod", func(t *testing.T) {
		for _, f := range tracked(t, ".github/workflows/*.yml") {
			if !strings.Contains(read(t, f), "actions/setup-go@") {
				continue
			}
			assertMatch(t, f, `go-version-file: ([a-z0-9]+/)?go\.mod`)
			assertNoMatch(t, f, `(?m)^\s+go-version:`)
		}
	})
	t.Run("pre-push and CI run the size and toolchain checks", func(t *testing.T) {
		for _, s := range []string{"check-size.sh", "check-toolchain.sh"} {
			assertContains(t, "lefthook.yml", "run: bash scripts/guardrails/"+s)
			assertContains(t, "scripts/guardrails/ci.sh", "run bash scripts/guardrails/"+s)
		}
	})
}
