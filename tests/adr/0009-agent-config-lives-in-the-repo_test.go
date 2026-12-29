package adr

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// ADR 0009 — Agent config lives in the repo

var (
	lspPluginRE  = regexp.MustCompile(`^[a-z0-9-]+-lsp@claude-plugins-official$`)
	programsRE   = regexp.MustCompile(`(?m)^programs: \[(.*)\]`)
	sourceLineRE = regexp.MustCompile(`^datadir/claude-skills@[0-9a-f]{7,40}\n?$`)
	privateRE    = regexp.MustCompile(`(?i)[a-z0-9-]+\.datadir\.dev|[A-Z]:\\Users\\|/home/[a-z]+/|multica`)
)

func TestADR0009(t *testing.T) {
	t.Run("CLAUDE.md is exactly @AGENTS.md and AGENTS.md routes to the guardrails", func(t *testing.T) {
		assertEqual(t, strings.TrimSpace(read(t, "CLAUDE.md")), "@AGENTS.md", "CLAUDE.md")
		assertContains(t, "AGENTS.md", "YOU MUST READ `docs/guardrails/")
	})
	t.Run("the shared checker is vendored, tracked, and passes on this repo", func(t *testing.T) {
		const c = "scripts/guardrails/agent-config-check.py"
		if len(tracked(t, c)) != 1 {
			t.Errorf("%s: not tracked", c)
		}
		if out := run(t, python(t), c, "."); !strings.Contains(out, "agent-config: ok") {
			t.Errorf("agent-config-check: %s", out)
		}
	})
	t.Run("pre-push and CI run the agent-config check", func(t *testing.T) {
		assertContains(t, "lefthook.yml", "run: bash scripts/guardrails/check-agent-config.sh")
		assertContains(t, "scripts/guardrails/ci.sh", "run bash scripts/guardrails/check-agent-config.sh")
	})
	t.Run("settings.json holds only hooks and LSP plugins", func(t *testing.T) {
		var s map[string]json.RawMessage
		if err := json.Unmarshal([]byte(read(t, ".claude/settings.json")), &s); err != nil {
			t.Fatalf(".claude/settings.json: %v", err)
		}
		for k := range s {
			if k != "hooks" && k != "enabledPlugins" && k != "$schema" {
				t.Errorf(".claude/settings.json: key %q not allowed (hooks and enabledPlugins only)", k)
			}
		}
		var plugins map[string]bool
		if raw, ok := s["enabledPlugins"]; ok {
			if err := json.Unmarshal(raw, &plugins); err != nil {
				t.Errorf(".claude/settings.json enabledPlugins: %v", err)
			}
		}
		for p := range plugins {
			if !lspPluginRE.MatchString(p) {
				t.Errorf(".claude/settings.json: plugin %s is not a *-lsp@claude-plugins-official plugin", p)
			}
		}
	})
	t.Run("requires.yaml lists the programs the hooks and guardrails call", func(t *testing.T) {
		m := programsRE.FindStringSubmatch(read(t, ".claude/requires.yaml"))
		if m == nil {
			t.Fatal(".claude/requires.yaml: no 'programs: [...]' line")
		}
		have := map[string]bool{}
		for _, p := range strings.Split(m[1], ",") {
			have[strings.TrimSpace(p)] = true
		}
		for _, p := range []string{"bash", "git", "python3", "go", "gopls", "lefthook", "shellcheck"} {
			if !have[p] {
				t.Errorf(".claude/requires.yaml: programs lacks %s", p)
			}
		}
	})
	t.Run("vendored skills name their source and personal settings are git-ignored", func(t *testing.T) {
		for _, f := range tracked(t, ".claude/skills/*/.source") {
			if !sourceLineRE.MatchString(read(t, f)) {
				t.Errorf("%s: must be datadir/claude-skills@<commit>", f)
			}
		}
		assertMatch(t, ".gitignore", `(?m)^\.claude/settings\.local\.json$`)
		if len(tracked(t, ".claude/settings.local.json")) != 0 {
			t.Errorf(".claude/settings.local.json is tracked")
		}
	})
	t.Run("the public agent and guardrail files name no private host, path or tracker", func(t *testing.T) {
		files := append(tracked(t, "AGENTS.md", "CLAUDE.md", ".claude/*", ".claude/**/*", "docs/guardrails/*.md", "docs/adr/*.md"),
			tracked(t, "scripts/guardrails/*.sh", "lefthook.yml")...)
		for _, f := range files {
			if m := privateRE.FindString(read(t, f)); m != "" {
				t.Errorf("%s: private reference %q (this repo is public)", f, m)
			}
		}
	})
}
