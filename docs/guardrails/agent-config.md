# Agent config — skills, MCP servers, plugins, hooks

Coding agents (Claude Code and others) get their whole setup from files in this repo. A machine
provides only programs. Decision: [ADR 0009](../adr/0009-agent-config-lives-in-the-repo.md).

## What lives where

1. `CLAUDE.md` is exactly `@AGENTS.md`. `AGENTS.md` routes to `docs/guardrails/*.md`.
2. Skills: `.claude/skills/<name>/SKILL.md`. Today this repo has no skills.
3. Project subagents (optional): `.claude/agents/<name>.md`.
4. MCP servers: `.mcp.json` at the root. Today this repo has none.
5. Hooks and LSP plugins: `.claude/settings.json`. Today it enables only
   `gopls-lsp@claude-plugins-official` (the machine installs `gopls`). It has no Claude hooks.
   The git hooks are in `lefthook.yml` ([gates.md](gates.md)).
6. Machine needs: `.claude/requires.yaml` lists the programs, env vars and capabilities.
7. Personal overrides: `.claude/settings.local.json`. It is git-ignored. Never commit it.

## Skills

1. One directory per skill with front matter `name` (equals the directory) and `description`
   (one sentence: what it does and when to use it).
2. A skill shared with other maintainer repos is vendored, never edited in place. Its
   `.claude/skills/<name>/.source` records the source commit.
3. Add a skill only when this repo really uses it. Every skill description loads into every
   session.

## Rules

1. This repo is public. No secrets, internal host names, accounts or personal paths in any
   agent file.
2. Secrets appear only as `${VAR}` (or `${VAR:-default}`) in `.mcp.json`. Never a literal
   token, key or `user:pass@` URL.
3. Every `.mcp.json` `command` is in `requires.yaml` `programs`. Every `${VAR}` without a default
   is in `requires.yaml` `env`.
4. `enabledPlugins` holds only `*-lsp@claude-plugins-official`. Vendor anything else as files.
5. Never add `extraKnownMarketplaces`, `enableAllProjectMcpServers` or `bypassPermissions`.
6. A hook in `.claude/settings.json` also runs in unattended agent runs. Keep it fast and safe.

## The check

1. `scripts/guardrails/agent-config-check.py` is a byte-identical copy of the maintainers'
   shared checker. Do not edit it here. Re-copy it when the standard changes.
2. It runs in pre-push (`agent-config` in `lefthook.yml`) and in CI (`ci.sh`).
3. Run it by hand: `python3 scripts/guardrails/agent-config-check.py .`
