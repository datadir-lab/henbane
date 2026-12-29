# 0009. Agent config lives in the repo

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

People and coding agents work on this repo from different machines. Plugins and marketplaces
are not installed in unattended agent runs, but files in the repo are read everywhere.

## Decision

- `CLAUDE.md` is exactly `@AGENTS.md`. `AGENTS.md` is a router to `docs/guardrails/`.
- Skills, MCP servers and hooks are files in the repo (`.claude/`, `.mcp.json`).
  `enabledPlugins` holds only LSP plugins (`gopls-lsp`).
- `.claude/requires.yaml` lists the programs the setup needs.
- `.claude/settings.local.json` is personal and git-ignored.
- A vendored, byte-identical `scripts/guardrails/agent-config-check.py` checks all of this in
  pre-push and CI.

## Consequences

- Every machine gets the same agent setup; a change goes through a PR like code.
- Nothing private may go into these files: the repo is public.
