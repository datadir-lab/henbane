# 0005. Config and trust fail closed

- **Status:** Accepted
- **Date:** 2026-12-28
- **Relationship:** Records `docs/design/2026-11-17-fail-safe-audit.md` as a decision.

## Context

A config typo once disabled the honeypot with no error: a fail-open, the worst failure mode
for a security tool. The fail-safe audit then checked every accept-or-deny path, resource
bound and header-trust path, and wrote the invariants down.

## Decision

- Config decodes strictly (`KnownFields(true)`). An unknown key is a startup error.
  `TestLoadFileRejectsUnknownKey` pins it.
- Trust is granted only on positive proof. The core has no `recover()`, so a panic is a 500,
  never an allow.
- The fail-safe audit is the contract: a change that touches a listed invariant keeps its
  named test.

## Consequences

- A broken config stops the gateway instead of weakening it.
- New config keys must be added to the config struct before use.
- Reviewers check new trust paths against the audit's invariants.
