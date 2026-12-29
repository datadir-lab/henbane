# Naming

## Go

1. Packages: short, lower case, one word, no underscores (`denylist`, `webbotauth`, `clientip`).
   The directory name is the package name.
2. Files: lower case, `snake_case` only when needed (`fail2ban_sync_test.go`). Generated files
   end in `_gen.go` and start with `// Code generated ... DO NOT EDIT.`.
3. Tests: `TestThingDoesWhat` that reads as a sentence (`TestForgedChallengeRejected`).
4. Binaries: `henbane` (CLI), `henbane-h2` (h2capture), `henbane-surveil` (jsprobe).

## Config and metrics

1. YAML config keys are `snake_case` (`flag_ttl`, `trusted_proxies`, `links_per_page`).
   Unknown keys fail at startup, so a rename is a breaking change (`feat!:` + README update).
2. Prometheus metrics are `henbane_<noun>_<unit>` (`henbane_requests_total`).
3. Log fields are short `snake_case` (`action`, `tier`, `ip`, `tls_fp`). The event schema is in
   the design doc; a renamed field breaks fail2ban filters and dashboards.

## Docs, branches, ADRs

1. Design docs: `docs/design/YYYY-MM-DD-<kebab-topic>.md`.
2. ADRs: `docs/adr/NNNN-<kebab-slug>.md`, title in sentence case. Its test is
   `tests/adr/NNNN-<same slug>_test.go`.
3. Name no third-party product in an ADR title when you can avoid it.
4. Branches: `<issue key in lower case>-<slug>` for maintainers, any kebab-case for
   contributors ([workflow.md](workflow.md)).
5. Guardrail docs: `docs/guardrails/<topic>.md`, one topic per file, max 150 lines.
6. CI secrets (if a workflow ever needs one) are `SCREAMING_SNAKE_CASE`.
