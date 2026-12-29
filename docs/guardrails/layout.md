# Layout — where things live

## Go modules

1. `/` — the main module `github.com/datadir-lab/henbane` (stdlib + `yaml.v3` only).
2. `caddy/` — the Caddy module, its own `go.mod` (Caddy's dependency tree stays out of the main
   module). CI: `.github/workflows/caddy.yml`.
3. `h2capture/` — HTTP/2 frame capture (`golang.org/x/net/http2`), own `go.mod`. CI:
   `h2capture.yml`.
4. `jsprobe/` — the opt-in device-fingerprinting build, own `go.mod`. CI: `jsprobe.yml`.
5. Each extra module has `replace github.com/datadir-lab/henbane => ../`.

## Main module

| Path | What |
| --- | --- |
| `henbane.go` | the embeddable middleware API (`henbane.New`, `Handler`, `MetricsHandler`) |
| `cmd/henbane/` | the CLI: proxy, sidecar, canary tools, version |
| `internal/ports/` | interfaces and the decision contract |
| `internal/core/` | the engine: runs detectors, fuses signals, decides |
| `internal/detect/<name>/` | one detector per package (denylist, honeypot, velocity, goodbot, ...) |
| `internal/generate/` | labyrinth, poison (babble, splice, article, canary), bomb |
| `internal/pow/` | proof-of-work challenge and tokens |
| `internal/adapters/` | transport and IO: proxy, authz (sidecar), challenge page, metrics, sink, report |
| `internal/assembly/` | wires config into the engine (shared by CLI and middleware) |
| `internal/config/` | YAML config, strict decoding |
| `internal/clientip/` | client IP resolution behind trusted proxies |
| `internal/flagstore/` | bounded flag state |
| `internal/arch/` | architecture and dependency allowlist tests |
| `h2fp/`, `tlsfp/` | pure HTTP/2 and TLS (JA4) fingerprint parsers |
| `example_test.go` | runnable examples for the public API |

## Everything else

| Path | What |
| --- | --- |
| `docs/design/` | dated design docs, one per slice (`YYYY-MM-DD-<topic>.md`) |
| `docs/adr/` | architecture decision records + index ([adr.md](adr.md)) |
| `docs/guardrails/` | these rules, `commit-vectors.json`, `size-baseline.json` |
| `docs/deploy/` | deployment guides (sidecar) |
| `deploy/` | fail2ban filter and jail, honeypot guide |
| `research/` | the poison-survival study (Go emitter + Python). Never imported by the gateway |
| `assets/logo/` | brand assets and the WCAG-audited palette |
| `tests/adr/` | one Go test per ADR + the coverage gate |
| `scripts/guardrails/` | hook and CI checks (bash + Python) |
| `.github/workflows/` | CI, release, Scorecard |
| `.claude/` | agent config ([agent-config.md](agent-config.md)) |

## Rules

1. A new detector is a new `internal/detect/<name>/` package with its own tests.
2. A new heavy integration is a new Go module, not a new import in the main module.
3. Tests sit next to the code (`*_test.go`). ADR tests live in `tests/adr/`.
4. Do not put build output in the tree; `.gitignore` covers the binaries and `dist/`.
