# 0004. Heavy integrations are separate Go modules

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Some features need large or deprecated dependencies: the Caddy module needs Caddy's whole
tree, HTTP/2 frame capture needs `golang.org/x/net/http2`, and device fingerprinting is an
opt-in surveillance build. ADR 0002 keeps them out of the main module.

## Decision

- `caddy/`, `h2capture/` and `jsprobe/` each have their own `go.mod`, with
  `replace github.com/datadir-lab/henbane => ../`.
- Each has its own CI workflow (`caddy.yml`, `h2capture.yml`, `jsprobe.yml`) that runs only
  when its paths, or the parent packages it uses, change.
- The main module never imports them.

## Consequences

- The zero-dependency promise holds for the main binary and the embeddable package.
- A change to the public API may break an extra module; its workflow catches that.
- Each module pins the same Go version (ADR 0010).
