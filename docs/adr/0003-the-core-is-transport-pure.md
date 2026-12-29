# 0003. The core is transport-pure

- **Status:** Accepted
- **Date:** 2026-12-28
- **Status note:** Records the ports-and-adapters layout of the design doc (2026-11-13).

## Context

The same engine runs as a reverse proxy, a `net/http` middleware, a Caddy module and a
ForwardAuth sidecar. If detectors or the engine knew about HTTP, config files or client-IP
headers, each form factor would need its own copy, and header trust would leak into decisions.

## Decision

- `internal/ports` holds the interfaces and the decision contract. Adapters live in
  `internal/adapters/`.
- The core packages (`internal/ports`, `internal/core`, `internal/flagstore`, the pure
  detectors and generators, `internal/pow`, `h2fp`, `tlsfp`) import no `net/http`, no
  `internal/adapters`, no `internal/config` and no `internal/clientip`.
- `internal/arch/arch_test.go` (`TestCorePurity`) enforces this list.
- `internal/assembly` is the one place that wires config into the engine. The CLI and the
  embeddable `henbane.New` both use it.

## Consequences

- Every form factor gets the same decisions from the same code.
- The core is tested without servers or sockets.
- A new core package must be added to `TestCorePurity` by hand.
