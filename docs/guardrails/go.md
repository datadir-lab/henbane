# Go — the rules that hold this codebase together

Sources: `CONTRIBUTING.md`, `docs/design/2026-11-13-henbane-design.md` (ports and adapters,
decision contract, event schema) and `docs/design/2026-11-17-fail-safe-audit.md` (the
invariants every change must keep).

## Dependencies (ADR 0002)

1. The main module builds on the Go standard library plus one allowlisted config library,
   `gopkg.in/yaml.v3`. Nothing else is compiled into the binary.
2. A new import outside the allowlist fails `internal/arch/deps_test.go` by design. Add a
   module to `allowedModules` only when a design doc sanctions it, in the same PR.
3. Dev and CI tools run through `go run tool@version` (staticcheck, govulncheck). They are not
   in `go.mod` and not in the binary.
4. A feature that needs a heavy dependency lives in its own Go module (`caddy/`, `h2capture/`,
   `jsprobe/`). See ADR 0004 and [layout.md](layout.md).

## Architecture (ADR 0003)

1. Ports and adapters. `internal/ports` holds the interfaces and the decision contract.
2. `internal/ports`, `internal/core`, `internal/flagstore`, the pure detectors and generators,
   `internal/pow`, `h2fp` and `tlsfp` are transport-pure: no `net/http`, no
   `internal/adapters`, no `internal/config`, no `internal/clientip`.
3. `internal/arch/arch_test.go` (`TestCorePurity`) lists those packages. A new core package
   is added to that list in the same PR.
4. `internal/assembly` wires config into the engine. `cmd/henbane` (CLI) and `henbane.go`
   (the embeddable `henbane.New` / `hb.Handler`, v0) both go through it.

## Fail safe (ADR 0005, the fail-safe audit)

1. Trust is granted only on positive proof. On error, absence or malformation: deny or abstain.
2. Config decodes with `KnownFields(true)`. An unknown key is a startup error, never a silently
   disabled protection.
3. No `recover()` in the core: a panic is a 500, never an allow. Unhandled verdicts fail closed.
4. Scoring only raises the tier. A soft signal never lowers a definitive verdict.
5. A client header is a signal, never a grant. The only trust inputs are the gated
   `X-Forwarded-For` (trusted proxies only), the HMAC-verified, IP-bound PoW cookie and a
   verified Web Bot Auth signature.
6. Compare secrets and MACs in constant time (`hmac.Equal`). Check lengths before slicing.

## Bounded work (zero trust)

1. Validate and bound every external input. Anything attacker-sized needs an explicit cap
   (User-Agent bytes, `X-Forwarded-For` hops, PTR fan-out, sniff deadlines, header size).
2. Read every body through `io.LimitReader`. No unbounded `io.ReadAll` on a request path.
3. Response size never depends on the request size (the maze caps the echoed path).
4. Build expensive models once at startup. Per request work is clamped.
5. Never let untrusted data into a log line or a decision unsanitized.

## Style

1. `gofmt` is law (the hook fixes staged files). `go vet` and `staticcheck` are clean.
2. Errors: wrap with `%w` and context; never ignore one on a security path.
3. Code files max 400 lines ([gates.md](gates.md#size-limits-and-the-ratchet)). Split by
   responsibility, not by line count.
4. Exported identifiers of the public package (`henbane`) have doc comments. The API is v0 and
   experimental: say so in a breaking change (`feat!:`).
5. Generated data (`internal/detect/*/data_gen.go`) is regenerated with `go generate`, never
   edited by hand.
