# Agent rules and repository architecture (Part 1 of 2)

This file (`AGENTS.md`) and [`.agents/AGENTS.md`](file:///.agents/AGENTS.md)
form the two-part rulebook for `goose-iroh`.

- **Part 1 (`AGENTS.md`)**: Architecture, dependencies (`goose-wing`,
  `goose-crypto`), module map, and Goose `v2026.5` idioms.
- **Part 2 ([`.agents/AGENTS.md`](file:///.agents/AGENTS.md))**: CI,
  `goose-lit`, static invariants 1-19 (`scripts/lint_invariants.py`),
  formatting, and communication rules.

## Repository architecture and dependencies

- [`iroh.goose`](file:///iroh.goose) (`namespace iroh;`): Umbrella library
  package importing `crypto from "SorinS/goose-crypto@v0.9.8"` and
  `wing from "github.com/Lemon4ksan/goose-wing@v0.3.0"`.
- [`workspace.goose`](file:///workspace.goose): Workspace umbrella entry for
  `goose lsp` and offline repo-wide `goose check`.
- Modules:
  - `base/` (`namespace iroh_base;`): `EndpointId`, `RelayUrl`, `EndpointAddr`,
    and base32 DNSSEC label codecs (`<z32>.iroh.invalid`).
  - Planned MVP modules: `relay/` (`iroh-relay-v2`/`v3` over
    `wing_realtime`/WebSocket + TLS exporter), `lookup/` (`Pkarr`/DNS TXT via
    `wing_dns` and `wing_client`), and `endpoint/` (UDP + relay multiplexer,
    NAT hole punching).

## Canonical dependencies (`goose-wing` reuse rule)

Never re-implement primitives already provided by `goose-wing` (`wing_core`,
`wing_quic`, `wing_tls`, `wing_dns`, `wing_realtime`, `wing_net`, `wing_client`):

- Use `core::*` (`wing_core`) for byte search, ASCII case folding, base64/hex,
  integer parsing, saturating math, `ByteCursor`, `ByteBuilder`,
  `ct_eq_bytes`, `secure_zeroize_*`, and `secure_scrub_stack`.
- Use `wing_tls::session_export_keying_material` for RFC 5705 / RFC 8446 §7.5
  TLS key material exports instead of custom key-schedule code.
- Use `wing_dns` and `wing_realtime` for DNS wire packets and WebSocket
  framing.

## Goose `v2026.5` idioms

- **Size classes & buffers**: Keep wire structs free of `[>..]`; use fixed
  `u8[..N]` buffers and borrowed `const u8[:]` slices. Use `.try_push`,
  `.try_append`, and `.try_set` instead of unchecked capacity drops.
- **Transactional rollback**: For functions mutating `idx: i64&` or `out: B&`
  and returning `bool`, save state and restore on failure with `defer if
  !committed { ... };`.
- **Anti-hallucination**: No integer suffixes (`1u64`), no `usize`/`isize`, no
  `import ... as ...` (use file-local `namespace core = wing_core;` aliases).

See [`.agents/AGENTS.md`](file:///.agents/AGENTS.md) for Part 2.
