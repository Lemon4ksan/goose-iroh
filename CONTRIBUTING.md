# Contributing to goose-iroh

This document covers architectural invariants, repository layout, and testing
workflows for `goose-iroh`.

## Architectural invariants

`goose-iroh` implements peer-to-peer QUIC transport, relay fallback, and
endpoint discovery in [Goose](https://github.com/aardappel/goose) on top of
[`goose-wing`](https://github.com/Lemon4ksan/goose-wing). Contributions must
follow four rules:

1. Avoid dynamic heap allocations (`[>..]`) on packet framing, relay codec, or
   address lookup hot paths. Use stack-allocated bounded arrays (`u8[..N]`) with
   compile-time capacities and parse from borrowed byte slices (`const u8[:]`).
2. Return error status enums or `(result, bool)` tuples on invalid wire bytes.
   Never panic or abort on untrusted relay, DNS, or QUIC network input.
3. Keep generic IETF extensions (RFC 7250 Raw Public Keys, QUIC Multipath, QAD,
   BLAKE3) clean and upstreamable into `goose-wing`, while keeping
   `iroh`-specific relay, discovery, and path-selection logic inside
   `goose-iroh`.
4. Write mutating APIs as free functions taking the target struct by reference
   as the first parameter
   (`fn add_relay(addr: EndpointAddr&, url: const u8[:])`) to support Uniform
   Function Call Syntax (UFCS).

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`.
- GCC 14+ (MinGW-w64 on Windows, native GCC on Linux) or Clang 18+.
- Python 3.10+ for `scripts/test_lit.py`, `scripts/lint_invariants.py`, and
  `tools/licensing.py`.
- `just` (optional) for running recipes from [`Justfile`](Justfile).

## Repository layout

```text
goose-iroh/
├── apps/             # Standalone iroh_relayd server and iroh_cli binary
├── base/             # EndpointId, RelayUrl, EndpointAddr, and DNS label codecs
├── blobs/            # BlobTicket codecs and BLAKE3/Bao verified chunk streaming
├── docs/             # Architecture and protocol notes
├── endpoint/         # RPK QUIC endpoint, relay mux, QAD, and MagicSockState
├── examples/         # Runnable direct and relay-upgraded P2P echo demos
├── interop/          # Cross-implementation Rust vendor/iroh wire interop harness
├── lookup/           # Pkarr BEP44, DoH/UDP TXT DNS, and MemoryLookup directory
├── net_report/       # /generate_204 probes, portmapper codecs, and NetReport
├── protocol/         # ALPN connection Router accept and dispatch loop
├── relay/            # iroh-relay V2/V3 client, hub, and Postcard wire codecs
├── scripts/          # Invariant linter, G-CRAP ratchet, and LIT test runners
├── tests/            # Native Goose LIT verification suites
├── tools/            # License check script and compiler wrapper helpers
├── iroh.goose        # Umbrella library entrypoint (`namespace iroh;`)
└── workspace.goose   # Local workspace entrypoint for IDE/LSP and checks
```

## Development and testing workflow

### 1. Typechecking and LIT verification

```bash
just check
just test
```

### 2. Formatting, invariants, and license headers

```bash
goose format .
goose format --check .
python scripts/lint_invariants.py --strict-examples --check-dead-code
python tools/licensing.py --check
```

If new files lack SPDX headers, run `python tools/licensing.py --fix`.

## Pull request checklist

- [ ] `just check` and `just lit` pass.
- [ ] Static invariants pass
  (`python scripts/lint_invariants.py --staged --strict-examples`).
- [ ] `.goose` files pass `goose format --check .`.
- [ ] `.md` files pass `goosemarklint check .` and
  `goosemarklint fmt --check .`.
- [ ] SPDX Apache-2.0 headers pass `python tools/licensing.py --check`.
