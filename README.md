# goose-iroh

[![Goose
Language](https://img.shields.io/badge/lang-goose-blue.svg?style=flat-square)](https://github.com/aardappel/goose)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-iroh/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-iroh?style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/releases)
[![Platform: Linux
x64](https://img.shields.io/badge/platform-Linux%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/releases)
[![Platform: macOS
arm64](https://img.shields.io/badge/platform-macOS%20arm64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/releases)
[![Platform: Windows
x64](https://img.shields.io/badge/platform-Windows%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/releases)

Peer-to-peer QUIC transport, relay fallback, and key-based endpoint discovery
for the [Goose programming language](https://github.com/aardappel/goose), built
on top of [`goose-wing`](https://github.com/Lemon4ksan/goose-wing) and wire
compatible with [`n0-computer/iroh`](https://github.com/n0-computer/iroh).

## Architecture

`goose-iroh` separates application-level P2P orchestration from generic IETF
protocol primitives:

- `goose-wing` provides QUIC, TLS 1.3 (`PureGoose` and RFC 5705 exporter),
  WebSocket, HTTP client, DNS wire codecs, and non-blocking event loops.
- `goose-iroh` layers Ed25519 `EndpointId` identity, `iroh-relay-v2`/`v3`
  WebSocket datagram forwarding, `Pkarr`/DNS endpoint discovery, and NAT hole
  punching over shared bounded buffers without per-packet heap allocations.

## MVP roadmap and module scope

| Module / Phase | Scope | Status |
| :--- | :--- | :--- |
| `base/` (`iroh_base`) | `EndpointId`, `RelayUrl`, `EndpointAddr`, `.iroh.invalid` labels | Scaffolded |
| Phase 1: Direct QUIC | RFC 7250 Raw Public Keys in `wing/tls`, direct UDP `dial`/`accept` | Planned |
| Phase 2: Relay & Lookup | `BLAKE3`, `iroh-relay-v3` WebSocket client, HTTP `Pkarr` and DNS TXT | Planned |
| Phase 3: NAT Hole Punch | `OBSERVED_ADDRESS` (QAD), Multipath QUIC, `ADD_ADDRESS`/`PUNCH_ME_NOW` | Planned |

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`
- GCC 14+ or Clang 18+
- `just` 1.50+ and Python 3.10+ for local test and invariant runners

## Build and test

```bash
just install-hooks
just check
just test
just fmt-check
```

## Documentation

- [Architecture](docs/architecture.md): Layer split between `goose-wing` and
  `goose-iroh`, planned modules, and buffer ownership model.
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md): Coding
  standards, test workflow, and vulnerability reporting.

## License

`goose-iroh` uses the Apache License, Version 2.0. See [LICENSE](LICENSE) for
details.

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
