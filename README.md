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

- `goose-wing` provides QUIC, TLS 1.3 (`PureGoose` RFC 7250 Raw Public Keys and
  RFC 5705/8446 key exporter), `BLAKE3`, IETF QAD / `n0` NAT frames, WebSocket,
  HTTP client, DNS wire codecs, and non-blocking event loops.
- `goose-iroh` layers Ed25519 `EndpointId` identity, `iroh-relay-v2`/`v3`
  WebSocket datagram forwarding, `Pkarr`/DNS endpoint discovery, and relay plus
  direct UDP path upgrading over shared bounded buffers.

## Module overview

| Module | Scope | Status |
| :--- | :--- | :--- |
| `base/` (`iroh_base`) | `EndpointId`, `RelayUrl`, `EndpointAddr`, `.iroh.invalid` labels | Implemented |
| `relay/` (`iroh_relay`) | Postcard frames, `BLAKE3` + TLS EKM auth, WS client & server hub | Implemented |
| `lookup/` (`iroh_lookup`) | Signed `Pkarr` HTTP relay (`BEP44`), DoH & UDP `_iroh` TXT DNS | Implemented |
| `endpoint/` (`iroh_endpoint`) | RPK QUIC endpoint, `fd7a::` relay mux, QAD, NAT hole punching | Implemented |
| `examples/` | Direct RPK echo and Pkarr + relay-to-UDP upgrade demos | Implemented |

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`
- GCC 14+ or Clang 18+
- `just` 1.50+ and Python 3.10+ for local test and invariant runners

## Build, examples, and tests

```bash
just install-hooks
just check
just lit
goose run --offline examples/echo.goose
goose build --offline -O2 -o relay_demo examples/relay_discovery_echo.goose
./relay_demo
goose format --check .
```

## Documentation

- [Architecture](docs/architecture.md): Layer split between `goose-wing` and
  `goose-iroh`, implemented modules, and buffer ownership model.
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md): Coding
  standards, test workflow, and vulnerability reporting.

## License

`goose-iroh` uses the Apache License, Version 2.0. See [LICENSE](LICENSE) for
details.

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
