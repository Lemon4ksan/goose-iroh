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

Peer-to-peer QUIC transport, relay fallback, NAT hole punching, and key-based
endpoint discovery for the [Goose programming
language](https://github.com/aardappel/goose), built on top of
[`goose-wing`](https://github.com/Lemon4ksan/goose-wing) and wire compatible
with [`n0-computer/iroh`](https://github.com/n0-computer/iroh).

## Architecture

`goose-iroh` separates application-level P2P orchestration from generic IETF
protocol primitives:

- `goose-wing` provides QUIC, TLS 1.3 (`PureGoose` RFC 7250 Raw Public Keys and
  RFC 5705/8446 key exporter), `BLAKE3`, IETF QAD / `n0` NAT frames, WebSocket,
  HTTP client, DNS wire codecs, and non-blocking event loops.
- `goose-iroh` layers Ed25519 `EndpointId` identity, `iroh-relay-v2`/`v3`
  WebSocket datagram forwarding with `RelayPool` failover,
  `Pkarr`/DNS/mDNS/memory endpoint discovery, relay and portmapper probing,
  autonomous `MagicSockState` path upgrading, QUIC Multipath, peer ACL and
  capability tokens, AI `ServiceDirectory` selection, ALPN `Router` +
  `/iroh-agent/1` streaming RPC, HyParView + Plumtree gossip, and disk-to-disk
  BLAKE3/Bao blob transfer.

`goose-iroh` tracks `wing from "github.com/Lemon4ksan/goose-wing@main"` and
`crypto from "SorinS/goose-crypto@v0.9.8"`.

## Module overview

| Module | Scope | Status |
| :--- | :--- | :--- |
| `base/` (`iroh_base`) | `EndpointId`, `RelayUrl`, `EndpointAddr`, `.iroh.invalid` labels | Implemented |
| `relay/` (`iroh_relay`) | Postcard frames, `BLAKE3` + TLS EKM auth, WS client & server hub | Implemented |
| `relay/pool.goose` | `RelayPool` RTT/health failover, `RelayMetricsSnapshot` Prometheus text | Implemented |
| `lookup/` (`iroh_lookup`) | `Pkarr` (`BEP44`), `_iroh` TXT DNS, `MemoryLookup`, AI `ServiceDirectory` | Implemented |
| `lookup/mdns.goose` | `_iroh._udp.local.` mDNS discovery, `PkarrAutoPublisher` backoff | Implemented |
| `net_report/` (`iroh_net_report`) | `/generate_204` probes, NAT-PMP/PCP/UPnP portmapper, `NetReport` | Implemented |
| `endpoint/` (`iroh_endpoint`) | RPK QUIC endpoint, `fd7a::` mux, QAD, `MagicSockState`, `peer_filter` | Implemented |
| `endpoint/quic_multipath.goose` | QUIC Multipath UDP + relay paths, RFC 9221 `AppDatagram` channels | Implemented |
| `protocol/` (`iroh_protocol`) | ALPN `Router` accept/dispatch loop and `/iroh-agent/1` streaming RPC | Implemented |
| `protocol/gossip.goose` | HyParView + Plumtree topic gossip (`/iroh-gossip/1`) | Implemented |
| `blobs/` (`iroh_blobs`) | `BlobTicket`, in-memory Bao, `DiskBlobStore` & `BlobCollection` | Implemented |
| `blobs/disk_transfer.goose` | Disk-to-disk Bao chunk proofs and `BlobCollection` transfer | Implemented |
| `apps/` | `iroh_relayd` (with `/metrics`), `iroh_cli`, and AI host `iroh_agentd` | Implemented |
| `interop/` | Cross-implementation wire tests against Rust `vendor/iroh` | Implemented |
| `examples/` | Direct RPK echo, relay-to-UDP upgrade, and `ai_agent_demo` | Implemented |

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`
- GCC 14+ or Clang 18+
- `just` 1.50+ and Python 3.10+ for local test and invariant runners
- Rust / Cargo toolchain when running `interop/run_rust_interop.py`

## Build, examples, and tests

```bash
just install-hooks
just check
just lit
goose run --offline examples/echo.goose
goose build --offline -O2 -o relay_demo examples/relay_discovery_echo.goose
./relay_demo
goose build --offline -O2 -o iroh_relayd apps/iroh_relayd.goose
./iroh_relayd --port 3340 &
curl http://127.0.0.1:3340/metrics
goose build --offline -O2 -o iroh_cli apps/iroh_cli.goose
goose build --offline -O2 -o iroh_agentd apps/iroh_agentd.goose
goose build --offline -O2 -o ai_agent_demo examples/ai_agent_demo.goose
python interop/run_rust_interop.py --offline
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
