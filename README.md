# goose-iroh

[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-iroh/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-iroh?style=flat-square)](https://github.com/Lemon4ksan/goose-iroh/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![Goose](https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square)](https://github.com/aardappel/goose)

`goose-iroh` provides key-based P2P QUIC transport with relay fallback and NAT
hole punching for [Goose](https://github.com/aardappel/goose), wire-compatible
with [`n0-computer/iroh`](https://github.com/n0-computer/iroh) on top of
[`goose-wing`](https://github.com/Lemon4ksan/goose-wing) (`v0.4.0`).

![goose-iroh key-based dialing and path upgrade](.github/assets/path.svg)

## Quick start

Prerequisites: Goose `v2026.5+`, GCC 14+ or Clang 18+, `just` 1.50+, and Python
3.10+ (Rust/Cargo only for `interop/run_rust_interop.py`).

```bash
just install-hooks
just check
just lit

goose run --offline examples/echo.goose
goose build --offline -O2 -o relay_demo examples/relay_discovery_echo.goose
./relay_demo
```

Run a relay daemon with Prometheus metrics:

```bash
goose build --offline -O2 -o iroh_relayd apps/iroh_relayd.goose
./iroh_relayd --port 3340 &
curl http://127.0.0.1:3340/metrics
```

Cross-check against Rust `iroh`:

```bash
python interop/run_rust_interop.py --offline
```

## Architecture

- `goose-wing` (`v0.4.0`) provides QUIC, TLS 1.3 Raw Public Keys (RFC 7250), RFC
  5705/8446 key export, `BLAKE3`, QAD/NAT frames, WebSocket, and DNS codecs.
- `goose-iroh` adds Ed25519 `EndpointId`, `iroh-relay-v2`/`v3` with `RelayPool`
  failover, `Pkarr`/DNS/mDNS discovery, `MagicSockState` path upgrades, QUIC
  Multipath, ALPN `Router`, `irpc 1.0`, gossip, and BLAKE3/Bao blobs.

| Module | Scope |
| :--- | :--- |
| `base/` (`iroh_base`) | `EndpointId`, `RelayUrl`, `EndpointAddr` |
| `relay/` (`iroh_relay`) | Postcard frames, `BLAKE3`/EKM auth, `RelayPool` |
| `lookup/` (`iroh_lookup`) | `Pkarr` (`BEP44`), `_iroh` TXT DNS, mDNS |
| `net_report/` | `/generate_204`, NAT-PMP/PCP/UPnP portmapper |
| `endpoint/` | RPK QUIC, QAD, `MagicSockState`, Multipath |
| `protocol/` | ALPN `Router`, `irpc 1.0`, HyParView + Plumtree |
| `blobs/` | `BlobTicket`, Bao proofs, `DiskBlobStore` |
| `apps/`, `interop/`, `examples/` | `iroh_relayd`, `iroh_cli`, `iroh_agentd`, tests |

## Documentation

- [Architecture](docs/architecture.md)
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md)

## License

`goose-iroh` uses the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
