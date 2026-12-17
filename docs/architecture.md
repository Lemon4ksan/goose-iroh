# Architecture

`goose-iroh` implements peer-to-peer connectivity compatible with the `iroh`
wire protocols (`EndpointId` addressing, `iroh-relay`, `Pkarr`/DNS discovery,
and QUIC hole punching) in Goose on top of `goose-wing`.

## Layer split with `goose-wing`

Generic IETF transport and cryptographic standards live in `goose-wing` so
non-P2P applications can reuse them:

- TLS 1.3 Raw Public Keys (RFC 7250) and TLS exporter hooks (RFC 5705 / RFC
  8446).
- `BLAKE3` hashing and key derivation primitives.
- QUIC Address Discovery (`OBSERVED_ADDRESS`), `noq` NAT traversal frames
  (`ADD_ADDRESS`, `REACH_OUT`, `REMOVE_ADDRESS`), and path probing.

`goose-iroh` builds the P2P session orchestration on top of `wing`, imported as
`wing from "github.com/Lemon4ksan/goose-wing@v0.4.0"`:

- `base/`: `EndpointId` (32-byte Ed25519 key), `RelayUrl`, `EndpointAddr`, and
  lowercase base32hex `.iroh.invalid` DNS labels.
- `relay/`: WebSocket `iroh-relay-v2`/`v3` client and server hub with TLS
  key-material + `BLAKE3` node authentication. `relay/pool.goose` adds the
  `RelayPool` multi-relay failover pool ranked by `NetReport` RTT/health and
  `RelayMetricsSnapshot` Prometheus text exposition
  (`format_relay_prometheus_metrics`).
- `lookup/`: Signed `Pkarr` (`BEP44`) HTTP relay packets, `_iroh` TXT DNS
  discovery over DoH and UDP, `MemoryLookup`, and AI `ServiceDirectory` peer
  discovery and latency-aware selection. `lookup/mdns.goose` adds RFC 6762 /
  DNS-SD `_iroh._udp.local.` LAN discovery (`MdnsDiscovery`) and the
  `PkarrAutoPublisher` republish backoff/jitter state machine.
- `net_report/`: HTTP/HTTPS `/generate_204` relay prober, NAT-PMP/PCP/UPnP
  portmapper probes, UDP hairpin checks, and `NetReport` relay selection.
- `endpoint/`: Direct UDP plus virtual `fd7a:115c:a1e0::<slot>` relay
  multiplexed QUIC endpoint, `EndpointId` dialers, `PATH_CHALLENGE` migration,
  autonomous `MagicSockState` NAT coordination, and `PeerPolicy` /
  `PeerCapToken` access control. `endpoint/quic_multipath.goose` adds QUIC
  Multipath (`draft-ietf-quic-multipath-21`) path coordination across direct UDP
  and virtual relay locators plus bounded RFC 9221 `AppDatagram` channels.
- `protocol/` and `blobs/`: ALPN `Router`, `/iroh-agent/1` streaming RPC
  (`AgentRpcPeer`), `BlobTicket` / `EndpointTicket` codecs, and both in-memory
  and streaming disk-backed BLAKE3/Bao (`DiskBlobStore`, `BlobCollection`).
  `protocol/gossip.goose` adds HyParView + Plumtree topic gossip over the
  `Router` (`GossipNode`, `/iroh-gossip/1`). `blobs/disk_transfer.goose` adds
  disk-to-disk Bao chunk-proof streaming (`DiskBlobServer`, `DiskBlobTransfer`)
  and `DiskCollectionDownload` over RPK QUIC streams.
- `apps/` and `interop/`: `iroh_relayd` (`/generate_204`, `/ping`, `/healthz`,
  `/pkarr`, and Prometheus `GET /metrics` served as
  `text/plain; version=0.0.4`), `iroh_cli`, AI host `iroh_agentd` (`doctor`,
  `serve`, `call`), `examples/ai_agent_demo.goose`, and Rust `vendor/iroh` wire
  interop tests.

## Memory model

Wire codecs and endpoint types follow the `goose-wing` zero-heap-in-loops
invariants (`u8[..N]` fixed buffers, borrowed `const u8[:]` input slices, and
transactional `defer` rollback on error).
