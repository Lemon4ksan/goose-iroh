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
  package importing `crypto from "SorinS/goose-crypto@v0.9.9"` and
  `wing from "github.com/Lemon4ksan/goose-wing@v0.4.0"`.
- [`workspace.goose`](file:///workspace.goose): Workspace umbrella entry for
  `goose lsp` and offline repo-wide `goose check`.
- Modules:
  - `base/` (`namespace iroh_base;`): `EndpointId`, `RelayUrl`, `EndpointAddr`,
    and base32 DNSSEC label codecs (`<z32>.iroh.invalid`).
  - `relay/` (`namespace iroh_relay;`): `iroh-relay-v2`/`v3` frames, handshake,
    client, and server hub over `wing_realtime`/WebSocket + TLS exporter.
    [`relay/pool.goose`](file:///relay/pool.goose) adds the `RelayPool`
    failover pool ranked by `NetReport` RTT/health and `RelayMetricsSnapshot`
    Prometheus text formatting (`format_relay_prometheus_metrics`).
  - `lookup/` (`namespace iroh_lookup;`): `Pkarr`, `_iroh` DNS TXT,
    `MemoryLookup`, and `ServiceDirectory`.
    [`lookup/mdns.goose`](file:///lookup/mdns.goose) adds RFC 6762 / DNS-SD
    `_iroh._udp.local.` discovery (`MdnsDiscovery`) and the
    `PkarrAutoPublisher` backoff state machine.
  - `net_report/` (`namespace iroh_net_report;`): Relay probes, portmapper
    probes, and `NetReport`.
  - `endpoint/` (`namespace iroh_endpoint;`): RPK QUIC endpoint, UDP + relay
    multiplexer, `MagicSockState` NAT hole punching, and `peer_filter`.
    [`endpoint/quic_multipath.goose`](file:///endpoint/quic_multipath.goose)
    adds QUIC Multipath (`draft-ietf-quic-multipath-21`) path coordination
    across direct UDP and relay locators plus RFC 9221 `AppDatagram` channels.
  - `protocol/` (`namespace iroh_protocol;`): ALPN `Router` and
    `/iroh-agent/1` RPC.
    [`protocol/irpc.goose`](file:///protocol/irpc.goose) adds `irpc 1.0`
    wire-compatible framing and streaming RPC (`IrpcPeer`).
    [`protocol/gossip.goose`](file:///protocol/gossip.goose) adds HyParView +
    Plumtree topic gossip (`GossipNode`, `/iroh-gossip/1`).
  - `blobs/` (`namespace iroh_blobs;`): `BlobTicket`, Bao streaming, and
    `DiskBlobStore`.
    [`blobs/disk_transfer.goose`](file:///blobs/disk_transfer.goose) adds
    disk-to-disk Bao chunk-proof streaming (`DiskBlobServer`,
    `DiskBlobTransfer`) and `DiskCollectionDownload`.
  - `apps/`: `iroh_relayd` (serves `/generate_204`, `/ping`, `/healthz`,
    `/metrics`, and `/pkarr`), `iroh_cli`, and `iroh_agentd`.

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

## Local reference repos and specifications (gitignored)

Never guess wire layouts, Goose compiler syntax, or upstream `iroh` behavior
from memory. Inspect the gitignored ground-truth trees on disk:

- `vendor/` (reference implementations):
  - `vendor/iroh`: Upstream `n0-computer/iroh` (`iroh`, `iroh-relay`,
    `iroh-base`, `iroh-dns`, `iroh-dns-server`).
  - `vendor/noq`: Upstream `n0-computer/noq` (QUIC Multipath, QAD, and
    `n0_nat_traversal` extensions).
  - `vendor/net-tools`: `n0-computer/net-tools` (`netwatch`, `portmapper`).
  - `vendor/blake3`, `vendor/postcard`, `vendor/pkarr`: Cryptographic hash,
    binary codec, and signed DNS packet upstreams.
  - `vendor/goose`: Goose compiler, `stdlib/`, and language specs (`docs/`).
  - `vendor/goose-wing` and `vendor/goose-crypto`: Pinned dependency sources
    and `wing` protocol modules.
- `.agents/rfc/`: Normative RFCs (`4648`, `5705`, `6455`, `7250`, `8032`,
  `8446`, `9000`, `9001`, `9002`, `9221`, `9729`) and IETF Internet-Drafts
  (`draft-ietf-quic-multipath-21.txt`, `draft-seemann-quic-nat-traversal-02.txt`,
  `draft-ietf-quic-address-discovery-00.txt`). Run
  `python scripts/fetch_missing_rfcs.py` when adding new RFC references.
- `.agents/docs/`:
  - `.agents/docs/iroh-site`: Official `iroh.computer` documentation and
    design posts (`content/blog/`, `src/pages/content/docs/`).
  - `.agents/docs/blake3-specs`: Official `BLAKE3` specification (`blake3.pdf`,
    `blake3.tex`).

Re-run `python scripts/sync_vendor.py` on a fresh clone to populate `vendor/`
and `.agents/`.

See [`.agents/AGENTS.md`](file:///.agents/AGENTS.md) for Part 2.
