# Architecture

`goose-iroh` implements peer-to-peer connectivity compatible with the `iroh`
wire protocols (`EndpointId` addressing, `iroh-relay`, `Pkarr`/DNS discovery,
and QUIC hole punching) in Goose on top of `goose-wing`.

## Layer split with `goose-wing`

Generic IETF transport and cryptographic standards live in `goose-wing` so
non-P2P applications can reuse them:

- TLS 1.3 Raw Public Keys (RFC 7250) and TLS exporter hooks (RFC 5705).
- `BLAKE3` hashing and key derivation primitives.
- QUIC Address Discovery (`OBSERVED_ADDRESS`), Multipath QUIC, and QUIC NAT
  traversal frames.

`goose-iroh` builds the P2P session orchestration on top of `wing`:

- `base/`: `EndpointId` (32-byte Ed25519 key), `RelayUrl`, `EndpointAddr`, and
  lowercase base32hex `.iroh.invalid` DNS labels.
- `relay/` (planned): WebSocket `iroh-relay-v2`/`v3` client framing and TLS
  key-material authentication.
- `lookup/` (planned): `Pkarr` signed DNS packets and DoH resolution.
- `endpoint/` (planned): UDP plus relay multiplexed QUIC driver and path upgrade
  state machine.

## Memory model

Wire codecs and endpoint types follow the `goose-wing` zero-heap-in-loops
invariants (`u8[..N]` fixed buffers, borrowed `const u8[:]` input slices, and
transactional `defer` rollback on error).
