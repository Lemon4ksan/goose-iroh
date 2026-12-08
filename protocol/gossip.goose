// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HyParView + Plumtree P2P topic gossip over `iroh_protocol::Router` (`/iroh-gossip/1`).
namespace iroh_protocol;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import base.endpoint_id;
import endpoint.endpoint;
import .router;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

// Protocol ALPN and Router handler registration constants (`iroh-gossip/1`).
const IROH_GOSSIP_ALPN:       const u8[:] = "/iroh-gossip/1";
const IROH_GOSSIP_HANDLER_ID: u32         = 6;

// Wire framing magic, version, and bounded ingress limits (`iroh-gossip/1`).
const GOSSIP_WIRE_MAGIC:  u8  = 0x47; // 'G' binary gossip frame magic
const GOSSIP_WIRE_VER:    u8  = 1;
const GOSSIP_TOPIC_LEN:   i64 = 32;
const GOSSIP_MSG_ID_LEN:  i64 = 32;
const GOSSIP_SIG_LEN:     i64 = 64;
const GOSSIP_MAX_PAYLOAD: i64 = 4096;
const GOSSIP_MAX_MSG_IDS: i64 = 16;
const GOSSIP_MAX_PEER_IP: i64 = 64;
// Header: magic(1) + ver(1) + kind(1) + topic(32) + sender(32) = 67 bytes.
const GOSSIP_MIN_BODY_LEN: i64 = 67;
// Event: topic(32) + sender(32) + seq(8) + scope_sig(64) + pay_len(2) + payload(4096).
const GOSSIP_MAX_EVENT_WIRE:   i64         = 4234;
const GOSSIP_MAX_BODY_LEN:     i64         = GOSSIP_MIN_BODY_LEN + GOSSIP_MAX_EVENT_WIRE;
const GOSSIP_MAX_FRAME_WIRE:   i64         = 4 + GOSSIP_MAX_BODY_LEN;
const GOSSIP_MAX_STREAM_RX:    i64         = GOSSIP_MAX_FRAME_WIRE * 2;
const GOSSIP_MAX_STREAM_DRAIN: i64         = 256;
const GOSSIP_MAX_TTL:          u8          = 16;
const GOSSIP_EVENT_SIGN_DOM:   const u8[:] = "iroh-gossip-event-v1";
const GOSSIP_TOPIC_DOM:        const u8[:] = "iroh-gossip-topic-v1";

// HyParView / Plumtree fixed node and topic capacities.
const GOSSIP_ACTIVE_VIEW_CAP:  i64 = 8;
const GOSSIP_PASSIVE_VIEW_CAP: i64 = 16;
const GOSSIP_SEEN_RING_CAP:    i64 = 64;
const GOSSIP_SENDER_SEQ_CAP:   i64 = 16;
const GOSSIP_MSG_CACHE_CAP:    i64 = 32;
const GOSSIP_MISSING_CAP:      i64 = 16;
const GOSSIP_IHAVE_QUEUE_CAP:  i64 = 32;
const GOSSIP_MAX_TOPICS:       i64 = 4;
const GOSSIP_MAX_CONNS:        i64 = 32;
const GOSSIP_MAX_STREAMS:      i64 = 16;
const GOSSIP_MAX_TX_QUEUE:     i64 = 32;
const GOSSIP_MAX_DELIVERED:    i64 = 16;
const GOSSIP_MAX_KNOWN_PEERS:  i64 = 32;

const GOSSIP_ARENA_RX_BASE:    i64 = 0;
const GOSSIP_ARENA_CACHE_BASE: i64 = GOSSIP_MAX_STREAMS * GOSSIP_MAX_STREAM_RX;
const GOSSIP_ARENA_TX_BASE:    i64 =
    GOSSIP_ARENA_CACHE_BASE + GOSSIP_MSG_CACHE_CAP * GOSSIP_MAX_PAYLOAD;
const GOSSIP_ARENA_DELIV_BASE: i64 =
    GOSSIP_ARENA_TX_BASE + GOSSIP_MAX_TX_QUEUE * GOSSIP_MAX_FRAME_WIRE;
const GOSSIP_ARENA_TOTAL_BYTES: i64 =
    GOSSIP_ARENA_DELIV_BASE + GOSSIP_MAX_DELIVERED * GOSSIP_MAX_PAYLOAD;

// Wire frame kind tags (`iroh-gossip/1` §2.1).
const GOSSIP_TAG_JOIN:         u8 = 1;
const GOSSIP_TAG_FORWARD_JOIN: u8 = 2;
const GOSSIP_TAG_NEIGHBOR:     u8 = 3;
const GOSSIP_TAG_DISCONNECT:   u8 = 4;
const GOSSIP_TAG_GOSSIP_MSG:   u8 = 5;
const GOSSIP_TAG_IHAVE:        u8 = 6;
const GOSSIP_TAG_IWANT:        u8 = 7;
const GOSSIP_TAG_GRAFT:        u8 = 8;
const GOSSIP_TAG_PRUNE:        u8 = 9;

// Application QUIC close error codes (`iroh-gossip/1` §4).
const GOSSIP_ERR_BAD_FRAME: u64 = 0x6001;
const GOSSIP_ERR_OVERFLOW:  u64 = 0x6002;

// Frame kinds exchanged on `/iroh-gossip/1` unidirectional QUIC streams.
enum GossipFrameKind {
    Join,
    ForwardJoin,
    Neighbor,
    Disconnect,
    GossipMsg,
    IHave,
    IWant,
    Graft,
    Prune,
}

// Neighbor request priority per HyParView §3.2 (`High` when active view is empty).
enum NeighborPriority {
    Low,
    High,
}

// 32-byte BLAKE3 canonical message identifier (`H(domain || topic || sender || seq || payload)`).
struct GossipMsgId {
    bytes: u8[32] = [0; 32],
}

// Ed25519-signed topic event payload carried in `GossipMsg` frames.
struct GossipEventPayload {
    topic:     u8[32]         = [0; 32],
    sender:    ib::EndpointId = ib::EndpointId { .. },
    seq:       u64            = 0,
    scope_sig: u8[64]         = [0; 64],
    payload:   u8[..4096]     = [],
}

// Stack-bounded wire frame for all `iroh-gossip/1` HyParView and Plumtree messages.
struct GossipFrame {
    kind:                  GossipFrameKind    = GossipFrameKind.Join,
    topic:                 u8[32]             = [0; 32],
    sender:                ib::EndpointId     = ib::EndpointId { .. },
    ttl:                   u8                 = 0,
    priority:              NeighborPriority   = NeighborPriority.Low,
    wait_before_reconnect: bool               = false,
    has_peer_addr:         bool               = false,
    peer_ip:               u8[..64]           = [],
    peer_port:             u16                = 0,
    has_msg_id:            bool               = false,
    msg_id:                GossipMsgId        = GossipMsgId { .. },
    msg_ids:               GossipMsgId[..16]  = [],
    event:                 GossipEventPayload = GossipEventPayload { .. },
}

// HyParView + Plumtree configuration parameters for a `GossipNode`.
struct GossipConfig {
    max_active:          i64 = 4,
    max_passive:         i64 = 16,
    arwl:                u8  = 4,
    prwl:                u8  = 2,
    ihave_batch_ns:      u64 = 5000000,
    ihave_timeout_ns:    u64 = 30000000,
    shuffle_interval_ns: u64 = 250000000,
}

// Verified topic message delivered to the local application via `gossip_poll_delivered`.
struct GossipDeliveredEvent {
    topic:    u8[32]             = [0; 32],
    via_peer: ib::EndpointId     = ib::EndpointId { .. },
    msg_id:   GossipMsgId        = GossipMsgId { .. },
    event:    GossipEventPayload = GossipEventPayload { .. },
}

// Active HyParView neighbor and its Plumtree push mode (`eager` vs lazy `IHave`).
struct GossipActivePeer {
    active: bool           = false,
    peer:   ib::EndpointId = ib::EndpointId { .. },
    eager:  bool           = true,
}

// Passive HyParView backup peer entry with last known direct socket address.
struct GossipPassivePeer {
    active:       bool           = false,
    peer:         ib::EndpointId = ib::EndpointId { .. },
    has_addr:     bool           = false,
    ip:           u8[..64]       = [],
    port:         u16            = 0,
    last_seen_ns: u64            = 0,
}

// Ring-buffer entry tracking deduplicated `(msg_id, sender, seq)` arrivals.
struct GossipSeenEntry {
    active:  bool           = false,
    msg_id:  GossipMsgId    = GossipMsgId { .. },
    sender:  ib::EndpointId = ib::EndpointId { .. },
    seq:     u64            = 0,
    seen_ns: u64            = 0,
}

// Per-sender sequence watermark preventing replay after seen-ring eviction.
struct GossipSenderSeq {
    active:            bool           = false,
    sender:            ib::EndpointId = ib::EndpointId { .. },
    highest_seq:       u64            = 0,
    evicted_floor_seq: u64            = 0,
    last_seen_ns:      u64            = 0,
}

// Queued lazy `IHave` announcement awaiting periodic batch flush.
struct GossipPendingIHave {
    active: bool           = false,
    peer:   ib::EndpointId = ib::EndpointId { .. },
    msg_id: GossipMsgId    = GossipMsgId { .. },
}

// Pending missing-message timer populated from `IHave` announcements.
struct GossipMissingEntry {
    active:      bool                = false,
    msg_id:      GossipMsgId         = GossipMsgId { .. },
    candidates:  ib::EndpointId[..4] = [],
    deadline_ns: u64                 = 0,
}

// Per-topic HyParView views, Plumtree push state, and bounded dedup/replay tables.
struct GossipTopicState {
    active:          bool                     = false,
    topic:           u8[32]                   = [0; 32],
    next_local_seq:  u64                      = 0,
    active_peers:    GossipActivePeer[..8]    = [],
    passive_peers:   GossipPassivePeer[..16]  = [],
    seen_ring:       GossipSeenEntry[..64]    = [],
    seen_head:       i64                      = 0,
    sender_seqs:     GossipSenderSeq[..16]    = [],
    ihave_queue:     GossipPendingIHave[..32] = [],
    ihave_flush_ns:  u64                      = 0,
    missing:         GossipMissingEntry[..16] = [],
    last_shuffle_ns: u64                      = 0,
}

// Tracked QUIC connection mapped to an authenticated peer `EndpointId` and outbound uni stream.
struct GossipConn {
    active:        bool           = false,
    connected:     bool           = false,
    is_outbound:   bool           = false,
    conn_id:       u64            = 0,
    remote_id:     ib::EndpointId = ib::EndpointId { .. },
    has_tx_stream: bool           = false,
    tx_stream_id:  u64            = 0,
}

// Cached peer direct address learned via bootstrap, `Join`, `ForwardJoin`, or `Neighbor`.
struct GossipPeerAddr {
    active:   bool           = false,
    peer:     ib::EndpointId = ib::EndpointId { .. },
    has_addr: bool           = false,
    ip:       u8[..64]       = [],
    port:     u16            = 0,
}

// Bounded ingress reassembly slot for one QUIC gossip stream.
struct GossipStreamRxSlot {
    active:    bool = false,
    conn_id:   u64  = 0,
    stream_id: u64  = 0,
    fin_seen:  bool = false,
    rx_len:    i64  = 0,
}

// Metadata for a verified payload cached in `GossipNode.arena` for `IWant`/`Graft` repair.
struct GossipCachedSlot {
    active:      bool           = false,
    msg_id:      GossipMsgId    = GossipMsgId { .. },
    topic:       u8[32]         = [0; 32],
    sender:      ib::EndpointId = ib::EndpointId { .. },
    seq:         u64            = 0,
    scope_sig:   u8[64]         = [0; 64],
    payload_len: i64            = 0,
    cached_ns:   u64            = 0,
}

// Queued encoded frame awaiting connection establishment or QUIC stream TX headroom.
struct GossipTxSlot {
    active:   bool           = false,
    peer:     ib::EndpointId = ib::EndpointId { .. },
    tx_seq:   u64            = 0,
    wire_len: i64            = 0,
}

// Metadata for a verified application delivery stored in `GossipNode.arena`.
struct GossipDeliveredMeta {
    active:      bool           = false,
    topic:       u8[32]         = [0; 32],
    sender:      ib::EndpointId = ib::EndpointId { .. },
    seq:         u64            = 0,
    scope_sig:   u8[64]         = [0; 64],
    msg_id:      GossipMsgId    = GossipMsgId { .. },
    via_peer:    ib::EndpointId = ib::EndpointId { .. },
    payload_len: i64            = 0,
    order:       u64            = 0,
}

// Stateful `/iroh-gossip/1` HyParView + Plumtree node bound to an `ie::Endpoint` or `ip::Router`.
struct GossipNode {
    initialized:         bool                      = false,
    local_id:            ib::EndpointId            = ib::EndpointId { .. },
    has_local_addr:      bool                      = false,
    local_ip:            u8[..64]                  = [],
    local_port:          u16                       = 0,
    cfg:                 GossipConfig              = GossipConfig { .. },
    rng:                 core::WyRand              = core::WyRand { .. },
    topics:              GossipTopicState[..4]     = [],
    conns:               GossipConn[..32]          = [],
    known_peers:         GossipPeerAddr[..32]      = [],
    streams:             GossipStreamRxSlot[..16]  = [],
    cache:               GossipCachedSlot[..32]    = [],
    cache_head:          i64                       = 0,
    tx_queue:            GossipTxSlot[..32]        = [],
    next_tx_seq:         u64                       = 1,
    delivered:           GossipDeliveredMeta[..16] = [],
    scratch_tx:          u8[..4305]                = [],
    next_delivery_order: u64                       = 1,
    rejected_frames:     i64                       = 0,
    invalid_signatures:  i64                       = 0,
    replayed_frames:     i64                       = 0,
    duplicate_msgs:      i64                       = 0,
    prune_rx_count:      i64                       = 0,
    graft_rx_count:      i64                       = 0,
    ihave_rx_count:      i64                       = 0,
    iwant_rx_count:      i64                       = 0,
    failover_promotions: i64                       = 0,
    arena:               u8[>..]                   = [],
}

// ---- Wire Helpers & Canonical Event Signing --------------------------------

// Derives a domain-separated 32-byte topic identifier from a UTF-8 label via BLAKE3 KDF.
fn gossip_topic_from_name(name: const u8[:]) -> u8[32] {
    return core::blake3_derive_key(GOSSIP_TOPIC_DOM, name);
}

fn gossip_frame_kind_to_byte(kind: GossipFrameKind) -> u8 {
    return match kind {
        Join => GOSSIP_TAG_JOIN,
        ForwardJoin => GOSSIP_TAG_FORWARD_JOIN,
        Neighbor => GOSSIP_TAG_NEIGHBOR,
        Disconnect => GOSSIP_TAG_DISCONNECT,
        GossipMsg => GOSSIP_TAG_GOSSIP_MSG,
        IHave => GOSSIP_TAG_IHAVE,
        IWant => GOSSIP_TAG_IWANT,
        Graft => GOSSIP_TAG_GRAFT,
        Prune => GOSSIP_TAG_PRUNE,
    };
}

// Parses a wire kind tag into `GossipFrameKind`, rejecting unknown tags.
//
// Example:
//   gossip_frame_kind_from_byte(5) -> GossipFrameKind.GossipMsg, true
fn gossip_frame_kind_from_byte(tag: u8) -> GossipFrameKind, bool {
    if tag == GOSSIP_TAG_JOIN { return GossipFrameKind.Join, true; }
    if tag == GOSSIP_TAG_FORWARD_JOIN { return GossipFrameKind.ForwardJoin, true; }
    if tag == GOSSIP_TAG_NEIGHBOR { return GossipFrameKind.Neighbor, true; }
    if tag == GOSSIP_TAG_DISCONNECT { return GossipFrameKind.Disconnect, true; }
    if tag == GOSSIP_TAG_GOSSIP_MSG { return GossipFrameKind.GossipMsg, true; }
    if tag == GOSSIP_TAG_IHAVE { return GossipFrameKind.IHave, true; }
    if tag == GOSSIP_TAG_IWANT { return GossipFrameKind.IWant, true; }
    if tag == GOSSIP_TAG_GRAFT { return GossipFrameKind.Graft, true; }
    if tag == GOSSIP_TAG_PRUNE { return GossipFrameKind.Prune, true; }
    return GossipFrameKind.Join, false;
}

fn gossip_put_u64_be(b: core::ByteBuilder&, v: u64) {
    core::put_u32(b, ((v >> 32) & 0xFFFFFFFF) as u32);
    core::put_u32(b, (v & 0xFFFFFFFF) as u32);
}

// Reads a big-endian `u64` from `cur`, returning `false` on EOF.
//
// Example:
//   read_gossip_u64_be(cur) -> 42, true
fn read_gossip_u64_be(cur: core::ByteCursor&) -> u64, bool {
    let hi, ok_hi = core::read_u32(cur);
    guard ok_hi else { return 0, false; }
    let lo, ok_lo = core::read_u32(cur);
    guard ok_lo else { return 0, false; }
    return ((hi as u64) << 32) | lo, true;
}

// Builds the domain-separated canonical signable transcript for a gossip event.
fn gossip_build_event_signable<B>(
    topic:   const u8[32]&,
    sender:  const ib::EndpointId&,
    seq:     u64,
    payload: const u8[:],
    out:     B&,
) -> bool {
    guard seq > 0 && payload.len <= GOSSIP_MAX_PAYLOAD else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var b = core::builder_init();
    core::put_bytes(b, GOSSIP_EVENT_SIGN_DOM);
    core::put_bytes(b, topic[..]);
    core::put_bytes(b, sender.bytes[..]);
    gossip_put_u64_be(b, seq);
    core::put_u32(b, payload.len as u32);
    core::put_bytes(b, payload);
    guard out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Computes the canonical 32-byte BLAKE3 message ID for `(topic, sender, seq, payload)`.
fn gossip_compute_msg_id(
    topic:   const u8[32]&,
    sender:  const ib::EndpointId&,
    seq:     u64,
    payload: const u8[:],
) -> GossipMsgId, bool {
    var signable: u8[..4192] = [];
    guard gossip_build_event_signable(topic, sender, seq, payload, signable) else {
        return GossipMsgId { .. }, false;
    }
    return GossipMsgId { bytes: core::blake3(signable[..]) }, true;
}

// Signs `(topic, seq, payload)` with `sk` and returns `(GossipEventPayload, GossipMsgId, true)`.
fn gossip_sign_event(
    sk:      const ib::SecretKey&,
    topic:   const u8[32]&,
    seq:     u64,
    payload: const u8[:],
) -> GossipEventPayload, GossipMsgId, bool {
    guard seq > 0 && payload.len <= GOSSIP_MAX_PAYLOAD else {
        return GossipEventPayload { .. }, GossipMsgId { .. }, false;
    }
    let sender = ib::secret_key_public(sk);
    var signable: u8[..4192] = [];
    guard gossip_build_event_signable(topic, sender, seq, payload, signable) else {
        return GossipEventPayload { .. }, GossipMsgId { .. }, false;
    }
    var ev = GossipEventPayload {
        topic:     topic,
        sender:    sender,
        seq:       seq,
        scope_sig: ib::secret_key_sign(sk, signable[..]),
        ..
    };
    guard ev.payload.try_set(payload) else {
        return GossipEventPayload { .. }, GossipMsgId { .. }, false;
    }
    let mid = GossipMsgId { bytes: core::blake3(signable[..]) };
    return ev, mid, true;
}

// Verifies Ed25519 signature and sender key validity on `ev`, returning its `GossipMsgId`.
fn gossip_verify_event(ev: const GossipEventPayload&) -> GossipMsgId, bool {
    guard ev.seq > 0 && ev.payload.len <= GOSSIP_MAX_PAYLOAD else {
        return GossipMsgId { .. }, false;
    }
    let _, ok_pk = ib::parse_endpoint_id_bytes(ev.sender.bytes[..]);
    guard ok_pk else { return GossipMsgId { .. }, false; }
    var signable: u8[..4192] = [];
    guard gossip_build_event_signable(ev.topic, ev.sender, ev.seq, ev.payload[..], signable) else {
        return GossipMsgId { .. }, false;
    }
    guard ib::endpoint_id_verify(ev.sender, signable[..], ev.scope_sig[..]) else {
        return GossipMsgId { .. }, false;
    }
    return GossipMsgId { bytes: core::blake3(signable[..]) }, true;
}

// Encodes `ev` into `out` (`topic || sender || seq || sig || u16 payload_len || payload`).
fn encode_gossip_event_payload<B>(ev: const GossipEventPayload&, out: B&) -> bool {
    guard ev.seq > 0 && ev.payload.len <= GOSSIP_MAX_PAYLOAD else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var b = core::builder_init();
    core::put_bytes(b, ev.topic[..]);
    core::put_bytes(b, ev.sender.bytes[..]);
    gossip_put_u64_be(b, ev.seq);
    core::put_bytes(b, ev.scope_sig[..]);
    core::put_u16(b, ev.payload.len as u16);
    core::put_bytes(b, ev.payload[..]);
    guard out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

fn read_gossip_fixed32(cur: core::ByteCursor&) -> u8[32], bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_TOPIC_LEN);
    guard ok else { return [0; 32], false; }
    var out: u8[32] = [0; 32];
    for i in GOSSIP_TOPIC_LEN {
        out[i] = raw[i];
    }
    return out, true;
}

fn read_gossip_endpoint_id(cur: core::ByteCursor&) -> ib::EndpointId, bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_TOPIC_LEN);
    guard ok else { return ib::EndpointId { .. }, false; }
    return ib::parse_endpoint_id_bytes(raw);
}

fn read_gossip_sig64(cur: core::ByteCursor&) -> u8[64], bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_SIG_LEN);
    guard ok else { return [0; 64], false; }
    var sig: u8[64] = [0; 64];
    for i in GOSSIP_SIG_LEN {
        sig[i] = raw[i];
    }
    return sig, true;
}

// Decodes `GossipEventPayload` from `src[idx..]`, advancing `idx` or rolling back on error.
//
// Example:
//   decode_gossip_event_payload(buf, idx, ev) -> true
fn decode_gossip_event_payload(
    src: const u8[:],
    idx: i64&,
    out: GossipEventPayload&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out = GossipEventPayload { .. };
    };

    guard idx >= 0 && idx <= src.len else { return false; }
    var cur = core::cursor_from(src[idx..]);
    let topic, ok_t = read_gossip_fixed32(cur);
    let sender, ok_s = read_gossip_endpoint_id(cur);
    let seq, ok_q = read_gossip_u64_be(cur);
    let sig, ok_g = read_gossip_sig64(cur);
    let plen, ok_l = core::read_u16(cur);
    guard ok_t && ok_s && ok_q && ok_g && ok_l && seq > 0 else { return false; }
    guard plen <= GOSSIP_MAX_PAYLOAD else { return false; }
    let pslice, ok_p = core::read_bytes(cur, plen);
    guard ok_p else { return false; }

    out.topic = topic;
    out.sender = sender;
    out.seq = seq;
    out.scope_sig = sig;
    guard out.payload.try_set(pslice) else { return false; }
    idx += src[saved_idx..].len - core::cursor_len(cur);
    committed = true;
    return true;
}

fn put_gossip_peer_addr(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    if !frame.has_peer_addr {
        core::put_u8(b, 0);
        return true;
    }
    guard frame.peer_ip.len > 0 && frame.peer_ip.len <= GOSSIP_MAX_PEER_IP
        && frame.peer_port > 0 else {
        return false;
    }
    core::put_u8(b, 1);
    core::put_u8(b, frame.peer_ip.len as u8);
    core::put_bytes(b, frame.peer_ip[..]);
    core::put_u16(b, frame.peer_port);
    return true;
}

fn put_gossip_msg_ids(b: core::ByteBuilder&, ids: const GossipMsgId[..16]&) -> bool {
    guard ids.len > 0 && ids.len <= GOSSIP_MAX_MSG_IDS else { return false; }
    core::put_u8(b, ids.len as u8);
    for i in ids.len {
        core::put_bytes(b, ids[i].bytes[..]);
    }
    return true;
}

fn put_gossip_forward_join(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    guard frame.ttl <= GOSSIP_MAX_TTL else { return false; }
    core::put_u8(b, frame.ttl);
    return put_gossip_peer_addr(b, frame);
}

fn put_gossip_neighbor(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    let p_byte: u8 = if frame.priority == NeighborPriority.High { 1 } else { 0 };
    core::put_u8(b, p_byte);
    return put_gossip_peer_addr(b, frame);
}

fn put_gossip_graft(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    core::put_u8(b, if frame.has_msg_id { 1 } else { 0 });
    if frame.has_msg_id { core::put_bytes(b, frame.msg_id.bytes[..]); }
    return true;
}

fn build_gossip_frame_body(frame: const GossipFrame&, b: core::ByteBuilder&) -> bool {
    core::put_u8(b, GOSSIP_WIRE_MAGIC);
    core::put_u8(b, GOSSIP_WIRE_VER);
    core::put_u8(b, gossip_frame_kind_to_byte(frame.kind));
    core::put_bytes(b, frame.topic[..]);
    core::put_bytes(b, frame.sender.bytes[..]);

    match frame.kind {
        Join => { return put_gossip_peer_addr(b, frame); },
        ForwardJoin => { return put_gossip_forward_join(b, frame); },
        Neighbor => { return put_gossip_neighbor(b, frame); },
        Disconnect => {
            core::put_u8(b, if frame.wait_before_reconnect { 1 } else { 0 });
            return true;
        },
        GossipMsg => {
            guard core::ct_eq_bytes(frame.topic[..], frame.event.topic[..]) else { return false; }
            return encode_gossip_event_payload(frame.event, b.buf);
        },
        IHave => { return put_gossip_msg_ids(b, frame.msg_ids); },
        IWant => { return put_gossip_msg_ids(b, frame.msg_ids); },
        Graft => { return put_gossip_graft(b, frame); },
        Prune => { return true; },
    }
}

// Encodes `frame` as `[u32 BE body_len][body]` into `out`, rolling back `out` on failure.
fn encode_gossip_frame<B>(frame: const GossipFrame&, out: B&) -> bool {
    var b = core::builder_init();
    guard build_gossip_frame_body(frame, b) else { return false; }
    guard b.buf.len >= GOSSIP_MIN_BODY_LEN && b.buf.len <= GOSSIP_MAX_BODY_LEN else {
        return false;
    }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var len_hdr: u8[4] = [0; 4];
    core::write_be_u32_at(len_hdr[..], 0, b.buf.len as u32);
    guard out.try_append(len_hdr[..]) && out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Decodes optional `[has_addr(1), ip_len(1), ip, port(2)]` from `src[idx..]`.
//
// Example:
//   decode_gossip_peer_addr(body, idx, frame) -> true
fn decode_gossip_peer_addr(src: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard idx >= 0 && idx <= src.len else { return false; }
    var cur = core::cursor_from(src[idx..]);
    let has_b, ok_h = core::read_u8(cur);
    guard ok_h && has_b <= 1 else { return false; }
    if has_b == 0 {
        out.has_peer_addr = false;
        out.peer_ip.clear();
        out.peer_port = 0;
        idx += src[saved_idx..].len - core::cursor_len(cur);
        committed = true;
        return true;
    }
    let ip_len, ok_il = core::read_u8(cur);
    guard ok_il && ip_len > 0 && ip_len <= GOSSIP_MAX_PEER_IP else { return false; }
    let ip_slice, ok_ip = core::read_bytes(cur, ip_len);
    let port, ok_p = core::read_u16(cur);
    guard ok_ip && ok_p && port > 0 else { return false; }
    out.has_peer_addr = true;
    guard out.peer_ip.try_set(ip_slice) else { return false; }
    out.peer_port = port;
    idx += src[saved_idx..].len - core::cursor_len(cur);
    committed = true;
    return true;
}

// Decodes `[count(1), msg_id_0(32)...]` (`1..16`) from `src[idx..]` into `out.msg_ids`.
//
// Example:
//   decode_gossip_msg_ids(body, idx, frame) -> true
fn decode_gossip_msg_ids(src: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out.msg_ids.clear();
    };

    guard idx >= 0 && idx <= src.len else { return false; }
    var cur = core::cursor_from(src[idx..]);
    let cnt, ok_c = core::read_u8(cur);
    guard ok_c && cnt > 0 && cnt <= GOSSIP_MAX_MSG_IDS else { return false; }
    out.msg_ids.clear();
    let n_ids: i64 = cnt;
    for _ in n_ids {
        let mid_bytes, ok_m = read_gossip_fixed32(cur);
        guard ok_m else { return false; }
        guard out.msg_ids.try_push(GossipMsgId { bytes: mid_bytes }) else { return false; }
    }
    idx += src[saved_idx..].len - core::cursor_len(cur);
    committed = true;
    return true;
}

// Decodes the 67-byte fixed gossip frame header from `body[idx..]`, rolling back on error.
//
// Example:
//   decode_gossip_frame_header(body, idx, frame) -> true
fn decode_gossip_frame_header(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard idx >= 0 && idx <= body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let magic, ok_m = core::read_u8(cur);
    let ver, ok_v = core::read_u8(cur);
    let tag, ok_k = core::read_u8(cur);
    guard ok_m && ok_v && ok_k else { return false; }
    guard magic == GOSSIP_WIRE_MAGIC && ver == GOSSIP_WIRE_VER else { return false; }
    let kind, ok_kind = gossip_frame_kind_from_byte(tag);
    guard ok_kind else { return false; }

    let topic, ok_t = read_gossip_fixed32(cur);
    let sender, ok_s = read_gossip_endpoint_id(cur);
    guard ok_t && ok_s else { return false; }

    out.kind = kind;
    out.topic = topic;
    out.sender = sender;
    idx += body[saved_idx..].len - core::cursor_len(cur);
    committed = true;
    return true;
}

// Decodes `ForwardJoin` TTL and optional peer address from `body[idx..]`.
//
// Example:
//   decode_gossip_forward_join(body, idx, frame) -> true
fn decode_gossip_forward_join(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard idx >= 0 && idx < body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let ttl, ok_t = core::read_u8(cur);
    guard ok_t && ttl <= GOSSIP_MAX_TTL else { return false; }
    out.ttl = ttl;
    idx += 1;
    guard decode_gossip_peer_addr(body, idx, out) else { return false; }
    committed = true;
    return true;
}

// Decodes `Neighbor` priority and optional peer address from `body[idx..]`.
//
// Example:
//   decode_gossip_neighbor(body, idx, frame) -> true
fn decode_gossip_neighbor(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard idx >= 0 && idx < body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let p_b, ok_p = core::read_u8(cur);
    guard ok_p && p_b <= 1 else { return false; }
    out.priority = if p_b == 1 { NeighborPriority.High } else { NeighborPriority.Low };
    idx += 1;
    guard decode_gossip_peer_addr(body, idx, out) else { return false; }
    committed = true;
    return true;
}

// Decodes `Disconnect` reconnect flag from `body[idx..]`.
//
// Example:
//   decode_gossip_disconnect(body, idx, frame) -> true
fn decode_gossip_disconnect(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    guard idx >= 0 && idx < body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let w_b, ok_w = core::read_u8(cur);
    guard ok_w && w_b <= 1 else { return false; }
    out.wait_before_reconnect = w_b == 1;
    idx += 1;
    return true;
}

// Decodes `Graft` optional `msg_id` from `body[idx..]`.
//
// Example:
//   decode_gossip_graft(body, idx, frame) -> true
fn decode_gossip_graft(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard idx >= 0 && idx < body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let has_b, ok_h = core::read_u8(cur);
    guard ok_h && has_b <= 1 else { return false; }
    out.has_msg_id = has_b == 1;
    idx += 1;
    if out.has_msg_id {
        let mid, ok_m = read_gossip_fixed32(cur);
        guard ok_m else { return false; }
        out.msg_id = GossipMsgId { bytes: mid };
        idx += GOSSIP_MSG_ID_LEN;
    }
    committed = true;
    return true;
}

// Decodes kind-specific wire fields from `body[idx..]` into `out`, rolling back `idx` on error.
//
// Example:
//   decode_gossip_frame_variant(body, idx, frame) -> true
fn decode_gossip_frame_variant(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard idx >= 0 && idx <= body.len else { return false; }
    var ok = false;
    match out.kind {
        Join => { ok = decode_gossip_peer_addr(body, idx, out); },
        ForwardJoin => { ok = decode_gossip_forward_join(body, idx, out); },
        Neighbor => { ok = decode_gossip_neighbor(body, idx, out); },
        Disconnect => { ok = decode_gossip_disconnect(body, idx, out); },
        GossipMsg => {
            ok = decode_gossip_event_payload(body, idx, out.event)
                && core::ct_eq_bytes(out.topic[..], out.event.topic[..]);
        },
        IHave => { ok = decode_gossip_msg_ids(body, idx, out); },
        IWant => { ok = decode_gossip_msg_ids(body, idx, out); },
        Graft => { ok = decode_gossip_graft(body, idx, out); },
        Prune => { ok = true; },
    }
    guard ok else { return false; }
    committed = true;
    return true;
}

// Decodes a complete gossip frame body into `out`, resetting `out` on failure.
//
// Example:
//   decode_gossip_frame_body(wire[4..], frame) -> true
fn decode_gossip_frame_body(body: const u8[:], out: GossipFrame&) -> bool {
    out = GossipFrame { .. };
    var committed = false;
    defer if !committed { out = GossipFrame { .. }; };

    guard body.len >= GOSSIP_MIN_BODY_LEN && body.len <= GOSSIP_MAX_BODY_LEN else {
        return false;
    }
    var idx: i64 = 0;
    guard decode_gossip_frame_header(body, idx, out) else { return false; }
    guard decode_gossip_frame_variant(body, idx, out) else { return false; }
    guard idx == body.len else { return false; }
    committed = true;
    return true;
}

// Decodes one length-prefixed frame at `wire[idx..]` and advances `idx`, rolling back on error.
//
// Example:
//   decode_gossip_frame_cursor(wire, idx, frame) -> true
fn decode_gossip_frame_cursor(wire: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out = GossipFrame { .. };
    };

    guard idx >= 0 && idx <= wire.len && wire.len - idx >= 4 else { return false; }
    var len_cur = core::cursor_from(wire[idx..idx + 4]);
    let blen_u32, ok_len = core::read_u32(len_cur);
    let blen = blen_u32 as i64;
    guard ok_len && blen >= GOSSIP_MIN_BODY_LEN && blen <= GOSSIP_MAX_BODY_LEN else {
        return false;
    }
    guard wire.len - idx - 4 >= blen else { return false; }
    guard decode_gossip_frame_body(wire[idx + 4..idx + 4 + blen], out) else { return false; }

    idx += 4 + blen;
    committed = true;
    return true;
}

// Decodes an exact single length-prefixed wire packet into a `GossipFrame`.
//
// Example:
//   decode_gossip_frame(wire) -> GossipFrame { .. }, true
fn decode_gossip_frame(wire: const u8[:]) -> GossipFrame, bool {
    var idx: i64 = 0;
    var frame = GossipFrame { .. };
    guard decode_gossip_frame_cursor(wire, idx, frame) && idx == wire.len else {
        return GossipFrame { .. }, false;
    }
    return frame, true;
}

// Reads the 4-byte frame body length prefix without advancing `buf`.
//
// Example:
//   peek_gossip_body_len(buf) -> 67, true
fn peek_gossip_body_len(buf: const u8[:]) -> i64, bool {
    guard buf.len >= 4 else { return 0, false; }
    var cur = core::cursor_from(buf[..4]);
    let blen_u32, ok = core::read_u32(cur);
    guard ok else { return 0, false; }
    let blen = blen_u32 as i64;
    guard blen >= GOSSIP_MIN_BODY_LEN && blen <= GOSSIP_MAX_BODY_LEN else {
        return 0, false;
    }
    return blen, true;
}

// ---- Node Initialization, Topic Tables & Peer Directory --------------------

fn clamp_gossip_config(cfg: const GossipConfig&) -> GossipConfig {
    var out = cfg;
    if out.max_active < 1 { out.max_active = 1; }
    if out.max_active > GOSSIP_ACTIVE_VIEW_CAP { out.max_active = GOSSIP_ACTIVE_VIEW_CAP; }
    if out.max_passive < 1 { out.max_passive = 1; }
    if out.max_passive > GOSSIP_PASSIVE_VIEW_CAP { out.max_passive = GOSSIP_PASSIVE_VIEW_CAP; }
    if out.arwl == 0 { out.arwl = 1; }
    if out.arwl > GOSSIP_MAX_TTL { out.arwl = GOSSIP_MAX_TTL; }
    if out.prwl > out.arwl { out.prwl = out.arwl; }
    return out;
}

fn seed_gossip_rng(node: GossipNode&) {
    guard node.rng.state == 0 else { return; }
    let r, ok = core::csprng_u64();
    let seed = if ok && r != 0 { r } else { (clock_ns() as u64) | 1 };
    node.rng = core::new_wyrand(seed);
}

fn ensure_gossip_arena(node: GossipNode&) {
    if node.arena.len < GOSSIP_ARENA_TOTAL_BYTES {
        node.arena.resize(GOSSIP_ARENA_TOTAL_BYTES, 0);
    }
}

// Configures `node` for `ep` using bounded `cfg` and CSPRNG-seeded peer selection state.
fn gossip_node_init(node: GossipNode&, ep: const ie::Endpoint&, cfg: GossipConfig) {
    node.cfg = clamp_gossip_config(cfg);
    node.local_id = ep.local_id;
    node.has_local_addr = false;
    node.local_ip.clear();
    node.local_port = 0;
    let addr = ie::endpoint_addr(ep);
    if addr.ip_addrs.len > 0 && addr.ip_addrs[0].port > 0 {
        if core::format_ip_addr(addr.ip_addrs[0].ip, node.local_ip) {
            node.local_port = addr.ip_addrs[0].port;
            node.has_local_addr = true;
        }
    }
    ensure_gossip_arena(node);
    seed_gossip_rng(node);
    node.initialized = true;
}

fn ensure_gossip_node_ready(node: GossipNode&, ep: const ie::Endpoint&) {
    if !node.initialized {
        let cfg_copy = node.cfg;
        gossip_node_init(node, ep, cfg_copy);
        return;
    }
    if !node.has_local_addr {
        let addr = ie::endpoint_addr(ep);
        if addr.ip_addrs.len > 0 && addr.ip_addrs[0].port > 0 {
            if core::format_ip_addr(addr.ip_addrs[0].ip, node.local_ip) {
                node.local_port = addr.ip_addrs[0].port;
                node.has_local_addr = true;
            }
        }
    }
    ensure_gossip_arena(node);
    seed_gossip_rng(node);
}

fn gossip_rand_idx(node: GossipNode&, limit: i64) -> i64 {
    guard limit > 1 else { return 0; }
    seed_gossip_rng(node);
    return core::fast_range_unbiased_u32(node.rng, limit as u32);
}

fn find_gossip_topic_idx(node: const GossipNode&, topic: const u8[32]&) -> i64 {
    for i in node.topics.len {
        if node.topics[i].active && core::ct_eq_bytes(node.topics[i].topic[..], topic[..]) {
            return i;
        }
    }
    return -1;
}

fn get_or_create_gossip_topic(node: GossipNode&, topic: const u8[32]&) -> i64 {
    let existing = find_gossip_topic_idx(node, topic);
    if existing >= 0 { return existing; }
    for i in node.topics.len {
        if !node.topics[i].active {
            node.topics[i] = GossipTopicState { active: true, topic: topic, .. };
            return i;
        }
    }
    guard node.topics.len < GOSSIP_MAX_TOPICS else { return -1; }
    guard node.topics.try_push(GossipTopicState { active: true, topic: topic, .. }) else {
        return -1;
    }
    return node.topics.len - 1;
}

fn find_known_peer_idx(node: const GossipNode&, peer: const ib::EndpointId&) -> i64 {
    for i in node.known_peers.len {
        let p .= node.known_peers[i];
        if p.active && core::ct_eq_bytes(p.peer.bytes[..], peer.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn remember_gossip_peer_addr(
    node:     GossipNode&,
    peer:     const ib::EndpointId&,
    has_addr: bool,
    ip:       const u8[:],
    port:     u16,
) -> bool {
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return false; }
    guard has_addr && ip.len > 0 && ip.len <= GOSSIP_MAX_PEER_IP && port > 0 else {
        return false;
    }
    let _, ok_ip = core::parse_ip_addr(ip);
    guard ok_ip else { return false; }

    let idx = find_known_peer_idx(node, peer);
    if idx >= 0 {
        node.known_peers[idx].has_addr = true;
        node.known_peers[idx].port = port;
        return node.known_peers[idx].ip.try_set(ip);
    }
    var entry = GossipPeerAddr {
        active:   true,
        peer:     peer,
        has_addr: true,
        port:     port,
        ..
    };
    guard entry.ip.try_set(ip) else { return false; }
    for i in node.known_peers.len {
        if !node.known_peers[i].active {
            node.known_peers[i] = entry;
            return true;
        }
    }
    guard node.known_peers.len < GOSSIP_MAX_KNOWN_PEERS else { return false; }
    return node.known_peers.try_push(entry);
}

fn remember_gossip_endpoint_addr(node: GossipNode&, addr: const ib::EndpointAddr&) -> bool {
    guard addr.ip_addrs.len > 0 && addr.ip_addrs[0].port > 0 else { return false; }
    var ip_s: u8[..64] = [];
    guard core::format_ip_addr(addr.ip_addrs[0].ip, ip_s) else { return false; }
    return remember_gossip_peer_addr(node, addr.id, true, ip_s[..], addr.ip_addrs[0].port);
}

fn lookup_gossip_peer_addr(
    node: const GossipNode&,
    peer: const ib::EndpointId&,
) -> ib::EndpointAddr, bool {
    let idx = find_known_peer_idx(node, peer);
    guard idx >= 0 && node.known_peers[idx].has_addr else {
        return ib::EndpointAddr { .. }, false;
    }
    let parsed_ip, ok_ip = core::parse_ip_addr(node.known_peers[idx].ip[..]);
    guard ok_ip else { return ib::EndpointAddr { .. }, false; }
    var out = ib::EndpointAddr { id: peer, .. };
    guard ib::endpoint_addr_add_ip(out, parsed_ip, node.known_peers[idx].port) else {
        return ib::EndpointAddr { .. }, false;
    }
    return out, true;
}

fn attach_local_addr_to_frame(node: const GossipNode&, frame: GossipFrame&) {
    guard node.has_local_addr && node.local_port > 0 else { return; }
    if frame.peer_ip.try_set(node.local_ip[..]) {
        frame.has_peer_addr = true;
        frame.peer_port = node.local_port;
    }
}

// ---- QUIC Connection Tracking, Dialing & Stream TX Queue -------------------

enum GossipConnRole {
    OutboundDialing,
    OutboundConnected,
    InboundConnected,
}

fn find_gossip_conn_by_id(node: const GossipNode&, conn_id: u64) -> i64 {
    for i in node.conns.len {
        if node.conns[i].active && node.conns[i].conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

fn find_connected_peer_conn(node: const GossipNode&, peer: const ib::EndpointId&) -> i64 {
    for i in node.conns.len {
        let c .= node.conns[i];
        if c.active && c.connected && core::ct_eq_bytes(c.remote_id.bytes[..], peer.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn has_peer_conn_any_state(node: const GossipNode&, peer: const ib::EndpointId&) -> bool {
    for i in node.conns.len {
        let c .= node.conns[i];
        if c.active && core::ct_eq_bytes(c.remote_id.bytes[..], peer.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn register_gossip_conn(
    node:    GossipNode&,
    conn_id: u64,
    peer:    const ib::EndpointId&,
    role:    GossipConnRole,
) -> i64 {
    let existing = find_gossip_conn_by_id(node, conn_id);
    let is_out = role != GossipConnRole.InboundConnected;
    let is_conn = role != GossipConnRole.OutboundDialing;
    if existing >= 0 {
        node.conns[existing].remote_id = peer;
        node.conns[existing].connected = is_conn;
        return existing;
    }
    let entry = GossipConn {
        active:      true,
        connected:   is_conn,
        is_outbound: is_out,
        conn_id:     conn_id,
        remote_id:   peer,
        ..
    };
    for i in node.conns.len {
        if !node.conns[i].active {
            node.conns[i] = entry;
            return i;
        }
    }
    guard node.conns.len < GOSSIP_MAX_CONNS else { return -1; }
    guard node.conns.try_push(entry) else { return -1; }
    return node.conns.len - 1;
}

fn ensure_peer_dial(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    peer:   const ib::EndpointId&,
    now_ns: u64,
) -> bool {
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return false; }
    if has_peer_conn_any_state(node, peer) { return true; }
    let addr, ok_addr = lookup_gossip_peer_addr(node, peer);
    guard ok_addr else { return false; }
    let cid, err = ie::endpoint_dial(ep, addr, IROH_GOSSIP_ALPN, now_ns);
    guard err == ie::IrohEndpointError.None && cid > 0 else { return false; }
    return register_gossip_conn(node, cid, peer, GossipConnRole.OutboundDialing) >= 0;
}

fn alloc_gossip_tx_slot(node: GossipNode&, peer: const ib::EndpointId&, wire_len: i64) -> i64 {
    guard node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else { return -1; }
    guard node.next_tx_seq < core::U64_MAX else { return -1; }
    for i in node.tx_queue.len {
        if !node.tx_queue[i].active {
            let seq = node.next_tx_seq;
            node.next_tx_seq += 1;
            node.tx_queue[i] = GossipTxSlot {
                active:   true,
                peer:     peer,
                tx_seq:   seq,
                wire_len: wire_len,
            };
            return i;
        }
    }
    guard node.tx_queue.len < GOSSIP_MAX_TX_QUEUE else { return -1; }
    let seq = node.next_tx_seq;
    guard node.tx_queue.try_push(GossipTxSlot {
        active:   true,
        peer:     peer,
        tx_seq:   seq,
        wire_len: wire_len,
    }) else {
        return -1;
    }
    node.next_tx_seq += 1;
    return node.tx_queue.len - 1;
}

fn enqueue_scratch_tx(node: GossipNode&, peer: const ib::EndpointId&, start_off: i64) -> bool {
    let rem_len = node.scratch_tx.len - start_off;
    guard start_off >= 0 && rem_len > 0 && rem_len <= GOSSIP_MAX_FRAME_WIRE else { return false; }
    let idx = alloc_gossip_tx_slot(node, peer, rem_len);
    guard idx >= 0 else { return false; }
    let base = GOSSIP_ARENA_TX_BASE + idx * GOSSIP_MAX_FRAME_WIRE;
    for i in rem_len {
        node.arena[base + i] = node.scratch_tx[start_off + i];
    }
    return true;
}

fn has_pending_tx_for_peer(node: const GossipNode&, peer: const ib::EndpointId&) -> bool {
    for i in node.tx_queue.len {
        let s .= node.tx_queue[i];
        if s.active && core::ct_eq_bytes(s.peer.bytes[..], peer.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn ensure_conn_tx_stream(node: GossipNode&, ep: ie::Endpoint&, cidx: i64) -> u64, u64, bool {
    guard cidx >= 0 && node.conns[cidx].active && node.conns[cidx].connected else {
        return 0, 0, false;
    }
    let cid = node.conns[cidx].conn_id;
    if !node.conns[cidx].has_tx_stream {
        let sid, ok_s = ie::endpoint_open_uni_stream(ep, cid);
        guard ok_s else { return 0, 0, false; }
        node.conns[cidx].has_tx_stream = true;
        node.conns[cidx].tx_stream_id = sid;
    }
    return cid, node.conns[cidx].tx_stream_id, true;
}

fn gossip_send_frame_to_peer(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    peer:   const ib::EndpointId&,
    frame:  const GossipFrame&,
    now_ns: u64,
) -> bool {
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return false; }
    node.scratch_tx.clear();
    guard encode_gossip_frame(frame, node.scratch_tx) else { return false; }
    let total = node.scratch_tx.len;
    if !has_pending_tx_for_peer(node, peer) {
        let cidx = find_connected_peer_conn(node, peer);
        let cid, sid, ok_st = ensure_conn_tx_stream(node, ep, cidx);
        if ok_st {
            let written, ok_w = ie::endpoint_stream_write(
                ep, cid, sid, node.scratch_tx[..], false,
            );
            if ok_w && written == total {
                node.scratch_tx.clear();
                return true;
            }
            if ok_w && written > 0 && written < total {
                let ok_rem = enqueue_scratch_tx(node, peer, written);
                node.scratch_tx.clear();
                return ok_rem;
            }
        }
    }
    let _ = ensure_peer_dial(node, ep, peer, now_ns);
    let ok_q = enqueue_scratch_tx(node, peer, 0);
    node.scratch_tx.clear();
    return ok_q;
}

fn has_earlier_tx_for_peer(
    node:       const GossipNode&,
    target_idx: i64,
    peer:       const ib::EndpointId&,
) -> bool {
    guard target_idx >= 0 && target_idx < node.tx_queue.len else { return false; }
    let target_seq = node.tx_queue[target_idx].tx_seq;
    for j in node.tx_queue.len {
        if j == target_idx { continue; }
        let s .= node.tx_queue[j];
        if s.active && s.tx_seq < target_seq
            && core::ct_eq_bytes(s.peer.bytes[..], peer.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn flush_single_tx_slot(node: GossipNode&, ep: ie::Endpoint&, idx: i64) -> bool {
    let peer = node.tx_queue[idx].peer;
    guard !has_earlier_tx_for_peer(node, idx, peer) else { return false; }
    let cidx = find_connected_peer_conn(node, peer);
    let cid, sid, ok_st = ensure_conn_tx_stream(node, ep, cidx);
    guard ok_st else { return false; }
    let base = GOSSIP_ARENA_TX_BASE + idx * GOSSIP_MAX_FRAME_WIRE;
    let wlen = node.tx_queue[idx].wire_len;
    let written, ok_w = ie::endpoint_stream_write(
        ep, cid, sid, node.arena[base..base + wlen], false,
    );
    guard ok_w && written > 0 else { return false; }
    if written >= wlen {
        node.tx_queue[idx] = GossipTxSlot { .. };
        return true;
    }
    let rem = wlen - written;
    for k in rem {
        node.arena[base + k] = node.arena[base + written + k];
    }
    node.tx_queue[idx].wire_len = rem;
    return false;
}

fn pick_next_tx_slot(node: const GossipNode&, skipped: const bool[:]) -> i64 {
    guard skipped.len >= node.tx_queue.len else { return -1; }
    var best:     i64 = -1;
    var best_seq: u64 = 0;
    for i in node.tx_queue.len {
        let s .= node.tx_queue[i];
        if !s.active || skipped[i] || has_earlier_tx_for_peer(node, i, s.peer) {
            continue;
        }
        if best < 0 || s.tx_seq < best_seq {
            best = i;
            best_seq = s.tx_seq;
        }
    }
    return best;
}

fn gossip_flush_tx_queue(node: GossipNode&, ep: ie::Endpoint&) -> i64 {
    var flushed: i64      = 0;
    var skipped: bool[32] = [false; 32];
    for _ in GOSSIP_MAX_TX_QUEUE {
        let idx = pick_next_tx_slot(node, skipped[..]);
        if idx < 0 { break; }
        if flush_single_tx_slot(node, ep, idx) {
            flushed += 1;
        } else {
            skipped[idx] = true;
        }
    }
    return flushed;
}

fn clear_peer_tx_queue(node: GossipNode&, peer: const ib::EndpointId&) {
    for i in node.tx_queue.len {
        let s .= node.tx_queue[i];
        if s.active && core::ct_eq_bytes(s.peer.bytes[..], peer.bytes[..]) {
            node.tx_queue[i] = GossipTxSlot { .. };
        }
    }
}

// ---- Bounded QUIC Stream RX Reassembly -------------------------------------

fn find_gossip_stream_slot(node: const GossipNode&, conn_id: u64, stream_id: u64) -> i64 {
    for i in node.streams.len {
        let s .= node.streams[i];
        if s.active && s.conn_id == conn_id && s.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn alloc_gossip_stream_slot(node: GossipNode&, conn_id: u64, stream_id: u64) -> i64 {
    guard node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else { return -1; }
    let existing = find_gossip_stream_slot(node, conn_id, stream_id);
    if existing >= 0 { return existing; }
    for i in node.streams.len {
        if !node.streams[i].active {
            node.streams[i] = GossipStreamRxSlot {
                active:    true,
                conn_id:   conn_id,
                stream_id: stream_id,
                ..
            };
            return i;
        }
    }
    guard node.streams.len < GOSSIP_MAX_STREAMS else { return -1; }
    guard node.streams.try_push(GossipStreamRxSlot {
        active:    true,
        conn_id:   conn_id,
        stream_id: stream_id,
        ..
    }) else {
        return -1;
    }
    return node.streams.len - 1;
}

fn clear_gossip_stream_slot(node: GossipNode&, sidx: i64) {
    guard sidx >= 0 && sidx < node.streams.len else { return; }
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    let rlen = node.streams[sidx].rx_len;
    if rlen > 0 && base + rlen <= node.arena.len {
        core::secure_zeroize_slice(node.arena[base..base + rlen]);
    }
    node.streams[sidx] = GossipStreamRxSlot { .. };
}

fn cleanup_gossip_conn_streams(node: GossipNode&, conn_id: u64) {
    for i in node.streams.len {
        if node.streams[i].active && node.streams[i].conn_id == conn_id {
            clear_gossip_stream_slot(node, i);
        }
    }
}

fn consume_gossip_stream_prefix(node: GossipNode&, sidx: i64, consumed: i64) {
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    let rlen = node.streams[sidx].rx_len;
    guard consumed > 0 && consumed <= rlen else { return; }
    let rem = rlen - consumed;
    for i in rem {
        node.arena[base + i] = node.arena[base + consumed + i];
    }
    node.streams[sidx].rx_len = rem;
}

fn commit_stream_rx_tail(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    sidx:    i64,
    old_len: i64,
    n:       i64,
    fin:     bool,
) -> bool {
    let cid = node.streams[sidx].conn_id;
    let rlen = node.streams[sidx].rx_len;
    if rlen + n > GOSSIP_MAX_STREAM_RX {
        if node.arena.len > old_len { node.arena.resize(old_len); }
        node.rejected_frames += 1;
        clear_gossip_stream_slot(node, sidx);
        ie::endpoint_close_conn(ep, cid, GOSSIP_ERR_OVERFLOW, "gossip stream overflow");
        return false;
    }
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    for i in n {
        node.arena[base + rlen + i] = node.arena[old_len + i];
    }
    if node.arena.len > old_len { node.arena.resize(old_len); }
    node.streams[sidx].rx_len = rlen + n;
    if fin { node.streams[sidx].fin_seen = true; }
    if node.streams[sidx].rx_len >= 4 {
        let end = base + node.streams[sidx].rx_len;
        let _, ok_len = peek_gossip_body_len(node.arena[base..end]);
        if !ok_len {
            node.rejected_frames += 1;
            clear_gossip_stream_slot(node, sidx);
            ie::endpoint_close_conn(ep, cid, GOSSIP_ERR_BAD_FRAME, "gossip bad frame len");
            return false;
        }
    }
    return true;
}

fn ingest_gossip_stream_rx(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
) -> bool {
    let had_slot = find_gossip_stream_slot(node, conn_id, stream_id) >= 0;
    let sidx = alloc_gossip_stream_slot(node, conn_id, stream_id);
    if sidx < 0 {
        node.rejected_frames += 1;
        return false;
    }
    let old_len = node.arena.len;
    var fin = false;
    let n = ie::endpoint_stream_read(ep, conn_id, stream_id, node.arena, fin);
    if n < 0 {
        if node.arena.len > old_len { node.arena.resize(old_len); }
        if !had_slot { clear_gossip_stream_slot(node, sidx); }
        return false;
    }
    if n == 0 && !fin {
        if !had_slot { clear_gossip_stream_slot(node, sidx); }
        return true;
    }
    return commit_stream_rx_tail(node, ep, sidx, old_len, n, fin);
}

fn pop_gossip_stream_frame(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    sidx:      i64,
    out_frame: GossipFrame&,
) -> bool {
    guard sidx >= 0 && node.streams[sidx].active else { return false; }
    let cid = node.streams[sidx].conn_id;
    let rlen = node.streams[sidx].rx_len;
    let fin = node.streams[sidx].fin_seen;
    if rlen < 4 {
        if fin && rlen > 0 {
            node.rejected_frames += 1;
            ie::endpoint_close_conn(ep, cid, GOSSIP_ERR_BAD_FRAME, "gossip truncated frame");
        }
        if fin { clear_gossip_stream_slot(node, sidx); }
        return false;
    }
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    let blen, ok_b = peek_gossip_body_len(node.arena[base..base + rlen]);
    if !ok_b || (rlen < 4 + blen && fin) {
        node.rejected_frames += 1;
        clear_gossip_stream_slot(node, sidx);
        ie::endpoint_close_conn(ep, cid, GOSSIP_ERR_BAD_FRAME, "gossip invalid frame");
        return false;
    }
    guard rlen >= 4 + blen else { return false; }
    var idx: i64 = 0;
    let ok_dec = decode_gossip_frame_cursor(node.arena[base..base + rlen], idx, out_frame);
    if !ok_dec {
        node.rejected_frames += 1;
        clear_gossip_stream_slot(node, sidx);
        out_frame = GossipFrame { .. };
        ie::endpoint_close_conn(ep, cid, GOSSIP_ERR_BAD_FRAME, "gossip decode failed");
        return false;
    }
    consume_gossip_stream_prefix(node, sidx, idx);
    if node.streams[sidx].rx_len == 0 && node.streams[sidx].fin_seen {
        clear_gossip_stream_slot(node, sidx);
    }
    return true;
}

// ---- Message Repair Cache & FIFO Delivery Queue ----------------------------

fn find_cached_msg_idx(node: const GossipNode&, msg_id: const GossipMsgId&) -> i64 {
    for i in node.cache.len {
        let c .= node.cache[i];
        if c.active && core::ct_eq_bytes(c.msg_id.bytes[..], msg_id.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn gossip_store_cached_msg(
    node:   GossipNode&,
    msg_id: const GossipMsgId&,
    ev:     const GossipEventPayload&,
    now_ns: u64,
) {
    guard ev.payload.len <= GOSSIP_MAX_PAYLOAD && node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else {
        return;
    }
    if find_cached_msg_idx(node, msg_id) >= 0 { return; }

    var slot: i64 = -1;
    for i in node.cache.len {
        if !node.cache[i].active {
            slot = i;
            break;
        }
    }
    if slot < 0 && node.cache.len < GOSSIP_MSG_CACHE_CAP {
        if node.cache.try_push(GossipCachedSlot { .. }) {
            slot = node.cache.len - 1;
        }
    }
    if slot < 0 {
        slot = node.cache_head % GOSSIP_MSG_CACHE_CAP;
        node.cache_head = (node.cache_head + 1) % GOSSIP_MSG_CACHE_CAP;
    }
    node.cache[slot] = GossipCachedSlot {
        active:      true,
        msg_id:      msg_id,
        topic:       ev.topic,
        sender:      ev.sender,
        seq:         ev.seq,
        scope_sig:   ev.scope_sig,
        payload_len: ev.payload.len,
        cached_ns:   now_ns,
    };
    let base = GOSSIP_ARENA_CACHE_BASE + slot * GOSSIP_MAX_PAYLOAD;
    for i in ev.payload.len {
        node.arena[base + i] = ev.payload[i];
    }
}

fn gossip_lookup_cached_msg(
    node:   const GossipNode&,
    msg_id: const GossipMsgId&,
    out_ev: GossipEventPayload&,
) -> bool {
    let slot = find_cached_msg_idx(node, msg_id);
    guard slot >= 0 else { return false; }
    let c .= node.cache[slot];
    let base = GOSSIP_ARENA_CACHE_BASE + slot * GOSSIP_MAX_PAYLOAD;
    guard base + c.payload_len <= node.arena.len else { return false; }
    out_ev = GossipEventPayload {
        topic:     c.topic,
        sender:    c.sender,
        seq:       c.seq,
        scope_sig: c.scope_sig,
        ..
    };
    return out_ev.payload.try_set(node.arena[base..base + c.payload_len]);
}

fn enqueue_gossip_delivery(
    node:     GossipNode&,
    via_peer: const ib::EndpointId&,
    msg_id:   const GossipMsgId&,
    ev:       const GossipEventPayload&,
) -> bool {
    guard ev.payload.len <= GOSSIP_MAX_PAYLOAD && node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else {
        return false;
    }
    var slot: i64 = -1;
    for i in node.delivered.len {
        if !node.delivered[i].active {
            slot = i;
            break;
        }
    }
    if slot < 0 && node.delivered.len < GOSSIP_MAX_DELIVERED {
        if node.delivered.try_push(GossipDeliveredMeta { .. }) {
            slot = node.delivered.len - 1;
        }
    }
    guard slot >= 0 else { return false; }
    let ord = node.next_delivery_order;
    node.next_delivery_order = core::add_sat_u64(ord, 1);
    node.delivered[slot] = GossipDeliveredMeta {
        active:      true,
        topic:       ev.topic,
        sender:      ev.sender,
        seq:         ev.seq,
        scope_sig:   ev.scope_sig,
        msg_id:      msg_id,
        via_peer:    via_peer,
        payload_len: ev.payload.len,
        order:       ord,
    };
    let base = GOSSIP_ARENA_DELIV_BASE + slot * GOSSIP_MAX_PAYLOAD;
    for i in ev.payload.len {
        node.arena[base + i] = ev.payload[i];
    }
    return true;
}

// Polls the oldest verified incoming gossip event into `out_ev`, returning `false` if empty.
fn gossip_poll_delivered(node: GossipNode&, out_ev: GossipDeliveredEvent&) -> bool {
    out_ev = GossipDeliveredEvent { .. };
    var best_idx: i64 = -1;
    var best_ord: u64 = 0;
    for i in node.delivered.len {
        let d .= node.delivered[i];
        if d.active && (best_idx < 0 || d.order < best_ord) {
            best_idx = i;
            best_ord = d.order;
        }
    }
    guard best_idx >= 0 else { return false; }
    let d .= node.delivered[best_idx];
    let base = GOSSIP_ARENA_DELIV_BASE + best_idx * GOSSIP_MAX_PAYLOAD;
    guard base + d.payload_len <= node.arena.len else {
        node.delivered[best_idx] = GossipDeliveredMeta { .. };
        return false;
    }
    out_ev = GossipDeliveredEvent {
        topic:    d.topic,
        via_peer: d.via_peer,
        msg_id:   d.msg_id,
        event: GossipEventPayload {
            topic:     d.topic,
            sender:    d.sender,
            seq:       d.seq,
            scope_sig: d.scope_sig,
            ..
        },
    };
    let ok_p = out_ev.event.payload.try_set(node.arena[base..base + d.payload_len]);
    node.delivered[best_idx] = GossipDeliveredMeta { .. };
    if !ok_p { out_ev = GossipDeliveredEvent { .. }; }
    return ok_p;
}

// ---- Bounded Seen-Message Ring Buffer & Replay Protection ------------------

fn find_sender_seq_slot(st: const GossipTopicState&, sender: const ib::EndpointId&) -> i64 {
    for i in st.sender_seqs.len {
        let s .= st.sender_seqs[i];
        if s.active && core::ct_eq_bytes(s.sender.bytes[..], sender.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn alloc_sender_seq_slot(
    st:     GossipTopicState&,
    sender: const ib::EndpointId&,
    now_ns: u64,
) -> i64 {
    let existing = find_sender_seq_slot(st, sender);
    if existing >= 0 { return existing; }
    var oldest_idx: i64 = 0;
    var oldest_ns:  u64 = 0;
    for i in st.sender_seqs.len {
        if !st.sender_seqs[i].active {
            st.sender_seqs[i] = GossipSenderSeq {
                active:       true,
                sender:       sender,
                last_seen_ns: now_ns,
                ..
            };
            return i;
        }
        if i == 0 || st.sender_seqs[i].last_seen_ns < oldest_ns {
            oldest_idx = i;
            oldest_ns = st.sender_seqs[i].last_seen_ns;
        }
    }
    if st.sender_seqs.len < GOSSIP_SENDER_SEQ_CAP {
        if st.sender_seqs.try_push(GossipSenderSeq {
            active:       true,
            sender:       sender,
            last_seen_ns: now_ns,
            ..
        }) {
            return st.sender_seqs.len - 1;
        }
    }
    st.sender_seqs[oldest_idx] = GossipSenderSeq {
        active:       true,
        sender:       sender,
        last_seen_ns: now_ns,
        ..
    };
    return oldest_idx;
}

fn is_msg_id_in_seen_ring(st: const GossipTopicState&, msg_id: const GossipMsgId&) -> bool {
    for i in st.seen_ring.len {
        let s .= st.seen_ring[i];
        if s.active && core::ct_eq_bytes(s.msg_id.bytes[..], msg_id.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn is_sender_seq_in_seen_ring(
    st:     const GossipTopicState&,
    sender: const ib::EndpointId&,
    seq:    u64,
) -> bool {
    for i in st.seen_ring.len {
        let s .= st.seen_ring[i];
        if s.active && s.seq == seq && core::ct_eq_bytes(s.sender.bytes[..], sender.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn is_gossip_replay_rejected(
    st:     const GossipTopicState&,
    sender: const ib::EndpointId&,
    seq:    u64,
) -> bool {
    guard seq > 0 else { return true; }
    let sidx = find_sender_seq_slot(st, sender);
    guard sidx >= 0 else { return false; }
    return seq <= st.sender_seqs[sidx].evicted_floor_seq;
}

fn record_gossip_seen(
    st:     GossipTopicState&,
    msg_id: const GossipMsgId&,
    sender: const ib::EndpointId&,
    seq:    u64,
    now_ns: u64,
) {
    let entry = GossipSeenEntry {
        active:  true,
        msg_id:  msg_id,
        sender:  sender,
        seq:     seq,
        seen_ns: now_ns,
    };
    if st.seen_ring.len < GOSSIP_SEEN_RING_CAP {
        let _ = st.seen_ring.try_push(entry);
    } else {
        let slot = st.seen_head % GOSSIP_SEEN_RING_CAP;
        st.seen_head = (slot + 1) % GOSSIP_SEEN_RING_CAP;
        if st.seen_ring[slot].active {
            let ev_idx = find_sender_seq_slot(st, st.seen_ring[slot].sender);
            if ev_idx >= 0 && st.seen_ring[slot].seq > st.sender_seqs[ev_idx].evicted_floor_seq {
                st.sender_seqs[ev_idx].evicted_floor_seq = st.seen_ring[slot].seq;
            }
        }
        st.seen_ring[slot] = entry;
    }
    let sidx = alloc_sender_seq_slot(st, sender, now_ns);
    if sidx >= 0 {
        if seq > st.sender_seqs[sidx].highest_seq {
            st.sender_seqs[sidx].highest_seq = seq;
        }
        st.sender_seqs[sidx].last_seen_ns = now_ns;
    }
}

// ---- HyParView Active & Passive View Management ----------------------------

fn find_active_peer_idx(st: const GossipTopicState&, peer: const ib::EndpointId&) -> i64 {
    for i in st.active_peers.len {
        let p .= st.active_peers[i];
        if p.active && core::ct_eq_bytes(p.peer.bytes[..], peer.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn count_active_peers(st: const GossipTopicState&) -> i64 {
    var cnt: i64 = 0;
    for i in st.active_peers.len {
        if st.active_peers[i].active { cnt += 1; }
    }
    return cnt;
}

fn find_passive_peer_idx(st: const GossipTopicState&, peer: const ib::EndpointId&) -> i64 {
    for i in st.passive_peers.len {
        let p .= st.passive_peers[i];
        if p.active && core::ct_eq_bytes(p.peer.bytes[..], peer.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn remove_passive_peer(st: GossipTopicState&, peer: const ib::EndpointId&) {
    let idx = find_passive_peer_idx(st, peer);
    if idx >= 0 { st.passive_peers[idx] = GossipPassivePeer { .. }; }
}

fn add_passive_peer_entry(
    node:   GossipNode&,
    tidx:   i64,
    peer:   const ib::EndpointId&,
    now_ns: u64,
) {
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return; }
    let st .= node.topics[tidx];
    guard find_active_peer_idx(st, peer) < 0 else { return; }
    var entry = GossipPassivePeer { active: true, peer: peer, last_seen_ns: now_ns, .. };
    let kidx = find_known_peer_idx(node, peer);
    if kidx >= 0 && node.known_peers[kidx].has_addr {
        entry.has_addr = true;
        entry.port = node.known_peers[kidx].port;
        let _ = entry.ip.try_set(node.known_peers[kidx].ip[..]);
    }
    let existing = find_passive_peer_idx(st, peer);
    if existing >= 0 {
        st.passive_peers[existing] = entry;
        return;
    }
    for i in st.passive_peers.len {
        if !st.passive_peers[i].active {
            st.passive_peers[i] = entry;
            return;
        }
    }
    if st.passive_peers.len < node.cfg.max_passive {
        let _ = st.passive_peers.try_push(entry);
        return;
    }
    let drop_i = gossip_rand_idx(node, st.passive_peers.len);
    st.passive_peers[drop_i] = entry;
}

fn pick_random_active_idx(
    node:         GossipNode&,
    st:           const GossipTopicState&,
    exclude_peer: const ib::EndpointId&,
) -> i64 {
    var cands: i64[..8] = [];
    for i in st.active_peers.len {
        let p .= st.active_peers[i];
        if p.active && !core::ct_eq_bytes(p.peer.bytes[..], exclude_peer.bytes[..]) {
            let _ = cands.try_push(i);
        }
    }
    guard cands.len > 0 else { return -1; }
    return cands[gossip_rand_idx(node, cands.len)];
}

fn send_gossip_disconnect(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    topic:  const u8[32]&,
    peer:   const ib::EndpointId&,
    wait:   bool,
    now_ns: u64,
) {
    let frame = GossipFrame {
        kind:                  GossipFrameKind.Disconnect,
        topic:                 topic,
        sender:                node.local_id,
        wait_before_reconnect: wait,
        ..
    };
    let _ = gossip_send_frame_to_peer(node, ep, peer, frame, now_ns);
}

fn evict_random_active_peer(
    node:         GossipNode&,
    ep:           ie::Endpoint&,
    tidx:         i64,
    exclude_peer: const ib::EndpointId&,
    now_ns:       u64,
) -> bool {
    let idx = pick_random_active_idx(node, node.topics[tidx], exclude_peer);
    guard idx >= 0 else { return false; }
    let evicted = node.topics[tidx].active_peers[idx].peer;
    let topic = node.topics[tidx].topic;
    node.topics[tidx].active_peers[idx] = GossipActivePeer { .. };
    add_passive_peer_entry(node, tidx, evicted, now_ns);
    send_gossip_disconnect(node, ep, topic, evicted, true, now_ns);
    return true;
}

fn add_active_peer(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    tidx:   i64,
    peer:   const ib::EndpointId&,
    now_ns: u64,
) -> bool {
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return false; }
    let existing = find_active_peer_idx(node.topics[tidx], peer);
    if existing >= 0 { return true; }
    remove_passive_peer(node.topics[tidx], peer);

    if count_active_peers(node.topics[tidx]) >= node.cfg.max_active {
        guard evict_random_active_peer(node, ep, tidx, peer, now_ns) else { return false; }
    }
    let entry = GossipActivePeer { active: true, peer: peer, eager: true };
    for i in node.topics[tidx].active_peers.len {
        if !node.topics[tidx].active_peers[i].active {
            node.topics[tidx].active_peers[i] = entry;
            return true;
        }
    }
    guard node.topics[tidx].active_peers.len < GOSSIP_ACTIVE_VIEW_CAP else { return false; }
    return node.topics[tidx].active_peers.try_push(entry);
}

fn clear_topic_peer_queues(st: GossipTopicState&, peer: const ib::EndpointId&) {
    for i in st.ihave_queue.len {
        let q .= st.ihave_queue[i];
        if q.active && core::ct_eq_bytes(q.peer.bytes[..], peer.bytes[..]) {
            st.ihave_queue[i] = GossipPendingIHave { .. };
        }
    }
}

fn remove_active_peer(node: GossipNode&, tidx: i64, peer: const ib::EndpointId&) -> bool {
    let idx = find_active_peer_idx(node.topics[tidx], peer);
    guard idx >= 0 else { return false; }
    node.topics[tidx].active_peers[idx] = GossipActivePeer { .. };
    clear_topic_peer_queues(node.topics[tidx], peer);
    return true;
}

fn pick_passive_candidate_idx(
    node:         GossipNode&,
    tidx:         i64,
    exclude_peer: const ib::EndpointId&,
) -> i64 {
    let st .= node.topics[tidx];
    var dialable: i64[..16] = [];
    var fallback: i64[..16] = [];
    for i in st.passive_peers.len {
        let p .= st.passive_peers[i];
        guard p.active && !core::ct_eq_bytes(p.peer.bytes[..], exclude_peer.bytes[..]) else {
            continue;
        }
        if p.has_addr || find_connected_peer_conn(node, p.peer) >= 0 {
            let _ = dialable.try_push(i);
        } else {
            let _ = fallback.try_push(i);
        }
    }
    if dialable.len > 0 { return dialable[gossip_rand_idx(node, dialable.len)]; }
    if fallback.len > 0 { return fallback[gossip_rand_idx(node, fallback.len)]; }
    return -1;
}

fn promote_passive_peer(
    node:         GossipNode&,
    ep:           ie::Endpoint&,
    tidx:         i64,
    exclude_peer: const ib::EndpointId&,
    now_ns:       u64,
) -> bool {
    guard count_active_peers(node.topics[tidx]) < node.cfg.max_active else { return false; }
    let pidx = pick_passive_candidate_idx(node, tidx, exclude_peer);
    guard pidx >= 0 else { return false; }

    let cand = node.topics[tidx].passive_peers[pidx];
    node.topics[tidx].passive_peers[pidx] = GossipPassivePeer { .. };
    if cand.has_addr && find_known_peer_idx(node, cand.peer) < 0 {
        let _ = remember_gossip_peer_addr(node, cand.peer, true, cand.ip[..], cand.port);
    }
    let prio = if count_active_peers(node.topics[tidx]) == 0 {
        NeighborPriority.High
    } else {
        NeighborPriority.Low
    };
    guard add_active_peer(node, ep, tidx, cand.peer, now_ns) else { return false; }

    var frame = GossipFrame {
        kind:     GossipFrameKind.Neighbor,
        topic:    node.topics[tidx].topic,
        sender:   node.local_id,
        priority: prio,
        ..
    };
    attach_local_addr_to_frame(node, frame);
    let _ = gossip_send_frame_to_peer(node, ep, cand.peer, frame, now_ns);
    node.failover_promotions += 1;
    return true;
}

// ---- Plumtree Eager/Lazy Push, IHave Batching & Repair Timers --------------

fn set_active_peer_eager(
    st:    GossipTopicState&,
    peer:  const ib::EndpointId&,
    eager: bool,
) -> bool {
    let idx = find_active_peer_idx(st, peer);
    guard idx >= 0 else { return false; }
    st.active_peers[idx].eager = eager;
    return true;
}

fn queue_ihave_for_peer(
    node:   GossipNode&,
    tidx:   i64,
    peer:   const ib::EndpointId&,
    msg_id: const GossipMsgId&,
    now_ns: u64,
) {
    let st .= node.topics[tidx];
    if st.ihave_flush_ns == 0 {
        st.ihave_flush_ns = core::add_sat_u64(now_ns, node.cfg.ihave_batch_ns);
    }
    for i in st.ihave_queue.len {
        let q .= st.ihave_queue[i];
        if q.active && core::ct_eq_bytes(q.peer.bytes[..], peer.bytes[..])
            && core::ct_eq_bytes(q.msg_id.bytes[..], msg_id.bytes[..]) {
            return;
        }
    }
    let item = GossipPendingIHave { active: true, peer: peer, msg_id: msg_id };
    for i in st.ihave_queue.len {
        if !st.ihave_queue[i].active {
            st.ihave_queue[i] = item;
            return;
        }
    }
    if st.ihave_queue.len < GOSSIP_IHAVE_QUEUE_CAP {
        let _ = st.ihave_queue.try_push(item);
    }
}

fn add_missing_candidate(entry: GossipMissingEntry&, peer: const ib::EndpointId&) {
    for i in entry.candidates.len {
        if core::ct_eq_bytes(entry.candidates[i].bytes[..], peer.bytes[..]) {
            return;
        }
    }
    let _ = entry.candidates.try_push(peer);
}

fn add_or_update_missing_msg(
    node:   GossipNode&,
    tidx:   i64,
    msg_id: const GossipMsgId&,
    peer:   const ib::EndpointId&,
    now_ns: u64,
) {
    let st .= node.topics[tidx];
    for i in st.missing.len {
        let m .= st.missing[i];
        if m.active && core::ct_eq_bytes(m.msg_id.bytes[..], msg_id.bytes[..]) {
            add_missing_candidate(st.missing[i], peer);
            return;
        }
    }
    var entry = GossipMissingEntry {
        active:      true,
        msg_id:      msg_id,
        deadline_ns: core::add_sat_u64(now_ns, node.cfg.ihave_timeout_ns),
        ..
    };
    let _ = entry.candidates.try_push(peer);
    for i in st.missing.len {
        if !st.missing[i].active {
            st.missing[i] = entry;
            return;
        }
    }
    if st.missing.len < GOSSIP_MISSING_CAP {
        let _ = st.missing.try_push(entry);
    }
}

fn remove_missing_msg(st: GossipTopicState&, msg_id: const GossipMsgId&) {
    for i in st.missing.len {
        let m .= st.missing[i];
        if m.active && core::ct_eq_bytes(m.msg_id.bytes[..], msg_id.bytes[..]) {
            st.missing[i] = GossipMissingEntry { .. };
            return;
        }
    }
}

fn flush_topic_ihave_for_peer(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    tidx:   i64,
    target: const ib::EndpointId&,
    now_ns: u64,
) {
    var frame = GossipFrame {
        kind:   GossipFrameKind.IHave,
        topic:  node.topics[tidx].topic,
        sender: node.local_id,
        ..
    };
    let q .= node.topics[tidx].ihave_queue;
    for i in q.len {
        if q[i].active && core::ct_eq_bytes(q[i].peer.bytes[..], target.bytes[..]) {
            if frame.msg_ids.try_push(q[i].msg_id) {
                q[i] = GossipPendingIHave { .. };
            }
            if frame.msg_ids.len >= GOSSIP_MAX_MSG_IDS { break; }
        }
    }
    if frame.msg_ids.len > 0 {
        let _ = gossip_send_frame_to_peer(node, ep, target, frame, now_ns);
    }
}

fn flush_topic_ihave_queue(node: GossipNode&, ep: ie::Endpoint&, tidx: i64, now_ns: u64) {
    let flush_at = node.topics[tidx].ihave_flush_ns;
    guard flush_at > 0 && now_ns >= flush_at else { return; }
    for _ in GOSSIP_IHAVE_QUEUE_CAP {
        var found = false;
        var target = ib::EndpointId { .. };
        let q .= node.topics[tidx].ihave_queue;
        for i in q.len {
            if q[i].active {
                target = q[i].peer;
                found = true;
                break;
            }
        }
        if !found { break; }
        flush_topic_ihave_for_peer(node, ep, tidx, target, now_ns);
    }
    node.topics[tidx].ihave_flush_ns = 0;
}

fn pop_missing_candidate(entry: GossipMissingEntry&) -> ib::EndpointId, bool {
    guard entry.candidates.len > 0 else { return ib::EndpointId { .. }, false; }
    let first = entry.candidates[0];
    let rem = entry.candidates.len - 1;
    for i in rem {
        entry.candidates[i] = entry.candidates[i + 1];
    }
    entry.candidates.resize(rem);
    return first, true;
}

fn trigger_missing_repair(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    tidx:   i64,
    midx:   i64,
    now_ns: u64,
) {
    let topic = node.topics[tidx].topic;
    let msg_id = node.topics[tidx].missing[midx].msg_id;
    let cand, ok = pop_missing_candidate(node.topics[tidx].missing[midx]);
    if !ok {
        node.topics[tidx].missing[midx] = GossipMissingEntry { .. };
        return;
    }
    let _ = set_active_peer_eager(node.topics[tidx], cand, true);
    let graft_f = GossipFrame {
        kind:   GossipFrameKind.Graft,
        topic:  topic,
        sender: node.local_id,
        ..
    };
    let _ = gossip_send_frame_to_peer(node, ep, cand, graft_f, now_ns);

    var iwant_f = GossipFrame {
        kind:   GossipFrameKind.IWant,
        topic:  topic,
        sender: node.local_id,
        ..
    };
    if iwant_f.msg_ids.try_push(msg_id) {
        let _ = gossip_send_frame_to_peer(node, ep, cand, iwant_f, now_ns);
    }
    if node.topics[tidx].missing[midx].candidates.len > 0 {
        node.topics[tidx].missing[midx].deadline_ns = core::add_sat_u64(
            now_ns, node.cfg.ihave_timeout_ns,
        );
    } else {
        node.topics[tidx].missing[midx] = GossipMissingEntry { .. };
    }
}

fn step_topic_missing_timers(node: GossipNode&, ep: ie::Endpoint&, tidx: i64, now_ns: u64) {
    for i in node.topics[tidx].missing.len {
        let m .= node.topics[tidx].missing[i];
        if m.active && now_ns >= m.deadline_ns {
            trigger_missing_repair(node, ep, tidx, i, now_ns);
        }
    }
}

fn distribute_gossip_msg(
    node:         GossipNode&,
    ep:           ie::Endpoint&,
    tidx:         i64,
    exclude_peer: const ib::EndpointId&,
    msg_id:       const GossipMsgId&,
    ev:           const GossipEventPayload&,
    now_ns:       u64,
) {
    let frame = GossipFrame {
        kind:   GossipFrameKind.GossipMsg,
        topic:  ev.topic,
        sender: node.local_id,
        event:  ev,
        ..
    };
    for i in node.topics[tidx].active_peers.len {
        let p .= node.topics[tidx].active_peers[i];
        guard p.active && !core::ct_eq_bytes(p.peer.bytes[..], exclude_peer.bytes[..]) else {
            continue;
        }
        if p.eager {
            let _ = gossip_send_frame_to_peer(node, ep, p.peer, frame, now_ns);
        } else {
            queue_ihave_for_peer(node, tidx, p.peer, msg_id, now_ns);
        }
    }
}

// ---- HyParView & Plumtree Inbound Frame Handlers ---------------------------

fn handle_rx_join(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    tidx:   i64,
    frame:  const GossipFrame&,
    now_ns: u64,
) {
    let _ = remember_gossip_peer_addr(
        node, frame.sender, frame.has_peer_addr, frame.peer_ip[..], frame.peer_port,
    );
    let _ = add_active_peer(node, ep, tidx, frame.sender, now_ns);
    var fj = GossipFrame {
        kind:          GossipFrameKind.ForwardJoin,
        topic:         frame.topic,
        sender:        frame.sender,
        ttl:           node.cfg.arwl,
        has_peer_addr: frame.has_peer_addr,
        peer_ip:       frame.peer_ip,
        peer_port:     frame.peer_port,
        ..
    };
    for i in node.topics[tidx].active_peers.len {
        let p .= node.topics[tidx].active_peers[i];
        if p.active && !core::ct_eq_bytes(p.peer.bytes[..], frame.sender.bytes[..]) {
            let _ = gossip_send_frame_to_peer(node, ep, p.peer, fj, now_ns);
        }
    }
}

fn handle_rx_forward_join(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard !core::ct_eq_bytes(frame.sender.bytes[..], node.local_id.bytes[..]) else { return; }
    guard find_active_peer_idx(node.topics[tidx], frame.sender) < 0 else { return; }
    if find_known_peer_idx(node, frame.sender) < 0 {
        let _ = remember_gossip_peer_addr(
            node, frame.sender, frame.has_peer_addr, frame.peer_ip[..], frame.peer_port,
        );
    }

    let active_cnt = count_active_peers(node.topics[tidx]);
    if frame.ttl == 0 || active_cnt == 0 {
        let prio = if active_cnt == 0 { NeighborPriority.High } else { NeighborPriority.Low };
        if add_active_peer(node, ep, tidx, frame.sender, now_ns) {
            var nb = GossipFrame {
                kind:     GossipFrameKind.Neighbor,
                topic:    frame.topic,
                sender:   node.local_id,
                priority: prio,
                ..
            };
            attach_local_addr_to_frame(node, nb);
            let _ = gossip_send_frame_to_peer(node, ep, frame.sender, nb, now_ns);
        }
        return;
    }
    if frame.ttl == node.cfg.prwl {
        add_passive_peer_entry(node, tidx, frame.sender, now_ns);
    }
    let hop_idx = pick_random_active_idx(node, node.topics[tidx], remote_id);
    guard hop_idx >= 0 else {
        add_passive_peer_entry(node, tidx, frame.sender, now_ns);
        return;
    }
    let next_peer = node.topics[tidx].active_peers[hop_idx].peer;
    if core::ct_eq_bytes(next_peer.bytes[..], frame.sender.bytes[..]) { return; }
    var fwd = frame;
    fwd.ttl = frame.ttl - 1;
    let _ = gossip_send_frame_to_peer(node, ep, next_peer, fwd, now_ns);
}

fn handle_rx_neighbor(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    let _ = remember_gossip_peer_addr(
        node, remote_id, frame.has_peer_addr, frame.peer_ip[..], frame.peer_port,
    );
    guard find_active_peer_idx(node.topics[tidx], remote_id) < 0 else { return; }
    let active_cnt = count_active_peers(node.topics[tidx]);
    if active_cnt < node.cfg.max_active || frame.priority == NeighborPriority.High {
        let _ = add_active_peer(node, ep, tidx, remote_id, now_ns);
        return;
    }
    add_passive_peer_entry(node, tidx, remote_id, now_ns);
    send_gossip_disconnect(node, ep, frame.topic, remote_id, true, now_ns);
}

fn handle_rx_disconnect(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    let _ = remove_active_peer(node, tidx, remote_id);
    if frame.wait_before_reconnect {
        add_passive_peer_entry(node, tidx, remote_id, now_ns);
    }
    let _ = promote_passive_peer(node, ep, tidx, remote_id, now_ns);
}

fn handle_rx_gossip_msg(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard core::ct_eq_bytes(frame.topic[..], frame.event.topic[..]) else {
        node.rejected_frames += 1;
        return;
    }
    let mid, ok_sig = gossip_verify_event(frame.event);
    guard ok_sig else {
        node.invalid_signatures += 1;
        node.rejected_frames += 1;
        return;
    }
    let st .= node.topics[tidx];
    if is_gossip_replay_rejected(st, frame.event.sender, frame.event.seq) {
        node.replayed_frames += 1;
        return;
    }
    if is_msg_id_in_seen_ring(st, mid)
        || is_sender_seq_in_seen_ring(st, frame.event.sender, frame.event.seq) {
        node.duplicate_msgs += 1;
        let _ = set_active_peer_eager(st, remote_id, false);
        let prune_f = GossipFrame {
            kind:   GossipFrameKind.Prune,
            topic:  frame.topic,
            sender: node.local_id,
            ..
        };
        let _ = gossip_send_frame_to_peer(node, ep, remote_id, prune_f, now_ns);
        return;
    }
    let _ = set_active_peer_eager(st, remote_id, true);
    record_gossip_seen(st, mid, frame.event.sender, frame.event.seq, now_ns);
    remove_missing_msg(st, mid);
    gossip_store_cached_msg(node, mid, frame.event, now_ns);
    let _ = enqueue_gossip_delivery(node, remote_id, mid, frame.event);
    distribute_gossip_msg(node, ep, tidx, remote_id, mid, frame.event, now_ns);
}

fn handle_rx_ihave(
    node:      GossipNode&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    node.ihave_rx_count += 1;
    for i in frame.msg_ids.len {
        let mid = frame.msg_ids[i];
        if !is_msg_id_in_seen_ring(node.topics[tidx], mid) {
            add_or_update_missing_msg(node, tidx, mid, remote_id, now_ns);
        }
    }
}

fn send_cached_msg_to_peer(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    topic:     const u8[32]&,
    remote_id: const ib::EndpointId&,
    mid:       const GossipMsgId&,
    now_ns:    u64,
) {
    var ev = GossipEventPayload { .. };
    guard gossip_lookup_cached_msg(node, mid, ev) else { return; }
    guard core::ct_eq_bytes(ev.topic[..], topic[..]) else { return; }
    let reply = GossipFrame {
        kind:   GossipFrameKind.GossipMsg,
        topic:  topic,
        sender: node.local_id,
        event:  ev,
        ..
    };
    let _ = gossip_send_frame_to_peer(node, ep, remote_id, reply, now_ns);
}

fn handle_rx_iwant(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    node.iwant_rx_count += 1;
    for i in frame.msg_ids.len {
        send_cached_msg_to_peer(node, ep, frame.topic, remote_id, frame.msg_ids[i], now_ns);
    }
}

fn handle_rx_graft(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    node.graft_rx_count += 1;
    if !set_active_peer_eager(node.topics[tidx], remote_id, true) {
        if count_active_peers(node.topics[tidx]) < node.cfg.max_active {
            let _ = add_active_peer(node, ep, tidx, remote_id, now_ns);
        }
    }
    if frame.has_msg_id {
        send_cached_msg_to_peer(node, ep, frame.topic, remote_id, frame.msg_id, now_ns);
    }
}

fn handle_rx_prune(node: GossipNode&, tidx: i64, remote_id: const ib::EndpointId&) {
    node.prune_rx_count += 1;
    let _ = set_active_peer_eager(node.topics[tidx], remote_id, false);
}

fn dispatch_gossip_frame(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    if frame.kind != GossipFrameKind.ForwardJoin {
        guard core::ct_eq_bytes(frame.sender.bytes[..], remote_id.bytes[..]) else {
            node.rejected_frames += 1;
            return;
        }
    }
    let tidx = find_gossip_topic_idx(node, frame.topic);
    guard tidx >= 0 else { return; }

    match frame.kind {
        Join => { handle_rx_join(node, ep, tidx, frame, now_ns); },
        ForwardJoin => { handle_rx_forward_join(node, ep, tidx, remote_id, frame, now_ns); },
        Neighbor => { handle_rx_neighbor(node, ep, tidx, remote_id, frame, now_ns); },
        Disconnect => { handle_rx_disconnect(node, ep, tidx, remote_id, frame, now_ns); },
        GossipMsg => { handle_rx_gossip_msg(node, ep, tidx, remote_id, frame, now_ns); },
        IHave => { handle_rx_ihave(node, tidx, remote_id, frame, now_ns); },
        IWant => { handle_rx_iwant(node, ep, remote_id, frame, now_ns); },
        Graft => { handle_rx_graft(node, ep, tidx, remote_id, frame, now_ns); },
        Prune => { handle_rx_prune(node, tidx, remote_id); },
    }
}

fn step_topic_shuffle(node: GossipNode&, ep: ie::Endpoint&, tidx: i64, now_ns: u64) {
    if node.topics[tidx].last_shuffle_ns == 0 {
        node.topics[tidx].last_shuffle_ns = now_ns;
        return;
    }
    let next_at = core::add_sat_u64(
        node.topics[tidx].last_shuffle_ns, node.cfg.shuffle_interval_ns,
    );
    guard node.cfg.shuffle_interval_ns > 0 && now_ns >= next_at else { return; }
    node.topics[tidx].last_shuffle_ns = now_ns;

    let target_idx = pick_random_active_idx(node, node.topics[tidx], node.local_id);
    guard target_idx >= 0 else { return; }
    let target_peer = node.topics[tidx].active_peers[target_idx].peer;

    var adv = GossipFrame {
        kind:   GossipFrameKind.ForwardJoin,
        topic:  node.topics[tidx].topic,
        sender: node.local_id,
        ttl:    node.cfg.arwl,
        ..
    };
    attach_local_addr_to_frame(node, adv);
    let pidx = pick_passive_candidate_idx(node, tidx, target_peer);
    if pidx >= 0 {
        let p .= node.topics[tidx].passive_peers[pidx];
        adv.sender = p.peer;
        adv.has_peer_addr = p.has_addr;
        if p.has_addr {
            let _ = adv.peer_ip.try_set(p.ip[..]);
            adv.peer_port = p.port;
        }
    }
    let _ = gossip_send_frame_to_peer(node, ep, target_peer, adv, now_ns);
}

// ---- Public Topic Join, Broadcast & Endpoint Integration APIs --------------

// Subscribes locally to `topic` without dialing bootstrap peers.
fn gossip_subscribe(node: GossipNode&, ep: const ie::Endpoint&, topic: const u8[32]&) -> bool {
    ensure_gossip_node_ready(node, ep);
    return get_or_create_gossip_topic(node, topic) >= 0;
}

// Subscribes to `topic` and joins the HyParView overlay via `bootstrap` peers.
fn gossip_join(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    topic:     const u8[32]&,
    bootstrap: const ib::EndpointAddr[:],
    now_ns:    u64,
) -> bool {
    ensure_gossip_node_ready(node, ep);
    let tidx = get_or_create_gossip_topic(node, topic);
    guard tidx >= 0 else { return false; }

    var join_f = GossipFrame {
        kind:   GossipFrameKind.Join,
        topic:  topic,
        sender: node.local_id,
        ..
    };
    attach_local_addr_to_frame(node, join_f);

    for i in bootstrap.len {
        let addr = bootstrap[i];
        guard !core::ct_eq_bytes(addr.id.bytes[..], node.local_id.bytes[..]) else { continue; }
        let _ = remember_gossip_endpoint_addr(node, addr);
        if add_active_peer(node, ep, tidx, addr.id, now_ns) {
            let _ = gossip_send_frame_to_peer(node, ep, addr.id, join_f, now_ns);
        }
    }
    return true;
}

// Gracefully leaves `topic`, notifying active peers with `Disconnect`.
fn gossip_leave(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    topic:  const u8[32]&,
    now_ns: u64,
) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 else { return false; }
    for i in node.topics[tidx].active_peers.len {
        if node.topics[tidx].active_peers[i].active {
            send_gossip_disconnect(
                node, ep, topic, node.topics[tidx].active_peers[i].peer, false, now_ns,
            );
        }
    }
    node.topics[tidx] = GossipTopicState { .. };
    return true;
}

// Signs and broadcasts `payload` onto `topic` across Plumtree eager/lazy active neighbors.
fn gossip_broadcast(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    topic:   const u8[32]&,
    payload: const u8[:],
    now_ns:  u64,
) -> GossipMsgId, bool {
    ensure_gossip_node_ready(node, ep);
    let tidx = get_or_create_gossip_topic(node, topic);
    guard tidx >= 0 else { return GossipMsgId { .. }, false; }

    guard node.topics[tidx].next_local_seq < core::U64_MAX else {
        return GossipMsgId { .. }, false;
    }
    let next_seq = node.topics[tidx].next_local_seq + 1;
    let ev, mid, ok_sig = gossip_sign_event(ep.secret_key, topic, next_seq, payload);
    guard ok_sig else { return GossipMsgId { .. }, false; }

    node.topics[tidx].next_local_seq = next_seq;
    record_gossip_seen(node.topics[tidx], mid, node.local_id, next_seq, now_ns);
    gossip_store_cached_msg(node, mid, ev, now_ns);
    distribute_gossip_msg(node, ep, tidx, node.local_id, mid, ev, now_ns);
    return mid, true;
}

// Adds a known backup peer directly into `topic`'s HyParView passive view.
fn gossip_add_passive_peer(
    node:   GossipNode&,
    topic:  const u8[32]&,
    addr:   const ib::EndpointAddr&,
    now_ns: u64,
) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 else { return false; }
    guard !core::ct_eq_bytes(addr.id.bytes[..], node.local_id.bytes[..]) else { return false; }
    let _ = remember_gossip_endpoint_addr(node, addr);
    add_passive_peer_entry(node, tidx, addr.id, now_ns);
    return true;
}

fn drain_gossip_conn_streams(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    remote_id: const ib::EndpointId&,
    now_ns:    u64,
) {
    var frame = GossipFrame { .. };
    for sidx in node.streams.len {
        if !node.streams[sidx].active || node.streams[sidx].conn_id != conn_id {
            continue;
        }
        for _ in GOSSIP_MAX_STREAM_DRAIN {
            guard pop_gossip_stream_frame(node, ep, sidx, frame) else { break; }
            dispatch_gossip_frame(node, ep, remote_id, frame, now_ns);
        }
    }
}

fn handle_gossip_stream_readable(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    now_ns:    u64,
) -> bool {
    let cidx = find_gossip_conn_by_id(node, conn_id);
    guard cidx >= 0 else { return false; }
    let remote_id = node.conns[cidx].remote_id;
    guard ingest_gossip_stream_rx(node, ep, conn_id, stream_id) else { return true; }
    let sidx = find_gossip_stream_slot(node, conn_id, stream_id);
    guard sidx >= 0 else { return true; }
    var frame = GossipFrame { .. };
    for _ in GOSSIP_MAX_STREAM_DRAIN {
        guard pop_gossip_stream_frame(node, ep, sidx, frame) else { break; }
        dispatch_gossip_frame(node, ep, remote_id, frame, now_ns);
    }
    return true;
}

fn handle_gossip_conn_closed(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    now_ns:  u64,
) -> bool {
    let cidx = find_gossip_conn_by_id(node, conn_id);
    guard cidx >= 0 else { return false; }
    let remote_id = node.conns[cidx].remote_id;
    node.conns[cidx].connected = false;
    drain_gossip_conn_streams(node, ep, conn_id, remote_id, now_ns);
    node.conns[cidx] = GossipConn { .. };
    cleanup_gossip_conn_streams(node, conn_id);
    guard !has_peer_conn_any_state(node, remote_id) else { return true; }

    clear_peer_tx_queue(node, remote_id);
    for tidx in node.topics.len {
        if node.topics[tidx].active && remove_active_peer(node, tidx, remote_id) {
            remove_passive_peer(node.topics[tidx], remote_id);
            let _ = promote_passive_peer(node, ep, tidx, remote_id, now_ns);
        }
    }
    return true;
}

fn handle_gossip_incoming_conn(
    node: GossipNode&,
    ep:   ie::Endpoint&,
    ev:   const ie::IrohEndpointEvent&,
) -> bool {
    guard ev.alpn[..] == IROH_GOSSIP_ALPN else { return false; }
    let cidx = register_gossip_conn(
        node, ev.conn_id, ev.remote_id, GossipConnRole.InboundConnected,
    );
    if cidx < 0 {
        ie::endpoint_close_conn(ep, ev.conn_id, GOSSIP_ERR_OVERFLOW, "gossip conns full");
        return true;
    }
    let _ = gossip_flush_tx_queue(node, ep);
    return true;
}

// Handles one `ie::IrohEndpointEvent` for `node`, returning `true` when consumed by gossip.
fn gossip_on_endpoint_event(
    node:   GossipNode&,
    ep:     ie::Endpoint&,
    ev:     const ie::IrohEndpointEvent&,
    now_ns: u64,
) -> bool {
    ensure_gossip_node_ready(node, ep);
    if ev.kind == ie::IrohEndpointEventKind.Connected {
        let cidx = find_gossip_conn_by_id(node, ev.conn_id);
        if cidx < 0 && ev.alpn[..] != IROH_GOSSIP_ALPN { return false; }
        let _ = register_gossip_conn(
            node, ev.conn_id, ev.remote_id, GossipConnRole.OutboundConnected,
        );
        let _ = gossip_flush_tx_queue(node, ep);
        return true;
    }
    if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
        return handle_gossip_incoming_conn(node, ep, ev);
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
        return handle_gossip_stream_readable(node, ep, ev.conn_id, ev.stream_id, now_ns);
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReset {
        let cidx = find_gossip_conn_by_id(node, ev.conn_id);
        guard cidx >= 0 else { return false; }
        let sidx = find_gossip_stream_slot(node, ev.conn_id, ev.stream_id);
        if sidx >= 0 { clear_gossip_stream_slot(node, sidx); }
        return true;
    }
    if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed
        || ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        return handle_gossip_conn_closed(node, ep, ev.conn_id, now_ns);
    }
    return false;
}

// Adapter for `ip::router_step_all`: filters non-gossip routes and delegates gossip events.
fn gossip_on_router_event(
    node:      GossipNode&,
    hid:       u32,
    has_route: bool,
    ep:        ie::Endpoint&,
    ev:        const ie::IrohEndpointEvent&,
    now_ns:    u64,
) -> bool {
    if has_route {
        guard hid == IROH_GOSSIP_HANDLER_ID else { return false; }
    }
    return gossip_on_endpoint_event(node, ep, ev, now_ns);
}

// Drives TX queue flush, lazy `IHave` batching, repair timers, failover, and view shuffle.
fn gossip_step(node: GossipNode&, ep: ie::Endpoint&, now_ns: u64) -> i64 {
    ensure_gossip_node_ready(node, ep);
    var work = gossip_flush_tx_queue(node, ep);
    for tidx in node.topics.len {
        guard node.topics[tidx].active else { continue; }
        flush_topic_ihave_queue(node, ep, tidx, now_ns);
        step_topic_missing_timers(node, ep, tidx, now_ns);
        if count_active_peers(node.topics[tidx]) < node.cfg.max_active {
            if promote_passive_peer(node, ep, tidx, node.local_id, now_ns) {
                work += 1;
            }
        }
        step_topic_shuffle(node, ep, tidx, now_ns);
    }
    work += gossip_flush_tx_queue(node, ep);
    return work;
}

// Returns the active HyParView neighbor count for `topic`.
fn gossip_active_peer_count(node: const GossipNode&, topic: const u8[32]&) -> i64 {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 else { return 0; }
    return count_active_peers(node.topics[tidx]);
}

// Returns the passive HyParView backup peer count for `topic`.
fn gossip_passive_peer_count(node: const GossipNode&, topic: const u8[32]&) -> i64 {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 else { return 0; }
    var cnt: i64 = 0;
    for i in node.topics[tidx].passive_peers.len {
        if node.topics[tidx].passive_peers[i].active { cnt += 1; }
    }
    return cnt;
}

// Returns `true` when `peer` is currently in `topic`'s Plumtree eager-push set.
fn gossip_peer_is_eager(
    node:  const GossipNode&,
    topic: const u8[32]&,
    peer:  const ib::EndpointId&,
) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 else { return false; }
    let idx = find_active_peer_idx(node.topics[tidx], peer);
    guard idx >= 0 else { return false; }
    return node.topics[tidx].active_peers[idx].eager;
}

// Returns `true` when `msg_id` is currently recorded in `topic`'s seen-message ring buffer.
fn gossip_has_seen_msg(
    node:   const GossipNode&,
    topic:  const u8[32]&,
    msg_id: const GossipMsgId&,
) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 else { return false; }
    return is_msg_id_in_seen_ring(node.topics[tidx], msg_id);
}
