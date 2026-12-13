// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HyParView + Plumtree node state, arena queues, and view management for `/iroh-gossip/1`.
namespace iroh_protocol;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@main";
import base.endpoint_id;
import endpoint.endpoint;
import .gossip_wire;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

// Router handler registration constant (`iroh-gossip/1`).
const IROH_GOSSIP_HANDLER_ID: u32 = 6;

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
    known_evict_cursor:  i64                       = 0,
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

// ---- Node Initialization, Topic Tables & Peer Directory --------------------

fn clamp_gossip_config(cfg: const GossipConfig&) -> GossipConfig {
    var out = cfg;
    out.max_active = clamp(out.max_active, 1, GOSSIP_ACTIVE_VIEW_CAP);
    out.max_passive = clamp(out.max_passive, 1, GOSSIP_PASSIVE_VIEW_CAP);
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

fn try_set_local_addr(node: GossipNode&, ep: const ie::Endpoint&) {
    let addr = ie::endpoint_addr(ep);
    guard addr.ip_addrs.len > 0 else { return; }
    let a0 .= addr.ip_addrs[0];
    guard a0.port > 0 else { return; }
    if core::format_ip_addr(a0.ip, node.local_ip) {
        node.local_port = a0.port;
        node.has_local_addr = true;
    }
}

// Configures `node` for `ep` using bounded `cfg` and CSPRNG-seeded peer selection state.
fn gossip_node_init(node: GossipNode&, ep: const ie::Endpoint&, cfg: GossipConfig) {
    node.cfg = clamp_gossip_config(cfg);
    node.local_id = ep.local_id;
    node.has_local_addr = false;
    node.local_ip.clear();
    node.local_port = 0;
    try_set_local_addr(node, ep);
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
        try_set_local_addr(node, ep);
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
    for &st, i in node.topics {
        if st.active && core::ct_eq_bytes(st.topic[..], topic[..]) { return i; }
    }
    return -1;
}

fn get_or_create_gossip_topic(node: GossipNode&, topic: const u8[32]&) -> i64 {
    let existing = find_gossip_topic_idx(node, topic);
    if existing >= 0 { return existing; }
    let fresh = GossipTopicState { active: true, topic: topic, .. };
    for &st, i in node.topics {
        if !st.active {
            st = fresh;
            return i;
        }
    }
    guard node.topics.len < GOSSIP_MAX_TOPICS else { return -1; }
    return if node.topics.try_push(fresh) { node.topics.len - 1 } else { -1 };
}

fn find_known_peer_idx(node: const GossipNode&, peer: const ib::EndpointId&) -> i64 {
    for &p, i in node.known_peers {
        if p.active && core::ct_eq_bytes(p.peer.bytes[..], peer.bytes[..]) { return i; }
    }
    return -1;
}

fn evict_known_peer_slot(node: GossipNode&, entry: const GossipPeerAddr&) -> bool {
    guard node.known_peers.len >= GOSSIP_MAX_KNOWN_PEERS && node.known_peers.len > 0 else {
        return false;
    }
    var evict_idx: i64 = -1;
    for i in node.known_peers.len {
        let p_id = node.known_peers[i].peer;
        if find_connected_peer_conn(node, p_id) < 0 {
            evict_idx = i;
            break;
        }
    }
    if evict_idx < 0 {
        evict_idx = node.known_evict_cursor % node.known_peers.len;
        node.known_evict_cursor = (evict_idx + 1) % node.known_peers.len;
    }
    guard evict_idx >= 0 && evict_idx < node.known_peers.len else { return false; }
    node.known_peers[evict_idx] = entry;
    return true;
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
    if idx >= 0 && idx < node.known_peers.len {
        let kp .= node.known_peers[idx];
        kp.has_addr = true;
        kp.port = port;
        return kp.ip.try_set(ip);
    }
    var entry = GossipPeerAddr {
        active: true, peer: peer, has_addr: true, port: port, ..
    };
    guard entry.ip.try_set(ip) else { return false; }
    for &kp in node.known_peers {
        if !kp.active {
            kp = entry;
            return true;
        }
    }
    if node.known_peers.len < GOSSIP_MAX_KNOWN_PEERS {
        return node.known_peers.try_push(entry);
    }
    return evict_known_peer_slot(node, entry);
}

fn remember_gossip_endpoint_addr(node: GossipNode&, addr: const ib::EndpointAddr&) -> bool {
    guard addr.ip_addrs.len > 0 else { return false; }
    let a0 .= addr.ip_addrs[0];
    guard a0.port > 0 else { return false; }
    var ip_s: u8[..64] = [];
    guard core::format_ip_addr(a0.ip, ip_s) else { return false; }
    return remember_gossip_peer_addr(node, addr.id, true, ip_s[..], a0.port);
}

fn lookup_gossip_peer_addr(
    node: const GossipNode&,
    peer: const ib::EndpointId&,
) -> ib::EndpointAddr, bool {
    let idx = find_known_peer_idx(node, peer);
    guard idx >= 0 && idx < node.known_peers.len else {
        return ib::EndpointAddr { .. }, false;
    }
    let kp .= node.known_peers[idx];
    guard kp.has_addr else { return ib::EndpointAddr { .. }, false; }
    let parsed_ip, ok_ip = core::parse_ip_addr(kp.ip[..]);
    guard ok_ip else { return ib::EndpointAddr { .. }, false; }
    var out = ib::EndpointAddr { id: peer, .. };
    guard ib::endpoint_addr_add_ip(out, parsed_ip, kp.port) else {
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
    for &c, i in node.conns {
        if c.active && c.conn_id == conn_id { return i; }
    }
    return -1;
}

fn find_connected_peer_conn(node: const GossipNode&, peer: const ib::EndpointId&) -> i64 {
    for &c, i in node.conns {
        if c.active && c.connected && core::ct_eq_bytes(c.remote_id.bytes[..], peer.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn has_peer_conn_any_state(node: const GossipNode&, peer: const ib::EndpointId&) -> bool {
    for &c in node.conns {
        if c.active && core::ct_eq_bytes(c.remote_id.bytes[..], peer.bytes[..]) { return true; }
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
    if existing >= 0 && existing < node.conns.len {
        let c .= node.conns[existing];
        c.remote_id = peer;
        c.connected = is_conn;
        return existing;
    }
    let entry = GossipConn {
        active:  true, connected: is_conn, is_outbound: is_out,
        conn_id: conn_id, remote_id: peer, ..
    };
    for &c, i in node.conns {
        if !c.active {
            c = entry;
            return i;
        }
    }
    guard node.conns.len < GOSSIP_MAX_CONNS else { return -1; }
    return if node.conns.try_push(entry) { node.conns.len - 1 } else { -1 };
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

fn gossip_arena_write_at(
    arena:    u8[>..]&,
    base:     i64,
    slot_cap: i64,
    off:      i64,
    data:     const u8[:],
) -> bool {
    guard slot_cap > 0 && base >= 0 && off >= 0 && data.len >= 0
        && off <= slot_cap && base <= arena.len else {
        return false;
    }
    let arena_tail = arena[base..];
    guard arena_tail.len >= slot_cap else { return false; }
    let win = arena_tail[..slot_cap];
    let dst_tail = win[off..];
    guard data.len <= dst_tail.len else { return false; }
    let dst = dst_tail[..data.len];
    for i in data.len { dst[i] = data[i]; }
    return true;
}

fn gossip_arena_shift_left(
    arena:    u8[>..]&,
    base:     i64,
    slot_cap: i64,
    rlen:     i64,
    consumed: i64,
) -> bool {
    guard slot_cap > 0 && base >= 0 && consumed > 0 && consumed <= rlen
        && rlen <= slot_cap && base <= arena.len else {
        return false;
    }
    let arena_tail = arena[base..];
    guard rlen <= arena_tail.len else { return false; }
    let win = arena_tail[..rlen];
    let src_tail = win[consumed..];
    let rem = rlen - consumed;
    guard rem >= 0 && rem <= win.len && rem <= src_tail.len else { return false; }
    let dst = win[..rem];
    let src = src_tail[..rem];
    for i in rem { dst[i] = src[i]; }
    return true;
}

fn alloc_gossip_tx_slot(node: GossipNode&, peer: const ib::EndpointId&, wire_len: i64) -> i64 {
    guard node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES && node.next_tx_seq < core::U64_MAX else {
        return -1;
    }
    let slot = GossipTxSlot {
        active: true, peer: peer, tx_seq: node.next_tx_seq, wire_len: wire_len,
    };
    for &s, i in node.tx_queue {
        if !s.active {
            node.next_tx_seq += 1;
            s = slot;
            return i;
        }
    }
    guard node.tx_queue.len < GOSSIP_MAX_TX_QUEUE else { return -1; }
    guard node.tx_queue.try_push(slot) else { return -1; }
    node.next_tx_seq += 1;
    return node.tx_queue.len - 1;
}

fn enqueue_scratch_tx(node: GossipNode&, peer: const ib::EndpointId&, start_off: i64) -> bool {
    let total = node.scratch_tx.len;
    guard start_off >= 0 && start_off < total && total - start_off <= GOSSIP_MAX_FRAME_WIRE else {
        return false;
    }
    let rem_len = total - start_off;
    let idx = alloc_gossip_tx_slot(node, peer, rem_len);
    guard idx >= 0 && idx < GOSSIP_MAX_TX_QUEUE && start_off <= node.scratch_tx.len else {
        return false;
    }
    let tx_tail = node.scratch_tx[start_off..];
    guard rem_len >= 0 && rem_len <= tx_tail.len else { return false; }
    let base = GOSSIP_ARENA_TX_BASE + idx * GOSSIP_MAX_FRAME_WIRE;
    return gossip_arena_write_at(
        node.arena, base, GOSSIP_MAX_FRAME_WIRE, 0, tx_tail[..rem_len],
    );
}

fn has_pending_tx_for_peer(node: const GossipNode&, peer: const ib::EndpointId&) -> bool {
    for &s in node.tx_queue {
        if s.active && core::ct_eq_bytes(s.peer.bytes[..], peer.bytes[..]) { return true; }
    }
    return false;
}

fn ensure_conn_tx_stream(node: GossipNode&, ep: ie::Endpoint&, cidx: i64) -> u64, u64, bool {
    guard cidx >= 0 && cidx < node.conns.len else { return 0, 0, false; }
    let c .= node.conns[cidx];
    guard c.active && c.connected else { return 0, 0, false; }
    let cid = c.conn_id;
    if !c.has_tx_stream {
        let sid, ok_s = ie::endpoint_open_uni_stream(ep, cid);
        guard ok_s else { return 0, 0, false; }
        c.has_tx_stream = true;
        c.tx_stream_id = sid;
    }
    return cid, c.tx_stream_id, true;
}

fn has_free_tx_queue_slot(node: const GossipNode&) -> bool {
    if node.tx_queue.len < GOSSIP_MAX_TX_QUEUE { return true; }
    for &s in node.tx_queue {
        if !s.active { return true; }
    }
    return false;
}

fn handle_partial_gossip_write(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    peer:    const ib::EndpointId&,
    cidx:    i64,
    cid:     u64,
    written: i64,
) -> bool {
    let ok_rem = enqueue_scratch_tx(node, peer, written);
    node.scratch_tx.clear();
    if !ok_rem {
        if cidx >= 0 && cidx < node.conns.len {
            node.conns[cidx].has_tx_stream = false;
        }
        ie::endpoint_close_conn(ep, cid, GOSSIP_ERR_OVERFLOW, "gossip tx desync");
    }
    return ok_rem;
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
    if !has_pending_tx_for_peer(node, peer) && has_free_tx_queue_slot(node) {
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
                return handle_partial_gossip_write(node, ep, peer, cidx, cid, written);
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

fn commit_tx_slot_progress(
    node:    GossipNode&,
    idx:     i64,
    base:    i64,
    wlen:    i64,
    written: i64,
) -> bool {
    guard idx >= 0 && idx < node.tx_queue.len else { return false; }
    if written >= wlen {
        node.tx_queue[idx] = GossipTxSlot { .. };
        return true;
    }
    let _ = gossip_arena_shift_left(node.arena, base, GOSSIP_MAX_FRAME_WIRE, wlen, written);
    node.tx_queue[idx].wire_len = wlen - written;
    return false;
}

fn open_tx_slot_stream(node: GossipNode&, ep: ie::Endpoint&, idx: i64) -> u64, u64, i64, i64, bool {
    guard idx >= 0 && idx < node.tx_queue.len && idx < GOSSIP_MAX_TX_QUEUE else { return 0, 0, 0, 0, false; }
    let peer = node.tx_queue[idx].peer;
    let wlen = node.tx_queue[idx].wire_len;
    guard wlen > 0 && wlen <= GOSSIP_MAX_FRAME_WIRE && !has_earlier_tx_for_peer(node, idx, peer) else {
        return 0, 0, 0, 0, false;
    }
    let base = GOSSIP_ARENA_TX_BASE + idx * GOSSIP_MAX_FRAME_WIRE;
    guard base >= 0 && base <= node.arena.len - GOSSIP_MAX_FRAME_WIRE else { return 0, 0, 0, 0, false; }
    let cid, sid, ok_st = ensure_conn_tx_stream(node, ep, find_connected_peer_conn(node, peer));
    return cid, sid, base, wlen, ok_st;
}

fn flush_single_tx_slot(node: GossipNode&, ep: ie::Endpoint&, idx: i64) -> bool {
    let cid, sid, base, wlen, ok_st = open_tx_slot_stream(node, ep, idx);
    guard ok_st && wlen > 0 && wlen <= GOSSIP_MAX_FRAME_WIRE else { return false; }
    guard base >= 0 && base <= node.arena.len - GOSSIP_MAX_FRAME_WIRE else { return false; }
    let win = node.arena[base..base + GOSSIP_MAX_FRAME_WIRE];
    let written, ok_w = ie::endpoint_stream_write(ep, cid, sid, win[..wlen], false);
    guard ok_w && written > 0 else { return false; }
    return commit_tx_slot_progress(node, idx, base, wlen, written);
}

fn pick_next_tx_slot(node: const GossipNode&, skipped: const bool[:]) -> i64 {
    guard skipped.len >= node.tx_queue.len else { return -1; }
    var best: i64 = -1;
    var best_seq = core::U64_MAX;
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
        if idx < 0 || idx >= GOSSIP_MAX_TX_QUEUE { break; }
        if flush_single_tx_slot(node, ep, idx) {
            flushed += 1;
        } else {
            skipped[idx] = true;
        }
    }
    return flushed;
}

fn clear_peer_tx_queue(node: GossipNode&, peer: const ib::EndpointId&) {
    for &s in node.tx_queue {
        if s.active && core::ct_eq_bytes(s.peer.bytes[..], peer.bytes[..]) {
            s = GossipTxSlot { .. };
        }
    }
}

// ---- Bounded QUIC Stream RX Reassembly -------------------------------------

fn find_gossip_stream_slot(node: const GossipNode&, conn_id: u64, stream_id: u64) -> i64 {
    for &s, i in node.streams {
        if s.active && s.conn_id == conn_id && s.stream_id == stream_id { return i; }
    }
    return -1;
}

fn alloc_gossip_stream_slot(node: GossipNode&, conn_id: u64, stream_id: u64) -> i64 {
    guard node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else { return -1; }
    let existing = find_gossip_stream_slot(node, conn_id, stream_id);
    if existing >= 0 { return existing; }
    let entry = GossipStreamRxSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
    for &s, i in node.streams {
        if !s.active {
            s = entry;
            return i;
        }
    }
    guard node.streams.len < GOSSIP_MAX_STREAMS else { return -1; }
    return if node.streams.try_push(entry) { node.streams.len - 1 } else { -1 };
}

fn clear_gossip_stream_slot(node: GossipNode&, sidx: i64) {
    guard sidx >= 0 && sidx < node.streams.len && sidx < GOSSIP_MAX_STREAMS else { return; }
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    let rlen = node.streams[sidx].rx_len;
    if rlen > 0 && rlen <= GOSSIP_MAX_STREAM_RX && base >= 0 && base <= node.arena.len {
        let tail = node.arena[base..];
        if rlen <= tail.len { core::secure_zeroize_slice(tail[..rlen]); }
    }
    node.streams[sidx] = GossipStreamRxSlot { .. };
}

fn cleanup_gossip_conn_streams(node: GossipNode&, conn_id: u64) {
    for i in node.streams.len {
        guard i < node.streams.len else { break; }
        let s .= node.streams[i];
        if s.active && s.conn_id == conn_id { clear_gossip_stream_slot(node, i); }
    }
}

fn consume_gossip_stream_prefix(node: GossipNode&, sidx: i64, consumed: i64) {
    guard sidx >= 0 && sidx < node.streams.len && sidx < GOSSIP_MAX_STREAMS else { return; }
    let slot .= node.streams[sidx];
    let rlen = slot.rx_len;
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    if gossip_arena_shift_left(node.arena, base, GOSSIP_MAX_STREAM_RX, rlen, consumed) {
        slot.rx_len = rlen - consumed;
    }
}

fn reject_gossip_stream_slot(
    node: GossipNode&, ep: ie::Endpoint&, sidx: i64, cid: u64, code: u64, reason: const u8[:],
) {
    node.rejected_frames += 1;
    clear_gossip_stream_slot(node, sidx);
    ie::endpoint_close_conn(ep, cid, code, reason);
}

fn copy_gossip_arena_tail(arena: u8[>..]&, dst_off: i64, old_len: i64, n: i64) -> bool {
    if n == 0 { return true; }
    guard dst_off >= 0 && n > 0 && old_len >= 0 && dst_off <= old_len - n
        && old_len <= arena.len && dst_off <= arena.len else { return false; }
    let src_tail = arena[old_len..];
    guard n <= src_tail.len else { return false; }
    let dst_tail = arena[dst_off..];
    guard n <= dst_tail.len else { return false; }
    let src = src_tail[..n];
    let dst = dst_tail[..n];
    for i in n { dst[i] = src[i]; }
    return true;
}

fn verify_stream_rx_header(
    node: GossipNode&, ep: ie::Endpoint&, sidx: i64, cid: u64, base: i64, new_len: i64,
) -> bool {
    if new_len < 4 { return true; }
    guard base >= 0 && base <= node.arena.len else { return false; }
    let rx_tail = node.arena[base..];
    guard new_len <= rx_tail.len else { return false; }
    let _, ok_len = peek_gossip_body_len(rx_tail[..new_len]);
    guard ok_len else {
        reject_gossip_stream_slot(node, ep, sidx, cid, GOSSIP_ERR_BAD_FRAME, "gossip bad frame len");
        return false;
    }
    return true;
}

fn scrub_arena_to_len(arena: u8[>..]&, old_len: i64) {
    if old_len >= 0 && arena.len > old_len { arena.resize(old_len); }
}

fn check_stream_rx_room(
    node: GossipNode&, ep: ie::Endpoint&, sidx: i64, old_len: i64, n: i64,
) -> i64, u64, bool {
    guard sidx >= 0 && sidx < node.streams.len && sidx < GOSSIP_MAX_STREAMS && old_len >= 0 && n >= 0 else {
        return 0, 0, false;
    }
    let slot .= node.streams[sidx];
    let cid = slot.conn_id;
    let rlen = slot.rx_len;
    if rlen < 0 || n > GOSSIP_MAX_STREAM_RX - rlen {
        reject_gossip_stream_slot(node, ep, sidx, cid, GOSSIP_ERR_OVERFLOW, "gossip stream overflow");
        return 0, 0, false;
    }
    return rlen, cid, true;
}

fn commit_stream_rx_tail(
    node: GossipNode&, ep: ie::Endpoint&, sidx: i64, old_len: i64, n: i64, fin: bool,
) -> bool {
    let rlen, cid, ok_room = check_stream_rx_room(node, ep, sidx, old_len, n);
    guard ok_room && sidx < node.streams.len else {
        scrub_arena_to_len(node.arena, old_len);
        return false;
    }
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    let ok_copy = base >= 0 && base <= old_len - GOSSIP_MAX_STREAM_RX &&
        copy_gossip_arena_tail(node.arena, base + rlen, old_len, n);
    scrub_arena_to_len(node.arena, old_len);
    guard ok_copy else { return false; }
    let slot .= node.streams[sidx];
    let new_len = rlen + n;
    slot.rx_len = new_len;
    if fin { slot.fin_seen = true; }
    return verify_stream_rx_header(node, ep, sidx, cid, base, new_len);
}

fn ingest_gossip_stream_rx(node: GossipNode&, ep: ie::Endpoint&, conn_id: u64, stream_id: u64) -> bool {
    let had_slot = find_gossip_stream_slot(node, conn_id, stream_id) >= 0;
    let sidx = alloc_gossip_stream_slot(node, conn_id, stream_id);
    if sidx < 0 { node.rejected_frames += 1; return false; }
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

fn handle_short_stream_rx(
    node: GossipNode&, ep: ie::Endpoint&, sidx: i64, cid: u64, rlen: i64, fin: bool,
) {
    if !fin { return; }
    if rlen > 0 { reject_gossip_stream_slot(node, ep, sidx, cid, GOSSIP_ERR_BAD_FRAME, "gossip truncated frame"); }
    else { clear_gossip_stream_slot(node, sidx); }
}

fn prepare_gossip_stream_slice(
    node: GossipNode&, ep: ie::Endpoint&, sidx: i64, cid: u64, rlen: i64, fin: bool,
) -> const u8[:], bool {
    if rlen < 4 {
        handle_short_stream_rx(node, ep, sidx, cid, rlen, fin);
        return node.arena[..0], false;
    }
    let base = GOSSIP_ARENA_RX_BASE + sidx * GOSSIP_MAX_STREAM_RX;
    guard rlen <= GOSSIP_MAX_STREAM_RX && base >= 0 && base <= node.arena.len else { return node.arena[..0], false; }
    let tail = node.arena[base..];
    guard rlen <= tail.len else { return node.arena[..0], false; }
    let rbuf = tail[..rlen];
    let blen, ok_b = peek_gossip_body_len(rbuf);
    if !ok_b || (rlen < 4 + blen && fin) {
        reject_gossip_stream_slot(node, ep, sidx, cid, GOSSIP_ERR_BAD_FRAME, "gossip invalid frame");
        return node.arena[..0], false;
    }
    guard rlen >= 4 + blen else { return node.arena[..0], false; }
    return rbuf, true;
}

fn pop_gossip_stream_frame(node: GossipNode&, ep: ie::Endpoint&, sidx: i64, out_frame: GossipFrame&) -> bool {
    guard sidx >= 0 && sidx < node.streams.len && sidx < GOSSIP_MAX_STREAMS else { return false; }
    let slot .= node.streams[sidx];
    guard slot.active else { return false; }
    let cid = slot.conn_id;
    let rbuf, ok_buf = prepare_gossip_stream_slice(node, ep, sidx, cid, slot.rx_len, slot.fin_seen);
    guard ok_buf else { return false; }
    var idx: i64 = 0;
    if !decode_gossip_frame_cursor(rbuf, idx, out_frame) {
        out_frame = GossipFrame { .. };
        reject_gossip_stream_slot(node, ep, sidx, cid, GOSSIP_ERR_BAD_FRAME, "gossip decode failed");
        return false;
    }
    consume_gossip_stream_prefix(node, sidx, idx);
    if sidx < node.streams.len {
        let post .= node.streams[sidx];
        if post.rx_len == 0 && post.fin_seen { clear_gossip_stream_slot(node, sidx); }
    }
    return true;
}

// ---- Message Repair Cache & FIFO Delivery Queue ----------------------------

fn find_cached_msg_idx(node: const GossipNode&, msg_id: const GossipMsgId&) -> i64 {
    for &c, i in node.cache {
        if c.active && core::ct_eq_bytes(c.msg_id.bytes[..], msg_id.bytes[..]) { return i; }
    }
    return -1;
}

fn alloc_or_evict_cache_slot(node: GossipNode&) -> i64 {
    for &c, i in node.cache { if !c.active { return i; } }
    if node.cache.len < GOSSIP_MSG_CACHE_CAP && node.cache.try_push(GossipCachedSlot { .. }) {
        return node.cache.len - 1;
    }
    let slot = node.cache_head % GOSSIP_MSG_CACHE_CAP;
    node.cache_head = (node.cache_head + 1) % GOSSIP_MSG_CACHE_CAP;
    return slot;
}

fn gossip_store_cached_msg(node: GossipNode&, msg_id: const GossipMsgId&, ev: const GossipEventPayload&, now_ns: u64) {
    guard ev.payload.len <= GOSSIP_MAX_PAYLOAD && node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else { return; }
    if find_cached_msg_idx(node, msg_id) >= 0 { return; }
    let slot = alloc_or_evict_cache_slot(node);
    guard slot >= 0 && slot < node.cache.len && slot < GOSSIP_MSG_CACHE_CAP else { return; }
    node.cache[slot] = GossipCachedSlot {
        active: true, msg_id: msg_id, topic: ev.topic, sender: ev.sender,
        seq:    ev.seq, scope_sig: ev.scope_sig, payload_len: ev.payload.len, cached_ns: now_ns,
    };
    let base = GOSSIP_ARENA_CACHE_BASE + slot * GOSSIP_MAX_PAYLOAD;
    let _ = gossip_arena_write_at(node.arena, base, GOSSIP_MAX_PAYLOAD, 0, ev.payload[..]);
}

fn gossip_lookup_cached_msg(node: const GossipNode&, msg_id: const GossipMsgId&, out_ev: GossipEventPayload&) -> bool {
    let slot = find_cached_msg_idx(node, msg_id);
    guard slot >= 0 && slot < node.cache.len && slot < GOSSIP_MSG_CACHE_CAP else { return false; }
    let c .= node.cache[slot];
    let base = GOSSIP_ARENA_CACHE_BASE + slot * GOSSIP_MAX_PAYLOAD;
    let plen = c.payload_len;
    guard plen >= 0 && plen <= GOSSIP_MAX_PAYLOAD && base >= 0 && base <= node.arena.len else { return false; }
    let tail = node.arena[base..];
    guard plen <= tail.len else { return false; }
    out_ev = GossipEventPayload { topic: c.topic, sender: c.sender, seq: c.seq, scope_sig: c.scope_sig, .. };
    return out_ev.payload.try_set(tail[..plen]);
}

fn alloc_gossip_delivered_slot(node: GossipNode&) -> i64 {
    for &d, i in node.delivered { if !d.active { return i; } }
    if node.delivered.len < GOSSIP_MAX_DELIVERED && node.delivered.try_push(GossipDeliveredMeta { .. }) {
        return node.delivered.len - 1;
    }
    return -1;
}

fn enqueue_gossip_delivery(
    node: GossipNode&, via_peer: const ib::EndpointId&, msg_id: const GossipMsgId&, ev: const GossipEventPayload&,
) -> bool {
    guard ev.payload.len <= GOSSIP_MAX_PAYLOAD && node.arena.len >= GOSSIP_ARENA_TOTAL_BYTES else { return false; }
    let slot = alloc_gossip_delivered_slot(node);
    guard slot >= 0 && slot < node.delivered.len && slot < GOSSIP_MAX_DELIVERED else { return false; }
    let ord = node.next_delivery_order;
    node.next_delivery_order = core::add_sat_u64(ord, 1);
    node.delivered[slot] = GossipDeliveredMeta {
        active:    true, topic: ev.topic, sender: ev.sender, seq: ev.seq,
        scope_sig: ev.scope_sig, msg_id: msg_id, via_peer: via_peer, payload_len: ev.payload.len, order: ord,
    };
    let base = GOSSIP_ARENA_DELIV_BASE + slot * GOSSIP_MAX_PAYLOAD;
    return gossip_arena_write_at(node.arena, base, GOSSIP_MAX_PAYLOAD, 0, ev.payload[..]);
}

// Polls the oldest verified incoming gossip event into `out_ev`, returning `false` if empty.
fn gossip_poll_delivered(node: GossipNode&, out_ev: GossipDeliveredEvent&) -> bool {
    out_ev = GossipDeliveredEvent { .. };
    var best_idx: i64 = -1;
    var best_ord = core::U64_MAX;
    for i in node.delivered.len {
        let d .= node.delivered[i];
        if d.active && (best_idx < 0 || d.order < best_ord) {
            best_idx = i;
            best_ord = d.order;
        }
    }
    guard best_idx >= 0 && best_idx < node.delivered.len
        && best_idx < GOSSIP_MAX_DELIVERED else {
        return false;
    }
    let d .= node.delivered[best_idx];
    let base = GOSSIP_ARENA_DELIV_BASE + best_idx * GOSSIP_MAX_PAYLOAD;
    let plen = d.payload_len;
    guard plen >= 0 && plen <= GOSSIP_MAX_PAYLOAD && base >= 0 && base <= node.arena.len else {
        d = GossipDeliveredMeta { .. };
        return false;
    }
    let tail = node.arena[base..];
    guard plen <= tail.len else { d = GossipDeliveredMeta { .. }; return false; }
    out_ev = GossipDeliveredEvent {
        topic: d.topic, via_peer: d.via_peer, msg_id: d.msg_id,
        event: GossipEventPayload {
            topic: d.topic, sender: d.sender, seq: d.seq, scope_sig: d.scope_sig, ..
        },
    };
    let ok_p = out_ev.event.payload.try_set(tail[..plen]);
    d = GossipDeliveredMeta { .. };
    if !ok_p { out_ev = GossipDeliveredEvent { .. }; }
    return ok_p;
}

// ---- Bounded Seen-Message Ring Buffer & Replay Protection ------------------

fn find_sender_seq_slot(st: const GossipTopicState&, sender: const ib::EndpointId&) -> i64 {
    for &s, i in st.sender_seqs {
        if s.active && core::ct_eq_bytes(s.sender.bytes[..], sender.bytes[..]) { return i; }
    }
    return -1;
}

fn alloc_sender_seq_slot(st: GossipTopicState&, sender: const ib::EndpointId&, now_ns: u64) -> i64 {
    let existing = find_sender_seq_slot(st, sender);
    if existing >= 0 { return existing; }
    var oldest_idx: i64 = 0;
    var oldest_ns = core::U64_MAX;
    let fresh = GossipSenderSeq { active: true, sender: sender, last_seen_ns: now_ns, .. };
    for &s, i in st.sender_seqs {
        if !s.active {
            s = fresh;
            return i;
        }
        if i == 0 || s.last_seen_ns < oldest_ns {
            oldest_idx = i;
            oldest_ns = s.last_seen_ns;
        }
    }
    if st.sender_seqs.len < GOSSIP_SENDER_SEQ_CAP && st.sender_seqs.try_push(fresh) {
        return st.sender_seqs.len - 1;
    }
    guard oldest_idx >= 0 && oldest_idx < st.sender_seqs.len else { return -1; }
    st.sender_seqs[oldest_idx] = fresh;
    return oldest_idx;
}

fn is_msg_id_in_seen_ring(st: const GossipTopicState&, msg_id: const GossipMsgId&) -> bool {
    for &s in st.seen_ring {
        if s.active && core::ct_eq_bytes(s.msg_id.bytes[..], msg_id.bytes[..]) { return true; }
    }
    return false;
}

fn is_sender_seq_in_seen_ring(
    st: const GossipTopicState&, sender: const ib::EndpointId&, seq: u64,
) -> bool {
    for &s in st.seen_ring {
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
    guard sidx >= 0 && sidx < st.sender_seqs.len else { return false; }
    return seq <= st.sender_seqs[sidx].evicted_floor_seq;
}

fn evict_seen_ring_slot(st: GossipTopicState&, slot: i64, entry: const GossipSeenEntry&) {
    guard slot >= 0 && slot < st.seen_ring.len else { return; }
    let old .= st.seen_ring[slot];
    if old.active {
        let ev_idx = find_sender_seq_slot(st, old.sender);
        if ev_idx >= 0 && ev_idx < st.sender_seqs.len {
            let seq_slot .= st.sender_seqs[ev_idx];
            if old.seq > seq_slot.evicted_floor_seq {
                seq_slot.evicted_floor_seq = old.seq;
            }
        }
    }
    st.seen_ring[slot] = entry;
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
        evict_seen_ring_slot(st, slot, entry);
    }
    let sidx = alloc_sender_seq_slot(st, sender, now_ns);
    if sidx >= 0 && sidx < st.sender_seqs.len {
        let seq_slot .= st.sender_seqs[sidx];
        if seq > seq_slot.highest_seq {
            seq_slot.highest_seq = seq;
        }
        seq_slot.last_seen_ns = now_ns;
    }
}

// ---- HyParView Active & Passive View Management ----------------------------

fn find_active_peer_idx(st: const GossipTopicState&, peer: const ib::EndpointId&) -> i64 {
    for &p, i in st.active_peers {
        if p.active && core::ct_eq_bytes(p.peer.bytes[..], peer.bytes[..]) { return i; }
    }
    return -1;
}

fn count_active_peers(st: const GossipTopicState&) -> i64 {
    var cnt: i64 = 0;
    for &p in st.active_peers {
        if p.active { cnt += 1; }
    }
    return cnt;
}

fn find_passive_peer_idx(st: const GossipTopicState&, peer: const ib::EndpointId&) -> i64 {
    for &p, i in st.passive_peers {
        if p.active && core::ct_eq_bytes(p.peer.bytes[..], peer.bytes[..]) { return i; }
    }
    return -1;
}

fn remove_passive_peer(st: GossipTopicState&, peer: const ib::EndpointId&) {
    let idx = find_passive_peer_idx(st, peer);
    if idx >= 0 && idx < st.passive_peers.len {
        st.passive_peers[idx] = GossipPassivePeer { .. };
    }
}

fn make_passive_peer_entry(
    node:   const GossipNode&,
    peer:   const ib::EndpointId&,
    now_ns: u64,
) -> GossipPassivePeer {
    var entry = GossipPassivePeer { active: true, peer: peer, last_seen_ns: now_ns, .. };
    let kidx = find_known_peer_idx(node, peer);
    if kidx >= 0 && kidx < node.known_peers.len {
        let kp .= node.known_peers[kidx];
        if kp.has_addr {
            entry.has_addr = true;
            entry.port = kp.port;
            let _ = entry.ip.try_set(kp.ip[..]);
        }
    }
    return entry;
}

fn add_passive_peer_entry(
    node:   GossipNode&,
    tidx:   i64,
    peer:   const ib::EndpointId&,
    now_ns: u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return; }
    guard find_active_peer_idx(node.topics[tidx], peer) < 0 else { return; }
    let entry = make_passive_peer_entry(node, peer, now_ns);
    let st .= node.topics[tidx];
    let existing = find_passive_peer_idx(st, peer);
    if existing >= 0 && existing < st.passive_peers.len {
        st.passive_peers[existing] = entry;
        return;
    }
    for &pp in st.passive_peers {
        if !pp.active {
            pp = entry;
            return;
        }
    }
    if st.passive_peers.len < node.cfg.max_passive {
        let _ = st.passive_peers.try_push(entry);
        return;
    }
    let drop_i = gossip_rand_idx(node, st.passive_peers.len);
    if drop_i >= 0 && drop_i < st.passive_peers.len {
        st.passive_peers[drop_i] = entry;
    }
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
    let r = gossip_rand_idx(node, cands.len);
    guard r >= 0 && r < cands.len else { return -1; }
    return cands[r];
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
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    let idx = pick_random_active_idx(node, node.topics[tidx], exclude_peer);
    guard tidx < node.topics.len else { return false; }
    let st .= node.topics[tidx];
    guard idx >= 0 && idx < st.active_peers.len else { return false; }
    let evicted = st.active_peers[idx].peer;
    let topic = st.topic;
    st.active_peers[idx] = GossipActivePeer { .. };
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
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    guard !core::ct_eq_bytes(peer.bytes[..], node.local_id.bytes[..]) else { return false; }
    let st0 .= node.topics[tidx];
    if find_active_peer_idx(st0, peer) >= 0 { return true; }
    remove_passive_peer(st0, peer);

    if count_active_peers(st0) >= node.cfg.max_active {
        guard evict_random_active_peer(node, ep, tidx, peer, now_ns) else { return false; }
    }
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    let st .= node.topics[tidx];
    let entry = GossipActivePeer { active: true, peer: peer, eager: true };
    for &ap in st.active_peers {
        if !ap.active { ap = entry; return true; }
    }
    guard st.active_peers.len < GOSSIP_ACTIVE_VIEW_CAP else { return false; }
    return st.active_peers.try_push(entry);
}

fn clear_topic_peer_queues(st: GossipTopicState&, peer: const ib::EndpointId&) {
    for &q in st.ihave_queue {
        if q.active && core::ct_eq_bytes(q.peer.bytes[..], peer.bytes[..]) {
            q = GossipPendingIHave { .. };
        }
    }
}

fn remove_active_peer(node: GossipNode&, tidx: i64, peer: const ib::EndpointId&) -> bool {
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    let st .= node.topics[tidx];
    let idx = find_active_peer_idx(st, peer);
    guard idx >= 0 && idx < st.active_peers.len else { return false; }
    st.active_peers[idx] = GossipActivePeer { .. };
    clear_topic_peer_queues(st, peer);
    return true;
}

fn pick_rand_from_idx_bucket(node: GossipNode&, bucket: const i64[..16]&) -> i64 {
    guard bucket.len > 0 else { return -1; }
    let r = gossip_rand_idx(node, bucket.len);
    guard r >= 0 && r < bucket.len else { return -1; }
    return bucket[r];
}

fn pick_passive_candidate_idx(node: GossipNode&, tidx: i64, exclude_peer: const ib::EndpointId&) -> i64 {
    guard tidx >= 0 && tidx < node.topics.len else { return -1; }
    let st .= node.topics[tidx];
    var dialable: i64[..16] = [];
    var fallback: i64[..16] = [];
    for &p, i in st.passive_peers {
        guard p.active && !core::ct_eq_bytes(p.peer.bytes[..], exclude_peer.bytes[..]) else { continue; }
        if p.has_addr || find_connected_peer_conn(node, p.peer) >= 0 { let _ = dialable.try_push(i); }
        else { let _ = fallback.try_push(i); }
    }
    let d_pick = pick_rand_from_idx_bucket(node, dialable);
    if d_pick >= 0 { return d_pick; }
    return pick_rand_from_idx_bucket(node, fallback);
}

fn take_promoted_passive_cand(node: GossipNode&, tidx: i64, pidx: i64) -> GossipPassivePeer, bool {
    guard tidx >= 0 && tidx < node.topics.len else { return GossipPassivePeer { .. }, false; }
    let st .= node.topics[tidx];
    guard pidx >= 0 && pidx < st.passive_peers.len else { return GossipPassivePeer { .. }, false; }
    let cand_ref .= st.passive_peers[pidx];
    let cand = cand_ref;
    cand_ref = GossipPassivePeer { .. };
    if cand.has_addr && find_known_peer_idx(node, cand.peer) < 0 {
        let _ = remember_gossip_peer_addr(node, cand.peer, true, cand.ip[..], cand.port);
    }
    return cand, true;
}

fn promote_passive_peer(
    node: GossipNode&, ep: ie::Endpoint&, tidx: i64, exclude_peer: const ib::EndpointId&, now_ns: u64,
) -> bool {
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    let topic = node.topics[tidx].topic;
    guard count_active_peers(node.topics[tidx]) < node.cfg.max_active else { return false; }
    let pidx = pick_passive_candidate_idx(node, tidx, exclude_peer);
    let cand, ok_cand = take_promoted_passive_cand(node, tidx, pidx);
    guard ok_cand && tidx < node.topics.len else { return false; }
    let prio = if count_active_peers(node.topics[tidx]) == 0 { NeighborPriority.High } else { NeighborPriority.Low };
    guard add_active_peer(node, ep, tidx, cand.peer, now_ns) else { return false; }
    var frame = GossipFrame {
        kind: GossipFrameKind.Neighbor, topic: topic, sender: node.local_id, priority: prio, ..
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
    guard idx >= 0 && idx < st.active_peers.len else { return false; }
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
    guard tidx >= 0 && tidx < node.topics.len else { return; }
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
    for &c in entry.candidates {
        if core::ct_eq_bytes(c.bytes[..], peer.bytes[..]) { return; }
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
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    for &m in st.missing {
        if m.active && core::ct_eq_bytes(m.msg_id.bytes[..], msg_id.bytes[..]) {
            add_missing_candidate(m, peer);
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
    for &m in st.missing {
        if !m.active { m = entry; return; }
    }
    if st.missing.len < GOSSIP_MISSING_CAP { let _ = st.missing.try_push(entry); }
}

fn remove_missing_msg(st: GossipTopicState&, msg_id: const GossipMsgId&) {
    for &m in st.missing {
        if m.active && core::ct_eq_bytes(m.msg_id.bytes[..], msg_id.bytes[..]) {
            m = GossipMissingEntry { .. };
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
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    var frame = GossipFrame {
        kind: GossipFrameKind.IHave, topic: st.topic, sender: node.local_id, ..
    };
    for &item in st.ihave_queue {
        if item.active && core::ct_eq_bytes(item.peer.bytes[..], target.bytes[..]) {
            if frame.msg_ids.try_push(item.msg_id) {
                item = GossipPendingIHave { .. };
            }
            if frame.msg_ids.len >= GOSSIP_MAX_MSG_IDS { break; }
        }
    }
    if frame.msg_ids.len > 0 {
        let _ = gossip_send_frame_to_peer(node, ep, target, frame, now_ns);
    }
}

fn next_pending_ihave_target(node: const GossipNode&, tidx: i64) -> ib::EndpointId, bool {
    guard tidx >= 0 && tidx < node.topics.len else { return ib::EndpointId { .. }, false; }
    for &item in node.topics[tidx].ihave_queue {
        if item.active { return item.peer, true; }
    }
    return ib::EndpointId { .. }, false;
}

fn flush_topic_ihave_queue(node: GossipNode&, ep: ie::Endpoint&, tidx: i64, now_ns: u64) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let flush_at = node.topics[tidx].ihave_flush_ns;
    guard flush_at > 0 && now_ns >= flush_at else { return; }
    for _ in GOSSIP_IHAVE_QUEUE_CAP {
        let target, found = next_pending_ihave_target(node, tidx);
        if !found { break; }
        flush_topic_ihave_for_peer(node, ep, tidx, target, now_ns);
    }
    if tidx < node.topics.len { node.topics[tidx].ihave_flush_ns = 0; }
}

fn pop_missing_candidate(entry: GossipMissingEntry&) -> ib::EndpointId, bool {
    guard entry.candidates.len > 0 else { return ib::EndpointId { .. }, false; }
    let first = entry.candidates[0];
    let rem = entry.candidates.len - 1;
    for i in rem { entry.candidates[i] = entry.candidates[i + 1]; }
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
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    guard midx >= 0 && midx < st.missing.len else { return; }
    let topic = st.topic;
    let m .= st.missing[midx];
    let msg_id = m.msg_id;
    let cand, ok = pop_missing_candidate(m);
    if !ok { m = GossipMissingEntry { .. }; return; }
    let _ = set_active_peer_eager(st, cand, true);
    let graft_f = GossipFrame { kind: GossipFrameKind.Graft, topic: topic, sender: node.local_id, .. };
    let _ = gossip_send_frame_to_peer(node, ep, cand, graft_f, now_ns);

    var iwant_f = GossipFrame { kind: GossipFrameKind.IWant, topic: topic, sender: node.local_id, .. };
    if iwant_f.msg_ids.try_push(msg_id) {
        let _ = gossip_send_frame_to_peer(node, ep, cand, iwant_f, now_ns);
    }
    guard tidx < node.topics.len else { return; }
    let st2 .= node.topics[tidx];
    guard midx < st2.missing.len else { return; }
    let m2 .= st2.missing[midx];
    if m2.candidates.len > 0 {
        m2.deadline_ns = core::add_sat_u64(now_ns, node.cfg.ihave_timeout_ns);
    } else {
        st2.missing[midx] = GossipMissingEntry { .. };
    }
}

fn step_topic_missing_timers(node: GossipNode&, ep: ie::Endpoint&, tidx: i64, now_ns: u64) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let n = node.topics[tidx].missing.len;
    for i in n {
        guard tidx < node.topics.len else { break; }
        let st .= node.topics[tidx];
        guard i < st.missing.len else { break; }
        let m .= st.missing[i];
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
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    let frame = GossipFrame {
        kind: GossipFrameKind.GossipMsg, topic: ev.topic, sender: node.local_id, event: ev, ..
    };
    let peers = st.active_peers;
    for &p in peers {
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
