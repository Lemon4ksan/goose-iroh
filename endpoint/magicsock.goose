// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Autonomous MagicSock coordinator driving QAD, n0 NAT traversal, candidate bounds,
// RFC 9000 PATH_CHALLENGE direct UDP upgrades, and hysteresis/fallback over `Endpoint`.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import lookup.attrs;
import lookup.pkarr;
import .relay_route;
import .endpoint;
import .multiplexer;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";

namespace core = wing_core;
namespace ib = iroh_base;
namespace il = iroh_lookup;

// Bounded MagicSock capacities and protocol pacing defaults
// (RFC 9000 §8.2 path validation, draft-ietf-quic-address-discovery-00,
// draft-seemann-quic-nat-traversal-02).
const MAGICSOCK_MAX_PEERS:           i64 = 32;         // Bounded peer table
const MAGICSOCK_MAX_CANDIDATES:      i64 = 8;          // Max remote UDP candidates per peer
const MAGICSOCK_MAX_LOCAL_ADDRS:     i64 = 8;          // Max local/QAD addresses per node
const MAGICSOCK_MAX_EVENTS:          i64 = 64;         // Bounded outbound event ring size
const MAGICSOCK_POLL_BATCH_MAX:      i64 = 64;         // Max endpoint events drained per step
const MAGICSOCK_DEFAULT_OBS_NS:      u64 = 250000000;  // 250ms QAD OBSERVED_ADDRESS period
const MAGICSOCK_DEFAULT_ADD_NS:      u64 = 500000000;  // 500ms ADD_ADDRESS announce period
const MAGICSOCK_DEFAULT_PROBE_NS:    u64 = 100000000;  // 100ms REACH_OUT + PATH_CHALLENGE pace
const MAGICSOCK_DEFAULT_STALE_NS:    u64 = 3000000000; // 3s direct UDP staleness timeout
const MAGICSOCK_DEFAULT_HYST_NS:     u64 = 400000000;  // 400ms minimum path-switch dwell
const MAGICSOCK_DEFAULT_COOLDOWN_NS: u64 = 1000000000; // 1s failed-candidate cooldown
const MAGICSOCK_MAX_PROBE_ATTEMPTS:  u32 = 3;          // Probes before candidate cooldown

// Active transport path state for a tracked MagicSock peer.
enum MagicPathKind {
    Unknown,
    Relay,
    Probing,
    DirectUdp,
}

// One bounded remote UDP candidate address learned via EndpointAddr, ADD_ADDRESS, or REACH_OUT.
struct MagicCandidate {
    active:            bool     = false,
    seq:               u64      = 0,
    ip_str:            u8[..64] = [],
    port:              u16      = 0,
    validated:         bool     = false,
    probe_attempts:    u32      = 0,
    fail_count:        u32      = 0,
    last_probe_ns:     u64      = 0,
    last_seen_ns:      u64      = 0,
    cooldown_until_ns: u64      = 0,
}

// Local or QAD-observed UDP address advertised to peers via n0 ADD_ADDRESS / REACH_OUT.
struct MagicLocalAddr {
    active:    bool     = false,
    withdrawn: bool     = false,
    seq:       u64      = 0,
    ip_str:    u8[..64] = [],
    port:      u16      = 0,
    from_qad:  bool     = false,
}

// Timing, probe-bound, and hysteresis tuning for `MagicSockState`.
struct MagicSockConfig {
    obs_interval_ns:      u64  = MAGICSOCK_DEFAULT_OBS_NS,
    add_addr_interval_ns: u64  = MAGICSOCK_DEFAULT_ADD_NS,
    probe_interval_ns:    u64  = MAGICSOCK_DEFAULT_PROBE_NS,
    direct_stale_ns:      u64  = MAGICSOCK_DEFAULT_STALE_NS,
    switch_hysteresis_ns: u64  = MAGICSOCK_DEFAULT_HYST_NS,
    probe_cooldown_ns:    u64  = MAGICSOCK_DEFAULT_COOLDOWN_NS,
    max_probe_attempts:   u32  = MAGICSOCK_MAX_PROBE_ATTEMPTS,
    auto_upgrade_direct:  bool = true,
    auto_fallback_relay:  bool = true,
}

// Per-connection/peer MagicSock state driving autonomous NAT traversal and path selection.
struct MagicSockPeer {
    active:                  bool                = false,
    connected:               bool                = false,
    is_initiator:            bool                = false,
    direct_withdrawn:        bool                = false,
    has_observed_peer:       bool                = false,
    has_relay_url:           bool                = false,
    punch_requested:         bool                = false,
    direct_confirm_count:    u8                  = 0,
    recip_probes_left:       u8                  = 0,
    conn_id:                 u64                 = 0,
    peer_id:                 ib::EndpointId      = ib::EndpointId { .. },
    path_kind:               MagicPathKind       = MagicPathKind.Unknown,
    active_ip:               u8[..64]            = [],
    active_port:             u16                 = 0,
    observed_ip:             u8[..64]            = [],
    observed_port:           u16                 = 0,
    relay_url:               ib::RelayUrl        = ib::RelayUrl { .. },
    obs_seq:                 u64                 = 0,
    reach_round:             u64                 = 0,
    last_obs_sent_ns:        u64                 = 0,
    last_add_sent_ns:        u64                 = 0,
    last_probe_sent_ns:      u64                 = 0,
    last_direct_activity_ns: u64                 = 0,
    last_switch_ns:          u64                 = 0,
    last_advertised_seq:     u64                 = 0,
    upgrades:                u32                 = 0,
    fallbacks:               u32                 = 0,
    candidates:              MagicCandidate[..8] = [],
}

// Autonomous MagicSock coordinator driving relay->direct upgrades and fallback.
struct MagicSockState {
    cfg:                 MagicSockConfig         = MagicSockConfig { .. },
    peers:               MagicSockPeer[..32]     = [],
    local_addrs:         MagicLocalAddr[..8]     = [],
    next_local_seq:      u64                     = 0,
    was_relay_connected: bool                    = false,
    pending_events:      IrohEndpointEvent[..64] = [],
    ev_head:             i64                     = 0,
    qad_sent:            u64                     = 0,
    add_addr_sent:       u64                     = 0,
    reach_out_sent:      u64                     = 0,
    remove_addr_sent:    u64                     = 0,
    probes_sent:         u64                     = 0,
    qad_updates:         u64                     = 0,
    dropped_events:      u64                     = 0,
}

fn elapsed_ns(now_ns: u64, prev_ns: u64) -> u64 {
    if now_ns > prev_ns {
        return now_ns - prev_ns;
    }
    return 0;
}

fn is_relay_vloc_addr(ip_str: const u8[:], port: u16) -> bool {
    return port == IROH_RELAY_VLOC_PORT && core::starts_with(ip_str, "fd7a:115c:a1e0::");
}

fn is_valid_udp_candidate(ep: const Endpoint&, ip_str: const u8[:], port: u16) -> bool {
    guard port > 0 && !is_relay_vloc_addr(ip_str, port) else { return false; }
    let ip, ok_ip = core::parse_ip_addr(ip_str);
    guard ok_ip else { return false; }
    return is_compatible_target_ip(ep, ip);
}

fn is_hysteresis_ready(peer: const MagicSockPeer&, now_ns: u64, hyst_ns: u64) -> bool {
    return peer.last_switch_ns == 0 || elapsed_ns(now_ns, peer.last_switch_ns) >= hyst_ns;
}

fn find_magicsock_peer_by_conn(ms: const MagicSockState&, conn_id: u64) -> i64 {
    guard conn_id > 0 else { return -1; }
    for i in ms.peers.len {
        if ms.peers[i].active && ms.peers[i].conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

fn find_magicsock_peer_by_id(ms: const MagicSockState&, peer_id: const ib::EndpointId&) -> i64 {
    for i in ms.peers.len {
        if ms.peers[i].active &&
            core::ct_eq_bytes(ms.peers[i].peer_id.bytes[..], peer_id.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn find_candidate_idx(
    cands:  const MagicCandidate[..8]&,
    ip_str: const u8[:],
    port:   u16,
) -> i64 {
    for i in cands.len {
        if cands[i].active && cands[i].port == port && cands[i].ip_str[..] == ip_str {
            return i;
        }
    }
    return -1;
}

fn find_local_addr_slot_any(
    addrs:  const MagicLocalAddr[..8]&,
    ip_str: const u8[:],
    port:   u16,
) -> i64 {
    for i in addrs.len {
        if addrs[i].port == port && addrs[i].ip_str[..] == ip_str {
            return i;
        }
    }
    return -1;
}

fn find_local_addr_idx(
    addrs:  const MagicLocalAddr[..8]&,
    ip_str: const u8[:],
    port:   u16,
) -> i64 {
    for i in addrs.len {
        if addrs[i].active && addrs[i].port == port && addrs[i].ip_str[..] == ip_str {
            return i;
        }
    }
    return -1;
}

fn compact_magicsock_events(ms: MagicSockState&) {
    guard ms.ev_head > 0 else { return; }
    var tmp: IrohEndpointEvent[..64] = [];
    for i in ms.ev_head..ms.pending_events.len {
        let _ = tmp.try_push(ms.pending_events[i]);
    }
    ms.pending_events.clear();
    ms.ev_head = 0;
    for i in tmp.len {
        let _ = ms.pending_events.try_push(tmp[i]);
    }
}

fn push_magicsock_event(ms: MagicSockState&, ev: const IrohEndpointEvent&) {
    if ms.pending_events.len >= MAGICSOCK_MAX_EVENTS && ms.ev_head > 0 {
        compact_magicsock_events(ms);
    }
    if !ms.pending_events.try_push(ev) {
        ms.dropped_events = core::add_sat_u64(ms.dropped_events, 1);
    }
}

// Dequeues the next buffered `IrohEndpointEvent` captured during `magicsock_step`.
fn magicsock_poll_event(ms: MagicSockState&, out_ev: IrohEndpointEvent&) -> bool {
    out_ev = IrohEndpointEvent { .. };
    guard ms.ev_head < ms.pending_events.len else {
        ms.pending_events.clear();
        ms.ev_head = 0;
        return false;
    }
    out_ev = ms.pending_events[ms.ev_head];
    ms.ev_head += 1;
    if ms.ev_head >= ms.pending_events.len {
        ms.pending_events.clear();
        ms.ev_head = 0;
    }
    return true;
}

fn is_active_direct_candidate(peer: const MagicSockPeer&, cand: const MagicCandidate&) -> bool {
    return peer.path_kind == MagicPathKind.DirectUdp &&
        cand.port == peer.active_port &&
        cand.ip_str[..] == peer.active_ip[..];
}

fn candidate_evict_score(peer: const MagicSockPeer&, cand: const MagicCandidate&) -> i64 {
    if !cand.active { return 10000000000000; }
    if is_active_direct_candidate(peer, cand) { return 0; }
    let fc = if cand.fail_count > 1000 { 1000 } else { cand.fail_count };
    let pa = if cand.probe_attempts > 100000 { 100000 } else { cand.probe_attempts };
    var score: i64 = fc * 1000000 + pa * 1000;
    if !cand.validated {
        score += 1000000000;
    }
    return score;
}

fn pick_candidate_evict_idx(peer: const MagicSockPeer&) -> i64 {
    var best_idx:   i64 = 0;
    var best_score: i64 = 0;
    for i in peer.candidates.len {
        if !peer.candidates[i].active { return i; }
        let sc = candidate_evict_score(peer, peer.candidates[i]);
        let older = peer.candidates[i].last_seen_ns < peer.candidates[best_idx].last_seen_ns;
        if sc > best_score || (sc == best_score && older) {
            best_score = sc;
            best_idx = i;
        }
    }
    return best_idx;
}

fn upsert_peer_candidate(
    peer:   MagicSockPeer&,
    ip_str: const u8[:],
    port:   u16,
    seq:    u64,
    now_ns: u64,
) -> bool {
    let idx = find_candidate_idx(peer.candidates, ip_str, port);
    if idx >= 0 {
        if seq > 0 && peer.candidates[idx].seq != seq {
            peer.candidates[idx].seq = seq;
            peer.candidates[idx].probe_attempts = 0;
            peer.candidates[idx].cooldown_until_ns = 0;
        }
        peer.candidates[idx].last_seen_ns = now_ns;
        return true;
    }
    var entry = MagicCandidate {
        active:       true,
        seq:          seq,
        port:         port,
        last_seen_ns: now_ns,
        ..
    };
    guard entry.ip_str.try_set(ip_str) else { return false; }
    var inactive_idx: i64 = -1;
    for i in peer.candidates.len {
        if !peer.candidates[i].active {
            inactive_idx = i;
            break;
        }
    }
    if inactive_idx >= 0 {
        peer.candidates[inactive_idx] = entry;
        return true;
    }
    if peer.candidates.len < MAGICSOCK_MAX_CANDIDATES {
        return peer.candidates.try_push(entry);
    }
    let evict_idx = pick_candidate_evict_idx(peer);
    peer.candidates[evict_idx] = entry;
    return true;
}

fn remove_peer_candidate_by_seq(peer: MagicSockPeer&, seq: u64) -> bool {
    var removed_active = false;
    for i in peer.candidates.len {
        if peer.candidates[i].active && peer.candidates[i].seq == seq {
            if is_active_direct_candidate(peer, peer.candidates[i]) {
                peer.direct_withdrawn = true;
                removed_active = true;
            }
            peer.candidates[i].active = false;
            peer.candidates[i].validated = false;
        }
    }
    return removed_active;
}

fn upsert_local_addr(
    ms:       MagicSockState&,
    ip_str:   const u8[:],
    port:     u16,
    from_qad: bool,
) -> u64, bool {
    let any_idx = find_local_addr_slot_any(ms.local_addrs, ip_str, port);
    if any_idx >= 0 {
        if ms.local_addrs[any_idx].active {
            return ms.local_addrs[any_idx].seq, true;
        }
        ms.next_local_seq = core::add_sat_u64(ms.next_local_seq, 1);
        ms.local_addrs[any_idx].active = true;
        ms.local_addrs[any_idx].withdrawn = false;
        ms.local_addrs[any_idx].seq = ms.next_local_seq;
        ms.local_addrs[any_idx].from_qad = from_qad;
        return ms.local_addrs[any_idx].seq, true;
    }
    ms.next_local_seq = core::add_sat_u64(ms.next_local_seq, 1);
    var entry = MagicLocalAddr {
        active:   true,
        seq:      ms.next_local_seq,
        port:     port,
        from_qad: from_qad,
        ..
    };
    guard entry.ip_str.try_set(ip_str) else { return 0, false; }
    if ms.local_addrs.len < MAGICSOCK_MAX_LOCAL_ADDRS {
        let ok = ms.local_addrs.try_push(entry);
        return if ok { entry.seq } else { 0 }, ok;
    }
    var evict_idx: i64 = 0;
    for i in ms.local_addrs.len {
        if !ms.local_addrs[i].active {
            evict_idx = i;
            break;
        }
        if ms.local_addrs[i].from_qad { evict_idx = i; }
    }
    ms.local_addrs[evict_idx] = entry;
    return entry.seq, true;
}

fn sync_local_addrs_from_ep(ms: MagicSockState&, ep: const Endpoint&) {
    guard ep.sock_fd > 0 && ep.local_port > 0 && !is_unspecified_ip(ep.bind_addr) else {
        return;
    }
    var ip_buf: u8[..64] = [];
    if core::format_ip_addr(ep.bind_addr, ip_buf) {
        let idx = find_local_addr_slot_any(ms.local_addrs, ip_buf[..], ep.local_port);
        if idx >= 0 && ms.local_addrs[idx].withdrawn {
            return;
        }
        let _, _ = upsert_local_addr(ms, ip_buf[..], ep.local_port, false);
    }
}

// Initializes a `MagicSockState` coordinator and seeds local UDP candidates from `ep`.
fn magicsock_init(
    ep:  const Endpoint&,
    cfg: MagicSockConfig = MagicSockConfig { .. },
) -> MagicSockState {
    var ms = MagicSockState { cfg: cfg, was_relay_connected: ep.relay_connected, .. };
    sync_local_addrs_from_ep(ms, ep);
    return ms;
}

// Registers a validated local UDP address candidate to advertise via n0 `ADD_ADDRESS`.
fn magicsock_add_local_addr(
    ms:     MagicSockState&,
    ep:     const Endpoint&,
    ip_str: const u8[:],
    port:   u16,
) -> u64, bool {
    guard is_valid_udp_candidate(ep, ip_str, port) else { return 0, false; }
    return upsert_local_addr(ms, ip_str, port, false);
}

// Withdraws a local UDP candidate and broadcasts `REMOVE_ADDRESS` to connected peers.
fn magicsock_remove_local_addr(
    ms:     MagicSockState&,
    ep:     Endpoint&,
    ip_str: const u8[:],
    port:   u16,
) -> bool {
    let idx = find_local_addr_idx(ms.local_addrs, ip_str, port);
    guard idx >= 0 else { return false; }
    let seq = ms.local_addrs[idx].seq;
    ms.local_addrs[idx].active = false;
    ms.local_addrs[idx].withdrawn = true;
    var sent_cnt: i64 = 0;
    for i in ms.peers.len {
        if ms.peers[i].active {
            ms.peers[i].punch_requested = false;
            ms.peers[i].recip_probes_left = 0;
            if ms.peers[i].connected && ms.peers[i].conn_id > 0 &&
                endpoint_send_remove_address(ep, ms.peers[i].conn_id, seq) {
                sent_cnt += 1;
            }
        }
    }
    if sent_cnt > 0 {
        ms.remove_addr_sent = core::add_sat_u64(ms.remove_addr_sent, sent_cnt as u64);
    }
    return true;
}

fn alloc_or_update_magicsock_peer(
    ms:        MagicSockState&,
    conn_id:   u64,
    peer_id:   const ib::EndpointId&,
    init_kind: MagicPathKind,
) -> i64 {
    let by_conn = find_magicsock_peer_by_conn(ms, conn_id);
    if by_conn >= 0 { return by_conn; }
    var slot = find_magicsock_peer_by_id(ms, peer_id);
    if slot >= 0 {
        ms.peers[slot] = MagicSockPeer {
            active:    true,
            conn_id:   conn_id,
            peer_id:   peer_id,
            path_kind: init_kind,
            ..
        };
        return slot;
    }
    for i in ms.peers.len {
        if !ms.peers[i].active {
            ms.peers[i] = MagicSockPeer {
                active:    true,
                conn_id:   conn_id,
                peer_id:   peer_id,
                path_kind: init_kind,
                ..
            };
            return i;
        }
    }
    guard ms.peers.len < MAGICSOCK_MAX_PEERS else { return -1; }
    let entry = MagicSockPeer {
        active:    true,
        conn_id:   conn_id,
        peer_id:   peer_id,
        path_kind: init_kind,
        ..
    };
    if !ms.peers.try_push(entry) { return -1; }
    return ms.peers.len - 1;
}

fn has_relay_route_for_peer(ep: const Endpoint&, peer_id: const ib::EndpointId&) -> bool {
    for i in ep.relay_routes.len {
        if ep.relay_routes[i].active &&
            core::ct_eq_bytes(ep.relay_routes[i].peer_id.bytes[..], peer_id.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn seed_peer_candidates_from_addr(
    ep:     const Endpoint&,
    peer:   MagicSockPeer&,
    addr:   const ib::EndpointAddr&,
    now_ns: u64,
) {
    var ip_buf: u8[..64] = [];
    for &item in addr.ip_addrs {
        if item.port > 0 && is_compatible_target_ip(ep, item.ip) {
            ip_buf.clear();
            if core::format_ip_addr(item.ip, ip_buf) {
                let _ = upsert_peer_candidate(peer, ip_buf[..], item.port, 0, now_ns);
            }
        }
    }
}

// Dials `addr` via `endpoint_dial` and registers the peer in `MagicSockState`.
fn magicsock_dial(
    ms:     MagicSockState&,
    ep:     Endpoint&,
    addr:   const ib::EndpointAddr&,
    alpn:   const u8[:],
    now_ns: u64,
) -> u64, IrohEndpointError {
    let cid, err = endpoint_dial(ep, addr, alpn, now_ns);
    guard err == IrohEndpointError.None && cid > 0 else { return 0, err; }
    let direct, has_ip = find_first_direct_ip(ep, addr);
    let init_kind = if has_ip { MagicPathKind.DirectUdp } else { MagicPathKind.Relay };
    let idx = alloc_or_update_magicsock_peer(ms, cid, addr.id, init_kind);
    guard idx >= 0 else { return cid, IrohEndpointError.None; }
    ms.peers[idx].is_initiator = true;
    seed_peer_candidates_from_addr(ep, ms.peers[idx], addr, now_ns);
    if addr.relay_urls.len > 0 {
        ms.peers[idx].relay_url = addr.relay_urls[0];
        ms.peers[idx].has_relay_url = true;
    }
    if has_ip {
        var ip_buf: u8[..64] = [];
        if core::format_ip_addr(direct.ip, ip_buf) {
            let _ = ms.peers[idx].active_ip.try_set(ip_buf[..]);
            ms.peers[idx].active_port = direct.port;
            let _ = ms.peers[idx].observed_ip.try_set(ip_buf[..]);
            ms.peers[idx].observed_port = direct.port;
            ms.peers[idx].has_observed_peer = true;
            ms.peers[idx].last_direct_activity_ns = now_ns;
        }
    }
    return cid, IrohEndpointError.None;
}

// Resolves `peer_id` via Pkarr and dials under `MagicSockState`.
fn magicsock_dial_by_id_pkarr(
    ms:        MagicSockState&,
    ep:        Endpoint&,
    peer_id:   const ib::EndpointId&,
    pkarr_cfg: const il::PkarrRelayConfig&,
    alpn:      const u8[:],
    now_ns:    u64,
) -> u64, IrohEndpointError {
    var pkt = il::PkarrSignedPacket { .. };
    var status: i32 = 0;
    guard il::pkarr_relay_resolve(pkarr_cfg, peer_id, pkt, status) else {
        return 0, IrohEndpointError.DialFailed;
    }
    var info = il::EndpointInfo { .. };
    guard il::pkarr_extract_endpoint_info(pkt, info) else {
        return 0, IrohEndpointError.DialFailed;
    }
    let addr = il::endpoint_info_to_addr(info);
    guard core::ct_eq_bytes(addr.id.bytes[..], peer_id.bytes[..]) else {
        return 0, IrohEndpointError.DialFailed;
    }
    return magicsock_dial(ms, ep, addr, alpn, now_ns);
}

// Records a newly observed remote UDP `(ip_str, port)` for `conn_id` to drive QAD + probing.
fn magicsock_observe_peer_udp(
    ms:      MagicSockState&,
    ep:      const Endpoint&,
    conn_id: u64,
    ip_str:  const u8[:],
    port:    u16,
    now_ns:  u64,
) -> bool {
    guard is_valid_udp_candidate(ep, ip_str, port) else { return false; }
    let idx = find_magicsock_peer_by_conn(ms, conn_id);
    guard idx >= 0 else { return false; }
    guard ms.peers[idx].observed_ip.try_set(ip_str) else { return false; }
    ms.peers[idx].observed_port = port;
    ms.peers[idx].has_observed_peer = true;
    return upsert_peer_candidate(ms.peers[idx], ip_str, port, 0, now_ns);
}

// Copies the tracked `MagicSockPeer` matching `peer_id` into `out_peer`.
fn magicsock_peer_by_id(
    ms:       const MagicSockState&,
    peer_id:  const ib::EndpointId&,
    out_peer: MagicSockPeer&,
) -> bool {
    out_peer = MagicSockPeer { .. };
    let idx = find_magicsock_peer_by_id(ms, peer_id);
    guard idx >= 0 else { return false; }
    out_peer = ms.peers[idx];
    return true;
}

// Copies the tracked `MagicSockPeer` matching `conn_id` into `out_peer`.
fn magicsock_peer_by_conn(
    ms:       const MagicSockState&,
    conn_id:  u64,
    out_peer: MagicSockPeer&,
) -> bool {
    out_peer = MagicSockPeer { .. };
    let idx = find_magicsock_peer_by_conn(ms, conn_id);
    guard idx >= 0 else { return false; }
    out_peer = ms.peers[idx];
    return true;
}

fn mark_candidate_validated(
    peer:   MagicSockPeer&,
    ip_str: const u8[:],
    port:   u16,
    now_ns: u64,
) {
    let _ = upsert_peer_candidate(peer, ip_str, port, 0, now_ns);
    let idx = find_candidate_idx(peer.candidates, ip_str, port);
    if idx >= 0 {
        peer.candidates[idx].validated = true;
        peer.candidates[idx].probe_attempts = 0;
        peer.candidates[idx].fail_count = 0;
        peer.candidates[idx].cooldown_until_ns = 0;
    }
}

fn cooldown_active_direct_candidate(peer: MagicSockPeer&, now_ns: u64, cooldown_ns: u64) {
    guard peer.active_port > 0 && peer.active_ip.len > 0 else { return; }
    let idx = find_candidate_idx(peer.candidates, peer.active_ip[..], peer.active_port);
    if idx >= 0 {
        peer.candidates[idx].validated = false;
        peer.candidates[idx].probe_attempts = 0;
        peer.candidates[idx].fail_count += 1;
        peer.candidates[idx].cooldown_until_ns = core::add_sat_u64(now_ns, cooldown_ns);
    }
}

fn fallback_peer_to_relay(
    ms:     MagicSockState&,
    ep:     Endpoint&,
    peer:   MagicSockPeer&,
    now_ns: u64,
) -> bool {
    guard ms.cfg.auto_fallback_relay && ep.relay_connected else { return false; }
    var vloc_ip: u8[..64] = [];
    guard alloc_or_get_relay_route(ep.relay_routes, peer.peer_id, vloc_ip) else {
        return false;
    }
    cooldown_active_direct_candidate(peer, now_ns, ms.cfg.probe_cooldown_ns);
    if endpoint_probe_path(ep, peer.conn_id, vloc_ip[..], IROH_RELAY_VLOC_PORT) {
        ms.probes_sent = core::add_sat_u64(ms.probes_sent, 1);
    }
    if peer.path_kind == MagicPathKind.DirectUdp {
        peer.fallbacks += 1;
    }
    peer.path_kind = MagicPathKind.Relay;
    peer.direct_withdrawn = false;
    peer.last_switch_ns = now_ns;
    let _ = peer.active_ip.try_set(vloc_ip[..]);
    peer.active_port = IROH_RELAY_VLOC_PORT;
    return true;
}

fn pick_first_local_addr(ms: const MagicSockState&) -> i64 {
    for i in ms.local_addrs.len {
        if ms.local_addrs[i].active && ms.local_addrs[i].port > 0 {
            return i;
        }
    }
    return -1;
}

fn pick_next_probe_candidate(
    peer:          const MagicSockPeer&,
    now_ns:        u64,
    max_attempts:  u32,
    ms_probe_wait: u64,
) -> i64 {
    var best_idx:      i64 = -1;
    var best_attempts: u32 = max_attempts;
    for i in peer.candidates.len {
        if !peer.candidates[i].active || peer.candidates[i].port == 0 { continue; }
        let cd = peer.candidates[i].cooldown_until_ns;
        if cd > 0 && now_ns < cd { continue; }
        if peer.candidates[i].probe_attempts == 0 &&
            peer.candidates[i].last_probe_ns == 0 &&
            peer.candidates[i].last_seen_ns > 0 &&
            elapsed_ns(now_ns, peer.candidates[i].last_seen_ns) < ms_probe_wait {
            continue;
        }
        if peer.candidates[i].probe_attempts < best_attempts {
            best_attempts = peer.candidates[i].probe_attempts;
            best_idx = i;
        }
    }
    return best_idx;
}

fn send_candidate_probe_for_peer(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer:     MagicSockPeer&,
    cand_idx: i64,
    now_ns:   u64,
) -> bool {
    guard cand_idx >= 0 && cand_idx < peer.candidates.len else { return false; }
    let local_idx = pick_first_local_addr(ms);
    if peer.is_initiator && local_idx >= 0 {
        peer.reach_round = core::add_sat_u64(peer.reach_round, 1);
        let lport = ms.local_addrs[local_idx].port;
        if endpoint_send_reach_out(
            ep, peer.conn_id, peer.reach_round, ms.local_addrs[local_idx].ip_str[..], lport,
        ) {
            ms.reach_out_sent = core::add_sat_u64(ms.reach_out_sent, 1);
        }
    }
    let cport = peer.candidates[cand_idx].port;
    guard endpoint_probe_path(
        ep, peer.conn_id, peer.candidates[cand_idx].ip_str[..], cport,
    ) else {
        return false;
    }
    ms.probes_sent = core::add_sat_u64(ms.probes_sent, 1);
    peer.last_probe_sent_ns = now_ns;
    peer.candidates[cand_idx].last_probe_ns = now_ns;
    peer.candidates[cand_idx].probe_attempts += 1;
    if peer.candidates[cand_idx].probe_attempts >= ms.cfg.max_probe_attempts {
        peer.candidates[cand_idx].cooldown_until_ns = core::add_sat_u64(
            now_ns, ms.cfg.probe_cooldown_ns,
        );
        peer.candidates[cand_idx].fail_count += 1;
        peer.candidates[cand_idx].probe_attempts = 0;
    }
    if peer.path_kind == MagicPathKind.Relay {
        peer.path_kind = MagicPathKind.Probing;
    }
    return true;
}

fn handle_peer_path_migrated_ev(
    ep:     const Endpoint&,
    peer:   MagicSockPeer&,
    ev:     const IrohEndpointEvent&,
    now_ns: u64,
) {
    if is_relay_vloc_addr(ev.peer_ip[..], ev.peer_port) {
        if peer.path_kind == MagicPathKind.DirectUdp {
            peer.fallbacks += 1;
        }
        peer.path_kind = MagicPathKind.Relay;
        let _ = peer.active_ip.try_set(ev.peer_ip[..]);
        peer.active_port = ev.peer_port;
        peer.direct_withdrawn = false;
        peer.last_switch_ns = now_ns;
        return;
    }
    guard is_valid_udp_candidate(ep, ev.peer_ip[..], ev.peer_port) else { return; }
    mark_candidate_validated(peer, ev.peer_ip[..], ev.peer_port, now_ns);
    let _ = peer.observed_ip.try_set(ev.peer_ip[..]);
    peer.observed_port = ev.peer_port;
    peer.has_observed_peer = true;
    peer.last_direct_activity_ns = now_ns;
    peer.direct_withdrawn = false;
    if peer.path_kind != MagicPathKind.DirectUdp {
        peer.upgrades += 1;
        peer.path_kind = MagicPathKind.DirectUdp;
        peer.last_switch_ns = now_ns;
        peer.last_obs_sent_ns = 0;
        peer.direct_confirm_count = 0;
        peer.recip_probes_left = 0;
    } else if peer.direct_confirm_count > 0 && peer.direct_confirm_count < 3 {
        peer.direct_confirm_count = 0;
        peer.last_switch_ns = now_ns;
        peer.last_obs_sent_ns = 0;
    }
    let _ = peer.active_ip.try_set(ev.peer_ip[..]);
    peer.active_port = ev.peer_port;
}

fn handle_peer_nat_reach_ev(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    ev:       const IrohEndpointEvent&,
    now_ns:   u64,
) {
    guard is_valid_udp_candidate(ep, ev.peer_ip[..], ev.peer_port) else { return; }
    let _ = upsert_peer_candidate(ms.peers[peer_idx], ev.peer_ip[..], ev.peer_port, 0, now_ns);
    let _ = ms.peers[peer_idx].observed_ip.try_set(ev.peer_ip[..]);
    ms.peers[peer_idx].observed_port = ev.peer_port;
    ms.peers[peer_idx].has_observed_peer = true;
    guard ms.cfg.auto_upgrade_direct && ms.peers[peer_idx].connected else { return; }
    ms.peers[peer_idx].punch_requested = true;
    if !ms.peers[peer_idx].is_initiator {
        ms.peers[peer_idx].last_obs_sent_ns = now_ns;
        ms.peers[peer_idx].last_add_sent_ns = now_ns;
    }
    guard ms.peers[peer_idx].path_kind != MagicPathKind.DirectUdp else { return; }
    if !ms.peers[peer_idx].is_initiator {
        ms.peers[peer_idx].recip_probes_left = 2;
    }
    guard is_hysteresis_ready(ms.peers[peer_idx], now_ns, ms.cfg.switch_hysteresis_ns) else {
        return;
    }
    let ready = ms.peers[peer_idx].last_probe_sent_ns == 0 ||
        elapsed_ns(now_ns, ms.peers[peer_idx].last_probe_sent_ns) >= ms.cfg.probe_interval_ns;
    guard ready else { return; }
    if !ms.peers[peer_idx].is_initiator {
        if endpoint_probe_path(ep, ms.peers[peer_idx].conn_id, ev.peer_ip[..], ev.peer_port) {
            ms.probes_sent = core::add_sat_u64(ms.probes_sent, 1);
            ms.peers[peer_idx].last_probe_sent_ns = now_ns;
        }
        return;
    }
    let cidx = find_candidate_idx(ms.peers[peer_idx].candidates, ev.peer_ip[..], ev.peer_port);
    let _ = send_candidate_probe_for_peer(ms, ep, ms.peers[peer_idx], cidx, now_ns);
}

fn handle_peer_nat_ev(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    ev:       const IrohEndpointEvent&,
    now_ns:   u64,
) {
    if ev.kind == IrohEndpointEventKind.NatAddAddress {
        guard is_valid_udp_candidate(ep, ev.peer_ip[..], ev.peer_port) else { return; }
        let _ = upsert_peer_candidate(
            ms.peers[peer_idx], ev.peer_ip[..], ev.peer_port, ev.stream_id, now_ns,
        );
        if !ms.peers[peer_idx].has_observed_peer {
            let _ = ms.peers[peer_idx].observed_ip.try_set(ev.peer_ip[..]);
            ms.peers[peer_idx].observed_port = ev.peer_port;
            ms.peers[peer_idx].has_observed_peer = true;
        }
        return;
    }
    if ev.kind == IrohEndpointEventKind.NatReachOut {
        handle_peer_nat_reach_ev(ms, ep, peer_idx, ev, now_ns);
        return;
    }
    if ev.kind == IrohEndpointEventKind.NatRemoveAddress {
        if remove_peer_candidate_by_seq(ms.peers[peer_idx], ev.stream_id) {
            let _ = fallback_peer_to_relay(ms, ep, ms.peers[peer_idx], now_ns);
        }
        return;
    }
    if ev.kind == IrohEndpointEventKind.PathMigrated {
        handle_peer_path_migrated_ev(ep, ms.peers[peer_idx], ev, now_ns);
    }
}

fn record_direct_activity(peer: MagicSockPeer&, now_ns: u64) {
    guard peer.path_kind == MagicPathKind.DirectUdp else { return; }
    peer.last_direct_activity_ns = now_ns;
    guard peer.active_port > 0 && peer.active_ip.len > 0 else { return; }
    let cidx = find_candidate_idx(peer.candidates, peer.active_ip[..], peer.active_port);
    if cidx >= 0 {
        peer.candidates[cidx].validated = true;
        peer.candidates[cidx].probe_attempts = 0;
        peer.candidates[cidx].fail_count = 0;
        peer.candidates[cidx].cooldown_until_ns = 0;
    }
}

fn handle_peer_connected_ev(
    ms:     MagicSockState&,
    ep:     const Endpoint&,
    ev:     const IrohEndpointEvent&,
    now_ns: u64,
) {
    let init_kind = if ep.relay_connected && has_relay_route_for_peer(ep, ev.remote_id) {
        MagicPathKind.Relay
    } else {
        MagicPathKind.DirectUdp
    };
    let idx = alloc_or_update_magicsock_peer(ms, ev.conn_id, ev.remote_id, init_kind);
    guard idx >= 0 else { return; }
    ms.peers[idx].connected = true;
    if ms.peers[idx].path_kind == MagicPathKind.DirectUdp &&
        ms.peers[idx].last_direct_activity_ns == 0 {
        ms.peers[idx].last_direct_activity_ns = now_ns;
    }
}

fn handle_peer_observed_ev(
    ms:       MagicSockState&,
    ep:       const Endpoint&,
    peer_idx: i64,
    ev:       const IrohEndpointEvent&,
    now_ns:   u64,
) {
    if is_valid_udp_candidate(ep, ev.peer_ip[..], ev.peer_port) {
        let slot = find_local_addr_slot_any(ms.local_addrs, ev.peer_ip[..], ev.peer_port);
        if !(slot >= 0 && ms.local_addrs[slot].withdrawn) {
            let _, ok = upsert_local_addr(ms, ev.peer_ip[..], ev.peer_port, true);
            if ok { ms.qad_updates = core::add_sat_u64(ms.qad_updates, 1); }
        }
    }
    record_direct_activity(ms.peers[peer_idx], now_ns);
}

fn handle_magicsock_endpoint_event(
    ms:     MagicSockState&,
    ep:     Endpoint&,
    ev:     const IrohEndpointEvent&,
    now_ns: u64,
) {
    if ev.kind == IrohEndpointEventKind.Connected ||
        ev.kind == IrohEndpointEventKind.IncomingReady {
        handle_peer_connected_ev(ms, ep, ev, now_ns);
        return;
    }
    let idx = find_magicsock_peer_by_conn(ms, ev.conn_id);
    guard idx >= 0 else { return; }
    if ev.kind == IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == IrohEndpointEventKind.AuthRejected {
        ms.peers[idx].active = false;
        ms.peers[idx].connected = false;
        return;
    }
    if ev.kind == IrohEndpointEventKind.StreamReadable {
        record_direct_activity(ms.peers[idx], now_ns);
        return;
    }
    if ev.kind == IrohEndpointEventKind.ObservedAddress {
        handle_peer_observed_ev(ms, ep, idx, ev, now_ns);
        return;
    }
    handle_peer_nat_ev(ms, ep, idx, ev, now_ns);
}

fn has_unadvertised_local_addr(ms: const MagicSockState&, last_seq: u64) -> bool {
    for i in ms.local_addrs.len {
        if ms.local_addrs[i].active && ms.local_addrs[i].seq > last_seq {
            return true;
        }
    }
    return false;
}

fn maybe_send_peer_observed_addr(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    guard ms.peers[peer_idx].has_observed_peer else { return false; }
    guard ms.peers[peer_idx].path_kind != MagicPathKind.Probing else { return false; }
    let last_ts = ms.peers[peer_idx].last_obs_sent_ns;
    if ms.peers[peer_idx].path_kind != MagicPathKind.DirectUdp && last_ts != 0 {
        return false;
    }
    guard last_ts == 0 || elapsed_ns(now_ns, last_ts) >= ms.cfg.obs_interval_ns else {
        return false;
    }
    let next_seq = core::add_sat_u64(ms.peers[peer_idx].obs_seq, 1);
    let oport = ms.peers[peer_idx].observed_port;
    guard endpoint_send_observed_address(
        ep, ms.peers[peer_idx].conn_id, next_seq, ms.peers[peer_idx].observed_ip[..], oport,
    ) else {
        return false;
    }
    ms.peers[peer_idx].obs_seq = next_seq;
    ms.peers[peer_idx].last_obs_sent_ns = now_ns;
    ms.qad_sent = core::add_sat_u64(ms.qad_sent, 1);
    return true;
}

fn send_local_addr_if_active(
    addr:    const MagicLocalAddr&,
    ep:      Endpoint&,
    conn_id: u64,
) -> bool {
    guard addr.active && addr.port > 0 else { return false; }
    return endpoint_send_add_address(ep, conn_id, addr.seq, addr.ip_str[..], addr.port);
}

fn pick_newer_addr_idx(
    addrs:    const MagicLocalAddr[..8],
    cur_best: i64,
    cand_idx: i64,
) -> i64 {
    if cur_best < 0 || addrs[cand_idx].seq > addrs[cur_best].seq {
        return cand_idx;
    }
    return cur_best;
}

fn maybe_send_peer_add_addrs(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    let last_ts = ms.peers[peer_idx].last_add_sent_ns;
    let last_seq = ms.peers[peer_idx].last_advertised_seq;
    let unadv = has_unadvertised_local_addr(ms, last_seq);
    let due = ms.peers[peer_idx].path_kind == MagicPathKind.Relay &&
        ms.peers[peer_idx].is_initiator &&
        (last_ts == 0 || elapsed_ns(now_ns, last_ts) >= ms.cfg.add_addr_interval_ns);
    guard due || unadv else { return false; }
    var sent_cnt: i64 = 0;
    var max_idx:  i64 = -1;
    let cid = ms.peers[peer_idx].conn_id;
    for i in ms.local_addrs.len {
        if send_local_addr_if_active(ms.local_addrs[i], ep, cid) {
            sent_cnt += 1;
            max_idx = pick_newer_addr_idx(ms.local_addrs, max_idx, i);
        }
    }
    if sent_cnt > 0 {
        ms.add_addr_sent = core::add_sat_u64(ms.add_addr_sent, sent_cnt as u64);
        ms.peers[peer_idx].last_add_sent_ns = now_ns;
        if max_idx >= 0 && ms.local_addrs[max_idx].seq > last_seq {
            ms.peers[peer_idx].last_advertised_seq = ms.local_addrs[max_idx].seq;
        }
    }
    return sent_cnt > 0;
}

fn maybe_coordinate_peer_upgrade(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    guard ms.cfg.auto_upgrade_direct && ms.peers[peer_idx].is_initiator else { return false; }
    guard ms.peers[peer_idx].path_kind != MagicPathKind.DirectUdp else { return false; }
    guard is_hysteresis_ready(ms.peers[peer_idx], now_ns, ms.cfg.switch_hysteresis_ns) else {
        return false;
    }
    let last_ts = ms.peers[peer_idx].last_probe_sent_ns;
    guard last_ts == 0 || elapsed_ns(now_ns, last_ts) >= ms.cfg.probe_interval_ns else {
        return false;
    }
    let cidx = pick_next_probe_candidate(
        ms.peers[peer_idx], now_ns, ms.cfg.max_probe_attempts, ms.cfg.probe_interval_ns,
    );
    if cidx < 0 {
        if ms.peers[peer_idx].path_kind == MagicPathKind.Probing && ep.relay_connected {
            ms.peers[peer_idx].path_kind = MagicPathKind.Relay;
        }
        return false;
    }
    return send_candidate_probe_for_peer(ms, ep, ms.peers[peer_idx], cidx, now_ns);
}

fn maybe_check_peer_fallback(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    guard ms.peers[peer_idx].path_kind == MagicPathKind.DirectUdp else { return false; }
    guard ms.peers[peer_idx].is_initiator else { return false; }
    guard ms.cfg.auto_fallback_relay && ep.relay_connected else { return false; }
    if ms.peers[peer_idx].direct_withdrawn || ep.sock_fd <= 0 {
        return fallback_peer_to_relay(ms, ep, ms.peers[peer_idx], now_ns);
    }
    let stale_ns = elapsed_ns(now_ns, ms.peers[peer_idx].last_direct_activity_ns);
    guard stale_ns >= ms.cfg.direct_stale_ns else { return false; }
    let aport = ms.peers[peer_idx].active_port;
    guard aport > 0 && ms.peers[peer_idx].active_ip.len > 0 else { return false; }
    let cidx = find_candidate_idx(
        ms.peers[peer_idx].candidates, ms.peers[peer_idx].active_ip[..], aport,
    );
    guard cidx >= 0 else { return false; }
    let last_p = ms.peers[peer_idx].candidates[cidx].last_probe_ns;
    guard last_p == 0 || elapsed_ns(now_ns, last_p) >= ms.cfg.direct_stale_ns else {
        return false;
    }
    guard endpoint_probe_path(
        ep, ms.peers[peer_idx].conn_id, ms.peers[peer_idx].active_ip[..], aport,
    ) else {
        return false;
    }
    ms.probes_sent = core::add_sat_u64(ms.probes_sent, 1);
    ms.peers[peer_idx].candidates[cidx].last_probe_ns = now_ns;
    return true;
}

// Forces an immediate direct->relay fallback on `conn_id` when an external probe detects loss.
fn magicsock_mark_direct_failed(
    ms:      MagicSockState&,
    ep:      Endpoint&,
    conn_id: u64,
    now_ns:  u64,
) -> bool {
    let idx = find_magicsock_peer_by_conn(ms, conn_id);
    guard idx >= 0 && ms.peers[idx].connected else { return false; }
    guard ms.peers[idx].path_kind == MagicPathKind.DirectUdp else { return false; }
    return fallback_peer_to_relay(ms, ep, ms.peers[idx], now_ns);
}

fn maybe_confirm_direct_upgrade(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    guard ms.peers[peer_idx].path_kind == MagicPathKind.DirectUdp else { return false; }
    guard ms.peers[peer_idx].is_initiator else { return false; }
    let cnt = ms.peers[peer_idx].direct_confirm_count;
    guard cnt < 4 else { return false; }
    let step_mult = ((cnt as u64) + 2) * ms.cfg.probe_interval_ns;
    guard elapsed_ns(now_ns, ms.peers[peer_idx].last_switch_ns) >= step_mult else {
        return false;
    }
    ms.peers[peer_idx].direct_confirm_count = cnt + 1;
    if cnt == 3 {
        if ms.peers[peer_idx].is_initiator {
            ms.peers[peer_idx].last_obs_sent_ns = 0;
        }
        return false;
    }
    let aport = ms.peers[peer_idx].active_port;
    guard aport > 0 && ms.peers[peer_idx].active_ip.len > 0 else { return false; }
    if endpoint_probe_path(ep, ms.peers[peer_idx].conn_id, ms.peers[peer_idx].active_ip[..], aport) {
        ms.probes_sent = core::add_sat_u64(ms.probes_sent, 1);
        return true;
    }
    return false;
}

fn maybe_send_recip_probe(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    guard ms.cfg.auto_upgrade_direct && !ms.peers[peer_idx].is_initiator else { return false; }
    guard ms.peers[peer_idx].recip_probes_left > 0 else { return false; }
    guard ms.peers[peer_idx].path_kind != MagicPathKind.DirectUdp else { return false; }
    guard ms.peers[peer_idx].has_observed_peer && pick_first_local_addr(ms) >= 0 else {
        return false;
    }
    guard is_hysteresis_ready(ms.peers[peer_idx], now_ns, ms.cfg.switch_hysteresis_ns) else {
        return false;
    }
    let last_ts = ms.peers[peer_idx].last_probe_sent_ns;
    guard last_ts == 0 || elapsed_ns(now_ns, last_ts) >= ms.cfg.probe_interval_ns else {
        return false;
    }
    let oport = ms.peers[peer_idx].observed_port;
    guard oport > 0 && endpoint_probe_path(
        ep, ms.peers[peer_idx].conn_id, ms.peers[peer_idx].observed_ip[..], oport,
    ) else {
        return false;
    }
    ms.probes_sent = core::add_sat_u64(ms.probes_sent, 1);
    ms.peers[peer_idx].last_probe_sent_ns = now_ns;
    ms.peers[peer_idx].recip_probes_left -= 1;
    return true;
}

fn step_magicsock_peer(
    ms:       MagicSockState&,
    ep:       Endpoint&,
    peer_idx: i64,
    now_ns:   u64,
) -> bool {
    guard ms.peers[peer_idx].active && ms.peers[peer_idx].connected else { return false; }
    var queued = false;
    if maybe_send_peer_observed_addr(ms, ep, peer_idx, now_ns) { queued = true; }
    if maybe_send_peer_add_addrs(ms, ep, peer_idx, now_ns) { queued = true; }
    if maybe_coordinate_peer_upgrade(ms, ep, peer_idx, now_ns) { queued = true; }
    if maybe_send_recip_probe(ms, ep, peer_idx, now_ns) { queued = true; }
    if maybe_confirm_direct_upgrade(ms, ep, peer_idx, now_ns) { queued = true; }
    if maybe_check_peer_fallback(ms, ep, peer_idx, now_ns) { queued = true; }
    return queued;
}

fn drain_ep_events_into_magicsock(ms: MagicSockState&, ep: Endpoint&, now_ns: u64) {
    var ev = IrohEndpointEvent { .. };
    for _ in MAGICSOCK_POLL_BATCH_MAX {
        if !endpoint_poll_event(ep, ev) { break; }
        handle_magicsock_endpoint_event(ms, ep, ev, now_ns);
        push_magicsock_event(ms, ev);
    }
}

fn reanchor_one_direct_peer(peer: MagicSockPeer&, ep: Endpoint&) -> bool {
    guard peer.active && peer.connected && peer.path_kind == MagicPathKind.DirectUdp else {
        return false;
    }
    guard peer.active_port > 0 && peer.active_ip.len > 0 else { return false; }
    peer.last_obs_sent_ns = 0;
    return endpoint_probe_path(ep, peer.conn_id, peer.active_ip[..], peer.active_port);
}

fn reanchor_direct_on_relay_close(ms: MagicSockState&, ep: Endpoint&) -> bool {
    let was = ms.was_relay_connected;
    ms.was_relay_connected = ep.relay_connected;
    guard was && !ep.relay_connected else { return false; }
    var sent_cnt: i64 = 0;
    for i in ms.peers.len {
        if reanchor_one_direct_peer(ms.peers[i], ep) {
            sent_cnt += 1;
        }
    }
    if sent_cnt > 0 {
        ms.probes_sent = core::add_sat_u64(ms.probes_sent, sent_cnt as u64);
    }
    return sent_cnt > 0;
}

// Drives `endpoint_step`, drains events, coordinates QAD/NAT probing, and manages fallbacks.
fn magicsock_step(ms: MagicSockState&, ep: Endpoint&, now_ns: u64) {
    guard ep.quic.generation != 0 else { return; }
    sync_local_addrs_from_ep(ms, ep);
    endpoint_step(ep, now_ns);
    drain_ep_events_into_magicsock(ms, ep, now_ns);
    var queued_tx = reanchor_direct_on_relay_close(ms, ep);
    for i in ms.peers.len {
        if step_magicsock_peer(ms, ep, i, now_ns) {
            queued_tx = true;
        }
    }
    if queued_tx {
        endpoint_step(ep, now_ns);
        drain_ep_events_into_magicsock(ms, ep, now_ns);
    }
}
