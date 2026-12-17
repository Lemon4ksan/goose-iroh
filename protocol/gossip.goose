// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HyParView + Plumtree P2P topic gossip over `iroh_protocol::Router` (`/iroh-gossip/1`).
namespace iroh_protocol;

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import endpoint.endpoint;
import .router;
import .gossip_wire;
import .gossip_state;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

// ---- HyParView Inbound & Shuffle Handlers ----------------------------------

fn encode_single_addr_peer_data(
    ip_txt: const u8[:],
    port:   u16,
    pi:     GossipPeerInfo&,
) {
    let ip, ok_ip = core::parse_ip_addr(ip_txt);
    guard ok_ip else { return; }
    var ai = GossipAddrInfo { .. };
    if ai.direct_addrs.try_push(ib::IpPortAddr { ip: ip, port: port })
        && encode_gossip_peer_data(ai, pi.data) {
        pi.has_data = true;
    }
}

fn push_active_shuffle_sample(
    node:         const GossipNode&,
    st:           const GossipTopicState&,
    exclude_peer: const ib::EndpointId&,
    out_nodes:    GossipPeerInfo[..16]&,
) {
    for &ap in st.active_peers {
        guard ap.active && !core::ct_eq_bytes(ap.peer.bytes[..], exclude_peer.bytes[..]) else {
            continue;
        }
        guard out_nodes.len < 4 else { return; }
        var pi = GossipPeerInfo { id: ap.peer, .. };
        let addr, ok_a = lookup_gossip_peer_addr(node, ap.peer);
        if ok_a && addr.ip_addrs.len > 0 {
            var ai = GossipAddrInfo { .. };
            if ai.direct_addrs.try_push(addr.ip_addrs[0]) && encode_gossip_peer_data(ai, pi.data) {
                pi.has_data = true;
            }
        }
        let _ = out_nodes.try_push(pi);
    }
}

fn push_passive_shuffle_sample(
    st:           const GossipTopicState&,
    exclude_peer: const ib::EndpointId&,
    out_nodes:    GossipPeerInfo[..16]&,
) {
    for &pp in st.passive_peers {
        guard pp.active && !core::ct_eq_bytes(pp.peer.bytes[..], exclude_peer.bytes[..]) else {
            continue;
        }
        guard out_nodes.len < 8 else { return; }
        var pi = GossipPeerInfo { id: pp.peer, .. };
        if pp.has_addr { encode_single_addr_peer_data(pp.ip[..], pp.port, pi); }
        let _ = out_nodes.try_push(pi);
    }
}

fn sample_shuffle_nodes(
    node:         const GossipNode&,
    tidx:         i64,
    exclude_peer: const ib::EndpointId&,
    out_nodes:    GossipPeerInfo[..16]&,
) {
    out_nodes.clear();
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    push_active_shuffle_sample(node, st, exclude_peer, out_nodes);
    push_passive_shuffle_sample(st, exclude_peer, out_nodes);
}

fn merge_shuffled_nodes(
    node:   GossipNode&,
    tidx:   i64,
    nodes:  const GossipPeerInfo[..16]&,
    now_ns: u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    for &p in nodes {
        guard !core::ct_eq_bytes(p.id.bytes[..], node.local_id.bytes[..]) else { continue; }
        guard find_active_peer_idx(node.topics[tidx], p.id) < 0 else { continue; }
        if find_known_peer_idx(node, p.id) < 0 {
            let _ = remember_gossip_peer_data(node, p);
        }
        add_passive_peer_entry(node, tidx, p.id, now_ns);
    }
}

fn handle_rx_join(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let peer_p = GossipPeerInfo {
        id: remote_id, has_data: frame.peer_info.has_data, data: frame.peer_info.data,
    };
    let _ = remember_gossip_peer_data(node, peer_p);
    let _ = take_pending_neighbor_peer(node.topics[tidx], remote_id);
    if add_active_peer(node, ep, tidx, remote_id, now_ns) {
        var nb = GossipFrame {
            kind: GossipFrameKind.Neighbor, topic: frame.topic, priority: NeighborPriority.High, ..
        };
        attach_local_peer_data(node, nb.peer_info);
        let _ = gossip_send_frame_to_peer(node, ep, remote_id, nb, now_ns);
    }

    var fj = GossipFrame {
        kind:      GossipFrameKind.ForwardJoin, topic: frame.topic,
        peer_info: peer_p, ttl: node.cfg.arwl, ..
    };
    guard tidx < node.topics.len else { return; }
    let peers = node.topics[tidx].active_peers;
    for &p in peers {
        if p.active && !core::ct_eq_bytes(p.peer.bytes[..], remote_id.bytes[..]) {
            let _ = gossip_send_frame_to_peer(node, ep, p.peer, fj, now_ns);
        }
    }
}

fn accept_forward_join_as_active(
    node:       GossipNode&,
    ep:         ie::Endpoint&,
    tidx:       i64,
    frame:      const GossipFrame&,
    active_cnt: i64,
    now_ns:     u64,
) {
    let target = frame.peer_info.id;
    let prio = if active_cnt <= 1 { NeighborPriority.High } else { NeighborPriority.Low };
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    add_pending_neighbor_peer(node.topics[tidx], target);
    guard add_active_peer(node, ep, tidx, target, now_ns) else { return; }
    var nb = GossipFrame {
        kind: GossipFrameKind.Neighbor, topic: frame.topic, priority: prio, ..
    };
    attach_local_peer_data(node, nb.peer_info);
    let _ = gossip_send_frame_to_peer(node, ep, target, nb, now_ns);
}

fn relay_forward_join_hop(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    let target = frame.peer_info.id;
    if frame.ttl == node.cfg.prwl { add_passive_peer_entry(node, tidx, target, now_ns); }
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let hop_idx = pick_random_active_idx(node, node.topics[tidx], remote_id);
    guard tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    guard hop_idx >= 0 && hop_idx < st.active_peers.len else {
        add_passive_peer_entry(node, tidx, target, now_ns);
        return;
    }
    let next_peer = st.active_peers[hop_idx].peer;
    if core::ct_eq_bytes(next_peer.bytes[..], target.bytes[..]) { return; }
    var fwd = frame;
    fwd.ttl = if frame.ttl > 0 { frame.ttl - 1 } else { 0 };
    let _ = gossip_send_frame_to_peer(node, ep, next_peer, fwd, now_ns);
}

fn handle_rx_forward_join(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    let target = frame.peer_info.id;
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    guard !core::ct_eq_bytes(target.bytes[..], node.local_id.bytes[..]) else { return; }
    if find_known_peer_idx(node, target) < 0 {
        let _ = remember_gossip_peer_data(node, frame.peer_info);
    }
    guard tidx < node.topics.len else { return; }
    guard find_active_peer_idx(node.topics[tidx], target) < 0 else { return; }
    let active_cnt = count_active_peers(node.topics[tidx]);
    if frame.ttl == 0 || active_cnt <= 1 {
        accept_forward_join_as_active(node, ep, tidx, frame, active_cnt, now_ns);
        return;
    }
    relay_forward_join_hop(node, ep, tidx, remote_id, frame, now_ns);
}

fn handle_rx_shuffle(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    node.shuffle_rx_count += 1;
    let active_cnt = count_active_peers(node.topics[tidx]);
    if frame.ttl <= 1 || active_cnt <= 1 {
        merge_shuffled_nodes(node, tidx, frame.nodes, now_ns);
        var reply = GossipFrame { kind: GossipFrameKind.ShuffleReply, topic: frame.topic, .. };
        sample_shuffle_nodes(node, tidx, frame.origin, reply.nodes);
        let target = if !core::ct_eq_bytes(frame.origin.bytes[..], node.local_id.bytes[..]) {
            frame.origin
        } else {
            remote_id
        };
        let _ = gossip_send_frame_to_peer(node, ep, target, reply, now_ns);
        return;
    }
    let hop_idx = pick_random_active_idx(node, node.topics[tidx], remote_id);
    guard tidx < node.topics.len && hop_idx >= 0 && hop_idx < node.topics[tidx].active_peers.len else {
        return;
    }
    let next_peer = node.topics[tidx].active_peers[hop_idx].peer;
    var fwd = frame;
    fwd.ttl = frame.ttl - 1;
    let _ = gossip_send_frame_to_peer(node, ep, next_peer, fwd, now_ns);
}

fn handle_rx_shuffle_reply(
    node:   GossipNode&,
    tidx:   i64,
    frame:  const GossipFrame&,
    now_ns: u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    node.shuffle_rx_count += 1;
    merge_shuffled_nodes(node, tidx, frame.nodes, now_ns);
}

fn handle_rx_neighbor(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let peer_p = GossipPeerInfo {
        id: remote_id, has_data: frame.peer_info.has_data, data: frame.peer_info.data,
    };
    let _ = remember_gossip_peer_data(node, peer_p);
    let was_pending = take_pending_neighbor_peer(node.topics[tidx], remote_id);
    guard tidx < node.topics.len && find_active_peer_idx(node.topics[tidx], remote_id) < 0 else {
        return;
    }
    let active_cnt = count_active_peers(node.topics[tidx]);
    if active_cnt < node.cfg.max_active || frame.priority == NeighborPriority.High {
        guard add_active_peer(node, ep, tidx, remote_id, now_ns) else { return; }
        if !was_pending {
            var nb = GossipFrame {
                kind: GossipFrameKind.Neighbor, topic: frame.topic, priority: NeighborPriority.High, ..
            };
            attach_local_peer_data(node, nb.peer_info);
            let _ = gossip_send_frame_to_peer(node, ep, remote_id, nb, now_ns);
        }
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
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let _ = take_pending_neighbor_peer(node.topics[tidx], remote_id);
    let _ = remove_active_peer(node, tidx, remote_id);
    if frame.alive { add_passive_peer_entry(node, tidx, remote_id, now_ns); }
    let _ = promote_passive_peer(node, ep, tidx, remote_id, now_ns);
}

// ---- Plumtree Broadcast & Repair Handlers ----------------------------------

fn handle_dup_gossip_msg(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    topic:     const u8[32]&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    node.duplicate_msgs += 1;
    let _ = set_active_peer_eager(node.topics[tidx], remote_id, false);
    let prune_f = GossipFrame { kind: GossipFrameKind.Prune, topic: topic, .. };
    let _ = gossip_send_frame_to_peer(node, ep, remote_id, prune_f, now_ns);
}

fn handle_rx_gossip_msg(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let mid = gossip_content_msg_id(frame.content[..]);
    guard core::ct_eq_bytes(mid.bytes[..], frame.msg_id.bytes[..]) else {
        node.rejected_frames += 1;
        return;
    }
    let st .= node.topics[tidx];
    if is_msg_id_in_seen_ring(st, mid) {
        handle_dup_gossip_msg(node, ep, tidx, remote_id, frame.topic, now_ns);
        return;
    }
    let _ = set_active_peer_eager(st, remote_id, true);
    record_gossip_seen(st, mid, now_ns);
    remove_missing_msg(st, mid);
    gossip_store_cached_msg(node, frame.topic, mid, frame.content[..], now_ns);
    let _ = enqueue_gossip_delivery(
        node, frame.topic, remote_id, mid, frame.scope, frame.round, frame.content[..],
    );
    if frame.scope == GossipDeliveryScope.Swarm && frame.round < 65535 {
        distribute_gossip_msg(
            node, ep, tidx, frame.topic, remote_id, mid,
            GossipDeliveryScope.Swarm, frame.round + 1, frame.content[..], now_ns,
        );
    }
}

fn handle_rx_ihave(
    node:      GossipNode&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    node.ihave_rx_count += 1;
    for &item in frame.ihaves {
        guard tidx < node.topics.len else { break; }
        let st .= node.topics[tidx];
        if !is_msg_id_in_seen_ring(st, item.id) {
            add_or_update_missing_msg(node, tidx, item.id, item.round, remote_id, now_ns);
        }
    }
}

fn send_cached_msg_to_peer(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    topic:     const u8[32]&,
    remote_id: const ib::EndpointId&,
    mid:       const GossipMsgId&,
    round:     u16,
    now_ns:    u64,
) {
    var cached_topic: u8[32] = [0; 32];
    var reply = GossipFrame {
        kind:  GossipFrameKind.GossipMsg, topic: topic, msg_id: mid,
        scope: GossipDeliveryScope.Swarm, round: round, ..
    };
    guard gossip_lookup_cached_msg(node, mid, cached_topic, reply.content) else { return; }
    guard core::ct_eq_bytes(cached_topic[..], topic[..]) else { return; }
    let _ = gossip_send_frame_to_peer(node, ep, remote_id, reply, now_ns);
}

fn handle_rx_graft(
    node:      GossipNode&,
    ep:        ie::Endpoint&,
    tidx:      i64,
    remote_id: const ib::EndpointId&,
    frame:     const GossipFrame&,
    now_ns:    u64,
) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    node.graft_rx_count += 1;
    if !set_active_peer_eager(node.topics[tidx], remote_id, true) {
        if count_active_peers(node.topics[tidx]) < node.cfg.max_active {
            let _ = add_active_peer(node, ep, tidx, remote_id, now_ns);
        }
    }
    if frame.has_msg_id {
        send_cached_msg_to_peer(node, ep, frame.topic, remote_id, frame.msg_id, frame.round, now_ns);
    }
}

fn handle_rx_prune(node: GossipNode&, tidx: i64, remote_id: const ib::EndpointId&) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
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
    let tidx = find_gossip_topic_idx(node, frame.topic);
    guard tidx >= 0 else { return; }

    match frame.kind {
        Join => { handle_rx_join(node, ep, tidx, remote_id, frame, now_ns); },
        ForwardJoin => { handle_rx_forward_join(node, ep, tidx, remote_id, frame, now_ns); },
        Shuffle => { handle_rx_shuffle(node, ep, tidx, remote_id, frame, now_ns); },
        ShuffleReply => { handle_rx_shuffle_reply(node, tidx, frame, now_ns); },
        Neighbor => { handle_rx_neighbor(node, ep, tidx, remote_id, frame, now_ns); },
        Disconnect => { handle_rx_disconnect(node, ep, tidx, remote_id, frame, now_ns); },
        GossipMsg => { handle_rx_gossip_msg(node, ep, tidx, remote_id, frame, now_ns); },
        Prune => { handle_rx_prune(node, tidx, remote_id); },
        Graft => { handle_rx_graft(node, ep, tidx, remote_id, frame, now_ns); },
        IHave => { handle_rx_ihave(node, tidx, remote_id, frame, now_ns); },
    }
}

fn step_topic_shuffle(node: GossipNode&, ep: ie::Endpoint&, tidx: i64, now_ns: u64) {
    guard tidx >= 0 && tidx < node.topics.len else { return; }
    let st .= node.topics[tidx];
    if st.last_shuffle_ns == 0 { st.last_shuffle_ns = now_ns; return; }
    let next_at = core::add_sat_u64(st.last_shuffle_ns, node.cfg.shuffle_interval_ns);
    guard node.cfg.shuffle_interval_ns > 0 && now_ns >= next_at else { return; }
    st.last_shuffle_ns = now_ns;
    let topic = st.topic;

    let target_idx = pick_random_active_idx(node, node.topics[tidx], node.local_id);
    guard tidx < node.topics.len else { return; }
    let st_a .= node.topics[tidx];
    guard target_idx >= 0 && target_idx < st_a.active_peers.len else { return; }
    let target_peer = st_a.active_peers[target_idx].peer;

    var sh = GossipFrame {
        kind: GossipFrameKind.Shuffle, topic: topic, origin: node.local_id, ttl: node.cfg.arwl, ..
    };
    sample_shuffle_nodes(node, tidx, target_peer, sh.nodes);
    let _ = gossip_send_frame_to_peer(node, ep, target_peer, sh, now_ns);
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

    var join_f = GossipFrame { kind: GossipFrameKind.Join, topic: topic, .. };
    attach_local_peer_data(node, join_f.peer_info);

    for &addr in bootstrap {
        guard !core::ct_eq_bytes(addr.id.bytes[..], node.local_id.bytes[..]) else { continue; }
        let _ = remember_gossip_endpoint_addr(node, addr);
        guard tidx < node.topics.len else { return false; }
        add_pending_neighbor_peer(node.topics[tidx], addr.id);
        let _ = gossip_send_frame_to_peer(node, ep, addr.id, join_f, now_ns);
    }
    return true;
}

// Gracefully leaves `topic`, notifying active peers with `Disconnect`.
fn gossip_leave(node: GossipNode&, ep: ie::Endpoint&, topic: const u8[32]&, now_ns: u64) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    let peers = node.topics[tidx].active_peers;
    for &p in peers {
        if p.active { send_gossip_disconnect(node, ep, topic, p.peer, false, now_ns); }
    }
    if tidx < node.topics.len { node.topics[tidx] = GossipTopicState { .. }; }
    return true;
}

fn broadcast_with_scope(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    topic:   const u8[32]&,
    content: const u8[:],
    scope:   GossipDeliveryScope,
    now_ns:  u64,
) -> GossipMsgId, bool {
    ensure_gossip_node_ready(node, ep);
    guard content.len <= GOSSIP_MAX_PAYLOAD else { return GossipMsgId { .. }, false; }
    let tidx = get_or_create_gossip_topic(node, topic);
    guard tidx >= 0 && tidx < node.topics.len else { return GossipMsgId { .. }, false; }

    let mid = gossip_content_msg_id(content);
    record_gossip_seen(node.topics[tidx], mid, now_ns);
    gossip_store_cached_msg(node, topic, mid, content, now_ns);
    distribute_gossip_msg(node, ep, tidx, topic, node.local_id, mid, scope, 0, content, now_ns);
    return mid, true;
}

// Broadcasts `content` onto `topic` across the whole swarm (`DeliveryScope::Swarm(0)`).
fn gossip_broadcast(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    topic:   const u8[32]&,
    content: const u8[:],
    now_ns:  u64,
) -> GossipMsgId, bool {
    return broadcast_with_scope(node, ep, topic, content, GossipDeliveryScope.Swarm, now_ns);
}

// Broadcasts `content` onto `topic` to immediate neighbors only (`DeliveryScope::Neighbors`).
fn gossip_broadcast_neighbors(
    node:    GossipNode&,
    ep:      ie::Endpoint&,
    topic:   const u8[32]&,
    content: const u8[:],
    now_ns:  u64,
) -> GossipMsgId, bool {
    return broadcast_with_scope(node, ep, topic, content, GossipDeliveryScope.Neighbors, now_ns);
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
        guard sidx < node.streams.len else { break; }
        let s .= node.streams[sidx];
        if !s.active || s.conn_id != conn_id { continue; }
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
    guard cidx >= 0 && cidx < node.conns.len else { return false; }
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
    node: GossipNode&, ep: ie::Endpoint&, conn_id: u64, now_ns: u64,
) -> bool {
    let cidx = find_gossip_conn_by_id(node, conn_id);
    guard cidx >= 0 && cidx < node.conns.len else { return false; }
    let c .= node.conns[cidx];
    let remote_id = c.remote_id;
    c.connected = false;
    drain_gossip_conn_streams(node, ep, conn_id, remote_id, now_ns);
    if cidx < node.conns.len { node.conns[cidx] = GossipConn { .. }; }
    cleanup_gossip_conn_streams(node, conn_id);
    guard !has_peer_conn_any_state(node, remote_id) else { return true; }

    clear_peer_tx_queue(node, remote_id);
    for tidx in node.topics.len {
        guard tidx < node.topics.len else { break; }
        if node.topics[tidx].active && remove_active_peer(node, tidx, remote_id) {
            remove_passive_peer(node.topics[tidx], remote_id);
            let _ = promote_passive_peer(node, ep, tidx, remote_id, now_ns);
        }
    }
    return true;
}

fn handle_gossip_incoming_conn(
    node: GossipNode&, ep: ie::Endpoint&, ev: const ie::IrohEndpointEvent&,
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
    if has_route { guard hid == IROH_GOSSIP_HANDLER_ID else { return false; } }
    return gossip_on_endpoint_event(node, ep, ev, now_ns);
}

// Drives TX queue flush, lazy `IHave` batching, repair timers, failover, and view shuffle.
fn gossip_step(node: GossipNode&, ep: ie::Endpoint&, now_ns: u64) -> i64 {
    ensure_gossip_node_ready(node, ep);
    var work = gossip_flush_tx_queue(node, ep);
    for tidx in node.topics.len {
        guard tidx < node.topics.len && node.topics[tidx].active else { continue; }
        flush_topic_ihave_queue(node, ep, tidx, now_ns);
        step_topic_missing_timers(node, ep, tidx, now_ns);
        let st_p .= node.topics[tidx];
        if tidx < node.topics.len
            && count_active_peers(st_p) + st_p.pending_peers.len < node.cfg.max_active {
            if promote_passive_peer(node, ep, tidx, node.local_id, now_ns) { work += 1; }
        }
        step_topic_shuffle(node, ep, tidx, now_ns);
    }
    work += gossip_flush_tx_queue(node, ep);
    return work;
}

// Returns the active HyParView neighbor count for `topic`.
fn gossip_active_peer_count(node: const GossipNode&, topic: const u8[32]&) -> i64 {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 && tidx < node.topics.len else { return 0; }
    return count_active_peers(node.topics[tidx]);
}

// Returns the passive HyParView backup peer count for `topic`.
fn gossip_passive_peer_count(node: const GossipNode&, topic: const u8[32]&) -> i64 {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 && tidx < node.topics.len else { return 0; }
    var cnt: i64 = 0;
    for &p in node.topics[tidx].passive_peers { if p.active { cnt += 1; } }
    return cnt;
}

// Returns `true` when `peer` is currently in `topic`'s Plumtree eager-push set.
fn gossip_peer_is_eager(
    node:  const GossipNode&,
    topic: const u8[32]&,
    peer:  const ib::EndpointId&,
) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    let st .= node.topics[tidx];
    let idx = find_active_peer_idx(st, peer);
    guard idx >= 0 && idx < st.active_peers.len else { return false; }
    return st.active_peers[idx].eager;
}

// Returns `true` when `msg_id` is currently recorded in `topic`'s seen-message ring buffer.
fn gossip_has_seen_msg(
    node:   const GossipNode&,
    topic:  const u8[32]&,
    msg_id: const GossipMsgId&,
) -> bool {
    let tidx = find_gossip_topic_idx(node, topic);
    guard tidx >= 0 && tidx < node.topics.len else { return false; }
    return is_msg_id_in_seen_ring(node.topics[tidx], msg_id);
}
