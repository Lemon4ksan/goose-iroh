// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of `/iroh-gossip/1` wire codecs, Ed25519 event signing, replay guard,
// HyParView active/passive failover, and 4-node RPK QUIC Plumtree broadcast/repair.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_GOSSIP_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.protocol.router;
import iroh.protocol.gossip;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;
namespace ip = iroh_protocol;

fn make_peer_key(seed_byte: u8) -> ib::SecretKey, ib::EndpointId {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    return sk, ib::secret_key_public(sk);
}

fn spawn_gossip_router(seed_byte: u8, max_active: i64) -> ip::Router, ip::GossipNode {
    var sk, _ = make_peer_key(seed_byte);
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, ip::IROH_GOSSIP_ALPN, ip::IROH_GOSSIP_HANDLER_ID));
    var cfg = ie::EndpointConfig {
        secret_key:     sk,
        has_secret_key: true,
        bind_ip:        "127.0.0.1",
        bind_port:      0,
        ..
    };
    ib::zeroize_secret_key(sk);
    var router, err = ip::router_spawn(rb, cfg);
    ib::zeroize_secret_key(cfg.secret_key);
    assert(err == ie::IrohEndpointError.None);
    var node = ip::GossipNode { .. };
    let gcfg = ip::GossipConfig {
        max_active:          max_active,
        max_passive:         8,
        arwl:                2,
        prwl:                1,
        ihave_batch_ns:      5000000,
        ihave_timeout_ns:    25000000,
        shuffle_interval_ns: 5000000000,
    };
    ip::gossip_node_init(node, router.ep, gcfg);
    return router, node;
}

fn make_peer_info(peer: const ib::EndpointId&, ip_text: const u8[:], port: u16) -> ip::GossipPeerInfo {
    var out = ip::GossipPeerInfo { id: peer, .. };
    let parsed, ok_p = core::parse_ip_addr(ip_text);
    assert(ok_p);
    var ai = ip::GossipAddrInfo { .. };
    assert(ai.direct_addrs.try_push(ib::IpPortAddr { ip: parsed, port: port }));
    var raw: u8[>..] = [];
    assert(ip::encode_gossip_peer_data(ai, raw));
    out.has_data = true;
    assert(out.data.try_set(raw[..]));
    return out;
}

fn make_gossip_msg_frame(
    topic:   const u8[32]&,
    scope:   ip::GossipDeliveryScope,
    round:   u16,
    content: const u8[:],
) -> ip::GossipFrame {
    var f = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  topic,
        msg_id: ip::gossip_content_msg_id(content),
        round:  round,
        scope:  scope,
        ..
    };
    assert(f.content.try_set(content));
    return f;
}

fn assert_frame_roundtrip(topic: const u8[32]&, frame: const ip::GossipFrame&) {
    var wire: u8[>..] = [];
    assert(ip::encode_gossip_frame(frame, wire));
    let dec, ok = ip::decode_gossip_frame(wire[..], topic);
    assert(ok);
    assert(dec.kind == frame.kind);
    assert(core::ct_eq_bytes(dec.topic[..], frame.topic[..]));
}

fn test_wire_codecs_and_signing() {
    let sk1, id1 = make_peer_key(0x11);
    let _, id2 = make_peer_key(0x22);
    let topic = ip::gossip_topic_from_name("anser:events");
    let mid_calc, ok_mid = ip::gossip_compute_msg_id(topic, id1, 1, "dom-ready");
    let ev, mid, ok_sig = ip::gossip_sign_event(sk1, topic, 1, "dom-ready");
    assert(ok_mid && ok_sig && core::ct_eq_bytes(mid.bytes[..], mid_calc.bytes[..]));
    let ver_mid, ok_ver = ip::gossip_verify_event(ev);
    assert(ok_ver && core::ct_eq_bytes(ver_mid.bytes[..], mid.bytes[..]));

    var ev_wire: u8[>..] = [];
    assert(ip::encode_gossip_event_payload(ev, ev_wire));
    var ev_idx: i64 = 0;
    var ev_dec = ip::GossipEventPayload { .. };
    assert(ip::decode_gossip_event_payload(ev_wire[..], ev_idx, ev_dec));
    assert(ev_idx == ev_wire.len && ev_dec.seq == 1 && ev_dec.payload[..] == "dom-ready");

    // StreamHeader & AddrInfo (`PeerData`) roundtrip checks.
    var sh_wire: u8[>..] = [];
    assert(ip::encode_gossip_stream_header(topic, true, sh_wire));
    var sh_idx:   i64    = 0;
    var sh_topic: u8[32] = [0; 32];
    var sh_close = false;
    assert(ip::decode_gossip_stream_header_cursor(sh_wire[..], sh_idx, sh_topic, sh_close));
    assert(sh_idx == sh_wire.len && sh_close && core::ct_eq_bytes(sh_topic[..], topic[..]));

    let pinfo1 = make_peer_info(id1, "127.0.0.1", 4433);
    var dec_ai = ip::GossipAddrInfo { .. };
    assert(ip::decode_gossip_peer_data(pinfo1.data[..], dec_ai));
    assert(dec_ai.direct_addrs.len == 1 && dec_ai.direct_addrs[0].port == 4433);

    var join_f = ip::GossipFrame {
        kind: ip::GossipFrameKind.Join, topic: topic, peer_info: pinfo1, ..
    };
    var fj_f = ip::GossipFrame {
        kind:      ip::GossipFrameKind.ForwardJoin,
        topic:     topic,
        peer_info: make_peer_info(id2, "127.0.0.1", 4444),
        ttl:       3,
        ..
    };
    var shuf_f = ip::GossipFrame {
        kind: ip::GossipFrameKind.Shuffle, topic: topic, origin: id1, ttl: 2, ..
    };
    assert(shuf_f.nodes.try_push(pinfo1));
    var shuf_r = ip::GossipFrame { kind: ip::GossipFrameKind.ShuffleReply, topic: topic, .. };
    assert(shuf_r.nodes.try_push(pinfo1));
    let nb_f = ip::GossipFrame {
        kind:      ip::GossipFrameKind.Neighbor,
        topic:     topic,
        peer_info: pinfo1,
        priority:  ip::NeighborPriority.Low,
        ..
    };
    let dc_f = ip::GossipFrame {
        kind: ip::GossipFrameKind.Disconnect, topic: topic, alive: true, respond: false, ..
    };
    let msg_f = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 2, "dom-ready");
    var ih_f = ip::GossipFrame { kind: ip::GossipFrameKind.IHave, topic: topic, .. };
    assert(ih_f.ihaves.try_push(ip::GossipIHaveItem { id: msg_f.msg_id, round: 2 }));
    let gr_f = ip::GossipFrame {
        kind:       ip::GossipFrameKind.Graft,
        topic:      topic,
        has_msg_id: true,
        msg_id:     msg_f.msg_id,
        round:      2,
        ..
    };
    let pr_f = ip::GossipFrame { kind: ip::GossipFrameKind.Prune, topic: topic, .. };

    assert_frame_roundtrip(topic, join_f);
    assert_frame_roundtrip(topic, fj_f);
    assert_frame_roundtrip(topic, shuf_f);
    assert_frame_roundtrip(topic, shuf_r);
    assert_frame_roundtrip(topic, nb_f);
    assert_frame_roundtrip(topic, dc_f);
    assert_frame_roundtrip(topic, msg_f);
    assert_frame_roundtrip(topic, ih_f);
    assert_frame_roundtrip(topic, gr_f);
    assert_frame_roundtrip(topic, pr_f);

    // Coalesced two-frame cursor decode check.
    var coal: u8[>..] = [];
    assert(ip::encode_gossip_frame(join_f, coal));
    let f1_end = coal.len;
    assert(ip::encode_gossip_frame(msg_f, coal));
    var cidx: i64 = 0;
    var dec1 = ip::GossipFrame { .. };
    var dec2 = ip::GossipFrame { .. };
    assert(ip::decode_gossip_frame_cursor(coal[..], cidx, topic, dec1));
    assert(cidx == f1_end && dec1.peer_info.has_data);
    assert(ip::decode_gossip_frame_cursor(coal[..], cidx, topic, dec2));
    assert(cidx == coal.len && dec2.content[..] == "dom-ready" && dec2.round == 2);
}

fn test_malformed_and_forged_rejections() {
    let sk1, id1 = make_peer_key(0x31);
    let _, id2 = make_peer_key(0x32);
    let topic = ip::gossip_topic_from_name("swarm:reject");
    let ev, _, ok_sig = ip::gossip_sign_event(sk1, topic, 7, "valid-payload");
    assert(ok_sig);

    // Tampered payload, seq, sender, and signature must fail optional payload verification.
    var bad_pay = ev;
    assert(bad_pay.payload.try_set("forged-payload"));
    let _, ok_bp = ip::gossip_verify_event(bad_pay);
    assert(!ok_bp);

    var bad_seq = ev;
    bad_seq.seq = 8;
    let _, ok_bs = ip::gossip_verify_event(bad_seq);
    assert(!ok_bs);

    var bad_sig = ev;
    bad_sig.scope_sig[0] ^= 0x01;
    let _, ok_sg = ip::gossip_verify_event(bad_sig);
    assert(!ok_sg);

    var bad_sender = ev;
    bad_sender.sender = id2;
    let _, ok_sd = ip::gossip_verify_event(bad_sender);
    assert(!ok_sd);

    // Wire codec rejections and cursor rollback guarantees.
    let valid_f = ip::GossipFrame { kind: ip::GossipFrameKind.Prune, topic: topic, .. };
    var wire: u8[>..] = [];
    assert(ip::encode_gossip_frame(valid_f, wire));

    var bad_outer = wire;
    bad_outer[4] = 99;
    let _, ok_bo = ip::decode_gossip_frame(bad_outer[..], topic);
    assert(!ok_bo);

    var bad_inner = wire;
    bad_inner[5] = 99;
    let _, ok_bi = ip::decode_gossip_frame(bad_inner[..], topic);
    assert(!ok_bi);

    let dc_f = ip::GossipFrame {
        kind: ip::GossipFrameKind.Disconnect, topic: topic, alive: true, respond: false, ..
    };
    var dc_wire: u8[>..] = [];
    assert(ip::encode_gossip_frame(dc_f, dc_wire));
    dc_wire[6] = 2;
    let _, ok_bool = ip::decode_gossip_frame(dc_wire[..], topic);
    assert(!ok_bool);

    // Cursor rollback on truncated frame keeps `idx` unchanged.
    var idx: i64 = 1;
    var out_f = ip::GossipFrame { .. };
    assert(!ip::decode_gossip_frame_cursor(dc_wire[..dc_wire.len - 2], idx, topic, out_f));
    assert(idx == 1);

    // Stream header cursor rollback on truncated header keeps `sh_idx` unchanged.
    var sh_wire: u8[>..] = [];
    assert(ip::encode_gossip_stream_header(topic, true, sh_wire));
    var sh_idx:   i64    = 1;
    var sh_topic: u8[32] = [0; 32];
    var sh_close = false;
    assert(!ip::decode_gossip_stream_header_cursor(
        sh_wire[..sh_wire.len - 3], sh_idx, sh_topic, sh_close,
    ));
    assert(sh_idx == 1);

    // Empty IHave rejected on encode & decode.
    let empty_ih = ip::GossipFrame { kind: ip::GossipFrameKind.IHave, topic: topic, .. };
    var tmp_w: u8[>..] = [];
    assert(!ip::encode_gossip_frame(empty_ih, tmp_w));
    let _ = id1;
}

fn test_replay_ring_protection() {
    let sk_srv, _ = make_peer_key(0x41);
    let _, id_cli = make_peer_key(0x42);
    let ep_cfg = ie::EndpointConfig {
        secret_key:     sk_srv,
        has_secret_key: true,
        bind_ip:        "127.0.0.1",
        bind_port:      0,
        ..
    };
    var ep_srv, err_s = ie::endpoint_bind(ep_cfg);
    assert(err_s == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_srv);

    var node = ip::GossipNode { .. };
    ip::gossip_node_init(node, ep_srv, ip::GossipConfig { .. });
    let topic = ip::gossip_topic_from_name("swarm:replay");
    assert(ip::gossip_subscribe(node, ep_srv, topic));

    // Corrupt `msg_id` vs content BLAKE3 hash must increment `rejected_frames` and never deliver.
    var bad_f = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 0, "msg-1");
    let mid1 = bad_f.msg_id;
    bad_f.msg_id.bytes[0] ^= 0xFF;
    ip::dispatch_gossip_frame(node, ep_srv, id_cli, bad_f, 1000);
    assert(node.rejected_frames == 1);
    var deliv = ip::GossipDeliveredEvent { .. };
    assert(!ip::gossip_poll_delivered(node, deliv));

    // Deliver once -> duplicate ignored/pruned -> evict past 64 and deliver cleanly again.
    let good1 = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 0, "msg-1");
    ip::dispatch_gossip_frame(node, ep_srv, id_cli, good1, 2000);
    assert(ip::gossip_has_seen_msg(node, topic, mid1));
    assert(ip::gossip_poll_delivered(node, deliv) && deliv.content[..] == "msg-1");

    ip::dispatch_gossip_frame(node, ep_srv, id_cli, good1, 3000);
    assert(node.duplicate_msgs == 1 && !ip::gossip_poll_delivered(node, deliv));

    for k in 65 {
        var msg_buf: u8[..32] = [];
        assert(msg_buf.try_set("fill-ring-"));
        let _ = msg_buf.try_push((0x30 + (k / 10)) as u8);
        let _ = msg_buf.try_push((0x30 + (k % 10)) as u8);
        let fk = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 0, msg_buf[..]);
        ip::dispatch_gossip_frame(node, ep_srv, id_cli, fk, 4000 + (k as u64) * 10);
        assert(ip::gossip_poll_delivered(node, deliv));
    }
    assert(!ip::gossip_has_seen_msg(node, topic, mid1));
    ip::dispatch_gossip_frame(node, ep_srv, id_cli, good1, 9000);
    assert(ip::gossip_poll_delivered(node, deliv) && deliv.content[..] == "msg-1");
}

fn make_gossip_ep(seed_byte: u8) -> ie::Endpoint, ip::GossipNode {
    var sk, _ = make_peer_key(seed_byte);
    var cfg = ie::EndpointConfig {
        secret_key:     sk,
        has_secret_key: true,
        bind_ip:        "127.0.0.1",
        bind_port:      0,
        ..
    };
    ib::zeroize_secret_key(sk);
    assert(ie::append_alpn_label(cfg.alpn_wire, ip::IROH_GOSSIP_ALPN));
    var ep, err = ie::endpoint_bind(cfg);
    ib::zeroize_secret_key(cfg.secret_key);
    assert(err == ie::IrohEndpointError.None);
    var node = ip::GossipNode { .. };
    let gcfg = ip::GossipConfig {
        max_active:          1,
        max_passive:         8,
        arwl:                2,
        prwl:                1,
        ihave_batch_ns:      5000000,
        ihave_timeout_ns:    25000000,
        shuffle_interval_ns: 5000000000,
    };
    ip::gossip_node_init(node, ep, gcfg);
    return ep, node;
}

fn step_ep_gossip_one(ep: ie::Endpoint&, node: ip::GossipNode&, now_ns: u64) {
    ie::endpoint_step(ep, now_ns);
    var ev = ie::IrohEndpointEvent { .. };
    while ie::endpoint_poll_event(ep, ev) {
        let _ = ip::gossip_on_endpoint_event(node, ep, ev, now_ns);
    }
    let _ = ip::gossip_step(node, ep, now_ns);
}

fn test_hyparview_active_passive_failover() {
    var ep_a, node_a = make_gossip_ep(0x51);
    var ep_b, node_b = make_gossip_ep(0x52);
    var ep_c, node_c = make_gossip_ep(0x53);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);
    defer ie::endpoint_close(ep_c);

    let topic = ip::gossip_topic_from_name("swarm:failover");
    var now_ns: u64 = 1000000000;
    assert(ip::gossip_subscribe(node_b, ep_b, topic));
    assert(ip::gossip_subscribe(node_c, ep_c, topic));

    var boot_b: ib::EndpointAddr[..1] = [];
    assert(boot_b.try_push(ie::endpoint_addr(ep_b)));
    assert(ip::gossip_join(node_a, ep_a, topic, boot_b[..], now_ns));
    let addr_c = ie::endpoint_addr(ep_c);
    assert(ip::gossip_add_passive_peer(node_a, topic, addr_c, now_ns));
    assert(ip::gossip_passive_peer_count(node_a, topic) == 1);

    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        step_ep_gossip_one(ep_c, node_c, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if ip::gossip_active_peer_count(node_a, topic) == 1
            && ip::gossip_active_peer_count(node_b, topic) == 1 {
            break;
        }
    }
    assert(ip::gossip_active_peer_count(node_a, topic) == 1);
    assert(ip::gossip_active_peer_count(node_b, topic) == 1);

    // B disconnects cleanly -> A must failover to passive peer C and reach C on broadcast.
    assert(ip::gossip_leave(node_b, ep_b, topic, now_ns));
    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        step_ep_gossip_one(ep_c, node_c, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if node_a.failover_promotions >= 1
            && ip::gossip_active_peer_count(node_a, topic) == 1
            && ip::gossip_active_peer_count(node_c, topic) == 1 {
            break;
        }
    }
    assert(node_a.failover_promotions >= 1);
    assert(ip::gossip_active_peer_count(node_a, topic) == 1);
    assert(ip::gossip_passive_peer_count(node_a, topic) == 0);
    assert(ip::gossip_active_peer_count(node_c, topic) == 1);

    let mid, ok_bc = ip::gossip_broadcast(node_a, ep_a, topic, "failover-ok", now_ns);
    assert(ok_bc);
    var deliv_c = ip::GossipDeliveredEvent { .. };
    var got_c = false;
    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_c, node_c, now_ns);
        if ip::gossip_poll_delivered(node_c, deliv_c) {
            got_c = true;
            break;
        }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(got_c && deliv_c.content[..] == "failover-ok");
    assert(core::ct_eq_bytes(deliv_c.msg_id.bytes[..], mid.bytes[..]));
    assert(ip::gossip_leave(node_a, ep_a, topic, now_ns));
    assert(ip::gossip_leave(node_c, ep_c, topic, now_ns));
}

fn step_router_gossip_one(r: ip::Router&, node: ip::GossipNode&, now_ns: u64) {
    let _ = ip::router_step_all(r, now_ns) { hid, has_route, ep, ev =>
        let _ = ip::gossip_on_router_event(node, hid, has_route, ep, ev, now_ns);
    };
    let _ = ip::gossip_step(node, r.ep, now_ns);
}

fn close_peer_conn(r: ip::Router&, node: const ip::GossipNode&, peer: const ib::EndpointId&) {
    for i in node.conns.len {
        let c .= node.conns[i];
        if c.active && core::ct_eq_bytes(c.remote_id.bytes[..], peer.bytes[..]) {
            ie::endpoint_close_conn(r.ep, c.conn_id, 0, "cut eager link");
        }
    }
}

fn drain_delivered_payload(
    node: ip::GossipNode&,
    want: const u8[:],
    seen: bool&,
) {
    var ev = ip::GossipDeliveredEvent { .. };
    while ip::gossip_poll_delivered(node, ev) {
        if ev.content[..] == want {
            seen = true;
        }
    }
}

fn test_four_node_quic_gossip_swarm() {
    var r_a, node_a = spawn_gossip_router(0x61, 2);
    var r_b, node_b = spawn_gossip_router(0x62, 3);
    var r_c, node_c = spawn_gossip_router(0x63, 2);
    var r_d, node_d = spawn_gossip_router(0x64, 3);
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(r_a, now_ns);
    defer ip::router_shutdown(r_b, now_ns);
    defer ip::router_shutdown(r_c, now_ns);
    defer ip::router_shutdown(r_d, now_ns);

    let id_c = r_c.ep.local_id;
    let topic = ip::gossip_topic_from_name("anser:swarm-events");
    assert(ip::gossip_subscribe(node_a, r_a.ep, topic));
    assert(ip::gossip_subscribe(node_b, r_b.ep, topic));
    assert(ip::gossip_subscribe(node_c, r_c.ep, topic));
    assert(ip::gossip_subscribe(node_d, r_d.ep, topic));

    var boot_a: ib::EndpointAddr[..1] = [];
    assert(boot_a.try_push(ie::endpoint_addr(r_a.ep)));
    assert(ip::gossip_join(node_b, r_b.ep, topic, boot_a[..], now_ns));
    assert(ip::gossip_join(node_d, r_d.ep, topic, boot_a[..], now_ns));
    for _ in 60 {
        step_router_gossip_one(r_a, node_a, now_ns);
        step_router_gossip_one(r_b, node_b, now_ns);
        step_router_gossip_one(r_d, node_d, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if ip::gossip_active_peer_count(node_a, topic) == 2
            && ip::gossip_active_peer_count(node_b, topic) >= 1
            && ip::gossip_active_peer_count(node_d, topic) >= 1 {
            break;
        }
    }
    assert(ip::gossip_active_peer_count(node_a, topic) == 2);

    var boot_bd: ib::EndpointAddr[..2] = [];
    assert(boot_bd.try_push(ie::endpoint_addr(r_b.ep)));
    assert(boot_bd.try_push(ie::endpoint_addr(r_d.ep)));
    assert(ip::gossip_join(node_c, r_c.ep, topic, boot_bd[..], now_ns));
    for _ in 60 {
        step_router_gossip_one(r_a, node_a, now_ns);
        step_router_gossip_one(r_b, node_b, now_ns);
        step_router_gossip_one(r_c, node_c, now_ns);
        step_router_gossip_one(r_d, node_d, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if ip::gossip_active_peer_count(node_c, topic) == 2
            && ip::gossip_peer_is_eager(node_b, topic, id_c)
            && ip::gossip_peer_is_eager(node_d, topic, id_c) {
            break;
        }
    }
    assert(ip::gossip_active_peer_count(node_c, topic) == 2);
    assert(ip::gossip_peer_is_eager(node_b, topic, id_c));
    assert(ip::gossip_peer_is_eager(node_d, topic, id_c));

    // Multi-hop broadcast M1: A -> {B, D} -> C; C delivers once and Prunes redundant parent.
    let m1_id, ok_m1 = ip::gossip_broadcast(node_a, r_a.ep, topic, "anser:dom-ready", now_ns);
    assert(ok_m1);
    var b_got_m1 = false;
    var c_got_m1 = false;
    var d_got_m1 = false;
    for _ in 60 {
        step_router_gossip_one(r_a, node_a, now_ns);
        step_router_gossip_one(r_b, node_b, now_ns);
        step_router_gossip_one(r_c, node_c, now_ns);
        step_router_gossip_one(r_d, node_d, now_ns);
        drain_delivered_payload(node_b, "anser:dom-ready", b_got_m1);
        drain_delivered_payload(node_c, "anser:dom-ready", c_got_m1);
        drain_delivered_payload(node_d, "anser:dom-ready", d_got_m1);
        now_ns += 5000000;
        sleep_ms(1);
        if b_got_m1 && c_got_m1 && d_got_m1
            && (node_b.prune_rx_count + node_d.prune_rx_count) > 0 {
            break;
        }
    }
    assert(b_got_m1 && c_got_m1 && d_got_m1);
    assert(ip::gossip_has_seen_msg(node_c, topic, m1_id));
    assert((node_b.prune_rx_count + node_d.prune_rx_count) > 0);

    // Cut C's remaining eager parent so only the Pruned lazy parent remains.
    let b_pruned_c = !ip::gossip_peer_is_eager(node_b, topic, id_c);
    if b_pruned_c {
        close_peer_conn(r_d, node_d, id_c);
    } else {
        close_peer_conn(r_b, node_b, id_c);
    }
    for _ in 40 {
        step_router_gossip_one(r_a, node_a, now_ns);
        step_router_gossip_one(r_b, node_b, now_ns);
        step_router_gossip_one(r_c, node_c, now_ns);
        step_router_gossip_one(r_d, node_d, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if ip::gossip_active_peer_count(node_c, topic) == 1 { break; }
    }
    assert(ip::gossip_active_peer_count(node_c, topic) == 1);

    // M2 arrives via lazy IHave -> C timer triggers Graft(Some(msg_id)) -> C delivers & heals tree.
    let _, ok_m2 = ip::gossip_broadcast(node_a, r_a.ep, topic, "anser:paint-frame-2", now_ns);
    assert(ok_m2);
    var c_got_m2 = false;
    for _ in 80 {
        step_router_gossip_one(r_a, node_a, now_ns);
        step_router_gossip_one(r_b, node_b, now_ns);
        step_router_gossip_one(r_c, node_c, now_ns);
        step_router_gossip_one(r_d, node_d, now_ns);
        drain_delivered_payload(node_c, "anser:paint-frame-2", c_got_m2);
        now_ns += 5000000;
        sleep_ms(1);
        if c_got_m2 && (node_b.graft_rx_count + node_d.graft_rx_count) > 0 {
            break;
        }
    }
    assert(c_got_m2);
    assert(node_c.ihave_rx_count > 0);
    assert((node_b.graft_rx_count + node_d.graft_rx_count) > 0);
    if b_pruned_c {
        assert(ip::gossip_peer_is_eager(node_b, topic, id_c));
    } else {
        assert(ip::gossip_peer_is_eager(node_d, topic, id_c));
    }

    // M3 flows eagerly over the newly re-grafted link without needing IHave repair.
    let ihave_before_m3 = node_c.ihave_rx_count;
    let _, ok_m3 = ip::gossip_broadcast(node_a, r_a.ep, topic, "anser:swarm-heal-ok", now_ns);
    assert(ok_m3);
    var c_got_m3 = false;
    for _ in 60 {
        step_router_gossip_one(r_a, node_a, now_ns);
        step_router_gossip_one(r_b, node_b, now_ns);
        step_router_gossip_one(r_c, node_c, now_ns);
        step_router_gossip_one(r_d, node_d, now_ns);
        drain_delivered_payload(node_c, "anser:swarm-heal-ok", c_got_m3);
        now_ns += 5000000;
        sleep_ms(1);
        if c_got_m3 { break; }
    }
    assert(c_got_m3 && node_c.ihave_rx_count == ihave_before_m3);
}

fn test_tx_queue_slot_reuse_fifo_order() {
    var ep_a, node_a = make_gossip_ep(0x61);
    var ep_b, node_b = make_gossip_ep(0x62);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    let topic = ip::gossip_topic_from_name("swarm:tx-fifo");
    var now_ns: u64 = 1000000000;
    assert(ip::gossip_subscribe(node_a, ep_a, topic));
    assert(ip::gossip_subscribe(node_b, ep_b, topic));
    let addr_b = ie::endpoint_addr(ep_b);
    assert(ip::gossip_add_passive_peer(node_a, topic, addr_b, now_ns));

    let _, id_dummy = make_peer_key(0x63);
    let prune_dummy = ip::GossipFrame { kind: ip::GossipFrameKind.Prune, topic: topic, .. };
    assert(ip::gossip_send_frame_to_peer(node_a, ep_a, id_dummy, prune_dummy, now_ns));

    let f1 = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 0, "tx-first");
    let f2 = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 1, "tx-second");
    assert(ip::gossip_send_frame_to_peer(node_a, ep_a, node_b.local_id, f1, now_ns));
    ip::clear_peer_tx_queue(node_a, id_dummy);
    assert(ip::gossip_send_frame_to_peer(node_a, ep_a, node_b.local_id, f2, now_ns));

    assert(node_a.tx_queue[0].active && node_a.tx_queue[1].active);
    assert(node_a.tx_queue[1].tx_seq < node_a.tx_queue[0].tx_seq);
    assert(ip::has_earlier_tx_for_topic_peer(node_a, 0, node_b.local_id, topic));
    assert(!ip::flush_single_tx_slot(node_a, ep_a, 0));

    var count: i64 = 0;
    var deliv = ip::GossipDeliveredEvent { .. };
    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        while ip::gossip_poll_delivered(node_b, deliv) {
            if count == 0 {
                assert(deliv.round == 0 && deliv.content[..] == "tx-first");
            } else if count == 1 {
                assert(deliv.round == 1 && deliv.content[..] == "tx-second");
            }
            count += 1;
        }
        if count >= 2 { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(count == 2);
}

fn make_ip_addr_entry(
    peer:    const ib::EndpointId&,
    ip_text: const u8[:],
    port:    u16,
) -> ib::EndpointAddr {
    let parsed, ok_p = core::parse_ip_addr(ip_text);
    assert(ok_p);
    var out = ib::EndpointAddr { id: peer, .. };
    assert(ib::endpoint_addr_add_ip(out, parsed, port));
    return out;
}

fn test_forward_join_non_overwrite() {
    var ep_srv, node_srv = make_gossip_ep(0x71);
    defer ie::endpoint_close(ep_srv);

    let topic = ip::gossip_topic_from_name("swarm:fj-guard");
    assert(ip::gossip_subscribe(node_srv, ep_srv, topic));
    let _, id_victim = make_peer_key(0x72);
    let _, id_active = make_peer_key(0x73);
    let _, id_evil = make_peer_key(0x74);
    let _, id_new = make_peer_key(0x75);

    let addr_v = make_ip_addr_entry(id_victim, "127.0.0.1", 4411);
    assert(ip::gossip_add_passive_peer(node_srv, topic, addr_v, 1000));

    var join_a = ip::GossipFrame {
        kind:      ip::GossipFrameKind.Join,
        topic:     topic,
        peer_info: make_peer_info(id_active, "127.0.0.1", 4422),
        ..
    };
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_active, join_a, 2000);

    var spoof_v = ip::GossipFrame {
        kind:      ip::GossipFrameKind.ForwardJoin,
        topic:     topic,
        peer_info: make_peer_info(id_victim, "198.51.100.99", 9999),
        ttl:       1,
        ..
    };
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_evil, spoof_v, 3000);

    let got_v, ok_v = ip::lookup_gossip_peer_addr(node_srv, id_victim);
    assert(ok_v && got_v.ip_addrs.len == 1 && got_v.ip_addrs[0].port == 4411);

    var spoof_a = spoof_v;
    spoof_a.peer_info = make_peer_info(id_active, "198.51.100.88", 8888);
    spoof_a.ttl = 0;
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_evil, spoof_a, 4000);

    let got_a, ok_a = ip::lookup_gossip_peer_addr(node_srv, id_active);
    assert(ok_a && got_a.ip_addrs.len == 1 && got_a.ip_addrs[0].port == 4422);

    var valid_fj = ip::GossipFrame {
        kind:      ip::GossipFrameKind.ForwardJoin,
        topic:     topic,
        peer_info: make_peer_info(id_new, "127.0.0.1", 4433),
        ttl:       0,
        ..
    };
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_evil, valid_fj, 5000);

    let got_n, ok_n = ip::lookup_gossip_peer_addr(node_srv, id_new);
    assert(ok_n && got_n.ip_addrs.len == 1 && got_n.ip_addrs[0].port == 4433);
}

fn build_coalesced_40_batch(
    topic:      const u8[32]&,
    content:    const u8[:],
    add_header: bool,
    out:        u8[>..]&,
) {
    out.clear();
    if add_header {
        assert(ip::encode_gossip_stream_header(topic, true, out));
    }
    let pf = ip::GossipFrame { kind: ip::GossipFrameKind.Prune, topic: topic, .. };
    for _ in 39 {
        assert(ip::encode_gossip_frame(pf, out));
    }
    let mf = make_gossip_msg_frame(topic, ip::GossipDeliveryScope.Swarm, 0, content);
    assert(ip::encode_gossip_frame(mf, out));
}

fn test_coalesced_stream_drain_over_32() {
    var ep_tx, node_tx = make_gossip_ep(0x81);
    var ep_rx, node_rx = make_gossip_ep(0x82);
    defer ie::endpoint_close(ep_tx);
    defer ie::endpoint_close(ep_rx);

    let topic = ip::gossip_topic_from_name("swarm:drain-40");
    var now_ns: u64 = 1000000000;
    assert(ip::gossip_subscribe(node_tx, ep_tx, topic));
    assert(ip::gossip_subscribe(node_rx, ep_rx, topic));

    var batch1: u8[>..] = [];
    build_coalesced_40_batch(topic, "coalesced-40", true, batch1);
    assert(batch1.len <= ip::GOSSIP_MAX_STREAM_RX);

    let sidx = ip::alloc_gossip_stream_slot(node_rx, 777, 1);
    assert(sidx >= 0);
    let base = ip::GOSSIP_ARENA_RX_BASE + sidx * ip::GOSSIP_MAX_STREAM_RX;
    for i in batch1.len { node_rx.arena[base + i] = batch1[i]; }
    node_rx.streams[sidx].rx_len = batch1.len;
    ip::drain_gossip_conn_streams(node_rx, ep_rx, 777, node_tx.local_id, now_ns);
    assert(node_rx.prune_rx_count == 39);
    assert(node_rx.streams[sidx].rx_len == 0);
    var deliv = ip::GossipDeliveredEvent { .. };
    assert(ip::gossip_poll_delivered(node_rx, deliv));
    assert(deliv.content[..] == "coalesced-40");

    let addr_rx = ie::endpoint_addr(ep_rx);
    let cid_tx, err_d = ie::endpoint_dial(ep_tx, addr_rx, ip::IROH_GOSSIP_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_tx > 0);
    var tx_connected = false;
    var ev = ie::IrohEndpointEvent { .. };
    for _ in 40 {
        ie::endpoint_step(ep_tx, now_ns);
        ie::endpoint_step(ep_rx, now_ns);
        while ie::endpoint_poll_event(ep_tx, ev) {
            if ev.kind == ie::IrohEndpointEventKind.Connected && ev.conn_id == cid_tx {
                tx_connected = true;
            }
        }
        while ie::endpoint_poll_event(ep_rx, ev) {
            let _ = ip::gossip_on_endpoint_event(node_rx, ep_rx, ev, now_ns);
        }
        if tx_connected { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(tx_connected);

    var batch2: u8[>..] = [];
    build_coalesced_40_batch(topic, "quic-40", true, batch2);
    let sid, ok_st = ie::endpoint_open_uni_stream(ep_tx, cid_tx);
    assert(ok_st);
    let written, ok_w = ie::endpoint_stream_write(ep_tx, cid_tx, sid, batch2[..], false);
    assert(ok_w && written == batch2.len);
    for _ in 3 {
        ie::endpoint_step(ep_tx, now_ns);
        now_ns += 1000000;
    }

    var got_quic = false;
    for _ in 30 {
        ie::endpoint_step(ep_rx, now_ns);
        ie::endpoint_step(ep_tx, now_ns);
        while ie::endpoint_poll_event(ep_rx, ev) {
            let _ = ip::gossip_on_endpoint_event(node_rx, ep_rx, ev, now_ns);
        }
        if ip::gossip_poll_delivered(node_rx, deliv) {
            assert(deliv.content[..] == "quic-40");
            got_quic = true;
            break;
        }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(got_quic && node_rx.prune_rx_count == 78);
    for i in node_rx.streams.len {
        if node_rx.streams[i].active { assert(node_rx.streams[i].rx_len == 0); }
    }
}

fn test_cache_eviction_and_rx_rejection_edges() {
    let topic = ip::gossip_topic_from_name("swarm:cache-edge");
    var ep = ie::Endpoint { .. };
    var node = ip::GossipNode { .. };
    ip::gossip_node_init(node, ep, ip::GossipConfig { .. });
    assert(ip::gossip_subscribe(node, ep, topic));

    // Fill cache beyond GOSSIP_MSG_CACHE_CAP (32) and verify oldest slot evicts cleanly.
    var first_mid = ip::GossipMsgId { .. };
    var last_mid = ip::GossipMsgId { .. };
    for k in 35 {
        var buf: u8[..32] = [];
        assert(buf.try_set("cache-entry-"));
        let _ = buf.try_push((0x30 + (k / 10)) as u8);
        let _ = buf.try_push((0x30 + (k % 10)) as u8);
        let mid = ip::gossip_content_msg_id(buf[..]);
        if k == 0 { first_mid = mid; }
        last_mid = mid;
        ip::gossip_store_cached_msg(node, topic, mid, buf[..], (1000 + k) as u64);
    }
    var out_t: u8[32]     = [0; 32];
    var out_c: u8[..4096] = [];
    assert(!ip::gossip_lookup_cached_msg(node, first_mid, out_t, out_c));
    assert(ip::gossip_lookup_cached_msg(node, last_mid, out_t, out_c));
    assert(out_c[..] == "cache-entry-34" && core::ct_eq_bytes(out_t[..], topic[..]));

    // Truncated stream header RX (<33B) with fin_seen=true rejects and frees slot cleanly.
    let sidx = ip::alloc_gossip_stream_slot(node, 555, 9);
    assert(sidx >= 0);
    let base = ip::GOSSIP_ARENA_RX_BASE + sidx * ip::GOSSIP_MAX_STREAM_RX;
    node.arena[base] = 0xAA;
    node.streams[sidx].rx_len = 1;
    node.streams[sidx].fin_seen = true;
    var f_out = ip::GossipFrame { .. };
    assert(!ip::pop_gossip_stream_frame(node, ep, sidx, f_out));
    assert(node.rejected_frames == 1 && !node.streams[sidx].active);
}

fn test_gossip_audit_regressions() {
    let _, id1 = make_peer_key(0x75);
    let topic = ip::gossip_topic_from_name("swarm:audit-reg");
    var ep = ie::Endpoint { .. };
    var node = ip::GossipNode { .. };
    let gcfg = ip::GossipConfig { .. };
    ip::gossip_node_init(node, ep, gcfg);

    // PROT_C04: full tx_queue pre-check and handle_partial_gossip_write overflow cleanup.
    for k in ip::GOSSIP_MAX_TX_QUEUE {
        let tx_s = ip::GossipTxSlot { active: true, topic: topic, tx_seq: (k + 1) as u64, .. };
        assert(node.tx_queue.try_push(tx_s));
    }
    assert(!ip::has_free_tx_queue_slot(node));
    var conn_s = ip::GossipConn {
        active: true, connected: true, conn_id: 42, remote_id: id1, ..
    };
    assert(conn_s.topic_streams.try_push(
        ip::GossipTopicTxStream { active: true, topic: topic, stream_id: 4 },
    ));
    assert(node.conns.try_push(conn_s));
    assert(!ip::handle_partial_gossip_write(node, ep, id1, topic, 0, 42, 4));
    assert(!node.conns[0].topic_streams[0].active);

    // PROT_C07: evict_known_peer_slot preserves connected peers over disconnected peers.
    for k in ip::GOSSIP_MAX_KNOWN_PEERS {
        let _, pid = make_peer_key((0x80 + k) as u8);
        let kp_s = ip::GossipPeerAddr { active: true, peer: pid, .. };
        assert(node.known_peers.try_push(kp_s));
    }
    let connected_pid = node.known_peers[0].peer;
    node.conns[0].remote_id = connected_pid;
    let _, id_fresh = make_peer_key(0xF1);
    let fresh_kp = ip::GossipPeerAddr { active: true, peer: id_fresh, .. };
    assert(ip::evict_known_peer_slot(node, fresh_kp));
    assert(core::ct_eq_bytes(node.known_peers[0].peer.bytes[..], connected_pid.bytes[..]));
}

fn test_neighbors_scope_and_multi_topic() {
    var ep_a, node_a = make_gossip_ep(0x91);
    var ep_b, node_b = make_gossip_ep(0x92);
    let _, id_c = make_peer_key(0x93);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);
    node_b.cfg.max_active = 4;

    let t1 = ip::gossip_topic_from_name("swarm:multi-1");
    let t2 = ip::gossip_topic_from_name("swarm:multi-2");
    var now_ns: u64 = 1000000000;
    assert(ip::gossip_subscribe(node_b, ep_b, t1));
    assert(ip::gossip_subscribe(node_b, ep_b, t2));

    var boot_b: ib::EndpointAddr[..1] = [];
    assert(boot_b.try_push(ie::endpoint_addr(ep_b)));
    assert(ip::gossip_join(node_a, ep_a, t1, boot_b[..], now_ns));
    assert(ip::gossip_join(node_a, ep_a, t2, boot_b[..], now_ns));

    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if ip::gossip_active_peer_count(node_a, t1) == 1
            && ip::gossip_active_peer_count(node_a, t2) == 1
            && ip::gossip_active_peer_count(node_b, t1) == 1
            && ip::gossip_active_peer_count(node_b, t2) == 1 {
            break;
        }
    }
    assert(ip::gossip_active_peer_count(node_a, t1) == 1);
    assert(ip::gossip_active_peer_count(node_a, t2) == 1);
    assert(ip::gossip_active_peer_count(node_b, t1) == 1);
    assert(ip::gossip_active_peer_count(node_b, t2) == 1);

    // Multi-topic per-connection uni streams deliver both t1 (Neighbors) and t2 (Swarm).
    let _, ok_n = ip::gossip_broadcast_neighbors(node_a, ep_a, t1, "direct-only", now_ns);
    assert(ok_n);
    let _, ok_t2 = ip::gossip_broadcast(node_a, ep_a, t2, "topic-two-ok", now_ns);
    assert(ok_t2);

    var b_t1 = false;
    var b_t2 = false;
    var deliv = ip::GossipDeliveredEvent { .. };
    for _ in 40 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        while ip::gossip_poll_delivered(node_b, deliv) {
            if core::ct_eq_bytes(deliv.topic[..], t1[..]) && deliv.content[..] == "direct-only" {
                assert(deliv.scope == ip::GossipDeliveryScope.Neighbors);
                b_t1 = true;
            }
            if core::ct_eq_bytes(deliv.topic[..], t2[..]) && deliv.content[..] == "topic-two-ok" {
                assert(deliv.scope == ip::GossipDeliveryScope.Swarm);
                b_t2 = true;
            }
        }
        if b_t1 && b_t2 { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(b_t1 && b_t2);

    // Verify `Neighbors` scope is never forwarded to another active peer on the topic.
    let tidx_t1 = ip::find_gossip_topic_idx(node_b, t1);
    assert(ip::add_active_peer(node_b, ep_b, tidx_t1, id_c, now_ns));
    let nb_f = make_gossip_msg_frame(t1, ip::GossipDeliveryScope.Neighbors, 0, "nb-no-fwd");
    ip::dispatch_gossip_frame(node_b, ep_b, ep_a.local_id, nb_f, now_ns);
    assert(ip::gossip_poll_delivered(node_b, deliv));
    assert(deliv.scope == ip::GossipDeliveryScope.Neighbors && deliv.content[..] == "nb-no-fwd");
    assert(!ip::has_pending_tx_for_topic_peer(node_b, id_c, t1));
}

fn main() {
    test_wire_codecs_and_signing();
    test_malformed_and_forged_rejections();
    test_replay_ring_protection();
    test_hyparview_active_passive_failover();
    test_four_node_quic_gossip_swarm();
    test_tx_queue_slot_reuse_fifo_order();
    test_forward_join_non_overwrite();
    test_coalesced_stream_drain_over_32();
    test_cache_eviction_and_rx_rejection_edges();
    test_gossip_audit_regressions();
    test_neighbors_scope_and_multi_topic();
    print("IROH_GOSSIP_OK\n");
}
