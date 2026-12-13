// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of `/iroh-gossip/1` wire codecs, Ed25519 event signing, replay guard,
// HyParView active/passive failover, and 4-node RPK QUIC Plumtree broadcast/repair.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_GOSSIP_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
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

fn assert_frame_roundtrip(frame: const ip::GossipFrame&) {
    var wire: u8[>..] = [];
    assert(ip::encode_gossip_frame(frame, wire));
    let dec, ok = ip::decode_gossip_frame(wire[..]);
    assert(ok);
    assert(dec.kind == frame.kind);
    assert(core::ct_eq_bytes(dec.topic[..], frame.topic[..]));
    assert(core::ct_eq_bytes(dec.sender.bytes[..], frame.sender.bytes[..]));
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

    var join_f = ip::GossipFrame {
        kind:          ip::GossipFrameKind.Join,
        topic:         topic,
        sender:        id1,
        has_peer_addr: true,
        peer_port:     4433,
        ..
    };
    assert(join_f.peer_ip.try_set("127.0.0.1"));
    var fj_f = ip::GossipFrame {
        kind:   ip::GossipFrameKind.ForwardJoin,
        topic:  topic,
        sender: id2,
        ttl:    3,
        ..
    };
    var nb_f = ip::GossipFrame {
        kind:     ip::GossipFrameKind.Neighbor,
        topic:    topic,
        sender:   id1,
        priority: ip::NeighborPriority.High,
        ..
    };
    let dc_f = ip::GossipFrame {
        kind:                  ip::GossipFrameKind.Disconnect,
        topic:                 topic,
        sender:                id1,
        wait_before_reconnect: true,
        ..
    };
    let msg_f = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  topic,
        sender: id1,
        event:  ev,
        ..
    };
    var ih_f = ip::GossipFrame { kind: ip::GossipFrameKind.IHave, topic: topic, sender: id1, .. };
    assert(ih_f.msg_ids.try_push(mid));
    var iw_f = ip::GossipFrame { kind: ip::GossipFrameKind.IWant, topic: topic, sender: id1, .. };
    assert(iw_f.msg_ids.try_push(mid));
    let gr_f = ip::GossipFrame {
        kind:       ip::GossipFrameKind.Graft,
        topic:      topic,
        sender:     id1,
        has_msg_id: true,
        msg_id:     mid,
        ..
    };
    let pr_f = ip::GossipFrame { kind: ip::GossipFrameKind.Prune, topic: topic, sender: id1, .. };

    assert_frame_roundtrip(join_f);
    assert_frame_roundtrip(fj_f);
    assert_frame_roundtrip(nb_f);
    assert_frame_roundtrip(dc_f);
    assert_frame_roundtrip(msg_f);
    assert_frame_roundtrip(ih_f);
    assert_frame_roundtrip(iw_f);
    assert_frame_roundtrip(gr_f);
    assert_frame_roundtrip(pr_f);

    // Coalesced two-frame cursor decode check.
    var coal: u8[>..] = [];
    assert(ip::encode_gossip_frame(join_f, coal));
    let f1_end = coal.len;
    assert(ip::encode_gossip_frame(msg_f, coal));
    var cidx: i64 = 0;
    var dec1 = ip::GossipFrame { .. };
    var dec2 = ip::GossipFrame { .. };
    assert(ip::decode_gossip_frame_cursor(coal[..], cidx, dec1));
    assert(cidx == f1_end && dec1.has_peer_addr && dec1.peer_port == 4433);
    assert(ip::decode_gossip_frame_cursor(coal[..], cidx, dec2));
    assert(cidx == coal.len && dec2.event.payload[..] == "dom-ready");
}

fn test_malformed_and_forged_rejections() {
    let sk1, id1 = make_peer_key(0x31);
    let _, id2 = make_peer_key(0x32);
    let topic = ip::gossip_topic_from_name("swarm:reject");
    let ev, _, ok_sig = ip::gossip_sign_event(sk1, topic, 7, "valid-payload");
    assert(ok_sig);

    // Tampered payload, seq, topic, sender, and signature must fail verification.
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
    let valid_f = ip::GossipFrame {
        kind:   ip::GossipFrameKind.Prune,
        topic:  topic,
        sender: id1,
        ..
    };
    var wire: u8[>..] = [];
    assert(ip::encode_gossip_frame(valid_f, wire));

    var bad_magic = wire;
    bad_magic[4] = 0x00;
    let _, ok_bm = ip::decode_gossip_frame(bad_magic[..]);
    assert(!ok_bm);

    var bad_tag = wire;
    bad_tag[6] = 99;
    let _, ok_bt = ip::decode_gossip_frame(bad_tag[..]);
    assert(!ok_bt);

    var bad_pk = wire;
    for i in 32 { bad_pk[4 + 35 + i] = 0xFF; }
    let _, ok_pk = ip::decode_gossip_frame(bad_pk[..]);
    assert(!ok_pk);

    // Cursor rollback on truncated frame keeps `idx` unchanged.
    var idx: i64 = 1;
    var out_f = ip::GossipFrame { .. };
    assert(!ip::decode_gossip_frame_cursor(wire[..wire.len - 2], idx, out_f));
    assert(idx == 1);

    // Empty IHave rejected on encode & decode; GossipMsg topic mismatch rejected.
    let empty_ih = ip::GossipFrame {
        kind:   ip::GossipFrameKind.IHave,
        topic:  topic,
        sender: id1,
        ..
    };
    var tmp_w: u8[>..] = [];
    assert(!ip::encode_gossip_frame(empty_ih, tmp_w));
    var mismatch_msg = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  ip::gossip_topic_from_name("other:topic"),
        sender: id1,
        event:  ev,
        ..
    };
    assert(!ip::encode_gossip_frame(mismatch_msg, tmp_w));
}

fn test_replay_ring_protection() {
    let sk_srv, _ = make_peer_key(0x41);
    let sk_cli, id_cli = make_peer_key(0x42);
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

    // Inject forged frame through handler: must increment invalid_signatures and never deliver.
    let ev1, mid1, ok1 = ip::gossip_sign_event(sk_cli, topic, 1, "msg-1");
    assert(ok1);
    var forged_ev = ev1;
    forged_ev.scope_sig[5] ^= 0xFF;
    let forged_f = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  topic,
        sender: id_cli,
        event:  forged_ev,
        ..
    };
    ip::dispatch_gossip_frame(node, ep_srv, id_cli, forged_f, 1000);
    assert(node.invalid_signatures == 1 && node.rejected_frames == 1);
    var deliv = ip::GossipDeliveredEvent { .. };
    assert(!ip::gossip_poll_delivered(node, deliv));

    // Deliver seq=1 once, duplicate seq=1 must be pruned/ignored, then evict past 64 and replay.
    let good1 = ip::GossipFrame {
        kind: ip::GossipFrameKind.GossipMsg, topic: topic, sender: id_cli, event: ev1, ..
    };
    ip::dispatch_gossip_frame(node, ep_srv, id_cli, good1, 2000);
    assert(ip::gossip_has_seen_msg(node, topic, mid1));
    assert(ip::gossip_poll_delivered(node, deliv) && deliv.event.payload[..] == "msg-1");

    ip::dispatch_gossip_frame(node, ep_srv, id_cli, good1, 3000);
    assert(node.duplicate_msgs == 1 && !ip::gossip_poll_delivered(node, deliv));

    for k in 65 {
        let s = (k + 2) as u64;
        let evk, _, okk = ip::gossip_sign_event(sk_cli, topic, s, "fill-ring");
        assert(okk);
        let fk = ip::GossipFrame {
            kind: ip::GossipFrameKind.GossipMsg, topic: topic, sender: id_cli, event: evk, ..
        };
        ip::dispatch_gossip_frame(node, ep_srv, id_cli, fk, 4000 + (k as u64) * 10);
        assert(ip::gossip_poll_delivered(node, deliv));
    }
    assert(!ip::gossip_has_seen_msg(node, topic, mid1));
    ip::dispatch_gossip_frame(node, ep_srv, id_cli, good1, 9000);
    assert(node.replayed_frames == 1 && !ip::gossip_poll_delivered(node, deliv));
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
    assert(ip::gossip_active_peer_count(node_a, topic) == 1);
    assert(ip::gossip_passive_peer_count(node_a, topic) == 1);

    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        step_ep_gossip_one(ep_c, node_c, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if ip::gossip_active_peer_count(node_b, topic) == 1 { break; }
    }
    assert(ip::gossip_active_peer_count(node_b, topic) == 1);

    // B disconnects cleanly -> A must failover to passive peer C and reach C on broadcast.
    assert(ip::gossip_leave(node_b, ep_b, topic, now_ns));
    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        step_ep_gossip_one(ep_c, node_c, now_ns);
        now_ns += 5000000;
        sleep_ms(1);
        if node_a.failover_promotions >= 1 && ip::gossip_active_peer_count(node_c, topic) == 1 {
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
    assert(got_c && deliv_c.event.payload[..] == "failover-ok");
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
        if ev.event.payload[..] == want {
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

    // M2 arrives via lazy IHave -> C timer triggers IWant + Graft -> C delivers & heals tree.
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
        if c_got_m2 && (node_b.graft_rx_count + node_d.graft_rx_count) > 0
            && (node_b.iwant_rx_count + node_d.iwant_rx_count) > 0 {
            break;
        }
    }
    assert(c_got_m2);
    assert(node_c.ihave_rx_count > 0);
    assert((node_b.iwant_rx_count + node_d.iwant_rx_count) > 0);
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

    let sk_a, _ = make_peer_key(0x61);
    let _, id_dummy = make_peer_key(0x63);
    let prune_dummy = ip::GossipFrame {
        kind:   ip::GossipFrameKind.Prune,
        topic:  topic,
        sender: node_a.local_id,
        ..
    };
    assert(ip::gossip_send_frame_to_peer(node_a, ep_a, id_dummy, prune_dummy, now_ns));

    let ev1, _, ok1 = ip::gossip_sign_event(sk_a, topic, 1, "tx-first");
    let ev2, _, ok2 = ip::gossip_sign_event(sk_a, topic, 2, "tx-second");
    assert(ok1 && ok2);
    let f1 = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  topic,
        sender: node_a.local_id,
        event:  ev1,
        ..
    };
    let f2 = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  topic,
        sender: node_a.local_id,
        event:  ev2,
        ..
    };
    assert(ip::gossip_send_frame_to_peer(node_a, ep_a, node_b.local_id, f1, now_ns));
    ip::clear_peer_tx_queue(node_a, id_dummy);
    assert(ip::gossip_send_frame_to_peer(node_a, ep_a, node_b.local_id, f2, now_ns));

    assert(node_a.tx_queue[0].active && node_a.tx_queue[1].active);
    assert(node_a.tx_queue[1].tx_seq < node_a.tx_queue[0].tx_seq);
    assert(ip::has_earlier_tx_for_peer(node_a, 0, node_b.local_id));
    assert(!ip::flush_single_tx_slot(node_a, ep_a, 0));

    var count: i64 = 0;
    var deliv = ip::GossipDeliveredEvent { .. };
    for _ in 60 {
        step_ep_gossip_one(ep_a, node_a, now_ns);
        step_ep_gossip_one(ep_b, node_b, now_ns);
        while ip::gossip_poll_delivered(node_b, deliv) {
            if count == 0 {
                assert(deliv.event.seq == 1 && deliv.event.payload[..] == "tx-first");
            } else if count == 1 {
                assert(deliv.event.seq == 2 && deliv.event.payload[..] == "tx-second");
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
        kind:          ip::GossipFrameKind.Join,
        topic:         topic,
        sender:        id_active,
        has_peer_addr: true,
        peer_port:     4422,
        ..
    };
    assert(join_a.peer_ip.try_set("127.0.0.1"));
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_active, join_a, 2000);

    var spoof_v = ip::GossipFrame {
        kind:          ip::GossipFrameKind.ForwardJoin,
        topic:         topic,
        sender:        id_victim,
        ttl:           1,
        has_peer_addr: true,
        peer_port:     9999,
        ..
    };
    assert(spoof_v.peer_ip.try_set("198.51.100.99"));
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_evil, spoof_v, 3000);

    let got_v, ok_v = ip::lookup_gossip_peer_addr(node_srv, id_victim);
    assert(ok_v && got_v.ip_addrs.len == 1 && got_v.ip_addrs[0].port == 4411);

    var spoof_a = spoof_v;
    spoof_a.sender = id_active;
    spoof_a.ttl = 0;
    spoof_a.peer_port = 8888;
    assert(spoof_a.peer_ip.try_set("198.51.100.88"));
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_evil, spoof_a, 4000);

    let got_a, ok_a = ip::lookup_gossip_peer_addr(node_srv, id_active);
    assert(ok_a && got_a.ip_addrs.len == 1 && got_a.ip_addrs[0].port == 4422);

    var valid_fj = ip::GossipFrame {
        kind:          ip::GossipFrameKind.ForwardJoin,
        topic:         topic,
        sender:        id_new,
        ttl:           0,
        has_peer_addr: true,
        peer_port:     4433,
        ..
    };
    assert(valid_fj.peer_ip.try_set("127.0.0.1"));
    ip::dispatch_gossip_frame(node_srv, ep_srv, id_evil, valid_fj, 5000);

    let got_n, ok_n = ip::lookup_gossip_peer_addr(node_srv, id_new);
    assert(ok_n && got_n.ip_addrs.len == 1 && got_n.ip_addrs[0].port == 4433);
}

fn build_coalesced_40_batch(
    sk:      const ib::SecretKey&,
    sender:  const ib::EndpointId&,
    topic:   const u8[32]&,
    seq:     u64,
    payload: const u8[:],
    out:     u8[>..]&,
) {
    out.clear();
    let pf = ip::GossipFrame { kind: ip::GossipFrameKind.Prune, topic: topic, sender: sender, .. };
    for _ in 39 {
        assert(ip::encode_gossip_frame(pf, out));
    }
    let ev, _, ok_s = ip::gossip_sign_event(sk, topic, seq, payload);
    assert(ok_s);
    let mf = ip::GossipFrame {
        kind:   ip::GossipFrameKind.GossipMsg,
        topic:  topic,
        sender: sender,
        event:  ev,
        ..
    };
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

    let sk_tx, _ = make_peer_key(0x81);
    var batch1: u8[>..] = [];
    build_coalesced_40_batch(sk_tx, node_tx.local_id, topic, 1, "coalesced-40", batch1);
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
    assert(deliv.event.payload[..] == "coalesced-40");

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
    build_coalesced_40_batch(sk_tx, node_tx.local_id, topic, 2, "quic-40", batch2);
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
            assert(deliv.event.payload[..] == "quic-40");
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
    let sk1, id1 = make_peer_key(0x71);
    let _, id2 = make_peer_key(0x72);
    let topic = ip::gossip_topic_from_name("swarm:cache-edge");
    var ep = ie::Endpoint { .. };
    var node = ip::GossipNode { .. };
    ip::gossip_node_init(node, ep, ip::GossipConfig { .. });
    assert(ip::gossip_subscribe(node, ep, topic));

    // Fill cache beyond GOSSIP_MSG_CACHE_CAP (32) and verify oldest slot evicts cleanly.
    var first_mid = ip::GossipMsgId { .. };
    var last_mid = ip::GossipMsgId { .. };
    for k in 35 {
        let ev, mid, ok_s = ip::gossip_sign_event(sk1, topic, (k + 1) as u64, "cache-entry");
        assert(ok_s);
        if k == 0 { first_mid = mid; }
        last_mid = mid;
        ip::gossip_store_cached_msg(node, mid, ev, (1000 + k) as u64);
    }
    var out_ev = ip::GossipEventPayload { .. };
    assert(!ip::gossip_lookup_cached_msg(node, first_mid, out_ev));
    assert(ip::gossip_lookup_cached_msg(node, last_mid, out_ev));

    // Truncated stream RX (<4B) with fin_seen=true rejects and frees slot; overflow rejects too.
    let sidx = ip::alloc_gossip_stream_slot(node, 555, 9);
    assert(sidx >= 0);
    let base = ip::GOSSIP_ARENA_RX_BASE + sidx * ip::GOSSIP_MAX_STREAM_RX;
    node.arena[base] = 0xAA;
    node.streams[sidx].rx_len = 1;
    node.streams[sidx].fin_seen = true;
    var f_out = ip::GossipFrame { .. };
    assert(!ip::pop_gossip_stream_frame(node, ep, sidx, f_out));
    assert(node.rejected_frames == 1 && !node.streams[sidx].active);

    // GossipMsg with mismatched inner event topic is rejected without panicking.
    let bad_topic = ip::gossip_topic_from_name("wrong");
    let ev_bad, _, ok_b = ip::gossip_sign_event(sk1, bad_topic, 1, "m");
    assert(ok_b);
    let bad_f = ip::GossipFrame {
        kind: ip::GossipFrameKind.GossipMsg, topic: topic, sender: id2, event: ev_bad, ..
    };
    var bad_wire: u8[>..] = [];
    assert(!ip::encode_gossip_frame(bad_f, bad_wire));
}

fn test_gossip_audit_regressions() {
    let _, id1 = make_peer_key(0x75);
    var ep = ie::Endpoint { .. };
    var node = ip::GossipNode { .. };
    let gcfg = ip::GossipConfig { .. };
    ip::gossip_node_init(node, ep, gcfg);

    // PROT_C04: full tx_queue pre-check and handle_partial_gossip_write overflow cleanup.
    for k in ip::GOSSIP_MAX_TX_QUEUE {
        let tx_s = ip::GossipTxSlot { active: true, tx_seq: (k + 1) as u64, .. };
        assert(node.tx_queue.try_push(tx_s));
    }
    assert(!ip::has_free_tx_queue_slot(node));
    let conn_s = ip::GossipConn {
        active: true, connected: true, conn_id: 42, remote_id: id1, has_tx_stream: true, ..
    };
    assert(node.conns.try_push(conn_s));
    assert(!ip::handle_partial_gossip_write(node, ep, id1, 0, 42, 4));
    assert(!node.conns[0].has_tx_stream);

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
    print("IROH_GOSSIP_OK\n");
}
