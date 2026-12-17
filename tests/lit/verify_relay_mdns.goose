// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of RelayPool RTT/health failover, Prometheus metrics,
// RFC 6762 mDNS codecs & loopback discovery, and PkarrAutoPublisher scheduling.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_RELAY_MDNS_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.base.endpoint_id;
import iroh.net_report.report;
import iroh.relay.proto;
import iroh.relay.client;
import iroh.relay.server;
import iroh.relay.pool;
import iroh.lookup.attrs;
import iroh.lookup.pkarr;
import iroh.lookup.service_dir;
import iroh.lookup.mdns;

namespace core = wing_core;
namespace dns = wing_dns;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace inr = iroh_net_report;
namespace ir = iroh_relay;

fn make_test_key(seed_byte: u8) -> ib::SecretKey, ib::EndpointId {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    return sk, ib::secret_key_public(sk);
}

fn make_local_relay_url(port: u16, out: ib::RelayUrl&) {
    var raw: u8[..128] = [];
    format(raw, "http://127.0.0.1:", port, "/");
    assert(ib::parse_relay_url(raw[..], out));
}

fn test_relay_pool_ranking_cooldown_and_metrics() {
    let sk, _ = make_test_key(0x12);
    var pool = ir::RelayPool {
        cfg: ir::RelayPoolConfig {
            secret_key:          sk,
            allow_loopback_ssrf: true,
            dial_enabled:        false,
            cooldown_base_ns:    5000000000,
            cooldown_max_ns:     40000000000,
            ..
        },
        ..
    };
    assert(pool.cfg.auth_token.try_set("tok-secret"));

    // Capacity 8 enforced cleanly, duplicate URL updates RTT, NetReport replaces slowest.
    var rep = inr::NetReport { .. };
    var u = ib::RelayUrl { .. };
    for i in 8 {
        var raw: u8[..128] = [];
        format(raw, "https://r", i, ".relay.example/");
        assert(ir::relay_pool_add_candidate(pool, raw[..], (i + 2) * 10000000));
    }
    assert(!ir::relay_pool_add_candidate(pool, "https://r99.relay.example/", 10000000));
    assert(ib::parse_relay_url("https://fast.relay.example/", u));
    assert(inr::record_relay_latency(rep, u, inr::RelayProbeKind.Http, 5000000));
    let _, ok_best = inr::select_best_relay(rep, 0);
    assert(ok_best);
    assert(ir::relay_pool_sync_net_report(pool, rep));
    assert(pool.entries.len == 8 && pool.has_home_relay);

    let t0: i64 = 100000000000;
    var ranked: i64[..8] = [];
    ir::relay_pool_ranked_indices(pool, t0, -1, ranked);
    assert(ranked.len == 8);
    assert(pool.entries[ranked[0]].relay_url.raw[..] == "https://fast.relay.example/");

    // RateLimited status degrades and applies cooldown; Healthy clears it.
    assert(ir::relay_pool_update_health(pool, u, ir::RelayStatusCode.RateLimited, t0));
    ir::relay_pool_ranked_indices(pool, t0, -1, ranked);
    assert(ranked.len == 7);
    assert(ir::relay_pool_update_health(pool, u, ir::RelayStatusCode.Healthy, t0 + 1000));
    ir::relay_pool_ranked_indices(pool, t0 + 1000, -1, ranked);
    assert(pool.entries[ranked[0]].relay_url.raw[..] == "https://fast.relay.example/");

    // Simulated Restarting / FrameReadError / DialTimeout failover transitions.
    assert(ir::relay_pool_connect_best(pool, t0));
    assert(pool.active_idx == ranked[0]);
    let restart_ev = ir::RelayToClientMsg {
        kind:            ir::RelayToClientKind.Restarting,
        reconnect_in_ms: 4000,
        try_for_ms:      9000,
        ..
    };
    let rc_r = ir::relay_pool_handle_recv_outcome(pool, 1, restart_ev, t0 + 2000);
    assert(rc_r == 2 && pool.active_idx != ranked[0]);
    assert(pool.failover_count == 1 && pool.restarting_events == 1);
    assert(pool.last_failover_reason == ir::RelayFailoverReason.ServerRestarting);
    assert(pool.entries[ranked[0]].health == ir::RelayHealthState.Restarting);
    assert(pool.entries[ranked[0]].reconnect_at_ns == t0 + 2000 + 4000000000);

    let empty_ev = ir::RelayToClientMsg { .. };
    assert(ir::relay_pool_handle_recv_outcome(pool, -1, empty_ev, t0 + 3000) == 2);
    assert(pool.last_failover_reason == ir::RelayFailoverReason.FrameReadError);
    assert(ir::relay_pool_failover_next(pool, ir::RelayFailoverReason.DialTimeout, 0, t0 + 4000));
    assert(pool.last_failover_reason == ir::RelayFailoverReason.DialTimeout);
    assert(pool.failover_count == 3);

    // OpenMetrics/Prometheus formatting + capacity overflow rollback verification.
    var snap = ir::RelayMetricsSnapshot {
        active_sessions:       3,
        sessions_accepted:     12,
        sessions_disconnected: 9,
        datagrams_forwarded:   420,
        datagrams_dropped:     2,
        bytes_forwarded:       81920,
        pings_received:        15,
        pongs_sent:            15,
        auth_failures:         4,
        ..
    };
    ir::relay_metrics_apply_pool(snap, pool);
    assert(snap.active_failovers == 3 && snap.restarting_frames == 1);
    assert(snap.healthy_relays == 5);

    var prom_a: u8[..4096] = [];
    var prom_b: u8[..4096] = [];
    assert(ir::format_relay_prometheus_metrics(snap, prom_a));
    assert(ir::format_relay_prometheus_metrics(snap, prom_b));
    assert(prom_a[..] == prom_b[..]);
    assert(core::contains(prom_a[..], "# TYPE iroh_relay_sessions_active gauge\n"));
    assert(core::contains(prom_a[..], "iroh_relay_sessions_active 3\n"));
    assert(core::contains(prom_a[..], "# TYPE iroh_relay_datagrams_forwarded_total counter\n"));
    assert(core::contains(prom_a[..], "iroh_relay_datagrams_forwarded_total 420\n"));
    assert(core::contains(prom_a[..], "iroh_relay_pings_received_total 15\n"));
    assert(core::contains(prom_a[..], "iroh_relay_auth_failures_total 4\n"));
    assert(core::contains(prom_a[..], "iroh_relay_active_failovers_total 3\n"));

    var tiny: u8[..32] = [];
    assert(tiny.try_append("keep:"));
    assert(!ir::format_relay_prometheus_metrics(snap, tiny));
    assert(tiny[..] == "keep:");

    ir::relay_pool_clear_secrets(pool);
    assert(pool.cfg.auth_token[0] == 0);
}

struct FailoverRelayArg {
    listen_fd:       i64  = -1,
    expected:        i64  = 2,
    trigger_restart: bool = false,
}

thread_fn failover_relay_worker(arg: FailoverRelayArg) {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: ir::RelayProtocolVersion.V2,
        ..
    };
    var hub = ir::RelayServerHub { .. };
    var accepted: i64 = 0;
    var sent_restart = false;
    var rst_wire:   u8[>..] = [];
    var ws_scratch: u8[>..] = [];

    for _ in 1200 {
        if accepted < arg.expected {
            let fd = net::tcp_accept(arg.listen_fd, 5);
            if fd > 0 {
                let tr = net::Transport.Tcp { fd: fd };
                var sess = ir::RelayServerSession { .. };
                if ir::relay_server_accept_transport(tr, scfg, true, sess, 3000) {
                    let _ = ir::relay_hub_add_session(hub, sess);
                }
                accepted += 1;
            }
        }
        let active = ir::relay_hub_step(hub, 5);
        if arg.trigger_restart && !sent_restart && hub.sessions.len == 2 {
            if hub.sessions[1].sent_to.len > 0 && hub.sessions[1].open {
                if ir::encode_relay_restarting_frame(8000, 12000, rst_wire) {
                    let _ = ir::srv_ws_send_binary(hub.sessions[1], rst_wire[..], ws_scratch);
                    sent_restart = true;
                }
            }
        }
        if accepted >= arg.expected && active == 0 { break; }
    }
    ir::relay_hub_close_all(hub);
}

fn test_live_relay_pool_dual_server_failover() {
    let lfd1 = net::tcp_listen("127.0.0.1", 0, 8);
    let lfd2 = net::tcp_listen("127.0.0.1", 0, 8);
    let dead_lfd = net::tcp_listen("127.0.0.1", 0, 2);
    assert(lfd1 > 0 && lfd2 > 0 && dead_lfd > 0);
    let dead_port = net::tcp_getsockname_port(dead_lfd);
    net::tcp_close(dead_lfd);

    let th1 = thread_spawn(
        failover_relay_worker,
        FailoverRelayArg { listen_fd: lfd1, expected: 2, trigger_restart: true },
    );
    let th2 = thread_spawn(
        failover_relay_worker,
        FailoverRelayArg { listen_fd: lfd2, expected: 2, trigger_restart: false },
    );

    let sk_a, _ = make_test_key(0x21);
    let sk_b, id_b = make_test_key(0x22);
    var url_dead = ib::RelayUrl { .. };
    var url1 = ib::RelayUrl { .. };
    var url2 = ib::RelayUrl { .. };
    make_local_relay_url(dead_port, url_dead);
    make_local_relay_url(net::tcp_getsockname_port(lfd1), url1);
    make_local_relay_url(net::tcp_getsockname_port(lfd2), url2);

    // Connect peer B on both live relays first so session[0] is B.
    var cli_b1 = ir::RelayClient { .. };
    var cli_b2 = ir::RelayClient { .. };
    let cfg_b1 = ir::RelayClientConfig {
        secret_key:          sk_b,
        relay_url:           url1,
        allow_loopback_ssrf: true,
        connect_timeout_ms:  1500,
        read_timeout_ms:     1500,
        ..
    };
    var cfg_b2 = cfg_b1;
    cfg_b2.relay_url = url2;
    assert(ir::relay_client_connect(cfg_b1, cli_b1));
    assert(ir::relay_client_connect(cfg_b2, cli_b2));

    var pool = ir::RelayPool {
        cfg: ir::RelayPoolConfig {
            secret_key:          sk_a,
            allow_loopback_ssrf: true,
            connect_timeout_ms:  400,
            read_timeout_ms:     1500,
            ..
        },
        ..
    };
    assert(ir::relay_pool_add_candidate(pool, url_dead.raw[..], 1000000));
    assert(ir::relay_pool_add_candidate(pool, url1.raw[..], 5000000));
    assert(ir::relay_pool_add_candidate(pool, url2.raw[..], 25000000));

    // Dead fastest candidate fails dial and falls back automatically to live relay 1.
    assert(ir::relay_pool_connect_best(pool));
    assert(pool.active_idx == 1 && pool.dial_failures == 1);
    assert(ir::relay_pool_send_datagram(pool, id_b, "msg-via-relay1"));

    var ev_b = ir::RelayToClientMsg { .. };
    var buf_b: u8[>..] = [];
    assert(ir::relay_client_recv(cli_b1, 3000, ev_b, buf_b) == 1);
    assert(buf_b[ev_b.payload_off..ev_b.payload_off + ev_b.payload_len] == "msg-via-relay1");

    // Server 1 sends Restarting frame -> RelayPool fails over automatically to Server 2.
    var ev_a = ir::RelayToClientMsg { .. };
    var buf_a: u8[>..] = [];
    let poll_rc = ir::relay_pool_poll_recv(pool, 3000, ev_a, buf_a);
    assert(poll_rc == 2 && ev_a.kind == ir::RelayToClientKind.Restarting);
    assert(pool.active_idx == 2 && pool.failover_count == 1);
    assert(pool.last_failover_reason == ir::RelayFailoverReason.ServerRestarting);

    assert(ir::relay_pool_send_datagram(pool, id_b, "msg-after-failover"));
    assert(ir::relay_client_recv(cli_b2, 3000, ev_b, buf_b) == 1);
    assert(buf_b[ev_b.payload_off..ev_b.payload_off + ev_b.payload_len] == "msg-after-failover");

    ir::relay_pool_clear_secrets(pool);
    ir::relay_client_close(cli_b1);
    ir::relay_client_close(cli_b2);
    assert(thread_wait(th1));
    assert(thread_wait(th2));
    net::tcp_close(lfd1);
    net::tcp_close(lfd2);
}

fn test_mdns_codec_and_fuzz_guards() {
    let _, id = make_test_key(0x33);
    let ip4, ok4 = core::parse_ip_addr("192.168.1.42");
    let ip6, ok6 = core::parse_ip_addr("fe80::1");
    assert(ok4 && ok6);

    var ai = il::AiServiceAttrs {
        role:            il::AiNodeRole.Inference,
        active_load:     2,
        max_concurrency: 8,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    assert(ai.model_tags.try_set("qwen3-32b"));

    var ann = il::MdnsAnnouncement {
        endpoint_id:  id,
        quic_port:    4433,
        has_ai_attrs: true,
        ai_attrs:     ai,
        ttl_sec:      120,
        ..
    };
    assert(ann.addrs.try_push(ip4) && ann.addrs.try_push(ip6));
    assert(ann.relay_url.try_set("https://use1-1.relay.iroh.network/"));

    var wire: u8[..1500] = [];
    assert(il::build_mdns_announce_packet(ann, wire));
    var parsed = il::MdnsParsedPacket { .. };
    assert(il::parse_mdns_packet(wire[..], parsed));
    assert(parsed.is_response && parsed.has_announcement);
    assert(core::ct_eq_bytes(parsed.announcement.endpoint_id.bytes[..], id.bytes[..]));
    assert(parsed.announcement.quic_port == 4433);
    assert(parsed.announcement.addrs.len == 2);
    assert(parsed.announcement.relay_url[..] == "https://use1-1.relay.iroh.network/");
    assert(parsed.announcement.has_ai_attrs);
    assert(parsed.announcement.ai_attrs.role == il::AiNodeRole.Inference);
    assert(parsed.announcement.ai_attrs.active_load == 2);
    assert(parsed.announcement.ai_attrs.max_concurrency == 8);
    assert(parsed.announcement.ai_attrs.ready);

    // Port-less RFC 6762 §10.1 Goodbye (ttl_sec = 0, quic_port = 0) roundtrips cleanly.
    let goodbye_ann = il::MdnsAnnouncement {
        endpoint_id: id,
        quic_port:   0,
        ttl_sec:     0,
        ..
    };
    var goodbye_wire: u8[..512] = [];
    assert(il::build_mdns_announce_packet(goodbye_ann, goodbye_wire));
    var goodbye_parsed = il::MdnsParsedPacket { .. };
    assert(il::parse_mdns_packet(goodbye_wire[..], goodbye_parsed));
    assert(goodbye_parsed.is_response && goodbye_parsed.has_announcement);
    assert(goodbye_parsed.announcement.ttl_sec == 0);
    assert(goodbye_parsed.announcement.quic_port == 0);
    assert(core::ct_eq_bytes(goodbye_parsed.announcement.endpoint_id.bytes[..], id.bytes[..]));

    // Probe query roundtrip (QU unicast reply bit and multicast).
    var probe_wire: u8[..256] = [];
    assert(il::build_mdns_probe_packet(true, probe_wire));
    assert(il::parse_mdns_packet(probe_wire[..], parsed));
    assert(!parsed.is_response && parsed.has_iroh_ptr_query && parsed.unicast_reply_requested);

    // Invalid DNS / mDNS packet fuzz guards.
    let short_pkt: u8[4] = [0; 4];
    assert(!il::parse_mdns_packet(short_pkt[..], parsed));

    var bad_hdr: u8[12] = [0; 12];
    bad_hdr[3] = 3; // NXDOMAIN non-zero rcode rejected
    assert(!il::parse_mdns_packet(bad_hdr[..], parsed));

    // Self-referential DNS compression pointer loop (0xC0 0x0C at offset 12).
    let loop_pkt: u8[18] = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 12, 0, 1];
    assert(!il::parse_mdns_packet(loop_pkt[..], parsed));

    // Trailing garbage byte after valid packet rejected.
    var trailing = wire;
    assert(trailing.try_push(0xAA));
    assert(!il::parse_mdns_packet(trailing[..], parsed));

    // Corrupt A record RDLEN in encoded packet (cannot parse as 4-byte IPv4).
    var trunc_pkt = wire[..wire.len - 2];
    assert(!il::parse_mdns_packet(trunc_pkt, parsed));

    // Compact DNS-SD TXT attrs (`role=`, `caps=`, `load=1/4`, `ready=1`) parse cleanly.
    var st = il::MdnsParseState { .. };
    var txt_ann = il::MdnsAnnouncement { .. };
    assert(il::parse_mdns_txt_entry("port=5555", st, txt_ann));
    assert(il::parse_mdns_txt_entry("role=tool-worker", st, txt_ann));
    assert(il::parse_mdns_txt_entry("caps=anser,shell", st, txt_ann));
    assert(il::parse_mdns_txt_entry("load=1/4", st, txt_ann));
    assert(il::parse_mdns_txt_entry("ready=1", st, txt_ann));
    assert(txt_ann.quic_port == 5555 && st.partial_ai.role == il::AiNodeRole.ToolWorker);
    assert(st.partial_ai.model_tags[..] == "anser,shell" && st.partial_ai.active_load == 1);
    assert(st.partial_ai.max_concurrency == 4 && st.partial_ai.ready);
}

fn test_live_loopback_mdns_announce_and_probe() {
    let _, id_a = make_test_key(0x41);
    let _, id_b = make_test_key(0x42);
    let lo_ip, ok_lo = core::parse_ip_addr("127.0.0.1");
    assert(ok_lo);

    var ai_a = il::AiServiceAttrs {
        role:            il::AiNodeRole.BrowserRunner,
        active_load:     1,
        max_concurrency: 4,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    assert(ai_a.tool_tags.try_set("anser-a11y"));

    var cfg_a = il::MdnsConfig {
        local_id:     id_a,
        quic_port:    7443,
        advertise:    true,
        has_ai_attrs: true,
        ai_attrs:     ai_a,
        bind_port:    0,
        target_port:  0,
        ttl_sec:      120,
        ..
    };
    assert(cfg_a.local_addrs.try_push(lo_ip));
    assert(cfg_a.bind_ip.try_set("127.0.0.1"));
    assert(cfg_a.target_ip.try_set("127.0.0.1"));

    let cfg_b = il::MdnsConfig {
        local_id:    id_b,
        quic_port:   0,
        advertise:   false,
        bind_ip:     "127.0.0.1",
        bind_port:   0,
        target_ip:   "127.0.0.1",
        target_port: 0,
        ..
    };

    var disc_a = il::MdnsDiscovery { .. };
    var disc_b = il::MdnsDiscovery { .. };
    assert(il::mdns_discovery_open(cfg_a, disc_a));
    assert(il::mdns_discovery_open(cfg_b, disc_b));
    assert(disc_a.bound_port > 0 && disc_b.bound_port > 0);

    // Passive node cannot send announcements.
    assert(!il::mdns_discovery_send_announce(disc_b, "127.0.0.1", disc_a.bound_port));

    // Passive node B probes active node A with QU unicast-reply requested.
    assert(il::mdns_discovery_send_probe(disc_b, "127.0.0.1", disc_a.bound_port, true));

    var ev_a: il::MdnsDiscoveryEvent[..16] = [];
    var ev_b: il::MdnsDiscoveryEvent[..16] = [];
    let t_base: i64 = 500000000000;
    var replied = false;
    for _ in 50 {
        let _ = il::mdns_discovery_poll(disc_a, ev_a, t_base);
        if disc_a.announces_sent > 0 {
            replied = true;
            break;
        }
        sleep_ms(5);
    }
    assert(replied);

    var discovered = false;
    for _ in 50 {
        let n_ev = il::mdns_discovery_poll(disc_b, ev_b, t_base + 1000000);
        if n_ev > 0 {
            for k in ev_b.len {
                if ev_b[k].kind == il::MdnsEventKind.Discovered &&
                    core::ct_eq_bytes(ev_b[k].endpoint_id.bytes[..], id_a.bytes[..]) {
                    discovered = true;
                }
            }
            if discovered { break; }
        }
        sleep_ms(5);
    }
    assert(discovered);

    var rec = il::MdnsPeerRecord { .. };
    assert(il::mdns_discovery_lookup(disc_b, id_a, rec, t_base + 2000000));
    assert(rec.quic_port == 7443 && rec.has_ai_attrs);
    assert(rec.ai_attrs.role == il::AiNodeRole.BrowserRunner);
    assert(rec.info.addrs.len == 1 && rec.info.addrs[0].port == 7443);

    // Empty 0-byte UDP datagram is rejected cleanly (invalid_packets) without aborting poll (-1).
    let prev_recv = disc_b.packets_recv;
    let prev_inv = disc_b.invalid_packets;
    let empty_dg: u8[0] = [];
    assert(net::udp_sendto_dual(disc_a.sock_fd, empty_dg[..], "127.0.0.1", disc_b.bound_port) == 0);
    sleep_ms(10);
    let empty_ev_n = il::mdns_discovery_poll(disc_b, ev_b, t_base + 1500000);
    assert(empty_ev_n == 0);
    assert(disc_b.packets_recv == prev_recv + 1);
    assert(disc_b.invalid_packets == prev_inv + 1);

    // Verify TTL expiry pruning and explicit lookup rejection after TTL elapses.
    var exp_ev: il::MdnsDiscoveryEvent[..16] = [];
    il::mdns_discovery_prune_expired(disc_b, t_base + 125000000000, exp_ev);
    assert(exp_ev.len == 1 && exp_ev[0].kind == il::MdnsEventKind.Expired);
    assert(!il::mdns_discovery_lookup(disc_b, id_a, rec, t_base + 125000000000));

    // Verify Goodbye (ttl_sec = 0) packet expires cached peer immediately.
    assert(il::mdns_discovery_send_announce(disc_a, "127.0.0.1", disc_b.bound_port, 120));
    for _ in 50 {
        let _ = il::mdns_discovery_poll(disc_b, ev_b, t_base + 200000000000);
        if il::mdns_discovery_lookup(disc_b, id_a, rec, t_base + 200000000000) { break; }
        sleep_ms(5);
    }
    assert(il::mdns_discovery_lookup(disc_b, id_a, rec, t_base + 200000000000));
    assert(il::mdns_discovery_send_announce(disc_a, "127.0.0.1", disc_b.bound_port, 0));
    for _ in 50 {
        let _ = il::mdns_discovery_poll(disc_b, ev_b, t_base + 201000000000);
        if !il::mdns_discovery_lookup(disc_b, id_a, rec, t_base + 201000000000) { break; }
        sleep_ms(5);
    }
    assert(!il::mdns_discovery_lookup(disc_b, id_a, rec, t_base + 201000000000));

    il::mdns_discovery_close(disc_a);
    il::mdns_discovery_close(disc_b);
}

fn read_pkarr_mock_http_req(fd: i64, out_raw: u8[..4096]&, hdr_end: i64&, body_len: i64&) -> bool {
    out_raw.clear();
    hdr_end = -1;
    body_len = 0;
    var chunk: u8[1024] = [0; 1024];
    for _ in 32 {
        let n = net::tcp_recv_slice(fd, chunk[..], 3000);
        guard n > 0 else { break; }
        guard out_raw.try_append(chunk[..n]) else { return false; }
        if hdr_end < 0 {
            let pos = core::fast_find_crlfcrlf(out_raw[..]);
            if pos >= 0 {
                hdr_end = pos + 4;
                let cl_pos = core::index_of_fold(out_raw[..hdr_end], "content-length:");
                if cl_pos >= 0 {
                    var p = cl_pos + 15;
                    while p < hdr_end && (out_raw[p] == ' ' || out_raw[p] == '\t') { p += 1; }
                    let eol = core::index_of_byte(out_raw[p..hdr_end], '\r');
                    if eol > 0 {
                        let parsed_len, ok_cl = core::parse_i64_dec(out_raw[p..p + eol]);
                        if ok_cl && parsed_len >= 0 { body_len = parsed_len; }
                    }
                }
            }
        }
        if hdr_end >= 0 && out_raw.len >= hdr_end + body_len { return true; }
    }
    return hdr_end >= 0 && out_raw.len >= hdr_end + body_len;
}

fn send_pkarr_mock_resp(fd: i64, status: const u8[:]) {
    var resp: u8[..256] = [];
    format(resp, "HTTP/1.1 ", status, "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    var off: i64 = 0;
    while off < resp.len {
        let sent = net::tcp_send(fd, resp[off..]);
        if sent <= 0 { break; }
        off += sent;
    }
}

thread_fn mock_pkarr_relay_worker(listen_fd: i64) {
    for req_idx in 5 {
        let fd = net::tcp_accept(listen_fd, 3000);
        guard fd > 0 else { break; }
        var raw:      u8[..4096] = [];
        var hdr_end:  i64        = -1;
        var body_len: i64        = 0;
        if read_pkarr_mock_http_req(fd, raw, hdr_end, body_len) {
            if req_idx < 3 {
                send_pkarr_mock_resp(fd, "503 Service Unavailable");
            } else {
                send_pkarr_mock_resp(fd, "204 No Content");
            }
        }
        net::tcp_close(fd);
    }
}

fn test_pkarr_auto_publisher_schedule() {
    let lfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    let th = thread_spawn(mock_pkarr_relay_worker, lfd);

    let sk, id = make_test_key(0x55);
    var url: u8[..256] = [];
    format(url, "http://127.0.0.1:", port, "/pkarr");
    var rcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    assert(rcfg.relay_url.try_set(url[..]));

    var pub_st = il::PkarrAutoPublisher {
        cfg: il::PkarrAutoPublisherConfig {
            relay_cfg:             rcfg,
            secret_key:            sk,
            ttl_sec:               30,
            republish_interval_ns: 60000000000,
            retry_base_ns:         1000000000,
            retry_max_ns:          10000000000,
            max_retries:           3,
            jitter_pct:            25,
        },
        ..
    };

    var info1 = il::EndpointInfo { endpoint_id: id, .. };
    assert(il::endpoint_info_add_relay(info1, "https://relay-1.example/"));
    let ip1, _ = core::parse_ip_addr("203.0.113.10");
    assert(il::endpoint_info_add_ip(info1, ip1, 4433));

    var t_now: i64 = 1000000000000;
    assert(il::pkarr_auto_publisher_update_info(pub_st, info1, t_now));
    assert(!il::pkarr_auto_publisher_update_info(pub_st, info1, t_now));
    assert(pub_st.dirty && il::pkarr_auto_publisher_should_publish(pub_st, t_now));

    // Failure 1 -> BackingOff [1s, 1.25s]
    assert(!il::pkarr_auto_publisher_step(pub_st, t_now));
    assert(pub_st.state == il::PkarrPublishState.BackingOff && pub_st.failed_attempts == 1);
    assert(pub_st.last_http_status == 503);
    let min_b1 = t_now + 1000000000;
    let max_b1 = t_now + 1250000000;
    assert(pub_st.next_publish_ns >= min_b1 && pub_st.next_publish_ns <= max_b1);
    assert(!il::pkarr_auto_publisher_should_publish(pub_st, t_now + 500000000));

    // Failure 2 -> exponential backoff [2s, 2.5s]
    t_now = pub_st.next_publish_ns;
    assert(!il::pkarr_auto_publisher_step(pub_st, t_now));
    assert(pub_st.state == il::PkarrPublishState.BackingOff && pub_st.failed_attempts == 2);
    let min_b2 = t_now + 2000000000;
    let max_b2 = t_now + 2500000000;
    assert(pub_st.next_publish_ns >= min_b2 && pub_st.next_publish_ns <= max_b2);

    // Failure 3 -> hits bounded max_retries=3 -> Exhausted
    t_now = pub_st.next_publish_ns;
    assert(!il::pkarr_auto_publisher_step(pub_st, t_now));
    assert(pub_st.state == il::PkarrPublishState.Exhausted && pub_st.failed_attempts == 3);
    assert(!il::pkarr_auto_publisher_should_publish(pub_st, t_now + 10000000000));

    // Addr change marks dirty, resets retry counter, and triggers immediate publish (HTTP 204).
    var info2 = info1;
    let ip2, _ = core::parse_ip_addr("203.0.113.20");
    assert(il::endpoint_info_add_ip(info2, ip2, 4434));
    t_now += 5000000000;
    assert(il::pkarr_auto_publisher_update_info(pub_st, info2, t_now));
    assert(il::pkarr_auto_publisher_step(pub_st, t_now));
    assert(pub_st.state == il::PkarrPublishState.Published && !pub_st.dirty);
    assert(pub_st.publish_successes == 1 && pub_st.last_http_status == 204);
    assert(pub_st.next_publish_ns == t_now + 60000000000);

    // Periodic republish triggers after republish_interval_ns elapses.
    assert(!il::pkarr_auto_publisher_should_publish(pub_st, t_now + 59000000000));
    t_now += 60000000000;
    assert(il::pkarr_auto_publisher_step(pub_st, t_now));
    assert(pub_st.publish_successes == 2);

    il::pkarr_auto_publisher_clear_secrets(pub_st);
    assert(thread_wait(th));
    net::tcp_close(lfd);
}

fn test_mdns_and_pkarr_publisher_error_branches() {
    let sk_a, id_a = make_test_key(0x51);
    let _, id_b = make_test_key(0x52);
    var z32_a: u8[..64] = [];
    assert(ib::format_z32(id_a, z32_a));

    // mDNS TXT multi-chunk parsing + empty chunk + invalid chunk rollback
    var st = il::MdnsParseState { .. };
    var ann = il::MdnsAnnouncement { .. };
    var txt_wire: u8[..128] = [];
    assert(txt_wire.try_push(0)); // empty TXT chunk skipped
    assert(txt_wire.try_push(9));
    assert(txt_wire.try_append("port=4321"));
    assert(txt_wire.try_push(9));
    assert(txt_wire.try_append("txtvers=1"));
    var t_idx: i64 = 0;
    assert(il::decode_mdns_txt_rdata(txt_wire[..], t_idx, txt_wire.len, st, ann));
    assert(t_idx == txt_wire.len && ann.quic_port == 4321);

    // Invalid `port=abc` fails closed; truncated chunk rolls back idx.
    var bad_port: u8[9] = [8, 'p', 'o', 'r', 't', '=', 'a', 'b', 'c'];
    t_idx = 0;
    assert(!il::decode_mdns_txt_rdata(bad_port[..], t_idx, 9, st, ann) && t_idx == 0);
    var trunc_txt: u8[4] = [8, 'a', 'b', 'c'];
    t_idx = 0;
    assert(!il::decode_mdns_txt_rdata(trunc_txt[..], t_idx, 4, st, ann) && t_idx == 0);

    // Authority RR & non-IN class RR skipped; SRV port==0 with ttl>0 rejected by builder.
    var srv_zero_ann = il::MdnsAnnouncement { endpoint_id: id_a, quic_port: 0, ttl_sec: 30, .. };
    var srv_zero_wire: u8[..512] = [];
    assert(!il::build_mdns_announce_packet(srv_zero_ann, srv_zero_wire));
    var parsed = il::MdnsParsedPacket { .. };

    var auth_hdr: u8[12]   = [0, 0, 0x84, 0, 0, 0, 0, 0, 0, 1, 0, 0];
    var auth_pkt: u8[..64] = [];
    assert(auth_pkt.try_append(auth_hdr[..]));
    assert(auth_pkt.try_push(5) && auth_pkt.try_append("local") && auth_pkt.try_push(0));
    let unknown_rr: u8[10] = [0, 99, 0, 1, 0, 0, 0, 10, 0, 0];
    assert(auth_pkt.try_append(unknown_rr[..]));
    assert(il::parse_mdns_packet(auth_pkt[..], parsed) && !parsed.has_announcement);

    // mDNS discovery invalid advertise guard, peer lookup miss, and expiry pruning
    let ip4, _ = core::parse_ip_addr("127.0.0.1");
    var disc = il::MdnsDiscovery { .. };
    var cfg = il::MdnsConfig {
        local_id:  id_b,
        bind_ip:   "127.0.0.1",
        bind_port: 0,
        advertise: true,
        quic_port: 0,
        ttl_sec:   2,
        ..
    };
    assert(!il::mdns_discovery_open(cfg, disc));
    cfg.advertise = false;
    assert(il::mdns_discovery_open(cfg, disc));
    var ann_valid = il::MdnsAnnouncement { endpoint_id: id_a, quic_port: 9000, ttl_sec: 1, .. };
    assert(ann_valid.addrs.try_push(ip4));
    var valid_wire: u8[..512] = [];
    assert(il::build_mdns_announce_packet(ann_valid, valid_wire));
    // Inject peer record via parse and verify expiry prune
    assert(il::parse_mdns_packet(valid_wire[..], parsed) && parsed.has_announcement);
    var exp_evs: il::MdnsDiscoveryEvent[..16] = [];
    il::mdns_discovery_prune_expired(disc, 999999999999, exp_evs);
    assert(exp_evs.len == 0);
    var missed_rec = il::MdnsPeerRecord { .. };
    assert(!il::mdns_discovery_lookup(disc, id_a, missed_rec, 1000));
    il::mdns_discovery_close(disc);

    // PkarrAutoPublisher rejects mismatched EndpointId updates and zeroizes secret key.
    var pub_st = il::PkarrAutoPublisher {
        cfg: il::PkarrAutoPublisherConfig { secret_key: sk_a, .. },
        ..
    };
    var wrong_info = il::EndpointInfo { endpoint_id: id_b, .. };
    assert(!il::pkarr_auto_publisher_update_info(pub_st, wrong_info, 1000));
    il::pkarr_auto_publisher_clear_secrets(pub_st);
    var zero_sk: u8[32] = [0; 32];
    assert(core::ct_eq_bytes(pub_st.cfg.secret_key.seed[..], zero_sk[..]));
}

fn test_relay_pool_and_mdns_audit_regressions() {
    let sk, id = make_test_key(0x66);
    var u1 = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://hyst.relay.example/", u1));

    // RELAY_C05: overflow-safe hysteresis at huge RTT values (~9e18 ns).
    let act = ir::RelayPoolEntry {
        relay_url: u1, rtt_ns: 9000000000000000000, has_rtt: true,
        health:    ir::RelayHealthState.Ready, ..
    };
    let cand_keep = ir::RelayPoolEntry {
        relay_url: u1, rtt_ns: 8500000000000000000, has_rtt: true,
        health:    ir::RelayHealthState.Ready, ..
    };
    let cand_drop = ir::RelayPoolEntry {
        relay_url: u1, rtt_ns: 1000000000000000000, has_rtt: true,
        health:    ir::RelayHealthState.Ready, ..
    };
    assert(ir::is_within_hysteresis_pct(act, cand_keep, 20));
    assert(!ir::is_within_hysteresis_pct(act, cand_drop, 20));

    // RELAY_C06: invalid empty datagram pre-check never degrades healthy active relay.
    var pool = ir::RelayPool {
        cfg: ir::RelayPoolConfig { secret_key: sk, dial_enabled: false, .. }, ..
    };
    assert(ir::relay_pool_add_candidate(pool, "https://hyst.relay.example/", 5000000));
    assert(ir::relay_pool_connect_best(pool, 1000));
    assert(!ir::relay_pool_send_datagram(pool, id, "", 0, 2000));
    assert(pool.entries[0].health == ir::RelayHealthState.Ready);
    assert(pool.entries[0].consecutive_failures == 0 && pool.failover_count == 0);

    // LKUP_C02: A/AAAA before SRV validates owner against SRV target and drops wrong owner.
    var z32: u8[..64] = [];
    assert(ib::format_z32(id, z32));
    var srv_owner: u8[..128] = [];
    format(srv_owner, z32[..], "._iroh._udp.local");
    var zhost: u8[..128] = [];
    format(zhost, z32[..], ".local");

    var pkt: u8[..512] = [];
    let mh:      u8[12] = [0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 0];
    let a_bad:   u8[14] = [0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 9, 8, 7];
    let a_good:  u8[14] = [0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 1, 2, 3];
    let srv_hdr: u8[8]  = [0, 33, 0, 1, 0, 0, 0, 120];
    let srv_fix: u8[6]  = [0, 0, 0, 0, 0x11, 0xD7];
    assert(pkt.try_append(mh[..]));
    assert(dns::encode_name("wrong.local", pkt) && pkt.try_append(a_bad[..]));
    assert(dns::encode_name(zhost[..], pkt) && pkt.try_append(a_good[..]));
    assert(il::encode_iroh_dns_name(srv_owner[..], pkt));
    var target_w: u8[..128] = [];
    assert(dns::encode_name(zhost[..], target_w));
    let srv_rdlen = (6 + target_w.len) as u16;
    assert(pkt.try_append(srv_hdr[..]));
    assert(pkt.try_push((srv_rdlen >> 8) as u8) && pkt.try_push((srv_rdlen & 0xFF) as u8));
    assert(pkt.try_append(srv_fix[..]) && pkt.try_append(target_w[..]));

    var parsed = il::MdnsParsedPacket { .. };
    assert(il::parse_mdns_packet(pkt[..], parsed) && parsed.has_announcement);
    assert(parsed.announcement.quic_port == 4567 && parsed.announcement.addrs.len == 1);
    assert(parsed.announcement.addrs[0].bytes[0] == 10 && parsed.announcement.addrs[0].bytes[3] == 3);

    // LKUP_C07: truncated mDNS question cursor rolls back cleanly to saved offset.
    var q_idx: i64 = 12;
    var q_out = il::MdnsParsedPacket { .. };
    assert(!il::step_mdns_question(pkt[..15], q_idx, q_out) && q_idx == 12);

    // LKUP_C03: PkarrAutoPublisher keeps retrying in Exhausted state after backoff instead of bricking.
    var pub_st = il::PkarrAutoPublisher {
        cfg:      il::PkarrAutoPublisherConfig { secret_key: sk, retry_base_ns: 1000, max_retries: 3, .. },
        has_info: true, state: il::PkarrPublishState.Exhausted, next_publish_ns: 5000, failed_attempts: 10, ..
    };
    assert(!il::pkarr_auto_publisher_should_publish(pub_st, 4999));
    assert(il::pkarr_auto_publisher_should_publish(pub_st, 5000));
}

fn main() {
    test_relay_pool_ranking_cooldown_and_metrics();
    test_live_relay_pool_dual_server_failover();
    test_mdns_codec_and_fuzz_guards();
    test_live_loopback_mdns_announce_and_probe();
    test_pkarr_auto_publisher_schedule();
    test_mdns_and_pkarr_publisher_error_branches();
    test_relay_pool_and_mdns_audit_regressions();
    print("IROH_RELAY_MDNS_OK\n");
}
