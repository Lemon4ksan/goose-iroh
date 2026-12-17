// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic fault-injection verification:
// 1. UDP packet loss, reordering, and duplication on Endpoint/MagicSock paths.
// 2. Primary relay hard drop & RelayPool RTT/health failover.
// 3. NAT blackhole + port rebinding & MagicSockState recovery.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_FAULT_INJECTION_OK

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
import iroh.endpoint.endpoint;
import iroh.endpoint.magicsock;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;
namespace inr = iroh_net_report;
namespace ir = iroh_relay;
namespace net = wing_net;

const FAULT_ALPN: const u8[:] = "iroh-fault/1";

struct FaultPkt {
    valid:         bool       = false,
    to_b:          bool       = true,
    deliver_at_ns: u64        = 0,
    pkt:           u8[..1500] = [],
}

struct FaultSchedule {
    drop_every:       i64 = 0,
    dup_every:        i64 = 0,
    reorder_every:    i64 = 0,
    reorder_delay_ns: u64 = 15000000,
}

struct FaultStats {
    tx_total:   u64 = 0,
    dropped:    u64 = 0,
    duplicated: u64 = 0,
    reordered:  u64 = 0,
    delivered:  u64 = 0,
}

struct FaultNet {
    slots: FaultPkt[64]  = [FaultPkt { .. }; 64],
    sched: FaultSchedule = FaultSchedule { .. },
    stats: FaultStats    = FaultStats { .. },
}

fn fault_make_pattern(len: i64, seed: u8, out: u8[>..]&) {
    out.clear();
    for i in len {
        let _ = out.try_push((((i * 73) + (seed as i64) * 29) & 0xFF) as u8);
    }
}

fn fault_enqueue_pkt(
    fnet:          FaultNet&,
    to_b:          bool,
    deliver_at_ns: u64,
    data:          const u8[:],
) -> bool {
    for i in 64 {
        if !fnet.slots[i].valid {
            fnet.slots[i].valid = true;
            fnet.slots[i].to_b = to_b;
            fnet.slots[i].deliver_at_ns = deliver_at_ns;
            return fnet.slots[i].pkt.try_set(data);
        }
    }
    return false;
}

fn fault_poll_one_side(fnet: FaultNet&, ep: ie::Endpoint&, to_b: bool, now_ns: u64) {
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    for _ in 32 {
        if !ie::endpoint_poll_transmit(ep, now_ns, pkt, dst_ip, dst_port) { break; }
        fnet.stats.tx_total += 1;
        let seq = fnet.stats.tx_total as i64;
        if fnet.sched.drop_every > 0 && (seq % fnet.sched.drop_every) == 0 {
            fnet.stats.dropped += 1;
            continue;
        }
        var d_at = now_ns;
        if fnet.sched.reorder_every > 0 && (seq % fnet.sched.reorder_every) == 0 {
            d_at = now_ns + fnet.sched.reorder_delay_ns;
            fnet.stats.reordered += 1;
        }
        let _ = fault_enqueue_pkt(fnet, to_b, d_at, pkt[..]);
        if fnet.sched.dup_every > 0 && (seq % fnet.sched.dup_every) == 0 {
            if fault_enqueue_pkt(fnet, to_b, d_at + 1000000, pkt[..]) {
                fnet.stats.duplicated += 1;
            }
        }
    }
}

fn fault_deliver_due(
    fnet:   FaultNet&,
    ep_a:   ie::Endpoint&,
    ep_b:   ie::Endpoint&,
    now_ns: u64,
) {
    for i in 64 {
        if !fnet.slots[i].valid || fnet.slots[i].deliver_at_ns > now_ns { continue; }
        if fnet.slots[i].to_b {
            let _ = ie::endpoint_feed_datagram(ep_b, fnet.slots[i].pkt[..], "127.0.0.1", 41001, now_ns);
        } else {
            let _ = ie::endpoint_feed_datagram(ep_a, fnet.slots[i].pkt[..], "127.0.0.1", 41002, now_ns);
        }
        fnet.slots[i].valid = false;
        fnet.stats.delivered += 1;
    }
}

struct FaultPeerView {
    connected: bool    = false,
    conn_id:   u64     = 0,
    stream_id: u64     = 0,
    got_fin:   bool    = false,
    closed:    bool    = false,
    rx_data:   u8[>..] = [],
}

fn drain_ms_view(
    ms:    ie::MagicSockState&,
    ep:    ie::Endpoint&,
    view:  FaultPeerView&,
    chunk: u8[>..]&,
) {
    var ev = ie::IrohEndpointEvent { .. };
    var fin = false;
    while ie::magicsock_poll_event(ms, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected ||
            ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            view.connected = true;
            view.conn_id = ev.conn_id;
        } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
            chunk.clear();
            let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, chunk, fin);
            view.stream_id = ev.stream_id;
            if n > 0 { view.rx_data.append(chunk[..n]); }
            if fin { view.got_fin = true; }
        } else if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
            view.closed = true;
        }
    }
}

fn pump_fault_net(
    fnet:   FaultNet&,
    ms_a:   ie::MagicSockState&,
    ep_a:   ie::Endpoint&,
    view_a: FaultPeerView&,
    ms_b:   ie::MagicSockState&,
    ep_b:   ie::Endpoint&,
    view_b: FaultPeerView&,
    now_ns: u64&,
    ticks:  i64,
) {
    var chunk: u8[>..] = [];
    for _ in ticks {
        fault_deliver_due(fnet, ep_a, ep_b, now_ns);
        ie::magicsock_step(ms_a, ep_a, now_ns);
        ie::magicsock_step(ms_b, ep_b, now_ns);
        drain_ms_view(ms_a, ep_a, view_a, chunk);
        drain_ms_view(ms_b, ep_b, view_b, chunk);
        fault_poll_one_side(fnet, ep_a, true, now_ns);
        fault_poll_one_side(fnet, ep_b, false, now_ns);
        now_ns += 5000000;
    }
}

fn make_sansio_ep_cfg(seed_byte: u8, with_alpn: bool) -> ie::EndpointConfig {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    var cfg = ie::EndpointConfig {
        secret_key:                sk,
        has_secret_key:            true,
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  false,
        idle_timeout_ms:           30000,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    if with_alpn { assert(ie::append_alpn_label(cfg.alpn_wire, FAULT_ALPN)); }
    return cfg;
}

fn test_udp_loss_reorder_duplication() {
    let cfg_a = make_sansio_ep_cfg(0xA1, false);
    let cfg_b = make_sansio_ep_cfg(0xB2, true);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    var ms_a = ie::magicsock_init(ep_a, ie::MagicSockConfig { .. });
    var ms_b = ie::magicsock_init(ep_b, ie::MagicSockConfig { .. });
    var fnet = FaultNet {
        sched: FaultSchedule {
            drop_every:       5,
            dup_every:        4,
            reorder_every:    3,
            reorder_delay_ns: 15000000,
        },
        ..
    };
    var now_ns: u64 = 1000000000;
    var addr_b = ib::EndpointAddr { id: ep_b.local_id, .. };
    let ip4, ok_ip = core::parse_ip_addr("127.0.0.1");
    assert(ok_ip && ib::endpoint_addr_add_ip(addr_b, ip4, 41002));
    let cid_a, err_d = ie::magicsock_dial(ms_a, ep_a, addr_b, FAULT_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var view_a = FaultPeerView { .. };
    var view_b = FaultPeerView { .. };
    for _ in 60 {
        pump_fault_net(fnet, ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 5);
        if view_a.connected && view_b.connected { break; }
    }
    assert(view_a.connected && view_b.connected);
    var peer_a = ie::MagicSockPeer { .. };
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp);

    var tx_payload: u8[>..] = [];
    fault_make_pattern(3500, 0x33, tx_payload);
    let sid, ok_s = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s);
    let _, ok_w = ie::endpoint_stream_write(ep_a, cid_a, sid, tx_payload[..], true);
    assert(ok_w);
    for _ in 120 {
        pump_fault_net(fnet, ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 5);
        if view_b.got_fin { break; }
    }
    assert(view_b.got_fin && view_b.rx_data[..] == tx_payload[..]);

    // Reverse stream under heavier loss + reordering.
    fnet.sched.drop_every = 4;
    fnet.sched.reorder_every = 2;
    var reply_payload: u8[>..] = [];
    fault_make_pattern(2400, 0x77, reply_payload);
    let _, ok_wr = ie::endpoint_stream_write(
        ep_b, view_b.conn_id, view_b.stream_id, reply_payload[..], true,
    );
    assert(ok_wr);
    for _ in 120 {
        pump_fault_net(fnet, ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 5);
        if view_a.got_fin { break; }
    }
    assert(view_a.got_fin && view_a.rx_data[..] == reply_payload[..]);
    assert(fnet.stats.dropped >= 2 && fnet.stats.reordered >= 2 && fnet.stats.duplicated >= 2);
}

struct DropRelayWorkerArg {
    listen_fd:       i64  = -1,
    expected:        i64  = 2,
    hard_drop:       bool = false,
    send_restarting: bool = false,
}

thread_fn drop_relay_worker(arg: DropRelayWorkerArg) {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: ir::RelayProtocolVersion.V2,
        ..
    };
    var hub = ir::RelayServerHub { .. };
    var accepted: i64 = 0;
    var sent_rst = false;
    var rst_wire:   u8[>..] = [];
    var ws_scratch: u8[>..] = [];

    for _ in 6000 {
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
        if arg.hard_drop && hub.sessions.len == 2 &&
            hub.sessions[0].sent_to.len > 0 && hub.sessions[1].sent_to.len > 0 {
            break;
        }
        if arg.send_restarting && !sent_rst && hub.sessions.len == 2 && hub.sessions[1].open {
            if ir::encode_relay_restarting_frame(6000, 10000, rst_wire) {
                let _ = ir::srv_ws_send_binary(hub.sessions[1], rst_wire[..], ws_scratch);
                sent_rst = true;
            }
        }
        if accepted >= arg.expected && active == 0 { break; }
    }
    ir::relay_hub_close_all(hub);
}

fn make_key_pair(seed_byte: u8) -> ib::SecretKey, ib::EndpointId {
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

fn connect_peer_b_client(sk: const ib::SecretKey&, url: const ib::RelayUrl&) -> ir::RelayClient {
    let cfg = ir::RelayClientConfig {
        secret_key:          sk,
        relay_url:           url,
        allow_loopback_ssrf: true,
        connect_timeout_ms:  2000,
        read_timeout_ms:     2000,
        ..
    };
    var cli = ir::RelayClient { .. };
    assert(ir::relay_client_connect(cfg, cli));
    return cli;
}

fn test_primary_relay_drop_and_pool_failover() {
    let lfd1 = net::tcp_listen("127.0.0.1", 0, 8);
    let lfd2 = net::tcp_listen("127.0.0.1", 0, 8);
    let lfd3 = net::tcp_listen("127.0.0.1", 0, 8);
    assert(lfd1 > 0 && lfd2 > 0 && lfd3 > 0);
    let th1 = thread_spawn(
        drop_relay_worker,
        DropRelayWorkerArg { listen_fd: lfd1, expected: 2, hard_drop: true, send_restarting: false },
    );
    let th2 = thread_spawn(
        drop_relay_worker,
        DropRelayWorkerArg { listen_fd: lfd2, expected: 2, hard_drop: false, send_restarting: true },
    );
    let th3 = thread_spawn(
        drop_relay_worker,
        DropRelayWorkerArg { listen_fd: lfd3, expected: 2, hard_drop: false, send_restarting: false },
    );

    let sk_a, id_a = make_key_pair(0x41);
    let sk_b, id_b = make_key_pair(0x42);
    var u1 = ib::RelayUrl { .. };
    var u2 = ib::RelayUrl { .. };
    var u3 = ib::RelayUrl { .. };
    make_local_relay_url(net::tcp_getsockname_port(lfd1), u1);
    make_local_relay_url(net::tcp_getsockname_port(lfd2), u2);
    make_local_relay_url(net::tcp_getsockname_port(lfd3), u3);

    var cli_b1 = connect_peer_b_client(sk_b, u1);
    var cli_b2 = connect_peer_b_client(sk_b, u2);
    var cli_b3 = connect_peer_b_client(sk_b, u3);

    var rep = inr::NetReport { .. };
    assert(inr::record_relay_latency(rep, u1, inr::RelayProbeKind.Http, 5000000));
    assert(inr::record_relay_latency(rep, u2, inr::RelayProbeKind.Http, 15000000));
    assert(inr::record_relay_latency(rep, u3, inr::RelayProbeKind.Http, 30000000));
    let _, ok_best = inr::select_best_relay(rep, 0);
    assert(ok_best);

    var pool = ir::RelayPool {
        cfg: ir::RelayPoolConfig {
            secret_key:          sk_a,
            allow_loopback_ssrf: true,
            connect_timeout_ms:  1500,
            read_timeout_ms:     2000,
            hysteresis_pct:      20,
            ..
        },
        ..
    };
    assert(ir::relay_pool_sync_net_report(pool, rep));
    assert(ir::relay_pool_connect_best(pool));
    assert(pool.active_idx == 0);

    assert(ir::relay_pool_send_datagram(pool, id_b, "ping-primary"));
    var ev_b = ir::RelayToClientMsg { .. };
    var buf_b: u8[>..] = [];
    assert(ir::relay_client_recv(cli_b1, 3000, ev_b, buf_b) == 1);
    assert(buf_b[ev_b.payload_off..ev_b.payload_off + ev_b.payload_len] == "ping-primary");
    assert(ir::relay_client_send_datagram(cli_b1, id_a, "ack-primary"));

    var ev_a = ir::RelayToClientMsg { .. };
    var buf_a: u8[>..] = [];
    assert(ir::relay_pool_poll_recv(pool, 3000, ev_a, buf_a) == 1);
    assert(buf_a[ev_a.payload_off..ev_a.payload_off + ev_a.payload_len] == "ack-primary");

    // Primary relay abruptly drops -> PeerClosed failover to R2.
    let rc_drop = ir::relay_pool_poll_recv(pool, 3000, ev_a, buf_a);
    assert(rc_drop == 2 && pool.active_idx == 1);
    assert(pool.last_failover_reason == ir::RelayFailoverReason.PeerClosed);
    assert(pool.entries[0].health == ir::RelayHealthState.Failed);

    // R2 sends Restarting -> ServerRestarting failover to R3.
    let rc_rst = ir::relay_pool_poll_recv(pool, 3000, ev_a, buf_a);
    assert(rc_rst == 2 && ev_a.kind == ir::RelayToClientKind.Restarting);
    assert(pool.active_idx == 2 && pool.failover_count == 2);
    assert(pool.last_failover_reason == ir::RelayFailoverReason.ServerRestarting);

    // Hysteresis keeps R3 active even if R2 recovers with slightly better RTT within 20%.
    assert(ir::relay_pool_update_health(pool, u2, ir::RelayStatusCode.Healthy));
    assert(ir::relay_pool_add_candidate(pool, u2.raw[..], 26000000));
    assert(ir::relay_pool_connect_best(pool));
    assert(pool.active_idx == 2);

    assert(ir::relay_pool_send_datagram(pool, id_b, "after-primary-drop"));
    assert(ir::relay_client_recv(cli_b3, 3000, ev_b, buf_b) == 1);
    assert(buf_b[ev_b.payload_off..ev_b.payload_off + ev_b.payload_len] == "after-primary-drop");

    ir::relay_pool_clear_secrets(pool);
    ir::relay_client_close(cli_b1);
    ir::relay_client_close(cli_b2);
    ir::relay_client_close(cli_b3);
    assert(thread_wait(th1));
    assert(thread_wait(th2));
    assert(thread_wait(th3));
    net::tcp_close(lfd1);
    net::tcp_close(lfd2);
    net::tcp_close(lfd3);
}

struct NatProxyArg {
    nat_fd1:   i64 = -1,
    nat_fd2:   i64 = -1,
    ctrl_fd:   i64 = -1,
    ep_a_port: u16 = 0,
    ep_b_port: u16 = 0,
}

fn forward_nat_sock(sock_fd: i64, ep_a_port: u16, ep_b_port: u16, drop_all: bool) -> bool {
    var pkt:      u8[1500] = [0; 1500];
    var src_ip:   u8[128]  = [0; 128];
    var src_len:  i32      = 0;
    var src_port: u16      = 0;
    var forwarded = false;
    for _ in 16 {
        let n = net::udp_recvfrom_dual(sock_fd, pkt[..], src_ip[..], src_len, src_port);
        if n <= 0 { break; }
        if drop_all { continue; }
        let dst_port = if src_port == ep_a_port {
            ep_b_port
        } else if src_port == ep_b_port {
            ep_a_port
        } else {
            0 as u16
        };
        if dst_port > 0 {
            let _ = net::udp_sendto_dual(sock_fd, pkt[..n], "127.0.0.1", dst_port);
            forwarded = true;
        }
    }
    return forwarded;
}

thread_fn nat_proxy_worker(arg: NatProxyArg) {
    var phase:    i64     = 0;
    var ctrl_buf: u8[64]  = [0; 64];
    var src_ip:   u8[128] = [0; 128];
    var src_len:  i32     = 0;
    var src_port: u16     = 0;

    for _ in 30000 {
        let cn = net::udp_recvfrom_dual(arg.ctrl_fd, ctrl_buf[..], src_ip[..], src_len, src_port);
        if cn > 0 {
            if ctrl_buf[..cn] == "REBIND" { phase = 1; }
            if ctrl_buf[..cn] == "STOP" { break; }
        }
        var did_work = false;
        if phase == 0 {
            if forward_nat_sock(arg.nat_fd1, arg.ep_a_port, arg.ep_b_port, false) {
                did_work = true;
            }
        } else {
            let _ = forward_nat_sock(arg.nat_fd1, arg.ep_a_port, arg.ep_b_port, true);
            if forward_nat_sock(arg.nat_fd2, arg.ep_a_port, arg.ep_b_port, false) {
                did_work = true;
            }
        }
        if !did_work { sleep_ms(1); }
    }
}

fn pump_real_ms_pair(
    ms_a:    ie::MagicSockState&,
    ep_a:    ie::Endpoint&,
    view_a:  FaultPeerView&,
    ms_b:    ie::MagicSockState&,
    ep_b:    ie::Endpoint&,
    view_b:  FaultPeerView&,
    now_ns:  u64&,
    ticks:   i64,
    step_ns: u64 = 10000000,
) {
    var chunk: u8[>..] = [];
    for _ in ticks {
        ie::magicsock_step(ms_a, ep_a, now_ns);
        ie::magicsock_step(ms_b, ep_b, now_ns);
        drain_ms_view(ms_a, ep_a, view_a, chunk);
        drain_ms_view(ms_b, ep_b, view_b, chunk);
        now_ns += step_ns;
        sleep_ms(5);
    }
}

fn send_nat_ctrl_cmd(sock_fd: i64, ctrl_port: u16, cmd: const u8[:]) {
    let sent = net::udp_sendto_dual(sock_fd, cmd, "127.0.0.1", ctrl_port);
    assert(sent == cmd.len as i32);
}

fn make_nat_ep_cfg(
    seed_byte: u8,
    rurl:      const ib::RelayUrl&,
    with_alpn: bool,
) -> ie::EndpointConfig {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    var cfg = ie::EndpointConfig {
        secret_key:                sk,
        has_secret_key:            true,
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  true,
        relay_url:                 rurl,
        has_relay_url:             true,
        relay_allow_loopback_ssrf: true,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    if with_alpn { assert(ie::append_alpn_label(cfg.alpn_wire, FAULT_ALPN)); }
    return cfg;
}

fn verify_nat_stream_msg(
    ms_a:   ie::MagicSockState&,
    ep_a:   ie::Endpoint&,
    view_a: FaultPeerView&,
    ms_b:   ie::MagicSockState&,
    ep_b:   ie::Endpoint&,
    view_b: FaultPeerView&,
    cid_a:  u64,
    now_ns: u64&,
    msg:    const u8[:],
) {
    view_b.got_fin = false;
    view_b.rx_data.clear();
    let sid, ok_s = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s);
    let _, ok_w = ie::endpoint_stream_write(ep_a, cid_a, sid, msg, true);
    assert(ok_w);
    for _ in 16 {
        pump_real_ms_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 5, 10000000);
        if view_b.got_fin { break; }
    }
    assert(view_b.got_fin && view_b.rx_data[..] == msg);
}

fn test_nat_rebinding_and_magicsock_recovery() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    var rurl = ib::RelayUrl { .. };
    make_local_relay_url(net::tcp_getsockname_port(rfd), rurl);
    let th_relay = thread_spawn(
        drop_relay_worker,
        DropRelayWorkerArg { listen_fd: rfd, expected: 2, hard_drop: false, send_restarting: false },
    );

    let nat_fd1 = net::udp_open_dual("127.0.0.1", 0, 0);
    let nat_fd2 = net::udp_open_dual("127.0.0.1", 0, 0);
    let ctrl_fd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(nat_fd1 > 0 && nat_fd2 > 0 && ctrl_fd > 0);
    let nat_port1 = net::tcp_getsockname_port(nat_fd1);
    let nat_port2 = net::tcp_getsockname_port(nat_fd2);
    let ctrl_port = net::tcp_getsockname_port(ctrl_fd);

    let ncfg_a = make_nat_ep_cfg(0x51, rurl, false);
    let ncfg_b = make_nat_ep_cfg(0x52, rurl, true);
    var ep_a, err_a = ie::endpoint_bind(ncfg_a);
    var ep_b, err_b = ie::endpoint_bind(ncfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    let th_nat = thread_spawn(nat_proxy_worker, NatProxyArg {
        nat_fd1:   nat_fd1,
        nat_fd2:   nat_fd2,
        ctrl_fd:   ctrl_fd,
        ep_a_port: ep_a.local_port,
        ep_b_port: ep_b.local_port,
    });

    let mcfg = ie::MagicSockConfig {
        obs_interval_ns:      200000000,
        add_addr_interval_ns: 200000000,
        probe_interval_ns:    80000000,
        direct_stale_ns:      150000000,
        switch_hysteresis_ns: 80000000,
        probe_cooldown_ns:    120000000,
        max_probe_attempts:   3,
        auto_upgrade_direct:  true,
        auto_fallback_relay:  true,
    };
    var ms_a = ie::magicsock_init(ep_a, mcfg);
    var ms_b = ie::magicsock_init(ep_b, mcfg);
    assert(ie::magicsock_remove_local_addr(ms_b, ep_b, "127.0.0.1", ep_b.local_port));
    let _, ok_n1 = ie::magicsock_add_local_addr(ms_b, ep_b, "127.0.0.1", nat_port1);
    assert(ok_n1);

    var now_ns: u64 = 6000000000;
    var relay_b = ib::EndpointAddr { id: ep_b.local_id, .. };
    assert(relay_b.relay_urls.try_push(rurl));
    let cid_a, err_d = ie::magicsock_dial(ms_a, ep_a, relay_b, FAULT_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    fn run_nat_rebind_phases(
        ms_a:      ie::MagicSockState&,
        ep_a:      ie::Endpoint&,
        ms_b:      ie::MagicSockState&,
        ep_b:      ie::Endpoint&,
        cid_a:     u64,
        nat_port1: u16,
        nat_port2: u16,
        ctrl_port: u16,
        now_ns:    u64&,
    ) {
        var view_a = FaultPeerView { .. };
        var view_b = FaultPeerView { .. };
        var peer_a = ie::MagicSockPeer { .. };
        for _ in 25 {
            pump_real_ms_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 6, 10000000);
            if ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a) &&
                peer_a.path_kind == ie::MagicPathKind.DirectUdp {
                break;
            }
        }
        assert(view_a.connected && view_b.connected);
        assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
        assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.active_port == nat_port1);
        verify_nat_stream_msg(ms_a, ep_a, view_a, ms_b, ep_b, view_b, cid_a, now_ns, "before-rebind");

        // Blackhole nat_port1 silently and force fallback over Relay.
        send_nat_ctrl_cmd(ep_a.sock_fd, ctrl_port, "REBIND");
        now_ns += ms_a.cfg.direct_stale_ns;
        pump_real_ms_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 4, 10000000);
        assert(ie::magicsock_mark_direct_failed(ms_a, ep_a, cid_a, now_ns));
        assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
        assert(peer_a.path_kind == ie::MagicPathKind.Relay && peer_a.fallbacks >= 1);
        verify_nat_stream_msg(
            ms_a, ep_a, view_a, ms_b, ep_b, view_b, cid_a, now_ns, "during-nat-blackhole",
        );

        // Rebind B to nat_port2 -> MagicSockState re-upgrades DirectUdp -> nat_port2.
        assert(ie::magicsock_remove_local_addr(ms_b, ep_b, "127.0.0.1", nat_port1));
        let _, ok_n2 = ie::magicsock_add_local_addr(ms_b, ep_b, "127.0.0.1", nat_port2);
        assert(ok_n2);
        now_ns += ms_a.cfg.switch_hysteresis_ns + ms_a.cfg.probe_cooldown_ns;
        for _ in 25 {
            pump_real_ms_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 6, 10000000);
            if ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a) &&
                peer_a.path_kind == ie::MagicPathKind.DirectUdp &&
                peer_a.active_port == nat_port2 {
                break;
            }
        }
        assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
        assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.active_port == nat_port2);
        assert(peer_a.upgrades >= 2);

        ie::endpoint_close_relay(ep_a);
        ie::endpoint_close_relay(ep_b);
        verify_nat_stream_msg(ms_a, ep_a, view_a, ms_b, ep_b, view_b, cid_a, now_ns, "after-nat-rebind");
    }

    run_nat_rebind_phases(ms_a, ep_a, ms_b, ep_b, cid_a, nat_port1, nat_port2, ctrl_port, now_ns);
    send_nat_ctrl_cmd(ep_a.sock_fd, ctrl_port, "STOP");
    assert(thread_wait(th_nat));
    assert(thread_wait(th_relay));
    net::tcp_close(nat_fd1);
    net::tcp_close(nat_fd2);
    net::tcp_close(ctrl_fd);
    net::tcp_close(rfd);
}

fn main() {
    test_udp_loss_reorder_duplication();
    test_primary_relay_drop_and_pool_failover();
    test_nat_rebinding_and_magicsock_recovery();
    print("IROH_FAULT_INJECTION_OK\n");
}
