// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of QUIC Multipath (draft-ietf-quic-multipath-21) and RFC 9221 DATAGRAM
// integration in iroh_endpoint: live UDP + relay loopback handshakes, app-framed datagrams,
// parallel path validation, Backup/Available scheduling, MAX_PATH_ID, and path abandonment.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_QUIC_MP_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.endpoint.quic_multipath;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;
namespace ir = iroh_relay;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

const TEST_MP_ALPN: const u8[:] = "iroh-mp/1";

struct MpTestNodeStats {
    connected:       bool           = false,
    incoming:        bool           = false,
    conn_id:         u64            = 0,
    peer_id:         ib::EndpointId = ib::EndpointId { .. },
    dgram_cnt:       u32            = 0,
    last_dgram_pid:  u64            = 0,
    last_dgram:      u8[..1500]     = [],
    app_dgram_cnt:   u32            = 0,
    last_app_tag:    u8             = 0,
    last_app_pay:    u8[..1200]     = [],
    opened_cnt:      u32            = 0,
    last_open_pid:   u64            = 0,
    status_cnt:      u32            = 0,
    last_status_pid: u64            = 0,
    last_status_av:  bool           = false,
    aband_cnt:       u32            = 0,
    last_aband_pid:  u64            = 0,
    last_aband_err:  u64            = 0,
    closed_cnt:      u32            = 0,
}

fn make_mp_cfg(
    alpn_label: const u8[:],
    max_dgram:  u64,
    max_pid:    u64,
    has_relay:  bool,
    relay_url:  const ib::RelayUrl&,
) -> ie::EndpointConfig {
    var cfg = ie::EndpointConfig {
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  true,
        max_conns:                 16,
        idle_timeout_ms:           15000,
        max_datagram_frame_size:   max_dgram,
        enable_multipath:          true,
        initial_max_path_id:       max_pid,
        relay_url:                 relay_url,
        has_relay_url:             has_relay,
        relay_allow_loopback_ssrf: has_relay,
        ..
    };
    if alpn_label.len > 0 {
        assert(ie::append_alpn_label(cfg.alpn_wire, alpn_label));
    }
    return cfg;
}

fn drain_mp_node(
    ep:    ie::Endpoint&,
    coord: ie::MultipathEndpointCoord&,
    st:    MpTestNodeStats&,
) {
    var ev = ie::IrohEndpointEvent { .. };
    var app = ie::AppDatagram { .. };
    while ie::endpoint_poll_event(ep, ev) {
        let _ = ie::mp_coord_on_event(coord, ev);
        if ev.kind == ie::IrohEndpointEventKind.Connected {
            st.connected = true;
            st.conn_id = ev.conn_id;
            st.peer_id = ev.remote_id;
        } else if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            st.incoming = true;
            st.conn_id = ev.conn_id;
            st.peer_id = ev.remote_id;
        } else if ev.kind == ie::IrohEndpointEventKind.DatagramReceived {
            st.dgram_cnt += 1;
            st.last_dgram_pid = ev.path_id;
            assert(st.last_dgram.try_set(ev.data[..]));
            if ie::mp_recv_app_datagram(ev, app) {
                st.app_dgram_cnt += 1;
                st.last_app_tag = app.channel_tag;
                assert(st.last_app_pay.try_set(app.payload[..]));
            }
        } else if ev.kind == ie::IrohEndpointEventKind.PathOpened {
            st.opened_cnt += 1;
            st.last_open_pid = ev.path_id;
        } else if ev.kind == ie::IrohEndpointEventKind.PathStatusChanged {
            st.status_cnt += 1;
            st.last_status_pid = ev.path_id;
            st.last_status_av = ev.path_status_available;
        } else if ev.kind == ie::IrohEndpointEventKind.PathAbandoned {
            st.aband_cnt += 1;
            st.last_aband_pid = ev.path_id;
            st.last_aband_err = ev.error_code;
        } else if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
            st.closed_cnt += 1;
        }
    }
}
fn pump_mp_endpoints(
    ep_a:    ie::Endpoint&,
    coord_a: ie::MultipathEndpointCoord&,
    st_a:    MpTestNodeStats&,
    ep_b:    ie::Endpoint&,
    coord_b: ie::MultipathEndpointCoord&,
    st_b:    MpTestNodeStats&,
    ticks:   i64 = 60,
) {
    for _ in ticks {
        let now_ns = clock_ns() as u64;
        ie::endpoint_step(ep_a, now_ns);
        ie::endpoint_step(ep_b, now_ns);
        drain_mp_node(ep_a, coord_a, st_a);
        drain_mp_node(ep_b, coord_b, st_b);
        sleep_ms(2);
    }
}

fn test_app_datagram_codec() {
    var f1: u8[..1200] = [];
    var f2: u8[..1200] = [];
    assert(ie::encode_app_datagram(ie::IROH_DGRAM_CHAN_TELEMETRY, "ai:tok=42", f1));
    assert(ie::encode_app_datagram(ie::IROH_DGRAM_CHAN_CURSOR, "xy:10,20", f2));

    var stream_wire: u8[..2400] = [];
    assert(stream_wire.try_append(f1[..]) && stream_wire.try_append(f2[..]));
    var idx: i64 = 0;
    let d1, ok1 = ie::decode_app_datagram_cursor(stream_wire[..], idx);
    assert(ok1 && d1.channel_tag == ie::IROH_DGRAM_CHAN_TELEMETRY);
    assert(core::ct_eq_bytes(d1.payload[..], "ai:tok=42"));
    let d2, ok2 = ie::decode_app_datagram_cursor(stream_wire[..], idx);
    assert(ok2 && d2.channel_tag == ie::IROH_DGRAM_CHAN_CURSOR);
    assert(core::ct_eq_bytes(d2.payload[..], "xy:10,20"));
    assert(idx == stream_wire.len);

    // Truncation restores cursor and trailing garbage is rejected.
    var bad_idx: i64 = f1.len;
    let _, ok_trunc = ie::decode_app_datagram_cursor(
        stream_wire[..stream_wire.len - 1], bad_idx,
    );
    assert(!ok_trunc && bad_idx == f1.len);
    let _, ok_trail = ie::unpack_app_datagram(stream_wire[..]);
    assert(!ok_trail);
    let u1, ok_u1 = ie::unpack_app_datagram(f1[..]);
    assert(ok_u1 && core::ct_eq_bytes(u1.payload[..], "ai:tok=42"));

    // Invalid channel tag 0 and oversized payload (> 1197) rejected cleanly.
    assert(!ie::encode_app_datagram(0, "bad", f1) && f1.len == 0);
    var big: u8[..1300] = [];
    for _ in 1198 { let _ = big.try_push(0x41); }
    assert(!ie::encode_app_datagram(ie::IROH_DGRAM_CHAN_TELEMETRY, big[..], f1));
    assert(f1.len == 0);
    assert(ie::classify_path_transport("fd7a:115c:a1e0::1", 1) == ie::MultipathTransport.Relay);
    assert(ie::classify_path_transport("127.0.0.1", 5000) == ie::MultipathTransport.DirectUdp);
}

fn test_live_udp_multipath_and_datagrams() {
    let dummy_relay = ib::RelayUrl { .. };
    let bad_cfg = make_mp_cfg(TEST_MP_ALPN, 1200, rfc::QUIC_MAX_PATH_ID + 1, false, dummy_relay);
    var bad_ep, bad_err = ie::endpoint_bind(bad_cfg);
    assert(bad_err == ie::IrohEndpointError.InvalidConfig);
    ie::endpoint_close(bad_ep);

    let cfg_c = make_mp_cfg(TEST_MP_ALPN, 1200, 4, false, dummy_relay);
    let cfg_s = make_mp_cfg(TEST_MP_ALPN, 1200, 4, false, dummy_relay);
    var ep_c, err_c = ie::endpoint_bind(cfg_c);
    var ep_s, err_s = ie::endpoint_bind(cfg_s);
    assert(err_c == ie::IrohEndpointError.None && err_s == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    let addr_s = ie::endpoint_addr(ep_s);
    assert(addr_s.ip_addrs.len == 1 && addr_s.ip_addrs[0].port > 0);
    let cid_c, err_d = ie::endpoint_dial(ep_c, addr_s, TEST_MP_ALPN, clock_ns() as u64);
    assert(err_d == ie::IrohEndpointError.None && cid_c > 0);

    var coord_c = ie::MultipathEndpointCoord { .. };
    var coord_s = ie::MultipathEndpointCoord { .. };
    var st_c = MpTestNodeStats { .. };
    var st_s = MpTestNodeStats { .. };
    for _ in 80 {
        pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 1);
        if st_c.connected && st_s.incoming { break; }
    }
    assert(st_c.connected && st_s.incoming);
    assert(core::ct_eq_bytes(st_c.peer_id.bytes[..], ep_s.local_id.bytes[..]));
    assert(ie::mp_coord_register_conn(
        coord_c, cid_c, ep_s.local_id, ie::MultipathTransport.DirectUdp,
        "127.0.0.1", addr_s.ip_addrs[0].port,
    ));

    // Bidirectional RFC 9221 DATAGRAM + app-framed cursor event exchange on path 0.
    assert(ie::endpoint_send_datagram(ep_c, cid_c, "mp-ping-0"));
    assert(ie::mp_send_app_datagram(
        ep_s, st_s.conn_id, ie::IROH_DGRAM_CHAN_CURSOR, "cur:320,180",
    ));
    pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 30);
    assert(st_s.dgram_cnt == 1 && st_s.last_dgram_pid == 0);
    assert(core::ct_eq_bytes(st_s.last_dgram[..], "mp-ping-0"));
    assert(st_c.app_dgram_cnt == 1 && st_c.last_app_tag == ie::IROH_DGRAM_CHAN_CURSOR);
    assert(core::ct_eq_bytes(st_c.last_app_pay[..], "cur:320,180"));

    // MTU ceiling and invalid path guards.
    var over_mtu: u8[..1300] = [];
    for _ in 1201 { let _ = over_mtu.try_push(0x5A); }
    assert(!ie::endpoint_send_datagram_checked(ep_c, cid_c, over_mtu[..]));
    assert(!ie::endpoint_send_datagram_checked(ep_c, cid_c, "bad", 9));
    assert(!ie::endpoint_send_datagram_checked(ep_c, cid_c, "bad", -2));
    assert(!ie::endpoint_send_datagram(ep_c, 0, "bad"));
    assert(!ie::endpoint_send_datagram(ep_c, cid_c, "bad", -2));
    // Open parallel second UDP path and wait for PATH_CHALLENGE/PATH_RESPONSE validation.
    let pid1, ok_p1 = ie::mp_coord_open_direct_path(
        coord_c, ep_c, cid_c, "127.0.0.1", addr_s.ip_addrs[0].port,
    );
    assert(ok_p1 && pid1 == 1);
    for _ in 60 {
        pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 1);
        if st_c.opened_cnt >= 1 && st_s.opened_cnt >= 1 { break; }
    }
    assert(st_c.opened_cnt >= 1 && st_c.last_open_pid == pid1);
    assert(st_s.opened_cnt >= 1 && st_s.last_open_pid == pid1);

    var p1_info = quic::QuicPathInfo { .. };
    var p1_trans = ie::MultipathTransport.Unknown;
    assert(ie::mp_coord_query_path(coord_c, ep_c, cid_c, pid1, p1_info, p1_trans));
    assert(p1_info.active && p1_info.validated && !p1_info.abandoned);
    assert(p1_info.bytes_tx > 0 && p1_info.bytes_rx > 0);
    assert(p1_trans == ie::MultipathTransport.DirectUdp);

    // Toggle path 0 to Backup -> unassigned telemetry datagram shifts to path 1.
    assert(ie::mp_coord_set_path_status(coord_c, ep_c, cid_c, 0, false));
    pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 25);
    assert(st_s.status_cnt >= 1 && st_s.last_status_pid == 0 && !st_s.last_status_av);

    let best_pid, ok_best = ie::mp_coord_find_best_path(coord_c, ep_c, cid_c, true);
    assert(ok_best && best_pid == pid1);
    assert(ie::mp_send_app_datagram(
        ep_c, cid_c, ie::IROH_DGRAM_CHAN_TELEMETRY, "fps:120",
    ));
    pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 25);
    assert(st_s.dgram_cnt == 2 && st_s.last_dgram_pid == pid1);
    assert(st_s.app_dgram_cnt == 1 && st_s.last_app_tag == ie::IROH_DGRAM_CHAN_TELEMETRY);
    assert(core::ct_eq_bytes(st_s.last_app_pay[..], "fps:120"));

    // Restore path 0 to Available and raise MAX_PATH_ID on server.
    assert(ie::mp_coord_set_path_status(coord_c, ep_c, cid_c, 0, true));
    assert(ie::mp_coord_set_max_path_id(coord_s, ep_s, st_s.conn_id, 8));
    pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 25);
    assert(st_s.last_status_pid == 0 && st_s.last_status_av);

    // Abandon path 1 cleanly and verify path 0 still carries datagrams.
    assert(ie::mp_coord_abandon_path(
        coord_c, ep_c, cid_c, pid1, rfc::QUIC_MP_ERR_APPLICATION_ABANDON_PATH,
    ));
    pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 25);
    assert(st_s.aband_cnt >= 1 && st_s.last_aband_pid == pid1);
    assert(st_s.last_aband_err == rfc::QUIC_MP_ERR_APPLICATION_ABANDON_PATH);
    assert(!ie::endpoint_send_datagram_checked(ep_c, cid_c, "dead", pid1 as i64));
    let stale_open = ie::IrohEndpointEvent {
        kind:                  ie::IrohEndpointEventKind.PathOpened,
        conn_id:               cid_c,
        path_id:               pid1,
        path_status_available: true,
        ..
    };
    assert(ie::mp_coord_on_event(coord_c, stale_open));
    let after_stale, ok_after = ie::mp_coord_find_best_path(coord_c, ep_c, cid_c, true);
    assert(ok_after && after_stale == 0);

    assert(ie::endpoint_send_datagram_checked(ep_c, cid_c, "after-abandon", 0));
    pump_mp_endpoints(ep_c, coord_c, st_c, ep_s, coord_s, st_s, 25);
    assert(st_s.dgram_cnt == 3 && st_s.last_dgram_pid == 0);
    assert(core::ct_eq_bytes(st_s.last_dgram[..], "after-abandon"));
}

struct MpRelayWorkerArg {
    listen_fd:     i64       = -1,
    canonical_url: u8[..256] = [],
}

thread_fn mp_relay_hub_worker(arg: MpRelayWorkerArg) {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: ir::RelayProtocolVersion.V3,
        ..
    };
    let _ = scfg.relay_canonical_url.try_set(arg.canonical_url[..]);
    var hub = ir::RelayServerHub { .. };
    var accepted: i64 = 0;

    for _ in 1000 {
        if accepted < 2 {
            let fd = net::tcp_accept(arg.listen_fd, 5);
            if fd > 0 {
                let tr: net::Transport = net::Transport.Tcp { fd: fd };
                var sess = ir::RelayServerSession { .. };
                if ir::relay_server_accept_transport(tr, scfg, true, sess, 3000) {
                    let _ = ir::relay_hub_add_session(hub, sess);
                }
                accepted += 1;
            }
        }
        let active = ir::relay_hub_step(hub, 5);
        if accepted >= 2 && active == 0 { break; }
    }
    ir::relay_hub_close_all(hub);
}
fn test_relay_plus_nonblocking_direct_path() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    let rport = net::tcp_getsockname_port(rfd);
    var rraw: u8[..128] = [];
    format(rraw, "http://127.0.0.1:", rport, "/");
    var rurl = ib::RelayUrl { .. };
    assert(ib::parse_relay_url(rraw[..], rurl));
    var rcanon: u8[..256] = [];
    assert(ib::relay_url_signature_canonical(rurl, rcanon));

    let th_relay = thread_spawn(mp_relay_hub_worker, MpRelayWorkerArg {
        listen_fd:     rfd,
        canonical_url: rcanon,
    });

    let cfg_a = make_mp_cfg("", 1200, 4, true, rurl);
    let cfg_b = make_mp_cfg(TEST_MP_ALPN, 1200, 4, true, rurl);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);

    var relay_only = ib::EndpointAddr { id: ep_b.local_id, .. };
    assert(relay_only.relay_urls.try_push(rurl));
    let cid_a, err_d = ie::endpoint_dial(ep_a, relay_only, TEST_MP_ALPN, clock_ns() as u64);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var coord_a = ie::MultipathEndpointCoord { .. };
    var coord_b = ie::MultipathEndpointCoord { .. };
    var st_a = MpTestNodeStats { .. };
    var st_b = MpTestNodeStats { .. };
    for _ in 100 {
        pump_mp_endpoints(ep_a, coord_a, st_a, ep_b, coord_b, st_b, 1);
        if st_a.connected && st_b.incoming { break; }
    }
    assert(st_a.connected && st_b.incoming);
    assert(ie::mp_coord_register_conn(
        coord_a, cid_a, ep_b.local_id, ie::MultipathTransport.Relay, "", 0,
    ));

    // Exchange initial relay datagram so 1-RTT PATH_NEW_CONNECTION_ID frames arrive.
    assert(ie::endpoint_send_datagram_checked(ep_a, cid_a, "via-relay-0", 0));
    for _ in 40 {
        pump_mp_endpoints(ep_a, coord_a, st_a, ep_b, coord_b, st_b, 1);
        if st_b.dgram_cnt >= 1 { break; }
    }
    assert(st_b.dgram_cnt >= 1 && st_b.last_dgram_pid == 0);
    assert(core::ct_eq_bytes(st_b.last_dgram[..], "via-relay-0"));

    // Non-blocking direct UDP path open alongside active Relay path 0.
    let pid_udp, ok_udp = ie::mp_coord_open_direct_path(
        coord_a, ep_a, cid_a, "127.0.0.1", ep_b.local_port,
    );
    assert(ok_udp && pid_udp == 1);
    assert(ie::endpoint_send_datagram_checked(ep_a, cid_a, "via-relay-1", 0));

    for _ in 80 {
        pump_mp_endpoints(ep_a, coord_a, st_a, ep_b, coord_b, st_b, 1);
        if st_a.opened_cnt >= 1 && st_b.opened_cnt >= 1 && st_b.dgram_cnt >= 2 { break; }
    }
    assert(st_a.opened_cnt >= 1 && st_b.opened_cnt >= 1);
    assert(st_b.dgram_cnt >= 2 && st_b.last_dgram_pid == 0);
    assert(core::ct_eq_bytes(st_b.last_dgram[..], "via-relay-1"));

    var udp_info = quic::QuicPathInfo { .. };
    var udp_trans = ie::MultipathTransport.Unknown;
    assert(ie::mp_coord_query_path(coord_a, ep_a, cid_a, pid_udp, udp_info, udp_trans));
    assert(udp_info.validated && udp_trans == ie::MultipathTransport.DirectUdp);

    // Reject invalid/mismatched peer_id before touching relay_routes, then open parallel Relay path.
    let routes_before = ep_a.relay_routes.len;
    let bad_zero_id = ib::EndpointId { .. };
    let _, ok_bad_id = ie::mp_coord_open_relay_path(coord_a, ep_a, cid_a, bad_zero_id);
    let _, ok_wrong_id = ie::mp_coord_open_relay_path(coord_a, ep_a, cid_a, ep_a.local_id);
    assert(!ok_bad_id && !ok_wrong_id && ep_a.relay_routes.len == routes_before);

    let pid_rel2, ok_rel2 = ie::mp_coord_open_relay_path(coord_a, ep_a, cid_a, ep_b.local_id);
    assert(ok_rel2 && pid_rel2 == 2);
    for _ in 80 {
        pump_mp_endpoints(ep_a, coord_a, st_a, ep_b, coord_b, st_b, 1);
        if st_a.opened_cnt >= 2 && st_b.opened_cnt >= 2 { break; }
    }
    assert(st_a.opened_cnt >= 2 && st_b.opened_cnt >= 2);
    assert(ie::endpoint_send_datagram_checked(ep_a, cid_a, "via-relay-2", pid_rel2 as i64));
    pump_mp_endpoints(ep_a, coord_a, st_a, ep_b, coord_b, st_b, 30);
    assert(st_b.dgram_cnt >= 3 && st_b.last_dgram_pid == pid_rel2);
    assert(core::ct_eq_bytes(st_b.last_dgram[..], "via-relay-2"));

    ie::endpoint_close(ep_a);
    ie::endpoint_close(ep_b);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
}

fn test_mp_coord_path_selection_and_events() {
    var cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: true, enable_multipath: true, .. };
    var ep, err_b = ie::endpoint_bind(cfg);
    assert(err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep);

    var coord = ie::MultipathEndpointCoord { .. };
    let _, zero_ok = ie::mp_coord_find_best_path(coord, ep, 0, true);
    let _, no_conn = ie::mp_coord_find_best_path(coord, ep, 42, true);
    assert(!zero_ok && !no_conn);

    let peer_seed: u8[32] = [0x61; 32];
    let peer_sk, ok_psk = ib::secret_key_from_bytes(peer_seed[..]);
    assert(ok_psk);
    let peer_pub = ib::secret_key_public(peer_sk);
    assert(ie::mp_coord_register_conn(coord, 42, peer_pub, ie::MultipathTransport.Relay, "", 0));

    let ev_ab = ie::IrohEndpointEvent {
        kind: ie::IrohEndpointEventKind.PathAbandoned, conn_id: 42, path_id: 0, error_code: 77, ..
    };
    assert(ie::mp_coord_on_event(coord, ev_ab));
    let ev_close = ie::IrohEndpointEvent { kind: ie::IrohEndpointEventKind.ConnectionClosed, conn_id: 42, .. };
    assert(ie::mp_coord_on_event(coord, ev_close));
    let ev_other = ie::IrohEndpointEvent { kind: ie::IrohEndpointEventKind.DatagramReceived, conn_id: 42, .. };
    assert(!ie::mp_coord_on_event(coord, ev_other));
}

fn test_open_mp_path_failure_rollback() {
    // ENDP_C05: open_and_track_mp_path does not track a connection/path slot when open fails.
    let cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: true, enable_multipath: true, .. };
    var ep, err_b = ie::endpoint_bind(cfg);
    assert(err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep);

    var coord = ie::MultipathEndpointCoord { .. };
    let pid, ok_p = ie::open_and_track_mp_path(
        coord, ep, 999999, ie::MultipathTransport.DirectUdp, "127.0.0.1", 4433,
    );
    assert(!ok_p && pid == 0 && coord.conns.len == 0);
}

fn main() {
    test_app_datagram_codec();
    test_live_udp_multipath_and_datagrams();
    test_relay_plus_nonblocking_direct_path();
    test_mp_coord_path_selection_and_events();
    test_open_mp_path_failure_rollback();
    print("IROH_QUIC_MP_OK\n");
}
