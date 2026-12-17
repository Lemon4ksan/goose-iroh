// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of Layer-1 direct P2P QUIC Endpoint with RFC 7250 Ed25519 RPK,
// UDP loopback IO, zero wire SNI privacy, and error/auth boundary mapping.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_ENDPOINT_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";

namespace core = wing_core;
namespace net = wing_net;
namespace quic = wing_quic;
namespace ie = iroh_endpoint;

const TEST_ALPN: const u8[:] = "iroh/echo";

struct EpNodeStats {
    connected:     bool                  = false,
    incoming:      bool                  = false,
    auth_rejected: bool                  = false,
    closed:        u32                   = 0,
    cli_cid:       u64                   = 0,
    srv_cid:       u64                   = 0,
    cli_peer:      iroh_base::EndpointId = iroh_base::EndpointId { .. },
    srv_peer:      iroh_base::EndpointId = iroh_base::EndpointId { .. },
    rx_stream:     u64                   = 0,
    rx_fin:        bool                  = false,
    rx_buf:        u8[..128]             = [],
}

fn make_loopback_cfg(alpn_label: const u8[:], bind_udp: bool) -> ie::EndpointConfig {
    var cfg = ie::EndpointConfig {
        bind_ip:         "127.0.0.1",
        bind_port:       0,
        bind_udp:        bind_udp,
        max_conns:       16,
        idle_timeout_ms: 15000,
        ..
    };
    if alpn_label.len > 0 {
        assert(ie::append_alpn_label(cfg.alpn_wire, alpn_label));
    }
    return cfg;
}

fn drain_node_events(ep: ie::Endpoint&, st: EpNodeStats&) {
    var ev = ie::IrohEndpointEvent { .. };
    while ie::endpoint_poll_event(ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected {
            st.connected = true;
            st.cli_cid = ev.conn_id;
            st.cli_peer = ev.remote_id;
            assert(ev.alpn[..] == TEST_ALPN);
        } else if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            st.incoming = true;
            st.srv_cid = ev.conn_id;
            st.srv_peer = ev.remote_id;
            assert(ev.alpn[..] == TEST_ALPN);
        } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
            var tmp: u8[>..] = [];
            var fin = false;
            let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, tmp, fin);
            if n >= 0 {
                st.rx_stream = ev.stream_id;
                st.rx_fin = fin;
                assert(st.rx_buf.try_set(tmp[..]));
            }
        } else if ev.kind == ie::IrohEndpointEventKind.AuthRejected {
            st.auth_rejected = true;
        } else if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
            st.closed += 1;
        }
    }
}

fn pump_udp_pair(
    ep_a: ie::Endpoint&,
    st_a: EpNodeStats&,
    ep_b: ie::Endpoint&,
    st_b: EpNodeStats&,
) {
    for _ in 80 {
        let now_ns = clock_ns() as u64;
        ie::endpoint_step(ep_a, now_ns);
        ie::endpoint_step(ep_b, now_ns);
        drain_node_events(ep_a, st_a);
        drain_node_events(ep_b, st_b);
        if (st_a.connected && st_b.incoming && st_b.connected && st_a.incoming)
            || st_a.auth_rejected || st_a.closed > 0 || st_b.closed > 0 {
            if st_a.auth_rejected || st_a.closed > 0 || st_b.closed > 0 {
                break;
            }
        }
    }
}

fn pump_sansio_pair(
    ep_a:   ie::Endpoint&,
    st_a:   EpNodeStats&,
    ip_a:   const u8[:],
    port_a: u16,
    ep_b:   ie::Endpoint&,
    st_b:   EpNodeStats&,
    ip_b:   const u8[:],
    port_b: u16,
    now_ns: u64&,
) {
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;

    for _ in 64 {
        var moved = false;
        while ie::endpoint_poll_transmit(ep_a, now_ns, pkt, dst_ip, dst_port) {
            let _ = ie::endpoint_feed_datagram(ep_b, pkt[..], ip_a, port_a, now_ns);
            moved = true;
        }
        while ie::endpoint_poll_transmit(ep_b, now_ns, pkt, dst_ip, dst_port) {
            let _ = ie::endpoint_feed_datagram(ep_a, pkt[..], ip_b, port_b, now_ns);
            moved = true;
        }
        drain_node_events(ep_a, st_a);
        drain_node_events(ep_b, st_b);
        now_ns += 1000000;
        if !moved { break; }
    }
}

fn test_udp_loopback_and_streams() {
    let cfg_c = make_loopback_cfg(TEST_ALPN, true);
    let cfg_s = make_loopback_cfg(TEST_ALPN, true);
    var ep_c, err_c = ie::endpoint_bind(cfg_c);
    var ep_s, err_s = ie::endpoint_bind(cfg_s);
    assert(err_c == ie::IrohEndpointError.None && err_s == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    let addr_s = ie::endpoint_addr(ep_s);
    let addr_c = ie::endpoint_addr(ep_c);
    assert(addr_s.ip_addrs.len == 1 && addr_s.ip_addrs[0].port > 0);
    assert(addr_c.ip_addrs.len == 1 && addr_c.ip_addrs[0].port > 0);

    let now_ns = clock_ns() as u64;
    let cid_c, err_d = ie::endpoint_dial(ep_c, addr_s, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_c > 0);

    var st_c = EpNodeStats { .. };
    var st_s = EpNodeStats { .. };
    for _ in 80 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        drain_node_events(ep_c, st_c);
        drain_node_events(ep_s, st_s);
        if st_c.connected && st_s.incoming { break; }
    }
    assert(st_c.connected && st_s.incoming);
    assert(core::ct_eq_bytes(st_c.cli_peer.bytes[..], ep_s.local_id.bytes[..]));
    assert(core::ct_eq_bytes(st_s.srv_peer.bytes[..], ep_c.local_id.bytes[..]));

    // Client bidi stream 0 echo + Server uni stream 3 push over UDP
    let bidi_id, ok_b = ie::endpoint_open_bidi_stream(ep_c, st_c.cli_cid);
    assert(ok_b && bidi_id == 0);
    let wn, ok_w = ie::endpoint_stream_write(ep_c, st_c.cli_cid, bidi_id, "hello-iroh", true);
    assert(ok_w && wn == 10);

    for _ in 40 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        drain_node_events(ep_c, st_c);
        drain_node_events(ep_s, st_s);
        if st_s.rx_fin { break; }
    }
    assert(st_s.rx_stream == 0 && st_s.rx_fin && st_s.rx_buf[..] == "hello-iroh");

    let uni_id, ok_u = ie::endpoint_open_uni_stream(ep_s, st_s.srv_cid);
    assert(ok_u && uni_id == 3);
    let _, ok_uw = ie::endpoint_stream_write(ep_s, st_s.srv_cid, uni_id, "uni-alert", true);
    assert(ok_uw);

    for _ in 40 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        drain_node_events(ep_c, st_c);
        drain_node_events(ep_s, st_s);
        if st_c.rx_fin { break; }
    }
    assert(st_c.rx_stream == 3 && st_c.rx_fin && st_c.rx_buf[..] == "uni-alert");

    ie::endpoint_close_conn(ep_c, st_c.cli_cid, 0, "bye");
    for _ in 20 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        drain_node_events(ep_c, st_c);
        drain_node_events(ep_s, st_s);
        if st_c.closed > 0 && st_s.closed > 0 { break; }
    }
    assert(st_c.closed > 0 && st_s.closed > 0);
}

fn test_concurrent_udp_bidirectional_dial() {
    let cfg_a = make_loopback_cfg(TEST_ALPN, true);
    let cfg_b = make_loopback_cfg(TEST_ALPN, true);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    let now_ns = clock_ns() as u64;
    let addr_a = ie::endpoint_addr(ep_a);
    let addr_b = ie::endpoint_addr(ep_b);
    let _, e1 = ie::endpoint_dial(ep_a, addr_b, TEST_ALPN, now_ns);
    let _, e2 = ie::endpoint_dial(ep_b, addr_a, TEST_ALPN, now_ns);
    assert(e1 == ie::IrohEndpointError.None && e2 == ie::IrohEndpointError.None);

    var st_a = EpNodeStats { .. };
    var st_b = EpNodeStats { .. };
    pump_udp_pair(ep_a, st_a, ep_b, st_b);
    assert(st_a.connected && st_a.incoming && st_b.connected && st_b.incoming);
    assert(core::ct_eq_bytes(st_a.cli_peer.bytes[..], ep_b.local_id.bytes[..]));
    assert(core::ct_eq_bytes(st_b.cli_peer.bytes[..], ep_a.local_id.bytes[..]));
}

fn assert_client_hello_no_sni(ch: const u8[:]) {
    assert(ch.len > 40 && ch[0] == 0x01);
    var off: i64 = 4 + 2 + 32;
    let sid_len = ch[off] as i64;
    off += 1 + sid_len;
    let cs_len = core::read_be_u16(ch, off) as i64;
    off += 2 + cs_len;
    let comp_len = ch[off] as i64;
    off += 1 + comp_len;
    let ext_total = core::read_be_u16(ch, off) as i64;
    off += 2;
    let ext_end = off + ext_total;
    assert(ext_end <= ch.len);
    while off + 4 <= ext_end {
        let etype = core::read_be_u16(ch, off);
        let elen = core::read_be_u16(ch, off + 2) as i64;
        assert(etype != 0x0000);
        off += 4 + elen;
    }
    assert(off == ext_end);
}

fn test_wire_sni_omitted() {
    let cfg_c = make_loopback_cfg(TEST_ALPN, false);
    let cfg_s = make_loopback_cfg(TEST_ALPN, false);
    var ep_c, _ = ie::endpoint_bind(cfg_c);
    var ep_s, _ = ie::endpoint_bind(cfg_s);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    var target = ep_s.local_id;
    var ip_s = iroh_base::IpPortAddr { port: 9102, .. };
    let parsed_ip, ok_ip = core::parse_ip_addr("127.0.0.1");
    assert(ok_ip);
    ip_s.ip = parsed_ip;
    var addr_s = iroh_base::EndpointAddr { id: target, .. };
    assert(addr_s.ip_addrs.try_push(ip_s));

    let _, err_d = ie::endpoint_dial(ep_c, addr_s, TEST_ALPN, 1000000000);
    assert(err_d == ie::IrohEndpointError.None);

    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    assert(ie::endpoint_poll_transmit(ep_c, 1000000000, pkt, dst_ip, dst_port));
    let dcid_len = pkt[5] as i64;
    assert(dcid_len > 0 && dcid_len <= 20);
    let dcid = pkt[6..6 + dcid_len];

    var srv_probe = quic::new_server_connection("probesrv");
    assert(quic::install_initial_keys(srv_probe, dcid, 1));
    var ack = quic::AckFrame { .. };
    let res = quic::process_datagram(srv_probe, pkt[..], 1000000, ack);
    assert(res.handled && srv_probe.initial_crypto.buf.len > 40);
    assert_client_hello_no_sni(srv_probe.initial_crypto.buf[..]);
}

fn make_sansio_addr(ep: const ie::Endpoint&, port: u16) -> iroh_base::EndpointAddr {
    var addr = iroh_base::EndpointAddr { id: ep.local_id, .. };
    let parsed_ip, ok_ip = core::parse_ip_addr("127.0.0.1");
    assert(ok_ip);
    assert(addr.ip_addrs.try_push(iroh_base::IpPortAddr { ip: parsed_ip, port: port }));
    return addr;
}

fn test_negative_boundaries() {
    let cfg_c = make_loopback_cfg(TEST_ALPN, false);
    let cfg_s = make_loopback_cfg(TEST_ALPN, false);
    var ep_c, _ = ie::endpoint_bind(cfg_c);
    var ep_s, _ = ie::endpoint_bind(cfg_s);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    var relay_only = iroh_base::EndpointAddr { id: ep_s.local_id, .. };
    var rurl = iroh_base::RelayUrl { .. };
    let ok_ru = iroh_base::parse_relay_url("https://relay.iroh.example/", rurl);
    assert(ok_ru && relay_only.relay_urls.try_push(rurl));
    let _, e_noip = ie::endpoint_dial(ep_c, relay_only, TEST_ALPN, 1000);
    assert(e_noip == ie::IrohEndpointError.NoDirectIpAddress);

    let direct_s = make_sansio_addr(ep_s, 9202);
    let _, e_alpn = ie::endpoint_dial(ep_c, direct_s, "", 1000);
    assert(e_alpn == ie::IrohEndpointError.EmptyAlpn);

    // Dial ep_s socket claiming wrong target EndpointId -> AuthRejected before Connected
    let wrong_sk, ok_w = iroh_base::secret_key_generate();
    assert(ok_w);
    var wrong_addr = direct_s;
    wrong_addr.id = iroh_base::secret_key_public(wrong_sk);
    var now_ns: u64 = 2000000000;
    let _, e_d1 = ie::endpoint_dial(ep_c, wrong_addr, TEST_ALPN, now_ns);
    assert(e_d1 == ie::IrohEndpointError.None);
    var st_c = EpNodeStats { .. };
    var st_s = EpNodeStats { .. };
    pump_sansio_pair(ep_c, st_c, "127.0.0.1", 9201, ep_s, st_s, "127.0.0.1", 9202, now_ns);
    assert(!st_c.connected && st_c.auth_rejected);

    // Mismatched ALPN -> ConnectionClosed
    let _, e_d2 = ie::endpoint_dial(ep_c, direct_s, "iroh/other", now_ns);
    assert(e_d2 == ie::IrohEndpointError.None);
    var st_c2 = EpNodeStats { .. };
    var st_s2 = EpNodeStats { .. };
    pump_sansio_pair(ep_c, st_c2, "127.0.0.1", 9201, ep_s, st_s2, "127.0.0.1", 9202, now_ns);
    assert(!st_c2.connected && st_s2.closed > 0);
}

fn test_family_selection_and_config_bounds() {
    // 1. Unframed raw ALPN string must be rejected by endpoint_bind
    var raw_alpn_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: false, .. };
    assert(raw_alpn_cfg.alpn_wire.try_set("iroh/raw"));
    let _, e_raw = ie::endpoint_bind(raw_alpn_cfg);
    assert(e_raw == ie::IrohEndpointError.InvalidConfig);

    // 2. IPv4 UDP endpoint skips incompatible [::1] + unspecified 0.0.0.0/:: and picks 127.0.0.1
    let cfg_c = make_loopback_cfg(TEST_ALPN, true);
    let cfg_s = make_loopback_cfg(TEST_ALPN, true);
    var ep_c, err_c = ie::endpoint_bind(cfg_c);
    var ep_s, err_s = ie::endpoint_bind(cfg_s);
    assert(err_c == ie::IrohEndpointError.None && err_s == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    let v6_lo, ok_v6 = core::parse_ip_addr("::1");
    let v4_unspec, ok_v4u = core::parse_ip_addr("0.0.0.0");
    assert(ok_v6 && ok_v4u);

    var bad_only = iroh_base::EndpointAddr { id: ep_s.local_id, .. };
    assert(bad_only.ip_addrs.try_push(iroh_base::IpPortAddr { ip: v4_unspec, port: 9999 }));
    assert(bad_only.ip_addrs.try_push(iroh_base::IpPortAddr { ip: v6_lo, port: 9998 }));
    let now_ns = clock_ns() as u64;
    let _, e_bad = ie::endpoint_dial(ep_c, bad_only, TEST_ALPN, now_ns);
    assert(e_bad == ie::IrohEndpointError.NoDirectIpAddress);

    let real_s = ie::endpoint_addr(ep_s);
    var mixed = iroh_base::EndpointAddr { id: ep_s.local_id, .. };
    assert(mixed.ip_addrs.try_push(iroh_base::IpPortAddr { ip: v6_lo, port: 9998 }));
    assert(mixed.ip_addrs.try_push(real_s.ip_addrs[0]));
    let cid_mix, e_mix = ie::endpoint_dial(ep_c, mixed, TEST_ALPN, now_ns);
    assert(e_mix == ie::IrohEndpointError.None && cid_mix > 0);
    assert(ie::endpoint_next_timeout_ns(ep_c) > now_ns);

    var st_c = EpNodeStats { .. };
    var st_s = EpNodeStats { .. };
    for _ in 80 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        drain_node_events(ep_c, st_c);
        drain_node_events(ep_s, st_s);
        if st_c.connected && st_s.incoming { break; }
    }
    assert(st_c.connected && st_s.incoming);
}

fn test_alpn_wire_and_relay_route_edges() {
    // Rejects >255B ALPN wire, zero-length label, comma label, and truncated label.
    var over_buf: u8[256] = [1; 256];
    assert(!ie::is_valid_alpn_wire(over_buf[..]));

    var bad_trunc = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: false, .. };
    assert(bad_trunc.alpn_wire.try_push(5) && bad_trunc.alpn_wire.try_append("ab"));
    let _, e_trunc = ie::endpoint_bind(bad_trunc);
    assert(e_trunc == ie::IrohEndpointError.InvalidConfig);

    var bad_zero = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: false, .. };
    assert(bad_zero.alpn_wire.try_push(0));
    let _, e_zero = ie::endpoint_bind(bad_zero);
    assert(e_zero == ie::IrohEndpointError.InvalidConfig);

    var bad_comma = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: false, .. };
    assert(bad_comma.alpn_wire.try_push(3) && bad_comma.alpn_wire.try_append("a,b"));
    let _, e_comma = ie::endpoint_bind(bad_comma);
    assert(e_comma == ie::IrohEndpointError.InvalidConfig);

    var routes: ie::RelayPeerRoute[..32] = [];
    let seed1: u8[32] = [0x51; 32];
    let sk, ok_sk = iroh_base::secret_key_from_bytes(seed1[..]);
    assert(ok_sk);
    let id1 = iroh_base::secret_key_public(sk);
    var vloc: u8[..64] = [];
    assert(ie::alloc_or_get_relay_route(routes, id1, vloc));
    var resolved = iroh_base::EndpointId { .. };
    assert(ie::resolve_relay_route_peer(routes, vloc[..], ie::IROH_RELAY_VLOC_PORT, resolved));
    assert(core::ct_eq_bytes(resolved.bytes[..], id1.bytes[..]));
    assert(!ie::resolve_relay_route_peer(routes, vloc[..], 999, resolved));
    assert(!ie::resolve_relay_route_peer(routes, "127.0.0.1", ie::IROH_RELAY_VLOC_PORT, resolved));
}

fn make_audit_ep_id(seed_byte: u8) -> iroh_base::EndpointId {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = iroh_base::secret_key_from_bytes(seed[..]);
    assert(ok);
    return iroh_base::secret_key_public(sk);
}

fn test_endpoint_audit_regressions() {
    // ENDP_C06: bind_udp=false produces bound_port==0 and no valid UDP socket fd.
    let cfg_no_udp = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_udp: false, .. };
    var ep, err_bind = ie::endpoint_bind(cfg_no_udp);
    assert(err_bind == ie::IrohEndpointError.None);
    assert(ep.local_port == 0 && ep.sock_fd <= 0);

    // ENDP_C02: feed_relay_payload_segments handles empty and multi-segment GSO slices cleanly.
    var payload: u8[150] = [0x44; 150];
    assert(!ie::feed_relay_payload_segments(ep, "", 64, "fd7a:115c:a1e0::1", 1000));
    let _ = ie::feed_relay_payload_segments(ep, payload[..], 64, "fd7a:115c:a1e0::1", 1000);
    ie::endpoint_close(ep);

    // ENDP_C01: unauthenticated slot eviction + release_relay_route_by_conn reuse.
    var routes: ie::RelayPeerRoute[..32] = [];
    var vloc:   u8[..64]                 = [];
    for i in 32 {
        let pid = make_audit_ep_id((i + 1) as u8);
        assert(ie::alloc_or_get_relay_route(routes, pid, vloc));
    }
    var created = false;
    let id_33 = make_audit_ep_id(0x33);
    let id_34 = make_audit_ep_id(0x34);
    assert(ie::alloc_relay_route_slot(routes, id_33, true, vloc, created) && created);
    ie::mark_relay_route_conn(routes, id_33, 77, true);
    assert(ie::alloc_relay_route_slot(routes, id_34, true, vloc, created));
    ie::release_relay_route_by_conn(routes, 77);
    var resolved = iroh_base::EndpointId { .. };
    assert(!ie::resolve_relay_route_peer(routes, vloc[..], ie::IROH_RELAY_VLOC_PORT, resolved)
        || !core::ct_eq_bytes(resolved.bytes[..], id_33.bytes[..]));
}

fn main() {
    test_udp_loopback_and_streams();
    test_concurrent_udp_bidirectional_dial();
    test_wire_sni_omitted();
    test_negative_boundaries();
    test_family_selection_and_config_bounds();
    test_alpn_wire_and_relay_route_edges();
    test_endpoint_audit_regressions();
    print("IROH_ENDPOINT_OK\n");
}
