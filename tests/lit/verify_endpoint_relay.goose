// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// End-to-end verification of:
// 1. Live Pkarr discovery + dial-by-EndpointId over an iroh-relay V3 WebSocket hub
// 2. QUIC RPK handshake + stream exchange purely through the relay multiplexer
// 3. QAD (OBSERVED_ADDRESS) + n0 NAT traversal (ADD_ADDRESS / REACH_OUT) +
//    RFC 9000 PATH_CHALLENGE direct UDP upgrade (PathMigrated) followed by direct UDP stream I/O.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_ENDPOINT_RELAY_E2E_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import iroh from "../..";

namespace core = wing_core;
namespace dns = wing_dns;
namespace ie = iroh_endpoint;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace ir = iroh_relay;
namespace net = wing_net;
namespace quic = wing_quic;

const ECHO_ALPN: const u8[:] = "iroh-e2e/1";

struct E2eRelayWorkerArg {
    listen_fd:     i64       = -1,
    canonical_url: u8[..256] = [],
}

thread_fn e2e_relay_hub_worker(arg: E2eRelayWorkerArg) {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: ir::RelayProtocolVersion.V3,
        ..
    };
    let _ = scfg.relay_canonical_url.try_set(arg.canonical_url[..]);
    var hub = ir::RelayServerHub { .. };
    var accepted: i64 = 0;

    for _ in 1200 {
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

struct E2ePkarrServerArg {
    listen_fd: i64            = -1,
    peer_id:   ib::EndpointId = ib::EndpointId { .. },
}

struct E2eUdpDnsArg {
    sock_fd: i64              = -1,
    info:    il::EndpointInfo = il::EndpointInfo { .. },
}

thread_fn e2e_udp_dns_server(arg: E2eUdpDnsArg) {
    var pkt:        u8[512] = [0; 512];
    var src_ip:     u8[128] = [0; 128];
    var src_ip_len: i32     = 0;
    var src_port:   u16     = 0;
    var n:          i32     = -2;
    for _ in 300 {
        n = net::udp_recvfrom_dual(arg.sock_fd, pkt[..], src_ip[..], src_ip_len, src_port);
        if n != -2 { break; }
        sleep_ms(5);
    }
    guard n >= 12 && src_ip_len > 0 && src_ip_len <= 128 else { return; }

    let tx_id = core::read_be_u16(pkt[..n], 0);
    var idx:   i64       = 12;
    var qname: u8[..256] = [];
    guard dns::decode_name(pkt[..n], idx, qname) else { return; }
    var txt_list = il::TxtStringList { .. };
    guard il::endpoint_info_to_txt_strings(arg.info, txt_list) else { return; }
    var resp: u8[..1000] = [];
    guard il::build_txt_dns_packet(qname[..], txt_list, 60, tx_id, true, resp) else { return; }
    let _ = net::udp_sendto_dual(arg.sock_fd, resp[..], src_ip[..src_ip_len], src_port);
}

fn read_pkarr_req(
    fd:       i64,
    out_raw:  u8[..4096]&,
    hdr_end:  i64&,
    body_len: i64&,
) -> bool {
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
                        let plen, ok_p = core::parse_i64_dec(out_raw[p..p + eol]);
                        if ok_p && plen >= 0 { body_len = plen; }
                    }
                }
            }
        }
        if hdr_end >= 0 && out_raw.len >= hdr_end + body_len { return true; }
    }
    return hdr_end >= 0 && out_raw.len >= hdr_end + body_len;
}

fn write_pkarr_resp(fd: i64, status: const u8[:], ctype: const u8[:], body: const u8[:]) {
    var resp: u8[..2048] = [];
    format(
        resp,
        "HTTP/1.1 ",
        status,
        "\r\nContent-Type: ",
        ctype,
        "\r\nContent-Length: ",
        body.len,
        "\r\nConnection: close\r\n\r\n",
    );
    let _ = resp.try_append(body);
    var off: i64 = 0;
    while off < resp.len {
        let sent = net::tcp_send(fd, resp[off..]);
        if sent <= 0 { break; }
        off += sent;
    }
}

thread_fn e2e_pkarr_server(arg: E2ePkarrServerArg) {
    var stored: u8[..1072] = [];
    for _ in 3 {
        let fd = net::tcp_accept(arg.listen_fd, 15000);
        guard fd > 0 else { break; }
        var raw:      u8[..4096] = [];
        var hdr_end:  i64        = -1;
        var body_len: i64        = 0;
        if read_pkarr_req(fd, raw, hdr_end, body_len) {
            let body = raw[hdr_end..hdr_end + body_len];
            if raw[..].starts_with("PUT /pkarr/") {
                let _ = stored.try_set(body);
                write_pkarr_resp(fd, "204 No Content", "text/plain", "");
            } else if raw[..].starts_with("GET /pkarr/") {
                write_pkarr_resp(fd, "200 OK", "application/octet-stream", stored[..]);
            } else if raw[..].starts_with("POST /dns-query") && body.len >= 12 {
                let tx_id = core::read_be_u16(body, 0);
                var idx:   i64       = 12;
                var qname: u8[..256] = [];
                let pkt, ok_p = il::pkarr_packet_from_relay_payload(arg.peer_id, stored[..]);
                var info = il::EndpointInfo { .. };
                var txt_list = il::TxtStringList { .. };
                var dns_resp: u8[..1000] = [];
                if ok_p &&
                    dns::decode_name(body, idx, qname) &&
                    il::pkarr_extract_endpoint_info(pkt, info) &&
                    il::endpoint_info_to_txt_strings(info, txt_list) &&
                    il::build_txt_dns_packet(qname[..], txt_list, 60, tx_id, true, dns_resp) {
                    write_pkarr_resp(fd, "200 OK", "application/dns-message", dns_resp[..]);
                }
            }
        }
        net::tcp_close(fd);
    }
}

struct NodeState {
    conn_id:     u64      = 0,
    connected:   bool     = false,
    stream_id:   u64      = 0,
    got_fin:     bool     = false,
    obs_port:    u16      = 0,
    cand_ip:     u8[..64] = [],
    cand_port:   u16      = 0,
    reach_round: u64      = 99,
    rem_seq:     u64      = 99,
    migrated:    bool     = false,
    mig_ip:      u8[..64] = [],
    mig_port:    u16      = 0,
    rx_data:     u8[>..]  = [],
}

fn drain_node_events(ep: ie::Endpoint&, st: NodeState&) {
    var ev = ie::IrohEndpointEvent { .. };
    var chunk: u8[>..] = [];
    var fin = false;
    while ie::endpoint_poll_event(ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected ||
            ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            st.connected = true;
            st.conn_id = ev.conn_id;
        } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
            chunk.clear();
            let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, chunk, fin);
            if n > 0 { st.rx_data.append(chunk[..n]); }
            if fin {
                st.stream_id = ev.stream_id;
                st.got_fin = true;
            }
        } else if ev.kind == ie::IrohEndpointEventKind.ObservedAddress {
            st.obs_port = ev.peer_port;
        } else if ev.kind == ie::IrohEndpointEventKind.NatAddAddress {
            let _ = st.cand_ip.try_set(ev.peer_ip[..]);
            st.cand_port = ev.peer_port;
        } else if ev.kind == ie::IrohEndpointEventKind.NatReachOut {
            st.reach_round = ev.stream_id;
        } else if ev.kind == ie::IrohEndpointEventKind.NatRemoveAddress {
            st.rem_seq = ev.stream_id;
        } else if ev.kind == ie::IrohEndpointEventKind.PathMigrated {
            st.migrated = true;
            let _ = st.mig_ip.try_set(ev.peer_ip[..]);
            st.mig_port = ev.peer_port;
        }
    }
}

fn pump_both_nodes(
    ep_a:   ie::Endpoint&,
    st_a:   NodeState&,
    ep_b:   ie::Endpoint&,
    st_b:   NodeState&,
    now_ns: u64&,
    ticks:  i64 = 80,
) {
    for _ in ticks {
        ie::endpoint_step(ep_a, now_ns);
        ie::endpoint_step(ep_b, now_ns);
        drain_node_events(ep_a, st_a);
        drain_node_events(ep_b, st_b);
        now_ns += 5000000;
        sleep_ms(2);
    }
}

fn main() {
    // 1. Start local iroh-relay V3 server and local Pkarr HTTP relay.
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    let rport = net::tcp_getsockname_port(rfd);
    var rraw: u8[..128] = [];
    format(rraw, "http://127.0.0.1:", rport, "/");
    var rurl = ib::RelayUrl { .. };
    assert(ib::parse_relay_url(rraw[..], rurl));
    var rcanon: u8[..256] = [];
    assert(ib::relay_url_signature_canonical(rurl, rcanon));
    let th_relay = thread_spawn(e2e_relay_hub_worker, E2eRelayWorkerArg {
        listen_fd:     rfd,
        canonical_url: rcanon,
    });

    let pfd = net::tcp_listen("127.0.0.1", 0, 4);
    assert(pfd > 0);
    let pport = net::tcp_getsockname_port(pfd);

    // 2. Bind endpoints A and B both registered with the home relay + QAD + NAT traversal.
    let seed_a: u8[32] = [0xA1; 32];
    let seed_b: u8[32] = [0xB2; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let id_b = ib::secret_key_public(sk_b);
    let th_pkarr = thread_spawn(e2e_pkarr_server, E2ePkarrServerArg {
        listen_fd: pfd,
        peer_id:   id_b,
    });

    var cfg_a = ie::EndpointConfig {
        secret_key:                sk_a,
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
    var cfg_b = ie::EndpointConfig {
        secret_key:                sk_b,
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
    assert(ie::append_alpn_label(cfg_b.alpn_wire, ECHO_ALPN));

    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    // 3. Publish B's RELAY-ONLY EndpointInfo (without UDP IP!) to Pkarr relay.
    var pcfg = il::PkarrRelayConfig { allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    var p_url: u8[..256] = [];
    format(p_url, "http://127.0.0.1:", pport, "/pkarr");
    let _ = pcfg.relay_url.try_set(p_url[..]);

    var info_b = il::EndpointInfo { endpoint_id: id_b, .. };
    assert(il::endpoint_info_add_relay(info_b, rurl.raw[..]));
    var spkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk_b, info_b, 30, il::pkarr_timestamp_now_us(), spkt));
    var pst: i32 = 0;
    assert(il::pkarr_relay_publish(pcfg, spkt, pst) && pst == 204);

    // 4. A dials B purely by EndpointId via Pkarr lookup -> QUIC RPK over Relay WebSocket!
    var now_ns: u64 = 1000000000;
    let cid_a, err_d = ie::endpoint_dial_by_id_pkarr(ep_a, id_b, pcfg, ECHO_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var st_a = NodeState { .. };
    var st_b = NodeState { .. };
    pump_both_nodes(ep_a, st_a, ep_b, st_b, now_ns, 120);
    assert(st_a.connected && st_b.connected && st_a.conn_id == cid_a && st_b.conn_id > 0);

    // 5. Bidirectional stream exchange strictly over Relay.
    let s0, ok_s0 = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s0);
    let _, ok_w0 = ie::endpoint_stream_write(ep_a, cid_a, s0, "hello-over-relay", true);
    assert(ok_w0);
    pump_both_nodes(ep_a, st_a, ep_b, st_b, now_ns, 60);
    assert(st_b.got_fin && st_b.rx_data[..] == "hello-over-relay");
    st_b.rx_data.clear();
    st_b.got_fin = false;

    // 6. B advertises its real UDP IP:port via QAD + ADD_ADDRESS; A upgrades path via PATH_CHALLENGE.
    assert(ie::endpoint_send_observed_address(ep_b, st_b.conn_id, 1, "127.0.0.1", ep_a.local_port));
    assert(ie::endpoint_send_add_address(ep_b, st_b.conn_id, 2, "127.0.0.1", ep_b.local_port));
    pump_both_nodes(ep_a, st_a, ep_b, st_b, now_ns, 40);
    assert(st_a.obs_port == ep_a.local_port);
    assert(st_a.cand_ip[..] == "127.0.0.1" && st_a.cand_port == ep_b.local_port);

    assert(ie::endpoint_send_reach_out(ep_a, cid_a, 1, "127.0.0.1", ep_a.local_port));
    assert(ie::endpoint_probe_path(ep_a, cid_a, st_a.cand_ip[..], st_a.cand_port));
    pump_both_nodes(ep_a, st_a, ep_b, st_b, now_ns, 80);
    assert(st_b.reach_round == 1);
    assert(st_a.migrated && st_a.mig_ip[..] == "127.0.0.1" && st_a.mig_port == ep_b.local_port);

    assert(ie::endpoint_send_remove_address(ep_b, st_b.conn_id, 2));
    pump_both_nodes(ep_a, st_a, ep_b, st_b, now_ns, 20);
    assert(st_a.rem_seq == 2);

    // 6b. Exercise direct relay dial, DoH lookup dial, and UDP DNS lookup dial.
    let cid_rel, err_rel = ie::endpoint_dial_relay(ep_a, id_b, ECHO_ALPN, now_ns);
    assert(err_rel == ie::IrohEndpointError.None && cid_rel > 0 && cid_rel != cid_a);
    ie::endpoint_close_conn(ep_a, cid_rel);

    var doh_url: u8[..256] = [];
    format(doh_url, "http://127.0.0.1:", pport, "/dns-query");
    var dcfg_doh = il::DnsLookupConfig { allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    let _ = dcfg_doh.doh_url.try_set(doh_url[..]);
    let cid_doh, err_doh = ie::endpoint_dial_by_id_doh(
        ep_a, id_b, dcfg_doh, "iroh.test.", ECHO_ALPN, now_ns,
    );
    assert(err_doh == ie::IrohEndpointError.None && cid_doh > 0);
    ie::endpoint_close_conn(ep_a, cid_doh);

    let dfd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(dfd > 0);
    let dport = net::tcp_getsockname_port(dfd);
    var udp_info = il::EndpointInfo { endpoint_id: id_b, .. };
    let loop_ip, _ = core::parse_ip_addr("127.0.0.1");
    assert(il::endpoint_info_add_ip(udp_info, loop_ip, ep_b.local_port));
    let th_udp = thread_spawn(e2e_udp_dns_server, E2eUdpDnsArg {
        sock_fd: dfd,
        info:    udp_info,
    });
    var dcfg_udp = il::DnsLookupConfig {
        udp_server_port:     dport,
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    let _ = dcfg_udp.udp_server_ip.try_set("127.0.0.1");
    let cid_udp, err_udp = ie::endpoint_dial_by_id_udp(
        ep_a, id_b, dcfg_udp, "iroh.test.", ECHO_ALPN, now_ns,
    );
    assert(err_udp == ie::IrohEndpointError.None && cid_udp > 0);
    ie::endpoint_close_conn(ep_a, cid_udp);
    assert(thread_wait(th_udp));
    net::tcp_close(dfd);

    // 7. Close the relay hub completely; stream continues working over direct UDP path!
    ie::endpoint_close_relay(ep_a);
    ie::endpoint_close_relay(ep_b);
    let s1, ok_s1 = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s1);
    let _, ok_w1 = ie::endpoint_stream_write(ep_a, cid_a, s1, "upgraded-direct-udp", true);
    assert(ok_w1);
    pump_both_nodes(ep_a, st_a, ep_b, st_b, now_ns, 60);
    assert(st_b.got_fin && st_b.rx_data[..] == "upgraded-direct-udp");

    assert(thread_wait(th_pkarr));
    net::tcp_close(pfd);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
    print("IROH_ENDPOINT_RELAY_E2E_OK\n");
}
