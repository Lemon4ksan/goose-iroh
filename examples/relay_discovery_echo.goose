// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Runnable end-to-end demo: Pkarr discovery -> iroh-relay V3 QUIC RPK -> direct UDP hole-punch upgrade.
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace ie = iroh_endpoint;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace ir = iroh_relay;
namespace net = wing_net;

const DEMO_ALPN: const u8[:] = "iroh-relay-demo/1";

struct HubArg {
    listen_fd: i64       = -1,
    canon_url: u8[..256] = [],
}

thread_fn relay_hub_worker(arg: HubArg) {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: ir::RelayProtocolVersion.V3,
        ..
    };
    let _ = scfg.relay_canonical_url.try_set(arg.canon_url[..]);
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

struct PkarrArg {
    listen_fd: i64 = -1,
}

fn read_http_req(fd: i64, raw: u8[..4096]&, hdr_end: i64&, body_len: i64&) -> bool {
    raw.clear();
    hdr_end = -1;
    body_len = 0;
    var chunk: u8[1024] = [0; 1024];
    for _ in 32 {
        let n = net::tcp_recv_slice(fd, chunk[..], 3000);
        guard n > 0 else { break; }
        guard raw.try_append(chunk[..n]) else { return false; }
        if hdr_end < 0 {
            let pos = core::fast_find_crlfcrlf(raw[..]);
            if pos >= 0 {
                hdr_end = pos + 4;
                let cl_pos = core::index_of_fold(raw[..hdr_end], "content-length:");
                if cl_pos >= 0 {
                    var p = cl_pos + 15;
                    while p < hdr_end && (raw[p] == ' ' || raw[p] == '\t') { p += 1; }
                    let eol = core::index_of_byte(raw[p..hdr_end], '\r');
                    if eol > 0 {
                        let plen, ok_p = core::parse_i64_dec(raw[p..p + eol]);
                        if ok_p && plen >= 0 { body_len = plen; }
                    }
                }
            }
        }
        if hdr_end >= 0 && raw.len >= hdr_end + body_len { return true; }
    }
    return hdr_end >= 0 && raw.len >= hdr_end + body_len;
}

fn send_http_resp(fd: i64, status: const u8[:], ctype: const u8[:], body: const u8[:]) {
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

thread_fn pkarr_worker(arg: PkarrArg) {
    var stored: u8[..1072] = [];
    for _ in 2 {
        let fd = net::tcp_accept(arg.listen_fd, 15000);
        guard fd > 0 else { break; }
        var raw:      u8[..4096] = [];
        var hdr_end:  i64        = -1;
        var body_len: i64        = 0;
        if read_http_req(fd, raw, hdr_end, body_len) {
            if raw[..].starts_with("PUT /pkarr/") {
                let _ = stored.try_set(raw[hdr_end..hdr_end + body_len]);
                send_http_resp(fd, "204 No Content", "text/plain", "");
            } else if raw[..].starts_with("GET /pkarr/") {
                send_http_resp(fd, "200 OK", "application/octet-stream", stored[..]);
            }
        }
        net::tcp_close(fd);
    }
}

struct PeerState {
    conn_id:  u64      = 0,
    got_fin:  bool     = false,
    migrated: bool     = false,
    cand_ip:  u8[..64] = [],
    cand_p:   u16      = 0,
    rx_buf:   u8[>..]  = [],
}

fn poll_peer(ep: ie::Endpoint&, st: PeerState&) {
    var ev = ie::IrohEndpointEvent { .. };
    var chunk: u8[>..] = [];
    var fin = false;
    while ie::endpoint_poll_event(ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected ||
            ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            st.conn_id = ev.conn_id;
        } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
            chunk.clear();
            let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, chunk, fin);
            if n > 0 { st.rx_buf.append(chunk[..n]); }
            if fin { st.got_fin = true; }
        } else if ev.kind == ie::IrohEndpointEventKind.NatAddAddress {
            let _ = st.cand_ip.try_set(ev.peer_ip[..]);
            st.cand_p = ev.peer_port;
        } else if ev.kind == ie::IrohEndpointEventKind.PathMigrated {
            st.migrated = true;
        }
    }
}

fn step_both(ep_a: ie::Endpoint&, st_a: PeerState&, ep_b: ie::Endpoint&, st_b: PeerState&, now_ns: u64&, ticks: i64) {
    for _ in ticks {
        ie::endpoint_step(ep_a, now_ns);
        ie::endpoint_step(ep_b, now_ns);
        poll_peer(ep_a, st_a);
        poll_peer(ep_b, st_b);
        now_ns += 5000000;
        sleep_ms(2);
    }
}

fn main() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    let rport = net::tcp_getsockname_port(rfd);
    var rraw: u8[..128] = [];
    format(rraw, "http://127.0.0.1:", rport, "/");
    var rurl = ib::RelayUrl { .. };
    assert(ib::parse_relay_url(rraw[..], rurl));
    var rcanon: u8[..256] = [];
    assert(ib::relay_url_signature_canonical(rurl, rcanon));
    let th_relay = thread_spawn(relay_hub_worker, HubArg { listen_fd: rfd, canon_url: rcanon });

    let pfd = net::tcp_listen("127.0.0.1", 0, 4);
    let pport = net::tcp_getsockname_port(pfd);
    let th_pkarr = thread_spawn(pkarr_worker, PkarrArg { listen_fd: pfd });

    let sk_b, ok_skb = ib::secret_key_generate();
    assert(ok_skb);
    let id_b = ib::secret_key_public(sk_b);

    var cfg_a = ie::EndpointConfig {
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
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
        relay_url:                 rurl,
        has_relay_url:             true,
        relay_allow_loopback_ssrf: true,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    assert(ie::append_alpn_label(cfg_b.alpn_wire, DEMO_ALPN));

    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    // Publish relay-only EndpointInfo for B to local Pkarr relay.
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

    // Dial B solely by EndpointId -> connects over Relay V3 WebSocket.
    var now_ns: u64 = 1000000000;
    let cid_a, err_d = ie::endpoint_dial_by_id_pkarr(ep_a, id_b, pcfg, DEMO_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);
    var st_a = PeerState { .. };
    var st_b = PeerState { .. };
    step_both(ep_a, st_a, ep_b, st_b, now_ns, 100);

    let s0, ok_s0 = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s0);
    let _, _ = ie::endpoint_stream_write(ep_a, cid_a, s0, "hello via relay", true);
    step_both(ep_a, st_a, ep_b, st_b, now_ns, 60);
    assert(st_b.got_fin && st_b.rx_buf[..] == "hello via relay");
    st_b.rx_buf.clear();
    st_b.got_fin = false;

    // Upgrade to direct UDP using ADD_ADDRESS + PATH_CHALLENGE, then shut down the relay.
    assert(ie::endpoint_send_add_address(ep_b, st_b.conn_id, 1, "127.0.0.1", ep_b.local_port));
    step_both(ep_a, st_a, ep_b, st_b, now_ns, 30);
    assert(ie::endpoint_probe_path(ep_a, cid_a, st_a.cand_ip[..], st_a.cand_p));
    step_both(ep_a, st_a, ep_b, st_b, now_ns, 60);
    assert(st_a.migrated);

    ie::endpoint_close_relay(ep_a);
    ie::endpoint_close_relay(ep_b);
    let s1, ok_s1 = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s1);
    let _, _ = ie::endpoint_stream_write(ep_a, cid_a, s1, "direct udp after hole punch", true);
    step_both(ep_a, st_a, ep_b, st_b, now_ns, 60);
    assert(st_b.got_fin && st_b.rx_buf[..] == "direct udp after hole punch");
    print("Relay + Pkarr + direct UDP upgrade OK: ", st_b.rx_buf[..], "\n");

    assert(thread_wait(th_pkarr));
    net::tcp_close(pfd);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
}
