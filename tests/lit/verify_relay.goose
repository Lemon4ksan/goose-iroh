// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of iroh-relay v1/v2/v3 wire codecs, handshake, and live WebSocket relaying.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// RUN: goose build --offline -O2 -o %t.relayd.exe %S/../../apps/iroh_relayd.goose
// RUN: python %S/relayd_metrics_smoke.py %t.relayd.exe %t.exe | %FileCheck %s --prefix METRICS
// CHECK: IROH_RELAY_OK
// METRICS: Content-Type: text/plain; version=0.0.4
// METRICS: # HELP iroh_relay_sessions_active
// METRICS: # TYPE iroh_relay_sessions_active gauge
// METRICS: iroh_relay_sessions_active 0
// METRICS: iroh_relay_sessions_disconnected_total 1
// METRICS: iroh_relay_auth_failures_total 1

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import iroh from "../..";

namespace core = wing_core;
namespace net = wing_net;
namespace tls = wing_tls;
namespace ib = iroh_base;
namespace ir = iroh_relay;

fn assert_bytes_hex(actual: const u8[:], expected_hex: const u8[:]) {
    var got: u8[..512] = [];
    for b in actual { core::format_u8_hex(b, got, false); }
    assert(got[..] == expected_hex);
}

fn test_relay_url_and_versions() {
    var u1 = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://example.com", u1));
    var ws1: u8[..256] = [];
    assert(ir::build_relay_ws_url(u1, ws1));
    assert(ws1[..] == "wss://example.com/relay");

    var u2 = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("http://127.0.0.1:8080/prefix", u2));
    var ws2: u8[..256] = [];
    assert(ir::build_relay_ws_url(u2, ws2));
    assert(ws2[..] == "ws://127.0.0.1:8080/prefix/relay");

    var offer: u8[..128] = [];
    assert(ir::relay_subprotocols_offer(ir::RelayProtocolVersion.V1, offer));
    assert(offer[..] == "iroh-relay-v3, iroh-relay-v2, iroh-relay-v1");
    assert(ir::relay_subprotocols_offer(ir::RelayProtocolVersion.V3, offer));
    assert(offer[..] == "iroh-relay-v3");

    let v3, ok3 = ir::parse_relay_protocol_version("iroh-relay-v3");
    assert(ok3 && v3 == ir::RelayProtocolVersion.V3);
    assert(ir::relay_protocol_version_str(v3) == "iroh-relay-v3");
    assert(ir::relay_frame_type_tag(ir::RelayFrameType.Status) == 13);
    let _, bad_v = ir::parse_relay_protocol_version("iroh-relay-v99");
    assert(!bad_v);
}

fn test_relay_frame_snapshots() {
    let seed42: u8[32] = [42; 32];
    let sk, ok_sk = ib::secret_key_from_bytes(seed42[..]);
    assert(ok_sk);
    let peer = ib::secret_key_public(sk);
    let ping8: u8[8] = [42; 8];

    var wire: u8[>..] = [];
    assert(ir::encode_relay_health_frame("Hello? Yes this is dog.", wire));
    assert_bytes_hex(wire[..], "0b48656c6c6f3f20596573207468697320697320646f672e");

    assert(ir::encode_relay_endpoint_gone_frame(peer, wire));
    assert_bytes_hex(wire[..], "08197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61");

    assert(ir::encode_relay_ping_frame(ping8, wire));
    assert_bytes_hex(wire[..], "092a2a2a2a2a2a2a2a");

    assert(ir::encode_relay_pong_frame(ping8, wire));
    assert_bytes_hex(wire[..], "0a2a2a2a2a2a2a2a2a");

    assert(ir::encode_relay_restarting_frame(10, 20, wire));
    assert_bytes_hex(wire[..], "0c0000000a00000014");

    assert(ir::encode_relay_status_frame(ir::RelayStatusCode.SameEndpointIdConnected, 0, wire));
    assert_bytes_hex(wire[..], "0d01");
    assert(ir::encode_relay_status_frame(ir::RelayStatusCode.RateLimited, 0, wire));
    assert_bytes_hex(wire[..], "0d02");

    assert(ir::encode_relay_to_client_datagrams(peer, "Hello World!", wire, 3, 6));
    assert_bytes_hex(
        wire[..],
        "07197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d6103000648656c6c6f20576f726c6421",
    );

    assert(ir::encode_relay_to_client_datagrams(peer, "Hello World!", wire, 3, 0));
    assert_bytes_hex(
        wire[..],
        "06197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d610348656c6c6f20576f726c6421",
    );

    assert(ir::encode_client_to_relay_datagrams(peer, "Hello World!", wire, 3, 6));
    assert_bytes_hex(
        wire[..],
        "05197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d6103000648656c6c6f20576f726c6421",
    );

    assert(ir::encode_client_to_relay_datagrams(peer, "Hello World!", wire, 3, 0));
    assert_bytes_hex(
        wire[..],
        "04197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d610348656c6c6f20576f726c6421",
    );
}

fn test_relay_decode_and_negative_bounds() {
    let seed42: u8[32] = [42; 32];
    let sk, _ = ib::secret_key_from_bytes(seed42[..]);
    let peer = ib::secret_key_public(sk);

    var wire: u8[>..] = [];
    assert(ir::encode_relay_to_client_datagrams(peer, "Hello World!", wire, 3, 6));
    let sev, ok_s = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V3);
    assert(ok_s && sev.kind == ir::RelayToClientKind.Datagrams);
    assert(core::ct_eq_bytes(sev.remote_id.bytes[..], peer.bytes[..]));
    assert(sev.ecn == 3 && sev.segment_size == 6);
    assert(wire[sev.payload_off..sev.payload_off + sev.payload_len] == "Hello World!");

    // Health frame is rejected in V2/V3 and accepted in V1.
    assert(ir::encode_relay_health_frame("warn", wire));
    let _, bad_h_v2 = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V2);
    assert(!bad_h_v2);
    let h_v1, ok_h_v1 = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V1);
    assert(ok_h_v1 && h_v1.kind == ir::RelayToClientKind.Health);
    assert(wire[h_v1.payload_off..h_v1.payload_off + h_v1.payload_len] == "warn");

    // Status frame is rejected in V1 and accepted in V2/V3.
    assert(ir::encode_relay_status_frame(ir::RelayStatusCode.RateLimited, 0, wire));
    let _, bad_st_v1 = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V1);
    assert(!bad_st_v1);
    let st_v2, ok_st_v2 = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V2);
    assert(ok_st_v2 && st_v2.kind == ir::RelayToClientKind.Status);
    assert(st_v2.status_code == ir::RelayStatusCode.RateLimited);

    // Undersized datagrams and unknown frame tags must fail closed.
    let undersized: u8[1] = [0x04];
    let _, bad_u = ir::decode_client_to_relay_msg(undersized[..]);
    assert(!bad_u);
    let unknown_tag: u8[2] = [0x20, 0x00];
    let _, bad_tag = ir::decode_relay_to_client_msg(unknown_tag[..], ir::RelayProtocolVersion.V3);
    assert(!bad_tag);
}

fn test_relay_handshake_codecs_and_auth() {
    var vbuf: u8[..16] = [];
    assert(ir::encode_postcard_uvarint(16384, vbuf));
    assert_bytes_hex(vbuf[..], "808001");
    var cidx: i64 = 0;
    let dv, ok_dv = ir::decode_postcard_uvarint_cursor(vbuf[..], cidx);
    assert(ok_dv && dv == 16384 && cidx == 3);

    // 11-byte postcard varint exceeds u64 max encoded length (10 bytes).
    let bad_varint: u8[11] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    cidx = 0;
    let _, ok_bv = ir::decode_postcard_uvarint_cursor(bad_varint[..], cidx);
    assert(!ok_bv && cidx == 0);

    let seed7: u8[32] = [7; 32];
    let sk, _ = ib::secret_key_from_bytes(seed7[..]);
    let pub_id = ib::secret_key_public(sk);
    let ch: u8[16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    var wire: u8[>..] = [];
    assert(ir::encode_server_challenge_frame(ch, wire));
    assert(wire.len == 17 && wire[0] == 0x00);
    var dec_ch: u8[16] = [0; 16];
    assert(ir::decode_server_challenge_frame(wire[..], dec_ch));
    assert(core::ct_eq_bytes(dec_ch[..], ch[..]));

    // V2 (unbound) vs V3 (bound to canonical relay URL, rejects cross-URL replay).
    assert(ir::sign_client_auth_frame(sk, ch, "", wire));
    assert(wire.len == 98 && wire[0] == 0x01 && wire[33] == 0x40);
    var ver_id = ib::EndpointId { .. };
    assert(ir::verify_client_auth_frame(wire[..], ch, "", ver_id));
    assert(core::ct_eq_bytes(ver_id.bytes[..], pub_id.bytes[..]));
    assert(!ir::verify_client_auth_frame(wire[..], ch, "https://relay.example/", ver_id));

    let url_canon = "https://use1-1.relay.iroh.network/";
    assert(ir::sign_client_auth_frame(sk, ch, url_canon, wire));
    assert(ir::verify_client_auth_frame(wire[..], ch, url_canon, ver_id));
    assert(!ir::verify_client_auth_frame(wire[..], ch, "https://evil.relay.example/", ver_id));

    assert(ir::encode_server_confirms_auth_frame(wire));
    assert_bytes_hex(wire[..], "02");
    assert(ir::decode_server_confirms_auth_frame(wire[..]));

    assert(ir::encode_server_denies_auth_frame("denied", wire));
    assert_bytes_hex(wire[..], "030664656e696564");
    var reason: u8[..512] = [];
    assert(ir::decode_server_denies_auth_frame(wire[..], reason));
    assert(reason[..] == "denied");

    // KeyMaterialClientAuth header wire layout check (32 + 1 + 64 + 16 = 113 bytes -> 151 base64url chars).
    let dummy_sig: u8[64] = [0xAA; 64];
    let dummy_sfx: u8[16] = [0xBB; 16];
    var hdr_val: u8[..256] = [];
    assert(ir::encode_key_material_auth_value(pub_id, dummy_sig, dummy_sfx, hdr_val));
    assert(hdr_val.len == 151 && !hdr_val[..].contains_byte('='));
    var dec_id = ib::EndpointId { .. };
    var dec_sig: u8[64] = [0; 64];
    var dec_sfx: u8[16] = [0; 16];
    assert(ir::decode_key_material_auth_value(hdr_val[..], dec_id, dec_sig, dec_sfx));
    assert(core::ct_eq_bytes(dec_id.bytes[..], pub_id.bytes[..]));
    assert(core::ct_eq_bytes(dec_sig[..], dummy_sig[..]));
    assert(core::ct_eq_bytes(dec_sfx[..], dummy_sfx[..]));
}

struct LiveRelayWorkerArg {
    listen_fd:         i64                      = -1,
    use_tls:           bool                     = false,
    expected_clients:  i64                      = 1,
    min_ver:           ir::RelayProtocolVersion = ir::RelayProtocolVersion.V2,
    canonical_url:     u8[..256]                = [],
    force_deny_access: bool                     = false,
}

thread_fn live_relay_hub_worker(arg: LiveRelayWorkerArg) {
    let cert_seed: u8[32] = [0x35; 32];
    var cert_der: u8[..2048] = [];
    if arg.use_tls {
        guard tls::build_test_ed25519_cert_der(cert_seed, "127.0.0.1", "localhost", "127.0.0.1", cert_der) else {
            return;
        }
    }
    var scfg = ir::RelayServerConfig {
        min_protocol_version: arg.min_ver,
        ..
    };
    let _ = scfg.relay_canonical_url.try_set(arg.canonical_url[..]);
    var hub = ir::RelayServerHub { .. };

    var accepted: i64 = 0;
    for _ in 1200 {
        if accepted < arg.expected_clients {
            let fd = net::tcp_accept(arg.listen_fd, 5);
            if fd > 0 {
                var tr: net::Transport = net::Transport.Tcp { fd: fd };
                var tls_ok = true;
                if arg.use_tls {
                    var tls_cfg = tls::ServerHandshakeConfig { priv_seed: cert_seed, .. };
                    let _ = tls_cfg.cert_der.try_set(cert_der[..]);
                    let _ = tls_cfg.alpn.try_set("http/1.1");
                    let slot, ok_hs = tls::server_handshake(fd, tls_cfg);
                    if !ok_hs {
                        net::tcp_close(fd);
                        tls_ok = false;
                    } else {
                        tr = net::Transport.Tls { fd: fd, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: slot };
                    }
                }
                if tls_ok {
                    var sess = ir::RelayServerSession { .. };
                    let ok_acc = ir::relay_server_accept_transport(
                        tr,
                        scfg,
                        !arg.force_deny_access,
                        sess,
                        3000,
                    );
                    if ok_acc {
                        let _ = ir::relay_hub_add_session(hub, sess);
                    }
                }
                accepted += 1;
            }
        }
        let active = ir::relay_hub_step(hub, 5);
        if accepted >= arg.expected_clients && active == 0 { break; }
    }
    ir::relay_hub_close_all(hub);
}

fn build_local_relay_url(port: u16, use_tls: bool, out: ib::RelayUrl&) {
    var raw: u8[..128] = [];
    if use_tls {
        format(raw, "https://127.0.0.1:", port, "/");
    } else {
        format(raw, "http://127.0.0.1:", port, "/");
    }
    assert(ib::parse_relay_url(raw[..], out));
}

fn test_relay_ws_challenge_and_wss_ekm() {
    // 1. Live wss:// (TLS 1.3 + KeyMaterialClientAuth 0-RTT) + V3 + 2-client forwarding hub.
    let lfd1 = net::tcp_listen("127.0.0.1", 0, 8);
    assert(lfd1 > 0);
    let port1 = net::tcp_getsockname_port(lfd1);
    var url1 = ib::RelayUrl { .. };
    build_local_relay_url(port1, true, url1);
    var canon1: u8[..256] = [];
    assert(ib::relay_url_signature_canonical(url1, canon1));

    var w1 = LiveRelayWorkerArg {
        listen_fd:        lfd1,
        use_tls:          true,
        expected_clients: 2,
        min_ver:          ir::RelayProtocolVersion.V3,
        ..
    };
    let _ = w1.canonical_url.try_set(canon1[..]);
    let th1 = thread_spawn(live_relay_hub_worker, w1);

    let seed_a: u8[32] = [0x11; 32];
    let seed_b: u8[32] = [0x22; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let id_a = ib::secret_key_public(sk_a);
    let id_b = ib::secret_key_public(sk_b);

    var cert_der: u8[..2048] = [];
    let cert_seed: u8[32] = [0x35; 32];
    assert(tls::build_test_ed25519_cert_der(cert_seed, "127.0.0.1", "localhost", "127.0.0.1", cert_der));

    var cfg_a = ir::RelayClientConfig {
        secret_key:           sk_a,
        relay_url:            url1,
        min_protocol_version: ir::RelayProtocolVersion.V3,
        allow_loopback_ssrf:  true,
        ..
    };
    let _ = cfg_a.custom_ca_der.try_set(cert_der[..]);
    var cfg_b = cfg_a;
    cfg_b.secret_key = sk_b;

    var cli_a = ir::RelayClient { .. };
    var cli_b = ir::RelayClient { .. };
    assert(ir::relay_client_connect(cfg_a, cli_a));
    assert(cli_a.protocol_version == ir::RelayProtocolVersion.V3);
    assert(cli_a.auth_mechanism == ir::RelayAuthMechanism.SignedKeyMaterial);

    assert(ir::relay_client_connect(cfg_b, cli_b));
    assert(cli_b.protocol_version == ir::RelayProtocolVersion.V3);
    assert(cli_b.auth_mechanism == ir::RelayAuthMechanism.SignedKeyMaterial);

    assert(ir::relay_client_send_datagram(cli_a, id_b, "ping-via-wss-relay"));
    var ev_b = ir::RelayToClientMsg { .. };
    var buf_b: u8[>..] = [];
    assert(ir::relay_client_recv(cli_b, 3000, ev_b, buf_b) == 1);
    assert(ev_b.kind == ir::RelayToClientKind.Datagrams);
    assert(core::ct_eq_bytes(ev_b.remote_id.bytes[..], id_a.bytes[..]));
    assert(buf_b[ev_b.payload_off..ev_b.payload_off + ev_b.payload_len] == "ping-via-wss-relay");

    // Closing A causes hub to send EndpointGone(id_a) to B.
    ir::relay_client_close(cli_a);
    assert(ir::relay_client_recv(cli_b, 3000, ev_b, buf_b) == 1);
    assert(ev_b.kind == ir::RelayToClientKind.EndpointGone);
    assert(core::ct_eq_bytes(ev_b.remote_id.bytes[..], id_a.bytes[..]));
    ir::relay_client_close(cli_b);

    assert(thread_wait(th1));
    net::tcp_close(lfd1);

    // 2. Plaintext ws:// fallback (SignedChallenge with V3 canonical URL + Ping/Pong + Deny).
    let lfd2 = net::tcp_listen("127.0.0.1", 0, 8);
    assert(lfd2 > 0);
    let port2 = net::tcp_getsockname_port(lfd2);
    var url2 = ib::RelayUrl { .. };
    build_local_relay_url(port2, false, url2);
    var canon2: u8[..256] = [];
    assert(ib::relay_url_signature_canonical(url2, canon2));

    var w2 = LiveRelayWorkerArg {
        listen_fd:        lfd2,
        use_tls:          false,
        expected_clients: 2,
        min_ver:          ir::RelayProtocolVersion.V3,
        ..
    };
    let _ = w2.canonical_url.try_set(canon2[..]);
    let th2 = thread_spawn(live_relay_hub_worker, w2);

    var cfg_p = ir::RelayClientConfig {
        secret_key:           sk_a,
        relay_url:            url2,
        min_protocol_version: ir::RelayProtocolVersion.V3,
        allow_loopback_ssrf:  true,
        ..
    };
    var cli_p = ir::RelayClient { .. };
    assert(ir::relay_client_connect(cfg_p, cli_p));
    assert(cli_p.auth_mechanism == ir::RelayAuthMechanism.SignedChallenge);

    let p8: u8[8] = [1, 3, 5, 7, 9, 11, 13, 15];
    assert(ir::relay_client_send_ping(cli_p, p8));
    var ev_p = ir::RelayToClientMsg { .. };
    var buf_p: u8[>..] = [];
    assert(ir::relay_client_recv(cli_p, 3000, ev_p, buf_p) == 1);
    assert(ev_p.kind == ir::RelayToClientKind.Pong && core::ct_eq_bytes(ev_p.ping_data[..], p8[..]));

    // Duplicate EndpointId reconnect notifies prior active connection with SameEndpointIdConnected.
    var cli_dup = ir::RelayClient { .. };
    assert(ir::relay_client_connect(cfg_p, cli_dup));
    assert(ir::relay_client_recv(cli_p, 3000, ev_p, buf_p) == 1);
    assert(
        ev_p.kind == ir::RelayToClientKind.Status &&
        ev_p.status_code == ir::RelayStatusCode.SameEndpointIdConnected,
    );
    ir::relay_client_close(cli_p);
    ir::relay_client_close(cli_dup);
    assert(thread_wait(th2));
    net::tcp_close(lfd2);

    // 3. Explicit downgrade rejection (426) & ServerDeniesAuth access denial checks.
    let lfd3 = net::tcp_listen("127.0.0.1", 0, 4);
    assert(lfd3 > 0);
    let port3 = net::tcp_getsockname_port(lfd3);
    var url3 = ib::RelayUrl { .. };
    build_local_relay_url(port3, false, url3);
    var w3 = LiveRelayWorkerArg {
        listen_fd:         lfd3,
        use_tls:           false,
        expected_clients:  2,
        min_ver:           ir::RelayProtocolVersion.V2,
        force_deny_access: true,
        ..
    };
    let th3 = thread_spawn(live_relay_hub_worker, w3);
    var cfg_v3_req = cfg_p;
    cfg_v3_req.relay_url = url3;
    cfg_v3_req.min_protocol_version = ir::RelayProtocolVersion.V3;
    var cli_rej = ir::RelayClient { .. };
    assert(!ir::relay_client_connect(cfg_v3_req, cli_rej));

    var cfg_v2_deny = cfg_v3_req;
    cfg_v2_deny.min_protocol_version = ir::RelayProtocolVersion.V2;
    assert(!ir::relay_client_connect(cfg_v2_deny, cli_rej));
    assert(thread_wait(th3));
    net::tcp_close(lfd3);
}

fn send_tcp_all(fd: i64, data: const u8[:]) {
    var off: i64 = 0;
    while off < data.len {
        let sent = net::tcp_send(fd, data[off..]);
        assert(sent > 0);
        off += sent;
    }
}

fn recv_tcp_until_close(fd: i64, out_resp: u8[..4096]&) {
    out_resp.clear();
    var chunk: u8[1024] = [0; 1024];
    for _ in 64 {
        let n = net::tcp_recv_slice(fd, chunk[..], 1000);
        if n == 0 || n == -1 { break; }
        if n == -2 { continue; }
        assert(out_resp.try_append(chunk[..n]));
    }
    net::tcp_close(fd);
}

fn http_get_relayd_metrics(port: u16, out_resp: u8[..4096]&) {
    let fd = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd > 0);
    send_tcp_all(fd, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    recv_tcp_until_close(fd, out_resp);
    assert(core::starts_with(out_resp[..], "HTTP/1.1 200 OK\r\n"));
    assert(core::contains(out_resp[..], "Content-Type: text/plain; version=0.0.4\r\n"));
    assert(core::contains(out_resp[..], "# HELP iroh_relay_sessions_active "));
    assert(core::contains(out_resp[..], "# TYPE iroh_relay_sessions_active gauge\n"));
}

fn send_bad_relay_ws_upgrade(port: u16) {
    let fd = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd > 0);
    var req: u8[..256] = [];
    assert(req.try_append("GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\n"));
    assert(req.try_append("Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"));
    send_tcp_all(fd, req[..]);
    var resp: u8[..4096] = [];
    recv_tcp_until_close(fd, resp);
    assert(core::starts_with(resp[..], "HTTP/1.1 426 "));
}

fn run_relayd_metrics_smoke(port: u16) {
    var url = ib::RelayUrl { .. };
    build_local_relay_url(port, false, url);
    let seed: u8[32] = [0x44; 32];
    let sk, ok_sk = ib::secret_key_from_bytes(seed[..]);
    assert(ok_sk);

    let cfg = ir::RelayClientConfig {
        secret_key:          sk,
        relay_url:           url,
        allow_loopback_ssrf: true,
        connect_timeout_ms:  3000,
        read_timeout_ms:     1500,
        ..
    };
    var cli = ir::RelayClient { .. };
    assert(ir::relay_client_connect(cfg, cli));

    var resp1: u8[..4096] = [];
    http_get_relayd_metrics(port, resp1);
    assert(core::contains(resp1[..], "iroh_relay_sessions_active 1\n"));
    assert(core::contains(resp1[..], "iroh_relay_sessions_accepted_total 1\n"));
    assert(core::contains(resp1[..], "iroh_relay_sessions_disconnected_total 0\n"));

    ir::relay_client_close(cli);
    sleep_ms(100);
    send_bad_relay_ws_upgrade(port);

    var resp2: u8[..4096] = [];
    http_get_relayd_metrics(port, resp2);
    assert(core::contains(resp2[..], "iroh_relay_sessions_active 0\n"));
    assert(core::contains(resp2[..], "iroh_relay_sessions_accepted_total 1\n"));
    assert(core::contains(resp2[..], "iroh_relay_sessions_disconnected_total 1\n"));
    assert(core::contains(resp2[..], "iroh_relay_auth_failures_total 1\n"));
    write_stdout(resp2[..]);
    flush_stdout();
}

fn main() {
    let argv = args();
    if argv.len == 3 && argv[1] == "--relayd-metrics-smoke" {
        let port, ok_p = core::parse_u32_dec(argv[2]);
        assert(ok_p && port > 0 && port <= 65535);
        run_relayd_metrics_smoke(port as u16);
        return;
    }
    test_relay_url_and_versions();
    test_relay_frame_snapshots();
    test_relay_decode_and_negative_bounds();
    test_relay_handshake_codecs_and_auth();
    test_relay_ws_challenge_and_wss_ekm();
    print("IROH_RELAY_OK\n");
}
