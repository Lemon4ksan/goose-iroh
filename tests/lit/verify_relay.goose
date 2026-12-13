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
// METRICS: TLS_SMOKE_OK
// METRICS: PKARR_PERSIST_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import iroh from "../..";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace inr = iroh_net_report;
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

fn test_relay_hub_accept_outcomes() {
    var hub = ir::RelayServerHub { .. };
    var scfg = ir::RelayServerConfig { .. };
    let _ = scfg.auth_token.try_set("tok-secret");
    var scfg_open = ir::RelayServerConfig { .. };

    // 1. UpgradeRequired on missing Upgrade/Sec-WebSocket headers (not AuthFailed).
    var sa, ca, oka = net::open_virtual_pipe_pair();
    assert(oka);
    let bad_upg = "GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\r\n";
    assert(ca.send(bad_upg) == bad_upg.len as i32);
    assert(ir::relay_hub_accept_transport(hub, sa, scfg_open, true, 50) ==
        ir::RelayAcceptOutcome.UpgradeRequired);
    ca.close();

    // 2. AuthFailed on Bearer token mismatch.
    var sb, cb, okb = net::open_virtual_pipe_pair();
    assert(okb);
    let bad_tok = "GET /relay HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer bad\r\n\r\n";
    assert(cb.send(bad_tok) == bad_tok.len as i32);
    assert(ir::relay_hub_accept_transport(hub, sb, scfg, true, 50) ==
        ir::RelayAcceptOutcome.AuthFailed);
    cb.close();

    // 3. AuthFailed on bogus EKM header over non-TLS transport.
    var sc, cc, okc = net::open_virtual_pipe_pair();
    assert(okc);
    var ekm_req: u8[..512] = [];
    assert(ekm_req.try_append("GET /relay HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"));
    assert(ekm_req.try_append("Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"));
    assert(ekm_req.try_append("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
    assert(ekm_req.try_append("Sec-WebSocket-Protocol: iroh-relay-v2\r\n"));
    assert(ekm_req.try_append("x-iroh-relay-client-auth-v1: invalid\r\n\r\n"));
    assert(cc.send(ekm_req[..]) == ekm_req.len as i32);
    assert(ir::relay_hub_accept_transport(hub, sc, scfg_open, true, 50) ==
        ir::RelayAcceptOutcome.AuthFailed);
    cc.close();

    // 4. ReadTimeout on incomplete head, IoClosed on closed peer.
    var sd, cd, okd = net::open_virtual_pipe_pair();
    assert(okd);
    assert(cd.send("GET /relay ") == 11);
    assert(ir::relay_hub_accept_transport(hub, sd, scfg_open, true, 50) ==
        ir::RelayAcceptOutcome.ReadTimeout);
    cd.close();

    var se, ce, oke = net::open_virtual_pipe_pair();
    assert(oke);
    ce.close();
    assert(ir::relay_hub_accept_transport(hub, se, scfg_open, true, 50) ==
        ir::RelayAcceptOutcome.IoClosed);
}

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[..4096]&) {
    assert(out.try_append("-----BEGIN ") && out.try_append(label) && out.try_append("-----\n"));
    var b64: u8[..4096] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        assert(out.try_append(b64[pos..end]) && out.try_push('\n'));
        pos = end;
    }
    assert(out.try_append("-----END ") && out.try_append(label) && out.try_append("-----\n"));
}

fn write_test_pem_files(cert_path: const u8[:], key_path: const u8[:]) {
    let seed: u8[32] = [0x35; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(
        seed, "127.0.0.1", "localhost", "127.0.0.1", cert_der,
    ));
    var cert_pem: u8[..4096] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    let pkcs8_hdr: u8[16] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    var pkcs8_der: u8[..64] = [];
    defer core::secure_zeroize_slice(pkcs8_der[..]);
    assert(pkcs8_der.try_append(pkcs8_hdr[..]) && pkcs8_der.try_append(seed[..]));
    var key_pem: u8[..4096] = [];
    defer core::secure_zeroize_slice(key_pem[..]);
    append_pem_block("PRIVATE KEY", pkcs8_der[..], key_pem);
    assert(write_file_atomic(cert_path, cert_pem[..]));
    assert(write_file_atomic(key_path, key_pem[..]));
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

fn send_partial_timeout_req(port: u16) {
    let fd = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd > 0);
    send_tcp_all(fd, "GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    var resp: u8[..4096] = [];
    recv_tcp_until_close(fd, resp);
    assert(resp.len == 0);
}

fn send_bad_auth_ws_client(port: u16, sk: const ib::SecretKey&) {
    var ws_url: u8[..128] = [];
    format(ws_url, "ws://127.0.0.1:", port, "/relay");
    var sess = client::new_session();
    defer sess.close();
    sess.set_allow_loopback_ssrf(true);
    var parsed_u = core::Url { .. };
    var target: u8[..1024] = [];
    let tr, ok_tr = client::dial_ws_transport(sess, ws_url[..], parsed_u, target);
    assert(ok_tr);
    var ws = realtime::WsConn { .. };
    assert(client::complete_ws_upgrade_on_transport(
        tr, parsed_u.host(), target[..], 3000, ws, "", "iroh-relay-v2", "",
    ));
    var op:    u8      = 0;
    var frame: u8[>..] = [];
    assert(realtime::ws_recv_frame(ws, op, frame, 3000) == 1 && op == rfc::WS_OPCODE_BINARY);
    var ch: u8[16] = [0; 16];
    assert(ir::decode_server_challenge_frame(frame[..], ch));
    var bad_auth: u8[>..] = [];
    assert(ir::sign_client_auth_frame(sk, ch, "", bad_auth));
    bad_auth[bad_auth.len - 1] ^= 0xFF;
    assert(realtime::ws_send_binary(ws, bad_auth[..]));
    assert(realtime::ws_recv_frame(ws, op, frame, 3000) == 1 && op == rfc::WS_OPCODE_BINARY);
    var reason: u8[..512] = [];
    assert(ir::decode_server_denies_auth_frame(frame[..], reason));
    realtime::ws_close(ws);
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
    assert(core::contains(resp1[..], "iroh_relay_auth_failures_total 0\n"));

    ir::relay_client_close(cli);
    sleep_ms(100);
    send_bad_relay_ws_upgrade(port);
    var resp_426: u8[..4096] = [];
    http_get_relayd_metrics(port, resp_426);
    assert(core::contains(resp_426[..], "iroh_relay_auth_failures_total 0\n"));

    send_partial_timeout_req(port);
    var resp_to: u8[..4096] = [];
    http_get_relayd_metrics(port, resp_to);
    assert(core::contains(resp_to[..], "iroh_relay_auth_failures_total 0\n"));

    send_bad_auth_ws_client(port, sk);
    var resp2: u8[..4096] = [];
    http_get_relayd_metrics(port, resp2);
    assert(core::contains(resp2[..], "iroh_relay_sessions_active 0\n"));
    assert(core::contains(resp2[..], "iroh_relay_sessions_accepted_total 1\n"));
    assert(core::contains(resp2[..], "iroh_relay_sessions_disconnected_total 1\n"));
    assert(core::contains(resp2[..], "iroh_relay_auth_failures_total 1\n"));
    write_stdout(resp2[..]);
    flush_stdout();
}

fn build_smoke_cert_der(out_der: u8[..4096]&) {
    let seed: u8[32] = [0x35; 32];
    var der2k: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(
        seed, "127.0.0.1", "localhost", "127.0.0.1", der2k,
    ));
    assert(out_der.try_set(der2k[..]));
}

fn verify_https_get_contains(
    cert_der: const u8[:],
    url_str:  const u8[:],
    needle:   const u8[:],
) {
    var sess = client::new_session();
    defer sess.close();
    sess.tls_backend = tls::TlsBackendKind.PureGoose;
    sess.set_allow_loopback_ssrf(true);
    sess.set_tls_use_system_roots(false);
    assert(tls::add_trust_anchor_cert_der(sess.trust_store, cert_der));
    let resp, err = sess.get(url_str);
    assert(http::ok(err) && resp.status_code == 200);
    assert(core::contains(resp.body[..], needle));
}

fn run_relayd_tls_smoke(port: u16) {
    var cert_der: u8[..4096] = [];
    build_smoke_cert_der(cert_der);
    var url = ib::RelayUrl { .. };
    build_local_relay_url(port, true, url);

    var pcfg = inr::HttpProbeConfig {
        timeout_ms:          3000,
        allow_loopback_ssrf: true,
        ..
    };
    assert(pcfg.custom_ca_der.try_set(cert_der[..]));
    let probe = inr::probe_relay_http_204(url, pcfg);
    assert(probe.status == inr::HttpProbeStatus.Ok);
    assert(probe.http_status == 204 && probe.challenge_matched);

    var hurl: u8[..128] = [];
    format(hurl, "https://127.0.0.1:", port, "/healthz");
    verify_https_get_contains(cert_der[..], hurl[..], "\"iroh-relayd\"");

    let seed_a: u8[32] = [0x11; 32];
    let seed_b: u8[32] = [0x22; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let id_a = ib::secret_key_public(sk_a);
    let id_b = ib::secret_key_public(sk_b);

    var cfg_a = ir::RelayClientConfig {
        secret_key:           sk_a,
        relay_url:            url,
        min_protocol_version: ir::RelayProtocolVersion.V3,
        allow_loopback_ssrf:  true,
        connect_timeout_ms:   3000,
        read_timeout_ms:      2000,
        ..
    };
    assert(cfg_a.custom_ca_der.try_set(cert_der[..]));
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

    assert(ir::relay_client_send_datagram(cli_a, id_b, "hello-tls-relayd"));
    var ev_b = ir::RelayToClientMsg { .. };
    var buf_b: u8[>..] = [];
    assert(ir::relay_client_recv(cli_b, 3000, ev_b, buf_b) == 1);
    assert(ev_b.kind == ir::RelayToClientKind.Datagrams);
    assert(core::ct_eq_bytes(ev_b.remote_id.bytes[..], id_a.bytes[..]));
    assert(buf_b[ev_b.payload_off..ev_b.payload_off + ev_b.payload_len] == "hello-tls-relayd");

    var murl: u8[..128] = [];
    format(murl, "https://127.0.0.1:", port, "/metrics");
    verify_https_get_contains(cert_der[..], murl[..], "iroh_relay_sessions_active 2\n");
    ir::relay_client_close(cli_a);
    ir::relay_client_close(cli_b);

    var info = il::EndpointInfo { endpoint_id: id_a, .. };
    assert(info.relay_urls.try_push(url));
    var pkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk_a, info, 60, 1700000000000000, pkt));
    var pk_cfg = il::PkarrRelayConfig { allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    assert(pk_cfg.custom_ca_der.try_set(cert_der[..]));
    var pk_url: u8[..128] = [];
    format(pk_url, "https://127.0.0.1:", port, "/pkarr");
    assert(pk_cfg.relay_url.try_set(pk_url[..]));
    var status: i32 = 0;
    assert(il::pkarr_relay_publish(pk_cfg, pkt, status) && status == 204);
    print("TLS_SMOKE_OK\n");
}

fn run_relayd_pkarr_get(port: u16) {
    var cert_der: u8[..4096] = [];
    build_smoke_cert_der(cert_der);
    let seed_a: u8[32] = [0x11; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let id_a = ib::secret_key_public(sk_a);
    var pk_cfg = il::PkarrRelayConfig { allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    assert(pk_cfg.custom_ca_der.try_set(cert_der[..]));
    var pk_url: u8[..128] = [];
    format(pk_url, "https://127.0.0.1:", port, "/pkarr");
    assert(pk_cfg.relay_url.try_set(pk_url[..]));
    var res_pkt = il::PkarrSignedPacket { .. };
    var status: i32 = 0;
    assert(il::pkarr_relay_resolve(pk_cfg, id_a, res_pkt, status) && status == 200);
    var info = il::EndpointInfo { .. };
    assert(il::pkarr_extract_endpoint_info(res_pkt, info));
    assert(info.relay_urls.len == 1);
    assert(core::starts_with(info.relay_urls[0].raw[..], "https://127.0.0.1:"));
    print("PKARR_PERSIST_OK\n");
}

fn parse_cli_port(raw: const u8[:]) -> u16 {
    let port, ok_p = core::parse_u32_dec(raw);
    assert(ok_p && port > 0 && port <= 65535);
    return port as u16;
}

fn test_relay_control_and_uvarint_edges() {
    let seed9: u8[32] = [9; 32];
    let sk, _ = ib::secret_key_from_bytes(seed9[..]);
    let peer = ib::secret_key_public(sk);
    var wire: u8[>..] = [];

    // Health UTF-8 validation & endpoint_gone/restarting roundtrips and rejections.
    let bad_utf8: u8[2] = [0xFF, 0xFE];
    assert(!ir::encode_relay_health_frame(bad_utf8[..], wire));
    assert(ir::encode_relay_restarting_frame(120, 4500, wire));
    let rm, ok_rm = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V3);
    assert(ok_rm && rm.kind == ir::RelayToClientKind.Restarting);
    assert(rm.reconnect_in_ms == 120 && rm.try_for_ms == 4500);
    let _, bad_rm = ir::decode_relay_to_client_msg(wire[..wire.len - 1], ir::RelayProtocolVersion.V3);
    assert(!bad_rm);

    assert(ir::encode_relay_endpoint_gone_frame(peer, wire));
    let gm, ok_gm = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V2);
    assert(ok_gm && gm.kind == ir::RelayToClientKind.EndpointGone);
    assert(core::ct_eq_bytes(gm.remote_id.bytes[..], peer.bytes[..]));
    wire[1] = 0xFF;
    let _, bad_gm = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V2);
    assert(!bad_gm);

    assert(ir::encode_relay_status_frame(ir::RelayStatusCode.Unknown, 99, wire));
    let sm, ok_sm = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V3);
    assert(ok_sm && sm.status_code == ir::RelayStatusCode.Unknown && sm.status_raw == 99);
    wire.push(0x00);
    let _, bad_sm = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V3);
    assert(!bad_sm);

    // Client-to-relay Ping/Pong exact 8-byte guard and wrong-direction tag rejection.
    let ping_d: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    assert(ir::encode_relay_ping_frame(ping_d, wire));
    let pm, ok_pm = ir::decode_client_to_relay_msg(wire[..]);
    assert(ok_pm && pm.kind == ir::ClientToRelayKind.Ping);
    let _, bad_pm = ir::decode_client_to_relay_msg(wire[..wire.len - 1]);
    assert(!bad_pm);
    assert(ir::encode_relay_pong_frame(ping_d, wire));
    let qm, ok_qm = ir::decode_client_to_relay_msg(wire[..]);
    assert(ok_qm && qm.kind == ir::ClientToRelayKind.Pong);

    // Postcard uvarint 10th-byte overflow (b=2) and truncated EOF rollback checks.
    let trunc_uv: u8[2] = [0x80, 0x80];
    var idx: i64 = 1;
    let _, ok_tuv = ir::decode_postcard_uvarint_cursor(trunc_uv[..], idx);
    assert(!ok_tuv && idx == 1);
    let ovf_b2: u8[10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    idx = 0;
    let _, ok_ovf = ir::decode_postcard_uvarint_cursor(ovf_b2[..], idx);
    assert(!ok_ovf && idx == 0);
}

fn make_audit_relay_id(seed_byte: u8) -> ib::SecretKey, ib::EndpointId {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    return sk, ib::secret_key_public(sk);
}

fn test_relay_audit_regressions() {
    // RELAY_C03: multi-header Sec-WebSocket-Protocol negotiation.
    var scfg = ir::RelayServerConfig { min_protocol_version: ir::RelayProtocolVersion.V2, .. };
    assert(scfg.relay_canonical_url.try_set("https://relay.example/"));
    let multi_sub = "GET /relay HTTP/1.1\r\nHost: h\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: iroh-relay-v3\r\n\r\n";
    let ver_m, ok_vm = ir::pick_server_relay_version(multi_sub, scfg);
    assert(ok_vm && ver_m == ir::RelayProtocolVersion.V3);

    // RELAY_C04: valid decoded EKM header on non-TLS (slot 0xFFFF) falls back to challenge auth.
    let sk_a, id_a = make_audit_relay_id(0x71);
    let sig_a = ib::secret_key_sign(sk_a, "test-ekm");
    let suf: u8[16] = [0x2A; 16];
    var hdr_val: u8[..256] = [];
    assert(ir::encode_key_material_auth_value(id_a, sig_a, suf, hdr_val));
    var ekm_head: u8[..512] = [];
    assert(ekm_head.try_append("GET /relay HTTP/1.1\r\nHost: h\r\n"));
    assert(ekm_head.try_append("x-iroh-relay-client-auth-v1: "));
    assert(ekm_head.try_append(hdr_val[..]));
    assert(ekm_head.try_append("\r\n\r\n"));
    var ekm_id = ib::EndpointId { .. };
    let disc_tr = net::Transport.Disconnected;
    assert(ir::try_server_ekm_precheck(disc_tr, ekm_head[..], scfg, ekm_id) ==
        ir::EkmPrecheckResult.NotPresent);
}

fn test_relay_hub_slot_reuse_and_gone() {
    let _, id_a = make_audit_relay_id(0x73);
    var hub = ir::RelayServerHub { .. };
    for i in 70 {
        let _, pid = make_audit_relay_id(((i % 60) + 1) as u8);
        var s = ir::RelayServerSession { peer_id: pid, active: true, open: true, .. };
        if i >= 64 {
            hub.sessions[0].open = false;
        }
        assert(ir::relay_hub_add_session(hub, s));
    }
    assert(hub.sessions.len == 64);
    ir::relay_hub_close_all(hub);
    assert(hub.sessions_closed == 64);

    // RELAY_C02: retiring replaced session suppresses spurious EndpointGone while newer active.
    var hub2 = ir::RelayServerHub { .. };
    let _, id_b = make_audit_relay_id(0x72);
    var s_old = ir::RelayServerSession { peer_id: id_a, active: true, open: true, .. };
    assert(s_old.sent_to.try_push(id_b));
    var s_new = ir::RelayServerSession { peer_id: id_a, active: true, open: true, .. };
    var sp_b, cp_b, ok_pb = net::open_virtual_pipe_pair();
    assert(ok_pb);
    var s_peer = ir::RelayServerSession { tr: sp_b, peer_id: id_b, active: true, open: true, .. };
    assert(ir::relay_hub_add_session(hub2, s_old));
    assert(ir::relay_hub_add_session(hub2, s_new));
    assert(ir::relay_hub_add_session(hub2, s_peer));
    assert(!hub2.sessions[0].active && hub2.sessions[1].active);
    var gone_wire: u8[>..] = [];
    ir::notify_hub_endpoint_gone(hub2, 0, gone_wire);
    assert(gone_wire.len == 0);
    hub2.sessions[1].active = false;
    ir::notify_hub_endpoint_gone(hub2, 0, gone_wire);
    assert(gone_wire.len > 0);
    cp_b.close();
    ir::relay_hub_close_all(hub2);
}

fn main() {
    let argv = args();
    if argv.len == 4 && argv[1] == "--write-test-pem" {
        write_test_pem_files(argv[2], argv[3]);
        return;
    }
    if argv.len == 3 && argv[1] == "--relayd-metrics-smoke" {
        run_relayd_metrics_smoke(parse_cli_port(argv[2]));
        return;
    }
    if argv.len == 3 && argv[1] == "--relayd-tls-smoke" {
        run_relayd_tls_smoke(parse_cli_port(argv[2]));
        return;
    }
    if argv.len == 3 && argv[1] == "--relayd-pkarr-get" {
        run_relayd_pkarr_get(parse_cli_port(argv[2]));
        return;
    }
    test_relay_url_and_versions();
    test_relay_frame_snapshots();
    test_relay_decode_and_negative_bounds();
    test_relay_handshake_codecs_and_auth();
    test_relay_ws_challenge_and_wss_ekm();
    test_relay_hub_accept_outcomes();
    test_relay_control_and_uvarint_edges();
    test_relay_audit_regressions();
    test_relay_hub_slot_reuse_and_gone();
    print("IROH_RELAY_OK\n");
}
