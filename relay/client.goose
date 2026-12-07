// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live `iroh-relay` v1/v2/v3 WebSocket client with TLS keying-material fast auth
// and fallback URL-bound BLAKE3 challenge-response authentication.
namespace iroh_relay;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import base.endpoint_id;
import .proto;
import .handshake;

namespace client = wing_client;
namespace core = wing_core;
namespace ib = iroh_base;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

enum RelayAuthMechanism {
    None,
    SignedKeyMaterial,
    SignedChallenge,
}

struct RelayClientConfig {
    secret_key:           ib::SecretKey        = ib::SecretKey { .. },
    relay_url:            ib::RelayUrl         = ib::RelayUrl { .. },
    min_protocol_version: RelayProtocolVersion = RelayProtocolVersion.V2,
    auth_token:           u8[..256]            = [],
    custom_ca_der:        u8[..4096]           = [],
    allow_loopback_ssrf:  bool                 = false,
    allow_insecure_tls:   bool                 = false,
    connect_timeout_ms:   u32                  = 10000,
    read_timeout_ms:      u32                  = 10000,
}

struct RelayClient {
    protocol_version:    RelayProtocolVersion = RelayProtocolVersion.V2,
    auth_mechanism:      RelayAuthMechanism   = RelayAuthMechanism.None,
    bound_canonical_url: u8[..256]            = [],
    last_status:         RelayStatusCode      = RelayStatusCode.Healthy,
    last_status_raw:     u8                   = 0,
    open:                bool                 = false,
    ws:                  realtime::WsConn     = realtime::WsConn { .. },
}

fn configure_relay_http_session(cfg: const RelayClientConfig&, sess: client::Session&) -> bool {
    sess.connect_timeout_ms = cfg.connect_timeout_ms;
    sess.read_timeout_ms = cfg.read_timeout_ms;
    sess.timeout_ms = cfg.read_timeout_ms;
    sess.tls_backend = tls::TlsBackendKind.PureGoose;
    sess.set_allow_loopback_ssrf(cfg.allow_loopback_ssrf);
    if cfg.custom_ca_der.len > 0 {
        sess.set_tls_use_system_roots(false);
        guard tls::add_trust_anchor_cert_der(sess.trust_store, cfg.custom_ca_der[..]) else {
            return false;
        }
    } else if cfg.allow_insecure_tls {
        sess.set_tls_use_system_roots(false);
        sess.insecure_skip_verify = true;
    }
    return true;
}

fn relay_version_rank(ver: RelayProtocolVersion) -> i64 {
    return match ver {
        V1 => 1,
        V2 => 2,
        V3 => 3,
    };
}

fn build_relay_extra_auth_hdr(
    cfg:       const RelayClientConfig&,
    tr:        const net::Transport&,
    out_extra: u8[..320]&,
) {
    out_extra.clear();
    let slot: u16 = match tr {
        Tls t => t.cipher_slot,
        _ => 0xFFFF,
    };
    guard slot != 0xFFFF else { return; }
    var val: u8[..256] = [];
    defer core::secure_zeroize_slice(val[..]);
    guard build_key_material_auth_header_value(cfg.secret_key, slot, val) else { return; }
    let _ = out_extra.try_append(RELAY_CLIENT_AUTH_HEADER) &&
        out_extra.try_append(": ") &&
        out_extra.try_append(val[..]);
}

fn send_challenge_reply(
    cli:   RelayClient&,
    sk:    const ib::SecretKey&,
    frame: const u8[:],
) -> bool {
    var challenge: u8[16] = [0; 16];
    defer core::secure_zeroize_16(challenge);
    guard decode_server_challenge_frame(frame, challenge) else { return false; }

    var reply: u8[>..] = [];
    let url_bind = if cli.protocol_version == RelayProtocolVersion.V3 {
        cli.bound_canonical_url[..]
    } else {
        ""
    };
    guard sign_client_auth_frame(sk, challenge, url_bind, reply) else { return false; }
    defer core::secure_zeroize_slice(reply[..]);
    return realtime::ws_send_binary(cli.ws, reply[..]);
}

fn complete_relay_client_handshake(
    cli:        RelayClient&,
    sk:         const ib::SecretKey&,
    used_ekm:   bool,
    timeout_ms: u32,
) -> bool {
    var op:    u8      = 0;
    var frame: u8[>..] = [];
    guard realtime::ws_recv_frame(cli.ws, op, frame, timeout_ms) == 1 &&
        op == rfc::WS_OPCODE_BINARY else {
        return false;
    }

    if decode_server_confirms_auth_frame(frame[..]) {
        cli.auth_mechanism = if used_ekm {
            RelayAuthMechanism.SignedKeyMaterial
        } else {
            RelayAuthMechanism.SignedChallenge
        };
        return true;
    }

    guard send_challenge_reply(cli, sk, frame[..]) else { return false; }
    guard realtime::ws_recv_frame(cli.ws, op, frame, timeout_ms) == 1 &&
        op == rfc::WS_OPCODE_BINARY else {
        return false;
    }
    guard decode_server_confirms_auth_frame(frame[..]) else { return false; }
    cli.auth_mechanism = RelayAuthMechanism.SignedChallenge;
    return true;
}

// Closes `cli` WebSocket connection and resets handshake metadata.
fn relay_client_close(cli: RelayClient&) {
    realtime::ws_close(cli.ws);
    cli.protocol_version = RelayProtocolVersion.V2;
    cli.auth_mechanism = RelayAuthMechanism.None;
    cli.bound_canonical_url.clear();
    cli.last_status = RelayStatusCode.Healthy;
    cli.last_status_raw = 0;
    cli.open = false;
}

// Connects and authenticates a `RelayClient` to `cfg.relay_url` over `ws://` or `wss://`.
// Rejects protocol downgrades below `cfg.min_protocol_version` prior to signing any challenge.
fn relay_client_connect(cfg: const RelayClientConfig&, out: RelayClient&) -> bool {
    relay_client_close(out);
    var committed = false;
    defer if !committed { relay_client_close(out); };

    var ws_url:    u8[..256] = [];
    var subprotos: u8[..128] = [];
    guard build_relay_ws_url(cfg.relay_url, ws_url) &&
        relay_subprotocols_offer(cfg.min_protocol_version, subprotos) else {
        return false;
    }
    guard ib::relay_url_signature_canonical(cfg.relay_url, out.bound_canonical_url) else {
        return false;
    }

    var sess = client::new_session();
    defer sess.close();
    guard configure_relay_http_session(cfg, sess) else { return false; }

    var parsed_u = core::Url { .. };
    var target: u8[..1024] = [];
    let tr, ok_tr = client::dial_ws_transport(sess, ws_url[..], parsed_u, target);
    guard ok_tr else { return false; }

    var extra_hdr: u8[..320] = [];
    defer core::secure_zeroize_slice(extra_hdr[..]);
    build_relay_extra_auth_hdr(cfg, tr, extra_hdr);
    let used_ekm = extra_hdr.len > 0;

    var bearer: u8[..300] = [];
    defer core::secure_zeroize_slice(bearer[..]);
    if cfg.auth_token.len > 0 {
        guard bearer.try_append("Bearer ") && bearer.try_append(cfg.auth_token[..]) else {
            tr.close();
            return false;
        }
    }

    guard client::complete_ws_upgrade_on_transport(
        tr,
        parsed_u.host(),
        target[..],
        cfg.read_timeout_ms,
        out.ws,
        bearer[..],
        subprotos[..],
        extra_hdr[..],
    ) else {
        return false;
    }

    let neg_ver, ok_ver = parse_relay_protocol_version(out.ws.negotiated_subprotocol[..]);
    guard ok_ver && relay_version_rank(neg_ver) >= relay_version_rank(cfg.min_protocol_version) else {
        return false;
    }
    out.protocol_version = neg_ver;
    guard complete_relay_client_handshake(out, cfg.secret_key, used_ekm, cfg.read_timeout_ms) else {
        return false;
    }
    out.open = true;
    committed = true;
    return true;
}

// Sends one datagram or ECN batch frame addressed to `dst_id` over the relay connection.
fn relay_client_send_datagram(
    cli:          RelayClient&,
    dst_id:       const ib::EndpointId&,
    payload:      const u8[:],
    ecn:          u8  = 0,
    segment_size: u16 = 0,
) -> bool {
    guard cli.open else { return false; }
    var wire: u8[>..] = [];
    guard encode_client_to_relay_datagrams(dst_id, payload, wire, ecn, segment_size) else {
        return false;
    }
    return realtime::ws_send_binary(cli.ws, wire[..]);
}

// Sends an 8-byte relay `Ping` frame.
fn relay_client_send_ping(cli: RelayClient&, data: const u8[8]&) -> bool {
    guard cli.open else { return false; }
    var wire: u8[>..] = [];
    guard encode_relay_ping_frame(data, wire) else { return false; }
    return realtime::ws_send_binary(cli.ws, wire[..]);
}

fn step_relay_recv_once(
    cli:         RelayClient&,
    timeout_ms:  u32,
    out_ev:      RelayToClientMsg&,
    out_payload: u8[>..]&,
    pong_wire:   u8[>..]&,
) -> i32 {
    var op: u8 = 0;
    let rc = realtime::ws_recv_frame(cli.ws, op, out_payload, timeout_ms);
    if rc <= 0 {
        if rc == 0 || rc == -1 { cli.open = false; }
        return rc;
    }
    guard op == rfc::WS_OPCODE_BINARY else {
        relay_client_close(cli);
        return -1;
    }
    let msg, ok_dec = decode_relay_to_client_msg(out_payload[..], cli.protocol_version);
    guard ok_dec else {
        relay_client_close(cli);
        return -1;
    }
    if msg.kind == RelayToClientKind.Ping {
        guard encode_relay_pong_frame(msg.ping_data, pong_wire) &&
            realtime::ws_send_binary(cli.ws, pong_wire[..]) else {
            relay_client_close(cli);
            return -1;
        }
        return 2;
    }
    if msg.kind == RelayToClientKind.Status {
        cli.last_status = msg.status_code;
        cli.last_status_raw = msg.status_raw;
    }
    out_ev = msg;
    return 1;
}

// Receives the next relay message into `out_ev` / `out_payload`, auto-answering relay `Ping` frames.
// Returns `1` = message ready, `0` = EOF, `-2` = timeout/wouldblock, `-1` = protocol/transport error.
fn relay_client_recv(
    cli:         RelayClient&,
    timeout_ms:  u32,
    out_ev:      RelayToClientMsg&,
    out_payload: u8[>..]&,
) -> i32 {
    out_ev = RelayToClientMsg { .. };
    out_payload.clear();
    guard cli.open else { return 0; }

    var pong_wire: u8[>..] = [];
    for _ in 16 {
        let step = step_relay_recv_once(cli, timeout_ms, out_ev, out_payload, pong_wire);
        if step != 2 { return step; }
    }
    return -2;
}
