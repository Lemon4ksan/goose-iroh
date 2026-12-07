// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Server-side `iroh-relay` v1/v2/v3 session acceptor and multi-client forwarding hub.
namespace iroh_relay;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import base.endpoint_id;
import .proto;
import .handshake;
import .client;

namespace core = wing_core;
namespace ib = iroh_base;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

const MAX_RELAY_HUB_SESSIONS: i64 = 64;
const MAX_RELAY_SRV_RX_BYTES: i64 = 73728;

struct RelayServerConfig {
    min_protocol_version:    RelayProtocolVersion = RelayProtocolVersion.V2,
    relay_canonical_url:     u8[..256]            = [],
    auth_token:              u8[..256]            = [],
    allow_tls_exporter_auth: bool                 = true,
}

struct RelayServerSession {
    tr:               net::Transport             = net::Transport.Disconnected,
    ws_sess:          realtime::WebSocketSession = realtime::new_websocket_session(false),
    peer_id:          ib::EndpointId             = ib::EndpointId { .. },
    protocol_version: RelayProtocolVersion       = RelayProtocolVersion.V2,
    auth_mechanism:   RelayAuthMechanism         = RelayAuthMechanism.None,
    sent_to:          ib::EndpointId[..32]       = [],
    rx_buf:           u8[..73728]                = [],
    active:           bool                       = false,
    open:             bool                       = false,
}

struct RelayServerHub {
    sessions: RelayServerSession[>..] = [],
}

fn check_server_bearer_auth(head: const u8[:], cfg: const RelayServerConfig&) -> bool {
    guard cfg.auth_token.len > 0 else { return true; }
    let val, cnt = realtime::find_http1_header_counted(head, "Authorization");
    guard cnt == 1 else { return false; }
    let tok, ok_b = val.strip_prefix("Bearer ");
    guard ok_b else { return false; }
    return core::ct_eq_bytes(tok, cfg.auth_token[..]);
}

fn pick_server_relay_version(head: const u8[:], cfg: const RelayServerConfig&) -> RelayProtocolVersion, bool {
    let offered, cnt = realtime::find_http1_header_counted(head, "Sec-WebSocket-Protocol");
    guard cnt >= 1 else { return RelayProtocolVersion.V2, false; }
    let min_rank = relay_version_rank(cfg.min_protocol_version);

    if cfg.relay_canonical_url.len > 0 && realtime::has_subprotocol_token(offered, RELAY_PROTO_V3_STR) {
        return RelayProtocolVersion.V3, true;
    }
    if min_rank <= 2 && realtime::has_subprotocol_token(offered, RELAY_PROTO_V2_STR) {
        return RelayProtocolVersion.V2, true;
    }
    if min_rank <= 1 && realtime::has_subprotocol_token(offered, RELAY_PROTO_V1_STR) {
        return RelayProtocolVersion.V1, true;
    }
    return RelayProtocolVersion.V2, false;
}

fn try_server_ekm_auth(
    tr:     const net::Transport&,
    head:   const u8[:],
    cfg:    const RelayServerConfig&,
    out_id: ib::EndpointId&,
) -> bool {
    guard cfg.allow_tls_exporter_auth else { return false; }
    let slot: u16 = match tr {
        Tls t => t.cipher_slot,
        _ => 0xFFFF,
    };
    guard slot != 0xFFFF else { return false; }
    let hdr_val, cnt = realtime::find_http1_header_counted(head, RELAY_CLIENT_AUTH_HEADER);
    guard cnt == 1 else { return false; }
    return verify_key_material_auth_header_value(hdr_val, slot, out_id);
}

fn run_server_challenge_auth(
    ws:      realtime::WsConn&,
    ver:     RelayProtocolVersion,
    cfg:     const RelayServerConfig&,
    out_id:  ib::EndpointId&,
    timeout: u32,
) -> bool {
    var ch: u8[16] = [0; 16];
    defer core::secure_zeroize_16(ch);
    guard core::csprng_fill(ch[..]) else { return false; }

    var wire: u8[>..] = [];
    guard encode_server_challenge_frame(ch, wire) && realtime::ws_send_binary(ws, wire[..]) else {
        return false;
    }

    var op: u8      = 0;
    var rx: u8[>..] = [];
    guard realtime::ws_recv_frame(ws, op, rx, timeout) == 1 && op == rfc::WS_OPCODE_BINARY else {
        return false;
    }
    let url_bind = if ver == RelayProtocolVersion.V3 { cfg.relay_canonical_url[..] } else { "" };
    if verify_client_auth_frame(rx[..], ch, url_bind, out_id) {
        return true;
    }
    var deny: u8[>..] = [];
    if encode_server_denies_auth_frame("signature invalid", deny) {
        let _ = realtime::ws_send_binary(ws, deny[..]);
    }
    return false;
}

fn deny_and_close_server_ws(ws: realtime::WsConn&, reason: const u8[:]) {
    var deny: u8[>..] = [];
    if encode_server_denies_auth_frame(reason, deny) {
        let _ = realtime::ws_send_binary(ws, deny[..]);
    }
    realtime::ws_close(ws);
}

// Accepts and authenticates an `iroh-relay` WebSocket client on `tr` (`Tcp`, `Tls`, or `Virtual`).
// Transfers ownership of `tr` into `out_sess` on `true`, or closes `tr` on `false`.
fn relay_server_accept_transport(
    tr:           net::Transport,
    cfg:          const RelayServerConfig&,
    allow_access: bool,
    out_sess:     RelayServerSession&,
    timeout_ms:   u32 = 5000,
) -> bool {
    var t = tr;
    var head:  u8[..8192] = [];
    var trail: u8[>..]    = [];
    guard realtime::read_http1_head(t, head, trail, timeout_ms) else {
        t.close();
        return false;
    }
    guard check_server_bearer_auth(head[..], cfg) else {
        let _ = realtime::send_all_transport(t, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        t.close();
        return false;
    }
    let ver, ok_ver = pick_server_relay_version(head[..], cfg);
    guard ok_ver else {
        let _ = realtime::send_all_transport(t, "HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        t.close();
        return false;
    }

    var ws = realtime::WsConn { .. };
    guard realtime::ws_accept_transport(ws, t, head[..], trail[..], relay_protocol_version_str(ver)) else {
        t.close();
        return false;
    }

    var peer_id = ib::EndpointId { .. };
    var mech = RelayAuthMechanism.None;
    if try_server_ekm_auth(ws.tr, head[..], cfg, peer_id) {
        mech = RelayAuthMechanism.SignedKeyMaterial;
    } else if run_server_challenge_auth(ws, ver, cfg, peer_id, timeout_ms) {
        mech = RelayAuthMechanism.SignedChallenge;
    } else {
        realtime::ws_close(ws);
        return false;
    }

    guard allow_access else {
        deny_and_close_server_ws(ws, "not authorized");
        return false;
    }
    var ok_wire: u8[>..] = [];
    guard encode_server_confirms_auth_frame(ok_wire) && realtime::ws_send_binary(ws, ok_wire[..]) else {
        realtime::ws_close(ws);
        return false;
    }
    guard ws.rx_buf.len <= MAX_RELAY_SRV_RX_BYTES else {
        realtime::ws_close(ws);
        return false;
    }

    out_sess = RelayServerSession {
        tr:               ws.tr,
        ws_sess:          ws.ws,
        peer_id:          peer_id,
        protocol_version: ver,
        auth_mechanism:   mech,
        active:           true,
        open:             true,
        ..
    };
    let _ = out_sess.rx_buf.try_set(ws.rx_buf[..]);
    ws.open = false;
    ws.tr = net::Transport.Disconnected;
    return true;
}

fn srv_ws_send_binary(s: RelayServerSession&, data: const u8[:], scratch_wire: u8[>..]&) -> bool {
    guard s.open && !s.ws_sess.is_closed else { return false; }
    scratch_wire.clear();
    realtime::send_binary(s.ws_sess, data, scratch_wire);
    guard scratch_wire.len > 0 else { return false; }
    return realtime::send_all_transport(s.tr, scratch_wire[..]);
}

fn srv_ws_close_sess(s: RelayServerSession&) {
    if s.open && !s.ws_sess.is_closed {
        var wire_out: u8[..256] = [];
        realtime::close(s.ws_sess, rfc::WS_STATUS_NORMAL, "", wire_out);
        if wire_out.len > 0 { let _ = realtime::send_all_transport(s.tr, wire_out[..]); }
    }
    if net::is_connected(s.tr) { s.tr.close(); }
    s.tr = net::Transport.Disconnected;
    s.open = false;
    s.active = false;
    s.rx_buf.clear();
}

fn srv_consume_buffered_frame(
    s:           RelayServerSession&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
    reply:       u8[..256]&,
) -> i32 {
    guard s.rx_buf.len >= 2 else { return -3; }
    reply.clear();
    out_payload.clear();
    var view = realtime::WsMessageView { .. };
    let consumed, handled = realtime::consume_frame_view(s.ws_sess, s.rx_buf[..], view, reply);
    guard handled && consumed > 0 else { return -3; }
    if reply.len > 0 { let _ = realtime::send_all_transport(s.tr, reply[..]); }
    let is_data = view.is_valid &&
        (view.opcode == rfc::WS_OPCODE_TEXT || view.opcode == rfc::WS_OPCODE_BINARY);
    if is_data {
        out_opcode = view.opcode;
        out_payload.append(view.payload);
    }
    core::compact_wire_buffer(s.rx_buf, consumed);
    if s.ws_sess.is_closed {
        s.open = false;
        return if is_data { 1 } else { 0 };
    }
    return if is_data { 1 } else { 2 };
}

fn srv_ws_fill_rx(s: RelayServerSession&, timeout_ms: u32) -> i32 {
    var chunk: u8[4096] = [0; 4096];
    let n = s.tr.recv_slice(chunk[..], timeout_ms);
    if n == -2 { return -2; }
    if n <= 0 {
        s.open = false;
        return if n == 0 { 0 } else { -1 };
    }
    guard s.rx_buf.try_append(chunk[..n]) else {
        srv_ws_close_sess(s);
        return -1;
    }
    return 1;
}

fn srv_ws_recv_frame(
    s:           RelayServerSession&,
    out_opcode:  u8&,
    out_payload: u8[>..]&,
    timeout_ms:  u32,
) -> i32 {
    out_opcode = 0;
    out_payload.clear();
    guard s.open else { return 0; }
    var reply: u8[..256] = [];
    for _ in 16 {
        let step = srv_consume_buffered_frame(s, out_opcode, out_payload, reply);
        if step == 1 || step == 0 { return step; }
        if step == 2 { continue; }
        let r = srv_ws_fill_rx(s, timeout_ms);
        if r <= 0 { return r; }
    }
    return -2;
}

fn find_hub_active_idx(hub: const RelayServerHub&, id: const ib::EndpointId&) -> i64 {
    for i in hub.sessions.len {
        let s .= hub.sessions[i];
        if s.open && s.active && core::ct_eq_bytes(s.peer_id.bytes[..], id.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn record_hub_sent_peer(sess: RelayServerSession&, dst: const ib::EndpointId&) {
    for i in sess.sent_to.len {
        if core::ct_eq_bytes(sess.sent_to[i].bytes[..], dst.bytes[..]) { return; }
    }
    let _ = sess.sent_to.try_push(dst);
}

// Registers an authenticated server session in `hub`, notifying any replaced active duplicate ID.
fn relay_hub_add_session(hub: RelayServerHub&, sess: RelayServerSession&) -> bool {
    guard hub.sessions.len < MAX_RELAY_HUB_SESSIONS else { return false; }
    let prev = find_hub_active_idx(hub, sess.peer_id);
    if prev >= 0 {
        hub.sessions[prev].active = false;
        if hub.sessions[prev].protocol_version != RelayProtocolVersion.V1 {
            var st_wire: u8[>..] = [];
            if encode_relay_status_frame(RelayStatusCode.SameEndpointIdConnected, 0, st_wire) {
                var ws_scratch: u8[>..] = [];
                let _ = srv_ws_send_binary(hub.sessions[prev], st_wire[..], ws_scratch);
            }
        }
    }
    hub.sessions.push(sess);
    return true;
}

fn notify_hub_endpoint_gone(hub: RelayServerHub&, src_idx: i64, gone_wire: u8[>..]&) {
    let src .= hub.sessions[src_idx];
    guard encode_relay_endpoint_gone_frame(src.peer_id, gone_wire) else { return; }
    var ws_scratch: u8[>..] = [];
    for j in src.sent_to.len {
        let dst_idx = find_hub_active_idx(hub, src.sent_to[j]);
        if dst_idx >= 0 && dst_idx != src_idx {
            let _ = srv_ws_send_binary(hub.sessions[dst_idx], gone_wire[..], ws_scratch);
        }
    }
}

fn process_hub_client_frame(
    hub:     RelayServerHub&,
    src_idx: i64,
    rx:      const u8[:],
    tx_wire: u8[>..]&,
    ws_wire: u8[>..]&,
) {
    let msg, ok_dec = decode_client_to_relay_msg(rx);
    guard ok_dec else { return; }
    if msg.kind == ClientToRelayKind.Ping {
        if encode_relay_pong_frame(msg.ping_data, tx_wire) {
            let _ = srv_ws_send_binary(hub.sessions[src_idx], tx_wire[..], ws_wire);
        }
        return;
    }
    guard msg.kind == ClientToRelayKind.Datagrams else { return; }
    let dst_idx = find_hub_active_idx(hub, msg.dst_id);
    guard dst_idx >= 0 else { return; }
    let src_id = hub.sessions[src_idx].peer_id;
    let payload = rx[msg.payload_off..msg.payload_off + msg.payload_len];
    if encode_relay_to_client_datagrams(src_id, payload, tx_wire, msg.ecn, msg.segment_size) {
        let _ = srv_ws_send_binary(hub.sessions[dst_idx], tx_wire[..], ws_wire);
        record_hub_sent_peer(hub.sessions[src_idx], msg.dst_id);
    }
}

// Polls every open session in `hub`, forwarding datagrams/pings and emitting `EndpointGone`.
// Returns the count of still-open sessions.
fn relay_hub_step(hub: RelayServerHub&, poll_timeout_ms: u32 = 5) -> i64 {
    var active_count: i64     = 0;
    var op:           u8      = 0;
    var rx:           u8[>..] = [];
    var tx_wire:      u8[>..] = [];
    var ws_wire:      u8[>..] = [];
    for i in hub.sessions.len {
        if !hub.sessions[i].open { continue; }
        let rc = srv_ws_recv_frame(hub.sessions[i], op, rx, poll_timeout_ms);
        if rc == 1 && op == rfc::WS_OPCODE_BINARY {
            process_hub_client_frame(hub, i, rx[..], tx_wire, ws_wire);
            active_count += 1;
        } else if rc == -2 || rc == 1 {
            active_count += 1;
        } else {
            srv_ws_close_sess(hub.sessions[i]);
            notify_hub_endpoint_gone(hub, i, tx_wire);
        }
    }
    return active_count;
}

// Closes all relay server sessions inside `hub`.
fn relay_hub_close_all(hub: RelayServerHub&) {
    for i in hub.sessions.len {
        if hub.sessions[i].open { srv_ws_close_sess(hub.sessions[i]); }
    }
}
