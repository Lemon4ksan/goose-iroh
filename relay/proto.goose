// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wire framing, protocol negotiation, and message codecs for `iroh-relay` v1/v2/v3.
namespace iroh_relay;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;

namespace core = wing_core;
namespace ib = iroh_base;
namespace rfc = wing_rfc;

// Maximum inner datagram(s) payload and total WebSocket relay frame limits (iroh-relay/src/protos/relay.rs).
const RELAY_MAX_PACKET_SIZE:     i64         = 65536;
const RELAY_MAX_FRAME_SIZE:      i64         = 1048576;
const RELAY_PING_INTERVAL_NS:    i64         = 15000000000;
const RELAY_RELATIVE_PATH:       const u8[:] = "relay";
const RELAY_PROBE_RELATIVE_PATH: const u8[:] = "ping";
const RELAY_CLIENT_AUTH_HEADER:  const u8[:] = "x-iroh-relay-client-auth-v1";
const RELAY_PROTO_V1_STR:        const u8[:] = "iroh-relay-v1";
const RELAY_PROTO_V2_STR:        const u8[:] = "iroh-relay-v2";
const RELAY_PROTO_V3_STR:        const u8[:] = "iroh-relay-v3";

// Relay frame tag discriminants (iroh-relay/src/protos/common.rs `FrameType`).
const RELAY_TAG_SERVER_CHALLENGE:      u64 = 0;
const RELAY_TAG_CLIENT_AUTH:           u64 = 1;
const RELAY_TAG_SERVER_CONFIRMS_AUTH:  u64 = 2;
const RELAY_TAG_SERVER_DENIES_AUTH:    u64 = 3;
const RELAY_TAG_CLIENT_TO_RELAY_DGRAM: u64 = 4;
const RELAY_TAG_CLIENT_TO_RELAY_BATCH: u64 = 5;
const RELAY_TAG_RELAY_TO_CLIENT_DGRAM: u64 = 6;
const RELAY_TAG_RELAY_TO_CLIENT_BATCH: u64 = 7;
const RELAY_TAG_ENDPOINT_GONE:         u64 = 8;
const RELAY_TAG_PING:                  u64 = 9;
const RELAY_TAG_PONG:                  u64 = 10;
const RELAY_TAG_HEALTH:                u64 = 11;
const RELAY_TAG_RESTARTING:            u64 = 12;
const RELAY_TAG_STATUS:                u64 = 13;

enum RelayProtocolVersion {
    V1,
    V2,
    V3,
}

enum RelayFrameType {
    ServerChallenge,
    ClientAuth,
    ServerConfirmsAuth,
    ServerDeniesAuth,
    ClientToRelayDatagram,
    ClientToRelayDatagramBatch,
    RelayToClientDatagram,
    RelayToClientDatagramBatch,
    EndpointGone,
    Ping,
    Pong,
    Health,
    Restarting,
    Status,
}

enum RelayStatusCode {
    Healthy,
    SameEndpointIdConnected,
    RateLimited,
    Unknown,
}

enum RelayToClientKind {
    Datagrams,
    EndpointGone,
    Status,
    Restarting,
    Ping,
    Pong,
    Health,
}

enum ClientToRelayKind {
    Datagrams,
    Ping,
    Pong,
}

struct RelayToClientMsg {
    kind:            RelayToClientKind = RelayToClientKind.Ping,
    remote_id:       ib::EndpointId    = ib::EndpointId { .. },
    ecn:             u8                = 0,
    segment_size:    u16               = 0,
    payload_off:     i64               = 0,
    payload_len:     i64               = 0,
    ping_data:       u8[8]             = [0; 8],
    status_code:     RelayStatusCode   = RelayStatusCode.Healthy,
    status_raw:      u8                = 0,
    reconnect_in_ms: u32               = 0,
    try_for_ms:      u32               = 0,
}

struct ClientToRelayMsg {
    kind:         ClientToRelayKind = ClientToRelayKind.Ping,
    dst_id:       ib::EndpointId    = ib::EndpointId { .. },
    ecn:          u8                = 0,
    segment_size: u16               = 0,
    payload_off:  i64               = 0,
    payload_len:  i64               = 0,
    ping_data:    u8[8]             = [0; 8],
}

fn relay_protocol_version_str(ver: RelayProtocolVersion) -> const u8[:] {
    return match ver {
        V1 => RELAY_PROTO_V1_STR,
        V2 => RELAY_PROTO_V2_STR,
        V3 => RELAY_PROTO_V3_STR,
    };
}

// Parses a negotiated `Sec-WebSocket-Protocol` relay version identifier strictly.
//
// Example:
//   raw = "iroh-relay-v3" -> returns (RelayProtocolVersion.V3, true)
fn parse_relay_protocol_version(raw: const u8[:]) -> RelayProtocolVersion, bool {
    if raw == RELAY_PROTO_V3_STR { return RelayProtocolVersion.V3, true; }
    if raw == RELAY_PROTO_V2_STR { return RelayProtocolVersion.V2, true; }
    if raw == RELAY_PROTO_V1_STR { return RelayProtocolVersion.V1, true; }
    return RelayProtocolVersion.V2, false;
}

// Formats the ordered `Sec-WebSocket-Protocol` offer string for `min_ver` (newest first).
fn relay_subprotocols_offer(min_ver: RelayProtocolVersion, out: u8[..128]&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    guard out.try_append(RELAY_PROTO_V3_STR) else { return false; }
    if min_ver == RelayProtocolVersion.V2 || min_ver == RelayProtocolVersion.V1 {
        guard out.try_append(", ") && out.try_append(RELAY_PROTO_V2_STR) else { return false; }
    }
    if min_ver == RelayProtocolVersion.V1 {
        guard out.try_append(", ") && out.try_append(RELAY_PROTO_V1_STR) else { return false; }
    }
    committed = true;
    return true;
}

fn append_ws_scheme_and_authority(u: const core::Url&, ws_sch: const u8[:], out: u8[..256]&) -> bool {
    let host = core::hostname(u);
    let port_s = core::port_str(u);
    guard host.len > 0 && out.try_append(ws_sch) && out.try_append("://") &&
        out.try_append(host) else {
        return false;
    }
    guard port_s.len == 0 else {
        return out.try_push(':') && out.try_append(port_s);
    }
    return true;
}

fn append_ws_relay_path(path: const u8[:], out: u8[..256]&) -> bool {
    if path.len == 0 {
        return out.try_push('/') && out.try_append(RELAY_RELATIVE_PATH);
    }
    guard out.try_append(path) else { return false; }
    if path[path.len - 1] != '/' {
        guard out.try_push('/') else { return false; }
    }
    return out.try_append(RELAY_RELATIVE_PATH);
}

// Maps an HTTP(S)/WS(S) `RelayUrl` onto its WebSocket `/relay` dial URL (RFC 3986 path join).
fn build_relay_ws_url(url: const ib::RelayUrl&, out: u8[..256]&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    let u, err = core::parse_url(url.raw[..]);
    guard core::is_ok(err) && u.valid else { return false; }
    let sch_raw = core::scheme(u);
    let ws_sch = if sch_raw == "https" || sch_raw == "wss" {
        "wss"
    } else if sch_raw == "http" || sch_raw == "ws" {
        "ws"
    } else {
        return false;
    };
    guard append_ws_scheme_and_authority(u, ws_sch, out) &&
        append_ws_relay_path(core::pathname(u), out) else {
        return false;
    }
    committed = true;
    return true;
}

fn relay_frame_type_tag(typ: RelayFrameType) -> u64 {
    return match typ {
        ServerChallenge => RELAY_TAG_SERVER_CHALLENGE,
        ClientAuth => RELAY_TAG_CLIENT_AUTH,
        ServerConfirmsAuth => RELAY_TAG_SERVER_CONFIRMS_AUTH,
        ServerDeniesAuth => RELAY_TAG_SERVER_DENIES_AUTH,
        ClientToRelayDatagram => RELAY_TAG_CLIENT_TO_RELAY_DGRAM,
        ClientToRelayDatagramBatch => RELAY_TAG_CLIENT_TO_RELAY_BATCH,
        RelayToClientDatagram => RELAY_TAG_RELAY_TO_CLIENT_DGRAM,
        RelayToClientDatagramBatch => RELAY_TAG_RELAY_TO_CLIENT_BATCH,
        EndpointGone => RELAY_TAG_ENDPOINT_GONE,
        Ping => RELAY_TAG_PING,
        Pong => RELAY_TAG_PONG,
        Health => RELAY_TAG_HEALTH,
        Restarting => RELAY_TAG_RESTARTING,
        Status => RELAY_TAG_STATUS,
    };
}

// Parses a QUIC-varint relay `FrameType` tag, advancing `idx` monotonically on success.
//
// Example:
//   wire = [0x09, ...], idx = 0 -> returns (RelayFrameType.Ping, true), idx = 1
fn parse_relay_frame_type(wire: const u8[:], idx: i64&) -> RelayFrameType, bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let tag, ok_tag = rfc::decode_varint_cursor(wire, idx);
    guard ok_tag && tag <= 13 else { return RelayFrameType.Ping, false; }

    let typ = match tag {
        0 => RelayFrameType.ServerChallenge,
        1 => RelayFrameType.ClientAuth,
        2 => RelayFrameType.ServerConfirmsAuth,
        3 => RelayFrameType.ServerDeniesAuth,
        4 => RelayFrameType.ClientToRelayDatagram,
        5 => RelayFrameType.ClientToRelayDatagramBatch,
        6 => RelayFrameType.RelayToClientDatagram,
        7 => RelayFrameType.RelayToClientDatagramBatch,
        8 => RelayFrameType.EndpointGone,
        9 => RelayFrameType.Ping,
        10 => RelayFrameType.Pong,
        11 => RelayFrameType.Health,
        12 => RelayFrameType.Restarting,
        _ => RelayFrameType.Status,
    };
    committed = true;
    return typ, true;
}

// Parses an `iroh-relay-v2` Status byte discriminant (preserves `Unknown` for forward compat).
//
// Example:
//   raw = [0x02] -> returns RelayStatusCode.RateLimited, true
fn parse_relay_status_code(raw: const u8[:]) -> RelayStatusCode, u8, bool {
    guard raw.len == 1 else { return RelayStatusCode.Unknown, 0, false; }
    let b = raw[0];
    let st = match b {
        0 => RelayStatusCode.Healthy,
        1 => RelayStatusCode.SameEndpointIdConnected,
        2 => RelayStatusCode.RateLimited,
        _ => RelayStatusCode.Unknown,
    };
    return st, b, true;
}

fn append_relay_varint_tag(tag: u64, out: u8[>..]&) -> bool {
    if tag < 64 { out.push(tag as u8); return true; }
    var hdr: u8[..8] = [];
    guard rfc::encode_varint(tag, hdr) else { return false; }
    out.append(hdr[..]);
    return true;
}

fn encode_relay_datagram_body(
    tag:          u64,
    id:           const ib::EndpointId&,
    payload:      const u8[:],
    ecn:          u8,
    segment_size: u16,
    out:          u8[>..]&,
) -> bool {
    out.clear();
    let extra_len = 32 + 1 + (if segment_size > 0 { 2 } else { 0 });
    guard payload.len > 0 && extra_len + payload.len < RELAY_MAX_PACKET_SIZE else { return false; }

    guard append_relay_varint_tag(tag, out) else { out.clear(); return false; }
    out.append(id.bytes[..]);
    out.push(ecn & 0x03);
    if segment_size > 0 { core::append_u16_be(out, segment_size); }
    out.append(payload);
    return true;
}

fn encode_client_to_relay_datagrams(
    dst_id: const ib::EndpointId&, payload: const u8[:], out: u8[>..]&, ecn: u8 = 0, seg: u16 = 0,
) -> bool {
    let tag = if seg > 0 { RELAY_TAG_CLIENT_TO_RELAY_BATCH } else { RELAY_TAG_CLIENT_TO_RELAY_DGRAM };
    return encode_relay_datagram_body(tag, dst_id, payload, ecn, seg, out);
}

fn encode_relay_to_client_datagrams(
    remote_id: const ib::EndpointId&, payload: const u8[:], out: u8[>..]&, ecn: u8 = 0, seg: u16 = 0,
) -> bool {
    let tag = if seg > 0 { RELAY_TAG_RELAY_TO_CLIENT_BATCH } else { RELAY_TAG_RELAY_TO_CLIENT_DGRAM };
    return encode_relay_datagram_body(tag, remote_id, payload, ecn, seg, out);
}

fn encode_relay_ping_or_pong(tag: u64, data: const u8[8]&, out: u8[>..]&) -> bool {
    out.clear();
    guard append_relay_varint_tag(tag, out) else { out.clear(); return false; }
    out.append(data[..]);
    return true;
}

fn encode_relay_ping_frame(data: const u8[8]&, out: u8[>..]&) -> bool {
    return encode_relay_ping_or_pong(RELAY_TAG_PING, data, out);
}

fn encode_relay_pong_frame(data: const u8[8]&, out: u8[>..]&) -> bool {
    return encode_relay_ping_or_pong(RELAY_TAG_PONG, data, out);
}

fn encode_relay_endpoint_gone_frame(id: const ib::EndpointId&, out: u8[>..]&) -> bool {
    out.clear();
    guard append_relay_varint_tag(RELAY_TAG_ENDPOINT_GONE, out) else { out.clear(); return false; }
    out.append(id.bytes[..]);
    return true;
}

fn encode_relay_health_frame(problem: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    guard problem.len <= RELAY_MAX_PACKET_SIZE && core::validate_utf8(problem) else { return false; }
    guard append_relay_varint_tag(RELAY_TAG_HEALTH, out) else { out.clear(); return false; }
    out.append(problem);
    return true;
}

fn encode_relay_restarting_frame(reconnect_in_ms: u32, try_for_ms: u32, out: u8[>..]&) -> bool {
    out.clear();
    guard append_relay_varint_tag(RELAY_TAG_RESTARTING, out) else { out.clear(); return false; }
    var times: u8[8] = [0; 8];
    core::write_be_u32_at(times[..], 0, reconnect_in_ms);
    core::write_be_u32_at(times[..], 4, try_for_ms);
    out.append(times[..]);
    return true;
}

fn encode_relay_status_frame(st: RelayStatusCode, unknown_raw: u8, out: u8[>..]&) -> bool {
    out.clear();
    let b: u8 = match st {
        Healthy => 0,
        SameEndpointIdConnected => 1,
        RateLimited => 2,
        Unknown => unknown_raw,
    };
    guard append_relay_varint_tag(RELAY_TAG_STATUS, out) else { out.clear(); return false; }
    out.push(b);
    return true;
}

// Reads `[endpoint_id(32)][ecn(1)][opt u16 seg_size]` from `cur` for a relay datagram.
//
// Example:
//   read_datagram_meta(cur, false) -> (id, ecn, 0, true)
fn read_datagram_meta(cur: core::ByteCursor&, is_batch: bool) -> ib::EndpointId, u8, u16, bool {
    let id_slice, ok_id = core::read_bytes(cur, ib::ENDPOINT_ID_LEN);
    guard ok_id else { return ib::EndpointId { .. }, 0, 0, false; }
    let id, ok_pk = ib::parse_endpoint_id_bytes(id_slice);
    let ecn_raw, ok_ecn = core::read_u8(cur);
    guard ok_pk && ok_ecn else { return ib::EndpointId { .. }, 0, 0, false; }
    var seg_size: u16 = 0;
    if is_batch {
        let seg, ok_seg = core::read_u16(cur);
        guard ok_seg else { return ib::EndpointId { .. }, 0, 0, false; }
        seg_size = seg;
    }
    return id, ecn_raw & 0x03, seg_size, true;
}

// Parses `<32B id><1B ECN>[<2B segment_size>]<payload>` inside `wire[off..]`.
//
// Example:
//   wire = [<pk32>, 0x03, 0x00, 0x06, "Hello World!"], off = 0, is_batch = true
//   returns: (pk, ecn=3, seg=6, payload_off=35, payload_len=12, ok=true)
fn decode_relay_datagram_fields(
    wire:     const u8[:],
    off:      i64,
    is_batch: bool,
) -> ib::EndpointId, u8, u16, i64, i64, bool {
    guard off >= 0 && off <= wire.len else {
        return ib::EndpointId { .. }, 0, 0, 0, 0, false;
    }
    var cur = core::cursor_from(wire[off..]);
    let id, ecn, seg_size, ok = read_datagram_meta(cur, is_batch);
    guard ok else { return ib::EndpointId { .. }, 0, 0, 0, 0, false; }
    let payload_len = core::cursor_len(cur);
    let payload_off = wire.len - payload_len;
    return id, ecn, seg_size, payload_off, payload_len, true;
}

fn copy_8_bytes(src: const u8[:], dst: u8[8]&) -> bool {
    guard src.len == 8 else { return false; }
    for i in 8 { dst[i] = src[i]; }
    return true;
}

// Decodes a `Restarting` frame payload (`[u32 reconnect_ms][u32 try_for_ms]`).
//
// Example:
//   rem = [0x00,0x00,0x00,0x0A, 0x00,0x00,0x00,0x14] -> returns true
fn decode_relay_restarting_fields(rem: const u8[:], out: RelayToClientMsg&) -> bool {
    var cur = core::cursor_from(rem);
    let rec_ms, ok_r = core::read_u32(cur);
    let try_ms, ok_tr = core::read_u32(cur);
    guard ok_r && ok_tr && core::cursor_len(cur) == 0 else { return false; }
    out.kind = RelayToClientKind.Restarting;
    out.reconnect_in_ms = rec_ms;
    out.try_for_ms = try_ms;
    return true;
}

fn decode_relay_ping_pong_or_meta(
    typ: RelayFrameType, proto_ver: RelayProtocolVersion, idx: i64, rem: const u8[:], out: RelayToClientMsg&,
) -> bool {
    if typ == RelayFrameType.Ping || typ == RelayFrameType.Pong {
        guard copy_8_bytes(rem, out.ping_data) else { return false; }
        out.kind = if typ == RelayFrameType.Ping { RelayToClientKind.Ping } else { RelayToClientKind.Pong };
        return true;
    }
    if typ == RelayFrameType.Health {
        guard proto_ver == RelayProtocolVersion.V1 && core::validate_utf8(rem) else { return false; }
        out.kind = RelayToClientKind.Health;
        out.payload_off = idx;
        out.payload_len = rem.len;
        return true;
    }
    guard typ == RelayFrameType.Status && proto_ver != RelayProtocolVersion.V1 else { return false; }
    let st, raw_b, ok_s = parse_relay_status_code(rem);
    guard ok_s else { return false; }
    out.kind = RelayToClientKind.Status;
    out.status_code = st;
    out.status_raw = raw_b;
    return true;
}

// Decodes non-datagram control frames (`EndpointGone`, `Ping`/`Pong`, `Health`, `Restarting`, `Status`).
//
// Example:
//   typ = RelayFrameType.Status, proto_ver = V2, rem = [0x01] -> returns true
fn decode_relay_to_client_ctrl(
    typ: RelayFrameType, proto_ver: RelayProtocolVersion, idx: i64, rem: const u8[:], out: RelayToClientMsg&,
) -> bool {
    if typ == RelayFrameType.EndpointGone {
        let id, ok_id = ib::parse_endpoint_id_bytes(rem);
        guard ok_id else { return false; }
        out.kind = RelayToClientKind.EndpointGone;
        out.remote_id = id;
        return true;
    }
    if typ == RelayFrameType.Restarting { return decode_relay_restarting_fields(rem, out); }
    return decode_relay_ping_pong_or_meta(typ, proto_ver, idx, rem, out);
}

// Decodes a binary server-to-client WebSocket relay frame under `proto_ver`.
//
// Example:
//   wire = [0x09, 42, 42, ...], proto_ver = V3 -> returns (Ping([42;8]), true)
fn decode_relay_to_client_msg(wire: const u8[:], proto_ver: RelayProtocolVersion) -> RelayToClientMsg, bool {
    var out = RelayToClientMsg { .. };
    var idx: i64 = 0;
    let typ, ok_t = parse_relay_frame_type(wire, idx);
    guard ok_t && idx >= 0 && idx <= wire.len && (wire.len - idx) <= RELAY_MAX_PACKET_SIZE else {
        return out, false;
    }

    if typ == RelayFrameType.RelayToClientDatagram || typ == RelayFrameType.RelayToClientDatagramBatch {
        let id, ecn, seg, p_off, p_len, ok_d = decode_relay_datagram_fields(
            wire, idx, typ == RelayFrameType.RelayToClientDatagramBatch,
        );
        guard ok_d else { return out, false; }
        out.kind = RelayToClientKind.Datagrams;
        out.remote_id = id;
        out.ecn = ecn;
        out.segment_size = seg;
        out.payload_off = p_off;
        out.payload_len = p_len;
        return out, true;
    }
    let ok_ctrl = decode_relay_to_client_ctrl(typ, proto_ver, idx, wire[idx..], out);
    return out, ok_ctrl;
}

// Populates `out` from `wire[off..]` for `ClientToRelayDatagram` / `ClientToRelayDatagramBatch`.
//
// Example:
//   decode_client_datagram_msg(wire, 1, false, out) -> true
fn decode_client_datagram_msg(
    wire:     const u8[:],
    off:      i64,
    is_batch: bool,
    out:      ClientToRelayMsg&,
) -> bool {
    let id, ecn, seg, p_off, p_len, ok_d = decode_relay_datagram_fields(wire, off, is_batch);
    guard ok_d else { return false; }
    out.kind = ClientToRelayKind.Datagrams;
    out.dst_id = id;
    out.ecn = ecn;
    out.segment_size = seg;
    out.payload_off = p_off;
    out.payload_len = p_len;
    return true;
}

// Decodes a binary client-to-relay WebSocket frame (`ClientToRelayDatagram*`, `Ping`, `Pong`).
//
// Example:
//   wire = [0x09, 42, 42, ...] -> returns (Ping([42;8]), true)
fn decode_client_to_relay_msg(wire: const u8[:]) -> ClientToRelayMsg, bool {
    var out = ClientToRelayMsg { .. };
    guard wire.len <= RELAY_MAX_PACKET_SIZE else { return out, false; }
    var idx: i64 = 0;
    let typ, ok_t = parse_relay_frame_type(wire, idx);
    guard ok_t && idx >= 0 && idx <= wire.len else { return out, false; }
    if typ == RelayFrameType.ClientToRelayDatagram || typ == RelayFrameType.ClientToRelayDatagramBatch {
        let ok_d = decode_client_datagram_msg(
            wire, idx, typ == RelayFrameType.ClientToRelayDatagramBatch, out,
        );
        return out, ok_d;
    }
    if typ == RelayFrameType.Ping || typ == RelayFrameType.Pong {
        guard copy_8_bytes(wire[idx..], out.ping_data) else { return out, false; }
        out.kind = if typ == RelayFrameType.Ping { ClientToRelayKind.Ping } else { ClientToRelayKind.Pong };
        return out, true;
    }
    return out, false;
}
