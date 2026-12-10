// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO wire framing, constants, and Ed25519 event codecs for `/iroh-gossip/1`.
namespace iroh_protocol;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import base.endpoint_id;

namespace core = wing_core;
namespace ib = iroh_base;

// Protocol ALPN identifier (`iroh-gossip/1`).
const IROH_GOSSIP_ALPN: const u8[:] = "/iroh-gossip/1";

// Wire framing magic, version, and bounded ingress limits (`iroh-gossip/1`).
const GOSSIP_WIRE_MAGIC:  u8  = 0x47; // 'G' binary gossip frame magic
const GOSSIP_WIRE_VER:    u8  = 1;
const GOSSIP_TOPIC_LEN:   i64 = 32;
const GOSSIP_MSG_ID_LEN:  i64 = 32;
const GOSSIP_SIG_LEN:     i64 = 64;
const GOSSIP_MAX_PAYLOAD: i64 = 4096;
const GOSSIP_MAX_MSG_IDS: i64 = 16;
const GOSSIP_MAX_PEER_IP: i64 = 64;
// Header: magic(1) + ver(1) + kind(1) + topic(32) + sender(32) = 67 bytes.
const GOSSIP_MIN_BODY_LEN: i64 = 67;
// Event: topic(32) + sender(32) + seq(8) + scope_sig(64) + pay_len(2) + payload(4096).
const GOSSIP_MAX_EVENT_WIRE:   i64         = 4234;
const GOSSIP_MAX_BODY_LEN:     i64         = GOSSIP_MIN_BODY_LEN + GOSSIP_MAX_EVENT_WIRE;
const GOSSIP_MAX_FRAME_WIRE:   i64         = 4 + GOSSIP_MAX_BODY_LEN;
const GOSSIP_MAX_STREAM_RX:    i64         = GOSSIP_MAX_FRAME_WIRE * 2;
const GOSSIP_MAX_STREAM_DRAIN: i64         = 256;
const GOSSIP_MAX_TTL:          u8          = 16;
const GOSSIP_EVENT_SIGN_DOM:   const u8[:] = "iroh-gossip-event-v1";
const GOSSIP_TOPIC_DOM:        const u8[:] = "iroh-gossip-topic-v1";

// Wire frame kind tags (`iroh-gossip/1` §2.1).
const GOSSIP_TAG_JOIN:         u8 = 1;
const GOSSIP_TAG_FORWARD_JOIN: u8 = 2;
const GOSSIP_TAG_NEIGHBOR:     u8 = 3;
const GOSSIP_TAG_DISCONNECT:   u8 = 4;
const GOSSIP_TAG_GOSSIP_MSG:   u8 = 5;
const GOSSIP_TAG_IHAVE:        u8 = 6;
const GOSSIP_TAG_IWANT:        u8 = 7;
const GOSSIP_TAG_GRAFT:        u8 = 8;
const GOSSIP_TAG_PRUNE:        u8 = 9;

// Application QUIC close error codes (`iroh-gossip/1` §4).
const GOSSIP_ERR_BAD_FRAME: u64 = 0x6001;
const GOSSIP_ERR_OVERFLOW:  u64 = 0x6002;

// Frame kinds exchanged on `/iroh-gossip/1` unidirectional QUIC streams.
enum GossipFrameKind {
    Join,
    ForwardJoin,
    Neighbor,
    Disconnect,
    GossipMsg,
    IHave,
    IWant,
    Graft,
    Prune,
}

// Neighbor request priority per HyParView §3.2 (`High` when active view is empty).
enum NeighborPriority {
    Low,
    High,
}

// 32-byte BLAKE3 canonical message identifier (`H(domain || topic || sender || seq || payload)`).
struct GossipMsgId {
    bytes: u8[32] = [0; 32],
}

// Ed25519-signed topic event payload carried in `GossipMsg` frames.
struct GossipEventPayload {
    topic:     u8[32]         = [0; 32],
    sender:    ib::EndpointId = ib::EndpointId { .. },
    seq:       u64            = 0,
    scope_sig: u8[64]         = [0; 64],
    payload:   u8[..4096]     = [],
}

// Stack-bounded wire frame for all `iroh-gossip/1` HyParView and Plumtree messages.
struct GossipFrame {
    kind:                  GossipFrameKind    = GossipFrameKind.Join,
    topic:                 u8[32]             = [0; 32],
    sender:                ib::EndpointId     = ib::EndpointId { .. },
    ttl:                   u8                 = 0,
    priority:              NeighborPriority   = NeighborPriority.Low,
    wait_before_reconnect: bool               = false,
    has_peer_addr:         bool               = false,
    peer_ip:               u8[..64]           = [],
    peer_port:             u16                = 0,
    has_msg_id:            bool               = false,
    msg_id:                GossipMsgId        = GossipMsgId { .. },
    msg_ids:               GossipMsgId[..16]  = [],
    event:                 GossipEventPayload = GossipEventPayload { .. },
}

// Derives a domain-separated 32-byte topic identifier from a UTF-8 label via BLAKE3 KDF.
fn gossip_topic_from_name(name: const u8[:]) -> u8[32] {
    return core::blake3_derive_key(GOSSIP_TOPIC_DOM, name);
}

fn gossip_frame_kind_to_byte(kind: GossipFrameKind) -> u8 {
    return match kind {
        Join => GOSSIP_TAG_JOIN,
        ForwardJoin => GOSSIP_TAG_FORWARD_JOIN,
        Neighbor => GOSSIP_TAG_NEIGHBOR,
        Disconnect => GOSSIP_TAG_DISCONNECT,
        GossipMsg => GOSSIP_TAG_GOSSIP_MSG,
        IHave => GOSSIP_TAG_IHAVE,
        IWant => GOSSIP_TAG_IWANT,
        Graft => GOSSIP_TAG_GRAFT,
        Prune => GOSSIP_TAG_PRUNE,
    };
}

// Parses a wire kind tag into `GossipFrameKind`, rejecting unknown tags.
//
// Example:
//   gossip_frame_kind_from_byte(5) -> GossipFrameKind.GossipMsg, true
fn gossip_frame_kind_from_byte(tag: u8) -> GossipFrameKind, bool {
    if tag == GOSSIP_TAG_JOIN { return GossipFrameKind.Join, true; }
    if tag == GOSSIP_TAG_FORWARD_JOIN { return GossipFrameKind.ForwardJoin, true; }
    if tag == GOSSIP_TAG_NEIGHBOR { return GossipFrameKind.Neighbor, true; }
    if tag == GOSSIP_TAG_DISCONNECT { return GossipFrameKind.Disconnect, true; }
    if tag == GOSSIP_TAG_GOSSIP_MSG { return GossipFrameKind.GossipMsg, true; }
    if tag == GOSSIP_TAG_IHAVE { return GossipFrameKind.IHave, true; }
    if tag == GOSSIP_TAG_IWANT { return GossipFrameKind.IWant, true; }
    if tag == GOSSIP_TAG_GRAFT { return GossipFrameKind.Graft, true; }
    if tag == GOSSIP_TAG_PRUNE { return GossipFrameKind.Prune, true; }
    return GossipFrameKind.Join, false;
}

// Builds the domain-separated canonical signable transcript for a gossip event.
fn gossip_build_event_signable<B>(
    topic:   const u8[32]&,
    sender:  const ib::EndpointId&,
    seq:     u64,
    payload: const u8[:],
    out:     B&,
) -> bool {
    guard seq > 0 && payload.len <= GOSSIP_MAX_PAYLOAD else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var b = core::builder_init();
    core::put_bytes(b, GOSSIP_EVENT_SIGN_DOM);
    core::put_bytes(b, topic[..]);
    core::put_bytes(b, sender.bytes[..]);
    core::append_u64_be(b.buf, seq);
    core::put_u32(b, payload.len as u32);
    core::put_bytes(b, payload);
    guard out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Computes the canonical 32-byte BLAKE3 message ID for `(topic, sender, seq, payload)`.
fn gossip_compute_msg_id(
    topic:   const u8[32]&,
    sender:  const ib::EndpointId&,
    seq:     u64,
    payload: const u8[:],
) -> GossipMsgId, bool {
    var signable: u8[..4192] = [];
    guard gossip_build_event_signable(topic, sender, seq, payload, signable) else {
        return GossipMsgId { .. }, false;
    }
    return GossipMsgId { bytes: core::blake3(signable[..]) }, true;
}

// Signs `(topic, seq, payload)` with `sk` and returns `(GossipEventPayload, GossipMsgId, true)`.
fn gossip_sign_event(
    sk:      const ib::SecretKey&,
    topic:   const u8[32]&,
    seq:     u64,
    payload: const u8[:],
) -> GossipEventPayload, GossipMsgId, bool {
    guard seq > 0 && payload.len <= GOSSIP_MAX_PAYLOAD else {
        return GossipEventPayload { .. }, GossipMsgId { .. }, false;
    }
    let sender = ib::secret_key_public(sk);
    var signable: u8[..4192] = [];
    guard gossip_build_event_signable(topic, sender, seq, payload, signable) else {
        return GossipEventPayload { .. }, GossipMsgId { .. }, false;
    }
    var ev = GossipEventPayload {
        topic:     topic,
        sender:    sender,
        seq:       seq,
        scope_sig: ib::secret_key_sign(sk, signable[..]),
        ..
    };
    guard ev.payload.try_set(payload) else {
        return GossipEventPayload { .. }, GossipMsgId { .. }, false;
    }
    let mid = GossipMsgId { bytes: core::blake3(signable[..]) };
    return ev, mid, true;
}

// Verifies Ed25519 signature and sender key validity on `ev`, returning its `GossipMsgId`.
fn gossip_verify_event(ev: const GossipEventPayload&) -> GossipMsgId, bool {
    guard ev.seq > 0 && ev.payload.len <= GOSSIP_MAX_PAYLOAD else {
        return GossipMsgId { .. }, false;
    }
    let _, ok_pk = ib::parse_endpoint_id_bytes(ev.sender.bytes[..]);
    guard ok_pk else { return GossipMsgId { .. }, false; }
    var signable: u8[..4192] = [];
    guard gossip_build_event_signable(ev.topic, ev.sender, ev.seq, ev.payload[..], signable) else {
        return GossipMsgId { .. }, false;
    }
    guard ib::endpoint_id_verify(ev.sender, signable[..], ev.scope_sig[..]) else {
        return GossipMsgId { .. }, false;
    }
    return GossipMsgId { bytes: core::blake3(signable[..]) }, true;
}

// Encodes `ev` into `out` (`topic || sender || seq || sig || u16 payload_len || payload`).
fn encode_gossip_event_payload<B>(ev: const GossipEventPayload&, out: B&) -> bool {
    guard ev.seq > 0 && ev.payload.len <= GOSSIP_MAX_PAYLOAD else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var b = core::builder_init();
    core::put_bytes(b, ev.topic[..]);
    core::put_bytes(b, ev.sender.bytes[..]);
    core::append_u64_be(b.buf, ev.seq);
    core::put_bytes(b, ev.scope_sig[..]);
    core::put_u16(b, ev.payload.len as u16);
    core::put_bytes(b, ev.payload[..]);
    guard out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Reads a 32-byte fixed array from `cur`, returning `false` on EOF.
//
// Example:
//   read_gossip_fixed32(cur) -> bytes32, true
fn read_gossip_fixed32(cur: core::ByteCursor&) -> u8[32], bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_TOPIC_LEN);
    guard ok && raw.len == GOSSIP_TOPIC_LEN else { return [0; 32], false; }
    var out: u8[32] = [0; 32];
    for i in GOSSIP_TOPIC_LEN {
        out[i] = raw[i];
    }
    return out, true;
}

// Reads and validates a 32-byte Ed25519 `EndpointId` from `cur`.
//
// Example:
//   read_gossip_endpoint_id(cur) -> id, true
fn read_gossip_endpoint_id(cur: core::ByteCursor&) -> ib::EndpointId, bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_TOPIC_LEN);
    guard ok && raw.len == GOSSIP_TOPIC_LEN else { return ib::EndpointId { .. }, false; }
    return ib::parse_endpoint_id_bytes(raw);
}

// Reads a 64-byte Ed25519 signature from `cur`, returning `false` on EOF.
//
// Example:
//   read_gossip_sig64(cur) -> sig, true
fn read_gossip_sig64(cur: core::ByteCursor&) -> u8[64], bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_SIG_LEN);
    guard ok && raw.len == GOSSIP_SIG_LEN else { return [0; 64], false; }
    var sig: u8[64] = [0; 64];
    for i in GOSSIP_SIG_LEN {
        sig[i] = raw[i];
    }
    return sig, true;
}

// Decodes `GossipEventPayload` from `src[idx..]`, advancing `idx` or rolling back on error.
//
// Example:
//   decode_gossip_event_payload(buf, idx, ev) -> true
fn decode_gossip_event_payload(
    src: const u8[:],
    idx: i64&,
    out: GossipEventPayload&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out = GossipEventPayload { .. };
    };

    guard saved_idx >= 0 && saved_idx <= src.len else { return false; }
    let rest = src[saved_idx..];
    var cur = core::cursor_from(rest);
    let topic, ok_t = read_gossip_fixed32(cur);
    let sender, ok_s = read_gossip_endpoint_id(cur);
    let seq_raw, ok_q = core::read_bytes(cur, 8);
    let sig, ok_g = read_gossip_sig64(cur);
    let plen, ok_l = core::read_u16(cur);
    let seq = core::read_be_u64(seq_raw, 0);
    guard ok_t && ok_s && ok_q && ok_g && ok_l && seq > 0 else { return false; }
    guard plen <= GOSSIP_MAX_PAYLOAD else { return false; }
    let pslice, ok_p = core::read_bytes(cur, plen);
    guard ok_p else { return false; }

    out.topic = topic;
    out.sender = sender;
    out.seq = seq;
    out.scope_sig = sig;
    guard out.payload.try_set(pslice) else { return false; }
    idx = saved_idx + (rest.len - core::cursor_len(cur));
    committed = true;
    return true;
}

fn put_gossip_peer_addr(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    if !frame.has_peer_addr {
        core::put_u8(b, 0);
        return true;
    }
    guard frame.peer_ip.len > 0 && frame.peer_ip.len <= GOSSIP_MAX_PEER_IP
        && frame.peer_port > 0 else {
        return false;
    }
    core::put_u8(b, 1);
    core::put_u8(b, frame.peer_ip.len as u8);
    core::put_bytes(b, frame.peer_ip[..]);
    core::put_u16(b, frame.peer_port);
    return true;
}

fn put_gossip_msg_ids(b: core::ByteBuilder&, ids: const GossipMsgId[..16]&) -> bool {
    guard ids.len > 0 && ids.len <= GOSSIP_MAX_MSG_IDS else { return false; }
    core::put_u8(b, ids.len as u8);
    for &id in ids {
        core::put_bytes(b, id.bytes[..]);
    }
    return true;
}

fn put_gossip_forward_join(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    guard frame.ttl <= GOSSIP_MAX_TTL else { return false; }
    core::put_u8(b, frame.ttl);
    return put_gossip_peer_addr(b, frame);
}

fn put_gossip_neighbor(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    let p_byte: u8 = if frame.priority == NeighborPriority.High { 1 } else { 0 };
    core::put_u8(b, p_byte);
    return put_gossip_peer_addr(b, frame);
}

fn put_gossip_graft(b: core::ByteBuilder&, frame: const GossipFrame&) -> bool {
    core::put_u8(b, if frame.has_msg_id { 1 } else { 0 });
    if frame.has_msg_id { core::put_bytes(b, frame.msg_id.bytes[..]); }
    return true;
}

fn build_gossip_frame_body(frame: const GossipFrame&, b: core::ByteBuilder&) -> bool {
    core::put_u8(b, GOSSIP_WIRE_MAGIC);
    core::put_u8(b, GOSSIP_WIRE_VER);
    core::put_u8(b, gossip_frame_kind_to_byte(frame.kind));
    core::put_bytes(b, frame.topic[..]);
    core::put_bytes(b, frame.sender.bytes[..]);

    match frame.kind {
        Join => { return put_gossip_peer_addr(b, frame); },
        ForwardJoin => { return put_gossip_forward_join(b, frame); },
        Neighbor => { return put_gossip_neighbor(b, frame); },
        Disconnect => {
            core::put_u8(b, if frame.wait_before_reconnect { 1 } else { 0 });
            return true;
        },
        GossipMsg => {
            guard core::ct_eq_bytes(frame.topic[..], frame.event.topic[..]) else { return false; }
            return encode_gossip_event_payload(frame.event, b.buf);
        },
        IHave => { return put_gossip_msg_ids(b, frame.msg_ids); },
        IWant => { return put_gossip_msg_ids(b, frame.msg_ids); },
        Graft => { return put_gossip_graft(b, frame); },
        Prune => { return true; },
    }
}

// Encodes `frame` as `[u32 BE body_len][body]` into `out`, rolling back `out` on failure.
fn encode_gossip_frame<B>(frame: const GossipFrame&, out: B&) -> bool {
    var b = core::builder_init();
    guard build_gossip_frame_body(frame, b) else { return false; }
    guard b.buf.len >= GOSSIP_MIN_BODY_LEN && b.buf.len <= GOSSIP_MAX_BODY_LEN else {
        return false;
    }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var len_hdr: u8[4] = [0; 4];
    core::write_be_u32_at(len_hdr[..], 0, b.buf.len as u32);
    guard out.try_append(len_hdr[..]) && out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Reads `[ip_len(1), ip, port(2)]` from `cur` into `out`.
//
// Example:
//   read_gossip_present_peer_addr(cur, frame) -> true
fn read_gossip_present_peer_addr(cur: core::ByteCursor&, out: GossipFrame&) -> bool {
    let ip_len, ok_il = core::read_u8(cur);
    guard ok_il && ip_len > 0 && ip_len <= GOSSIP_MAX_PEER_IP else { return false; }
    let ip_slice, ok_ip = core::read_bytes(cur, ip_len);
    let port, ok_p = core::read_u16(cur);
    guard ok_ip && ok_p && port > 0 else { return false; }
    out.has_peer_addr = true;
    out.peer_port = port;
    return out.peer_ip.try_set(ip_slice);
}

// Decodes optional `[has_addr(1), ip_len(1), ip, port(2)]` from `src[idx..]`.
//
// Example:
//   decode_gossip_peer_addr(body, idx, frame) -> true
fn decode_gossip_peer_addr(src: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard saved_idx >= 0 && saved_idx <= src.len else { return false; }
    let rest = src[saved_idx..];
    var cur = core::cursor_from(rest);
    let has_b, ok_h = core::read_u8(cur);
    guard ok_h && has_b <= 1 else { return false; }
    if has_b == 0 {
        out.has_peer_addr = false;
        out.peer_ip.clear();
        out.peer_port = 0;
    } else {
        guard read_gossip_present_peer_addr(cur, out) else { return false; }
    }
    idx = saved_idx + (rest.len - core::cursor_len(cur));
    committed = true;
    return true;
}

// Decodes `[count(1), msg_id_0(32)...]` (`1..16`) from `src[idx..]` into `out.msg_ids`.
//
// Example:
//   decode_gossip_msg_ids(body, idx, frame) -> true
fn decode_gossip_msg_ids(src: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out.msg_ids.clear();
    };

    guard saved_idx >= 0 && saved_idx <= src.len else { return false; }
    let rest = src[saved_idx..];
    var cur = core::cursor_from(rest);
    let cnt, ok_c = core::read_u8(cur);
    guard ok_c && cnt > 0 && cnt <= GOSSIP_MAX_MSG_IDS else { return false; }
    out.msg_ids.clear();
    let n_ids: i64 = cnt;
    for _ in n_ids {
        let mid_bytes, ok_m = read_gossip_fixed32(cur);
        guard ok_m else { return false; }
        guard out.msg_ids.try_push(GossipMsgId { bytes: mid_bytes }) else { return false; }
    }
    idx = saved_idx + (rest.len - core::cursor_len(cur));
    committed = true;
    return true;
}

// Decodes the 67-byte fixed gossip frame header from `body[idx..]`, rolling back on error.
//
// Example:
//   decode_gossip_frame_header(body, idx, frame) -> true
fn decode_gossip_frame_header(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard saved_idx >= 0 && saved_idx <= body.len else { return false; }
    let rest = body[saved_idx..];
    var cur = core::cursor_from(rest);
    let magic, ok_m = core::read_u8(cur);
    let ver, ok_v = core::read_u8(cur);
    let tag, ok_k = core::read_u8(cur);
    guard ok_m && ok_v && ok_k else { return false; }
    guard magic == GOSSIP_WIRE_MAGIC && ver == GOSSIP_WIRE_VER else { return false; }
    let kind, ok_kind = gossip_frame_kind_from_byte(tag);
    guard ok_kind else { return false; }

    let topic, ok_t = read_gossip_fixed32(cur);
    let sender, ok_s = read_gossip_endpoint_id(cur);
    guard ok_t && ok_s else { return false; }

    out.kind = kind;
    out.topic = topic;
    out.sender = sender;
    idx = saved_idx + (rest.len - core::cursor_len(cur));
    committed = true;
    return true;
}

// Decodes `ForwardJoin` TTL and optional peer address from `body[idx..]`.
//
// Example:
//   decode_gossip_forward_join(body, idx, frame) -> true
fn decode_gossip_forward_join(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard saved_idx >= 0 && saved_idx < body.len else { return false; }
    var cur = core::cursor_from(body[saved_idx..]);
    let ttl, ok_t = core::read_u8(cur);
    guard ok_t && ttl <= GOSSIP_MAX_TTL else { return false; }
    out.ttl = ttl;
    idx = saved_idx + 1;
    guard decode_gossip_peer_addr(body, idx, out) else { return false; }
    committed = true;
    return true;
}

// Decodes `Neighbor` priority and optional peer address from `body[idx..]`.
//
// Example:
//   decode_gossip_neighbor(body, idx, frame) -> true
fn decode_gossip_neighbor(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard saved_idx >= 0 && saved_idx < body.len else { return false; }
    var cur = core::cursor_from(body[saved_idx..]);
    let p_b, ok_p = core::read_u8(cur);
    guard ok_p && p_b <= 1 else { return false; }
    out.priority = if p_b == 1 { NeighborPriority.High } else { NeighborPriority.Low };
    idx = saved_idx + 1;
    guard decode_gossip_peer_addr(body, idx, out) else { return false; }
    committed = true;
    return true;
}

// Decodes `Disconnect` reconnect flag from `body[idx..]`.
//
// Example:
//   decode_gossip_disconnect(body, idx, frame) -> true
fn decode_gossip_disconnect(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    guard saved_idx >= 0 && saved_idx < body.len else { return false; }
    var cur = core::cursor_from(body[saved_idx..]);
    let w_b, ok_w = core::read_u8(cur);
    guard ok_w && w_b <= 1 else { return false; }
    out.wait_before_reconnect = w_b == 1;
    idx = saved_idx + 1;
    return true;
}

// Decodes `Graft` optional `msg_id` from `body[idx..]`.
//
// Example:
//   decode_gossip_graft(body, idx, frame) -> true
fn decode_gossip_graft(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard saved_idx >= 0 && saved_idx < body.len else { return false; }
    var cur = core::cursor_from(body[saved_idx..]);
    let has_b, ok_h = core::read_u8(cur);
    guard ok_h && has_b <= 1 else { return false; }
    out.has_msg_id = has_b == 1;
    var next_idx = saved_idx + 1;
    if out.has_msg_id {
        let mid, ok_m = read_gossip_fixed32(cur);
        guard ok_m else { return false; }
        out.msg_id = GossipMsgId { bytes: mid };
        next_idx += GOSSIP_MSG_ID_LEN;
    }
    idx = next_idx;
    committed = true;
    return true;
}

// Decodes kind-specific wire fields from `body[idx..]` into `out`, rolling back `idx` on error.
//
// Example:
//   decode_gossip_frame_variant(body, idx, frame) -> true
fn decode_gossip_frame_variant(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard saved_idx >= 0 && saved_idx <= body.len else { return false; }
    var ok = false;
    match out.kind {
        Join => { ok = decode_gossip_peer_addr(body, idx, out); },
        ForwardJoin => { ok = decode_gossip_forward_join(body, idx, out); },
        Neighbor => { ok = decode_gossip_neighbor(body, idx, out); },
        Disconnect => { ok = decode_gossip_disconnect(body, idx, out); },
        GossipMsg => {
            ok = decode_gossip_event_payload(body, idx, out.event)
                && core::ct_eq_bytes(out.topic[..], out.event.topic[..]);
        },
        IHave => { ok = decode_gossip_msg_ids(body, idx, out); },
        IWant => { ok = decode_gossip_msg_ids(body, idx, out); },
        Graft => { ok = decode_gossip_graft(body, idx, out); },
        Prune => { ok = true; },
    }
    guard ok else { return false; }
    committed = true;
    return true;
}

// Decodes a complete gossip frame body into `out`, resetting `out` on failure.
//
// Example:
//   decode_gossip_frame_body(wire[4..], frame) -> true
fn decode_gossip_frame_body(body: const u8[:], out: GossipFrame&) -> bool {
    out = GossipFrame { .. };
    var committed = false;
    defer if !committed { out = GossipFrame { .. }; };

    guard body.len >= GOSSIP_MIN_BODY_LEN && body.len <= GOSSIP_MAX_BODY_LEN else {
        return false;
    }
    var idx: i64 = 0;
    guard decode_gossip_frame_header(body, idx, out) else { return false; }
    guard decode_gossip_frame_variant(body, idx, out) else { return false; }
    guard idx == body.len else { return false; }
    committed = true;
    return true;
}

// Decodes one length-prefixed frame at `wire[idx..]` and advances `idx`, rolling back on error.
//
// Example:
//   decode_gossip_frame_cursor(wire, idx, frame) -> true
fn decode_gossip_frame_cursor(wire: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out = GossipFrame { .. };
    };

    guard saved_idx >= 0 && saved_idx <= wire.len else { return false; }
    let rest = wire[saved_idx..];
    let blen, ok_len = peek_gossip_body_len(rest);
    guard ok_len && rest.len >= 4 else { return false; }
    let body_tail = rest[4..];
    guard blen >= GOSSIP_MIN_BODY_LEN && blen <= body_tail.len else { return false; }
    guard decode_gossip_frame_body(body_tail[..blen], out) else { return false; }

    idx = saved_idx + 4 + blen;
    committed = true;
    return true;
}

// Decodes an exact single length-prefixed wire packet into a `GossipFrame`.
//
// Example:
//   decode_gossip_frame(wire) -> GossipFrame { .. }, true
fn decode_gossip_frame(wire: const u8[:]) -> GossipFrame, bool {
    var idx: i64 = 0;
    var frame = GossipFrame { .. };
    guard decode_gossip_frame_cursor(wire, idx, frame) && idx == wire.len else {
        return GossipFrame { .. }, false;
    }
    return frame, true;
}

// Reads the 4-byte frame body length prefix without advancing `buf`.
//
// Example:
//   peek_gossip_body_len(buf) -> 67, true
fn peek_gossip_body_len(buf: const u8[:]) -> i64, bool {
    guard buf.len >= 4 else { return 0, false; }
    var cur = core::cursor_from(buf[..4]);
    let blen_u32, ok = core::read_u32(cur);
    guard ok else { return 0, false; }
    let blen = blen_u32 as i64;
    guard blen >= GOSSIP_MIN_BODY_LEN && blen <= GOSSIP_MAX_BODY_LEN else {
        return 0, false;
    }
    return blen, true;
}
