// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wire codecs, postcard framing, and signed envelope helpers for `/iroh-gossip/1` (v0.103.0).
namespace iroh_protocol;

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import relay.handshake;
import .irpc;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ir = iroh_relay;

// Protocol ALPN identifier (`/iroh-gossip/1`, matching `iroh_gossip::ALPN`).
const IROH_GOSSIP_ALPN: const u8[:] = "/iroh-gossip/1";

// Upstream `iroh-gossip v0.103.0` framing constants and bounded ingress limits.
const GOSSIP_STREAM_FLAG_HANDLES_CLOSE: u8          = 0x01;
const GOSSIP_STREAM_HEADER_BYTES:       i64         = 33;
const GOSSIP_MIN_HEADER_BYTES:          i64         = 32;
const GOSSIP_TOPIC_LEN:                 i64         = 32;
const GOSSIP_MSG_ID_LEN:                i64         = 32;
const GOSSIP_SIG_LEN:                   i64         = 64;
const GOSSIP_DEFAULT_MAX_MSG_SIZE:      i64         = 4096;
const GOSSIP_MIN_MAX_MSG_SIZE:          i64         = 512;
const GOSSIP_MAX_PAYLOAD:               i64         = 4032;
const GOSSIP_MAX_FRAME_WIRE:            i64         = 4 + GOSSIP_DEFAULT_MAX_MSG_SIZE;
const GOSSIP_MAX_TX_WIRE:               i64         = 4 + GOSSIP_STREAM_HEADER_BYTES + GOSSIP_MAX_FRAME_WIRE;
const GOSSIP_MAX_STREAM_RX:             i64         = GOSSIP_MAX_FRAME_WIRE * 2;
const GOSSIP_MAX_STREAM_DRAIN:          i64         = 256;
const GOSSIP_MAX_TTL:                   u16         = 16;
const GOSSIP_MAX_SHUFFLE_PEERS:         i64         = 16;
const GOSSIP_MAX_DECODE_SHUFFLE:        i64         = 64;
const GOSSIP_MAX_IHAVE_ITEMS:           i64         = 32;
const GOSSIP_MAX_DECODE_IHAVES:         i64         = 256;
const GOSSIP_MAX_PEER_DATA_BYTES:       i64         = 512;
const GOSSIP_MAX_DIRECT_ADDRS:          i64         = 8;
const GOSSIP_MAX_DECODE_ADDRS:          i64         = 32;
const GOSSIP_MAX_RELAY_URL_BYTES:       i64         = 256;
const GOSSIP_EVENT_SIGN_DOM:            const u8[:] = "iroh-gossip-event-v1";
const GOSSIP_TOPIC_DOM:                 const u8[:] = "iroh-gossip-topic-v1";

// Outer `proto::topic::Message<PublicKey>` postcard variants.
const GOSSIP_OUTER_SWARM:  u32 = 0;
const GOSSIP_OUTER_GOSSIP: u32 = 1;

// `proto::hyparview::Message<PublicKey>` postcard variants.
const GOSSIP_HV_JOIN:          u32 = 0;
const GOSSIP_HV_FORWARD_JOIN:  u32 = 1;
const GOSSIP_HV_SHUFFLE:       u32 = 2;
const GOSSIP_HV_SHUFFLE_REPLY: u32 = 3;
const GOSSIP_HV_NEIGHBOR:      u32 = 4;
const GOSSIP_HV_DISCONNECT:    u32 = 5;

// `proto::hyparview::Priority` postcard variants (`High` = 0, `Low` = 1).
const GOSSIP_PRIO_HIGH: u32 = 0;
const GOSSIP_PRIO_LOW:  u32 = 1;

// `proto::plumtree::Message` postcard variants.
const GOSSIP_PT_GOSSIP: u32 = 0;
const GOSSIP_PT_PRUNE:  u32 = 1;
const GOSSIP_PT_GRAFT:  u32 = 2;
const GOSSIP_PT_IHAVE:  u32 = 3;

// `proto::plumtree::DeliveryScope` postcard variants.
const GOSSIP_SCOPE_SWARM:     u32 = 0;
const GOSSIP_SCOPE_NEIGHBORS: u32 = 1;

// `std::net::SocketAddr` postcard enum variants.
const GOSSIP_SOCK_V4: u32 = 0;
const GOSSIP_SOCK_V6: u32 = 1;

// Application QUIC close error codes (`iroh-gossip/1`).
const GOSSIP_ERR_BAD_FRAME: u64 = 0x6001;
const GOSSIP_ERR_OVERFLOW:  u64 = 0x6002;

// Upstream message kinds carried inside `topic::Message<PublicKey>`.
enum GossipFrameKind {
    Join,
    ForwardJoin,
    Shuffle,
    ShuffleReply,
    Neighbor,
    Disconnect,
    GossipMsg,
    Prune,
    Graft,
    IHave,
}

// Neighbor request priority per `hyparview::Priority`.
enum NeighborPriority {
    High,
    Low,
}

// Delivery scope per `plumtree::DeliveryScope`.
enum GossipDeliveryScope {
    Swarm,
    Neighbors,
}

// 32-byte BLAKE3 message identifier matching `plumtree::MessageId::from_content`.
struct GossipMsgId {
    bytes: u8[32] = [0; 32],
}

// Decoded `AddrInfo` peer address metadata serialized inside HyParView `PeerData`.
struct GossipAddrInfo {
    has_relay_url: bool                = false,
    relay_url:     u8[..256]           = [],
    direct_addrs:  ib::IpPortAddr[..8] = [],
}

// Peer identifier + optional serialized `AddrInfo` bytes (`proto::PeerInfo<PublicKey>`).
struct GossipPeerInfo {
    id:       ib::EndpointId = ib::EndpointId { .. },
    has_data: bool           = false,
    data:     u8[..512]      = [],
}

// Lazy push announcement item matching `plumtree::IHave`.
struct GossipIHaveItem {
    id:    GossipMsgId = GossipMsgId { .. },
    round: u16         = 0,
}

// Optional Ed25519-signed application envelope helpers.
struct GossipEventPayload {
    topic:     u8[32]         = [0; 32],
    sender:    ib::EndpointId = ib::EndpointId { .. },
    seq:       u64            = 0,
    scope_sig: u8[64]         = [0; 64],
    payload:   u8[..4096]     = [],
}

// Stack-bounded wire frame matching upstream `iroh-gossip v0.103.0` `topic::Message<PublicKey>`.
struct GossipFrame {
    kind:       GossipFrameKind       = GossipFrameKind.Join,
    topic:      u8[32]                = [0; 32],
    peer_info:  GossipPeerInfo        = GossipPeerInfo { .. },
    origin:     ib::EndpointId        = ib::EndpointId { .. },
    nodes:      GossipPeerInfo[..16]  = [],
    ttl:        u16                   = 0,
    priority:   NeighborPriority      = NeighborPriority.Low,
    alive:      bool                  = false,
    respond:    bool                  = false,
    has_msg_id: bool                  = false,
    msg_id:     GossipMsgId           = GossipMsgId { .. },
    round:      u16                   = 0,
    scope:      GossipDeliveryScope   = GossipDeliveryScope.Swarm,
    content:    u8[..4096]            = [],
    ihaves:     GossipIHaveItem[..32] = [],
}

// Derives a domain-separated 32-byte topic identifier from a UTF-8 label via BLAKE3 KDF.
fn gossip_topic_from_name(name: const u8[:]) -> u8[32] {
    return core::blake3_derive_key(GOSSIP_TOPIC_DOM, name);
}

// Computes the canonical upstream `plumtree::MessageId` (`blake3::hash(content)`).
fn gossip_content_msg_id(content: const u8[:]) -> GossipMsgId {
    return GossipMsgId { bytes: core::blake3(content) };
}

// ---- Optional Ed25519 Signed Event Helpers ---------------------------------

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

// Computes the canonical 32-byte BLAKE3 digest for signed `(topic, sender, seq, payload)`.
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
    for i in GOSSIP_TOPIC_LEN { out[i] = raw[i]; }
    return out, true;
}

// Reads a 64-byte Ed25519 signature from `cur`, returning `false` on EOF.
//
// Example:
//   read_gossip_sig64(cur) -> sig, true
fn read_gossip_sig64(cur: core::ByteCursor&) -> u8[64], bool {
    let raw, ok = core::read_bytes(cur, GOSSIP_SIG_LEN);
    guard ok && raw.len == GOSSIP_SIG_LEN else { return [0; 64], false; }
    var sig: u8[64] = [0; 64];
    for i in GOSSIP_SIG_LEN { sig[i] = raw[i]; }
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
    let id_raw, ok_s = read_gossip_fixed32(cur);
    let seq_raw, ok_q = core::read_bytes(cur, 8);
    let sig, ok_g = read_gossip_sig64(cur);
    let plen, ok_l = core::read_u16(cur);
    let sender, ok_pk = ib::parse_endpoint_id_bytes(id_raw[..]);
    let seq = core::read_be_u64(seq_raw, 0);
    guard ok_t && ok_s && ok_pk && ok_q && ok_g && ok_l && seq > 0 else { return false; }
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

// ---- StreamHeader & AddrInfo (`PeerData`) Wire Codecs ----------------------

// Reads the 4-byte BE frame length prefix without advancing `buf`.
//
// Example:
//   peek_gossip_body_len(buf) -> 33, true
fn peek_gossip_body_len(
    buf:          const u8[:],
    max_msg_size: i64 = GOSSIP_DEFAULT_MAX_MSG_SIZE,
) -> i64, bool {
    guard buf.len >= 4 && max_msg_size >= GOSSIP_MIN_MAX_MSG_SIZE else { return 0, false; }
    let blen = core::read_be_u32(buf, 0) as i64;
    guard blen > 0 && blen <= max_msg_size else { return 0, false; }
    return blen, true;
}

// Encodes upstream `StreamHeader` (`u32_be + topic[32] + optional HANDLES_CLOSE byte`).
fn encode_gossip_stream_header<B>(
    topic:         const u8[32]&,
    handles_close: bool,
    out:           B&,
) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    let body_len: i64 = if handles_close {
        GOSSIP_STREAM_HEADER_BYTES
    } else {
        GOSSIP_MIN_HEADER_BYTES
    };
    var hdr_len: u8[4] = [0; 4];
    core::write_be_u32_at(hdr_len[..], 0, body_len as u32);
    guard out.try_append(hdr_len[..]) && out.try_append(topic[..]) else { return false; }
    if handles_close {
        guard out.try_push(GOSSIP_STREAM_FLAG_HANDLES_CLOSE) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes upstream `StreamHeader` from `raw[idx..]`, advancing `idx` or rolling back on error.
//
// Example:
//   decode_gossip_stream_header_cursor(wire, idx, topic, handles_close) -> true
fn decode_gossip_stream_header_cursor(
    raw:               const u8[:],
    idx:               i64&,
    out_topic:         u8[32]&,
    out_handles_close: bool&,
    max_msg_size:      i64 = GOSSIP_DEFAULT_MAX_MSG_SIZE,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out_topic = [0; 32];
        out_handles_close = false;
    };

    guard saved_idx >= 0 && saved_idx <= raw.len else { return false; }
    let rest = raw[saved_idx..];
    let blen, ok_len = peek_gossip_body_len(rest, max_msg_size);
    guard ok_len && blen >= GOSSIP_MIN_HEADER_BYTES && rest.len >= 4 && blen <= rest.len - 4 else {
        return false;
    }
    let body = rest[4..4 + blen];
    for i in GOSSIP_TOPIC_LEN { out_topic[i] = body[i]; }
    out_handles_close = body.len > GOSSIP_MIN_HEADER_BYTES
        && (body[GOSSIP_MIN_HEADER_BYTES] & GOSSIP_STREAM_FLAG_HANDLES_CLOSE) != 0;
    idx = saved_idx + 4 + blen;
    committed = true;
    return true;
}

fn encode_postcard_socket_addr<B>(addr: const ib::IpPortAddr&, out: B&) -> bool {
    let is_v4 = addr.ip.family == core::IpFamily.V4;
    let is_v6 = addr.ip.family == core::IpFamily.V6;
    guard is_v4 || is_v6 else { return false; }
    let tag: u32 = if is_v4 { GOSSIP_SOCK_V4 } else { GOSSIP_SOCK_V6 };
    guard encode_postcard_enum_tag(tag, out) else { return false; }
    let alen: i64 = if is_v4 { 4 } else { 16 };
    guard out.try_append(addr.ip.bytes[..alen]) else { return false; }
    return ir::encode_postcard_uvarint(addr.port as u64, out);
}

// Encodes upstream `address_lookup::AddrInfo` (`relay_url` + `direct_addresses`) into `out`.
fn encode_gossip_peer_data<B>(info: const GossipAddrInfo&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    if info.has_relay_url && info.relay_url.len > 0 {
        guard info.relay_url.len <= GOSSIP_MAX_RELAY_URL_BYTES else { return false; }
        guard out.try_push(1) && encode_postcard_bytes(info.relay_url[..], out) else {
            return false;
        }
    } else {
        guard out.try_push(0) else { return false; }
    }
    guard ir::encode_postcard_uvarint(info.direct_addrs.len as u64, out) else { return false; }
    for &addr in info.direct_addrs {
        guard encode_postcard_socket_addr(addr, out) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes one Postcard `SocketAddr` (`V4` or `V6`) at `idx`, rolling back on failure.
//
// Example:
//   decode_postcard_socket_addr_cursor(raw, idx, addr) -> true
fn decode_postcard_socket_addr_cursor(
    raw: const u8[:],
    idx: i64&,
    out: ib::IpPortAddr&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; out = ib::IpPortAddr { .. }; };

    let tag, ok_t = decode_postcard_enum_tag_cursor(raw, idx);
    guard ok_t && (tag == GOSSIP_SOCK_V4 || tag == GOSSIP_SOCK_V6) else { return false; }
    let alen: i64 = if tag == GOSSIP_SOCK_V4 { 4 } else { 16 };
    guard idx >= 0 && idx <= raw.len && alen <= raw.len - idx else { return false; }
    var ip = core::IpAddr {
        family: if tag == GOSSIP_SOCK_V4 { core::IpFamily.V4 } else { core::IpFamily.V6 },
        ..
    };
    for i in alen { ip.bytes[i] = raw[idx + i]; }
    idx += alen;

    let port_u64, ok_p = ir::decode_postcard_uvarint_cursor(raw, idx);
    guard ok_p && port_u64 <= 65535 else { return false; }
    out = ib::IpPortAddr { ip: ip, port: port_u64 as u16 };
    committed = true;
    return true;
}

// Decodes upstream `address_lookup::AddrInfo` bytes (`PeerData`) into `out`.
//
// Example:
//   decode_gossip_peer_data(raw_bytes, info) -> true
fn decode_gossip_peer_data(raw: const u8[:], out: GossipAddrInfo&) -> bool {
    out = GossipAddrInfo { .. };
    if raw.len == 0 { return true; }
    guard raw.len <= GOSSIP_MAX_PEER_DATA_BYTES else { return false; }
    var idx: i64 = 0;
    guard raw[idx] <= 1 else { return false; }
    let has_relay = raw[idx] == 1;
    idx += 1;
    if has_relay {
        var r_off: i64 = 0;
        var r_len: i64 = 0;
        guard decode_postcard_bytes_cursor(raw, idx, r_off, r_len) else { return false; }
        guard r_len <= GOSSIP_MAX_RELAY_URL_BYTES && r_off + r_len <= raw.len else { return false; }
        out.has_relay_url = true;
        guard out.relay_url.try_set(raw[r_off..r_off + r_len]) else { return false; }
    }
    let cnt, ok_c = ir::decode_postcard_uvarint_cursor(raw, idx);
    guard ok_c && cnt <= (GOSSIP_MAX_DECODE_ADDRS as u64) else { return false; }
    for _ in (cnt as i64) {
        var addr = ib::IpPortAddr { .. };
        guard decode_postcard_socket_addr_cursor(raw, idx, addr) else {
            out = GossipAddrInfo { .. };
            return false;
        }
        if out.direct_addrs.len < GOSSIP_MAX_DIRECT_ADDRS {
            let _ = out.direct_addrs.try_push(addr);
        }
    }
    guard idx == raw.len else { out = GossipAddrInfo { .. }; return false; }
    return true;
}

// ---- `topic::Message<PublicKey>` Postcard Encode Helpers -------------------

fn put_postcard_option_data<B>(has_data: bool, data: const u8[:], out: B&) -> bool {
    if !has_data { return out.try_push(0); }
    guard data.len <= GOSSIP_MAX_PEER_DATA_BYTES else { return false; }
    return out.try_push(1) && encode_postcard_bytes(data, out);
}

fn put_postcard_peer_info<B>(p: const GossipPeerInfo&, out: B&) -> bool {
    guard out.try_append(p.id.bytes[..]) else { return false; }
    return put_postcard_option_data(p.has_data, p.data[..], out);
}

fn put_postcard_peer_info_vec<B>(nodes: const GossipPeerInfo[..16]&, out: B&) -> bool {
    guard nodes.len <= GOSSIP_MAX_SHUFFLE_PEERS else { return false; }
    guard ir::encode_postcard_uvarint(nodes.len as u64, out) else { return false; }
    for &p in nodes {
        guard put_postcard_peer_info(p, out) else { return false; }
    }
    return true;
}

fn build_hyparview_tail_body<B>(frame: const GossipFrame&, out: B&) -> bool {
    if frame.kind == GossipFrameKind.ShuffleReply {
        return encode_postcard_enum_tag(GOSSIP_HV_SHUFFLE_REPLY, out)
            && put_postcard_peer_info_vec(frame.nodes, out);
    }
    if frame.kind == GossipFrameKind.Neighbor {
        let ptag = if frame.priority == NeighborPriority.High { GOSSIP_PRIO_HIGH } else { GOSSIP_PRIO_LOW };
        return encode_postcard_enum_tag(GOSSIP_HV_NEIGHBOR, out)
            && encode_postcard_enum_tag(ptag, out)
            && put_postcard_option_data(frame.peer_info.has_data, frame.peer_info.data[..], out);
    }
    return encode_postcard_enum_tag(GOSSIP_HV_DISCONNECT, out)
        && out.try_push(if frame.alive { 1 } else { 0 })
        && out.try_push(if frame.respond { 1 } else { 0 });
}

fn build_hyparview_msg_body<B>(frame: const GossipFrame&, out: B&) -> bool {
    guard encode_postcard_enum_tag(GOSSIP_OUTER_SWARM, out) else { return false; }
    if frame.kind == GossipFrameKind.Join {
        return encode_postcard_enum_tag(GOSSIP_HV_JOIN, out)
            && put_postcard_option_data(frame.peer_info.has_data, frame.peer_info.data[..], out);
    }
    if frame.kind == GossipFrameKind.ForwardJoin {
        return encode_postcard_enum_tag(GOSSIP_HV_FORWARD_JOIN, out)
            && put_postcard_peer_info(frame.peer_info, out)
            && ir::encode_postcard_uvarint(frame.ttl as u64, out);
    }
    if frame.kind == GossipFrameKind.Shuffle {
        return encode_postcard_enum_tag(GOSSIP_HV_SHUFFLE, out)
            && out.try_append(frame.origin.bytes[..])
            && put_postcard_peer_info_vec(frame.nodes, out)
            && ir::encode_postcard_uvarint(frame.ttl as u64, out);
    }
    return build_hyparview_tail_body(frame, out);
}

fn put_plumtree_gossip_body<B>(frame: const GossipFrame&, out: B&) -> bool {
    guard frame.content.len <= GOSSIP_MAX_PAYLOAD else { return false; }
    let expected = gossip_content_msg_id(frame.content[..]);
    let mid = if core::ct_eq_bytes(frame.msg_id.bytes[..], expected.bytes[..]) {
        frame.msg_id
    } else {
        expected
    };
    guard encode_postcard_enum_tag(GOSSIP_PT_GOSSIP, out)
        && out.try_append(mid.bytes[..])
        && encode_postcard_bytes(frame.content[..], out) else {
        return false;
    }
    if frame.scope == GossipDeliveryScope.Neighbors {
        return encode_postcard_enum_tag(GOSSIP_SCOPE_NEIGHBORS, out);
    }
    return encode_postcard_enum_tag(GOSSIP_SCOPE_SWARM, out)
        && ir::encode_postcard_uvarint(frame.round as u64, out);
}

fn put_plumtree_ihave_body<B>(ihaves: const GossipIHaveItem[..32]&, out: B&) -> bool {
    guard ihaves.len > 0 && ihaves.len <= GOSSIP_MAX_IHAVE_ITEMS else { return false; }
    guard encode_postcard_enum_tag(GOSSIP_PT_IHAVE, out)
        && ir::encode_postcard_uvarint(ihaves.len as u64, out) else {
        return false;
    }
    for &item in ihaves {
        guard out.try_append(item.id.bytes[..])
            && ir::encode_postcard_uvarint(item.round as u64, out) else {
            return false;
        }
    }
    return true;
}

fn build_plumtree_msg_body<B>(frame: const GossipFrame&, out: B&) -> bool {
    guard encode_postcard_enum_tag(GOSSIP_OUTER_GOSSIP, out) else { return false; }
    if frame.kind == GossipFrameKind.GossipMsg {
        return put_plumtree_gossip_body(frame, out);
    }
    if frame.kind == GossipFrameKind.Prune {
        return encode_postcard_enum_tag(GOSSIP_PT_PRUNE, out);
    }
    if frame.kind == GossipFrameKind.Graft {
        guard encode_postcard_enum_tag(GOSSIP_PT_GRAFT, out) else { return false; }
        if frame.has_msg_id {
            guard out.try_push(1) && out.try_append(frame.msg_id.bytes[..]) else { return false; }
        } else {
            guard out.try_push(0) else { return false; }
        }
        return ir::encode_postcard_uvarint(frame.round as u64, out);
    }
    return put_plumtree_ihave_body(frame.ihaves, out);
}

fn build_gossip_msg_body(frame: const GossipFrame&, out: u8[>..]&) -> bool {
    out.clear();
    if frame.kind == GossipFrameKind.GossipMsg || frame.kind == GossipFrameKind.Prune ||
        frame.kind == GossipFrameKind.Graft || frame.kind == GossipFrameKind.IHave {
        return build_plumtree_msg_body(frame, out);
    }
    return build_hyparview_msg_body(frame, out);
}

// Encodes `frame` as `[u32_be body_len][postcard(topic::Message)]` into `out`.
fn encode_gossip_frame<B>(
    frame:        const GossipFrame&,
    out:          B&,
    max_msg_size: i64 = GOSSIP_DEFAULT_MAX_MSG_SIZE,
) -> bool {
    guard max_msg_size >= GOSSIP_MIN_MAX_MSG_SIZE else { return false; }
    var body: u8[>..] = [];
    guard build_gossip_msg_body(frame, body) else { return false; }
    guard body.len > 0 && body.len < max_msg_size else { return false; }

    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var hdr: u8[4] = [0; 4];
    core::write_be_u32_at(hdr[..], 0, body.len as u32);
    guard out.try_append(hdr[..]) && out.try_append(body[..]) else { return false; }
    committed = true;
    return true;
}

// ---- `topic::Message<PublicKey>` Postcard Decode Helpers -------------------

// Reads and validates a 32-byte Ed25519 `EndpointId` at `idx`.
//
// Example:
//   decode_gossip_endpoint_id_cursor(body, idx, out_id) -> true
fn decode_gossip_endpoint_id_cursor(
    body: const u8[:],
    idx:  i64&,
    out:  ib::EndpointId&,
) -> bool {
    guard idx >= 0 && idx <= body.len && GOSSIP_TOPIC_LEN <= body.len - idx else { return false; }
    let id, ok = ib::parse_endpoint_id_bytes(body[idx..idx + GOSSIP_TOPIC_LEN]);
    guard ok else { return false; }
    out = id;
    idx += GOSSIP_TOPIC_LEN;
    return true;
}

// Reads a 32-byte `GossipMsgId` at `idx`.
//
// Example:
//   decode_gossip_msg_id_cursor(body, idx, mid) -> true
fn decode_gossip_msg_id_cursor(body: const u8[:], idx: i64&, out: GossipMsgId&) -> bool {
    guard idx >= 0 && idx <= body.len && GOSSIP_MSG_ID_LEN <= body.len - idx else { return false; }
    for i in GOSSIP_MSG_ID_LEN { out.bytes[i] = body[idx + i]; }
    idx += GOSSIP_MSG_ID_LEN;
    return true;
}

// Decodes `Option<PeerData>` at `idx` into `(has_data, data)`.
//
// Example:
//   decode_gossip_opt_data_cursor(body, idx, has_d, d_buf) -> true
fn decode_gossip_opt_data_cursor(
    body:     const u8[:],
    idx:      i64&,
    has_data: bool&,
    out_data: u8[..512]&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; has_data = false; out_data.clear(); };

    guard idx >= 0 && idx < body.len && body[idx] <= 1 else { return false; }
    has_data = body[idx] == 1;
    idx += 1;
    out_data.clear();
    if has_data {
        var off:  i64 = 0;
        var dlen: i64 = 0;
        guard decode_postcard_bytes_cursor(body, idx, off, dlen) else { return false; }
        guard dlen <= GOSSIP_MAX_PEER_DATA_BYTES && off + dlen <= body.len else { return false; }
        guard out_data.try_set(body[off..off + dlen]) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes `PeerInfo<PublicKey>` (`id + Option<PeerData>`) at `idx`.
//
// Example:
//   decode_gossip_peer_info_cursor(body, idx, peer_info) -> true
fn decode_gossip_peer_info_cursor(body: const u8[:], idx: i64&, out: GossipPeerInfo&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; out = GossipPeerInfo { .. }; };

    guard decode_gossip_endpoint_id_cursor(body, idx, out.id) else { return false; }
    guard decode_gossip_opt_data_cursor(body, idx, out.has_data, out.data) else { return false; }
    committed = true;
    return true;
}

// Decodes `Vec<PeerInfo<PublicKey>>` at `idx` into `out_nodes` (storing up to 16 peers).
//
// Example:
//   decode_gossip_peer_vec_cursor(body, idx, frame.nodes) -> true
fn decode_gossip_peer_vec_cursor(
    body:      const u8[:],
    idx:       i64&,
    out_nodes: GossipPeerInfo[..16]&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; out_nodes.clear(); };

    let cnt, ok_c = ir::decode_postcard_uvarint_cursor(body, idx);
    guard ok_c && cnt <= (GOSSIP_MAX_DECODE_SHUFFLE as u64) else { return false; }
    out_nodes.clear();
    for _ in (cnt as i64) {
        var pi = GossipPeerInfo { .. };
        guard decode_gossip_peer_info_cursor(body, idx, pi) else { return false; }
        if out_nodes.len < GOSSIP_MAX_SHUFFLE_PEERS {
            let _ = out_nodes.try_push(pi);
        }
    }
    committed = true;
    return true;
}

// Decodes `hyparview::Message` body fields at `idx` (excluding outer variant tag).
//
// Example:
//   decode_hyparview_body_cursor(body, idx, frame) -> true
fn decode_hyparview_body_cursor(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let hv_tag, ok_h = decode_postcard_enum_tag_cursor(body, idx);
    guard ok_h else { return false; }
    if hv_tag == GOSSIP_HV_JOIN {
        out.kind = GossipFrameKind.Join;
        guard decode_gossip_opt_data_cursor(body, idx, out.peer_info.has_data, out.peer_info.data) else {
            return false;
        }
        committed = true;
        return true;
    }
    if hv_tag == GOSSIP_HV_FORWARD_JOIN {
        out.kind = GossipFrameKind.ForwardJoin;
        let ok_p = decode_gossip_peer_info_cursor(body, idx, out.peer_info);
        let ttl, ok_t = ir::decode_postcard_uvarint_cursor(body, idx);
        guard ok_p && ok_t && ttl <= 65535 else { return false; }
        out.ttl = ttl as u16;
        committed = true;
        return true;
    }
    if hv_tag == GOSSIP_HV_SHUFFLE {
        out.kind = GossipFrameKind.Shuffle;
        let ok_o = decode_gossip_endpoint_id_cursor(body, idx, out.origin);
        let ok_v = ok_o && decode_gossip_peer_vec_cursor(body, idx, out.nodes);
        let ttl, ok_t = ir::decode_postcard_uvarint_cursor(body, idx);
        guard ok_v && ok_t && ttl <= 65535 else { return false; }
        out.ttl = ttl as u16;
        committed = true;
        return true;
    }
    guard decode_hyparview_tail_cursor(body, idx, hv_tag, out) else { return false; }
    committed = true;
    return true;
}

// Decodes `ShuffleReply`, `Neighbor`, and `Disconnect` variants of `hyparview::Message`.
//
// Example:
//   decode_hyparview_tail_cursor(body, idx, tag, frame) -> true
fn decode_hyparview_tail_cursor(
    body:   const u8[:],
    idx:    i64&,
    hv_tag: u32,
    out:    GossipFrame&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    if hv_tag == GOSSIP_HV_SHUFFLE_REPLY {
        out.kind = GossipFrameKind.ShuffleReply;
        guard decode_gossip_peer_vec_cursor(body, idx, out.nodes) else { return false; }
        committed = true;
        return true;
    }
    if hv_tag == GOSSIP_HV_NEIGHBOR {
        out.kind = GossipFrameKind.Neighbor;
        let ptag, ok_pt = decode_postcard_enum_tag_cursor(body, idx);
        guard ok_pt && (ptag == GOSSIP_PRIO_HIGH || ptag == GOSSIP_PRIO_LOW) else { return false; }
        out.priority = if ptag == GOSSIP_PRIO_HIGH { NeighborPriority.High } else { NeighborPriority.Low };
        guard decode_gossip_opt_data_cursor(body, idx, out.peer_info.has_data, out.peer_info.data) else {
            return false;
        }
        committed = true;
        return true;
    }
    guard hv_tag == GOSSIP_HV_DISCONNECT && idx >= 0 && idx + 1 < body.len else { return false; }
    guard body[idx] <= 1 && body[idx + 1] <= 1 else { return false; }
    out.kind = GossipFrameKind.Disconnect;
    out.alive = body[idx] == 1;
    out.respond = body[idx + 1] == 1;
    idx += 2;
    committed = true;
    return true;
}

// Decodes `plumtree::Gossip` (`id + content + scope`) at `idx`, checking `id == blake3(content)`.
//
// Example:
//   decode_plumtree_gossip_cursor(body, idx, frame) -> true
fn decode_plumtree_gossip_cursor(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    out.kind = GossipFrameKind.GossipMsg;
    guard decode_gossip_msg_id_cursor(body, idx, out.msg_id) else { return false; }
    var off:  i64 = 0;
    var clen: i64 = 0;
    guard decode_postcard_bytes_cursor(body, idx, off, clen) else { return false; }
    guard clen <= GOSSIP_MAX_PAYLOAD && off + clen <= body.len else { return false; }
    guard out.content.try_set(body[off..off + clen]) else { return false; }

    let expected = gossip_content_msg_id(out.content[..]);
    guard core::ct_eq_bytes(out.msg_id.bytes[..], expected.bytes[..]) else { return false; }

    let stag, ok_st = decode_postcard_enum_tag_cursor(body, idx);
    guard ok_st else { return false; }
    if stag == GOSSIP_SCOPE_SWARM {
        let r_u64, ok_r = ir::decode_postcard_uvarint_cursor(body, idx);
        guard ok_r && r_u64 <= 65535 else { return false; }
        out.scope = GossipDeliveryScope.Swarm;
        out.round = r_u64 as u16;
        committed = true;
        return true;
    }
    guard stag == GOSSIP_SCOPE_NEIGHBORS else { return false; }
    out.scope = GossipDeliveryScope.Neighbors;
    out.round = 0;
    committed = true;
    return true;
}

// Decodes `plumtree::Message::IHave` vector at `idx`.
//
// Example:
//   decode_plumtree_ihave_cursor(body, idx, frame) -> true
fn decode_plumtree_ihave_cursor(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; out.ihaves.clear(); };

    out.kind = GossipFrameKind.IHave;
    let cnt, ok_c = ir::decode_postcard_uvarint_cursor(body, idx);
    guard ok_c && cnt > 0 && cnt <= (GOSSIP_MAX_DECODE_IHAVES as u64) else { return false; }
    out.ihaves.clear();
    for _ in (cnt as i64) {
        var mid = GossipMsgId { .. };
        let ok_m = decode_gossip_msg_id_cursor(body, idx, mid);
        let r_u64, ok_r = ir::decode_postcard_uvarint_cursor(body, idx);
        guard ok_m && ok_r && r_u64 <= 65535 else { return false; }
        if out.ihaves.len < GOSSIP_MAX_IHAVE_ITEMS {
            let _ = out.ihaves.try_push(GossipIHaveItem { id: mid, round: r_u64 as u16 });
        }
    }
    committed = true;
    return true;
}

// Decodes `plumtree::Message` body fields at `idx` (excluding outer variant tag).
//
// Example:
//   decode_plumtree_body_cursor(body, idx, frame) -> true
fn decode_plumtree_body_cursor(body: const u8[:], idx: i64&, out: GossipFrame&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let pt_tag, ok_t = decode_postcard_enum_tag_cursor(body, idx);
    guard ok_t else { return false; }
    if pt_tag == GOSSIP_PT_GOSSIP {
        guard decode_plumtree_gossip_cursor(body, idx, out) else { return false; }
        committed = true;
        return true;
    }
    if pt_tag == GOSSIP_PT_PRUNE {
        out.kind = GossipFrameKind.Prune;
        committed = true;
        return true;
    }
    if pt_tag == GOSSIP_PT_GRAFT {
        out.kind = GossipFrameKind.Graft;
        guard idx >= 0 && idx < body.len && body[idx] <= 1 else { return false; }
        out.has_msg_id = body[idx] == 1;
        idx += 1;
        if out.has_msg_id {
            guard decode_gossip_msg_id_cursor(body, idx, out.msg_id) else { return false; }
        }
        let r_u64, ok_r = ir::decode_postcard_uvarint_cursor(body, idx);
        guard ok_r && r_u64 <= 65535 else { return false; }
        out.round = r_u64 as u16;
        committed = true;
        return true;
    }
    guard pt_tag == GOSSIP_PT_IHAVE && decode_plumtree_ihave_cursor(body, idx, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes a complete `postcard(topic::Message<PublicKey>)` frame body into `out`.
//
// Example:
//   decode_gossip_frame_body(wire[4..], topic, frame) -> true
fn decode_gossip_frame_body(
    body:  const u8[:],
    topic: const u8[32]&,
    out:   GossipFrame&,
) -> bool {
    out = GossipFrame { topic: topic, .. };
    var committed = false;
    defer if !committed { out = GossipFrame { .. }; };

    var idx: i64 = 0;
    let outer, ok_o = decode_postcard_enum_tag_cursor(body, idx);
    guard ok_o else { return false; }
    if outer == GOSSIP_OUTER_SWARM {
        guard decode_hyparview_body_cursor(body, idx, out) && idx == body.len else { return false; }
        committed = true;
        return true;
    }
    guard outer == GOSSIP_OUTER_GOSSIP else { return false; }
    guard decode_plumtree_body_cursor(body, idx, out) && idx == body.len else { return false; }
    committed = true;
    return true;
}

// Decodes one length-prefixed frame at `wire[idx..]` using `topic` and advances `idx`.
//
// Example:
//   decode_gossip_frame_cursor(wire, idx, topic, frame) -> true
fn decode_gossip_frame_cursor(
    wire:         const u8[:],
    idx:          i64&,
    topic:        const u8[32]&,
    out:          GossipFrame&,
    max_msg_size: i64 = GOSSIP_DEFAULT_MAX_MSG_SIZE,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out = GossipFrame { .. };
    };

    guard saved_idx >= 0 && saved_idx <= wire.len else { return false; }
    let rest = wire[saved_idx..];
    let blen, ok_len = peek_gossip_body_len(rest, max_msg_size);
    guard ok_len && rest.len >= 4 && blen <= rest.len - 4 else { return false; }
    guard decode_gossip_frame_body(rest[4..4 + blen], topic, out) else { return false; }

    idx = saved_idx + 4 + blen;
    committed = true;
    return true;
}

// Decodes an exact single length-prefixed wire packet under `topic` into a `GossipFrame`.
//
// Example:
//   decode_gossip_frame(wire, topic) -> GossipFrame { .. }, true
fn decode_gossip_frame(
    wire:         const u8[:],
    topic:        const u8[32]&,
    max_msg_size: i64 = GOSSIP_DEFAULT_MAX_MSG_SIZE,
) -> GossipFrame, bool {
    var idx: i64 = 0;
    var frame = GossipFrame { .. };
    guard decode_gossip_frame_cursor(wire, idx, topic, frame, max_msg_size) && idx == wire.len else {
        return GossipFrame { .. }, false;
    }
    return frame, true;
}
