// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Binary framed agent RPC protocol over `iroh_protocol::Router` (`/iroh-agent/1`).
namespace iroh_protocol;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import base.endpoint_id;
import endpoint.endpoint;
import blobs.ticket;
import .router;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;
namespace iblob = iroh_blobs;

// Protocol ALPN and Router handler registration constants (`iroh-agent/1`).
const AGENT_RPC_ALPN:        const u8[:] = "/iroh-agent/1";
const IROH_AGENT_HANDLER_ID: u32         = 5;

// Wire framing magic, version, and bounded ingress limits (`iroh-agent/1`).
const AGENT_RPC_WIRE_MAGIC:     u8  = 0x41; // 'A' binary RPC frame magic
const AGENT_RPC_WIRE_VER:       u8  = 1;    // Wire protocol version 1
const AGENT_RPC_MAX_METHOD:     i64 = 96;
const AGENT_RPC_MAX_CAP_TOKEN:  i64 = 512;
const AGENT_RPC_MAX_PAYLOAD:    i64 = 16384;
const AGENT_RPC_MAX_INFLIGHT:   i64 = 32;
const AGENT_RPC_MAX_TICKET_STR: i64 = 512;
// Fixed header fields inside a framed body:
// magic(1)+ver(1)+kind(1)+req_id(8)+seq(4)+is_final(1)+meth_len(2)+cap_len(2)+pay_len(4)+has_tkt(1)
const AGENT_RPC_MIN_BODY_LEN: i64 = 25;
// Max body: 25 + 96 + 512 + 16384 + 2 + 512 = 17531 bytes.
const AGENT_RPC_MAX_BODY_LEN:   i64 = 17531;
const AGENT_RPC_MAX_FRAME_WIRE: i64 = 4 + AGENT_RPC_MAX_BODY_LEN;
const AGENT_RPC_MAX_STREAM_RX:  i64 = AGENT_RPC_MAX_FRAME_WIRE * 2;
const AGENT_RPC_MAX_SEQ:        u32 = 0xFFFFFFFF;

// Wire frame kind tags (`iroh-agent/1` §2.1).
const AGENT_FRAME_TAG_INVOKE_REQ:   u8 = 1;
const AGENT_FRAME_TAG_STREAM_CHUNK: u8 = 2;
const AGENT_FRAME_TAG_INVOKE_RESP:  u8 = 3;
const AGENT_FRAME_TAG_CANCEL_REQ:   u8 = 4;
const AGENT_FRAME_TAG_ERROR_RESP:   u8 = 5;
const AGENT_FRAME_TAG_PING:         u8 = 6;
const AGENT_FRAME_TAG_PONG:         u8 = 7;

// Canonical RPC method names (`iroh-agent/1` §3).
const AGENT_METHOD_PING:                  const u8[:] = "agent.ping";
const AGENT_METHOD_TOOL_CALL:             const u8[:] = "agent.tool_call";
const AGENT_METHOD_LLM_STREAM:            const u8[:] = "llm.stream";
const AGENT_METHOD_BROWSER_NAVIGATE:      const u8[:] = "browser.navigate";
const AGENT_METHOD_BROWSER_A11Y_SNAPSHOT: const u8[:] = "browser.a11y_snapshot";
const AGENT_METHOD_BROWSER_ACT:           const u8[:] = "browser.act";
const AGENT_METHOD_BROWSER_SCREENSHOT:    const u8[:] = "browser.screenshot";

// Application QUIC close error codes (`iroh-agent/1` §4).
const AGENT_RPC_ERR_BAD_FRAME: u64 = 0x5001;
const AGENT_RPC_ERR_OVERFLOW:  u64 = 0x5002;

// Frame kinds exchanged over a bidirectional `/iroh-agent/1` QUIC stream.
enum AgentFrameKind {
    InvokeReq,
    StreamChunk,
    InvokeResp,
    CancelReq,
    ErrorResp,
    Ping,
    Pong,
}

// Length-prefixed agent RPC frame carrying method, token, payload, and optional `BlobTicket`.
struct AgentFrame {
    kind:       AgentFrameKind    = AgentFrameKind.InvokeReq,
    req_id:     u64               = 0,
    seq:        u32               = 0,
    is_final:   bool              = false,
    method:     u8[..96]          = [],
    cap_token:  u8[..512]         = [],
    payload:    u8[..16384]       = [],
    has_ticket: bool              = false,
    ticket:     iblob::BlobTicket = iblob::BlobTicket { .. },
}

// Bounded inflight RPC request metadata tracked by `AgentRpcPeer`.
struct AgentInflightSlot {
    active:      bool     = false,
    is_outbound: bool     = false,
    conn_id:     u64      = 0,
    stream_id:   u64      = 0,
    req_id:      u64      = 0,
    next_rx_seq: u32      = 0,
    next_tx_seq: u32      = 0,
    cancelled:   bool     = false,
    method:      u8[..96] = [],
}

// Per-stream bounded ingress reassembly buffer for fragmented QUIC stream reads.
struct AgentStreamRxSlot {
    active:    bool = false,
    conn_id:   u64  = 0,
    stream_id: u64  = 0,
    fin_seen:  bool = false,
    rx_len:    i64  = 0,
}

// Stateful `/iroh-agent/1` session manager for both client invocations and server dispatch.
struct AgentRpcPeer {
    next_req_id:     u64                     = 1,
    inflight:        AgentInflightSlot[..32] = [],
    streams:         AgentStreamRxSlot[..32] = [],
    scratch_tx:      u8[..17535]             = [],
    rejected_frames: i64                     = 0,
    seq_errors:      i64                     = 0,
    rx_arena:        u8[>..]                 = [],
}

// Returns `true` when `method` matches one of the canonical `/iroh-agent/1` methods.
fn is_canonical_agent_method(method: const u8[:]) -> bool {
    return method == AGENT_METHOD_PING ||
        method == AGENT_METHOD_TOOL_CALL ||
        method == AGENT_METHOD_LLM_STREAM ||
        method == AGENT_METHOD_BROWSER_NAVIGATE ||
        method == AGENT_METHOD_BROWSER_A11Y_SNAPSHOT ||
        method == AGENT_METHOD_BROWSER_ACT ||
        method == AGENT_METHOD_BROWSER_SCREENSHOT;
}

fn agent_frame_kind_to_byte(kind: AgentFrameKind) -> u8 {
    return match kind {
        InvokeReq => AGENT_FRAME_TAG_INVOKE_REQ,
        StreamChunk => AGENT_FRAME_TAG_STREAM_CHUNK,
        InvokeResp => AGENT_FRAME_TAG_INVOKE_RESP,
        CancelReq => AGENT_FRAME_TAG_CANCEL_REQ,
        ErrorResp => AGENT_FRAME_TAG_ERROR_RESP,
        Ping => AGENT_FRAME_TAG_PING,
        Pong => AGENT_FRAME_TAG_PONG,
    };
}

// Parses a wire kind tag into `AgentFrameKind`, rejecting unknown tags.
//
// Example:
//   agent_frame_kind_from_byte(1) -> AgentFrameKind.InvokeReq, true
fn agent_frame_kind_from_byte(tag: u8) -> AgentFrameKind, bool {
    if tag == AGENT_FRAME_TAG_INVOKE_REQ { return AgentFrameKind.InvokeReq, true; }
    if tag == AGENT_FRAME_TAG_STREAM_CHUNK { return AgentFrameKind.StreamChunk, true; }
    if tag == AGENT_FRAME_TAG_INVOKE_RESP { return AgentFrameKind.InvokeResp, true; }
    if tag == AGENT_FRAME_TAG_CANCEL_REQ { return AgentFrameKind.CancelReq, true; }
    if tag == AGENT_FRAME_TAG_ERROR_RESP { return AgentFrameKind.ErrorResp, true; }
    if tag == AGENT_FRAME_TAG_PING { return AgentFrameKind.Ping, true; }
    if tag == AGENT_FRAME_TAG_PONG { return AgentFrameKind.Pong, true; }
    return AgentFrameKind.InvokeReq, false;
}

fn put_u64_be(b: core::ByteBuilder&, v: u64) {
    core::put_u32(b, ((v >> 32) & 0xFFFFFFFF) as u32);
    core::put_u32(b, (v & 0xFFFFFFFF) as u32);
}

// Reads a big-endian `u64` from `cur`, returning `false` on EOF.
//
// Example:
//   read_u64_be(cur) -> 42, true
fn read_u64_be(cur: core::ByteCursor&) -> u64, bool {
    let hi, ok_hi = core::read_u32(cur);
    guard ok_hi else { return 0, false; }
    let lo, ok_lo = core::read_u32(cur);
    guard ok_lo else { return 0, false; }
    return ((hi as u64) << 32) | lo, true;
}

// Reads `len` bytes from `cur` after enforcing `0 <= len <= max_len`.
//
// Example:
//   read_bounded_slice(cur, 4, 96) -> "ping", true
fn read_bounded_slice(
    cur:     core::ByteCursor&,
    len:     i64,
    max_len: i64,
) -> const u8[:], bool {
    guard len >= 0 && len <= max_len else { return "", false; }
    return core::read_bytes(cur, len);
}

fn prepare_encode_frame_ticket(frame: const AgentFrame&, ticket_buf: u8[..512]&) -> bool {
    guard frame.method.len <= AGENT_RPC_MAX_METHOD else { return false; }
    if frame.kind == AgentFrameKind.InvokeReq {
        guard frame.method.len > 0 else { return false; }
    }
    guard frame.cap_token.len <= AGENT_RPC_MAX_CAP_TOKEN else { return false; }
    guard frame.payload.len <= AGENT_RPC_MAX_PAYLOAD else { return false; }
    if frame.has_ticket {
        guard iblob::format_blob_ticket(frame.ticket, ticket_buf) else { return false; }
        guard ticket_buf.len > 0 && ticket_buf.len <= AGENT_RPC_MAX_TICKET_STR else {
            return false;
        }
    }
    return true;
}

// Encodes `frame` as `[u32 BE body_len][body]` into `out`, rolling back `out` on failure.
fn encode_agent_frame<B>(frame: const AgentFrame&, out: B&) -> bool {
    var ticket_buf: u8[..512] = [];
    guard prepare_encode_frame_ticket(frame, ticket_buf) else { return false; }

    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var b = core::builder_init();
    core::put_u8(b, AGENT_RPC_WIRE_MAGIC);
    core::put_u8(b, AGENT_RPC_WIRE_VER);
    core::put_u8(b, agent_frame_kind_to_byte(frame.kind));
    put_u64_be(b, frame.req_id);
    core::put_u32(b, frame.seq);
    core::put_u8(b, if frame.is_final { 1 } else { 0 });
    core::put_u16(b, frame.method.len as u16);
    core::put_bytes(b, frame.method[..]);
    core::put_u16(b, frame.cap_token.len as u16);
    core::put_bytes(b, frame.cap_token[..]);
    core::put_u32(b, frame.payload.len as u32);
    core::put_bytes(b, frame.payload[..]);
    if frame.has_ticket {
        core::put_u8(b, 1);
        core::put_u16(b, ticket_buf.len as u16);
        core::put_bytes(b, ticket_buf[..]);
    } else {
        core::put_u8(b, 0);
    }

    guard b.buf.len >= AGENT_RPC_MIN_BODY_LEN && b.buf.len <= AGENT_RPC_MAX_BODY_LEN else {
        return false;
    }
    var len_hdr: u8[4] = [0; 4];
    core::write_be_u32_at(len_hdr[..], 0, b.buf.len as u32);
    guard out.try_append(len_hdr[..]) && out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Decodes fixed header fields from `body[idx..]` into `out`, rolling back `idx` on error.
//
// Example:
//   decode_agent_frame_header(body, idx, frame) -> true
fn decode_agent_frame_header(body: const u8[:], idx: i64&, out: AgentFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard idx >= 0 && idx <= body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let magic, ok_m = core::read_u8(cur);
    let ver, ok_v = core::read_u8(cur);
    let kind_tag, ok_kt = core::read_u8(cur);
    guard ok_m && ok_v && ok_kt else { return false; }
    guard magic == AGENT_RPC_WIRE_MAGIC && ver == AGENT_RPC_WIRE_VER else { return false; }

    let kind, ok_k = agent_frame_kind_from_byte(kind_tag);
    guard ok_k else { return false; }

    let req_id, ok_req = read_u64_be(cur);
    let seq, ok_seq = core::read_u32(cur);
    let fin_b, ok_fin = core::read_u8(cur);
    guard ok_req && ok_seq && ok_fin && fin_b <= 1 else { return false; }

    out.kind = kind;
    out.req_id = req_id;
    out.seq = seq;
    out.is_final = fin_b == 1;
    idx += body[saved_idx..].len - core::cursor_len(cur);
    committed = true;
    return true;
}

// Decodes optional trailing `BlobTicket` attachment from `body[idx..]` into `out`.
//
// Example:
//   decode_agent_frame_ticket(body, idx, frame) -> true
fn decode_agent_frame_ticket(body: const u8[:], idx: i64&, out: AgentFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard idx >= 0 && idx <= body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let has_t_b, ok_ht = core::read_u8(cur);
    guard ok_ht && has_t_b <= 1 else { return false; }
    if has_t_b == 0 {
        guard core::cursor_len(cur) == 0 else { return false; }
        out.has_ticket = false;
        out.ticket = iblob::BlobTicket { .. };
        idx = body.len;
        committed = true;
        return true;
    }
    let t_len, ok_tl = core::read_u16(cur);
    guard ok_tl else { return false; }
    let t_slice, ok_ts = read_bounded_slice(cur, t_len, AGENT_RPC_MAX_TICKET_STR);
    guard ok_ts && t_slice.len > 0 && core::cursor_len(cur) == 0 else { return false; }

    let tkt, ok_tkt = iblob::parse_blob_ticket(t_slice);
    guard ok_tkt else { return false; }
    out.has_ticket = true;
    out.ticket = tkt;
    idx = body.len;
    committed = true;
    return true;
}

// Decodes variable-length method, token, payload, and ticket fields from `body[idx..]`.
//
// Example:
//   decode_agent_frame_fields(body, idx, frame) -> true
fn decode_agent_frame_fields(body: const u8[:], idx: i64&, out: AgentFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };

    guard idx >= 0 && idx <= body.len else { return false; }
    var cur = core::cursor_from(body[idx..]);
    let m_len, ok_ml = core::read_u16(cur);
    guard ok_ml else { return false; }
    let m_slice, ok_ms = read_bounded_slice(cur, m_len, AGENT_RPC_MAX_METHOD);
    guard ok_ms else { return false; }
    if out.kind == AgentFrameKind.InvokeReq {
        guard m_slice.len > 0 else { return false; }
    }

    let c_len, ok_cl = core::read_u16(cur);
    guard ok_cl else { return false; }
    let c_slice, ok_cs = read_bounded_slice(cur, c_len, AGENT_RPC_MAX_CAP_TOKEN);
    guard ok_cs else { return false; }

    let p_len, ok_pl = core::read_u32(cur);
    guard ok_pl else { return false; }
    let p_slice, ok_ps = read_bounded_slice(cur, p_len, AGENT_RPC_MAX_PAYLOAD);
    guard ok_ps else { return false; }

    guard out.method.try_set(m_slice) else { return false; }
    guard out.cap_token.try_set(c_slice) else { return false; }
    guard out.payload.try_set(p_slice) else { return false; }
    idx += body[saved_idx..].len - core::cursor_len(cur);
    guard decode_agent_frame_ticket(body, idx, out) else { return false; }
    committed = true;
    return true;
}

// Decodes a complete framed RPC body slice into `out`, resetting `out` on failure.
//
// Example:
//   decode_agent_frame_body(wire[4..], frame) -> true
fn decode_agent_frame_body(body: const u8[:], out: AgentFrame&) -> bool {
    out = AgentFrame { .. };
    var committed = false;
    defer if !committed { out = AgentFrame { .. }; };

    guard body.len >= AGENT_RPC_MIN_BODY_LEN && body.len <= AGENT_RPC_MAX_BODY_LEN else {
        return false;
    }
    var idx: i64 = 0;
    guard decode_agent_frame_header(body, idx, out) else { return false; }
    guard decode_agent_frame_fields(body, idx, out) else { return false; }
    guard idx == body.len else { return false; }
    committed = true;
    return true;
}

// Decodes one length-prefixed frame at `wire[idx..]` and advances `idx`, rolling back on error.
//
// Example:
//   decode_agent_frame_cursor(wire, idx, frame) -> true
fn decode_agent_frame_cursor(wire: const u8[:], idx: i64&, out: AgentFrame&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out = AgentFrame { .. };
    };

    guard idx >= 0 && idx <= wire.len && wire.len - idx >= 4 else { return false; }
    var len_cur = core::cursor_from(wire[idx..idx + 4]);
    let blen_u32, ok_len = core::read_u32(len_cur);
    let blen = blen_u32 as i64;
    guard ok_len && blen >= AGENT_RPC_MIN_BODY_LEN && blen <= AGENT_RPC_MAX_BODY_LEN else {
        return false;
    }
    guard wire.len - idx - 4 >= blen else { return false; }
    guard decode_agent_frame_body(wire[idx + 4..idx + 4 + blen], out) else { return false; }

    idx += 4 + blen;
    committed = true;
    return true;
}

// Decodes an exact single framed wire packet into an `AgentFrame`.
//
// Example:
//   decode_agent_frame(wire) -> AgentFrame { .. }, true
fn decode_agent_frame(wire: const u8[:]) -> AgentFrame, bool {
    var idx: i64 = 0;
    var frame = AgentFrame { .. };
    guard decode_agent_frame_cursor(wire, idx, frame) && idx == wire.len else {
        return AgentFrame { .. }, false;
    }
    return frame, true;
}

fn find_inflight_slot(peer: const AgentRpcPeer&, conn_id: u64, req_id: u64) -> i64 {
    for i in peer.inflight.len {
        let s = peer.inflight[i];
        if s.active && s.conn_id == conn_id && s.req_id == req_id {
            return i;
        }
    }
    return -1;
}

fn alloc_inflight_slot(peer: AgentRpcPeer&) -> i64 {
    for i in peer.inflight.len {
        if !peer.inflight[i].active {
            return i;
        }
    }
    guard peer.inflight.len < AGENT_RPC_MAX_INFLIGHT else { return -1; }
    guard peer.inflight.try_push(AgentInflightSlot { .. }) else { return -1; }
    return peer.inflight.len - 1;
}

fn find_stream_rx_slot(peer: const AgentRpcPeer&, conn_id: u64, stream_id: u64) -> i64 {
    for i in peer.streams.len {
        let s = peer.streams[i];
        if s.active && s.conn_id == conn_id && s.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn get_or_alloc_stream_rx_slot(peer: AgentRpcPeer&, conn_id: u64, stream_id: u64) -> i64 {
    let existing = find_stream_rx_slot(peer, conn_id, stream_id);
    if existing >= 0 { return existing; }

    var free_idx: i64 = -1;
    for i in peer.streams.len {
        if !peer.streams[i].active {
            free_idx = i;
            break;
        }
    }
    if free_idx >= 0 {
        peer.streams[free_idx] = AgentStreamRxSlot {
            active:    true,
            conn_id:   conn_id,
            stream_id: stream_id,
            fin_seen:  false,
            rx_len:    0,
        };
        return free_idx;
    }
    guard peer.streams.len < AGENT_RPC_MAX_INFLIGHT else { return -1; }
    guard peer.streams.try_push(AgentStreamRxSlot {
        active:    true,
        conn_id:   conn_id,
        stream_id: stream_id,
        ..
    }) else {
        return -1;
    }
    let sidx = peer.streams.len - 1;
    let needed = (sidx + 1) * AGENT_RPC_MAX_STREAM_RX;
    if peer.rx_arena.len < needed {
        peer.rx_arena.resize(needed, 0);
    }
    return sidx;
}

fn scrub_and_clear_rx_slot(peer: AgentRpcPeer&, sidx: i64) {
    let base = sidx * AGENT_RPC_MAX_STREAM_RX;
    let rlen = peer.streams[sidx].rx_len;
    if rlen > 0 && base + rlen <= peer.rx_arena.len {
        core::secure_zeroize_slice(peer.rx_arena[base..base + rlen]);
    }
    peer.streams[sidx] = AgentStreamRxSlot { .. };
}

// Releases stream RX buffers and inflight slots bound to `(conn_id, stream_id)`.
fn peer_cleanup_stream(peer: AgentRpcPeer&, conn_id: u64, stream_id: u64) {
    for i in peer.streams.len {
        if peer.streams[i].active &&
            peer.streams[i].conn_id == conn_id &&
            peer.streams[i].stream_id == stream_id {
            scrub_and_clear_rx_slot(peer, i);
        }
    }
    for j in peer.inflight.len {
        if peer.inflight[j].active &&
            peer.inflight[j].conn_id == conn_id &&
            peer.inflight[j].stream_id == stream_id {
            peer.inflight[j] = AgentInflightSlot { .. };
        }
    }
}

// Releases all stream RX buffers and inflight slots belonging to `conn_id`.
fn peer_cleanup_conn(peer: AgentRpcPeer&, conn_id: u64) {
    for i in peer.streams.len {
        if peer.streams[i].active && peer.streams[i].conn_id == conn_id {
            scrub_and_clear_rx_slot(peer, i);
        }
    }
    for j in peer.inflight.len {
        if peer.inflight[j].active && peer.inflight[j].conn_id == conn_id {
            peer.inflight[j] = AgentInflightSlot { .. };
        }
    }
}

fn consume_stream_rx_prefix(peer: AgentRpcPeer&, sidx: i64, consumed: i64) {
    let base = sidx * AGENT_RPC_MAX_STREAM_RX;
    let rlen = peer.streams[sidx].rx_len;
    guard consumed > 0 && consumed <= rlen else { return; }
    let rem = rlen - consumed;
    for i in rem {
        peer.rx_arena[base + i] = peer.rx_arena[base + consumed + i];
    }
    peer.streams[sidx].rx_len = rem;
}

// Reads the 4-byte frame body length prefix without advancing `buf`.
//
// Example:
//   peek_frame_body_len(buf) -> 32, true
fn peek_frame_body_len(buf: const u8[:]) -> i64, bool {
    guard buf.len >= 4 else { return 0, false; }
    var cur = core::cursor_from(buf[..4]);
    let blen_u32, ok = core::read_u32(cur);
    guard ok else { return 0, false; }
    let blen = blen_u32 as i64;
    guard blen >= AGENT_RPC_MIN_BODY_LEN && blen <= AGENT_RPC_MAX_BODY_LEN else {
        return 0, false;
    }
    return blen, true;
}

fn apply_rx_invoke_req(
    peer:      AgentRpcPeer&,
    conn_id:   u64,
    stream_id: u64,
    frame:     const AgentFrame&,
) -> bool {
    guard frame.req_id != 0 && frame.seq == 0 && frame.method.len > 0 else {
        peer.rejected_frames += 1;
        return false;
    }
    guard find_inflight_slot(peer, conn_id, frame.req_id) < 0 else {
        peer.rejected_frames += 1;
        return false;
    }
    let idx = alloc_inflight_slot(peer);
    guard idx >= 0 else {
        peer.rejected_frames += 1;
        return false;
    }
    peer.inflight[idx] = AgentInflightSlot {
        active:      true,
        is_outbound: false,
        conn_id:     conn_id,
        stream_id:   stream_id,
        req_id:      frame.req_id,
        next_rx_seq: 1,
        next_tx_seq: 0,
        cancelled:   false,
        ..
    };
    guard peer.inflight[idx].method.try_set(frame.method[..]) else {
        peer.inflight[idx] = AgentInflightSlot { .. };
        return false;
    }
    return true;
}

fn apply_rx_cancel_req(peer: AgentRpcPeer&, conn_id: u64, frame: const AgentFrame&) -> bool {
    let idx = find_inflight_slot(peer, conn_id, frame.req_id);
    guard idx >= 0 && !peer.inflight[idx].is_outbound else {
        peer.rejected_frames += 1;
        return false;
    }
    if frame.seq != peer.inflight[idx].next_rx_seq {
        peer.seq_errors += 1;
        return false;
    }
    guard peer.inflight[idx].next_rx_seq < AGENT_RPC_MAX_SEQ else { return false; }
    peer.inflight[idx].next_rx_seq += 1;
    peer.inflight[idx].cancelled = true;
    return true;
}

fn apply_rx_server_reply(
    peer:      AgentRpcPeer&,
    conn_id:   u64,
    stream_id: u64,
    frame:     const AgentFrame&,
) -> bool {
    let idx = find_inflight_slot(peer, conn_id, frame.req_id);
    guard idx >= 0 &&
        peer.inflight[idx].is_outbound &&
        peer.inflight[idx].stream_id == stream_id else {
        peer.rejected_frames += 1;
        return false;
    }
    if frame.seq != peer.inflight[idx].next_rx_seq {
        peer.seq_errors += 1;
        peer_cleanup_stream(peer, conn_id, stream_id);
        return false;
    }
    if frame.kind == AgentFrameKind.InvokeResp || frame.kind == AgentFrameKind.ErrorResp {
        if !frame.is_final {
            peer.rejected_frames += 1;
            peer_cleanup_stream(peer, conn_id, stream_id);
            return false;
        }
    }
    guard peer.inflight[idx].next_rx_seq < AGENT_RPC_MAX_SEQ else { return false; }
    peer.inflight[idx].next_rx_seq += 1;
    if frame.is_final {
        peer.inflight[idx] = AgentInflightSlot { .. };
    }
    return true;
}

fn validate_and_apply_rx_frame(
    peer:      AgentRpcPeer&,
    conn_id:   u64,
    stream_id: u64,
    frame:     const AgentFrame&,
) -> bool {
    return match frame.kind {
        Ping => true,
        Pong => true,
        InvokeReq => apply_rx_invoke_req(peer, conn_id, stream_id, frame),
        CancelReq => apply_rx_cancel_req(peer, conn_id, frame),
        StreamChunk => apply_rx_server_reply(peer, conn_id, stream_id, frame),
        InvokeResp => apply_rx_server_reply(peer, conn_id, stream_id, frame),
        ErrorResp => apply_rx_server_reply(peer, conn_id, stream_id, frame),
    };
}

fn peer_feed_rx_chunk(
    peer:      AgentRpcPeer&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> bool {
    if data.len == 0 && !fin { return true; }
    let sidx = get_or_alloc_stream_rx_slot(peer, conn_id, stream_id);
    if sidx < 0 {
        peer.rejected_frames += 1;
        return false;
    }
    let rlen = peer.streams[sidx].rx_len;
    if rlen + data.len > AGENT_RPC_MAX_STREAM_RX {
        reject_stream_slot(peer, conn_id, stream_id);
        return false;
    }
    let base = sidx * AGENT_RPC_MAX_STREAM_RX;
    for i in data.len {
        peer.rx_arena[base + rlen + i] = data[i];
    }
    peer.streams[sidx].rx_len = rlen + data.len;
    if fin { peer.streams[sidx].fin_seen = true; }
    if peer.streams[sidx].rx_len >= 4 {
        let end = base + peer.streams[sidx].rx_len;
        let _, ok_len = peek_frame_body_len(peer.rx_arena[base..end]);
        if !ok_len {
            reject_stream_slot(peer, conn_id, stream_id);
            return false;
        }
    }
    return true;
}

fn copy_arena_tail_to_slot(
    peer:    AgentRpcPeer&,
    sidx:    i64,
    old_len: i64,
    n:       i64,
    fin:     bool,
) -> bool {
    let conn_id = peer.streams[sidx].conn_id;
    let stream_id = peer.streams[sidx].stream_id;
    let rlen = peer.streams[sidx].rx_len;
    if rlen + n > AGENT_RPC_MAX_STREAM_RX {
        if peer.rx_arena.len > old_len {
            core::secure_zeroize_slice(peer.rx_arena[old_len..]);
            peer.rx_arena.resize(old_len);
        }
        reject_stream_slot(peer, conn_id, stream_id);
        return false;
    }
    let base = sidx * AGENT_RPC_MAX_STREAM_RX;
    for i in n {
        peer.rx_arena[base + rlen + i] = peer.rx_arena[old_len + i];
    }
    if peer.rx_arena.len > old_len {
        core::secure_zeroize_slice(peer.rx_arena[old_len..]);
        peer.rx_arena.resize(old_len);
    }
    peer.streams[sidx].rx_len = rlen + n;
    if fin { peer.streams[sidx].fin_seen = true; }
    if peer.streams[sidx].rx_len >= 4 {
        let end = base + peer.streams[sidx].rx_len;
        let _, ok_len = peek_frame_body_len(peer.rx_arena[base..end]);
        if !ok_len {
            reject_stream_slot(peer, conn_id, stream_id);
            return false;
        }
    }
    return true;
}

fn peer_ingest_stream_rx(
    peer:      AgentRpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
) -> bool {
    let had_slot = find_stream_rx_slot(peer, conn_id, stream_id) >= 0;
    let sidx = get_or_alloc_stream_rx_slot(peer, conn_id, stream_id);
    if sidx < 0 {
        peer.rejected_frames += 1;
        return false;
    }
    let old_len = peer.rx_arena.len;
    var fin = false;
    let n = ie::endpoint_stream_read(ep, conn_id, stream_id, peer.rx_arena, fin);
    if n < 0 {
        if peer.rx_arena.len > old_len {
            core::secure_zeroize_slice(peer.rx_arena[old_len..]);
            peer.rx_arena.resize(old_len);
        }
        if !had_slot { scrub_and_clear_rx_slot(peer, sidx); }
        return false;
    }
    if n == 0 && !fin {
        if !had_slot { scrub_and_clear_rx_slot(peer, sidx); }
        return true;
    }
    return copy_arena_tail_to_slot(peer, sidx, old_len, n, fin);
}

fn reject_stream_slot(peer: AgentRpcPeer&, conn_id: u64, stream_id: u64) {
    peer.rejected_frames += 1;
    peer_cleanup_stream(peer, conn_id, stream_id);
}

fn check_stream_frame_ready(peer: AgentRpcPeer&, sidx: i64) -> bool {
    let conn_id = peer.streams[sidx].conn_id;
    let stream_id = peer.streams[sidx].stream_id;
    let rx_len = peer.streams[sidx].rx_len;
    let fin = peer.streams[sidx].fin_seen;
    let base = sidx * AGENT_RPC_MAX_STREAM_RX;
    if rx_len < 4 {
        if fin && rx_len > 0 { reject_stream_slot(peer, conn_id, stream_id); }
        if fin && rx_len == 0 { scrub_and_clear_rx_slot(peer, sidx); }
        return false;
    }
    let blen, ok_blen = peek_frame_body_len(peer.rx_arena[base..base + rx_len]);
    if !ok_blen {
        reject_stream_slot(peer, conn_id, stream_id);
        return false;
    }
    if rx_len < 4 + blen {
        if fin { reject_stream_slot(peer, conn_id, stream_id); }
        return false;
    }
    return true;
}

fn try_pop_stream_frame(peer: AgentRpcPeer&, sidx: i64, out_frame: AgentFrame&) -> bool {
    guard sidx >= 0 && peer.streams[sidx].active else { return false; }
    guard check_stream_frame_ready(peer, sidx) else { return false; }

    let conn_id = peer.streams[sidx].conn_id;
    let stream_id = peer.streams[sidx].stream_id;
    let base = sidx * AGENT_RPC_MAX_STREAM_RX;
    let end = base + peer.streams[sidx].rx_len;
    var idx: i64 = 0;
    let ok_dec = decode_agent_frame_cursor(peer.rx_arena[base..end], idx, out_frame);
    if !ok_dec {
        reject_stream_slot(peer, conn_id, stream_id);
        out_frame = AgentFrame { .. };
        return false;
    }
    consume_stream_rx_prefix(peer, sidx, idx);
    if peer.streams[sidx].rx_len == 0 && peer.streams[sidx].fin_seen {
        scrub_and_clear_rx_slot(peer, sidx);
    }
    guard validate_and_apply_rx_frame(peer, conn_id, stream_id, out_frame) else {
        out_frame = AgentFrame { .. };
        return false;
    }
    return true;
}

// Processes one endpoint event for `peer` and decodes the next valid frame into `out_frame`.
fn server_poll_frame(
    peer:      AgentRpcPeer&,
    ep:        ie::Endpoint&,
    ev:        const ie::IrohEndpointEvent&,
    out_frame: AgentFrame&,
) -> bool {
    out_frame = AgentFrame { .. };
    if ev.kind == ie::IrohEndpointEventKind.StreamReset {
        peer_cleanup_stream(peer, ev.conn_id, ev.stream_id);
        return false;
    }
    if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        peer_cleanup_conn(peer, ev.conn_id);
        return false;
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
        guard peer_ingest_stream_rx(peer, ep, ev.conn_id, ev.stream_id) else {
            return false;
        }
    }
    let sidx = find_stream_rx_slot(peer, ev.conn_id, ev.stream_id);
    if sidx >= 0 {
        return try_pop_stream_frame(peer, sidx, out_frame);
    }
    return false;
}

// Drains any already-buffered coalesced frame across active stream slots.
fn peer_drain_frame(
    peer:          AgentRpcPeer&,
    out_conn_id:   u64&,
    out_stream_id: u64&,
    out_frame:     AgentFrame&,
) -> bool {
    out_conn_id = 0;
    out_stream_id = 0;
    out_frame = AgentFrame { .. };
    for i in peer.streams.len {
        if peer.streams[i].active && peer.streams[i].rx_len >= 4 {
            let cid = peer.streams[i].conn_id;
            let sid = peer.streams[i].stream_id;
            if try_pop_stream_frame(peer, i, out_frame) {
                out_conn_id = cid;
                out_stream_id = sid;
                return true;
            }
        }
    }
    return false;
}

fn write_frame_to_stream(
    peer:      AgentRpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    frame:     const AgentFrame&,
    fin:       bool,
) -> bool {
    peer.scratch_tx.clear();
    guard encode_agent_frame(frame, peer.scratch_tx) else { return false; }
    let expected_len = peer.scratch_tx.len;
    let written, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, peer.scratch_tx[..], fin);
    core::secure_zeroize_slice(peer.scratch_tx[..]);
    peer.scratch_tx.clear();
    return ok_w && written == expected_len;
}

// Opens a bidirectional stream on `conn_id`, transmits an `InvokeReq`, and tracks it inflight.
fn client_invoke(
    peer:       AgentRpcPeer&,
    ep:         ie::Endpoint&,
    conn_id:    u64,
    method:     const u8[:],
    cap_token:  const u8[:],
    payload:    const u8[:],
    has_ticket: bool,
    ticket:     const iblob::BlobTicket&,
) -> u64, u64, bool {
    guard method.len > 0 && method.len <= AGENT_RPC_MAX_METHOD else { return 0, 0, false; }
    guard cap_token.len <= AGENT_RPC_MAX_CAP_TOKEN && payload.len <= AGENT_RPC_MAX_PAYLOAD else {
        return 0, 0, false;
    }
    if has_ticket {
        var tkt_chk: u8[..512] = [];
        guard iblob::format_blob_ticket(ticket, tkt_chk) else { return 0, 0, false; }
    }
    let sidx = alloc_inflight_slot(peer);
    guard sidx >= 0 else { return 0, 0, false; }

    let req_id = peer.next_req_id;
    var frame = AgentFrame {
        kind:       AgentFrameKind.InvokeReq,
        req_id:     req_id,
        seq:        0,
        is_final:   false,
        has_ticket: has_ticket,
        ticket:     ticket,
        ..
    };
    guard frame.method.try_set(method) &&
        frame.cap_token.try_set(cap_token) &&
        frame.payload.try_set(payload) else {
        return 0, 0, false;
    }

    let stream_id, ok_s = ie::endpoint_open_bidi_stream(ep, conn_id);
    guard ok_s else { return 0, 0, false; }
    guard write_frame_to_stream(peer, ep, conn_id, stream_id, frame, false) else {
        return 0, 0, false;
    }

    peer.next_req_id += 1;
    peer.inflight[sidx] = AgentInflightSlot {
        active:      true,
        is_outbound: true,
        conn_id:     conn_id,
        stream_id:   stream_id,
        req_id:      req_id,
        next_rx_seq: 0,
        next_tx_seq: 1,
        cancelled:   false,
        method:      frame.method,
    };
    return req_id, stream_id, true;
}

fn send_inbound_slot_frame(
    peer:    AgentRpcPeer&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    req_id:  u64,
    frame:   AgentFrame&,
) -> bool {
    let idx = find_inflight_slot(peer, conn_id, req_id);
    guard idx >= 0 && !peer.inflight[idx].is_outbound else { return false; }
    if frame.kind == AgentFrameKind.StreamChunk && peer.inflight[idx].cancelled {
        return false;
    }
    guard peer.inflight[idx].next_tx_seq < AGENT_RPC_MAX_SEQ else { return false; }

    frame.req_id = req_id;
    frame.seq = peer.inflight[idx].next_tx_seq;
    guard frame.method.try_set(peer.inflight[idx].method[..]) else { return false; }
    let sid = peer.inflight[idx].stream_id;
    guard write_frame_to_stream(peer, ep, conn_id, sid, frame, frame.is_final) else {
        return false;
    }
    peer.inflight[idx].next_tx_seq += 1;
    if frame.is_final {
        peer.inflight[idx] = AgentInflightSlot { .. };
    }
    return true;
}

// Sends one server `StreamChunk` frame on the stream bound to `(conn_id, req_id)`.
fn send_stream_chunk(
    peer:     AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    req_id:   u64,
    payload:  const u8[:],
    is_final: bool,
) -> bool {
    guard payload.len <= AGENT_RPC_MAX_PAYLOAD else { return false; }
    var frame = AgentFrame {
        kind:     AgentFrameKind.StreamChunk,
        is_final: is_final,
        ..
    };
    guard frame.payload.try_set(payload) else { return false; }
    return send_inbound_slot_frame(peer, ep, conn_id, req_id, frame);
}

// Sends a final `InvokeResp` frame (with optional `BlobTicket`) for `(conn_id, req_id)`.
fn send_resp(
    peer:       AgentRpcPeer&,
    ep:         ie::Endpoint&,
    conn_id:    u64,
    req_id:     u64,
    payload:    const u8[:],
    has_ticket: bool,
    ticket:     const iblob::BlobTicket&,
) -> bool {
    guard payload.len <= AGENT_RPC_MAX_PAYLOAD else { return false; }
    var frame = AgentFrame {
        kind:       AgentFrameKind.InvokeResp,
        is_final:   true,
        has_ticket: has_ticket,
        ticket:     ticket,
        ..
    };
    guard frame.payload.try_set(payload) else { return false; }
    return send_inbound_slot_frame(peer, ep, conn_id, req_id, frame);
}

// Sends a terminal `ErrorResp` frame for `(conn_id, req_id)`.
fn send_error_resp(
    peer:    AgentRpcPeer&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    req_id:  u64,
    err_msg: const u8[:],
) -> bool {
    guard err_msg.len <= AGENT_RPC_MAX_PAYLOAD else { return false; }
    var frame = AgentFrame {
        kind:     AgentFrameKind.ErrorResp,
        is_final: true,
        ..
    };
    guard frame.payload.try_set(err_msg) else { return false; }
    return send_inbound_slot_frame(peer, ep, conn_id, req_id, frame);
}

// Sends `CancelReq` on an active outbound request stream and marks it cancelled.
fn cancel_req(peer: AgentRpcPeer&, ep: ie::Endpoint&, conn_id: u64, req_id: u64) -> bool {
    let idx = find_inflight_slot(peer, conn_id, req_id);
    guard idx >= 0 &&
        peer.inflight[idx].is_outbound &&
        !peer.inflight[idx].cancelled else {
        return false;
    }
    guard peer.inflight[idx].next_tx_seq < AGENT_RPC_MAX_SEQ else { return false; }

    var frame = AgentFrame {
        kind:     AgentFrameKind.CancelReq,
        req_id:   req_id,
        seq:      peer.inflight[idx].next_tx_seq,
        is_final: true,
        ..
    };
    guard frame.method.try_set(peer.inflight[idx].method[..]) else { return false; }
    let sid = peer.inflight[idx].stream_id;
    guard write_frame_to_stream(peer, ep, conn_id, sid, frame, true) else { return false; }

    peer.inflight[idx].next_tx_seq += 1;
    peer.inflight[idx].cancelled = true;
    return true;
}

// Sends a lightweight `Ping` or `Pong` control frame on `(conn_id, stream_id)`.
fn send_ping_pong(
    peer:      AgentRpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    req_id:    u64,
    is_pong:   bool,
) -> bool {
    let kind = if is_pong { AgentFrameKind.Pong } else { AgentFrameKind.Ping };
    var frame = AgentFrame {
        kind:     kind,
        req_id:   req_id,
        seq:      0,
        is_final: is_pong,
        ..
    };
    return write_frame_to_stream(peer, ep, conn_id, stream_id, frame, is_pong);
}
