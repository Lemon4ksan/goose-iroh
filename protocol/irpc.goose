// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wire-compatible `irpc 1.0` (`n0-computer/irpc`) framing and streaming RPC over QUIC.
namespace iroh_protocol;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@main";
import base.endpoint_id;
import relay.handshake;
import endpoint.endpoint;
import .router;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;
namespace ir = iroh_relay;

// Protocol limits and constants matching `n0-computer/irpc` (`src/rpc.rs` v1.0.0).
const IRPC_MAX_MESSAGE_SIZE:  u64 = 16777216;
const IRPC_DEFAULT_MAX_FRAME: i64 = 16384;
const IRPC_MAX_STREAM_RX:     i64 = 32768;
const IRPC_MAX_STREAMS:       i64 = 32;
const IRPC_MAX_SKIP_ABORTED:  i64 = 64;
const IRPC_UVARINT_MAX_BYTES: i64 = 10;
const IRPC_HANDLER_ID:        u32 = 0x69727063;

// QUIC stream / connection application error codes (`irpc::rpc::ErrorCode::to_code`).
const IRPC_ERR_NONE:                      u64 = 0;
const IRPC_ERR_REQUEST_ABORTED:           u64 = 1;
const IRPC_ERR_REQUEST_MAX_SIZE_EXCEEDED: u64 = 2;
const IRPC_ERR_REQUEST_ENCODE_FAILED:     u64 = 3;
const IRPC_ERR_REQUEST_DECODE_FAILED:     u64 = 4;
const IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED: u64 = 5;
const IRPC_ERR_MESSAGE_ENCODE_FAILED:     u64 = 6;
const IRPC_ERR_MESSAGE_DECODE_FAILED:     u64 = 7;
const IRPC_ERR_MESSAGE_ABORTED:           u64 = 8;

// One-byte `irpc::rpc::MessageEnd` discriminant appended to every `mpsc` channel frame.
const IRPC_MPSC_END_COMPLETE: u8 = 0;
const IRPC_MPSC_END_ABORTED:  u8 = 1;

// Mapped `irpc::rpc::ErrorCode` values carried on stream or connection errors.
enum IrpcErrorCode {
    None,
    RequestAborted,
    RequestMaxSizeExceeded,
    RequestEncodeFailed,
    RequestDecodeFailed,
    MessageMaxSizeExceeded,
    MessageEncodeFailed,
    MessageDecodeFailed,
    MessageAborted,
    Other,
}

// Per-direction channel behavior attached to an active `irpc` stream.
enum IrpcChannelMode {
    None,
    Oneshot,
    Mpsc,
}

// Standard 6 `irpc` interaction patterns (`tx` x `rx`).
enum IrpcPattern {
    Notify,
    NotifyStreaming,
    Rpc,
    ClientStreaming,
    ServerStreaming,
    BidiStreaming,
}

// Low-level frame decode status for a single length-prefixed `irpc` frame.
enum IrpcFrameStatus {
    Complete,
    Aborted,
    Partial,
    TooLarge,
    Invalid,
}

// High-level event kind emitted by `irpc_poll_event` and `irpc_drain_event`.
enum IrpcEventKind {
    None,
    Request,
    OneshotValue,
    MpscItem,
    StreamClosed,
    RequestRejected,
    ProtocolError,
}

// Runtime limits and schema-evolution options for `IrpcPeer`.
struct IrpcConfig {
    max_message_bytes: i64  = IRPC_DEFAULT_MAX_FRAME,
    skip_bad_requests: bool = false,
}

// Per-stream RX reassembly metadata inside `IrpcPeer`.
struct IrpcStreamSlot {
    active:      bool            = false,
    is_client:   bool            = false,
    req_parsed:  bool            = false,
    fin_seen:    bool            = false,
    eof_pending: bool            = false,
    conn_id:     u64             = 0,
    stream_id:   u64             = 0,
    rx_mode:     IrpcChannelMode = IrpcChannelMode.None,
    tx_mode:     IrpcChannelMode = IrpcChannelMode.None,
    rx_len:      i64             = 0,
}

// Tombstone tracking streams whose request or message failed while keeping the connection open.
struct IrpcRejectedStream {
    active:    bool = false,
    conn_id:   u64  = 0,
    stream_id: u64  = 0,
}

// Event metadata delivered to callers; payload bytes are written to `out_payload`.
struct IrpcEvent {
    kind:      IrpcEventKind = IrpcEventKind.None,
    conn_id:   u64           = 0,
    stream_id: u64           = 0,
    err_code:  u64           = 0,
}

// Stateful `irpc 1.0` endpoint handler supporting concurrent client and server streams.
struct IrpcPeer {
    cfg:                  IrpcConfig               = IrpcConfig { .. },
    streams:              IrpcStreamSlot[..32]     = [],
    rejected_streams:     IrpcRejectedStream[..32] = [],
    reject_cursor:        i64                      = 0,
    scratch_tx:           u8[..16400]              = [],
    rejected_requests:    i64                      = 0,
    aborted_mpsc_dropped: i64                      = 0,
    protocol_errors:      i64                      = 0,
    last_err_code:        u64                      = 0,
    rx_arena:             u8[>..]                  = [],
}

// Converts an `IrpcErrorCode` variant to its wire `VarInt` code.
fn irpc_error_code_to_u64(code: IrpcErrorCode) -> u64 {
    return match code {
        None => IRPC_ERR_NONE,
        RequestAborted => IRPC_ERR_REQUEST_ABORTED,
        RequestMaxSizeExceeded => IRPC_ERR_REQUEST_MAX_SIZE_EXCEEDED,
        RequestEncodeFailed => IRPC_ERR_REQUEST_ENCODE_FAILED,
        RequestDecodeFailed => IRPC_ERR_REQUEST_DECODE_FAILED,
        MessageMaxSizeExceeded => IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED,
        MessageEncodeFailed => IRPC_ERR_MESSAGE_ENCODE_FAILED,
        MessageDecodeFailed => IRPC_ERR_MESSAGE_DECODE_FAILED,
        MessageAborted => IRPC_ERR_MESSAGE_ABORTED,
        Other => 255,
    };
}

// Maps a wire error code `u64` to `IrpcErrorCode` without defaulting invalid codes to valid ones.
fn irpc_error_code_from_u64(raw: u64) -> IrpcErrorCode {
    if raw == IRPC_ERR_NONE { return IrpcErrorCode.None; }
    if raw == IRPC_ERR_REQUEST_ABORTED { return IrpcErrorCode.RequestAborted; }
    if raw == IRPC_ERR_REQUEST_MAX_SIZE_EXCEEDED { return IrpcErrorCode.RequestMaxSizeExceeded; }
    if raw == IRPC_ERR_REQUEST_ENCODE_FAILED { return IrpcErrorCode.RequestEncodeFailed; }
    if raw == IRPC_ERR_REQUEST_DECODE_FAILED { return IrpcErrorCode.RequestDecodeFailed; }
    if raw == IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED { return IrpcErrorCode.MessageMaxSizeExceeded; }
    if raw == IRPC_ERR_MESSAGE_ENCODE_FAILED { return IrpcErrorCode.MessageEncodeFailed; }
    if raw == IRPC_ERR_MESSAGE_DECODE_FAILED { return IrpcErrorCode.MessageDecodeFailed; }
    if raw == IRPC_ERR_MESSAGE_ABORTED { return IrpcErrorCode.MessageAborted; }
    return IrpcErrorCode.Other;
}

// Encodes a Postcard enum discriminant (`varint u32`) into `out`.
//
// Example:
//   encode_postcard_enum_tag(1, out) -> appends [0x01], returns true
fn encode_postcard_enum_tag<B>(variant: u32, out: B&) -> bool {
    return ir::encode_postcard_uvarint(variant as u64, out);
}

// Decodes a Postcard enum discriminant (`varint u32`) at `idx`, rolling back on failure.
//
// Example:
//   wire = [0x01, 0x02], idx = 0 -> returns (1, true), idx = 1
fn decode_postcard_enum_tag_cursor(wire: const u8[:], idx: i64&) -> u32, bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };
    let val, ok = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok && val <= 0xFFFFFFFF else { return 0, false; }
    committed = true;
    return val as u32, true;
}

// Encodes a Postcard byte slice or UTF-8 string (`uvarint len + raw bytes`) into `out`.
//
// Example:
//   encode_postcard_bytes("hi", out) -> appends [0x02, 'h', 'i'], returns true
fn encode_postcard_bytes<B>(data: const u8[:], out: B&) -> bool {
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    guard ir::encode_postcard_uvarint(data.len as u64, out) else { return false; }
    guard out.try_append(data) else { return false; }
    committed = true;
    return true;
}

// Decodes a Postcard byte slice / UTF-8 string at `idx` into `(out_off, out_len)`.
//
// Example:
//   wire = [0x02, 'h', 'i'], idx = 0 -> returns true, out_off = 1, out_len = 2, idx = 3
fn decode_postcard_bytes_cursor(
    wire:    const u8[:],
    idx:     i64&,
    out_off: i64&,
    out_len: i64&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; out_off = 0; out_len = 0; };
    let blen_u64, ok_len = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_len && blen_u64 <= (wire.len as u64) else { return false; }
    let blen = blen_u64 as i64;
    guard blen >= 0 && idx >= 0 && idx <= wire.len && blen <= wire.len - idx else {
        return false;
    }
    out_off = idx;
    out_len = blen;
    idx += blen;
    committed = true;
    return true;
}

fn effective_irpc_max_bytes(max_bytes: i64) -> i64 {
    if max_bytes <= 0 { return IRPC_DEFAULT_MAX_FRAME; }
    let hard = IRPC_MAX_MESSAGE_SIZE as i64;
    return if max_bytes > hard { hard } else { max_bytes };
}

fn classify_uvarint_failure(wire: const u8[:], idx: i64) -> IrpcFrameStatus {
    let start = max(idx, 0);
    let rem = wire.len - start;
    if rem <= 0 { return IrpcFrameStatus.Partial; }
    let scan = min(rem, IRPC_UVARINT_MAX_BYTES);
    for i in scan {
        let p = start + i;
        guard p >= 0 && p < wire.len else { return IrpcFrameStatus.Partial; }
        let b = wire[p];
        if i == 9 && b > 1 { return IrpcFrameStatus.TooLarge; }
        if (b & 0x80) == 0 { return IrpcFrameStatus.TooLarge; }
    }
    return if rem >= IRPC_UVARINT_MAX_BYTES {
        IrpcFrameStatus.TooLarge
    } else {
        IrpcFrameStatus.Partial
    };
}

// Encodes an `irpc 1.0` request or `oneshot` channel frame (`uvarint len + payload`) into `out`.
//
// Example:
//   encode_irpc_frame("hi", out) -> appends [0x02, 'h', 'i'], returns true
fn encode_irpc_frame<B>(
    payload:   const u8[:],
    out:       B&,
    max_bytes: i64 = IRPC_DEFAULT_MAX_FRAME,
) -> bool {
    let limit = effective_irpc_max_bytes(max_bytes);
    guard payload.len >= 0 && payload.len <= limit else { return false; }
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    guard ir::encode_postcard_uvarint(payload.len as u64, out) else { return false; }
    guard out.try_append(payload) else { return false; }
    committed = true;
    return true;
}

// Encodes an `irpc 1.0` `mpsc` frame (`uvarint (payload.len + 1) + payload + end_marker`) into `out`.
//
// Example:
//   encode_irpc_mpsc_frame("hi", false, out) -> appends [0x03, 'h', 'i', 0x00], returns true
fn encode_irpc_mpsc_frame<B>(
    payload:   const u8[:],
    aborted:   bool,
    out:       B&,
    max_bytes: i64 = IRPC_DEFAULT_MAX_FRAME,
) -> bool {
    let limit = effective_irpc_max_bytes(max_bytes);
    guard payload.len >= 0 && payload.len < limit else { return false; }
    let total = payload.len + 1;
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    guard ir::encode_postcard_uvarint(total as u64, out) else { return false; }
    guard out.try_append(payload) else { return false; }
    let marker = if aborted { IRPC_MPSC_END_ABORTED } else { IRPC_MPSC_END_COMPLETE };
    guard out.try_push(marker) else { return false; }
    committed = true;
    return true;
}

// Decodes one length-prefixed `irpc 1.0` request or `oneshot` frame from `wire` at `idx`.
//
// Example:
//   wire = [0x02, 'h', 'i'], idx = 0 -> Complete, out_off = 1, out_len = 2, idx = 3
fn decode_irpc_frame_cursor(
    wire:      const u8[:],
    idx:       i64&,
    out_off:   i64&,
    out_len:   i64&,
    max_bytes: i64 = IRPC_DEFAULT_MAX_FRAME,
) -> IrpcFrameStatus {
    out_off = 0;
    out_len = 0;
    let saved = idx;
    guard saved >= 0 && saved <= wire.len else { return IrpcFrameStatus.Invalid; }
    if saved == wire.len { return IrpcFrameStatus.Partial; }

    let limit = effective_irpc_max_bytes(max_bytes) as u64;
    let size_u64, ok_sz = ir::decode_postcard_uvarint_cursor(wire, idx);
    if !ok_sz {
        idx = saved;
        return classify_uvarint_failure(wire, saved);
    }
    if size_u64 > IRPC_MAX_MESSAGE_SIZE || size_u64 > limit {
        idx = saved;
        return IrpcFrameStatus.TooLarge;
    }
    let size = size_u64 as i64;
    guard idx >= 0 && idx <= wire.len && size >= 0 else {
        idx = saved;
        return IrpcFrameStatus.Invalid;
    }
    if wire.len - idx < size {
        idx = saved;
        return IrpcFrameStatus.Partial;
    }
    out_off = idx;
    out_len = size;
    idx += size;
    return IrpcFrameStatus.Complete;
}

// Decodes one `irpc 1.0` `mpsc` frame (payload + 1-byte `MessageEnd` marker) from `wire` at `idx`.
//
// Example:
//   wire = [0x03, 'h', 'i', 0x01], idx = 0 -> Aborted, out_off = 0, out_len = 0, idx = 4
fn decode_irpc_mpsc_frame_cursor(
    wire:      const u8[:],
    idx:       i64&,
    out_off:   i64&,
    out_len:   i64&,
    max_bytes: i64 = IRPC_DEFAULT_MAX_FRAME,
) -> IrpcFrameStatus {
    let saved = idx;
    var f_off: i64 = 0;
    var f_len: i64 = 0;
    let st = decode_irpc_frame_cursor(wire, idx, f_off, f_len, max_bytes);
    if st != IrpcFrameStatus.Complete {
        out_off = 0;
        out_len = 0;
        return st;
    }
    let end_idx = f_off + f_len;
    guard f_len >= 1 && f_off >= 0 && end_idx >= 1 && end_idx <= wire.len else {
        idx = saved;
        out_off = 0;
        out_len = 0;
        return IrpcFrameStatus.Invalid;
    }
    let marker_idx = end_idx - 1;
    guard marker_idx >= 0 && marker_idx < wire.len else {
        idx = saved;
        out_off = 0;
        out_len = 0;
        return IrpcFrameStatus.Invalid;
    }
    let marker = wire[marker_idx];
    if marker == IRPC_MPSC_END_COMPLETE {
        out_off = f_off;
        out_len = f_len - 1;
        return IrpcFrameStatus.Complete;
    }
    if marker == IRPC_MPSC_END_ABORTED {
        out_off = 0;
        out_len = 0;
        return IrpcFrameStatus.Aborted;
    }
    idx = saved;
    out_off = 0;
    out_len = 0;
    return IrpcFrameStatus.Invalid;
}

struct IrpcPatternModes {
    rx_mode: IrpcChannelMode = IrpcChannelMode.None,
    tx_mode: IrpcChannelMode = IrpcChannelMode.None,
    fin_tx:  bool            = true,
}

fn pattern_modes(pattern: IrpcPattern) -> IrpcPatternModes {
    return match pattern {
        Notify => IrpcPatternModes {
            rx_mode: IrpcChannelMode.None, tx_mode: IrpcChannelMode.None, fin_tx: true,
        },
        NotifyStreaming => IrpcPatternModes {
            rx_mode: IrpcChannelMode.None, tx_mode: IrpcChannelMode.Mpsc, fin_tx: false,
        },
        Rpc => IrpcPatternModes {
            rx_mode: IrpcChannelMode.Oneshot, tx_mode: IrpcChannelMode.None, fin_tx: true,
        },
        ClientStreaming => IrpcPatternModes {
            rx_mode: IrpcChannelMode.Oneshot, tx_mode: IrpcChannelMode.Mpsc, fin_tx: false,
        },
        ServerStreaming => IrpcPatternModes {
            rx_mode: IrpcChannelMode.Mpsc, tx_mode: IrpcChannelMode.None, fin_tx: true,
        },
        BidiStreaming => IrpcPatternModes {
            rx_mode: IrpcChannelMode.Mpsc, tx_mode: IrpcChannelMode.Mpsc, fin_tx: false,
        },
    };
}

fn ensure_irpc_arena(peer: IrpcPeer&, sidx: i64) {
    let needed = (sidx + 1) * IRPC_MAX_STREAM_RX;
    if peer.rx_arena.len < needed { peer.rx_arena.resize(needed, 0); }
}

fn scrub_irpc_slot(peer: IrpcPeer&, sidx: i64) {
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else { return; }
    let base = sidx * IRPC_MAX_STREAM_RX;
    let end = base + IRPC_MAX_STREAM_RX;
    if base >= 0 && end <= peer.rx_arena.len {
        core::secure_zeroize_slice(peer.rx_arena[base..end]);
    }
    peer.streams[sidx] = IrpcStreamSlot { .. };
}

fn scrub_irpc_arena_tail(arena: u8[>..]&, old_len: i64) {
    if old_len >= 0 && arena.len > old_len {
        core::secure_zeroize_slice(arena[old_len..]);
        arena.resize(old_len);
    }
}

fn find_irpc_stream_slot(peer: const IrpcPeer&, conn_id: u64, stream_id: u64) -> i64 {
    for &s, i in peer.streams {
        if s.active && s.conn_id == conn_id && s.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn alloc_irpc_stream_slot(peer: IrpcPeer&, conn_id: u64, stream_id: u64) -> i64 {
    let existing = find_irpc_stream_slot(peer, conn_id, stream_id);
    if existing >= 0 { return existing; }
    var free_idx: i64 = -1;
    for &s, i in peer.streams {
        if !s.active {
            free_idx = i;
            break;
        }
    }
    if free_idx >= 0 && free_idx < peer.streams.len {
        peer.streams[free_idx] = IrpcStreamSlot {
            active: true, conn_id: conn_id, stream_id: stream_id, ..
        };
        ensure_irpc_arena(peer, free_idx);
        return free_idx;
    }
    guard peer.streams.len < IRPC_MAX_STREAMS else { return -1; }
    let slot = IrpcStreamSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
    guard peer.streams.try_push(slot) else { return -1; }
    let idx = peer.streams.len - 1;
    ensure_irpc_arena(peer, idx);
    return idx;
}

fn is_irpc_stream_rejected(peer: const IrpcPeer&, conn_id: u64, stream_id: u64) -> bool {
    for &r in peer.rejected_streams {
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id {
            return true;
        }
    }
    return false;
}

fn mark_irpc_stream_rejected(peer: IrpcPeer&, conn_id: u64, stream_id: u64) {
    if is_irpc_stream_rejected(peer, conn_id, stream_id) { return; }
    let entry = IrpcRejectedStream { active: true, conn_id: conn_id, stream_id: stream_id };
    for &r in peer.rejected_streams {
        if !r.active { r = entry; return; }
    }
    if peer.rejected_streams.len < IRPC_MAX_STREAMS {
        let _ = peer.rejected_streams.try_push(entry);
        return;
    }
    let idx = peer.reject_cursor % IRPC_MAX_STREAMS;
    if idx >= 0 && idx < peer.rejected_streams.len {
        peer.rejected_streams[idx] = entry;
    }
    peer.reject_cursor = (idx + 1) % IRPC_MAX_STREAMS;
}

fn clear_irpc_rejected_stream(peer: IrpcPeer&, conn_id: u64, stream_id: u64) {
    for &r in peer.rejected_streams {
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id {
            r = IrpcRejectedStream { .. };
        }
    }
}

// Releases any stream RX slot bound to `(conn_id, stream_id)` and clears its arena slice.
fn irpc_cleanup_stream(peer: IrpcPeer&, conn_id: u64, stream_id: u64) {
    let idx = find_irpc_stream_slot(peer, conn_id, stream_id);
    if idx >= 0 { scrub_irpc_slot(peer, idx); }
}

// Releases all stream slots and rejection tombstones owned by `conn_id`.
fn irpc_cleanup_conn(peer: IrpcPeer&, conn_id: u64) {
    for i in peer.streams.len {
        guard i < peer.streams.len else { break; }
        if peer.streams[i].active && peer.streams[i].conn_id == conn_id {
            scrub_irpc_slot(peer, i);
        }
    }
    for &r in peer.rejected_streams {
        if r.active && r.conn_id == conn_id { r = IrpcRejectedStream { .. }; }
    }
}

fn write_irpc_scratch(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    fin:       bool,
) -> bool {
    let total = peer.scratch_tx.len;
    let written, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, peer.scratch_tx[..], fin);
    peer.scratch_tx.clear();
    return ok_w && written == total;
}

// Opens a bidirectional QUIC stream on `conn_id`, writes the encoded request, and registers client RX state.
fn irpc_client_open(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    conn_id:     u64,
    pattern:     IrpcPattern,
    req_payload: const u8[:],
) -> u64, bool {
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    peer.scratch_tx.clear();
    guard encode_irpc_frame(req_payload, peer.scratch_tx, eff_max) else {
        peer.last_err_code = IRPC_ERR_REQUEST_ENCODE_FAILED;
        return 0, false;
    }
    let sid, ok_open = ie::endpoint_open_bidi_stream(ep, conn_id);
    guard ok_open else {
        peer.scratch_tx.clear();
        return 0, false;
    }
    let pm = pattern_modes(pattern);
    guard write_irpc_scratch(peer, ep, conn_id, sid, pm.fin_tx) else {
        return 0, false;
    }
    if pm.rx_mode != IrpcChannelMode.None {
        let sidx = alloc_irpc_stream_slot(peer, conn_id, sid);
        guard sidx >= 0 && sidx < peer.streams.len else {
            let _ = ie::endpoint_stream_write(ep, conn_id, sid, "", true);
            return 0, false;
        }
        peer.streams[sidx].is_client = true;
        peer.streams[sidx].req_parsed = true;
        peer.streams[sidx].rx_mode = pm.rx_mode;
        peer.streams[sidx].tx_mode = pm.tx_mode;
    }
    return sid, true;
}

// Sends one complete `mpsc` item frame on `(conn_id, stream_id)`, optionally closing TX with `fin`.
fn irpc_send_mpsc(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    payload:   const u8[:],
    fin:       bool,
) -> bool {
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    peer.scratch_tx.clear();
    guard encode_irpc_mpsc_frame(payload, false, peer.scratch_tx, eff_max) else {
        peer.last_err_code = IRPC_ERR_MESSAGE_ENCODE_FAILED;
        return false;
    }
    return write_irpc_scratch(peer, ep, conn_id, stream_id, fin);
}

// Sends a cancellation-marked (`MessageEnd::Aborted = 1`) `mpsc` frame so remote receivers skip it.
fn irpc_send_mpsc_aborted(
    peer:            IrpcPeer&,
    ep:              ie::Endpoint&,
    conn_id:         u64,
    stream_id:       u64,
    partial_payload: const u8[:],
) -> bool {
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    peer.scratch_tx.clear();
    guard encode_irpc_mpsc_frame(partial_payload, true, peer.scratch_tx, eff_max) else {
        peer.last_err_code = IRPC_ERR_MESSAGE_ENCODE_FAILED;
        return false;
    }
    return write_irpc_scratch(peer, ep, conn_id, stream_id, false);
}

// Half-closes the send direction of `(conn_id, stream_id)` with QUIC `FIN`.
fn irpc_finish_tx(peer: IrpcPeer&, ep: ie::Endpoint&, conn_id: u64, stream_id: u64) -> bool {
    let _ = peer.scratch_tx.len;
    let _, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, "", true);
    return ok_w;
}

// Configures server-side channel expectations on `(conn_id, stream_id)` after reading `Request`.
fn irpc_server_set_stream_modes(
    peer:      IrpcPeer&,
    conn_id:   u64,
    stream_id: u64,
    rx_mode:   IrpcChannelMode,
    tx_mode:   IrpcChannelMode,
) -> bool {
    let sidx = find_irpc_stream_slot(peer, conn_id, stream_id);
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let s .= peer.streams[sidx];
    s.rx_mode = rx_mode;
    s.tx_mode = tx_mode;
    return true;
}

// Sends a `oneshot` response frame on `(conn_id, stream_id)` and closes the TX stream with `FIN`.
fn irpc_server_send_oneshot(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    payload:   const u8[:],
) -> bool {
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    peer.scratch_tx.clear();
    guard encode_irpc_frame(payload, peer.scratch_tx, eff_max) else {
        peer.last_err_code = IRPC_ERR_MESSAGE_ENCODE_FAILED;
        return false;
    }
    return write_irpc_scratch(peer, ep, conn_id, stream_id, true);
}

// Rejects an unparseable or disallowed request, honoring `cfg.skip_bad_requests`.
fn irpc_server_reject_request(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    err_code:  u64 = IRPC_ERR_REQUEST_DECODE_FAILED,
) {
    peer.rejected_requests += 1;
    peer.last_err_code = err_code;
    mark_irpc_stream_rejected(peer, conn_id, stream_id);
    irpc_cleanup_stream(peer, conn_id, stream_id);
    if peer.cfg.skip_bad_requests {
        // `wing_quic` currently exposes stream FIN without per-stream RESET_STREAM; closing our TX
        // half ends the bad request stream cleanly while keeping the QUIC connection open.
        let _ = ie::endpoint_stream_write(ep, conn_id, stream_id, "", true);
        return;
    }
    peer.protocol_errors += 1;
    ie::endpoint_close_conn(ep, conn_id, err_code, "irpc bad request");
}

fn shift_irpc_arena_left(arena: u8[>..]&, base: i64, rlen: i64, consumed: i64) -> bool {
    guard base >= 0 && consumed > 0 && consumed <= rlen && base <= arena.len else { return false; }
    let tail = arena[base..];
    guard rlen <= tail.len else { return false; }
    let rem = rlen - consumed;
    guard rem >= 0 && rem <= tail.len else { return false; }
    let dst = tail[..rem];
    let src_tail = tail[consumed..];
    guard rem <= src_tail.len else { return false; }
    let src = src_tail[..rem];
    for i in rem { dst[i] = src[i]; }
    core::secure_zeroize_slice(tail[rem..rlen]);
    return true;
}

fn consume_irpc_rx_prefix(peer: IrpcPeer&, sidx: i64, consumed: i64) {
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else { return; }
    let slot .= peer.streams[sidx];
    let rlen = slot.rx_len;
    guard rlen <= IRPC_MAX_STREAM_RX else { return; }
    let base = sidx * IRPC_MAX_STREAM_RX;
    if shift_irpc_arena_left(peer.rx_arena, base, rlen, consumed) {
        slot.rx_len = rlen - consumed;
    }
}

fn copy_slice_to_irpc_slot(arena: u8[>..]&, dst_off: i64, dst_end: i64, src: const u8[:]) -> bool {
    guard dst_off >= 0 && dst_end >= dst_off && dst_end <= arena.len && src.len >= 0
        && src.len <= dst_end - dst_off else {
        return false;
    }
    let dst = arena[dst_off..dst_end];
    guard src.len <= dst.len else { return false; }
    for i in src.len { dst[i] = src[i]; }
    return true;
}

fn copy_tail_to_irpc_slot(arena: u8[>..]&, dst_off: i64, old_len: i64, n: i64) -> bool {
    let tail_end = old_len + n;
    guard n >= 0 && old_len >= 0 && tail_end >= old_len && tail_end <= arena.len else {
        return false;
    }
    guard dst_off >= 0 && dst_off <= old_len && n <= old_len - dst_off else { return false; }
    let dst = arena[dst_off..old_len];
    let tail = arena[old_len..tail_end];
    guard n <= dst.len && n <= tail.len else { return false; }
    for i in n { dst[i] = tail[i]; }
    return true;
}

fn fail_irpc_rx_stream(
    peer:     IrpcPeer&,
    ep:       ie::Endpoint&,
    sidx:     i64,
    is_req:   bool,
    err_code: u64,
    out_ev:   IrpcEvent&,
) -> bool {
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let cid = peer.streams[sidx].conn_id;
    let sid = peer.streams[sidx].stream_id;
    if is_req {
        irpc_server_reject_request(peer, ep, cid, sid, err_code);
        out_ev = IrpcEvent { kind: IrpcEventKind.RequestRejected, conn_id: cid, stream_id: sid, err_code: err_code };
        return true;
    }
    peer.protocol_errors += 1;
    peer.last_err_code = err_code;
    mark_irpc_stream_rejected(peer, cid, sid);
    scrub_irpc_slot(peer, sidx);
    ie::endpoint_close_conn(ep, cid, err_code, "irpc message error");
    out_ev = IrpcEvent { kind: IrpcEventKind.ProtocolError, conn_id: cid, stream_id: sid, err_code: err_code };
    return true;
}

fn irpc_reject_slot_feed(peer: IrpcPeer&, conn_id: u64, stream_id: u64, err_code: u64) {
    peer.protocol_errors += 1;
    peer.last_err_code = err_code;
    mark_irpc_stream_rejected(peer, conn_id, stream_id);
    irpc_cleanup_stream(peer, conn_id, stream_id);
}

// Feeds a raw byte chunk into `IrpcPeer` for unit testing and fuzzing without live sockets.
fn irpc_feed_rx_chunk(
    peer:      IrpcPeer&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> bool {
    guard !is_irpc_stream_rejected(peer, conn_id, stream_id) else { return false; }
    if data.len == 0 && !fin { return true; }
    let sidx = alloc_irpc_stream_slot(peer, conn_id, stream_id);
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else {
        peer.protocol_errors += 1;
        return false;
    }
    let slot .= peer.streams[sidx];
    let rlen = slot.rx_len;
    let base = sidx * IRPC_MAX_STREAM_RX;
    if rlen < 0 || data.len > IRPC_MAX_STREAM_RX - rlen ||
        !copy_slice_to_irpc_slot(peer.rx_arena, base + rlen, base + IRPC_MAX_STREAM_RX, data) {
        irpc_reject_slot_feed(peer, conn_id, stream_id, IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED);
        return false;
    }
    slot.rx_len = rlen + data.len;
    if fin { slot.fin_seen = true; }
    return true;
}

fn irpc_ingest_stream_rx(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
) -> bool {
    if is_irpc_stream_rejected(peer, conn_id, stream_id) {
        let drop_old = peer.rx_arena.len;
        var fin_drop = false;
        let _ = ie::endpoint_stream_read(ep, conn_id, stream_id, peer.rx_arena, fin_drop);
        scrub_irpc_arena_tail(peer.rx_arena, drop_old);
        return false;
    }
    let had_slot = find_irpc_stream_slot(peer, conn_id, stream_id) >= 0;
    let sidx = alloc_irpc_stream_slot(peer, conn_id, stream_id);
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else {
        peer.protocol_errors += 1;
        return false;
    }
    let old_len = peer.rx_arena.len;
    var fin = false;
    let n = ie::endpoint_stream_read(ep, conn_id, stream_id, peer.rx_arena, fin);
    if n < 0 {
        scrub_irpc_arena_tail(peer.rx_arena, old_len);
        if !had_slot { scrub_irpc_slot(peer, sidx); }
        return false;
    }
    if n == 0 && !fin {
        scrub_irpc_arena_tail(peer.rx_arena, old_len);
        if !had_slot { scrub_irpc_slot(peer, sidx); }
        return true;
    }
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let slot .= peer.streams[sidx];
    let rlen = slot.rx_len;
    let base = sidx * IRPC_MAX_STREAM_RX;
    if rlen < 0 || n > IRPC_MAX_STREAM_RX - rlen ||
        !copy_tail_to_irpc_slot(peer.rx_arena, base + rlen, old_len, n) {
        scrub_irpc_arena_tail(peer.rx_arena, old_len);
        irpc_reject_slot_feed(peer, conn_id, stream_id, IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED);
        return false;
    }
    scrub_irpc_arena_tail(peer.rx_arena, old_len);
    slot.rx_len = rlen + n;
    if fin { slot.fin_seen = true; }
    return true;
}

fn emit_stream_closed_or_keep(
    peer:   IrpcPeer&,
    sidx:   i64,
    out_ev: IrpcEvent&,
) -> bool {
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let s .= peer.streams[sidx];
    guard s.rx_len == 0 && (s.eof_pending || s.fin_seen) else { return false; }
    if s.eof_pending || s.req_parsed {
        let cid = s.conn_id;
        let sid = s.stream_id;
        scrub_irpc_slot(peer, sidx);
        out_ev = IrpcEvent { kind: IrpcEventKind.StreamClosed, conn_id: cid, stream_id: sid, err_code: 0 };
        return true;
    }
    return false;
}

fn err_code_for_irpc_status(st: IrpcFrameStatus, is_req: bool) -> u64 {
    if st == IrpcFrameStatus.TooLarge {
        return if is_req {
            IRPC_ERR_REQUEST_MAX_SIZE_EXCEEDED
        } else {
            IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED
        };
    }
    return if is_req { IRPC_ERR_REQUEST_DECODE_FAILED } else { IRPC_ERR_MESSAGE_DECODE_FAILED };
}

fn finish_decoded_irpc_payload(
    peer:        IrpcPeer&,
    sidx:        i64,
    f_off:       i64,
    f_len:       i64,
    consumed:    i64,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let base = sidx * IRPC_MAX_STREAM_RX;
    let abs_off = base + f_off;
    let abs_end = abs_off + f_len;
    guard abs_off >= 0 && f_len >= 0 && abs_end >= abs_off && abs_end <= peer.rx_arena.len else {
        return false;
    }
    out_payload.append(peer.rx_arena[abs_off..abs_end]);
    consume_irpc_rx_prefix(peer, sidx, consumed);
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let post .= peer.streams[sidx];
    let cid = post.conn_id;
    let sid = post.stream_id;
    let was_req = !post.req_parsed;
    let rx_m = post.rx_mode;
    if was_req {
        post.req_parsed = true;
        if post.fin_seen && post.rx_len == 0 { post.eof_pending = true; }
        out_ev = IrpcEvent { kind: IrpcEventKind.Request, conn_id: cid, stream_id: sid, err_code: 0 };
        return true;
    }
    if rx_m == IrpcChannelMode.Oneshot {
        if post.fin_seen && post.rx_len == 0 { scrub_irpc_slot(peer, sidx); }
        out_ev = IrpcEvent { kind: IrpcEventKind.OneshotValue, conn_id: cid, stream_id: sid, err_code: 0 };
        return true;
    }
    if post.fin_seen && post.rx_len == 0 { post.eof_pending = true; }
    out_ev = IrpcEvent { kind: IrpcEventKind.MpscItem, conn_id: cid, stream_id: sid, err_code: 0 };
    return true;
}

fn pop_irpc_slot_event(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    sidx:        i64,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    out_ev = IrpcEvent { .. };
    out_payload.clear();
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else { return false; }
    guard peer.streams[sidx].active else { return false; }
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    let base = sidx * IRPC_MAX_STREAM_RX;

    for _ in IRPC_MAX_SKIP_ABORTED {
        guard sidx >= 0 && sidx < peer.streams.len && peer.streams[sidx].active else {
            return false;
        }
        let slot .= peer.streams[sidx];
        if slot.rx_len == 0 {
            return emit_stream_closed_or_keep(peer, sidx, out_ev);
        }
        let is_req = !slot.req_parsed;
        if !is_req && slot.rx_mode == IrpcChannelMode.None {
            if slot.fin_seen && slot.rx_len == 0 { return emit_stream_closed_or_keep(peer, sidx, out_ev); }
            return false;
        }
        let rlen = slot.rx_len;
        let r_end = base + rlen;
        guard base >= 0 && rlen >= 0 && rlen <= IRPC_MAX_STREAM_RX && r_end >= base
            && r_end <= peer.rx_arena.len else {
            return false;
        }
        let buf = peer.rx_arena[base..r_end];
        var dec_idx: i64 = 0;
        var f_off:   i64 = 0;
        var f_len:   i64 = 0;
        let is_mpsc = !is_req && slot.rx_mode == IrpcChannelMode.Mpsc;
        let st = if is_mpsc {
            decode_irpc_mpsc_frame_cursor(buf, dec_idx, f_off, f_len, eff_max)
        } else {
            decode_irpc_frame_cursor(buf, dec_idx, f_off, f_len, eff_max)
        };
        if st == IrpcFrameStatus.Aborted {
            peer.aborted_mpsc_dropped += 1;
            consume_irpc_rx_prefix(peer, sidx, dec_idx);
            continue;
        }
        if st == IrpcFrameStatus.Complete {
            return finish_decoded_irpc_payload(peer, sidx, f_off, f_len, dec_idx, out_ev, out_payload);
        }
        if st == IrpcFrameStatus.Partial && !slot.fin_seen { return false; }
        return fail_irpc_rx_stream(peer, ep, sidx, is_req, err_code_for_irpc_status(st, is_req), out_ev);
    }
    return false;
}

fn handle_irpc_stream_reset_ev(
    peer:   IrpcPeer&,
    ep_ev:  const ie::IrohEndpointEvent&,
    out_ev: IrpcEvent&,
) -> bool {
    let sidx = find_irpc_stream_slot(peer, ep_ev.conn_id, ep_ev.stream_id);
    if ep_ev.error_code == IRPC_ERR_NONE && sidx >= 0 && sidx < peer.streams.len {
        let s .= peer.streams[sidx];
        if s.is_client && s.rx_mode != IrpcChannelMode.None { return false; }
    }
    irpc_cleanup_stream(peer, ep_ev.conn_id, ep_ev.stream_id);
    clear_irpc_rejected_stream(peer, ep_ev.conn_id, ep_ev.stream_id);
    guard ep_ev.error_code != IRPC_ERR_NONE && sidx >= 0 else { return false; }
    peer.last_err_code = ep_ev.error_code;
    out_ev = IrpcEvent {
        kind:      IrpcEventKind.RequestRejected, conn_id: ep_ev.conn_id,
        stream_id: ep_ev.stream_id, err_code: ep_ev.error_code,
    };
    return true;
}

// Processes one `IrohEndpointEvent` into `IrpcPeer`, emitting the next `IrpcEvent` and payload if ready.
fn irpc_poll_event(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    ep_ev:       const ie::IrohEndpointEvent&,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    out_ev = IrpcEvent { .. };
    out_payload.clear();
    if ep_ev.kind == ie::IrohEndpointEventKind.StreamReset {
        return handle_irpc_stream_reset_ev(peer, ep_ev, out_ev);
    }
    if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ep_ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        irpc_cleanup_conn(peer, ep_ev.conn_id);
        return false;
    }
    let prev_errs = peer.protocol_errors;
    peer.last_err_code = 0;
    if ep_ev.kind == ie::IrohEndpointEventKind.StreamReadable {
        if !irpc_ingest_stream_rx(peer, ep, ep_ev.conn_id, ep_ev.stream_id) {
            if peer.protocol_errors > prev_errs && peer.last_err_code != 0 {
                ie::endpoint_close_conn(ep, ep_ev.conn_id, peer.last_err_code, "irpc stream overflow");
            }
            return false;
        }
    }
    let sidx = find_irpc_stream_slot(peer, ep_ev.conn_id, ep_ev.stream_id);
    if sidx >= 0 {
        return pop_irpc_slot_event(peer, ep, sidx, out_ev, out_payload);
    }
    return false;
}

// Drains any pending frame or stream-close event already buffered inside `peer.streams`.
fn irpc_drain_event(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    out_ev = IrpcEvent { .. };
    out_payload.clear();
    for i in peer.streams.len {
        guard i < peer.streams.len else { break; }
        let s .= peer.streams[i];
        if s.active && (s.rx_len > 0 || s.eof_pending || s.fin_seen) {
            if pop_irpc_slot_event(peer, ep, i, out_ev, out_payload) {
                return true;
            }
        }
    }
    return false;
}
