// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wire-compatible `irpc 1.0` (`n0-computer/irpc`) framing and streaming RPC over QUIC.
namespace iroh_protocol;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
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
const IRPC_DEFAULT_MAX_FRAME: i64 = 16777216;
const IRPC_MAX_STREAM_RX:     i64 = 16777232;
const IRPC_SLAB_BYTES:        i64 = 16384;
const IRPC_MAX_SLABS_STREAM:  i64 = 1050;
const IRPC_MAX_STREAMS:       i64 = 32;
const IRPC_MAX_SKIP_ABORTED:  i64 = 64;
const IRPC_UVARINT_MAX_BYTES: i64 = 10;
const IRPC_MAX_SPAN_HEADERS:  i64 = 8;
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

// Lifecycle state for auto-reconnecting `IrpcLazyClient`.
enum IrpcLazyState {
    Idle,
    Connecting,
    Connected,
}

// One propagated tracing header inside `SpanContextCarrier`.
struct IrpcSpanHeader {
    key: u8[..64]  = [],
    val: u8[..256] = [],
}

// Wire-compatible `Option<irpc::span_propagation::SpanContextCarrier>`.
struct IrpcSpanContext {
    present: bool                = false,
    headers: IrpcSpanHeader[..8] = [],
}

// Runtime limits and schema-evolution options for `IrpcPeer`.
struct IrpcConfig {
    max_message_bytes: i64  = IRPC_DEFAULT_MAX_FRAME,
    skip_bad_requests: bool = false,
    span_propagation:  bool = false,
}

// Pooled 16 KiB slab backing multi-megabyte streaming `irpc` RX and TX queues.
struct IrpcSlab {
    active:   bool      = false,
    next_idx: i64       = -1,
    used:     i64       = 0,
    data:     u8[16384] = [0; 16384],
}

// Per-stream RX/TX slab chain metadata inside `IrpcPeer`.
struct IrpcStreamSlot {
    active:         bool            = false,
    is_client:      bool            = false,
    req_parsed:     bool            = false,
    fin_seen:       bool            = false,
    eof_pending:    bool            = false,
    tx_only:        bool            = false,
    tx_fin_pending: bool            = false,
    conn_id:        u64             = 0,
    stream_id:      u64             = 0,
    rx_mode:        IrpcChannelMode = IrpcChannelMode.None,
    tx_mode:        IrpcChannelMode = IrpcChannelMode.None,
    rx_head_slab:   i64             = -1,
    rx_tail_slab:   i64             = -1,
    rx_head_off:    i64             = 0,
    rx_len:         i64             = 0,
    tx_head_slab:   i64             = -1,
    tx_tail_slab:   i64             = -1,
    tx_head_off:    i64             = 0,
    tx_len:         i64             = 0,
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
root struct IrpcPeer {
    cfg:                  IrpcConfig               = IrpcConfig { .. },
    streams:              IrpcStreamSlot[..32]     = [],
    rejected_streams:     IrpcRejectedStream[..32] = [],
    reject_cursor:        i64                      = 0,
    last_rx_span:         IrpcSpanContext          = IrpcSpanContext { .. },
    rejected_requests:    i64                      = 0,
    aborted_mpsc_dropped: i64                      = 0,
    protocol_errors:      i64                      = 0,
    last_err_code:        u64                      = 0,
    free_slab:            i64                      = -1,
    slabs:                IrpcSlab[>..]            = [],
    scratch_tx:           u8[>..]                  = [],
    scratch_rx:           u8[>..]                  = [],
    scratch_drop:         u8[>..]                  = [],
}

// Auto-reconnecting sans-IO RPC connection wrapper matching `IrohLazyRemoteConnection`.
struct IrpcLazyClient {
    target:         ib::EndpointAddr = ib::EndpointAddr { .. },
    alpn:           u8[..64]         = [],
    conn_id:        u64              = 0,
    state:          IrpcLazyState    = IrpcLazyState.Idle,
    reconnects:     u32              = 0,
    max_reconnects: u32              = 4,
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

// Sets or updates header `key` to `val` inside `ctx`.
fn irpc_span_set(ctx: IrpcSpanContext&, key: const u8[:], val: const u8[:]) -> bool {
    guard key.len > 0 && key.len <= 64 && val.len <= 256 else { return false; }
    ctx.present = true;
    for &h in ctx.headers {
        if core::ct_eq_bytes(h.key[..], key) {
            return h.val.try_set(val);
        }
    }
    var entry = IrpcSpanHeader { .. };
    guard entry.key.try_set(key) && entry.val.try_set(val) else { return false; }
    return ctx.headers.try_push(entry);
}

// Looks up `key` inside `ctx` and writes its value to `out_val`.
fn irpc_span_get(ctx: const IrpcSpanContext&, key: const u8[:], out_val: u8[..256]&) -> bool {
    out_val.clear();
    guard ctx.present else { return false; }
    for &h in ctx.headers {
        if core::ct_eq_bytes(h.key[..], key) {
            return out_val.try_set(h.val[..]);
        }
    }
    return false;
}

// Encodes `Option<SpanContextCarrier>` in Postcard wire format into `out`.
//
// Example:
//   encode_irpc_span_context(IrpcSpanContext { present: false, .. }, out) -> appends [0x00]
fn encode_irpc_span_context<B>(ctx: const IrpcSpanContext&, out: B&) -> bool {
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    if !ctx.present {
        guard out.try_push(0) else { return false; }
        committed = true;
        return true;
    }
    guard out.try_push(1) else { return false; }
    guard ir::encode_postcard_uvarint(ctx.headers.len as u64, out) else { return false; }
    for &h in ctx.headers {
        guard encode_postcard_bytes(h.key[..], out) else { return false; }
        guard encode_postcard_bytes(h.val[..], out) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes one `(key, val)` Postcard string pair from `wire` at `idx` into `out_hdr`.
//
// Example:
//   wire = [0x01, 'a', 0x01, 'b'], idx = 0 -> true, out_hdr = ("a", "b"), idx = 4
fn decode_span_header_pair(wire: const u8[:], idx: i64&, out_hdr: IrpcSpanHeader&) -> bool {
    out_hdr = IrpcSpanHeader { .. };
    var k_off: i64 = 0;
    var k_len: i64 = 0;
    guard decode_postcard_bytes_cursor(wire, idx, k_off, k_len) else { return false; }
    let k_end = k_off + k_len;
    guard k_off >= 0 && k_len >= 0 && k_end >= k_off && k_end <= wire.len else { return false; }
    guard out_hdr.key.try_set(wire[k_off..k_end]) else { return false; }
    var v_off: i64 = 0;
    var v_len: i64 = 0;
    guard decode_postcard_bytes_cursor(wire, idx, v_off, v_len) else { return false; }
    let v_end = v_off + v_len;
    guard v_off >= 0 && v_len >= 0 && v_end >= v_off && v_end <= wire.len else { return false; }
    return out_hdr.val.try_set(wire[v_off..v_end]);
}

// Decodes `Option<SpanContextCarrier>` from `wire` at `idx` into `out_ctx`, rolling back on failure.
//
// Example:
//   wire = [0x00, 0x05], idx = 0 -> returns true, out_ctx.present = false, idx = 1
fn decode_irpc_span_context_cursor(
    wire:    const u8[:],
    idx:     i64&,
    out_ctx: IrpcSpanContext&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; out_ctx = IrpcSpanContext { .. }; };
    out_ctx = IrpcSpanContext { .. };
    guard saved_idx >= 0 && saved_idx < wire.len else { return false; }
    let tag = wire[saved_idx];
    idx = saved_idx + 1;
    if tag == 0 {
        committed = true;
        return true;
    }
    guard tag == 1 else { return false; }
    let count_u64, ok_cnt = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_cnt && count_u64 <= (IRPC_MAX_SPAN_HEADERS as u64) else { return false; }
    out_ctx.present = true;
    let count = count_u64 as i64;
    for _ in count {
        var hdr = IrpcSpanHeader { .. };
        guard decode_span_header_pair(wire, idx, hdr) else { return false; }
        guard out_ctx.headers.try_push(hdr) else { return false; }
    }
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

fn irpc_slab_alloc(peer: IrpcPeer&) -> i64 {
    let idx = core::intrusive_acquire(peer.slabs, peer.free_slab);
    guard idx >= 0 && idx < peer.slabs.len else { return -1; }
    let s .= peer.slabs[idx];
    s.active = true;
    s.next_idx = -1;
    s.used = 0;
    return idx;
}

fn irpc_slab_free(peer: IrpcPeer&, idx: i64) {
    guard idx >= 0 && idx < peer.slabs.len else { return; }
    let s .= peer.slabs[idx];
    core::secure_zeroize_slice(s.data[..]);
    s.active = false;
    s.used = 0;
    core::intrusive_release(peer.slabs, peer.free_slab, idx);
}

fn irpc_slab_free_chain(peer: IrpcPeer&, head: i64&, tail: i64&, off: i64&, total: i64&) {
    var cur = head;
    for _ in IRPC_MAX_SLABS_STREAM {
        guard cur >= 0 && cur < peer.slabs.len else { break; }
        let nxt = peer.slabs[cur].next_idx;
        irpc_slab_free(peer, cur);
        cur = nxt;
    }
    head = -1;
    tail = -1;
    off = 0;
    total = 0;
}

// Appends up to one slab's worth of bytes from `src[pos..]` into the slab chain and advances `pos`.
//
// Example:
//   irpc_slab_append_chunk(peer, head, tail, total, payload, pos) -> true
fn irpc_slab_append_chunk(
    peer:  IrpcPeer&,
    head:  i64&,
    tail:  i64&,
    total: i64&,
    src:   const u8[:],
    pos:   i64&,
) -> bool {
    if tail < 0 || tail >= peer.slabs.len || peer.slabs[tail].used >= IRPC_SLAB_BYTES {
        let nid = irpc_slab_alloc(peer);
        guard nid >= 0 else { return false; }
        if tail >= 0 && tail < peer.slabs.len {
            peer.slabs[tail].next_idx = nid;
        } else {
            head = nid;
        }
        tail = nid;
    }
    guard tail >= 0 && tail < peer.slabs.len else { return false; }
    let sl .= peer.slabs[tail];
    let room = IRPC_SLAB_BYTES - sl.used;
    let chunk = min(src.len - pos, room);
    let dst_end = sl.used + chunk;
    let src_end = pos + chunk;
    guard sl.used >= 0 && dst_end >= sl.used && dst_end <= sl.data.len &&
        src_end >= pos && src_end <= src.len else {
        return false;
    }
    sl.data[sl.used..dst_end].copy_from(src[pos..src_end]);
    sl.used = dst_end;
    pos = src_end;
    total += chunk;
    return true;
}

fn irpc_slab_append(
    peer:  IrpcPeer&,
    head:  i64&,
    tail:  i64&,
    total: i64&,
    src:   const u8[:],
) -> bool {
    var pos: i64 = 0;
    for _ in (IRPC_MAX_SLABS_STREAM + 2) {
        if pos >= src.len { break; }
        guard irpc_slab_append_chunk(peer, head, tail, total, src, pos) else { return false; }
    }
    return pos == src.len;
}

fn irpc_slab_read_all(
    peer: const IrpcPeer&,
    head: i64,
    off:  i64,
    out:  u8[>..]&,
) -> bool {
    out.clear();
    var cur = head;
    var cur_off = off;
    for _ in IRPC_MAX_SLABS_STREAM {
        guard cur >= 0 && cur < peer.slabs.len else { break; }
        let sl .= peer.slabs[cur];
        guard cur_off >= 0 && cur_off <= sl.used && sl.used <= sl.data.len else { return false; }
        if sl.used > cur_off {
            guard out.try_append(sl.data[cur_off..sl.used]) else { return false; }
        }
        cur = sl.next_idx;
        cur_off = 0;
    }
    return true;
}

fn irpc_slab_consume_front(
    peer:   IrpcPeer&,
    head:   i64&,
    tail:   i64&,
    off:    i64&,
    total:  i64&,
    drop_n: i64,
) {
    var rem = drop_n;
    for _ in IRPC_MAX_SLABS_STREAM {
        guard rem > 0 && head >= 0 && head < peer.slabs.len else { break; }
        let sl .= peer.slabs[head];
        let avail = sl.used - off;
        if avail <= 0 || rem >= avail {
            let nxt = sl.next_idx;
            irpc_slab_free(peer, head);
            head = nxt;
            off = 0;
            if head < 0 { tail = -1; }
            let sub_n = if avail > 0 { avail } else { 0 };
            rem -= sub_n;
            total = max(total - sub_n, 0);
        } else {
            off += rem;
            total = max(total - rem, 0);
            rem = 0;
        }
    }
}

fn clear_irpc_rx_chain(peer: IrpcPeer&, s: IrpcStreamSlot&) {
    irpc_slab_free_chain(peer, s.rx_head_slab, s.rx_tail_slab, s.rx_head_off, s.rx_len);
}

fn clear_irpc_tx_chain(peer: IrpcPeer&, s: IrpcStreamSlot&) {
    irpc_slab_free_chain(peer, s.tx_head_slab, s.tx_tail_slab, s.tx_head_off, s.tx_len);
    s.tx_fin_pending = false;
}

fn scrub_irpc_slot(peer: IrpcPeer&, sidx: i64) {
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else { return; }
    let s .= peer.streams[sidx];
    clear_irpc_rx_chain(peer, s);
    clear_irpc_tx_chain(peer, s);
    s = IrpcStreamSlot { .. };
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
        return free_idx;
    }
    guard peer.streams.len < IRPC_MAX_STREAMS else { return -1; }
    let slot = IrpcStreamSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
    guard peer.streams.try_push(slot) else { return -1; }
    return peer.streams.len - 1;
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

// Releases any stream RX slot bound to `(conn_id, stream_id)` unless TX bytes await flushing.
fn irpc_cleanup_stream(peer: IrpcPeer&, conn_id: u64, stream_id: u64) {
    let idx = find_irpc_stream_slot(peer, conn_id, stream_id);
    guard idx >= 0 && idx < peer.streams.len else { return; }
    let s .= peer.streams[idx];
    if s.tx_len > 0 || s.tx_fin_pending {
        clear_irpc_rx_chain(peer, s);
        s.tx_only = true;
        return;
    }
    scrub_irpc_slot(peer, idx);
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

fn flush_irpc_tx_fin_only(peer: IrpcPeer&, ep: ie::Endpoint&, sidx: i64) -> bool {
    let s .= peer.streams[sidx];
    if s.tx_fin_pending {
        let _, ok_f = ie::endpoint_stream_write(ep, s.conn_id, s.stream_id, "", true);
        guard ok_f else { return false; }
        s.tx_fin_pending = false;
    }
    if s.tx_only { scrub_irpc_slot(peer, sidx); }
    return true;
}

fn write_irpc_tx_slab_chunk(peer: IrpcPeer&, ep: ie::Endpoint&, sidx: i64, hs: i64) -> i32 {
    let s .= peer.streams[sidx];
    let sl .= peer.slabs[hs];
    let avail = sl.used - s.tx_head_off;
    guard s.tx_head_off >= 0 && avail > 0 && sl.used <= sl.data.len else { return -1; }
    let is_last = s.tx_fin_pending && avail == s.tx_len;
    let wn, ok_w = ie::endpoint_stream_write(
        ep, s.conn_id, s.stream_id, sl.data[s.tx_head_off..sl.used], is_last,
    );
    guard ok_w && wn >= 0 else { return -1; }
    if wn == 0 { return 1; }
    if is_last && wn == avail { s.tx_fin_pending = false; }
    irpc_slab_consume_front(peer, s.tx_head_slab, s.tx_tail_slab, s.tx_head_off, s.tx_len, wn);
    return if wn < avail { 1 } else { 0 };
}

// Returns `1` = finished/blocked (stop flushing), `0` = slab drained (continue), `-1` = error.
fn step_flush_irpc_tx_head(peer: IrpcPeer&, ep: ie::Endpoint&, sidx: i64) -> i32 {
    guard sidx >= 0 && sidx < peer.streams.len && peer.streams[sidx].active else { return -1; }
    let s .= peer.streams[sidx];
    if s.tx_len == 0 {
        return if flush_irpc_tx_fin_only(peer, ep, sidx) { 1 } else { -1 };
    }
    let hs = s.tx_head_slab;
    guard hs >= 0 && hs < peer.slabs.len else { return -1; }
    return write_irpc_tx_slab_chunk(peer, ep, sidx, hs);
}

fn flush_irpc_slot_tx(peer: IrpcPeer&, ep: ie::Endpoint&, sidx: i64) -> bool {
    for _ in IRPC_MAX_SLABS_STREAM {
        let rc = step_flush_irpc_tx_head(peer, ep, sidx);
        if rc != 0 { return rc > 0; }
    }
    return true;
}

// Flushes queued large-frame TX chunks across all active `irpc` streams.
fn irpc_flush_tx(peer: IrpcPeer&, ep: ie::Endpoint&) -> bool {
    var ok_all = true;
    for i in peer.streams.len {
        guard i < peer.streams.len else { break; }
        if peer.streams[i].active && (peer.streams[i].tx_len > 0 || peer.streams[i].tx_fin_pending) {
            if !flush_irpc_slot_tx(peer, ep, i) { ok_all = false; }
        }
    }
    return ok_all;
}

fn clear_irpc_scratch_tx(peer: IrpcPeer&) {
    core::secure_zeroize_slice(peer.scratch_tx[..]);
    peer.scratch_tx.clear();
}

fn clear_irpc_scratch_drop(peer: IrpcPeer&) {
    core::secure_zeroize_slice(peer.scratch_drop[..]);
    peer.scratch_drop.clear();
}

fn enqueue_remainder_tx(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    written:   i64,
    fin:       bool,
) -> bool {
    let had_slot = find_irpc_stream_slot(peer, conn_id, stream_id) >= 0;
    let sidx = alloc_irpc_stream_slot(peer, conn_id, stream_id);
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let slot .= peer.streams[sidx];
    if !had_slot { slot.tx_only = true; }
    slot.tx_fin_pending = fin;
    let total = peer.scratch_tx.len;
    guard written >= 0 && written <= total else { return false; }
    guard irpc_slab_append(
        peer, slot.tx_head_slab, slot.tx_tail_slab, slot.tx_len, peer.scratch_tx[written..],
    ) else {
        return false;
    }
    return flush_irpc_slot_tx(peer, ep, sidx);
}

fn write_irpc_scratch(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    fin:       bool,
) -> bool {
    let existing = find_irpc_stream_slot(peer, conn_id, stream_id);
    if existing >= 0 && existing < peer.streams.len {
        let es .= peer.streams[existing];
        if es.tx_len > 0 || es.tx_fin_pending {
            let ok_app = enqueue_remainder_tx(peer, ep, conn_id, stream_id, 0, fin);
            clear_irpc_scratch_tx(peer);
            return ok_app;
        }
    }
    let total = peer.scratch_tx.len;
    let written, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, peer.scratch_tx[..], fin);
    if !ok_w {
        clear_irpc_scratch_tx(peer);
        return false;
    }
    if written == total {
        clear_irpc_scratch_tx(peer);
        return true;
    }
    let ok_q = enqueue_remainder_tx(peer, ep, conn_id, stream_id, written, fin);
    clear_irpc_scratch_tx(peer);
    return ok_q;
}

fn encode_req_with_span(
    peer:        IrpcPeer&,
    span_ctx:    const IrpcSpanContext&,
    req_payload: const u8[:],
    eff_max:     i64,
) -> bool {
    clear_irpc_scratch_tx(peer);
    if !peer.cfg.span_propagation {
        return encode_irpc_frame(req_payload, peer.scratch_tx, eff_max);
    }
    clear_irpc_scratch_drop(peer);
    guard encode_irpc_span_context(span_ctx, peer.scratch_drop)
        && peer.scratch_drop.try_append(req_payload) else {
        clear_irpc_scratch_drop(peer);
        return false;
    }
    let ok_f = encode_irpc_frame(peer.scratch_drop[..], peer.scratch_tx, eff_max);
    clear_irpc_scratch_drop(peer);
    return ok_f;
}

// Opens a bidirectional QUIC stream on `conn_id`, writes the encoded request + optional `span_ctx`,
// and registers client RX state.
fn irpc_client_open_with_span(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    conn_id:     u64,
    pattern:     IrpcPattern,
    span_ctx:    const IrpcSpanContext&,
    req_payload: const u8[:],
) -> u64, bool {
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    guard encode_req_with_span(peer, span_ctx, req_payload, eff_max) else {
        peer.last_err_code = IRPC_ERR_REQUEST_ENCODE_FAILED;
        return 0, false;
    }
    let sid, ok_open = ie::endpoint_open_bidi_stream(ep, conn_id);
    guard ok_open else {
        clear_irpc_scratch_tx(peer);
        return 0, false;
    }
    let pm = pattern_modes(pattern);
    guard write_irpc_scratch(peer, ep, conn_id, sid, pm.fin_tx) else {
        return 0, false;
    }
    if pm.rx_mode != IrpcChannelMode.None {
        let sidx = alloc_irpc_stream_slot(peer, conn_id, sid);
        guard sidx >= 0 && sidx < peer.streams.len else {
            let _ = ie::endpoint_stream_reset(ep, conn_id, sid, IRPC_ERR_REQUEST_ABORTED);
            return 0, false;
        }
        peer.streams[sidx].is_client = true;
        peer.streams[sidx].req_parsed = true;
        peer.streams[sidx].rx_mode = pm.rx_mode;
        peer.streams[sidx].tx_mode = pm.tx_mode;
        peer.streams[sidx].tx_only = false;
    }
    return sid, true;
}

// Opens a bidirectional QUIC stream on `conn_id`, writes the encoded request, and registers client RX state.
fn irpc_client_open(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    conn_id:     u64,
    pattern:     IrpcPattern,
    req_payload: const u8[:],
) -> u64, bool {
    let empty_span = IrpcSpanContext { .. };
    return irpc_client_open_with_span(peer, ep, conn_id, pattern, empty_span, req_payload);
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
    clear_irpc_scratch_tx(peer);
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
    clear_irpc_scratch_tx(peer);
    guard encode_irpc_mpsc_frame(partial_payload, true, peer.scratch_tx, eff_max) else {
        peer.last_err_code = IRPC_ERR_MESSAGE_ENCODE_FAILED;
        return false;
    }
    return write_irpc_scratch(peer, ep, conn_id, stream_id, false);
}

// Half-closes the send direction of `(conn_id, stream_id)` with QUIC `FIN`.
fn irpc_finish_tx(peer: IrpcPeer&, ep: ie::Endpoint&, conn_id: u64, stream_id: u64) -> bool {
    let existing = find_irpc_stream_slot(peer, conn_id, stream_id);
    if existing >= 0 && existing < peer.streams.len {
        let es .= peer.streams[existing];
        if es.tx_len > 0 {
            es.tx_fin_pending = true;
            return flush_irpc_slot_tx(peer, ep, existing);
        }
    }
    let _, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, "", true);
    return ok_w;
}

// Sends per-stream `RESET_STREAM` and `STOP_SENDING` (`err_code`) and scrubs local stream state.
fn irpc_abort_stream(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    err_code:  u64 = IRPC_ERR_REQUEST_ABORTED,
) -> bool {
    mark_irpc_stream_rejected(peer, conn_id, stream_id);
    let idx = find_irpc_stream_slot(peer, conn_id, stream_id);
    if idx >= 0 { scrub_irpc_slot(peer, idx); }
    let ok_s = ie::endpoint_stream_stop_sending(ep, conn_id, stream_id, err_code);
    let ok_r = ie::endpoint_stream_reset(ep, conn_id, stream_id, err_code);
    return ok_s || ok_r;
}

// Sends per-stream `STOP_SENDING` (`err_code`) on the receive side of `(conn_id, stream_id)`.
fn irpc_stop_stream_rx(
    peer:      IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    err_code:  u64 = IRPC_ERR_MESSAGE_DECODE_FAILED,
) -> bool {
    mark_irpc_stream_rejected(peer, conn_id, stream_id);
    let idx = find_irpc_stream_slot(peer, conn_id, stream_id);
    if idx >= 0 && idx < peer.streams.len {
        clear_irpc_rx_chain(peer, peer.streams[idx]);
    }
    return ie::endpoint_stream_stop_sending(ep, conn_id, stream_id, err_code);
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
    clear_irpc_scratch_tx(peer);
    guard encode_irpc_frame(payload, peer.scratch_tx, eff_max) else {
        peer.last_err_code = IRPC_ERR_MESSAGE_ENCODE_FAILED;
        return false;
    }
    return write_irpc_scratch(peer, ep, conn_id, stream_id, true);
}

// Rejects an unparseable or disallowed request via `STOP_SENDING` + `RESET_STREAM`, honoring `skip_bad_requests`.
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
    let idx = find_irpc_stream_slot(peer, conn_id, stream_id);
    if idx >= 0 { scrub_irpc_slot(peer, idx); }
    let _ = ie::endpoint_stream_stop_sending(ep, conn_id, stream_id, err_code);
    let _ = ie::endpoint_stream_reset(ep, conn_id, stream_id, err_code);
    if peer.cfg.skip_bad_requests { return; }
    peer.protocol_errors += 1;
    ie::endpoint_close_conn(ep, conn_id, err_code, "irpc bad request");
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
    let _ = ie::endpoint_stream_stop_sending(ep, cid, sid, err_code);
    let _ = ie::endpoint_stream_reset(ep, cid, sid, err_code);
    out_ev = IrpcEvent { kind: IrpcEventKind.ProtocolError, conn_id: cid, stream_id: sid, err_code: err_code };
    return true;
}

fn irpc_reject_slot_feed(peer: IrpcPeer&, conn_id: u64, stream_id: u64, err_code: u64) {
    peer.protocol_errors += 1;
    peer.last_err_code = err_code;
    mark_irpc_stream_rejected(peer, conn_id, stream_id);
    let idx = find_irpc_stream_slot(peer, conn_id, stream_id);
    if idx >= 0 { scrub_irpc_slot(peer, idx); }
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
    let max_rx = effective_irpc_max_bytes(peer.cfg.max_message_bytes) + 16;
    if data.len > max_rx - slot.rx_len ||
        !irpc_slab_append(peer, slot.rx_head_slab, slot.rx_tail_slab, slot.rx_len, data) {
        irpc_reject_slot_feed(peer, conn_id, stream_id, IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED);
        return false;
    }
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
        var fin_drop = false;
        let _ = ie::endpoint_stream_read(ep, conn_id, stream_id, peer.scratch_drop, fin_drop);
        clear_irpc_scratch_drop(peer);
        return false;
    }
    let had_slot = find_irpc_stream_slot(peer, conn_id, stream_id) >= 0;
    let sidx = alloc_irpc_stream_slot(peer, conn_id, stream_id);
    guard sidx >= 0 && sidx < peer.streams.len && sidx < IRPC_MAX_STREAMS else {
        peer.protocol_errors += 1;
        return false;
    }
    clear_irpc_scratch_drop(peer);
    var fin = false;
    let n = ie::endpoint_stream_read(ep, conn_id, stream_id, peer.scratch_drop, fin);
    if n < 0 {
        clear_irpc_scratch_drop(peer);
        if !had_slot { scrub_irpc_slot(peer, sidx); }
        return false;
    }
    if n == 0 && !fin {
        clear_irpc_scratch_drop(peer);
        if !had_slot { scrub_irpc_slot(peer, sidx); }
        return true;
    }
    let slot .= peer.streams[sidx];
    let max_rx = effective_irpc_max_bytes(peer.cfg.max_message_bytes) + 16;
    if peer.scratch_drop.len > max_rx - slot.rx_len ||
        !irpc_slab_append(peer, slot.rx_head_slab, slot.rx_tail_slab, slot.rx_len, peer.scratch_drop[..]) {
        clear_irpc_scratch_drop(peer);
        let _ = ie::endpoint_stream_stop_sending(ep, conn_id, stream_id, IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED);
        irpc_reject_slot_feed(peer, conn_id, stream_id, IRPC_ERR_MESSAGE_MAX_SIZE_EXCEEDED);
        return false;
    }
    clear_irpc_scratch_drop(peer);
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
        irpc_cleanup_stream(peer, cid, sid);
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

// Copies decoded payload bytes into `out_payload`, stripping optional leading `SpanContextCarrier`.
//
// Example:
//   frame_slice = [0x00, 'o', 'k'], decode_span = true -> out_payload = "ok", returns true
fn copy_irpc_payload_and_span(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    sidx:        i64,
    frame_slice: const u8[:],
    decode_span: bool,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    peer.last_rx_span = IrpcSpanContext { .. };
    var p_start: i64 = 0;
    if decode_span {
        guard decode_irpc_span_context_cursor(frame_slice, p_start, peer.last_rx_span) else {
            let _ = fail_irpc_rx_stream(peer, ep, sidx, true, IRPC_ERR_REQUEST_DECODE_FAILED, out_ev);
            return false;
        }
    }
    guard p_start >= 0 && p_start <= frame_slice.len else { return false; }
    return out_payload.try_append(frame_slice[p_start..]);
}

fn emit_decoded_irpc_event(
    peer:    IrpcPeer&,
    sidx:    i64,
    was_req: bool,
    out_ev:  IrpcEvent&,
) -> bool {
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let post .= peer.streams[sidx];
    let cid = post.conn_id;
    let sid = post.stream_id;
    let rx_m = post.rx_mode;
    let at_eof = post.fin_seen && post.rx_len == 0;
    if was_req {
        post.req_parsed = true;
        if at_eof { post.eof_pending = true; }
        out_ev = IrpcEvent { kind: IrpcEventKind.Request, conn_id: cid, stream_id: sid, err_code: 0 };
        return true;
    }
    if rx_m == IrpcChannelMode.Oneshot {
        if at_eof { irpc_cleanup_stream(peer, cid, sid); }
        out_ev = IrpcEvent { kind: IrpcEventKind.OneshotValue, conn_id: cid, stream_id: sid, err_code: 0 };
        return true;
    }
    if at_eof { post.eof_pending = true; }
    out_ev = IrpcEvent { kind: IrpcEventKind.MpscItem, conn_id: cid, stream_id: sid, err_code: 0 };
    return true;
}

fn finish_decoded_irpc_payload(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    sidx:        i64,
    frame_buf:   const u8[:],
    f_off:       i64,
    f_len:       i64,
    consumed:    i64,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let slot .= peer.streams[sidx];
    let was_req = !slot.req_parsed;
    let decode_span = was_req && !slot.is_client && peer.cfg.span_propagation;
    let f_end = f_off + f_len;
    guard f_off >= 0 && f_len >= 0 && f_end >= f_off && f_end <= frame_buf.len else {
        return false;
    }
    guard copy_irpc_payload_and_span(
        peer, ep, sidx, frame_buf[f_off..f_end], decode_span, out_ev, out_payload,
    ) else {
        return out_ev.kind != IrpcEventKind.None;
    }
    guard sidx >= 0 && sidx < peer.streams.len else { return false; }
    let post .= peer.streams[sidx];
    irpc_slab_consume_front(peer, post.rx_head_slab, post.rx_tail_slab, post.rx_head_off, post.rx_len, consumed);
    return emit_decoded_irpc_event(peer, sidx, was_req, out_ev);
}

fn step_pop_single_slab(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    sidx:        i64,
    hs:          i64,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> i32 {
    guard sidx >= 0 && sidx < peer.streams.len && hs >= 0 && hs < peer.slabs.len else { return -1; }
    let slot .= peer.streams[sidx];
    let sl .= peer.slabs[hs];
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    guard slot.rx_head_off >= 0 && slot.rx_head_off <= sl.used && sl.used <= sl.data.len else {
        return -1;
    }
    let buf = sl.data[slot.rx_head_off..sl.used];
    var dec_idx: i64 = 0;
    var f_off:   i64 = 0;
    var f_len:   i64 = 0;
    let is_req = !slot.req_parsed;
    let is_mpsc = !is_req && slot.rx_mode == IrpcChannelMode.Mpsc;
    let st = if is_mpsc {
        decode_irpc_mpsc_frame_cursor(buf, dec_idx, f_off, f_len, eff_max)
    } else {
        decode_irpc_frame_cursor(buf, dec_idx, f_off, f_len, eff_max)
    };
    if st == IrpcFrameStatus.Aborted {
        peer.aborted_mpsc_dropped += 1;
        irpc_slab_consume_front(peer, slot.rx_head_slab, slot.rx_tail_slab, slot.rx_head_off, slot.rx_len, dec_idx);
        return 1;
    }
    if st == IrpcFrameStatus.Complete {
        let ok_fin = finish_decoded_irpc_payload(
            peer, ep, sidx, buf, f_off, f_len, dec_idx, out_ev, out_payload,
        );
        return if ok_fin { 2 } else { -1 };
    }
    if st == IrpcFrameStatus.Partial && !slot.fin_seen { return 0; }
    let _ = fail_irpc_rx_stream(peer, ep, sidx, is_req, err_code_for_irpc_status(st, is_req), out_ev);
    return 2;
}

fn step_pop_multi_slab(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    sidx:        i64,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> i32 {
    guard sidx >= 0 && sidx < peer.streams.len else { return -1; }
    let slot .= peer.streams[sidx];
    let eff_max = effective_irpc_max_bytes(peer.cfg.max_message_bytes);
    guard irpc_slab_read_all(peer, slot.rx_head_slab, slot.rx_head_off, peer.scratch_rx) else {
        return -1;
    }
    var dec_idx: i64 = 0;
    var f_off:   i64 = 0;
    var f_len:   i64 = 0;
    let is_req = !slot.req_parsed;
    let is_mpsc = !is_req && slot.rx_mode == IrpcChannelMode.Mpsc;
    let st = if is_mpsc {
        decode_irpc_mpsc_frame_cursor(peer.scratch_rx[..], dec_idx, f_off, f_len, eff_max)
    } else {
        decode_irpc_frame_cursor(peer.scratch_rx[..], dec_idx, f_off, f_len, eff_max)
    };
    if st == IrpcFrameStatus.Aborted {
        peer.aborted_mpsc_dropped += 1;
        core::secure_zeroize_slice(peer.scratch_rx[..]);
        peer.scratch_rx.clear();
        irpc_slab_consume_front(peer, slot.rx_head_slab, slot.rx_tail_slab, slot.rx_head_off, slot.rx_len, dec_idx);
        return 1;
    }
    if st == IrpcFrameStatus.Complete {
        let ok_fin = finish_decoded_irpc_payload(
            peer, ep, sidx, peer.scratch_rx[..], f_off, f_len, dec_idx, out_ev, out_payload,
        );
        core::secure_zeroize_slice(peer.scratch_rx[..]);
        peer.scratch_rx.clear();
        return if ok_fin { 2 } else { -1 };
    }
    core::secure_zeroize_slice(peer.scratch_rx[..]);
    peer.scratch_rx.clear();
    if st == IrpcFrameStatus.Partial && !slot.fin_seen { return 0; }
    let _ = fail_irpc_rx_stream(peer, ep, sidx, is_req, err_code_for_irpc_status(st, is_req), out_ev);
    return 2;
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

    for _ in IRPC_MAX_SKIP_ABORTED {
        guard sidx >= 0 && sidx < peer.streams.len && peer.streams[sidx].active else {
            return false;
        }
        let slot .= peer.streams[sidx];
        if slot.rx_len <= 0 { return emit_stream_closed_or_keep(peer, sidx, out_ev); }
        let is_req = !slot.req_parsed;
        if !is_req && slot.rx_mode == IrpcChannelMode.None { return false; }
        let single_slab = slot.rx_head_slab >= 0 && slot.rx_head_slab == slot.rx_tail_slab;
        let rc = if single_slab {
            step_pop_single_slab(peer, ep, sidx, slot.rx_head_slab, out_ev, out_payload)
        } else {
            step_pop_multi_slab(peer, ep, sidx, out_ev, out_payload)
        };
        if rc == 1 { continue; }
        return rc == 2;
    }
    return false;
}

fn handle_irpc_stream_reset_ev(
    peer:   IrpcPeer&,
    ep:     ie::Endpoint&,
    ep_ev:  const ie::IrohEndpointEvent&,
    out_ev: IrpcEvent&,
) -> bool {
    let sidx = find_irpc_stream_slot(peer, ep_ev.conn_id, ep_ev.stream_id);
    if ep_ev.error_code == IRPC_ERR_NONE && sidx >= 0 && sidx < peer.streams.len {
        let s .= peer.streams[sidx];
        if s.is_client && s.rx_mode != IrpcChannelMode.None { return false; }
    }
    if sidx >= 0 && sidx < peer.streams.len {
        let s .= peer.streams[sidx];
        if !s.is_client && !s.req_parsed {
            let _ = ie::endpoint_stream_reset(ep, ep_ev.conn_id, ep_ev.stream_id, IRPC_ERR_REQUEST_ABORTED);
            scrub_irpc_slot(peer, sidx);
            clear_irpc_rejected_stream(peer, ep_ev.conn_id, ep_ev.stream_id);
            return false;
        }
    }
    if sidx >= 0 { scrub_irpc_slot(peer, sidx); }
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
        return handle_irpc_stream_reset_ev(peer, ep, ep_ev, out_ev);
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
            if peer.protocol_errors > prev_errs && peer.last_err_code != 0 && !peer.cfg.skip_bad_requests {
                ie::endpoint_close_conn(ep, ep_ev.conn_id, peer.last_err_code, "irpc stream error");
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

// Flushes queued TX chunks and drains any pending frame or stream-close event inside `peer.streams`.
fn irpc_drain_event(
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    out_ev:      IrpcEvent&,
    out_payload: u8[>..]&,
) -> bool {
    out_ev = IrpcEvent { .. };
    out_payload.clear();
    let _ = irpc_flush_tx(peer, ep);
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

// Initializes an `IrpcLazyClient` bound to `(target, alpn)`.
fn irpc_lazy_init(
    target:         const ib::EndpointAddr&,
    alpn:           const u8[:],
    max_reconnects: u32 = 4,
) -> IrpcLazyClient, bool {
    guard alpn.len > 0 && alpn.len <= 64 else { return IrpcLazyClient { .. }, false; }
    var cli = IrpcLazyClient {
        target:         copy(target),
        state:          IrpcLazyState.Idle,
        max_reconnects: max_reconnects,
        ..
    };
    guard cli.alpn.try_set(alpn) else { return IrpcLazyClient { .. }, false; }
    return cli, true;
}

// Ensures a lazy connection is dialed; returns `(conn_id, true)` when ready or `(0, false)` while connecting.
fn irpc_lazy_ensure_connected(cli: IrpcLazyClient&, ep: ie::Endpoint&, now_ns: u64) -> u64, bool {
    if cli.state == IrpcLazyState.Connected && cli.conn_id > 0 { return cli.conn_id, true; }
    if cli.state == IrpcLazyState.Connecting && cli.conn_id > 0 { return 0, false; }
    guard cli.alpn.len > 0 else { return 0, false; }
    let cid, err = ie::endpoint_dial(ep, cli.target, cli.alpn[..], now_ns);
    guard err == ie::IrohEndpointError.None && cid > 0 else { return 0, false; }
    cli.conn_id = cid;
    cli.state = IrpcLazyState.Connecting;
    return 0, false;
}

// Updates `IrpcLazyClient` connection state from endpoint events.
fn irpc_lazy_on_event(cli: IrpcLazyClient&, ep_ev: const ie::IrohEndpointEvent&) {
    guard cli.conn_id > 0 && ep_ev.conn_id == cli.conn_id else { return; }
    if ep_ev.kind == ie::IrohEndpointEventKind.Connected {
        cli.state = IrpcLazyState.Connected;
        return;
    }
    if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ep_ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        cli.state = IrpcLazyState.Idle;
        cli.conn_id = 0;
    }
}

// Opens a request via `IrpcLazyClient`, lazily dialing or auto-reconnecting on stale connections.
fn irpc_lazy_open_with_span(
    cli:         IrpcLazyClient&,
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    pattern:     IrpcPattern,
    span_ctx:    const IrpcSpanContext&,
    req_payload: const u8[:],
    now_ns:      u64,
) -> u64, bool {
    let cid, ready = irpc_lazy_ensure_connected(cli, ep, now_ns);
    guard ready else { return 0, false; }
    let sid, ok = irpc_client_open_with_span(peer, ep, cid, pattern, span_ctx, req_payload);
    if ok { return sid, true; }
    cli.state = IrpcLazyState.Idle;
    cli.conn_id = 0;
    guard cli.reconnects < cli.max_reconnects else { return 0, false; }
    cli.reconnects += 1;
    let _, _ = irpc_lazy_ensure_connected(cli, ep, now_ns);
    return 0, false;
}

// Opens a request via `IrpcLazyClient` without span headers, lazily dialing or auto-reconnecting.
fn irpc_lazy_open(
    cli:         IrpcLazyClient&,
    peer:        IrpcPeer&,
    ep:          ie::Endpoint&,
    pattern:     IrpcPattern,
    req_payload: const u8[:],
    now_ns:      u64,
) -> u64, bool {
    let empty_span = IrpcSpanContext { .. };
    return irpc_lazy_open_with_span(cli, peer, ep, pattern, empty_span, req_payload, now_ns);
}
