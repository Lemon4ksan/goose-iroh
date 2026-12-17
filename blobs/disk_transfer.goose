// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Disk-to-disk Bao chunk-proof streaming and BlobCollection transfer over RPK QUIC streams.
namespace iroh_blobs;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import endpoint.endpoint;
import .ticket;
import .bao_stream;
import .disk_store;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

// Dedicated ALPN and Router handler ID for disk-backed Bao streaming (`/iroh-bytes/4-disk`).
const IROH_DISK_BLOBS_ALPN:       const u8[:] = "/iroh-bytes/4-disk";
const IROH_DISK_BLOBS_HANDLER_ID: u32         = 5;

// Wire protocol magic, version, and request/response tags (`IDBT` v1).
const DISK_BLOB_WIRE_MAGIC:       u32 = 0x49444254;
const DISK_BLOB_WIRE_VER:         u8  = 1;
const DISK_BLOB_REQ_CHUNK_PROOF:  u8  = 1;
const DISK_BLOB_REQ_RANGE:        u8  = 2;
const DISK_BLOB_REQ_COLLECTION:   u8  = 3;
const DISK_BLOB_RESP_OK:          u8  = 0;
const DISK_BLOB_RESP_NOT_FOUND:   u8  = 1;
const DISK_BLOB_RESP_BAD_REQUEST: u8  = 2;

// Bounded wire and session limits.
const DISK_BLOB_HDR_WIRE_LEN:    i64 = 25;    // 1 status + 8 total_bytes + 8 start + 8 count
const DISK_BLOB_MAX_REQ_BYTES:   i64 = 128;   // Max request wire size (actual max is 54 bytes)
const DISK_BLOB_MAX_CHUNK_FRAME: i64 = 5200;  // 2 len + 8 idx + 1 n + 64*64 nodes + 2 + 1024 data
const DISK_BLOB_MAX_CLIENT_RX:   i64 = 16384; // Bounded per-stream client RX scratch buffer
const DISK_BLOB_MAX_SESSIONS:    i64 = 16;    // Bounded concurrent server streams
const DISK_BLOB_TX_BATCH_FRAMES: i64 = 16;    // Max chunk frames queued per server step

const DISK_DRAIN_NEED_MORE:  i64 = 0;
const DISK_DRAIN_GOT_HEADER: i64 = 1;
const DISK_DRAIN_GOT_FRAME:  i64 = 2;
const DISK_DRAIN_ERROR:      i64 = -1;

// Request variants supported by `IROH_DISK_BLOBS_ALPN`.
enum DiskBlobReqKind {
    ChunkProof,
    Range,
    Collection,
}

// Client request sent over a bidirectional QUIC stream (`chunk_count == 0` streams to EOF).
struct DiskBlobRequest {
    kind:        DiskBlobReqKind = DiskBlobReqKind.Range,
    hash:        BlobHash        = BlobHash { .. },
    start_chunk: u64             = 0,
    chunk_count: u64             = 0,
}

// Response header emitted once at the start of a server response stream.
struct DiskBlobRespWireHeader {
    status:      u8  = DISK_BLOB_RESP_OK,
    total_bytes: u64 = 0,
    start_chunk: u64 = 0,
    chunk_count: u64 = 0,
}

// Decoded chunk payload and O(log N) Merkle sibling path for one 1 KiB chunk.
struct DiskChunkFrame {
    chunk_idx: u64            = 0,
    data:      u8[..1024]     = [],
    proof:     DiskChunkProof = DiskChunkProof { .. },
}

struct DiskBlobServerReqSlot {
    active:    bool      = false,
    conn_id:   u64       = 0,
    stream_id: u64       = 0,
    buf:       u8[..128] = [],
}

struct DiskBlobServerTxSlot {
    active:      bool       = false,
    conn_id:     u64        = 0,
    stream_id:   u64        = 0,
    hash:        BlobHash   = BlobHash { .. },
    total_bytes: u64        = 0,
    next_chunk:  u64        = 0,
    end_chunk:   u64        = 0,
    sent_hdr:    bool       = false,
    tx_off:      i64        = 0,
    tx_buf:      u8[..5200] = [],
}

// Non-blocking disk-backed server streaming chunks + proofs without whole-file buffering.
struct DiskBlobServer {
    reqs:          DiskBlobServerReqSlot[..16] = [],
    txs:           DiskBlobServerTxSlot[..16]  = [],
    completed_txs: i64                         = 0,
    rejected_reqs: i64                         = 0,
}

// Target sink mode for an active `DiskBlobTransfer`.
enum DiskTransferMode {
    ToStore,
    SingleChunk,
    RangeVerified,
}

// Single-stream client state verifying incoming Bao chunks and proofs into staging or range output.
struct DiskBlobTransfer {
    mode:            DiskTransferMode       = DiskTransferMode.ToStore,
    conn_id:         u64                    = 0,
    stream_id:       u64                    = 0,
    expected_hash:   BlobHash               = BlobHash { .. },
    expected_start:  u64                    = 0,
    expected_count:  u64                    = 0,
    has_size_expect: bool                   = false,
    expected_bytes:  u64                    = 0,
    max_bytes:       u64                    = 0,
    got_header:      bool                   = false,
    resp_status:     u8                     = 0,
    hdr:             DiskBlobRespWireHeader = DiskBlobRespWireHeader { .. },
    chunks_received: u64                    = 0,
    next_chunk_idx:  u64                    = 0,
    staging:         DiskBlobStaging        = DiskBlobStaging { .. },
    rx_off:          i64                    = 0,
    done:            bool                   = false,
    failed:          bool                   = false,
    rx_buf:          u8[>..]                = [],
}

// Lifecycle states for multi-blob `BlobCollection` (`HashSeq`) recursive download.
enum DiskCollectionState {
    Idle,
    FetchingManifest,
    FetchingEntry,
    Complete,
    Failed,
}

// Orchestrator fetching a `BlobFormat.HashSeq` manifest and all child blobs onto `DiskBlobStore`.
struct DiskCollectionDownload {
    state:         DiskCollectionState = DiskCollectionState.Idle,
    is_collection: bool                = false,
    conn_id:       u64                 = 0,
    manifest_hash: BlobHash            = BlobHash { .. },
    col:           BlobCollection      = BlobCollection { .. },
    next_entry:    i64                 = 0,
    xfer:          DiskBlobTransfer    = DiskBlobTransfer { .. },
}

fn read_u64_be(c: core::ByteCursor&) -> u64, bool {
    let raw, ok = core::read_bytes(c, 8);
    guard ok else { return 0, false; }
    return core::read_be_u64(raw, 0), true;
}

// Encodes a `DiskBlobRequest` using `core::ByteBuilder` into `out`.
fn encode_disk_blob_req(req: const DiskBlobRequest&, out: u8[>..]&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var b = core::builder_init();
    core::put_u32(b, DISK_BLOB_WIRE_MAGIC);
    core::put_u8(b, DISK_BLOB_WIRE_VER);
    if req.kind == DiskBlobReqKind.ChunkProof {
        guard req.start_chunk < DISK_MAX_BLOB_CHUNKS else { return false; }
        core::put_u8(b, DISK_BLOB_REQ_CHUNK_PROOF);
        core::put_bytes(b, req.hash.bytes[..]);
        core::append_u64_be(b.buf, req.start_chunk);
    } else if req.kind == DiskBlobReqKind.Range {
        guard req.start_chunk < DISK_MAX_BLOB_CHUNKS &&
            req.chunk_count <= DISK_MAX_BLOB_CHUNKS else {
            return false;
        }
        core::put_u8(b, DISK_BLOB_REQ_RANGE);
        core::put_bytes(b, req.hash.bytes[..]);
        core::append_u64_be(b.buf, req.start_chunk);
        core::append_u64_be(b.buf, req.chunk_count);
    } else {
        core::put_u8(b, DISK_BLOB_REQ_COLLECTION);
        core::put_bytes(b, req.hash.bytes[..]);
    }
    guard b.buf.len <= DISK_BLOB_MAX_REQ_BYTES && out.try_append(b.buf[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes a bounded `DiskBlobRequest` from wire bytes via `core::ByteCursor`.
//
// Example:
//   decode_disk_blob_req(wire) -> DiskBlobRequest { kind: Range, .. }, true
fn decode_disk_blob_req(raw: const u8[:]) -> DiskBlobRequest, bool {
    guard raw.len > 0 && raw.len <= DISK_BLOB_MAX_REQ_BYTES else {
        return DiskBlobRequest { .. }, false;
    }
    var c = core::cursor_from(raw);
    let magic, ok_m = core::read_u32(c);
    let ver, ok_v = core::read_u8(c);
    let tag, ok_t = core::read_u8(c);
    let hbytes, ok_h = core::read_bytes(c, BLOB_HASH_LEN);
    guard ok_m && ok_v && ok_t && ok_h else { return DiskBlobRequest { .. }, false; }
    guard magic == DISK_BLOB_WIRE_MAGIC && ver == DISK_BLOB_WIRE_VER else {
        return DiskBlobRequest { .. }, false;
    }
    var req = DiskBlobRequest { .. };
    copy_32_bytes(hbytes, req.hash.bytes);
    if tag == DISK_BLOB_REQ_CHUNK_PROOF {
        let idx, ok_i = read_u64_be(c);
        guard ok_i && idx < DISK_MAX_BLOB_CHUNKS else { return DiskBlobRequest { .. }, false; }
        req.kind = DiskBlobReqKind.ChunkProof;
        req.start_chunk = idx;
        req.chunk_count = 1;
    } else if tag == DISK_BLOB_REQ_RANGE {
        let sc, ok_sc = read_u64_be(c);
        let cc, ok_cc = read_u64_be(c);
        guard ok_sc && ok_cc && sc < DISK_MAX_BLOB_CHUNKS && cc <= DISK_MAX_BLOB_CHUNKS else {
            return DiskBlobRequest { .. }, false;
        }
        req.kind = DiskBlobReqKind.Range;
        req.start_chunk = sc;
        req.chunk_count = cc;
    } else if tag == DISK_BLOB_REQ_COLLECTION {
        req.kind = DiskBlobReqKind.Collection;
    } else {
        return DiskBlobRequest { .. }, false;
    }
    guard core::cursor_len(c) == 0 else { return DiskBlobRequest { .. }, false; }
    return req, true;
}
// Encodes a `DiskBlobRespWireHeader` (1-byte error or 25-byte `OK` header) into `out`.
fn encode_disk_resp_header<B>(hdr: const DiskBlobRespWireHeader&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var b = core::builder_init();
    core::put_u8(b, hdr.status);
    if hdr.status == DISK_BLOB_RESP_OK {
        let total_chunks = bao_num_chunks(hdr.total_bytes);
        guard total_chunks <= DISK_MAX_BLOB_CHUNKS && hdr.chunk_count > 0 else { return false; }
        guard hdr.start_chunk < total_chunks &&
            hdr.chunk_count <= total_chunks - hdr.start_chunk else {
            return false;
        }
        core::append_u64_be(b.buf, hdr.total_bytes);
        core::append_u64_be(b.buf, hdr.start_chunk);
        core::append_u64_be(b.buf, hdr.chunk_count);
    } else if hdr.status != DISK_BLOB_RESP_NOT_FOUND &&
        hdr.status != DISK_BLOB_RESP_BAD_REQUEST {
        return false;
    }
    guard out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Decodes a server response header, returning `(hdr, consumed_bytes, ok)`.
//
// Example:
//   decode_disk_resp_header([DISK_BLOB_RESP_NOT_FOUND]) -> hdr, 1, true
fn decode_disk_resp_header(raw: const u8[:]) -> DiskBlobRespWireHeader, i64, bool {
    guard raw.len > 0 else { return DiskBlobRespWireHeader { .. }, 0, false; }
    let status = raw[0];
    if status == DISK_BLOB_RESP_NOT_FOUND || status == DISK_BLOB_RESP_BAD_REQUEST {
        return DiskBlobRespWireHeader { status: status, .. }, 1, true;
    }
    guard status == DISK_BLOB_RESP_OK && raw.len >= DISK_BLOB_HDR_WIRE_LEN else {
        return DiskBlobRespWireHeader { .. }, 0, false;
    }
    var c = core::cursor_from(raw[1..DISK_BLOB_HDR_WIRE_LEN]);
    let tb, ok_tb = read_u64_be(c);
    let sc, ok_sc = read_u64_be(c);
    let cc, ok_cc = read_u64_be(c);
    guard ok_tb && ok_sc && ok_cc && core::cursor_len(c) == 0 else {
        return DiskBlobRespWireHeader { .. }, 0, false;
    }
    let total_chunks = bao_num_chunks(tb);
    guard total_chunks <= DISK_MAX_BLOB_CHUNKS && cc > 0 else {
        return DiskBlobRespWireHeader { .. }, 0, false;
    }
    guard sc < total_chunks && cc <= total_chunks - sc else {
        return DiskBlobRespWireHeader { .. }, 0, false;
    }
    let hdr = DiskBlobRespWireHeader {
        status:      DISK_BLOB_RESP_OK,
        total_bytes: tb,
        start_chunk: sc,
        chunk_count: cc,
    };
    return hdr, DISK_BLOB_HDR_WIRE_LEN, true;
}

// Encodes one chunk payload and its O(log N) `DiskChunkProof` as a length-prefixed frame.
fn encode_disk_chunk_frame<B>(
    chunk_idx:  u64,
    chunk_data: const u8[:],
    proof:      const DiskChunkProof&,
    out:        B&,
) -> bool {
    guard chunk_data.len <= BAO_CHUNK_LEN && proof.nodes.len <= BAO_MAX_TREE_DEPTH else {
        return false;
    }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var b = core::builder_init();
    guard core::start_u16_prefix(b) else { return false; }
    core::append_u64_be(b.buf, chunk_idx);
    core::put_u8(b, proof.nodes.len as u8);
    for i in proof.nodes.len {
        core::put_bytes(b, proof.nodes[i].left_cv[..]);
        core::put_bytes(b, proof.nodes[i].right_cv[..]);
    }
    guard core::start_u16_prefix(b) else { return false; }
    core::put_bytes(b, chunk_data);
    guard core::finish_u16_prefix(b) else { return false; }
    guard core::finish_u16_prefix(b) else { return false; }
    guard b.buf.len <= DISK_BLOB_MAX_CHUNK_FRAME && out.try_append(b.buf[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Checks whether `raw` starts with a bounded chunk frame, returning `(wire_len, ok)`.
// Returns `(0, true)` when more stream bytes are needed, or `(0, false)` on invalid length.
//
// Example:
//   peek_disk_chunk_frame_len([0x00, 0x00]) -> 0, false
fn peek_disk_chunk_frame_len(raw: const u8[:]) -> i64, bool {
    if raw.len < 2 { return 0, true; }
    let body_len = ((raw[0] as i64) << 8) | raw[1];
    let total = 2 + body_len;
    guard body_len > 0 && total <= DISK_BLOB_MAX_CHUNK_FRAME else { return 0, false; }
    if raw.len < total { return 0, true; }
    return total, true;
}

// Decodes one complete chunk+proof wire frame into `out_frame`, rolling back on error.
//
// Example:
//   decode_disk_chunk_frame(frame_wire, total_bytes, out_frame) -> true
fn decode_disk_chunk_frame(
    raw:         const u8[:],
    total_bytes: u64,
    out_frame:   DiskChunkFrame&,
) -> bool {
    var committed = false;
    defer if !committed { out_frame = DiskChunkFrame { .. }; };
    out_frame = DiskChunkFrame { .. };
    guard raw.len >= 2 && raw.len <= DISK_BLOB_MAX_CHUNK_FRAME else { return false; }
    var c = core::cursor_from(raw);
    let body, ok_b = core::read_u16_prefixed(c);
    guard ok_b && core::cursor_len(c) == 0 else { return false; }
    var fc = core::cursor_from(body);
    let c_idx, ok_idx = read_u64_be(fc);
    let n_cnt, ok_cnt = core::read_u8(fc);
    guard ok_idx && ok_cnt && n_cnt <= BAO_MAX_TREE_DEPTH else { return false; }
    out_frame.chunk_idx = c_idx;
    out_frame.proof.total_bytes = total_bytes;
    let node_count: i64 = n_cnt;
    for _ in node_count {
        let l_bytes, ok_l = core::read_bytes(fc, BLOB_HASH_LEN);
        let r_bytes, ok_r = core::read_bytes(fc, BLOB_HASH_LEN);
        guard ok_l && ok_r else { return false; }
        var node = DiskRangeProofNode { .. };
        copy_32_bytes(l_bytes, node.left_cv);
        copy_32_bytes(r_bytes, node.right_cv);
        guard out_frame.proof.nodes.try_push(node) else { return false; }
    }
    let cdata, ok_d = core::read_u16_prefixed(fc);
    guard ok_d && core::cursor_len(fc) == 0 && cdata.len <= BAO_CHUNK_LEN else { return false; }
    guard out_frame.data.try_append(cdata) else { return false; }
    committed = true;
    return true;
}

fn find_disk_req_slot(srv: const DiskBlobServer&, conn_id: u64, stream_id: u64) -> i64 {
    for i in srv.reqs.len {
        if srv.reqs[i].active && srv.reqs[i].conn_id == conn_id &&
            srv.reqs[i].stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn alloc_disk_req_slot(srv: DiskBlobServer&, conn_id: u64, stream_id: u64) -> i64 {
    let existing = find_disk_req_slot(srv, conn_id, stream_id);
    if existing >= 0 { return existing; }
    let fresh = DiskBlobServerReqSlot {
        active: true, conn_id: conn_id, stream_id: stream_id, ..
    };
    for &r, i in srv.reqs {
        if !r.active {
            r = fresh;
            return i;
        }
    }
    guard srv.reqs.len < DISK_BLOB_MAX_SESSIONS else { return -1; }
    let idx = srv.reqs.len;
    return if srv.reqs.try_push(fresh) { idx } else { -1 };
}

fn send_disk_error_status(ep: ie::Endpoint&, conn_id: u64, stream_id: u64, code: u8) {
    let err_b: u8[1] = [code];
    let _, _ = ie::endpoint_stream_write(ep, conn_id, stream_id, err_b[..], true);
}

fn queue_disk_tx_slot(
    srv:         DiskBlobServer&,
    conn_id:     u64,
    stream_id:   u64,
    hash:        const BlobHash&,
    total_bytes: u64,
    start_chunk: u64,
    end_chunk:   u64,
) -> bool {
    guard end_chunk > start_chunk else { return false; }
    var slot = DiskBlobServerTxSlot {
        active:      true,
        conn_id:     conn_id,
        stream_id:   stream_id,
        hash:        hash,
        total_bytes: total_bytes,
        next_chunk:  start_chunk,
        end_chunk:   end_chunk,
        sent_hdr:    false,
        tx_off:      0,
        tx_buf:      [],
    };
    let hdr = DiskBlobRespWireHeader {
        status:      DISK_BLOB_RESP_OK,
        total_bytes: total_bytes,
        start_chunk: start_chunk,
        chunk_count: end_chunk - start_chunk,
    };
    guard encode_disk_resp_header(hdr, slot.tx_buf) else { return false; }
    for &t in srv.txs {
        if !t.active {
            t = slot;
            return true;
        }
    }
    guard srv.txs.len < DISK_BLOB_MAX_SESSIONS else { return false; }
    return srv.txs.try_push(slot);
}

fn flush_disk_tx_buf(slot: DiskBlobServerTxSlot&, ep: ie::Endpoint&) -> bool {
    let off = slot.tx_off;
    guard off >= 0 else { slot.active = false; return false; }
    if off >= slot.tx_buf.len { return true; }
    let fin = slot.sent_hdr && slot.next_chunk >= slot.end_chunk;
    let nw, ok_w = ie::endpoint_stream_write(
        ep, slot.conn_id, slot.stream_id, slot.tx_buf[off..], fin,
    );
    guard ok_w else { slot.active = false; return false; }
    slot.tx_off = off + nw;
    if slot.tx_off < slot.tx_buf.len { return false; }
    slot.sent_hdr = true;
    return true;
}

fn load_next_disk_tx_frame(
    slot:      DiskBlobServerTxSlot&,
    store:     const DiskBlobStore&,
    blob_path: const u8[:],
    proof:     DiskChunkProof&,
    chunk_buf: u8[>..]&,
) -> bool {
    guard disk_store_extract_chunk_proof(store, slot.hash, slot.next_chunk, proof) else {
        return false;
    }
    let want_len = disk_chunk_expected_len(slot.total_bytes, slot.next_chunk);
    chunk_buf.clear();
    if want_len > 0 {
        let off = (slot.next_chunk as i64) * BAO_CHUNK_LEN;
        let n = read_file(blob_path, off, want_len, chunk_buf);
        guard n == want_len && chunk_buf.len == want_len else { return false; }
    }
    slot.tx_buf.clear();
    slot.tx_off = 0;
    guard encode_disk_chunk_frame(slot.next_chunk, chunk_buf[..], proof, slot.tx_buf) else {
        return false;
    }
    slot.next_chunk += 1;
    return true;
}

fn pump_disk_tx_slot(
    slot:  DiskBlobServerTxSlot&,
    store: const DiskBlobStore&,
    ep:    ie::Endpoint&,
) -> bool {
    guard slot.active else { return false; }
    var blob_path: u8[..384] = [];
    guard disk_store_entry_path(store, slot.hash, ".blob", blob_path) else {
        slot.active = false;
        return false;
    }
    var proof = DiskChunkProof { .. };
    var chunk_buf: u8[>..] = [];
    for _ in DISK_BLOB_TX_BATCH_FRAMES {
        guard flush_disk_tx_buf(slot, ep) else { return false; }
        if slot.next_chunk >= slot.end_chunk {
            slot.active = false;
            return true;
        }
        guard load_next_disk_tx_frame(slot, store, blob_path[..], proof, chunk_buf) else {
            slot.active = false;
            ie::endpoint_close_conn(ep, slot.conn_id, 0x4004, "blob integrity failure");
            return false;
        }
    }
    if flush_disk_tx_buf(slot, ep) && slot.next_chunk >= slot.end_chunk {
        slot.active = false;
        return true;
    }
    return false;
}

fn resolve_disk_server_range(
    store: const DiskBlobStore&,
    req:   const DiskBlobRequest&,
) -> u64, u64, u64, u8 {
    guard disk_store_has_blob(store, req.hash) else {
        return 0, 0, 0, DISK_BLOB_RESP_NOT_FOUND;
    }
    var obao_path: u8[..384] = [];
    guard disk_store_entry_path(store, req.hash, ".obao", obao_path) else {
        return 0, 0, 0, DISK_BLOB_RESP_NOT_FOUND;
    }
    let total_bytes, ok_hdr = decode_obao_header(obao_path[..]);
    guard ok_hdr else { return 0, 0, 0, DISK_BLOB_RESP_NOT_FOUND; }
    let total_chunks = bao_num_chunks(total_bytes);
    if req.kind == DiskBlobReqKind.Collection {
        let _, ok_col = collection_store_load(store, req.hash);
        guard ok_col else { return 0, 0, 0, DISK_BLOB_RESP_BAD_REQUEST; }
        return total_bytes, 0, total_chunks, DISK_BLOB_RESP_OK;
    }
    if req.kind == DiskBlobReqKind.ChunkProof {
        guard req.start_chunk < total_chunks else { return 0, 0, 0, DISK_BLOB_RESP_BAD_REQUEST; }
        return total_bytes, req.start_chunk, req.start_chunk + 1, DISK_BLOB_RESP_OK;
    }
    guard req.start_chunk < total_chunks else { return 0, 0, 0, DISK_BLOB_RESP_BAD_REQUEST; }
    guard req.chunk_count <= total_chunks - req.start_chunk else {
        return 0, 0, 0, DISK_BLOB_RESP_BAD_REQUEST;
    }
    let end_c = if req.chunk_count == 0 {
        total_chunks
    } else {
        req.start_chunk + req.chunk_count
    };
    return total_bytes, req.start_chunk, end_c, DISK_BLOB_RESP_OK;
}

fn finish_disk_server_req(
    srv:      DiskBlobServer&,
    store:    const DiskBlobStore&,
    ep:       ie::Endpoint&,
    slot_idx: i64,
) {
    guard slot_idx >= 0 && slot_idx < srv.reqs.len else { return; }
    let slot .= srv.reqs[slot_idx];
    let conn_id = slot.conn_id;
    let stream_id = slot.stream_id;
    let req, ok_req = decode_disk_blob_req(slot.buf[..]);
    slot.active = false;
    guard ok_req else {
        srv.rejected_reqs += 1;
        send_disk_error_status(ep, conn_id, stream_id, DISK_BLOB_RESP_BAD_REQUEST);
        return;
    }
    let total_bytes, start_c, end_c, st = resolve_disk_server_range(store, req);
    guard st == DISK_BLOB_RESP_OK else {
        srv.rejected_reqs += 1;
        send_disk_error_status(ep, conn_id, stream_id, st);
        return;
    }
    guard queue_disk_tx_slot(srv, conn_id, stream_id, req.hash, total_bytes, start_c, end_c) else {
        srv.rejected_reqs += 1;
        send_disk_error_status(ep, conn_id, stream_id, DISK_BLOB_RESP_BAD_REQUEST);
        return;
    }
    disk_blob_server_step(srv, store, ep);
}

fn drop_disk_conn_slots(srv: DiskBlobServer&, conn_id: u64) {
    for i in srv.reqs.len {
        if srv.reqs[i].conn_id == conn_id { srv.reqs[i].active = false; }
    }
    for i in srv.txs.len {
        if srv.txs[i].conn_id == conn_id { srv.txs[i].active = false; }
    }
}
fn drop_disk_stream_slots(srv: DiskBlobServer&, conn_id: u64, stream_id: u64) {
    for &r in srv.reqs {
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id { r.active = false; }
    }
    for &t in srv.txs {
        if t.active && t.conn_id == conn_id && t.stream_id == stream_id { t.active = false; }
    }
}

// Processes one routed endpoint event for `IROH_DISK_BLOBS_ALPN`.
fn disk_blob_server_on_event(
    srv:   DiskBlobServer&,
    store: const DiskBlobStore&,
    ep:    ie::Endpoint&,
    ev:    const ie::IrohEndpointEvent&,
) {
    if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        drop_disk_conn_slots(srv, ev.conn_id);
        return;
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReset {
        drop_disk_stream_slots(srv, ev.conn_id, ev.stream_id);
        return;
    }
    guard ev.kind == ie::IrohEndpointEventKind.StreamReadable else { return; }
    let s_idx = alloc_disk_req_slot(srv, ev.conn_id, ev.stream_id);
    guard s_idx >= 0 && s_idx < srv.reqs.len else {
        srv.rejected_reqs += 1;
        send_disk_error_status(ep, ev.conn_id, ev.stream_id, DISK_BLOB_RESP_BAD_REQUEST);
        return;
    }
    let slot .= srv.reqs[s_idx];
    var tmp: u8[>..] = [];
    var fin = false;
    let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, tmp, fin);
    if n < 0 {
        slot.active = false;
        return;
    }
    if n > 0 && (n > tmp.len || !slot.buf.try_append(tmp[..n])) {
        slot.active = false;
        srv.rejected_reqs += 1;
        send_disk_error_status(ep, ev.conn_id, ev.stream_id, DISK_BLOB_RESP_BAD_REQUEST);
        return;
    }
    if fin {
        finish_disk_server_req(srv, store, ep, s_idx);
    }
}

// Pumps queued disk-to-stream chunk transfers across active QUIC streams.
fn disk_blob_server_step(srv: DiskBlobServer&, store: const DiskBlobStore&, ep: ie::Endpoint&) {
    for &t in srv.txs {
        if t.active && pump_disk_tx_slot(t, store, ep) {
            srv.completed_txs += 1;
        }
    }
}

fn fail_disk_transfer(cli: DiskBlobTransfer&) -> bool {
    if cli.staging.active {
        disk_stage_abort(cli.staging);
    }
    cli.failed = true;
    return false;
}

fn append_disk_client_rx(cli: DiskBlobTransfer&, tail: const u8[:]) -> i64, bool {
    if cli.rx_off > 0 {
        core::compact_wire_buffer(cli.rx_buf, cli.rx_off);
        cli.rx_off = 0;
    }
    let room = DISK_BLOB_MAX_CLIENT_RX - cli.rx_buf.len;
    guard room > 0 else { return 0, false; }
    let take = min(tail.len, room);
    guard take >= 0 && take <= tail.len else { return 0, false; }
    guard cli.rx_buf.try_append(tail[..take]) else { return 0, false; }
    return take, true;
}

fn finish_disk_client_eof(cli: DiskBlobTransfer&) -> bool {
    guard cli.got_header && cli.resp_status == DISK_BLOB_RESP_OK else { return false; }
    return cli.chunks_received == cli.hdr.chunk_count && cli.rx_off == cli.rx_buf.len;
}

fn disk_client_start_req(
    cli:             DiskBlobTransfer&,
    ep:              ie::Endpoint&,
    conn_id:         u64,
    req:             const DiskBlobRequest&,
    mode:            DiskTransferMode,
    has_size_expect: bool,
    expected_bytes:  u64,
    max_bytes:       u64 = 0,
) -> bool {
    let stream_id, ok_s = ie::endpoint_open_bidi_stream(ep, conn_id);
    guard ok_s else { return false; }
    var wire: u8[>..] = [];
    guard encode_disk_blob_req(req, wire) else { return false; }
    let nw, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, wire[..], true);
    guard ok_w && nw == wire.len else { return false; }
    cli = DiskBlobTransfer {
        mode:            mode,
        conn_id:         conn_id,
        stream_id:       stream_id,
        expected_hash:   req.hash,
        expected_start:  req.start_chunk,
        expected_count:  req.chunk_count,
        has_size_expect: has_size_expect,
        expected_bytes:  expected_bytes,
        max_bytes:       max_bytes,
        next_chunk_idx:  req.start_chunk,
        ..
    };
    return true;
}

// Starts a disk-staged download for a full blob (`BlobFormat.Raw`).
fn disk_client_start_blob(
    cli:     DiskBlobTransfer&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    hash:    const BlobHash&,
) -> bool {
    let req = DiskBlobRequest { kind: DiskBlobReqKind.Range, hash: hash, .. };
    return disk_client_start_req(cli, ep, conn_id, req, DiskTransferMode.ToStore, false, 0);
}

// Starts a disk-staged download enforcing an exact `expected_bytes` length (e.g. from manifest).
fn disk_client_start_blob_sized(
    cli:            DiskBlobTransfer&,
    ep:             ie::Endpoint&,
    conn_id:        u64,
    hash:           const BlobHash&,
    expected_bytes: u64,
) -> bool {
    let req = DiskBlobRequest { kind: DiskBlobReqKind.Range, hash: hash, .. };
    return disk_client_start_req(
        cli, ep, conn_id, req, DiskTransferMode.ToStore, true, expected_bytes,
    );
}
// Starts a disk-staged download for a `BlobFormat.HashSeq` `BlobCollection` manifest.
fn disk_client_start_collection_manifest(
    cli:     DiskBlobTransfer&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    hash:    const BlobHash&,
) -> bool {
    let req = DiskBlobRequest { kind: DiskBlobReqKind.Collection, hash: hash, .. };
    return disk_client_start_req(
        cli, ep, conn_id, req, DiskTransferMode.ToStore, false, 0, MAX_COLLECTION_WIRE_BYTES as u64,
    );
}

// Starts a single-chunk proof request (`DISK_BLOB_REQ_CHUNK_PROOF`) over `conn_id`.
fn disk_client_start_chunk_proof(
    cli:       DiskBlobTransfer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    hash:      const BlobHash&,
    chunk_idx: u64,
) -> bool {
    let req = DiskBlobRequest {
        kind:        DiskBlobReqKind.ChunkProof,
        hash:        hash,
        start_chunk: chunk_idx,
        chunk_count: 1,
    };
    return disk_client_start_req(cli, ep, conn_id, req, DiskTransferMode.SingleChunk, false, 0);
}

// Starts a verified range request (`DISK_BLOB_REQ_RANGE`) over `conn_id`.
fn disk_client_start_range(
    cli:       DiskBlobTransfer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    range_req: const DiskRangeReq&,
) -> bool {
    guard range_req.chunk_count > 0 && range_req.chunk_count <= DISK_MAX_RANGE_CHUNKS else {
        return false;
    }
    let req = DiskBlobRequest {
        kind:        DiskBlobReqKind.Range,
        hash:        range_req.hash,
        start_chunk: range_req.start_chunk,
        chunk_count: range_req.chunk_count,
    };
    return disk_client_start_req(cli, ep, conn_id, req, DiskTransferMode.RangeVerified, false, 0);
}

fn validate_client_resp_header(
    cli: const DiskBlobTransfer&,
    hdr: const DiskBlobRespWireHeader&,
) -> bool {
    guard hdr.start_chunk == cli.expected_start else { return false; }
    if cli.expected_count > 0 {
        guard hdr.chunk_count == cli.expected_count else { return false; }
    } else {
        guard hdr.start_chunk == 0 && hdr.chunk_count == bao_num_chunks(hdr.total_bytes) else {
            return false;
        }
    }
    if cli.has_size_expect {
        guard hdr.total_bytes == cli.expected_bytes else { return false; }
    }
    if cli.max_bytes > 0 {
        guard hdr.total_bytes > 0 && hdr.total_bytes <= cli.max_bytes else { return false; }
    }
    return true;
}

fn drain_disk_resp_header(cli: DiskBlobTransfer&, rem: const u8[:]) -> i64 {
    guard rem.len > 0 else { return DISK_DRAIN_NEED_MORE; }
    if rem[0] == DISK_BLOB_RESP_OK && rem.len < DISK_BLOB_HDR_WIRE_LEN {
        return DISK_DRAIN_NEED_MORE;
    }
    let hdr, used, ok_h = decode_disk_resp_header(rem);
    guard ok_h else { return DISK_DRAIN_ERROR; }
    cli.resp_status = hdr.status;
    cli.rx_off += used;
    guard hdr.status == DISK_BLOB_RESP_OK else { return DISK_DRAIN_ERROR; }
    guard validate_client_resp_header(cli, hdr) else { return DISK_DRAIN_ERROR; }
    cli.hdr = hdr;
    cli.got_header = true;
    return DISK_DRAIN_GOT_HEADER;
}

fn drain_disk_chunk_body(
    cli:       DiskBlobTransfer&,
    rem:       const u8[:],
    out_frame: DiskChunkFrame&,
) -> i64 {
    guard cli.chunks_received < cli.hdr.chunk_count else { return DISK_DRAIN_ERROR; }
    let wire_len, ok_len = peek_disk_chunk_frame_len(rem);
    guard ok_len else { return DISK_DRAIN_ERROR; }
    if wire_len == 0 { return DISK_DRAIN_NEED_MORE; }
    guard wire_len > 0 && wire_len <= rem.len else { return DISK_DRAIN_ERROR; }
    guard decode_disk_chunk_frame(rem[..wire_len], cli.hdr.total_bytes, out_frame) else {
        return DISK_DRAIN_ERROR;
    }
    guard out_frame.chunk_idx == cli.next_chunk_idx else { return DISK_DRAIN_ERROR; }
    cli.rx_off += wire_len;
    cli.chunks_received += 1;
    cli.next_chunk_idx += 1;
    return DISK_DRAIN_GOT_FRAME;
}

fn drain_one_disk_frame(cli: DiskBlobTransfer&, out_frame: DiskChunkFrame&) -> i64 {
    let off = cli.rx_off;
    guard off >= 0 && off <= cli.rx_buf.len else { return DISK_DRAIN_ERROR; }
    let rem = cli.rx_buf[off..];
    if rem.len == 0 { return DISK_DRAIN_NEED_MORE; }
    if !cli.got_header { return drain_disk_resp_header(cli, rem); }
    return drain_disk_chunk_body(cli, rem, out_frame);
}

fn drain_store_client_rx(cli: DiskBlobTransfer&, store: DiskBlobStore&) -> bool {
    var frame = DiskChunkFrame { .. };
    for _ in DISK_BLOB_MAX_CLIENT_RX {
        let st = drain_one_disk_frame(cli, frame);
        if st == DISK_DRAIN_NEED_MORE { break; }
        if st == DISK_DRAIN_ERROR { return fail_disk_transfer(cli); }
        if st == DISK_DRAIN_GOT_HEADER {
            let stg, ok_stg = disk_stage_open(store, cli.expected_hash, cli.hdr.total_bytes);
            guard ok_stg else { return fail_disk_transfer(cli); }
            cli.staging = stg;
        } else {
            guard disk_stage_append_verified_chunk(cli.staging, frame.data[..], frame.proof) else {
                return fail_disk_transfer(cli);
            }
        }
    }
    return true;
}
fn finalize_store_client_stream(cli: DiskBlobTransfer&, store: DiskBlobStore&) -> bool {
    guard finish_disk_client_eof(cli) else { return fail_disk_transfer(cli); }
    guard disk_stage_finalize(store, cli.staging) else { return fail_disk_transfer(cli); }
    cli.rx_buf.clear();
    cli.rx_off = 0;
    cli.done = true;
    return true;
}

fn feed_store_client_bytes(
    cli:   DiskBlobTransfer&,
    store: DiskBlobStore&,
    bytes: const u8[:],
    fin:   bool,
) -> bool {
    let total = bytes.len;
    var pos: i64 = 0;
    while pos < total {
        guard pos >= 0 && pos <= total else { return fail_disk_transfer(cli); }
        let take, ok_rx = append_disk_client_rx(cli, bytes[pos..]);
        guard ok_rx && take > 0 else { return fail_disk_transfer(cli); }
        pos += take;
        guard drain_store_client_rx(cli, store) else { return false; }
    }
    if fin {
        return finalize_store_client_stream(cli, store);
    }
    return true;
}

fn read_disk_client_stream_ev(
    cli:     DiskBlobTransfer&,
    ep:      ie::Endpoint&,
    ev:      const ie::IrohEndpointEvent&,
    out_tmp: u8[>..]&,
    out_fin: bool&,
) -> i64 {
    if (ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == ie::IrohEndpointEventKind.AuthRejected) && ev.conn_id == cli.conn_id {
        return -1;
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReset &&
        ev.conn_id == cli.conn_id && ev.stream_id == cli.stream_id {
        return -1;
    }
    guard ev.kind == ie::IrohEndpointEventKind.StreamReadable &&
        ev.conn_id == cli.conn_id && ev.stream_id == cli.stream_id else {
        return 0;
    }
    out_tmp.clear();
    out_fin = false;
    let n = ie::endpoint_stream_read(ep, cli.conn_id, cli.stream_id, out_tmp, out_fin);
    guard n >= 0 else { return -1; }
    return 1;
}

// Feeds one endpoint event into a disk-staged `DiskBlobTransfer`, writing verified chunks
// directly to `DiskBlobStaging` and finalizing into `store` only after root verification.
fn disk_client_on_event(
    cli:   DiskBlobTransfer&,
    store: DiskBlobStore&,
    ep:    ie::Endpoint&,
    ev:    const ie::IrohEndpointEvent&,
) -> bool {
    guard !cli.done && !cli.failed else { return !cli.failed; }
    guard cli.mode == DiskTransferMode.ToStore else { return fail_disk_transfer(cli); }
    var tmp: u8[>..] = [];
    var fin = false;
    let r = read_disk_client_stream_ev(cli, ep, ev, tmp, fin);
    if r == 0 { return true; }
    if r < 0 { return fail_disk_transfer(cli); }
    return feed_store_client_bytes(cli, store, tmp[..], fin);
}

fn drain_range_client_rx(
    cli:       DiskBlobTransfer&,
    out_bytes: u8[>..]&,
    out_proof: DiskChunkProof&,
) -> bool {
    let mark = out_bytes.len;
    var committed = false;
    defer if !committed {
        out_bytes.resize(mark);
        out_proof = DiskChunkProof { .. };
    };
    var frame = DiskChunkFrame { .. };
    for _ in DISK_BLOB_MAX_CLIENT_RX {
        let st = drain_one_disk_frame(cli, frame);
        if st == DISK_DRAIN_NEED_MORE { break; }
        if st == DISK_DRAIN_ERROR { return fail_disk_transfer(cli); }
        if st == DISK_DRAIN_GOT_FRAME {
            guard disk_verify_chunk_with_proof(
                cli.expected_hash, frame.chunk_idx, frame.data[..], frame.proof,
            ) else {
                return fail_disk_transfer(cli);
            }
            guard out_bytes.try_append(frame.data[..]) else {
                return fail_disk_transfer(cli);
            }
            out_proof = frame.proof;
        }
    }
    committed = true;
    return true;
}
fn feed_range_client_bytes(
    cli:       DiskBlobTransfer&,
    bytes:     const u8[:],
    fin:       bool,
    out_bytes: u8[>..]&,
    out_proof: DiskChunkProof&,
) -> bool {
    let mark = out_bytes.len;
    var committed = false;
    defer if !committed {
        out_bytes.resize(mark);
        out_proof = DiskChunkProof { .. };
    };
    let total = bytes.len;
    var pos: i64 = 0;
    while pos < total {
        guard pos >= 0 && pos <= total else { return fail_disk_transfer(cli); }
        let take, ok_rx = append_disk_client_rx(cli, bytes[pos..]);
        guard ok_rx && take > 0 else { return fail_disk_transfer(cli); }
        pos += take;
        guard drain_range_client_rx(cli, out_bytes, out_proof) else { return false; }
    }
    if fin {
        guard finish_disk_client_eof(cli) else { return fail_disk_transfer(cli); }
        cli.rx_buf.clear();
        cli.rx_off = 0;
        cli.done = true;
    }
    committed = true;
    return true;
}

// Feeds one endpoint event into a `SingleChunk` or `RangeVerified` `DiskBlobTransfer`.
fn disk_client_range_on_event(
    cli:       DiskBlobTransfer&,
    ep:        ie::Endpoint&,
    ev:        const ie::IrohEndpointEvent&,
    out_bytes: u8[>..]&,
    out_proof: DiskChunkProof&,
) -> bool {
    guard !cli.done && !cli.failed else { return !cli.failed; }
    guard cli.mode != DiskTransferMode.ToStore else { return fail_disk_transfer(cli); }
    let mark = out_bytes.len;
    var committed = false;
    defer if !committed {
        out_bytes.resize(mark);
        out_proof = DiskChunkProof { .. };
    };
    var tmp: u8[>..] = [];
    var fin = false;
    let r = read_disk_client_stream_ev(cli, ep, ev, tmp, fin);
    if r == 0 {
        committed = true;
        return true;
    }
    if r < 0 { return fail_disk_transfer(cli); }
    guard feed_range_client_bytes(cli, tmp[..], fin, out_bytes, out_proof) else { return false; }
    committed = true;
    return true;
}

fn has_verified_blob_with_size(
    store:      const DiskBlobStore&,
    hash:       const BlobHash&,
    size_bytes: u64,
) -> bool {
    guard disk_store_has_blob(store, hash) else { return false; }
    var obao_path: u8[..384] = [];
    guard disk_store_entry_path(store, hash, ".obao", obao_path) else { return false; }
    let hdr_bytes, ok_hdr = decode_obao_header(obao_path[..]);
    return ok_hdr && hdr_bytes == size_bytes;
}

fn advance_collection_download(
    dl:    DiskCollectionDownload&,
    store: const DiskBlobStore&,
    ep:    ie::Endpoint&,
) -> bool {
    let start_idx = dl.next_entry;
    let n_entries = dl.col.entries.len;
    guard start_idx >= 0 else { return false; }
    for idx in start_idx..n_entries {
        guard idx < dl.col.entries.len else { break; }
        let entry .= dl.col.entries[idx];
        if has_verified_blob_with_size(store, entry.hash, entry.size_bytes) {
            continue;
        }
        dl.next_entry = idx;
        guard disk_client_start_blob_sized(
            dl.xfer, ep, dl.conn_id, entry.hash, entry.size_bytes,
        ) else {
            dl.state = DiskCollectionState.Failed;
            return false;
        }
        return true;
    }
    dl.next_entry = n_entries;
    dl.state = DiskCollectionState.Complete;
    return true;
}
// Starts a recursive multi-blob download for a `BlobFormat.HashSeq` `BlobCollection` manifest.
fn disk_collection_download_start(
    dl:            DiskCollectionDownload&,
    ep:            ie::Endpoint&,
    conn_id:       u64,
    manifest_hash: const BlobHash&,
) -> bool {
    dl = DiskCollectionDownload {
        state:         DiskCollectionState.FetchingManifest,
        is_collection: true,
        conn_id:       conn_id,
        manifest_hash: manifest_hash,
        ..
    };
    guard disk_client_start_collection_manifest(dl.xfer, ep, conn_id, manifest_hash) else {
        dl.state = DiskCollectionState.Failed;
        return false;
    }
    return true;
}

// Starts a disk-staged download for either `BlobFormat.Raw` or `BlobFormat.HashSeq` tickets.
fn disk_ticket_download_start(
    dl:      DiskCollectionDownload&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    ticket:  const BlobTicket&,
) -> bool {
    if ticket.format == BlobFormat.HashSeq {
        return disk_collection_download_start(dl, ep, conn_id, ticket.hash);
    }
    dl = DiskCollectionDownload {
        state:         DiskCollectionState.FetchingEntry,
        is_collection: false,
        conn_id:       conn_id,
        manifest_hash: ticket.hash,
        ..
    };
    guard disk_client_start_blob(dl.xfer, ep, conn_id, ticket.hash) else {
        dl.state = DiskCollectionState.Failed;
        return false;
    }
    return true;
}

// Drives a `DiskCollectionDownload` through manifest fetch and sequential child blob transfers.
fn disk_collection_download_on_event(
    dl:    DiskCollectionDownload&,
    store: DiskBlobStore&,
    ep:    ie::Endpoint&,
    ev:    const ie::IrohEndpointEvent&,
) -> bool {
    if dl.state == DiskCollectionState.Complete { return true; }
    if dl.state == DiskCollectionState.Failed || dl.state == DiskCollectionState.Idle {
        return false;
    }
    guard disk_client_on_event(dl.xfer, store, ep, ev) else {
        dl.state = DiskCollectionState.Failed;
        return false;
    }
    if !dl.xfer.done { return true; }
    if dl.state == DiskCollectionState.FetchingManifest {
        let col, ok_col = collection_store_load(store, dl.manifest_hash);
        guard ok_col else {
            dl.state = DiskCollectionState.Failed;
            return false;
        }
        dl.col = col;
        dl.next_entry = 0;
        dl.state = DiskCollectionState.FetchingEntry;
        return advance_collection_download(dl, store, ep);
    }
    if !dl.is_collection {
        dl.state = DiskCollectionState.Complete;
        return true;
    }
    dl.next_entry += 1;
    return advance_collection_download(dl, store, ep);
}
