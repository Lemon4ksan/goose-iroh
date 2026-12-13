// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// BLAKE3 / Bao verified chunk streaming protocol (`IROH_BLOBS_ALPN`) over QUIC streams.
namespace iroh_blobs;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@main";
import base.endpoint_id;
import endpoint.endpoint;
import .ticket;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

// ALPN identifier for the `iroh-blobs` byte transfer protocol (`docs/concepts/protocol.rs`).
const IROH_BLOBS_ALPN:           const u8[:] = "/iroh-bytes/4";
const IROH_BLOBS_HANDLER_ID:     u32         = 4;
const BAO_CHUNK_LEN:             i64         = 1024;       // BLAKE3 §2 leaf chunk size
const BAO_PARENT_PAIR_LEN:       i64         = 64;         // Two 32-byte child chaining values
const BAO_HEADER_LEN:            i64         = 8;          // Little-endian u64 content byte length
const BAO_MAX_TREE_DEPTH:        i64         = 64;         // >= BLAKE3_MAX_DEPTH (54)
const IROH_BLOBS_MAX_BLOB_BYTES: i64         = 16777216;   // 16 MiB bounded in-memory limit
const IROH_BLOBS_MAX_STORE:      i64         = 128;
const IROH_BLOBS_MAX_SESSIONS:   i64         = 32;
const IROH_BLOBS_MAX_REQ_BYTES:  i64         = 128;
const IROH_BLOBS_TX_SLICE_BYTES: i64         = 16384;
const BLOB_REQ_TAG_GET:          u8          = 0;
const BLOB_GET_REQ_WIRE_LEN:     i64         = 34;         // 1 tag + 1 format + 32 hash
const BLOB_RESP_OK:              u8          = 0;
const BLOB_RESP_NOT_FOUND:       u8          = 1;
const BLOB_RESP_BAD_REQUEST:     u8          = 2;

// Streaming Bao verifier lifecycle states.
enum BaoVerifyState {
    NeedHeader,
    Verifying,
    Complete,
    Failed,
}

// Subtree verification obligation on the Bao pre-order stack.
struct BaoStackNode {
    start_chunk: u64    = 0,
    num_chunks:  u64    = 0,
    expected:    u8[32] = [0; 32],
    is_root:     bool   = false,
}

struct BaoBuildNode {
    start_chunk: u64    = 0,
    num_chunks:  u64    = 0,
    left_idx:    i64    = -1,
    right_idx:   i64    = -1,
    cv:          u8[32] = [0; 32],
    left_cv:     u8[32] = [0; 32],
    right_cv:    u8[32] = [0; 32],
}

// Incremental BLAKE3 Bao pre-order stream verifier.
struct BaoVerifier {
    state:         BaoVerifyState     = BaoVerifyState.NeedHeader,
    expected_root: BlobHash           = BlobHash { .. },
    max_bytes:     i64                = IROH_BLOBS_MAX_BLOB_BYTES,
    total_len:     u64                = 0,
    written_bytes: i64                = 0,
    stack:         BaoStackNode[..64] = [],
    rx_off:        i64                = 0,
    rx_buf:        u8[>..]            = [],
}

// Wire request for fetching a single blob (`BLOB_REQ_TAG_GET`).
struct BlobGetRequest {
    format: BlobFormat = BlobFormat.Raw,
    hash:   BlobHash   = BlobHash { .. },
}

// Stored immutable blob index entry pointing into `BlobStore.bao_arena`.
struct BlobEntryMeta {
    hash:        BlobHash = BlobHash { .. },
    format_mask: u8       = 0,
    bao_off:     i64      = 0,
    bao_len:     i64      = 0,
}

fn blob_format_bit(format: BlobFormat) -> u8 {
    return match format {
        Raw => 1,
        HashSeq => 2,
    };
}

// Bounded in-memory blob store keyed by 32-byte BLAKE3 hash with contiguous Bao arena.
struct BlobStore {
    entries:   BlobEntryMeta[..128] = [],
    bao_arena: u8[>..]              = [],
}

struct BlobServerReqSlot {
    active:    bool      = false,
    conn_id:   u64       = 0,
    stream_id: u64       = 0,
    buf:       u8[..128] = [],
}

struct BlobServerTxSlot {
    active:      bool = false,
    conn_id:     u64  = 0,
    stream_id:   u64  = 0,
    blob_idx:    i64  = -1,
    sent_status: bool = false,
    tx_off:      i64  = 0,
}

// Non-blocking server state handling `IROH_BLOBS_ALPN` stream requests.
struct BlobServer {
    reqs:          BlobServerReqSlot[..32] = [],
    txs:           BlobServerTxSlot[..32]  = [],
    completed_txs: i64                     = 0,
}

// Client-side transfer state for one `BlobGetRequest` over a QUIC stream.
struct BlobClientTransfer {
    conn_id:     u64         = 0,
    stream_id:   u64         = 0,
    got_status:  bool        = false,
    resp_status: u8          = 0,
    done:        bool        = false,
    failed:      bool        = false,
    verifier:    BaoVerifier = BaoVerifier { .. },
}

fn bao_words8_to_le(words: const u32[8]&, out: u8[32]&) {
    for i in 8 {
        core::write_le_u32_at(out[..], i * 4, words[i]);
    }
}

fn bao_hash_chunk(chunk_idx: u64, data: const u8[:], is_root: bool) -> u8[32] {
    var cs = core::blake3_new_chunk_state(core::BLAKE3_IV, chunk_idx, 0);
    core::blake3_chunk_update(cs, data);
    let out = core::blake3_chunk_output(cs);
    var res: u8[32] = [0; 32];
    if is_root {
        core::blake3_output_root_bytes(out, res[..]);
        return res;
    }
    let cv = core::blake3_output_cv(out);
    bao_words8_to_le(cv, res);
    return res;
}

fn bao_hash_parent(
    left_cv:  const u8[32]&,
    right_cv: const u8[32]&,
    is_root:  bool,
) -> u8[32] {
    var lw: u32[8] = [0; 8];
    var rw: u32[8] = [0; 8];
    core::blake3_words8_from_le(left_cv, lw);
    core::blake3_words8_from_le(right_cv, rw);
    let out = core::blake3_parent_output(lw, rw, core::BLAKE3_IV, 0);
    var res: u8[32] = [0; 32];
    if is_root {
        core::blake3_output_root_bytes(out, res[..]);
        return res;
    }
    let cv = core::blake3_output_cv(out);
    bao_words8_to_le(cv, res);
    return res;
}

fn bao_largest_pow2_lt(n: u64) -> u64 {
    var shift: i64 = 0;
    for k in 63 {
        let next = (1 as u64) << ((k + 1) as u64);
        if next >= n { break; }
        shift = k + 1;
    }
    return (1 as u64) << (shift as u64);
}

fn bao_num_chunks(byte_len: u64) -> u64 {
    if byte_len == 0 { return 1; }
    return ((byte_len - 1) / (BAO_CHUNK_LEN as u64)) + 1;
}

fn bao_build_tree_layout(total_chunks: u64, nodes: BaoBuildNode[>..]&) -> bool {
    nodes.clear();
    nodes.push(BaoBuildNode { start_chunk: 0, num_chunks: total_chunks, .. });
    var idx:   i64 = 0;
    var count: i64 = 1;
    while idx < count {
        guard idx < nodes.len else { return false; }
        let n = nodes[idx].num_chunks;
        if n >= 2 {
            let start = nodes[idx].start_chunk;
            let left_n = bao_largest_pow2_lt(n);
            let l_idx = count;
            nodes.push(BaoBuildNode { start_chunk: start, num_chunks: left_n, .. });
            let r_idx = count + 1;
            nodes.push(BaoBuildNode {
                start_chunk: start + left_n,
                num_chunks:  n - left_n,
                ..
            });
            guard idx < nodes.len else { return false; }
            let node .= nodes[idx];
            node.left_idx = l_idx;
            node.right_idx = r_idx;
            count += 2;
        }
        idx += 1;
    }
    return true;
}

fn bao_chunk_slice(data: const u8[:], start_chunk: u64) -> const u8[:], bool {
    let start_off = (start_chunk as i64) * BAO_CHUNK_LEN;
    let end_off = min(data.len, start_off + BAO_CHUNK_LEN);
    guard start_off >= 0 && start_off <= end_off && end_off <= data.len else { return "", false; }
    return data[start_off..end_off], true;
}

fn bao_eval_tree_hashes(data: const u8[:], nodes: BaoBuildNode[>..]&) {
    var i = nodes.len;
    while i > 0 {
        i -= 1;
        guard i < nodes.len else { return; }
        let is_root = i == 0;
        let node .= nodes[i];
        if node.num_chunks == 1 {
            let chunk, ok_c = bao_chunk_slice(data, node.start_chunk);
            guard ok_c else { return; }
            node.cv = bao_hash_chunk(node.start_chunk, chunk, is_root);
        } else {
            let lidx = node.left_idx;
            let ridx = node.right_idx;
            guard lidx >= 0 && lidx < nodes.len else { return; }
            let l_cv = nodes[lidx].cv;
            guard ridx >= 0 && ridx < nodes.len else { return; }
            let r_cv = nodes[ridx].cv;
            node.left_cv = l_cv;
            node.right_cv = r_cv;
            node.cv = bao_hash_parent(l_cv, r_cv, is_root);
        }
    }
}

fn bao_emit_preorder(
    data:    const u8[:],
    nodes:   const BaoBuildNode[>..]&,
    out_bao: u8[>..]&,
) -> bool {
    var len_le: u8[8] = [0; 8];
    core::write_le_u64_at(len_le[..], 0, data.len as u64);
    out_bao.append(len_le[..]);

    var stack: i64[..64] = [];
    guard stack.try_push(0) else { return false; }
    while stack.len > 0 {
        let nid = stack[stack.len - 1];
        stack.pop();
        guard nid >= 0 && nid < nodes.len else { return false; }
        let node .= nodes[nid];
        if node.num_chunks >= 2 {
            out_bao.append(node.left_cv[..]);
            out_bao.append(node.right_cv[..]);
            guard stack.try_push(node.right_idx) && stack.try_push(node.left_idx) else {
                return false;
            }
        } else {
            let chunk, ok_c = bao_chunk_slice(data, node.start_chunk);
            guard ok_c else { return false; }
            out_bao.append(chunk);
        }
    }
    return true;
}

// Encodes `data` into standard BLAKE3 Bao pre-order wire format and outputs its root `BlobHash`.
fn bao_encode(data: const u8[:], out_bao: u8[>..]&, out_hash: BlobHash&) -> bool {
    out_bao.clear();
    guard data.len >= 0 && data.len <= IROH_BLOBS_MAX_BLOB_BYTES else { return false; }

    var committed = false;
    defer if !committed { out_bao.clear(); };

    let total_chunks = bao_num_chunks(data.len as u64);
    var nodes: BaoBuildNode[>..] = [];
    guard bao_build_tree_layout(total_chunks, nodes) else { return false; }
    bao_eval_tree_hashes(data, nodes);
    guard bao_emit_preorder(data, nodes, out_bao) else { return false; }
    guard nodes.len > 0 else { return false; }
    out_hash = BlobHash { bytes: nodes[0].cv };
    committed = true;
    return true;
}

// Initializes an incremental `BaoVerifier` bounded by `max_bytes`.
fn bao_verifier_init(
    v: BaoVerifier&, expected_hash: const BlobHash&, max_bytes: i64 = IROH_BLOBS_MAX_BLOB_BYTES,
) -> bool {
    guard max_bytes >= 0 && max_bytes <= IROH_BLOBS_MAX_BLOB_BYTES else { return false; }
    v = BaoVerifier {
        state: BaoVerifyState.NeedHeader, expected_root: expected_hash, max_bytes: max_bytes, ..
    };
    return true;
}

fn bao_verifier_max_wire(max_bytes: i64) -> i64 {
    return BAO_HEADER_LEN + max_bytes + (max_bytes / 16) + 256;
}

fn bao_verifier_step_header(v: BaoVerifier&) -> bool {
    guard v.rx_off >= 0 && v.rx_off <= v.rx_buf.len - BAO_HEADER_LEN else { return false; }
    let total = core::read_le_u64(v.rx_buf[..], v.rx_off);
    v.rx_off += BAO_HEADER_LEN;
    guard total <= (v.max_bytes as u64) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    v.total_len = total;
    v.stack.clear();
    let root_node = BaoStackNode {
        start_chunk: 0,
        num_chunks:  bao_num_chunks(total),
        expected:    v.expected_root.bytes,
        is_root:     true,
    };
    guard v.stack.try_push(root_node) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    v.state = BaoVerifyState.Verifying;
    return true;
}

fn bao_verifier_step_parent(v: BaoVerifier&, top: const BaoStackNode&) -> bool {
    let off = v.rx_off;
    guard off >= 0 && off <= v.rx_buf.len - BAO_PARENT_PAIR_LEN else { return false; }
    let pair = v.rx_buf[off..off + BAO_PARENT_PAIR_LEN];
    var left_cv:  u8[32] = [0; 32];
    var right_cv: u8[32] = [0; 32];
    for i in 32 {
        left_cv[i] = pair[i];
        right_cv[i] = pair[32 + i];
    }
    let computed_hash = bao_hash_parent(left_cv, right_cv, top.is_root);
    guard core::ct_eq_bytes(computed_hash[..], top.expected[..]) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    v.rx_off = off + BAO_PARENT_PAIR_LEN;
    v.stack.pop();

    let left_n = bao_largest_pow2_lt(top.num_chunks);
    let r_node = BaoStackNode {
        start_chunk: top.start_chunk + left_n, num_chunks: top.num_chunks - left_n,
        expected:    right_cv, is_root: false,
    };
    let l_node = BaoStackNode {
        start_chunk: top.start_chunk, num_chunks: left_n, expected: left_cv, is_root: false,
    };
    guard v.stack.try_push(r_node) && v.stack.try_push(l_node) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    return true;
}

fn bao_verifier_step_leaf(v: BaoVerifier&, top: const BaoStackNode&, out_data: u8[>..]&) -> bool {
    let start_off = top.start_chunk * (BAO_CHUNK_LEN as u64);
    let rem = if v.total_len > start_off { v.total_len - start_off } else { 0 };
    let want = min(BAO_CHUNK_LEN, rem as i64);
    let off = v.rx_off;
    guard want >= 0 && off >= 0 && off <= v.rx_buf.len else { return false; }
    let tail = v.rx_buf[off..];
    guard want <= BAO_CHUNK_LEN && want <= tail.len else { return false; }
    let chunk_slice = tail[..want];
    let computed_hash = bao_hash_chunk(top.start_chunk, chunk_slice, top.is_root);
    guard core::ct_eq_bytes(computed_hash[..], top.expected[..]) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    out_data.append(chunk_slice);
    v.written_bytes += want;
    v.rx_off = off + want;
    v.stack.pop();
    return true;
}

fn bao_verifier_append_rx(v: BaoVerifier&, chunk: const u8[:]) -> bool {
    guard chunk.len > 0 else { return true; }
    if v.state == BaoVerifyState.Complete {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    guard v.rx_buf.len + chunk.len <= bao_verifier_max_wire(v.max_bytes) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    v.rx_buf.append(chunk);
    return true;
}

fn bao_verifier_pump_stack(v: BaoVerifier&, out_data: u8[>..]&) {
    while v.state == BaoVerifyState.Verifying {
        if v.stack.len == 0 {
            v.state = BaoVerifyState.Complete;
            break;
        }
        let top = v.stack[v.stack.len - 1];
        let progressed = if top.num_chunks >= 2 {
            bao_verifier_step_parent(v, top)
        } else {
            bao_verifier_step_leaf(v, top, out_data)
        };
        if !progressed { break; }
    }
    if v.state == BaoVerifyState.Verifying && v.stack.len == 0 {
        v.state = BaoVerifyState.Complete;
    }
}

// Feeds incoming Bao stream bytes into `v`, appending verified chunks to `out_data`.
// Returns `false` immediately on cryptographic mismatch or capacity violation.
fn bao_verifier_feed(v: BaoVerifier&, chunk: const u8[:], out_data: u8[>..]&) -> bool {
    guard v.state != BaoVerifyState.Failed else { return false; }
    guard bao_verifier_append_rx(v, chunk) else { return false; }
    if v.state == BaoVerifyState.NeedHeader && !bao_verifier_step_header(v) {
        return v.state != BaoVerifyState.Failed;
    }
    bao_verifier_pump_stack(v, out_data);
    if v.rx_off > 0 {
        core::compact_wire_buffer(v.rx_buf, v.rx_off);
        v.rx_off = 0;
    }
    return v.state != BaoVerifyState.Failed;
}

// Finalizes verification at EOF, rejecting truncated or trailing-garbage streams.
fn bao_verifier_finish(v: BaoVerifier&, out_data: u8[>..]&) -> bool {
    guard bao_verifier_feed(v, "", out_data) else { return false; }
    guard v.state == BaoVerifyState.Complete && v.rx_buf.len == 0 else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    return v.written_bytes == (v.total_len as i64);
}

// Decodes and cryptographically verifies a complete Bao pre-order byte slice into `out_data`.
//
// Example:
//   bao_decode_verified(bao_wire, expected_hash, 4096, out) -> true
fn bao_decode_verified(
    bao_bytes:     const u8[:],
    expected_hash: const BlobHash&,
    max_bytes:     i64,
    out_data:      u8[>..]&,
) -> bool {
    out_data.clear();
    var committed = false;
    defer if !committed { out_data.clear(); };

    var v = BaoVerifier { .. };
    guard bao_verifier_init(v, expected_hash, max_bytes) else { return false; }
    guard bao_verifier_feed(v, bao_bytes, out_data) && bao_verifier_finish(v, out_data) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes a `BlobGetRequest` (`[tag=0x00][format: u8][32B hash]`) into `out`.
fn encode_blob_get_req(req: const BlobGetRequest&, out: u8[>..]&) -> bool {
    out.clear();
    out.push(BLOB_REQ_TAG_GET);
    out.push(if req.format == BlobFormat.HashSeq { 1 } else { 0 });
    out.append(req.hash.bytes[..]);
    return true;
}

// Decodes a 34-byte `BlobGetRequest` frame.
//
// Example:
//   decode_blob_get_req([0x00, 0x00, <32B hash>]) -> BlobGetRequest { .. }, true
fn decode_blob_get_req(raw: const u8[:]) -> BlobGetRequest, bool {
    guard raw.len == BLOB_GET_REQ_WIRE_LEN && raw[0] == BLOB_REQ_TAG_GET else {
        return BlobGetRequest { .. }, false;
    }
    var fmt = BlobFormat.Raw;
    if raw[1] == 1 {
        fmt = BlobFormat.HashSeq;
    } else if raw[1] != 0 {
        return BlobGetRequest { .. }, false;
    }
    var hash = BlobHash { .. };
    for i in BLOB_HASH_LEN { hash.bytes[i] = raw[2 + i]; }
    return BlobGetRequest { format: fmt, hash: hash }, true;
}

// Finds the index of `hash` inside `store`, or `-1` when missing.
fn blob_store_find(store: const BlobStore&, hash: const BlobHash&) -> i64 {
    for &e, i in store.entries {
        if core::ct_eq_bytes(e.hash.bytes[..], hash.bytes[..]) { return i; }
    }
    return -1;
}

// Hashes `data` with BLAKE3, builds its Bao tree, and inserts it into `store`.
fn blob_store_add(
    store:    BlobStore&,
    data:     const u8[:],
    format:   BlobFormat,
    out_hash: BlobHash&,
) -> bool {
    var bao_wire: u8[>..] = [];
    var hash = BlobHash { .. };
    guard bao_encode(data, bao_wire, hash) else { return false; }

    let existing = blob_store_find(store, hash);
    if existing >= 0 && existing < store.entries.len {
        store.entries[existing].format_mask |= blob_format_bit(format);
        out_hash = hash;
        return true;
    }
    guard store.entries.len < IROH_BLOBS_MAX_STORE else { return false; }

    let off = store.bao_arena.len;
    let meta = BlobEntryMeta {
        hash:        hash,
        format_mask: blob_format_bit(format),
        bao_off:     off,
        bao_len:     bao_wire.len,
    };
    guard store.entries.try_push(meta) else { return false; }
    store.bao_arena.append(bao_wire[..]);
    out_hash = hash;
    return true;
}

// Packs `hashes` into a `BlobFormat.HashSeq` metadata blob and adds it to `store`.
fn blob_store_add_hash_seq(
    store:    BlobStore&,
    hashes:   const BlobHash[:],
    out_hash: BlobHash&,
) -> bool {
    guard hashes.len * BLOB_HASH_LEN <= IROH_BLOBS_MAX_BLOB_BYTES else { return false; }
    var raw: u8[>..] = [];
    for &h in hashes {
        raw.append(h.bytes[..]);
    }
    return blob_store_add(store, raw[..], BlobFormat.HashSeq, out_hash);
}

fn find_blob_req_slot(srv: const BlobServer&, conn_id: u64, stream_id: u64) -> i64 {
    for &r, i in srv.reqs {
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id { return i; }
    }
    return -1;
}

fn alloc_blob_req_slot(srv: BlobServer&, conn_id: u64, stream_id: u64) -> i64 {
    let existing = find_blob_req_slot(srv, conn_id, stream_id);
    if existing >= 0 { return existing; }
    let fresh = BlobServerReqSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
    for &r, i in srv.reqs {
        if !r.active {
            r = fresh;
            return i;
        }
    }
    guard srv.reqs.len < IROH_BLOBS_MAX_SESSIONS else { return -1; }
    let idx = srv.reqs.len;
    return if srv.reqs.try_push(fresh) { idx } else { -1 };
}

fn queue_blob_tx_slot(srv: BlobServer&, conn_id: u64, stream_id: u64, blob_idx: i64) -> bool {
    let slot = BlobServerTxSlot {
        active: true, conn_id: conn_id, stream_id: stream_id, blob_idx: blob_idx, ..
    };
    for &t in srv.txs {
        if !t.active {
            t = slot;
            return true;
        }
    }
    guard srv.txs.len < IROH_BLOBS_MAX_SESSIONS else { return false; }
    return srv.txs.try_push(slot);
}

fn blob_store_entry_bao(store: const BlobStore&, bidx: i64) -> const u8[:], bool {
    guard bidx >= 0 && bidx < store.entries.len else { return "", false; }
    let meta .= store.entries[bidx];
    let off0 = meta.bao_off;
    let blen = meta.bao_len;
    guard off0 >= 0 && off0 <= store.bao_arena.len else { return "", false; }
    let bao_tail = store.bao_arena[off0..];
    guard blen >= 0 && blen <= bao_tail.len else { return "", false; }
    return bao_tail[..blen], true;
}

fn send_blob_ok_status(slot: BlobServerTxSlot&, ep: ie::Endpoint&) -> bool {
    if slot.sent_status { return true; }
    let hdr: u8[1] = [BLOB_RESP_OK];
    let nw, ok_w = ie::endpoint_stream_write(ep, slot.conn_id, slot.stream_id, hdr[..], false);
    guard ok_w else { slot.active = false; return false; }
    if nw == 0 { return false; }
    slot.sent_status = true;
    return true;
}

fn pump_blob_tx_body(slot: BlobServerTxSlot&, ep: ie::Endpoint&, bao: const u8[:]) -> bool {
    let bao_len = bao.len;
    var off = slot.tx_off;
    guard off >= 0 else { slot.active = false; return false; }
    while off < bao_len {
        guard off >= 0 && off <= bao.len else { break; }
        let take = min(bao_len - off, IROH_BLOBS_TX_SLICE_BYTES);
        let tail = bao[off..];
        guard take > 0 && take <= tail.len else { break; }
        let fin = off + take == bao_len;
        let nw, ok_w = ie::endpoint_stream_write(
            ep, slot.conn_id, slot.stream_id, tail[..take], fin,
        );
        guard ok_w else { slot.active = false; return false; }
        if nw <= 0 { break; }
        off += nw;
        slot.tx_off = off;
        if fin && off == bao_len { slot.active = false; return true; }
    }
    return false;
}

fn pump_blob_tx_slot(slot: BlobServerTxSlot&, store: const BlobStore&, ep: ie::Endpoint&) -> bool {
    guard slot.active else { return false; }
    let bao, ok_bao = blob_store_entry_bao(store, slot.blob_idx);
    guard ok_bao else { slot.active = false; return false; }
    guard send_blob_ok_status(slot, ep) else { return false; }
    return pump_blob_tx_body(slot, ep, bao);
}

fn send_blob_error_status(ep: ie::Endpoint&, conn_id: u64, stream_id: u64, code: u8) {
    let err_b: u8[1] = [code];
    let _, _ = ie::endpoint_stream_write(ep, conn_id, stream_id, err_b[..], true);
}

fn finish_blob_server_req(
    srv:      BlobServer&,
    store:    const BlobStore&,
    ep:       ie::Endpoint&,
    slot_idx: i64,
) {
    guard slot_idx >= 0 && slot_idx < srv.reqs.len else { return; }
    let rslot .= srv.reqs[slot_idx];
    let conn_id = rslot.conn_id;
    let stream_id = rslot.stream_id;
    let req, ok_req = decode_blob_get_req(rslot.buf[..]);
    rslot.active = false;
    guard ok_req else {
        send_blob_error_status(ep, conn_id, stream_id, BLOB_RESP_BAD_REQUEST);
        return;
    }
    let b_idx = blob_store_find(store, req.hash);
    guard b_idx >= 0 && b_idx < store.entries.len
        && (store.entries[b_idx].format_mask & blob_format_bit(req.format)) != 0 else {
        send_blob_error_status(ep, conn_id, stream_id, BLOB_RESP_NOT_FOUND);
        return;
    }
    guard queue_blob_tx_slot(srv, conn_id, stream_id, b_idx) else {
        send_blob_error_status(ep, conn_id, stream_id, BLOB_RESP_BAD_REQUEST);
        return;
    }
    blob_server_step(srv, store, ep);
}

fn drop_blob_conn_slots(srv: BlobServer&, conn_id: u64) {
    for &r in srv.reqs {
        if r.conn_id == conn_id { r.active = false; }
    }
    for &t in srv.txs {
        if t.conn_id == conn_id { t.active = false; }
    }
}

fn drop_blob_stream_slots(srv: BlobServer&, conn_id: u64, stream_id: u64) {
    for &r in srv.reqs {
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id { r.active = false; }
    }
    for &t in srv.txs {
        if t.active && t.conn_id == conn_id && t.stream_id == stream_id { t.active = false; }
    }
}

// Processes one endpoint event destined for `IROH_BLOBS_ALPN`.
fn blob_server_on_event(
    srv:   BlobServer&,
    store: const BlobStore&,
    ep:    ie::Endpoint&,
    ev:    const ie::IrohEndpointEvent&,
) {
    if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        drop_blob_conn_slots(srv, ev.conn_id);
        return;
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReset {
        drop_blob_stream_slots(srv, ev.conn_id, ev.stream_id);
        return;
    }
    guard ev.kind == ie::IrohEndpointEventKind.StreamReadable else { return; }
    let s_idx = alloc_blob_req_slot(srv, ev.conn_id, ev.stream_id);
    guard s_idx >= 0 && s_idx < srv.reqs.len else {
        send_blob_error_status(ep, ev.conn_id, ev.stream_id, BLOB_RESP_BAD_REQUEST);
        return;
    }
    var tmp: u8[>..] = [];
    var fin = false;
    let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, tmp, fin);
    if n < 0 {
        if s_idx >= 0 && s_idx < srv.reqs.len {
            srv.reqs[s_idx].active = false;
        }
        return;
    }
    if n > 0 && n <= tmp.len && s_idx >= 0 && s_idx < srv.reqs.len {
        let rslot .= srv.reqs[s_idx];
        if !rslot.buf.try_append(tmp[..n]) {
            rslot.active = false;
            send_blob_error_status(ep, ev.conn_id, ev.stream_id, BLOB_RESP_BAD_REQUEST);
            return;
        }
    }
    if fin {
        finish_blob_server_req(srv, store, ep, s_idx);
    }
}

// Flushes queued Bao responses across flow-controlled QUIC streams.
fn blob_server_step(srv: BlobServer&, store: const BlobStore&, ep: ie::Endpoint&) {
    for &t in srv.txs {
        if t.active && pump_blob_tx_slot(t, store, ep) {
            srv.completed_txs += 1;
        }
    }
}

// Opens a bidirectional QUIC stream on `conn_id` and transmits `req`.
fn blob_client_start(
    cli:       BlobClientTransfer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    req:       const BlobGetRequest&,
    max_bytes: i64 = IROH_BLOBS_MAX_BLOB_BYTES,
) -> bool {
    var verifier = BaoVerifier { .. };
    guard bao_verifier_init(verifier, req.hash, max_bytes) else { return false; }
    var wire: u8[>..] = [];
    guard encode_blob_get_req(req, wire) else { return false; }

    let stream_id, ok_s = ie::endpoint_open_bidi_stream(ep, conn_id);
    guard ok_s else { return false; }
    let nw, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, wire[..], true);
    guard ok_w && nw == wire.len else { return false; }

    cli = BlobClientTransfer {
        conn_id: conn_id, stream_id: stream_id, verifier: copy(verifier), ..
    };
    return true;
}

fn handle_client_blob_bytes(
    cli:      BlobClientTransfer&,
    bytes:    const u8[:],
    fin:      bool,
    out_data: u8[>..]&,
) -> bool {
    var payload = bytes;
    if !cli.got_status {
        if payload.len == 0 {
            if fin { cli.failed = true; }
            return !cli.failed;
        }
        cli.got_status = true;
        cli.resp_status = payload[0];
        payload = payload[1..];
        if cli.resp_status != BLOB_RESP_OK {
            cli.failed = true;
            return false;
        }
    }
    if payload.len > 0 && !bao_verifier_feed(cli.verifier, payload, out_data) {
        cli.failed = true;
        return false;
    }
    if fin {
        if !bao_verifier_finish(cli.verifier, out_data) {
            cli.failed = true;
            return false;
        }
        cli.done = true;
    }
    return true;
}

// Feeds endpoint events into `cli`, appending verified bytes to `out_data`.
// Returns `true` while the transfer remains valid or complete.
fn blob_client_on_event(
    cli:      BlobClientTransfer&,
    ep:       ie::Endpoint&,
    ev:       const ie::IrohEndpointEvent&,
    out_data: u8[>..]&,
) -> bool {
    guard !cli.done && !cli.failed else { return !cli.failed; }
    if (ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == ie::IrohEndpointEventKind.AuthRejected) && ev.conn_id == cli.conn_id {
        cli.failed = true;
        return false;
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReset &&
        ev.conn_id == cli.conn_id && ev.stream_id == cli.stream_id {
        cli.failed = true;
        return false;
    }
    guard ev.kind == ie::IrohEndpointEventKind.StreamReadable &&
        ev.conn_id == cli.conn_id && ev.stream_id == cli.stream_id else {
        return true;
    }
    var tmp: u8[>..] = [];
    var fin = false;
    let n = ie::endpoint_stream_read(ep, cli.conn_id, cli.stream_id, tmp, fin);
    if n < 0 {
        cli.failed = true;
        return false;
    }
    let take = min(n, tmp.len);
    return handle_client_blob_bytes(cli, tmp[..take], fin, out_data);
}
