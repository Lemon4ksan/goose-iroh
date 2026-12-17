// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// BLAKE3 / 16 KiB Bao-tree verified chunk-group streaming protocol (`/iroh-bytes/4`).
namespace iroh_blobs;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import endpoint.endpoint;
import .ticket;
import .blobs_wire;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

// Upstream `iroh-blobs` tree parameters (`IROH_BLOCK_SIZE = 16 KiB = 16 * 1024 B`).
const BAO_CHUNK_LEN:             i64 = 1024;
const BAO_CHUNK_GROUP_CHUNKS:    i64 = 16;
const BAO_CHUNK_GROUP_LEN:       i64 = BAO_CHUNK_LEN * BAO_CHUNK_GROUP_CHUNKS;
const BAO_PARENT_PAIR_LEN:       i64 = 64;
const BAO_HEADER_LEN:            i64 = 8;
const BAO_MAX_TREE_DEPTH:        i64 = 64;
const IROH_BLOBS_MAX_BLOB_BYTES: i64 = 16777216;
const IROH_BLOBS_MAX_STORE:      i64 = 128;
const IROH_BLOBS_MAX_SESSIONS:   i64 = 32;
const IROH_BLOBS_MAX_REQ_BYTES:  i64 = 1024;
const IROH_BLOBS_TX_SLICE_BYTES: i64 = 16384;

// Streaming Bao verifier lifecycle states.
enum BaoVerifyState {
    NeedHeader,
    Verifying,
    Complete,
    Failed,
}

// Subtree verification obligation on the 16 KiB chunk-group Bao pre-order stack.
struct BaoStackNode {
    start_group: u64    = 0,
    num_groups:  u64    = 0,
    expected:    u8[32] = [0; 32],
    is_root:     bool   = false,
}

struct BaoBuildNode {
    start_group: u64    = 0,
    num_groups:  u64    = 0,
    left_idx:    i64    = -1,
    right_idx:   i64    = -1,
    cv:          u8[32] = [0; 32],
    left_cv:     u8[32] = [0; 32],
    right_cv:    u8[32] = [0; 32],
}

// Incremental BLAKE3 Bao-tree pre-order stream verifier.
struct BaoVerifier {
    state:         BaoVerifyState     = BaoVerifyState.NeedHeader,
    expected_root: BlobHash           = BlobHash { .. },
    spec:          BlobRangeSpec      = BlobRangeSpec { .. },
    max_bytes:     i64                = IROH_BLOBS_MAX_BLOB_BYTES,
    total_len:     u64                = 0,
    written_bytes: i64                = 0,
    stack:         BaoStackNode[..64] = [],
    rx_off:        i64                = 0,
    rx_buf:        u8[>..]            = [],
}

// Stored immutable blob index entry pointing into `BlobStore.data_arena`.
struct BlobEntryMeta {
    hash:        BlobHash = BlobHash { .. },
    format_mask: u8       = 0,
    data_off:    i64      = 0,
    data_len:    i64      = 0,
}

fn blob_format_bit(format: BlobFormat) -> u8 {
    return match format {
        Raw => 1,
        HashSeq => 2,
    };
}

// Bounded in-memory blob store keyed by 32-byte BLAKE3 hash.
struct BlobStore {
    entries:    BlobEntryMeta[..128] = [],
    data_arena: u8[>..]              = [],
}

struct BlobServerReqSlot {
    active:    bool       = false,
    conn_id:   u64        = 0,
    stream_id: u64        = 0,
    buf:       u8[..1024] = [],
}

struct BlobServerTxSlot {
    active:    bool = false,
    conn_id:   u64  = 0,
    stream_id: u64  = 0,
    tx_off:    i64  = 0,
    arena_off: i64  = 0,
    arena_len: i64  = 0,
}

// Non-blocking server state handling `IROH_BLOBS_ALPN` (`/iroh-bytes/4`) streams.
struct BlobServer {
    reqs:          BlobServerReqSlot[..32] = [],
    txs:           BlobServerTxSlot[..32]  = [],
    completed_txs: i64                     = 0,
    tx_arena:      u8[>..]                 = [],
}

// Client-side transfer state for `Get` (single/range) and `GetMany` (`/iroh-bytes/4`) streams.
struct BlobClientTransfer {
    conn_id:      u64                 = 0,
    stream_id:    u64                 = 0,
    targets:      BlobHash[..16]      = [],
    target_specs: BlobRangeSpec[..16] = [],
    target_idx:   i64                 = 0,
    blob_offsets: i64[..16]           = [],
    blob_lens:    i64[..16]           = [],
    not_found:    bool                = false,
    done:         bool                = false,
    failed:       bool                = false,
    verifier:     BaoVerifier         = BaoVerifier { .. },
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

fn bao_pop_merge_pair(stack: u8[32][..8]&, is_root: bool) -> bool {
    guard stack.len >= 2 else { return false; }
    let r = stack[stack.len - 1];
    let l = stack[stack.len - 2];
    stack.pop();
    stack.pop();
    return stack.try_push(bao_hash_parent(l, r, is_root));
}

fn bao_fold_chunk_step(stack: u8[32][..8]&, count_plus1: u64, has_more: bool) {
    var total = count_plus1;
    while (total & 1) == 0 && (has_more || stack.len > 2) {
        if !bao_pop_merge_pair(stack, false) { break; }
        total >>= 1;
    }
}

fn bao_hash_chunk_group(start_chunk: u64, data: const u8[:], is_root: bool) -> u8[32] {
    if data.len <= BAO_CHUNK_LEN { return bao_hash_chunk(start_chunk, data, is_root); }
    let n = ((data.len - 1) / BAO_CHUNK_LEN) + 1;
    var stack: u8[32][..8] = [];
    for j in n {
        let s = j * BAO_CHUNK_LEN;
        let e = min(data.len, s + BAO_CHUNK_LEN);
        let cv = bao_hash_chunk(start_chunk + (j as u64), data[s..e], false);
        let _ = stack.try_push(cv);
        bao_fold_chunk_step(stack, (j + 1) as u64, j + 1 < n);
    }
    while stack.len > 1 {
        let merge_root = is_root && stack.len == 2;
        if !bao_pop_merge_pair(stack, merge_root) { break; }
    }
    return if stack.len > 0 { stack[0] } else { [0; 32] };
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

fn bao_num_groups(byte_len: u64) -> u64 {
    if byte_len == 0 { return 1; }
    return ((byte_len - 1) / (BAO_CHUNK_GROUP_LEN as u64)) + 1;
}

fn bao_group_slice(data: const u8[:], start_group: u64) -> const u8[:], bool {
    let start_off = (start_group as i64) * BAO_CHUNK_GROUP_LEN;
    let end_off = min(data.len, start_off + BAO_CHUNK_GROUP_LEN);
    guard start_off >= 0 && start_off <= end_off && end_off <= data.len else { return "", false; }
    return data[start_off..end_off], true;
}

fn bao_build_tree_layout(total_groups: u64, nodes: BaoBuildNode[>..]&) -> bool {
    nodes.clear();
    nodes.push(BaoBuildNode { start_group: 0, num_groups: total_groups, .. });
    var idx:   i64 = 0;
    var count: i64 = 1;
    while idx < count {
        guard idx < nodes.len else { return false; }
        let n = nodes[idx].num_groups;
        if n >= 2 {
            let start = nodes[idx].start_group;
            let left_g = bao_largest_pow2_lt(n);
            let l_idx = count;
            nodes.push(BaoBuildNode { start_group: start, num_groups: left_g, .. });
            let r_idx = count + 1;
            nodes.push(BaoBuildNode {
                start_group: start + left_g,
                num_groups:  n - left_g,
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

fn bao_eval_tree_hashes(data: const u8[:], nodes: BaoBuildNode[>..]&) {
    var i = nodes.len;
    while i > 0 {
        i -= 1;
        guard i < nodes.len else { return; }
        let is_root = i == 0;
        let node .= nodes[i];
        if node.num_groups == 1 {
            let group_bytes, ok_g = bao_group_slice(data, node.start_group);
            guard ok_g else { return; }
            let sch = node.start_group * (BAO_CHUNK_GROUP_CHUNKS as u64);
            node.cv = bao_hash_chunk_group(sch, group_bytes, is_root);
        } else {
            let lidx = node.left_idx;
            let ridx = node.right_idx;
            guard lidx >= 0 && lidx < nodes.len && ridx >= 0 && ridx < nodes.len else { return; }
            let l_cv = nodes[lidx].cv;
            let r_cv = nodes[ridx].cv;
            node.left_cv = l_cv;
            node.right_cv = r_cv;
            node.cv = bao_hash_parent(l_cv, r_cv, is_root);
        }
    }
}

fn bao_node_overlaps_spec(
    node:         const BaoBuildNode&,
    spec:         const BlobRangeSpec&,
    total_chunks: u64,
) -> bool {
    let lo = node.start_group * (BAO_CHUNK_GROUP_CHUNKS as u64);
    let end_unclamped = (node.start_group + node.num_groups) * (BAO_CHUNK_GROUP_CHUNKS as u64);
    let hi = if end_unclamped < total_chunks { end_unclamped } else { total_chunks };
    return blob_range_spec_overlaps(spec, lo, hi, total_chunks);
}

fn bao_emit_preorder_spec(
    data:    const u8[:],
    nodes:   const BaoBuildNode[>..]&,
    spec:    const BlobRangeSpec&,
    out_bao: u8[>..]&,
) -> bool {
    let total_chunks = bao_num_chunks(data.len as u64);
    guard blob_range_spec_overlaps(spec, 0, total_chunks, total_chunks) else { return true; }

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
        if !bao_node_overlaps_spec(node, spec, total_chunks) { continue; }
        if node.num_groups >= 2 {
            out_bao.append(node.left_cv[..]);
            out_bao.append(node.right_cv[..]);
            guard stack.try_push(node.right_idx) && stack.try_push(node.left_idx) else {
                return false;
            }
        } else {
            let group_bytes, ok_g = bao_group_slice(data, node.start_group);
            guard ok_g else { return false; }
            out_bao.append(group_bytes);
        }
    }
    return true;
}

// Appends Bao-tree proof/leaf bytes for `data` matching `spec` onto `out_bao`.
fn bao_encode_spec_append(
    data:     const u8[:],
    spec:     const BlobRangeSpec&,
    out_bao:  u8[>..]&,
    out_hash: BlobHash&,
) -> bool {
    guard data.len >= 0 && data.len <= IROH_BLOBS_MAX_BLOB_BYTES else { return false; }
    let saved_len = out_bao.len;
    var committed = false;
    defer if !committed { out_bao.resize(saved_len); };

    let total_groups = bao_num_groups(data.len as u64);
    var nodes: BaoBuildNode[>..] = [];
    guard bao_build_tree_layout(total_groups, nodes) else { return false; }
    bao_eval_tree_hashes(data, nodes);
    guard bao_emit_preorder_spec(data, nodes, spec, out_bao) else { return false; }
    guard nodes.len > 0 else { return false; }
    out_hash = BlobHash { bytes: nodes[0].cv };
    committed = true;
    return true;
}

// Encodes `data` into 16 KiB Bao-tree pre-order wire format and outputs its BLAKE3 `BlobHash`.
fn bao_encode(data: const u8[:], out_bao: u8[>..]&, out_hash: BlobHash&) -> bool {
    out_bao.clear();
    let sp = blob_range_spec_all();
    return bao_encode_spec_append(data, sp, out_bao, out_hash);
}

// Initializes an incremental `BaoVerifier` for a custom `BlobRangeSpec` bounded by `max_bytes`.
fn bao_verifier_init_spec(
    v:             BaoVerifier&,
    expected_hash: const BlobHash&,
    spec:          const BlobRangeSpec&,
    max_bytes:     i64 = IROH_BLOBS_MAX_BLOB_BYTES,
) -> bool {
    guard max_bytes >= 0 && max_bytes <= IROH_BLOBS_MAX_BLOB_BYTES else { return false; }
    let root_copy = expected_hash;
    let spec_copy = spec;
    v = BaoVerifier {
        state:         BaoVerifyState.NeedHeader,
        expected_root: root_copy,
        spec:          spec_copy,
        max_bytes:     max_bytes,
        ..
    };
    return true;
}

// Initializes an incremental `BaoVerifier` for a full blob bounded by `max_bytes`.
fn bao_verifier_init(
    v: BaoVerifier&, expected_hash: const BlobHash&, max_bytes: i64 = IROH_BLOBS_MAX_BLOB_BYTES,
) -> bool {
    let sp = blob_range_spec_all();
    return bao_verifier_init_spec(v, expected_hash, sp, max_bytes);
}

fn bao_verifier_max_wire(max_bytes: i64) -> i64 {
    return BAO_HEADER_LEN + max_bytes + (max_bytes / 256) + 256;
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
    let total_chunks = bao_num_chunks(total);
    if blob_range_spec_overlaps(v.spec, 0, total_chunks, total_chunks) {
        let root_node = BaoStackNode {
            start_group: 0,
            num_groups:  bao_num_groups(total),
            expected:    v.expected_root.bytes,
            is_root:     true,
        };
        guard v.stack.try_push(root_node) else {
            v.state = BaoVerifyState.Failed;
            return false;
        }
    }
    v.state = BaoVerifyState.Verifying;
    return true;
}

fn bao_stack_overlaps(
    spec:         const BlobRangeSpec&,
    start_group:  u64,
    num_groups:   u64,
    total_chunks: u64,
) -> bool {
    let lo = start_group * (BAO_CHUNK_GROUP_CHUNKS as u64);
    let hi_raw = (start_group + num_groups) * (BAO_CHUNK_GROUP_CHUNKS as u64);
    let hi = if hi_raw < total_chunks { hi_raw } else { total_chunks };
    return blob_range_spec_overlaps(spec, lo, hi, total_chunks);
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

    let total_chunks = bao_num_chunks(v.total_len);
    let left_g = bao_largest_pow2_lt(top.num_groups);
    let right_g = top.num_groups - left_g;
    if bao_stack_overlaps(v.spec, top.start_group + left_g, right_g, total_chunks) {
        let r_node = BaoStackNode {
            start_group: top.start_group + left_g,
            num_groups:  right_g,
            expected:    right_cv,
            is_root:     false,
        };
        guard v.stack.try_push(r_node) else {
            v.state = BaoVerifyState.Failed;
            return false;
        }
    }
    if bao_stack_overlaps(v.spec, top.start_group, left_g, total_chunks) {
        let l_node = BaoStackNode {
            start_group: top.start_group,
            num_groups:  left_g,
            expected:    left_cv,
            is_root:     false,
        };
        guard v.stack.try_push(l_node) else {
            v.state = BaoVerifyState.Failed;
            return false;
        }
    }
    return true;
}

fn bao_verifier_step_leaf(v: BaoVerifier&, top: const BaoStackNode&, out_data: u8[>..]&) -> bool {
    let start_off = top.start_group * (BAO_CHUNK_GROUP_LEN as u64);
    let rem = if v.total_len > start_off { v.total_len - start_off } else { 0 };
    let want = min(BAO_CHUNK_GROUP_LEN, rem as i64);
    let off = v.rx_off;
    guard want >= 0 && off >= 0 && off <= v.rx_buf.len else { return false; }
    let tail = v.rx_buf[off..];
    guard want <= BAO_CHUNK_GROUP_LEN && want <= tail.len else { return false; }
    let group_slice = tail[..want];
    let sch = top.start_group * (BAO_CHUNK_GROUP_CHUNKS as u64);
    let computed_hash = bao_hash_chunk_group(sch, group_slice, top.is_root);
    guard core::ct_eq_bytes(computed_hash[..], top.expected[..]) else {
        v.state = BaoVerifyState.Failed;
        return false;
    }
    out_data.append(group_slice);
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
        let progressed = if top.num_groups >= 2 {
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

// Feeds incoming Bao-tree stream bytes into `v`, appending verified chunk groups to `out_data`.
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
    let all_sp = blob_range_spec_all();
    if blob_range_specs_equal(v.spec, all_sp) {
        return v.written_bytes == (v.total_len as i64);
    }
    return true;
}

// Decodes and verifies a Bao-tree slice matching `spec` into `out_data`.
//
// Example:
//   bao_decode_spec_verified(bao_wire, expected_hash, spec, 4096, out) -> true
fn bao_decode_spec_verified(
    bao_bytes:     const u8[:],
    expected_hash: const BlobHash&,
    spec:          const BlobRangeSpec&,
    max_bytes:     i64,
    out_data:      u8[>..]&,
) -> bool {
    out_data.clear();
    var committed = false;
    defer if !committed { out_data.clear(); };

    var v = BaoVerifier { .. };
    guard bao_verifier_init_spec(v, expected_hash, spec, max_bytes) else { return false; }
    guard bao_verifier_feed(v, bao_bytes, out_data) && bao_verifier_finish(v, out_data) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes and verifies a complete Bao-tree pre-order byte slice into `out_data`.
//
// Example:
//   bao_decode_verified(bao_wire, expected_hash, 4096, out) -> true
fn bao_decode_verified(
    bao_bytes:     const u8[:],
    expected_hash: const BlobHash&,
    max_bytes:     i64,
    out_data:      u8[>..]&,
) -> bool {
    let sp = blob_range_spec_all();
    return bao_decode_spec_verified(
        bao_bytes, expected_hash, sp, max_bytes, out_data,
    );
}

// Finds the index of `hash` inside `store`, or `-1` when missing.
fn blob_store_find(store: const BlobStore&, hash: const BlobHash&) -> i64 {
    for &e, i in store.entries {
        if core::ct_eq_bytes(e.hash.bytes[..], hash.bytes[..]) { return i; }
    }
    return -1;
}

// Hashes `data` with BLAKE3 and inserts it into `store`.
fn blob_store_add(
    store:    BlobStore&,
    data:     const u8[:],
    format:   BlobFormat,
    out_hash: BlobHash&,
) -> bool {
    guard data.len >= 0 && data.len <= IROH_BLOBS_MAX_BLOB_BYTES else { return false; }
    let hash = BlobHash { bytes: core::blake3(data) };

    let existing = blob_store_find(store, hash);
    if existing >= 0 && existing < store.entries.len {
        store.entries[existing].format_mask |= blob_format_bit(format);
        out_hash = hash;
        return true;
    }
    guard store.entries.len < IROH_BLOBS_MAX_STORE else { return false; }

    let off = store.data_arena.len;
    let meta = BlobEntryMeta {
        hash:        hash,
        format_mask: blob_format_bit(format),
        data_off:    off,
        data_len:    data.len,
    };
    guard store.entries.try_push(meta) else { return false; }
    store.data_arena.append(data);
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

fn blob_store_entry_data(store: const BlobStore&, bidx: i64) -> const u8[:], bool {
    guard bidx >= 0 && bidx < store.entries.len else { return "", false; }
    let meta .= store.entries[bidx];
    let off0 = meta.data_off;
    let dlen = meta.data_len;
    guard off0 >= 0 && off0 <= store.data_arena.len else { return "", false; }
    let tail = store.data_arena[off0..];
    guard dlen >= 0 && dlen <= tail.len else { return "", false; }
    return tail[..dlen], true;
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
    for &r, i in srv.reqs {
        if !r.active {
            r = BlobServerReqSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
            return i;
        }
    }
    guard srv.reqs.len < IROH_BLOBS_MAX_SESSIONS else { return -1; }
    let idx = srv.reqs.len;
    let fresh = BlobServerReqSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
    return if srv.reqs.try_push(fresh) { idx } else { -1 };
}

fn alloc_blob_tx_slot(srv: BlobServer&, conn_id: u64, stream_id: u64) -> i64 {
    for &t, i in srv.txs {
        if !t.active {
            t = BlobServerTxSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
            return i;
        }
    }
    guard srv.txs.len < IROH_BLOBS_MAX_SESSIONS else { return -1; }
    let idx = srv.txs.len;
    let slot = BlobServerTxSlot { active: true, conn_id: conn_id, stream_id: stream_id, .. };
    return if srv.txs.try_push(slot) { idx } else { -1 };
}

fn encode_blob_from_store(
    store:   const BlobStore&,
    hash:    const BlobHash&,
    spec:    const BlobRangeSpec&,
    out_buf: u8[>..]&,
) -> bool {
    guard spec.widths.len > 0 else { return true; }
    let b_idx = blob_store_find(store, hash);
    guard b_idx >= 0 else { return false; }
    let raw, ok_r = blob_store_entry_data(store, b_idx);
    guard ok_r else { return false; }
    var unused_h = BlobHash { .. };
    return bao_encode_spec_append(raw, spec, out_buf, unused_h);
}

fn build_get_response_bytes(
    store:   const BlobStore&,
    req:     const BlobGetRequest&,
    out_buf: u8[>..]&,
) -> bool {
    let start_len = out_buf.len;
    let root_spec = blob_range_seq_at(req.ranges, 0);
    if root_spec.widths.len > 0 && !encode_blob_from_store(store, req.hash, root_spec, out_buf) {
        return false;
    }
    let root_idx = blob_store_find(store, req.hash);
    guard root_idx >= 0 && root_idx < store.entries.len else { return out_buf.len > start_len; }
    if (store.entries[root_idx].format_mask & blob_format_bit(BlobFormat.HashSeq)) == 0 {
        return true;
    }
    let seq_raw, ok_sr = blob_store_entry_data(store, root_idx);
    guard ok_sr && (seq_raw.len % BLOB_HASH_LEN) == 0 else { return false; }
    let child_cnt = seq_raw.len / BLOB_HASH_LEN;
    for c in child_cnt {
        let c_spec = blob_range_seq_at(req.ranges, (c + 1) as u64);
        if c_spec.widths.len == 0 { continue; }
        var ch = BlobHash { .. };
        let base = c * BLOB_HASH_LEN;
        for i in BLOB_HASH_LEN { ch.bytes[i] = seq_raw[base + i]; }
        if !encode_blob_from_store(store, ch, c_spec, out_buf) { return false; }
    }
    return true;
}

fn build_get_many_response_bytes(
    store:   const BlobStore&,
    req:     const BlobGetManyRequest&,
    out_buf: u8[>..]&,
) -> bool {
    for &h, i in req.hashes {
        let sp = blob_range_seq_at(req.ranges, i as u64);
        if sp.widths.len > 0 && !encode_blob_from_store(store, h, sp, out_buf) {
            return false;
        }
    }
    return true;
}

fn maybe_reset_blob_tx_arena(srv: BlobServer&) {
    for &t in srv.txs {
        if t.active { return; }
    }
    srv.tx_arena.clear();
}

fn pump_blob_tx_chunk(
    slot:     BlobServerTxSlot&,
    tx_slice: const u8[:],
    total:    i64,
    ep:       ie::Endpoint&,
) -> i32 {
    let off = slot.tx_off;
    let take = min(total - off, IROH_BLOBS_TX_SLICE_BYTES);
    let tail = tx_slice[off..];
    guard take > 0 && take <= tail.len else { return -1; }
    let fin = off + take == total;
    let nw, ok_w = ie::endpoint_stream_write(
        ep, slot.conn_id, slot.stream_id, tail[..take], fin,
    );
    guard ok_w else { slot.active = false; return -2; }
    if nw <= 0 { return -1; }
    slot.tx_off = off + nw;
    if fin && slot.tx_off == total { slot.active = false; return 1; }
    return 0;
}

fn pump_blob_tx_slot(slot: BlobServerTxSlot&, arena: const u8[:], ep: ie::Endpoint&) -> bool {
    guard slot.active else { return false; }
    let total = slot.arena_len;
    if total == 0 {
        let _, ok_f = ie::endpoint_stream_write(ep, slot.conn_id, slot.stream_id, "", true);
        slot.active = false;
        return ok_f;
    }
    guard slot.arena_off >= 0 && slot.arena_off <= arena.len - total && slot.tx_off >= 0 else {
        slot.active = false;
        return false;
    }
    let tx_slice = arena[slot.arena_off..slot.arena_off + total];
    while slot.tx_off < total {
        let rc = pump_blob_tx_chunk(slot, tx_slice, total, ep);
        if rc == 1 { return true; }
        if rc < 0 { return false; }
    }
    return false;
}

fn send_blob_empty_fin(ep: ie::Endpoint&, conn_id: u64, stream_id: u64) {
    let _, _ = ie::endpoint_stream_write(ep, conn_id, stream_id, "", true);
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
    let req, ok_req = decode_blob_request(rslot.buf[..]);
    rslot.active = false;
    rslot.buf.clear();

    guard ok_req && (req.kind == BlobRequestKind.Get || req.kind == BlobRequestKind.GetMany) else {
        ie::endpoint_stream_reset(ep, conn_id, stream_id, BLOBS_ERR_INTERNAL);
        return;
    }
    let tidx = alloc_blob_tx_slot(srv, conn_id, stream_id);
    guard tidx >= 0 && tidx < srv.txs.len else {
        ie::endpoint_stream_reset(ep, conn_id, stream_id, BLOBS_ERR_LIMIT);
        return;
    }
    let start_off = srv.tx_arena.len;
    let ok_build = if req.kind == BlobRequestKind.Get {
        build_get_response_bytes(store, req.get, srv.tx_arena)
    } else {
        build_get_many_response_bytes(store, req.get_many, srv.tx_arena)
    };
    if !ok_build {
        srv.tx_arena.resize(start_off);
        srv.txs[tidx].active = false;
        send_blob_empty_fin(ep, conn_id, stream_id);
        return;
    }
    srv.txs[tidx].arena_off = start_off;
    srv.txs[tidx].arena_len = srv.tx_arena.len - start_off;
    blob_server_step(srv, store, ep);
}

fn drop_blob_conn_slots(srv: BlobServer&, conn_id: u64) {
    for &r in srv.reqs {
        if r.conn_id == conn_id { r.active = false; r.buf.clear(); }
    }
    for &t in srv.txs {
        if t.conn_id == conn_id { t.active = false; }
    }
    maybe_reset_blob_tx_arena(srv);
}

fn drop_blob_stream_slots(srv: BlobServer&, conn_id: u64, stream_id: u64) {
    for &r in srv.reqs {
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id {
            r.active = false;
            r.buf.clear();
        }
    }
    for &t in srv.txs {
        if t.active && t.conn_id == conn_id && t.stream_id == stream_id {
            t.active = false;
        }
    }
    maybe_reset_blob_tx_arena(srv);
}

// Processes one endpoint event destined for `IROH_BLOBS_ALPN` (`/iroh-bytes/4`).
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
        ie::endpoint_stream_reset(ep, ev.conn_id, ev.stream_id, BLOBS_ERR_LIMIT);
        return;
    }
    var tmp: u8[>..] = [];
    var fin = false;
    let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, tmp, fin);
    if n < 0 {
        if s_idx >= 0 && s_idx < srv.reqs.len { srv.reqs[s_idx].active = false; }
        return;
    }
    if n > 0 && n <= tmp.len && s_idx >= 0 && s_idx < srv.reqs.len {
        let rslot .= srv.reqs[s_idx];
        if !rslot.buf.try_append(tmp[..n]) {
            rslot.active = false;
            rslot.buf.clear();
            ie::endpoint_stream_reset(ep, ev.conn_id, ev.stream_id, BLOBS_ERR_LIMIT);
            return;
        }
    }
    if fin { finish_blob_server_req(srv, store, ep, s_idx); }
}

// Flushes queued `/iroh-bytes/4` Bao responses across flow-controlled QUIC streams.
fn blob_server_step(srv: BlobServer&, _store: const BlobStore&, ep: ie::Endpoint&) {
    for &t in srv.txs {
        if t.active && pump_blob_tx_slot(t, srv.tx_arena[..], ep) {
            srv.completed_txs += 1;
        }
    }
    maybe_reset_blob_tx_arena(srv);
}

fn write_and_init_client_req(
    cli:       BlobClientTransfer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    wire:      const u8[:],
    hashes:    const BlobHash[:],
    specs:     const BlobRangeSpec[:],
    max_bytes: i64,
) -> bool {
    guard hashes.len > 0 && hashes.len == specs.len && hashes.len <= BLOBS_MAX_MANY_HASHES else {
        return false;
    }
    var verifier = BaoVerifier { .. };
    guard bao_verifier_init_spec(verifier, hashes[0], specs[0], max_bytes) else { return false; }

    let stream_id, ok_s = ie::endpoint_open_bidi_stream(ep, conn_id);
    guard ok_s else { return false; }
    let nw, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, wire, true);
    guard ok_w && nw == wire.len else { return false; }

    cli = BlobClientTransfer { conn_id: conn_id, stream_id: stream_id, verifier: copy(verifier), .. };
    for i in hashes.len {
        let _ = cli.targets.try_push(hashes[i]);
        let _ = cli.target_specs.try_push(specs[i]);
    }
    let _ = cli.blob_offsets.try_push(0);
    return true;
}

// Opens a bidirectional QUIC stream on `conn_id` and transmits a single/range `BlobGetRequest`.
fn blob_client_start(
    cli:       BlobClientTransfer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    req:       const BlobGetRequest&,
    max_bytes: i64 = IROH_BLOBS_MAX_BLOB_BYTES,
) -> bool {
    var wire: u8[>..] = [];
    guard encode_blob_get_req(req, wire) else { return false; }
    let sp = blob_range_seq_at(req.ranges, 0);
    guard sp.widths.len > 0 else { return false; }
    let hashes: BlobHash[1]      = [req.hash];
    let specs:  BlobRangeSpec[1] = [sp];
    return write_and_init_client_req(cli, ep, conn_id, wire[..], hashes[..], specs[..], max_bytes);
}

// Opens a bidirectional QUIC stream on `conn_id` and transmits a `BlobGetManyRequest`.
fn blob_client_start_many(
    cli:       BlobClientTransfer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    req:       const BlobGetManyRequest&,
    max_bytes: i64 = IROH_BLOBS_MAX_BLOB_BYTES,
) -> bool {
    guard req.hashes.len > 0 && req.hashes.len <= BLOBS_MAX_MANY_HASHES else { return false; }
    var wire: u8[>..] = [];
    let wreq = BlobWireRequest { kind: BlobRequestKind.GetMany, get_many: req, .. };
    guard encode_blob_request(wreq, wire) else {
        return false;
    }
    var specs: BlobRangeSpec[..16] = [];
    for i in req.hashes.len {
        let _ = specs.try_push(blob_range_seq_at(req.ranges, i as u64));
    }
    return write_and_init_client_req(cli, ep, conn_id, wire[..], req.hashes[..], specs[..], max_bytes);
}

fn advance_client_next_blob(
    cli:      BlobClientTransfer&,
    carry:    u8[>..]&,
    out_data: u8[>..]&,
) -> bool {
    let start_off = if cli.target_idx < cli.blob_offsets.len {
        cli.blob_offsets[cli.target_idx]
    } else {
        out_data.len
    };
    let _ = cli.blob_lens.try_push(out_data.len - start_off);
    cli.target_idx += 1;
    if cli.target_idx >= cli.targets.len {
        if cli.verifier.rx_buf.len > 0 { cli.failed = true; return false; }
        return true;
    }
    carry.clear();
    carry.append(cli.verifier.rx_buf[..]);
    let rem_cap = cli.verifier.max_bytes - out_data.len;
    if rem_cap < 0 || !bao_verifier_init_spec(
        cli.verifier, cli.targets[cli.target_idx], cli.target_specs[cli.target_idx], rem_cap,
    ) {
        cli.failed = true;
        return false;
    }
    let _ = cli.blob_offsets.try_push(out_data.len);
    if carry.len > 0 && !bao_verifier_feed(cli.verifier, carry[..], out_data) {
        cli.failed = true;
        return false;
    }
    return true;
}

fn handle_client_blob_fin(
    cli:      BlobClientTransfer&,
    carry:    u8[>..]&,
    out_data: u8[>..]&,
) -> bool {
    if cli.target_idx < cli.targets.len && !bao_verifier_finish(cli.verifier, out_data) {
        cli.failed = true;
        return false;
    }
    if cli.target_idx < cli.targets.len {
        guard advance_client_next_blob(cli, carry, out_data) else { return false; }
    }
    cli.done = cli.target_idx >= cli.targets.len;
    if !cli.done { cli.failed = true; return false; }
    return true;
}

fn handle_client_blob_bytes(
    cli:      BlobClientTransfer&,
    bytes:    const u8[:],
    fin:      bool,
    out_data: u8[>..]&,
) -> bool {
    if bytes.len == 0 && fin && cli.verifier.state == BaoVerifyState.NeedHeader
        && cli.verifier.rx_buf.len == 0 {
        cli.not_found = true;
        cli.failed = true;
        return false;
    }
    if bytes.len > 0 && !bao_verifier_feed(cli.verifier, bytes, out_data) {
        cli.failed = true;
        return false;
    }
    var carry: u8[>..] = [];
    for _ in BLOBS_MAX_MANY_HASHES {
        if cli.verifier.state != BaoVerifyState.Complete || cli.target_idx >= cli.targets.len {
            break;
        }
        guard advance_client_next_blob(cli, carry, out_data) else { return false; }
    }
    if fin { return handle_client_blob_fin(cli, carry, out_data); }
    return true;
}

// Feeds endpoint events into `cli`, appending verified bytes to `out_data`.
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
