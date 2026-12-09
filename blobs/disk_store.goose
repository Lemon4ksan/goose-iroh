// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Path-safe disk-backed blob store, bounded chunked Bao streaming, and HashSeq collections.
namespace iroh_blobs;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@main";
import base.endpoint_id;
import .ticket;
import .bao_stream;

namespace core = wing_core;
namespace ib = iroh_base;

const MAX_DISK_ROOT:             i64 = 256;
const MAX_DISK_PATH:             i64 = 384;     // 256 root + /xx/<64hex>.obao.part
const DISK_STREAM_BUF_BYTES:     i64 = 65536;   // 64 * BAO_CHUNK_LEN bounded I/O buffer
const DISK_MAX_BLOB_CHUNKS:      u64 = 4194304; // 4 GiB explicit bounded chunk cap
const DISK_MAX_RANGE_CHUNKS:     u64 = 65536;   // 64 MiB max per DiskRangeReq
const MAX_COLLECTION_ENTRIES:    i64 = 64;
const MAX_COLLECTION_NAME_LEN:   i64 = 256;
const MAX_COLLECTION_WIRE_BYTES: i64 = 32768;   // Bounded HashSeq manifest wire cap
const COLLECTION_WIRE_MAGIC:     u32 = 0x49434F4C;
const COLLECTION_WIRE_VERSION:   u8  = 1;
const MAX_DISK_TAG_NAME:         i64 = 64;
const MAX_DISK_TAGS_LIST:        i64 = 1024;
const MAX_GC_PINNED_HASHES:      i64 = 8192;
const TAG_PIN_WIRE_MAGIC:        u32 = 0x4950494E;
const TAG_PIN_WIRE_VERSION:      u8  = 1;
const TAG_PIN_WIRE_LEN:          i64 = 38;

// Path-validated filesystem blob repository storing `<root>/<2hex>/<64hex>.blob` and `.obao`.
struct DiskBlobStore {
    root:        u8[..256] = [],
    staging_seq: u64       = 0,
}

// Resumable range request for verified 1 KiB chunks (`[start_chunk, start_chunk + chunk_count)`).
struct DiskRangeReq {
    hash:        BlobHash = BlobHash { .. },
    start_chunk: u64      = 0,
    chunk_count: u64      = 0,
}

// Single internal `(left_cv, right_cv)` node on a root-to-chunk Bao Merkle path.
struct DiskRangeProofNode {
    left_cv:  u8[32] = [0; 32],
    right_cv: u8[32] = [0; 32],
}

// Bounded O(log N) Merkle proof verifying one 1 KiB chunk against a blob root `BlobHash`.
struct DiskChunkProof {
    total_bytes: u64                      = 0,
    nodes:       DiskRangeProofNode[..64] = [],
}

// Stack item for O(log N) streaming BLAKE3/Bao tree construction.
struct BaoStackItem {
    cv:          u8[32] = [0; 32],
    chunk_count: u64    = 0,
}

// Bounded O(log N) streaming Bao builder emitting post-order parent CV pairs.
struct BaoStreamBuilder {
    stack:             BaoStackItem[64] = [BaoStackItem { .. }; 64],
    stack_len:         i64              = 0,
    total_bytes:       u64              = 0,
    total_chunks:      u64              = 0,
    single_chunk_root: u8[32]           = [0; 32],
}

// Staged chunk-by-chunk writer finalizing to `.blob` and `.obao` only after root hash verifies.
struct DiskBlobStaging {
    expected_hash:  BlobHash         = BlobHash { .. },
    expected_bytes: u64              = 0,
    bytes_written:  u64              = 0,
    next_chunk:     u64              = 0,
    blob_part:      u8[..384]        = [],
    obao_body_part: u8[..384]        = [],
    obao_part:      u8[..384]        = [],
    bao:            BaoStreamBuilder = BaoStreamBuilder { .. },
    active:         bool             = false,
}

// Single named blob reference inside a `BlobCollection` (`HashSeq` manifest).
struct BlobCollectionEntry {
    name:       u8[..256] = [],
    hash:       BlobHash  = BlobHash { .. },
    size_bytes: u64       = 0,
}

// Bounded ordered collection of named blobs persisted as `BlobFormat.HashSeq`.
struct BlobCollection {
    entries: BlobCollectionEntry[..64] = [],
}

// Persistent named tag binding a validated tag name to a `BlobHash` and `BlobFormat`.
struct DiskBlobTag {
    name:   u8[..64]   = [],
    hash:   BlobHash   = BlobHash { .. },
    format: BlobFormat = BlobFormat.Raw,
}

// Bounded summary statistics from a `disk_store_gc_sweep` pass.
struct DiskGcStats {
    removed_blobs:         u64 = 0,
    removed_part_files:    u64 = 0,
    reclaimed_bytes:       u64 = 0,
    retained_pinned_count: u64 = 0,
}

fn is_ascii_drive_letter(b: u8) -> bool {
    let lo = core::to_lower_ascii_byte(b);
    return lo >= 'a' && lo <= 'z';
}

fn is_path_sep(b: u8) -> bool {
    return b == '/' || b == '\\';
}

fn is_forbidden_path_char(b: u8) -> bool {
    if b < 0x20 || b == ':' || b == '?' || b == '*' { return true; }
    return b == '"' || b == '<' || b == '>' || b == '|';
}

fn is_dotdot_segment(seg: const u8[:]) -> bool {
    return seg.len == 2 && seg[0] == '.' && seg[1] == '.';
}

fn is_safe_rel_segment(seg: const u8[:]) -> bool {
    if seg.len == 0 || is_dotdot_segment(seg) { return false; }
    return !(seg.len == 1 && seg[0] == '.');
}

fn validate_root_segments(root: const u8[:], start: i64, allow_bslash: bool) -> bool {
    var seg_start = start;
    for i in start..root.len {
        let ch = root[i];
        if is_forbidden_path_char(ch) { return false; }
        if !allow_bslash && ch == '\\' { return false; }
        if !is_path_sep(ch) { continue; }
        if i == seg_start && i > start { return false; }
        if is_dotdot_segment(root[seg_start..i]) { return false; }
        seg_start = i + 1;
    }
    return !is_dotdot_segment(root[seg_start..]);
}

// Validates a `DiskBlobStore` root path, allowing an optional clean drive prefix (`C:/` or `C:\`)
// while rejecting `..` traversals, NUL/control bytes, UNC paths, and untrusted escapes.
//
// Example:
//   validate_disk_root("tmp/blobs") -> true
//   validate_disk_root("../escape") -> false
fn validate_disk_root(root: const u8[:]) -> bool {
    guard root.len > 0 && root.len <= MAX_DISK_ROOT else { return false; }
    if root.len >= 2 && is_path_sep(root[0]) && is_path_sep(root[1]) { return false; }
    var start: i64 = 0;
    var allow_bslash = false;
    if root.len >= 3 && is_ascii_drive_letter(root[0]) && root[1] == ':' && is_path_sep(root[2]) {
        start = 3;
        allow_bslash = true;
    }
    return validate_root_segments(root, start, allow_bslash);
}

// Validates a relative entry name or key, rejecting `..`, `.`, NUL, drive `:`, and `\`.
//
// Example:
//   validate_safe_rel_name("weights/layer0.bin") -> true
//   validate_safe_rel_name("../secret.txt") -> false
fn validate_safe_rel_name(name: const u8[:]) -> bool {
    guard name.len > 0 && name.len <= MAX_COLLECTION_NAME_LEN else { return false; }
    if name[0] == '/' || name[name.len - 1] == '/' { return false; }
    var seg_start: i64 = 0;
    for i in name.len {
        let ch = name[i];
        if is_forbidden_path_char(ch) || ch == '\\' { return false; }
        if ch != '/' { continue; }
        guard is_safe_rel_segment(name[seg_start..i]) else { return false; }
        seg_start = i + 1;
    }
    return is_safe_rel_segment(name[seg_start..]);
}

// Initializes a path-safe `DiskBlobStore` rooted at `root` and creates the root directory.
fn disk_store_init(root: const u8[:]) -> DiskBlobStore, bool {
    guard validate_disk_root(root) else { return DiskBlobStore { .. }, false; }
    var store = DiskBlobStore { .. };
    var end_len = root.len;
    let keep_drive_slash = root.len == 3 && root[1] == ':';
    if end_len > 1 && !keep_drive_slash && is_path_sep(root[end_len - 1]) {
        end_len = end_len - 1;
    }
    for i in end_len {
        let ch = if root[i] == '\\' { '/' } else { root[i] };
        guard store.root.try_push(ch) else { return DiskBlobStore { .. }, false; }
    }
    guard make_dir(store.root[..]) else { return DiskBlobStore { .. }, false; }
    return store, true;
}

fn is_lower_hex_str(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    for ch in s {
        let ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        guard ok else { return false; }
    }
    return true;
}

fn disk_store_join_child(base: const u8[:], child: const u8[:], out: u8[..384]&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    guard base.len > 0 && out.try_append(base) else { return false; }
    if base[base.len - 1] != '/' {
        guard out.try_push('/') else { return false; }
    }
    guard out.try_append(child) else { return false; }
    committed = true;
    return true;
}

fn disk_store_shard_dir(
    store: const DiskBlobStore&,
    hash:  const BlobHash&,
    out:   u8[..384]&,
) -> bool {
    guard store.root.len > 0 && store.root.len <= MAX_DISK_ROOT else { return false; }
    var shard_hex: u8[..4] = [];
    core::format_u8_hex(hash.bytes[0], shard_hex, false);
    return disk_store_join_child(store.root[..], shard_hex[..], out);
}

fn disk_store_entry_path(
    store: const DiskBlobStore&,
    hash:  const BlobHash&,
    ext:   const u8[:],
    out:   u8[..384]&,
) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    guard disk_store_shard_dir(store, hash, out) else { return false; }
    guard out.try_push('/') else { return false; }
    guard format_blob_hash_hex(hash, out) else { return false; }
    guard out.try_append(ext) else { return false; }
    committed = true;
    return true;
}

// Resolves a 64-char hex digest string into `<root>/<2hex>/<64hex>.blob`, rejecting invalid hashes.
//
// Example:
//   disk_store_blob_path_from_hex(store, "00...00", out) -> true
//   disk_store_blob_path_from_hex(store, "../bad", out) -> false
fn disk_store_blob_path_from_hex(
    store:   const DiskBlobStore&,
    hex_str: const u8[:],
    out:     u8[..384]&,
) -> bool {
    guard hex_str.len == BLOB_HASH_LEN * 2 && is_lower_hex_str(hex_str) else { return false; }
    let hash, ok = parse_blob_hash_hex(hex_str);
    guard ok else { return false; }
    return disk_store_entry_path(store, hash, ".blob", out);
}

fn disk_store_stage_path(
    store: const DiskBlobStore&,
    seq:   u64,
    ext:   const u8[:],
    out:   u8[..384]&,
) -> bool {
    guard store.root.len > 0 && store.root.len <= MAX_DISK_ROOT else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    guard out.try_append(store.root[..]) else { return false; }
    if store.root[store.root.len - 1] != '/' {
        guard out.try_push('/') else { return false; }
    }
    guard out.try_append(".stage_") else { return false; }
    var seq_bytes: u8[8] = [0; 8];
    core::write_le_u64_at(seq_bytes[..], 0, seq);
    for shift in 8 {
        var byte_hex: u8[..4] = [];
        core::format_u8_hex(seq_bytes[7 - shift], byte_hex, false);
        guard out.try_append(byte_hex[..]) else { return false; }
    }
    guard out.try_append(ext) else { return false; }
    committed = true;
    return true;
}

fn disk_store_has_blob(store: const DiskBlobStore&, hash: const BlobHash&) -> bool {
    var blob_path: u8[..384] = [];
    var obao_path: u8[..384] = [];
    guard disk_store_entry_path(store, hash, ".blob", blob_path) else { return false; }
    guard disk_store_entry_path(store, hash, ".obao", obao_path) else { return false; }
    return file_exists(blob_path[..]) && file_exists(obao_path[..]);
}

fn bao_builder_push_chunk(
    b:          BaoStreamBuilder&,
    chunk_data: const u8[:],
    out_pairs:  u8[>..]&,
) -> bool {
    guard chunk_data.len <= BAO_CHUNK_LEN else { return false; }
    guard b.total_chunks < DISK_MAX_BLOB_CHUNKS else { return false; }
    if b.total_chunks == 0 {
        b.single_chunk_root = bao_hash_chunk(0, chunk_data, true);
    }
    let cv = bao_hash_chunk(b.total_chunks, chunk_data, false);
    while b.stack_len >= 2 {
        guard b.stack_len <= b.stack.len else { return false; }
        let top = b.stack_len - 1;
        let prev = b.stack_len - 2;
        let top_slot .= b.stack[top];
        let prev_slot .= b.stack[prev];
        if top_slot.chunk_count != prev_slot.chunk_count { break; }
        let left_cv = prev_slot.cv;
        let right_cv = top_slot.cv;
        guard out_pairs.try_append(left_cv[..]) else { return false; }
        guard out_pairs.try_append(right_cv[..]) else { return false; }
        prev_slot.cv = bao_hash_parent(left_cv, right_cv, false);
        prev_slot.chunk_count = prev_slot.chunk_count * 2;
        b.stack_len = b.stack_len - 1;
    }
    guard b.stack_len >= 0 && b.stack_len < BAO_MAX_TREE_DEPTH else { return false; }
    b.stack[b.stack_len] = BaoStackItem { cv: cv, chunk_count: 1 };
    b.stack_len = b.stack_len + 1;
    b.total_chunks = b.total_chunks + 1;
    b.total_bytes = b.total_bytes + (chunk_data.len as u64);
    return true;
}

fn bao_builder_finish(b: BaoStreamBuilder&, out_pairs: u8[>..]&) -> BlobHash, bool {
    if b.total_chunks == 0 {
        let empty_root = bao_hash_chunk(0, "", true);
        return BlobHash { bytes: empty_root }, true;
    }
    if b.total_chunks == 1 {
        return BlobHash { bytes: b.single_chunk_root }, true;
    }
    while b.stack_len >= 2 {
        guard b.stack_len <= b.stack.len else { return BlobHash { .. }, false; }
        let top = b.stack_len - 1;
        let prev = b.stack_len - 2;
        let top_slot .= b.stack[top];
        let prev_slot .= b.stack[prev];
        let left_cv = prev_slot.cv;
        let right_cv = top_slot.cv;
        guard out_pairs.try_append(left_cv[..]) else { return BlobHash { .. }, false; }
        guard out_pairs.try_append(right_cv[..]) else { return BlobHash { .. }, false; }
        let is_root = b.stack_len == 2;
        let merged = bao_hash_parent(left_cv, right_cv, is_root);
        if is_root {
            b.stack_len = 0;
            return BlobHash { bytes: merged }, true;
        }
        prev_slot.cv = merged;
        prev_slot.chunk_count = prev_slot.chunk_count + top_slot.chunk_count;
        b.stack_len = b.stack_len - 1;
    }
    return BlobHash { .. }, false;
}

fn bao_feed_stream_slice(
    b:         BaoStreamBuilder&,
    data:      const u8[:],
    carry:     u8[..1024]&,
    out_pairs: u8[>..]&,
) -> bool {
    var pos: i64 = 0;
    if carry.len > 0 {
        let need = BAO_CHUNK_LEN - carry.len;
        let take = if data.len < need { data.len } else { need };
        guard carry.try_append(data[0..take]) else { return false; }
        pos = take;
        if carry.len == BAO_CHUNK_LEN {
            guard bao_builder_push_chunk(b, carry[..], out_pairs) else { return false; }
            carry.clear();
        }
    }
    while pos + BAO_CHUNK_LEN <= data.len {
        let chunk = data[pos..pos + BAO_CHUNK_LEN];
        guard bao_builder_push_chunk(b, chunk, out_pairs) else { return false; }
        pos = pos + BAO_CHUNK_LEN;
    }
    if pos < data.len {
        guard carry.try_append(data[pos..]) else { return false; }
    }
    return true;
}

fn bao_flush_tail(
    b:         BaoStreamBuilder&,
    carry:     u8[..1024]&,
    out_pairs: u8[>..]&,
) -> bool {
    if carry.len > 0 || b.total_chunks == 0 {
        guard bao_builder_push_chunk(b, carry[..], out_pairs) else { return false; }
        carry.clear();
    }
    return true;
}

fn append_pairs_if_nonempty(path: const u8[:], pairs_buf: const u8[:]) -> bool {
    if pairs_buf.len == 0 { return true; }
    return append_file(path, pairs_buf);
}

fn disk_stream_pass1_to_parts(
    src_path:       const u8[:],
    blob_part:      const u8[:],
    obao_body_part: const u8[:],
) -> BlobHash, u64, bool {
    guard write_file(blob_part, "") && write_file(obao_body_part, "") else {
        return BlobHash { .. }, 0, false;
    }
    var buf:       u8[>..] = [];
    var pairs_buf: u8[>..] = [];
    var b = BaoStreamBuilder { .. };
    var carry:  u8[..1024] = [];
    var offset: i64        = 0;
    while true {
        buf.clear();
        pairs_buf.clear();
        let n = read_file(src_path, offset, DISK_STREAM_BUF_BYTES, buf);
        guard n >= 0 else { return BlobHash { .. }, 0, false; }
        if n == 0 { break; }
        guard append_file(blob_part, buf[..]) else { return BlobHash { .. }, 0, false; }
        guard bao_feed_stream_slice(b, buf[..], carry, pairs_buf) else {
            return BlobHash { .. }, 0, false;
        }
        guard append_pairs_if_nonempty(obao_body_part, pairs_buf[..]) else {
            return BlobHash { .. }, 0, false;
        }
        offset = offset + n;
    }
    pairs_buf.clear();
    guard bao_flush_tail(b, carry, pairs_buf) else { return BlobHash { .. }, 0, false; }
    let root_hash, ok_fin = bao_builder_finish(b, pairs_buf);
    guard ok_fin && append_pairs_if_nonempty(obao_body_part, pairs_buf[..]) else {
        return BlobHash { .. }, 0, false;
    }
    return root_hash, b.total_bytes, true;
}

// Reads and validates the 8-byte little-endian byte length header from an `.obao` file.
//
// Example:
//   decode_obao_header(obao_path) -> 17825792, true
fn decode_obao_header(obao_path: const u8[:]) -> u64, bool {
    var hdr: u8[>..] = [];
    let n = read_file(obao_path, 0, BAO_HEADER_LEN, hdr);
    guard n == BAO_HEADER_LEN && hdr.len == BAO_HEADER_LEN else { return 0, false; }
    let total_bytes = core::read_le_u64(hdr[..], 0);
    guard bao_num_chunks(total_bytes) <= DISK_MAX_BLOB_CHUNKS else { return 0, false; }
    return total_bytes, true;
}

fn disk_build_obao_with_header(
    obao_body_part: const u8[:],
    total_bytes:    u64,
    obao_part:      const u8[:],
) -> bool {
    var hdr: u8[8] = [0; 8];
    core::write_le_u64_at(hdr[..], 0, total_bytes);
    guard write_file(obao_part, hdr[..]) else { return false; }
    var buf:    u8[>..] = [];
    var offset: i64     = 0;
    while true {
        buf.clear();
        let n = read_file(obao_body_part, offset, DISK_STREAM_BUF_BYTES, buf);
        guard n >= 0 else { return false; }
        if n == 0 { break; }
        guard append_file(obao_part, buf[..]) else { return false; }
        offset = offset + n;
    }
    return true;
}

fn verify_obao_pair_slice(
    obao_part: const u8[:],
    obao_off:  i64&,
    pairs_buf: const u8[:],
    check_buf: u8[>..]&,
) -> bool {
    if pairs_buf.len == 0 { return true; }
    check_buf.clear();
    let n = read_file(obao_part, obao_off, pairs_buf.len, check_buf);
    guard n == pairs_buf.len && check_buf.len == pairs_buf.len else { return false; }
    guard core::ct_eq_bytes(pairs_buf, check_buf[..]) else { return false; }
    obao_off = obao_off + n;
    return true;
}

fn disk_verify_staged_parts(
    blob_part:      const u8[:],
    obao_part:      const u8[:],
    expected_hash:  const BlobHash&,
    expected_bytes: u64,
) -> bool {
    let hdr_bytes, ok_hdr = decode_obao_header(obao_part);
    guard ok_hdr && hdr_bytes == expected_bytes else { return false; }
    var buf:       u8[>..] = [];
    var pairs_buf: u8[>..] = [];
    var check_buf: u8[>..] = [];
    var b = BaoStreamBuilder { .. };
    var carry:    u8[..1024] = [];
    var blob_off: i64        = 0;
    var obao_off: i64        = BAO_HEADER_LEN;
    while true {
        buf.clear();
        pairs_buf.clear();
        let n = read_file(blob_part, blob_off, DISK_STREAM_BUF_BYTES, buf);
        guard n >= 0 else { return false; }
        if n == 0 { break; }
        guard bao_feed_stream_slice(b, buf[..], carry, pairs_buf) else { return false; }
        guard verify_obao_pair_slice(obao_part, obao_off, pairs_buf[..], check_buf) else {
            return false;
        }
        blob_off = blob_off + n;
    }
    pairs_buf.clear();
    guard bao_flush_tail(b, carry, pairs_buf) else { return false; }
    let root_hash, ok_fin = bao_builder_finish(b, pairs_buf);
    guard ok_fin && b.total_bytes == expected_bytes else { return false; }
    guard verify_obao_pair_slice(obao_part, obao_off, pairs_buf[..], check_buf) else {
        return false;
    }
    check_buf.clear();
    guard read_file(obao_part, obao_off, 1, check_buf) == 0 else { return false; }
    return core::ct_eq_bytes(root_hash.bytes[..], expected_hash.bytes[..]);
}

fn disk_cleanup_stage_files(
    blob_part:      const u8[:],
    obao_body_part: const u8[:],
    obao_part:      const u8[:],
) {
    if blob_part.len > 0 && file_exists(blob_part) { delete_file(blob_part); }
    if obao_body_part.len > 0 && file_exists(obao_body_part) {
        delete_file(obao_body_part);
    }
    if obao_part.len > 0 && file_exists(obao_part) { delete_file(obao_part); }
}

fn disk_finalize_staged_blob(
    store:     const DiskBlobStore&,
    hash:      const BlobHash&,
    blob_part: const u8[:],
    obao_part: const u8[:],
) -> bool {
    var shard_dir:  u8[..384] = [];
    var blob_final: u8[..384] = [];
    var obao_final: u8[..384] = [];
    guard disk_store_shard_dir(store, hash, shard_dir) else { return false; }
    guard make_dir(shard_dir[..]) else { return false; }
    guard disk_store_entry_path(store, hash, ".blob", blob_final) else { return false; }
    guard disk_store_entry_path(store, hash, ".obao", obao_final) else { return false; }
    guard rename_file(blob_part, blob_final[..]) else { return false; }
    guard rename_file(obao_part, obao_final[..]) else { return false; }
    return true;
}

fn alloc_stage_triple(
    store:          DiskBlobStore&,
    blob_part:      u8[..384]&,
    obao_body_part: u8[..384]&,
    obao_part:      u8[..384]&,
) -> bool {
    store.staging_seq = store.staging_seq + 1;
    let seq = store.staging_seq;
    guard disk_store_stage_path(store, seq, ".blob.part", blob_part) else { return false; }
    guard disk_store_stage_path(store, seq, ".obao.body.part", obao_body_part) else {
        return false;
    }
    return disk_store_stage_path(store, seq, ".obao.part", obao_part);
}

// Streams an arbitrary-size file into `store` using bounded 64 KiB buffers, builds and verifies
// its `.obao` outboard Bao tree, and atomically finalizes only after the root hash verifies.
fn disk_store_put_from_file(
    store:    DiskBlobStore&,
    src_path: const u8[:],
) -> BlobHash, u64, bool {
    guard validate_disk_root(src_path) && file_exists(src_path) else {
        return BlobHash { .. }, 0, false;
    }
    var blob_part:      u8[..384] = [];
    var obao_body_part: u8[..384] = [];
    var obao_part:      u8[..384] = [];
    guard alloc_stage_triple(store, blob_part, obao_body_part, obao_part) else {
        return BlobHash { .. }, 0, false;
    }
    var committed = false;
    defer if !committed {
        disk_cleanup_stage_files(blob_part[..], obao_body_part[..], obao_part[..]);
    };
    let hash, total_bytes, ok_p1 = disk_stream_pass1_to_parts(
        src_path, blob_part[..], obao_body_part[..],
    );
    guard ok_p1 else {
        return BlobHash { .. }, 0, false;
    }
    guard disk_build_obao_with_header(obao_body_part[..], total_bytes, obao_part[..]) else {
        return BlobHash { .. }, 0, false;
    }
    delete_file(obao_body_part[..]);
    guard disk_verify_staged_parts(blob_part[..], obao_part[..], hash, total_bytes) else {
        return BlobHash { .. }, 0, false;
    }
    guard disk_finalize_staged_blob(store, hash, blob_part[..], obao_part[..]) else {
        return BlobHash { .. }, 0, false;
    }
    committed = true;
    return hash, total_bytes, true;
}

// Streams an in-memory byte slice into `store`, building `.blob` and `.obao` via staged parts.
fn disk_store_put_bytes(store: DiskBlobStore&, data: const u8[:]) -> BlobHash, bool {
    var blob_part:      u8[..384] = [];
    var obao_body_part: u8[..384] = [];
    var obao_part:      u8[..384] = [];
    guard alloc_stage_triple(store, blob_part, obao_body_part, obao_part) else {
        return BlobHash { .. }, false;
    }
    var committed = false;
    defer if !committed {
        disk_cleanup_stage_files(blob_part[..], obao_body_part[..], obao_part[..]);
    };
    guard write_file(blob_part[..], data) else { return BlobHash { .. }, false; }
    guard write_file(obao_body_part[..], "") else { return BlobHash { .. }, false; }
    var b = BaoStreamBuilder { .. };
    var carry:     u8[..1024] = [];
    var pairs_buf: u8[>..]    = [];
    guard bao_feed_stream_slice(b, data, carry, pairs_buf) else { return BlobHash { .. }, false; }
    guard bao_flush_tail(b, carry, pairs_buf) else { return BlobHash { .. }, false; }
    let hash, ok_fin = bao_builder_finish(b, pairs_buf);
    guard ok_fin && append_pairs_if_nonempty(obao_body_part[..], pairs_buf[..]) else {
        return BlobHash { .. }, false;
    }
    guard disk_build_obao_with_header(obao_body_part[..], b.total_bytes, obao_part[..]) else {
        return BlobHash { .. }, false;
    }
    delete_file(obao_body_part[..]);
    guard disk_verify_staged_parts(blob_part[..], obao_part[..], hash, b.total_bytes) else {
        return BlobHash { .. }, false;
    }
    guard disk_finalize_staged_blob(store, hash, blob_part[..], obao_part[..]) else {
        return BlobHash { .. }, false;
    }
    committed = true;
    return hash, true;
}

fn disk_chunk_expected_len(total_bytes: u64, chunk_idx: u64) -> i64 {
    if total_bytes == 0 { return 0; }
    let total_chunks = bao_num_chunks(total_bytes);
    if chunk_idx + 1 < total_chunks { return BAO_CHUNK_LEN; }
    return (total_bytes - (chunk_idx * (BAO_CHUNK_LEN as u64))) as i64;
}

fn copy_32_bytes(src: const u8[:], dst: u8[32]&) {
    guard src.len >= BLOB_HASH_LEN else { return; }
    for i in BLOB_HASH_LEN {
        dst[i] = src[i];
    }
}

fn walk_obao_to_chunk(
    obao_path:    const u8[:],
    hash:         const BlobHash&,
    total_chunks: u64,
    chunk_idx:    u64,
    out_proof:    DiskChunkProof&,
    out_leaf_cv:  u8[32]&,
) -> bool {
    guard total_chunks <= DISK_MAX_BLOB_CHUNKS && chunk_idx < total_chunks else { return false; }
    var start: i64 = 0;
    var count = total_chunks as i64;
    var base: i64 = 0;
    let target = chunk_idx as i64;
    var expected = hash.bytes;
    var is_root = true;
    var node_buf: u8[>..] = [];
    while count > 1 {
        let node_idx = base + count - 2;
        let off = BAO_HEADER_LEN + node_idx * BAO_PARENT_PAIR_LEN;
        node_buf.clear();
        let n = read_file(obao_path, off, BAO_PARENT_PAIR_LEN, node_buf);
        guard n == BAO_PARENT_PAIR_LEN && node_buf.len == BAO_PARENT_PAIR_LEN else { return false; }
        var node = DiskRangeProofNode { .. };
        copy_32_bytes(node_buf[0..32], node.left_cv);
        copy_32_bytes(node_buf[32..64], node.right_cv);
        let parent_cv = bao_hash_parent(node.left_cv, node.right_cv, is_root);
        guard core::ct_eq_bytes(parent_cv[..], expected[..]) else { return false; }
        guard out_proof.nodes.try_push(node) else { return false; }
        let left_count = bao_largest_pow2_lt(count as u64) as i64;
        is_root = false;
        if target < start + left_count {
            count = left_count;
            expected = node.left_cv;
        } else {
            start = start + left_count;
            count = count - left_count;
            base = base + left_count - 1;
            expected = node.right_cv;
        }
    }
    out_leaf_cv = expected;
    return start == target;
}

// Extracts and verifies an O(log N) Merkle proof from `.obao` + `.blob` for one chunk.
//
// Example:
//   disk_store_extract_chunk_proof(store, hash, 16384, proof) -> true
fn disk_store_extract_chunk_proof(
    store:     const DiskBlobStore&,
    hash:      const BlobHash&,
    chunk_idx: u64,
    out_proof: DiskChunkProof&,
) -> bool {
    var committed = false;
    defer if !committed { out_proof = DiskChunkProof { .. }; };
    out_proof = DiskChunkProof { .. };
    var blob_path: u8[..384] = [];
    var obao_path: u8[..384] = [];
    guard disk_store_entry_path(store, hash, ".blob", blob_path) else { return false; }
    guard disk_store_entry_path(store, hash, ".obao", obao_path) else { return false; }
    let total_bytes, ok_hdr = decode_obao_header(obao_path[..]);
    guard ok_hdr else { return false; }
    let total_chunks = bao_num_chunks(total_bytes);
    guard chunk_idx < total_chunks else { return false; }
    out_proof.total_bytes = total_bytes;
    var expected_leaf: u8[32] = [0; 32];
    guard walk_obao_to_chunk(
        obao_path[..], hash, total_chunks, chunk_idx, out_proof, expected_leaf,
    ) else {
        return false;
    }
    let want_len = disk_chunk_expected_len(total_bytes, chunk_idx);
    var chunk_buf: u8[>..] = [];
    let chunk_off = (chunk_idx as i64) * BAO_CHUNK_LEN;
    let n = read_file(blob_path[..], chunk_off, want_len, chunk_buf);
    guard n == want_len && chunk_buf.len == want_len else { return false; }
    let leaf_cv = bao_hash_chunk(chunk_idx, chunk_buf[..], total_chunks == 1);
    guard core::ct_eq_bytes(leaf_cv[..], expected_leaf[..]) else { return false; }
    committed = true;
    return true;
}

// Verifies one received chunk against `hash` using an O(log N) `DiskChunkProof`.
//
// Example:
//   disk_verify_chunk_with_proof(hash, 16384, chunk_slice, proof) -> true
fn disk_verify_chunk_with_proof(
    hash:       const BlobHash&,
    chunk_idx:  u64,
    chunk_data: const u8[:],
    proof:      const DiskChunkProof&,
) -> bool {
    let total_chunks = bao_num_chunks(proof.total_bytes);
    guard total_chunks <= DISK_MAX_BLOB_CHUNKS && chunk_idx < total_chunks else { return false; }
    let want_len = disk_chunk_expected_len(proof.total_bytes, chunk_idx);
    guard chunk_data.len == want_len else { return false; }
    var start: i64 = 0;
    var count = total_chunks as i64;
    let target = chunk_idx as i64;
    var expected = hash.bytes;
    var is_root = true;
    var depth: i64 = 0;
    while count > 1 {
        guard depth >= 0 && depth < proof.nodes.len else { return false; }
        let node .= proof.nodes[depth];
        let parent_cv = bao_hash_parent(node.left_cv, node.right_cv, is_root);
        guard core::ct_eq_bytes(parent_cv[..], expected[..]) else { return false; }
        let left_count = bao_largest_pow2_lt(count as u64) as i64;
        is_root = false;
        if target < start + left_count {
            count = left_count;
            expected = node.left_cv;
        } else {
            start = start + left_count;
            count = count - left_count;
            expected = node.right_cv;
        }
        depth = depth + 1;
    }
    guard depth == proof.nodes.len && start == target else { return false; }
    let leaf_cv = bao_hash_chunk(chunk_idx, chunk_data, total_chunks == 1);
    return core::ct_eq_bytes(leaf_cv[..], expected[..]);
}

// Fetches and Bao-verifies a resumable chunk range `[start_chunk, start_chunk + chunk_count)`.
fn disk_store_read_verified_range(
    store:     const DiskBlobStore&,
    req:       const DiskRangeReq&,
    out_bytes: u8[>..]&,
) -> bool {
    guard req.chunk_count > 0 && req.chunk_count <= DISK_MAX_RANGE_CHUNKS else { return false; }
    guard req.start_chunk < DISK_MAX_BLOB_CHUNKS else { return false; }
    let mark = out_bytes.len;
    var committed = false;
    defer if !committed { out_bytes.resize(mark); };
    var blob_path: u8[..384] = [];
    var obao_path: u8[..384] = [];
    guard disk_store_entry_path(store, req.hash, ".blob", blob_path) else { return false; }
    guard disk_store_entry_path(store, req.hash, ".obao", obao_path) else { return false; }
    let total_bytes, ok_hdr = decode_obao_header(obao_path[..]);
    guard ok_hdr else { return false; }
    let total_chunks = bao_num_chunks(total_bytes);
    guard req.start_chunk < total_chunks else { return false; }
    guard req.chunk_count <= total_chunks - req.start_chunk else { return false; }
    var proof = DiskChunkProof { .. };
    var chunk_buf: u8[>..] = [];
    var leaf_cv:   u8[32]  = [0; 32];
    let start_i = req.start_chunk as i64;
    let count_i = req.chunk_count as i64;
    for i in count_i {
        let off_idx = start_i + i;
        let c_idx = off_idx as u64;
        proof.nodes.clear();
        guard walk_obao_to_chunk(
            obao_path[..], req.hash, total_chunks, c_idx, proof, leaf_cv,
        ) else {
            return false;
        }
        let want_len = disk_chunk_expected_len(total_bytes, c_idx);
        chunk_buf.clear();
        let n = read_file(blob_path[..], off_idx * BAO_CHUNK_LEN, want_len, chunk_buf);
        guard n == want_len && chunk_buf.len == want_len else { return false; }
        let got_cv = bao_hash_chunk(c_idx, chunk_buf[..], total_chunks == 1);
        guard core::ct_eq_bytes(got_cv[..], leaf_cv[..]) else { return false; }
        guard out_bytes.try_append(chunk_buf[..]) else { return false; }
    }
    committed = true;
    return true;
}

// Cleans up staging `.part` files and deactivates `staging`.
fn disk_stage_abort(staging: DiskBlobStaging&) {
    disk_cleanup_stage_files(
        staging.blob_part[..], staging.obao_body_part[..], staging.obao_part[..],
    );
    staging.active = false;
}

// Opens a resumable staged download session targeting `expected_hash` and `expected_bytes`.
fn disk_stage_open(
    store:          DiskBlobStore&,
    expected_hash:  const BlobHash&,
    expected_bytes: u64,
) -> DiskBlobStaging, bool {
    guard bao_num_chunks(expected_bytes) <= DISK_MAX_BLOB_CHUNKS else {
        return DiskBlobStaging { .. }, false;
    }
    var s = DiskBlobStaging { expected_hash: expected_hash, expected_bytes: expected_bytes, .. };
    guard alloc_stage_triple(store, s.blob_part, s.obao_body_part, s.obao_part) else {
        return DiskBlobStaging { .. }, false;
    }
    guard write_file(s.blob_part[..], "") else { return DiskBlobStaging { .. }, false; }
    guard write_file(s.obao_body_part[..], "") else {
        delete_file(s.blob_part[..]);
        return DiskBlobStaging { .. }, false;
    }
    s.active = true;
    return s, true;
}

// Verifies one chunk mid-stream via `proof` and appends it to `.part` staging.
fn disk_stage_append_verified_chunk(
    staging:    DiskBlobStaging&,
    chunk_data: const u8[:],
    proof:      const DiskChunkProof&,
) -> bool {
    guard staging.active && proof.total_bytes == staging.expected_bytes else { return false; }
    let total_chunks = bao_num_chunks(staging.expected_bytes);
    guard staging.next_chunk < total_chunks else { return false; }
    guard disk_verify_chunk_with_proof(
        staging.expected_hash, staging.next_chunk, chunk_data, proof,
    ) else {
        return false;
    }
    let chunk_u64 = chunk_data.len as u64;
    guard chunk_u64 <= staging.expected_bytes - staging.bytes_written else { return false; }
    var pairs_buf: u8[>..] = [];
    guard bao_builder_push_chunk(staging.bao, chunk_data, pairs_buf) else { return false; }
    guard append_file(staging.blob_part[..], chunk_data) else { return false; }
    if pairs_buf.len > 0 {
        guard append_file(staging.obao_body_part[..], pairs_buf[..]) else { return false; }
    }
    staging.bytes_written = staging.bytes_written + chunk_u64;
    staging.next_chunk = staging.next_chunk + 1;
    return true;
}

// Finalizes staged `.part` files only after the computed root hash matches `staging.expected_hash`.
fn disk_stage_finalize(store: const DiskBlobStore&, staging: DiskBlobStaging&) -> bool {
    guard staging.active && staging.bytes_written == staging.expected_bytes else { return false; }
    guard staging.next_chunk == bao_num_chunks(staging.expected_bytes) else { return false; }
    var committed = false;
    defer if !committed { disk_stage_abort(staging); };
    var pairs_buf: u8[>..] = [];
    let computed_root, ok_fin = bao_builder_finish(staging.bao, pairs_buf);
    guard ok_fin else { return false; }
    if pairs_buf.len > 0 {
        guard append_file(staging.obao_body_part[..], pairs_buf[..]) else { return false; }
    }
    guard core::ct_eq_bytes(computed_root.bytes[..], staging.expected_hash.bytes[..]) else {
        return false;
    }
    guard disk_build_obao_with_header(
        staging.obao_body_part[..], staging.expected_bytes, staging.obao_part[..],
    ) else {
        return false;
    }
    delete_file(staging.obao_body_part[..]);
    guard disk_verify_staged_parts(
        staging.blob_part[..], staging.obao_part[..], staging.expected_hash, staging.expected_bytes,
    ) else {
        return false;
    }
    guard disk_finalize_staged_blob(
        store, staging.expected_hash, staging.blob_part[..], staging.obao_part[..],
    ) else {
        return false;
    }
    staging.active = false;
    committed = true;
    return true;
}

// Appends a validated, unique named entry to a `BlobCollection` (`MAX_COLLECTION_ENTRIES = 64`).
fn collection_add_entry(
    col:        BlobCollection&,
    name:       const u8[:],
    hash:       const BlobHash&,
    size_bytes: u64,
) -> bool {
    guard validate_safe_rel_name(name) else { return false; }
    guard bao_num_chunks(size_bytes) <= DISK_MAX_BLOB_CHUNKS else { return false; }
    for i in col.entries.len {
        if col.entries[i].name[..] == name { return false; }
    }
    var entry = BlobCollectionEntry { hash: hash, size_bytes: size_bytes, .. };
    guard entry.name.try_append(name) else { return false; }
    return col.entries.try_push(entry);
}

// Serializes a `BlobCollection` using `core::ByteBuilder` with bounded wire length.
fn collection_serialize(col: const BlobCollection&, out: u8[>..]&) -> bool {
    guard col.entries.len <= MAX_COLLECTION_ENTRIES else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var b = core::builder_init();
    core::put_u32(b, COLLECTION_WIRE_MAGIC);
    core::put_u8(b, COLLECTION_WIRE_VERSION);
    core::put_u16(b, col.entries.len as u16);
    for i in col.entries.len {
        let entry = col.entries[i];
        guard validate_safe_rel_name(entry.name[..]) else { return false; }
        core::put_u16(b, entry.name.len as u16);
        core::put_bytes(b, entry.name[..]);
        core::put_bytes(b, entry.hash.bytes[..]);
        core::put_u32(b, ((entry.size_bytes >> 32) & 0xFFFFFFFF) as u32);
        core::put_u32(b, (entry.size_bytes & 0xFFFFFFFF) as u32);
        guard b.buf.len <= MAX_COLLECTION_WIRE_BYTES else { return false; }
    }
    guard out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Parses a `BlobCollection` from bounded length-prefixed wire bytes using `core::ByteCursor`.
//
// Example:
//   collection_parse_bytes(wire) -> BlobCollection { entries: [...] }, true
fn collection_parse_bytes(wire: const u8[:]) -> BlobCollection, bool {
    guard wire.len > 0 && wire.len <= MAX_COLLECTION_WIRE_BYTES else {
        return BlobCollection { .. }, false;
    }
    var c = core::cursor_from(wire);
    let magic, ok_m = core::read_u32(c);
    let ver, ok_v = core::read_u8(c);
    let count, ok_c = core::read_u16(c);
    guard ok_m && ok_v && ok_c else { return BlobCollection { .. }, false; }
    guard magic == COLLECTION_WIRE_MAGIC && ver == COLLECTION_WIRE_VERSION else {
        return BlobCollection { .. }, false;
    }
    guard count <= MAX_COLLECTION_ENTRIES else { return BlobCollection { .. }, false; }
    var col = BlobCollection { .. };
    for i in (count as i64) {
        let name, ok_n = core::read_u16_prefixed(c);
        let hbytes, ok_h = core::read_bytes(c, BLOB_HASH_LEN);
        let hi, ok_hi = core::read_u32(c);
        let lo, ok_lo = core::read_u32(c);
        guard ok_n && ok_h && ok_hi && ok_lo else { return BlobCollection { .. }, false; }
        var hash = BlobHash { .. };
        copy_32_bytes(hbytes, hash.bytes);
        let size_bytes = ((hi as u64) << 32) | lo;
        guard collection_add_entry(col, name, hash, size_bytes) else {
            return BlobCollection { .. }, false;
        }
    }
    guard core::cursor_len(c) == 0 else { return BlobCollection { .. }, false; }
    return col, true;
}

// Persists `col` into `store` and creates a `BlobFormat.HashSeq` sharing ticket.
//
// Example:
//   collection_create_ticket(store, col, addr, out_tk) -> BlobTicket { format: HashSeq }, true
fn collection_create_ticket<B>(
    store:          DiskBlobStore&,
    col:            const BlobCollection&,
    addr:           const ib::EndpointAddr&,
    out_ticket_str: B&,
) -> BlobTicket, bool {
    let mark = out_ticket_str.len;
    var committed = false;
    defer if !committed { out_ticket_str.resize(mark); };
    var wire: u8[>..] = [];
    guard collection_serialize(col, wire) else { return BlobTicket { .. }, false; }
    let hash, ok_put = disk_store_put_bytes(store, wire[..]);
    guard ok_put else { return BlobTicket { .. }, false; }
    let ticket = BlobTicket { addr: addr, format: BlobFormat.HashSeq, hash: hash };
    guard format_blob_ticket(ticket, out_ticket_str) else { return BlobTicket { .. }, false; }
    committed = true;
    return ticket, true;
}

// Loads and Bao-verifies a persisted `BlobFormat.HashSeq` `BlobCollection` from `store`.
fn collection_store_load(
    store: const DiskBlobStore&,
    hash:  const BlobHash&,
) -> BlobCollection, bool {
    var obao_path: u8[..384] = [];
    guard disk_store_entry_path(store, hash, ".obao", obao_path) else {
        return BlobCollection { .. }, false;
    }
    let total_bytes, ok_hdr = decode_obao_header(obao_path[..]);
    guard ok_hdr && total_bytes > 0 && total_bytes <= (MAX_COLLECTION_WIRE_BYTES as u64) else {
        return BlobCollection { .. }, false;
    }
    let req = DiskRangeReq {
        hash:        hash,
        start_chunk: 0,
        chunk_count: bao_num_chunks(total_bytes),
    };
    var wire: u8[>..] = [];
    guard disk_store_read_verified_range(store, req, wire) else {
        return BlobCollection { .. }, false;
    }
    return collection_parse_bytes(wire[..]);
}

// Validates a persistent pin tag name against `[A-Za-z0-9_.-]{1..64}`, rejecting `.` and `..`.
//
// Example:
//   validate_tag_name("weights-v1.0_a") -> true
//   validate_tag_name("../escape") -> false
fn validate_tag_name(tag: const u8[:]) -> bool {
    guard tag.len > 0 && tag.len <= MAX_DISK_TAG_NAME else { return false; }
    if tag == "." || tag == ".." { return false; }
    for ch in tag {
        let is_alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
        let is_num = ch >= '0' && ch <= '9';
        let is_punct = ch == '_' || ch == '.' || ch == '-';
        guard is_alpha || is_num || is_punct else { return false; }
    }
    return true;
}

fn disk_store_tags_dir(store: const DiskBlobStore&, out: u8[..384]&) -> bool {
    guard validate_disk_root(store.root[..]) else { return false; }
    return disk_store_join_child(store.root[..], "tags", out);
}

fn disk_store_tag_path(
    store: const DiskBlobStore&,
    tag:   const u8[:],
    out:   u8[..384]&,
) -> bool {
    guard validate_tag_name(tag) else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    guard disk_store_tags_dir(store, out) else { return false; }
    guard out.try_push('/') else { return false; }
    guard out.try_append(tag) && out.try_append(".pin") else { return false; }
    committed = true;
    return true;
}

fn encode_disk_pin_bytes(
    hash:   const BlobHash&,
    format: BlobFormat,
    out:    u8[..64]&,
) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var b = core::builder_init();
    core::put_u32(b, TAG_PIN_WIRE_MAGIC);
    core::put_u8(b, TAG_PIN_WIRE_VERSION);
    let fmt_byte: u8 = if format == BlobFormat.HashSeq { 1 } else { 0 };
    core::put_u8(b, fmt_byte);
    core::put_bytes(b, hash.bytes[..]);
    guard b.buf.len == TAG_PIN_WIRE_LEN && out.try_append(b.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Parses a persisted `<tag>.pin` payload into a `DiskBlobTag`.
//
// Example:
//   parse_disk_pin_bytes(wire_38b, "model-v1") -> DiskBlobTag { .. }, true
fn parse_disk_pin_bytes(wire: const u8[:], tag: const u8[:]) -> DiskBlobTag, bool {
    guard validate_tag_name(tag) && wire.len == TAG_PIN_WIRE_LEN else {
        return DiskBlobTag { .. }, false;
    }
    var c = core::cursor_from(wire);
    let magic, ok_m = core::read_u32(c);
    let ver, ok_v = core::read_u8(c);
    let fmt_b, ok_f = core::read_u8(c);
    let hbytes, ok_h = core::read_bytes(c, BLOB_HASH_LEN);
    guard ok_m && ok_v && ok_f && ok_h else { return DiskBlobTag { .. }, false; }
    guard magic == TAG_PIN_WIRE_MAGIC && ver == TAG_PIN_WIRE_VERSION else {
        return DiskBlobTag { .. }, false;
    }
    var fmt = BlobFormat.Raw;
    if fmt_b == 1 {
        fmt = BlobFormat.HashSeq;
    } else if fmt_b != 0 {
        return DiskBlobTag { .. }, false;
    }
    guard core::cursor_len(c) == 0 else { return DiskBlobTag { .. }, false; }
    var out = DiskBlobTag { format: fmt, .. };
    guard out.name.try_set(tag) else { return DiskBlobTag { .. }, false; }
    copy_32_bytes(hbytes, out.hash.bytes);
    return out, true;
}

// Persists a named pin tag `<root>/tags/<tag>.pin` referencing a raw blob or `HashSeq` collection.
fn disk_store_pin_tag(
    store:  const DiskBlobStore&,
    tag:    const u8[:],
    hash:   const BlobHash&,
    format: BlobFormat,
) -> bool {
    guard validate_disk_root(store.root[..]) && validate_tag_name(tag) else { return false; }
    guard disk_store_has_blob(store, hash) else { return false; }
    if format == BlobFormat.HashSeq {
        let _, ok_col = collection_store_load(store, hash);
        guard ok_col else { return false; }
    }
    var tags_dir: u8[..384] = [];
    guard disk_store_tags_dir(store, tags_dir) && make_dir(tags_dir[..]) else {
        return false;
    }
    var pin_path: u8[..384] = [];
    guard disk_store_tag_path(store, tag, pin_path) else { return false; }
    var wire: u8[..64] = [];
    guard encode_disk_pin_bytes(hash, format, wire) else { return false; }
    return write_file_atomic(pin_path[..], wire[..]);
}

// Removes a persistent tag `<root>/tags/<tag>.pin`, returning `false` if invalid or absent.
fn disk_store_unpin_tag(store: const DiskBlobStore&, tag: const u8[:]) -> bool {
    var pin_path: u8[..384] = [];
    guard disk_store_tag_path(store, tag, pin_path) else { return false; }
    guard file_exists(pin_path[..]) else { return false; }
    return delete_file(pin_path[..]);
}

// Reads and validates a persistent named tag `<root>/tags/<tag>.pin`.
fn disk_store_get_tag(store: const DiskBlobStore&, tag: const u8[:]) -> DiskBlobTag, bool {
    var pin_path: u8[..384] = [];
    guard disk_store_tag_path(store, tag, pin_path) else { return DiskBlobTag { .. }, false; }
    guard file_exists(pin_path[..]) else { return DiskBlobTag { .. }, false; }
    var wire: u8[>..] = [];
    let n = read_file(pin_path[..], 0, TAG_PIN_WIRE_LEN + 1, wire);
    guard n == TAG_PIN_WIRE_LEN && wire.len == TAG_PIN_WIRE_LEN else {
        return DiskBlobTag { .. }, false;
    }
    return parse_disk_pin_bytes(wire[..], tag);
}

fn list_tags_append_entry(
    store:    const DiskBlobStore&,
    name:     const u8[:],
    out_tags: DiskBlobTag[>..]&,
) -> bool {
    if name.len == 0 { return true; }
    let stem, is_pin = core::strip_suffix(name, ".pin");
    if !is_pin { return true; }
    let info, ok_tag = disk_store_get_tag(store, stem);
    guard ok_tag && out_tags.len < MAX_DISK_TAGS_LIST else { return false; }
    out_tags.push(info);
    return true;
}

// Lists all persistent tags stored under `<root>/tags/*.pin` in bytewise sorted order.
fn disk_store_list_tags(
    store:    const DiskBlobStore&,
    out_tags: DiskBlobTag[>..]&,
) -> bool {
    var tags_dir: u8[..384] = [];
    guard disk_store_tags_dir(store, tags_dir) else { return false; }
    let mark = out_tags.len;
    var committed = false;
    defer if !committed { out_tags.resize(mark); };
    if !is_dir(tags_dir[..]) {
        committed = true;
        return true;
    }
    var listing: u8[>..] = [];
    guard list_dir(tags_dir[..], listing) else { return false; }
    var tok = core::make_byte_tokenizer(listing[..], '\n');
    while true {
        let name, ok_tok = core::token_next(tok);
        if !ok_tok { break; }
        guard list_tags_append_entry(store, name, out_tags) else { return false; }
    }
    committed = true;
    return true;
}

fn disk_file_size(path: const u8[:]) -> u64, bool {
    var mf, ok_map = core::mmap_file_open(path);
    if ok_map {
        let sz = mf.size;
        core::mmap_file_close(mf);
        return sz, true;
    }
    guard file_exists(path) else { return 0, false; }
    var buf: u8[>..] = [];
    var off: i64     = 0;
    while true {
        buf.clear();
        let n = read_file(path, off, DISK_STREAM_BUF_BYTES, buf);
        guard n >= 0 else { return 0, false; }
        if n == 0 { break; }
        off = off + n;
    }
    return off as u64, true;
}

fn gc_live_has_hash(live: const BlobHash[:], hash: const BlobHash&) -> bool {
    for &item in live {
        if core::ct_eq_bytes(item.bytes[..], hash.bytes[..]) {
            return true;
        }
    }
    return false;
}

fn gc_live_add_hash(live: BlobHash[>..]&, hash: const BlobHash&) -> bool {
    if gc_live_has_hash(live[..], hash) { return true; }
    guard live.len < MAX_GC_PINNED_HASHES else { return false; }
    live.push(hash);
    return true;
}

fn gc_collect_live_hashes(store: const DiskBlobStore&, live: BlobHash[>..]&) -> bool {
    var tags: DiskBlobTag[>..] = [];
    guard disk_store_list_tags(store, tags) else { return false; }
    for &tag in tags {
        guard gc_live_add_hash(live, tag.hash) else { return false; }
        if tag.format != BlobFormat.HashSeq { continue; }
        let col, ok_col = collection_store_load(store, tag.hash);
        guard ok_col else { return false; }
        for &entry in col.entries {
            guard gc_live_add_hash(live, entry.hash) else { return false; }
        }
    }
    return true;
}

fn gc_remove_file_counted(
    path:      const u8[:],
    dry_run:   bool,
    reclaimed: u64&,
) -> bool {
    let sz, ok_sz = disk_file_size(path);
    guard ok_sz else { return false; }
    if !dry_run {
        guard delete_file(path) else { return false; }
    }
    reclaimed = reclaimed + sz;
    return true;
}

fn gc_process_part_file(
    path:    const u8[:],
    dry_run: bool,
    stats:   DiskGcStats&,
) -> bool {
    var reclaimed = stats.reclaimed_bytes;
    guard gc_remove_file_counted(path, dry_run, reclaimed) else { return false; }
    stats.reclaimed_bytes = reclaimed;
    stats.removed_part_files = stats.removed_part_files + 1;
    return true;
}

// Extracts the 64-char lowercase hex hash stem from `<64hex>.blob` or `<64hex>.obao`.
//
// Example:
//   parse_shard_blob_entry("0a...0a.blob", "0a") -> "0a...0a", true
fn parse_shard_blob_entry(
    name:      const u8[:],
    shard_hex: const u8[:],
) -> const u8[:], bool {
    guard name.len == BLOB_HASH_LEN * 2 + 5 && shard_hex.len == 2 else { return "", false; }
    let ext = name[BLOB_HASH_LEN * 2..];
    guard ext == ".blob" || ext == ".obao" else { return "", false; }
    let stem = name[..BLOB_HASH_LEN * 2];
    guard is_lower_hex_str(stem) && stem[..2] == shard_hex else { return "", false; }
    return stem, true;
}

fn gc_process_shard_hash(
    shard_path: const u8[:],
    hex_stem:   const u8[:],
    live:       const BlobHash[:],
    dry_run:    bool,
    stats:      DiskGcStats&,
) -> bool {
    let hash, ok_h = parse_blob_hash_hex(hex_stem);
    guard ok_h else { return false; }
    if gc_live_has_hash(live, hash) {
        stats.retained_pinned_count = stats.retained_pinned_count + 1;
        return true;
    }
    var blob_path: u8[..384] = [];
    var obao_path: u8[..384] = [];
    guard disk_store_join_child(shard_path, hex_stem, blob_path) &&
        blob_path.try_append(".blob") else {
        return false;
    }
    guard disk_store_join_child(shard_path, hex_stem, obao_path) &&
        obao_path.try_append(".obao") else {
        return false;
    }
    var reclaimed = stats.reclaimed_bytes;
    var removed_any = false;
    if file_exists(blob_path[..]) {
        guard gc_remove_file_counted(blob_path[..], dry_run, reclaimed) else { return false; }
        removed_any = true;
    }
    if file_exists(obao_path[..]) {
        guard gc_remove_file_counted(obao_path[..], dry_run, reclaimed) else { return false; }
        removed_any = true;
    }
    if removed_any {
        stats.reclaimed_bytes = reclaimed;
        stats.removed_blobs = stats.removed_blobs + 1;
    }
    return true;
}

fn gc_sweep_shard_entry(
    shard_path: const u8[:],
    shard_hex:  const u8[:],
    name:       const u8[:],
    live:       const BlobHash[:],
    dry_run:    bool,
    stats:      DiskGcStats&,
    prev_hex:   u8[..64]&,
    entry_path: u8[..384]&,
) -> bool {
    if name.len == 0 { return true; }
    entry_path.clear();
    guard disk_store_join_child(shard_path, name, entry_path) else { return false; }
    if is_dir(entry_path[..]) { return true; }
    if core::ends_with(name, ".part") {
        return gc_process_part_file(entry_path[..], dry_run, stats);
    }
    let stem, ok_blob = parse_shard_blob_entry(name, shard_hex);
    if !ok_blob || stem == prev_hex[..] { return true; }
    guard prev_hex.try_set(stem) else { return false; }
    return gc_process_shard_hash(shard_path, stem, live, dry_run, stats);
}

fn gc_sweep_shard_dir(
    shard_path: const u8[:],
    shard_hex:  const u8[:],
    live:       const BlobHash[:],
    dry_run:    bool,
    stats:      DiskGcStats&,
    listing:    u8[>..]&,
) -> bool {
    listing.clear();
    guard list_dir(shard_path, listing) else { return false; }
    var tok = core::make_byte_tokenizer(listing[..], '\n');
    var entry_path: u8[..384] = [];
    var prev_hex:   u8[..64]  = [];
    while true {
        let name, ok_tok = core::token_next(tok);
        if !ok_tok { break; }
        guard gc_sweep_shard_entry(
            shard_path, shard_hex, name, live, dry_run, stats, prev_hex, entry_path,
        ) else {
            return false;
        }
    }
    return true;
}

fn gc_sweep_root_entry(
    store:         const DiskBlobStore&,
    name:          const u8[:],
    live:          const BlobHash[:],
    dry_run:       bool,
    stats:         DiskGcStats&,
    shard_listing: u8[>..]&,
    entry_path:    u8[..384]&,
) -> bool {
    if name.len == 0 { return true; }
    entry_path.clear();
    guard disk_store_join_child(store.root[..], name, entry_path) else { return false; }
    if !is_dir(entry_path[..]) && core::ends_with(name, ".part") {
        return gc_process_part_file(entry_path[..], dry_run, stats);
    }
    if is_dir(entry_path[..]) && name.len == 2 && is_lower_hex_str(name) {
        return gc_sweep_shard_dir(
            entry_path[..], name, live, dry_run, stats, shard_listing,
        );
    }
    return true;
}

// Bounded garbage-collection sweep removing unpinned `<2hex>/<64hex>.blob` + `.obao` pairs
// and stale `.part` staging files while retaining all pinned raw blobs and `HashSeq` entries.
fn disk_store_gc_sweep(
    store:   const DiskBlobStore&,
    dry_run: bool,
    stats:   DiskGcStats&,
) -> bool {
    guard validate_disk_root(store.root[..]) && is_dir(store.root[..]) else {
        return false;
    }
    stats = DiskGcStats { .. };
    var committed = false;
    defer if !committed { stats = DiskGcStats { .. }; };
    var live: BlobHash[>..] = [];
    guard gc_collect_live_hashes(store, live) else { return false; }
    var root_listing:  u8[>..]   = [];
    var shard_listing: u8[>..]   = [];
    var entry_path:    u8[..384] = [];
    guard list_dir(store.root[..], root_listing) else { return false; }
    var tok = core::make_byte_tokenizer(root_listing[..], '\n');
    while true {
        let name, ok_tok = core::token_next(tok);
        if !ok_tok { break; }
        guard gc_sweep_root_entry(
            store, name, live[..], dry_run, stats, shard_listing, entry_path,
        ) else {
            return false;
        }
    }
    committed = true;
    return true;
}
