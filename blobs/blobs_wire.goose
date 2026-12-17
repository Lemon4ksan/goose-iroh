// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wire codecs for `/iroh-bytes/4` requests and `RangeSpec` / `ChunkRangesSeq` (`iroh-blobs v0.105.0`).
namespace iroh_blobs;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import relay.handshake;
import .ticket;

namespace core = wing_core;
namespace ir = iroh_relay;

// Upstream `/iroh-bytes/4` protocol ALPN, error codes, and bounded postcard capacities.
const IROH_BLOBS_ALPN:        const u8[:] = "/iroh-bytes/4";
const IROH_BLOBS_HANDLER_ID:  u32         = 4;
const BLOBS_REQ_TAG_GET:      u64         = 0;
const BLOBS_REQ_TAG_OBSERVE:  u64         = 1;
const BLOBS_REQ_TAG_PUSH:     u64         = 8;
const BLOBS_REQ_TAG_GET_MANY: u64         = 9;
const BLOBS_ERR_PERMISSION:   u64         = 1;
const BLOBS_ERR_LIMIT:        u64         = 2;
const BLOBS_ERR_INTERNAL:     u64         = 3;
const BLOBS_MAX_RANGE_WIDTHS: i64         = 16;
const BLOBS_MAX_RANGE_SEQ:    i64         = 16;
const BLOBS_MAX_MANY_HASHES:  i64         = 16;
const BLOBS_U64_MAX:          u64         = ~(0 as u64);

// Request variants on `/iroh-bytes/4` (`iroh_blobs::protocol::Request`).
enum BlobRequestKind {
    Get,
    Observe,
    Push,
    GetMany,
}

// Alternating chunk-span widths starting at chunk 0 (`iroh_blobs::protocol::RangeSpec`).
struct BlobRangeSpec {
    widths: u64[..16] = [],
}

// One `(delta, spec)` transition in `iroh_blobs::protocol::RangeSpecSeq`.
struct BlobRangeSeqEntry {
    delta: u64           = 0,
    spec:  BlobRangeSpec = BlobRangeSpec { .. },
}

// Encoded `ChunkRangesSeq` across a blob or `HashSeq` collection.
struct BlobRangeSeq {
    items: BlobRangeSeqEntry[..16] = [],
}

// Request for a single blob or `HashSeq` collection (`Get = 0`).
struct BlobGetRequest {
    hash:   BlobHash     = BlobHash { .. },
    ranges: BlobRangeSeq = BlobRangeSeq { .. },
}

// Request for multiple unrelated hashes in one stream (`GetMany = 9`).
struct BlobGetManyRequest {
    hashes: BlobHash[..16] = [],
    ranges: BlobRangeSeq   = BlobRangeSeq { .. },
}

// Subscription request for bitfield updates on one blob (`Observe = 1`).
struct BlobObserveRequest {
    hash:   BlobHash      = BlobHash { .. },
    ranges: BlobRangeSpec = BlobRangeSpec { .. },
}

// Unified decoded `/iroh-bytes/4` request message (`Get`, `Observe`, `Push`, or `GetMany`).
struct BlobWireRequest {
    kind:     BlobRequestKind    = BlobRequestKind.Get,
    get:      BlobGetRequest     = BlobGetRequest { .. },
    get_many: BlobGetManyRequest = BlobGetManyRequest { .. },
    observe:  BlobObserveRequest = BlobObserveRequest { .. },
}

// Returns a `BlobRangeSpec` selecting all chunks of a blob (`[0]`).
fn blob_range_spec_all() -> BlobRangeSpec {
    var out = BlobRangeSpec { .. };
    let _ = out.widths.try_push(0);
    return out;
}

// Returns a `BlobRangeSpec` selecting only the final chunk for verified size proofs (`[u64::MAX]`).
fn blob_range_spec_verified_size() -> BlobRangeSpec {
    var out = BlobRangeSpec { .. };
    let _ = out.widths.try_push(BLOBS_U64_MAX);
    return out;
}

// Returns a `BlobRangeSpec` covering `[start_chunk, end_chunk)`.
fn blob_range_spec_single(start_chunk: u64, end_chunk: u64) -> BlobRangeSpec {
    var out = BlobRangeSpec { .. };
    guard end_chunk > start_chunk else { return out; }
    let _ = out.widths.try_push(start_chunk);
    let _ = out.widths.try_push(end_chunk - start_chunk);
    return out;
}

// Wraps a single `BlobRangeSpec` at offset 0 followed by an empty terminator at offset 1.
fn blob_range_seq_single(spec: const BlobRangeSpec&) -> BlobRangeSeq {
    var seq = BlobRangeSeq { .. };
    guard spec.widths.len > 0 else { return seq; }
    let _ = seq.items.try_push(BlobRangeSeqEntry { delta: 0, spec: spec });
    let _ = seq.items.try_push(BlobRangeSeqEntry { delta: 1, spec: BlobRangeSpec { .. } });
    return seq;
}

// Builds a `GetRequest::blob` selecting all chunks of one raw blob.
fn blob_get_request_blob(hash: const BlobHash&) -> BlobGetRequest {
    let sp = blob_range_spec_all();
    return BlobGetRequest { hash: hash, ranges: blob_range_seq_single(sp) };
}

// Builds a `GetRequest::all` selecting the root `HashSeq` and every child blob recursively.
fn blob_get_request_all(hash: const BlobHash&) -> BlobGetRequest {
    var seq = BlobRangeSeq { .. };
    let _ = seq.items.try_push(BlobRangeSeqEntry { delta: 0, spec: blob_range_spec_all() });
    return BlobGetRequest { hash: hash, ranges: seq };
}

// Builds a `GetRequest::blob_ranges` for `[start_chunk, end_chunk)` of a single blob.
fn blob_get_request_ranges(hash: const BlobHash&, start_chunk: u64, end_chunk: u64) -> BlobGetRequest {
    let sp = blob_range_spec_single(start_chunk, end_chunk);
    return BlobGetRequest { hash: hash, ranges: blob_range_seq_single(sp) };
}

// Builds a `GetRequest` requesting only the verified size (last chunk) of one blob.
fn blob_get_request_verified_size(hash: const BlobHash&) -> BlobGetRequest {
    let sp = blob_range_spec_verified_size();
    return BlobGetRequest { hash: hash, ranges: blob_range_seq_single(sp) };
}

// Builds a `GetManyRequest` selecting all chunks for each hash in `hashes`.
fn blob_get_many_request(hashes: const BlobHash[:]) -> BlobGetManyRequest {
    var req = BlobGetManyRequest { .. };
    guard hashes.len > 0 && hashes.len <= BLOBS_MAX_MANY_HASHES else { return req; }
    for &h in hashes {
        let _ = req.hashes.try_push(h);
    }
    let _ = req.ranges.items.try_push(BlobRangeSeqEntry { delta: 0, spec: blob_range_spec_all() });
    let _ = req.ranges.items.try_push(BlobRangeSeqEntry {
        delta: hashes.len as u64, spec: BlobRangeSpec { .. },
    });
    return req;
}

fn blob_range_specs_equal(a: const BlobRangeSpec&, b: const BlobRangeSpec&) -> bool {
    guard a.widths.len == b.widths.len else { return false; }
    for i in a.widths.len {
        if a.widths[i] != b.widths[i] { return false; }
    }
    return true;
}

struct BlobRangeCursor {
    pos: u64  = 0,
    on:  bool = false,
}

fn add_checked_cursor_u64(acc: BlobRangeCursor&, delta: u64) -> bool {
    guard delta <= BLOBS_U64_MAX - acc.pos else { return false; }
    acc.pos += delta;
    return true;
}

fn blob_range_step_overlaps(
    w:        u64,
    lo_chunk: u64,
    hi_chunk: u64,
    walk:     BlobRangeCursor&,
) -> bool {
    let rem = BLOBS_U64_MAX - walk.pos;
    let span_w = if w <= rem { w } else { rem };
    let next = walk.pos + span_w;
    let hit = walk.on && lo_chunk < next && walk.pos < hi_chunk;
    walk.pos = next;
    walk.on = !walk.on;
    return hit;
}

// Returns `true` when `spec` selects at least one chunk in `[lo_chunk, hi_chunk)`.
fn blob_range_spec_overlaps(
    spec:         const BlobRangeSpec&,
    lo_chunk:     u64,
    hi_chunk:     u64,
    total_chunks: u64,
) -> bool {
    guard spec.widths.len > 0 && hi_chunk > lo_chunk else { return false; }
    if spec.widths.len == 1 && spec.widths[0] == BLOBS_U64_MAX {
        let last_chunk = if total_chunks > 0 { total_chunks - 1 } else { 0 };
        return lo_chunk <= last_chunk && last_chunk < hi_chunk;
    }
    var walk = BlobRangeCursor { .. };
    for &w in spec.widths {
        if blob_range_step_overlaps(w, lo_chunk, hi_chunk, walk) { return true; }
    }
    return walk.on && lo_chunk < total_chunks && walk.pos < hi_chunk;
}

// Resolves a `BlobRangeSeq` at child index `target_idx` into the active `BlobRangeSpec`.
fn blob_range_seq_at(seq: const BlobRangeSeq&, target_idx: u64) -> BlobRangeSpec {
    var cur_spec = BlobRangeSpec { .. };
    var walk = BlobRangeCursor { .. };
    for &ent in seq.items {
        guard add_checked_cursor_u64(walk, ent.delta) else { return BlobRangeSpec { .. }; }
        if target_idx < walk.pos { return cur_spec; }
        cur_spec = ent.spec;
    }
    return cur_spec;
}

// Encodes `spec` as postcard `Vec<u64>` into `out`.
fn encode_blob_range_spec<B>(spec: const BlobRangeSpec&, out: B&) -> bool {
    guard ir::encode_postcard_uvarint(spec.widths.len as u64, out) else { return false; }
    for &w in spec.widths {
        guard ir::encode_postcard_uvarint(w, out) else { return false; }
    }
    return true;
}

// Decodes a postcard `RangeSpec` at `wire[idx..]`, validating strict width progression.
//
// Example:
//   decode_blob_range_spec_cursor([0x01, 0x00], idx, spec) -> true
fn decode_blob_range_spec_cursor(
    wire: const u8[:],
    idx:  i64&,
    out:  BlobRangeSpec&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed {
        idx = saved;
        out = BlobRangeSpec { .. };
    };

    out = BlobRangeSpec { .. };
    let count, ok_cnt = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_cnt && count <= (BLOBS_MAX_RANGE_WIDTHS as u64) else { return false; }
    let n = count as i64;
    var acc = BlobRangeCursor { .. };
    for i in n {
        let w, ok_w = ir::decode_postcard_uvarint_cursor(wire, idx);
        guard ok_w else { return false; }
        if i > 0 && w == 0 { return false; }
        guard add_checked_cursor_u64(acc, w) else { return false; }
        guard out.widths.try_push(w) else { return false; }
    }
    committed = true;
    return true;
}

// Encodes `seq` as postcard `RangeSpecSeq` (`Vec<(u64, RangeSpec)>`) into `out`.
fn encode_blob_range_seq<B>(seq: const BlobRangeSeq&, out: B&) -> bool {
    guard ir::encode_postcard_uvarint(seq.items.len as u64, out) else { return false; }
    for &ent in seq.items {
        guard ir::encode_postcard_uvarint(ent.delta, out) else { return false; }
        guard encode_blob_range_spec(ent.spec, out) else { return false; }
    }
    return true;
}

// Decodes a postcard `RangeSpecSeq` at `wire[idx..]`, rejecting zero deltas or duplicate specs.
//
// Example:
//   decode_blob_range_seq_cursor([0x01, 0x00, 0x01, 0x00], idx, seq) -> true
fn decode_blob_range_seq_cursor(
    wire: const u8[:],
    idx:  i64&,
    out:  BlobRangeSeq&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed {
        idx = saved;
        out = BlobRangeSeq { .. };
    };

    out = BlobRangeSeq { .. };
    let count, ok_cnt = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_cnt && count <= (BLOBS_MAX_RANGE_SEQ as u64) else { return false; }
    let n = count as i64;
    var acc = BlobRangeCursor { .. };
    var prev = BlobRangeSpec { .. };
    for i in n {
        let delta, ok_d = ir::decode_postcard_uvarint_cursor(wire, idx);
        guard ok_d else { return false; }
        if i > 0 && delta == 0 { return false; }
        guard add_checked_cursor_u64(acc, delta) else { return false; }
        var sp = BlobRangeSpec { .. };
        guard decode_blob_range_spec_cursor(wire, idx, sp) else { return false; }
        guard !blob_range_specs_equal(sp, prev) else { return false; }
        prev = sp;
        guard out.items.try_push(BlobRangeSeqEntry { delta: delta, spec: sp }) else { return false; }
    }
    committed = true;
    return true;
}

fn read_blob_hash_cursor(wire: const u8[:], idx: i64&) -> BlobHash, bool {
    guard idx >= 0 && wire.len - idx >= BLOB_HASH_LEN else { return BlobHash { .. }, false; }
    var h = BlobHash { .. };
    for i in BLOB_HASH_LEN { h.bytes[i] = wire[idx + i]; }
    idx += BLOB_HASH_LEN;
    return h, true;
}

// Encodes `req` as postcard `iroh_blobs::protocol::Request::Get` into `out`.
fn encode_blob_get_req<B>(req: const BlobGetRequest&, out: B&) -> bool {
    guard ir::encode_postcard_uvarint(BLOBS_REQ_TAG_GET, out) else { return false; }
    guard out.try_append(req.hash.bytes[..]) else { return false; }
    return encode_blob_range_seq(req.ranges, out);
}

fn encode_blob_push_req<B>(req: const BlobGetRequest&, out: B&) -> bool {
    var inner: u8[..2048] = [];
    guard inner.try_append(req.hash.bytes[..]) && encode_blob_range_seq(req.ranges, inner) else {
        return false;
    }
    return ir::encode_postcard_uvarint(BLOBS_REQ_TAG_PUSH, out)
        && ir::encode_postcard_uvarint(inner.len as u64, out)
        && out.try_append(inner[..]);
}

fn encode_blob_get_many_req<B>(req: const BlobGetManyRequest&, out: B&) -> bool {
    guard req.hashes.len <= BLOBS_MAX_MANY_HASHES else { return false; }
    guard ir::encode_postcard_uvarint(BLOBS_REQ_TAG_GET_MANY, out) else { return false; }
    guard ir::encode_postcard_uvarint(req.hashes.len as u64, out) else { return false; }
    for &h in req.hashes {
        guard out.try_append(h.bytes[..]) else { return false; }
    }
    return encode_blob_range_seq(req.ranges, out);
}

// Encodes any `BlobWireRequest` variant (`Get`, `Observe`, `Push`, `GetMany`) into `out`.
fn encode_blob_request<B>(req: const BlobWireRequest&, out: B&) -> bool {
    match req.kind {
        Get => { return encode_blob_get_req(req.get, out); },
        Observe => {
            return ir::encode_postcard_uvarint(BLOBS_REQ_TAG_OBSERVE, out)
                && out.try_append(req.observe.hash.bytes[..])
                && encode_blob_range_spec(req.observe.ranges, out);
        },
        Push => { return encode_blob_push_req(req.get, out); },
        GetMany => { return encode_blob_get_many_req(req.get_many, out); },
    }
}

// Decodes a `GetRequest` body (`hash || ranges`) advancing `idx`.
//
// Example:
//   decode_blob_get_req_body(wire, idx, out) -> true
fn decode_blob_get_req_body(wire: const u8[:], idx: i64&, out: BlobGetRequest&) -> bool {
    let h, ok_h = read_blob_hash_cursor(wire, idx);
    guard ok_h else { return false; }
    var seq = BlobRangeSeq { .. };
    guard decode_blob_range_seq_cursor(wire, idx, seq) else { return false; }
    out = BlobGetRequest { hash: h, ranges: seq };
    return true;
}

// Decodes a `GetManyRequest` body (`hashes || ranges`) advancing `idx`.
//
// Example:
//   decode_blob_get_many_body(wire, idx, out) -> true
fn decode_blob_get_many_body(wire: const u8[:], idx: i64&, out: BlobGetManyRequest&) -> bool {
    let count, ok_cnt = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_cnt && count <= (BLOBS_MAX_MANY_HASHES as u64) else { return false; }
    out = BlobGetManyRequest { .. };
    for _ in count as i64 {
        let h, ok_h = read_blob_hash_cursor(wire, idx);
        guard ok_h && out.hashes.try_push(h) else { return false; }
    }
    return decode_blob_range_seq_cursor(wire, idx, out.ranges);
}

// Decodes a complete postcard `iroh_blobs::protocol::Request` from `raw`.
//
// Example:
//   decode_blob_request(wire) -> BlobWireRequest { kind: BlobRequestKind.Get, .. }, true
fn decode_blob_request(raw: const u8[:]) -> BlobWireRequest, bool {
    var idx: i64 = 0;
    let tag, ok_tag = ir::decode_postcard_uvarint_cursor(raw, idx);
    guard ok_tag else { return BlobWireRequest { .. }, false; }

    if tag == BLOBS_REQ_TAG_GET {
        var req = BlobGetRequest { .. };
        guard decode_blob_get_req_body(raw, idx, req) && idx == raw.len else {
            return BlobWireRequest { .. }, false;
        }
        return BlobWireRequest { kind: BlobRequestKind.Get, get: req, .. }, true;
    }
    if tag == BLOBS_REQ_TAG_OBSERVE {
        let h, ok_h = read_blob_hash_cursor(raw, idx);
        var sp = BlobRangeSpec { .. };
        guard ok_h && decode_blob_range_spec_cursor(raw, idx, sp) && idx == raw.len else {
            return BlobWireRequest { .. }, false;
        }
        return BlobWireRequest {
            kind:    BlobRequestKind.Observe,
            observe: BlobObserveRequest { hash: h, ranges: sp },
            ..
        }, true;
    }
    if tag == BLOBS_REQ_TAG_PUSH {
        let blen, ok_l = ir::decode_postcard_uvarint_cursor(raw, idx);
        guard ok_l && blen <= ((raw.len - idx) as u64) else {
            return BlobWireRequest { .. }, false;
        }
        let body_end = idx + (blen as i64);
        var req = BlobGetRequest { .. };
        guard decode_blob_get_req_body(raw, idx, req) && idx == body_end && idx == raw.len else {
            return BlobWireRequest { .. }, false;
        }
        return BlobWireRequest { kind: BlobRequestKind.Push, get: req, .. }, true;
    }
    guard tag == BLOBS_REQ_TAG_GET_MANY else { return BlobWireRequest { .. }, false; }
    var gm = BlobGetManyRequest { .. };
    guard decode_blob_get_many_body(raw, idx, gm) && idx == raw.len else {
        return BlobWireRequest { .. }, false;
    }
    return BlobWireRequest { kind: BlobRequestKind.GetMany, get_many: gm, .. }, true;
}

// Decodes a postcard `iroh_blobs::protocol::Request::Get` from `raw`.
//
// Example:
//   decode_blob_get_req(wire) -> BlobGetRequest { .. }, true
fn decode_blob_get_req(raw: const u8[:]) -> BlobGetRequest, bool {
    let req, ok = decode_blob_request(raw);
    guard ok && req.kind == BlobRequestKind.Get else { return BlobGetRequest { .. }, false; }
    return req.get, true;
}
