// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of DiskBlobStore path safety, >16 MiB chunked streaming, Bao outboard,
// resumable range fetches, corruption rejection, HashSeq collections, tag pinning, and GC.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: goose build --offline -O0 -o %t.cli.exe %S/../../apps/iroh_cli.goose
// RUN: %t.exe %t.dir prep | %FileCheck %s
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store pin af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 raw_tag | %FileCheck %s --prefix CLIPIN
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store pin 1032c1508e6f4eb3b94096c1fe8efbea0ff1512b6384c6de9c400457af05970c col_tag --collection | %FileCheck %s --prefix CLICOL
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store tags | %FileCheck %s --prefix CLITAGS1
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store gc --dry-run | %FileCheck %s --prefix CLIDRY
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store gc | %FileCheck %s --prefix CLIGC1
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store gc | %FileCheck %s --prefix CLIGC2
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store unpin raw_tag | %FileCheck %s --prefix CLIUNPIN
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store tags | %FileCheck %s --prefix CLITAGS2
// RUN: %t.cli.exe --store .lit/cache/vdb_cli_store gc | %FileCheck %s --prefix CLIGC3
// RUN: %not %t.cli.exe --store .lit/cache/vdb_cli_store pin af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 ../bad
// RUN: %not %t.cli.exe --store .lit/cache/vdb_cli_store pin af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 raw_tag
// RUN: %not %t.cli.exe --store .lit/cache/vdb_cli_store unpin missing_tag
// RUN: %not %t.cli.exe --store ../escape tags
// RUN: %t.exe %t.dir verify | %FileCheck %s --prefix CLIPOST
// CHECK: IROH_DISK_BLOBS_OK
// CLIPIN: PIN_OK: tag=raw_tag format=raw hash=af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
// CLICOL: PIN_OK: tag=col_tag format=hashseq hash=1032c1508e6f4eb3b94096c1fe8efbea0ff1512b6384c6de9c400457af05970c
// CLITAGS1: TAG: col_tag hashseq 1032c1508e6f4eb3b94096c1fe8efbea0ff1512b6384c6de9c400457af05970c
// CLITAGS1-NEXT: TAG: raw_tag raw af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
// CLITAGS1-NEXT: TAGS_COUNT: 2
// CLIDRY: GC_OK: dry_run=true removed_blobs=1 removed_parts=2 reclaimed_bytes=42 retained_pinned=3
// CLIGC1: GC_OK: dry_run=false removed_blobs=1 removed_parts=2 reclaimed_bytes=42 retained_pinned=3
// CLIGC2: GC_OK: dry_run=false removed_blobs=0 removed_parts=0 reclaimed_bytes=0 retained_pinned=3
// CLIUNPIN: UNPIN_OK: tag=raw_tag
// CLITAGS2: TAG: col_tag hashseq 1032c1508e6f4eb3b94096c1fe8efbea0ff1512b6384c6de9c400457af05970c
// CLITAGS2-NEXT: TAGS_COUNT: 1
// CLIGC3: GC_OK: dry_run=false removed_blobs=1 removed_parts=0 reclaimed_bytes=8 retained_pinned=2
// CLIPOST: CLI_POST_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.base.endpoint_id;
import iroh.blobs.ticket;
import iroh.blobs.bao_stream;
import iroh.blobs.disk_store;

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;

fn pattern_byte(global_off: i64) -> u8 {
    return (((global_off * 131) + (global_off / 1024) * 17 + 42) & 0xFF) as u8;
}

fn fill_pattern_slice(buf: u8[>..]&, start_off: i64, len: i64) {
    buf.clear();
    for i in len {
        buf.push(pattern_byte(start_off + i));
    }
}

fn join_path(base: const u8[:], child: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(base);
    if out.len > 0 && out[out.len - 1] != '/' && out[out.len - 1] != '\\' {
        out.push('/');
    }
    out.append(child);
}

fn process_dir_listing(
    cur:          const u8[:],
    listing:      const u8[:],
    child:        u8[>..]&,
    queue_buf:    u8[>..]&,
    queue_starts: i64[>..]&,
    queue_lens:   i64[>..]&,
) {
    var pos: i64 = 0;
    for i in listing.len {
        if listing[i] != '\n' { continue; }
        let name = listing[pos..i];
        pos = i + 1;
        if name.len == 0 { continue; }
        join_path(cur, name, child);
        if is_dir(child[..]) {
            queue_starts.push(queue_buf.len);
            queue_lens.push(child.len);
            queue_buf.append(child[..]);
        } else {
            delete_file(child[..]);
        }
    }
}

fn cleanup_tree(root: const u8[:]) {
    if !is_dir(root) {
        if file_exists(root) { delete_file(root); }
        return;
    }
    var queue_buf:    u8[>..]  = [];
    var queue_starts: i64[>..] = [0];
    var queue_lens:   i64[>..] = [root.len];
    queue_buf.append(root);
    var listing: u8[>..] = [];
    var child:   u8[>..] = [];
    var idx:     i64     = 0;
    while idx < queue_starts.len {
        let s = queue_starts[idx];
        let e = s + queue_lens[idx];
        listing.clear();
        if list_dir(queue_buf[s..e], listing) {
            process_dir_listing(
                queue_buf[s..e], listing[..], child, queue_buf, queue_starts, queue_lens,
            );
        }
        idx = idx + 1;
    }
    var r = queue_starts.len - 1;
    while r >= 0 {
        let s = queue_starts[r];
        delete_dir(queue_buf[s..s + queue_lens[r]]);
        r = r - 1;
    }
}

fn test_path_safety(base_dir: const u8[:]) {
    assert(!iblob::validate_disk_root(""));
    assert(!iblob::validate_disk_root(".."));
    assert(!iblob::validate_disk_root("../escape"));
    assert(!iblob::validate_disk_root("store/../evil"));
    assert(!iblob::validate_disk_root("store/.."));
    assert(!iblob::validate_disk_root("foo\0bar"));
    assert(!iblob::validate_disk_root("foo\\escape"));
    assert(!iblob::validate_disk_root("..\\escape"));
    assert(!iblob::validate_disk_root("C:relative"));
    assert(!iblob::validate_disk_root("C:/foo:ads"));
    assert(!iblob::validate_disk_root("\\\\server\\share"));
    assert(!iblob::validate_disk_root("//server/share"));
    var over_root: u8[>..] = [];
    for i in iblob::MAX_DISK_ROOT + 4 {
        over_root.push('a');
    }
    assert(!iblob::validate_disk_root(over_root[..]));
    assert(iblob::validate_disk_root("tmp/blobs"));
    assert(iblob::validate_disk_root("C:/tmp/blobs"));
    assert(iblob::validate_disk_root("C:\\tmp\\blobs"));
    assert(iblob::validate_disk_root("C:/"));
    assert(!iblob::validate_disk_root("a//b"));
    assert(!iblob::validate_disk_root("a?b"));
    assert(!iblob::validate_disk_root("a*b"));
    assert(!iblob::validate_disk_root("a|b"));
    assert(!iblob::validate_disk_root(".\\bad"));

    assert(!iblob::validate_safe_rel_name(""));
    assert(!iblob::validate_safe_rel_name("."));
    assert(!iblob::validate_safe_rel_name(".."));
    assert(!iblob::validate_safe_rel_name("a/../b"));
    assert(!iblob::validate_safe_rel_name("/abs"));
    assert(!iblob::validate_safe_rel_name("dir/"));
    assert(!iblob::validate_safe_rel_name("a//b"));
    assert(!iblob::validate_safe_rel_name("a\\b"));
    assert(!iblob::validate_safe_rel_name("C:drive"));
    assert(!iblob::validate_safe_rel_name("a\0b"));
    assert(iblob::validate_safe_rel_name("weights/shard-00.bin"));
}

fn test_hash_path_rejection(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "path_check", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    var bad_out: u8[..384] = [];
    assert(!iblob::disk_store_blob_path_from_hex(store, "", bad_out));
    assert(!iblob::disk_store_blob_path_from_hex(store, "../00", bad_out));
    assert(bad_out.len == 0);
    var upper_hex: u8[>..] = [];
    for i in 64 {
        upper_hex.push('A');
    }
    assert(!iblob::disk_store_blob_path_from_hex(store, upper_hex[..], bad_out));

    var zero_hex: u8[>..] = [];
    for i in 64 {
        zero_hex.push('0');
    }
    var good_path: u8[..384] = [];
    assert(iblob::disk_store_blob_path_from_hex(store, zero_hex[..], good_path));
    assert(good_path.len > 69);
    let tail = good_path[good_path.len - 69..];
    var expected_suffix: u8[>..] = [];
    for i in 64 {
        expected_suffix.push('0');
    }
    expected_suffix.append(".blob");
    assert(tail == expected_suffix[..]);
}

fn assert_bao_matches_mem(store: iblob::DiskBlobStore&, data: const u8[:]) {
    var expected_bao: u8[>..] = [];
    var expected_hash = iblob::BlobHash { .. };
    assert(iblob::bao_encode(data, expected_bao, expected_hash));

    let got_hash, ok_put = iblob::disk_store_put_bytes(store, data);
    assert(ok_put);
    assert(core::ct_eq_bytes(got_hash.bytes[..], expected_hash.bytes[..]));
    assert(iblob::disk_store_has_blob(store, got_hash));
}

fn test_bao_equivalence(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "bao_eq", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    assert_bao_matches_mem(store, "");

    var buf: u8[>..] = [];
    fill_pattern_slice(buf, 0, 500);
    assert_bao_matches_mem(store, buf[..]);

    fill_pattern_slice(buf, 1000, 4096);
    assert_bao_matches_mem(store, buf[..]);

    fill_pattern_slice(buf, 5000, 11375);
    assert_bao_matches_mem(store, buf[..]);
}

fn write_deterministic_17mib_file(path: const u8[:], total_bytes: i64) -> bool {
    guard write_file(path, "") else { return false; }
    var buf: u8[>..] = [];
    var off: i64     = 0;
    while off < total_bytes {
        var step = iblob::DISK_STREAM_BUF_BYTES;
        if total_bytes - off < step { step = total_bytes - off; }
        fill_pattern_slice(buf, off, step);
        guard append_file(path, buf[..]) else { return false; }
        off = off + step;
    }
    return true;
}

fn assert_pattern_slice(got: const u8[:], start_off: i64) {
    for i in got.len {
        assert(got[i] == pattern_byte(start_off + i));
    }
}

fn test_resumable_staging_and_corruption(
    src_store: const iblob::DiskBlobStore&,
    dst_store: iblob::DiskBlobStore&,
    hash:      const iblob::BlobHash&,
    total_u64: u64,
    start_c:   u64,
    count_c:   u64,
) {
    var staged, ok_open = iblob::disk_stage_open(dst_store, hash, total_u64);
    assert(ok_open);
    var chunk_buf: u8[>..] = [];
    var proof = iblob::DiskChunkProof { .. };
    var c: u64 = 0;
    while c < count_c {
        let c_idx = start_c + c;
        let req = iblob::DiskRangeReq { hash: hash, start_chunk: c_idx, chunk_count: 1 };
        chunk_buf.clear();
        assert(iblob::disk_store_read_verified_range(src_store, req, chunk_buf));
        assert(iblob::disk_store_extract_chunk_proof(src_store, hash, c_idx, proof));
        if c == 3 {
            chunk_buf[0] = chunk_buf[0] ^ 0xFF;
            assert(!iblob::disk_stage_append_verified_chunk(staged, chunk_buf[..], proof));
            chunk_buf[0] = chunk_buf[0] ^ 0xFF;
        }
        assert(iblob::disk_stage_append_verified_chunk(staged, chunk_buf[..], proof));
        c = c + 1;
    }
    assert(iblob::disk_stage_finalize(dst_store, staged));
    assert(iblob::disk_store_has_blob(dst_store, hash));
}

fn test_large_17mib_and_range(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "big_store", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    let big_bytes: i64 = 17 * 1024 * 1024 + 333;
    assert(big_bytes > iblob::IROH_BLOBS_MAX_BLOB_BYTES);

    var src_file: u8[>..] = [];
    join_path(base_dir, "src_17mib.bin", src_file);
    assert(write_deterministic_17mib_file(src_file[..], big_bytes));

    let big_hash, got_bytes, ok_put = iblob::disk_store_put_from_file(store, src_file[..]);
    assert(ok_put);
    assert(got_bytes == (big_bytes as u64));
    assert(iblob::disk_store_has_blob(store, big_hash));
    delete_file(src_file[..]);

    let req1 = iblob::DiskRangeReq { hash: big_hash, start_chunk: 16380, chunk_count: 16 };
    var range1: u8[>..] = [];
    assert(iblob::disk_store_read_verified_range(store, req1, range1));
    assert(range1.len == 16 * 1024);
    assert_pattern_slice(range1[..], 16380 * 1024);

    let req2 = iblob::DiskRangeReq { hash: big_hash, start_chunk: 17400, chunk_count: 9 };
    var range2: u8[>..] = [];
    assert(iblob::disk_store_read_verified_range(store, req2, range2));
    assert(range2.len == 8 * 1024 + 333);
    assert_pattern_slice(range2[..], 17400 * 1024);

    var small_buf: u8[>..] = [];
    fill_pattern_slice(small_buf, 0, 10440);
    let sh, ok_small = iblob::disk_store_put_bytes(store, small_buf[..]);
    assert(ok_small);
    var dst_dir: u8[>..] = [];
    join_path(base_dir, "dst_stage", dst_dir);
    var dst_store, ok_dst = iblob::disk_store_init(dst_dir[..]);
    assert(ok_dst);
    test_resumable_staging_and_corruption(store, dst_store, sh, 10440, 0, 11);

    var abort_s, ok_ab = iblob::disk_stage_open(dst_store, big_hash, got_bytes);
    assert(ok_ab);
    iblob::disk_stage_abort(abort_s);
    assert(!iblob::disk_store_has_blob(dst_store, big_hash));
}

fn test_on_disk_corruption(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "corrupt_store", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    var bad_h, bad_sz, bad_put = iblob::disk_store_put_from_file(store, "../nonexistent.bin");
    assert(!bad_put && bad_sz == 0);

    var data: u8[>..] = [];
    fill_pattern_slice(data, 0, 6000);
    let hash, ok_put = iblob::disk_store_put_bytes(store, data[..]);
    assert(ok_put);

    var hex: u8[..64] = [];
    assert(iblob::format_blob_hash_hex(hash, hex));
    var blob_path: u8[..384] = [];
    assert(iblob::disk_store_blob_path_from_hex(store, hex[..], blob_path));

    var raw: u8[>..] = [];
    assert(read_file(blob_path[..], raw));
    assert(raw.len == 6000);
    raw[3 * 1024 + 77] = raw[3 * 1024 + 77] ^ 0x5A;
    assert(write_file(blob_path[..], raw[..]));

    var out: u8[>..] = [0xAA, 0xBB];
    let bad_req = iblob::DiskRangeReq { hash: hash, start_chunk: 2, chunk_count: 3 };
    assert(!iblob::disk_store_read_verified_range(store, bad_req, out));
    assert(out.len == 2 && out[0] == 0xAA && out[1] == 0xBB);

    var proof = iblob::DiskChunkProof { .. };
    assert(!iblob::disk_store_extract_chunk_proof(store, hash, 3, proof));

    var ok_out: u8[>..] = [];
    let ok_req = iblob::DiskRangeReq { hash: hash, start_chunk: 0, chunk_count: 2 };
    assert(iblob::disk_store_read_verified_range(store, ok_req, ok_out));
    assert(ok_out.len == 2048);
}

fn test_collection_malformed(wire: const u8[:]) {
    var bad_magic: u8[>..] = [];
    bad_magic.append(wire);
    bad_magic[0] = bad_magic[0] ^ 0xFF;
    let _, ok_m = iblob::collection_parse_bytes(bad_magic[..]);
    assert(!ok_m);

    var trailing: u8[>..] = [];
    trailing.append(wire);
    trailing.push(0x00);
    let _, ok_t = iblob::collection_parse_bytes(trailing[..]);
    assert(!ok_t);

    if wire.len > 4 {
        let _, ok_trunc = iblob::collection_parse_bytes(wire[..wire.len - 2]);
        assert(!ok_trunc);
    }
}

fn test_blob_collection_roundtrip(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "col_store", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    let h1, ok1 = iblob::disk_store_put_bytes(store, "config-json-bytes");
    let h2, ok2 = iblob::disk_store_put_bytes(store, "weights-tensor-bytes");
    assert(ok1 && ok2);

    var col = iblob::BlobCollection { .. };
    assert(!iblob::collection_add_entry(col, "../escape", h1, 17));
    assert(iblob::collection_add_entry(col, "config.json", h1, 17));
    assert(!iblob::collection_add_entry(col, "config.json", h1, 17));
    assert(iblob::collection_add_entry(col, "weights/shard0.bin", h2, 20));

    var wire: u8[>..] = [];
    assert(iblob::collection_serialize(col, wire));
    let parsed, ok_p = iblob::collection_parse_bytes(wire[..]);
    assert(ok_p && parsed.entries.len == 2);
    assert(parsed.entries[0].name[..] == "config.json");
    assert(parsed.entries[1].name[..] == "weights/shard0.bin");
    assert(parsed.entries[1].size_bytes == 20);
    test_collection_malformed(wire[..]);

    var full_col = iblob::BlobCollection { .. };
    for i in iblob::MAX_COLLECTION_ENTRIES {
        var name: u8[..32] = [];
        name.append("item_");
        core::format_u8_hex(i as u8, name, false);
        assert(iblob::collection_add_entry(full_col, name[..], h1, i as u64));
    }
    assert(!iblob::collection_add_entry(full_col, "overflow", h1, 1));

    var seed: u8[32] = [0x33; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let addr = ib::EndpointAddr { id: ib::secret_key_public(sk), .. };
    var ticket_str: u8[>..] = [];
    let ticket, ok_tk = iblob::collection_create_ticket(store, col, addr, ticket_str);
    assert(ok_tk && ticket.format == iblob::BlobFormat.HashSeq);

    let parsed_tk, ok_ptk = iblob::parse_blob_ticket(ticket_str[..]);
    assert(ok_ptk && parsed_tk.format == iblob::BlobFormat.HashSeq);
    assert(core::ct_eq_bytes(parsed_tk.hash.bytes[..], ticket.hash.bytes[..]));

    let loaded, ok_ld = iblob::collection_store_load(store, ticket.hash);
    assert(ok_ld && loaded.entries.len == 2);
    assert(loaded.entries[0].name[..] == "config.json");
    assert(core::ct_eq_bytes(loaded.entries[1].hash.bytes[..], h2.bytes[..]));
}

fn test_tag_name_validation() {
    assert(!iblob::validate_tag_name(""));
    assert(!iblob::validate_tag_name("."));
    assert(!iblob::validate_tag_name(".."));
    assert(!iblob::validate_tag_name("../evil"));
    assert(!iblob::validate_tag_name("a/b"));
    assert(!iblob::validate_tag_name("a\\b"));
    assert(!iblob::validate_tag_name("a:b"));
    assert(!iblob::validate_tag_name("a b"));
    assert(!iblob::validate_tag_name("a*b"));
    assert(!iblob::validate_tag_name("a\0b"));
    var long_tag: u8[>..] = [];
    for _ in 64 { long_tag.push('a'); }
    assert(iblob::validate_tag_name(long_tag[..]));
    long_tag.push('b');
    assert(!iblob::validate_tag_name(long_tag[..]));
    assert(iblob::validate_tag_name("model-v1.0_ckpt"));
}

fn test_persistent_tags_and_reopen(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "tags_store", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    let h1, ok1 = iblob::disk_store_put_bytes(store, "pinned-raw-blob-1");
    let h2, ok2 = iblob::disk_store_put_bytes(store, "pinned-raw-blob-2");
    assert(ok1 && ok2);

    var zero_h = iblob::BlobHash { .. };
    assert(!iblob::disk_store_pin_tag(store, "missing", zero_h, iblob::BlobFormat.Raw));
    assert(!iblob::disk_store_pin_tag(store, "../bad", h1, iblob::BlobFormat.Raw));
    assert(!iblob::disk_store_pin_tag(store, "bad_col", h1, iblob::BlobFormat.HashSeq));

    assert(iblob::disk_store_pin_tag(store, "raw_1", h1, iblob::BlobFormat.Raw));
    assert(iblob::disk_store_pin_tag(store, "alpha.2", h2, iblob::BlobFormat.Raw));

    var pin_file: u8[>..] = [];
    join_path(store_dir[..], "tags/raw_1.pin", pin_file);
    assert(file_exists(pin_file[..]));

    // Reopen store cleanly from disk and verify tags survived.
    let reopened, ok_re = iblob::disk_store_init(store_dir[..]);
    assert(ok_re);

    let t1, ok_g1 = iblob::disk_store_get_tag(reopened, "raw_1");
    assert(ok_g1 && t1.format == iblob::BlobFormat.Raw);
    assert(core::ct_eq_bytes(t1.hash.bytes[..], h1.bytes[..]));

    var listed: iblob::DiskBlobTag[>..] = [];
    assert(iblob::disk_store_list_tags(reopened, listed));
    assert(listed.len == 2);
    assert(listed[0].name[..] == "alpha.2" && listed[1].name[..] == "raw_1");

    // Atomic overwrite + unpin + missing unpin rejection.
    assert(iblob::disk_store_pin_tag(reopened, "raw_1", h2, iblob::BlobFormat.Raw));
    let t1b, ok_g1b = iblob::disk_store_get_tag(reopened, "raw_1");
    assert(ok_g1b && core::ct_eq_bytes(t1b.hash.bytes[..], h2.bytes[..]));
    assert(iblob::disk_store_unpin_tag(reopened, "raw_1"));
    assert(!file_exists(pin_file[..]));
    assert(!iblob::disk_store_unpin_tag(reopened, "raw_1"));

    // Corrupt .pin fails closed without deleting pinned blobs.
    var bad_pin: u8[>..] = [];
    join_path(store_dir[..], "tags/corrupt.pin", bad_pin);
    assert(write_file(bad_pin[..], "bad-pin-bytes"));
    let _, ok_bad = iblob::disk_store_get_tag(reopened, "corrupt");
    assert(!ok_bad);
    var fail_stats = iblob::DiskGcStats { .. };
    assert(!iblob::disk_store_gc_sweep(reopened, false, fail_stats));
    assert(iblob::disk_store_has_blob(reopened, h2));
    assert(delete_file(bad_pin[..]));
}

fn test_collection_gc_and_parts(base_dir: const u8[:]) {
    var store_dir: u8[>..] = [];
    join_path(base_dir, "gc_store", store_dir);
    var store, ok_init = iblob::disk_store_init(store_dir[..]);
    assert(ok_init);

    let h_cfg, ok_cfg = iblob::disk_store_put_bytes(store, "gc-config-json-bytes");
    let h_w0, ok_w0 = iblob::disk_store_put_bytes(store, "gc-weights-shard-0");
    let h_shared, ok_sh = iblob::disk_store_put_bytes(store, "gc-shared-entry-bytes");
    let h_orp1, ok_o1 = iblob::disk_store_put_bytes(store, "gc-orphan-one-bytes");
    let h_orp2, ok_o2 = iblob::disk_store_put_bytes(store, "gc-orphan-two-bytes");
    assert(ok_cfg && ok_w0 && ok_sh && ok_o1 && ok_o2);

    var col = iblob::BlobCollection { .. };
    assert(iblob::collection_add_entry(col, "config.json", h_cfg, 20));
    assert(iblob::collection_add_entry(col, "weights.bin", h_w0, 18));
    assert(iblob::collection_add_entry(col, "shared.bin", h_shared, 21));

    var seed: u8[32] = [0x55; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let addr = ib::EndpointAddr { id: ib::secret_key_public(sk), .. };
    var tkt_str: u8[>..] = [];
    let tkt, ok_tk = iblob::collection_create_ticket(store, col, addr, tkt_str);
    assert(ok_tk);
    assert(iblob::disk_store_pin_tag(store, "model-col", tkt.hash, iblob::BlobFormat.HashSeq));
    assert(iblob::disk_store_pin_tag(store, "shared-raw", h_shared, iblob::BlobFormat.Raw));

    // Create stale root .part files via unfinalized staging + one shard-level .part file.
    let stg, ok_stg = iblob::disk_stage_open(store, h_orp1, 1024);
    assert(ok_stg);
    assert(write_file(stg.blob_part[..], "stale-stage-part"));
    var shard_dir: u8[..384] = [];
    assert(iblob::disk_store_shard_dir(store, h_orp2, shard_dir));
    var shard_part: u8[>..] = [];
    join_path(shard_dir[..], "leftover.blob.part", shard_part);
    assert(write_file(shard_part[..], "stale-shard-part"));

    let reopened, ok_re = iblob::disk_store_init(store_dir[..]);
    assert(ok_re);

    var dry_stats = iblob::DiskGcStats { .. };
    assert(iblob::disk_store_gc_sweep(reopened, true, dry_stats));
    assert(dry_stats.removed_blobs == 2);
    assert(dry_stats.removed_part_files == 3);
    assert(dry_stats.retained_pinned_count == 4);
    assert(dry_stats.reclaimed_bytes > 0);
    assert(iblob::disk_store_has_blob(reopened, h_orp1));
    assert(iblob::disk_store_has_blob(reopened, h_orp2));
    assert(file_exists(stg.blob_part[..]));
    assert(file_exists(shard_part[..]));

    var real_stats = iblob::DiskGcStats { .. };
    assert(iblob::disk_store_gc_sweep(reopened, false, real_stats));
    assert(real_stats.removed_blobs == dry_stats.removed_blobs);
    assert(real_stats.removed_part_files == dry_stats.removed_part_files);
    assert(real_stats.reclaimed_bytes == dry_stats.reclaimed_bytes);
    assert(real_stats.retained_pinned_count == dry_stats.retained_pinned_count);
    assert(!iblob::disk_store_has_blob(reopened, h_orp1));
    assert(!iblob::disk_store_has_blob(reopened, h_orp2));
    assert(!file_exists(stg.blob_part[..]));
    assert(!file_exists(shard_part[..]));

    // Pinned collection manifest and all entry blobs remain intact and Bao-verified.
    assert(iblob::disk_store_has_blob(reopened, tkt.hash));
    assert(iblob::disk_store_has_blob(reopened, h_cfg));
    assert(iblob::disk_store_has_blob(reopened, h_w0));
    assert(iblob::disk_store_has_blob(reopened, h_shared));
    let loaded, ok_ld = iblob::collection_store_load(reopened, tkt.hash);
    assert(ok_ld && loaded.entries.len == 3);

    // Unpinning collection allows manifest + exclusive entries to be reclaimed while shared stays.
    assert(iblob::disk_store_unpin_tag(reopened, "model-col"));
    var post_stats = iblob::DiskGcStats { .. };
    assert(iblob::disk_store_gc_sweep(reopened, false, post_stats));
    assert(post_stats.removed_blobs == 3);
    assert(post_stats.retained_pinned_count == 1);
    assert(!iblob::disk_store_has_blob(reopened, tkt.hash));
    assert(!iblob::disk_store_has_blob(reopened, h_cfg));
    assert(!iblob::disk_store_has_blob(reopened, h_w0));
    assert(iblob::disk_store_has_blob(reopened, h_shared));
}

fn test_disk_store_edge_cases(base_dir: const u8[:]) {
    var raw_root: u8[>..] = [];
    join_path(base_dir, "edge_store", raw_root);
    raw_root.push('/');
    var store, ok_init = iblob::disk_store_init(raw_root[..]);
    assert(ok_init && store.root[store.root.len - 1] != '/');

    var empty_tags: iblob::DiskBlobTag[>..] = [];
    assert(iblob::disk_store_list_tags(store, empty_tags) && empty_tags.len == 0);
    var empty_gc = iblob::DiskGcStats { .. };
    assert(iblob::disk_store_gc_sweep(store, false, empty_gc) && empty_gc.removed_blobs == 0);
    let empty_store = iblob::DiskBlobStore { .. };
    assert(!iblob::disk_store_gc_sweep(empty_store, false, empty_gc));

    let eh, ok_eh = iblob::disk_store_put_bytes(store, "");
    assert(ok_eh);
    var empty_out: u8[>..] = [];
    let req_e = iblob::DiskRangeReq { hash: eh, start_chunk: 0, chunk_count: 1 };
    assert(iblob::disk_store_read_verified_range(store, req_e, empty_out));
    assert(empty_out.len == 0);
    var eproof = iblob::DiskChunkProof { .. };
    assert(iblob::disk_store_extract_chunk_proof(store, eh, 0, eproof));
    assert(!iblob::disk_store_extract_chunk_proof(store, eh, 1, eproof));
    assert(eproof.nodes.len == 0);
    assert(iblob::disk_verify_chunk_with_proof(eh, 0, "", eproof));
    assert(!iblob::disk_verify_chunk_with_proof(eh, 0, "x", eproof));

    var data: u8[>..] = [];
    fill_pattern_slice(data, 0, 3000);
    let h3, ok_h3 = iblob::disk_store_put_bytes(store, data[..]);
    assert(ok_h3);
    var r_out: u8[>..] = [];
    let r_zero = iblob::DiskRangeReq { hash: h3, start_chunk: 0, chunk_count: 0 };
    assert(!iblob::disk_store_read_verified_range(store, r_zero, r_out));
    let r_big = iblob::DiskRangeReq {
        hash: h3, start_chunk: 0, chunk_count: iblob::DISK_MAX_RANGE_CHUNKS + 1,
    };
    assert(!iblob::disk_store_read_verified_range(store, r_big, r_out));
    let r_oob_s = iblob::DiskRangeReq { hash: h3, start_chunk: 3, chunk_count: 1 };
    assert(!iblob::disk_store_read_verified_range(store, r_oob_s, r_out));
    let r_oob_e = iblob::DiskRangeReq { hash: h3, start_chunk: 2, chunk_count: 2 };
    assert(!iblob::disk_store_read_verified_range(store, r_oob_e, r_out));

    var p0 = iblob::DiskChunkProof { .. };
    assert(iblob::disk_store_extract_chunk_proof(store, h3, 0, p0) && p0.nodes.len > 0);
    p0.nodes[0].left_cv[0] ^= 0xFF;
    assert(!iblob::disk_verify_chunk_with_proof(h3, 0, data[..1024], p0));

    let _, bad_open = iblob::disk_stage_open(store, eh, (iblob::DISK_MAX_BLOB_CHUNKS + 1) * 1024);
    assert(!bad_open);
    var stg_inc, ok_si = iblob::disk_stage_open(store, h3, 3000);
    assert(ok_si);
    assert(!iblob::disk_stage_finalize(store, stg_inc));
    assert(!stg_inc.active);

    var stg_emp, ok_se = iblob::disk_stage_open(store, eh, 0);
    assert(ok_se);
    assert(iblob::disk_stage_append_verified_chunk(stg_emp, "", eproof));
    assert(!iblob::disk_stage_append_verified_chunk(stg_emp, "", eproof));
    assert(iblob::disk_stage_finalize(store, stg_emp));

    var empty_col = iblob::BlobCollection { .. };
    var col_wire: u8[>..] = [];
    assert(iblob::collection_serialize(empty_col, col_wire));
    let ec_parsed, ok_ec = iblob::collection_parse_bytes(col_wire[..]);
    assert(ok_ec && ec_parsed.entries.len == 0);
    col_wire[4] = 99;
    let _, bad_ver = iblob::collection_parse_bytes(col_wire[..]);
    assert(!bad_ver);
    let _, bad_cl = iblob::collection_store_load(store, eh);
    assert(!bad_cl);

    var pin_wire: u8[..64] = [];
    assert(iblob::encode_disk_pin_bytes(eh, iblob::BlobFormat.Raw, pin_wire));
    pin_wire[5] = 0x09;
    let _, bad_pf = iblob::parse_disk_pin_bytes(pin_wire[..], "tag1");
    assert(!bad_pf);
    pin_wire[0] ^= 0xFF;
    let _, bad_pm = iblob::parse_disk_pin_bytes(pin_wire[..], "tag1");
    assert(!bad_pm);
}

fn prep_cli_store(cli_root: const u8[:]) {
    let _ = make_dir(".lit");
    let _ = make_dir(".lit/cache");
    cleanup_tree(cli_root);
    var store, ok_init = iblob::disk_store_init(cli_root);
    assert(ok_init);

    let h_raw, ok_raw = iblob::disk_store_put_bytes(store, "");
    let h_entry, ok_ent = iblob::disk_store_put_bytes(store, "cli-collection-entry-payload");
    let h_orphan, ok_orp = iblob::disk_store_put_bytes(store, "cli-orphan-blob-data");
    assert(ok_raw && ok_ent && ok_orp);

    var raw_hex: u8[..64] = [];
    assert(iblob::format_blob_hash_hex(h_raw, raw_hex));
    assert(raw_hex[..] == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

    var col = iblob::BlobCollection { .. };
    assert(iblob::collection_add_entry(col, "entry.bin", h_entry, 28));
    var seed: u8[32] = [0x21; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let addr = ib::EndpointAddr { id: ib::secret_key_public(sk), .. };
    var tkt_str: u8[>..] = [];
    let tkt, ok_tk = iblob::collection_create_ticket(store, col, addr, tkt_str);
    assert(ok_tk);

    var col_hex: u8[..64] = [];
    assert(iblob::format_blob_hash_hex(tkt.hash, col_hex));
    assert(col_hex[..] == "1032c1508e6f4eb3b94096c1fe8efbea0ff1512b6384c6de9c400457af05970c");

    let stg, ok_stg = iblob::disk_stage_open(store, h_orphan, 512);
    assert(ok_stg);
    assert(write_file(stg.blob_part[..], "cli-stale-part"));
}

fn verify_cli_store(cli_root: const u8[:]) {
    var store, ok_init = iblob::disk_store_init(cli_root);
    assert(ok_init);

    let h_raw, ok_hr = iblob::parse_blob_hash_hex(
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    );
    assert(ok_hr);
    let h_entry = iblob::BlobHash {
        bytes: iblob::bao_hash_chunk(0, "cli-collection-entry-payload", true),
    };
    let h_orphan = iblob::BlobHash {
        bytes: iblob::bao_hash_chunk(0, "cli-orphan-blob-data", true),
    };

    let col_tag, ok_ct = iblob::disk_store_get_tag(store, "col_tag");
    assert(ok_ct && col_tag.format == iblob::BlobFormat.HashSeq);
    let _, ok_rt = iblob::disk_store_get_tag(store, "raw_tag");
    assert(!ok_rt);

    assert(iblob::disk_store_has_blob(store, col_tag.hash));
    assert(iblob::disk_store_has_blob(store, h_entry));
    assert(!iblob::disk_store_has_blob(store, h_raw));
    assert(!iblob::disk_store_has_blob(store, h_orphan));

    let loaded, ok_ld = iblob::collection_store_load(store, col_tag.hash);
    assert(ok_ld && loaded.entries.len == 1);
    assert(core::ct_eq_bytes(loaded.entries[0].hash.bytes[..], h_entry.bytes[..]));

    var listing: u8[>..] = [];
    assert(list_dir(cli_root, listing));
    var tok = core::make_byte_tokenizer(listing[..], '\n');
    while true {
        let name, ok_tok = core::token_next(tok);
        if !ok_tok { break; }
        assert(!core::ends_with(name, ".part"));
    }

    cleanup_tree(cli_root);
    print("CLI_POST_OK");
}

fn pick_test_root(raw_arg: const u8[:], out: u8[>..]&) {
    out.clear();
    if raw_arg.len > 0 && raw_arg.len <= 110 && iblob::validate_disk_root(raw_arg) {
        out.append(raw_arg);
        cleanup_tree(out[..]);
        if make_dir(out[..]) { return; }
        out.clear();
    }
    var tmp_base: u8[>..] = [];
    if !env("TEMP", tmp_base) {
        tmp_base.clear();
        if !env("TMPDIR", tmp_base) {
            tmp_base.clear();
            tmp_base.append(".lit/cache");
        }
    }
    let tag = iblob::bao_hash_chunk(0, raw_arg, true);
    var leaf: u8[..32] = [];
    leaf.append("iroh_db_");
    for i in 6 {
        core::format_u8_hex(tag[i], leaf, false);
    }
    join_path(tmp_base[..], leaf[..], out);
    cleanup_tree(out[..]);
    assert(make_dir(out[..]));
}

fn test_disk_finalize_rollback(base_dir: const u8[:]) {
    // BLOB_C05: disk_finalize_staged_blob deletes `.blob` when `.obao` rename fails.
    var rb_dir: u8[>..] = [];
    join_path(base_dir, "finalize_rb", rb_dir);
    var store, ok_s = iblob::disk_store_init(rb_dir[..]);
    assert(ok_s);

    var part_path: u8[>..] = [];
    join_path(rb_dir[..], "fake.blob.part", part_path);
    assert(write_file(part_path[..], "staged-bytes"));
    var missing_obao: u8[>..] = [];
    join_path(rb_dir[..], "does_not_exist.obao.part", missing_obao);
    let h = iblob::BlobHash { bytes: [0x9E; 32] };
    assert(!iblob::disk_finalize_staged_blob(store, h, part_path[..], missing_obao[..]));
    var blob_final: u8[..384] = [];
    assert(iblob::disk_store_entry_path(store, h, ".blob", blob_final));
    assert(!file_exists(blob_final[..]));
}

fn main() {
    var raw_arg: u8[>..] = [];
    if arg_count() >= 2 {
        arg(1, raw_arg);
    } else {
        raw_arg.append("tmp_verify_disk_blobs");
    }
    var base_dir: u8[>..] = [];
    pick_test_root(raw_arg[..], base_dir);

    test_path_safety(base_dir[..]);
    test_hash_path_rejection(base_dir[..]);
    test_bao_equivalence(base_dir[..]);
    test_large_17mib_and_range(base_dir[..]);
    test_on_disk_corruption(base_dir[..]);
    test_blob_collection_roundtrip(base_dir[..]);
    test_tag_name_validation();
    test_persistent_tags_and_reopen(base_dir[..]);
    test_collection_gc_and_parts(base_dir[..]);
    test_disk_store_edge_cases(base_dir[..]);
    test_disk_finalize_rollback(base_dir[..]);

    if arg_count() >= 3 {
        var mode: u8[>..] = [];
        arg(2, mode);
        if mode[..] == "prep" {
            prep_cli_store(".lit/cache/vdb_cli_store");
        } else if mode[..] == "verify" {
            verify_cli_store(".lit/cache/vdb_cli_store");
            cleanup_tree(base_dir[..]);
            return;
        }
    }

    cleanup_tree(base_dir[..]);
    print("IROH_DISK_BLOBS_OK\n");
}
