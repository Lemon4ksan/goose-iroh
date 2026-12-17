// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of disk-to-disk Bao chunk-proof streaming, BlobCollection HashSeq recursive
// transfer over live RPK QUIC streams, and adversarial chunk/proof corruption rejection.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe %t.dir | %FileCheck %s
// CHECK: IROH_DISK_TRANSFER_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.base.endpoint_id;
import iroh.endpoint.endpoint;
import iroh.protocol.router;
import iroh.blobs.ticket;
import iroh.blobs.bao_stream;
import iroh.blobs.disk_store;
import iroh.blobs.disk_transfer;

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace ip = iroh_protocol;

fn pattern_byte(global_off: i64) -> u8 {
    return (((global_off * 131) + (global_off / 1024) * 19 + 7) & 0xFF) as u8;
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
        idx += 1;
    }
    var r = queue_starts.len - 1;
    while r >= 0 {
        let s = queue_starts[r];
        delete_dir(queue_buf[s..s + queue_lens[r]]);
        r -= 1;
    }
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
    leaf.append("iroh_dx_");
    for i in 6 { core::format_u8_hex(tag[i], leaf, false); }
    join_path(tmp_base[..], leaf[..], out);
    cleanup_tree(out[..]);
    assert(make_dir(out[..]));
}
fn has_stage_files(root: const u8[:]) -> bool {
    var listing: u8[>..] = [];
    guard list_dir(root, listing) else { return false; }
    var pos: i64 = 0;
    for i in listing.len {
        if listing[i] != '\n' { continue; }
        let name = listing[pos..i];
        pos = i + 1;
        if name.len >= 7 && name[..7] == ".stage_" { return true; }
    }
    return false;
}

fn write_large_pattern_file(path: const u8[:], total_bytes: i64) {
    assert(write_file(path, ""));
    var buf:     u8[>..] = [];
    var written: i64     = 0;
    while written < total_bytes {
        let take = min(8192, total_bytes - written);
        fill_pattern_slice(buf, written, take);
        assert(append_file(path, buf[..]));
        written += take;
    }
}

fn verify_store_blob_pattern(
    store:       const iblob::DiskBlobStore&,
    hash:        const iblob::BlobHash&,
    total_bytes: i64,
) {
    assert(iblob::disk_store_has_blob(store, hash));
    let total_chunks = iblob::bao_num_chunks(total_bytes as u64);
    let req = iblob::DiskRangeReq {
        hash:        hash,
        start_chunk: 0,
        chunk_count: total_chunks,
    };
    var got: u8[>..] = [];
    assert(iblob::disk_store_read_verified_range(store, req, got));
    assert(got.len == total_bytes);
    for i in total_bytes {
        assert(got[i] == pattern_byte(i));
    }
}

fn test_wire_codecs() {
    var h = iblob::BlobHash { .. };
    for i in 32 { h.bytes[i] = ((i * 7 + 13) & 0xFF) as u8; }

    // 1. Request codec roundtrips and rejection cases.
    let r_cp = iblob::DiskBlobRequest {
        kind:        iblob::DiskBlobReqKind.ChunkProof,
        hash:        h,
        start_chunk: 42,
        chunk_count: 1,
    };
    let r_rng = iblob::DiskBlobRequest {
        kind:        iblob::DiskBlobReqKind.Range,
        hash:        h,
        start_chunk: 10,
        chunk_count: 64,
    };
    let r_col = iblob::DiskBlobRequest {
        kind: iblob::DiskBlobReqKind.Collection,
        hash: h,
        ..
    };
    var wire: u8[>..] = [];
    assert(iblob::encode_disk_blob_req(r_cp, wire));
    let dec_cp, ok_cp = iblob::decode_disk_blob_req(wire[..]);
    assert(ok_cp && dec_cp.kind == iblob::DiskBlobReqKind.ChunkProof && dec_cp.start_chunk == 42);
    assert(core::ct_eq_bytes(dec_cp.hash.bytes[..], h.bytes[..]));

    wire.clear();
    assert(iblob::encode_disk_blob_req(r_rng, wire));
    let dec_rng, ok_rng = iblob::decode_disk_blob_req(wire[..]);
    assert(ok_rng && dec_rng.kind == iblob::DiskBlobReqKind.Range);
    assert(dec_rng.start_chunk == 10 && dec_rng.chunk_count == 64);

    wire.clear();
    assert(iblob::encode_disk_blob_req(r_col, wire));
    let dec_col, ok_col = iblob::decode_disk_blob_req(wire[..]);
    assert(ok_col && dec_col.kind == iblob::DiskBlobReqKind.Collection);

    wire[5] = 0x7F; // Unknown tag rejected
    let _, bad_tag = iblob::decode_disk_blob_req(wire[..]);
    assert(!bad_tag);
    wire[5] = iblob::DISK_BLOB_REQ_COLLECTION;
    wire.push(0x00); // Trailing garbage rejected
    let _, bad_trail = iblob::decode_disk_blob_req(wire[..]);
    assert(!bad_trail);
    let _, bad_trunc = iblob::decode_disk_blob_req(wire[..12]);
    assert(!bad_trunc);

    // 2. Response header and chunk frame codecs.
    let hdr = iblob::DiskBlobRespWireHeader {
        status:      iblob::DISK_BLOB_RESP_OK,
        total_bytes: 82237,
        start_chunk: 0,
        chunk_count: 81,
    };
    var hwire: u8[>..] = [];
    assert(iblob::encode_disk_resp_header(hdr, hwire));
    let dhdr, used_h, ok_h = iblob::decode_disk_resp_header(hwire[..]);
    assert(ok_h && used_h == iblob::DISK_BLOB_HDR_WIRE_LEN && dhdr.total_bytes == 82237);
    let bad_hdr_b: u8[1] = [0x55];
    let _, _, ok_bh = iblob::decode_disk_resp_header(bad_hdr_b[..]);
    assert(!ok_bh);

    var proof = iblob::DiskChunkProof { total_bytes: 2048, .. };
    var node = iblob::DiskRangeProofNode { .. };
    for i in 32 {
        node.left_cv[i] = (i as u8) + 1;
        node.right_cv[i] = (i as u8) + 33;
    }
    assert(proof.nodes.try_push(node));
    var fwire: u8[>..] = [];
    assert(iblob::encode_disk_chunk_frame(1, "chunk-payload-ok", proof, fwire));
    let flen, ok_fl = iblob::peek_disk_chunk_frame_len(fwire[..]);
    assert(ok_fl && flen == fwire.len);
    let zero_hdr: u8[2] = [0x00, 0x00];
    let _, ok_zl = iblob::peek_disk_chunk_frame_len(zero_hdr[..]);
    assert(!ok_zl);
    let big_hdr: u8[2] = [0x40, 0x00];
    let _, ok_bl = iblob::peek_disk_chunk_frame_len(big_hdr[..]);
    assert(!ok_bl);
    var df = iblob::DiskChunkFrame { .. };
    assert(iblob::decode_disk_chunk_frame(fwire[..], 2048, df));
    assert(df.chunk_idx == 1 && df.data[..] == "chunk-payload-ok" && df.proof.nodes.len == 1);
    assert(!iblob::decode_disk_chunk_frame(fwire[..fwire.len - 3], 2048, df));

    // Additional wire codec rejection & roundtrip branches.
    let bad_req_oob = iblob::DiskBlobRequest {
        kind: iblob::DiskBlobReqKind.ChunkProof, hash: h, start_chunk: iblob::DISK_MAX_BLOB_CHUNKS, ..
    };
    var dummy_w: u8[>..] = [];
    assert(!iblob::encode_disk_blob_req(bad_req_oob, dummy_w));
    let r_eof = iblob::DiskBlobRequest { kind: iblob::DiskBlobReqKind.Range, hash: h, .. };
    assert(iblob::encode_disk_blob_req(r_eof, dummy_w));
    let dec_eof, ok_eof = iblob::decode_disk_blob_req(dummy_w[..]);
    assert(ok_eof && dec_eof.chunk_count == 0);
    dummy_w[0] ^= 0xFF;
    let _, bad_magic = iblob::decode_disk_blob_req(dummy_w[..]);
    assert(!bad_magic);

    for st in [iblob::DISK_BLOB_RESP_NOT_FOUND, iblob::DISK_BLOB_RESP_BAD_REQUEST] {
        var ehw: u8[>..] = [];
        let ehdr = iblob::DiskBlobRespWireHeader { status: st, .. };
        assert(iblob::encode_disk_resp_header(ehdr, ehw));
        let eh_dec, eh_used, eh_ok = iblob::decode_disk_resp_header(ehw[..]);
        assert(eh_ok && eh_used == 1 && eh_dec.status == st);
    }
    var bad_hw: u8[>..] = [];
    let bad_st_hdr = iblob::DiskBlobRespWireHeader { status: 0x77, .. };
    assert(!iblob::encode_disk_resp_header(bad_st_hdr, bad_hw));
    let zero_cc_hdr = iblob::DiskBlobRespWireHeader {
        status: iblob::DISK_BLOB_RESP_OK, total_bytes: 1024, chunk_count: 0, ..
    };
    assert(!iblob::encode_disk_resp_header(zero_cc_hdr, bad_hw));
    let _, _, bad_empty_h = iblob::decode_disk_resp_header("");
    assert(!bad_empty_h);
    let _, _, bad_short_ok = iblob::decode_disk_resp_header(hwire[..10]);
    assert(!bad_short_ok);

    var big_chunk: u8[1025] = [0x11; 1025];
    assert(!iblob::encode_disk_chunk_frame(0, big_chunk[..], proof, bad_hw));
    var extra_fw: u8[>..] = [];
    extra_fw.append(fwire[..]);
    extra_fw.push(0x00);
    assert(!iblob::decode_disk_chunk_frame(extra_fw[..], 2048, df));
}
fn step_until_connected(
    router:    ip::Router&,
    srv:       iblob::DiskBlobServer&,
    srv_store: const iblob::DiskBlobStore&,
    cli_ep:    ie::Endpoint&,
    cli_cid:   u64&,
    now_ns:    u64&,
    max_ticks: i64,
) -> bool {
    var connected = false;
    var ev = ie::IrohEndpointEvent { .. };
    for _ in max_ticks {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_DISK_BLOBS_HANDLER_ID {
                iblob::disk_blob_server_on_event(srv, srv_store, ep, rev);
            }
        };
        iblob::disk_blob_server_step(srv, srv_store, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            if ev.kind == ie::IrohEndpointEventKind.Connected && ev.conn_id == cli_cid {
                connected = true;
            }
        }
        if connected { return true; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    return false;
}

fn run_store_transfer(
    router:    ip::Router&,
    srv:       iblob::DiskBlobServer&,
    srv_store: const iblob::DiskBlobStore&,
    cli_ep:    ie::Endpoint&,
    cli_store: iblob::DiskBlobStore&,
    cli:       iblob::DiskBlobTransfer&,
    now_ns:    u64&,
    max_ticks: i64,
) -> bool {
    var ev = ie::IrohEndpointEvent { .. };
    for _ in max_ticks {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_DISK_BLOBS_HANDLER_ID {
                iblob::disk_blob_server_on_event(srv, srv_store, ep, rev);
            }
        };
        iblob::disk_blob_server_step(srv, srv_store, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            let _ = iblob::disk_client_on_event(cli, cli_store, cli_ep, ev);
        }
        if cli.done || cli.failed { return cli.done && !cli.failed; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    return false;
}

fn run_range_transfer(
    router:    ip::Router&,
    srv:       iblob::DiskBlobServer&,
    srv_store: const iblob::DiskBlobStore&,
    cli_ep:    ie::Endpoint&,
    cli:       iblob::DiskBlobTransfer&,
    out_bytes: u8[>..]&,
    out_proof: iblob::DiskChunkProof&,
    now_ns:    u64&,
    max_ticks: i64,
) -> bool {
    var ev = ie::IrohEndpointEvent { .. };
    for _ in max_ticks {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_DISK_BLOBS_HANDLER_ID {
                iblob::disk_blob_server_on_event(srv, srv_store, ep, rev);
            }
        };
        iblob::disk_blob_server_step(srv, srv_store, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            let _ = iblob::disk_client_range_on_event(cli, cli_ep, ev, out_bytes, out_proof);
        }
        if cli.done || cli.failed { return cli.done && !cli.failed; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    return false;
}

fn run_collection_download(
    router:    ip::Router&,
    srv:       iblob::DiskBlobServer&,
    srv_store: const iblob::DiskBlobStore&,
    cli_ep:    ie::Endpoint&,
    cli_store: iblob::DiskBlobStore&,
    dl:        iblob::DiskCollectionDownload&,
    now_ns:    u64&,
    max_ticks: i64,
) -> bool {
    var ev = ie::IrohEndpointEvent { .. };
    for _ in max_ticks {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_DISK_BLOBS_HANDLER_ID {
                iblob::disk_blob_server_on_event(srv, srv_store, ep, rev);
            }
        };
        iblob::disk_blob_server_step(srv, srv_store, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            let _ = iblob::disk_collection_download_on_event(dl, cli_store, cli_ep, ev);
        }
        if dl.state == iblob::DiskCollectionState.Complete { return true; }
        if dl.state == iblob::DiskCollectionState.Failed { return false; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    return false;
}
fn test_live_quic_raw_and_range(base_dir: const u8[:]) {
    var srv_dir:  u8[>..] = [];
    var cli_dir:  u8[>..] = [];
    var src_path: u8[>..] = [];
    join_path(base_dir, "srv1", srv_dir);
    join_path(base_dir, "cli1", cli_dir);
    join_path(base_dir, "large.bin", src_path);

    var srv_store, ok_s1 = iblob::disk_store_init(srv_dir[..]);
    var cli_store, ok_c1 = iblob::disk_store_init(cli_dir[..]);
    assert(ok_s1 && ok_c1);

    let total_bytes: i64 = 80 * 1024 + 317; // 82237 bytes (>64 KiB, 81 Bao chunks)
    write_large_pattern_file(src_path[..], total_bytes);
    let large_hash, put_bytes, ok_put = iblob::disk_store_put_from_file(srv_store, src_path[..]);
    assert(ok_put && put_bytes == (total_bytes as u64));
    delete_file(src_path[..]);

    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(
        rb, iblob::IROH_DISK_BLOBS_ALPN, iblob::IROH_DISK_BLOBS_HANDLER_ID,
    ));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var srv = iblob::DiskBlobServer { .. };
    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, iblob::IROH_DISK_BLOBS_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);
    assert(step_until_connected(router, srv, srv_store, cli_ep, cli_cid, now_ns, 80));

    // 1. Full >64 KiB blob disk-to-disk streaming transfer into DiskBlobStaging.
    var xfer = iblob::DiskBlobTransfer { .. };
    assert(iblob::disk_client_start_blob(xfer, cli_ep, cli_cid, large_hash));
    assert(run_store_transfer(router, srv, srv_store, cli_ep, cli_store, xfer, now_ns, 240));
    assert(srv.completed_txs == 1 && !has_stage_files(cli_dir[..]));
    verify_store_blob_pattern(cli_store, large_hash, total_bytes);

    // 2. Single chunk proof request (`DISK_BLOB_REQ_CHUNK_PROOF`) for chunk 37.
    var cp_cli = iblob::DiskBlobTransfer { .. };
    var cp_bytes: u8[>..] = [];
    var cp_proof = iblob::DiskChunkProof { .. };
    assert(iblob::disk_client_start_chunk_proof(cp_cli, cli_ep, cli_cid, large_hash, 37));
    assert(run_range_transfer(
        router, srv, srv_store, cli_ep, cp_cli, cp_bytes, cp_proof, now_ns, 80,
    ));
    assert(cp_bytes.len == 1024 && cp_proof.nodes.len > 0);
    assert(iblob::disk_verify_chunk_with_proof(large_hash, 37, cp_bytes[..], cp_proof));
    for i in 1024 { assert(cp_bytes[i] == pattern_byte(37 * 1024 + i)); }

    // 3. Partial range request (`DISK_BLOB_REQ_RANGE`) for chunks [60, 81) to EOF.
    var rng_cli = iblob::DiskBlobTransfer { .. };
    var rng_bytes: u8[>..] = [];
    var rng_proof = iblob::DiskChunkProof { .. };
    let rreq = iblob::DiskRangeReq { hash: large_hash, start_chunk: 60, chunk_count: 21 };
    assert(iblob::disk_client_start_range(rng_cli, cli_ep, cli_cid, rreq));
    assert(run_range_transfer(
        router, srv, srv_store, cli_ep, rng_cli, rng_bytes, rng_proof, now_ns, 120,
    ));
    let want_tail = total_bytes - 60 * 1024;
    assert(rng_bytes.len == want_tail);
    for i in want_tail { assert(rng_bytes[i] == pattern_byte(60 * 1024 + i)); }

    // 4. Missing hash (`NOT_FOUND`) and out-of-range chunk (`BAD_REQUEST`) rejection.
    var miss_cli = iblob::DiskBlobTransfer { .. };
    let miss_hash = iblob::BlobHash { bytes: [0xA5; 32] };
    assert(iblob::disk_client_start_blob(miss_cli, cli_ep, cli_cid, miss_hash));
    assert(!run_store_transfer(router, srv, srv_store, cli_ep, cli_store, miss_cli, now_ns, 80));
    assert(miss_cli.failed && miss_cli.resp_status == iblob::DISK_BLOB_RESP_NOT_FOUND);

    var oob_cli = iblob::DiskBlobTransfer { .. };
    var oob_bytes: u8[>..] = [];
    var oob_proof = iblob::DiskChunkProof { .. };
    assert(iblob::disk_client_start_chunk_proof(oob_cli, cli_ep, cli_cid, large_hash, 999));
    assert(!run_range_transfer(
        router, srv, srv_store, cli_ep, oob_cli, oob_bytes, oob_proof, now_ns, 80,
    ));
    assert(oob_cli.failed && oob_cli.resp_status == iblob::DISK_BLOB_RESP_BAD_REQUEST);
    assert(srv.rejected_reqs == 2);
}
fn test_live_quic_collection(base_dir: const u8[:]) {
    var srv_dir:    u8[>..] = [];
    var cli_dir:    u8[>..] = [];
    var shard_path: u8[>..] = [];
    join_path(base_dir, "srv2", srv_dir);
    join_path(base_dir, "cli2", cli_dir);
    join_path(base_dir, "shard0.bin", shard_path);

    var srv_store, ok_s = iblob::disk_store_init(srv_dir[..]);
    var cli_store, ok_c = iblob::disk_store_init(cli_dir[..]);
    assert(ok_s && ok_c);

    let cfg_bytes = "{\"model\":\"tiny-q4\",\"layers\":4}";
    let cfg_hash, ok_cfg = iblob::disk_store_put_bytes(srv_store, cfg_bytes);
    let empty_hash, ok_emp = iblob::disk_store_put_bytes(srv_store, "");
    let shard_len: i64 = 70000;
    write_large_pattern_file(shard_path[..], shard_len);
    let shard_hash, shard_sz, ok_sh = iblob::disk_store_put_from_file(srv_store, shard_path[..]);
    assert(ok_cfg && ok_emp && ok_sh && shard_sz == (shard_len as u64));
    delete_file(shard_path[..]);

    var col = iblob::BlobCollection { .. };
    assert(iblob::collection_add_entry(col, "config.json", cfg_hash, cfg_bytes.len as u64));
    assert(iblob::collection_add_entry(col, "empty.bin", empty_hash, 0));
    assert(iblob::collection_add_entry(col, "weights/shard0.bin", shard_hash, shard_sz));
    assert(iblob::collection_add_entry(col, "weights/cfg_dup.json", cfg_hash, cfg_bytes.len as u64));

    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(
        rb, iblob::IROH_DISK_BLOBS_ALPN, iblob::IROH_DISK_BLOBS_HANDLER_ID,
    ));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 2000000000;
    defer ip::router_shutdown(router, now_ns);

    let dial_addr = ie::endpoint_addr(router.ep);
    var ticket_str: u8[..2048] = [];
    let ticket, ok_tk = iblob::collection_create_ticket(srv_store, col, dial_addr, ticket_str);
    assert(ok_tk && ticket.format == iblob::BlobFormat.HashSeq);
    let parsed_tk, ok_ptk = iblob::parse_blob_ticket(ticket_str[..]);
    assert(ok_ptk && parsed_tk.format == iblob::BlobFormat.HashSeq);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var srv = iblob::DiskBlobServer { .. };
    var cli_cid, err_d = ie::endpoint_dial(
        cli_ep, parsed_tk.addr, iblob::IROH_DISK_BLOBS_ALPN, now_ns,
    );
    assert(err_d == ie::IrohEndpointError.None);
    assert(step_until_connected(router, srv, srv_store, cli_ep, cli_cid, now_ns, 80));

    var dl = iblob::DiskCollectionDownload { .. };
    assert(iblob::disk_ticket_download_start(dl, cli_ep, cli_cid, parsed_tk));
    assert(run_collection_download(router, srv, srv_store, cli_ep, cli_store, dl, now_ns, 300));
    assert(!has_stage_files(cli_dir[..]));

    let loaded_col, ok_ld = iblob::collection_store_load(cli_store, parsed_tk.hash);
    assert(ok_ld && loaded_col.entries.len == 4);
    assert(loaded_col.entries[2].name[..] == "weights/shard0.bin");

    var got_cfg: u8[>..] = [];
    let cfg_req = iblob::DiskRangeReq { hash: cfg_hash, start_chunk: 0, chunk_count: 1 };
    assert(iblob::disk_store_read_verified_range(cli_store, cfg_req, got_cfg));
    assert(got_cfg[..] == cfg_bytes);

    var got_emp: u8[>..] = [];
    let emp_req = iblob::DiskRangeReq { hash: empty_hash, start_chunk: 0, chunk_count: 1 };
    assert(iblob::disk_store_read_verified_range(cli_store, emp_req, got_emp));
    assert(got_emp.len == 0);
    verify_store_blob_pattern(cli_store, shard_hash, shard_len);

    // Also verify direct `disk_collection_download_start` and Raw `disk_ticket_download_start`.
    var cli_dir2: u8[>..] = [];
    join_path(base_dir, "cli2_raw", cli_dir2);
    var cli_store2, ok_c2 = iblob::disk_store_init(cli_dir2[..]);
    assert(ok_c2);
    let raw_tk = iblob::BlobTicket {
        addr:   parsed_tk.addr,
        format: iblob::BlobFormat.Raw,
        hash:   cfg_hash,
    };
    var dl_raw = iblob::DiskCollectionDownload { .. };
    assert(iblob::disk_ticket_download_start(dl_raw, cli_ep, cli_cid, raw_tk));
    assert(run_collection_download(router, srv, srv_store, cli_ep, cli_store2, dl_raw, now_ns, 80));
    assert(iblob::disk_store_has_blob(cli_store2, cfg_hash));

    var dl_col2 = iblob::DiskCollectionDownload { .. };
    assert(iblob::disk_collection_download_start(dl_col2, cli_ep, cli_cid, parsed_tk.hash));
    assert(run_collection_download(router, srv, srv_store, cli_ep, cli_store2, dl_col2, now_ns, 300));
    assert(iblob::disk_store_has_blob(cli_store2, shard_hash));

    // Verify resume skips already-verified entries and bad manifest/state errors fail cleanly.
    var dl_resume = iblob::DiskCollectionDownload { .. };
    assert(iblob::disk_collection_download_start(dl_resume, cli_ep, cli_cid, parsed_tk.hash));
    assert(run_collection_download(router, srv, srv_store, cli_ep, cli_store2, dl_resume, now_ns, 120));

    var dl_bad_col = iblob::DiskCollectionDownload { .. };
    assert(iblob::disk_collection_download_start(dl_bad_col, cli_ep, cli_cid, cfg_hash));
    assert(!run_collection_download(router, srv, srv_store, cli_ep, cli_store2, dl_bad_col, now_ns, 80));
    assert(dl_bad_col.state == iblob::DiskCollectionState.Failed);

    var dl_idle = iblob::DiskCollectionDownload { .. };
    let dummy_ev = ie::IrohEndpointEvent { .. };
    assert(!iblob::disk_collection_download_on_event(dl_idle, cli_store2, cli_ep, dummy_ev));
    dl_idle.state = iblob::DiskCollectionState.Complete;
    assert(iblob::disk_collection_download_on_event(dl_idle, cli_store2, cli_ep, dummy_ev));

    var bad_rcli = iblob::DiskBlobTransfer { .. };
    let zero_rreq = iblob::DiskRangeReq { hash: cfg_hash, start_chunk: 0, chunk_count: 0 };
    assert(!iblob::disk_client_start_range(bad_rcli, cli_ep, cli_cid, zero_rreq));
    var sized_cli = iblob::DiskBlobTransfer { .. };
    assert(iblob::disk_client_start_blob_sized(sized_cli, cli_ep, cli_cid, cfg_hash, 999999));
    assert(!run_store_transfer(router, srv, srv_store, cli_ep, cli_store2, sized_cli, now_ns, 80));
    assert(sized_cli.failed);

    var wrong_mode = iblob::DiskBlobTransfer { mode: iblob::DiskTransferMode.SingleChunk, .. };
    assert(!iblob::disk_client_on_event(wrong_mode, cli_store2, cli_ep, dummy_ev));
    var wrong_rmode = iblob::DiskBlobTransfer { mode: iblob::DiskTransferMode.ToStore, .. };
    var rout: u8[>..] = [];
    var rproof = iblob::DiskChunkProof { .. };
    assert(!iblob::disk_client_range_on_event(wrong_rmode, cli_ep, dummy_ev, rout, rproof));
}
fn send_rogue_response(
    ep:          ie::Endpoint&,
    conn_id:     u64,
    stream_id:   u64,
    store:       const iblob::DiskBlobStore&,
    hash:        const iblob::BlobHash&,
    attack_mode: i64,
) {
    var blob_path: u8[..384] = [];
    assert(iblob::disk_store_entry_path(store, hash, ".blob", blob_path));
    var p0 = iblob::DiskChunkProof { .. };
    var p1 = iblob::DiskChunkProof { .. };
    assert(iblob::disk_store_extract_chunk_proof(store, hash, 0, p0));
    assert(iblob::disk_store_extract_chunk_proof(store, hash, 1, p1));
    var c0: u8[>..] = [];
    var c1: u8[>..] = [];
    assert(read_file(blob_path[..], 0, 1024, c0) == 1024);
    assert(read_file(blob_path[..], 1024, 1024, c1) == 1024);

    var out: u8[>..] = [];
    let hdr = iblob::DiskBlobRespWireHeader {
        status:      iblob::DISK_BLOB_RESP_OK,
        total_bytes: p0.total_bytes,
        start_chunk: 0,
        chunk_count: 4,
    };
    assert(iblob::encode_disk_resp_header(hdr, out));
    if attack_mode == 2 {
        assert(p0.nodes.len > 0);
        p0.nodes.pop(); // Truncate Merkle sibling path
    }
    assert(iblob::encode_disk_chunk_frame(0, c0[..], p0, out));
    if attack_mode == 1 {
        c1[17] = c1[17] ^ 0x01; // Flip 1 bit in chunk 1 payload
        assert(iblob::encode_disk_chunk_frame(1, c1[..], p1, out));
    } else if attack_mode == 3 {
        assert(iblob::encode_disk_chunk_frame(1, c1[..], p1, out));
    }
    let fin = attack_mode == 3;
    let nw, ok_w = ie::endpoint_stream_write(ep, conn_id, stream_id, out[..], fin);
    assert(ok_w && nw == out.len);
}

fn run_rogue_case(
    base_dir:    const u8[:],
    srv_store:   const iblob::DiskBlobStore&,
    hash:        const iblob::BlobHash&,
    attack_mode: i64,
    tag:         const u8[:],
) {
    var cli_dir: u8[>..] = [];
    join_path(base_dir, tag, cli_dir);
    var cli_store, ok_c = iblob::disk_store_init(cli_dir[..]);
    assert(ok_c);

    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(
        rb, iblob::IROH_DISK_BLOBS_ALPN, iblob::IROH_DISK_BLOBS_HANDLER_ID,
    ));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 3000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, iblob::IROH_DISK_BLOBS_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var ev = ie::IrohEndpointEvent { .. };
    var connected = false;
    for _ in 60 {
        let _ = ip::router_step(router, now_ns) { _hid, _ep, _rev => };
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            if ev.kind == ie::IrohEndpointEventKind.Connected && ev.conn_id == cli_cid {
                connected = true;
            }
        }
        if connected { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(connected);

    var cli = iblob::DiskBlobTransfer { .. };
    assert(iblob::disk_client_start_blob(cli, cli_ep, cli_cid, hash));
    var req_buf: u8[>..] = [];
    var tmp:     u8[>..] = [];
    var sent_rogue = false;
    for _ in 80 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_DISK_BLOBS_HANDLER_ID &&
                rev.kind == ie::IrohEndpointEventKind.StreamReadable {
                tmp.clear();
                var fin = false;
                let n = ie::endpoint_stream_read(ep, rev.conn_id, rev.stream_id, tmp, fin);
                if n > 0 { req_buf.append(tmp[..n]); }
                if fin && !sent_rogue {
                    sent_rogue = true;
                    send_rogue_response(ep, rev.conn_id, rev.stream_id, srv_store, hash, attack_mode);
                }
            }
        };
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            let _ = iblob::disk_client_on_event(cli, cli_store, cli_ep, ev);
        }
        if cli.failed { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(cli.failed && !cli.done);
    assert(!iblob::disk_store_has_blob(cli_store, hash));
    assert(!has_stage_files(cli_dir[..]));
}
fn test_adversarial_corruption(base_dir: const u8[:]) {
    var srv_dir: u8[>..] = [];
    var cli_dir: u8[>..] = [];
    join_path(base_dir, "srv3", srv_dir);
    join_path(base_dir, "cli3_disk", cli_dir);
    var srv_store, ok_s = iblob::disk_store_init(srv_dir[..]);
    var cli_store, ok_c = iblob::disk_store_init(cli_dir[..]);
    assert(ok_s && ok_c);

    var payload: u8[>..] = [];
    fill_pattern_slice(payload, 0, 4096);
    let hash, ok_put = iblob::disk_store_put_bytes(srv_store, payload[..]);
    assert(ok_put);

    // 1. Live QUIC rogue server: flipped chunk payload, truncated Merkle proof, truncated stream.
    run_rogue_case(base_dir, srv_store, hash, 1, "cli_rogue_bitflip");
    run_rogue_case(base_dir, srv_store, hash, 2, "cli_rogue_trunc_proof");
    run_rogue_case(base_dir, srv_store, hash, 3, "cli_rogue_trunc_stream");

    // 2. Tamper server's stored `.blob` on disk; DiskBlobServer refuses to serve corrupted chunk.
    var blob_path: u8[..384] = [];
    assert(iblob::disk_store_entry_path(srv_store, hash, ".blob", blob_path));
    var raw_blob: u8[>..] = [];
    assert(read_file(blob_path[..], 0, 4096, raw_blob) == 4096);
    raw_blob[2500] = raw_blob[2500] ^ 0x80;
    assert(write_file(blob_path[..], raw_blob[..]));

    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(
        rb, iblob::IROH_DISK_BLOBS_ALPN, iblob::IROH_DISK_BLOBS_HANDLER_ID,
    ));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 4000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var srv = iblob::DiskBlobServer { .. };
    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, iblob::IROH_DISK_BLOBS_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);
    assert(step_until_connected(router, srv, srv_store, cli_ep, cli_cid, now_ns, 80));

    var cli = iblob::DiskBlobTransfer { .. };
    assert(iblob::disk_client_start_blob(cli, cli_ep, cli_cid, hash));
    assert(!run_store_transfer(router, srv, srv_store, cli_ep, cli_store, cli, now_ns, 100));
    assert(cli.failed && !cli.done);
    assert(!iblob::disk_store_has_blob(cli_store, hash));
    assert(!has_stage_files(cli_dir[..]));
}

fn test_disk_stream_reset_cleanup() {
    // BLOB_C02: StreamReset cleanup drops DiskBlobServer req and tx stream slots.
    var srv = iblob::DiskBlobServer { .. };
    assert(srv.reqs.try_push(iblob::DiskBlobServerReqSlot {
        active: true, conn_id: 99, stream_id: 16, ..
    }));
    assert(srv.txs.try_push(iblob::DiskBlobServerTxSlot {
        active: true, conn_id: 99, stream_id: 16, ..
    }));
    iblob::drop_disk_stream_slots(srv, 99, 16);
    assert(!srv.reqs[0].active && !srv.txs[0].active);
}

fn main() {
    var raw_arg: u8[>..] = [];
    if arg_count() >= 2 {
        arg(1, raw_arg);
    } else {
        raw_arg.append("tmp_verify_disk_transfer");
    }
    var base_dir: u8[>..] = [];
    pick_test_root(raw_arg[..], base_dir);

    test_wire_codecs();
    test_live_quic_raw_and_range(base_dir[..]);
    test_live_quic_collection(base_dir[..]);
    test_adversarial_corruption(base_dir[..]);
    test_disk_stream_reset_cleanup();

    cleanup_tree(base_dir[..]);
    print("IROH_DISK_TRANSFER_OK\n");
}
