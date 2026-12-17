// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of MemoryLookup, Router ALPN dispatch, BlobTicket postcard/base32,
// and BLAKE3 Bao verified chunk streaming over QUIC RPK streams.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_PROTOCOL_BLOBS_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.lookup.memory;
import iroh.protocol.router;
import iroh.blobs.ticket;
import iroh.blobs.blobs_wire;
import iroh.blobs.bao_stream;

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ip = iroh_protocol;

const ECHO_ALPN:       const u8[:] = "iroh/echo/1";
const ECHO_HANDLER_ID: u32         = 1;

fn make_deterministic_pattern(len: i64, seed: u8) -> u8[>..] {
    var out: u8[>..] = [];
    for i in len {
        out.push(((i * 131 + (seed as i64) * 17) & 0xFF) as u8);
    }
    return out;
}

fn test_memory_lookup() {
    let _, bad_prov = il::memory_lookup_with_provenance("");
    assert(!bad_prov);
    var dir, ok_dir = il::memory_lookup_with_provenance("static-peer-map");
    assert(ok_dir && dir.provenance[..] == "static-peer-map");

    let seed_a: u8[32] = [0x11; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let id_a = ib::secret_key_public(sk_a);

    let seed_b: u8[32] = [0x22; 32];
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let id_b = ib::secret_key_public(sk_b);

    // Invalid endpoint ID (all 0xFF fails Edwards decompression) must be rejected.
    var bad_info = il::EndpointInfo { .. };
    for i in 32 { bad_info.endpoint_id.bytes[i] = 0xFF; }
    assert(!il::memory_lookup_set_info(dir, bad_info));

    // Add initial EndpointAddr for A, then merge additional IP + user data.
    var addr_a = ib::EndpointAddr { id: id_a, .. };
    let ip4, _ = core::parse_ip_addr("127.0.0.1");
    let ip6, _ = core::parse_ip_addr("::1");
    assert(ib::endpoint_addr_add_ip(addr_a, ip4, 4111));
    assert(ib::endpoint_addr_add_relay(addr_a, "https://relay-a.iroh.invalid/"));
    assert(il::memory_lookup_add_addr(dir, addr_a));

    var extra_a = il::EndpointInfo { endpoint_id: id_a, .. };
    assert(il::endpoint_info_add_ip(extra_a, ip6, 4222));
    assert(il::endpoint_info_set_user_data(extra_a, "peer-alpha"));
    assert(il::memory_lookup_add_info(dir, extra_a));

    let got_info, ok_gi = il::memory_lookup_get_info(dir, id_a);
    assert(ok_gi && got_info.addrs.len == 2 && got_info.relay_urls.len == 1);
    assert(got_info.has_user_data && got_info.user_data.bytes[..] == "peer-alpha");

    let ent, ok_ent = il::memory_lookup_resolve_entry(dir, id_a);
    assert(ok_ent && ent.last_updated_us > 0);

    // Set overwrites existing entry cleanly.
    var ov_a = il::EndpointInfo { endpoint_id: id_a, .. };
    assert(il::endpoint_info_add_ip(ov_a, ip4, 9001));
    assert(il::memory_lookup_set_info(dir, ov_a));
    let addr_back, ok_ab = il::memory_lookup_get_addr(dir, id_a);
    assert(ok_ab && addr_back.ip_addrs.len == 1 && addr_back.ip_addrs[0].port == 9001);

    // Bulk constructor & remove_info.
    var addrs: ib::EndpointAddr[..2] = [];
    assert(addrs.try_push(addr_a));
    var addr_b = ib::EndpointAddr { id: id_b, .. };
    assert(ib::endpoint_addr_add_ip(addr_b, ip4, 5555));
    assert(addrs.try_push(addr_b));
    var bulk, ok_bulk = il::memory_lookup_from_addrs(addrs[..]);
    assert(ok_bulk && bulk.entries.len == 2);

    let rem, ok_rem = il::memory_lookup_remove_info(bulk, id_a);
    assert(ok_rem && core::ct_eq_bytes(rem.endpoint_id.bytes[..], id_a.bytes[..]));
    let _, still_there = il::memory_lookup_get_info(bulk, id_a);
    assert(!still_there && bulk.entries.len == 1);
}

fn test_blob_tickets_and_base32() {
    var b32: u8[..64] = [];
    assert(iblob::encode_base32_nopad("foo", b32));
    assert(b32[..] == "mzxw6");
    var raw_dec: u8[..64] = [];
    assert(iblob::decode_base32_nopad("MZXW6", raw_dec) && raw_dec[..] == "foo");
    assert(!iblob::decode_base32_nopad("mzxw", raw_dec));   // Non-zero trailing 4 pad bits
    assert(!iblob::decode_base32_nopad("a", raw_dec));      // Invalid 1-char (5 bits)
    assert(!iblob::decode_base32_nopad("mzxw7", raw_dec));  // Non-zero trailing pad bits

    let seed: u8[32] = [0x33; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let id = ib::secret_key_public(sk);
    var addr = ib::EndpointAddr { id: id, .. };
    let ip4, _ = core::parse_ip_addr("203.0.113.42");
    let ip6, _ = core::parse_ip_addr("2001:db8::7");
    assert(ib::endpoint_addr_add_ip(addr, ip4, 11223));
    assert(ib::endpoint_addr_add_ip(addr, ip6, 4433));
    assert(ib::endpoint_addr_add_relay(addr, "https://relay.example.com/"));

    var h = iblob::BlobHash { bytes: core::blake3("ticket-payload") };
    var hex: u8[..64] = [];
    assert(iblob::format_blob_hash_hex(h, hex) && hex.len == 64);
    let h_parsed, ok_hp = iblob::parse_blob_hash_hex(hex[..]);
    assert(ok_hp && core::ct_eq_bytes(h_parsed.bytes[..], h.bytes[..]));
    let _, bad_hp = iblob::parse_blob_hash_hex("zzzz");
    assert(!bad_hp);

    let bt = iblob::BlobTicket { addr: addr, format: iblob::BlobFormat.HashSeq, hash: h };
    var bt_str: u8[..2048] = [];
    assert(iblob::format_blob_ticket(bt, bt_str));
    assert(core::starts_with(bt_str[..], "bloba"));
    let bt_dec, ok_bt = iblob::parse_blob_ticket(bt_str[..]);
    assert(ok_bt && bt_dec.format == iblob::BlobFormat.HashSeq);
    assert(core::ct_eq_bytes(bt_dec.addr.id.bytes[..], id.bytes[..]));
    assert(core::ct_eq_bytes(bt_dec.hash.bytes[..], h.bytes[..]));
    assert(bt_dec.addr.ip_addrs.len == 2 && bt_dec.addr.relay_urls.len == 1);

    // EndpointTicket roundtrip.
    var et_str: u8[..2048] = [];
    assert(iblob::format_endpoint_ticket(addr, et_str));
    assert(core::starts_with(et_str[..], "endpointa"));
    let et_addr, ok_et = iblob::parse_endpoint_ticket(et_str[..]);
    assert(ok_et && et_addr.ip_addrs.len == 2 && et_addr.relay_urls.len == 1);

    // Negative ticket checks: wrong prefix, garbage base32, corrupted char.
    let _, bad1 = iblob::parse_blob_ticket(et_str[..]);
    assert(!bad1);
    let _, bad2 = iblob::parse_blob_ticket("blob!!!");
    assert(!bad2);
    var tampered: u8[..2048] = [];
    assert(tampered.try_set(bt_str[..]));
    tampered[4] = 'z'; // Corrupts postcard Ticket variant tag
    let _, bad3 = iblob::parse_blob_ticket(tampered[..]);
    assert(!bad3);
    var extra_char: u8[..2048] = [];
    assert(extra_char.try_set(bt_str[..]) && extra_char.try_push('a'));
    let _, bad4 = iblob::parse_blob_ticket(extra_char[..]);
    assert(!bad4);

    // Additional base32/hex/postcard/ticket edge branches & rollback checks.
    var empty_b32: u8[..8] = [];
    assert(iblob::encode_base32_nopad("", empty_b32) && empty_b32.len == 0);
    assert(iblob::decode_base32_nopad("", empty_b32) && empty_b32.len == 0);
    assert(!iblob::decode_base32_nopad("1809", raw_dec));
    var tiny_b32: u8[..2] = [];
    assert(tiny_b32.try_push('X'));
    assert(!iblob::encode_base32_nopad("foo", tiny_b32));
    assert(tiny_b32.len == 1 && tiny_b32[0] == 'X');
    assert(!iblob::decode_base32_nopad("mzxw6", tiny_b32));
    assert(tiny_b32.len == 1 && tiny_b32[0] == 'X');

    let pad_samples: const u8[:] = "fooba";
    for plen in 1..6 {
        var enc_p: u8[..16] = [];
        var dec_p: u8[..16] = [];
        assert(iblob::encode_base32_nopad(pad_samples[..plen], enc_p));
        assert(iblob::decode_base32_nopad(enc_p[..], dec_p));
        assert(dec_p[..] == pad_samples[..plen]);
    }

    var bad_hex: u8[..64] = [];
    assert(bad_hex.try_set(hex[..]));
    bad_hex[10] = 'g';
    let _, ok_bh = iblob::parse_blob_hash_hex(bad_hex[..]);
    assert(!ok_bh);
    var tiny_hex: u8[..10] = [];
    assert(tiny_hex.try_push('Z'));
    assert(!iblob::format_blob_hash_hex(h, tiny_hex));
    assert(tiny_hex.len == 1 && tiny_hex[0] == 'Z');

    var cur_idx: i64 = 1;
    let pstr_over: u8[3] = [0x00, 0x05, 'a'];
    let _, ok_ps1 = iblob::decode_postcard_string_cursor(pstr_over[..], cur_idx);
    assert(!ok_ps1 && cur_idx == 1);

    var dec_addr = ib::EndpointAddr { .. };
    let bad_fam_wire: u8[3] = [0x00, 0x02, 0x01];
    assert(!iblob::decode_ip_port_postcard_cursor(bad_fam_wire[..], cur_idx, dec_addr));
    assert(cur_idx == 1);
    let bad_port0: u8[6] = [0x00, 127, 0, 0, 1, 0x00];
    cur_idx = 0;
    assert(!iblob::decode_ip_port_postcard_cursor(bad_port0[..], cur_idx, dec_addr));
    assert(cur_idx == 0);
    let bad_v6_trunc: u8[4] = [0x01, 1, 2, 3];
    assert(!iblob::decode_ip_port_postcard_cursor(bad_v6_trunc[..], cur_idx, dec_addr));
    assert(cur_idx == 0);

    var bad_id_addr = ib::EndpointAddr { .. };
    for i in 32 { bad_id_addr.id.bytes[i] = 0xFF; }
    assert(!iblob::format_endpoint_ticket(bad_id_addr, et_str));
    let bad_bt = iblob::BlobTicket { addr: bad_id_addr, .. };
    assert(!iblob::format_blob_ticket(bad_bt, bt_str));
    let _, bad_et1 = iblob::parse_endpoint_ticket(bt_str[..]);
    assert(!bad_et1);
    let _, bad_et2 = iblob::parse_endpoint_ticket("endpoint!!!");
    assert(!bad_et2);
    var extra_et: u8[..2048] = [];
    assert(extra_et.try_set(et_str[..]) && extra_et.try_push('a'));
    let _, bad_et3 = iblob::parse_endpoint_ticket(extra_et[..]);
    assert(!bad_et3);

    var bad_id_wire: u8[34] = [0xFF; 34];
    bad_id_wire[32] = 0;
    cur_idx = 0;
    let _, bad_eaddr = iblob::decode_endpoint_addr_postcard_cursor(bad_id_wire[..], cur_idx);
    assert(!bad_eaddr && cur_idx == 0);
}

fn verify_bao_roundtrip_and_tamper(data: const u8[:]) {
    let std_hash = core::blake3(data);
    var bao_wire: u8[>..] = [];
    var bao_hash = iblob::BlobHash { .. };
    assert(iblob::bao_encode(data, bao_wire, bao_hash));
    assert(core::ct_eq_bytes(bao_hash.bytes[..], std_hash[..]));

    // Incremental feed with uneven step sizes (1, 7, 31, 511 bytes).
    var v = iblob::BaoVerifier { .. };
    var out_dec: u8[>..] = [];
    assert(iblob::bao_verifier_init(v, bao_hash, 1048576));
    var off:  i64 = 0;
    var step: i64 = 1;
    while off < bao_wire.len {
        let end = min(bao_wire.len, off + step);
        assert(iblob::bao_verifier_feed(v, bao_wire[off..end], out_dec));
        off = end;
        step = if step == 1 { 7 } else if step == 7 { 31 } else { 511 };
    }
    assert(iblob::bao_verifier_finish(v, out_dec));
    assert(out_dec[..] == data);

    // Tamper tests: header, middle (parent CV or chunk), last byte, truncation, trailing byte.
    var bad = bao_wire;
    bad[0] ^= 0x01;
    var out_bad: u8[>..] = [];
    assert(!iblob::bao_decode_verified(bad[..], bao_hash, 1048576, out_bad));

    if bao_wire.len > 12 {
        var bad_mid = bao_wire;
        bad_mid[10] ^= 0x80;
        assert(!iblob::bao_decode_verified(bad_mid[..], bao_hash, 1048576, out_bad));
    }
    if bao_wire.len > 8 {
        var trunc = bao_wire[..bao_wire.len - 1];
        assert(!iblob::bao_decode_verified(trunc, bao_hash, 1048576, out_bad));
    }
    var extra = bao_wire;
    extra.push(0x99);
    assert(!iblob::bao_decode_verified(extra[..], bao_hash, 1048576, out_bad));
}

fn test_bao_streaming_and_tamper() {
    let p13 = make_deterministic_pattern(13, 1);
    let p1024 = make_deterministic_pattern(1024, 2);
    let p1025 = make_deterministic_pattern(1025, 3);
    let p5000 = make_deterministic_pattern(5000, 4);
    let p16384 = make_deterministic_pattern(16384, 6);
    let p16385 = make_deterministic_pattern(16385, 7);
    let p40960 = make_deterministic_pattern(40960, 5);

    verify_bao_roundtrip_and_tamper("");
    verify_bao_roundtrip_and_tamper(p13[..]);
    verify_bao_roundtrip_and_tamper(p1024[..]);
    verify_bao_roundtrip_and_tamper(p1025[..]);
    verify_bao_roundtrip_and_tamper(p5000[..]);
    verify_bao_roundtrip_and_tamper(p16384[..]);
    verify_bao_roundtrip_and_tamper(p16385[..]);
    verify_bao_roundtrip_and_tamper(p40960[..]);

    // 16 KiB Bao-tree partial range proof (chunks 16..32 = group 1) and verified_size proof.
    let spec_mid = iblob::blob_range_spec_single(16, 32);
    var range_bao: u8[>..] = [];
    var h40 = iblob::BlobHash { .. };
    assert(iblob::bao_encode_spec_append(p40960[..], spec_mid, range_bao, h40));
    assert(range_bao.len == 8 + 64 + 64 + 16384);
    var mid_out: u8[>..] = [];
    assert(iblob::bao_decode_spec_verified(range_bao[..], h40, spec_mid, 1048576, mid_out));
    assert(mid_out.len == 16384 && mid_out[..] == p40960[16384..32768]);

    let spec_vs = iblob::blob_range_spec_verified_size();
    var vs_bao: u8[>..] = [];
    assert(iblob::bao_encode_spec_append(p40960[..], spec_vs, vs_bao, h40));
    var vs_out: u8[>..] = [];
    assert(iblob::bao_decode_spec_verified(vs_bao[..], h40, spec_vs, 1048576, vs_out));
    assert(vs_out.len == 8192 && vs_out[..] == p40960[32768..40960]);

    // Header claiming oversized blob must fail closed immediately.
    var bogus_hdr: u8[8] = [0; 8];
    core::write_le_u64_at(bogus_hdr[..], 0, 999999);
    var out: u8[>..] = [];
    let dummy_h = iblob::BlobHash { .. };
    assert(!iblob::bao_decode_verified(bogus_hdr[..], dummy_h, 1024, out));

    // Direct BaoVerifier & postcard Request / RangeSpecSeq codec edge checks.
    var bad_v = iblob::BaoVerifier { .. };
    assert(!iblob::bao_verifier_init(bad_v, dummy_h, -1));
    assert(!iblob::bao_verifier_init(bad_v, dummy_h, iblob::IROH_BLOBS_MAX_BLOB_BYTES + 1));

    var tiny_wire: u8[>..] = [];
    var tiny_h = iblob::BlobHash { .. };
    assert(iblob::bao_encode("bao-edge", tiny_wire, tiny_h));
    var edge_v = iblob::BaoVerifier { .. };
    var edge_out: u8[>..] = [];
    assert(iblob::bao_verifier_init(edge_v, tiny_h, 64));
    assert(iblob::bao_verifier_feed(edge_v, tiny_wire[..], edge_out));
    assert(edge_v.state == iblob::BaoVerifyState.Complete);
    assert(!iblob::bao_verifier_feed(edge_v, "x", edge_out));
    assert(edge_v.state == iblob::BaoVerifyState.Failed);
    assert(!iblob::bao_verifier_feed(edge_v, "", edge_out));

    var over_v = iblob::BaoVerifier { .. };
    assert(iblob::bao_verifier_init(over_v, tiny_h, 8));
    var huge_chunk: u8[>..] = [];
    let lim = iblob::bao_verifier_max_wire(8);
    for _ in lim + 2 { huge_chunk.push(0x41); }
    assert(!iblob::bao_verifier_feed(over_v, huge_chunk[..], edge_out));

    // Upstream postcard wire checks: GetRequest::blob, GetRequest::all, GetMany, Observe, Push.
    let req_blob = iblob::blob_get_request_blob(tiny_h);
    var req_wire: u8[>..] = [];
    assert(iblob::encode_blob_get_req(req_blob, req_wire));
    assert(req_wire.len == 39);
    assert(req_wire[33] == 0x02 && req_wire[34] == 0x00 && req_wire[35] == 0x01);
    let dec_req, ok_dr = iblob::decode_blob_get_req(req_wire[..]);
    assert(ok_dr && core::ct_eq_bytes(dec_req.hash.bytes[..], tiny_h.bytes[..]));

    let req_all = iblob::blob_get_request_all(tiny_h);
    var all_wire: u8[>..] = [];
    assert(iblob::encode_blob_get_req(req_all, all_wire));
    assert(all_wire.len == 37 && all_wire[33] == 0x01 && all_wire[36] == 0x00);

    let gm_hashes: iblob::BlobHash[2] = [tiny_h, h40];
    let gm_req = iblob::BlobWireRequest {
        kind:     iblob::BlobRequestKind.GetMany,
        get_many: iblob::blob_get_many_request(gm_hashes[..]),
        ..
    };
    var gm_wire: u8[>..] = [];
    assert(iblob::encode_blob_request(gm_req, gm_wire));
    let dec_gm, ok_dgm = iblob::decode_blob_request(gm_wire[..]);
    assert(ok_dgm && dec_gm.kind == iblob::BlobRequestKind.GetMany && dec_gm.get_many.hashes.len == 2);

    let obs_req = iblob::BlobWireRequest {
        kind:    iblob::BlobRequestKind.Observe,
        observe: iblob::BlobObserveRequest { hash: tiny_h, ranges: iblob::blob_range_spec_all() },
        ..
    };
    var obs_wire: u8[>..] = [];
    assert(iblob::encode_blob_request(obs_req, obs_wire));
    let dec_obs, ok_obs = iblob::decode_blob_request(obs_wire[..]);
    assert(ok_obs && dec_obs.kind == iblob::BlobRequestKind.Observe);

    let push_req = iblob::BlobWireRequest { kind: iblob::BlobRequestKind.Push, get: req_blob, .. };
    var push_wire: u8[>..] = [];
    assert(iblob::encode_blob_request(push_req, push_wire));
    let dec_push, ok_push = iblob::decode_blob_request(push_wire[..]);
    assert(ok_push && dec_push.kind == iblob::BlobRequestKind.Push);

    let vs_req = iblob::blob_get_request_verified_size(h40);
    var vs_wire: u8[>..] = [];
    assert(iblob::encode_blob_get_req(vs_req, vs_wire));
    let dec_vs, ok_dvs = iblob::decode_blob_get_req(vs_wire[..]);
    assert(ok_dvs && core::ct_eq_bytes(dec_vs.hash.bytes[..], h40.bytes[..]));

    // Reject unknown request tag, repeated spec in seq, zero width after first, and truncated body.
    req_wire[0] = 0x03;
    let _, bad_rtag = iblob::decode_blob_request(req_wire[..]);
    assert(!bad_rtag);
    req_wire[0] = iblob::BLOBS_REQ_TAG_GET as u8;
    req_wire[33] = 0x01;
    req_wire[34] = 0x00;
    req_wire[35] = 0x00; // Empty spec repeats initial Prev::EMPTY
    let _, bad_rseq = iblob::decode_blob_get_req(req_wire[..36]);
    assert(!bad_rseq);
    let _, bad_rlen = iblob::decode_blob_get_req(req_wire[..10]);
    assert(!bad_rlen);
}

fn step_router_and_client(
    router:   ip::Router&,
    store:    const iblob::BlobStore&,
    blob_srv: iblob::BlobServer&,
    cli_ep:   ie::Endpoint&,
    cli_cid:  u64&,
    echo_rx:  u8[>..]&,
    echo_fin: bool&,
    blob_cli: iblob::BlobClientTransfer&,
    blob_out: u8[>..]&,
    blob_on:  bool,
    now_ns:   u64&,
    ticks:    i64,
) {
    var ev = ie::IrohEndpointEvent { .. };
    var tmp: u8[>..] = [];
    for _ in ticks {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ECHO_HANDLER_ID {
                if rev.kind == ie::IrohEndpointEventKind.StreamReadable {
                    tmp.clear();
                    var fin = false;
                    let n = ie::endpoint_stream_read(ep, rev.conn_id, rev.stream_id, tmp, fin);
                    if n > 0 || fin {
                        let _, _ = ie::endpoint_stream_write(ep, rev.conn_id, rev.stream_id, tmp[..n], fin);
                    }
                }
            } else if hid == iblob::IROH_BLOBS_HANDLER_ID {
                iblob::blob_server_on_event(blob_srv, store, ep, rev);
            }
        };
        iblob::blob_server_step(blob_srv, store, router.ep);

        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            if ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_cid = ev.conn_id;
            } else if blob_on {
                if !iblob::blob_client_on_event(blob_cli, cli_ep, ev, blob_out) {
                    assert(blob_cli.failed);
                }
            } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
                tmp.clear();
                var fin = false;
                let n = ie::endpoint_stream_read(cli_ep, ev.conn_id, ev.stream_id, tmp, fin);
                if n > 0 { echo_rx.append(tmp[..n]); }
                if fin { echo_fin = true; }
            }
        }
        now_ns += 5000000;
        sleep_ms(1);
    }
}

fn test_router_and_blobs_quic_e2e() {
    var store = iblob::BlobStore { .. };
    let blob_data = make_deterministic_pattern(40960, 9);
    var hash_raw = iblob::BlobHash { .. };
    assert(iblob::blob_store_add(store, blob_data[..], iblob::BlobFormat.Raw, hash_raw));
    let blob_two = make_deterministic_pattern(2500, 11);
    var hash_two = iblob::BlobHash { .. };
    assert(iblob::blob_store_add(store, blob_two[..], iblob::BlobFormat.Raw, hash_two));

    var seq_hashes: iblob::BlobHash[..2] = [];
    assert(seq_hashes.try_push(hash_raw));
    var hash_seq = iblob::BlobHash { .. };
    assert(iblob::blob_store_add_hash_seq(store, seq_hashes[..], hash_seq));

    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, ECHO_ALPN, ECHO_HANDLER_ID));
    assert(ip::router_builder_accept(rb, iblob::IROH_BLOBS_ALPN, iblob::IROH_BLOBS_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(router, now_ns);

    let hid_b, ok_hb = ip::router_lookup_handler(router, iblob::IROH_BLOBS_ALPN);
    assert(ok_hb && hid_b == iblob::IROH_BLOBS_HANDLER_ID);

    let ticket = iblob::BlobTicket {
        addr:   ie::endpoint_addr(router.ep),
        format: iblob::BlobFormat.Raw,
        hash:   hash_raw,
    };
    var ticket_str: u8[..2048] = [];
    assert(iblob::format_blob_ticket(ticket, ticket_str));
    let parsed_t, ok_pt = iblob::parse_blob_ticket(ticket_str[..]);
    assert(ok_pt);

    var mem = il::MemoryLookup { .. };
    assert(il::memory_lookup_add_addr(mem, parsed_t.addr));
    let dial_addr, ok_da = il::memory_lookup_get_addr(mem, parsed_t.addr.id);
    assert(ok_da);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var blob_srv = iblob::BlobServer { .. };
    var dummy_cli = iblob::BlobClientTransfer { .. };
    var dummy_out: u8[>..] = [];
    var echo_rx:   u8[>..] = [];
    var echo_fin = false;

    // 1. Test ECHO_ALPN route via Router.
    var echo_cid, err_d1 = ie::endpoint_dial(cli_ep, dial_addr, ECHO_ALPN, now_ns);
    assert(err_d1 == ie::IrohEndpointError.None);
    step_router_and_client(
        router, store, blob_srv, cli_ep, echo_cid, echo_rx, echo_fin, dummy_cli, dummy_out, false, now_ns, 50,
    );
    let es, ok_es = ie::endpoint_open_bidi_stream(cli_ep, echo_cid);
    assert(ok_es);
    let _, ok_ew = ie::endpoint_stream_write(cli_ep, echo_cid, es, "router-echo-ok", true);
    assert(ok_ew);
    step_router_and_client(
        router, store, blob_srv, cli_ep, echo_cid, echo_rx, echo_fin, dummy_cli, dummy_out, false, now_ns, 50,
    );
    assert(echo_fin && echo_rx[..] == "router-echo-ok");

    // 2. Test IROH_BLOBS_ALPN route + 40 KiB multi-group Bao verified QUIC stream transfer.
    var blob_cid, err_d2 = ie::endpoint_dial(cli_ep, dial_addr, iblob::IROH_BLOBS_ALPN, now_ns);
    assert(err_d2 == ie::IrohEndpointError.None);
    step_router_and_client(
        router, store, blob_srv, cli_ep, blob_cid, echo_rx, echo_fin, dummy_cli, dummy_out, false, now_ns, 50,
    );
    var blob_cli = iblob::BlobClientTransfer { .. };
    var blob_out: u8[>..] = [];
    let req = iblob::blob_get_request_blob(parsed_t.hash);
    assert(iblob::blob_client_start(blob_cli, cli_ep, blob_cid, req));
    for _ in 120 {
        step_router_and_client(
            router, store, blob_srv, cli_ep, blob_cid, echo_rx, echo_fin, blob_cli, blob_out, true, now_ns, 1,
        );
        if blob_cli.done { break; }
    }
    assert(blob_cli.done && !blob_cli.failed);
    assert(blob_out[..] == blob_data[..]);

    // 3. Fetch HashSeq root + partial range + GetMany multi-blob stream on same connection.
    var seq_cli = iblob::BlobClientTransfer { .. };
    var seq_out: u8[>..] = [];
    let seq_req = iblob::blob_get_request_blob(hash_seq);
    assert(iblob::blob_client_start(seq_cli, cli_ep, blob_cid, seq_req));
    for _ in 80 {
        step_router_and_client(
            router, store, blob_srv, cli_ep, blob_cid, echo_rx, echo_fin, seq_cli, seq_out, true, now_ns, 1,
        );
        if seq_cli.done { break; }
    }
    assert(seq_cli.done && !seq_cli.failed && seq_out.len == 32);
    assert(core::ct_eq_bytes(seq_out[..], hash_raw.bytes[..]));

    var range_cli = iblob::BlobClientTransfer { .. };
    var range_out: u8[>..] = [];
    let range_req = iblob::blob_get_request_ranges(hash_raw, 16, 32);
    assert(iblob::blob_client_start(range_cli, cli_ep, blob_cid, range_req));
    for _ in 80 {
        step_router_and_client(
            router, store, blob_srv, cli_ep, blob_cid, echo_rx, echo_fin, range_cli, range_out, true, now_ns, 1,
        );
        if range_cli.done { break; }
    }
    assert(range_cli.done && !range_cli.failed && range_out[..] == blob_data[16384..32768]);

    var gm_cli = iblob::BlobClientTransfer { .. };
    var gm_out: u8[>..] = [];
    let gm_hs: iblob::BlobHash[2] = [hash_two, hash_raw];
    let gm_req = iblob::blob_get_many_request(gm_hs[..]);
    assert(iblob::blob_client_start_many(gm_cli, cli_ep, blob_cid, gm_req));
    for _ in 120 {
        step_router_and_client(
            router, store, blob_srv, cli_ep, blob_cid, echo_rx, echo_fin, gm_cli, gm_out, true, now_ns, 1,
        );
        if gm_cli.done { break; }
    }
    assert(gm_cli.done && !gm_cli.failed && gm_cli.blob_lens.len == 2);
    assert(gm_cli.blob_lens[0] == blob_two.len && gm_cli.blob_lens[1] == blob_data.len);
    assert(gm_out[..blob_two.len] == blob_two[..]);
    assert(gm_out[blob_two.len..] == blob_data[..]);

    // 3b. Duplicate blob_store_add merges format_mask and malformed request resets QUIC stream.
    var dup_h = iblob::BlobHash { .. };
    assert(iblob::blob_store_add(store, blob_data[..], iblob::BlobFormat.Raw, dup_h));
    assert(store.entries.len == 3);
    let miss_find = iblob::BlobHash { bytes: [0x99; 32] };
    assert(iblob::blob_store_find(store, miss_find) == -1);

    let bad_s, ok_bs = ie::endpoint_open_bidi_stream(cli_ep, blob_cid);
    assert(ok_bs);
    let _, ok_bw = ie::endpoint_stream_write(cli_ep, blob_cid, bad_s, "badreq", true);
    assert(ok_bw);
    var bad_saw_reset = false;
    var ev = ie::IrohEndpointEvent { .. };
    for _ in 60 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_BLOBS_HANDLER_ID {
                iblob::blob_server_on_event(blob_srv, store, ep, rev);
            }
        };
        iblob::blob_server_step(blob_srv, store, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            if ev.kind == ie::IrohEndpointEventKind.StreamReset &&
                ev.conn_id == blob_cid && ev.stream_id == bad_s {
                bad_saw_reset = true;
            }
        }
        if bad_saw_reset { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(bad_saw_reset);

    var empty_cli = iblob::BlobClientTransfer { conn_id: 99, stream_id: 1, .. };
    var empty_out: u8[>..] = [];
    assert(!iblob::handle_client_blob_bytes(empty_cli, "", true, empty_out));
    assert(empty_cli.failed && empty_cli.not_found);
    let rst_ev = ie::IrohEndpointEvent {
        kind:      ie::IrohEndpointEventKind.StreamReset,
        conn_id:   99,
        stream_id: 1,
        ..
    };
    var rst_cli = iblob::BlobClientTransfer { conn_id: 99, stream_id: 1, .. };
    assert(!iblob::blob_client_on_event(rst_cli, cli_ep, rst_ev, empty_out));
    assert(rst_cli.failed);
    let cls_ev = ie::IrohEndpointEvent {
        kind:    ie::IrohEndpointEventKind.ConnectionClosed,
        conn_id: 99999,
        ..
    };
    iblob::blob_server_on_event(blob_srv, store, router.ep, cls_ev);

    // 4. Test NotFound hash rejection (0-byte clean FIN -> cli.not_found).
    var miss_cli = iblob::BlobClientTransfer { .. };
    var miss_out: u8[>..] = [];
    let miss_hash = iblob::BlobHash { bytes: [0x5A; 32] };
    let miss_req = iblob::blob_get_request_blob(miss_hash);
    assert(iblob::blob_client_start(miss_cli, cli_ep, blob_cid, miss_req));
    var saw_not_found = false;
    for _ in 60 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_BLOBS_HANDLER_ID {
                iblob::blob_server_on_event(blob_srv, store, ep, rev);
            }
        };
        iblob::blob_server_step(blob_srv, store, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            let ok_m = iblob::blob_client_on_event(miss_cli, cli_ep, ev, miss_out);
            if !ok_m { saw_not_found = true; }
        }
        if saw_not_found { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(saw_not_found && miss_cli.failed && miss_cli.not_found);

    ip::router_shutdown(router, now_ns);
    assert(router.is_shutdown);

    // 5. Verify router_from_endpoint + router_step_all wrapping an existing Endpoint.
    var rb2 = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb2, ECHO_ALPN, ECHO_HANDLER_ID));
    var ep_cfg2 = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    assert(ip::router_apply_alpns(rb2, ep_cfg2));
    var ep2, err_e2 = ie::endpoint_bind(ep_cfg2);
    assert(err_e2 == ie::IrohEndpointError.None);
    var r2 = ip::router_from_endpoint(ep2, rb2);
    let _ = ip::router_step_all(r2, now_ns) { _hid, _matched, _ep, _ev => };
    ip::router_shutdown(r2, now_ns);
    assert(r2.is_shutdown);
}

fn test_blob_audit_regressions() {
    // BLOB_C04: invalid max_bytes <= 0 fails before opening QUIC stream or clobbering state.
    var store = iblob::BlobStore { .. };
    var h_raw = iblob::BlobHash { .. };
    assert(iblob::blob_store_add(store, "raw-payload", iblob::BlobFormat.Raw, h_raw));
    var h_seq = iblob::BlobHash { .. };
    let hs_in: iblob::BlobHash[1] = [h_raw];
    assert(iblob::blob_store_add_hash_seq(store, hs_in[..], h_seq));

    // BLOB_C03: format_mask tracks Raw vs HashSeq bits distinctly.
    let i_raw = iblob::blob_store_find(store, h_raw);
    let i_seq = iblob::blob_store_find(store, h_seq);
    assert(i_raw >= 0 && i_seq >= 0);
    assert(store.entries[i_raw].format_mask == iblob::blob_format_bit(iblob::BlobFormat.Raw));
    assert(store.entries[i_seq].format_mask == iblob::blob_format_bit(iblob::BlobFormat.HashSeq));

    var ep = ie::Endpoint { .. };
    var cli = iblob::BlobClientTransfer { .. };
    let bad_req = iblob::blob_get_request_blob(h_raw);
    assert(!iblob::blob_client_start(cli, ep, 1, bad_req, 0));
    assert(cli.conn_id == 0);

    // BLOB_C01: StreamReset drops server and client blob stream slots cleanly.
    var srv = iblob::BlobServer { .. };
    assert(srv.reqs.try_push(iblob::BlobServerReqSlot {
        active: true, conn_id: 88, stream_id: 12, ..
    }));
    assert(srv.txs.try_push(iblob::BlobServerTxSlot {
        active: true, conn_id: 88, stream_id: 12, ..
    }));
    let ev_rst = ie::IrohEndpointEvent {
        kind: ie::IrohEndpointEventKind.StreamReset, conn_id: 88, stream_id: 12, ..
    };
    iblob::blob_server_on_event(srv, store, ep, ev_rst);
    assert(!srv.reqs[0].active && !srv.txs[0].active);

    cli.conn_id = 88;
    cli.stream_id = 12;
    var cli_out: u8[>..] = [];
    assert(!iblob::blob_client_on_event(cli, ep, ev_rst, cli_out));
    assert(cli.failed);
}

fn main() {
    test_memory_lookup();
    test_blob_tickets_and_base32();
    test_bao_streaming_and_tamper();
    test_router_and_blobs_quic_e2e();
    test_blob_audit_regressions();
    print("IROH_PROTOCOL_BLOBS_OK\n");
}
