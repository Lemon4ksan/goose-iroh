// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Coverage-guided fuzz harness, libFuzzer-style mutation engine, and
// protocol wire parser targets for `goose-iroh`.
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace inr = iroh_net_report;
namespace ip = iroh_protocol;
namespace ir = iroh_relay;
namespace rfc = wing_rfc;

struct FuzzRng {
    state: u64 = 0,
}

fn new_fuzz_rng(seed: u64) -> FuzzRng {
    let clk = core::monotonic_now().nanos;
    let mixed = seed ^ core::mul_sat_u64(clk, 0x9E3779B97F4A7C15) ^ 0xBF58476D1CE4E5B9;
    return FuzzRng { state: if mixed == 0 { 0x94D049BB133111EB } else { mixed } };
}

fn fuzz_rng_next(rng: FuzzRng&) -> u64 {
    var x = rng.state;
    x = x ^ (x >> 12);
    x = x ^ (x << 25);
    x = x ^ (x >> 27);
    rng.state = x;
    return core::mul_sat_u64(x, 0x2545F4914F6CDD1D);
}

fn fuzz_rng_bound(rng: FuzzRng&, bound: u64) -> u64 {
    if bound <= 1 { return 0; }
    let _, scaled = core::mul_wide_u64(fuzz_rng_next(rng), bound);
    return scaled;
}

struct FuzzedDataProvider {
    data: const u8[:] = "",
    pos:  i64         = 0,
}

fn new_fdp(data: const u8[:]) -> FuzzedDataProvider {
    return FuzzedDataProvider { data: data, pos: 0 };
}

inline fn fdp_remaining(fdp: const FuzzedDataProvider&) -> i64 {
    if fdp.pos >= fdp.data.len { return 0; }
    return core::sub_sat_i64(fdp.data.len, fdp.pos);
}

fn fdp_consume_u8(fdp: FuzzedDataProvider&) -> u8 {
    if fdp.pos >= fdp.data.len { return 0; }
    let v = fdp.data[fdp.pos];
    fdp.pos = core::add_sat_i64(fdp.pos, 1);
    return v;
}

fn fdp_consume_bool(fdp: FuzzedDataProvider&) -> bool {
    return (fdp_consume_u8(fdp) & 1) != 0;
}

fn fdp_consume_u16(fdp: FuzzedDataProvider&) -> u16 {
    let b0 = fdp_consume_u8(fdp) as u16;
    let b1 = fdp_consume_u8(fdp) as u16;
    return (b0 << 8) | b1;
}

fn fdp_consume_u32(fdp: FuzzedDataProvider&) -> u32 {
    let w0 = fdp_consume_u16(fdp) as u32;
    let w1 = fdp_consume_u16(fdp) as u32;
    return (w0 << 16) | w1;
}

fn fdp_consume_bytes(fdp: FuzzedDataProvider&, max_len: i64) -> const u8[:] {
    let rem = fdp_remaining(fdp);
    if rem <= 0 || max_len <= 0 { return ""; }
    let take = min(rem, max_len);
    let start = fdp.pos;
    let end = core::add_sat_i64(start, take);
    fdp.pos = end;
    return fdp.data[start..end];
}

const BIT_MASKS_U8: u8[8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

const INTERESTING_U8: u8[9] = [0x00, 0x01, 0x20, 0x3F, 0x40, 0x7F, 0x80, 0xFE, 0xFF];

const INTERESTING_U16: u16[9] = [
    0x0000, 0x003F, 0x0040, 0x007F, 0x0080, 0x00FF, 0x3FFF, 0x4000, 0xFFFF,
];

const IROH_FUZZ_DICT: const u8[:][16] = [
    "\x09\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a",
    "\x0bHello? Yes this is dog.",
    "\x0c\x00\x00\x00\x0a\x00\x00\x00\x14",
    "\x0d\x01",
    "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
    "\x02",
    "\x03\x06denied",
    "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid",
    "https://relay.iroh.network/",
    "_iroh.7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.dns.iroh.link.",
    "blobaa",
    "endpointaa",
    "\x00\x00\x00\x00\x00\x00\x00\x00",
    "IRCT\x01",
    "\x49\x52\x41\x01",
    "iroh-relay-v3",
];

fn mutate_single_byte_in_place<B>(op: u64, rng: FuzzRng&, buf: B&) {
    guard buf.len > 0 else { return; }
    let idx = fuzz_rng_bound(rng, buf.len as u64) as i64;
    if op == 0 {
        let bit = BIT_MASKS_U8[(fuzz_rng_next(rng) & 7) as i64];
        buf[idx] = buf[idx] ^ bit;
        return;
    }
    if op == 1 {
        buf[idx] = (fuzz_rng_next(rng) & 0xFF) as u8;
        return;
    }
    if op == 2 {
        let delta = ((fuzz_rng_next(rng) & 0x1F) as u8) | 1;
        buf[idx] = buf[idx] ^ delta;
        return;
    }
    let next_idx = core::add_sat_i64(idx, 1);
    if buf.len >= 2 && next_idx < buf.len && (fuzz_rng_next(rng) & 1) != 0 {
        let v16 = INTERESTING_U16[fuzz_rng_bound(rng, 9) as i64];
        buf[idx] = (v16 >> 8) as u8;
        buf[next_idx] = (v16 & 0xFF) as u8;
    } else {
        buf[idx] = INTERESTING_U8[fuzz_rng_bound(rng, 9) as i64];
    }
}

fn mutate_length_or_dict<B>(op: u64, rng: FuzzRng&, buf: B&) {
    if op == 4 && buf.len > 2 {
        let new_len = fuzz_rng_bound(rng, buf.len as u64) as i64;
        var tmp: u8[..4096] = [];
        let copy_len = min(new_len, tmp.cap);
        tmp.append(buf[..copy_len]);
        let _ = buf.try_set(tmp[..]);
        return;
    }
    if op == 5 {
        let count = ((fuzz_rng_next(rng) & 7) as i64) | 1;
        let val = INTERESTING_U8[fuzz_rng_bound(rng, 9) as i64];
        for _ in count {
            let _ = buf.try_push(val);
        }
        return;
    }
    let tok = IROH_FUZZ_DICT[fuzz_rng_bound(rng, 16) as i64];
    let _ = buf.try_append(tok);
}

// Applies 1..4 stacked libFuzzer mutations to `buf` while preserving capacity bounds.
fn libfuzzer_mutate_inplace<B>(rng: FuzzRng&, buf: B&) {
    let steps = ((fuzz_rng_next(rng) & 3) as i64) | 1;
    for _ in steps {
        let op = fuzz_rng_bound(rng, 7);
        if op <= 3 {
            mutate_single_byte_in_place(op, rng, buf);
        } else {
            mutate_length_or_dict(op, rng, buf);
        }
    }
}

inline fn fuzz_mix_state(acc: u64, tag: u64) -> u64 {
    return core::mul_sat_u64(acc ^ tag, 0x100000001B3);
}

fn fuzz_target_relay_proto(data: const u8[:]) -> u64 {
    var sig = 0x1001 as u64;
    let r2c3, ok3 = ir::decode_relay_to_client_msg(data, ir::RelayProtocolVersion.V3);
    if ok3 {
        sig = fuzz_mix_state(sig, (r2c3.payload_len as u64) ^ 0x21);
    }
    let _, ok1 = ir::decode_relay_to_client_msg(data, ir::RelayProtocolVersion.V1);
    if ok1 {
        sig = fuzz_mix_state(sig, 0x22);
    }
    let c2r, ok_c2r = ir::decode_client_to_relay_msg(data);
    if ok_c2r {
        sig = fuzz_mix_state(sig, (c2r.payload_len as u64) ^ 0x23);
        if c2r.kind == ir::ClientToRelayKind.Datagrams && c2r.payload_off >= 0 &&
            c2r.payload_len > 0 && c2r.payload_off + c2r.payload_len <= data.len {
            var rt_wire: u8[>..] = [];
            let slice = data[c2r.payload_off..c2r.payload_off + c2r.payload_len];
            if ir::encode_client_to_relay_datagrams(
                c2r.dst_id, slice, rt_wire, c2r.ecn, c2r.segment_size,
            ) {
                sig = fuzz_mix_state(sig, rt_wire.len as u64);
            }
        }
    }
    let _, ok_pv = ir::parse_relay_protocol_version(data);
    if ok_pv { sig = fuzz_mix_state(sig, 0x24); }
    let _, raw_sc, ok_sc = ir::parse_relay_status_code(data);
    if ok_sc { sig = fuzz_mix_state(sig, (raw_sc as u64) ^ 0x25); }
    return sig;
}

fn fuzz_target_relay_handshake(data: const u8[:]) -> u64 {
    var sig = 0x2001 as u64;
    var challenge: u8[16] = [0; 16];
    if ir::decode_server_challenge_frame(data, challenge) {
        sig = fuzz_mix_state(sig, (challenge[0] as u64) ^ 0x31);
    }
    var auth_id = ib::EndpointId { .. };
    var auth_sig: u8[64] = [0; 64];
    if ir::decode_client_auth_frame(data, auth_id, auth_sig) {
        sig = fuzz_mix_state(sig, (auth_id.bytes[0] as u64) ^ 0x32);
    }
    if ir::decode_server_confirms_auth_frame(data) {
        sig = fuzz_mix_state(sig, 0x33);
    }
    var reason: u8[..512] = [];
    if ir::decode_server_denies_auth_frame(data, reason) {
        sig = fuzz_mix_state(sig, (reason.len as u64) ^ 0x34);
    }
    var suffix: u8[16] = [0; 16];
    if ir::decode_key_material_auth_value(data, auth_id, auth_sig, suffix) {
        sig = fuzz_mix_state(sig, (suffix[0] as u64) ^ 0x35);
    }
    var idx: i64 = 0;
    let uv, ok_uv = ir::decode_postcard_uvarint_cursor(data, idx);
    if ok_uv { sig = fuzz_mix_state(sig, uv ^ (idx as u64)); }
    return sig;
}

fn fuzz_target_lookup_dns_pkarr(data: const u8[:]) -> u64 {
    var sig = 0x3001 as u64;
    var vals = il::TxtStringList { .. };
    var rcode: u8 = 0;
    if il::extract_txt_dns_records(data, "", vals, rcode) {
        sig = fuzz_mix_state(sig, (vals.items.len as u64) ^ rcode);
    }
    var info = il::EndpointInfo { .. };
    if il::endpoint_info_from_txt_dns(data, data, info) {
        sig = fuzz_mix_state(sig, (info.addrs.len as u64) ^ (info.relay_urls.len as u64));
    }
    let _, ok_name = il::parse_iroh_txt_name(data);
    if ok_name { sig = fuzz_mix_state(sig, 0x41); }
    let sa, ok_ip = il::parse_ip_port(data);
    if ok_ip { sig = fuzz_mix_state(sig, sa.port); }
    var ud = il::UserData { .. };
    if il::parse_user_data(data, ud) { sig = fuzz_mix_state(sig, ud.bytes.len as u64); }

    let pkt, ok_pkt = il::pkarr_packet_from_bytes(data);
    if ok_pkt {
        sig = fuzz_mix_state(sig, pkt.timestamp_us ^ (pkt.dns_packet.len as u64));
        if il::pkarr_extract_endpoint_info(pkt, info) {
            sig = fuzz_mix_state(sig, 0x42);
        }
    }
    let seed: u8[32] = [0x2A; 32];
    let dummy_id = ib::endpoint_id_from_seed(seed);
    let _, ok_rel = il::pkarr_packet_from_relay_payload(dummy_id, data);
    if ok_rel { sig = fuzz_mix_state(sig, 0x43); }
    return sig;
}

fn fuzz_target_lookup_mdns(data: const u8[:]) -> u64 {
    var sig = 0x4001 as u64;
    var parsed = il::MdnsParsedPacket { .. };
    if il::parse_mdns_packet(data, parsed) {
        sig = fuzz_mix_state(sig, parsed.announcement.quic_port);
        if parsed.has_announcement {
            sig = fuzz_mix_state(sig, (parsed.announcement.addrs.len as u64) ^ 0x51);
        }
    }
    let _, ok_inst = il::parse_mdns_instance_name(data);
    if ok_inst { sig = fuzz_mix_state(sig, 0x52); }
    if il::is_mdns_service_name(data) { sig = fuzz_mix_state(sig, 0x53); }
    return sig;
}

fn fuzz_target_blobs_ticket(data: const u8[:]) -> u64 {
    var sig = 0x5001 as u64;
    let bt, ok_bt = iblob::parse_blob_ticket(data);
    if ok_bt {
        sig = fuzz_mix_state(sig, (bt.addr.ip_addrs.len as u64) ^ bt.hash.bytes[0]);
        var rt_buf: u8[..4096] = [];
        if iblob::format_blob_ticket(bt, rt_buf) {
            let _, ok_rt = iblob::parse_blob_ticket(rt_buf[..]);
            assert(ok_rt);
            sig = fuzz_mix_state(sig, rt_buf.len as u64);
        }
    }
    let et, ok_et = iblob::parse_endpoint_ticket(data);
    if ok_et {
        sig = fuzz_mix_state(sig, (et.relay_urls.len as u64) ^ 0x61);
    }
    let bh, ok_bh = iblob::parse_blob_hash_hex(data);
    if ok_bh { sig = fuzz_mix_state(sig, bh.bytes[0]); }
    var b32_out: u8[..2048] = [];
    if iblob::decode_base32_nopad(data, b32_out) {
        sig = fuzz_mix_state(sig, b32_out.len as u64);
    }
    var idx: i64 = 0;
    let _, ok_addr = iblob::decode_endpoint_addr_postcard_cursor(data, idx);
    if ok_addr { sig = fuzz_mix_state(sig, idx as u64); }
    return sig;
}

fn fuzz_target_blobs_bao(data: const u8[:]) -> u64 {
    var sig = 0x6001 as u64;
    let req, ok_req = iblob::decode_blob_request(data);
    if ok_req {
        sig = fuzz_mix_state(sig, (req.get.hash.bytes[0] as u64) ^ 0x71);
        var rt: u8[..4096] = [];
        if iblob::encode_blob_request(req, rt) {
            let _, ok_rt = iblob::decode_blob_request(rt[..]);
            assert(ok_rt);
        }
    }
    var hash = iblob::BlobHash { .. };
    var bao_slice = data;
    if data.len > 32 {
        for i in 32 { hash.bytes[i] = data[i]; }
        bao_slice = data[32..];
    }
    var out_data: u8[>..] = [];
    if iblob::bao_decode_verified(bao_slice, hash, 4096, out_data) {
        sig = fuzz_mix_state(sig, out_data.len as u64);
    }
    var v = iblob::BaoVerifier { .. };
    if iblob::bao_verifier_init(v, hash, 4096) {
        let mid = bao_slice.len / 2;
        out_data.clear();
        if iblob::bao_verifier_feed(v, bao_slice[..mid], out_data) &&
            iblob::bao_verifier_feed(v, bao_slice[mid..], out_data) &&
            iblob::bao_verifier_finish(v, out_data) {
            sig = fuzz_mix_state(sig, (out_data.len as u64) ^ 0x72);
        }
    }
    if data.len <= 2048 {
        var enc_bao: u8[>..] = [];
        var enc_hash = iblob::BlobHash { .. };
        if iblob::bao_encode(data, enc_bao, enc_hash) {
            out_data.clear();
            assert(iblob::bao_decode_verified(enc_bao[..], enc_hash, 4096, out_data));
            assert(out_data[..] == data);
            sig = fuzz_mix_state(sig, (enc_bao.len as u64) ^ enc_hash.bytes[0]);
        }
    }
    return sig;
}

fn fuzz_target_gossip_frames(data: const u8[:]) -> u64 {
    var sig = 0x7001 as u64;
    let blen, ok_peek = ip::peek_gossip_body_len(data);
    if ok_peek { sig = fuzz_mix_state(sig, (blen as u64) ^ 0x81); }

    let fuzz_topic: u8[32] = [0x11; 32];
    let gf, ok_gf = ip::decode_gossip_frame(data, fuzz_topic);
    if ok_gf {
        var rt_wire: u8[>..] = [];
        if ip::encode_gossip_frame(gf, rt_wire) {
            sig = fuzz_mix_state(sig, rt_wire.len as u64);
        }
    }
    var idx: i64 = 0;
    var gf_cur = ip::GossipFrame { .. };
    if ip::decode_gossip_frame_cursor(data, idx, fuzz_topic, gf_cur) {
        sig = fuzz_mix_state(sig, (idx as u64) ^ 0x82);
    }
    var ev_idx: i64 = 0;
    var ev = ip::GossipEventPayload { .. };
    if ip::decode_gossip_event_payload(data, ev_idx, ev) {
        let mid, ok_ver = ip::gossip_verify_event(ev);
        if ok_ver {
            sig = fuzz_mix_state(sig, (mid.bytes[0] as u64) ^ 0x83);
        }
    }
    var hdr_idx:   i64    = 0;
    var hdr_topic: u8[32] = [0; 32];
    var hdr_hc = false;
    if ip::decode_gossip_stream_header_cursor(data, hdr_idx, hdr_topic, hdr_hc) {
        sig = fuzz_mix_state(sig, (hdr_topic[0] as u64) ^ 0x84);
    }
    var ainfo = ip::GossipAddrInfo { .. };
    if ip::decode_gossip_peer_data(data, ainfo) {
        sig = fuzz_mix_state(sig, (ainfo.direct_addrs.len as u64) ^ 0x85);
    }
    return sig;
}

fn fuzz_target_agent_rpc_frames(data: const u8[:]) -> u64 {
    var sig = 0x8001 as u64;
    let af, ok_af = ip::decode_agent_frame(data);
    if ok_af {
        var rt_wire: u8[>..] = [];
        if ip::encode_agent_frame(af, rt_wire) {
            sig = fuzz_mix_state(sig, rt_wire.len as u64);
        }
    }
    var idx: i64 = 0;
    var af_cur = ip::AgentFrame { .. };
    if ip::decode_agent_frame_cursor(data, idx, af_cur) {
        sig = fuzz_mix_state(sig, (idx as u64) ^ 0x91);
    }
    var af_body = ip::AgentFrame { .. };
    if ip::decode_agent_frame_body(data, af_body) {
        sig = fuzz_mix_state(sig, (af_body.method.len as u64) ^ 0x92);
    }
    if data.len > 0 {
        let _, ok_k = ip::agent_frame_kind_from_byte(data[0]);
        if ok_k { sig = fuzz_mix_state(sig, (data[0] as u64) ^ 0x93); }
    }
    if ip::is_canonical_agent_method(data) {
        sig = fuzz_mix_state(sig, 0x94);
    }
    return sig;
}

fn fuzz_target_base_endpoint_id(data: const u8[:]) -> u64 {
    var sig = 0x9001 as u64;
    let id1, ok1 = ib::parse_endpoint_id_bytes(data);
    if ok1 { sig = fuzz_mix_state(sig, (id1.bytes[0] as u64) ^ 0xA1); }

    let id2, ok2 = ib::endpoint_id_from_spki(data);
    if ok2 { sig = fuzz_mix_state(sig, (id2.bytes[0] as u64) ^ 0xA2); }

    let id3, ok3 = ib::parse_base32hex(data);
    if ok3 { sig = fuzz_mix_state(sig, (id3.bytes[0] as u64) ^ 0xA3); }

    let id4, ok4 = ib::parse_z32(data);
    if ok4 { sig = fuzz_mix_state(sig, (id4.bytes[0] as u64) ^ 0xA4); }

    let id5, ok5 = ib::parse_dns_domain(data);
    if ok5 { sig = fuzz_mix_state(sig, (id5.bytes[0] as u64) ^ 0xA5); }

    var rurl = ib::RelayUrl { .. };
    if ib::parse_relay_url(data, rurl) {
        var canon: u8[..256] = [];
        if ib::relay_url_signature_canonical(rurl, canon) {
            sig = fuzz_mix_state(sig, canon.len as u64);
        }
    }
    let _, ok_sk = ib::secret_key_from_bytes(data);
    if ok_sk { sig = fuzz_mix_state(sig, 0xA6); }
    return sig;
}

fn fuzz_target_peer_filter(data: const u8[:]) -> u64 {
    var sig = 0xA001 as u64;
    let mac_key: u8[32] = [0x5A; 32];
    let tok, ok_tok = ie::parse_peer_cap_token(data);
    if ok_tok {
        var wire: u8[..256] = [];
        if ie::encode_peer_cap_token(tok, wire) {
            sig = fuzz_mix_state(sig, wire.len as u64);
        }
        if ie::verify_peer_cap_token(tok, mac_key, tok.subject, 100) {
            sig = fuzz_mix_state(sig, 0xB1);
        }
    }
    var idx: i64 = 0;
    let _, ok_at = ie::parse_peer_cap_token_at(data, idx);
    if ok_at { sig = fuzz_mix_state(sig, (idx as u64) ^ 0xB2); }

    let _, ok_pay = ie::parse_peer_cap_payload(data);
    if ok_pay { sig = fuzz_mix_state(sig, 0xB3); }

    var policy = ie::PeerPolicy { .. };
    ie::peer_policy_set_token_key(policy, mac_key);
    let seed: u8[32] = [0x11; 32];
    let peer_id = ib::endpoint_id_from_seed(seed);
    let dec = ie::peer_policy_screen_conn(
        policy, peer_id, "iroh-agent/1", ie::PEER_CAP_AGENT_RPC, 1000, data,
    );
    if dec == ie::ScreenDecision.Allow {
        sig = fuzz_mix_state(sig, 0xB4);
    }
    return sig;
}

fn fuzz_target_net_report_probe(data: const u8[:]) -> u64 {
    var sig = 0xB001 as u64;
    let nm, ok_nm = inr::decode_natpmp_response(data);
    if ok_nm { sig = fuzz_mix_state(sig, (nm.epoch_seconds as u64) ^ 0xC1); }

    let pcp, ok_pcp = inr::decode_pcp_response(data);
    if ok_pcp { sig = fuzz_mix_state(sig, (pcp.epoch_seconds as u64) ^ 0xC2); }

    let ssdp, ok_ssdp = inr::parse_upnp_ssdp_response(data);
    if ok_ssdp { sig = fuzz_mix_state(sig, (ssdp.location.len as u64) ^ 0xC3); }

    if inr::is_valid_ssdp_location(data) { sig = fuzz_mix_state(sig, 0xC4); }
    if data.len >= 2 {
        let clen = data[0] as i64;
        if clen > 0 && clen < data.len &&
            inr::verify_challenge_response_hdr(data[1..1 + clen], data[1 + clen..]) {
            sig = fuzz_mix_state(sig, 0xC5);
        }
        let _, ok_nrc = inr::decode_natpmp_result_code(((data[0] as u16) << 8) | data[1]);
        if ok_nrc { sig = fuzz_mix_state(sig, 0xC6); }
        let _, ok_prc = inr::decode_pcp_result_code(data[0]);
        if ok_prc { sig = fuzz_mix_state(sig, 0xC7); }
    }
    return sig;
}

fn fuzz_target_endpoint_multipath(data: const u8[:]) -> u64 {
    var sig = 0xC001 as u64;
    let dg, ok_dg = ie::unpack_app_datagram(data);
    if ok_dg {
        var rt: u8[..1200] = [];
        if ie::encode_app_datagram(dg.channel_tag, dg.payload[..], rt) {
            sig = fuzz_mix_state(sig, (rt.len as u64) ^ dg.channel_tag);
        }
    }
    var idx: i64 = 0;
    let _, ok_c = ie::decode_app_datagram_cursor(data, idx);
    if ok_c { sig = fuzz_mix_state(sig, (idx as u64) ^ 0xD1); }

    if ie::classify_path_transport(data, 1) == ie::MultipathTransport.Relay {
        sig = fuzz_mix_state(sig, 0xD2);
    }
    if ie::is_relay_vloc_addr(data, 1) { sig = fuzz_mix_state(sig, 0xD3); }
    let ip, ok_ip = core::parse_ip_addr(data);
    if ok_ip && !ie::is_unspecified_ip(ip) { sig = fuzz_mix_state(sig, 0xD4); }
    if ie::is_valid_alpn_wire(data) { sig = fuzz_mix_state(sig, 0xD5); }
    return sig;
}

fn fuzz_target_blobs_disk_wire(data: const u8[:]) -> u64 {
    var sig = 0xD001 as u64;
    let req, ok_req = iblob::decode_disk_blob_req(data);
    if ok_req {
        var rt_req: u8[>..] = [];
        if iblob::encode_disk_blob_req(req, rt_req) {
            sig = fuzz_mix_state(sig, (rt_req.len as u64) ^ req.hash.bytes[0]);
        }
    }
    let hdr, hdr_len, ok_hdr = iblob::decode_disk_resp_header(data);
    if ok_hdr { sig = fuzz_mix_state(sig, (hdr_len as u64) ^ hdr.status); }
    let flen, ok_peek = iblob::peek_disk_chunk_frame_len(data);
    if ok_peek && flen > 0 { sig = fuzz_mix_state(sig, (flen as u64) ^ 0xE1); }

    var cf = iblob::DiskChunkFrame { .. };
    if iblob::decode_disk_chunk_frame(data, 4096, cf) { sig = fuzz_mix_state(sig, cf.data.len as u64); }
    let col, ok_col = iblob::collection_parse_bytes(data);
    if ok_col { sig = fuzz_mix_state(sig, (col.entries.len as u64) ^ 0xE2); }
    let pin, ok_pin = iblob::parse_disk_pin_bytes(data, "pin-v1");
    if ok_pin { sig = fuzz_mix_state(sig, (pin.hash.bytes[0] as u64) ^ 0xE3); }
    let _, ok_sh = iblob::parse_shard_blob_entry(data, "00");
    if ok_sh { sig = fuzz_mix_state(sig, 0xE4); }
    if iblob::validate_safe_rel_name(data) { sig = fuzz_mix_state(sig, 0xE5); }
    return sig;
}

fn fuzz_target_lookup_service_dir(data: const u8[:]) -> u64 {
    var sig = 0xE001 as u64;
    var ud = il::UserData { .. };
    if il::parse_user_data(data, ud) {
        var attrs = il::AiServiceAttrs { .. };
        if il::parse_ai_service_user_data(ud, attrs) {
            var rt_ud = il::UserData { .. };
            if il::encode_ai_service_user_data(attrs, rt_ud) {
                sig = fuzz_mix_state(sig, (rt_ud.bytes.len as u64) ^ attrs.max_concurrency);
            }
        }
    }
    let _, ok_role = il::parse_ai_node_role(data);
    if ok_role { sig = fuzz_mix_state(sig, 0xF1); }
    let u16v, ok_u16 = il::parse_ai_u16(data);
    if ok_u16 { sig = fuzz_mix_state(sig, (u16v as u64) ^ 0xF2); }
    if il::validate_tag_list(data) { sig = fuzz_mix_state(sig, 0xF3); }
    if il::tag_list_has_exact_token(data, "llama3") { sig = fuzz_mix_state(sig, 0xF4); }
    return sig;
}

fn fuzz_target_http_pkarr_relay(data: const u8[:]) -> u64 {
    var sig = 0xF001 as u64;
    var meth:  u8[..16]   = [];
    var path:  u8[..256]  = [];
    var query: u8[..2048] = [];
    if il::parse_http_req_line(data, meth, path, query) {
        sig = fuzz_mix_state(sig, (meth.len as u64) ^ (path.len as u64) ^ (query.len as u64));
    }
    let cl, ok_cl = il::parse_content_length_hdr(data);
    if ok_cl { sig = fuzz_mix_state(sig, (cl as u64) ^ 0x101); }
    if ir::is_valid_ws_upgrade_req_line(data) { sig = fuzz_mix_state(sig, 0x102); }
    if ir::check_ws_upgrade_preflight(data) { sig = fuzz_mix_state(sig, 0x103); }
    var cfg = ir::RelayServerConfig { .. };
    let _ = cfg.relay_canonical_url.try_set("https://relay.iroh.network/");
    let _ = cfg.auth_token.try_set("fuzz-token");
    let _, ok_ver = ir::pick_server_relay_version(data, cfg);
    if ok_ver { sig = fuzz_mix_state(sig, 0x104); }
    if ir::check_server_bearer_auth(data, cfg) { sig = fuzz_mix_state(sig, 0x105); }
    return sig;
}

fn fuzz_target_irpc_frames(data: const u8[:]) -> u64 {
    var sig = 0x1001 as u64;
    var idx:  i64 = 0;
    var foff: i64 = 0;
    var flen: i64 = 0;
    let st_one = ip::decode_irpc_frame_cursor(data, idx, foff, flen);
    if st_one == ip::IrpcFrameStatus.Complete {
        sig = fuzz_mix_state(sig, (flen as u64) ^ (idx as u64));
        var pidx: i64 = 0;
        let tag, ok_tag = ip::decode_postcard_enum_tag_cursor(data[foff..foff + flen], pidx);
        if ok_tag { sig = fuzz_mix_state(sig, tag); }
        var boff: i64 = 0;
        var blen: i64 = 0;
        if ip::decode_postcard_bytes_cursor(data[foff..foff + flen], pidx, boff, blen) {
            sig = fuzz_mix_state(sig, blen as u64);
        }
    }
    var midx: i64 = 0;
    let st_m = ip::decode_irpc_mpsc_frame_cursor(data, midx, foff, flen);
    if st_m == ip::IrpcFrameStatus.Complete || st_m == ip::IrpcFrameStatus.Aborted {
        sig = fuzz_mix_state(sig, (flen as u64) ^ (midx as u64) ^ 0xA5);
    }
    var peer = ip::IrpcPeer { .. };
    var ep = ie::Endpoint { .. };
    if ip::irpc_feed_rx_chunk(peer, 1, 0, data, true) {
        var ev = ip::IrpcEvent { .. };
        var pay: u8[>..] = [];
        for _ in 8 {
            if !ip::irpc_drain_event(peer, ep, ev, pay) { break; }
            sig = fuzz_mix_state(sig, (pay.len as u64) ^ ev.stream_id);
        }
    }
    return sig;
}

const IROH_FUZZ_TARGET_COUNT: i32 = 16;

const IROH_FUZZ_TARGET_NAMES: const u8[:][16] = [
    "relay_proto",
    "relay_handshake",
    "lookup_dns_pkarr",
    "lookup_mdns",
    "blobs_ticket",
    "blobs_bao",
    "gossip_frames",
    "agent_rpc_frames",
    "base_endpoint_id",
    "peer_filter",
    "net_report_probe",
    "endpoint_multipath",
    "blobs_disk_wire",
    "lookup_service_dir",
    "http_pkarr_relay",
    "irpc_frames",
];

// Resolves a fuzz target name into an index `0..14`, or `-1` for all targets.
//
// Example:
//   parse_iroh_fuzz_target_id("relay_proto") -> 0
fn parse_iroh_fuzz_target_id(target: const u8[:]) -> i32 {
    for i in IROH_FUZZ_TARGET_NAMES.len {
        if target == IROH_FUZZ_TARGET_NAMES[i] {
            return (i as i32) | 0;
        }
    }
    return -1;
}

// Runs all 15 `iroh` fuzz targets on `data` and returns the combined state signature.
fn iroh_fuzz_test_one_input(data: const u8[:]) -> u64 {
    var sig = 0xCBF29CE484222325 as u64;
    sig = fuzz_mix_state(sig, fuzz_target_relay_proto(data));
    sig = fuzz_mix_state(sig, fuzz_target_relay_handshake(data));
    sig = fuzz_mix_state(sig, fuzz_target_lookup_dns_pkarr(data));
    sig = fuzz_mix_state(sig, fuzz_target_lookup_mdns(data));
    sig = fuzz_mix_state(sig, fuzz_target_blobs_ticket(data));
    sig = fuzz_mix_state(sig, fuzz_target_blobs_bao(data));
    sig = fuzz_mix_state(sig, fuzz_target_gossip_frames(data));
    sig = fuzz_mix_state(sig, fuzz_target_agent_rpc_frames(data));
    sig = fuzz_mix_state(sig, fuzz_target_base_endpoint_id(data));
    sig = fuzz_mix_state(sig, fuzz_target_peer_filter(data));
    sig = fuzz_mix_state(sig, fuzz_target_net_report_probe(data));
    sig = fuzz_mix_state(sig, fuzz_target_endpoint_multipath(data));
    sig = fuzz_mix_state(sig, fuzz_target_blobs_disk_wire(data));
    sig = fuzz_mix_state(sig, fuzz_target_lookup_service_dir(data));
    sig = fuzz_mix_state(sig, fuzz_target_http_pkarr_relay(data));
    sig = fuzz_mix_state(sig, fuzz_target_irpc_frames(data));
    return sig;
}

// Dispatches `data` to target `0..15` or all targets when `target_id < 0`.
fn iroh_fuzz_run_target_id(target_id: i32, data: const u8[:]) -> u64 {
    if target_id == 0 { return fuzz_target_relay_proto(data); }
    if target_id == 1 { return fuzz_target_relay_handshake(data); }
    if target_id == 2 { return fuzz_target_lookup_dns_pkarr(data); }
    if target_id == 3 { return fuzz_target_lookup_mdns(data); }
    if target_id == 4 { return fuzz_target_blobs_ticket(data); }
    if target_id == 5 { return fuzz_target_blobs_bao(data); }
    if target_id == 6 { return fuzz_target_gossip_frames(data); }
    if target_id == 7 { return fuzz_target_agent_rpc_frames(data); }
    if target_id == 8 { return fuzz_target_base_endpoint_id(data); }
    if target_id == 9 { return fuzz_target_peer_filter(data); }
    if target_id == 10 { return fuzz_target_net_report_probe(data); }
    if target_id == 11 { return fuzz_target_endpoint_multipath(data); }
    if target_id == 12 { return fuzz_target_blobs_disk_wire(data); }
    if target_id == 13 { return fuzz_target_lookup_service_dir(data); }
    if target_id == 14 { return fuzz_target_http_pkarr_relay(data); }
    if target_id == 15 { return fuzz_target_irpc_frames(data); }
    return iroh_fuzz_test_one_input(data);
}
