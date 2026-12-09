// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated Verification Suite: Native `iroh` Fuzz Targets & Mutation Engine
//
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import iroh from "../..";
import iroh.base.endpoint_id;
import iroh.blobs.bao_stream;
import iroh.blobs.ticket;
import iroh.endpoint.peer_filter;
import iroh.fuzz.iroh_fuzz;
import iroh.lookup.attrs;
import iroh.lookup.mdns;
import iroh.lookup.pkarr;
import iroh.protocol.agent_rpc;
import iroh.protocol.gossip;

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ip = iroh_protocol;

fn test_fdp_and_mutator_bounds(t: lit::T&) {
    t.run("FUZZ-ENGINE-01: FuzzedDataProvider bounds & exhaustion") { sub =>
        let raw: u8[12] = [0x01, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        var fdp = new_fdp(raw[..]);
        sub.assert_eq(fdp_remaining(fdp), 12, "initial remaining is 12");
        sub.assert_true(fdp_consume_bool(fdp), "0x01 consumes as true");
        sub.assert_eq(fdp_consume_u16(fdp), 0x1234, "consume_u16 reads 0x1234");
        sub.assert_eq(fdp_consume_u32(fdp), 0x56789ABC, "consume_u32 reads 0x56789ABC");
        let tail = fdp_consume_bytes(fdp, 64);
        sub.assert_eq(tail.len, 5, "5 bytes remained");
        sub.assert_eq(fdp_remaining(fdp), 0, "0 bytes remaining");
        sub.assert_eq(fdp_consume_u8(fdp), 0, "exhausted FDP returns 0");
    };

    t.run("FUZZ-ENGINE-02: libFuzzer mutator preserves buffer capacity") { sub =>
        var rng = new_fuzz_rng(0xCAFEBABE12345678);
        var buf: u8[..512] = [];
        assert(buf.try_append("7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid"));
        for _ in 128 {
            libfuzzer_mutate_inplace(rng, buf);
            sub.assert_true(buf.len <= buf.cap, "mutated buffer stays within capacity");
        }
    };
}

fn test_valid_wire_seeds(t: lit::T&) {
    t.run("IROH-FUZZ-01: Valid roundtrip seeds exercise deep parser paths") { sub =>
        let seed: u8[32] = [0x11; 32];
        let sk, ok_sk = ib::secret_key_from_bytes(seed[..]);
        sub.assert_true(ok_sk);
        let id = ib::secret_key_public(sk);
        let topic = ip::gossip_topic_from_name("fuzz:topic");
        let ev, _, ok_ev = ip::gossip_sign_event(sk, topic, 1, "hello-gossip");
        sub.assert_true(ok_ev);

        var gf = ip::GossipFrame {
            kind:   ip::GossipFrameKind.GossipMsg,
            topic:  topic,
            sender: id,
            event:  ev,
            ..
        };
        var wire: u8[>..] = [];
        sub.assert_true(ip::encode_gossip_frame(gf, wire));
        sub.assert_true(fuzz_target_gossip_frames(wire[..]) != 0);

        var af = ip::AgentFrame {
            kind:     ip::AgentFrameKind.InvokeReq,
            req_id:   7,
            seq:      1,
            is_final: true,
            method:   "ping",
            payload:  "ok",
            ..
        };
        wire.clear();
        sub.assert_true(ip::encode_agent_frame(af, wire));
        sub.assert_true(fuzz_target_agent_rpc_frames(wire[..]) != 0);

        let bt = iblob::BlobTicket {
            addr:   ib::EndpointAddr { id: id, .. },
            format: iblob::BlobFormat.Raw,
            hash:   iblob::BlobHash { bytes: [0x22; 32] },
        };
        var t_buf: u8[..1024] = [];
        sub.assert_true(iblob::format_blob_ticket(bt, t_buf));
        sub.assert_true(fuzz_target_blobs_ticket(t_buf[..]) != 0);
        sub.assert_true(fuzz_target_blobs_bao("bao-roundtrip-payload") != 0);

        let mac_key: u8[32] = [0x5A; 32];
        let nonce:   u8[16] = [0x33; 16];
        let tok, ok_tok = ie::issue_peer_cap_token(
            mac_key, id, id, 10, 200, ie::PEER_CAP_AGENT_RPC, nonce,
        );
        sub.assert_true(ok_tok);
        var tok_wire: u8[..256] = [];
        sub.assert_true(ie::encode_peer_cap_token(tok, tok_wire));
        sub.assert_true(fuzz_target_peer_filter(tok_wire[..]) != 0);

        var info = il::EndpointInfo { endpoint_id: id, .. };
        var pkt = il::PkarrSignedPacket { .. };
        sub.assert_true(il::pkarr_sign_endpoint_info(sk, info, 300, 1000, pkt));
        var pk_wire: u8[..1200] = [];
        sub.assert_true(il::pkarr_packet_to_bytes(pkt, pk_wire));
        sub.assert_true(fuzz_target_lookup_dns_pkarr(pk_wire[..]) != 0);

        let ann = il::MdnsAnnouncement { endpoint_id: id, quic_port: 4433, ttl_sec: 120, .. };
        var mdns_wire: u8[..1500] = [];
        sub.assert_true(il::build_mdns_announce_packet(ann, mdns_wire));
        sub.assert_true(fuzz_target_lookup_mdns(mdns_wire[..]) != 0);
    };
}

fn test_all_iroh_fuzz_targets_sweep(t: lit::T&) {
    t.run("IROH-FUZZ-02: All 10 iroh fuzz targets survive mutated corpus") { sub =>
        sub.assert_eq(IROH_FUZZ_TARGET_COUNT, 10, "10 iroh fuzz targets registered");
        for i in IROH_FUZZ_TARGET_COUNT as i64 {
            let tid = parse_iroh_fuzz_target_id(IROH_FUZZ_TARGET_NAMES[i]);
            sub.assert_eq(tid, i as i32, "target name resolves to exact ID");
        }
        sub.assert_eq(parse_iroh_fuzz_target_id("all"), -1, "all resolves to -1");

        var rng = new_fuzz_rng(0xDEAD1234BEEF5678);
        var buf: u8[..1024] = [];
        for i in 16 {
            let _ = buf.try_set(IROH_FUZZ_DICT[i]);
            let s0 = iroh_fuzz_test_one_input(buf[..]);
            sub.assert_true(s0 != 0, "corpus entry produces non-zero signature");
            for _ in 8 {
                libfuzzer_mutate_inplace(rng, buf);
                let s1 = iroh_fuzz_run_target_id(-1, buf[..]);
                sub.assert_true(s1 != 0, "mutated input produces non-zero signature");
                sub.assert_true(buf.len <= buf.cap, "mutated buffer stays bounded");
            }
        }
    };
}

fn main() {
    var runner = lit::new_runner("Iroh Fuzz Harness & Mutation Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. FDP & Mutator Bounds", test_fdp_and_mutator_bounds);
    lit::run_case(runner, "2. Valid Wire Roundtrip Seeds", test_valid_wire_seeds);
    lit::run_case(runner, "3. 10-Target Corpus & Mutation Sweep", test_all_iroh_fuzz_targets_sweep);
    let ok = lit::finish(runner);
    assert(ok);
}
