// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Hardware Cycle & Throughput Profiling Suite for `goose-iroh` Hot Paths.
// Covers `bao_stream`, `gossip` wire/state, `relay/proto`, `magicsock`, and `lookup` codecs.
//
// RUN: goose build --offline --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import iroh from "..";
import iroh.base.endpoint_id;
import iroh.blobs.bao_stream;
import iroh.blobs.ticket;
import iroh.endpoint.endpoint;
import iroh.endpoint.magicsock;
import iroh.lookup.attrs;
import iroh.lookup.mdns;
import iroh.lookup.pkarr;
import iroh.protocol.gossip;
import iroh.relay.proto;

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ip = iroh_protocol;
namespace ir = iroh_relay;

fn make_bench_key(seed_byte: u8) -> ib::SecretKey, ib::EndpointId {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    return sk, ib::secret_key_public(sk);
}

fn bench_bao_encode_4kb(suite: lit::BenchSuite&) {
    lit::bench(suite, "Bao_Encode_4KB") { b =>
        var payload: u8[4096] = [0; 4096];
        for i in 4096 { payload[i] = ((i * 131 + 17) & 0xFF) as u8; }
        var bao_out: u8[>..] = [];
        var hash = iblob::BlobHash { .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 4096);
        lit::bench_reset_timer(b);
        for _ in b.n {
            assert(iblob::bao_encode(payload[..], bao_out, hash));
            checksum += (bao_out.len as u64) + (hash.bytes[0] as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_bao_decode_verify_4kb(suite: lit::BenchSuite&) {
    lit::bench(suite, "Bao_Decode_Verify_4KB") { b =>
        var payload: u8[4096] = [0; 4096];
        for i in 4096 { payload[i] = ((i * 73 + 5) & 0xFF) as u8; }
        var bao_wire: u8[>..] = [];
        var root_hash = iblob::BlobHash { .. };
        assert(iblob::bao_encode(payload[..], bao_wire, root_hash));

        var plain_out: u8[>..] = [];
        var checksum:  u64     = 0;
        lit::bench_set_bytes(b, 4096);
        lit::bench_reset_timer(b);
        for _ in b.n {
            assert(iblob::bao_decode_verified(bao_wire[..], root_hash, 8192, plain_out));
            checksum += (plain_out.len as u64) + (plain_out[0] as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_gossip_wire_roundtrip(suite: lit::BenchSuite&) {
    lit::bench(suite, "Gossip_Wire_Encode_Decode") { b =>
        let sk, id = make_bench_key(0x11);
        let topic = ip::gossip_topic_from_name("bench:gossip");
        let ev, _, ok_ev = ip::gossip_sign_event(sk, topic, 1, "bench-gossip-event-payload-64b");
        assert(ok_ev);
        let frame = ip::GossipFrame {
            kind:   ip::GossipFrameKind.GossipMsg,
            topic:  topic,
            sender: id,
            event:  ev,
            ..
        };
        var wire: u8[>..] = [];
        assert(ip::encode_gossip_frame(frame, wire));
        let wire_len = wire.len;
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, wire_len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            wire.clear();
            assert(ip::encode_gossip_frame(frame, wire));
            let dec, ok_dec = ip::decode_gossip_frame(wire[..]);
            assert(ok_dec && dec.kind == ip::GossipFrameKind.GossipMsg);
            checksum += (wire.len as u64) + (dec.event.payload.len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_gossip_state_lookup(suite: lit::BenchSuite&) {
    lit::bench(suite, "Gossip_State_Seen_And_Peers") { b =>
        let _, local_id = make_bench_key(0x21);
        var ep = ie::Endpoint { local_id: local_id, .. };
        var node = ip::GossipNode { .. };
        ip::gossip_node_init(node, ep, ip::GossipConfig { .. });
        let topic = ip::gossip_topic_from_name("bench:state");
        assert(ip::gossip_subscribe(node, ep, topic));
        for i in 8 {
            let _, pid = make_bench_key((0x30 + i) as u8);
            let paddr = ib::EndpointAddr { id: pid, .. };
            assert(ip::gossip_add_passive_peer(node, topic, paddr, 1000));
        }
        let _, probe_id = make_bench_key(0x22);
        let mid, ok_mid = ip::gossip_compute_msg_id(topic, probe_id, 1, "bench-msg");
        assert(ok_mid);
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 64);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let pcnt = ip::gossip_passive_peer_count(node, topic);
            let acnt = ip::gossip_active_peer_count(node, topic);
            let seen = ip::gossip_has_seen_msg(node, topic, mid);
            let eager = ip::gossip_peer_is_eager(node, topic, probe_id);
            checksum += (pcnt + acnt + (if seen { 1 } else { 0 }) + (if eager { 2 } else { 1 })) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_relay_proto_datagram(suite: lit::BenchSuite&) {
    lit::bench(suite, "Relay_Proto_Datagram_Roundtrip") { b =>
        let _, peer = make_bench_key(0x41);
        var payload:  u8[256] = [0xAB; 256];
        var wire:     u8[>..] = [];
        var checksum: u64     = 0;
        lit::bench_set_bytes(b, 256);
        lit::bench_reset_timer(b);
        for _ in b.n {
            assert(ir::encode_relay_to_client_datagrams(peer, payload[..], wire, 1, 0));
            let msg, ok = ir::decode_relay_to_client_msg(wire[..], ir::RelayProtocolVersion.V3);
            assert(ok && msg.kind == ir::RelayToClientKind.Datagrams && msg.payload_len == 256);
            checksum += (wire.len as u64) + (msg.payload_len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_magicsock_candidate_score_lookup(suite: lit::BenchSuite&) {
    lit::bench(suite, "MagicSock_Candidate_Score_Lookup") { b =>
        let ep = ie::Endpoint { .. };
        var ms = ie::magicsock_init(ep);
        let _, target_id = make_bench_key(0x55);
        for p in 8 {
            let _, pid = make_bench_key((0x50 + p) as u8);
            let slot = ie::alloc_or_update_magicsock_peer(
                ms, (100 + p) as u64, pid, ie::MagicPathKind.Relay,
            );
            assert(slot >= 0);
            for c in 8 {
                var ip_buf: u8[..64] = [];
                format(ip_buf, "192.0.2.", 10 + c);
                assert(ie::upsert_peer_candidate(
                    ms.peers[slot], ip_buf[..], (4000 + c) as u16, (c + 1) as u64, 1000,
                ));
            }
        }
        var out_peer = ie::MagicSockPeer { .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 64);
        lit::bench_reset_timer(b);
        for k in b.n {
            assert(ie::magicsock_peer_by_id(ms, target_id, out_peer));
            assert(ie::magicsock_peer_by_conn(ms, 105, out_peer));
            let evict_idx = ie::pick_candidate_evict_idx(out_peer);
            let score = ie::candidate_evict_score(out_peer, out_peer.candidates[k & 7]);
            checksum += (evict_idx as u64) + ((score & 0xFFFF) as u64) + 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_lookup_dns_txt_roundtrip(suite: lit::BenchSuite&) {
    lit::bench(suite, "Lookup_DNS_TXT_Codec") { b =>
        let _, id = make_bench_key(0x61);
        var info = il::EndpointInfo { endpoint_id: id, .. };
        let ip, ok_ip = core::parse_ipv4_addr("203.0.113.10");
        assert(ok_ip && il::endpoint_info_add_ip(info, ip, 4433));
        assert(il::endpoint_info_add_relay(info, "https://relay.iroh.network/"));
        assert(il::endpoint_info_set_user_data(info, "bench-node-1"));

        var qname: u8[..256] = [];
        assert(il::build_iroh_lookup_qname(id, il::N0_DNS_ENDPOINT_ORIGIN_PROD, qname));
        var txt_list = il::TxtStringList { .. };
        assert(il::endpoint_info_to_txt_strings(info, txt_list));

        var dns_wire: u8[..1024] = [];
        assert(il::build_txt_dns_packet(qname[..], txt_list, 300, 1, true, dns_wire));
        let wire_len = dns_wire.len;
        var out_info = il::EndpointInfo { .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, wire_len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            dns_wire.clear();
            assert(il::build_txt_dns_packet(qname[..], txt_list, 300, 1, true, dns_wire));
            assert(il::endpoint_info_from_txt_dns(qname[..], dns_wire[..], out_info));
            checksum += (dns_wire.len as u64) + (out_info.addrs.len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_lookup_pkarr_codec(suite: lit::BenchSuite&) {
    lit::bench(suite, "Lookup_Pkarr_Verify_Decode") { b =>
        let sk, id = make_bench_key(0x71);
        var info = il::EndpointInfo { endpoint_id: id, .. };
        let ip, ok_ip = core::parse_ipv4_addr("203.0.113.20");
        assert(ok_ip && il::endpoint_info_add_ip(info, ip, 4433));
        assert(il::endpoint_info_add_relay(info, "https://relay.iroh.network/"));

        var pkt = il::PkarrSignedPacket { .. };
        assert(il::pkarr_sign_endpoint_info(sk, info, 300, 1700000000000000, pkt));
        var pk_wire: u8[..1200] = [];
        assert(il::pkarr_packet_to_bytes(pkt, pk_wire));
        let wire_len = pk_wire.len;
        var out_info = il::EndpointInfo { .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, wire_len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            pk_wire.clear();
            assert(il::pkarr_packet_to_bytes(pkt, pk_wire));
            let dec, ok_dec = il::pkarr_packet_from_bytes(pk_wire[..]);
            assert(ok_dec && il::pkarr_extract_endpoint_info(dec, out_info));
            checksum += (pk_wire.len as u64) + (out_info.addrs.len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_lookup_mdns_codec(suite: lit::BenchSuite&) {
    lit::bench(suite, "Lookup_Mdns_Announce_Codec") { b =>
        let _, id = make_bench_key(0x81);
        let ip, ok_ip = core::parse_ipv4_addr("192.0.2.42");
        assert(ok_ip);
        var ann = il::MdnsAnnouncement {
            endpoint_id: id,
            quic_port:   4433,
            ttl_sec:     120,
            ..
        };
        assert(ann.addrs.try_push(ip));
        assert(ann.relay_url.try_set("https://relay.iroh.network/"));

        var mdns_wire: u8[..1500] = [];
        assert(il::build_mdns_announce_packet(ann, mdns_wire));
        let wire_len = mdns_wire.len;
        var parsed = il::MdnsParsedPacket { .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, wire_len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            mdns_wire.clear();
            assert(il::build_mdns_announce_packet(ann, mdns_wire));
            assert(il::parse_mdns_packet(mdns_wire[..], parsed));
            checksum += (mdns_wire.len as u64) + (parsed.announcement.quic_port as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_irpc_wire_codec(suite: lit::BenchSuite&) {
    lit::bench(suite, "Irpc_Wire_Encode_Decode") { b =>
        var wire: u8[..256] = [];
        var pay:  u8[64]    = [0x4B; 64];
        assert(ip::encode_irpc_mpsc_frame(pay[..], false, wire));
        let wire_len = wire.len;
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, wire_len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            wire.clear();
            assert(ip::encode_irpc_mpsc_frame(pay[..], false, wire));
            var idx:  i64 = 0;
            var foff: i64 = 0;
            var flen: i64 = 0;
            assert(ip::decode_irpc_mpsc_frame_cursor(wire[..], idx, foff, flen) ==
                ip::IrpcFrameStatus.Complete);
            checksum += (wire.len as u64) + (flen as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var suite = lit::new_bench_suite("Goose-Iroh Hot-Path Profiling Suite", 15);
    bench_bao_encode_4kb(suite);
    bench_bao_decode_verify_4kb(suite);
    bench_gossip_wire_roundtrip(suite);
    bench_gossip_state_lookup(suite);
    bench_relay_proto_datagram(suite);
    bench_magicsock_candidate_score_lookup(suite);
    bench_lookup_dns_txt_roundtrip(suite);
    bench_lookup_pkarr_codec(suite);
    bench_lookup_mdns_codec(suite);
    bench_irpc_wire_codec(suite);
    lit::finish_bench_suite(suite);
}
