// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of AI service capability UserData codecs, comma-boundary tag matching,
// TTL eviction, MemoryLookup/Pkarr sync, and NetReport latency/load-aware peer selection.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: AI_SERVICE_DIR_VERIFIED_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.lookup.attrs;
import iroh.lookup.memory;
import iroh.lookup.pkarr;
import iroh.lookup.service_dir;
import iroh.net_report.report;

namespace core = wing_core;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace inr = iroh_net_report;

fn make_peer_key(seed_byte: u8) -> ib::SecretKey, ib::EndpointId {
    let seed: u8[32] = [seed_byte; 32];
    let sk, ok = ib::secret_key_from_bytes(seed[..]);
    assert(ok);
    return sk, ib::secret_key_public(sk);
}

fn make_ai_info(
    seed_byte:       u8,
    relay_raw:       const u8[:],
    role:            il::AiNodeRole,
    models:          const u8[:],
    tools:           const u8[:],
    active_load:     u16,
    max_concurrency: u16,
    ready:           bool,
) -> il::EndpointInfo {
    let _, id = make_peer_key(seed_byte);
    var info = il::EndpointInfo { endpoint_id: id, .. };
    if relay_raw.len > 0 {
        assert(il::endpoint_info_add_relay(info, relay_raw));
    }
    var attrs = il::AiServiceAttrs {
        role:            role,
        active_load:     active_load,
        max_concurrency: max_concurrency,
        ready:           ready,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    assert(attrs.model_tags.try_set(models));
    assert(attrs.tool_tags.try_set(tools));
    assert(il::endpoint_info_set_ai_attrs(info, attrs));
    return info;
}

fn test_attrs_roundtrip_and_fail_closed() {
    let roles: il::AiNodeRole[4] = [
        il::AiNodeRole.Inference,
        il::AiNodeRole.BrowserRunner,
        il::AiNodeRole.ToolWorker,
        il::AiNodeRole.BlobStore,
    ];
    for r in roles {
        var attrs = il::AiServiceAttrs {
            role:            r,
            active_load:     3,
            max_concurrency: 12,
            ready:           true,
            proto_version:   il::AI_SERVICE_PROTO_V1,
            ..
        };
        if r == il::AiNodeRole.Inference {
            assert(attrs.model_tags.try_set("qwen3-32b,bge-m3"));
        } else if r == il::AiNodeRole.ToolWorker {
            assert(attrs.tool_tags.try_set("anser-a11y,shell"));
        }
        var ud = il::UserData { .. };
        assert(il::encode_ai_service_user_data(attrs, ud));
        var parsed = il::AiServiceAttrs { .. };
        assert(il::parse_ai_service_user_data(ud, parsed));
        assert(parsed.role == attrs.role);
        assert(parsed.model_tags[..] == attrs.model_tags[..]);
        assert(parsed.tool_tags[..] == attrs.tool_tags[..]);
        assert(parsed.active_load == 3 && parsed.max_concurrency == 12);
        assert(parsed.ready && parsed.proto_version == il::AI_SERVICE_PROTO_V1);
    }

    // DNS TXT wire roundtrip via lookup/attrs.
    let info = make_ai_info(
        0x11,
        "https://relay-a.example.com/",
        il::AiNodeRole.Inference,
        "qwen3-32b,bge-m3",
        "shell",
        2,
        8,
        true,
    );
    var qname: u8[..256] = [];
    assert(il::build_iroh_lookup_qname(info.endpoint_id, il::N0_DNS_ENDPOINT_ORIGIN_PROD, qname));
    var txt_list = il::TxtStringList { .. };
    assert(il::endpoint_info_to_txt_strings(info, txt_list));
    var dns_wire: u8[..1000] = [];
    assert(il::build_txt_dns_packet(qname[..], txt_list, 30, 0x4455, true, dns_wire));
    var rec_info = il::EndpointInfo { .. };
    assert(il::endpoint_info_from_txt_dns(qname[..], dns_wire[..], rec_info));
    let rec_attrs, ok_rec = il::endpoint_info_get_ai_attrs(rec_info);
    assert(ok_rec && rec_attrs.role == il::AiNodeRole.Inference);
    assert(rec_attrs.model_tags[..] == "qwen3-32b,bge-m3" && rec_attrs.tool_tags[..] == "shell");

    // Transactional rollback on invalid encode (sentinel UserData preserved).
    var sentinel_ud = il::UserData { .. };
    assert(il::parse_user_data("sentinel-ud", sentinel_ud));
    var bad_attrs = il::AiServiceAttrs {
        role:            il::AiNodeRole.Unknown,
        active_load:     0,
        max_concurrency: 4,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    assert(!il::encode_ai_service_user_data(bad_attrs, sentinel_ud));
    assert(sentinel_ud.bytes[..] == "sentinel-ud");

    bad_attrs.role = il::AiNodeRole.Inference;
    assert(bad_attrs.model_tags.try_set("bad;semi"));
    assert(!il::encode_ai_service_user_data(bad_attrs, sentinel_ud));
    assert(sentinel_ud.bytes[..] == "sentinel-ud");

    // Overflow > 245 bytes must fail closed without mutating out.
    var huge_tags: u8[..128] = [];
    for _ in 128 { assert(huge_tags.try_push('a')); }
    bad_attrs.model_tags = huge_tags;
    bad_attrs.tool_tags = huge_tags;
    assert(!il::encode_ai_service_user_data(bad_attrs, sentinel_ud));
    assert(sentinel_ud.bytes[..] == "sentinel-ud");

    // Fail-closed UserData parser checks with sentinel preservation.
    let bad_raws: const u8[:][14] = [
        "plain-user-data",
        "iroh-ai=",
        "iroh-ai=v=2;role=inference;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=unknown;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;load=0;cap=4;ready=1;extra=1",
        "iroh-ai=v=1;v=1;role=inference;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;load=0;cap=4",
        "iroh-ai=v=1;role=inference;load=70000;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;load=0;cap=4;ready=maybe",
        "iroh-ai=v=1;role=inference;models=qwen3,;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;models=,qwen3;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;models=a,,b;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;tools=bad space;load=0;cap=4;ready=1",
        "iroh-ai=v=1;role=inference;load=0;cap=4;ready=1;",
    ];
    var sentinel_attrs = il::AiServiceAttrs {
        role:            il::AiNodeRole.BlobStore,
        active_load:     7,
        max_concurrency: 9,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    var bad_ud = il::UserData { .. };
    for raw in bad_raws {
        assert(il::parse_user_data(raw, bad_ud));
        assert(!il::parse_ai_service_user_data(bad_ud, sentinel_attrs));
        assert(sentinel_attrs.role == il::AiNodeRole.BlobStore && sentinel_attrs.active_load == 7);
    }

    // 129-byte tag list inside <= 245-byte UserData must fail closed on AI_TAGS_MAX_LEN.
    var over_model_ud = il::UserData { .. };
    var over_buf: u8[..245] = [];
    assert(over_buf.try_append("iroh-ai=v=1;role=inference;models="));
    for _ in 129 { assert(over_buf.try_push('m')); }
    assert(over_buf.try_append(";load=0;cap=1;ready=1"));
    assert(il::parse_user_data(over_buf[..], over_model_ud));
    assert(!il::parse_ai_service_user_data(over_model_ud, sentinel_attrs));
    assert(sentinel_attrs.role == il::AiNodeRole.BlobStore && sentinel_attrs.active_load == 7);
}

fn test_comma_boundary_matching() {
    var dir = il::ServiceDirectory { .. };
    let rep = inr::NetReport { .. };
    let now: u64 = 10000;

    let near_miss = make_ai_info(
        0x21,
        "",
        il::AiNodeRole.Inference,
        "qwen32,bge-m3,my-qwen3",
        "anser-a11y2,shell-safe",
        0,
        4,
        true,
    );
    assert(il::service_dir_upsert(dir, near_miss, 10, true, now, 60000));

    var q = il::ServiceQuery { role: il::AiNodeRole.Inference, .. };
    var out = il::ServiceMatchList { .. };
    assert(q.model_tag.try_set("qwen3"));
    assert(il::service_dir_query(dir, q, rep, now, out));
    assert(out.matches.len == 0);

    q.model_tag.clear();
    assert(q.model_tag.try_set("bge"));
    assert(il::service_dir_query(dir, q, rep, now, out));
    assert(out.matches.len == 0);

    q.model_tag.clear();
    assert(q.tool_tag.try_set("shell"));
    assert(il::service_dir_query(dir, q, rep, now, out));
    assert(out.matches.len == 0);

    let exact_peer = make_ai_info(
        0x22,
        "",
        il::AiNodeRole.Inference,
        "qwen3,qwen32,bge-m3",
        "anser-a11y,shell",
        0,
        4,
        true,
    );
    assert(il::service_dir_upsert(dir, exact_peer, 15, true, now, 60000));

    q.tool_tag.clear();
    assert(q.model_tag.try_set("qwen3"));
    assert(il::service_dir_query(dir, q, rep, now, out));
    assert(out.matches.len == 1);
    assert(core::ct_eq_bytes(out.matches[0].endpoint_id.bytes[..], exact_peer.endpoint_id.bytes[..]));

    assert(q.tool_tag.try_set("shell"));
    assert(il::service_dir_query(dir, q, rep, now, out));
    assert(out.matches.len == 1);

    // Query requires role unless any_role is set, and rejects malformed query tags.
    let bad_q = il::ServiceQuery { role: il::AiNodeRole.Unknown, .. };
    assert(!il::service_dir_query(dir, bad_q, rep, now, out));
    assert(out.matches.len == 0);

    var any_q = il::ServiceQuery { any_role: true, .. };
    assert(any_q.tool_tag.try_set("anser-a11y"));
    assert(il::service_dir_query(dir, any_q, rep, now, out));
    assert(out.matches.len == 1);

    var bad_tag_q = il::ServiceQuery { role: il::AiNodeRole.Inference, .. };
    assert(bad_tag_q.model_tag.try_set("qwen3,"));
    assert(!il::service_dir_query(dir, bad_tag_q, rep, now, out));
}

fn test_ttl_eviction_and_bounded_capacity() {
    var dir = il::ServiceDirectory { .. };
    let rep = inr::NetReport { .. };

    let p1 = make_ai_info(0x31, "", il::AiNodeRole.ToolWorker, "", "shell", 0, 4, true);
    let p2 = make_ai_info(0x32, "", il::AiNodeRole.ToolWorker, "", "shell", 0, 4, true);
    assert(il::service_dir_upsert(dir, p1, 10, true, 1000, 5000));
    assert(il::service_dir_upsert(dir, p2, 20, true, 2000, 8000));

    // Select p1 at 5000 so last_selected_id tracks p1, then expire at 6000 and verify reset.
    let q = il::ServiceQuery { role: il::AiNodeRole.ToolWorker, .. };
    let sel0, ok0 = il::service_dir_select(dir, q, rep, 5000, 0);
    assert(ok0 && core::ct_eq_bytes(sel0.endpoint_id.bytes[..], p1.endpoint_id.bytes[..]));
    assert(dir.has_last_selected);

    // At 5999 both are alive; at 6000 p1 expires at exact boundary.
    assert(il::service_dir_evict_stale(dir, 5999) == 0);
    var out = il::ServiceMatchList { .. };
    assert(il::service_dir_query(dir, q, rep, 6000, out));
    assert(out.matches.len == 1);
    assert(core::ct_eq_bytes(out.matches[0].endpoint_id.bytes[..], p2.endpoint_id.bytes[..]));

    assert(il::service_dir_evict_stale(dir, 6000) == 1);
    assert(dir.entries.len == 1 && !dir.has_last_selected);
    assert(il::service_dir_remove(dir, p2.endpoint_id));
    assert(dir.entries.len == 0);

    // Saturating u64 TTL arithmetic must never wrap around near u64::MAX.
    let sat_ts: u64 = 0xFFFFFFFFFFFFFFF0;
    assert(il::service_dir_upsert(dir, p1, 10, true, sat_ts, 1000));
    assert(il::service_dir_evict_stale(dir, sat_ts + 5) == 0);
    assert(il::service_dir_remove(dir, p1.endpoint_id));

    // Fill MAX_AI_SERVICES (64) entries and verify capacity bound & stale auto-eviction.
    for i in il::MAX_AI_SERVICES {
        let info = make_ai_info(
            (0x40 + i) as u8,
            "",
            il::AiNodeRole.BlobStore,
            "",
            "",
            0,
            2,
            true,
        );
        assert(il::service_dir_upsert(dir, info, 5, true, 100, 1000));
    }
    assert(dir.entries.len == il::MAX_AI_SERVICES);
    let extra = make_ai_info(0x99, "", il::AiNodeRole.BlobStore, "", "", 0, 2, true);
    assert(!il::service_dir_upsert(dir, extra, 5, true, 500, 1000));

    // Refresh existing peer still succeeds at full capacity.
    let first = make_ai_info(0x40, "", il::AiNodeRole.BlobStore, "", "", 1, 2, true);
    assert(il::service_dir_upsert(dir, first, 5, true, 500, 1000));

    // Once previous entries expire at 1100, inserting new peer succeeds.
    assert(il::service_dir_upsert(dir, extra, 5, true, 1200, 1000));
    assert(dir.entries.len == 2);
    assert(il::service_dir_now_ms() > 0);
}

fn test_rtt_net_report_saturation_and_hysteresis() {
    var rep = inr::NetReport { .. };
    var home_relay = ib::RelayUrl { .. };
    var far_relay = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://home.relay.example.com/", home_relay));
    assert(ib::parse_relay_url("https://far.relay.example.com/", far_relay));
    assert(inr::record_relay_latency(rep, home_relay, inr::RelayProbeKind.Http, 10000000));
    assert(inr::record_relay_latency(rep, far_relay, inr::RelayProbeKind.Http, 40000000));
    let _, ok_best_relay = inr::select_best_relay(rep, 0);
    assert(ok_best_relay);

    var dir = il::ServiceDirectory { .. };
    let now: u64 = 50000;

    // Saturated and unready peers must never be selected despite low RTT.
    let sat_peer = make_ai_info(
        0xA1,
        "https://home.relay.example.com/",
        il::AiNodeRole.Inference,
        "qwen3-32b",
        "",
        8,
        8,
        true,
    );
    let unready_peer = make_ai_info(
        0xA2,
        "https://home.relay.example.com/",
        il::AiNodeRole.Inference,
        "qwen3-32b",
        "",
        0,
        8,
        false,
    );
    // Home-relay peer with 28 ms observed RTT gets 25% bonus -> 21 ms effective RTT.
    let home_peer = make_ai_info(
        0xA3,
        "https://home.relay.example.com/",
        il::AiNodeRole.Inference,
        "qwen3-32b",
        "",
        2,
        8,
        true,
    );
    // Far-relay peer with 24 ms observed RTT -> 24 ms effective RTT.
    let far_peer = make_ai_info(
        0xA4,
        "https://far.relay.example.com/",
        il::AiNodeRole.Inference,
        "qwen3-32b",
        "",
        1,
        8,
        true,
    );

    assert(il::service_dir_upsert(dir, sat_peer, 2, true, now, 60000));
    assert(il::service_dir_upsert(dir, unready_peer, 3, true, now, 60000));
    assert(il::service_dir_upsert(dir, home_peer, 28, true, now, 60000));
    assert(il::service_dir_upsert(dir, far_peer, 24, true, now, 60000));

    var q = il::ServiceQuery { role: il::AiNodeRole.Inference, .. };
    assert(q.model_tag.try_set("qwen3-32b"));

    let sel1, ok1 = il::service_dir_select(dir, q, rep, now, 0);
    assert(ok1 && sel1.home_relay_match && sel1.effective_rtt_ms == 21);
    assert(core::ct_eq_bytes(sel1.endpoint_id.bytes[..], home_peer.endpoint_id.bytes[..]));

    // Capacity saturation failover: home_peer hits 8/8 -> immediate failover to far_peer.
    let home_full = make_ai_info(
        0xA3,
        "https://home.relay.example.com/",
        il::AiNodeRole.Inference,
        "qwen3-32b",
        "",
        8,
        8,
        true,
    );
    assert(il::service_dir_upsert(dir, home_full, 0, false, now + 10, 60000));
    let sel2, ok2 = il::service_dir_select(dir, q, rep, now + 10, 20);
    assert(ok2);
    assert(core::ct_eq_bytes(sel2.endpoint_id.bytes[..], far_peer.endpoint_id.bytes[..]));

    // Hysteresis keeps far_peer (24 ms) when home_peer recovers with 28 ms (eff 21 ms < 20% gain).
    assert(il::service_dir_upsert(dir, home_peer, 0, false, now + 20, 60000));
    let sel3, ok3 = il::service_dir_select(dir, q, rep, now + 20, 20);
    assert(ok3);
    assert(core::ct_eq_bytes(sel3.endpoint_id.bytes[..], far_peer.endpoint_id.bytes[..]));

    // When far_peer improves via direct RTT=8 ms, or home_peer gets RTT=8 ms (eff=6 ms), switches.
    assert(il::service_dir_record_rtt(dir, home_peer.endpoint_id, 8));
    let sel4, ok4 = il::service_dir_select(dir, q, rep, now + 30, 20);
    assert(ok4 && sel4.effective_rtt_ms == 6);
    assert(core::ct_eq_bytes(sel4.endpoint_id.bytes[..], home_peer.endpoint_id.bytes[..]));

    // Load % tiebreak when effective RTT is identical.
    let low_load = make_ai_info(0xB1, "", il::AiNodeRole.ToolWorker, "", "shell", 1, 10, true);
    let high_load = make_ai_info(0xB2, "", il::AiNodeRole.ToolWorker, "", "shell", 7, 10, true);
    assert(il::service_dir_upsert(dir, high_load, 15, true, now, 60000));
    assert(il::service_dir_upsert(dir, low_load, 15, true, now, 60000));
    let tq = il::ServiceQuery { role: il::AiNodeRole.ToolWorker, .. };
    let sel_load, ok_l = il::service_dir_select(dir, tq, rep, now, 0);
    assert(ok_l && sel_load.load_bps == 1000);
    assert(core::ct_eq_bytes(sel_load.endpoint_id.bytes[..], low_load.endpoint_id.bytes[..]));

    // max_rtt_ms query cap filters out slower peers.
    let capped_q = il::ServiceQuery { role: il::AiNodeRole.ToolWorker, max_rtt_ms: 10, .. };
    var capped_out = il::ServiceMatchList { .. };
    assert(il::service_dir_query(dir, capped_q, rep, now, capped_out));
    assert(capped_out.matches.len == 0);

    // Deterministic EndpointId tiebreak regardless of insertion order.
    let tie_a = make_ai_info(0xD1, "", il::AiNodeRole.BlobStore, "", "", 1, 4, true);
    let tie_b = make_ai_info(0xD2, "", il::AiNodeRole.BlobStore, "", "", 1, 4, true);
    var tie_dir1 = il::ServiceDirectory { .. };
    var tie_dir2 = il::ServiceDirectory { .. };
    assert(il::service_dir_upsert(tie_dir1, tie_a, 12, true, now, 60000));
    assert(il::service_dir_upsert(tie_dir1, tie_b, 12, true, now, 60000));
    assert(il::service_dir_upsert(tie_dir2, tie_b, 12, true, now, 60000));
    assert(il::service_dir_upsert(tie_dir2, tie_a, 12, true, now, 60000));
    let bq = il::ServiceQuery { role: il::AiNodeRole.BlobStore, .. };
    let pick1, ok_t1 = il::service_dir_select(tie_dir1, bq, rep, now, 0);
    let pick2, ok_t2 = il::service_dir_select(tie_dir2, bq, rep, now, 0);
    assert(ok_t1 && ok_t2);
    assert(core::ct_eq_bytes(pick1.endpoint_id.bytes[..], pick2.endpoint_id.bytes[..]));

    // Unobserved peer falls back to NetReport relay latency and preserves RTT across refresh.
    let relay_only = make_ai_info(
        0xD5,
        "https://far.relay.example.com/",
        il::AiNodeRole.BlobStore,
        "",
        "",
        0,
        4,
        true,
    );
    assert(il::service_dir_upsert(tie_dir1, relay_only, 0, false, now, 60000));
    var ro_out = il::ServiceMatchList { .. };
    assert(il::service_dir_query(tie_dir1, bq, rep, now, ro_out));
    assert(ro_out.matches.len == 3 && ro_out.matches[2].effective_rtt_ms == 40);
    assert(il::service_dir_record_rtt(tie_dir1, relay_only.endpoint_id, 5));
    assert(il::service_dir_upsert(tie_dir1, relay_only, 0, false, now + 5, 60000));
    let pick_ro, ok_ro = il::service_dir_select(tie_dir1, bq, rep, now + 5, 0);
    assert(ok_ro && pick_ro.effective_rtt_ms == 5);
    assert(core::ct_eq_bytes(pick_ro.endpoint_id.bytes[..], relay_only.endpoint_id.bytes[..]));
}

fn test_memory_lookup_and_pkarr_integration() {
    var mem = il::MemoryLookup { .. };
    let tool_info = make_ai_info(
        0xC1,
        "https://home.relay.example.com/",
        il::AiNodeRole.ToolWorker,
        "",
        "anser-a11y,shell",
        1,
        4,
        true,
    );
    let _, plain_id = make_peer_key(0xC2);
    var plain_info = il::EndpointInfo { endpoint_id: plain_id, .. };
    assert(il::endpoint_info_set_user_data(plain_info, "non-ai-peer"));
    assert(il::memory_lookup_set_info(mem, tool_info));
    assert(il::memory_lookup_set_info(mem, plain_info));

    var dir = il::ServiceDirectory { .. };
    assert(il::service_dir_sync_memory(dir, mem, 1000, 30000) == 1);
    assert(!il::service_dir_upsert_from_memory(dir, mem, plain_id, 1000, 30000));
    assert(il::service_dir_upsert_from_memory(dir, mem, tool_info.endpoint_id, 1000, 30000));

    let sk_b, _ = make_peer_key(0xC3);
    let browser_info = make_ai_info(
        0xC3,
        "https://home.relay.example.com/",
        il::AiNodeRole.BrowserRunner,
        "",
        "chromium,anser-a11y",
        0,
        2,
        true,
    );
    var pkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk_b, browser_info, 60, 1712345678900000, pkt));
    assert(il::service_dir_upsert_pkarr(dir, pkt, 14, true, 1000, 30000));

    // Tampered Pkarr packet must be rejected fail-closed.
    pkt.signature[0] = pkt.signature[0] ^ 0xFF;
    assert(!il::service_dir_upsert_pkarr(dir, pkt, 14, true, 1000, 30000));

    var rep = inr::NetReport { .. };
    var home_relay = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://home.relay.example.com/", home_relay));
    assert(inr::record_relay_latency(rep, home_relay, inr::RelayProbeKind.Http, 20000000));

    let bq = il::ServiceQuery { role: il::AiNodeRole.BrowserRunner, .. };
    let sel_b, ok_b = il::service_dir_select(dir, bq, rep, 1000, 0);
    assert(ok_b && sel_b.effective_rtt_ms == 11);
    assert(core::ct_eq_bytes(sel_b.endpoint_id.bytes[..], browser_info.endpoint_id.bytes[..]));
}

fn test_role_rtt_remove_and_hysteresis_branches() {
    // Role formatting/parsing & integer boundary guards
    let roles = [
        il::AiNodeRole.Inference,
        il::AiNodeRole.BrowserRunner,
        il::AiNodeRole.ToolWorker,
        il::AiNodeRole.BlobStore,
    ];
    for i in roles.len {
        let lbl, ok_f = il::format_ai_node_role(roles[i]);
        assert(ok_f);
        let parsed_r, ok_p = il::parse_ai_node_role(lbl);
        assert(ok_p && parsed_r == roles[i]);
    }
    let _, ok_unk = il::format_ai_node_role(il::AiNodeRole.Unknown);
    let _, ok_bad_r = il::parse_ai_node_role("unknown-role");
    let _, ok_u16_hi = il::parse_ai_u16("65536");
    let _, ok_u16_ch = il::parse_ai_u16("abc");
    assert(!ok_unk && !ok_bad_r && !ok_u16_hi && !ok_u16_ch);

    var dir = il::ServiceDirectory { .. };
    let _, id_a = make_peer_key(0x61);
    let _, id_b = make_peer_key(0x62);
    let _, id_c = make_peer_key(0x63);
    let info_a = make_ai_info(0x61, "https://r1.example/", il::AiNodeRole.Inference, "m1", "", 1, 8, true);
    let info_b = make_ai_info(0x62, "https://r1.example/", il::AiNodeRole.Inference, "m1", "", 5, 8, true);
    let plain = il::EndpointInfo { endpoint_id: id_c, .. };

    // Upsert validation failures (`ttl_ms=0`, missing `iroh-ai=`)
    assert(!il::service_dir_upsert(dir, info_a, 10, true, 1000, 0));
    assert(!il::service_dir_upsert(dir, plain, 10, true, 1000, 5000));
    assert(!il::service_dir_record_rtt(dir, id_a, 20));
    assert(!il::service_dir_remove(dir, id_a));

    assert(il::service_dir_upsert(dir, info_a, 30, true, 1000, 5000));
    assert(il::service_dir_upsert(dir, info_b, 20, true, 1000, 5000));
    assert(il::service_dir_record_rtt(dir, id_a, 10));

    let rep = inr::NetReport { .. };
    // `min_headroom == 0` normalizes to 1; hysteresis rejects large improvement > pct.
    let q0 = il::ServiceQuery {
        role:         il::AiNodeRole.Inference,
        min_headroom: 0,
        ..
    };
    let s1, ok_s1 = il::service_dir_select(dir, q0, rep, 1000, 0);
    assert(ok_s1 && core::ct_eq_bytes(s1.endpoint_id.bytes[..], id_a.bytes[..]));

    // Removing non-last selected peer clears `has_last_selected` and swap-removes `info_b`.
    assert(il::service_dir_remove(dir, id_a));
    assert(!dir.has_last_selected && dir.entries.len == 1);
    let s2, ok_s2 = il::service_dir_select(dir, q0, rep, 1000, 10);
    assert(ok_s2 && core::ct_eq_bytes(s2.endpoint_id.bytes[..], id_b.bytes[..]));
}

fn test_service_dir_any_role() {
    // LKUP_C09: ServiceQuery.any_role == true matches candidates regardless of role.
    var dir = il::ServiceDirectory { .. };
    let _, id_inf = make_peer_key(0x69);
    let info_inf = make_ai_info(0x69, "https://r1.example/", il::AiNodeRole.Inference, "m1", "", 1, 8, true);
    assert(il::service_dir_upsert(dir, info_inf, 10, true, 1000, 5000));
    let rep = inr::NetReport { .. };
    let q_exact = il::ServiceQuery { role: il::AiNodeRole.ToolWorker, any_role: false, min_headroom: 1, .. };
    let _, miss = il::service_dir_select(dir, q_exact, rep, 1000, 0);
    assert(!miss);
    let q_any = il::ServiceQuery { role: il::AiNodeRole.ToolWorker, any_role: true, min_headroom: 1, .. };
    let got, hit = il::service_dir_select(dir, q_any, rep, 1000, 0);
    assert(hit && core::ct_eq_bytes(got.endpoint_id.bytes[..], id_inf.bytes[..]));
}

fn main() {
    test_attrs_roundtrip_and_fail_closed();
    test_comma_boundary_matching();
    test_ttl_eviction_and_bounded_capacity();
    test_rtt_net_report_saturation_and_hysteresis();
    test_memory_lookup_and_pkarr_integration();
    test_role_rtt_remove_and_hysteresis_branches();
    test_service_dir_any_role();
    print("AI_SERVICE_DIR_VERIFIED_OK\n");
}
