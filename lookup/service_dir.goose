// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Bounded AI service capability directory (`iroh-ai=` UserData codec, TTL cache,
// comma-boundary tag matching, and NetReport latency/load-aware peer selection).
namespace iroh_lookup;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import net_report.report;
import .attrs;
import .memory;
import .pkarr;

namespace core = wing_core;
namespace ib = iroh_base;
namespace inr = iroh_net_report;

const AI_ATTRS_PREFIX:       const u8[:] = "iroh-ai="; // UserData key-value prefix
const AI_SERVICE_PROTO_V1:   u16         = 1;          // Supported AI schema version
const AI_TAGS_MAX_LEN:       i64         = 128;        // Max length of model/tool tag lists
const MAX_AI_SERVICES:       i64         = 64;         // Bounded peer capacity in directory
const AI_UNKNOWN_RTT_MS:     u32         = 1000000;    // Fallback RTT when no probe exists
const AI_HYSTERESIS_PCT_MAX: i64         = 99;         // Hysteresis ceiling matching net_report
const AI_MASK_PROTO:         u32         = 1 << 0;     // Seen bit for required `v=` field
const AI_MASK_ROLE:          u32         = 1 << 1;     // Seen bit for required `role=` field
const AI_MASK_MODELS:        u32         = 1 << 2;     // Seen bit for optional `models=` field
const AI_MASK_TOOLS:         u32         = 1 << 3;     // Seen bit for optional `tools=` field
const AI_MASK_LOAD:          u32         = 1 << 4;     // Seen bit for required `load=` field
const AI_MASK_CAP:           u32         = 1 << 5;     // Seen bit for required `cap=` field
const AI_MASK_READY:         u32         = 1 << 6;     // Seen bit for required `ready=` field
const AI_MASK_REQUIRED:      u32         = AI_MASK_PROTO
    | AI_MASK_ROLE
    | AI_MASK_LOAD
    | AI_MASK_CAP
    | AI_MASK_READY;

// Functional role advertised by an AI service node.
enum AiNodeRole {
    Unknown,
    Inference,
    BrowserRunner,
    ToolWorker,
    BlobStore,
}

// Bounded AI capability descriptor encoded inside `attrs::UserData`.
struct AiServiceAttrs {
    role:            AiNodeRole = AiNodeRole.Unknown,
    model_tags:      u8[..128]  = [],
    tool_tags:       u8[..128]  = [],
    active_load:     u16        = 0,
    max_concurrency: u16        = 0,
    ready:           bool       = false,
    proto_version:   u16        = AI_SERVICE_PROTO_V1,
}

// Cached peer capability entry with observed RTT and TTL metadata.
struct ServiceRecord {
    info:             EndpointInfo   = EndpointInfo { .. },
    attrs:            AiServiceAttrs = AiServiceAttrs { .. },
    observed_rtt_ms:  u32            = 0,
    has_observed_rtt: bool           = false,
    updated_at_ms:    u64            = 0,
    ttl_ms:           u64            = 0,
}

// Bounded in-memory AI service directory (`<= MAX_AI_SERVICES` peers).
struct ServiceDirectory {
    has_last_selected: bool               = false,
    last_selected_id:  ib::EndpointId     = ib::EndpointId { .. },
    entries:           ServiceRecord[>..] = [],
}

// Filter criteria for querying healthy AI service peers.
struct ServiceQuery {
    role:         AiNodeRole = AiNodeRole.Unknown,
    any_role:     bool       = false,
    model_tag:    u8[..128]  = [],
    tool_tag:     u8[..128]  = [],
    min_headroom: u16        = 1,
    max_rtt_ms:   u32        = 0,
}

// Ranked service peer candidate produced by directory queries and selection.
struct ServiceMatch {
    endpoint_id:      ib::EndpointId   = ib::EndpointId { .. },
    addr:             ib::EndpointAddr = ib::EndpointAddr { .. },
    attrs:            AiServiceAttrs   = AiServiceAttrs { .. },
    effective_rtt_ms: u32              = 0,
    observed_rtt_ms:  u32              = 0,
    has_observed_rtt: bool             = false,
    home_relay_match: bool             = false,
    load_bps:         u32              = 0,
    headroom:         u16              = 0,
}

// Sorted list of healthy matching AI service candidates (best first).
struct ServiceMatchList {
    matches: ServiceMatch[>..] = [],
}

// Returns current UTC epoch time in milliseconds (`0` if system clock is pre-epoch).
fn service_dir_now_ms() -> u64 {
    let ms = core::unix_milli(core::now());
    return if ms > 0 { ms as u64 } else { 0 };
}

// Formats an operational `AiNodeRole` into its canonical wire label.
fn format_ai_node_role(role: AiNodeRole) -> const u8[:], bool {
    if role == AiNodeRole.Inference { return "inference", true; }
    if role == AiNodeRole.BrowserRunner { return "browser-runner", true; }
    if role == AiNodeRole.ToolWorker { return "tool-worker", true; }
    if role == AiNodeRole.BlobStore { return "blob-store", true; }
    return "", false;
}

// Parses a canonical lowercase role name into `AiNodeRole`, failing closed on unknown tokens.
//
// Example:
//   parse_ai_node_role("inference") -> AiNodeRole.Inference, true
fn parse_ai_node_role(raw: const u8[:]) -> AiNodeRole, bool {
    if raw == "inference" { return AiNodeRole.Inference, true; }
    if raw == "browser-runner" { return AiNodeRole.BrowserRunner, true; }
    if raw == "tool-worker" { return AiNodeRole.ToolWorker, true; }
    if raw == "blob-store" { return AiNodeRole.BlobStore, true; }
    return AiNodeRole.Unknown, false;
}

// Parses an unsigned 16-bit decimal integer without leading signs or whitespace.
//
// Example:
//   parse_ai_u16("64") -> 64, true
fn parse_ai_u16(raw: const u8[:]) -> u16, bool {
    let val, ok = core::parse_u64_dec(raw);
    guard ok && val <= 65535 else { return 0, false; }
    return val as u16, true;
}

// Validates a single non-empty comma-delimited capability token.
fn is_valid_tag_token(tok: const u8[:]) -> bool {
    guard tok.len > 0 else { return false; }
    for b in tok {
        guard b >= 0x21 && b != 0x7f && b != ';' && b != '=' && b != ',' else { return false; }
    }
    return true;
}

// Validates an empty or comma-separated capability tag list (`<= 128` bytes, valid UTF-8).
fn validate_tag_list(tags: const u8[:]) -> bool {
    if tags.len == 0 { return true; }
    guard tags.len <= AI_TAGS_MAX_LEN && core::validate_utf8(tags) else { return false; }
    var tok = core::make_byte_tokenizer(tags, ',');
    while true {
        let part, ok = core::token_next(tok);
        if !ok { break; }
        guard is_valid_tag_token(part) else { return false; }
    }
    return true;
}

// Validates all invariants of `attrs` before encoding or accepting parsed attributes.
fn validate_ai_service_attrs(attrs: const AiServiceAttrs&) -> bool {
    guard attrs.proto_version == AI_SERVICE_PROTO_V1 else { return false; }
    guard attrs.role != AiNodeRole.Unknown else { return false; }
    guard validate_tag_list(attrs.model_tags[..]) else { return false; }
    return validate_tag_list(attrs.tool_tags[..]);
}

fn append_ai_kv_slice<B>(delim: const u8[:], key: const u8[:], val: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(delim) && out.try_append(key) else { return false; }
    guard out.try_push('=') && out.try_append(val) else { return false; }
    committed = true;
    return true;
}

fn append_ai_kv_u16<B>(key: const u8[:], val: u16, out: B&) -> bool {
    var dec: u8[..8] = [];
    core::format_u64_dec(val as u64, dec);
    return append_ai_kv_slice(";", key, dec[..], out);
}

fn append_ai_capability_fields<B>(attrs: const AiServiceAttrs&, buf: B&) -> bool {
    if attrs.model_tags.len > 0 {
        guard append_ai_kv_slice(";", "models", attrs.model_tags[..], buf) else { return false; }
    }
    if attrs.tool_tags.len > 0 {
        guard append_ai_kv_slice(";", "tools", attrs.tool_tags[..], buf) else { return false; }
    }
    guard append_ai_kv_u16("load", attrs.active_load, buf) else { return false; }
    guard append_ai_kv_u16("cap", attrs.max_concurrency, buf) else { return false; }
    let ready_s = if attrs.ready { "1" } else { "0" };
    return append_ai_kv_slice(";", "ready", ready_s, buf);
}

// Encodes `attrs` into `out` using the `iroh-ai=` TXT attribute key-value format.
// Fails closed and preserves `out` unchanged on validation failure or `> 245` byte overflow.
//
// Example:
//   encode_ai_service_user_data(attrs, ud) -> true
fn encode_ai_service_user_data(attrs: const AiServiceAttrs&, out: UserData&) -> bool {
    let saved = out;
    var committed = false;
    defer if !committed { out = saved; };
    guard validate_ai_service_attrs(attrs) else { return false; }
    let role_s, ok_role = format_ai_node_role(attrs.role);
    guard ok_role else { return false; }
    var buf: u8[..245] = [];
    guard buf.try_append(AI_ATTRS_PREFIX) else { return false; }
    guard append_ai_kv_u16_first("v", attrs.proto_version, buf) else { return false; }
    guard append_ai_kv_slice(";", "role", role_s, buf) else { return false; }
    guard append_ai_capability_fields(attrs, buf) else { return false; }
    guard parse_user_data(buf[..], out) else { return false; }
    committed = true;
    return true;
}

fn append_ai_kv_u16_first<B>(key: const u8[:], val: u16, out: B&) -> bool {
    var dec: u8[..8] = [];
    core::format_u64_dec(val as u64, dec);
    return append_ai_kv_slice("", key, dec[..], out);
}

fn claim_attr_bit(seen: u32&, bit: u32) -> bool {
    guard (seen & bit) == 0 else { return false; }
    seen = seen | bit;
    return true;
}

fn apply_ai_scalar_kv(
    key:   const u8[:],
    val:   const u8[:],
    attrs: AiServiceAttrs&,
    seen:  u32&,
) -> bool {
    if key == "v" {
        let ver, ok = parse_ai_u16(val);
        guard ok && ver == AI_SERVICE_PROTO_V1 && claim_attr_bit(seen, AI_MASK_PROTO) else {
            return false;
        }
        attrs.proto_version = ver;
        return true;
    }
    if key == "load" {
        let ld, ok = parse_ai_u16(val);
        guard ok && claim_attr_bit(seen, AI_MASK_LOAD) else { return false; }
        attrs.active_load = ld;
        return true;
    }
    if key == "cap" {
        let cap, ok = parse_ai_u16(val);
        guard ok && claim_attr_bit(seen, AI_MASK_CAP) else { return false; }
        attrs.max_concurrency = cap;
        return true;
    }
    return false;
}

fn apply_ai_attr_kv(
    key:   const u8[:],
    val:   const u8[:],
    attrs: AiServiceAttrs&,
    seen:  u32&,
) -> bool {
    if key == "v" || key == "load" || key == "cap" {
        return apply_ai_scalar_kv(key, val, attrs, seen);
    }
    if key == "role" {
        let role, ok = parse_ai_node_role(val);
        guard ok && claim_attr_bit(seen, AI_MASK_ROLE) else { return false; }
        attrs.role = role;
        return true;
    }
    if key == "models" {
        guard validate_tag_list(val) && claim_attr_bit(seen, AI_MASK_MODELS) else { return false; }
        return attrs.model_tags.try_set(val);
    }
    if key == "tools" {
        guard validate_tag_list(val) && claim_attr_bit(seen, AI_MASK_TOOLS) else { return false; }
        return attrs.tool_tags.try_set(val);
    }
    if key == "ready" {
        guard (val == "1" || val == "0") && claim_attr_bit(seen, AI_MASK_READY) else {
            return false;
        }
        attrs.ready = val == "1";
        return true;
    }
    return false;
}

// Parses and strictly validates `iroh-ai=` key-value metadata from `ud` into `out`.
// Rejects unknown/duplicate keys, missing required fields, bad versions, and tag overflows.
//
// Example:
//   parse_ai_service_user_data(ud, attrs) -> true
fn parse_ai_service_user_data(ud: const UserData&, out: AiServiceAttrs&) -> bool {
    let saved = out;
    var committed = false;
    defer if !committed { out = saved; };
    guard ud.bytes.len <= USER_DATA_MAX_LEN && core::validate_utf8(ud.bytes[..]) else {
        return false;
    }
    let body, ok_pfx = core::strip_prefix(ud.bytes[..], AI_ATTRS_PREFIX);
    guard ok_pfx && body.len > 0 else { return false; }
    var parsed = AiServiceAttrs { .. };
    var seen: u32 = 0;
    var tok = core::make_byte_tokenizer(body, ';');
    while true {
        let seg, ok_seg = core::token_next(tok);
        if !ok_seg { break; }
        let key, val, ok_eq = core::split_once_byte(seg, '=');
        guard ok_eq && apply_ai_attr_kv(key, val, parsed, seen) else { return false; }
    }
    guard (seen & AI_MASK_REQUIRED) == AI_MASK_REQUIRED else { return false; }
    guard validate_ai_service_attrs(parsed) else { return false; }
    out = parsed;
    committed = true;
    return true;
}

// Encodes `attrs` into `info.user_data`, keeping `info` unchanged on validation failure.
fn endpoint_info_set_ai_attrs(info: EndpointInfo&, attrs: const AiServiceAttrs&) -> bool {
    var ud = UserData { .. };
    guard encode_ai_service_user_data(attrs, ud) else { return false; }
    return endpoint_info_set_user_data(info, ud.bytes[..]);
}

// Extracts and validates `AiServiceAttrs` from `info.user_data` if present.
//
// Example:
//   endpoint_info_get_ai_attrs(info) -> AiServiceAttrs { .. }, true
fn endpoint_info_get_ai_attrs(info: const EndpointInfo&) -> AiServiceAttrs, bool {
    guard info.has_user_data else { return AiServiceAttrs { .. }, false; }
    var attrs = AiServiceAttrs { .. };
    guard parse_ai_service_user_data(info.user_data, attrs) else {
        return AiServiceAttrs { .. }, false;
    }
    return attrs, true;
}

// Returns remaining concurrency slots (`0` when unready or saturated).
fn ai_service_headroom(attrs: const AiServiceAttrs&) -> u16 {
    if !attrs.ready || attrs.active_load >= attrs.max_concurrency { return 0; }
    return attrs.max_concurrency - attrs.active_load;
}

// Returns load utilization in basis points (`0..10000`, `10000` when saturated).
fn ai_service_load_bps(attrs: const AiServiceAttrs&) -> u32 {
    if attrs.max_concurrency == 0 || attrs.active_load >= attrs.max_concurrency { return 10000; }
    return ((attrs.active_load as u64 * 10000) / attrs.max_concurrency) as u32;
}

fn tag_list_has_exact_token(tags: const u8[:], needle: const u8[:]) -> bool {
    guard tags.len > 0 && needle.len > 0 else { return false; }
    var tok = core::make_byte_tokenizer(tags, ',');
    while true {
        let part, ok = core::token_next(tok);
        if !ok { break; }
        if part == needle { return true; }
    }
    return false;
}

fn tag_list_matches_query(tags: const u8[:], req_tags: const u8[:]) -> bool {
    if req_tags.len == 0 { return true; }
    guard validate_tag_list(req_tags) else { return false; }
    var tok = core::make_byte_tokenizer(req_tags, ',');
    while true {
        let req_part, ok = core::token_next(tok);
        if !ok { break; }
        guard tag_list_has_exact_token(tags, req_part) else { return false; }
    }
    return true;
}

fn is_service_expired(rec: const ServiceRecord&, now_ms: u64) -> bool {
    if rec.ttl_ms == 0 { return true; }
    let expires_at = core::add_sat_u64(rec.updated_at_ms, rec.ttl_ms);
    return now_ms >= expires_at;
}

fn find_service_idx(dir: const ServiceDirectory&, id: const ib::EndpointId&) -> i64 {
    for i in dir.entries.len {
        if core::ct_eq_bytes(dir.entries[i].info.endpoint_id.bytes[..], id.bytes[..]) { return i; }
    }
    return -1;
}

// Evicts all TTL-expired entries at `now_ms`, returning the count evicted.
fn service_dir_evict_stale(dir: ServiceDirectory&, now_ms: u64) -> i64 {
    var write_idx: i64 = 0;
    var evicted:   i64 = 0;
    for i in dir.entries.len {
        if is_service_expired(dir.entries[i], now_ms) {
            evicted += 1;
        } else {
            if write_idx != i { dir.entries[write_idx] = dir.entries[i]; }
            write_idx += 1;
        }
    }
    for _ in evicted {
        dir.entries.pop();
    }
    if dir.has_last_selected && find_service_idx(dir, dir.last_selected_id) < 0 {
        dir.has_last_selected = false;
        dir.last_selected_id = ib::EndpointId { .. };
    }
    return evicted;
}

fn upsert_existing_service_entry(
    dir:              ServiceDirectory&,
    info:             const EndpointInfo&,
    attrs:            const AiServiceAttrs&,
    observed_rtt_ms:  u32,
    has_observed_rtt: bool,
    now_ms:           u64,
    ttl_ms:           u64,
) -> bool {
    for &entry in dir.entries {
        if core::ct_eq_bytes(entry.info.endpoint_id.bytes[..], info.endpoint_id.bytes[..]) {
            entry.info = info;
            entry.attrs = attrs;
            entry.updated_at_ms = now_ms;
            entry.ttl_ms = ttl_ms;
            if has_observed_rtt {
                entry.observed_rtt_ms = observed_rtt_ms;
                entry.has_observed_rtt = true;
            }
            return true;
        }
    }
    return false;
}

// Upserts a validated AI peer `EndpointInfo` into `dir` with TTL and optional RTT.
// Preserves any prior `observed_rtt_ms` on refresh when `has_observed_rtt` is false.
fn service_dir_upsert(
    dir:              ServiceDirectory&,
    info:             const EndpointInfo&,
    observed_rtt_ms:  u32,
    has_observed_rtt: bool,
    now_ms:           u64,
    ttl_ms:           u64,
) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(info.endpoint_id.bytes[..]);
    guard ok_id && ttl_ms > 0 else { return false; }
    let attrs, ok_attrs = endpoint_info_get_ai_attrs(info);
    guard ok_attrs else { return false; }
    if upsert_existing_service_entry(
        dir, info, attrs, observed_rtt_ms, has_observed_rtt, now_ms, ttl_ms,
    ) {
        return true;
    }
    if dir.entries.len >= MAX_AI_SERVICES { let _ = service_dir_evict_stale(dir, now_ms); }
    guard dir.entries.len < MAX_AI_SERVICES else { return false; }
    dir.entries.push(ServiceRecord {
        info:             info,
        attrs:            attrs,
        observed_rtt_ms:  if has_observed_rtt { observed_rtt_ms } else { 0 },
        has_observed_rtt: has_observed_rtt,
        updated_at_ms:    now_ms,
        ttl_ms:           ttl_ms,
    });
    return true;
}

// Upserts one peer from `MemoryLookup` by `EndpointId`, failing if missing or non-AI.
fn service_dir_upsert_from_memory(
    dir:    ServiceDirectory&,
    mem:    const MemoryLookup&,
    id:     const ib::EndpointId&,
    now_ms: u64,
    ttl_ms: u64,
) -> bool {
    let entry, ok = memory_lookup_resolve_entry(mem, id);
    guard ok else { return false; }
    return service_dir_upsert(dir, entry.info, 0, false, now_ms, ttl_ms);
}

// Syncs all peers with valid `iroh-ai=` attributes from `mem` into `dir`.
fn service_dir_sync_memory(
    dir:    ServiceDirectory&,
    mem:    const MemoryLookup&,
    now_ms: u64,
    ttl_ms: u64,
) -> i64 {
    guard ttl_ms > 0 else { return 0; }
    var synced: i64 = 0;
    for &entry in mem.entries {
        if service_dir_upsert(dir, entry.info, 0, false, now_ms, ttl_ms) { synced += 1; }
    }
    return synced;
}

// Verifies a signed Pkarr packet and upserts its AI service record into `dir`.
fn service_dir_upsert_pkarr(
    dir:              ServiceDirectory&,
    pkt:              const PkarrSignedPacket&,
    observed_rtt_ms:  u32,
    has_observed_rtt: bool,
    now_ms:           u64,
    ttl_ms:           u64,
) -> bool {
    var info = EndpointInfo { .. };
    guard pkarr_extract_endpoint_info(pkt, info) else { return false; }
    return service_dir_upsert(dir, info, observed_rtt_ms, has_observed_rtt, now_ms, ttl_ms);
}

// Updates the measured direct or relay RTT (`observed_rtt_ms`) for an indexed peer.
fn service_dir_record_rtt(
    dir:    ServiceDirectory&,
    id:     const ib::EndpointId&,
    rtt_ms: u32,
) -> bool {
    let idx = find_service_idx(dir, id);
    guard idx >= 0 && idx < dir.entries.len else { return false; }
    let entry .= dir.entries[idx];
    entry.observed_rtt_ms = rtt_ms;
    entry.has_observed_rtt = true;
    return true;
}

// Removes a peer from `dir` by `EndpointId`.
fn service_dir_remove(dir: ServiceDirectory&, id: const ib::EndpointId&) -> bool {
    let idx = find_service_idx(dir, id);
    let last = dir.entries.len - 1;
    guard idx >= 0 && idx <= last else { return false; }
    dir.entries[idx] = dir.entries[last];
    dir.entries.pop();
    if dir.has_last_selected && core::ct_eq_bytes(dir.last_selected_id.bytes[..], id.bytes[..]) {
        dir.has_last_selected = false;
        dir.last_selected_id = ib::EndpointId { .. };
    }
    return true;
}

fn info_has_relay(info: const EndpointInfo&, url: const ib::RelayUrl&) -> bool {
    for &rurl in info.relay_urls {
        if core::ct_eq_bytes(rurl.raw[..], url.raw[..]) { return true; }
    }
    return false;
}

fn resolve_preferred_relay(rep: const inr::NetReport&) -> ib::RelayUrl, bool {
    if rep.has_preferred_relay && rep.preferred_relay.raw.len > 0 {
        return rep.preferred_relay, true;
    }
    var best_idx: i64 = -1;
    for i in rep.relay_latencies.len {
        let ns = rep.relay_latencies[i].best_ns;
        if ns > 0 && (best_idx < 0 || ns < rep.relay_latencies[best_idx].best_ns) {
            best_idx = i;
        }
    }
    guard best_idx >= 0 else { return ib::RelayUrl { .. }, false; }
    return rep.relay_latencies[best_idx].relay_url, true;
}

fn best_known_relay_rtt_ms(rep: const inr::NetReport&, info: const EndpointInfo&) -> u32, bool {
    var best_ns: i64 = 0;
    for i in rep.relay_latencies.len {
        let entry_ns = rep.relay_latencies[i].best_ns;
        if entry_ns > 0 && info_has_relay(info, rep.relay_latencies[i].relay_url) {
            if best_ns == 0 || entry_ns < best_ns { best_ns = entry_ns; }
        }
    }
    guard best_ns > 0 else { return 0, false; }
    var ms = best_ns / 1000000;
    if ms < 1 { ms = 1; }
    if ms > 0xFFFFFFFF { ms = 0xFFFFFFFF; }
    return ms as u32, true;
}

fn compute_effective_rtt(rec: const ServiceRecord&, rep: const inr::NetReport&) -> u32, bool {
    let pref_relay, has_pref = resolve_preferred_relay(rep);
    let home_match = has_pref && info_has_relay(rec.info, pref_relay);
    var base_ms = AI_UNKNOWN_RTT_MS as u64;
    if rec.has_observed_rtt {
        base_ms = rec.observed_rtt_ms;
    } else {
        let relay_ms, has_relay = best_known_relay_rtt_ms(rep, rec.info);
        if has_relay { base_ms = relay_ms; }
    }
    var eff_ms = base_ms;
    if home_match {
        var bonus = base_ms / 4;
        if bonus == 0 && base_ms > 1 { bonus = 1; }
        eff_ms = core::sub_sat_u64(base_ms, bonus);
    }
    if eff_ms > 0xFFFFFFFF { eff_ms = 0xFFFFFFFF; }
    return eff_ms as u32, home_match;
}

fn compare_endpoint_ids(a: const ib::EndpointId&, b: const ib::EndpointId&) -> i64 {
    for i in 32 {
        if a.bytes[i] != b.bytes[i] { return if a.bytes[i] < b.bytes[i] { -1 } else { 1 }; }
    }
    return 0;
}

fn service_match_is_better(cand: const ServiceMatch&, best: const ServiceMatch&) -> bool {
    if cand.effective_rtt_ms != best.effective_rtt_ms {
        return cand.effective_rtt_ms < best.effective_rtt_ms;
    }
    if cand.load_bps != best.load_bps { return cand.load_bps < best.load_bps; }
    if cand.home_relay_match != best.home_relay_match { return cand.home_relay_match; }
    if cand.headroom != best.headroom { return cand.headroom > best.headroom; }
    return compare_endpoint_ids(cand.endpoint_id, best.endpoint_id) < 0;
}

fn insert_sorted_match(matches: ServiceMatch[>..]&, pos: i64) {
    guard pos > 0 && pos < matches.len else { return; }
    var j = pos;
    for _ in pos {
        if j <= 0 || j >= matches.len { break; }
        let prev = j - 1;
        if !service_match_is_better(matches[j], matches[prev]) { break; }
        let tmp = matches[prev];
        matches[prev] = matches[j];
        matches[j] = tmp;
        j = prev;
    }
}

fn sort_service_matches(matches: ServiceMatch[>..]&) {
    for i in matches.len {
        if i > 0 { insert_sorted_match(matches, i); }
    }
}

fn validate_service_query(query: const ServiceQuery&) -> bool {
    guard query.any_role || query.role != AiNodeRole.Unknown else { return false; }
    guard validate_tag_list(query.model_tag[..]) else { return false; }
    return validate_tag_list(query.tool_tag[..]);
}

fn build_matching_candidate(
    rec:    const ServiceRecord&,
    query:  const ServiceQuery&,
    rep:    const inr::NetReport&,
    now_ms: u64,
    out:    ServiceMatch&,
) -> bool {
    guard !is_service_expired(rec, now_ms) else { return false; }
    guard rec.attrs.role != AiNodeRole.Unknown && rec.attrs.ready else { return false; }
    if !query.any_role && query.role != AiNodeRole.Unknown && rec.attrs.role != query.role {
        return false;
    }
    let headroom = ai_service_headroom(rec.attrs);
    guard headroom >= query.min_headroom else { return false; }
    guard tag_list_matches_query(rec.attrs.model_tags[..], query.model_tag[..]) else {
        return false;
    }
    guard tag_list_matches_query(rec.attrs.tool_tags[..], query.tool_tag[..]) else { return false; }
    let eff_rtt, home_match = compute_effective_rtt(rec, rep);
    if query.max_rtt_ms > 0 && eff_rtt > query.max_rtt_ms { return false; }
    out = ServiceMatch {
        endpoint_id:      rec.info.endpoint_id,
        addr:             endpoint_info_to_addr(rec.info),
        attrs:            rec.attrs,
        effective_rtt_ms: eff_rtt,
        observed_rtt_ms:  rec.observed_rtt_ms,
        has_observed_rtt: rec.has_observed_rtt,
        home_relay_match: home_match,
        load_bps:         ai_service_load_bps(rec.attrs),
        headroom:         headroom,
    };
    return true;
}

// Queries healthy, non-expired AI service peers matching `query`, sorted deterministically
// by effective RTT (with NetReport home-relay bonus), load %, home relay, headroom, and ID.
fn service_dir_query(
    dir:    const ServiceDirectory&,
    query:  const ServiceQuery&,
    rep:    const inr::NetReport&,
    now_ms: u64,
    out:    ServiceMatchList&,
) -> bool {
    out.matches.clear();
    guard validate_service_query(query) else { return false; }
    var cand = ServiceMatch { .. };
    for &entry in dir.entries {
        if build_matching_candidate(entry, query, rep, now_ms, cand) {
            guard out.matches.len < MAX_AI_SERVICES else {
                out.matches.clear();
                return false;
            }
            out.matches.push(cand);
        }
    }
    sort_service_matches(out.matches);
    return true;
}

fn should_keep_hysteresis(cur: const ServiceMatch&, best: const ServiceMatch&, pct: i64) -> bool {
    let lat_ok = (best.effective_rtt_ms as u64) * 100
        >= cur.effective_rtt_ms * ((100 - pct) as u64);
    guard lat_ok else { return false; }
    if cur.load_bps <= best.load_bps { return true; }
    return (cur.load_bps - best.load_bps) <= ((pct as u32) * 100);
}

fn pick_hysteresis_match(
    matches: const ServiceMatch[>..]&,
    last_id: const ib::EndpointId&,
    pct:     i64,
) -> ServiceMatch {
    guard matches.len > 0 else { return ServiceMatch { .. }; }
    for i in matches.len {
        if i == 0 { continue; }
        let m = matches[i];
        if !core::ct_eq_bytes(m.endpoint_id.bytes[..], last_id.bytes[..]) { continue; }
        if should_keep_hysteresis(m, matches[0], pct) { return m; }
        return matches[0];
    }
    return matches[0];
}

// Selects the single best healthy AI peer matching `query` with optional hysteresis (`0..99`%).
fn service_dir_select(
    dir:            ServiceDirectory&,
    query:          const ServiceQuery&,
    rep:            const inr::NetReport&,
    now_ms:         u64,
    hysteresis_pct: i64 = 0,
) -> ServiceMatch, bool {
    var eff_query = query;
    if eff_query.min_headroom == 0 { eff_query.min_headroom = 1; }
    var list = ServiceMatchList { .. };
    guard service_dir_query(dir, eff_query, rep, now_ms, list) else {
        return ServiceMatch { .. }, false;
    }
    guard list.matches.len > 0 else { return ServiceMatch { .. }, false; }
    var chosen = list.matches[0];
    let pct = core::clamp_i64(hysteresis_pct, 0, AI_HYSTERESIS_PCT_MAX);
    if pct > 0 && dir.has_last_selected {
        chosen = pick_hysteresis_match(list.matches, dir.last_selected_id, pct);
    }
    dir.last_selected_id = chosen.endpoint_id;
    dir.has_last_selected = true;
    return chosen, true;
}
