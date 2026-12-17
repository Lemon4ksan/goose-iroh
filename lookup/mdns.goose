// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 6762 / DNS-SD `_iroh._udp.local.` mDNS wire codecs, non-blocking UDP discovery,
// bounded peer cache, and `PkarrAutoPublisher` backoff/jitter state machine.
namespace iroh_lookup;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import .attrs;
import .pkarr;
import .service_dir;

namespace core = wing_core;
namespace dns = wing_dns;
namespace ib = iroh_base;
namespace net = wing_net;
namespace rfc = wing_rfc;

// RFC 6762 §5.1 / RFC 6763: mDNS multicast addresses, port, and `_iroh._udp.local.` service type.
const MDNS_SERVICE_TYPE:      const u8[:] = "_iroh._udp.local";
const MDNS_LOCAL_DOMAIN:      const u8[:] = "local";
const MDNS_MCAST_IPV4:        const u8[:] = "224.0.0.251";
const MDNS_MCAST_IPV6:        const u8[:] = "ff02::fb";
const MDNS_PORT:              u16         = 5353;
const MDNS_HEADER_ID:         u16         = 0;            // RFC 6762 §18.1
const MDNS_FLAG_QUERY:        u16         = 0x0000;       // RFC 6762 §18.2 (QR=0, RD=0)
const MDNS_FLAG_RESPONSE:     u16         = 0x8400;       // RFC 6762 §18.2/§18.4 (QR=1, AA=1)
const MDNS_CLASS_IN:          u16         = 1;            // RFC 1035 §3.2.4
const MDNS_CLASS_QU_BIT:      u16         = 0x8000;       // RFC 6762 §5.4 Unicast-response bit
const MDNS_CLASS_CACHE_FLUSH: u16         = 0x8001;       // RFC 6762 §10.2 Cache-flush bit + IN
const MDNS_QTYPE_PTR:         u16         = 12;           // RFC 1035 §3.2.2
const MDNS_QTYPE_SRV:         u16         = 33;           // RFC 2782
const MDNS_QTYPE_ANY:         u16         = 255;          // RFC 1035 §3.2.3
const MDNS_DEFAULT_TTL_SEC:   u32         = 120;          // RFC 6762 §10
const MDNS_MAX_WIRE_BYTES:    i64         = 1500;         // RFC 6762 §17 LAN MTU ingress bound
const MDNS_MAX_PACKET_RRS:    u32         = 64;           // Amplification cap on total RRs
const MDNS_MAX_CACHED_PEERS:  i64         = 64;           // Bounded peer cache capacity
const MDNS_MAX_POLL_BATCH:    i64         = 16;           // Max datagrams drained per poll
const MDNS_NS_PER_SEC:        i64         = 1000000000;   // Nanoseconds per second

// `iroh` Pkarr auto-publisher timing and retry defaults.
const PKARR_DEFAULT_TTL_SEC:       u32 = 30;
const PKARR_DEFAULT_REPUBLISH_NS:  i64 = 3600000000000; // 1h periodic republish interval
const PKARR_DEFAULT_RETRY_BASE_NS: i64 = 1000000000;    // 1s initial backoff
const PKARR_DEFAULT_RETRY_MAX_NS:  i64 = 60000000000;   // 60s exponential backoff ceiling
const PKARR_DEFAULT_MAX_RETRIES:   u32 = 8;             // Bounded consecutive retry limit
const PKARR_DEFAULT_JITTER_PCT:    u64 = 25;            // 0..25% CSPRNG backoff jitter

enum MdnsEventKind {
    Discovered,
    Updated,
    Expired,
}

struct MdnsAnnouncement {
    endpoint_id:  ib::EndpointId    = ib::EndpointId { .. },
    quic_port:    u16               = 0,
    addrs:        core::IpAddr[..8] = [],
    relay_url:    u8[..256]         = [],
    has_ai_attrs: bool              = false,
    ai_attrs:     AiServiceAttrs    = AiServiceAttrs { .. },
    ttl_sec:      u32               = MDNS_DEFAULT_TTL_SEC,
}

struct MdnsParsedPacket {
    is_response:             bool             = false,
    has_iroh_ptr_query:      bool             = false,
    unicast_reply_requested: bool             = false,
    has_announcement:        bool             = false,
    announcement:            MdnsAnnouncement = MdnsAnnouncement { .. },
}

struct MdnsPeerRecord {
    endpoint_id:   ib::EndpointId = ib::EndpointId { .. },
    quic_port:     u16            = 0,
    info:          EndpointInfo   = EndpointInfo { .. },
    has_ai_attrs:  bool           = false,
    ai_attrs:      AiServiceAttrs = AiServiceAttrs { .. },
    ttl_sec:       u32            = MDNS_DEFAULT_TTL_SEC,
    expires_at_ns: i64            = 0,
    last_seen_ns:  i64            = 0,
}

struct MdnsDiscoveryEvent {
    kind:        MdnsEventKind  = MdnsEventKind.Discovered,
    endpoint_id: ib::EndpointId = ib::EndpointId { .. },
    quic_port:   u16            = 0,
}

struct MdnsConfig {
    local_id:     ib::EndpointId    = ib::EndpointId { .. },
    quic_port:    u16               = 0,
    advertise:    bool              = true,
    local_addrs:  core::IpAddr[..8] = [],
    relay_url:    u8[..256]         = [],
    has_ai_attrs: bool              = false,
    ai_attrs:     AiServiceAttrs    = AiServiceAttrs { .. },
    bind_ip:      u8[..64]          = "127.0.0.1",
    bind_port:    u16               = 0,
    target_ip:    u8[..64]          = "127.0.0.1",
    target_port:  u16               = MDNS_PORT,
    ttl_sec:      u32               = MDNS_DEFAULT_TTL_SEC,
}

struct MdnsDiscovery {
    cfg:             MdnsConfig           = MdnsConfig { .. },
    sock_fd:         i64                  = -1,
    bound_port:      u16                  = 0,
    peers:           MdnsPeerRecord[..64] = [],
    announces_sent:  u64                  = 0,
    probes_sent:     u64                  = 0,
    packets_recv:    u64                  = 0,
    invalid_packets: u64                  = 0,
    open:            bool                 = false,
}

// Builds `<z32>._iroh._udp.local` DNS-SD service instance name into `out`.
fn build_mdns_instance_name<B>(id: const ib::EndpointId&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard ib::format_z32(id, out) && out.try_push('.') else { return false; }
    guard out.try_append(MDNS_SERVICE_TYPE) else { return false; }
    committed = true;
    return true;
}

fn build_mdns_host_name<B>(id: const ib::EndpointId&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard ib::format_z32(id, out) && out.try_push('.') else { return false; }
    guard out.try_append(MDNS_LOCAL_DOMAIN) else { return false; }
    committed = true;
    return true;
}

fn is_mdns_service_name(name: const u8[:]) -> bool {
    let clean = strip_trailing_dot_slice(name);
    return core::eq_ascii_fold(clean, MDNS_SERVICE_TYPE);
}

// Parses an `EndpointId` from `<z32>._iroh._udp.local[.]`.
//
// Example:
//   parse_mdns_instance_name("<52-z32>._iroh._udp.local.") -> EndpointId, true
fn parse_mdns_instance_name(name: const u8[:]) -> ib::EndpointId, bool {
    let clean = strip_trailing_dot_slice(name);
    let first, rest, ok_dot = core::split_once_byte(clean, '.');
    guard ok_dot && core::eq_ascii_fold(rest, MDNS_SERVICE_TYPE) else {
        return ib::EndpointId { .. }, false;
    }
    return ib::parse_z32(first);
}

// Encodes an RFC 6762 mDNS PTR query packet for `_iroh._udp.local.` into `out`.
fn build_mdns_probe_packet<B>(unicast_reply: bool, out: B&) -> bool {
    var b = core::builder_init();
    core::put_u16(b, MDNS_HEADER_ID);
    core::put_u16(b, MDNS_FLAG_QUERY);
    core::put_u16(b, 1);
    core::put_u16(b, 0);
    core::put_u16(b, 0);
    core::put_u16(b, 0);
    guard encode_iroh_dns_name(MDNS_SERVICE_TYPE, b.buf) else { return false; }
    core::put_u16(b, MDNS_QTYPE_PTR);
    let qclass = if unicast_reply { MDNS_CLASS_IN | MDNS_CLASS_QU_BIT } else { MDNS_CLASS_IN };
    core::put_u16(b, qclass);
    guard b.buf.len <= MDNS_MAX_WIRE_BYTES else { return false; }
    return out.try_append(b.buf[..]);
}

fn put_mdns_rr_meta(
    b:     core::ByteBuilder&,
    owner: const u8[:],
    rtype: u16,
    rcls:  u16,
    ttl:   u32,
) -> bool {
    guard encode_iroh_dns_name(owner, b.buf) else { return false; }
    core::put_u16(b, rtype);
    core::put_u16(b, rcls);
    core::put_u32(b, ttl);
    return true;
}

fn append_mdns_ptr_rr(
    b:         core::ByteBuilder&,
    inst_name: const u8[:],
    ttl_sec:   u32,
) -> bool {
    guard put_mdns_rr_meta(b, MDNS_SERVICE_TYPE, MDNS_QTYPE_PTR, MDNS_CLASS_IN, ttl_sec) else {
        return false;
    }
    guard core::start_u16_prefix(b) else { return false; }
    guard encode_iroh_dns_name(inst_name, b.buf) else { return false; }
    return core::finish_u16_prefix(b);
}

fn append_mdns_srv_rr(
    b:         core::ByteBuilder&,
    inst_name: const u8[:],
    host_name: const u8[:],
    quic_port: u16,
    ttl_sec:   u32,
) -> bool {
    guard put_mdns_rr_meta(
        b,
        inst_name,
        MDNS_QTYPE_SRV,
        MDNS_CLASS_CACHE_FLUSH,
        ttl_sec,
    ) else { return false; }
    guard core::start_u16_prefix(b) else { return false; }
    core::put_u16(b, 0);
    core::put_u16(b, 0);
    core::put_u16(b, quic_port);
    guard dns::encode_name(host_name, b.buf) else { return false; }
    return core::finish_u16_prefix(b);
}

fn append_mdns_txt_kv(b: core::ByteBuilder&, key: const u8[:], val: const u8[:]) -> bool {
    let total = key.len + 1 + val.len;
    guard total >= 1 && total <= 255 else { return false; }
    guard core::start_u8_prefix(b) else { return false; }
    core::put_bytes(b, key);
    core::put_u8(b, '=');
    core::put_bytes(b, val);
    return core::finish_u8_prefix(b);
}

fn append_mdns_txt_rr(
    b:         core::ByteBuilder&,
    inst_name: const u8[:],
    ann:       const MdnsAnnouncement&,
) -> bool {
    guard put_mdns_rr_meta(
        b,
        inst_name,
        DNS_QTYPE_TXT,
        MDNS_CLASS_CACHE_FLUSH,
        ann.ttl_sec,
    ) else { return false; }
    guard core::start_u16_prefix(b) else { return false; }

    var z32_buf: u8[..64] = [];
    guard ib::format_z32(ann.endpoint_id, z32_buf) else { return false; }
    guard append_mdns_txt_kv(b, "id", z32_buf[..]) else { return false; }

    if ann.quic_port != 0 {
        var p_buf: u8[..8] = [];
        core::format_u64_dec(ann.quic_port, p_buf);
        guard append_mdns_txt_kv(b, "port", p_buf[..]) else { return false; }
    }

    if ann.relay_url.len > 0 {
        var r = ib::RelayUrl { .. };
        guard ib::parse_relay_url(ann.relay_url[..], r) else { return false; }
        guard append_mdns_txt_kv(b, "relay", r.raw[..]) else { return false; }
    }
    if ann.has_ai_attrs {
        var ud = UserData { .. };
        guard encode_ai_service_user_data(ann.ai_attrs, ud) else { return false; }
        guard append_mdns_txt_kv(b, "user-data", ud.bytes[..]) else { return false; }
    }
    return core::finish_u16_prefix(b);
}

fn append_mdns_addr_rr(
    b:         core::ByteBuilder&,
    host_name: const u8[:],
    ip:        const core::IpAddr&,
    ttl_sec:   u32,
) -> bool {
    guard ip.family == core::IpFamily.V4 || ip.family == core::IpFamily.V6 else { return false; }
    guard dns::encode_name(host_name, b.buf) else { return false; }
    let is_v4 = ip.family == core::IpFamily.V4;
    core::put_u16(b, if is_v4 { rfc::DNS_QTYPE_A } else { rfc::DNS_QTYPE_AAAA });
    core::put_u16(b, MDNS_CLASS_CACHE_FLUSH);
    core::put_u32(b, ttl_sec);
    let alen: i64 = if is_v4 { 4 } else { 16 };
    core::put_u16(b, alen as u16);
    core::put_bytes(b, ip.bytes[..alen]);
    return true;
}

// Encodes an RFC 6762/6763 `_iroh._udp.local.` DNS-SD announcement into `out`.
fn build_mdns_announce_packet<B>(ann: const MdnsAnnouncement&, out: B&) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(ann.endpoint_id.bytes[..]);
    guard ok_id else { return false; }
    guard ann.ttl_sec == 0 || ann.quic_port != 0 else { return false; }

    var inst_name: u8[..128] = [];
    var host_name: u8[..128] = [];
    guard build_mdns_instance_name(ann.endpoint_id, inst_name) &&
        build_mdns_host_name(ann.endpoint_id, host_name) else {
        return false;
    }

    var b = core::builder_init();
    core::put_u16(b, MDNS_HEADER_ID);
    core::put_u16(b, MDNS_FLAG_RESPONSE);
    core::put_u16(b, 0);
    core::put_u16(b, 1);
    core::put_u16(b, 0);
    core::put_u16(b, (2 + ann.addrs.len) as u16);

    guard append_mdns_ptr_rr(b, inst_name[..], ann.ttl_sec) else { return false; }
    guard append_mdns_srv_rr(b, inst_name[..], host_name[..], ann.quic_port, ann.ttl_sec) else {
        return false;
    }
    guard append_mdns_txt_rr(b, inst_name[..], ann) else { return false; }
    for &ip in ann.addrs {
        guard append_mdns_addr_rr(b, host_name[..], ip, ann.ttl_sec) else { return false; }
    }
    guard b.buf.len <= MDNS_MAX_WIRE_BYTES else { return false; }
    return out.try_append(b.buf[..]);
}

struct MdnsPendingAddr {
    owner: u8[..256]    = [],
    ip:    core::IpAddr = core::IpAddr { .. },
}

struct MdnsParseState {
    has_id:         bool                 = false,
    has_port:       bool                 = false,
    has_ttl:        bool                 = false,
    has_partial_ai: bool                 = false,
    partial_ai:     AiServiceAttrs       = AiServiceAttrs { .. },
    target_host:    u8[..256]            = [],
    pending_addrs:  MdnsPendingAddr[..8] = [],
}

fn bind_mdns_id(state: MdnsParseState&, ann: MdnsAnnouncement&, id: const ib::EndpointId&) -> bool {
    if !state.has_id {
        ann.endpoint_id = id;
        state.has_id = true;
        return true;
    }
    return core::ct_eq_bytes(ann.endpoint_id.bytes[..], id.bytes[..]);
}

fn bind_mdns_ttl(state: MdnsParseState&, ann: MdnsAnnouncement&, ttl: u32) {
    if !state.has_ttl || ttl < ann.ttl_sec {
        ann.ttl_sec = ttl;
        state.has_ttl = true;
    }
}

// Parses `load` (`"<active>"` or `"<active>/<cap>"`) into `ai`.
//
// Example:
//   parse_mdns_load_kv("2/8", ai) -> true
fn parse_mdns_load_kv(val: const u8[:], ai: AiServiceAttrs&) -> bool {
    let cur_s, cap_s, has_slash = core::split_once_byte(val, '/');
    if has_slash {
        let ld, ok_l = parse_ai_u16(cur_s);
        let cp, ok_c = parse_ai_u16(cap_s);
        guard ok_l && ok_c else { return false; }
        ai.active_load = ld;
        ai.max_concurrency = cp;
        return true;
    }
    let ld, ok = parse_ai_u16(val);
    guard ok else { return false; }
    ai.active_load = ld;
    return true;
}

fn apply_mdns_user_data_ai(val: const u8[:], ann: MdnsAnnouncement&) -> bool {
    var ud = UserData { .. };
    var parsed_ai = AiServiceAttrs { .. };
    guard parse_user_data(val, ud) && parse_ai_service_user_data(ud, parsed_ai) else {
        return false;
    }
    ann.ai_attrs = parsed_ai;
    ann.has_ai_attrs = true;
    return true;
}

fn apply_mdns_ai_scalar_kv(key: const u8[:], val: const u8[:], state: MdnsParseState&) -> bool {
    if key == "load" {
        guard parse_mdns_load_kv(val, state.partial_ai) else { return false; }
        state.has_partial_ai = true;
        return true;
    }
    if key == "cap" {
        let cp, ok_c = parse_ai_u16(val);
        guard ok_c else { return false; }
        state.partial_ai.max_concurrency = cp;
        state.has_partial_ai = true;
        return true;
    }
    if key == "ready" {
        guard val == "1" || val == "0" else { return false; }
        state.partial_ai.ready = val == "1";
        state.has_partial_ai = true;
    }
    return true;
}

fn apply_mdns_ai_txt_kv(
    key:   const u8[:],
    val:   const u8[:],
    state: MdnsParseState&,
    ann:   MdnsAnnouncement&,
) -> bool {
    if (key == "user-data" || key == "iroh-ai") && core::starts_with(val, AI_ATTRS_PREFIX) {
        return apply_mdns_user_data_ai(val, ann);
    }
    if key == "role" {
        let r, ok_r = parse_ai_node_role(val);
        guard ok_r else { return false; }
        state.partial_ai.role = r;
        state.has_partial_ai = true;
        return true;
    }
    if key == "caps" {
        guard validate_tag_list(val) && state.partial_ai.model_tags.try_set(val) else {
            return false;
        }
        state.has_partial_ai = true;
        return true;
    }
    return apply_mdns_ai_scalar_kv(key, val, state);
}

// Parses one DNS-SD TXT entry (`id=`, `port=`, `relay=`, `user-data=`, `role=`, `caps=`, `load=`).
//
// Example:
//   parse_mdns_txt_entry("port=4433", state, ann) -> true
fn parse_mdns_txt_entry(
    entry: const u8[:],
    state: MdnsParseState&,
    ann:   MdnsAnnouncement&,
) -> bool {
    let key, val, has_eq = core::split_once_byte(entry, '=');
    if !has_eq { return entry.len > 0; }
    if key == "id" {
        let id, ok_id = ib::parse_z32(val);
        return ok_id && bind_mdns_id(state, ann, id);
    }
    if key == "port" {
        if val == "0" && state.has_ttl && ann.ttl_sec == 0 {
            return !state.has_port || ann.quic_port == 0;
        }
        let port, ok_p = parse_port_slice(val);
        guard ok_p else { return false; }
        if state.has_port { return ann.quic_port == port; }
        ann.quic_port = port;
        state.has_port = true;
        return true;
    }
    if key == "relay" {
        var r = ib::RelayUrl { .. };
        return ib::parse_relay_url(val, r) && ann.relay_url.try_set(r.raw[..]);
    }
    return apply_mdns_ai_txt_kv(key, val, state, ann);
}

// Advances `pos` across one length-prefixed TXT string chunk inside `sub`.
//
// Example:
//   step_mdns_txt_chunk(txt_bytes, pos, state, ann) -> true
fn step_mdns_txt_chunk(
    sub:   const u8[:],
    pos:   i64&,
    state: MdnsParseState&,
    ann:   MdnsAnnouncement&,
) -> bool {
    let saved_pos = pos;
    var committed = false;
    defer if !committed { pos = saved_pos; };
    let p = saved_pos;
    guard p >= 0 && p < sub.len else { return false; }
    let tail = sub[p..];
    let clen = tail[0] as i64;
    let rest = tail[1..];
    guard clen <= rest.len else { return false; }
    let chunk = rest[..clen];
    pos = p + 1 + clen;
    if clen == 0 {
        committed = true;
        return true;
    }
    guard parse_mdns_txt_entry(chunk, state, ann) else { return false; }
    committed = true;
    return true;
}

// Decodes DNS-SD TXT character strings up to `rdata_end`, updating `idx`.
//
// Example:
//   decode_mdns_txt_rdata(wire, idx, end_off, state, ann) -> true
fn decode_mdns_txt_rdata(
    raw:       const u8[:],
    idx:       i64&,
    rdata_end: i64,
    state:     MdnsParseState&,
    ann:       MdnsAnnouncement&,
) -> bool {
    let s_idx = idx;
    var committed = false;
    defer if !committed { idx = s_idx; };
    guard s_idx >= 0 && rdata_end >= s_idx && rdata_end <= raw.len else { return false; }
    let sub = raw[s_idx..rdata_end];
    var pos: i64 = 0;
    for _ in sub.len {
        if pos >= sub.len { break; }
        guard step_mdns_txt_chunk(sub, pos, state, ann) else { return false; }
    }
    idx = rdata_end;
    committed = true;
    return true;
}

// Parses one DNS question entry at `idx`, advancing `idx` by QNAME + 4 bytes.
//
// Example:
//   step_mdns_question(wire, idx, out) -> true
fn step_mdns_question(raw: const u8[:], idx: i64&, out: MdnsParsedPacket&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    var qname: u8[..256] = [];
    guard dns::decode_name(raw, idx, qname) else { return false; }
    let q_off = idx;
    guard q_off >= 0 && raw.len >= 4 && q_off <= raw.len - 4 else { return false; }
    let qtype = core::read_be_u16(raw, q_off);
    let qclass_raw = core::read_be_u16(raw, q_off + 2);
    let base_cls = qclass_raw & 0x7FFF;
    guard base_cls == MDNS_CLASS_IN || base_cls == MDNS_QTYPE_ANY else { return false; }
    idx = q_off + 4;
    if is_mdns_service_name(qname[..]) && (qtype == MDNS_QTYPE_PTR || qtype == MDNS_QTYPE_ANY) {
        out.has_iroh_ptr_query = true;
        if (qclass_raw & MDNS_CLASS_QU_BIT) != 0 { out.unicast_reply_requested = true; }
    }
    committed = true;
    return true;
}

// Parses an mDNS PTR record RDATA at `idx`, updating `ann.endpoint_id` and TTL.
//
// Example:
//   step_mdns_ptr_rr(wire, "_iroh._udp.local", idx, end_off, 120, state, ann) -> true
fn step_mdns_ptr_rr(
    raw:       const u8[:],
    rr_owner:  const u8[:],
    idx:       i64&,
    rdata_end: i64,
    ttl:       u32,
    state:     MdnsParseState&,
    ann:       MdnsAnnouncement&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    var target: u8[..256] = [];
    guard dns::decode_name(raw, idx, target) && idx == rdata_end else { return false; }
    if !is_mdns_service_name(rr_owner) {
        committed = true;
        return true;
    }
    let id, ok_id = parse_mdns_instance_name(target[..]);
    guard ok_id && bind_mdns_id(state, ann, id) else { return false; }
    bind_mdns_ttl(state, ann, ttl);
    committed = true;
    return true;
}

// Parses an mDNS SRV record RDATA (`prio/weight/port/target`) at `idx`.
//
// Example:
//   step_mdns_srv_rr(wire, "<z32>._iroh._udp.local", idx, end_off, 120, state, ann) -> true
fn step_mdns_srv_rr(
    raw:       const u8[:],
    rr_owner:  const u8[:],
    idx:       i64&,
    rdata_end: i64,
    ttl:       u32,
    state:     MdnsParseState&,
    ann:       MdnsAnnouncement&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    let s_off = saved_idx;
    guard s_off >= 0 && rdata_end <= raw.len && rdata_end - s_off >= 6 else { return false; }
    let port = core::read_be_u16(raw, s_off + 4);
    idx = s_off + 6;
    var host: u8[..256] = [];
    guard dns::decode_name(raw, idx, host) && idx == rdata_end else { return false; }
    let owner_id, ok_own = parse_mdns_instance_name(rr_owner);
    if !ok_own {
        committed = true;
        return true;
    }
    guard bind_mdns_id(state, ann, owner_id) else { return false; }
    guard ttl == 0 || port != 0 else { return false; }
    if state.has_port && ann.quic_port != port { return false; }
    ann.quic_port = port;
    state.has_port = port != 0;
    bind_mdns_ttl(state, ann, ttl);
    guard state.target_host.try_set(strip_trailing_dot_slice(host[..])) else { return false; }
    committed = true;
    return true;
}

// Example:
//   let ip, ok = parse_mdns_ip_addr(raw[0..4], true);
fn parse_mdns_ip_addr(addr_bytes: const u8[:], is_v4: bool) -> core::IpAddr, bool {
    let want_len: i64 = if is_v4 { 4 } else { 16 };
    guard addr_bytes.len == want_len else { return core::IpAddr { .. }, false; }
    let fam = if is_v4 { core::IpFamily.V4 } else { core::IpFamily.V6 };
    var ip = core::IpAddr { family: fam, .. };
    for j in want_len { ip.bytes[j] = addr_bytes[j]; }
    return ip, true;
}

// Example:
//   let ok = step_mdns_addr_rr(pkt, owner, 1, idx, rdata_end, state, ann);
fn step_mdns_addr_rr(
    raw:       const u8[:],
    rr_owner:  const u8[:],
    rtype:     u16,
    idx:       i64&,
    rdata_end: i64,
    state:     MdnsParseState&,
    ann:       MdnsAnnouncement&,
) -> bool {
    let is_v4 = rtype == rfc::DNS_QTYPE_A;
    let want_len: i64 = if is_v4 { 4 } else { 16 };
    let a_off = idx;
    guard a_off >= 0 && a_off <= rdata_end && rdata_end <= raw.len &&
        rdata_end - a_off == want_len else {
        return false;
    }
    let ip, ok_ip = parse_mdns_ip_addr(raw[a_off..rdata_end], is_v4);
    guard ok_ip else { return false; }
    let clean_owner = strip_trailing_dot_slice(rr_owner);
    if state.target_host.len > 0 {
        if core::eq_ascii_fold(clean_owner, state.target_host[..]) {
            let _ = ann.addrs.try_push(ip);
        }
    } else if state.pending_addrs.len < 8 {
        var pend = MdnsPendingAddr { ip: ip, .. };
        if pend.owner.try_set(clean_owner) {
            let _ = state.pending_addrs.try_push(pend);
        }
    }
    idx = rdata_end;
    return true;
}

// Parses an mDNS TXT record RDATA at `idx` when owner matches `_iroh._udp.local`.
//
// Example:
//   step_mdns_txt_rr(wire, "<z32>._iroh._udp.local", idx, end_off, 120, state, ann) -> true
fn step_mdns_txt_rr(
    raw:       const u8[:],
    rr_owner:  const u8[:],
    idx:       i64&,
    rdata_end: i64,
    ttl:       u32,
    state:     MdnsParseState&,
    ann:       MdnsAnnouncement&,
) -> bool {
    let owner_id, ok_own = parse_mdns_instance_name(rr_owner);
    guard ok_own else {
        idx = rdata_end;
        return true;
    }
    guard bind_mdns_id(state, ann, owner_id) else { return false; }
    bind_mdns_ttl(state, ann, ttl);
    return decode_mdns_txt_rdata(raw, idx, rdata_end, state, ann);
}

fn dispatch_mdns_rr_rdata(
    raw:       const u8[:],
    rr_owner:  const u8[:],
    rtype:     u16,
    idx:       i64&,
    rdata_end: i64,
    ttl:       u32,
    state:     MdnsParseState&,
    ann:       MdnsAnnouncement&,
) -> bool {
    if rtype == MDNS_QTYPE_PTR {
        return step_mdns_ptr_rr(raw, rr_owner, idx, rdata_end, ttl, state, ann);
    }
    if rtype == MDNS_QTYPE_SRV {
        return step_mdns_srv_rr(raw, rr_owner, idx, rdata_end, ttl, state, ann);
    }
    if rtype == DNS_QTYPE_TXT {
        return step_mdns_txt_rr(raw, rr_owner, idx, rdata_end, ttl, state, ann);
    }
    if rtype == rfc::DNS_QTYPE_A || rtype == rfc::DNS_QTYPE_AAAA {
        return step_mdns_addr_rr(raw, rr_owner, rtype, idx, rdata_end, state, ann);
    }
    idx = rdata_end;
    return true;
}

// Reads the 10-byte DNS RR fixed header (`type, class, ttl, rdlen`) at `idx` and bounds RDATA.
//
// Example:
//   parse_mdns_rr_header(wire, idx, rtype, rcls_raw, ttl, rdata_end) -> true
fn parse_mdns_rr_header(
    raw:       const u8[:],
    idx:       i64&,
    rtype:     u16&,
    rcls_raw:  u16&,
    ttl:       u32&,
    rdata_end: i64&,
) -> bool {
    let h_off = idx;
    guard h_off >= 0 && h_off <= raw.len - 10 else { return false; }
    rtype = core::read_be_u16(raw, h_off);
    rcls_raw = core::read_be_u16(raw, h_off + 2);
    ttl = core::read_be_u32(raw, h_off + 4);
    let rdlen = core::read_be_u16(raw, h_off + 8) as i64;
    let body_off = h_off + 10;
    guard rdlen <= raw.len - body_off else { return false; }
    idx = body_off;
    rdata_end = body_off + rdlen;
    return true;
}

// Parses one DNS RR starting at `idx`, advancing `idx` past RDATA.
//
// Example:
//   step_mdns_rr(wire, idx, false, rr_owner, state, out.announcement) -> true
fn step_mdns_rr(
    raw:          const u8[:],
    idx:          i64&,
    is_authority: bool,
    rr_owner:     u8[..256]&,
    state:        MdnsParseState&,
    ann:          MdnsAnnouncement&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    rr_owner.clear();
    guard dns::decode_name(raw, idx, rr_owner) else { return false; }
    var rtype:     u16 = 0;
    var rcls_raw:  u16 = 0;
    var ttl:       u32 = 0;
    var rdata_end: i64 = 0;
    guard parse_mdns_rr_header(raw, idx, rtype, rcls_raw, ttl, rdata_end) else { return false; }
    let rclass = rcls_raw & 0x7FFF;
    if is_authority || rclass != MDNS_CLASS_IN {
        idx = rdata_end;
        committed = true;
        return true;
    }
    guard dispatch_mdns_rr_rdata(raw, rr_owner[..], rtype, idx, rdata_end, ttl, state, ann) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses `count` RRs in one DNS section starting at `idx`.
//
// Example:
//   parse_mdns_rr_section(wire, idx, ancount, false, rr_owner, state, ann) -> true
fn parse_mdns_rr_section(
    raw:          const u8[:],
    idx:          i64&,
    count:        u16,
    is_authority: bool,
    rr_owner:     u8[..256]&,
    state:        MdnsParseState&,
    ann:          MdnsAnnouncement&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    for _ in (count as i64) {
        guard step_mdns_rr(raw, idx, is_authority, rr_owner, state, ann) else { return false; }
    }
    committed = true;
    return true;
}

fn commit_pending_mdns_addrs(state: const MdnsParseState&, ann: MdnsAnnouncement&) {
    guard state.pending_addrs.len > 0 else { return; }
    var expected_host: u8[..256] = [];
    if state.target_host.len > 0 {
        let _ = expected_host.try_set(state.target_host[..]);
    } else {
        var z32_buf: u8[..52] = [];
        guard ib::format_z32(ann.endpoint_id, z32_buf) else { return; }
        format(expected_host, z32_buf[..], ".local");
    }
    for &p in state.pending_addrs {
        if core::eq_ascii_fold(p.owner[..], expected_host[..]) {
            let _ = ann.addrs.try_push(p.ip);
        }
    }
}

fn finalize_mdns_announcement(state: MdnsParseState&, out: MdnsParsedPacket&) -> bool {
    if !out.is_response || !state.has_id { return true; }
    if !out.announcement.has_ai_attrs && state.has_partial_ai {
        guard validate_ai_service_attrs(state.partial_ai) else { return false; }
        out.announcement.ai_attrs = state.partial_ai;
        out.announcement.has_ai_attrs = true;
    }
    if out.announcement.ttl_sec > 0 {
        guard state.has_port && out.announcement.quic_port != 0 else { return false; }
    }
    commit_pending_mdns_addrs(state, out.announcement);
    out.has_announcement = true;
    return true;
}

// Parses and validates an RFC 6762 `_iroh._udp.local.` mDNS query or announcement packet.
// Rejects truncated headers, pointer loops, trailing bytes, or malformed RDATA cleanly.
//
// Example:
//   parse_mdns_packet(wire_pkt, parsed) -> true
fn parse_mdns_packet(raw: const u8[:], out: MdnsParsedPacket&) -> bool {
    out = MdnsParsedPacket { .. };
    guard raw.len >= rfc::DNS_HEADER_LEN && raw.len <= MDNS_MAX_WIRE_BYTES else { return false; }
    var cur = core::cursor_from(raw[..12]);
    let _, ok_id = core::read_u16(cur);
    let flags, ok_fl = core::read_u16(cur);
    let qdcount, ok_qd = core::read_u16(cur);
    let ancount, ok_an = core::read_u16(cur);
    let nscount, ok_ns = core::read_u16(cur);
    let arcount, ok_ar = core::read_u16(cur);
    guard ok_id && ok_fl && ok_qd && ok_an && ok_ns && ok_ar else { return false; }
    guard ((flags >> 11) & 0x0F) == 0 && (flags & 0x0200) == 0 && (flags & 0x0F) == 0 else {
        return false;
    }
    let total_rrs = (ancount as u32) + nscount + arcount;
    guard (qdcount as i64) <= 16 && total_rrs <= MDNS_MAX_PACKET_RRS else { return false; }

    var committed = false;
    defer if !committed { out = MdnsParsedPacket { .. }; };
    out.is_response = ((flags >> 15) & 1) == 1;
    var idx: i64 = rfc::DNS_HEADER_LEN;
    for _ in (qdcount as i64) {
        guard step_mdns_question(raw, idx, out) else { return false; }
    }
    var state = MdnsParseState { .. };
    var rr_owner: u8[..256] = [];
    guard parse_mdns_rr_section(raw, idx, ancount, false, rr_owner, state, out.announcement) &&
        parse_mdns_rr_section(raw, idx, nscount, true, rr_owner, state, out.announcement) &&
        parse_mdns_rr_section(raw, idx, arcount, false, rr_owner, state, out.announcement) else {
        return false;
    }
    guard idx == raw.len && finalize_mdns_announcement(state, out) else { return false; }
    committed = true;
    return true;
}

fn resolve_mdns_now_ns(now_ns: i64) -> i64 {
    return if now_ns > 0 { now_ns } else { max(0, core::sim_now_ns()) };
}

fn find_mdns_peer_idx(disc: const MdnsDiscovery&, id: const ib::EndpointId&) -> i64 {
    for i in disc.peers.len {
        if core::ct_eq_bytes(disc.peers[i].endpoint_id.bytes[..], id.bytes[..]) { return i; }
    }
    return -1;
}

// Closes the underlying UDP socket and marks `disc` inactive.
fn mdns_discovery_close(disc: MdnsDiscovery&) {
    if disc.sock_fd > 0 { net::tcp_close(disc.sock_fd); }
    disc.sock_fd = -1;
    disc.bound_port = 0;
    disc.open = false;
}

// Opens a non-blocking UDP socket for mDNS announce/probe discovery on `cfg.bind_ip:cfg.bind_port`.
fn mdns_discovery_open(cfg: const MdnsConfig&, out: MdnsDiscovery&) -> bool {
    mdns_discovery_close(out);
    if cfg.advertise {
        let _, ok_id = ib::parse_endpoint_id_bytes(cfg.local_id.bytes[..]);
        guard ok_id && cfg.quic_port != 0 else { return false; }
        if cfg.has_ai_attrs { guard validate_ai_service_attrs(cfg.ai_attrs) else { return false; } }
    }
    let fd = net::udp_open_dual(cfg.bind_ip[..], cfg.bind_port, 0);
    guard fd > 0 else { return false; }
    let port = net::tcp_getsockname_port(fd);
    guard port > 0 else {
        net::tcp_close(fd);
        return false;
    }
    out.cfg = cfg;
    out.sock_fd = fd;
    out.bound_port = port;
    out.open = true;
    return true;
}

// Sends an RFC 6762 `_iroh._udp.local.` PTR discovery query over UDP.
fn mdns_discovery_send_probe(
    disc:          MdnsDiscovery&,
    dst_ip:        const u8[:] = "",
    dst_port:      u16         = 0,
    unicast_reply: bool        = false,
) -> bool {
    guard disc.open else { return false; }
    let ip = if dst_ip.len > 0 { dst_ip } else { disc.cfg.target_ip[..] };
    let port = if dst_port != 0 { dst_port } else { disc.cfg.target_port };
    guard ip.len > 0 && port != 0 else { return false; }

    var wire: u8[..1500] = [];
    guard build_mdns_probe_packet(unicast_reply, wire) else { return false; }
    let sent = net::udp_sendto_dual(disc.sock_fd, wire[..], ip, port);
    guard sent == (wire.len as i32) else { return false; }
    disc.probes_sent = core::add_sat_u64(disc.probes_sent, 1);
    return true;
}

// Broadcasts or unicasts this node's `_iroh._udp.local.` DNS-SD announcement over UDP.
fn mdns_discovery_send_announce(
    disc:     MdnsDiscovery&,
    dst_ip:   const u8[:] = "",
    dst_port: u16         = 0,
    ttl_sec:  u32         = MDNS_DEFAULT_TTL_SEC,
) -> bool {
    guard disc.open && disc.cfg.advertise else { return false; }
    let ip = if dst_ip.len > 0 { dst_ip } else { disc.cfg.target_ip[..] };
    let port = if dst_port != 0 { dst_port } else { disc.cfg.target_port };
    guard ip.len > 0 && port != 0 else { return false; }

    var ann = MdnsAnnouncement {
        endpoint_id:  disc.cfg.local_id,
        quic_port:    disc.cfg.quic_port,
        addrs:        disc.cfg.local_addrs,
        relay_url:    disc.cfg.relay_url,
        has_ai_attrs: disc.cfg.has_ai_attrs,
        ai_attrs:     disc.cfg.ai_attrs,
        ttl_sec:      ttl_sec,
    };
    var wire: u8[..1500] = [];
    guard build_mdns_announce_packet(ann, wire) else { return false; }
    let sent = net::udp_sendto_dual(disc.sock_fd, wire[..], ip, port);
    guard sent == (wire.len as i32) else { return false; }
    disc.announces_sent = core::add_sat_u64(disc.announces_sent, 1);
    return true;
}

fn build_peer_record_from_ann(ann: const MdnsAnnouncement&, t_now: i64) -> MdnsPeerRecord {
    var info = EndpointInfo { endpoint_id: ann.endpoint_id, .. };
    for i in ann.addrs.len {
        let _ = endpoint_info_add_ip(info, ann.addrs[i], ann.quic_port);
    }
    if ann.relay_url.len > 0 { let _ = endpoint_info_add_relay(info, ann.relay_url[..]); }
    if ann.has_ai_attrs {
        var ud = UserData { .. };
        if encode_ai_service_user_data(ann.ai_attrs, ud) {
            info.user_data = ud;
            info.has_user_data = true;
        }
    }
    let ttl_ns = ann.ttl_sec * MDNS_NS_PER_SEC;
    return MdnsPeerRecord {
        endpoint_id:   ann.endpoint_id,
        quic_port:     ann.quic_port,
        info:          info,
        has_ai_attrs:  ann.has_ai_attrs,
        ai_attrs:      ann.ai_attrs,
        ttl_sec:       ann.ttl_sec,
        expires_at_ns: core::add_sat_i64(t_now, ttl_ns),
        last_seen_ns:  t_now,
    };
}

fn find_oldest_mdns_peer_idx(disc: const MdnsDiscovery&) -> i64 {
    var oldest:  i64 = -1;
    var best_ns: i64 = 0;
    for &p, i in disc.peers {
        if oldest < 0 || p.last_seen_ns < best_ns {
            oldest = i;
            best_ns = p.last_seen_ns;
        }
    }
    return oldest;
}

fn emit_mdns_event(
    out:  MdnsDiscoveryEvent[..16]&,
    kind: MdnsEventKind,
    id:   ib::EndpointId,
    port: u16,
) {
    let _ = out.try_push(MdnsDiscoveryEvent { kind: kind, endpoint_id: id, quic_port: port });
}

fn expire_mdns_peer_at(
    disc:       MdnsDiscovery&,
    idx:        i64,
    out_events: MdnsDiscoveryEvent[..16]&,
) {
    let last_idx = disc.peers.len - 1;
    guard idx >= 0 && idx <= last_idx else { return; }
    let exp_id = disc.peers[idx].endpoint_id;
    let exp_port = disc.peers[idx].quic_port;
    disc.peers[idx] = disc.peers[last_idx];
    disc.peers.pop();
    emit_mdns_event(out_events, MdnsEventKind.Expired, exp_id, exp_port);
}

// Removes expired mDNS peer records from `disc.peers`, appending `Expired` events.
fn mdns_discovery_prune_expired(
    disc:       MdnsDiscovery&,
    now_ns:     i64,
    out_events: MdnsDiscoveryEvent[..16]&,
) {
    let t_now = resolve_mdns_now_ns(now_ns);
    var i: i64 = disc.peers.len - 1;
    while i >= 0 {
        if i < disc.peers.len && disc.peers[i].expires_at_ns <= t_now {
            expire_mdns_peer_at(disc, i, out_events);
        }
        i -= 1;
    }
}

fn upsert_mdns_peer(
    disc:       MdnsDiscovery&,
    ann:        const MdnsAnnouncement&,
    t_now:      i64,
    out_events: MdnsDiscoveryEvent[..16]&,
) {
    let idx = find_mdns_peer_idx(disc, ann.endpoint_id);
    if ann.ttl_sec == 0 {
        expire_mdns_peer_at(disc, idx, out_events);
        return;
    }
    let rec = build_peer_record_from_ann(ann, t_now);
    if idx >= 0 && idx < disc.peers.len {
        disc.peers[idx] = rec;
        emit_mdns_event(out_events, MdnsEventKind.Updated, ann.endpoint_id, ann.quic_port);
        return;
    }
    if disc.peers.len >= MDNS_MAX_CACHED_PEERS {
        mdns_discovery_prune_expired(disc, t_now, out_events);
    }
    if disc.peers.len >= MDNS_MAX_CACHED_PEERS {
        let victim = find_oldest_mdns_peer_idx(disc);
        if victim >= 0 && victim < disc.peers.len { disc.peers[victim] = rec; }
    } else {
        let _ = disc.peers.try_push(rec);
    }
    emit_mdns_event(out_events, MdnsEventKind.Discovered, ann.endpoint_id, ann.quic_port);
}

fn handle_mdns_datagram(
    disc:       MdnsDiscovery&,
    raw:        const u8[:],
    peer_ip:    const u8[:],
    peer_port:  u16,
    t_now:      i64,
    out_events: MdnsDiscoveryEvent[..16]&,
) {
    disc.packets_recv = core::add_sat_u64(disc.packets_recv, 1);
    var pkt = MdnsParsedPacket { .. };
    guard parse_mdns_packet(raw, pkt) else {
        disc.invalid_packets = core::add_sat_u64(disc.invalid_packets, 1);
        return;
    }
    if pkt.has_iroh_ptr_query && disc.cfg.advertise {
        if pkt.unicast_reply_requested || disc.cfg.target_port == 0 {
            let _ = mdns_discovery_send_announce(disc, peer_ip, peer_port, disc.cfg.ttl_sec);
        } else {
            let _ = mdns_discovery_send_announce(disc, "", 0, disc.cfg.ttl_sec);
        }
    }
    if pkt.has_announcement {
        let same_self = core::ct_eq_bytes(
            pkt.announcement.endpoint_id.bytes[..],
            disc.cfg.local_id.bytes[..],
        );
        if !same_self { upsert_mdns_peer(disc, pkt.announcement, t_now, out_events); }
    }
}

fn poll_one_mdns_datagram(
    disc:       MdnsDiscovery&,
    rx_buf:     u8[1500]&,
    peer_ip:    u8[128]&,
    t_now:      i64,
    out_events: MdnsDiscoveryEvent[..16]&,
) -> i64 {
    var ip_len:    i32 = 0;
    var peer_port: u16 = 0;
    let nr = net::udp_recvfrom_dual(disc.sock_fd, rx_buf[..], peer_ip[..], ip_len, peer_port);
    if nr == -2 { return 0; }
    guard nr >= 0 && nr <= rx_buf.len && ip_len >= 0 && ip_len <= peer_ip.len else { return -1; }
    handle_mdns_datagram(disc, rx_buf[..nr], peer_ip[..ip_len], peer_port, t_now, out_events);
    return 1;
}

// Non-blockingly drains incoming mDNS UDP packets, auto-replies to probes, and updates peer cache.
// Returns emitted event count or `-1` on socket transport error.
fn mdns_discovery_poll(
    disc:       MdnsDiscovery&,
    out_events: MdnsDiscoveryEvent[..16]&,
    now_ns:     i64 = 0,
) -> i32 {
    out_events.clear();
    guard disc.open else { return -1; }
    let t_now = resolve_mdns_now_ns(now_ns);
    var rx_buf:  u8[1500] = [0; 1500];
    var peer_ip: u8[128]  = [0; 128];
    for _ in MDNS_MAX_POLL_BATCH {
        let step = poll_one_mdns_datagram(disc, rx_buf, peer_ip, t_now, out_events);
        if step < 0 { return -1; }
        if step == 0 { break; }
    }
    mdns_discovery_prune_expired(disc, t_now, out_events);
    return out_events.len as i32;
}

fn find_mdns_peer_record(disc: const MdnsDiscovery&, id: const ib::EndpointId&) -> MdnsPeerRecord, bool {
    for &p in disc.peers {
        if core::ct_eq_bytes(p.endpoint_id.bytes[..], id.bytes[..]) { return p, true; }
    }
    return MdnsPeerRecord { .. }, false;
}

// Looks up a non-expired peer record in `disc.peers` by `EndpointId`.
fn mdns_discovery_lookup(
    disc:   const MdnsDiscovery&,
    id:     const ib::EndpointId&,
    out:    MdnsPeerRecord&,
    now_ns: i64 = 0,
) -> bool {
    let rec, ok = find_mdns_peer_record(disc, id);
    guard ok && rec.expires_at_ns > resolve_mdns_now_ns(now_ns) else { return false; }
    out = rec;
    return true;
}

enum PkarrPublishState {
    Idle,
    Scheduled,
    Published,
    BackingOff,
    Exhausted,
}

struct PkarrAutoPublisherConfig {
    relay_cfg:             PkarrRelayConfig = PkarrRelayConfig { .. },
    secret_key:            ib::SecretKey    = ib::SecretKey { .. },
    ttl_sec:               u32              = PKARR_DEFAULT_TTL_SEC,
    republish_interval_ns: i64              = PKARR_DEFAULT_REPUBLISH_NS,
    retry_base_ns:         i64              = PKARR_DEFAULT_RETRY_BASE_NS,
    retry_max_ns:          i64              = PKARR_DEFAULT_RETRY_MAX_NS,
    max_retries:           u32              = PKARR_DEFAULT_MAX_RETRIES,
    jitter_pct:            u64              = PKARR_DEFAULT_JITTER_PCT,
}

struct PkarrAutoPublisher {
    cfg:               PkarrAutoPublisherConfig = PkarrAutoPublisherConfig { .. },
    current_info:      EndpointInfo             = EndpointInfo { .. },
    has_info:          bool                     = false,
    dirty:             bool                     = false,
    state:             PkarrPublishState        = PkarrPublishState.Idle,
    next_publish_ns:   i64                      = 0,
    last_success_ns:   i64                      = 0,
    last_timestamp_us: u64                      = 0,
    failed_attempts:   u32                      = 0,
    publish_attempts:  u64                      = 0,
    publish_successes: u64                      = 0,
    last_http_status:  i32                      = 0,
}

// Zeroizes the Ed25519 signing seed inside `pub_st`.
fn pkarr_auto_publisher_clear_secrets(pub_st: PkarrAutoPublisher&) {
    ib::zeroize_secret_key(pub_st.cfg.secret_key);
}

fn pkarr_relay_urls_equal(a: const EndpointInfo&, b: const EndpointInfo&) -> bool {
    guard a.relay_urls.len == b.relay_urls.len else { return false; }
    for &ra, i in a.relay_urls {
        if i >= b.relay_urls.len { return false; }
        let rb .= b.relay_urls[i];
        if !core::ct_eq_bytes(ra.raw[..], rb.raw[..]) { return false; }
    }
    return true;
}

fn pkarr_addrs_equal(a: const EndpointInfo&, b: const EndpointInfo&) -> bool {
    guard a.addrs.len == b.addrs.len else { return false; }
    for &aa, i in a.addrs {
        if i >= b.addrs.len { return false; }
        let ab .= b.addrs[i];
        if aa.port != ab.port || !core::ip_addr_equals(aa.ip, ab.ip) { return false; }
    }
    return true;
}

fn pkarr_endpoint_info_equals(a: const EndpointInfo&, b: const EndpointInfo&) -> bool {
    guard core::ct_eq_bytes(a.endpoint_id.bytes[..], b.endpoint_id.bytes[..]) else { return false; }
    guard a.has_user_data == b.has_user_data else { return false; }
    if a.has_user_data && !core::ct_eq_bytes(a.user_data.bytes[..], b.user_data.bytes[..]) {
        return false;
    }
    return pkarr_relay_urls_equal(a, b) && pkarr_addrs_equal(a, b);
}

// Updates published `EndpointInfo`, marking `pub_st.dirty` and resetting backoff if changed.
fn pkarr_auto_publisher_update_info(
    pub_st: PkarrAutoPublisher&,
    info:   const EndpointInfo&,
    now_ns: i64 = 0,
) -> bool {
    let expected_id = ib::secret_key_public(pub_st.cfg.secret_key);
    guard core::ct_eq_bytes(expected_id.bytes[..], info.endpoint_id.bytes[..]) else {
        return false;
    }
    if pub_st.has_info && pkarr_endpoint_info_equals(pub_st.current_info, info) { return false; }
    let t_now = resolve_mdns_now_ns(now_ns);
    pub_st.current_info = info;
    pub_st.has_info = true;
    pub_st.dirty = true;
    pub_st.failed_attempts = 0;
    pub_st.next_publish_ns = t_now;
    pub_st.state = PkarrPublishState.Scheduled;
    return true;
}

// Reports whether `pub_st` is due for an immediate or scheduled Pkarr publish at `now_ns`.
fn pkarr_auto_publisher_should_publish(pub_st: const PkarrAutoPublisher&, now_ns: i64 = 0) -> bool {
    guard pub_st.has_info else { return false; }
    if pub_st.dirty { return true; }
    if pub_st.state == PkarrPublishState.Idle { return false; }
    return resolve_mdns_now_ns(now_ns) >= pub_st.next_publish_ns;
}

fn pkarr_compute_backoff_ns(cfg: const PkarrAutoPublisherConfig&, attempt: u32) -> i64 {
    let base = max(cfg.retry_base_ns, 1000000);
    let cap_ns = max(cfg.retry_max_ns, base);
    let shift = min(max((attempt as i64) - 1, 0), 10);
    let exp = if base > (cap_ns >> shift) { cap_ns } else { min(base << shift, cap_ns) };
    let j_pct = min(cfg.jitter_pct, 100);
    guard j_pct > 0 else { return exp; }
    let max_jitter = (exp / 100) * (j_pct as i64);
    guard max_jitter > 0 else { return exp; }
    let rnd, ok_r = core::csprng_u64();
    let jitter = if ok_r { (rnd % ((max_jitter as u64) + 1)) as i64 } else { 0 };
    return core::add_sat_i64(exp, jitter);
}

// Transitions `pub_st` after a publish attempt (`ok == true` -> `Published`, else backoff/cap).
fn pkarr_auto_publisher_record_outcome(
    pub_st:      PkarrAutoPublisher&,
    ok:          bool,
    http_status: i32,
    now_ns:      i64 = 0,
) {
    let t_now = resolve_mdns_now_ns(now_ns);
    pub_st.publish_attempts = core::add_sat_u64(pub_st.publish_attempts, 1);
    pub_st.last_http_status = http_status;
    pub_st.dirty = false;
    if ok {
        pub_st.failed_attempts = 0;
        pub_st.last_success_ns = t_now;
        pub_st.next_publish_ns = core::add_sat_i64(t_now, max(pub_st.cfg.republish_interval_ns, 1));
        pub_st.publish_successes = core::add_sat_u64(pub_st.publish_successes, 1);
        pub_st.state = PkarrPublishState.Published;
        return;
    }
    pub_st.failed_attempts += 1;
    let retry_cap = max(pub_st.cfg.max_retries, 1);
    if pub_st.failed_attempts >= retry_cap {
        pub_st.state = PkarrPublishState.Exhausted;
        pub_st.next_publish_ns = core::add_sat_i64(t_now, max(pub_st.cfg.republish_interval_ns, 1));
        return;
    }
    let delay_ns = pkarr_compute_backoff_ns(pub_st.cfg, pub_st.failed_attempts);
    pub_st.next_publish_ns = core::add_sat_i64(t_now, delay_ns);
    pub_st.state = PkarrPublishState.BackingOff;
}

// Steps the periodic Pkarr publisher, signing and PUTting to the relay when due or dirty.
fn pkarr_auto_publisher_step(pub_st: PkarrAutoPublisher&, now_ns: i64 = 0) -> bool {
    let t_now = resolve_mdns_now_ns(now_ns);
    guard pkarr_auto_publisher_should_publish(pub_st, t_now) else { return false; }
    let ts_us = max(pkarr_timestamp_now_us(), pub_st.last_timestamp_us + 1);
    pub_st.last_timestamp_us = ts_us;

    var pkt = PkarrSignedPacket { .. };
    guard pkarr_sign_endpoint_info(
        pub_st.cfg.secret_key,
        pub_st.current_info,
        pub_st.cfg.ttl_sec,
        ts_us,
        pkt,
    ) else {
        pkarr_auto_publisher_record_outcome(pub_st, false, 0, t_now);
        return false;
    }
    var status: i32 = 0;
    let ok_pub = pkarr_relay_publish(pub_st.cfg.relay_cfg, pkt, status);
    pkarr_auto_publisher_record_outcome(pub_st, ok_pub, status, t_now);
    return ok_pub;
}
