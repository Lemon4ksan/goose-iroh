// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Iroh DNS TXT attribute codecs (`_iroh.<z32>.<origin> TXT`), `EndpointInfo`,
// and RFC 1035 TXT DNS message builder/parser over `wing_dns`.
namespace iroh_lookup;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;

namespace core = wing_core;
namespace dns = wing_dns;
namespace ib = iroh_base;
namespace rfc = wing_rfc;

const IROH_TXT_NAME:                  const u8[:] = "_iroh";                // Iroh TXT label prefix
const DNS_QTYPE_TXT:                  u16         = 16;                     // RFC 1035 §3.2.2 TXT RR type
const USER_DATA_MAX_LEN:              i64         = 245;                    // 255 - len("user-data=")
const MAX_TXT_DNS_RRS:                i64         = 24;                     // Max attributes per endpoint record
const N0_DNS_ENDPOINT_ORIGIN_PROD:    const u8[:] = "dns.iroh.link.";       // n0 production DNS discovery origin
const N0_DNS_ENDPOINT_ORIGIN_STAGING: const u8[:] = "staging-dns.iroh.link."; // n0 staging DNS discovery origin

// User-defined UTF-8 metadata published alongside endpoint addresses (`<= 245` bytes).
struct UserData {
    bytes: u8[..245] = [],
}

// Bounded list of `{key}={value}` TXT strings matching RFC 1464 / `iroh-dns`.
struct TxtStringList {
    items: u8[..256][..24] = [],
}

// Endpoint discovery record combining identity, direct IPs, relay URLs, and user metadata.
struct EndpointInfo {
    endpoint_id:   ib::EndpointId       = ib::EndpointId { .. },
    addrs:         ib::IpPortAddr[..16] = [],
    relay_urls:    ib::RelayUrl[..4]    = [],
    user_data:     UserData             = UserData { .. },
    has_user_data: bool                 = false,
}

// Validates and parses arbitrary `UserData` bytes (valid UTF-8, `<= 245` octets).
//
// Example:
//   parse_user_data("node-1", ud) -> true
fn parse_user_data(raw: const u8[:], out: UserData&) -> bool {
    guard raw.len <= USER_DATA_MAX_LEN && core::validate_utf8(raw) else { return false; }
    out.bytes.clear();
    return out.bytes.try_set(raw);
}

// Formats `_iroh.<z32>.<origin>` into `out` (with transactional rollback on overflow).
fn build_iroh_lookup_qname<B>(id: const ib::EndpointId&, origin: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var clean_org = origin;
    while clean_org.len > 0 && clean_org[clean_org.len - 1] == '.' {
        clean_org = clean_org[..clean_org.len - 1];
    }
    guard clean_org.len > 0 else { return false; }
    guard out.try_append(IROH_TXT_NAME) && out.try_push('.') else { return false; }
    guard ib::format_z32(id, out) && out.try_push('.') else { return false; }
    guard out.try_append(clean_org) else { return false; }
    committed = true;
    return true;
}

// Parses the `EndpointId` from `_iroh.<z32>[.<origin>]` DNS TXT record owner names.
//
// Example:
//   parse_iroh_txt_name("_iroh.<52-z32>.dns.iroh.link.") -> EndpointId, true
fn parse_iroh_txt_name(name: const u8[:]) -> ib::EndpointId, bool {
    var clean = name;
    if clean.len > 0 && clean[clean.len - 1] == '.' { clean = clean[..clean.len - 1]; }
    let first, rest, ok1 = core::split_once_byte(clean, '.');
    guard ok1 && core::eq_ascii_fold(first, IROH_TXT_NAME) else {
        return ib::EndpointId { .. }, false;
    }
    let second, _, ok2 = core::split_once_byte(rest, '.');
    let z32_lbl = if ok2 { second } else { rest };
    return ib::parse_z32(z32_lbl);
}

// Parses a non-zero decimal TCP/UDP port slice (`1..65535`).
//
// Example:
//   parse_port_slice("4433") -> 4433, true
fn parse_port_slice(raw: const u8[:]) -> u16, bool {
    guard raw.len > 0 && raw.len <= 5 else { return 0, false; }
    let val, ok = core::parse_u64_dec(raw);
    guard ok && val >= 1 && val <= 65535 else { return 0, false; }
    return val as u16, true;
}

// Parses `ipv4:port` or `[ipv6]:port` socket address literals into `IpPortAddr`.
//
// Example:
//   parse_ip_port("[::1]:4433") -> IpPortAddr { port: 4433, .. }, true
fn parse_ip_port(raw: const u8[:]) -> ib::IpPortAddr, bool {
    if raw.len >= 4 && raw[0] == '[' {
        let close = core::index_of_byte(raw, ']');
        guard close > 1 && close <= raw.len - 3 && raw[close + 1] == ':' else {
            return ib::IpPortAddr { .. }, false;
        }
        let ip, ok_ip = core::parse_ipv6_addr(raw[1..close]);
        let port, ok_p = parse_port_slice(raw[close + 2..]);
        guard ok_ip && ok_p else { return ib::IpPortAddr { .. }, false; }
        return ib::IpPortAddr { ip: ip, port: port }, true;
    }
    let ip_s, port_s, ok_sp = core::split_once_byte(raw, ':');
    guard ok_sp else { return ib::IpPortAddr { .. }, false; }
    let ip4, ok_ip4 = core::parse_ipv4_addr(ip_s);
    let port, ok_p = parse_port_slice(port_s);
    guard ok_ip4 && ok_p else { return ib::IpPortAddr { .. }, false; }
    return ib::IpPortAddr { ip: ip4, port: port }, true;
}

fn format_ip_port<B>(addr: const ib::IpPortAddr&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var ip_buf: u8[..64] = [];
    guard core::format_ip_addr(addr.ip, ip_buf) else { return false; }
    let is_v6 = addr.ip.family == core::IpFamily.V6;
    if is_v6 { guard out.try_push('[') else { return false; } }
    guard out.try_append(ip_buf[..]) else { return false; }
    if is_v6 { guard out.try_push(']') else { return false; } }
    guard out.try_push(':') else { return false; }
    var pbuf: u8[..8] = [];
    format(pbuf, addr.port);
    guard out.try_append(pbuf[..]) else { return false; }
    committed = true;
    return true;
}

// Adds a direct IP:port socket address to `info` if unique and within capacity.
fn endpoint_info_add_ip(info: EndpointInfo&, ip: const core::IpAddr&, port: u16) -> bool {
    guard port != 0 && ip.family != core::IpFamily.Unknown else { return false; }
    for i in info.addrs.len {
        if info.addrs[i].port == port && core::ip_addr_equals(info.addrs[i].ip, ip) { return true; }
    }
    return info.addrs.try_push(ib::IpPortAddr { ip: ip, port: port });
}

// Parses and adds a canonical relay URL to `info` if unique and within capacity.
fn endpoint_info_add_relay(info: EndpointInfo&, raw_url: const u8[:]) -> bool {
    var r = ib::RelayUrl { .. };
    guard ib::parse_relay_url(raw_url, r) else { return false; }
    for &existing in info.relay_urls {
        if core::ct_eq_bytes(existing.raw[..], r.raw[..]) { return true; }
    }
    return info.relay_urls.try_push(r);
}

// Sets UTF-8 user metadata (`<= 245` bytes) on `info`.
fn endpoint_info_set_user_data(info: EndpointInfo&, raw: const u8[:]) -> bool {
    var ud = UserData { .. };
    guard parse_user_data(raw, ud) else { return false; }
    info.user_data = ud;
    info.has_user_data = true;
    return true;
}

// Converts an `EndpointAddr` into an `EndpointInfo` without user data.
fn endpoint_info_from_addr(addr: const ib::EndpointAddr&) -> EndpointInfo {
    return EndpointInfo {
        endpoint_id: addr.id,
        addrs:       addr.ip_addrs,
        relay_urls:  addr.relay_urls,
        ..
    };
}

// Converts `EndpointInfo` back to `EndpointAddr`.
fn endpoint_info_to_addr(info: const EndpointInfo&) -> ib::EndpointAddr {
    return ib::EndpointAddr { id: info.endpoint_id, ip_addrs: info.addrs, relay_urls: info.relay_urls };
}

// Parses a single RFC 1464 `{key}={value}` TXT attribute entry into `info`.
//
// Example:
//   parse_iroh_txt_entry(info, "addr=127.0.0.1:1234") -> true
fn parse_iroh_txt_entry(info: EndpointInfo&, entry: const u8[:]) -> bool {
    let key, val, ok_eq = core::split_once_byte(entry, '=');
    guard ok_eq else { return false; }
    if key == "relay" {
        let _ = endpoint_info_add_relay(info, val);
        return true;
    }
    if key == "addr" {
        let sa, ok_sa = parse_ip_port(val);
        if ok_sa { let _ = endpoint_info_add_ip(info, sa.ip, sa.port); }
        return true;
    }
    if key == "user-data" {
        let _ = endpoint_info_set_user_data(info, val);
        return true;
    }
    return false;
}

// Parses `{key}={value}` strings in `list` into `EndpointInfo`.
//
// Example:
//   parse_iroh_txt_strings(id, list, out) -> true
fn parse_iroh_txt_strings(
    id:   const ib::EndpointId&,
    list: const TxtStringList&,
    out:  EndpointInfo&,
) -> bool {
    out = EndpointInfo { endpoint_id: id, .. };
    for &item in list.items {
        guard parse_iroh_txt_entry(out, item[..]) else {
            out = EndpointInfo { .. };
            return false;
        }
    }
    return true;
}

// Serializes `info` attributes into `{key}={value}` TXT entries.
fn endpoint_info_to_txt_strings(info: const EndpointInfo&, out: TxtStringList&) -> bool {
    out.items.clear();
    var line: u8[..256] = [];
    for &rurl in info.relay_urls {
        line.clear();
        guard line.try_append("relay=") && line.try_append(rurl.raw[..]) else { return false; }
        guard out.items.try_push(line) else { return false; }
    }
    for &addr in info.addrs {
        line.clear();
        guard line.try_append("addr=") && format_ip_port(addr, line) else { return false; }
        guard out.items.try_push(line) else { return false; }
    }
    if info.has_user_data {
        line.clear();
        guard line.try_append("user-data=") && line.try_append(info.user_data.bytes[..]) else {
            return false;
        }
        guard out.items.try_push(line) else { return false; }
    }
    return true;
}

fn is_valid_rfc8552_label(lbl: const u8[:]) -> bool {
    guard lbl.len >= 1 && lbl.len <= 63 else { return false; }
    for b in lbl {
        if b <= 0x20 || b >= 0x7F || b == '.' { return false; }
    }
    return true;
}

fn append_rfc8552_label<B>(lbl: const u8[:], out: B&) -> bool {
    guard is_valid_rfc8552_label(lbl) else { return false; }
    return out.try_push(lbl.len as u8) && out.try_append(lbl);
}

// Encodes an RFC 1035/8552 domain name (allowing `_`-prefixed attribute labels such as `_iroh`).
//
// Example:
//   encode_iroh_dns_name("_iroh.example.com", out) -> true
fn encode_iroh_dns_name<B>(domain: const u8[:], out: B&) -> bool {
    let end_pos = if domain.len > 0 && domain[domain.len - 1] == '.' {
        domain.len - 1
    } else {
        domain.len
    };
    guard end_pos > 0 && end_pos <= 253 && end_pos <= domain.len else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var rem = domain[..end_pos];
    for _ in end_pos {
        let lbl, next_rest, has_dot = core::split_once_byte(rem, '.');
        guard append_rfc8552_label(lbl, out) else { return false; }
        if !has_dot { break; }
        guard next_rest.len > 0 else { return false; }
        rem = next_rest;
    }
    guard out.try_push(0) else { return false; }
    committed = true;
    return true;
}

// Encodes an RFC 1035 TXT query wire packet for `qname` (including `_iroh` underscore labels).
fn build_dns_txt_query<B>(qname: const u8[:], tx_id: u16, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var hdr: u8[12] = [0; 12];
    core::write_be_u16_at(hdr[..], 0, tx_id);
    core::write_be_u16_at(hdr[..], 2, rfc::DNS_FLAG_RD);
    core::write_be_u16_at(hdr[..], 4, 1);
    guard out.try_append(hdr[..]) && encode_iroh_dns_name(qname, out) else { return false; }
    var qt: u8[4] = [0; 4];
    core::write_be_u16_at(qt[..], 0, DNS_QTYPE_TXT);
    core::write_be_u16_at(qt[..], 2, rfc::DNS_QCLASS_IN);
    guard out.try_append(qt[..]) else { return false; }
    let msg_len = out.len - saved_len;
    guard msg_len >= rfc::DNS_HEADER_LEN && msg_len <= rfc::DOH_MAX_MESSAGE_OCTETS else {
        return false;
    }
    committed = true;
    return true;
}

fn append_txt_chunks<B>(txt_val: const u8[:], out: B&) -> bool {
    if txt_val.len == 0 { return out.try_push(0); }
    var pos: i64 = 0;
    for _ in txt_val.len {
        if pos >= txt_val.len { break; }
        let rem = txt_val.len - pos;
        let clen = if rem > 255 { 255 } else { rem };
        let end_off = pos + clen;
        guard pos >= 0 && pos <= end_off && end_off <= txt_val.len else { return false; }
        guard out.try_push(clen as u8) && out.try_append(txt_val[pos..end_off]) else {
            return false;
        }
        pos = end_off;
    }
    return true;
}

fn append_txt_rr_wire<B>(
    owner_name: const u8[:],
    use_ptr:    bool,
    txt_val:    const u8[:],
    ttl:        u32,
    out:        B&,
) -> bool {
    let nchunks: i64 = if txt_val.len == 0 { 1 } else { (txt_val.len + 254) / 255 };
    let rdlen = txt_val.len + nchunks;
    guard rdlen <= 65535 else { return false; }
    if use_ptr {
        guard out.try_push(0xC0) && out.try_push(12) else { return false; }
    } else {
        guard encode_iroh_dns_name(owner_name, out) else { return false; }
    }
    var hdr: u8[10] = [0; 10];
    core::write_be_u16_at(hdr[..], 0, DNS_QTYPE_TXT);
    core::write_be_u16_at(hdr[..], 2, rfc::DNS_QCLASS_IN);
    core::write_be_u32_at(hdr[..], 4, ttl);
    core::write_be_u16_at(hdr[..], 8, rdlen as u16);
    return out.try_append(hdr[..]) && append_txt_chunks(txt_val, out);
}

// Encodes an RFC 1035 DNS message carrying TXT answer records for `owner_name`.
fn build_txt_dns_packet<B>(
    owner_name:  const u8[:],
    values:      const TxtStringList&,
    ttl:         u32,
    tx_id:       u16,
    is_response: bool,
    out:         B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var hdr: u8[12] = [0; 12];
    core::write_be_u16_at(hdr[..], 0, tx_id);
    core::write_be_u16_at(hdr[..], 2, if is_response { 0x8400 } else { 0x0100 });
    core::write_be_u16_at(hdr[..], 6, values.items.len as u16);
    guard out.try_append(hdr[..]) else { return false; }
    var use_ptr = false;
    for &item in values.items {
        guard append_txt_rr_wire(owner_name, use_ptr, item[..], ttl, out) else { return false; }
        use_ptr = true;
    }
    committed = true;
    return true;
}

fn strip_trailing_dot_slice(s: const u8[:]) -> const u8[:] {
    var res = s;
    while res.len > 0 && res[res.len - 1] == '.' {
        res = res[..res.len - 1];
    }
    return res;
}

fn txt_owner_matches(rr_owner: const u8[:], match_owner: const u8[:]) -> bool {
    let clean_rr = strip_trailing_dot_slice(rr_owner);
    let clean_want = strip_trailing_dot_slice(match_owner);
    if clean_want.len == 0 { return true; }
    if core::eq_ascii_fold(clean_rr, clean_want) { return true; }
    return core::eq_ascii_fold(clean_rr, IROH_TXT_NAME);
}

// Parses TXT RDATA (`<len><bytes>...` chunks) into a concatenated string, updating `idx`.
//
// Example:
//   decode_txt_rdata(wire, idx, 10, out_s) -> true
fn decode_txt_rdata(dns_msg: const u8[:], idx: i64&, rdlen: i64, out_s: u8[..256]&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out_s.clear();
    };
    out_s.clear();
    guard saved_idx >= 0 && saved_idx <= dns_msg.len && rdlen >= 0 else { return false; }
    let tail = dns_msg[saved_idx..];
    guard rdlen <= tail.len else { return false; }
    var rem = tail[..rdlen];
    for _ in rdlen {
        if rem.len == 0 { break; }
        let clen = rem[0] as i64;
        let rest = rem[1..];
        guard clen <= rest.len else { return false; }
        guard out_s.try_append(rest[..clen]) else { return false; }
        rem = rest[clen..];
    }
    idx = saved_idx + rdlen;
    committed = true;
    return true;
}

fn skip_dns_questions(dns_msg: const u8[:], qdcount: u16, idx: i64&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    var qname: u8[..256] = [];
    for _ in (qdcount as i64) {
        qname.clear();
        guard dns::decode_name(dns_msg, idx, qname) else { return false; }
        guard idx + 4 <= dns_msg.len else { return false; }
        idx += 4;
    }
    committed = true;
    return true;
}

// Parses one answer RR at `idx`, pushing matching TXT strings into `out_vals`.
//
// Example:
//   step_txt_answer_rr(dns_msg, "_iroh.<z32>", idx, rr_name, txt_buf, out_vals) -> true
fn step_txt_answer_rr(
    dns_msg:     const u8[:],
    match_owner: const u8[:],
    idx:         i64&,
    rr_name:     u8[..256]&,
    txt_buf:     u8[..256]&,
    out_vals:    TxtStringList&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    rr_name.clear();
    guard dns::decode_name(dns_msg, idx, rr_name) else { return false; }
    guard idx + 10 <= dns_msg.len else { return false; }
    let rtype = core::read_be_u16(dns_msg, idx);
    let rclass = core::read_be_u16(dns_msg, idx + 2);
    let rdlen = core::read_be_u16(dns_msg, idx + 8) as i64;
    idx += 10;
    guard idx + rdlen <= dns_msg.len else { return false; }
    if rtype == DNS_QTYPE_TXT && rclass == rfc::DNS_QCLASS_IN &&
        txt_owner_matches(rr_name[..], match_owner) {
        guard decode_txt_rdata(dns_msg, idx, rdlen, txt_buf) else { return false; }
        guard out_vals.items.try_push(txt_buf) else { return false; }
        committed = true;
        return true;
    }
    idx += rdlen;
    committed = true;
    return true;
}

// Extracts concatenated TXT strings from RFC 1035 DNS message answer RRs matching `match_owner`.
//
// Example:
//   extract_txt_dns_records(dns_msg, "_iroh.<z32>", list, rcode) -> true
fn extract_txt_dns_records(
    dns_msg:     const u8[:],
    match_owner: const u8[:],
    out_vals:    TxtStringList&,
    out_rcode:   u8&,
) -> bool {
    out_vals.items.clear();
    out_rcode = 0;
    guard dns_msg.len >= rfc::DNS_HEADER_LEN && dns_msg.len <= rfc::DOH_MAX_MESSAGE_OCTETS else {
        return false;
    }
    let flags = core::read_be_u16(dns_msg, 2);
    guard ((flags >> 11) & 0x0F) == 0 && (flags & 0x0200) == 0 else { return false; }
    out_rcode = (flags & 0x0F) as u8;
    let qdcount = core::read_be_u16(dns_msg, 4);
    let ancount = core::read_be_u16(dns_msg, 6);
    guard (qdcount as i64) <= 16 && (ancount as i64) <= 64 else { return false; }

    var idx: i64 = rfc::DNS_HEADER_LEN;
    guard skip_dns_questions(dns_msg, qdcount, idx) else { return false; }
    var rr_name: u8[..256] = [];
    var txt_buf: u8[..256] = [];
    for _ in (ancount as i64) {
        guard step_txt_answer_rr(dns_msg, match_owner, idx, rr_name, txt_buf, out_vals) else {
            out_vals.items.clear();
            return false;
        }
    }
    return true;
}

// Decodes an `EndpointInfo` from an RFC 1035 DNS TXT response queried for `qname`.
//
// Example:
//   endpoint_info_from_txt_dns("_iroh.<z32>.dns.iroh.link.", raw_dns, info) -> true
fn endpoint_info_from_txt_dns(
    qname:   const u8[:],
    dns_msg: const u8[:],
    out:     EndpointInfo&,
) -> bool {
    let id, ok_id = parse_iroh_txt_name(qname);
    guard ok_id else { return false; }
    var vals = TxtStringList { .. };
    var rcode: u8 = 0;
    guard extract_txt_dns_records(dns_msg, qname, vals, rcode) else { return false; }
    guard rcode == rfc::DNS_RCODE_NOERROR && vals.items.len > 0 else { return false; }
    return parse_iroh_txt_strings(id, vals, out);
}
