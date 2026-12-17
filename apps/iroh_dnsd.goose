// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone authoritative Pkarr + DNS (UDP & DoH RFC 8484) server binary.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace dns = wing_dns;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace il = iroh_lookup;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

const DNSD_VERSION:           const u8[:] = "iroh-dnsd 0.1.0\n";
const DNSD_DEFAULT_ORIGIN:    const u8[:] = "dns.iroh.local";
const DNSD_DEFAULT_TTL:       u32         = 30;
const DNSD_MAX_HTTP_HEAD:     i64         = 4096;
const DNSD_MAX_HTTP_BODY:     i64         = 2048;
const DNSD_MAX_DNS_WIRE:      i64         = 1500;
const DNSD_MAX_PKARR_RECORDS: i64         = 4096;
const DNSD_MAX_IDLE_MS:       i64         = 9223372036854;
const DNSD_HEALTHZ_JSON:      const u8[:] = "{\"status\":\"ok\",\"service\":\"iroh-dnsd\"}";
const DNS_QCLASS_ANY:         u16         = 255;
const DNS_QTYPE_ANY:          u16         = 255;

enum DnsdCmd {
    Serve,
    Doctor,
    Help,
    Version,
}

enum QnameMatchKind {
    OutOfZone,
    ZoneApex,
    EndpointTxt,
    InvalidEndpoint,
}

struct DnsdConfig {
    cmd:             DnsdCmd   = DnsdCmd.Serve,
    http_ip:         u8[..64]  = "127.0.0.1",
    http_port:       u16       = 8080,
    dns_ip:          u8[..64]  = "127.0.0.1",
    dns_port:        u16       = 5353,
    origin:          u8[..256] = "dns.iroh.local",
    state_dir:       u8[..256] = [],
    default_ttl:     u32       = DNSD_DEFAULT_TTL,
    max_steps:       i64       = 0,
    max_requests:    i64       = 0,
    idle_timeout_ms: i64       = 0,
    http_timeout_ms: u32       = 2000,
    err_msg:         u8[..256] = [],
}

struct DnsdMetrics {
    pkarr:               il::PkarrHttpMetrics = il::PkarrHttpMetrics { .. },
    dns_udp_queries:     u64                  = 0,
    dns_doh_queries:     u64                  = 0,
    dns_nxdomain:        u64                  = 0,
    dns_udp_recv_errors: u64                  = 0,
    http_requests:       u64                  = 0,
}

fn set_dnsd_err(cfg: DnsdConfig&, msg: const u8[:]) -> bool {
    let _ = cfg.err_msg.try_set(msg);
    return false;
}

// Parses `ip:port` or `[ipv6]:port` allowing ephemeral port `0` (`0..65535`).
//
// Example:
//   parse_bind_addr("127.0.0.1:0", ip, port) -> true, ip = "127.0.0.1", port = 0
fn parse_bind_addr(raw: const u8[:], out_ip: u8[..64]&, out_port: u16&) -> bool {
    var ip_slice = raw[..0];
    var port_slice = raw[..0];
    if raw.len >= 4 && raw[0] == '[' {
        let close = core::index_of_byte(raw, ']');
        guard close > 1 && close < raw.len - 2 && raw[close + 1] == ':' else {
            return false;
        }
        ip_slice = raw[1..close];
        port_slice = raw[close + 2..];
    } else {
        let left, right, ok_sp = core::split_once_byte(raw, ':');
        guard ok_sp else {
            return false;
        }
        ip_slice = left;
        port_slice = right;
    }
    let _, ok_ip = core::parse_ip_addr(ip_slice);
    let p, ok_p = core::parse_u32_dec(port_slice);
    guard ok_ip && ok_p && p <= 65535 else {
        return false;
    }
    guard out_ip.try_set(ip_slice) else {
        return false;
    }
    out_port = p as u16;
    return true;
}

fn set_clean_origin(raw: const u8[:], out_origin: u8[..256]&) -> bool {
    var end = raw.len;
    while end > 0 && raw[end - 1] == '.' {
        end -= 1;
    }
    guard end > 0 && end <= 253 else {
        return false;
    }
    var tmp: u8[..256] = [];
    for i in end {
        let ch = core::to_lower_ascii_byte(raw[i]);
        guard tmp.try_push(ch) else {
            return false;
        }
    }
    var wire: u8[..260] = [];
    guard il::encode_iroh_dns_name(tmp[..], wire) else {
        return false;
    }
    return out_origin.try_set(tmp[..]);
}

fn set_clean_state_dir(raw: const u8[:], out_dir: u8[..256]&) -> bool {
    guard iblob::validate_disk_root(raw) else {
        return false;
    }
    var clean: u8[..256] = [];
    for ch in raw {
        let mapped = if ch == '\\' { '/' } else { ch };
        guard clean.try_push(mapped) else {
            return false;
        }
    }
    let keep_drive = clean.len == 3 && clean[1] == ':';
    while clean.len > 1 && !keep_drive && clean[clean.len - 1] == '/' {
        clean.resize(clean.len - 1);
    }
    return out_dir.try_set(clean[..]);
}

fn apply_dnsd_kv_opt(flag: const u8[:], val: const u8[:], cfg: DnsdConfig&) -> bool {
    if flag == "--http-bind" {
        guard parse_bind_addr(val, cfg.http_ip, cfg.http_port) else {
            return set_dnsd_err(cfg, "invalid --http-bind");
        }
        return true;
    }
    if flag == "--dns-bind" {
        guard parse_bind_addr(val, cfg.dns_ip, cfg.dns_port) else {
            return set_dnsd_err(cfg, "invalid --dns-bind");
        }
        return true;
    }
    if flag == "--origin" {
        guard set_clean_origin(val, cfg.origin) else {
            return set_dnsd_err(cfg, "invalid --origin");
        }
        return true;
    }
    if flag == "--state-dir" {
        guard set_clean_state_dir(val, cfg.state_dir) else {
            return set_dnsd_err(cfg, "invalid --state-dir");
        }
        return true;
    }
    return false;
}

fn apply_dnsd_num_opt(flag: const u8[:], val: const u8[:], cfg: DnsdConfig&) -> bool {
    let num, ok = core::parse_i64_dec(val);
    guard ok && num >= 0 else {
        return set_dnsd_err(cfg, "invalid numeric option");
    }
    if flag == "--max-steps" {
        cfg.max_steps = num;
        return true;
    }
    if flag == "--max-requests" {
        cfg.max_requests = num;
        return true;
    }
    if flag == "--idle-timeout-ms" || flag == "--idle-ms" {
        guard num <= DNSD_MAX_IDLE_MS else {
            return set_dnsd_err(cfg, "invalid --idle-timeout-ms");
        }
        cfg.idle_timeout_ms = num;
        return true;
    }
    if flag == "--http-timeout-ms" {
        guard num > 0 && num <= 60000 else {
            return set_dnsd_err(cfg, "invalid --http-timeout-ms");
        }
        cfg.http_timeout_ms = num as u32;
        return true;
    }
    if flag == "--ttl" {
        guard num >= 1 && num <= 86400 else {
            return set_dnsd_err(cfg, "invalid --ttl");
        }
        cfg.default_ttl = num as u32;
        return true;
    }
    return false;
}

// Parses one standalone CLI flag or positional subcommand (`0`=none, `1`=continue, `2`=exit).
fn apply_dnsd_mode_arg(arg: const u8[:], is_first: bool, cfg: DnsdConfig&) -> i64 {
    if arg == "--help" || arg == "-h" || (is_first && arg == "help") {
        cfg.cmd = DnsdCmd.Help;
        return 2;
    }
    if arg == "--version" || arg == "-V" || (is_first && arg == "version") {
        cfg.cmd = DnsdCmd.Version;
        return 2;
    }
    if arg == "--self-test" || (is_first && arg == "doctor") {
        cfg.cmd = DnsdCmd.Doctor;
        return 1;
    }
    if is_first && arg == "serve" {
        cfg.cmd = DnsdCmd.Serve;
        return 1;
    }
    return 0;
}

// Parses `iroh_dnsd` CLI arguments into `cfg`.
//
// Example:
//   parse_dnsd_args(cfg) -> true
fn parse_dnsd_args(cfg: DnsdConfig&) -> bool {
    let argc = arg_count();
    var flag: u8[>..] = [];
    var val:  u8[>..] = [];
    var i:    i64     = 1;
    while i < argc {
        flag.clear();
        arg(i, flag);
        let mode_rc = apply_dnsd_mode_arg(flag[..], i == 1, cfg);
        if mode_rc == 2 { return true; }
        if mode_rc == 1 { i += 1; continue; }
        guard i + 1 < argc else { return set_dnsd_err(cfg, "missing option value"); }
        val.clear();
        arg(i + 1, val);
        if apply_dnsd_kv_opt(flag[..], val[..], cfg) || apply_dnsd_num_opt(flag[..], val[..], cfg) {
            i += 2;
            continue;
        }
        return set_dnsd_err(cfg, "unknown CLI option");
    }
    return true;
}

fn print_dnsd_help() {
    write_stdout("Usage: iroh_dnsd [serve|doctor|help|version] [OPTIONS]\n");
    write_stdout("  --http-bind <ip:port>    HTTP/DoH/Pkarr bind (default 127.0.0.1:8080)\n");
    write_stdout("  --dns-bind <ip:port>     UDP DNS bind address (default 127.0.0.1:5353)\n");
    write_stdout("  --origin <domain>        Authoritative origin (default dns.iroh.local)\n");
    write_stdout("  --state-dir <dir>        Persistent directory for <z32>.pkarr files\n");
    write_stdout("  --ttl <sec>              Authoritative DNS TXT TTL (default 30)\n");
    write_stdout("  --max-steps <n>          Exit after n loop iterations (0 = unbounded)\n");
    write_stdout("  --max-requests <n>       Exit cleanly after n handled requests\n");
    write_stdout("  --idle-timeout-ms <ms>   Exit cleanly after idle timeout (0 = disabled)\n");
    write_stdout("  --self-test              Run in-process Pkarr + DNS persistence self-test\n");
}

struct DnsQueryMeta {
    tx_id:  u16       = 0,
    rd_bit: u16       = 0,
    qtype:  u16       = 0,
    qclass: u16       = 0,
    qname:  u8[..256] = [],
}

// DNS query metadata parsed from a single-question RFC 1035 packet.

// Extracts the zone-relative prefix and zone status from `cq` under `origin`.
//
// Example:
//   extract_zone_prefix("_iroh.abc.dns.iroh.local", "dns.iroh.local") -> ("_iroh.abc", EndpointTxt)
fn extract_zone_prefix(cq: const u8[:], origin: const u8[:]) -> const u8[:], QnameMatchKind {
    if cq.len == 0 { return "", QnameMatchKind.OutOfZone; }
    if core::eq_ascii_fold(cq, origin) { return "", QnameMatchKind.ZoneApex; }
    guard origin.len >= 0 && origin.len < cq.len else { return "", QnameMatchKind.OutOfZone; }
    let split_at = cq.len - origin.len;
    guard split_at >= 2 && split_at <= cq.len else { return "", QnameMatchKind.OutOfZone; }
    let dot_pref = cq[..split_at];
    if dot_pref[dot_pref.len - 1] != '.' || !core::eq_ascii_fold(cq[split_at..], origin) {
        return "", QnameMatchKind.OutOfZone;
    }
    return dot_pref[..dot_pref.len - 1], QnameMatchKind.EndpointTxt;
}

// Extracts the single endpoint label from `_iroh.<label>` or `<label>`.
//
// Example:
//   extract_endpoint_label("_iroh.abc") -> ("abc", true)
fn extract_endpoint_label(prefix: const u8[:]) -> const u8[:], bool {
    let first, second, has_dot = core::split_once_byte(prefix, '.');
    if !has_dot { return prefix, true; }
    guard core::eq_ascii_fold(first, il::IROH_TXT_NAME) else { return "", false; }
    return second, !core::contains_byte(second, '.');
}

// Parses a case-folded z-base-32 `EndpointId` label.
//
// Example:
//   parse_z32_folded("<52-z32>", id) -> true
fn parse_z32_folded(cand: const u8[:], out_id: ib::EndpointId&) -> bool {
    guard cand.len == ib::ENDPOINT_ID_Z32_LEN else { return false; }
    var z32_lo: u8[..64] = [];
    for b in cand { let _ = z32_lo.try_push(core::to_lower_ascii_byte(b)); }
    let parsed_id, ok_id = ib::parse_z32(z32_lo[..]);
    guard ok_id else { return false; }
    out_id = parsed_id;
    return true;
}

// Extracts an `EndpointId` from `_iroh.<z32>.<origin>` or `<z32>.<origin>` DNS query names.
//
// Example:
//   extract_z32_from_qname("_iroh.<52-z32>.dns.iroh.local", "dns.iroh.local", id) -> EndpointTxt
fn extract_z32_from_qname(
    qname:  const u8[:],
    origin: const u8[:],
    out_id: ib::EndpointId&,
) -> QnameMatchKind {
    let cq = il::strip_trailing_dot_slice(qname);
    let prefix, zone_kind = extract_zone_prefix(cq, origin);
    if zone_kind != QnameMatchKind.EndpointTxt { return zone_kind; }
    let cand, ok_label = extract_endpoint_label(prefix);
    guard ok_label else { return QnameMatchKind.OutOfZone; }
    guard parse_z32_folded(cand, out_id) else { return QnameMatchKind.InvalidEndpoint; }
    return QnameMatchKind.EndpointTxt;
}

// Extracts TXT records from a verified `PkarrSignedPacket` (`_iroh.<z32>` or `<z32>`).
//
// Example:
//   extract_pkt_txt_records(pkt, txt_list) -> true
fn extract_pkt_txt_records(
    pkt:      const il::PkarrSignedPacket&,
    out_vals: il::TxtStringList&,
) -> bool {
    out_vals.items.clear();
    var owner: u8[..128] = [];
    guard il::build_pkarr_owner_name(pkt.public_key, owner) else {
        return false;
    }
    var rcode: u8 = 0;
    guard il::extract_txt_dns_records(pkt.dns_packet[..], owner[..], out_vals, rcode) else {
        return false;
    }
    if out_vals.items.len == 0 {
        var z32: u8[..64] = [];
        if ib::format_z32(pkt.public_key, z32) {
            let _ = il::extract_txt_dns_records(pkt.dns_packet[..], z32[..], out_vals, rcode);
        }
    }
    return rcode == rfc::DNS_RCODE_NOERROR;
}

// Parses a standard single-question RFC 1035 DNS query header and question into `out_meta`.
//
// Example:
//   parse_dns_query_meta(query_bytes, meta) -> true
fn parse_dns_query_meta(req: const u8[:], out_meta: DnsQueryMeta&) -> bool {
    out_meta = DnsQueryMeta { .. };
    guard req.len >= rfc::DNS_HEADER_LEN && req.len <= DNSD_MAX_DNS_WIRE else {
        return false;
    }
    let req_flags = core::read_be_u16(req, 2);
    let is_query = (req_flags & 0x8000) == 0;
    let opcode = (req_flags >> 11) & 0x0F;
    let qdcount = core::read_be_u16(req, 4);
    guard is_query && opcode == 0 && qdcount == 1 else {
        return false;
    }
    var idx:   i64       = rfc::DNS_HEADER_LEN;
    var qname: u8[..256] = [];
    guard dns::decode_name(req, idx, qname) && idx + 4 <= req.len else {
        return false;
    }
    out_meta.tx_id = core::read_be_u16(req, 0);
    out_meta.rd_bit = req_flags & rfc::DNS_FLAG_RD;
    out_meta.qtype = core::read_be_u16(req, idx);
    out_meta.qclass = core::read_be_u16(req, idx + 2);
    return out_meta.qname.try_set(qname[..]);
}

fn encode_dns_qname<B>(qname: const u8[:], out: B&) -> bool {
    if qname.len == 0 {
        return out.try_push(0);
    }
    return il::encode_iroh_dns_name(qname, out);
}

fn append_dns_txt_rr<B>(txt_val: const u8[:], ttl: u32, out: B&) -> bool {
    let nchunks: i64 = if txt_val.len == 0 { 1 } else { (txt_val.len + 254) / 255 };
    let rdlen = txt_val.len + nchunks;
    guard rdlen <= 65535 else {
        return false;
    }
    var hdr: u8[12] = [0; 12];
    hdr[0] = rfc::DNS_POINTER_TAG;
    hdr[1] = 12;
    core::write_be_u16_at(hdr[..], 2, il::DNS_QTYPE_TXT);
    core::write_be_u16_at(hdr[..], 4, rfc::DNS_QCLASS_IN);
    core::write_be_u32_at(hdr[..], 6, ttl);
    core::write_be_u16_at(hdr[..], 10, rdlen as u16);
    return out.try_append(hdr[..]) && il::append_txt_chunks(txt_val, out);
}

fn build_dns_error_packet<B>(tx_id: u16, rd_bit: u16, rcode: u8, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed {
        out.resize(mark);
    };
    var hdr: u8[12] = [0; 12];
    core::write_be_u16_at(hdr[..], 0, tx_id);
    core::write_be_u16_at(hdr[..], 2, 0x8400 | rd_bit | (rcode as u16));
    guard out.try_append(hdr[..]) else {
        return false;
    }
    committed = true;
    return true;
}

fn build_dns_response_packet<B>(
    meta:  const DnsQueryMeta&,
    rcode: u8,
    vals:  const il::TxtStringList&,
    ttl:   u32,
    out:   B&,
) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed {
        out.resize(mark);
    };
    var hdr: u8[12] = [0; 12];
    core::write_be_u16_at(hdr[..], 0, meta.tx_id);
    core::write_be_u16_at(hdr[..], 2, 0x8400 | meta.rd_bit | (rcode as u16));
    core::write_be_u16_at(hdr[..], 4, 1);
    core::write_be_u16_at(hdr[..], 6, vals.items.len as u16);
    guard out.try_append(hdr[..]) && encode_dns_qname(meta.qname[..], out) else {
        return false;
    }
    var qt: u8[4] = [0; 4];
    core::write_be_u16_at(qt[..], 0, meta.qtype);
    core::write_be_u16_at(qt[..], 2, meta.qclass);
    guard out.try_append(qt[..]) else {
        return false;
    }
    for i in vals.items.len {
        let item .= vals.items[i];
        guard append_dns_txt_rr(item[..], ttl, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

fn resolve_dns_query<B>(
    req:      const u8[:],
    store:    const il::PkarrStore&,
    cfg:      const DnsdConfig&,
    metrics:  DnsdMetrics&,
    out_resp: B&,
) -> bool {
    out_resp.clear();
    guard req.len >= rfc::DNS_HEADER_LEN && req.len <= DNSD_MAX_DNS_WIRE else {
        return false;
    }
    var meta = DnsQueryMeta { .. };
    guard parse_dns_query_meta(req, meta) else {
        let tx_id = core::read_be_u16(req, 0);
        let rd_bit = core::read_be_u16(req, 2) & rfc::DNS_FLAG_RD;
        return build_dns_error_packet(tx_id, rd_bit, rfc::DNS_RCODE_FORMERR, out_resp);
    }
    var target_id = ib::EndpointId { .. };
    var vals = il::TxtStringList { .. };
    let match_kind = extract_z32_from_qname(meta.qname[..], cfg.origin[..], target_id);
    if match_kind == QnameMatchKind.ZoneApex {
        return build_dns_response_packet(
            meta, rfc::DNS_RCODE_NOERROR, vals, cfg.default_ttl, out_resp,
        );
    }
    if match_kind != QnameMatchKind.EndpointTxt {
        metrics.dns_nxdomain += 1;
        return build_dns_response_packet(
            meta, rfc::DNS_RCODE_NXDOMAIN, vals, cfg.default_ttl, out_resp,
        );
    }
    let idx = il::find_pkarr_idx(store, target_id);
    if idx < 0 || idx >= store.entries.len {
        metrics.dns_nxdomain += 1;
        return build_dns_response_packet(
            meta, rfc::DNS_RCODE_NXDOMAIN, vals, cfg.default_ttl, out_resp,
        );
    }
    let entry .= store.entries[idx];
    let want_in = meta.qclass == rfc::DNS_QCLASS_IN || meta.qclass == DNS_QCLASS_ANY;
    let want_txt = meta.qtype == il::DNS_QTYPE_TXT || meta.qtype == DNS_QTYPE_ANY;
    if want_in && want_txt {
        guard extract_pkt_txt_records(entry.pkt, vals) else {
            return build_dns_response_packet(
                meta, rfc::DNS_RCODE_SERVFAIL, vals, cfg.default_ttl, out_resp,
            );
        }
    }
    if build_dns_response_packet(meta, rfc::DNS_RCODE_NOERROR, vals, cfg.default_ttl, out_resp) {
        return true;
    }
    return build_dns_error_packet(meta.tx_id, meta.rd_bit, rfc::DNS_RCODE_SERVFAIL, out_resp);
}

fn try_append_http_chunk(
    raw:      u8[..6144]&,
    chunk:    const u8[:],
    hdr_end:  i64&,
    body_len: i64&,
) -> bool {
    guard raw.try_append(chunk) else {
        return false;
    }
    if hdr_end < 0 {
        let pos = core::fast_find_crlfcrlf(raw[..]);
        if pos >= 0 && pos <= raw.len - 4 {
            let end = pos + 4;
            hdr_end = end;
            var ok_cl = false;
            body_len, ok_cl = il::parse_content_length_hdr(raw[..end], DNSD_MAX_HTTP_BODY);
            guard ok_cl else {
                return false;
            }
        } else if raw.len >= DNSD_MAX_HTTP_HEAD {
            return false;
        }
    }
    return true;
}

fn read_bounded_http_request(
    fd:         i64,
    out_head:   u8[..4096]&,
    out_body:   u8[..2048]&,
    timeout_ms: u32,
) -> bool {
    out_head.clear();
    out_body.clear();
    var raw:      u8[..6144] = [];
    var chunk:    u8[1024]   = [0; 1024];
    var hdr_end:  i64        = -1;
    var body_len: i64        = 0;
    let deadline_ns: i64 = clock_ns() + ((timeout_ms as i64) * 1000000);

    for _ in 128 {
        let n = net::tcp_recv_slice(fd, chunk[..], 20);
        if n == 0 || n == -1 {
            break;
        }
        if n == -2 {
            guard clock_ns() < deadline_ns else {
                return false;
            }
            continue;
        }
        guard n > 0 && n <= chunk.len else { return false; }
        guard try_append_http_chunk(raw, chunk[..n], hdr_end, body_len) else {
            return false;
        }
        if hdr_end >= 0 && body_len >= 0 && hdr_end <= raw.len && raw.len - hdr_end >= body_len {
            let head_s = raw[..hdr_end];
            let tail = raw[hdr_end..];
            guard body_len <= tail.len else { return false; }
            return out_head.try_set(head_s) && out_body.try_set(tail[..body_len]);
        }
        guard clock_ns() < deadline_ns else {
            return false;
        }
    }
    return false;
}

fn is_dns_message_ctype(head: const u8[:]) -> bool {
    let val, cnt = realtime::find_http1_header_counted(head, "Content-Type");
    guard cnt == 1 else {
        return false;
    }
    let media, _, has_semi = core::split_once_byte(val, ';');
    let raw_type = if has_semi { media } else { val };
    return core::eq_ascii_fold(core::trim_lws(raw_type), rfc::DOH_CONTENT_TYPE);
}

fn handle_doh_post(
    tr:      net::Transport,
    head:    const u8[:],
    body:    const u8[:],
    store:   const il::PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    guard is_dns_message_ctype(head) else {
        il::send_simple_http_resp(
            tr, "415 Unsupported Media Type", "text/plain", "", "expected application/dns-message\n",
        );
        return;
    }
    guard body.len >= rfc::DNS_HEADER_LEN && body.len <= DNSD_MAX_DNS_WIRE else {
        il::send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid dns body\n");
        return;
    }
    var dns_resp: u8[..1500] = [];
    guard resolve_dns_query(body, store, cfg, metrics, dns_resp) else {
        il::send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid dns query\n");
        return;
    }
    metrics.dns_doh_queries += 1;
    il::send_simple_http_resp(tr, "200 OK", rfc::DOH_CONTENT_TYPE, "", dns_resp[..]);
}

fn handle_doh_get(
    tr:      net::Transport,
    query:   const u8[:],
    store:   const il::PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    var b64_buf: u8[..2048] = [];
    let m = core::get_query_param_fast(query, "dns", b64_buf);
    var dns_req: u8[..1500] = [];
    guard m == core::QueryParamMatch.Value && b64_buf.len > 0 else {
        il::send_simple_http_resp(
            tr, "400 Bad Request", "text/plain", "", "missing dns query param\n",
        );
        return;
    }
    guard core::base64url_decode(b64_buf[..], dns_req) &&
        dns_req.len >= rfc::DNS_HEADER_LEN else {
        il::send_simple_http_resp(
            tr, "400 Bad Request", "text/plain", "", "invalid base64url dns\n",
        );
        return;
    }
    var dns_resp: u8[..1500] = [];
    guard resolve_dns_query(dns_req[..], store, cfg, metrics, dns_resp) else {
        il::send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid dns query\n");
        return;
    }
    metrics.dns_doh_queries += 1;
    il::send_simple_http_resp(tr, "200 OK", rfc::DOH_CONTENT_TYPE, "", dns_resp[..]);
}

fn append_prom_metric(
    out:   u8[..4096]&,
    name:  const u8[:],
    mtype: const u8[:],
    help:  const u8[:],
    val:   u64,
) -> bool {
    var line: u8[..256] = [];
    format(
        line,
        "# HELP ",
        name,
        " ",
        help,
        "\n# TYPE ",
        name,
        " ",
        mtype,
        "\n",
        name,
        " ",
        val,
        "\n",
    );
    return out.try_append(line[..]);
}

fn format_prometheus_metrics(
    store:   const il::PkarrStore&,
    metrics: const DnsdMetrics&,
    out:     u8[..4096]&,
) -> bool {
    out.clear();
    let rec_cnt = store.entries.len as u64;
    return append_prom_metric(
        out, "iroh_dnsd_pkarr_records", "gauge", "Stored Pkarr records", rec_cnt,
    ) &&
        append_prom_metric(
            out, "iroh_dnsd_pkarr_puts_total", "counter", "Verified Pkarr PUTs", metrics.pkarr.puts,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_pkarr_put_errors_total",
            "counter",
            "Rejected Pkarr PUTs",
            metrics.pkarr.put_errors,
        ) &&
        append_prom_metric(
            out, "iroh_dnsd_pkarr_gets_total", "counter", "Pkarr GET hits", metrics.pkarr.gets,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_dns_udp_queries_total",
            "counter",
            "UDP DNS queries answered",
            metrics.dns_udp_queries,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_dns_doh_queries_total",
            "counter",
            "DoH DNS queries answered",
            metrics.dns_doh_queries,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_dns_nxdomain_total",
            "counter",
            "Authoritative NXDOMAIN answers",
            metrics.dns_nxdomain,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_dns_udp_recv_errors_total",
            "counter",
            "UDP recv errors (e.g. WSAECONNRESET)",
            metrics.dns_udp_recv_errors,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_http_requests_total",
            "counter",
            "HTTP requests processed",
            metrics.http_requests,
        );
}

fn dispatch_http_request(
    tr:      net::Transport,
    method:  const u8[:],
    path:    const u8[:],
    query:   const u8[:],
    head:    const u8[:],
    body:    const u8[:],
    store:   il::PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    metrics.http_requests += 1;
    if method == "GET" && path == "/healthz" {
        il::send_simple_http_resp(tr, "200 OK", "application/json", "", DNSD_HEALTHZ_JSON);
        return;
    }
    if method == "GET" && path == "/metrics" {
        var m_body: u8[..4096] = [];
        let ok_m = format_prometheus_metrics(store, metrics, m_body);
        il::handle_metrics_req(tr, ok_m, m_body[..]);
        return;
    }
    if method == "GET" && (path == "/" || path == "/index.html") {
        il::send_simple_http_resp(tr, "200 OK", "text/plain", "", "iroh-dnsd\n");
        return;
    }
    if path == "/dns-query" {
        if method == "POST" {
            handle_doh_post(tr, head, body, store, cfg, metrics);
        } else if method == "GET" {
            handle_doh_get(tr, query, store, cfg, metrics);
        } else {
            il::send_simple_http_resp(
                tr, "405 Method Not Allowed", "text/plain", "", "method not allowed\n",
            );
        }
        return;
    }
    let z32, ok_pk = path.strip_prefix("/pkarr/");
    if ok_pk && z32.len > 0 {
        il::handle_pkarr_route(tr, method, z32, body, store, metrics.pkarr);
        return;
    }
    il::send_simple_http_resp(tr, "404 Not Found", "text/plain", "", "not found\n");
}

fn handle_http_conn(
    fd:      i64,
    store:   il::PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    var head:   u8[..4096] = [];
    var body:   u8[..2048] = [];
    var method: u8[..16]   = [];
    var path:   u8[..256]  = [];
    var query:  u8[..2048] = [];
    let tr = net::Transport.Tcp { fd: fd };
    if read_bounded_http_request(fd, head, body, cfg.http_timeout_ms) {
        if il::parse_http_req_line(head[..], method, path, query) {
            dispatch_http_request(
                tr, method[..], path[..], query[..], head[..], body[..], store, cfg, metrics,
            );
        } else {
            il::send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "bad request\n");
        }
    }
    net::tcp_close(fd);
}

fn step_udp_dns_socket(
    dns_fd:      i64,
    store:       const il::PkarrStore&,
    cfg:         const DnsdConfig&,
    metrics:     DnsdMetrics&,
    req_cnt:     i64&,
    last_act_ns: i64&,
) -> i64 {
    var pkt:        u8[1500]   = [0; 1500];
    var src_ip:     u8[128]    = [0; 128];
    var resp:       u8[..1500] = [];
    var src_ip_len: i32        = 0;
    var src_port:   u16        = 0;
    var served:     i64        = 0;

    for _ in 16 {
        let n = net::udp_recvfrom_dual(dns_fd, pkt[..], src_ip[..], src_ip_len, src_port);
        if n == -2 {
            break;
        }
        if n < 0 {
            metrics.dns_udp_recv_errors += 1;
            break;
        }
        let ip_len = src_ip_len as i64;
        if n >= rfc::DNS_HEADER_LEN && n <= pkt.len && ip_len > 0 && ip_len <= src_ip.len {
            if resolve_dns_query(pkt[..n], store, cfg, metrics, resp) && resp.len > 0 {
                let _ = net::udp_sendto_dual(dns_fd, resp[..], src_ip[..ip_len], src_port);
            }
            metrics.dns_udp_queries += 1;
            served += 1;
            req_cnt += 1;
            last_act_ns = clock_ns();
        }
    }
    return served;
}

fn dnsd_should_stop(
    cfg:         const DnsdConfig&,
    step:        i64,
    req_cnt:     i64,
    last_act_ns: i64,
) -> bool {
    if cfg.max_steps > 0 && step >= cfg.max_steps {
        return true;
    }
    if cfg.max_requests > 0 && req_cnt >= cfg.max_requests {
        return true;
    }
    if cfg.idle_timeout_ms > 0 {
        guard cfg.idle_timeout_ms <= DNSD_MAX_IDLE_MS else {
            return true;
        }
        let now_ns = clock_ns();
        let idle_ns = cfg.idle_timeout_ms * 1000000;
        if now_ns >= last_act_ns && now_ns - last_act_ns >= idle_ns {
            return true;
        }
    }
    return false;
}

fn dnsd_step_once(
    http_fd:     i64,
    dns_fd:      i64,
    cfg:         const DnsdConfig&,
    store:       il::PkarrStore&,
    metrics:     DnsdMetrics&,
    req_cnt:     i64&,
    last_act_ns: i64&,
) {
    let udp_served = step_udp_dns_socket(dns_fd, store, cfg, metrics, req_cnt, last_act_ns);
    let accept_tmo: u32 = if udp_served > 0 { 1 } else { 5 };
    let cfd = net::tcp_accept(http_fd, accept_tmo);
    if cfd > 0 {
        handle_http_conn(cfd, store, cfg, metrics);
        req_cnt += 1;
        last_act_ns = clock_ns();
    }
}

fn run_dnsd_loop(
    http_fd: i64,
    dns_fd:  i64,
    cfg:     const DnsdConfig&,
    store:   il::PkarrStore&,
) {
    var metrics = DnsdMetrics { .. };
    var step:        i64 = 0;
    var req_cnt:     i64 = 0;
    var last_act_ns: i64 = clock_ns();

    while true {
        dnsd_step_once(http_fd, dns_fd, cfg, store, metrics, req_cnt, last_act_ns);
        step += 1;
        if dnsd_should_stop(cfg, step, req_cnt, last_act_ns) {
            break;
        }
    }
}

fn make_temp_dnsd_dir(out_dir: u8[..256]&) -> bool {
    out_dir.clear();
    var tmp_base: u8[>..] = [];
    if !env("TEMP", tmp_base) {
        tmp_base.clear();
        if !env("TMPDIR", tmp_base) {
            tmp_base.clear();
            tmp_base.append(".lit/cache");
        }
    }
    var rnd: u8[8] = [0; 8];
    guard core::csprng_fill(rnd[..]) else {
        return false;
    }
    var raw_dir: u8[..256] = [];
    guard raw_dir.try_append(tmp_base[..]) else {
        return false;
    }
    if raw_dir.len > 0 && raw_dir[raw_dir.len - 1] != '/' && raw_dir[raw_dir.len - 1] != '\\' {
        guard raw_dir.try_push('/') else {
            return false;
        }
    }
    guard raw_dir.try_append("iroh_dnsd_doc_") && raw_dir.len + 16 <= 256 else {
        return false;
    }
    for i in 8 {
        core::format_u8_hex(rnd[i], raw_dir, false);
    }
    return set_clean_state_dir(raw_dir[..], out_dir);
}

fn doctor_check_dns_roundtrip(
    store: const il::PkarrStore&,
    cfg:   const DnsdConfig&,
    id:    const ib::EndpointId&,
) -> bool {
    var metrics = DnsdMetrics { .. };
    var qname: u8[..256] = [];
    guard il::build_iroh_lookup_qname(id, cfg.origin[..], qname) else {
        return false;
    }
    var qwire: u8[..512] = [];
    guard il::build_dns_txt_query(qname[..], 0x4242, qwire) else {
        return false;
    }
    var rwire: u8[..1500] = [];
    guard resolve_dns_query(qwire[..], store, cfg, metrics, rwire) else {
        return false;
    }
    var info = il::EndpointInfo { .. };
    guard il::endpoint_info_from_txt_dns(qname[..], rwire[..], info) else {
        return false;
    }
    guard info.has_user_data && info.user_data.bytes[..] == "dnsd-doctor" else {
        return false;
    }
    var apex_q: u8[..256] = [];
    var z32:    u8[..64]  = [];
    guard ib::format_z32(id, z32) else {
        return false;
    }
    guard apex_q.try_append(z32[..]) &&
        apex_q.try_push('.') &&
        apex_q.try_append(cfg.origin[..]) else {
        return false;
    }
    var qwire2: u8[..512]  = [];
    var rwire2: u8[..1500] = [];
    guard il::build_dns_txt_query(apex_q[..], 0x4343, qwire2) &&
        resolve_dns_query(qwire2[..], store, cfg, metrics, rwire2) else {
        return false;
    }
    var vals = il::TxtStringList { .. };
    var rcode: u8 = 99;
    return il::extract_txt_dns_records(rwire2[..], apex_q[..], vals, rcode) &&
        rcode == rfc::DNS_RCODE_NOERROR &&
        vals.items.len > 0;
}

fn doctor_cleanup_temp(use_temp: bool, dir: const u8[:], pk_path: const u8[:]) {
    if !use_temp {
        return;
    }
    if pk_path.len > 0 && file_exists(pk_path) {
        let _ = delete_file(pk_path);
    }
    if dir.len > 0 && is_dir(dir) {
        let _ = delete_dir(dir);
    }
}

fn doctor_sign_sample(
    sk:      const ib::SecretKey&,
    id:      const ib::EndpointId&,
    out_pkt: il::PkarrSignedPacket&,
) -> bool {
    var info = il::EndpointInfo { endpoint_id: id, .. };
    let ip4, _ = core::parse_ip_addr("127.0.0.1");
    guard il::endpoint_info_add_ip(info, ip4, 4433) &&
        il::endpoint_info_set_user_data(info, "dnsd-doctor") else {
        return false;
    }
    return il::pkarr_sign_endpoint_info(sk, info, 30, 1712345678000000, out_pkt);
}

fn doctor_resolve_dir(cfg: const DnsdConfig&, out_dir: u8[..256]&) -> bool {
    if cfg.state_dir.len == 0 {
        return make_temp_dnsd_dir(out_dir);
    }
    return out_dir.try_set(cfg.state_dir[..]);
}

fn run_dnsd_doctor(cfg: const DnsdConfig&) -> bool {
    var bad_dir: u8[..256] = [];
    guard !set_clean_state_dir("../escape", bad_dir) else {
        return false;
    }
    var dir: u8[..256] = [];
    guard doctor_resolve_dir(cfg, dir) else {
        return false;
    }
    var sk, ok_sk = ib::secret_key_generate();
    defer ib::zeroize_secret_key(sk);
    guard ok_sk else {
        return false;
    }
    let id = ib::secret_key_public(sk);
    var z32:     u8[..64]  = [];
    var pk_path: u8[..384] = [];
    let use_temp = cfg.state_dir.len == 0;
    defer doctor_cleanup_temp(use_temp, dir[..], pk_path[..]);

    var store = il::PkarrStore { .. };
    var loaded: i64 = 0;
    guard ib::format_z32(id, z32) &&
        il::build_pkarr_file_path(dir[..], z32[..], pk_path) &&
        il::init_pkarr_store(dir[..], store, loaded) else {
        return false;
    }
    var pkt = il::PkarrSignedPacket { .. };
    guard doctor_sign_sample(sk, id, pkt) && il::upsert_pkarr_packet(store, id, pkt) else {
        return false;
    }
    var reloaded = il::PkarrStore { .. };
    guard il::init_pkarr_store(dir[..], reloaded, loaded) &&
        loaded >= 1 &&
        il::find_pkarr_idx(reloaded, id) >= 0 &&
        doctor_check_dns_roundtrip(reloaded, cfg, id) else {
        return false;
    }
    write_stdout("DNSD_DOCTOR_OK\n");
    flush_stdout();
    return true;
}

fn main() {
    var cfg = DnsdConfig { .. };
    if !parse_dnsd_args(cfg) {
        write_stderr(cfg.err_msg[..]);
        write_stderr("\n");
        exit(2);
    }
    if cfg.cmd == DnsdCmd.Help {
        print_dnsd_help();
        return;
    }
    if cfg.cmd == DnsdCmd.Version {
        write_stdout(DNSD_VERSION);
        return;
    }
    if cfg.cmd == DnsdCmd.Doctor {
        if !run_dnsd_doctor(cfg) {
            write_stderr("iroh_dnsd: doctor failed\n");
            exit(1);
        }
        return;
    }
    var store = il::PkarrStore { .. };
    var reloaded: i64 = 0;
    if !il::init_pkarr_store(
        cfg.state_dir[..],
        store,
        reloaded,
        il::PkarrStoreFormat.FullPacket,
        DNSD_MAX_PKARR_RECORDS,
    ) {
        write_stderr("iroh_dnsd: failed to initialize --state-dir\n");
        exit(1);
    }
    let http_fd = net::tcp_listen(cfg.http_ip[..], cfg.http_port, 128);
    if http_fd <= 0 {
        write_stderr("iroh_dnsd: failed to bind HTTP listener\n");
        exit(1);
    }
    defer net::tcp_close(http_fd);
    let dns_fd = net::udp_open_dual(cfg.dns_ip[..], cfg.dns_port, 0);
    if dns_fd <= 0 {
        write_stderr("iroh_dnsd: failed to bind DNS UDP socket\n");
        exit(1);
    }
    defer net::tcp_close(dns_fd);

    let actual_http = net::tcp_getsockname_port(http_fd);
    let actual_dns = net::tcp_getsockname_port(dns_fd);
    var banner: u8[..160] = [];
    format(
        banner,
        "READY_HTTP_PORT:",
        actual_http,
        "\nREADY_DNS_PORT:",
        actual_dns,
        "\nREADY_RELOADED:",
        reloaded,
        "\n",
    );
    write_stdout(banner[..]);
    flush_stdout();
    run_dnsd_loop(http_fd, dns_fd, cfg, store);
}
