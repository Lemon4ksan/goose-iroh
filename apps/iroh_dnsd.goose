// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone authoritative Pkarr + DNS (UDP & DoH RFC 8484) server binary.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import iroh from "..";

namespace core = wing_core;
namespace dns = wing_dns;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace il = iroh_lookup;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

const DNSD_VERSION:        const u8[:] = "iroh-dnsd 0.1.0\n";
const DNSD_DEFAULT_ORIGIN: const u8[:] = "dns.iroh.local";
const DNSD_DEFAULT_TTL:    u32         = 30;
const DNSD_MAX_HTTP_HEAD:  i64         = 4096;
const DNSD_MAX_HTTP_BODY:  i64         = 2048;
const DNSD_MAX_DNS_WIRE:   i64         = 1500;
const DNSD_PKARR_EXT:      const u8[:] = ".pkarr";
const DNSD_HEALTHZ_JSON:   const u8[:] = "{\"status\":\"ok\",\"service\":\"iroh-dnsd\"}";
const DNS_QCLASS_ANY:      u16         = 255;
const DNS_QTYPE_ANY:       u16         = 255;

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

struct PkarrStoredEntry {
    id:  ib::EndpointId        = ib::EndpointId { .. },
    pkt: il::PkarrSignedPacket = il::PkarrSignedPacket { .. },
}

struct PkarrStore {
    dir:     u8[..256]             = [],
    entries: PkarrStoredEntry[>..] = [],
}

struct DnsdMetrics {
    pkarr_puts:          u64 = 0,
    pkarr_put_errors:    u64 = 0,
    pkarr_gets:          u64 = 0,
    dns_udp_queries:     u64 = 0,
    dns_doh_queries:     u64 = 0,
    dns_nxdomain:        u64 = 0,
    dns_udp_recv_errors: u64 = 0,
    http_requests:       u64 = 0,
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
        guard close > 1 && close + 2 < raw.len && raw[close + 1] == ':' else {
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
//   parse_dnsd_args(["iroh_dnsd", "--http-bind", "127.0.0.1:0"], cfg) -> true
fn parse_dnsd_args<S>(argv: const S[:], cfg: DnsdConfig&) -> bool {
    let argc = argv.len;
    var i: i64 = 1;
    while i < argc {
        let arg = argv[i];
        let mode_rc = apply_dnsd_mode_arg(arg, i == 1, cfg);
        if mode_rc == 2 {
            return true;
        }
        if mode_rc == 1 {
            i += 1;
            continue;
        }
        guard i + 1 < argc else {
            return set_dnsd_err(cfg, "missing option value");
        }
        let val = argv[i + 1];
        if apply_dnsd_kv_opt(arg, val, cfg) || apply_dnsd_num_opt(arg, val, cfg) {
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

fn build_pkarr_file_path(dir: const u8[:], z32: const u8[:], out_path: u8[..384]&) -> bool {
    out_path.clear();
    guard dir.len > 0 && z32.len == ib::ENDPOINT_ID_Z32_LEN else {
        return false;
    }
    let mark = out_path.len;
    var committed = false;
    defer if !committed {
        out_path.resize(mark);
    };
    guard out_path.try_append(dir) else {
        return false;
    }
    if out_path[out_path.len - 1] != '/' {
        guard out_path.try_push('/') else {
            return false;
        }
    }
    guard out_path.try_append(z32) && out_path.try_append(DNSD_PKARR_EXT) else {
        return false;
    }
    committed = true;
    return true;
}

fn find_pkarr_idx(store: const PkarrStore&, id: const ib::EndpointId&) -> i64 {
    for i in store.entries.len {
        if core::ct_eq_bytes(store.entries[i].id.bytes[..], id.bytes[..]) {
            return i;
        }
    }
    return -1;
}

fn persist_pkarr_to_disk(
    store: const PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const il::PkarrSignedPacket&,
) -> bool {
    if store.dir.len == 0 {
        return true;
    }
    var z32: u8[..64] = [];
    guard ib::format_z32(id, z32) else {
        return false;
    }
    var path: u8[..384] = [];
    guard build_pkarr_file_path(store.dir[..], z32[..], path) else {
        return false;
    }
    var wire: u8[..1104] = [];
    guard il::pkarr_packet_to_bytes(pkt, wire) else {
        return false;
    }
    return write_file_atomic(path[..], wire[..]);
}

fn upsert_pkarr_memory(
    store: PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const il::PkarrSignedPacket&,
) {
    let idx = find_pkarr_idx(store, id);
    if idx >= 0 {
        if pkt.timestamp_us > store.entries[idx].pkt.timestamp_us {
            store.entries[idx].pkt = pkt;
        }
        return;
    }
    store.entries.push(PkarrStoredEntry { id: id, pkt: pkt });
}

fn upsert_pkarr_packet(
    store: PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const il::PkarrSignedPacket&,
) -> bool {
    let idx = find_pkarr_idx(store, id);
    if idx >= 0 && pkt.timestamp_us <= store.entries[idx].pkt.timestamp_us {
        return true;
    }
    guard persist_pkarr_to_disk(store, id, pkt) else {
        return false;
    }
    upsert_pkarr_memory(store, id, pkt);
    return true;
}

fn load_pkarr_from_file(
    dir:   const u8[:],
    stem:  const u8[:],
    raw:   u8[>..]&,
    store: PkarrStore&,
) -> bool {
    let file_id, ok_id = ib::parse_z32(stem);
    guard ok_id else {
        return false;
    }
    var path: u8[..384] = [];
    guard build_pkarr_file_path(dir, stem, path) && file_exists(path[..]) else {
        return false;
    }
    raw.clear();
    guard read_file(path[..], raw) else {
        return false;
    }
    guard raw.len >= il::PKARR_HEADER_SIZE && raw.len <= il::PKARR_MAX_PACKET_SIZE else {
        return false;
    }
    let pkt, ok_pkt = il::pkarr_packet_from_bytes(raw[..]);
    guard ok_pkt &&
        pkt.dns_packet.len >= rfc::DNS_HEADER_LEN &&
        core::ct_eq_bytes(pkt.public_key.bytes[..], file_id.bytes[..]) else {
        return false;
    }
    upsert_pkarr_memory(store, file_id, pkt);
    return true;
}

fn process_pkarr_dir_entry(
    entry_raw:  const u8[:],
    raw:        u8[>..]&,
    store:      PkarrStore&,
    out_loaded: i64&,
) {
    let entry = if entry_raw.len > 0 && entry_raw[entry_raw.len - 1] == '\r' {
        entry_raw[..entry_raw.len - 1]
    } else {
        entry_raw
    };
    let stem, is_pkarr = core::strip_suffix(entry, DNSD_PKARR_EXT);
    guard is_pkarr && stem.len == ib::ENDPOINT_ID_Z32_LEN else {
        return;
    }
    if load_pkarr_from_file(store.dir[..], stem, raw, store) {
        out_loaded += 1;
    }
}

fn init_pkarr_store(dir: const u8[:], store: PkarrStore&, out_loaded: i64&) -> bool {
    store = PkarrStore { .. };
    out_loaded = 0;
    if dir.len == 0 {
        return true;
    }
    guard store.dir.try_set(dir) else {
        return false;
    }
    guard is_dir(store.dir[..]) || make_dir(store.dir[..]) else {
        return false;
    }
    guard is_dir(store.dir[..]) else {
        return false;
    }
    var listing: u8[>..] = [];
    guard list_dir(store.dir[..], listing) else {
        return false;
    }
    var raw: u8[>..] = [];
    var tok = core::make_byte_tokenizer(listing[..], '\n');
    while true {
        let entry_raw, ok_tok = core::token_next(tok);
        if !ok_tok {
            break;
        }
        process_pkarr_dir_entry(entry_raw, raw, store, out_loaded);
    }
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
    var q_end = qname.len;
    while q_end > 0 && qname[q_end - 1] == '.' {
        q_end -= 1;
    }
    let cq = qname[..q_end];
    if cq.len == 0 {
        return QnameMatchKind.OutOfZone;
    }
    if core::eq_ascii_fold(cq, origin) {
        return QnameMatchKind.ZoneApex;
    }
    guard cq.len > origin.len + 1 else {
        return QnameMatchKind.OutOfZone;
    }
    let split_at = cq.len - origin.len - 1;
    if cq[split_at] != '.' || !core::eq_ascii_fold(cq[split_at + 1..], origin) {
        return QnameMatchKind.OutOfZone;
    }
    let prefix = cq[..split_at];
    let first, second, has_dot = core::split_once_byte(prefix, '.');
    var cand = prefix;
    if has_dot {
        guard core::eq_ascii_fold(first, il::IROH_TXT_NAME) else {
            return QnameMatchKind.OutOfZone;
        }
        guard !core::contains_byte(second, '.') else {
            return QnameMatchKind.OutOfZone;
        }
        cand = second;
    }
    guard cand.len == ib::ENDPOINT_ID_Z32_LEN else {
        return QnameMatchKind.InvalidEndpoint;
    }
    var z32_lo: u8[..64] = [];
    for b in cand {
        let _ = z32_lo.try_push(core::to_lower_ascii_byte(b));
    }
    let parsed_id, ok_id = ib::parse_z32(z32_lo[..]);
    guard ok_id else {
        return QnameMatchKind.InvalidEndpoint;
    }
    out_id = parsed_id;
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
    guard txt_val.len <= 255 else {
        return false;
    }
    var hdr: u8[12] = [0; 12];
    hdr[0] = rfc::DNS_POINTER_TAG;
    hdr[1] = 12;
    core::write_be_u16_at(hdr[..], 2, il::DNS_QTYPE_TXT);
    core::write_be_u16_at(hdr[..], 4, rfc::DNS_QCLASS_IN);
    core::write_be_u32_at(hdr[..], 6, ttl);
    core::write_be_u16_at(hdr[..], 10, (1 + txt_val.len) as u16);
    return out.try_append(hdr[..]) &&
        out.try_push(txt_val.len as u8) &&
        out.try_append(txt_val);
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
        guard append_dns_txt_rr(vals.items[i][..], ttl, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

fn resolve_dns_query<B>(
    req:      const u8[:],
    store:    const PkarrStore&,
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
    let idx = find_pkarr_idx(store, target_id);
    if idx < 0 {
        metrics.dns_nxdomain += 1;
        return build_dns_response_packet(
            meta, rfc::DNS_RCODE_NXDOMAIN, vals, cfg.default_ttl, out_resp,
        );
    }
    let want_in = meta.qclass == rfc::DNS_QCLASS_IN || meta.qclass == DNS_QCLASS_ANY;
    let want_txt = meta.qtype == il::DNS_QTYPE_TXT || meta.qtype == DNS_QTYPE_ANY;
    if want_in && want_txt {
        guard extract_pkt_txt_records(store.entries[idx].pkt, vals) else {
            return build_dns_response_packet(
                meta, rfc::DNS_RCODE_SERVFAIL, vals, cfg.default_ttl, out_resp,
            );
        }
    }
    return build_dns_response_packet(meta, rfc::DNS_RCODE_NOERROR, vals, cfg.default_ttl, out_resp);
}

fn send_http_raw(fd: i64, data: const u8[:]) -> bool {
    let total = data.len;
    var off: i64 = 0;
    while off < total {
        let sent = net::tcp_send(fd, data[off..]);
        guard sent > 0 else {
            return false;
        }
        off += sent;
    }
    return true;
}

fn send_simple_http_resp(
    fd:     i64,
    status: const u8[:],
    ctype:  const u8[:],
    body:   const u8[:],
) {
    var resp: u8[..4096] = [];
    guard resp.try_append("HTTP/1.1 ") && resp.try_append(status) else {
        return;
    }
    guard resp.try_append("\r\n") else {
        return;
    }
    if ctype.len > 0 {
        guard resp.try_append("Content-Type: ") && resp.try_append(ctype) else {
            return;
        }
        guard resp.try_append("\r\n") else {
            return;
        }
    }
    var cl_buf: u8[..64] = [];
    format(cl_buf, "Content-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
    guard resp.try_append(cl_buf[..]) && resp.try_append(body) else {
        return;
    }
    let _ = send_http_raw(fd, resp[..]);
}

// Parses `"METHOD /path[?query] HTTP/1.x\r\n..."` into bounded method, path, and query buffers.
//
// Example:
//   parse_http_req_line("GET /dns-query?dns=AAAB HTTP/1.1\r\n", m, p, q) -> true
fn parse_http_req_line(
    head:       const u8[:],
    out_method: u8[..16]&,
    out_path:   u8[..256]&,
    out_query:  u8[..2048]&,
) -> bool {
    out_method.clear();
    out_path.clear();
    out_query.clear();
    let first, _, ok_nl = core::split_once(head, "\r\n");
    let line = if ok_nl { first } else { head };
    let meth, rest, ok1 = core::split_once_byte(line, ' ');
    guard ok1 && meth.len > 0 else {
        return false;
    }
    let target, ver, ok2 = core::split_once_byte(rest, ' ');
    guard ok2 && core::starts_with(ver, "HTTP/1.") && target.len > 0 else {
        return false;
    }
    let clean_path, q_part, has_q = core::split_once_byte(target, '?');
    let p_slice = if has_q { clean_path } else { target };
    let q_slice = if has_q { q_part } else { target[..0] };
    guard out_method.try_set(meth) &&
        out_path.try_set(p_slice) &&
        out_query.try_set(q_slice) else {
        out_method.clear();
        out_path.clear();
        out_query.clear();
        return false;
    }
    return true;
}

// Parses a single `Content-Length` HTTP header, rejecting `Transfer-Encoding` and oversize bodies.
//
// Example:
//   parse_content_length_hdr("POST /dns-query HTTP/1.1\r\nContent-Length: 32\r\n") -> 32, true
fn parse_content_length_hdr(head: const u8[:]) -> i64, bool {
    let _, te_cnt = realtime::find_http1_header_counted(head, "Transfer-Encoding");
    guard te_cnt == 0 else {
        return 0, false;
    }
    let val, cnt = realtime::find_http1_header_counted(head, "Content-Length");
    if cnt == 0 {
        return 0, true;
    }
    guard cnt == 1 else {
        return 0, false;
    }
    let cl, ok = core::parse_i64_dec(val);
    guard ok && cl >= 0 && cl <= DNSD_MAX_HTTP_BODY else {
        return 0, false;
    }
    return cl, true;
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
        if pos >= 0 {
            hdr_end = pos + 4;
            var ok_cl = false;
            body_len, ok_cl = parse_content_length_hdr(raw[..hdr_end]);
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
        guard try_append_http_chunk(raw, chunk[..n], hdr_end, body_len) else {
            return false;
        }
        if hdr_end >= 0 && raw.len >= hdr_end + body_len {
            return out_head.try_set(raw[..hdr_end]) &&
                out_body.try_set(raw[hdr_end..hdr_end + body_len]);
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

fn handle_pkarr_route(
    fd:      i64,
    method:  const u8[:],
    z32:     const u8[:],
    body:    const u8[:],
    store:   PkarrStore&,
    metrics: DnsdMetrics&,
) {
    let id, ok_id = ib::parse_z32(z32);
    guard ok_id else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "invalid endpoint id\n");
        return;
    }
    if method == "PUT" {
        let pkt, ok_pkt = il::pkarr_packet_from_relay_payload(id, body);
        guard ok_pkt && pkt.dns_packet.len >= rfc::DNS_HEADER_LEN else {
            metrics.pkarr_put_errors += 1;
            send_simple_http_resp(fd, "400 Bad Request", "text/plain", "invalid pkarr body\n");
            return;
        }
        guard upsert_pkarr_packet(store, id, pkt) else {
            metrics.pkarr_put_errors += 1;
            send_simple_http_resp(
                fd, "500 Internal Server Error", "text/plain", "persist failed\n",
            );
            return;
        }
        metrics.pkarr_puts += 1;
        send_simple_http_resp(fd, "204 No Content", "", "");
        return;
    }
    if method == "GET" {
        let idx = find_pkarr_idx(store, id);
        guard idx >= 0 else {
            send_simple_http_resp(fd, "404 Not Found", "text/plain", "not found\n");
            return;
        }
        var payload: u8[..1072] = [];
        guard il::pkarr_packet_to_relay_payload(store.entries[idx].pkt, payload) else {
            send_simple_http_resp(
                fd, "500 Internal Server Error", "text/plain", "encode error\n",
            );
            return;
        }
        metrics.pkarr_gets += 1;
        send_simple_http_resp(
            fd, "200 OK", "application/x-pkarr-signed-packet", payload[..],
        );
        return;
    }
    send_simple_http_resp(fd, "405 Method Not Allowed", "text/plain", "method not allowed\n");
}

fn handle_doh_post(
    fd:      i64,
    head:    const u8[:],
    body:    const u8[:],
    store:   const PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    guard is_dns_message_ctype(head) else {
        send_simple_http_resp(
            fd, "415 Unsupported Media Type", "text/plain", "expected application/dns-message\n",
        );
        return;
    }
    guard body.len >= rfc::DNS_HEADER_LEN && body.len <= DNSD_MAX_DNS_WIRE else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "invalid dns body\n");
        return;
    }
    var dns_resp: u8[..1500] = [];
    guard resolve_dns_query(body, store, cfg, metrics, dns_resp) else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "invalid dns query\n");
        return;
    }
    metrics.dns_doh_queries += 1;
    send_simple_http_resp(fd, "200 OK", rfc::DOH_CONTENT_TYPE, dns_resp[..]);
}

fn handle_doh_get(
    fd:      i64,
    query:   const u8[:],
    store:   const PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    var b64_buf: u8[..2048] = [];
    let m = core::get_query_param_fast(query, "dns", b64_buf);
    var dns_req: u8[..1500] = [];
    guard m == core::QueryParamMatch.Value && b64_buf.len > 0 else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "missing dns query param\n");
        return;
    }
    guard core::base64url_decode(b64_buf[..], dns_req) &&
        dns_req.len >= rfc::DNS_HEADER_LEN else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "invalid base64url dns\n");
        return;
    }
    var dns_resp: u8[..1500] = [];
    guard resolve_dns_query(dns_req[..], store, cfg, metrics, dns_resp) else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "invalid dns query\n");
        return;
    }
    metrics.dns_doh_queries += 1;
    send_simple_http_resp(fd, "200 OK", rfc::DOH_CONTENT_TYPE, dns_resp[..]);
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
    store:   const PkarrStore&,
    metrics: const DnsdMetrics&,
    out:     u8[..4096]&,
) -> bool {
    out.clear();
    let rec_cnt = store.entries.len as u64;
    return append_prom_metric(
        out, "iroh_dnsd_pkarr_records", "gauge", "Stored Pkarr records", rec_cnt,
    ) &&
        append_prom_metric(
            out, "iroh_dnsd_pkarr_puts_total", "counter", "Verified Pkarr PUTs", metrics.pkarr_puts,
        ) &&
        append_prom_metric(
            out,
            "iroh_dnsd_pkarr_put_errors_total",
            "counter",
            "Rejected Pkarr PUTs",
            metrics.pkarr_put_errors,
        ) &&
        append_prom_metric(
            out, "iroh_dnsd_pkarr_gets_total", "counter", "Pkarr GET hits", metrics.pkarr_gets,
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

fn handle_metrics_req(fd: i64, store: const PkarrStore&, metrics: const DnsdMetrics&) {
    var body: u8[..4096] = [];
    guard format_prometheus_metrics(store, metrics, body) else {
        send_simple_http_resp(
            fd, "500 Internal Server Error", "text/plain", "metrics encode error\n",
        );
        return;
    }
    send_simple_http_resp(fd, "200 OK", "text/plain; version=0.0.4", body[..]);
}

fn dispatch_http_request(
    fd:      i64,
    method:  const u8[:],
    path:    const u8[:],
    query:   const u8[:],
    head:    const u8[:],
    body:    const u8[:],
    store:   PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    metrics.http_requests += 1;
    if method == "GET" && path == "/healthz" {
        send_simple_http_resp(fd, "200 OK", "application/json", DNSD_HEALTHZ_JSON);
        return;
    }
    if method == "GET" && path == "/metrics" {
        handle_metrics_req(fd, store, metrics);
        return;
    }
    if method == "GET" && (path == "/" || path == "/index.html") {
        send_simple_http_resp(fd, "200 OK", "text/plain", "iroh-dnsd\n");
        return;
    }
    if path == "/dns-query" {
        if method == "POST" {
            handle_doh_post(fd, head, body, store, cfg, metrics);
        } else if method == "GET" {
            handle_doh_get(fd, query, store, cfg, metrics);
        } else {
            send_simple_http_resp(
                fd, "405 Method Not Allowed", "text/plain", "method not allowed\n",
            );
        }
        return;
    }
    let z32, ok_pk = path.strip_prefix("/pkarr/");
    if ok_pk && z32.len > 0 {
        handle_pkarr_route(fd, method, z32, body, store, metrics);
        return;
    }
    send_simple_http_resp(fd, "404 Not Found", "text/plain", "not found\n");
}

fn handle_http_conn(
    fd:      i64,
    store:   PkarrStore&,
    cfg:     const DnsdConfig&,
    metrics: DnsdMetrics&,
) {
    var head:   u8[..4096] = [];
    var body:   u8[..2048] = [];
    var method: u8[..16]   = [];
    var path:   u8[..256]  = [];
    var query:  u8[..2048] = [];
    if read_bounded_http_request(fd, head, body, cfg.http_timeout_ms) {
        if parse_http_req_line(head[..], method, path, query) {
            dispatch_http_request(
                fd, method[..], path[..], query[..], head[..], body[..], store, cfg, metrics,
            );
        } else {
            send_simple_http_resp(fd, "400 Bad Request", "text/plain", "bad request\n");
        }
    }
    net::tcp_close(fd);
}

fn step_udp_dns_socket(
    dns_fd:      i64,
    store:       const PkarrStore&,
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
        if n >= rfc::DNS_HEADER_LEN && src_ip_len > 0 && src_ip_len <= 128 {
            if resolve_dns_query(pkt[..n], store, cfg, metrics, resp) && resp.len > 0 {
                let _ = net::udp_sendto_dual(dns_fd, resp[..], src_ip[..src_ip_len], src_port);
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
    store:       PkarrStore&,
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
    store:   PkarrStore&,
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
    store: const PkarrStore&,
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

    var store = PkarrStore { .. };
    var loaded: i64 = 0;
    guard ib::format_z32(id, z32) &&
        build_pkarr_file_path(dir[..], z32[..], pk_path) &&
        init_pkarr_store(dir[..], store, loaded) else {
        return false;
    }
    var pkt = il::PkarrSignedPacket { .. };
    guard doctor_sign_sample(sk, id, pkt) && upsert_pkarr_packet(store, id, pkt) else {
        return false;
    }
    var reloaded = PkarrStore { .. };
    guard init_pkarr_store(dir[..], reloaded, loaded) &&
        loaded >= 1 &&
        find_pkarr_idx(reloaded, id) >= 0 &&
        doctor_check_dns_roundtrip(reloaded, cfg, id) else {
        return false;
    }
    write_stdout("DNSD_DOCTOR_OK\n");
    flush_stdout();
    return true;
}

fn main() {
    let argv = args();
    var cfg = DnsdConfig { .. };
    if !parse_dnsd_args(argv, cfg) {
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
    var store = PkarrStore { .. };
    var reloaded: i64 = 0;
    if !init_pkarr_store(cfg.state_dir[..], store, reloaded) {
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
