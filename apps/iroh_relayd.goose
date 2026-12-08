// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone `iroh-relay` v2/v3 server binary with `/generate_204`, `/ping`, `/healthz`,
// `/metrics`, and `/pkarr`.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import iroh from "..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace ir = iroh_relay;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace tls = wing_tls;

const RELAYD_VERSION:           const u8[:] = "iroh-relayd 0.1.0\n";
const RELAYD_MAX_HTTP_HEAD:     i64         = 8192;
const RELAYD_MAX_HTTP_BODY:     i64         = 2048;
const RELAYD_MAX_PEM_BYTES:     i64         = 65536;
const RELAYD_MAX_PKARR_RECORDS: i64         = 256;
// Maximum on-disk relay pkarr payload (`<64 sig><8 ts><DNS>`, Iroh Pkarr wire cap).
const RELAYD_MAX_PKARR_WIRE_BYTES:     i64         = 1072;
const RELAYD_NO_CONTENT_CHALLENGE_HDR: const u8[:] = "X-Iroh-Challenge";
const RELAYD_NO_CONTENT_RESPONSE_HDR:  const u8[:] = "X-Iroh-Response";
const RELAYD_HEALTHZ_JSON:             const u8[:] =
    "{\"status\":\"ok\",\"service\":\"iroh-relayd\"}";

struct RelaydConfig {
    show_help:       bool                     = false,
    show_version:    bool                     = false,
    bind_ip:         u8[..64]                 = "127.0.0.1",
    bind_port:       u16                      = 3340,
    canonical_url:   u8[..256]                = [],
    auth_token:      u8[..256]                = [],
    tls_cert_path:   u8[..256]                = [],
    tls_key_path:    u8[..256]                = [],
    pkarr_dir:       u8[..256]                = [],
    min_version:     ir::RelayProtocolVersion = ir::RelayProtocolVersion.V2,
    max_steps:       i64                      = 0,
    max_requests:    i64                      = 0,
    idle_timeout_ms: u64                      = 0,
    http_timeout_ms: u32                      = 2000,
    err_msg:         u8[..256]                = [],
}

struct PkarrStoredEntry {
    id:  ib::EndpointId        = ib::EndpointId { .. },
    pkt: il::PkarrSignedPacket = il::PkarrSignedPacket { .. },
}

struct PkarrStore {
    dir:     u8[..256]             = [],
    entries: PkarrStoredEntry[>..] = [],
}

fn set_relayd_err(cfg: RelaydConfig&, msg: const u8[:]) -> bool {
    let _ = cfg.err_msg.try_set(msg);
    return false;
}

// Parses a relay protocol minimum version string (`v1`, `v2`, `v3`).
//
// Example:
//   parse_relay_min_version("v3") -> RelayProtocolVersion.V3, true
fn parse_relay_min_version(raw: const u8[:]) -> ir::RelayProtocolVersion, bool {
    if raw == "v1" || raw == "iroh-relay-v1" {
        return ir::RelayProtocolVersion.V1, true;
    }
    if raw == "v2" || raw == "iroh-relay-v2" {
        return ir::RelayProtocolVersion.V2, true;
    }
    if raw == "v3" || raw == "iroh-relay-v3" {
        return ir::RelayProtocolVersion.V3, true;
    }
    return ir::RelayProtocolVersion.V2, false;
}

fn is_path_sep_char(ch: u8) -> bool {
    return ch == '/' || ch == '\\';
}

fn is_forbidden_fs_byte(ch: u8) -> bool {
    if ch < 0x20 || ch == '?' || ch == '*' { return true; }
    return ch == '"' || ch == '<' || ch == '>' || ch == '|';
}

fn is_dotdot_segment(path: const u8[:], seg_start: i64, seg_end: i64) -> bool {
    return seg_end - seg_start == 2 && path[seg_start] == '.' && path[seg_start + 1] == '.';
}

fn has_safe_fs_segments(path: const u8[:], start: i64) -> bool {
    var seg_start = start;
    for i in start..path.len {
        let ch = path[i];
        guard !is_forbidden_fs_byte(ch) && ch != ':' else { return false; }
        if !is_path_sep_char(ch) { continue; }
        guard !is_dotdot_segment(path, seg_start, i) else { return false; }
        seg_start = i + 1;
    }
    return !is_dotdot_segment(path, seg_start, path.len);
}

fn is_safe_fs_path(path: const u8[:]) -> bool {
    guard path.len > 0 && path.len <= 256 else { return false; }
    if path.len >= 2 && is_path_sep_char(path[0]) && is_path_sep_char(path[1]) {
        return false;
    }
    var start: i64 = 0;
    if path.len >= 3 && path[1] == ':' && is_path_sep_char(path[2]) {
        let lo = core::to_lower_ascii_byte(path[0]);
        guard lo >= 'a' && lo <= 'z' else { return false; }
        start = 3;
    }
    return has_safe_fs_segments(path, start);
}

fn set_clean_fs_path(val: const u8[:], out: u8[..256]&) -> bool {
    guard is_safe_fs_path(val) else { return false; }
    out.clear();
    for ch in val {
        let mapped = if ch == '\\' { '/' } else { ch };
        guard out.try_push(mapped) else { return false; }
    }
    return true;
}

fn apply_relayd_path_opt(
    flag: const u8[:],
    val:  const u8[:],
    cfg:  RelaydConfig&,
) -> bool {
    if flag == "--tls-cert" {
        guard set_clean_fs_path(val, cfg.tls_cert_path) else {
            return set_relayd_err(cfg, "invalid --tls-cert");
        }
        return true;
    }
    if flag == "--tls-key" {
        guard set_clean_fs_path(val, cfg.tls_key_path) else {
            return set_relayd_err(cfg, "invalid --tls-key");
        }
        return true;
    }
    if flag == "--pkarr-dir" {
        guard set_clean_fs_path(val, cfg.pkarr_dir) else {
            return set_relayd_err(cfg, "invalid --pkarr-dir");
        }
        return true;
    }
    return false;
}

fn apply_relayd_kv_opt(
    flag: const u8[:],
    val:  const u8[:],
    cfg:  RelaydConfig&,
) -> bool {
    if flag == "--bind-ip" || flag == "--host" {
        guard val.len > 0 && cfg.bind_ip.try_set(val) else {
            return set_relayd_err(cfg, "invalid --bind-ip");
        }
        return true;
    }
    if flag == "--port" {
        let p, ok = core::parse_u32_dec(val);
        guard ok && p <= 65535 else { return set_relayd_err(cfg, "invalid --port"); }
        cfg.bind_port = p as u16;
        return true;
    }
    if flag == "--canonical-url" {
        guard cfg.canonical_url.try_set(val) else {
            return set_relayd_err(cfg, "invalid --canonical-url");
        }
        return true;
    }
    if flag == "--auth-token" {
        guard cfg.auth_token.try_set(val) else {
            return set_relayd_err(cfg, "invalid --auth-token");
        }
        return true;
    }
    if flag == "--min-version" {
        let ver, ok = parse_relay_min_version(val);
        guard ok else { return set_relayd_err(cfg, "invalid --min-version"); }
        cfg.min_version = ver;
        return true;
    }
    return false;
}

fn apply_relayd_num_opt(
    flag: const u8[:],
    val:  const u8[:],
    cfg:  RelaydConfig&,
) -> bool {
    let num, ok = core::parse_i64_dec(val);
    guard ok && num >= 0 else { return set_relayd_err(cfg, "invalid numeric option"); }
    if flag == "--max-steps" {
        cfg.max_steps = num;
        return true;
    }
    if flag == "--max-requests" {
        cfg.max_requests = num;
        return true;
    }
    if flag == "--idle-ms" {
        cfg.idle_timeout_ms = num as u64;
        return true;
    }
    if flag == "--http-timeout-ms" {
        guard num > 0 && num <= 60000 else {
            return set_relayd_err(cfg, "invalid --http-timeout-ms");
        }
        cfg.http_timeout_ms = num as u32;
        return true;
    }
    return false;
}

// Parses `iroh_relayd` CLI arguments into `cfg`.
//
// Example:
//   parse_relayd_args(["iroh_relayd", "--port", "0"], cfg) -> true
fn parse_relayd_args<S>(argv: const S[:], cfg: RelaydConfig&) -> bool {
    let argc = argv.len;
    var i: i64 = 1;
    while i < argc {
        let arg = argv[i];
        if arg == "--help" || arg == "-h" {
            cfg.show_help = true;
            return true;
        }
        if arg == "--version" || arg == "-V" {
            cfg.show_version = true;
            return true;
        }
        guard i + 1 < argc else { return set_relayd_err(cfg, "missing option value"); }
        let val = argv[i + 1];
        let matched = apply_relayd_kv_opt(arg, val, cfg) ||
            apply_relayd_path_opt(arg, val, cfg) ||
            apply_relayd_num_opt(arg, val, cfg);
        if matched {
            i += 2;
            continue;
        }
        return set_relayd_err(cfg, "unknown CLI option");
    }
    let has_cert = cfg.tls_cert_path.len > 0;
    let has_key = cfg.tls_key_path.len > 0;
    guard has_cert == has_key else {
        return set_relayd_err(cfg, "--tls-cert and --tls-key must be set together");
    }
    return true;
}

fn print_relayd_help() {
    write_stdout("Usage: iroh_relayd [OPTIONS]\n");
    write_stdout("  --bind-ip <ip>           Bind address (default 127.0.0.1)\n");
    write_stdout("  --port <port>            TCP listen port, 0 for ephemeral (default 3340)\n");
    write_stdout("  --canonical-url <url>    Canonical relay URL for v3 challenge binding\n");
    write_stdout("  --auth-token <token>     Optional Bearer token required on /relay\n");
    write_stdout("  --tls-cert <pem>         TLS certificate chain PEM (requires --tls-key)\n");
    write_stdout("  --tls-key <pem>          TLS private key PEM (requires --tls-cert)\n");
    write_stdout("  --pkarr-dir <dir>        Persist signed /pkarr records to directory\n");
    write_stdout("  --min-version <v1|v2|v3> Minimum relay protocol version (default v2)\n");
    write_stdout("  --max-steps <n>          Exit cleanly after n steps (0 = unbounded)\n");
    write_stdout("  --max-requests <n>       Exit cleanly after n accepted connections\n");
    write_stdout("  --idle-ms <ms>           Exit cleanly after idle timeout (0 = disabled)\n");
}

fn format_pkarr_record_path(
    dir:      const u8[:],
    z32:      const u8[:],
    out_path: u8[..384]&,
) -> bool {
    out_path.clear();
    guard dir.len > 0 && out_path.try_append(dir) else { return false; }
    if out_path[out_path.len - 1] != '/' {
        guard out_path.try_push('/') else { return false; }
    }
    return out_path.try_append(z32) && out_path.try_append(".pkarr");
}

fn persist_pkarr_packet(
    store: const PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const il::PkarrSignedPacket&,
) -> bool {
    if store.dir.len == 0 { return true; }
    var z32: u8[..64] = [];
    guard ib::format_z32(id, z32) else { return false; }
    var path: u8[..384] = [];
    guard format_pkarr_record_path(store.dir[..], z32[..], path) else { return false; }
    var payload: u8[..1072] = [];
    guard il::pkarr_packet_to_relay_payload(pkt, payload) else { return false; }
    return write_file_atomic(path[..], payload[..]);
}

fn load_pkarr_record_from_dir(
    stem:  const u8[:],
    raw:   u8[>..]&,
    store: PkarrStore&,
) {
    let id, ok_id = ib::parse_z32(stem);
    guard ok_id else { return; }
    var path: u8[..384] = [];
    guard format_pkarr_record_path(store.dir[..], stem, path) else { return; }
    raw.clear();
    guard read_file(path[..], raw) && raw.len > 0 else { return; }
    guard raw.len <= RELAYD_MAX_PKARR_WIRE_BYTES else { return; }
    let pkt, ok_pkt = il::pkarr_packet_from_relay_payload(id, raw[..]);
    guard ok_pkt else { return; }
    if store.entries.len < RELAYD_MAX_PKARR_RECORDS {
        store.entries.push(PkarrStoredEntry { id: id, pkt: pkt });
    }
}

fn trim_store_trailing_slash(dir: u8[..256]&) {
    let keep_drive = dir.len == 3 && dir[1] == ':';
    if dir.len > 1 && !keep_drive && dir[dir.len - 1] == '/' {
        dir.resize(dir.len - 1);
    }
}

// Scan newline-delimited `.pkarr` directory names and load valid records into `store`.
// Example: scan_pkarr_dir_entries("abcd.pkarr\n", store) loads `abcd.pkarr` when valid.
fn scan_pkarr_dir_entries(listing: const u8[:], store: PkarrStore&) {
    var raw: u8[>..] = [];
    var tok = core::make_byte_tokenizer(listing, '\n');
    while store.entries.len < RELAYD_MAX_PKARR_RECORDS {
        let entry_raw, ok_tok = core::token_next(tok);
        if !ok_tok { break; }
        let entry = if entry_raw.len > 0 && entry_raw[entry_raw.len - 1] == '\r' {
            entry_raw[..entry_raw.len - 1]
        } else {
            entry_raw
        };
        let stem, is_pkarr = core::strip_suffix(entry, ".pkarr");
        if is_pkarr && stem.len > 0 {
            load_pkarr_record_from_dir(stem, raw, store);
        }
    }
}

fn init_pkarr_store(dir: const u8[:], store: PkarrStore&) -> bool {
    store = PkarrStore { .. };
    if dir.len == 0 { return true; }
    guard store.dir.try_set(dir) else { return false; }
    trim_store_trailing_slash(store.dir);
    guard is_dir(store.dir[..]) || make_dir(store.dir[..]) else { return false; }
    guard is_dir(store.dir[..]) else { return false; }
    var listing: u8[>..] = [];
    guard list_dir(store.dir[..], listing) else { return false; }
    scan_pkarr_dir_entries(listing[..], store);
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

fn upsert_pkarr_packet(
    store: PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const il::PkarrSignedPacket&,
) -> bool {
    let idx = find_pkarr_idx(store, id);
    if idx >= 0 {
        if pkt.timestamp_us > store.entries[idx].pkt.timestamp_us {
            guard persist_pkarr_packet(store, id, pkt) else { return false; }
            store.entries[idx].pkt = pkt;
        }
        return true;
    }
    guard store.entries.len < RELAYD_MAX_PKARR_RECORDS else { return false; }
    guard persist_pkarr_packet(store, id, pkt) else { return false; }
    store.entries.push(PkarrStoredEntry { id: id, pkt: pkt });
    return true;
}

fn send_simple_http_resp(
    tr:     net::Transport,
    status: const u8[:],
    ctype:  const u8[:],
    extra:  const u8[:],
    body:   const u8[:],
) {
    var resp: u8[..4096] = [];
    guard resp.try_append("HTTP/1.1 ") && resp.try_append(status) &&
        resp.try_append("\r\n") else {
        return;
    }
    if ctype.len > 0 {
        guard resp.try_append("Content-Type: ") && resp.try_append(ctype) &&
            resp.try_append("\r\n") else {
            return;
        }
    }
    if extra.len > 0 {
        guard resp.try_append(extra) else { return; }
    }
    var cl_buf: u8[..64] = [];
    format(cl_buf, "Content-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
    guard resp.try_append(cl_buf[..]) && resp.try_append(body) else { return; }
    let _ = realtime::send_all_transport(tr, resp[..]);
}

fn is_valid_challenge_token(tok: const u8[:]) -> bool {
    guard tok.len > 0 && tok.len < 64 else { return false; }
    for b in tok {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
            (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_';
        guard ok else { return false; }
    }
    return true;
}

// Parses `"METHOD /target HTTP/1.x\r\n..."` into method and query-stripped path.
//
// Example:
//   parse_http_req_line("GET /generate_204?x=1 HTTP/1.1\r\n", m, p) -> true
fn parse_http_req_line(
    head:       const u8[:],
    out_method: u8[..16]&,
    out_path:   u8[..256]&,
) -> bool {
    out_method.clear();
    out_path.clear();
    let first, _, ok_nl = core::split_once(head, "\r\n");
    let line = if ok_nl { first } else { head };
    let meth, rest, ok1 = core::split_once_byte(line, ' ');
    guard ok1 && meth.len > 0 else { return false; }
    let target, ver, ok2 = core::split_once_byte(rest, ' ');
    guard ok2 && core::starts_with(ver, "HTTP/1.") && target.len > 0 else { return false; }
    let clean_path, _, has_q = core::split_once_byte(target, '?');
    let p_slice = if has_q { clean_path } else { target };
    return out_method.try_set(meth) && out_path.try_set(p_slice);
}

fn is_relay_endpoint_path(path: const u8[:]) -> bool {
    return path == "/relay" || core::ends_with(path, "/relay");
}

fn load_relayd_tls_config(
    cfg:     const RelaydConfig&,
    out_tls: tls::ServerHandshakeConfig&,
) -> bool {
    out_tls = tls::ServerHandshakeConfig { .. };
    if cfg.tls_cert_path.len == 0 { return true; }
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    defer core::secure_zeroize_slice(key_pem[..]);
    guard read_file(cfg.tls_cert_path[..], cert_pem) else { return false; }
    guard cert_pem.len > 0 && cert_pem.len <= RELAYD_MAX_PEM_BYTES else { return false; }
    guard read_file(cfg.tls_key_path[..], key_pem) else { return false; }
    guard key_pem.len > 0 && key_pem.len <= RELAYD_MAX_PEM_BYTES else { return false; }
    guard tls::load_server_credentials_pem(cert_pem[..], key_pem[..], out_tls) else {
        return false;
    }
    let _ = out_tls.alpn.try_set("http/1.1");
    out_tls.require_alpn_match = false;
    out_tls.handshake_timeout_ms = cfg.http_timeout_ms;
    return true;
}

// Parses a single `Content-Length` HTTP header, rejecting `Transfer-Encoding` and oversize bodies.
//
// Example:
//   parse_content_length_hdr("POST / HTTP/1.1\r\nContent-Length: 12\r\n") -> 12, true
fn parse_content_length_hdr(head: const u8[:]) -> i64, bool {
    let _, te_cnt = realtime::find_http1_header_counted(head, "Transfer-Encoding");
    guard te_cnt == 0 else { return 0, false; }
    let val, cnt = realtime::find_http1_header_counted(head, "Content-Length");
    if cnt == 0 { return 0, true; }
    guard cnt == 1 else { return 0, false; }
    let cl, ok = core::parse_i64_dec(val);
    guard ok && cl >= 0 && cl <= RELAYD_MAX_HTTP_BODY else { return 0, false; }
    return cl, true;
}

fn read_transport_http_body(
    tr:         net::Transport&,
    head:       const u8[:],
    trail:      const u8[:],
    out_body:   u8[..2048]&,
    timeout_ms: u32,
) -> bool {
    out_body.clear();
    let body_len, ok_cl = parse_content_length_hdr(head);
    guard ok_cl else { return false; }
    if body_len == 0 { return true; }
    let from_trail = min(trail.len, body_len);
    guard out_body.try_append(trail[..from_trail]) else { return false; }
    var chunk: u8[1024] = [0; 1024];
    let dl = core::deadline_after(core::millis(timeout_ms));
    while out_body.len < body_len {
        guard !core::is_expired(dl) else { return false; }
        let rem = max(1, core::as_millis(core::remaining(dl)));
        let n = tr.recv_slice(chunk[..], min(rem, timeout_ms) as u32);
        guard n > 0 else { return false; }
        let take = min(n as i64, body_len - out_body.len);
        guard out_body.try_append(chunk[..take]) else { return false; }
    }
    return out_body.len == body_len;
}

fn handle_generate_204_req(tr: net::Transport, head: const u8[:]) {
    let ch, cnt = realtime::find_http1_header_counted(head, RELAYD_NO_CONTENT_CHALLENGE_HDR);
    var extra: u8[..128] = [];
    if cnt == 1 && is_valid_challenge_token(ch) {
        let _ = extra.try_append(RELAYD_NO_CONTENT_RESPONSE_HDR) &&
            extra.try_append(": response ") &&
            extra.try_append(ch) &&
            extra.try_append("\r\n");
    }
    send_simple_http_resp(tr, "204 No Content", "", extra[..], "");
}

fn handle_pkarr_route(
    tr:     net::Transport,
    method: const u8[:],
    z32:    const u8[:],
    body:   const u8[:],
    store:  PkarrStore&,
) {
    let id, ok_id = ib::parse_z32(z32);
    guard ok_id else {
        send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid endpoint id\n");
        return;
    }
    if method == "PUT" {
        let pkt, ok_pkt = il::pkarr_packet_from_relay_payload(id, body);
        guard ok_pkt else {
            send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid pkarr body\n");
            return;
        }
        guard upsert_pkarr_packet(store, id, pkt) else {
            send_simple_http_resp(
                tr, "503 Service Unavailable", "text/plain", "", "store full\n",
            );
            return;
        }
        send_simple_http_resp(tr, "204 No Content", "", "", "");
        return;
    }
    if method == "GET" {
        let idx = find_pkarr_idx(store, id);
        guard idx >= 0 else {
            send_simple_http_resp(tr, "404 Not Found", "text/plain", "", "not found\n");
            return;
        }
        var payload: u8[..1072] = [];
        guard il::pkarr_packet_to_relay_payload(store.entries[idx].pkt, payload) else {
            send_simple_http_resp(
                tr, "500 Internal Server Error", "text/plain", "", "encode error\n",
            );
            return;
        }
        send_simple_http_resp(
            tr, "200 OK", "application/x-pkarr-signed-packet", "", payload[..],
        );
        return;
    }
    send_simple_http_resp(tr, "405 Method Not Allowed", "text/plain", "", "method not allowed\n");
}

fn handle_metrics_req(tr: net::Transport, metrics: const ir::RelayMetricsSnapshot&) {
    var body: u8[..3072] = [];
    guard ir::format_relay_prometheus_metrics(metrics, body) else {
        send_simple_http_resp(
            tr, "500 Internal Server Error", "text/plain", "", "metrics encode error\n",
        );
        return;
    }
    send_simple_http_resp(tr, "200 OK", "text/plain; version=0.0.4", "", body[..]);
}

fn dispatch_get_static(
    tr:      net::Transport,
    path:    const u8[:],
    head:    const u8[:],
    metrics: const ir::RelayMetricsSnapshot&,
) -> bool {
    if path == "/generate_204" {
        handle_generate_204_req(tr, head);
        return true;
    }
    if path == "/ping" {
        send_simple_http_resp(tr, "200 OK", "", "Access-Control-Allow-Origin: *\r\n", "");
        return true;
    }
    if path == "/healthz" {
        send_simple_http_resp(tr, "200 OK", "application/json", "", RELAYD_HEALTHZ_JSON);
        return true;
    }
    if path == "/metrics" {
        handle_metrics_req(tr, metrics);
        return true;
    }
    if path == "/" || path == "/index.html" {
        send_simple_http_resp(tr, "200 OK", "text/plain", "", "iroh-relayd\n");
        return true;
    }
    return false;
}

fn dispatch_plain_http(
    tr:      net::Transport,
    method:  const u8[:],
    path:    const u8[:],
    head:    const u8[:],
    body:    const u8[:],
    store:   PkarrStore&,
    metrics: const ir::RelayMetricsSnapshot&,
) {
    if method == "GET" && dispatch_get_static(tr, path, head, metrics) {
        return;
    }
    let z32, ok_pk = path.strip_prefix("/pkarr/");
    if ok_pk && z32.len > 0 {
        handle_pkarr_route(tr, method, z32, body, store);
        return;
    }
    send_simple_http_resp(tr, "404 Not Found", "text/plain", "", "not found\n");
}

fn sync_relayd_hub_metrics(
    hub:     const ir::RelayServerHub&,
    metrics: ir::RelayMetricsSnapshot&,
) {
    var open_cnt:   i64 = 0;
    var closed_cnt: i64 = 0;
    for i in hub.sessions.len {
        if hub.sessions[i].open {
            open_cnt += 1;
        } else {
            closed_cnt += 1;
        }
    }
    metrics.active_sessions = open_cnt as u64;
    metrics.sessions_disconnected = closed_cnt as u64;
}

fn record_relay_accept_outcome(
    outcome: ir::RelayAcceptOutcome,
    metrics: ir::RelayMetricsSnapshot&,
) {
    if outcome == ir::RelayAcceptOutcome.Accepted {
        metrics.sessions_accepted = core::add_sat_u64(metrics.sessions_accepted, 1);
    } else if outcome == ir::RelayAcceptOutcome.AuthFailed {
        metrics.auth_failures = core::add_sat_u64(metrics.auth_failures, 1);
    }
}

fn handle_plain_http_after_head(
    tr:          net::Transport&,
    method:      const u8[:],
    path:        const u8[:],
    head:        const u8[:],
    trail:       const u8[:],
    pkarr_store: PkarrStore&,
    metrics:     ir::RelayMetricsSnapshot&,
    timeout_ms:  u32,
) {
    var body: u8[..2048] = [];
    if read_transport_http_body(tr, head, trail, body, timeout_ms) {
        dispatch_plain_http(
            tr, method, path, head, body[..], pkarr_store, metrics,
        );
    } else {
        send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "bad request\n");
    }
    tr.close();
}

fn handle_accepted_transport(
    tr_in:       net::Transport,
    scfg:        const ir::RelayServerConfig&,
    hub:         ir::RelayServerHub&,
    pkarr_store: PkarrStore&,
    metrics:     ir::RelayMetricsSnapshot&,
    timeout_ms:  u32,
) {
    var tr = tr_in;
    var head:  u8[..8192] = [];
    var trail: u8[>..]    = [];
    if ir::read_relay_http_head(tr, head, trail, timeout_ms) != ir::RelayAcceptOutcome.Accepted {
        tr.close();
        return;
    }
    var method: u8[..16]  = [];
    var path:   u8[..256] = [];
    guard parse_http_req_line(head[..], method, path) else {
        send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "bad request\n");
        tr.close();
        return;
    }
    if method == "GET" && is_relay_endpoint_path(path[..]) {
        let outcome = ir::relay_hub_accept_http_head(
            hub, tr, head[..], trail[..], scfg, true, timeout_ms,
        );
        record_relay_accept_outcome(outcome, metrics);
        return;
    }
    handle_plain_http_after_head(
        tr, method[..], path[..], head[..], trail[..], pkarr_store, metrics, timeout_ms,
    );
}

fn accept_relayd_conn(
    fd:          i64,
    use_tls:     bool,
    scfg:        const ir::RelayServerConfig&,
    tls_cfg:     const tls::ServerHandshakeConfig&,
    hub:         ir::RelayServerHub&,
    pkarr_store: PkarrStore&,
    metrics:     ir::RelayMetricsSnapshot&,
    timeout_ms:  u32,
) {
    if !use_tls {
        let tr = net::Transport.Tcp { fd: fd };
        handle_accepted_transport(tr, scfg, hub, pkarr_store, metrics, timeout_ms);
        return;
    }
    let slot, ok_hs = tls::server_handshake(fd, tls_cfg);
    guard ok_hs && slot != 0xFFFF else {
        net::tcp_close(fd);
        return;
    }
    let tr = net::Transport.Tls {
        fd:            fd,
        record_seq_rx: 0,
        record_seq_tx: 0,
        cipher_slot:   slot,
    };
    handle_accepted_transport(tr, scfg, hub, pkarr_store, metrics, timeout_ms);
}

fn build_server_cfg(cfg: const RelaydConfig&, actual_port: u16) -> ir::RelayServerConfig {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: cfg.min_version,
        ..
    };
    let _ = scfg.auth_token.try_set(cfg.auth_token[..]);
    if cfg.canonical_url.len > 0 {
        var rurl = ib::RelayUrl { .. };
        if ib::parse_relay_url(cfg.canonical_url[..], rurl) {
            let _ = ib::relay_url_signature_canonical(rurl, scfg.relay_canonical_url);
        }
        return scfg;
    }
    var raw_url: u8[..128] = [];
    let scheme = if cfg.tls_cert_path.len > 0 { "https://" } else { "http://" };
    format(raw_url, scheme, cfg.bind_ip[..], ":", actual_port, "/");
    var rurl = ib::RelayUrl { .. };
    if ib::parse_relay_url(raw_url[..], rurl) {
        let _ = ib::relay_url_signature_canonical(rurl, scfg.relay_canonical_url);
    }
    return scfg;
}

fn relayd_should_stop(
    cfg:         const RelaydConfig&,
    step:        i64,
    req_cnt:     i64,
    active:      i64,
    last_act_ns: u64,
) -> bool {
    if cfg.max_steps > 0 && step >= cfg.max_steps { return true; }
    if active > 0 { return false; }
    if cfg.max_requests > 0 && req_cnt >= cfg.max_requests { return true; }
    if cfg.idle_timeout_ms > 0 {
        let now_ns = clock_ns() as u64;
        let idle_ns: u64 = cfg.idle_timeout_ms * 1000000;
        if now_ns >= last_act_ns && now_ns - last_act_ns >= idle_ns { return true; }
    }
    return false;
}

struct RelaydState {
    metrics:     ir::RelayMetricsSnapshot = ir::RelayMetricsSnapshot { .. },
    req_cnt:     i64                      = 0,
    last_act_ns: u64                      = 0,
    pkarr_store: PkarrStore               = PkarrStore { .. },
}

fn relayd_step_once(
    listen_fd: i64,
    cfg:       const RelaydConfig&,
    scfg:      const ir::RelayServerConfig&,
    tls_cfg:   const tls::ServerHandshakeConfig&,
    hub:       ir::RelayServerHub&,
    state:     RelaydState&,
) -> i64 {
    let use_tls = cfg.tls_cert_path.len > 0;
    let fd = net::tcp_accept(listen_fd, 5);
    if fd > 0 {
        accept_relayd_conn(
            fd,
            use_tls,
            scfg,
            tls_cfg,
            hub,
            state.pkarr_store,
            state.metrics,
            cfg.http_timeout_ms,
        );
        state.req_cnt += 1;
        state.last_act_ns = clock_ns() as u64;
    }
    let active = ir::relay_hub_step(hub, 5);
    sync_relayd_hub_metrics(hub, state.metrics);
    if active > 0 { state.last_act_ns = clock_ns() as u64; }
    return active;
}

fn run_relayd_loop(
    listen_fd: i64,
    cfg:       const RelaydConfig&,
    scfg:      const ir::RelayServerConfig&,
    tls_cfg:   const tls::ServerHandshakeConfig&,
    state:     RelaydState&,
) {
    var hub = ir::RelayServerHub { .. };
    state.last_act_ns = clock_ns() as u64;
    var step: i64 = 0;
    while true {
        let active = relayd_step_once(listen_fd, cfg, scfg, tls_cfg, hub, state);
        step += 1;
        if relayd_should_stop(cfg, step, state.req_cnt, active, state.last_act_ns) { break; }
    }
    ir::relay_hub_close_all(hub);
}

fn main() {
    let argv = args();
    var cfg = RelaydConfig { .. };
    if !parse_relayd_args(argv, cfg) {
        write_stderr(cfg.err_msg[..]);
        write_stderr("\n");
        exit(2);
    }
    if cfg.show_help {
        print_relayd_help();
        return;
    }
    if cfg.show_version {
        write_stdout(RELAYD_VERSION);
        return;
    }
    var tls_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(tls_cfg);
    if !load_relayd_tls_config(cfg, tls_cfg) {
        write_stderr("iroh_relayd: failed to load --tls-cert/--tls-key\n");
        exit(1);
    }
    var state = RelaydState { .. };
    if !init_pkarr_store(cfg.pkarr_dir[..], state.pkarr_store) {
        write_stderr("iroh_relayd: failed to initialize --pkarr-dir\n");
        exit(1);
    }
    let listen_fd = net::tcp_listen(cfg.bind_ip[..], cfg.bind_port, 128);
    if listen_fd <= 0 {
        write_stderr("iroh_relayd: failed to bind listener\n");
        exit(1);
    }
    defer net::tcp_close(listen_fd);

    let actual_port = net::tcp_getsockname_port(listen_fd);
    let scfg = build_server_cfg(cfg, actual_port);
    var banner: u8[..384] = [];
    format(
        banner, "READY_PORT:", actual_port, "\nREADY_URL:", scfg.relay_canonical_url[..], "\n",
    );
    write_stdout(banner[..]);
    flush_stdout();
    run_relayd_loop(listen_fd, cfg, scfg, tls_cfg, state);
}
