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

const RELAYD_VERSION:                  const u8[:] = "iroh-relayd 0.1.0\n";
const RELAYD_MAX_HTTP_HEAD:            i64         = 4096;
const RELAYD_MAX_HTTP_BODY:            i64         = 2048;
const RELAYD_MAX_PKARR_RECORDS:        i64         = 256;
const RELAYD_NO_CONTENT_CHALLENGE_HDR: const u8[:] = "X-Iroh-Challenge";
const RELAYD_NO_CONTENT_RESPONSE_HDR:  const u8[:] = "X-Iroh-Response";
const RELAYD_HEALTHZ_JSON:             const u8[:] = "{\"status\":\"ok\",\"service\":\"iroh-relayd\"}";

struct RelaydConfig {
    show_help:       bool                     = false,
    show_version:    bool                     = false,
    bind_ip:         u8[..64]                 = "127.0.0.1",
    bind_port:       u16                      = 3340,
    canonical_url:   u8[..256]                = [],
    auth_token:      u8[..256]                = [],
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
        if apply_relayd_kv_opt(arg, val, cfg) || apply_relayd_num_opt(arg, val, cfg) {
            i += 2;
            continue;
        }
        return set_relayd_err(cfg, "unknown CLI option");
    }
    return true;
}

fn print_relayd_help() {
    write_stdout("Usage: iroh_relayd [OPTIONS]\n");
    write_stdout("  --bind-ip <ip>           Bind address (default 127.0.0.1)\n");
    write_stdout("  --port <port>            TCP listen port, 0 for ephemeral (default 3340)\n");
    write_stdout("  --canonical-url <url>    Canonical relay URL for v3 challenge binding\n");
    write_stdout("  --auth-token <token>     Optional Bearer token required on /relay\n");
    write_stdout("  --min-version <v1|v2|v3> Minimum relay protocol version (default v2)\n");
    write_stdout("  --max-steps <n>          Exit cleanly after n loop iterations (0 = unbounded)\n");
    write_stdout("  --max-requests <n>       Exit cleanly after n accepted connections\n");
    write_stdout("  --idle-ms <ms>           Exit cleanly after idle timeout (0 = disabled)\n");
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
            store.entries[idx].pkt = pkt;
        }
        return true;
    }
    guard store.entries.len < RELAYD_MAX_PKARR_RECORDS else { return false; }
    store.entries.push(PkarrStoredEntry { id: id, pkt: pkt });
    return true;
}

fn send_http_raw(fd: i64, data: const u8[:]) -> bool {
    let total = data.len;
    var off: i64 = 0;
    while off < total {
        let sent = net::tcp_send(fd, data[off..]);
        guard sent > 0 else { return false; }
        off += sent;
    }
    return true;
}

fn send_simple_http_resp(
    fd:     i64,
    status: const u8[:],
    ctype:  const u8[:],
    extra:  const u8[:],
    body:   const u8[:],
) {
    var resp: u8[..4096] = [];
    guard resp.try_append("HTTP/1.1 ") && resp.try_append(status) && resp.try_append("\r\n") else {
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
    let _ = send_http_raw(fd, resp[..]);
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

fn is_relay_ws_upgrade(head: const u8[:], path: const u8[:]) -> bool {
    let is_relay_path = path == "/relay" || core::ends_with(path, "/relay");
    guard is_relay_path else { return false; }
    return realtime::http1_head_has_token(head, "Upgrade", "websocket");
}

fn peek_http_head_bounded(fd: i64, out_head: u8[..4096]&, timeout_ms: u32) -> bool {
    out_head.clear();
    var buf: u8[4096] = [0; 4096];
    let deadline_ns = (clock_ns() as u64) + ((timeout_ms as u64) * 1000000);
    for _ in 64 {
        let n = net::tcp_recv_peek(fd, buf[..]);
        if n > 0 {
            let end_pos = core::fast_find_crlfcrlf(buf[..n]);
            if end_pos >= 0 {
                return out_head.try_set(buf[..end_pos + 4]);
            }
            if n == RELAYD_MAX_HTTP_HEAD { return false; }
        } else if n == 0 || n == -1 {
            return false;
        }
        guard (clock_ns() as u64) < deadline_ns else { return false; }
        sleep_ms(2);
    }
    return false;
}

// Parses a single `Content-Length` HTTP header, enforcing `0 <= len <= RELAYD_MAX_HTTP_BODY`.
//
// Example:
//   parse_content_length_hdr("POST / HTTP/1.1\r\nContent-Length: 12\r\n") -> 12, true
fn parse_content_length_hdr(head: const u8[:]) -> i64, bool {
    let val, cnt = realtime::find_http1_header_counted(head, "Content-Length");
    if cnt == 0 { return 0, true; }
    guard cnt == 1 else { return 0, false; }
    let cl, ok = core::parse_i64_dec(val);
    guard ok && cl >= 0 && cl <= RELAYD_MAX_HTTP_BODY else { return 0, false; }
    return cl, true;
}

fn try_append_http_chunk(
    raw:      u8[..6144]&,
    chunk:    const u8[:],
    hdr_end:  i64&,
    body_len: i64&,
) -> bool {
    guard raw.try_append(chunk) else { return false; }
    if hdr_end < 0 {
        let pos = core::fast_find_crlfcrlf(raw[..]);
        if pos >= 0 {
            hdr_end = pos + 4;
            var ok_cl = false;
            body_len, ok_cl = parse_content_length_hdr(raw[..hdr_end]);
            guard ok_cl else { return false; }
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
    let deadline_ns = (clock_ns() as u64) + ((timeout_ms as u64) * 1000000);

    for _ in 64 {
        let n = net::tcp_recv_slice(fd, chunk[..], 20);
        if n == 0 || n == -1 { break; }
        if n == -2 {
            guard (clock_ns() as u64) < deadline_ns else { return false; }
            continue;
        }
        guard try_append_http_chunk(raw, chunk[..n], hdr_end, body_len) else {
            return false;
        }
        if hdr_end >= 0 && raw.len >= hdr_end + body_len {
            return out_head.try_set(raw[..hdr_end]) &&
                out_body.try_set(raw[hdr_end..hdr_end + body_len]);
        }
        guard (clock_ns() as u64) < deadline_ns else { return false; }
    }
    return false;
}

fn handle_generate_204_req(fd: i64, head: const u8[:]) {
    let ch, cnt = realtime::find_http1_header_counted(head, RELAYD_NO_CONTENT_CHALLENGE_HDR);
    var extra: u8[..128] = [];
    if cnt == 1 && is_valid_challenge_token(ch) {
        let _ = extra.try_append(RELAYD_NO_CONTENT_RESPONSE_HDR) &&
            extra.try_append(": response ") &&
            extra.try_append(ch) &&
            extra.try_append("\r\n");
    }
    send_simple_http_resp(fd, "204 No Content", "", extra[..], "");
}

fn handle_pkarr_route(
    fd:     i64,
    method: const u8[:],
    z32:    const u8[:],
    body:   const u8[:],
    store:  PkarrStore&,
) {
    let id, ok_id = ib::parse_z32(z32);
    guard ok_id else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "", "invalid endpoint id\n");
        return;
    }
    if method == "PUT" {
        let pkt, ok_pkt = il::pkarr_packet_from_relay_payload(id, body);
        guard ok_pkt else {
            send_simple_http_resp(fd, "400 Bad Request", "text/plain", "", "invalid pkarr body\n");
            return;
        }
        guard upsert_pkarr_packet(store, id, pkt) else {
            send_simple_http_resp(fd, "503 Service Unavailable", "text/plain", "", "store full\n");
            return;
        }
        send_simple_http_resp(fd, "204 No Content", "", "", "");
        return;
    }
    if method == "GET" {
        let idx = find_pkarr_idx(store, id);
        guard idx >= 0 else {
            send_simple_http_resp(fd, "404 Not Found", "text/plain", "", "not found\n");
            return;
        }
        var payload: u8[..1072] = [];
        guard il::pkarr_packet_to_relay_payload(store.entries[idx].pkt, payload) else {
            send_simple_http_resp(fd, "500 Internal Server Error", "text/plain", "", "encode error\n");
            return;
        }
        send_simple_http_resp(
            fd, "200 OK", "application/x-pkarr-signed-packet", "", payload[..],
        );
        return;
    }
    send_simple_http_resp(fd, "405 Method Not Allowed", "text/plain", "", "method not allowed\n");
}

fn handle_metrics_req(fd: i64, metrics: const ir::RelayMetricsSnapshot&) {
    var body: u8[..3072] = [];
    guard ir::format_relay_prometheus_metrics(metrics, body) else {
        send_simple_http_resp(
            fd, "500 Internal Server Error", "text/plain", "", "metrics encode error\n",
        );
        return;
    }
    send_simple_http_resp(fd, "200 OK", "text/plain; version=0.0.4", "", body[..]);
}

fn dispatch_get_static(
    fd:      i64,
    path:    const u8[:],
    head:    const u8[:],
    metrics: const ir::RelayMetricsSnapshot&,
) -> bool {
    if path == "/generate_204" {
        handle_generate_204_req(fd, head);
        return true;
    }
    if path == "/ping" {
        send_simple_http_resp(fd, "200 OK", "", "Access-Control-Allow-Origin: *\r\n", "");
        return true;
    }
    if path == "/healthz" {
        send_simple_http_resp(fd, "200 OK", "application/json", "", RELAYD_HEALTHZ_JSON);
        return true;
    }
    if path == "/metrics" {
        handle_metrics_req(fd, metrics);
        return true;
    }
    if path == "/" || path == "/index.html" {
        send_simple_http_resp(fd, "200 OK", "text/plain", "", "iroh-relayd\n");
        return true;
    }
    return false;
}

fn dispatch_plain_http(
    fd:      i64,
    method:  const u8[:],
    path:    const u8[:],
    head:    const u8[:],
    body:    const u8[:],
    store:   PkarrStore&,
    metrics: const ir::RelayMetricsSnapshot&,
) {
    if method == "GET" && dispatch_get_static(fd, path, head, metrics) {
        return;
    }
    let z32, ok_pk = path.strip_prefix("/pkarr/");
    if ok_pk && z32.len > 0 {
        handle_pkarr_route(fd, method, z32, body, store);
        return;
    }
    send_simple_http_resp(fd, "404 Not Found", "text/plain", "", "not found\n");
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

fn accept_relay_ws_conn(
    fd:         i64,
    scfg:       const ir::RelayServerConfig&,
    hub:        ir::RelayServerHub&,
    metrics:    ir::RelayMetricsSnapshot&,
    timeout_ms: u32,
) {
    let tr: net::Transport = net::Transport.Tcp { fd: fd };
    var sess = ir::RelayServerSession { .. };
    guard ir::relay_server_accept_transport(tr, scfg, true, sess, timeout_ms) else {
        metrics.auth_failures = core::add_sat_u64(metrics.auth_failures, 1);
        return;
    }
    if ir::relay_hub_add_session(hub, sess) {
        metrics.sessions_accepted = core::add_sat_u64(metrics.sessions_accepted, 1);
    } else {
        sess.tr.close();
    }
}

fn handle_accepted_conn(
    fd:          i64,
    scfg:        const ir::RelayServerConfig&,
    hub:         ir::RelayServerHub&,
    pkarr_store: PkarrStore&,
    metrics:     ir::RelayMetricsSnapshot&,
    timeout_ms:  u32,
) {
    var peek_head: u8[..4096] = [];
    guard peek_http_head_bounded(fd, peek_head, timeout_ms) else {
        net::tcp_close(fd);
        return;
    }
    var method: u8[..16]  = [];
    var path:   u8[..256] = [];
    guard parse_http_req_line(peek_head[..], method, path) else {
        send_simple_http_resp(fd, "400 Bad Request", "text/plain", "", "bad request\n");
        net::tcp_close(fd);
        return;
    }
    if method == "GET" && is_relay_ws_upgrade(peek_head[..], path[..]) {
        accept_relay_ws_conn(fd, scfg, hub, metrics, timeout_ms);
        return;
    }
    var head: u8[..4096] = [];
    var body: u8[..2048] = [];
    if read_bounded_http_request(fd, head, body, timeout_ms) {
        dispatch_plain_http(
            fd, method[..], path[..], head[..], body[..], pkarr_store, metrics,
        );
    }
    net::tcp_close(fd);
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
    format(raw_url, "http://", cfg.bind_ip[..], ":", actual_port, "/");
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

fn relayd_step_once(
    listen_fd:       i64,
    scfg:            const ir::RelayServerConfig&,
    http_timeout_ms: u32,
    hub:             ir::RelayServerHub&,
    pkarr_store:     PkarrStore&,
    metrics:         ir::RelayMetricsSnapshot&,
    req_cnt:         i64&,
    last_act_ns:     u64&,
) -> i64 {
    let fd = net::tcp_accept(listen_fd, 5);
    if fd > 0 {
        handle_accepted_conn(fd, scfg, hub, pkarr_store, metrics, http_timeout_ms);
        req_cnt += 1;
        last_act_ns = clock_ns() as u64;
    }
    let active = ir::relay_hub_step(hub, 5);
    sync_relayd_hub_metrics(hub, metrics);
    if active > 0 { last_act_ns = clock_ns() as u64; }
    return active;
}

fn run_relayd_loop(
    listen_fd: i64,
    cfg:       const RelaydConfig&,
    scfg:      const ir::RelayServerConfig&,
) {
    var hub = ir::RelayServerHub { .. };
    var pkarr_store = PkarrStore { .. };
    var metrics = ir::RelayMetricsSnapshot { .. };
    var step:    i64 = 0;
    var req_cnt: i64 = 0;
    var last_act_ns = clock_ns() as u64;

    while true {
        let active = relayd_step_once(
            listen_fd,
            scfg,
            cfg.http_timeout_ms,
            hub,
            pkarr_store,
            metrics,
            req_cnt,
            last_act_ns,
        );
        step += 1;
        if relayd_should_stop(cfg, step, req_cnt, active, last_act_ns) { break; }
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
        banner,
        "READY_PORT:",
        actual_port,
        "\nREADY_URL:",
        scfg.relay_canonical_url[..],
        "\n",
    );
    write_stdout(banner[..]);
    flush_stdout();
    run_relayd_loop(listen_fd, cfg, scfg);
}
