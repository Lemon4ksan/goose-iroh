// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone `iroh-relay` v2/v3 server binary with `/generate_204`, `/ping`, `/healthz`,
// `/metrics`, and `/pkarr`.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace il = iroh_lookup;
namespace ir = iroh_relay;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace tls = wing_tls;

const RELAYD_VERSION:                  const u8[:] = "iroh-relayd 0.1.0\n";
const RELAYD_MAX_HTTP_HEAD:            i64         = 8192;
const RELAYD_MAX_HTTP_BODY:            i64         = 2048;
const RELAYD_MAX_PEM_BYTES:            i64         = 65536;
const RELAYD_MAX_PKARR_RECORDS:        i64         = 256;
const RELAYD_MAX_IDLE_MS:              i64         = 9223372036854;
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

fn is_safe_fs_segment_at(path: const u8[:], seg_start: i64, end: i64) -> bool {
    guard seg_start >= 0 && seg_start <= end && end <= path.len else { return false; }
    return !iblob::is_dotdot_segment(path[seg_start..end]);
}

fn has_safe_fs_segments(path: const u8[:], start: i64) -> bool {
    guard start >= 0 && start <= path.len else { return false; }
    var seg_start = start;
    for i in start..path.len {
        let ch = path[i];
        guard !is_forbidden_fs_byte(ch) && ch != ':' else { return false; }
        if !is_path_sep_char(ch) { continue; }
        guard is_safe_fs_segment_at(path, seg_start, i) else { return false; }
        seg_start = i + 1;
    }
    return is_safe_fs_segment_at(path, seg_start, path.len);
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
        var tmp_url = ib::RelayUrl { .. };
        guard cfg.canonical_url.try_set(val) && ib::parse_relay_url(val, tmp_url) else {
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
        guard num <= RELAYD_MAX_IDLE_MS else {
            return set_relayd_err(cfg, "invalid --idle-ms");
        }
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
//   parse_relayd_args(cfg) -> true
fn parse_relayd_args(cfg: RelaydConfig&) -> bool {
    let argc = arg_count();
    var flag: u8[>..] = [];
    var val:  u8[>..] = [];
    var i:    i64     = 1;
    while i < argc {
        flag.clear();
        arg(i, flag);
        let arg_s = flag[..];
        if arg_s == "--help" || arg_s == "-h" { cfg.show_help = true; return true; }
        if arg_s == "--version" || arg_s == "-V" { cfg.show_version = true; return true; }
        guard i + 1 < argc else { return set_relayd_err(cfg, "missing option value"); }
        val.clear();
        arg(i + 1, val);
        let matched = apply_relayd_kv_opt(arg_s, val[..], cfg) ||
            apply_relayd_path_opt(arg_s, val[..], cfg) ||
            apply_relayd_num_opt(arg_s, val[..], cfg);
        if matched { i += 2; continue; }
        return set_relayd_err(cfg, "unknown CLI option");
    }
    guard (cfg.tls_cert_path.len > 0) == (cfg.tls_key_path.len > 0) else {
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

fn is_valid_challenge_token(tok: const u8[:]) -> bool {
    guard tok.len > 0 && tok.len < 64 else { return false; }
    for b in tok {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
            (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_';
        guard ok else { return false; }
    }
    return true;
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

fn read_transport_http_body(
    tr:         net::Transport&,
    head:       const u8[:],
    trail:      const u8[:],
    out_body:   u8[..2048]&,
    timeout_ms: u32,
) -> bool {
    out_body.clear();
    let body_len, ok_cl = il::parse_content_length_hdr(head, RELAYD_MAX_HTTP_BODY);
    guard ok_cl && body_len >= 0 else { return false; }
    if body_len == 0 { return true; }
    let from_trail = min(trail.len, body_len);
    guard from_trail >= 0 && out_body.try_append(trail[..from_trail]) else { return false; }
    var chunk: u8[1024] = [0; 1024];
    let dl = core::deadline_after(core::millis(timeout_ms));
    while out_body.len < body_len {
        guard !core::is_expired(dl) else { return false; }
        let rem = max(1, core::as_millis(core::remaining(dl)));
        let n = tr.recv_slice(chunk[..], min(rem, timeout_ms) as u32);
        guard n > 0 && n <= chunk.len else { return false; }
        let take = min(n as i64, body_len - out_body.len);
        guard take >= 0 && take <= chunk.len && out_body.try_append(chunk[..take]) else {
            return false;
        }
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
    il::send_simple_http_resp(tr, "204 No Content", "", extra[..], "");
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
        il::send_simple_http_resp(tr, "200 OK", "", "Access-Control-Allow-Origin: *\r\n", "");
        return true;
    }
    if path == "/healthz" {
        il::send_simple_http_resp(tr, "200 OK", "application/json", "", RELAYD_HEALTHZ_JSON);
        return true;
    }
    if path == "/metrics" {
        var body: u8[..3072] = [];
        let ok_m = ir::format_relay_prometheus_metrics(metrics, body);
        il::handle_metrics_req(tr, ok_m, body[..]);
        return true;
    }
    if path == "/" || path == "/index.html" {
        il::send_simple_http_resp(tr, "200 OK", "text/plain", "", "iroh-relayd\n");
        return true;
    }
    return false;
}

fn dispatch_plain_http(
    tr:         net::Transport,
    method:     const u8[:],
    path:       const u8[:],
    head:       const u8[:],
    body:       const u8[:],
    store:      il::PkarrStore&,
    pk_metrics: il::PkarrHttpMetrics&,
    metrics:    const ir::RelayMetricsSnapshot&,
) {
    if method == "GET" && dispatch_get_static(tr, path, head, metrics) {
        return;
    }
    let z32, ok_pk = path.strip_prefix("/pkarr/");
    if ok_pk && z32.len > 0 {
        il::handle_pkarr_route(tr, method, z32, body, store, pk_metrics);
        return;
    }
    il::send_simple_http_resp(tr, "404 Not Found", "text/plain", "", "not found\n");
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
    metrics.sessions_disconnected = max(hub.sessions_closed, closed_cnt as u64);
    metrics.datagrams_forwarded = hub.datagrams_forwarded;
    metrics.datagrams_dropped = hub.datagrams_dropped;
    metrics.bytes_forwarded = hub.bytes_forwarded;
    metrics.pings_received = hub.pings_received;
    metrics.pongs_sent = hub.pongs_sent;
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
    pkarr_store: il::PkarrStore&,
    pk_metrics:  il::PkarrHttpMetrics&,
    metrics:     ir::RelayMetricsSnapshot&,
    timeout_ms:  u32,
) {
    var body: u8[..2048] = [];
    if read_transport_http_body(tr, head, trail, body, timeout_ms) {
        dispatch_plain_http(
            tr, method, path, head, body[..], pkarr_store, pk_metrics, metrics,
        );
    } else {
        il::send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "bad request\n");
    }
    tr.close();
}

fn handle_accepted_transport(
    tr_in:       net::Transport,
    scfg:        const ir::RelayServerConfig&,
    hub:         ir::RelayServerHub&,
    pkarr_store: il::PkarrStore&,
    pk_metrics:  il::PkarrHttpMetrics&,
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
    var method: u8[..16]   = [];
    var path:   u8[..256]  = [];
    var query:  u8[..2048] = [];
    guard il::parse_http_req_line(head[..], method, path, query) else {
        il::send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "bad request\n");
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
        tr, method[..], path[..], head[..], trail[..], pkarr_store, pk_metrics, metrics, timeout_ms,
    );
}

fn accept_relayd_conn(
    fd:          i64,
    use_tls:     bool,
    scfg:        const ir::RelayServerConfig&,
    tls_cfg:     const tls::ServerHandshakeConfig&,
    hub:         ir::RelayServerHub&,
    pkarr_store: il::PkarrStore&,
    pk_metrics:  il::PkarrHttpMetrics&,
    metrics:     ir::RelayMetricsSnapshot&,
    timeout_ms:  u32,
) {
    if !use_tls {
        let tr = net::Transport.Tcp { fd: fd };
        handle_accepted_transport(
            tr, scfg, hub, pkarr_store, pk_metrics, metrics, timeout_ms,
        );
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
    handle_accepted_transport(tr, scfg, hub, pkarr_store, pk_metrics, metrics, timeout_ms);
}

fn build_server_cfg(cfg: const RelaydConfig&, actual_port: u16) -> ir::RelayServerConfig, bool {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: cfg.min_version,
        ..
    };
    let _ = scfg.auth_token.try_set(cfg.auth_token[..]);
    if cfg.canonical_url.len > 0 {
        var rurl = ib::RelayUrl { .. };
        guard ib::parse_relay_url(cfg.canonical_url[..], rurl) &&
            ib::relay_url_signature_canonical(rurl, scfg.relay_canonical_url) else {
            return scfg, false;
        }
        return scfg, scfg.relay_canonical_url.len > 0;
    }
    var raw_url: u8[..128] = [];
    let scheme = if cfg.tls_cert_path.len > 0 { "https://" } else { "http://" };
    let need_brackets = cfg.bind_ip.len > 0 && cfg.bind_ip[0] != '[' &&
        core::contains_byte(cfg.bind_ip[..], ':');
    if need_brackets {
        format(raw_url, scheme, "[", cfg.bind_ip[..], "]:", actual_port, "/");
    } else {
        format(raw_url, scheme, cfg.bind_ip[..], ":", actual_port, "/");
    }
    var rurl = ib::RelayUrl { .. };
    guard ib::parse_relay_url(raw_url[..], rurl) &&
        ib::relay_url_signature_canonical(rurl, scfg.relay_canonical_url) else {
        return scfg, false;
    }
    return scfg, scfg.relay_canonical_url.len > 0;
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
        let idle_ns = core::mul_sat_u64(cfg.idle_timeout_ms, 1000000);
        if now_ns >= last_act_ns && now_ns - last_act_ns >= idle_ns { return true; }
    }
    return false;
}

struct RelaydState {
    metrics:     ir::RelayMetricsSnapshot = ir::RelayMetricsSnapshot { .. },
    req_cnt:     i64                      = 0,
    last_act_ns: u64                      = 0,
    pk_metrics:  il::PkarrHttpMetrics     = il::PkarrHttpMetrics { .. },
    pkarr_store: il::PkarrStore           = il::PkarrStore { .. },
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
            state.pk_metrics,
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
    var cfg = RelaydConfig { .. };
    if !parse_relayd_args(cfg) {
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
    var loaded: i64 = 0;
    if !il::init_pkarr_store(
        cfg.pkarr_dir[..],
        state.pkarr_store,
        loaded,
        il::PkarrStoreFormat.RelayPayload,
        RELAYD_MAX_PKARR_RECORDS,
    ) {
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
    let scfg, ok_scfg = build_server_cfg(cfg, actual_port);
    if !ok_scfg {
        write_stderr("iroh_relayd: invalid canonical relay URL\n");
        exit(1);
    }
    var banner: u8[..384] = [];
    format(
        banner, "READY_PORT:", actual_port, "\nREADY_URL:", scfg.relay_canonical_url[..], "\n",
    );
    write_stdout(banner[..]);
    flush_stdout();
    run_relayd_loop(listen_fd, cfg, scfg, tls_cfg, state);
}
