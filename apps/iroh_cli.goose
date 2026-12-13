// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone `iroh` CLI supporting `send`, `recv`, `doctor`, `pin`, `unpin`, `tags`, and `gc`.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@main";
import iroh from "..";
import iroh.lookup.memory;
import iroh.protocol.router;
import iroh.blobs.ticket;
import iroh.blobs.bao_stream;
import iroh.blobs.disk_store;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ip = iroh_protocol;
namespace ir = iroh_relay;

const IROH_CLI_VERSION:       const u8[:] = "iroh-cli 0.1.0\n";
const IROH_CLI_DEFAULT_STORE: const u8[:] = ".iroh-blobs";

enum CliCmd {
    Help,
    Version,
    Send,
    Recv,
    Doctor,
    Pin,
    Unpin,
    Tags,
    Gc,
}

struct CliOptions {
    cmd:                CliCmd     = CliCmd.Help,
    file_path:          u8[..512]  = [],
    ticket_str:         u8[..2048] = [],
    store_dir:          u8[..256]  = [],
    hash_hex:           u8[..64]   = [],
    tag_name:           u8[..64]   = [],
    bind_ip:            u8[..64]   = "127.0.0.1",
    bind_port:          u16        = 0,
    relay_url:          u8[..256]  = [],
    pkarr_url:          u8[..256]  = [],
    dns_udp:            u8[..96]   = [],
    doh_url:            u8[..256]  = [],
    allow_loopback:     bool       = false,
    allow_insecure_tls: bool       = false,
    self_test:          bool       = false,
    is_collection:      bool       = false,
    dry_run:            bool       = false,
    timeout_ms:         u32        = 5000,
    max_ticks:          i64        = 1000,
    max_serves:         i64        = 0,
    err_msg:            u8[..256]  = [],
}

fn cli_fail(opts: CliOptions&, msg: const u8[:]) -> bool {
    let _ = opts.err_msg.try_set(msg);
    return false;
}

fn apply_cli_bool_flag(arg: const u8[:], opts: CliOptions&) -> bool {
    if arg == "--allow-loopback" {
        opts.allow_loopback = true;
        return true;
    }
    if arg == "--insecure" {
        opts.allow_insecure_tls = true;
        return true;
    }
    if arg == "--self-test" {
        opts.self_test = true;
        return true;
    }
    if arg == "--collection" {
        opts.is_collection = true;
        return true;
    }
    if arg == "--dry-run" {
        opts.dry_run = true;
        return true;
    }
    return false;
}

fn apply_cli_str_flag(flag: const u8[:], val: const u8[:], opts: CliOptions&) -> bool {
    if flag == "--bind-ip" { return val.len > 0 && opts.bind_ip.try_set(val); }
    if flag == "--store" {
        return val.len > 0 && iblob::validate_disk_root(val) && opts.store_dir.try_set(val);
    }
    if flag == "--relay" { return opts.relay_url.try_set(val); }
    if flag == "--pkarr" { return opts.pkarr_url.try_set(val); }
    if flag == "--dns-udp" { return opts.dns_udp.try_set(val); }
    if flag == "--doh" { return opts.doh_url.try_set(val); }
    return false;
}

fn apply_cli_num_flag(flag: const u8[:], val: const u8[:], opts: CliOptions&) -> bool {
    let num, ok = core::parse_i64_dec(val);
    guard ok && num >= 0 else { return false; }
    if flag == "--port" && num <= 65535 {
        opts.bind_port = num as u16;
        return true;
    }
    if flag == "--timeout-ms" && num > 0 && num <= 120000 {
        opts.timeout_ms = num as u32;
        return true;
    }
    if flag == "--max-ticks" && num > 0 {
        opts.max_ticks = num;
        return true;
    }
    if flag == "--max-serves" {
        opts.max_serves = num;
        return true;
    }
    return false;
}

fn assign_store_subcommand(arg: const u8[:], opts: CliOptions&) -> bool {
    if arg == "pin" { opts.cmd = CliCmd.Pin; return true; }
    if arg == "unpin" { opts.cmd = CliCmd.Unpin; return true; }
    if arg == "tags" { opts.cmd = CliCmd.Tags; return true; }
    if arg == "gc" { opts.cmd = CliCmd.Gc; return true; }
    return false;
}

fn assign_cli_subcommand(arg: const u8[:], opts: CliOptions&) -> bool {
    if arg == "send" { opts.cmd = CliCmd.Send; return true; }
    if arg == "recv" || arg == "receive" { opts.cmd = CliCmd.Recv; return true; }
    if arg == "doctor" { opts.cmd = CliCmd.Doctor; return true; }
    if arg == "help" { opts.cmd = CliCmd.Help; return true; }
    if assign_store_subcommand(arg, opts) { return true; }
    return cli_fail(opts, "unknown subcommand (expected send, recv, doctor, pin, unpin, tags, gc)");
}

fn assign_xfer_positional(arg: const u8[:], idx: i64, opts: CliOptions&) -> bool {
    if opts.cmd == CliCmd.Send && idx == 1 {
        return opts.file_path.try_set(arg) || cli_fail(opts, "file path too long");
    }
    if opts.cmd == CliCmd.Recv && idx == 1 {
        return opts.ticket_str.try_set(arg) || cli_fail(opts, "ticket too long");
    }
    if opts.cmd == CliCmd.Recv && idx == 2 {
        return opts.file_path.try_set(arg) || cli_fail(opts, "output path too long");
    }
    return cli_fail(opts, "unexpected positional argument");
}

fn assign_tag_positional(arg: const u8[:], idx: i64, opts: CliOptions&) -> bool {
    if opts.cmd == CliCmd.Pin && idx == 1 {
        return opts.hash_hex.try_set(arg) || cli_fail(opts, "invalid blob hash");
    }
    if opts.cmd == CliCmd.Pin && idx == 2 {
        return opts.tag_name.try_set(arg) || cli_fail(opts, "invalid tag name");
    }
    if opts.cmd == CliCmd.Unpin && idx == 1 {
        return opts.tag_name.try_set(arg) || cli_fail(opts, "invalid tag name");
    }
    return cli_fail(opts, "unexpected positional argument");
}

fn assign_cli_positional(arg: const u8[:], pos_idx: i64&, opts: CliOptions&) -> bool {
    let idx = pos_idx;
    pos_idx += 1;
    if idx == 0 { return assign_cli_subcommand(arg, opts); }
    if opts.cmd == CliCmd.Pin || opts.cmd == CliCmd.Unpin {
        return assign_tag_positional(arg, idx, opts);
    }
    return assign_xfer_positional(arg, idx, opts);
}

fn apply_cli_kv_flag(
    argc: i64,
    i:    i64&,
    flag: const u8[:],
    val:  u8[>..]&,
    opts: CliOptions&,
) -> bool {
    guard i + 1 < argc else { return cli_fail(opts, "missing flag value"); }
    val.clear();
    arg(i + 1, val);
    guard apply_cli_str_flag(flag, val[..], opts) || apply_cli_num_flag(flag, val[..], opts) else {
        return cli_fail(opts, "invalid option");
    }
    i += 2;
    return true;
}

fn validate_pin_cli_options(opts: CliOptions&) -> bool {
    let _, ok_h = iblob::parse_blob_hash_hex(opts.hash_hex[..]);
    guard ok_h else { return cli_fail(opts, "pin requires valid 64-hex <hash> <tag>"); }
    guard iblob::validate_tag_name(opts.tag_name[..]) else {
        return cli_fail(opts, "pin requires valid <tag>");
    }
    guard !opts.dry_run else { return cli_fail(opts, "--dry-run only applies to gc"); }
    return true;
}

fn validate_store_cli_options(opts: CliOptions&) -> bool {
    if opts.cmd == CliCmd.Pin { return validate_pin_cli_options(opts); }
    if opts.cmd == CliCmd.Unpin {
        guard iblob::validate_tag_name(opts.tag_name[..]) else {
            return cli_fail(opts, "unpin requires valid <tag>");
        }
        guard !opts.is_collection && !opts.dry_run else {
            return cli_fail(opts, "invalid option for unpin");
        }
        return true;
    }
    if opts.cmd == CliCmd.Tags && (opts.is_collection || opts.dry_run) {
        return cli_fail(opts, "invalid option for tags");
    }
    if opts.cmd == CliCmd.Gc && opts.is_collection {
        return cli_fail(opts, "--collection only applies to pin");
    }
    return true;
}

fn validate_cli_options(opts: CliOptions&) -> bool {
    if opts.cmd == CliCmd.Pin || opts.cmd == CliCmd.Unpin ||
        opts.cmd == CliCmd.Tags || opts.cmd == CliCmd.Gc {
        return validate_store_cli_options(opts);
    }
    if opts.is_collection || opts.dry_run {
        return cli_fail(opts, "--collection/--dry-run only apply to pin/gc");
    }
    if opts.cmd == CliCmd.Send && opts.file_path.len == 0 {
        return cli_fail(opts, "send requires <file>");
    }
    if opts.cmd == CliCmd.Recv && (opts.ticket_str.len == 0 || opts.file_path.len == 0) {
        return cli_fail(opts, "recv requires <ticket> <out_file>");
    }
    return true;
}

// Parses `iroh_cli` arguments into `opts`.
//
// Example:
//   parse_iroh_cli_args(opts) -> true
fn parse_iroh_cli_args(opts: CliOptions&) -> bool {
    let argc = arg_count();
    var flag:    u8[>..] = [];
    var val:     u8[>..] = [];
    var i:       i64     = 1;
    var pos_idx: i64     = 0;
    while i < argc {
        flag.clear();
        arg(i, flag);
        let arg_s = flag[..];
        if arg_s == "--help" || arg_s == "-h" { opts.cmd = CliCmd.Help; return true; }
        if arg_s == "--version" || arg_s == "-V" { opts.cmd = CliCmd.Version; return true; }
        if apply_cli_bool_flag(arg_s, opts) { i += 1; continue; }
        if core::starts_with(arg_s, "--") {
            guard apply_cli_kv_flag(argc, i, arg_s, val, opts) else { return false; }
            continue;
        }
        guard assign_cli_positional(arg_s, pos_idx, opts) else { return false; }
        i += 1;
    }
    return validate_cli_options(opts);
}

fn print_cli_help() {
    write_stdout("Usage: iroh_cli <command> [OPTIONS]\n");
    write_stdout("Commands:\n");
    write_stdout("  send <file>             Hash file with BLAKE3 Bao and serve over QUIC\n");
    write_stdout("  recv <ticket> <out>     Fetch and verify blob from a BlobTicket\n");
    write_stdout("  doctor                  Diagnose relay, Pkarr, DNS, and loopback P2P\n");
    write_stdout("  pin <hash> <tag>        Pin raw blob or HashSeq (--collection) tag\n");
    write_stdout("  unpin <tag>             Remove persistent pin tag\n");
    write_stdout("  tags                    List persistent pin tags in store\n");
    write_stdout("  gc [--dry-run]          Sweep unpinned blobs and stale .part files\n");
    write_stdout("Options:\n");
    write_stdout("  --store <dir>           Disk blob store directory (default .iroh-blobs)\n");
    write_stdout("  --collection            Pin <hash> as HashSeq collection manifest\n");
    write_stdout("  --dry-run               Report gc reclaim stats without deleting\n");
    write_stdout("  --bind-ip <ip>          Local UDP bind IP (default 127.0.0.1)\n");
    write_stdout("  --port <port>           Local UDP bind port (default 0)\n");
    write_stdout("  --relay <url>           Home relay HTTP/HTTPS URL\n");
    write_stdout("  --pkarr <url>           Pkarr relay URL\n");
    write_stdout("  --dns-udp <ip:port>     UDP DNS resolver for doctor\n");
    write_stdout("  --doh <url>             DNS-over-HTTPS resolver for doctor\n");
    write_stdout("  --allow-loopback        Allow loopback relay/Pkarr URLs\n");
    write_stdout("  --insecure              Skip TLS cert verification for dev relays\n");
    write_stdout("  --timeout-ms <ms>       Bounded operation timeout (default 5000)\n");
    write_stdout("  --max-ticks <n>         Bounded event loop iterations (default 1000)\n");
    write_stdout("  --max-serves <n>        Exit send after n completed transfers\n");
    write_stdout("  --self-test             Run in-process loopback diagnostic check\n");
}

fn configure_ep_from_opts(opts: const CliOptions&, cfg: ie::EndpointConfig&) -> bool {
    guard cfg.bind_ip.try_set(opts.bind_ip[..]) else { return false; }
    cfg.bind_port = opts.bind_port;
    cfg.relay_allow_loopback_ssrf = opts.allow_loopback;
    cfg.relay_allow_insecure_tls = opts.allow_insecure_tls;
    if opts.relay_url.len > 0 {
        guard ib::parse_relay_url(opts.relay_url[..], cfg.relay_url) else { return false; }
        cfg.has_relay_url = true;
    }
    return true;
}

fn publish_pkarr_if_configured(opts: const CliOptions&, ep: const ie::Endpoint&) -> bool {
    guard opts.pkarr_url.len > 0 else { return true; }
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: opts.allow_loopback,
        allow_insecure_tls:  opts.allow_insecure_tls,
        timeout_ms:          opts.timeout_ms,
        ..
    };
    guard pcfg.relay_url.try_set(opts.pkarr_url[..]) else { return false; }
    let addr = ie::endpoint_addr(ep);
    let info = il::endpoint_info_from_addr(addr);
    var pkt = il::PkarrSignedPacket { .. };
    guard il::pkarr_sign_endpoint_info(ep.secret_key, info, 30, il::pkarr_timestamp_now_us(), pkt) else {
        return false;
    }
    var st: i32 = 0;
    return il::pkarr_relay_publish(pcfg, pkt, st);
}

fn step_send_router_events(
    router: ip::Router&,
    srv:    iblob::BlobServer&,
    store:  const iblob::BlobStore&,
) {
    var rev = ip::RouterEvent { .. };
    while ip::router_poll_event(router, rev) {
        if rev.has_route && rev.handler_id == iblob::IROH_BLOBS_HANDLER_ID {
            iblob::blob_server_on_event(srv, store, router.ep, rev.ev);
        }
    }
}

fn send_server_done(srv: const iblob::BlobServer&, max_serves: i64) -> bool {
    if max_serves <= 0 || srv.completed_txs < max_serves { return false; }
    for &tx in srv.txs { if tx.active { return false; } }
    return true;
}

fn drain_send_ep(ep: ie::Endpoint&, sim_ns: i64&) {
    for _ in 25 {
        ie::endpoint_step(ep, sim_ns as u64);
        sim_ns += 5000000;
        sleep_ms(2);
    }
}

fn run_send_serve_loop(
    router: ip::Router&,
    store:  const iblob::BlobStore&,
    opts:   const CliOptions&,
    now_ns: u64&,
) {
    var srv = iblob::BlobServer { .. };
    var sim_ns: i64 = now_ns as i64;
    defer now_ns = sim_ns as u64;
    let deadline_ns: i64 = clock_ns() + ((opts.timeout_ms as i64) * 1000000);

    for _ in opts.max_ticks {
        ie::endpoint_step(router.ep, sim_ns as u64);
        step_send_router_events(router, srv, store);
        iblob::blob_server_step(srv, store, router.ep);
        if send_server_done(srv, opts.max_serves) {
            drain_send_ep(router.ep, sim_ns);
            return;
        }
        guard clock_ns() < deadline_ns else { break; }
        sim_ns += 5000000;
        sleep_ms(2);
    }
}

fn execute_send_cmd(opts: const CliOptions&) -> i64 {
    var data: u8[>..] = [];
    guard read_file(opts.file_path[..], data) else {
        write_stderr("iroh_cli send: cannot read input file\n");
        return 1;
    }
    var store = iblob::BlobStore { .. };
    var hash = iblob::BlobHash { .. };
    guard iblob::blob_store_add(store, data[..], iblob::BlobFormat.Raw, hash) else {
        write_stderr("iroh_cli send: blob exceeds max size\n");
        return 1;
    }
    var builder = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(builder, iblob::IROH_BLOBS_ALPN, iblob::IROH_BLOBS_HANDLER_ID));

    var ep_cfg = ie::EndpointConfig { .. };
    guard configure_ep_from_opts(opts, ep_cfg) else {
        write_stderr("iroh_cli send: invalid network config\n");
        return 1;
    }
    var router, err = ip::router_spawn(builder, ep_cfg);
    guard err == ie::IrohEndpointError.None else {
        write_stderr("iroh_cli send: failed to bind endpoint\n");
        return 1;
    }
    var now_ns = 1000000000 as u64;
    defer ip::router_shutdown(router, now_ns);

    let _ = publish_pkarr_if_configured(opts, router.ep);

    let ticket = iblob::BlobTicket {
        addr:   ie::endpoint_addr(router.ep),
        format: iblob::BlobFormat.Raw,
        hash:   hash,
    };
    var ticket_txt: u8[..4096] = [];
    var hash_hex:   u8[..64]   = [];
    var id_z32:     u8[..64]   = [];
    guard iblob::format_blob_ticket(ticket, ticket_txt) &&
        iblob::format_blob_hash_hex(hash, hash_hex) &&
        ib::format_z32(router.ep.local_id, id_z32) else {
        write_stderr("iroh_cli send: failed to format ticket\n");
        return 1;
    }
    print("ENDPOINT_ID:", id_z32[..], "\n");
    print("BLOB_HASH:", hash_hex[..], "\n");
    print("TICKET:", ticket_txt[..], "\n");
    print("READY\n");
    flush_stdout();

    run_send_serve_loop(router, store, opts, now_ns);
    return 0;
}

fn try_pkarr_resolve_fallback(
    opts: const CliOptions&,
    id:   const ib::EndpointId&,
    mem:  il::MemoryLookup&,
    addr: ib::EndpointAddr&,
) {
    guard opts.pkarr_url.len > 0 else { return; }
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: opts.allow_loopback,
        allow_insecure_tls:  opts.allow_insecure_tls,
        timeout_ms:          opts.timeout_ms,
        ..
    };
    guard pcfg.relay_url.try_set(opts.pkarr_url[..]) else { return; }
    var pkt = il::PkarrSignedPacket { .. };
    var st: i32 = 0;
    guard il::pkarr_relay_resolve(pcfg, id, pkt, st) else { return; }
    var info = il::EndpointInfo { .. };
    guard il::pkarr_extract_endpoint_info(pkt, info) else { return; }
    let _ = il::memory_lookup_add_info(mem, info);
    let next_addr, ok_next = il::memory_lookup_get_addr(mem, id);
    if ok_next { addr = next_addr; }
}

fn resolve_recv_target_addr(
    opts:   const CliOptions&,
    ticket: const iblob::BlobTicket&,
    mem:    il::MemoryLookup&,
) -> ib::EndpointAddr, bool {
    guard il::memory_lookup_add_addr(mem, ticket.addr) else {
        return ib::EndpointAddr { .. }, false;
    }
    var addr, ok_mem = il::memory_lookup_get_addr(mem, ticket.addr.id);
    guard ok_mem else { return ib::EndpointAddr { .. }, false; }

    if addr.ip_addrs.len == 0 && addr.relay_urls.len == 0 {
        try_pkarr_resolve_fallback(opts, ticket.addr.id, mem, addr);
    }
    return addr, true;
}

fn step_recv_ep_events(
    ep:       ie::Endpoint&,
    cid:      u64,
    ticket:   const iblob::BlobTicket&,
    cli:      iblob::BlobClientTransfer&,
    started:  bool&,
    out_data: u8[>..]&,
) -> bool {
    var ev = ie::IrohEndpointEvent { .. };
    while ie::endpoint_poll_event(ep, ev) {
        if !started && ev.kind == ie::IrohEndpointEventKind.Connected && ev.conn_id == cid {
            let req = iblob::BlobGetRequest { format: ticket.format, hash: ticket.hash };
            guard iblob::blob_client_start(cli, ep, cid, req) else { return false; }
            started = true;
        } else if started {
            guard iblob::blob_client_on_event(cli, ep, ev, out_data) else { return false; }
        }
        if ev.kind == ie::IrohEndpointEventKind.AuthRejected ||
            (ev.kind == ie::IrohEndpointEventKind.ConnectionClosed && !cli.done) {
            return false;
        }
    }
    return true;
}

fn run_recv_transfer_loop(
    ep:       ie::Endpoint&,
    cid:      u64,
    ticket:   const iblob::BlobTicket&,
    opts:     const CliOptions&,
    out_data: u8[>..]&,
) -> bool {
    out_data.clear();
    var started = false;
    var cli = iblob::BlobClientTransfer { .. };
    var sim_ns: i64 = 1000000000;
    let deadline_ns: i64 = clock_ns() + ((opts.timeout_ms as i64) * 1000000);

    for _ in opts.max_ticks {
        ie::endpoint_step(ep, sim_ns as u64);
        guard step_recv_ep_events(ep, cid, ticket, cli, started, out_data) else {
            return false;
        }
        if started && cli.done {
            return true;
        }
        guard clock_ns() < deadline_ns else { break; }
        sim_ns += 5000000;
        sleep_ms(2);
    }
    return false;
}

fn execute_recv_cmd(opts: const CliOptions&) -> i64 {
    let ticket, ok_t = iblob::parse_blob_ticket(opts.ticket_str[..]);
    guard ok_t else {
        write_stderr("iroh_cli recv: invalid blob ticket\n");
        return 1;
    }
    var mem = il::MemoryLookup { .. };
    let target_addr, ok_addr = resolve_recv_target_addr(opts, ticket, mem);
    guard ok_addr else {
        write_stderr("iroh_cli recv: cannot resolve target endpoint\n");
        return 1;
    }
    var ep_cfg = ie::EndpointConfig { .. };
    guard configure_ep_from_opts(opts, ep_cfg) else {
        write_stderr("iroh_cli recv: invalid network config\n");
        return 1;
    }
    if !ep_cfg.has_relay_url && target_addr.relay_urls.len > 0 {
        ep_cfg.relay_url = target_addr.relay_urls[0];
        ep_cfg.has_relay_url = true;
    }
    var ep, err_b = ie::endpoint_bind(ep_cfg);
    guard err_b == ie::IrohEndpointError.None else {
        write_stderr("iroh_cli recv: endpoint bind failed\n");
        return 1;
    }
    defer ie::endpoint_close(ep);

    let cid, err_d = ie::endpoint_dial(ep, target_addr, iblob::IROH_BLOBS_ALPN, 1000000000);
    guard err_d == ie::IrohEndpointError.None && cid > 0 else {
        write_stderr("iroh_cli recv: dial failed\n");
        return 1;
    }
    var verified: u8[>..] = [];
    let ok_rx = run_recv_transfer_loop(ep, cid, ticket, opts, verified);
    guard ok_rx && write_file_atomic(opts.file_path[..], verified[..]) else {
        write_stderr("iroh_cli recv: transfer or verification failed\n");
        return 1;
    }
    var hex: u8[..64] = [];
    let _ = iblob::format_blob_hash_hex(ticket.hash, hex);
    print("VERIFIED_OK:", verified.len, ":", hex[..], "\n");
    return 0;
}

fn doctor_probe_relay(opts: const CliOptions&, ep: const ie::Endpoint&) -> bool {
    var rurl = ib::RelayUrl { .. };
    guard ib::parse_relay_url(opts.relay_url[..], rurl) else { return false; }

    var probe_url: u8[..320] = [];
    guard probe_url.try_append(rurl.raw[..]) && probe_url.try_append("generate_204") else {
        return false;
    }
    var sess = client::new_session();
    defer sess.close();
    sess.connect_timeout_ms = opts.timeout_ms;
    sess.read_timeout_ms = opts.timeout_ms;
    sess.timeout_ms = opts.timeout_ms;
    sess.set_allow_loopback_ssrf(opts.allow_loopback);
    if opts.allow_insecure_tls { sess.insecure_skip_verify = true; }

    let t0 = clock_ns();
    let resp, err = sess.get(probe_url[..]) { req =>
        req.set_header("X-Iroh-Challenge", "iroh-doctor-probe");
    };
    guard http::ok(err) && resp.status_code == 204 else { return false; }
    let http_ms = (clock_ns() - t0) / 1000000;

    var rcfg = ir::RelayClientConfig {
        secret_key:          ep.secret_key,
        relay_url:           rurl,
        allow_loopback_ssrf: opts.allow_loopback,
        allow_insecure_tls:  opts.allow_insecure_tls,
        connect_timeout_ms:  opts.timeout_ms,
        read_timeout_ms:     opts.timeout_ms,
        ..
    };
    defer ib::zeroize_secret_key(rcfg.secret_key);
    var rcli = ir::RelayClient { .. };
    guard ir::relay_client_connect(rcfg, rcli) else { return false; }
    defer ir::relay_client_close(rcli);

    let ping_data: u8[8] = [0x44, 0x4F, 0x43, 0x54, 0x4F, 0x52, 0x01, 0x02];
    guard ir::relay_client_send_ping(rcli, ping_data) else { return false; }
    var ev = ir::RelayToClientMsg { .. };
    var rx: u8[>..] = [];
    let rc = ir::relay_client_recv(rcli, opts.timeout_ms, ev, rx);
    guard rc == 1 && ev.kind == ir::RelayToClientKind.Pong else { return false; }
    print("DOCTOR_RELAY_OK: http_204_ms=", http_ms, " ws_proto=", ir::relay_protocol_version_str(rcli.protocol_version), "\n");
    return true;
}

fn doctor_run_self_test() -> bool {
    var store = iblob::BlobStore { .. };
    var hash = iblob::BlobHash { .. };
    let payload = "iroh-cli doctor verified bao loopback check payload";
    guard iblob::blob_store_add(store, payload, iblob::BlobFormat.Raw, hash) else { return false; }

    var b = ip::RouterBuilder { .. };
    guard ip::router_builder_accept(b, iblob::IROH_BLOBS_ALPN, iblob::IROH_BLOBS_HANDLER_ID) else {
        return false;
    }
    var srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_s = ip::router_spawn(b, srv_cfg);
    guard err_s == ie::IrohEndpointError.None else { return false; }
    var now_ns = 1000000000 as u64;
    defer ip::router_shutdown(router, now_ns);

    let ticket = iblob::BlobTicket {
        addr:   ie::endpoint_addr(router.ep),
        format: iblob::BlobFormat.Raw,
        hash:   hash,
    };
    var tstr: u8[..2048] = [];
    guard iblob::format_blob_ticket(ticket, tstr) else { return false; }
    let parsed, ok_p = iblob::parse_blob_ticket(tstr[..]);
    guard ok_p else { return false; }

    var mem = il::MemoryLookup { .. };
    guard il::memory_lookup_add_addr(mem, parsed.addr) else { return false; }
    let addr, ok_m = il::memory_lookup_get_addr(mem, parsed.addr.id);
    guard ok_m else { return false; }

    var cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    guard err_c == ie::IrohEndpointError.None else { return false; }
    defer ie::endpoint_close(cli_ep);

    let cid, err_d = ie::endpoint_dial(cli_ep, addr, iblob::IROH_BLOBS_ALPN, now_ns);
    guard err_d == ie::IrohEndpointError.None && cid > 0 else { return false; }

    return doctor_pump_loopback(router, store, cli_ep, cid, parsed, payload, now_ns);
}

fn doctor_pump_loopback(
    router:  ip::Router&,
    store:   const iblob::BlobStore&,
    cli_ep:  ie::Endpoint&,
    cid:     u64,
    ticket:  const iblob::BlobTicket&,
    payload: const u8[:],
    now_ns:  u64&,
) -> bool {
    var srv = iblob::BlobServer { .. };
    var cli = iblob::BlobClientTransfer { .. };
    var out_data: u8[>..] = [];
    var started = false;
    var sim_ns: i64 = now_ns as i64;
    defer now_ns = sim_ns as u64;

    for _ in 160 {
        let cur_ns = sim_ns as u64;
        ie::endpoint_step(router.ep, cur_ns);
        ie::endpoint_step(cli_ep, cur_ns);
        step_send_router_events(router, srv, store);
        iblob::blob_server_step(srv, store, router.ep);
        guard step_recv_ep_events(cli_ep, cid, ticket, cli, started, out_data) else {
            return false;
        }
        if started && cli.done {
            return out_data[..] == payload;
        }
        sim_ns += 5000000;
        sleep_ms(1);
    }
    return false;
}

fn doctor_probe_pkarr(opts: const CliOptions&, ep: const ie::Endpoint&) -> bool {
    guard publish_pkarr_if_configured(opts, ep) else { return false; }
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: opts.allow_loopback,
        allow_insecure_tls:  opts.allow_insecure_tls,
        timeout_ms:          opts.timeout_ms,
        ..
    };
    guard pcfg.relay_url.try_set(opts.pkarr_url[..]) else { return false; }
    var pkt = il::PkarrSignedPacket { .. };
    var st: i32 = 0;
    guard il::pkarr_relay_resolve(pcfg, ep.local_id, pkt, st) else { return false; }
    print("DOCTOR_PKARR_OK: status=", st, "\n");
    return true;
}

fn doctor_probe_dns(opts: const CliOptions&, id: const ib::EndpointId&) -> bool {
    if opts.dns_udp.len > 0 {
        let sa, ok_sa = il::parse_ip_port(opts.dns_udp[..]);
        var ip_buf: u8[..64] = [];
        guard ok_sa && core::format_ip_addr(sa.ip, ip_buf) else { return false; }
        var dcfg = il::DnsLookupConfig {
            udp_server_port: sa.port,
            timeout_ms:      opts.timeout_ms,
            ..
        };
        guard dcfg.udp_server_ip.try_set(ip_buf[..]) else { return false; }
        var info = il::EndpointInfo { .. };
        let found = il::lookup_endpoint_by_id_udp(dcfg, id, il::N0_DNS_ENDPOINT_ORIGIN_PROD, info);
        print("DOCTOR_DNS_UDP: resolved=", if found { "true" } else { "false" }, "\n");
    }
    if opts.doh_url.len > 0 {
        let parsed_url, err_u = core::parse_url(opts.doh_url[..]);
        guard err_u == core::UrlParseError.None && parsed_url.valid else { return false; }
        var dcfg = il::DnsLookupConfig {
            allow_loopback_ssrf: opts.allow_loopback,
            allow_insecure_tls:  opts.allow_insecure_tls,
            timeout_ms:          opts.timeout_ms,
            ..
        };
        guard dcfg.doh_url.try_set(opts.doh_url[..]) else { return false; }
        var info = il::EndpointInfo { .. };
        let found = il::lookup_endpoint_by_id_doh(dcfg, id, il::N0_DNS_ENDPOINT_ORIGIN_PROD, info);
        print("DOCTOR_DOH: resolved=", if found { "true" } else { "false" }, "\n");
    }
    return true;
}

fn execute_doctor_cmd(opts: const CliOptions&) -> i64 {
    var ep_cfg = ie::EndpointConfig { .. };
    guard configure_ep_from_opts(opts, ep_cfg) else {
        write_stderr("iroh_cli doctor: invalid network config\n");
        return 1;
    }
    ep_cfg.has_relay_url = false;
    var ep, err_b = ie::endpoint_bind(ep_cfg);
    guard err_b == ie::IrohEndpointError.None else {
        write_stderr("iroh_cli doctor: failed to bind local UDP endpoint\n");
        return 1;
    }
    defer ie::endpoint_close(ep);

    var id_z32: u8[..64] = [];
    let _ = ib::format_z32(ep.local_id, id_z32);
    print("DOCTOR_LOCAL_ID:", id_z32[..], " udp_port=", ep.local_port, "\n");

    if opts.relay_url.len > 0 && !doctor_probe_relay(opts, ep) {
        write_stderr("iroh_cli doctor: relay probe failed\n");
        return 1;
    }
    if opts.pkarr_url.len > 0 && !doctor_probe_pkarr(opts, ep) {
        write_stderr("iroh_cli doctor: pkarr probe failed\n");
        return 1;
    }
    if !doctor_probe_dns(opts, ep.local_id) {
        write_stderr("iroh_cli doctor: dns probe failed\n");
        return 1;
    }
    if opts.self_test && !doctor_run_self_test() {
        write_stderr("iroh_cli doctor: loopback self-test failed\n");
        return 1;
    }
    print("DOCTOR_OK\n");
    return 0;
}

fn open_cli_store(opts: const CliOptions&) -> iblob::DiskBlobStore, bool {
    let root = if opts.store_dir.len > 0 {
        opts.store_dir[..]
    } else {
        IROH_CLI_DEFAULT_STORE
    };
    return iblob::disk_store_init(root);
}

fn execute_pin_cmd(opts: const CliOptions&) -> i64 {
    let store, ok_st = open_cli_store(opts);
    guard ok_st else {
        write_stderr("iroh_cli pin: failed to open blob store\n");
        return 1;
    }
    let hash, ok_h = iblob::parse_blob_hash_hex(opts.hash_hex[..]);
    guard ok_h else {
        write_stderr("iroh_cli pin: invalid blob hash\n");
        return 1;
    }
    let fmt = if opts.is_collection { iblob::BlobFormat.HashSeq } else { iblob::BlobFormat.Raw };
    guard iblob::disk_store_pin_tag(store, opts.tag_name[..], hash, fmt) else {
        write_stderr("iroh_cli pin: blob missing or invalid collection/tag\n");
        return 1;
    }
    let fmt_str = if opts.is_collection { "hashseq" } else { "raw" };
    print(
        "PIN_OK: tag=",
        opts.tag_name[..],
        " format=",
        fmt_str,
        " hash=",
        opts.hash_hex[..],
    );
    return 0;
}

fn execute_unpin_cmd(opts: const CliOptions&) -> i64 {
    let store, ok_st = open_cli_store(opts);
    guard ok_st else {
        write_stderr("iroh_cli unpin: failed to open blob store\n");
        return 1;
    }
    guard iblob::disk_store_unpin_tag(store, opts.tag_name[..]) else {
        write_stderr("iroh_cli unpin: tag not found or cannot remove\n");
        return 1;
    }
    print("UNPIN_OK: tag=", opts.tag_name[..]);
    return 0;
}

fn execute_tags_cmd(opts: const CliOptions&) -> i64 {
    let store, ok_st = open_cli_store(opts);
    guard ok_st else {
        write_stderr("iroh_cli tags: failed to open blob store\n");
        return 1;
    }
    var tags: iblob::DiskBlobTag[>..] = [];
    guard iblob::disk_store_list_tags(store, tags) else {
        write_stderr("iroh_cli tags: failed to list tags\n");
        return 1;
    }
    var hex: u8[..64] = [];
    for &tag in tags {
        hex.clear();
        let _ = iblob::format_blob_hash_hex(tag.hash, hex);
        let fmt_str = if tag.format == iblob::BlobFormat.HashSeq { "hashseq" } else { "raw" };
        print("TAG: ", tag.name[..], " ", fmt_str, " ", hex[..]);
    }
    print("TAGS_COUNT: ", tags.len);
    return 0;
}

fn execute_gc_cmd(opts: const CliOptions&) -> i64 {
    let store, ok_st = open_cli_store(opts);
    guard ok_st else {
        write_stderr("iroh_cli gc: failed to open blob store\n");
        return 1;
    }
    var stats = iblob::DiskGcStats { .. };
    guard iblob::disk_store_gc_sweep(store, opts.dry_run, stats) else {
        write_stderr("iroh_cli gc: sweep failed\n");
        return 1;
    }
    let dry_str = if opts.dry_run { "true" } else { "false" };
    print(
        "GC_OK: dry_run=",
        dry_str,
        " removed_blobs=",
        stats.removed_blobs,
        " removed_parts=",
        stats.removed_part_files,
        " reclaimed_bytes=",
        stats.reclaimed_bytes,
        " retained_pinned=",
        stats.retained_pinned_count,
    );
    return 0;
}

fn main() {
    var opts = CliOptions { .. };
    if !parse_iroh_cli_args(opts) {
        write_stderr("iroh_cli: ");
        write_stderr(opts.err_msg[..]);
        write_stderr("\n");
        exit(2);
    }
    let code: i64 = match opts.cmd {
        Help => {
            print_cli_help();
            0
        },
        Version => {
            write_stdout(IROH_CLI_VERSION);
            0
        },
        Send => execute_send_cmd(opts),
        Recv => execute_recv_cmd(opts),
        Doctor => execute_doctor_cmd(opts),
        Pin => execute_pin_cmd(opts),
        Unpin => execute_unpin_cmd(opts),
        Tags => execute_tags_cmd(opts),
        Gc => execute_gc_cmd(opts),
    };
    if code != 0 {
        exit(code);
    }
}
