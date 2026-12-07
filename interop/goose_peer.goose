// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cross-implementation Goose peer CLI verifying wire interop with Rust iroh.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import iroh from "..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ir = iroh_relay;

struct PeerArgs {
    mode:         u8[..32]  = [],
    seed_hex:     u8[..64]  = [],
    peer_id_hex:  u8[..64]  = [],
    peer_ip:      u8[..64]  = [],
    peer_port:    u16       = 0,
    relay_url:    u8[..256] = [],
    pkarr_url:    u8[..256] = [],
    ca_der_path:  u8[..256] = [],
    alpn:         u8[..128] = "iroh-interop/1",
    msg:          u8[..512] = "hello",
    reply_prefix: u8[..128] = "echo:",
    expect_reply: u8[..512] = "echo:hello",
    min_ver:      u8[..16]  = "v2",
    expect_ver:   u8[..16]  = "",
    expect_auth:  u8[..32]  = "",
    require_qad:  bool      = false,
    expect_rej:   bool      = false,
    timeout_ms:   i64       = 15000,
}

// Parses a 64-character lowercase/uppercase hex string into a 32-byte buffer.
//
// Example:
//   parse_hex32("0000000000000000000000000000000000000000000000000000000000000000", out) -> true
fn parse_hex32(hex_s: const u8[:], out: u8[32]&) -> bool {
    guard hex_s.len == 64 else { return false; }
    for i in 32 {
        let b, ok = core::parse_u8_hex(hex_s[i * 2..i * 2 + 2]);
        guard ok else { return false; }
        out[i] = b;
    }
    return true;
}

// Parses a 64-hex EndpointId string into an `EndpointId`.
//
// Example:
//   parse_peer_id_hex(hex_str, id) -> true
fn parse_peer_id_hex(hex_s: const u8[:], out: ib::EndpointId&) -> bool {
    var raw: u8[32] = [0; 32];
    guard parse_hex32(hex_s, raw) else { return false; }
    let id, ok = ib::parse_endpoint_id_bytes(raw[..]);
    guard ok else { return false; }
    out = id;
    return true;
}

// Parses a relay protocol version flag (`v2` or `v3`).
//
// Example:
//   parse_relay_ver_flag("v3") -> RelayProtocolVersion.V3, true
fn parse_relay_ver_flag(val: const u8[:]) -> ir::RelayProtocolVersion, bool {
    if val == "v2" { return ir::RelayProtocolVersion.V2, true; }
    if val == "v3" { return ir::RelayProtocolVersion.V3, true; }
    return ir::RelayProtocolVersion.V2, false;
}

fn format_hex32(raw: const u8[32]&, out: u8[..64]&) {
    out.clear();
    for i in 32 {
        core::format_u8_hex(raw[i], out, false);
    }
}

fn fail_msg(msg: const u8[:]) {
    var out: u8[..256] = [];
    let _ = out.try_append("ERROR: ") && out.try_append(msg) && out.try_push('\n');
    write_stderr(out[..]);
    exit(1);
}

fn apply_target_arg(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool, bool {
    if flag == "--mode" { return true, out.mode.try_set(val); }
    if flag == "--seed-hex" { return true, out.seed_hex.try_set(val); }
    if flag == "--peer-id-hex" { return true, out.peer_id_hex.try_set(val); }
    if flag == "--peer-ip" { return true, out.peer_ip.try_set(val); }
    if flag == "--relay-url" { return true, out.relay_url.try_set(val); }
    if flag == "--pkarr-url" { return true, out.pkarr_url.try_set(val); }
    if flag == "--ca-der" { return true, out.ca_der_path.try_set(val); }
    return false, true;
}

fn apply_msg_arg(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool, bool {
    if flag == "--alpn" { return true, out.alpn.try_set(val); }
    if flag == "--msg" { return true, out.msg.try_set(val); }
    if flag == "--reply-prefix" { return true, out.reply_prefix.try_set(val); }
    if flag == "--expect-reply" { return true, out.expect_reply.try_set(val); }
    if flag == "--min-ver" { return true, out.min_ver.try_set(val); }
    if flag == "--expect-ver" { return true, out.expect_ver.try_set(val); }
    if flag == "--expect-auth" { return true, out.expect_auth.try_set(val); }
    return false, true;
}

fn apply_num_arg(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool {
    if flag == "--peer-port" {
        let p, ok_p = core::parse_i64_dec(val);
        guard ok_p && p >= 0 && p <= 65535 else { return false; }
        out.peer_port = p as u16;
        return true;
    }
    if flag == "--require-qad" {
        out.require_qad = val == "1";
        return true;
    }
    if flag == "--expect-reject" {
        out.expect_rej = val == "1";
        return true;
    }
    if flag == "--timeout-ms" {
        let t, ok_t = core::parse_i64_dec(val);
        guard ok_t && t > 0 && t <= 600000 else { return false; }
        out.timeout_ms = t;
        return true;
    }
    return false;
}

fn apply_peer_arg_pair(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool {
    let h1, ok1 = apply_target_arg(flag, val, out);
    if h1 { return ok1; }
    let h2, ok2 = apply_msg_arg(flag, val, out);
    if h2 { return ok2; }
    return apply_num_arg(flag, val, out);
}

// Parses command-line arguments into `PeerArgs`.
//
// Example:
//   parse_cli_args(args(), cfg) -> true
fn parse_cli_args<S>(argv: const S[:], out: PeerArgs&) -> bool {
    guard argv.len >= 3 && (argv.len % 2) == 1 else { return false; }
    let pair_count = (argv.len - 1) / 2;
    for k in pair_count {
        let idx = 1 + k * 2;
        guard apply_peer_arg_pair(argv[idx], argv[idx + 1], out) else { return false; }
    }
    return out.mode.len > 0;
}

fn load_ca_der(path: const u8[:], out: u8[..4096]&) -> bool {
    guard path.len > 0 else { return true; }
    var raw: u8[>..] = [];
    guard read_file(path, raw) && raw.len > 0 else { return false; }
    return out.try_set(raw[..]);
}

fn build_secret_key(seed_hex: const u8[:]) -> ib::SecretKey, bool {
    var seed: u8[32] = [0; 32];
    guard parse_hex32(seed_hex, seed) else { return ib::SecretKey { .. }, false; }
    return ib::secret_key_from_bytes(seed[..]);
}

fn check_relay_auth_expectations(cli: const ir::RelayClient&, args: const PeerArgs&) -> bool {
    if args.expect_ver.len > 0 {
        let exp_v, ok_v = parse_relay_ver_flag(args.expect_ver[..]);
        guard ok_v && cli.protocol_version == exp_v else { return false; }
    }
    if args.expect_auth == "ekm" {
        return cli.auth_mechanism == ir::RelayAuthMechanism.SignedKeyMaterial;
    }
    if args.expect_auth == "challenge" {
        return cli.auth_mechanism == ir::RelayAuthMechanism.SignedChallenge;
    }
    return true;
}

fn wait_relay_pong(cli: ir::RelayClient&, ping_data: const u8[8]&, timeout_ms: i64) -> bool {
    var ev = ir::RelayToClientMsg { .. };
    var buf: u8[>..] = [];
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        let rc = ir::relay_client_recv(cli, 500, ev, buf);
        if rc == 1 && ev.kind == ir::RelayToClientKind.Pong {
            return core::ct_eq_bytes(ev.ping_data[..], ping_data[..]);
        }
        if rc == 0 || rc == -1 { return false; }
    }
    return false;
}

fn wait_relay_datagram(
    cli:        ir::RelayClient&,
    peer_id:    const ib::EndpointId&,
    expect_msg: const u8[:],
    timeout_ms: i64,
) -> bool {
    var ev = ir::RelayToClientMsg { .. };
    var buf: u8[>..] = [];
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        let rc = ir::relay_client_recv(cli, 500, ev, buf);
        if rc == 1 && ev.kind == ir::RelayToClientKind.Datagrams {
            let pay = buf[ev.payload_off..ev.payload_off + ev.payload_len];
            return core::ct_eq_bytes(ev.remote_id.bytes[..], peer_id.bytes[..])
                && pay == expect_msg;
        }
        if rc == 0 || rc == -1 { return false; }
    }
    return false;
}

fn run_relay_client_mode(args: const PeerArgs&) {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    var rurl = ib::RelayUrl { .. };
    if !ib::parse_relay_url(args.relay_url[..], rurl) { fail_msg("invalid --relay-url"); }
    let min_v, ok_mv = parse_relay_ver_flag(args.min_ver[..]);
    if !ok_mv { fail_msg("invalid --min-ver"); }

    var cfg = ir::RelayClientConfig {
        secret_key:           sk,
        relay_url:            rurl,
        min_protocol_version: min_v,
        allow_loopback_ssrf:  true,
        connect_timeout_ms:   args.timeout_ms as u32,
        read_timeout_ms:      args.timeout_ms as u32,
        ..
    };
    if !load_ca_der(args.ca_der_path[..], cfg.custom_ca_der) {
        fail_msg("failed to load --ca-der");
    }

    var cli = ir::RelayClient { .. };
    let ok_conn = ir::relay_client_connect(cfg, cli);
    if args.expect_rej {
        if ok_conn {
            ir::relay_client_close(cli);
            fail_msg("expected relay downgrade/connection rejection");
        }
        print("GOOSE_RELAY_REJECT_OK\n");
        flush_stdout();
        return;
    }
    if !ok_conn { fail_msg("relay_client_connect failed"); }
    defer ir::relay_client_close(cli);
    if !check_relay_auth_expectations(cli, args) { fail_msg("relay auth/version mismatch"); }

    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    let ping8: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    if !ir::relay_client_send_ping(cli, ping8) || !wait_relay_pong(cli, ping8, args.timeout_ms) {
        fail_msg("relay ping/pong failed");
    }
    if !ir::relay_client_send_datagram(cli, peer_id, args.msg[..]) {
        fail_msg("relay_client_send_datagram failed");
    }
    if !wait_relay_datagram(cli, peer_id, args.expect_reply[..], args.timeout_ms) {
        fail_msg("relay_client_recv datagram mismatch or timeout");
    }
    print("GOOSE_RELAY_OK\n");
    flush_stdout();
}

struct PeerState {
    conn_id:   u64            = 0,
    connected: bool           = false,
    incoming:  bool           = false,
    rejected:  bool           = false,
    closed:    bool           = false,
    got_qad:   bool           = false,
    got_fin:   bool           = false,
    rx_stream: u64            = 0,
    remote_id: ib::EndpointId = ib::EndpointId { .. },
    alpn:      u8[..255]      = [],
    qad_ip:    u8[..64]       = [],
    qad_port:  u16            = 0,
    rx_buf:    u8[>..]        = [],
}

fn drain_ep_events(ep: ie::Endpoint&, st: PeerState&, chunk: u8[>..]&) {
    var ev = ie::IrohEndpointEvent { .. };
    var fin = false;
    while ie::endpoint_poll_event(ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected {
            st.connected = true;
            st.conn_id = ev.conn_id;
            st.remote_id = ev.remote_id;
            let _ = st.alpn.try_set(ev.alpn[..]);
        } else if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            st.incoming = true;
            st.conn_id = ev.conn_id;
            st.remote_id = ev.remote_id;
            let _ = st.alpn.try_set(ev.alpn[..]);
        } else if ev.kind == ie::IrohEndpointEventKind.ObservedAddress {
            st.got_qad = true;
            let _ = st.qad_ip.try_set(ev.peer_ip[..]);
            st.qad_port = ev.peer_port;
        } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
            chunk.clear();
            let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, chunk, fin);
            st.rx_stream = ev.stream_id;
            if n > 0 { st.rx_buf.append(chunk[..n]); }
            if fin { st.got_fin = true; }
        } else if ev.kind == ie::IrohEndpointEventKind.AuthRejected {
            st.rejected = true;
        } else if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
            st.closed = true;
        }
    }
}

enum EpBindRole {
    DirectDial,
    DirectAccept,
    PkarrDial,
    PkarrAccept,
}

fn apply_ep_relay_cfg(args: const PeerArgs&, cfg: ie::EndpointConfig&) {
    guard args.relay_url.len > 0 else { return; }
    if !ib::parse_relay_url(args.relay_url[..], cfg.relay_url) {
        fail_msg("invalid --relay-url");
    }
    cfg.has_relay_url = true;
    cfg.relay_allow_loopback_ssrf = true;
    if !load_ca_der(args.ca_der_path[..], cfg.relay_custom_ca_der) {
        fail_msg("failed to load --ca-der");
    }
}

fn bind_ep_from_args(args: const PeerArgs&, role: EpBindRole) -> ie::Endpoint {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    let use_udp = role == EpBindRole.DirectDial || role == EpBindRole.DirectAccept;
    let with_alpn = role == EpBindRole.DirectAccept || role == EpBindRole.PkarrAccept;

    var cfg = ie::EndpointConfig {
        secret_key:                sk,
        has_secret_key:            true,
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  use_udp,
        max_conns:                 16,
        idle_timeout_ms:           15000,
        enable_address_discovery:  use_udp,
        address_discovery_mode:    if use_udp { 2 } else { 0 },
        nat_traversal_concurrency: if use_udp { 4 } else { 0 },
        ..
    };
    if with_alpn && !ie::append_alpn_label(cfg.alpn_wire, args.alpn[..]) {
        fail_msg("invalid --alpn");
    }
    apply_ep_relay_cfg(args, cfg);
    let ep, err = ie::endpoint_bind(cfg);
    if err != ie::IrohEndpointError.None { fail_msg("endpoint_bind failed"); }
    return ep;
}

fn step_ep_now(ep: ie::Endpoint&) {
    let now_ns = clock_ns() as u64;
    ie::endpoint_step(ep, now_ns);
}

fn pump_until_dial_connected(
    ep:         ie::Endpoint&,
    st:         PeerState&,
    chunk:      u8[>..]&,
    timeout_ms: i64,
) -> bool {
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        drain_ep_events(ep, st, chunk);
        if st.connected { return true; }
        if st.rejected || st.closed { return false; }
        sleep_ms(2);
    }
    return false;
}

fn pump_until_dial_reply(
    ep:          ie::Endpoint&,
    st:          PeerState&,
    chunk:       u8[>..]&,
    require_qad: bool,
    timeout_ms:  i64,
) -> bool {
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        drain_ep_events(ep, st, chunk);
        if st.got_fin && (!require_qad || st.got_qad) { return true; }
        if st.rejected || st.closed { return st.got_fin && (!require_qad || st.got_qad); }
        sleep_ms(2);
    }
    return false;
}

fn flush_ep_ticks(ep: ie::Endpoint&, ticks: i64) {
    for _ in ticks {
        step_ep_now(ep);
        sleep_ms(2);
    }
}

fn is_loopback_qad_ip(ip_txt: const u8[:]) -> bool {
    let ip, ok = core::parse_ip_addr(ip_txt);
    guard ok else { return false; }
    if ip.family == core::IpFamily.V4 {
        return ip.bytes[0] == 127 && ip.bytes[1] == 0 && ip.bytes[2] == 0 && ip.bytes[3] == 1;
    }
    if ip.family == core::IpFamily.V6 {
        for i in 10 {
            if ip.bytes[i] != 0 { return false; }
        }
        return ip.bytes[10] == 0xFF && ip.bytes[11] == 0xFF &&
            ip.bytes[12] == 127 && ip.bytes[13] == 0 && ip.bytes[14] == 0 && ip.bytes[15] == 1;
    }
    return false;
}

fn dial_ep_target(
    ep:        ie::Endpoint&,
    peer_id:   const ib::EndpointId&,
    args:      const PeerArgs&,
    use_pkarr: bool,
) -> u64 {
    let now_ns = clock_ns() as u64;
    if use_pkarr {
        var pcfg = il::PkarrRelayConfig {
            allow_loopback_ssrf: true,
            timeout_ms:          args.timeout_ms as u32,
            ..
        };
        let _ = pcfg.relay_url.try_set(args.pkarr_url[..]);
        let cid, err_d = ie::endpoint_dial_by_id_pkarr(ep, peer_id, pcfg, args.alpn[..], now_ns);
        if err_d != ie::IrohEndpointError.None || cid == 0 { fail_msg("pkarr dial failed"); }
        return cid;
    }
    let ip, ok_ip = core::parse_ip_addr(args.peer_ip[..]);
    if !ok_ip { fail_msg("invalid --peer-ip"); }
    var addr = ib::EndpointAddr { id: peer_id, .. };
    if !ib::endpoint_addr_add_ip(addr, ip, args.peer_port) { fail_msg("bad peer addr"); }
    let cid, err_d = ie::endpoint_dial(ep, addr, args.alpn[..], now_ns);
    if err_d != ie::IrohEndpointError.None || cid == 0 { fail_msg("endpoint dial failed"); }
    return cid;
}

fn verify_dial_reply(
    ep:   const ie::Endpoint&,
    st:   const PeerState&,
    args: const PeerArgs&,
) {
    if st.rx_buf[..] != args.expect_reply[..] { fail_msg("stream reply mismatch"); }
    guard args.require_qad else { return; }
    if !is_loopback_qad_ip(st.qad_ip[..]) || st.qad_port != ep.local_port {
        var qerr: u8[..256] = [];
        format(qerr, "QAD mismatch got=", st.qad_ip[..], ":", st.qad_port, " local=", ep.local_port);
        fail_msg(qerr[..]);
    }
}

fn run_dial_mode(args: const PeerArgs&, use_pkarr: bool) {
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    let role = if use_pkarr { EpBindRole.PkarrDial } else { EpBindRole.DirectDial };
    var ep = bind_ep_from_args(args, role);
    defer ie::endpoint_close(ep);

    let cid = dial_ep_target(ep, peer_id, args, use_pkarr);
    var st = PeerState { .. };
    var chunk: u8[>..] = [];
    if !pump_until_dial_connected(ep, st, chunk, args.timeout_ms) {
        fail_msg("quic handshake failed or timed out");
    }
    if !core::ct_eq_bytes(st.remote_id.bytes[..], peer_id.bytes[..]) ||
        st.alpn[..] != args.alpn[..] {
        fail_msg("rpk remote_id or alpn mismatch");
    }
    if args.require_qad {
        let _ = ie::endpoint_send_observed_address(ep, cid, 1, "127.0.0.1", args.peer_port);
    }
    let sid, ok_s = ie::endpoint_open_bidi_stream(ep, cid);
    if !ok_s { fail_msg("open_bidi_stream failed"); }
    let _, ok_w = ie::endpoint_stream_write(ep, cid, sid, args.msg[..], true);
    if !ok_w { fail_msg("stream_write failed"); }
    if !pump_until_dial_reply(ep, st, chunk, args.require_qad, args.timeout_ms) {
        fail_msg("stream reply or QAD timed out");
    }
    verify_dial_reply(ep, st, args);
    ie::endpoint_close_conn(ep, cid, 0, "done");
    flush_ep_ticks(ep, 8);
    print("GOOSE_DIAL_OK\n");
    flush_stdout();
}

fn publish_pkarr_self(ep: const ie::Endpoint&, args: const PeerArgs&) {
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: true,
        timeout_ms:          args.timeout_ms as u32,
        ..
    };
    if !pcfg.relay_url.try_set(args.pkarr_url[..]) { fail_msg("invalid --pkarr-url"); }
    var info = il::EndpointInfo { endpoint_id: ep.local_id, .. };
    if !il::endpoint_info_add_relay(info, args.relay_url[..]) {
        fail_msg("endpoint_info_add_relay failed");
    }
    var spkt = il::PkarrSignedPacket { .. };
    if !il::pkarr_sign_endpoint_info(
        ep.secret_key, info, 30, il::pkarr_timestamp_now_us(), spkt,
    ) {
        fail_msg("pkarr_sign_endpoint_info failed");
    }
    var status: i32 = 0;
    if !il::pkarr_relay_publish(pcfg, spkt, status) || status != 204 {
        fail_msg("pkarr_relay_publish failed");
    }
}

fn send_accept_reply(
    ep:        ie::Endpoint&,
    st:        const PeerState&,
    exp_peer:  const ib::EndpointId&,
    args:      const PeerArgs&,
    reply_buf: u8[..1024]&,
) -> bool {
    guard core::ct_eq_bytes(st.remote_id.bytes[..], exp_peer.bytes[..]) &&
        st.alpn[..] == args.alpn[..] else {
        return false;
    }
    reply_buf.clear();
    guard reply_buf.try_append(args.reply_prefix[..]) && reply_buf.try_append(st.rx_buf[..]) else {
        return false;
    }
    let _, ok_w = ie::endpoint_stream_write(ep, st.conn_id, st.rx_stream, reply_buf[..], true);
    return ok_w;
}

struct AcceptProgress {
    sent_qad: bool = false,
    replied:  bool = false,
}

fn step_accept_tick(
    ep:        ie::Endpoint&,
    st:        PeerState&,
    chunk:     u8[>..]&,
    exp_peer:  const ib::EndpointId&,
    args:      const PeerArgs&,
    reply_buf: u8[..1024]&,
    prog:      AcceptProgress&,
) -> i32 {
    step_ep_now(ep);
    drain_ep_events(ep, st, chunk);
    if st.rejected { return -1; }
    if args.require_qad && !prog.sent_qad && st.incoming {
        let _ = ie::endpoint_send_observed_address(ep, st.conn_id, 1, "127.0.0.1", 4433);
        prog.sent_qad = true;
    }
    if !prog.replied && st.incoming && st.got_fin {
        guard send_accept_reply(ep, st, exp_peer, args, reply_buf) else { return -1; }
        prog.replied = true;
    }
    let done_qad = !args.require_qad || st.got_qad;
    return if prog.replied && done_qad && st.closed { 1 } else { 0 };
}

fn pump_accept_until_reply(
    ep:       ie::Endpoint&,
    st:       PeerState&,
    chunk:    u8[>..]&,
    exp_peer: const ib::EndpointId&,
    args:     const PeerArgs&,
) -> bool {
    var prog = AcceptProgress { .. };
    var reply_buf: u8[..1024] = [];
    let deadline_ns = clock_ns() + args.timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        let rc = step_accept_tick(ep, st, chunk, exp_peer, args, reply_buf, prog);
        if rc < 0 { return false; }
        if rc > 0 { break; }
        sleep_ms(2);
    }
    guard prog.replied else { return false; }
    if !args.require_qad { return true; }
    return st.got_qad && is_loopback_qad_ip(st.qad_ip[..]) && st.qad_port == ep.local_port;
}

fn run_accept_mode(args: const PeerArgs&, use_pkarr: bool) {
    var exp_peer = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], exp_peer) { fail_msg("invalid --peer-id-hex"); }
    let role = if use_pkarr { EpBindRole.PkarrAccept } else { EpBindRole.DirectAccept };
    var ep = bind_ep_from_args(args, role);
    defer ie::endpoint_close(ep);

    if use_pkarr { publish_pkarr_self(ep, args); }

    var id_hex: u8[..64] = [];
    format_hex32(ep.local_id.bytes, id_hex);
    print("READY id=", id_hex[..], " udp_port=", ep.local_port, "\n");
    flush_stdout();

    var st = PeerState { .. };
    var chunk: u8[>..] = [];
    if !pump_accept_until_reply(ep, st, chunk, exp_peer, args) {
        fail_msg("accept exchange or QAD failed");
    }
    flush_ep_ticks(ep, 10);
    print("GOOSE_ACCEPT_OK\n");
    flush_stdout();
}

fn run_pubkey_mode(args: const PeerArgs&) {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    let pk = ib::secret_key_public(sk);
    var id_hex: u8[..64] = [];
    format_hex32(pk.bytes, id_hex);
    print("PUBKEY ", id_hex[..], "\n");
    flush_stdout();
}

fn main() {
    let argv = args();
    var parsed = PeerArgs { .. };
    if !parse_cli_args(argv[..], parsed) { fail_msg("invalid cli arguments"); }

    if parsed.mode[..] == "pubkey" {
        run_pubkey_mode(parsed);
    } else if parsed.mode[..] == "relay-client" {
        run_relay_client_mode(parsed);
    } else if parsed.mode[..] == "quic-dial" {
        run_dial_mode(parsed, false);
    } else if parsed.mode[..] == "pkarr-dial" {
        run_dial_mode(parsed, true);
    } else if parsed.mode[..] == "quic-accept" {
        run_accept_mode(parsed, false);
    } else if parsed.mode[..] == "pkarr-accept" {
        run_accept_mode(parsed, true);
    } else {
        fail_msg("unknown --mode");
    }
}
