// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cross-implementation Goose peer CLI verifying wire interop with Rust iroh.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace tls = wing_tls;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ip = iroh_protocol;
namespace ir = iroh_relay;

struct PeerArgs {
    mode:           u8[..32]  = [],
    seed_hex:       u8[..64]  = [],
    peer_id_hex:    u8[..64]  = [],
    peer_ip:        u8[..64]  = [],
    peer_port:      u16       = 0,
    relay_url:      u8[..256] = [],
    pkarr_url:      u8[..256] = [],
    doh_url:        u8[..256] = [],
    dns_port:       u16       = 0,
    origin:         u8[..256] = "dns.iroh.local",
    ca_der_path:    u8[..256] = [],
    cert_out:       u8[..256] = [],
    key_out:        u8[..256] = [],
    blob_hash_hex:  u8[..64]  = [],
    blob_hash2_hex: u8[..64]  = [],
    blob_mode:      u8[..16]  = "single",
    blob_len:       i64       = 12345,
    blob_seed:      u8        = 7,
    topic_hex:      u8[..64]  = [],
    alpn:           u8[..128] = "iroh-interop/1",
    msg:            u8[..512] = "hello",
    reply_msg:      u8[..512] = "pong",
    reply_prefix:   u8[..128] = "echo:",
    expect_reply:   u8[..512] = "echo:hello",
    min_ver:        u8[..16]  = "v2",
    expect_ver:     u8[..16]  = "",
    expect_auth:    u8[..32]  = "",
    irpc_mode:      u8[..16]  = "",
    quic_port:      u16       = 0,
    require_qad:    bool      = false,
    expect_rej:     bool      = false,
    skip_bad:       bool      = false,
    timeout_ms:     i64       = 15000,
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
    if flag == "--doh-url" { return true, out.doh_url.try_set(val); }
    if flag == "--origin" { return true, out.origin.try_set(val); }
    if flag == "--ca-der" { return true, out.ca_der_path.try_set(val); }
    if flag == "--cert-out" { return true, out.cert_out.try_set(val); }
    if flag == "--key-out" { return true, out.key_out.try_set(val); }
    if flag == "--blob-hash-hex" { return true, out.blob_hash_hex.try_set(val); }
    if flag == "--blob-hash2-hex" { return true, out.blob_hash2_hex.try_set(val); }
    if flag == "--topic-hex" { return true, out.topic_hex.try_set(val); }
    return false, true;
}

fn apply_msg_arg(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool, bool {
    if flag == "--alpn" { return true, out.alpn.try_set(val); }
    if flag == "--msg" { return true, out.msg.try_set(val); }
    if flag == "--reply-msg" { return true, out.reply_msg.try_set(val); }
    if flag == "--reply-prefix" { return true, out.reply_prefix.try_set(val); }
    if flag == "--expect-reply" { return true, out.expect_reply.try_set(val); }
    if flag == "--min-ver" { return true, out.min_ver.try_set(val); }
    if flag == "--expect-ver" { return true, out.expect_ver.try_set(val); }
    if flag == "--expect-auth" { return true, out.expect_auth.try_set(val); }
    if flag == "--irpc-mode" { return true, out.irpc_mode.try_set(val); }
    if flag == "--blob-mode" { return true, out.blob_mode.try_set(val); }
    return false, true;
}

fn apply_port_or_blob_arg(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool, bool {
    if flag == "--peer-port" {
        let p, ok_p = core::parse_i64_dec(val);
        guard ok_p && p >= 0 && p <= 65535 else { return true, false; }
        out.peer_port = p as u16;
        return true, true;
    }
    if flag == "--dns-port" {
        let p, ok_p = core::parse_i64_dec(val);
        guard ok_p && p >= 0 && p <= 65535 else { return true, false; }
        out.dns_port = p as u16;
        return true, true;
    }
    if flag == "--quic-port" {
        let p, ok_p = core::parse_i64_dec(val);
        guard ok_p && p >= 0 && p <= 65535 else { return true, false; }
        out.quic_port = p as u16;
        return true, true;
    }
    if flag == "--blob-len" {
        let n, ok_n = core::parse_i64_dec(val);
        guard ok_n && n >= 0 && n <= 16777216 else { return true, false; }
        out.blob_len = n;
        return true, true;
    }
    if flag == "--blob-seed" {
        let s, ok_s = core::parse_i64_dec(val);
        guard ok_s && s >= 0 && s <= 255 else { return true, false; }
        out.blob_seed = s as u8;
        return true, true;
    }
    return false, true;
}

fn apply_num_arg(flag: const u8[:], val: const u8[:], out: PeerArgs&) -> bool {
    let h, ok_h = apply_port_or_blob_arg(flag, val, out);
    if h { return ok_h; }
    if flag == "--require-qad" {
        out.require_qad = val == "1";
        return true;
    }
    if flag == "--expect-reject" {
        out.expect_rej = val == "1";
        return true;
    }
    if flag == "--skip-bad" {
        out.skip_bad = val == "1";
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

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[..4096]&) {
    if !out.try_append("-----BEGIN ") || !out.try_append(label) || !out.try_append("-----\n") {
        fail_msg("pem header overflow");
    }
    var b64: u8[..4096] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        if !out.try_append(b64[pos..end]) || !out.try_push('\n') { fail_msg("pem body overflow"); }
        pos = end;
    }
    if !out.try_append("-----END ") || !out.try_append(label) || !out.try_append("-----\n") {
        fail_msg("pem footer overflow");
    }
}

fn run_write_test_pem_mode(args: const PeerArgs&) {
    if args.cert_out.len == 0 || args.key_out.len == 0 {
        fail_msg("--cert-out and --key-out required");
    }
    let seed: u8[32] = [0x35; 32];
    var cert_der: u8[..2048] = [];
    if !tls::build_test_ed25519_cert_der(
        seed, "127.0.0.1", "localhost", "127.0.0.1", cert_der,
    ) {
        fail_msg("build_test_ed25519_cert_der failed");
    }
    var cert_pem: u8[..4096] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    let pkcs8_hdr: u8[16] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    var pkcs8_der: u8[..64] = [];
    defer core::secure_zeroize_slice(pkcs8_der[..]);
    if !pkcs8_der.try_append(pkcs8_hdr[..]) || !pkcs8_der.try_append(seed[..]) {
        fail_msg("pkcs8 buffer overflow");
    }
    var key_pem: u8[..4096] = [];
    defer core::secure_zeroize_slice(key_pem[..]);
    append_pem_block("PRIVATE KEY", pkcs8_der[..], key_pem);
    if !write_file_atomic(args.cert_out[..], cert_pem[..]) ||
        !write_file_atomic(args.key_out[..], key_pem[..]) {
        fail_msg("failed writing PEM files");
    }
    if args.ca_der_path.len > 0 && !write_file_atomic(args.ca_der_path[..], cert_der[..]) {
        fail_msg("failed writing --ca-der");
    }
    print("GOOSE_PEM_OK\n");
    flush_stdout();
}

fn check_resolved_info_relay(info: const il::EndpointInfo&, expect_relay: const u8[:]) {
    if expect_relay.len == 0 { return; }
    if info.relay_urls.len == 0 || info.relay_urls[0].raw[..] != expect_relay {
        fail_msg("resolved EndpointInfo relay mismatch");
    }
}

fn verify_dns_peer_lookups(
    args:   const PeerArgs&,
    pcfg:   const il::PkarrRelayConfig&,
    unk_id: const ib::EndpointId&,
) {
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    if args.pkarr_url.len > 0 {
        var res_pkt = il::PkarrSignedPacket { .. };
        var st: i32 = 0;
        if !il::pkarr_relay_resolve(pcfg, peer_id, res_pkt, st) || st != 200 {
            fail_msg("pkarr_relay_resolve failed");
        }
        var pinfo = il::EndpointInfo { .. };
        if !il::pkarr_extract_endpoint_info(res_pkt, pinfo) {
            fail_msg("pkarr_extract_endpoint_info failed");
        }
        check_resolved_info_relay(pinfo, args.relay_url[..]);
    }
    var dcfg = il::DnsLookupConfig {
        udp_server_port:     args.dns_port,
        allow_loopback_ssrf: true,
        timeout_ms:          args.timeout_ms as u32,
        ..
    };
    if !dcfg.udp_server_ip.try_set("127.0.0.1") || !dcfg.doh_url.try_set(args.doh_url[..]) {
        fail_msg("invalid dns config");
    }
    var info_out = il::EndpointInfo { .. };
    if args.dns_port > 0 {
        if !il::lookup_endpoint_by_id_udp(dcfg, peer_id, args.origin[..], info_out) {
            fail_msg("lookup_endpoint_by_id_udp failed");
        }
        check_resolved_info_relay(info_out, args.relay_url[..]);
        if il::lookup_endpoint_by_id_udp(dcfg, unk_id, args.origin[..], info_out) {
            fail_msg("expected NXDOMAIN on UDP DNS");
        }
    }
    if args.doh_url.len > 0 {
        if !il::lookup_endpoint_by_id_doh(dcfg, peer_id, args.origin[..], info_out) {
            fail_msg("lookup_endpoint_by_id_doh failed");
        }
        check_resolved_info_relay(info_out, args.relay_url[..]);
        if il::lookup_endpoint_by_id_doh(dcfg, unk_id, args.origin[..], info_out) {
            fail_msg("expected NXDOMAIN on DoH");
        }
    }
}

fn run_dns_interop_mode(args: const PeerArgs&) {
    var sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    defer ib::zeroize_secret_key(sk);
    let my_id = ib::secret_key_public(sk);

    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: true,
        timeout_ms:          args.timeout_ms as u32,
        ..
    };
    if args.pkarr_url.len > 0 && !pcfg.relay_url.try_set(args.pkarr_url[..]) {
        fail_msg("invalid --pkarr-url");
    }
    if args.pkarr_url.len > 0 && args.relay_url.len > 0 {
        var my_info = il::EndpointInfo { endpoint_id: my_id, .. };
        if !il::endpoint_info_add_relay(my_info, args.relay_url[..]) {
            fail_msg("endpoint_info_add_relay failed");
        }
        var spkt = il::PkarrSignedPacket { .. };
        if !il::pkarr_sign_endpoint_info(sk, my_info, 30, il::pkarr_timestamp_now_us(), spkt) {
            fail_msg("pkarr_sign_endpoint_info failed");
        }
        var st: i32 = 0;
        if !il::pkarr_relay_publish(pcfg, spkt, st) || st != 204 {
            fail_msg("pkarr_relay_publish failed");
        }
    }
    if args.peer_id_hex.len > 0 {
        let unk_sk, _ = ib::secret_key_from_bytes([0xEE; 32]);
        let unk_id = ib::secret_key_public(unk_sk);
        verify_dns_peer_lookups(args, pcfg, unk_id);
    }
    print("GOOSE_DNS_OK\n");
    flush_stdout();
}

fn make_det_blob(len: i64, seed: u8, out: u8[>..]&) {
    out.clear();
    for i in len {
        let _ = out.try_push((((i * 131) + (seed as i64) * 17) & 0xFF) as u8);
    }
}

fn pump_blobs_server_until_done(
    router:     ip::Router&,
    store:      const iblob::BlobStore&,
    blob_srv:   iblob::BlobServer&,
    timeout_ms: i64,
    now_ns:     u64&,
) -> bool {
    var saw_closed = false;
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == iblob::IROH_BLOBS_HANDLER_ID {
                iblob::blob_server_on_event(blob_srv, store, ep, rev);
            }
            if rev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
                saw_closed = true;
            }
        };
        iblob::blob_server_step(blob_srv, store, router.ep);
        if blob_srv.completed_txs >= 1 && saw_closed { return true; }
        now_ns += 5000000;
        sleep_ms(2);
    }
    return false;
}

fn run_blobs_server_mode(args: const PeerArgs&) {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    var store = iblob::BlobStore { .. };
    var blob_data: u8[>..] = [];
    make_det_blob(args.blob_len, args.blob_seed, blob_data);
    var blob_hash = iblob::BlobHash { .. };
    if !iblob::blob_store_add(store, blob_data[..], iblob::BlobFormat.Raw, blob_hash) {
        fail_msg("blob_store_add failed");
    }

    var rb = ip::RouterBuilder { .. };
    if !ip::router_builder_accept(rb, iblob::IROH_BLOBS_ALPN, iblob::IROH_BLOBS_HANDLER_ID) {
        fail_msg("router_builder_accept failed");
    }
    let srv_cfg = ie::EndpointConfig {
        secret_key:      sk,
        has_secret_key:  true,
        bind_ip:         "127.0.0.1",
        bind_port:       0,
        bind_udp:        true,
        idle_timeout_ms: 15000,
        ..
    };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    if err_r != ie::IrohEndpointError.None { fail_msg("router_spawn failed"); }
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(router, now_ns);

    var id_hex:   u8[..64] = [];
    var hash_hex: u8[..64] = [];
    format_hex32(router.ep.local_id.bytes, id_hex);
    format_hex32(blob_hash.bytes, hash_hex);
    if args.blob_mode[..] == "get-many" {
        var blob2_data: u8[>..] = [];
        make_det_blob(2500, args.blob_seed + 1, blob2_data);
        var blob_hash2 = iblob::BlobHash { .. };
        if !iblob::blob_store_add(store, blob2_data[..], iblob::BlobFormat.Raw, blob_hash2) {
            fail_msg("blob_store_add 2 failed");
        }
        var hash2_hex: u8[..64] = [];
        format_hex32(blob_hash2.bytes, hash2_hex);
        print(
            "READY id=", id_hex[..], " udp_port=", router.ep.local_port,
            " hash=", hash_hex[..], " hash2=", hash2_hex[..], "\n",
        );
    } else {
        print("READY id=", id_hex[..], " udp_port=", router.ep.local_port, " hash=", hash_hex[..], "\n");
    }
    flush_stdout();

    var blob_srv = iblob::BlobServer { .. };
    if !pump_blobs_server_until_done(router, store, blob_srv, args.timeout_ms, now_ns) {
        fail_msg("blobs server transfer timed out");
    }
    print("GOOSE_BLOBS_SERVER_OK\n");
    flush_stdout();
}

fn pump_blobs_client_transfer(
    ep:         ie::Endpoint&,
    cli:        iblob::BlobClientTransfer&,
    out_data:   u8[>..]&,
    timeout_ms: i64,
) -> bool {
    var ev = ie::IrohEndpointEvent { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        while ie::endpoint_poll_event(ep, ev) {
            let _ = iblob::blob_client_on_event(cli, ep, ev, out_data);
        }
        if cli.done || cli.failed { return true; }
        sleep_ms(2);
    }
    return false;
}

fn start_blobs_client_req(
    args:     const PeerArgs&,
    exp_hash: const iblob::BlobHash&,
    blob_cli: iblob::BlobClientTransfer&,
    ep:       ie::Endpoint&,
    cid:      u64,
) -> bool {
    if args.blob_mode[..] == "single" {
        let req = iblob::blob_get_request_blob(exp_hash);
        return iblob::blob_client_start(blob_cli, ep, cid, req);
    }
    if args.blob_mode[..] == "range" {
        let req = iblob::blob_get_request_ranges(exp_hash, 16, 32);
        return iblob::blob_client_start(blob_cli, ep, cid, req);
    }
    if args.blob_mode[..] == "get-many" {
        let h2, ok_h2 = iblob::parse_blob_hash_hex(args.blob_hash2_hex[..]);
        guard ok_h2 else { return false; }
        let hs: iblob::BlobHash[2] = [exp_hash, h2];
        let req = iblob::blob_get_many_request(hs[..]);
        return iblob::blob_client_start_many(blob_cli, ep, cid, req);
    }
    return false;
}

fn verify_blobs_client_payload(
    args:     const PeerArgs&,
    blob_cli: const iblob::BlobClientTransfer&,
    out_data: const u8[:],
) -> bool {
    guard blob_cli.done && !blob_cli.failed else { return false; }
    var exp1: u8[>..] = [];
    make_det_blob(args.blob_len, args.blob_seed, exp1);
    if args.blob_mode[..] == "single" { return out_data == exp1[..]; }
    if args.blob_mode[..] == "range" {
        guard exp1.len >= 32768 else { return false; }
        return out_data == exp1[16384..32768];
    }
    if args.blob_mode[..] == "get-many" {
        var exp2: u8[>..] = [];
        make_det_blob(2500, args.blob_seed + 1, exp2);
        guard blob_cli.blob_lens.len == 2 else { return false; }
        let n1 = blob_cli.blob_lens[0];
        return n1 == exp1.len && out_data.len == exp1.len + exp2.len
            && out_data[..n1] == exp1[..] && out_data[n1..] == exp2[..];
    }
    return false;
}

fn run_blobs_client_mode(args: const PeerArgs&) {
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    let exp_hash, ok_h = iblob::parse_blob_hash_hex(args.blob_hash_hex[..]);
    if !ok_h { fail_msg("invalid --blob-hash-hex"); }
    var ep = bind_ep_from_args(args, EpBindRole.DirectDial);
    defer ie::endpoint_close(ep);

    let ip, ok_ip = core::parse_ip_addr(args.peer_ip[..]);
    if !ok_ip { fail_msg("invalid --peer-ip"); }
    var addr = ib::EndpointAddr { id: peer_id, .. };
    if !ib::endpoint_addr_add_ip(addr, ip, args.peer_port) { fail_msg("bad peer addr"); }
    let cid, err_d = ie::endpoint_dial(ep, addr, iblob::IROH_BLOBS_ALPN, clock_ns() as u64);
    if err_d != ie::IrohEndpointError.None || cid == 0 { fail_msg("blobs dial failed"); }

    var st = PeerState { .. };
    var chunk: u8[>..] = [];
    if !pump_until_dial_connected(ep, st, chunk, args.timeout_ms) {
        fail_msg("blobs quic handshake failed");
    }
    var blob_cli = iblob::BlobClientTransfer { .. };
    var out_data: u8[>..] = [];
    if !start_blobs_client_req(args, exp_hash, blob_cli, ep, cid) {
        fail_msg("blob_client_start failed");
    }
    if !pump_blobs_client_transfer(ep, blob_cli, out_data, args.timeout_ms) {
        fail_msg("blobs client transfer timed out");
    }
    if args.expect_rej {
        if !blob_cli.failed || blob_cli.done { fail_msg("expected corrupted bao rejection"); }
        ie::endpoint_close_conn(ep, cid, 0, "done");
        flush_ep_ticks(ep, 6);
        print("GOOSE_BLOBS_REJECT_OK\n");
        flush_stdout();
        return;
    }
    if !verify_blobs_client_payload(args, blob_cli, out_data[..]) {
        fail_msg("blobs verification or payload mismatch");
    }
    ie::endpoint_close_conn(ep, cid, 0, "done");
    flush_ep_ticks(ep, 6);
    print("GOOSE_BLOBS_CLIENT_OK\n");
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

const IROH_IRPC_HANDLER_ID: u32 = 10;

struct InteropRpcReq {
    tag: u32 = 0,
    n:   u64 = 0,
}

struct IrpcServerSumState {
    active:    bool = false,
    conn_id:   u64  = 0,
    stream_id: u64  = 0,
    sum:       u64  = 0,
}

// Decodes an `InteropProto` postcard request payload into `(InteropRpcReq, text, ok)`.
//
// Example:
//   decode_interop_rpc_req([0x02], req, text) -> ok == true, req.tag == 2
fn decode_interop_rpc_req(
    payload:  const u8[:],
    out:      InteropRpcReq&,
    out_text: u8[>..]&,
) -> bool {
    out = InteropRpcReq { .. };
    out_text.clear();
    var idx: i64 = 0;
    let tag, ok_t = ip::decode_postcard_enum_tag_cursor(payload, idx);
    guard ok_t else { return false; }
    out.tag = tag;
    if tag == 0 {
        var off:  i64 = 0;
        var blen: i64 = 0;
        guard ip::decode_postcard_bytes_cursor(payload, idx, off, blen) && idx == payload.len else {
            return false;
        }
        let end = off + blen;
        guard off >= 0 && blen >= 0 && end >= off && end <= payload.len else { return false; }
        return out_text.try_append(payload[off..end]);
    }
    if tag == 1 {
        let n, ok_n = ir::decode_postcard_uvarint_cursor(payload, idx);
        guard ok_n && idx == payload.len else { return false; }
        out.n = n;
        return true;
    }
    if tag == 2 { return idx == payload.len; }
    return false;
}

// Decodes a standalone Postcard byte slice or UTF-8 string into `out`.
//
// Example:
//   decode_irpc_str_exact([0x02, 'o', 'k'], out) -> true, out == "ok"
fn decode_irpc_str_exact(payload: const u8[:], out: u8[>..]&) -> bool {
    var idx:  i64 = 0;
    var off:  i64 = 0;
    var blen: i64 = 0;
    guard ip::decode_postcard_bytes_cursor(payload, idx, off, blen) && idx == payload.len else {
        return false;
    }
    let end = off + blen;
    guard off >= 0 && blen >= 0 && end >= off && end <= payload.len else { return false; }
    out.clear();
    return out.try_append(payload[off..end]);
}

// Decodes a standalone Postcard `u64` varint consuming the full slice.
//
// Example:
//   decode_irpc_u64_exact([0x2A]) -> 42, true
fn decode_irpc_u64_exact(payload: const u8[:]) -> u64, bool {
    var idx: i64 = 0;
    let v, ok = ir::decode_postcard_uvarint_cursor(payload, idx);
    guard ok && idx == payload.len else { return 0, false; }
    return v, true;
}

const IRPC_SPAN_TEST_TP: const u8[:] = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn send_irpc_srv_echo(
    peer:      ip::IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    text:      const u8[:],
    msg_buf:   u8[>..]&,
    wire_buf:  u8[>..]&,
) -> bool {
    msg_buf.clear();
    wire_buf.clear();
    if peer.cfg.span_propagation {
        var tp_val: u8[..256] = [];
        guard ip::irpc_span_get(peer.last_rx_span, "traceparent", tp_val) else { return false; }
        guard tp_val[..] == IRPC_SPAN_TEST_TP else { return false; }
        guard msg_buf.try_append("span:") && msg_buf.try_append(tp_val[..]) &&
            msg_buf.try_push(':') else { return false; }
    } else {
        guard msg_buf.try_append("echo:") else { return false; }
    }
    guard msg_buf.try_append(text) && ip::encode_postcard_bytes(msg_buf[..], wire_buf) else {
        return false;
    }
    return ip::irpc_server_send_oneshot(peer, ep, conn_id, stream_id, wire_buf[..]);
}

fn send_irpc_srv_count(
    peer:      ip::IrpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    count:     u64,
) -> bool {
    var item:       u8[..48] = [];
    var wire:       u8[..64] = [];
    var abort_wire: u8[..32] = [];
    guard ip::encode_postcard_bytes("cancelled", abort_wire) else { return false; }
    for i in count {
        item.clear();
        wire.clear();
        guard item.try_append("item:") else { return false; }
        core::format_u64_dec(i, item);
        guard ip::encode_postcard_bytes(item[..], wire) else { return false; }
        guard ip::irpc_send_mpsc(peer, ep, conn_id, stream_id, wire[..], false) else {
            return false;
        }
        if i == 0 && count > 1 {
            guard ip::irpc_send_mpsc_aborted(peer, ep, conn_id, stream_id, abort_wire[..]) else {
                return false;
            }
        }
    }
    let ok = ip::irpc_finish_tx(peer, ep, conn_id, stream_id);
    ip::irpc_cleanup_stream(peer, conn_id, stream_id);
    return ok;
}

fn dispatch_irpc_srv_event(
    peer:     ip::IrpcPeer&,
    ep:       ie::Endpoint&,
    ev:       const ip::IrpcEvent&,
    pay:      const u8[:],
    sum_st:   IrpcServerSumState&,
    req_text: u8[>..]&,
    msg_buf:  u8[>..]&,
    wire_buf: u8[>..]&,
) -> bool {
    if ev.kind == ip::IrpcEventKind.Request {
        var req = InteropRpcReq { .. };
        if !decode_interop_rpc_req(pay, req, req_text) {
            ip::irpc_server_reject_request(peer, ep, ev.conn_id, ev.stream_id);
            return peer.cfg.skip_bad_requests;
        }
        if req.tag == 0 {
            return send_irpc_srv_echo(
                peer, ep, ev.conn_id, ev.stream_id, req_text[..], msg_buf, wire_buf,
            );
        }
        if req.tag == 1 {
            return send_irpc_srv_count(peer, ep, ev.conn_id, ev.stream_id, req.n);
        }
        sum_st = IrpcServerSumState {
            active: true, conn_id: ev.conn_id, stream_id: ev.stream_id, sum: 0,
        };
        return ip::irpc_server_set_stream_modes(
            peer, ev.conn_id, ev.stream_id, ip::IrpcChannelMode.Mpsc, ip::IrpcChannelMode.Oneshot,
        );
    }
    if ev.kind == ip::IrpcEventKind.MpscItem && sum_st.active &&
        ev.conn_id == sum_st.conn_id && ev.stream_id == sum_st.stream_id {
        let v, ok_v = decode_irpc_u64_exact(pay);
        guard ok_v else { return false; }
        sum_st.sum = core::add_sat_u64(sum_st.sum, v);
        return true;
    }
    if ev.kind == ip::IrpcEventKind.StreamClosed && sum_st.active &&
        ev.conn_id == sum_st.conn_id && ev.stream_id == sum_st.stream_id {
        var wire: u8[..16] = [];
        guard ir::encode_postcard_uvarint(sum_st.sum, wire) else { return false; }
        sum_st.active = false;
        return ip::irpc_server_send_oneshot(peer, ep, ev.conn_id, ev.stream_id, wire[..]);
    }
    return ev.kind != ip::IrpcEventKind.ProtocolError &&
        (ev.kind != ip::IrpcEventKind.RequestRejected || peer.cfg.skip_bad_requests);
}

fn handle_irpc_srv_router_ev(
    peer:     ip::IrpcPeer&,
    ep:       ie::Endpoint&,
    rev:      const ie::IrohEndpointEvent&,
    ev:       ip::IrpcEvent&,
    pay:      u8[>..]&,
    sum_st:   IrpcServerSumState&,
    req_text: u8[>..]&,
    msg_buf:  u8[>..]&,
    wire_buf: u8[>..]&,
) -> bool {
    if ip::irpc_poll_event(peer, ep, rev, ev, pay) {
        guard dispatch_irpc_srv_event(peer, ep, ev, pay[..], sum_st, req_text, msg_buf, wire_buf)
        else { return false; }
    }
    for _ in 16 {
        if !ip::irpc_drain_event(peer, ep, ev, pay) { break; }
        guard dispatch_irpc_srv_event(peer, ep, ev, pay[..], sum_st, req_text, msg_buf, wire_buf)
        else { return false; }
    }
    return true;
}

fn step_irpc_srv_once(
    router:     ip::Router&,
    peer:       ip::IrpcPeer&,
    ev:         ip::IrpcEvent&,
    pay:        u8[>..]&,
    sum_st:     IrpcServerSumState&,
    req_text:   u8[>..]&,
    msg_buf:    u8[>..]&,
    wire_buf:   u8[>..]&,
    now_ns:     u64,
    saw_closed: bool&,
    ok_all:     bool&,
) {
    let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
        if rev.kind == ie::IrohEndpointEventKind.ConnectionClosed { saw_closed = true; }
        if hid == IROH_IRPC_HANDLER_ID {
            if !handle_irpc_srv_router_ev(
                peer, ep, rev, ev, pay, sum_st, req_text, msg_buf, wire_buf,
            ) { ok_all = false; }
        }
    };
}

fn pump_irpc_server_until_closed(
    router:     ip::Router&,
    peer:       ip::IrpcPeer&,
    timeout_ms: i64,
    now_ns:     u64&,
) -> bool {
    var saw_closed = false;
    var ok_all = true;
    var ev = ip::IrpcEvent { .. };
    var pay:      u8[>..] = [];
    var req_text: u8[>..] = [];
    var msg_buf:  u8[>..] = [];
    var wire_buf: u8[>..] = [];
    var sum_st = IrpcServerSumState { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_irpc_srv_once(
            router, peer, ev, pay, sum_st, req_text, msg_buf, wire_buf,
            now_ns, saw_closed, ok_all,
        );
        let _ = ip::irpc_flush_tx(peer, router.ep);
        if !ok_all { return false; }
        if saw_closed { return true; }
        now_ns += 5000000;
        sleep_ms(2);
    }
    return false;
}

fn resolved_irpc_mode(args: const PeerArgs&) -> const u8[:] {
    if args.irpc_mode.len > 0 { return args.irpc_mode[..]; }
    if args.skip_bad { return "skip-bad"; }
    return "full";
}

fn run_irpc_server_mode(args: const PeerArgs&) {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    var rb = ip::RouterBuilder { .. };
    if !ip::router_builder_accept(rb, args.alpn[..], IROH_IRPC_HANDLER_ID) {
        fail_msg("router_builder_accept failed");
    }
    let srv_cfg = ie::EndpointConfig {
        secret_key: sk, has_secret_key: true, bind_ip: "127.0.0.1", bind_port: 0,
        bind_udp:   true, idle_timeout_ms: 15000, ..
    };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    if err_r != ie::IrohEndpointError.None { fail_msg("router_spawn failed"); }
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(router, now_ns);

    var id_hex: u8[..64] = [];
    format_hex32(router.ep.local_id.bytes, id_hex);
    print("READY id=", id_hex[..], " udp_port=", router.ep.local_port, "\n");
    flush_stdout();

    let mode = resolved_irpc_mode(args);
    var peer = ip::IrpcPeer {
        cfg: ip::IrpcConfig {
            skip_bad_requests: mode == "skip-bad",
            span_propagation:  mode == "span",
            ..
        },
        ..
    };
    if !pump_irpc_server_until_closed(router, peer, args.timeout_ms, now_ns) {
        fail_msg("irpc server session failed or timed out");
    }
    print("GOOSE_IRPC_SERVER_OK\n");
    flush_stdout();
}

// Returns 1 when `oneshot` payload arrived, -1 on failure/close, 0 to keep polling.
fn step_irpc_oneshot_ev(
    ep:      ie::Endpoint&,
    rpc:     ip::IrpcPeer&,
    ep_ev:   const ie::IrohEndpointEvent&,
    sid:     u64,
    out_pay: u8[>..]&,
) -> i32 {
    var ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    if ip::irpc_poll_event(rpc, ep, ep_ev, ev, pay) && ev.stream_id == sid {
        if ev.kind == ip::IrpcEventKind.OneshotValue {
            out_pay.clear();
            return if out_pay.try_append(pay[..]) { 1 } else { -1 };
        }
        if ev.kind == ip::IrpcEventKind.StreamClosed ||
            ev.kind == ip::IrpcEventKind.RequestRejected ||
            ev.kind == ip::IrpcEventKind.ProtocolError { return -1; }
    }
    return if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed { -1 } else { 0 };
}

fn wait_irpc_client_oneshot(
    ep:         ie::Endpoint&,
    rpc:        ip::IrpcPeer&,
    sid:        u64,
    out_pay:    u8[>..]&,
    timeout_ms: i64,
) -> bool {
    var ep_ev = ie::IrohEndpointEvent { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        while ie::endpoint_poll_event(ep, ep_ev) {
            let rc = step_irpc_oneshot_ev(ep, rpc, ep_ev, sid, out_pay);
            if rc != 0 { return rc > 0; }
        }
        let _ = ip::irpc_flush_tx(rpc, ep);
        sleep_ms(2);
    }
    return false;
}

fn step_irpc_reset_ev(
    ep:    ie::Endpoint&,
    rpc:   ip::IrpcPeer&,
    ep_ev: const ie::IrohEndpointEvent&,
    sid:   u64,
) -> i32 {
    var ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    let emitted = ip::irpc_poll_event(rpc, ep, ep_ev, ev, pay);
    if emitted && ev.stream_id == sid {
        if ev.kind == ip::IrpcEventKind.RequestRejected {
            return if ev.err_code == ip::IRPC_ERR_REQUEST_DECODE_FAILED { 1 } else { -1 };
        }
        if ev.kind == ip::IrpcEventKind.StreamClosed { return -1; }
    }
    return if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed { -1 } else { 0 };
}

fn wait_irpc_client_stream_reset(
    ep:         ie::Endpoint&,
    rpc:        ip::IrpcPeer&,
    sid:        u64,
    timeout_ms: i64,
) -> bool {
    var ep_ev = ie::IrohEndpointEvent { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        while ie::endpoint_poll_event(ep, ep_ev) {
            let rc = step_irpc_reset_ev(ep, rpc, ep_ev, sid);
            if rc != 0 { return rc > 0; }
        }
        sleep_ms(2);
    }
    return false;
}

fn check_count3_irpc_event(
    ev:   const ip::IrpcEvent&,
    pay:  const u8[:],
    sid:  u64,
    seen: i64&,
) -> i32 {
    guard ev.stream_id == sid else { return 0; }
    if ev.kind == ip::IrpcEventKind.MpscItem {
        var text: u8[>..]  = [];
        var exp:  u8[..16] = [];
        guard decode_irpc_str_exact(pay, text) && exp.try_append("item:") else { return -1; }
        core::format_u64_dec(seen as u64, exp);
        guard text[..] == exp[..] else { return -1; }
        seen += 1;
        return 0;
    }
    if ev.kind == ip::IrpcEventKind.StreamClosed { return if seen == 3 { 1 } else { -1 }; }
    return if ev.kind == ip::IrpcEventKind.ProtocolError { -1 } else { 0 };
}

fn step_irpc_count3_ep_ev(
    ep:    ie::Endpoint&,
    rpc:   ip::IrpcPeer&,
    ep_ev: const ie::IrohEndpointEvent&,
    sid:   u64,
    seen:  i64&,
) -> i32 {
    var ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    if ip::irpc_poll_event(rpc, ep, ep_ev, ev, pay) {
        let rc = check_count3_irpc_event(ev, pay[..], sid, seen);
        if rc != 0 { return rc; }
    }
    for _ in 16 {
        if !ip::irpc_drain_event(rpc, ep, ev, pay) { break; }
        let rc = check_count3_irpc_event(ev, pay[..], sid, seen);
        if rc != 0 { return rc; }
    }
    return if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed { -1 } else { 0 };
}

fn check_irpc_client_count3(
    ep:         ie::Endpoint&,
    rpc:        ip::IrpcPeer&,
    cid:        u64,
    timeout_ms: i64,
) -> bool {
    var req_buf: u8[..16] = [];
    guard ir::encode_postcard_uvarint(1, req_buf) && ir::encode_postcard_uvarint(3, req_buf) else {
        return false;
    }
    let sid, ok_open = ip::irpc_client_open(rpc, ep, cid, ip::IrpcPattern.ServerStreaming, req_buf[..]);
    guard ok_open else { return false; }
    var ep_ev = ie::IrohEndpointEvent { .. };
    var seen: i64 = 0;
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        while ie::endpoint_poll_event(ep, ep_ev) {
            let rc = step_irpc_count3_ep_ev(ep, rpc, ep_ev, sid, seen);
            if rc != 0 { return rc > 0; }
        }
        sleep_ms(2);
    }
    return false;
}

fn run_irpc_client_full_rpcs(ep: ie::Endpoint&, rpc: ip::IrpcPeer&, cid: u64, timeout_ms: i64) -> bool {
    var echo_req: u8[..64] = [];
    guard ir::encode_postcard_uvarint(0, echo_req) &&
        ip::encode_postcard_bytes("hello-rust", echo_req) else { return false; }
    let sid1, ok1 = ip::irpc_client_open(rpc, ep, cid, ip::IrpcPattern.Rpc, echo_req[..]);
    guard ok1 else { return false; }
    var out_pay: u8[>..] = [];
    var reply:   u8[>..] = [];
    guard wait_irpc_client_oneshot(ep, rpc, sid1, out_pay, timeout_ms) &&
        decode_irpc_str_exact(out_pay[..], reply) && reply[..] == "echo:hello-rust" else {
        return false;
    }
    guard check_irpc_client_count3(ep, rpc, cid, timeout_ms) else { return false; }

    var sum_req: u8[..8] = [];
    guard ir::encode_postcard_uvarint(2, sum_req) else { return false; }
    let sid3, ok3 = ip::irpc_client_open(rpc, ep, cid, ip::IrpcPattern.ClientStreaming, sum_req[..]);
    guard ok3 else { return false; }
    var nbuf: u8[..16] = [];
    guard ir::encode_postcard_uvarint(10, nbuf) &&
        ip::irpc_send_mpsc(rpc, ep, cid, sid3, nbuf[..], false) else { return false; }
    nbuf.clear();
    guard ir::encode_postcard_uvarint(999, nbuf) &&
        ip::irpc_send_mpsc_aborted(rpc, ep, cid, sid3, nbuf[..]) else { return false; }
    nbuf.clear();
    guard ir::encode_postcard_uvarint(25, nbuf) &&
        ip::irpc_send_mpsc(rpc, ep, cid, sid3, nbuf[..], false) else { return false; }
    nbuf.clear();
    guard ir::encode_postcard_uvarint(7, nbuf) &&
        ip::irpc_send_mpsc(rpc, ep, cid, sid3, nbuf[..], true) else { return false; }
    guard wait_irpc_client_oneshot(ep, rpc, sid3, out_pay, timeout_ms) else { return false; }
    let got_sum, ok_sum = decode_irpc_u64_exact(out_pay[..]);
    return ok_sum && got_sum == 42;
}

fn run_irpc_client_skip_bad(ep: ie::Endpoint&, rpc: ip::IrpcPeer&, cid: u64, timeout_ms: i64) -> bool {
    var bad_req: u8[..32] = [];
    guard ir::encode_postcard_uvarint(99, bad_req) &&
        ip::encode_postcard_bytes("bad", bad_req) else { return false; }
    let sid_bad, ok_bad = ip::irpc_client_open(rpc, ep, cid, ip::IrpcPattern.Rpc, bad_req[..]);
    guard ok_bad && wait_irpc_client_stream_reset(ep, rpc, sid_bad, timeout_ms) else {
        return false;
    }
    var echo_req: u8[..32] = [];
    guard ir::encode_postcard_uvarint(0, echo_req) &&
        ip::encode_postcard_bytes("after-bad", echo_req) else { return false; }
    let sid_ok, ok_open = ip::irpc_client_open(rpc, ep, cid, ip::IrpcPattern.Rpc, echo_req[..]);
    guard ok_open else { return false; }
    var out_pay: u8[>..] = [];
    var reply:   u8[>..] = [];
    guard wait_irpc_client_oneshot(ep, rpc, sid_ok, out_pay, timeout_ms) &&
        decode_irpc_str_exact(out_pay[..], reply) else { return false; }
    return reply[..] == "echo:after-bad";
}

fn run_irpc_client_large(ep: ie::Endpoint&, rpc: ip::IrpcPeer&, cid: u64, timeout_ms: i64) -> bool {
    var payload: u8[>..] = [];
    for _ in 307200 {
        guard payload.try_push('A') else { return false; }
    }
    var req: u8[>..] = [];
    guard ir::encode_postcard_uvarint(0, req) && ip::encode_postcard_bytes(payload[..], req) else {
        return false;
    }
    let sid, ok_o = ip::irpc_client_open(rpc, ep, cid, ip::IrpcPattern.Rpc, req[..]);
    guard ok_o else { return false; }
    var out_pay: u8[>..] = [];
    var reply:   u8[>..] = [];
    guard wait_irpc_client_oneshot(ep, rpc, sid, out_pay, timeout_ms) &&
        decode_irpc_str_exact(out_pay[..], reply) else { return false; }
    guard reply.len == 307205 && reply[..5] == "echo:" else { return false; }
    for i in 307200 {
        guard reply[5 + i] == 'A' else { return false; }
    }
    return true;
}

fn run_irpc_client_span(ep: ie::Endpoint&, rpc: ip::IrpcPeer&, cid: u64, timeout_ms: i64) -> bool {
    var ctx = ip::IrpcSpanContext { .. };
    guard ip::irpc_span_set(ctx, "traceparent", IRPC_SPAN_TEST_TP) else { return false; }
    var req: u8[..32] = [];
    guard ir::encode_postcard_uvarint(0, req) && ip::encode_postcard_bytes("span-hello", req) else {
        return false;
    }
    let sid, ok_o = ip::irpc_client_open_with_span(
        rpc, ep, cid, ip::IrpcPattern.Rpc, ctx, req[..],
    );
    guard ok_o else { return false; }
    var out_pay: u8[>..] = [];
    var reply:   u8[>..] = [];
    guard wait_irpc_client_oneshot(ep, rpc, sid, out_pay, timeout_ms) &&
        decode_irpc_str_exact(out_pay[..], reply) else { return false; }
    var expected: u8[..128] = [];
    guard expected.try_append("span:") && expected.try_append(IRPC_SPAN_TEST_TP) &&
        expected.try_append(":span-hello") else { return false; }
    return reply[..] == expected[..];
}

fn encode_echo_req_str(text: const u8[:], out: u8[..64]&) -> bool {
    out.clear();
    return ir::encode_postcard_uvarint(0, out) && ip::encode_postcard_bytes(text, out);
}

fn poll_lazy_step(
    ep:       ie::Endpoint&,
    rpc:      ip::IrpcPeer&,
    lazy:     ip::IrpcLazyClient&,
    sid:      u64,
    expect:   const u8[:],
    got_rep:  bool&,
    saw_idle: bool&,
) -> bool {
    var ep_ev = ie::IrohEndpointEvent { .. };
    var ev = ip::IrpcEvent { .. };
    var pay:   u8[>..] = [];
    var reply: u8[>..] = [];
    while ie::endpoint_poll_event(ep, ep_ev) {
        ip::irpc_lazy_on_event(lazy, ep_ev);
        if lazy.state == ip::IrpcLazyState.Idle { saw_idle = true; }
        if !ip::irpc_poll_event(rpc, ep, ep_ev, ev, pay) || ev.stream_id != sid { continue; }
        if ev.kind == ip::IrpcEventKind.OneshotValue {
            guard decode_irpc_str_exact(pay[..], reply) && reply[..] == expect else {
                return false;
            }
            got_rep = true;
        }
        return ev.kind != ip::IrpcEventKind.RequestRejected &&
            ev.kind != ip::IrpcEventKind.ProtocolError;
    }
    return true;
}

fn call_lazy_echo(
    ep:         ie::Endpoint&,
    rpc:        ip::IrpcPeer&,
    lazy:       ip::IrpcLazyClient&,
    msg:        const u8[:],
    expect:     const u8[:],
    timeout_ms: i64,
) -> bool {
    var req: u8[..64] = [];
    guard encode_echo_req_str(msg, req) else { return false; }
    var sid: u64 = 0;
    var opened = false;
    var got_rep = false;
    var saw_idle = false;
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        let now_ns = clock_ns() as u64;
        ie::endpoint_step(ep, now_ns);
        guard poll_lazy_step(ep, rpc, lazy, sid, expect, got_rep, saw_idle) else { return false; }
        if !opened {
            let s, ok_s = ip::irpc_lazy_open(lazy, rpc, ep, ip::IrpcPattern.Rpc, req[..], now_ns);
            if ok_s {
                sid = s;
                opened = true;
            }
        }
        if got_rep { return true; }
        sleep_ms(2);
    }
    return false;
}

fn wait_lazy_idle(
    ep:         ie::Endpoint&,
    rpc:        ip::IrpcPeer&,
    lazy:       ip::IrpcLazyClient&,
    timeout_ms: i64,
) -> bool {
    var got_rep = false;
    var saw_idle = lazy.state == ip::IrpcLazyState.Idle;
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns && !saw_idle {
        ie::endpoint_step(ep, clock_ns() as u64);
        guard poll_lazy_step(ep, rpc, lazy, 0, "", got_rep, saw_idle) else { return false; }
        if lazy.state == ip::IrpcLazyState.Idle { return true; }
        sleep_ms(2);
    }
    return saw_idle;
}

fn run_irpc_client_lazy_mode(args: const PeerArgs&, addr: const ib::EndpointAddr&) {
    var ep = bind_ep_from_args(args, EpBindRole.DirectDial);
    defer ie::endpoint_close(ep);
    var lazy, ok_init = ip::irpc_lazy_init(addr, args.alpn[..], 8);
    if !ok_init { fail_msg("irpc_lazy_init failed"); }
    var rpc = ip::IrpcPeer { .. };
    if !call_lazy_echo(ep, rpc, lazy, "lazy-1", "echo:lazy-1", args.timeout_ms) {
        fail_msg("irpc lazy-1 failed");
    }
    if !wait_lazy_idle(ep, rpc, lazy, args.timeout_ms) {
        fail_msg("irpc lazy bounce wait failed");
    }
    if !call_lazy_echo(ep, rpc, lazy, "lazy-2", "echo:lazy-2", args.timeout_ms) {
        fail_msg("irpc lazy-2 reconnect failed");
    }
    if lazy.conn_id != 0 {
        ie::endpoint_close_conn(ep, lazy.conn_id, 0, "done");
        flush_ep_ticks(ep, 6);
    }
    print("GOOSE_IRPC_CLIENT_OK\n");
    flush_stdout();
}

fn run_irpc_client_mode(args: const PeerArgs&) {
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    let ip_addr, ok_ip = core::parse_ip_addr(args.peer_ip[..]);
    if !ok_ip { fail_msg("invalid --peer-ip"); }
    var addr = ib::EndpointAddr { id: peer_id, .. };
    if !ib::endpoint_addr_add_ip(addr, ip_addr, args.peer_port) { fail_msg("bad peer addr"); }

    let mode = resolved_irpc_mode(args);
    if mode == "lazy" {
        run_irpc_client_lazy_mode(args, addr);
        return;
    }

    var ep = bind_ep_from_args(args, EpBindRole.DirectDial);
    defer ie::endpoint_close(ep);
    let cid, err_d = ie::endpoint_dial(ep, addr, args.alpn[..], clock_ns() as u64);
    if err_d != ie::IrohEndpointError.None || cid == 0 { fail_msg("irpc dial failed"); }

    var st = PeerState { .. };
    var chunk: u8[>..] = [];
    if !pump_until_dial_connected(ep, st, chunk, args.timeout_ms) {
        fail_msg("irpc quic handshake failed");
    }
    var rpc = ip::IrpcPeer {
        cfg: ip::IrpcConfig {
            skip_bad_requests: mode == "skip-bad",
            span_propagation:  mode == "span",
            ..
        },
        ..
    };
    let ok = if mode == "skip-bad" {
        run_irpc_client_skip_bad(ep, rpc, cid, args.timeout_ms)
    } else if mode == "large" {
        run_irpc_client_large(ep, rpc, cid, args.timeout_ms)
    } else if mode == "span" {
        run_irpc_client_span(ep, rpc, cid, args.timeout_ms)
    } else {
        run_irpc_client_full_rpcs(ep, rpc, cid, args.timeout_ms)
    };
    if !ok { fail_msg("irpc client rpc verification failed"); }
    ie::endpoint_close_conn(ep, cid, 0, "done");
    flush_ep_ticks(ep, 6);
    print("GOOSE_IRPC_CLIENT_OK\n");
    flush_stdout();
}

enum MpDgramRole {
    DgramServer,
    DgramClient,
    MpServer,
    MpClient,
}

fn bind_dgram_mp_ep(args: const PeerArgs&, role: MpDgramRole) -> ie::Endpoint {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    let is_srv = role == MpDgramRole.DgramServer || role == MpDgramRole.MpServer;
    let use_mp = role == MpDgramRole.MpServer || role == MpDgramRole.MpClient;
    var cfg = ie::EndpointConfig {
        secret_key:              sk,
        has_secret_key:          true,
        bind_ip:                 "127.0.0.1",
        bind_port:               0,
        bind_udp:                true,
        max_conns:               16,
        idle_timeout_ms:         15000,
        max_datagram_frame_size: 1200,
        enable_multipath:        use_mp,
        initial_max_path_id:     if use_mp { 4 } else { 0 },
        ..
    };
    if is_srv && !ie::append_alpn_label(cfg.alpn_wire, args.alpn[..]) {
        fail_msg("invalid --alpn");
    }
    let ep, err = ie::endpoint_bind(cfg);
    if err != ie::IrohEndpointError.None { fail_msg("dgram/mp endpoint_bind failed"); }
    return ep;
}

fn echo_prefixed_datagram(ep: ie::Endpoint&, conn_id: u64, data: const u8[:]) -> bool {
    var reply: u8[..1500] = [];
    guard reply.try_append("echo:") && reply.try_append(data) else { return false; }
    return ie::endpoint_send_datagram(ep, conn_id, reply[..]);
}

fn poll_dgram_srv_events(ep: ie::Endpoint&, echoed: i64&, closed: bool&) {
    var ev = ie::IrohEndpointEvent { .. };
    while ie::endpoint_poll_event(ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.DatagramReceived {
            if !echo_prefixed_datagram(ep, ev.conn_id, ev.data[..]) {
                fail_msg("dgram server send failed");
            }
            echoed += 1;
        } else if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
            closed = true;
        }
    }
}

fn run_dgram_server_mode(args: const PeerArgs&) {
    var ep = bind_dgram_mp_ep(args, MpDgramRole.DgramServer);
    defer ie::endpoint_close(ep);
    var id_hex: u8[..64] = [];
    format_hex32(ep.local_id.bytes, id_hex);
    print("READY id=", id_hex[..], " udp_port=", ep.local_port, "\n");
    flush_stdout();

    var echoed: i64 = 0;
    var closed = false;
    let deadline_ns = clock_ns() + args.timeout_ms * 1000000;
    while clock_ns() < deadline_ns && !closed {
        step_ep_now(ep);
        poll_dgram_srv_events(ep, echoed, closed);
        sleep_ms(2);
    }
    if echoed != 3 || !closed { fail_msg("dgram server session failed"); }
    print("GOOSE_DGRAM_SERVER_OK\n");
    flush_stdout();
}

fn wait_expected_datagram(
    ep:         ie::Endpoint&,
    coord:      ie::MultipathEndpointCoord&,
    expect:     const u8[:],
    timeout_ms: i64,
) -> bool {
    var ev = ie::IrohEndpointEvent { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_ep_now(ep);
        while ie::endpoint_poll_event(ep, ev) {
            let _ = ie::mp_coord_on_event(coord, ev);
            if ev.kind == ie::IrohEndpointEventKind.DatagramReceived {
                return ev.data[..] == expect;
            }
            if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
                ev.kind == ie::IrohEndpointEventKind.AuthRejected { return false; }
        }
        sleep_ms(2);
    }
    return false;
}

fn dial_peer_addr_from_args(args: const PeerArgs&) -> ib::EndpointAddr {
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    let ip, ok_ip = core::parse_ip_addr(args.peer_ip[..]);
    if !ok_ip { fail_msg("invalid --peer-ip"); }
    var addr = ib::EndpointAddr { id: peer_id, .. };
    if !ib::endpoint_addr_add_ip(addr, ip, args.peer_port) { fail_msg("bad peer addr"); }
    return addr;
}

fn run_dgram_client_mode(args: const PeerArgs&) {
    let addr = dial_peer_addr_from_args(args);
    var ep = bind_dgram_mp_ep(args, MpDgramRole.DgramClient);
    defer ie::endpoint_close(ep);
    let cid, err_d = ie::endpoint_dial(ep, addr, args.alpn[..], clock_ns() as u64);
    if err_d != ie::IrohEndpointError.None || cid == 0 { fail_msg("dgram dial failed"); }

    var st = PeerState { .. };
    var chunk: u8[>..] = [];
    if !pump_until_dial_connected(ep, st, chunk, args.timeout_ms) {
        fail_msg("dgram handshake failed");
    }
    var coord = ie::MultipathEndpointCoord { .. };
    var send_buf: u8[..32] = [];
    var exp_buf:  u8[..32] = [];
    for i in 3 {
        send_buf.clear();
        exp_buf.clear();
        if !send_buf.try_append("dgram-") { fail_msg("buf"); }
        core::format_u64_dec(i as u64, send_buf);
        if !exp_buf.try_append("echo:") || !exp_buf.try_append(send_buf[..]) { fail_msg("buf"); }
        if !ie::endpoint_send_datagram(ep, cid, send_buf[..]) ||
            !wait_expected_datagram(ep, coord, exp_buf[..], args.timeout_ms) {
            fail_msg("dgram echo roundtrip failed");
        }
    }
    ie::endpoint_close_conn(ep, cid, 0, "done");
    flush_ep_ticks(ep, 6);
    print("GOOSE_DGRAM_CLIENT_OK\n");
    flush_stdout();
}

struct MpSrvTrack {
    cid:        u64  = 0,
    got_stream: bool = false,
    got_dgram:  bool = false,
    closed:     bool = false,
}

fn handle_mp_srv_event(
    ep:    ie::Endpoint&,
    coord: ie::MultipathEndpointCoord&,
    ev:    const ie::IrohEndpointEvent&,
    chunk: u8[>..]&,
    tr:    MpSrvTrack&,
) -> bool {
    let _ = ie::mp_coord_on_event(coord, ev);
    if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
        tr.cid = ev.conn_id;
        return true;
    }
    if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
        chunk.clear();
        var fin = false;
        let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, chunk, fin);
        if n > 0 && chunk[..n] == "mp-stream" && fin {
            let _, ok_w = ie::endpoint_stream_write(ep, ev.conn_id, ev.stream_id, "echo:mp-stream", true);
            guard ok_w else { return false; }
            tr.got_stream = true;
        }
        return true;
    }
    if ev.kind == ie::IrohEndpointEventKind.DatagramReceived {
        guard ev.data[..] == "mp-dgram" else { return false; }
        let pid, ok_p = ie::mp_coord_find_best_path(coord, ep, ev.conn_id, true);
        let send_pid: i64 = if ok_p { pid as i64 } else { -1 };
        guard ie::endpoint_send_datagram(ep, ev.conn_id, "echo:mp-dgram", send_pid) else {
            return false;
        }
        tr.got_dgram = true;
        return true;
    }
    if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed { tr.closed = true; }
    return ev.kind != ie::IrohEndpointEventKind.AuthRejected;
}

fn run_mp_server_mode(args: const PeerArgs&) {
    var ep = bind_dgram_mp_ep(args, MpDgramRole.MpServer);
    defer ie::endpoint_close(ep);
    var id_hex: u8[..64] = [];
    format_hex32(ep.local_id.bytes, id_hex);
    print("READY id=", id_hex[..], " udp_port=", ep.local_port, "\n");
    flush_stdout();

    var coord = ie::MultipathEndpointCoord { .. };
    var ev = ie::IrohEndpointEvent { .. };
    var chunk: u8[>..] = [];
    var tr = MpSrvTrack { .. };
    let deadline_ns = clock_ns() + args.timeout_ms * 1000000;
    while clock_ns() < deadline_ns && !tr.closed {
        step_ep_now(ep);
        while ie::endpoint_poll_event(ep, ev) {
            if !handle_mp_srv_event(ep, coord, ev, chunk, tr) { fail_msg("mp server event error"); }
        }
        sleep_ms(2);
    }
    if !tr.got_stream || !tr.got_dgram || !tr.closed { fail_msg("mp server incomplete"); }
    print("GOOSE_MP_SERVER_OK\n");
    flush_stdout();
}

fn run_mp_client_mode(args: const PeerArgs&) {
    let addr = dial_peer_addr_from_args(args);
    var ep = bind_dgram_mp_ep(args, MpDgramRole.MpClient);
    defer ie::endpoint_close(ep);
    let cid, err_d = ie::endpoint_dial(ep, addr, args.alpn[..], clock_ns() as u64);
    if err_d != ie::IrohEndpointError.None || cid == 0 { fail_msg("mp dial failed"); }

    var st = PeerState { .. };
    var chunk: u8[>..] = [];
    if !pump_until_dial_connected(ep, st, chunk, args.timeout_ms) { fail_msg("mp handshake failed"); }
    var coord = ie::MultipathEndpointCoord { .. };
    let _ = ie::mp_coord_register_conn(
        coord, cid, st.remote_id, ie::MultipathTransport.DirectUdp, args.peer_ip[..], args.peer_port,
    );

    let sid, ok_s = ie::endpoint_open_bidi_stream(ep, cid);
    if !ok_s { fail_msg("mp open_bidi_stream failed"); }
    let _, ok_w = ie::endpoint_stream_write(ep, cid, sid, "mp-stream", true);
    if !ok_w || !pump_until_dial_reply(ep, st, chunk, false, args.timeout_ms) ||
        st.rx_buf[..] != "echo:mp-stream" {
        fail_msg("mp stream echo failed");
    }

    let pid, ok_p = ie::mp_coord_find_best_path(coord, ep, cid, true);
    let send_pid: i64 = if ok_p { pid as i64 } else { -1 };
    if !ie::endpoint_send_datagram(ep, cid, "mp-dgram", send_pid) ||
        !wait_expected_datagram(ep, coord, "echo:mp-dgram", args.timeout_ms) {
        fail_msg("mp datagram echo failed");
    }
    ie::endpoint_close_conn(ep, cid, 0, "done");
    flush_ep_ticks(ep, 6);
    print("GOOSE_MP_CLIENT_OK\n");
    flush_stdout();
}

fn run_mdns_announce_mode(args: const PeerArgs&) {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    let local_id = ib::secret_key_public(sk);
    let ip127, ok_ip = core::parse_ip_addr("127.0.0.1");
    if !ok_ip || args.peer_port == 0 || args.quic_port == 0 { fail_msg("bad mdns-announce args"); }

    var cfg = il::MdnsConfig {
        local_id:    local_id,
        quic_port:   args.quic_port,
        advertise:   true,
        bind_ip:     "127.0.0.1",
        bind_port:   0,
        target_ip:   "127.0.0.1",
        target_port: args.peer_port,
        ttl_sec:     120,
        ..
    };
    if !cfg.local_addrs.try_push(ip127) { fail_msg("mdns addr push failed"); }
    var disc = il::MdnsDiscovery { .. };
    if !il::mdns_discovery_open(cfg, disc) { fail_msg("mdns_discovery_open failed"); }
    defer il::mdns_discovery_close(disc);

    if !il::mdns_discovery_send_announce(disc) { fail_msg("mdns_discovery_send_announce failed"); }
    var evs: il::MdnsDiscoveryEvent[..16] = [];
    let deadline_ns = clock_ns() + args.timeout_ms * 1000000;
    while clock_ns() < deadline_ns && disc.announces_sent < 2 {
        let rc = il::mdns_discovery_poll(disc, evs, clock_ns());
        if rc < 0 { fail_msg("mdns_discovery_poll failed"); }
        sleep_ms(5);
    }
    if disc.announces_sent < 2 { fail_msg("mdns probe auto-reply did not fire"); }
    print("GOOSE_MDNS_ANNOUNCE_OK\n");
    flush_stdout();
}

fn match_mdns_discovered_peer(
    evs:       const il::MdnsDiscoveryEvent[..16]&,
    peer_id:   const ib::EndpointId&,
    quic_port: u16,
) -> bool {
    for &ev in evs {
        if ev.kind == il::MdnsEventKind.Discovered &&
            core::ct_eq_bytes(ev.endpoint_id.bytes[..], peer_id.bytes[..]) &&
            ev.quic_port == quic_port {
            return true;
        }
    }
    return false;
}

fn run_mdns_discover_mode(args: const PeerArgs&) {
    let sk, ok_sk = build_secret_key(args.seed_hex[..]);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }

    var cfg = il::MdnsConfig {
        local_id:  ib::secret_key_public(sk),
        advertise: false,
        bind_ip:   "127.0.0.1",
        bind_port: 0,
        ..
    };
    var disc = il::MdnsDiscovery { .. };
    if !il::mdns_discovery_open(cfg, disc) { fail_msg("mdns_discovery_open failed"); }
    defer il::mdns_discovery_close(disc);
    print("READY udp_port=", disc.bound_port, "\n");
    flush_stdout();

    var evs: il::MdnsDiscoveryEvent[..16] = [];
    var found = false;
    let deadline_ns = clock_ns() + args.timeout_ms * 1000000;
    while clock_ns() < deadline_ns && !found {
        let rc = il::mdns_discovery_poll(disc, evs, clock_ns());
        if rc < 0 { fail_msg("mdns_discovery_poll failed"); }
        if match_mdns_discovered_peer(evs, peer_id, args.quic_port) { found = true; }
        sleep_ms(5);
    }
    var rec = il::MdnsPeerRecord { .. };
    if !found || !il::mdns_discovery_lookup(disc, peer_id, rec, clock_ns()) ||
        rec.quic_port != args.quic_port || rec.info.addrs.len == 0 {
        fail_msg("mdns discovery verification failed");
    }
    print("GOOSE_MDNS_DISCOVER_OK\n");
    flush_stdout();
}

// Parses `--topic-hex` into a 32-byte topic ID.
//
// Example:
//   parse_topic_arg(args) -> [0xaa; 32]
fn parse_topic_arg(args: const PeerArgs&) -> u8[32] {
    var topic: u8[32] = [0; 32];
    if !parse_hex32(args.topic_hex[..], topic) { fail_msg("invalid --topic-hex"); }
    return topic;
}

fn bind_gossip_peer(args: const PeerArgs&) -> ie::Endpoint, ip::GossipNode {
    var seed_hex: const u8[:] = if args.seed_hex.len > 0 {
        args.seed_hex[..]
    } else {
        "4141414141414141414141414141414141414141414141414141414141414141"
    };
    var sk, ok_sk = build_secret_key(seed_hex);
    if !ok_sk { fail_msg("invalid --seed-hex"); }
    var cfg = ie::EndpointConfig {
        secret_key:      sk,
        has_secret_key:  true,
        bind_ip:         "127.0.0.1",
        bind_port:       0,
        bind_udp:        true,
        max_conns:       16,
        idle_timeout_ms: 15000,
        ..
    };
    ib::zeroize_secret_key(sk);
    if !ie::append_alpn_label(cfg.alpn_wire, ip::IROH_GOSSIP_ALPN) {
        fail_msg("gossip ALPN append failed");
    }
    var ep, err = ie::endpoint_bind(cfg);
    ib::zeroize_secret_key(cfg.secret_key);
    if err != ie::IrohEndpointError.None { fail_msg("gossip endpoint_bind failed"); }
    var node = ip::GossipNode { .. };
    let gcfg = ip::GossipConfig {
        max_active:          5,
        max_passive:         16,
        arwl:                4,
        prwl:                2,
        ihave_batch_ns:      5000000,
        ihave_timeout_ns:    50000000,
        shuffle_interval_ns: 5000000000,
    };
    ip::gossip_node_init(node, ep, gcfg);
    return ep, node;
}

fn step_gossip_peer_once(ep: ie::Endpoint&, node: ip::GossipNode&) {
    let now_ns = clock_ns() as u64;
    ie::endpoint_step(ep, now_ns);
    var ev = ie::IrohEndpointEvent { .. };
    while ie::endpoint_poll_event(ep, ev) {
        let _ = ip::gossip_on_endpoint_event(node, ep, ev, now_ns);
    }
    let _ = ip::gossip_step(node, ep, now_ns);
}

fn wait_gossip_active_peers(
    ep:         ie::Endpoint&,
    node:       ip::GossipNode&,
    topic:      const u8[32]&,
    min_peers:  i64,
    timeout_ms: i64,
) -> bool {
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_gossip_peer_once(ep, node);
        if ip::gossip_active_peer_count(node, topic) >= min_peers { return true; }
        sleep_ms(3);
    }
    return false;
}

fn wait_gossip_swarm_and_nb(
    ep:         ie::Endpoint&,
    node:       ip::GossipNode&,
    want_swarm: const u8[:],
    want_nb:    const u8[:],
    timeout_ms: i64,
) -> bool {
    var got_swarm = want_swarm.len == 0;
    var got_nb = want_nb.len == 0;
    var deliv = ip::GossipDeliveredEvent { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_gossip_peer_once(ep, node);
        while ip::gossip_poll_delivered(node, deliv) {
            if deliv.scope == ip::GossipDeliveryScope.Swarm && deliv.content[..] == want_swarm {
                got_swarm = true;
            }
            if deliv.scope == ip::GossipDeliveryScope.Neighbors && deliv.content[..] == want_nb {
                got_nb = true;
            }
        }
        if got_swarm && got_nb { return true; }
        sleep_ms(3);
    }
    return false;
}

fn wait_gossip_two_swarm(
    ep:         ie::Endpoint&,
    node:       ip::GossipNode&,
    want_a:     const u8[:],
    want_b:     const u8[:],
    timeout_ms: i64,
) -> bool {
    var got_a = false;
    var got_b = false;
    var deliv = ip::GossipDeliveredEvent { .. };
    let deadline_ns = clock_ns() + timeout_ms * 1000000;
    while clock_ns() < deadline_ns {
        step_gossip_peer_once(ep, node);
        while ip::gossip_poll_delivered(node, deliv) {
            if deliv.scope == ip::GossipDeliveryScope.Swarm && deliv.content[..] == want_a {
                got_a = true;
            }
            if deliv.scope == ip::GossipDeliveryScope.Swarm && deliv.content[..] == want_b {
                got_b = true;
            }
        }
        if got_a && got_b { return true; }
        sleep_ms(3);
    }
    return false;
}

fn pump_gossip_flush_ms(ep: ie::Endpoint&, node: ip::GossipNode&, ms: i64) {
    let deadline_ns = clock_ns() + ms * 1000000;
    while clock_ns() < deadline_ns {
        step_gossip_peer_once(ep, node);
        sleep_ms(3);
    }
}

fn build_bootstrap_addr(args: const PeerArgs&) -> ib::EndpointAddr {
    var peer_id = ib::EndpointId { .. };
    if !parse_peer_id_hex(args.peer_id_hex[..], peer_id) { fail_msg("invalid --peer-id-hex"); }
    if args.peer_port == 0 { fail_msg("--peer-port required"); }
    let parsed_ip, ok_ip = core::parse_ip_addr("127.0.0.1");
    if !ok_ip { fail_msg("bad loopback ip"); }
    var addr = ib::EndpointAddr { id: peer_id, .. };
    if !ib::endpoint_addr_add_ip(addr, parsed_ip, args.peer_port) {
        fail_msg("endpoint_addr_add_ip failed");
    }
    return addr;
}

fn print_gossip_ready(ep: const ie::Endpoint&) {
    var id_hex: u8[..64] = [];
    format_hex32(ep.local_id.bytes, id_hex);
    print("READY id=", id_hex[..], " udp_port=", ep.local_port, "\n");
    flush_stdout();
}

fn run_gossip_join_mode(args: const PeerArgs&) {
    let topic = parse_topic_arg(args);
    let boot_addr = build_bootstrap_addr(args);
    var ep, node = bind_gossip_peer(args);
    defer ie::endpoint_close(ep);

    var boot: ib::EndpointAddr[..1] = [];
    if !boot.try_push(boot_addr) || !ip::gossip_join(node, ep, topic, boot[..], clock_ns() as u64) {
        fail_msg("gossip_join failed");
    }
    if !wait_gossip_active_peers(ep, node, topic, 1, args.timeout_ms) {
        fail_msg("gossip-join active peer timeout");
    }
    let _, ok_b = ip::gossip_broadcast(node, ep, topic, args.msg[..], clock_ns() as u64);
    let _, ok_n = ip::gossip_broadcast_neighbors(
        node, ep, topic, "nb:from-goose", clock_ns() as u64,
    );
    if !ok_b || !ok_n { fail_msg("gossip-join broadcast failed"); }

    if !wait_gossip_swarm_and_nb(
        ep, node, args.expect_reply[..], "nb:from-rust", args.timeout_ms,
    ) {
        fail_msg("gossip-join expected reply timeout");
    }
    let _ = ip::gossip_leave(node, ep, topic, clock_ns() as u64);
    pump_gossip_flush_ms(ep, node, 250);
    print("GOOSE_GOSSIP_JOIN_OK\n");
    flush_stdout();
}

fn run_gossip_bootstrap_mode(args: const PeerArgs&) {
    let topic = parse_topic_arg(args);
    var ep, node = bind_gossip_peer(args);
    defer ie::endpoint_close(ep);
    if !ip::gossip_subscribe(node, ep, topic) { fail_msg("gossip_subscribe failed"); }
    print_gossip_ready(ep);

    if !wait_gossip_active_peers(ep, node, topic, 1, args.timeout_ms) {
        fail_msg("gossip-bootstrap neighbor timeout");
    }
    if !wait_gossip_swarm_and_nb(ep, node, args.msg[..], "nb:from-rust", args.timeout_ms) {
        fail_msg("gossip-bootstrap recv timeout");
    }
    let _, ok_b = ip::gossip_broadcast(node, ep, topic, args.reply_msg[..], clock_ns() as u64);
    let _, ok_n = ip::gossip_broadcast_neighbors(
        node, ep, topic, "nb:from-goose", clock_ns() as u64,
    );
    if !ok_b || !ok_n { fail_msg("gossip-bootstrap broadcast failed"); }

    pump_gossip_flush_ms(ep, node, 300);
    let _ = ip::gossip_leave(node, ep, topic, clock_ns() as u64);
    pump_gossip_flush_ms(ep, node, 150);
    print("GOOSE_GOSSIP_BOOTSTRAP_OK\n");
    flush_stdout();
}

fn run_gossip_mesh_hub_mode(args: const PeerArgs&) {
    let topic = parse_topic_arg(args);
    var ep, node = bind_gossip_peer(args);
    defer ie::endpoint_close(ep);
    if !ip::gossip_subscribe(node, ep, topic) { fail_msg("gossip_subscribe failed"); }
    print_gossip_ready(ep);

    if !wait_gossip_active_peers(ep, node, topic, 2, args.timeout_ms) {
        fail_msg("gossip-mesh-hub wait 2 peers timeout");
    }
    let _, ok_b = ip::gossip_broadcast(node, ep, topic, args.reply_msg[..], clock_ns() as u64);
    if !ok_b { fail_msg("gossip-mesh-hub ready broadcast failed"); }

    if !wait_gossip_two_swarm(ep, node, args.msg[..], args.expect_reply[..], args.timeout_ms) {
        fail_msg("gossip-mesh-hub peer messages timeout");
    }
    pump_gossip_flush_ms(ep, node, 450);
    let _ = ip::gossip_leave(node, ep, topic, clock_ns() as u64);
    pump_gossip_flush_ms(ep, node, 150);
    print("GOOSE_GOSSIP_MESH_OK\n");
    flush_stdout();
}

fn dispatch_peer_mode_gossip(parsed: const PeerArgs&) -> bool {
    if parsed.mode[..] == "gossip-join" {
        run_gossip_join_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "gossip-bootstrap" {
        run_gossip_bootstrap_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "gossip-mesh-hub" {
        run_gossip_mesh_hub_mode(parsed);
        return true;
    }
    return false;
}

fn dispatch_peer_mode_extra(parsed: const PeerArgs&) -> bool {
    if parsed.mode[..] == "dgram-server" {
        run_dgram_server_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "dgram-client" {
        run_dgram_client_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "mp-server" {
        run_mp_server_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "mp-client" {
        run_mp_client_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "mdns-announce" {
        run_mdns_announce_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "mdns-discover" {
        run_mdns_discover_mode(parsed);
        return true;
    }
    if parsed.mode[..] == "quic-dial" {
        run_dial_mode(parsed, false);
        return true;
    }
    if parsed.mode[..] == "pkarr-dial" {
        run_dial_mode(parsed, true);
        return true;
    }
    if parsed.mode[..] == "quic-accept" {
        run_accept_mode(parsed, false);
        return true;
    }
    if parsed.mode[..] == "pkarr-accept" {
        run_accept_mode(parsed, true);
        return true;
    }
    return dispatch_peer_mode_gossip(parsed);
}

fn main() {
    let argv = args();
    var parsed = PeerArgs { .. };
    if !parse_cli_args(argv[..], parsed) { fail_msg("invalid cli arguments"); }

    if parsed.mode[..] == "pubkey" {
        run_pubkey_mode(parsed);
    } else if parsed.mode[..] == "write-test-pem" {
        run_write_test_pem_mode(parsed);
    } else if parsed.mode[..] == "relay-client" {
        run_relay_client_mode(parsed);
    } else if parsed.mode[..] == "dns-interop" {
        run_dns_interop_mode(parsed);
    } else if parsed.mode[..] == "blobs-server" {
        run_blobs_server_mode(parsed);
    } else if parsed.mode[..] == "blobs-client" {
        run_blobs_client_mode(parsed);
    } else if parsed.mode[..] == "irpc-server" {
        run_irpc_server_mode(parsed);
    } else if parsed.mode[..] == "irpc-client" {
        run_irpc_client_mode(parsed);
    } else if !dispatch_peer_mode_extra(parsed) {
        fail_msg("unknown --mode");
    }
}
