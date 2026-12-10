// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Relay `/generate_204` HTTP/HTTPS prober and bounded NAT portmapper (`NAT-PMP`/`PCP`/`UPnP`) probes.
namespace iroh_net_report;

import std;
import base.endpoint_id;
import wing from "github.com/Lemon4ksan/goose-wing@main";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace ib = iroh_base;
namespace net = wing_net;
namespace tls = wing_tls;

// Relay `/generate_204` challenge/response protocol constants (`apps/iroh_relayd.goose`).
const NET_REPORT_CHALLENGE_HDR:     const u8[:] = "X-Iroh-Challenge";
const NET_REPORT_RESPONSE_HDR:      const u8[:] = "X-Iroh-Response";
const NET_REPORT_RESPONSE_PREFIX:   const u8[:] = "response ";
const NET_REPORT_GENERATE_204_PATH: const u8[:] = "generate_204";
const NET_REPORT_CHALLENGE_BYTES:   i64         = 16;
const NET_REPORT_MAX_204_BODY:      i64         = 4096;
const NET_REPORT_DEFAULT_TO_MS:     u32         = 2000;
const NET_REPORT_MAX_TO_MS:         u32         = 30000;
const NET_REPORT_UDP_MAX_TO_MS:     u32         = 5000;

// NAT-PMP wire constants (RFC 6886 §3).
const NATPMP_SERVER_PORT:  u16 = 5351;
const NATPMP_VERSION:      u8  = 0;
const NATPMP_RESPONSE_BIT: u8  = 0x80;
const NATPMP_MIN_RESP_LEN: i64 = 8;
const NATPMP_EXT_RESP_LEN: i64 = 12;
const NATPMP_MAP_RESP_LEN: i64 = 16;
const NATPMP_OP_EXT_ADDR:  u8  = 0;
const NATPMP_OP_MAP_UDP:   u8  = 1;
const NATPMP_OP_MAP_TCP:   u8  = 2;

// PCP wire constants (RFC 6887 §7, §11, §14, §19).
const PCP_SERVER_PORT:    u16 = 5351;
const PCP_VERSION:        u8  = 2;
const PCP_RESPONSE_BIT:   u8  = 0x80;
const PCP_HEADER_LEN:     i64 = 24;
const PCP_MAP_DATA_LEN:   i64 = 36;
const PCP_MAX_PACKET_LEN: i64 = 1100;
const PCP_NONCE_LEN:      i64 = 12;
const PCP_OP_ANNOUNCE:    u8  = 0;
const PCP_OP_MAP:         u8  = 1;
const PCP_PROTO_TCP:      u8  = 6;
const PCP_PROTO_UDP:      u8  = 17;

// UPnP SSDP IGD discovery constants (UPnP Device Architecture §1.3).
const UPNP_SSDP_MULTICAST_IP:   const u8[:] = "239.255.255.250";
const UPNP_SSDP_PORT:           u16         = 1900;
const UPNP_IGD_ST_V1:           const u8[:] = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
const UPNP_SSDP_MAX_RESP_LEN:   i64         = 2048;
const UPNP_SSDP_MAX_HEADERS:    i64         = 64;
const UPNP_SSDP_MAX_POLL_ITERS: i64         = 8;

// Configuration for HTTP/HTTPS relay `/generate_204` and captive-portal probes.
struct HttpProbeConfig {
    timeout_ms:          u32        = NET_REPORT_DEFAULT_TO_MS,
    allow_loopback_ssrf: bool       = false,
    allow_insecure_tls:  bool       = false,
    custom_ca_der:       u8[..4096] = [],
}

// Outcome classification for a relay `/generate_204` HTTP/HTTPS probe.
enum HttpProbeStatus {
    Ok,
    CaptivePortal,
    InvalidInput,
    NetworkError,
}

// Result of probing one relay server's `/generate_204` endpoint.
struct HttpProbeResult {
    status:            HttpProbeStatus = HttpProbeStatus.NetworkError,
    http_status:       i32             = 0,
    latency_ns:        i64             = 0,
    challenge_matched: bool            = false,
}

fn clamp_probe_timeout_ms(timeout_ms: u32, max_ms: u32) -> u32 {
    if timeout_ms == 0 { return min(NET_REPORT_DEFAULT_TO_MS, max_ms); }
    return min(timeout_ms, max_ms);
}

fn generate_probe_challenge() -> u8[..64], bool {
    var rnd: u8[16] = [0; 16];
    guard core::csprng_fill(rnd[..]) else { return [], false; }
    var tok: u8[..64] = [];
    guard tok.try_append("nr_") else { return [], false; }
    for i in NET_REPORT_CHALLENGE_BYTES {
        core::format_u8_hex(rnd[i], tok, false);
    }
    return tok, tok.len == 35;
}

fn build_generate_204_url(relay_url: const ib::RelayUrl&, force_http: bool) -> u8[..320], bool {
    var norm = ib::RelayUrl { .. };
    guard ib::parse_relay_url(relay_url.raw[..], norm) else { return [], false; }
    let base_no_q, _, _ = core::split_once_byte(norm.raw[..], '?');
    let base_clean, _, _ = core::split_once_byte(base_no_q, '#');
    let u, err = core::parse_url(base_clean);
    guard core::is_ok(err) && u.valid else { return [], false; }
    let sch = core::scheme(u);
    var out: u8[..320] = [];
    if force_http {
        guard sch == "http" || sch == "https" else { return [], false; }
        let _, rest, ok_sep = core::split_once(base_clean, "://");
        guard ok_sep && out.try_append("http://") && out.try_append(rest) else {
            return [], false;
        }
    } else {
        guard sch == "http" || sch == "https" else { return [], false; }
        guard out.try_append(base_clean) else { return [], false; }
    }
    guard out.len > 0 && out[out.len - 1] == '/' else { return [], false; }
    guard out.try_append(NET_REPORT_GENERATE_204_PATH) else { return [], false; }
    return out, true;
}

fn verify_challenge_response_hdr(challenge: const u8[:], hdr_val: const u8[:]) -> bool {
    guard challenge.len > 0 && challenge.len < 64 else { return false; }
    var expected: u8[..96] = [];
    guard expected.try_append(NET_REPORT_RESPONSE_PREFIX) &&
        expected.try_append(challenge) else {
        return false;
    }
    let trimmed = core::trim_ascii_space(hdr_val);
    return core::ct_eq_bytes(trimmed, expected[..]);
}

fn configure_probe_session(cfg: const HttpProbeConfig&, sess: client::Session&) -> bool {
    let eff_ms = clamp_probe_timeout_ms(cfg.timeout_ms, NET_REPORT_MAX_TO_MS);
    sess.connect_timeout_ms = eff_ms;
    sess.read_timeout_ms = eff_ms;
    sess.timeout_ms = eff_ms;
    client::set_redirect_mode(sess, client::RedirectMode.Manual);
    sess.max_response_body_bytes = NET_REPORT_MAX_204_BODY;
    sess.tls_backend = tls::TlsBackendKind.PureGoose;
    sess.set_allow_loopback_ssrf(cfg.allow_loopback_ssrf);
    if cfg.custom_ca_der.len > 0 {
        sess.set_tls_use_system_roots(false);
        guard tls::add_trust_anchor_cert_der(sess.trust_store, cfg.custom_ca_der[..]) else {
            return false;
        }
    } else if cfg.allow_insecure_tls {
        sess.set_tls_use_system_roots(false);
        sess.insecure_skip_verify = true;
    }
    return true;
}

fn run_http_204_probe(
    url_str: const u8[:],
    cfg:     const HttpProbeConfig&,
) -> HttpProbeResult {
    let challenge, ok_ch = generate_probe_challenge();
    guard ok_ch else {
        return HttpProbeResult { status: HttpProbeStatus.InvalidInput, .. };
    }
    var sess = client::new_session();
    defer sess.close();
    guard configure_probe_session(cfg, sess) else {
        return HttpProbeResult { status: HttpProbeStatus.InvalidInput, .. };
    }
    let t0 = clock_ns();
    let resp, err = sess.get(url_str) { req =>
        req.set_header(NET_REPORT_CHALLENGE_HDR, challenge[..]);
    };
    let elapsed_ns = max(clock_ns() - t0, 1);
    guard http::ok(err) else {
        return HttpProbeResult {
            status:     HttpProbeStatus.NetworkError,
            latency_ns: elapsed_ns,
            ..
        };
    }
    let hdr_val = http::header(resp, NET_REPORT_RESPONSE_HDR);
    let matched = verify_challenge_response_hdr(challenge[..], hdr_val);
    let ok_204 = resp.status_code == 204 && matched;
    return HttpProbeResult {
        status:            if ok_204 { HttpProbeStatus.Ok } else { HttpProbeStatus.CaptivePortal },
        http_status:       resp.status_code,
        latency_ns:        elapsed_ns,
        challenge_matched: matched,
    };
}

// Probes `relay_url` `/generate_204` with `X-Iroh-Challenge` / `X-Iroh-Response`.
fn probe_relay_http_204(
    relay_url: const ib::RelayUrl&,
    cfg:       const HttpProbeConfig&,
) -> HttpProbeResult {
    let probe_url, ok_url = build_generate_204_url(relay_url, false);
    guard ok_url else {
        return HttpProbeResult { status: HttpProbeStatus.InvalidInput, .. };
    }
    return run_http_204_probe(probe_url[..], cfg);
}

// Checks for an intercepting captive portal via cleartext `http://<relay-host>/generate_204`.
fn probe_captive_portal_http(
    relay_url: const ib::RelayUrl&,
    cfg:       const HttpProbeConfig&,
) -> bool, bool {
    let portal_url, ok_url = build_generate_204_url(relay_url, true);
    guard ok_url else { return false, false; }
    let res = run_http_204_probe(portal_url[..], cfg);
    if res.status == HttpProbeStatus.Ok { return false, true; }
    if res.status == HttpProbeStatus.CaptivePortal { return true, true; }
    return false, false;
}

// Transport protocol requested in NAT-PMP / PCP port mappings.
enum PortMapProtocol {
    Udp,
    Tcp,
    Unknown,
}

// NAT-PMP operation code (RFC 6886 §3.2, §3.3).
enum NatPmpOpcode {
    DetermineExternalAddress,
    MapUdp,
    MapTcp,
    Unknown,
}

// NAT-PMP response result code (RFC 6886 §3.5).
enum NatPmpResultCode {
    Success,
    UnsupportedVersion,
    NotAuthorizedOrRefused,
    NetworkFailure,
    OutOfResources,
    UnsupportedOpcode,
    Unknown,
}

// NAT-PMP request message (RFC 6886 §3.2, §3.3).
struct NatPmpRequest {
    opcode:           NatPmpOpcode = NatPmpOpcode.DetermineExternalAddress,
    local_port:       u16          = 0,
    external_port:    u16          = 0,
    lifetime_seconds: u32          = 7200,
}

// Decoded NAT-PMP response message (RFC 6886 §3.2, §3.3, §3.5).
struct NatPmpResponse {
    opcode:           NatPmpOpcode     = NatPmpOpcode.Unknown,
    result_code:      NatPmpResultCode = NatPmpResultCode.Unknown,
    epoch_seconds:    u32              = 0,
    external_ipv4:    core::IpAddr     = core::IpAddr { .. },
    local_port:       u16              = 0,
    external_port:    u16              = 0,
    lifetime_seconds: u32              = 0,
}

fn natpmp_opcode_to_u8(op: NatPmpOpcode) -> u8, bool {
    if op == NatPmpOpcode.DetermineExternalAddress { return NATPMP_OP_EXT_ADDR, true; }
    if op == NatPmpOpcode.MapUdp { return NATPMP_OP_MAP_UDP, true; }
    if op == NatPmpOpcode.MapTcp { return NATPMP_OP_MAP_TCP, true; }
    return 0, false;
}

fn natpmp_opcode_from_u8(raw: u8) -> NatPmpOpcode, bool {
    if raw == NATPMP_OP_EXT_ADDR { return NatPmpOpcode.DetermineExternalAddress, true; }
    if raw == NATPMP_OP_MAP_UDP { return NatPmpOpcode.MapUdp, true; }
    if raw == NATPMP_OP_MAP_TCP { return NatPmpOpcode.MapTcp, true; }
    return NatPmpOpcode.Unknown, false;
}

// Decodes a NAT-PMP 16-bit result code (RFC 6886 §3.5).
//
// Example:
//   decode_natpmp_result_code(0) -> NatPmpResultCode.Success, true
fn decode_natpmp_result_code(raw: u16) -> NatPmpResultCode, bool {
    if raw == 0 { return NatPmpResultCode.Success, true; }
    if raw == 1 { return NatPmpResultCode.UnsupportedVersion, true; }
    if raw == 2 { return NatPmpResultCode.NotAuthorizedOrRefused, true; }
    if raw == 3 { return NatPmpResultCode.NetworkFailure, true; }
    if raw == 4 { return NatPmpResultCode.OutOfResources, true; }
    if raw == 5 { return NatPmpResultCode.UnsupportedOpcode, true; }
    return NatPmpResultCode.Unknown, false;
}

// Encodes a NAT-PMP request packet (2 bytes for ext-addr, 12 bytes for mapping).
fn encode_natpmp_request(req: const NatPmpRequest&) -> u8[..16], bool {
    let op_byte, ok_op = natpmp_opcode_to_u8(req.opcode);
    guard ok_op else { return [], false; }
    var b = core::builder_init();
    core::put_u8(b, NATPMP_VERSION);
    core::put_u8(b, op_byte);
    if req.opcode != NatPmpOpcode.DetermineExternalAddress {
        core::put_u16(b, 0);
        core::put_u16(b, req.local_port);
        core::put_u16(b, req.external_port);
        core::put_u32(b, req.lifetime_seconds);
    }
    var out: u8[..16] = [];
    guard out.try_append(b.buf[..]) else { return [], false; }
    return out, true;
}

// Decodes the NAT-PMP external-IPv4 response payload into `NatPmpResponse`.
//
// Example:
//   decode_natpmp_ext_resp(pkt[..], NatPmpOpcode.DetermineExternalAddress, 42, NatPmpResultCode.Success) -> resp, true
fn decode_natpmp_ext_resp(
    raw:   const u8[:],
    op:    NatPmpOpcode,
    epoch: u32,
    rcode: NatPmpResultCode,
) -> NatPmpResponse, bool {
    guard raw.len == NATPMP_EXT_RESP_LEN else { return NatPmpResponse { .. }, false; }
    var cur = core::cursor_from(raw[NATPMP_MIN_RESP_LEN..]);
    let octs, ok_ip = core::read_bytes(cur, 4);
    guard ok_ip && octs.len == 4 else { return NatPmpResponse { .. }, false; }
    var ext_ip = core::IpAddr { family: core::IpFamily.V4, .. };
    for i in 4 { ext_ip.bytes[i] = octs[i]; }
    return NatPmpResponse {
        opcode:        op,
        result_code:   rcode,
        epoch_seconds: epoch,
        external_ipv4: ext_ip,
        ..
    }, true;
}

// Decodes the NAT-PMP success payload (`raw[8..]`) into `NatPmpResponse`.
//
// Example:
//   decode_natpmp_payload(pkt[..], NatPmpOpcode.DetermineExternalAddress, 42, NatPmpResultCode.Success) -> resp, true
fn decode_natpmp_payload(
    raw:   const u8[:],
    op:    NatPmpOpcode,
    epoch: u32,
    rcode: NatPmpResultCode,
) -> NatPmpResponse, bool {
    if op == NatPmpOpcode.DetermineExternalAddress {
        return decode_natpmp_ext_resp(raw, op, epoch, rcode);
    }
    guard raw.len == NATPMP_MAP_RESP_LEN else { return NatPmpResponse { .. }, false; }
    var cur = core::cursor_from(raw[NATPMP_MIN_RESP_LEN..]);
    let lp, ok_lp = core::read_u16(cur);
    let ep, ok_ep2 = core::read_u16(cur);
    let lt, ok_lt = core::read_u32(cur);
    guard ok_lp && ok_ep2 && ok_lt else { return NatPmpResponse { .. }, false; }
    return NatPmpResponse {
        opcode:           op,
        result_code:      rcode,
        epoch_seconds:    epoch,
        local_port:       lp,
        external_port:    ep,
        lifetime_seconds: lt,
        ..
    }, true;
}

// Decodes a NAT-PMP server response datagram (RFC 6886 §3.2, §3.3).
//
// Example:
//   decode_natpmp_response(pkt[..]) -> resp, true
fn decode_natpmp_response(raw: const u8[:]) -> NatPmpResponse, bool {
    guard raw.len >= NATPMP_MIN_RESP_LEN && raw.len <= NATPMP_MAP_RESP_LEN else {
        return NatPmpResponse { .. }, false;
    }
    var cur = core::cursor_from(raw);
    let ver, ok_v = core::read_u8(cur);
    let op_raw, ok_o = core::read_u8(cur);
    guard ok_v && ok_o && ver == NATPMP_VERSION && (op_raw & NATPMP_RESPONSE_BIT) != 0 else {
        return NatPmpResponse { .. }, false;
    }
    let op, ok_op = natpmp_opcode_from_u8(op_raw & 0x7F);
    let rc_u16, ok_r = core::read_u16(cur);
    let epoch, ok_ep = core::read_u32(cur);
    guard ok_op && ok_r && ok_ep else { return NatPmpResponse { .. }, false; }
    let rcode, ok_rc = decode_natpmp_result_code(rc_u16);
    guard ok_rc else { return NatPmpResponse { .. }, false; }
    if rcode != NatPmpResultCode.Success {
        return NatPmpResponse { opcode: op, result_code: rcode, epoch_seconds: epoch, .. }, true;
    }
    return decode_natpmp_payload(raw, op, epoch, rcode);
}

// Executes a bounded-timeout NAT-PMP UDP probe against `gateway_ip:port`.
fn probe_natpmp(
    gateway_ip: const u8[:],
    port:       u16,
    req:        const NatPmpRequest&,
    timeout_ms: u32,
) -> NatPmpResponse, bool {
    let pkt, ok_enc = encode_natpmp_request(req);
    guard ok_enc else { return NatPmpResponse { .. }, false; }
    let eff_port = if port == 0 { NATPMP_SERVER_PORT } else { port };
    let eff_ms = clamp_probe_timeout_ms(timeout_ms, NET_REPORT_UDP_MAX_TO_MS);
    var rx: u8[32] = [0; 32];
    let n = net::udp_exchange_dual(gateway_ip, eff_port, pkt[..], rx[..], eff_ms);
    guard n >= NATPMP_MIN_RESP_LEN && n <= NATPMP_MAP_RESP_LEN else {
        return NatPmpResponse { .. }, false;
    }
    let resp, ok_dec = decode_natpmp_response(rx[..n]);
    guard ok_dec && resp.opcode == req.opcode else { return NatPmpResponse { .. }, false; }
    return resp, true;
}

// PCP operation codes (RFC 6887 §19.2).
enum PcpOpcode {
    Announce,
    Map,
    Unknown,
}

// PCP response result codes (RFC 6887 §7.4).
enum PcpResultCode {
    Success,
    UnsuppVersion,
    NotAuthorized,
    MalformedRequest,
    UnsuppOpcode,
    UnsuppOption,
    MalformedOption,
    NetworkFailure,
    NoResources,
    UnsuppProtocol,
    UserExQuota,
    CannotProvideExternal,
    AddressMismatch,
    ExcessiveRemotePeers,
    Unknown,
}

// PCP request message (RFC 6887 §7.1, §11.1, §14.1).
struct PcpRequest {
    opcode:           PcpOpcode       = PcpOpcode.Announce,
    lifetime_seconds: u32             = 7200,
    client_ip:        core::IpAddr    = core::IpAddr { .. },
    nonce:            u8[12]          = [0; 12],
    protocol:         PortMapProtocol = PortMapProtocol.Udp,
    local_port:       u16             = 0,
    external_port:    u16             = 0,
    external_ip:      core::IpAddr    = core::IpAddr { .. },
}

// Decoded PCP response message (RFC 6887 §7.2, §11.1).
struct PcpResponse {
    opcode:           PcpOpcode       = PcpOpcode.Unknown,
    result_code:      PcpResultCode   = PcpResultCode.Unknown,
    lifetime_seconds: u32             = 0,
    epoch_seconds:    u32             = 0,
    nonce:            u8[12]          = [0; 12],
    protocol:         PortMapProtocol = PortMapProtocol.Unknown,
    local_port:       u16             = 0,
    external_port:    u16             = 0,
    external_ip:      core::IpAddr    = core::IpAddr { .. },
}

fn ip_to_pcp_v6_octets(ip: const core::IpAddr&) -> u8[16], bool {
    var out: u8[16] = [0; 16];
    if ip.family == core::IpFamily.V6 {
        for i in 16 { out[i] = ip.bytes[i]; }
        return out, true;
    }
    if ip.family == core::IpFamily.V4 {
        out[10] = 0xFF;
        out[11] = 0xFF;
        for i in 4 { out[12 + i] = ip.bytes[i]; }
        return out, true;
    }
    return out, false;
}

fn collapse_v4_mapped_ip(ip: const core::IpAddr&) -> core::IpAddr {
    guard ip.family == core::IpFamily.V6 else { return ip; }
    for i in 10 {
        if ip.bytes[i] != 0 { return ip; }
    }
    guard ip.bytes[10] == 0xFF && ip.bytes[11] == 0xFF else { return ip; }
    var v4 = core::IpAddr { family: core::IpFamily.V4, .. };
    for i in 4 {
        v4.bytes[i] = ip.bytes[12 + i];
    }
    return v4;
}

fn pcp_v6_octets_to_ip(octs: const u8[:]) -> core::IpAddr {
    guard octs.len >= 16 else { return core::IpAddr { .. }; }
    var raw = core::IpAddr { family: core::IpFamily.V6, .. };
    for i in 16 { raw.bytes[i] = octs[i]; }
    return collapse_v4_mapped_ip(raw);
}

fn pcp_proto_to_u8(proto: PortMapProtocol) -> u8, bool {
    if proto == PortMapProtocol.Udp { return PCP_PROTO_UDP, true; }
    if proto == PortMapProtocol.Tcp { return PCP_PROTO_TCP, true; }
    return 0, false;
}

fn pcp_proto_from_u8(raw: u8) -> PortMapProtocol, bool {
    if raw == PCP_PROTO_UDP { return PortMapProtocol.Udp, true; }
    if raw == PCP_PROTO_TCP { return PortMapProtocol.Tcp, true; }
    return PortMapProtocol.Unknown, false;
}

// Creates a PCP MAP request with a fresh OS-CSPRNG 96-bit mapping nonce (RFC 6887 §11.1).
fn new_pcp_map_request(
    client_ip:     const core::IpAddr&,
    proto:         PortMapProtocol,
    local_port:    u16,
    external_port: u16,
    lifetime_sec:  u32,
) -> PcpRequest, bool {
    guard client_ip.family != core::IpFamily.Unknown else { return PcpRequest { .. }, false; }
    var req = PcpRequest {
        opcode:           PcpOpcode.Map,
        lifetime_seconds: lifetime_sec,
        client_ip:        client_ip,
        protocol:         proto,
        local_port:       local_port,
        external_port:    external_port,
        ..
    };
    guard core::csprng_fill(req.nonce[..]) else { return PcpRequest { .. }, false; }
    return req, true;
}

// Encodes a PCP Announce (24 bytes) or MAP (60 bytes) request packet (RFC 6887 §7.1).
fn encode_pcp_request(req: const PcpRequest&) -> u8[..64], bool {
    let client_octs, ok_cip = ip_to_pcp_v6_octets(req.client_ip);
    guard ok_cip else { return [], false; }
    let op_byte: u8 = match req.opcode {
        Announce => PCP_OP_ANNOUNCE,
        Map => PCP_OP_MAP,
        Unknown => { return [], false; },
    };
    let eff_lt: u32 = if req.opcode == PcpOpcode.Announce { 0 } else { req.lifetime_seconds };
    var b = core::builder_init();
    core::put_u8(b, PCP_VERSION);
    core::put_u8(b, op_byte);
    core::put_u16(b, 0);
    core::put_u32(b, eff_lt);
    core::put_bytes(b, client_octs[..]);
    if req.opcode == PcpOpcode.Map {
        let proto_u8, ok_pr = pcp_proto_to_u8(req.protocol);
        guard ok_pr else { return [], false; }
        let ext_octs, ok_ext = ip_to_pcp_v6_octets(req.external_ip);
        let zero_octs: u8[16] = [0; 16];
        core::put_bytes(b, req.nonce[..]);
        core::put_u8(b, proto_u8);
        core::put_u24(b, 0);
        core::put_u16(b, req.local_port);
        core::put_u16(b, req.external_port);
        core::put_bytes(b, if ok_ext { ext_octs[..] } else { zero_octs[..] });
    }
    var out: u8[..64] = [];
    guard out.try_append(b.buf[..]) else { return [], false; }
    return out, true;
}

const PCP_RESULT_CODES: const PcpResultCode[14] = [
    PcpResultCode.Success,
    PcpResultCode.UnsuppVersion,
    PcpResultCode.NotAuthorized,
    PcpResultCode.MalformedRequest,
    PcpResultCode.UnsuppOpcode,
    PcpResultCode.UnsuppOption,
    PcpResultCode.MalformedOption,
    PcpResultCode.NetworkFailure,
    PcpResultCode.NoResources,
    PcpResultCode.UnsuppProtocol,
    PcpResultCode.UserExQuota,
    PcpResultCode.CannotProvideExternal,
    PcpResultCode.AddressMismatch,
    PcpResultCode.ExcessiveRemotePeers,
];

// Decodes a PCP 8-bit result code (RFC 6887 §7.4).
//
// Example:
//   decode_pcp_result_code(0) -> PcpResultCode.Success, true
fn decode_pcp_result_code(raw: u8) -> PcpResultCode, bool {
    guard raw <= 13 else { return PcpResultCode.Unknown, false; }
    return PCP_RESULT_CODES[raw as i64], true;
}

// Decodes the 36-byte PCP MAP opcode payload slice into `out`.
//
// Example:
//   decode_pcp_map_body(pkt[24..60], resp) -> true
fn decode_pcp_map_body(body: const u8[:], out: PcpResponse&) -> bool {
    guard body.len >= PCP_MAP_DATA_LEN else { return false; }
    let proto, ok_pr = pcp_proto_from_u8(body[PCP_NONCE_LEN]);
    guard ok_pr else { return false; }
    for i in PCP_NONCE_LEN { out.nonce[i] = body[i]; }
    out.protocol = proto;
    out.local_port = core::read_be_u16(body, 16);
    out.external_port = core::read_be_u16(body, 18);
    out.external_ip = pcp_v6_octets_to_ip(body[20..36]);
    return true;
}

// Decodes a PCP server response datagram (RFC 6887 §7.2, §11.1).
//
// Example:
//   decode_pcp_response(pkt[..]) -> resp, true
fn decode_pcp_response(raw: const u8[:]) -> PcpResponse, bool {
    guard raw.len >= PCP_HEADER_LEN && raw.len <= PCP_MAX_PACKET_LEN else {
        return PcpResponse { .. }, false;
    }
    var cur = core::cursor_from(raw);
    let ver, ok_v = core::read_u8(cur);
    let op_raw, ok_o = core::read_u8(cur);
    let _, ok_res = core::read_u8(cur);
    let rc_u8, ok_rc_b = core::read_u8(cur);
    let lt, ok_lt = core::read_u32(cur);
    let ep, ok_ep = core::read_u32(cur);
    let _, ok_r12 = core::read_bytes(cur, 12);
    guard ok_v && ok_o && ok_res && ok_rc_b && ok_lt && ok_ep && ok_r12 else {
        return PcpResponse { .. }, false;
    }
    guard ver == PCP_VERSION && (op_raw & PCP_RESPONSE_BIT) != 0 else {
        return PcpResponse { .. }, false;
    }
    let op_val = op_raw & 0x7F;
    let op = if op_val == PCP_OP_ANNOUNCE {
        PcpOpcode.Announce
    } else if op_val == PCP_OP_MAP {
        PcpOpcode.Map
    } else {
        return PcpResponse { .. }, false;
    };
    let rcode, ok_rc = decode_pcp_result_code(rc_u8);
    guard ok_rc else { return PcpResponse { .. }, false; }
    var resp = PcpResponse {
        opcode:           op,
        result_code:      rcode,
        lifetime_seconds: lt,
        epoch_seconds:    ep,
        ..
    };
    if rcode == PcpResultCode.Success && op == PcpOpcode.Map {
        guard decode_pcp_map_body(raw[PCP_HEADER_LEN..], resp) else {
            return PcpResponse { .. }, false;
        }
    }
    return resp, true;
}

// Executes a bounded-timeout PCP UDP probe against `gateway_ip:port`.
fn probe_pcp(
    gateway_ip: const u8[:],
    port:       u16,
    req:        const PcpRequest&,
    timeout_ms: u32,
) -> PcpResponse, bool {
    let pkt, ok_enc = encode_pcp_request(req);
    guard ok_enc else { return PcpResponse { .. }, false; }
    let eff_port = if port == 0 { PCP_SERVER_PORT } else { port };
    let eff_ms = clamp_probe_timeout_ms(timeout_ms, NET_REPORT_UDP_MAX_TO_MS);
    var rx: u8[1100] = [0; 1100];
    let n = net::udp_exchange_dual(gateway_ip, eff_port, pkt[..], rx[..], eff_ms);
    guard n >= PCP_HEADER_LEN && n <= PCP_MAX_PACKET_LEN else {
        return PcpResponse { .. }, false;
    }
    let resp, ok_dec = decode_pcp_response(rx[..n]);
    guard ok_dec && resp.opcode == req.opcode else { return PcpResponse { .. }, false; }
    if req.opcode == PcpOpcode.Map && resp.result_code == PcpResultCode.Success {
        guard core::ct_eq_bytes(resp.nonce[..], req.nonce[..]) else {
            return PcpResponse { .. }, false;
        }
    }
    return resp, true;
}

// Parsed UPnP SSDP `M-SEARCH` 200 OK discovery response.
struct UpnpSsdpResponse {
    location:   u8[..256]    = [],
    st:         u8[..128]    = [],
    usn:        u8[..160]    = [],
    server:     u8[..128]    = [],
    gateway_ip: core::IpAddr = core::IpAddr { .. },
    valid:      bool         = false,
}

fn has_crlf_byte(s: const u8[:]) -> bool {
    return core::contains_byte(s, '\r') || core::contains_byte(s, '\n');
}

// Formats a bounded UPnP SSDP `M-SEARCH * HTTP/1.1` discovery datagram.
fn encode_upnp_msearch(host_hdr: const u8[:], st: const u8[:], mx_sec: u8) -> u8[..512], bool {
    let eff_host = if host_hdr.len > 0 { host_hdr } else { "239.255.255.250:1900" };
    let eff_st = if st.len > 0 { st } else { UPNP_IGD_ST_V1 };
    guard !has_crlf_byte(eff_host) && !has_crlf_byte(eff_st) else { return [], false; }
    let eff_mx: u8 = if mx_sec == 0 { 1 } else if mx_sec > 5 { 5 } else { mx_sec };
    var out: u8[..512] = [];
    guard out.try_append("M-SEARCH * HTTP/1.1\r\nHOST: ") &&
        out.try_append(eff_host) &&
        out.try_append("\r\nMAN: \"ssdp:discover\"\r\nMX: ") else {
        return [], false;
    }
    var mx_buf: u8[..8] = [];
    format(mx_buf, eff_mx as u64);
    guard out.try_append(mx_buf[..]) &&
        out.try_append("\r\nST: ") &&
        out.try_append(eff_st) &&
        out.try_append("\r\n\r\n") else {
        return [], false;
    }
    return out, true;
}

fn apply_ssdp_header(name: const u8[:], val: const u8[:], out: UpnpSsdpResponse&) -> bool {
    if core::eq_ascii_fold(name, "LOCATION") {
        guard out.location.try_set(val) else { return false; }
    } else if core::eq_ascii_fold(name, "ST") {
        guard out.st.try_set(val) else { return false; }
    } else if core::eq_ascii_fold(name, "USN") {
        guard out.usn.try_set(val) else { return false; }
    } else if core::eq_ascii_fold(name, "SERVER") {
        guard out.server.try_set(val) else { return false; }
    }
    return true;
}

// Parses SSDP CRLF-delimited header lines into `out` until the blank terminator.
//
// Example:
//   parse_ssdp_headers("LOCATION: http://1.2.3.4/x\r\nST: s\r\n\r\n", resp) -> true
fn parse_ssdp_headers(rest_hdrs: const u8[:], out: UpnpSsdpResponse&) -> bool {
    var rem = rest_hdrs;
    for _ in UPNP_SSDP_MAX_HEADERS {
        let line, next_rem, has_nl = core::split_once(rem, "\r\n");
        let clean = core::trim_ascii_space(line);
        if clean.len == 0 { return true; }
        let k, v, ok_kv = core::split_once_byte(clean, ':');
        guard ok_kv else { return false; }
        guard apply_ssdp_header(core::trim_ascii_space(k), core::trim_ascii_space(v), out) else {
            return false;
        }
        if !has_nl { return true; }
        rem = next_rem;
    }
    return true;
}

fn is_valid_ssdp_location(loc: const u8[:]) -> bool {
    let u, err = core::parse_url(loc);
    let sch = core::scheme(u);
    return core::is_ok(err) && u.valid && (sch == "http" || sch == "https") &&
        core::hostname(u).len > 0;
}

// Parses a UPnP SSDP unicast `HTTP/1.x 200 OK` response into `UpnpSsdpResponse`.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/root.xml\r\n"
//   raw += "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
//   parse_upnp_ssdp_response(raw) -> resp, true
fn parse_upnp_ssdp_response(raw: const u8[:]) -> UpnpSsdpResponse, bool {
    guard raw.len > 0 && raw.len <= UPNP_SSDP_MAX_RESP_LEN else {
        return UpnpSsdpResponse { .. }, false;
    }
    let status_line, rest_hdrs, ok_st = core::split_once(raw, "\r\n");
    guard ok_st else { return UpnpSsdpResponse { .. }, false; }
    let trimmed_st = core::trim_ascii_space(status_line);
    let is_200 = core::starts_with_fold(trimmed_st, "HTTP/1.1 200") ||
        core::starts_with_fold(trimmed_st, "HTTP/1.0 200");
    guard is_200 else { return UpnpSsdpResponse { .. }, false; }

    var resp = UpnpSsdpResponse { .. };
    guard parse_ssdp_headers(rest_hdrs, resp) else { return UpnpSsdpResponse { .. }, false; }
    guard resp.location.len > 0 && resp.st.len > 0 && is_valid_ssdp_location(resp.location[..]) else {
        return UpnpSsdpResponse { .. }, false;
    }
    resp.valid = true;
    return resp, true;
}

fn format_ssdp_host_hdr(ip_str: const u8[:], port: u16) -> u8[..96], bool {
    var out: u8[..96] = [];
    if core::contains_byte(ip_str, ':') {
        guard out.try_push('[') && out.try_append(ip_str) && out.try_push(']') else {
            return [], false;
        }
    } else {
        guard out.try_append(ip_str) else { return [], false; }
    }
    var pbuf: u8[..16] = [];
    format(pbuf, ":", port as u64);
    guard out.try_append(pbuf[..]) else { return [], false; }
    return out, true;
}

fn try_recv_ssdp_reply(sock_fd: i64, rx: u8[:], peer_ip_buf: u8[:]) -> UpnpSsdpResponse, bool {
    var peer_ip_len: i32 = 0;
    var peer_port:   u16 = 0;
    let n = net::udp_recvfrom_dual(sock_fd, rx, peer_ip_buf, peer_ip_len, peer_port);
    guard n > 0 && n <= UPNP_SSDP_MAX_RESP_LEN else { return UpnpSsdpResponse { .. }, false; }
    let parsed, ok_p = parse_upnp_ssdp_response(rx[..n]);
    guard ok_p else { return UpnpSsdpResponse { .. }, false; }
    var out = parsed;
    let plen = min(max(peer_ip_len as i64, 0), peer_ip_buf.len);
    let gip, ok_g = net::canonicalize_udp_peer_ip(peer_ip_buf[..plen]);
    if ok_g { out.gateway_ip = gip; }
    return out, true;
}

fn wait_ssdp_udp_reply(sock_fd: i64, ep: i64, timeout_ms: u32) -> UpnpSsdpResponse, bool {
    let deadline_ns = core::add_sat_i64(clock_ns(), (timeout_ms as i64) * 1000000);
    var ev_fds:      i64[..4] = [];
    var ev_ud:       u64[..4] = [];
    var rx:          u8[2048] = [0; 2048];
    var peer_ip_buf: u8[64]   = [0; 64];
    for _ in UPNP_SSDP_MAX_POLL_ITERS {
        let now_ns = clock_ns();
        if now_ns >= deadline_ns { break; }
        let rem_ms = min(max((deadline_ns - now_ns + 999999) / 1000000, 1), 5000) as i32;
        ev_fds.clear();
        ev_ud.clear();
        let ready = net::epoll_wait(ep, ev_fds, ev_ud, rem_ms);
        if ready <= 0 { break; }
        let out, ok_r = try_recv_ssdp_reply(sock_fd, rx[..], peer_ip_buf[..]);
        if ok_r { return out, true; }
    }
    return UpnpSsdpResponse { .. }, false;
}

// Executes a bounded-timeout UPnP SSDP M-SEARCH UDP probe to `target_ip:port`.
fn probe_upnp_ssdp(
    target_ip:  const u8[:],
    port:       u16,
    st:         const u8[:],
    timeout_ms: u32,
) -> UpnpSsdpResponse, bool {
    let eff_ip = if target_ip.len > 0 { target_ip } else { UPNP_SSDP_MULTICAST_IP };
    let eff_port = if port == 0 { UPNP_SSDP_PORT } else { port };
    let host_hdr, ok_h = format_ssdp_host_hdr(eff_ip, eff_port);
    guard ok_h else { return UpnpSsdpResponse { .. }, false; }
    let pkt, ok_enc = encode_upnp_msearch(host_hdr[..], st, 1);
    guard ok_enc else { return UpnpSsdpResponse { .. }, false; }
    guard net::tcp_init() else { return UpnpSsdpResponse { .. }, false; }
    let flags: i32 = if core::contains_byte(eff_ip, ':') { 2 } else { 0 };
    let sock_fd = net::udp_open_dual("", 0, flags);
    guard sock_fd > 0 else { return UpnpSsdpResponse { .. }, false; }
    defer net::tcp_close(sock_fd);
    guard net::udp_sendto_dual(sock_fd, pkt[..], eff_ip, eff_port) == pkt.len else {
        return UpnpSsdpResponse { .. }, false;
    }
    let ep = net::epoll_create();
    guard ep >= 0 else { return UpnpSsdpResponse { .. }, false; }
    defer net::epoll_close(ep);
    guard net::epoll_add(ep, sock_fd, net::EPOLL_READ, 1) else {
        return UpnpSsdpResponse { .. }, false;
    }
    let eff_ms = clamp_probe_timeout_ms(timeout_ms, NET_REPORT_UDP_MAX_TO_MS);
    return wait_ssdp_udp_reply(sock_fd, ep, eff_ms);
}
