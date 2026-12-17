// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer-1 direct P2P QUIC Endpoint authenticating peers with RFC 7250 Ed25519 RPK.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import relay.proto;
import relay.client;
import .relay_route;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

namespace core = wing_core;
namespace ib = iroh_base;
namespace ir = iroh_relay;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Constants & Error/Event Types -----------------------------------------

const IROH_EP_UDP_BATCH_MAX:       i64 = 64;     // Bounded UDP packets drained per step
const IROH_EP_MAX_CONNS_CAP:       i32 = 1024;   // Endpoint active connection limit ceiling
const IROH_EP_CRYPTO_ERR_BAD_CERT: u64 = 0x012A; // RFC 9000 §20.1 + TLS bad_certificate (42)
const IROH_EP_DGRAM_MAX_PAYLOAD:   i64 = 1500;   // Max RFC 9221 datagram bytes per event

// Configuration for binding an `iroh_endpoint` node.
struct EndpointConfig {
    secret_key:                iroh_base::SecretKey = iroh_base::SecretKey { .. },
    has_secret_key:            bool                 = false,
    alpn_wire:                 u8[..255]            = [],
    bind_ip:                   u8[..64]             = "::",
    bind_port:                 u16                  = 0,
    bind_udp:                  bool                 = true,
    max_conns:                 i32                  = 64,
    idle_timeout_ms:           u64                  = 30000,
    max_datagram_frame_size:   u64                  = 0,
    enable_multipath:          bool                 = false,
    initial_max_path_id:       u64                  = 0,
    relay_url:                 iroh_base::RelayUrl  = iroh_base::RelayUrl { .. },
    has_relay_url:             bool                 = false,
    relay_allow_loopback_ssrf: bool                 = false,
    relay_allow_insecure_tls:  bool                 = false,
    relay_custom_ca_der:       u8[..4096]           = [],
    enable_address_discovery:  bool                 = false,
    address_discovery_mode:    u64                  = 0,
    nat_traversal_concurrency: u8                   = 0,
}

// Errors returned by synchronous endpoint bind, dial, and stream operations.
enum IrohEndpointError {
    None,
    InvalidConfig,
    NoDirectIpAddress,
    EmptyAlpn,
    SocketBindFailed,
    EndpointInitFailed,
    DialFailed,
    InvalidPeerIdentity,
    StreamFailed,
}

// Event kinds surfaced by `endpoint_poll_event`.
enum IrohEndpointEventKind {
    None,
    Connected,
    IncomingReady,
    StreamReadable,
    StreamReset,
    ConnectionClosed,
    AuthRejected,
    ObservedAddress,
    NatAddAddress,
    NatReachOut,
    NatRemoveAddress,
    PathMigrated,
    DatagramReceived,
    PathOpened,
    PathStatusChanged,
    PathAbandoned,
}

// Event payload dequeued from an `Endpoint` via `endpoint_poll_event`.
struct IrohEndpointEvent {
    kind:                  IrohEndpointEventKind = IrohEndpointEventKind.None,
    conn_id:               u64                   = 0,
    remote_id:             iroh_base::EndpointId = iroh_base::EndpointId { .. },
    alpn:                  u8[..255]             = [],
    peer_ip:               u8[..64]              = [],
    peer_port:             u16                   = 0,
    stream_id:             u64                   = 0,
    path_id:               u64                   = 0,
    path_status_available: bool                  = false,
    error_code:            u64                   = 0,
    data:                  u8[..1500]            = [],
}

// Direct P2P + relay-multiplexed QUIC endpoint backed by Ed25519 RPK.
struct UdpPeerRxMark {
    ip_str:     u8[..64] = [],
    port:       u16      = 0,
    last_rx_ns: u64      = 0,
}

struct Endpoint {
    quic:            quic::QuicEndpoint    = quic::QuicEndpoint { .. },
    sock_fd:         i64                   = -1,
    secret_key:      iroh_base::SecretKey  = iroh_base::SecretKey { .. },
    local_id:        iroh_base::EndpointId = iroh_base::EndpointId { .. },
    local_spki:      u8[44]                = [0; 44],
    bind_addr:       core::IpAddr          = core::IpAddr { .. },
    local_port:      u16                   = 0,
    alpn_wire:       u8[..255]             = [],
    has_pending_tx:  bool                  = false,
    pending_tx_pkt:  u8[..1500]            = [],
    pending_tx_ip:   u8[..64]              = [],
    pending_tx_port: u16                   = 0,
    tx_errors:       u64                   = 0,
    relay_url:       iroh_base::RelayUrl   = iroh_base::RelayUrl { .. },
    has_relay_url:   bool                  = false,
    relay_connected: bool                  = false,
    relay_poll_fd:   i64                   = -1,
    relay_routes:    RelayPeerRoute[..32]  = [],
    udp_rx_marks:    UdpPeerRxMark[..16]   = [],
    relay_client:    ir::RelayClient       = ir::RelayClient { .. },
}

fn record_ep_udp_rx_mark(ep: Endpoint&, ip_str: const u8[:], port: u16, now_ns: u64) {
    guard ip_str.len > 0 && port > 0 else { return; }
    var oldest_idx: i64 = 0;
    for &m, i in ep.udp_rx_marks {
        if m.port == port && core::ct_eq_bytes(m.ip_str[..], ip_str) {
            if now_ns > m.last_rx_ns { m.last_rx_ns = now_ns; }
            return;
        }
        if oldest_idx >= 0 && oldest_idx < ep.udp_rx_marks.len &&
            m.last_rx_ns < ep.udp_rx_marks[oldest_idx].last_rx_ns {
            oldest_idx = i;
        }
    }
    var mark = UdpPeerRxMark { port: port, last_rx_ns: now_ns, .. };
    guard mark.ip_str.try_set(ip_str) else { return; }
    if ep.udp_rx_marks.len < 16 {
        let _ = ep.udp_rx_marks.try_push(mark);
        return;
    }
    if oldest_idx >= 0 && oldest_idx < ep.udp_rx_marks.len {
        ep.udp_rx_marks[oldest_idx] = mark;
    }
}

fn endpoint_last_udp_rx_ns(ep: const Endpoint&, ip_str: const u8[:], port: u16) -> u64 {
    guard ip_str.len > 0 && port > 0 else { return 0; }
    for &m in ep.udp_rx_marks {
        if m.port == port && core::ct_eq_bytes(m.ip_str[..], ip_str) {
            return m.last_rx_ns;
        }
    }
    return 0;
}

// ---- Configuration & Lifecycle Helpers -------------------------------------

fn is_valid_alpn_wire(alpn_wire: const u8[:]) -> bool {
    guard alpn_wire.len <= 255 else { return false; }
    var cur = core::cursor_from(alpn_wire);
    for _ in alpn_wire.len {
        if core::cursor_len(cur) == 0 { break; }
        let llen, ok_l = core::read_u8(cur);
        guard ok_l && llen > 0 && llen <= 254 else { return false; }
        let item, ok_s = core::read_bytes(cur, llen);
        guard ok_s && !core::contains_byte(item, ',') else { return false; }
    }
    return core::cursor_len(cur) == 0;
}

fn is_unspecified_ip(ip: const core::IpAddr&) -> bool {
    if ip.family == core::IpFamily.V4 {
        return ip.bytes[0] == 0 && ip.bytes[1] == 0 && ip.bytes[2] == 0 && ip.bytes[3] == 0;
    }
    if ip.family == core::IpFamily.V6 {
        for i in 16 {
            if ip.bytes[i] != 0 { return false; }
        }
        return true;
    }
    return true;
}

fn is_compatible_target_ip(ep: const Endpoint&, target: const core::IpAddr&) -> bool {
    guard target.family != core::IpFamily.Unknown && !is_unspecified_ip(target) else { return false; }
    guard ep.sock_fd > 0 else { return true; }
    if ep.bind_addr.family == core::IpFamily.V4 {
        return target.family == core::IpFamily.V4;
    }
    if ep.bind_addr.family == core::IpFamily.V6 && !is_unspecified_ip(ep.bind_addr) {
        return target.family == core::IpFamily.V6;
    }
    return true;
}

// Appends one RFC 7301 length-prefixed ALPN label into `alpn_wire`.
fn append_alpn_label(alpn_wire: u8[..255]&, label: const u8[:]) -> bool {
    guard label.len > 0 && label.len <= 254 && !core::contains_byte(label, ',') else {
        return false;
    }
    let need = core::add_sat_i64(1, label.len);
    guard core::add_sat_i64(alpn_wire.len, need) <= alpn_wire.cap else { return false; }
    return alpn_wire.try_push(label.len as u8) && alpn_wire.try_append(label);
}

fn is_tls_auth_alert(has_alert: bool, alert: tls::Alert) -> bool {
    guard has_alert else { return false; }
    return alert == tls::Alert.BadCertificate
        || alert == tls::Alert.UnsupportedCertificate
        || alert == tls::Alert.CertificateRequired
        || alert == tls::Alert.CertificateUnknown
        || alert == tls::Alert.UnknownCa;
}

fn build_rpk_endpoint_creds(
    sk:   const iroh_base::SecretKey&,
    spki: const u8[44]&,
) -> quic::QuicEndpointCreds, bool {
    var creds = quic::QuicEndpointCreds {
        kind:        quic::QuicEndpointCredsKind.Rpk,
        priv_seed:   sk.seed,
        client_auth: tls::QuicClientAuthMode.RequireRawPublicKey,
        ..
    };
    guard creds.spki_der.try_set(spki[..]) else {
        core::secure_zeroize_32(creds.priv_seed);
        return quic::QuicEndpointCreds { .. }, false;
    }
    return creds, true;
}

fn open_ep_udp_socket(
    cfg:      const EndpointConfig&,
    out_fd:   i64&,
    out_port: u16&,
) -> bool {
    out_fd = -1;
    out_port = 0;
    guard cfg.bind_udp else { return true; }
    let sock_fd = net::udp_open_dual(cfg.bind_ip[..], cfg.bind_port, 0);
    guard sock_fd > 0 else { return false; }
    let actual_port = net::tcp_getsockname_port(sock_fd);
    if actual_port == 0 {
        net::tcp_close(sock_fd);
        return false;
    }
    out_fd = sock_fd;
    out_port = actual_port;
    return true;
}

fn relay_transport_fd(tr: const net::Transport&) -> i64 {
    return match tr {
        Tcp t => t.fd,
        Tls t => t.fd,
        TlsBackend t => t.fd,
        _ => -1,
    };
}

fn attach_ep_relay_poller(ep: Endpoint&) {
    let rfd = relay_transport_fd(ep.relay_client.ws.tr);
    guard rfd > 0 else { return; }
    let pfd = net::epoll_create();
    guard pfd >= 0 else { return; }
    if net::epoll_add(pfd, rfd, net::EPOLL_READ, 1) {
        ep.relay_poll_fd = pfd;
    } else {
        net::epoll_close(pfd);
    }
}

fn relay_rx_ready(ep: const Endpoint&) -> bool {
    if ep.relay_client.ws.rx_buf.len > 0 { return true; }
    guard ep.relay_poll_fd >= 0 else { return true; }
    var fds:   i64[..4] = [];
    var udata: u64[..4] = [];
    return net::epoll_wait(ep.relay_poll_fd, fds, udata, 0) > 0;
}

fn connect_ep_home_relay(cfg: const EndpointConfig&, ep: Endpoint&) -> bool {
    guard cfg.has_relay_url else { return true; }
    var rcfg = ir::RelayClientConfig {
        secret_key:           ep.secret_key,
        relay_url:            cfg.relay_url,
        min_protocol_version: ir::RelayProtocolVersion.V2,
        custom_ca_der:        cfg.relay_custom_ca_der,
        allow_loopback_ssrf:  cfg.relay_allow_loopback_ssrf,
        allow_insecure_tls:   cfg.relay_allow_insecure_tls,
        connect_timeout_ms:   5000,
        read_timeout_ms:      5000,
        ..
    };
    defer iroh_base::zeroize_secret_key(rcfg.secret_key);
    guard ir::relay_client_connect(rcfg, ep.relay_client) else { return false; }
    ep.relay_url = cfg.relay_url;
    ep.has_relay_url = true;
    ep.relay_connected = true;
    attach_ep_relay_poller(ep);
    return true;
}

fn is_valid_mp_dgram_config(cfg: const EndpointConfig&) -> bool {
    return cfg.max_datagram_frame_size <= rfc::QUIC_VARINT_MAX
        && (!cfg.enable_multipath || cfg.initial_max_path_id <= rfc::QUIC_MAX_PATH_ID);
}

fn is_valid_endpoint_config(cfg: const EndpointConfig&) -> bool {
    return cfg.max_conns > 0 && cfg.max_conns <= IROH_EP_MAX_CONNS_CAP
        && is_valid_alpn_wire(cfg.alpn_wire[..]) && cfg.bind_ip.len > 0
        && is_valid_mp_dgram_config(cfg);
}

// Binds a local P2P QUIC endpoint configured for mutual Ed25519 RPK authentication.
fn endpoint_bind(cfg: const EndpointConfig&) -> Endpoint, IrohEndpointError {
    guard is_valid_endpoint_config(cfg) else {
        return Endpoint { .. }, IrohEndpointError.InvalidConfig;
    }
    let parsed_bind, ok_ip = core::parse_ip_addr(cfg.bind_ip[..]);
    guard ok_ip else { return Endpoint { .. }, IrohEndpointError.InvalidConfig; }

    var sk = iroh_base::SecretKey { .. };
    defer iroh_base::zeroize_secret_key(sk);
    if cfg.has_secret_key {
        sk = cfg.secret_key;
    } else {
        var ok_gen = false;
        sk, ok_gen = iroh_base::secret_key_generate();
        guard ok_gen else { return Endpoint { .. }, IrohEndpointError.EndpointInitFailed; }
    }

    let local_id = iroh_base::secret_key_public(sk);
    var spki: u8[44] = [0; 44];
    iroh_base::endpoint_id_to_spki(local_id, spki);

    var creds, ok_creds = build_rpk_endpoint_creds(sk, spki);
    defer core::secure_zeroize_32(creds.priv_seed);
    guard ok_creds else { return Endpoint { .. }, IrohEndpointError.EndpointInitFailed; }

    var qcfg = quic::QuicEndpointConfig {
        accept_incoming:           cfg.alpn_wire.len > 0,
        max_conns:                 cfg.max_conns,
        idle_timeout_ms:           cfg.idle_timeout_ms,
        max_datagram_frame_size:   cfg.max_datagram_frame_size,
        enable_multipath:          cfg.enable_multipath,
        initial_max_path_id:       cfg.initial_max_path_id,
        enable_address_discovery:  cfg.enable_address_discovery,
        address_discovery_mode:    cfg.address_discovery_mode,
        nat_traversal_concurrency: cfg.nat_traversal_concurrency,
        default_creds:             creds,
        ..
    };
    guard qcfg.alpn_wire.try_set(cfg.alpn_wire[..]) else {
        return Endpoint { .. }, IrohEndpointError.InvalidConfig;
    }
    var qep, ok_qep = quic::quic_endpoint_open(qcfg);
    defer core::secure_zeroize_32(qcfg.default_creds.priv_seed);
    guard ok_qep else { return Endpoint { .. }, IrohEndpointError.EndpointInitFailed; }

    var sock_fd:     i64 = -1;
    var actual_port: u16 = 0;
    guard open_ep_udp_socket(cfg, sock_fd, actual_port) else {
        quic::quic_endpoint_close(qep);
        return Endpoint { .. }, IrohEndpointError.SocketBindFailed;
    }

    var ep = Endpoint {
        quic:       qep,
        sock_fd:    sock_fd,
        secret_key: sk,
        local_id:   local_id,
        local_spki: spki,
        bind_addr:  parsed_bind,
        local_port: actual_port,
        ..
    };
    guard ep.alpn_wire.try_set(cfg.alpn_wire[..]) && connect_ep_home_relay(cfg, ep) else {
        endpoint_close(ep);
        return Endpoint { .. }, IrohEndpointError.EndpointInitFailed;
    }
    return ep, IrohEndpointError.None;
}

// Closes the active home relay WebSocket session on `ep`, if connected.
fn endpoint_close_relay(ep: Endpoint&) {
    if ep.relay_poll_fd >= 0 {
        net::epoll_close(ep.relay_poll_fd);
        ep.relay_poll_fd = -1;
    }
    if ep.relay_connected {
        ir::relay_client_close(ep.relay_client);
        ep.relay_connected = false;
    }
}

// Closes `ep`, zeroizing key material and releasing OS UDP, relay, and QUIC handles.
fn endpoint_close(ep: Endpoint&) {
    endpoint_close_relay(ep);
    if ep.sock_fd > 0 {
        net::tcp_close(ep.sock_fd);
        ep.sock_fd = -1;
    }
    if ep.quic.generation != 0 {
        quic::quic_endpoint_close(ep.quic);
    }
    iroh_base::zeroize_secret_key(ep.secret_key);
    core::secure_zeroize_slice(ep.pending_tx_pkt[..]);
    ep.pending_tx_pkt.clear();
    ep.relay_routes.clear();
    ep.has_pending_tx = false;
    ep.local_port = 0;
}

// Returns the local endpoint identity paired with its bound direct UDP and relay addresses.
fn endpoint_addr(ep: const Endpoint&) -> iroh_base::EndpointAddr {
    var out = iroh_base::EndpointAddr { id: ep.local_id, .. };
    if ep.sock_fd > 0 && ep.local_port > 0 && !is_unspecified_ip(ep.bind_addr) {
        let _ = out.ip_addrs.try_push(iroh_base::IpPortAddr {
            ip:   ep.bind_addr,
            port: ep.local_port,
        });
    }
    if ep.has_relay_url {
        let _ = out.relay_urls.try_push(ep.relay_url);
    }
    return out;
}

// ---- Dialing, UDP Loop, and Stream Control ---------------------------------

fn find_first_direct_ip(
    ep:   const Endpoint&,
    addr: const iroh_base::EndpointAddr&,
) -> iroh_base::IpPortAddr, bool {
    for &item in addr.ip_addrs {
        if item.port > 0 && is_compatible_target_ip(ep, item.ip) {
            return item, true;
        }
    }
    return iroh_base::IpPortAddr { .. }, false;
}

fn dial_ep_quic_target(
    ep:        Endpoint&,
    peer_id:   const iroh_base::EndpointId&,
    peer_ip:   const u8[:],
    peer_port: u16,
    alpn:      const u8[:],
    now_ns:    u64,
) -> u64, IrohEndpointError {
    guard ep.quic.generation != 0 else { return 0, IrohEndpointError.InvalidConfig; }
    guard alpn.len > 0 && alpn.len <= 254 else { return 0, IrohEndpointError.EmptyAlpn; }
    let _, ok_pid = iroh_base::parse_endpoint_id_bytes(peer_id.bytes[..]);
    guard ok_pid else { return 0, IrohEndpointError.InvalidPeerIdentity; }

    var alpn_wire: u8[..255] = [];
    guard append_alpn_label(alpn_wire, alpn) else {
        return 0, IrohEndpointError.InvalidConfig;
    }

    var expected_spki: u8[44] = [0; 44];
    iroh_base::endpoint_id_to_spki(peer_id, expected_spki);

    var tls_cfg = tls::ClientHandshakeConfig {
        client_priv_seed: ep.secret_key.seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    defer core::secure_zeroize_32(tls_cfg.client_priv_seed);
    guard tls_cfg.client_cert_der.try_set(ep.local_spki[..])
        && tls_cfg.expected_peer_spki.try_set(expected_spki[..]) else {
        return 0, IrohEndpointError.DialFailed;
    }

    let conn_id, ok_dial = quic::quic_endpoint_dial(
        ep.quic, peer_ip, peer_port, alpn_wire[..], tls_cfg, now_ns,
    );
    guard ok_dial && conn_id > 0 else { return 0, IrohEndpointError.DialFailed; }
    return conn_id, IrohEndpointError.None;
}

// Initiates a direct UDP (or relay-fallback) QUIC dial to `addr` authenticated by `EndpointId`.
fn endpoint_dial(
    ep:     Endpoint&,
    addr:   const iroh_base::EndpointAddr&,
    alpn:   const u8[:],
    now_ns: u64,
) -> u64, IrohEndpointError {
    guard ep.quic.generation != 0 else { return 0, IrohEndpointError.InvalidConfig; }
    guard alpn.len > 0 && alpn.len <= 254 else { return 0, IrohEndpointError.EmptyAlpn; }
    let direct, has_ip = find_first_direct_ip(ep, addr);
    if has_ip {
        var peer_ip: u8[..64] = [];
        guard core::format_ip_addr(direct.ip, peer_ip) else {
            return 0, IrohEndpointError.NoDirectIpAddress;
        }
        return dial_ep_quic_target(ep, addr.id, peer_ip[..], direct.port, alpn, now_ns);
    }
    guard addr.relay_urls.len > 0 && ep.relay_connected else {
        return 0, IrohEndpointError.NoDirectIpAddress;
    }
    var vloc_ip: u8[..64] = [];
    var created = false;
    guard alloc_relay_route_slot(ep.relay_routes, addr.id, false, vloc_ip, created) else {
        return 0, IrohEndpointError.DialFailed;
    }
    let cid, err = dial_ep_quic_target(
        ep, addr.id, vloc_ip[..], IROH_RELAY_VLOC_PORT, alpn, now_ns,
    );
    if err != IrohEndpointError.None || cid == 0 {
        if created { release_relay_route(ep.relay_routes, addr.id); }
        return cid, err;
    }
    mark_relay_route_conn(ep.relay_routes, addr.id, cid, false);
    return cid, err;
}

fn step_ep_udp_rx(ep: Endpoint&, now_ns: u64) {
    var rx_buf:    u8[1500] = [0; 1500];
    var peer_ip:   u8[128]  = [0; 128];
    var peer_len:  i32      = 0;
    var peer_port: u16      = 0;
    var canon_str: u8[..64] = [];

    for _ in IROH_EP_UDP_BATCH_MAX {
        let got = net::udp_recvfrom_dual(ep.sock_fd, rx_buf[..], peer_ip[..], peer_len, peer_port);
        if got == -2 {
            break;
        }
        if got <= 0 || got > rx_buf.len || peer_len <= 0 || peer_len > 128 {
            continue;
        }
        let canon_addr, ok_ip = net::canonicalize_udp_peer_ip(peer_ip[..peer_len]);
        if !ok_ip { continue; }
        canon_str.clear();
        if core::format_ip_addr(canon_addr, canon_str) {
            if quic::quic_endpoint_feed_datagram(
                ep.quic, rx_buf[..got], canon_str[..], peer_port, now_ns,
            ) {
                record_ep_udp_rx_mark(ep, canon_str[..], peer_port, now_ns);
            }
        }
    }
}

fn feed_relay_payload_segments(
    ep:       Endpoint&,
    seg_src:  const u8[:],
    seg_size: u16,
    vloc_ip:  const u8[:],
    now_ns:   u64,
) -> bool {
    let plen = seg_src.len;
    guard plen > 0 else { return false; }
    let stride: i64 = seg_size;
    if stride == 0 || plen <= stride {
        return quic::quic_endpoint_feed_datagram(
            ep.quic, seg_src, vloc_ip, IROH_RELAY_VLOC_PORT, now_ns,
        );
    }
    var any_ok = false;
    var pos: i64 = 0;
    for _ in plen {
        if pos >= plen { break; }
        let rem = plen - pos;
        let step_len = if rem < stride { rem } else { stride };
        let chunk_end = pos + step_len;
        guard pos >= 0 && pos <= chunk_end && chunk_end <= plen else { break; }
        if quic::quic_endpoint_feed_datagram(
            ep.quic, seg_src[pos..chunk_end], vloc_ip, IROH_RELAY_VLOC_PORT, now_ns,
        ) {
            any_ok = true;
        }
        pos = chunk_end;
    }
    return any_ok;
}

fn feed_ep_relay_datagram(
    ep: Endpoint&, ev: const ir::RelayToClientMsg&, rx_buf: const u8[:], vloc_ip: u8[..64]&, now_ns: u64,
) {
    if ev.kind == ir::RelayToClientKind.EndpointGone {
        release_relay_route(ep.relay_routes, ev.remote_id);
        return;
    }
    guard ev.kind == ir::RelayToClientKind.Datagrams else { return; }
    let off = ev.payload_off;
    let plen = ev.payload_len;
    guard off >= 0 && plen > 0 && off <= rx_buf.len else { return; }
    let tail = rx_buf[off..];
    guard plen <= tail.len else { return; }
    var created = false;
    guard alloc_relay_route_slot(ep.relay_routes, ev.remote_id, true, vloc_ip, created) else {
        return;
    }
    if !feed_relay_payload_segments(ep, tail[..plen], ev.segment_size, vloc_ip[..], now_ns) {
        if created { release_relay_route(ep.relay_routes, ev.remote_id); }
    }
}

fn step_ep_relay_rx_once(
    ep: Endpoint&, now_ns: u64, ev: ir::RelayToClientMsg&, rx_buf: u8[>..]&, vloc_ip: u8[..64]&,
) -> bool {
    guard relay_rx_ready(ep) else { return false; }
    let rc = ir::relay_client_recv(ep.relay_client, 5, ev, rx_buf);
    if rc == -2 { return false; }
    if rc <= 0 { ep.relay_connected = false; return false; }
    feed_ep_relay_datagram(ep, ev, rx_buf[..], vloc_ip, now_ns);
    return true;
}

fn step_ep_relay_rx(ep: Endpoint&, now_ns: u64) {
    guard ep.relay_connected else { return; }
    var ev = ir::RelayToClientMsg { .. };
    var rx_buf:  u8[>..]  = [];
    var vloc_ip: u8[..64] = [];
    for _ in 16 {
        if !step_ep_relay_rx_once(ep, now_ns, ev, rx_buf, vloc_ip) { break; }
    }
}

fn send_ep_outbound_dgram(ep: Endpoint&, dst_ip: const u8[:], dst_port: u16, pkt: const u8[:]) -> i32 {
    var peer_id = iroh_base::EndpointId { .. };
    if resolve_relay_route_peer(ep.relay_routes, dst_ip, dst_port, peer_id) {
        guard ep.relay_connected else { return -1; }
        return if ir::relay_client_send_datagram(ep.relay_client, peer_id, pkt) { pkt.len as i32 } else { -1 };
    }
    guard ep.sock_fd > 0 else { return -1; }
    return net::udp_sendto_dual(ep.sock_fd, pkt, dst_ip, dst_port);
}

fn flush_ep_pending_tx(ep: Endpoint&) -> bool {
    guard ep.has_pending_tx else { return true; }
    let sent = send_ep_outbound_dgram(ep, ep.pending_tx_ip[..], ep.pending_tx_port, ep.pending_tx_pkt[..]);
    if sent == -2 { return false; }
    if sent < 0 { ep.tx_errors = core::add_sat_u64(ep.tx_errors, 1); }
    ep.has_pending_tx = false;
    ep.pending_tx_pkt.clear();
    return true;
}

fn dispatch_ep_tx_pkt(
    ep: Endpoint&, pkt: const u8[:], dst_ip: const u8[:], dst_port: u16, tx_errs: i64&,
) -> bool {
    let sent = send_ep_outbound_dgram(ep, dst_ip, dst_port, pkt);
    if sent == -2 {
        if ep.pending_tx_pkt.try_set(pkt) && ep.pending_tx_ip.try_set(dst_ip) {
            ep.pending_tx_port = dst_port;
            ep.has_pending_tx = true;
        }
        return false;
    }
    if sent < 0 { tx_errs += 1; }
    return true;
}

fn step_ep_udp_tx(ep: Endpoint&, now_ns: u64) {
    guard flush_ep_pending_tx(ep) else { return; }
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;
    var tx_errs:  i64        = 0;
    defer if tx_errs > 0 { ep.tx_errors = core::add_sat_u64(ep.tx_errors, tx_errs as u64); };

    for _ in IROH_EP_UDP_BATCH_MAX {
        if !quic::quic_endpoint_poll_transmit(ep.quic, now_ns, pkt, dst_ip, dst_port) { break; }
        if !dispatch_ep_tx_pkt(ep, pkt[..], dst_ip[..], dst_port, tx_errs) { return; }
    }
}

// Returns the earliest monotonic timeout deadline in nanoseconds, or 0 if idle.
fn endpoint_next_timeout_ns(ep: const Endpoint&) -> u64 {
    guard ep.quic.generation != 0 else { return 0; }
    return quic::quic_endpoint_next_timeout_ns(ep.quic);
}

fn step_ep_all_rx(ep: Endpoint&, now_ns: u64) {
    if ep.sock_fd > 0 {
        step_ep_udp_rx(ep, now_ns);
    }
    step_ep_relay_rx(ep, now_ns);
}

// Pumps inbound UDP + relay datagrams, QUIC timeouts, and outbound TX at `now_ns`.
fn endpoint_step(ep: Endpoint&, now_ns: u64) {
    guard ep.quic.generation != 0 else { return; }
    step_ep_all_rx(ep, now_ns);
    let dl = quic::quic_endpoint_next_timeout_ns(ep.quic);
    if dl > 0 && now_ns >= dl {
        quic::quic_endpoint_on_timeout(ep.quic, now_ns);
    }
    if ep.sock_fd > 0 || ep.relay_connected {
        step_ep_udp_tx(ep, now_ns);
    }
}

// Injects an inbound datagram into `ep` (primarily for sans-IO harnesses).
fn endpoint_feed_datagram(
    ep:        Endpoint&,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_feed_datagram(ep.quic, pkt, peer_ip, peer_port, now_ns);
}

// Polls one outbound datagram generated by `ep` (primarily for sans-IO harnesses).
fn endpoint_poll_transmit(
    ep:            Endpoint&,
    now_ns:        u64,
    out_pkt:       u8[..1500]&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_poll_transmit(ep.quic, now_ns, out_pkt, out_peer_ip, out_peer_port);
}

fn translate_ep_handshake_event(
    ep:     Endpoint&,
    qev:    const quic::QuicEndpointEvent&,
    out_ev: IrohEndpointEvent&,
) {
    let spki = quic::quic_endpoint_peer_spki(ep.quic, qev.conn_id);
    let remote_id, ok_id = iroh_base::endpoint_id_from_spki(spki);
    if !ok_id {
        quic::quic_endpoint_close_conn(
            ep.quic, qev.conn_id, IROH_EP_CRYPTO_ERR_BAD_CERT, "invalid peer rpk",
        );
        out_ev = IrohEndpointEvent {
            kind:       IrohEndpointEventKind.AuthRejected,
            conn_id:    qev.conn_id,
            error_code: IROH_EP_CRYPTO_ERR_BAD_CERT,
            ..
        };
        return;
    }
    let kind = if qev.is_client {
        IrohEndpointEventKind.Connected
    } else {
        IrohEndpointEventKind.IncomingReady
    };
    mark_relay_route_conn(ep.relay_routes, remote_id, qev.conn_id, true);
    out_ev = IrohEndpointEvent {
        kind:      kind,
        conn_id:   qev.conn_id,
        remote_id: remote_id,
        alpn:      quic::quic_endpoint_negotiated_alpn(ep.quic, qev.conn_id),
        ..
    };
}

fn translate_ep_addr_event(
    kind:   IrohEndpointEventKind,
    qev:    const quic::QuicEndpointEvent&,
    out_ev: IrohEndpointEvent&,
) {
    out_ev = IrohEndpointEvent {
        kind:      kind,
        conn_id:   qev.conn_id,
        peer_port: qev.peer_port,
        stream_id: qev.stream_id,
        ..
    };
    let _ = out_ev.peer_ip.try_set(qev.peer_ip[..]);
}

fn translate_ep_mp_event(
    kind:   IrohEndpointEventKind,
    qev:    const quic::QuicEndpointEvent&,
    out_ev: IrohEndpointEvent&,
) {
    out_ev = IrohEndpointEvent {
        kind:                  kind,
        conn_id:               qev.conn_id,
        path_id:               qev.path_id,
        path_status_available: qev.path_status == quic::QuicPathStatus.Available,
        peer_port:             qev.peer_port,
        error_code:            qev.error_code,
        ..
    };
    if qev.peer_ip.len > 0 {
        let _ = out_ev.peer_ip.try_set(qev.peer_ip[..]);
    }
}

fn map_ep_mp_quic_event(
    qev:    const quic::QuicEndpointEvent&,
    out_ev: IrohEndpointEvent&,
) -> bool {
    match qev.kind {
        DatagramReceived => {
            out_ev = IrohEndpointEvent {
                kind:    IrohEndpointEventKind.DatagramReceived,
                conn_id: qev.conn_id,
                path_id: qev.path_id,
                ..
            };
            guard out_ev.data.try_set(qev.data[..]) else {
                out_ev = IrohEndpointEvent { .. };
                return false;
            }
            return true;
        },
        PathOpened => {
            translate_ep_mp_event(IrohEndpointEventKind.PathOpened, qev, out_ev);
            return true;
        },
        PathStatusChanged => {
            translate_ep_mp_event(IrohEndpointEventKind.PathStatusChanged, qev, out_ev);
            return true;
        },
        PathAbandoned => {
            translate_ep_mp_event(IrohEndpointEventKind.PathAbandoned, qev, out_ev);
            return true;
        },
        _ => { return false; },
    }
}

fn map_ep_quic_event(
    ep:     Endpoint&,
    qev:    const quic::QuicEndpointEvent&,
    out_ev: IrohEndpointEvent&,
) -> bool {
    match qev.kind {
        HandshakeComplete => {
            translate_ep_handshake_event(ep, qev, out_ev);
            return true;
        },
        StreamReadable => {
            out_ev = IrohEndpointEvent {
                kind:      IrohEndpointEventKind.StreamReadable,
                conn_id:   qev.conn_id,
                stream_id: qev.stream_id,
                ..
            };
            return true;
        },
        StreamReset => {
            out_ev = IrohEndpointEvent {
                kind:       IrohEndpointEventKind.StreamReset,
                conn_id:    qev.conn_id,
                stream_id:  qev.stream_id,
                error_code: qev.error_code,
                ..
            };
            return true;
        },
        ConnectionClosed => {
            release_relay_route_by_conn(ep.relay_routes, qev.conn_id);
            let kind = if is_tls_auth_alert(qev.has_tls_alert, qev.tls_alert) {
                IrohEndpointEventKind.AuthRejected
            } else {
                IrohEndpointEventKind.ConnectionClosed
            };
            out_ev = IrohEndpointEvent {
                kind:       kind,
                conn_id:    qev.conn_id,
                error_code: qev.error_code,
                ..
            };
            return true;
        },
        ObservedAddress => {
            translate_ep_addr_event(IrohEndpointEventKind.ObservedAddress, qev, out_ev);
            return true;
        },
        NatAddAddress => {
            translate_ep_addr_event(IrohEndpointEventKind.NatAddAddress, qev, out_ev);
            return true;
        },
        NatReachOut => {
            translate_ep_addr_event(IrohEndpointEventKind.NatReachOut, qev, out_ev);
            return true;
        },
        NatRemoveAddress => {
            translate_ep_addr_event(IrohEndpointEventKind.NatRemoveAddress, qev, out_ev);
            return true;
        },
        PathMigrated => {
            translate_ep_addr_event(IrohEndpointEventKind.PathMigrated, qev, out_ev);
            return true;
        },
        NeedCredentials => { return false; },
        None => { return false; },
        _ => { return map_ep_mp_quic_event(qev, out_ev); },
    }
}

// Dequeues the next endpoint event, mapping RPK identities and TLS auth failures.
fn endpoint_poll_event(ep: Endpoint&, out_ev: IrohEndpointEvent&) -> bool {
    out_ev = IrohEndpointEvent { .. };
    guard ep.quic.generation != 0 else { return false; }
    var qev = quic::QuicEndpointEvent { .. };
    while quic::quic_endpoint_poll_event(ep.quic, qev) {
        if map_ep_quic_event(ep, qev, out_ev) {
            return true;
        }
    }
    return false;
}

// Opens a local bidirectional stream on `conn_id`.
fn endpoint_open_bidi_stream(ep: Endpoint&, conn_id: u64) -> u64, bool {
    guard ep.quic.generation != 0 else { return 0, false; }
    return quic::quic_endpoint_open_bidi_stream(ep.quic, conn_id);
}

// Opens a local unidirectional stream on `conn_id`.
fn endpoint_open_uni_stream(ep: Endpoint&, conn_id: u64) -> u64, bool {
    guard ep.quic.generation != 0 else { return 0, false; }
    return quic::quic_endpoint_open_uni_stream(ep.quic, conn_id);
}

// Reads ordered inbound stream bytes from `(conn_id, stream_id)` into `out`.
fn endpoint_stream_read(
    ep:        Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[>..]&,
    out_fin:   bool&,
) -> i64 {
    guard ep.quic.generation != 0 else { return -1; }
    return quic::quic_endpoint_stream_read(ep.quic, conn_id, stream_id, out, out_fin);
}

// Enqueues outbound stream bytes onto `(conn_id, stream_id)` with optional `fin`.
fn endpoint_stream_write(
    ep:        Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool {
    guard ep.quic.generation != 0 && (data.len > 0 || fin) else { return 0, false; }
    return quic::quic_endpoint_stream_write(ep.quic, conn_id, stream_id, data, fin);
}

// Sends a per-stream `RESET_STREAM` frame (`error_code`) on `(conn_id, stream_id)`.
fn endpoint_stream_reset(
    ep:         Endpoint&,
    conn_id:    u64,
    stream_id:  u64,
    error_code: u64,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 else { return false; }
    return quic::quic_endpoint_stream_reset(ep.quic, conn_id, stream_id, error_code);
}

// Sends a per-stream `STOP_SENDING` frame (`error_code`) on `(conn_id, stream_id)`.
fn endpoint_stream_stop_sending(
    ep:         Endpoint&,
    conn_id:    u64,
    stream_id:  u64,
    error_code: u64,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 else { return false; }
    return quic::quic_endpoint_stream_stop_sending(ep.quic, conn_id, stream_id, error_code);
}

// Initiates graceful connection close on `conn_id`.
fn endpoint_close_conn(
    ep:         Endpoint&,
    conn_id:    u64,
    error_code: u64         = 0,
    reason:     const u8[:] = "",
) {
    guard ep.quic.generation != 0 else { return; }
    quic::quic_endpoint_close_conn(ep.quic, conn_id, error_code, reason);
}

// Queues an RFC 9221 `DATAGRAM` frame on `conn_id` (optionally pinned to `path_id >= 0`).
fn endpoint_send_datagram(
    ep:      Endpoint&,
    conn_id: u64,
    payload: const u8[:],
    path_id: i64 = -1,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 && path_id >= -1
        && payload.len <= IROH_EP_DGRAM_MAX_PAYLOAD else {
        return false;
    }
    return quic::quic_endpoint_send_datagram(ep.quic, conn_id, payload, path_id);
}
