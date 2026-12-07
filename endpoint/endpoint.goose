// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer-1 direct P2P QUIC Endpoint authenticating peers with RFC 7250 Ed25519 RPK.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";

namespace core = wing_core;
namespace net = wing_net;
namespace quic = wing_quic;
namespace tls = wing_tls;

// ---- Constants & Error/Event Types -----------------------------------------

const IROH_EP_UDP_BATCH_MAX:       i64 = 64;     // Bounded UDP packets drained per step
const IROH_EP_MAX_CONNS_CAP:       i32 = 1024;   // Endpoint active connection limit ceiling
const IROH_EP_CRYPTO_ERR_BAD_CERT: u64 = 0x012A; // RFC 9000 §20.1 + TLS bad_certificate (42)

// Configuration for binding an `iroh_endpoint` node.
struct EndpointConfig {
    secret_key:      iroh_base::SecretKey = iroh_base::SecretKey { .. },
    has_secret_key:  bool                 = false,
    alpn_wire:       u8[..255]            = [],
    bind_ip:         u8[..64]             = "::",
    bind_port:       u16                  = 0,
    bind_udp:        bool                 = true,
    max_conns:       i32                  = 64,
    idle_timeout_ms: u64                  = 30000,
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
}

// Event payload dequeued from an `Endpoint` via `endpoint_poll_event`.
struct IrohEndpointEvent {
    kind:       IrohEndpointEventKind = IrohEndpointEventKind.None,
    conn_id:    u64                   = 0,
    remote_id:  iroh_base::EndpointId = iroh_base::EndpointId { .. },
    alpn:       u8[..255]             = [],
    stream_id:  u64                   = 0,
    error_code: u64                   = 0,
}

// Direct P2P QUIC endpoint backed by RFC 7250 Ed25519 Raw Public Keys and dual-stack UDP.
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
}

// ---- Configuration & Lifecycle Helpers -------------------------------------

fn is_valid_alpn_wire(alpn_wire: const u8[:]) -> bool {
    guard alpn_wire.len <= 255 else { return false; }
    var cursor: i64 = 0;
    while cursor < alpn_wire.len {
        let llen = alpn_wire[cursor] as i64;
        let start = core::add_sat_i64(cursor, 1);
        let end = core::add_sat_i64(start, llen);
        guard llen > 0 && llen <= 254 && end <= alpn_wire.len else { return false; }
        guard !core::contains_byte(alpn_wire[start..end], ',') else { return false; }
        cursor = end;
    }
    return cursor == alpn_wire.len;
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
    out_port = cfg.bind_port;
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

// Binds a local P2P QUIC endpoint configured for mutual Ed25519 RPK authentication.
fn endpoint_bind(cfg: const EndpointConfig&) -> Endpoint, IrohEndpointError {
    guard cfg.max_conns > 0 && cfg.max_conns <= IROH_EP_MAX_CONNS_CAP
        && is_valid_alpn_wire(cfg.alpn_wire[..]) && cfg.bind_ip.len > 0 else {
        return Endpoint { .. }, IrohEndpointError.InvalidConfig;
    }
    let parsed_bind, ok_ip = core::parse_ip_addr(cfg.bind_ip[..]);
    guard ok_ip else { return Endpoint { .. }, IrohEndpointError.InvalidConfig; }

    var sk = iroh_base::SecretKey { .. };
    var committed = false;
    defer if !committed { iroh_base::zeroize_secret_key(sk); };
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
        accept_incoming: cfg.alpn_wire.len > 0,
        max_conns:       cfg.max_conns,
        idle_timeout_ms: cfg.idle_timeout_ms,
        default_creds:   creds,
        ..
    };
    guard qcfg.alpn_wire.try_set(cfg.alpn_wire[..]) else {
        return Endpoint { .. }, IrohEndpointError.InvalidConfig;
    }
    var qep, ok_qep = quic::quic_endpoint_open(qcfg);
    defer core::secure_zeroize_32(qcfg.default_creds.priv_seed);
    guard ok_qep else { return Endpoint { .. }, IrohEndpointError.EndpointInitFailed; }

    var sock_fd:     i64 = -1;
    var actual_port: u16 = cfg.bind_port;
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
    guard ep.alpn_wire.try_set(cfg.alpn_wire[..]) else {
        iroh_base::zeroize_secret_key(ep.secret_key);
        if sock_fd > 0 { net::tcp_close(sock_fd); }
        quic::quic_endpoint_close(ep.quic);
        return Endpoint { .. }, IrohEndpointError.EndpointInitFailed;
    }
    committed = true;
    return ep, IrohEndpointError.None;
}

// Closes `ep`, zeroizing key material and releasing OS UDP + QUIC endpoint handles.
fn endpoint_close(ep: Endpoint&) {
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
    ep.has_pending_tx = false;
    ep.local_port = 0;
}

// Returns the local endpoint identity paired with its bound direct UDP socket address.
fn endpoint_addr(ep: const Endpoint&) -> iroh_base::EndpointAddr {
    var out = iroh_base::EndpointAddr { id: ep.local_id, .. };
    if ep.local_port > 0 && !is_unspecified_ip(ep.bind_addr) {
        let _ = out.ip_addrs.try_push(iroh_base::IpPortAddr {
            ip:   ep.bind_addr,
            port: ep.local_port,
        });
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

// Initiates a direct QUIC dial to `addr` authenticated strictly by its Ed25519 `EndpointId`.
fn endpoint_dial(
    ep:     Endpoint&,
    addr:   const iroh_base::EndpointAddr&,
    alpn:   const u8[:],
    now_ns: u64,
) -> u64, IrohEndpointError {
    guard ep.quic.generation != 0 else { return 0, IrohEndpointError.InvalidConfig; }
    guard alpn.len > 0 && alpn.len <= 254 else { return 0, IrohEndpointError.EmptyAlpn; }
    let direct, has_ip = find_first_direct_ip(ep, addr);
    guard has_ip else { return 0, IrohEndpointError.NoDirectIpAddress; }

    let _, ok_pid = iroh_base::parse_endpoint_id_bytes(addr.id.bytes[..]);
    guard ok_pid else { return 0, IrohEndpointError.InvalidPeerIdentity; }

    var peer_ip: u8[..64] = [];
    guard core::format_ip_addr(direct.ip, peer_ip) else {
        return 0, IrohEndpointError.NoDirectIpAddress;
    }
    var alpn_wire: u8[..255] = [];
    guard append_alpn_label(alpn_wire, alpn) else {
        return 0, IrohEndpointError.InvalidConfig;
    }

    var expected_spki: u8[44] = [0; 44];
    iroh_base::endpoint_id_to_spki(addr.id, expected_spki);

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
        ep.quic, peer_ip[..], direct.port, alpn_wire[..], tls_cfg, now_ns,
    );
    guard ok_dial && conn_id > 0 else { return 0, IrohEndpointError.DialFailed; }
    return conn_id, IrohEndpointError.None;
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
        if got <= 0 || peer_len <= 0 || peer_len > 128 {
            continue;
        }
        let canon_addr, ok_ip = net::canonicalize_udp_peer_ip(peer_ip[..peer_len]);
        if !ok_ip { continue; }
        canon_str.clear();
        if core::format_ip_addr(canon_addr, canon_str) {
            let _ = quic::quic_endpoint_feed_datagram(
                ep.quic, rx_buf[..got], canon_str[..], peer_port, now_ns,
            );
        }
    }
}

fn flush_ep_pending_tx(ep: Endpoint&) -> bool {
    guard ep.has_pending_tx else { return true; }
    let sent = net::udp_sendto_dual(
        ep.sock_fd, ep.pending_tx_pkt[..], ep.pending_tx_ip[..], ep.pending_tx_port,
    );
    if sent == -2 {
        return false;
    }
    if sent < 0 {
        ep.tx_errors = core::add_sat_u64(ep.tx_errors, 1);
    }
    ep.has_pending_tx = false;
    ep.pending_tx_pkt.clear();
    return true;
}

fn step_ep_udp_tx(ep: Endpoint&, now_ns: u64) {
    guard flush_ep_pending_tx(ep) else { return; }
    var pkt:      u8[..1500] = [];
    var dst_ip:   u8[..64]   = [];
    var dst_port: u16        = 0;

    for _ in IROH_EP_UDP_BATCH_MAX {
        if !quic::quic_endpoint_poll_transmit(ep.quic, now_ns, pkt, dst_ip, dst_port) {
            break;
        }
        let sent = net::udp_sendto_dual(ep.sock_fd, pkt[..], dst_ip[..], dst_port);
        if sent == -2 {
            if ep.pending_tx_pkt.try_set(pkt[..]) && ep.pending_tx_ip.try_set(dst_ip[..]) {
                ep.pending_tx_port = dst_port;
                ep.has_pending_tx = true;
            }
            return;
        }
        if sent < 0 {
            ep.tx_errors = core::add_sat_u64(ep.tx_errors, 1);
        }
    }
}

// Returns the earliest monotonic timeout deadline in nanoseconds, or 0 if idle.
fn endpoint_next_timeout_ns(ep: const Endpoint&) -> u64 {
    guard ep.quic.generation != 0 else { return 0; }
    return quic::quic_endpoint_next_timeout_ns(ep.quic);
}

// Pumps inbound UDP datagrams, QUIC timeouts, and outbound UDP datagrams at `now_ns`.
fn endpoint_step(ep: Endpoint&, now_ns: u64) {
    guard ep.quic.generation != 0 else { return; }
    if ep.sock_fd > 0 {
        step_ep_udp_rx(ep, now_ns);
    }
    let dl = quic::quic_endpoint_next_timeout_ns(ep.quic);
    if dl > 0 && now_ns >= dl {
        quic::quic_endpoint_on_timeout(ep.quic, now_ns);
    }
    if ep.sock_fd > 0 {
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
    out_ev = IrohEndpointEvent {
        kind:      kind,
        conn_id:   qev.conn_id,
        remote_id: remote_id,
        alpn:      quic::quic_endpoint_negotiated_alpn(ep.quic, qev.conn_id),
        ..
    };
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
        NeedCredentials => { return false; },
        None => { return false; },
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
