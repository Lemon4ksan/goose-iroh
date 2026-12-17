// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QUIC Multipath (draft-ietf-quic-multipath-21) path coordination across direct UDP
// and virtual relay locators, plus bounded app-framed RFC 9221 DATAGRAM channels.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import .relay_route;
import .endpoint;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

namespace core = wing_core;
namespace ib = iroh_base;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

// ---- Constants & Types -----------------------------------------------------

const IROH_MP_MAX_CONNS:         i64 = 32;   // Bounded tracked multipath connections
const IROH_MP_MAX_PATHS_CONN:    i64 = 6;    // Matches wing_quic QUIC_MP_MAX_TRACKED_PATHS
const IROH_MP_DGRAM_WIRE_CAP:    i64 = 1200; // Conservative 1-RTT MTU datagram ceiling
const IROH_MP_CHAN_HEADER_LEN:   i64 = 3;    // App framing: channel_tag(u8) + len(u16 BE)
const IROH_MP_CHAN_MAX_PAYLOAD:  i64 = 1197; // IROH_MP_DGRAM_WIRE_CAP - IROH_MP_CHAN_HEADER_LEN
const IROH_DGRAM_CHAN_CONTROL:   u8  = 0x01; // Control plane signaling datagrams
const IROH_DGRAM_CHAN_TELEMETRY: u8  = 0x02; // Low-latency AI telemetry datagrams
const IROH_DGRAM_CHAN_CURSOR:    u8  = 0x03; // Unreliable UI/cursor state updates

// Underlying transport backing a QUIC Multipath `path_id`.
enum MultipathTransport {
    Unknown,
    DirectUdp,
    Relay,
}

// Tracked per-path scheduling and validation metadata inside a connection.
struct MultipathPathEntry {
    active:           bool               = false,
    path_id:          u64                = 0,
    transport:        MultipathTransport = MultipathTransport.Unknown,
    validated:        bool               = false,
    abandoned:        bool               = false,
    local_available:  bool               = true,
    remote_available: bool               = true,
    peer_ip:          u8[..64]           = [],
    peer_port:        u16                = 0,
    abandon_error:    u64                = 0,
}

// Tracked multipath paths for one active QUIC connection.
struct MultipathConnState {
    active:        bool                    = false,
    conn_id:       u64                     = 0,
    peer_id:       ib::EndpointId          = ib::EndpointId { .. },
    local_max_pid: u64                     = 0,
    paths:         MultipathPathEntry[..6] = [],
}

// Coordinator tracking parallel DirectUdp + Relay QUIC Multipath paths per connection.
struct MultipathEndpointCoord {
    conns: MultipathConnState[..32] = [],
}

// Decoded application-framed RFC 9221 datagram (`[channel_tag:u8][len:u16be][payload]`).
struct AppDatagram {
    channel_tag: u8         = 0,
    payload:     u8[..1200] = [],
}

// ---- App-Framed RFC 9221 Datagram Codec & Checked Send ---------------------

// Encodes `[channel_tag:u8][len:u16be][payload]` into `out`, capping at 1200 bytes.
fn encode_app_datagram(channel_tag: u8, payload: const u8[:], out: u8[..1200]&) -> bool {
    out.clear();
    guard channel_tag != 0 && payload.len <= IROH_MP_CHAN_MAX_PAYLOAD else { return false; }
    var hdr: u8[3] = [channel_tag, 0, 0];
    core::write_be_u16_at(hdr[..], 1, payload.len as u16);
    var committed = false;
    defer if !committed { out.clear(); };
    guard out.try_append(hdr[..]) && out.try_append(payload) else { return false; }
    committed = true;
    return true;
}

// Decodes one length-prefixed app datagram `[channel_tag:u8][len:u16be][payload]` at `idx`.
// Example: `let dg, ok = decode_app_datagram_cursor(wire[..], idx);`
fn decode_app_datagram_cursor(raw: const u8[:], idx: i64&) -> AppDatagram, bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    guard saved_idx >= 0 && saved_idx <= raw.len else { return AppDatagram { .. }, false; }
    let rest = raw[saved_idx..];
    var cur = core::cursor_from(rest);
    let tag, ok_t = core::read_u8(cur);
    let plen, ok_l = core::read_u16(cur);
    guard ok_t && ok_l && tag != 0 && plen <= IROH_MP_CHAN_MAX_PAYLOAD else {
        return AppDatagram { .. }, false;
    }
    let payload, ok_p = core::read_bytes(cur, plen);
    guard ok_p else { return AppDatagram { .. }, false; }
    var dg = AppDatagram { channel_tag: tag, .. };
    guard dg.payload.try_set(payload) else { return AppDatagram { .. }, false; }
    idx = saved_idx + (rest.len - core::cursor_len(cur));
    committed = true;
    return dg, true;
}

// Decodes a complete single app datagram frame, rejecting trailing bytes.
// Example: `let dg, ok = unpack_app_datagram(ev.data[..]);`
fn unpack_app_datagram(raw: const u8[:]) -> AppDatagram, bool {
    var idx: i64 = 0;
    let dg, ok = decode_app_datagram_cursor(raw, idx);
    guard ok && idx == raw.len else { return AppDatagram { .. }, false; }
    return dg, true;
}
// Sends a validated RFC 9221 `DATAGRAM` frame bounded by `IROH_MP_DGRAM_WIRE_CAP`.
fn endpoint_send_datagram_checked(
    ep:      Endpoint&,
    conn_id: u64,
    payload: const u8[:],
    path_id: i64 = -1,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 && path_id >= -1
        && payload.len <= IROH_MP_DGRAM_WIRE_CAP else {
        return false;
    }
    if path_id >= 0 {
        var info = quic::QuicPathInfo { .. };
        let has_info = quic::quic_endpoint_get_path_info(ep.quic, conn_id, path_id as u64, info);
        if path_id > 0 {
            guard has_info && info.active && info.validated && !info.abandoned else {
                return false;
            }
        } else if has_info {
            guard info.active && !info.abandoned else { return false; }
        }
    }
    return quic::quic_endpoint_send_datagram(ep.quic, conn_id, payload, path_id);
}

// Frames `(channel_tag, payload)` and sends it as an RFC 9221 `DATAGRAM` on `conn_id`.
fn mp_send_app_datagram(
    ep:          Endpoint&,
    conn_id:     u64,
    channel_tag: u8,
    payload:     const u8[:],
    path_id:     i64 = -1,
) -> bool {
    var wire: u8[..1200] = [];
    guard encode_app_datagram(channel_tag, payload, wire) else { return false; }
    return endpoint_send_datagram_checked(ep, conn_id, wire[..], path_id);
}

// Extracts and validates an app-framed datagram from a `DatagramReceived` endpoint event.
fn mp_recv_app_datagram(ev: const IrohEndpointEvent&, out_dg: AppDatagram&) -> bool {
    out_dg = AppDatagram { .. };
    guard ev.kind == IrohEndpointEventKind.DatagramReceived else { return false; }
    let dg, ok = unpack_app_datagram(ev.data[..]);
    guard ok else { return false; }
    out_dg = dg;
    return true;
}

// ---- Multipath Endpoint Coordinator ----------------------------------------

// Classifies a peer `(ip, port)` into DirectUdp, Relay virtual locator, or Unknown.
fn classify_path_transport(peer_ip: const u8[:], peer_port: u16) -> MultipathTransport {
    if peer_ip.len == 0 && peer_port == 0 {
        return MultipathTransport.Unknown;
    }
    if peer_port == IROH_RELAY_VLOC_PORT && core::starts_with(peer_ip, "fd7a:115c:a1e0::") {
        return MultipathTransport.Relay;
    }
    return MultipathTransport.DirectUdp;
}

fn find_mp_conn_idx(coord: const MultipathEndpointCoord&, conn_id: u64) -> i64 {
    for i in coord.conns.len {
        let c .= coord.conns[i];
        if c.active && c.conn_id == conn_id { return i; }
    }
    return -1;
}

fn ensure_mp_conn_idx(coord: MultipathEndpointCoord&, conn_id: u64) -> i64 {
    let existing = find_mp_conn_idx(coord, conn_id);
    if existing >= 0 { return existing; }
    let fresh = MultipathConnState { active: true, conn_id: conn_id, .. };
    for &c, i in coord.conns {
        if !c.active {
            c = fresh;
            return i;
        }
    }
    guard coord.conns.len < IROH_MP_MAX_CONNS else { return -1; }
    let idx = coord.conns.len;
    return if coord.conns.try_push(fresh) { idx } else { -1 };
}

fn find_mp_path_idx(conn: const MultipathConnState&, path_id: u64) -> i64 {
    for i in conn.paths.len {
        let p .= conn.paths[i];
        if p.active && p.path_id == path_id { return i; }
    }
    return -1;
}

fn upsert_mp_path_entry(conn: MultipathConnState&, entry: const MultipathPathEntry&) -> bool {
    let idx = find_mp_path_idx(conn, entry.path_id);
    if idx >= 0 && idx < conn.paths.len {
        conn.paths[idx] = entry;
        return true;
    }
    for &p in conn.paths {
        if !p.active || p.abandoned {
            p = entry;
            return true;
        }
    }
    guard conn.paths.len < IROH_MP_MAX_PATHS_CONN else { return false; }
    return conn.paths.try_push(entry);
}
// Registers connection `conn_id` and its initial path `0` in `coord`.
fn mp_coord_register_conn(
    coord:     MultipathEndpointCoord&,
    conn_id:   u64,
    peer_id:   const ib::EndpointId&,
    transport: MultipathTransport,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    guard conn_id > 0 && peer_ip.len <= 64 else { return false; }
    let c_idx = ensure_mp_conn_idx(coord, conn_id);
    guard c_idx >= 0 && c_idx < coord.conns.len else { return false; }
    let conn .= coord.conns[c_idx];
    conn.peer_id = peer_id;
    let resolved = if transport == MultipathTransport.Unknown {
        classify_path_transport(peer_ip, peer_port)
    } else {
        transport
    };
    var p0 = MultipathPathEntry {
        active:           true,
        path_id:          0,
        transport:        resolved,
        validated:        true,
        local_available:  true,
        remote_available: true,
        peer_port:        peer_port,
        ..
    };
    if peer_ip.len > 0 {
        guard p0.peer_ip.try_set(peer_ip) else { return false; }
    }
    return upsert_mp_path_entry(conn, p0);
}

fn open_and_track_mp_path(
    coord:     MultipathEndpointCoord&,
    ep:        Endpoint&,
    conn_id:   u64,
    transport: MultipathTransport,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> u64, bool {
    let existed = find_mp_conn_idx(coord, conn_id) >= 0;
    let pid, ok_open = quic::quic_endpoint_open_path(ep.quic, conn_id, peer_ip, peer_port);
    guard ok_open else { return 0, false; }
    let c_idx = ensure_mp_conn_idx(coord, conn_id);
    var entry = MultipathPathEntry {
        active:          true, path_id: pid, transport: transport,
        local_available: true, remote_available: true, peer_port: peer_port, ..
    };
    if c_idx >= 0 && c_idx < coord.conns.len && entry.peer_ip.try_set(peer_ip) {
        if upsert_mp_path_entry(coord.conns[c_idx], entry) { return pid, true; }
    }
    if !existed && c_idx >= 0 && c_idx < coord.conns.len {
        coord.conns[c_idx] = MultipathConnState { .. };
    }
    let _ = quic::quic_endpoint_abandon_path(
        ep.quic, conn_id, pid, rfc::QUIC_MP_ERR_RESOURCE_LIMIT_REACHED,
    );
    return 0, false;
}

// Opens a non-blocking parallel direct UDP path alongside active paths on `conn_id`.
fn mp_coord_open_direct_path(
    coord:     MultipathEndpointCoord&,
    ep:        Endpoint&,
    conn_id:   u64,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> u64, bool {
    guard ep.quic.generation != 0 && ep.sock_fd > 0 && conn_id > 0
        && peer_ip.len > 0 && peer_ip.len <= 64 && peer_port > 0 else {
        return 0, false;
    }
    guard classify_path_transport(peer_ip, peer_port) == MultipathTransport.DirectUdp else {
        return 0, false;
    }
    let parsed_ip, ok_ip = core::parse_ip_addr(peer_ip);
    guard ok_ip && is_compatible_target_ip(ep, parsed_ip) else { return 0, false; }
    return open_and_track_mp_path(
        coord, ep, conn_id, MultipathTransport.DirectUdp, peer_ip, peer_port,
    );
}

// Opens a non-blocking parallel relay path toward `peer_id` on `conn_id`.
fn mp_coord_open_relay_path(
    coord:   MultipathEndpointCoord&,
    ep:      Endpoint&,
    conn_id: u64,
    peer_id: const ib::EndpointId&,
) -> u64, bool {
    guard ep.quic.generation != 0 && ep.relay_connected && conn_id > 0 else { return 0, false; }
    let _, ok_pid = ib::parse_endpoint_id_bytes(peer_id.bytes[..]);
    guard ok_pid else { return 0, false; }
    let peer_spki = quic::quic_endpoint_peer_spki(ep.quic, conn_id);
    let conn_peer_id, ok_conn_id = ib::endpoint_id_from_spki(peer_spki);
    guard ok_conn_id && core::ct_eq_bytes(conn_peer_id.bytes[..], peer_id.bytes[..]) else {
        return 0, false;
    }
    var vloc_ip: u8[..64] = [];
    var created = false;
    guard alloc_relay_route_slot(ep.relay_routes, peer_id, false, vloc_ip, created) else {
        return 0, false;
    }
    let pid, ok_open = open_and_track_mp_path(
        coord, ep, conn_id, MultipathTransport.Relay, vloc_ip[..], IROH_RELAY_VLOC_PORT,
    );
    if !ok_open && created { release_relay_route(ep.relay_routes, peer_id); }
    return pid, ok_open;
}
// Updates scheduling status (`Available` or `Backup`) for `path_id` and records local state.
fn mp_coord_set_path_status(
    coord:     MultipathEndpointCoord&,
    ep:        Endpoint&,
    conn_id:   u64,
    path_id:   u64,
    available: bool,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 else { return false; }
    let status = if available {
        quic::QuicPathStatus.Available
    } else {
        quic::QuicPathStatus.Backup
    };
    guard quic::quic_endpoint_set_path_status(ep.quic, conn_id, path_id, status) else {
        return false;
    }
    let c_idx = find_mp_conn_idx(coord, conn_id);
    if c_idx >= 0 && c_idx < coord.conns.len {
        let conn .= coord.conns[c_idx];
        let p_idx = find_mp_path_idx(conn, path_id);
        if p_idx >= 0 && p_idx < conn.paths.len {
            conn.paths[p_idx].local_available = available;
        }
    }
    return true;
}

// Abandons `path_id` cleanly on `conn_id` and marks it retired in `coord`.
fn mp_coord_abandon_path(
    coord:      MultipathEndpointCoord&,
    ep:         Endpoint&,
    conn_id:    u64,
    path_id:    u64,
    error_code: u64 = 0,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 && error_code <= rfc::QUIC_VARINT_MAX else {
        return false;
    }
    guard quic::quic_endpoint_abandon_path(ep.quic, conn_id, path_id, error_code) else {
        return false;
    }
    let c_idx = find_mp_conn_idx(coord, conn_id);
    if c_idx >= 0 && c_idx < coord.conns.len {
        let conn .= coord.conns[c_idx];
        let p_idx = find_mp_path_idx(conn, path_id);
        if p_idx >= 0 && p_idx < conn.paths.len {
            let p .= conn.paths[p_idx];
            p.abandoned = true;
            p.local_available = false;
            p.abandon_error = error_code;
        }
    }
    return true;
}

// Raises `MAX_PATH_ID` for `conn_id` and records the new local ceiling in `coord`.
fn mp_coord_set_max_path_id(
    coord:       MultipathEndpointCoord&,
    ep:          Endpoint&,
    conn_id:     u64,
    max_path_id: u64,
) -> bool {
    guard ep.quic.generation != 0 && conn_id > 0 && max_path_id <= rfc::QUIC_MAX_PATH_ID else {
        return false;
    }
    guard quic::quic_endpoint_set_max_path_id(ep.quic, conn_id, max_path_id) else {
        return false;
    }
    let c_idx = find_mp_conn_idx(coord, conn_id);
    if c_idx >= 0 && c_idx < coord.conns.len {
        coord.conns[c_idx].local_max_pid = max_path_id;
    }
    return true;
}

// Queries live QUIC path metrics (`QuicPathInfo`) and tracked transport type for `path_id`.
fn mp_coord_query_path(
    coord:     const MultipathEndpointCoord&,
    ep:        const Endpoint&,
    conn_id:   u64,
    path_id:   u64,
    out_info:  quic::QuicPathInfo&,
    out_trans: MultipathTransport&,
) -> bool {
    out_info = quic::QuicPathInfo { .. };
    out_trans = MultipathTransport.Unknown;
    guard ep.quic.generation != 0 && conn_id > 0 else { return false; }
    guard quic::quic_endpoint_get_path_info(ep.quic, conn_id, path_id, out_info) else {
        out_info = quic::QuicPathInfo { .. };
        return false;
    }
    let c_idx = find_mp_conn_idx(coord, conn_id);
    if c_idx >= 0 && c_idx < coord.conns.len {
        let conn .= coord.conns[c_idx];
        let p_idx = find_mp_path_idx(conn, path_id);
        if p_idx >= 0 && p_idx < conn.paths.len
            && conn.paths[p_idx].transport != MultipathTransport.Unknown {
            out_trans = conn.paths[p_idx].transport;
            return true;
        }
    }
    out_trans = classify_path_transport(out_info.peer_ip[..], out_info.peer_port);
    return true;
}
fn handle_mp_path_opened_ev(
    coord: MultipathEndpointCoord&,
    ev:    const IrohEndpointEvent&,
) {
    let c_idx = ensure_mp_conn_idx(coord, ev.conn_id);
    guard c_idx >= 0 && c_idx < coord.conns.len else { return; }
    let conn .= coord.conns[c_idx];
    let p_idx = find_mp_path_idx(conn, ev.path_id);
    if p_idx >= 0 && p_idx < conn.paths.len {
        let slot .= conn.paths[p_idx];
        guard !slot.abandoned else { return; }
        slot.validated = true;
        slot.local_available = ev.path_status_available;
        if ev.peer_ip.len > 0 {
            let _ = slot.peer_ip.try_set(ev.peer_ip[..]);
            slot.peer_port = ev.peer_port;
            if slot.transport == MultipathTransport.Unknown {
                slot.transport = classify_path_transport(ev.peer_ip[..], ev.peer_port);
            }
        }
        return;
    }
    var entry = MultipathPathEntry {
        active:           true,
        path_id:          ev.path_id,
        transport:        classify_path_transport(ev.peer_ip[..], ev.peer_port),
        validated:        true,
        local_available:  ev.path_status_available,
        remote_available: true,
        peer_port:        ev.peer_port,
        ..
    };
    if ev.peer_ip.len > 0 {
        let _ = entry.peer_ip.try_set(ev.peer_ip[..]);
    }
    let _ = upsert_mp_path_entry(conn, entry);
}

fn handle_mp_path_status_ev(
    coord: MultipathEndpointCoord&,
    ev:    const IrohEndpointEvent&,
) {
    let c_idx = ensure_mp_conn_idx(coord, ev.conn_id);
    guard c_idx >= 0 && c_idx < coord.conns.len else { return; }
    let conn .= coord.conns[c_idx];
    let p_idx = find_mp_path_idx(conn, ev.path_id);
    if p_idx >= 0 && p_idx < conn.paths.len {
        conn.paths[p_idx].remote_available = ev.path_status_available;
        return;
    }
    let entry = MultipathPathEntry {
        active:           true,
        path_id:          ev.path_id,
        validated:        true,
        local_available:  true,
        remote_available: ev.path_status_available,
        ..
    };
    let _ = upsert_mp_path_entry(conn, entry);
}

fn handle_mp_path_abandoned_ev(
    coord: MultipathEndpointCoord&,
    ev:    const IrohEndpointEvent&,
) {
    let c_idx = find_mp_conn_idx(coord, ev.conn_id);
    guard c_idx >= 0 && c_idx < coord.conns.len else { return; }
    let conn .= coord.conns[c_idx];
    let p_idx = find_mp_path_idx(conn, ev.path_id);
    guard p_idx >= 0 && p_idx < conn.paths.len else { return; }
    let slot .= conn.paths[p_idx];
    slot.abandoned = true;
    slot.local_available = false;
    slot.abandon_error = ev.error_code;
}

// Updates `coord` state from an `IrohEndpointEvent`, returning `true` if handled.
fn mp_coord_on_event(
    coord: MultipathEndpointCoord&,
    ev:    const IrohEndpointEvent&,
) -> bool {
    if ev.kind == IrohEndpointEventKind.Connected ||
        ev.kind == IrohEndpointEventKind.IncomingReady {
        let c_idx = ensure_mp_conn_idx(coord, ev.conn_id);
        guard c_idx >= 0 && c_idx < coord.conns.len else { return false; }
        let conn .= coord.conns[c_idx];
        conn.peer_id = ev.remote_id;
        if find_mp_path_idx(conn, 0) < 0 {
            let p0 = MultipathPathEntry {
                active:           true,
                path_id:          0,
                validated:        true,
                local_available:  true,
                remote_available: true,
                ..
            };
            let _ = upsert_mp_path_entry(conn, p0);
        }
        return true;
    }
    if ev.kind == IrohEndpointEventKind.PathOpened {
        handle_mp_path_opened_ev(coord, ev);
        return true;
    }
    if ev.kind == IrohEndpointEventKind.PathStatusChanged {
        handle_mp_path_status_ev(coord, ev);
        return true;
    }
    if ev.kind == IrohEndpointEventKind.PathAbandoned {
        handle_mp_path_abandoned_ev(coord, ev);
        return true;
    }
    if ev.kind == IrohEndpointEventKind.ConnectionClosed ||
        ev.kind == IrohEndpointEventKind.AuthRejected {
        let c_idx = find_mp_conn_idx(coord, ev.conn_id);
        if c_idx >= 0 && c_idx < coord.conns.len {
            coord.conns[c_idx] = MultipathConnState { .. };
        }
        return true;
    }
    return false;
}
fn is_path_send_ready(
    ep:      const Endpoint&,
    conn_id: u64,
    slot:    const MultipathPathEntry&,
) -> bool {
    guard slot.active && slot.validated && !slot.abandoned && slot.local_available else {
        return false;
    }
    var info = quic::QuicPathInfo { .. };
    guard quic::quic_endpoint_get_path_info(ep.quic, conn_id, slot.path_id, info) else {
        return false;
    }
    return info.active && info.validated && !info.abandoned
        && info.local_status == quic::QuicPathStatus.Available;
}

fn select_mp_path_in_conn(
    ep: const Endpoint&, conn: const MultipathConnState&, conn_id: u64, target: MultipathTransport,
) -> u64, bool {
    var fallback_idx: i64 = -1;
    for &slot, i in conn.paths {
        if !is_path_send_ready(ep, conn_id, slot) { continue; }
        if slot.transport == target { return slot.path_id, true; }
        if fallback_idx < 0 { fallback_idx = i; }
    }
    if fallback_idx >= 0 && fallback_idx < conn.paths.len {
        let fb .= conn.paths[fallback_idx];
        return fb.path_id, true;
    }
    return 0, false;
}

// Selects the best validated, locally available `path_id` for `conn_id`.
fn mp_coord_find_best_path(
    coord: const MultipathEndpointCoord&, ep: const Endpoint&, conn_id: u64, prefer_direct: bool,
) -> u64, bool {
    guard ep.quic.generation != 0 && conn_id > 0 else { return 0, false; }
    let c_idx = find_mp_conn_idx(coord, conn_id);
    guard c_idx >= 0 && c_idx < coord.conns.len else { return 0, false; }
    let target = if prefer_direct { MultipathTransport.DirectUdp } else { MultipathTransport.Relay };
    return select_mp_path_in_conn(ep, coord.conns[c_idx], conn_id, target);
}
