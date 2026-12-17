// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Discovery-integrated Endpoint dialing (`EndpointId` -> Pkarr/DNS -> Direct+Relay QUIC)
// plus QAD (`OBSERVED_ADDRESS`), n0 NAT traversal frames, and path migration probing.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import lookup.attrs;
import lookup.pkarr;
import lookup.dns;
import .relay_route;
import .endpoint;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace quic = wing_quic;

// Dials `peer_id` exclusively through the endpoint's home relay virtual locator path.
fn endpoint_dial_relay(
    ep:      Endpoint&,
    peer_id: const ib::EndpointId&,
    alpn:    const u8[:],
    now_ns:  u64,
) -> u64, IrohEndpointError {
    guard ep.quic.generation != 0 && ep.relay_connected else {
        return 0, IrohEndpointError.DialFailed;
    }
    var vloc_ip: u8[..64] = [];
    var created = false;
    guard alloc_relay_route_slot(ep.relay_routes, peer_id, false, vloc_ip, created) else {
        return 0, IrohEndpointError.DialFailed;
    }
    let cid, err = dial_ep_quic_target(ep, peer_id, vloc_ip[..], IROH_RELAY_VLOC_PORT, alpn, now_ns);
    if err != IrohEndpointError.None || cid == 0 {
        if created { release_relay_route(ep.relay_routes, peer_id); }
        return cid, err;
    }
    mark_relay_route_conn(ep.relay_routes, peer_id, cid, false);
    return cid, err;
}

// Resolves `peer_id` via Pkarr HTTP relay and dials with direct UDP + relay fallback.
fn endpoint_dial_by_id_pkarr(
    ep:        Endpoint&,
    peer_id:   const ib::EndpointId&,
    pkarr_cfg: const il::PkarrRelayConfig&,
    alpn:      const u8[:],
    now_ns:    u64,
) -> u64, IrohEndpointError {
    var pkt = il::PkarrSignedPacket { .. };
    var status: i32 = 0;
    guard il::pkarr_relay_resolve(pkarr_cfg, peer_id, pkt, status) else {
        return 0, IrohEndpointError.DialFailed;
    }
    var info = il::EndpointInfo { .. };
    guard il::pkarr_extract_endpoint_info(pkt, info) else {
        return 0, IrohEndpointError.DialFailed;
    }
    let addr = il::endpoint_info_to_addr(info);
    return endpoint_dial(ep, addr, alpn, now_ns);
}

// Resolves `peer_id` via UDP DNS TXT (`_iroh.<z32>.<origin>`) and dials.
fn endpoint_dial_by_id_udp(
    ep:      Endpoint&,
    peer_id: const ib::EndpointId&,
    dns_cfg: const il::DnsLookupConfig&,
    origin:  const u8[:],
    alpn:    const u8[:],
    now_ns:  u64,
) -> u64, IrohEndpointError {
    var info = il::EndpointInfo { .. };
    guard il::lookup_endpoint_by_id_udp(dns_cfg, peer_id, origin, info) else {
        return 0, IrohEndpointError.DialFailed;
    }
    let addr = il::endpoint_info_to_addr(info);
    return endpoint_dial(ep, addr, alpn, now_ns);
}

// Resolves `peer_id` via DoH HTTPS DNS TXT (`_iroh.<z32>.<origin>`) and dials.
fn endpoint_dial_by_id_doh(
    ep:      Endpoint&,
    peer_id: const ib::EndpointId&,
    dns_cfg: const il::DnsLookupConfig&,
    origin:  const u8[:],
    alpn:    const u8[:],
    now_ns:  u64,
) -> u64, IrohEndpointError {
    var info = il::EndpointInfo { .. };
    guard il::lookup_endpoint_by_id_doh(dns_cfg, peer_id, origin, info) else {
        return 0, IrohEndpointError.DialFailed;
    }
    let addr = il::endpoint_info_to_addr(info);
    return endpoint_dial(ep, addr, alpn, now_ns);
}

// Queues a QAD `OBSERVED_ADDRESS` frame reporting the peer's observed `(ip_str, port)`.
fn endpoint_send_observed_address(
    ep:      Endpoint&,
    conn_id: u64,
    seq:     u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_send_observed_address(ep.quic, conn_id, seq, ip_str, port);
}

// Queues an n0 `ADD_ADDRESS` candidate frame on `conn_id`.
fn endpoint_send_add_address(
    ep:      Endpoint&,
    conn_id: u64,
    seq:     u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_send_add_address(ep.quic, conn_id, seq, ip_str, port);
}

// Queues an n0 `REACH_OUT` hole-punching coordination frame on `conn_id`.
fn endpoint_send_reach_out(
    ep:      Endpoint&,
    conn_id: u64,
    round:   u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_send_reach_out(ep.quic, conn_id, round, ip_str, port);
}

// Queues an n0 `REMOVE_ADDRESS` withdrawal frame on `conn_id`.
fn endpoint_send_remove_address(ep: Endpoint&, conn_id: u64, seq: u64) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_send_remove_address(ep.quic, conn_id, seq);
}

// Initiates an RFC 9000 `PATH_CHALLENGE` hole-punch probe toward `(peer_ip, peer_port)`.
fn endpoint_probe_path(
    ep:        Endpoint&,
    conn_id:   u64,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    guard ep.quic.generation != 0 else { return false; }
    return quic::quic_endpoint_probe_path(ep.quic, conn_id, peer_ip, peer_port);
}
