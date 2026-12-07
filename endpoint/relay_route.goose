// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// POD virtual relay locator routing table mapping remote `EndpointId`s onto deterministic
// RFC 4193 private IPv6 ULA locators (`fd7a:115c:a1e0::<slot>`) inside `QuicEndpoint`.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";

namespace core = wing_core;
namespace ib = iroh_base;

const IROH_RELAY_ROUTE_CAP: i64 = 32; // Bounded relayed peers per Endpoint
const IROH_RELAY_VLOC_PORT: u16 = 1;  // Virtual port assigned to relay routes

// POD entry associating a relayed peer EndpointId with its virtual locator IPv6 literal.
struct RelayPeerRoute {
    active:  bool           = false,
    peer_id: ib::EndpointId = ib::EndpointId { .. },
    vloc_ip: u8[..64]       = [],
}

fn format_relay_vloc_for_slot(slot_one_based: i64, out_ip: u8[..64]&) -> bool {
    out_ip.clear();
    guard slot_one_based >= 1 && slot_one_based <= IROH_RELAY_ROUTE_CAP else { return false; }
    format(out_ip, "fd7a:115c:a1e0::", slot_one_based);
    return true;
}

// Finds or allocates a virtual relay locator (`vloc_ip`, port 1) for `peer_id`.
fn alloc_or_get_relay_route(
    routes:  RelayPeerRoute[..32]&,
    peer_id: const ib::EndpointId&,
    out_ip:  u8[..64]&,
) -> bool {
    out_ip.clear();
    for i in routes.len {
        if routes[i].active && core::ct_eq_bytes(routes[i].peer_id.bytes[..], peer_id.bytes[..]) {
            return out_ip.try_set(routes[i].vloc_ip[..]);
        }
    }
    guard routes.len < IROH_RELAY_ROUTE_CAP else { return false; }
    var ip_buf: u8[..64] = [];
    let slot_num = routes.len + 1;
    guard format_relay_vloc_for_slot(slot_num, ip_buf) else { return false; }
    var entry = RelayPeerRoute { active: true, peer_id: peer_id, .. };
    guard entry.vloc_ip.try_set(ip_buf[..]) && routes.try_push(entry) else { return false; }
    return out_ip.try_set(ip_buf[..]);
}

// Resolves a `(dst_ip, dst_port)` emitted by `QuicEndpoint` back to a relayed `EndpointId`.
fn resolve_relay_route_peer(
    routes:      const RelayPeerRoute[..32]&,
    dst_ip:      const u8[:],
    dst_port:    u16,
    out_peer_id: ib::EndpointId&,
) -> bool {
    guard dst_port == IROH_RELAY_VLOC_PORT && core::starts_with(dst_ip, "fd7a:115c:a1e0::") else {
        return false;
    }
    for i in routes.len {
        if routes[i].active && core::ct_eq_bytes(routes[i].vloc_ip[..], dst_ip) {
            out_peer_id = routes[i].peer_id;
            return true;
        }
    }
    return false;
}
