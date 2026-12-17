// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// POD virtual relay locator routing table mapping remote `EndpointId`s onto deterministic
// RFC 4193 private IPv6 ULA locators (`fd7a:115c:a1e0::<slot>`) inside `QuicEndpoint`.
namespace iroh_endpoint;

import std;
import base.endpoint_id;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

namespace core = wing_core;
namespace ib = iroh_base;

const IROH_RELAY_ROUTE_CAP: i64 = 32; // Bounded relayed peers per Endpoint
const IROH_RELAY_VLOC_PORT: u16 = 1;  // Virtual port assigned to relay routes

// POD entry associating a relayed peer EndpointId with its virtual locator IPv6 literal.
struct RelayPeerRoute {
    active:        bool           = false,
    authenticated: bool           = false,
    conn_id:       u64            = 0,
    peer_id:       ib::EndpointId = ib::EndpointId { .. },
    vloc_ip:       u8[..64]       = [],
}

fn format_relay_vloc_for_slot(slot_one_based: i64, out_ip: u8[..64]&) -> bool {
    out_ip.clear();
    guard slot_one_based >= 1 && slot_one_based <= IROH_RELAY_ROUTE_CAP else { return false; }
    format(out_ip, "fd7a:115c:a1e0::", slot_one_based);
    return true;
}

fn clear_relay_route_slot(rt: RelayPeerRoute&) {
    rt = RelayPeerRoute { .. };
}

fn release_relay_route(routes: RelayPeerRoute[..32]&, peer_id: const ib::EndpointId&) {
    for &rt in routes {
        if rt.active && core::ct_eq_bytes(rt.peer_id.bytes[..], peer_id.bytes[..]) {
            clear_relay_route_slot(rt);
        }
    }
}

fn release_relay_route_by_conn(routes: RelayPeerRoute[..32]&, conn_id: u64) {
    guard conn_id > 0 else { return; }
    for &rt in routes {
        if rt.active && rt.conn_id == conn_id {
            clear_relay_route_slot(rt);
        }
    }
}

fn mark_relay_route_conn(
    routes:        RelayPeerRoute[..32]&,
    peer_id:       const ib::EndpointId&,
    conn_id:       u64,
    authenticated: bool,
) {
    for &rt in routes {
        if rt.active && core::ct_eq_bytes(rt.peer_id.bytes[..], peer_id.bytes[..]) {
            if conn_id > 0 && rt.conn_id == 0 { rt.conn_id = conn_id; }
            if authenticated { rt.authenticated = true; }
        }
    }
}

fn alloc_relay_route_slot(
    routes:       RelayPeerRoute[..32]&,
    peer_id:      const ib::EndpointId&,
    evict_unauth: bool,
    out_ip:       u8[..64]&,
    out_created:  bool&,
) -> bool {
    out_ip.clear();
    out_created = false;
    var free_idx:   i64 = -1;
    var unauth_idx: i64 = -1;
    for i in routes.len {
        let rt .= routes[i];
        if rt.active {
            if core::ct_eq_bytes(rt.peer_id.bytes[..], peer_id.bytes[..]) {
                return out_ip.try_set(rt.vloc_ip[..]);
            }
            if unauth_idx < 0 && !rt.authenticated && rt.conn_id == 0 {
                unauth_idx = i;
            }
        } else if free_idx < 0 {
            free_idx = i;
        }
    }
    var ip_buf: u8[..64] = [];
    let reuse_idx = if free_idx >= 0 { free_idx } else if evict_unauth { unauth_idx } else { -1 };
    if reuse_idx >= 0 && reuse_idx < routes.len {
        guard format_relay_vloc_for_slot(reuse_idx + 1, ip_buf) else { return false; }
        var entry = RelayPeerRoute { active: true, peer_id: peer_id, .. };
        guard entry.vloc_ip.try_set(ip_buf[..]) else { return false; }
        guard reuse_idx >= 0 && reuse_idx < routes.len else { return false; }
        routes[reuse_idx] = entry;
        out_created = true;
        return out_ip.try_set(ip_buf[..]);
    }
    guard routes.len < IROH_RELAY_ROUTE_CAP else { return false; }
    let slot_num = routes.len + 1;
    guard format_relay_vloc_for_slot(slot_num, ip_buf) else { return false; }
    var entry = RelayPeerRoute { active: true, peer_id: peer_id, .. };
    guard entry.vloc_ip.try_set(ip_buf[..]) && routes.try_push(entry) else { return false; }
    out_created = true;
    return out_ip.try_set(ip_buf[..]);
}

// Finds or allocates a virtual relay locator (`vloc_ip`, port 1) for `peer_id`.
fn alloc_or_get_relay_route(
    routes:  RelayPeerRoute[..32]&,
    peer_id: const ib::EndpointId&,
    out_ip:  u8[..64]&,
) -> bool {
    var created = false;
    return alloc_relay_route_slot(routes, peer_id, false, out_ip, created);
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
    for &rt in routes {
        if rt.active && core::ct_eq_bytes(rt.vloc_ip[..], dst_ip) {
            out_peer_id = rt.peer_id;
            return true;
        }
    }
    return false;
}
