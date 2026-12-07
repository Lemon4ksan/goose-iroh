// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ALPN connection accept/dispatch loop over `iroh_endpoint::Endpoint` (`iroh::protocol::Router`).
namespace iroh_protocol;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import base.endpoint_id;
import endpoint.endpoint;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

const ROUTER_MAX_PROTOCOLS:        i64 = 16;
const ROUTER_MAX_CONNS:            i64 = 64;
const ROUTER_POLL_BATCH_MAX:       i64 = 128;
const ROUTER_HANDLER_NONE:         u32 = 0;
const ROUTER_ERR_UNSUPPORTED_ALPN: u64 = 0x1001; // Application close code for unregistered ALPN
const ROUTER_ERR_CAPACITY:         u64 = 0x1002; // Application close code when router conn table is full
const ROUTER_ERR_SHUTDOWN:         u64 = 0x1003; // Application close code during router shutdown

// Registered ALPN protocol route mapping an ALPN identifier to an application handler ID.
struct RouterRoute {
    alpn:       u8[..255] = [],
    handler_id: u32       = 0,
}

// Builder collecting ordered ALPN -> handler routes prior to binding or attaching a `Router`.
struct RouterBuilder {
    routes: RouterRoute[..16] = [],
}

// Active server connection slot tracked by `Router` for stream and close event routing.
struct RouterConn {
    active:     bool           = false,
    conn_id:    u64            = 0,
    handler_id: u32            = 0,
    remote_id:  ib::EndpointId = ib::EndpointId { .. },
    alpn:       u8[..255]      = [],
}

// Routed endpoint event emitted by `router_poll_event`.
struct RouterEvent {
    has_route:  bool                  = false,
    handler_id: u32                   = 0,
    ev:         ie::IrohEndpointEvent = ie::IrohEndpointEvent { .. },
}

// Stateful ALPN accept/dispatch router owning an `iroh_endpoint::Endpoint`.
struct Router {
    routes:             RouterRoute[..16] = [],
    conns:              RouterConn[..64]  = [],
    shutdown_requested: bool              = false,
    is_shutdown:        bool              = false,
    ep:                 ie::Endpoint      = ie::Endpoint { .. },
}

fn find_route_idx(routes: const RouterRoute[..16]&, alpn: const u8[:]) -> i64 {
    for i in routes.len {
        if routes[i].alpn[..] == alpn {
            return i;
        }
    }
    return -1;
}

fn find_router_conn_idx(conns: const RouterConn[..64]&, conn_id: u64) -> i64 {
    for i in conns.len {
        if conns[i].active && conns[i].conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

// Registers `alpn` -> `handler_id` (`!= 0`) on `b`, updating an existing route if already present.
fn router_builder_accept(b: RouterBuilder&, alpn: const u8[:], handler_id: u32) -> bool {
    guard handler_id != ROUTER_HANDLER_NONE else { return false; }
    guard alpn.len > 0 && alpn.len <= 254 && !core::contains_byte(alpn, ',') else {
        return false;
    }
    let idx = find_route_idx(b.routes, alpn);
    if idx >= 0 {
        b.routes[idx].handler_id = handler_id;
        return true;
    }
    var route = RouterRoute { handler_id: handler_id, .. };
    guard route.alpn.try_set(alpn) else { return false; }
    return b.routes.try_push(route);
}

fn alpn_wire_contains_label(alpn_wire: const u8[:], label: const u8[:]) -> bool {
    let total = alpn_wire.len;
    var cursor: i64 = 0;
    while cursor < total {
        let llen = alpn_wire[cursor] as i64;
        let rem = total - cursor - 1;
        guard llen > 0 && llen <= rem else { return false; }
        let start = cursor + 1;
        let end = start + llen;
        if alpn_wire[start..end] == label { return true; }
        cursor = end;
    }
    return false;
}

// Appends all registered ALPN labels from `b` into `cfg.alpn_wire` without duplicates.
fn router_apply_alpns(b: const RouterBuilder&, cfg: ie::EndpointConfig&) -> bool {
    let saved_len = cfg.alpn_wire.len;
    var committed = false;
    defer if !committed { cfg.alpn_wire.resize(saved_len); };

    for &route in b.routes {
        if !alpn_wire_contains_label(cfg.alpn_wire[..], route.alpn[..]) {
            guard ie::append_alpn_label(cfg.alpn_wire, route.alpn[..]) else {
                return false;
            }
        }
    }
    committed = true;
    return true;
}

// Configures `cfg` with `b`'s ALPNs, binds an `Endpoint`, and returns a live `Router`.
fn router_spawn(
    b:   const RouterBuilder&,
    cfg: const ie::EndpointConfig&,
) -> Router, ie::IrohEndpointError {
    var bind_cfg = cfg;
    guard router_apply_alpns(b, bind_cfg) else {
        return Router { .. }, ie::IrohEndpointError.InvalidConfig;
    }
    let ep, err = ie::endpoint_bind(bind_cfg);
    guard err == ie::IrohEndpointError.None else {
        return Router { .. }, err;
    }
    return Router {
        routes: b.routes,
        ep:     ep,
        ..
    }, ie::IrohEndpointError.None;
}

// Transfers ownership of an already-bound `Endpoint` into a `Router` with routes from `b`.
fn router_from_endpoint(ep: ie::Endpoint&, b: const RouterBuilder&) -> Router {
    let r = Router {
        routes: b.routes,
        ep:     copy(ep),
        ..
    };
    ep = ie::Endpoint { .. };
    return r;
}

// Resolves the handler ID registered for `alpn`, returning `false` if unsupported.
fn router_lookup_handler(r: const Router&, alpn: const u8[:]) -> u32, bool {
    let idx = find_route_idx(r.routes, alpn);
    guard idx >= 0 else { return ROUTER_HANDLER_NONE, false; }
    return r.routes[idx].handler_id, true;
}

fn register_router_conn(
    r:          Router&,
    conn_id:    u64,
    handler_id: u32,
    ev:         const ie::IrohEndpointEvent&,
) -> bool {
    let existing = find_router_conn_idx(r.conns, conn_id);
    if existing >= 0 {
        r.conns[existing].handler_id = handler_id;
        r.conns[existing].remote_id = ev.remote_id;
        return r.conns[existing].alpn.try_set(ev.alpn[..]);
    }
    var entry = RouterConn {
        active:     true,
        conn_id:    conn_id,
        handler_id: handler_id,
        remote_id:  ev.remote_id,
        ..
    };
    guard entry.alpn.try_set(ev.alpn[..]) else { return false; }
    for i in r.conns.len {
        if !r.conns[i].active {
            r.conns[i] = entry;
            return true;
        }
    }
    guard r.conns.len < ROUTER_MAX_CONNS else { return false; }
    return r.conns.try_push(entry);
}

fn handle_router_incoming(
    r:      Router&,
    ep_ev:  const ie::IrohEndpointEvent&,
    out_ev: RouterEvent&,
) {
    if r.shutdown_requested {
        ie::endpoint_close_conn(r.ep, ep_ev.conn_id, ROUTER_ERR_SHUTDOWN, "router shutdown");
        out_ev = RouterEvent { has_route: false, handler_id: ROUTER_HANDLER_NONE, ev: ep_ev };
        return;
    }
    let hid, ok_alpn = router_lookup_handler(r, ep_ev.alpn[..]);
    if !ok_alpn {
        ie::endpoint_close_conn(
            r.ep, ep_ev.conn_id, ROUTER_ERR_UNSUPPORTED_ALPN, "unsupported alpn",
        );
        out_ev = RouterEvent { has_route: false, handler_id: ROUTER_HANDLER_NONE, ev: ep_ev };
        return;
    }
    if !register_router_conn(r, ep_ev.conn_id, hid, ep_ev) {
        ie::endpoint_close_conn(r.ep, ep_ev.conn_id, ROUTER_ERR_CAPACITY, "router full");
        out_ev = RouterEvent { has_route: false, handler_id: ROUTER_HANDLER_NONE, ev: ep_ev };
        return;
    }
    out_ev = RouterEvent { has_route: true, handler_id: hid, ev: ep_ev };
}

fn route_tracked_conn_event(
    r:      Router&,
    ep_ev:  const ie::IrohEndpointEvent&,
    out_ev: RouterEvent&,
    remove: bool,
) {
    let idx = find_router_conn_idx(r.conns, ep_ev.conn_id);
    if idx >= 0 {
        out_ev = RouterEvent {
            has_route:  true,
            handler_id: r.conns[idx].handler_id,
            ev:         ep_ev,
        };
        if remove { r.conns[idx].active = false; }
        return;
    }
    out_ev = RouterEvent { has_route: false, handler_id: ROUTER_HANDLER_NONE, ev: ep_ev };
}

// Polls the next event from `r.ep`, mapping incoming ALPNs and tracked connections to handler IDs.
fn router_poll_event(r: Router&, out_ev: RouterEvent&) -> bool {
    out_ev = RouterEvent { .. };
    guard !r.is_shutdown else { return false; }

    var ep_ev = ie::IrohEndpointEvent { .. };
    guard ie::endpoint_poll_event(r.ep, ep_ev) else { return false; }

    if ep_ev.kind == ie::IrohEndpointEventKind.IncomingReady {
        handle_router_incoming(r, ep_ev, out_ev);
        return true;
    }
    if ep_ev.kind == ie::IrohEndpointEventKind.StreamReadable ||
        ep_ev.kind == ie::IrohEndpointEventKind.StreamReset {
        route_tracked_conn_event(r, ep_ev, out_ev, false);
        return true;
    }
    if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        ep_ev.kind == ie::IrohEndpointEventKind.AuthRejected {
        route_tracked_conn_event(r, ep_ev, out_ev, true);
        return true;
    }
    out_ev = RouterEvent { has_route: false, handler_id: ROUTER_HANDLER_NONE, ev: ep_ev };
    return true;
}

// Steps `r.ep` at `now_ns` and dispatches up to `ROUTER_POLL_BATCH_MAX` routed protocol events.
fn router_step<F: fn(u32, ie::Endpoint&, const ie::IrohEndpointEvent&)>(
    r:      Router&,
    now_ns: u64,
) -> i64 {
    guard !r.is_shutdown else { return 0; }
    ie::endpoint_step(r.ep, now_ns);
    var dispatched: i64 = 0;
    var rev = RouterEvent { .. };
    for _ in ROUTER_POLL_BATCH_MAX {
        guard router_poll_event(r, rev) else { break; }
        if rev.has_route {
            F(rev.handler_id, r.ep, rev.ev);
            dispatched += 1;
        }
    }
    return dispatched;
}

// Steps `r.ep` and dispatches both routed server events and unrouted endpoint/client events.
fn router_step_all<F: fn(u32, bool, ie::Endpoint&, const ie::IrohEndpointEvent&)>(
    r:      Router&,
    now_ns: u64,
) -> i64 {
    guard !r.is_shutdown else { return 0; }
    ie::endpoint_step(r.ep, now_ns);
    var total: i64 = 0;
    var rev = RouterEvent { .. };
    for _ in ROUTER_POLL_BATCH_MAX {
        guard router_poll_event(r, rev) else { break; }
        F(rev.handler_id, rev.has_route, r.ep, rev.ev);
        total += 1;
    }
    return total;
}

// Gracefully closes active connections, flushes close frames, and shuts down `r.ep`.
fn router_shutdown(r: Router&, now_ns: u64) {
    guard !r.is_shutdown else { return; }
    r.shutdown_requested = true;
    for i in r.conns.len {
        if r.conns[i].active {
            ie::endpoint_close_conn(
                r.ep, r.conns[i].conn_id, ROUTER_ERR_SHUTDOWN, "router shutdown",
            );
            r.conns[i].active = false;
        }
    }
    for _ in 4 {
        ie::endpoint_step(r.ep, now_ns);
    }
    ie::endpoint_close(r.ep);
    r.is_shutdown = true;
}
