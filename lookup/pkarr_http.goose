// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Shared HTTP/1.1 Pkarr persistence, route handling, and Prometheus metrics response helpers
// used by `iroh_dnsd` and `iroh_relayd`.
namespace iroh_lookup;

import std;
import os;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import .pkarr;

namespace core = wing_core;
namespace ib = iroh_base;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

const PKARR_EXT:               const u8[:] = ".pkarr"; // Signed Pkarr state file suffix
const PKARR_RELAY_PAYLOAD_MAX: i64         = 1072;     // Max `<64 sig><8 ts><DNS>` relay payload
const PKARR_HTTP_MAX_BODY:     i64         = 2048;     // Default bounded HTTP request body cap

// Persistence encoding format for `<z32>.pkarr` files on disk.
enum PkarrStoreFormat {
    FullPacket,
    RelayPayload,
}

// One in-memory indexed signed Pkarr record.
struct PkarrStoredEntry {
    id:  ib::EndpointId    = ib::EndpointId { .. },
    pkt: PkarrSignedPacket = PkarrSignedPacket { .. },
}

// Bounded in-memory and optional directory-backed Pkarr record store.
struct PkarrStore {
    dir:         u8[..256]             = [],
    format:      PkarrStoreFormat      = PkarrStoreFormat.FullPacket,
    max_records: i64                   = 0,
    entries:     PkarrStoredEntry[>..] = [],
}

// Counters updated by `handle_pkarr_route` for PUT/GET traffic.
struct PkarrHttpMetrics {
    puts:       u64 = 0,
    put_errors: u64 = 0,
    gets:       u64 = 0,
}

fn build_pkarr_file_path(dir: const u8[:], z32: const u8[:], out_path: u8[..384]&) -> bool {
    out_path.clear();
    guard dir.len > 0 && z32.len == ib::ENDPOINT_ID_Z32_LEN else { return false; }
    let mark = out_path.len;
    var committed = false;
    defer if !committed { out_path.resize(mark); };
    guard out_path.try_append(dir) else { return false; }
    if dir[dir.len - 1] != '/' && !out_path.try_push('/') { return false; }
    guard out_path.try_append(z32) && out_path.try_append(PKARR_EXT) else { return false; }
    committed = true;
    return true;
}

// Returns the index of `id` in `store.entries`, or `-1` if absent.
fn find_pkarr_idx(store: const PkarrStore&, id: const ib::EndpointId&) -> i64 {
    for i in store.entries.len {
        if core::ct_eq_bytes(store.entries[i].id.bytes[..], id.bytes[..]) { return i; }
    }
    return -1;
}

fn persist_pkarr_to_disk(
    store: const PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const PkarrSignedPacket&,
) -> bool {
    if store.dir.len == 0 { return true; }
    var z32: u8[..64] = [];
    guard ib::format_z32(id, z32) else { return false; }
    var path: u8[..384] = [];
    guard build_pkarr_file_path(store.dir[..], z32[..], path) else { return false; }
    if store.format == PkarrStoreFormat.RelayPayload {
        var payload: u8[..1072] = [];
        guard pkarr_packet_to_relay_payload(pkt, payload) else { return false; }
        return write_file_atomic(path[..], payload[..]);
    }
    var wire: u8[..1104] = [];
    guard pkarr_packet_to_bytes(pkt, wire) else { return false; }
    return write_file_atomic(path[..], wire[..]);
}

const PKARR_DEFAULT_MAX_RECORDS: i64 = 4096;

// Inserts or updates `pkt` for `id` when newer, persisting to disk if configured.
fn upsert_pkarr_packet(
    store: PkarrStore&,
    id:    const ib::EndpointId&,
    pkt:   const PkarrSignedPacket&,
) -> bool {
    let idx = find_pkarr_idx(store, id);
    if idx >= 0 && idx < store.entries.len {
        let entry .= store.entries[idx];
        if pkt.timestamp_us <= entry.pkt.timestamp_us { return true; }
        guard persist_pkarr_to_disk(store, id, pkt) else { return false; }
        entry.pkt = pkt;
        return true;
    }
    let cap = if store.max_records > 0 { store.max_records } else { PKARR_DEFAULT_MAX_RECORDS };
    guard store.entries.len < cap else { return false; }
    guard persist_pkarr_to_disk(store, id, pkt) else { return false; }
    store.entries.push(PkarrStoredEntry { id: id, pkt: pkt });
    return true;
}

fn load_pkarr_from_file(stem: const u8[:], raw: u8[>..]&, store: PkarrStore&) -> bool {
    let file_id, ok_id = ib::parse_z32(stem);
    guard ok_id else { return false; }
    var path: u8[..384] = [];
    guard build_pkarr_file_path(store.dir[..], stem, path) && file_exists(path[..]) else {
        return false;
    }
    raw.clear();
    guard read_file(path[..], raw) && raw.len > 0 else { return false; }
    var pkt = PkarrSignedPacket { .. };
    var ok_pkt = false;
    if store.format == PkarrStoreFormat.RelayPayload {
        guard raw.len <= PKARR_RELAY_PAYLOAD_MAX else { return false; }
        pkt, ok_pkt = pkarr_packet_from_relay_payload(file_id, raw[..]);
    } else {
        guard raw.len >= PKARR_HEADER_SIZE && raw.len <= PKARR_MAX_PACKET_SIZE else { return false; }
        pkt, ok_pkt = pkarr_packet_from_bytes(raw[..]);
        guard ok_pkt &&
            pkt.dns_packet.len >= rfc::DNS_HEADER_LEN &&
            core::ct_eq_bytes(pkt.public_key.bytes[..], file_id.bytes[..]) else {
            return false;
        }
    }
    guard ok_pkt else { return false; }
    store.entries.push(PkarrStoredEntry { id: file_id, pkt: pkt });
    return true;
}

fn trim_store_trailing_slash(dir: u8[..256]&) {
    let keep_drive = dir.len == 3 && dir[1] == ':';
    if dir.len > 1 && !keep_drive && dir[dir.len - 1] == '/' { dir.resize(dir.len - 1); }
}

fn load_pkarr_dir_entries(listing: const u8[:], store: PkarrStore&) -> i64 {
    var loaded: i64     = 0;
    var raw:    u8[>..] = [];
    let cap = if store.max_records > 0 { store.max_records } else { PKARR_DEFAULT_MAX_RECORDS };
    var tok = core::make_byte_tokenizer(listing, '\n');
    while true {
        if store.entries.len >= cap { break; }
        let entry_raw, ok_tok = core::token_next(tok);
        if !ok_tok { break; }
        let entry, _ = core::strip_suffix(entry_raw, "\r");
        let stem, is_pkarr = core::strip_suffix(entry, PKARR_EXT);
        if is_pkarr && stem.len == ib::ENDPOINT_ID_Z32_LEN && load_pkarr_from_file(stem, raw, store) {
            loaded += 1;
        }
    }
    return loaded;
}

// Initializes `store`, optionally loading persisted `<z32>.pkarr` records from `dir`.
fn init_pkarr_store(
    dir:         const u8[:],
    store:       PkarrStore&,
    out_loaded:  i64&,
    format:      PkarrStoreFormat = PkarrStoreFormat.FullPacket,
    max_records: i64              = PKARR_DEFAULT_MAX_RECORDS,
) -> bool {
    let eff_max = if max_records > 0 { max_records } else { PKARR_DEFAULT_MAX_RECORDS };
    store = PkarrStore { format: format, max_records: eff_max, .. };
    out_loaded = 0;
    if dir.len == 0 { return true; }
    guard store.dir.try_set(dir) else { return false; }
    trim_store_trailing_slash(store.dir);
    guard is_dir(store.dir[..]) || make_dir(store.dir[..]) else { return false; }
    guard is_dir(store.dir[..]) else { return false; }
    var listing: u8[>..] = [];
    guard list_dir(store.dir[..], listing) else { return false; }
    out_loaded = load_pkarr_dir_entries(listing[..], store);
    return true;
}

// Sends a bounded HTTP/1.1 response with `Connection: close` over `tr`.
fn send_simple_http_resp(
    tr:     net::Transport,
    status: const u8[:],
    ctype:  const u8[:],
    extra:  const u8[:],
    body:   const u8[:],
) {
    var resp: u8[..4096] = [];
    guard resp.try_append("HTTP/1.1 ") && resp.try_append(status) &&
        resp.try_append("\r\n") else {
        return;
    }
    if ctype.len > 0 {
        guard resp.try_append("Content-Type: ") && resp.try_append(ctype) &&
            resp.try_append("\r\n") else {
            return;
        }
    }
    if extra.len > 0 && !resp.try_append(extra) { return; }
    var cl_buf: u8[..64] = [];
    format(cl_buf, "Content-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
    guard resp.try_append(cl_buf[..]) && resp.try_append(body) else { return; }
    let _ = realtime::send_all_transport(tr, resp[..]);
}

// Parses `"METHOD /path[?query] HTTP/1.x\r\n..."` into bounded method, path, and query buffers.
//
// Example:
//   parse_http_req_line("GET /dns-query?dns=AAAB HTTP/1.1\r\n", m, p, q) -> true
fn parse_http_req_line(
    head:       const u8[:],
    out_method: u8[..16]&,
    out_path:   u8[..256]&,
    out_query:  u8[..2048]&,
) -> bool {
    out_method.clear();
    out_path.clear();
    out_query.clear();
    let first, _, ok_nl = core::split_once(head, "\r\n");
    let line = if ok_nl { first } else { head };
    let meth, rest, ok1 = core::split_once_byte(line, ' ');
    guard ok1 && meth.len > 0 else { return false; }
    let target, ver, ok2 = core::split_once_byte(rest, ' ');
    guard ok2 && core::starts_with(ver, "HTTP/1.") && target.len > 0 else { return false; }
    let clean_path, q_part, has_q = core::split_once_byte(target, '?');
    let p_slice = if has_q { clean_path } else { target };
    let q_slice = if has_q { q_part } else { target[..0] };
    guard out_method.try_set(meth) &&
        out_path.try_set(p_slice) &&
        out_query.try_set(q_slice) else {
        out_method.clear();
        out_path.clear();
        out_query.clear();
        return false;
    }
    return true;
}

// Parses a single `Content-Length` HTTP header, rejecting `Transfer-Encoding` and oversize bodies.
//
// Example:
//   parse_content_length_hdr("POST /dns-query HTTP/1.1\r\nContent-Length: 32\r\n") -> 32, true
fn parse_content_length_hdr(
    head:     const u8[:],
    max_body: i64 = PKARR_HTTP_MAX_BODY,
) -> i64, bool {
    guard max_body >= 0 else { return 0, false; }
    let _, te_cnt = realtime::find_http1_header_counted(head, "Transfer-Encoding");
    guard te_cnt == 0 else { return 0, false; }
    let val, cnt = realtime::find_http1_header_counted(head, "Content-Length");
    if cnt == 0 { return 0, true; }
    guard cnt == 1 else { return 0, false; }
    let cl, ok = core::parse_u64_dec(val);
    guard ok && cl <= (max_body as u64) else { return 0, false; }
    return cl as i64, true;
}

fn handle_pkarr_put(
    tr:      net::Transport,
    id:      const ib::EndpointId&,
    body:    const u8[:],
    store:   PkarrStore&,
    metrics: PkarrHttpMetrics&,
) {
    let pkt, ok_pkt = pkarr_packet_from_relay_payload(id, body);
    guard ok_pkt && pkt.dns_packet.len >= rfc::DNS_HEADER_LEN else {
        metrics.put_errors += 1;
        send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid pkarr body\n");
        return;
    }
    guard upsert_pkarr_packet(store, id, pkt) else {
        metrics.put_errors += 1;
        let full = store.max_records > 0 && store.entries.len >= store.max_records;
        let status = if full { "503 Service Unavailable" } else { "500 Internal Server Error" };
        let msg = if full { "store full\n" } else { "persist failed\n" };
        send_simple_http_resp(tr, status, "text/plain", "", msg);
        return;
    }
    metrics.puts += 1;
    send_simple_http_resp(tr, "204 No Content", "", "", "");
}

fn handle_pkarr_get(
    tr:      net::Transport,
    id:      const ib::EndpointId&,
    store:   const PkarrStore&,
    metrics: PkarrHttpMetrics&,
) {
    let idx = find_pkarr_idx(store, id);
    guard idx >= 0 && idx < store.entries.len else {
        send_simple_http_resp(tr, "404 Not Found", "text/plain", "", "not found\n");
        return;
    }
    var payload: u8[..1072] = [];
    guard pkarr_packet_to_relay_payload(store.entries[idx].pkt, payload) else {
        send_simple_http_resp(tr, "500 Internal Server Error", "text/plain", "", "encode error\n");
        return;
    }
    metrics.gets += 1;
    send_simple_http_resp(tr, "200 OK", "application/x-pkarr-signed-packet", "", payload[..]);
}

// Handles `PUT`/`GET /pkarr/<z32>` over `tr`, updating `store` and `metrics`.
fn handle_pkarr_route(
    tr:      net::Transport,
    method:  const u8[:],
    z32:     const u8[:],
    body:    const u8[:],
    store:   PkarrStore&,
    metrics: PkarrHttpMetrics&,
) {
    let id, ok_id = ib::parse_z32(z32);
    guard ok_id else {
        send_simple_http_resp(tr, "400 Bad Request", "text/plain", "", "invalid endpoint id\n");
        return;
    }
    if method == "PUT" {
        handle_pkarr_put(tr, id, body, store, metrics);
        return;
    }
    if method == "GET" {
        handle_pkarr_get(tr, id, store, metrics);
        return;
    }
    send_simple_http_resp(tr, "405 Method Not Allowed", "text/plain", "", "method not allowed\n");
}

// Sends a Prometheus text `/metrics` response (`200 OK`) or `500` on formatting failure.
fn handle_metrics_req(tr: net::Transport, ok: bool, body: const u8[:]) {
    guard ok else {
        send_simple_http_resp(
            tr, "500 Internal Server Error", "text/plain", "", "metrics encode error\n",
        );
        return;
    }
    send_simple_http_resp(tr, "200 OK", "text/plain; version=0.0.4", "", body);
}
