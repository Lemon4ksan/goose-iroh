// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// In-memory static peer address directory (`MemoryLookup`) matching `iroh::address_lookup::MemoryLookup`.
namespace iroh_lookup;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import .attrs;
import .pkarr;

namespace core = wing_core;
namespace ib = iroh_base;

const MEMORY_LOOKUP_PROVENANCE:  const u8[:] = "memory_lookup";
const MAX_MEMORY_LOOKUP_ENTRIES: i64         = 256;

// Stored peer entry with last modification timestamp (microseconds since Unix epoch).
struct MemoryLookupEntry {
    info:            EndpointInfo = EndpointInfo { .. },
    last_updated_us: u64          = 0,
}

// Static in-memory address directory keyed by `EndpointId`.
struct MemoryLookup {
    provenance: u8[..64]               = "memory_lookup",
    entries:    MemoryLookupEntry[>..] = [],
}

// Creates a `MemoryLookup` with a custom provenance tag (`1..64` bytes).
fn memory_lookup_with_provenance(provenance: const u8[:]) -> MemoryLookup, bool {
    guard provenance.len > 0 && provenance.len <= 64 else { return MemoryLookup { .. }, false; }
    var dir = MemoryLookup { .. };
    guard dir.provenance.try_set(provenance) else { return MemoryLookup { .. }, false; }
    return dir, true;
}

fn find_memory_lookup_idx(dir: const MemoryLookup&, id: const ib::EndpointId&) -> i64 {
    for i in dir.entries.len {
        if core::ct_eq_bytes(dir.entries[i].info.endpoint_id.bytes[..], id.bytes[..]) { return i; }
    }
    return -1;
}

fn merge_endpoint_info_fields(dst: EndpointInfo&, src: const EndpointInfo&) -> bool {
    var merged = dst;
    for &addr in src.addrs {
        guard endpoint_info_add_ip(merged, addr.ip, addr.port) else { return false; }
    }
    for &rurl in src.relay_urls {
        guard endpoint_info_add_relay(merged, rurl.raw[..]) else { return false; }
    }
    if src.has_user_data {
        guard endpoint_info_set_user_data(merged, src.user_data.bytes[..]) else { return false; }
    }
    dst = merged;
    return true;
}

fn try_update_existing_memory_entry(
    dir:    MemoryLookup&,
    info:   const EndpointInfo&,
    now_us: u64,
    merge:  bool,
) -> bool, bool {
    for &entry in dir.entries {
        guard core::ct_eq_bytes(entry.info.endpoint_id.bytes[..], info.endpoint_id.bytes[..]) else {
            continue;
        }
        if merge && !merge_endpoint_info_fields(entry.info, info) { return true, false; }
        if !merge { entry.info = info; }
        entry.last_updated_us = now_us;
        return true, true;
    }
    return false, true;
}

// Overwrites any existing entry for `info.endpoint_id` in `dir`.
fn memory_lookup_set_info(dir: MemoryLookup&, info: const EndpointInfo&) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(info.endpoint_id.bytes[..]);
    guard ok_id else { return false; }

    let now_us = pkarr_timestamp_now_us();
    let found, _ = try_update_existing_memory_entry(dir, info, now_us, false);
    if found { return true; }
    guard dir.entries.len < MAX_MEMORY_LOOKUP_ENTRIES else { return false; }
    dir.entries.push(MemoryLookupEntry {
        info:            info,
        last_updated_us: now_us,
    });
    return true;
}

// Merges `info` (direct IPs, relay URLs, optional user data) into `dir`.
fn memory_lookup_add_info(dir: MemoryLookup&, info: const EndpointInfo&) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(info.endpoint_id.bytes[..]);
    guard ok_id else { return false; }

    let now_us = pkarr_timestamp_now_us();
    let found, ok_upd = try_update_existing_memory_entry(dir, info, now_us, true);
    if found { return ok_upd; }
    guard dir.entries.len < MAX_MEMORY_LOOKUP_ENTRIES else { return false; }
    dir.entries.push(MemoryLookupEntry {
        info:            info,
        last_updated_us: now_us,
    });
    return true;
}

// Converts `addr` to `EndpointInfo` and merges it into `dir`.
fn memory_lookup_add_addr(dir: MemoryLookup&, addr: const ib::EndpointAddr&) -> bool {
    let info = endpoint_info_from_addr(addr);
    return memory_lookup_add_info(dir, info);
}

// Builds a `MemoryLookup` populated from a slice of `EndpointAddr` bundles.
fn memory_lookup_from_addrs(addrs: const ib::EndpointAddr[:]) -> MemoryLookup, bool {
    var dir = MemoryLookup { .. };
    for &addr in addrs {
        guard memory_lookup_add_addr(dir, addr) else { return MemoryLookup { .. }, false; }
    }
    return dir, true;
}

// Resolves stored addressing metadata and timestamp for `id`.
fn memory_lookup_resolve_entry(
    dir: const MemoryLookup&,
    id:  const ib::EndpointId&,
) -> MemoryLookupEntry, bool {
    let idx = find_memory_lookup_idx(dir, id);
    guard idx >= 0 && idx < dir.entries.len else { return MemoryLookupEntry { .. }, false; }
    return dir.entries[idx], true;
}

// Retrieves stored `EndpointInfo` for `id`, returning `false` when absent.
fn memory_lookup_get_info(
    dir: const MemoryLookup&,
    id:  const ib::EndpointId&,
) -> EndpointInfo, bool {
    let idx = find_memory_lookup_idx(dir, id);
    guard idx >= 0 && idx < dir.entries.len else { return EndpointInfo { .. }, false; }
    return dir.entries[idx].info, true;
}

// Resolves stored `EndpointAddr` for `id`, returning `false` when absent.
fn memory_lookup_get_addr(
    dir: const MemoryLookup&,
    id:  const ib::EndpointId&,
) -> ib::EndpointAddr, bool {
    let idx = find_memory_lookup_idx(dir, id);
    guard idx >= 0 && idx < dir.entries.len else { return ib::EndpointAddr { .. }, false; }
    return endpoint_info_to_addr(dir.entries[idx].info), true;
}

// Removes and returns any stored `EndpointInfo` for `id`.
fn memory_lookup_remove_info(dir: MemoryLookup&, id: const ib::EndpointId&) -> EndpointInfo, bool {
    let idx = find_memory_lookup_idx(dir, id);
    let last = dir.entries.len - 1;
    guard idx >= 0 && idx <= last else { return EndpointInfo { .. }, false; }
    let removed = dir.entries[idx].info;
    dir.entries[idx] = dir.entries[last];
    dir.entries.pop();
    return removed, true;
}
