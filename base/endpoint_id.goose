// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core iroh endpoint identity, relay URL, and base32hex DNS label codecs.
namespace iroh_base;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";

namespace core = wing_core;

const ENDPOINT_ID_LEN:     i64 = 32;
const ENDPOINT_ID_Z32_LEN: i64 = 52;
const MAX_RELAY_URL_LEN:   i64 = 256;

const BASE32_DNSSEC:   const u8[:] = "0123456789abcdefghijklmnopqrstuv";
const IROH_DNS_SUFFIX: const u8[:] = ".iroh.invalid";

// 32-byte Ed25519 public key identifying an iroh endpoint.
struct EndpointId {
    bytes: u8[32] = [0; 32],
}

// Bounded relay server HTTPS URL (for example, `https://use1-1.relay.iroh.network`).
struct RelayUrl {
    raw: u8[..256] = [],
}

// Addressing bundle for dialing an endpoint directly or through its home relay.
struct EndpointAddr {
    id:        EndpointId = EndpointId { .. },
    relay_url: RelayUrl   = RelayUrl { .. },
    has_relay: bool       = false,
}

// Validates and copies a borrowed 32-byte slice into an `EndpointId`.
//
// Example:
//   raw = [0x3B, 0x6A, ...30 bytes...]
//   returns: EndpointId { bytes: ... }, ok = true
fn parse_endpoint_id_bytes(raw: const u8[:]) -> EndpointId, bool {
    guard raw.len == ENDPOINT_ID_LEN else { return EndpointId { .. }, false; }
    var id = EndpointId { .. };
    for i in ENDPOINT_ID_LEN {
        id.bytes[i] = raw[i];
    }
    return id, true;
}

// Derives an `EndpointId` from a 32-byte Ed25519 secret seed (RFC 8032 §5.1.5).
fn endpoint_id_from_seed(seed: const u8[32]&) -> EndpointId {
    let pub_key = core::ed25519_public_key(seed);
    var id = EndpointId { .. };
    for i in ENDPOINT_ID_LEN {
        id.bytes[i] = pub_key[i];
    }
    return id;
}

// Validates and stores an HTTP/HTTPS relay URL inside `addr`.
fn set_relay_url(addr: EndpointAddr&, raw: const u8[:]) -> bool {
    guard raw.len > 0 && raw.len <= MAX_RELAY_URL_LEN else { return false; }
    guard core::starts_with(raw, "https://") || core::starts_with(raw, "http://") else {
        return false;
    }
    guard addr.relay_url.raw.try_set(raw) else { return false; }
    addr.has_relay = true;
    return true;
}

fn base32_dnssec_nibble(b: u8) -> i64 {
    if b >= '0' && b <= '9' {
        return b - '0';
    }
    if b >= 'a' && b <= 'v' {
        return (b - 'a') + 10;
    }
    return -1;
}

// Encodes `id` as 52-character unpadded lowercase base32hex (RFC 4648 §7).
//
// Example:
//   id = endpoint_id_from_seed([0; 32])
//   appends: "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg", returns: true
fn format_z32<B>(id: const EndpointId&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var acc:  u64 = 0;
    var bits: i64 = 0;
    for i in ENDPOINT_ID_LEN {
        acc = (acc << 8) | (id.bytes[i] as u64);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> (bits as u64)) & 31) as i64;
            guard out.try_push(BASE32_DNSSEC[idx]) else { return false; }
        }
    }
    if bits > 0 {
        let idx = ((acc << ((5 - bits) as u64)) & 31) as i64;
        guard out.try_push(BASE32_DNSSEC[idx]) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes a 52-character lowercase base32hex string into an `EndpointId`.
// Rejects non-canonical trailing padding bits per RFC 4648 §3.5.
//
// Example:
//   src = "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg"
//   returns: EndpointId { bytes: [0x3B, 0x6A, ...] }, ok = true
fn parse_z32(src: const u8[:]) -> EndpointId, bool {
    guard src.len == ENDPOINT_ID_Z32_LEN else { return EndpointId { .. }, false; }
    var id = EndpointId { .. };
    var acc:  u64 = 0;
    var bits: i64 = 0;
    var pos:  i64 = 0;

    for i in ENDPOINT_ID_Z32_LEN {
        let val = base32_dnssec_nibble(src[i]);
        guard val >= 0 else { return EndpointId { .. }, false; }
        acc = (acc << 5) | (val as u64);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            guard pos < ENDPOINT_ID_LEN else { return EndpointId { .. }, false; }
            id.bytes[pos] = ((acc >> (bits as u64)) & 0xFF) as u8;
            pos++;
        }
    }
    guard pos == ENDPOINT_ID_LEN && bits == 4 && (acc & 15) == 0 else {
        return EndpointId { .. }, false;
    }
    return id, true;
}

// Appends `<base32hex>.iroh.invalid` (RFC 2606) for internal TLS verification.
//
// Example:
//   id = endpoint_id_from_seed([0; 32])
//   appends: "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid"
fn format_dns_domain<B>(id: const EndpointId&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    guard format_z32(id, out) && out.try_append(IROH_DNS_SUFFIX) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses `<base32hex>.iroh.invalid` back into an `EndpointId`.
//
// Example:
//   name = "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid"
//   returns: EndpointId { bytes: [0x3B, 0x6A, ...] }, ok = true
fn parse_dns_domain(name: const u8[:]) -> EndpointId, bool {
    let label, ok = name.strip_suffix(IROH_DNS_SUFFIX);
    guard ok else { return EndpointId { .. }, false; }
    return parse_z32(label);
}
