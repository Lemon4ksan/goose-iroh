// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core iroh endpoint identity, secret keys, relay URLs, and address bundles.
namespace iroh_base;

import std;
import crypto.bignum.ed25519;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

namespace core = wing_core;

const ENDPOINT_ID_LEN:         i64 = 32;
const ENDPOINT_ID_Z32_LEN:     i64 = 52;
const ED25519_SPKI_LEN:        i64 = 44;
const MAX_RELAY_URL_LEN:       i64 = 256;
const MAX_ENDPOINT_IP_ADDRS:   i64 = 16;
const MAX_ENDPOINT_RELAY_URLS: i64 = 4;

// RFC 4648 §7 lowercase base32hex used for `.iroh.invalid` TLS names.
const BASE32_DNSSEC: const u8[32] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
];

// Human-oriented z-base-32 alphabet used by iroh-base `PublicKey::to_z32`.
const Z_BASE_32: const u8[32] = [
    'y', 'b', 'n', 'd', 'r', 'f', 'g', '8', 'e', 'j', 'k', 'm', 'c', 'p', 'q', 'x',
    'o', 't', '1', 'u', 'w', 'i', 's', 'z', 'a', '3', '4', '5', 'h', '7', '6', '9',
];

const IROH_DNS_SUFFIX: const u8[:] = ".iroh.invalid";

// RFC 8410 DER SubjectPublicKeyInfo prefix for Ed25519 (12 bytes + 32-byte key).
const ED25519_SPKI_PREFIX: const u8[12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

// 32-byte Ed25519 public key identifying an iroh endpoint.
struct EndpointId {
    bytes: u8[32] = [0; 32],
}

// 32-byte Ed25519 signing seed for a local endpoint identity.
struct SecretKey {
    seed: u8[32] = [0; 32],
}

// Direct UDP socket address (`IP` + port) advertised for an endpoint.
struct IpPortAddr {
    ip:   core::IpAddr = core::IpAddr { .. },
    port: u16          = 0,
}

// Bounded relay server URL (for example, `https://use1-1.relay.iroh.network/`).
struct RelayUrl {
    raw: u8[..256] = [],
}

// Addressing bundle for dialing an endpoint directly or through home relays.
struct EndpointAddr {
    id:         EndpointId       = EndpointId { .. },
    ip_addrs:   IpPortAddr[..16] = [],
    relay_urls: RelayUrl[..4]    = [],
}

// Validates 32-byte length and Ed25519 compressed Edwards-Y decompression.
//
// Example:
//   raw = endpoint_id_from_seed([0; 32]).bytes[..]
//   returns: EndpointId { bytes: ... }, ok = true
fn parse_endpoint_id_bytes(raw: const u8[:]) -> EndpointId, bool {
    guard raw.len == ENDPOINT_ID_LEN else { return EndpointId { .. }, false; }
    let parsed_pk = bignum::ed25519_public_key(raw);
    guard parsed_pk.ok else { return EndpointId { .. }, false; }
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

// Encodes `id` into RFC 8410 44-byte DER SubjectPublicKeyInfo.
fn endpoint_id_to_spki(id: const EndpointId&, out: u8[44]&) {
    for i in 12 {
        out[i] = ED25519_SPKI_PREFIX[i];
    }
    for i in ENDPOINT_ID_LEN {
        out[12 + i] = id.bytes[i];
    }
}

// Parses a 44-byte Ed25519 DER SubjectPublicKeyInfo into an `EndpointId`.
//
// Example:
//   spki = ED25519_SPKI_PREFIX || id.bytes
//   returns: id, true
fn endpoint_id_from_spki(spki: const u8[:]) -> EndpointId, bool {
    guard spki.len == ED25519_SPKI_LEN else { return EndpointId { .. }, false; }
    guard core::ct_eq_bytes(spki[0..12], ED25519_SPKI_PREFIX[..]) else {
        return EndpointId { .. }, false;
    }
    return parse_endpoint_id_bytes(spki[12..ED25519_SPKI_LEN]);
}

// Generates a fresh random `SecretKey` backed by OS CSPRNG.
fn secret_key_generate() -> SecretKey, bool {
    var sk = SecretKey { .. };
    guard core::csprng_fill(sk.seed[..]) else { return SecretKey { .. }, false; }
    return sk, true;
}

// Copies a 32-byte raw seed slice into a `SecretKey`.
//
// Example:
//   raw = [0x11; 32]
//   returns: SecretKey { seed: ... }, true
fn secret_key_from_bytes(raw: const u8[:]) -> SecretKey, bool {
    guard raw.len == ENDPOINT_ID_LEN else { return SecretKey { .. }, false; }
    var sk = SecretKey { .. };
    for i in ENDPOINT_ID_LEN {
        sk.seed[i] = raw[i];
    }
    return sk, true;
}

// Computes the public `EndpointId` corresponding to `sk`.
fn secret_key_public(sk: const SecretKey&) -> EndpointId {
    return endpoint_id_from_seed(sk.seed);
}

// Signs `message` using `sk` with deterministic Ed25519 (RFC 8032).
fn secret_key_sign(sk: const SecretKey&, message: const u8[:]) -> u8[64] {
    return core::ed25519_sign(sk.seed, message);
}

// Verifies a 64-byte Ed25519 signature against `id` and `message` (RFC 8032 §5.1.7).
fn endpoint_id_verify(id: const EndpointId&, message: const u8[:], signature: const u8[:]) -> bool {
    guard signature.len == 64 else { return false; }
    var sig64: u8[64] = [0; 64];
    for i in 64 {
        sig64[i] = signature[i];
    }
    return core::ed25519_verify(id.bytes, message, sig64);
}

// Wipes secret seed material cleanly in memory.
fn zeroize_secret_key(sk: SecretKey&) {
    core::secure_zeroize_32(sk.seed);
}

fn alphabet_index_32(alphabet: const u8[32]&, b: u8) -> i64 {
    for i in 32 {
        if alphabet[i] == b { return i; }
    }
    return -1;
}

fn encode_5bit_32<B>(id: const EndpointId&, alphabet: const u8[32]&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var acc:  u32 = 0;
    var bits: i64 = 0;
    for i in ENDPOINT_ID_LEN {
        acc = (acc << 8) | (id.bytes[i] as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> (bits as u32)) & 31) as i64;
            guard out.try_push(alphabet[idx]) else { return false; }
        }
    }
    if bits > 0 {
        let idx = ((acc << ((5 - bits) as u32)) & 31) as i64;
        guard out.try_push(alphabet[idx]) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes a 52-character lowercase unpadded 5-bit encoding with zero-padding check.
//
// Example:
//   src = "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg"
//   returns: EndpointId { bytes: ... }, true
fn decode_5bit_32(src: const u8[:], alphabet: const u8[32]&) -> EndpointId, bool {
    guard src.len == ENDPOINT_ID_Z32_LEN else { return EndpointId { .. }, false; }
    var bytes: u8[32] = [0; 32];
    var acc:   u32    = 0;
    var bits:  i64    = 0;
    var pos:   i64    = 0;

    for i in ENDPOINT_ID_Z32_LEN {
        let val = alphabet_index_32(alphabet, src[i]);
        guard val >= 0 else { return EndpointId { .. }, false; }
        acc = (acc << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            guard pos < ENDPOINT_ID_LEN else { return EndpointId { .. }, false; }
            bytes[pos] = ((acc >> (bits as u32)) & 0xFF) as u8;
            pos++;
        }
    }
    guard pos == ENDPOINT_ID_LEN && bits == 4 && (acc & 15) == 0 else {
        return EndpointId { .. }, false;
    }
    return parse_endpoint_id_bytes(bytes[..]);
}

// Encodes `id` as 52-character unpadded lowercase base32hex (RFC 4648 §7).
//
// Example:
//   id = endpoint_id_from_seed([0; 32])
//   appends: "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg", returns: true
fn format_base32hex<B>(id: const EndpointId&, out: B&) -> bool {
    return encode_5bit_32(id, BASE32_DNSSEC, out);
}

// Decodes 52-character lowercase base32hex into an `EndpointId`.
//
// Example:
//   src = "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg"
//   returns: EndpointId { bytes: ... }, true
fn parse_base32hex(src: const u8[:]) -> EndpointId, bool {
    return decode_5bit_32(src, BASE32_DNSSEC);
}

// Encodes `id` as 52-character lowercase z-base-32 matching `iroh-base::to_z32`.
//
// Example:
//   id = endpoint_id_from_seed([0; 32])
//   appends: 52 lowercase chars from Z_BASE_32, returns: true
fn format_z32<B>(id: const EndpointId&, out: B&) -> bool {
    return encode_5bit_32(id, Z_BASE_32, out);
}

// Decodes 52-character lowercase z-base-32 into an `EndpointId`.
//
// Example:
//   src = z32_string_52_chars
//   returns: EndpointId { bytes: ... }, true
fn parse_z32(src: const u8[:]) -> EndpointId, bool {
    return decode_5bit_32(src, Z_BASE_32);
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

    guard format_base32hex(id, out) && out.try_append(IROH_DNS_SUFFIX) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses `<base32hex>.iroh.invalid` back into an `EndpointId`.
//
// Example:
//   name = "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid"
//   returns: EndpointId { bytes: ... }, true
fn parse_dns_domain(name: const u8[:]) -> EndpointId, bool {
    let label, ok = name.strip_suffix(IROH_DNS_SUFFIX);
    guard ok else { return EndpointId { .. }, false; }
    return parse_base32hex(label);
}

fn is_supported_relay_scheme(sch: const u8[:]) -> bool {
    return sch == "https" || sch == "http" || sch == "wss" || sch == "ws";
}

fn canonical_relay_host(raw_host: const u8[:]) -> const u8[:], bool {
    var h = raw_host;
    if h.len > 0 && h[h.len - 1] == '.' {
        h = h[..h.len - 1];
    }
    guard h.len > 0 else { return "", false; }
    guard h[h.len - 1] != '.' else { return "", false; }
    return h, true;
}

fn append_normalized_path<B>(path: const u8[:], out: B&) -> bool {
    if path.len == 0 {
        return out.try_push('/');
    }
    guard out.try_append(path) else { return false; }
    if path[path.len - 1] != '/' {
        return out.try_push('/');
    }
    return true;
}

fn relay_scheme_and_host(u: const core::Url&, include_extra: bool) -> const u8[:], const u8[:], bool {
    let sch_raw = core::scheme(u);
    guard is_supported_relay_scheme(sch_raw) else { return "", "", false; }
    let sch = if !include_extra && sch_raw == "wss" {
        "https"
    } else if !include_extra && sch_raw == "ws" {
        "http"
    } else {
        sch_raw
    };
    let host_raw = core::hostname(u);
    if include_extra {
        return sch, host_raw, host_raw.len > 0;
    }
    let ch, ok_h = canonical_relay_host(host_raw);
    return sch, ch, ok_h;
}

fn append_url_userinfo(u: const core::Url&, out: u8[..256]&) -> bool {
    guard core::has_credentials(u) else { return true; }
    let pass = core::password(u);
    guard out.try_append(core::username(u)) else { return false; }
    if pass.len > 0 {
        guard out.try_push(':') && out.try_append(pass) else { return false; }
    }
    return out.try_push('@');
}

fn append_url_query_hash(u: const core::Url&, out: u8[..256]&) -> bool {
    let srch = core::search(u);
    if srch.len > 0 {
        guard out.try_append(srch) else { return false; }
    }
    let hsh = core::hash(u);
    if hsh.len > 0 {
        guard out.try_append(hsh) else { return false; }
    }
    return true;
}

fn append_url_authority(
    u:             const core::Url&,
    sch:           const u8[:],
    host:          const u8[:],
    include_extra: bool,
    out:           u8[..256]&,
) -> bool {
    guard out.try_append(sch) && out.try_append("://") else { return false; }
    if include_extra && !append_url_userinfo(u, out) { return false; }
    guard out.try_append(host) else { return false; }
    let port_s = core::port_str(u);
    guard port_s.len == 0 else {
        return out.try_push(':') && out.try_append(port_s);
    }
    return true;
}

fn build_relay_url_string(u: const core::Url&, include_extra: bool, out: u8[..256]&) -> bool {
    let sch, host, ok_meta = relay_scheme_and_host(u, include_extra);
    guard ok_meta else { return false; }

    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    guard append_url_authority(u, sch, host, include_extra, out) else { return false; }
    guard append_normalized_path(core::pathname(u), out) else { return false; }
    if include_extra && !append_url_query_hash(u, out) { return false; }
    committed = true;
    return true;
}

// Parses and normalizes an HTTP/HTTPS/WS/WSS relay URL with trailing path `/`.
//
// Example:
//   raw = "https://example.com/a/b?x=1"
//   returns: out.raw = "https://example.com/a/b/?x=1", ok = true
fn parse_relay_url(raw: const u8[:], out: RelayUrl&) -> bool {
    guard raw.len > 0 && raw.len <= MAX_RELAY_URL_LEN else { return false; }
    let u, err = core::parse_url(raw);
    guard core::is_ok(err) && u.valid else { return false; }
    out.raw.clear();
    guard build_relay_url_string(u, true, out.raw) else {
        out.raw.clear();
        return false;
    }
    return true;
}

// Formats the canonical relay URL used by iroh signed endpoint records.
fn relay_url_signature_canonical(url: const RelayUrl&, out: u8[..256]&) -> bool {
    out.clear();
    let u, err = core::parse_url(url.raw[..]);
    guard core::is_ok(err) && u.valid else { return false; }
    return build_relay_url_string(u, false, out);
}

// Adds a direct IP address + port to `addr`, deduplicating identical entries.
fn endpoint_addr_add_ip(addr: EndpointAddr&, ip: const core::IpAddr&, port: u16) -> bool {
    guard ip.family != core::IpFamily.Unknown && port != 0 else { return false; }
    for i in addr.ip_addrs.len {
        if addr.ip_addrs[i].port == port && core::ip_addr_equals(addr.ip_addrs[i].ip, ip) {
            return true;
        }
    }
    guard addr.ip_addrs.len < MAX_ENDPOINT_IP_ADDRS else { return false; }
    return addr.ip_addrs.try_push(IpPortAddr { ip: ip, port: port });
}

// Parses and adds a relay URL to `addr`, deduplicating identical entries.
fn endpoint_addr_add_relay(addr: EndpointAddr&, raw: const u8[:]) -> bool {
    var rurl = RelayUrl { .. };
    guard parse_relay_url(raw, rurl) else { return false; }
    for &existing in addr.relay_urls {
        if core::ct_eq_bytes(existing.raw[..], rurl.raw[..]) { return true; }
    }
    guard addr.relay_urls.len < MAX_ENDPOINT_RELAY_URLS else { return false; }
    return addr.relay_urls.try_push(rurl);
}
