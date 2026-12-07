// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Blob hash formatting and postcard + RFC 4648 base32 `BlobTicket` / `EndpointTicket` codecs.
namespace iroh_blobs;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import base.endpoint_id;
import relay.handshake;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ir = iroh_relay;

const BLOB_HASH_LEN:          i64         = 32;
const BLOB_TICKET_PREFIX:     const u8[:] = "blob";
const ENDPOINT_TICKET_PREFIX: const u8[:] = "endpoint";

// RFC 4648 §6 lowercase base32 alphabet used by `iroh-tickets`.
const BASE32_STD_LOWER: const u8[:] = "abcdefghijklmnopqrstuvwxyz234567";

// Postcard discriminants matching `iroh-tickets` / `iroh-base::TransportAddr`.
const TICKET_VARIANT_V0:     u64 = 0;
const TRANSPORT_ADDR_RELAY:  u64 = 0;
const TRANSPORT_ADDR_IP:     u64 = 1;
const SOCKET_ADDR_V4:        u64 = 0;
const SOCKET_ADDR_V6:        u64 = 1;
const BLOB_TICKET_MAX_WIRE:  i64 = 2048;
const BLOB_TICKET_MAX_ADDRS: u64 = 20; // MAX_ENDPOINT_IP_ADDRS (16) + MAX_ENDPOINT_RELAY_URLS (4)

// Content interpretation of a BLAKE3 blob hash (`iroh-blobs::BlobFormat`).
enum BlobFormat {
    Raw,
    HashSeq,
}

// 32-byte BLAKE3 content digest identifying an immutable blob.
struct BlobHash {
    bytes: u8[32] = [0; 32],
}

// Self-contained sharing token bundling provider `EndpointAddr`, `BlobFormat`, and `BlobHash`.
struct BlobTicket {
    addr:   ib::EndpointAddr = ib::EndpointAddr { .. },
    format: BlobFormat       = BlobFormat.Raw,
    hash:   BlobHash         = BlobHash { .. },
}

// Formats a 32-byte `BlobHash` as 64 lowercase hexadecimal characters into `out`.
fn format_blob_hash_hex<B>(hash: const BlobHash&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var hex: u8[..64] = [];
    for i in BLOB_HASH_LEN {
        core::format_u8_hex(hash.bytes[i], hex, false);
    }
    guard out.try_append(hex[..]) else { return false; }
    committed = true;
    return true;
}

// Parses a 64-character hex string into a `BlobHash`.
//
// Example:
//   parse_blob_hash_hex("0000...0000") -> BlobHash { bytes: [0; 32] }, true
fn parse_blob_hash_hex(hex_str: const u8[:]) -> BlobHash, bool {
    guard hex_str.len == BLOB_HASH_LEN * 2 else { return BlobHash { .. }, false; }
    var out = BlobHash { .. };
    for i in BLOB_HASH_LEN {
        let byte_val, ok = core::parse_u8_hex(hex_str[i * 2..i * 2 + 2]);
        guard ok else { return BlobHash { .. }, false; }
        out.bytes[i] = byte_val;
    }
    return out, true;
}

fn base32_std_char_val(b: u8) -> i64 {
    let lo = core::to_lower_ascii_byte(b);
    if lo >= 'a' && lo <= 'z' {
        return lo - 'a';
    }
    if lo >= '2' && lo <= '7' {
        return 26 + (lo - '2');
    }
    return -1;
}

// Encodes arbitrary bytes using unpadded lowercase RFC 4648 base32 (`a-z`, `2-7`).
fn encode_base32_nopad<B>(src: const u8[:], out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var acc:  u32 = 0;
    var bits: i64 = 0;
    for b in src {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> (bits as u32)) & 31) as i64;
            guard out.try_push(BASE32_STD_LOWER[idx]) else { return false; }
        }
    }
    if bits > 0 {
        let idx = ((acc << ((5 - bits) as u32)) & 31) as i64;
        guard out.try_push(BASE32_STD_LOWER[idx]) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes unpadded RFC 4648 base32 (`a-z`, `2-7`, case-insensitive) into `out`.
// Rejects non-canonical padding lengths and non-zero trailing pad bits.
//
// Example:
//   decode_base32_nopad("mzxw6", out) -> out = "foo", true
fn decode_base32_nopad<B>(src: const u8[:], out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var acc:  u32 = 0;
    var bits: i64 = 0;
    for ch in src {
        let val = base32_std_char_val(ch);
        guard val >= 0 else { return false; }
        acc = (acc << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let byte_val = ((acc >> (bits as u32)) & 0xFF) as u8;
            guard out.try_push(byte_val) else { return false; }
        }
    }
    let pad_mask = ((1 as u32) << (bits as u32)) - 1;
    guard bits < 5 && (acc & pad_mask) == 0 else { return false; }
    committed = true;
    return true;
}

fn encode_postcard_string<B>(s: const u8[:], out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    guard ir::encode_postcard_uvarint(s.len as u64, out) && out.try_append(s) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes a postcard varint-length-prefixed byte slice, rolling back `idx` on error.
//
// Example:
//   wire = [0x03, 'a', 'b', 'c'], idx = 0 -> returns ("abc", true), idx = 4
fn decode_postcard_string_cursor(wire: const u8[:], idx: i64&) -> const u8[:], bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let slen, ok_len = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_len && slen <= (BLOB_TICKET_MAX_WIRE as u64) else {
        return wire[..0], false;
    }
    let n = slen as i64;
    guard idx >= 0 && n >= 0 && n <= wire.len - idx else {
        return wire[..0], false;
    }
    let sub = wire[idx..idx + n];
    idx += n;
    committed = true;
    return sub, true;
}

fn encode_ip_port_postcard<B>(addr: const ib::IpPortAddr&, out: B&) -> bool {
    guard ir::encode_postcard_uvarint(TRANSPORT_ADDR_IP, out) else { return false; }
    if addr.ip.family == core::IpFamily.V4 {
        guard ir::encode_postcard_uvarint(SOCKET_ADDR_V4, out) else { return false; }
        guard out.try_append(addr.ip.bytes[0..4]) else { return false; }
    } else if addr.ip.family == core::IpFamily.V6 {
        guard ir::encode_postcard_uvarint(SOCKET_ADDR_V6, out) else { return false; }
        guard out.try_append(addr.ip.bytes[0..16]) else { return false; }
    } else {
        return false;
    }
    return ir::encode_postcard_uvarint(addr.port as u64, out);
}

fn encode_endpoint_addr_postcard<B>(addr: const ib::EndpointAddr&, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    guard out.try_append(addr.id.bytes[..]) else { return false; }
    let total_addrs = (addr.relay_urls.len + addr.ip_addrs.len) as u64;
    guard ir::encode_postcard_uvarint(total_addrs, out) else { return false; }

    for &rurl in addr.relay_urls {
        guard ir::encode_postcard_uvarint(TRANSPORT_ADDR_RELAY, out) else { return false; }
        guard encode_postcard_string(rurl.raw[..], out) else { return false; }
    }
    for &ip_addr in addr.ip_addrs {
        guard encode_ip_port_postcard(ip_addr, out) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes a postcard `SocketAddr` (`V4`/`V6` + varint port) and appends to `addr`.
//
// Example:
//   wire = [0x00, 127, 0, 0, 1, 0x90, 0x01], idx = 0 -> returns true, idx = 7
fn decode_ip_port_postcard_cursor(
    wire: const u8[:],
    idx:  i64&,
    addr: ib::EndpointAddr&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let fam, ok_fam = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_fam else { return false; }
    var ip = core::IpAddr { .. };
    if fam == SOCKET_ADDR_V4 {
        guard wire.len - idx >= 4 else { return false; }
        ip.family = core::IpFamily.V4;
        for i in 4 { ip.bytes[i] = wire[idx + i]; }
        idx += 4;
    } else if fam == SOCKET_ADDR_V6 {
        guard wire.len - idx >= 16 else { return false; }
        ip.family = core::IpFamily.V6;
        for i in 16 { ip.bytes[i] = wire[idx + i]; }
        idx += 16;
    } else {
        return false;
    }
    let port_u64, ok_p = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_p && port_u64 >= 1 && port_u64 <= 65535 else { return false; }
    guard ib::endpoint_addr_add_ip(addr, ip, port_u64 as u16) else { return false; }
    committed = true;
    return true;
}

// Decodes a postcard `EndpointAddr` (`32B id || seq<TransportAddr>`) advancing `idx`.
//
// Example:
//   decode_endpoint_addr_postcard_cursor(wire, idx) -> EndpointAddr { .. }, true
fn decode_endpoint_addr_postcard_cursor(wire: const u8[:], idx: i64&) -> ib::EndpointAddr, bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    guard idx >= 0 && wire.len - idx >= ib::ENDPOINT_ID_LEN else {
        return ib::EndpointAddr { .. }, false;
    }
    let id, ok_id = ib::parse_endpoint_id_bytes(wire[idx..idx + ib::ENDPOINT_ID_LEN]);
    guard ok_id else { return ib::EndpointAddr { .. }, false; }
    idx += ib::ENDPOINT_ID_LEN;

    let count, ok_cnt = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_cnt && count <= BLOB_TICKET_MAX_ADDRS else {
        return ib::EndpointAddr { .. }, false;
    }
    var addr = ib::EndpointAddr { id: id, .. };
    for _ in count as i64 {
        let kind, ok_k = ir::decode_postcard_uvarint_cursor(wire, idx);
        guard ok_k else { return ib::EndpointAddr { .. }, false; }
        if kind == TRANSPORT_ADDR_RELAY {
            let r_str, ok_rs = decode_postcard_string_cursor(wire, idx);
            guard ok_rs && ib::endpoint_addr_add_relay(addr, r_str) else {
                return ib::EndpointAddr { .. }, false;
            }
        } else if kind == TRANSPORT_ADDR_IP {
            guard decode_ip_port_postcard_cursor(wire, idx, addr) else {
                return ib::EndpointAddr { .. }, false;
            }
        } else {
            return ib::EndpointAddr { .. }, false;
        }
    }
    committed = true;
    return addr, true;
}

fn blob_format_to_tag(fmt: BlobFormat) -> u64 {
    return match fmt {
        Raw => 0,
        HashSeq => 1,
    };
}

fn blob_format_from_tag(tag: u64) -> BlobFormat, bool {
    if tag == 0 { return BlobFormat.Raw, true; }
    if tag == 1 { return BlobFormat.HashSeq, true; }
    return BlobFormat.Raw, false;
}

// Encodes a `BlobTicket` into `<"blob"><base32_nopad(postcard(V0))>` into `out`.
fn format_blob_ticket<B>(ticket: const BlobTicket&, out: B&) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(ticket.addr.id.bytes[..]);
    guard ok_id else { return false; }

    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var wire: u8[..2048] = [];
    guard ir::encode_postcard_uvarint(TICKET_VARIANT_V0, wire) else { return false; }
    guard encode_endpoint_addr_postcard(ticket.addr, wire) else { return false; }
    guard ir::encode_postcard_uvarint(blob_format_to_tag(ticket.format), wire) else {
        return false;
    }
    guard wire.try_append(ticket.hash.bytes[..]) else { return false; }
    guard out.try_append(BLOB_TICKET_PREFIX) && encode_base32_nopad(wire[..], out) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses a serialized `blob...` ticket string into a validated `BlobTicket`.
//
// Example:
//   parse_blob_ticket("blobaa...") -> BlobTicket { .. }, true
fn parse_blob_ticket(raw: const u8[:]) -> BlobTicket, bool {
    let b32, ok_pfx = raw.strip_prefix(BLOB_TICKET_PREFIX);
    guard ok_pfx && b32.len > 0 && b32.len <= 4096 else {
        return BlobTicket { .. }, false;
    }
    var wire: u8[..2048] = [];
    guard decode_base32_nopad(b32, wire) else { return BlobTicket { .. }, false; }

    var idx: i64 = 0;
    let ver, ok_v = ir::decode_postcard_uvarint_cursor(wire[..], idx);
    guard ok_v && ver == TICKET_VARIANT_V0 else { return BlobTicket { .. }, false; }

    let addr, ok_addr = decode_endpoint_addr_postcard_cursor(wire[..], idx);
    guard ok_addr else { return BlobTicket { .. }, false; }

    let fmt_tag, ok_ft = ir::decode_postcard_uvarint_cursor(wire[..], idx);
    let fmt, ok_fmt = blob_format_from_tag(fmt_tag);
    guard ok_ft && ok_fmt else { return BlobTicket { .. }, false; }

    guard wire.len - idx == BLOB_HASH_LEN else { return BlobTicket { .. }, false; }
    var hash = BlobHash { .. };
    for i in BLOB_HASH_LEN { hash.bytes[i] = wire[idx + i]; }

    return BlobTicket { addr: addr, format: fmt, hash: hash }, true;
}

// Encodes an `EndpointAddr` into `<"endpoint"><base32_nopad(postcard(V0))>` into `out`.
fn format_endpoint_ticket<B>(addr: const ib::EndpointAddr&, out: B&) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(addr.id.bytes[..]);
    guard ok_id else { return false; }

    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };

    var wire: u8[..2048] = [];
    guard ir::encode_postcard_uvarint(TICKET_VARIANT_V0, wire) else { return false; }
    guard encode_endpoint_addr_postcard(addr, wire) else { return false; }
    guard out.try_append(ENDPOINT_TICKET_PREFIX) && encode_base32_nopad(wire[..], out) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses a serialized `endpoint...` ticket string into a validated `EndpointAddr`.
//
// Example:
//   parse_endpoint_ticket("endpointaa...") -> EndpointAddr { .. }, true
fn parse_endpoint_ticket(raw: const u8[:]) -> ib::EndpointAddr, bool {
    let b32, ok_pfx = raw.strip_prefix(ENDPOINT_TICKET_PREFIX);
    guard ok_pfx && b32.len > 0 && b32.len <= 4096 else {
        return ib::EndpointAddr { .. }, false;
    }
    var wire: u8[..2048] = [];
    guard decode_base32_nopad(b32, wire) else { return ib::EndpointAddr { .. }, false; }

    var idx: i64 = 0;
    let ver, ok_v = ir::decode_postcard_uvarint_cursor(wire[..], idx);
    guard ok_v && ver == TICKET_VARIANT_V0 else { return ib::EndpointAddr { .. }, false; }

    let addr, ok_addr = decode_endpoint_addr_postcard_cursor(wire[..], idx);
    guard ok_addr && idx == wire.len else { return ib::EndpointAddr { .. }, false; }
    return addr, true;
}
