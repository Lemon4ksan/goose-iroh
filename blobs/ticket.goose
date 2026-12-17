// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Blob hash formatting and postcard + RFC 4648 base32 `BlobTicket` / `EndpointTicket` codecs.
namespace iroh_blobs;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import relay.handshake;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ir = iroh_relay;

const BLOB_HASH_LEN:          i64         = 32;
const BLOB_TICKET_PREFIX:     const u8[:] = "blob";
const ENDPOINT_TICKET_PREFIX: const u8[:] = "endpoint";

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
    var rem = hex_str;
    for i in BLOB_HASH_LEN {
        guard rem.len >= 2 else { return BlobHash { .. }, false; }
        let byte_val, ok = core::parse_u8_hex(rem[..2]);
        guard ok else { return BlobHash { .. }, false; }
        out.bytes[i] = byte_val;
        rem = rem[2..];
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

fn base32_std_char(val: u32) -> u8 {
    let v = val & 31;
    return if v < 26 { 'a' + (v as u8) } else { '2' + ((v - 26) as u8) };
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
            guard out.try_push(base32_std_char(acc >> (bits as u32))) else { return false; }
        }
    }
    if bits > 0 {
        guard out.try_push(base32_std_char(acc << ((5 - bits) as u32))) else { return false; }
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
    guard ok_len && slen <= (BLOB_TICKET_MAX_WIRE as u64) else { return wire[..0], false; }
    let cur = idx;
    let n = slen as i64;
    guard cur >= 0 && cur <= wire.len else { return wire[..0], false; }
    let tail = wire[cur..];
    guard n >= 0 && n <= tail.len else { return wire[..0], false; }
    idx = cur + n;
    committed = true;
    return tail[..n], true;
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

    let total_addrs = (addr.relay_urls.len + addr.ip_addrs.len) as u64;
    guard out.try_append(addr.id.bytes[..]) && ir::encode_postcard_uvarint(total_addrs, out) else {
        return false;
    }
    for &rurl in addr.relay_urls {
        guard ir::encode_postcard_uvarint(TRANSPORT_ADDR_RELAY, out) &&
            encode_postcard_string(rurl.raw[..], out) else {
            return false;
        }
    }
    for &ip_addr in addr.ip_addrs {
        guard encode_ip_port_postcard(ip_addr, out) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes a postcard `IpAddr` (`0` = 4-byte IPv4, `1` = 16-byte IPv6), rolling back `idx` on error.
//
// Example:
//   wire = [0x00, 127, 0, 0, 1], idx = 0 -> returns (IpAddr(127.0.0.1), true), idx = 5
fn decode_postcard_ip_cursor(wire: const u8[:], idx: i64&) -> core::IpAddr, bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let fam, ok_fam = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_fam && (fam == SOCKET_ADDR_V4 || fam == SOCKET_ADDR_V6) else {
        return core::IpAddr { .. }, false;
    }
    let is_v4 = fam == SOCKET_ADDR_V4;
    let want: i64 = if is_v4 { 4 } else { 16 };
    let cur = idx;
    guard cur >= 0 && cur <= wire.len else { return core::IpAddr { .. }, false; }
    let tail = wire[cur..];
    guard want <= 16 && tail.len >= want else { return core::IpAddr { .. }, false; }
    var ip = core::IpAddr {
        family: if is_v4 { core::IpFamily.V4 } else { core::IpFamily.V6 }, ..
    };
    for i in want { ip.bytes[i] = tail[i]; }
    idx = cur + want;
    committed = true;
    return ip, true;
}

// Decodes a postcard `SocketAddr` (`V4`/`V6` + varint port) and appends to `addr`.
//
// Example:
//   wire = [0x00, 127, 0, 0, 1, 0x90, 0x01], idx = 0 -> returns true, idx = 7
fn decode_ip_port_postcard_cursor(wire: const u8[:], idx: i64&, addr: ib::EndpointAddr&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let ip, ok_ip = decode_postcard_ip_cursor(wire, idx);
    guard ok_ip else { return false; }
    let port_u64, ok_p = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_p && port_u64 >= 1 && port_u64 <= 65535 else { return false; }
    guard ib::endpoint_addr_add_ip(addr, ip, port_u64 as u16) else { return false; }
    committed = true;
    return true;
}

// Decodes one postcard `TransportAddr` entry and appends it to `addr`, rolling back `idx` on error.
//
// Example:
//   decode_transport_addr_cursor(wire, idx, addr) -> true
fn decode_transport_addr_cursor(wire: const u8[:], idx: i64&, addr: ib::EndpointAddr&) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    let kind, ok_k = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_k else { return false; }
    if kind == TRANSPORT_ADDR_RELAY {
        let r_str, ok_rs = decode_postcard_string_cursor(wire, idx);
        guard ok_rs && ib::endpoint_addr_add_relay(addr, r_str) else { return false; }
    } else if kind == TRANSPORT_ADDR_IP {
        guard decode_ip_port_postcard_cursor(wire, idx, addr) else { return false; }
    } else {
        return false;
    }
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

    let cur = idx;
    guard cur >= 0 && cur <= wire.len else { return ib::EndpointAddr { .. }, false; }
    let tail = wire[cur..];
    guard tail.len >= ib::ENDPOINT_ID_LEN else { return ib::EndpointAddr { .. }, false; }
    let id, ok_id = ib::parse_endpoint_id_bytes(tail[..ib::ENDPOINT_ID_LEN]);
    guard ok_id else { return ib::EndpointAddr { .. }, false; }
    idx = cur + ib::ENDPOINT_ID_LEN;

    let count, ok_cnt = ir::decode_postcard_uvarint_cursor(wire, idx);
    guard ok_cnt && count <= BLOB_TICKET_MAX_ADDRS else { return ib::EndpointAddr { .. }, false; }
    var addr = ib::EndpointAddr { id: id, .. };
    for _ in count as i64 {
        guard decode_transport_addr_cursor(wire, idx, addr) else {
            return ib::EndpointAddr { .. }, false;
        }
    }
    committed = true;
    return addr, true;
}

fn encode_ticket_header_wire(addr: const ib::EndpointAddr&, wire: u8[..2048]&) -> bool {
    let _, ok_id = ib::parse_endpoint_id_bytes(addr.id.bytes[..]);
    guard ok_id && ir::encode_postcard_uvarint(TICKET_VARIANT_V0, wire) else { return false; }
    return encode_endpoint_addr_postcard(addr, wire);
}

fn emit_ticket_wire<B>(prefix: const u8[:], wire: const u8[:], out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    guard out.try_append(prefix) && encode_base32_nopad(wire, out) else { return false; }
    committed = true;
    return true;
}

// Strips `prefix`, decodes unpadded base32 into `wire`, and parses V0 `EndpointAddr`, returning `(addr, idx, ok)`.
//
// Example:
//   decode_ticket_prefix_wire(raw, "endpoint", wire) -> EndpointAddr { .. }, idx, true
fn decode_ticket_prefix_wire(
    raw: const u8[:], prefix: const u8[:], wire: u8[..2048]&,
) -> ib::EndpointAddr, i64, bool {
    let b32, ok_pfx = raw.strip_prefix(prefix);
    guard ok_pfx && b32.len > 0 && b32.len <= 4096 else { return ib::EndpointAddr { .. }, 0, false; }
    wire.clear();
    guard decode_base32_nopad(b32, wire) else { return ib::EndpointAddr { .. }, 0, false; }
    var idx: i64 = 0;
    let ver, ok_v = ir::decode_postcard_uvarint_cursor(wire[..], idx);
    guard ok_v && ver == TICKET_VARIANT_V0 else { return ib::EndpointAddr { .. }, 0, false; }
    let addr, ok_addr = decode_endpoint_addr_postcard_cursor(wire[..], idx);
    guard ok_addr else { return ib::EndpointAddr { .. }, 0, false; }
    return addr, idx, true;
}

// Encodes a `BlobTicket` into `<"blob"><base32_nopad(postcard(V0))>` into `out`.
fn format_blob_ticket<B>(ticket: const BlobTicket&, out: B&) -> bool {
    var wire: u8[..2048] = [];
    let fmt_tag: u64 = if ticket.format == BlobFormat.HashSeq { 1 } else { 0 };
    guard encode_ticket_header_wire(ticket.addr, wire) &&
        ir::encode_postcard_uvarint(fmt_tag, wire) && wire.try_append(ticket.hash.bytes[..]) else {
        return false;
    }
    return emit_ticket_wire(BLOB_TICKET_PREFIX, wire[..], out);
}

// Parses a serialized `blob...` ticket string into a validated `BlobTicket`.
//
// Example:
//   parse_blob_ticket("blobaa...") -> BlobTicket { .. }, true
fn parse_blob_ticket(raw: const u8[:]) -> BlobTicket, bool {
    var wire: u8[..2048] = [];
    let addr, idx, ok_addr = decode_ticket_prefix_wire(raw, BLOB_TICKET_PREFIX, wire);
    guard ok_addr else { return BlobTicket { .. }, false; }
    var cur = idx;
    let fmt_tag, ok_ft = ir::decode_postcard_uvarint_cursor(wire[..], cur);
    guard ok_ft && fmt_tag <= 1 && cur >= 0 && cur <= wire.len else {
        return BlobTicket { .. }, false;
    }
    let fmt = if fmt_tag == 1 { BlobFormat.HashSeq } else { BlobFormat.Raw };
    let tail = wire[cur..];
    guard tail.len == BLOB_HASH_LEN else { return BlobTicket { .. }, false; }
    var hash = BlobHash { .. };
    for i in BLOB_HASH_LEN { hash.bytes[i] = tail[i]; }
    return BlobTicket { addr: addr, format: fmt, hash: hash }, true;
}

// Encodes an `EndpointAddr` into `<"endpoint"><base32_nopad(postcard(V0))>` into `out`.
fn format_endpoint_ticket<B>(addr: const ib::EndpointAddr&, out: B&) -> bool {
    var wire: u8[..2048] = [];
    guard encode_ticket_header_wire(addr, wire) else { return false; }
    return emit_ticket_wire(ENDPOINT_TICKET_PREFIX, wire[..], out);
}

// Parses a serialized `endpoint...` ticket string into a validated `EndpointAddr`.
//
// Example:
//   parse_endpoint_ticket("endpointaa...") -> EndpointAddr { .. }, true
fn parse_endpoint_ticket(raw: const u8[:]) -> ib::EndpointAddr, bool {
    var wire: u8[..2048] = [];
    let addr, idx, ok_addr = decode_ticket_prefix_wire(raw, ENDPOINT_TICKET_PREFIX, wire);
    guard ok_addr && idx == wire.len else { return ib::EndpointAddr { .. }, false; }
    return addr, true;
}
