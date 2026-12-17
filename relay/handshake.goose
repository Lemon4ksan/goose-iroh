// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Handshake wire codecs (postcard), BLAKE3 challenge signing, and TLS keying-material auth
// for `iroh-relay` v1/v2/v3 (`vendor/iroh/iroh-relay/src/protos/handshake.rs`).
namespace iroh_relay;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import .proto;

namespace core = wing_core;
namespace ib = iroh_base;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// Domain separation strings (`iroh-relay/src/protos/handshake.rs` lines 51-59).
const RELAY_DOMAIN_CHALLENGE_V1:  const u8[:] = "iroh-relay handshake v1 challenge signature";
const RELAY_DOMAIN_CHALLENGE_V3:  const u8[:] = "iroh-relay handshake v3 challenge signature";
const RELAY_TLS_EXPORT_LABEL:     const u8[:] = "iroh-relay handshake v1";
const RELAY_CHALLENGE_LEN:        i64         = 16;
const RELAY_SIG_LEN:              i64         = 64;
const RELAY_KEY_MATERIAL_LEN:     i64         = 32;
const RELAY_EXPORT_MSG_LEN:       i64         = 16;
const RELAY_EXPORT_SUFFIX_LEN:    i64         = 16;
const RELAY_AUTH_REASON_MAX:      i64         = 512;
const RELAY_POSTCARD_U64_MAX_LEN: i64         = 10;

// Encodes an unsigned integer into Postcard LEB128 `varint` format (`wire-format.md`).
fn encode_postcard_uvarint<B>(val: u64, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    var rem = val;
    while true {
        var b = (rem & 0x7F) as u8;
        rem >>= 7;
        if rem != 0 { b |= 0x80; }
        guard out.try_push(b) else { return false; }
        if rem == 0 { break; }
    }
    committed = true;
    return true;
}

fn step_uvarint_byte(b: u8, i: i64, val: u64&) -> bool, bool {
    if i == 9 && b > 1 { return false, false; }
    val |= ((b & 0x7F) as u64) << ((i * 7) as u64);
    return (b & 0x80) == 0, true;
}

// Decodes a Postcard unsigned LEB128 `u64` varint (at most 10 bytes), rolling back `idx` on error.
//
// Example:
//   wire = [0x80, 0x80, 0x01], idx = 0 -> returns (16384, true), idx = 3
fn decode_postcard_uvarint_cursor(wire: const u8[:], idx: i64&) -> u64, bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };
    var pos = idx;
    guard pos >= 0 else { return 0, false; }

    var val = 0 as u64;
    for i in RELAY_POSTCARD_U64_MAX_LEN {
        guard pos < wire.len else { return 0, false; }
        let b = wire[pos];
        pos += 1;
        let done, ok = step_uvarint_byte(b, i, val);
        guard ok else { return 0, false; }
        if done { idx = pos; committed = true; return val, true; }
    }
    return 0, false;
}

// Derives the 32-byte BLAKE3 message digest signed for a relay handshake challenge.
// Non-empty `relay_canonical_url` enables `iroh-relay-v3` URL-bound challenge signing.
fn relay_challenge_digest(
    challenge:           const u8[16]&,
    relay_canonical_url: const u8[:] = "",
) -> u8[32] {
    if relay_canonical_url.len == 0 {
        return core::blake3_derive_key(RELAY_DOMAIN_CHALLENGE_V1, challenge[..]);
    }
    var h = core::blake3_hasher_new_derive_key(RELAY_DOMAIN_CHALLENGE_V3);
    defer core::zeroize_blake3_hasher(h);
    core::blake3_update(h, challenge[..]);
    core::blake3_update(h, relay_canonical_url);
    return core::blake3_finalize(h);
}

// Encodes `ServerChallenge` frame: `[tag 0x00][16B challenge]`.
fn encode_server_challenge_frame(challenge: const u8[16]&, out: u8[>..]&) -> bool {
    out.clear();
    guard append_relay_varint_tag(RELAY_TAG_SERVER_CHALLENGE, out) else { out.clear(); return false; }
    out.append(challenge[..]);
    return true;
}

// Decodes a `ServerChallenge` binary WebSocket handshake frame.
//
// Example:
//   wire = [0x00, 1..16] -> returns true with `out_challenge = [1..16]`
fn decode_server_challenge_frame(wire: const u8[:], out_challenge: u8[16]&) -> bool {
    var idx: i64 = 0;
    let typ, ok_t = parse_relay_frame_type(wire, idx);
    guard ok_t && typ == RelayFrameType.ServerChallenge else { return false; }
    guard idx >= 0 && idx <= wire.len else { return false; }
    let rem = wire[idx..];
    guard rem.len == RELAY_CHALLENGE_LEN else { return false; }
    for i in RELAY_CHALLENGE_LEN { out_challenge[i] = rem[i]; }
    return true;
}

// Encodes `ClientAuth` frame: `[tag 0x01][32B pubkey][0x40][64B signature]`.
fn encode_client_auth_frame(id: const ib::EndpointId&, sig: const u8[64]&, out: u8[>..]&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    var buf: u8[..128] = [];
    defer core::secure_zeroize_slice(buf[..]);
    guard rfc::encode_varint(RELAY_TAG_CLIENT_AUTH, buf) else { return false; }
    guard buf.try_append(id.bytes[..]) && encode_postcard_uvarint(64, buf) else { return false; }
    guard buf.try_append(sig[..]) else { return false; }
    out.append(buf[..]);
    committed = true;
    return true;
}

// Signs `challenge` (optionally URL-bound for v3) and writes a `ClientAuth` frame.
fn sign_client_auth_frame(
    sk:                  const ib::SecretKey&,
    challenge:           const u8[16]&,
    relay_canonical_url: const u8[:],
    out:                 u8[>..]&,
) -> bool {
    var digest = relay_challenge_digest(challenge, relay_canonical_url);
    defer core::secure_zeroize_32(digest);
    let pub_id = ib::secret_key_public(sk);
    let sig = ib::secret_key_sign(sk, digest[..]);
    return encode_client_auth_frame(pub_id, sig, out);
}

// Parses `<32B id><uvarint 64><64B sig>` at `wire[idx..]`, advancing `idx` past the signature.
//
// Example:
//   wire = [<32B id>, 0x40, <64B sig>], idx = 0 -> returns true, idx = 97
fn decode_auth_id_and_sig(
    wire: const u8[:], idx: i64&, out_id: ib::EndpointId&, out_sig: u8[64]&,
) -> bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };
    var pos = idx;
    guard pos >= 0 && pos <= wire.len else { return false; }
    let id_tail = wire[pos..];
    guard id_tail.len >= ib::ENDPOINT_ID_LEN else { return false; }
    let id, ok_pk = ib::parse_endpoint_id_bytes(id_tail[..ib::ENDPOINT_ID_LEN]);
    guard ok_pk else { return false; }
    pos += ib::ENDPOINT_ID_LEN;

    let sig_len, ok_slen = decode_postcard_uvarint_cursor(wire, pos);
    guard ok_slen && sig_len == (RELAY_SIG_LEN as u64) && pos >= 0 && pos <= wire.len else {
        return false;
    }
    let sig_tail = wire[pos..];
    guard sig_tail.len >= RELAY_SIG_LEN else { return false; }
    for i in RELAY_SIG_LEN { out_sig[i] = sig_tail[i]; }
    idx = pos + RELAY_SIG_LEN;
    out_id = id;
    committed = true;
    return true;
}

// Decodes a `ClientAuth` binary WebSocket handshake frame.
//
// Example:
//   wire = [0x01, <32B id>, 0x40, <64B sig>] -> returns true
fn decode_client_auth_frame(wire: const u8[:], out_id: ib::EndpointId&, out_sig: u8[64]&) -> bool {
    var idx: i64 = 0;
    let typ, ok_t = parse_relay_frame_type(wire, idx);
    guard ok_t && typ == RelayFrameType.ClientAuth else { return false; }
    return decode_auth_id_and_sig(wire, idx, out_id, out_sig) && idx == wire.len;
}

// Decodes and cryptographically verifies a `ClientAuth` frame against `challenge` and URL scope.
fn verify_client_auth_frame(
    wire:                const u8[:],
    challenge:           const u8[16]&,
    relay_canonical_url: const u8[:],
    out_id:              ib::EndpointId&,
) -> bool {
    var id = ib::EndpointId { .. };
    var sig: u8[64] = [0; 64];
    guard decode_client_auth_frame(wire, id, sig) else { return false; }
    var digest = relay_challenge_digest(challenge, relay_canonical_url);
    defer core::secure_zeroize_32(digest);
    guard ib::endpoint_id_verify(id, digest[..], sig[..]) else { return false; }
    out_id = id;
    return true;
}

fn encode_server_confirms_auth_frame(out: u8[>..]&) -> bool {
    out.clear();
    guard append_relay_varint_tag(RELAY_TAG_SERVER_CONFIRMS_AUTH, out) else { out.clear(); return false; }
    return true;
}

// Decodes a `ServerConfirmsAuth` frame (`[0x02]`).
//
// Example:
//   wire = [0x02] -> returns true
fn decode_server_confirms_auth_frame(wire: const u8[:]) -> bool {
    var idx: i64 = 0;
    let typ, ok_t = parse_relay_frame_type(wire, idx);
    return ok_t && typ == RelayFrameType.ServerConfirmsAuth && idx == wire.len;
}

fn encode_server_denies_auth_frame(reason: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    guard reason.len <= RELAY_AUTH_REASON_MAX && core::validate_utf8(reason) else { return false; }
    var hdr: u8[..16] = [];
    guard rfc::encode_varint(RELAY_TAG_SERVER_DENIES_AUTH, hdr) &&
        encode_postcard_uvarint(reason.len as u64, hdr) else {
        return false;
    }
    out.append(hdr[..]);
    out.append(reason);
    committed = true;
    return true;
}

// Decodes `[varint(len)][UTF-8 reason]` tail from `tail` into `out_reason`.
//
// Example:
//   tail = [0x06, "denied"] -> returns true, out_reason = "denied"
fn decode_denies_reason_body(tail: const u8[:], out_reason: u8[..512]&) -> bool {
    var idx: i64 = 0;
    let rlen, ok_len = decode_postcard_uvarint_cursor(tail, idx);
    guard ok_len && rlen <= (RELAY_AUTH_REASON_MAX as u64) else { return false; }
    let pos = idx;
    guard pos >= 0 && pos <= tail.len && tail.len - pos == (rlen as i64) else { return false; }
    let msg = tail[pos..];
    return core::validate_utf8(msg) && out_reason.try_set(msg);
}

// Decodes a `ServerDeniesAuth` frame (`[0x03][varint(len)][UTF-8 reason]`).
//
// Example:
//   wire = [0x03, 0x06, "denied"] -> returns true, out_reason = "denied"
fn decode_server_denies_auth_frame(wire: const u8[:], out_reason: u8[..512]&) -> bool {
    out_reason.clear();
    var committed = false;
    defer if !committed { out_reason.clear(); };
    var idx: i64 = 0;
    let typ, ok_t = parse_relay_frame_type(wire, idx);
    let pos = idx;
    guard ok_t && typ == RelayFrameType.ServerDeniesAuth && pos >= 0 && pos <= wire.len else {
        return false;
    }
    guard decode_denies_reason_body(wire[pos..], out_reason) else { return false; }
    committed = true;
    return true;
}

// Encodes `KeyMaterialClientAuth` (`[32B pk][0x40][64B sig][16B suffix]`) as `BASE64URL_NOPAD`.
fn encode_key_material_auth_value(
    id:      const ib::EndpointId&,
    sig:     const u8[64]&,
    suffix:  const u8[16]&,
    out_hdr: u8[..256]&,
) -> bool {
    out_hdr.clear();
    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out_hdr[..]); out_hdr.clear(); };

    var raw: u8[..128] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard raw.try_append(id.bytes[..]) && encode_postcard_uvarint(64, raw) &&
        raw.try_append(sig[..]) && raw.try_append(suffix[..]) else {
        return false;
    }
    core::base64url_encode(raw[..], out_hdr);
    guard out_hdr.len > 0 else { return false; }
    committed = true;
    return true;
}

// Decodes a `BASE64URL_NOPAD` `x-iroh-relay-client-auth-v1` header value.
//
// Example:
//   hdr_val = base64url([32B pk, 0x40, 64B sig, 16B suffix]) -> returns true
fn decode_key_material_auth_value(
    hdr_val: const u8[:], out_id: ib::EndpointId&, out_sig: u8[64]&, out_suffix: u8[16]&,
) -> bool {
    guard hdr_val.len > 0 && hdr_val.len <= 256 && !hdr_val.contains_byte('=') else { return false; }
    var raw: u8[..256] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard core::base64url_decode(hdr_val, raw) else { return false; }

    var idx: i64 = 0;
    var id = ib::EndpointId { .. };
    guard decode_auth_id_and_sig(raw[..], idx, id, out_sig) else { return false; }
    let suf_off = idx;
    guard suf_off >= 0 && suf_off <= raw.len else { return false; }
    let suf = raw[suf_off..];
    guard suf.len == RELAY_EXPORT_SUFFIX_LEN else { return false; }
    for i in RELAY_EXPORT_SUFFIX_LEN { out_suffix[i] = suf[i]; }
    out_id = id;
    return true;
}

// Builds `x-iroh-relay-client-auth-v1` header value from a live TLS 1.3 slot via RFC 5705 export.
fn build_key_material_auth_header_value(
    sk:              const ib::SecretKey&,
    tls_cipher_slot: u16,
    out_hdr_val:     u8[..256]&,
) -> bool {
    let pub_id = ib::secret_key_public(sk);
    var km: u8[..256] = [];
    defer core::secure_zeroize_slice(km[..]);
    guard tls::session_export_keying_material(
        tls_cipher_slot,
        RELAY_TLS_EXPORT_LABEL,
        pub_id.bytes[..],
        RELAY_KEY_MATERIAL_LEN as u16,
        km,
    ) else {
        return false;
    }
    guard km.len == RELAY_KEY_MATERIAL_LEN else { return false; }
    var suffix: u8[16] = [0; 16];
    defer core::secure_zeroize_16(suffix);
    for i in RELAY_EXPORT_SUFFIX_LEN { suffix[i] = km[RELAY_EXPORT_MSG_LEN + i]; }
    let sig = ib::secret_key_sign(sk, km[..RELAY_EXPORT_MSG_LEN]);
    return encode_key_material_auth_value(pub_id, sig, suffix, out_hdr_val);
}

// Verifies `x-iroh-relay-client-auth-v1` against a server TLS 1.3 slot's exported keying material.
fn verify_key_material_auth_header_value(
    hdr_val:         const u8[:],
    tls_cipher_slot: u16,
    out_id:          ib::EndpointId&,
) -> bool {
    var id = ib::EndpointId { .. };
    var sig:    u8[64] = [0; 64];
    var suffix: u8[16] = [0; 16];
    defer core::secure_zeroize_16(suffix);
    guard decode_key_material_auth_value(hdr_val, id, sig, suffix) else { return false; }

    var km: u8[..256] = [];
    defer core::secure_zeroize_slice(km[..]);
    guard tls::session_export_keying_material(
        tls_cipher_slot,
        RELAY_TLS_EXPORT_LABEL,
        id.bytes[..],
        RELAY_KEY_MATERIAL_LEN as u16,
        km,
    ) else {
        return false;
    }
    guard km.len == RELAY_KEY_MATERIAL_LEN else { return false; }
    guard core::ct_eq_bytes(km[RELAY_EXPORT_MSG_LEN..RELAY_KEY_MATERIAL_LEN], suffix[..]) else {
        return false;
    }
    guard ib::endpoint_id_verify(id, km[..RELAY_EXPORT_MSG_LEN], sig[..]) else { return false; }
    out_id = id;
    return true;
}
