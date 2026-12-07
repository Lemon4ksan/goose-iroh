// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pkarr (Public Key Addressable Resource Records) BEP44 signed DNS packets
// and HTTP relay PUT/GET client for sovereign EndpointId publishing/resolution.
namespace iroh_lookup;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import base.endpoint_id;
import .attrs;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace ib = iroh_base;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const N0_DNS_PKARR_RELAY_PROD:    const u8[:] = "https://dns.iroh.link/pkarr";
const N0_DNS_PKARR_RELAY_STAGING: const u8[:] = "https://staging-dns.iroh.link/pkarr";
const PKARR_HEADER_SIZE:          i64         = 104;  // 32 pubkey + 64 sig + 8 BE timestamp
const PKARR_RELAY_HEADER_SIZE:    i64         = 72;   // 64 sig + 8 BE timestamp
const PKARR_MAX_DNS_SIZE:         i64         = 1000; // Pkarr spec DNS packet limit
const PKARR_MAX_PACKET_SIZE:      i64         = 1104; // PKARR_HEADER_SIZE + PKARR_MAX_DNS_SIZE

// Signed Pkarr DNS response packet (<32 pubkey><64 sig><8 BE timestamp_us><DNS <= 1000B>).
struct PkarrSignedPacket {
    public_key:   ib::EndpointId = ib::EndpointId { .. },
    signature:    u8[64]         = [0; 64],
    timestamp_us: u64            = 0,
    dns_packet:   u8[..1000]     = [],
}

// Configuration for HTTP(S) Pkarr relay publish and resolve operations.
struct PkarrRelayConfig {
    relay_url:           u8[..256]  = "https://dns.iroh.link/pkarr",
    custom_ca_der:       u8[..4096] = [],
    allow_loopback_ssrf: bool       = false,
    allow_insecure_tls:  bool       = false,
    timeout_ms:          u32        = 10000,
}

// Shared TLS/SSRF HTTP session settings for Pkarr and DoH lookups.
struct LookupTlsOpts {
    custom_ca_der:       u8[..4096] = [],
    allow_loopback_ssrf: bool       = false,
    allow_insecure_tls:  bool       = false,
    timeout_ms:          u32        = 5000,
}

fn init_lookup_http_session(opts: const LookupTlsOpts&, sess: client::Session&) -> bool {
    sess.connect_timeout_ms = opts.timeout_ms;
    sess.read_timeout_ms = opts.timeout_ms;
    sess.timeout_ms = opts.timeout_ms;
    sess.tls_backend = tls::TlsBackendKind.PureGoose;
    sess.set_allow_loopback_ssrf(opts.allow_loopback_ssrf);
    if opts.custom_ca_der.len > 0 {
        sess.set_tls_use_system_roots(false);
        guard tls::add_trust_anchor_cert_der(sess.trust_store, opts.custom_ca_der[..]) else {
            return false;
        }
    } else if opts.allow_insecure_tls {
        sess.set_tls_use_system_roots(false);
        sess.insecure_skip_verify = true;
    }
    return true;
}

// Returns current UTC epoch timestamp in microseconds for monotonic Pkarr seq ordering.
fn pkarr_timestamp_now_us() -> u64 {
    let us = core::unix_micro(core::now());
    return if us > 0 { us as u64 } else { 0 };
}

// Encodes BEP44 mutable item signable bytes: `3:seqi<timestamp_us>e1:v<len>:<dns_packet>`.
fn pkarr_format_signable<B>(timestamp_us: u64, dns_packet: const u8[:], out: B&) -> bool {
    guard dns_packet.len <= PKARR_MAX_DNS_SIZE else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var hdr: u8[..64] = [];
    format(hdr, "3:seqi", timestamp_us, "e1:v", dns_packet.len, ":");
    guard out.try_append(hdr[..]) && out.try_append(dns_packet) else { return false; }
    committed = true;
    return true;
}

fn build_pkarr_owner_name<B>(id: const ib::EndpointId&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(IROH_TXT_NAME) && out.try_push('.') else { return false; }
    guard ib::format_z32(id, out) else { return false; }
    committed = true;
    return true;
}

// Builds, compresses, and signs a `PkarrSignedPacket` containing `info` TXT records under `_iroh.<z32>`.
fn pkarr_sign_endpoint_info(
    sk:           const ib::SecretKey&,
    info:         const EndpointInfo&,
    ttl:          u32,
    timestamp_us: u64,
    out_pkt:      PkarrSignedPacket&,
) -> bool {
    let pub_id = ib::secret_key_public(sk);
    var owner: u8[..128] = [];
    guard build_pkarr_owner_name(pub_id, owner) else { return false; }

    var txt_list = TxtStringList { .. };
    guard endpoint_info_to_txt_strings(info, txt_list) else { return false; }

    var dns_wire: u8[..1000] = [];
    guard build_txt_dns_packet(owner[..], txt_list, ttl, 0, true, dns_wire) else {
        return false;
    }
    var signable: u8[..1088] = [];
    guard pkarr_format_signable(timestamp_us, dns_wire[..], signable) else { return false; }

    out_pkt.public_key = pub_id;
    out_pkt.signature = ib::secret_key_sign(sk, signable[..]);
    out_pkt.timestamp_us = timestamp_us;
    return out_pkt.dns_packet.try_set(dns_wire[..]);
}

// Verifies the Ed25519 BEP44 signature of `pkt` against its `public_key` and `dns_packet`.
fn pkarr_verify_signed_packet(pkt: const PkarrSignedPacket&) -> bool {
    guard pkt.dns_packet.len <= PKARR_MAX_DNS_SIZE else { return false; }
    var signable: u8[..1088] = [];
    guard pkarr_format_signable(pkt.timestamp_us, pkt.dns_packet[..], signable) else {
        return false;
    }
    return ib::endpoint_id_verify(pkt.public_key, signable[..], pkt.signature[..]);
}

fn write_sig_ts_dns<B>(pkt: const PkarrSignedPacket&, out: B&) -> bool {
    var ts_be: u8[8] = [0; 8];
    core::write_be_u64_at(ts_be[..], 0, pkt.timestamp_us);
    return out.try_append(pkt.signature[..]) &&
        out.try_append(ts_be[..]) &&
        out.try_append(pkt.dns_packet[..]);
}

// Serializes full Pkarr wire packet (`<32 pubkey><64 sig><8 BE ts><DNS <= 1000B>`).
fn pkarr_packet_to_bytes<B>(pkt: const PkarrSignedPacket&, out: B&) -> bool {
    guard pkt.dns_packet.len <= PKARR_MAX_DNS_SIZE else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(pkt.public_key.bytes[..]) && write_sig_ts_dns(pkt, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses and cryptographically verifies a full `104..1104`-byte Pkarr signed packet.
//
// Example:
//   pkarr_packet_from_bytes(wire[..]) -> PkarrSignedPacket { .. }, true
fn pkarr_packet_from_bytes(raw: const u8[:]) -> PkarrSignedPacket, bool {
    guard raw.len >= PKARR_HEADER_SIZE && raw.len <= PKARR_MAX_PACKET_SIZE else {
        return PkarrSignedPacket { .. }, false;
    }
    let pk, ok_pk = ib::parse_endpoint_id_bytes(raw[..32]);
    guard ok_pk else { return PkarrSignedPacket { .. }, false; }
    return pkarr_packet_from_relay_payload(pk, raw[32..]);
}

// Serializes the HTTP relay PUT/GET body (`<64 sig><8 BE timestamp><DNS <= 1000B>`).
fn pkarr_packet_to_relay_payload<B>(pkt: const PkarrSignedPacket&, out: B&) -> bool {
    guard pkt.dns_packet.len <= PKARR_MAX_DNS_SIZE else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard write_sig_ts_dns(pkt, out) else { return false; }
    committed = true;
    return true;
}

// Parses and verifies a Pkarr HTTP relay payload (`<64 sig><8 BE ts><DNS>`) for `id`.
//
// Example:
//   pkarr_packet_from_relay_payload(id, body[..]) -> PkarrSignedPacket { .. }, true
fn pkarr_packet_from_relay_payload(id: const ib::EndpointId&, payload: const u8[:]) -> PkarrSignedPacket, bool {
    guard payload.len >= PKARR_RELAY_HEADER_SIZE &&
        payload.len <= PKARR_RELAY_HEADER_SIZE + PKARR_MAX_DNS_SIZE else {
        return PkarrSignedPacket { .. }, false;
    }
    var pkt = PkarrSignedPacket {
        public_key:   id,
        timestamp_us: core::read_be_u64(payload, 64),
        ..
    };
    for i in 64 { pkt.signature[i] = payload[i]; }
    guard pkt.dns_packet.try_set(payload[PKARR_RELAY_HEADER_SIZE..]) else {
        return PkarrSignedPacket { .. }, false;
    }
    guard pkarr_verify_signed_packet(pkt) else { return PkarrSignedPacket { .. }, false; }
    return pkt, true;
}

// Verifies and extracts `EndpointInfo` TXT attributes from a signed Pkarr packet.
//
// Example:
//   pkarr_extract_endpoint_info(pkt, info) -> true
fn pkarr_extract_endpoint_info(pkt: const PkarrSignedPacket&, out: EndpointInfo&) -> bool {
    guard pkarr_verify_signed_packet(pkt) else { return false; }
    var owner: u8[..128] = [];
    guard build_pkarr_owner_name(pkt.public_key, owner) else { return false; }
    var vals = TxtStringList { .. };
    var rcode: u8 = 0;
    guard extract_txt_dns_records(pkt.dns_packet[..], owner[..], vals, rcode) else {
        return false;
    }
    guard rcode == rfc::DNS_RCODE_NOERROR else { return false; }
    return parse_iroh_txt_strings(pkt.public_key, vals, out);
}

fn build_pkarr_relay_target_url(
    base_url: const u8[:],
    id:       const ib::EndpointId&,
    out_url:  u8[..384]&,
) -> bool {
    out_url.clear();
    guard base_url.len > 0 else { return false; }
    guard out_url.try_append(base_url) else { return false; }
    if base_url[base_url.len - 1] != '/' {
        guard out_url.try_push('/') else { return false; }
    }
    return ib::format_z32(id, out_url);
}

fn pkarr_tls_opts(cfg: const PkarrRelayConfig&) -> LookupTlsOpts {
    return LookupTlsOpts {
        custom_ca_der:       cfg.custom_ca_der,
        allow_loopback_ssrf: cfg.allow_loopback_ssrf,
        allow_insecure_tls:  cfg.allow_insecure_tls,
        timeout_ms:          cfg.timeout_ms,
    };
}

// Publishes a verified `PkarrSignedPacket` to an HTTP(S) Pkarr relay (`PUT <relay>/<z32>`).
fn pkarr_relay_publish(
    cfg:        const PkarrRelayConfig&,
    pkt:        const PkarrSignedPacket&,
    out_status: i32&,
) -> bool {
    out_status = 0;
    var payload: u8[..1072] = [];
    guard pkarr_packet_to_relay_payload(pkt, payload) else { return false; }
    var target: u8[..384] = [];
    guard build_pkarr_relay_target_url(cfg.relay_url[..], pkt.public_key, target) else {
        return false;
    }
    var sess = client::new_session();
    defer sess.close();
    let opts = pkarr_tls_opts(cfg);
    guard init_lookup_http_session(opts, sess) else { return false; }

    let resp, err = sess.put(target[..]) { req =>
        req.set_header("Content-Type", "application/octet-stream");
        let _ = req.body.try_set(payload[..]);
    };
    guard http::ok(err) else { return false; }
    out_status = resp.status_code;
    return resp.status_code >= 200 && resp.status_code < 300;
}

// Resolves and cryptographically verifies a `PkarrSignedPacket` via HTTP(S) `GET <relay>/<z32>`.
fn pkarr_relay_resolve(
    cfg:        const PkarrRelayConfig&,
    id:         const ib::EndpointId&,
    out_pkt:    PkarrSignedPacket&,
    out_status: i32&,
) -> bool {
    out_status = 0;
    var target: u8[..384] = [];
    guard build_pkarr_relay_target_url(cfg.relay_url[..], id, target) else { return false; }
    var sess = client::new_session();
    defer sess.close();
    let opts = pkarr_tls_opts(cfg);
    guard init_lookup_http_session(opts, sess) else { return false; }

    let resp, err = sess.get(target[..]);
    guard http::ok(err) else { return false; }
    out_status = resp.status_code;
    guard resp.status_code >= 200 && resp.status_code < 300 else { return false; }
    let parsed, ok_pkt = pkarr_packet_from_relay_payload(id, resp.body[..]);
    guard ok_pkt else { return false; }
    out_pkt = parsed;
    return true;
}
