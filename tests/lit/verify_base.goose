// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of iroh EndpointId, base32hex DNS names, and RelayUrl bounds.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_BASE_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";

namespace core = wing_core;

fn test_snapshot_vector() {
    let zero_seed: u8[32] = [0; 32];
    let id = iroh_base::endpoint_id_from_seed(zero_seed);
    assert(id.bytes[0] == 0x3B && id.bytes[1] == 0x6A && id.bytes[31] == 0x29);

    var domain: u8[..65] = [];
    assert(iroh_base::format_dns_domain(id, domain));
    assert(domain[..] == "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid");

    let decoded, ok = iroh_base::parse_dns_domain(domain[..]);
    assert(ok);
    assert(core::ct_eq_bytes(decoded.bytes[..], id.bytes[..]));
}

fn test_negative_and_transactional_bounds() {
    let _, bad_len = iroh_base::parse_endpoint_id_bytes("short");
    assert(!bad_len);

    let bad_curve: u8[32] = [0xFF; 32];
    let _, ok_bad_curve = iroh_base::parse_endpoint_id_bytes(bad_curve[..]);
    assert(!ok_bad_curve);

    let zero_seed: u8[32] = [0; 32];
    let id = iroh_base::endpoint_id_from_seed(zero_seed);
    let parsed_ok_id, ok_raw = iroh_base::parse_endpoint_id_bytes(id.bytes[..]);
    assert(ok_raw && core::ct_eq_bytes(parsed_ok_id.bytes[..], id.bytes[..]));

    // Separate base32hex (DNSSEC) vs z-base-32 codecs
    var b32h: u8[..64] = [];
    assert(iroh_base::format_base32hex(id, b32h));
    let rt_hex, ok_hex = iroh_base::parse_base32hex(b32h[..]);
    assert(ok_hex && core::ct_eq_bytes(rt_hex.bytes[..], id.bytes[..]));

    var z32: u8[..64] = [];
    assert(iroh_base::format_z32(id, z32));
    assert(z32[..] != b32h[..]);
    let rt, ok_rt = iroh_base::parse_z32(z32[..]);
    assert(ok_rt && core::ct_eq_bytes(rt.bytes[..], id.bytes[..]));

    // Reject uppercase and non-canonical trailing bits in 52nd char
    let _, bad_upper = iroh_base::parse_base32hex(
        "7DL2FF6EMQI2QOL3L382KRODEDIJ45BN3NH479HQO14A32QPR8KG",
    );
    assert(!bad_upper);
    let _, bad_pad = iroh_base::parse_base32hex(
        "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kh",
    );
    assert(!bad_pad);
    var bad_z32_pad: u8[52] = [0; 52];
    for i in 52 { bad_z32_pad[i] = z32[i]; }
    bad_z32_pad[51] = 't';
    let _, ok_z32_pad = iroh_base::parse_z32(bad_z32_pad[..]);
    assert(!ok_z32_pad);

    let _, bad_suffix = iroh_base::parse_dns_domain(
        "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.example.com",
    );
    assert(!bad_suffix);

    // Transactional rollback on out-buffer overflow
    var tiny: u8[..64] = [];
    assert(tiny.try_append("keep:"));
    assert(!iroh_base::format_dns_domain(id, tiny));
    assert(tiny[..] == "keep:");
}

fn test_spki_and_secret_key() {
    let fixed_seed: u8[32] = [0x11; 32];
    let det_sk, ok_det = iroh_base::secret_key_from_bytes(fixed_seed[..]);
    assert(ok_det);
    let _, bad_sk_len = iroh_base::secret_key_from_bytes("short");
    assert(!bad_sk_len);
    let det_id = iroh_base::secret_key_public(det_sk);
    let raw_id = iroh_base::endpoint_id_from_seed(fixed_seed);
    assert(core::ct_eq_bytes(det_id.bytes[..], raw_id.bytes[..]));

    var sk, ok_gen = iroh_base::secret_key_generate();
    assert(ok_gen);
    let pub_id = iroh_base::secret_key_public(sk);
    var spki: u8[44] = [0; 44];
    iroh_base::endpoint_id_to_spki(pub_id, spki);
    let back_id, ok_spki = iroh_base::endpoint_id_from_spki(spki[..]);
    assert(ok_spki && core::ct_eq_bytes(back_id.bytes[..], pub_id.bytes[..]));

    var bad_spki: u8[44] = [0; 44];
    for i in 44 { bad_spki[i] = spki[i]; }
    bad_spki[10] = 0x99;
    let _, ok_bad = iroh_base::endpoint_id_from_spki(bad_spki[..]);
    assert(!ok_bad);

    let sig = iroh_base::secret_key_sign(sk, "iroh-phase1");
    assert(iroh_base::endpoint_id_verify(pub_id, "iroh-phase1", sig[..]));
    assert(!iroh_base::endpoint_id_verify(pub_id, "iroh-wrong", sig[..]));
    assert(!iroh_base::endpoint_id_verify(pub_id, "iroh-phase1", "short"));

    iroh_base::zeroize_secret_key(sk);
    let zeros: u8[32] = [0; 32];
    assert(core::ct_eq_bytes(sk.seed[..], zeros[..]));
}

fn test_relay_url_and_endpoint_addr() {
    var addr = iroh_base::EndpointAddr { .. };
    assert(!iroh_base::endpoint_addr_add_relay(addr, "ftp://invalid.example"));
    assert(addr.relay_urls.len == 0);

    assert(iroh_base::endpoint_addr_add_relay(addr, "https://use1-1.relay.iroh.network"));
    assert(addr.relay_urls.len == 1);
    assert(addr.relay_urls[0].raw[..] == "https://use1-1.relay.iroh.network/");

    // Duplicate normalized URL is deduplicated
    assert(iroh_base::endpoint_addr_add_relay(addr, "https://use1-1.relay.iroh.network/"));
    assert(addr.relay_urls.len == 1);

    var rurl = iroh_base::RelayUrl { .. };
    var canon: u8[..256] = [];
    assert(iroh_base::parse_relay_url("wss://Relay.Example.COM.:443/", rurl));
    assert(iroh_base::relay_url_signature_canonical(rurl, canon));
    assert(canon[..] == "https://relay.example.com/");

    assert(iroh_base::parse_relay_url("ws://relay.example.com:80", rurl));
    assert(iroh_base::relay_url_signature_canonical(rurl, canon));
    assert(canon[..] == "http://relay.example.com/");

    assert(iroh_base::parse_relay_url("https://user:pw@relay.example.com/a?q=1#f", rurl));
    assert(iroh_base::relay_url_signature_canonical(rurl, canon));
    assert(canon[..] == "https://relay.example.com/a/");

    let ip4, ok_ip4 = core::parse_ip_addr("127.0.0.1");
    assert(ok_ip4);
    assert(iroh_base::endpoint_addr_add_ip(addr, ip4, 4433));
    assert(iroh_base::endpoint_addr_add_ip(addr, ip4, 4433));
    assert(addr.ip_addrs.len == 1);
}

fn test_codec_and_addr_edge_branches() {
    let seed: u8[32] = [0x5A; 32];
    let sk, ok_sk = iroh_base::secret_key_from_bytes(seed[..]);
    assert(ok_sk);
    let id = iroh_base::secret_key_public(sk);

    // Verification & SPKI error branches
    let sig = iroh_base::secret_key_sign(sk, "hello");
    assert(iroh_base::endpoint_id_verify(id, "hello", sig[..]));
    assert(!iroh_base::endpoint_id_verify(id, "hello", sig[..63]));
    var bad_sig = sig;
    bad_sig[0] = bad_sig[0] ^ 0xFF;
    assert(!iroh_base::endpoint_id_verify(id, "hello", bad_sig[..]));

    var bad_spki: u8[44] = [0; 44];
    let _, ok_spki_short = iroh_base::endpoint_id_from_spki(bad_spki[..10]);
    assert(!ok_spki_short);
    let _, ok_spki_pfx = iroh_base::endpoint_id_from_spki(bad_spki[..]);
    assert(!ok_spki_pfx);

    // Base32hex / DNS domain failure branches
    let _, ok_b32_chr = iroh_base::parse_base32hex(
        "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8k!",
    );
    assert(!ok_b32_chr);
    let _, ok_b32_len = iroh_base::parse_base32hex("7dl2");
    assert(!ok_b32_len);
    let _, ok_dom_short = iroh_base::parse_dns_domain("short.iroh.invalid");
    assert(!ok_dom_short);

    // RelayUrl parsing error & normalization branches
    var rurl = iroh_base::RelayUrl { .. };
    assert(!iroh_base::parse_relay_url("", rurl));
    var over_url: u8[..260] = [];
    for _ in 257 { assert(over_url.try_push('a')); }
    assert(!iroh_base::parse_relay_url(over_url[..], rurl));
    assert(!iroh_base::parse_relay_url("ftp://relay.example.com/", rurl));
    assert(iroh_base::parse_relay_url("https://[::1]:8443/v1", rurl));
    assert(rurl.raw[..] == "https://[::1]:8443/v1/");
    assert(iroh_base::parse_relay_url("wss://relay.example.com./", rurl));
    assert(rurl.raw[..] == "wss://relay.example.com./");
    var can: u8[..256] = [];
    assert(iroh_base::relay_url_signature_canonical(rurl, can));
    assert(can[..] == "https://relay.example.com/");
    if iroh_base::parse_relay_url("https://relay.example../", rurl) {
        assert(!iroh_base::relay_url_signature_canonical(rurl, can));
    }

    // EndpointAddr capacity bounds and invalid inputs
    var addr = iroh_base::EndpointAddr { id: id, .. };
    let unk_ip = core::IpAddr { .. };
    assert(!iroh_base::endpoint_addr_add_ip(addr, unk_ip, 4433));
    let ip4, ok4 = core::parse_ip_addr("192.0.2.1");
    assert(ok4);
    assert(!iroh_base::endpoint_addr_add_ip(addr, ip4, 0));
    for i in 16 {
        var ip_i = ip4;
        ip_i.bytes[3] = (i + 1) as u8;
        assert(iroh_base::endpoint_addr_add_ip(addr, ip_i, 4433));
    }
    var ip17 = ip4;
    ip17.bytes[3] = 99;
    assert(!iroh_base::endpoint_addr_add_ip(addr, ip17, 4433));

    assert(!iroh_base::endpoint_addr_add_relay(addr, "ftp://bad.example/"));
    assert(iroh_base::endpoint_addr_add_relay(addr, "https://r1.example/"));
    assert(iroh_base::endpoint_addr_add_relay(addr, "https://r2.example/"));
    assert(iroh_base::endpoint_addr_add_relay(addr, "https://r3.example/"));
    assert(iroh_base::endpoint_addr_add_relay(addr, "https://r4.example/"));
    assert(!iroh_base::endpoint_addr_add_relay(addr, "https://r5.example/"));
}

fn main() {
    test_snapshot_vector();
    test_negative_and_transactional_bounds();
    test_spki_and_secret_key();
    test_relay_url_and_endpoint_addr();
    test_codec_and_addr_edge_branches();
    print("IROH_BASE_OK");
}
