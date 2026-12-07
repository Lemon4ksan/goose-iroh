// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of iroh EndpointId, base32hex DNS names, and RelayUrl bounds.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_BASE_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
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

    let raw: u8[32] = [0xAB; 32];
    let id, ok_raw = iroh_base::parse_endpoint_id_bytes(raw[..]);
    assert(ok_raw && id.bytes[0] == 0xAB);

    var z32: u8[..64] = [];
    assert(iroh_base::format_z32(id, z32));
    let rt, ok_rt = iroh_base::parse_z32(z32[..]);
    assert(ok_rt && core::ct_eq_bytes(rt.bytes[..], id.bytes[..]));

    // Reject uppercase and non-canonical trailing bits in 52nd base32hex character
    let _, bad_upper = iroh_base::parse_z32("7DL2FF6EMQI2QOL3L382KRODEDIJ45BN3NH479HQO14A32QPR8KG");
    assert(!bad_upper);
    let _, bad_pad = iroh_base::parse_z32("7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kh");
    assert(!bad_pad);
    let _, bad_suffix = iroh_base::parse_dns_domain("7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.example.com");
    assert(!bad_suffix);

    // Transactional rollback on out-buffer overflow
    var tiny: u8[..64] = [];
    assert(tiny.try_append("keep:"));
    assert(!iroh_base::format_dns_domain(id, tiny));
    assert(tiny[..] == "keep:");
}

fn test_relay_url() {
    var addr = iroh_base::EndpointAddr { .. };
    assert(!iroh_base::set_relay_url(addr, "ftp://invalid.example"));
    assert(!addr.has_relay);
    assert(iroh_base::set_relay_url(addr, "https://use1-1.relay.iroh.network/"));
    assert(addr.has_relay && addr.relay_url.raw[..] == "https://use1-1.relay.iroh.network/");
}

fn main() {
    test_snapshot_vector();
    test_negative_and_transactional_bounds();
    test_relay_url();
    print("IROH_BASE_OK");
}
