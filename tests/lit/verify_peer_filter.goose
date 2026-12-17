// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of peer capability tokens, fail-closed ACLs, ALPN checks,
// sliding-window rate limiting, and Endpoint incoming close-code enforcement.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_PEER_FILTER_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.endpoint.peer_filter;

namespace core = wing_core;
namespace ib = iroh_base;
namespace ie = iroh_endpoint;

const TEST_ALPN: const u8[:] = "iroh/agent-v1";

fn make_peer_id(tag_byte: u8) -> ib::EndpointId {
    var id = ib::EndpointId { .. };
    for i in 32 {
        id.bytes[i] = tag_byte ^ ((i * 7) as u8);
    }
    return id;
}

fn make_mac_key(seed: u8) -> u8[32] {
    var k: u8[32] = [0; 32];
    for i in 32 {
        k[i] = seed ^ ((i * 13 + 5) as u8);
    }
    return k;
}

fn make_nonce(seed: u8) -> u8[16] {
    var n: u8[16] = [0; 16];
    for i in 16 {
        n[i] = seed ^ ((i * 11 + 3) as u8);
    }
    return n;
}

fn test_allowlist_and_deny_by_default() {
    let peer_a = make_peer_id(0x11);
    let peer_b = make_peer_id(0x22);
    var pol = ie::PeerPolicy { .. };
    assert(!pol.default_allow);

    // Fail-closed default denies unallowlisted peers.
    let d0 = ie::peer_policy_screen_conn(pol, peer_a, TEST_ALPN, ie::PEER_CAP_NONE, 1000);
    assert(d0 == ie::ScreenDecision.DenyUnauthorized);

    // Allowlist peer_a with discovery + blobs caps bound to TEST_ALPN.
    assert(ie::peer_policy_allow_peer(
        pol, peer_a, ie::PEER_CAP_DISCOVERY | ie::PEER_CAP_BLOBS, TEST_ALPN,
    ));
    let d1 = ie::peer_policy_screen_conn(pol, peer_a, TEST_ALPN, ie::PEER_CAP_BLOBS, 2000);
    assert(d1 == ie::ScreenDecision.Allow);

    // Wrong ALPN and missing cap are rejected distinctly.
    let d_alpn = ie::peer_policy_screen_conn(pol, peer_a, "iroh/other", ie::PEER_CAP_BLOBS, 3000);
    assert(d_alpn == ie::ScreenDecision.DenyAlpn);
    let d_cap = ie::peer_policy_screen_conn(pol, peer_a, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 4000);
    assert(d_cap == ie::ScreenDecision.DenyMissingCap);

    // Global required ALPN + default_allow=true + explicit deny override.
    assert(ie::peer_policy_set_required_alpn(pol, TEST_ALPN));
    pol.default_allow = true;
    assert(ie::peer_policy_screen_conn(pol, peer_b, "bad", ie::PEER_CAP_NONE, 5000)
        == ie::ScreenDecision.DenyAlpn);
    assert(ie::peer_policy_screen_conn(pol, peer_b, TEST_ALPN, ie::PEER_CAP_NONE, 6000)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(pol, peer_b, TEST_ALPN, ie::PEER_CAP_BLOBS, 7000)
        == ie::ScreenDecision.DenyMissingCap);

    assert(ie::peer_policy_deny_peer(pol, peer_b));
    assert(ie::peer_policy_screen_conn(pol, peer_b, TEST_ALPN, ie::PEER_CAP_NONE, 8000)
        == ie::ScreenDecision.DenyUnauthorized);
    assert(ie::peer_policy_remove_rule(pol, peer_b));
    assert(!ie::peer_policy_remove_rule(pol, peer_b));
    assert(ie::peer_policy_screen_conn(pol, peer_b, TEST_ALPN, ie::PEER_CAP_NONE, 9000)
        == ie::ScreenDecision.Allow);
}

fn test_rule_capacity_bound() {
    var pol = ie::PeerPolicy { .. };
    for i in ie::MAX_PEER_RULES {
        var pid = ib::EndpointId { .. };
        pid.bytes[0] = (i & 0xFF) as u8;
        pid.bytes[1] = ((i >> 8) & 0xFF) as u8;
        assert(ie::peer_policy_allow_peer(pol, pid, ie::PEER_CAP_DISCOVERY));
    }
    var extra = ib::EndpointId { .. };
    extra.bytes[0] = 0xFF;
    extra.bytes[1] = 0x7F;
    assert(!ie::peer_policy_allow_peer(pol, extra, ie::PEER_CAP_DISCOVERY));
}

fn test_cap_token_codec_and_verify() {
    let issuer = make_peer_id(0x01);
    let subject = make_peer_id(0x33);
    let wrong_subj = make_peer_id(0x44);
    let key = make_mac_key(0xA5);
    let bad_key = make_mac_key(0x5A);
    let nonce = make_nonce(0x77);

    let _, bad_times = ie::issue_peer_cap_token(
        key, issuer, subject, 5000, 5000, ie::PEER_CAP_AGENT_RPC, nonce,
    );
    assert(!bad_times);

    let caps = ie::PEER_CAP_AGENT_RPC | ie::PEER_CAP_BROWSER_CTRL;
    let tok, ok_i = ie::issue_peer_cap_token(
        key, issuer, subject, 1000, 5000, caps, nonce,
    );
    assert(ok_i);

    var wire: u8[..256] = [];
    assert(ie::encode_peer_cap_token(tok, wire));
    assert(wire.len == ie::PEER_CAP_TOKEN_PAYLOAD_LEN + 2);

    let parsed, ok_p = ie::parse_peer_cap_token(wire[..]);
    assert(ok_p);
    assert(ie::verify_peer_cap_token(parsed, key, subject, 1000));
    assert(ie::verify_peer_cap_token(parsed, key, subject, 4999));
    // Reject not-yet-valid, expired, wrong-subject, wrong-key, and tampered tokens.
    assert(!ie::verify_peer_cap_token(parsed, key, subject, 999));
    assert(!ie::verify_peer_cap_token(parsed, key, subject, 5000));
    assert(!ie::verify_peer_cap_token(parsed, key, wrong_subj, 2000));
    assert(!ie::verify_peer_cap_token(parsed, bad_key, subject, 2000));
}

fn test_cap_token_tamper_and_policy_screen() {
    let issuer = make_peer_id(0x01);
    let subject = make_peer_id(0x55);
    let other = make_peer_id(0x66);
    let key = make_mac_key(0x3C);
    let nonce = make_nonce(0x99);
    let tok, ok_i = ie::issue_peer_cap_token(
        key, issuer, subject, 1000, 5000, ie::PEER_CAP_AGENT_RPC, nonce,
    );
    assert(ok_i);

    var wire: u8[..256] = [];
    assert(ie::encode_peer_cap_token(tok, wire));
    var idx: i64 = 3;
    let _, ok_trunc = ie::parse_peer_cap_token_at(wire[..100], idx);
    assert(!ok_trunc && idx == 3);
    assert(wire.try_push(0xAA));
    let _, ok_trail = ie::parse_peer_cap_token(wire[..]);
    assert(!ok_trail);
    wire.pop();

    var bad_tag = wire;
    bad_tag[bad_tag.len - 1] = bad_tag[bad_tag.len - 1] ^ 0xFF;
    let parsed_bad, ok_bt = ie::parse_peer_cap_token(bad_tag[..]);
    assert(ok_bt && !ie::verify_peer_cap_token(parsed_bad, key, subject, 2000));

    var pol = ie::PeerPolicy { .. };
    ie::peer_policy_set_token_key(pol, key);
    assert(ie::peer_policy_screen_conn(
        pol, subject, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 2000, wire[..],
    ) == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(
        pol, subject, TEST_ALPN, ie::PEER_CAP_ADMIN, 2000, wire[..],
    ) == ie::ScreenDecision.DenyMissingCap);
    assert(ie::peer_policy_screen_conn(
        pol, subject, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 6000, wire[..],
    ) == ie::ScreenDecision.DenyUnauthorized);
    assert(ie::peer_policy_screen_conn(
        pol, other, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 2000, wire[..],
    ) == ie::ScreenDecision.DenyUnauthorized);

    ie::peer_policy_clear_token_key(pol);
    assert(!pol.has_token_key);
    assert(ie::peer_policy_screen_conn(
        pol, subject, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 2000, wire[..],
    ) == ie::ScreenDecision.DenyUnauthorized);
}

fn test_sliding_window_rate_limit() {
    let peer = make_peer_id(0x88);
    var pol = ie::PeerPolicy { rate_window_ns: 1000000000, .. };
    let rule = ie::PeerRule {
        active:                 true,
        peer_id:                peer,
        cap_mask:               ie::PEER_CAP_AGENT_RPC,
        allow:                  true,
        max_conns_per_window:   2,
        max_streams_per_window: 3,
        ..
    };
    assert(ie::peer_policy_set_rule(pol, rule));

    let t0: u64 = 10000000000;
    assert(ie::peer_policy_screen_conn(pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t0)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t0 + 100)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t0 + 200)
        == ie::ScreenDecision.DenyRateLimited);

    // Exact boundary still carries full weight (2) from previous window.
    assert(ie::peer_policy_screen_conn(
        pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t0 + 1000000000,
    ) == ie::ScreenDecision.DenyRateLimited);
    // 600ms into next window: floor(2 * 0.4) = 0, allowing traffic again.
    assert(ie::peer_policy_screen_conn(
        pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t0 + 1600000000,
    ) == ie::ScreenDecision.Allow);
    // After 2+ elapsed windows, bucket resets cleanly.
    let t2 = t0 + 5000000000;
    assert(ie::peer_policy_screen_conn(pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t2)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t2 + 1)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(pol, peer, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, t2 + 2)
        == ie::ScreenDecision.DenyRateLimited);

    // Per-stream rate limiting and explicit reset.
    for _ in 3 {
        assert(ie::peer_policy_screen_stream(pol, peer, ie::PEER_CAP_AGENT_RPC, t2)
            == ie::ScreenDecision.Allow);
    }
    assert(ie::peer_policy_screen_stream(pol, peer, ie::PEER_CAP_AGENT_RPC, t2)
        == ie::ScreenDecision.DenyRateLimited);
    ie::peer_policy_reset_rates(pol);
    assert(ie::peer_policy_screen_stream(pol, peer, ie::PEER_CAP_AGENT_RPC, t2)
        == ie::ScreenDecision.Allow);
}

fn make_loopback_ep_cfg() -> ie::EndpointConfig {
    var cfg = ie::EndpointConfig {
        bind_ip:         "127.0.0.1",
        bind_port:       0,
        bind_udp:        true,
        max_conns:       16,
        idle_timeout_ms: 15000,
        ..
    };
    assert(ie::append_alpn_label(cfg.alpn_wire, TEST_ALPN));
    return cfg;
}

fn test_endpoint_screening_close_code() {
    let cfg_c = make_loopback_ep_cfg();
    let cfg_s = make_loopback_ep_cfg();
    var ep_c, err_c = ie::endpoint_bind(cfg_c);
    var ep_s, err_s = ie::endpoint_bind(cfg_s);
    assert(err_c == ie::IrohEndpointError.None && err_s == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    let now_ns = clock_ns() as u64;
    let addr_s = ie::endpoint_addr(ep_s);
    let _, err_d = ie::endpoint_dial(ep_c, addr_s, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var policy = ie::PeerPolicy { .. };
    var srv_denied = false;
    var cli_closed = false;
    var cli_err_code: u64 = 0;
    var ev = ie::IrohEndpointEvent { .. };
    for _ in 80 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        while ie::endpoint_poll_event(ep_s, ev) {
            if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
                let dec = ie::endpoint_screen_incoming(
                    ep_s, policy, ev, ie::PEER_CAP_AGENT_RPC, t,
                );
                assert(dec == ie::ScreenDecision.DenyUnauthorized);
                srv_denied = true;
            }
        }
        while ie::endpoint_poll_event(ep_c, ev) {
            if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
                cli_closed = true;
                cli_err_code = ev.error_code;
            }
        }
        if srv_denied && cli_closed { break; }
    }
    assert(srv_denied && cli_closed);
    assert(cli_err_code == ie::IROH_EP_CRYPTO_ERR_BAD_CERT);
}

fn test_endpoint_screening_allow() {
    let cfg_c = make_loopback_ep_cfg();
    let cfg_s = make_loopback_ep_cfg();
    var ep_c, err_c = ie::endpoint_bind(cfg_c);
    var ep_s, err_s = ie::endpoint_bind(cfg_s);
    assert(err_c == ie::IrohEndpointError.None && err_s == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_c);
    defer ie::endpoint_close(ep_s);

    var policy = ie::PeerPolicy { .. };
    assert(ie::peer_policy_allow_peer(policy, ep_c.local_id, ie::PEER_CAP_AGENT_RPC, TEST_ALPN));
    let now_ns = clock_ns() as u64;
    let addr_s = ie::endpoint_addr(ep_s);
    let _, err_d = ie::endpoint_dial(ep_c, addr_s, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var cli_ok = false;
    var srv_ok = false;
    var ev = ie::IrohEndpointEvent { .. };
    for _ in 80 {
        let t = clock_ns() as u64;
        ie::endpoint_step(ep_c, t);
        ie::endpoint_step(ep_s, t);
        while ie::endpoint_poll_event(ep_s, ev) {
            if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
                let dec = ie::endpoint_screen_incoming(
                    ep_s, policy, ev, ie::PEER_CAP_AGENT_RPC, t,
                );
                assert(dec == ie::ScreenDecision.Allow);
                srv_ok = true;
            }
        }
        while ie::endpoint_poll_event(ep_c, ev) {
            if ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_ok = true;
            }
        }
        if cli_ok && srv_ok { break; }
    }
    assert(cli_ok && srv_ok);
}

fn test_rule_alpn_zero_limit_and_decision_maps() {
    let p_a = make_peer_id(0xA1);
    let p_b = make_peer_id(0xA2);
    var pol = ie::PeerPolicy { default_max_conns: 0, rate_window_ns: 1000000000, .. };
    var rule_a = ie::PeerRule {
        active: true, peer_id: p_a, cap_mask: ie::PEER_CAP_AGENT_RPC,
        allow:  true, max_conns_per_window: 0, max_streams_per_window: 1, ..
    };
    assert(rule_a.allowed_alpn.try_set("iroh/custom-a"));
    assert(ie::peer_policy_set_rule(pol, rule_a));
    // Per-rule ALPN mismatch and zero conn limit rejection.
    assert(ie::peer_policy_screen_conn(pol, p_a, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 100)
        == ie::ScreenDecision.DenyAlpn);
    assert(ie::peer_policy_screen_conn(pol, p_a, "iroh/custom-a", ie::PEER_CAP_AGENT_RPC, 100)
        == ie::ScreenDecision.DenyRateLimited);
    // Stream uses rule.max_streams_per_window = 1; missing cap fails closed.
    assert(ie::peer_policy_screen_stream(pol, p_a, ie::PEER_CAP_AGENT_RPC, 100)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_stream(pol, p_a, ie::PEER_CAP_AGENT_RPC, 100)
        == ie::ScreenDecision.DenyRateLimited);
    assert(ie::peer_policy_screen_stream(pol, p_a, ie::PEER_CAP_ADMIN, 100)
        == ie::ScreenDecision.DenyMissingCap);
    // Bucket eviction across >128 peers and backwards-clock guard.
    pol.default_max_conns = 2;
    assert(ie::peer_policy_allow_peer(pol, p_b, ie::PEER_CAP_AGENT_RPC, ""));
    for k in 130 {
        let pk = make_peer_id((0xB0 + (k % 200)) as u8);
        let _ = ie::peer_policy_allow_peer(pol, pk, ie::PEER_CAP_AGENT_RPC, "");
        let _ = ie::peer_policy_screen_conn(pol, pk, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 500 + (k as u64));
    }
    assert(ie::peer_policy_screen_conn(pol, p_b, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 1000)
        == ie::ScreenDecision.Allow);
    assert(ie::peer_policy_screen_conn(pol, p_b, TEST_ALPN, ie::PEER_CAP_AGENT_RPC, 900)
        == ie::ScreenDecision.Allow);
    assert(ie::screen_decision_close_code(ie::ScreenDecision.DenyAlpn) == ie::IROH_EP_CRYPTO_ERR_NO_ALPN);
    assert(ie::screen_decision_close_code(ie::ScreenDecision.DenyRateLimited) == ie::IROH_EP_APP_ERR_RATE_LIMITED);
    assert(ie::screen_decision_close_code(ie::ScreenDecision.DenyMissingCap) == ie::IROH_EP_APP_ERR_MISSING_CAP);
    assert(ie::screen_decision_reason(ie::ScreenDecision.Allow) == "");
    assert(ie::screen_decision_reason(ie::ScreenDecision.DenyMissingCap).len > 0);
}

fn main() {
    test_allowlist_and_deny_by_default();
    test_rule_capacity_bound();
    test_cap_token_codec_and_verify();
    test_cap_token_tamper_and_policy_screen();
    test_sliding_window_rate_limit();
    test_endpoint_screening_close_code();
    test_endpoint_screening_allow();
    test_rule_alpn_zero_limit_and_decision_maps();
    print("IROH_PEER_FILTER_OK\n");
}
