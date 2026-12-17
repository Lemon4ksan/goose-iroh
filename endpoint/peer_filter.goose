// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Peer capability tokens, fail-closed ACL policies, and sliding-window rate limits.
namespace iroh_endpoint;

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import .endpoint;

namespace core = wing_core;
namespace ib = iroh_base;

// ---- Capability & Policy Constants -----------------------------------------

const PEER_CAP_NONE:         u32 = 0;  // Zero granted capabilities
const PEER_CAP_DISCOVERY:    u32 = 1;  // Endpoint discovery and address lookup
const PEER_CAP_BLOBS:        u32 = 2;  // Content-addressed BLAKE3 blob transfers
const PEER_CAP_AGENT_RPC:    u32 = 4;  // Agent RPC tool and LLM streaming calls
const PEER_CAP_BROWSER_CTRL: u32 = 8;  // Browser automation control plane
const PEER_CAP_ADMIN:        u32 = 16; // Administrative peer policy operations

const MAX_PEER_RULES:           i64 = 128;        // Bounded peer ACL and bucket capacity
const MAX_PEER_ALPN_LEN:        i64 = 64;         // RFC 7301 bounded ALPN label length
const PEER_RATE_WINDOW_DEFAULT: u64 = 1000000000; // Default 1-second sliding window (ns)
const PEER_RATE_CONNS_DEFAULT:  u32 = 32;         // Default max connections per window
const PEER_RATE_STREAM_DEFAULT: u32 = 128;        // Default max streams per window

// Wire constants for `PeerCapToken` (big-endian length-prefixed binary format).
const PEER_CAP_TOKEN_MAGIC:       u32 = 0x49524354; // "IRCT" Iroh Capability Token magic
const PEER_CAP_TOKEN_VERSION:     u8  = 1;          // Token wire format v1
const PEER_CAP_NONCE_LEN:         i64 = 16;         // 128-bit unique token nonce
const PEER_CAP_TAG_LEN:           i64 = 32;         // 256-bit keyed BLAKE3 MAC tag
const PEER_CAP_TOKEN_PAYLOAD_LEN: i64 = 137;        // 4+1+32+32+8+8+4+16+32 bytes

const PEER_CAP_KEY_DOMAIN: const u8[:] = "iroh-endpoint peer-cap-token v1";

// QUIC close codes for screened connections (RFC 9000 §20.1 + RFC 7301 §3.2).
const IROH_EP_CRYPTO_ERR_NO_ALPN:   u64 = 0x0178;      // Crypto error + TLS alert 120
const IROH_EP_APP_ERR_RATE_LIMITED: u64 = 0x49520001;  // Application close: rate limit hit
const IROH_EP_APP_ERR_MISSING_CAP:  u64 = 0x49520002;  // Application close: missing cap

// ---- Core Policy, Rate-Limit, and Token Types ------------------------------

// Decision returned when screening an incoming peer connection or stream.
enum ScreenDecision {
    Allow,
    DenyUnauthorized,
    DenyAlpn,
    DenyRateLimited,
    DenyMissingCap,
}

// Explicit per-peer allow/deny entry bound to capabilities and optional ALPN/rates.
struct PeerRule {
    active:                 bool           = false,
    peer_id:                ib::EndpointId = ib::EndpointId { .. },
    cap_mask:               u32            = PEER_CAP_NONE,
    allow:                  bool           = true,
    allowed_alpn:           u8[..64]       = [],
    max_conns_per_window:   u32            = 0,
    max_streams_per_window: u32            = 0,
}

// Per-peer dual-bucket sliding-window counters for connections and streams.
struct PeerRateState {
    active:          bool           = false,
    peer_id:         ib::EndpointId = ib::EndpointId { .. },
    window_start_ns: u64            = 0,
    prev_conns:      u32            = 0,
    curr_conns:      u32            = 0,
    prev_streams:    u32            = 0,
    curr_streams:    u32            = 0,
    last_seen_ns:    u64            = 0,
}

// Fail-closed peer admission policy with bounded rules and sliding-window rate state.
struct PeerPolicy {
    default_allow:       bool                 = false,
    cap_default:         u32                  = PEER_CAP_NONE,
    enforce_rate_limit:  bool                 = true,
    rate_window_ns:      u64                  = PEER_RATE_WINDOW_DEFAULT,
    default_max_conns:   u32                  = PEER_RATE_CONNS_DEFAULT,
    default_max_streams: u32                  = PEER_RATE_STREAM_DEFAULT,
    has_token_key:       bool                 = false,
    token_mac_key:       u8[32]               = [0; 32],
    required_alpn:       u8[..64]             = [],
    rules:               PeerRule[..128]      = [],
    rate_buckets:        PeerRateState[..128] = [],
}

// Authenticated bearer capability token binding `subject` to a time-bounded `cap_mask`.
struct PeerCapToken {
    issuer:        ib::EndpointId = ib::EndpointId { .. },
    subject:       ib::EndpointId = ib::EndpointId { .. },
    issued_at_ns:  u64            = 0,
    expires_at_ns: u64            = 0,
    cap_mask:      u32            = PEER_CAP_NONE,
    nonce:         u8[16]         = [0; 16],
    tag:           u8[32]         = [0; 32],
}

// Internal result from resolving peer identity and token authorization.
struct PeerAuthResult {
    decision: ScreenDecision = ScreenDecision.DenyUnauthorized,
    rule_idx: i64            = -1,
    cap_mask: u32            = PEER_CAP_NONE,
}

// ---- Token Authentication & Wire Codec -------------------------------------

fn blake3_update_u32(h: core::Blake3Hasher&, v: u32) {
    let b: u8[4] = [
        ((v >> 24) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ];
    core::blake3_update(h, b[..]);
}

fn blake3_update_u64(h: core::Blake3Hasher&, v: u64) {
    blake3_update_u32(h, ((v >> 32) & 0xFFFFFFFF) as u32);
    blake3_update_u32(h, (v & 0xFFFFFFFF) as u32);
}

fn compute_peer_token_tag(mac_key: const u8[32]&, token: const PeerCapToken&) -> u8[32] {
    var subkey = core::blake3_derive_key(PEER_CAP_KEY_DOMAIN, mac_key[..]);
    defer core::secure_zeroize_32(subkey);
    var h = core::blake3_hasher_new_keyed(subkey);
    defer core::zeroize_blake3_hasher(h);
    blake3_update_u32(h, PEER_CAP_TOKEN_MAGIC);
    let ver: u8[1] = [PEER_CAP_TOKEN_VERSION];
    core::blake3_update(h, ver[..]);
    core::blake3_update(h, token.issuer.bytes[..]);
    core::blake3_update(h, token.subject.bytes[..]);
    blake3_update_u64(h, token.issued_at_ns);
    blake3_update_u64(h, token.expires_at_ns);
    blake3_update_u32(h, token.cap_mask);
    core::blake3_update(h, token.nonce[..]);
    return core::blake3_finalize(h);
}

// Issues a signed `PeerCapToken` bound to `subject` over `[issued_at_ns, expires_at_ns)`.
fn issue_peer_cap_token(
    mac_key:       const u8[32]&,
    issuer:        const ib::EndpointId&,
    subject:       const ib::EndpointId&,
    issued_at_ns:  u64,
    expires_at_ns: u64,
    cap_mask:      u32,
    nonce:         const u8[16]&,
) -> PeerCapToken, bool {
    guard expires_at_ns > issued_at_ns else { return PeerCapToken { .. }, false; }
    var tok = PeerCapToken {
        issuer:        issuer,
        subject:       subject,
        issued_at_ns:  issued_at_ns,
        expires_at_ns: expires_at_ns,
        cap_mask:      cap_mask,
        ..
    };
    for i in PEER_CAP_NONCE_LEN {
        tok.nonce[i] = nonce[i];
    }
    tok.tag = compute_peer_token_tag(mac_key, tok);
    return tok, true;
}

// Verifies token MAC tag in constant time along with subject binding and validity window.
fn verify_peer_cap_token(
    token:            const PeerCapToken&,
    mac_key:          const u8[32]&,
    expected_subject: const ib::EndpointId&,
    now_ns:           u64,
) -> bool {
    var expected_tag = compute_peer_token_tag(mac_key, token);
    defer core::secure_zeroize_32(expected_tag);
    guard core::ct_eq_bytes(token.tag[..], expected_tag[..]) else { return false; }
    guard core::ct_eq_bytes(token.subject.bytes[..], expected_subject.bytes[..]) else {
        return false;
    }
    guard token.expires_at_ns > token.issued_at_ns else { return false; }
    return now_ns >= token.issued_at_ns && now_ns < token.expires_at_ns;
}

// Encodes `token` as a u16-length-prefixed binary frame and appends it to `out`.
//
// Example:
//   encode_peer_cap_token(tok, wire) -> appends 139 bytes and returns true
fn encode_peer_cap_token<B>(token: const PeerCapToken&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var bb = core::builder_init();
    defer core::secure_zeroize_slice(bb.buf[..]);
    guard core::start_u16_prefix(bb) else { return false; }
    core::put_u32(bb, PEER_CAP_TOKEN_MAGIC);
    core::put_u8(bb, PEER_CAP_TOKEN_VERSION);
    core::put_bytes(bb, token.issuer.bytes[..]);
    core::put_bytes(bb, token.subject.bytes[..]);
    core::append_u64_be(bb.buf, token.issued_at_ns);
    core::append_u64_be(bb.buf, token.expires_at_ns);
    core::put_u32(bb, token.cap_mask);
    core::put_bytes(bb, token.nonce[..]);
    core::put_bytes(bb, token.tag[..]);
    guard core::finish_u16_prefix(bb) else { return false; }
    guard out.try_append(bb.buf[..]) else { return false; }
    committed = true;
    return true;
}

// Consumes 32 bytes from `c` into a fixed array, leaving `c` unchanged on underflow.
//
// Example:
//   c.buf = [0x11; 32] -> returns ([0x11; 32], true), c.buf = []
fn read_bytes_32(c: core::ByteCursor&) -> u8[32], bool {
    var out: u8[32] = [0; 32];
    let raw, ok = core::read_bytes(c, 32);
    guard ok && raw.len == 32 else { return out, false; }
    for i in 32 {
        out[i] = raw[i];
    }
    return out, true;
}

// Consumes 16 bytes from `c` into a fixed array, leaving `c` unchanged on underflow.
//
// Example:
//   c.buf = [0x22; 16] -> returns ([0x22; 16], true), c.buf = []
fn read_bytes_16(c: core::ByteCursor&) -> u8[16], bool {
    var out: u8[16] = [0; 16];
    let raw, ok = core::read_bytes(c, 16);
    guard ok && raw.len == 16 else { return out, false; }
    for i in 16 {
        out[i] = raw[i];
    }
    return out, true;
}

// Decodes an unframed 137-byte `PeerCapToken` body slice via `ByteCursor`.
//
// Example:
//   payload = [IRCT v1 payload (137B)] -> returns (token, true)
fn parse_peer_cap_payload(payload: const u8[:]) -> PeerCapToken, bool {
    guard payload.len == PEER_CAP_TOKEN_PAYLOAD_LEN else {
        return PeerCapToken { .. }, false;
    }
    var c = core::cursor_from(payload);
    let magic, ok_m = core::read_u32(c);
    let ver, ok_v = core::read_u8(c);
    guard ok_m && ok_v && magic == PEER_CAP_TOKEN_MAGIC else {
        return PeerCapToken { .. }, false;
    }
    guard ver == PEER_CAP_TOKEN_VERSION else { return PeerCapToken { .. }, false; }
    let iss_b, ok_i = read_bytes_32(c);
    let sub_b, ok_s = read_bytes_32(c);
    guard ok_i && ok_s else { return PeerCapToken { .. }, false; }
    let it_raw, ok_it = core::read_bytes(c, 8);
    let et_raw, ok_et = core::read_bytes(c, 8);
    let cap_mask, ok_cm = core::read_u32(c);
    guard ok_it && ok_et && ok_cm else { return PeerCapToken { .. }, false; }
    let issued_at = core::read_be_u64(it_raw, 0);
    let expires_at = core::read_be_u64(et_raw, 0);
    let nonce_b, ok_n = read_bytes_16(c);
    let tag_b, ok_t = read_bytes_32(c);
    guard ok_n && ok_t && core::cursor_len(c) == 0 else {
        return PeerCapToken { .. }, false;
    }
    return PeerCapToken {
        issuer:        ib::EndpointId { bytes: iss_b },
        subject:       ib::EndpointId { bytes: sub_b },
        issued_at_ns:  issued_at,
        expires_at_ns: expires_at,
        cap_mask:      cap_mask,
        nonce:         nonce_b,
        tag:           tag_b,
    }, true;
}

// Parses one u16-length-prefixed `PeerCapToken` at `idx`, rolling back `idx` on error.
//
// Example:
//   raw = [0x00, 0x89, <137B payload>, 0xFF], idx = 0 -> returns (token, true), idx = 139
fn parse_peer_cap_token_at(raw: const u8[:], idx: i64&) -> PeerCapToken, bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    let start_pos = idx;
    guard start_pos >= 0 && start_pos <= raw.len else { return PeerCapToken { .. }, false; }
    var c = core::cursor_from(raw[start_pos..]);
    let rem_before = core::cursor_len(c);
    let sub_bytes, ok_sub = core::read_u16_prefixed(c);
    guard ok_sub && sub_bytes.len == PEER_CAP_TOKEN_PAYLOAD_LEN else {
        return PeerCapToken { .. }, false;
    }
    let tok, ok_tok = parse_peer_cap_payload(sub_bytes);
    guard ok_tok else { return PeerCapToken { .. }, false; }
    idx += rem_before - core::cursor_len(c);
    committed = true;
    return tok, true;
}

// Parses a complete u16-length-prefixed `PeerCapToken` byte slice with no trailing bytes.
//
// Example:
//   parse_peer_cap_token(wire[..]) -> returns (token, true) on exact 139-byte frame
fn parse_peer_cap_token(raw: const u8[:]) -> PeerCapToken, bool {
    var idx: i64 = 0;
    let tok, ok = parse_peer_cap_token_at(raw, idx);
    guard ok && idx == raw.len else {
        return PeerCapToken { .. }, false;
    }
    return tok, true;
}

// ---- Bounded Rule Table Management -----------------------------------------

fn find_peer_rule_idx(rules: const PeerRule[..128]&, peer_id: const ib::EndpointId&) -> i64 {
    for i in rules.len {
        if rules[i].active && core::ct_eq_bytes(rules[i].peer_id.bytes[..], peer_id.bytes[..]) {
            return i;
        }
    }
    return -1;
}

// Inserts or updates a rule for `rule.peer_id`, enforcing `MAX_PEER_RULES` capacity.
fn peer_policy_set_rule(policy: PeerPolicy&, rule: const PeerRule&) -> bool {
    guard rule.allowed_alpn.len <= MAX_PEER_ALPN_LEN else { return false; }
    var entry = rule;
    entry.active = true;
    let existing = find_peer_rule_idx(policy.rules, entry.peer_id);
    if existing >= 0 && existing < policy.rules.len {
        policy.rules[existing] = entry;
        return true;
    }
    for &r in policy.rules {
        if !r.active {
            r = entry;
            return true;
        }
    }
    return policy.rules.try_push(entry);
}

// Convenience helper to allowlist `peer_id` with `cap_mask` and optional `allowed_alpn`.
fn peer_policy_allow_peer(
    policy:       PeerPolicy&,
    peer_id:      const ib::EndpointId&,
    cap_mask:     u32,
    allowed_alpn: const u8[:] = "",
) -> bool {
    var rule = PeerRule {
        active:   true,
        peer_id:  peer_id,
        cap_mask: cap_mask,
        allow:    true,
        ..
    };
    if allowed_alpn.len > 0 {
        guard rule.allowed_alpn.try_set(allowed_alpn) else { return false; }
    }
    return peer_policy_set_rule(policy, rule);
}

// Explicitly denies `peer_id` regardless of tokens or `default_allow`.
fn peer_policy_deny_peer(policy: PeerPolicy&, peer_id: const ib::EndpointId&) -> bool {
    let rule = PeerRule {
        active:   true,
        peer_id:  peer_id,
        cap_mask: PEER_CAP_NONE,
        allow:    false,
        ..
    };
    return peer_policy_set_rule(policy, rule);
}

// Removes any rule for `peer_id`, clearing its entry and returning whether one existed.
fn peer_policy_remove_rule(policy: PeerPolicy&, peer_id: const ib::EndpointId&) -> bool {
    let idx = find_peer_rule_idx(policy.rules, peer_id);
    guard idx >= 0 && idx < policy.rules.len else { return false; }
    policy.rules[idx] = PeerRule { .. };
    return true;
}

// Configures the symmetric MAC verification key used for `PeerCapToken` screening.
fn peer_policy_set_token_key(policy: PeerPolicy&, mac_key: const u8[32]&) {
    for i in 32 {
        policy.token_mac_key[i] = mac_key[i];
    }
    policy.has_token_key = true;
}

// Scrubs and disables the policy's `PeerCapToken` verification key.
fn peer_policy_clear_token_key(policy: PeerPolicy&) {
    core::secure_zeroize_32(policy.token_mac_key);
    policy.has_token_key = false;
}

// Sets a global required ALPN for incoming connections (empty disables global check).
fn peer_policy_set_required_alpn(policy: PeerPolicy&, alpn: const u8[:]) -> bool {
    guard alpn.len <= MAX_PEER_ALPN_LEN else { return false; }
    return policy.required_alpn.try_set(alpn);
}

// Clears all accumulated sliding-window rate-limiter buckets.
fn peer_policy_reset_rates(policy: PeerPolicy&) {
    policy.rate_buckets.clear();
}

// ---- Sliding-Window Rate Limiter -------------------------------------------

fn sliding_prev_weight(prev_count: u32, rem_ns: u64, window_ns: u64) -> u64 {
    guard prev_count > 0 && rem_ns > 0 && window_ns > 0 else { return 0; }
    var r = rem_ns;
    var w = window_ns;
    while w > 0xFFFFFFFF {
        r = r >> 1;
        w = w >> 1;
    }
    guard w > 0 else { return 0; }
    return (prev_count * r) / w;
}

fn advance_rate_window(b: PeerRateState&, now_ns: u64, window_ns: u64) {
    guard now_ns > b.window_start_ns && window_ns > 0 else { return; }
    let elapsed = now_ns - b.window_start_ns;
    let passed = elapsed / window_ns;
    if passed == 0 {
        return;
    }
    if passed == 1 {
        b.prev_conns = b.curr_conns;
        b.curr_conns = 0;
        b.prev_streams = b.curr_streams;
        b.curr_streams = 0;
        b.window_start_ns = b.window_start_ns + window_ns;
        return;
    }
    b.prev_conns = 0;
    b.curr_conns = 0;
    b.prev_streams = 0;
    b.curr_streams = 0;
    b.window_start_ns = now_ns;
}

fn find_active_rate_bucket(
    buckets: const PeerRateState[..128]&,
    peer_id: const ib::EndpointId&,
) -> i64 {
    for i in buckets.len {
        let same = core::ct_eq_bytes(buckets[i].peer_id.bytes[..], peer_id.bytes[..]);
        if buckets[i].active && same {
            return i;
        }
    }
    return -1;
}

fn is_bucket_older_at(buckets: const PeerRateState[..128]&, i: i64, oldest_idx: i64) -> bool {
    guard i >= 0 && i < buckets.len && oldest_idx >= 0 && oldest_idx < buckets.len else {
        return false;
    }
    return buckets[i].last_seen_ns < buckets[oldest_idx].last_seen_ns;
}

fn find_oldest_rate_bucket_idx(buckets: const PeerRateState[..128]&) -> i64 {
    var oldest_idx: i64 = 0;
    for i in buckets.len {
        if i > 0 && is_bucket_older_at(buckets, i, oldest_idx) { oldest_idx = i; }
    }
    return oldest_idx;
}

fn pick_evict_rate_slot(buckets: PeerRateState[..128]&) -> i64 {
    for i in buckets.len {
        if !buckets[i].active { return i; }
    }
    if buckets.len < MAX_PEER_RULES {
        let idx = buckets.len;
        guard buckets.try_push(PeerRateState { .. }) else { return -1; }
        return idx;
    }
    return find_oldest_rate_bucket_idx(buckets);
}

fn find_rate_bucket_slot(buckets: PeerRateState[..128]&, peer_id: const ib::EndpointId&, now_ns: u64) -> i64 {
    let existing = find_active_rate_bucket(buckets, peer_id);
    if existing >= 0 { return existing; }
    let slot = pick_evict_rate_slot(buckets);
    guard slot >= 0 && slot < buckets.len else { return -1; }
    buckets[slot] = PeerRateState {
        active: true, peer_id: peer_id, window_start_ns: now_ns, last_seen_ns: now_ns, ..
    };
    return slot;
}

fn rate_bucket_rem_ns(now_ns: u64, start_ns: u64, window_ns: u64) -> u64 {
    return if now_ns >= start_ns { window_ns - (now_ns - start_ns) } else { window_ns };
}

fn bump_rate_bucket_counter(b: PeerRateState&, now_ns: u64, is_stream: bool) {
    if is_stream { b.curr_streams += 1; } else { b.curr_conns += 1; }
    b.last_seen_ns = now_ns;
}

fn rate_bucket_allows_and_bump(
    b: PeerRateState&, now_ns: u64, window_ns: u64, limit: u32, is_stream: bool,
) -> bool {
    advance_rate_window(b, now_ns, window_ns);
    let rem_ns = rate_bucket_rem_ns(now_ns, b.window_start_ns, window_ns);
    let prev = if is_stream { b.prev_streams } else { b.prev_conns };
    let curr = if is_stream { b.curr_streams } else { b.curr_conns };
    guard curr + sliding_prev_weight(prev, rem_ns, window_ns) < limit else { return false; }
    bump_rate_bucket_counter(b, now_ns, is_stream);
    return true;
}

fn check_and_bump_rate(
    policy: PeerPolicy&, peer_id: const ib::EndpointId&, now_ns: u64, limit: u32, is_stream: bool,
) -> bool {
    guard policy.enforce_rate_limit && policy.rate_window_ns > 0 else { return true; }
    guard limit > 0 else { return false; }
    let slot = find_rate_bucket_slot(policy.rate_buckets, peer_id, now_ns);
    guard slot >= 0 && slot < policy.rate_buckets.len else { return false; }
    return rate_bucket_allows_and_bump(
        policy.rate_buckets[slot], now_ns, policy.rate_window_ns, limit, is_stream,
    );
}

// ---- Policy Screening & Endpoint Enforcement -------------------------------

fn verify_wire_token_caps(
    policy:     const PeerPolicy&,
    peer_id:    const ib::EndpointId&,
    now_ns:     u64,
    token_wire: const u8[:],
) -> u32, bool {
    guard token_wire.len > 0 && policy.has_token_key else { return PEER_CAP_NONE, false; }
    let tok, ok_p = parse_peer_cap_token(token_wire);
    guard ok_p else { return PEER_CAP_NONE, false; }
    guard verify_peer_cap_token(tok, policy.token_mac_key, peer_id, now_ns) else {
        return PEER_CAP_NONE, false;
    }
    return tok.cap_mask, true;
}

fn resolve_peer_auth(
    policy:     const PeerPolicy&,
    peer_id:    const ib::EndpointId&,
    now_ns:     u64,
    token_wire: const u8[:],
) -> PeerAuthResult {
    let ridx = find_peer_rule_idx(policy.rules, peer_id);
    if ridx >= 0 && ridx < policy.rules.len {
        let rule .= policy.rules[ridx];
        guard rule.allow else { return PeerAuthResult { .. }; }
        var caps = rule.cap_mask;
        if token_wire.len > 0 {
            let tcaps, ok_t = verify_wire_token_caps(policy, peer_id, now_ns, token_wire);
            guard ok_t else { return PeerAuthResult { .. }; }
            caps = caps | tcaps;
        }
        return PeerAuthResult { decision: ScreenDecision.Allow, rule_idx: ridx, cap_mask: caps };
    }
    if token_wire.len > 0 {
        let tcaps, ok_t = verify_wire_token_caps(policy, peer_id, now_ns, token_wire);
        guard ok_t else { return PeerAuthResult { .. }; }
        return PeerAuthResult { decision: ScreenDecision.Allow, rule_idx: -1, cap_mask: tcaps };
    }
    guard policy.default_allow else { return PeerAuthResult { .. }; }
    return PeerAuthResult {
        decision: ScreenDecision.Allow,
        rule_idx: -1,
        cap_mask: policy.cap_default,
    };
}

fn check_policy_alpn(policy: const PeerPolicy&, rule_idx: i64, alpn: const u8[:]) -> bool {
    if policy.required_alpn.len > 0 {
        guard alpn.len == policy.required_alpn.len else { return false; }
        guard core::ct_eq_bytes(alpn, policy.required_alpn[..]) else { return false; }
    }
    if rule_idx >= 0 && rule_idx < policy.rules.len {
        let rule .= policy.rules[rule_idx];
        if rule.allowed_alpn.len > 0 {
            let allowed = rule.allowed_alpn[..];
            guard alpn.len == allowed.len && core::ct_eq_bytes(alpn, allowed) else { return false; }
        }
    }
    return true;
}

fn rule_rate_limit(policy: const PeerPolicy&, rule_idx: i64, is_stream: bool) -> u32 {
    var limit = if is_stream { policy.default_max_streams } else { policy.default_max_conns };
    if rule_idx >= 0 && rule_idx < policy.rules.len {
        let rule .= policy.rules[rule_idx];
        let rule_lim = if is_stream { rule.max_streams_per_window } else { rule.max_conns_per_window };
        if rule_lim > 0 { limit = rule_lim; }
    }
    return limit;
}

// Screens an incoming peer connection against ACL rules, token, ALPN, caps, and rate limit.
fn peer_policy_screen_conn(
    policy:       PeerPolicy&, peer_id: const ib::EndpointId&, alpn: const u8[:],
    required_cap: u32, now_ns: u64, token_wire: const u8[:] = "",
) -> ScreenDecision {
    let auth = resolve_peer_auth(policy, peer_id, now_ns, token_wire);
    guard auth.decision == ScreenDecision.Allow else { return auth.decision; }
    guard check_policy_alpn(policy, auth.rule_idx, alpn) else { return ScreenDecision.DenyAlpn; }
    guard (auth.cap_mask & required_cap) == required_cap else { return ScreenDecision.DenyMissingCap; }
    let limit = rule_rate_limit(policy, auth.rule_idx, false);
    guard check_and_bump_rate(policy, peer_id, now_ns, limit, false) else { return ScreenDecision.DenyRateLimited; }
    return ScreenDecision.Allow;
}

// Screens a stream open/request against authorization, capability mask, and stream rate limit.
fn peer_policy_screen_stream(
    policy:       PeerPolicy&, peer_id: const ib::EndpointId&,
    required_cap: u32, now_ns: u64, token_wire: const u8[:] = "",
) -> ScreenDecision {
    let auth = resolve_peer_auth(policy, peer_id, now_ns, token_wire);
    guard auth.decision == ScreenDecision.Allow else { return auth.decision; }
    guard (auth.cap_mask & required_cap) == required_cap else { return ScreenDecision.DenyMissingCap; }
    let limit = rule_rate_limit(policy, auth.rule_idx, true);
    guard check_and_bump_rate(policy, peer_id, now_ns, limit, true) else { return ScreenDecision.DenyRateLimited; }
    return ScreenDecision.Allow;
}

// Maps a `ScreenDecision` to a QUIC `CONNECTION_CLOSE` error code.
fn screen_decision_close_code(dec: ScreenDecision) -> u64 {
    match dec {
        Allow => { return 0; },
        DenyUnauthorized => { return IROH_EP_CRYPTO_ERR_BAD_CERT; },
        DenyAlpn => { return IROH_EP_CRYPTO_ERR_NO_ALPN; },
        DenyRateLimited => { return IROH_EP_APP_ERR_RATE_LIMITED; },
        DenyMissingCap => { return IROH_EP_APP_ERR_MISSING_CAP; },
    }
}

// Maps a `ScreenDecision` to a short UTF-8 close reason phrase.
fn screen_decision_reason(dec: ScreenDecision) -> const u8[:] {
    match dec {
        Allow => { return ""; },
        DenyUnauthorized => { return "peer unauthorized"; },
        DenyAlpn => { return "alpn not permitted"; },
        DenyRateLimited => { return "peer rate limited"; },
        DenyMissingCap => { return "missing capability"; },
    }
}

// Screens an `IncomingReady` endpoint event and closes the QUIC connection on denial.
fn endpoint_screen_incoming(
    ep:           Endpoint&,
    policy:       PeerPolicy&,
    ev:           const IrohEndpointEvent&,
    required_cap: u32,
    now_ns:       u64,
    token_wire:   const u8[:] = "",
) -> ScreenDecision {
    let dec = peer_policy_screen_conn(
        policy, ev.remote_id, ev.alpn[..], required_cap, now_ns, token_wire,
    );
    if dec != ScreenDecision.Allow {
        let code = screen_decision_close_code(dec);
        let reason = screen_decision_reason(dec);
        endpoint_close_conn(ep, ev.conn_id, code, reason);
    }
    return dec;
}
