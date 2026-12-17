// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Multi-relay failover pool (`RelayPool`) ranked by `NetReport` RTT/health
// and deterministic Prometheus/OpenMetrics text formatting (`RelayMetricsSnapshot`).
namespace iroh_relay;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import net_report.report;
import .proto;
import .client;

namespace core = wing_core;
namespace ib = iroh_base;
namespace inr = iroh_net_report;

// Bounded pool capacity matching `iroh` multi-relay candidate tracking.
const RELAY_POOL_MAX_CANDIDATES:     i64 = 8;
const RELAY_POOL_COOLDOWN_BASE_NS:   i64 = 5000000000;   // 5s initial reconnect cooldown
const RELAY_POOL_COOLDOWN_MAX_NS:    i64 = 120000000000; // 120s capped exponential backoff
const RELAY_POOL_MAX_SERVER_WAIT_MS: u32 = 300000;       // 5m cap on Restarting reconnect_in_ms
const RELAY_POOL_HYSTERESIS_MAX_PCT: i64 = 99;           // Hysteresis ceiling matching NetReport

enum RelayHealthState {
    Ready,
    Degraded,
    Restarting,
    Failed,
}

enum RelayFailoverReason {
    None,
    Manual,
    DialFailed,
    DialTimeout,
    ServerRestarting,
    FrameReadError,
    FrameSendError,
    PeerClosed,
    UnhealthyStatus,
}

struct RelayPoolEntry {
    relay_url:            ib::RelayUrl     = ib::RelayUrl { .. },
    rtt_ns:               i64              = 0,
    has_rtt:              bool             = false,
    health:               RelayHealthState = RelayHealthState.Ready,
    last_status:          RelayStatusCode  = RelayStatusCode.Healthy,
    consecutive_failures: u32              = 0,
    reconnect_at_ns:      i64              = 0,
    try_for_until_ns:     i64              = 0,
    last_connect_ok:      bool             = false,
    priority_bias:        i64              = 0,
}

struct RelayPoolConfig {
    secret_key:           ib::SecretKey        = ib::SecretKey { .. },
    min_protocol_version: RelayProtocolVersion = RelayProtocolVersion.V2,
    auth_token:           u8[..256]            = [],
    custom_ca_der:        u8[..4096]           = [],
    allow_loopback_ssrf:  bool                 = false,
    allow_insecure_tls:   bool                 = false,
    connect_timeout_ms:   u32                  = 5000,
    read_timeout_ms:      u32                  = 5000,
    hysteresis_pct:       i64                  = 15,
    dial_enabled:         bool                 = true,
    cooldown_base_ns:     i64                  = RELAY_POOL_COOLDOWN_BASE_NS,
    cooldown_max_ns:      i64                  = RELAY_POOL_COOLDOWN_MAX_NS,
}

struct RelayPool {
    cfg:                  RelayPoolConfig     = RelayPoolConfig { .. },
    entries:              RelayPoolEntry[..8] = [],
    active_idx:           i64                 = -1,
    has_home_relay:       bool                = false,
    home_relay:           ib::RelayUrl        = ib::RelayUrl { .. },
    last_failover_reason: RelayFailoverReason = RelayFailoverReason.None,
    failover_count:       u64                 = 0,
    dial_attempts:        u64                 = 0,
    dial_failures:        u64                 = 0,
    datagrams_sent:       u64                 = 0,
    datagrams_recv:       u64                 = 0,
    pings_recv:           u64                 = 0,
    restarting_events:    u64                 = 0,
    client:               RelayClient         = RelayClient { .. },
}

struct RelayMetricsSnapshot {
    active_sessions:       u64 = 0,
    sessions_accepted:     u64 = 0,
    sessions_disconnected: u64 = 0,
    datagrams_forwarded:   u64 = 0,
    datagrams_dropped:     u64 = 0,
    bytes_forwarded:       u64 = 0,
    pings_received:        u64 = 0,
    pongs_sent:            u64 = 0,
    auth_failures:         u64 = 0,
    active_failovers:      u64 = 0,
    restarting_frames:     u64 = 0,
    healthy_relays:        u64 = 0,
}

fn resolve_pool_now_ns(now_ns: i64) -> i64 {
    return if now_ns > 0 { now_ns } else { max(0, core::sim_now_ns()) };
}

fn relay_health_rank(h: RelayHealthState) -> i64 {
    return match h {
        Ready => 0,
        Degraded => 1,
        Restarting => 2,
        Failed => 3,
    };
}

// Closes the active relay connection and securely wipes key/token material inside `pool`.
fn relay_pool_clear_secrets(pool: RelayPool&) {
    relay_client_close(pool.client);
    pool.active_idx = -1;
    ib::zeroize_secret_key(pool.cfg.secret_key);
    core::secure_zeroize_slice(pool.cfg.auth_token[..]);
}

fn update_existing_pool_candidate(
    pool:          RelayPool&,
    norm:          const ib::RelayUrl&,
    rtt_ns:        i64,
    priority_bias: i64,
) -> bool {
    for &e in pool.entries {
        if core::ct_eq_bytes(e.relay_url.raw[..], norm.raw[..]) {
            if rtt_ns > 0 {
                e.rtt_ns = rtt_ns;
                e.has_rtt = true;
            }
            e.priority_bias = priority_bias;
            return true;
        }
    }
    return false;
}

// Adds or updates a relay candidate URL and measured RTT (`ns`, or `0` if unknown).
fn relay_pool_add_candidate(
    pool:          RelayPool&,
    raw_url:       const u8[:],
    rtt_ns:        i64 = 0,
    priority_bias: i64 = 0,
) -> bool {
    guard rtt_ns >= 0 else { return false; }
    var norm = ib::RelayUrl { .. };
    guard ib::parse_relay_url(raw_url, norm) else { return false; }
    if update_existing_pool_candidate(pool, norm, rtt_ns, priority_bias) { return true; }
    return pool.entries.try_push(RelayPoolEntry {
        relay_url:     norm,
        rtt_ns:        rtt_ns,
        has_rtt:       rtt_ns > 0,
        priority_bias: priority_bias,
        ..
    });
}

fn is_pool_entry_slower(pool: const RelayPool&, idx: i64, worst_idx: i64) -> bool {
    guard idx >= 0 && idx < pool.entries.len else { return false; }
    if worst_idx < 0 || worst_idx >= pool.entries.len { return true; }
    let cur .= pool.entries[idx];
    let wst .= pool.entries[worst_idx];
    return (!cur.has_rtt && wst.has_rtt) || (cur.has_rtt && wst.has_rtt && cur.rtt_ns > wst.rtt_ns);
}

fn find_slowest_replaceable_idx(pool: const RelayPool&) -> i64 {
    var worst_idx: i64 = -1;
    for i in pool.entries.len {
        if i != pool.active_idx && is_pool_entry_slower(pool, i, worst_idx) {
            worst_idx = i;
        }
    }
    return worst_idx;
}

fn should_replace_slowest_entry(wst: const RelayPoolEntry&, best_ns: i64) -> bool {
    return !wst.has_rtt || best_ns < wst.rtt_ns;
}

fn maybe_replace_slowest_candidate(pool: RelayPool&, lat: const inr::RelayLatencyEntry&) {
    guard lat.best_ns > 0 else { return; }
    let worst_idx = find_slowest_replaceable_idx(pool);
    guard worst_idx >= 0 && worst_idx < pool.entries.len else { return; }
    if should_replace_slowest_entry(pool.entries[worst_idx], lat.best_ns) {
        pool.entries[worst_idx] = RelayPoolEntry {
            relay_url: lat.relay_url, rtt_ns: lat.best_ns, has_rtt: true, ..
        };
    }
}

fn sync_net_latency_entry(pool: RelayPool&, lat: const inr::RelayLatencyEntry&) -> bool {
    if update_existing_pool_candidate(pool, lat.relay_url, lat.best_ns, 0) {
        return true;
    }
    if pool.entries.len < RELAY_POOL_MAX_CANDIDATES {
        return relay_pool_add_candidate(pool, lat.relay_url.raw[..], lat.best_ns);
    }
    maybe_replace_slowest_candidate(pool, lat);
    return true;
}

// Synchronizes candidate relay RTT rankings and preferred relay hint from `NetReport`.
fn relay_pool_sync_net_report(pool: RelayPool&, rep: const inr::NetReport&) -> bool {
    for &lat in rep.relay_latencies {
        guard sync_net_latency_entry(pool, lat) else { return false; }
    }
    if rep.has_preferred_relay {
        pool.home_relay = rep.preferred_relay;
        pool.has_home_relay = true;
    }
    return true;
}

fn apply_pool_entry_health(
    e:           RelayPoolEntry&,
    status:      RelayStatusCode,
    cooldown_ns: i64,
    t_now:       i64,
) {
    e.last_status = status;
    if status == RelayStatusCode.Healthy {
        e.health = RelayHealthState.Ready;
        e.consecutive_failures = 0;
        e.reconnect_at_ns = 0;
        return;
    }
    e.health = RelayHealthState.Degraded;
    if status == RelayStatusCode.RateLimited {
        e.reconnect_at_ns = core::add_sat_i64(t_now, cooldown_ns);
    }
}

// Applies a received `RelayStatusCode` health update to candidate `url`.
fn relay_pool_update_health(
    pool:   RelayPool&,
    url:    const ib::RelayUrl&,
    status: RelayStatusCode,
    now_ns: i64 = 0,
) -> bool {
    let t_now = resolve_pool_now_ns(now_ns);
    for &e in pool.entries {
        if core::ct_eq_bytes(e.relay_url.raw[..], url.raw[..]) {
            apply_pool_entry_health(e, status, pool.cfg.cooldown_base_ns, t_now);
            return true;
        }
    }
    return false;
}

fn is_pool_entry_better(
    cand:     const RelayPoolEntry&,
    cand_idx: i64,
    best:     const RelayPoolEntry&,
    best_idx: i64,
) -> bool {
    let ch = relay_health_rank(cand.health);
    let bh = relay_health_rank(best.health);
    if ch != bh { return ch < bh; }
    if cand.consecutive_failures != best.consecutive_failures {
        return cand.consecutive_failures < best.consecutive_failures;
    }
    if cand.has_rtt != best.has_rtt { return cand.has_rtt; }
    if cand.has_rtt && cand.rtt_ns != best.rtt_ns { return cand.rtt_ns < best.rtt_ns; }
    if cand.priority_bias != best.priority_bias { return cand.priority_bias < best.priority_bias; }
    return cand_idx < best_idx;
}

fn is_entry_eligible(entry: const RelayPoolEntry&, t_now: i64) -> bool {
    return entry.reconnect_at_ns == 0 || t_now >= entry.reconnect_at_ns;
}

fn should_shift_ranked_left(pool: const RelayPool&, key_idx: i64, cur_idx: i64) -> bool {
    guard key_idx >= 0 && key_idx < pool.entries.len else { return false; }
    guard cur_idx >= 0 && cur_idx < pool.entries.len else { return false; }
    return is_pool_entry_better(pool.entries[key_idx], key_idx, pool.entries[cur_idx], cur_idx);
}

fn try_shift_ranked_slot(
    pool:        const RelayPool&,
    out_indices: i64[..8]&,
    key_idx:     i64,
    j:           i64,
    dst_pos:     i64,
) -> bool {
    guard j >= 0 && j < out_indices.len && dst_pos >= 0 && dst_pos < out_indices.len else {
        return false;
    }
    let cur_idx = out_indices[j];
    guard should_shift_ranked_left(pool, key_idx, cur_idx) else { return false; }
    out_indices[dst_pos] = cur_idx;
    return true;
}

fn insert_ranked_idx(pool: const RelayPool&, out_indices: i64[..8]&, pos: i64) {
    guard pos > 0 && pos < out_indices.len else { return; }
    let key_idx = out_indices[pos];
    var dst_pos = pos;
    for step in pos {
        let j = pos - 1 - step;
        if !try_shift_ranked_slot(pool, out_indices, key_idx, j, dst_pos) { break; }
        dst_pos = j;
    }
    if dst_pos >= 0 && dst_pos < out_indices.len { out_indices[dst_pos] = key_idx; }
}

// Populates `out_indices` with eligible relay candidate indices ordered best-first.
fn relay_pool_ranked_indices(
    pool:        const RelayPool&,
    now_ns:      i64,
    exclude_idx: i64,
    out_indices: i64[..8]&,
) {
    out_indices.clear();
    let t_now = resolve_pool_now_ns(now_ns);
    for i in pool.entries.len {
        if i == exclude_idx || !is_entry_eligible(pool.entries[i], t_now) { continue; }
        let _ = out_indices.try_push(i);
    }
    let n = out_indices.len;
    var i: i64 = 1;
    while i < n {
        insert_ranked_idx(pool, out_indices, i);
        i += 1;
    }
}

fn compute_pool_backoff_ns(cfg: const RelayPoolConfig&, failures: u32) -> i64 {
    let base = max(cfg.cooldown_base_ns, 1000000);
    let cap_ns = max(cfg.cooldown_max_ns, base);
    let shift = min(max((failures as i64) - 1, 0), 8);
    if base > (cap_ns >> shift) { return cap_ns; }
    return min(base << shift, cap_ns);
}

fn mark_pool_entry_failure(
    pool:            RelayPool&,
    idx:             i64,
    reason:          RelayFailoverReason,
    reconnect_in_ms: u32,
    t_now:           i64,
) {
    guard idx >= 0 && idx < pool.entries.len else { return; }
    let e .= pool.entries[idx];
    e.last_connect_ok = false;
    if reason == RelayFailoverReason.ServerRestarting {
        e.health = RelayHealthState.Restarting;
        pool.restarting_events = core::add_sat_u64(pool.restarting_events, 1);
        let wait_ms = min(reconnect_in_ms, RELAY_POOL_MAX_SERVER_WAIT_MS);
        let wait_ns = if wait_ms > 0 {
            (wait_ms as i64) * 1000000
        } else {
            pool.cfg.cooldown_base_ns
        };
        e.reconnect_at_ns = core::add_sat_i64(t_now, max(wait_ns, 1));
        return;
    }
    if reason == RelayFailoverReason.UnhealthyStatus {
        e.health = RelayHealthState.Degraded;
    } else {
        e.health = RelayHealthState.Failed;
    }
    e.consecutive_failures += 1;
    let backoff_ns = compute_pool_backoff_ns(pool.cfg, e.consecutive_failures);
    e.reconnect_at_ns = core::add_sat_i64(t_now, backoff_ns);
}

fn commit_pool_candidate_dial(pool: RelayPool&, next_cli: RelayClient&, cand_idx: i64) -> bool {
    relay_client_close(pool.client);
    pool.client = copy(next_cli);
    pool.active_idx = cand_idx;
    guard cand_idx >= 0 && cand_idx < pool.entries.len else { return false; }
    let e .= pool.entries[cand_idx];
    e.health = RelayHealthState.Ready;
    e.last_status = RelayStatusCode.Healthy;
    e.consecutive_failures = 0;
    e.reconnect_at_ns = 0;
    e.last_connect_ok = true;
    pool.home_relay = e.relay_url;
    pool.has_home_relay = true;
    return true;
}

fn dial_pool_candidate(pool: RelayPool&, cand_idx: i64, t_now: i64) -> bool {
    guard cand_idx >= 0 && cand_idx < pool.entries.len else { return false; }
    var dial_cfg = RelayClientConfig {
        secret_key:           pool.cfg.secret_key,
        relay_url:            pool.entries[cand_idx].relay_url,
        min_protocol_version: pool.cfg.min_protocol_version,
        auth_token:           pool.cfg.auth_token,
        custom_ca_der:        pool.cfg.custom_ca_der,
        allow_loopback_ssrf:  pool.cfg.allow_loopback_ssrf,
        allow_insecure_tls:   pool.cfg.allow_insecure_tls,
        connect_timeout_ms:   pool.cfg.connect_timeout_ms,
        read_timeout_ms:      pool.cfg.read_timeout_ms,
    };
    defer ib::zeroize_secret_key(dial_cfg.secret_key);
    defer core::secure_zeroize_slice(dial_cfg.auth_token[..]);

    pool.dial_attempts = core::add_sat_u64(pool.dial_attempts, 1);
    var next_cli = RelayClient { .. };
    if !relay_client_connect(dial_cfg, next_cli) {
        pool.dial_failures = core::add_sat_u64(pool.dial_failures, 1);
        mark_pool_entry_failure(pool, cand_idx, RelayFailoverReason.DialFailed, 0, t_now);
        return false;
    }
    return commit_pool_candidate_dial(pool, next_cli, cand_idx);
}

fn is_within_hysteresis_pct(
    act:            const RelayPoolEntry&,
    cand:           const RelayPoolEntry&,
    hysteresis_pct: i64,
) -> bool {
    guard act.health == RelayHealthState.Ready && act.has_rtt && cand.has_rtt else {
        return false;
    }
    let pct = min(max(hysteresis_pct, 0), RELAY_POOL_HYSTERESIS_MAX_PCT);
    guard pct > 0 && act.rtt_ns > 0 && cand.rtt_ns >= 0 else { return false; }
    let k = 100 - pct;
    let threshold = (act.rtt_ns / 100) * k + ((act.rtt_ns % 100) * k + 99) / 100;
    return cand.rtt_ns >= threshold;
}

fn should_keep_active_hysteresis(pool: const RelayPool&, best_idx: i64) -> bool {
    let aidx = pool.active_idx;
    guard aidx >= 0 && aidx < pool.entries.len else { return false; }
    if best_idx == aidx { return true; }
    guard best_idx >= 0 && best_idx < pool.entries.len else { return false; }
    return is_within_hysteresis_pct(pool.entries[aidx], pool.entries[best_idx], pool.cfg.hysteresis_pct);
}

fn select_ranked_pool_head(pool: RelayPool&, ranked: const i64[..8]&) -> bool {
    guard ranked.len > 0 else { return false; }
    let first_idx = ranked[0];
    guard first_idx >= 0 && first_idx < pool.entries.len else { return false; }
    pool.active_idx = first_idx;
    pool.home_relay = pool.entries[first_idx].relay_url;
    pool.has_home_relay = true;
    return true;
}

fn connect_ranked_pool(pool: RelayPool&, ranked: const i64[..8]&, t_now: i64) -> bool {
    if !pool.cfg.dial_enabled {
        return select_ranked_pool_head(pool, ranked);
    }
    for r_idx in ranked {
        if dial_pool_candidate(pool, r_idx, t_now) { return true; }
    }
    return false;
}

// Connects to the highest-ranked healthy relay candidate, falling back on dial failure/timeout.
fn relay_pool_connect_best(pool: RelayPool&, now_ns: i64 = 0) -> bool {
    let t_now = resolve_pool_now_ns(now_ns);
    var ranked: i64[..8] = [];
    relay_pool_ranked_indices(pool, t_now, -1, ranked);
    guard ranked.len > 0 else { return false; }
    let can_keep = if pool.cfg.dial_enabled { pool.client.open } else { pool.active_idx >= 0 };
    if can_keep && should_keep_active_hysteresis(pool, ranked[0]) { return true; }
    return connect_ranked_pool(pool, ranked, t_now);
}

// Closes the active relay connection, records cooldown for `reason`, and fails over to the next
// highest-ranked healthy relay.
fn relay_pool_failover_next(
    pool:            RelayPool&,
    reason:          RelayFailoverReason,
    reconnect_in_ms: u32 = 0,
    now_ns:          i64 = 0,
) -> bool {
    let t_now = resolve_pool_now_ns(now_ns);
    let failed_idx = pool.active_idx;
    relay_client_close(pool.client);
    pool.active_idx = -1;
    pool.last_failover_reason = reason;
    pool.failover_count = core::add_sat_u64(pool.failover_count, 1);
    if failed_idx >= 0 && failed_idx < pool.entries.len {
        mark_pool_entry_failure(pool, failed_idx, reason, reconnect_in_ms, t_now);
    }
    var ranked: i64[..8] = [];
    relay_pool_ranked_indices(pool, t_now, failed_idx, ranked);
    return connect_ranked_pool(pool, ranked, t_now);
}

fn handle_restarting_outcome(pool: RelayPool&, ev: const RelayToClientMsg&, t_now: i64) -> i32 {
    let aidx = pool.active_idx;
    if ev.try_for_ms > 0 && aidx >= 0 && aidx < pool.entries.len {
        let tf_ms = min(ev.try_for_ms, RELAY_POOL_MAX_SERVER_WAIT_MS);
        pool.entries[aidx].try_for_until_ns = core::add_sat_i64(t_now, (tf_ms as i64) * 1000000);
    }
    let ok_fo = relay_pool_failover_next(
        pool, RelayFailoverReason.ServerRestarting, ev.reconnect_in_ms, t_now,
    );
    return if ok_fo { 2 } else { 0 };
}

fn record_active_msg_outcome(pool: RelayPool&, ev: const RelayToClientMsg&, t_now: i64) {
    let aidx = pool.active_idx;
    if ev.kind == RelayToClientKind.Status && aidx >= 0 && aidx < pool.entries.len {
        let url = pool.entries[aidx].relay_url;
        let _ = relay_pool_update_health(pool, url, ev.status_code, t_now);
        return;
    }
    if ev.kind == RelayToClientKind.Datagrams {
        pool.datagrams_recv = core::add_sat_u64(pool.datagrams_recv, 1);
    } else if ev.kind == RelayToClientKind.Pong {
        pool.pings_recv = core::add_sat_u64(pool.pings_recv, 1);
    }
}

// Processes a receive result `(rc, ev)`, driving automatic failover on Restarting/EOF/errors.
// Returns `1` = message ready, `2` = failed over to backup, `-2` = timeout, `<=0` = disconnected.
fn relay_pool_handle_recv_outcome(
    pool:   RelayPool&,
    rc:     i32,
    ev:     const RelayToClientMsg&,
    now_ns: i64 = 0,
) -> i32 {
    let t_now = resolve_pool_now_ns(now_ns);
    if rc == -2 { return -2; }
    if rc == 0 || rc == -1 {
        let reason = if rc == 0 {
            RelayFailoverReason.PeerClosed
        } else {
            RelayFailoverReason.FrameReadError
        };
        return if relay_pool_failover_next(pool, reason, 0, t_now) { 2 } else { rc };
    }
    guard rc == 1 else { return rc; }
    if ev.kind == RelayToClientKind.Restarting {
        return handle_restarting_outcome(pool, ev, t_now);
    }
    record_active_msg_outcome(pool, ev, t_now);
    return 1;
}

// Polls the active relay connection for the next event, failing over automatically on errors.
fn relay_pool_poll_recv(
    pool:        RelayPool&,
    timeout_ms:  u32,
    out_ev:      RelayToClientMsg&,
    out_payload: u8[>..]&,
    now_ns:      i64 = 0,
) -> i32 {
    out_ev = RelayToClientMsg { .. };
    out_payload.clear();
    let t_now = resolve_pool_now_ns(now_ns);
    if !pool.client.open {
        return if relay_pool_connect_best(pool, t_now) { 2 } else { 0 };
    }
    let rc = relay_client_recv(pool.client, timeout_ms, out_ev, out_payload);
    return relay_pool_handle_recv_outcome(pool, rc, out_ev, t_now);
}

// Sends a datagram through the active relay, failing over and retrying once on send failure.
fn relay_pool_send_datagram(
    pool:         RelayPool&,
    dst_id:       const ib::EndpointId&,
    payload:      const u8[:],
    ecn:          u8  = 0,
    segment_size: u16 = 0,
    now_ns:       i64 = 0,
) -> bool {
    let extra: i64 = if segment_size > 0 { 35 } else { 33 };
    guard payload.len > 0 && payload.len < RELAY_MAX_PACKET_SIZE - extra else { return false; }
    let t_now = resolve_pool_now_ns(now_ns);
    if !pool.client.open {
        guard relay_pool_connect_best(pool, t_now) else { return false; }
    }
    if relay_client_send_datagram(pool.client, dst_id, payload, ecn, segment_size) {
        pool.datagrams_sent = core::add_sat_u64(pool.datagrams_sent, 1);
        return true;
    }
    guard relay_pool_failover_next(pool, RelayFailoverReason.FrameSendError, 0, t_now) else {
        return false;
    }
    guard relay_client_send_datagram(pool.client, dst_id, payload, ecn, segment_size) else {
        return false;
    }
    pool.datagrams_sent = core::add_sat_u64(pool.datagrams_sent, 1);
    return true;
}

// Populates pool failover and health counters inside `snap`.
fn relay_metrics_apply_pool(snap: RelayMetricsSnapshot&, pool: const RelayPool&) {
    var healthy: i64 = 0;
    for i in pool.entries.len {
        if pool.entries[i].health == RelayHealthState.Ready { healthy += 1; }
    }
    snap.healthy_relays = healthy as u64;
    snap.active_failovers = pool.failover_count;
    snap.restarting_frames = pool.restarting_events;
}

struct PromMetricRow {
    name: const u8[:],
    kind: const u8[:],
    help: const u8[:],
    val:  u64,
}

fn append_prom_metric<B>(row: const PromMetricRow&, out: B&) -> bool {
    var num_buf: u8[..32] = [];
    core::format_u64_dec(row.val, num_buf);
    return out.try_append("# HELP ") && out.try_append(row.name) && out.try_push(' ')
        && out.try_append(row.help) && out.try_append("\n# TYPE ") && out.try_append(row.name)
        && out.try_push(' ') && out.try_append(row.kind) && out.try_push('\n')
        && out.try_append(row.name) && out.try_push(' ') && out.try_append(num_buf[..])
        && out.try_push('\n');
}

const PROM_H_DISC:      const u8[:] = "Total relay client sessions disconnected.";
const PROM_H_DGFWD:     const u8[:] = "Total relayed datagram frames forwarded.";
const PROM_H_DGDROP:    const u8[:] = "Total relayed datagrams dropped.";
const PROM_H_BYTES:     const u8[:] = "Total relayed datagram payload bytes forwarded.";
const PROM_H_FAILOVERS: const u8[:] = "Total active relay pool failover transitions.";
const PROM_H_HEALTHY:   const u8[:] = "Healthy candidate relays currently tracked in pool.";

fn pr(is_gauge: bool, n: const u8[:], h: const u8[:], v: u64) -> PromMetricRow {
    let k = if is_gauge { "gauge" } else { "counter" };
    return PromMetricRow { name: n, kind: k, help: h, val: v };
}

fn build_prom_rows(snap: const RelayMetricsSnapshot&) -> PromMetricRow[12] {
    return [
        pr(true, "iroh_relay_sessions_active", "Currently open relay client sessions.", snap.active_sessions),
        pr(false, "iroh_relay_sessions_accepted_total", "Total relay client sessions accepted.", snap.sessions_accepted),
        pr(false, "iroh_relay_sessions_disconnected_total", PROM_H_DISC, snap.sessions_disconnected),
        pr(false, "iroh_relay_datagrams_forwarded_total", PROM_H_DGFWD, snap.datagrams_forwarded),
        pr(false, "iroh_relay_datagrams_dropped_total", PROM_H_DGDROP, snap.datagrams_dropped),
        pr(false, "iroh_relay_bytes_forwarded_total", PROM_H_BYTES, snap.bytes_forwarded),
        pr(false, "iroh_relay_pings_received_total", "Total relay Ping frames received.", snap.pings_received),
        pr(false, "iroh_relay_pongs_sent_total", "Total relay Pong frames sent.", snap.pongs_sent),
        pr(false, "iroh_relay_auth_failures_total", "Total relay authentication failures.", snap.auth_failures),
        pr(false, "iroh_relay_active_failovers_total", PROM_H_FAILOVERS, snap.active_failovers),
        pr(false, "iroh_relay_restarting_frames_total", "Total server Restarting frames handled.", snap.restarting_frames),
        pr(true, "iroh_relay_pool_healthy_relays", PROM_H_HEALTHY, snap.healthy_relays),
    ];
}

// Formats `snap` into deterministic OpenMetrics/Prometheus text (`# HELP` / `# TYPE`).
// Rolls back `out` completely if buffer capacity is exceeded.
fn format_relay_prometheus_metrics<B>(snap: const RelayMetricsSnapshot&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let rows = build_prom_rows(snap);
    for row in rows {
        guard append_prom_metric(row, out) else { return false; }
    }
    committed = true;
    return true;
}
