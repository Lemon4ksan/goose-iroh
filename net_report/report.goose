// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QAD-assisted NAT/hairpin report, portmap capability aggregation, and best-relay selection.
namespace iroh_net_report;

import std;
import base.endpoint_id;
import .probe;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

namespace core = wing_core;
namespace ib = iroh_base;
namespace net = wing_net;

const NET_REPORT_MAX_RELAYS:         i64   = 16;
const NET_REPORT_HAIRPIN_MAGIC:      u8[4] = ['I', 'R', 'H', 'P'];
const NET_REPORT_HAIRPIN_LEN:        i64   = 20;
const NET_REPORT_HAIRPIN_POLL_ITERS: i64   = 8;

// Highest-priority discovered NAT port-mapping mechanism.
enum PortMapKind {
    None,
    Pcp,
    NatPmp,
    Upnp,
}

// Relay latency probe transport category.
enum RelayProbeKind {
    Http,
    QadIpv4,
    QadIpv6,
}

// Aggregated NAT portmapper capability and external mapping state.
struct PortMapSupport {
    pcp_ok:           bool         = false,
    nat_pmp_ok:       bool         = false,
    upnp_ok:          bool         = false,
    preferred:        PortMapKind  = PortMapKind.None,
    has_external_ip:  bool         = false,
    external_ip:      core::IpAddr = core::IpAddr { .. },
    external_port:    u16          = 0,
    lifetime_seconds: u32          = 0,
    upnp_location:    u8[..256]    = [],
}

// Per-relay measured latencies across HTTP `/generate_204` and QAD probes.
struct RelayLatencyEntry {
    relay_url:  ib::RelayUrl = ib::RelayUrl { .. },
    has_http:   bool         = false,
    http_ns:    i64          = 0,
    has_qad_v4: bool         = false,
    qad_v4_ns:  i64          = 0,
    has_qad_v6: bool         = false,
    qad_v6_ns:  i64          = 0,
    best_ns:    i64          = 0,
}

// Observed external address + RTT reported via QUIC Address Discovery (QAD).
struct QadObservation {
    relay_url:     ib::RelayUrl = ib::RelayUrl { .. },
    observed_ip:   core::IpAddr = core::IpAddr { .. },
    observed_port: u16          = 0,
    latency_ns:    i64          = 0,
}

// Result of a bounded UDP NAT hairpinning probe.
struct HairpinProbeResult {
    hairpinning: bool = false,
    probe_ok:    bool = false,
    latency_ns:  i64  = 0,
}

// Configuration for bounded gateway portmapper discovery (`PCP`, `NAT-PMP`, `UPnP`).
struct PortMapProbeConfig {
    gateway_ip:       u8[..64]     = [],
    natpmp_pcp_port:  u16          = 5351,
    ssdp_ip:          u8[..64]     = [],
    ssdp_port:        u16          = 1900,
    local_ip:         core::IpAddr = core::IpAddr { .. },
    local_port:       u16          = 0,
    lifetime_seconds: u32          = 7200,
    timeout_ms:       u32          = 500,
}

// Complete NAT, connectivity, portmapper, and relay latency report.
struct NetReport {
    udp_v4:                      bool                    = false,
    udp_v6:                      bool                    = false,
    has_mapping_varies_v4:       bool                    = false,
    mapping_varies_by_dest_ipv4: bool                    = false,
    has_mapping_varies_v6:       bool                    = false,
    mapping_varies_by_dest_ipv6: bool                    = false,
    has_hairpinning:             bool                    = false,
    hairpinning:                 bool                    = false,
    has_captive_portal:          bool                    = false,
    captive_portal:              bool                    = false,
    has_global_v4:               bool                    = false,
    global_v4:                   ib::IpPortAddr          = ib::IpPortAddr { .. },
    has_global_v6:               bool                    = false,
    global_v6:                   ib::IpPortAddr          = ib::IpPortAddr { .. },
    portmap:                     PortMapSupport          = PortMapSupport { .. },
    has_preferred_relay:         bool                    = false,
    preferred_relay:             ib::RelayUrl            = ib::RelayUrl { .. },
    relay_latencies:             RelayLatencyEntry[..16] = [],
}

fn find_relay_entry_idx(rep: const NetReport&, url: const ib::RelayUrl&) -> i64 {
    for i in rep.relay_latencies.len {
        let entry .= rep.relay_latencies[i];
        if core::ct_eq_bytes(entry.relay_url.raw[..], url.raw[..]) {
            return i;
        }
    }
    return -1;
}

fn update_min_ns(has_cur: bool&, cur_ns: i64&, sample_ns: i64) {
    if !has_cur || sample_ns < cur_ns {
        has_cur = true;
        cur_ns = sample_ns;
    }
}

fn recompute_relay_best_ns(entry: RelayLatencyEntry&) {
    var best: i64 = 0;
    if entry.has_http {
        best = entry.http_ns;
    }
    if entry.has_qad_v4 && (best == 0 || entry.qad_v4_ns < best) {
        best = entry.qad_v4_ns;
    }
    if entry.has_qad_v6 && (best == 0 || entry.qad_v6_ns < best) {
        best = entry.qad_v6_ns;
    }
    entry.best_ns = best;
}

fn apply_relay_latency_sample(
    entry:      RelayLatencyEntry&,
    kind:       RelayProbeKind,
    latency_ns: i64,
) {
    match kind {
        Http => update_min_ns(entry.has_http, entry.http_ns, latency_ns),
        QadIpv4 => update_min_ns(entry.has_qad_v4, entry.qad_v4_ns, latency_ns),
        QadIpv6 => update_min_ns(entry.has_qad_v6, entry.qad_v6_ns, latency_ns),
    }
    recompute_relay_best_ns(entry);
}

// Records a relay RTT sample and updates the minimum known latency for that relay.
fn record_relay_latency(
    rep:        NetReport&,
    relay_url:  const ib::RelayUrl&,
    kind:       RelayProbeKind,
    latency_ns: i64,
) -> bool {
    guard latency_ns > 0 else { return false; }
    var norm = ib::RelayUrl { .. };
    guard ib::parse_relay_url(relay_url.raw[..], norm) else { return false; }
    for i in rep.relay_latencies.len {
        let entry .= rep.relay_latencies[i];
        if core::ct_eq_bytes(entry.relay_url.raw[..], norm.raw[..]) {
            apply_relay_latency_sample(entry, kind, latency_ns);
            return true;
        }
    }
    var fresh = RelayLatencyEntry { relay_url: norm, .. };
    apply_relay_latency_sample(fresh, kind, latency_ns);
    return rep.relay_latencies.try_push(fresh);
}

fn find_best_relay_idx(rep: const NetReport&) -> i64, i64 {
    var best_idx: i64 = -1;
    var best_ns:  i64 = 0;
    for i in rep.relay_latencies.len {
        let cand_ns = rep.relay_latencies[i].best_ns;
        if cand_ns > 0 && (best_idx < 0 || cand_ns < best_ns) {
            best_idx = i;
            best_ns = cand_ns;
        }
    }
    return best_idx, best_ns;
}

fn should_keep_preferred_relay(rep: const NetReport&, new_ns: i64, pct: i64) -> bool {
    guard rep.has_preferred_relay && pct > 0 && new_ns >= 0 else { return false; }
    let cur_idx = find_relay_entry_idx(rep, rep.preferred_relay);
    guard cur_idx >= 0 && cur_idx < rep.relay_latencies.len else { return false; }
    let cur_ns = rep.relay_latencies[cur_idx].best_ns;
    guard cur_ns > 0 else { return false; }
    let k = 100 - pct;
    let threshold = (cur_ns / 100) * k + ((cur_ns % 100) * k + 99) / 100;
    return new_ns >= threshold;
}

// Selects the lowest-latency relay, preserving the current preference within `hysteresis_pct`.
fn select_best_relay(rep: NetReport&, hysteresis_pct: i64 = 0) -> ib::RelayUrl, bool {
    let best_idx, best_ns = find_best_relay_idx(rep);
    guard best_idx >= 0 && best_idx < rep.relay_latencies.len else {
        return ib::RelayUrl { .. }, false;
    }
    let pct = min(max(hysteresis_pct, 0), 99);
    if should_keep_preferred_relay(rep, best_ns, pct) { return rep.preferred_relay, true; }
    rep.preferred_relay = rep.relay_latencies[best_idx].relay_url;
    rep.has_preferred_relay = true;
    return rep.preferred_relay, true;
}

// Builds a `QadObservation` from a QAD `ObservedAddress` literal string and port.
fn qad_observation_from_address(
    relay_url:  const ib::RelayUrl&,
    ip_str:     const u8[:],
    port:       u16,
    latency_ns: i64,
) -> QadObservation, bool {
    guard port != 0 else { return QadObservation { .. }, false; }
    let ip, ok_ip = core::parse_ip_addr(ip_str);
    guard ok_ip && ip.family != core::IpFamily.Unknown else {
        return QadObservation { .. }, false;
    }
    return QadObservation {
        relay_url:     relay_url,
        observed_ip:   collapse_v4_mapped_ip(ip),
        observed_port: port,
        latency_ns:    latency_ns,
    }, true;
}

fn update_qad_family(
    ip:          const core::IpAddr&,
    port:        u16,
    has_global:  bool&,
    global_addr: ib::IpPortAddr&,
    has_varies:  bool&,
    varies:      bool&,
) {
    if !has_global {
        has_global = true;
        global_addr = ib::IpPortAddr { ip: ip, port: port };
        return;
    }
    let same = global_addr.port == port && core::ip_addr_equals(global_addr.ip, ip);
    if same {
        if !has_varies {
            has_varies = true;
            varies = false;
        }
    } else {
        has_varies = true;
        varies = true;
    }
}

// Ingests a QUIC Address Discovery observation into `rep`, tracking NAT mapping stability.
fn record_qad_observation(rep: NetReport&, obs: const QadObservation&) -> bool {
    guard obs.observed_port != 0 else { return false; }
    let norm_ip = collapse_v4_mapped_ip(obs.observed_ip);
    guard norm_ip.family != core::IpFamily.Unknown else { return false; }
    if norm_ip.family == core::IpFamily.V4 {
        rep.udp_v4 = true;
        if obs.relay_url.raw.len > 0 && obs.latency_ns > 0 {
            let _ = record_relay_latency(rep, obs.relay_url, RelayProbeKind.QadIpv4, obs.latency_ns);
        }
        update_qad_family(
            norm_ip,
            obs.observed_port,
            rep.has_global_v4,
            rep.global_v4,
            rep.has_mapping_varies_v4,
            rep.mapping_varies_by_dest_ipv4,
        );
        return true;
    }
    rep.udp_v6 = true;
    if obs.relay_url.raw.len > 0 && obs.latency_ns > 0 {
        let _ = record_relay_latency(rep, obs.relay_url, RelayProbeKind.QadIpv6, obs.latency_ns);
    }
    update_qad_family(
        norm_ip,
        obs.observed_port,
        rep.has_global_v6,
        rep.global_v6,
        rep.has_mapping_varies_v6,
        rep.mapping_varies_by_dest_ipv6,
    );
    return true;
}

// Returns true if either IPv4 or IPv6 QAD round-trip succeeded.
fn report_has_udp(rep: const NetReport&) -> bool {
    return rep.udp_v4 || rep.udp_v6;
}

// Returns `(varies, known)` indicating whether NAT external port/IP depends on destination.
fn report_mapping_varies_by_dest(rep: const NetReport&) -> bool, bool {
    if rep.has_mapping_varies_v4 && rep.has_mapping_varies_v6 {
        return rep.mapping_varies_by_dest_ipv4 || rep.mapping_varies_by_dest_ipv6, true;
    }
    if rep.has_mapping_varies_v4 { return rep.mapping_varies_by_dest_ipv4, true; }
    if rep.has_mapping_varies_v6 { return rep.mapping_varies_by_dest_ipv6, true; }
    return false, false;
}

fn build_hairpin_probe_pkt() -> u8[20], bool {
    var pkt: u8[20] = [0; 20];
    for i in 4 { pkt[i] = NET_REPORT_HAIRPIN_MAGIC[i]; }
    guard core::csprng_fill(pkt[4..20]) else { return pkt, false; }
    return pkt, true;
}

fn wait_hairpin_echo(
    sock_fd:    i64,
    ep:         i64,
    pkt:        const u8[20]&,
    timeout_ms: u32,
    t0:         i64,
) -> HairpinProbeResult {
    let deadline_ns = core::add_sat_i64(clock_ns(), (timeout_ms as i64) * 1000000);
    var ev_fds: i64[..4] = [];
    var ev_ud:  u64[..4] = [];
    var rx:     u8[64]   = [0; 64];
    var pip:    u8[64]   = [0; 64];
    for _ in NET_REPORT_HAIRPIN_POLL_ITERS {
        let now_ns = clock_ns();
        if now_ns >= deadline_ns { break; }
        let rem_ms = min(max((deadline_ns - now_ns + 999999) / 1000000, 1), 5000) as i32;
        ev_fds.clear();
        ev_ud.clear();
        let ready = net::epoll_wait(ep, ev_fds, ev_ud, rem_ms);
        if ready <= 0 { break; }
        var pip_len: i32 = 0;
        var pport:   u16 = 0;
        let n = net::udp_recvfrom_dual(sock_fd, rx[..], pip[..], pip_len, pport);
        if n == NET_REPORT_HAIRPIN_LEN && core::ct_eq_bytes(rx[..n], pkt[..]) {
            return HairpinProbeResult {
                hairpinning: true,
                probe_ok:    true,
                latency_ns:  max(clock_ns() - t0, 1),
            };
        }
    }
    return HairpinProbeResult {
        hairpinning: false,
        probe_ok:    true,
        latency_ns:  max(clock_ns() - t0, 1),
    };
}

// Probes NAT hairpinning by sending a CSPRNG UDP token toward `target_ip:target_port`.
fn probe_udp_hairpin(
    bind_ip:     const core::IpAddr&,
    target_ip:   const core::IpAddr&,
    target_port: u16,
    timeout_ms:  u32,
) -> HairpinProbeResult {
    let norm_dst = collapse_v4_mapped_ip(target_ip);
    guard norm_dst.family != core::IpFamily.Unknown && target_port != 0 else {
        return HairpinProbeResult { .. };
    }
    var dst_str: u8[..64] = [];
    guard core::format_ip_addr(norm_dst, dst_str) else { return HairpinProbeResult { .. }; }
    var bind_str: u8[..64] = [];
    if bind_ip.family != core::IpFamily.Unknown {
        let norm_bind = collapse_v4_mapped_ip(bind_ip);
        guard core::format_ip_addr(norm_bind, bind_str) else { return HairpinProbeResult { .. }; }
    }
    let pkt, ok_pkt = build_hairpin_probe_pkt();
    guard ok_pkt && net::tcp_init() else { return HairpinProbeResult { .. }; }
    let flags: i32 = if norm_dst.family == core::IpFamily.V6 { 2 } else { 0 };
    let sock_fd = net::udp_open_dual(bind_str[..], 0, flags);
    guard sock_fd > 0 else { return HairpinProbeResult { .. }; }
    defer net::tcp_close(sock_fd);

    let ep = net::epoll_create();
    guard ep >= 0 else { return HairpinProbeResult { .. }; }
    defer net::epoll_close(ep);
    guard net::epoll_add(ep, sock_fd, net::EPOLL_READ, 1) else { return HairpinProbeResult { .. }; }
    let t0 = clock_ns();
    guard net::udp_sendto_dual(sock_fd, pkt[..], dst_str[..], target_port) == pkt.len else {
        return HairpinProbeResult { .. };
    }
    let eff_ms = if timeout_ms == 0 { 250 } else { min(timeout_ms, 5000) };
    return wait_hairpin_echo(sock_fd, ep, pkt, eff_ms, t0);
}

// Stores a completed hairpin probe outcome into `rep`.
fn record_hairpin_result(rep: NetReport&, res: const HairpinProbeResult&) {
    guard res.probe_ok else { return; }
    rep.has_hairpinning = true;
    rep.hairpinning = res.hairpinning;
}

fn record_probe_204_outcome(
    rep:   NetReport&,
    relay: const ib::RelayUrl&,
    res:   const HttpProbeResult&,
) -> bool {
    if res.status == HttpProbeStatus.Ok {
        let recorded = record_relay_latency(rep, relay, RelayProbeKind.Http, res.latency_ns);
        if !rep.has_captive_portal {
            rep.has_captive_portal = true;
            rep.captive_portal = false;
        }
        return recorded;
    }
    if res.status == HttpProbeStatus.CaptivePortal {
        rep.has_captive_portal = true;
        rep.captive_portal = true;
    }
    return false;
}

// Probes up to `NET_REPORT_MAX_RELAYS` relays via `/generate_204` and updates best relay.
fn probe_relays_http_204(
    rep:    NetReport&,
    relays: const ib::RelayUrl[:],
    cfg:    const HttpProbeConfig&,
) -> i64 {
    let lim = min(max(relays.len, 0), NET_REPORT_MAX_RELAYS);
    guard lim >= 0 && lim <= relays.len else { return 0; }
    var ok_cnt: i64 = 0;
    for &relay in relays[..lim] {
        let res = probe_relay_http_204(relay, cfg);
        if record_probe_204_outcome(rep, relay, res) { ok_cnt += 1; }
    }
    let _, _ = select_best_relay(rep, 0);
    return ok_cnt;
}

fn resolve_pcp_client_ip(cfg: const PortMapProbeConfig&) -> core::IpAddr {
    if cfg.local_ip.family != core::IpFamily.Unknown {
        return collapse_v4_mapped_ip(cfg.local_ip);
    }
    let fam = if core::contains_byte(cfg.gateway_ip[..], ':') {
        core::IpFamily.V6
    } else {
        core::IpFamily.V4
    };
    return core::IpAddr { family: fam, .. };
}

fn try_pcp_probe(cfg: const PortMapProbeConfig&, out: PortMapSupport&) {
    let client_ip = resolve_pcp_client_ip(cfg);
    var req = PcpRequest { opcode: PcpOpcode.Announce, client_ip: client_ip, .. };
    if cfg.local_port != 0 {
        let map_req, ok_req = new_pcp_map_request(
            client_ip,
            PortMapProtocol.Udp,
            cfg.local_port,
            cfg.local_port,
            cfg.lifetime_seconds,
        );
        guard ok_req else { return; }
        req = map_req;
    }
    let resp, ok = probe_pcp(cfg.gateway_ip[..], cfg.natpmp_pcp_port, req, cfg.timeout_ms);
    guard ok && resp.result_code == PcpResultCode.Success else { return; }
    out.pcp_ok = true;
    out.preferred = PortMapKind.Pcp;
    if resp.opcode == PcpOpcode.Map {
        if resp.external_ip.family != core::IpFamily.Unknown {
            out.has_external_ip = true;
            out.external_ip = resp.external_ip;
        }
        out.external_port = resp.external_port;
        out.lifetime_seconds = resp.lifetime_seconds;
    }
}

fn try_natpmp_probe(cfg: const PortMapProbeConfig&, out: PortMapSupport&) {
    guard !core::contains_byte(cfg.gateway_ip[..], ':') else { return; }
    let ext_req = NatPmpRequest { opcode: NatPmpOpcode.DetermineExternalAddress, .. };
    let ext_resp, ok_ext = probe_natpmp(
        cfg.gateway_ip[..],
        cfg.natpmp_pcp_port,
        ext_req,
        cfg.timeout_ms,
    );
    if ok_ext && ext_resp.result_code == NatPmpResultCode.Success {
        out.nat_pmp_ok = true;
        if out.preferred == PortMapKind.None { out.preferred = PortMapKind.NatPmp; }
        if !out.has_external_ip && ext_resp.external_ipv4.family == core::IpFamily.V4 {
            out.has_external_ip = true;
            out.external_ip = ext_resp.external_ipv4;
        }
    }
    guard cfg.local_port != 0 else { return; }
    let map_req = NatPmpRequest {
        opcode:           NatPmpOpcode.MapUdp,
        local_port:       cfg.local_port,
        external_port:    cfg.local_port,
        lifetime_seconds: cfg.lifetime_seconds,
    };
    let map_resp, ok_map = probe_natpmp(
        cfg.gateway_ip[..],
        cfg.natpmp_pcp_port,
        map_req,
        cfg.timeout_ms,
    );
    if ok_map && map_resp.result_code == NatPmpResultCode.Success {
        out.nat_pmp_ok = true;
        if out.preferred == PortMapKind.None || out.preferred == PortMapKind.NatPmp {
            out.preferred = PortMapKind.NatPmp;
            out.external_port = map_resp.external_port;
            out.lifetime_seconds = map_resp.lifetime_seconds;
        }
    }
}

// Probes PCP, NAT-PMP, and UPnP SSDP within bounded timeouts to summarize portmap support.
fn probe_portmap_capabilities(cfg: const PortMapProbeConfig&) -> PortMapSupport {
    var out = PortMapSupport { .. };
    if cfg.gateway_ip.len > 0 {
        try_pcp_probe(cfg, out);
        try_natpmp_probe(cfg, out);
    }
    if cfg.ssdp_ip.len > 0 {
        let ssdp_resp, ok_ssdp = probe_upnp_ssdp(
            cfg.ssdp_ip[..],
            cfg.ssdp_port,
            UPNP_IGD_ST_V1,
            cfg.timeout_ms,
        );
        if ok_ssdp && ssdp_resp.valid {
            out.upnp_ok = true;
            let _ = out.upnp_location.try_set(ssdp_resp.location[..]);
            if out.preferred == PortMapKind.None {
                out.preferred = PortMapKind.Upnp;
            }
        }
    }
    return out;
}

// Attaches discovered portmapper capabilities to `rep`.
fn apply_portmap_support(rep: NetReport&, pm: const PortMapSupport&) {
    rep.portmap = pm;
}
