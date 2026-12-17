// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of autonomous MagicSockState / MagicSockPeer coordinator:
// 1. Pkarr relay-only dial -> automatic QAD OBSERVED_ADDRESS + ADD_ADDRESS + REACH_OUT +
//    PATH_CHALLENGE upgrade from Relay -> DirectUdp without manual app coordination calls.
// 2. Direct dial (`endpoint_dial`), bounded candidate/local lists, deduplication, and invalid input guards.
// 3. REMOVE_ADDRESS fallback (DirectUdp -> Relay), hysteresis dwell, re-upgrade, and stale fallback.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_MAGICSOCK_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.endpoint.magicsock;

namespace core = wing_core;
namespace ie = iroh_endpoint;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace ir = iroh_relay;
namespace net = wing_net;

const TEST_ALPN: const u8[:] = "iroh-magic/1";

struct RelayWorkerArg {
    listen_fd:     i64       = -1,
    canonical_url: u8[..256] = [],
    max_ticks:     i64       = 1400,
}

thread_fn relay_hub_worker(arg: RelayWorkerArg) {
    var scfg = ir::RelayServerConfig {
        min_protocol_version: ir::RelayProtocolVersion.V3,
        ..
    };
    let _ = scfg.relay_canonical_url.try_set(arg.canonical_url[..]);
    var hub = ir::RelayServerHub { .. };
    var accepted: i64 = 0;

    for _ in arg.max_ticks {
        if accepted < 2 {
            let fd = net::tcp_accept(arg.listen_fd, 5);
            if fd > 0 {
                let tr: net::Transport = net::Transport.Tcp { fd: fd };
                var sess = ir::RelayServerSession { .. };
                if ir::relay_server_accept_transport(tr, scfg, true, sess, 3000) {
                    let _ = ir::relay_hub_add_session(hub, sess);
                }
                accepted += 1;
            }
        }
        let active = ir::relay_hub_step(hub, 5);
        if accepted >= 2 && active == 0 { break; }
    }
    ir::relay_hub_close_all(hub);
}

struct PkarrWorkerArg {
    listen_fd: i64 = -1,
    max_reqs:  i64 = 2,
}

fn read_http_req(fd: i64, raw: u8[..4096]&, hdr_end: i64&, body_len: i64&) -> bool {
    raw.clear();
    hdr_end = -1;
    body_len = 0;
    var tmp: u8[1024] = [0; 1024];
    for _ in 32 {
        let got = net::tcp_recv_slice(fd, tmp[..], 3000);
        guard got > 0 else { break; }
        guard raw.try_append(tmp[..got]) else { return false; }
        if hdr_end < 0 {
            let pos = core::fast_find_crlfcrlf(raw[..]);
            if pos >= 0 {
                hdr_end = pos + 4;
                let cl_pos = core::index_of_fold(raw[..hdr_end], "content-length:");
                if cl_pos >= 0 {
                    var p = cl_pos + 15;
                    while p < hdr_end && (raw[p] == ' ' || raw[p] == '\t') { p += 1; }
                    let eol = core::index_of_byte(raw[p..hdr_end], '\r');
                    if eol > 0 {
                        let plen, ok_p = core::parse_i64_dec(raw[p..p + eol]);
                        if ok_p && plen >= 0 { body_len = plen; }
                    }
                }
            }
        }
        if hdr_end >= 0 && raw.len >= hdr_end + body_len { return true; }
    }
    return hdr_end >= 0 && raw.len >= hdr_end + body_len;
}

fn write_http_resp(fd: i64, status: const u8[:], ctype: const u8[:], body: const u8[:]) {
    var resp: u8[..2048] = [];
    format(
        resp,
        "HTTP/1.1 ",
        status,
        "\r\nContent-Type: ",
        ctype,
        "\r\nContent-Length: ",
        body.len,
        "\r\nConnection: close\r\n\r\n",
    );
    if body.len > 0 { let _ = resp.try_append(body); }
    var off: i64 = 0;
    while off < resp.len {
        let sent = net::tcp_send(fd, resp[off..]);
        if sent <= 0 { break; }
        off += sent;
    }
}

thread_fn pkarr_server_worker(arg: PkarrWorkerArg) {
    var stored: u8[..1072] = [];
    for _ in arg.max_reqs {
        let fd = net::tcp_accept(arg.listen_fd, 15000);
        guard fd > 0 else { break; }
        var raw:      u8[..4096] = [];
        var hdr_end:  i64        = -1;
        var body_len: i64        = 0;
        if read_http_req(fd, raw, hdr_end, body_len) {
            let body = raw[hdr_end..hdr_end + body_len];
            if raw[..].starts_with("PUT /pkarr/") {
                let _ = stored.try_set(body);
                write_http_resp(fd, "204 No Content", "text/plain", "");
            } else if raw[..].starts_with("GET /pkarr/") {
                write_http_resp(fd, "200 OK", "application/octet-stream", stored[..]);
            }
        }
        net::tcp_close(fd);
    }
}

struct AppNodeView {
    connected:       bool    = false,
    conn_id:         u64     = 0,
    closed:          u32     = 0,
    got_fin:         bool    = false,
    obs_events:      u32     = 0,
    nat_add_events:  u32     = 0,
    reach_events:    u32     = 0,
    rem_events:      u32     = 0,
    migrated_events: u32     = 0,
    rx_data:         u8[>..] = [],
}

fn drain_magicsock_events(
    ms:   ie::MagicSockState&,
    ep:   ie::Endpoint&,
    view: AppNodeView&,
) {
    var ev = ie::IrohEndpointEvent { .. };
    var chunk: u8[>..] = [];
    var fin = false;
    while ie::magicsock_poll_event(ms, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected ||
            ev.kind == ie::IrohEndpointEventKind.IncomingReady {
            view.connected = true;
            view.conn_id = ev.conn_id;
        } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
            chunk.clear();
            let n = ie::endpoint_stream_read(ep, ev.conn_id, ev.stream_id, chunk, fin);
            if n > 0 { view.rx_data.append(chunk[..n]); }
            if fin { view.got_fin = true; }
        } else if ev.kind == ie::IrohEndpointEventKind.ObservedAddress {
            view.obs_events += 1;
        } else if ev.kind == ie::IrohEndpointEventKind.NatAddAddress {
            view.nat_add_events += 1;
        } else if ev.kind == ie::IrohEndpointEventKind.NatReachOut {
            view.reach_events += 1;
        } else if ev.kind == ie::IrohEndpointEventKind.NatRemoveAddress {
            view.rem_events += 1;
        } else if ev.kind == ie::IrohEndpointEventKind.PathMigrated {
            view.migrated_events += 1;
        } else if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
            ev.kind == ie::IrohEndpointEventKind.AuthRejected {
            view.closed += 1;
        }
    }
}

fn pump_magicsock_pair(
    ms_a:    ie::MagicSockState&,
    ep_a:    ie::Endpoint&,
    view_a:  AppNodeView&,
    ms_b:    ie::MagicSockState&,
    ep_b:    ie::Endpoint&,
    view_b:  AppNodeView&,
    now_ns:  u64&,
    ticks:   i64 = 80,
    step_ns: u64 = 10000000,
) {
    for _ in ticks {
        ie::magicsock_step(ms_a, ep_a, now_ns);
        ie::magicsock_step(ms_b, ep_b, now_ns);
        drain_magicsock_events(ms_a, ep_a, view_a);
        drain_magicsock_events(ms_b, ep_b, view_b);
        now_ns += step_ns;
        sleep_ms(3);
    }
}

fn make_fast_magicsock_cfg() -> ie::MagicSockConfig {
    return ie::MagicSockConfig {
        obs_interval_ns:      250000000,
        add_addr_interval_ns: 250000000,
        probe_interval_ns:    60000000,
        direct_stale_ns:      2000000000,
        switch_hysteresis_ns: 80000000,
        probe_cooldown_ns:    150000000,
        max_probe_attempts:   3,
        auto_upgrade_direct:  true,
        auto_fallback_relay:  true,
    };
}

fn make_relay_ep_cfg(
    sk:        const ib::SecretKey&,
    rurl:      const ib::RelayUrl&,
    with_alpn: bool,
) -> ie::EndpointConfig {
    var cfg = ie::EndpointConfig {
        secret_key:                sk,
        has_secret_key:            true,
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  true,
        relay_url:                 rurl,
        has_relay_url:             true,
        relay_allow_loopback_ssrf: true,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    if with_alpn {
        assert(ie::append_alpn_label(cfg.alpn_wire, TEST_ALPN));
    }
    return cfg;
}

fn start_local_relay_url(rfd: i64, rurl: ib::RelayUrl&, rcanon: u8[..256]&) {
    let rport = net::tcp_getsockname_port(rfd);
    var rraw: u8[..128] = [];
    format(rraw, "http://127.0.0.1:", rport, "/");
    assert(ib::parse_relay_url(rraw[..], rurl));
    assert(ib::relay_url_signature_canonical(rurl, rcanon));
}

fn test_autonomous_relay_to_direct_upgrade() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    var rurl = ib::RelayUrl { .. };
    var rcanon: u8[..256] = [];
    start_local_relay_url(rfd, rurl, rcanon);
    let th_relay = thread_spawn(relay_hub_worker, RelayWorkerArg {
        listen_fd:     rfd,
        canonical_url: rcanon,
        max_ticks:     1000,
    });

    let pfd = net::tcp_listen("127.0.0.1", 0, 4);
    assert(pfd > 0);
    let pport = net::tcp_getsockname_port(pfd);
    let th_pkarr = thread_spawn(pkarr_server_worker, PkarrWorkerArg {
        listen_fd: pfd,
        max_reqs:  2,
    });

    let seed_a: u8[32] = [0x11; 32];
    let seed_b: u8[32] = [0x22; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let id_b = ib::secret_key_public(sk_b);
    let cfg_a = make_relay_ep_cfg(sk_a, rurl, false);
    let cfg_b = make_relay_ep_cfg(sk_b, rurl, true);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    // Publish relay-only EndpointInfo for B (zero UDP IP addresses).
    var pcfg = il::PkarrRelayConfig { allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    var p_url: u8[..256] = [];
    format(p_url, "http://127.0.0.1:", pport, "/pkarr");
    let _ = pcfg.relay_url.try_set(p_url[..]);
    var info_b = il::EndpointInfo { endpoint_id: id_b, .. };
    assert(il::endpoint_info_add_relay(info_b, rurl.raw[..]));
    var spkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk_b, info_b, 30, il::pkarr_timestamp_now_us(), spkt));
    var pst: i32 = 0;
    assert(il::pkarr_relay_publish(pcfg, spkt, pst) && pst == 204);

    let mcfg = make_fast_magicsock_cfg();
    var ms_a = ie::magicsock_init(ep_a, mcfg);
    var ms_b = ie::magicsock_init(ep_b, mcfg);
    var now_ns: u64 = 1000000000;
    let cid_a, err_d = ie::magicsock_dial_by_id_pkarr(ms_a, ep_a, id_b, pcfg, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var view_a = AppNodeView { .. };
    var view_b = AppNodeView { .. };
    var peer_a = ie::MagicSockPeer { .. };
    for _ in 20 {
        pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 15, 10000000);
        if ie::magicsock_peer_by_id(ms_a, id_b, peer_a) &&
            peer_a.path_kind == ie::MagicPathKind.DirectUdp &&
            peer_a.direct_confirm_count >= 3 {
            break;
        }
    }
    assert(view_a.connected && view_b.connected);

    assert(ie::magicsock_peer_by_id(ms_a, id_b, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp);
    assert(peer_a.upgrades >= 1 && peer_a.active_port == ep_b.local_port);
    assert(ms_a.add_addr_sent > 0 && ms_b.add_addr_sent > 0);
    assert(ms_a.qad_sent > 0 || ms_b.qad_sent > 0);
    assert(ms_a.reach_out_sent > 0 && ms_a.probes_sent > 0);
    assert(view_a.obs_events > 0 || view_b.obs_events > 0);

    // Tear down relays completely and verify data flows over upgraded direct UDP.
    ie::endpoint_close_relay(ep_a);
    ie::endpoint_close_relay(ep_b);
    let s1, ok_s1 = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s1);
    let _, ok_w1 = ie::endpoint_stream_write(ep_a, cid_a, s1, "auto-direct-after-relay", true);
    assert(ok_w1);
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 80, 10000000);
    assert(view_b.got_fin && view_b.rx_data[..] == "auto-direct-after-relay");

    assert(thread_wait(th_pkarr));
    net::tcp_close(pfd);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
}

fn test_direct_dial_and_candidate_bounds() {
    let seed_a: u8[32] = [0x33; 32];
    let seed_b: u8[32] = [0x44; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    var cfg_a = ie::EndpointConfig {
        secret_key:                sk_a,
        has_secret_key:            true,
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  true,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    var cfg_b = ie::EndpointConfig {
        secret_key:                sk_b,
        has_secret_key:            true,
        bind_ip:                   "127.0.0.1",
        bind_port:                 0,
        bind_udp:                  true,
        enable_address_discovery:  true,
        address_discovery_mode:    2,
        nat_traversal_concurrency: 4,
        ..
    };
    assert(ie::append_alpn_label(cfg_b.alpn_wire, TEST_ALPN));
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    var ms_a = ie::magicsock_init(ep_a, make_fast_magicsock_cfg());
    var ms_b = ie::magicsock_init(ep_b, make_fast_magicsock_cfg());
    var now_ns: u64 = 2000000000;
    let addr_b = ie::endpoint_addr(ep_b);
    let cid_a, err_d = ie::magicsock_dial(ms_a, ep_a, addr_b, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var view_a = AppNodeView { .. };
    var view_b = AppNodeView { .. };
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 50, 10000000);
    assert(view_a.connected && view_b.connected);

    var peer_c = ie::MagicSockPeer { .. };
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_c));
    assert(peer_c.path_kind == ie::MagicPathKind.DirectUdp);

    // Reject virtual relay locator or zero port on candidate/observe APIs.
    let _, bad_loc = ie::magicsock_add_local_addr(ms_a, ep_a, "fd7a:115c:a1e0::1", 1);
    assert(!bad_loc);
    assert(!ie::magicsock_observe_peer_udp(ms_a, ep_a, cid_a, "127.0.0.1", 0, now_ns));
    assert(!ie::magicsock_peer_by_conn(ms_a, 999999, peer_c));
    assert(!peer_c.active);
    assert(!ie::magicsock_mark_direct_failed(ms_a, ep_a, 999999, now_ns));

    // Exercise bounded candidate list (cap 8) and deduplication without evicting active UDP.
    for k in 12 {
        let p = (31000 + k) as u16;
        assert(ie::magicsock_observe_peer_udp(ms_a, ep_a, cid_a, "127.0.0.1", p, now_ns));
        let _, ok_la = ie::magicsock_add_local_addr(ms_a, ep_a, "127.0.0.1", p);
        assert(ok_la);
    }
    assert(ie::magicsock_observe_peer_udp(ms_a, ep_a, cid_a, "127.0.0.1", 31005, now_ns));
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_c));
    assert(peer_c.candidates.len == ie::MAGICSOCK_MAX_CANDIDATES);
    assert(ms_a.local_addrs.len == ie::MAGICSOCK_MAX_LOCAL_ADDRS);
    var has_active_cand = false;
    for i in peer_c.candidates.len {
        if peer_c.candidates[i].active && peer_c.candidates[i].port == ep_b.local_port {
            has_active_cand = true;
        }
    }
    assert(has_active_cand);
}

fn test_fallback_hysteresis_and_reupgrade() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    var rurl = ib::RelayUrl { .. };
    var rcanon: u8[..256] = [];
    start_local_relay_url(rfd, rurl, rcanon);
    let th_relay = thread_spawn(relay_hub_worker, RelayWorkerArg {
        listen_fd:     rfd,
        canonical_url: rcanon,
        max_ticks:     1600,
    });

    let seed_a: u8[32] = [0x55; 32];
    let seed_b: u8[32] = [0x66; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let cfg_a = make_relay_ep_cfg(sk_a, rurl, false);
    let cfg_b = make_relay_ep_cfg(sk_b, rurl, true);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    let mcfg = make_fast_magicsock_cfg();
    var ms_a = ie::magicsock_init(ep_a, mcfg);
    var ms_b = ie::magicsock_init(ep_b, mcfg);
    var now_ns: u64 = 3000000000;
    var relay_only_b = ib::EndpointAddr { id: ep_b.local_id, .. };
    assert(relay_only_b.relay_urls.try_push(rurl));
    let cid_a, err_d = ie::magicsock_dial(ms_a, ep_a, relay_only_b, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var view_a = AppNodeView { .. };
    var view_b = AppNodeView { .. };
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 90, 10000000);
    var peer_a = ie::MagicSockPeer { .. };
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.upgrades >= 1);

    // Withdraw B's direct UDP address -> A falls back cleanly DirectUdp -> Relay.
    assert(ie::magicsock_remove_local_addr(ms_b, ep_b, "127.0.0.1", ep_b.local_port));
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 10, 10000000);
    assert(ms_b.remove_addr_sent >= 1 && view_a.rem_events >= 1);
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.Relay && peer_a.fallbacks >= 1);

    // Re-add B's address immediately: hysteresis holds Relay within dwell window.
    let _, ok_readd = ie::magicsock_add_local_addr(ms_b, ep_b, "127.0.0.1", ep_b.local_port);
    assert(ok_readd);
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 2, 10000000);
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.Relay && peer_a.upgrades == 1);

    // Verify stream survives fallback over Relay, then advance past hysteresis/cooldown to re-upgrade.
    let s_fb, ok_sfb = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_sfb);
    let _, ok_wfb = ie::endpoint_stream_write(ep_a, cid_a, s_fb, "after-remove-fallback", true);
    assert(ok_wfb);
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 35, 10000000);
    assert(view_b.got_fin && view_b.rx_data[..] == "after-remove-fallback");

    now_ns += mcfg.switch_hysteresis_ns + mcfg.probe_cooldown_ns;
    for _ in 30 {
        pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 6, 10000000);
        if ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a) &&
            peer_a.path_kind == ie::MagicPathKind.DirectUdp &&
            peer_a.upgrades >= 2 {
            break;
        }
    }
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.upgrades >= 2);

    // Direct staleness + mark_direct_failed fallback check.
    now_ns += mcfg.direct_stale_ns + mcfg.switch_hysteresis_ns;
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 12, 10000000);
    if ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a) &&
        peer_a.path_kind == ie::MagicPathKind.DirectUdp {
        assert(ie::magicsock_mark_direct_failed(ms_a, ep_a, cid_a, now_ns));
    }
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.Relay && peer_a.fallbacks >= 2);

    ie::endpoint_close_relay(ep_a);
    ie::endpoint_close_relay(ep_b);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
}

fn pump_ms_and_plain_ep(
    ms_a:   ie::MagicSockState&,
    ep_a:   ie::Endpoint&,
    view_a: AppNodeView&,
    ep_b:   ie::Endpoint&,
    view_b: AppNodeView&,
    now_ns: u64&,
    ticks:  i64,
    step:   u64,
) {
    var ev_b = ie::IrohEndpointEvent { .. };
    var chunk: u8[>..] = [];
    var fin = false;
    for _ in ticks {
        ie::magicsock_step(ms_a, ep_a, now_ns);
        drain_magicsock_events(ms_a, ep_a, view_a);
        ie::endpoint_step(ep_b, now_ns);
        while ie::endpoint_poll_event(ep_b, ev_b) {
            if ev_b.kind == ie::IrohEndpointEventKind.IncomingReady {
                view_b.connected = true;
                view_b.conn_id = ev_b.conn_id;
            } else if ev_b.kind == ie::IrohEndpointEventKind.StreamReadable {
                chunk.clear();
                let n = ie::endpoint_stream_read(ep_b, ev_b.conn_id, ev_b.stream_id, chunk, fin);
                if n > 0 { view_b.rx_data.append(chunk[..n]); }
                if fin { view_b.got_fin = true; }
            }
        }
        now_ns += step;
        sleep_ms(2);
    }
}

fn assert_active_cand_clean(peer: const ie::MagicSockPeer&) {
    var found = false;
    for i in peer.candidates.len {
        if peer.candidates[i].active && peer.candidates[i].port == peer.active_port {
            assert(peer.candidates[i].probe_attempts == 0);
            assert(peer.candidates[i].fail_count == 0);
            assert(peer.candidates[i].cooldown_until_ns == 0);
            found = true;
        }
    }
    assert(found);
}

fn test_pkarr_direct_when_relay_and_idle() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    var rurl = ib::RelayUrl { .. };
    var rcanon: u8[..256] = [];
    start_local_relay_url(rfd, rurl, rcanon);
    let th_relay = thread_spawn(relay_hub_worker, RelayWorkerArg {
        listen_fd:     rfd,
        canonical_url: rcanon,
        max_ticks:     1000,
    });
    let pfd = net::tcp_listen("127.0.0.1", 0, 4);
    assert(pfd > 0);
    let pport = net::tcp_getsockname_port(pfd);
    let th_pkarr = thread_spawn(pkarr_server_worker, PkarrWorkerArg {
        listen_fd: pfd,
        max_reqs:  2,
    });

    let seed_a: u8[32] = [0x71; 32];
    let seed_b: u8[32] = [0x72; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let id_b = ib::secret_key_public(sk_b);
    let cfg_a = make_relay_ep_cfg(sk_a, rurl, false);
    let cfg_b = make_relay_ep_cfg(sk_b, rurl, true);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    var pcfg = il::PkarrRelayConfig { allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    var p_url: u8[..256] = [];
    format(p_url, "http://127.0.0.1:", pport, "/pkarr");
    let _ = pcfg.relay_url.try_set(p_url[..]);
    let addr_b = ie::endpoint_addr(ep_b);
    let info_b = il::endpoint_info_from_addr(addr_b);
    var spkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk_b, info_b, 30, il::pkarr_timestamp_now_us(), spkt));
    var pst: i32 = 0;
    assert(il::pkarr_relay_publish(pcfg, spkt, pst) && pst == 204);

    var mcfg = make_fast_magicsock_cfg();
    mcfg.obs_interval_ns = 1500000000;
    mcfg.direct_stale_ns = 150000000;
    var ms_a = ie::magicsock_init(ep_a, mcfg);
    var ms_b = ie::magicsock_init(ep_b, mcfg);
    var now_ns: u64 = 4000000000;
    let cid_a, err_d = ie::magicsock_dial_by_id_pkarr(ms_a, ep_a, id_b, pcfg, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid_a > 0);

    var peer_a = ie::MagicSockPeer { .. };
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp);
    assert(peer_a.active_port == ep_b.local_port && peer_a.has_relay_url);

    var view_a = AppNodeView { .. };
    var view_b = AppNodeView { .. };
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 25, 10000000);
    assert(view_a.connected && view_b.connected);

    var peer_b = ie::MagicSockPeer { .. };
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(ie::magicsock_peer_by_conn(ms_b, view_b.conn_id, peer_b));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp);
    assert(peer_b.path_kind == ie::MagicPathKind.DirectUdp);

    // Idle longer than direct_stale_ns before QAD fires: must stay DirectUdp without fallback.
    now_ns += mcfg.obs_interval_ns;
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 15, 20000000);
    assert(ie::magicsock_peer_by_conn(ms_a, cid_a, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.fallbacks == 0);
    assert(ms_a.qad_sent >= 2);
    assert_active_cand_clean(peer_a);

    ie::endpoint_close_relay(ep_a);
    ie::endpoint_close_relay(ep_b);
    let s1, ok_s1 = ie::endpoint_open_bidi_stream(ep_a, cid_a);
    assert(ok_s1);
    let _, ok_w1 = ie::endpoint_stream_write(ep_a, cid_a, s1, "pkarr-direct-ok", true);
    assert(ok_w1);
    pump_magicsock_pair(ms_a, ep_a, view_a, ms_b, ep_b, view_b, now_ns, 25, 10000000);
    assert(view_b.got_fin && view_b.rx_data[..] == "pkarr-direct-ok");

    assert(thread_wait(th_pkarr));
    net::tcp_close(pfd);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
}

fn test_non_qad_idle_and_reconnect() {
    let rfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(rfd > 0);
    var rurl = ib::RelayUrl { .. };
    var rcanon: u8[..256] = [];
    start_local_relay_url(rfd, rurl, rcanon);
    let th_relay = thread_spawn(relay_hub_worker, RelayWorkerArg {
        listen_fd:     rfd,
        canonical_url: rcanon,
        max_ticks:     1800,
    });

    let seed_a: u8[32] = [0x81; 32];
    let seed_b: u8[32] = [0x82; 32];
    let sk_a, _ = ib::secret_key_from_bytes(seed_a[..]);
    let sk_b, _ = ib::secret_key_from_bytes(seed_b[..]);
    let cfg_a = make_relay_ep_cfg(sk_a, rurl, false);
    let cfg_b = make_relay_ep_cfg(sk_b, rurl, true);
    var ep_a, err_a = ie::endpoint_bind(cfg_a);
    var ep_b, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    // Phase 1: relay-connected A dials non-QAD B directly and survives idle windows cleanly.
    var mcfg = make_fast_magicsock_cfg();
    mcfg.direct_stale_ns = 120000000;
    var ms_a = ie::magicsock_init(ep_a, mcfg);
    var now_ns: u64 = 5000000000;
    let addr_b = ie::endpoint_addr(ep_b);
    let cid_u, err_u = ie::magicsock_dial(ms_a, ep_a, addr_b, TEST_ALPN, now_ns);
    assert(err_u == ie::IrohEndpointError.None && cid_u > 0);

    var view_a = AppNodeView { .. };
    var view_b = AppNodeView { .. };
    pump_ms_and_plain_ep(ms_a, ep_a, view_a, ep_b, view_b, now_ns, 25, 10000000);
    assert(view_a.connected && view_b.connected);

    for _ in 6 {
        now_ns += mcfg.direct_stale_ns + 30000000;
        pump_ms_and_plain_ep(ms_a, ep_a, view_a, ep_b, view_b, now_ns, 4, 10000000);
    }
    var peer_a = ie::MagicSockPeer { .. };
    assert(ie::magicsock_peer_by_conn(ms_a, cid_u, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.fallbacks == 0);
    assert_active_cand_clean(peer_a);

    // Seed probe_attempts and verify inbound StreamReadable clears them.
    ms_a.peers[0].candidates[0].probe_attempts = 2;
    let sb, ok_sb = ie::endpoint_open_bidi_stream(ep_b, view_b.conn_id);
    assert(ok_sb);
    let _, ok_wb = ie::endpoint_stream_write(ep_b, view_b.conn_id, sb, "pong-reset", true);
    assert(ok_wb);
    pump_ms_and_plain_ep(ms_a, ep_a, view_a, ep_b, view_b, now_ns, 15, 10000000);
    assert(view_a.got_fin && view_a.rx_data[..] == "pong-reset");
    assert(ie::magicsock_peer_by_conn(ms_a, cid_u, peer_a));
    assert_active_cand_clean(peer_a);

    // Phase 2: reconnect on a new conn_id for same peer_id resets connection-scoped state cleanly.
    ie::endpoint_close_conn(ep_a, cid_u, 0, "reconnect");
    var ms_b = ie::magicsock_init(ep_b, make_fast_magicsock_cfg());
    var relay_only_b = ib::EndpointAddr { id: ep_b.local_id, .. };
    assert(relay_only_b.relay_urls.try_push(rurl));
    let cid_r, err_r = ie::magicsock_dial(ms_a, ep_a, relay_only_b, TEST_ALPN, now_ns);
    assert(err_r == ie::IrohEndpointError.None && cid_r > cid_u);

    assert(ie::magicsock_peer_by_id(ms_a, ep_b.local_id, peer_a));
    assert(peer_a.conn_id == cid_r && peer_a.path_kind == ie::MagicPathKind.Relay);
    assert(peer_a.upgrades == 0 && peer_a.fallbacks == 0);
    assert(peer_a.last_advertised_seq == 0 && peer_a.obs_seq == 0 && peer_a.reach_round == 0);
    assert(peer_a.active_port == 0 && !peer_a.direct_withdrawn);

    var view_a2 = AppNodeView { .. };
    var view_b2 = AppNodeView { .. };
    pump_magicsock_pair(ms_a, ep_a, view_a2, ms_b, ep_b, view_b2, now_ns, 90, 10000000);
    assert(view_a2.connected && view_b2.connected);
    assert(ie::magicsock_peer_by_conn(ms_a, cid_r, peer_a));
    assert(peer_a.path_kind == ie::MagicPathKind.DirectUdp && peer_a.upgrades >= 1);

    let s2, ok_s2 = ie::endpoint_open_bidi_stream(ep_a, cid_r);
    assert(ok_s2);
    let _, ok_w2 = ie::endpoint_stream_write(ep_a, cid_r, s2, "reconnected-fresh", true);
    assert(ok_w2);
    pump_magicsock_pair(ms_a, ep_a, view_a2, ms_b, ep_b, view_b2, now_ns, 30, 10000000);
    assert(view_b2.got_fin && view_b2.rx_data[..] == "reconnected-fresh");

    ie::endpoint_close_relay(ep_a);
    ie::endpoint_close_relay(ep_b);
    assert(thread_wait(th_relay));
    net::tcp_close(rfd);
}

fn test_magicsock_guards_and_candidate_eviction() {
    var ep = ie::Endpoint { .. };
    var ms = ie::magicsock_init(ep);
    let seed1: u8[32] = [0x61; 32];
    let sk1, ok_k = ib::secret_key_from_bytes(seed1[..]);
    assert(ok_k);
    let id1 = ib::secret_key_public(sk1);
    let slot = ie::alloc_or_update_magicsock_peer(ms, 701, id1, ie::MagicPathKind.Relay);
    assert(slot >= 0);

    // Fill all MAGICSOCK_MAX_CANDIDATES (8) slots + trigger eviction on 9th insert.
    for c in 8 {
        var ip_b: u8[..64] = [];
        format(ip_b, "198.51.100.", 10 + c);
        assert(ie::upsert_peer_candidate(ms.peers[slot], ip_b[..], (5000 + c) as u16, (c + 1) as u64, 100));
    }
    assert(ie::upsert_peer_candidate(ms.peers[slot], "198.51.100.99", 5099, 99, 200));
    assert(ie::pick_candidate_evict_idx(ms.peers[slot]) >= 0);
    assert(!ie::magicsock_mark_direct_failed(ms, ep, 9999, 1000));
    assert(!ie::maybe_send_peer_add_addrs(ms, ep, 99, 1000));
    assert(!ie::maybe_check_peer_fallback(ms, ep, 99, 1000));
}

fn test_probe_active_candidate_autonomous_fallback() {
    // ENDP_C03: probe_active_direct_candidate increments probe_attempts and falls back at max.
    let c_a = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    let c_b = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var ep_a, err_a = ie::endpoint_bind(c_a);
    var ep_b, err_b = ie::endpoint_bind(c_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(ep_a);
    defer ie::endpoint_close(ep_b);

    var now_ns: u64 = 1000000000;
    let addr_b = ie::endpoint_addr(ep_b);
    let cid, err_d = ie::endpoint_dial(ep_a, addr_b, TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);
    for _ in 40 {
        ie::endpoint_step(ep_a, now_ns);
        ie::endpoint_step(ep_b, now_ns);
        now_ns += 5000000;
    }

    var ms = ie::magicsock_init(ep_a);
    ms.cfg.max_probe_attempts = 2;
    ms.cfg.direct_stale_ns = 1000;
    ms.cfg.probe_interval_ns = 1000;
    ep_a.relay_connected = true;
    let id_b = ep_b.local_id;
    let slot = ie::alloc_or_update_magicsock_peer(ms, cid, id_b, ie::MagicPathKind.DirectUdp);
    assert(slot >= 0);
    assert(ie::upsert_peer_candidate(ms.peers[slot], "127.0.0.1", ep_b.local_port, 1, now_ns));
    assert(ms.peers[slot].active_ip.try_set("127.0.0.1"));
    ms.peers[slot].active_port = ep_b.local_port;

    now_ns += 5000;
    assert(ie::probe_active_direct_candidate(ms, ep_a, ms.peers[slot], now_ns));
    assert(ms.peers[slot].candidates[0].probe_attempts == 1);
    now_ns += 5000;
    assert(ie::probe_active_direct_candidate(ms, ep_a, ms.peers[slot], now_ns));
    assert(ms.peers[slot].candidates[0].probe_attempts == 2);
    now_ns += 5000;
    assert(ie::probe_active_direct_candidate(ms, ep_a, ms.peers[slot], now_ns));
    assert(ms.peers[slot].path_kind == ie::MagicPathKind.Relay);
}

fn main() {
    test_autonomous_relay_to_direct_upgrade();
    test_direct_dial_and_candidate_bounds();
    test_fallback_hysteresis_and_reupgrade();
    test_pkarr_direct_when_relay_and_idle();
    test_non_qad_idle_and_reconnect();
    test_magicsock_guards_and_candidate_eviction();
    test_probe_active_candidate_autonomous_fallback();
    print("IROH_MAGICSOCK_OK\n");
}
