// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification suite for `iroh_net_report` HTTP `/generate_204`, portmapper codecs/probes,
// and QAD-assisted NAT/hairpin `NetReport` + best-relay selection.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: NET_REPORT_VERIFIED_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.net_report.probe;
import iroh.net_report.report;

namespace core = wing_core;
namespace http = wing_http;
namespace ib = iroh_base;
namespace inr = iroh_net_report;
namespace net = wing_net;
namespace realtime = wing_realtime;

fn test_http_challenge_and_url_helpers() {
    var rurl = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://relay.example.com/a?x=1", rurl));
    let u_https, ok_https = inr::build_generate_204_url(rurl, false);
    assert(ok_https && u_https[..] == "https://relay.example.com/a/generate_204");
    let u_http, ok_http = inr::build_generate_204_url(rurl, true);
    assert(ok_http && u_http[..] == "http://relay.example.com/a/generate_204");

    var ws_url = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("ws://relay.example.com/", ws_url));
    let _, bad_sch = inr::build_generate_204_url(ws_url, false);
    assert(!bad_sch);

    let ch1, ok_ch1 = inr::generate_probe_challenge();
    let ch2, ok_ch2 = inr::generate_probe_challenge();
    assert(ok_ch1 && ok_ch2 && ch1.len == 35 && ch1[..] != ch2[..]);

    var valid_hdr: u8[..80] = [];
    assert(valid_hdr.try_append("  response ") && valid_hdr.try_append(ch1[..]));
    assert(inr::verify_challenge_response_hdr(ch1[..], valid_hdr[..]));
    assert(!inr::verify_challenge_response_hdr(ch1[..], "response wrong"));
}

fn test_natpmp_codecs() {
    let ext_req = inr::NatPmpRequest { opcode: inr::NatPmpOpcode.DetermineExternalAddress, .. };
    let ext_pkt, ok_e = inr::encode_natpmp_request(ext_req);
    assert(ok_e && ext_pkt.len == 2 && ext_pkt[0] == 0 && ext_pkt[1] == 0);

    let ext_raw: u8[12] = [0x00, 0x80, 0x00, 0x00, 0, 0, 0, 42, 203, 0, 113, 9];
    let ext_resp, ok_d1 = inr::decode_natpmp_response(ext_raw[..]);
    assert(ok_d1 && ext_resp.result_code == inr::NatPmpResultCode.Success);
    assert(ext_resp.epoch_seconds == 42 && ext_resp.external_ipv4.family == core::IpFamily.V4);
    assert(ext_resp.external_ipv4.bytes[0] == 203 && ext_resp.external_ipv4.bytes[3] == 9);

    let map_req = inr::NatPmpRequest {
        opcode:           inr::NatPmpOpcode.MapUdp,
        local_port:       41000,
        external_port:    42000,
        lifetime_seconds: 3600,
    };
    let map_pkt, ok_m = inr::encode_natpmp_request(map_req);
    assert(ok_m && map_pkt.len == 12 && map_pkt[1] == 1);

    let map_raw: u8[16] = [
        0x00, 0x81, 0x00, 0x00, 0, 0, 1, 0, 0xA0, 0x28, 0xA4, 0x10, 0, 0, 0x0E, 0x10,
    ];
    let map_resp, ok_d2 = inr::decode_natpmp_response(map_raw[..]);
    assert(ok_d2 && map_resp.local_port == 41000 && map_resp.external_port == 42000);
    assert(map_resp.lifetime_seconds == 3600);

    let err_raw: u8[8] = [0x00, 0x81, 0x00, 0x02, 0, 0, 0, 7];
    let err_resp, ok_err = inr::decode_natpmp_response(err_raw[..]);
    assert(ok_err && err_resp.result_code == inr::NatPmpResultCode.NotAuthorizedOrRefused);

    let bad_ver: u8[12] = [0x01, 0x80, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4];
    let _, ok_bv = inr::decode_natpmp_response(bad_ver[..]);
    assert(!ok_bv);
    let _, ok_short = inr::decode_natpmp_response(err_raw[..7]);
    assert(!ok_short);
}

fn test_pcp_codecs() {
    let cip, ok_cip = core::parse_ip_addr("192.168.1.10");
    assert(ok_cip);
    let ann = inr::PcpRequest {
        opcode:           inr::PcpOpcode.Announce,
        lifetime_seconds: 999,
        client_ip:        cip,
        ..
    };
    let ann_pkt, ok_ann = inr::encode_pcp_request(ann);
    assert(ok_ann && ann_pkt.len == 24 && ann_pkt[0] == 2 && ann_pkt[1] == 0 && ann_pkt[7] == 0);
    assert(ann_pkt[18] == 0xFF && ann_pkt[19] == 0xFF && ann_pkt[20] == 192);

    let r1, ok_r1 = inr::new_pcp_map_request(cip, inr::PortMapProtocol.Udp, 5001, 6001, 7200);
    let r2, ok_r2 = inr::new_pcp_map_request(cip, inr::PortMapProtocol.Udp, 5001, 6001, 7200);
    assert(ok_r1 && ok_r2 && !core::ct_eq_bytes(r1.nonce[..], r2.nonce[..]));
    let mpkt, ok_mp = inr::encode_pcp_request(r1);
    assert(ok_mp && mpkt.len == 60 && mpkt[1] == 1 && mpkt[36] == 17);

    var mresp: u8[60] = [0; 60];
    mresp[0] = 2;
    mresp[1] = 0x81;
    mresp[7] = 60;
    mresp[11] = 9;
    for i in 12 { mresp[24 + i] = r1.nonce[i]; }
    mresp[36] = 17;
    mresp[40] = 0x13;
    mresp[41] = 0x89;
    mresp[42] = 0x17;
    mresp[43] = 0x71;
    mresp[54] = 0xFF;
    mresp[55] = 0xFF;
    mresp[56] = 198;
    mresp[57] = 51;
    mresp[58] = 100;
    mresp[59] = 7;

    let dec, ok_dec = inr::decode_pcp_response(mresp[..]);
    assert(ok_dec && dec.result_code == inr::PcpResultCode.Success);
    assert(dec.local_port == 5001 && dec.external_port == 6001 && dec.lifetime_seconds == 60);
    assert(dec.external_ip.family == core::IpFamily.V4 && dec.external_ip.bytes[0] == 198);
    assert(core::ct_eq_bytes(dec.nonce[..], r1.nonce[..]));

    mresp[3] = 7;
    let eresp, ok_er = inr::decode_pcp_response(mresp[..24]);
    assert(ok_er && eresp.result_code == inr::PcpResultCode.NetworkFailure);

    let _, ok_trunc = inr::decode_pcp_response(mresp[..23]);
    assert(!ok_trunc);
    mresp[3] = 99;
    let _, ok_badrc = inr::decode_pcp_response(mresp[..24]);
    assert(!ok_badrc);
}

fn test_upnp_ssdp_codec() {
    let msearch, ok_ms = inr::encode_upnp_msearch("", "", 2);
    assert(ok_ms && core::starts_with_fold(msearch[..], "M-SEARCH * HTTP/1.1\r\n"));
    let _, bad_crlf = inr::encode_upnp_msearch("bad\r\nhost", "", 1);
    assert(!bad_crlf);

    var raw: u8[..512] = [];
    assert(raw.try_append("HTTP/1.1 200 OK\r\nlocation: http://192.168.1.1:5000/root.xml\r\n"));
    assert(raw.try_append("st: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"));
    assert(raw.try_append("usn: uuid:test::upnp:rootdevice\r\nserver: Test/1.0\r\n\r\n"));
    let parsed, ok_p = inr::parse_upnp_ssdp_response(raw[..]);
    assert(ok_p && parsed.valid);
    assert(parsed.location[..] == "http://192.168.1.1:5000/root.xml");
    assert(parsed.usn[..] == "uuid:test::upnp:rootdevice");

    let _, bad_status = inr::parse_upnp_ssdp_response("HTTP/1.1 404 Not Found\r\n\r\n");
    assert(!bad_status);
    let _, bad_scheme = inr::parse_upnp_ssdp_response(
        "HTTP/1.1 200 OK\r\nLOCATION: ftp://1.2.3.4/x\r\nST: s\r\n\r\n",
    );
    assert(!bad_scheme);
}

fn test_qad_and_best_relay_report() {
    var r1 = ib::RelayUrl { .. };
    var r2 = ib::RelayUrl { .. };
    var r3 = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://relay-1.example.com/", r1));
    assert(ib::parse_relay_url("https://relay-2.example.com/", r2));
    assert(ib::parse_relay_url("https://relay-3.example.com/", r3));

    var rep = inr::NetReport { .. };
    assert(!inr::report_has_udp(rep));
    let _, known0 = inr::report_mapping_varies_by_dest(rep);
    assert(!known0);

    let o1, ok1 = inr::qad_observation_from_address(r1, "198.51.100.10", 40000, 18000000);
    let o2, ok2 = inr::qad_observation_from_address(r2, "::ffff:198.51.100.10", 40000, 12000000);
    let o3, ok3 = inr::qad_observation_from_address(r3, "198.51.100.10", 40001, 30000000);
    let o6, ok6 = inr::qad_observation_from_address(r2, "2001:db8::9", 50000, 9000000);
    assert(ok1 && ok2 && ok3 && ok6);

    assert(inr::record_qad_observation(rep, o1));
    assert(inr::record_qad_observation(rep, o2));
    assert(rep.udp_v4 && rep.has_global_v4 && rep.global_v4.port == 40000);
    assert(rep.has_mapping_varies_v4 && !rep.mapping_varies_by_dest_ipv4);

    assert(inr::record_qad_observation(rep, o3));
    assert(rep.mapping_varies_by_dest_ipv4);
    assert(inr::record_qad_observation(rep, o6));
    assert(rep.udp_v6 && rep.has_global_v6 && rep.global_v6.port == 50000);
    let varies, known1 = inr::report_mapping_varies_by_dest(rep);
    assert(known1 && varies);

    let best1, ok_b1 = inr::select_best_relay(rep, 0);
    assert(ok_b1 && best1.raw[..] == r2.raw[..]);
    assert(inr::record_relay_latency(rep, r1, inr::RelayProbeKind.Http, 8000000));
    let keep_r2, ok_b2 = inr::select_best_relay(rep, 20);
    assert(ok_b2 && keep_r2.raw[..] == r2.raw[..]);
    let pick_r1, ok_b3 = inr::select_best_relay(rep, 0);
    assert(ok_b3 && pick_r1.raw[..] == r1.raw[..]);
}

struct HttpTestArg {
    listen_fd:    i64  = -1,
    max_requests: i64  = 1,
    delay_ms:     u32  = 0,
    captive_mode: bool = false,
    omit_resp:    bool = false,
}

thread_fn http_204_test_worker(arg: HttpTestArg) {
    for _ in arg.max_requests {
        let fd = net::tcp_accept(arg.listen_fd, 3000);
        guard fd > 0 else { break; }
        var buf: u8[2048] = [0; 2048];
        let n = net::tcp_recv_slice(fd, buf[..], 2000);
        if n > 0 {
            if arg.delay_ms > 0 { sleep_ms(arg.delay_ms); }
            let ch, cnt = realtime::find_http1_header_counted(buf[..n], "X-Iroh-Challenge");
            var resp: u8[..512] = [];
            if arg.captive_mode {
                let _ = resp.try_append(
                    "HTTP/1.1 302 Found\r\nLocation: http://portal.local/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else if !arg.omit_resp && cnt == 1 && ch.len > 0 && ch.len < 64 {
                let _ = resp.try_append("HTTP/1.1 204 No Content\r\nX-Iroh-Response: response ") &&
                    resp.try_append(ch) &&
                    resp.try_append("\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else {
                let _ = resp.try_append(
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = net::tcp_send(fd, resp[..]);
        }
        net::tcp_close(fd);
    }
}

fn make_loopback_relay_url(port: u16) -> ib::RelayUrl {
    var raw: u8[..128] = [];
    format(raw, "http://127.0.0.1:", port as u64, "/");
    var rurl = ib::RelayUrl { .. };
    assert(ib::parse_relay_url(raw[..], rurl));
    return rurl;
}

fn test_live_http_204_and_captive_portal() {
    let f_fast = net::tcp_listen("127.0.0.1", 0, 8);
    let f_slow = net::tcp_listen("127.0.0.1", 0, 8);
    let f_cap = net::tcp_listen("127.0.0.1", 0, 8);
    let f_nohdr = net::tcp_listen("127.0.0.1", 0, 8);
    assert(f_fast > 0 && f_slow > 0 && f_cap > 0 && f_nohdr > 0);
    let u_fast = make_loopback_relay_url(net::tcp_getsockname_port(f_fast));
    let u_slow = make_loopback_relay_url(net::tcp_getsockname_port(f_slow));
    let u_cap = make_loopback_relay_url(net::tcp_getsockname_port(f_cap));
    let u_nohdr = make_loopback_relay_url(net::tcp_getsockname_port(f_nohdr));

    let th_fast = thread_spawn(http_204_test_worker, HttpTestArg {
        listen_fd: f_fast, max_requests: 3, delay_ms: 0, captive_mode: false,
    });
    let th_slow = thread_spawn(http_204_test_worker, HttpTestArg {
        listen_fd: f_slow, max_requests: 1, delay_ms: 35, captive_mode: false,
    });
    let th_cap = thread_spawn(http_204_test_worker, HttpTestArg {
        listen_fd: f_cap, max_requests: 2, delay_ms: 0, captive_mode: true,
    });
    let th_nohdr = thread_spawn(http_204_test_worker, HttpTestArg {
        listen_fd: f_nohdr, max_requests: 1, delay_ms: 0, omit_resp: true,
    });

    let cfg = inr::HttpProbeConfig { timeout_ms: 1500, allow_loopback_ssrf: true, .. };
    let r_fast = inr::probe_relay_http_204(u_fast, cfg);
    assert(r_fast.status == inr::HttpProbeStatus.Ok && r_fast.http_status == 204);
    assert(r_fast.challenge_matched && r_fast.latency_ns > 0);

    let has_cap_clean, ok_clean = inr::probe_captive_portal_http(u_fast, cfg);
    assert(ok_clean && !has_cap_clean);

    let r_cap = inr::probe_relay_http_204(u_cap, cfg);
    assert(r_cap.status == inr::HttpProbeStatus.CaptivePortal && r_cap.http_status == 302);
    let has_cap_bad, ok_bad = inr::probe_captive_portal_http(u_cap, cfg);
    assert(ok_bad && has_cap_bad);

    let r_nohdr = inr::probe_relay_http_204(u_nohdr, cfg);
    assert(r_nohdr.status == inr::HttpProbeStatus.CaptivePortal && r_nohdr.http_status == 204);
    assert(!r_nohdr.challenge_matched);

    var rep = inr::NetReport { .. };
    let probes: ib::RelayUrl[2] = [u_slow, u_fast];
    let ok_cnt = inr::probe_relays_http_204(rep, probes[..], cfg);
    assert(ok_cnt == 2 && rep.has_preferred_relay);
    assert(rep.preferred_relay.raw[..] == u_fast.raw[..]);
    assert(rep.has_captive_portal && !rep.captive_portal);

    assert(thread_wait(th_fast));
    assert(thread_wait(th_slow));
    assert(thread_wait(th_cap));
    assert(thread_wait(th_nohdr));
    net::tcp_close(f_fast);
    net::tcp_close(f_slow);
    net::tcp_close(f_cap);
    net::tcp_close(f_nohdr);

    let cfg_closed = inr::HttpProbeConfig { timeout_ms: 150, allow_loopback_ssrf: true, .. };
    let r_closed = inr::probe_relay_http_204(u_nohdr, cfg_closed);
    assert(r_closed.status == inr::HttpProbeStatus.NetworkError);
}

struct UdpMockArg {
    sock_fd:  i64 = -1,
    max_pkts: i64 = 1,
    mode:     i64 = 0, // 0 = NAT-PMP, 1 = PCP, 2 = SSDP, 3 = hairpin echo
}

fn build_mock_natpmp_reply(req: const u8[:]) -> u8[..16], bool {
    var out: u8[..16] = [];
    guard req.len >= 2 && req[0] == 0 else { return out, false; }
    if req[1] == 0 {
        let r: u8[12] = [0x00, 0x80, 0, 0, 0, 0, 0, 11, 203, 0, 113, 44];
        guard out.try_append(r[..]) else { return out, false; }
        return out, true;
    }
    guard req.len == 12 && req[1] == 1 else { return out, false; }
    let r: u8[16] = [
        0x00, 0x81, 0, 0, 0, 0, 0, 12, req[4], req[5], req[6], req[7], 0, 0, 0x1C, 0x20,
    ];
    guard out.try_append(r[..]) else { return out, false; }
    return out, true;
}

fn build_mock_pcp_reply(req: const u8[:]) -> u8[..60], bool {
    var out: u8[..60] = [];
    guard req.len >= 60 && req[0] == 2 && req[1] == 1 else { return out, false; }
    var b: u8[60] = [0; 60];
    b[0] = 2;
    b[1] = 0x81;
    b[7] = 120;
    b[11] = 5;
    for i in 12 { b[24 + i] = req[24 + i]; }
    b[36] = req[36];
    b[40] = req[40];
    b[41] = req[41];
    b[42] = req[42];
    b[43] = req[43];
    b[54] = 0xFF;
    b[55] = 0xFF;
    b[56] = 198;
    b[57] = 51;
    b[58] = 100;
    b[59] = 77;
    guard out.try_append(b[..]) else { return out, false; }
    return out, true;
}

thread_fn udp_mock_server(arg: UdpMockArg) {
    var handled: i64      = 0;
    var rx:      u8[1200] = [0; 1200];
    var pip:     u8[64]   = [0; 64];
    for _ in 1000 {
        if handled >= arg.max_pkts { break; }
        var pip_len: i32 = 0;
        var pport:   u16 = 0;
        let n = net::udp_recvfrom_dual(arg.sock_fd, rx[..], pip[..], pip_len, pport);
        if n <= 0 {
            sleep_ms(2);
            continue;
        }
        let peer_ip = pip[..min(max(pip_len as i64, 0), 64)];
        if arg.mode == 0 {
            let reply, ok = build_mock_natpmp_reply(rx[..n]);
            if !ok { continue; }
            let _ = net::udp_sendto_dual(arg.sock_fd, reply[..], peer_ip, pport);
        } else if arg.mode == 1 {
            let reply, ok = build_mock_pcp_reply(rx[..n]);
            if ok { let _ = net::udp_sendto_dual(arg.sock_fd, reply[..], peer_ip, pport); }
        } else if arg.mode == 2 {
            var ssdp: u8[..256] = [];
            let _ = ssdp.try_append("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:5000/igd.xml") &&
                ssdp.try_append("\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n");
            let _ = net::udp_sendto_dual(arg.sock_fd, ssdp[..], peer_ip, pport);
        } else if arg.mode == 3 {
            let _ = net::udp_sendto_dual(arg.sock_fd, rx[..n], peer_ip, pport);
        }
        handled += 1;
    }
}

fn test_live_portmappers_and_hairpin() {
    let fd_pmp = net::udp_open_dual("127.0.0.1", 0, 0);
    let fd_pcp = net::udp_open_dual("127.0.0.1", 0, 0);
    let fd_ssdp = net::udp_open_dual("127.0.0.1", 0, 0);
    let fd_hp = net::udp_open_dual("127.0.0.1", 0, 0);
    let fd_bh = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(fd_pmp > 0 && fd_pcp > 0 && fd_ssdp > 0 && fd_hp > 0 && fd_bh > 0);
    defer net::tcp_close(fd_pmp);
    defer net::tcp_close(fd_pcp);
    defer net::tcp_close(fd_ssdp);
    defer net::tcp_close(fd_hp);
    defer net::tcp_close(fd_bh);

    let p_pmp = net::tcp_getsockname_port(fd_pmp);
    let p_pcp = net::tcp_getsockname_port(fd_pcp);
    let p_ssdp = net::tcp_getsockname_port(fd_ssdp);
    let p_hp = net::tcp_getsockname_port(fd_hp);
    let p_bh = net::tcp_getsockname_port(fd_bh);

    let th_pmp = thread_spawn(udp_mock_server, UdpMockArg { sock_fd: fd_pmp, max_pkts: 4, mode: 0 });
    let th_pcp = thread_spawn(udp_mock_server, UdpMockArg { sock_fd: fd_pcp, max_pkts: 1, mode: 1 });
    let th_ssdp = thread_spawn(udp_mock_server, UdpMockArg { sock_fd: fd_ssdp, max_pkts: 2, mode: 2 });
    let th_hp = thread_spawn(udp_mock_server, UdpMockArg { sock_fd: fd_hp, max_pkts: 1, mode: 3 });

    let pmp_ext_req = inr::NatPmpRequest { opcode: inr::NatPmpOpcode.DetermineExternalAddress, .. };
    let pmp_ext, ok_ext = inr::probe_natpmp("127.0.0.1", p_pmp, pmp_ext_req, 500);
    assert(ok_ext && pmp_ext.result_code == inr::NatPmpResultCode.Success);
    assert(pmp_ext.external_ipv4.bytes[0] == 203 && pmp_ext.external_ipv4.bytes[3] == 44);

    let pmp_map_req = inr::NatPmpRequest {
        opcode:           inr::NatPmpOpcode.MapUdp,
        local_port:       41111,
        external_port:    42222,
        lifetime_seconds: 7200,
    };
    let pmp_map, ok_pmap = inr::probe_natpmp("127.0.0.1", p_pmp, pmp_map_req, 500);
    assert(ok_pmap && pmp_map.local_port == 41111 && pmp_map.external_port == 42222);

    let ssdp_res, ok_ssdp = inr::probe_upnp_ssdp("127.0.0.1", p_ssdp, inr::UPNP_IGD_ST_V1, 500);
    assert(ok_ssdp && ssdp_res.valid);
    assert(ssdp_res.location[..] == "http://127.0.0.1:5000/igd.xml");

    let loc_ip, ok_lip = core::parse_ip_addr("127.0.0.1");
    assert(ok_lip);
    let pm_cfg = inr::PortMapProbeConfig {
        gateway_ip:       "127.0.0.1",
        natpmp_pcp_port:  p_pcp,
        ssdp_ip:          "127.0.0.1",
        ssdp_port:        p_ssdp,
        local_ip:         loc_ip,
        local_port:       45678,
        lifetime_seconds: 120,
        timeout_ms:       80,
    };
    let pm_sup = inr::probe_portmap_capabilities(pm_cfg);
    assert(pm_sup.pcp_ok && pm_sup.upnp_ok && pm_sup.preferred == inr::PortMapKind.Pcp);
    assert(pm_sup.has_external_ip && pm_sup.external_ip.bytes[0] == 198 && pm_sup.external_port == 45678);

    let pmp_only_cfg = inr::PortMapProbeConfig {
        gateway_ip:       "127.0.0.1",
        natpmp_pcp_port:  p_pmp,
        local_ip:         loc_ip,
        local_port:       45679,
        lifetime_seconds: 120,
        timeout_ms:       150,
        ..
    };
    let pmp_sup = inr::probe_portmap_capabilities(pmp_only_cfg);
    assert(pmp_sup.nat_pmp_ok && !pmp_sup.pcp_ok && pmp_sup.preferred == inr::PortMapKind.NatPmp);
    assert(pmp_sup.has_external_ip && pmp_sup.external_ip.bytes[0] == 203 && pmp_sup.external_port == 45679);

    var rep = inr::NetReport { .. };
    inr::apply_portmap_support(rep, pm_sup);
    assert(rep.portmap.pcp_ok && rep.portmap.upnp_ok);

    let hp_yes = inr::probe_udp_hairpin(loc_ip, loc_ip, p_hp, 500);
    assert(hp_yes.probe_ok && hp_yes.hairpinning);
    inr::record_hairpin_result(rep, hp_yes);
    assert(rep.has_hairpinning && rep.hairpinning);

    let hp_no = inr::probe_udp_hairpin(loc_ip, loc_ip, p_bh, 60);
    assert(hp_no.probe_ok && !hp_no.hairpinning);
    inr::record_hairpin_result(rep, hp_no);
    assert(rep.has_hairpinning && !rep.hairpinning);

    assert(thread_wait(th_pmp));
    assert(thread_wait(th_pcp));
    assert(thread_wait(th_ssdp));
    assert(thread_wait(th_hp));
}

fn test_codec_and_report_error_branches() {
    // 204 URL builder & challenge verifier failure branches
    let empty_url = ib::RelayUrl { .. };
    let _, ok_empty_url = inr::build_generate_204_url(empty_url, false);
    assert(!ok_empty_url);
    var ws_r = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("wss://relay.example.com/r", ws_r));
    let _, ok_ws204 = inr::build_generate_204_url(ws_r, true);
    assert(!ok_ws204);
    var https_r = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://relay.example.com/r", https_r));
    let u204, ok_u204 = inr::build_generate_204_url(https_r, true);
    assert(ok_u204 && core::starts_with(u204[..], "http://"));
    assert(!inr::verify_challenge_response_hdr("tok", ""));
    assert(!inr::verify_challenge_response_hdr("tok", "other"));
    assert(inr::verify_challenge_response_hdr("tok", "response tok"));

    // NAT-PMP error codes & malformed datagram guards
    let _, ok_op_bad = inr::natpmp_opcode_from_u8(99);
    assert(!ok_op_bad);
    for rc_i in 6 {
        let _, ok_rc = inr::decode_natpmp_result_code(rc_i as u16);
        assert(ok_rc);
    }
    let _, ok_rc_bad = inr::decode_natpmp_result_code(99);
    assert(!ok_rc_bad);
    let non_resp: u8[12] = [0, 0x00, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4];
    let _, ok_nr = inr::decode_natpmp_response(non_resp[..]);
    let bad_ext_len: u8[16] = [0, 0x80, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let _, ok_el = inr::decode_natpmp_response(bad_ext_len[..]);
    let bad_map_len: u8[12] = [0, 0x81, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let _, ok_ml = inr::decode_natpmp_response(bad_map_len[..]);
    assert(!ok_nr && !ok_el && !ok_ml);

    // PCP protocol/result enums, IPv6/v4-mapped decoding, and response error guards
    let _, ok_pa = inr::pcp_proto_from_u8(0);
    let p_tcp, ok_pt = inr::pcp_proto_from_u8(6);
    let _, ok_pbad = inr::pcp_proto_from_u8(99);
    assert(!ok_pa && ok_pt && p_tcp == inr::PortMapProtocol.Tcp && !ok_pbad);
    for prc in 13 {
        let _, ok_prc = inr::decode_pcp_result_code(prc as u8);
        assert(ok_prc);
    }
    let short_octs: u8[4] = [0; 4];
    assert(inr::pcp_v6_octets_to_ip(short_octs[..]).family == core::IpFamily.Unknown);
    var v6_octs: u8[16] = [0; 16];
    v6_octs[0] = 0x20;
    v6_octs[1] = 0x01;
    v6_octs[15] = 1;
    assert(inr::pcp_v6_octets_to_ip(v6_octs[..]).family == core::IpFamily.V6);
    var v4m: u8[16] = [0; 16];
    v4m[10] = 0xFF;
    v4m[11] = 0xFF;
    v4m[12] = 192;
    v4m[15] = 5;
    let collapsed = inr::pcp_v6_octets_to_ip(v4m[..]);
    assert(collapsed.family == core::IpFamily.V4 && collapsed.bytes[0] == 192);

    var pcp_bad: u8[24] = [0; 24];
    pcp_bad[0] = 2;
    pcp_bad[1] = 0x00; // missing response bit 0x80
    let _, ok_pcp_r = inr::decode_pcp_response(pcp_bad[..]);
    assert(!ok_pcp_r);
    pcp_bad[1] = 0x80; // valid Announce 24-byte response
    let ann_dec, ok_ann_dec = inr::decode_pcp_response(pcp_bad[..]);
    assert(ok_ann_dec && ann_dec.opcode == inr::PcpOpcode.Announce);
    pcp_bad[1] = 0x81; // MAP response truncated at 24B
    let _, ok_pcp_map_short = inr::decode_pcp_response(pcp_bad[..]);
    assert(!ok_pcp_map_short);

    // SSDP parser invalid inputs
    let _, ok_s1 = inr::parse_upnp_ssdp_response("HTTP/1.1 200 OK");
    let _, ok_s2 = inr::parse_upnp_ssdp_response("HTTP/1.1 404 Not Found\r\n\r\n");
    let _, ok_s3 = inr::parse_upnp_ssdp_response("HTTP/1.1 200 OK\r\nbadhdr\r\n\r\n");
    let _, ok_s4 = inr::parse_upnp_ssdp_response(
        "HTTP/1.1 200 OK\r\nLOCATION: ftp://bad/root.xml\r\n\r\n",
    );
    let _, ok_s5 = inr::parse_upnp_ssdp_response("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n");
    assert(!ok_s1 && !ok_s2 && !ok_s3 && !ok_s4 && !ok_s5);

    // QAD V6/V4 unknown/0-port & NetReport relay latency/empty probe branches
    var rep = inr::NetReport { .. };
    let v_none, known_none = inr::report_mapping_varies_by_dest(rep);
    assert(!v_none && !known_none);
    let empty_qad = inr::QadObservation { .. };
    assert(!inr::record_qad_observation(rep, empty_qad));
    let obs_v6a, ok_v6a = inr::qad_observation_from_address(ws_r, "2001:db8::1", 5000, 1000000);
    let obs_v6b, ok_v6b = inr::qad_observation_from_address(ws_r, "2001:db8::2", 5000, 900000);
    assert(ok_v6a && ok_v6b);
    assert(inr::record_qad_observation(rep, obs_v6a));
    assert(inr::record_qad_observation(rep, obs_v6b));
    let v_v6, known_v6 = inr::report_mapping_varies_by_dest(rep);
    assert(known_v6 && v_v6 && inr::report_has_udp(rep));

    assert(!inr::record_relay_latency(rep, ws_r, inr::RelayProbeKind.Http, 0));
    var rep_empty = inr::NetReport { .. };
    let _, ok_best_empty = inr::select_best_relay(rep_empty, 10);
    assert(!ok_best_empty);
    var empty_relays: ib::RelayUrl[..1] = [];
    let empty_cfg = inr::HttpProbeConfig { .. };
    assert(inr::probe_relays_http_204(rep_empty, empty_relays[..], empty_cfg) == 0);
}

fn test_hysteresis_overflow_guard() {
    // NETR_C01: large RTT values must not overflow fixed-width percentage threshold math.
    var u1 = ib::RelayUrl { .. };
    assert(ib::parse_relay_url("https://huge-rtt.example.com/", u1));
    var rep = inr::NetReport { .. };
    assert(inr::record_relay_latency(rep, u1, inr::RelayProbeKind.Http, 900000000000000000));
    let _, ok_b = inr::select_best_relay(rep, 0);
    assert(ok_b);
    assert(inr::should_keep_preferred_relay(rep, 850000000000000000, 20));
    assert(!inr::should_keep_preferred_relay(rep, 100000000000000000, 20));
}

fn main() {
    test_http_challenge_and_url_helpers();
    test_natpmp_codecs();
    test_pcp_codecs();
    test_upnp_ssdp_codec();
    test_qad_and_best_relay_report();
    test_live_http_204_and_captive_portal();
    test_live_portmappers_and_hairpin();
    test_codec_and_report_error_branches();
    test_hysteresis_overflow_guard();
    print("NET_REPORT_VERIFIED_OK\n");
}
