// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// E2E verification of iroh_dnsd CLI, Pkarr PUT/GET, state reload, UDP DNS, DoH, and /metrics.
// RUN: goose build --offline -O2 -o %t.dnsd.exe %S/../../apps/iroh_dnsd.goose
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.dnsd.exe doctor | %FileCheck %s --prefix DOCTOR
// RUN: %t.dnsd.exe --help | %FileCheck %s --prefix HELP
// RUN: %t.dnsd.exe --version | %FileCheck %s --prefix VER
// RUN: %not %t.dnsd.exe --unknown-flag
// RUN: %not %t.dnsd.exe --http-bind
// RUN: %not %t.dnsd.exe --http-bind bad
// RUN: %not %t.dnsd.exe --ttl nope
// RUN: python %S/dnsd_smoke.py %t.dnsd.exe %t.exe | %FileCheck %s
// DOCTOR: DNSD_DOCTOR_OK
// HELP: Usage: iroh_dnsd
// VER: iroh-dnsd 0.1.0
// CHECK: PHASE1_OK
// CHECK: PHASE2_OK
// CHECK: IROH_DNSD_E2E_OK

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";

namespace core = wing_core;
namespace dns = wing_dns;
namespace ib = iroh_base;
namespace il = iroh_lookup;
namespace net = wing_net;
namespace rfc = wing_rfc;

fn make_test_identity_and_info() -> ib::SecretKey, ib::EndpointId, il::EndpointInfo {
    let seed: u8[32] = [0x5A; 32];
    let sk, ok_sk = ib::secret_key_from_bytes(seed[..]);
    assert(ok_sk);
    let id = ib::secret_key_public(sk);

    var info = il::EndpointInfo { endpoint_id: id, .. };
    assert(il::endpoint_info_add_relay(info, "https://use1-1.relay.iroh.network/"));
    let ip4, ok_ip = core::parse_ip_addr("203.0.113.42");
    assert(ok_ip);
    assert(il::endpoint_info_add_ip(info, ip4, 7777));
    assert(il::endpoint_info_set_user_data(info, "dnsd-e2e-v1"));
    return sk, id, info;
}

fn assert_endpoint_info_matches(got: const il::EndpointInfo&, expected_id: const ib::EndpointId&) {
    assert(core::ct_eq_bytes(got.endpoint_id.bytes[..], expected_id.bytes[..]));
    assert(got.relay_urls.len == 1);
    assert(got.relay_urls[0].raw[..] == "https://use1-1.relay.iroh.network/");
    assert(got.addrs.len == 1 && got.addrs[0].port == 7777);
    assert(got.has_user_data && got.user_data.bytes[..] == "dnsd-e2e-v1");
}

fn send_tcp_all(fd: i64, data: const u8[:]) {
    var off: i64 = 0;
    while off < data.len {
        let sent = net::tcp_send(fd, data[off..]);
        assert(sent > 0);
        off += sent;
    }
}

fn http_exchange_raw(port: u16, req: const u8[:], out_resp: u8[..4096]&) {
    out_resp.clear();
    let fd = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd > 0);
    send_tcp_all(fd, req);
    var chunk: u8[1024] = [0; 1024];
    for _ in 64 {
        let n = net::tcp_recv_slice(fd, chunk[..], 1000);
        if n == 0 || n == -1 {
            break;
        }
        if n == -2 {
            continue;
        }
        assert(out_resp.try_append(chunk[..n]));
    }
    net::tcp_close(fd);
}

fn check_healthz(port: u16) {
    var resp: u8[..4096] = [];
    http_exchange_raw(
        port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", resp,
    );
    assert(core::starts_with(resp[..], "HTTP/1.1 200 OK\r\n"));
    assert(core::contains(resp[..], "\"status\":\"ok\""));
    assert(core::contains(resp[..], "\"service\":\"iroh-dnsd\""));
}

fn send_tampered_pkarr_put(
    port: u16,
    id:   const ib::EndpointId&,
    pkt:  const il::PkarrSignedPacket&,
) {
    var payload: u8[..1072] = [];
    assert(il::pkarr_packet_to_relay_payload(pkt, payload));
    payload[0] ^= 0xFF;

    var z32: u8[..64] = [];
    assert(ib::format_z32(id, z32));

    var req: u8[..2048] = [];
    format(
        req,
        "PUT /pkarr/",
        z32[..],
        " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/octet-stream\r\n",
        "Content-Length: ",
        payload.len,
        "\r\nConnection: close\r\n\r\n",
    );
    assert(req.try_append(payload[..]));

    var resp: u8[..4096] = [];
    http_exchange_raw(port, req[..], resp);
    assert(core::starts_with(resp[..], "HTTP/1.1 400 "));
}

fn run_phase1(http_port: u16, dns_port: u16) {
    var sk, id, info = make_test_identity_and_info();
    defer ib::zeroize_secret_key(sk);

    check_healthz(http_port);

    var pkarr_url: u8[..256] = [];
    format(pkarr_url, "http://127.0.0.1:", http_port, "/pkarr");
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    assert(pcfg.relay_url.try_set(pkarr_url[..]));

    var spkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk, info, 30, il::pkarr_timestamp_now_us(), spkt));
    var status: i32 = 0;
    assert(il::pkarr_relay_publish(pcfg, spkt, status) && status == 204);

    send_tampered_pkarr_put(http_port, id, spkt);

    var resolved = il::PkarrSignedPacket { .. };
    assert(il::pkarr_relay_resolve(pcfg, id, resolved, status) && status == 200);
    var rec_info = il::EndpointInfo { .. };
    assert(il::pkarr_extract_endpoint_info(resolved, rec_info));
    assert_endpoint_info_matches(rec_info, id);

    var doh_url: u8[..256] = [];
    format(doh_url, "http://127.0.0.1:", http_port, "/dns-query");
    var dcfg = il::DnsLookupConfig {
        udp_server_port:     dns_port,
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    assert(dcfg.udp_server_ip.try_set("127.0.0.1"));
    assert(dcfg.doh_url.try_set(doh_url[..]));

    var udp_info = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_udp(dcfg, id, "dns.iroh.local", udp_info));
    assert_endpoint_info_matches(udp_info, id);

    var doh_info = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_doh(dcfg, id, "dns.iroh.local", doh_info));
    assert_endpoint_info_matches(doh_info, id);

    print("PHASE1_OK\n");
    flush_stdout();
}

fn clean_test_dir(dir: const u8[:], out: u8[..256]&) {
    out.clear();
    for ch in dir {
        let mapped = if ch == '\\' { '/' } else { ch };
        assert(out.try_push(mapped));
    }
    while out.len > 1 && out[out.len - 1] == '/' {
        out.resize(out.len - 1);
    }
}

fn write_seeded_pkarr_entry(clean_dir: const u8[:], k: i64) {
    var seed: u8[32] = [0; 32];
    seed[0] = (k & 0xFF) as u8;
    seed[1] = ((k >> 8) & 0xFF) as u8;
    seed[2] = 0x3C;
    var sk, ok_sk = ib::secret_key_from_bytes(seed[..]);
    assert(ok_sk);
    let id = ib::secret_key_public(sk);
    var info = il::EndpointInfo { endpoint_id: id, .. };
    let ip4, _ = core::parse_ip_addr("192.0.2.1");
    assert(il::endpoint_info_add_ip(info, ip4, 5000));
    var pkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk, info, 30, 1712345600000000 + (k as u64), pkt));
    ib::zeroize_secret_key(sk);

    var wire: u8[..1104] = [];
    assert(il::pkarr_packet_to_bytes(pkt, wire));
    var z32: u8[..64] = [];
    assert(ib::format_z32(id, z32));
    var path: u8[..384] = [];
    assert(path.try_append(clean_dir) && path.try_push('/'));
    assert(path.try_append(z32[..]) && path.try_append(".pkarr"));
    assert(write_file(path[..], wire[..]));
}

fn seed_many_pkarr_files(dir: const u8[:], count: i64) {
    var clean_dir: u8[..256] = [];
    clean_test_dir(dir, clean_dir);
    for k in count {
        write_seeded_pkarr_entry(clean_dir[..], k);
    }
}

fn check_udp_direct_z32_and_nxdomain(dns_port: u16, id: const ib::EndpointId&) {
    var z32: u8[..64] = [];
    assert(ib::format_z32(id, z32));
    var qname: u8[..256] = [];
    assert(qname.try_append(z32[..]) && qname.try_append(".dns.iroh.local"));

    var qwire: u8[..512] = [];
    assert(il::build_dns_txt_query(qname[..], 0x2233, qwire));
    var rwire: u8[1500] = [0; 1500];
    let n = net::udp_exchange_dual("127.0.0.1", dns_port, qwire[..], rwire[..], 3000);
    assert(n >= 12 && n <= 1500);
    var vals = il::TxtStringList { .. };
    var rcode: u8 = 99;
    assert(il::extract_txt_dns_records(rwire[..n], qname[..], vals, rcode));
    assert(rcode == rfc::DNS_RCODE_NOERROR && vals.items.len == 3);

    // Unknown endpoint must return NXDOMAIN.
    let unk_seed: u8[32] = [0xEE; 32];
    var unk_sk, _ = ib::secret_key_from_bytes(unk_seed[..]);
    let unk_id = ib::secret_key_public(unk_sk);
    ib::zeroize_secret_key(unk_sk);

    var uqname: u8[..256] = [];
    assert(il::build_iroh_lookup_qname(unk_id, "dns.iroh.local", uqname));
    var uqwire: u8[..512] = [];
    assert(il::build_dns_txt_query(uqname[..], 0x3344, uqwire));
    var urwire: u8[1500] = [0; 1500];
    let un = net::udp_exchange_dual("127.0.0.1", dns_port, uqwire[..], urwire[..], 3000);
    assert(un >= 12 && un <= 1500);
    var uvals = il::TxtStringList { .. };
    var urcode: u8 = 0;
    assert(il::extract_txt_dns_records(urwire[..un], uqname[..], uvals, urcode));
    assert(urcode == rfc::DNS_RCODE_NXDOMAIN && uvals.items.len == 0);
}

fn trigger_udp_connreset_and_recover(
    dns_port: u16,
    dcfg:     const il::DnsLookupConfig&,
    id:       const ib::EndpointId&,
) {
    var qname: u8[..256] = [];
    assert(il::build_iroh_lookup_qname(id, "dns.iroh.local", qname));
    var qwire: u8[..512] = [];
    assert(il::build_dns_txt_query(qname[..], 0x5566, qwire));

    let tmp_fd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(tmp_fd > 0);
    let sent = net::udp_sendto_dual(tmp_fd, qwire[..], "127.0.0.1", dns_port);
    assert(sent == qwire.len);
    net::tcp_close(tmp_fd);
    sleep_ms(30);

    var after_info = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_udp(dcfg, id, "dns.iroh.local", after_info));
    assert_endpoint_info_matches(after_info, id);
}

fn check_doh_get_and_metrics(http_port: u16, id: const ib::EndpointId&) {
    var qname: u8[..256] = [];
    assert(il::build_iroh_lookup_qname(id, "dns.iroh.local", qname));
    var qwire: u8[..512] = [];
    assert(il::build_dns_txt_query(qname[..], 0, qwire));
    var b64: u8[..1024] = [];
    core::base64url_encode(qwire[..], b64);

    var get_req: u8[..1536] = [];
    format(
        get_req,
        "GET /dns-query?dns=",
        b64[..],
        " HTTP/1.1\r\nHost: 127.0.0.1\r\n",
        "Accept: application/dns-message\r\nConnection: close\r\n\r\n",
    );
    var resp: u8[..4096] = [];
    http_exchange_raw(http_port, get_req[..], resp);
    assert(core::starts_with(resp[..], "HTTP/1.1 200 OK\r\n"));
    let hdr_end = core::fast_find_crlfcrlf(resp[..]);
    assert(hdr_end > 0);
    let dns_body = resp[hdr_end + 4..];
    var got_info = il::EndpointInfo { .. };
    assert(il::endpoint_info_from_txt_dns(qname[..], dns_body, got_info));
    assert_endpoint_info_matches(got_info, id);

    var mresp: u8[..4096] = [];
    http_exchange_raw(
        http_port,
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        mresp,
    );
    assert(core::starts_with(mresp[..], "HTTP/1.1 200 OK\r\n"));
    assert(core::contains(mresp[..], "Content-Type: text/plain; version=0.0.4\r\n"));
    assert(core::contains(mresp[..], "iroh_dnsd_pkarr_records 261\n"));
    assert(core::contains(mresp[..], "iroh_dnsd_dns_udp_queries_total 5\n"));
    assert(core::contains(mresp[..], "iroh_dnsd_dns_doh_queries_total 2\n"));
    assert(core::contains(mresp[..], "iroh_dnsd_dns_nxdomain_total 1\n"));
}

fn run_phase2(http_port: u16, dns_port: u16) {
    var sk, id, _ = make_test_identity_and_info();
    defer ib::zeroize_secret_key(sk);

    check_healthz(http_port);

    var pkarr_url: u8[..256] = [];
    format(pkarr_url, "http://127.0.0.1:", http_port, "/pkarr");
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    assert(pcfg.relay_url.try_set(pkarr_url[..]));

    var resolved = il::PkarrSignedPacket { .. };
    var status: i32 = 0;
    assert(il::pkarr_relay_resolve(pcfg, id, resolved, status) && status == 200);
    var rec_info = il::EndpointInfo { .. };
    assert(il::pkarr_extract_endpoint_info(resolved, rec_info));
    assert_endpoint_info_matches(rec_info, id);

    var doh_url: u8[..256] = [];
    format(doh_url, "http://127.0.0.1:", http_port, "/dns-query");
    var dcfg = il::DnsLookupConfig {
        udp_server_port:     dns_port,
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    assert(dcfg.udp_server_ip.try_set("127.0.0.1"));
    assert(dcfg.doh_url.try_set(doh_url[..]));

    var udp_info = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_udp(dcfg, id, "dns.iroh.local", udp_info));
    assert_endpoint_info_matches(udp_info, id);

    check_udp_direct_z32_and_nxdomain(dns_port, id);
    trigger_udp_connreset_and_recover(dns_port, dcfg, id);

    var doh_info = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_doh(dcfg, id, "dns.iroh.local", doh_info));
    assert_endpoint_info_matches(doh_info, id);

    check_doh_get_and_metrics(http_port, id);

    print("PHASE2_OK\n");
    flush_stdout();
}

fn main() {
    let argv = args();
    if argv.len == 4 && argv[1] == "--phase1" {
        let hp, ok_h = core::parse_u32_dec(argv[2]);
        let dp, ok_d = core::parse_u32_dec(argv[3]);
        assert(ok_h && ok_d && hp > 0 && hp <= 65535 && dp > 0 && dp <= 65535);
        run_phase1(hp as u16, dp as u16);
        return;
    }
    if argv.len == 4 && argv[1] == "--phase2" {
        let hp, ok_h = core::parse_u32_dec(argv[2]);
        let dp, ok_d = core::parse_u32_dec(argv[3]);
        assert(ok_h && ok_d && hp > 0 && hp <= 65535 && dp > 0 && dp <= 65535);
        run_phase2(hp as u16, dp as u16);
        return;
    }
    if argv.len == 4 && argv[1] == "--seed-many" {
        let cnt, ok_c = core::parse_i64_dec(argv[3]);
        assert(ok_c && cnt > 0);
        seed_many_pkarr_files(argv[2], cnt);
        return;
    }
    assert(false);
}
