// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of Pkarr signed packets, iroh TXT DNS codecs, DoH, and UDP DNS discovery.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_LOOKUP_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import iroh from "../..";

namespace core = wing_core;
namespace dns = wing_dns;
namespace net = wing_net;
namespace tls = wing_tls;
namespace ib = iroh_base;
namespace il = iroh_lookup;

fn test_attrs_and_endpoint_info_roundtrip() {
    let seed: u8[32] = [0x42; 32];
    let sk, ok_sk = ib::secret_key_from_bytes(seed[..]);
    assert(ok_sk);
    let id = ib::secret_key_public(sk);

    var qname: u8[..256] = [];
    assert(il::build_iroh_lookup_qname(id, il::N0_DNS_ENDPOINT_ORIGIN_PROD, qname));
    let parsed_id, ok_qn = il::parse_iroh_txt_name(qname[..]);
    assert(ok_qn && core::ct_eq_bytes(parsed_id.bytes[..], id.bytes[..]));

    // Bad owner labels must fail cleanly.
    var bad_id, ok_bad = il::parse_iroh_txt_name("_other.dns.iroh.link.");
    assert(!ok_bad);
    bad_id, ok_bad = il::parse_iroh_txt_name("onlyonelabel");
    assert(!ok_bad);

    var info = il::EndpointInfo { endpoint_id: id, .. };
    assert(il::endpoint_info_add_relay(info, "https://use1-1.relay.iroh.network/"));
    let ip4, ok4 = core::parse_ip_addr("203.0.113.7");
    let ip6, ok6 = core::parse_ip_addr("2001:db8::9");
    assert(ok4 && ok6);
    assert(il::endpoint_info_add_ip(info, ip4, 11223));
    assert(il::endpoint_info_add_ip(info, ip6, 4433));
    assert(il::endpoint_info_set_user_data(info, "node-alpha"));

    // UserData rejects payloads > 245 bytes or invalid UTF-8.
    var long_ud: u8[..256] = [];
    for _ in 246 { long_ud.push('a'); }
    assert(!il::endpoint_info_set_user_data(info, long_ud[..]));

    var txt_list = il::TxtStringList { .. };
    assert(il::endpoint_info_to_txt_strings(info, txt_list));
    assert(txt_list.items.len == 4);

    // DNS wire TXT roundtrip + EndpointInfo recovery.
    var dns_wire: u8[..1000] = [];
    assert(il::build_txt_dns_packet(qname[..], txt_list, 30, 0x1234, true, dns_wire));
    var dbg_vals = il::TxtStringList { .. };
    var dbg_rcode: u8 = 99;
    assert(il::extract_txt_dns_records(dns_wire[..], qname[..], dbg_vals, dbg_rcode));
    assert(dbg_rcode == 0 && dbg_vals.items.len == 4);

    var rec_info = il::EndpointInfo { .. };
    assert(il::endpoint_info_from_txt_dns(qname[..], dns_wire[..], rec_info));
    assert(core::ct_eq_bytes(rec_info.endpoint_id.bytes[..], id.bytes[..]));
    assert(rec_info.relay_urls.len == 1 && rec_info.addrs.len == 2 && rec_info.has_user_data);
    assert(rec_info.user_data.bytes[..] == "node-alpha");
    assert(rec_info.addrs[0].port == 11223 && rec_info.addrs[1].port == 4433);

    // EndpointAddr <-> EndpointInfo conversion & IPv6 socket literal parser.
    let eaddr = il::endpoint_info_to_addr(rec_info);
    let round_info = il::endpoint_info_from_addr(eaddr);
    assert(round_info.relay_urls.len == 1 && round_info.addrs.len == 2);
    let sa6, ok_sa6 = il::parse_ip_port("[::1]:4433");
    assert(ok_sa6 && sa6.ip.family == core::IpFamily.V6 && sa6.port == 4433);
}

fn test_pkarr_signed_packet_and_bep44() {
    let seed: u8[32] = [0x77; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let id = ib::secret_key_public(sk);

    var info = il::EndpointInfo { endpoint_id: id, .. };
    assert(il::endpoint_info_add_relay(info, "https://example.com"));
    let ip4, _ = core::parse_ip_addr("127.0.0.1");
    assert(il::endpoint_info_add_ip(info, ip4, 1234));
    assert(il::endpoint_info_set_user_data(info, "foobar"));

    let ts_us: u64 = 1712345678901234;
    var signable: u8[..1200] = [];
    assert(il::pkarr_format_signable(ts_us, "abc", signable));
    assert(signable[..] == "3:seqi1712345678901234e1:v3:abc");

    var pkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk, info, 30, ts_us, pkt));
    assert(il::pkarr_verify_signed_packet(pkt));

    // Full wire packet: <32 pubkey><64 sig><8 BE timestamp><DNS <= 1000>.
    var full_wire: u8[..1104] = [];
    assert(il::pkarr_packet_to_bytes(pkt, full_wire));
    assert(full_wire.len == il::PKARR_HEADER_SIZE + pkt.dns_packet.len);
    let parsed_full, ok_full = il::pkarr_packet_from_bytes(full_wire[..]);
    assert(ok_full && parsed_full.timestamp_us == ts_us);

    // Relay payload: <64 sig><8 BE timestamp><DNS <= 1000>.
    var relay_wire: u8[..1072] = [];
    assert(il::pkarr_packet_to_relay_payload(pkt, relay_wire));
    assert(relay_wire.len == il::PKARR_RELAY_HEADER_SIZE + pkt.dns_packet.len);
    let parsed_rel, ok_rel = il::pkarr_packet_from_relay_payload(id, relay_wire[..]);
    assert(ok_rel && parsed_rel.timestamp_us == ts_us);

    var dec_info = il::EndpointInfo { .. };
    assert(il::pkarr_extract_endpoint_info(parsed_rel, dec_info));
    assert(core::ct_eq_bytes(dec_info.endpoint_id.bytes[..], id.bytes[..]));
    assert(dec_info.relay_urls.len == 1 && dec_info.addrs.len == 1);
    assert(dec_info.has_user_data && dec_info.user_data.bytes[..] == "foobar");

    // Bit-flip tamper inside timestamp, DNS, or signature must fail verification.
    var tampered = full_wire;
    tampered[35] ^= 0x01;
    let _, ok_tamper_sig = il::pkarr_packet_from_bytes(tampered[..]);
    assert(!ok_tamper_sig);

    var tampered_ts = full_wire;
    tampered_ts[100] ^= 0x01;
    let _, ok_tamper_ts = il::pkarr_packet_from_bytes(tampered_ts[..]);
    assert(!ok_tamper_ts);
}

struct MockUdpDnsArg {
    sock_fd: i64              = -1,
    info:    il::EndpointInfo = il::EndpointInfo { .. },
}

thread_fn mock_udp_dns_server(arg: MockUdpDnsArg) {
    var pkt:        u8[512] = [0; 512];
    var src_ip:     u8[128] = [0; 128];
    var src_ip_len: i32     = 0;
    var src_port:   u16     = 0;
    var n:          i32     = -2;
    for _ in 300 {
        n = net::udp_recvfrom_dual(arg.sock_fd, pkt[..], src_ip[..], src_ip_len, src_port);
        if n != -2 { break; }
        sleep_ms(10);
    }
    guard n >= 12 && src_ip_len > 0 && src_ip_len <= 128 else { return; }

    let tx_id = core::read_be_u16(pkt[..n], 0);
    var idx:   i64       = 12;
    var qname: u8[..256] = [];
    guard dns::decode_name(pkt[..n], idx, qname) else { return; }

    var txt_list = il::TxtStringList { .. };
    guard il::endpoint_info_to_txt_strings(arg.info, txt_list) else { return; }
    var resp: u8[..1000] = [];
    guard il::build_txt_dns_packet(qname[..], txt_list, 60, tx_id, true, resp) else { return; }
    let _ = net::udp_sendto_dual(arg.sock_fd, resp[..], src_ip[..src_ip_len], src_port);
}

struct MockHttpRelayArg {
    listen_fd: i64              = -1,
    info:      il::EndpointInfo = il::EndpointInfo { .. },
}

fn read_mock_http_req(
    fd:       i64,
    out_raw:  u8[..4096]&,
    hdr_end:  i64&,
    body_len: i64&,
) -> bool {
    out_raw.clear();
    hdr_end = -1;
    body_len = 0;
    var chunk: u8[1024] = [0; 1024];
    for _ in 32 {
        let n = net::tcp_recv_slice(fd, chunk[..], 3000);
        guard n > 0 else { break; }
        guard out_raw.try_append(chunk[..n]) else { return false; }
        if hdr_end < 0 {
            let pos = core::fast_find_crlfcrlf(out_raw[..]);
            if pos >= 0 {
                hdr_end = pos + 4;
                let cl_pos = core::index_of_fold(out_raw[..hdr_end], "content-length:");
                if cl_pos >= 0 {
                    var p = cl_pos + 15;
                    while p < hdr_end && (out_raw[p] == ' ' || out_raw[p] == '\t') { p += 1; }
                    let eol = core::index_of_byte(out_raw[p..hdr_end], '\r');
                    if eol > 0 {
                        let parsed_len, ok_cl = core::parse_i64_dec(out_raw[p..p + eol]);
                        if ok_cl && parsed_len >= 0 { body_len = parsed_len; }
                    }
                }
            }
        }
        if hdr_end >= 0 && out_raw.len >= hdr_end + body_len { return true; }
    }
    return hdr_end >= 0 && out_raw.len >= hdr_end + body_len;
}

fn send_mock_http_resp(fd: i64, status: const u8[:], ctype: const u8[:], body: const u8[:]) {
    var resp: u8[..4096] = [];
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
    let _ = resp.try_append(body);
    var off: i64 = 0;
    while off < resp.len {
        let sent = net::tcp_send(fd, resp[off..]);
        if sent <= 0 { break; }
        off += sent;
    }
}

thread_fn mock_http_pkarr_and_doh_server(arg: MockHttpRelayArg) {
    var stored_payload: u8[..1072] = [];
    // Handles 3 sequential requests: PUT /pkarr/<z32>, GET /pkarr/<z32>, POST /dns-query
    for _ in 3 {
        let fd = net::tcp_accept(arg.listen_fd, 3000);
        guard fd > 0 else { break; }
        var raw:      u8[..4096] = [];
        var hdr_end:  i64        = -1;
        var body_len: i64        = 0;
        if read_mock_http_req(fd, raw, hdr_end, body_len) {
            let body = raw[hdr_end..hdr_end + body_len];
            if raw[..].starts_with("PUT /pkarr/") {
                let _ = stored_payload.try_set(body);
                send_mock_http_resp(fd, "204 No Content", "text/plain", "");
            } else if raw[..].starts_with("GET /pkarr/") {
                send_mock_http_resp(fd, "200 OK", "application/octet-stream", stored_payload[..]);
            } else if raw[..].starts_with("POST /dns-query") && body.len >= 12 {
                let tx_id = core::read_be_u16(body, 0);
                var idx:   i64       = 12;
                var qname: u8[..256] = [];
                var txt_list = il::TxtStringList { .. };
                var dns_resp: u8[..1000] = [];
                if dns::decode_name(body, idx, qname) &&
                    il::endpoint_info_to_txt_strings(arg.info, txt_list) &&
                    il::build_txt_dns_packet(qname[..], txt_list, 60, tx_id, true, dns_resp) {
                    send_mock_http_resp(fd, "200 OK", "application/dns-message", dns_resp[..]);
                }
            }
        }
        net::tcp_close(fd);
    }
}

fn test_live_udp_doh_and_pkarr_relay() {
    let seed: u8[32] = [0x99; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let id = ib::secret_key_public(sk);

    var info = il::EndpointInfo { endpoint_id: id, .. };
    assert(il::endpoint_info_add_relay(info, "https://relay.example/"));
    let ip4, _ = core::parse_ip_addr("198.51.100.12");
    assert(il::endpoint_info_add_ip(info, ip4, 9001));
    assert(il::endpoint_info_set_user_data(info, "live-dns-pkarr"));

    // 1. Live UDP DNS TXT lookup test.
    let sfd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(sfd > 0);
    let udp_port = net::tcp_getsockname_port(sfd);
    let th_udp = thread_spawn(mock_udp_dns_server, MockUdpDnsArg { sock_fd: sfd, info: info });

    var dcfg = il::DnsLookupConfig {
        udp_server_port:     udp_port,
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    let _ = dcfg.udp_server_ip.try_set("127.0.0.1");
    var udp_got = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_udp(dcfg, id, "iroh.test.", udp_got));
    assert(core::ct_eq_bytes(udp_got.endpoint_id.bytes[..], id.bytes[..]));
    assert(udp_got.user_data.bytes[..] == "live-dns-pkarr");
    assert(udp_got.addrs.len == 1 && udp_got.addrs[0].port == 9001);
    assert(thread_wait(th_udp));
    net::tcp_close(sfd);

    // 2. Live HTTP Pkarr PUT/GET + DoH POST /dns-query test.
    let lfd = net::tcp_listen("127.0.0.1", 0, 8);
    assert(lfd > 0);
    let http_port = net::tcp_getsockname_port(lfd);
    let th_http = thread_spawn(mock_http_pkarr_and_doh_server, MockHttpRelayArg { listen_fd: lfd, info: info });

    var pkarr_url: u8[..256] = [];
    format(pkarr_url, "http://127.0.0.1:", http_port, "/pkarr");
    var pcfg = il::PkarrRelayConfig {
        allow_loopback_ssrf: true,
        timeout_ms:          3000,
        ..
    };
    let _ = pcfg.relay_url.try_set(pkarr_url[..]);

    var spkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk, info, 30, il::pkarr_timestamp_now_us(), spkt));
    var status: i32 = 0;
    assert(il::pkarr_relay_publish(pcfg, spkt, status));
    assert(status == 204);

    var resolved_pkt = il::PkarrSignedPacket { .. };
    assert(il::pkarr_relay_resolve(pcfg, id, resolved_pkt, status));
    assert(status == 200);
    var pkarr_info = il::EndpointInfo { .. };
    assert(il::pkarr_extract_endpoint_info(resolved_pkt, pkarr_info));
    assert(pkarr_info.user_data.bytes[..] == "live-dns-pkarr");

    var doh_url: u8[..256] = [];
    format(doh_url, "http://127.0.0.1:", http_port, "/dns-query");
    let _ = dcfg.doh_url.try_set(doh_url[..]);
    var doh_got = il::EndpointInfo { .. };
    assert(il::lookup_endpoint_by_id_doh(dcfg, id, "iroh.test.", doh_got));
    assert(doh_got.user_data.bytes[..] == "live-dns-pkarr");
    assert(doh_got.relay_urls.len == 1);

    assert(thread_wait(th_http));
    net::tcp_close(lfd);
}

fn main() {
    test_attrs_and_endpoint_info_roundtrip();
    test_pkarr_signed_packet_and_bep44();
    test_live_udp_doh_and_pkarr_relay();
    print("IROH_LOOKUP_OK\n");
}
