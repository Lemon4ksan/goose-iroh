// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of Pkarr signed packets, iroh TXT DNS codecs, DoH, and UDP DNS discovery.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_LOOKUP_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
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

fn make_lookup_temp_dir(out_dir: u8[..256]&) -> bool {
    out_dir.clear();
    var tmp_base: u8[>..] = [];
    if !env("TEMP", tmp_base) {
        tmp_base.clear();
        if !env("TMPDIR", tmp_base) {
            tmp_base.clear();
            tmp_base.append(".lit/cache");
        }
    }
    var rnd: u8[8] = [0; 8];
    guard core::csprng_fill(rnd[..]) else { return false; }
    guard out_dir.try_append(tmp_base[..]) else { return false; }
    if out_dir.len > 0 && out_dir[out_dir.len - 1] != '/' && out_dir[out_dir.len - 1] != '\\' {
        guard out_dir.try_push('/') else { return false; }
    }
    guard out_dir.try_append("vl_pkarr_") else { return false; }
    for i in 8 { core::format_u8_hex(rnd[i], out_dir, false); }
    return make_dir(out_dir[..]);
}

fn cleanup_lookup_temp_dir(dir: const u8[:]) {
    var listing: u8[>..]   = [];
    var path:    u8[..384] = [];
    if list_dir(dir, listing) {
        var tok = core::make_byte_tokenizer(listing[..], '\n');
        while true {
            let line, ok = core::token_next(tok);
            if !ok { break; }
            let clean, _ = core::strip_suffix(line, "\r");
            if clean.len == 0 { continue; }
            path.clear();
            if path.try_append(dir) && path.try_push('/') && path.try_append(clean) {
                let _ = delete_file(path[..]);
            }
        }
    }
    let _ = delete_dir(dir);
}

fn send_pkarr_route_over_loopback(
    method:  const u8[:],
    z32:     const u8[:],
    body:    const u8[:],
    store:   il::PkarrStore&,
    metrics: il::PkarrHttpMetrics&,
    out_raw: u8[..4096]&,
) {
    out_raw.clear();
    let lfd = net::tcp_listen("127.0.0.1", 0, 4);
    assert(lfd > 0);
    let port = net::tcp_getsockname_port(lfd);
    let cfd = net::tcp_connect("127.0.0.1", port, 2000);
    assert(cfd > 0);
    let sfd = net::tcp_accept(lfd, 2000);
    assert(sfd > 0);

    let tr = net::Transport.Tcp { fd: sfd };
    il::handle_pkarr_route(tr, method, z32, body, store, metrics);
    net::tcp_close(sfd);

    var chunk: u8[1024] = [0; 1024];
    for _ in 16 {
        let n = net::tcp_recv_slice(cfd, chunk[..], 500);
        if n <= 0 { break; }
        let _ = out_raw.try_append(chunk[..n]);
    }
    net::tcp_close(cfd);
    net::tcp_close(lfd);
}

fn test_memory_attrs_and_pkarr_store_branches() {
    // 1. MemoryLookup provenance, add/merge/remove/resolve, and capacity branches
    let _, bad_p0 = il::memory_lookup_with_provenance("");
    assert(!bad_p0);
    var long_p: u8[65] = ['x'; 65];
    let _, bad_p65 = il::memory_lookup_with_provenance(long_p[..]);
    assert(!bad_p65);
    var mem, ok_m = il::memory_lookup_with_provenance("lit-mem");
    assert(ok_m && mem.provenance[..] == "lit-mem");

    let s1: u8[32] = [0x71; 32];
    let s2: u8[32] = [0x72; 32];
    let sk1, _ = ib::secret_key_from_bytes(s1[..]);
    let sk2, _ = ib::secret_key_from_bytes(s2[..]);
    let id1 = ib::secret_key_public(sk1);
    let id2 = ib::secret_key_public(sk2);

    var info1 = il::EndpointInfo { endpoint_id: id1, .. };
    let ip1, _ = core::parse_ip_addr("192.0.2.10");
    assert(il::endpoint_info_add_ip(info1, ip1, 4433));
    assert(il::endpoint_info_add_relay(info1, "https://r1.example/"));
    assert(il::memory_lookup_set_info(mem, info1));

    var info1_b = il::EndpointInfo { endpoint_id: id1, .. };
    let ip1b, _ = core::parse_ip_addr("192.0.2.11");
    assert(il::endpoint_info_add_ip(info1_b, ip1b, 4434));
    assert(il::endpoint_info_add_relay(info1_b, "https://r2.example/"));
    assert(il::endpoint_info_set_user_data(info1_b, "merged-ud"));
    assert(il::memory_lookup_add_info(mem, info1_b));

    let got_info1, ok_g1 = il::memory_lookup_get_info(mem, id1);
    assert(ok_g1 && got_info1.addrs.len == 2 && got_info1.relay_urls.len == 2);
    assert(got_info1.has_user_data && got_info1.user_data.bytes[..] == "merged-ud");

    // Merging a 5th distinct relay URL fails cleanly while keeping entry intact.
    var over_r = il::EndpointInfo { endpoint_id: id1, .. };
    assert(il::endpoint_info_add_relay(over_r, "https://r3.example/"));
    assert(il::endpoint_info_add_relay(over_r, "https://r4.example/"));
    assert(il::endpoint_info_add_relay(over_r, "https://r5.example/"));
    assert(!il::memory_lookup_add_info(mem, over_r));

    var addr2 = ib::EndpointAddr { id: id2, .. };
    assert(ib::endpoint_addr_add_ip(addr2, ip1b, 5500));
    let from_a = [addr2];
    let mem_from, ok_fa = il::memory_lookup_from_addrs(from_a[..]);
    assert(ok_fa && mem_from.entries.len == 1);
    assert(il::memory_lookup_add_addr(mem, addr2));
    let res2, ok_r2 = il::memory_lookup_resolve_entry(mem, id2);
    assert(ok_r2 && res2.info.addrs.len == 1);
    let _, ok_rem1 = il::memory_lookup_remove_info(mem, id1);
    assert(ok_rem1 && mem.entries.len == 1);
    let _, ok_miss = il::memory_lookup_remove_info(mem, id1);
    assert(!ok_miss);
    let _, ok_get_miss = il::memory_lookup_get_addr(mem, id1);
    assert(!ok_get_miss);

    // 2. Attrs error paths (`parse_ip_port`, `parse_iroh_txt_entry`, `decode_txt_rdata`, `encode_iroh_dns_name`)
    let _, bad_ip1 = il::parse_ip_port("[::1");
    let _, bad_ip2 = il::parse_ip_port("[]:4433");
    let _, bad_ip3 = il::parse_ip_port("127.0.0.1:0");
    let _, bad_ip4 = il::parse_ip_port("127.0.0.1:70000");
    let _, bad_ip5 = il::parse_ip_port("127.0.0.1");
    assert(!bad_ip1 && !bad_ip2 && !bad_ip3 && !bad_ip4 && !bad_ip5);

    var e_tmp = il::EndpointInfo { endpoint_id: id1, .. };
    assert(!il::parse_iroh_txt_entry(e_tmp, "noequals"));
    assert(!il::parse_iroh_txt_entry(e_tmp, "unknown=val"));
    assert(il::parse_iroh_txt_entry(e_tmp, "addr=bad"));
    assert(il::parse_iroh_txt_entry(e_tmp, "relay=ftp://bad"));

    let multi_chunk: u8[8] = [3, 'a', 'b', 'c', 3, '=', '1', '2'];
    var c_idx: i64       = 0;
    var c_out: u8[..256] = [];
    assert(il::decode_txt_rdata(multi_chunk[..], c_idx, 8, c_out) && c_out[..] == "abc=12");
    assert(c_idx == 8);

    let trunc_chunk: u8[3] = [5, 'a', 'b'];
    c_idx = 0;
    assert(!il::decode_txt_rdata(trunc_chunk[..], c_idx, 3, c_out) && c_idx == 0);

    var dn_buf: u8[..300] = [];
    assert(!il::encode_iroh_dns_name("", dn_buf));
    assert(!il::encode_iroh_dns_name("a..b", dn_buf));
    assert(il::encode_iroh_dns_name("iroh.test.", dn_buf));

    // 3. HTTP request-line / Content-Length guards + PkarrStore & route errors
    var h_m: u8[..16]   = [];
    var h_p: u8[..256]  = [];
    var h_q: u8[..2048] = [];
    assert(il::parse_http_req_line("GET /pkarr/abc?x=1 HTTP/1.1\r\n", h_m, h_p, h_q));
    assert(h_m[..] == "GET" && h_p[..] == "/pkarr/abc" && h_q[..] == "x=1");
    assert(!il::parse_http_req_line("GET /p HTTP/2.0\r\n", h_m, h_p, h_q));
    assert(!il::parse_http_req_line("badline\r\n", h_m, h_p, h_q));

    let _, te_ok = il::parse_content_length_hdr(
        "PUT /p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", 1024,
    );
    let _, dup_ok = il::parse_content_length_hdr(
        "PUT /p HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", 1024,
    );
    let _, big_ok = il::parse_content_length_hdr("PUT /p HTTP/1.1\r\nContent-Length: 5000\r\n\r\n", 1024);
    assert(!te_ok && !dup_ok && !big_ok);

    var tmp_dir: u8[..256] = [];
    assert(make_lookup_temp_dir(tmp_dir));
    var store = il::PkarrStore { .. };
    var loaded: i64 = 0;
    assert(il::init_pkarr_store(tmp_dir[..], store, loaded, il::PkarrStoreFormat.RelayPayload, 1));
    assert(loaded == 0);

    var bad_file_p: u8[..384] = [];
    assert(bad_file_p.try_append(tmp_dir[..]) && bad_file_p.try_append("/ignore.txt"));
    assert(write_file(bad_file_p[..], "ignored"));

    var z1: u8[..64] = [];
    assert(ib::format_z32(id1, z1));
    var z2: u8[..64] = [];
    assert(ib::format_z32(id2, z2));
    var spkt1 = il::PkarrSignedPacket { .. };
    var spkt2 = il::PkarrSignedPacket { .. };
    assert(il::pkarr_sign_endpoint_info(sk1, info1, 30, 1712345600000001, spkt1));

    var pay1: u8[..1072] = [];
    assert(il::pkarr_packet_to_relay_payload(spkt1, pay1));
    var metrics = il::PkarrHttpMetrics { .. };
    var resp_buf: u8[..4096] = [];

    send_pkarr_route_over_loopback("PUT", "not-a-z32", "", store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "400 Bad Request"));
    send_pkarr_route_over_loopback("POST", z1[..], "", store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "405 Method Not Allowed"));
    send_pkarr_route_over_loopback("GET", z1[..], "", store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "404 Not Found"));
    send_pkarr_route_over_loopback("PUT", z1[..], "short", store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "400 Bad Request"));
    send_pkarr_route_over_loopback("PUT", z1[..], pay1[..], store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "204 No Content"));
    send_pkarr_route_over_loopback("GET", z1[..], "", store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "200 OK"));

    // Capacity cap `max_records=1` rejects second distinct ID with 503.
    var info2 = il::EndpointInfo { endpoint_id: id2, .. };
    assert(il::endpoint_info_add_ip(info2, ip1, 4433));
    assert(il::pkarr_sign_endpoint_info(sk2, info2, 30, 1712345600000003, spkt2));
    var pay2: u8[..1072] = [];
    assert(il::pkarr_packet_to_relay_payload(spkt2, pay2));
    send_pkarr_route_over_loopback("PUT", z1[..], pay2[..], store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "400 Bad Request"));
    send_pkarr_route_over_loopback("PUT", z2[..], pay2[..], store, metrics, resp_buf);
    assert(core::contains(resp_buf[..], "503 Service Unavailable"));

    // Re-init reloads persisted <z32>.pkarr while ignoring ignore.txt.
    var reloaded = il::PkarrStore { .. };
    var reloaded_n: i64 = 0;
    assert(il::init_pkarr_store(
        tmp_dir[..], reloaded, reloaded_n, il::PkarrStoreFormat.RelayPayload, 2,
    ));
    assert(reloaded_n == 1 && reloaded.entries.len == 1);
    cleanup_lookup_temp_dir(tmp_dir[..]);

    // 4. UDP DNS negative guard on empty/invalid server
    var bad_dns = il::DnsLookupConfig { .. };
    var tmp_out = il::EndpointInfo { .. };
    assert(!il::lookup_endpoint_by_id_udp(bad_dns, id1, "iroh.test.", tmp_out));
}

struct UdpTxCaptureArg {
    sock_fd: i64              = -1,
    info:    il::EndpointInfo = il::EndpointInfo { .. },
    seen:    i64              = 0,
}

thread_fn udp_tx_capture_server(arg: UdpTxCaptureArg) {
    let det_tx = core::read_be_u16(arg.info.endpoint_id.bytes[0..2], 0);
    var any_diff = false;
    for _ in 3 {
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
        if tx_id != det_tx { any_diff = true; }
        var idx:   i64       = 12;
        var qname: u8[..256] = [];
        guard dns::decode_name(pkt[..n], idx, qname) else { return; }
        var txt_list = il::TxtStringList { .. };
        guard il::endpoint_info_to_txt_strings(arg.info, txt_list) else { return; }
        var resp: u8[..1000] = [];
        guard il::build_txt_dns_packet(qname[..], txt_list, 60, tx_id, true, resp) else { return; }
        let _ = net::udp_sendto_dual(arg.sock_fd, resp[..], src_ip[..src_ip_len], src_port);
    }
    assert(any_diff);
}

fn test_lookup_audit_regressions() {
    // LKUP_C04: Content-Length overflow / malformed digit rejection.
    let _, bad_cl_ovf = il::parse_content_length_hdr("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n");
    let _, bad_cl_chr = il::parse_content_length_hdr("POST / HTTP/1.1\r\nContent-Length: 12ab\r\n\r\n");
    let cl_ok, ok_cl = il::parse_content_length_hdr("POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\n");
    assert(!bad_cl_ovf && !bad_cl_chr && ok_cl && cl_ok == 42);

    // LKUP_C05: port parsing rejects 0 / >65535 / non-numeric.
    let _, bad_p0 = il::parse_port_slice("0");
    let _, bad_p65 = il::parse_port_slice("65536");
    let p_ok, ok_p = il::parse_port_slice("4433");
    assert(!bad_p0 && !bad_p65 && ok_p && p_ok == 4433);

    // LKUP_C07: skip_dns_questions rollback & multi-chunk (>255B) TXT RR wire encoding.
    let trunc_q: u8[15] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a', 'b'];
    var q_idx: i64 = 12;
    assert(!il::skip_dns_questions(trunc_q[..], 1, q_idx) && q_idx == 12);

    var long_txt: u8[..340] = [];
    for _ in 320 { assert(long_txt.try_push('x')); }
    var rr_pkt: u8[..512] = [];
    let rr_hdr: u8[12] = [0, 7, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    assert(rr_pkt.try_append(rr_hdr[..]));
    assert(il::append_txt_rr_wire("node.iroh.local", false, long_txt[..], 60, rr_pkt));
    let rd_off = 12 + 17 + 8;
    assert(rr_pkt.len == rd_off + 2 + 322);
    assert(core::read_be_u16(rr_pkt[..], rd_off) == 322);
    assert(rr_pkt[rd_off + 2] == 255 && rr_pkt[rd_off + 2 + 256] == 65);

    // LKUP_C08: init_pkarr_store clamps max_records <= 0 to PKARR_DEFAULT_MAX_RECORDS.
    var tmp_dir: u8[..256] = [];
    assert(make_lookup_temp_dir(tmp_dir));
    defer cleanup_lookup_temp_dir(tmp_dir[..]);
    var store = il::PkarrStore { .. };
    var loaded: i64 = -1;
    assert(il::init_pkarr_store(tmp_dir[..], store, loaded, il::PkarrStoreFormat.FullPacket, 0));
    assert(store.max_records == il::PKARR_DEFAULT_MAX_RECORDS && loaded == 0);

    // LKUP_C01: UDP DNS query succeeds using randomized tx_id across repeated queries.
    let seed: u8[32] = [0xA5; 32];
    let sk, _ = ib::secret_key_from_bytes(seed[..]);
    let id = ib::secret_key_public(sk);
    var info = il::EndpointInfo { endpoint_id: id, .. };
    assert(il::endpoint_info_add_relay(info, "https://r.example/"));
    let sfd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(sfd > 0);
    let udp_port = net::tcp_getsockname_port(sfd);
    let th = thread_spawn(udp_tx_capture_server, UdpTxCaptureArg { sock_fd: sfd, info: info });
    var dcfg = il::DnsLookupConfig { udp_server_port: udp_port, allow_loopback_ssrf: true, timeout_ms: 3000, .. };
    let _ = dcfg.udp_server_ip.try_set("127.0.0.1");
    var got = il::EndpointInfo { .. };
    for _ in 3 {
        assert(il::lookup_endpoint_by_id_udp(dcfg, id, "iroh.test.", got));
    }
    assert(thread_wait(th));
    net::tcp_close(sfd);
}

fn main() {
    test_attrs_and_endpoint_info_roundtrip();
    test_pkarr_signed_packet_and_bep44();
    test_live_udp_doh_and_pkarr_relay();
    test_memory_attrs_and_pkarr_store_branches();
    test_lookup_audit_regressions();
    print("IROH_LOOKUP_OK\n");
}
