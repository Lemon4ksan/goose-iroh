// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live DNS TXT address resolution (`_iroh.<z32>.<origin>`) over DNS-over-HTTPS
// (RFC 8484 via `wing_client`) and dual-stack UDP DNS (`wing_net`).
namespace iroh_lookup;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import base.endpoint_id;
import .attrs;
import .pkarr;

namespace client = wing_client;
namespace core = wing_core;
namespace dns = wing_dns;
namespace http = wing_http;
namespace ib = iroh_base;
namespace net = wing_net;

// Configuration for live DNS TXT resolution over DoH and/or UDP nameservers.
struct DnsLookupConfig {
    doh_url:             u8[..256]  = [],
    udp_server_ip:       u8[..64]   = [],
    udp_server_port:     u16        = 53,
    custom_ca_der:       u8[..4096] = [],
    allow_loopback_ssrf: bool       = false,
    allow_insecure_tls:  bool       = false,
    timeout_ms:          u32        = 5000,
}

fn dns_tls_opts(cfg: const DnsLookupConfig&) -> LookupTlsOpts {
    return LookupTlsOpts {
        custom_ca_der:       cfg.custom_ca_der,
        allow_loopback_ssrf: cfg.allow_loopback_ssrf,
        allow_insecure_tls:  cfg.allow_insecure_tls,
        timeout_ms:          cfg.timeout_ms,
    };
}

// Queries `_iroh.<z32>.<origin> TXT` over UDP using `net::udp_exchange_dual`.
fn lookup_endpoint_by_id_udp(
    cfg:      const DnsLookupConfig&,
    id:       const ib::EndpointId&,
    origin:   const u8[:],
    out_info: EndpointInfo&,
) -> bool {
    guard cfg.udp_server_ip.len > 0 && cfg.udp_server_port != 0 else { return false; }
    var qname: u8[..256] = [];
    guard build_iroh_lookup_qname(id, origin, qname) else { return false; }

    var query: u8[..512] = [];
    let rnd, ok_rng = core::csprng_u64();
    guard ok_rng else { return false; }
    let tx_id: u16 = (rnd & 0xFFFF) as u16;
    guard build_dns_txt_query(qname[..], tx_id, query) else { return false; }

    var raw_resp: u8[1500] = [0; 1500];
    let n = net::udp_exchange_dual(
        cfg.udp_server_ip[..],
        cfg.udp_server_port,
        query[..],
        raw_resp[..],
        cfg.timeout_ms,
    );
    guard n >= 12 && n <= 1500 else { return false; }
    guard core::read_be_u16(raw_resp[..n], 0) == tx_id else { return false; }
    return endpoint_info_from_txt_dns(qname[..], raw_resp[..n], out_info);
}

// Queries `_iroh.<z32>.<origin> TXT` via DNS-over-HTTPS POST (`application/dns-message`).
fn lookup_endpoint_by_id_doh(
    cfg:      const DnsLookupConfig&,
    id:       const ib::EndpointId&,
    origin:   const u8[:],
    out_info: EndpointInfo&,
) -> bool {
    guard cfg.doh_url.len > 0 else { return false; }
    var qname: u8[..256] = [];
    guard build_iroh_lookup_qname(id, origin, qname) else { return false; }

    var doh_body: u8[..512] = [];
    guard build_dns_txt_query(qname[..], 0, doh_body) else { return false; }

    var sess = client::new_session();
    defer sess.close();
    let opts = dns_tls_opts(cfg);
    guard init_lookup_http_session(opts, sess) else { return false; }

    let resp, err = sess.post(cfg.doh_url[..]) { req =>
        req.set_header("Content-Type", "application/dns-message");
        req.set_header("Accept", "application/dns-message");
        let _ = req.body.try_set(doh_body[..]);
    };
    guard http::ok(err) && resp.status_code >= 200 && resp.status_code < 300 else { return false; }
    return endpoint_info_from_txt_dns(qname[..], resp.body[..], out_info);
}
