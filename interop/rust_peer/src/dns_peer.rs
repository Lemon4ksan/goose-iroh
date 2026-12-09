// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use data_encoding::BASE64URL_NOPAD;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_dns::{
    dns::{DnsError, DnsResolver},
    endpoint_info::EndpointInfo,
    pkarr::SignedPacket,
};
use n0_error::{Result, StdResultExt, anyerr};
use simple_dns::{
    CLASS, Name, Packet, QCLASS, QTYPE, Question, RCODE, ResourceRecord, TYPE,
    rdata::{RData, TXT},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::RwLock,
};

pub struct DnsCheckArgs {
    pub pkarr_url: String,
    pub doh_url: String,
    pub dns_addr: SocketAddr,
    pub origin: String,
    pub seed_bytes: [u8; 32],
    pub peer_id: EndpointId,
    pub relay_url: RelayUrl,
    pub timeout_ms: u64,
}

pub struct DnsServerArgs {
    pub origin: String,
    pub timeout_ms: u64,
}

fn build_txt_query_wire(qname: &str, tx_id: u16) -> Result<Vec<u8>> {
    let mut pkt = Packet::new_query(tx_id);
    let name = Name::new(qname).anyerr()?;
    pkt.questions.push(Question::new(
        name,
        QTYPE::TYPE(TYPE::TXT),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    pkt.build_bytes_vec_compressed().anyerr()
}

fn parse_txt_answer_strings(wire: &[u8]) -> Result<(RCODE, Vec<String>)> {
    let pkt = Packet::parse(wire).anyerr()?;
    let rcode = pkt.rcode();
    let mut out = Vec::new();
    for rr in &pkt.answers {
        if let RData::TXT(txt) = &rr.rdata {
            out.push(String::try_from(txt.clone()).anyerr()?);
        }
    }
    Ok((rcode, out))
}

async fn http1_exchange(
    url_str: &str,
    method: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let url: url::Url = url_str.parse().anyerr()?;
    let host = url.host_str().ok_or_else(|| anyerr!("missing host"))?;
    let port = url.port_or_known_default().unwrap_or(80);
    let mut path = url.path().to_string();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let mut stream = TcpStream::connect((host, port)).await.anyerr()?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len(),
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if method == "GET" && content_type.is_none() {
        req.push_str("Accept: application/dns-message\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.anyerr()?;
    if !body.is_empty() {
        stream.write_all(body).await.anyerr()?;
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.anyerr()?;
    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyerr!("missing HTTP header terminator"))?;
    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let status_line = head.lines().next().ok_or_else(|| anyerr!("empty HTTP resp"))?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyerr!("bad HTTP status line: {status_line}"))?
        .parse()
        .anyerr()?;
    Ok((code, raw[hdr_end + 4..].to_vec()))
}

pub async fn run_dns_check_mode(args: DnsCheckArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let rust_id = sk.public();
    let rust_z32 = rust_id.to_z32();
    let base = args.pkarr_url.trim_end_matches('/');

    let info = EndpointInfo::new(rust_id).with_relay_url(args.relay_url.clone());
    let pkt = info.to_pkarr_signed_packet(&sk, 30).anyerr()?;
    let put_url = format!("{base}/{rust_z32}");
    let (put_st, _) = tokio::time::timeout(
        timeout,
        http1_exchange(&put_url, "PUT", Some("application/octet-stream"), &pkt.to_relay_payload()),
    )
    .await
    .map_err(|_| anyerr!("pkarr PUT timeout"))??;
    if put_st != 204 {
        return Err(anyerr!("pkarr PUT returned {put_st}"));
    }

    let (get_st, get_body) = tokio::time::timeout(
        timeout,
        http1_exchange(&put_url, "GET", None, &[]),
    )
    .await
    .map_err(|_| anyerr!("pkarr GET self timeout"))??;
    if get_st != 200 {
        return Err(anyerr!("pkarr GET self returned {get_st}"));
    }
    let decoded = SignedPacket::from_relay_payload(&rust_id, &get_body).anyerr()?;
    let dec_info = EndpointInfo::from_pkarr_signed_packet(&decoded).anyerr()?;
    if !dec_info.relay_urls().any(|u| u == &args.relay_url) {
        return Err(anyerr!("pkarr self roundtrip relay mismatch"));
    }

    println!("READY rust_id={}", data_encoding::HEXLOWER.encode(rust_id.as_bytes()));
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let go = tokio::time::timeout(timeout, lines.next_line())
        .await
        .map_err(|_| anyerr!("stdin GO timeout"))?
        .anyerr()?
        .ok_or_else(|| anyerr!("stdin closed before GO"))?;
    if go.trim() != "GO" {
        return Err(anyerr!("expected GO on stdin"));
    }
    verify_peer_via_pkarr_udp_doh(&args, base, timeout).await?;
    println!("RUST_DNS_CHECK_OK");
    Ok(())
}

async fn verify_peer_via_pkarr_udp_doh(
    args: &DnsCheckArgs,
    pkarr_base: &str,
    timeout: Duration,
) -> Result<()> {
    let peer_z32 = args.peer_id.to_z32();
    let peer_url = format!("{pkarr_base}/{peer_z32}");
    let (st, body) = tokio::time::timeout(timeout, http1_exchange(&peer_url, "GET", None, &[]))
        .await
        .map_err(|_| anyerr!("pkarr GET peer timeout"))??;
    if st != 200 {
        return Err(anyerr!("pkarr GET peer returned {st}"));
    }
    let pkt = SignedPacket::from_relay_payload(&args.peer_id, &body).anyerr()?;
    let info = EndpointInfo::from_pkarr_signed_packet(&pkt).anyerr()?;
    if !info.relay_urls().any(|u| u == &args.relay_url) {
        return Err(anyerr!("peer pkarr relay mismatch"));
    }

    let origin = args.origin.trim_end_matches('.');
    let qname = format!("_iroh.{peer_z32}.{origin}");
    let resolver = DnsResolver::builder()
        .add_nameserver_config(
            iroh_dns::dns::NameserverConfig::udp(args.dns_addr.ip())
                .with_port(args.dns_addr.port()),
        )
        .disable_fallback()
        .build();
    let txts = resolver.lookup_txt(&qname, timeout).await.anyerr()?;
    let udp_info = EndpointInfo::from_txt_lookup(qname.clone(), txts).anyerr()?;
    if !udp_info.relay_urls().any(|u| u == &args.relay_url) {
        return Err(anyerr!("udp dns relay mismatch"));
    }

    let unk_id = SecretKey::from_bytes(&[0xEE; 32]).public();
    let unk_qname = format!("_iroh.{}.{origin}", unk_id.to_z32());
    match resolver.lookup_txt(&unk_qname, timeout).await {
        Err(DnsError::NxDomain { .. }) => {}
        Err(err) => return Err(anyerr!("expected NXDOMAIN for unknown key, got {err:?}")),
        Ok(_) => return Err(anyerr!("expected NXDOMAIN for unknown key, got Ok")),
    }

    let wire = build_txt_query_wire(&qname, 0x1234)?;
    let (doh_st, doh_body) = tokio::time::timeout(
        timeout,
        http1_exchange(&args.doh_url, "POST", Some("application/dns-message"), &wire),
    )
    .await
    .map_err(|_| anyerr!("doh POST timeout"))??;
    if doh_st != 200 {
        return Err(anyerr!("doh POST returned {doh_st}"));
    }
    let (rc, post_txts) = parse_txt_answer_strings(&doh_body)?;
    if rc != RCODE::NoError {
        return Err(anyerr!("doh POST rcode={rc:?}"));
    }
    let post_info = EndpointInfo::from_txt_lookup(qname.clone(), post_txts.into_iter()).anyerr()?;
    if !post_info.relay_urls().any(|u| u == &args.relay_url) {
        return Err(anyerr!("doh POST relay mismatch"));
    }

    let b64 = BASE64URL_NOPAD.encode(&wire);
    let get_url = format!("{}?dns={b64}", args.doh_url);
    let (get_st, get_body) = tokio::time::timeout(timeout, http1_exchange(&get_url, "GET", None, &[]))
        .await
        .map_err(|_| anyerr!("doh GET timeout"))??;
    if get_st != 200 {
        return Err(anyerr!("doh GET returned {get_st}"));
    }
    let (rc2, get_txts) = parse_txt_answer_strings(&get_body)?;
    if rc2 != RCODE::NoError {
        return Err(anyerr!("doh GET rcode={rc2:?}"));
    }
    let get_info = EndpointInfo::from_txt_lookup(qname, get_txts.into_iter()).anyerr()?;
    if !get_info.relay_urls().any(|u| u == &args.relay_url) {
        return Err(anyerr!("doh GET relay mismatch"));
    }
    Ok(())
}

#[derive(Default)]
struct DnsZoneMap {
    packets: RwLock<BTreeMap<String, SignedPacket>>,
}

async fn answer_dns_wire(
    req_wire: &[u8],
    origin: &str,
    store: &DnsZoneMap,
) -> std::result::Result<Vec<u8>, simple_dns::SimpleDnsError> {
    let req = Packet::parse(req_wire)?;
    let mut resp = Packet::new_reply(req.id());
    if req.has_flags(simple_dns::PacketFlag::RECURSION_DESIRED) {
        resp.set_flags(simple_dns::PacketFlag::RECURSION_DESIRED);
    }
    let Some(q) = req.questions.first() else {
        *resp.rcode_mut() = RCODE::FormatError;
        return resp.build_bytes_vec_compressed();
    };
    resp.questions.push(q.clone());
    let qname = q.qname.to_string().trim_end_matches('.').to_ascii_lowercase();
    let suffix = format!(".{}", origin.trim_end_matches('.').to_ascii_lowercase());
    let z32_opt = qname
        .strip_prefix("_iroh.")
        .and_then(|rest| rest.strip_suffix(&suffix));
    let Some(z32) = z32_opt else {
        *resp.rcode_mut() = RCODE::NameError;
        return resp.build_bytes_vec_compressed();
    };
    let guard = store.packets.read().await;
    let Some(pkt) = guard.get(z32) else {
        *resp.rcode_mut() = RCODE::NameError;
        return resp.build_bytes_vec_compressed();
    };
    for val in pkt.txt_records("_iroh") {
        let mut txt = TXT::new();
        if txt.add_string(&val).is_ok() {
            resp.answers.push(ResourceRecord::new(
                q.qname.clone(),
                CLASS::IN,
                30,
                RData::TXT(txt.into_owned()),
            ));
        }
    }
    resp.build_bytes_vec_compressed()
}

fn empty_resp(status: StatusCode, body: &'static [u8]) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from_static(body)))
        .expect("valid response")
}

async fn handle_dns_http_req(
    req: Request<Incoming>,
    origin: String,
    store: Arc<DnsZoneMap>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    if let Some(z32) = path.strip_prefix("/pkarr/") {
        let Ok(id) = EndpointId::from_z32(z32) else {
            return Ok(empty_resp(StatusCode::BAD_REQUEST, b"bad z32"));
        };
        return match *req.method() {
            Method::PUT => {
                let body = req.into_body().collect().await?.to_bytes();
                let Ok(pkt) = SignedPacket::from_relay_payload(&id, &body) else {
                    return Ok(empty_resp(StatusCode::BAD_REQUEST, b"invalid pkarr signature"));
                };
                store.packets.write().await.insert(z32.to_string(), pkt);
                Ok(empty_resp(StatusCode::NO_CONTENT, b""))
            }
            Method::GET => {
                let guard = store.packets.read().await;
                let Some(pkt) = guard.get(z32) else {
                    return Ok(empty_resp(StatusCode::NOT_FOUND, b""));
                };
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/octet-stream")
                    .body(Full::new(Bytes::from(pkt.to_relay_payload())))
                    .expect("valid response"))
            }
            _ => Ok(empty_resp(StatusCode::METHOD_NOT_ALLOWED, b"")),
        };
    }
    if path == "/dns-query" {
        let dns_req = match *req.method() {
            Method::POST => req.into_body().collect().await?.to_bytes().to_vec(),
            Method::GET => {
                let Some(b64) = query.as_deref().and_then(|q| q.strip_prefix("dns=")) else {
                    return Ok(empty_resp(StatusCode::BAD_REQUEST, b"missing dns query"));
                };
                let Ok(raw) = BASE64URL_NOPAD.decode(b64.as_bytes()) else {
                    return Ok(empty_resp(StatusCode::BAD_REQUEST, b"bad base64url"));
                };
                raw
            }
            _ => return Ok(empty_resp(StatusCode::METHOD_NOT_ALLOWED, b"")),
        };
        let Ok(resp_wire) = answer_dns_wire(&dns_req, &origin, &store).await else {
            return Ok(empty_resp(StatusCode::BAD_REQUEST, b"bad dns wire"));
        };
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/dns-message")
            .body(Full::new(Bytes::from(resp_wire)))
            .expect("valid response"));
    }
    Ok(empty_resp(StatusCode::NOT_FOUND, b""))
}

pub async fn run_dns_server_mode(args: DnsServerArgs) -> Result<()> {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.anyerr()?);
    let udp_port = udp.local_addr().anyerr()?.port();
    let tcp = TcpListener::bind("127.0.0.1:0").await.anyerr()?;
    let http_port = tcp.local_addr().anyerr()?.port();
    let store = Arc::new(DnsZoneMap::default());

    let udp_store = Arc::clone(&store);
    let udp_origin = args.origin.clone();
    let udp_sock = Arc::clone(&udp);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
            if let Ok(resp) = answer_dns_wire(&buf[..n], &udp_origin, &udp_store).await {
                let _ = udp_sock.send_to(&resp, src).await;
            }
        }
    });
    let http_store = Arc::clone(&store);
    let http_origin = args.origin.clone();
    let http_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            let st = Arc::clone(&http_store);
            let org = http_origin.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| handle_dns_http_req(req, org.clone(), Arc::clone(&st)));
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    println!(
        "READY udp_port={udp_port} http_port={http_port} pkarr_url=http://127.0.0.1:{http_port}/pkarr doh_url=http://127.0.0.1:{http_port}/dns-query"
    );
    let _ = crate::relay_peer::wait_for_stdin_stop(Duration::from_millis(args.timeout_ms)).await;
    udp_task.abort();
    http_task.abort();
    println!("RUST_DNS_SERVER_OK");
    Ok(())
}
