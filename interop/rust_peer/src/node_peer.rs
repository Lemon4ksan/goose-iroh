// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    address_lookup::{AddrFilter, PkarrPublisher, PkarrResolver},
    endpoint::{QuicTransportConfig, presets},
};
use iroh_base::{EndpointId, SecretKey};
use iroh_relay::{RelayMap, http::ProtocolVersion, tls::CaTlsConfig};
use n0_error::{Result, StdResultExt, anyerr};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::{
    pkarr_srv::PkarrHttpServer,
    relay_peer::spawn_relay_server,
};

pub struct NodeArgs {
    pub role_dial: bool,
    pub with_relay: bool,
    pub with_pkarr: bool,
    pub pkarr_resolve_mode: bool,
    pub cert_out: Option<PathBuf>,
    pub seed_bytes: [u8; 32],
    pub peer_id: Option<EndpointId>,
    pub peer_ip: Option<IpAddr>,
    pub peer_port: u16,
    pub alpn: Vec<u8>,
    pub msg: String,
    pub reply_prefix: String,
    pub expect_reply: String,
    pub require_qad: bool,
    pub timeout_ms: u64,
}

pub async fn run_iroh_node_mode(args: NodeArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let relay = if args.with_relay {
        Some(spawn_relay_server(true, ProtocolVersion::V3, true, args.cert_out.as_ref()).await?)
    } else {
        None
    };
    let pkarr = if args.with_pkarr {
        Some(PkarrHttpServer::spawn().await?)
    } else {
        None
    };

    let transport_cfg = QuicTransportConfig::builder()
        .send_observed_address_reports(true)
        .receive_observed_address_reports(true)
        .build();

    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let my_id = sk.public();

    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(sk)
        .alpns(vec![args.alpn.clone()])
        .transport_config(transport_cfg)
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .anyerr()?;

    if let Some(ref r) = relay {
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(r.relay_url.clone())));
    } else {
        builder = builder.relay_mode(RelayMode::Disabled);
    }

    if let Some(ref p) = pkarr {
        let purl: url::Url = p.base_url.parse().anyerr()?;
        if args.pkarr_resolve_mode {
            builder = builder.address_lookup(PkarrResolver::builder(purl));
        } else {
            builder = builder.address_lookup(
                PkarrPublisher::builder(purl).addr_filter(AddrFilter::relay_only()),
            );
        }
    }

    let ep = tokio::time::timeout(timeout, builder.bind())
        .await
        .map_err(|_| anyerr!("rust endpoint bind timeout"))??;

    if relay.is_some() {
        tokio::time::timeout(timeout, ep.online())
            .await
            .map_err(|_| anyerr!("rust endpoint online timeout"))?;
    }
    if let Some(ref p) = pkarr {
        if !args.pkarr_resolve_mode {
            tokio::time::timeout(timeout, p.wait_for_key(&my_id))
                .await
                .map_err(|_| anyerr!("rust pkarr publish timeout"))??;
        }
    }

    let udp_port = ep
        .bound_sockets()
        .into_iter()
        .find_map(|sa| match sa {
            SocketAddr::V4(v4) => Some(v4.port()),
            _ => None,
        })
        .unwrap_or(0);
    let relay_url_str = relay
        .as_ref()
        .map(|r| r.relay_url.to_string())
        .unwrap_or_default();
    let pkarr_url_str = pkarr
        .as_ref()
        .map(|p| p.base_url.clone())
        .unwrap_or_default();

    println!(
        "READY id={} udp_port={} relay_url={} pkarr_url={}",
        data_encoding::HEXLOWER.encode(my_id.as_bytes()),
        udp_port,
        relay_url_str,
        pkarr_url_str,
    );

    if args.role_dial {
        run_dial_side(&ep, &args, pkarr.as_ref(), timeout).await?;
    } else {
        run_accept_side(&ep, &args, timeout).await?;
    }

    tokio::time::timeout(Duration::from_secs(3), ep.close())
        .await
        .ok();
    if let Some(p) = pkarr {
        p.stop();
    }
    if let Some(r) = relay {
        let _ = tokio::time::timeout(Duration::from_secs(3), r.server.shutdown()).await;
    }
    println!("RUST_NODE_OK");
    Ok(())
}

async fn run_accept_side(ep: &Endpoint, args: &NodeArgs, timeout: Duration) -> Result<()> {
    let incoming = tokio::time::timeout(timeout, ep.accept())
        .await
        .map_err(|_| anyerr!("rust accept timeout"))?
        .ok_or_else(|| anyerr!("endpoint closed before accept"))?;
    let conn = tokio::time::timeout(timeout, incoming)
        .await
        .map_err(|_| anyerr!("rust incoming handshake timeout"))?
        .anyerr()?;

    if let Some(exp) = args.peer_id {
        if conn.remote_id() != exp {
            return Err(anyerr!(
                "unexpected remote peer id: got {}, expected {}",
                conn.remote_id(),
                exp
            ));
        }
    }
    if conn.alpn() != args.alpn {
        return Err(anyerr!("unexpected alpn"));
    }

    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.accept_bi())
        .await
        .map_err(|_| anyerr!("rust accept_bi timeout"))?
        .anyerr()?;
    let rx_data = tokio::time::timeout(timeout, recv.read_to_end(4096))
        .await
        .map_err(|_| anyerr!("rust stream read timeout"))?
        .anyerr()?;
    if rx_data != args.msg.as_bytes() {
        return Err(anyerr!(
            "stream msg mismatch: expected {:?}, got {:?}",
            args.msg,
            String::from_utf8_lossy(&rx_data),
        ));
    }

    let mut reply = args.reply_prefix.as_bytes().to_vec();
    reply.extend_from_slice(&rx_data);
    tokio::time::timeout(timeout, send.write_all(&reply))
        .await
        .map_err(|_| anyerr!("rust stream write timeout"))?
        .anyerr()?;
    send.finish().anyerr()?;

    if args.require_qad {
        wait_for_qad_stats(&conn, Duration::from_secs(3)).await?;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    Ok(())
}

async fn run_dial_side(
    ep: &Endpoint,
    args: &NodeArgs,
    pkarr: Option<&PkarrHttpServer>,
    timeout: Duration,
) -> Result<()> {
    let peer_id = args
        .peer_id
        .ok_or_else(|| anyerr!("--peer-id-hex required for dial"))?;

    if args.pkarr_resolve_mode {
        // Wait for harness confirmation after goose_peer publishes its record.
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        let line = tokio::time::timeout(timeout, lines.next_line())
            .await
            .map_err(|_| anyerr!("stdin GO timeout"))?
            .anyerr()?
            .ok_or_else(|| anyerr!("stdin closed before GO"))?;
        if line.trim() != "GO" {
            return Err(anyerr!("expected GO on stdin"));
        }
        if let Some(p) = pkarr {
            tokio::time::timeout(timeout, p.wait_for_key(&peer_id))
                .await
                .map_err(|_| anyerr!("pkarr wait_for_key timeout"))??;
        }
    }

    let conn = if args.pkarr_resolve_mode {
        tokio::time::timeout(timeout, ep.connect(peer_id, &args.alpn))
            .await
            .map_err(|_| anyerr!("rust connect(pkarr) timeout"))??
    } else {
        let ip = args
            .peer_ip
            .ok_or_else(|| anyerr!("--peer-ip required for direct dial"))?;
        let addr = EndpointAddr::new(peer_id).with_ip_addr(SocketAddr::new(ip, args.peer_port));
        tokio::time::timeout(timeout, ep.connect(addr, &args.alpn))
            .await
            .map_err(|_| anyerr!("rust connect(direct) timeout"))??
    };

    if conn.remote_id() != peer_id {
        return Err(anyerr!("remote_id mismatch"));
    }
    if conn.alpn() != args.alpn {
        return Err(anyerr!("alpn mismatch"));
    }

    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| anyerr!("rust open_bi timeout"))?
        .anyerr()?;
    tokio::time::timeout(timeout, send.write_all(args.msg.as_bytes()))
        .await
        .map_err(|_| anyerr!("rust write_all timeout"))?
        .anyerr()?;
    send.finish().anyerr()?;

    let reply = tokio::time::timeout(timeout, recv.read_to_end(4096))
        .await
        .map_err(|_| anyerr!("rust read_to_end timeout"))?
        .anyerr()?;
    if reply != args.expect_reply.as_bytes() {
        return Err(anyerr!(
            "reply mismatch: expected {:?}, got {:?}",
            args.expect_reply,
            String::from_utf8_lossy(&reply),
        ));
    }

    if args.require_qad {
        wait_for_qad_stats(&conn, Duration::from_secs(3)).await?;
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

async fn wait_for_qad_stats(conn: &iroh::endpoint::Connection, max_wait: Duration) -> Result<()> {
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let st = conn.stats();
        if st.frame_rx.observed_addr > 0 && st.frame_tx.observed_addr > 0 {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(anyerr!(
                "QAD OBSERVED_ADDRESS missing: tx={}, rx={}",
                st.frame_tx.observed_addr,
                st.frame_rx.observed_addr,
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
