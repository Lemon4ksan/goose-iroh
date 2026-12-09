// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_dns::dns::DnsResolver;
use iroh_relay::{
    client::{ClientBuilder, ClientStream},
    http::ProtocolVersion,
    protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg},
    server::{
        AllowAll, CertConfig, RelayConfig, RelayUrls, Server, ServerConfig, TlsConfig, testing,
    },
    tls::{CaTlsConfig, default_provider},
};
use n0_error::{Result, StdResultExt, anyerr};
use n0_future::{SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::pkarr_srv::make_relay_test_url;

pub struct RelayArgs {
    pub tls: bool,
    pub min_ver: ProtocolVersion,
    pub offer_v3: bool,
    pub cert_out: Option<PathBuf>,
    pub seed_bytes: [u8; 32],
    pub expect_peer: Option<EndpointId>,
    pub expect_msg: String,
    pub reply_msg: String,
    pub reject_wait: bool,
    pub timeout_ms: u64,
}

pub struct SpawnedRelay {
    pub server: Server,
    pub relay_url: RelayUrl,
    pub port: u16,
}

pub async fn spawn_relay_server(
    tls: bool,
    min_ver: ProtocolVersion,
    offer_v3: bool,
    cert_out: Option<&PathBuf>,
) -> Result<SpawnedRelay> {
    let std_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).anyerr()?;
    let port = std_listener.local_addr().anyerr()?.port();
    let relay_url = make_relay_test_url(port, tls)?;
    let relay_urls = if offer_v3 {
        Some(RelayUrls::new([relay_url.clone()]).anyerr()?)
    } else {
        None
    };

    let mut cfg = if tls {
        let (certs, tls_srv_cfg) = testing::self_signed_tls_certs_and_config();
        if let Some(path) = cert_out {
            std::fs::write(path, certs[0].as_ref()).anyerr()?;
        }
        let mut rcfg = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        rcfg.tls = Some(TlsConfig::from_https_listener(
            std_listener,
            CertConfig::Manual {
                server_config: tls_srv_cfg,
            },
        ).anyerr()?);
        rcfg
    } else {
        RelayConfig::from_http_listener(std_listener).anyerr()?
    };

    cfg.access = Arc::new(AllowAll);
    cfg.min_protocol_version = min_ver;
    cfg.relay_urls = relay_urls;

    let mut srv_cfg = ServerConfig::default();
    srv_cfg.relay = Some(cfg);
    let server = Server::spawn(srv_cfg)
        .await
        .anyerr()?;

    Ok(SpawnedRelay {
        server,
        relay_url,
        port,
    })
}

pub async fn run_relay_server_mode(args: RelayArgs) -> Result<()> {
    let spawned = spawn_relay_server(
        args.tls,
        args.min_ver,
        args.offer_v3,
        args.cert_out.as_ref(),
    )
    .await?;

    let timeout = Duration::from_millis(args.timeout_ms);
    if args.reject_wait {
        println!("READY port={} url={}", spawned.port, spawned.relay_url);
        let _ = wait_for_stdin_stop(timeout).await;
        spawned.server.shutdown().await.anyerr()?;
        println!("RUST_RELAY_REJECT_WAIT_OK");
        return Ok(());
    }

    let expect_peer = args
        .expect_peer
        .ok_or_else(|| anyerr!("--expect-peer-hex required"))?;
    let rust_sk = SecretKey::from_bytes(&args.seed_bytes);
    let rust_id = rust_sk.public();

    let tls_cfg = CaTlsConfig::insecure_skip_verify()
        .client_config(default_provider())
        .anyerr()?;
    let client = tokio::time::timeout(
        timeout,
        ClientBuilder::new(spawned.relay_url.clone(), rust_sk, DnsResolver::new())
            .tls_client_config(tls_cfg)
            .min_protocol_version(args.min_ver)
            .connect(),
    )
    .await
    .map_err(|_| anyerr!("rust relay client connect timeout"))?
    .anyerr()?;

    let (mut rx, mut tx) = client.split();
    println!(
        "READY port={} url={} rust_id={}",
        spawned.port,
        spawned.relay_url,
        data_encoding::HEXLOWER.encode(rust_id.as_bytes()),
    );

    let got_msg = tokio::time::timeout(timeout, recv_expected_datagram(&mut rx, expect_peer))
        .await
        .map_err(|_| anyerr!("rust relay recv timeout"))??;
    if got_msg != args.expect_msg.as_bytes() {
        return Err(anyerr!(
            "relay payload mismatch: expected {:?}, got {:?}",
            args.expect_msg,
            String::from_utf8_lossy(&got_msg),
        ));
    }

    tokio::time::timeout(
        timeout,
        tx.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: expect_peer,
            datagrams: Datagrams::from(args.reply_msg.as_bytes()),
        }),
    )
    .await
    .map_err(|_| anyerr!("rust relay send timeout"))?
    .anyerr()?;

    let _ = tokio::time::timeout(
        Duration::from_millis(5000),
        wait_endpoint_gone(&mut rx, expect_peer),
    )
    .await;
    let _ = tx.close().await;
    spawned.server.shutdown().await.anyerr()?;
    println!("RUST_RELAY_OK");
    Ok(())
}

async fn recv_expected_datagram(
    rx: &mut ClientStream,
    expect_peer: EndpointId,
) -> Result<Vec<u8>> {
    while let Some(item) = rx.next().await {
        let msg = item.anyerr()?;
        if let RelayToClientMsg::Datagrams {
            remote_endpoint_id,
            datagrams,
        } = msg
        {
            if remote_endpoint_id == expect_peer {
                return Ok(datagrams.contents.to_vec());
            }
        }
    }
    Err(anyerr!("relay stream closed before datagram arrived"))
}

async fn wait_endpoint_gone(rx: &mut ClientStream, expect_peer: EndpointId) {
    while let Some(Ok(msg)) = rx.next().await {
        if matches!(msg, RelayToClientMsg::EndpointGone(id) if id == expect_peer) {
            break;
        }
    }
}

pub struct RelayClientArgs {
    pub relay_url: RelayUrl,
    pub min_ver: ProtocolVersion,
    pub auth_token: Option<String>,
    pub seed_bytes: [u8; 32],
    pub expect_peer: EndpointId,
    pub expect_msg: String,
    pub reply_msg: String,
    pub timeout_ms: u64,
}

pub async fn run_relay_client_mode(args: RelayClientArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let rust_sk = SecretKey::from_bytes(&args.seed_bytes);
    let rust_id = rust_sk.public();
    let tls_cfg = CaTlsConfig::insecure_skip_verify()
        .client_config(default_provider())
        .anyerr()?;
    let mut builder = ClientBuilder::new(args.relay_url, rust_sk, DnsResolver::new())
        .tls_client_config(tls_cfg)
        .min_protocol_version(args.min_ver);
    if let Some(tok) = args.auth_token {
        builder = builder.auth_token(tok);
    }
    let client = tokio::time::timeout(timeout, builder.connect())
        .await
        .map_err(|_| anyerr!("rust relay client connect timeout"))?
        .anyerr()?;
    let (mut rx, mut tx) = client.split();
    println!(
        "READY rust_id={}",
        data_encoding::HEXLOWER.encode(rust_id.as_bytes()),
    );
    let got_msg = tokio::time::timeout(timeout, recv_expected_datagram(&mut rx, args.expect_peer))
        .await
        .map_err(|_| anyerr!("rust relay client recv timeout"))??;
    if got_msg != args.expect_msg.as_bytes() {
        return Err(anyerr!(
            "relay payload mismatch: expected {:?}, got {:?}",
            args.expect_msg,
            String::from_utf8_lossy(&got_msg),
        ));
    }
    tokio::time::timeout(
        timeout,
        tx.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: args.expect_peer,
            datagrams: Datagrams::from(args.reply_msg.as_bytes()),
        }),
    )
    .await
    .map_err(|_| anyerr!("rust relay client send timeout"))?
    .anyerr()?;
    let _ = tokio::time::timeout(
        Duration::from_millis(2000),
        wait_endpoint_gone(&mut rx, args.expect_peer),
    )
    .await;
    let _ = tx.close().await;
    println!("RUST_RELAY_CLIENT_OK");
    Ok(())
}

pub async fn wait_for_stdin_stop(timeout: Duration) -> bool {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    matches!(
        tokio::time::timeout(timeout, lines.next_line()).await,
        Ok(Ok(Some(_))) | Ok(Ok(None))
    )
}
