// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use iroh_base::{EndpointId, SecretKey};
use irpc::{
    Client, WithChannels,
    channel::{mpsc, oneshot},
    rpc::Handler,
    rpc_requests,
};
use n0_error::{Result, StdResultExt, anyerr};
use serde::{Deserialize, Serialize};

pub const IROH_IRPC_INTEROP_ALPN: &[u8] = b"iroh-irpc-interop/1";

#[derive(Debug, Serialize, Deserialize)]
pub struct EchoReq(pub String);

#[derive(Debug, Serialize, Deserialize)]
pub struct CountReq(pub u32);

#[derive(Debug, Serialize, Deserialize)]
pub struct SumReq;

#[derive(Debug, Serialize, Deserialize)]
pub struct UnknownBadReq(pub String);

#[rpc_requests(message = InteropMsg)]
#[derive(Debug, Serialize, Deserialize)]
pub enum InteropProto {
    #[rpc(tx = oneshot::Sender<String>)]
    Echo(EchoReq),
    #[rpc(tx = mpsc::Sender<String>)]
    Count(CountReq),
    #[rpc(tx = oneshot::Sender<u64>, rx = mpsc::Receiver<u64>)]
    Sum(SumReq),
}

#[rpc_requests(message = ClientInteropMsg)]
#[derive(Debug, Serialize, Deserialize)]
pub enum ClientInteropProto {
    #[rpc(tx = oneshot::Sender<String>)]
    Echo(EchoReq),
    #[rpc(tx = mpsc::Sender<String>)]
    Count(CountReq),
    #[rpc(tx = oneshot::Sender<u64>, rx = mpsc::Receiver<u64>)]
    Sum(SumReq),
    #[rpc(tx = oneshot::Sender<String>)]
    UnknownBad(UnknownBadReq),
}

pub struct IrpcServerArgs {
    pub seed_bytes: [u8; 32],
    pub alpn: Vec<u8>,
    pub skip_bad: bool,
    pub timeout_ms: u64,
}

pub struct IrpcClientArgs {
    pub seed_bytes: [u8; 32],
    pub peer_id: EndpointId,
    pub peer_port: u16,
    pub alpn: Vec<u8>,
    pub skip_bad: bool,
    pub timeout_ms: u64,
}

fn local_udp_port(ep: &Endpoint) -> u16 {
    ep.bound_sockets()
        .into_iter()
        .find_map(|sa| match sa {
            SocketAddr::V4(v4) => Some(v4.port()),
            _ => None,
        })
        .unwrap_or(0)
}

async fn handle_interop_msg(msg: InteropMsg) -> std::result::Result<(), irpc::rpc::HandlerError> {
    match msg {
        InteropMsg::Echo(WithChannels { inner, tx, .. }) => {
            tx.send(format!("echo:{}", inner.0)).await.ok();
        }
        InteropMsg::Count(WithChannels { inner, tx, .. }) => {
            for i in 0..inner.0 {
                if tx.send(format!("item:{i}")).await.is_err() {
                    break;
                }
            }
        }
        InteropMsg::Sum(WithChannels { mut rx, tx, .. }) => {
            let mut sum: u64 = 0;
            while let Ok(Some(v)) = rx.recv().await {
                sum = sum.saturating_add(v);
            }
            tx.send(sum).await.ok();
        }
    }
    Ok(())
}

pub async fn run_irpc_server_mode(args: IrpcServerArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let my_id = sk.public();
    let alpn = if args.alpn.is_empty() {
        IROH_IRPC_INTEROP_ALPN.to_vec()
    } else {
        args.alpn
    };

    let ep = tokio::time::timeout(
        timeout,
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .alpns(vec![alpn])
            .relay_mode(RelayMode::Disabled)
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind(),
    )
    .await
    .map_err(|_| anyerr!("irpc server bind timeout"))??;

    let udp_port = local_udp_port(&ep);
    println!(
        "READY id={} udp_port={}",
        data_encoding::HEXLOWER.encode(my_id.as_bytes()),
        udp_port,
    );

    let incoming = tokio::time::timeout(timeout, ep.accept())
        .await
        .map_err(|_| anyerr!("irpc accept timeout"))?
        .ok_or_else(|| anyerr!("endpoint closed"))?;
    let conn = tokio::time::timeout(timeout, incoming)
        .await
        .map_err(|_| anyerr!("irpc handshake timeout"))?
        .anyerr()?;

    let handler: Handler<InteropProto> =
        Handler::sequential(handle_interop_msg).skip_bad_requests(args.skip_bad);
    tokio::time::timeout(timeout, handler.handle_connection(&conn))
        .await
        .map_err(|_| anyerr!("irpc handler timeout"))?
        .anyerr()?;

    ep.close().await;
    println!("RUST_IRPC_SERVER_OK");
    Ok(())
}

pub async fn run_irpc_client_mode(args: IrpcClientArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let alpn = if args.alpn.is_empty() {
        IROH_IRPC_INTEROP_ALPN.to_vec()
    } else {
        args.alpn
    };

    let ep = tokio::time::timeout(
        timeout,
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .relay_mode(RelayMode::Disabled)
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind(),
    )
    .await
    .map_err(|_| anyerr!("irpc client bind timeout"))??;

    let addr = EndpointAddr::new(args.peer_id).with_ip_addr((Ipv4Addr::LOCALHOST, args.peer_port).into());
    let conn = tokio::time::timeout(timeout, ep.connect(addr, &alpn))
        .await
        .map_err(|_| anyerr!("irpc client connect timeout"))?
        .anyerr()?;

    let client = Client::<ClientInteropProto>::boxed(conn.clone());

    if args.skip_bad {
        let err = tokio::time::timeout(timeout, client.rpc(UnknownBadReq("nope".into())))
            .await
            .map_err(|_| anyerr!("irpc skip-bad timeout"))?;
        if err.is_ok() {
            return Err(anyerr!("expected UnknownBad to fail on server"));
        }
        let reply = tokio::time::timeout(timeout, client.rpc(EchoReq("after-bad".into())))
            .await
            .map_err(|_| anyerr!("irpc echo after-bad timeout"))?
            .anyerr()?;
        if reply != "echo:after-bad" {
            return Err(anyerr!("unexpected after-bad echo reply: {reply}"));
        }
    } else {
        let reply = tokio::time::timeout(timeout, client.rpc(EchoReq("hello-goose".into())))
            .await
            .map_err(|_| anyerr!("irpc echo timeout"))?
            .anyerr()?;
        if reply != "echo:hello-goose" {
            return Err(anyerr!("unexpected echo reply: {reply}"));
        }

        let mut rx = tokio::time::timeout(timeout, client.server_streaming(CountReq(3), 8))
            .await
            .map_err(|_| anyerr!("irpc server_streaming timeout"))?
            .anyerr()?;
        let mut items = Vec::new();
        while let Some(item) = tokio::time::timeout(timeout, rx.recv())
            .await
            .map_err(|_| anyerr!("irpc count recv timeout"))?
            .anyerr()?
        {
            items.push(item);
        }
        let expected = vec!["item:0".to_string(), "item:1".to_string(), "item:2".to_string()];
        if items != expected {
            return Err(anyerr!("count items mismatch: got {items:?}, expected {expected:?}"));
        }

        let (tx, sum_rx) = tokio::time::timeout(timeout, client.client_streaming(SumReq, 8))
            .await
            .map_err(|_| anyerr!("irpc client_streaming timeout"))?
            .anyerr()?;
        tx.send(10u64).await.anyerr()?;
        tx.send(20u64).await.anyerr()?;
        tx.send(12u64).await.anyerr()?;
        drop(tx);
        let sum = tokio::time::timeout(timeout, sum_rx)
            .await
            .map_err(|_| anyerr!("irpc sum reply timeout"))?
            .anyerr()?;
        if sum != 42 {
            return Err(anyerr!("sum mismatch: got {sum}, expected 42"));
        }
    }

    conn.close(0u32.into(), b"done");
    ep.close().await;
    println!("RUST_IRPC_CLIENT_OK");
    Ok(())
}
