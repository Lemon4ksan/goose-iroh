// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use bytes::Bytes;
use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    address_lookup::memory::MemoryLookup,
    endpoint::presets,
};
use iroh_base::{EndpointId, SecretKey};
use iroh_gossip::{DeliveryScope, Event, Gossip, GossipReceiver, TopicId};
use n0_error::{Result, StdResultExt, anyerr};
use n0_future::StreamExt;

pub struct GossipBootstrapArgs {
    pub seed_bytes: [u8; 32],
    pub topic: [u8; 32],
    pub expect_msg: String,
    pub reply_msg: String,
    pub timeout_ms: u64,
}

pub struct GossipJoinArgs {
    pub seed_bytes: [u8; 32],
    pub topic: [u8; 32],
    pub peer_id: EndpointId,
    pub peer_port: u16,
    pub msg: String,
    pub expect_reply: String,
    pub timeout_ms: u64,
}

pub struct GossipMeshArgs {
    pub seed_bytes: [u8; 32],
    pub topic: [u8; 32],
    pub peer_id: EndpointId,
    pub peer_port: u16,
    pub msg: String,
    pub expect_hub_msg: String,
    pub expect_peer_msg: String,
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

async fn spawn_gossip_node(
    seed_bytes: [u8; 32],
    timeout: Duration,
) -> Result<(Endpoint, MemoryLookup, Gossip, tokio::task::JoinHandle<()>)> {
    let sk = SecretKey::from_bytes(&seed_bytes);
    let ep = tokio::time::timeout(
        timeout,
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .secret_key(sk)
            .alpns(vec![iroh_gossip::ALPN.to_vec()])
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind(),
    )
    .await
    .map_err(|_| anyerr!("gossip endpoint bind timeout"))??;

    let lookup = MemoryLookup::new();
    ep.address_lookup()
        .std_context("endpoint closed")?
        .add(lookup.clone());
    lookup.set_endpoint_info(ep.addr());

    let gossip = Gossip::builder().spawn(ep.clone());
    let ep_acc = ep.clone();
    let gossip_acc = gossip.clone();
    let accept_task = tokio::spawn(async move {
        while let Some(incoming) = ep_acc.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            if conn.alpn() == iroh_gossip::ALPN && gossip_acc.handle_connection(conn).await.is_err()
            {
                break;
            }
        }
    });
    Ok((ep, lookup, gossip, accept_task))
}

async fn recv_matching(
    rx: &mut GossipReceiver,
    timeout: Duration,
    want_swarm: &str,
    want_neighbors: &str,
) -> Result<()> {
    let mut got_swarm = want_swarm.is_empty();
    let mut got_neighbors = want_neighbors.is_empty();
    tokio::time::timeout(timeout, async {
        while !got_swarm || !got_neighbors {
            let ev = rx
                .next()
                .await
                .ok_or_else(|| anyerr!("gossip event stream closed"))??;
            if let Event::Received(m) = ev {
                let txt = String::from_utf8_lossy(&m.content);
                match m.scope {
                    DeliveryScope::Swarm(_) if txt == want_swarm => got_swarm = true,
                    DeliveryScope::Neighbors if txt == want_neighbors => got_neighbors = true,
                    _ => {}
                }
            }
        }
        Ok::<_, n0_error::AnyError>(())
    })
    .await
    .map_err(|_| {
        anyerr!(
            "gossip recv timeout (swarm={got_swarm}:{want_swarm}, nb={got_neighbors}:{want_neighbors})"
        )
    })??;
    Ok(())
}

async fn wait_first_neighbor(rx: &mut GossipReceiver, timeout: Duration) -> Result<()> {
    tokio::time::timeout(timeout, async {
        while !rx.is_joined() {
            let ev = rx
                .next()
                .await
                .ok_or_else(|| anyerr!("gossip stream closed waiting for neighbor"))??;
            if matches!(ev, Event::NeighborUp(_)) {
                break;
            }
        }
        Ok::<_, n0_error::AnyError>(())
    })
    .await
    .map_err(|_| anyerr!("gossip neighbor join timeout"))??;
    Ok(())
}

pub async fn run_gossip_bootstrap_mode(args: GossipBootstrapArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let (ep, _lookup, gossip, accept_task) = spawn_gossip_node(args.seed_bytes, timeout).await?;
    let my_hex = data_encoding::HEXLOWER.encode(ep.id().as_bytes());
    let topic_id = TopicId::from_bytes(args.topic);
    let (sender, mut rx) = gossip.subscribe(topic_id, vec![]).await?.split();

    println!("READY id={my_hex} udp_port={}", local_udp_port(&ep));
    let _ = std::io::stdout().flush();

    wait_first_neighbor(&mut rx, timeout).await?;
    recv_matching(&mut rx, timeout, &args.expect_msg, "nb:from-goose").await?;

    sender
        .broadcast(Bytes::from(args.reply_msg.into_bytes()))
        .await?;
    sender
        .broadcast_neighbors(Bytes::from_static(b"nb:from-rust"))
        .await?;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let _ = gossip.shutdown().await;
    accept_task.abort();
    ep.close().await;
    println!("RUST_GOSSIP_BOOTSTRAP_OK");
    Ok(())
}

pub async fn run_gossip_join_mode(args: GossipJoinArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let (ep, lookup, gossip, accept_task) = spawn_gossip_node(args.seed_bytes, timeout).await?;
    let peer_addr =
        EndpointAddr::new(args.peer_id).with_ip_addr((Ipv4Addr::LOCALHOST, args.peer_port).into());
    lookup.add_endpoint_info(peer_addr);

    let topic_id = TopicId::from_bytes(args.topic);
    let (sender, mut rx) = gossip
        .subscribe_and_join(topic_id, vec![args.peer_id])
        .await?
        .split();

    sender.broadcast(Bytes::from(args.msg.into_bytes())).await?;
    sender
        .broadcast_neighbors(Bytes::from_static(b"nb:from-rust"))
        .await?;

    recv_matching(&mut rx, timeout, &args.expect_reply, "nb:from-goose").await?;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let _ = gossip.shutdown().await;
    accept_task.abort();
    ep.close().await;
    println!("RUST_GOSSIP_JOIN_OK");
    Ok(())
}

pub async fn run_gossip_mesh_peer_mode(args: GossipMeshArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let (ep, lookup, gossip, accept_task) = spawn_gossip_node(args.seed_bytes, timeout).await?;
    let hub_addr =
        EndpointAddr::new(args.peer_id).with_ip_addr((Ipv4Addr::LOCALHOST, args.peer_port).into());
    lookup.add_endpoint_info(hub_addr);

    let topic_id = TopicId::from_bytes(args.topic);
    let (sender, mut rx) = gossip
        .subscribe_and_join(topic_id, vec![args.peer_id])
        .await?
        .split();

    // Wait for Goose hub's readiness broadcast so all mesh nodes are active before broadcasting.
    recv_matching(&mut rx, timeout, &args.expect_hub_msg, "").await?;
    sender.broadcast(Bytes::from(args.msg.into_bytes())).await?;
    recv_matching(&mut rx, timeout, &args.expect_peer_msg, "").await?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let _ = gossip.shutdown().await;
    accept_task.abort();
    ep.close().await;
    println!("RUST_GOSSIP_MESH_OK");
    Ok(())
}
