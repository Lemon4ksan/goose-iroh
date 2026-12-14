// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use bao_tree::{ChunkNum, ChunkRanges};
use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use iroh_base::{EndpointId, SecretKey};
use iroh_blobs::{
    ALPN as IROH_BLOBS_ALPN, Hash,
    get::fsm::{self, ConnectedNext, EndBlobNext},
    protocol::{ChunkRangesSeq, GetManyRequest, GetRequest},
    provider::{events::EventSender, handle_connection},
    store::mem::MemStore,
};
use n0_error::{Result, StdResultExt, anyerr};
use n0_future::StreamExt;

pub struct BlobsServerArgs {
    pub seed_bytes: [u8; 32],
    pub peer_id: Option<EndpointId>,
    pub blob_len: usize,
    pub blob_seed: u8,
    pub blob_mode: String,
    pub tamper_bao: bool,
    pub timeout_ms: u64,
}

pub struct BlobsClientArgs {
    pub seed_bytes: [u8; 32],
    pub peer_id: EndpointId,
    pub peer_port: u16,
    pub expected_hash: [u8; 32],
    pub expected_hash2: Option<[u8; 32]>,
    pub expect_len: usize,
    pub expect_seed: u8,
    pub blob_mode: String,
    pub timeout_ms: u64,
}

pub fn make_deterministic_blob(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (((i * 131) + (seed as usize) * 17) & 0xFF) as u8)
        .collect()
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

async fn read_full_bao_wire(store: &MemStore, hash: Hash) -> Result<Vec<u8>> {
    let mut stream = store.blobs().export_bao(hash, ChunkRanges::all()).into_byte_stream();
    let mut wire = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.anyerr()?;
        wire.extend_from_slice(&bytes);
    }
    Ok(wire)
}

async fn drain_single_blob_fsm(
    conn: iroh::endpoint::Connection,
    req: GetRequest,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let initial = fsm::start(conn, req, Default::default());
    let connected = tokio::time::timeout(timeout, initial.next())
        .await
        .map_err(|_| anyerr!("blobs fsm open timeout"))?
        .anyerr()?;
    let next = tokio::time::timeout(timeout, connected.next())
        .await
        .map_err(|_| anyerr!("blobs fsm write timeout"))?
        .anyerr()?;
    let ConnectedNext::StartRoot(start) = next else {
        return Err(anyerr!("unexpected blobs fsm state: expected StartRoot"));
    };
    let (content, _size) = tokio::time::timeout(timeout, start.next().next())
        .await
        .map_err(|_| anyerr!("blobs header read timeout"))?
        .anyerr()?;
    let (end, data) = tokio::time::timeout(timeout, content.concatenate_into_vec())
        .await
        .map_err(|_| anyerr!("blobs content read timeout"))?
        .anyerr()?;
    let EndBlobNext::Closing(closing) = end.next() else {
        return Err(anyerr!("unexpected trailing child blobs"));
    };
    let _stats = tokio::time::timeout(timeout, closing.next())
        .await
        .map_err(|_| anyerr!("blobs closing timeout"))?
        .anyerr()?;
    Ok(data)
}

async fn drain_get_many_fsm(
    conn: iroh::endpoint::Connection,
    hashes: [Hash; 2],
    timeout: Duration,
) -> Result<Vec<Vec<u8>>> {
    let ranges = ChunkRangesSeq::from_ranges([ChunkRanges::all(), ChunkRanges::all()]);
    let req = GetManyRequest::new(hashes.to_vec(), ranges);
    let first = tokio::time::timeout(timeout, fsm::start_get_many(conn, req, Default::default()))
        .await
        .map_err(|_| anyerr!("blobs get-many open timeout"))?
        .anyerr()?;
    let mut cur = match first {
        Ok(child) => child,
        Err(_) => return Err(anyerr!("blobs get-many returned immediate closing")),
    };
    let mut blobs = Vec::with_capacity(2);
    loop {
        let idx = cur.offset() as usize;
        let hash = *hashes
            .get(idx)
            .ok_or_else(|| anyerr!("unexpected child offset {idx} in get-many"))?;
        let (content, _size) = tokio::time::timeout(timeout, cur.next(hash).next())
            .await
            .map_err(|_| anyerr!("blobs child header timeout"))?
            .anyerr()?;
        let (end, data) = tokio::time::timeout(timeout, content.concatenate_into_vec())
            .await
            .map_err(|_| anyerr!("blobs child content timeout"))?
            .anyerr()?;
        blobs.push(data);
        match end.next() {
            EndBlobNext::MoreChildren(next_child) => cur = next_child,
            EndBlobNext::Closing(closing) => {
                let _stats = tokio::time::timeout(timeout, closing.next())
                    .await
                    .map_err(|_| anyerr!("blobs get-many closing timeout"))?
                    .anyerr()?;
                break;
            }
        }
    }
    Ok(blobs)
}

pub async fn run_blobs_server_mode(args: BlobsServerArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let store = MemStore::new();
    let data1 = make_deterministic_blob(args.blob_len, args.blob_seed);
    let tag1 = store.blobs().add_slice(&data1).temp_tag().await.anyerr()?;
    let hash1 = tag1.hash();

    let tag2 = if args.blob_mode == "get-many" {
        let data2 = make_deterministic_blob(2500, args.blob_seed.wrapping_add(1));
        Some(store.blobs().add_slice(&data2).temp_tag().await.anyerr()?)
    } else {
        None
    };

    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let my_id = sk.public();
    let ep = tokio::time::timeout(
        timeout,
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .alpns(vec![IROH_BLOBS_ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind(),
    )
    .await
    .map_err(|_| anyerr!("blobs server bind timeout"))??;

    let udp_port = local_udp_port(&ep);
    if let Some(t2) = &tag2 {
        println!(
            "READY id={} udp_port={} hash={} hash2={}",
            data_encoding::HEXLOWER.encode(my_id.as_bytes()),
            udp_port,
            data_encoding::HEXLOWER.encode(hash1.as_bytes()),
            data_encoding::HEXLOWER.encode(t2.hash().as_bytes()),
        );
    } else {
        println!(
            "READY id={} udp_port={} hash={}",
            data_encoding::HEXLOWER.encode(my_id.as_bytes()),
            udp_port,
            data_encoding::HEXLOWER.encode(hash1.as_bytes()),
        );
    }

    let incoming = tokio::time::timeout(timeout, ep.accept())
        .await
        .map_err(|_| anyerr!("blobs accept timeout"))?
        .ok_or_else(|| anyerr!("endpoint closed"))?;
    let conn = tokio::time::timeout(timeout, incoming)
        .await
        .map_err(|_| anyerr!("blobs handshake timeout"))?
        .anyerr()?;
    if let Some(exp) = args.peer_id {
        if conn.remote_id() != exp {
            return Err(anyerr!("unexpected blobs peer id"));
        }
    }

    if args.tamper_bao {
        let (mut send, mut recv) = tokio::time::timeout(timeout, conn.accept_bi())
            .await
            .map_err(|_| anyerr!("blobs accept_bi timeout"))?
            .anyerr()?;
        let _req = tokio::time::timeout(timeout, recv.read_to_end(1024))
            .await
            .map_err(|_| anyerr!("blobs req read timeout"))?
            .anyerr()?;
        let mut wire = read_full_bao_wire(&store, hash1).await?;
        if wire.len() > 16 {
            let idx = wire.len() - 1;
            wire[idx] ^= 0x80;
        }
        tokio::time::timeout(timeout, send.write_all(&wire))
            .await
            .map_err(|_| anyerr!("blobs write timeout"))?
            .anyerr()?;
        send.finish().anyerr()?;
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    } else {
        let _ = tokio::time::timeout(
            timeout,
            handle_connection(conn, store.clone().into(), EventSender::DEFAULT),
        )
        .await
        .map_err(|_| anyerr!("blobs handle_connection timeout"))?;
    }

    drop(tag2);
    drop(tag1);
    let _ = tokio::time::timeout(Duration::from_secs(2), ep.close()).await;
    println!("RUST_BLOBS_SERVER_OK");
    Ok(())
}

pub async fn run_blobs_client_mode(args: BlobsClientArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let sk = SecretKey::from_bytes(&args.seed_bytes);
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
    .map_err(|_| anyerr!("blobs client bind timeout"))??;

    let addr = EndpointAddr::new(args.peer_id)
        .with_ip_addr(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), args.peer_port));
    let conn = tokio::time::timeout(timeout, ep.connect(addr, IROH_BLOBS_ALPN))
        .await
        .map_err(|_| anyerr!("blobs client connect timeout"))??;

    let hash1 = Hash::from_bytes(args.expected_hash);
    match args.blob_mode.as_str() {
        "single" => {
            let verified = drain_single_blob_fsm(conn.clone(), GetRequest::blob(hash1), timeout).await?;
            let expected = make_deterministic_blob(args.expect_len, args.expect_seed);
            if verified != expected {
                return Err(anyerr!(
                    "blobs payload mismatch: got {} bytes, expected {}",
                    verified.len(),
                    expected.len(),
                ));
            }
        }
        "range" => {
            let ranges = ChunkRanges::from(ChunkNum(16)..ChunkNum(32));
            let verified = drain_single_blob_fsm(
                conn.clone(),
                GetRequest::blob_ranges(hash1, ranges),
                timeout,
            )
            .await?;
            let expected_full = make_deterministic_blob(args.expect_len, args.expect_seed);
            let expected = &expected_full[16384..32768];
            if verified != expected {
                return Err(anyerr!(
                    "blobs range payload mismatch: got {} bytes, expected {}",
                    verified.len(),
                    expected.len(),
                ));
            }
        }
        "get-many" => {
            let hash2 = Hash::from_bytes(
                args.expected_hash2
                    .ok_or_else(|| anyerr!("--blob-hash2-hex required for get-many"))?,
            );
            let blobs = drain_get_many_fsm(conn.clone(), [hash1, hash2], timeout).await?;
            let exp1 = make_deterministic_blob(args.expect_len, args.expect_seed);
            let exp2 = make_deterministic_blob(2500, args.expect_seed.wrapping_add(1));
            if blobs.len() != 2 || blobs[0] != exp1 || blobs[1] != exp2 {
                return Err(anyerr!("blobs get-many payload mismatch"));
            }
        }
        other => return Err(anyerr!("unsupported --blob-mode: {other}")),
    }

    conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(2), ep.close()).await;
    println!("RUST_BLOBS_CLIENT_OK");
    Ok(())
}
