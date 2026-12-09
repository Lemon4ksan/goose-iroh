// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use blake3::{
    CHUNK_LEN, Hasher,
    hazmat::{HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root},
};
use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use iroh_base::{EndpointId, SecretKey};
use n0_error::{Result, StdResultExt, anyerr};

pub const IROH_BLOBS_ALPN: &[u8] = b"/iroh-bytes/4";
const BLOB_REQ_TAG_GET: u8 = 0;
const BLOB_FORMAT_RAW: u8 = 0;
const BLOB_RESP_OK: u8 = 0;
const BLOB_RESP_NOT_FOUND: u8 = 1;

pub struct BlobsServerArgs {
    pub seed_bytes: [u8; 32],
    pub peer_id: Option<EndpointId>,
    pub blob_len: usize,
    pub blob_seed: u8,
    pub tamper_bao: bool,
    pub timeout_ms: u64,
}

pub struct BlobsClientArgs {
    pub seed_bytes: [u8; 32],
    pub peer_id: EndpointId,
    pub peer_port: u16,
    pub expected_hash: [u8; 32],
    pub expect_len: usize,
    pub expect_seed: u8,
    pub timeout_ms: u64,
}

pub fn make_deterministic_blob(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (((i * 131) + (seed as usize) * 17) & 0xFF) as u8)
        .collect()
}

fn bao_num_chunks(byte_len: u64) -> u64 {
    if byte_len == 0 {
        1
    } else {
        ((byte_len - 1) / (CHUNK_LEN as u64)) + 1
    }
}

fn bao_largest_pow2_lt(n: u64) -> u64 {
    1u64 << (63 - (n - 1).leading_zeros())
}

fn bao_encode_subtree(
    data: &[u8],
    start_chunk: u64,
    num_chunks: u64,
    is_root: bool,
    out: &mut Vec<u8>,
) -> [u8; 32] {
    if num_chunks == 1 {
        let s = (start_chunk as usize) * CHUNK_LEN;
        let e = (s + CHUNK_LEN).min(data.len());
        let chunk = &data[s..e];
        out.extend_from_slice(chunk);
        let mut h = Hasher::new();
        if start_chunk > 0 {
            h.set_input_offset(start_chunk * (CHUNK_LEN as u64));
        }
        h.update(chunk);
        return if is_root {
            *h.finalize().as_bytes()
        } else {
            h.finalize_non_root()
        };
    }
    let left_n = bao_largest_pow2_lt(num_chunks);
    let mut left_wire = Vec::new();
    let mut right_wire = Vec::new();
    let l_cv = bao_encode_subtree(data, start_chunk, left_n, false, &mut left_wire);
    let r_cv = bao_encode_subtree(
        data,
        start_chunk + left_n,
        num_chunks - left_n,
        false,
        &mut right_wire,
    );
    out.extend_from_slice(&l_cv);
    out.extend_from_slice(&r_cv);
    out.extend_from_slice(&left_wire);
    out.extend_from_slice(&right_wire);
    if is_root {
        *merge_subtrees_root(&l_cv, &r_cv, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&l_cv, &r_cv, Mode::Hash)
    }
}

fn bao_encode_preorder(data: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    let root = bao_encode_subtree(data, 0, bao_num_chunks(data.len() as u64), true, &mut out);
    (out, root)
}

fn bao_verify_subtree(
    wire: &[u8],
    off: &mut usize,
    start_chunk: u64,
    num_chunks: u64,
    total_len: u64,
    expected: &[u8; 32],
    is_root: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    if num_chunks == 1 {
        let start_byte = start_chunk * (CHUNK_LEN as u64);
        let chunk_len = (total_len - start_byte).min(CHUNK_LEN as u64) as usize;
        let end = *off + chunk_len;
        if end > wire.len() {
            return Err(anyerr!("bao stream truncated in leaf chunk"));
        }
        let chunk = &wire[*off..end];
        *off = end;
        let mut h = Hasher::new();
        if start_chunk > 0 {
            h.set_input_offset(start_byte);
        }
        h.update(chunk);
        let got = if is_root {
            *h.finalize().as_bytes()
        } else {
            h.finalize_non_root()
        };
        if &got != expected {
            return Err(anyerr!("bao leaf chunk hash mismatch at chunk {start_chunk}"));
        }
        out.extend_from_slice(chunk);
        return Ok(());
    }
    if *off + 64 > wire.len() {
        return Err(anyerr!("bao stream truncated in parent node"));
    }
    let l_cv: [u8; 32] = wire[*off..*off + 32].try_into().expect("32 bytes");
    let r_cv: [u8; 32] = wire[*off + 32..*off + 64].try_into().expect("32 bytes");
    *off += 64;
    let got = if is_root {
        *merge_subtrees_root(&l_cv, &r_cv, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&l_cv, &r_cv, Mode::Hash)
    };
    if &got != expected {
        return Err(anyerr!("bao parent CV mismatch at chunk {start_chunk}"));
    }
    let left_n = bao_largest_pow2_lt(num_chunks);
    bao_verify_subtree(wire, off, start_chunk, left_n, total_len, &l_cv, false, out)?;
    bao_verify_subtree(
        wire,
        off,
        start_chunk + left_n,
        num_chunks - left_n,
        total_len,
        &r_cv,
        false,
        out,
    )
}

fn bao_decode_verified(wire: &[u8], expected_root: &[u8; 32]) -> Result<Vec<u8>> {
    if wire.len() < 8 {
        return Err(anyerr!("bao header missing"));
    }
    let total_len = u64::from_le_bytes(wire[..8].try_into().expect("8 bytes"));
    let mut off = 8usize;
    let mut out = Vec::with_capacity(total_len as usize);
    bao_verify_subtree(
        wire,
        &mut off,
        0,
        bao_num_chunks(total_len),
        total_len,
        expected_root,
        true,
        &mut out,
    )?;
    if off != wire.len() {
        return Err(anyerr!("unexpected trailing bao bytes"));
    }
    Ok(out)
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

pub async fn run_blobs_server_mode(args: BlobsServerArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let data = make_deterministic_blob(args.blob_len, args.blob_seed);
    let (mut bao_wire, root_hash) = bao_encode_preorder(&data);
    if root_hash != *blake3::hash(&data).as_bytes() {
        return Err(anyerr!("internal bao root hash mismatch"));
    }
    if args.tamper_bao && bao_wire.len() > 16 {
        bao_wire[12] ^= 0x80;
    }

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
    println!(
        "READY id={} udp_port={} hash={}",
        data_encoding::HEXLOWER.encode(my_id.as_bytes()),
        udp_port,
        data_encoding::HEXLOWER.encode(&root_hash),
    );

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
    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.accept_bi())
        .await
        .map_err(|_| anyerr!("blobs accept_bi timeout"))?
        .anyerr()?;
    let req = tokio::time::timeout(timeout, recv.read_to_end(128))
        .await
        .map_err(|_| anyerr!("blobs req read timeout"))?
        .anyerr()?;
    if req.len() == 34 && req[0] == BLOB_REQ_TAG_GET && req[1] == BLOB_FORMAT_RAW && req[2..34] == root_hash {
        let mut resp = Vec::with_capacity(1 + bao_wire.len());
        resp.push(BLOB_RESP_OK);
        resp.extend_from_slice(&bao_wire);
        tokio::time::timeout(timeout, send.write_all(&resp))
            .await
            .map_err(|_| anyerr!("blobs write timeout"))?
            .anyerr()?;
    } else {
        let _ = send.write_all(&[BLOB_RESP_NOT_FOUND]).await;
    }
    send.finish().anyerr()?;
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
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
    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| anyerr!("blobs open_bi timeout"))?
        .anyerr()?;
    let mut req = Vec::with_capacity(34);
    req.push(BLOB_REQ_TAG_GET);
    req.push(BLOB_FORMAT_RAW);
    req.extend_from_slice(&args.expected_hash);
    tokio::time::timeout(timeout, send.write_all(&req))
        .await
        .map_err(|_| anyerr!("blobs req write timeout"))?
        .anyerr()?;
    send.finish().anyerr()?;

    let resp = tokio::time::timeout(timeout, recv.read_to_end(16 * 1024 * 1024))
        .await
        .map_err(|_| anyerr!("blobs resp read timeout"))?
        .anyerr()?;
    if resp.is_empty() || resp[0] != BLOB_RESP_OK {
        return Err(anyerr!("blobs server returned error status"));
    }
    let verified = bao_decode_verified(&resp[1..], &args.expected_hash)?;
    let expected = make_deterministic_blob(args.expect_len, args.expect_seed);
    if verified != expected {
        return Err(anyerr!(
            "blobs payload mismatch: got {} bytes, expected {}",
            verified.len(),
            expected.len(),
        ));
    }
    conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(2), ep.close()).await;
    println!("RUST_BLOBS_CLIENT_OK");
    Ok(())
}
