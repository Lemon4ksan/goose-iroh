// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use bytes::Bytes;
use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    endpoint::{QuicTransportConfig, presets},
};
use iroh_base::{EndpointId, SecretKey};
use n0_error::{Result, StdResultExt, anyerr};

pub struct DgramMpServerArgs {
    pub seed_bytes: [u8; 32],
    pub alpn: Vec<u8>,
    pub multipath: bool,
    pub timeout_ms: u64,
}

pub struct DgramMpClientArgs {
    pub seed_bytes: [u8; 32],
    pub peer_id: EndpointId,
    pub peer_port: u16,
    pub alpn: Vec<u8>,
    pub multipath: bool,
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

fn build_dgram_mp_transport_cfg(multipath: bool) -> QuicTransportConfig {
    let mut builder = QuicTransportConfig::builder().datagram_receive_buffer_size(Some(65536));
    if multipath {
        builder = builder.max_concurrent_multipath_paths(16);
    }
    builder.build()
}

pub async fn run_dgram_mp_server_mode(args: DgramMpServerArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let my_id = sk.public();
    let alpn = if args.alpn.is_empty() {
        b"iroh-interop/1".to_vec()
    } else {
        args.alpn
    };

    let ep = tokio::time::timeout(
        timeout,
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .alpns(vec![alpn])
            .relay_mode(RelayMode::Disabled)
            .transport_config(build_dgram_mp_transport_cfg(args.multipath))
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind(),
    )
    .await
    .map_err(|_| anyerr!("dgram/mp server bind timeout"))??;

    println!(
        "READY id={} udp_port={}",
        data_encoding::HEXLOWER.encode(my_id.as_bytes()),
        local_udp_port(&ep),
    );

    let incoming = tokio::time::timeout(timeout, ep.accept())
        .await
        .map_err(|_| anyerr!("dgram/mp accept timeout"))?
        .ok_or_else(|| anyerr!("endpoint closed"))?;
    let conn = tokio::time::timeout(timeout, incoming)
        .await
        .map_err(|_| anyerr!("dgram/mp handshake timeout"))?
        .anyerr()?;

    if args.multipath {
        if conn.paths().is_empty() {
            return Err(anyerr!("multipath server expected at least 1 active path"));
        }
        let (mut send, mut recv) = tokio::time::timeout(timeout, conn.accept_bi())
            .await
            .map_err(|_| anyerr!("mp accept_bi timeout"))?
            .anyerr()?;
        let data = tokio::time::timeout(timeout, recv.read_to_end(4096))
            .await
            .map_err(|_| anyerr!("mp stream read timeout"))?
            .anyerr()?;
        let msg = String::from_utf8(data).anyerr()?;
        let reply = format!("echo:{msg}");
        send.write_all(reply.as_bytes()).await.anyerr()?;
        send.finish().anyerr()?;
        send.stopped().await.ok();

        let dg = tokio::time::timeout(timeout, conn.read_datagram())
            .await
            .map_err(|_| anyerr!("mp read_datagram timeout"))?
            .anyerr()?;
        let dg_msg = String::from_utf8(dg.to_vec()).anyerr()?;
        conn.send_datagram(Bytes::from(format!("echo:{dg_msg}")))
            .anyerr()?;
        tokio::time::timeout(timeout, conn.closed())
            .await
            .map_err(|_| anyerr!("mp conn close timeout"))?;
        ep.close().await;
        println!("RUST_MP_SERVER_OK");
        return Ok(());
    }

    for _ in 0..3 {
        let dg = tokio::time::timeout(timeout, conn.read_datagram())
            .await
            .map_err(|_| anyerr!("dgram read_datagram timeout"))?
            .anyerr()?;
        let msg = String::from_utf8(dg.to_vec()).anyerr()?;
        conn.send_datagram(Bytes::from(format!("echo:{msg}")))
            .anyerr()?;
    }

    tokio::time::timeout(timeout, conn.closed())
        .await
        .map_err(|_| anyerr!("dgram conn close timeout"))?;
    ep.close().await;
    println!("RUST_DGRAM_SERVER_OK");
    Ok(())
}

pub async fn run_dgram_mp_client_mode(args: DgramMpClientArgs) -> Result<()> {
    let timeout = Duration::from_millis(args.timeout_ms);
    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let alpn = if args.alpn.is_empty() {
        b"iroh-interop/1".to_vec()
    } else {
        args.alpn
    };

    let ep = tokio::time::timeout(
        timeout,
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .relay_mode(RelayMode::Disabled)
            .transport_config(build_dgram_mp_transport_cfg(args.multipath))
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind(),
    )
    .await
    .map_err(|_| anyerr!("dgram/mp client bind timeout"))??;

    let addr = EndpointAddr::new(args.peer_id).with_ip_addr((Ipv4Addr::LOCALHOST, args.peer_port).into());
    let conn = tokio::time::timeout(timeout, ep.connect(addr, &alpn))
        .await
        .map_err(|_| anyerr!("dgram/mp client connect timeout"))?
        .anyerr()?;

    if args.multipath {
        if conn.paths().is_empty() {
            return Err(anyerr!("multipath client expected at least 1 active path"));
        }
        let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| anyerr!("mp open_bi timeout"))?
            .anyerr()?;
        send.write_all(b"mp-stream").await.anyerr()?;
        send.finish().anyerr()?;
        let rep = tokio::time::timeout(timeout, recv.read_to_end(4096))
            .await
            .map_err(|_| anyerr!("mp read_to_end timeout"))?
            .anyerr()?;
        if rep != b"echo:mp-stream" {
            return Err(anyerr!(
                "mp stream mismatch: got {}",
                String::from_utf8_lossy(&rep)
            ));
        }

        conn.send_datagram(Bytes::from_static(b"mp-dgram"))
            .anyerr()?;
        let dg_rep = tokio::time::timeout(timeout, conn.read_datagram())
            .await
            .map_err(|_| anyerr!("mp read_datagram timeout"))?
            .anyerr()?;
        if dg_rep.as_ref() != b"echo:mp-dgram" {
            return Err(anyerr!(
                "mp datagram mismatch: got {}",
                String::from_utf8_lossy(&dg_rep)
            ));
        }
        conn.close(0u32.into(), b"done");
        ep.close().await;
        println!("RUST_MP_CLIENT_OK");
        return Ok(());
    }

    for i in 0..3 {
        let payload = format!("dgram-{i}");
        let expected = format!("echo:{payload}");
        conn.send_datagram(Bytes::from(payload)).anyerr()?;
        let dg_rep = tokio::time::timeout(timeout, conn.read_datagram())
            .await
            .map_err(|_| anyerr!("dgram read_datagram timeout"))?
            .anyerr()?;
        if dg_rep.as_ref() != expected.as_bytes() {
            return Err(anyerr!(
                "datagram mismatch at {i}: got {}, expected {expected}",
                String::from_utf8_lossy(&dg_rep)
            ));
        }
    }

    conn.close(0u32.into(), b"done");
    ep.close().await;
    println!("RUST_DGRAM_CLIENT_OK");
    Ok(())
}
