// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

mod blobs_peer;
mod dgram_mp_peer;
mod dns_peer;
mod gossip_peer;
mod irpc_interop;
mod mdns_peer;
mod node_peer;
mod pkarr_srv;
mod relay_peer;

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use iroh_base::{EndpointId, RelayUrl};
use iroh_relay::http::ProtocolVersion;
use n0_error::{Result, StdResultExt, anyerr};

use crate::{
    blobs_peer::{BlobsClientArgs, BlobsServerArgs, run_blobs_client_mode, run_blobs_server_mode},
    dgram_mp_peer::{
        DgramMpClientArgs, DgramMpServerArgs, run_dgram_mp_client_mode, run_dgram_mp_server_mode,
    },
    dns_peer::{DnsCheckArgs, DnsServerArgs, run_dns_check_mode, run_dns_server_mode},
    gossip_peer::{
        GossipBootstrapArgs, GossipJoinArgs, GossipMeshArgs, run_gossip_bootstrap_mode,
        run_gossip_join_mode, run_gossip_mesh_peer_mode,
    },
    irpc_interop::{
        IrpcClientArgs, IrpcInteropMode, IrpcServerArgs, run_irpc_client_mode,
        run_irpc_server_mode,
    },
    mdns_peer::{
        MdnsAnnounceArgs, MdnsVerifyArgs, run_mdns_announce_mode, run_mdns_verify_goose_mode,
    },
    node_peer::{NodeArgs, run_iroh_node_mode},
    relay_peer::{RelayArgs, RelayClientArgs, run_relay_client_mode, run_relay_server_mode},
};

fn decode_hex32(s: &str) -> Result<[u8; 32]> {
    let raw = data_encoding::HEXLOWER_PERMISSIVE
        .decode(s.as_bytes())
        .anyerr()?;
    raw.try_into()
        .map_err(|_| anyerr!("expected 32-byte hex string"))
}

fn decode_endpoint_id(s: &str) -> Result<EndpointId> {
    let bytes = decode_hex32(s)?;
    EndpointId::from_bytes(&bytes).anyerr()
}

fn take_val(args: &[String], idx: &mut usize) -> Result<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| anyerr!("missing value after {}", args[*idx - 1]))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = String::new();
    let mut role_dial = false;
    let mut tls = false;
    let mut min_ver = ProtocolVersion::V2;
    let mut offer_v3 = true;
    let mut with_relay = false;
    let mut with_pkarr = false;
    let mut pkarr_resolve_mode = false;
    let mut cert_out: Option<PathBuf> = None;
    let mut seed_bytes = [0x51u8; 32];
    let mut peer_id: Option<EndpointId> = None;
    let mut peer_ip: Option<IpAddr> = None;
    let mut peer_port: u16 = 0;
    let mut alpn = b"iroh-interop/1".to_vec();
    let mut msg = String::from("hello");
    let mut reply_prefix = String::from("echo:");
    let mut expect_reply = String::from("echo:hello");
    let mut reply_msg = String::from("pong");
    let mut require_qad = false;
    let mut reject_wait = false;
    let mut relay_url: Option<RelayUrl> = None;
    let mut auth_token: Option<String> = None;
    let mut pkarr_url = String::new();
    let mut doh_url = String::new();
    let mut dns_addr: Option<SocketAddr> = None;
    let mut origin = String::from("dns.iroh.local");
    let mut blob_hash: Option<[u8; 32]> = None;
    let mut blob_hash2: Option<[u8; 32]> = None;
    let mut blob_len: usize = 12345;
    let mut blob_seed: u8 = 7;
    let mut blob_mode = String::from("single");
    let mut tamper_bao = false;
    let mut skip_bad = false;
    let mut irpc_mode_str = String::new();
    let mut topic_bytes: Option<[u8; 32]> = None;
    let mut quic_port: u16 = 0;
    let mut timeout_ms: u64 = 15000;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => mode = take_val(&args, &mut i)?,
            "--role" => role_dial = take_val(&args, &mut i)? == "dial",
            "--tls" => tls = take_val(&args, &mut i)? == "1",
            "--min-ver" => {
                min_ver = match take_val(&args, &mut i)?.as_str() {
                    "v2" => ProtocolVersion::V2,
                    "v3" => ProtocolVersion::V3,
                    other => return Err(anyerr!("unsupported min-ver: {other}")),
                };
            }
            "--offer-v3" => offer_v3 = take_val(&args, &mut i)? == "1",
            "--with-relay" => with_relay = take_val(&args, &mut i)? == "1",
            "--with-pkarr" => with_pkarr = take_val(&args, &mut i)? == "1",
            "--pkarr-mode" => pkarr_resolve_mode = take_val(&args, &mut i)? == "resolve",
            "--cert-out" => cert_out = Some(PathBuf::from(take_val(&args, &mut i)?)),
            "--seed-hex" => seed_bytes = decode_hex32(&take_val(&args, &mut i)?)?,
            "--peer-id-hex" | "--expect-peer-hex" => {
                peer_id = Some(decode_endpoint_id(&take_val(&args, &mut i)?)?);
            }
            "--peer-ip" => peer_ip = Some(take_val(&args, &mut i)?.parse().anyerr()?),
            "--peer-port" => peer_port = take_val(&args, &mut i)?.parse().anyerr()?,
            "--alpn" => alpn = take_val(&args, &mut i)?.into_bytes(),
            "--msg" | "--expect-msg" => msg = take_val(&args, &mut i)?,
            "--reply-prefix" => reply_prefix = take_val(&args, &mut i)?,
            "--expect-reply" => expect_reply = take_val(&args, &mut i)?,
            "--reply-msg" => reply_msg = take_val(&args, &mut i)?,
            "--require-qad" => require_qad = take_val(&args, &mut i)? == "1",
            "--reject-wait" => reject_wait = take_val(&args, &mut i)? == "1",
            "--relay-url" => relay_url = Some(take_val(&args, &mut i)?.parse().anyerr()?),
            "--auth-token" => auth_token = Some(take_val(&args, &mut i)?),
            "--pkarr-url" => pkarr_url = take_val(&args, &mut i)?,
            "--doh-url" => doh_url = take_val(&args, &mut i)?,
            "--dns-addr" => dns_addr = Some(take_val(&args, &mut i)?.parse().anyerr()?),
            "--origin" => origin = take_val(&args, &mut i)?,
            "--blob-hash-hex" => blob_hash = Some(decode_hex32(&take_val(&args, &mut i)?)?),
            "--blob-hash2-hex" => blob_hash2 = Some(decode_hex32(&take_val(&args, &mut i)?)?),
            "--blob-len" => blob_len = take_val(&args, &mut i)?.parse().anyerr()?,
            "--blob-seed" => blob_seed = take_val(&args, &mut i)?.parse().anyerr()?,
            "--blob-mode" => blob_mode = take_val(&args, &mut i)?,
            "--tamper-bao" => tamper_bao = take_val(&args, &mut i)? == "1",
            "--skip-bad" => skip_bad = take_val(&args, &mut i)? == "1",
            "--irpc-mode" => irpc_mode_str = take_val(&args, &mut i)?,
            "--topic-hex" => topic_bytes = Some(decode_hex32(&take_val(&args, &mut i)?)?),
            "--quic-port" => quic_port = take_val(&args, &mut i)?.parse().anyerr()?,
            "--timeout-ms" => timeout_ms = take_val(&args, &mut i)?.parse().anyerr()?,
            other => return Err(anyerr!("unknown flag: {other}")),
        }
        i += 1;
    }

    match mode.as_str() {
        "relay-server" => {
            run_relay_server_mode(RelayArgs {
                tls,
                min_ver,
                offer_v3,
                cert_out,
                seed_bytes,
                expect_peer: peer_id,
                expect_msg: msg,
                reply_msg,
                reject_wait,
                timeout_ms,
            })
            .await
        }
        "iroh-node" => {
            run_iroh_node_mode(NodeArgs {
                role_dial,
                with_relay,
                with_pkarr,
                pkarr_resolve_mode,
                cert_out,
                seed_bytes,
                peer_id,
                peer_ip,
                peer_port,
                alpn,
                msg,
                reply_prefix,
                expect_reply,
                require_qad,
                timeout_ms,
            })
            .await
        }
        "relay-client" => {
            run_relay_client_mode(RelayClientArgs {
                relay_url: relay_url.ok_or_else(|| anyerr!("--relay-url required"))?,
                min_ver,
                auth_token,
                seed_bytes,
                expect_peer: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                expect_msg: msg,
                reply_msg,
                timeout_ms,
            })
            .await
        }
        "dns-check" => {
            run_dns_check_mode(DnsCheckArgs {
                pkarr_url,
                doh_url,
                dns_addr: dns_addr.ok_or_else(|| anyerr!("--dns-addr required"))?,
                origin,
                seed_bytes,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                relay_url: relay_url.ok_or_else(|| anyerr!("--relay-url required"))?,
                timeout_ms,
            })
            .await
        }
        "dns-server" => run_dns_server_mode(DnsServerArgs { origin, timeout_ms }).await,
        "blobs-server" => {
            run_blobs_server_mode(BlobsServerArgs {
                seed_bytes,
                peer_id,
                blob_len,
                blob_seed,
                blob_mode,
                tamper_bao,
                timeout_ms,
            })
            .await
        }
        "blobs-client" => {
            run_blobs_client_mode(BlobsClientArgs {
                seed_bytes,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                peer_port,
                expected_hash: blob_hash.ok_or_else(|| anyerr!("--blob-hash-hex required"))?,
                expected_hash2: blob_hash2,
                expect_len: blob_len,
                expect_seed: blob_seed,
                blob_mode,
                timeout_ms,
            })
            .await
        }
        "irpc-server" => {
            let irpc_mode = if irpc_mode_str.is_empty() && skip_bad {
                IrpcInteropMode::SkipBad
            } else {
                IrpcInteropMode::parse(&irpc_mode_str)?
            };
            run_irpc_server_mode(IrpcServerArgs {
                seed_bytes,
                alpn,
                irpc_mode,
                timeout_ms,
            })
            .await
        }
        "irpc-client" => {
            let irpc_mode = if irpc_mode_str.is_empty() && skip_bad {
                IrpcInteropMode::SkipBad
            } else {
                IrpcInteropMode::parse(&irpc_mode_str)?
            };
            run_irpc_client_mode(IrpcClientArgs {
                seed_bytes,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                peer_port,
                alpn,
                irpc_mode,
                timeout_ms,
            })
            .await
        }
        "dgram-server" => {
            run_dgram_mp_server_mode(DgramMpServerArgs {
                seed_bytes,
                alpn,
                multipath: false,
                timeout_ms,
            })
            .await
        }
        "dgram-client" => {
            run_dgram_mp_client_mode(DgramMpClientArgs {
                seed_bytes,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                peer_port,
                alpn,
                multipath: false,
                timeout_ms,
            })
            .await
        }
        "mp-server" => {
            run_dgram_mp_server_mode(DgramMpServerArgs {
                seed_bytes,
                alpn,
                multipath: true,
                timeout_ms,
            })
            .await
        }
        "mp-client" => {
            run_dgram_mp_client_mode(DgramMpClientArgs {
                seed_bytes,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                peer_port,
                alpn,
                multipath: true,
                timeout_ms,
            })
            .await
        }
        "mdns-verify-goose" => {
            run_mdns_verify_goose_mode(MdnsVerifyArgs {
                expect_peer: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                expect_quic_port: quic_port,
                timeout_ms,
            })
            .await
        }
        "mdns-announce" => {
            run_mdns_announce_mode(MdnsAnnounceArgs {
                seed_bytes,
                target_port: peer_port,
                quic_port,
            })
            .await
        }
        "gossip-bootstrap" => {
            run_gossip_bootstrap_mode(GossipBootstrapArgs {
                seed_bytes,
                topic: topic_bytes.ok_or_else(|| anyerr!("--topic-hex required"))?,
                expect_msg: msg,
                reply_msg,
                timeout_ms,
            })
            .await
        }
        "gossip-join" => {
            run_gossip_join_mode(GossipJoinArgs {
                seed_bytes,
                topic: topic_bytes.ok_or_else(|| anyerr!("--topic-hex required"))?,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                peer_port,
                msg,
                expect_reply,
                timeout_ms,
            })
            .await
        }
        "gossip-mesh-peer" => {
            run_gossip_mesh_peer_mode(GossipMeshArgs {
                seed_bytes,
                topic: topic_bytes.ok_or_else(|| anyerr!("--topic-hex required"))?,
                peer_id: peer_id.ok_or_else(|| anyerr!("--peer-id-hex required"))?,
                peer_port,
                msg,
                expect_hub_msg: expect_reply,
                expect_peer_msg: reply_msg,
                timeout_ms,
            })
            .await
        }
        other => Err(anyerr!("unknown --mode: {other}")),
    }
}
