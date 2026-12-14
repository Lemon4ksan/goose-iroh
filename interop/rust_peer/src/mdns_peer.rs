// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant},
};

use iroh_base::{EndpointId, SecretKey};
use n0_error::{Result, StdResultExt, anyerr};
use simple_dns::{
    CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, ResourceRecord, TYPE,
    rdata::{A, PTR, RData, SRV, TXT},
};

pub struct MdnsVerifyArgs {
    pub expect_peer: EndpointId,
    pub expect_quic_port: u16,
    pub timeout_ms: u64,
}

pub struct MdnsAnnounceArgs {
    pub seed_bytes: [u8; 32],
    pub target_port: u16,
    pub quic_port: u16,
}

fn validate_announce_packet(
    pkt: &Packet<'_>,
    expect_z32: &str,
    expect_quic_port: u16,
) -> Result<()> {
    if !pkt.has_flags(PacketFlag::RESPONSE) || !pkt.has_flags(PacketFlag::AUTHORITATIVE_ANSWER) {
        return Err(anyerr!("mDNS packet missing QR/AA flags"));
    }

    let inst_expected = format!("{expect_z32}._iroh._udp.local");
    let host_expected = format!("{expect_z32}.local");

    let mut saw_ptr = false;
    let mut saw_srv = false;
    let mut saw_txt = false;
    let mut saw_a = false;

    for rr in pkt.answers.iter().chain(pkt.additional_records.iter()) {
        let owner = rr.name.to_string().to_ascii_lowercase();
        match &rr.rdata {
            RData::PTR(ptr) if owner == "_iroh._udp.local" => {
                if ptr.0.to_string().to_ascii_lowercase() == inst_expected {
                    saw_ptr = true;
                }
            }
            RData::SRV(srv) if owner == inst_expected => {
                if srv.port == expect_quic_port
                    && srv.target.to_string().to_ascii_lowercase() == host_expected
                {
                    saw_srv = true;
                }
            }
            RData::TXT(txt) if owner == inst_expected => {
                let attrs = txt.attributes();
                let has_id = attrs
                    .get("id")
                    .and_then(|v| v.as_deref())
                    .map(|v| v.eq_ignore_ascii_case(expect_z32))
                    .unwrap_or(false);
                let port_str = expect_quic_port.to_string();
                let has_port = attrs
                    .get("port")
                    .and_then(|v| v.as_deref())
                    .map(|v| v == port_str)
                    .unwrap_or(false);
                if has_id && has_port {
                    saw_txt = true;
                }
            }
            RData::A(a) if owner == host_expected => {
                if Ipv4Addr::from(a.address) == Ipv4Addr::LOCALHOST {
                    saw_a = true;
                }
            }
            _ => {}
        }
    }

    if !saw_ptr || !saw_srv || !saw_txt || !saw_a {
        return Err(anyerr!(
            "mDNS packet incomplete (ptr={saw_ptr} srv={saw_srv} txt={saw_txt} a={saw_a})"
        ));
    }
    Ok(())
}

pub async fn run_mdns_verify_goose_mode(args: MdnsVerifyArgs) -> Result<()> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).anyerr()?;
    let port = sock.local_addr().anyerr()?.port();
    sock.set_read_timeout(Some(Duration::from_millis(args.timeout_ms)))
        .anyerr()?;
    println!("READY udp_port={port}");

    let expect_z32 = args.expect_peer.to_z32();
    let mut buf = [0u8; 1500];
    let (n, peer_addr) = sock.recv_from(&mut buf).anyerr()?;
    let pkt1 = Packet::parse(&buf[..n]).anyerr()?;
    validate_announce_packet(&pkt1, &expect_z32, args.expect_quic_port)?;

    // Send a unicast-response (`QU` bit) PTR query for `_iroh._udp.local.` to verify probe auto-reply.
    let mut q_pkt = Packet::new_query(0);
    q_pkt.questions.push(Question::new(
        Name::new("_iroh._udp.local").anyerr()?,
        QTYPE::TYPE(TYPE::PTR),
        QCLASS::CLASS(CLASS::IN),
        true,
    ));
    let q_wire = q_pkt.build_bytes_vec().anyerr()?;
    sock.send_to(&q_wire, peer_addr).anyerr()?;

    let deadline = Instant::now() + Duration::from_millis(args.timeout_ms);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(anyerr!("timed out waiting for mDNS probe auto-reply"));
        }
        sock.set_read_timeout(Some(rem)).anyerr()?;
        let (n2, _) = sock.recv_from(&mut buf).anyerr()?;
        let pkt2 = Packet::parse(&buf[..n2]).anyerr()?;
        if validate_announce_packet(&pkt2, &expect_z32, args.expect_quic_port).is_ok() {
            break;
        }
    }

    println!("RUST_MDNS_VERIFY_OK");
    Ok(())
}

pub async fn run_mdns_announce_mode(args: MdnsAnnounceArgs) -> Result<()> {
    if args.target_port == 0 {
        return Err(anyerr!("--peer-port required for mdns-announce"));
    }
    let sk = SecretKey::from_bytes(&args.seed_bytes);
    let z32 = sk.public().to_z32();
    let quic_port = if args.quic_port != 0 { args.quic_port } else { 4455 };

    let service_str = "_iroh._udp.local";
    let inst_str = format!("{z32}._iroh._udp.local");
    let host_str = format!("{z32}.local");

    let mut pkt = Packet::new_reply(0);
    pkt.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
    pkt.answers.push(ResourceRecord::new(
        Name::new_unchecked(service_str),
        CLASS::IN,
        120,
        RData::PTR(PTR(Name::new_unchecked(&inst_str))),
    ));
    pkt.additional_records.push(ResourceRecord::new(
        Name::new_unchecked(&inst_str),
        CLASS::IN,
        120,
        RData::SRV(SRV {
            priority: 0,
            weight: 0,
            port: quic_port,
            target: Name::new_unchecked(&host_str),
        }),
    ));
    let mut txt = TXT::new();
    let id_kv = format!("id={z32}");
    let port_kv = format!("port={quic_port}");
    txt.add_string(&id_kv).anyerr()?;
    txt.add_string(&port_kv).anyerr()?;
    pkt.additional_records.push(ResourceRecord::new(
        Name::new_unchecked(&inst_str),
        CLASS::IN,
        120,
        RData::TXT(txt),
    ));
    pkt.additional_records.push(ResourceRecord::new(
        Name::new_unchecked(&host_str),
        CLASS::IN,
        120,
        RData::A(A {
            address: Ipv4Addr::LOCALHOST.into(),
        }),
    ));

    let wire = pkt.build_bytes_vec().anyerr()?;
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).anyerr()?;
    sock.send_to(&wire, (Ipv4Addr::LOCALHOST, args.target_port))
        .anyerr()?;

    println!("RUST_MDNS_ANNOUNCE_OK");
    Ok(())
}
