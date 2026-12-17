// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of `/iroh-agent/1` binary framing, session state, and QUIC Router E2E RPC.
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_AGENT_RPC_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.protocol.router;
import iroh.protocol.agent_rpc;
import iroh.blobs.ticket;

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace ip = iroh_protocol;

fn make_sample_ticket() -> iblob::BlobTicket {
    let seed: u8[32] = [0x42; 32];
    let sk, ok_sk = ib::secret_key_from_bytes(seed[..]);
    assert(ok_sk);
    let id = ib::secret_key_public(sk);
    let ip4, ok_ip = core::parse_ip_addr("127.0.0.1");
    assert(ok_ip);

    var addr = ib::EndpointAddr { id: id, .. };
    assert(addr.ip_addrs.try_push(ib::IpPortAddr { ip: ip4, port: 4433 }));
    return iblob::BlobTicket {
        addr:   addr,
        format: iblob::BlobFormat.Raw,
        hash:   iblob::BlobHash { bytes: [0xAB; 32] },
    };
}

fn test_wire_codec_and_rejections() {
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_PING));
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_TOOL_CALL));
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_LLM_STREAM));
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_BROWSER_NAVIGATE));
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT));
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_BROWSER_ACT));
    assert(ip::is_canonical_agent_method(ip::AGENT_METHOD_BROWSER_SCREENSHOT));
    assert(!ip::is_canonical_agent_method("unknown.method"));

    let tkt = make_sample_ticket();
    var f1 = ip::AgentFrame {
        kind:       ip::AgentFrameKind.InvokeReq,
        req_id:     77,
        seq:        0,
        is_final:   false,
        has_ticket: true,
        ticket:     tkt,
        ..
    };
    assert(f1.method.try_set(ip::AGENT_METHOD_TOOL_CALL));
    assert(f1.cap_token.try_set("cap-tok-123"));
    assert(f1.payload.try_set("{\"tool\":\"read\"}"));

    var f2 = ip::AgentFrame {
        kind:     ip::AgentFrameKind.Pong,
        req_id:   77,
        seq:      0,
        is_final: true,
        ..
    };

    var wire: u8[>..] = [];
    assert(ip::encode_agent_frame(f1, wire));
    let f1_len = wire.len;
    assert(ip::encode_agent_frame(f2, wire));

    // Coalesced two-frame cursor decode + exact single-frame decode.
    var idx: i64 = 0;
    var dec = ip::AgentFrame { .. };
    assert(ip::decode_agent_frame_cursor(wire[..], idx, dec));
    assert(idx == f1_len && dec.req_id == 77 && dec.has_ticket);
    assert(dec.method[..] == ip::AGENT_METHOD_TOOL_CALL);
    assert(dec.cap_token[..] == "cap-tok-123");
    assert(core::ct_eq_bytes(dec.ticket.hash.bytes[..], tkt.hash.bytes[..]));

    assert(ip::decode_agent_frame_cursor(wire[..], idx, dec));
    assert(idx == wire.len && dec.kind == ip::AgentFrameKind.Pong && dec.is_final);

    let single_dec, ok_single = ip::decode_agent_frame(wire[..f1_len]);
    assert(ok_single && single_dec.req_id == 77);

    // Transactional rollback on truncated second frame must keep idx at f1_len.
    var trunc_idx = f1_len;
    assert(!ip::decode_agent_frame_cursor(wire[..wire.len - 1], trunc_idx, dec));
    assert(trunc_idx == f1_len);

    // Malformed frames: bad magic, bad version, unknown kind tag, empty InvokeReq method.
    var bad_magic: u8[>..] = [];
    bad_magic.append(wire[..f1_len]);
    bad_magic[4] = 0x00;
    let _, ok_bm = ip::decode_agent_frame(bad_magic[..]);
    assert(!ok_bm);

    var bad_ver: u8[>..] = [];
    bad_ver.append(wire[..f1_len]);
    bad_ver[5] = 99;
    let _, ok_bv = ip::decode_agent_frame(bad_ver[..]);
    assert(!ok_bv);

    var bad_kind: u8[>..] = [];
    bad_kind.append(wire[..f1_len]);
    bad_kind[6] = 0x7F;
    let _, ok_bk = ip::decode_agent_frame(bad_kind[..]);
    assert(!ok_bk);

    // Oversize header length prefix (> AGENT_RPC_MAX_BODY_LEN) and trailing garbage check.
    var bad_len: u8[>..] = [];
    bad_len.append(wire[..f1_len]);
    core::write_be_u32_at(bad_len[..], 0, (ip::AGENT_RPC_MAX_BODY_LEN + 1) as u32);
    let _, ok_bl = ip::decode_agent_frame(bad_len[..]);
    assert(!ok_bl);

    var trailing: u8[>..] = [];
    trailing.append(wire[..f1_len]);
    trailing.push(0xFF);
    let _, ok_tr = ip::decode_agent_frame(trailing[..]);
    assert(!ok_tr);
}

fn test_peer_state_machine_guards() {
    var srv = ip::AgentRpcPeer { .. };
    var cli = ip::AgentRpcPeer { .. };

    // 1. Bounded AGENT_RPC_MAX_INFLIGHT (32) enforcement and cleanup reuse.
    var req_frame = ip::AgentFrame {
        kind:     ip::AgentFrameKind.InvokeReq,
        req_id:   1,
        seq:      0,
        is_final: false,
        ..
    };
    assert(req_frame.method.try_set(ip::AGENT_METHOD_PING));
    for i in ip::AGENT_RPC_MAX_INFLIGHT {
        req_frame.req_id = (i + 1) as u64;
        assert(ip::validate_and_apply_rx_frame(srv, 10, (i * 4) as u64, req_frame));
    }
    req_frame.req_id = 999;
    assert(!ip::validate_and_apply_rx_frame(srv, 10, 400, req_frame));
    assert(srv.rejected_frames == 1);

    // Cleanup one stream slot frees capacity for another request.
    ip::peer_cleanup_stream(srv, 10, 0);
    assert(ip::validate_and_apply_rx_frame(srv, 10, 400, req_frame));

    // Cleanup whole connection clears all remaining slots on conn_id 10.
    ip::peer_cleanup_conn(srv, 10);
    req_frame.req_id = 1000;
    assert(ip::validate_and_apply_rx_frame(srv, 20, 0, req_frame));

    // 2. Monotonic seq check on client outbound reply stream.
    let sidx = ip::alloc_inflight_slot(cli);
    assert(sidx >= 0);
    cli.inflight[sidx] = ip::AgentInflightSlot {
        active:      true,
        is_outbound: true,
        conn_id:     5,
        stream_id:   8,
        req_id:      55,
        next_rx_seq: 0,
        next_tx_seq: 1,
        cancelled:   false,
        ..
    };
    assert(cli.inflight[sidx].method.try_set(ip::AGENT_METHOD_LLM_STREAM));

    // Out-of-order seq=1 before seq=0 must fail and increment seq_errors.
    let bad_seq_frame = ip::AgentFrame {
        kind:     ip::AgentFrameKind.StreamChunk,
        req_id:   55,
        seq:      1,
        is_final: false,
        ..
    };
    assert(!ip::validate_and_apply_rx_frame(cli, 5, 8, bad_seq_frame));
    assert(cli.seq_errors == 1);
    assert(!cli.inflight[sidx].active);

    // 3. Split-read stream reassembly + oversize RX frame prefix rejection.
    var wire: u8[>..] = [];
    assert(ip::encode_agent_frame(req_frame, wire));
    let split_at = wire.len / 2;
    assert(ip::peer_feed_rx_chunk(srv, 30, 4, wire[..split_at], false));
    let rx_slot = ip::find_stream_rx_slot(srv, 30, 4);
    assert(rx_slot >= 0);
    var out_f = ip::AgentFrame { .. };
    assert(!ip::try_pop_stream_frame(srv, rx_slot, out_f));
    assert(ip::peer_feed_rx_chunk(srv, 30, 4, wire[split_at..], false));
    assert(ip::try_pop_stream_frame(srv, rx_slot, out_f));
    assert(out_f.req_id == 1000);

    // Oversize header in stream RX buffer must reject and deactivate slot.
    var hdr: u8[4] = [0; 4];
    core::write_be_u32_at(hdr[..], 0, (ip::AGENT_RPC_MAX_BODY_LEN + 100) as u32);
    assert(!ip::peer_feed_rx_chunk(srv, 31, 4, hdr[..], false));
    assert(ip::find_stream_rx_slot(srv, 31, 4) < 0);

    // 4. StreamReset and ConnectionClosed cleanup via server_poll_frame.
    var dummy_ep = ie::Endpoint { .. };
    req_frame.req_id = 1001;
    assert(ip::validate_and_apply_rx_frame(srv, 40, 4, req_frame));
    assert(ip::peer_feed_rx_chunk(srv, 40, 4, wire[..split_at], false));
    let reset_ev = ie::IrohEndpointEvent {
        kind:      ie::IrohEndpointEventKind.StreamReset,
        conn_id:   40,
        stream_id: 4,
        ..
    };
    assert(!ip::server_poll_frame(srv, dummy_ep, reset_ev, out_f));
    assert(ip::find_stream_rx_slot(srv, 40, 4) < 0);
    assert(ip::find_inflight_slot(srv, 40, 1001) < 0);

    req_frame.req_id = 1002;
    assert(ip::validate_and_apply_rx_frame(srv, 41, 8, req_frame));
    let closed_ev = ie::IrohEndpointEvent {
        kind:    ie::IrohEndpointEventKind.ConnectionClosed,
        conn_id: 41,
        ..
    };
    assert(!ip::server_poll_frame(srv, dummy_ep, closed_ev, out_f));
    assert(ip::find_inflight_slot(srv, 41, 1002) < 0);
}

struct RpcTestState {
    expected_hash:         iblob::BlobHash = iblob::BlobHash { .. },
    cli_connected:         bool            = false,
    tool_req_id:           u64             = 0,
    ticket_req_id:         u64             = 0,
    a11y_req_id:           u64             = 0,
    stream_req_id:         u64             = 0,
    cancel_req_id:         u64             = 0,
    tool_ok:               bool            = false,
    ticket_ok:             bool            = false,
    a11y_ok:               bool            = false,
    pong_ok:               bool            = false,
    cli_stream_count:      i64             = 0,
    cli_stream_final:      bool            = false,
    cli_cancel_chunk_seen: bool            = false,
    cli_cancel_err_seen:   bool            = false,
    srv_cancel_seen:       bool            = false,
}

fn handle_srv_invoke(
    st:       RpcTestState&,
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    frame:    const ip::AgentFrame&,
) {
    let empty_t = iblob::BlobTicket { .. };
    if frame.method[..] == ip::AGENT_METHOD_TOOL_CALL {
        assert(frame.cap_token[..] == "tok-tool");
        if frame.has_ticket {
            assert(core::ct_eq_bytes(frame.ticket.hash.bytes[..], st.expected_hash.bytes[..]));
            assert(ip::send_resp(
                srv_peer, ep, conn_id, frame.req_id, "tkt-ok", true, frame.ticket,
            ));
        } else {
            assert(frame.payload[..] == "ping-tool");
            assert(ip::send_resp(srv_peer, ep, conn_id, frame.req_id, "tool-ok", false, empty_t));
        }
        return;
    }
    if frame.method[..] == ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT {
        assert(ip::send_resp(
            srv_peer, ep, conn_id, frame.req_id, "{\"role\":\"root\"}", false, empty_t,
        ));
        return;
    }
    if frame.method[..] == ip::AGENT_METHOD_LLM_STREAM {
        if frame.payload[..] == "cancel-me" {
            assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "part-0", false));
        } else {
            assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "tok-0", false));
            assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "tok-1", false));
            assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "tok-2", true));
        }
    }
}

fn handle_srv_frame(
    st:        RpcTestState&,
    srv_peer:  ip::AgentRpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    frame:     const ip::AgentFrame&,
) {
    if frame.kind == ip::AgentFrameKind.Ping {
        assert(ip::send_ping_pong(srv_peer, ep, conn_id, stream_id, frame.req_id, true));
        return;
    }
    if frame.kind == ip::AgentFrameKind.CancelReq {
        st.srv_cancel_seen = true;
        assert(!ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "late", false));
        assert(ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "cancelled"));
        return;
    }
    if frame.kind == ip::AgentFrameKind.InvokeReq {
        handle_srv_invoke(st, srv_peer, ep, conn_id, frame);
    }
}

fn handle_cli_frame(st: RpcTestState&, frame: const ip::AgentFrame&) {
    if frame.kind == ip::AgentFrameKind.Pong {
        st.pong_ok = frame.req_id == 9001;
        return;
    }
    if frame.kind == ip::AgentFrameKind.StreamChunk {
        if frame.req_id == st.stream_req_id {
            assert(frame.seq == st.cli_stream_count as u32);
            st.cli_stream_count += 1;
            if frame.is_final { st.cli_stream_final = true; }
        } else if frame.req_id == st.cancel_req_id {
            st.cli_cancel_chunk_seen = frame.payload[..] == "part-0";
        }
        return;
    }
    if frame.kind == ip::AgentFrameKind.InvokeResp {
        if frame.req_id == st.tool_req_id {
            st.tool_ok = frame.payload[..] == "tool-ok" && frame.is_final;
        } else if frame.req_id == st.ticket_req_id {
            st.ticket_ok = frame.has_ticket &&
                frame.payload[..] == "tkt-ok" &&
                core::ct_eq_bytes(frame.ticket.hash.bytes[..], st.expected_hash.bytes[..]);
        } else if frame.req_id == st.a11y_req_id {
            st.a11y_ok = frame.payload[..] == "{\"role\":\"root\"}" && frame.is_final;
        }
        return;
    }
    if frame.kind == ip::AgentFrameKind.ErrorResp && frame.req_id == st.cancel_req_id {
        st.cli_cancel_err_seen = frame.payload[..] == "cancelled" && frame.is_final;
    }
}

fn step_rpc_cluster(
    router:   ip::Router&,
    cli_ep:   ie::Endpoint&,
    cli_cid:  u64&,
    srv_peer: ip::AgentRpcPeer&,
    cli_peer: ip::AgentRpcPeer&,
    st:       RpcTestState&,
    now_ns:   u64&,
    ticks:    i64,
) {
    var ev = ie::IrohEndpointEvent { .. };
    var srv_f = ip::AgentFrame { .. };
    var cli_f = ip::AgentFrame { .. };
    var d_cid: u64 = 0;
    var d_sid: u64 = 0;
    for _ in ticks {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ip::IROH_AGENT_HANDLER_ID {
                if ip::server_poll_frame(srv_peer, ep, rev, srv_f) {
                    handle_srv_frame(st, srv_peer, ep, rev.conn_id, rev.stream_id, srv_f);
                }
            }
        };
        while ip::peer_drain_frame(srv_peer, d_cid, d_sid, srv_f) {
            handle_srv_frame(st, srv_peer, router.ep, d_cid, d_sid, srv_f);
        }

        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ev) {
            if ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_cid = ev.conn_id;
                st.cli_connected = true;
            } else if ip::server_poll_frame(cli_peer, cli_ep, ev, cli_f) {
                handle_cli_frame(st, cli_f);
            }
        }
        while ip::peer_drain_frame(cli_peer, d_cid, d_sid, cli_f) {
            handle_cli_frame(st, cli_f);
        }
        now_ns += 5000000;
        sleep_ms(1);
    }
}

fn test_e2e_quic_router_rpc() {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, ip::AGENT_RPC_ALPN, ip::IROH_AGENT_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(router, now_ns);

    let hid, ok_h = ip::router_lookup_handler(router, ip::AGENT_RPC_ALPN);
    assert(ok_h && hid == ip::IROH_AGENT_HANDLER_ID);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, ip::AGENT_RPC_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    let tkt = iblob::BlobTicket {
        addr:   dial_addr,
        format: iblob::BlobFormat.Raw,
        hash:   iblob::BlobHash { bytes: [0xCD; 32] },
    };
    var srv_peer = ip::AgentRpcPeer { .. };
    var cli_peer = ip::AgentRpcPeer { .. };
    var st = RpcTestState { expected_hash: tkt.hash, .. };
    for _ in 60 {
        step_rpc_cluster(router, cli_ep, cli_cid, srv_peer, cli_peer, st, now_ns, 1);
        if st.cli_connected { break; }
    }
    assert(st.cli_connected);

    let empty_t = iblob::BlobTicket { .. };
    let ping_sid, ok_ps = ie::endpoint_open_bidi_stream(cli_ep, cli_cid);
    assert(ok_ps && ip::send_ping_pong(cli_peer, cli_ep, cli_cid, ping_sid, 9001, false));

    let r1, _, ok1 = ip::client_invoke(
        cli_peer, cli_ep, cli_cid, ip::AGENT_METHOD_TOOL_CALL, "tok-tool", "ping-tool", false, empty_t,
    );
    let r2, _, ok2 = ip::client_invoke(
        cli_peer, cli_ep, cli_cid, ip::AGENT_METHOD_TOOL_CALL, "tok-tool", "blob", true, tkt,
    );
    let r3, _, ok3 = ip::client_invoke(
        cli_peer, cli_ep, cli_cid, ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT, "tok-b", "{}", false, empty_t,
    );
    let r4, _, ok4 = ip::client_invoke(
        cli_peer, cli_ep, cli_cid, ip::AGENT_METHOD_LLM_STREAM, "tok-llm", "prompt", false, empty_t,
    );
    let r5, _, ok5 = ip::client_invoke(
        cli_peer, cli_ep, cli_cid, ip::AGENT_METHOD_LLM_STREAM, "tok-llm", "cancel-me", false, empty_t,
    );
    assert(ok1 && ok2 && ok3 && ok4 && ok5);
    st.tool_req_id = r1;
    st.ticket_req_id = r2;
    st.a11y_req_id = r3;
    st.stream_req_id = r4;
    st.cancel_req_id = r5;

    for _ in 80 {
        step_rpc_cluster(router, cli_ep, cli_cid, srv_peer, cli_peer, st, now_ns, 1);
        if st.pong_ok && st.tool_ok && st.ticket_ok && st.a11y_ok &&
            st.cli_stream_final && st.cli_cancel_chunk_seen {
            break;
        }
    }
    assert(st.pong_ok && st.tool_ok && st.ticket_ok && st.a11y_ok);
    assert(st.cli_stream_count == 3 && st.cli_stream_final);
    assert(st.cli_cancel_chunk_seen);

    assert(ip::cancel_req(cli_peer, cli_ep, cli_cid, st.cancel_req_id));
    for _ in 60 {
        step_rpc_cluster(router, cli_ep, cli_cid, srv_peer, cli_peer, st, now_ns, 1);
        if st.srv_cancel_seen && st.cli_cancel_err_seen { break; }
    }
    assert(st.srv_cancel_seen && st.cli_cancel_err_seen);

    // Live QUIC oversize frame rejection on a raw stream.
    let bad_sid, ok_bs = ie::endpoint_open_bidi_stream(cli_ep, cli_cid);
    assert(ok_bs);
    var bad_hdr: u8[4] = [0; 4];
    core::write_be_u32_at(bad_hdr[..], 0, 65536);
    let _, ok_bw = ie::endpoint_stream_write(cli_ep, cli_cid, bad_sid, bad_hdr[..], true);
    assert(ok_bw);
    for _ in 40 {
        step_rpc_cluster(router, cli_ep, cli_cid, srv_peer, cli_peer, st, now_ns, 1);
        if srv_peer.rejected_frames > 0 { break; }
    }
    assert(srv_peer.rejected_frames > 0);
}

fn test_chunk_edge_cases_and_router_alpn() {
    var peer = ip::AgentRpcPeer { .. };
    var out_f = ip::AgentFrame { .. };
    // Empty non-fin chunk is a no-op; empty fin clears a newly allocated slot.
    assert(ip::peer_feed_rx_chunk(peer, 88, 2, "", false));
    assert(ip::peer_feed_rx_chunk(peer, 88, 2, "", true));
    let sidx = ip::find_stream_rx_slot(peer, 88, 2);
    assert(sidx >= 0 && !ip::try_pop_stream_frame(peer, sidx, out_f));
    assert(ip::find_stream_rx_slot(peer, 88, 2) < 0);

    // Truncated <4B frame with fin=true triggers rejected_frames.
    let short_rx: u8[2] = [0x00, 0x01];
    assert(ip::peer_feed_rx_chunk(peer, 89, 4, short_rx[..], true));
    let s2 = ip::find_stream_rx_slot(peer, 89, 4);
    assert(s2 >= 0 && !ip::try_pop_stream_frame(peer, s2, out_f));
    assert(peer.rejected_frames == 1);

    // Chunk exceeding AGENT_RPC_MAX_STREAM_RX rejects slot.
    var big: u8[>..] = [];
    big.resize(ip::AGENT_RPC_MAX_STREAM_RX + 1, 0x41);
    assert(!ip::peer_feed_rx_chunk(peer, 90, 6, big[..], false));
    assert(peer.rejected_frames == 2);

    // Router multi-label ALPN wire lookup + truncated label rejection.
    let wire_ok:    u8[10] = [2, 'h', '2', 6, 'i', 'r', 'o', 'h', '-', '1'];
    let wire_bad:   u8[4]  = [2, 'h', '2', 5];
    let wire_trunc: u8[2]  = [5, 'h'];
    assert(ip::alpn_wire_contains_label(wire_ok[..], "iroh-1"));
    assert(!ip::alpn_wire_contains_label(wire_ok[..], "other"));
    assert(!ip::alpn_wire_contains_label(wire_bad[..], "other"));
    assert(!ip::alpn_wire_contains_label(wire_trunc[..], "h"));
}

fn test_agent_rpc_audit_regressions() {
    // PROT_C02: shift_arena_slot_left wipes vacated trailing bytes to zero.
    var arena: u8[>..] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    assert(ip::shift_arena_slot_left(arena, 0, 6, 4));
    assert(arena[0] == 0x55 && arena[1] == 0x66);
    assert(arena[2] == 0 && arena[3] == 0 && arena[4] == 0 && arena[5] == 0);

    // PROT_C01: truncated <4B stream with fin_seen=true cleans up stream slot and increments rejected_frames.
    var peer = ip::AgentRpcPeer { .. };
    peer.rx_arena.resize(ip::AGENT_RPC_MAX_STREAM_RX, 0);
    peer.rx_arena[0] = 0xAA;
    let slot = ip::AgentStreamRxSlot {
        active: true, conn_id: 10, stream_id: 4, fin_seen: true, rx_len: 2,
    };
    assert(peer.streams.try_push(slot));
    var out_f = ip::AgentFrame { .. };
    assert(!ip::try_pop_stream_frame(peer, 0, out_f));
    assert(!peer.streams[0].active && peer.rejected_frames == 1);

    // PROT_C05: apply_rx_cancel_req enforces matching stream_id on matching conn_id/req_id.
    let infl = ip::AgentInflightSlot {
        active: true, is_outbound: false, conn_id: 10, stream_id: 4, req_id: 77, ..
    };
    assert(peer.inflight.try_push(infl));
    let cancel_f = ip::AgentFrame { kind: ip::AgentFrameKind.CancelReq, req_id: 77, .. };
    assert(!ip::apply_rx_cancel_req(peer, 10, 8, cancel_f) && !peer.inflight[0].cancelled);
    assert(ip::apply_rx_cancel_req(peer, 10, 4, cancel_f) && peer.inflight[0].cancelled);

    // PROT_C03: server_poll_frame rejects bad stream frame and records tombstone.
    var ep = ie::Endpoint { .. };
    let bad_hdr: u8[5] = [0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    for i in 5 { peer.rx_arena[i] = bad_hdr[i]; }
    peer.streams[0] = ip::AgentStreamRxSlot {
        active: true, conn_id: 77, stream_id: 12, fin_seen: false, rx_len: 5,
    };
    let ev_rx = ie::IrohEndpointEvent {
        kind: ie::IrohEndpointEventKind.IncomingReady, conn_id: 77, stream_id: 12, ..
    };
    assert(!ip::server_poll_frame(peer, ep, ev_rx, out_f));
    assert(peer.rejected_frames == 3);
    assert(peer.rejected_streams.len == 2 && ip::is_stream_rejected(peer, 77, 12));
    assert(!ip::peer_feed_rx_chunk(peer, 77, 12, bad_hdr[..], false));
}

fn main() {
    test_wire_codec_and_rejections();
    test_peer_state_machine_guards();
    test_e2e_quic_router_rpc();
    test_chunk_edge_cases_and_router_alpn();
    test_agent_rpc_audit_regressions();
    print("IROH_AGENT_RPC_OK\n");
}
