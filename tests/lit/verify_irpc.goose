// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of `protocol/irpc.goose` (`irpc 1.0` wire framing, mpsc cancellation markers,
// 6 QUIC streaming RPC patterns, and `skip_bad_requests` connection preservation).
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: IROH_IRPC_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";
import iroh.protocol.router;
import iroh.protocol.irpc;

namespace core = wing_core;
namespace ie = iroh_endpoint;
namespace ip = iroh_protocol;

const IRPC_TEST_ALPN: const u8[:] = "iroh-irpc-test/1";

fn test_irpc_error_codes_and_postcard() {
    assert(ip::irpc_error_code_to_u64(ip::IrpcErrorCode.RequestDecodeFailed) == 4);
    assert(ip::irpc_error_code_to_u64(ip::IrpcErrorCode.MessageAborted) == 8);
    assert(ip::irpc_error_code_from_u64(0) == ip::IrpcErrorCode.None);
    assert(ip::irpc_error_code_from_u64(4) == ip::IrpcErrorCode.RequestDecodeFailed);
    assert(ip::irpc_error_code_from_u64(999) == ip::IrpcErrorCode.Other);

    var pwire: u8[..64] = [];
    assert(ip::encode_postcard_enum_tag(2, pwire));
    assert(ip::encode_postcard_bytes("hi", pwire));
    let expect_p: u8[4] = [0x02, 0x02, 'h', 'i'];
    assert(core::ct_eq_bytes(pwire[..], expect_p[..]));

    var idx: i64 = 0;
    let tag, ok_t = ip::decode_postcard_enum_tag_cursor(pwire[..], idx);
    assert(ok_t && tag == 2 && idx == 1);
    var boff: i64 = 0;
    var blen: i64 = 0;
    assert(ip::decode_postcard_bytes_cursor(pwire[..], idx, boff, blen));
    assert(boff == 2 && blen == 2 && idx == 4);
    assert(pwire[boff..boff + blen] == "hi");

    // Truncated byte payload rolls back idx.
    var bad_idx: i64 = 1;
    assert(!ip::decode_postcard_bytes_cursor(pwire[..3], bad_idx, boff, blen));
    assert(bad_idx == 1);
}

fn test_irpc_frame_codecs_and_adversarial() {
    var wire: u8[..64] = [];
    assert(ip::encode_irpc_frame("hi", wire));
    let expect_one: u8[3] = [0x02, 'h', 'i'];
    assert(core::ct_eq_bytes(wire[..], expect_one[..]));

    var idx:  i64 = 0;
    var foff: i64 = 0;
    var flen: i64 = 0;
    assert(ip::decode_irpc_frame_cursor(wire[..], idx, foff, flen) == ip::IrpcFrameStatus.Complete);
    assert(idx == 3 && foff == 1 && flen == 2 && wire[foff..foff + flen] == "hi");

    // Partial frame checks keep idx unchanged.
    idx = 0;
    assert(ip::decode_irpc_frame_cursor(wire[..2], idx, foff, flen) == ip::IrpcFrameStatus.Partial);
    assert(idx == 0);
    let trunc_vi: u8[2] = [0x80, 0x80];
    assert(ip::decode_irpc_frame_cursor(trunc_vi[..], idx, foff, flen) == ip::IrpcFrameStatus.Partial);

    // 10th-byte varint overflow, 11-byte varint, and >max_bytes return TooLarge.
    let ovf_10: u8[10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    let ovf_11: u8[11] = [0x80; 11];
    assert(ip::decode_irpc_frame_cursor(ovf_10[..], idx, foff, flen) == ip::IrpcFrameStatus.TooLarge);
    assert(ip::decode_irpc_frame_cursor(ovf_11[..], idx, foff, flen) == ip::IrpcFrameStatus.TooLarge);
    assert(ip::decode_irpc_frame_cursor(wire[..], idx, foff, flen, 1) == ip::IrpcFrameStatus.TooLarge);
    assert(!ip::encode_irpc_frame("abcd", wire, 2));

    // mpsc Complete (0x00), Aborted (0x01), empty (Invalid), and bad marker (0x02 -> Invalid).
    var mwire: u8[..64] = [];
    assert(ip::encode_irpc_mpsc_frame("hi", true, mwire));
    assert(ip::encode_irpc_mpsc_frame("ok", false, mwire));
    let expect_m: u8[8] = [0x03, 'h', 'i', 0x01, 0x03, 'o', 'k', 0x00];
    assert(core::ct_eq_bytes(mwire[..], expect_m[..]));

    idx = 0;
    assert(ip::decode_irpc_mpsc_frame_cursor(mwire[..], idx, foff, flen) == ip::IrpcFrameStatus.Aborted);
    assert(idx == 4 && flen == 0);
    assert(ip::decode_irpc_mpsc_frame_cursor(mwire[..], idx, foff, flen) == ip::IrpcFrameStatus.Complete);
    assert(idx == 8 && mwire[foff..foff + flen] == "ok");

    let empty_m: u8[1] = [0x00];
    let bad_m:   u8[4] = [0x03, 'a', 'b', 0x02];
    idx = 0;
    assert(ip::decode_irpc_mpsc_frame_cursor(empty_m[..], idx, foff, flen) == ip::IrpcFrameStatus.Invalid);
    assert(ip::decode_irpc_mpsc_frame_cursor(bad_m[..], idx, foff, flen) == ip::IrpcFrameStatus.Invalid);
    assert(idx == 0);
}

fn test_irpc_coalesced_abort_and_feed() {
    var ep = ie::Endpoint { .. };
    var peer = ip::IrpcPeer { .. };
    var wire: u8[..128] = [];
    assert(ip::encode_irpc_frame("REQ", wire));
    assert(ip::encode_irpc_mpsc_frame("drop-me", true, wire));
    assert(ip::encode_irpc_mpsc_frame("keep-1", false, wire));
    assert(ip::encode_irpc_mpsc_frame("drop-2", true, wire));
    assert(ip::encode_irpc_mpsc_frame("keep-2", false, wire));

    assert(ip::irpc_feed_rx_chunk(peer, 11, 4, wire[..], true));
    var ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    assert(ip::irpc_drain_event(peer, ep, ev, pay));
    assert(ev.kind == ip::IrpcEventKind.Request && pay[..] == "REQ");
    assert(ip::irpc_server_set_stream_modes(peer, 11, 4, ip::IrpcChannelMode.Mpsc, ip::IrpcChannelMode.Oneshot));

    assert(ip::irpc_drain_event(peer, ep, ev, pay));
    assert(ev.kind == ip::IrpcEventKind.MpscItem && pay[..] == "keep-1");
    assert(ip::irpc_drain_event(peer, ep, ev, pay));
    assert(ev.kind == ip::IrpcEventKind.MpscItem && pay[..] == "keep-2");
    assert(peer.aborted_mpsc_dropped == 2);
    assert(ip::irpc_drain_event(peer, ep, ev, pay));
    assert(ev.kind == ip::IrpcEventKind.StreamClosed);
    assert(!ip::irpc_drain_event(peer, ep, ev, pay));
}

struct IrpcTestState {
    cli_connected:   bool = false,
    notify_seen:     bool = false,
    notify_stream_n: i64  = 0,
    rpc_seen:        bool = false,
    cstream_sum:     i64  = 0,
    cstream_done:    bool = false,
    sstream_items:   i64  = 0,
    sstream_closed:  bool = false,
    bidi_srv_items:  i64  = 0,
    bidi_cli_items:  i64  = 0,
    bidi_cli_closed: bool = false,
    rejected_count:  i64  = 0,
    skip_rpc_reply:  bool = false,
}

fn handle_srv_irpc_request(
    st:      IrpcTestState&,
    srv:     ip::IrpcPeer&,
    ep:      ie::Endpoint&,
    conn_id: u64,
    sid:     u64,
    payload: const u8[:],
) {
    if payload == "notify" {
        st.notify_seen = true;
        return;
    }
    if payload == "notify-stream" {
        assert(ip::irpc_server_set_stream_modes(srv, conn_id, sid, ip::IrpcChannelMode.Mpsc, ip::IrpcChannelMode.None));
        return;
    }
    if payload == "rpc-echo" {
        assert(ip::irpc_server_send_oneshot(srv, ep, conn_id, sid, "pong-rpc"));
        return;
    }
    if payload == "client-stream" {
        assert(ip::irpc_server_set_stream_modes(srv, conn_id, sid, ip::IrpcChannelMode.Mpsc, ip::IrpcChannelMode.Oneshot));
        return;
    }
    if payload == "server-stream" {
        assert(ip::irpc_send_mpsc(srv, ep, conn_id, sid, "s0", false));
        assert(ip::irpc_send_mpsc_aborted(srv, ep, conn_id, sid, "ghost"));
        assert(ip::irpc_send_mpsc(srv, ep, conn_id, sid, "s1", true));
        return;
    }
    if payload == "bidi-stream" {
        assert(ip::irpc_server_set_stream_modes(srv, conn_id, sid, ip::IrpcChannelMode.Mpsc, ip::IrpcChannelMode.Mpsc));
        return;
    }
    ip::irpc_server_reject_request(srv, ep, conn_id, sid);
}

fn handle_srv_irpc_event(
    st:      IrpcTestState&,
    srv:     ip::IrpcPeer&,
    ep:      ie::Endpoint&,
    ev:      const ip::IrpcEvent&,
    payload: const u8[:],
    ns_sid:  u64,
    cs_sid:  u64,
    bd_sid:  u64,
) {
    if ev.kind == ip::IrpcEventKind.Request {
        handle_srv_irpc_request(st, srv, ep, ev.conn_id, ev.stream_id, payload);
    } else if ev.kind == ip::IrpcEventKind.MpscItem {
        if ev.stream_id == ns_sid { st.notify_stream_n += 1; }
        if ev.stream_id == cs_sid { st.cstream_sum += 1; }
        if ev.stream_id == bd_sid {
            st.bidi_srv_items += 1;
            assert(ip::irpc_send_mpsc(srv, ep, ev.conn_id, ev.stream_id, payload, false));
        }
    } else if ev.kind == ip::IrpcEventKind.StreamClosed {
        if ev.stream_id == cs_sid {
            st.cstream_done = true;
            assert(ip::irpc_server_send_oneshot(srv, ep, ev.conn_id, ev.stream_id, "cs-ok"));
        } else if ev.stream_id == bd_sid {
            assert(ip::irpc_finish_tx(srv, ep, ev.conn_id, ev.stream_id));
        }
    } else if ev.kind == ip::IrpcEventKind.RequestRejected {
        st.rejected_count += 1;
    }
}

fn handle_cli_irpc_event(
    st:      IrpcTestState&,
    ev:      const ip::IrpcEvent&,
    payload: const u8[:],
    rpc_sid: u64,
    cs_sid:  u64,
    ss_sid:  u64,
    bd_sid:  u64,
) {
    if ev.kind == ip::IrpcEventKind.OneshotValue {
        if ev.stream_id == rpc_sid && payload == "pong-rpc" { st.rpc_seen = true; }
        if ev.stream_id == cs_sid && payload == "cs-ok" { st.cstream_done = true; }
    } else if ev.kind == ip::IrpcEventKind.MpscItem {
        if ev.stream_id == ss_sid { st.sstream_items += 1; }
        if ev.stream_id == bd_sid { st.bidi_cli_items += 1; }
    } else if ev.kind == ip::IrpcEventKind.StreamClosed {
        if ev.stream_id == ss_sid { st.sstream_closed = true; }
        if ev.stream_id == bd_sid { st.bidi_cli_closed = true; }
    }
}

fn step_irpc_pair(
    router:  ip::Router&,
    cli_ep:  ie::Endpoint&,
    cli_cid: u64&,
    srv:     ip::IrpcPeer&,
    cli:     ip::IrpcPeer&,
    st:      IrpcTestState&,
    now_ns:  u64&,
    ns_sid:  u64,
    rpc_sid: u64,
    cs_sid:  u64,
    ss_sid:  u64,
    bd_sid:  u64,
) {
    var srv_ev = ip::IrpcEvent { .. };
    var cli_ev = ip::IrpcEvent { .. };
    var ep_ev = ie::IrohEndpointEvent { .. };
    var pay: u8[>..] = [];
    for _ in 4 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ip::IRPC_HANDLER_ID {
                if ip::irpc_poll_event(srv, ep, rev, srv_ev, pay) {
                    handle_srv_irpc_event(st, srv, ep, srv_ev, pay[..], ns_sid, cs_sid, bd_sid);
                }
            }
        };
        while ip::irpc_drain_event(srv, router.ep, srv_ev, pay) {
            handle_srv_irpc_event(st, srv, router.ep, srv_ev, pay[..], ns_sid, cs_sid, bd_sid);
        }
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ep_ev) {
            if ep_ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_cid = ep_ev.conn_id;
                st.cli_connected = true;
            } else if ip::irpc_poll_event(cli, cli_ep, ep_ev, cli_ev, pay) {
                handle_cli_irpc_event(st, cli_ev, pay[..], rpc_sid, cs_sid, ss_sid, bd_sid);
            }
        }
        while ip::irpc_drain_event(cli, cli_ep, cli_ev, pay) {
            handle_cli_irpc_event(st, cli_ev, pay[..], rpc_sid, cs_sid, ss_sid, bd_sid);
        }
        now_ns += 5000000;
        sleep_ms(1);
    }
}

fn test_irpc_all_six_patterns_live_quic() {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, IRPC_TEST_ALPN, ip::IRPC_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 1000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, IRPC_TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var srv = ip::IrpcPeer { .. };
    var cli = ip::IrpcPeer { .. };
    var st = IrpcTestState { .. };
    for _ in 20 {
        step_irpc_pair(router, cli_ep, cli_cid, srv, cli, st, now_ns, 0, 0, 0, 0, 0);
        if st.cli_connected { break; }
    }
    assert(st.cli_connected);

    // Exercise all 6 patterns (`Notify`, `NotifyStreaming`, `Rpc`, `ClientStreaming`, `ServerStreaming`, `BidiStreaming`).
    let _, ok_n = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.Notify, "notify");
    let ns_sid, ok_ns = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.NotifyStreaming, "notify-stream");
    let rpc_sid, ok_rpc = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.Rpc, "rpc-echo");
    let cs_sid, ok_cs = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.ClientStreaming, "client-stream");
    let ss_sid, ok_ss = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.ServerStreaming, "server-stream");
    let bd_sid, ok_bd = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.BidiStreaming, "bidi-stream");
    assert(ok_n && ok_ns && ok_rpc && ok_cs && ok_ss && ok_bd);

    assert(ip::irpc_send_mpsc(cli, cli_ep, cli_cid, ns_sid, "n1", true));
    assert(ip::irpc_send_mpsc(cli, cli_ep, cli_cid, cs_sid, "c1", false));
    assert(ip::irpc_send_mpsc_aborted(cli, cli_ep, cli_cid, cs_sid, "cancelled"));
    assert(ip::irpc_send_mpsc(cli, cli_ep, cli_cid, cs_sid, "c2", true));
    assert(ip::irpc_send_mpsc(cli, cli_ep, cli_cid, bd_sid, "b1", false));
    assert(ip::irpc_send_mpsc(cli, cli_ep, cli_cid, bd_sid, "b2", true));

    for _ in 40 {
        step_irpc_pair(router, cli_ep, cli_cid, srv, cli, st, now_ns, ns_sid, rpc_sid, cs_sid, ss_sid, bd_sid);
        if st.notify_seen && st.notify_stream_n == 1 && st.rpc_seen && st.cstream_done &&
            st.sstream_items == 2 && st.sstream_closed && st.bidi_cli_items == 2 && st.bidi_cli_closed {
            break;
        }
    }
    assert(st.notify_seen && st.notify_stream_n == 1 && st.rpc_seen);
    assert(st.cstream_sum == 2 && st.cstream_done && srv.aborted_mpsc_dropped >= 1);
    assert(st.sstream_items == 2 && st.sstream_closed && cli.aborted_mpsc_dropped >= 1);
    assert(st.bidi_srv_items == 2 && st.bidi_cli_items == 2 && st.bidi_cli_closed);
}

fn run_bad_request_mode(skip_bad: bool) {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, IRPC_TEST_ALPN, ip::IRPC_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 2000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, IRPC_TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var srv = ip::IrpcPeer { cfg: ip::IrpcConfig { skip_bad_requests: skip_bad, .. }, .. };
    var cli = ip::IrpcPeer { .. };
    var ep_ev = ie::IrohEndpointEvent { .. };
    var srv_ev = ip::IrpcEvent { .. };
    var cli_ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    var connected = false;
    var cli_closed = false;
    var ok_second = false;
    var bad_rejected = false;
    var bad_err:    u64 = 0;
    var second_sid: u64 = 0;

    for _ in 25 {
        let _ = ip::router_step(router, now_ns) { _h, _e, _rev => };
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ep_ev) {
            if ep_ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_cid = ep_ev.conn_id;
                connected = true;
            }
        }
        if connected { break; }
        now_ns += 5000000;
    }
    assert(connected);

    let bad_sid, ok_bad = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.Rpc, "unknown-variant");
    assert(ok_bad);
    if skip_bad {
        let sid2, ok2 = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.Rpc, "rpc-echo");
        assert(ok2);
        second_sid = sid2;
    }

    for _ in 35 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ip::IRPC_HANDLER_ID && ip::irpc_poll_event(srv, ep, rev, srv_ev, pay) {
                if srv_ev.kind == ip::IrpcEventKind.Request {
                    if pay[..] == "rpc-echo" {
                        assert(ip::irpc_server_send_oneshot(srv, ep, srv_ev.conn_id, srv_ev.stream_id, "pong-rpc"));
                    } else {
                        ip::irpc_server_reject_request(srv, ep, srv_ev.conn_id, srv_ev.stream_id);
                    }
                }
            }
        };
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ep_ev) {
            if ep_ev.kind == ie::IrohEndpointEventKind.ConnectionClosed {
                cli_closed = true;
            } else if ip::irpc_poll_event(cli, cli_ep, ep_ev, cli_ev, pay) {
                if cli_ev.kind == ip::IrpcEventKind.OneshotValue && cli_ev.stream_id == second_sid &&
                    pay[..] == "pong-rpc" {
                    ok_second = true;
                } else if cli_ev.kind == ip::IrpcEventKind.RequestRejected && cli_ev.stream_id == bad_sid {
                    bad_rejected = true;
                    bad_err = cli_ev.err_code;
                }
            }
        }
        if skip_bad && ok_second && bad_rejected { break; }
        if !skip_bad && cli_closed { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(srv.rejected_requests == 1);
    if skip_bad {
        assert(!cli_closed && ok_second && bad_sid != second_sid);
        assert(bad_rejected && bad_err == ip::IRPC_ERR_REQUEST_DECODE_FAILED);
    } else {
        assert(cli_closed && srv.protocol_errors == 1);
    }
}

fn verify_big_byte_pattern(data: const u8[:], expect_seed: u8) -> bool {
    guard data.len == 327680 else { return false; }
    for i in data.len {
        let want = ((i as u8) ^ expect_seed) & 0x7F;
        if data[i] != want { return false; }
    }
    return true;
}

fn fill_big_byte_pattern(seed: u8, n: i64, out: u8[>..]&) {
    out.clear();
    for i in n {
        let _ = out.try_push(((i as u8) ^ seed) & 0x7F);
    }
}

fn test_irpc_large_320k_streaming_live_quic() {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, IRPC_TEST_ALPN, ip::IRPC_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 3000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, IRPC_TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var big_req:  u8[>..] = [];
    var big_resp: u8[>..] = [];
    fill_big_byte_pattern(0x21, 327680, big_req);
    fill_big_byte_pattern(0x5A, 327680, big_resp);

    var srv = ip::IrpcPeer { .. };
    var cli = ip::IrpcPeer { .. };
    var ep_ev = ie::IrohEndpointEvent { .. };
    var srv_ev = ip::IrpcEvent { .. };
    var cli_ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    var connected = false;
    var opened = false;
    var got_req = false;
    var got_resp = false;

    for _ in 250 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ip::IRPC_HANDLER_ID && ip::irpc_poll_event(srv, ep, rev, srv_ev, pay) {
                if srv_ev.kind == ip::IrpcEventKind.Request {
                    assert(verify_big_byte_pattern(pay[..], 0x21));
                    got_req = true;
                    assert(ip::irpc_server_send_oneshot(srv, ep, srv_ev.conn_id, srv_ev.stream_id, big_resp[..]));
                }
            }
        };
        let _ = ip::irpc_flush_tx(srv, router.ep);
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ep_ev) {
            if ep_ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_cid = ep_ev.conn_id;
                connected = true;
            } else if ip::irpc_poll_event(cli, cli_ep, ep_ev, cli_ev, pay) {
                if cli_ev.kind == ip::IrpcEventKind.OneshotValue {
                    assert(verify_big_byte_pattern(pay[..], 0x5A));
                    got_resp = true;
                }
            }
        }
        let _ = ip::irpc_flush_tx(cli, cli_ep);
        if connected && !opened {
            let _, ok_o = ip::irpc_client_open(cli, cli_ep, cli_cid, ip::IrpcPattern.Rpc, big_req[..]);
            assert(ok_o);
            opened = true;
        }
        if got_req && got_resp { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(got_req && got_resp);
}

fn test_irpc_span_propagation_codec_and_live() {
    var none_ctx = ip::IrpcSpanContext { .. };
    var wire_none: u8[..16] = [];
    assert(ip::encode_irpc_span_context(none_ctx, wire_none));
    assert(wire_none.len == 1 && wire_none[0] == 0);

    var idx_n: i64 = 0;
    var dec_none = ip::IrpcSpanContext { .. };
    assert(ip::decode_irpc_span_context_cursor(wire_none[..], idx_n, dec_none));
    assert(idx_n == 1 && !dec_none.present);

    var ctx = ip::IrpcSpanContext { .. };
    assert(ip::irpc_span_set(ctx, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"));
    assert(ip::irpc_span_set(ctx, "tracestate", "congo=t61rcWkgMzE"));
    var wire_some: u8[..512] = [];
    assert(ip::encode_irpc_span_context(ctx, wire_some));
    var idx_s: i64 = 0;
    var dec_some = ip::IrpcSpanContext { .. };
    assert(ip::decode_irpc_span_context_cursor(wire_some[..], idx_s, dec_some));
    assert(idx_s == wire_some.len && dec_some.present && dec_some.headers.len == 2);

    var bad_tag: u8[2] = [0x02, 0x00];
    var bad_idx: i64   = 0;
    assert(!ip::decode_irpc_span_context_cursor(bad_tag[..], bad_idx, dec_some));
    assert(bad_idx == 0 && !dec_some.present);

    // Live QUIC roundtrip with `span_propagation: true`.
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, IRPC_TEST_ALPN, ip::IRPC_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 4000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    let dial_addr = ie::endpoint_addr(router.ep);
    var cli_cid, err_d = ie::endpoint_dial(cli_ep, dial_addr, IRPC_TEST_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None);

    var srv = ip::IrpcPeer { cfg: ip::IrpcConfig { span_propagation: true, .. }, .. };
    var cli = ip::IrpcPeer { cfg: ip::IrpcConfig { span_propagation: true, .. }, .. };
    var ep_ev = ie::IrohEndpointEvent { .. };
    var srv_ev = ip::IrpcEvent { .. };
    var cli_ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    var got_tp = false;
    var got_reply = false;
    var sent_req = false;
    var tp_val: u8[..256] = [];

    for _ in 40 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ip::IRPC_HANDLER_ID && ip::irpc_poll_event(srv, ep, rev, srv_ev, pay) {
                if srv_ev.kind == ip::IrpcEventKind.Request && pay[..] == "span-req" {
                    if ip::irpc_span_get(srv.last_rx_span, "traceparent", tp_val) &&
                        tp_val[..] == "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
                        got_tp = true;
                    }
                    assert(ip::irpc_server_send_oneshot(srv, ep, srv_ev.conn_id, srv_ev.stream_id, "span-ok"));
                }
            }
        };
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ep_ev) {
            if ep_ev.kind == ie::IrohEndpointEventKind.Connected {
                cli_cid = ep_ev.conn_id;
                if !sent_req {
                    let _, ok_s = ip::irpc_client_open_with_span(
                        cli, cli_ep, cli_cid, ip::IrpcPattern.Rpc, ctx, "span-req",
                    );
                    assert(ok_s);
                    sent_req = true;
                }
            } else if ip::irpc_poll_event(cli, cli_ep, ep_ev, cli_ev, pay) {
                if cli_ev.kind == ip::IrpcEventKind.OneshotValue && pay[..] == "span-ok" {
                    got_reply = true;
                }
            }
        }
        if got_tp && got_reply { break; }
        now_ns += 5000000;
        sleep_ms(1);
    }
    assert(got_tp && got_reply);
}

fn step_lazy_pair(
    router:     ip::Router&,
    cli_ep:     ie::Endpoint&,
    srv:        ip::IrpcPeer&,
    cli:        ip::IrpcPeer&,
    lazy:       ip::IrpcLazyClient&,
    now_ns:     u64&,
    bounce_cid: u64&,
    req_count:  i64&,
    reply_n:    i64&,
) {
    var ep_ev = ie::IrohEndpointEvent { .. };
    var srv_ev = ip::IrpcEvent { .. };
    var cli_ev = ip::IrpcEvent { .. };
    var pay: u8[>..] = [];
    for _ in 4 {
        let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
            if hid == ip::IRPC_HANDLER_ID && ip::irpc_poll_event(srv, ep, rev, srv_ev, pay) {
                if srv_ev.kind == ip::IrpcEventKind.Request {
                    if pay[..] == "lazy-1" { bounce_cid = srv_ev.conn_id; }
                    assert(ip::irpc_server_send_oneshot(srv, ep, srv_ev.conn_id, srv_ev.stream_id, "lazy-ok"));
                }
            }
        };
        ie::endpoint_step(cli_ep, now_ns);
        while ie::endpoint_poll_event(cli_ep, ep_ev) {
            ip::irpc_lazy_on_event(lazy, ep_ev);
            if ip::irpc_poll_event(cli, cli_ep, ep_ev, cli_ev, pay) {
                if cli_ev.kind == ip::IrpcEventKind.OneshotValue && pay[..] == "lazy-ok" {
                    reply_n += 1;
                }
            }
        }
        if req_count == 0 {
            let _, ok1 = ip::irpc_lazy_open(lazy, cli, cli_ep, ip::IrpcPattern.Rpc, "lazy-1", now_ns);
            if ok1 { req_count = 1; }
        } else if req_count == 2 {
            let _, ok2 = ip::irpc_lazy_open(lazy, cli, cli_ep, ip::IrpcPattern.Rpc, "lazy-2", now_ns);
            if ok2 { req_count = 3; }
        }
        now_ns += 5000000;
        sleep_ms(1);
    }
}

fn test_irpc_lazy_client_reconnect() {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, IRPC_TEST_ALPN, ip::IRPC_HANDLER_ID));
    let srv_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, srv_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    var now_ns: u64 = 5000000000;
    defer ip::router_shutdown(router, now_ns);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    let dial_addr = ie::endpoint_addr(router.ep);
    var lazy, ok_init = ip::irpc_lazy_init(dial_addr, IRPC_TEST_ALPN, 4);
    assert(ok_init);
    var srv = ip::IrpcPeer { .. };
    var cli = ip::IrpcPeer { .. };
    var bounce_cid: u64 = 0;
    var req_count:  i64 = 0;
    var reply_n:    i64 = 0;

    for _ in 15 {
        step_lazy_pair(router, cli_ep, srv, cli, lazy, now_ns, bounce_cid, req_count, reply_n);
        if reply_n == 1 && bounce_cid > 0 { break; }
    }
    assert(reply_n == 1 && bounce_cid > 0);
    ie::endpoint_close_conn(router.ep, bounce_cid, 0, "bounce");
    for _ in 10 {
        step_lazy_pair(router, cli_ep, srv, cli, lazy, now_ns, bounce_cid, req_count, reply_n);
        if lazy.state == ip::IrpcLazyState.Idle { break; }
    }
    assert(lazy.state == ip::IrpcLazyState.Idle);
    req_count = 2;
    for _ in 15 {
        step_lazy_pair(router, cli_ep, srv, cli, lazy, now_ns, bounce_cid, req_count, reply_n);
        if reply_n == 2 { break; }
    }
    assert(reply_n == 2);
}

fn test_irpc_stream_reset_and_stop_sending_zero() {
    var peer = ip::IrpcPeer { .. };
    var ep = ie::Endpoint { .. };
    var out_ev = ip::IrpcEvent { .. };
    var out_pay: u8[>..] = [];

    // Register a client `Rpc` stream slot on `(conn=1, stream=0)` expecting a `Oneshot` reply.
    let sidx = ip::alloc_irpc_stream_slot(peer, 1, 0);
    assert(sidx >= 0 && sidx < peer.streams.len);
    peer.streams[sidx].is_client = true;
    peer.streams[sidx].req_parsed = true;
    peer.streams[sidx].rx_mode = ip::IrpcChannelMode.Oneshot;

    // Peer `STOP_SENDING(0)` must preserve the client's RX slot so the `Oneshot` reply still decodes.
    let stop0 = ie::IrohEndpointEvent {
        kind: ie::IrohEndpointEventKind.StreamReset, conn_id: 1, stream_id: 0, error_code: 0, ..
    };
    assert(!ip::irpc_poll_event(peer, ep, stop0, out_ev, out_pay));
    assert(ip::find_irpc_stream_slot(peer, 1, 0) >= 0);

    var frame: u8[..32] = [];
    assert(ip::encode_irpc_frame("pong", frame));
    assert(ip::irpc_feed_rx_chunk(peer, 1, 0, frame[..], true));
    assert(ip::irpc_drain_event(peer, ep, out_ev, out_pay));
    assert(out_ev.kind == ip::IrpcEventKind.OneshotValue && out_pay[..] == "pong");

    // Non-zero `RESET_STREAM(IRPC_ERR_REQUEST_DECODE_FAILED)` must clean up and emit `RequestRejected`.
    let sidx2 = ip::alloc_irpc_stream_slot(peer, 1, 4);
    assert(sidx2 >= 0 && sidx2 < peer.streams.len);
    peer.streams[sidx2].is_client = true;
    peer.streams[sidx2].req_parsed = true;
    peer.streams[sidx2].rx_mode = ip::IrpcChannelMode.Oneshot;
    let rst4 = ie::IrohEndpointEvent {
        kind:       ie::IrohEndpointEventKind.StreamReset, conn_id: 1, stream_id: 4,
        error_code: ip::IRPC_ERR_REQUEST_DECODE_FAILED, ..
    };
    assert(ip::irpc_poll_event(peer, ep, rst4, out_ev, out_pay));
    assert(out_ev.kind == ip::IrpcEventKind.RequestRejected && out_ev.stream_id == 4);
    assert(out_ev.err_code == ip::IRPC_ERR_REQUEST_DECODE_FAILED);
    assert(ip::find_irpc_stream_slot(peer, 1, 4) < 0);

    // Exercise `irpc_stop_stream_rx` and `irpc_abort_stream` cleanup on a pending stream slot.
    let sidx3 = ip::alloc_irpc_stream_slot(peer, 1, 8);
    assert(sidx3 >= 0);
    assert(!ip::irpc_stop_stream_rx(peer, ep, 1, 8, ip::IRPC_ERR_MESSAGE_DECODE_FAILED));
    assert(ip::find_irpc_stream_slot(peer, 1, 8) >= 0);
    assert(!ip::irpc_abort_stream(peer, ep, 1, 8, ip::IRPC_ERR_REQUEST_ABORTED));
    assert(ip::find_irpc_stream_slot(peer, 1, 8) < 0);
}

fn main() {
    test_irpc_error_codes_and_postcard();
    test_irpc_frame_codecs_and_adversarial();
    test_irpc_coalesced_abort_and_feed();
    test_irpc_all_six_patterns_live_quic();
    run_bad_request_mode(true);
    run_bad_request_mode(false);
    test_irpc_large_320k_streaming_live_quic();
    test_irpc_span_propagation_codec_and_live();
    test_irpc_lazy_client_reconnect();
    test_irpc_stream_reset_and_stop_sending_zero();
    print("IROH_IRPC_OK\n");
}
