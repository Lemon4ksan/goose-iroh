// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// E2E verification of integrated AI agent host, auth, discovery, streaming, and blobs.
// RUN: goose build --offline -O2 -o %t.agentd.exe %S/../../apps/iroh_agentd.goose
// RUN: goose build --offline -O2 -o %t.exe %s
// RUN: %t.agentd.exe --help | %FileCheck %s --prefix AHELP
// RUN: %t.agentd.exe doctor | %FileCheck %s --prefix ADOC
// RUN: %not %t.agentd.exe unknown-cmd
// RUN: %not %t.agentd.exe doctor --unknown-flag
// RUN: %t.exe | %FileCheck %s
// AHELP: Usage: iroh_agentd
// ADOC: AGENTD_DOCTOR_OK
// CHECK: IROH_AGENTD_OK

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "../..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace inr = iroh_net_report;
namespace ip = iroh_protocol;

struct AuthedConn {
    active:    bool           = false,
    conn_id:   u64            = 0,
    remote_id: ib::EndpointId = ib::EndpointId { .. },
}

struct TestHostState {
    policy:         ie::PeerPolicy       = ie::PeerPolicy { .. },
    store:          iblob::DiskBlobStore = iblob::DiskBlobStore { .. },
    dial_addr:      ib::EndpointAddr     = ib::EndpointAddr { .. },
    authed:         AuthedConn[..32]     = [],
    rejected_conns: i64                  = 0,
    rejected_reqs:  i64                  = 0,
    handled_reqs:   i64                  = 0,
    now_ns:         u64                  = 1000000000,
}

struct TestCliState {
    connected:     bool              = false,
    closed:        bool              = false,
    conn_id:       u64               = 0,
    stream_req_id: u64               = 0,
    a11y_req_id:   u64               = 0,
    err_req_id:    u64               = 0,
    stream_chunks: i64               = 0,
    stream_final:  bool              = false,
    stream_buf:    u8[..512]         = [],
    a11y_ok:       bool              = false,
    a11y_ticket:   iblob::BlobTicket = iblob::BlobTicket { .. },
    err_seen:      bool              = false,
    err_msg:       u8[..128]         = [],
}

fn ms_to_ns_u64(ms: u32) -> u64 {
    let ns_i64: i64 = (ms as i64) * 1000000;
    return ns_i64 as u64;
}

fn wall_now_ns() -> u64 {
    let ms: i64 = core::unix_milli(core::now());
    if ms <= 0 { return 1000000000; }
    let ns: i64 = ms * 1000000;
    return ns as u64;
}

fn join_path_clean(base: const u8[:], child: const u8[:], out: u8[>..]&) {
    out.clear();
    for i in base.len {
        let ch = if base[i] == '\\' { '/' } else { base[i] };
        out.push(ch);
    }
    while out.len > 1 && out[out.len - 1] == '/' {
        out.resize(out.len - 1);
    }
    if out.len > 0 && out[out.len - 1] != '/' {
        out.push('/');
    }
    out.append(child);
}

fn process_dir_listing(
    cur:          const u8[:],
    listing:      const u8[:],
    child:        u8[>..]&,
    queue_buf:    u8[>..]&,
    queue_starts: i64[>..]&,
    queue_lens:   i64[>..]&,
) {
    var pos: i64 = 0;
    for i in listing.len {
        if listing[i] != '\n' { continue; }
        let name = listing[pos..i];
        pos = i + 1;
        if name.len == 0 { continue; }
        join_path_clean(cur, name, child);
        if is_dir(child[..]) {
            queue_starts.push(queue_buf.len);
            queue_lens.push(child.len);
            queue_buf.append(child[..]);
        } else {
            let _ = delete_file(child[..]);
        }
    }
}

fn cleanup_tree(root: const u8[:]) {
    if !is_dir(root) {
        if file_exists(root) { let _ = delete_file(root); }
        return;
    }
    var queue_buf:    u8[>..]  = [];
    var queue_starts: i64[>..] = [0];
    var queue_lens:   i64[>..] = [root.len];
    queue_buf.append(root);
    var listing: u8[>..] = [];
    var child:   u8[>..] = [];
    var idx:     i64     = 0;
    while idx < queue_starts.len {
        let s = queue_starts[idx];
        let e = s + queue_lens[idx];
        listing.clear();
        if list_dir(queue_buf[s..e], listing) {
            process_dir_listing(
                queue_buf[s..e], listing[..], child, queue_buf, queue_starts, queue_lens,
            );
        }
        idx += 1;
    }
    var r = queue_starts.len - 1;
    while r >= 0 {
        let s = queue_starts[r];
        let _ = delete_dir(queue_buf[s..s + queue_lens[r]]);
        r -= 1;
    }
}
fn make_temp_test_dir(out_dir: u8[..256]&) -> bool {
    out_dir.clear();
    var tmp_base: u8[>..] = [];
    if !env("TEMP", tmp_base) {
        tmp_base.clear();
        if !env("TMPDIR", tmp_base) {
            tmp_base.clear();
            tmp_base.append(".lit/cache");
        }
    }
    var rnd: u8[8] = [0; 8];
    guard core::csprng_fill(rnd[..]) else { return false; }
    var leaf: u8[..40] = [];
    guard leaf.try_append("iroh_agentd_lit_") else { return false; }
    for i in 8 {
        core::format_u8_hex(rnd[i], leaf, false);
    }
    var joined: u8[>..] = [];
    join_path_clean(tmp_base[..], leaf[..], joined);
    guard joined.len <= 256 && iblob::validate_disk_root(joined[..]) else { return false; }
    guard out_dir.try_set(joined[..]) else { return false; }
    cleanup_tree(out_dir[..]);
    return make_dir(out_dir[..]);
}

fn spawn_test_host(
    store_root: const u8[:],
    allow_id:   const ib::EndpointId&,
    mac_key:    const u8[32]&,
    now_ns:     u64,
) -> ip::Router, TestHostState {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, ip::AGENT_RPC_ALPN, ip::IROH_AGENT_HANDLER_ID));
    let cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var router, err_r = ip::router_spawn(rb, cfg);
    assert(err_r == ie::IrohEndpointError.None);
    let store, ok_st = iblob::disk_store_init(store_root);
    assert(ok_st);
    var policy = ie::PeerPolicy { default_allow: false, .. };
    assert(ie::peer_policy_set_required_alpn(policy, ip::AGENT_RPC_ALPN));
    ie::peer_policy_set_token_key(policy, mac_key);
    assert(ie::peer_policy_allow_peer(policy, allow_id, ie::PEER_CAP_NONE, ip::AGENT_RPC_ALPN));
    let st = TestHostState {
        policy:    policy,
        store:     store,
        dial_addr: ie::endpoint_addr(router.ep),
        now_ns:    now_ns,
        ..
    };
    return router, st;
}

fn host_record_conn(h: TestHostState&, conn_id: u64, remote_id: const ib::EndpointId&) -> bool {
    for i in h.authed.len {
        if h.authed[i].active && h.authed[i].conn_id == conn_id {
            h.authed[i].remote_id = remote_id;
            return true;
        }
    }
    return h.authed.try_push(AuthedConn {
        active:    true,
        conn_id:   conn_id,
        remote_id: remote_id,
    });
}

fn host_lookup_conn(h: const TestHostState&, conn_id: u64) -> ib::EndpointId, bool {
    for i in h.authed.len {
        if h.authed[i].active && h.authed[i].conn_id == conn_id {
            return h.authed[i].remote_id, true;
        }
    }
    return ib::EndpointId { .. }, false;
}

fn host_drop_conn(h: TestHostState&, conn_id: u64) {
    for i in h.authed.len {
        if h.authed[i].active && h.authed[i].conn_id == conn_id {
            h.authed[i] = AuthedConn { .. };
        }
    }
}

fn host_send_a11y_snapshot(
    h:        TestHostState&,
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    req_id:   u64,
) {
    var payload: u8[..2048] = [];
    assert(payload.try_append("{\"bridge\":\"anser-m4\",\"role\":\"RootWebArea\",\"nodes\":["));
    for i in 48 {
        if i > 0 { assert(payload.try_push(',')); }
        assert(payload.try_append("{\"role\":\"button\",\"name\":\"ok\"}"));
    }
    assert(payload.try_append("]}"));
    assert(payload.len > 1024);

    let hash, ok_put = iblob::disk_store_put_bytes(h.store, payload[..]);
    assert(ok_put);
    var col = iblob::BlobCollection { .. };
    assert(iblob::collection_add_entry(col, "a11y_snapshot.json", hash, payload.len as u64));
    var tkt_str: u8[..512] = [];
    let tkt, ok_tk = iblob::collection_create_ticket(h.store, col, h.dial_addr, tkt_str);
    assert(ok_tk);
    assert(ip::send_resp(srv_peer, ep, conn_id, req_id, "a11y-ready", true, tkt));
}

fn host_handle_frame(
    h:        TestHostState&,
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    frame:    const ip::AgentFrame&,
) {
    guard frame.kind == ip::AgentFrameKind.InvokeReq else { return; }
    let remote, ok_a = host_lookup_conn(h, conn_id);
    guard ok_a else { return; }
    let ok_m = ip::is_canonical_agent_method(frame.method[..]);
    let req_cap = if ok_m && frame.method[..] == ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT {
        ie::PEER_CAP_AGENT_RPC | ie::PEER_CAP_BROWSER_CTRL
    } else {
        ie::PEER_CAP_AGENT_RPC
    };
    let dec = ie::peer_policy_screen_stream(
        h.policy, remote, req_cap, h.now_ns, frame.cap_token[..],
    );
    if dec != ie::ScreenDecision.Allow {
        h.rejected_reqs += 1;
        let _ = ip::send_error_resp(
            srv_peer, ep, conn_id, frame.req_id, ie::screen_decision_reason(dec),
        );
        return;
    }
    if !ok_m {
        h.rejected_reqs += 1;
        let _ = ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "unknown method");
        return;
    }
    if frame.method[..] == ip::AGENT_METHOD_LLM_STREAM {
        assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "tok-0", false));
        assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "tok-1", false));
        assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "tok-2", true));
        h.handled_reqs += 1;
        return;
    }
    if frame.method[..] == ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT {
        host_send_a11y_snapshot(h, srv_peer, ep, conn_id, frame.req_id);
        h.handled_reqs += 1;
    }
}

fn drain_test_host(h: TestHostState&, srv_peer: ip::AgentRpcPeer&, ep: ie::Endpoint&) {
    var d_cid: u64 = 0;
    var d_sid: u64 = 0;
    var srv_f = ip::AgentFrame { .. };
    while ip::peer_drain_frame(srv_peer, d_cid, d_sid, srv_f) {
        host_handle_frame(h, srv_peer, ep, d_cid, srv_f);
    }
}

fn host_handle_router_ev(
    h:        TestHostState&,
    srv_peer: ip::AgentRpcPeer&,
    hid:      u32,
    ep:       ie::Endpoint&,
    rev:      const ie::IrohEndpointEvent&,
) {
    guard hid == ip::IROH_AGENT_HANDLER_ID else { return; }
    if rev.kind == ie::IrohEndpointEventKind.IncomingReady {
        let dec = ie::endpoint_screen_incoming(
            ep, h.policy, rev, ie::PEER_CAP_NONE, h.now_ns, "",
        );
        if dec == ie::ScreenDecision.Allow {
            assert(host_record_conn(h, rev.conn_id, rev.remote_id));
        } else {
            h.rejected_conns += 1;
        }
        return;
    }
    var srv_f = ip::AgentFrame { .. };
    if rev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        rev.kind == ie::IrohEndpointEventKind.AuthRejected {
        drain_test_host(h, srv_peer, ep);
        let _ = ip::server_poll_frame(srv_peer, ep, rev, srv_f);
        host_drop_conn(h, rev.conn_id);
        return;
    }
    if ip::server_poll_frame(srv_peer, ep, rev, srv_f) {
        host_handle_frame(h, srv_peer, ep, rev.conn_id, srv_f);
    }
    drain_test_host(h, srv_peer, ep);
}

fn cli_handle_frame(st: TestCliState&, frame: const ip::AgentFrame&) {
    if frame.kind == ip::AgentFrameKind.StreamChunk && frame.req_id == st.stream_req_id {
        assert(frame.seq == st.stream_chunks as u32);
        st.stream_chunks += 1;
        assert(st.stream_buf.try_append(frame.payload[..]));
        if frame.is_final { st.stream_final = true; }
        return;
    }
    if frame.kind == ip::AgentFrameKind.InvokeResp && frame.req_id == st.a11y_req_id {
        st.a11y_ok = frame.is_final && frame.has_ticket && frame.payload[..] == "a11y-ready";
        st.a11y_ticket = frame.ticket;
        return;
    }
    if frame.kind == ip::AgentFrameKind.ErrorResp && frame.req_id == st.err_req_id {
        st.err_seen = frame.is_final;
        let _ = st.err_msg.try_set(frame.payload[..]);
    }
}

fn drain_test_cli(cli_peer: ip::AgentRpcPeer&, st: TestCliState&) {
    var d_cid: u64 = 0;
    var d_sid: u64 = 0;
    var cli_f = ip::AgentFrame { .. };
    while ip::peer_drain_frame(cli_peer, d_cid, d_sid, cli_f) {
        cli_handle_frame(st, cli_f);
    }
}

fn step_host_and_cli(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    h:        TestHostState&,
    cli_ep:   ie::Endpoint&,
    cli_peer: ip::AgentRpcPeer&,
    st:       TestCliState&,
    now_ns:   u64&,
) {
    now_ns += 5000000;
    h.now_ns = now_ns;
    let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
        host_handle_router_ev(h, srv_peer, hid, ep, rev);
    };
    drain_test_host(h, srv_peer, router.ep);
    ie::endpoint_step(cli_ep, now_ns);
    var ev = ie::IrohEndpointEvent { .. };
    var cli_f = ip::AgentFrame { .. };
    while ie::endpoint_poll_event(cli_ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected {
            st.conn_id = ev.conn_id;
            st.connected = true;
            continue;
        }
        if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
            ev.kind == ie::IrohEndpointEventKind.AuthRejected {
            drain_test_cli(cli_peer, st);
            st.closed = true;
            let _ = ip::server_poll_frame(cli_peer, cli_ep, ev, cli_f);
            continue;
        }
        if ip::server_poll_frame(cli_peer, cli_ep, ev, cli_f) {
            cli_handle_frame(st, cli_f);
        }
        drain_test_cli(cli_peer, st);
    }
    sleep_ms(1);
}

fn mint_wire_token(
    mac_key:  const u8[32]&,
    issuer:   const ib::EndpointId&,
    subject:  const ib::EndpointId&,
    issued:   u64,
    expires:  u64,
    cap_mask: u32,
    out_wire: u8[..256]&,
) {
    out_wire.clear();
    var nonce: u8[16] = [0; 16];
    assert(core::csprng_fill(nonce[..]));
    let tok, ok = ie::issue_peer_cap_token(
        mac_key, issuer, subject, issued, expires, cap_mask, nonce,
    );
    assert(ok);
    assert(ie::encode_peer_cap_token(tok, out_wire));
}

fn test_unauthorized_peer_rejection(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    h:        TestHostState&,
    now_ns:   u64&,
) {
    let rogue_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var rogue_ep, err_r = ie::endpoint_bind(rogue_cfg);
    assert(err_r == ie::IrohEndpointError.None);
    defer ie::endpoint_close(rogue_ep);

    let cid, err_d = ie::endpoint_dial(rogue_ep, h.dial_addr, ip::AGENT_RPC_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid > 0);
    var rogue_peer = ip::AgentRpcPeer { .. };
    var st = TestCliState { conn_id: cid, .. };
    for _ in 60 {
        step_host_and_cli(router, srv_peer, h, rogue_ep, rogue_peer, st, now_ns);
        if h.rejected_conns > 0 && st.closed { break; }
    }
    assert(h.rejected_conns >= 1 && st.closed);
    assert(h.authed.len == 0);
}

fn expect_invoke_error(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    h:        TestHostState&,
    cli_ep:   ie::Endpoint&,
    cli_p:    ip::AgentRpcPeer&,
    st:       TestCliState&,
    method:   const u8[:],
    tok:      const u8[:],
    now_ns:   u64&,
    want_ms:  const u8[:],
) {
    let empty_t = iblob::BlobTicket { .. };
    let prev_rej = h.rejected_reqs;
    st.err_seen = false;
    st.err_msg.clear();
    let rid, _, ok_i = ip::client_invoke(
        cli_p, cli_ep, st.conn_id, method, tok, "{}", false, empty_t,
    );
    assert(ok_i);
    st.err_req_id = rid;
    for _ in 60 {
        step_host_and_cli(router, srv_peer, h, cli_ep, cli_p, st, now_ns);
        if st.err_seen { break; }
    }
    assert(st.err_seen && st.err_msg[..] == want_ms);
    assert(h.rejected_reqs == prev_rej + 1);
}

fn test_token_rejections(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    h:        TestHostState&,
    cli_ep:   ie::Endpoint&,
    mac_key:  const u8[32]&,
    now_ns:   u64&,
) {
    let cid, err_d = ie::endpoint_dial(cli_ep, h.dial_addr, ip::AGENT_RPC_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid > 0);
    var cli_p = ip::AgentRpcPeer { .. };
    var st = TestCliState { conn_id: cid, .. };
    for _ in 60 {
        step_host_and_cli(router, srv_peer, h, cli_ep, cli_p, st, now_ns);
        if st.connected { break; }
    }
    assert(st.connected);

    var tok_exp: u8[..256] = [];
    defer core::secure_zeroize_slice(tok_exp[..]);
    let t_iss = if now_ns > ms_to_ns_u64(5000) { now_ns - ms_to_ns_u64(5000) } else { 1000 };
    let t_exp = t_iss + ms_to_ns_u64(1000);
    mint_wire_token(
        mac_key, h.dial_addr.id, cli_ep.local_id, t_iss, t_exp, ie::PEER_CAP_AGENT_RPC, tok_exp,
    );
    expect_invoke_error(
        router, srv_peer, h, cli_ep, cli_p, st,
        ip::AGENT_METHOD_LLM_STREAM, tok_exp[..], now_ns, "peer unauthorized",
    );

    var tok_bad: u8[..256] = [];
    defer core::secure_zeroize_slice(tok_bad[..]);
    mint_wire_token(
        mac_key, h.dial_addr.id, cli_ep.local_id, now_ns, now_ns + ms_to_ns_u64(30000),
        ie::PEER_CAP_AGENT_RPC, tok_bad,
    );
    tok_bad[tok_bad.len - 1] = tok_bad[tok_bad.len - 1] ^ 0xFF;
    expect_invoke_error(
        router, srv_peer, h, cli_ep, cli_p, st,
        ip::AGENT_METHOD_LLM_STREAM, tok_bad[..], now_ns, "peer unauthorized",
    );

    // Unknown method must fail auth/cap screening before revealing unknown-method error.
    expect_invoke_error(
        router, srv_peer, h, cli_ep, cli_p, st,
        "bogus.probe", "", now_ns, "missing capability",
    );
    expect_invoke_error(
        router, srv_peer, h, cli_ep, cli_p, st,
        "bogus.probe", tok_bad[..], now_ns, "peer unauthorized",
    );

    var tok_low: u8[..256] = [];
    defer core::secure_zeroize_slice(tok_low[..]);
    mint_wire_token(
        mac_key, h.dial_addr.id, cli_ep.local_id, now_ns, now_ns + ms_to_ns_u64(30000),
        ie::PEER_CAP_AGENT_RPC, tok_low,
    );
    expect_invoke_error(
        router, srv_peer, h, cli_ep, cli_p, st,
        ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT, tok_low[..], now_ns, "missing capability",
    );
    expect_invoke_error(
        router, srv_peer, h, cli_ep, cli_p, st,
        "bogus.probe", tok_low[..], now_ns, "unknown method",
    );
}

fn register_host_in_dir(
    dir:    il::ServiceDirectory&,
    h:      const TestHostState&,
    load:   u16,
    rtt_ms: u32,
    now_ms: u64,
) {
    var info = il::endpoint_info_from_addr(h.dial_addr);
    var attrs = il::AiServiceAttrs {
        role:            il::AiNodeRole.BrowserRunner,
        active_load:     load,
        max_concurrency: 8,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    assert(attrs.model_tags.try_set("qwen3-32b"));
    assert(attrs.tool_tags.try_set("anser-a11y,anser-shot"));
    assert(il::endpoint_info_set_ai_attrs(info, attrs));
    assert(il::service_dir_upsert(dir, info, rtt_ms, true, now_ms, 60000));
}

fn verify_a11y_attachment(store: const iblob::DiskBlobStore&, tkt: const iblob::BlobTicket&) {
    var tkt_str: u8[..512] = [];
    assert(iblob::format_blob_ticket(tkt, tkt_str));
    let parsed, ok_p = iblob::parse_blob_ticket(tkt_str[..]);
    assert(ok_p && parsed.format == iblob::BlobFormat.HashSeq);
    assert(core::ct_eq_bytes(parsed.hash.bytes[..], tkt.hash.bytes[..]));

    let loaded, ok_ld = iblob::collection_store_load(store, parsed.hash);
    assert(ok_ld && loaded.entries.len == 1);
    let ent = loaded.entries[0];
    assert(ent.name[..] == "a11y_snapshot.json" && ent.size_bytes > 1024);

    let req = iblob::DiskRangeReq {
        hash:        ent.hash,
        start_chunk: 0,
        chunk_count: iblob::bao_num_chunks(ent.size_bytes),
    };
    var data: u8[>..] = [];
    assert(iblob::disk_store_read_verified_range(store, req, data));
    assert(data.len == (ent.size_bytes as i64));
    let prefix = "{\"bridge\":\"anser-m4\",";
    assert(data.len >= prefix.len && data[..prefix.len] == prefix);
}

fn test_service_dir_stream_and_a11y(
    temp_root: const u8[:],
    mac_key:   const u8[32]&,
    now_ns:    u64&,
) {
    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var s1_dir: u8[>..] = [];
    var s2_dir: u8[>..] = [];
    join_path_clean(temp_root, "node_slow", s1_dir);
    join_path_clean(temp_root, "node_fast", s2_dir);

    var r_slow, h_slow = spawn_test_host(s1_dir[..], cli_ep.local_id, mac_key, now_ns);
    var r_fast, h_fast = spawn_test_host(s2_dir[..], cli_ep.local_id, mac_key, now_ns);
    defer ie::peer_policy_clear_token_key(h_slow.policy);
    defer ie::peer_policy_clear_token_key(h_fast.policy);
    var sp_slow = ip::AgentRpcPeer { .. };
    var sp_fast = ip::AgentRpcPeer { .. };
    defer ip::router_shutdown(r_slow, now_ns);
    defer ip::router_shutdown(r_fast, now_ns);

    test_unauthorized_peer_rejection(r_slow, sp_slow, h_slow, now_ns);
    test_token_rejections(r_slow, sp_slow, h_slow, cli_ep, mac_key, now_ns);

    var dir = il::ServiceDirectory { .. };
    let now_ms = il::service_dir_now_ms();
    register_host_in_dir(dir, h_slow, 7, 42, now_ms);
    register_host_in_dir(dir, h_fast, 1, 5, now_ms);

    var q = il::ServiceQuery { role: il::AiNodeRole.BrowserRunner, min_headroom: 1, .. };
    assert(q.tool_tag.try_set("anser-a11y"));
    let rep = inr::NetReport { .. };
    let best, ok_sel = il::service_dir_select(dir, q, rep, now_ms, 0);
    assert(ok_sel && core::ct_eq_bytes(best.endpoint_id.bytes[..], h_fast.dial_addr.id.bytes[..]));

    var tok_wire: u8[..256] = [];
    defer core::secure_zeroize_slice(tok_wire[..]);
    let full_caps = ie::PEER_CAP_AGENT_RPC | ie::PEER_CAP_BROWSER_CTRL | ie::PEER_CAP_BLOBS;
    mint_wire_token(
        mac_key, best.endpoint_id, cli_ep.local_id,
        now_ns, now_ns + ms_to_ns_u64(30000), full_caps, tok_wire,
    );

    let cid, err_d = ie::endpoint_dial(cli_ep, best.addr, ip::AGENT_RPC_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid > 0);
    var cli_p = ip::AgentRpcPeer { .. };
    var st = TestCliState { conn_id: cid, .. };
    for _ in 60 {
        step_host_and_cli(r_fast, sp_fast, h_fast, cli_ep, cli_p, st, now_ns);
        if st.connected { break; }
    }
    assert(st.connected);

    let empty_t = iblob::BlobTicket { .. };
    let r_llm, _, ok_l = ip::client_invoke(
        cli_p, cli_ep, cid, ip::AGENT_METHOD_LLM_STREAM, tok_wire[..], "hi", false, empty_t,
    );
    let r_a11y, _, ok_a = ip::client_invoke(
        cli_p, cli_ep, cid, ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT,
        tok_wire[..], "https://example.invalid", false, empty_t,
    );
    assert(ok_l && ok_a);
    st.stream_req_id = r_llm;
    st.a11y_req_id = r_a11y;
    for _ in 80 {
        step_host_and_cli(r_fast, sp_fast, h_fast, cli_ep, cli_p, st, now_ns);
        if st.stream_final && st.a11y_ok { break; }
    }
    assert(st.stream_final && st.stream_chunks == 3);
    assert(st.stream_buf[..] == "tok-0tok-1tok-2");
    assert(st.a11y_ok && h_fast.handled_reqs == 2);
    verify_a11y_attachment(h_fast.store, st.a11y_ticket);
}

fn test_cleanup_and_conn_edges() {
    var root: u8[..256] = [];
    assert(make_temp_test_dir(root));

    var sub_a: u8[>..] = [];
    join_path_clean(root[..], "sub", sub_a);
    assert(make_dir(sub_a[..]));
    var sub_b: u8[>..] = [];
    join_path_clean(sub_a[..], "deep", sub_b);
    assert(make_dir(sub_b[..]));
    var fpath: u8[>..] = [];
    join_path_clean(sub_b[..], "leaf.txt", fpath);
    assert(write_file(fpath[..], "leaf"));
    assert(file_exists(fpath[..]));

    // cleanup_tree handles nested subdirs, direct files, and non-existent paths.
    cleanup_tree(root[..]);
    assert(!is_dir(root[..]) && !file_exists(fpath[..]));
    cleanup_tree(root[..]);

    var single_f: u8[..256] = [];
    assert(make_temp_test_dir(single_f));
    var f_only: u8[>..] = [];
    join_path_clean(single_f[..], "solo.bin", f_only);
    assert(write_file(f_only[..], "123"));
    cleanup_tree(f_only[..]);
    assert(!file_exists(f_only[..]));
    cleanup_tree(single_f[..]);

    var hs = TestHostState { .. };
    let _, missing_ok = host_lookup_conn(hs, 999);
    assert(!missing_ok);
    host_drop_conn(hs, 999);
}

fn main() {
    var temp_root: u8[..256] = [];
    assert(make_temp_test_dir(temp_root));

    var mac_key: u8[32] = [0; 32];
    defer core::secure_zeroize_32(mac_key);
    assert(core::csprng_fill(mac_key[..]));

    var now_ns = wall_now_ns();
    test_service_dir_stream_and_a11y(temp_root[..], mac_key, now_ns);
    test_cleanup_and_conn_edges();

    cleanup_tree(temp_root[..]);
    assert(!is_dir(temp_root[..]));
    print("IROH_AGENTD_OK\n");
}
