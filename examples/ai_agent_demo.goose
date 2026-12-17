// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone AI orchestrator demo: ServiceDirectory selection, PeerCapToken auth,
// streaming `llm.stream` over RPK QUIC Router, and DiskBlobStore artifact roundtrip.
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace inr = iroh_net_report;
namespace ip = iroh_protocol;

struct DemoSpec {
    role:     il::AiNodeRole = il::AiNodeRole.Inference,
    models:   const u8[:]    = "",
    tools:    const u8[:]    = "",
    load:     u16            = 0,
    max_conc: u16            = 4,
    rtt_ms:   u32            = 10,
}

struct DemoClusterState {
    cli_connected: bool       = false,
    cli_cid:       u64        = 0,
    req_id:        u64        = 0,
    chunks_seen:   i64        = 0,
    stream_done:   bool       = false,
    authed_cid:    u64        = 0,
    stream_buf:    u8[..4096] = [],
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

fn make_temp_demo_dir(out_dir: u8[..256]&) -> bool {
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
    guard leaf.try_append("iroh_ai_demo_") else { return false; }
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
fn spawn_demo_worker(
    allow_id:   const ib::EndpointId&,
    mac_key:    const u8[32]&,
    out_policy: ie::PeerPolicy&,
) -> ip::Router {
    var rb = ip::RouterBuilder { .. };
    assert(ip::router_builder_accept(rb, ip::AGENT_RPC_ALPN, ip::IROH_AGENT_HANDLER_ID));
    let cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    let router, err = ip::router_spawn(rb, cfg);
    assert(err == ie::IrohEndpointError.None);
    out_policy = ie::PeerPolicy { default_allow: false, .. };
    assert(ie::peer_policy_set_required_alpn(out_policy, ip::AGENT_RPC_ALPN));
    ie::peer_policy_set_token_key(out_policy, mac_key);
    assert(ie::peer_policy_allow_peer(
        out_policy, allow_id, ie::PEER_CAP_NONE, ip::AGENT_RPC_ALPN,
    ));
    return router;
}

fn register_worker(
    dir:    il::ServiceDirectory&,
    router: const ip::Router&,
    spec:   const DemoSpec&,
    now_ms: u64,
) {
    let dial_addr = ie::endpoint_addr(router.ep);
    var info = il::endpoint_info_from_addr(dial_addr);
    var attrs = il::AiServiceAttrs {
        role:            spec.role,
        active_load:     spec.load,
        max_concurrency: spec.max_conc,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    assert(attrs.model_tags.try_set(spec.models));
    assert(attrs.tool_tags.try_set(spec.tools));
    assert(il::endpoint_info_set_ai_attrs(info, attrs));
    assert(il::service_dir_upsert(dir, info, spec.rtt_ms, true, now_ms, 60000));
}

fn find_router_peer_id(router: const ip::Router&, conn_id: u64) -> ib::EndpointId, bool {
    for i in router.conns.len {
        if router.conns[i].active && router.conns[i].conn_id == conn_id {
            return router.conns[i].remote_id, true;
        }
    }
    return ib::EndpointId { .. }, false;
}

fn handle_worker_frame(
    router:   const ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    policy:   ie::PeerPolicy&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    now_ns:   u64,
    frame:    const ip::AgentFrame&,
) {
    guard frame.kind == ip::AgentFrameKind.InvokeReq else { return; }
    let remote, ok_r = find_router_peer_id(router, conn_id);
    guard ok_r else { return; }
    let dec = ie::peer_policy_screen_stream(
        policy, remote, ie::PEER_CAP_AGENT_RPC, now_ns, frame.cap_token[..],
    );
    if dec != ie::ScreenDecision.Allow {
        let _ = ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "auth denied");
        return;
    }
    assert(frame.method[..] == ip::AGENT_METHOD_LLM_STREAM);
    assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "token-0:", false));
    assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "qwen3:", false));
    assert(ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "done", true));
}

fn handle_client_frame(st: DemoClusterState&, frame: const ip::AgentFrame&) {
    guard frame.req_id == st.req_id else { return; }
    assert(frame.kind == ip::AgentFrameKind.StreamChunk);
    assert(frame.seq == st.chunks_seen as u32);
    st.chunks_seen += 1;
    assert(st.stream_buf.try_append(frame.payload[..]));
    if frame.is_final { st.stream_done = true; }
}

fn drain_demo_worker(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    policy:   ie::PeerPolicy&,
    st:       DemoClusterState&,
    now_ns:   u64,
) {
    var d_cid: u64 = 0;
    var d_sid: u64 = 0;
    var srv_f = ip::AgentFrame { .. };
    while ip::peer_drain_frame(srv_peer, d_cid, d_sid, srv_f) {
        if d_cid == st.authed_cid {
            handle_worker_frame(router, srv_peer, policy, router.ep, d_cid, now_ns, srv_f);
        }
    }
}

fn drain_demo_client(cli_peer: ip::AgentRpcPeer&, st: DemoClusterState&) {
    var d_cid: u64 = 0;
    var d_sid: u64 = 0;
    var cli_f = ip::AgentFrame { .. };
    while ip::peer_drain_frame(cli_peer, d_cid, d_sid, cli_f) {
        handle_client_frame(st, cli_f);
    }
}

fn handle_demo_router_ev(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    policy:   ie::PeerPolicy&,
    st:       DemoClusterState&,
    now_ns:   u64,
    hid:      u32,
    ep:       ie::Endpoint&,
    rev:      const ie::IrohEndpointEvent&,
) {
    guard hid == ip::IROH_AGENT_HANDLER_ID else { return; }
    if rev.kind == ie::IrohEndpointEventKind.IncomingReady {
        let d = ie::endpoint_screen_incoming(ep, policy, rev, ie::PEER_CAP_NONE, now_ns);
        if d == ie::ScreenDecision.Allow { st.authed_cid = rev.conn_id; }
        return;
    }
    var srv_f = ip::AgentFrame { .. };
    if rev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        rev.kind == ie::IrohEndpointEventKind.AuthRejected {
        drain_demo_worker(router, srv_peer, policy, st, now_ns);
        let _ = ip::server_poll_frame(srv_peer, ep, rev, srv_f);
        return;
    }
    if ip::server_poll_frame(srv_peer, ep, rev, srv_f) && rev.conn_id == st.authed_cid {
        handle_worker_frame(router, srv_peer, policy, ep, rev.conn_id, now_ns, srv_f);
    }
    drain_demo_worker(router, srv_peer, policy, st, now_ns);
}

fn pump_demo_once(
    router:   ip::Router&,
    srv_peer: ip::AgentRpcPeer&,
    policy:   ie::PeerPolicy&,
    cli_ep:   ie::Endpoint&,
    cli_peer: ip::AgentRpcPeer&,
    st:       DemoClusterState&,
    now_ns:   u64,
) {
    var cli_f = ip::AgentFrame { .. };
    var ev = ie::IrohEndpointEvent { .. };
    let _ = ip::router_step(router, now_ns) { hid, ep, rev =>
        handle_demo_router_ev(router, srv_peer, policy, st, now_ns, hid, ep, rev);
    };
    ie::endpoint_step(cli_ep, now_ns);
    while ie::endpoint_poll_event(cli_ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected {
            st.cli_cid = ev.conn_id;
            st.cli_connected = true;
            continue;
        }
        if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
            ev.kind == ie::IrohEndpointEventKind.AuthRejected {
            drain_demo_client(cli_peer, st);
        }
        if ip::server_poll_frame(cli_peer, cli_ep, ev, cli_f) {
            handle_client_frame(st, cli_f);
        }
        drain_demo_client(cli_peer, st);
    }
}

fn verify_demo_blob_artifact(
    store_root: const u8[:],
    addr:       const ib::EndpointAddr&,
    data:       const u8[:],
) {
    var store, ok_st = iblob::disk_store_init(store_root);
    assert(ok_st);
    let hash, ok_put = iblob::disk_store_put_bytes(store, data);
    assert(ok_put);
    var col = iblob::BlobCollection { .. };
    assert(iblob::collection_add_entry(col, "llm_output.txt", hash, data.len as u64));
    var tkt_str: u8[..512] = [];
    let tkt, ok_tk = iblob::collection_create_ticket(store, col, addr, tkt_str);
    assert(ok_tk);
    let parsed_tk, ok_p = iblob::parse_blob_ticket(tkt_str[..]);
    assert(ok_p && core::ct_eq_bytes(parsed_tk.hash.bytes[..], tkt.hash.bytes[..]));
    let loaded, ok_ld = iblob::collection_store_load(store, parsed_tk.hash);
    assert(ok_ld && loaded.entries.len == 1);
    let ent = loaded.entries[0];
    let req = iblob::DiskRangeReq {
        hash:        ent.hash,
        start_chunk: 0,
        chunk_count: iblob::bao_num_chunks(ent.size_bytes),
    };
    var verified: u8[>..] = [];
    assert(iblob::disk_store_read_verified_range(store, req, verified));
    assert(verified.len == data.len && core::ct_eq_bytes(verified[..], data));
    print("Verified artifact ticket: ", tkt_str[..], "\n");
}

fn main() {
    var temp_dir: u8[..256] = [];
    assert(make_temp_demo_dir(temp_dir));
    defer cleanup_tree(temp_dir[..]);

    let cli_cfg = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cli_ep, err_c = ie::endpoint_bind(cli_cfg);
    assert(err_c == ie::IrohEndpointError.None);
    defer ie::endpoint_close(cli_ep);

    var mac_key: u8[32] = [0; 32];
    var nonce:   u8[16] = [0; 16];
    defer core::secure_zeroize_32(mac_key);
    assert(core::csprng_fill(mac_key[..]) && core::csprng_fill(nonce[..]));

    var pol_slow = ie::PeerPolicy { .. };
    var pol_fast = ie::PeerPolicy { .. };
    defer ie::peer_policy_clear_token_key(pol_slow);
    defer ie::peer_policy_clear_token_key(pol_fast);
    var now_ns = wall_now_ns();
    var r_slow = spawn_demo_worker(cli_ep.local_id, mac_key, pol_slow);
    var r_fast = spawn_demo_worker(cli_ep.local_id, mac_key, pol_fast);
    defer ip::router_shutdown(r_slow, now_ns);
    defer ip::router_shutdown(r_fast, now_ns);

    var dir = il::ServiceDirectory { .. };
    let now_ms = il::service_dir_now_ms();
    let s_slow = DemoSpec { models: "qwen3-32b", load: 7, max_conc: 8, rtt_ms: 48, .. };
    let s_fast = DemoSpec { models: "qwen3-32b,bge-m3", load: 1, max_conc: 8, rtt_ms: 6, .. };
    register_worker(dir, r_slow, s_slow, now_ms);
    register_worker(dir, r_fast, s_fast, now_ms);

    var q = il::ServiceQuery { role: il::AiNodeRole.Inference, min_headroom: 1, .. };
    assert(q.model_tag.try_set("qwen3-32b"));
    let rep = inr::NetReport { .. };
    let best, ok_sel = il::service_dir_select(dir, q, rep, now_ms, 0);
    assert(ok_sel && core::ct_eq_bytes(best.endpoint_id.bytes[..], r_fast.ep.local_id.bytes[..]));

    let exp_ns = now_ns + ms_to_ns_u64(30000);
    let tok, ok_t = ie::issue_peer_cap_token(
        mac_key, best.endpoint_id, cli_ep.local_id, now_ns, exp_ns, ie::PEER_CAP_AGENT_RPC, nonce,
    );
    assert(ok_t);
    var tok_wire: u8[..256] = [];
    defer core::secure_zeroize_slice(tok_wire[..]);
    assert(ie::encode_peer_cap_token(tok, tok_wire));

    let cid, err_d = ie::endpoint_dial(cli_ep, best.addr, ip::AGENT_RPC_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid > 0);
    var srv_peer = ip::AgentRpcPeer { .. };
    var cli_peer = ip::AgentRpcPeer { .. };
    var st = DemoClusterState { cli_cid: cid, .. };
    for _ in 60 {
        now_ns += 5000000;
        pump_demo_once(r_fast, srv_peer, pol_fast, cli_ep, cli_peer, st, now_ns);
        if st.cli_connected { break; }
        sleep_ms(1);
    }
    assert(st.cli_connected);
    let empty_t = iblob::BlobTicket { .. };
    let rid, _, ok_i = ip::client_invoke(
        cli_peer, cli_ep, cid, ip::AGENT_METHOD_LLM_STREAM, tok_wire[..], "hello", false, empty_t,
    );
    assert(ok_i);
    st.req_id = rid;
    for _ in 80 {
        now_ns += 5000000;
        pump_demo_once(r_fast, srv_peer, pol_fast, cli_ep, cli_peer, st, now_ns);
        if st.stream_done { break; }
        sleep_ms(1);
    }
    assert(st.stream_done && st.chunks_seen == 3);
    assert(st.stream_buf[..] == "token-0:qwen3:done");
    verify_demo_blob_artifact(temp_dir[..], best.addr, st.stream_buf[..]);
    print("AI_AGENT_DEMO_OK\n");
}
