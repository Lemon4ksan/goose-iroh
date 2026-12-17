// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Integrated AI Agent & Remote `anser` Host CLI (`doctor`, `serve`, `call`).
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace ib = iroh_base;
namespace iblob = iroh_blobs;
namespace ie = iroh_endpoint;
namespace il = iroh_lookup;
namespace ip = iroh_protocol;

const AGENTD_VERSION:     const u8[:] = "iroh-agentd 0.1.0\n";
const AGENTD_DEFAULT_CAP: u32         =
    ie::PEER_CAP_BLOBS | ie::PEER_CAP_AGENT_RPC | ie::PEER_CAP_BROWSER_CTRL;
const AGENTD_MAX_ALLOW:      i64 = 64;
const AGENTD_MAX_CONNS_SLOT: i64 = 64;
const AGENTD_FLUSH_TICKS:    i64 = 25;

enum AgentdCmd {
    Help,
    Version,
    Doctor,
    Serve,
    Call,
}

struct AgentdConfig {
    cmd:            AgentdCmd            = AgentdCmd.Help,
    bind_ip:        u8[..64]             = "127.0.0.1",
    bind_port:      u16                  = 0,
    store_dir:      u8[..256]            = [],
    secret_hex:     u8[..64]             = [],
    has_secret:     bool                 = false,
    token_key_hex:  u8[..64]             = [],
    has_token_key:  bool                 = false,
    token_hex:      u8[..1024]           = [],
    has_token_hex:  bool                 = false,
    allow_peers:    ib::EndpointId[..64] = [],
    addr_ticket:    u8[..2048]           = [],
    peer_z32:       u8[..128]            = [],
    method:         u8[..96]             = "agent.ping",
    payload:        u8[..4096]           = "{}",
    cap_mask:       u32                  = AGENTD_DEFAULT_CAP,
    ttl_ms:         u32                  = 60000,
    timeout_ms:     u32                  = 10000,
    rate_window_ms: u32                  = 1000,
    max_conns:      u32                  = 32,
    max_streams:    u32                  = 128,
    max_reqs:       i64                  = 0,
    max_ticks:      i64                  = 0,
}

struct AuthedConnEntry {
    active:    bool           = false,
    conn_id:   u64            = 0,
    remote_id: ib::EndpointId = ib::EndpointId { .. },
}

struct AgentdServeState {
    policy:       ie::PeerPolicy        = ie::PeerPolicy { .. },
    store:        iblob::DiskBlobStore  = iblob::DiskBlobStore { .. },
    dial_addr:    ib::EndpointAddr      = ib::EndpointAddr { .. },
    authed_conns: AuthedConnEntry[..64] = [],
    handled_reqs: i64                   = 0,
    rejected:     i64                   = 0,
    now_ns:       u64                   = 1000000000,
}

struct CallState {
    connected:     bool                 = false,
    done:          bool                 = false,
    failed:        bool                 = false,
    req_id:        u64                  = 0,
    conn_id:       u64                  = 0,
    chunks_seen:   i64                  = 0,
    ticket_ok:     bool                 = false,
    has_ticket:    bool                 = false,
    has_store_chk: bool                 = false,
    store:         iblob::DiskBlobStore = iblob::DiskBlobStore { .. },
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

fn advance_wall_ns(prev_ns: u64) -> u64 {
    let cur = wall_now_ns();
    if cur > prev_ns { return cur; }
    return prev_ns + 1000;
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
        if pos <= i {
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
        } else {
            pos = i + 1;
        }
    }
}

// Returns a bounded directory path slice from `(queue_buf, s, len)`.
//
// Example:
//   queued_dir_path("/tmp/a", 0, 4) -> ("/tmp", true)
fn queued_dir_path(queue_buf: const u8[:], s: i64, len: i64) -> const u8[:], bool {
    guard s >= 0 && len >= 0 && s <= queue_buf.len else { return "", false; }
    let tail = queue_buf[s..];
    guard len <= tail.len else { return "", false; }
    return tail[..len], true;
}

fn walk_cleanup_queue(
    queue_buf:    u8[>..]&,
    queue_starts: i64[>..]&,
    queue_lens:   i64[>..]&,
) {
    var listing: u8[>..] = [];
    var child:   u8[>..] = [];
    var idx:     i64     = 0;
    while true {
        guard idx < queue_starts.len && idx < queue_lens.len else { break; }
        let path_slice, ok = queued_dir_path(queue_buf[..], queue_starts[idx], queue_lens[idx]);
        idx += 1;
        guard ok else { continue; }
        listing.clear();
        guard list_dir(path_slice, listing) else { continue; }
        process_dir_listing(path_slice, listing[..], child, queue_buf, queue_starts, queue_lens);
    }
}

fn delete_cleanup_queue(
    queue_buf:    const u8[:],
    queue_starts: const i64[:],
    queue_lens:   const i64[:],
) {
    let n = min(queue_starts.len, queue_lens.len);
    for rev in n {
        let cur = n - 1 - rev;
        guard cur >= 0 && cur < queue_starts.len && cur < queue_lens.len else { continue; }
        let path_slice, ok = queued_dir_path(queue_buf, queue_starts[cur], queue_lens[cur]);
        if ok { let _ = delete_dir(path_slice); }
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
    walk_cleanup_queue(queue_buf, queue_starts, queue_lens);
    delete_cleanup_queue(queue_buf[..], queue_starts[..], queue_lens[..]);
}

fn make_temp_store_dir(prefix: const u8[:], out_dir: u8[..256]&) -> bool {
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
    var leaf: u8[..48] = [];
    guard leaf.try_append(prefix) else { return false; }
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

// Decodes an even-length hexadecimal string into `out`, restoring `out` on failure.
//
// Example:
//   decode_hex_slice("deadbeef", out) -> appends [0xDE, 0xAD, 0xBE, 0xEF], returns true
fn decode_hex_slice<B>(hex_str: const u8[:], out: B&) -> bool {
    guard hex_str.len > 0 && (hex_str.len & 1) == 0 else { return false; }
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    let pairs = hex_str.len / 2;
    for i in pairs {
        let off = i * 2;
        guard off >= 0 && off + 2 <= hex_str.len else { return false; }
        let b, ok = core::parse_u8_hex(hex_str[off..off + 2]);
        guard ok && out.try_push(b) else { return false; }
    }
    committed = true;
    return true;
}

// Decodes exactly 64 hex chars into a 32-byte fixed array.
//
// Example:
//   decode_hex_32("0000...00") -> ([0; 32], true)
fn decode_hex_32(hex_str: const u8[:]) -> u8[32], bool {
    var arr: u8[32]   = [0; 32];
    var buf: u8[..32] = [];
    guard hex_str.len == 64 && decode_hex_slice(hex_str, buf) && buf.len == 32 else {
        return arr, false;
    }
    for i in buf.len {
        if i < 32 { arr[i] = buf[i]; }
    }
    core::secure_zeroize_slice(buf[..]);
    return arr, true;
}

// Parses a decimal UDP/TCP port (`0..65535`).
//
// Example:
//   parse_u16_port("4433") -> (4433, true)
fn parse_u16_port(raw: const u8[:]) -> u16, bool {
    let v, ok = core::parse_u64_dec(raw);
    guard ok && v <= 65535 else { return 0, false; }
    return v as u16, true;
}

// Parses an unsigned 32-bit decimal integer.
//
// Example:
//   parse_u32_val("5000") -> (5000, true)
fn parse_u32_val(raw: const u8[:]) -> u32, bool {
    let v, ok = core::parse_u64_dec(raw);
    guard ok && v <= 4294967295 else { return 0, false; }
    return v as u32, true;
}

// Parses a non-negative 64-bit decimal integer.
//
// Example:
//   parse_i64_val("100") -> (100, true)
fn parse_i64_val(raw: const u8[:]) -> i64, bool {
    let v, ok = core::parse_i64_dec(raw);
    guard ok && v >= 0 else { return 0, false; }
    return v, true;
}
fn print_agentd_usage() {
    print("Usage: iroh_agentd <doctor|serve|call|help> [options]\n");
    print("  doctor [--root <dir>] [--secret-hex <64hex>]\n");
    print("  serve  [--bind <ip>] [--port <p>] [--store <dir>] [--secret-hex <64hex>]\n");
    print("         [--allow-peer <z32>] [--token-key-hex <64hex>] [--once|--max-reqs <n>]\n");
    print("         [--max-conns <n>] [--max-streams <n>] [--rate-window-ms <ms>]\n");
    print("  call   [--addr <endpoint_ticket> | --peer <z32> --bind <ip> --port <p>]\n");
    print("         [--secret-hex <64hex>] [--token-key-hex <64hex> | --token-hex <hex>]\n");
    print("         [--method <name>] [--payload <str>] [--cap-mask <u32>] [--ttl-ms <ms>]\n");
    print("         [--timeout-ms <ms>] [--store <dir>]\n");
}

fn apply_net_flag(flag: const u8[:], val: const u8[:], cfg: AgentdConfig&) -> bool {
    if flag == "--bind" || flag == "--host" {
        let _, ok = core::parse_ip_addr(val);
        guard ok else { return false; }
        return cfg.bind_ip.try_set(val);
    }
    if flag == "--port" {
        let p, ok = parse_u16_port(val);
        guard ok else { return false; }
        cfg.bind_port = p;
        return true;
    }
    if flag == "--store" || flag == "--root" {
        guard iblob::validate_disk_root(val) else { return false; }
        return cfg.store_dir.try_set(val);
    }
    if flag == "--addr" { return cfg.addr_ticket.try_set(val); }
    if flag == "--peer" { return cfg.peer_z32.try_set(val); }
    return false;
}

fn apply_auth_flag(flag: const u8[:], val: const u8[:], cfg: AgentdConfig&) -> bool {
    if flag == "--secret-hex" {
        var chk, ok = decode_hex_32(val);
        core::secure_zeroize_32(chk);
        guard ok && cfg.secret_hex.try_set(val) else { return false; }
        cfg.has_secret = true;
        return true;
    }
    if flag == "--token-key-hex" {
        var chk, ok = decode_hex_32(val);
        core::secure_zeroize_32(chk);
        guard ok && cfg.token_key_hex.try_set(val) else { return false; }
        cfg.has_token_key = true;
        return true;
    }
    if flag == "--token-hex" {
        guard cfg.token_hex.try_set(val) else { return false; }
        cfg.has_token_hex = true;
        return true;
    }
    if flag == "--allow-peer" {
        let id, ok = ib::parse_z32(val);
        guard ok else { return false; }
        return cfg.allow_peers.try_push(id);
    }
    if flag == "--cap-mask" {
        let m, ok = parse_u32_val(val);
        guard ok else { return false; }
        cfg.cap_mask = m;
        return true;
    }
    return false;
}

fn apply_rpc_flag(flag: const u8[:], val: const u8[:], cfg: AgentdConfig&) -> bool {
    if flag == "--method" { return cfg.method.try_set(val); }
    if flag == "--payload" { return cfg.payload.try_set(val); }
    if flag == "--ttl-ms" {
        let v, ok = parse_u32_val(val);
        guard ok && v > 0 else { return false; }
        cfg.ttl_ms = v;
        return true;
    }
    if flag == "--timeout-ms" {
        let v, ok = parse_u32_val(val);
        guard ok && v > 0 else { return false; }
        cfg.timeout_ms = v;
        return true;
    }
    return apply_limit_flag(flag, val, cfg);
}

fn apply_limit_flag(flag: const u8[:], val: const u8[:], cfg: AgentdConfig&) -> bool {
    if flag == "--rate-window-ms" {
        let v, ok = parse_u32_val(val);
        guard ok && v > 0 else { return false; }
        cfg.rate_window_ms = v;
        return true;
    }
    if flag == "--max-conns" {
        let v, ok = parse_u32_val(val);
        guard ok && v > 0 else { return false; }
        cfg.max_conns = v;
        return true;
    }
    if flag == "--max-streams" {
        let v, ok = parse_u32_val(val);
        guard ok && v > 0 else { return false; }
        cfg.max_streams = v;
        return true;
    }
    if flag == "--max-reqs" {
        let v, ok = parse_i64_val(val);
        guard ok else { return false; }
        cfg.max_reqs = v;
        return true;
    }
    if flag == "--max-ticks" {
        let v, ok = parse_i64_val(val);
        guard ok else { return false; }
        cfg.max_ticks = v;
        return true;
    }
    return false;
}

// Parses CLI arguments into `cfg`, rejecting malformed flags or bounds violations.
//
// Example:
//   parse_agentd_args(cfg) -> true when CLI args match `doctor|serve|call`
fn parse_agentd_args(cfg: AgentdConfig&) -> bool {
    let argc = arg_count();
    if argc < 2 {
        cfg.cmd = AgentdCmd.Help;
        return true;
    }
    var sub: u8[>..] = [];
    arg(1, sub);
    if sub[..] == "help" || sub[..] == "--help" || sub[..] == "-h" {
        cfg.cmd = AgentdCmd.Help;
        return true;
    }
    if sub[..] == "--version" || sub[..] == "version" {
        cfg.cmd = AgentdCmd.Version;
        return true;
    }
    if sub[..] == "doctor" {
        cfg.cmd = AgentdCmd.Doctor;
    } else if sub[..] == "serve" {
        cfg.cmd = AgentdCmd.Serve;
    } else if sub[..] == "call" {
        cfg.cmd = AgentdCmd.Call;
    } else {
        return false;
    }
    return parse_agentd_flags(2, argc, cfg);
}
// Parses CLI flags starting at index `start_idx` into `cfg`.
//
// Example:
//   parse_agentd_flags(2, argc, cfg) -> true when all flags are valid
fn parse_agentd_flags(start_idx: i64, argc: i64, cfg: AgentdConfig&) -> bool {
    var flag: u8[>..] = [];
    var val:  u8[>..] = [];
    var i = start_idx;
    while i < argc {
        flag.clear();
        arg(i, flag);
        if flag[..] == "--once" {
            cfg.max_reqs = 1;
            i += 1;
            continue;
        }
        if flag[..] == "--help" || flag[..] == "-h" {
            cfg.cmd = AgentdCmd.Help;
            return true;
        }
        if flag[..] == "--version" {
            cfg.cmd = AgentdCmd.Version;
            return true;
        }
        guard i + 1 < argc else { return false; }
        val.clear();
        arg(i + 1, val);
        let ok = apply_net_flag(flag[..], val[..], cfg) ||
            apply_auth_flag(flag[..], val[..], cfg) ||
            apply_rpc_flag(flag[..], val[..], cfg);
        guard ok else { return false; }
        i += 2;
    }
    return true;
}

fn load_or_gen_secret(cfg: const AgentdConfig&) -> ib::SecretKey, bool {
    if cfg.has_secret {
        var raw, ok_h = decode_hex_32(cfg.secret_hex[..]);
        defer core::secure_zeroize_32(raw);
        guard ok_h else { return ib::SecretKey { .. }, false; }
        return ib::secret_key_from_bytes(raw[..]);
    }
    return ib::secret_key_generate();
}

fn doctor_check_identity(cfg: const AgentdConfig&) -> ib::EndpointId, bool {
    var sk, ok_sk = load_or_gen_secret(cfg);
    defer ib::zeroize_secret_key(sk);
    guard ok_sk else { return ib::EndpointId { .. }, false; }
    let id = ib::secret_key_public(sk);
    var z32: u8[..128] = [];
    guard ib::format_z32(id, z32) else { return ib::EndpointId { .. }, false; }
    let parsed_id, ok_p = ib::parse_z32(z32[..]);
    guard ok_p && core::ct_eq_bytes(parsed_id.bytes[..], id.bytes[..]) else {
        return ib::EndpointId { .. }, false;
    }
    let sig = ib::secret_key_sign(sk, "iroh-agentd-doctor");
    guard ib::endpoint_id_verify(id, "iroh-agentd-doctor", sig[..]) else {
        return ib::EndpointId { .. }, false;
    }
    if cfg.has_secret {
        print("AGENTD_ID ", z32[..], "\n");
    }
    return id, true;
}

fn doctor_check_token(id: const ib::EndpointId&) -> bool {
    var mac_key: u8[32] = [0; 32];
    var nonce:   u8[16] = [0; 16];
    defer core::secure_zeroize_32(mac_key);
    guard core::csprng_fill(mac_key[..]) && core::csprng_fill(nonce[..]) else { return false; }
    let now_ns = wall_now_ns();
    let exp_ns = now_ns + ms_to_ns_u64(60000);
    let tok, ok_iss = ie::issue_peer_cap_token(
        mac_key, id, id, now_ns, exp_ns, AGENTD_DEFAULT_CAP, nonce,
    );
    guard ok_iss else { return false; }
    var wire: u8[..256] = [];
    defer core::secure_zeroize_slice(wire[..]);
    guard ie::encode_peer_cap_token(tok, wire) else { return false; }
    let dec, ok_dec = ie::parse_peer_cap_token(wire[..]);
    guard ok_dec && ie::verify_peer_cap_token(dec, mac_key, id, now_ns + 1000) else {
        return false;
    }
    guard !ie::verify_peer_cap_token(dec, mac_key, id, exp_ns) else { return false; }
    var tampered = dec;
    tampered.tag[0] = tampered.tag[0] ^ 0xFF;
    return !ie::verify_peer_cap_token(tampered, mac_key, id, now_ns + 1000);
}

fn doctor_check_collection(
    store:      iblob::DiskBlobStore&,
    id:         const ib::EndpointId&,
    hash:       const iblob::BlobHash&,
    size_bytes: u64,
) -> bool {
    var col = iblob::BlobCollection { .. };
    guard iblob::collection_add_entry(col, "doctor.bin", hash, size_bytes) else { return false; }
    let addr = ib::EndpointAddr { id: id, .. };
    var tkt_str: u8[..512] = [];
    let tkt, ok_tk = iblob::collection_create_ticket(store, col, addr, tkt_str);
    guard ok_tk else { return false; }
    let parsed_tk, ok_ptk = iblob::parse_blob_ticket(tkt_str[..]);
    guard ok_ptk && parsed_tk.format == iblob::BlobFormat.HashSeq else { return false; }
    let loaded, ok_ld = iblob::collection_store_load(store, tkt.hash);
    guard ok_ld && loaded.entries.len == 1 else { return false; }
    return core::ct_eq_bytes(loaded.entries[0].hash.bytes[..], hash.bytes[..]);
}

fn doctor_check_store(cfg: const AgentdConfig&, id: const ib::EndpointId&) -> bool {
    var root: u8[..256] = [];
    let use_temp = cfg.store_dir.len == 0;
    if use_temp {
        guard make_temp_store_dir("iroh_agentd_doc_", root) else { return false; }
    } else {
        guard root.try_set(cfg.store_dir[..]) && make_dir(root[..]) else { return false; }
    }
    defer if use_temp { cleanup_tree(root[..]); };
    var store, ok_st = iblob::disk_store_init(root[..]);
    guard ok_st else { return false; }
    var sample: u8[2500] = [0; 2500];
    for i in 2500 {
        sample[i] = ((i & 0xFF) as u8) ^ 0x5A;
    }
    let hash, ok_put = iblob::disk_store_put_bytes(store, sample[..]);
    guard ok_put else { return false; }
    let req = iblob::DiskRangeReq {
        hash:        hash,
        start_chunk: 0,
        chunk_count: iblob::bao_num_chunks(sample.len as u64),
    };
    var read_back: u8[>..] = [];
    guard iblob::disk_store_read_verified_range(store, req, read_back) else { return false; }
    guard read_back.len == sample.len && core::ct_eq_bytes(read_back[..], sample[..]) else {
        return false;
    }
    return doctor_check_collection(store, id, hash, sample.len as u64);
}

fn doctor_check_attrs() -> bool {
    var attrs = il::AiServiceAttrs {
        role:            il::AiNodeRole.BrowserRunner,
        active_load:     1,
        max_concurrency: 4,
        ready:           true,
        proto_version:   il::AI_SERVICE_PROTO_V1,
        ..
    };
    guard attrs.model_tags.try_set("qwen3-32b") else { return false; }
    guard attrs.tool_tags.try_set("anser-a11y,anser-shot") else { return false; }
    var info = il::EndpointInfo { .. };
    guard il::endpoint_info_set_ai_attrs(info, attrs) else { return false; }
    let dec, ok = il::endpoint_info_get_ai_attrs(info);
    guard ok && dec.role == il::AiNodeRole.BrowserRunner && dec.ready else { return false; }
    return dec.tool_tags[..] == attrs.tool_tags[..] && dec.model_tags[..] == attrs.model_tags[..];
}

fn run_agentd_doctor(cfg: const AgentdConfig&) -> bool {
    let id, ok_id = doctor_check_identity(cfg);
    guard ok_id else { return false; }
    guard doctor_check_token(id) else { return false; }
    guard doctor_check_store(cfg, id) else { return false; }
    guard doctor_check_attrs() else { return false; }
    print("AGENTD_DOCTOR_OK\n");
    return true;
}

// Copies up to `max_len` printable ASCII bytes into `out`, replacing quotes and controls with `_`.
//
// Example:
//   sanitize_ascii_json("a\"b", 16, out) -> appends "a_b", returns true
fn sanitize_ascii_json<B>(src: const u8[:], max_len: i64, out: B&) -> bool {
    let mark = out.len;
    var committed = false;
    defer if !committed { out.resize(mark); };
    let cap = if src.len < max_len { src.len } else { max_len };
    for i in cap {
        let ch = src[i];
        let clean: u8 = if ch >= 32 && ch <= 126 && ch != '"' && ch != '\\' { ch } else { '_' };
        guard out.try_push(clean) else { return false; }
    }
    committed = true;
    return true;
}

fn build_a11y_artifact(query: const u8[:], out: u8[..2048]&) -> bool {
    out.clear();
    guard out.try_append("{\"bridge\":\"anser-m4\",\"kind\":\"a11y_snapshot\",\"target\":\"") else {
        return false;
    }
    guard sanitize_ascii_json(query, 96, out) else { return false; }
    return out.try_append(
        "\",\"tree\":{\"role\":\"RootWebArea\",\"nodes\":[{\"id\":1,\"role\":\"main\"}]}}",
    );
}

fn build_screenshot_artifact(query: const u8[:], out: u8[..2048]&) -> bool {
    out.clear();
    let hdr: u8[8] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A];
    guard out.try_append(hdr[..]) else { return false; }
    guard out.try_append("ANSER-M4-SHOT:") else { return false; }
    guard sanitize_ascii_json(query, 64, out) else { return false; }
    guard out.try_push('\n') else { return false; }
    for i in 1536 {
        let b = ((i * 17 + (query.len & 0xFF)) & 0xFF) as u8;
        guard out.try_push(b) else { return false; }
    }
    return true;
}

fn build_browser_resp_json(
    entry_name: const u8[:],
    byte_len:   u64,
    resp:       u8[..256]&,
) -> bool {
    resp.clear();
    guard resp.try_append("{\"bridge\":\"anser-m4\",\"entry\":\"") else { return false; }
    guard resp.try_append(entry_name) else { return false; }
    guard resp.try_append("\",\"bytes\":") else { return false; }
    var dec: u8[..24] = [];
    core::format_u64_dec(byte_len, dec);
    guard resp.try_append(dec[..]) else { return false; }
    return resp.try_push('}');
}

fn dispatch_browser_artifact(
    st:       AgentdServeState&,
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    frame:    const ip::AgentFrame&,
) -> bool {
    let is_shot = frame.method[..] == ip::AGENT_METHOD_BROWSER_SCREENSHOT;
    var artifact: u8[..2048] = [];
    let ok_art = if is_shot {
        build_screenshot_artifact(frame.payload[..], artifact)
    } else {
        build_a11y_artifact(frame.payload[..], artifact)
    };
    guard ok_art else {
        return ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "artifact build failed");
    }
    let hash, ok_put = iblob::disk_store_put_bytes(st.store, artifact[..]);
    guard ok_put else {
        return ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "blob store failed");
    }
    let entry_name = if is_shot { "screenshot.png" } else { "a11y_snapshot.json" };
    var col = iblob::BlobCollection { .. };
    guard iblob::collection_add_entry(col, entry_name, hash, artifact.len as u64) else {
        return ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "collection failed");
    }
    var tkt_str: u8[..512] = [];
    let tkt, ok_tk = iblob::collection_create_ticket(st.store, col, st.dial_addr, tkt_str);
    guard ok_tk else {
        return ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "ticket failed");
    }
    var resp: u8[..256] = [];
    guard build_browser_resp_json(entry_name, artifact.len as u64, resp) else {
        return ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "response overflow");
    }
    return ip::send_resp(srv_peer, ep, conn_id, frame.req_id, resp[..], true, tkt);
}

fn required_cap_for_method(method: const u8[:]) -> u32, bool {
    if method == ip::AGENT_METHOD_PING ||
        method == ip::AGENT_METHOD_TOOL_CALL ||
        method == ip::AGENT_METHOD_LLM_STREAM {
        return ie::PEER_CAP_AGENT_RPC, true;
    }
    if method == ip::AGENT_METHOD_BROWSER_NAVIGATE ||
        method == ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT ||
        method == ip::AGENT_METHOD_BROWSER_ACT ||
        method == ip::AGENT_METHOD_BROWSER_SCREENSHOT {
        return ie::PEER_CAP_AGENT_RPC | ie::PEER_CAP_BROWSER_CTRL, true;
    }
    return ie::PEER_CAP_NONE, false;
}

fn dispatch_llm_stream(
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    frame:    const ip::AgentFrame&,
) -> bool {
    var c0: u8[..256] = [];
    guard c0.try_append("chunk-0:") && sanitize_ascii_json(frame.payload[..], 64, c0) else {
        let _ = ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "chunk overflow");
        return false;
    }
    guard ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, c0[..], false) else {
        return false;
    }
    let mid = "chunk-1:reasoning";
    guard ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, mid, false) else {
        return false;
    }
    return ip::send_stream_chunk(srv_peer, ep, conn_id, frame.req_id, "chunk-2:[DONE]", true);
}

fn dispatch_tool_call(
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    req_id:   u64,
    payload:  const u8[:],
) -> bool {
    let empty_t = iblob::BlobTicket { .. };
    var out: u8[..256] = [];
    guard out.try_append("{\"ok\":true,\"echo\":\"") &&
        sanitize_ascii_json(payload, 96, out) &&
        out.try_append("\"}") else {
        let _ = ip::send_error_resp(srv_peer, ep, conn_id, req_id, "tool response overflow");
        return false;
    }
    return ip::send_resp(srv_peer, ep, conn_id, req_id, out[..], false, empty_t);
}

fn dispatch_authed_method(
    st:       AgentdServeState&,
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    frame:    const ip::AgentFrame&,
) -> bool {
    let empty_t = iblob::BlobTicket { .. };
    if frame.method[..] == ip::AGENT_METHOD_PING {
        return ip::send_resp(srv_peer, ep, conn_id, frame.req_id, "pong", false, empty_t);
    }
    if frame.method[..] == ip::AGENT_METHOD_TOOL_CALL {
        return dispatch_tool_call(srv_peer, ep, conn_id, frame.req_id, frame.payload[..]);
    }
    if frame.method[..] == ip::AGENT_METHOD_LLM_STREAM {
        return dispatch_llm_stream(srv_peer, ep, conn_id, frame);
    }
    if frame.method[..] == ip::AGENT_METHOD_BROWSER_A11Y_SNAPSHOT ||
        frame.method[..] == ip::AGENT_METHOD_BROWSER_SCREENSHOT {
        return dispatch_browser_artifact(st, srv_peer, ep, conn_id, frame);
    }
    return ip::send_resp(srv_peer, ep, conn_id, frame.req_id, "{\"ok\":true}", false, empty_t);
}

fn dispatch_agent_invoke(
    st:       AgentdServeState&,
    srv_peer: ip::AgentRpcPeer&,
    ep:       ie::Endpoint&,
    conn_id:  u64,
    remote:   const ib::EndpointId&,
    frame:    const ip::AgentFrame&,
) {
    let parsed_cap, ok_m = required_cap_for_method(frame.method[..]);
    let req_cap = if ok_m { parsed_cap } else { ie::PEER_CAP_AGENT_RPC };
    let dec = ie::peer_policy_screen_stream(
        st.policy, remote, req_cap, st.now_ns, frame.cap_token[..],
    );
    if dec != ie::ScreenDecision.Allow {
        st.rejected += 1;
        let _ = ip::send_error_resp(
            srv_peer, ep, conn_id, frame.req_id, ie::screen_decision_reason(dec),
        );
        return;
    }
    if !ok_m {
        st.rejected += 1;
        let _ = ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "unknown method");
        return;
    }
    if dispatch_authed_method(st, srv_peer, ep, conn_id, frame) {
        st.handled_reqs += 1;
    }
}

fn record_authed_conn(
    st:        AgentdServeState&,
    conn_id:   u64,
    remote_id: const ib::EndpointId&,
) -> bool {
    for i in st.authed_conns.len {
        if st.authed_conns[i].active && st.authed_conns[i].conn_id == conn_id {
            st.authed_conns[i].remote_id = remote_id;
            return true;
        }
    }
    for i in st.authed_conns.len {
        if !st.authed_conns[i].active {
            st.authed_conns[i] = AuthedConnEntry {
                active:    true,
                conn_id:   conn_id,
                remote_id: remote_id,
            };
            return true;
        }
    }
    return st.authed_conns.try_push(AuthedConnEntry {
        active:    true,
        conn_id:   conn_id,
        remote_id: remote_id,
    });
}

fn lookup_authed_conn(st: const AgentdServeState&, conn_id: u64) -> ib::EndpointId, bool {
    for i in st.authed_conns.len {
        if st.authed_conns[i].active && st.authed_conns[i].conn_id == conn_id {
            return st.authed_conns[i].remote_id, true;
        }
    }
    return ib::EndpointId { .. }, false;
}

fn drop_authed_conn(st: AgentdServeState&, conn_id: u64) {
    for i in st.authed_conns.len {
        if st.authed_conns[i].active && st.authed_conns[i].conn_id == conn_id {
            st.authed_conns[i] = AuthedConnEntry { .. };
        }
    }
}

fn handle_srv_frame(
    st:        AgentdServeState&,
    srv_peer:  ip::AgentRpcPeer&,
    ep:        ie::Endpoint&,
    conn_id:   u64,
    stream_id: u64,
    frame:     const ip::AgentFrame&,
) {
    let remote, ok_auth = lookup_authed_conn(st, conn_id);
    guard ok_auth else { return; }
    if frame.kind == ip::AgentFrameKind.Ping {
        let dec = ie::peer_policy_screen_stream(
            st.policy, remote, ie::PEER_CAP_NONE, st.now_ns, frame.cap_token[..],
        );
        if dec == ie::ScreenDecision.Allow {
            let _ = ip::send_ping_pong(srv_peer, ep, conn_id, stream_id, frame.req_id, true);
        }
        return;
    }
    if frame.kind == ip::AgentFrameKind.CancelReq {
        let _ = ip::send_error_resp(srv_peer, ep, conn_id, frame.req_id, "cancelled");
        return;
    }
    if frame.kind == ip::AgentFrameKind.InvokeReq {
        dispatch_agent_invoke(st, srv_peer, ep, conn_id, remote, frame);
    }
}
fn build_serve_policy(cfg: const AgentdConfig&, policy: ie::PeerPolicy&) -> bool {
    policy = ie::PeerPolicy {
        default_allow:       false,
        cap_default:         ie::PEER_CAP_NONE,
        enforce_rate_limit:  true,
        rate_window_ns:      ms_to_ns_u64(cfg.rate_window_ms),
        default_max_conns:   cfg.max_conns,
        default_max_streams: cfg.max_streams,
        ..
    };
    guard ie::peer_policy_set_required_alpn(policy, ip::AGENT_RPC_ALPN) else { return false; }
    var key: u8[32] = [0; 32];
    defer core::secure_zeroize_32(key);
    if cfg.has_token_key {
        var dec, ok_k = decode_hex_32(cfg.token_key_hex[..]);
        defer core::secure_zeroize_32(dec);
        guard ok_k else { return false; }
        for i in 32 { key[i] = dec[i]; }
    } else {
        guard core::csprng_fill(key[..]) else { return false; }
    }
    ie::peer_policy_set_token_key(policy, key);
    for &peer in cfg.allow_peers {
        guard ie::peer_policy_allow_peer(
            policy, peer, ie::PEER_CAP_NONE, ip::AGENT_RPC_ALPN,
        ) else {
            return false;
        }
    }
    return true;
}

fn drain_srv_buffered(st: AgentdServeState&, srv_peer: ip::AgentRpcPeer&, ep: ie::Endpoint&) {
    var d_cid = 0 as u64;
    var d_sid = 0 as u64;
    var srv_f = ip::AgentFrame { .. };
    while ip::peer_drain_frame(srv_peer, d_cid, d_sid, srv_f) {
        handle_srv_frame(st, srv_peer, ep, d_cid, d_sid, srv_f);
    }
}

fn handle_srv_router_event(
    st:       AgentdServeState&,
    srv_peer: ip::AgentRpcPeer&,
    hid:      u32,
    ep:       ie::Endpoint&,
    rev:      const ie::IrohEndpointEvent&,
) {
    guard hid == ip::IROH_AGENT_HANDLER_ID else { return; }
    if rev.kind == ie::IrohEndpointEventKind.IncomingReady {
        let dec = ie::endpoint_screen_incoming(
            ep, st.policy, rev, ie::PEER_CAP_NONE, st.now_ns, "",
        );
        if dec == ie::ScreenDecision.Allow {
            if !record_authed_conn(st, rev.conn_id, rev.remote_id) {
                ie::endpoint_close_conn(ep, rev.conn_id, 0x1002, "server conn table full");
                st.rejected += 1;
            }
        } else {
            st.rejected += 1;
        }
        return;
    }
    var srv_f = ip::AgentFrame { .. };
    if rev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
        rev.kind == ie::IrohEndpointEventKind.AuthRejected {
        drain_srv_buffered(st, srv_peer, ep);
        let _ = ip::server_poll_frame(srv_peer, ep, rev, srv_f);
        drop_authed_conn(st, rev.conn_id);
        return;
    }
    if ip::server_poll_frame(srv_peer, ep, rev, srv_f) {
        handle_srv_frame(st, srv_peer, ep, rev.conn_id, rev.stream_id, srv_f);
    }
    drain_srv_buffered(st, srv_peer, ep);
}

fn pump_serve_step(st: AgentdServeState&, router: ip::Router&, srv_peer: ip::AgentRpcPeer&) {
    st.now_ns = advance_wall_ns(st.now_ns);
    let _ = ip::router_step(router, st.now_ns) { hid, ep, rev =>
        handle_srv_router_event(st, srv_peer, hid, ep, rev);
    };
    drain_srv_buffered(st, srv_peer, router.ep);
}

fn init_serve_store(cfg: const AgentdConfig&, out_root: u8[..256]&) -> iblob::DiskBlobStore, bool {
    if cfg.store_dir.len == 0 {
        guard make_temp_store_dir("iroh_agentd_srv_", out_root) else {
            return iblob::DiskBlobStore { .. }, false;
        }
    } else {
        guard out_root.try_set(cfg.store_dir[..]) else {
            return iblob::DiskBlobStore { .. }, false;
        }
    }
    return iblob::disk_store_init(out_root[..]);
}

fn run_agentd_serve(cfg: const AgentdConfig&) -> bool {
    var sk, ok_sk = load_or_gen_secret(cfg);
    defer ib::zeroize_secret_key(sk);
    guard ok_sk else { return false; }
    var rb = ip::RouterBuilder { .. };
    guard ip::router_builder_accept(rb, ip::AGENT_RPC_ALPN, ip::IROH_AGENT_HANDLER_ID) else {
        return false;
    }
    var ep_cfg = ie::EndpointConfig {
        secret_key:     sk,
        has_secret_key: true,
        bind_port:      cfg.bind_port,
        ..
    };
    defer ib::zeroize_secret_key(ep_cfg.secret_key);
    guard ep_cfg.bind_ip.try_set(cfg.bind_ip[..]) else { return false; }
    var router, err_r = ip::router_spawn(rb, ep_cfg);
    guard err_r == ie::IrohEndpointError.None else { return false; }
    var st = AgentdServeState {
        dial_addr: ie::endpoint_addr(router.ep),
        now_ns:    wall_now_ns(),
        ..
    };
    defer ip::router_shutdown(router, st.now_ns);
    var root: u8[..256] = [];
    let store, ok_st = init_serve_store(cfg, root);
    guard ok_st else { return false; }
    let use_temp = cfg.store_dir.len == 0;
    defer if use_temp { cleanup_tree(root[..]); };
    st.store = store;
    guard build_serve_policy(cfg, st.policy) else { return false; }
    defer ie::peer_policy_clear_token_key(st.policy);
    print_serve_banner(router.ep.local_id, st.dial_addr, cfg.allow_peers.len);
    run_serve_loop(st, router, cfg);
    return true;
}
fn print_serve_banner(id: const ib::EndpointId&, addr: const ib::EndpointAddr&, allow_n: i64) {
    var z32: u8[..128] = [];
    var tkt: u8[..512] = [];
    if ib::format_z32(id, z32) {
        print("AGENTD_ENDPOINT ", z32[..], "\n");
    }
    if iblob::format_endpoint_ticket(addr, tkt) {
        print("AGENTD_ADDR ", tkt[..], "\n");
    }
    print("AGENTD_ALLOW_PEERS ", allow_n, "\n");
}

fn run_serve_loop(st: AgentdServeState&, router: ip::Router&, cfg: const AgentdConfig&) {
    var srv_peer = ip::AgentRpcPeer { .. };
    var ticks: i64 = 0;
    while true {
        pump_serve_step(st, router, srv_peer);
        ticks += 1;
        if cfg.max_reqs > 0 && st.handled_reqs >= cfg.max_reqs { break; }
        if cfg.max_ticks > 0 && ticks >= cfg.max_ticks { break; }
        sleep_ms(2);
    }
    for _ in AGENTD_FLUSH_TICKS {
        pump_serve_step(st, router, srv_peer);
        sleep_ms(2);
    }
}

fn build_call_addr(cfg: const AgentdConfig&) -> ib::EndpointAddr, bool {
    if cfg.addr_ticket.len > 0 {
        return iblob::parse_endpoint_ticket(cfg.addr_ticket[..]);
    }
    guard cfg.peer_z32.len > 0 && cfg.bind_port > 0 else { return ib::EndpointAddr { .. }, false; }
    let pid, ok_id = ib::parse_z32(cfg.peer_z32[..]);
    let ip, ok_ip = core::parse_ip_addr(cfg.bind_ip[..]);
    guard ok_id && ok_ip else { return ib::EndpointAddr { .. }, false; }
    var addr = ib::EndpointAddr { id: pid, .. };
    guard ib::endpoint_addr_add_ip(addr, ip, cfg.bind_port) else {
        return ib::EndpointAddr { .. }, false;
    }
    return addr, true;
}

fn build_call_token(
    cfg:      const AgentdConfig&,
    cli_id:   const ib::EndpointId&,
    peer_id:  const ib::EndpointId&,
    out_wire: u8[..512]&,
) -> bool {
    out_wire.clear();
    if cfg.has_token_hex {
        return decode_hex_slice(cfg.token_hex[..], out_wire);
    }
    if !cfg.has_token_key { return true; }
    var mac_key, ok_k = decode_hex_32(cfg.token_key_hex[..]);
    defer core::secure_zeroize_32(mac_key);
    guard ok_k else { return false; }
    var nonce: u8[16] = [0; 16];
    guard core::csprng_fill(nonce[..]) else { return false; }
    let now_ns = wall_now_ns();
    let exp_ns = now_ns + ms_to_ns_u64(cfg.ttl_ms);
    let tok, ok_iss = ie::issue_peer_cap_token(
        mac_key, peer_id, cli_id, now_ns, exp_ns, cfg.cap_mask, nonce,
    );
    guard ok_iss else { return false; }
    return ie::encode_peer_cap_token(tok, out_wire);
}

fn verify_returned_ticket(st: CallState&, frame: const ip::AgentFrame&) -> bool {
    var tkt_str: u8[..512] = [];
    guard iblob::format_blob_ticket(frame.ticket, tkt_str) else { return false; }
    let parsed, ok_p = iblob::parse_blob_ticket(tkt_str[..]);
    guard ok_p && core::ct_eq_bytes(parsed.hash.bytes[..], frame.ticket.hash.bytes[..]) else {
        return false;
    }
    if st.has_store_chk {
        if parsed.format == iblob::BlobFormat.HashSeq {
            let col, ok_c = iblob::collection_store_load(st.store, parsed.hash);
            guard ok_c && col.entries.len > 0 else { return false; }
            let ent = col.entries[0];
            let req = iblob::DiskRangeReq {
                hash:        ent.hash,
                start_chunk: 0,
                chunk_count: iblob::bao_num_chunks(ent.size_bytes),
            };
            var data: u8[>..] = [];
            guard iblob::disk_store_read_verified_range(st.store, req, data) else {
                return false;
            }
            guard data.len == (ent.size_bytes as i64) else { return false; }
        } else {
            guard iblob::disk_store_has_blob(st.store, parsed.hash) else { return false; }
        }
    }
    print("AGENTD_TICKET ", tkt_str[..], "\n");
    return true;
}

fn handle_call_frame(st: CallState&, frame: const ip::AgentFrame&) {
    guard frame.req_id == st.req_id else { return; }
    if frame.kind == ip::AgentFrameKind.StreamChunk {
        st.chunks_seen += 1;
        print("AGENTD_CHUNK ", frame.seq, " ", frame.payload[..], "\n");
        if frame.is_final { st.done = true; }
        return;
    }
    if frame.kind == ip::AgentFrameKind.InvokeResp {
        print("AGENTD_RESP ", frame.payload[..], "\n");
        if frame.has_ticket {
            st.has_ticket = true;
            st.ticket_ok = verify_returned_ticket(st, frame);
            if !st.ticket_ok { st.failed = true; }
        }
        if frame.is_final { st.done = true; }
        return;
    }
    if frame.kind == ip::AgentFrameKind.ErrorResp {
        print("AGENTD_ERR ", frame.payload[..], "\n");
        st.failed = true;
        st.done = true;
    }
}
fn drain_call_buffered(cli_peer: ip::AgentRpcPeer&, st: CallState&) {
    var d_cid = 0 as u64;
    var d_sid = 0 as u64;
    var frame = ip::AgentFrame { .. };
    while ip::peer_drain_frame(cli_peer, d_cid, d_sid, frame) {
        handle_call_frame(st, frame);
    }
}

fn pump_call_events(
    ep:       ie::Endpoint&,
    cli_peer: ip::AgentRpcPeer&,
    st:       CallState&,
    now_ns:   u64,
) {
    ie::endpoint_step(ep, now_ns);
    var ev = ie::IrohEndpointEvent { .. };
    var frame = ip::AgentFrame { .. };
    while ie::endpoint_poll_event(ep, ev) {
        if ev.kind == ie::IrohEndpointEventKind.Connected {
            st.conn_id = ev.conn_id;
            st.connected = true;
            continue;
        }
        if ev.kind == ie::IrohEndpointEventKind.ConnectionClosed ||
            ev.kind == ie::IrohEndpointEventKind.AuthRejected {
            drain_call_buffered(cli_peer, st);
            let _ = ip::server_poll_frame(cli_peer, ep, ev, frame);
            if !st.done { st.failed = true; }
            st.done = true;
            continue;
        }
        if ip::server_poll_frame(cli_peer, ep, ev, frame) {
            handle_call_frame(st, frame);
        }
        drain_call_buffered(cli_peer, st);
    }
}

fn run_call_exchange(
    cfg:      const AgentdConfig&,
    ep:       ie::Endpoint&,
    cli_peer: ip::AgentRpcPeer&,
    st:       CallState&,
    tok_wire: const u8[:],
    now_ns:   u64&,
) -> bool {
    let deadline_ns = now_ns + ms_to_ns_u64(cfg.timeout_ms);
    while !st.connected && !st.done && now_ns < deadline_ns {
        now_ns = advance_wall_ns(now_ns);
        pump_call_events(ep, cli_peer, st, now_ns);
        sleep_ms(2);
    }
    guard st.connected && !st.failed else { return false; }
    let empty_t = iblob::BlobTicket { .. };
    let rid, _, ok_inv = ip::client_invoke(
        cli_peer, ep, st.conn_id, cfg.method[..], tok_wire, cfg.payload[..], false, empty_t,
    );
    guard ok_inv else { return false; }
    st.req_id = rid;
    while !st.done && now_ns < deadline_ns {
        now_ns = advance_wall_ns(now_ns);
        pump_call_events(ep, cli_peer, st, now_ns);
        sleep_ms(2);
    }
    guard st.done && !st.failed else { return false; }
    return !st.has_ticket || st.ticket_ok;
}

fn run_agentd_call(cfg: const AgentdConfig&) -> bool {
    let addr, ok_addr = build_call_addr(cfg);
    guard ok_addr else { return false; }
    var sk, ok_sk = load_or_gen_secret(cfg);
    defer ib::zeroize_secret_key(sk);
    guard ok_sk else { return false; }
    let use_v6 = addr.ip_addrs.len > 0 && addr.ip_addrs[0].ip.family == core::IpFamily.V6;
    var ep_cfg = ie::EndpointConfig {
        secret_key:     sk,
        has_secret_key: true,
        bind_ip:        if use_v6 { "::" } else { "0.0.0.0" },
        bind_port:      0,
        ..
    };
    defer ib::zeroize_secret_key(ep_cfg.secret_key);
    var ep, err_e = ie::endpoint_bind(ep_cfg);
    if err_e == ie::IrohEndpointError.SocketBindFailed && use_v6 {
        let _ = ep_cfg.bind_ip.try_set("0.0.0.0");
        ep, err_e = ie::endpoint_bind(ep_cfg);
    }
    guard err_e == ie::IrohEndpointError.None else { return false; }
    defer ie::endpoint_close(ep);
    var tok_wire: u8[..512] = [];
    defer core::secure_zeroize_slice(tok_wire[..]);
    guard build_call_token(cfg, ep.local_id, addr.id, tok_wire) else { return false; }
    var st = CallState { .. };
    if cfg.store_dir.len > 0 {
        let store, ok_st = iblob::disk_store_init(cfg.store_dir[..]);
        guard ok_st else { return false; }
        st.store = store;
        st.has_store_chk = true;
    }
    var now_ns = wall_now_ns();
    let cid, err_d = ie::endpoint_dial(ep, addr, ip::AGENT_RPC_ALPN, now_ns);
    guard err_d == ie::IrohEndpointError.None && cid > 0 else { return false; }
    st.conn_id = cid;
    var cli_peer = ip::AgentRpcPeer { .. };
    return run_call_exchange(cfg, ep, cli_peer, st, tok_wire[..], now_ns);
}

fn main() {
    var cfg = AgentdConfig { .. };
    if !parse_agentd_args(cfg) {
        print("iroh-agentd: invalid arguments\n");
        print_agentd_usage();
        exit(2);
    }
    if cfg.cmd == AgentdCmd.Help {
        print_agentd_usage();
        return;
    }
    if cfg.cmd == AgentdCmd.Version {
        print(AGENTD_VERSION);
        return;
    }
    var ok = false;
    if cfg.cmd == AgentdCmd.Doctor {
        ok = run_agentd_doctor(cfg);
    } else if cfg.cmd == AgentdCmd.Serve {
        ok = run_agentd_serve(cfg);
    } else if cfg.cmd == AgentdCmd.Call {
        ok = run_agentd_call(cfg);
    }
    if !ok { exit(1); }
}
