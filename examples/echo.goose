// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Runnable direct P2P QUIC Raw Public Key (Ed25519 EndpointId) echo example.
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";

namespace core = wing_core;
namespace ie = iroh_endpoint;
namespace ib = iroh_base;

const DEMO_ALPN: const u8[:] = "iroh-example-echo/1";

fn step_pair(
    alice:   ie::Endpoint&,
    bob:     ie::Endpoint&,
    cli_cid: u64,
    srv_cid: u64&,
    now_ns:  u64&,
    ticks:   i64,
    got_fin: bool&,
    rx_buf:  u8[>..]&,
) {
    var ev = ie::IrohEndpointEvent { .. };
    var chunk: u8[>..] = [];
    for _ in ticks {
        ie::endpoint_step(alice, now_ns);
        ie::endpoint_step(bob, now_ns);
        while ie::endpoint_poll_event(alice, ev) {
            if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
                var fin = false;
                chunk.clear();
                let n = ie::endpoint_stream_read(alice, cli_cid, ev.stream_id, chunk, fin);
                if n > 0 { rx_buf.append(chunk[..n]); }
                if fin { got_fin = true; }
            }
        }
        while ie::endpoint_poll_event(bob, ev) {
            if ev.kind == ie::IrohEndpointEventKind.IncomingReady {
                srv_cid = ev.conn_id;
            } else if ev.kind == ie::IrohEndpointEventKind.StreamReadable {
                var fin = false;
                chunk.clear();
                let n = ie::endpoint_stream_read(bob, srv_cid, ev.stream_id, chunk, fin);
                if n > 0 || fin {
                    let _, _ = ie::endpoint_stream_write(bob, srv_cid, ev.stream_id, chunk[..], fin);
                }
            }
        }
        now_ns += 5000000;
        sleep_ms(2);
    }
}

fn main() {
    var cfg_a = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    var cfg_b = ie::EndpointConfig { bind_ip: "127.0.0.1", bind_port: 0, .. };
    assert(ie::append_alpn_label(cfg_b.alpn_wire, DEMO_ALPN));

    var alice, err_a = ie::endpoint_bind(cfg_a);
    var bob, err_b = ie::endpoint_bind(cfg_b);
    assert(err_a == ie::IrohEndpointError.None && err_b == ie::IrohEndpointError.None);
    defer ie::endpoint_close(alice);
    defer ie::endpoint_close(bob);

    var id_txt: u8[..128] = [];
    assert(ib::format_z32(bob.local_id, id_txt));
    print("Bob EndpointId: ", id_txt[..], "\n");

    let bob_addr = ie::endpoint_addr(bob);
    var now_ns: u64 = 1000000000;
    let cid, err_d = ie::endpoint_dial(alice, bob_addr, DEMO_ALPN, now_ns);
    assert(err_d == ie::IrohEndpointError.None && cid > 0);

    var srv_cid: u64 = 0;
    var got_fin = false;
    var rx_buf: u8[>..] = [];
    step_pair(alice, bob, cid, srv_cid, now_ns, 60, got_fin, rx_buf);

    let stream_id, ok_s = ie::endpoint_open_bidi_stream(alice, cid);
    assert(ok_s);
    let _, ok_w = ie::endpoint_stream_write(alice, cid, stream_id, "ping over RPK QUIC", true);
    assert(ok_w);

    step_pair(alice, bob, cid, srv_cid, now_ns, 60, got_fin, rx_buf);
    assert(got_fin && rx_buf[..] == "ping over RPK QUIC");
    print("Echoed cleanly: ", rx_buf[..], "\n");
}
