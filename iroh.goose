// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Peer-to-peer QUIC transport, relay fallback, and endpoint discovery for Goose.
namespace iroh;

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

import base.endpoint_id;
import lookup.attrs;
import lookup.pkarr;
import lookup.pkarr_http;
import lookup.dns;
import lookup.memory;
import lookup.service_dir;
import lookup.mdns;
import relay.proto;
import relay.handshake;
import relay.client;
import relay.server;
import relay.pool;
import net_report.probe;
import net_report.report;
import endpoint.relay_route;
import endpoint.endpoint;
import endpoint.multiplexer;
import endpoint.magicsock;
import endpoint.peer_filter;
import endpoint.quic_multipath;
import protocol.router;
import protocol.agent_rpc;
import protocol.irpc;
import protocol.gossip;
import blobs.ticket;
import blobs.blobs_wire;
import blobs.bao_stream;
import blobs.disk_store;
import blobs.disk_transfer;
