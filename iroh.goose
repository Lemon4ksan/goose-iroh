// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Peer-to-peer QUIC transport, relay fallback, and endpoint discovery for Goose.
namespace iroh;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "github.com/Lemon4ksan/goose-wing@v0.3.0";

import base.endpoint_id;
import endpoint.endpoint;
