# Changelog

## [0.2.0](https://github.com/Lemon4ksan/goose-iroh/compare/v0.1.0...v0.2.0) (2026-12-17)


### Features

* add AI peer_filter, disk_store, agent_rpc, and service_dir suite ([f31adc0](https://github.com/Lemon4ksan/goose-iroh/commit/f31adc0e5492f7f96cc2f8a4895d6ca08959af6e))
* add iroh_agentd host, ai_agent_demo, and docs for AI suite ([d06b1dc](https://github.com/Lemon4ksan/goose-iroh/commit/d06b1dc5967b900ceccc0aba924ec050bb77675e))
* add MemoryLookup, Router, blobs/bao_stream, iroh_relayd, and iroh_cli ([6b83266](https://github.com/Lemon4ksan/goose-iroh/commit/6b83266290b24737f70f9671a8a799bcf4e18ce0))
* **base:** add curve checks, z-base-32 split, SPKI, SecretKey, and canonical RelayUrl ([ed02c12](https://github.com/Lemon4ksan/goose-iroh/commit/ed02c12a8d6595a888c8c0df33983f11c954368b))
* **bench,fuzz:** add iroh profiling benchmarks and fuzz harness ([83af34f](https://github.com/Lemon4ksan/goose-iroh/commit/83af34f2eb83c5a3c45f96a53e7e73632483ccfa))
* **blobs,interop:** align /iroh-bytes/4 with upstream iroh-blobs v0.105.0 (16 KiB bao-tree, ranges, GetMany) and real Rust interop ([b66326d](https://github.com/Lemon4ksan/goose-iroh/commit/b66326d2277fe6d18e32b8936ff5d9d362f42acd))
* **blobs:** add named persistent pins/tags, HashSeq GC retention, and iroh_cli pin/gc commands ([14d65dd](https://github.com/Lemon4ksan/goose-iroh/commit/14d65dd1d9d7ac689219f0f05b3dc1118a376bfe))
* **blobs:** land verified disk Bao chunk proof and collection transfer ([388d9a1](https://github.com/Lemon4ksan/goose-iroh/commit/388d9a12669d3eac0f4a0c49b8d8842c5c1b2b63))
* **deps:** pin goose-wing@v0.4.0 and goose-crypto@v0.9.9 with TrustStoreHandle API ([1007f86](https://github.com/Lemon4ksan/goose-iroh/commit/1007f86b5ef4777f68d3e4874b281161fbfdc253))
* **dnsd:** add persistent iroh_dnsd server with UDP DNS, DoH, and Pkarr endpoints ([b7b11e7](https://github.com/Lemon4ksan/goose-iroh/commit/b7b11e796e2dc5e20c016edffdd9b7d4e0b22f03))
* **endpoint:** add autonomous MagicSockState path coordinator ([53bea83](https://github.com/Lemon4ksan/goose-iroh/commit/53bea83b6217e2046233f8471b69be9e201274ac))
* **endpoint:** add relay multiplexer, lookup dialers, QAD and n0 NAT traversal ([9816d51](https://github.com/Lemon4ksan/goose-iroh/commit/9816d510022b8219af304058f0ce3ea33f3c2b0e))
* **endpoint:** implement direct QUIC endpoint over wing QuicEndpoint and RFC 7250 RPK ([9713a3e](https://github.com/Lemon4ksan/goose-iroh/commit/9713a3e263f4d84ab643ff90ab84277f64edc1bd))
* **endpoint:** switch to goose-wing@main and add multipath QUIC + DATAGRAM ([54fe9ea](https://github.com/Lemon4ksan/goose-iroh/commit/54fe9ea0aace5d688009690c331847409a75ab9e))
* **examples,docs:** add runnable P2P examples and update repository docs ([9579b3f](https://github.com/Lemon4ksan/goose-iroh/commit/9579b3fda9d65a3cf14f4e908d1787657b493cf8))
* **fuzz,ci,tests:** add continuous SanCov batching, 5 wire fuzz targets, and malformed stress tests ([c93da9d](https://github.com/Lemon4ksan/goose-iroh/commit/c93da9de52176a0792163e58774e92fafe8a5396))
* **gossip,interop:** align /iroh-gossip/1 wire protocol with upstream iroh-gossip v0.103.0 and add live Rust interop ([7dbc002](https://github.com/Lemon4ksan/goose-iroh/commit/7dbc0023907813125dc52c00c98e788345149cd2))
* **irpc,interop:** complete irpc 1.0 parity and live Rust interop for irpc, datagrams, multipath, and mDNS ([57cd61b](https://github.com/Lemon4ksan/goose-iroh/commit/57cd61be6bb06dfe92b0c9218c437eb3ed3bc4c5))
* **lookup:** implement Pkarr BEP44 signed packets and DNS TXT / DoH discovery ([a7ed8ba](https://github.com/Lemon4ksan/goose-iroh/commit/a7ed8ba94636d8b96db4648411cf904d1b4b441f))
* **net_report:** add /generate_204 relay prober, portmapper codecs, and NetReport ([84d5b0b](https://github.com/Lemon4ksan/goose-iroh/commit/84d5b0bc8ca8be5006e67762bffd93e81ac1f873))
* **protocol:** add irpc 1.0 wire framing, streaming RPC, and Rust interop ([d7d82a8](https://github.com/Lemon4ksan/goose-iroh/commit/d7d82a88a360a0c8df6ce3006a5afc36dd8e87ea))
* **protocol:** land verified HyParView + Plumtree gossip pubsub ([441cd84](https://github.com/Lemon4ksan/goose-iroh/commit/441cd844c70a8795c5a6c6a221a5c019429f09b5))
* **relay,lookup:** land verified RelayPool failover, Prometheus metrics, mDNS, and Pkarr auto-publisher ([f799953](https://github.com/Lemon4ksan/goose-iroh/commit/f7999539ea3403c10e55fd76edae62ff8fb80f0e))
* **relay:** add native TLS server, EKM v3 auth, typed outcome metrics, and pkarr-dir lookup ([0ca8f0a](https://github.com/Lemon4ksan/goose-iroh/commit/0ca8f0a5bbf4acd5bc89fd3985d0a402c8e93688))
* **relay:** implement iroh-relay v1/v2/v3 protocol, handshake, client, and server hub ([e8446bf](https://github.com/Lemon4ksan/goose-iroh/commit/e8446bf04ed568a3a555e4ef5f30a328140d5e88))
* **relay:** serve Prometheus /metrics on iroh_relayd and export Wave 3 modules ([e974d04](https://github.com/Lemon4ksan/goose-iroh/commit/e974d0485683ee565f43e34aebeb0196ccc6737f))


### Bug Fixes

* **ci:** size smoke host buffer for 65-byte .iroh.invalid domain and shard LIT ([d8a24cd](https://github.com/Lemon4ksan/goose-iroh/commit/d8a24cd5dcdb6b69a5c3c5ae909e46ad9a8fd3c5))
* **cli:** widen u32 timeout_ms before nanosecond multiplication ([bebf6b1](https://github.com/Lemon4ksan/goose-iroh/commit/bebf6b1416a89e2348a799f95d5ad3f5fbb2b7a7))
* **endpoint,tests,ci:** fix NAT rebind recovery, magicsock test race, and fuzz C shim runner ([9c52aca](https://github.com/Lemon4ksan/goose-iroh/commit/9c52aca5ac7c7fe83ef0a01722767a354458ff37))
* **endpoint:** harden IP family selection, ALPN framing, and UDP RX/TX handling ([b99515c](https://github.com/Lemon4ksan/goose-iroh/commit/b99515c503151a0bc09f5dde3fd0a70d4b1dc7bd))
* **interop:** fix simple_dns RCODE and NxDomain debug match in rust_peer ([b4b7e9f](https://github.com/Lemon4ksan/goose-iroh/commit/b4b7e9fbff8fd688ddb46856b41b90326c7af87d))
* **relay:** record forwarded/dropped datagram and ping/pong hub metrics ([35c0739](https://github.com/Lemon4ksan/goose-iroh/commit/35c073980b073309bfd7681386582c085e2c75df))
* **security,reliability:** resolve audited bug-hunter findings with regression tests ([44a19ed](https://github.com/Lemon4ksan/goose-iroh/commit/44a19ed852458ece7fa5411945f638cb3232c477))


### Performance Improvements

* **base,lookup,net_report,apps:** eliminate kept BCE, refactor G-CRAP hotspots, and expand LIT branch tests ([2a20bee](https://github.com/Lemon4ksan/goose-iroh/commit/2a20bee9c0422ee5411e540d387e95e384df4938))
* **blobs,tests:** eliminate kept BCE, refactor high-CRAP helpers, add edge tests ([88adf7b](https://github.com/Lemon4ksan/goose-iroh/commit/88adf7b7bab1cb74d1bb60536635b6239b54abfb))
* **protocol,endpoint,blobs:** split gossip, remove smells, eliminate kept BCE ([b283f23](https://github.com/Lemon4ksan/goose-iroh/commit/b283f239720c0821026bfe1e6b2f75d50fa1ab1f))

## Changelog
