// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh_base::EndpointId;
use iroh_dns::pkarr::SignedPacket;
use n0_error::{Result, StdResultExt, anyerr};
use tokio::{
    net::TcpListener,
    sync::{Notify, RwLock},
    task::JoinHandle,
};

#[derive(Default)]
struct PkarrStore {
    packets: RwLock<BTreeMap<String, Vec<u8>>>,
    notify: Notify,
}

pub struct PkarrHttpServer {
    pub base_url: String,
    store: Arc<PkarrStore>,
    task: JoinHandle<()>,
}

impl PkarrHttpServer {
    pub async fn spawn() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.anyerr()?;
        let addr: SocketAddr = listener.local_addr().anyerr()?;
        let base_url = format!("http://{addr}/pkarr");
        let store = Arc::new(PkarrStore::default());
        let task_store = Arc::clone(&store);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&task_store);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| handle_req(req, Arc::clone(&st)));
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Ok(Self {
            base_url,
            store,
            task,
        })
    }

    pub async fn wait_for_key(&self, id: &EndpointId) -> Result<()> {
        let z32 = id.to_z32();
        loop {
            let notified = self.store.notify.notified();
            if self.store.packets.read().await.contains_key(&z32) {
                return Ok(());
            }
            notified.await;
        }
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

async fn handle_req(
    req: Request<Incoming>,
    store: Arc<PkarrStore>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let Some(z32) = path.strip_prefix("/pkarr/") else {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .expect("valid response"));
    };
    let Ok(endpoint_id) = EndpointId::from_z32(z32) else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(b"bad z32")))
            .expect("valid response"));
    };

    match *req.method() {
        Method::PUT => {
            let body = req.into_body().collect().await?.to_bytes();
            if SignedPacket::from_relay_payload(&endpoint_id, &body).is_err() {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from_static(b"invalid pkarr signature")))
                    .expect("valid response"));
            }
            store
                .packets
                .write()
                .await
                .insert(z32.to_string(), body.to_vec());
            store.notify.notify_waiters();
            Ok(Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .expect("valid response"))
        }
        Method::GET => {
            let guard = store.packets.read().await;
            if let Some(payload) = guard.get(z32) {
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/octet-stream")
                    .body(Full::new(Bytes::copy_from_slice(payload)))
                    .expect("valid response"))
            } else {
                Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .expect("valid response"))
            }
        }
        _ => Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .expect("valid response")),
    }
}

pub fn make_relay_test_url(port: u16, tls: bool) -> Result<iroh_base::RelayUrl> {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://127.0.0.1:{port}/")
        .parse()
        .map_err(|e| anyerr!("bad relay url: {e}"))
}
