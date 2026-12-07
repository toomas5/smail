//! iroh transport: QUIC connections dialed by endpoint key, with hole punching
//! and relay fallback. A link is a (cached) connection; one request = one
//! bidirectional stream: the client writes the frame and finishes, the server
//! writes the reply.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router as IrohRouter};
use iroh::{Endpoint, EndpointId, RelayMode, RelayUrl, SecretKey};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use super::{Inbound, Link, NetKind, NetPart, NetState, Route, Transport};
use crate::crypto::wire::MAX_FRAME_BYTES;

pub const KIND: &str = "iroh";
pub const ALPN: &[u8] = b"smail";

type Conns = Arc<Mutex<HashMap<EndpointId, Connection>>>;

pub struct IrohTransport {
    endpoint: Endpoint,
    router: IrohRouter,
    conns: Conns,
    online: Arc<AtomicBool>,
}

#[derive(Debug)]
struct Handler {
    inbound: mpsc::Sender<Inbound>,
}

impl ProtocolHandler for Handler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let from = Route { kind: KIND.into(), payload: conn.remote_id().as_bytes().to_vec() };
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let inbound = self.inbound.clone();
            let from = from.clone();
            tokio::spawn(async move {
                let Ok(frame) = recv.read_to_end(MAX_FRAME_BYTES).await else { return };
                let (rtx, rrx) = oneshot::channel();
                if inbound.send(Inbound { frame, from: Some(from), via: KIND, reply: rtx }).await.is_err() {
                    return;
                }
                let reply = rrx.await.unwrap_or_default();
                let _ = send.write_all(&reply).await;
                let _ = send.finish();
                // Give the peer a moment to read before the stream is dropped.
                let _ = send.stopped().await;
            });
        }
        Ok(())
    }
}

impl IrohTransport {
    /// Bind an endpoint with the n0 defaults (public relays + pkarr address
    /// lookup), or a custom relay.
    pub async fn bind(secret: &[u8; 32], relay: Option<RelayUrl>, inbound: mpsc::Sender<Inbound>) -> Result<Arc<Self>> {
        let mut builder =
            Endpoint::builder(presets::N0).secret_key(SecretKey::from_bytes(secret)).alpns(vec![ALPN.to_vec()]);
        if let Some(url) = relay {
            builder = builder.relay_mode(RelayMode::custom([url]));
        }
        let endpoint = builder.bind().await.context("starting network endpoint")?;
        Self::from_endpoint(endpoint, inbound)
    }

    /// Bind a local-only endpoint (no relays; addresses come from `lookup`) for tests.
    pub async fn bind_local(
        secret: &[u8; 32],
        lookup: iroh::address_lookup::MemoryLookup,
        inbound: mpsc::Sender<Inbound>,
    ) -> Result<Arc<Self>> {
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(secret))
            .relay_mode(RelayMode::Disabled)
            .address_lookup(lookup)
            .bind_addr("127.0.0.1:0")
            .map_err(|e| anyhow!("bind address: {e}"))?
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .context("starting local endpoint")?;
        Self::from_endpoint(endpoint, inbound)
    }

    fn from_endpoint(endpoint: Endpoint, inbound: mpsc::Sender<Inbound>) -> Result<Arc<Self>> {
        let router = IrohRouter::builder(endpoint.clone()).accept(ALPN, Handler { inbound }).spawn();
        let online = Arc::new(AtomicBool::new(false));
        {
            let ep = endpoint.clone();
            let online = online.clone();
            tokio::spawn(async move {
                ep.online().await;
                online.store(true, Ordering::Relaxed);
            });
        }
        Ok(Arc::new(Self { endpoint, router, conns: Arc::new(Mutex::new(HashMap::new())), online }))
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

async fn connection(endpoint: &Endpoint, conns: &Conns, id: EndpointId) -> Result<Connection> {
    if let Some(c) = conns.lock().expect("conns lock").get(&id)
        && c.close_reason().is_none()
    {
        return Ok(c.clone());
    }
    let conn = endpoint.connect(id, ALPN).await.map_err(|e| anyhow!("could not connect: {e}"))?;
    conns.lock().expect("conns lock").insert(id, conn.clone());
    Ok(conn)
}

async fn request_on(conn: &Connection, frame: &[u8]) -> Result<Vec<u8>> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| anyhow!("stream: {e}"))?;
    send.write_all(frame).await.map_err(|e| anyhow!("send: {e}"))?;
    send.finish().map_err(|e| anyhow!("send: {e}"))?;
    recv.read_to_end(MAX_FRAME_BYTES).await.map_err(|e| anyhow!("receive: {e}"))
}

struct IrohLink {
    endpoint: Endpoint,
    conns: Conns,
    id: EndpointId,
    conn: Mutex<Connection>,
}

#[async_trait]
impl Link for IrohLink {
    async fn request(&self, frame: Vec<u8>) -> Result<Vec<u8>> {
        let conn = self.conn.lock().expect("link lock").clone();
        match request_on(&conn, &frame).await {
            Ok(r) => Ok(r),
            Err(e) => {
                // A cached connection may have died silently; retry once on a fresh one.
                debug!("iroh request failed, reconnecting: {e}");
                self.conns.lock().expect("conns lock").remove(&self.id);
                let fresh = connection(&self.endpoint, &self.conns, self.id).await?;
                *self.conn.lock().expect("link lock") = fresh.clone();
                request_on(&fresh, &frame).await
            }
        }
    }
}

#[async_trait]
impl Transport for IrohTransport {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn local_route(&self) -> Option<Route> {
        Some(Route { kind: KIND.into(), payload: self.endpoint.id().as_bytes().to_vec() })
    }

    async fn connect(&self, to: &Route) -> Result<Box<dyn Link>> {
        let bytes: [u8; 32] = to.payload.as_slice().try_into().map_err(|_| anyhow!("bad iroh address"))?;
        let id = EndpointId::from_bytes(&bytes).map_err(|_| anyhow!("bad iroh address"))?;
        let conn = connection(&self.endpoint, &self.conns, id).await?;
        Ok(Box::new(IrohLink {
            endpoint: self.endpoint.clone(),
            conns: self.conns.clone(),
            id,
            conn: Mutex::new(conn),
        }))
    }

    fn status(&self) -> String {
        if self.online.load(Ordering::Relaxed) { tr!("network ready").into() } else { tr!("connecting…").into() }
    }

    fn parts(&self) -> Vec<NetPart> {
        let state = if self.online.load(Ordering::Relaxed) { NetState::Ready } else { NetState::Working(None) };
        vec![NetPart { kind: NetKind::Direct, state, bridge: false }]
    }

    async fn shutdown(&self) {
        let _ = self.router.shutdown().await;
        self.endpoint.close().await;
    }
}
