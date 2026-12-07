//! In-process transport and directory for tests: a fake network where nodes
//! can be taken offline and replies can be dropped to simulate lost acks.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};

use super::{Directory, Inbound, Link, Route, Transport};
use crate::identity::{AddressRecord, Identity, IdentityPub};
use crate::util::random_bytes;

pub const KIND: &str = "mem";
/// Kind of the Tor-like test transport (see [`MemoryNet::tor_transport`]).
pub const TOR_KIND: &str = "memtor";

#[derive(Default)]
struct NetInner {
    nodes: HashMap<Vec<u8>, Node>,
    directory: HashMap<IdentityPub, Vec<AddressRecord>>,
    /// addr -> number of upcoming replies to drop for requests sent *from* addr.
    drop_replies: HashMap<Vec<u8>, usize>,
    /// (from, to) -> connection attempts.
    connects: HashMap<(Vec<u8>, Vec<u8>), usize>,
    /// (from, to) pairs that can't reach each other that way (the other way
    /// still works, replies included).
    blocked: HashSet<(Vec<u8>, Vec<u8>)>,
}

struct Node {
    tx: mpsc::Sender<Inbound>,
    online: bool,
}

#[derive(Clone, Default)]
pub struct MemoryNet {
    inner: Arc<Mutex<NetInner>>,
}

impl MemoryNet {
    pub fn new() -> Self {
        Self::default()
    }

    /// A transport at a fresh random address.
    pub fn transport(&self, inbound: mpsc::Sender<Inbound>) -> Arc<MemoryTransport> {
        self.transport_at(random_bytes::<16>().to_vec(), inbound)
    }

    pub fn transport_at(&self, addr: Vec<u8>, inbound: mpsc::Sender<Inbound>) -> Arc<MemoryTransport> {
        self.inner.lock().unwrap().nodes.insert(addr.clone(), Node { tx: inbound, online: true });
        Arc::new(MemoryTransport::new(self.clone(), addr, KIND, false))
    }

    /// A transport that reports failed attempts as expensive (like Tor).
    pub fn expensive_transport(&self, inbound: mpsc::Sender<Inbound>) -> Arc<MemoryTransport> {
        let addr = random_bytes::<16>().to_vec();
        self.inner.lock().unwrap().nodes.insert(addr.clone(), Node { tx: inbound, online: true });
        Arc::new(MemoryTransport::new(self.clone(), addr, KIND, true))
    }

    /// A Tor-like transport: expensive, its own address kind, its address is
    /// the identity (so anyone can be tried from their code alone, like an
    /// onion address), and it can be held in a "starting" state.
    pub fn tor_transport(&self, me: &IdentityPub, inbound: mpsc::Sender<Inbound>) -> Arc<MemoryTransport> {
        let addr = me.as_bytes().to_vec();
        self.inner.lock().unwrap().nodes.insert(addr.clone(), Node { tx: inbound, online: true });
        Arc::new(MemoryTransport::new(self.clone(), addr, TOR_KIND, true))
    }

    /// How many times `from` tried to connect to `to`.
    pub fn connects(&self, from: &[u8], to: &[u8]) -> usize {
        self.inner.lock().unwrap().connects.get(&(from.to_vec(), to.to_vec())).copied().unwrap_or(0)
    }

    pub fn directory(&self) -> Arc<MemoryDirectory> {
        Arc::new(MemoryDirectory { net: self.clone() })
    }

    pub fn set_online(&self, addr: &[u8], online: bool) {
        if let Some(n) = self.inner.lock().unwrap().nodes.get_mut(addr) {
            n.online = online;
        }
    }

    /// Drop the reply to the next `n` requests sent from `addr` (the request is
    /// still delivered and processed).
    pub fn drop_replies_from(&self, addr: &[u8], n: usize) {
        self.inner.lock().unwrap().drop_replies.insert(addr.to_vec(), n);
    }

    /// Stop (or let again) `from` reaching `to`; `to` can still reach `from`.
    pub fn block(&self, from: &[u8], to: &[u8], blocked: bool) {
        let pair = (from.to_vec(), to.to_vec());
        let mut inner = self.inner.lock().unwrap();
        if blocked {
            inner.blocked.insert(pair);
        } else {
            inner.blocked.remove(&pair);
        }
    }

    pub fn remove(&self, addr: &[u8]) {
        self.inner.lock().unwrap().nodes.remove(addr);
    }
}

pub struct MemoryTransport {
    net: MemoryNet,
    addr: Vec<u8>,
    kind: &'static str,
    expensive: bool,
    starting: AtomicBool,
}

impl MemoryTransport {
    fn new(net: MemoryNet, addr: Vec<u8>, kind: &'static str, expensive: bool) -> Self {
        Self { net, addr, kind, expensive, starting: AtomicBool::new(false) }
    }

    pub fn addr(&self) -> &[u8] {
        &self.addr
    }

    /// Pretend to be still starting up (like Tor bootstrapping), or done.
    pub fn set_starting(&self, starting: bool) {
        self.starting.store(starting, Ordering::Relaxed);
    }
}

struct MemoryLink {
    net: MemoryNet,
    kind: &'static str,
    from: Vec<u8>,
    to: Vec<u8>,
}

impl MemoryNet {
    fn reachable(&self, from: &[u8], to: &[u8]) -> Result<mpsc::Sender<Inbound>> {
        let inner = self.inner.lock().unwrap();
        let me_online = inner.nodes.get(from).map(|n| n.online).unwrap_or(false);
        let node = inner.nodes.get(to).ok_or_else(|| anyhow!("no such node"))?;
        if !me_online || !node.online || inner.blocked.contains(&(from.to_vec(), to.to_vec())) {
            return Err(anyhow!("unreachable"));
        }
        Ok(node.tx.clone())
    }
}

#[async_trait]
impl Link for MemoryLink {
    async fn request(&self, frame: Vec<u8>) -> Result<Vec<u8>> {
        let tx = self.net.reachable(&self.from, &self.to)?;
        let (rtx, rrx) = oneshot::channel();
        let from = Route { kind: self.kind.into(), payload: self.from.clone() };
        tx.send(Inbound { frame, from: Some(from), via: self.kind, reply: rtx })
            .await
            .map_err(|_| anyhow!("node stopped"))?;
        let reply = tokio::time::timeout(Duration::from_secs(10), rrx)
            .await
            .map_err(|_| anyhow!("timed out"))?
            .unwrap_or_default();
        let mut inner = self.net.inner.lock().unwrap();
        if let Some(n) = inner.drop_replies.get_mut(&self.from)
            && *n > 0
        {
            *n -= 1;
            return Err(anyhow!("reply lost"));
        }
        Ok(reply)
    }
}

#[async_trait]
impl Transport for MemoryTransport {
    fn kind(&self) -> &'static str {
        self.kind
    }

    fn local_route(&self) -> Option<Route> {
        Some(Route { kind: self.kind.into(), payload: self.addr.clone() })
    }

    fn implicit_route(&self, id: &IdentityPub) -> Option<Route> {
        (self.kind == TOR_KIND && id.as_bytes()[..] != self.addr[..])
            .then(|| Route { kind: TOR_KIND.into(), payload: id.as_bytes().to_vec() })
    }

    fn expensive(&self) -> bool {
        self.expensive
    }

    fn starting(&self) -> bool {
        self.starting.load(Ordering::Relaxed)
    }

    async fn connect(&self, to: &Route) -> Result<Box<dyn Link>> {
        *self.net.inner.lock().unwrap().connects.entry((self.addr.clone(), to.payload.clone())).or_default() += 1;
        self.net.reachable(&self.addr, &to.payload)?;
        Ok(Box::new(MemoryLink {
            net: self.net.clone(),
            kind: self.kind,
            from: self.addr.clone(),
            to: to.payload.clone(),
        }))
    }
}

pub struct MemoryDirectory {
    net: MemoryNet,
}

#[async_trait]
impl Directory for MemoryDirectory {
    async fn publish(&self, identity: &Identity, records: &[AddressRecord]) -> Result<()> {
        self.net.inner.lock().unwrap().directory.insert(identity.public(), records.to_vec());
        Ok(())
    }

    async fn resolve(&self, id: &IdentityPub) -> Result<Vec<AddressRecord>> {
        Ok(self.net.inner.lock().unwrap().directory.get(id).cloned().unwrap_or_default())
    }
}
