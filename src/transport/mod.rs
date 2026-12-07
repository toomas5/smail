//! Transport abstraction.
//!
//! **Hard rule:** layers above this module only ever say "give me a link to
//! identity X" ([`Router::link`]), send request frames over the resulting
//! [`PeerLink`], and receive [`Inbound`] frames. They never learn whether iroh
//! or Tor carried the bytes. Network addresses are [`AddressRecord`]s signed
//! by the identity key; only transports interpret their payloads.
//!
//! Connecting is separate from sending so the engine only advances its
//! encryption state once a peer is actually reachable.
//!
//! Links are kept open and reused while they are in use, and concurrent
//! callers asking for the same peer share one connection attempt. That matters
//! for Tor, where every attempt costs directory lookups and several circuits.

pub mod iroh;
pub mod memory;
pub mod pkarr;
#[cfg(feature = "tor")]
pub mod tor;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use tokio::sync::oneshot;

use crate::identity::{AddressRecord, Identity, IdentityPub, filter_address_records};
use crate::util::now_ms;

/// Address kind of Tor onion routes (defined here so it exists in builds without Tor).
pub const TOR_KIND: &str = "tor";
/// An open link unused for this long is closed (Tor services drop idle streams after 120 s).
const LINK_IDLE: Duration = Duration::from_secs(100);
/// Routes of a transport that is still starting are skipped for at most this long.
const STARTUP_GRACE: Duration = Duration::from_secs(180);

/// An opaque transport address (the `kind` + `payload` of an [`AddressRecord`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Route {
    pub kind: String,
    pub payload: Vec<u8>,
}

impl Route {
    pub fn matches(&self, r: &AddressRecord) -> bool {
        self.kind == r.kind && self.payload == r.payload
    }

    fn of(r: &AddressRecord) -> Self {
        Self { kind: r.kind.clone(), payload: r.payload.clone() }
    }
}

/// A frame that arrived from the network. Send the reply bytes on `reply`
/// (dropping it sends an empty reply).
pub struct Inbound {
    pub frame: Vec<u8>,
    /// Where it came from, if the transport knows (opaque).
    pub from: Option<Route>,
    /// Kind of the transport that carried it (e.g. `"tor"`), for display.
    pub via: &'static str,
    pub reply: oneshot::Sender<Vec<u8>>,
}

/// A part of the network, as the status bar shows it (one dot each).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetKind {
    /// Direct connections (and relays) on the internet.
    Direct,
    Tor,
    /// Our onion service: others reaching us over Tor.
    Onion,
}

/// How a part of the network is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetState {
    /// Waits for another part (the onion service for Tor).
    Waiting,
    /// Getting ready, with how far when that's known.
    Working(Option<u8>),
    Ready,
    /// Can't get ready by itself (Tor blocked, the onion service down).
    Trouble,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetPart {
    pub kind: NetKind,
    pub state: NetState,
    /// Tor through a bridge.
    pub bridge: bool,
}

/// An open connection to one peer: request in, reply out.
#[async_trait]
pub trait Link: Send + Sync {
    async fn request(&self, frame: Vec<u8>) -> Result<Vec<u8>>;
}

#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// Address kind this transport handles, e.g. `"iroh"`.
    fn kind(&self) -> &'static str;
    /// Our own address on this transport, if others can reach us on it.
    fn local_route(&self) -> Option<Route>;
    /// An address that follows from the identity alone (Tor: the onion address).
    fn implicit_route(&self, _id: &IdentityPub) -> Option<Route> {
        None
    }
    async fn connect(&self, to: &Route) -> Result<Box<dyn Link>>;
    fn connect_timeout(&self) -> Duration {
        Duration::from_secs(15)
    }
    fn request_timeout(&self) -> Duration {
        Duration::from_secs(15)
    }
    /// Whether a failed attempt is costly (Tor: descriptor downloads and several
    /// circuits). Peers reached this way are retried much less often.
    fn expensive(&self) -> bool {
        false
    }
    /// Still starting up (Tor bootstrapping): attempts now would only wait.
    fn starting(&self) -> bool {
        false
    }
    /// Getting ready (Tor bootstrapping), not stuck: the UI shows it moving.
    fn bootstrapping(&self) -> bool {
        false
    }
    /// Can't get ready by itself (Tor blocked): the UI explains what to do.
    fn stuck(&self) -> bool {
        false
    }
    /// Short human-readable status for the UI, in the user's language.
    fn status(&self) -> String {
        String::new()
    }
    /// The parts of the network this transport makes up, for the status bar.
    fn parts(&self) -> Vec<NetPart> {
        Vec::new()
    }
    async fn shutdown(&self) {}
}

/// Maps an identity to its current signed address records (e.g. via pkarr).
#[async_trait]
pub trait Directory: Send + Sync + 'static {
    async fn publish(&self, identity: &Identity, records: &[AddressRecord]) -> Result<()>;
    async fn resolve(&self, id: &IdentityPub) -> Result<Vec<AddressRecord>>;
}

/// A [`Link`] with the transport's request timeout applied.
pub struct PeerLink {
    inner: Box<dyn Link>,
    timeout: Duration,
    pub kind: &'static str,
    /// Milliseconds since `opened` at the last successful request.
    last_ok: AtomicU64,
    opened: Instant,
}

impl PeerLink {
    fn new(inner: Box<dyn Link>, timeout: Duration, kind: &'static str) -> Self {
        Self { inner, timeout, kind, last_ok: AtomicU64::new(0), opened: Instant::now() }
    }

    pub async fn request(&self, frame: Vec<u8>) -> Result<Vec<u8>> {
        let reply =
            tokio::time::timeout(self.timeout, self.inner.request(frame)).await.map_err(|_| anyhow!("timed out"))??;
        self.last_ok.store(self.opened.elapsed().as_millis() as u64, Ordering::Relaxed);
        Ok(reply)
    }

    fn idle_for(&self) -> Duration {
        self.opened.elapsed().saturating_sub(Duration::from_millis(self.last_ok.load(Ordering::Relaxed)))
    }
}

/// Why a peer couldn't be reached, from least to most telling. [`Router::link`]
/// reports the most telling reason among the routes it tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unreachable {
    /// No address is known or published for them.
    NoAddress,
    /// Tor is still starting, so Tor routes weren't tried yet.
    TorStarting,
    /// Tried Tor: their onion service wasn't found or didn't answer.
    NotOnTor,
    /// A direct address didn't answer: most likely they're offline.
    Offline,
}

/// The error [`Router::link`] fails with (downcast the `anyhow::Error` to read it).
#[derive(Clone, Debug)]
pub struct DialError {
    pub reason: Unreachable,
    detail: String,
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for DialError {}

/// The records from a peer's most recent run (everything one run publishes
/// shares its `seq`): the transports they use now.
pub fn latest_records(records: &[AddressRecord]) -> Vec<AddressRecord> {
    let newest = records.iter().map(|r| r.seq).max();
    records.iter().filter(|r| Some(r.seq) == newest).cloned().collect()
}

/// Tor attempts to a peer that also has a direct address are spaced out on
/// their own: after a failure, from this, doubling up to `TOR_RETRY_MAX`.
const TOR_RETRY_MIN: Duration = Duration::from_secs(60);
const TOR_RETRY_MAX: Duration = Duration::from_secs(30 * 60);

/// The last failed attempt to reach a peer (shared with callers that waited for it).
type DialGate = Arc<tokio::sync::Mutex<Option<(Instant, DialError)>>>;

struct TorRetry {
    next: Instant,
    delay: Duration,
}

/// What one dial tried, and the most telling reason it failed.
#[derive(Default)]
struct Attempt {
    tried: Vec<Route>,
    failure: Option<(Unreachable, String)>,
}

impl Attempt {
    fn failed(&mut self, reason: Unreachable, detail: String) {
        if self.failure.as_ref().is_none_or(|(r, _)| reason >= *r) {
            self.failure = Some((reason, detail));
        }
    }

    fn into_error(self) -> DialError {
        let (reason, detail) =
            self.failure.unwrap_or((Unreachable::NoAddress, "no usable address for this contact".into()));
        DialError { reason, detail }
    }
}

/// Routes "connect to identity X" onto concrete transports.
pub struct Router {
    identity: Arc<Identity>,
    transports: Vec<Arc<dyn Transport>>,
    directory: Option<Arc<dyn Directory>>,
    routes: Mutex<HashMap<IdentityPub, Vec<AddressRecord>>>,
    links: Mutex<HashMap<IdentityPub, Arc<PeerLink>>>,
    dials: Mutex<HashMap<IdentityPub, DialGate>>,
    tor_retry: Mutex<HashMap<IdentityPub, TorRetry>>,
    started: Instant,
    seq: u64,
}

impl Router {
    pub fn new(
        identity: Arc<Identity>,
        transports: Vec<Arc<dyn Transport>>,
        directory: Option<Arc<dyn Directory>>,
    ) -> Self {
        Self {
            identity,
            transports,
            directory,
            routes: Mutex::new(HashMap::new()),
            links: Mutex::new(HashMap::new()),
            dials: Mutex::new(HashMap::new()),
            tor_retry: Mutex::new(HashMap::new()),
            started: Instant::now(),
            seq: now_ms(),
        }
    }

    /// Our own addresses, signed by our identity.
    pub fn local_records(&self) -> Vec<AddressRecord> {
        self.transports
            .iter()
            .filter_map(|t| t.local_route())
            .map(|r| self.identity.sign_address(&r.kind, r.payload, self.seq))
            .collect()
    }

    pub fn has_directory(&self) -> bool {
        self.directory.is_some()
    }

    pub fn kinds(&self) -> Vec<&'static str> {
        self.transports.iter().map(|t| t.kind()).collect()
    }

    /// Whether we can only reach people over expensive transports (Tor-only mode).
    pub fn only_expensive(&self) -> bool {
        !self.transports.is_empty() && self.transports.iter().all(|t| t.expensive())
    }

    /// Remember verified addresses for `id` (newest per kind wins).
    pub fn learn(&self, id: &IdentityPub, records: &[AddressRecord]) {
        let mut routes = self.routes.lock().expect("routes lock");
        let mut all = routes.remove(id).unwrap_or_default();
        all.extend(records.iter().cloned());
        let kept = filter_address_records(id, all);
        if !kept.is_empty() {
            routes.insert(*id, kept);
        }
    }

    /// Replace what we know about `id` with `records`, their complete current
    /// list (from a profile they sent): addresses they no longer have are dropped.
    pub fn replace(&self, id: &IdentityPub, records: &[AddressRecord]) {
        let kept = filter_address_records(id, records.to_vec());
        let mut routes = self.routes.lock().expect("routes lock");
        if kept.is_empty() {
            routes.remove(id);
        } else {
            routes.insert(*id, kept);
        }
    }

    pub fn known(&self, id: &IdentityPub) -> Vec<AddressRecord> {
        self.routes.lock().expect("routes lock").get(id).cloned().unwrap_or_default()
    }

    /// Forget everything about `id`, including any open link.
    pub fn forget(&self, id: &IdentityPub) {
        self.routes.lock().expect("routes lock").remove(id);
        self.links.lock().expect("links lock").remove(id);
        self.tor_retry.lock().expect("tor retry lock").remove(id);
    }

    fn cheap_kind(&self, kind: &str) -> bool {
        self.transports.iter().any(|t| !t.expensive() && t.kind() == kind)
    }

    /// Whether reaching `id` takes an expensive transport (Tor): their latest
    /// addresses offer nothing cheaper that we have, and a directory lookup
    /// couldn't find something cheaper either.
    pub fn expensive_for(&self, id: &IdentityPub) -> bool {
        let latest = latest_records(&self.known(id));
        if latest.iter().any(|r| self.cheap_kind(&r.kind)) {
            return false;
        }
        let by_tor = self
            .transports
            .iter()
            .any(|t| t.expensive() && (t.implicit_route(id).is_some() || latest.iter().any(|r| r.kind == t.kind())));
        let lookup_may_help =
            latest.is_empty() && self.directory.is_some() && self.transports.iter().any(|t| !t.expensive());
        by_tor && !lookup_may_help
    }

    /// A transport that is still starting (for at most a few minutes): its
    /// routes are skipped, as an attempt would only wait.
    fn waiting(&self, t: &Arc<dyn Transport>) -> bool {
        self.started.elapsed() <= STARTUP_GRACE && t.starting()
    }

    /// Whether some transport is still starting.
    pub fn any_starting(&self) -> bool {
        self.transports.iter().any(|t| self.waiting(t))
    }

    /// False only while *every* transport is still starting (Tor-only mode
    /// before Tor is up), so the engine doesn't burn attempts and retry delays.
    /// Direct connections never wait for Tor.
    pub fn ready(&self) -> bool {
        self.transports.is_empty() || self.transports.iter().any(|t| !self.waiting(t))
    }

    /// Announce our addresses in the directory.
    pub async fn publish(&self) -> Result<()> {
        match &self.directory {
            Some(d) => d.publish(&self.identity, &self.local_records()).await,
            None => Ok(()),
        }
    }

    /// We just heard from `id`: Tor attempts to them needn't wait any longer.
    pub fn heard_from(&self, id: &IdentityPub) {
        self.tor_retry.lock().expect("tor retry lock").remove(id);
    }

    fn tor_due(&self, id: &IdentityPub) -> bool {
        self.tor_retry.lock().expect("tor retry lock").get(id).is_none_or(|r| r.next <= Instant::now())
    }

    fn tor_failed(&self, id: &IdentityPub) {
        let mut retry = self.tor_retry.lock().expect("tor retry lock");
        let delay = retry.get(id).map(|r| (r.delay * 2).min(TOR_RETRY_MAX)).unwrap_or(TOR_RETRY_MIN);
        retry.insert(*id, TorRetry { next: Instant::now() + delay, delay });
    }

    fn cached_link(&self, to: &IdentityPub) -> Option<Arc<PeerLink>> {
        let mut links = self.links.lock().expect("links lock");
        match links.get(to) {
            Some(l) if l.idle_for() < LINK_IDLE => Some(l.clone()),
            Some(_) => {
                links.remove(to);
                None
            }
            None => None,
        }
    }

    /// A link to whoever holds identity `to`, reusing an open one. Callers
    /// asking at the same time share one connection attempt (and its failure).
    /// The flag is `true` for a link that was already open: if it fails, it may
    /// just have gone stale, and one fresh attempt is worthwhile.
    ///
    /// With `guess`, addresses that follow from the identity alone (their onion
    /// address) are tried even when what we know about them says they don't
    /// use that transport: for someone who hasn't accepted us yet, and so can't
    /// tell us their current addresses.
    ///
    /// Failures carry a [`DialError`] saying why.
    pub async fn link(&self, to: &IdentityPub, guess: bool) -> Result<(Arc<PeerLink>, bool)> {
        if let Some(l) = self.cached_link(to) {
            return Ok((l, true));
        }
        let asked = Instant::now();
        let gate = self.dials.lock().expect("dials lock").entry(*to).or_default().clone();
        let mut last_failure = gate.lock().await;
        if let Some(l) = self.cached_link(to) {
            // Someone else just connected while we waited.
            return Ok((l, false));
        }
        if let Some((at, err)) = &*last_failure
            && *at >= asked
        {
            return Err(err.clone().into());
        }
        match self.dial(to, guess).await {
            Ok(link) => {
                let link = Arc::new(link);
                self.links.lock().expect("links lock").insert(*to, link.clone());
                self.heard_from(to);
                *last_failure = None;
                Ok((link, false))
            }
            Err(e) => {
                *last_failure = Some((Instant::now(), e.clone()));
                Err(e.into())
            }
        }
    }

    /// Stop reusing `link` (a request on it failed).
    pub fn drop_link(&self, to: &IdentityPub, link: &Arc<PeerLink>) {
        let mut links = self.links.lock().expect("links lock");
        if links.get(to).is_some_and(|l| Arc::ptr_eq(l, link)) {
            links.remove(to);
        }
    }

    async fn resolve(&self, id: &IdentityPub) -> Result<Vec<AddressRecord>> {
        let d = self.directory.as_ref().ok_or_else(|| anyhow!("no address known for this contact"))?;
        let found = filter_address_records(id, d.resolve(id).await?);
        if found.is_empty() {
            return Err(anyhow!("contact is not reachable right now (no published address)"));
        }
        self.learn(id, &found);
        Ok(found)
    }

    async fn try_route(&self, t: &Arc<dyn Transport>, route: &Route) -> Result<PeerLink, (Unreachable, String)> {
        let reason = if t.expensive() { Unreachable::NotOnTor } else { Unreachable::Offline };
        match tokio::time::timeout(t.connect_timeout(), t.connect(route)).await {
            Ok(Ok(inner)) => Ok(PeerLink::new(inner, t.request_timeout(), t.kind())),
            Ok(Err(e)) => Err((reason, format!("{e:#}"))),
            Err(_) => Err((reason, "timed out connecting".into())),
        }
    }

    /// Try one route, unless it was tried already in this dial, its transport
    /// is still starting, or it's a Tor route that isn't due yet while a
    /// cheaper route exists (`cheap`).
    async fn try_transport(
        &self,
        to: &IdentityPub,
        t: &Arc<dyn Transport>,
        route: Route,
        cheap: bool,
        at: &mut Attempt,
    ) -> Option<PeerLink> {
        if at.tried.contains(&route) {
            return None;
        }
        if self.waiting(t) {
            let what = if t.kind() == TOR_KIND { "Tor".to_string() } else { t.kind().to_string() };
            at.failed(Unreachable::TorStarting, format!("{what} is still starting"));
            return None;
        }
        if t.expensive() && cheap && !self.tor_due(to) {
            return None;
        }
        at.tried.push(route.clone());
        match self.try_route(t, &route).await {
            Ok(link) => Some(link),
            Err((reason, detail)) => {
                if t.expensive() {
                    self.tor_failed(to);
                }
                at.failed(reason, detail);
                None
            }
        }
    }

    /// Try `records` in transport order.
    async fn try_records(&self, to: &IdentityPub, records: &[AddressRecord], at: &mut Attempt) -> Option<PeerLink> {
        let cheap = records.iter().any(|r| self.cheap_kind(&r.kind));
        for t in &self.transports {
            for r in records.iter().filter(|r| r.kind == t.kind()) {
                if let Some(link) = self.try_transport(to, t, Route::of(r), cheap, at).await {
                    return Some(link);
                }
            }
        }
        None
    }

    /// Open a link: their latest known addresses first, then a fresh directory
    /// lookup, then addresses implied by the identity: with `guess`, or when
    /// none of their known addresses is one we can use (nothing known, or they
    /// last used a transport we don't have now, e.g. after switching to Tor
    /// only). No route is tried twice.
    async fn dial(&self, to: &IdentityPub, guess: bool) -> Result<PeerLink, DialError> {
        let mut at = Attempt::default();
        let known = latest_records(&self.known(to));
        if let Some(link) = self.try_records(to, &known, &mut at).await {
            return Ok(link);
        }
        let mut fresh = Vec::new();
        if self.directory.is_some() {
            match self.resolve(to).await {
                Ok(found) => {
                    fresh = latest_records(&found);
                    if let Some(link) = self.try_records(to, &fresh, &mut at).await {
                        return Ok(link);
                    }
                }
                Err(e) => at.failed(Unreachable::NoAddress, format!("{e:#}")),
            }
        }
        let usable = known.iter().chain(&fresh).any(|r| self.transports.iter().any(|t| t.kind() == r.kind));
        if guess || !usable {
            let cheap = known.iter().chain(&fresh).any(|r| self.cheap_kind(&r.kind));
            for t in &self.transports {
                if let Some(route) = t.implicit_route(to)
                    && let Some(link) = self.try_transport(to, t, route, cheap, &mut at).await
                {
                    return Ok(link);
                }
            }
        }
        Err(at.into_error())
    }

    pub fn status(&self) -> String {
        self.transports.iter().map(|t| t.status()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ")
    }

    /// Every part of the network, in the order the transports were given.
    pub fn parts(&self) -> Vec<NetPart> {
        self.transports.iter().flat_map(|t| t.parts()).collect()
    }

    /// Some transport is getting ready.
    pub fn bootstrapping(&self) -> bool {
        self.transports.iter().any(|t| t.bootstrapping())
    }

    /// Some transport is stuck.
    pub fn stuck(&self) -> bool {
        self.transports.iter().any(|t| t.stuck())
    }

    pub async fn shutdown(&self) {
        self.links.lock().expect("links lock").clear();
        for t in &self.transports {
            t.shutdown().await;
        }
    }
}
