//! Tor transport (private mode), built on Arti.
//!
//! Each smail running with Tor hosts an onion service whose key **is** the
//! identity key. A contact code therefore also names an onion address, so Tor
//! users need no directory lookups and never touch a clearnet server. (Tor
//! uses the onion identity key only to derive blinded keys; it never signs
//! with it directly, so this cannot be confused with smail's own signatures.)
//!
//! The onion key lives only in Arti's in-memory keystore. The `tor/` folder
//! holds Tor's public directory cache and the service's non-secret state.
//!
//! One link is one Tor stream carrying length-prefixed request/reply frames.
//!
//! **Bridges.** With bridge lines configured, Tor enters the network through
//! those unlisted relays instead of public guards, so the local network can't
//! spot Tor by the relay addresses. Plain bridges are built in. Disguised
//! bridges (obfs4, webtunnel, ...) need a helper program such as `lyrebird`,
//! which Arti starts on demand.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, StreamPrefs, TorClient};
use async_trait::async_trait;
use futures::StreamExt;
use safelog::DisplayRedacted;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tor_cell::relaycell::msg::Connected;
use tor_config::{BoolOrAuto, ExplicitOrAuto};
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::ed25519;
use tor_rtcompat::PreferredRuntime;
use tracing::{debug, warn};

use super::{Inbound, Link, NetKind, NetPart, NetState, Route, Transport};
use crate::crypto::wire::MAX_FRAME_BYTES;
use crate::identity::IdentityPub;

pub const KIND: &str = super::TOR_KIND;
/// Virtual port of the smail onion service.
const PORT: u16 = 1;
const IDLE: Duration = Duration::from_secs(120);
/// Report "starting" for at most this long. If Tor is slow or blocked, other
/// transports shouldn't wait for it; a Tor connection attempt made while it's
/// still bootstrapping simply waits inside its own timeout.
const STARTING_AT_MOST: Duration = Duration::from_secs(90);

/// The onion address (`….onion`) of an identity.
pub fn onion_address(id: &IdentityPub) -> Result<String> {
    let pk = ed25519::PublicKey::from_bytes(id.as_bytes()).map_err(|_| anyhow!("invalid identity key"))?;
    let hsid: HsId = HsIdKey::from(pk).into();
    Ok(hsid.display_unredacted().to_string())
}

#[derive(Default)]
struct Status {
    failed: Option<String>,
    service: Option<Arc<tor_hsservice::RunningOnionService>>,
}

/// Check a bridge line. Returns its pluggable transport (`obfs4`, ...), or
/// `None` for a plain bridge.
pub fn check_bridge_line(line: &str) -> Result<Option<String>> {
    let b: BridgeConfigBuilder =
        line.trim().parse().map_err(|e| anyhow!("{}", tr!("not a valid bridge line: {why}", why = e)))?;
    b.build().map_err(|e| anyhow!("{}", tr!("not a valid bridge line: {why}", why = e)))?;
    let mut words = line.split_whitespace().skip_while(|w| w.eq_ignore_ascii_case("bridge"));
    Ok(match words.next() {
        Some(first) if first.parse::<SocketAddr>().is_err() => Some(first.to_ascii_lowercase()),
        _ => None,
    })
}

pub struct TorTransport {
    client: Arc<TorClient<PreferredRuntime>>,
    me: IdentityPub,
    serve: bool,
    bridged: bool,
    started: std::time::Instant,
    status: Arc<Mutex<Status>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

async fn read_frame(s: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>> {
    let len = s.read_u32().await? as usize;
    if len > MAX_FRAME_BYTES {
        return Err(anyhow!("frame too large"));
    }
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_frame(s: &mut (impl AsyncWriteExt + Unpin), frame: &[u8]) -> Result<()> {
    s.write_u32(frame.len() as u32).await?;
    s.write_all(frame).await?;
    s.flush().await?;
    Ok(())
}

async fn serve_stream(mut stream: DataStream, inbound: mpsc::Sender<Inbound>) {
    loop {
        let frame = match tokio::time::timeout(IDLE, read_frame(&mut stream)).await {
            Ok(Ok(f)) => f,
            _ => return,
        };
        let (rtx, rrx) = oneshot::channel();
        // Onion streams carry no usable return address.
        if inbound.send(Inbound { frame, from: None, via: KIND, reply: rtx }).await.is_err() {
            return;
        }
        let reply = rrx.await.unwrap_or_default();
        if write_frame(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

impl TorTransport {
    /// Start Tor in the background. With `serve`, also publish our onion service
    /// (keyed by the identity `seed`) and deliver incoming frames to `inbound`.
    /// With `bridges`, enter the Tor network only through those bridges;
    /// `helper` is the program that speaks their pluggable transport, if any.
    pub fn start(
        seed: &[u8; 32],
        me: IdentityPub,
        dir: &Path,
        serve: bool,
        inbound: mpsc::Sender<Inbound>,
        bridges: &[String],
        helper: Option<&Path>,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut cfg = TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache"));
        // Keys stay in memory; nothing secret is written by Tor.
        cfg.storage().keystore().primary().kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
        if !bridges.is_empty() {
            let mut transports = BTreeSet::new();
            for line in bridges {
                if let Some(t) = check_bridge_line(line)? {
                    transports.insert(t);
                }
                let b: BridgeConfigBuilder = line.trim().parse().map_err(|e| anyhow!("bridge line: {e}"))?;
                cfg.bridges().bridges().push(b);
            }
            cfg.bridges().enabled(BoolOrAuto::Explicit(true));
            if !transports.is_empty() {
                let names = transports.iter().cloned().collect::<Vec<_>>().join(", ");
                let helper = helper.ok_or_else(|| {
                    anyhow!(
                        "{}",
                        tr!(
                            "{names} bridges need a helper program such as lyrebird: set it with /bridge helper <path>",
                            names
                        )
                    )
                })?;
                let protocols = transports
                    .iter()
                    .map(|t| t.parse().map_err(|e| anyhow!("unknown bridge transport {t}: {e}")))
                    .collect::<Result<Vec<_>>>()?;
                let mut pt = TransportConfigBuilder::default();
                pt.protocols(protocols).path(CfgPath::new_literal(helper)).run_on_startup(false);
                cfg.bridges().transports().push(pt);
            }
        }
        let config = cfg.build().context("Tor configuration")?;
        let client = TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::OnDemand)
            .create_unbootstrapped()
            .context("starting Tor")?;
        let status = Arc::new(Mutex::new(Status::default()));
        let mut tasks = Vec::new();

        {
            let client = client.clone();
            let status = status.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) = client.bootstrap().await {
                    warn!("Tor bootstrap failed: {e}");
                    status.lock().expect("tor status").failed = Some(format!("Tor failed to start: {e}"));
                }
            }));
        }

        if serve {
            let nickname = "smail".parse().map_err(|e| anyhow!("onion service name: {e}"))?;
            let svc_cfg = OnionServiceConfigBuilder::default()
                .nickname(nickname)
                .build()
                .context("onion service configuration")?;
            let keypair = HsIdKeypair::from(ed25519::ExpandedKeypair::from(&ed25519::Keypair::from(seed)));
            let (service, requests) = client
                .launch_onion_service_with_hsid(svc_cfg, keypair)
                .context("starting onion service")?
                .ok_or_else(|| anyhow!("onion service is disabled"))?;
            status.lock().expect("tor status").service = Some(service);
            tasks.push(tokio::spawn(async move {
                let mut streams = Box::pin(tor_hsservice::handle_rend_requests(requests));
                while let Some(req) = streams.next().await {
                    let ok = matches!(req.request(), tor_proto::stream::IncomingStreamRequest::Begin(b) if b.port().get() == PORT);
                    if !ok {
                        let _ = req.shutdown_circuit();
                        continue;
                    }
                    let inbound = inbound.clone();
                    tokio::spawn(async move {
                        match req.accept(Connected::new_empty()).await {
                            Ok(stream) => serve_stream(stream, inbound).await,
                            Err(e) => debug!("accepting onion stream failed: {e}"),
                        }
                    });
                }
            }));
        }

        Ok(Arc::new(Self {
            client,
            me,
            serve,
            bridged: !bridges.is_empty(),
            started: std::time::Instant::now(),
            status,
            tasks: Mutex::new(tasks),
        }))
    }
}

struct TorLink {
    stream: tokio::sync::Mutex<DataStream>,
}

#[async_trait]
impl Link for TorLink {
    async fn request(&self, frame: Vec<u8>) -> Result<Vec<u8>> {
        let mut s = self.stream.lock().await;
        write_frame(&mut *s, &frame).await?;
        read_frame(&mut *s).await
    }
}

#[async_trait]
impl Transport for TorTransport {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn local_route(&self) -> Option<Route> {
        self.serve.then(|| Route { kind: KIND.into(), payload: self.me.as_bytes().to_vec() })
    }

    fn implicit_route(&self, id: &IdentityPub) -> Option<Route> {
        (id != &self.me).then(|| Route { kind: KIND.into(), payload: id.as_bytes().to_vec() })
    }

    async fn connect(&self, to: &Route) -> Result<Box<dyn Link>> {
        let bytes: [u8; 32] = to.payload.as_slice().try_into().map_err(|_| anyhow!("bad onion address"))?;
        let onion = onion_address(&IdentityPub::from_bytes(bytes)?)?;
        let mut prefs = StreamPrefs::new();
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        let stream = self
            .client
            .connect_with_prefs((onion.as_str(), PORT), &prefs)
            .await
            .map_err(|e| anyhow!("not reachable over Tor: {e}"))?;
        Ok(Box::new(TorLink { stream: tokio::sync::Mutex::new(stream) }))
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_secs(120)
    }

    fn request_timeout(&self) -> Duration {
        Duration::from_secs(60)
    }

    fn expensive(&self) -> bool {
        true
    }

    fn starting(&self) -> bool {
        self.started.elapsed() < STARTING_AT_MOST
            && self.status.lock().expect("tor status").failed.is_none()
            && !self.client.bootstrap_status().ready_for_traffic()
    }

    fn bootstrapping(&self) -> bool {
        let boot = self.client.bootstrap_status();
        self.status.lock().expect("tor status").failed.is_none()
            && !boot.ready_for_traffic()
            && boot.blocked().is_none()
    }

    fn stuck(&self) -> bool {
        let boot = self.client.bootstrap_status();
        !boot.ready_for_traffic() && boot.blocked().is_some()
    }

    fn status(&self) -> String {
        let st = self.status.lock().expect("tor status");
        if let Some(e) = &st.failed {
            return e.clone();
        }
        let via = if self.bridged { tr!(" via bridge") } else { "" };
        let boot = self.client.bootstrap_status();
        if !boot.ready_for_traffic()
            && let Some(blocked) = boot.blocked()
        {
            use arti_client::status::BlockageKind;
            let why = match blocked.kind() {
                BlockageKind::Offline => tr!("no internet connection?"),
                BlockageKind::Filtering => tr!("something blocks Tor (network or antivirus)"),
                BlockageKind::ClockSkewed => tr!("your computer's clock seems wrong"),
                BlockageKind::CantReachTor => tr!("can't reach the Tor network"),
                _ => tr!("can't download the Tor directory"),
            };
            let pct = (boot.as_frac() * 100.0) as u32;
            return tr!("Tor stuck at {pct}%{via}: {why}", pct, via, why);
        }
        if !boot.ready_for_traffic() {
            let pct = (boot.as_frac() * 100.0) as u32;
            return tr!("Tor starting{via} {pct}%", via, pct);
        }
        match &st.service {
            Some(svc) => match format!("{:?}", svc.status().state()).as_str() {
                "Running" | "DegradedReachable" => tr!("Tor ready{via}, onion service up", via),
                "Shutdown" | "Broken" => tr!("Tor ready{via}, onion service down", via),
                _ => tr!("Tor ready{via}, publishing onion service\u{2026}", via),
            },
            None => tr!("Tor ready{via}", via),
        }
    }

    fn parts(&self) -> Vec<NetPart> {
        let st = self.status.lock().expect("tor status");
        let boot = self.client.bootstrap_status();
        let tor = if st.failed.is_some() || (!boot.ready_for_traffic() && boot.blocked().is_some()) {
            NetState::Trouble
        } else if !boot.ready_for_traffic() {
            NetState::Working(Some((boot.as_frac() * 100.0) as u8))
        } else {
            NetState::Ready
        };
        let mut parts = vec![NetPart { kind: NetKind::Tor, state: tor, bridge: self.bridged }];
        if self.serve {
            let onion = match (tor, &st.service) {
                (NetState::Ready, Some(svc)) => match format!("{:?}", svc.status().state()).as_str() {
                    "Running" | "DegradedReachable" => NetState::Ready,
                    "Shutdown" | "Broken" => NetState::Trouble,
                    _ => NetState::Working(None),
                },
                (NetState::Ready, None) => NetState::Working(None),
                _ => NetState::Waiting,
            };
            parts.push(NetPart { kind: NetKind::Onion, state: onion, bridge: false });
        }
        parts
    }

    async fn shutdown(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().expect("tor tasks"));
        for t in tasks {
            t.abort();
        }
        self.status.lock().expect("tor status").service = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    const FPR: &str = "7DD62766BF2052432051D7B7E08A22F7E34A4543";
    const CERT: &str = "cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";

    #[test]
    fn bridge_lines_are_checked() {
        assert_eq!(check_bridge_line(&format!("198.51.100.25:443 {FPR}")).unwrap(), None);
        assert_eq!(check_bridge_line(&format!("Bridge 198.51.100.25:443 {FPR}")).unwrap(), None);
        let obfs4 = format!("obfs4 192.0.2.55:38114 {FPR} {CERT}");
        assert_eq!(check_bridge_line(&obfs4).unwrap().as_deref(), Some("obfs4"));
        assert!(check_bridge_line("hello world").is_err());
        assert!(check_bridge_line("").is_err());
    }

    #[test]
    fn bridges_configure_tor() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::generate();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (tx, _rx) = mpsc::channel(1);
            let plain = vec![format!("198.51.100.25:443 {FPR}")];
            let t = TorTransport::start(id.signing_seed(), id.public(), dir.path(), false, tx.clone(), &plain, None)
                .unwrap();
            assert!(t.status().contains("via bridge"), "{}", t.status());
            t.shutdown().await;
            // Disguised bridges need a helper program.
            let obfs4 = vec![format!("obfs4 192.0.2.55:38114 {FPR} {CERT}")];
            let err =
                TorTransport::start(id.signing_seed(), id.public(), dir.path(), false, tx, &obfs4, None).err().unwrap();
            assert!(format!("{err:#}").contains("helper"), "{err:#}");
        });
    }

    #[test]
    fn onion_address_is_derived_from_identity() {
        let id = Identity::generate();
        let onion = onion_address(&id.public()).unwrap();
        assert!(onion.ends_with(".onion"));
        assert_eq!(onion.len(), 56 + ".onion".len());
        assert_eq!(onion, onion_address(&id.public()).unwrap());
        assert_ne!(onion, onion_address(&Identity::generate().public()).unwrap());
    }
}
