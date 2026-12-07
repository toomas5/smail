//! Real-socket tests over loopback iroh endpoints (no relays, no internet).
//! Run with: cargo test --features net-tests --test net

#![cfg(feature = "net-tests")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::EndpointAddr;
use iroh::address_lookup::MemoryLookup;
use smail::engine::{Engine, EngineConfig};
use smail::identity::Identity;
use smail::keystore::MasterKey;
use smail::model::{ContactState, MsgStatus};
use smail::store::Store;
use smail::transport::iroh::IrohTransport;
use smail::transport::{Router, Transport};
use smail::util::random_bytes;
use tokio::sync::mpsc;

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct Peer {
    engine: Engine,
    router: Arc<Router>,
    transport: Arc<IrohTransport>,
    id: Arc<Identity>,
}

async fn peer(lookup: &MemoryLookup, name: &str) -> Peer {
    let id = Arc::new(Identity::generate());
    let (tx, rx) = mpsc::channel(64);
    let transport = IrohTransport::bind_local(id.net_secret(), lookup.clone(), tx).await.unwrap();
    let ep = transport.endpoint();
    let addr = EndpointAddr::new(ep.id()).with_addrs(ep.bound_sockets().into_iter().map(iroh::TransportAddr::Ip));
    lookup.add_endpoint_info(addr);
    let router = Arc::new(Router::new(id.clone(), vec![transport.clone() as Arc<dyn Transport>], None));
    let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    store.meta_set("display_name", &name.to_string()).unwrap();
    let engine = Engine::start(id.clone(), store, router.clone(), rx, EngineConfig::fast());
    Peer { engine, router, transport, id }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iroh_loopback_add_chat_and_verify() {
    let lookup = MemoryLookup::new();
    let alice = peer(&lookup, "Alice").await;
    let bob = peer(&lookup, "Bob").await;
    // No directory in this test: tell each router where the other lives (what
    // the pkarr lookup does in production).
    alice.router.learn(&bob.id.public(), &bob.router.local_records());
    bob.router.learn(&alice.id.public(), &alice.router.local_records());

    let bob_at_alice = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("request", || bob.engine.requests().unwrap().len() == 1).await;
    let req = bob.engine.requests().unwrap()[0].id;
    let alice_at_bob = bob.engine.accept_request(&req).unwrap();
    wait_for("accepted", || alice.engine.contact(&bob_at_alice).unwrap().unwrap().state == ContactState::Active).await;

    alice.engine.send_text(&bob_at_alice, "over real QUIC").unwrap();
    wait_for("delivered", || {
        alice.engine.messages(&bob_at_alice, 10).unwrap().first().is_some_and(|m| m.status == MsgStatus::Delivered)
    })
    .await;
    assert_eq!(bob.engine.messages(&alice_at_bob, 10).unwrap()[0].text, "over real QUIC");

    alice.engine.start_verification(&bob_at_alice).await.unwrap();
    wait_for("words", || bob.engine.sas_view(&alice_at_bob).is_some_and(|v| v.words.is_some())).await;
    assert_eq!(alice.engine.sas_view(&bob_at_alice).unwrap().words, bob.engine.sas_view(&alice_at_bob).unwrap().words);
    alice.engine.confirm_verification(&bob_at_alice).await.unwrap();
    bob.engine.confirm_verification(&alice_at_bob).await.unwrap();
    wait_for("verified", || alice.engine.contact(&bob_at_alice).unwrap().unwrap().verified).await;

    alice.engine.shutdown().await;
    bob.engine.shutdown().await;
    drop((alice.transport, bob.transport));
}

/// The production path: contact code -> pkarr lookup on n0's public server ->
/// iroh connection via public relays. Uses fresh throwaway identities.
/// Run with: cargo test --features net-tests --test net -- --ignored
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to the public n0 relay and pkarr servers"]
async fn internet_add_and_chat_via_public_infrastructure() {
    use smail::transport::pkarr::{DEFAULT_PKARR_RELAY, PkarrDirectory};

    async fn inet_peer(name: &str) -> (Engine, Arc<Identity>) {
        let id = Arc::new(Identity::generate());
        let (tx, rx) = mpsc::channel(64);
        let transport = IrohTransport::bind(id.net_secret(), None, tx).await.unwrap();
        let dir = PkarrDirectory::new(transport.endpoint(), DEFAULT_PKARR_RELAY.parse().unwrap()).unwrap();
        let router = Arc::new(Router::new(id.clone(), vec![transport as Arc<dyn Transport>], Some(Arc::new(dir))));
        let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
        store.meta_set("display_name", &name.to_string()).unwrap();
        let cfg = EngineConfig {
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(5),
            ..EngineConfig::default()
        };
        (Engine::start(id.clone(), store, router, rx, cfg), id)
    }

    let (alice, _) = inet_peer("Alice").await;
    let (bob, _) = inet_peer("Bob").await;
    let deadline = Instant::now() + Duration::from_secs(90);
    while bob.network_status().contains("announcing") || bob.network_status().contains("connecting") {
        assert!(Instant::now() < deadline, "bob never came online: {}", bob.network_status());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("bob status: {}", bob.network_status());

    let t0 = Instant::now();
    let bob_at_alice = alice.add_contact(&bob.my_code()).unwrap();
    wait_for("request via pkarr + relay", || bob.requests().unwrap().len() == 1).await;
    println!("request arrived after {:?}", t0.elapsed());
    let req = bob.requests().unwrap()[0].id;
    let alice_at_bob = bob.accept_request(&req).unwrap();
    wait_for("accept", || alice.contact(&bob_at_alice).unwrap().unwrap().state == ContactState::Active).await;
    alice.send_text(&bob_at_alice, "hello over the internet").unwrap();
    wait_for("delivery", || !bob.messages(&alice_at_bob, 10).unwrap().is_empty()).await;
    println!("round trip done after {:?}", t0.elapsed());
    alice.shutdown().await;
    bob.shutdown().await;
}

/// Private mode end to end: two Tor-only peers find each other by contact code
/// alone (the onion address is the identity key), with no directory server.
/// Run with: cargo test --features net-tests --test net tor -- --ignored --nocapture
#[cfg(feature = "tor")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bootstraps Tor and publishes onion services (takes a few minutes)"]
async fn tor_only_add_and_chat() {
    use smail::transport::tor::TorTransport;

    async fn tor_peer(name: &str, dir: &std::path::Path) -> Engine {
        let id = Arc::new(Identity::generate());
        let (tx, rx) = mpsc::channel(64);
        let tor = TorTransport::start(id.signing_seed(), id.public(), dir, true, tx, &[], None).unwrap();
        let router = Arc::new(Router::new(id.clone(), vec![tor as Arc<dyn Transport>], None));
        let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
        store.meta_set("display_name", &name.to_string()).unwrap();
        // The real timings, as two people would have them.
        Engine::start(id, store, router, rx, EngineConfig::default())
    }

    async fn wait_long(what: &str, secs: u64, status: impl Fn() -> String, mut f: impl FnMut() -> bool) {
        let start = Instant::now();
        let mut last = String::new();
        while !f() {
            let now = status();
            if now != last {
                println!("[{:>5.1?}] {what}: {now}", start.elapsed());
                last = now;
            }
            assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for: {what} ({last})");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    // Like two people: both start smail with /tor only, and Alice pastes Bob's
    // code straight away, before either onion service is published.
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alice = tor_peer("Alice", dirs.0.path()).await;
    let bob = tor_peer("Bob", dirs.1.path()).await;
    let t0 = Instant::now();
    let bob_at_alice = alice.add_contact(&bob.my_code()).unwrap();
    let request_status = || {
        let c = alice.contact(&bob_at_alice).unwrap().unwrap();
        format!("{} | {}", alice.network_status(), alice.request_status(&c))
    };
    wait_long("request over Tor", 600, request_status, || bob.requests().unwrap().len() == 1).await;
    println!("request arrived after {:?}", t0.elapsed());
    let req = bob.requests().unwrap()[0].id;
    let t1 = Instant::now();
    let alice_at_bob = bob.accept_request(&req).unwrap();
    wait_long(
        "accept over Tor",
        600,
        || bob.network_status(),
        || alice.contact(&bob_at_alice).unwrap().unwrap().state == ContactState::Active,
    )
    .await;
    println!("accept arrived {:?} after accepting", t1.elapsed());
    // What the person sees: the name, and both online.
    assert_eq!(alice.contact(&bob_at_alice).unwrap().unwrap().display_name(), "Bob");
    wait_long("bob online at alice", 300, || alice.network_status(), || alice.is_online(&bob_at_alice)).await;
    wait_long("alice online at bob", 300, || bob.network_status(), || bob.is_online(&alice_at_bob)).await;
    println!("both online after {:?}", t0.elapsed());
    alice.send_text(&bob_at_alice, "hello through onions").unwrap();
    wait_long(
        "message over Tor",
        300,
        || alice.network_status(),
        || !bob.messages(&alice_at_bob, 10).unwrap().is_empty(),
    )
    .await;
    let got = &bob.messages(&alice_at_bob, 10).unwrap()[0];
    assert_eq!(got.text, "hello through onions");
    assert_eq!(got.via.as_deref(), Some(smail::transport::TOR_KIND));
    println!("round trip done after {:?}", t0.elapsed());
    alice.shutdown().await;
    bob.shutdown().await;
}
