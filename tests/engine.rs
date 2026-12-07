//! End-to-end engine scenarios over the in-memory network.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smail::crypto::sas::{CancelReason, Phase};
use smail::crypto::wire::{Body, Frame, Refusal};
use smail::engine::{Engine, EngineConfig, Event};
use smail::identity::Identity;
use smail::keystore::MasterKey;
use smail::model::{ContactState, FileState, LocalId, MsgStatus};
use smail::store::Store;
use smail::transport::memory::{MemoryNet, MemoryTransport};
use smail::transport::{Router, Transport};
use smail::util::random_bytes;
use tokio::sync::mpsc;

struct Node {
    engine: Engine,
    router: Arc<Router>,
    addr: Vec<u8>,
    id: Arc<Identity>,
}

fn start_with(net: &MemoryNet, id: Arc<Identity>, store: Store, cfg: EngineConfig) -> Node {
    let (tx, rx) = mpsc::channel(64);
    let t = net.transport(tx);
    let addr = t.addr().to_vec();
    let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], Some(net.directory())));
    let engine = Engine::start(id.clone(), store, router.clone(), rx, cfg);
    Node { engine, router, addr, id }
}

fn start(net: &MemoryNet, id: Arc<Identity>, store: Store) -> Node {
    start_with(net, id, store, EngineConfig::fast())
}

/// Send raw frame bytes from `from` to `to` and decode the reply.
async fn raw(from: &Node, to: &Node, frame: Vec<u8>) -> Frame {
    let (link, _) = from.router.link(&to.id.public(), false).await.unwrap();
    Frame::from_bytes(&link.request(frame).await.unwrap()).unwrap()
}

fn node(net: &MemoryNet, name: &str) -> Node {
    node_as(net, Identity::generate(), name)
}

fn node_as(net: &MemoryNet, id: Identity, name: &str) -> Node {
    let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    store.meta_set("display_name", &name.to_string()).unwrap();
    start(net, Arc::new(id), store)
}

/// The same identity key with another post-quantum key, as someone able to
/// forge classical signatures would show up.
fn with_other_pq_key(id: &Identity) -> Identity {
    let mut s = id.secrets().clone();
    s.pq_seed = random_bytes();
    Identity::from_secrets(s)
}

/// Whether a warning about someone's quantum-safe key was shown.
fn pq_warned(events: &mut tokio::sync::broadcast::Receiver<Event>) -> bool {
    let mut seen = false;
    while let Ok(e) = events.try_recv() {
        seen |= matches!(&e, Event::Warning(w) if w.contains("quantum-safe key"));
    }
    seen
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !f() {
        if Instant::now() > deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// a adds b, b accepts. Returns (b's id at a, a's id at b).
async fn befriend(a: &Node, b: &Node) -> (LocalId, LocalId) {
    let b_at_a = a.engine.add_contact(&b.engine.my_code()).unwrap();
    wait_for("request to arrive", || b.engine.requests().unwrap().iter().any(|r| r.identity == a.id.public())).await;
    let req = b.engine.requests().unwrap().into_iter().find(|r| r.identity == a.id.public()).unwrap();
    let a_at_b = b.engine.accept_request(&req.id).unwrap();
    wait_for("accept to arrive", || {
        a.engine.contact(&b_at_a).unwrap().is_some_and(|c| c.state == ContactState::Active)
    })
    .await;
    (b_at_a, a_at_b)
}

fn texts(n: &Node, c: &LocalId) -> Vec<String> {
    n.engine.messages(c, 1000).unwrap().into_iter().map(|m| m.text).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_accept_and_chat() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    // Names travel with the request/accept.
    assert_eq!(alice.engine.contact(&bob_at_alice).unwrap().unwrap().display_name(), "Bob");
    assert_eq!(bob.engine.contact(&alice_at_bob).unwrap().unwrap().display_name(), "Alice");
    // New contacts start unverified.
    assert!(!alice.engine.contact(&bob_at_alice).unwrap().unwrap().verified);

    alice.engine.send_text(&bob_at_alice, "hello bob").unwrap();
    wait_for("delivery", || texts(&bob, &alice_at_bob) == vec!["hello bob"]).await;
    wait_for("delivered tick", || alice.engine.messages(&bob_at_alice, 10).unwrap()[0].status == MsgStatus::Delivered)
        .await;
    assert_eq!(bob.engine.contact(&alice_at_bob).unwrap().unwrap().unread, 1);

    bob.engine.send_text(&alice_at_bob, "hi alice").unwrap();
    wait_for("reply", || texts(&alice, &bob_at_alice) == vec!["hello bob", "hi alice"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_stay_pending_until_accepted() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let stranger = node(&net, "Stranger");

    let alice_at_stranger = stranger.engine.add_contact(&alice.engine.my_code()).unwrap();
    wait_for("request", || alice.engine.requests().unwrap().len() == 1).await;
    // A message typed before acceptance waits in the stranger's outbox...
    stranger.engine.send_text(&alice_at_stranger, "let me in").unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    // ...and nothing reaches Alice: no contact, no messages.
    assert!(alice.engine.contacts().unwrap().is_empty());
    assert_eq!(stranger.engine.messages(&alice_at_stranger, 10).unwrap()[0].status, MsgStatus::Queued);

    // A hand-crafted message from a non-contact is refused outright.
    let frame = stranger.engine.test_frame(&alice.id.public(), Body::Text { text: "sneaky".into() }).await.unwrap();
    assert_eq!(raw(&stranger, &alice, frame).await, Frame::Refused(Refusal::NotAContact));

    // Ignoring removes the request.
    let req = alice.engine.requests().unwrap()[0].id;
    alice.engine.ignore_request(&req).unwrap();
    assert!(alice.engine.requests().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mutual_add_needs_no_accept() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let bob_at_alice = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("request", || bob.engine.requests().unwrap().len() == 1).await;
    // Bob pastes Alice's code instead of clicking accept.
    let alice_at_bob = bob.engine.add_contact(&alice.engine.my_code()).unwrap();
    wait_for("both active", || {
        alice.engine.contact(&bob_at_alice).unwrap().unwrap().state == ContactState::Active
            && bob.engine.contact(&alice_at_bob).unwrap().unwrap().state == ContactState::Active
    })
    .await;
    assert!(bob.engine.requests().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_message_is_delivered_once_after_restart() {
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let bob_key = random_bytes::<32>();
    let bob_id = Arc::new(Identity::generate());

    let alice = node(&net, "Alice");
    let bob_store = Store::open(&bob_db, &MasterKey::from_bytes(bob_key)).unwrap();
    bob_store.meta_set("display_name", &"Bob".to_string()).unwrap();
    let bob = start(&net, bob_id.clone(), bob_store);
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    // Bob quits.
    bob.engine.shutdown().await;
    net.remove(&bob.addr);
    drop(bob);

    for i in 0..3 {
        alice.engine.send_text(&bob_at_alice, &format!("offline {i}")).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        alice.engine.messages(&bob_at_alice, 10).unwrap().iter().all(|m| m.status == MsgStatus::Queued),
        "nothing can be delivered while Bob is offline"
    );

    // Bob comes back on a *different* network address; Alice must find him again.
    let bob_store = Store::open(&bob_db, &MasterKey::from_bytes(bob_key)).unwrap();
    let bob = start(&net, bob_id.clone(), bob_store);
    wait_for("queued messages delivered", || texts(&bob, &alice_at_bob).len() == 3).await;
    wait_for("all ticks", || {
        alice.engine.messages(&bob_at_alice, 10).unwrap().iter().all(|m| m.status == MsgStatus::Delivered)
    })
    .await;
    // Exactly once, in order, even after further retries/pings.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(texts(&bob, &alice_at_bob), vec!["offline 0", "offline 1", "offline 2"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retried_frames_are_deduplicated() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (_bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    // The same encrypted frame delivered three times, as retries would: one
    // message, and the same receipt every time.
    let frame = alice.engine.test_frame(&bob.id.public(), Body::Text { text: "once".into() }).await.unwrap();
    let mut acks = Vec::new();
    for _ in 0..3 {
        let Frame::Ack(tag) = raw(&alice, &bob, frame.clone()).await else { panic!("expected a receipt") };
        acks.push(tag);
    }
    assert!(acks.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(texts(&bob, &alice_at_bob), vec!["once"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_ack_causes_resend_but_no_duplicate() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    net.drop_replies_from(&alice.addr, 3);
    alice.engine.send_text(&bob_at_alice, "ack me").unwrap();
    wait_for("delivered", || alice.engine.messages(&bob_at_alice, 10).unwrap()[0].status == MsgStatus::Delivered).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(texts(&bob, &alice_at_bob), vec!["ack me"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_verification_marks_both_verified() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    alice.engine.start_verification(&bob_at_alice).await.unwrap();
    wait_for("words on both sides", || {
        bob.engine.sas_view(&alice_at_bob).is_some_and(|v| v.words.is_some())
            && alice.engine.sas_view(&bob_at_alice).is_some_and(|v| v.words.is_some())
    })
    .await;
    let wa = alice.engine.sas_view(&bob_at_alice).unwrap().words.unwrap();
    let wb = bob.engine.sas_view(&alice_at_bob).unwrap().words.unwrap();
    assert_eq!(wa, wb, "both users must see the same words");
    assert_eq!(wa.len(), 5);

    alice.engine.confirm_verification(&bob_at_alice).await.unwrap();
    bob.engine.confirm_verification(&alice_at_bob).await.unwrap();
    wait_for("both verified", || {
        alice.engine.contact(&bob_at_alice).unwrap().unwrap().verified
            && bob.engine.contact(&alice_at_bob).unwrap().unwrap().verified
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn word_mismatch_cancels_and_warns() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    let mut alice_events = alice.engine.subscribe();

    alice.engine.start_verification(&bob_at_alice).await.unwrap();
    wait_for("words", || bob.engine.sas_view(&alice_at_bob).is_some_and(|v| v.words.is_some())).await;
    bob.engine.reject_verification(&alice_at_bob).await.unwrap();
    wait_for("alice sees cancel", || {
        alice.engine.sas_view(&bob_at_alice).is_some_and(|v| v.phase == Phase::Cancelled(CancelReason::Mismatch))
    })
    .await;
    assert!(!alice.engine.contact(&bob_at_alice).unwrap().unwrap().verified);
    assert!(!bob.engine.contact(&alice_at_bob).unwrap().unwrap().verified);
    let mut warned = false;
    while let Ok(e) = alice_events.try_recv() {
        warned |= matches!(e, Event::Warning(_));
    }
    assert!(warned, "a mismatch must produce a prominent warning");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_quantum_keys_are_pinned_on_first_contact() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let code = bob.engine.my_code();
    assert!(code.len() > 100, "the code carries Bob's post-quantum key");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    // Alice from Bob's code, Bob from Alice's request.
    assert_eq!(alice.engine.contact(&bob_at_alice).unwrap().unwrap().pq_fp, Some(bob.id.pq_fp()));
    assert_eq!(bob.engine.contact(&alice_at_bob).unwrap().unwrap().pq_fp, Some(alice.id.pq_fp()));
    // Adding him again with a code for another post-quantum key is refused.
    let other = smail::code::encode(&bob.id.public(), &with_other_pq_key(&bob.id).pq_fp());
    let err = alice.engine.add_contact(&other).unwrap_err();
    assert!(format!("{err:#}").contains("quantum-safe key"), "{err:#}");
}

/// Someone who can forge Bob's classical signatures (with a quantum computer)
/// stands in for him on the network. Bob's code names his post-quantum key, so
/// Alice's request never goes to them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_code_keeps_out_someone_with_only_the_classical_key() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = Identity::generate();
    let fake = node_as(&net, with_other_pq_key(&bob), "Bob");
    fake.router.publish().await.unwrap();
    let mut events = alice.engine.subscribe();
    let bob_at_alice = alice.engine.add_contact(&smail::code::encode(&bob.public(), &bob.pq_fp())).unwrap();
    wait_for("warning", || pq_warned(&mut events)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fake.engine.requests().unwrap().is_empty(), "the request went to the impostor");
    assert_eq!(alice.engine.contact(&bob_at_alice).unwrap().unwrap().pq_fp, Some(bob.pq_fp()));
}

/// Bob shows up with another post-quantum key. Alice takes nothing from it,
/// and sends nothing to it, until they compare words; then the new key is the
/// one she trusts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_post_quantum_key_is_used_only_after_verifying() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    let mut events = alice.engine.subscribe();
    bob.engine.shutdown().await;
    net.remove(&bob.addr);
    let bob2 = node_as(&net, with_other_pq_key(&bob.id), "Bob");
    bob2.router.publish().await.unwrap();

    // His contacts weren't in the backup: he adds Alice again.
    let alice_at_bob2 = bob2.engine.add_contact(&alice.engine.my_code()).unwrap();
    wait_for("warning", || pq_warned(&mut events)).await;
    // Alice answers (so they can verify), and that's all.
    wait_for("accepted", || {
        bob2.engine.contact(&alice_at_bob2).unwrap().is_some_and(|c| c.state == ContactState::Active)
    })
    .await;
    bob2.engine.send_text(&alice_at_bob2, "it's me").unwrap();
    alice.engine.send_text(&bob_at_alice, "who is this?").unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(texts(&alice, &bob_at_alice) == vec!["who is this?"], "nothing taken from the new key");
    assert!(texts(&bob2, &alice_at_bob2) == vec!["it's me"], "nothing sent to the new key");
    assert_eq!(alice.engine.contact(&bob_at_alice).unwrap().unwrap().pq_fp, Some(bob.id.pq_fp()));
    assert!(alice.engine.contacts().unwrap().len() == 1 && alice.engine.requests().unwrap().is_empty());

    // They compare words, which cover the new key.
    alice.engine.start_verification(&bob_at_alice).await.unwrap();
    wait_for("words", || bob2.engine.sas_view(&alice_at_bob2).is_some_and(|v| v.words.is_some())).await;
    wait_for("words", || alice.engine.sas_view(&bob_at_alice).is_some_and(|v| v.words.is_some())).await;
    assert_eq!(
        alice.engine.sas_view(&bob_at_alice).unwrap().words,
        bob2.engine.sas_view(&alice_at_bob2).unwrap().words
    );
    bob2.engine.confirm_verification(&alice_at_bob2).await.unwrap();
    alice.engine.confirm_verification(&bob_at_alice).await.unwrap();
    wait_for("new key trusted", || {
        alice.engine.contact(&bob_at_alice).unwrap().unwrap().pq_fp == Some(bob2.id.pq_fp())
    })
    .await;
    assert!(alice.engine.contact(&bob_at_alice).unwrap().unwrap().verified);
    // What waited on both sides gets through now.
    wait_for("Bob's message", || texts(&alice, &bob_at_alice).contains(&"it's me".to_string())).await;
    wait_for("Alice's message", || texts(&bob2, &alice_at_bob2).contains(&"who is this?".to_string())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_change_blocks_sending_until_reverified() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;

    // Bob reinstalls and gets a new identity; he tells Alice his new code.
    let bob2 = node(&net, "Bob");
    alice.engine.replace_key(&bob_at_alice, &bob2.engine.my_code()).unwrap();
    let c = alice.engine.contact(&bob_at_alice).unwrap().unwrap();
    assert_eq!(c.state, ContactState::KeyChanged);
    assert!(!c.verified);
    assert_eq!(c.previous_identities, vec![bob.id.public()]);
    assert!(alice.engine.send_text(&bob_at_alice, "hi?").is_err(), "sending must be blocked");

    // New Bob accepts Alice's (re-)request; still blocked until verified.
    wait_for("request at bob2", || bob2.engine.requests().unwrap().len() == 1).await;
    let req = bob2.engine.requests().unwrap()[0].id;
    let alice_at_bob2 = bob2.engine.accept_request(&req).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(alice.engine.contact(&bob_at_alice).unwrap().unwrap().state, ContactState::KeyChanged);
    assert!(alice.engine.send_text(&bob_at_alice, "hi?").is_err());

    // Verify the new key live; sending is unblocked.
    alice.engine.start_verification(&bob_at_alice).await.unwrap();
    wait_for("words", || bob2.engine.sas_view(&alice_at_bob2).is_some_and(|v| v.words.is_some())).await;
    bob2.engine.confirm_verification(&alice_at_bob2).await.unwrap();
    alice.engine.confirm_verification(&bob_at_alice).await.unwrap();
    wait_for("unblocked", || alice.engine.contact(&bob_at_alice).unwrap().unwrap().state == ContactState::Active).await;
    alice.engine.send_text(&bob_at_alice, "welcome back").unwrap();
    wait_for("delivered to new key", || texts(&bob2, &alice_at_bob2) == vec!["welcome back"]).await;
    // History with the old key is kept.
    assert!(alice.engine.messages(&bob_at_alice, 10).unwrap().iter().any(|m| m.text == "welcome back"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn impostor_request_is_flagged_and_can_be_a_key_change() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;

    // Someone new calling themselves "Bob" sends Alice a request.
    let fake_bob = node(&net, "Bob");
    fake_bob.engine.add_contact(&alice.engine.my_code()).unwrap();
    wait_for("request", || alice.engine.requests().unwrap().len() == 1).await;
    let req = alice.engine.requests().unwrap().remove(0);
    assert_eq!(req.flag, Some(smail::model::RequestFlag::SameNameAs(bob_at_alice)));

    // If Alice decides it's really Bob with a new key, the contact is blocked until verified.
    alice.engine.accept_request_as_key_change(&req.id, &bob_at_alice).unwrap();
    let c = alice.engine.contact(&bob_at_alice).unwrap().unwrap();
    assert_eq!(c.state, ContactState::KeyChanged);
    assert_eq!(c.identity, fake_bob.id.public());
    assert!(alice.engine.send_text(&bob_at_alice, "x").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn escape_sequences_are_neutralised_on_receipt() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice\x1b]0;pwned\x07");
    let bob = node(&net, "Bob");
    let (_, alice_at_bob) = befriend(&alice, &bob).await;

    // Bypass Alice's own sanitising: craft the frame directly.
    let evil = "\x1b[2J\x1b]52;c;ZXZpbA==\x07hi\u{202E}olleh\u{9b}31m";
    let frame = alice.engine.test_frame(&bob.id.public(), Body::Text { text: evil.into() }).await.unwrap();
    assert!(matches!(raw(&alice, &bob, frame).await, Frame::Ack(_)));

    let got = texts(&bob, &alice_at_bob);
    assert_eq!(got.len(), 1);
    assert!(got[0].chars().all(|c| c == '\n' || !c.is_control()));
    assert!(!got[0].contains('\u{202E}'));
    let name = bob.engine.contact(&alice_at_bob).unwrap().unwrap().display_name();
    assert!(!name.contains('\x1b') && !name.contains('\x07'), "names are sanitised too: {name:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disappearing_messages_are_deleted() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    bob.engine.set_autodelete(&alice_at_bob, Some(1)).unwrap();
    alice.engine.send_text(&bob_at_alice, "poof").unwrap();
    wait_for("arrive", || texts(&bob, &alice_at_bob).len() == 1).await;
    wait_for("auto-deleted", || texts(&bob, &alice_at_bob).is_empty()).await;
}

/// Captures log output so we can check nothing sensitive is logged.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logs_contain_no_plaintext_or_keys() {
    let buf = LogBuf::default();
    let b2 = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || b2.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.send_text(&bob_at_alice, "SECRET-BODY-MARKER").unwrap();
    wait_for("delivery", || texts(&bob, &alice_at_bob).len() == 1).await;
    tracing::debug!("end of scenario");

    let log = String::from_utf8_lossy(&buf.0.lock().unwrap()).to_string();
    assert!(log.contains("end of scenario"), "log capture works");
    assert!(!log.contains("SECRET-BODY-MARKER"));
    for id in [&alice.id, &bob.id] {
        let s = id.secrets();
        for secret in [s.sign_seed, s.enc_secret, s.net_secret] {
            assert!(!log.contains(&hex::encode(secret)));
        }
        assert!(!log.contains(&hex::encode(id.public().as_bytes())), "full keys are never logged");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quitting_shows_offline_to_contacts_immediately() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    wait_for("both see each other online", || {
        alice.engine.is_online(&bob_at_alice) && bob.engine.is_online(&alice_at_bob)
    })
    .await;
    bob.engine.shutdown().await;
    // No waiting for timeouts: Bob said goodbye on the way out.
    assert!(!alice.engine.is_online(&bob_at_alice));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_arrive_intact_and_are_saved_without_overwriting() {
    let net = MemoryNet::new();
    let downloads = tempfile::tempdir().unwrap();
    let alice = node(&net, "Alice");
    let bob_store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    let bob_cfg = EngineConfig { downloads: Some(downloads.path().to_path_buf()), ..EngineConfig::fast() };
    let bob = start_with(&net, Arc::new(Identity::generate()), bob_store, bob_cfg);
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    // ~450 KB: three chunks, the last one partial. A hostile-looking name.
    let src = tempfile::tempdir().unwrap();
    let path = src.path().join("..evil\u{202E}name.bin");
    let data: Vec<u8> = (0..450_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();
    alice.engine.send_file(&bob_at_alice, &path).unwrap();

    wait_for("file received", || {
        bob.engine
            .messages(&alice_at_bob, 10)
            .unwrap()
            .iter()
            .any(|m| m.file.as_ref().is_some_and(|f| f.state == FileState::Received))
    })
    .await;
    wait_for("sender sees it sent", || {
        alice.engine.messages(&bob_at_alice, 10).unwrap()[0].file.as_ref().is_some_and(|f| f.state == FileState::Sent)
    })
    .await;

    let m = bob.engine.latest_unsaved_file(&alice_at_bob).unwrap().expect("a file to save");
    let name = m.file.as_ref().unwrap().name.clone();
    assert!(!name.contains('\u{202E}') && !name.starts_with('.'), "name is sanitised: {name:?}");
    // A file with that name already exists: it must not be overwritten.
    std::fs::write(downloads.path().join(&name), b"keep me").unwrap();
    let saved = bob.engine.save_file(&alice_at_bob, &m.id).unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), data);
    assert_eq!(std::fs::read(downloads.path().join(&name)).unwrap(), b"keep me");
    assert!(bob.engine.save_file(&alice_at_bob, &m.id).is_err(), "saved files leave the database");
    assert!(bob.engine.latest_unsaved_file(&alice_at_bob).unwrap().is_none());
}

fn newest_file(n: &Node, c: &LocalId) -> Option<smail::model::FileMeta> {
    n.engine.messages(c, 50).unwrap().into_iter().rev().find_map(|m| m.file)
}

fn failed_with(f: &Option<smail::model::FileMeta>, why: &str) -> bool {
    f.as_ref().is_some_and(|f| matches!(&f.state, FileState::Failed(w) if smail::i18n::stored(w).contains(why)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_cancelled_halfway_says_so_and_holds_nothing_up() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.bin");
    std::fs::write(&path, vec![7u8; 12_000_000]).unwrap();
    let arriving =
        |n: &Node, c: &LocalId| newest_file(n, c).is_some_and(|f| f.state == FileState::Receiving && f.done > 0);

    // The sender gives up halfway (/clear): the receiver's copy says so
    // instead of "receiving" for ever.
    alice.engine.send_file(&bob_at_alice, &path).unwrap();
    wait_for("the first parts", || arriving(&bob, &alice_at_bob)).await;
    alice.engine.clear_history(&bob_at_alice).unwrap();
    wait_for("cancelled at Bob's", || failed_with(&newest_file(&bob, &alice_at_bob), "cancelled by the sender")).await;

    // The receiver gives up halfway: the sender stops and says so, and what
    // comes after isn't held up by parts nobody takes any more.
    alice.engine.send_file(&bob_at_alice, &path).unwrap();
    wait_for("the first parts again", || arriving(&bob, &alice_at_bob)).await;
    bob.engine.clear_history(&alice_at_bob).unwrap();
    wait_for("stopped at Alice's", || failed_with(&newest_file(&alice, &bob_at_alice), "cancelled by the receiver"))
        .await;
    alice.engine.send_text(&bob_at_alice, "after").unwrap();
    wait_for("the next message", || texts(&bob, &alice_at_bob).contains(&"after".to_string())).await;
}

/// How long a big file takes between two engines with their databases on
/// disk (the in-memory network costs nothing, so this is smail's own work).
/// `cargo test --release --test engine -- --ignored --nocapture big_file`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn big_file_timing() {
    let mb: usize = std::env::var("SMAIL_BIG_FILE_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(20);
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let open = |name: &str| Store::open(&dir.path().join(name), &MasterKey::from_bytes(random_bytes())).unwrap();
    let alice = start(&net, Arc::new(Identity::generate()), open("a.db"));
    let bob = start(&net, Arc::new(Identity::generate()), open("b.db"));
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    let path = dir.path().join("big.bin");
    let data: Vec<u8> = (0..mb * 1_000_000).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();

    let started = Instant::now();
    alice.engine.send_file(&bob_at_alice, &path).unwrap();
    let queued = started.elapsed();
    let deadline = Instant::now() + Duration::from_secs(600);
    while !bob
        .engine
        .messages(&alice_at_bob, 10)
        .unwrap()
        .iter()
        .any(|m| m.file.as_ref().is_some_and(|f| f.state == FileState::Received))
    {
        assert!(Instant::now() < deadline, "the file never arrived");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let total = started.elapsed();
    println!(
        "{mb} MB: queued in {:.2} s, arrived in {:.2} s ({:.1} MB/s)",
        queued.as_secs_f64(),
        total.as_secs_f64(),
        mb as f64 / total.as_secs_f64()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_session_is_replaced_automatically() {
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let bob_key = random_bytes::<32>();
    let bob_id = Arc::new(Identity::generate());
    let alice = node(&net, "Alice");
    let bob = start(&net, bob_id.clone(), Store::open(&bob_db, &MasterKey::from_bytes(bob_key)).unwrap());
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.send_text(&bob_at_alice, "before").unwrap();
    wait_for("first message", || texts(&bob, &alice_at_bob).len() == 1).await;

    // Bob restarts having lost his session state (e.g. restored from a backup).
    bob.engine.shutdown().await;
    net.remove(&bob.addr);
    drop(bob);
    let store = Store::open(&bob_db, &MasterKey::from_bytes(bob_key)).unwrap();
    store.forget_peer(&store.peer_tag(&alice.id.public())).unwrap();
    let bob = start(&net, bob_id, store);

    alice.engine.send_text(&bob_at_alice, "after").unwrap();
    wait_for("delivered on a new session", || texts(&bob, &alice_at_bob) == vec!["before", "after"]).await;
    bob.engine.send_text(&alice_at_bob, "and back").unwrap();
    wait_for("reply", || texts(&alice, &bob_at_alice).contains(&"and back".to_string())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_conversations_rekey_with_post_quantum_keys() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    for i in 0..(smail::crypto::ratchet::PQ_REKEY_STEPS + 5) {
        alice.engine.send_text(&bob_at_alice, &format!("a{i}")).unwrap();
        // Bob's chat holds his own replies too.
        wait_for("a", || texts(&bob, &alice_at_bob).len() as u32 == 2 * i + 1).await;
        bob.engine.send_text(&alice_at_bob, &format!("b{i}")).unwrap();
        wait_for("b", || texts(&alice, &bob_at_alice).len() as u32 == 2 * (i + 1)).await;
    }
    let ia = alice.engine.session_info(&bob_at_alice).unwrap();
    let ib = bob.engine.session_info(&alice_at_bob).unwrap();
    assert!(ia.confirmed && ib.confirmed);
    assert!(ia.post_quantum_rekeys >= 1 && ib.post_quantum_rekeys >= 1, "{ia:?} {ib:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newer_frame_kinds_are_refused_politely() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    befriend(&alice, &bob).await;
    // {v: 1, kind: 99, data: []} - a frame kind from some future version.
    assert_eq!(raw(&alice, &bob, vec![1, 99, 0]).await, Frame::Refused(Refusal::Unsupported));
    // A frame from another protocol version names the version we speak.
    assert_eq!(raw(&alice, &bob, vec![2, 1, 0]).await, Frame::Refused(Refusal::Version(1)));
    assert_eq!(raw(&alice, &bob, vec![0, 1, 0]).await, Frame::Refused(Refusal::Version(1)));
    // Garbage.
    assert_eq!(raw(&alice, &bob, vec![0xff; 5]).await, Frame::Refused(Refusal::Invalid));
}

/// Like `node`, but on a transport whose failed attempts are expensive (Tor).
fn expensive_node(net: &MemoryNet, name: &str) -> Node {
    let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    store.meta_set("display_name", &name.to_string()).unwrap();
    let id = Arc::new(Identity::generate());
    let (tx, rx) = mpsc::channel(64);
    let t = net.expensive_transport(tx);
    let addr = t.addr().to_vec();
    let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], Some(net.directory())));
    let engine = Engine::start(id.clone(), store, router.clone(), rx, EngineConfig::fast());
    Node { engine, router, addr, id }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_tor_contacts_are_retried_slowly() {
    let net = MemoryNet::new();
    let alice = expensive_node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    net.set_online(&bob.addr, false);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = net.connects(&alice.addr, &bob.addr);
    alice.engine.send_text(&bob_at_alice, "are you there?").unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // With normal timing (50-400 ms backoff, 300 ms pings) this would be ~10
    // attempts; slow retries start at 2 s, and the outbox and the presence
    // ping share attempts.
    let attempts = net.connects(&alice.addr, &bob.addr) - before;
    assert!(attempts <= 3, "{attempts} connection attempts while bob was offline");

    // Bob coming back pings Alice, which flushes her outbox right away.
    net.set_online(&bob.addr, true);
    wait_for("delivery once bob is back", || texts(&bob, &alice_at_bob) == vec!["are you there?"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_links_are_reused() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    let before = net.connects(&alice.addr, &bob.addr);
    for i in 0..5 {
        alice.engine.send_text(&bob_at_alice, &format!("m{i}")).unwrap();
    }
    wait_for("all five", || texts(&bob, &alice_at_bob).len() == 5).await;
    assert_eq!(net.connects(&alice.addr, &bob.addr), before, "messages should reuse the open link");
    assert_eq!(texts(&bob, &alice_at_bob), vec!["m0", "m1", "m2", "m3", "m4"]);

    // A link that went stale is replaced transparently.
    net.set_online(&bob.addr, false);
    net.set_online(&bob.addr, true);
    alice.engine.send_text(&bob_at_alice, "still there?").unwrap();
    wait_for("after reconnect", || texts(&bob, &alice_at_bob).len() == 6).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tor_contact_requests_are_retried_soon() {
    // Bob's onion service isn't reachable yet when Alice sends her request.
    // Bob can't ping Alice (he doesn't know her), so Alice must not fall back
    // to the slow schedule used for established Tor contacts.
    let net = MemoryNet::new();
    let alice = expensive_node(&net, "Alice");
    let bob = node(&net, "Bob");
    net.set_online(&bob.addr, false);
    alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    net.set_online(&bob.addr, true);
    let back = Instant::now();
    wait_for("request", || !bob.engine.requests().unwrap().is_empty()).await;
    // The slow schedule would wait at least 2 s (EngineConfig::fast).
    assert!(back.elapsed() < Duration::from_millis(1000), "took {:?}", back.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clearing_a_chat_cancels_unsent_messages() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    net.set_online(&bob.addr, false);
    alice.engine.send_text(&bob_at_alice, "oops").unwrap();
    alice.engine.send_text(&bob_at_alice, "never mind").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(alice.engine.clear_history(&bob_at_alice).unwrap(), 2);
    assert!(alice.engine.messages(&bob_at_alice, 10).unwrap().is_empty());

    // Bob comes back: nothing arrives, but the chat still works afterwards.
    net.set_online(&bob.addr, true);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(texts(&bob, &alice_at_bob).is_empty());
    alice.engine.send_text(&bob_at_alice, "hello again").unwrap();
    wait_for("new message", || texts(&bob, &alice_at_bob) == vec!["hello again"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_messages_raise_one_alert_event_each() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    let mut events = bob.engine.subscribe();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok(e) = events.recv().await {
            if let Event::Incoming { contact, text } = e {
                s2.lock().unwrap().push((contact, text));
            }
        }
    });
    alice.engine.send_text(&bob_at_alice, "ping").unwrap();
    wait_for("alert", || seen.lock().unwrap().len() == 1).await;
    assert_eq!(seen.lock().unwrap()[0], (alice_at_bob, "ping".to_string()));
    // Our own messages and delivery ticks don't raise alerts.
    bob.engine.send_text(&alice_at_bob, "pong").unwrap();
    wait_for("reply", || texts(&alice, &bob_at_alice).len() == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
}

// ---- Tor modes ---------------------------------------------------------------
//
// `memtor` stands in for Tor: expensive, its own address kind, addressed by
// identity (like an onion address), and it can be held in "starting".

/// A node like `/tor on` (direct + Tor), or `/tor only` (`direct = false`).
/// `tor_starting` holds its Tor in the "starting" state until released.
fn tor_node(
    net: &MemoryNet,
    name: &str,
    direct: bool,
    tor_starting: bool,
    cfg: EngineConfig,
) -> (Node, Arc<MemoryTransport>) {
    let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    store.meta_set("display_name", &name.to_string()).unwrap();
    let id = Arc::new(Identity::generate());
    let (tx, rx) = mpsc::channel(64);
    let tor = net.tor_transport(&id.public(), tx.clone());
    tor.set_starting(tor_starting);
    let mut transports: Vec<Arc<dyn Transport>> = Vec::new();
    let mut directory = None;
    let addr = if direct {
        let d = net.transport(tx);
        let addr = d.addr().to_vec();
        transports.push(d);
        directory = Some(net.directory() as Arc<dyn smail::transport::Directory>);
        addr
    } else {
        tor.addr().to_vec()
    };
    transports.push(tor.clone());
    let router = Arc::new(Router::new(id.clone(), transports, directory));
    let engine = Engine::start(id.clone(), store, router.clone(), rx, cfg);
    (Node { engine, router, addr, id }, tor)
}

fn tor_addr(n: &Node) -> Vec<u8> {
    n.id.public().as_bytes().to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_contacts_are_not_held_up_by_tor_starting() {
    // Alice uses /tor on and her Tor never gets going (as on a PC where it's
    // blocked). Bob is reachable directly, so nothing should wait for Tor.
    let net = MemoryNet::new();
    let (alice, _tor) = tor_node(&net, "Alice", true, true, EngineConfig::fast());
    let bob = node(&net, "Bob");
    let t0 = Instant::now();
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.send_text(&bob_at_alice, "no waiting").unwrap();
    wait_for("message", || texts(&bob, &alice_at_bob) == vec!["no waiting"]).await;
    assert!(t0.elapsed() < Duration::from_secs(3), "took {:?}", t0.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tor_becoming_ready_retries_at_once() {
    // Bob is only reachable over Tor, and Alice's Tor is still starting when
    // she adds him. Her retry delay is long, but Tor coming up retries now.
    let slow = EngineConfig {
        backoff_min: Duration::from_secs(10),
        backoff_max: Duration::from_secs(10),
        request_backoff_min: Duration::from_secs(10),
        request_backoff_max: Duration::from_secs(10),
        ..EngineConfig::fast()
    };
    let net = MemoryNet::new();
    let (alice, alice_tor) = tor_node(&net, "Alice", true, true, slow);
    let (bob, _) = tor_node(&net, "Bob", false, false, EngineConfig::fast());
    let bob_at_alice = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("queued until Tor is ready", || {
        let c = alice.engine.contact(&bob_at_alice).unwrap().unwrap();
        alice.engine.request_status(&c).contains("until Tor is ready")
    })
    .await;
    alice_tor.set_starting(false);
    let up = Instant::now();
    wait_for("request", || !bob.engine.requests().unwrap().is_empty()).await;
    assert!(up.elapsed() < Duration::from_secs(2), "took {:?}", up.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_contacts_use_the_normal_schedule_and_spare_tor() {
    // Both use /tor on. While Bob is offline, Alice keeps trying the direct
    // route on the normal schedule, but his onion only once in a long while.
    let net = MemoryNet::new();
    let (alice, _) = tor_node(&net, "Alice", true, false, EngineConfig::fast());
    let (bob, _) = tor_node(&net, "Bob", true, false, EngineConfig::fast());
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    net.set_online(&bob.addr, false);
    net.set_online(&tor_addr(&bob), false);
    let direct_before = net.connects(&alice.addr, &bob.addr);
    let tor_before = net.connects(&tor_addr(&alice), &tor_addr(&bob));
    alice.engine.send_text(&bob_at_alice, "hello?").unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let direct = net.connects(&alice.addr, &bob.addr) - direct_before;
    let tor = net.connects(&tor_addr(&alice), &tor_addr(&bob)) - tor_before;
    assert!(direct >= 3, "only {direct} direct attempts: slow schedule used for a direct contact?");
    assert!(tor <= 1, "{tor} Tor attempts in 1.5 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_onion_guess_for_contacts_without_tor() {
    let net = MemoryNet::new();
    let (alice, _) = tor_node(&net, "Alice", true, false, EngineConfig::fast());
    let bob = node(&net, "Bob");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    // Bob doesn't use Tor (his addresses say so): never knock on his onion.
    net.set_online(&bob.addr, false);
    alice.engine.send_text(&bob_at_alice, "hello?").unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(net.connects(&tor_addr(&alice), &tor_addr(&bob)), 0);

    // Someone who hasn't accepted yet can't tell us where they are now, so a
    // request does try their onion too.
    let carol = node(&net, "Carol");
    net.set_online(&carol.addr, false);
    alice.engine.add_contact(&carol.engine.my_code()).unwrap();
    wait_for("onion guess", || net.connects(&tor_addr(&alice), &tor_addr(&carol)) >= 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_failed_ping_does_not_show_a_contact_offline() {
    let net = MemoryNet::new();
    let (alice, _) = tor_node(&net, "Alice", false, false, EngineConfig::fast());
    let (bob, _) = tor_node(&net, "Bob", false, false, EngineConfig::fast());
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    wait_for("online", || alice.engine.is_online(&bob_at_alice)).await;
    let mut events = alice.engine.subscribe();
    let went_offline = Arc::new(Mutex::new(false));
    let w2 = went_offline.clone();
    tokio::spawn(async move {
        while let Ok(e) = events.recv().await {
            if let Event::OnlineChanged { online: false, .. } = e {
                *w2.lock().unwrap() = true;
            }
        }
    });
    // The next ping fails, retry on a fresh link included.
    net.drop_replies_from(&alice.addr, 2);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!*went_offline.lock().unwrap(), "one failed ping showed bob offline");
    assert!(alice.engine.is_online(&bob_at_alice));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_and_offline_changes_are_announced() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    wait_for("online", || alice.engine.is_online(&bob_at_alice)).await;
    let mut events = alice.engine.subscribe();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok(e) = events.recv().await {
            if let Event::OnlineChanged { contact, online } = e {
                s2.lock().unwrap().push((contact, online));
            }
        }
    });
    net.set_online(&bob.addr, false);
    wait_for("offline", || seen.lock().unwrap().len() == 1).await;
    net.set_online(&bob.addr, true);
    wait_for("online again", || seen.lock().unwrap().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(*seen.lock().unwrap(), vec![(bob_at_alice, false), (bob_at_alice, true)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_request_says_why() {
    let net = MemoryNet::new();
    let (alice, _) = tor_node(&net, "Alice", false, false, EngineConfig::fast());
    // Bob doesn't use Tor at all: Tor-only Alice can never reach him.
    let bob = node(&net, "Bob");
    let bob_at_alice = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("explanation", || {
        let c = alice.engine.contact(&bob_at_alice).unwrap().unwrap();
        alice.engine.request_status(&c).contains("Couldn't find")
    })
    .await;
    let c = alice.engine.contact(&bob_at_alice).unwrap().unwrap();
    assert!(alice.engine.request_status(&c).contains("/tor only"), "{}", alice.engine.request_status(&c));
    assert!(!alice.engine.request_progress(&c).1, "a failed try isn't shown as moving");

    // Carol is on Tor: the request gets through and then waits for her.
    let (carol, _) = tor_node(&net, "Carol", false, false, EngineConfig::fast());
    let carol_at_alice = alice.engine.add_contact(&carol.engine.my_code()).unwrap();
    wait_for("delivered", || {
        let c = alice.engine.contact(&carol_at_alice).unwrap().unwrap();
        alice.engine.request_status(&c).starts_with("Request delivered")
    })
    .await;
    let c = alice.engine.contact(&carol_at_alice).unwrap().unwrap();
    assert!(alice.engine.request_progress(&c).1, "waiting for her to accept");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tor_accepts_are_retried_soon() {
    // Both are Tor-only. Bob accepts while Alice is unreachable, so his
    // accept fails. Alice can't ping him (she's still waiting), so Bob must
    // retry soon rather than on the slow schedule for established contacts.
    let net = MemoryNet::new();
    let (alice, _) = tor_node(&net, "Alice", false, false, EngineConfig::fast());
    let (bob, _) = tor_node(&net, "Bob", false, false, EngineConfig::fast());
    let bob_at_alice = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("request", || !bob.engine.requests().unwrap().is_empty()).await;
    net.set_online(&alice.addr, false);
    let req = bob.engine.requests().unwrap()[0].id;
    let alice_at_bob = bob.engine.accept_request(&req).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    net.set_online(&alice.addr, true);
    let back = Instant::now();
    wait_for("accept", || alice.engine.contact(&bob_at_alice).unwrap().unwrap().state == ContactState::Active).await;
    // The slow schedule would wait at least 2 s (EngineConfig::fast).
    assert!(back.elapsed() < Duration::from_millis(1000), "took {:?}", back.elapsed());
    let c = alice.engine.contact(&bob_at_alice).unwrap().unwrap();
    assert_eq!(c.display_name(), "Bob");
    wait_for("bob online at alice", || alice.engine.is_online(&bob_at_alice)).await;

    // Messages remember they went over Tor, on both sides.
    alice.engine.send_text(&bob_at_alice, "over the onion").unwrap();
    wait_for("message", || texts(&bob, &alice_at_bob) == vec!["over the onion"]).await;
    let got = &bob.engine.messages(&alice_at_bob, 10).unwrap()[0];
    assert_eq!(got.via.as_deref(), Some(smail::transport::memory::TOR_KIND));
    wait_for("delivered", || {
        alice.engine.messages(&bob_at_alice, 10).unwrap()[0].via.as_deref() == Some(smail::transport::memory::TOR_KIND)
    })
    .await;
    assert_eq!(alice.engine.connection(&bob_at_alice), Some(smail::transport::memory::TOR_KIND));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_remember_a_direct_path() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.send_text(&bob_at_alice, "hi").unwrap();
    wait_for("message", || texts(&bob, &alice_at_bob) == vec!["hi"]).await;
    assert_eq!(bob.engine.messages(&alice_at_bob, 1).unwrap()[0].via.as_deref(), Some("mem"));
}

/// A node with this identity and store, on a direct and/or a Tor-like transport.
fn node_with(net: &MemoryNet, id: Arc<Identity>, store: Store, direct: bool, tor: bool) -> Node {
    let (tx, rx) = mpsc::channel(64);
    let mut transports: Vec<Arc<dyn Transport>> = Vec::new();
    let mut directory = None;
    let mut addr = id.public().as_bytes().to_vec();
    if direct {
        let d = net.transport(tx.clone());
        addr = d.addr().to_vec();
        transports.push(d);
        directory = Some(net.directory() as Arc<dyn smail::transport::Directory>);
    }
    if tor {
        transports.push(net.tor_transport(&id.public(), tx));
    }
    let router = Arc::new(Router::new(id.clone(), transports, directory));
    let engine = Engine::start(id.clone(), store, router.clone(), rx, EngineConfig::fast());
    Node { engine, router, addr, id }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_to_tor_only_finds_each_other_again() {
    // Alice and Bob last talked directly, so each only knows the other's
    // direct address. Then Alice turns Tor on and Bob switches to Tor only:
    // they must still find each other (over the onion addresses).
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let keys = (random_bytes::<32>(), random_bytes::<32>());
    let ids = (Arc::new(Identity::generate()), Arc::new(Identity::generate()));
    let open = |name: &str, key: [u8; 32]| {
        let s = Store::open(&dir.path().join(name), &MasterKey::from_bytes(key)).unwrap();
        s.meta_set("display_name", &name.to_string()).unwrap();
        s
    };
    let alice = node_with(&net, ids.0.clone(), open("Alice", keys.0), true, false);
    let bob = node_with(&net, ids.1.clone(), open("Bob", keys.1), true, false);
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    for n in [alice, bob] {
        n.engine.shutdown().await;
        net.remove(&n.addr);
    }

    let alice = node_with(&net, ids.0.clone(), open("Alice", keys.0), true, true);
    let bob = node_with(&net, ids.1.clone(), open("Bob", keys.1), false, true);
    bob.engine.send_text(&alice_at_bob, "now over tor").unwrap();
    wait_for("bob's message", || texts(&alice, &bob_at_alice) == vec!["now over tor"]).await;
    alice.engine.send_text(&bob_at_alice, "and back").unwrap();
    wait_for("alice's message", || texts(&bob, &alice_at_bob) == vec!["now over tor", "and back"]).await;
    // Bob soon knows Alice's new addresses, and isn't told she can't be reached.
    wait_for("alice's new addresses", || {
        let c = bob.engine.contact(&alice_at_bob).unwrap().unwrap();
        c.addrs.iter().any(|a| a.kind == smail::transport::memory::TOR_KIND)
    })
    .await;
    let c = bob.engine.contact(&alice_at_bob).unwrap().unwrap();
    assert_eq!(bob.engine.reachability_hint(&c), None);
}

/// Whether a notice containing `text` was shown.
fn noticed(events: &mut tokio::sync::broadcast::Receiver<Event>, text: &str) -> bool {
    let mut seen = false;
    while let Ok(e) = events.try_recv() {
        seen |= matches!(&e, Event::Notice(n) if n.contains(text));
    }
    seen
}

fn state(n: &Node, c: &LocalId) -> Option<ContactState> {
    n.engine.contact(c).unwrap().map(|c| c.state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_contact_tells_them() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.send_text(&bob_at_alice, "hello").unwrap();
    wait_for("delivery", || texts(&bob, &alice_at_bob) == ["hello"]).await;

    let mut events = bob.engine.subscribe();
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    assert!(alice.engine.contacts().unwrap().is_empty());
    // Bob is told: the chat stays, sending and verifying are blocked.
    wait_for("Bob is told", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;
    assert!(noticed(&mut events, "Alice removed you as a contact"));
    assert_eq!(texts(&bob, &alice_at_bob), ["hello"]);
    let err = bob.engine.send_text(&alice_at_bob, "hello?").unwrap_err();
    assert!(format!("{err:#}").contains("removed you"), "{err:#}");
    assert!(bob.engine.start_verification(&alice_at_bob).await.is_err());
    // Alice's hidden record goes once Bob knows.
    wait_for("Alice's record pruned", || state(&alice, &bob_at_alice).is_none()).await;

    // Bob removing her too needs no message: she's gone at once.
    bob.engine.delete_contact(&alice_at_bob).unwrap();
    assert_eq!(state(&bob, &alice_at_bob), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adding_back_someone_you_removed_needs_their_yes() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    wait_for("Bob is told", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;
    wait_for("Alice's record pruned", || state(&alice, &bob_at_alice).is_none()).await;

    // Alice adds Bob again: he's asked, not added by itself.
    let mut events = bob.engine.subscribe();
    let bob_again = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("Bob is asked", || bob.engine.requests().unwrap().iter().any(|r| r.identity == alice.id.public())).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(state(&alice, &bob_again), Some(ContactState::RequestSent));
    assert_eq!(state(&bob, &alice_at_bob), Some(ContactState::RemovedUs));
    assert!(noticed(&mut events, "Alice asked to be your contact again"));

    // Bob says yes: the same chat goes on, both ways.
    let req = bob.engine.requests().unwrap().into_iter().find(|r| r.identity == alice.id.public()).unwrap();
    assert_eq!(bob.engine.accept_request(&req.id).unwrap(), alice_at_bob);
    wait_for("Alice is accepted", || state(&alice, &bob_again) == Some(ContactState::Active)).await;
    bob.engine.send_text(&alice_at_bob, "welcome back").unwrap();
    wait_for("delivery", || texts(&alice, &bob_again) == ["welcome back"]).await;
    alice.engine.send_text(&bob_again, "thanks").unwrap();
    wait_for("reply", || texts(&bob, &alice_at_bob) == ["welcome back", "thanks"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn someone_who_was_removed_can_ask_again() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    wait_for("Bob is told", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;

    // Bob pastes her code again: no "already a contact", a request she has to accept.
    assert_eq!(bob.engine.add_contact(&alice.engine.my_code()).unwrap(), alice_at_bob);
    assert_eq!(state(&bob, &alice_at_bob), Some(ContactState::RequestSent));
    wait_for("Alice is asked", || alice.engine.requests().unwrap().iter().any(|r| r.identity == bob.id.public())).await;
    assert!(alice.engine.contacts().unwrap().is_empty());
    let req = alice.engine.requests().unwrap().into_iter().find(|r| r.identity == bob.id.public()).unwrap();
    let bob_again = alice.engine.accept_request(&req.id).unwrap();
    wait_for("Bob is accepted", || state(&bob, &alice_at_bob) == Some(ContactState::Active)).await;
    alice.engine.send_text(&bob_again, "ok, hi").unwrap();
    wait_for("delivery", || texts(&bob, &alice_at_bob) == ["ok, hi"]).await;

    // Removed again, he can also ask from the chat itself (/add with no code).
    alice.engine.delete_contact(&bob_again).unwrap();
    wait_for("Bob is told", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;
    bob.engine.ask_again(&alice_at_bob).unwrap();
    wait_for("Alice is asked", || alice.engine.requests().unwrap().iter().any(|r| r.identity == bob.id.public())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_asking_again_waits_and_stops_our_sending() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (_, alice_at_bob) = befriend(&alice, &bob).await;

    // Alice loses her contacts (her backup restored on a new computer): same keys, empty profile.
    let secrets = alice.id.secrets().clone();
    alice.engine.shutdown().await;
    net.remove(&alice.addr);
    drop(alice);
    bob.engine.send_text(&alice_at_bob, "still there?").unwrap();
    let alice = node_as(&net, Identity::from_secrets(secrets), "Alice");

    // Her request waits for Bob, and nothing more goes to her. What Bob had
    // waiting for her is marked not sent, unless it reached her just before.
    alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("Bob is asked", || bob.engine.requests().unwrap().iter().any(|r| r.identity == alice.id.public())).await;
    wait_for("Bob stops", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;
    wait_for("settled", || bob.engine.messages(&alice_at_bob, 10).unwrap()[0].status != MsgStatus::Queued).await;
    let req = bob.engine.requests().unwrap().into_iter().find(|r| r.identity == alice.id.public()).unwrap();
    assert!(req.flag.is_none(), "her own old record doesn't make her look like an impostor");

    assert_eq!(bob.engine.accept_request(&req.id).unwrap(), alice_at_bob);
    let bob_at_alice = alice.engine.contacts().unwrap()[0].id;
    wait_for("Alice is accepted", || state(&alice, &bob_at_alice) == Some(ContactState::Active)).await;
    bob.engine.send_text(&alice_at_bob, "welcome back").unwrap();
    wait_for("delivery", || texts(&alice, &bob_at_alice).last().is_some_and(|t| t == "welcome back")).await;
    // Bob's chat says truly whether the first one reached her.
    let first = bob.engine.messages(&alice_at_bob, 10).unwrap()[0].status;
    let expected: &[&str] = match first {
        MsgStatus::NotSent => &["welcome back"],
        MsgStatus::Delivered => &["still there?", "welcome back"],
        other => panic!("{other:?}"),
    };
    assert_eq!(texts(&alice, &bob_at_alice), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_for_someone_who_removed_us_is_marked_not_sent() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("photo.bin");
    std::fs::write(&path, vec![7u8; 300_000]).unwrap();

    // Bob can't reach Alice for now (she can reach him): his text and file wait.
    net.block(&bob.addr, &alice.addr, true);
    bob.engine.send_text(&alice_at_bob, "are you there?").unwrap();
    bob.engine.send_file(&alice_at_bob, &path).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Alice removes him: he's told, and what waited for her is marked not sent.
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    wait_for("Bob is told", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;
    assert!(bob.engine.messages(&alice_at_bob, 10).unwrap().iter().all(|m| m.status == MsgStatus::NotSent));
    assert!(failed_with(&newest_file(&bob, &alice_at_bob), "not sent: they removed you as a contact"));
    // None of it goes once she's reachable again.
    net.block(&bob.addr, &alice.addr, false);
    bob.engine.retry_all();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(bob.engine.messages(&alice_at_bob, 10).unwrap().iter().all(|m| m.status == MsgStatus::NotSent));
    assert!(alice.engine.contacts().unwrap().is_empty() && alice.engine.requests().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_before_they_accept_withdraws_the_request() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let bob_at_alice = alice.engine.add_contact(&bob.engine.my_code()).unwrap();
    wait_for("Bob is asked", || bob.engine.requests().unwrap().len() == 1).await;
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    wait_for("withdrawn", || bob.engine.requests().unwrap().is_empty()).await;
    wait_for("Alice's record pruned", || state(&alice, &bob_at_alice).is_none()).await;

    // A request that never got there has nothing to withdraw: gone at once.
    let carol = node(&net, "Carol");
    net.set_online(&carol.addr, false);
    let carol_at_alice = alice.engine.add_contact(&carol.engine.my_code()).unwrap();
    alice.engine.delete_contact(&carol_at_alice).unwrap();
    assert_eq!(state(&alice, &carol_at_alice), None);
    net.set_online(&carol.addr, true);
    alice.engine.retry_all();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(carol.engine.requests().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_an_offline_contact_tells_them_later() {
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.db");
    let bob_key = random_bytes::<32>();
    let bob_id = Arc::new(Identity::generate());
    let alice = node(&net, "Alice");
    let bob_store = Store::open(&bob_db, &MasterKey::from_bytes(bob_key)).unwrap();
    bob_store.meta_set("display_name", &"Bob".to_string()).unwrap();
    let bob = start(&net, bob_id.clone(), bob_store);
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;

    bob.engine.shutdown().await;
    net.remove(&bob.addr);
    drop(bob);
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(alice.engine.contacts().unwrap().is_empty());

    let bob = start(&net, bob_id, Store::open(&bob_db, &MasterKey::from_bytes(bob_key)).unwrap());
    wait_for("Bob is told", || state(&bob, &alice_at_bob) == Some(ContactState::RemovedUs)).await;
    wait_for("Alice's record pruned", || state(&alice, &bob_at_alice).is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_each_other_at_once_leaves_nothing_behind() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, alice_at_bob) = befriend(&alice, &bob).await;
    alice.engine.delete_contact(&bob_at_alice).unwrap();
    bob.engine.delete_contact(&alice_at_bob).unwrap();
    wait_for("both gone", || state(&alice, &bob_at_alice).is_none() && state(&bob, &alice_at_bob).is_none()).await;
    assert!(alice.engine.requests().unwrap().is_empty() && bob.engine.requests().unwrap().is_empty());
}
