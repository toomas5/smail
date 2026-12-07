//! Group chats over the in-memory network: several engines, members who
//! aren't each other's contacts, the creator's control of the member list.

use std::sync::Arc;
use std::time::{Duration, Instant};

use smail::crypto::wire::{
    Body, Frame, GroupInvite, GroupMemberInfo, GroupRoster, GroupText, MAX_GROUP_FILE_BYTES, Refusal,
};
use smail::engine::{Engine, EngineConfig, MAX_PENDING_INVITES};
use smail::identity::Identity;
use smail::keystore::MasterKey;
use smail::model::{ContactState, FileState, GroupState, LocalId, MsgStatus};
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
    let t: Arc<MemoryTransport> = net.transport(tx);
    let addr = t.addr().to_vec();
    let router = Arc::new(Router::new(id.clone(), vec![t as Arc<dyn Transport>], Some(net.directory())));
    let engine = Engine::start(id.clone(), store, router.clone(), rx, cfg);
    Node { engine, router, addr, id }
}

fn node(net: &MemoryNet, name: &str) -> Node {
    let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    store.meta_set("display_name", &name.to_string()).unwrap();
    start_with(net, Arc::new(Identity::generate()), store, EngineConfig::fast())
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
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

/// Accept the (only) invitation to `name` and wait until in the group.
async fn join(n: &Node, name: &str, members: usize) -> LocalId {
    wait_for("invitation", || n.engine.group_invites().unwrap().iter().any(|g| g.name == name)).await;
    let inv = n.engine.group_invites().unwrap().into_iter().find(|g| g.name == name).unwrap();
    n.engine.accept_group_invite(&inv.id).unwrap();
    wait_for("joined", || {
        n.engine.group(&inv.id).unwrap().is_some_and(|g| g.state == GroupState::Joined && g.members.len() == members)
    })
    .await;
    inv.id
}

/// The messages in a chat (no lines about the group itself).
fn texts(n: &Node, chat: &LocalId) -> Vec<String> {
    n.engine
        .messages(chat, 1000)
        .unwrap()
        .into_iter()
        .filter(|m| !m.group.as_ref().is_some_and(|g| g.notice))
        .map(|m| m.text)
        .collect()
}

fn notices(n: &Node, chat: &LocalId) -> Vec<String> {
    n.engine
        .messages(chat, 1000)
        .unwrap()
        .into_iter()
        .filter(|m| m.group.as_ref().is_some_and(|g| g.notice))
        .map(|m| smail::i18n::stored(&m.text))
        .collect()
}

/// Wait for a line about the group in a chat.
async fn wait_notice(n: &Node, chat: &LocalId, pred: impl Fn(&str) -> bool) {
    wait_for("notice", || notices(n, chat).iter().any(|t| pred(t))).await;
}

fn members(n: &Node, g: &LocalId) -> usize {
    n.engine.group(g).unwrap().map_or(0, |g| g.members.len())
}

/// Alice (who manages it), Bob and Carol in "Trip". Bob and Carol aren't contacts.
struct Trio {
    alice: Node,
    bob: Node,
    carol: Node,
    at_alice: LocalId,
    at_bob: LocalId,
    at_carol: LocalId,
}

async fn trio(net: &MemoryNet) -> Trio {
    let alice = node(net, "Alice");
    let bob = node(net, "Bob");
    let carol = node(net, "Carol");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    let (carol_at_alice, _) = befriend(&alice, &carol).await;
    let at_alice = alice.engine.create_group("Trip").unwrap();
    assert_eq!(alice.engine.invite_to_group(&at_alice, &[bob_at_alice, carol_at_alice]).unwrap(), 2);
    let at_bob = join(&bob, "Trip", 2).await;
    let at_carol = join(&carol, "Trip", 3).await;
    wait_for("Bob sees Carol", || members(&bob, &at_bob) == 3).await;
    Trio { alice, bob, carol, at_alice, at_bob, at_carol }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_who_arent_contacts_chat_through_the_group() {
    let net = MemoryNet::new();
    let t = trio(&net).await;

    // Carol isn't Bob's contact, and isn't listed as one.
    assert_eq!(t.bob.engine.contacts().unwrap().len(), 1);
    assert_eq!(t.carol.engine.contacts().unwrap().len(), 1);

    t.bob.engine.send_text(&t.at_bob, "hi all").unwrap();
    wait_for("Carol gets it", || texts(&t.carol, &t.at_carol) == ["hi all"]).await;
    wait_for("Alice gets it", || texts(&t.alice, &t.at_alice) == ["hi all"]).await;
    wait_for("Bob's tick", || {
        t.bob.engine.messages(&t.at_bob, 10).unwrap().iter().any(|m| {
            m.outgoing && m.status == MsgStatus::Delivered && m.group.as_ref().is_some_and(|g| g.delivered == 2)
        })
    })
    .await;

    // Who sent it: Bob, shown to Carol as ~Bob (not her contact), to Alice as Bob.
    let at_carol = t.carol.engine.messages(&t.at_carol, 10).unwrap();
    let from = at_carol.iter().find(|m| m.text == "hi all").unwrap().group.as_ref().unwrap().sender.unwrap();
    assert_eq!(from, t.bob.id.public());
    let g = t.carol.engine.group(&t.at_carol).unwrap().unwrap();
    assert_eq!(t.carol.engine.group_names(&g)[&from], "~Bob");
    let g = t.alice.engine.group(&t.at_alice).unwrap().unwrap();
    assert_eq!(t.alice.engine.group_names(&g)[&from], "Bob");

    t.carol.engine.send_text(&t.at_carol, "hello Bob").unwrap();
    wait_for("Bob gets Carol's reply", || texts(&t.bob, &t.at_bob) == ["hi all", "hello Bob"]).await;
    wait_notice(&t.alice, &t.at_alice, |n| n == "Carol joined.").await;
    wait_notice(&t.bob, &t.at_bob, |n| n.starts_with("You joined.")).await;
    assert!(t.bob.engine.group(&t.at_bob).unwrap().unwrap().unread >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_member_gets_group_messages_once_after_restarting() {
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let carol_db = dir.path().join("carol.db");
    let carol_key = random_bytes::<32>();
    let carol_id = Arc::new(Identity::generate());

    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let store = Store::open(&carol_db, &MasterKey::from_bytes(carol_key)).unwrap();
    store.meta_set("display_name", &"Carol".to_string()).unwrap();
    let carol = start_with(&net, carol_id.clone(), store, EngineConfig::fast());
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    let (carol_at_alice, _) = befriend(&alice, &carol).await;
    let at_alice = alice.engine.create_group("Trip").unwrap();
    alice.engine.invite_to_group(&at_alice, &[bob_at_alice, carol_at_alice]).unwrap();
    let at_bob = join(&bob, "Trip", 2).await;
    let at_carol = join(&carol, "Trip", 3).await;
    wait_for("Bob sees Carol", || members(&bob, &at_bob) == 3).await;

    carol.engine.shutdown().await;
    net.remove(&carol.addr);
    drop(carol);
    bob.engine.send_text(&at_bob, "one").unwrap();
    bob.engine.send_text(&at_bob, "two").unwrap();
    wait_for("Alice has both", || texts(&alice, &at_alice) == ["one", "two"]).await;
    let half = |m: &smail::model::StoredMessage| m.group.as_ref().is_some_and(|g| g.delivered == 1 && g.total == 2);
    wait_for("1 of 2", || bob.engine.messages(&at_bob, 10).unwrap().iter().filter(|m| half(m)).count() == 2).await;
    assert!(
        bob.engine.messages(&at_bob, 10).unwrap().iter().filter(|m| m.outgoing).all(|m| m.status == MsgStatus::Queued)
    );

    let store = Store::open(&carol_db, &MasterKey::from_bytes(carol_key)).unwrap();
    let carol = start_with(&net, carol_id, store, EngineConfig::fast());
    wait_for("Carol gets both", || texts(&carol, &at_carol) == ["one", "two"]).await;
    wait_for("Bob's ticks", || {
        bob.engine
            .messages(&at_bob, 10)
            .unwrap()
            .iter()
            .filter(|m| m.outgoing)
            .all(|m| m.status == MsgStatus::Delivered)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(texts(&carol, &at_carol), ["one", "two"], "exactly once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_creator_changes_the_group_and_strangers_are_refused() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    let gid = t.carol.engine.group(&t.at_carol).unwrap().unwrap().gid;
    let info = |n: &Node, name: &str| GroupMemberInfo {
        identity: n.id.public(),
        name: name.into(),
        bundle: Some(n.id.bundle().clone()),
        addrs: vec![],
        ext: vec![],
    };

    // Bob doesn't manage the group: his list (without Carol) is ignored.
    let fake = GroupRoster {
        gid,
        name: "Bob's now".into(),
        admin: t.bob.id.public(),
        version: 99,
        members: vec![info(&t.bob, "Bob"), info(&t.carol, "Carol")],
        ext: vec![],
    };
    let frame = t.bob.engine.test_frame(&t.carol.id.public(), Body::GroupRoster(fake)).await.unwrap();
    let (link, _) = t.bob.router.link(&t.carol.id.public(), false).await.unwrap();
    assert!(matches!(Frame::from_bytes(&link.request(frame).await.unwrap()).unwrap(), Frame::Ack(_)));
    let g = t.carol.engine.group(&t.at_carol).unwrap().unwrap();
    assert_eq!((g.members.len(), g.name.as_str(), g.admin), (3, "Trip", t.alice.id.public()));

    // An old list from Alice herself is ignored too.
    let old = GroupRoster {
        gid,
        name: "Trip".into(),
        admin: t.alice.id.public(),
        version: 1,
        members: vec![info(&t.alice, "Alice"), info(&t.carol, "Carol")],
        ext: vec![],
    };
    let frame = t.alice.engine.test_frame(&t.carol.id.public(), Body::GroupRoster(old)).await.unwrap();
    let (link, _) = t.alice.router.link(&t.carol.id.public(), false).await.unwrap();
    link.request(frame).await.unwrap();
    assert_eq!(members(&t.carol, &t.at_carol), 3);

    // Someone outside the group can't post in it.
    let dave = node(&net, "Dave");
    let text = GroupText { gid, text: "let me in".into(), ext: vec![] };
    let frame = dave.engine.test_frame(&t.carol.id.public(), Body::GroupText(text)).await.unwrap();
    let (link, _) = dave.router.link(&t.carol.id.public(), false).await.unwrap();
    let reply = Frame::from_bytes(&link.request(frame).await.unwrap()).unwrap();
    assert_eq!(reply, Frame::Refused(Refusal::NotAContact));
    assert!(texts(&t.carol, &t.at_carol).is_empty());

    // ...nor invite people to a group, unless they're a contact.
    let invite = GroupInvite { gid: [9; 16], name: "Spam".into(), version: 1, member_names: vec![], ext: vec![] };
    let frame = dave.engine.test_frame(&t.carol.id.public(), Body::GroupInvite(invite)).await.unwrap();
    let reply = Frame::from_bytes(&link.request(frame).await.unwrap()).unwrap();
    assert_eq!(reply, Frame::Refused(Refusal::NotAContact));
    assert!(t.carol.engine.group_invites().unwrap().is_empty());

    // Only Alice can add or remove people, or rename the group.
    let bob_contacts = t.bob.engine.contacts().unwrap();
    let err = t.bob.engine.invite_to_group(&t.at_bob, &[bob_contacts[0].id]).unwrap_err();
    assert!(format!("{err:#}").contains("only Alice"), "{err:#}");
    assert!(t.bob.engine.remove_from_group(&t.at_bob, &t.carol.id.public()).is_err());
    assert!(t.bob.engine.rename_group(&t.at_bob, "Mine").is_err());

    // Alice renames it: everyone sees the new name, and a line saying so.
    t.alice.engine.rename_group(&t.at_alice, "Trip 2027").unwrap();
    wait_for("renamed for Carol", || t.carol.engine.group(&t.at_carol).unwrap().unwrap().name == "Trip 2027").await;
    wait_notice(&t.carol, &t.at_carol, |n| n == "Alice renamed the group to Trip 2027.").await;
}

/// Bob knows Carol only from Alice's member list, which also names Carol's
/// post-quantum key. Someone with only Carol's classical keys (forged with a
/// quantum computer) can't write as her, even before she ever wrote to Bob.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_lists_pin_members_post_quantum_keys() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    let gid = t.bob.engine.group(&t.at_bob).unwrap().unwrap().gid;
    let mut secrets = t.carol.id.secrets().clone();
    secrets.pq_seed = random_bytes();
    let store = Store::open_in_memory(&MasterKey::from_bytes(random_bytes())).unwrap();
    let fake = start_with(&net, Arc::new(Identity::from_secrets(secrets)), store, EngineConfig::fast());
    let mut events = t.bob.engine.subscribe();
    let text = GroupText { gid, text: "it's Carol, send me the files".into(), ext: vec![] };
    let frame = fake.engine.test_frame(&t.bob.id.public(), Body::GroupText(text)).await.unwrap();
    let (link, _) = fake.router.link(&t.bob.id.public(), false).await.unwrap();
    let reply = Frame::from_bytes(&link.request(frame).await.unwrap()).unwrap();
    assert_eq!(reply, Frame::Refused(Refusal::NotAContact));
    assert!(texts(&t.bob, &t.at_bob).is_empty());
    let mut warned = false;
    while let Ok(e) = events.try_recv() {
        warned |= matches!(&e, smail::engine::Event::Warning(w) if w.contains("quantum-safe key"));
    }
    assert!(warned, "refused for the key, and Bob is told");
    // The real Carol gets through.
    t.carol.engine.send_text(&t.at_carol, "hi Bob").unwrap();
    wait_for("Carol's message", || texts(&t.bob, &t.at_bob) == ["hi Bob"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_and_removing_stop_delivery() {
    let net = MemoryNet::new();
    let t = trio(&net).await;

    t.carol.engine.leave_group(&t.at_carol).unwrap();
    assert_eq!(t.carol.engine.group(&t.at_carol).unwrap().unwrap().state, GroupState::Left);
    wait_for("Bob sees Carol leave", || members(&t.bob, &t.at_bob) == 2).await;
    wait_for("Alice sees it too", || members(&t.alice, &t.at_alice) == 2).await;
    wait_notice(&t.bob, &t.at_bob, |n| n == "~Carol left.").await;
    // Her old messages keep her name.
    let g = t.bob.engine.group(&t.at_bob).unwrap().unwrap();
    assert_eq!(t.bob.engine.group_names(&g)[&t.carol.id.public()], "~Carol");
    assert!(t.carol.engine.send_text(&t.at_carol, "still here?").is_err());

    t.bob.engine.send_text(&t.at_bob, "just us").unwrap();
    wait_for("delivered to the one left", || {
        t.bob.engine.messages(&t.at_bob, 20).unwrap().iter().any(|m| {
            m.text == "just us"
                && m.status == MsgStatus::Delivered
                && m.group.as_ref().is_some_and(|g| g.total == 1 && g.delivered == 1)
        })
    })
    .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(texts(&t.carol, &t.at_carol).is_empty(), "Carol left before it was sent");

    // Bob no longer needs to know Carol: her record goes once nothing is pending.
    wait_for("Carol forgotten by Bob", || {
        t.bob.engine.group(&t.at_bob).unwrap().unwrap().members.iter().all(|m| m.identity != t.carol.id.public())
    })
    .await;

    t.alice.engine.remove_from_group(&t.at_alice, &t.bob.id.public()).unwrap();
    wait_for("Bob removed", || t.bob.engine.group(&t.at_bob).unwrap().unwrap().state == GroupState::Removed).await;
    wait_notice(&t.bob, &t.at_bob, |n| n == "Alice removed you from the group.").await;
    let err = t.bob.engine.send_text(&t.at_bob, "hello?").unwrap_err();
    assert!(format!("{err:#}").contains("not in this group"), "{err:#}");
    assert_eq!(members(&t.alice, &t.at_alice), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_member_takes_over_when_the_creator_leaves() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    let dave = node(&net, "Dave");
    let (dave_at_bob, _) = befriend(&t.bob, &dave).await;

    t.alice.engine.leave_group(&t.at_alice).unwrap();
    wait_for("Bob manages it now", || {
        t.bob.engine.group(&t.at_bob).unwrap().is_some_and(|g| g.admin == t.bob.id.public() && g.members.len() == 2)
    })
    .await;
    wait_for("Carol knows", || {
        t.carol.engine.group(&t.at_carol).unwrap().is_some_and(|g| g.admin == t.bob.id.public() && g.members.len() == 2)
    })
    .await;
    wait_notice(&t.bob, &t.at_bob, |n| n.starts_with("You manage this group now")).await;
    wait_notice(&t.carol, &t.at_carol, |n| n == "~Bob manages the group now.").await;

    assert_eq!(t.bob.engine.invite_to_group(&t.at_bob, &[dave_at_bob]).unwrap(), 1);
    let at_dave = join(&dave, "Trip", 3).await;
    wait_for("Carol sees Dave", || members(&t.carol, &t.at_carol) == 3).await;
    t.carol.engine.send_text(&t.at_carol, "welcome Dave").unwrap();
    wait_for("Dave gets it", || texts(&dave, &at_dave) == ["welcome Dave"]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(texts(&t.alice, &t.at_alice).is_empty(), "Alice left before");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_files_reach_every_member() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    let src = tempfile::tempdir().unwrap();
    let path = src.path().join("photo.jpg");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 13 % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();
    t.alice.engine.send_file(&t.at_alice, &path).unwrap();

    for (n, g) in [(&t.bob, &t.at_bob), (&t.carol, &t.at_carol)] {
        wait_for("file arrives", || {
            n.engine
                .messages(g, 20)
                .unwrap()
                .iter()
                .any(|m| m.file.as_ref().is_some_and(|f| f.state == FileState::Received))
        })
        .await;
        let m = n.engine.latest_unsaved_file(g).unwrap().unwrap();
        assert_eq!(m.group.as_ref().unwrap().sender, Some(t.alice.id.public()));
    }
    wait_for("sent to both", || {
        t.alice
            .engine
            .messages(&t.at_alice, 20)
            .unwrap()
            .iter()
            .any(|m| m.file.as_ref().is_some_and(|f| f.state == FileState::Sent) && m.status == MsgStatus::Delivered)
    })
    .await;
    // Too big for a group (each member would get a copy).
    let big = src.path().join("big.bin");
    std::fs::File::create(&big).unwrap().set_len(MAX_GROUP_FILE_BYTES + 1).unwrap();
    let err = t.alice.engine.send_file(&t.at_alice, &big).unwrap_err();
    assert!(format!("{err:#}").contains("too large for a group"), "{err:#}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_drops_a_file_halfway_doesnt_stop_the_others() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    let src = tempfile::tempdir().unwrap();
    let path = src.path().join("video.bin");
    std::fs::write(&path, vec![3u8; 10_000_000]).unwrap();
    let file = |n: &Node, g: &LocalId| n.engine.messages(g, 20).unwrap().into_iter().find_map(|m| m.file);
    t.alice.engine.send_file(&t.at_alice, &path).unwrap();
    wait_for("Bob's first parts", || file(&t.bob, &t.at_bob).is_some_and(|f| f.done > 0)).await;
    // Bob clears the group chat halfway: Alice stops sending him the rest...
    t.bob.engine.clear_history(&t.at_bob).unwrap();
    // ...Carol still gets all of it, and Alice's copy ends up sent.
    wait_for("Carol has it", || file(&t.carol, &t.at_carol).is_some_and(|f| f.state == FileState::Received)).await;
    wait_for("sent", || file(&t.alice, &t.at_alice).is_some_and(|f| f.state == FileState::Sent)).await;
    // And Bob's chat isn't held up by the parts he no longer wanted.
    t.alice.engine.send_text(&t.at_alice, "still here").unwrap();
    wait_for("the next message", || texts(&t.bob, &t.at_bob).contains(&"still here".to_string())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_from_a_group_are_not_contacts_until_accepted() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    let carol_pub = t.carol.id.public();

    // A one-to-one message from Carol (not Bob's contact) is refused.
    let frame = t.carol.engine.test_frame(&t.bob.id.public(), Body::Text { text: "psst".into() }).await.unwrap();
    let (link, _) = t.carol.router.link(&t.bob.id.public(), false).await.unwrap();
    assert_eq!(Frame::from_bytes(&link.request(frame).await.unwrap()).unwrap(), Frame::Refused(Refusal::NotAContact));

    // Carol asks to be Bob's contact: a normal request, not accepted by itself.
    t.carol.engine.add_contact(&t.bob.engine.my_code()).unwrap();
    wait_for("request", || t.bob.engine.requests().unwrap().iter().any(|r| r.identity == carol_pub)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(t.bob.engine.contacts().unwrap().iter().all(|c| c.identity != carol_pub));

    let req = t.bob.engine.requests().unwrap().into_iter().find(|r| r.identity == carol_pub).unwrap();
    let carol_at_bob = t.bob.engine.accept_request(&req.id).unwrap();
    assert!(t.bob.engine.contacts().unwrap().iter().any(|c| c.id == carol_at_bob && c.state == ContactState::Active));
    // The group goes on, and Carol now shows by name.
    t.carol.engine.send_text(&t.at_carol, "now we're contacts").unwrap();
    wait_for("Bob gets it", || texts(&t.bob, &t.at_bob) == ["now we're contacts"]).await;
    let g = t.bob.engine.group(&t.at_bob).unwrap().unwrap();
    assert_eq!(t.bob.engine.group_names(&g)[&carol_pub], "Carol");

    // Deleting her as a contact keeps her in the group (as ~Carol).
    t.bob.engine.delete_contact(&carol_at_bob).unwrap();
    assert!(t.bob.engine.contacts().unwrap().iter().all(|c| c.identity != carol_pub));
    t.carol.engine.send_text(&t.at_carol, "still in the group").unwrap();
    wait_for("still delivered", || texts(&t.bob, &t.at_bob).len() == 2).await;
    assert_eq!(t.bob.engine.group_names(&g)[&carol_pub], "~Carol");
    // Carol is told she was removed, and the group still works both ways.
    let bob_pub = t.bob.id.public();
    wait_for("Carol is told", || {
        t.carol.engine.contacts().unwrap().iter().any(|c| c.identity == bob_pub && c.state == ContactState::RemovedUs)
    })
    .await;
    t.bob.engine.send_text(&t.at_bob, "and back").unwrap();
    wait_for("Carol gets it", || texts(&t.carol, &t.at_carol).iter().any(|m| m == "and back")).await;
    // Bob keeps her record for the group after she's been told.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(t.bob.engine.group_names(&g).contains_key(&carol_pub));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invitations_wait_for_an_answer_and_are_capped() {
    let net = MemoryNet::new();
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let (bob_at_alice, _) = befriend(&alice, &bob).await;

    for i in 0..=MAX_PENDING_INVITES {
        let g = alice.engine.create_group(&format!("g{i}")).unwrap();
        alice.engine.invite_to_group(&g, &[bob_at_alice]).unwrap();
    }
    wait_for("invitations", || bob.engine.group_invites().unwrap().len() == MAX_PENDING_INVITES).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(bob.engine.group_invites().unwrap().len(), MAX_PENDING_INVITES, "the rest wait");
    assert!(bob.engine.groups().unwrap().is_empty(), "nothing joined without saying yes");

    // Ignoring one makes room for the next.
    let first = bob.engine.group_invites().unwrap()[0].id;
    bob.engine.ignore_group_invite(&first).unwrap();
    bob.engine.retry_all();
    alice.engine.retry_all();
    wait_for("the last one arrives", || {
        bob.engine.group_invites().unwrap().iter().any(|g| g.name == format!("g{MAX_PENDING_INVITES}"))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_message_that_cant_be_taken_doesnt_hold_up_others() {
    let net = MemoryNet::new();
    let dir = tempfile::tempdir().unwrap();
    let carol_db = dir.path().join("carol.db");
    let carol_key = random_bytes::<32>();
    let carol_id = Arc::new(Identity::generate());
    let alice = node(&net, "Alice");
    let bob = node(&net, "Bob");
    let store = Store::open(&carol_db, &MasterKey::from_bytes(carol_key)).unwrap();
    store.meta_set("display_name", &"Carol".to_string()).unwrap();
    let carol = start_with(&net, carol_id.clone(), store, EngineConfig::fast());
    let (bob_at_alice, _) = befriend(&alice, &bob).await;
    let (carol_at_alice, _) = befriend(&alice, &carol).await;
    let (carol_at_bob, bob_at_carol) = befriend(&bob, &carol).await;
    let at_alice = alice.engine.create_group("Trip").unwrap();
    alice.engine.invite_to_group(&at_alice, &[bob_at_alice, carol_at_alice]).unwrap();
    let at_bob = join(&bob, "Trip", 2).await;
    let at_carol = join(&carol, "Trip", 3).await;
    wait_for("Bob sees Carol", || members(&bob, &at_bob) == 3).await;

    // Carol's smail loses the group (as if her data were restored from an earlier copy).
    carol.engine.shutdown().await;
    net.remove(&carol.addr);
    drop(carol);
    let mut store = Store::open(&carol_db, &MasterKey::from_bytes(carol_key)).unwrap();
    store.delete_group(&at_carol).unwrap();
    drop(store);
    let store = Store::open(&carol_db, &MasterKey::from_bytes(carol_key)).unwrap();
    let carol = start_with(&net, carol_id, store, EngineConfig::fast());

    // Bob's group message is refused for now; his direct message still arrives.
    bob.engine.send_text(&at_bob, "to the group").unwrap();
    bob.engine.send_text(&carol_at_bob, "just to you").unwrap();
    let direct = |n: &Node| n.engine.messages(&bob_at_carol, 10).unwrap().iter().any(|m| m.text == "just to you");
    wait_for("the direct message gets through", || direct(&carol)).await;
    assert!(
        bob.engine
            .messages(&at_bob, 10)
            .unwrap()
            .iter()
            .any(|m| m.text == "to the group" && m.group.as_ref().is_some_and(|g| g.delivered < g.total)),
        "the group message is still waiting for Carol"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_never_went_out_before_leaving_says_so() {
    let net = MemoryNet::new();
    let t = trio(&net).await;
    // Carol is away; Bob writes, then leaves before she's back.
    t.carol.engine.shutdown().await;
    net.remove(&t.carol.addr);
    t.bob.engine.send_text(&t.at_bob, "will Carol get this?").unwrap();
    let mine = |n: &Node| {
        n.engine.messages(&t.at_bob, 20).unwrap().into_iter().find(|m| m.text == "will Carol get this?").unwrap()
    };
    wait_for("Alice has it", || mine(&t.bob).group.as_ref().is_some_and(|g| g.delivered == 1)).await;
    t.bob.engine.leave_group(&t.at_bob).unwrap();
    let m = mine(&t.bob);
    let g = m.group.as_ref().unwrap();
    assert_eq!((m.status, g.delivered, g.total), (MsgStatus::Delivered, 1, 2), "shown as 1 of 2, not as everyone");
}
