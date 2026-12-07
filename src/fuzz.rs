//! Fuzz targets: everything smail reads that someone else wrote.
//!
//! Each target takes arbitrary bytes. It must never panic, hang or use
//! unbounded memory, and it checks the security rules for its input; a broken
//! rule is a panic, which the fuzzer reports like a crash.
//!
//! * [`frame`]: anything a stranger can send over the network. smail always
//!   answers with a well-formed frame, and hands out its keys only when asked.
//! * [`session`]: forged or garbled encrypted messages, on a working session
//!   and as new sessions. Nothing forged is accepted, and a message that isn't
//!   accepted leaves the session exactly as it was.
//! * [`contact`]: what a contact, someone from a group, or a stranger can send
//!   inside an encrypted session. Strangers can't leave messages, nobody
//!   becomes a contact by themselves, only a group's creator changes who's in
//!   it, and everything stored is safe to show.
//! * [`text`]: text and names from others as they're shown. Nothing that
//!   reaches the terminal is a control, bidi or invisible character, and file
//!   names have no paths or characters Windows refuses.
//! * [`code`]: contact codes and published address records. Only records
//!   signed by their owner are used.
//!
//! `cargo fuzz run <target>` in `fuzz/` runs one, coverage-guided (see
//! `fuzz/README.md`). `cargo test` runs every target on its starting inputs
//! ([`seeds`]) and on random changes to them, so they keep working.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use crate::code;
use crate::crypto::ratchet::{InitHeader, KemOffer, KemReply, Message, PrekeySecret, Session};
use crate::crypto::sas::{CancelReason, SasMsg};
use crate::crypto::wire::{
    Body, EXT_GROUP, Envelope, Ext, FileCancel, FileChunk, FileOffer, Frame, GroupId, GroupInvite, GroupMemberInfo,
    GroupRef, GroupRoster, GroupText, MsgFrame, ProfileInfo, ROSTER_EXT_LEFT, Refusal, chunk_count,
};
use crate::engine::Engine;
use crate::identity::{AddressRecord, Identity, IdentityPub, IdentitySecrets};
use crate::keystore::MasterKey;
use crate::model::{Contact, ContactState, Group, GroupMember, GroupState, LocalId};
use crate::sanitize::{self, MAX_NAME_CHARS};
use crate::store::Store;
use crate::transport::pkarr;
use crate::util::now_ms;

/// The targets, by the names `cargo fuzz run` knows them by.
pub const TARGETS: &[&str] = &["frame", "session", "contact", "text", "code"];

/// Run the target called `name` on `data`.
pub fn run(name: &str, data: &[u8]) {
    match name {
        "frame" => frame(data),
        "session" => session(data),
        "contact" => contact(data),
        "text" => text(data),
        "code" => code(data),
        _ => panic!("no fuzz target called {name}"),
    }
}

// ---- the people ---------------------------------------------------------------

/// The same people in every run, so saved inputs stay valid: Bob is the one
/// under attack, Alice his contact, Carol someone he only knows from groups,
/// Dave a stranger.
struct People {
    bob: Arc<Identity>,
    alice: Identity,
    carol: Identity,
    dave: Identity,
}

fn people() -> &'static People {
    static PEOPLE: OnceLock<People> = OnceLock::new();
    PEOPLE.get_or_init(|| People { bob: Arc::new(person(1)), alice: person(2), carol: person(3), dave: person(4) })
}

fn person(n: u8) -> Identity {
    with_pq_key(n, n ^ 0x33)
}

/// Person `n`, with the post-quantum key made from `pq`: someone else's, for
/// one who can forge classical signatures and so passes as them otherwise.
fn with_pq_key(n: u8, pq: u8) -> Identity {
    Identity::from_secrets(IdentitySecrets {
        sign_seed: [n; 32],
        enc_secret: [n ^ 0x55; 32],
        net_secret: [n ^ 0xaa; 32],
        created_ms: 1_767_225_600_000,
        pq_seed: [pq; 32],
    })
}

/// A post-quantum key nobody in the cast has.
const OTHER_PQ: [u8; 32] = [0xee; 32];

const ALICE_ID: LocalId = [0xa1; 16];
const CAROL_ID: LocalId = [0xc1; 16];
/// Alice's group: she created it; Bob and Carol are in it.
const TRIP: GroupId = [0x11; 16];
const TRIP_ID: LocalId = [0x61; 16];
/// Bob's group, with Alice and Carol.
const MINE: GroupId = [0x22; 16];
const MINE_ID: LocalId = [0x62; 16];

/// Run `f` in a fresh tokio runtime, dropped afterwards with whatever `f`
/// started (sends, which never happen: there's no network).
fn in_runtime<T>(f: impl FnOnce() -> T) -> T {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("runtime");
    let _guard = rt.enter();
    f()
}

/// Bob's smail after adding Alice, joining her group "Trip" (with Carol) and
/// creating his own, "Mine" (with both). A fresh one each time.
fn bobs_smail() -> Engine {
    let p = people();
    let store = Store::open_in_memory(&MasterKey::from_bytes([7; 32])).expect("database");
    let now = now_ms();
    let mut alice = Contact::new(ALICE_ID, p.alice.public(), ContactState::Active, now);
    alice.bundle = Some(p.alice.bundle().clone());
    alice.their_name = "Alice".into();
    alice.verified = true;
    alice.pq_fp = Some(p.alice.pq_fp());
    let mut carol = Contact::new(CAROL_ID, p.carol.public(), ContactState::GroupPeer, now);
    carol.bundle = Some(p.carol.bundle().clone());
    carol.their_name = "Carol".into();
    carol.pq_fp = Some(p.carol.pq_fp());
    store.put_contact(&alice).expect("contact");
    store.put_contact(&carol).expect("contact");
    let member = |who: &Identity, name: &str| GroupMember { identity: who.public(), name: name.into() };
    let everyone = vec![member(&p.alice, "Alice"), member(&p.bob, "Bob"), member(&p.carol, "Carol")];
    let group = |id, gid, name: &str, admin, members| Group {
        id,
        gid,
        name: name.into(),
        admin,
        version: 1,
        members,
        invited: Vec::new(),
        invite_names: Vec::new(),
        left: Vec::new(),
        past: Vec::new(),
        state: GroupState::Joined,
        autodelete_secs: None,
        added_ms: now,
        unread: 0,
        muted_until_ms: None,
    };
    store.put_group(&group(TRIP_ID, TRIP, "Trip", p.alice.public(), everyone.clone())).expect("group");
    store.put_group(&group(MINE_ID, MINE, "Mine", p.bob.public(), everyone)).expect("group");
    Engine::for_fuzzing(p.bob.clone(), store)
}

/// Reads fuzz input as a sequence of choices; past the end, everything is 0.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn next(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn byte(&mut self) -> u8 {
        self.next().unwrap_or(0)
    }

    fn flag(&mut self) -> bool {
        self.byte() & 1 == 1
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.array())
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.array())
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.byte())
    }

    /// A length (two bytes), then that many bytes (or what's left).
    fn bytes(&mut self) -> &'a [u8] {
        let n = (self.u16() as usize).min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

/// Inputs for [`Reader::bytes`]: each piece with its length in front.
fn pieces(parts: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, bytes) in parts {
        out.push(*tag);
        out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

/// No control, bidi or invisible characters (line breaks only if `lines`).
fn assert_clean(s: &str, lines: bool, what: &str) {
    for c in s.chars() {
        let ok = (lines && c == '\n') || !(c.is_control() || sanitize::is_invisible_or_bidi(c));
        assert!(ok, "{what} holds {c:?}: {s:?}");
    }
}

// ---- frame: anything from anyone ------------------------------------------------

/// Bytes from anyone on the network, before anything is known about them.
pub fn frame(data: &[u8]) {
    let reply = in_runtime(|| bobs_smail().fuzz_frame(data));
    let reply = Frame::from_bytes(&reply).expect("smail answered with a malformed frame");
    if matches!(reply, Frame::Bundle(_)) {
        let asked = matches!(Frame::from_bytes(data), Ok(Frame::GetBundle { to }) if to == people().bob.public());
        assert!(asked, "smail handed out its keys without being asked");
    }
}

fn frame_seeds() -> Vec<Vec<u8>> {
    let p = people();
    let bob = p.bob.public();
    let mut out = vec![
        Frame::GetBundle { to: bob }.to_bytes(),
        Frame::GetBundle { to: p.dave.public() }.to_bytes(),
        Frame::Refused(Refusal::Busy).to_bytes(),
        Frame::Refused(Refusal::Version(9)).to_bytes(),
        Frame::Ack([3; 16]).to_bytes(),
    ];
    // Alice's first message in a new session, made with the prekey a fresh
    // Bob hands out (each run's Bob has another, so on the next run it won't
    // decrypt, but it gets as far as decrypting).
    let first = in_runtime(|| {
        let engine = bobs_smail();
        let Ok(Frame::Bundle(b)) = Frame::from_bytes(&engine.fuzz_frame(&Frame::GetBundle { to: bob }.to_bytes()))
        else {
            panic!("no bundle");
        };
        let mut s = Session::initiate(&p.alice, &b.bundle, &b.prekey, now_ms()).expect("initiate");
        let env = Envelope::new(Body::Text { text: "hi Bob".into() }).to_bytes().expect("envelope");
        let (msg, _) = s.encrypt(&env).expect("encrypt");
        let m = MsgFrame { sender: p.alice.public(), recipient: bob, session: s.id, init: s.init.clone(), msg };
        let ok = Frame::Msg(m.clone()).to_bytes();
        let reply = engine.fuzz_frame(&ok);
        assert!(matches!(Frame::from_bytes(&reply), Ok(Frame::Ack(_))), "a real first message wasn't accepted");
        let mut later = m.clone();
        later.init = None;
        // The same from someone with Alice's classical keys but another
        // post-quantum key: a valid handshake, but not one Bob takes.
        let fake = with_pq_key(2, 0x99);
        let mut s = Session::initiate(&fake, &b.bundle, &b.prekey, now_ms()).expect("initiate");
        let (msg, _) = s.encrypt(&env).expect("encrypt");
        let m = MsgFrame { sender: p.alice.public(), recipient: bob, session: s.id, init: s.init.clone(), msg };
        let forged = Frame::Msg(m).to_bytes();
        let reply = engine.fuzz_frame(&forged);
        assert!(
            matches!(Frame::from_bytes(&reply), Ok(Frame::Refused(Refusal::NotAContact))),
            "a message from another post-quantum key was taken"
        );
        vec![ok, Frame::Msg(later).to_bytes(), Frame::Bundle(b).to_bytes(), forged]
    });
    out.extend(first);
    out
}

// ---- session: forged and garbled encrypted messages ------------------------------

/// Bob's side of a long talk with Alice, and messages from her he hasn't read.
struct Chat {
    bob: Session,
    prekey: PrekeySecret,
    /// One Bob skipped (he keeps its key), two more, and one on a new chain.
    unread: Vec<Message>,
    /// The first message of a new session from Alice, with its init header.
    first: (InitHeader, Message),
}

fn chat() -> &'static Chat {
    static CHAT: OnceLock<Chat> = OnceLock::new();
    CHAT.get_or_init(|| {
        let p = people();
        let now = now_ms();
        let prekey = PrekeySecret::generate(1, now);
        let mut alice = Session::initiate(&p.alice, p.bob.bundle(), &prekey.sign(&p.bob), now).expect("initiate");
        let (hello, _) = alice.encrypt(b"hello").expect("encrypt");
        let init = alice.init.clone().expect("init header");
        let mut bob =
            Session::respond(&p.bob, &p.alice.public(), &init, std::slice::from_ref(&prekey), now).expect("respond");
        bob.decrypt(&hello, now).expect("decrypt");
        // Enough turns for the post-quantum ratchet to re-key (every 40 steps).
        for i in 0..45u32 {
            let (m, _) = bob.encrypt(&i.to_be_bytes()).expect("encrypt");
            alice.decrypt(&m, now).expect("decrypt");
            let (m, _) = alice.encrypt(&i.to_be_bytes()).expect("encrypt");
            bob.decrypt(&m, now).expect("decrypt");
        }
        let (skipped, _) = alice.encrypt(b"late").expect("encrypt");
        let (got, _) = alice.encrypt(b"next").expect("encrypt");
        bob.decrypt(&got, now).expect("decrypt");
        let (one, _) = alice.encrypt(b"one").expect("encrypt");
        let (two, _) = alice.encrypt(b"two").expect("encrypt");
        let (m, _) = bob.encrypt(b"answer").expect("encrypt");
        alice.decrypt(&m, now).expect("decrypt");
        let (new_chain, _) = alice.encrypt(b"new chain").expect("encrypt");
        Chat { bob, prekey, unread: vec![skipped, one, two, new_chain], first: (init, hello) }
    })
}

/// Change `msg` as the input says.
fn edit_message(msg: &mut Message, r: &mut Reader) {
    while let Some(op) = r.next() {
        match op % 8 {
            0 => msg.header.n = r.u32(),
            1 => msg.header.pn = r.u32(),
            2 => msg.header.dh = r.array(),
            3 => msg.header.offer = r.flag().then(|| KemOffer { id: r.u32(), pk: r.bytes().to_vec() }),
            4 => msg.header.reply = r.flag().then(|| KemReply { id: r.u32(), ct: r.bytes().to_vec() }),
            5 => {
                let (i, x) = (r.u16() as usize, r.byte() | 1);
                if let Some(n) = msg.ct.len().checked_sub(1) {
                    msg.ct[i % (n + 1)] ^= x;
                }
            }
            6 => msg.ct.truncate(r.u16() as usize),
            _ => msg.nonce = r.array(),
        }
    }
}

fn edit_init(init: &mut InitHeader, r: &mut Reader) {
    for _ in 0..r.byte() % 4 {
        match r.byte() % 8 {
            0 => init.ek = r.array(),
            1 => init.kem_ct = r.bytes().to_vec(),
            2 => init.prekey_id = r.u32(),
            3 => init.bundle = people().carol.bundle().clone(),
            4 => init.bundle.enc_pub = r.array(),
            5 => {
                let (i, x) = (r.u16() as usize, r.byte() | 1);
                if let Some(n) = init.sig.len().checked_sub(1) {
                    init.sig[i % (n + 1)] ^= x;
                }
            }
            6 => init.sig.truncate(r.u16() as usize),
            // Alice's bundle with Carol's post-quantum key.
            _ => init.bundle.pq_pub = people().carol.bundle().pq_pub.clone(),
        }
    }
}

/// Decrypt `msg` on a copy of `session`: only a real message is accepted, and
/// a refused one leaves the session as it was.
fn check_decrypt(session: &Session, msg: &Message, real: &[Message], now: u64) {
    let before = postcard::to_stdvec(session).expect("session");
    let mut s = session.clone();
    match s.decrypt(msg, now) {
        Ok(_) => assert!(real.contains(msg), "a forged message was accepted"),
        Err(_) => assert!(postcard::to_stdvec(&s).expect("session") == before, "a refused message changed the session"),
    }
}

/// Forged or garbled messages: on Bob's session with Alice, or opening a new
/// session in her name.
pub fn session(data: &[u8]) {
    let c = chat();
    let now = now_ms();
    let mut r = Reader(data);
    match r.byte() % 3 {
        0 => {
            if let Ok(msg) = postcard::from_bytes::<Message>(r.rest()) {
                check_decrypt(&c.bob, &msg, &c.unread, now);
            }
        }
        1 => {
            let mut msg = c.unread[r.byte() as usize % c.unread.len()].clone();
            edit_message(&mut msg, &mut r);
            check_decrypt(&c.bob, &msg, &c.unread, now);
        }
        _ => {
            let p = people();
            let (mut init, mut msg) = c.first.clone();
            edit_init(&mut init, &mut r);
            edit_message(&mut msg, &mut r);
            let prekeys = std::slice::from_ref(&c.prekey);
            let Ok(mut s) = Session::respond(&p.bob, &p.alice.public(), &init, prekeys, now) else { return };
            // Alice signed the whole handshake: nothing in it can be changed.
            assert!(init == c.first.0, "a changed handshake was accepted");
            if s.decrypt(&msg, now).is_ok() {
                assert!(init == c.first.0 && msg == c.first.1, "a forged first message was accepted");
            }
        }
    }
}

fn session_seeds() -> Vec<Vec<u8>> {
    let c = chat();
    let mut out = vec![
        [&[0u8][..], &postcard::to_stdvec(&c.unread[0]).expect("message")].concat(),
        [&[0u8][..], &postcard::to_stdvec(&c.unread[3]).expect("message")].concat(),
        vec![2],
        vec![2, 1, 1],
        vec![2, 1, 5, 0, 0, 1],
        vec![2, 1, 5, 0x60, 0, 1],
        vec![2, 1, 7],
    ];
    for i in 0..c.unread.len() as u8 {
        out.push(vec![1, i]);
        out.push(vec![1, i, 0, 0xff, 0xff, 0xff, 0x7f]);
        out.push(vec![1, i, 1, 9, 0, 0, 0, 5, 7, 0, 1]);
    }
    out
}

// ---- contact: what people send inside a session ------------------------------------

/// What a message could have changed, and everything stored that gets shown.
#[derive(Debug)]
struct Snapshot {
    /// People who are contacts (accepted, waiting for them, or key changed),
    /// not someone who removed Bob: they can't write one to one, nor make
    /// themselves a contact again.
    contacts: BTreeSet<[u8; 32]>,
    groups: Vec<GroupView>,
    one_to_one: usize,
    in_groups: usize,
    /// (text, may it have line breaks) for everything stored that's shown.
    shown: Vec<(String, bool)>,
    /// Everyone's pinned post-quantum key.
    pins: BTreeMap<[u8; 32], Option<[u8; 32]>>,
}

/// A group as far as the rules care.
#[derive(Debug, PartialEq)]
struct GroupView {
    gid: GroupId,
    admin: [u8; 32],
    members: BTreeSet<[u8; 32]>,
    state: String,
}

fn snapshot(engine: &Engine) -> Snapshot {
    let store = engine.fuzz_store();
    let mut s = Snapshot {
        contacts: BTreeSet::new(),
        groups: Vec::new(),
        one_to_one: 0,
        in_groups: 0,
        shown: Vec::new(),
        pins: BTreeMap::new(),
    };
    let shown_messages = |id: &LocalId, s: &mut Snapshot| -> usize {
        let msgs = store.recent_messages(id, usize::MAX).expect("messages");
        for m in &msgs {
            let notice = m.group.as_ref().is_some_and(|g| g.notice);
            let text = if notice { crate::i18n::stored(&m.text) } else { m.text.clone() };
            s.shown.push((text, true));
            if let Some(f) = &m.file {
                assert_eq!(f.name, sanitize::sanitize_file_name(&f.name), "a file name wasn't made safe");
            }
        }
        msgs.len()
    };
    for c in store.contacts().expect("contacts") {
        if !matches!(c.state, ContactState::GroupPeer | ContactState::RemovedUs) {
            s.contacts.insert(*c.identity.as_bytes());
        }
        s.shown.push((c.their_name.clone(), false));
        s.pins.insert(*c.identity.as_bytes(), c.pq_fp);
        s.one_to_one += shown_messages(&c.id, &mut s);
    }
    for g in store.groups().expect("groups") {
        s.shown.push((g.name.clone(), false));
        s.shown.extend(g.members.iter().chain(&g.past).map(|m| (m.name.clone(), false)));
        s.shown.extend(g.invite_names.iter().map(|n| (n.clone(), false)));
        let members = g.members.iter().map(|m| *m.identity.as_bytes()).collect();
        s.groups.push(GroupView { gid: g.gid, admin: *g.admin.as_bytes(), members, state: format!("{:?}", g.state) });
        s.in_groups += shown_messages(&g.id, &mut s);
    }
    for r in store.requests().expect("requests") {
        s.shown.push((r.profile.name.clone(), false));
    }
    s
}

/// The rules for one message from `sender`, on a session made with the
/// post-quantum key `sender_pq`.
fn check_contact_rules(before: &Snapshot, after: &Snapshot, sender: &IdentityPub, sender_pq: &[u8; 32]) {
    let p = people();
    let from = *sender.as_bytes();
    for (text, lines) in &after.shown {
        assert_clean(text, *lines, "something stored to be shown");
    }
    // A pinned post-quantum key stays (only Bob's /verify changes it).
    for (who, pin) in &before.pins {
        if let (Some(pin), Some(now)) = (pin, after.pins.get(who)) {
            assert_eq!(now.as_ref(), Some(pin), "a pinned post-quantum key changed");
        }
    }
    // Nothing from a key other than the pinned one is taken (but verification,
    // which shows nothing until Bob compares words).
    if before.pins.get(&from).is_some_and(|pin| pin.is_some_and(|pin| &pin != sender_pq)) {
        let same = after.contacts == before.contacts
            && after.groups == before.groups
            && after.one_to_one == before.one_to_one
            && after.in_groups == before.in_groups
            && after.shown == before.shown;
        assert!(same, "a message on a session with someone's other post-quantum key was taken");
    }
    // Nobody becomes a contact without Bob accepting them.
    assert!(after.contacts.is_subset(&before.contacts), "someone became a contact by themselves");
    // Only contacts write one to one; strangers change nothing at all.
    if !before.contacts.contains(&from) {
        assert_eq!(after.one_to_one, before.one_to_one, "a non-contact left a message");
    }
    // A stranger: not a contact, and in none of Bob's groups (Alice can add
    // Dave to hers, and then he may write there).
    let stranger = !before.contacts.contains(&from) && !before.groups.iter().any(|g| g.members.contains(&from));
    if stranger {
        assert_eq!(after.in_groups, before.in_groups, "a stranger wrote in a group");
        assert_eq!(after.groups, before.groups, "a stranger changed a group");
    }
    for g in &after.groups {
        let Some(old) = before.groups.iter().find(|o| o.gid == g.gid) else {
            // A new group: only an invitation, and only from a contact.
            assert!(before.contacts.contains(&from), "a non-contact put Bob in a group");
            continue;
        };
        if g.gid == MINE {
            assert_eq!(&g.admin, p.bob.public().as_bytes(), "someone took over Bob's group");
        }
        if old.admin != from {
            // Only the creator adds or removes people; others can only leave.
            assert_eq!(g.admin, old.admin, "someone who didn't create the group changed who runs it");
            assert!(g.members.is_subset(&old.members), "someone who didn't create the group added people");
            assert!(old.members.difference(&g.members).all(|m| *m == from), "someone took another person out");
        }
    }
}

/// Messages from inside working sessions, several in a row (so one can set up
/// the next: a file offer, then its parts): from Alice, Carol or Dave, on a
/// session made with their own post-quantum key or (top bit set) another one.
pub fn contact(data: &[u8]) {
    in_runtime(|| {
        let p = people();
        let bob = bobs_smail();
        let mut r = Reader(data);
        for _ in 0..8 {
            let Some(who) = r.next() else { break };
            let person = match who % 3 {
                0 => &p.alice,
                1 => &p.carol,
                _ => &p.dave,
            };
            let sender = person.public();
            let sender_pq = if who & 0x80 != 0 { OTHER_PQ } else { person.pq_fp() };
            let msg = r.bytes();
            let before = snapshot(&bob);
            let _ = bob.fuzz_envelope(sender, sender_pq, msg);
            check_contact_rules(&before, &snapshot(&bob), &sender, &sender_pq);
        }
    })
}

fn contact_seeds() -> Vec<Vec<u8>> {
    let p = people();
    let env = |body: Body| Envelope::new(body).to_bytes().expect("envelope");
    let profile = |who: &Identity, name: &str| ProfileInfo {
        bundle: who.bundle().clone(),
        addrs: vec![who.sign_address("iroh", vec![1, 2, 3], 1)],
        name: name.into(),
        ext: Vec::new(),
    };
    let member = |who: &Identity, name: &str| GroupMemberInfo {
        identity: who.public(),
        name: name.into(),
        bundle: Some(who.bundle().clone()),
        addrs: Vec::new(),
        ext: Vec::new(),
    };
    let data = b"0123456789".to_vec();
    let sha256: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(&data).into()
    };
    let offer = |ext: Vec<Ext>| FileOffer {
        file_id: [9; 16],
        name: "photo.jpg".into(),
        size: data.len() as u64,
        sha256,
        chunks: chunk_count(data.len() as u64),
        ext,
    };
    let chunk = FileChunk { file_id: [9; 16], index: 0, data: data.clone() };
    let roster = |version, members| GroupRoster {
        gid: TRIP,
        name: "Trip".into(),
        admin: p.alice.public(),
        version,
        members,
        ext: vec![Ext { id: ROSTER_EXT_LEFT, data: p.carol.public().as_bytes().to_vec() }],
    };
    let (alice, carol, dave) = (0u8, 1u8, 2u8);
    // The same people on a session made with another post-quantum key.
    let (other_alice, other_carol) = (0x80u8, 0x81u8);
    let text = |s: &str| env(Body::Text { text: s.into() });
    let inputs: Vec<Vec<(u8, Vec<u8>)>> = vec![
        vec![(alice, text("hi **Bob**, see https://exаmple.com"))],
        vec![(dave, text("hello stranger")), (carol, text("only in groups"))],
        vec![(dave, env(Body::ContactRequest(profile(&p.dave, "Dave"))))],
        vec![(carol, env(Body::ContactRequest(profile(&p.carol, "Carol\u{202e}"))))],
        vec![(alice, env(Body::Profile(profile(&p.alice, "Alice 2"))))],
        vec![(alice, env(Body::ContactAccept(profile(&p.alice, "Alice"))))],
        vec![(alice, env(Body::FileOffer(offer(Vec::new())))), (alice, env(Body::FileChunk(chunk.clone())))],
        vec![
            (carol, env(Body::FileOffer(offer(vec![Ext { id: EXT_GROUP, data: TRIP.to_vec() }])))),
            (carol, env(Body::FileChunk(chunk.clone()))),
        ],
        vec![
            (alice, env(Body::FileOffer(offer(Vec::new())))),
            (alice, env(Body::FileCancel(FileCancel { file_id: [9; 16], by_sender: true, ext: Vec::new() }))),
        ],
        vec![(alice, env(Body::Offline))],
        vec![(alice, env(Body::Sas(SasMsg::Start { txn: [5; 16] })))],
        vec![(alice, env(Body::Sas(SasMsg::Accept { txn: [5; 16], commitment: [6; 32] })))],
        vec![(alice, env(Body::Sas(SasMsg::Cancel { txn: [5; 16], reason: CancelReason::Mismatch })))],
        vec![(
            alice,
            env(Body::GroupInvite(GroupInvite {
                gid: [0x33; 16],
                name: "Party".into(),
                version: 1,
                member_names: vec!["Alice".into(), "Eve".into()],
                ext: Vec::new(),
            })),
        )],
        vec![(carol, env(Body::GroupJoin(GroupRef { gid: MINE, ext: Vec::new() })))],
        vec![(alice, env(Body::GroupLeave(GroupRef { gid: MINE, ext: Vec::new() })))],
        vec![(carol, env(Body::GroupLeave(GroupRef { gid: TRIP, ext: Vec::new() })))],
        vec![(alice, env(Body::GroupLeave(GroupRef { gid: TRIP, ext: Vec::new() })))],
        vec![(
            alice,
            env(Body::GroupRoster(roster(
                2,
                vec![member(&p.alice, "Alice"), member(&p.bob, "Bob"), member(&p.dave, "Dave")],
            ))),
        )],
        vec![(alice, env(Body::GroupRoster(roster(3, vec![member(&p.alice, "Alice"), member(&p.carol, "Carol")]))))],
        vec![(carol, env(Body::GroupRoster(roster(5, vec![member(&p.carol, "Carol"), member(&p.dave, "Dave")]))))],
        vec![
            (carol, env(Body::GroupText(GroupText { gid: TRIP, text: "hey\x1b[2J all".into(), ext: Vec::new() }))),
            (dave, env(Body::GroupText(GroupText { gid: TRIP, text: "let me in".into(), ext: Vec::new() }))),
        ],
        vec![(other_alice, text("it's me, really"))],
        vec![(other_alice, env(Body::ContactRequest(profile(&p.alice, "Alice"))))],
        vec![(other_alice, env(Body::Sas(SasMsg::Start { txn: [5; 16] })))],
        vec![(
            other_alice,
            env(Body::GroupRoster(roster(4, vec![member(&p.alice, "Alice"), member(&p.dave, "Dave")]))),
        )],
        vec![(other_carol, env(Body::GroupText(GroupText { gid: TRIP, text: "carol here".into(), ext: Vec::new() })))],
        // Alice's member list carrying Carol with someone else's post-quantum key.
        vec![(
            alice,
            env(Body::GroupRoster(roster(
                6,
                vec![member(&p.alice, "Alice"), member(&p.bob, "Bob"), member(&with_pq_key(3, 0x99), "Carol")],
            ))),
        )],
        // Removed as a contact (by a contact, a group member, a stranger), then
        // asked again.
        vec![(alice, env(Body::ContactRemoved)), (alice, text("still there?"))],
        vec![(alice, env(Body::ContactRemoved)), (alice, env(Body::ContactRequest(profile(&p.alice, "Alice"))))],
        vec![(carol, env(Body::ContactRemoved)), (dave, env(Body::ContactRemoved))],
        vec![(dave, env(Body::ContactRequest(profile(&p.dave, "Dave")))), (dave, env(Body::ContactRemoved))],
    ];
    let mut out: Vec<Vec<u8>> = inputs.iter().map(|i| pieces(i)).collect();
    // A message kind from a newer smail (ignorable, and not).
    for kind in [0x8007u16, 0x0042] {
        let env = postcard::to_stdvec(&([1u8; 16], 5u64, kind, Vec::<u8>::new(), Vec::<Ext>::new())).expect("envelope");
        out.push(pieces(&[(alice, env)]));
    }
    out
}

// ---- text: what's shown ---------------------------------------------------------

/// Text and names from someone else, as smail shows and saves them.
pub fn text(data: &[u8]) {
    let (width, rest) = data.split_first().map_or((40, data), |(w, r)| (10 + *w as usize % 150, r));
    let s = String::from_utf8_lossy(rest);
    for row in crate::ui::fuzz_shown(&s, width) {
        assert_clean(&row, false, "a row on screen");
    }
    assert_clean(&sanitize::sanitize_text(&s), true, "sanitised text");
    let name = sanitize::sanitize_line(&s, MAX_NAME_CHARS);
    assert_clean(&name, false, "a name");
    assert!(name.chars().count() <= MAX_NAME_CHARS, "a name is too long");
    let file = sanitize::sanitize_file_name(&s);
    assert_clean(&file, false, "a file name");
    assert!(!file.is_empty() && file.chars().count() <= 120, "file name {file:?}");
    assert!(!file.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|']), "file name {file:?}");
    let edge = |c: char| c == '.' || c.is_whitespace();
    assert!(!file.starts_with(edge) && !file.ends_with(edge), "file name {file:?}");
    assert_eq!(sanitize::sanitize_file_name(&file), file, "a safe file name changed when made safe again");
}

fn text_seeds() -> Vec<Vec<u8>> {
    [
        "hello **bold** _it_ `code` ~~x~~",
        "```\nfn main() {}\n```\n> quote\n- list\n1. one",
        "see https://exаmple.com/a?b=1. and www.test.org, [label](https://evil.example)",
        "https://user@xn--80ak6aa92e.com:443/path#frag http://[::1]:80/",
        "\x1b[31mred\x1b[0m \u{9b}2J \u{202e}gnp.exe \u{200b}zero\u{feff} \u{e0041}tag",
        "tab\there\r\nCRLF\rCR\u{2028}LS\u{2029}PS",
        "😀👍🏽 中文 日本語 עברית العربية Ünïcödé́ ﷽",
        "../../etc/passwd",
        "CON.txt",
        "a:b*c?\"<>|.  ",
        " . ..",
    ]
    .iter()
    .map(|s| [&[30u8][..], s.as_bytes()].concat())
    .collect()
}

// ---- code: contact codes and address records ---------------------------------------

/// Pasted contact codes, and address records published for Alice.
pub fn code(data: &[u8]) {
    let s = String::from_utf8_lossy(data);
    if let Ok(c) = code::decode(&s) {
        let again = code::encode(&c.identity, &c.pq_fp);
        assert_eq!(code::decode(&again).expect("own code"), c, "a code doesn't survive a round trip");
    }
    let alice = people().alice.public();
    let lines: Vec<String> = s.lines().map(str::to_string).collect();
    for r in pkarr::decode_records(&alice, &lines) {
        assert!(r.verify_for(&alice).is_ok(), "an address record not signed by its owner was used");
    }
}

fn code_seeds() -> Vec<Vec<u8>> {
    let p = people();
    let records: Vec<AddressRecord> =
        vec![p.alice.sign_address("iroh", vec![1, 2, 3], 7), p.dave.sign_address("iroh", vec![4, 5], 1)];
    vec![
        code::encode(&p.alice.public(), &p.alice.pq_fp()).into_bytes(),
        code::encode(&p.bob.public(), &p.bob.pq_fp()).to_uppercase().into_bytes(),
        b"smail1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_vec(),
        pkarr::encode_records(&records).join("\n").into_bytes(),
    ]
}

/// Starting inputs for every target: real, valid examples of what each reads.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, list) in [
        ("frame", frame_seeds()),
        ("session", session_seeds()),
        ("contact", contact_seeds()),
        ("text", text_seeds()),
        ("code", code_seeds()),
    ] {
        out.extend(list.into_iter().map(|s| (name, s)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small, fixed random source, so a failure here happens again.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    /// `seed` with a few random changes, like a fuzzer makes.
    fn mutate(seed: &[u8], other: &[u8], rng: &mut Rng) -> Vec<u8> {
        let mut v = seed.to_vec();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(v.len() + 1);
            let last = v.len().saturating_sub(1);
            match rng.below(7) {
                0 if !v.is_empty() => v[at.min(last)] ^= 1 << rng.below(8),
                1 => v.insert(at, rng.next() as u8),
                2 if at < v.len() => {
                    v.remove(at);
                }
                3 if !v.is_empty() => v[at.min(last)] = [0, 0xff, 0x7f, 0x80, 1][rng.below(5)],
                4 => v.truncate(at),
                5 if !other.is_empty() => {
                    let from = rng.below(other.len());
                    let len = rng.below(other.len() - from + 1);
                    v.splice(at..at, other[from..from + len].iter().copied());
                }
                _ if !v.is_empty() => {
                    let end = (at + rng.below(8)).min(v.len());
                    let chunk = v[at.min(end)..end].to_vec();
                    v.splice(at.min(end)..at.min(end), chunk);
                }
                _ => {}
            }
        }
        v
    }

    #[test]
    fn every_target_survives_its_seeds_and_random_changes() {
        let seeds = seeds();
        for name in TARGETS {
            let mine: Vec<&Vec<u8>> = seeds.iter().filter(|(n, _)| n == name).map(|(_, s)| s).collect();
            assert!(!mine.is_empty(), "no seeds for {name}");
            let rounds = match *name {
                "frame" | "contact" => 150,
                _ => 1500,
            };
            let mut rng = Rng(0x5eed_f00d ^ name.len() as u64);
            for s in &mine {
                run(name, s);
            }
            for _ in 0..rounds {
                let seed = mine[rng.below(mine.len())];
                let other = mine[rng.below(mine.len())];
                run(name, &mutate(seed, other, &mut rng));
            }
        }
    }

    #[test]
    fn the_rules_catch_what_they_should() {
        // A forged message: real bytes, one bit changed.
        let c = chat();
        let mut msg = c.unread[1].clone();
        msg.ct[0] ^= 1;
        check_decrypt(&c.bob, &msg, &c.unread, now_ms());
        let real = c.unread[1].clone();
        let mut s = c.bob.clone();
        assert!(s.decrypt(&real, now_ms()).is_ok(), "Alice's real message decrypts");
        // Bob's group under a stranger's control would be caught.
        let p = people();
        let bob = in_runtime(bobs_smail);
        let before = snapshot(&bob);
        let mut after = snapshot(&bob);
        for g in &mut after.groups {
            if g.gid == MINE {
                g.members.insert(*p.dave.public().as_bytes());
            }
        }
        let carol = (p.carol.public(), p.carol.pq_fp());
        let caught = std::panic::catch_unwind(|| check_contact_rules(&before, &after, &carol.0, &carol.1));
        assert!(caught.is_err(), "adding Dave to Bob's group through Carol must break a rule");
        // So would a changed post-quantum key, or a message taken from another one.
        let mut after = snapshot(&bob);
        after.pins.insert(*p.alice.public().as_bytes(), Some(OTHER_PQ));
        let caught = std::panic::catch_unwind(|| check_contact_rules(&before, &after, &carol.0, &carol.1));
        assert!(caught.is_err(), "a changed pin must break a rule");
        let mut after = snapshot(&bob);
        after.one_to_one += 1;
        let caught = std::panic::catch_unwind(|| check_contact_rules(&before, &after, &p.alice.public(), &OTHER_PQ));
        assert!(caught.is_err(), "a message from another post-quantum key must break a rule");
    }

    /// The harness gets real messages through, so the fuzzer starts from
    /// inputs that reach the code behind the checks.
    #[test]
    fn real_messages_get_through() {
        let p = people();
        in_runtime(|| {
            let bob = bobs_smail();
            let env = |body: Body| Envelope::new(body).to_bytes().unwrap();
            let before = snapshot(&bob);
            let hi = env(Body::Text { text: "hi".into() });
            assert!(bob.fuzz_envelope(p.alice.public(), p.alice.pq_fp(), &hi).unwrap());
            let gt = env(Body::GroupText(GroupText { gid: TRIP, text: "hey".into(), ext: Vec::new() }));
            assert!(bob.fuzz_envelope(p.carol.public(), p.carol.pq_fp(), &gt).unwrap());
            // Not from their names on another post-quantum key.
            assert!(!bob.fuzz_envelope(p.alice.public(), OTHER_PQ, &hi).unwrap());
            assert!(!bob.fuzz_envelope(p.carol.public(), OTHER_PQ, &gt).unwrap());
            let after = snapshot(&bob);
            assert_eq!(after.one_to_one, before.one_to_one + 1, "Alice's message was stored");
            assert_eq!(after.in_groups, before.in_groups + 1, "Carol's group message was stored");
            let member = |who: &Identity| GroupMemberInfo {
                identity: who.public(),
                name: "x".into(),
                bundle: Some(who.bundle().clone()),
                addrs: Vec::new(),
                ext: Vec::new(),
            };
            let roster = GroupRoster {
                gid: TRIP,
                name: "Trip".into(),
                admin: p.alice.public(),
                version: 2,
                members: vec![member(&p.alice), member(&p.bob), member(&p.dave)],
                ext: Vec::new(),
            };
            assert!(bob.fuzz_envelope(p.alice.public(), p.alice.pq_fp(), &env(Body::GroupRoster(roster))).unwrap());
            let trip = snapshot(&bob).groups.into_iter().find(|g| g.gid == TRIP).unwrap();
            assert!(trip.members.contains(p.dave.public().as_bytes()), "Alice added Dave to her group");
            assert!(!trip.members.contains(p.carol.public().as_bytes()), "and took Carol out");
        });
    }

    /// `cargo test --lib write_fuzz_seeds -- --ignored` writes the seeds to
    /// `fuzz/seeds/<target>/`, where `cargo fuzz run` starts from.
    #[test]
    #[ignore]
    fn write_fuzz_seeds() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz").join("seeds");
        for (i, (name, data)) in seeds().into_iter().enumerate() {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("seed-{i:03}")), data).unwrap();
        }
    }
}
