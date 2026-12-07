//! Messaging core: contacts and requests, end-to-end sessions, the outbox with
//! receipts and retries, deduplication, presence, live verification (SAS),
//! key-change handling and file transfer.
//!
//! The engine talks to the network only through [`Router::connect`] /
//! [`PeerLink`] and the [`Inbound`] channel. It never knows which transport
//! is in use.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::code;
use crate::crypto::ratchet::{AckTag, PrekeySecret, Session, SessionId, SignedPrekey};
use crate::crypto::sas::{CancelReason, Phase, Role, SasMsg, SasSession};
use crate::crypto::sha256;
use crate::crypto::wire::{
    Body, BundleReply, EXT_GROUP, Envelope, Ext, FILE_CHUNK_BYTES, FileCancel, FileChunk, FileOffer, Frame, FrameError,
    GroupId, GroupInvite, GroupMemberInfo, GroupRef, GroupRoster, GroupText, MAX_FILE_BYTES, MAX_GROUP_FILE_BYTES,
    MAX_GROUP_MEMBERS, MAX_TEXT_BYTES, MsgFrame, MsgId, PROTOCOL_VERSION, ProfileInfo, ROSTER_EXT_LEFT, Refusal,
};
use crate::identity::{Identity, IdentityPub, filter_address_records};
use crate::model::{
    CachedFrame, Contact, ContactState, FileMeta, FileState, Group, GroupMember, GroupMeta, GroupOut, GroupState,
    LocalId, MsgStatus, OutboxEntry, OutboxKind, PendingRequest, RequestFlag, StoredMessage,
};
use crate::sanitize::{MAX_NAME_CHARS, sanitize_file_name, sanitize_line, sanitize_text};
use crate::store::{OutboxHead, PeerTag, SealedRows, Store};
use crate::transport::{DialError, Inbound, PeerLink, Route, Router, TOR_KIND, Unreachable, latest_records};
use crate::util::{now_ms, random_bytes, short_hex};

/// Cap on stored, unanswered contact requests (spam protection).
pub const MAX_PENDING_REQUESTS: usize = 50;
/// Cap on unanswered group invites.
pub const MAX_PENDING_INVITES: usize = 20;
const SAS_TIMEOUT: Duration = Duration::from_secs(600);
const PARK: Duration = Duration::from_secs(3600);
/// How often a file's progress is shown while it moves.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
const SEEN_RETENTION_DAYS: u64 = 120;
/// Old dedupe entries are pruned this often (pruning decrypts every entry).
const PRUNE_EVERY: Duration = Duration::from_secs(3600);
const DAY_MS: u64 = 86_400_000;
/// New prekey every week; old ones are deleted after three, which gives the
/// first messages of a session forward secrecy too.
const PREKEY_ROTATE_MS: u64 = 7 * DAY_MS;
const PREKEY_KEEP_MS: u64 = 21 * DAY_MS;
const UNSUPPORTED_TEXT: &str = "[this message needs a newer version of smail]";

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// How often to ping contacts that are online / offline.
    pub presence_online_every: Duration,
    pub presence_offline_every: Duration,
    /// After one failed attempt to reach a contact who was online, check again
    /// this soon before showing them offline (one lost ping isn't "offline").
    pub presence_recheck: Duration,
    /// Retry timing for contacts reached over an expensive transport (Tor),
    /// where every failed attempt costs directory lookups and circuits. Fast
    /// retries aren't needed: a contact that comes online pings us, and that
    /// flushes our outbox to them at once.
    pub slow_backoff_min: Duration,
    pub slow_backoff_max: Duration,
    pub slow_presence_offline_every: Duration,
    /// Retry timing over Tor while adding someone isn't finished (our request,
    /// or our acceptance of theirs, isn't delivered yet): the other side can't
    /// hurry it along by pinging us, so don't wait as long.
    pub request_backoff_min: Duration,
    pub request_backoff_max: Duration,
    pub republish_every: Duration,
    pub sweep_every: Duration,
    pub tick: Duration,
    /// Where `/save` writes received files.
    pub downloads: Option<PathBuf>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            backoff_min: Duration::from_secs(5),
            backoff_max: Duration::from_secs(300),
            presence_online_every: Duration::from_secs(90),
            presence_offline_every: Duration::from_secs(300),
            presence_recheck: Duration::from_secs(15),
            slow_backoff_min: Duration::from_secs(60),
            slow_backoff_max: Duration::from_secs(30 * 60),
            slow_presence_offline_every: Duration::from_secs(30 * 60),
            request_backoff_min: Duration::from_secs(10),
            request_backoff_max: Duration::from_secs(2 * 60),
            republish_every: Duration::from_secs(20 * 60),
            sweep_every: Duration::from_secs(60),
            tick: Duration::from_millis(500),
            downloads: None,
        }
    }
}

impl EngineConfig {
    /// Short timers for tests.
    pub fn fast() -> Self {
        Self {
            backoff_min: Duration::from_millis(50),
            backoff_max: Duration::from_millis(400),
            presence_online_every: Duration::from_millis(500),
            presence_offline_every: Duration::from_millis(300),
            presence_recheck: Duration::from_millis(100),
            slow_backoff_min: Duration::from_secs(2),
            slow_backoff_max: Duration::from_secs(4),
            slow_presence_offline_every: Duration::from_secs(4),
            request_backoff_min: Duration::from_millis(50),
            request_backoff_max: Duration::from_millis(400),
            republish_every: Duration::from_secs(60),
            sweep_every: Duration::from_millis(200),
            tick: Duration::from_millis(30),
            downloads: None,
        }
    }
}

/// Something changed; the UI re-reads what it needs.
#[derive(Clone, Debug)]
pub enum Event {
    ContactsChanged,
    RequestsChanged,
    /// A group was created, joined, left, renamed or changed members.
    GroupsChanged,
    Messages(LocalId),
    /// A new message or file arrived (for alerts). `text` is the message, or
    /// a short description of a file.
    Incoming {
        contact: LocalId,
        text: String,
    },
    Presence(LocalId),
    /// A contact we already knew the state of came online or went offline
    /// (not sent for the first check after starting).
    OnlineChanged {
        contact: LocalId,
        online: bool,
    },
    Sas(LocalId),
    Notice(String),
    Warning(String),
}

#[derive(Clone, Debug)]
pub struct SasView {
    pub phase: Phase,
    pub role: Role,
    pub words: Option<Vec<&'static str>>,
}

/// Someone in a group, as the members list shows them.
#[derive(Clone, Debug)]
pub struct MemberView {
    pub identity: IdentityPub,
    /// A contact's name as you know them; anyone else's own name with `~`.
    pub name: String,
    /// Their contact id, if they're your contact.
    pub contact: Option<LocalId>,
    pub verified: bool,
    pub online: bool,
    /// Manages the group (adds and removes people).
    pub admin: bool,
    pub me: bool,
    /// Invited, not joined yet.
    pub invited: bool,
}

/// What a contact's current session gives you (for the UI).
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub post_quantum_rekeys: u32,
    pub confirmed: bool,
}

#[derive(Clone)]
pub struct Engine {
    inner: Arc<Inner>,
}

struct Inner {
    identity: Arc<Identity>,
    router: Arc<Router>,
    store: Mutex<Store>,
    /// Serialises every change to session state (always taken before `store`).
    crypto: Mutex<()>,
    events: broadcast::Sender<Event>,
    cfg: EngineConfig,
    wake: Notify,
    state: Mutex<State>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    published: AtomicBool,
    /// Group peers may no longer be needed: check soon (outside message handling,
    /// which holds the session lock that forgetting a peer needs).
    prune_due: AtomicBool,
}

#[derive(Default)]
struct State {
    backoff: HashMap<LocalId, Backoff>,
    in_flight: HashSet<LocalId>,
    /// When each chat last heard of a file's progress ([`Inner::emit_progress`]).
    progress_shown: HashMap<LocalId, Instant>,
    presence: HashMap<LocalId, Presence>,
    sas: HashMap<LocalId, (SasSession, Instant)>,
    /// Why the last attempt to reach a contact failed (cleared when one works).
    last_failure: HashMap<LocalId, Unreachable>,
    /// The transport that last carried something to or from each peer.
    via: HashMap<IdentityPub, &'static str>,
    /// Contacts already warned (this run) that a session came with a
    /// post-quantum key other than the pinned one.
    pq_warned: HashSet<LocalId>,
}

struct Backoff {
    next: Instant,
    delay: Duration,
}

struct Presence {
    online: bool,
    /// Whether `online` is known yet (false until the first check after starting).
    known: bool,
    /// Failed attempts in a row.
    failures: u32,
    next_ping: Instant,
}

impl Presence {
    fn unknown(next_ping: Instant) -> Self {
        Self { online: false, known: false, failures: 0, next_ping }
    }
}

/// What happened to a message we sent.
#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Acked,
    Refused(Refusal),
}

/// What to do with a decrypted inbound message.
enum Outcome {
    /// Keep the session change and send the receipt.
    Accept,
    /// Roll the session back and refuse (the sender will retry later).
    Refuse(Refusal),
}

enum DeliveryResult {
    /// Everything deliverable was delivered.
    Drained,
    /// Remaining entries are blocked by the contact's state; wait for a flush.
    Parked,
    /// Try again later.
    Failed,
}

/// Strictly increasing millisecond timestamps, so records created in the same
/// millisecond still sort in creation order (the database keeps no order).
fn stamp() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = now_ms();
    let mut prev = LAST.load(Ordering::Relaxed);
    loop {
        let next = now.max(prev + 1);
        match LAST.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(p) => prev = p,
        }
    }
}

/// Which of a peer's sessions a message may go out on.
#[derive(Clone, Copy)]
struct KeyUse {
    /// Their pinned post-quantum key, as the caller read it (`None`: not yet
    /// pinned, which happens with the first session).
    pin: Option<[u8; 32]>,
    /// Any key will do: for verification, which is how a changed key gets
    /// trusted (the words cover it), and for accepting a contact request (it
    /// carries nothing but our public profile).
    any: bool,
}

impl KeyUse {
    /// The key sessions must have been made with, if it matters.
    fn only(&self) -> Option<&[u8; 32]> {
        if self.any { None } else { self.pin.as_ref() }
    }
}

/// Whether an outbox entry may go to someone in this state now. Group traffic
/// goes to group members whether or not they're contacts, but not while their
/// key change is unconfirmed.
fn allowed_kind(state: ContactState, kind: OutboxKind, group: bool) -> bool {
    if group {
        return state != ContactState::KeyChanged;
    }
    match kind {
        OutboxKind::Text | OutboxKind::FileOffer | OutboxKind::FileChunk | OutboxKind::FileCancel => {
            state == ContactState::Active
        }
        OutboxKind::ContactRequest | OutboxKind::ContactAccept | OutboxKind::ContactRemoved => true,
        OutboxKind::GroupInvite
        | OutboxKind::GroupJoin
        | OutboxKind::GroupRoster
        | OutboxKind::GroupText
        | OutboxKind::GroupLeave => state != ContactState::KeyChanged,
    }
}

/// Keep a former member's name for their old messages (the last 64 people).
fn remember_past(g: &mut Group, m: GroupMember) {
    g.past.retain(|p| p.identity != m.identity);
    g.past.push(m);
    let extra = g.past.len().saturating_sub(64);
    g.past.drain(..extra);
}

/// Note that someone left by themselves (kept short: the last few only).
fn remember_left(g: &mut Group, who: IdentityPub) {
    g.left.retain(|i| i != &who);
    g.left.push(who);
    let extra = g.left.len().saturating_sub(MAX_GROUP_MEMBERS);
    g.left.drain(..extra);
}

/// What the group chat shows for a member: a contact's name as you know them,
/// anyone else's own name with `~` in front (so a stranger can't pass as a contact).
fn shown_name(contact: Option<&Contact>, own: &str, id: &IdentityPub) -> String {
    match contact {
        Some(c) if c.state != ContactState::GroupPeer => c.display_name(),
        _ if !own.is_empty() => format!("~{own}"),
        _ => format!("~smail-{}", id.short()),
    }
}

fn apply_profile(c: &mut Contact, p: &ProfileInfo) {
    // Their post-quantum key is pinned the first time it's seen; after that,
    // a bundle with another one isn't taken (see `Inner::pq_mismatch`).
    if p.bundle.verify_for(&c.identity, c.pq_fp.as_ref()).is_ok() {
        c.pq_fp.get_or_insert(p.bundle.pq_fp());
        c.bundle = Some(p.bundle.clone());
    }
    // A profile lists *all* current addresses: kinds it no longer mentions are gone.
    let fresh = filter_address_records(&c.identity, p.addrs.clone());
    let mut all: Vec<_> =
        std::mem::take(&mut c.addrs).into_iter().filter(|a| fresh.iter().any(|f| f.kind == a.kind)).collect();
    all.extend(fresh);
    c.addrs = filter_address_records(&c.identity, all);
    let name = sanitize_line(&p.name, MAX_NAME_CHARS);
    if !name.is_empty() {
        c.their_name = name;
    }
    c.last_seen_ms = Some(now_ms());
}

/// Local id of an incoming file (the sender picks `file_id`, so mix in the contact).
fn incoming_file_id(contact: &LocalId, file_id: &[u8; 16]) -> LocalId {
    sha256(&[b"smail/file", contact, file_id])[..16].try_into().expect("16")
}

/// How long a deleted incoming file is remembered (its late parts dropped).
const DROPPED_FILE_MS: u64 = 30 * 24 * 3600 * 1000;

/// An outbox entry saying a file won't be finished (`by_sender`) or taken.
fn cancel_entry(to: LocalId, file_id: [u8; 16], by_sender: bool, group: Option<GroupOut>) -> OutboxEntry {
    let mut e = OutboxEntry::new(to, OutboxKind::FileCancel, stamp());
    e.cancel = Some(FileCancel { file_id, by_sender, ext: Vec::new() });
    e.group = group;
    e
}

/// Stop sending file `file_id` to `contact`: its offer and parts leave the
/// outbox. Returns how many parts were still waiting.
fn drop_outgoing_file(store: &Store, contact: &LocalId, file_id: &[u8; 16]) -> Result<u32> {
    let mut parts = 0;
    for e in store.outbox_for(contact)? {
        let of_it = match e.kind {
            OutboxKind::FileChunk => e.chunk.as_ref().is_some_and(|c| &c.file_id == file_id),
            OutboxKind::FileOffer => e.offer.as_ref().is_some_and(|o| &o.file_id == file_id),
            _ => false,
        };
        if of_it {
            store.outbox_remove(&e.wire_id)?;
            if e.kind == OutboxKind::FileChunk {
                parts += 1;
            }
        }
    }
    Ok(parts)
}

/// Files whose parts were taken out of the outbox although their offer had
/// already gone (its entry is gone): the receiver has to be told.
fn started_files(removed: &[OutboxEntry]) -> Vec<[u8; 16]> {
    let offers: HashSet<[u8; 16]> = removed.iter().filter_map(|e| e.offer.as_ref().map(|o| o.file_id)).collect();
    let mut started: Vec<[u8; 16]> =
        removed.iter().filter_map(|e| e.chunk.as_ref().map(|c| c.file_id)).filter(|f| !offers.contains(f)).collect();
    started.sort();
    started.dedup();
    started
}

/// A file that can be sent: it exists, is a file, and isn't over `max`.
fn check_file(path: &Path, max: u64, too_large: impl FnOnce() -> anyhow::Error) -> Result<()> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{}", tr!("{path} doesn't exist.", path = path.display()))
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    if !meta.is_file() {
        bail!("{}", tr!("{path} is not a file", path = path.display()));
    }
    if meta.len() > max {
        return Err(too_large());
    }
    Ok(())
}

/// Read a file part by part (`FILE_CHUNK_BYTES` each; an empty file is one
/// empty part), handing each to `each`, so only one part is in memory.
/// Returns the size, the SHA-256 and the number of parts.
fn read_file_parts(path: &Path, max: u64, mut each: impl FnMut(u32, Vec<u8>)) -> Result<(u64, [u8; 32], u32)> {
    use sha2::Digest;
    use std::io::Read;
    let mut file = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut hash = sha2::Sha256::new();
    let (mut size, mut index) = (0u64, 0u32);
    loop {
        let mut part = vec![0u8; FILE_CHUNK_BYTES];
        let mut got = 0;
        while got < part.len() {
            match file.read(&mut part[got..]).with_context(|| format!("reading {}", path.display()))? {
                0 => break,
                n => got += n,
            }
        }
        if got == 0 && index > 0 {
            break;
        }
        part.truncate(got);
        size += got as u64;
        if size > max {
            bail!("{} changed while it was being read", path.display());
        }
        hash.update(&part);
        each(index, part);
        index += 1;
        if got < FILE_CHUNK_BYTES {
            break;
        }
    }
    Ok((size, hash.finalize().into(), index))
}

/// `dir/name`, or `dir/name (2).ext` etc. if that exists.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !p.exists()).expect("some name is free")
}

impl Inner {
    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().expect("store lock poisoned")
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("state lock poisoned")
    }

    fn crypto(&self) -> MutexGuard<'_, ()> {
        self.crypto.lock().expect("crypto lock poisoned")
    }

    fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    /// A file in `chat` got further: tell the UI at most about 4 times a second
    /// (each time, it reads the whole chat again), and always when it's done.
    fn emit_progress(&self, chat: LocalId, finished: bool) {
        let now = Instant::now();
        let due = {
            let mut st = self.st();
            let due =
                finished || st.progress_shown.get(&chat).is_none_or(|at| now.duration_since(*at) >= PROGRESS_EVERY);
            if due {
                st.progress_shown.insert(chat, now);
            }
            due
        };
        if due {
            self.emit(Event::Messages(chat));
        }
    }

    fn me(&self) -> IdentityPub {
        self.identity.public()
    }

    fn display_name(&self) -> String {
        self.store().meta_get::<String>("display_name").ok().flatten().unwrap_or_default()
    }

    fn my_profile(&self) -> ProfileInfo {
        ProfileInfo {
            bundle: self.identity.bundle().clone(),
            addrs: self.router.local_records(),
            name: self.display_name(),
            ext: Vec::new(),
        }
    }

    fn update_contact(&self, id: &LocalId, f: impl FnOnce(&mut Contact)) -> Result<Option<Contact>> {
        let store = self.store();
        let Some(mut c) = store.get_contact(id)? else { return Ok(None) };
        f(&mut c);
        store.put_contact(&c)?;
        Ok(Some(c))
    }

    fn contact_by_identity(&self, id: &IdentityPub) -> Result<Option<Contact>> {
        Ok(self.store().contacts()?.into_iter().find(|c| &c.identity == id))
    }

    fn enqueue(&self, contact: LocalId, kind: OutboxKind) -> Result<()> {
        let store = self.store();
        if store.outbox_for(&contact)?.iter().any(|e| e.kind == kind) {
            // One pending request/accept per contact is enough.
            return Ok(());
        }
        store.outbox_put(&OutboxEntry::new(contact, kind, stamp()))
    }

    /// Retry a contact's outbox now.
    fn flush(&self, contact: &LocalId) {
        self.st().backoff.remove(contact);
        self.wake.notify_one();
    }

    /// Whether adding this contact is still under way: our request isn't
    /// accepted yet, or our acceptance of theirs isn't delivered yet. Until
    /// then the other side can't speed things up by pinging us.
    fn handshake_pending(&self, c: &Contact) -> bool {
        c.state == ContactState::RequestSent
            || self.store().outbox_for(&c.id).is_ok_and(|q| {
                q.iter().any(|e| matches!(e.kind, OutboxKind::ContactRequest | OutboxKind::ContactAccept))
            })
    }

    /// How long to wait between delivery attempts to this contact. Over Tor,
    /// established contacts are retried slowly because they ping us when they
    /// come online. While adding them isn't finished they can't do that, so
    /// requests and acceptances are retried sooner.
    fn retry_bounds(&self, contact: &LocalId) -> (Duration, Duration) {
        let normal = (self.cfg.backoff_min, self.cfg.backoff_max);
        let Ok(Some(c)) = self.store().get_contact(contact) else { return normal };
        if !self.router.expensive_for(&c.identity) {
            normal
        } else if self.handshake_pending(&c) {
            (self.cfg.request_backoff_min, self.cfg.request_backoff_max)
        } else {
            (self.cfg.slow_backoff_min, self.cfg.slow_backoff_max)
        }
    }

    /// How long to wait before pinging a contact that seems offline.
    fn offline_every(&self, contact: &LocalId) -> Duration {
        // Not `match self.store()…`: the lock would be held through the arms.
        let c = self.store().get_contact(contact).ok().flatten();
        match c {
            Some(c) if self.router.expensive_for(&c.identity) && !self.handshake_pending(&c) => {
                self.cfg.slow_presence_offline_every
            }
            _ => self.cfg.presence_offline_every,
        }
    }

    /// We heard from the contact (online), or they told us they're leaving.
    fn set_online(&self, contact: &LocalId, online: bool) {
        let every = if online { self.cfg.presence_online_every } else { self.offline_every(contact) };
        let (changed, was_known) = {
            let mut st = self.st();
            let now = Instant::now();
            let p = st.presence.entry(*contact).or_insert(Presence::unknown(now));
            let changed = !p.known || p.online != online;
            let was_known = p.known;
            p.online = online;
            p.known = true;
            // Someone who just came online gets our current addresses (in a
            // ping) right away: they may only know old ones, e.g. after we
            // switched Tor on.
            p.next_ping = if online && changed { now } else { now + every };
            if online {
                p.failures = 0;
                st.last_failure.remove(contact);
            }
            (changed, was_known)
        };
        if changed {
            self.emit(Event::Presence(*contact));
            if was_known {
                self.emit(Event::OnlineChanged { contact: *contact, online });
            }
            if online {
                self.flush(contact);
            }
        }
    }

    /// An attempt to reach the contact failed. Someone who was online gets one
    /// quick second chance before they're shown offline: on Tor, single
    /// attempts fail now and then.
    fn seen_failure(&self, contact: &LocalId, why: Option<Unreachable>) {
        {
            let mut st = self.st();
            if let Some(why) = why {
                st.last_failure.insert(*contact, why);
            }
            let now = Instant::now();
            let p = st.presence.entry(*contact).or_insert(Presence::unknown(now));
            p.failures = p.failures.saturating_add(1);
            if p.known && p.online && p.failures == 1 {
                p.next_ping = now + self.cfg.presence_recheck;
                return;
            }
        }
        self.set_online(contact, false);
    }

    fn note_via(&self, peer: &IdentityPub, via: &'static str) {
        self.st().via.insert(*peer, via);
    }

    /// A removal they haven't been told about yet is off (we want them back).
    fn drop_removal(&self, cid: &LocalId) -> Result<()> {
        let store = self.store();
        for e in store.outbox_for(cid)? {
            if e.kind == OutboxKind::ContactRemoved {
                store.outbox_remove(&e.wire_id)?;
            }
        }
        Ok(())
    }

    fn forget_peer(&self, id: &IdentityPub) {
        let _g = self.crypto();
        let store = self.store();
        let tag = store.peer_tag(id);
        if let Err(e) = store.forget_peer(&tag) {
            warn!("could not forget sessions: {e:#}");
        }
    }

    // ---- prekeys -------------------------------------------------------------

    /// Our prekeys, oldest first; creates the first one, rotates weekly and
    /// deletes expired ones.
    fn prekeys(&self, now: u64) -> Result<Vec<PrekeySecret>> {
        let store = self.store();
        let mut keys: Vec<PrekeySecret> = store.meta_get("prekeys")?.unwrap_or_default();
        let before = keys.len();
        let newest = keys.last().map(|k| k.created_ms);
        if newest.is_none_or(|t| now.saturating_sub(t) >= PREKEY_ROTATE_MS) {
            let id = keys.last().map(|k| k.id.wrapping_add(1)).unwrap_or(1);
            keys.push(PrekeySecret::generate(id, now));
        }
        let changed = keys.len() != before;
        let len = keys.len();
        let mut i = 0;
        keys.retain(|k| {
            i += 1;
            i == len || now.saturating_sub(k.created_ms) < PREKEY_KEEP_MS
        });
        if changed || keys.len() != len {
            store.meta_set("prekeys", &keys)?;
        }
        Ok(keys)
    }

    fn signed_prekey(&self) -> Result<SignedPrekey> {
        let keys = self.prekeys(now_ms())?;
        Ok(keys.last().expect("at least one prekey").sign(&self.identity))
    }

    // ---- sessions & sending --------------------------------------------------

    /// The session to send on: the one we last heard on, else our newest.
    /// The session to send on: the latest one, among those made with `pq` (the
    /// peer's pinned post-quantum key) if given.
    fn send_session(store: &Store, tag: &PeerTag, pq: Option<&[u8; 32]>) -> Result<Option<Session>> {
        let mut all: Vec<Session> =
            store.sessions(tag)?.into_iter().filter(|s| s.can_send() && pq.is_none_or(|p| p == &s.peer_pq)).collect();
        all.sort_by_key(|s| (s.last_recv_ms, s.created_ms));
        Ok(all.pop())
    }

    /// A session with `peer` came with a post-quantum key other than the one
    /// pinned for them. Nothing but verification uses it; say so once per run.
    fn pq_mismatch(&self, c: &Contact) {
        if self.st().pq_warned.insert(c.id) {
            self.emit(Event::Warning(tr!(
                "{name}'s quantum-safe key doesn't match the one you know, so nothing is sent to it or taken from it. Someone may be pretending to be them: compare words with /verify, on a call or in person.",
                name = c.display_name()
            )));
        }
    }

    fn has_session(&self, peer: &IdentityPub, id: &SessionId) -> bool {
        let store = self.store();
        let tag = store.peer_tag(peer);
        store.session(&tag, id).ok().flatten().is_some()
    }

    /// `keys` as they are now: without a pin, it's read again, because a first
    /// session may have set one since the caller looked.
    fn keys_now(&self, peer: &IdentityPub, keys: KeyUse) -> Result<KeyUse> {
        if keys.any || keys.pin.is_some() {
            return Ok(keys);
        }
        Ok(KeyUse { pin: self.contact_by_identity(peer)?.and_then(|c| c.pq_fp), any: false })
    }

    /// Make sure we can encrypt to `peer` as `keys` allows, starting a new
    /// session over `link` if needed.
    async fn ensure_session(&self, link: &PeerLink, peer: &IdentityPub, keys: KeyUse) -> Result<()> {
        let keys = self.keys_now(peer, keys)?;
        {
            let store = self.store();
            if Self::send_session(&store, &store.peer_tag(peer), keys.only())?.is_some() {
                return Ok(());
            }
        }
        let reply = link.request(Frame::GetBundle { to: *peer }.to_bytes()).await?;
        let b = match Frame::from_bytes(&reply) {
            Ok(Frame::Bundle(b)) => b,
            Ok(Frame::Refused(Refusal::WrongRecipient)) => bail!(tr!("that address now belongs to someone else")),
            Ok(Frame::Refused(Refusal::Version(_))) | Err(FrameError::Version(_)) => {
                bail!("they use an incompatible smail version")
            }
            _ => bail!("unexpected reply to key request"),
        };
        b.bundle.verify_for(peer, None)?;
        if let Some(c) = self.contact_by_identity(peer)? {
            match c.pq_fp {
                // First sight: from now on only this key is taken.
                None => {
                    self.update_contact(&c.id, |c| c.pq_fp = Some(b.bundle.pq_fp()))?;
                }
                Some(pin) if pin != b.bundle.pq_fp() && !keys.any => {
                    self.pq_mismatch(&c);
                    bail!("{}", tr!("{name}'s quantum-safe key doesn't match", name = c.display_name()));
                }
                Some(_) => {}
            }
        }
        let session = Session::initiate(&self.identity, &b.bundle, &b.prekey, now_ms())?;
        let _g = self.crypto();
        let store = self.store();
        store.put_session(&store.peer_tag(peer), &session)?;
        debug!(session = %short_hex(&session.id), "started session");
        Ok(())
    }

    /// Encrypt `env` for `peer` on the current session (which must exist).
    fn seal(&self, peer: &IdentityPub, env: &Envelope, keys: KeyUse) -> Result<(Vec<u8>, SessionId, AckTag)> {
        let c = self.seal_then(peer, env, keys, |_, _| Ok(()))?;
        Ok((c.frame, c.session, c.ack))
    }

    /// [`Inner::seal`], and `then` in the same transaction as saving the
    /// session (delivery keeps the frame for retries: one wait for the disk).
    fn seal_then(
        &self,
        peer: &IdentityPub,
        env: &Envelope,
        keys: KeyUse,
        then: impl FnOnce(&Store, &CachedFrame) -> Result<()>,
    ) -> Result<CachedFrame> {
        let plaintext = zeroize::Zeroizing::new(env.to_bytes()?);
        let keys = self.keys_now(peer, keys)?;
        let _g = self.crypto();
        let store = self.store();
        let tag = store.peer_tag(peer);
        let mut s = Self::send_session(&store, &tag, keys.only())?.ok_or_else(|| anyhow!("no session"))?;
        let (msg, ack) = s.encrypt(&plaintext)?;
        let frame =
            Frame::Msg(MsgFrame { sender: self.me(), recipient: *peer, session: s.id, init: s.init.clone(), msg });
        let c = CachedFrame { session: s.id, frame: frame.to_bytes(), ack };
        store.atomically(|store| {
            store.put_session(&tag, &s)?;
            then(store, &c)
        })?;
        Ok(c)
    }

    async fn exchange(
        &self,
        link: &PeerLink,
        peer: &IdentityPub,
        frame: Vec<u8>,
        session: SessionId,
        ack: AckTag,
    ) -> Result<Sent> {
        let reply = link.request(frame).await?;
        match Frame::from_bytes(&reply) {
            Ok(Frame::Ack(t)) if t == ack => Ok(Sent::Acked),
            Ok(Frame::Ack(_)) => bail!("receipt did not match the message"),
            Ok(Frame::Refused(Refusal::UnknownSession)) => {
                // They lost or dropped it: forget ours so the next attempt starts fresh.
                let _g = self.crypto();
                let store = self.store();
                store.delete_session(&store.peer_tag(peer), &session)?;
                Ok(Sent::Refused(Refusal::UnknownSession))
            }
            Ok(Frame::Refused(Refusal::Version(_))) | Err(FrameError::Version(_)) => {
                bail!("they use an incompatible smail version")
            }
            Ok(Frame::Refused(r)) => Ok(Sent::Refused(r)),
            _ => bail!("unexpected reply"),
        }
    }

    /// Encrypt and send one envelope over `link`, starting a new session once if
    /// the peer no longer has ours.
    async fn send_on(&self, link: &PeerLink, peer: &IdentityPub, env: &Envelope, keys: KeyUse) -> Result<Sent> {
        for _ in 0..2 {
            self.ensure_session(link, peer, keys).await?;
            let (frame, sid, ack) = self.seal(peer, env, keys)?;
            match self.exchange(link, peer, frame, sid, ack).await? {
                Sent::Refused(Refusal::UnknownSession) => continue,
                Sent::Acked => {
                    self.note_via(peer, link.kind);
                    return Ok(Sent::Acked);
                }
                other => return Ok(other),
            }
        }
        bail!(tr!("could not set up an encrypted session"))
    }

    /// Send something that isn't queued (presence, verification, goodbye).
    async fn send_now(&self, c: &Contact, body: Body) -> Result<Sent> {
        let keys = KeyUse { pin: c.pq_fp, any: matches!(body, Body::Sas(_)) };
        let env = Envelope::new(body);
        let guess = c.state == ContactState::RequestSent;
        let (link, reused) = self.router.link(&c.identity, guess).await?;
        match self.send_on(&link, &c.identity, &env, keys).await {
            Ok(sent) => Ok(sent),
            Err(e) => {
                self.router.drop_link(&c.identity, &link);
                if !reused {
                    return Err(e);
                }
                // An open link may simply have gone stale: try once on a fresh one.
                // The receiver dedupes on the envelope id if the first try got through.
                debug!(contact = %short_hex(&c.id), "open link failed ({e:#}), reconnecting");
                let (link, _) = self.router.link(&c.identity, guess).await?;
                let res = self.send_on(&link, &c.identity, &env, keys).await;
                if res.is_err() {
                    self.router.drop_link(&c.identity, &link);
                }
                res
            }
        }
    }

    fn spawn_send(self: &Arc<Self>, c: Contact, body: Body) {
        let me = self.clone();
        tokio::spawn(async move {
            let is_sas = matches!(body, Body::Sas(_));
            if !matches!(me.send_now(&c, body).await, Ok(Sent::Acked)) && is_sas {
                me.sas_failed(&c, CancelReason::Timeout);
            }
        });
    }

    // ---- outbox --------------------------------------------------------------

    fn body_for(&self, e: &OutboxEntry) -> Result<Body> {
        let gid = || e.group.as_ref().map(|g| g.gid).ok_or_else(|| anyhow!("group missing"));
        let group = || -> Result<Group> { self.store().group_by_gid(&gid()?)?.ok_or_else(|| anyhow!("group missing")) };
        Ok(match e.kind {
            OutboxKind::Text => Body::Text { text: e.text.clone().unwrap_or_default() },
            OutboxKind::ContactRequest => Body::ContactRequest(self.my_profile()),
            OutboxKind::ContactAccept => Body::ContactAccept(self.my_profile()),
            OutboxKind::ContactRemoved => Body::ContactRemoved,
            OutboxKind::FileOffer => Body::FileOffer(e.offer.clone().ok_or_else(|| anyhow!("file offer missing"))?),
            OutboxKind::FileChunk => Body::FileChunk(e.chunk.clone().ok_or_else(|| anyhow!("file chunk missing"))?),
            OutboxKind::FileCancel => Body::FileCancel(e.cancel.clone().ok_or_else(|| anyhow!("file cancel missing"))?),
            OutboxKind::GroupInvite => {
                let g = group()?;
                Body::GroupInvite(GroupInvite {
                    gid: g.gid,
                    name: g.name.clone(),
                    version: g.version,
                    member_names: g.members.iter().map(|m| self.own_name_of(m)).collect(),
                    ext: Vec::new(),
                })
            }
            OutboxKind::GroupJoin => Body::GroupJoin(GroupRef { gid: gid()?, ext: Vec::new() }),
            OutboxKind::GroupLeave => Body::GroupLeave(GroupRef { gid: gid()?, ext: Vec::new() }),
            // Built when sent, so a member always gets the newest list.
            OutboxKind::GroupRoster => Body::GroupRoster(self.roster_of(&group()?)),
            OutboxKind::GroupText => {
                Body::GroupText(GroupText { gid: gid()?, text: e.text.clone().unwrap_or_default(), ext: Vec::new() })
            }
        })
    }

    fn on_acked(&self, contact: &Contact, entry: &OutboxEntry, via: &'static str) -> Result<()> {
        if let Some(GroupOut { msg: Some(msg), .. }) = &entry.group {
            let store = self.store();
            let changed = store.atomically(|store| {
                store.outbox_remove(&entry.wire_id)?;
                let Some(mut m) = store.get_message(msg)? else { return Ok(None) };
                m.via = Some(via.to_string());
                let mut part = None;
                match (&mut m.file, &mut m.group) {
                    // A group file counts every part sent to every member.
                    (Some(f), _) if entry.kind == OutboxKind::FileChunk => {
                        f.done = (f.done + 1).min(f.chunks);
                        if f.done >= f.chunks {
                            f.state = FileState::Sent;
                            m.status = MsgStatus::Delivered;
                        }
                        part = Some(f.done >= f.chunks);
                    }
                    (None, Some(g)) => {
                        g.delivered = g.delivered.saturating_add(1).min(g.total);
                        if g.delivered >= g.total {
                            m.status = MsgStatus::Delivered;
                        }
                    }
                    _ => {}
                }
                store.update_message(&m)?;
                Ok(Some((m.contact, part)))
            })?;
            drop(store);
            match changed {
                Some((chat, Some(finished))) => self.emit_progress(chat, finished),
                Some((chat, None)) => self.emit(Event::Messages(chat)),
                None => {}
            }
            debug!(contact = %short_hex(&contact.id), kind = ?entry.kind, "delivered to a group member");
            return Ok(());
        }
        if entry.group.is_some() {
            // Membership traffic: someone we only kept for it may not be needed now.
            self.prune_soon();
        }
        let finished = {
            let store = self.store();
            store.atomically(|store| {
                store.outbox_remove(&entry.wire_id)?;
                let mut finished = true;
                match entry.kind {
                    OutboxKind::Text => {
                        if let Some(mut m) = store.get_message(&entry.wire_id)? {
                            m.status = MsgStatus::Delivered;
                            m.via = Some(via.to_string());
                            store.update_message(&m)?;
                        }
                    }
                    OutboxKind::FileChunk => {
                        let chunk = entry.chunk.as_ref().ok_or_else(|| anyhow!("file chunk missing"))?;
                        if let Some(mut m) = store.get_message(&chunk.file_id)? {
                            m.via = Some(via.to_string());
                            if let Some(f) = m.file.as_mut() {
                                f.done = f.done.max(chunk.index + 1);
                                if f.done >= f.chunks {
                                    f.state = FileState::Sent;
                                    m.status = MsgStatus::Delivered;
                                }
                                finished = f.done >= f.chunks;
                            }
                            store.update_message(&m)?;
                        }
                    }
                    _ => {}
                }
                Ok(finished)
            })?
        };
        match entry.kind {
            OutboxKind::Text => self.emit(Event::Messages(contact.id)),
            OutboxKind::FileChunk => self.emit_progress(contact.id, finished),
            OutboxKind::ContactRequest => self.emit(Event::Notice(tr!(
                "Request delivered to {name}. Waiting for them to accept.",
                name = contact.display_name()
            ))),
            // They know now: a record kept only for this can go.
            OutboxKind::ContactRemoved => self.prune_soon(),
            OutboxKind::ContactAccept
            | OutboxKind::FileOffer
            | OutboxKind::FileCancel
            | OutboxKind::GroupInvite
            | OutboxKind::GroupJoin
            | OutboxKind::GroupRoster
            | OutboxKind::GroupText
            | OutboxKind::GroupLeave => {}
        }
        debug!(contact = %short_hex(&contact.id), kind = ?entry.kind, "delivered");
        Ok(())
    }

    /// The next entry to send: the oldest in `queue` that may go now. When the
    /// queue has none left, it's read again (something may have been added).
    fn next_entry(
        store: &Store,
        cid: &LocalId,
        state: ContactState,
        queue: &mut VecDeque<OutboxHead>,
        deferred: &HashSet<MsgId>,
    ) -> Result<std::result::Result<OutboxEntry, DeliveryResult>> {
        let pick = |h: &OutboxHead| allowed_kind(state, h.kind, h.group) && !deferred.contains(&h.wire_id);
        let mut reread = false;
        loop {
            if let Some(at) = queue.iter().position(pick) {
                match store.outbox_get(&queue[at].wire_id)? {
                    Some(e) => return Ok(Ok(e)),
                    // Gone meanwhile (cleared, cancelled).
                    None => {
                        queue.remove(at);
                        continue;
                    }
                }
            }
            if reread {
                return Ok(Err(if !deferred.is_empty() {
                    DeliveryResult::Failed
                } else if queue.is_empty() {
                    DeliveryResult::Drained
                } else {
                    DeliveryResult::Parked
                }));
            }
            *queue = store.outbox_heads(cid)?.into();
            reread = true;
        }
    }

    async fn deliver_outbox_inner(&self, cid: &LocalId) -> Result<DeliveryResult> {
        let (first, mut queue) = {
            let store = self.store();
            let heads = store.outbox_heads(cid)?;
            let Some(contact) = store.get_contact(cid)? else {
                for h in heads {
                    store.outbox_remove(&h.wire_id)?;
                }
                return Ok(DeliveryResult::Drained);
            };
            if heads.is_empty() {
                return Ok(DeliveryResult::Drained);
            }
            if !heads.iter().any(|h| allowed_kind(contact.state, h.kind, h.group)) {
                return Ok(DeliveryResult::Parked);
            }
            (contact, VecDeque::from(heads))
        };
        let guess = first.state == ContactState::RequestSent;
        let (mut link, mut may_reconnect) = match self.router.link(&first.identity, guess).await {
            Ok(l) => l,
            Err(e) => {
                debug!(contact = %short_hex(cid), "not reachable: {e:#}");
                self.seen_failure(cid, e.downcast_ref::<DialError>().map(|d| d.reason));
                return Ok(DeliveryResult::Failed);
            }
        };
        let mut resets = 0;
        // Group entries the member can't take yet (their member list is still
        // on its way): tried again later, without holding up the rest.
        let mut deferred: HashSet<MsgId> = HashSet::new();
        loop {
            let (contact, mut entry) = {
                let store = self.store();
                let Some(contact) = store.get_contact(cid)? else { return Ok(DeliveryResult::Drained) };
                match Self::next_entry(&store, cid, contact.state, &mut queue, &deferred)? {
                    Ok(e) => (contact, e),
                    Err(why) => return Ok(why),
                }
            };
            let peer = contact.identity;
            // Whether to try their onion address, as things stand now: an accept
            // may have arrived since this round started.
            let guess = contact.state == ContactState::RequestSent;
            // Accepting a request needs no particular key (see `KeyUse`).
            let any = entry.kind == OutboxKind::ContactAccept && entry.group.is_none();
            let keys = KeyUse { pin: contact.pq_fp, any };
            let cached = entry.cached.clone().filter(|c| self.has_session(&peer, &c.session));
            let cached = match cached {
                Some(c) => c,
                None => {
                    if let Err(e) = self.ensure_session(&link, &peer, keys).await {
                        debug!(contact = %short_hex(cid), "no session: {e:#}");
                        self.router.drop_link(&peer, &link);
                        if std::mem::take(&mut may_reconnect)
                            && let Ok((fresh, _)) = self.router.link(&peer, guess).await
                        {
                            link = fresh;
                            continue;
                        }
                        self.seen_failure(cid, None);
                        return Ok(DeliveryResult::Failed);
                    }
                    let env = Envelope::with_id(entry.wire_id, self.body_for(&entry)?);
                    // Setting up the session took a while: the entry may have
                    // been taken back meanwhile (they removed us, the chat was
                    // cleared). Then nothing is sealed or sent.
                    let gone = std::cell::Cell::new(false);
                    let sealed = self.seal_then(&peer, &env, keys, |store, c| {
                        entry.cached = Some(c.clone());
                        if !store.outbox_update(&entry)? {
                            gone.set(true);
                            bail!("taken back");
                        }
                        Ok(())
                    });
                    match sealed {
                        Ok(c) => c,
                        Err(_) if gone.get() => {
                            queue.retain(|h| h.wire_id != entry.wire_id);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            match self.exchange(&link, &peer, cached.frame, cached.session, cached.ack).await {
                Ok(Sent::Acked) => {
                    self.on_acked(&contact, &entry, link.kind)?;
                    queue.retain(|h| h.wire_id != entry.wire_id);
                    self.set_online(cid, true);
                    // It worked, so a later failure on this link may be a stale stream.
                    may_reconnect = true;
                }
                Ok(Sent::Refused(Refusal::UnknownSession)) if resets < 2 => resets += 1,
                Ok(Sent::Refused(Refusal::NotAContact | Refusal::Busy)) if entry.group.is_some() => {
                    // They rolled the message back. Encrypt it afresh next time
                    // (same wire id, so it still arrives only once).
                    entry.cached = None;
                    // (Gone meanwhile: nothing to keep.)
                    self.store().outbox_update(&entry)?;
                    deferred.insert(entry.wire_id);
                    self.set_online(cid, true);
                }
                // They don't have us anyway: nothing to tell them.
                Ok(Sent::Refused(Refusal::NotAContact)) if entry.kind == OutboxKind::ContactRemoved => {
                    self.on_acked(&contact, &entry, link.kind)?;
                    queue.retain(|h| h.wire_id != entry.wire_id);
                }
                Ok(Sent::Refused(r)) => {
                    debug!(contact = %short_hex(cid), ?r, "refused");
                    self.set_online(cid, true);
                    return Ok(DeliveryResult::Failed);
                }
                Err(e) => {
                    debug!(contact = %short_hex(cid), "delivery failed: {e:#}");
                    self.router.drop_link(&peer, &link);
                    // The cached frame is resent byte for byte, so retrying is safe.
                    if std::mem::take(&mut may_reconnect)
                        && let Ok((fresh, _)) = self.router.link(&peer, guess).await
                    {
                        link = fresh;
                        continue;
                    }
                    self.seen_failure(cid, None);
                    return Ok(DeliveryResult::Failed);
                }
            }
        }
    }

    async fn deliver_outbox(self: Arc<Self>, cid: LocalId) {
        let res = self.deliver_outbox_inner(&cid).await;
        let (min, max) = self.retry_bounds(&cid);
        let mut st = self.st();
        st.in_flight.remove(&cid);
        let now = Instant::now();
        match res {
            Ok(DeliveryResult::Drained) => {
                st.backoff.remove(&cid);
            }
            Ok(DeliveryResult::Parked) => {
                st.backoff.insert(cid, Backoff { next: now + PARK, delay: min });
            }
            Ok(DeliveryResult::Failed) | Err(_) => {
                if let Err(e) = &res {
                    warn!("outbox error: {e:#}");
                }
                let delay = st.backoff.get(&cid).map(|b| (b.delay * 2).clamp(min, max)).unwrap_or(min);
                st.backoff.insert(cid, Backoff { next: now + delay, delay });
            }
        }
    }

    async fn delivery_loop(self: Arc<Self>) {
        let mut was_starting = self.router.any_starting();
        loop {
            // Once Tor is up, contacts that only Tor reaches needn't wait out
            // retry delays from attempts made while it was starting.
            let starting = self.router.any_starting();
            if was_starting && !starting {
                debug!("network ready: retrying everyone");
                let mut st = self.st();
                st.backoff.clear();
                let now = Instant::now();
                for p in st.presence.values_mut() {
                    p.next_ping = now;
                }
            }
            was_starting = starting;
            // While every transport is still starting (Tor-only mode), attempts
            // would only wait and count as failures; leave everything queued.
            let ready = self.router.ready();
            let due: Vec<LocalId> = if !ready {
                Vec::new()
            } else {
                let pending = self.store().outbox_contacts().unwrap_or_default();
                let mut st = self.st();
                let now = Instant::now();
                let due: Vec<LocalId> = pending
                    .into_iter()
                    .filter(|c| !st.in_flight.contains(c) && st.backoff.get(c).is_none_or(|b| b.next <= now))
                    .collect();
                for c in &due {
                    st.in_flight.insert(*c);
                }
                due
            };
            for cid in due {
                tokio::spawn(self.clone().deliver_outbox(cid));
            }
            tokio::select! {
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(self.cfg.tick) => {}
            }
        }
    }

    // ---- presence ----------------------------------------------------------

    async fn ping(self: Arc<Self>, c: Contact) {
        match self.send_now(&c, Body::Profile(self.my_profile())).await {
            Ok(Sent::Acked) => {
                self.set_online(&c.id, true);
                // This ping carried our addresses already: no extra one needed.
                if let Some(p) = self.st().presence.get_mut(&c.id) {
                    p.next_ping = Instant::now() + self.cfg.presence_online_every;
                }
            }
            Ok(Sent::Refused(_)) => self.seen_failure(&c.id, None),
            Err(e) => self.seen_failure(&c.id, e.downcast_ref::<DialError>().map(|d| d.reason)),
        }
    }

    async fn presence_loop(self: Arc<Self>) {
        loop {
            if !self.router.ready() {
                tokio::time::sleep(self.cfg.tick.max(Duration::from_millis(200))).await;
                continue;
            }
            // The first round, as soon as the network is ready, also opens links to
            // contacts that are online, so the first message doesn't wait for a lookup.
            let contacts = self.store().contacts().unwrap_or_default();
            let now = Instant::now();
            let due: Vec<Contact> = {
                let mut st = self.st();
                contacts
                    .into_iter()
                    // Someone who removed us would only refuse.
                    .filter(|c| !matches!(c.state, ContactState::RequestSent | ContactState::RemovedUs))
                    .filter(|c| {
                        let p = st.presence.entry(c.id).or_insert(Presence::unknown(now));
                        if p.next_ping <= now {
                            // Don't re-pick while this ping is in flight.
                            p.next_ping = now + self.cfg.presence_offline_every;
                            true
                        } else {
                            false
                        }
                    })
                    .collect()
            };
            for c in due {
                tokio::spawn(self.clone().ping(c));
            }
            tokio::time::sleep(self.cfg.tick.max(Duration::from_millis(200))).await;
        }
    }

    async fn publish_loop(self: Arc<Self>) {
        if !self.router.has_directory() {
            self.published.store(true, Ordering::Relaxed);
            return;
        }
        loop {
            match self.router.publish().await {
                Ok(()) => {
                    self.published.store(true, Ordering::Relaxed);
                    tokio::time::sleep(self.cfg.republish_every).await;
                }
                Err(e) => {
                    debug!("publish failed: {e:#}");
                    tokio::time::sleep(Duration::from_secs(30).min(self.cfg.republish_every)).await;
                }
            }
        }
    }

    async fn sweep_loop(self: Arc<Self>) {
        let mut last_prune: Option<Instant> = None;
        loop {
            tokio::time::sleep(self.cfg.sweep_every).await;
            let now = now_ms();
            if let Err(e) = self.prekeys(now) {
                warn!("prekey rotation failed: {e:#}");
            }
            let mut tell = Vec::new();
            let changed: Vec<LocalId> = {
                let store = self.store();
                let mut changed = Vec::new();
                let chats = store.contacts().unwrap_or_default().into_iter().map(|c| (c.id, c.autodelete_secs));
                let groups = store.groups().unwrap_or_default().into_iter().map(|g| (g.id, g.autodelete_secs));
                for (id, secs) in chats.chain(groups) {
                    if let Some(secs) = secs {
                        let cutoff = now.saturating_sub(secs * 1000);
                        let arriving = store.arriving_files(&id, Some(cutoff)).unwrap_or_default();
                        match self.give_up_files(&store, &arriving) {
                            Ok(to) => tell.extend(to),
                            Err(e) => warn!("telling senders about deleted files failed: {e:#}"),
                        }
                        if store.delete_messages_before(&id, cutoff).unwrap_or(0) > 0 {
                            changed.push(id);
                        }
                    }
                }
                if last_prune.is_none_or(|t| t.elapsed() >= PRUNE_EVERY) {
                    last_prune = Some(Instant::now());
                    if let Err(e) = store.prune_seen(now, SEEN_RETENTION_DAYS) {
                        warn!("pruning old receipts failed: {e:#}");
                    }
                    if let Err(e) = store.prune_dropped_files(now) {
                        warn!("pruning dropped files failed: {e:#}");
                    }
                }
                changed
            };
            for c in tell {
                self.flush(&c);
            }
            for c in changed {
                self.emit(Event::Messages(c));
            }
            if self.prune_due.swap(false, Ordering::Relaxed)
                && let Err(e) = self.prune_peers()
            {
                warn!("pruning group peers failed: {e:#}");
            }
            let timed_out: Vec<LocalId> = {
                let mut st = self.st();
                st.sas
                    .iter_mut()
                    .filter(|(_, (s, started))| {
                        !matches!(s.phase, Phase::Done | Phase::Cancelled(_)) && started.elapsed() > SAS_TIMEOUT
                    })
                    .map(|(id, (s, _))| {
                        s.cancel(CancelReason::Timeout);
                        *id
                    })
                    .collect()
            };
            for c in timed_out {
                self.emit(Event::Sas(c));
            }
        }
    }

    // ---- groups ----------------------------------------------------------------

    fn prune_soon(&self) {
        self.prune_due.store(true, Ordering::Relaxed);
    }

    fn update_group(&self, id: &LocalId, f: impl FnOnce(&mut Group)) -> Result<Option<Group>> {
        let store = self.store();
        let Some(mut g) = store.get_group(id)? else { return Ok(None) };
        f(&mut g);
        store.put_group(&g)?;
        Ok(Some(g))
    }

    /// The name a member chose for themselves (never our private nickname for them).
    fn own_name_of(&self, m: &GroupMember) -> String {
        if m.identity == self.me() {
            return self.display_name();
        }
        match self.contact_by_identity(&m.identity) {
            Ok(Some(c)) if !c.their_name.is_empty() => c.their_name,
            _ => m.name.clone(),
        }
    }

    /// How a member is shown here (see [`shown_name`]).
    fn shown_member(&self, id: &IdentityPub, own: &str) -> String {
        if id == &self.me() {
            return "you".into();
        }
        shown_name(self.contact_by_identity(id).ok().flatten().as_ref(), own, id)
    }

    /// The member list as the creator sends it: how to reach everyone.
    fn roster_of(&self, g: &Group) -> GroupRoster {
        let members = g
            .members
            .iter()
            .map(|m| {
                if m.identity == self.me() {
                    let p = self.my_profile();
                    return GroupMemberInfo {
                        identity: m.identity,
                        name: p.name,
                        bundle: Some(p.bundle),
                        addrs: p.addrs,
                        ext: Vec::new(),
                    };
                }
                let c = self.contact_by_identity(&m.identity).ok().flatten();
                GroupMemberInfo {
                    identity: m.identity,
                    name: self.own_name_of(m),
                    bundle: c.as_ref().and_then(|c| c.bundle.clone()),
                    addrs: c.map(|c| c.addrs).unwrap_or_default(),
                    ext: Vec::new(),
                }
            })
            .collect();
        let mut ext = Vec::new();
        if !g.left.is_empty() {
            ext.push(Ext { id: ROSTER_EXT_LEFT, data: g.left.iter().flat_map(|i| *i.as_bytes()).collect() });
        }
        GroupRoster { gid: g.gid, name: g.name.clone(), admin: g.admin, version: g.version, members, ext }
    }

    /// Queue membership traffic (`kind`) for one person. One of each kind per
    /// person and group is enough; a member list already encrypted is replaced,
    /// so the newest one goes.
    fn enqueue_group(&self, contact: LocalId, kind: OutboxKind, gid: GroupId) -> Result<()> {
        let store = self.store();
        for e in store.outbox_for(&contact)? {
            if e.kind == kind && e.group.as_ref().is_some_and(|g| g.gid == gid) {
                if kind == OutboxKind::GroupRoster && e.cached.is_some() {
                    store.outbox_remove(&e.wire_id)?;
                } else {
                    return Ok(());
                }
            }
        }
        let mut e = OutboxEntry::new(contact, kind, stamp());
        e.group = Some(GroupOut { gid, msg: None });
        store.outbox_put(&e)?;
        drop(store);
        self.flush(&contact);
        Ok(())
    }

    /// The local record (contact or group peer) for each member but us. A
    /// member whose record went missing gets a bare one, so nobody is skipped.
    fn member_records(&self, g: &Group) -> Result<Vec<Contact>> {
        let me = self.me();
        let all = self.store().contacts()?;
        let mut out = Vec::new();
        for m in g.members.iter().filter(|m| m.identity != me) {
            match all.iter().find(|c| c.identity == m.identity) {
                Some(c) => out.push(c.clone()),
                None => out.push(self.adopt_member(g, &m.identity)?),
            }
        }
        Ok(out)
    }

    /// Send the current member list to every member, and to `also` (someone
    /// just taken out, so they learn it).
    fn send_roster(&self, g: &Group, also: &[IdentityPub]) -> Result<()> {
        let mut to = self.member_records(g)?;
        for id in also {
            if let Some(c) = self.contact_by_identity(id)? {
                to.push(c);
            }
        }
        for c in to {
            self.enqueue_group(c.id, OutboxKind::GroupRoster, g.gid)?;
        }
        Ok(())
    }

    /// A line about the group itself in its chat ("Alice added Dave").
    fn add_notice(&self, g: &Group, text: String) -> Result<()> {
        let now = stamp();
        let m = StoredMessage {
            id: random_bytes(),
            wire_id: random_bytes(),
            contact: g.id,
            outgoing: false,
            sent_ms: now,
            local_ms: now,
            text,
            status: MsgStatus::Received,
            file: None,
            via: None,
            group: Some(GroupMeta { notice: true, ..Default::default() }),
        };
        self.store().insert_message(&m)?;
        self.emit(Event::Messages(g.id));
        Ok(())
    }

    /// Cancel messages and files still queued for a group: to one person who
    /// is no longer in it (the counts shrink, so a message everyone else has
    /// shows as delivered), or with `None` to everyone because we're out (the
    /// counts stay, so the chat shows who never got it).
    fn cancel_group_content(&self, gid: &GroupId, to: Option<&LocalId>) -> Result<usize> {
        let store = self.store();
        let contacts = match to {
            Some(c) => vec![*c],
            None => store.outbox_contacts()?,
        };
        let mut cancelled: HashMap<LocalId, (u16, u32)> = HashMap::new();
        let mut tell = Vec::new();
        for c in contacts {
            let mut removed = Vec::new();
            for e in store.outbox_for(&c)? {
                let Some(GroupOut { gid: g, msg: Some(msg) }) = &e.group else { continue };
                if g != gid {
                    continue;
                }
                store.outbox_remove(&e.wire_id)?;
                let n = cancelled.entry(*msg).or_default();
                match e.kind {
                    OutboxKind::FileChunk => n.1 += 1,
                    OutboxKind::FileOffer => {}
                    _ => n.0 += 1,
                }
                removed.push(e);
            }
            // A file this member started getting: the rest isn't coming.
            for f in started_files(&removed) {
                store.outbox_put(&cancel_entry(c, f, true, Some(GroupOut { gid: *gid, msg: None })))?;
                tell.push(c);
            }
        }
        let mut changed = Vec::new();
        for (msg, (texts, chunks)) in &cancelled {
            let Some(mut m) = store.get_message(msg)? else { continue };
            let ours = to.is_none();
            if let Some(f) = m.file.as_mut() {
                if ours {
                    f.state = if f.done == 0 {
                        FileState::Failed(notice!("not sent: you're no longer in the group"))
                    } else {
                        FileState::Failed(notice!("only some members got it: you're no longer in the group"))
                    };
                    m.status = MsgStatus::Delivered;
                } else {
                    f.chunks = f.chunks.saturating_sub(*chunks);
                    if f.done >= f.chunks {
                        f.state = FileState::Sent;
                        m.status = MsgStatus::Delivered;
                    }
                }
            } else if let Some(g) = m.group.as_mut() {
                if !ours {
                    g.total = g.total.saturating_sub(*texts);
                }
                // Final either way: it won't go to anyone else now.
                if ours || g.delivered >= g.total {
                    m.status = MsgStatus::Delivered;
                }
            }
            store.update_message(&m)?;
            changed.push(m.contact);
        }
        drop(store);
        for c in tell {
            self.flush(&c);
        }
        for c in changed {
            self.emit(Event::Messages(c));
        }
        Ok(cancelled.len())
    }

    /// Delete records of group peers who are in no group any more and have
    /// nothing left to receive from us.
    fn prune_peers(&self) -> Result<()> {
        let doomed: Vec<Contact> = {
            let store = self.store();
            let needed: HashSet<IdentityPub> = store
                .groups()?
                .iter()
                .filter(|g| g.state == GroupState::Joined)
                .flat_map(|g| g.members.iter().map(|m| m.identity))
                .collect();
            let pending: HashSet<LocalId> = store.outbox_contacts()?.into_iter().collect();
            store
                .contacts()?
                .into_iter()
                .filter(|c| c.state == ContactState::GroupPeer)
                .filter(|c| !needed.contains(&c.identity) && !pending.contains(&c.id))
                .collect()
        };
        for c in doomed {
            {
                // Check again: a member list may have brought them back meanwhile.
                let mut store = self.store();
                let needed = store.groups()?.iter().any(|g| g.state == GroupState::Joined && g.is_member(&c.identity));
                if needed || store.outbox_contacts()?.contains(&c.id) {
                    continue;
                }
                store.delete_contact(&c.id)?;
            }
            self.router.forget(&c.identity);
            self.forget_peer(&c.identity);
            let mut st = self.st();
            st.presence.remove(&c.id);
            st.backoff.remove(&c.id);
            st.last_failure.remove(&c.id);
        }
        Ok(())
    }

    /// A member we have no record for (it went missing): make a bare one, so
    /// their message is taken and replies can find them (by a directory
    /// lookup, as for anyone whose addresses we don't know).
    fn adopt_member(&self, g: &Group, id: &IdentityPub) -> Result<Contact> {
        let mut c = Contact::new(random_bytes(), *id, ContactState::GroupPeer, now_ms());
        if let Some(m) = g.members.iter().find(|m| &m.identity == id) {
            c.their_name = m.name.clone();
        }
        self.store().put_contact(&c)?;
        Ok(c)
    }

    /// Make sure we can reach a member: a group peer record for someone who
    /// isn't a contact, refreshed from the creator's list. A contact's own
    /// details are never overwritten by what the creator says about them.
    fn ensure_member_record(&self, info: &GroupMemberInfo) -> Result<()> {
        if info.identity == self.me() {
            return Ok(());
        }
        // Its post-quantum key is pinned (or checked) by `apply_profile`.
        let profile = info.bundle.as_ref().filter(|b| b.verify_for(&info.identity, None).is_ok()).map(|b| {
            ProfileInfo { bundle: b.clone(), addrs: info.addrs.clone(), name: info.name.clone(), ext: Vec::new() }
        });
        let mut c = match self.contact_by_identity(&info.identity)? {
            Some(c) if c.state != ContactState::GroupPeer => return Ok(()),
            Some(c) => c,
            None => {
                let mut c = Contact::new(random_bytes(), info.identity, ContactState::GroupPeer, now_ms());
                c.their_name = sanitize_line(&info.name, MAX_NAME_CHARS);
                c
            }
        };
        match &profile {
            Some(p) => {
                let seen = c.last_seen_ms;
                apply_profile(&mut c, p);
                // `apply_profile` marks them as just seen; they haven't been.
                c.last_seen_ms = seen;
            }
            None => {
                let addrs = filter_address_records(&info.identity, info.addrs.clone());
                if !addrs.is_empty() {
                    c.addrs = addrs;
                }
            }
        }
        self.store().put_contact(&c)?;
        self.router.replace(&c.identity, &c.addrs);
        Ok(())
    }

    // ---- receiving ---------------------------------------------------------

    async fn inbound_loop(self: Arc<Self>, mut rx: mpsc::Receiver<Inbound>) {
        while let Some(inb) = rx.recv().await {
            let me = self.clone();
            tokio::spawn(async move {
                let reply = me.handle_frame(&inb.frame, inb.from.as_ref(), inb.via);
                let _ = inb.reply.send(reply);
            });
        }
    }

    fn handle_frame(self: &Arc<Self>, bytes: &[u8], from: Option<&Route>, via: &'static str) -> Vec<u8> {
        let out = match Frame::from_bytes(bytes) {
            Err(FrameError::UnknownKind(_)) => Frame::Refused(Refusal::Unsupported),
            Err(FrameError::Version(_)) => Frame::Refused(Refusal::Version(PROTOCOL_VERSION)),
            Err(FrameError::Malformed) => Frame::Refused(Refusal::Invalid),
            Ok(Frame::GetBundle { to }) if to == self.me() => match self.signed_prekey() {
                Ok(prekey) => {
                    Frame::Bundle(BundleReply { bundle: self.identity.bundle().clone(), prekey, ext: Vec::new() })
                }
                Err(e) => {
                    warn!("no prekey: {e:#}");
                    Frame::Refused(Refusal::Busy)
                }
            },
            Ok(Frame::GetBundle { .. }) => Frame::Refused(Refusal::WrongRecipient),
            Ok(Frame::Msg(m)) => self.handle_msg(bytes, m, from, via),
            Ok(_) => Frame::Refused(Refusal::Invalid),
        };
        out.to_bytes()
    }

    fn handle_msg(self: &Arc<Self>, raw: &[u8], m: MsgFrame, from: Option<&Route>, via: &'static str) -> Frame {
        if m.recipient != self.me() {
            return Frame::Refused(Refusal::WrongRecipient);
        }
        if m.sender == self.me() {
            return Frame::Refused(Refusal::Invalid);
        }
        let now = now_ms();
        let _g = self.crypto();
        let (tag, hash, existing) = {
            let store = self.store();
            let tag = store.peer_tag(&m.sender);
            let hash = Store::frame_hash(raw);
            match store.frame_ack(&tag, &hash) {
                // A retry of something we already processed: same receipt again.
                Ok(Some(ack)) => return Frame::Ack(ack),
                Ok(None) => {}
                Err(_) => return Frame::Refused(Refusal::Busy),
            }
            let existing = match store.session(&tag, &m.session) {
                Ok(s) => s,
                Err(_) => return Frame::Refused(Refusal::Busy),
            };
            (tag, hash, existing)
        };
        let mut session = match (existing, &m.init) {
            (Some(s), _) => s,
            (None, Some(init)) => {
                let prekeys = match self.prekeys(now) {
                    Ok(p) => p,
                    Err(_) => return Frame::Refused(Refusal::Busy),
                };
                match Session::respond(&self.identity, &m.sender, init, &prekeys, now) {
                    Ok(s) if s.id == m.session => s,
                    _ => return Frame::Refused(Refusal::UnknownSession),
                }
            }
            (None, None) => return Frame::Refused(Refusal::UnknownSession),
        };
        let Ok((plaintext, ack)) = session.decrypt(&m.msg, now) else { return Frame::Refused(Refusal::Invalid) };
        let plaintext = zeroize::Zeroizing::new(plaintext);
        let Ok(env) = Envelope::from_bytes(&plaintext) else { return Frame::Refused(Refusal::Invalid) };
        // Keep the session and the receipt. A file's part does it in the same
        // transaction as the part (one wait for the disk per part).
        let committed = std::cell::Cell::new(false);
        let commit = |store: &Store| -> Result<()> {
            store.put_session(&tag, &session)?;
            store.put_frame_ack(&tag, &hash, &ack, now)?;
            committed.set(true);
            Ok(())
        };
        match self.handle_envelope(m.sender, session.peer_pq, env, from, via, &commit) {
            Ok(Outcome::Accept) => {
                self.router.heard_from(&m.sender);
                self.note_via(&m.sender, via);
                if !committed.get() && commit(&self.store()).is_err() {
                    return Frame::Refused(Refusal::Busy);
                }
                Frame::Ack(ack)
            }
            Ok(Outcome::Refuse(r)) => Frame::Refused(r),
            Err(e) => {
                warn!("handling message failed: {e:#}");
                Frame::Refused(Refusal::Invalid)
            }
        }
    }

    /// `sender_pq`: the post-quantum key the session that carried `env` was
    /// made with.
    fn handle_envelope(
        self: &Arc<Self>,
        sender: IdentityPub,
        sender_pq: [u8; 32],
        env: Envelope,
        from: Option<&Route>,
        via: &'static str,
        commit: &dyn Fn(&Store) -> Result<()>,
    ) -> Result<Outcome> {
        let mut contact = self.contact_by_identity(&sender)?;
        match contact.as_ref().map(|c| c.pq_fp) {
            // First sight: from now on only this key is taken.
            Some(None) => {
                let id = contact.as_ref().map(|c| c.id).expect("matched");
                contact = self.update_contact(&id, |c| c.pq_fp = Some(sender_pq))?;
            }
            Some(Some(pin)) if pin != sender_pq => {
                let c = contact.expect("matched");
                self.pq_mismatch(&c);
                return self.on_other_pq_key(c, sender_pq, env.body);
            }
            _ => {}
        }
        match env.body {
            Body::Text { text } => self.on_text(contact, env.msg_id, env.ts, sanitize_text(&text), via),
            Body::Unknown { .. } if env.body.is_ignorable_unknown() => {
                Ok(if contact.is_some() { Outcome::Accept } else { Outcome::Refuse(Refusal::NotAContact) })
            }
            Body::Unknown { kind } => {
                debug!(kind, "unsupported message kind");
                self.on_text(contact, env.msg_id, env.ts, UNSUPPORTED_TEXT.into(), via)
            }
            // A profile's bundle has the key of the session it came on.
            Body::ContactRequest(p) | Body::ContactAccept(p) | Body::Profile(p) if p.bundle.pq_fp() != sender_pq => {
                Ok(Outcome::Refuse(Refusal::Invalid))
            }
            Body::ContactRequest(p) => self.on_contact_request(sender, p, contact, from),
            Body::ContactAccept(p) => self.on_profile(sender, p, contact, true),
            Body::Profile(p) => self.on_profile(sender, p, contact, false),
            Body::Sas(msg) => self.on_sas(msg, contact, sender_pq),
            Body::FileOffer(f) if f.group().is_some() => {
                self.on_group_file_offer(sender, contact, env.msg_id, env.ts, f, via)
            }
            Body::FileOffer(f) => self.on_file_offer(contact, env.msg_id, env.ts, f, via),
            Body::FileChunk(c) => self.on_file_chunk(contact, c, commit),
            Body::FileCancel(c) => self.on_file_cancel(contact, c),
            Body::ContactRemoved => self.on_contact_removed(sender, contact),
            Body::Offline => {
                let Some(c) = contact else { return Ok(Outcome::Refuse(Refusal::NotAContact)) };
                self.set_online(&c.id, false);
                Ok(Outcome::Accept)
            }
            Body::GroupInvite(g) => self.on_group_invite(contact, g),
            Body::GroupJoin(r) => self.on_group_join(contact, r),
            Body::GroupRoster(r) => self.on_group_roster(sender, r),
            Body::GroupText(t) => self.on_group_text(sender, contact, env.msg_id, env.ts, t, via),
            Body::GroupLeave(r) => self.on_group_leave(sender, contact, r),
        }
    }

    /// A message from `c` on a session made with a post-quantum key other than
    /// the pinned one (they've been warned about). Only what verification needs
    /// is taken: its own messages, and a contact request from someone who already
    /// is a contact, which is answered (with nothing but our public profile) so
    /// that the two can still get to `/verify`.
    fn on_other_pq_key(self: &Arc<Self>, c: Contact, sender_pq: [u8; 32], body: Body) -> Result<Outcome> {
        match body {
            Body::Sas(msg) => self.on_sas(msg, Some(c), sender_pq),
            Body::ContactRequest(_) if matches!(c.state, ContactState::Active | ContactState::KeyChanged) => {
                self.enqueue(c.id, OutboxKind::ContactAccept)?;
                self.flush(&c.id);
                Ok(Outcome::Accept)
            }
            _ => Ok(Outcome::Refuse(Refusal::NotAContact)),
        }
    }

    /// Messages need an accepted contact. If we were still waiting for them to
    /// accept, a message from them means they did.
    fn active_contact(&self, contact: Option<Contact>) -> Result<Option<Contact>> {
        // Someone we only know from a group can't message us one to one, nor
        // can someone who removed us (until we accept them again).
        let Some(c) = contact.filter(|c| !matches!(c.state, ContactState::GroupPeer | ContactState::RemovedUs)) else {
            return Ok(None);
        };
        if c.state != ContactState::RequestSent {
            return Ok(Some(c));
        }
        let c = self.update_contact(&c.id, |c| c.state = ContactState::Active)?.unwrap_or(c);
        self.emit(Event::ContactsChanged);
        Ok(Some(c))
    }

    fn on_text(
        &self,
        contact: Option<Contact>,
        wire_id: MsgId,
        ts: u64,
        text: String,
        via: &'static str,
    ) -> Result<Outcome> {
        let Some(c) = self.active_contact(contact)? else { return Ok(Outcome::Refuse(Refusal::NotAContact)) };
        let now = stamp();
        let m = StoredMessage {
            id: random_bytes(),
            wire_id,
            contact: c.id,
            outgoing: false,
            sent_ms: ts,
            local_ms: now,
            text,
            status: MsgStatus::Received,
            file: None,
            via: Some(via.to_string()),
            group: None,
        };
        self.receive(&c, &m, now)?;
        Ok(Outcome::Accept)
    }

    fn receive(&self, c: &Contact, m: &StoredMessage, now: u64) -> Result<()> {
        let new = self.store.lock().expect("store lock").receive_message(m, now)?;
        if new {
            self.update_contact(&c.id, |c| c.unread = c.unread.saturating_add(1))?;
            self.emit(Event::Messages(c.id));
            self.emit(Event::ContactsChanged);
            let text = match &m.file {
                Some(f) => tr!("sent a file: {file}", file = f.name),
                None => m.text.clone(),
            };
            self.emit(Event::Incoming { contact: c.id, text });
        }
        self.set_online(&c.id, true);
        Ok(())
    }

    fn on_file_offer(
        &self,
        contact: Option<Contact>,
        wire_id: MsgId,
        ts: u64,
        f: FileOffer,
        via: &'static str,
    ) -> Result<Outcome> {
        let Some(c) = self.active_contact(contact)? else { return Ok(Outcome::Refuse(Refusal::NotAContact)) };
        let now = stamp();
        let name = sanitize_file_name(&f.name);
        let m = StoredMessage {
            id: incoming_file_id(&c.id, &f.file_id),
            wire_id,
            contact: c.id,
            outgoing: false,
            sent_ms: ts,
            local_ms: now,
            text: name.clone(),
            status: MsgStatus::Received,
            file: Some(FileMeta {
                file_id: f.file_id,
                name,
                size: f.size,
                sha256: f.sha256,
                chunks: f.chunks,
                done: 0,
                state: FileState::Receiving,
            }),
            via: Some(via.to_string()),
            group: None,
        };
        self.receive(&c, &m, now)?;
        Ok(Outcome::Accept)
    }

    /// The sender stopped sending a file (it shows as cancelled), or the one
    /// receiving it won't take the rest (we stop sending it to them).
    fn on_file_cancel(&self, contact: Option<Contact>, c: FileCancel) -> Result<Outcome> {
        // From someone we no longer know: there's nothing of theirs to stop.
        let Some(from) = contact else { return Ok(Outcome::Accept) };
        let changed = {
            let store = self.store();
            if c.by_sender {
                let id = incoming_file_id(&from.id, &c.file_id);
                match store.get_message(&id)? {
                    Some(mut m) if m.file.as_ref().is_some_and(|f| f.state == FileState::Receiving) => {
                        if let Some(f) = m.file.as_mut() {
                            f.state = FileState::Failed(notice!("cancelled by the sender"));
                        }
                        store.update_message(&m)?;
                        store.delete_chunks(&id)?;
                        Some(m.contact)
                    }
                    _ => None,
                }
            } else {
                let dropped = drop_outgoing_file(&store, &from.id, &c.file_id)?;
                match store.get_message(&c.file_id)? {
                    Some(mut m) if m.outgoing && dropped > 0 => {
                        let group = m.group.is_some();
                        if let Some(f) = m.file.as_mut() {
                            if group {
                                // Only this member's parts: the others still get it.
                                f.chunks = f.chunks.saturating_sub(dropped);
                                if f.done >= f.chunks {
                                    f.state = FileState::Sent;
                                    m.status = MsgStatus::Delivered;
                                }
                            } else if f.state == FileState::Sending {
                                f.state = FileState::Failed(notice!("cancelled by the receiver"));
                                m.status = MsgStatus::Delivered;
                            }
                        }
                        store.update_message(&m)?;
                        Some(m.contact)
                    }
                    _ => None,
                }
            }
        };
        if let Some(chat) = changed {
            self.emit(Event::Messages(chat));
        }
        Ok(Outcome::Accept)
    }

    /// [`Inner::give_up_files`] for a group chat about to be cleared.
    fn give_up_group_files(&self, chat: &LocalId) -> Result<()> {
        let tell = {
            let store = self.store();
            self.give_up_files(&store, &store.arriving_files(chat, None)?)?
        };
        for c in tell {
            self.flush(&c);
        }
        Ok(())
    }

    /// We deleted incoming files that were still arriving (`/clear`,
    /// disappearing messages, deleting a group): remember them, so parts on
    /// their way are taken and dropped, and tell each sender to stop. Returns
    /// whom to send the news to.
    fn give_up_files(&self, store: &Store, files: &[StoredMessage]) -> Result<Vec<LocalId>> {
        let mut to = Vec::new();
        for m in files {
            let Some(f) = &m.file else { continue };
            store.drop_file(&m.id, now_ms() + DROPPED_FILE_MS)?;
            // Who sent it: the contact, or in a group the member.
            let (sender, group) = match &m.group {
                Some(g) => {
                    let Some(who) = g.sender else { continue };
                    let Some(group) = store.get_group(&m.contact)? else { continue };
                    let Some(c) = store.contacts()?.into_iter().find(|c| c.identity == who) else { continue };
                    (c.id, Some(GroupOut { gid: group.gid, msg: None }))
                }
                None => (m.contact, None),
            };
            store.outbox_put(&cancel_entry(sender, f.file_id, false, group))?;
            to.push(sender);
        }
        Ok(to)
    }

    /// A part of a file. It's stored in one transaction with `commit` (the
    /// session and the receipt), so each part waits for the disk once.
    fn on_file_chunk(
        &self,
        contact: Option<Contact>,
        ch: FileChunk,
        commit: &dyn Fn(&Store) -> Result<()>,
    ) -> Result<Outcome> {
        let Some(c) = contact.filter(|c| c.state != ContactState::KeyChanged) else {
            return Ok(Outcome::Refuse(Refusal::NotAContact));
        };
        let id = incoming_file_id(&c.id, &ch.file_id);
        let store = self.store();
        let progress = store.atomically(|store| {
            let Some(mut m) = store.get_message(&id)? else {
                // Deleted while it was arriving: take the rest and drop it, or
                // everything else they have for us would wait behind it.
                if store.file_dropped(&id, now_ms())? {
                    commit(store)?;
                    return Ok(Ok(None));
                }
                return Ok(Err(Refusal::Invalid));
            };
            // One to one, only from a contact; in a group, from the member who offered it.
            if m.group.is_none() && c.state != ContactState::Active {
                return Ok(Err(Refusal::NotAContact));
            }
            let chat = m.contact;
            let Some(f) = m.file.as_mut() else { return Ok(Err(Refusal::Invalid)) };
            if f.state != FileState::Receiving {
                // Saved, failed or cleared already: nothing more to store.
                commit(store)?;
                return Ok(Ok(None));
            }
            let last = f.chunks - 1;
            let expected =
                if ch.index == last { f.size - last as u64 * FILE_CHUNK_BYTES as u64 } else { FILE_CHUNK_BYTES as u64 };
            if ch.index > last || ch.data.len() as u64 != expected {
                return Ok(Err(Refusal::Invalid));
            }
            let mut progress = None;
            if store.put_chunk(&id, &chat, ch.index, &ch.data)? {
                f.done = store.chunk_count(&id)?;
                if f.done == f.chunks {
                    let mut h = sha2_hasher();
                    store.for_each_chunk(&id, |d| {
                        use sha2::Digest;
                        h.update(d);
                        Ok(())
                    })?;
                    use sha2::Digest;
                    let digest: [u8; 32] = h.finalize().into();
                    if digest == f.sha256 {
                        f.state = FileState::Received;
                    } else {
                        f.state = FileState::Failed(notice!("the file arrived damaged"));
                        store.delete_chunks(&id)?;
                    }
                }
                progress = Some((chat, f.state != FileState::Receiving));
                store.update_message(&m)?;
            }
            commit(store)?;
            Ok(Ok(progress))
        })?;
        drop(store);
        match progress {
            Err(r) => Ok(Outcome::Refuse(r)),
            Ok(Some((chat, finished))) => {
                self.emit_progress(chat, finished);
                Ok(Outcome::Accept)
            }
            Ok(None) => Ok(Outcome::Accept),
        }
    }

    fn on_contact_request(
        &self,
        sender: IdentityPub,
        p: ProfileInfo,
        contact: Option<Contact>,
        from: Option<&Route>,
    ) -> Result<Outcome> {
        if p.bundle.verify_for(&sender, contact.as_ref().and_then(|c| c.pq_fp.as_ref())).is_err() {
            return Ok(Outcome::Refuse(Refusal::Invalid));
        }
        // We both asked: we're contacts.
        if let Some(c) = contact.as_ref().filter(|c| c.state == ContactState::RequestSent) {
            let c = self
                .update_contact(&c.id, |c| {
                    apply_profile(c, &p);
                    c.state = ContactState::Active;
                })?
                .unwrap_or_else(|| c.clone());
            self.router.replace(&c.identity, &c.addrs);
            self.enqueue(c.id, OutboxKind::ContactAccept)?;
            self.emit(Event::Notice(tr!("You and {name} are now contacts.", name = c.display_name())));
            self.emit(Event::ContactsChanged);
            self.flush(&c.id);
            return Ok(Outcome::Accept);
        }
        // Everyone else waits in /requests, whoever they are: someone from a
        // group, someone we removed, or a contact asking again, who doesn't have
        // us any more (they removed us, or lost their contacts).
        let again = contact.as_ref().filter(|c| c.state != ContactState::GroupPeer);

        let store = self.store();
        let requests = store.requests()?;
        let existing = requests.iter().find(|r| r.identity == sender).map(|r| r.id);
        if existing.is_none() && requests.len() >= MAX_PENDING_REQUESTS {
            return Ok(Outcome::Refuse(Refusal::Busy));
        }
        let mut profile = p.clone();
        profile.name = sanitize_line(&p.name, MAX_NAME_CHARS);
        profile.addrs = filter_address_records(&sender, p.addrs);
        let contacts: Vec<Contact> = store
            .contacts()?
            .into_iter()
            .filter(|c| c.state != ContactState::GroupPeer && c.identity != sender)
            .collect();
        let flag = from
            .and_then(|r| contacts.iter().find(|c| c.addrs.iter().any(|a| r.matches(a))))
            .map(|c| RequestFlag::SameAddressAs(c.id))
            .or_else(|| {
                (!profile.name.is_empty())
                    .then(|| {
                        contacts.iter().find(|c| {
                            c.display_name().eq_ignore_ascii_case(&profile.name)
                                || c.their_name.eq_ignore_ascii_case(&profile.name)
                        })
                    })
                    .flatten()
                    .map(|c| RequestFlag::SameNameAs(c.id))
            });
        let name = if profile.name.is_empty() { format!("smail-{}", sender.short()) } else { profile.name.clone() };
        let req = PendingRequest {
            id: existing.unwrap_or_else(random_bytes),
            identity: sender,
            profile,
            received_ms: now_ms(),
            flag,
        };
        store.put_request(&req)?;
        drop(store);
        // A contact asking again doesn't have us: nothing more goes to them
        // until we accept.
        if let Some(c) = again.filter(|c| c.state == ContactState::Active) {
            self.mark_removed_us(c)?;
        }
        self.emit(Event::RequestsChanged);
        if existing.is_none() {
            self.emit(Event::Notice(match again {
                Some(c) => {
                    tr!("{name} asked to be your contact again. Type /requests to review.", name = c.display_name())
                }
                None => tr!("New contact request from {name}. Type /requests to review.", name),
            }));
        }
        Ok(Outcome::Accept)
    }

    /// They removed us as a contact, or withdrew the request they sent us.
    fn on_contact_removed(&self, sender: IdentityPub, contact: Option<Contact>) -> Result<Outcome> {
        let withdrawn: Vec<LocalId> =
            self.store().requests()?.into_iter().filter(|r| r.identity == sender).map(|r| r.id).collect();
        for r in &withdrawn {
            self.store().remove_request(r)?;
        }
        if !withdrawn.is_empty() {
            self.emit(Event::RequestsChanged);
        }
        let Some(c) = contact else {
            return Ok(if withdrawn.is_empty() { Outcome::Refuse(Refusal::NotAContact) } else { Outcome::Accept });
        };
        match c.state {
            ContactState::Active | ContactState::KeyChanged | ContactState::RequestSent => {
                self.mark_removed_us(&c)?;
                self.emit(Event::Notice(tr!("{name} removed you as a contact.", name = c.display_name())));
            }
            // We removed them as well (or know them only from a group): they
            // needn't hear it from us any more.
            ContactState::GroupPeer => {
                let store = self.store();
                for e in store.outbox_for(&c.id)? {
                    if e.kind == OutboxKind::ContactRemoved {
                        store.outbox_remove(&e.wire_id)?;
                    }
                }
                drop(store);
                self.prune_soon();
            }
            ContactState::RemovedUs => {}
        }
        Ok(Outcome::Accept)
    }

    /// They don't have us as a contact any more: keep the chat, stop sending.
    /// Nothing one to one can reach them now, so what was waiting for them is
    /// marked not sent, and files that were arriving from them won't finish.
    /// Group messages go on as before.
    fn mark_removed_us(&self, c: &Contact) -> Result<()> {
        self.store().atomically(|store| {
            for e in store.outbox_for(&c.id)? {
                if e.group.is_some() {
                    continue;
                }
                store.outbox_remove(&e.wire_id)?;
                let msg = match e.kind {
                    OutboxKind::Text => Some(e.wire_id),
                    OutboxKind::FileOffer => e.offer.as_ref().map(|o| o.file_id),
                    OutboxKind::FileChunk => e.chunk.as_ref().map(|ch| ch.file_id),
                    _ => None,
                };
                let Some(mut m) = msg.map(|id| store.get_message(&id)).transpose()?.flatten() else { continue };
                if m.status != MsgStatus::Queued {
                    continue;
                }
                m.status = MsgStatus::NotSent;
                if let Some(f) = m.file.as_mut() {
                    f.state = FileState::Failed(if f.done == 0 {
                        notice!("not sent: they removed you as a contact")
                    } else {
                        notice!("stopped partway: they removed you as a contact")
                    });
                }
                store.update_message(&m)?;
            }
            for mut m in store.arriving_files(&c.id, None)? {
                store.delete_chunks(&m.id)?;
                if let Some(f) = m.file.as_mut() {
                    f.state = FileState::Failed(notice!("incomplete: they removed you as a contact"));
                }
                store.update_message(&m)?;
            }
            Ok(())
        })?;
        self.update_contact(&c.id, |c| c.state = ContactState::RemovedUs)?;
        {
            let mut st = self.st();
            st.sas.remove(&c.id);
            // We stop checking on them, so what we knew would only go stale.
            st.presence.remove(&c.id);
        }
        self.emit(Event::Presence(c.id));
        self.emit(Event::ContactsChanged);
        self.emit(Event::Messages(c.id));
        Ok(())
    }

    fn on_profile(
        &self,
        sender: IdentityPub,
        p: ProfileInfo,
        contact: Option<Contact>,
        is_accept: bool,
    ) -> Result<Outcome> {
        let Some(c) = contact else { return Ok(Outcome::Refuse(Refusal::NotAContact)) };
        if p.bundle.verify_for(&sender, c.pq_fp.as_ref()).is_err() {
            return Ok(Outcome::Refuse(Refusal::Invalid));
        }
        let was = c.state;
        let c = self
            .update_contact(&c.id, |c| {
                apply_profile(c, &p);
                if c.state == ContactState::RequestSent {
                    c.state = ContactState::Active;
                }
            })?
            .unwrap_or(c);
        self.router.replace(&c.identity, &c.addrs);
        if was == ContactState::RequestSent {
            self.emit(Event::Notice(tr!("{name} accepted your contact request.", name = c.display_name())));
        }
        if is_accept || was == ContactState::RequestSent {
            self.emit(Event::ContactsChanged);
        }
        self.set_online(&c.id, true);
        self.flush(&c.id);
        Ok(Outcome::Accept)
    }

    // ---- group messages --------------------------------------------------------

    /// A contact invites us to a group. Kept until we answer (in /requests).
    fn on_group_invite(&self, contact: Option<Contact>, inv: GroupInvite) -> Result<Outcome> {
        let Some(c) = contact.filter(|c| c.state == ContactState::Active) else {
            return Ok(Outcome::Refuse(Refusal::NotAContact));
        };
        let name = sanitize_line(&inv.name, MAX_NAME_CHARS);
        let names: Vec<String> = inv
            .member_names
            .iter()
            .take(MAX_GROUP_MEMBERS)
            .map(|n| sanitize_line(n, MAX_NAME_CHARS))
            .filter(|n| !n.is_empty())
            .collect();
        let existing = self.store().group_by_gid(&inv.gid)?;
        let g = match existing {
            // Already in it, or already asked: nothing new.
            Some(g) if matches!(g.state, GroupState::Joining | GroupState::Joined) => return Ok(Outcome::Accept),
            Some(mut g) => {
                // Asked again (after we left, were removed, or ignored it).
                g.name = name;
                g.admin = c.identity;
                g.invite_names = names;
                g.state = GroupState::Invited { by: c.id };
                g
            }
            None => {
                let pending =
                    self.store().groups()?.iter().filter(|g| matches!(g.state, GroupState::Invited { .. })).count();
                if pending >= MAX_PENDING_INVITES {
                    return Ok(Outcome::Refuse(Refusal::Busy));
                }
                Group {
                    id: random_bytes(),
                    gid: inv.gid,
                    name,
                    admin: c.identity,
                    version: 0,
                    members: Vec::new(),
                    invited: Vec::new(),
                    invite_names: names,
                    left: Vec::new(),
                    past: Vec::new(),
                    state: GroupState::Invited { by: c.id },
                    autodelete_secs: None,
                    added_ms: now_ms(),
                    unread: 0,
                    muted_until_ms: None,
                }
            }
        };
        self.store().put_group(&g)?;
        self.emit(Event::RequestsChanged);
        self.emit(Event::GroupsChanged);
        self.emit(Event::Notice(tr!(
            "{name} invited you to the group {group}. Type /requests to answer.",
            name = c.display_name(),
            group = g.display_name()
        )));
        Ok(Outcome::Accept)
    }

    /// Someone we invited says yes (we're the group's creator).
    fn on_group_join(&self, contact: Option<Contact>, r: GroupRef) -> Result<Outcome> {
        let Some(c) = contact else { return Ok(Outcome::Refuse(Refusal::NotAContact)) };
        let Some(g) = self.store().group_by_gid(&r.gid)? else { return Ok(Outcome::Accept) };
        if g.state != GroupState::Joined || g.admin != self.me() {
            return Ok(Outcome::Accept);
        }
        if g.is_member(&c.identity) {
            // They may have lost the list: send it again.
            self.enqueue_group(c.id, OutboxKind::GroupRoster, g.gid)?;
            return Ok(Outcome::Accept);
        }
        if !g.invited.contains(&c.identity) || g.members.len() >= MAX_GROUP_MEMBERS {
            return Ok(Outcome::Accept);
        }
        let name = c.their_name.clone();
        let g = self
            .update_group(&g.id, |g| {
                g.invited.retain(|i| i != &c.identity);
                g.left.retain(|i| i != &c.identity);
                g.members.push(GroupMember { identity: c.identity, name });
                g.version += 1;
            })?
            .ok_or_else(|| anyhow!("group vanished"))?;
        self.add_notice(&g, notice!("{who} joined.", who = c.display_name()))?;
        self.send_roster(&g, &[])?;
        self.emit(Event::GroupsChanged);
        Ok(Outcome::Accept)
    }

    /// The member list, from the group's creator.
    fn on_group_roster(&self, sender: IdentityPub, r: GroupRoster) -> Result<Outcome> {
        let Some(g) = self.store().group_by_gid(&r.gid)? else { return Ok(Outcome::Accept) };
        if !matches!(g.state, GroupState::Joining | GroupState::Joined) || sender != g.admin {
            return Ok(Outcome::Accept);
        }
        if g.state == GroupState::Joined && r.version <= g.version {
            // An old list, or one we have already.
            return Ok(Outcome::Accept);
        }
        let mut seen = HashSet::new();
        let members: Vec<&GroupMemberInfo> = r.members.iter().filter(|m| seen.insert(m.identity)).collect();
        if !members.iter().any(|m| m.identity == r.admin) {
            return Ok(Outcome::Refuse(Refusal::Invalid));
        }
        let me = self.me();
        let left: Vec<IdentityPub> = r
            .ext
            .iter()
            .filter(|e| e.id == ROSTER_EXT_LEFT)
            .flat_map(|e| e.data.as_chunks::<32>().0.iter().copied())
            .filter_map(|b| IdentityPub::from_bytes(b).ok())
            .collect();
        let admin_name = self.shown_member(
            &sender,
            &g.members.iter().find(|m| m.identity == sender).map(|m| m.name.clone()).unwrap_or_default(),
        );
        if !members.iter().any(|m| m.identity == me) {
            // Taken out (or never added).
            let was_joined = g.state == GroupState::Joined;
            let g = self
                .update_group(&g.id, |g| {
                    g.state = GroupState::Removed;
                    g.version = r.version;
                })?
                .ok_or_else(|| anyhow!("group vanished"))?;
            self.cancel_group_content(&g.gid, None)?;
            if was_joined {
                self.add_notice(&g, notice!("{admin_name} removed you from the group.", admin_name))?;
            }
            self.prune_soon();
            self.emit(Event::GroupsChanged);
            return Ok(Outcome::Accept);
        }
        let new_members: Vec<GroupMember> = members
            .iter()
            .map(|m| GroupMember { identity: m.identity, name: sanitize_line(&m.name, MAX_NAME_CHARS) })
            .collect();
        // What changed, as lines in the chat.
        let mut notes = Vec::new();
        if g.state == GroupState::Joining {
            notes.push(notice!("You joined. People in this group: {count}.", count = new_members.len()));
        } else {
            for m in &new_members {
                if !g.is_member(&m.identity) {
                    notes.push(notice!(
                        "{admin_name} added {who}.",
                        who = self.shown_member(&m.identity, &m.name),
                        admin_name
                    ));
                }
            }
            for m in &g.members {
                if !new_members.iter().any(|n| n.identity == m.identity) {
                    let who = self.shown_member(&m.identity, &m.name);
                    notes.push(if m.identity == sender || left.contains(&m.identity) {
                        notice!("{who} left.", who)
                    } else {
                        notice!("{admin_name} removed {who}.", admin_name, who)
                    });
                }
            }
            let name = sanitize_line(&r.name, MAX_NAME_CHARS);
            if !name.is_empty() && name != g.name {
                notes.push(notice!("{admin_name} renamed the group to {name}.", admin_name, name));
            }
        }
        if r.admin != g.admin {
            let new = new_members.iter().find(|m| m.identity == r.admin).map(|m| m.name.clone()).unwrap_or_default();
            notes.push(if r.admin == me {
                notice!("You manage this group now: you can add and remove people.")
            } else {
                notice!("{who} manages the group now.", who = self.shown_member(&r.admin, &new))
            });
        }
        let gone: Vec<IdentityPub> = g
            .members
            .iter()
            .filter(|m| !new_members.iter().any(|n| n.identity == m.identity))
            .map(|m| m.identity)
            .collect();
        let name = sanitize_line(&r.name, MAX_NAME_CHARS);
        let g = self
            .update_group(&g.id, |g| {
                for m in g.members.clone() {
                    if !new_members.iter().any(|n| n.identity == m.identity) {
                        remember_past(g, m);
                    }
                }
                if !name.is_empty() {
                    g.name = name;
                }
                g.admin = r.admin;
                g.version = r.version;
                g.members = new_members;
                g.invite_names.clear();
                if g.admin != me {
                    g.invited.clear();
                }
                g.state = GroupState::Joined;
            })?
            .ok_or_else(|| anyhow!("group vanished"))?;
        for m in &members {
            self.ensure_member_record(m)?;
        }
        for id in gone {
            if let Some(c) = self.contact_by_identity(&id)? {
                self.cancel_group_content(&g.gid, Some(&c.id))?;
            }
        }
        for n in notes {
            self.add_notice(&g, n)?;
        }
        self.prune_soon();
        self.emit(Event::GroupsChanged);
        // New members get our addresses (in a ping) right away.
        for c in self.member_records(&g)? {
            if let Some(p) = self.st().presence.get_mut(&c.id)
                && !p.known
            {
                p.next_ping = Instant::now();
            }
            self.flush(&c.id);
        }
        Ok(Outcome::Accept)
    }

    /// Which group a message from `sender` is for, if we take it now.
    /// `Err(outcome)`: answer with that instead.
    fn group_for(&self, gid: &GroupId, sender: &IdentityPub) -> Result<std::result::Result<Group, Outcome>> {
        let Some(g) = self.store().group_by_gid(gid)? else {
            // Unknown here. Refused, so it's retried in case our invite is late.
            return Ok(Err(Outcome::Refuse(Refusal::NotAContact)));
        };
        Ok(match g.state {
            // Their list may be newer than ours: they'll try again.
            GroupState::Joining => Err(Outcome::Refuse(Refusal::Busy)),
            GroupState::Joined if g.is_member(sender) => Ok(g),
            GroupState::Joined => Err(Outcome::Refuse(Refusal::NotAContact)),
            // We're not in it (any more): take it and drop it, so it isn't retried for ever.
            GroupState::Invited { .. } | GroupState::Left | GroupState::Removed | GroupState::Gone => {
                Err(Outcome::Accept)
            }
        })
    }

    fn on_group_text(
        &self,
        sender: IdentityPub,
        contact: Option<Contact>,
        wire_id: MsgId,
        ts: u64,
        t: GroupText,
        via: &'static str,
    ) -> Result<Outcome> {
        let g = match self.group_for(&t.gid, &sender)? {
            Ok(g) => g,
            Err(o) => return Ok(o),
        };
        let c = match contact {
            Some(c) => c,
            None => self.adopt_member(&g, &sender)?,
        };
        let now = stamp();
        let m = StoredMessage {
            id: random_bytes(),
            wire_id,
            contact: g.id,
            outgoing: false,
            sent_ms: ts,
            local_ms: now,
            text: sanitize_text(&t.text),
            status: MsgStatus::Received,
            file: None,
            via: Some(via.to_string()),
            group: Some(GroupMeta { sender: Some(sender), ..Default::default() }),
        };
        self.receive_in_group(&g, &c, &m, now)?;
        Ok(Outcome::Accept)
    }

    /// Store a message in a group chat exactly once, and tell the UI.
    fn receive_in_group(&self, g: &Group, from: &Contact, m: &StoredMessage, now: u64) -> Result<()> {
        let new = self.store.lock().expect("store lock").receive_message(m, now)?;
        if new {
            self.update_group(&g.id, |g| g.unread = g.unread.saturating_add(1))?;
            self.emit(Event::Messages(g.id));
            self.emit(Event::GroupsChanged);
            let who = self.shown_member(&from.identity, &from.their_name);
            let text = match &m.file {
                Some(f) => tr!("{who} sent a file: {file}", file = f.name, who),
                None => format!("{who}: {}", m.text),
            };
            self.emit(Event::Incoming { contact: g.id, text });
        }
        self.set_online(&from.id, true);
        Ok(())
    }

    fn on_group_file_offer(
        &self,
        sender: IdentityPub,
        contact: Option<Contact>,
        wire_id: MsgId,
        ts: u64,
        f: FileOffer,
        via: &'static str,
    ) -> Result<Outcome> {
        let Some(gid) = f.group() else { return Ok(Outcome::Refuse(Refusal::Invalid)) };
        let g = match self.group_for(&gid, &sender)? {
            Ok(g) => g,
            Err(o) => return Ok(o),
        };
        let c = match contact {
            Some(c) => c,
            None => self.adopt_member(&g, &sender)?,
        };
        let now = stamp();
        let name = sanitize_file_name(&f.name);
        let m = StoredMessage {
            id: incoming_file_id(&c.id, &f.file_id),
            wire_id,
            contact: g.id,
            outgoing: false,
            sent_ms: ts,
            local_ms: now,
            text: name.clone(),
            status: MsgStatus::Received,
            file: Some(FileMeta {
                file_id: f.file_id,
                name,
                size: f.size,
                sha256: f.sha256,
                chunks: f.chunks,
                done: 0,
                state: FileState::Receiving,
            }),
            via: Some(via.to_string()),
            group: Some(GroupMeta { sender: Some(sender), ..Default::default() }),
        };
        self.receive_in_group(&g, &c, &m, now)?;
        Ok(Outcome::Accept)
    }

    /// A member leaves. The creator sends everyone the new list; the others
    /// stop sending to them at once.
    fn on_group_leave(&self, sender: IdentityPub, contact: Option<Contact>, r: GroupRef) -> Result<Outcome> {
        let Some(g) = self.store().group_by_gid(&r.gid)? else { return Ok(Outcome::Accept) };
        if g.state != GroupState::Joined || !g.is_member(&sender) || sender == self.me() {
            return Ok(Outcome::Accept);
        }
        let own = g.members.iter().find(|m| m.identity == sender).map(|m| m.name.clone()).unwrap_or_default();
        let who = self.shown_member(&sender, &own);
        let admin = g.admin == self.me();
        let g = self
            .update_group(&g.id, |g| {
                if let Some(m) = g.members.iter().find(|m| m.identity == sender).cloned() {
                    remember_past(g, m);
                }
                g.members.retain(|m| m.identity != sender);
                if admin {
                    remember_left(g, sender);
                }
                if admin {
                    g.version += 1;
                }
            })?
            .ok_or_else(|| anyhow!("group vanished"))?;
        if let Some(c) = &contact {
            self.cancel_group_content(&g.gid, Some(&c.id))?;
        }
        self.add_notice(&g, notice!("{who} left.", who))?;
        if admin {
            self.send_roster(&g, &[])?;
        }
        self.prune_soon();
        self.emit(Event::GroupsChanged);
        Ok(Outcome::Accept)
    }

    /// `sender_pq`: the post-quantum key the message's session was made with,
    /// which the words cover.
    fn on_sas(self: &Arc<Self>, msg: SasMsg, contact: Option<Contact>, sender_pq: [u8; 32]) -> Result<Outcome> {
        let Some(c) = contact.filter(|c| {
            !matches!(c.state, ContactState::RequestSent | ContactState::GroupPeer | ContactState::RemovedUs)
        }) else {
            return Ok(Outcome::Refuse(Refusal::NotAContact));
        };
        let mut verified = None;
        let mut failure = None;
        let out = {
            let mut st = self.st();
            match msg {
                SasMsg::Start { txn } => {
                    let we_win = st.sas.get(&c.id).is_some_and(|(s, _)| {
                        s.role == Role::Initiator && s.phase == Phase::WaitingAccept && self.me() < c.identity
                    });
                    if we_win {
                        Some(SasMsg::Cancel { txn, reason: CancelReason::Unexpected })
                    } else {
                        let (s, accept) = SasSession::respond(self.me(), self.identity.pq_fp(), c.identity, txn);
                        st.sas.insert(c.id, (s, Instant::now()));
                        Some(accept)
                    }
                }
                other => match st.sas.get_mut(&c.id) {
                    Some((s, _)) if s.txn == other.txn() => {
                        let before = s.phase;
                        let out = s.handle(other, sender_pq);
                        if s.is_done() && before != Phase::Done {
                            verified = Some(s.peer_pq());
                        }
                        if let Phase::Cancelled(r) = s.phase
                            && !matches!(before, Phase::Cancelled(_))
                        {
                            failure = Some(r);
                        }
                        out
                    }
                    _ => None,
                },
            }
        };
        self.emit(Event::Sas(c.id));
        if let Some(pq) = verified {
            self.mark_verified(&c.id, pq)?;
        }
        if let Some(r) = failure {
            self.report_sas_failure(&c, r);
        }
        if let Some(m) = out {
            self.spawn_send(c, Body::Sas(m));
        }
        Ok(Outcome::Accept)
    }

    /// A verification message could not be delivered.
    fn sas_failed(&self, c: &Contact, reason: CancelReason) {
        let failed = {
            let mut st = self.st();
            match st.sas.get_mut(&c.id) {
                Some((s, _)) if !matches!(s.phase, Phase::Done | Phase::Cancelled(_)) => {
                    s.cancel(reason);
                    true
                }
                _ => false,
            }
        };
        if failed {
            self.emit(Event::Sas(c.id));
            self.emit(Event::Notice(tr!(
                "Could not reach {name} to verify. Both apps must be open.",
                name = c.display_name()
            )));
        }
    }

    fn report_sas_failure(&self, c: &Contact, r: CancelReason) {
        let msg = tr!("Verification with {name} failed: {reason}.", name = c.display_name(), reason = r.describe());
        if r.is_security_failure() {
            self.emit(Event::Warning(tr!("{msg} Someone may be intercepting your connection. Do not trust this contact until you verify in person.", msg)));
        } else {
            self.emit(Event::Notice(msg));
        }
    }

    /// The words matched. `pq` is the post-quantum key they covered: the one to
    /// trust for this contact from now on.
    fn mark_verified(&self, cid: &LocalId, pq: Option<[u8; 32]>) -> Result<()> {
        let mut repinned = false;
        let c = self.update_contact(cid, |c| {
            c.verified = true;
            c.verified_ms = Some(now_ms());
            if c.state == ContactState::KeyChanged {
                c.state = ContactState::Active;
            }
            if let Some(pq) = pq
                && c.pq_fp != Some(pq)
            {
                c.pq_fp = Some(pq);
                repinned = true;
            }
        })?;
        if repinned {
            self.st().pq_warned.remove(cid);
            // Frames kept for retries were encrypted for the old key.
            let store = self.store();
            for mut e in store.outbox_for(cid)? {
                if e.cached.take().is_some() {
                    store.outbox_update(&e)?;
                }
            }
        }
        if let Some(c) = c {
            self.emit(Event::ContactsChanged);
            self.emit(Event::Notice(tr!("{name} is verified.", name = c.display_name())));
        }
        self.flush(cid);
        Ok(())
    }
}

fn sha2_hasher() -> sha2::Sha256 {
    use sha2::Digest;
    sha2::Sha256::new()
}

impl Engine {
    /// Start the engine's background tasks. `inbound` must be the receiving end
    /// of the channel the router's transports deliver into.
    pub fn start(
        identity: Arc<Identity>,
        store: Store,
        router: Arc<Router>,
        inbound: mpsc::Receiver<Inbound>,
        cfg: EngineConfig,
    ) -> Self {
        let inner = Self::new_inner(identity, store, router, cfg);
        let tasks = vec![
            tokio::spawn(inner.clone().inbound_loop(inbound)),
            tokio::spawn(inner.clone().delivery_loop()),
            tokio::spawn(inner.clone().presence_loop()),
            tokio::spawn(inner.clone().publish_loop()),
            tokio::spawn(inner.clone().sweep_loop()),
        ];
        *inner.tasks.lock().expect("tasks lock") = tasks;
        Self { inner }
    }

    /// Everything [`Engine::start`] sets up, without the background tasks.
    fn new_inner(identity: Arc<Identity>, store: Store, router: Arc<Router>, cfg: EngineConfig) -> Arc<Inner> {
        if let Ok(contacts) = store.contacts() {
            for c in &contacts {
                router.replace(&c.identity, &c.addrs);
            }
        }
        let (events, _) = broadcast::channel(512);
        let inner = Arc::new(Inner {
            identity,
            router,
            store: Mutex::new(store),
            crypto: Mutex::new(()),
            events,
            cfg,
            wake: Notify::new(),
            state: Mutex::new(State::default()),
            tasks: Mutex::new(Vec::new()),
            published: AtomicBool::new(false),
            prune_due: AtomicBool::new(true),
        });
        if let Err(e) = inner.prekeys(now_ms()) {
            warn!("could not create prekeys: {e:#}");
        }
        inner
    }

    /// An engine with no network and no background tasks: frames and messages
    /// are handed to it directly ([`crate::fuzz`]). Must be used inside a
    /// tokio runtime (some messages start a send, which then never runs).
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn for_fuzzing(identity: Arc<Identity>, store: Store) -> Self {
        let router = Arc::new(Router::new(identity.clone(), Vec::new(), None));
        Self { inner: Self::new_inner(identity, store, router, EngineConfig::default()) }
    }

    /// The answer to `frame` arriving from the network (from anyone).
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn fuzz_frame(&self, frame: &[u8]) -> Vec<u8> {
        self.inner.handle_frame(frame, None, "direct")
    }

    /// Handle `envelope` as if `sender` had sent it in a working session made
    /// with the post-quantum key `sender_pq` (so past the encryption).
    /// `Ok(true)`: accepted; `Ok(false)`: refused.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn fuzz_envelope(&self, sender: IdentityPub, sender_pq: [u8; 32], envelope: &[u8]) -> Result<bool> {
        let env = Envelope::from_bytes(envelope)?;
        let _g = self.inner.crypto();
        let commit = |_: &Store| -> Result<()> { Ok(()) };
        Ok(matches!(self.inner.handle_envelope(sender, sender_pq, env, None, "direct", &commit)?, Outcome::Accept))
    }

    /// The database, to check what a fuzzed message changed.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn fuzz_store(&self) -> MutexGuard<'_, Store> {
        self.inner.store()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    pub fn my_identity(&self) -> IdentityPub {
        self.inner.me()
    }

    pub fn my_code(&self) -> String {
        code::encode(&self.inner.me(), &self.inner.identity.pq_fp())
    }

    pub fn display_name(&self) -> String {
        self.inner.display_name()
    }

    pub fn set_display_name(&self, name: &str) -> Result<()> {
        let name = sanitize_line(name, MAX_NAME_CHARS);
        self.inner.store().meta_set("display_name", &name)?;
        // Re-announce soon so contacts see the new name.
        for p in self.inner.st().presence.values_mut() {
            p.next_ping = Instant::now();
        }
        Ok(())
    }

    /// Your contacts (people you only know from a group aren't among them).
    pub fn contacts(&self) -> Result<Vec<Contact>> {
        Ok(self.inner.store().contacts()?.into_iter().filter(|c| c.state != ContactState::GroupPeer).collect())
    }

    pub fn contact(&self, id: &LocalId) -> Result<Option<Contact>> {
        self.inner.store().get_contact(id)
    }

    pub fn requests(&self) -> Result<Vec<PendingRequest>> {
        self.inner.store().requests()
    }

    pub fn messages(&self, contact: &LocalId, limit: usize) -> Result<Vec<StoredMessage>> {
        self.inner.store().recent_messages(contact, limit)
    }

    pub fn is_online(&self, contact: &LocalId) -> bool {
        self.inner.st().presence.get(contact).is_some_and(|p| p.online)
    }

    /// The current session with a contact, if any.
    pub fn session_info(&self, contact: &LocalId) -> Option<SessionInfo> {
        let c = self.contact(contact).ok().flatten()?;
        let store = self.inner.store();
        let s = Inner::send_session(&store, &store.peer_tag(&c.identity), c.pq_fp.as_ref()).ok().flatten()?;
        Some(SessionInfo { post_quantum_rekeys: s.pq_rekeys, confirmed: s.last_recv_ms > 0 })
    }

    /// Why a contact can't be reached with the current network settings, if so.
    pub fn reachability_hint(&self, c: &Contact) -> Option<String> {
        if self.is_online(&c.id) {
            // We're talking right now, whatever their last known addresses say.
            return None;
        }
        let ours = self.inner.router.kinds();
        // What they use now; addresses from earlier runs may be long gone.
        let addrs = latest_records(&c.addrs);
        if addrs.is_empty() || addrs.iter().any(|a| ours.contains(&a.kind.as_str())) {
            return None;
        }
        if addrs.iter().all(|a| a.kind == TOR_KIND) {
            Some(tr!(
                "{name} uses private mode (Tor only). Turn Tor on to reach them: /tor on",
                name = c.display_name()
            ))
        } else {
            // smail still tries their onion address, in case they turned Tor on since.
            Some(format!(
                "{} last used direct connections only. Unless they've turned Tor on since, you can't reach \
                 each other while you're on /tor only (/tor on fixes that).",
                c.display_name()
            ))
        }
    }

    /// The kind of connection (`"tor"`, `"iroh"`, …) that last carried
    /// something to or from this contact while smail has been running.
    pub fn connection(&self, contact: &LocalId) -> Option<&'static str> {
        let c = self.contact(contact).ok().flatten()?;
        self.inner.st().via.get(&c.identity).copied()
    }

    /// For a contact who hasn't accepted yet: where adding them stands, and if
    /// the request hasn't got through, why and when the next try is.
    pub fn request_status(&self, c: &Contact) -> String {
        self.request_progress(c).0
    }

    /// [`Engine::request_status`], and whether things are moving: the request
    /// is on its way, waiting for Tor, or waiting for them to accept (rather
    /// than the last try having failed).
    pub fn request_progress(&self, c: &Contact) -> (String, bool) {
        let name = c.display_name();
        let delivered =
            !self.inner.store().outbox_for(&c.id).is_ok_and(|q| q.iter().any(|e| e.kind == OutboxKind::ContactRequest));
        if delivered {
            // Someone known from before (a group, an earlier chat) has a name already.
            let text = if c.their_name.is_empty() {
                tr!("Request delivered. Waiting for {name} to accept; their name shows once they do.", name)
            } else {
                tr!("Request delivered. Waiting for {name} to accept.", name)
            };
            return (text, true);
        }
        let (why, next) = {
            let st = self.inner.st();
            (st.last_failure.get(&c.id).copied(), st.backoff.get(&c.id).map(|b| b.next))
        };
        let retry = match next.map(|n| n.saturating_duration_since(Instant::now()).as_secs()) {
            Some(s) if s >= 60 => tr!(" Next try in {m}m {s}s.", m = s / 60, s = format!("{:02}", s % 60)),
            Some(s) if s > 0 => tr!(" Next try in {s}s.", s),
            _ => tr!(" Trying now…").to_string(),
        };
        let tor_only = self.inner.router.only_expensive();
        let reason = match why {
            None => return (tr!("Sending your request to {name}…", name), true),
            Some(Unreachable::TorStarting) => {
                let status = self.network_status();
                return (tr!("Your request to {name} is queued until Tor is ready ({status}).", name, status), true);
            }
            Some(Unreachable::NotOnTor) if tor_only => tr!(
                "Couldn't find {name} on Tor yet. They need smail open with Tor on (/tor on or /tor only); \
                 if they use normal mode, you can't reach each other while you're on /tor only.",
                name
            ),
            Some(Unreachable::NotOnTor) => tr!("Couldn't reach {name} (they seem to be offline).", name),
            Some(Unreachable::NoAddress) => tr!(
                "Couldn't find {name} online. They may be offline, or use Tor-only mode (then you need /tor on).",
                name
            ),
            Some(Unreachable::Offline) => tr!("{name} seems to be offline.", name),
        };
        (tr!("Request not delivered yet. {reason}{retry}", reason, retry), false)
    }

    /// One line for the status bar.
    pub fn network_status(&self) -> String {
        let mut s = self.inner.router.status();
        if !self.inner.published.load(Ordering::Relaxed) {
            if !s.is_empty() {
                s.push_str(", ");
            }
            s.push_str(tr!("announcing address…"));
        }
        s
    }

    /// The parts of the network, for the status bar's dots. Direct connections
    /// count as working until our address has gone out.
    pub fn network_parts(&self) -> Vec<crate::transport::NetPart> {
        use crate::transport::{NetKind, NetState};
        let mut parts = self.inner.router.parts();
        if !self.inner.published.load(Ordering::Relaxed) {
            for p in &mut parts {
                if p.kind == NetKind::Direct && p.state == NetState::Ready {
                    p.state = NetState::Working(None);
                }
            }
        }
        parts
    }

    /// The network is getting ready (Tor starting, our address going out).
    pub fn network_busy(&self) -> bool {
        !self.inner.published.load(Ordering::Relaxed) || self.inner.router.bootstrapping()
    }

    /// Tor can't get ready by itself (blocked).
    pub fn tor_stuck(&self) -> bool {
        self.inner.router.stuck()
    }

    /// Add someone by their contact code. Sends them a contact request (queued
    /// if they are offline).
    pub fn add_contact(&self, code_str: &str) -> Result<LocalId> {
        let code = code::decode(code_str)?;
        self.add_code(code.identity, Some(code.pq_fp))
    }

    /// Ask someone from a group to be a contact (their keys are known from
    /// the group's member list).
    pub fn add_group_member(&self, id: IdentityPub) -> Result<LocalId> {
        self.add_code(id, None)
    }

    /// Ask someone who removed us to be our contact again (they have to accept).
    pub fn ask_again(&self, cid: &LocalId) -> Result<()> {
        let c = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?;
        if c.state != ContactState::RemovedUs {
            bail!("{}", tr!("{name} is already a contact.", name = c.display_name()));
        }
        self.add_code(c.identity, c.pq_fp).map(|_| ())
    }

    /// Add `id`, whose post-quantum key is `pq_fp` if known (from their code;
    /// a group member's is pinned from the member list, or on first contact).
    fn add_code(&self, id: IdentityPub, pq_fp: Option<[u8; 32]>) -> Result<LocalId> {
        if id == self.inner.me() {
            bail!(tr!("that is your own contact code"));
        }
        let differs = |known: [u8; 32]| pq_fp.is_some_and(|pq| pq != known);
        if let Some(req) = self.requests()?.into_iter().find(|r| r.identity == id) {
            if differs(req.profile.bundle.pq_fp()) {
                bail!(tr!(
                    "the contact request from this person has a different quantum-safe key than their code: someone may be pretending to be them. Ask them for their code again."
                ));
            }
            // They already asked us: adding them is accepting.
            return self.accept_request(&req.id);
        }
        if let Some(c) = self.inner.contact_by_identity(&id)? {
            if c.pq_fp.is_some_and(differs) {
                bail!(
                    "{}",
                    tr!(
                        "this code's quantum-safe key doesn't match the one known for {name}. Check the code with them.",
                        name = c.display_name()
                    )
                );
            }
            if !matches!(c.state, ContactState::GroupPeer | ContactState::RemovedUs) {
                if c.pq_fp.is_none() && pq_fp.is_some() {
                    self.inner.update_contact(&c.id, |c| c.pq_fp = pq_fp)?;
                }
                self.inner.emit(Event::Notice(tr!("{name} is already a contact.", name = c.display_name())));
                return Ok(c.id);
            }
            // Someone from a group, someone we removed, or someone who removed
            // us: ask them, keeping what we know about them (and the chat).
            self.inner.drop_removal(&c.id)?;
            self.inner.update_contact(&c.id, |c| {
                c.state = ContactState::RequestSent;
                c.added_ms = now_ms();
                c.pq_fp = c.pq_fp.or(pq_fp);
            })?;
            self.inner.enqueue(c.id, OutboxKind::ContactRequest)?;
            self.inner.emit(Event::ContactsChanged);
            self.inner.flush(&c.id);
            return Ok(c.id);
        }
        let mut c = Contact::new(random_bytes(), id, ContactState::RequestSent, now_ms());
        c.pq_fp = pq_fp;
        self.inner.store().put_contact(&c)?;
        self.inner.enqueue(c.id, OutboxKind::ContactRequest)?;
        self.inner.emit(Event::ContactsChanged);
        self.inner.flush(&c.id);
        Ok(c.id)
    }

    pub fn accept_request(&self, req_id: &LocalId) -> Result<LocalId> {
        let req =
            self.requests()?.into_iter().find(|r| &r.id == req_id).ok_or_else(|| anyhow!(tr!("no such request")))?;
        // Someone we know keeps their record (its sessions, and the chat): from
        // a group, someone we removed, or someone who removed us. A changed key
        // still needs /verify.
        let mut c = match self.inner.contact_by_identity(&req.identity)? {
            Some(mut c) => {
                if c.state == ContactState::GroupPeer {
                    c.added_ms = now_ms();
                }
                if c.state != ContactState::KeyChanged {
                    c.state = ContactState::Active;
                }
                c
            }
            None => Contact::new(random_bytes(), req.identity, ContactState::Active, now_ms()),
        };
        apply_profile(&mut c, &req.profile);
        self.inner.drop_removal(&c.id)?;
        {
            let store = self.inner.store();
            store.put_contact(&c)?;
            store.remove_request(req_id)?;
        }
        self.inner.router.replace(&c.identity, &c.addrs);
        self.inner.enqueue(c.id, OutboxKind::ContactAccept)?;
        self.inner.emit(Event::ContactsChanged);
        self.inner.emit(Event::RequestsChanged);
        self.inner.flush(&c.id);
        Ok(c.id)
    }

    pub fn ignore_request(&self, req_id: &LocalId) -> Result<()> {
        let req = self.requests()?.into_iter().find(|r| &r.id == req_id);
        self.inner.store().remove_request(req_id)?;
        if let Some(r) = req {
            self.inner.forget_peer(&r.identity);
        }
        self.inner.emit(Event::RequestsChanged);
        Ok(())
    }

    /// `pq_fp`: the new key's post-quantum key, if known yet.
    fn change_key(
        &self,
        cid: &LocalId,
        new_id: IdentityPub,
        pq_fp: Option<[u8; 32]>,
        profile: Option<&ProfileInfo>,
    ) -> Result<Contact> {
        if new_id == self.inner.me() {
            bail!(tr!("that is your own key"));
        }
        if let Some(other) = self.inner.contact_by_identity(&new_id)? {
            if &other.id != cid {
                bail!("{}", tr!("that key already belongs to your contact {name}", name = other.display_name()));
            }
            bail!(tr!("that is already this contact's key"));
        }
        let old = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?.identity;
        let c = self
            .inner
            .update_contact(cid, |c| {
                c.previous_identities.push(c.identity);
                c.identity = new_id;
                c.bundle = None;
                c.pq_fp = pq_fp;
                c.addrs.clear();
                if let Some(p) = profile {
                    apply_profile(c, p);
                }
                c.state = ContactState::KeyChanged;
                c.verified = false;
                c.verified_ms = None;
            })?
            .ok_or_else(|| anyhow!(tr!("no such contact")))?;
        self.inner.router.forget(&old);
        self.inner.forget_peer(&old);
        self.inner.router.replace(&c.identity, &c.addrs);
        {
            // Queued frames were encrypted for the old key.
            let store = self.inner.store();
            for mut e in store.outbox_for(cid)? {
                if e.cached.take().is_some() {
                    store.outbox_update(&e)?;
                }
            }
        }
        {
            let mut st = self.inner.st();
            st.sas.remove(cid);
            // Presence belonged to the old key.
            st.presence.remove(cid);
        }
        self.inner.emit(Event::ContactsChanged);
        self.inner.emit(Event::Warning(tr!(
            "{name}'s key has changed. Sending is blocked until you verify them again with /verify.",
            name = c.display_name()
        )));
        Ok(c)
    }

    /// Replace a contact's pinned key with the one in `code_str` (e.g. they
    /// reinstalled). The contact is blocked until re-verified.
    pub fn replace_key(&self, cid: &LocalId, code_str: &str) -> Result<()> {
        let code = code::decode(code_str)?;
        let c = self.change_key(cid, code.identity, Some(code.pq_fp), None)?;
        self.inner.enqueue(c.id, OutboxKind::ContactRequest)?;
        self.inner.flush(cid);
        Ok(())
    }

    /// Accept a request as a new key for an existing contact.
    pub fn accept_request_as_key_change(&self, req_id: &LocalId, cid: &LocalId) -> Result<()> {
        let req =
            self.requests()?.into_iter().find(|r| &r.id == req_id).ok_or_else(|| anyhow!(tr!("no such request")))?;
        self.change_key(cid, req.identity, Some(req.profile.bundle.pq_fp()), Some(&req.profile))?;
        self.inner.store().remove_request(req_id)?;
        self.inner.enqueue(*cid, OutboxKind::ContactAccept)?;
        self.inner.emit(Event::RequestsChanged);
        self.inner.flush(cid);
        Ok(())
    }

    fn sendable(&self, cid: &LocalId) -> Result<Contact> {
        let c = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?;
        if c.state == ContactState::KeyChanged {
            bail!(
                "{}",
                tr!(
                    "Sending to {name} is blocked: their key changed. Verify them again first (/verify).",
                    name = c.display_name()
                )
            );
        }
        if c.state == ContactState::RemovedUs {
            bail!(
                "{}",
                tr!(
                    "{name} removed you as a contact, so nothing can be sent. Type /add to ask them again.",
                    name = c.display_name()
                )
            );
        }
        Ok(c)
    }

    /// Queue a text message. Delivered now if the contact is online, otherwise
    /// automatically when both of you are running.
    pub fn send_text(&self, cid: &LocalId, text: &str) -> Result<()> {
        let text = sanitize_text(text);
        if text.trim().is_empty() {
            bail!(tr!("message is empty"));
        }
        if text.len() > MAX_TEXT_BYTES {
            bail!("{}", tr!("message is too long ({max} KB max)", max = MAX_TEXT_BYTES / 1024));
        }
        if let Some(g) = self.group(cid)? {
            return self.send_group_text(&g, text);
        }
        self.sendable(cid)?;
        let now = stamp();
        let mut entry = OutboxEntry::new(*cid, OutboxKind::Text, now);
        entry.text = Some(text.clone());
        let m = StoredMessage {
            id: entry.wire_id,
            wire_id: entry.wire_id,
            contact: *cid,
            outgoing: true,
            sent_ms: now,
            local_ms: now,
            text,
            status: MsgStatus::Queued,
            file: None,
            via: None,
            group: None,
        };
        self.inner.store().outbox_put_all(&[entry], Some(&m))?;
        self.inner.emit(Event::Messages(*cid));
        self.inner.flush(cid);
        Ok(())
    }

    /// Queue a file. It is read and encrypted into the outbox now, so later
    /// changes to it don't matter and it survives restarts. This takes a
    /// while for a big file: the screen uses [`Engine::send_file_in_background`].
    pub fn send_file(&self, cid: &LocalId, path: &Path) -> Result<()> {
        if let Some(g) = self.group(cid)? {
            return self.send_group_file(&g, path);
        }
        self.sendable(cid)?;
        check_file(path, MAX_FILE_BYTES, || {
            anyhow!("{}", tr!("file is too large ({max} MB max)", max = MAX_FILE_BYTES / (1024 * 1024)))
        })?;
        let name = sanitize_file_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let file_id: [u8; 16] = random_bytes();
        let now = stamp();
        // Sealed part by part without holding the store, so only one part is
        // in memory unsealed and everything else carries on meanwhile.
        let sealer = self.inner.store().sealer();
        let mut rows = SealedRows::default();
        let mut offer = OutboxEntry::new(*cid, OutboxKind::FileOffer, now);
        let (size, sha, chunks) = read_file_parts(path, MAX_FILE_BYTES, |index, data| {
            let mut e = OutboxEntry::new(*cid, OutboxKind::FileChunk, stamp());
            e.chunk = Some(FileChunk { file_id, index, data });
            sealer.add_outbox(&mut rows, &e);
        })?;
        offer.offer = Some(FileOffer { file_id, name: name.clone(), size, sha256: sha, chunks, ext: Vec::new() });
        sealer.add_outbox(&mut rows, &offer);
        let m = StoredMessage {
            id: file_id,
            wire_id: offer.wire_id,
            contact: *cid,
            outgoing: true,
            sent_ms: now,
            local_ms: now,
            text: name.clone(),
            status: MsgStatus::Queued,
            file: Some(FileMeta { file_id, name, size, sha256: sha, chunks, done: 0, state: FileState::Sending }),
            via: None,
            group: None,
        };
        sealer.set_message(&mut rows, &m);
        self.inner.store().put_sealed(rows)?;
        self.inner.emit(Event::Messages(*cid));
        self.inner.flush(cid);
        Ok(())
    }

    /// [`Engine::send_file`] on a thread of its own, so the screen keeps going.
    pub async fn send_file_in_background(&self, cid: LocalId, path: PathBuf) -> Result<()> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.send_file(&cid, &path)).await?
    }

    /// [`Engine::save_file`] on a thread of its own.
    pub async fn save_file_in_background(&self, cid: LocalId, msg_id: LocalId) -> Result<PathBuf> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.save_file(&cid, &msg_id)).await?
    }

    /// The newest received file in a chat that hasn't been saved yet.
    pub fn latest_unsaved_file(&self, cid: &LocalId) -> Result<Option<StoredMessage>> {
        Ok(self
            .messages(cid, 10_000)?
            .into_iter()
            .rev()
            .find(|m| !m.outgoing && m.file.as_ref().is_some_and(|f| f.state == FileState::Received)))
    }

    /// Write a received file to the downloads folder (never overwriting) and
    /// remove it from the database. Returns where it went.
    pub fn save_file(&self, cid: &LocalId, msg_id: &LocalId) -> Result<PathBuf> {
        use std::io::Write;
        let store = self.inner.store();
        let mut m =
            store.get_message(msg_id)?.filter(|m| &m.contact == cid).ok_or_else(|| anyhow!(tr!("no such file")))?;
        let f = m.file.as_mut().ok_or_else(|| anyhow!(tr!("that message has no file")))?;
        match &f.state {
            FileState::Received => {}
            FileState::Saved(p) => bail!("{}", tr!("already saved to {p}", p)),
            FileState::Receiving => {
                bail!("{}", tr!("still arriving ({done}/{total} parts)", done = f.done, total = f.chunks))
            }
            FileState::Failed(why) => bail!("{why}"),
            FileState::Sending | FileState::Sent => bail!(tr!("that's a file you sent")),
        }
        let dir = self
            .inner
            .cfg
            .downloads
            .clone()
            .or_else(dirs::download_dir)
            .or_else(dirs::home_dir)
            .ok_or_else(|| anyhow!(tr!("no downloads folder")))?;
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = unique_path(&dir, &sanitize_file_name(&f.name));
        let tmp = path.with_extension("smail-part");
        let write = || -> Result<()> {
            let mut out = std::fs::File::create_new(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
            store.for_each_chunk(msg_id, |d| Ok(out.write_all(d)?))?;
            out.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            Ok(())
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        f.state = FileState::Saved(path.display().to_string());
        store.update_message(&m)?;
        store.delete_chunks(msg_id)?;
        drop(store);
        self.inner.emit(Event::Messages(*cid));
        Ok(path)
    }

    pub fn rename(&self, cid: &LocalId, name: Option<&str>) -> Result<()> {
        let name = name.map(|n| sanitize_line(n, MAX_NAME_CHARS)).filter(|n| !n.is_empty());
        self.inner.update_contact(cid, |c| c.petname = name)?;
        self.inner.emit(Event::ContactsChanged);
        Ok(())
    }

    pub fn set_autodelete(&self, cid: &LocalId, secs: Option<u64>) -> Result<()> {
        if self.inner.update_group(cid, |g| g.autodelete_secs = secs)?.is_some() {
            self.inner.emit(Event::GroupsChanged);
            return Ok(());
        }
        self.inner.update_contact(cid, |c| c.autodelete_secs = secs)?;
        self.inner.emit(Event::ContactsChanged);
        Ok(())
    }

    /// No alerts for a chat until `until_ms` (`u64::MAX`: until unmuted), or
    /// with `None` alerts again. Only this smail knows.
    pub fn set_muted(&self, cid: &LocalId, until_ms: Option<u64>) -> Result<()> {
        if self.inner.update_group(cid, |g| g.muted_until_ms = until_ms)?.is_some() {
            self.inner.emit(Event::GroupsChanged);
            return Ok(());
        }
        self.inner.update_contact(cid, |c| c.muted_until_ms = until_ms)?;
        self.inner.emit(Event::ContactsChanged);
        Ok(())
    }

    pub fn mark_read(&self, cid: &LocalId) -> Result<()> {
        if let Some(g) = self.group(cid)? {
            if g.unread > 0 {
                self.inner.update_group(cid, |g| g.unread = 0)?;
                self.inner.emit(Event::GroupsChanged);
            }
            return Ok(());
        }
        let needs = self.contact(cid)?.is_some_and(|c| c.unread > 0);
        if needs {
            self.inner.update_contact(cid, |c| c.unread = 0)?;
            self.inner.emit(Event::ContactsChanged);
        }
        Ok(())
    }

    /// Delete a contact's history and cancel everything still waiting to be
    /// sent to them (texts and files; a pending contact request or accept
    /// stays). Returns how many messages and files were cancelled. A message
    /// that is being delivered at this very moment can't be called back.
    pub fn clear_history(&self, cid: &LocalId) -> Result<usize> {
        if let Some(g) = self.group(cid)? {
            let n = self.inner.cancel_group_content(&g.gid, None)?;
            self.inner.give_up_group_files(cid)?;
            self.inner.store().delete_group_history(cid)?;
            self.inner.emit(Event::Messages(*cid));
            return Ok(n);
        }
        let (cancelled, tell) = {
            let store = self.inner.store();
            let mut removed = Vec::new();
            for e in store.outbox_for(cid)? {
                if matches!(e.kind, OutboxKind::Text | OutboxKind::FileOffer | OutboxKind::FileChunk) {
                    store.outbox_remove(&e.wire_id)?;
                    removed.push(e);
                }
            }
            let n = removed.iter().filter(|e| e.kind != OutboxKind::FileChunk).count();
            // Files they started getting: the rest isn't coming.
            for f in started_files(&removed) {
                store.outbox_put(&cancel_entry(*cid, f, true, None))?;
            }
            // Files we were getting: we won't take the rest.
            let mut tell = self.inner.give_up_files(&store, &store.arriving_files(cid, None)?)?;
            store.clear_history(cid)?;
            tell.push(*cid);
            (n, tell)
        };
        for c in tell {
            self.inner.flush(&c);
        }
        self.inner.emit(Event::Messages(*cid));
        Ok(cancelled)
    }

    /// Remove a contact. Unless they removed us first, they're told (or, if
    /// they haven't accepted yet, our request is withdrawn, if it got there),
    /// so they stop sending and a new request needs accepting again.
    pub fn delete_contact(&self, cid: &LocalId) -> Result<()> {
        let c = self.contact(cid)?;
        let in_group = c.as_ref().is_some_and(|c| {
            self.inner
                .store()
                .groups()
                .is_ok_and(|gs| gs.iter().any(|g| g.state == GroupState::Joined && g.is_member(&c.identity)))
        });
        let tell =
            c.as_ref().is_some_and(|c| match c.state {
                ContactState::Active | ContactState::KeyChanged => true,
                // Our request is withdrawn if it got there, or may have: it was
                // sealed, which takes reaching them. One that never could is dropped.
                ContactState::RequestSent => self.inner.store().outbox_for(&c.id).is_ok_and(|es| {
                    es.iter().filter(|e| e.kind == OutboxKind::ContactRequest).all(|e| e.cached.is_some())
                }),
                ContactState::GroupPeer | ContactState::RemovedUs => false,
            });
        if in_group || tell {
            // A hidden record stays: for group messages if we're in a group
            // together, and until they've been told (then it's pruned).
            {
                let store = self.inner.store();
                for e in store.outbox_for(cid)? {
                    if e.group.is_none() {
                        store.outbox_remove(&e.wire_id)?;
                    }
                }
                store.clear_history(cid)?;
            }
            self.inner.update_contact(cid, |c| {
                c.state = ContactState::GroupPeer;
                c.petname = None;
                c.verified = false;
                c.verified_ms = None;
                c.unread = 0;
                c.autodelete_secs = None;
            })?;
            self.inner.st().sas.remove(cid);
            if tell {
                self.inner.enqueue(*cid, OutboxKind::ContactRemoved)?;
                self.inner.flush(cid);
            }
            self.inner.emit(Event::ContactsChanged);
            return Ok(());
        }
        self.inner.store.lock().expect("store lock").delete_contact(cid)?;
        if let Some(c) = c {
            self.inner.router.forget(&c.identity);
            self.inner.forget_peer(&c.identity);
        }
        {
            let mut st = self.inner.st();
            st.sas.remove(cid);
            st.presence.remove(cid);
            st.backoff.remove(cid);
        }
        self.inner.emit(Event::ContactsChanged);
        Ok(())
    }

    // ---- groups ------------------------------------------------------------------

    /// Groups to show as chats (joined, joining, or left with history kept).
    pub fn groups(&self) -> Result<Vec<Group>> {
        Ok(self.inner.store().groups()?.into_iter().filter(Group::listed).collect())
    }

    pub fn group(&self, id: &LocalId) -> Result<Option<Group>> {
        self.inner.store().get_group(id)
    }

    pub fn is_group(&self, id: &LocalId) -> bool {
        self.group(id).ok().flatten().is_some()
    }

    /// Invitations waiting for an answer.
    pub fn group_invites(&self) -> Result<Vec<Group>> {
        Ok(self.inner.store().groups()?.into_iter().filter(|g| matches!(g.state, GroupState::Invited { .. })).collect())
    }

    /// Who invited us to a group (for showing an invitation).
    pub fn inviter(&self, g: &Group) -> Option<Contact> {
        match g.state {
            GroupState::Invited { by } => self.contact(&by).ok().flatten(),
            _ => None,
        }
    }

    /// Start a group with just us in it; invite people next.
    pub fn create_group(&self, name: &str) -> Result<LocalId> {
        let name = sanitize_line(name, MAX_NAME_CHARS);
        if name.is_empty() {
            bail!(tr!("give the group a name, e.g. /group Trip"));
        }
        let me = self.inner.me();
        let g = Group {
            id: random_bytes(),
            gid: random_bytes(),
            name,
            admin: me,
            version: 1,
            members: vec![GroupMember { identity: me, name: self.display_name() }],
            invited: Vec::new(),
            invite_names: Vec::new(),
            left: Vec::new(),
            past: Vec::new(),
            state: GroupState::Joined,
            autodelete_secs: None,
            added_ms: now_ms(),
            unread: 0,
            muted_until_ms: None,
        };
        self.inner.store().put_group(&g)?;
        self.inner.add_notice(&g, notice!("You started this group. Invite people with /invite."))?;
        self.inner.emit(Event::GroupsChanged);
        Ok(g.id)
    }

    /// A group we're in and manage, or why not.
    fn managed_group(&self, id: &LocalId) -> Result<Group> {
        let g = self.group(id)?.ok_or_else(|| anyhow!(tr!("no such group")))?;
        if g.state != GroupState::Joined {
            bail!(tr!("you're not in this group"));
        }
        if g.admin != self.inner.me() {
            let admin = g.members.iter().find(|m| m.identity == g.admin).map(|m| m.name.clone()).unwrap_or_default();
            bail!(
                "{}",
                tr!(
                    "only {name} (who manages this group) can do that",
                    name = self.inner.shown_member(&g.admin, &admin)
                )
            );
        }
        Ok(g)
    }

    /// Invite contacts (only the group's creator can). Returns how many were invited.
    pub fn invite_to_group(&self, id: &LocalId, contacts: &[LocalId]) -> Result<usize> {
        let g = self.managed_group(id)?;
        let mut fresh = Vec::new();
        for cid in contacts {
            let c = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?;
            match c.state {
                ContactState::Active => {}
                ContactState::RequestSent => {
                    bail!("{}", tr!("{name} hasn't accepted your contact request yet", name = c.display_name()))
                }
                ContactState::KeyChanged => {
                    bail!("{}", tr!("verify {name} again first (their key changed)", name = c.display_name()))
                }
                ContactState::GroupPeer => bail!(tr!("only your contacts can be invited")),
                ContactState::RemovedUs => {
                    bail!("{}", tr!("{name} removed you as a contact", name = c.display_name()))
                }
            }
            if !g.is_member(&c.identity)
                && !g.invited.contains(&c.identity)
                && !fresh.iter().any(|f: &Contact| f.id == c.id)
            {
                fresh.push(c);
            }
        }
        if g.members.len() + g.invited.len() + fresh.len() > MAX_GROUP_MEMBERS {
            bail!("{}", tr!("a group can have at most {max} people (invitations count too)", max = MAX_GROUP_MEMBERS));
        }
        let g = self
            .inner
            .update_group(id, |g| g.invited.extend(fresh.iter().map(|c| c.identity)))?
            .ok_or_else(|| anyhow!(tr!("no such group")))?;
        for c in &fresh {
            self.inner.enqueue_group(c.id, OutboxKind::GroupInvite, g.gid)?;
        }
        if !fresh.is_empty() {
            let names: Vec<String> = fresh.iter().map(|c| c.display_name()).collect();
            self.inner.add_notice(&g, notice!("You invited {names}.", names = names.join(", ")))?;
            self.inner.emit(Event::GroupsChanged);
        }
        Ok(fresh.len())
    }

    /// Say yes to an invitation. The group's creator adds us when their smail
    /// gets our answer.
    pub fn accept_group_invite(&self, id: &LocalId) -> Result<()> {
        let g = self.group(id)?.ok_or_else(|| anyhow!(tr!("no such invitation")))?;
        let GroupState::Invited { by } = g.state else { bail!(tr!("no such invitation")) };
        let c = self
            .contact(&by)?
            .filter(|c| c.state == ContactState::Active)
            .ok_or_else(|| anyhow!(tr!("whoever invited you is no longer a contact")))?;
        self.inner.update_group(id, |g| g.state = GroupState::Joining)?;
        self.inner.enqueue_group(c.id, OutboxKind::GroupJoin, g.gid)?;
        self.inner.emit(Event::GroupsChanged);
        self.inner.emit(Event::RequestsChanged);
        Ok(())
    }

    pub fn ignore_group_invite(&self, id: &LocalId) -> Result<()> {
        let g = self.group(id)?.ok_or_else(|| anyhow!(tr!("no such invitation")))?;
        if !matches!(g.state, GroupState::Invited { .. }) {
            bail!(tr!("no such invitation"));
        }
        if g.version > 0 || !self.inner.store().recent_messages(id, 1)?.is_empty() {
            // We were in it before: keep the old chat, as it was.
            self.inner.update_group(id, |g| {
                g.state = GroupState::Left;
                g.invite_names.clear();
            })?;
        } else {
            self.inner.store().delete_group(id)?;
        }
        self.inner.emit(Event::GroupsChanged);
        self.inner.emit(Event::RequestsChanged);
        Ok(())
    }

    /// Take someone out of the group (or withdraw their invitation).
    pub fn remove_from_group(&self, id: &LocalId, member: &IdentityPub) -> Result<()> {
        let g = self.managed_group(id)?;
        if member == &self.inner.me() {
            bail!(tr!("to leave the group, use /leave"));
        }
        if g.invited.contains(member) {
            self.inner.update_group(id, |g| g.invited.retain(|i| i != member))?;
            self.inner.emit(Event::GroupsChanged);
            return Ok(());
        }
        let own = g.members.iter().find(|m| &m.identity == member).map(|m| m.name.clone());
        let Some(own) = own else { bail!(tr!("they're not in this group")) };
        let who = self.inner.shown_member(member, &own);
        let g = self
            .inner
            .update_group(id, |g| {
                if let Some(m) = g.members.iter().find(|m| &m.identity == member).cloned() {
                    remember_past(g, m);
                }
                g.members.retain(|m| &m.identity != member);
                g.version += 1;
            })?
            .ok_or_else(|| anyhow!(tr!("no such group")))?;
        if let Some(c) = self.inner.contact_by_identity(member)? {
            self.inner.cancel_group_content(&g.gid, Some(&c.id))?;
        }
        self.inner.add_notice(&g, notice!("You removed {who}.", who))?;
        // They get the new list too, so they know.
        self.inner.send_roster(&g, &[*member])?;
        self.inner.prune_peers()?;
        self.inner.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Leave a group. If we manage it, the next member takes over.
    pub fn leave_group(&self, id: &LocalId) -> Result<()> {
        let g = self.group(id)?.ok_or_else(|| anyhow!(tr!("no such group")))?;
        match g.state {
            GroupState::Joined => {}
            GroupState::Joining => {
                self.inner.update_group(id, |g| g.state = GroupState::Left)?;
                self.inner.emit(Event::GroupsChanged);
                return Ok(());
            }
            _ => bail!(tr!("you're not in this group")),
        }
        let me = self.inner.me();
        self.inner.cancel_group_content(&g.gid, None)?;
        let others: Vec<GroupMember> = g.members.iter().filter(|m| m.identity != me).cloned().collect();
        if g.admin == me {
            if let Some(next) = others.first() {
                // A last list from us: without us, and the next member in charge.
                let mut handover = g.clone();
                handover.members = others.clone();
                handover.admin = next.identity;
                handover.version += 1;
                handover.invited.clear();
                remember_left(&mut handover, me);
                self.inner.store().put_group(&handover)?;
                self.inner.send_roster(&handover, &[])?;
            }
        } else {
            for c in self.inner.member_records(&g)? {
                self.inner.enqueue_group(c.id, OutboxKind::GroupLeave, g.gid)?;
            }
        }
        let g = self
            .inner
            .update_group(id, |g| {
                g.state = GroupState::Left;
                g.members.retain(|m| m.identity != me);
                g.invited.clear();
            })?
            .ok_or_else(|| anyhow!(tr!("no such group")))?;
        self.inner.add_notice(&g, notice!("You left the group."))?;
        self.inner.prune_peers()?;
        self.inner.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Leave (if still in it) and delete the chat. A small record stays so
    /// late messages to it are dropped instead of being retried.
    pub fn delete_group(&self, id: &LocalId) -> Result<()> {
        let g = self.group(id)?.ok_or_else(|| anyhow!(tr!("no such group")))?;
        if matches!(g.state, GroupState::Joined | GroupState::Joining) {
            self.leave_group(id)?;
        }
        if matches!(g.state, GroupState::Invited { .. }) {
            self.inner.store().delete_group(id)?;
        } else {
            self.inner.cancel_group_content(&g.gid, None)?;
            self.inner.give_up_group_files(id)?;
            self.inner.store().delete_group_history(id)?;
            self.inner.update_group(id, |g| {
                g.state = GroupState::Gone;
                g.members.clear();
                g.invited.clear();
                g.unread = 0;
            })?;
        }
        self.inner.prune_peers()?;
        self.inner.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Rename a group for everyone (only its creator can).
    pub fn rename_group(&self, id: &LocalId, name: &str) -> Result<()> {
        let name = sanitize_line(name, MAX_NAME_CHARS);
        if name.is_empty() {
            bail!(tr!("usage: /rename <new group name>"));
        }
        self.managed_group(id)?;
        let g = self
            .inner
            .update_group(id, |g| {
                g.name = name.clone();
                g.version += 1;
            })?
            .ok_or_else(|| anyhow!(tr!("no such group")))?;
        self.inner.add_notice(&g, notice!("You renamed the group to {name}.", name))?;
        self.inner.send_roster(&g, &[])?;
        self.inner.emit(Event::GroupsChanged);
        Ok(())
    }

    /// Everyone in a group (us first), then who's invited.
    pub fn group_members(&self, id: &LocalId) -> Result<Vec<MemberView>> {
        let g = self.group(id)?.ok_or_else(|| anyhow!(tr!("no such group")))?;
        let me = self.inner.me();
        let all = self.inner.store().contacts()?;
        let view = |identity: IdentityPub, own: &str, invited: bool| {
            let c = all.iter().find(|c| c.identity == identity);
            let contact = c.filter(|c| c.state != ContactState::GroupPeer);
            MemberView {
                identity,
                name: if identity == me { self.display_name() } else { shown_name(c, own, &identity) },
                contact: contact.map(|c| c.id),
                verified: contact.is_some_and(|c| c.verified),
                online: identity != me && c.is_some_and(|c| self.is_online(&c.id)),
                admin: identity == g.admin,
                me: identity == me,
                invited,
            }
        };
        let mut out: Vec<MemberView> = Vec::new();
        out.extend(g.members.iter().filter(|m| m.identity == me).map(|m| view(m.identity, &m.name, false)));
        out.extend(g.members.iter().filter(|m| m.identity != me).map(|m| view(m.identity, &m.name, false)));
        out.extend(g.invited.iter().map(|i| view(*i, "", true)));
        Ok(out)
    }

    /// (members online, other members) for a group's title.
    pub fn group_online(&self, g: &Group) -> (usize, usize) {
        let me = self.inner.me();
        let all = self.inner.store().contacts().unwrap_or_default();
        let others: Vec<&GroupMember> = g.members.iter().filter(|m| m.identity != me).collect();
        let online =
            others.iter().filter(|m| all.iter().any(|c| c.identity == m.identity && self.is_online(&c.id))).count();
        (online, others.len())
    }

    /// The names to show for a group's senders: contacts as you know them,
    /// others as `~name`.
    pub fn group_names(&self, g: &Group) -> HashMap<IdentityPub, String> {
        let all = self.inner.store().contacts().unwrap_or_default();
        // Former members first, so a current member's entry wins.
        g.past
            .iter()
            .chain(&g.members)
            .map(|m| (m.identity, shown_name(all.iter().find(|c| c.identity == m.identity), &m.name, &m.identity)))
            .collect()
    }

    /// The name to show for a sender who isn't in the group any more.
    pub fn person_name(&self, id: &IdentityPub) -> String {
        self.inner.shown_member(id, "")
    }

    fn send_group_text(&self, g: &Group, text: String) -> Result<()> {
        let to = self.sendable_group(g)?;
        let now = stamp();
        let total = to.len() as u16;
        let m = StoredMessage {
            id: random_bytes(),
            wire_id: random_bytes(),
            contact: g.id,
            outgoing: true,
            sent_ms: now,
            local_ms: now,
            text: text.clone(),
            status: if total == 0 { MsgStatus::Delivered } else { MsgStatus::Queued },
            file: None,
            via: None,
            group: Some(GroupMeta { sender: None, delivered: 0, total, notice: false }),
        };
        let entries: Vec<OutboxEntry> = to
            .iter()
            .map(|c| {
                let mut e = OutboxEntry::new(c.id, OutboxKind::GroupText, stamp());
                e.text = Some(text.clone());
                e.group = Some(GroupOut { gid: g.gid, msg: Some(m.id) });
                e
            })
            .collect();
        self.inner.store().outbox_put_all(&entries, Some(&m))?;
        self.inner.emit(Event::Messages(g.id));
        for c in &to {
            self.inner.flush(&c.id);
        }
        Ok(())
    }

    /// The members a new group message goes to, or why it can't be sent.
    fn sendable_group(&self, g: &Group) -> Result<Vec<Contact>> {
        match g.state {
            GroupState::Joined => self.inner.member_records(g),
            GroupState::Joining => bail!(tr!("you're not in the group yet: waiting for its creator to add you")),
            _ => bail!(tr!("you're not in this group any more")),
        }
    }

    fn send_group_file(&self, g: &Group, path: &Path) -> Result<()> {
        let to = self.sendable_group(g)?;
        check_file(path, MAX_GROUP_FILE_BYTES, || {
            anyhow!(
                "{}",
                tr!(
                    "file is too large for a group ({max} MB max: every member gets their own copy)",
                    max = MAX_GROUP_FILE_BYTES / (1024 * 1024)
                )
            )
        })?;
        let name = sanitize_file_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let file_id: [u8; 16] = random_bytes();
        let now = stamp();
        let gout = GroupOut { gid: g.gid, msg: Some(file_id) };
        // Each member's offer comes before their parts.
        let offers: Vec<OutboxEntry> = to
            .iter()
            .map(|c| {
                let mut offer = OutboxEntry::new(c.id, OutboxKind::FileOffer, stamp());
                offer.group = Some(gout.clone());
                offer
            })
            .collect();
        let sealer = self.inner.store().sealer();
        let mut rows = SealedRows::default();
        let (size, sha, chunks) = read_file_parts(path, MAX_GROUP_FILE_BYTES, |index, data| {
            for c in &to {
                let mut e = OutboxEntry::new(c.id, OutboxKind::FileChunk, stamp());
                e.chunk = Some(FileChunk { file_id, index, data: data.clone() });
                e.group = Some(gout.clone());
                sealer.add_outbox(&mut rows, &e);
            }
        })?;
        for mut offer in offers {
            offer.offer = Some(FileOffer {
                file_id,
                name: name.clone(),
                size,
                sha256: sha,
                chunks,
                ext: vec![Ext { id: EXT_GROUP, data: g.gid.to_vec() }],
            });
            sealer.add_outbox(&mut rows, &offer);
        }
        let total = to.len() as u16;
        // Progress counts every part sent to every member.
        let parts = chunks * total as u32;
        let m = StoredMessage {
            id: file_id,
            wire_id: random_bytes(),
            contact: g.id,
            outgoing: true,
            sent_ms: now,
            local_ms: now,
            text: name.clone(),
            status: if total == 0 { MsgStatus::Delivered } else { MsgStatus::Queued },
            file: Some(FileMeta {
                file_id,
                name,
                size,
                sha256: sha,
                chunks: parts,
                done: 0,
                state: if total == 0 { FileState::Sent } else { FileState::Sending },
            }),
            via: None,
            group: Some(GroupMeta { sender: None, delivered: 0, total, notice: false }),
        };
        sealer.set_message(&mut rows, &m);
        self.inner.store().put_sealed(rows)?;
        self.inner.emit(Event::Messages(g.id));
        for c in &to {
            self.inner.flush(&c.id);
        }
        Ok(())
    }

    // ---- verification ------------------------------------------------------

    /// Start a live verification. Both apps must be running.
    pub async fn start_verification(&self, cid: &LocalId) -> Result<()> {
        let c = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?;
        if c.state == ContactState::RequestSent {
            bail!("{}", tr!("{name} hasn't accepted your request yet", name = c.display_name()));
        }
        if c.state == ContactState::RemovedUs {
            bail!("{}", tr!("{name} removed you as a contact", name = c.display_name()));
        }
        let (session, start) = SasSession::start(self.inner.me(), self.inner.identity.pq_fp(), c.identity);
        self.inner.st().sas.insert(*cid, (session, Instant::now()));
        self.inner.emit(Event::Sas(*cid));
        self.send_sas(&c, start).await
    }

    async fn send_sas(&self, c: &Contact, msg: SasMsg) -> Result<()> {
        match self.inner.send_now(c, Body::Sas(msg)).await {
            Ok(Sent::Acked) => Ok(()),
            _ => {
                self.inner.sas_failed(c, CancelReason::Timeout);
                bail!("{}", tr!("could not reach {name} to verify. Both apps must be open.", name = c.display_name()))
            }
        }
    }

    /// The local user says the words match.
    pub async fn confirm_verification(&self, cid: &LocalId) -> Result<()> {
        let c = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?;
        let (msg, verified) = {
            let mut st = self.inner.st();
            let Some((s, _)) = st.sas.get_mut(cid) else { bail!(tr!("no verification in progress")) };
            let msg = s.confirm().ok_or_else(|| anyhow!(tr!("nothing to confirm yet")))?;
            (msg, s.is_done().then(|| s.peer_pq()))
        };
        self.inner.emit(Event::Sas(*cid));
        if let Some(pq) = verified {
            self.inner.mark_verified(cid, pq)?;
        }
        self.send_sas(&c, msg).await
    }

    /// The local user says the words do NOT match.
    pub async fn reject_verification(&self, cid: &LocalId) -> Result<()> {
        self.cancel_with(cid, CancelReason::Mismatch).await
    }

    pub async fn cancel_verification(&self, cid: &LocalId) -> Result<()> {
        self.cancel_with(cid, CancelReason::UserCancelled).await
    }

    async fn cancel_with(&self, cid: &LocalId, reason: CancelReason) -> Result<()> {
        let c = self.contact(cid)?.ok_or_else(|| anyhow!(tr!("no such contact")))?;
        let msg = self.inner.st().sas.get_mut(cid).and_then(|(s, _)| s.cancel(reason));
        self.inner.emit(Event::Sas(*cid));
        if reason.is_security_failure() {
            self.inner.report_sas_failure(&c, reason);
        }
        if let Some(m) = msg {
            let _ = self.inner.send_now(&c, Body::Sas(m)).await;
        }
        Ok(())
    }

    /// Forget a finished/cancelled verification (UI closed it).
    pub fn dismiss_verification(&self, cid: &LocalId) {
        let mut st = self.inner.st();
        if st.sas.get(cid).is_some_and(|(s, _)| matches!(s.phase, Phase::Done | Phase::Cancelled(_))) {
            st.sas.remove(cid);
        }
    }

    pub fn sas_view(&self, cid: &LocalId) -> Option<SasView> {
        self.inner.st().sas.get(cid).map(|(s, _)| SasView {
            phase: s.phase,
            role: s.role,
            words: s.words().map(|w| w.to_vec()),
        })
    }

    /// Test aid: an encrypted frame for `peer` carrying `body` exactly as given
    /// (no outbox, no sanitising), to exercise a receiver. Not used by the app.
    #[doc(hidden)]
    pub async fn test_frame(&self, peer: &IdentityPub, body: Body) -> Result<Vec<u8>> {
        let (link, _) = self.inner.router.link(peer, true).await?;
        let pin = self.inner.contact_by_identity(peer)?.and_then(|c| c.pq_fp);
        let keys = KeyUse { pin, any: false };
        self.inner.ensure_session(&link, peer, keys).await?;
        Ok(self.inner.seal(peer, &Envelope::new(body), keys)?.0)
    }

    /// Ask the network to retry everything now.
    pub fn retry_all(&self) {
        self.inner.st().backoff.clear();
        self.inner.wake.notify_one();
    }

    /// Stop background work. Contacts we're connected to are told we're going
    /// offline (best effort, at most ~2 s) so they don't keep showing us online.
    pub async fn shutdown(&self) {
        let tasks = std::mem::take(&mut *self.inner.tasks.lock().expect("tasks lock"));
        for t in tasks {
            t.abort();
        }
        let all = self.inner.store().contacts().unwrap_or_default();
        let online: Vec<Contact> = all.into_iter().filter(|c| self.is_online(&c.id)).collect();
        let notices = online.iter().map(|c| self.inner.send_now(c, Body::Offline));
        let _ = tokio::time::timeout(Duration::from_secs(2), futures::future::join_all(notices)).await;
        self.inner.router.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_paths_never_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = unique_path(dir.path(), "a.txt");
        std::fs::write(&p1, b"1").unwrap();
        let p2 = unique_path(dir.path(), "a.txt");
        assert_eq!(p2.file_name().unwrap(), "a (2).txt");
        std::fs::write(&p2, b"2").unwrap();
        assert_eq!(unique_path(dir.path(), "a.txt").file_name().unwrap(), "a (3).txt");
        assert_eq!(unique_path(dir.path(), "noext").file_name().unwrap(), "noext");
    }
}
