//! Records kept in the local (encrypted) database.

use serde::{Deserialize, Serialize};

use crate::crypto::ratchet::{AckTag, SessionId};
use crate::crypto::wire::{FileCancel, FileChunk, FileOffer, GroupId, MsgId, ProfileInfo};
use crate::identity::{AddressRecord, IdentityBundle, IdentityPub};

/// Random local identifier (never derived from keys, so it reveals nothing).
pub type LocalId = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContactState {
    /// We sent a contact request; waiting for them to accept.
    RequestSent,
    /// Mutually accepted.
    Active,
    /// The key pinned for this contact was replaced. Sending is blocked until
    /// the user re-verifies with a live check.
    KeyChanged,
    /// Not a contact: someone in a group with us, known only through its
    /// member list, or someone we removed who hasn't been told yet. Hidden
    /// from the contact list; only group messages are accepted from them.
    GroupPeer,
    /// They removed us (or asked to be our contact again, so they don't have
    /// us any more). Kept with its history; nothing is sent to them until a
    /// new request is accepted.
    RemovedUs,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub id: LocalId,
    pub identity: IdentityPub,
    pub bundle: Option<IdentityBundle>,
    pub addrs: Vec<AddressRecord>,
    /// Name they chose (sanitised).
    pub their_name: String,
    /// Name we gave them locally.
    pub petname: Option<String>,
    pub state: ContactState,
    pub verified: bool,
    pub verified_ms: Option<u64>,
    /// Disappearing messages: delete history older than this.
    pub autodelete_secs: Option<u64>,
    pub added_ms: u64,
    pub last_seen_ms: Option<u64>,
    pub unread: u32,
    /// Keys this contact used before a key change (for the record).
    pub previous_identities: Vec<IdentityPub>,
    /// No alerts for this chat until then (`u64::MAX`: until unmuted).
    pub muted_until_ms: Option<u64>,
    /// The fingerprint of their post-quantum key once known: from their
    /// contact code, their first bundle, a group's member list, or `/verify`.
    /// Only that key is accepted from then on.
    pub pq_fp: Option<[u8; 32]>,
}

/// Whether a chat muted until `until` (see [`Contact::muted_until_ms`]) is
/// still muted at `now`.
pub fn muted(until: Option<u64>, now_ms: u64) -> bool {
    until.is_some_and(|t| now_ms < t)
}

impl Contact {
    pub fn new(id: LocalId, identity: IdentityPub, state: ContactState, now: u64) -> Self {
        Self {
            id,
            identity,
            bundle: None,
            addrs: Vec::new(),
            their_name: String::new(),
            petname: None,
            state,
            verified: false,
            verified_ms: None,
            autodelete_secs: None,
            added_ms: now,
            last_seen_ms: None,
            unread: 0,
            previous_identities: Vec::new(),
            muted_until_ms: None,
            pq_fp: None,
        }
    }

    pub fn display_name(&self) -> String {
        if let Some(p) = &self.petname {
            return p.clone();
        }
        if !self.their_name.is_empty() {
            return self.their_name.clone();
        }
        format!("smail-{}", self.identity.short())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MsgStatus {
    /// Outgoing, waiting in the outbox.
    Queued,
    /// Outgoing, acknowledged by the recipient.
    Delivered,
    /// Incoming.
    Received,
    /// Outgoing, never sent: they removed us before it went.
    NotSent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileState {
    /// Outgoing, chunks still in the outbox.
    Sending,
    /// Outgoing, every chunk acknowledged.
    Sent,
    /// Incoming, chunks still arriving.
    Receiving,
    /// Incoming, complete and checked; kept encrypted until saved.
    Received,
    /// Written to this path (and removed from the database).
    Saved(String),
    Failed(String),
}

/// A file attached to a chat line.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileMeta {
    pub file_id: [u8; 16],
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub chunks: u32,
    pub done: u32,
    pub state: FileState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: LocalId,
    pub wire_id: MsgId,
    pub contact: LocalId,
    pub outgoing: bool,
    /// Sender's timestamp.
    pub sent_ms: u64,
    /// When it was stored locally (used for ordering and auto-delete).
    pub local_ms: u64,
    pub text: String,
    pub status: MsgStatus,
    pub file: Option<FileMeta>,
    /// Kind of connection that carried it (`"tor"`, `"iroh"`, …), once known.
    pub via: Option<String>,
    /// Set for messages in a group chat.
    pub group: Option<GroupMeta>,
}

/// About a message in a group chat.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMeta {
    /// Who wrote it (`None`: we did, or it's a notice).
    pub sender: Option<IdentityPub>,
    /// Outgoing: how many members have it, of how many it went to.
    pub delivered: u16,
    pub total: u16,
    /// A line about the group itself ("Alice added Dave"), not a message.
    pub notice: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxKind {
    Text,
    ContactRequest,
    ContactAccept,
    FileOffer,
    FileChunk,
    GroupInvite,
    GroupJoin,
    GroupRoster,
    GroupText,
    GroupLeave,
    /// The rest of a file isn't coming, or won't be taken (see `cancel`).
    FileCancel,
    /// We removed them as a contact (or withdrew our request).
    ContactRemoved,
}

/// An encrypted frame kept for retries, so a retry never advances the session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedFrame {
    pub session: SessionId,
    pub frame: Vec<u8>,
    pub ack: AckTag,
}

/// A reliable message waiting for a receipt. The body is built and encrypted
/// on the first attempt and cached; the wire id stays fixed so the receiver
/// can deduplicate even if it has to be re-encrypted for a new session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub wire_id: MsgId,
    pub contact: LocalId,
    pub kind: OutboxKind,
    pub created_ms: u64,
    pub text: Option<String>,
    pub offer: Option<FileOffer>,
    pub chunk: Option<FileChunk>,
    pub cached: Option<CachedFrame>,
    /// For group traffic: which group, and which message in it.
    pub group: Option<GroupOut>,
    /// For [`OutboxKind::FileCancel`].
    pub cancel: Option<FileCancel>,
}

/// What an outbox entry is for, in a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupOut {
    pub gid: GroupId,
    /// The message in the group chat (texts and files).
    pub msg: Option<LocalId>,
}

impl OutboxEntry {
    pub fn new(contact: LocalId, kind: OutboxKind, created_ms: u64) -> Self {
        Self {
            wire_id: crate::util::random_bytes(),
            contact,
            kind,
            created_ms,
            text: None,
            offer: None,
            chunk: None,
            cached: None,
            group: None,
            cancel: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestFlag {
    /// The request uses the same display name as an existing contact.
    SameNameAs(LocalId),
    /// The request came from a network address pinned to an existing contact.
    SameAddressAs(LocalId),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingRequest {
    pub id: LocalId,
    pub identity: IdentityPub,
    pub profile: ProfileInfo,
    pub received_ms: u64,
    pub flag: Option<RequestFlag>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupState {
    /// A contact invited us; not answered yet.
    Invited {
        by: LocalId,
    },
    /// We said yes; waiting for the creator's member list.
    Joining,
    Joined,
    /// We left.
    Left,
    /// The creator took us out.
    Removed,
    /// Deleted here. Kept (without history) so that late messages to it are
    /// acknowledged and dropped instead of being retried for ever.
    Gone,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    pub identity: IdentityPub,
    /// The name they chose (sanitised).
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Group {
    /// Local id (random; the chat's messages are stored under it).
    pub id: LocalId,
    /// The id every member knows the group by.
    pub gid: GroupId,
    pub name: String,
    /// The creator, or whoever took over when they left: the only one who
    /// changes the member list.
    pub admin: IdentityPub,
    /// Version of the member list we have.
    pub version: u64,
    /// Everyone in the group, us included, in the order they joined.
    pub members: Vec<GroupMember>,
    /// Invited and not joined yet (only the creator keeps this).
    pub invited: Vec<IdentityPub>,
    /// While invited: who else is in it, as the invite said.
    pub invite_names: Vec<String>,
    /// Members who left by themselves, most recent last (the creator keeps
    /// this and tells everyone, a few at most).
    pub left: Vec<IdentityPub>,
    /// People who were in the group, so their old messages keep their names.
    pub past: Vec<GroupMember>,
    pub state: GroupState,
    pub autodelete_secs: Option<u64>,
    pub added_ms: u64,
    pub unread: u32,
    /// As [`Contact::muted_until_ms`].
    pub muted_until_ms: Option<u64>,
}

impl Group {
    pub fn is_member(&self, id: &IdentityPub) -> bool {
        self.members.iter().any(|m| &m.identity == id)
    }

    /// Shown in the chat list: joined, waiting to join, or left/removed (history kept).
    pub fn listed(&self) -> bool {
        matches!(self.state, GroupState::Joining | GroupState::Joined | GroupState::Left | GroupState::Removed)
    }

    pub fn display_name(&self) -> String {
        if self.name.is_empty() { "group".into() } else { self.name.clone() }
    }
}
