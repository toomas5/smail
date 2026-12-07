//! Wire format, protocol version 1.
//!
//! Everything on the network is a [`Frame`]: `{v, kind, data}`. These rules
//! let later versions add things without breaking this one:
//!
//! * **Unknown frame kind** → the receiver answers `Refused(Unsupported)`.
//! * **Unknown message kind** (inside an encrypted envelope) → acknowledged so
//!   the sender stops retrying. Kinds with the [`IGNORABLE`] bit are dropped
//!   silently; others show a "needs a newer smail" placeholder.
//! * **New fields** go into the `ext` list at the end of a record, as
//!   `(id, bytes)` pairs. Readers skip ids they don't know.
//!
//! Messages themselves are encrypted by a [`ratchet::Session`]; this module
//! only defines what is inside and around them.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::crypto::ratchet::{self, AckTag, InitHeader, SessionId, SignedPrekey};
use crate::crypto::sas::SasMsg;
use crate::identity::{AddressRecord, HYBRID_SIG_LEN, IdentityBundle, IdentityPub};
use crate::util::{now_ms, random_bytes};

/// Frames of any other version are refused with [`Refusal::Version`].
pub const PROTOCOL_VERSION: u8 = 1;
/// Largest text message body (bytes of UTF-8).
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// File data per message.
pub const FILE_CHUNK_BYTES: usize = 192 * 1024;
/// Largest file that can be sent.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// Largest frame accepted from the network.
pub const MAX_FRAME_BYTES: usize = 512 * 1024;
/// Message kinds with this bit set may be dropped by versions that don't know them.
pub const IGNORABLE: u16 = 0x8000;
/// Most people in one group, its creator included.
pub const MAX_GROUP_MEMBERS: usize = 16;
/// Largest file sent to a group: every member gets their own copy.
pub const MAX_GROUP_FILE_BYTES: u64 = 25 * 1024 * 1024;
/// Longest group or member name on the wire (bytes; shown names are cut shorter).
pub const MAX_GROUP_NAME_BYTES: usize = 256;
/// [`FileOffer`] extension: the group a file was sent to (its 16-byte id).
pub const EXT_GROUP: u16 = 1;
/// [`GroupRoster`] extension: members who left of their own accord (32-byte
/// identities), so everyone words it right whichever message arrives first.
pub const ROSTER_EXT_LEFT: u16 = 1;

pub type MsgId = [u8; 16];
/// A group's id, the same for every member (chosen at random by its creator).
pub type GroupId = [u8; 16];

/// An extension field: unknown ids are skipped by readers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ext {
    pub id: u16,
    pub data: Vec<u8>,
}

fn enc<T: Serialize>(v: &T) -> Vec<u8> {
    postcard::to_stdvec(v).expect("serialisation of wire types cannot fail")
}

fn dec<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    postcard::from_bytes(b).map_err(|_| anyhow::anyhow!("malformed data"))
}

// ---- frames -----------------------------------------------------------------

mod frame_kind {
    pub const GET_BUNDLE: u16 = 1;
    pub const BUNDLE: u16 = 2;
    pub const MSG: u16 = 3;
    pub const ACK: u16 = 4;
    pub const REFUSED: u16 = 5;
}

#[derive(Serialize, Deserialize)]
struct Outer {
    v: u8,
    kind: u16,
    data: Vec<u8>,
}

/// Public keys handed to anyone who asks: identity bundle plus a signed prekey.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleReply {
    pub bundle: IdentityBundle,
    pub prekey: SignedPrekey,
    pub ext: Vec<Ext>,
}

/// One encrypted message. `init` is present until the responder has replied.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MsgFrame {
    pub sender: IdentityPub,
    pub recipient: IdentityPub,
    pub session: SessionId,
    pub init: Option<InitHeader>,
    pub msg: ratchet::Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The frame was for a different identity than the one at this address.
    WrongRecipient,
    /// The sender is not an accepted contact.
    NotAContact,
    /// Could not decrypt or parse.
    Invalid,
    /// Rate limited or out of space.
    Busy,
    /// No such session (the receiver lost or dropped it): start a new one.
    UnknownSession,
    /// Frame kind not understood.
    Unsupported,
    /// Protocol version not understood; carries the receiver's version.
    Version(u8),
    Other(u16),
}

#[derive(Serialize, Deserialize)]
struct RefusalWire {
    code: u16,
    arg: u32,
}

impl Refusal {
    fn to_wire(self) -> RefusalWire {
        let (code, arg) = match self {
            Refusal::WrongRecipient => (1, 0),
            Refusal::NotAContact => (2, 0),
            Refusal::Invalid => (3, 0),
            Refusal::Busy => (4, 0),
            Refusal::UnknownSession => (5, 0),
            Refusal::Unsupported => (6, 0),
            Refusal::Version(v) => (7, v as u32),
            Refusal::Other(c) => (c, 0),
        };
        RefusalWire { code, arg }
    }

    fn from_wire(w: RefusalWire) -> Self {
        match w.code {
            1 => Refusal::WrongRecipient,
            2 => Refusal::NotAContact,
            3 => Refusal::Invalid,
            4 => Refusal::Busy,
            5 => Refusal::UnknownSession,
            6 => Refusal::Unsupported,
            7 => Refusal::Version(w.arg.min(255) as u8),
            c => Refusal::Other(c),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// "Send me your public keys." Unauthenticated; the answer is public.
    GetBundle {
        to: IdentityPub,
    },
    Bundle(BundleReply),
    Msg(MsgFrame),
    /// Receipt for a `Msg`: proves the recipient decrypted it.
    Ack(AckTag),
    Refused(Refusal),
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    Malformed,
    UnknownKind(u16),
    Version(u8),
}

impl Frame {
    pub fn to_bytes(&self) -> Vec<u8> {
        let (kind, data) = match self {
            Frame::GetBundle { to } => (frame_kind::GET_BUNDLE, enc(to)),
            Frame::Bundle(b) => (frame_kind::BUNDLE, enc(b)),
            Frame::Msg(m) => (frame_kind::MSG, enc(m)),
            Frame::Ack(t) => (frame_kind::ACK, enc(t)),
            Frame::Refused(r) => (frame_kind::REFUSED, enc(&r.to_wire())),
        };
        enc(&Outer { v: PROTOCOL_VERSION, kind, data })
    }

    pub fn from_bytes(b: &[u8]) -> std::result::Result<Self, FrameError> {
        if b.len() > MAX_FRAME_BYTES {
            return Err(FrameError::Malformed);
        }
        let outer: Outer = postcard::from_bytes(b).map_err(|_| FrameError::Malformed)?;
        if outer.v != PROTOCOL_VERSION {
            return Err(FrameError::Version(outer.v));
        }
        let d = &outer.data;
        let bad = |_| FrameError::Malformed;
        let frame = match outer.kind {
            frame_kind::GET_BUNDLE => Frame::GetBundle { to: dec(d).map_err(bad)? },
            frame_kind::BUNDLE => Frame::Bundle(dec(d).map_err(bad)?),
            frame_kind::MSG => Frame::Msg(dec(d).map_err(bad)?),
            frame_kind::ACK => Frame::Ack(dec(d).map_err(bad)?),
            frame_kind::REFUSED => Frame::Refused(Refusal::from_wire(dec(d).map_err(bad)?)),
            k => return Err(FrameError::UnknownKind(k)),
        };
        // Keys and signatures of the wrong size are refused here; whether they
        // verify is checked where they're used.
        let well_formed = match &frame {
            Frame::Bundle(b) => b.bundle.well_formed() && b.prekey.sig.len() == HYBRID_SIG_LEN,
            Frame::Msg(m) => m.init.as_ref().is_none_or(|i| i.bundle.well_formed() && i.sig.len() == HYBRID_SIG_LEN),
            _ => true,
        };
        if !well_formed {
            return Err(FrameError::Malformed);
        }
        Ok(frame)
    }
}

// ---- envelopes (the plaintext inside a session message) ----------------------

/// What a peer says about themselves.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileInfo {
    pub bundle: IdentityBundle,
    pub addrs: Vec<AddressRecord>,
    pub name: String,
    pub ext: Vec<Ext>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileOffer {
    pub file_id: [u8; 16],
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub chunks: u32,
    pub ext: Vec<Ext>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileChunk {
    pub file_id: [u8; 16],
    pub index: u32,
    pub data: Vec<u8>,
}

/// "The rest of this file isn't coming" (from the one who sent it) or "I
/// won't take the rest" (from the one receiving it). Ignorable: a smail that
/// doesn't know it just acknowledges it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileCancel {
    /// The id in the file's offer.
    pub file_id: [u8; 16],
    /// Whether the one cancelling sent the file.
    pub by_sender: bool,
    pub ext: Vec<Ext>,
}

impl FileOffer {
    /// The group this file was sent to, if any.
    pub fn group(&self) -> Option<GroupId> {
        self.ext.iter().find(|e| e.id == EXT_GROUP).and_then(|e| e.data.as_slice().try_into().ok())
    }
}

/// "Join my group": what an invitee sees before deciding. No addresses or keys
/// of the members are in it; those come with the member list once they join.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupInvite {
    pub gid: GroupId,
    pub name: String,
    pub version: u64,
    pub member_names: Vec<String>,
    pub ext: Vec<Ext>,
}

/// Just a group id (joining, leaving).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupRef {
    pub gid: GroupId,
    pub ext: Vec<Ext>,
}

/// One member as the creator lists them: enough to reach and talk to them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupMemberInfo {
    pub identity: IdentityPub,
    pub name: String,
    pub bundle: Option<IdentityBundle>,
    pub addrs: Vec<AddressRecord>,
    pub ext: Vec<Ext>,
}

/// The member list, from the group's creator. A higher `version` replaces a lower one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupRoster {
    pub gid: GroupId,
    pub name: String,
    pub admin: IdentityPub,
    pub version: u64,
    pub members: Vec<GroupMemberInfo>,
    pub ext: Vec<Ext>,
}

/// A message to a group (sent to each member separately).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupText {
    pub gid: GroupId,
    pub text: String,
    pub ext: Vec<Ext>,
}

pub fn chunk_count(size: u64) -> u32 {
    size.div_ceil(FILE_CHUNK_BYTES as u64).max(1) as u32
}

mod body_kind {
    pub const TEXT: u16 = 1;
    pub const CONTACT_REQUEST: u16 = 2;
    pub const CONTACT_ACCEPT: u16 = 3;
    pub const PROFILE: u16 = 4;
    pub const SAS: u16 = 5;
    pub const FILE_OFFER: u16 = 6;
    pub const FILE_CHUNK: u16 = 7;
    pub const GROUP_INVITE: u16 = 8;
    pub const GROUP_JOIN: u16 = 9;
    pub const GROUP_ROSTER: u16 = 10;
    pub const GROUP_TEXT: u16 = 11;
    pub const GROUP_LEAVE: u16 = 12;
    pub const OFFLINE: u16 = super::IGNORABLE | 1;
    pub const FILE_CANCEL: u16 = super::IGNORABLE | 2;
    pub const CONTACT_REMOVED: u16 = super::IGNORABLE | 3;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Text {
        text: String,
    },
    ContactRequest(ProfileInfo),
    ContactAccept(ProfileInfo),
    /// Presence + profile refresh (addresses, name, keys).
    Profile(ProfileInfo),
    Sas(SasMsg),
    FileOffer(FileOffer),
    FileChunk(FileChunk),
    FileCancel(FileCancel),
    /// "I'm closing smail" (lets contacts show us offline right away).
    Offline,
    /// "I removed you from my contacts" (or withdrew my request).
    ContactRemoved,
    GroupInvite(GroupInvite),
    GroupJoin(GroupRef),
    GroupRoster(GroupRoster),
    GroupText(GroupText),
    GroupLeave(GroupRef),
    /// A kind this version doesn't know.
    Unknown {
        kind: u16,
    },
}

impl Body {
    pub fn is_ignorable_unknown(&self) -> bool {
        matches!(self, Body::Unknown { kind } if kind & IGNORABLE != 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub msg_id: MsgId,
    pub ts: u64,
    pub body: Body,
    pub ext: Vec<Ext>,
}

#[derive(Serialize, Deserialize)]
struct EnvelopeWire {
    msg_id: MsgId,
    ts: u64,
    kind: u16,
    data: Vec<u8>,
    ext: Vec<Ext>,
}

impl Envelope {
    pub fn new(body: Body) -> Self {
        Self::with_id(random_bytes(), body)
    }

    pub fn with_id(msg_id: MsgId, body: Body) -> Self {
        Self { msg_id, ts: now_ms(), body, ext: Vec::new() }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        validate(&self.body)?;
        let (kind, data) = match &self.body {
            Body::Text { text } => (body_kind::TEXT, enc(text)),
            Body::ContactRequest(p) => (body_kind::CONTACT_REQUEST, enc(p)),
            Body::ContactAccept(p) => (body_kind::CONTACT_ACCEPT, enc(p)),
            Body::Profile(p) => (body_kind::PROFILE, enc(p)),
            Body::Sas(m) => (body_kind::SAS, enc(m)),
            Body::FileOffer(f) => (body_kind::FILE_OFFER, enc(f)),
            Body::FileChunk(c) => (body_kind::FILE_CHUNK, enc(c)),
            Body::FileCancel(c) => (body_kind::FILE_CANCEL, enc(c)),
            Body::Offline => (body_kind::OFFLINE, Vec::new()),
            Body::ContactRemoved => (body_kind::CONTACT_REMOVED, Vec::new()),
            Body::GroupInvite(g) => (body_kind::GROUP_INVITE, enc(g)),
            Body::GroupJoin(g) => (body_kind::GROUP_JOIN, enc(g)),
            Body::GroupRoster(g) => (body_kind::GROUP_ROSTER, enc(g)),
            Body::GroupText(g) => (body_kind::GROUP_TEXT, enc(g)),
            Body::GroupLeave(g) => (body_kind::GROUP_LEAVE, enc(g)),
            Body::Unknown { .. } => bail!("cannot send an unknown message kind"),
        };
        Ok(enc(&EnvelopeWire { msg_id: self.msg_id, ts: self.ts, kind, data, ext: self.ext.clone() }))
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let w: EnvelopeWire = dec(b)?;
        let d = &w.data;
        let body = match w.kind {
            body_kind::TEXT => Body::Text { text: dec(d)? },
            body_kind::CONTACT_REQUEST => Body::ContactRequest(dec(d)?),
            body_kind::CONTACT_ACCEPT => Body::ContactAccept(dec(d)?),
            body_kind::PROFILE => Body::Profile(dec(d)?),
            body_kind::SAS => Body::Sas(dec(d)?),
            body_kind::FILE_OFFER => Body::FileOffer(dec(d)?),
            body_kind::FILE_CHUNK => Body::FileChunk(dec(d)?),
            body_kind::FILE_CANCEL => Body::FileCancel(dec(d)?),
            body_kind::OFFLINE => Body::Offline,
            body_kind::CONTACT_REMOVED => Body::ContactRemoved,
            body_kind::GROUP_INVITE => Body::GroupInvite(dec(d)?),
            body_kind::GROUP_JOIN => Body::GroupJoin(dec(d)?),
            body_kind::GROUP_ROSTER => Body::GroupRoster(dec(d)?),
            body_kind::GROUP_TEXT => Body::GroupText(dec(d)?),
            body_kind::GROUP_LEAVE => Body::GroupLeave(dec(d)?),
            kind => Body::Unknown { kind },
        };
        validate(&body)?;
        Ok(Self { msg_id: w.msg_id, ts: w.ts, body, ext: w.ext })
    }
}

fn validate(body: &Body) -> Result<()> {
    match body {
        Body::Text { text } if text.len() > MAX_TEXT_BYTES => {
            bail!("message too long ({} bytes, max {})", text.len(), MAX_TEXT_BYTES)
        }
        Body::FileOffer(f) => {
            if f.size > MAX_FILE_BYTES || f.name.len() > MAX_FILE_NAME_BYTES || f.chunks != chunk_count(f.size) {
                bail!("invalid file offer");
            }
            if f.group().is_some() && f.size > MAX_GROUP_FILE_BYTES {
                bail!("file too large for a group");
            }
        }
        Body::FileChunk(c) if c.data.len() > FILE_CHUNK_BYTES => bail!("file chunk too large"),
        Body::GroupText(g) if g.text.len() > MAX_TEXT_BYTES => {
            bail!("message too long ({} bytes, max {})", g.text.len(), MAX_TEXT_BYTES)
        }
        Body::GroupInvite(g)
            if g.name.len() > MAX_GROUP_NAME_BYTES
                || g.member_names.len() > MAX_GROUP_MEMBERS
                || g.member_names.iter().any(|n| n.len() > MAX_GROUP_NAME_BYTES) =>
        {
            bail!("invalid group invite")
        }
        Body::GroupRoster(g)
            if g.name.len() > MAX_GROUP_NAME_BYTES
                || g.members.is_empty()
                || g.members.len() > MAX_GROUP_MEMBERS
                || g.members.iter().any(|m| {
                    m.name.len() > MAX_GROUP_NAME_BYTES || m.bundle.as_ref().is_some_and(|b| !b.well_formed())
                }) =>
        {
            bail!("invalid group member list")
        }
        Body::ContactRequest(p) | Body::ContactAccept(p) | Body::Profile(p) if !p.bundle.well_formed() => {
            bail!("malformed identity bundle")
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn frames_roundtrip() {
        let id = Identity::generate();
        for f in [
            Frame::GetBundle { to: id.public() },
            Frame::Ack([7; 16]),
            Frame::Refused(Refusal::UnknownSession),
            Frame::Refused(Refusal::Version(9)),
            Frame::Refused(Refusal::Other(4242)),
        ] {
            assert_eq!(Frame::from_bytes(&f.to_bytes()).unwrap(), f);
        }
    }

    #[test]
    fn unknown_frame_kinds_and_versions_are_reported() {
        let future = enc(&Outer { v: PROTOCOL_VERSION, kind: 99, data: vec![1, 2, 3] });
        assert_eq!(Frame::from_bytes(&future), Err(FrameError::UnknownKind(99)));
        for v in [0, 2, 9] {
            let other = enc(&Outer { v, kind: frame_kind::ACK, data: enc(&[0u8; 16]) });
            assert_eq!(Frame::from_bytes(&other), Err(FrameError::Version(v)));
        }
        assert_eq!(Frame::from_bytes(b"\xff\xff\xff"), Err(FrameError::Malformed));
    }

    #[test]
    fn unknown_message_kinds_and_extensions_are_tolerated() {
        // A future version sends kind 40 (shown as unsupported) and an ignorable
        // kind, both with extension fields this version doesn't know.
        for (kind, ignorable) in [(40u16, false), (IGNORABLE | 40, true)] {
            let w = EnvelopeWire {
                msg_id: [1; 16],
                ts: 5,
                kind,
                data: vec![9; 10],
                ext: vec![Ext { id: 777, data: vec![1] }],
            };
            let env = Envelope::from_bytes(&enc(&w)).unwrap();
            assert_eq!(env.body, Body::Unknown { kind });
            assert_eq!(env.body.is_ignorable_unknown(), ignorable);
        }
        // Known kinds round-trip, extensions included.
        let mut env = Envelope::new(Body::Text { text: "hi".into() });
        env.ext.push(Ext { id: 3, data: vec![4, 5] });
        assert_eq!(Envelope::from_bytes(&env.to_bytes().unwrap()).unwrap(), env);
        // A cancelled file and a removal are ignorable.
        for body in
            [Body::FileCancel(FileCancel { file_id: [2; 16], by_sender: true, ext: vec![] }), Body::ContactRemoved]
        {
            let env = Envelope::new(body);
            let bytes = env.to_bytes().unwrap();
            assert_eq!(Envelope::from_bytes(&bytes).unwrap(), env);
            let w: EnvelopeWire = dec(&bytes).unwrap();
            assert!(w.kind & IGNORABLE != 0);
        }
    }

    #[test]
    fn group_messages_roundtrip_and_are_limited() {
        let id = Identity::generate();
        let member = |name: &str| GroupMemberInfo {
            identity: id.public(),
            name: name.into(),
            bundle: Some(id.bundle().clone()),
            addrs: vec![],
            ext: vec![],
        };
        let roster = |n: usize| GroupRoster {
            gid: [3; 16],
            name: "Trip".into(),
            admin: id.public(),
            version: 2,
            members: (0..n).map(|i| member(&format!("m{i}"))).collect(),
            ext: vec![],
        };
        for body in [
            Body::GroupInvite(GroupInvite {
                gid: [1; 16],
                name: "Trip".into(),
                version: 1,
                member_names: vec!["Alice".into(), "Bob".into()],
                ext: vec![],
            }),
            Body::GroupJoin(GroupRef { gid: [1; 16], ext: vec![] }),
            Body::GroupLeave(GroupRef { gid: [1; 16], ext: vec![Ext { id: 5, data: vec![1] }] }),
            Body::GroupText(GroupText { gid: [1; 16], text: "hi all".into(), ext: vec![] }),
            Body::GroupRoster(roster(3)),
        ] {
            let env = Envelope::new(body);
            assert_eq!(Envelope::from_bytes(&env.to_bytes().unwrap()).unwrap(), env);
        }
        assert!(Envelope::new(Body::GroupRoster(roster(MAX_GROUP_MEMBERS))).to_bytes().is_ok());
        assert!(Envelope::new(Body::GroupRoster(roster(MAX_GROUP_MEMBERS + 1))).to_bytes().is_err());
        assert!(Envelope::new(Body::GroupRoster(roster(0))).to_bytes().is_err());
        let long = GroupText { gid: [1; 16], text: "x".repeat(MAX_TEXT_BYTES + 1), ext: vec![] };
        assert!(Envelope::new(Body::GroupText(long)).to_bytes().is_err());
        let invite = GroupInvite {
            gid: [1; 16],
            name: "x".repeat(MAX_GROUP_NAME_BYTES + 1),
            version: 1,
            member_names: vec![],
            ext: vec![],
        };
        assert!(Envelope::new(Body::GroupInvite(invite)).to_bytes().is_err());
    }

    #[test]
    fn keys_and_signatures_of_the_wrong_size_are_refused() {
        let id = Identity::generate();
        let profile = |bundle: IdentityBundle| ProfileInfo { bundle, addrs: vec![], name: "A".into(), ext: vec![] };
        let ok = Envelope::new(Body::Profile(profile(id.bundle().clone())));
        assert!(Envelope::from_bytes(&ok.to_bytes().unwrap()).is_ok());
        let mut short_key = id.bundle().clone();
        short_key.pq_pub.pop();
        let mut classical_only = id.bundle().clone();
        classical_only.sig.truncate(64);
        for bad in [short_key.clone(), classical_only.clone()] {
            for body in [Body::Profile(profile(bad.clone())), Body::ContactRequest(profile(bad.clone()))] {
                assert!(Envelope::new(body).to_bytes().is_err());
            }
            let member = GroupMemberInfo {
                identity: id.public(),
                name: "A".into(),
                bundle: Some(bad),
                addrs: vec![],
                ext: vec![],
            };
            let roster = GroupRoster {
                gid: [3; 16],
                name: "T".into(),
                admin: id.public(),
                version: 1,
                members: vec![member],
                ext: vec![],
            };
            assert!(Envelope::new(Body::GroupRoster(roster)).to_bytes().is_err());
        }
        // The same in frames: a key reply, and the handshake of a first message.
        let prekey = ratchet::PrekeySecret::generate(1, 1).sign(&id);
        let reply = |bundle: IdentityBundle| Frame::Bundle(BundleReply { bundle, prekey: prekey.clone(), ext: vec![] });
        assert!(Frame::from_bytes(&reply(id.bundle().clone()).to_bytes()).is_ok());
        assert_eq!(Frame::from_bytes(&reply(short_key).to_bytes()), Err(FrameError::Malformed));
        assert_eq!(Frame::from_bytes(&reply(classical_only).to_bytes()), Err(FrameError::Malformed));
        let bob = Identity::generate();
        let mut s = ratchet::Session::initiate(&id, bob.bundle(), &ratchet::PrekeySecret::generate(2, 1).sign(&bob), 1)
            .unwrap();
        let (msg, _) = s.encrypt(b"hi").unwrap();
        let mut m = MsgFrame { sender: id.public(), recipient: bob.public(), session: s.id, init: s.init.clone(), msg };
        assert!(Frame::from_bytes(&Frame::Msg(m.clone()).to_bytes()).is_ok());
        m.init.as_mut().unwrap().sig.truncate(64);
        assert_eq!(Frame::from_bytes(&Frame::Msg(m).to_bytes()), Err(FrameError::Malformed));
    }

    /// What post-quantum signatures cost on the wire (DESIGN.md quotes these).
    #[test]
    fn sizes_stay_reasonable() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let prekey = ratchet::PrekeySecret::generate(1, 1).sign(&bob);
        let reply = Frame::Bundle(BundleReply { bundle: bob.bundle().clone(), prekey: prekey.clone(), ext: vec![] });
        let reply = reply.to_bytes().len();
        let mut s = ratchet::Session::initiate(&alice, bob.bundle(), &prekey, 1).unwrap();
        let (msg, _) = s.encrypt(b"hi").unwrap();
        let first =
            MsgFrame { sender: alice.public(), recipient: bob.public(), session: s.id, init: s.init.clone(), msg };
        let later = MsgFrame { init: None, ..first.clone() };
        let (first, later) = (Frame::Msg(first).to_bytes().len(), Frame::Msg(later).to_bytes().len());
        let member = GroupMemberInfo {
            identity: alice.public(),
            name: "x".repeat(MAX_GROUP_NAME_BYTES),
            bundle: Some(alice.bundle().clone()),
            addrs: vec![alice.sign_address("iroh", vec![0; 64], 1), alice.sign_address("tor", vec![0; 64], 1)],
            ext: vec![],
        };
        let roster = GroupRoster {
            gid: [3; 16],
            name: "Trip".into(),
            admin: alice.public(),
            version: 1,
            members: vec![member; MAX_GROUP_MEMBERS],
            ext: vec![],
        };
        let roster = Envelope::new(Body::GroupRoster(roster)).to_bytes().unwrap().len();
        println!("key reply {reply}, first message +{}, member list of {MAX_GROUP_MEMBERS} {roster}", first - later);
        assert!(reply < 11 * 1024, "key reply {reply}");
        assert!(first - later < 10 * 1024, "init header {}", first - later);
        assert!(roster < 100 * 1024, "member list {roster}");
    }

    #[test]
    fn a_full_member_list_fits_in_a_frame() {
        let people: Vec<Identity> = (0..MAX_GROUP_MEMBERS).map(|_| Identity::generate()).collect();
        let roster = GroupRoster {
            gid: [3; 16],
            name: "x".repeat(MAX_GROUP_NAME_BYTES),
            admin: people[0].public(),
            version: 1,
            members: people
                .iter()
                .map(|p| GroupMemberInfo {
                    identity: p.public(),
                    name: "x".repeat(MAX_GROUP_NAME_BYTES),
                    bundle: Some(p.bundle().clone()),
                    addrs: vec![],
                    ext: vec![],
                })
                .collect(),
            ext: vec![],
        };
        let bytes = Envelope::new(Body::GroupRoster(roster)).to_bytes().unwrap();
        // Plus encryption and a first message's handshake, well under the limit.
        assert!(bytes.len() + 16 * 1024 < MAX_FRAME_BYTES, "{} bytes", bytes.len());
    }

    #[test]
    fn limits_are_enforced() {
        let long = Envelope::new(Body::Text { text: "x".repeat(MAX_TEXT_BYTES + 1) });
        assert!(long.to_bytes().is_err());
        let chunk = Envelope::new(Body::FileChunk(FileChunk {
            file_id: [0; 16],
            index: 0,
            data: vec![0; FILE_CHUNK_BYTES + 1],
        }));
        assert!(chunk.to_bytes().is_err());
        let offer = |size, chunks| {
            Envelope::new(Body::FileOffer(FileOffer {
                file_id: [0; 16],
                name: "a.txt".into(),
                size,
                sha256: [0; 32],
                chunks,
                ext: vec![],
            }))
        };
        assert!(offer(10, 1).to_bytes().is_ok());
        assert!(offer(10, 2).to_bytes().is_err());
        assert!(offer(MAX_FILE_BYTES + 1, chunk_count(MAX_FILE_BYTES + 1)).to_bytes().is_err());
        let group_offer = |size| {
            let mut o = FileOffer {
                file_id: [0; 16],
                name: "a.bin".into(),
                size,
                sha256: [0; 32],
                chunks: chunk_count(size),
                ext: vec![Ext { id: EXT_GROUP, data: vec![7; 16] }],
            };
            assert_eq!(o.group(), Some([7; 16]));
            o.ext.push(Ext { id: 99, data: vec![] });
            Envelope::new(Body::FileOffer(o))
        };
        assert!(group_offer(MAX_GROUP_FILE_BYTES).to_bytes().is_ok());
        assert!(group_offer(MAX_GROUP_FILE_BYTES + 1).to_bytes().is_err());
        assert_eq!(chunk_count(0), 1);
        assert_eq!(chunk_count(FILE_CHUNK_BYTES as u64), 1);
        assert_eq!(chunk_count(FILE_CHUNK_BYTES as u64 + 1), 2);
    }
}
