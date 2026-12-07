//! Live contact verification: a Short Authentication String with commit/reveal.
//!
//! The ephemeral key exchange and HKDF/MAC come from `vodozemac::sas` (audited;
//! the same construction Matrix uses for emoji verification). The message flow
//! follows Matrix `m.sas.v1`:
//!
//! ```text
//!  Initiator                         Responder
//!  Start{txn}                  ──▶
//!                              ◀──   Accept{txn, commitment = H(R_key ‖ txn ‖ ids)}
//!  Key{I_key}                  ──▶
//!                              ◀──   Key{R_key}
//!  check commitment; both derive the same 5 words and show them
//!  Mac{MAC(own identity)}      ◀─▶   Mac{MAC(own identity)}   (after each user confirms)
//! ```
//!
//! Because the responder commits to its key before seeing the initiator's, a
//! man-in-the-middle cannot search for colliding words: each attempt is one live
//! guess with a 2^-55 chance, and a failed guess is visible to both users.
//!
//! The words and MACs also cover both people's post-quantum key fingerprints:
//! each side's own, and the one the other side's `Key` message came with (the
//! session that carried it was authenticated by that key). Matching words so
//! confirm the post-quantum keys too, which is how a changed one gets trusted.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use vodozemac::{
    Curve25519PublicKey,
    sas::{EstablishedSas, Mac, Sas},
};

use crate::crypto::sha256;
use crate::identity::IdentityPub;
use crate::util::random_bytes;

/// Number of words shown to the user (11 bits each from the BIP39 list = 55 bits).
pub const SAS_WORDS: usize = 5;
const SAS_BYTES: usize = 7;

pub type TxnId = [u8; 16];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CancelReason {
    /// A user said the words did not match.
    Mismatch,
    /// A user closed the verification.
    UserCancelled,
    /// The responder's key did not match its commitment (active attack or bug).
    CommitmentMismatch,
    /// The peer's MAC did not verify.
    MacMismatch,
    Timeout,
    /// A message arrived out of order.
    Unexpected,
    /// The peer's ephemeral key was invalid.
    BadKey,
}

impl CancelReason {
    /// Whether this outcome suggests an attack rather than an ordinary cancel.
    pub fn is_security_failure(self) -> bool {
        matches!(self, Self::Mismatch | Self::CommitmentMismatch | Self::MacMismatch | Self::BadKey)
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Mismatch => tr!("the words did not match"),
            Self::UserCancelled => tr!("verification was cancelled"),
            Self::CommitmentMismatch => tr!("the other side changed its key mid-check"),
            Self::MacMismatch => tr!("the final confirmation did not verify"),
            Self::Timeout => tr!("verification timed out"),
            Self::Unexpected => tr!("verification got out of step"),
            Self::BadKey => tr!("the other side sent an invalid key"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SasMsg {
    Start { txn: TxnId },
    Accept { txn: TxnId, commitment: [u8; 32] },
    Key { txn: TxnId, key: [u8; 32] },
    Mac { txn: TxnId, mac: Vec<u8> },
    Cancel { txn: TxnId, reason: CancelReason },
}

impl SasMsg {
    pub fn txn(&self) -> TxnId {
        match self {
            SasMsg::Start { txn }
            | SasMsg::Accept { txn, .. }
            | SasMsg::Key { txn, .. }
            | SasMsg::Mac { txn, .. }
            | SasMsg::Cancel { txn, .. } => *txn,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    WaitingAccept,
    WaitingKey,
    /// Words are ready for the users to compare.
    ShowWords,
    /// We confirmed; waiting for the peer to confirm.
    Confirmed,
    /// Both confirmed and MACs verified: the contact is verified.
    Done,
    Cancelled(CancelReason),
}

pub struct SasSession {
    pub txn: TxnId,
    pub role: Role,
    me: IdentityPub,
    peer: IdentityPub,
    my_pq: [u8; 32],
    /// The post-quantum key the peer's `Key` message came with.
    peer_pq: Option<[u8; 32]>,
    sas: Option<Sas>,
    my_key: [u8; 32],
    commitment: Option<[u8; 32]>,
    established: Option<EstablishedSas>,
    words: Option<Vec<&'static str>>,
    local_confirmed: bool,
    peer_mac: Option<Vec<u8>>,
    pub phase: Phase,
}

impl std::fmt::Debug for SasSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SasSession")
            .field("role", &self.role)
            .field("peer", &self.peer)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

fn commitment(responder_key: &[u8; 32], txn: &TxnId, initiator: &IdentityPub, responder: &IdentityPub) -> [u8; 32] {
    sha256(&[b"smail/sas-commit", responder_key, txn, initiator.as_bytes(), responder.as_bytes()])
}

/// Someone in the exchange: identity key and post-quantum key fingerprint.
type Party<'a> = (&'a IdentityPub, &'a [u8; 32]);

fn sas_info(txn: &TxnId, initiator: Party, i_key: &[u8; 32], responder: Party, r_key: &[u8; 32]) -> String {
    format!(
        "SMAIL_SAS|{}|{}|{}|{}|{}|{}|{}",
        hex::encode(initiator.0.as_bytes()),
        hex::encode(initiator.1),
        hex::encode(i_key),
        hex::encode(responder.0.as_bytes()),
        hex::encode(responder.1),
        hex::encode(r_key),
        hex::encode(txn)
    )
}

fn mac_info(txn: &TxnId, sender: Party, receiver: Party) -> String {
    format!(
        "SMAIL_SAS_MAC|{}|{}|{}|{}|{}",
        hex::encode(sender.0.as_bytes()),
        hex::encode(sender.1),
        hex::encode(receiver.0.as_bytes()),
        hex::encode(receiver.1),
        hex::encode(txn)
    )
}

/// Map SAS bytes to words: consecutive 11-bit big-endian groups index the
/// BIP39 English list (chosen because its first four letters are unique, which
/// makes words easy to tell apart when read aloud).
pub fn words_from_bytes(bytes: &[u8]) -> Vec<&'static str> {
    let list = bip39::Language::English.word_list();
    let mut acc: u64 = 0;
    for b in bytes.iter().take(SAS_BYTES) {
        acc = (acc << 8) | *b as u64;
    }
    let total_bits = SAS_BYTES * 8;
    (0..SAS_WORDS)
        .map(|i| {
            let shift = total_bits - 11 * (i + 1);
            list[((acc >> shift) & 0x7ff) as usize]
        })
        .collect()
}

impl SasSession {
    /// Begin verification with `peer`; `my_pq` is our own post-quantum key's
    /// fingerprint. Send the returned message.
    pub fn start(me: IdentityPub, my_pq: [u8; 32], peer: IdentityPub) -> (Self, SasMsg) {
        let txn = random_bytes();
        let s = Self::new(txn, Role::Initiator, me, my_pq, peer, Phase::WaitingAccept);
        (s, SasMsg::Start { txn })
    }

    /// Respond to a peer's `Start`. Send the returned `Accept`.
    pub fn respond(me: IdentityPub, my_pq: [u8; 32], peer: IdentityPub, txn: TxnId) -> (Self, SasMsg) {
        let mut s = Self::new(txn, Role::Responder, me, my_pq, peer, Phase::WaitingKey);
        let c = commitment(&s.my_key, &txn, &peer, &me);
        s.commitment = Some(c);
        (s, SasMsg::Accept { txn, commitment: c })
    }

    fn new(txn: TxnId, role: Role, me: IdentityPub, my_pq: [u8; 32], peer: IdentityPub, phase: Phase) -> Self {
        let sas = Sas::new();
        let my_key = sas.public_key().to_bytes();
        Self {
            txn,
            role,
            me,
            peer,
            my_pq,
            peer_pq: None,
            sas: Some(sas),
            my_key,
            commitment: None,
            established: None,
            words: None,
            local_confirmed: false,
            peer_mac: None,
            phase,
        }
    }

    pub fn peer(&self) -> IdentityPub {
        self.peer
    }

    /// The peer's post-quantum key fingerprint these words are for (once known).
    /// After [`Phase::Done`], it's confirmed.
    pub fn peer_pq(&self) -> Option<[u8; 32]> {
        self.peer_pq
    }

    pub fn words(&self) -> Option<&[&'static str]> {
        self.words.as_deref()
    }

    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Abort locally and produce a `Cancel` for the peer.
    pub fn cancel(&mut self, reason: CancelReason) -> Option<SasMsg> {
        if matches!(self.phase, Phase::Done | Phase::Cancelled(_)) {
            return None;
        }
        self.phase = Phase::Cancelled(reason);
        Some(SasMsg::Cancel { txn: self.txn, reason })
    }

    fn establish(&mut self, their_key: [u8; 32], their_pq: [u8; 32]) -> Result<(), CancelReason> {
        let sas = self.sas.take().ok_or(CancelReason::Unexpected)?;
        let est = sas.diffie_hellman(Curve25519PublicKey::from_bytes(their_key)).map_err(|_| CancelReason::BadKey)?;
        self.peer_pq = Some(their_pq);
        let me = (&self.me, &self.my_pq);
        let them = (&self.peer, &their_pq);
        let (i, ik, r, rk) = match self.role {
            Role::Initiator => (me, &self.my_key, them, &their_key),
            Role::Responder => (them, &their_key, me, &self.my_key),
        };
        let info = sas_info(&self.txn, i, ik, r, rk);
        let bytes = est.bytes_raw(&info, SAS_BYTES).map_err(|_| CancelReason::Unexpected)?;
        self.words = Some(words_from_bytes(&bytes));
        self.established = Some(est);
        self.phase = Phase::ShowWords;
        Ok(())
    }

    /// Handle a message from the peer, which came on a session authenticated by
    /// the post-quantum key `their_pq`. Returns at most one message to send back.
    pub fn handle(&mut self, msg: SasMsg, their_pq: [u8; 32]) -> Option<SasMsg> {
        if msg.txn() != self.txn || matches!(self.phase, Phase::Done | Phase::Cancelled(_)) {
            return None;
        }
        let result: Result<Option<SasMsg>, CancelReason> = match (self.role, self.phase, msg) {
            (_, _, SasMsg::Cancel { reason, .. }) => {
                self.phase = Phase::Cancelled(reason);
                return None;
            }
            (Role::Initiator, Phase::WaitingAccept, SasMsg::Accept { commitment, .. }) => {
                self.commitment = Some(commitment);
                self.phase = Phase::WaitingKey;
                Ok(Some(SasMsg::Key { txn: self.txn, key: self.my_key }))
            }
            (Role::Responder, Phase::WaitingKey, SasMsg::Key { key, .. }) => {
                let mine = self.my_key;
                self.establish(key, their_pq).map(|_| Some(SasMsg::Key { txn: self.txn, key: mine }))
            }
            (Role::Initiator, Phase::WaitingKey, SasMsg::Key { key, .. }) => {
                let expected = commitment(&key, &self.txn, &self.me, &self.peer);
                if Some(expected) != self.commitment {
                    Err(CancelReason::CommitmentMismatch)
                } else {
                    self.establish(key, their_pq).map(|_| None)
                }
            }
            (_, Phase::ShowWords | Phase::Confirmed, SasMsg::Mac { mac, .. }) => {
                self.peer_mac = Some(mac);
                self.try_finish().map(|_| None)
            }
            _ => Err(CancelReason::Unexpected),
        };
        match result {
            Ok(out) => out,
            Err(reason) => self.cancel(reason),
        }
    }

    /// The local user says the words match. Returns the `Mac` to send.
    pub fn confirm(&mut self) -> Option<SasMsg> {
        if self.phase != Phase::ShowWords {
            return None;
        }
        let est = self.established.as_ref()?;
        let peer_pq = self.peer_pq?;
        let mac = est
            .calculate_mac(
                &hex::encode(self.me.as_bytes()),
                &mac_info(&self.txn, (&self.me, &self.my_pq), (&self.peer, &peer_pq)),
            )
            .as_bytes()
            .to_vec();
        self.local_confirmed = true;
        self.phase = Phase::Confirmed;
        let out = SasMsg::Mac { txn: self.txn, mac };
        if let Err(reason) = self.try_finish() {
            // Send our MAC anyway is pointless; report the failure instead.
            return self.cancel(reason);
        }
        Some(out)
    }

    fn try_finish(&mut self) -> Result<(), CancelReason> {
        if !self.local_confirmed {
            return Ok(());
        }
        let Some(mac) = &self.peer_mac else { return Ok(()) };
        let est = self.established.as_ref().ok_or(CancelReason::Unexpected)?;
        let peer_pq = self.peer_pq.ok_or(CancelReason::Unexpected)?;
        est.verify_mac(
            &hex::encode(self.peer.as_bytes()),
            &mac_info(&self.txn, (&self.peer, &peer_pq), (&self.me, &self.my_pq)),
            &Mac::from_slice(mac),
        )
        .map_err(|_| CancelReason::MacMismatch)?;
        self.phase = Phase::Done;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    /// Someone: identity key and post-quantum key fingerprint.
    fn someone() -> (IdentityPub, [u8; 32]) {
        let id = Identity::generate();
        (id.public(), id.pq_fp())
    }

    /// Drive an exchange between `a` and `b` up to the words. `a_sees` is the
    /// post-quantum key `a`'s sessions with `b` were made with (normally
    /// `b`'s own), and the other way round.
    fn run_seeing(
        a: (IdentityPub, [u8; 32]),
        b: (IdentityPub, [u8; 32]),
        a_sees: [u8; 32],
        b_sees: [u8; 32],
    ) -> (SasSession, SasSession) {
        let (mut i, start) = SasSession::start(a.0, a.1, b.0);
        let SasMsg::Start { txn } = start else { panic!() };
        let (mut r, accept) = SasSession::respond(b.0, b.1, a.0, txn);
        let key_i = i.handle(accept, a_sees).expect("initiator sends key");
        let key_r = r.handle(key_i, b_sees).expect("responder sends key");
        assert!(i.handle(key_r, a_sees).is_none());
        (i, r)
    }

    fn run(a: (IdentityPub, [u8; 32]), b: (IdentityPub, [u8; 32])) -> (SasSession, SasSession) {
        run_seeing(a, b, b.1, a.1)
    }

    #[test]
    fn honest_parties_see_same_words_and_finish() {
        let (a, b) = (someone(), someone());
        let (mut i, mut r) = run(a, b);
        assert_eq!(i.phase, Phase::ShowWords);
        assert_eq!(i.words().unwrap().len(), SAS_WORDS);
        assert_eq!(i.words(), r.words());

        let mac_i = i.confirm().unwrap();
        let mac_r = r.confirm().unwrap();
        assert!(r.handle(mac_i, a.1).is_none());
        assert!(i.handle(mac_r, b.1).is_none());
        assert!(i.is_done() && r.is_done());
        // What each side now knows to be the other's post-quantum key.
        assert_eq!((i.peer_pq(), r.peer_pq()), (Some(b.1), Some(a.1)));
    }

    #[test]
    fn mitm_sees_different_words() {
        // Alice thinks M1 is Bob; Bob thinks M2 is Alice. Two separate sessions.
        let (alice, bob, m1, m2) = (someone(), someone(), someone(), someone());
        let (alice_side, _) = run(alice, m1);
        let (_, bob_side) = run(m2, bob);
        assert_ne!(alice_side.words(), bob_side.words());
    }

    /// Someone able to forge classical signatures stands in for Bob with Bob's
    /// identity key but their own post-quantum key, and passes the SAS keys
    /// through unchanged: the words still differ.
    #[test]
    fn a_different_post_quantum_key_changes_the_words() {
        let (alice, bob) = (someone(), someone());
        let (_, fake_pq) = someone();
        let (i, r) = run_seeing(alice, bob, fake_pq, alice.1);
        assert_ne!(i.words(), r.words());
        // Even if both users wrongly confirmed, the MACs don't check out.
        let (mut i, mut r) = run_seeing(alice, bob, fake_pq, alice.1);
        let mac_i = i.confirm().unwrap();
        let mac_r = r.confirm().unwrap();
        assert!(matches!(r.handle(mac_i, alice.1), Some(SasMsg::Cancel { reason: CancelReason::MacMismatch, .. })));
        assert!(matches!(i.handle(mac_r, fake_pq), Some(SasMsg::Cancel { reason: CancelReason::MacMismatch, .. })));
        assert!(!i.is_done() && !r.is_done());
    }

    #[test]
    fn responder_cannot_change_key_after_committing() {
        let (a, b) = (someone(), someone());
        let (mut i, start) = SasSession::start(a.0, a.1, b.0);
        let (_r, accept) = SasSession::respond(b.0, b.1, a.0, start.txn());
        let _ = i.handle(accept, b.1);
        // An attacker substitutes a different responder key.
        let fake = Sas::new().public_key().to_bytes();
        let out = i.handle(SasMsg::Key { txn: i.txn, key: fake }, b.1);
        assert!(matches!(out, Some(SasMsg::Cancel { reason: CancelReason::CommitmentMismatch, .. })));
        assert_eq!(i.phase, Phase::Cancelled(CancelReason::CommitmentMismatch));
    }

    #[test]
    fn forged_mac_fails() {
        let (a, b) = (someone(), someone());
        let (mut i, mut r) = run(a, b);
        let _ = r.confirm();
        let _ = i.confirm();
        let out = i.handle(SasMsg::Mac { txn: i.txn, mac: vec![0u8; 32] }, b.1);
        assert!(matches!(out, Some(SasMsg::Cancel { reason: CancelReason::MacMismatch, .. })));
    }

    #[test]
    fn out_of_order_cancels() {
        let (a, b) = (someone(), someone());
        let (mut i, start) = SasSession::start(a.0, a.1, b.0);
        let out = i.handle(SasMsg::Mac { txn: start.txn(), mac: vec![] }, b.1);
        assert!(matches!(out, Some(SasMsg::Cancel { reason: CancelReason::Unexpected, .. })));
    }

    #[test]
    fn words_mapping_is_stable() {
        let w = words_from_bytes(&[0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(w, vec!["abandon"; 5]);
        let w = words_from_bytes(&[0xff; 7]);
        assert_eq!(w, vec!["zoo"; 5]);
    }
}
