//! End-to-end sessions: a hybrid (X25519 + ML-KEM-768) PQXDH-style handshake,
//! then the Double Ratchet with a sparse post-quantum ratchet in the root chain.
//!
//! * **Handshake.** The initiator fetches the responder's identity bundle and a
//!   signed, medium-term prekey (an X25519 key and an ML-KEM-768 key). The
//!   session key mixes three X25519 results with an ML-KEM shared secret, as
//!   Signal's PQXDH does. An attacker recording traffic today must break both
//!   X25519 *and* ML-KEM to read it later.
//! * **Double Ratchet** (Signal spec). Every message has its own key, deleted
//!   after use (forward secrecy). Each reply mixes in a fresh X25519 exchange,
//!   so a stolen session state stops working once the other side replies
//!   (post-compromise security).
//! * **Sparse PQ ratchet.** Every [`PQ_REKEY_STEPS`] ratchet steps one side
//!   offers a fresh ML-KEM key in its message headers. The peer encapsulates to
//!   it, and both sides mix the result into the root chain. This extends the
//!   quantum resistance to post-compromise recovery too.
//!
//! [`Session::decrypt`] is transactional: on any error the state is unchanged.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::pq::{self, KemSecret};
use crate::crypto::{NONCE_LEN, aead_decrypt, aead_encrypt, hkdf32, hkdf64, hmac_sha256, sha256};
use crate::identity::{Identity, IdentityBundle, IdentityPub};
use crate::util::random_bytes;

pub type SessionId = [u8; 16];
/// Proof of receipt: only someone holding the message key can compute it.
pub type AckTag = [u8; 16];

/// Most message keys skipped in one go (lost or reordered messages).
pub const MAX_SKIP: u32 = 1000;
/// Skipped keys kept per session; older ones are dropped first.
const MAX_STORED_SKIPPED: usize = 2000;
const SKIPPED_TTL_MS: u64 = 30 * 86_400_000;
/// Ratchet steps between post-quantum re-keys.
pub const PQ_REKEY_STEPS: u32 = 40;
const CTX_PREKEY: &str = "prekey";
/// The initiator's signature over the handshake.
const CTX_INIT: &str = "init";

fn x_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let secret = Zeroizing::new(random_bytes::<32>());
    let public = XPublic::from(&StaticSecret::from(*secret)).to_bytes();
    (secret, public)
}

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&XPublic::from(*public));
    if !shared.was_contributory() {
        bail!("invalid public key in key exchange");
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32], pq: Option<&[u8; 32]>) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(dh_out);
    let info: &[u8] = match pq {
        Some(ss) => {
            ikm.extend_from_slice(ss);
            b"smail/rk+pq"
        }
        None => b"smail/rk",
    };
    let out = hkdf64(rk, &ikm, info);
    (out[..32].try_into().expect("32"), out[32..].try_into().expect("32"))
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], Zeroizing<[u8; 32]>) {
    (hmac_sha256(ck, &[2]), Zeroizing::new(hmac_sha256(ck, &[1])))
}

fn message_keys(mk: &[u8; 32]) -> (Zeroizing<[u8; 32]>, AckTag) {
    let key = hkdf32(&[0; 32], mk, b"smail/msg");
    let ack = hmac_sha256(mk, b"smail/ack")[..16].try_into().expect("16");
    (key, ack)
}

// ---- prekeys ----------------------------------------------------------------

/// Our half of a medium-term prekey. Rotated weekly; old ones are deleted, which
/// gives forward secrecy even to the first messages of a session.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrekeySecret {
    pub id: u32,
    x25519: [u8; 32],
    kem: KemSecret,
    pub created_ms: u64,
}

impl std::fmt::Debug for PrekeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrekeySecret(id {}, <redacted>)", self.id)
    }
}

impl PrekeySecret {
    pub fn generate(id: u32, now_ms: u64) -> Self {
        Self { id, x25519: random_bytes(), kem: KemSecret::generate(), created_ms: now_ms }
    }

    fn x25519_public(&self) -> [u8; 32] {
        XPublic::from(&StaticSecret::from(self.x25519)).to_bytes()
    }

    pub fn sign(&self, me: &Identity) -> SignedPrekey {
        let x25519 = self.x25519_public();
        let kem = self.kem.public_key();
        let sig = me.sign_hybrid(
            CTX_PREKEY,
            &SignedPrekey::signed_bytes(&me.public(), self.id, &x25519, &kem, self.created_ms),
        );
        SignedPrekey { id: self.id, x25519, kem, created_ms: self.created_ms, sig }
    }
}

/// A prekey's public half, with the owner's hybrid signature.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPrekey {
    pub id: u32,
    pub x25519: [u8; 32],
    pub kem: Vec<u8>,
    pub created_ms: u64,
    pub sig: Vec<u8>,
}

impl SignedPrekey {
    fn signed_bytes(identity: &IdentityPub, id: u32, x25519: &[u8; 32], kem: &[u8], created_ms: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + 4 + 32 + kem.len() + 8);
        v.extend_from_slice(identity.as_bytes());
        v.extend_from_slice(&id.to_be_bytes());
        v.extend_from_slice(x25519);
        v.extend_from_slice(kem);
        v.extend_from_slice(&created_ms.to_be_bytes());
        v
    }

    /// Check that the owner of `bundle` (already checked) signed this prekey.
    pub fn verify_for(&self, bundle: &IdentityBundle) -> Result<()> {
        if self.kem.len() != pq::PUBLIC_KEY_LEN {
            bail!("malformed prekey");
        }
        let identity = &bundle.identity;
        identity
            .verify_hybrid(
                &bundle.pq_pub,
                CTX_PREKEY,
                &Self::signed_bytes(identity, self.id, &self.x25519, &self.kem, self.created_ms),
                &self.sig,
            )
            .context("invalid prekey signature")
    }
}

// ---- wire types -------------------------------------------------------------

/// Sent with every message of a new session until the responder answers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InitHeader {
    /// The initiator's identity bundle (its X25519 and post-quantum keys, signed).
    pub bundle: IdentityBundle,
    pub prekey_id: u32,
    pub ek: [u8; 32],
    pub kem_ct: Vec<u8>,
    /// The initiator's hybrid signature over the handshake ([`Transcript::info`]):
    /// proof, also against a quantum computer, that they started this session.
    pub sig: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KemOffer {
    pub id: u32,
    pub pk: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KemReply {
    /// The offer this answers.
    pub id: u32,
    pub ct: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub dh: [u8; 32],
    pub pn: u32,
    pub n: u32,
    pub offer: Option<KemOffer>,
    pub reply: Option<KemReply>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub nonce: [u8; NONCE_LEN],
    pub ct: Vec<u8>,
}

// ---- session ----------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, Zeroize)]
struct Skipped {
    dh: [u8; 32],
    n: u32,
    mk: [u8; 32],
    at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct MyOffer {
    id: u32,
    secret: KemSecret,
    pk: Vec<u8>,
}

/// One side of an end-to-end session. Persist it after every operation.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub peer: IdentityPub,
    /// The fingerprint of the peer's post-quantum key that authenticated this
    /// session (see [`crate::identity::IdentityBundle::pq_fp`]). Which key the
    /// app trusts for the peer is the engine's call.
    pub peer_pq: [u8; 32],
    ad: Vec<u8>,
    rk: [u8; 32],
    dhs: [u8; 32],
    dhs_pub: [u8; 32],
    dhr: Option<[u8; 32]>,
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: Vec<Skipped>,
    my_offer: Option<MyOffer>,
    reply: Option<KemReply>,
    next_offer_id: u32,
    steps_since_pq: u32,
    /// Attached to outgoing messages until we hear back (initiator only).
    pub init: Option<InitHeader>,
    pub created_ms: u64,
    /// When we last decrypted something on this session (0 = never).
    pub last_recv_ms: u64,
    /// Post-quantum re-keys completed (for tests and diagnostics).
    pub pq_rekeys: u32,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.rk.zeroize();
        self.dhs.zeroize();
        self.cks.zeroize();
        self.ckr.zeroize();
        self.skipped.zeroize();
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({}, peer {:?}, <redacted>)", hex::encode(self.id), self.peer)
    }
}

struct Transcript<'a> {
    a: &'a IdentityPub,
    b: &'a IdentityPub,
    /// Both post-quantum key fingerprints.
    pq_a: [u8; 32],
    pq_b: [u8; 32],
    ik_a: &'a [u8; 32],
    ik_b: &'a [u8; 32],
    spk: &'a [u8; 32],
    pqpk: &'a [u8],
    ek: &'a [u8; 32],
    ct: &'a [u8],
    prekey_id: u32,
}

impl Transcript<'_> {
    fn info(&self) -> Vec<u8> {
        let mut v = b"smail/pqxdh".to_vec();
        for part in
            [self.a.as_bytes(), self.b.as_bytes(), &self.pq_a, &self.pq_b, self.ik_a, self.ik_b, self.spk, self.ek]
        {
            v.extend_from_slice(part);
        }
        v.extend_from_slice(&sha256(&[self.pqpk]));
        v.extend_from_slice(&sha256(&[self.ct]));
        v.extend_from_slice(&self.prekey_id.to_be_bytes());
        v
    }

    fn ad(&self) -> Vec<u8> {
        let mut v = b"smail/ad".to_vec();
        for part in [self.a.as_bytes(), self.b.as_bytes(), self.ik_a, self.ik_b] {
            v.extend_from_slice(part);
        }
        v
    }

    fn session_key(&self, dh1: &[u8; 32], dh2: &[u8; 32], dh3: &[u8; 32], ss: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let mut ikm = Zeroizing::new(Vec::with_capacity(160));
        ikm.extend_from_slice(&[0xff; 32]);
        for part in [dh1, dh2, dh3, ss] {
            ikm.extend_from_slice(part);
        }
        hkdf32(&[0; 32], &ikm, &self.info())
    }

    fn session_id(&self) -> SessionId {
        sha256(&[b"smail/sid", self.ek, self.ct])[..16].try_into().expect("16")
    }
}

impl Session {
    /// Start a session with the owner of `their` bundle (which the caller has
    /// checked, against the pinned post-quantum key if there is one) using a
    /// prekey they handed out.
    pub fn initiate(me: &Identity, their: &IdentityBundle, prekey: &SignedPrekey, now_ms: u64) -> Result<Self> {
        prekey.verify_for(their)?;
        let (ek, ek_pub) = x_keypair();
        let dh1 = me.dh(&prekey.x25519)?;
        let dh2 = dh(&ek, &their.enc_pub)?;
        let dh3 = dh(&ek, &prekey.x25519)?;
        let (kem_ct, ss) = pq::encapsulate(&prekey.kem)?;
        let me_pub = me.public();
        let t = Transcript {
            a: &me_pub,
            b: &their.identity,
            pq_a: me.pq_fp(),
            pq_b: their.pq_fp(),
            ik_a: &me.bundle().enc_pub,
            ik_b: &their.enc_pub,
            spk: &prekey.x25519,
            pqpk: &prekey.kem,
            ek: &ek_pub,
            ct: &kem_ct,
            prekey_id: prekey.id,
        };
        let sk = t.session_key(&dh1, &dh2, &dh3, &ss);
        let sig = me.sign_hybrid(CTX_INIT, &t.info());
        let (dhs, dhs_pub) = x_keypair();
        let (rk, cks) = kdf_rk(&sk, &*dh(&dhs, &prekey.x25519)?, None);
        Ok(Self {
            id: t.session_id(),
            peer: their.identity,
            peer_pq: their.pq_fp(),
            ad: t.ad(),
            rk,
            dhs: *dhs,
            dhs_pub,
            dhr: Some(prekey.x25519),
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
            my_offer: None,
            reply: None,
            next_offer_id: 0,
            steps_since_pq: 0,
            init: Some(InitHeader { bundle: me.bundle().clone(), prekey_id: prekey.id, ek: ek_pub, kem_ct, sig }),
            created_ms: now_ms,
            last_recv_ms: 0,
            pq_rekeys: 0,
        })
    }

    /// The responder's side of [`Session::initiate`]. Decrypt the message that
    /// carried `init` with the result; drop the session if that fails.
    pub fn respond(
        me: &Identity,
        sender: &IdentityPub,
        init: &InitHeader,
        prekeys: &[PrekeySecret],
        now_ms: u64,
    ) -> Result<Self> {
        init.bundle.verify_for(sender, None)?;
        let pk = prekeys.iter().find(|p| p.id == init.prekey_id).ok_or_else(|| anyhow!("unknown or expired prekey"))?;
        let spk_pub = pk.x25519_public();
        let pqpk = pk.kem.public_key();
        let me_pub = me.public();
        let t = Transcript {
            a: sender,
            b: &me_pub,
            pq_a: init.bundle.pq_fp(),
            pq_b: me.pq_fp(),
            ik_a: &init.bundle.enc_pub,
            ik_b: &me.bundle().enc_pub,
            spk: &spk_pub,
            pqpk: &pqpk,
            ek: &init.ek,
            ct: &init.kem_ct,
            prekey_id: init.prekey_id,
        };
        // The sender proves they started this session (both signatures),
        // before anything is derived from it.
        sender
            .verify_hybrid(&init.bundle.pq_pub, CTX_INIT, &t.info(), &init.sig)
            .context("invalid handshake signature")?;
        let dh1 = dh(&pk.x25519, &init.bundle.enc_pub)?;
        let dh2 = me.dh(&init.ek)?;
        let dh3 = dh(&pk.x25519, &init.ek)?;
        let ss = pk.kem.decapsulate(&init.kem_ct)?;
        let sk = t.session_key(&dh1, &dh2, &dh3, &ss);
        Ok(Self {
            id: t.session_id(),
            peer: *sender,
            peer_pq: init.bundle.pq_fp(),
            ad: t.ad(),
            rk: *sk,
            dhs: pk.x25519,
            dhs_pub: spk_pub,
            dhr: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
            my_offer: None,
            reply: None,
            next_offer_id: 0,
            steps_since_pq: 0,
            init: None,
            created_ms: now_ms,
            last_recv_ms: 0,
            pq_rekeys: 0,
        })
    }

    fn aad(&self, header: &Header) -> Vec<u8> {
        let mut v = self.ad.clone();
        v.extend_from_slice(&postcard::to_stdvec(header).expect("header serialisation cannot fail"));
        v
    }

    pub fn can_send(&self) -> bool {
        self.cks.is_some()
    }

    /// Encrypt the next message. Returns it with the ack tag the peer will send back.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(Message, AckTag)> {
        let ck = self.cks.ok_or_else(|| anyhow!("session cannot send yet"))?;
        let (next, mk) = kdf_ck(&ck);
        let header = Header {
            dh: self.dhs_pub,
            pn: self.pn,
            n: self.ns,
            offer: self.my_offer.as_ref().map(|o| KemOffer { id: o.id, pk: o.pk.clone() }),
            reply: self.reply.clone(),
        };
        self.ns = self.ns.checked_add(1).ok_or_else(|| anyhow!("sending chain exhausted"))?;
        self.cks = Some(next);
        let (key, ack) = message_keys(&mk);
        let nonce: [u8; NONCE_LEN] = random_bytes();
        let ct = aead_encrypt(&key, &nonce, &self.aad(&header), plaintext);
        Ok((Message { header, nonce, ct }, ack))
    }

    /// Decrypt a message. On error the session is left exactly as it was.
    pub fn decrypt(&mut self, msg: &Message, now_ms: u64) -> Result<(Vec<u8>, AckTag)> {
        let mut next = self.clone();
        let out = next.decrypt_inner(msg, now_ms)?;
        next.init = None;
        next.last_recv_ms = now_ms.max(1);
        *self = next;
        Ok(out)
    }

    fn open(&self, mk: &[u8; 32], msg: &Message) -> Result<(Vec<u8>, AckTag)> {
        let (key, ack) = message_keys(mk);
        let pt = aead_decrypt(&key, &msg.nonce, &self.aad(&msg.header), &msg.ct)?;
        Ok((pt, ack))
    }

    fn decrypt_inner(&mut self, msg: &Message, now_ms: u64) -> Result<(Vec<u8>, AckTag)> {
        self.skipped.retain(|k| now_ms.saturating_sub(k.at_ms) < SKIPPED_TTL_MS);
        let h = &msg.header;
        if let Some(i) = self.skipped.iter().position(|k| k.dh == h.dh && k.n == h.n) {
            let mk = self.skipped[i].mk;
            let out = self.open(&mk, msg)?;
            self.skipped.remove(i);
            return Ok(out);
        }
        if self.dhr != Some(h.dh) {
            self.skip_until(h.pn, now_ms)?;
            self.dh_ratchet(h)?;
        }
        if h.n < self.nr {
            bail!("duplicate or expired message");
        }
        self.skip_until(h.n, now_ms)?;
        let ck = self.ckr.ok_or_else(|| anyhow!("no receiving chain"))?;
        let (next, mk) = kdf_ck(&ck);
        self.ckr = Some(next);
        self.nr += 1;
        self.open(&mk, msg)
    }

    fn skip_until(&mut self, until: u32, now_ms: u64) -> Result<()> {
        let (Some(mut ck), Some(dhr)) = (self.ckr, self.dhr) else { return Ok(()) };
        if until <= self.nr {
            return Ok(());
        }
        if until - self.nr > MAX_SKIP {
            bail!("too many missing messages");
        }
        while self.nr < until {
            let (next, mk) = kdf_ck(&ck);
            self.skipped.push(Skipped { dh: dhr, n: self.nr, mk: *mk, at_ms: now_ms });
            ck = next;
            self.nr += 1;
        }
        self.ckr = Some(ck);
        if self.skipped.len() > MAX_STORED_SKIPPED {
            let excess = self.skipped.len() - MAX_STORED_SKIPPED;
            self.skipped.drain(..excess);
        }
        Ok(())
    }

    fn dh_ratchet(&mut self, h: &Header) -> Result<()> {
        // Their new chain may answer our post-quantum offer.
        let pq_in = match (&h.reply, &self.my_offer) {
            (Some(r), Some(o)) if r.id == o.id => Some(o.secret.decapsulate(&r.ct)?),
            (Some(_), _) => bail!("post-quantum reply to an unknown offer"),
            (None, _) => None,
        };
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(h.dh);
        let (rk, ckr) = kdf_rk(&self.rk, &*dh(&self.dhs, &h.dh)?, pq_in.as_deref());
        self.rk = rk;
        self.ckr = Some(ckr);
        if pq_in.is_some() {
            self.my_offer = None;
            self.steps_since_pq = 0;
            self.pq_rekeys += 1;
        }

        // Our new sending chain answers their offer, if they made one.
        let pq_out = match &h.offer {
            Some(o) => {
                let (ct, ss) = pq::encapsulate(&o.pk)?;
                self.reply = Some(KemReply { id: o.id, ct });
                Some(ss)
            }
            None => {
                self.reply = None;
                None
            }
        };
        let (dhs, dhs_pub) = x_keypair();
        self.dhs = *dhs;
        self.dhs_pub = dhs_pub;
        let (rk, cks) = kdf_rk(&self.rk, &*dh(&self.dhs, &h.dh)?, pq_out.as_deref());
        self.rk = rk;
        self.cks = Some(cks);
        if pq_out.is_some() {
            self.steps_since_pq = 0;
            self.pq_rekeys += 1;
        } else {
            self.steps_since_pq = self.steps_since_pq.saturating_add(1);
        }
        if self.my_offer.is_none() && self.steps_since_pq >= PQ_REKEY_STEPS {
            let secret = KemSecret::generate();
            let pk = secret.public_key();
            self.my_offer = Some(MyOffer { id: self.next_offer_id, secret, pk });
            self.next_offer_id = self.next_offer_id.wrapping_add(1);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pair {
        a: Session,
        b: Session,
    }

    fn setup() -> (Identity, Identity, Pair) {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let pk = PrekeySecret::generate(7, 1);
        let mut a = Session::initiate(&alice, bob.bundle(), &pk.sign(&bob), 1).unwrap();
        let (m, tag) = a.encrypt(b"hello bob").unwrap();
        let init = a.init.clone().unwrap();
        let mut b = Session::respond(&bob, &alice.public(), &init, &[pk], 1).unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!((a.peer_pq, b.peer_pq), (bob.pq_fp(), alice.pq_fp()));
        let (pt, tag2) = b.decrypt(&m, 2).unwrap();
        assert_eq!(pt, b"hello bob");
        assert_eq!(tag, tag2);
        (alice, bob, Pair { a, b })
    }

    fn send(from: &mut Session, to: &mut Session, text: &[u8]) {
        let (m, tag) = from.encrypt(text).unwrap();
        let (pt, tag2) = to.decrypt(&m, 3).unwrap();
        assert_eq!(pt, text);
        assert_eq!(tag, tag2);
    }

    #[test]
    fn conversation_roundtrip() {
        let (_, _, mut p) = setup();
        assert!(p.a.init.is_some(), "initiator keeps the init header until it hears back");
        send(&mut p.b, &mut p.a, b"hi alice");
        assert!(p.a.init.is_none());
        for i in 0..20 {
            send(&mut p.a, &mut p.b, format!("a{i}").as_bytes());
            send(&mut p.a, &mut p.b, format!("a{i}'").as_bytes());
            send(&mut p.b, &mut p.a, format!("b{i}").as_bytes());
        }
    }

    #[test]
    fn out_of_order_and_lost_messages() {
        let (_, _, mut p) = setup();
        send(&mut p.b, &mut p.a, b"ok");
        let msgs: Vec<_> = (0..5).map(|i| p.a.encrypt(format!("m{i}").as_bytes()).unwrap().0).collect();
        // Deliver 4, 0, 2; lose 1 and 3 for now.
        for i in [4, 0, 2] {
            assert_eq!(p.b.decrypt(&msgs[i], 4).unwrap().0, format!("m{i}").as_bytes());
        }
        // Bob replies (new ratchet step) before the stragglers arrive.
        send(&mut p.b, &mut p.a, b"reply");
        send(&mut p.a, &mut p.b, b"after");
        for i in [3, 1] {
            assert_eq!(p.b.decrypt(&msgs[i], 5).unwrap().0, format!("m{i}").as_bytes());
        }
    }

    #[test]
    fn replays_fail_and_failures_change_nothing() {
        let (_, _, mut p) = setup();
        let (m, _) = p.a.encrypt(b"once").unwrap();
        let mut tampered = m.clone();
        tampered.ct[0] ^= 1;
        assert!(p.b.decrypt(&tampered, 3).is_err());
        let mut bad_header = m.clone();
        bad_header.header.n += 1;
        assert!(p.b.decrypt(&bad_header, 3).is_err());
        // The genuine message still decrypts after the failed attempts...
        assert_eq!(p.b.decrypt(&m, 3).unwrap().0, b"once");
        // ...but only once: its key is gone (forward secrecy).
        assert!(p.b.decrypt(&m, 3).is_err());
    }

    #[test]
    fn stolen_state_stops_working_after_a_reply() {
        let (_, _, mut p) = setup();
        send(&mut p.b, &mut p.a, b"1");
        let stolen = p.a.clone();
        // Alice and Bob keep talking; each reply adds a fresh key exchange.
        send(&mut p.a, &mut p.b, b"2");
        send(&mut p.b, &mut p.a, b"3");
        send(&mut p.a, &mut p.b, b"4");
        let (m, _) = p.b.encrypt(b"secret after recovery").unwrap();
        let mut attacker = stolen.clone();
        assert!(attacker.decrypt(&m, 9).is_err());
        assert_eq!(p.a.decrypt(&m, 9).unwrap().0, b"secret after recovery");
    }

    #[test]
    fn post_quantum_rekeys_happen_and_keep_working() {
        let (_, _, mut p) = setup();
        let mut offers = 0;
        let mut replies = 0;
        for i in 0..(PQ_REKEY_STEPS * 5) {
            let (m, _) = p.a.encrypt(format!("a{i}").as_bytes()).unwrap();
            offers += m.header.offer.is_some() as u32;
            replies += m.header.reply.is_some() as u32;
            p.b.decrypt(&m, 3).unwrap();
            let (m, _) = p.b.encrypt(format!("b{i}").as_bytes()).unwrap();
            offers += m.header.offer.is_some() as u32;
            replies += m.header.reply.is_some() as u32;
            p.a.decrypt(&m, 3).unwrap();
        }
        assert!(offers > 0 && replies > 0);
        assert!(p.a.pq_rekeys >= 3 && p.b.pq_rekeys >= 3, "a {} b {}", p.a.pq_rekeys, p.b.pq_rekeys);
    }

    #[test]
    fn handshake_rejects_tampering_and_wrong_keys() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let pk = PrekeySecret::generate(1, 1);
        let signed = pk.sign(&bob);
        // A prekey signed by someone else is refused.
        assert!(Session::initiate(&alice, bob.bundle(), &pk.sign(&mallory), 1).is_err());
        let mut forged = signed.clone();
        forged.x25519[0] ^= 1;
        assert!(Session::initiate(&alice, bob.bundle(), &forged, 1).is_err());

        let mut a = Session::initiate(&alice, bob.bundle(), &signed, 1).unwrap();
        a.encrypt(b"x").unwrap();
        let init = a.init.clone().unwrap();
        let pks = std::slice::from_ref(&pk);
        let ok = Session::respond(&bob, &alice.public(), &init, pks, 1).unwrap();
        assert_eq!(ok.peer_pq, alice.pq_fp(), "the session says which post-quantum key it was made with");
        // Alice signed the handshake: any change to it is refused before anything
        // is derived (here the ML-KEM ciphertext and the ephemeral key).
        let mut bad = init.clone();
        bad.kem_ct[5] ^= 1;
        assert!(Session::respond(&bob, &alice.public(), &bad, pks, 1).is_err());
        let mut bad = init.clone();
        bad.ek[0] ^= 1;
        assert!(Session::respond(&bob, &alice.public(), &bad, pks, 1).is_err());
        // Either half of her signature broken, or none at all.
        for at in [0, 64, init.sig.len() - 1] {
            let mut bad = init.clone();
            bad.sig[at] ^= 1;
            assert!(Session::respond(&bob, &alice.public(), &bad, pks, 1).is_err(), "byte {at}");
        }
        let mut bad = init.clone();
        bad.sig.clear();
        assert!(Session::respond(&bob, &alice.public(), &bad, pks, 1).is_err());
        // Claiming to be someone else fails the bundle check.
        assert!(Session::respond(&bob, &mallory.public(), &init, pks, 1).is_err());
        // Mallory's handshake in Alice's name: her bundle with his own post-quantum
        // key, or his whole handshake with Alice's name on it.
        let mut m_sess = Session::initiate(&mallory, bob.bundle(), &signed, 1).unwrap();
        m_sess.encrypt(b"x").unwrap();
        let mut theirs = m_sess.init.clone().unwrap();
        theirs.bundle = alice.bundle().clone();
        assert!(Session::respond(&bob, &alice.public(), &theirs, pks, 1).is_err());
        let mut swapped = init.clone();
        swapped.bundle.pq_pub = mallory.bundle().pq_pub.clone();
        assert!(Session::respond(&bob, &alice.public(), &swapped, pks, 1).is_err());
        // Unknown prekey id.
        assert!(Session::respond(&bob, &alice.public(), &init, &[PrekeySecret::generate(2, 1)], 1).is_err());
        // Meant for Bob: someone else can't take it as theirs.
        assert!(Session::respond(&mallory, &alice.public(), &init, pks, 1).is_err());
        // A prekey signed with only Bob's classical key isn't accepted.
        let mut classical_only = signed.clone();
        classical_only.sig.truncate(64);
        assert!(Session::initiate(&alice, bob.bundle(), &classical_only, 1).is_err());
    }

    #[test]
    fn too_many_skipped_is_refused() {
        let (_, _, mut p) = setup();
        let mut last = None;
        for _ in 0..(MAX_SKIP + 2) {
            last = Some(p.a.encrypt(b"x").unwrap().0);
        }
        assert!(p.b.decrypt(&last.unwrap(), 3).is_err());
    }

    #[test]
    fn state_survives_serialisation() {
        let (_, _, mut p) = setup();
        let bytes = postcard::to_stdvec(&p.b).unwrap();
        let mut b2: Session = postcard::from_bytes(&bytes).unwrap();
        send(&mut b2, &mut p.a, b"from restored state");
        send(&mut p.a, &mut b2, b"and back");
        assert!(format!("{:?}", p.a).contains("redacted"));
    }
}
