//! Identity keys and the signed records bound to them.
//!
//! * The **identity key** (Ed25519) is the user's permanent identity and the thing
//!   the contact code encodes.
//! * The **post-quantum signing key** (ML-DSA-65) is permanent too. Everything
//!   that authenticates a person (their bundle, their prekeys, the start of a
//!   session) carries a *hybrid* signature: Ed25519 and ML-DSA over the same
//!   bytes, and both must hold. Contact codes carry its fingerprint.
//! * The **encryption key** (X25519) is separate and bound to the identity by a
//!   signed [`IdentityBundle`].
//! * **Network keys** (the iroh endpoint key, the onion service key) are bound by
//!   signed [`AddressRecord`]s whose payload only the transport layer interprets.
//!
//! All signatures use a domain-separation prefix (`smail/<context>\0`) so a
//! signature made for one purpose can never be replayed as another.

use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::pq::{self, SigKey};
use crate::util::{now_ms, random_bytes};

const CTX_BUNDLE: &str = "bundle";
/// A hybrid signature: Ed25519 (64 bytes), then ML-DSA-65.
pub const HYBRID_SIG_LEN: usize = 64 + pq::SIGNATURE_LEN;
const CTX_ADDR: &str = "addr";

fn signing_input(ctx: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(7 + ctx.len() + msg.len());
    v.extend_from_slice(b"smail/");
    v.extend_from_slice(ctx.as_bytes());
    v.push(0);
    v.extend_from_slice(msg);
    v
}

/// A user's public identity key (Ed25519). This is what a contact code encodes
/// and what every contact is pinned to.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdentityPub([u8; 32]);

impl IdentityPub {
    /// Parse and validate (the bytes must be a valid Ed25519 point).
    pub fn from_bytes(b: [u8; 32]) -> Result<Self> {
        VerifyingKey::from_bytes(&b).map_err(|_| anyhow!("invalid identity key"))?;
        Ok(Self(b))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Short hex form for logs and UI hints. Never use it for security decisions.
    pub fn short(&self) -> String {
        hex::encode(&self.0[..4])
    }

    /// Verify a domain-separated Ed25519 signature made by this identity.
    pub fn verify(&self, ctx: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| anyhow!("invalid identity key"))?;
        let sig: [u8; 64] = sig.try_into().map_err(|_| anyhow!("bad signature length"))?;
        let sig = Signature::from_bytes(&sig);
        vk.verify_strict(&signing_input(ctx, msg), &sig).map_err(|_| anyhow!("signature verification failed"))
    }

    /// Verify a hybrid signature ([`Identity::sign_hybrid`]) by this identity,
    /// whose post-quantum key is `pq_pub`. Both halves must hold.
    pub fn verify_hybrid(&self, pq_pub: &[u8], ctx: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != HYBRID_SIG_LEN {
            bail!("bad signature length");
        }
        let (classical, post_quantum) = sig.split_at(64);
        self.verify(ctx, msg, classical)?;
        pq::verify_sig(pq_pub, &signing_input(ctx, msg), post_quantum)
    }
}

impl fmt::Debug for IdentityPub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityPub({}…)", self.short())
    }
}

/// The long-term secrets. Only ever stored encrypted (see `profile`), and
/// wiped from memory on drop.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentitySecrets {
    pub sign_seed: [u8; 32],
    pub enc_secret: [u8; 32],
    pub net_secret: [u8; 32],
    pub created_ms: u64,
    /// The ML-DSA-65 seed.
    pub pq_seed: [u8; 32],
}

impl fmt::Debug for IdentitySecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentitySecrets(<redacted>)")
    }
}

/// An identity's other public keys, bound to it by a hybrid signature: its
/// post-quantum signing key (which signs too, so each key vouches for the
/// other) and its encryption key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityBundle {
    pub identity: IdentityPub,
    pub enc_pub: [u8; 32],
    pub created_ms: u64,
    /// ML-DSA-65 public key.
    pub pq_pub: Vec<u8>,
    pub sig: Vec<u8>,
}

impl fmt::Debug for IdentityBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityBundle({:?}, pq {})", self.identity, hex::encode(&self.pq_fp()[..4]))
    }
}

impl IdentityBundle {
    fn signed_bytes(identity: &IdentityPub, enc_pub: &[u8; 32], created_ms: u64, pq_pub: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(72 + pq_pub.len());
        v.extend_from_slice(identity.as_bytes());
        v.extend_from_slice(enc_pub);
        v.extend_from_slice(&created_ms.to_be_bytes());
        v.extend_from_slice(pq_pub);
        v
    }

    /// The fingerprint of the post-quantum key (what contacts are pinned to).
    pub fn pq_fp(&self) -> [u8; 32] {
        pq::sig_fingerprint(&self.pq_pub)
    }

    /// Whether the key and signature have the sizes they must have (checked
    /// as messages are read; [`IdentityBundle::verify_for`] checks the rest).
    pub fn well_formed(&self) -> bool {
        self.pq_pub.len() == pq::SIG_PUBLIC_KEY_LEN && self.sig.len() == HYBRID_SIG_LEN
    }

    /// Check that the bundle belongs to `expected`, that both signatures hold,
    /// and, if this person's post-quantum key is already known (`pin`), that
    /// it's that one.
    pub fn verify_for(&self, expected: &IdentityPub, pin: Option<&[u8; 32]>) -> Result<()> {
        if &self.identity != expected {
            bail!("bundle belongs to a different identity");
        }
        if !self.well_formed() {
            bail!("malformed identity bundle");
        }
        if pin.is_some_and(|p| *p != self.pq_fp()) {
            bail!("post-quantum key doesn't match the one known for this contact");
        }
        let signed = Self::signed_bytes(&self.identity, &self.enc_pub, self.created_ms, &self.pq_pub);
        self.identity.verify_hybrid(&self.pq_pub, CTX_BUNDLE, &signed, &self.sig).context("invalid identity bundle")
    }
}

/// A transport address signed by an identity. `kind` names the transport
/// (e.g. "iroh"); `payload` is opaque to everything above the transport layer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct AddressRecord {
    pub identity: IdentityPub,
    pub kind: String,
    pub payload: Vec<u8>,
    pub seq: u64,
    pub sig: Vec<u8>,
}

impl AddressRecord {
    fn signed_bytes(identity: &IdentityPub, kind: &str, payload: &[u8], seq: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + 8 + 2 + kind.len() + payload.len());
        v.extend_from_slice(identity.as_bytes());
        v.extend_from_slice(&seq.to_be_bytes());
        v.push(kind.len() as u8);
        v.extend_from_slice(kind.as_bytes());
        v.extend_from_slice(payload);
        v
    }

    pub fn verify_for(&self, expected: &IdentityPub) -> Result<()> {
        if &self.identity != expected {
            bail!("address record belongs to a different identity");
        }
        if self.kind.is_empty() || self.kind.len() > 32 || self.payload.len() > 512 {
            bail!("malformed address record");
        }
        self.identity
            .verify(CTX_ADDR, &Self::signed_bytes(&self.identity, &self.kind, &self.payload, self.seq), &self.sig)
            .context("invalid address record")
    }
}

/// Keep only valid records for `id`, newest per kind.
pub fn filter_address_records(id: &IdentityPub, records: Vec<AddressRecord>) -> Vec<AddressRecord> {
    let mut best: Vec<AddressRecord> = Vec::new();
    for r in records.into_iter().filter(|r| r.verify_for(id).is_ok()) {
        match best.iter_mut().find(|b| b.kind == r.kind) {
            Some(b) if r.seq > b.seq => *b = r,
            Some(_) => {}
            None => best.push(r),
        }
    }
    best
}

/// The user's own identity (secret material included).
pub struct Identity {
    signing: SigningKey,
    pq: SigKey,
    enc_secret: StaticSecret,
    secrets: IdentitySecrets,
    public: IdentityPub,
    bundle: IdentityBundle,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({:?})", self.public)
    }
}

impl Identity {
    pub fn generate() -> Self {
        let secrets = IdentitySecrets {
            sign_seed: random_bytes(),
            enc_secret: random_bytes(),
            net_secret: random_bytes(),
            created_ms: now_ms(),
            pq_seed: random_bytes(),
        };
        Self::from_secrets(secrets)
    }

    pub fn from_secrets(secrets: IdentitySecrets) -> Self {
        let signing = SigningKey::from_bytes(&secrets.sign_seed);
        let pq = SigKey::from_seed(&secrets.pq_seed);
        let public = IdentityPub(signing.verifying_key().to_bytes());
        let enc_secret = StaticSecret::from(secrets.enc_secret);
        let enc_pub = XPublic::from(&enc_secret).to_bytes();
        let created_ms = secrets.created_ms;
        let pq_pub = pq.public_key().to_vec();
        // Signed the same way on every start, so the bundle never changes.
        let input = signing_input(CTX_BUNDLE, &IdentityBundle::signed_bytes(&public, &enc_pub, created_ms, &pq_pub));
        let mut sig = signing.sign(&input).to_bytes().to_vec();
        sig.extend_from_slice(&pq.sign_deterministic(&input));
        let bundle = IdentityBundle { identity: public, enc_pub, created_ms, pq_pub, sig };
        Self { signing, pq, enc_secret, secrets, public, bundle }
    }

    pub fn secrets(&self) -> &IdentitySecrets {
        &self.secrets
    }

    pub fn public(&self) -> IdentityPub {
        self.public
    }

    pub fn bundle(&self) -> &IdentityBundle {
        &self.bundle
    }

    /// The fingerprint of our post-quantum key (what contact codes carry).
    pub fn pq_fp(&self) -> [u8; 32] {
        self.bundle.pq_fp()
    }

    /// Domain-separated Ed25519 signature (address records, which must fit in
    /// small DNS packets).
    pub fn sign(&self, ctx: &str, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(&signing_input(ctx, msg)).to_bytes().to_vec()
    }

    /// Domain-separated hybrid signature: Ed25519 and ML-DSA-65 over the same
    /// bytes ([`IdentityPub::verify_hybrid`]).
    pub fn sign_hybrid(&self, ctx: &str, msg: &[u8]) -> Vec<u8> {
        let input = signing_input(ctx, msg);
        let mut sig = self.signing.sign(&input).to_bytes().to_vec();
        sig.extend_from_slice(&self.pq.sign(&input));
        sig
    }

    /// X25519 with our static encryption key; rejects non-contributory results.
    pub fn dh(&self, their_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let shared = self.enc_secret.diffie_hellman(&XPublic::from(*their_pub));
        if !shared.was_contributory() {
            bail!("non-contributory key exchange");
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }

    /// Secret for the network transport's own key (iroh endpoint key).
    pub fn net_secret(&self) -> &[u8; 32] {
        &self.secrets.net_secret
    }

    /// The identity signing seed, handed only to the directory publisher so it can
    /// sign the identity's address announcement (a pkarr packet).
    pub fn signing_seed(&self) -> &[u8; 32] {
        &self.secrets.sign_seed
    }

    /// Sign a transport address so contacts can trust it.
    pub fn sign_address(&self, kind: &str, payload: Vec<u8>, seq: u64) -> AddressRecord {
        let sig = self.sign(CTX_ADDR, &AddressRecord::signed_bytes(&self.public, kind, &payload, seq));
        AddressRecord { identity: self.public, kind: kind.to_string(), payload, seq, sig }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_roundtrip_and_tamper() {
        let id = Identity::generate();
        let b = id.bundle().clone();
        b.verify_for(&id.public(), None).unwrap();
        b.verify_for(&id.public(), Some(&id.pq_fp())).unwrap();

        let mut bad = b.clone();
        bad.enc_pub[0] ^= 1;
        assert!(bad.verify_for(&id.public(), None).is_err());

        let other = Identity::generate();
        assert!(b.verify_for(&other.public(), None).is_err());
        // Someone else's post-quantum key can't be passed off as this person's.
        assert!(b.verify_for(&id.public(), Some(&other.pq_fp())).is_err());
        let mut swapped = b.clone();
        swapped.pq_pub = other.bundle().pq_pub.clone();
        assert!(swapped.verify_for(&id.public(), None).is_err());
    }

    #[test]
    fn hybrid_signatures_need_both_halves() {
        let id = Identity::generate();
        let pq_pub = id.bundle().pq_pub.clone();
        let sig = id.sign_hybrid("ctx", b"msg");
        assert_eq!(sig.len(), HYBRID_SIG_LEN);
        id.public().verify_hybrid(&pq_pub, "ctx", b"msg", &sig).unwrap();
        assert!(id.public().verify_hybrid(&pq_pub, "other", b"msg", &sig).is_err());
        // Break the classical half, then the post-quantum half: each alone fails.
        for at in [10, 64 + 10, HYBRID_SIG_LEN - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(id.public().verify_hybrid(&pq_pub, "ctx", b"msg", &bad).is_err(), "byte {at}");
        }
        // A real Ed25519 signature with someone else's post-quantum half.
        let other = Identity::generate();
        let mut mixed = sig[..64].to_vec();
        mixed.extend_from_slice(&other.sign_hybrid("ctx", b"msg")[64..]);
        assert!(id.public().verify_hybrid(&pq_pub, "ctx", b"msg", &mixed).is_err());
        // With that someone's post-quantum key it checks out: which post-quantum
        // key is whose is what the bundle (signed with both) and the pin settle.
        assert!(id.public().verify_hybrid(&other.bundle().pq_pub, "ctx", b"msg", &mixed).is_ok());
        let mut paired = id.bundle().clone();
        paired.pq_pub = other.bundle().pq_pub.clone();
        assert!(paired.verify_for(&id.public(), None).is_err());
        assert!(id.public().verify_hybrid(&pq_pub, "ctx", b"msg", &sig[..64]).is_err());
    }

    #[test]
    fn identity_is_deterministic_from_secrets() {
        let id = Identity::generate();
        let again = Identity::from_secrets(id.secrets().clone());
        assert_eq!(id.public(), again.public());
        assert_eq!(id.bundle(), again.bundle());
    }

    #[test]
    fn address_records_verify_and_filter() {
        let id = Identity::generate();
        let r1 = id.sign_address("iroh", vec![1; 32], 1);
        let r2 = id.sign_address("iroh", vec![2; 32], 2);
        r1.verify_for(&id.public()).unwrap();
        let mut forged = r2.clone();
        forged.payload = vec![9; 32];
        assert!(forged.verify_for(&id.public()).is_err());
        let kept = filter_address_records(&id.public(), vec![r1, forged, r2.clone()]);
        assert_eq!(kept, vec![r2]);
    }

    #[test]
    fn signatures_are_domain_separated() {
        let id = Identity::generate();
        let sig = id.sign("a", b"msg");
        id.public().verify("a", b"msg", &sig).unwrap();
        assert!(id.public().verify("b", b"msg", &sig).is_err());
    }

    #[test]
    fn debug_never_prints_secrets() {
        let id = Identity::generate();
        let s = format!("{:?} {:?}", id, id.secrets());
        assert!(!s.contains(&hex::encode(id.secrets().sign_seed)));
        assert!(!s.contains(&hex::encode(id.secrets().pq_seed)));
        assert!(s.contains("redacted"));
    }
}
