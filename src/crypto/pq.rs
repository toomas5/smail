//! The post-quantum halves of smail's cryptography: ML-KEM-768 (FIPS 203) in
//! the hybrid key exchange, and ML-DSA-65 (FIPS 204) in the hybrid identity
//! signatures.
//!
//! Both implementations are libcrux's, which are formally verified for
//! correctness, panic freedom and secret independence. Secret keys are kept
//! as their generation seed and expanded when needed.

use anyhow::{Result, anyhow};
use libcrux_ml_dsa::ml_dsa_65 as dsa;
use libcrux_ml_kem::mlkem768 as kem;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::sha256;
use crate::util::random_bytes;

pub const PUBLIC_KEY_LEN: usize = 1184;
pub const CIPHERTEXT_LEN: usize = 1088;

/// An ML-KEM-768 decapsulation key, stored as its generation seed.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KemSecret {
    // Two halves because serde only derives arrays up to 32 bytes.
    a: [u8; 32],
    b: [u8; 32],
}

impl std::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecret(<redacted>)")
    }
}

impl KemSecret {
    pub fn generate() -> Self {
        Self { a: random_bytes(), b: random_bytes() }
    }

    fn keypair(&self) -> kem::MlKem768KeyPair {
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(&self.a);
        seed[32..].copy_from_slice(&self.b);
        kem::generate_key_pair(*seed)
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.keypair().pk().to_vec()
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let ct: [u8; CIPHERTEXT_LEN] = ciphertext.try_into().map_err(|_| anyhow!("bad ML-KEM ciphertext length"))?;
        let kp = self.keypair();
        Ok(Zeroizing::new(kem::decapsulate(kp.private_key(), &kem::MlKem768Ciphertext::from(&ct))))
    }
}

/// Encapsulate to `public_key`: returns (ciphertext, shared secret).
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let pk: [u8; PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| anyhow!("bad ML-KEM public key length"))?;
    let pk = kem::MlKem768PublicKey::from(&pk);
    if !kem::validate_public_key(&pk) {
        return Err(anyhow!("invalid ML-KEM public key"));
    }
    let (ct, ss) = kem::encapsulate(&pk, random_bytes());
    Ok((ct.as_slice().to_vec(), Zeroizing::new(ss)))
}

// ---- ML-DSA-65 (FIPS 204): the post-quantum half of identity signatures ------

pub const SIG_PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;
/// FIPS 204's own domain separation, on top of smail's `smail/<context>\0` prefix.
const DSA_CONTEXT: &[u8] = b"smail";

/// An identity's ML-DSA-65 signing key, made from a 32-byte seed (which is
/// what's stored). Kept expanded while smail runs; wiped on drop.
pub struct SigKey {
    sk: dsa::MLDSA65SigningKey,
    pk: Vec<u8>,
}

impl std::fmt::Debug for SigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigKey(<redacted>)")
    }
}

impl Drop for SigKey {
    fn drop(&mut self) {
        self.sk.as_ref_mut().zeroize();
    }
}

impl SigKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut kp = dsa::generate_key_pair(*seed);
        let pk = kp.verification_key.as_slice().to_vec();
        let sk = dsa::MLDSA65SigningKey::new(*kp.signing_key.as_ref());
        kp.signing_key.as_ref_mut().zeroize();
        Self { sk, pk }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// Sign `msg` (hedged: fresh randomness each time).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        // Signing can only fail with a context over 255 bytes (ours is fixed) or
        // when rejection sampling runs out of rounds, which is astronomically
        // unlikely; fresh randomness makes it independent again.
        for _ in 0..16 {
            if let Ok(sig) = dsa::sign(&self.sk, msg, DSA_CONTEXT, random_bytes()) {
                return sig.as_slice().to_vec();
            }
        }
        panic!("ML-DSA signing failed 16 times in a row")
    }

    /// Sign `msg` the same way every time (FIPS 204's deterministic variant),
    /// for what must not change between runs: the identity bundle.
    pub fn sign_deterministic(&self, msg: &[u8]) -> Vec<u8> {
        dsa::sign(&self.sk, msg, DSA_CONTEXT, [0; 32])
            .map(|sig| sig.as_slice().to_vec())
            .unwrap_or_else(|_| self.sign(msg))
    }
}

/// Check an ML-DSA-65 signature made by [`SigKey::sign`].
pub fn verify_sig(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let pk: [u8; SIG_PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| anyhow!("bad ML-DSA public key length"))?;
    let sig: [u8; SIGNATURE_LEN] = sig.try_into().map_err(|_| anyhow!("bad ML-DSA signature length"))?;
    dsa::verify(&dsa::MLDSA65VerificationKey::new(pk), msg, DSA_CONTEXT, &dsa::MLDSA65Signature::new(sig))
        .map_err(|_| anyhow!("post-quantum signature verification failed"))
}

/// The short, fixed-size stand-in for an ML-DSA public key: what contact codes
/// carry and contacts are pinned to.
pub fn sig_fingerprint(public_key: &[u8]) -> [u8; 32] {
    sha256(&[b"smail/pq-fp\0", public_key])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_signs_and_verifies() {
        let k = SigKey::from_seed(&[7; 32]);
        assert_eq!(k.public_key().len(), SIG_PUBLIC_KEY_LEN);
        let sig = k.sign(b"hello");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        verify_sig(k.public_key(), b"hello", &sig).unwrap();
        assert!(verify_sig(k.public_key(), b"hellp", &sig).is_err());
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(verify_sig(k.public_key(), b"hello", &bad).is_err());
        let other = SigKey::from_seed(&[8; 32]);
        assert!(verify_sig(other.public_key(), b"hello", &sig).is_err());
        assert!(verify_sig(&k.public_key()[1..], b"hello", &sig).is_err());
        assert!(verify_sig(k.public_key(), b"hello", &sig[1..]).is_err());
        // The same seed makes the same key; signing is randomised.
        assert_eq!(SigKey::from_seed(&[7; 32]).public_key(), k.public_key());
        assert_ne!(k.sign(b"hello"), sig);
        assert_eq!(k.sign_deterministic(b"hello"), k.sign_deterministic(b"hello"));
        verify_sig(k.public_key(), b"hello", &k.sign_deterministic(b"hello")).unwrap();
        assert_ne!(sig_fingerprint(k.public_key()), sig_fingerprint(other.public_key()));
    }

    #[test]
    fn roundtrip_and_implicit_rejection() {
        let sk = KemSecret::generate();
        let pk = sk.public_key();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let (ct, ss) = encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), CIPHERTEXT_LEN);
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
        // A tampered ciphertext yields an unrelated secret (implicit rejection).
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(*sk.decapsulate(&bad).unwrap(), *ss);
        // The wrong key can't recover it either.
        assert_ne!(*KemSecret::generate().decapsulate(&ct).unwrap(), *ss);
        assert!(encapsulate(&pk[1..]).is_err());
    }

    #[test]
    fn secret_is_deterministic_from_seed() {
        let sk = KemSecret::generate();
        let copy: KemSecret = postcard::from_bytes(&postcard::to_stdvec(&sk).unwrap()).unwrap();
        assert_eq!(sk.public_key(), copy.public_key());
    }
}
