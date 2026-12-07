//! Thin wrappers over audited primitives (RustCrypto, dalek, vodozemac,
//! libcrux). Nothing here invents a cipher; it only fixes parameters and labels.

pub mod pq;
pub mod ratchet;
pub mod sas;
pub mod wire;

use anyhow::{Result, anyhow, bail};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::util::random_bytes;

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// HKDF-SHA256 to a 32-byte key.
pub fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut()).expect("32 bytes is a valid HKDF-SHA256 length");
    okm
}

/// HKDF-SHA256 to 64 bytes (two keys).
pub fn hkdf64(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 64]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(info, okm.as_mut()).expect("64 bytes is a valid HKDF-SHA256 length");
    okm
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{KeyInit as _, Mac};
    let mut m = hmac::Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

/// XChaCha20-Poly1305 with an explicit nonce.
pub fn aead_encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    cipher(key)
        .encrypt(&XNonce::from(*nonce), Payload { msg: pt, aad })
        .expect("encryption cannot fail for in-memory buffers")
}

pub fn aead_decrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("decryption failed (wrong key or tampered data)"))
}

/// Encrypt with a fresh random nonce; output is `nonce || ciphertext`.
pub fn seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let mut out = Vec::with_capacity(NONCE_LEN + pt.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&aead_encrypt(key, &nonce, aad, pt));
    out
}

/// Inverse of [`seal`].
pub fn open(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < NONCE_LEN + TAG_LEN {
        bail!("sealed data too short");
    }
    let nonce: [u8; NONCE_LEN] = data[..NONCE_LEN].try_into().expect("length checked");
    aead_decrypt(key, &nonce, aad, &data[NONCE_LEN..])
}

/// Argon2id parameters, stored next to anything they protect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// Interactive-strength defaults: 64 MiB, 3 passes.
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 64 * 1024, t: 3, p: 1 };
    /// Very cheap; only for unit tests.
    #[cfg(test)]
    pub const TEST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };
}

/// Derive a 32-byte key from a passphrase with Argon2id.
pub fn argon2id(pass: &[u8], salt: &[u8; 16], params: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|e| anyhow!("argon2 params: {e}"))?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(pass, salt, out.as_mut()).map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let k = random_bytes::<32>();
        let c = seal(&k, b"aad", b"hello");
        assert_eq!(open(&k, b"aad", &c).unwrap(), b"hello");
        assert!(open(&k, b"other", &c).is_err());
        let mut t = c.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(open(&k, b"aad", &t).is_err());
        assert!(open(&random_bytes::<32>(), b"aad", &c).is_err());
    }

    #[test]
    fn argon2_is_deterministic() {
        let salt = [7u8; 16];
        let a = argon2id(b"pw", &salt, KdfParams::TEST).unwrap();
        let b = argon2id(b"pw", &salt, KdfParams::TEST).unwrap();
        let c = argon2id(b"pw2", &salt, KdfParams::TEST).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }
}
