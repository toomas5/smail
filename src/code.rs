//! Contact codes: `smail1…`, bech32m-encoded, about 116 characters:
//! `[1 (version) | identity key (32) | post-quantum key fingerprint (32)]`.
//! Adding someone by it checks their post-quantum key from the very first
//! contact. The checksum catches typos before anything touches the network.

use anyhow::{Result, anyhow, bail};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};

use crate::identity::IdentityPub;

const HRP: &str = "smail";
const VERSION: u8 = 1;

/// What a contact code says about someone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactCode {
    pub identity: IdentityPub,
    /// Their post-quantum key's fingerprint.
    pub pq_fp: [u8; 32],
}

fn encode_data(data: &[u8]) -> String {
    let hrp = Hrp::parse(HRP).expect("static hrp is valid");
    bech32::encode::<Bech32m>(hrp, data).expect("a contact code always fits")
}

/// The contact code for an identity with this post-quantum key fingerprint.
pub fn encode(id: &IdentityPub, pq_fp: &[u8; 32]) -> String {
    let mut data = Vec::with_capacity(65);
    data.push(VERSION);
    data.extend_from_slice(id.as_bytes());
    data.extend_from_slice(pq_fp);
    encode_data(&data)
}

/// Decode a contact code. Whitespace (e.g. from line-wrapped copy/paste) is
/// ignored and case is normalised.
pub fn decode(input: &str) -> Result<ContactCode> {
    let s: String = input.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    if !s.starts_with("smail1") {
        bail!("not a smail contact code (it should start with \"smail1\")");
    }
    let checked =
        CheckedHrpstring::new::<Bech32m>(&s).map_err(|_| anyhow!("contact code has a typo (checksum mismatch)"))?;
    if checked.hrp().as_str() != HRP {
        bail!("not a smail contact code");
    }
    let data: Vec<u8> = checked.byte_iter().collect();
    match (data.first(), data.len()) {
        (Some(&VERSION), 65) => {}
        (Some(v), _) if *v > VERSION => bail!("contact code is from a newer version of smail (v{v})"),
        _ => bail!("contact code has the wrong length"),
    }
    let key: [u8; 32] = data[1..33].try_into().expect("length checked");
    let pq_fp: [u8; 32] = data[33..].try_into().expect("length checked");
    let identity = IdentityPub::from_bytes(key).map_err(|_| anyhow!("contact code does not contain a valid key"))?;
    Ok(ContactCode { identity, pq_fp })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn roundtrip() {
        let me = Identity::generate();
        let c = encode(&me.public(), &me.pq_fp());
        assert!(c.starts_with("smail1"));
        assert!((110..=120).contains(&c.len()), "a code is about 116 characters, got {}", c.len());
        let want = ContactCode { identity: me.public(), pq_fp: me.pq_fp() };
        assert_eq!(decode(&c).unwrap(), want);
        // Tolerates spaces, newlines and upper case.
        let messy = format!("  {}\n{} ", c[..20].to_uppercase(), &c[20..]);
        assert_eq!(decode(&messy).unwrap(), want);
    }

    #[test]
    fn every_single_char_typo_is_rejected() {
        let me = Identity::generate();
        let c = encode(&me.public(), &me.pq_fp());
        let alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        for pos in 6..c.len() {
            for sub in alphabet.chars() {
                let mut b: Vec<char> = c.chars().collect();
                if b[pos] == sub {
                    continue;
                }
                b[pos] = sub;
                let typo: String = b.into_iter().collect();
                assert!(decode(&typo).is_err(), "typo at {} accepted", pos);
            }
        }
    }

    #[test]
    fn rejects_garbage_and_mixed_up_versions() {
        assert!(decode("").is_err());
        assert!(decode("hello").is_err());
        assert!(decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
        let id = Identity::generate().public();
        // Too short, an unknown version 0, and a newer version.
        let mut short = vec![1];
        short.extend_from_slice(id.as_bytes());
        assert!(decode(&encode_data(&short)).is_err());
        let mut long = vec![0];
        long.extend_from_slice(id.as_bytes());
        long.extend_from_slice(&[5; 32]);
        assert!(decode(&encode_data(&long)).is_err());
        let mut future = vec![2];
        future.extend_from_slice(id.as_bytes());
        assert!(decode(&encode_data(&future)).unwrap_err().to_string().contains("newer version"));
    }
}
