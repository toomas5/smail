//! Identity -> address directory over pkarr.
//!
//! The contact code contains only the identity key. To find someone, we look up
//! a pkarr record *signed by their identity key* (Ed25519, the key type pkarr
//! uses) that lists their signed [`AddressRecord`]s as TXT entries under
//! `_smail`. Both the pkarr packet signature and each record's own signature are
//! checked, so a relay or DHT node cannot point us at an impostor; at worst it
//! can withhold the record.

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as B64};
use iroh::address_lookup::PkarrRelayClient;
use iroh::{Endpoint, PublicKey, SecretKey};
use iroh_dns::pkarr::SignedPacket;
use url::Url;

use super::Directory;
use crate::identity::{AddressRecord, Identity, IdentityPub, filter_address_records};

pub use iroh::address_lookup::N0_DNS_PKARR_RELAY_PROD as DEFAULT_PKARR_RELAY;

const TXT_NAME: &str = "_smail";
const PREFIX: &str = "r1=";
const TTL_SECS: u32 = 3600;

pub struct PkarrDirectory {
    client: PkarrRelayClient,
}

impl PkarrDirectory {
    pub fn new(endpoint: &Endpoint, relay: Url) -> Result<Self> {
        let dns = endpoint.dns_resolver().map_err(|e| anyhow!("dns resolver: {e}"))?.clone();
        Ok(Self { client: PkarrRelayClient::new(relay, endpoint.tls_config().clone(), dns) })
    }
}

/// Encode records as TXT values (each fits a 255-byte DNS string).
pub fn encode_records(records: &[AddressRecord]) -> Vec<String> {
    records
        .iter()
        .map(|r| format!("{PREFIX}{}", B64.encode(postcard::to_stdvec(r).expect("serialise record"))))
        .collect()
}

pub fn decode_records(id: &IdentityPub, txt: &[String]) -> Vec<AddressRecord> {
    let parsed = txt
        .iter()
        .filter_map(|t| t.strip_prefix(PREFIX))
        .filter_map(|b| B64.decode(b).ok())
        .filter_map(|b| postcard::from_bytes::<AddressRecord>(&b).ok())
        .collect();
    filter_address_records(id, parsed)
}

pub fn build_packet(identity: &Identity, records: &[AddressRecord]) -> Result<SignedPacket> {
    let sk = SecretKey::from_bytes(identity.signing_seed());
    SignedPacket::from_txt_strings(&sk, TXT_NAME, encode_records(records), TTL_SECS)
        .map_err(|e| anyhow!("building address announcement: {e}"))
}

#[async_trait]
impl Directory for PkarrDirectory {
    async fn publish(&self, identity: &Identity, records: &[AddressRecord]) -> Result<()> {
        let packet = build_packet(identity, records)?;
        self.client.publish(&packet).await.map_err(|e| anyhow!("publishing address: {e}"))
    }

    async fn resolve(&self, id: &IdentityPub) -> Result<Vec<AddressRecord>> {
        let pk = PublicKey::from_bytes(id.as_bytes()).map_err(|_| anyhow!("invalid identity key"))?;
        let packet = self.client.resolve(pk).await.map_err(|e| anyhow!("looking up contact: {e}"))?;
        // `resolve` verified the packet signature against `pk` (= the identity key).
        Ok(decode_records(id, &packet.txt_records(TXT_NAME)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_key_is_a_valid_pkarr_key() {
        let id = Identity::generate();
        let sk = SecretKey::from_bytes(id.signing_seed());
        assert_eq!(sk.public().as_bytes(), id.public().as_bytes());
    }

    #[test]
    fn packet_roundtrip_and_verification() {
        let id = Identity::generate();
        let recs = vec![id.sign_address("iroh", vec![7; 32], 5)];
        let packet = build_packet(&id, &recs).unwrap();
        let parsed = SignedPacket::from_bytes(packet.as_bytes()).unwrap();
        assert_eq!(parsed.public_key().as_bytes(), id.public().as_bytes());
        assert_eq!(decode_records(&id.public(), &parsed.txt_records(TXT_NAME)), recs);

        // Records signed by someone else are ignored even inside a valid packet.
        let other = Identity::generate();
        let forged = vec![other.sign_address("iroh", vec![9; 32], 6)];
        let txt = encode_records(&forged);
        assert!(decode_records(&id.public(), &txt).is_empty());
    }
}
