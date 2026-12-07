//! The master key: one random 32-byte secret from which the identity-file and
//! database keys are derived. It lives in the OS key store (Windows Credential
//! Manager / DPAPI, Linux Secret Service) or, when there is none or the user asks
//! for one, is wrapped with a passphrase via Argon2id.
//!
//! The data folder alone is therefore useless: copied to another machine or user
//! account it cannot be opened without the OS-stored key or the passphrase.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{KdfParams, argon2id, open, seal};
use crate::util::random_bytes;

const KEYRING_SERVICE: &str = "smail";

pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

#[derive(Serialize, Deserialize)]
enum KeystoreFile {
    /// Key is in the OS key store under (`smail`, `entry`).
    Keyring { entry: String },
    /// Key is wrapped with a passphrase.
    Passphrase { salt: [u8; 16], params: KdfParams, wrapped: Vec<u8> },
}

/// How to protect a newly created master key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    /// Use the OS key store; fall back to a passphrase if there is none.
    Auto,
    /// Always use a passphrase.
    Passphrase,
}

/// Asks the user for things. The TUI and CLI provide implementations.
pub trait Prompt {
    /// Ask for a passphrase. With `confirm`, ask twice and require a match.
    fn passphrase(&mut self, prompt: &str, confirm: bool) -> Result<Zeroizing<String>>;
    /// Tell the user something.
    fn info(&mut self, msg: &str);
}

const WRAP_AAD: &[u8] = b"smail/master-key";

pub fn exists(path: &Path) -> bool {
    path.exists()
}

fn keyring_store(entry: &str, key: &[u8; 32]) -> Result<()> {
    let e = keyring::Entry::new(KEYRING_SERVICE, entry).map_err(|e| anyhow!("{e}"))?;
    e.set_secret(key).map_err(|e| anyhow!("{e}"))?;
    // Read back to be sure the store really works (some headless setups accept
    // writes into a session that vanishes).
    let back = Zeroizing::new(e.get_secret().map_err(|e| anyhow!("{e}"))?);
    if back.as_slice() != key {
        bail!("OS key store did not return the stored key");
    }
    Ok(())
}

fn keyring_load(entry: &str) -> Result<MasterKey> {
    let e = keyring::Entry::new(KEYRING_SERVICE, entry).map_err(|e| anyhow!("OS key store unavailable: {e}"))?;
    let secret = Zeroizing::new(e.get_secret().map_err(|e| match e {
        keyring::Error::NoEntry => anyhow!(
            "this data folder's key is not in this account's OS key store \
             (was the folder copied from another user or machine?)"
        ),
        other => anyhow!("could not read the key from the OS key store: {other}"),
    })?);
    let b: [u8; 32] = secret.as_slice().try_into().map_err(|_| anyhow!("OS key store returned a malformed key"))?;
    Ok(MasterKey::from_bytes(b))
}

fn wrap_with_passphrase(key: &MasterKey, prompt: &mut dyn Prompt, params: KdfParams) -> Result<KeystoreFile> {
    let pass = prompt.passphrase("Choose a passphrase to protect your smail data", true)?;
    if pass.is_empty() {
        bail!("an empty passphrase is not allowed");
    }
    let salt: [u8; 16] = random_bytes();
    let kek = argon2id(pass.as_bytes(), &salt, params)?;
    let wrapped = seal(&kek, WRAP_AAD, key.as_bytes());
    Ok(KeystoreFile::Passphrase { salt, params, wrapped })
}

/// Create a new master key and record how it is protected in `path`.
pub fn create(path: &Path, mode: KeyMode, prompt: &mut dyn Prompt) -> Result<MasterKey> {
    create_with_params(path, mode, prompt, KdfParams::DEFAULT)
}

pub fn create_with_params(path: &Path, mode: KeyMode, prompt: &mut dyn Prompt, params: KdfParams) -> Result<MasterKey> {
    if path.exists() {
        bail!("a key already exists at {}", path.display());
    }
    let key = MasterKey::from_bytes(random_bytes());
    let file = match mode {
        KeyMode::Passphrase => wrap_with_passphrase(&key, prompt, params)?,
        KeyMode::Auto => {
            let entry = format!("master-{}", hex::encode(random_bytes::<8>()));
            match keyring_store(&entry, key.as_bytes()) {
                Ok(()) => KeystoreFile::Keyring { entry },
                Err(e) => {
                    prompt.info(&format!(
                        "No usable OS key store ({e}). Your data will be protected with a passphrase instead."
                    ));
                    wrap_with_passphrase(&key, prompt, params)?
                }
            }
        }
    };
    let bytes = postcard::to_stdvec(&file)?;
    write_private(path, &bytes)?;
    Ok(key)
}

/// Load the master key described by `path`, prompting for a passphrase if needed.
pub fn load(path: &Path, prompt: &mut dyn Prompt) -> Result<MasterKey> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let file: KeystoreFile = postcard::from_bytes(&bytes).context("keystore file is corrupt")?;
    match file {
        KeystoreFile::Keyring { entry } => keyring_load(&entry),
        KeystoreFile::Passphrase { salt, params, wrapped } => {
            for attempt in 0..3 {
                let pass = prompt.passphrase("Passphrase", false)?;
                let kek = argon2id(pass.as_bytes(), &salt, params)?;
                if let Ok(pt) = open(&kek, WRAP_AAD, &wrapped) {
                    let pt = Zeroizing::new(pt);
                    let b: [u8; 32] = pt.as_slice().try_into().map_err(|_| anyhow!("malformed key"))?;
                    return Ok(MasterKey::from_bytes(b));
                }
                if attempt < 2 {
                    prompt.info("Wrong passphrase, try again.");
                }
            }
            bail!("wrong passphrase")
        }
    }
}

/// Whether opening this profile asks for a passphrase (else the OS key
/// store opens it without asking).
pub fn asks_passphrase(path: &Path) -> bool {
    fs::read(path)
        .ok()
        .and_then(|b| postcard::from_bytes::<KeystoreFile>(&b).ok())
        .is_some_and(|f| matches!(f, KeystoreFile::Passphrase { .. }))
}

/// Remove the OS key store entry (used when deleting a profile).
pub fn destroy(path: &Path) -> Result<()> {
    if let Ok(bytes) = fs::read(path)
        && let Ok(KeystoreFile::Keyring { entry }) = postcard::from_bytes(&bytes)
        && let Ok(e) = keyring::Entry::new(KEYRING_SERVICE, &entry)
    {
        let _ = e.delete_credential();
    }
    let _ = fs::remove_file(path);
    Ok(())
}

/// Write a file readable only by the current user (on Unix; Windows profile
/// folders are already per-user).
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Scripted prompt for tests.
    pub struct FixedPrompt(pub Vec<String>);

    impl Prompt for FixedPrompt {
        fn passphrase(&mut self, _p: &str, _c: bool) -> Result<Zeroizing<String>> {
            if self.0.is_empty() {
                bail!("no more passphrases");
            }
            Ok(Zeroizing::new(self.0.remove(0)))
        }
        fn info(&mut self, _m: &str) {}
    }

    #[test]
    fn passphrase_mode_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keystore");
        let k =
            create_with_params(&p, KeyMode::Passphrase, &mut FixedPrompt(vec!["pw".into()]), KdfParams::TEST).unwrap();
        let k2 = load(&p, &mut FixedPrompt(vec!["nope".into(), "pw".into()])).unwrap();
        assert_eq!(k.as_bytes(), k2.as_bytes());
        assert!(load(&p, &mut FixedPrompt(vec!["a".into(), "b".into(), "c".into()])).is_err());
        let raw = fs::read(&p).unwrap();
        assert!(!raw.windows(32).any(|w| w == k.as_bytes()));
    }
}
