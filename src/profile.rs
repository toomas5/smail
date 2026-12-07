//! First-run setup and unlocking: master key -> identity file -> database.
//! Also the passphrase-protected identity backup (export / import).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{KdfParams, argon2id, hkdf32, open, seal};
use crate::identity::{Identity, IdentitySecrets};
use crate::keystore::{self, KeyMode, MasterKey, Prompt, write_private};
use crate::paths::Paths;
use crate::sanitize::{MAX_NAME_CHARS, sanitize_line};
use crate::store::Store;
use crate::util::random_bytes;

const IDENTITY_AAD: &[u8] = b"smail/identity-file";
const EXPORT_MAGIC: [u8; 8] = *b"SMAIL-ID";
const EXPORT_AAD: &[u8] = b"smail/identity-export";

pub struct Profile {
    pub identity: Identity,
    pub store: Store,
}

pub fn is_initialized(paths: &Paths) -> bool {
    paths.identity().exists() && paths.keystore().exists()
}

fn identity_key(master: &MasterKey) -> Zeroizing<[u8; 32]> {
    hkdf32(b"smail", master.as_bytes(), b"smail/identity")
}

fn write_identity(path: &Path, master: &MasterKey, secrets: &IdentitySecrets) -> Result<()> {
    let pt = Zeroizing::new(postcard::to_stdvec(secrets)?);
    write_private(path, &seal(&identity_key(master), IDENTITY_AAD, &pt))
}

fn read_identity(path: &Path, master: &MasterKey) -> Result<Identity> {
    let blob = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let pt =
        Zeroizing::new(open(&identity_key(master), IDENTITY_AAD, &blob).context("identity file cannot be decrypted")?);
    let secrets: IdentitySecrets = postcard::from_bytes(&pt).context("identity file is corrupt")?;
    Ok(Identity::from_secrets(secrets))
}

fn finish(paths: &Paths, master: &MasterKey, secrets: &IdentitySecrets, display_name: &str) -> Result<Profile> {
    write_identity(&paths.identity(), master, secrets)?;
    let store = Store::open(&paths.db(), master)?;
    store.meta_set("display_name", &sanitize_line(display_name, MAX_NAME_CHARS))?;
    Ok(Profile { identity: Identity::from_secrets(secrets.clone()), store })
}

/// Create a brand new identity in `paths`.
pub fn create(paths: &Paths, mode: KeyMode, display_name: &str, prompt: &mut dyn Prompt) -> Result<Profile> {
    create_with_params(paths, mode, display_name, prompt, KdfParams::DEFAULT)
}

pub fn create_with_params(
    paths: &Paths,
    mode: KeyMode,
    display_name: &str,
    prompt: &mut dyn Prompt,
    params: KdfParams,
) -> Result<Profile> {
    if paths.identity().exists() || paths.keystore().exists() {
        bail!("an identity already exists in {}", paths.dir.display());
    }
    let master = keystore::create_with_params(&paths.keystore(), mode, prompt, params)?;
    let id = Identity::generate();
    finish(paths, &master, id.secrets(), display_name)
}

/// Unlock an existing profile.
pub fn open_profile(paths: &Paths, prompt: &mut dyn Prompt) -> Result<Profile> {
    if !is_initialized(paths) {
        bail!("no smail identity in {}", paths.dir.display());
    }
    // A database smail can't open is refused before any passphrase.
    Store::check_header_at(&paths.db())?;
    let master = keystore::load(&paths.keystore(), prompt)?;
    let identity = read_identity(&paths.identity(), &master)?;
    let store = Store::open(&paths.db(), &master)?;
    Ok(Profile { identity, store })
}

#[derive(Serialize, Deserialize)]
struct ExportFile {
    magic: [u8; 8],
    salt: [u8; 16],
    params: KdfParams,
    sealed: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct ExportPayload {
    secrets: IdentitySecrets,
    display_name: String,
}

/// Write a passphrase-encrypted backup of the identity (not the history).
pub fn export_identity(profile: &Profile, out: &Path, prompt: &mut dyn Prompt) -> Result<()> {
    export_with_params(profile, out, prompt, KdfParams::DEFAULT)
}

pub fn export_with_params(profile: &Profile, out: &Path, prompt: &mut dyn Prompt, params: KdfParams) -> Result<()> {
    if out.exists() {
        bail!("{} already exists; refusing to overwrite", out.display());
    }
    let pass = prompt.passphrase("Choose a passphrase for the backup file", true)?;
    if pass.chars().count() < 8 {
        bail!("use a backup passphrase of at least 8 characters");
    }
    let display_name: String = profile.store.meta_get("display_name")?.unwrap_or_default();
    let payload = ExportPayload { secrets: profile.identity.secrets().clone(), display_name };
    let pt = Zeroizing::new(postcard::to_stdvec(&payload)?);
    let salt = random_bytes();
    let key = argon2id(pass.as_bytes(), &salt, params)?;
    let file = ExportFile { magic: EXPORT_MAGIC, salt, params, sealed: seal(&key, EXPORT_AAD, &pt) };
    write_private(out, &postcard::to_stdvec(&file)?)
}

/// Restore an identity from a backup into an empty data folder.
pub fn import_identity(paths: &Paths, file: &Path, mode: KeyMode, prompt: &mut dyn Prompt) -> Result<Profile> {
    import_with_params(paths, file, mode, prompt, KdfParams::DEFAULT)
}

pub fn import_with_params(
    paths: &Paths,
    file: &Path,
    mode: KeyMode,
    prompt: &mut dyn Prompt,
    params: KdfParams,
) -> Result<Profile> {
    if paths.identity().exists() || paths.keystore().exists() {
        bail!("{} already has an identity; import into an empty data folder", paths.dir.display());
    }
    let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let ef: ExportFile = postcard::from_bytes(&bytes).map_err(|_| anyhow!("not a smail identity backup"))?;
    if ef.magic != EXPORT_MAGIC {
        bail!("not a smail identity backup");
    }
    let pass = prompt.passphrase("Backup passphrase", false)?;
    let key = argon2id(pass.as_bytes(), &ef.salt, ef.params)?;
    let pt =
        Zeroizing::new(open(&key, EXPORT_AAD, &ef.sealed).map_err(|_| anyhow!("wrong passphrase or damaged backup"))?);
    let payload: ExportPayload = postcard::from_bytes(&pt).context("backup is corrupt")?;
    let master = keystore::create_with_params(&paths.keystore(), mode, prompt, params)?;
    finish(paths, &master, &payload.secrets, &payload.display_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::tests::FixedPrompt;

    #[test]
    fn create_open_export_import() {
        let d1 = tempfile::tempdir().unwrap();
        let p1 = Paths::resolve(Some(d1.path().to_path_buf())).unwrap();
        let prof = create_with_params(
            &p1,
            KeyMode::Passphrase,
            "Alice\x1b[31m",
            &mut FixedPrompt(vec!["pw".into()]),
            KdfParams::TEST,
        )
        .unwrap();
        let id = prof.identity.public();
        assert_eq!(prof.store.meta_get::<String>("display_name").unwrap().unwrap(), "Alice[31m");
        drop(prof);

        let again = open_profile(&p1, &mut FixedPrompt(vec!["pw".into()])).unwrap();
        assert_eq!(again.identity.public(), id);

        let backup = d1.path().join("backup.smailid");
        export_with_params(&again, &backup, &mut FixedPrompt(vec!["backup-pass".into()]), KdfParams::TEST).unwrap();
        // Backup is not plaintext.
        let raw = fs::read(&backup).unwrap();
        assert!(!raw.windows(32).any(|w| w == again.identity.secrets().sign_seed));

        let d2 = tempfile::tempdir().unwrap();
        let p2 = Paths::resolve(Some(d2.path().to_path_buf())).unwrap();
        assert!(
            import_with_params(
                &p2,
                &backup,
                KeyMode::Passphrase,
                &mut FixedPrompt(vec!["wrong".into()]),
                KdfParams::TEST
            )
            .is_err()
        );
        let restored = import_with_params(
            &p2,
            &backup,
            KeyMode::Passphrase,
            &mut FixedPrompt(vec!["backup-pass".into(), "newpw".into()]),
            KdfParams::TEST,
        )
        .unwrap();
        assert_eq!(restored.identity.public(), id);
        assert_eq!(restored.identity.secrets().net_secret, again.identity.secrets().net_secret);
        // The post-quantum key comes back too: contacts see the same person.
        assert_eq!(restored.identity.pq_fp(), again.identity.pq_fp());
    }

    #[test]
    fn unknown_profiles_and_backups_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::resolve(Some(d.path().join("data"))).unwrap();
        let prof =
            create_with_params(&p, KeyMode::Passphrase, "Bob", &mut FixedPrompt(vec!["pw".into()]), KdfParams::TEST)
                .unwrap();
        drop(prof);
        // A database smail can't open: refused before the passphrase is
        // asked for (there's none to give here).
        rusqlite::Connection::open(p.db()).unwrap().execute("PRAGMA application_id = 0", []).unwrap();
        let err = open_profile(&p, &mut FixedPrompt(vec![])).err().expect("refused");
        assert!(format!("{err:#}").contains("can't open"), "{err:#}");
        // A file that isn't a smail backup.
        let file =
            ExportFile { magic: *b"SOMEFILE", salt: random_bytes(), params: KdfParams::TEST, sealed: vec![1; 64] };
        let backup = d.path().join("other.smailid");
        write_private(&backup, &postcard::to_stdvec(&file).unwrap()).unwrap();
        let p2 = Paths::resolve(Some(d.path().join("new"))).unwrap();
        let err = import_with_params(&p2, &backup, KeyMode::Passphrase, &mut FixedPrompt(vec![]), KdfParams::TEST)
            .err()
            .expect("refused");
        assert!(format!("{err:#}").contains("not a smail identity backup"), "{err:#}");
        assert!(!p2.identity().exists() && !p2.keystore().exists());
    }
}
