//! Where smail keeps its files, plus the single-instance lock.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

pub const DEFAULT_DIR_NAME: &str = "smail-data";

#[derive(Clone, Debug)]
pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    /// `custom`, or `%APPDATA%\smail-data` on Windows / `$XDG_DATA_HOME/smail-data`
    /// (`~/.local/share/smail-data`) on Linux.
    pub fn resolve(custom: Option<PathBuf>) -> Result<Self> {
        let dir = match custom {
            Some(d) => d,
            None => dirs::data_dir().ok_or_else(|| anyhow!("cannot find a data directory"))?.join(DEFAULT_DIR_NAME),
        };
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir })
    }

    pub fn keystore(&self) -> PathBuf {
        self.dir.join("keystore")
    }
    pub fn identity(&self) -> PathBuf {
        self.dir.join("identity.bin")
    }
    pub fn db(&self) -> PathBuf {
        self.dir.join("smail.db")
    }
    pub fn log(&self) -> PathBuf {
        self.dir.join("smail.log")
    }
    pub fn config(&self) -> PathBuf {
        self.dir.join("config.toml")
    }
    /// Tor directory cache and onion-service state (no keys; those stay in memory).
    pub fn tor(&self) -> PathBuf {
        self.dir.join("tor")
    }
    fn lock(&self) -> PathBuf {
        self.dir.join("lock")
    }

    /// Take an exclusive lock on the data folder for the life of the process so two
    /// copies of smail never write the same database (until [`unlock`]).
    pub fn lock_exclusive(&self) -> Result<()> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.lock())
            .context("creating lock file")?;
        let lock: &'static mut fd_lock::RwLock<File> = Box::leak(Box::new(fd_lock::RwLock::new(file)));
        match lock.try_write() {
            Ok(guard) => {
                // Held until the process exits (the OS releases it then) or
                // hands the folder over.
                *HELD.lock().expect("lock guard") = Some(guard);
                Ok(())
            }
            Err(_) => Err(anyhow!(
                "smail is already running with this data folder ({}). Close it first, \
                 or use --data-dir for a separate profile.",
                self.dir.display()
            )),
        }
    }
}

static HELD: std::sync::Mutex<Option<fd_lock::RwLockWriteGuard<'static, File>>> = std::sync::Mutex::new(None);

/// Let go of the data folder, for the smail that takes over (`/restart`).
/// Only after everything that writes to it has stopped.
pub fn unlock() {
    if let Ok(mut held) = HELD.lock() {
        held.take();
    }
}

/// Used by tests and tools that want a throwaway folder.
pub fn ensure_dir(p: &Path) -> Result<()> {
    fs::create_dir_all(p)?;
    Ok(())
}
