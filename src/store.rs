//! Encrypted local database.
//!
//! SQLite holds only opaque blobs: every record is serialised, padded and
//! sealed with XChaCha20-Poly1305 under a key derived from the master key,
//! with the table name and primary key bound as associated data (so rows
//! cannot be swapped).
//!
//! What someone with the file alone can see: how many rows each table has,
//! and which rows belong to the same (randomly identified) contact. Contents,
//! names, keys, session state, timestamps and dates are encrypted; record
//! sizes are padded to buckets so they don't reveal message or name lengths;
//! messages and outbox entries are keyed by random ids in tables without a
//! row order, so neither the order of a conversation nor the number of
//! messages ever stored can be read off the file. Peers are indexed by a keyed
//! hash of their identity, never the identity itself.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::crypto::ratchet::{AckTag, Session, SessionId};
use crate::crypto::wire::GroupId;
use crate::crypto::wire::MsgId;
use crate::crypto::{hkdf32, hmac_sha256, open, seal, sha256};
use crate::identity::IdentityPub;
use crate::keystore::MasterKey;
use crate::model::{Contact, Group, LocalId, OutboxEntry, OutboxKind, PendingRequest, StoredMessage};

/// Seals outbox entries and a chat message for [`Store::put_sealed`].
pub struct Sealer {
    key: Zeroizing<[u8; 32]>,
}

/// Records sealed by a [`Sealer`], waiting to be written.
#[derive(Default)]
pub struct SealedRows {
    message: Option<(LocalId, LocalId, Vec<u8>)>,
    outbox: Vec<(MsgId, LocalId, Vec<u8>)>,
}

impl Sealer {
    fn seal_rec<T: Serialize>(&self, table: &str, pk: &[u8], value: &T) -> Vec<u8> {
        let pt = Zeroizing::new(postcard::to_stdvec(value).expect("record serialisation cannot fail"));
        seal_raw(&self.key, table, pk, &pt, true)
    }

    pub fn add_outbox(&self, rows: &mut SealedRows, e: &OutboxEntry) {
        rows.outbox.push((e.wire_id, e.contact, self.seal_rec("outbox", &e.wire_id, e)));
    }

    pub fn set_message(&self, rows: &mut SealedRows, m: &StoredMessage) {
        rows.message = Some((m.id, m.contact, self.seal_rec("messages", &m.id, m)));
    }
}

/// What delivery needs of a pending outbox entry to choose it (see
/// [`Store::outbox_heads`]).
#[derive(Clone, Copy, Debug)]
pub struct OutboxHead {
    pub wire_id: MsgId,
    pub created_ms: u64,
    pub kind: OutboxKind,
    /// Group traffic.
    pub group: bool,
}

/// The data format. Records are read in exactly the shape they're written
/// in, so a new field or enum variant needs a new number.
const SCHEMA_VERSION: i64 = 1;
/// Marks a database as smail's in the SQLite header ("smai").
const APP_ID: i64 = 0x736D_6169;

/// Sessions kept per peer (older ones are dropped).
pub const MAX_SESSIONS_PER_PEER: usize = 4;

/// Index for a peer's rows: a keyed hash of their identity.
pub type PeerTag = [u8; 16];
const DAY_MS: u64 = 86_400_000;

/// Smallest padded record. Records up to 4 KiB are padded to a power of two
/// (256, 512, …, 4096 bytes), so typical chat messages, names and contacts all
/// look alike; larger ones use Padmé buckets (at most ~6 % overhead).
const MIN_RECORD: usize = 256;
const POW2_UP_TO: usize = 4096;
/// Marks where the padding starts (ISO/IEC 7816-4 style: 0x80, then zeros).
const PAD_MARK: u8 = 0x80;

const SCHEMA: &str = "
    PRAGMA secure_delete = ON;
    PRAGMA foreign_keys = OFF;
    CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS contacts (id BLOB PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS messages (
        id BLOB PRIMARY KEY,
        contact BLOB NOT NULL,
        v BLOB NOT NULL) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS messages_contact ON messages(contact);
    CREATE TABLE IF NOT EXISTS outbox (
        id BLOB PRIMARY KEY,
        contact BLOB NOT NULL,
        v BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS seen (
        contact BLOB NOT NULL,
        id BLOB NOT NULL,
        v BLOB NOT NULL,
        PRIMARY KEY (contact, id)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS requests (id BLOB PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS groups (id BLOB PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (
        peer BLOB NOT NULL,
        id BLOB NOT NULL,
        v BLOB NOT NULL,
        PRIMARY KEY (peer, id));
    CREATE TABLE IF NOT EXISTS frames (
        peer BLOB NOT NULL,
        hash BLOB NOT NULL,
        v BLOB NOT NULL,
        PRIMARY KEY (peer, hash)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS file_chunks (
        file BLOB NOT NULL,
        idx INTEGER NOT NULL,
        contact BLOB NOT NULL,
        v BLOB NOT NULL,
        PRIMARY KEY (file, idx));
    CREATE TABLE IF NOT EXISTS dropped_files (id BLOB PRIMARY KEY, v BLOB NOT NULL);";

pub struct Store {
    conn: Connection,
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store(..)")
    }
}

fn aad_with(prefix: &[u8], table: &str, pk: &[u8]) -> Vec<u8> {
    let mut v = prefix.to_vec();
    v.extend_from_slice(table.as_bytes());
    v.push(0);
    v.extend_from_slice(pk);
    v
}

fn aad(table: &str, pk: &[u8]) -> Vec<u8> {
    aad_with(b"smail/db/", table, pk)
}

/// Padmé: round up so that only O(log log n) bits of the length remain.
fn padme(n: usize) -> usize {
    if n < 2 {
        return n;
    }
    let e = usize::BITS - 1 - n.leading_zeros();
    let s = u32::BITS - e.leading_zeros();
    let mask = (1usize << (e - s)) - 1;
    (n + mask) & !mask
}

/// The padded size for `n` bytes of data plus the padding mark.
fn bucket(n: usize) -> usize {
    let n = n + 1;
    if n <= POW2_UP_TO { n.max(MIN_RECORD).next_power_of_two() } else { padme(n) }
}

/// `data ‖ 0x80 ‖ 0x00…`, to the record's bucket (or just the mark for
/// fixed-size records, which reveal nothing by their length).
fn pad(data: &[u8], to_bucket: bool) -> Zeroizing<Vec<u8>> {
    let len = if to_bucket { bucket(data.len()) } else { data.len() + 1 };
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.extend_from_slice(data);
    out.push(PAD_MARK);
    out.resize(len, 0);
    out
}

fn unpad(mut data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let end = data.iter().rposition(|&b| b != 0).context("corrupt record padding")?;
    if data[end] != PAD_MARK {
        bail!("corrupt record padding");
    }
    data.truncate(end);
    Ok(data)
}

fn seal_raw(key: &[u8; 32], table: &str, pk: &[u8], data: &[u8], to_bucket: bool) -> Vec<u8> {
    seal(key, &aad(table, pk), &pad(data, to_bucket))
}

fn open_raw(key: &[u8; 32], table: &str, pk: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    unpad(Zeroizing::new(open(key, &aad(table, pk), blob)?))
}

fn day_of(now_ms: u64) -> u64 {
    now_ms / DAY_MS
}

/// What smail says about a database it can't open.
fn unknown_data_error() -> anyhow::Error {
    anyhow!(
        "this data folder holds data smail can't open, so it was left as it is. To start over: \
         `smail wipe` deletes it, or run smail with --data-dir and an empty folder"
    )
}

fn newer_data_error(format: i64) -> anyhow::Error {
    anyhow!("this data folder was created by a newer smail (data format {format}); use that version or newer")
}

/// Open only smail's own databases, in a format this smail knows. Only the
/// header is read (plain numbers, no key needed), before anything is written,
/// so a refused file stays exactly as it was.
fn check_header(conn: &Connection) -> Result<()> {
    let app: i64 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let format: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let has_tables: bool =
        conn.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table')", [], |r| r.get(0))?;
    match (app, format) {
        // A new, empty file.
        (0, 0) if !has_tables => Ok(()),
        (APP_ID, SCHEMA_VERSION) => Ok(()),
        (APP_ID, f) if f > SCHEMA_VERSION => Err(newer_data_error(f)),
        _ => Err(unknown_data_error()),
    }
}

impl Store {
    pub fn open(path: &Path, master: &MasterKey) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
        check_header(&conn)?;
        // A write-ahead log: each write waits for the disk once instead of
        // several times (synchronous stays FULL, so nothing acknowledged is
        // lost). It keeps smail.db-wal and smail.db-shm beside the database.
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        Self::init(conn, master)
    }

    /// Refuse the database at `path` if smail can't open it (see
    /// [`check_header`]), before asking for a passphrase.
    pub fn check_header_at(path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let conn = Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
        check_header(&conn)
    }

    pub fn open_in_memory(master: &MasterKey) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, master)
    }

    fn init(conn: Connection, master: &MasterKey) -> Result<Self> {
        // A new database is marked as smail's before anything goes in.
        let app: i64 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        if app == 0 {
            conn.execute_batch(&format!("PRAGMA application_id = {APP_ID}; PRAGMA user_version = {SCHEMA_VERSION};"))?;
        }
        conn.execute_batch(SCHEMA)?;
        let store = Self { conn, key: hkdf32(b"smail", master.as_bytes(), b"smail/db") };
        store.check_key()?;
        Ok(store)
    }

    /// Detect a wrong master key up front rather than failing on the first
    /// read. The check record also holds the format number, and its own
    /// shape never changes, so any smail can read it.
    fn check_key(&self) -> Result<()> {
        let existing: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM meta WHERE k = 'check'", [], |r| r.get(0)).optional()?;
        let Some(blob) = existing else {
            let blob = seal(&self.key, &aad("meta", b"check"), &postcard::to_stdvec(&SCHEMA_VERSION)?);
            self.conn.execute("INSERT INTO meta (k, v) VALUES ('check', ?1)", params![blob])?;
            return Ok(());
        };
        let pt = open(&self.key, &aad("meta", b"check"), &blob).context("database key is wrong")?;
        match postcard::from_bytes::<i64>(&pt).context("corrupt version record")? {
            SCHEMA_VERSION => Ok(()),
            f if f > SCHEMA_VERSION => Err(newer_data_error(f)),
            _ => Err(unknown_data_error()),
        }
    }

    fn seal_rec<T: Serialize>(&self, table: &str, pk: &[u8], value: &T) -> Vec<u8> {
        let pt = Zeroizing::new(postcard::to_stdvec(value).expect("record serialisation cannot fail"));
        seal_raw(&self.key, table, pk, &pt, true)
    }

    /// For small fixed-size records, whose length says nothing.
    fn seal_fixed<T: Serialize>(&self, table: &str, pk: &[u8], value: &T) -> Vec<u8> {
        let pt = Zeroizing::new(postcard::to_stdvec(value).expect("record serialisation cannot fail"));
        seal_raw(&self.key, table, pk, &pt, false)
    }

    fn unseal<T: DeserializeOwned>(&self, table: &str, pk: &[u8], blob: &[u8]) -> Result<T> {
        let pt = open_raw(&self.key, table, pk, blob)?;
        postcard::from_bytes(&pt).context("corrupt record")
    }

    // ---- meta -------------------------------------------------------------

    pub fn meta_get<T: DeserializeOwned>(&self, k: &str) -> Result<Option<T>> {
        let blob: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0)).optional()?;
        blob.map(|b| self.unseal("meta", k.as_bytes(), &b)).transpose()
    }

    pub fn meta_set<T: Serialize>(&self, k: &str, v: &T) -> Result<()> {
        let blob = self.seal_rec("meta", k.as_bytes(), v);
        self.conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)", params![k, blob])?;
        Ok(())
    }

    // ---- contacts ---------------------------------------------------------

    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM contacts")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.unseal::<Contact>("contacts", &id, &v)?);
        }
        out.sort_by_key(|c| c.added_ms);
        Ok(out)
    }

    pub fn get_contact(&self, id: &LocalId) -> Result<Option<Contact>> {
        let blob: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM contacts WHERE id = ?1", [&id[..]], |r| r.get(0)).optional()?;
        blob.map(|b| self.unseal::<Contact>("contacts", id, &b)).transpose()
    }

    pub fn put_contact(&self, c: &Contact) -> Result<()> {
        let blob = self.seal_rec("contacts", &c.id, c);
        self.conn.execute("INSERT OR REPLACE INTO contacts (id, v) VALUES (?1, ?2)", params![&c.id[..], blob])?;
        Ok(())
    }

    /// Remove a contact and everything belonging to them.
    pub fn delete_contact(&mut self, id: &LocalId) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM contacts WHERE id = ?1", [&id[..]])?;
        tx.execute("DELETE FROM messages WHERE contact = ?1", [&id[..]])?;
        tx.execute("DELETE FROM outbox WHERE contact = ?1", [&id[..]])?;
        tx.execute("DELETE FROM seen WHERE contact = ?1", [&id[..]])?;
        tx.execute("DELETE FROM file_chunks WHERE contact = ?1", [&id[..]])?;
        tx.commit()?;
        Ok(())
    }

    // ---- groups -----------------------------------------------------------

    pub fn groups(&self) -> Result<Vec<Group>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM groups")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.unseal::<Group>("groups", &id, &v)?);
        }
        out.sort_by_key(|g| g.added_ms);
        Ok(out)
    }

    pub fn get_group(&self, id: &LocalId) -> Result<Option<Group>> {
        let blob: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM groups WHERE id = ?1", [&id[..]], |r| r.get(0)).optional()?;
        blob.map(|b| self.unseal::<Group>("groups", id, &b)).transpose()
    }

    pub fn group_by_gid(&self, gid: &GroupId) -> Result<Option<Group>> {
        Ok(self.groups()?.into_iter().find(|g| &g.gid == gid))
    }

    pub fn put_group(&self, g: &Group) -> Result<()> {
        let blob = self.seal_rec("groups", &g.id, g);
        self.conn.execute("INSERT OR REPLACE INTO groups (id, v) VALUES (?1, ?2)", params![&g.id[..], blob])?;
        Ok(())
    }

    /// Remove a group's chat: its messages, files and dedupe entries (the
    /// group record itself is kept or replaced by the caller).
    pub fn delete_group_history(&mut self, id: &LocalId) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM messages WHERE contact = ?1", [&id[..]])?;
        tx.execute("DELETE FROM seen WHERE contact = ?1", [&id[..]])?;
        tx.execute("DELETE FROM file_chunks WHERE contact = ?1", [&id[..]])?;
        tx.commit()?;
        Ok(())
    }

    /// Remove a group completely: its record and its chat.
    pub fn delete_group(&mut self, id: &LocalId) -> Result<()> {
        self.delete_group_history(id)?;
        self.conn.execute("DELETE FROM groups WHERE id = ?1", [&id[..]])?;
        Ok(())
    }

    // ---- messages ---------------------------------------------------------

    pub fn insert_message(&self, m: &StoredMessage) -> Result<()> {
        let blob = self.seal_rec("messages", &m.id, m);
        self.conn.execute(
            "INSERT INTO messages (id, contact, v) VALUES (?1, ?2, ?3)",
            params![&m.id[..], &m.contact[..], blob],
        )?;
        Ok(())
    }

    pub fn update_message(&self, m: &StoredMessage) -> Result<()> {
        let blob = self.seal_rec("messages", &m.id, m);
        self.conn.execute("UPDATE messages SET v = ?2 WHERE id = ?1", params![&m.id[..], blob])?;
        Ok(())
    }

    pub fn get_message(&self, id: &LocalId) -> Result<Option<StoredMessage>> {
        let blob: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM messages WHERE id = ?1", [&id[..]], |r| r.get(0)).optional()?;
        blob.map(|b| self.unseal::<StoredMessage>("messages", id, &b)).transpose()
    }

    fn seen_blob(&self, contact: &LocalId, wire_id: &[u8; 16], now_ms: u64) -> Vec<u8> {
        self.seal_fixed("seen", &[&contact[..], &wire_id[..]].concat(), &day_of(now_ms))
    }

    /// Store an incoming message exactly once. Returns `false` if this
    /// `(contact, wire_id)` was seen before (a retry), in which case nothing changes.
    pub fn receive_message(&mut self, m: &StoredMessage, now_ms: u64) -> Result<bool> {
        let blob = self.seal_rec("messages", &m.id, m);
        let seen = self.seen_blob(&m.contact, &m.wire_id, now_ms);
        let tx = self.conn.transaction()?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO seen (contact, id, v) VALUES (?1, ?2, ?3)",
            params![&m.contact[..], &m.wire_id[..], seen],
        )?;
        if inserted == 1 {
            tx.execute(
                "INSERT INTO messages (id, contact, v) VALUES (?1, ?2, ?3)",
                params![&m.id[..], &m.contact[..], blob],
            )?;
        }
        tx.commit()?;
        Ok(inserted == 1)
    }

    /// Mark a wire id as seen without storing a message (for non-text reliable
    /// messages such as contact accepts). Returns `false` if already seen.
    pub fn mark_seen(&self, contact: &LocalId, wire_id: &[u8; 16], now_ms: u64) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO seen (contact, id, v) VALUES (?1, ?2, ?3)",
            params![&contact[..], &wire_id[..], self.seen_blob(contact, wire_id, now_ms)],
        )?;
        Ok(n == 1)
    }

    /// All of a contact's messages, oldest first. The table keeps no order,
    /// so they are sorted by their (encrypted) timestamps.
    fn all_messages(&self, contact: &LocalId) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM messages WHERE contact = ?1")?;
        let rows = stmt.query_map([&contact[..]], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.unseal::<StoredMessage>("messages", &id, &v)?);
        }
        out.sort_by_key(|m| (m.local_ms, m.sent_ms, m.id));
        Ok(out)
    }

    /// The latest `limit` messages for a contact, oldest first.
    pub fn recent_messages(&self, contact: &LocalId, limit: usize) -> Result<Vec<StoredMessage>> {
        let mut all = self.all_messages(contact)?;
        let skip = all.len().saturating_sub(limit);
        all.drain(..skip);
        Ok(all)
    }

    /// Delete messages stored before `cutoff_ms`, oldest first, stopping at the
    /// first newer one. Returns how many were removed.
    pub fn delete_messages_before(&self, contact: &LocalId, cutoff_ms: u64) -> Result<usize> {
        let mut doomed = Vec::new();
        for m in self.all_messages(contact)? {
            if m.local_ms >= cutoff_ms {
                break;
            }
            // Never delete something still waiting to be delivered.
            if m.status == crate::model::MsgStatus::Queued {
                continue;
            }
            doomed.push(m.id);
        }
        for id in &doomed {
            self.conn.execute("DELETE FROM messages WHERE id = ?1", [&id[..]])?;
            self.conn.execute("DELETE FROM file_chunks WHERE file = ?1", [&id[..]])?;
        }
        Ok(doomed.len())
    }

    pub fn clear_history(&self, contact: &LocalId) -> Result<()> {
        self.conn.execute("DELETE FROM messages WHERE contact = ?1", [&contact[..]])?;
        self.conn.execute("DELETE FROM file_chunks WHERE contact = ?1", [&contact[..]])?;
        Ok(())
    }

    /// Incoming files in a chat that are still arriving (for what's about to
    /// be deleted: their senders are told, see [`Store::drop_file`]).
    pub fn arriving_files(&self, contact: &LocalId, before_ms: Option<u64>) -> Result<Vec<StoredMessage>> {
        Ok(self
            .all_messages(contact)?
            .into_iter()
            .filter(|m| before_ms.is_none_or(|t| m.local_ms < t))
            .filter(|m| !m.outgoing && m.file.as_ref().is_some_and(|f| f.state == crate::model::FileState::Receiving))
            .collect())
    }

    /// Remember that an incoming file (by its message id) was deleted while
    /// it was arriving, until `until_ms`: parts still on their way are then
    /// taken and dropped instead of refused (refused, they would hold up
    /// everything else that sender has for us).
    pub fn drop_file(&self, id: &LocalId, until_ms: u64) -> Result<()> {
        let blob = self.seal_fixed("dropped_files", id, &until_ms);
        self.conn.execute("INSERT OR REPLACE INTO dropped_files (id, v) VALUES (?1, ?2)", params![&id[..], blob])?;
        Ok(())
    }

    /// Whether an incoming file was deleted while arriving (and not long ago).
    pub fn file_dropped(&self, id: &LocalId, now_ms: u64) -> Result<bool> {
        let blob: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM dropped_files WHERE id = ?1", [&id[..]], |r| r.get(0)).optional()?;
        let Some(blob) = blob else { return Ok(false) };
        let until: u64 = self.unseal("dropped_files", id, &blob)?;
        if until <= now_ms {
            self.conn.execute("DELETE FROM dropped_files WHERE id = ?1", [&id[..]])?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Forget dropped files whose time is up.
    pub fn prune_dropped_files(&self, now_ms: u64) -> Result<()> {
        let old: Vec<Vec<u8>> = {
            let mut stmt = self.conn.prepare("SELECT id, v FROM dropped_files")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
            let mut old = Vec::new();
            for row in rows {
                let (id, v) = row?;
                if self.unseal::<u64>("dropped_files", &id, &v).is_ok_and(|until| until <= now_ms) {
                    old.push(id);
                }
            }
            old
        };
        for id in old {
            self.conn.execute("DELETE FROM dropped_files WHERE id = ?1", [id])?;
        }
        Ok(())
    }

    /// Forget dedupe entries older than `max_age_days`. Their dates are
    /// encrypted, so this decrypts every entry: call it now and then, not often.
    pub fn prune_seen(&self, now_ms: u64, max_age_days: u64) -> Result<()> {
        let cutoff = day_of(now_ms).saturating_sub(max_age_days);
        let old_seen: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut stmt = self.conn.prepare("SELECT contact, id, v FROM seen")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
            let mut old = Vec::new();
            for row in rows {
                let (contact, id, v) = row?;
                let day: u64 = self.unseal("seen", &[&contact[..], &id[..]].concat(), &v)?;
                if day < cutoff {
                    old.push((contact, id));
                }
            }
            old
        };
        for (contact, id) in old_seen {
            self.conn.execute("DELETE FROM seen WHERE contact = ?1 AND id = ?2", params![contact, id])?;
        }
        let old_frames: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut stmt = self.conn.prepare("SELECT peer, hash, v FROM frames")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
            let mut old = Vec::new();
            for row in rows {
                let (peer, hash, v) = row?;
                let (_, day): (AckTag, u64) = self.unseal("frames", &[&peer[..], &hash[..]].concat(), &v)?;
                if day < cutoff {
                    old.push((peer, hash));
                }
            }
            old
        };
        for (peer, hash) in old_frames {
            self.conn.execute("DELETE FROM frames WHERE peer = ?1 AND hash = ?2", params![peer, hash])?;
        }
        Ok(())
    }

    /// Run `f` as one transaction: all its writes happen, or none. Several
    /// small writes are also much faster together (one wait for the disk).
    /// Not for code that starts a transaction of its own.
    pub fn atomically<T>(&self, f: impl FnOnce(&Store) -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let done = f(self).and_then(|v| Ok(self.conn.execute_batch("COMMIT").map(|_| v)?));
        if done.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
        done
    }

    // ---- outbox -----------------------------------------------------------

    pub fn outbox_put(&self, e: &OutboxEntry) -> Result<()> {
        let blob = self.seal_rec("outbox", &e.wire_id, e);
        self.conn.execute(
            "INSERT INTO outbox (id, contact, v) VALUES (?1, ?2, ?3)",
            params![&e.wire_id[..], &e.contact[..], blob],
        )?;
        Ok(())
    }

    /// Add several entries atomically, optionally with the chat message they
    /// belong to (e.g. a file's offer, all its chunks and its chat line).
    pub fn outbox_put_all(&mut self, entries: &[OutboxEntry], message: Option<&StoredMessage>) -> Result<()> {
        let sealer = self.sealer();
        let mut rows = SealedRows::default();
        for e in entries {
            sealer.add_outbox(&mut rows, e);
        }
        if let Some(m) = message {
            sealer.set_message(&mut rows, m);
        }
        self.put_sealed(rows)
    }

    /// Seals records without holding the store, so sealing a big file doesn't
    /// keep everything else waiting; [`Store::put_sealed`] then only writes.
    pub fn sealer(&self) -> Sealer {
        Sealer { key: self.key.clone() }
    }

    /// Write what a [`Sealer`] sealed, in one transaction.
    pub fn put_sealed(&mut self, rows: SealedRows) -> Result<()> {
        let tx = self.conn.transaction()?;
        if let Some((id, contact, blob)) = rows.message {
            tx.execute(
                "INSERT INTO messages (id, contact, v) VALUES (?1, ?2, ?3)",
                params![&id[..], &contact[..], blob],
            )?;
        }
        for (id, contact, blob) in rows.outbox {
            tx.execute(
                "INSERT INTO outbox (id, contact, v) VALUES (?1, ?2, ?3)",
                params![&id[..], &contact[..], blob],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Rewrite a pending entry. False if it's no longer pending (it was
    /// cancelled or taken back meanwhile): nothing is written then.
    pub fn outbox_update(&self, e: &OutboxEntry) -> Result<bool> {
        let blob = self.seal_rec("outbox", &e.wire_id, e);
        Ok(self.conn.execute("UPDATE outbox SET v = ?2 WHERE id = ?1", params![&e.wire_id[..], blob])? > 0)
    }

    /// The oldest pending entry for a contact that `pick` accepts.
    pub fn outbox_first(&self, contact: &LocalId, pick: impl Fn(&OutboxEntry) -> bool) -> Result<Option<OutboxEntry>> {
        Ok(self.outbox_for(contact)?.into_iter().find(|e| pick(e)))
    }

    /// What delivery needs of each pending entry for a contact, oldest first,
    /// without keeping the bodies. Reading the order means opening every
    /// entry, so delivery does it once per run and then fetches entries one
    /// by one ([`Store::outbox_get`]).
    pub fn outbox_heads(&self, contact: &LocalId) -> Result<Vec<OutboxHead>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM outbox WHERE contact = ?1")?;
        let rows = stmt.query_map([&contact[..]], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            let e = self.unseal::<OutboxEntry>("outbox", &id, &v)?;
            out.push(OutboxHead {
                wire_id: e.wire_id,
                created_ms: e.created_ms,
                kind: e.kind,
                group: e.group.is_some(),
            });
        }
        out.sort_by_key(|h| (h.created_ms, h.wire_id));
        Ok(out)
    }

    /// One pending entry, if it's still there.
    pub fn outbox_get(&self, wire_id: &MsgId) -> Result<Option<OutboxEntry>> {
        let blob: Option<Vec<u8>> =
            self.conn.query_row("SELECT v FROM outbox WHERE id = ?1", [&wire_id[..]], |r| r.get(0)).optional()?;
        blob.map(|b| self.unseal::<OutboxEntry>("outbox", wire_id, &b)).transpose()
    }

    pub fn outbox_remove(&self, wire_id: &[u8; 16]) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM outbox WHERE id = ?1", [&wire_id[..]])? > 0)
    }

    /// Pending entries for one contact, oldest first (by their encrypted creation time).
    pub fn outbox_for(&self, contact: &LocalId) -> Result<Vec<OutboxEntry>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM outbox WHERE contact = ?1")?;
        let rows = stmt.query_map([&contact[..]], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.unseal::<OutboxEntry>("outbox", &id, &v)?);
        }
        out.sort_by_key(|e| (e.created_ms, e.wire_id));
        Ok(out)
    }

    /// Contacts that have something waiting in the outbox.
    pub fn outbox_contacts(&self) -> Result<Vec<LocalId>> {
        let mut stmt = self.conn.prepare("SELECT DISTINCT contact FROM outbox")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(id) = <LocalId>::try_from(row?.as_slice()) {
                out.push(id);
            }
        }
        Ok(out)
    }

    // ---- contact requests -------------------------------------------------

    pub fn requests(&self) -> Result<Vec<PendingRequest>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM requests")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            out.push(self.unseal::<PendingRequest>("requests", &id, &v)?);
        }
        out.sort_by_key(|r| r.received_ms);
        Ok(out)
    }

    pub fn put_request(&self, r: &PendingRequest) -> Result<()> {
        let blob = self.seal_rec("requests", &r.id, r);
        self.conn.execute("INSERT OR REPLACE INTO requests (id, v) VALUES (?1, ?2)", params![&r.id[..], blob])?;
        Ok(())
    }

    pub fn remove_request(&self, id: &LocalId) -> Result<()> {
        self.conn.execute("DELETE FROM requests WHERE id = ?1", [&id[..]])?;
        Ok(())
    }

    // ---- sessions ---------------------------------------------------------

    pub fn peer_tag(&self, id: &IdentityPub) -> PeerTag {
        let mut input = b"smail/peer-tag/".to_vec();
        input.extend_from_slice(id.as_bytes());
        hmac_sha256(self.key.as_ref(), &input)[..16].try_into().expect("16")
    }

    fn session_pk(peer: &PeerTag, id: &SessionId) -> Vec<u8> {
        [&peer[..], &id[..]].concat()
    }

    pub fn sessions(&self, peer: &PeerTag) -> Result<Vec<Session>> {
        let mut stmt = self.conn.prepare("SELECT id, v FROM sessions WHERE peer = ?1")?;
        let rows = stmt.query_map([&peer[..]], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, v) = row?;
            let id: SessionId = id.as_slice().try_into().context("corrupt session id")?;
            out.push(self.unseal::<Session>("sessions", &Self::session_pk(peer, &id), &v)?);
        }
        Ok(out)
    }

    pub fn session(&self, peer: &PeerTag, id: &SessionId) -> Result<Option<Session>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT v FROM sessions WHERE peer = ?1 AND id = ?2", params![&peer[..], &id[..]], |r| r.get(0))
            .optional()?;
        blob.map(|b| self.unseal("sessions", &Self::session_pk(peer, id), &b)).transpose()
    }

    /// Save a session and drop the peer's oldest ones beyond the limit.
    pub fn put_session(&self, peer: &PeerTag, s: &Session) -> Result<()> {
        let blob = self.seal_rec("sessions", &Self::session_pk(peer, &s.id), s);
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions (peer, id, v) VALUES (?1, ?2, ?3)",
            params![&peer[..], &s.id[..], blob],
        )?;
        let mut all = self.sessions(peer)?;
        if all.len() > MAX_SESSIONS_PER_PEER {
            all.sort_by_key(|s| std::cmp::Reverse(s.last_recv_ms.max(s.created_ms)));
            for old in &all[MAX_SESSIONS_PER_PEER..] {
                self.delete_session(peer, &old.id)?;
            }
        }
        Ok(())
    }

    pub fn delete_session(&self, peer: &PeerTag, id: &SessionId) -> Result<()> {
        self.conn.execute("DELETE FROM sessions WHERE peer = ?1 AND id = ?2", params![&peer[..], &id[..]])?;
        Ok(())
    }

    /// Forget a peer's sessions and receipts (deleted contact, ignored request, key change).
    pub fn forget_peer(&self, peer: &PeerTag) -> Result<()> {
        self.conn.execute("DELETE FROM sessions WHERE peer = ?1", [&peer[..]])?;
        self.conn.execute("DELETE FROM frames WHERE peer = ?1", [&peer[..]])?;
        Ok(())
    }

    // ---- received frames (dedupe + receipts) --------------------------------

    pub fn frame_hash(raw: &[u8]) -> [u8; 16] {
        sha256(&[b"smail/frame", raw])[..16].try_into().expect("16")
    }

    /// The receipt we sent for this exact frame, if we processed it before.
    pub fn frame_ack(&self, peer: &PeerTag, hash: &[u8; 16]) -> Result<Option<AckTag>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT v FROM frames WHERE peer = ?1 AND hash = ?2", params![&peer[..], &hash[..]], |r| {
                r.get(0)
            })
            .optional()?;
        let rec: Option<(AckTag, u64)> =
            blob.map(|b| self.unseal("frames", &[&peer[..], &hash[..]].concat(), &b)).transpose()?;
        Ok(rec.map(|(ack, _)| ack))
    }

    pub fn put_frame_ack(&self, peer: &PeerTag, hash: &[u8; 16], ack: &AckTag, now_ms: u64) -> Result<()> {
        let blob = self.seal_fixed("frames", &[&peer[..], &hash[..]].concat(), &(*ack, day_of(now_ms)));
        self.conn.execute(
            "INSERT OR REPLACE INTO frames (peer, hash, v) VALUES (?1, ?2, ?3)",
            params![&peer[..], &hash[..], blob],
        )?;
        Ok(())
    }

    // ---- file chunks --------------------------------------------------------

    fn chunk_pk(file: &LocalId, idx: u32) -> Vec<u8> {
        [&file[..], &idx.to_be_bytes()[..]].concat()
    }

    /// Store a received chunk once. Returns `false` if it was already there.
    pub fn put_chunk(&self, file: &LocalId, contact: &LocalId, idx: u32, data: &[u8]) -> Result<bool> {
        // Padded too, so the last chunk doesn't give away the exact file size.
        let blob = seal_raw(&self.key, "file_chunks", &Self::chunk_pk(file, idx), data, true);
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO file_chunks (file, idx, contact, v) VALUES (?1, ?2, ?3, ?4)",
            params![&file[..], idx as i64, &contact[..], blob],
        )?;
        Ok(n == 1)
    }

    pub fn chunk_count(&self, file: &LocalId) -> Result<u32> {
        let n: i64 =
            self.conn.query_row("SELECT COUNT(*) FROM file_chunks WHERE file = ?1", [&file[..]], |r| r.get(0))?;
        Ok(n as u32)
    }

    /// Visit a file's chunks in order. Returns how many there were.
    pub fn for_each_chunk(&self, file: &LocalId, mut f: impl FnMut(&[u8]) -> Result<()>) -> Result<u32> {
        let mut stmt = self.conn.prepare("SELECT idx, v FROM file_chunks WHERE file = ?1 ORDER BY idx ASC")?;
        let mut rows = stmt.query([&file[..]])?;
        let mut n = 0;
        while let Some(row) = rows.next()? {
            let idx: i64 = row.get(0)?;
            let v: Vec<u8> = row.get(1)?;
            let data = open_raw(&self.key, "file_chunks", &Self::chunk_pk(file, idx as u32), &v)?;
            f(&data)?;
            n += 1;
        }
        Ok(n)
    }

    pub fn delete_chunks(&self, file: &LocalId) -> Result<()> {
        self.conn.execute("DELETE FROM file_chunks WHERE file = ?1", [&file[..]])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::model::{ContactState, MsgStatus, OutboxKind};
    use crate::util::random_bytes;

    fn master() -> MasterKey {
        MasterKey::from_bytes(random_bytes())
    }

    fn msg(contact: LocalId, text: &str, local_ms: u64) -> StoredMessage {
        StoredMessage {
            id: random_bytes(),
            wire_id: random_bytes(),
            contact,
            outgoing: false,
            sent_ms: local_ms,
            local_ms,
            text: text.into(),
            status: MsgStatus::Received,
            file: None,
            via: None,
            group: None,
        }
    }

    #[test]
    fn padding_buckets() {
        assert_eq!(bucket(0), 256);
        assert_eq!(bucket(100), 256);
        assert_eq!(bucket(255), 256);
        assert_eq!(bucket(256), 512);
        assert_eq!(bucket(4095), 4096);
        // Above 4 KiB: Padmé, small overhead.
        let n = 196_608;
        assert!(bucket(n) > n && bucket(n) < n + n / 16);
        for len in [0, 1, 254, 255, 256, 5000] {
            let data: Vec<u8> = (0..len).map(|i| (i % 7) as u8).collect();
            // Trailing zeros in the data itself survive.
            let mut z = data.clone();
            z.extend_from_slice(&[0, 0]);
            for d in [data, z] {
                assert_eq!(&*unpad(pad(&d, true)).unwrap(), &d[..]);
                assert_eq!(&*unpad(pad(&d, false)).unwrap(), &d[..]);
            }
        }
        assert!(unpad(Zeroizing::new(vec![1, 2, 0])).is_err());
        assert!(unpad(Zeroizing::new(vec![0, 0])).is_err());
    }

    #[test]
    fn wrong_key_is_rejected_and_nothing_is_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smail.db");
        let k = master();
        let id = Identity::generate();
        {
            let mut s = Store::open(&path, &k).unwrap();
            let mut c = Contact::new(random_bytes(), id.public(), ContactState::Active, 1);
            c.their_name = "NAME-MARKER".into();
            s.put_contact(&c).unwrap();
            assert!(s.receive_message(&msg(c.id, "BODY-MARKER", 5), 5).unwrap());
            s.meta_set("display_name", &"ME-MARKER".to_string()).unwrap();
        }
        assert!(Store::open(&path, &master()).is_err());
        let raw = std::fs::read(&path).unwrap();
        for marker in [&b"NAME-MARKER"[..], b"BODY-MARKER", b"ME-MARKER", id.public().as_bytes()] {
            assert!(!raw.windows(marker.len()).any(|w| w == marker), "plaintext found in db file");
        }
        // Correct key still works.
        let s = Store::open(&path, &k).unwrap();
        assert_eq!(s.contacts().unwrap()[0].their_name, "NAME-MARKER");
    }

    #[test]
    fn records_hide_lengths_order_and_dates() {
        let k = master();
        let mut s = Store::open_in_memory(&k).unwrap();
        let contact = random_bytes();
        let long = "x".repeat(150);
        for (i, t) in ["hi", "hello", long.as_str()].iter().enumerate() {
            assert!(s.receive_message(&msg(contact, t, 1_000 + i as u64), 1_000 + i as u64).unwrap());
        }
        s.meta_set("display_name", &"Bob".to_string()).unwrap();
        let sizes: Vec<i64> = s
            .conn
            .prepare("SELECT length(v) FROM messages")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(sizes.iter().all(|&n| n == sizes[0]), "record sizes differ: {sizes:?}");
        let name_len: i64 =
            s.conn.query_row("SELECT length(v) FROM meta WHERE k = 'display_name'", [], |r| r.get(0)).unwrap();
        assert_eq!(name_len, sizes[0]);
        // No readable dates, row numbers or counters anywhere.
        for table in ["messages", "outbox", "seen", "frames"] {
            let cols: Vec<String> = s
                .conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap()
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(!cols.iter().any(|c| c == "day" || c == "seq"), "{table}: {cols:?}");
        }
        let seq_tables: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'sqlite_sequence'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq_tables, 0);
        // Order still comes back right.
        assert_eq!(
            s.recent_messages(&contact, 10).unwrap().iter().map(|m| m.text.as_str()).collect::<Vec<_>>(),
            vec!["hi", "hello", long.as_str()]
        );
        assert_eq!(s.recent_messages(&contact, 2).unwrap()[0].text, "hello");
    }

    #[test]
    fn receive_is_exactly_once() {
        let k = master();
        let mut s = Store::open_in_memory(&k).unwrap();
        let contact = random_bytes();
        let m = msg(contact, "hi", 1);
        assert!(s.receive_message(&m, 1).unwrap());
        // A retry carries the same wire id but a new local id.
        let mut retry = m.clone();
        retry.id = random_bytes();
        assert!(!s.receive_message(&retry, 2).unwrap());
        assert_eq!(s.recent_messages(&contact, 10).unwrap().len(), 1);
    }

    #[test]
    fn old_dedupe_entries_are_pruned() {
        let k = master();
        let mut s = Store::open_in_memory(&k).unwrap();
        let contact = random_bytes();
        let tag = [7; 16];
        let old_ms = 10 * DAY_MS;
        let new_ms = 200 * DAY_MS;
        assert!(s.receive_message(&msg(contact, "old", old_ms), old_ms).unwrap());
        assert!(s.receive_message(&msg(contact, "new", new_ms), new_ms).unwrap());
        s.put_frame_ack(&tag, &[1; 16], &[1; 16], old_ms).unwrap();
        s.put_frame_ack(&tag, &[2; 16], &[2; 16], new_ms).unwrap();
        s.prune_seen(new_ms, 120).unwrap();
        let seen: i64 = s.conn.query_row("SELECT COUNT(*) FROM seen", [], |r| r.get(0)).unwrap();
        assert_eq!(seen, 1);
        assert!(s.frame_ack(&tag, &[1; 16]).unwrap().is_none());
        assert_eq!(s.frame_ack(&tag, &[2; 16]).unwrap(), Some([2; 16]));
    }

    #[test]
    fn rows_cannot_be_swapped() {
        let k = master();
        let s = Store::open_in_memory(&k).unwrap();
        let c1 = Contact::new([1; 16], Identity::generate().public(), ContactState::Active, 1);
        let c2 = Contact::new([2; 16], Identity::generate().public(), ContactState::Active, 2);
        s.put_contact(&c1).unwrap();
        s.put_contact(&c2).unwrap();
        // Copy c2's blob into c1's row.
        s.conn
            .execute(
                "UPDATE contacts SET v = (SELECT v FROM contacts WHERE id = ?2) WHERE id = ?1",
                params![&[1u8; 16][..], &[2u8; 16][..]],
            )
            .unwrap();
        assert!(s.contacts().is_err());
    }

    #[test]
    fn outbox_order_and_autodelete() {
        let k = master();
        let s = Store::open_in_memory(&k).unwrap();
        let contact = random_bytes();
        // Inserted out of order; read back by creation time.
        for i in [2u8, 0, 1] {
            let mut e = OutboxEntry::new(contact, OutboxKind::Text, i as u64);
            e.wire_id = [9 - i; 16];
            e.text = Some(format!("m{i}"));
            s.outbox_put(&e).unwrap();
        }
        let ob = s.outbox_for(&contact).unwrap();
        assert_eq!(ob.iter().map(|e| e.text.clone().unwrap()).collect::<Vec<_>>(), vec!["m0", "m1", "m2"]);
        assert_eq!(s.outbox_first(&contact, |e| e.text.as_deref() != Some("m0")).unwrap().unwrap().text.unwrap(), "m1");
        assert!(s.outbox_remove(&[8; 16]).unwrap());
        assert_eq!(s.outbox_for(&contact).unwrap().len(), 2);
        assert_eq!(s.outbox_contacts().unwrap(), vec![contact]);

        for t in [10, 20, 30, 40] {
            s.insert_message(&msg(contact, "x", t)).unwrap();
        }
        assert_eq!(s.delete_messages_before(&contact, 25).unwrap(), 2);
        assert_eq!(s.recent_messages(&contact, 10).unwrap().len(), 2);

        // Delivery reads the order once and then fetches entries one by one.
        let heads = s.outbox_heads(&contact).unwrap();
        assert_eq!(heads.iter().map(|h| h.wire_id[0]).collect::<Vec<_>>(), vec![9, 7]);
        assert_eq!(s.outbox_get(&heads[1].wire_id).unwrap().unwrap().text.unwrap(), "m2");
        assert!(s.outbox_get(&[8; 16]).unwrap().is_none());
    }

    #[test]
    fn files_deleted_while_arriving_are_remembered_for_a_while() {
        let s = Store::open_in_memory(&master()).unwrap();
        let (a, b) = (random_bytes(), random_bytes());
        s.drop_file(&a, 1_000).unwrap();
        s.drop_file(&b, 5_000).unwrap();
        assert!(s.file_dropped(&a, 500).unwrap() && s.file_dropped(&b, 500).unwrap());
        assert!(!s.file_dropped(&random_bytes(), 500).unwrap());
        // Once its time is up, it's forgotten.
        assert!(!s.file_dropped(&a, 1_000).unwrap());
        s.prune_dropped_files(6_000).unwrap();
        assert!(!s.file_dropped(&b, 500).unwrap());
        // A transaction keeps all of its writes, or none.
        let failed: Result<()> = s.atomically(|s| {
            s.drop_file(&a, 9_000)?;
            bail!("no")
        });
        assert!(failed.is_err() && !s.file_dropped(&a, 500).unwrap());
        s.atomically(|s| s.drop_file(&a, 9_000)).unwrap();
        assert!(s.file_dropped(&a, 500).unwrap());
    }

    #[test]
    fn sessions_are_sealed_capped_and_forgotten() {
        use crate::crypto::ratchet::{PrekeySecret, Session};
        let k = master();
        let s = Store::open_in_memory(&k).unwrap();
        let me = Identity::generate();
        let peer = Identity::generate();
        let tag = s.peer_tag(&peer.public());
        assert_ne!(&tag[..], &peer.public().as_bytes()[..16]);
        let pk = PrekeySecret::generate(1, 1);
        let mut ids = Vec::new();
        for i in 0..(MAX_SESSIONS_PER_PEER + 2) {
            let sess = Session::initiate(&me, peer.bundle(), &pk.sign(&peer), i as u64 + 1).unwrap();
            ids.push(sess.id);
            s.put_session(&tag, &sess).unwrap();
        }
        let kept = s.sessions(&tag).unwrap();
        assert_eq!(kept.len(), MAX_SESSIONS_PER_PEER);
        // The newest survive.
        assert!(s.session(&tag, ids.last().unwrap()).unwrap().is_some());
        assert!(s.session(&tag, &ids[0]).unwrap().is_none());
        s.put_frame_ack(&tag, &[1; 16], &[2; 16], 0).unwrap();
        assert_eq!(s.frame_ack(&tag, &[1; 16]).unwrap(), Some([2; 16]));
        s.forget_peer(&tag).unwrap();
        assert!(s.sessions(&tag).unwrap().is_empty());
        assert!(s.frame_ack(&tag, &[1; 16]).unwrap().is_none());
    }

    #[test]
    fn file_chunks_are_stored_once_in_order() {
        let k = master();
        let s = Store::open_in_memory(&k).unwrap();
        let (file, contact) = (random_bytes(), random_bytes());
        assert!(s.put_chunk(&file, &contact, 1, b"world").unwrap());
        assert!(s.put_chunk(&file, &contact, 0, b"hello ").unwrap());
        assert!(!s.put_chunk(&file, &contact, 0, b"again").unwrap());
        assert_eq!(s.chunk_count(&file).unwrap(), 2);
        let mut all = Vec::new();
        s.for_each_chunk(&file, |d| {
            all.extend_from_slice(d);
            Ok(())
        })
        .unwrap();
        assert_eq!(all, b"hello world");
        s.clear_history(&contact).unwrap();
        assert_eq!(s.chunk_count(&file).unwrap(), 0);
    }

    /// A database smail can't open (not smail's, another format, a newer
    /// smail's) is refused, and the file is left exactly as it was.
    #[test]
    fn unknown_and_newer_data_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let k = master();
        for (app, format, want) in [
            (0, 0, "can't open"),
            (0, 5, "can't open"),
            (12345, 1, "can't open"),
            (APP_ID, 0, "can't open"),
            (APP_ID, 99, "newer smail"),
        ] {
            let path = dir.path().join(format!("{app}-{format}.db"));
            {
                let s = Store::open(&path, &k).unwrap();
                s.insert_message(&msg(random_bytes(), "kept", 1)).unwrap();
                s.conn
                    .execute_batch(&format!("PRAGMA application_id = {app}; PRAGMA user_version = {format};"))
                    .unwrap();
            }
            let before = std::fs::read(&path).unwrap();
            for err in [Store::check_header_at(&path).unwrap_err(), Store::open(&path, &k).unwrap_err()] {
                assert!(format!("{err:#}").contains(want), "{app}/{format}: {err:#}");
            }
            assert_eq!(std::fs::read(&path).unwrap(), before, "{app}/{format}: the file is unchanged");
        }
        // Checking creates nothing; a new database opens, and opens again.
        let path = dir.path().join("new.db");
        Store::check_header_at(&path).unwrap();
        assert!(!path.exists());
        drop(Store::open(&path, &k).unwrap());
        Store::check_header_at(&path).unwrap();
        drop(Store::open(&path, &k).unwrap());
        // The wrong key is reported as such.
        assert!(format!("{:#}", Store::open(&path, &master()).unwrap_err()).contains("key is wrong"));
    }

    #[test]
    fn groups_are_stored_and_deleted_with_their_chat() {
        use crate::model::{Group, GroupMember, GroupState};
        let mut s = Store::open_in_memory(&master()).unwrap();
        let me = crate::identity::Identity::generate().public();
        let g = Group {
            id: random_bytes(),
            gid: [4; 16],
            name: "Trip".into(),
            admin: me,
            version: 3,
            members: vec![GroupMember { identity: me, name: "Me".into() }],
            invited: vec![],
            invite_names: vec![],
            left: vec![],
            past: vec![],
            state: GroupState::Joined,
            autodelete_secs: None,
            added_ms: 1,
            unread: 2,
            muted_until_ms: None,
        };
        s.put_group(&g).unwrap();
        s.insert_message(&msg(g.id, "hi all", 1)).unwrap();
        assert_eq!(s.get_group(&g.id).unwrap().unwrap().name, "Trip");
        assert_eq!(s.group_by_gid(&[4; 16]).unwrap().unwrap().id, g.id);
        assert_eq!(s.groups().unwrap().len(), 1);
        s.delete_group_history(&g.id).unwrap();
        assert!(s.recent_messages(&g.id, 10).unwrap().is_empty());
        assert!(s.get_group(&g.id).unwrap().is_some(), "history only");
        s.delete_group(&g.id).unwrap();
        assert!(s.get_group(&g.id).unwrap().is_none());
    }
}
