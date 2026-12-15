//! Shared Vaults: encrypted `.tpvault` files that live in a synced folder
//! (iCloud, Dropbox, Nextcloud, SMB, Git). There is no server.
//!
//! Layers, bottom up:
//! - file format v2 ([`crate::slots`]): a random data key wrapped in key slots
//!   (password(+keyfile), YubiKey, certificate/smartcard). Format v1 (one
//!   Argon2id key from password plus optional keyfile) is still read and is
//!   migrated to v2 on the first unlock;
//! - a pure merge of two payloads (per item by `updatedAt`, plus tombstones);
//! - [`VaultManager`]: registry of known vaults, unlocked vaults with an
//!   in-memory [`Store`], read-merge-write on every save, file polling.
//!
//! Items are stored in plaintext inside the encrypted payload, so the secret
//! fields are not wrapped by the OS keychain again (other machines must open
//! the same file).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload as AeadPayload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::secrets::{MemorySource, SecretBox};
use crate::slots::{self, CertParams, CertWrap, Dek, Factors, HeaderV2, Kdf, Kek, Slot, SlotInfo, SlotKind, SlotSpec, YubikeyParams};
use crate::store::{self, Store};

const MAGIC: &[u8; 8] = b"TPVAULT1";
const FORMAT_VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
const FLAG_KEYFILE: u8 = 0b0000_0001;
const HEADER_LEN: usize = 80;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const KEYFILE_LEN: usize = 64;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_M_COST: u32 = 1024 * 1024; // KiB, i.e. 1 GiB
const MAX_T_COST: u32 = 20;
const MAX_P_COST: u32 = 16;
const TOMBSTONE_TTL_DAYS: u64 = 90;
const KEYRING_SERVICE: &str = "TerminalPlus";

/// Item collections that live in a vault. Known hosts and history stay local.
pub const VAULT_COLLECTIONS: &[&str] = &["hosts", "groups", "identities", "keys", "snippets", "forwards"];

/// Merged items per collection (plaintext, as stored in the payload).
pub type Collections = BTreeMap<String, Vec<Value>>;
/// Tombstones keyed by `"<collection>:<id>"`, value is the deletion time (ISO).
pub type Tombstones = BTreeMap<String, String>;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn coded(code: &str, msg: impl Into<String>) -> AppError {
    AppError::with_code(msg, code)
}

fn corrupt(msg: impl Into<String>) -> AppError {
    coded("VAULT_CORRUPT", msg)
}

fn bad_credentials() -> AppError {
    coded("VAULT_BAD_CREDENTIALS", "Passwort oder Schlüsseldatei ist falsch")
}

fn locked() -> AppError {
    coded("VAULT_LOCKED", "Vault ist gesperrt – bitte entsperren")
}

fn needs_keyfile() -> AppError {
    coded("VAULT_NEEDS_KEYFILE", "Dieser Vault benötigt eine Schlüsseldatei")
}

fn not_found(what: &str) -> AppError {
    coded("VAULT_NOT_FOUND", format!("Vault nicht gefunden: {what}"))
}

fn invalid(msg: impl Into<String>) -> AppError {
    coded("VAULT_INVALID_INPUT", msg)
}

fn io_error(path: &Path, e: std::io::Error) -> AppError {
    if e.kind() == ErrorKind::NotFound {
        coded("VAULT_NOT_FOUND", format!("Vault-Datei nicht gefunden: {}", path.display()))
    } else {
        AppError::new(format!("Vault-Datei kann nicht gelesen werden: {e}"))
    }
}

fn keyring_error(e: keyring::Error) -> AppError {
    coded(
        "KEYSTORE_UNAVAILABLE",
        format!("Sicherer Schlüsselspeicher des Betriebssystems nicht verfügbar: {e}"),
    )
}

// ---------------------------------------------------------------------------
// Key derivation and format
// ---------------------------------------------------------------------------

/// Argon2id cost parameters. Stored in the header; bounded when reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 65536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    fn validate(&self) -> AppResult<()> {
        let ok = (1..=MAX_P_COST).contains(&self.p_cost)
            && (1..=MAX_T_COST).contains(&self.t_cost)
            && self.m_cost <= MAX_M_COST
            && self.m_cost >= 8 * self.p_cost;
        if ok {
            Ok(())
        } else {
            Err(corrupt("KDF-Parameter liegen außerhalb der erlaubten Grenzen"))
        }
    }
}

/// Parsed plain header (first 80 bytes of a `.tpvault` file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub needs_keyfile: bool,
}

fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Layout: magic 0..8, version 8..10, kdf 10, m 11..15, t 15..19, p 19..23,
/// salt 23..55, nonce 55..79, flags 79.
pub fn parse_header(bytes: &[u8]) -> AppResult<Header> {
    if bytes.len() < HEADER_LEN {
        return Err(corrupt("Datei ist keine gültige Vault-Datei (zu kurz)"));
    }
    if bytes[..8] != MAGIC[..] {
        return Err(corrupt("Datei ist keine gültige Vault-Datei"));
    }
    if u16::from_le_bytes([bytes[8], bytes[9]]) != FORMAT_VERSION {
        return Err(corrupt("Unbekannte Vault-Version"));
    }
    if bytes[10] != KDF_ARGON2ID {
        return Err(corrupt("Unbekannte Schlüsselableitung"));
    }
    let flags = bytes[79];
    if flags & !FLAG_KEYFILE != 0 {
        return Err(corrupt("Unbekannte Vault-Flags"));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[23..55]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[55..79]);
    let params = KdfParams {
        m_cost: u32_le(&bytes[11..15]),
        t_cost: u32_le(&bytes[15..19]),
        p_cost: u32_le(&bytes[19..23]),
    };
    params.validate()?;
    Ok(Header {
        params,
        salt,
        nonce,
        needs_keyfile: flags & FLAG_KEYFILE != 0,
    })
}

fn encode_header(h: &Header) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[..8].copy_from_slice(MAGIC);
    out[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out[10] = KDF_ARGON2ID;
    out[11..15].copy_from_slice(&h.params.m_cost.to_le_bytes());
    out[15..19].copy_from_slice(&h.params.t_cost.to_le_bytes());
    out[19..23].copy_from_slice(&h.params.p_cost.to_le_bytes());
    out[23..55].copy_from_slice(&h.salt);
    out[55..79].copy_from_slice(&h.nonce);
    out[79] = if h.needs_keyfile { FLAG_KEYFILE } else { 0 };
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

/// Derived key of an unlocked vault. Zeroized on drop.
pub struct VaultKey {
    key: Zeroizing<[u8; 32]>,
    pub salt: [u8; SALT_LEN],
    pub params: KdfParams,
    pub needs_keyfile: bool,
}

impl VaultKey {
    /// New key with a fresh random salt.
    pub fn create(password: &str, keyfile: Option<&[u8]>, params: KdfParams) -> AppResult<Self> {
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&XChaCha20Poly1305::generate_key(OsRng));
        Self::derive(password, keyfile, salt, params, keyfile.is_some())
    }

    fn derive(password: &str, keyfile: Option<&[u8]>, salt: [u8; SALT_LEN], params: KdfParams, needs_keyfile: bool) -> AppResult<Self> {
        params.validate()?;
        // Composite key material: SHA256(password) || SHA256(keyfile) when a keyfile is used.
        let mut ikm = Zeroizing::new(sha256(password.as_bytes()).to_vec());
        if let Some(kf) = keyfile {
            ikm.extend_from_slice(&sha256(kf));
        }
        let argon_params =
            Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32)).map_err(|_| corrupt("KDF-Parameter ungültig"))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(&ikm, &salt, &mut key[..])
            .map_err(|_| corrupt("Schlüsselableitung fehlgeschlagen"))?;
        Ok(Self {
            key,
            salt,
            params,
            needs_keyfile,
        })
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        let raw: &[u8; 32] = &self.key;
        XChaCha20Poly1305::new(raw.into())
    }
}

/// Vault contents as stored in the encrypted payload.
#[derive(Debug, Clone, PartialEq)]
pub struct Payload {
    pub vault_id: String,
    pub name: String,
    /// When `name` last changed; decides which side's name wins in a merge.
    pub name_updated_at: String,
    pub updated_at: String,
    pub collections: Collections,
    pub tombstones: Tombstones,
}

impl Payload {
    #[cfg(test)]
    fn empty(vault_id: &str) -> Self {
        Self {
            vault_id: vault_id.to_string(),
            name: String::new(),
            name_updated_at: String::new(),
            updated_at: String::new(),
            collections: Collections::new(),
            tombstones: Tombstones::new(),
        }
    }
}

pub fn payload_to_json(p: &Payload) -> Value {
    let mut collections = Map::new();
    for c in VAULT_COLLECTIONS {
        let items = p.collections.get(*c).cloned().unwrap_or_default();
        collections.insert((*c).to_string(), Value::Array(items));
    }
    let tombstones: Map<String, Value> = p.tombstones.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect();
    json!({
        "format": 1,
        "vaultId": p.vault_id,
        "name": p.name,
        "nameUpdatedAt": p.name_updated_at,
        "updatedAt": p.updated_at,
        "collections": collections,
        "tombstones": tombstones,
    })
}

fn str_field(obj: &Map<String, Value>, key: &str) -> AppResult<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| corrupt(format!("Vault-Inhalt ist unvollständig ({key})")))
}

pub fn payload_from_json(v: &Value) -> AppResult<Payload> {
    let obj = v.as_object().ok_or_else(|| corrupt("Vault-Inhalt ist kein Objekt"))?;
    if obj.get("format").and_then(Value::as_u64) != Some(1) {
        return Err(corrupt("Unbekanntes Vault-Inhaltsformat"));
    }
    let collections_obj = obj
        .get("collections")
        .and_then(Value::as_object)
        .ok_or_else(|| corrupt("Vault-Inhalt ohne Sammlungen"))?;
    let mut collections = Collections::new();
    for c in VAULT_COLLECTIONS {
        let mut items = Vec::new();
        if let Some(list) = collections_obj.get(*c) {
            let list = list.as_array().ok_or_else(|| corrupt("Vault-Sammlung ist keine Liste"))?;
            for item in list {
                let has_id = item.as_object().and_then(|o| o.get("id")).and_then(Value::as_str).is_some();
                if !has_id {
                    return Err(corrupt("Vault-Eintrag ohne ID"));
                }
                items.push(item.clone());
            }
        }
        collections.insert((*c).to_string(), items);
    }
    let mut tombstones = Tombstones::new();
    if let Some(t) = obj.get("tombstones") {
        let t = t.as_object().ok_or_else(|| corrupt("Tombstones sind ungültig"))?;
        for (k, v) in t {
            let at = v.as_str().ok_or_else(|| corrupt("Tombstone ist ungültig"))?;
            tombstones.insert(k.clone(), at.to_string());
        }
    }
    Ok(Payload {
        vault_id: str_field(obj, "vaultId")?,
        name: str_field(obj, "name")?,
        name_updated_at: obj.get("nameUpdatedAt").and_then(Value::as_str).unwrap_or_default().to_string(),
        updated_at: str_field(obj, "updatedAt")?,
        collections,
        tombstones,
    })
}

/// Encrypts a payload with a fresh nonce. The plain header is the AAD.
pub fn encode(payload: &Payload, key: &VaultKey) -> AppResult<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&XChaCha20Poly1305::generate_nonce(&mut OsRng));
    let head = encode_header(&Header {
        params: key.params,
        salt: key.salt,
        nonce,
        needs_keyfile: key.needs_keyfile,
    });
    let plain = Zeroizing::new(serde_json::to_vec(&payload_to_json(payload))?);
    let ct = key
        .cipher()
        .encrypt(XNonce::from_slice(&nonce), AeadPayload { msg: &plain, aad: &head })
        .map_err(|_| AppError::new("Verschlüsselung fehlgeschlagen"))?;
    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&head);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `Ok(None)` when the AEAD tag does not verify (wrong key or tampered bytes).
fn decrypt_body(bytes: &[u8], header: &Header, key: &VaultKey) -> AppResult<Option<Payload>> {
    let Ok(plain) = key.cipher().decrypt(
        XNonce::from_slice(&header.nonce),
        AeadPayload {
            msg: &bytes[HEADER_LEN..],
            aad: &bytes[..HEADER_LEN],
        },
    ) else {
        return Ok(None);
    };
    let plain = Zeroizing::new(plain);
    let value: Value = serde_json::from_slice(&plain).map_err(|_| corrupt("Vault-Inhalt ist beschädigt"))?;
    Ok(Some(payload_from_json(&value)?))
}

/// Opens a file with password and optional keyfile (keyfile is ignored when the
/// vault does not require one).
pub fn decode(bytes: &[u8], password: &str, keyfile: Option<&[u8]>) -> AppResult<(Payload, VaultKey)> {
    let header = parse_header(bytes)?;
    let keyfile = match (header.needs_keyfile, keyfile) {
        (true, None) => return Err(needs_keyfile()),
        (true, kf) => kf,
        (false, _) => None,
    };
    let key = VaultKey::derive(password, keyfile, header.salt, header.params, header.needs_keyfile)?;
    let payload = decrypt_body(bytes, &header, &key)?.ok_or_else(bad_credentials)?;
    Ok((payload, key))
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Reads a whole vault file, rejecting files above [`MAX_FILE_BYTES`].
fn read_file(path: &Path) -> AppResult<Vec<u8>> {
    let file = File::open(path).map_err(|e| io_error(path, e))?;
    let len = file.metadata().map_err(|e| io_error(path, e))?.len();
    if len > MAX_FILE_BYTES {
        return Err(corrupt("Vault-Datei ist zu groß"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, e))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(corrupt("Vault-Datei ist zu groß"));
    }
    Ok(bytes)
}

/// Plain header of either format.
pub enum Head {
    V1(Header),
    V2(HeaderV2),
}

impl Head {
    pub fn version(&self) -> u16 {
        match self {
            Head::V1(_) => 1,
            Head::V2(_) => 2,
        }
    }

    pub fn slots(&self) -> Vec<SlotInfo> {
        match self {
            Head::V1(_) => Vec::new(),
            Head::V2(h) => h.slots.iter().map(Slot::info).collect(),
        }
    }

    /// v1: the single key needs a keyfile. v2: every password slot needs one.
    fn needs_keyfile(&self) -> bool {
        match self {
            Head::V1(h) => h.needs_keyfile,
            Head::V2(h) => {
                let pw: Vec<&Slot> = h.slots.iter().filter(|s| s.kind == SlotKind::Password).collect();
                !pw.is_empty() && pw.iter().all(|s| s.keyfile)
            }
        }
    }
}

/// Reads only the plain header (v1 or v2), so a locked vault can be shown and its
/// unlock methods offered without any secret.
fn read_head_file(path: &Path) -> AppResult<Head> {
    let mut file = File::open(path).map_err(|e| io_error(path, e))?;
    let mut prefix = [0u8; 14];
    let n = file.read(&mut prefix).map_err(|e| io_error(path, e))?;
    if n >= 10 && slots::file_version(&prefix[..n])? == slots::VERSION {
        if n < 14 {
            return Err(corrupt("Datei ist keine gültige Vault-Datei (zu kurz)"));
        }
        let len = u32::from_le_bytes([prefix[10], prefix[11], prefix[12], prefix[13]]) as usize;
        if len > 1024 * 1024 {
            return Err(corrupt("Vault-Kopf ist ungültig"));
        }
        let mut buf = prefix.to_vec();
        buf.resize(14 + len, 0);
        file.read_exact(&mut buf[14..]).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => corrupt("Datei ist keine gültige Vault-Datei (zu kurz)"),
            _ => io_error(path, e),
        })?;
        // parse() needs the ciphertext part to exist; the header alone is enough here.
        let header: HeaderV2 = serde_json::from_slice(&buf[14..]).map_err(|_| corrupt("Vault-Kopf ist beschädigt"))?;
        header.validate()?;
        return Ok(Head::V2(header));
    }
    drop(file);
    read_header_file(path).map(Head::V1)
}

/// Reads only the v1 header.
fn read_header_file(path: &Path) -> AppResult<Header> {
    let mut file = File::open(path).map_err(|e| io_error(path, e))?;
    let mut buf = [0u8; HEADER_LEN];
    match file.read_exact(&mut buf) {
        Ok(()) => parse_header(&buf),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Err(corrupt("Datei ist keine gültige Vault-Datei (zu kurz)")),
        Err(e) => Err(io_error(path, e)),
    }
}

fn create_private(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Atomic replace: write a unique temp file in the same directory, fsync it,
/// rename it over the target, then fsync the directory (unix).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_string());
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = write_temp_then_rename(&tmp, path, bytes);
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(AppError::new(format!("Vault-Datei konnte nicht gespeichert werden: {e}")));
    }
    sync_dir(dir);
    Ok(())
}

fn write_temp_then_rename(tmp: &Path, target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = create_private(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, target)
}

/// Writes a file that must not exist yet. Existence check and write are one
/// step, so a file that appears meanwhile (synced copy) is never overwritten.
/// Uses a hard link of a temp file; filesystems without hard links (exFAT, some
/// network shares) fall back to `create_new`, which is exclusive as well.
fn write_new(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_string());
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let linked = write_tmp(&tmp, bytes).and_then(|()| fs::hard_link(&tmp, path));
    let _ = fs::remove_file(&tmp);
    let result = match linked {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => create_new_file(path, bytes),
        other => other,
    };
    match result {
        Ok(()) => {
            sync_dir(dir);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(coded("VAULT_FILE_EXISTS", "Die Datei existiert bereits")),
        Err(e) => Err(AppError::new(format!("Vault-Datei konnte nicht angelegt werden: {e}"))),
    }
}

fn write_tmp(tmp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = create_private(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn create_new_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // `?` returns before any cleanup when the file already exists: never delete someone else's file.
    let mut file = create_private(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

fn read_keyfile(path: &Path) -> AppResult<Vec<u8>> {
    // Metadata first: opening a FIFO would block, and /dev/zero never ends.
    let meta = fs::metadata(path).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            coded("VAULT_NEEDS_KEYFILE", "Schlüsseldatei nicht gefunden")
        } else {
            AppError::new(format!("Schlüsseldatei kann nicht gelesen werden: {e}"))
        }
    })?;
    if !meta.is_file() {
        return Err(invalid("Schlüsseldatei ist keine reguläre Datei"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(invalid("Schlüsseldatei ist zu groß"));
    }
    let file = File::open(path).map_err(|e| AppError::new(format!("Schlüsseldatei kann nicht gelesen werden: {e}")))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| AppError::new(format!("Schlüsseldatei kann nicht gelesen werden: {e}")))?;
    if bytes.is_empty() {
        return Err(invalid("Schlüsseldatei ist leer"));
    }
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(invalid("Schlüsseldatei ist zu groß"));
    }
    Ok(bytes)
}

/// Writes 64 random bytes as keyfile (mode 0600). Refuses to overwrite.
pub fn generate_keyfile(path: &Path) -> AppResult<()> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(KEYFILE_LEN));
    bytes.extend_from_slice(&XChaCha20Poly1305::generate_key(OsRng));
    bytes.extend_from_slice(&XChaCha20Poly1305::generate_key(OsRng));
    let mut file = create_private(path).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            coded("VAULT_FILE_EXISTS", "Die Datei existiert bereits")
        } else {
            AppError::new(format!("Schlüsseldatei kann nicht erzeugt werden: {e}"))
        }
    })?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(AppError::new(format!("Schlüsseldatei kann nicht geschrieben werden: {e}")));
    }
    Ok(())
}

/// Change detection for polling: length, mtime and SHA-256 of the content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFingerprint {
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub sha256: [u8; 32],
}

fn fingerprint(path: &Path, bytes: &[u8]) -> FileFingerprint {
    FileFingerprint {
        len: bytes.len() as u64,
        modified: fs::metadata(path).ok().and_then(|m| m.modified().ok()),
        sha256: sha256(bytes),
    }
}

// ---------------------------------------------------------------------------
// Merge (pure)
// ---------------------------------------------------------------------------

fn item_id(v: &Value) -> Option<&str> {
    v.get("id")?.as_str()
}

fn updated_at(v: &Value) -> &str {
    v.get("updatedAt").and_then(Value::as_str).unwrap_or("")
}

/// Merges `local` (working copy) with `disk` (freshly read) per item:
/// - an item on one side only is kept unless a newer tombstone exists,
/// - an item on both sides: the larger `updatedAt` wins, ties go to `disk`,
/// - a tombstone removes items with `updatedAt` <= its time and is dropped by
///   an item that is newer than it (re-create),
/// - tombstones are the union (later deletion time wins), older than `cutoff`
///   (ISO string) are dropped.
///
/// Idempotent, and for disjoint changes independent of argument order.
pub fn merge(local: &Payload, disk: &Payload, cutoff: &str) -> Payload {
    let mut tombstones = Tombstones::new();
    for (key, at) in local.tombstones.iter().chain(disk.tombstones.iter()) {
        let entry = tombstones.entry(key.clone()).or_insert_with(|| at.clone());
        if at > entry {
            *entry = at.clone();
        }
    }

    let mut collections = Collections::new();
    for coll in VAULT_COLLECTIONS {
        let local_items: &[Value] = local.collections.get(*coll).map(Vec::as_slice).unwrap_or(&[]);
        let disk_items: &[Value] = disk.collections.get(*coll).map(Vec::as_slice).unwrap_or(&[]);
        let local_by_id: HashMap<&str, &Value> = local_items.iter().filter_map(|v| Some((item_id(v)?, v))).collect();
        let disk_by_id: HashMap<&str, &Value> = disk_items.iter().filter_map(|v| Some((item_id(v)?, v))).collect();

        // Local order first, then disk-only items: deterministic output.
        let mut seen = HashSet::new();
        let ids: Vec<&str> = local_items
            .iter()
            .chain(disk_items.iter())
            .filter_map(item_id)
            .filter(|id| seen.insert(*id))
            .collect();

        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let winner: &Value = match (local_by_id.get(id).copied(), disk_by_id.get(id).copied()) {
                (Some(l), Some(d)) => {
                    if updated_at(l) > updated_at(d) {
                        l
                    } else {
                        d
                    }
                }
                (Some(l), None) => l,
                (None, Some(d)) => d,
                (None, None) => continue,
            };
            let key = format!("{coll}:{id}");
            let tomb = tombstones.get(&key).cloned();
            match tomb {
                Some(at) if updated_at(winner) <= at.as_str() => {}
                Some(_) => {
                    tombstones.remove(&key);
                    out.push(winner.clone());
                }
                None => out.push(winner.clone()),
            }
        }
        collections.insert((*coll).to_string(), out);
    }
    tombstones.retain(|_, at| at.as_str() >= cutoff);

    let (name, name_updated_at) = if local.name_updated_at > disk.name_updated_at {
        (local.name.clone(), local.name_updated_at.clone())
    } else {
        (disk.name.clone(), disk.name_updated_at.clone())
    };
    Payload {
        vault_id: local.vault_id.clone(),
        name,
        name_updated_at,
        updated_at: local.updated_at.clone().max(disk.updated_at.clone()),
        collections,
        tombstones,
    }
}

fn tombstone_cutoff() -> String {
    let ttl = Duration::from_secs(TOMBSTONE_TTL_DAYS * 24 * 3600);
    let at = SystemTime::now().checked_sub(ttl).unwrap_or(SystemTime::UNIX_EPOCH);
    store::iso_from_system_time(at)
}

// ---------------------------------------------------------------------------
// Store bridge
// ---------------------------------------------------------------------------

fn export_all(store: &Store) -> AppResult<Collections> {
    let mut out = Collections::new();
    for c in VAULT_COLLECTIONS {
        out.insert((*c).to_string(), store.export_resolved(c)?);
    }
    Ok(out)
}

fn import_all(store: &Store, collections: &Collections) -> AppResult<()> {
    for c in VAULT_COLLECTIONS {
        store.import_resolved(c, collections.get(*c).cloned().unwrap_or_default())?;
    }
    Ok(())
}

fn check_collection(collection: &str) -> AppResult<()> {
    if VAULT_COLLECTIONS.contains(&collection) {
        Ok(())
    } else {
        Err(invalid("Unbekannte Sammlung"))
    }
}

fn check_vault_id(payload: &Payload, expected: &str) -> AppResult<()> {
    if payload.vault_id == expected {
        Ok(())
    } else {
        Err(corrupt("Die Datei gehört zu einem anderen Vault"))
    }
}

// ---------------------------------------------------------------------------
// Password memory (OS keychain behind a trait)
// ---------------------------------------------------------------------------

/// Stores the remembered master password per vault (account `vault:<id>`).
pub trait PasswordStore: Send + Sync {
    fn get(&self, account: &str) -> AppResult<Option<String>>;
    fn set(&self, account: &str, password: &str) -> AppResult<()>;
    fn delete(&self, account: &str) -> AppResult<()>;
}

/// OS keychain, service `TerminalPlus`.
pub struct KeyringPasswordStore;

fn keyring_entry(account: &str) -> AppResult<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, account).map_err(keyring_error)
}

impl PasswordStore for KeyringPasswordStore {
    fn get(&self, account: &str) -> AppResult<Option<String>> {
        match keyring_entry(account)?.get_password() {
            Ok(p) => Ok(Some(p)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keyring_error(e)),
        }
    }

    fn set(&self, account: &str, password: &str) -> AppResult<()> {
        keyring_entry(account)?.set_password(password).map_err(keyring_error)
    }

    fn delete(&self, account: &str) -> AppResult<()> {
        match keyring_entry(account)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keyring_error(e)),
        }
    }
}

/// In-memory password store (tests, or when the keychain is not wanted).
#[derive(Default)]
pub struct MemoryPasswordStore(Mutex<HashMap<String, String>>);

impl PasswordStore for MemoryPasswordStore {
    fn get(&self, account: &str) -> AppResult<Option<String>> {
        Ok(self.0.lock().unwrap().get(account).cloned())
    }

    fn set(&self, account: &str, password: &str) -> AppResult<()> {
        self.0.lock().unwrap().insert(account.to_string(), password.to_string());
        Ok(())
    }

    fn delete(&self, account: &str) -> AppResult<()> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// VaultManager
// ---------------------------------------------------------------------------

/// Known vault, persisted by the integrator in the app settings (`vaults`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntry {
    pub id: String,
    /// Shown name. Until the first unlock this is the file name.
    pub name: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyfile_path: Option<PathBuf>,
    #[serde(default)]
    pub remember: bool,
    /// Payload id seen at the first unlock. A file with another id is refused: anyone who
    /// can write the share could otherwise swap in a new vault for a certificate slot
    /// (whose public key is public) and inject hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// Slot that unlocked last time; tried first (saves Argon2 runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_slot: Option<String>,
    /// Highest header epoch seen; an older file is refused (rollback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// The vault was seen in format v2; a v1 file at its path is refused (downgrade).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub format2: bool,
}

/// Renderer view of a vault (`vault_list`, `vault_create`, ...).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    pub path: String,
    pub locked: bool,
    pub has_keyfile: bool,
    pub remember: bool,
    /// Remembered key file path (prefills the unlock dialog).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyfile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// File format (1 = old single key, 2 = key slots). 0 if unreadable.
    pub format: u16,
    /// Key slots (public metadata from the plain header).
    pub slots: Vec<SlotInfo>,
    /// Slot used for the current unlock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlocked_with: Option<String>,
    /// Short vault identifier to compare between devices (known after the first unlock).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// New key slot (secrets are only borrowed).
pub enum NewSlot<'a> {
    Password {
        label: &'a str,
        password: &'a str,
        keyfile: Option<&'a Path>,
    },
    YubiKey {
        label: &'a str,
        serial: u32,
        slot: u8,
        password: Option<&'a str>,
        respond: &'a YubiKeyRespond<'a>,
    },
    /// `secret` and `cert.wrapped` come from `certkey::wrap_secret` for the recipient.
    Certificate {
        label: &'a str,
        cert: CertParams,
        secret: &'a [u8],
        password: Option<&'a str>,
    },
}

/// Asks a YubiKey (serial, OTP slot, raw stored challenge) for its HMAC-SHA1 response.
pub type YubiKeyRespond<'a> = dyn Fn(u32, u8, &[u8]) -> AppResult<Zeroizing<Vec<u8>>> + 'a;
/// Recovers a certificate slot's secret (fingerprint, wrapped secret) with a key file or card.
pub type CertUnwrap<'a> = dyn Fn(&str, &CertWrap) -> AppResult<Zeroizing<[u8; 32]>> + 'a;
/// Creates a fresh wrapped secret for a stored certificate (key renewal).
pub type CertRewrap<'a> = dyn Fn(&CertParams) -> AppResult<(Zeroizing<[u8; 32]>, CertWrap)> + 'a;

/// How to unlock.
pub enum UnlockMethod<'a> {
    /// Without `password` the remembered one is used. `remember` overrides the stored flag.
    Password {
        password: Option<&'a str>,
        keyfile: Option<&'a Path>,
        remember: Option<bool>,
    },
    YubiKey {
        /// Serials of the inserted keys.
        serials: &'a [u32],
        password: Option<&'a str>,
        respond: &'a YubiKeyRespond<'a>,
    },
    Certificate {
        /// Fingerprints of the available private keys (key file or cards).
        fingerprints: &'a [String],
        password: Option<&'a str>,
        unwrap: &'a CertUnwrap<'a>,
        /// The user confirmed a vault never opened on this device (see VAULT_CONFIRM_NEW).
        trust_new: bool,
    },
}

/// Result of a key renewal.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewResult {
    pub summary: VaultSummary,
    /// Slots that could not be carried over and must be added again.
    pub dropped: Vec<SlotInfo>,
}

/// Plain item lists of an unlocked vault (secrets hidden, as `Store::list`).
#[derive(Debug, Clone, Serialize)]
pub struct VaultSnapshot {
    pub name: String,
    pub hosts: Vec<Value>,
    pub groups: Vec<Value>,
    pub identities: Vec<Value>,
    pub keys: Vec<Value>,
    pub snippets: Vec<Value>,
    pub forwards: Vec<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LockReason {
    Manual,
    Idle,
    Screen,
    Quit,
    /// Re-keyed by another device (new password or key file); the old key is useless.
    External,
}

/// One vault that was locked, for the `vault:locked` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Locked {
    pub id: String,
    pub reason: LockReason,
}

/// Result of one polling step (`VaultManager::poll_file`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Nothing changed, or the vault is not unlocked.
    Unchanged,
    /// The file changed elsewhere and was merged into memory.
    Changed,
    /// The vault was re-keyed elsewhere and is now locked.
    Locked(Locked),
}

/// Called with the full registry after every change (integrator saves it).
/// It runs while the registry lock is held, so snapshots arrive in order.
/// Hooks must not call back into the `VaultManager`.
pub type RegistryHook = Box<dyn Fn(&[VaultEntry]) + Send + Sync>;

struct OpenVault {
    path: PathBuf,
    vault_id: String,
    name: String,
    name_updated_at: String,
    dek: Dek,
    /// Slot table as last read or written (merged with the file on every save).
    header: HeaderV2,
    /// Slot used to unlock and its KEK: lets "renew key" re-wrap the own access.
    unlock_slot: Option<(String, Kek)>,
    store: Arc<Store>,
    tombstones: Tombstones,
    fingerprint: FileFingerprint,
}

fn payload_plain(payload: &Payload) -> AppResult<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(&payload_to_json(payload))?))
}

fn payload_parse(plain: &[u8]) -> AppResult<Payload> {
    let value: Value = serde_json::from_slice(plain).map_err(|_| corrupt("Vault-Inhalt ist beschädigt"))?;
    payload_from_json(&value)
}

fn rekeyed_elsewhere() -> AppError {
    coded(
        "VAULT_LOCKED",
        "Vault wurde extern mit anderen Zugangsdaten geändert – bitte neu entsperren",
    )
}

/// Decrypts a v2 file with an open DEK. A v1 file or another DEK means the vault was
/// re-keyed (or replaced) elsewhere.
fn open_with_dek(bytes: &[u8], dek: &Dek) -> AppResult<(HeaderV2, Payload)> {
    if slots::file_version(bytes)? != slots::VERSION {
        return Err(rekeyed_elsewhere());
    }
    let (header, _, _) = slots::parse(bytes)?;
    if header.kcv != dek.kcv() {
        return Err(rekeyed_elsewhere());
    }
    let (header, plain) = dek.open(bytes)?.ok_or_else(|| corrupt("Vault-Datei ist beschädigt"))?;
    Ok((header, payload_parse(&plain)?))
}

/// Hardware errors after which trying further slots would only cost PIN tries or time.
fn stops_trying(e: &AppError) -> bool {
    matches!(
        e.code.as_deref(),
        Some("PIV_BAD_PIN" | "PIV_PIN_BLOCKED" | "PIV_UNAVAILABLE" | "YUBIKEY_TIMEOUT" | "YUBIKEY_NOT_FOUND")
    )
}

/// The DEK changed (key renewed) between preparing a slot and committing it.
fn ensure_same_dek(open: &OpenVault, kcv: &str) -> AppResult<()> {
    if open.dek.kcv() == kcv {
        Ok(())
    } else {
        Err(coded(
            "VAULT_CHANGED",
            "Der Vault wurde inzwischen neu verschlüsselt. Bitte erneut versuchen",
        ))
    }
}

fn rollback() -> AppError {
    coded(
        "VAULT_ROLLBACK",
        "Die Vault-Datei ist älter als die zuletzt gesehene (z. B. eine zurückgespielte Kopie). Sie könnte entfernte Zugänge oder einen alten Schlüssel enthalten und wird nicht geöffnet. Wenn das gewollt ist: Vault entfernen und neu hinzufügen",
    )
}

/// Short, human-comparable form of a vault id (shown for trust on first use).
pub fn short_id(vault_id: &str) -> String {
    let h = slots::hex(&slots::sha256(vault_id.as_bytes())[..6]);
    format!("{}-{}-{}", &h[..4], &h[4..8], &h[8..12])
}

fn non_empty<'a>(label: &'a str, fallback: &'a str) -> &'a str {
    if label.trim().is_empty() {
        fallback
    } else {
        label.trim()
    }
}

fn new_header(slots: Vec<Slot>) -> HeaderV2 {
    HeaderV2 {
        kcv: String::new(),
        nonce: vec![0; slots::NONCE_LEN],
        slots,
        removed_slots: BTreeMap::new(),
        epoch: 0,
    }
}

impl OpenVault {
    fn from_payload(path: PathBuf, payload: &Payload, dek: Dek, header: HeaderV2, fingerprint: FileFingerprint) -> AppResult<Self> {
        let store = Store::open(None, SecretBox::new(Box::new(MemorySource::random())));
        import_all(&store, &payload.collections)?;
        Ok(Self {
            path,
            vault_id: payload.vault_id.clone(),
            name: payload.name.clone(),
            name_updated_at: payload.name_updated_at.clone(),
            dek,
            header,
            unlock_slot: None,
            store: Arc::new(store),
            tombstones: payload.tombstones.clone(),
            fingerprint,
        })
    }

    fn local_payload(&self, now: &str) -> AppResult<Payload> {
        Ok(Payload {
            vault_id: self.vault_id.clone(),
            name: self.name.clone(),
            name_updated_at: self.name_updated_at.clone(),
            updated_at: now.to_string(),
            collections: export_all(&self.store)?,
            tombstones: self.tombstones.clone(),
        })
    }

    /// Takes the merged state over into memory.
    fn apply(&mut self, merged: &Payload) -> AppResult<()> {
        import_all(&self.store, &merged.collections)?;
        self.tombstones = merged.tombstones.clone();
        self.name = merged.name.clone();
        self.name_updated_at = merged.name_updated_at.clone();
        Ok(())
    }

    /// Merges the slot table of the file into memory. True if the disk copy lacks something.
    fn merge_header(&mut self, disk: &HeaderV2) -> bool {
        let (slots, removed) = slots::merge_slots(&self.header, disk);
        let disk_ids: Vec<&str> = disk.slots.iter().map(|s| s.id.as_str()).collect();
        let epoch = self.header.epoch.max(disk.epoch);
        let differs = slots.len() != disk.slots.len()
            || slots.iter().any(|s| !disk_ids.contains(&s.id.as_str()))
            || removed != disk.removed_slots
            || epoch != disk.epoch;
        self.header.slots = slots;
        self.header.removed_slots = removed;
        self.header.epoch = epoch;
        differs
    }

    /// Read-merge-write: merge with the file on disk, then write the result.
    fn save(&mut self) -> AppResult<()> {
        let now = Store::now_iso();
        let local = self.local_payload(&now)?;
        let disk = match fs::metadata(&self.path) {
            Ok(_) => {
                let bytes = read_file(&self.path)?;
                let (disk_header, disk) = open_with_dek(&bytes, &self.dek)?;
                check_vault_id(&disk, &self.vault_id)?;
                self.merge_header(&disk_header);
                disk
            }
            // Evicted, moved or deleted elsewhere: never recreate it from local state.
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(coded(
                    "VAULT_FILE_MISSING",
                    "Vault-Datei nicht gefunden – sie wurde verschoben oder gelöscht. Änderung nicht gespeichert",
                ))
            }
            Err(e) => return Err(io_error(&self.path, e)),
        };
        let merged = merge(&local, &disk, &tombstone_cutoff());
        self.apply(&merged)?;
        self.write(&merged)
    }

    /// Encodes `payload` with the DEK and the current slot table and writes it atomically.
    fn write(&mut self, payload: &Payload) -> AppResult<()> {
        let plain = payload_plain(payload)?;
        let bytes = self.dek.seal(&mut self.header, &plain)?;
        write_atomic(&self.path, &bytes)?;
        self.fingerprint = fingerprint(&self.path, &bytes);
        Ok(())
    }
}

/// Same vault content, ignoring item order and the payload timestamp.
fn same_content(a: &Payload, b: &Payload) -> bool {
    a.name == b.name
        && a.name_updated_at == b.name_updated_at
        && a.tombstones == b.tombstones
        && VAULT_COLLECTIONS.iter().all(|c| items_by_id(a, c) == items_by_id(b, c))
}

fn items_by_id<'a>(p: &'a Payload, coll: &str) -> BTreeMap<&'a str, &'a Value> {
    let items: &[Value] = p.collections.get(coll).map(Vec::as_slice).unwrap_or(&[]);
    items.iter().filter_map(|v| Some((item_id(v)?, v))).collect()
}

/// Copy of the in-memory state of a vault, to restore it if a commit fails.
struct Backup {
    contents: Collections,
    tombstones: Tombstones,
    name: String,
    name_updated_at: String,
    header: HeaderV2,
    unlock_slot: Option<(String, Kek)>,
}

impl Backup {
    fn capture(open: &OpenVault) -> AppResult<Self> {
        Ok(Self {
            contents: export_all(&open.store)?,
            tombstones: open.tombstones.clone(),
            name: open.name.clone(),
            name_updated_at: open.name_updated_at.clone(),
            header: open.header.clone(),
            unlock_slot: open.unlock_slot.clone(),
        })
    }

    /// Best effort: the stored items were valid before, so the import should not fail.
    fn restore(self, open: &mut OpenVault) {
        let _ = import_all(&open.store, &self.contents);
        open.tombstones = self.tombstones;
        open.name = self.name;
        open.name_updated_at = self.name_updated_at;
        open.header = self.header;
        open.unlock_slot = self.unlock_slot;
    }
}

/// Records deletions (tombstones) and bumps `updatedAt` of items that changed
/// without an own write (cascades like "key removed, host loses keyId"), so the
/// change wins a later merge against the stale copy on disk.
fn track_changes(open: &mut OpenVault, before: &Collections, now: &str) -> AppResult<()> {
    let after = export_all(&open.store)?;
    for coll in VAULT_COLLECTIONS {
        let before_items = before.get(*coll).map(Vec::as_slice).unwrap_or(&[]);
        let before_by_id: HashMap<&str, &Value> = before_items.iter().filter_map(|v| Some((item_id(v)?, v))).collect();
        let after_items = after.get(*coll).map(Vec::as_slice).unwrap_or(&[]);
        let after_ids: HashSet<&str> = after_items.iter().filter_map(item_id).collect();

        for id in before_by_id.keys() {
            if !after_ids.contains(id) {
                open.tombstones.insert(format!("{coll}:{id}"), now.to_string());
            }
        }

        let mut changed = false;
        let mut next = Vec::with_capacity(after_items.len());
        for item in after_items {
            let Some(id) = item_id(item) else { continue };
            open.tombstones.remove(&format!("{coll}:{id}"));
            let mut item = item.clone();
            if let Some(old) = before_by_id.get(id) {
                if updated_at(old) == updated_at(&item) && strip_updated_at(old) != strip_updated_at(&item) {
                    item["updatedAt"] = Value::String(now.to_string());
                    changed = true;
                }
            }
            next.push(item);
        }
        if changed {
            open.store.import_resolved(coll, next)?;
        }
    }
    Ok(())
}

fn strip_updated_at(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("updatedAt");
    }
    v
}

/// Copies an item and everything it references (keys, identities, groups,
/// snippets, jump hosts) into `dst`, with new IDs and rewritten references.
/// `map` holds the already copied (or in progress) items, which also stops cycles.
fn copy_item(local: &Store, dst: &Store, coll: &str, id: &str, map: &mut HashMap<(String, String), String>) -> AppResult<String> {
    let key = (coll.to_string(), id.to_string());
    if let Some(new_id) = map.get(&key) {
        return Ok(new_id.clone());
    }
    let new_id = store::new_id();
    map.insert(key, new_id.clone());
    let mut item = local.get_resolved(coll, id)?.ok_or_else(|| invalid("Eintrag nicht gefunden"))?;
    for (field, target) in ref_fields(coll) {
        let Some(old) = item
            .get(*field)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            continue;
        };
        item[*field] = if local.get(target, &old).is_some() {
            Value::String(copy_item(local, dst, target, &old, map)?)
        } else {
            Value::Null
        };
    }
    item["id"] = Value::String(new_id.clone());
    dst.upsert(coll, item)?;
    Ok(new_id)
}

/// Reference fields per collection: (field, target collection).
fn ref_fields(coll: &str) -> &'static [(&'static str, &'static str)] {
    match coll {
        "hosts" => &[
            ("keyId", "keys"),
            ("identityId", "identities"),
            ("groupId", "groups"),
            ("jumpHostId", "hosts"),
            ("startupSnippetId", "snippets"),
        ],
        "groups" => &[
            ("parentId", "groups"),
            ("keyId", "keys"),
            ("identityId", "identities"),
            ("jumpHostId", "hosts"),
            ("startupSnippetId", "snippets"),
        ],
        "identities" => &[("keyId", "keys")],
        "forwards" => &[("hostId", "hosts")],
        _ => &[],
    }
}

fn account(id: &str) -> String {
    format!("vault:{id}")
}

/// Registry of known vaults plus the unlocked ones (in-memory stores).
///
/// Lock order: `open` before `registry`. The registry hook runs without locks.
pub struct VaultManager {
    registry: Mutex<Vec<VaultEntry>>,
    open: Mutex<HashMap<String, OpenVault>>,
    /// Last user activity. Own lock, so `touch` never waits for file IO.
    last_activity: Mutex<Instant>,
    passwords: Box<dyn PasswordStore>,
    on_registry_change: RegistryHook,
    kdf: KdfParams,
    /// Where a v1 file is copied before its migration to v2 (local, not on the share).
    backup_dir: Option<PathBuf>,
}

impl VaultManager {
    pub fn new(registry: Vec<VaultEntry>, passwords: Box<dyn PasswordStore>, on_registry_change: RegistryHook) -> Self {
        Self {
            registry: Mutex::new(registry),
            open: Mutex::new(HashMap::new()),
            last_activity: Mutex::new(Instant::now()),
            passwords,
            on_registry_change,
            kdf: KdfParams::default(),
            backup_dir: None,
        }
    }

    /// Local folder for the copies of v1 files made before migrating them.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = Some(dir);
        self
    }

    fn slot_kdf(&self) -> Kdf {
        Kdf {
            m: self.kdf.m_cost,
            t: self.kdf.t_cost,
            p: self.kdf.p_cost,
        }
    }

    /// Argon2 parameters for new and re-keyed vaults (tests use low values).
    pub fn with_kdf_params(mut self, kdf: KdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    pub fn registry(&self) -> Vec<VaultEntry> {
        self.registry.lock().unwrap().clone()
    }

    fn find_entry(&self, id: &str) -> AppResult<VaultEntry> {
        self.registry
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| not_found(id))
    }

    /// Changes one registry entry and reports the new registry to the hook.
    fn update_entry(&self, id: &str, f: impl FnOnce(&mut VaultEntry)) -> AppResult<()> {
        let mut reg = self.registry.lock().unwrap();
        let entry = reg.iter_mut().find(|e| e.id == id).ok_or_else(|| not_found(id))?;
        f(entry);
        (self.on_registry_change)(reg.as_slice());
        Ok(())
    }

    fn push_entry(&self, entry: VaultEntry) {
        let mut reg = self.registry.lock().unwrap();
        reg.push(entry);
        (self.on_registry_change)(reg.as_slice());
    }

    fn summarize(entry: &VaultEntry, open: Option<&OpenVault>) -> VaultSummary {
        match open {
            Some(o) => Self::summary_from(
                entry,
                Some(Head::V2(o.header.clone())),
                None,
                false,
                o.unlock_slot.as_ref().map(|(id, _)| id.clone()),
            ),
            None => match read_head_file(&entry.path) {
                Ok(head) => Self::summary_from(entry, Some(head), None, true, None),
                Err(e) => Self::summary_from(entry, None, Some(e.message), true, None),
            },
        }
    }

    fn summary_from(
        entry: &VaultEntry,
        head: Option<Head>,
        error: Option<String>,
        locked: bool,
        unlocked_with: Option<String>,
    ) -> VaultSummary {
        VaultSummary {
            id: entry.id.clone(),
            name: entry.name.clone(),
            path: entry.path.to_string_lossy().into_owned(),
            locked,
            has_keyfile: head.as_ref().is_some_and(Head::needs_keyfile),
            remember: entry.remember,
            keyfile_path: entry.keyfile_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            error,
            format: head.as_ref().map_or(0, Head::version),
            slots: head.as_ref().map(Head::slots).unwrap_or_default(),
            unlocked_with,
            code: entry.vault_id.as_deref().map(short_id),
        }
    }

    /// Summaries of all known vaults. Locked vaults read their header only.
    pub fn list(&self) -> Vec<VaultSummary> {
        let entries = self.registry();
        let unlocked: HashMap<String, (HeaderV2, Option<String>)> = self
            .open
            .lock()
            .unwrap()
            .iter()
            .map(|(id, o)| (id.clone(), (o.header.clone(), o.unlock_slot.as_ref().map(|(s, _)| s.clone()))))
            .collect();
        // The lock is released before any header is read from disk.
        entries
            .iter()
            .map(|e| match unlocked.get(&e.id) {
                Some((h, with)) => Self::summary_from(e, Some(Head::V2(h.clone())), None, false, with.clone()),
                None => Self::summarize(e, None),
            })
            .collect()
    }

    /// Creates a new vault file (format v2, one password slot) and leaves it unlocked.
    pub fn create(&self, path: &Path, name: &str, password: &str, keyfile: Option<&Path>, remember: bool) -> AppResult<VaultSummary> {
        let name = name.trim();
        if name.is_empty() {
            return Err(invalid("Name darf nicht leer sein"));
        }
        if password.is_empty() {
            return Err(invalid("Passwort darf nicht leer sein"));
        }
        if path.exists() {
            return Err(coded("VAULT_FILE_EXISTS", "Die Datei existiert bereits"));
        }
        let keyfile_bytes = keyfile.map(read_keyfile).transpose()?;
        let dek = Dek::random();
        let (slot, kek) = self.password_slot("Passwort", password, keyfile_bytes.as_deref(), &dek)?;
        let now = Store::now_iso();
        let payload = Payload {
            vault_id: store::new_id(),
            name: name.to_string(),
            name_updated_at: now.clone(),
            updated_at: now,
            collections: Collections::new(),
            tombstones: Tombstones::new(),
        };
        let mut header = new_header(vec![slot.clone()]);
        let bytes = dek.seal(&mut header, &payload_plain(&payload)?)?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        write_new(path, &bytes)?;
        let id = store::new_id();
        if remember {
            self.passwords.set(&account(&id), password)?;
        }
        let mut open = OpenVault::from_payload(path.to_path_buf(), &payload, dek, header, fingerprint(path, &bytes))?;
        open.unlock_slot = Some((slot.id.clone(), kek));
        let entry = VaultEntry {
            id: id.clone(),
            name: name.to_string(),
            path: path.to_path_buf(),
            keyfile_path: keyfile.map(Path::to_path_buf),
            remember,
            vault_id: Some(payload.vault_id.clone()),
            last_slot: Some(slot.id.clone()),
            epoch: Some(0),
            format2: true,
        };
        let summary = Self::summarize(&entry, Some(&open));
        self.push_entry(entry);
        self.open.lock().unwrap().insert(id, open);
        self.touch();
        Ok(summary)
    }

    fn password_slot(&self, label: &str, password: &str, keyfile: Option<&[u8]>, dek: &Dek) -> AppResult<(Slot, Kek)> {
        slots::new_slot(
            SlotSpec {
                kind: SlotKind::Password,
                label: label.to_string(),
                password: true,
                keyfile: keyfile.is_some(),
                kdf: self.slot_kdf(),
                yubikey: None,
                certificate: None,
            },
            dek,
            &Factors {
                secret: None,
                password: Some(password),
                keyfile,
            },
        )
    }

    /// Adds an existing file as locked vault. Reads the header only.
    pub fn add_existing(&self, path: &Path) -> AppResult<VaultSummary> {
        read_head_file(path)?;
        let existing = self.registry().into_iter().find(|e| e.path == path);
        if let Some(entry) = existing {
            return Ok(Self::summarize(&entry, self.open.lock().unwrap().get(&entry.id)));
        }
        let entry = VaultEntry {
            id: store::new_id(),
            name: path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
            path: path.to_path_buf(),
            keyfile_path: None,
            remember: false,
            vault_id: None,
            last_slot: None,
            epoch: None,
            format2: false,
        };
        let summary = Self::summarize(&entry, None);
        self.push_entry(entry);
        Ok(summary)
    }

    /// Unlocks a known vault with password (and keyfile). Without `password` the
    /// remembered one is used. `remember` overrides the stored flag; `Some(false)`
    /// forgets the password.
    pub fn unlock(&self, id: &str, password: Option<&str>, keyfile: Option<&Path>, remember: Option<bool>) -> AppResult<VaultSummary> {
        self.unlock_with(
            id,
            UnlockMethod::Password {
                password,
                keyfile,
                remember,
            },
        )
    }

    /// Unlocks a known vault with any method. A v1 file is migrated to v2 on the way
    /// (only possible with its password, the only access a v1 file has).
    pub fn unlock_with(&self, id: &str, method: UnlockMethod) -> AppResult<VaultSummary> {
        let entry = self.find_entry(id)?;
        let open_kcv = self.open.lock().unwrap().get(id).map(|o| o.dek.kcv());
        if let Some(kcv) = open_kcv {
            if matches!(read_head_file(&entry.path)?, Head::V2(ref h) if h.kcv == kcv) {
                let map = self.open.lock().unwrap();
                return Ok(Self::summarize(&entry, map.get(id)));
            }
            // Re-keyed elsewhere: the open key is stale. Unlock with the given credentials.
            self.open.lock().unwrap().remove(id);
        }
        let bytes = read_file(&entry.path)?;

        // Password-only bookkeeping (remembered password, keyfile path).
        let mut used_password: Option<String> = None;
        let mut explicit = false;
        let mut keyfile_path: Option<PathBuf> = entry.keyfile_path.clone();
        let mut remember_flag = entry.remember;
        if let UnlockMethod::Password {
            password,
            keyfile,
            remember,
        } = &method
        {
            explicit = password.is_some();
            used_password = Some(match password {
                Some(p) => p.to_string(),
                None => self
                    .passwords
                    .get(&account(id))?
                    .ok_or_else(|| coded("VAULT_NEEDS_PASSWORD", "Passwort eingeben"))?,
            });
            if let Some(k) = keyfile {
                keyfile_path = Some(k.to_path_buf());
            }
            remember_flag = remember.unwrap_or(entry.remember);
        }

        let (payload, dek, header, slot_id, kek, written) = match slots::file_version(&bytes)? {
            FORMAT_VERSION => {
                if entry.format2 {
                    return Err(coded(
                        "VAULT_DOWNGRADE",
                        "An Stelle des Vaults liegt jetzt eine Datei im alten Format. Das passiert bei einer zurückgespielten Kopie oder einem Angriff, daher wird sie nicht geöffnet. Wenn das gewollt ist: Vault entfernen und neu hinzufügen",
                    ));
                }
                // The migration rewrites the shared file: only after the user typed the
                // password, never on a silent unlock with the remembered one.
                let password = used_password.as_deref().filter(|_| explicit).ok_or_else(|| {
                    coded(
                        "VAULT_NEEDS_PASSWORD",
                        "Dieser Vault nutzt noch das alte Format. Bitte einmal mit dem Passwort entsperren, dann wird er umgestellt",
                    )
                })?;
                let header = parse_header(&bytes)?;
                let keyfile_bytes = match (header.needs_keyfile, keyfile_path.as_deref()) {
                    (true, Some(p)) => Some(read_keyfile(p)?),
                    (true, None) => return Err(needs_keyfile()),
                    (false, _) => None,
                };
                let (payload, key) = decode(&bytes, password, keyfile_bytes.as_deref())?;
                self.check_pinned(&entry, &payload)?;
                let (dek, header, slot_id, kek, written) =
                    self.migrate_v1(&entry, &bytes, &payload, &key, password, keyfile_bytes.as_deref())?;
                (payload, dek, header, slot_id, kek, Some(written))
            }
            slots::VERSION => {
                let (header, _, _) = slots::parse(&bytes)?;
                if entry.epoch.is_some_and(|seen| header.epoch < seen) {
                    return Err(rollback());
                }
                // An unreadable remembered keyfile only matters if no other password slot fits.
                let mut keyfile_error = None;
                let keyfile_bytes = match (&method, keyfile_path.as_deref()) {
                    (UnlockMethod::Password { .. }, Some(p)) if header.slots.iter().any(|s| s.kind == SlotKind::Password && s.keyfile) => {
                        match read_keyfile(p) {
                            Ok(b) => Some(b),
                            Err(e) => {
                                keyfile_error = Some(e);
                                None
                            }
                        }
                    }
                    _ => None,
                };
                let (dek, slot_id, kek) = self
                    .open_slots(&header, &entry, &method, used_password.as_deref(), keyfile_bytes.as_deref())
                    .map_err(|e| match (keyfile_error, e.code.as_deref()) {
                        (Some(kf), Some("VAULT_NEEDS_KEYFILE")) => kf,
                        _ => e,
                    })?;
                let (header, plain) = dek.open(&bytes)?.ok_or_else(|| corrupt("Vault-Datei ist beschädigt"))?;
                let payload = payload_parse(&plain)?;
                self.check_pinned(&entry, &payload)?;
                // Trust on first use: a certificate slot can be built by anyone who has the
                // public certificate, so a vault never seen on this device needs a confirmation.
                if let UnlockMethod::Certificate { trust_new: false, .. } = method {
                    if entry.vault_id.is_none() {
                        return Err(coded(
                            "VAULT_CONFIRM_NEW",
                            format!(
                                "Neuer Vault auf diesem Gerät: „{}“, Kennung {}. Bitte mit der Person abgleichen, die den Vault angelegt hat",
                                payload.name,
                                short_id(&payload.vault_id)
                            ),
                        ));
                    }
                }
                (payload, dek, header, slot_id, kek, None)
            }
            _ => return Err(corrupt("Unbekannte Vault-Version")),
        };
        let fp = fingerprint(&entry.path, written.as_deref().unwrap_or(&bytes));
        let mut open = OpenVault::from_payload(entry.path.clone(), &payload, dek, header, fp)?;
        open.unlock_slot = Some((slot_id.clone(), kek));

        if let Some(password) = &used_password {
            if remember_flag {
                if explicit || !entry.remember {
                    self.passwords.set(&account(id), password)?;
                }
            } else if entry.remember {
                // Best effort: a denied keychain prompt must not block a typed-password unlock.
                let _ = self.passwords.delete(&account(id));
            }
        }
        let is_password = used_password.is_some();
        self.update_entry(id, |e| {
            e.name = payload.name.clone();
            if is_password {
                e.keyfile_path = keyfile_path.clone();
                e.remember = remember_flag;
            }
            e.vault_id = Some(payload.vault_id.clone());
            e.last_slot = Some(slot_id.clone());
            e.format2 = true;
            e.epoch = Some(e.epoch.unwrap_or(0).max(open.header.epoch));
        })?;
        let entry = self.find_entry(id)?;
        let summary = Self::summarize(&entry, Some(&open));
        self.open.lock().unwrap().insert(id.to_string(), open);
        self.touch();
        Ok(summary)
    }

    /// Refuses a file whose payload id differs from the one seen before (swapped file).
    fn check_pinned(&self, entry: &VaultEntry, payload: &Payload) -> AppResult<()> {
        match &entry.vault_id {
            Some(known) if *known != payload.vault_id => Err(coded(
                "VAULT_REPLACED",
                "Die Vault-Datei wurde durch einen anderen Vault ersetzt. Aus Sicherheitsgründen wird sie nicht geöffnet. Wenn das gewollt ist: Vault entfernen und neu hinzufügen",
            )),
            _ => Ok(()),
        }
    }

    /// Tries the slots that fit `method` (last used slot first) and returns the DEK.
    fn open_slots(
        &self,
        header: &HeaderV2,
        entry: &VaultEntry,
        method: &UnlockMethod,
        password: Option<&str>,
        keyfile: Option<&[u8]>,
    ) -> AppResult<(Dek, String, Kek)> {
        let mut candidates: Vec<&Slot> = header
            .slots
            .iter()
            .filter(|s| match method {
                UnlockMethod::Password { .. } => s.kind == SlotKind::Password,
                UnlockMethod::YubiKey { serials, .. } => s.yubikey.as_ref().is_some_and(|y| serials.contains(&y.serial)),
                UnlockMethod::Certificate { fingerprints, .. } => {
                    s.certificate.as_ref().is_some_and(|c| fingerprints.contains(&c.fingerprint))
                }
            })
            .collect();
        if let Some(last) = &entry.last_slot {
            candidates.sort_by_key(|s| s.id != *last);
        }
        if candidates.is_empty() {
            return Err(match method {
                UnlockMethod::Password { .. } => coded("VAULT_NO_SLOT", "Dieser Vault hat keinen Passwort-Zugang"),
                UnlockMethod::YubiKey { .. } => coded(
                    "VAULT_NO_SLOT",
                    "Keiner der angeschlossenen YubiKeys ist für diesen Vault eingetragen",
                ),
                UnlockMethod::Certificate { .. } => coded("VAULT_NO_SLOT", "Dieses Zertifikat ist für diesen Vault nicht eingetragen"),
            });
        }
        let extra_password = match method {
            UnlockMethod::Password { .. } => password,
            UnlockMethod::YubiKey { password, .. } | UnlockMethod::Certificate { password, .. } => *password,
        };
        // Bounded work per unlock: slot parameters come from an unauthenticated header.
        const MAX_ATTEMPTS: usize = 8;
        let mut missing: Option<AppError> = None;
        let mut hw_error: Option<AppError> = None;
        let mut attempts = 0;
        for slot in candidates {
            if slot.password && extra_password.is_none() {
                missing.get_or_insert_with(|| coded("VAULT_NEEDS_PASSWORD", "Dieser Zugang braucht zusätzlich sein Passwort"));
                continue;
            }
            if slot.keyfile && keyfile.is_none() {
                missing.get_or_insert_with(needs_keyfile);
                continue;
            }
            if attempts == MAX_ATTEMPTS {
                break;
            }
            attempts += 1;
            let secret: Option<Zeroizing<Vec<u8>>> = match method {
                UnlockMethod::Password { .. } => None,
                UnlockMethod::YubiKey { respond, .. } => {
                    let y = slot.yubikey.as_ref().ok_or_else(|| corrupt("YubiKey-Slot ohne Daten"))?;
                    match respond(y.serial, y.slot, &y.challenge) {
                        Ok(r) => Some(r),
                        Err(e) if stops_trying(&e) => return Err(e),
                        Err(e) => {
                            hw_error.get_or_insert(e);
                            continue;
                        }
                    }
                }
                UnlockMethod::Certificate { unwrap, .. } => {
                    let c = slot.certificate.as_ref().ok_or_else(|| corrupt("Zertifikat-Slot ohne Daten"))?;
                    match unwrap(&c.fingerprint, &c.wrapped) {
                        Ok(f) => Some(Zeroizing::new(f.to_vec())),
                        Err(e) if stops_trying(&e) => return Err(e),
                        Err(e) => {
                            hw_error.get_or_insert(e);
                            continue;
                        }
                    }
                }
            };
            let kek = slot.kek(&Factors {
                secret: secret.as_deref().map(|v| v.as_slice()),
                password: extra_password.filter(|_| slot.password),
                keyfile: keyfile.filter(|_| slot.keyfile),
            })?;
            if let Some(dek) = slot.unwrap_dek(&kek, &header.kcv) {
                return Ok((dek, slot.id.clone(), kek));
            }
        }
        if let Some(e) = hw_error {
            return Err(e);
        }
        Err(missing.unwrap_or_else(bad_credentials))
    }

    /// Converts an opened v1 file to v2: same password (and keyfile) in one password
    /// slot, DEK derived from the v1 key (two devices migrating at once agree on it).
    /// The v1 bytes are copied to the local backup folder first.
    fn migrate_v1(
        &self,
        entry: &VaultEntry,
        v1_bytes: &[u8],
        payload: &Payload,
        key: &VaultKey,
        password: &str,
        keyfile: Option<&[u8]>,
    ) -> AppResult<(Dek, HeaderV2, String, Kek, Vec<u8>)> {
        if let Some(dir) = &self.backup_dir {
            fs::create_dir_all(dir).map_err(|e| io_error(dir, e))?;
            let stamp = Store::now_iso().replace([':', '.'], "-");
            let backup = dir.join(format!("{}-v1-{stamp}.tpvault", entry.id));
            write_new(&backup, v1_bytes)?;
        }
        let dek = slots::migration_dek(&key.key, &key.salt);
        let v1_kdf = Kdf {
            m: key.params.m_cost,
            t: key.params.t_cost,
            p: key.params.p_cost,
        };
        // v1 allowed larger parameters than a slot does; fall back to the current default.
        let slot_kdf = if v1_kdf.validate().is_ok() { v1_kdf } else { self.slot_kdf() };
        let (slot, kek) = slots::new_slot(
            SlotSpec {
                kind: SlotKind::Password,
                label: "Passwort".into(),
                password: true,
                keyfile: keyfile.is_some(),
                kdf: slot_kdf,
                yubikey: None,
                certificate: None,
            },
            &dek,
            &Factors {
                secret: None,
                password: Some(password),
                keyfile,
            },
        )?;
        let mut header = new_header(vec![slot.clone()]);
        let bytes = dek.seal(&mut header, &payload_plain(payload)?)?;
        // Another device may have migrated (and changed) the file during the Argon2 runs.
        if read_file(&entry.path)? != v1_bytes {
            return Err(coded(
                "VAULT_CHANGED",
                "Die Vault-Datei wurde gerade auf einem anderen Gerät geändert. Bitte erneut entsperren",
            ));
        }
        write_atomic(&entry.path, &bytes)?;
        Ok((dek, header, slot.id, kek, bytes))
    }

    /// Locks one vault: drops its store and key. Returns `None` if it was not open.
    pub fn lock(&self, id: &str, reason: LockReason) -> Option<Locked> {
        self.open.lock().unwrap().remove(id).map(|_| Locked {
            id: id.to_string(),
            reason,
        })
    }

    /// Locks all unlocked vaults (quit, OS screen lock, ...).
    pub fn lock_all(&self, reason: LockReason) -> Vec<Locked> {
        let mut map = self.open.lock().unwrap();
        map.drain().map(|(id, _)| Locked { id, reason }).collect()
    }

    /// Locks all unlocked vaults after `minutes` without activity. `0` disables it.
    pub fn lock_idle(&self, minutes: u32) -> Vec<Locked> {
        if minutes == 0 {
            return Vec::new();
        }
        let limit = Duration::from_secs(u64::from(minutes) * 60);
        if self.last_activity.lock().unwrap().elapsed() <= limit {
            return Vec::new();
        }
        let mut map = self.open.lock().unwrap();
        map.drain()
            .map(|(id, _)| Locked {
                id,
                reason: LockReason::Idle,
            })
            .collect()
    }

    /// User activity: resets the idle timer. Never waits for file IO.
    pub fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    pub fn unlocked_ids(&self) -> Vec<String> {
        self.open.lock().unwrap().keys().cloned().collect()
    }

    /// Store of an unlocked vault, for resolving targets with `vaultId`.
    pub fn get_store(&self, id: &str) -> AppResult<Arc<Store>> {
        self.open.lock().unwrap().get(id).map(|o| Arc::clone(&o.store)).ok_or_else(locked)
    }

    /// Polling step. Compares the file fingerprint; if it changed, reads the file
    /// and merges it into memory. Local changes the file lacks are written back, so
    /// they are not lost on quit. The file is read without the `open` lock, so a
    /// hung network share does not block other vault commands.
    pub fn poll_file(&self, id: &str) -> AppResult<PollOutcome> {
        let (path, seen) = {
            let map = self.open.lock().unwrap();
            let Some(open) = map.get(id) else {
                return Ok(PollOutcome::Unchanged);
            };
            (open.path.clone(), open.fingerprint.clone())
        };
        let bytes = read_file(&path)?;
        if sha256(&bytes) == seen.sha256 {
            return Ok(PollOutcome::Unchanged);
        }
        let mut map = self.open.lock().unwrap();
        let Some(open) = map.get_mut(id) else {
            return Ok(PollOutcome::Unchanged);
        };
        if open.fingerprint.sha256 != seen.sha256 {
            // A local save wrote the file meanwhile; the next poll compares again.
            return Ok(PollOutcome::Unchanged);
        }
        let disk_head = match slots::file_version(&bytes)? {
            slots::VERSION => Some(slots::parse(&bytes)?.0),
            _ => None,
        };
        let same_key = disk_head.as_ref().is_some_and(|h| h.kcv == open.dek.kcv());
        if !same_key && disk_head.as_ref().is_some_and(|h| h.epoch < open.header.epoch) {
            // An older file under another key (rolled back copy): our state is newer, put it back.
            let local = open.local_payload(&Store::now_iso())?;
            open.write(&local)?;
            return Ok(PollOutcome::Changed);
        }
        if !same_key {
            // Re-keyed (or replaced) elsewhere: the key in memory cannot open the file anymore.
            map.remove(id);
            return Ok(PollOutcome::Locked(Locked {
                id: id.to_string(),
                reason: LockReason::External,
            }));
        }
        let (disk_header, disk) = open_with_dek(&bytes, &open.dek)?;
        check_vault_id(&disk, &open.vault_id)?;
        let header_differs = open.merge_header(&disk_header);
        let local = open.local_payload(&Store::now_iso())?;
        let merged = merge(&local, &disk, &tombstone_cutoff());
        open.apply(&merged)?;
        if same_content(&merged, &disk) && !header_differs {
            open.fingerprint = fingerprint(&path, &bytes);
        } else {
            // The disk copy lacks local items or tombstones: write the merged state.
            open.write(&merged)?;
        }
        let epoch = open.header.epoch;
        drop(map);
        self.pin_epoch(id, epoch);
        Ok(PollOutcome::Changed)
    }

    /// Runs a mutation on an unlocked vault. Tombstones and cascade timestamps
    /// are tracked, then the file is merged and written. On any error the
    /// in-memory state is restored.
    fn commit<T>(&self, id: &str, f: impl FnOnce(&mut OpenVault) -> AppResult<T>) -> AppResult<T> {
        let mut map = self.open.lock().unwrap();
        let open = map.get_mut(id).ok_or_else(locked)?;
        let backup = Backup::capture(open)?;
        let before = backup.contents.clone();
        let result = f(open).and_then(|out| {
            track_changes(open, &before, &Store::now_iso())?;
            open.save()?;
            Ok(out)
        });
        match result {
            Ok(out) => {
                let epoch = open.header.epoch;
                drop(map);
                self.pin_epoch(id, epoch);
                self.touch();
                Ok(out)
            }
            Err(e) => {
                backup.restore(open);
                Err(e)
            }
        }
    }

    /// Remembers the highest epoch seen for a vault (rollback protection).
    fn pin_epoch(&self, id: &str, epoch: u64) {
        let needed = self
            .registry
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.id == id && e.epoch.is_none_or(|seen| seen < epoch));
        if needed {
            let _ = self.update_entry(id, |e| e.epoch = Some(epoch));
        }
    }

    pub fn snapshot(&self, id: &str) -> AppResult<VaultSnapshot> {
        let map = self.open.lock().unwrap();
        let open = map.get(id).ok_or_else(locked)?;
        Ok(VaultSnapshot {
            name: open.name.clone(),
            hosts: open.store.list("hosts")?,
            groups: open.store.list("groups")?,
            identities: open.store.list("identities")?,
            keys: open.store.list("keys")?,
            snippets: open.store.list("snippets")?,
            forwards: open.store.list("forwards")?,
        })
    }

    /// Inserts or updates an item (same rules as `Store::upsert`). Returns the sanitized item.
    pub fn upsert(&self, id: &str, collection: &str, item: Value) -> AppResult<Value> {
        check_collection(collection)?;
        self.commit(id, |open| open.store.upsert(collection, item))
    }

    /// Removes an item. Cascades inside the vault are recorded as tombstones.
    pub fn remove(&self, id: &str, collection: &str, item_id: &str) -> AppResult<()> {
        check_collection(collection)?;
        self.commit(id, |open| open.store.remove(collection, item_id).map(|_| ()))
    }

    /// Renames the vault (name is stored in the file, not in the registry only).
    pub fn rename(&self, id: &str, name: &str) -> AppResult<VaultSummary> {
        let name = name.trim();
        if name.is_empty() {
            return Err(invalid("Name darf nicht leer sein"));
        }
        self.commit(id, |open| {
            open.name = name.to_string();
            open.name_updated_at = Store::now_iso();
            Ok(())
        })?;
        self.update_entry(id, |e| e.name = name.to_string())?;
        let entry = self.find_entry(id)?;
        let map = self.open.lock().unwrap();
        Ok(Self::summarize(&entry, map.get(id)))
    }

    /// Changes the password (and keyfile) of the password slot used to unlock, or of the
    /// first password slot; adds one if there is none. Other slots are not touched.
    /// A remembered password is replaced as well.
    pub fn change_credentials(&self, id: &str, password: &str, keyfile: Option<&Path>) -> AppResult<VaultSummary> {
        if password.is_empty() {
            return Err(invalid("Passwort darf nicht leer sein"));
        }
        let keyfile_bytes = keyfile.map(read_keyfile).transpose()?;
        let entry = self.find_entry(id)?;
        let (target, dek_copy) = {
            let map = self.open.lock().unwrap();
            let open = map.get(id).ok_or_else(locked)?;
            let used = open.unlock_slot.as_ref().map(|(s, _)| s.clone());
            let target = used
                .filter(|s| open.header.slot(s).is_some_and(|x| x.kind == SlotKind::Password))
                .or_else(|| {
                    open.header
                        .slots
                        .iter()
                        .find(|s| s.kind == SlotKind::Password)
                        .map(|s| s.id.clone())
                });
            let label = target.as_ref().and_then(|t| open.header.slot(t)).map(|s| s.label.clone());
            ((target, label), open.dek.clone_key())
        };
        // Argon2 runs before the lock is taken.
        let (slot, kek) = self.password_slot(
            target.1.as_deref().unwrap_or("Passwort"),
            password,
            keyfile_bytes.as_deref(),
            &dek_copy,
        )?;
        // The keyring goes first: if it fails, the file is still untouched.
        let previous = if entry.remember { self.passwords.get(&account(id))? } else { None };
        if entry.remember {
            self.passwords.set(&account(id), password)?;
        }
        let new_id = slot.id.clone();
        let expected_kcv = dek_copy.kcv();
        let result = self.commit(id, |open| {
            ensure_same_dek(open, &expected_kcv)?;
            if let Some(old) = &target.0 {
                open.header.slots.retain(|s| s.id != *old);
                open.header.removed_slots.insert(old.clone(), Store::now_iso());
                open.header.epoch += 1;
            }
            open.header.slots.push(slot);
            if open.unlock_slot.as_ref().is_none_or(|(s, _)| Some(s) == target.0.as_ref()) {
                open.unlock_slot = Some((new_id.clone(), kek));
            }
            Ok(())
        });
        if let Err(e) = result {
            if entry.remember {
                let _ = match previous {
                    Some(old) => self.passwords.set(&account(id), &old),
                    None => self.passwords.delete(&account(id)),
                };
            }
            return Err(e);
        }
        self.update_entry(id, |e| {
            e.keyfile_path = keyfile.map(Path::to_path_buf);
            e.last_slot = Some(new_id.clone());
        })?;
        let entry = self.find_entry(id)?;
        let map = self.open.lock().unwrap();
        Ok(Self::summarize(&entry, map.get(id)))
    }

    /// Adds a key slot to an unlocked vault. A YubiKey is asked twice and must answer
    /// the same both times, so a flaky key cannot lock anybody out.
    pub fn add_slot(&self, id: &str, new: NewSlot) -> AppResult<VaultSummary> {
        let dek = {
            let map = self.open.lock().unwrap();
            map.get(id).ok_or_else(locked)?.dek.clone_key()
        };
        let kdf = self.slot_kdf();
        let (slot, _) = match new {
            NewSlot::Password { label, password, keyfile } => {
                if password.is_empty() {
                    return Err(invalid("Passwort darf nicht leer sein"));
                }
                let kf = keyfile.map(read_keyfile).transpose()?;
                self.password_slot(non_empty(label, "Passwort"), password, kf.as_deref(), &dek)?
            }
            NewSlot::YubiKey {
                label,
                serial,
                slot,
                password,
                respond,
            } => {
                if slot != 1 && slot != 2 {
                    return Err(invalid("YubiKey-Slot muss 1 oder 2 sein"));
                }
                let challenge = slots::new_yubikey_challenge();
                let first = respond(serial, slot, &challenge)?;
                let second = respond(serial, slot, &challenge)?;
                if first.as_slice() != second.as_slice() || first.is_empty() {
                    return Err(coded(
                        "YUBIKEY_UNSTABLE",
                        "Der YubiKey hat zweimal unterschiedlich geantwortet. Der Slot wurde nicht hinzugefügt",
                    ));
                }
                slots::new_slot(
                    SlotSpec {
                        kind: SlotKind::Yubikey,
                        label: non_empty(label, &format!("YubiKey {serial}")).to_string(),
                        password: password.is_some(),
                        keyfile: false,
                        kdf,
                        yubikey: Some(YubikeyParams { serial, slot, challenge }),
                        certificate: None,
                    },
                    &dek,
                    &Factors {
                        secret: Some(&first),
                        password,
                        keyfile: None,
                    },
                )?
            }
            NewSlot::Certificate {
                label,
                cert,
                secret,
                password,
            } => {
                let default_label = if cert.subject.is_empty() {
                    cert.algorithm.clone()
                } else {
                    cert.subject.clone()
                };
                slots::new_slot(
                    SlotSpec {
                        kind: SlotKind::Certificate,
                        label: non_empty(label, &default_label).to_string(),
                        password: password.is_some(),
                        keyfile: false,
                        kdf,
                        yubikey: None,
                        certificate: Some(cert),
                    },
                    &dek,
                    &Factors {
                        secret: Some(secret),
                        password,
                        keyfile: None,
                    },
                )?
            }
        };
        let expected_kcv = dek.kcv();
        self.commit(id, |open| {
            ensure_same_dek(open, &expected_kcv)?;
            open.header.slots.push(slot);
            Ok(())
        })?;
        let entry = self.find_entry(id)?;
        let map = self.open.lock().unwrap();
        Ok(Self::summarize(&entry, map.get(id)))
    }

    /// Removes a key slot. The last slot cannot be removed. Whoever used the slot may
    /// still know the data key: renew the key to lock them out for good.
    pub fn remove_slot(&self, id: &str, slot_id: &str) -> AppResult<VaultSummary> {
        self.commit(id, |open| {
            if open.header.slot(slot_id).is_none() {
                return Err(invalid("Diesen Zugang gibt es nicht (mehr)"));
            }
            if open.header.slots.len() <= 1 {
                return Err(coded("VAULT_LAST_SLOT", "Der letzte Zugang kann nicht entfernt werden"));
            }
            open.header.slots.retain(|s| s.id != slot_id);
            open.header.removed_slots.insert(slot_id.to_string(), Store::now_iso());
            open.header.epoch += 1;
            if open.unlock_slot.as_ref().is_some_and(|(s, _)| s == slot_id) {
                open.unlock_slot = None;
            }
            Ok(())
        })?;
        let entry = self.find_entry(id)?;
        let map = self.open.lock().unwrap();
        Ok(Self::summarize(&entry, map.get(id)))
    }

    /// Renews the data key: everybody who ever knew the old one (removed slots, old file
    /// copies) is locked out. Carried over: the slot used to unlock (its KEK is in memory)
    /// and certificate slots without password (re-wrapped from their public key). All
    /// other slots are dropped and returned, so they can be added again.
    pub fn renew_key(&self, id: &str, rewrap: &CertRewrap) -> AppResult<RenewResult> {
        let mut map = self.open.lock().unwrap();
        let open = map.get_mut(id).ok_or_else(locked)?;
        // Merge with the file under the old key first, so no remote change is lost.
        open.save()?;
        let new_dek = Dek::random();
        let now = Store::now_iso();
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        for slot in &open.header.slots {
            let own = open.unlock_slot.as_ref().filter(|(s, _)| *s == slot.id);
            if let Some((_, kek)) = own {
                let mut s = slot.clone();
                s.wrap_dek(kek, &new_dek)?;
                kept.push(s);
            } else if let (Some(cert), false) = (&slot.certificate, slot.password) {
                let (secret, wrapped) = rewrap(cert)?;
                let mut s = slot.clone();
                if let Some(c) = s.certificate.as_mut() {
                    c.wrapped = wrapped;
                }
                let kek = s.kek(&Factors {
                    secret: Some(&secret[..]),
                    password: None,
                    keyfile: None,
                })?;
                s.wrap_dek(&kek, &new_dek)?;
                kept.push(s);
            } else {
                dropped.push(slot.info());
            }
        }
        if kept.is_empty() {
            return Err(coded(
                "VAULT_LAST_SLOT",
                "Kein Zugang könnte übernommen werden. Bitte zuerst mit einem Zugang dieses Vaults entsperren",
            ));
        }
        let mut header = new_header(kept);
        header.epoch = open.header.epoch + 1;
        header.removed_slots = open.header.removed_slots.clone();
        for d in &dropped {
            header.removed_slots.insert(d.id.clone(), now.clone());
        }
        let payload = open.local_payload(&now)?;
        let bytes = new_dek.seal(&mut header, &payload_plain(&payload)?)?;
        write_atomic(&open.path, &bytes)?;
        open.fingerprint = fingerprint(&open.path, &bytes);
        open.dek = new_dek;
        open.header = header;
        let epoch = open.header.epoch;
        drop(map);
        self.pin_epoch(id, epoch);
        let entry = self.find_entry(id)?;
        let map = self.open.lock().unwrap();
        Ok(RenewResult {
            summary: Self::summarize(&entry, map.get(id)),
            dropped,
        })
    }

    /// Copies a local item (with everything it references) into the vault.
    /// `local` is the local store; the copy gets new IDs.
    pub fn copy_from_local(&self, id: &str, local: &Store, collection: &str, item_id: &str) -> AppResult<Value> {
        check_collection(collection)?;
        self.commit(id, |open| {
            let mut map = HashMap::new();
            let new_id = copy_item(local, &open.store, collection, item_id, &mut map)?;
            let raw = open.store.get(collection, &new_id).ok_or_else(|| invalid("Kopie fehlgeschlagen"))?;
            Ok(Store::sanitize(collection, &raw))
        })
    }

    /// Deletes every master password remembered by an older version from the OS
    /// keychain and clears the flag. Passwords are no longer remembered at all.
    pub fn purge_remembered_passwords(&self) {
        let ids: Vec<String> = self
            .registry
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.remember)
            .map(|e| e.id.clone())
            .collect();
        for id in ids {
            // The flag is cleared even if the keychain refuses, so it is never used again.
            let _ = self.passwords.delete(&account(&id));
            let _ = self.update_entry(&id, |e| e.remember = false);
        }
    }

    /// Removes the vault from the registry and deletes the remembered password.
    /// The file itself is not touched.
    pub fn forget(&self, id: &str) -> AppResult<()> {
        self.find_entry(id)?;
        self.passwords.delete(&account(id))?;
        self.open.lock().unwrap().remove(id);
        let mut reg = self.registry.lock().unwrap();
        reg.retain(|e| e.id != id);
        (self.on_registry_change)(reg.as_slice());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemorySource;
    use serde_json::json;

    const LOW_KDF: KdfParams = KdfParams {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("tp-vault-test-{}", store::new_id()))
    }

    fn manager() -> VaultManager {
        VaultManager::new(Vec::new(), Box::new(MemoryPasswordStore::default()), Box::new(|_| {})).with_kdf_params(LOW_KDF)
    }

    fn mem_store() -> Store {
        Store::open(None, SecretBox::new(Box::new(MemorySource::default())))
    }

    fn item(id: &str, updated: &str, label: &str) -> Value {
        json!({ "id": id, "updatedAt": updated, "label": label })
    }

    fn payload(items: &[(&str, Vec<Value>)], tombs: &[(&str, &str)]) -> Payload {
        let mut p = Payload::empty("v1");
        for (coll, list) in items {
            p.collections.insert((*coll).to_string(), list.clone());
        }
        for (k, v) in tombs {
            p.tombstones.insert((*k).to_string(), (*v).to_string());
        }
        p
    }

    fn entry_for(id: &str, path: &Path) -> VaultEntry {
        VaultEntry {
            id: id.to_string(),
            name: "x".into(),
            path: path.to_path_buf(),
            keyfile_path: None,
            remember: false,
            vault_id: None,
            last_slot: None,
            epoch: None,
            format2: false,
        }
    }

    fn slot_ids(path: &Path) -> Vec<String> {
        let bytes = fs::read(path).unwrap();
        slots::parse(&bytes).unwrap().0.slots.iter().map(|s| s.id.clone()).collect()
    }

    /// Opens a v2 file with a password slot (test helper, no manager).
    fn open_with_password(path: &Path, pw: &str) -> Payload {
        let bytes = fs::read(path).unwrap();
        let (header, _, _) = slots::parse(&bytes).unwrap();
        for slot in header.slots.iter().filter(|s| s.kind == SlotKind::Password) {
            let kek = slot
                .kek(&Factors {
                    secret: None,
                    password: Some(pw),
                    keyfile: None,
                })
                .unwrap();
            if let Some(dek) = slot.unwrap_dek(&kek, &header.kcv) {
                let (_, plain) = dek.open(&bytes).unwrap().unwrap();
                return payload_parse(&plain).unwrap();
            }
        }
        panic!("no password slot opened");
    }

    /// Software YubiKey: HMAC-SHA1 over the KeePassXC-padded challenge with a per-serial secret.
    fn soft_yubikey(serial: u32, _slot: u8, challenge: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
        use hmac::Mac;
        let mut padded = [0u8; 64];
        padded[..challenge.len()].copy_from_slice(challenge);
        let pad = (64 - challenge.len()) as u8;
        padded[challenge.len()..].fill(pad);
        let mut mac = <hmac::Hmac<sha1::Sha1> as Mac>::new_from_slice(&serial.to_be_bytes()).unwrap();
        mac.update(&padded);
        Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
    }

    fn ids(p: &Payload, coll: &str) -> Vec<String> {
        let mut out: Vec<String> = p.collections[coll].iter().map(|v| v["id"].as_str().unwrap().to_string()).collect();
        out.sort();
        out
    }

    // -- file format ---------------------------------------------------------

    #[test]
    fn roundtrip_create_save_open() {
        let dir = temp_dir();
        let path = dir.join("team.tpvault");
        let m = manager();
        let s = m.create(&path, "Team", "geheim", None, false).unwrap();
        assert!(!s.locked);
        let host = m
            .upsert(&s.id, "hosts", json!({"label":"web","address":"10.0.0.1","password":"pw1"}))
            .unwrap();
        assert_eq!(host["hasPassword"], true);
        let raw = fs::read(&path).unwrap();
        assert_eq!(&raw[..8], b"TPVAULT1");
        assert!(!String::from_utf8_lossy(&raw).contains("10.0.0.1"), "payload must be encrypted");
        assert!(m.lock(&s.id, LockReason::Manual).is_some());

        let m2 = manager();
        let reg = VaultEntry {
            id: s.id.clone(),
            name: "x".into(),
            path: path.clone(),
            keyfile_path: None,
            remember: false,
            vault_id: None,
            last_slot: None,
            epoch: None,
            format2: false,
        };
        m2.push_entry(reg);
        let unlocked = m2.unlock(&s.id, Some("geheim"), None, None).unwrap();
        assert_eq!(unlocked.name, "Team");
        let store = m2.get_store(&s.id).unwrap();
        let resolved = store.get_resolved("hosts", host["id"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(resolved["password"], "pw1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_password_is_bad_credentials() {
        let dir = temp_dir();
        let path = dir.join("v.tpvault");
        let m = manager();
        let s = m.create(&path, "V", "richtig", None, false).unwrap();
        m.lock(&s.id, LockReason::Manual);
        let err = m.unlock(&s.id, Some("falsch"), None, None).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("VAULT_BAD_CREDENTIALS"));
        assert!(m.unlock(&s.id, None, None, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyfile_required_wrong_and_right() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let kf = dir.join("key.bin");
        let wrong = dir.join("wrong.bin");
        generate_keyfile(&kf).unwrap();
        generate_keyfile(&wrong).unwrap();
        assert_eq!(fs::read(&kf).unwrap().len(), KEYFILE_LEN);
        assert!(generate_keyfile(&kf).is_err(), "keyfile must not be overwritten");

        let path = dir.join("kf.tpvault");
        let m = manager();
        let s = m.create(&path, "KF", "pw", Some(&kf), false).unwrap();
        assert!(s.has_keyfile);
        m.lock(&s.id, LockReason::Manual);

        // A manager that knows the vault without its keyfile path.
        let other = manager();
        other.push_entry(VaultEntry {
            id: s.id.clone(),
            name: "KF".into(),
            path: path.clone(),
            keyfile_path: None,
            remember: false,
            vault_id: None,
            last_slot: None,
            epoch: None,
            format2: false,
        });
        let no_kf = other.unlock(&s.id, Some("pw"), None, None).unwrap_err();
        assert_eq!(no_kf.code.as_deref(), Some("VAULT_NEEDS_KEYFILE"));
        let bad = other.unlock(&s.id, Some("pw"), Some(&wrong), None).unwrap_err();
        assert_eq!(bad.code.as_deref(), Some("VAULT_BAD_CREDENTIALS"));
        other.unlock(&s.id, Some("pw"), Some(&kf), None).unwrap();
        // The creating manager remembers the keyfile path and uses it by default.
        m.lock(&s.id, LockReason::Manual);
        assert!(m.unlock(&s.id, Some("pw"), None, None).unwrap().has_keyfile);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_header_or_ciphertext_fails() {
        let dir = temp_dir();
        let path = dir.join("t.tpvault");
        let m = manager();
        let s = m.create(&path, "T", "pw", None, false).unwrap();
        m.upsert(&s.id, "keys", json!({"label":"k"})).unwrap();
        m.lock(&s.id, LockReason::Manual);
        let good = fs::read(&path).unwrap();
        let try_open = |bytes: &[u8]| {
            fs::write(&path, bytes).unwrap();
            m.unlock(&s.id, Some("pw"), None, None).map(|_| ()).unwrap_err().code
        };
        // magic byte: structural error
        let mut b = good.clone();
        b[0] ^= 0xff;
        assert_eq!(try_open(&b).as_deref(), Some("VAULT_CORRUPT"));
        // header JSON byte: either unparsable or the payload tag fails
        let mut b = good.clone();
        b[20] ^= 0x01;
        assert!(try_open(&b).is_some());
        // last ciphertext byte (tag)
        let mut b = good.clone();
        let last = b.len() - 1;
        b[last] ^= 0x01;
        assert_eq!(try_open(&b).as_deref(), Some("VAULT_CORRUPT"));
        // truncated
        assert_eq!(try_open(&good[..12]).as_deref(), Some("VAULT_CORRUPT"));
        fs::write(&path, &good).unwrap();
        m.unlock(&s.id, Some("pw"), None, None).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_kdf_params_are_rejected() {
        let base = {
            let p = payload(&[], &[]);
            let key = VaultKey::create("pw", None, LOW_KDF).unwrap();
            encode(&p, &key).unwrap()
        };
        let mut b = base.clone();
        b[11..15].copy_from_slice(&(MAX_M_COST + 1).to_le_bytes());
        assert_eq!(parse_header(&b).unwrap_err().code.as_deref(), Some("VAULT_CORRUPT"));
        let mut b = base.clone();
        b[15..19].copy_from_slice(&(MAX_T_COST + 1).to_le_bytes());
        assert_eq!(parse_header(&b).unwrap_err().code.as_deref(), Some("VAULT_CORRUPT"));
        let mut b = base.clone();
        b[19..23].copy_from_slice(&(MAX_P_COST + 1).to_le_bytes());
        assert_eq!(parse_header(&b).unwrap_err().code.as_deref(), Some("VAULT_CORRUPT"));
        let mut b = base.clone();
        b[10] = 9;
        assert_eq!(parse_header(&b).unwrap_err().code.as_deref(), Some("VAULT_CORRUPT"));
        assert!(parse_header(&base).is_ok());
    }

    #[test]
    fn oversized_file_is_rejected() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.tpvault");
        let f = File::create(&path).unwrap();
        f.set_len(MAX_FILE_BYTES + 1).unwrap();
        drop(f);
        assert_eq!(read_file(&path).unwrap_err().code.as_deref(), Some("VAULT_CORRUPT"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remembered_password_unlocks_without_input() {
        let dir = temp_dir();
        let path = dir.join("r.tpvault");
        let m = manager();
        let s = m.create(&path, "R", "pw", None, true).unwrap();
        m.lock(&s.id, LockReason::Idle);
        m.unlock(&s.id, None, None, None).unwrap();
        m.lock(&s.id, LockReason::Manual);
        let s2 = m.unlock(&s.id, Some("pw"), None, Some(false)).unwrap();
        assert!(!s2.remember);
        m.lock(&s.id, LockReason::Manual);
        assert_eq!(
            m.unlock(&s.id, None, None, None).unwrap_err().code.as_deref(),
            Some("VAULT_NEEDS_PASSWORD")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn purge_removes_remembered_passwords() {
        let dir = temp_dir();
        let path = dir.join("p.tpvault");
        let m = manager();
        let s = m.create(&path, "P", "pw", None, true).unwrap();
        m.lock(&s.id, LockReason::Manual);
        m.purge_remembered_passwords();
        assert!(!m.find_entry(&s.id).unwrap().remember);
        assert_eq!(
            m.unlock(&s.id, None, None, None).unwrap_err().code.as_deref(),
            Some("VAULT_NEEDS_PASSWORD")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn denied_keychain_delete_does_not_block_unlock() {
        struct DenyDelete;
        impl PasswordStore for DenyDelete {
            fn get(&self, _: &str) -> AppResult<Option<String>> {
                Ok(None)
            }
            fn set(&self, _: &str, _: &str) -> AppResult<()> {
                Ok(())
            }
            fn delete(&self, _: &str) -> AppResult<()> {
                Err(AppError::new("denied"))
            }
        }
        let dir = temp_dir();
        let path = dir.join("d.tpvault");
        let m = VaultManager::new(Vec::new(), Box::new(DenyDelete), Box::new(|_| {})).with_kdf_params(LOW_KDF);
        let s = m.create(&path, "D", "pw", None, false).unwrap();
        m.update_entry(&s.id, |e| e.remember = true).unwrap();
        m.lock(&s.id, LockReason::Manual);
        m.purge_remembered_passwords();
        assert!(!m.find_entry(&s.id).unwrap().remember);
        m.update_entry(&s.id, |e| e.remember = true).unwrap();
        let s2 = m.unlock(&s.id, Some("pw"), None, Some(false)).unwrap();
        assert!(!s2.remember);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_credentials_rekeys_file() {
        let dir = temp_dir();
        let path = dir.join("c.tpvault");
        let m = manager();
        let s = m.create(&path, "C", "alt", None, false).unwrap();
        m.upsert(&s.id, "snippets", json!({"label":"s","command":"ls"})).unwrap();
        let before = slot_ids(&path);
        m.change_credentials(&s.id, "neu", None).unwrap();
        let after = slot_ids(&path);
        assert_eq!(after.len(), 1, "the password slot is replaced, not added");
        assert_ne!(before, after);
        m.lock(&s.id, LockReason::Manual);
        assert!(m.unlock(&s.id, Some("alt"), None, None).is_err());
        m.unlock(&s.id, Some("neu"), None, None).unwrap();
        assert_eq!(m.get_store(&s.id).unwrap().all("snippets").len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_disjoint_changes_are_kept_and_commutative() {
        let a = payload(&[("hosts", vec![item("h1", "2026-01-01T00:00:00.000Z", "a")])], &[]);
        let b = payload(&[("hosts", vec![item("h2", "2026-01-02T00:00:00.000Z", "b")])], &[]);
        let ab = merge(&a, &b, "");
        let ba = merge(&b, &a, "");
        assert_eq!(ids(&ab, "hosts"), vec!["h1", "h2"]);
        assert_eq!(ids(&ab, "hosts"), ids(&ba, "hosts"));
    }

    #[test]
    fn merge_conflict_newer_wins_tie_goes_to_disk() {
        let local = payload(&[("hosts", vec![item("h", "2026-01-02T00:00:00.000Z", "local")])], &[]);
        let disk = payload(&[("hosts", vec![item("h", "2026-01-01T00:00:00.000Z", "disk")])], &[]);
        let m = merge(&local, &disk, "");
        assert_eq!(m.collections["hosts"][0]["label"], "local");
        let tie_local = payload(&[("hosts", vec![item("h", "2026-01-01T00:00:00.000Z", "local")])], &[]);
        let m = merge(&tie_local, &disk, "");
        assert_eq!(m.collections["hosts"][0]["label"], "disk");
    }

    #[test]
    fn merge_tombstone_beats_older_item() {
        let local = payload(&[], &[("hosts:h", "2026-01-05T00:00:00.000Z")]);
        let disk = payload(&[("hosts", vec![item("h", "2026-01-03T00:00:00.000Z", "d")])], &[]);
        let m = merge(&local, &disk, "");
        assert!(m.collections["hosts"].is_empty());
        assert_eq!(m.tombstones.get("hosts:h").map(String::as_str), Some("2026-01-05T00:00:00.000Z"));
    }

    #[test]
    fn merge_newer_item_beats_tombstone() {
        let local = payload(&[("hosts", vec![item("h", "2026-01-09T00:00:00.000Z", "recreated")])], &[]);
        let disk = payload(&[], &[("hosts:h", "2026-01-05T00:00:00.000Z")]);
        let m = merge(&local, &disk, "");
        assert_eq!(m.collections["hosts"][0]["label"], "recreated");
        assert!(!m.tombstones.contains_key("hosts:h"));
    }

    #[test]
    fn merge_is_idempotent_and_prunes_old_tombstones() {
        let a = payload(
            &[("hosts", vec![item("h1", "2026-01-01T00:00:00.000Z", "a")])],
            &[("hosts:x", "2026-01-04T00:00:00.000Z"), ("keys:old", "2020-01-01T00:00:00.000Z")],
        );
        let b = payload(
            &[(
                "hosts",
                vec![
                    item("h1", "2026-01-02T00:00:00.000Z", "b"),
                    item("h2", "2026-01-03T00:00:00.000Z", "c"),
                ],
            )],
            &[("hosts:h9", "2026-01-06T00:00:00.000Z")],
        );
        let cutoff = "2025-01-01T00:00:00.000Z";
        let m = merge(&a, &b, cutoff);
        assert_eq!(merge(&m, &b, cutoff), m);
        assert_eq!(merge(&m, &m, cutoff), m);
        assert!(!m.tombstones.contains_key("keys:old"));
        assert!(m.tombstones.contains_key("hosts:x"));
    }

    #[test]
    fn merge_takes_name_from_newer_name_change() {
        let mut local = payload(&[], &[]);
        local.name = "Neu".into();
        local.name_updated_at = "2026-02-01T00:00:00.000Z".into();
        let mut disk = payload(&[], &[]);
        disk.name = "Alt".into();
        disk.name_updated_at = "2026-01-01T00:00:00.000Z".into();
        assert_eq!(merge(&local, &disk, "").name, "Neu");
        assert_eq!(merge(&disk, &local, "").name, "Neu");
    }

    #[test]
    fn two_managers_writing_same_file_keep_all_changes() {
        let dir = temp_dir();
        let path = dir.join("shared.tpvault");
        let a = manager();
        let s = a.create(&path, "Shared", "pw", None, false).unwrap();

        let b = manager();
        b.push_entry(VaultEntry {
            id: s.id.clone(),
            name: "Shared".into(),
            path: path.clone(),
            keyfile_path: None,
            remember: false,
            vault_id: None,
            last_slot: None,
            epoch: None,
            format2: false,
        });
        b.unlock(&s.id, Some("pw"), None, None).unwrap();

        a.upsert(&s.id, "hosts", json!({"label":"h1","address":"1"})).unwrap();
        b.upsert(&s.id, "hosts", json!({"label":"h2","address":"2"})).unwrap();
        assert_eq!(a.poll_file(&s.id).unwrap(), PollOutcome::Changed, "A must see B's write");
        assert_eq!(a.poll_file(&s.id).unwrap(), PollOutcome::Unchanged, "no change on second poll");
        a.upsert(&s.id, "hosts", json!({"label":"h3","address":"3"})).unwrap();

        let c = manager();
        c.push_entry(VaultEntry {
            id: s.id.clone(),
            name: "Shared".into(),
            path: path.clone(),
            keyfile_path: None,
            remember: false,
            vault_id: None,
            last_slot: None,
            epoch: None,
            format2: false,
        });
        c.unlock(&s.id, Some("pw"), None, None).unwrap();
        let labels: HashSet<String> = c
            .snapshot(&s.id)
            .unwrap()
            .hosts
            .iter()
            .map(|h| h["label"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(labels, ["h1", "h2", "h3"].iter().map(|s| s.to_string()).collect());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_file_copy_gets_local_changes_written_back() {
        let dir = temp_dir();
        let path = dir.join("stale.tpvault");
        let a = manager();
        let s = a.create(&path, "Stale", "pw", None, false).unwrap();
        let old_bytes = fs::read(&path).unwrap();
        a.upsert(&s.id, "hosts", json!({"label":"X","address":"x"})).unwrap();

        // A sync delivers an older copy without X. X exists only in A's memory.
        fs::write(&path, &old_bytes).unwrap();
        assert_eq!(a.poll_file(&s.id).unwrap(), PollOutcome::Changed);
        let payload = open_with_password(&path, "pw");
        let hosts = payload.collections.get("hosts").cloned().unwrap_or_default();
        assert!(hosts.iter().any(|h| h["label"] == "X"), "merged state must be written back");

        let sha_after = sha256(&fs::read(&path).unwrap());
        assert_eq!(a.poll_file(&s.id).unwrap(), PollOutcome::Unchanged);
        assert_eq!(sha256(&fs::read(&path).unwrap()), sha_after, "polls converge without rewriting");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_rekey_locks_and_new_password_unlocks() {
        let dir = temp_dir();
        let path = dir.join("rekey.tpvault");
        let a = manager();
        let s = a.create(&path, "Rekey", "pw", None, false).unwrap();

        let b = manager();
        b.push_entry(entry_for(&s.id, &path));
        b.unlock(&s.id, Some("pw"), None, None).unwrap();
        // A new password slot elsewhere keeps the data key: A stays unlocked.
        b.change_credentials(&s.id, "pw2", None).unwrap();
        assert_eq!(a.poll_file(&s.id).unwrap(), PollOutcome::Changed);
        assert!(a.get_store(&s.id).is_ok());

        // Renewing the key elsewhere locks A.
        b.renew_key(&s.id, &|_| unreachable!()).unwrap();
        match a.poll_file(&s.id).unwrap() {
            PollOutcome::Locked(l) => {
                assert_eq!(l.id, s.id);
                assert_eq!(l.reason, LockReason::External);
            }
            other => panic!("expected Locked, got {other:?}"),
        }
        assert!(a.get_store(&s.id).is_err(), "stale key must be dropped");
        assert_eq!(
            a.unlock(&s.id, Some("pw"), None, None).err().unwrap().code.as_deref(),
            Some("VAULT_BAD_CREDENTIALS")
        );
        a.unlock(&s.id, Some("pw2"), None, None).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    // -- key slots -------------------------------------------------------------

    fn cert_params(fp: &str) -> CertParams {
        CertParams {
            fingerprint: fp.to_string(),
            subject: "CN=Anna".into(),
            algorithm: "EC P-256".into(),
            not_after: None,
            spki: vec![1, 2, 3],
            wrapped: CertWrap {
                alg: "test".into(),
                data: vec![9; 8],
            },
        }
    }

    #[test]
    fn v1_file_is_migrated_on_unlock_with_backup() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.tpvault");
        let kf = dir.join("k.key");
        generate_keyfile(&kf).unwrap();
        let key = VaultKey::create("alt-pw", Some(&read_keyfile(&kf).unwrap()), LOW_KDF).unwrap();
        let mut p = Payload::empty("vid-1");
        p.collections.insert(
            "hosts".into(),
            vec![json!({"id":"h1","label":"web","updatedAt":"2026-01-01T00:00:00.000Z"})],
        );
        fs::write(&path, encode(&p, &key).unwrap()).unwrap();

        let backups = dir.join("backups");
        let m = manager().with_backup_dir(backups.clone());
        let s = m.add_existing(&path).unwrap();
        assert_eq!(s.format, 1);
        assert!(s.has_keyfile);
        assert_eq!(
            m.unlock(&s.id, Some("alt-pw"), None, None).unwrap_err().code.as_deref(),
            Some("VAULT_NEEDS_KEYFILE")
        );
        let s = m.unlock(&s.id, Some("alt-pw"), Some(&kf), Some(true)).unwrap();
        assert_eq!(s.format, 2);
        assert_eq!(s.slots.len(), 1);
        assert!(s.slots[0].keyfile);
        assert_eq!(slots::file_version(&fs::read(&path).unwrap()).unwrap(), 2);
        assert_eq!(fs::read_dir(&backups).unwrap().count(), 1, "v1 copy kept locally");
        assert_eq!(m.get_store(&s.id).unwrap().all("hosts").len(), 1);

        // Remembered password (and keyfile path) still unlock the migrated vault.
        m.lock(&s.id, LockReason::Manual);
        m.unlock(&s.id, None, None, None).unwrap();

        // A v1 file put back in place of the migrated vault is refused (downgrade).
        m.lock(&s.id, LockReason::Manual);
        let v2_bytes = fs::read(&path).unwrap();
        fs::write(&path, encode(&p, &key).unwrap()).unwrap();
        assert_eq!(
            m.unlock(&s.id, Some("alt-pw"), Some(&kf), None).unwrap_err().code.as_deref(),
            Some("VAULT_DOWNGRADE")
        );
        fs::write(&path, &v2_bytes).unwrap();

        // A second device migrating the same v1 file derives the same data key.
        let other = dir.join("other.tpvault");
        fs::write(&other, encode(&p, &key).unwrap()).unwrap();
        let m2 = manager();
        let s2 = m2.add_existing(&other).unwrap();
        m2.unlock(&s2.id, Some("alt-pw"), Some(&kf), None).unwrap();
        let kcv = |path: &Path| slots::parse(&fs::read(path).unwrap()).unwrap().0.kcv;
        assert_eq!(kcv(&path), kcv(&other));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn yubikey_and_certificate_slots_unlock() {
        let dir = temp_dir();
        let path = dir.join("slots.tpvault");
        let m = manager();
        let s = m.create(&path, "Team", "master", None, false).unwrap();
        m.upsert(&s.id, "hosts", json!({"label":"db","address":"db"})).unwrap();
        let respond: &YubiKeyRespond = &soft_yubikey;
        m.add_slot(
            &s.id,
            NewSlot::YubiKey {
                label: "Anna",
                serial: 111,
                slot: 2,
                password: None,
                respond,
            },
        )
        .unwrap();
        m.add_slot(
            &s.id,
            NewSlot::YubiKey {
                label: "Ben",
                serial: 222,
                slot: 2,
                password: Some("ben-pin"),
                respond,
            },
        )
        .unwrap();
        let secret = [42u8; 32];
        let summary = m
            .add_slot(
                &s.id,
                NewSlot::Certificate {
                    label: "",
                    cert: cert_params("fp-anna"),
                    secret: &secret,
                    password: None,
                },
            )
            .unwrap();
        assert_eq!(summary.slots.len(), 4);
        assert_eq!(summary.slots[3].label, "CN=Anna");
        m.lock(&s.id, LockReason::Manual);

        // YubiKey alone.
        let y = |serials: &'static [u32], password: Option<&'static str>| UnlockMethod::YubiKey {
            serials,
            password,
            respond,
        };
        let u = m.unlock_with(&s.id, y(&[111], None)).unwrap();
        assert_eq!(m.get_store(&s.id).unwrap().all("hosts").len(), 1);
        assert_eq!(u.unlocked_with, Some(u.slots[1].id.clone()));
        m.lock(&s.id, LockReason::Manual);
        // Unknown key.
        assert_eq!(
            m.unlock_with(&s.id, y(&[999], None)).unwrap_err().code.as_deref(),
            Some("VAULT_NO_SLOT")
        );
        // YubiKey + password slot.
        assert_eq!(
            m.unlock_with(&s.id, y(&[222], None)).unwrap_err().code.as_deref(),
            Some("VAULT_NEEDS_PASSWORD")
        );
        assert_eq!(
            m.unlock_with(&s.id, y(&[222], Some("falsch"))).unwrap_err().code.as_deref(),
            Some("VAULT_BAD_CREDENTIALS")
        );
        m.unlock_with(&s.id, y(&[222], Some("ben-pin"))).unwrap();
        m.lock(&s.id, LockReason::Manual);
        // A YubiKey that answers differently (other secret) does not open.
        let wrong: &YubiKeyRespond = &|_, slot, c| soft_yubikey(5, slot, c);
        assert_eq!(
            m.unlock_with(
                &s.id,
                UnlockMethod::YubiKey {
                    serials: &[111],
                    password: None,
                    respond: wrong
                }
            )
            .unwrap_err()
            .code
            .as_deref(),
            Some("VAULT_BAD_CREDENTIALS")
        );

        // Certificate.
        let fps = vec!["fp-anna".to_string()];
        let unwrap_ok: &CertUnwrap = &|fp, w| {
            assert_eq!(fp, "fp-anna");
            assert_eq!(w.alg, "test");
            Ok(Zeroizing::new([42u8; 32]))
        };
        m.unlock_with(
            &s.id,
            UnlockMethod::Certificate {
                fingerprints: &fps,
                password: None,
                unwrap: unwrap_ok,
                trust_new: false,
            },
        )
        .unwrap();
        m.lock(&s.id, LockReason::Manual);
        let unwrap_bad: &CertUnwrap = &|_, _| Ok(Zeroizing::new([1u8; 32]));
        assert_eq!(
            m.unlock_with(
                &s.id,
                UnlockMethod::Certificate {
                    fingerprints: &fps,
                    password: None,
                    unwrap: unwrap_bad,
                    trust_new: false
                }
            )
            .unwrap_err()
            .code
            .as_deref(),
            Some("VAULT_BAD_CREDENTIALS")
        );
        // The password slot still works.
        m.unlock(&s.id, Some("master"), None, None).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unstable_yubikey_is_not_added() {
        let dir = temp_dir();
        let path = dir.join("u.tpvault");
        let m = manager();
        let s = m.create(&path, "U", "pw", None, false).unwrap();
        let n = std::sync::atomic::AtomicU8::new(0);
        let flaky: &YubiKeyRespond = &|_, _, _| Ok(Zeroizing::new(vec![n.fetch_add(1, std::sync::atomic::Ordering::SeqCst); 20]));
        let err = m
            .add_slot(
                &s.id,
                NewSlot::YubiKey {
                    label: "",
                    serial: 1,
                    slot: 2,
                    password: None,
                    respond: flaky,
                },
            )
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("YUBIKEY_UNSTABLE"));
        assert_eq!(slot_ids(&path).len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn last_slot_cannot_be_removed_and_removal_sticks() {
        let dir = temp_dir();
        let path = dir.join("r.tpvault");
        let a = manager();
        let s = a.create(&path, "R", "pw", None, false).unwrap();
        let only = s.slots[0].id.clone();
        assert_eq!(a.remove_slot(&s.id, &only).unwrap_err().code.as_deref(), Some("VAULT_LAST_SLOT"));
        let respond: &YubiKeyRespond = &soft_yubikey;
        let s2 = a
            .add_slot(
                &s.id,
                NewSlot::YubiKey {
                    label: "",
                    serial: 7,
                    slot: 2,
                    password: None,
                    respond,
                },
            )
            .unwrap();
        let yk = s2.slots[1].id.clone();

        // Device B still has the YubiKey slot in memory; A removes it; B saves later.
        let b = manager();
        b.push_entry(entry_for(&s.id, &path));
        b.unlock(&s.id, Some("pw"), None, None).unwrap();
        a.remove_slot(&s.id, &yk).unwrap();
        b.upsert(&s.id, "snippets", json!({"label":"x","command":"x"})).unwrap();
        assert_eq!(
            slot_ids(&path),
            vec![only.clone()],
            "a removed slot does not come back through a merge"
        );
        b.lock(&s.id, LockReason::Manual);
        assert_eq!(
            b.unlock_with(
                &s.id,
                UnlockMethod::YubiKey {
                    serials: &[7],
                    password: None,
                    respond
                }
            )
            .unwrap_err()
            .code
            .as_deref(),
            Some("VAULT_NO_SLOT")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_slot_additions_are_merged() {
        let dir = temp_dir();
        let path = dir.join("m.tpvault");
        let a = manager();
        let s = a.create(&path, "M", "pw", None, false).unwrap();
        let b = manager();
        b.push_entry(entry_for(&s.id, &path));
        b.unlock(&s.id, Some("pw"), None, None).unwrap();
        let respond: &YubiKeyRespond = &soft_yubikey;
        a.add_slot(
            &s.id,
            NewSlot::YubiKey {
                label: "A",
                serial: 1,
                slot: 2,
                password: None,
                respond,
            },
        )
        .unwrap();
        b.add_slot(
            &s.id,
            NewSlot::YubiKey {
                label: "B",
                serial: 2,
                slot: 2,
                password: None,
                respond,
            },
        )
        .unwrap();
        assert_eq!(slot_ids(&path).len(), 3);
        a.lock(&s.id, LockReason::Manual);
        a.unlock_with(
            &s.id,
            UnlockMethod::YubiKey {
                serials: &[1],
                password: None,
                respond,
            },
        )
        .unwrap();
        a.lock(&s.id, LockReason::Manual);
        a.unlock_with(
            &s.id,
            UnlockMethod::YubiKey {
                serials: &[2],
                password: None,
                respond,
            },
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renew_key_keeps_own_and_certificate_slots() {
        let dir = temp_dir();
        let path = dir.join("n.tpvault");
        let m = manager();
        let s = m.create(&path, "N", "pw", None, false).unwrap();
        m.upsert(&s.id, "hosts", json!({"label":"h","address":"h"})).unwrap();
        let respond: &YubiKeyRespond = &soft_yubikey;
        m.add_slot(
            &s.id,
            NewSlot::YubiKey {
                label: "Y",
                serial: 3,
                slot: 2,
                password: None,
                respond,
            },
        )
        .unwrap();
        m.add_slot(
            &s.id,
            NewSlot::Certificate {
                label: "C",
                cert: cert_params("fp-c"),
                secret: &[1; 32],
                password: None,
            },
        )
        .unwrap();
        m.add_slot(
            &s.id,
            NewSlot::Certificate {
                label: "CP",
                cert: cert_params("fp-cp"),
                secret: &[2; 32],
                password: Some("x"),
            },
        )
        .unwrap();
        let old_kcv = slots::parse(&fs::read(&path).unwrap()).unwrap().0.kcv;
        let old_bytes = fs::read(&path).unwrap();

        let rewrap: &CertRewrap = &|c| {
            assert_eq!(c.fingerprint, "fp-c");
            Ok((
                Zeroizing::new([77u8; 32]),
                CertWrap {
                    alg: "test".into(),
                    data: vec![7],
                },
            ))
        };
        let r = m.renew_key(&s.id, rewrap).unwrap();
        let dropped: Vec<&str> = r.dropped.iter().map(|d| d.label.as_str()).collect();
        assert_eq!(dropped, vec!["Y", "CP"]);
        assert_eq!(r.summary.slots.len(), 2);
        assert_ne!(slots::parse(&fs::read(&path).unwrap()).unwrap().0.kcv, old_kcv);

        m.lock(&s.id, LockReason::Manual);
        m.unlock(&s.id, Some("pw"), None, None).unwrap();
        assert_eq!(m.get_store(&s.id).unwrap().all("hosts").len(), 1);
        m.lock(&s.id, LockReason::Manual);
        let fps = vec!["fp-c".to_string()];
        let unwrap: &CertUnwrap = &|_, w| {
            assert_eq!(w.data, vec![7]);
            Ok(Zeroizing::new([77u8; 32]))
        };
        m.unlock_with(
            &s.id,
            UnlockMethod::Certificate {
                fingerprints: &fps,
                password: None,
                unwrap,
                trust_new: false,
            },
        )
        .unwrap();
        m.lock(&s.id, LockReason::Manual);
        assert_eq!(
            m.unlock_with(
                &s.id,
                UnlockMethod::YubiKey {
                    serials: &[3],
                    password: None,
                    respond
                }
            )
            .unwrap_err()
            .code
            .as_deref(),
            Some("VAULT_NO_SLOT")
        );

        // The old data key (an old copy of the file) does not open the renewed file.
        let old_dek_file = dir.join("old-copy.tpvault");
        fs::write(&old_dek_file, &old_bytes).unwrap();
        let (h, _, _) = slots::parse(&old_bytes).unwrap();
        let slot = h.slots.iter().find(|s| s.kind == SlotKind::Password).unwrap();
        let old_dek = slot
            .unwrap_dek(
                &slot
                    .kek(&Factors {
                        secret: None,
                        password: Some("pw"),
                        keyfile: None,
                    })
                    .unwrap(),
                &h.kcv,
            )
            .unwrap();
        assert!(old_dek.open(&fs::read(&path).unwrap()).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swapped_vault_file_is_refused() {
        let dir = temp_dir();
        let path = dir.join("v.tpvault");
        let m = manager();
        let s = m.create(&path, "Echt", "pw", None, false).unwrap();
        m.lock(&s.id, LockReason::Manual);
        // An attacker with write access replaces the file by another vault with a known password.
        let evil = dir.join("evil.tpvault");
        let m2 = manager();
        m2.create(&evil, "Fake", "pw", None, false).unwrap();
        fs::copy(&evil, &path).unwrap();
        assert_eq!(
            m.unlock(&s.id, Some("pw"), None, None).unwrap_err().code.as_deref(),
            Some("VAULT_REPLACED")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remembered_password_never_migrates_silently() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.tpvault");
        let key = VaultKey::create("pw", None, LOW_KDF).unwrap();
        fs::write(&path, encode(&Payload::empty("vid"), &key).unwrap()).unwrap();
        let m = manager();
        let s = m.add_existing(&path).unwrap();
        m.passwords.set(&account(&s.id), "pw").unwrap();
        m.update_entry(&s.id, |e| e.remember = true).unwrap();
        assert_eq!(
            m.unlock(&s.id, None, None, None).unwrap_err().code.as_deref(),
            Some("VAULT_NEEDS_PASSWORD")
        );
        assert_eq!(slots::file_version(&fs::read(&path).unwrap()).unwrap(), 1, "file untouched");
        m.unlock(&s.id, Some("pw"), None, None).unwrap();
        assert_eq!(slots::file_version(&fs::read(&path).unwrap()).unwrap(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolled_back_file_is_refused_and_healed_while_open() {
        let dir = temp_dir();
        let path = dir.join("rb.tpvault");
        let m = manager();
        let s = m.create(&path, "RB", "pw", None, false).unwrap();
        let respond: &YubiKeyRespond = &soft_yubikey;
        let s2 = m
            .add_slot(
                &s.id,
                NewSlot::YubiKey {
                    label: "weg",
                    serial: 9,
                    slot: 2,
                    password: None,
                    respond,
                },
            )
            .unwrap();
        let with_slot = fs::read(&path).unwrap();
        m.remove_slot(&s.id, &s2.slots[1].id).unwrap();

        // While open: an older copy appears; the newer state is merged back (slot stays removed).
        fs::write(&path, &with_slot).unwrap();
        assert_eq!(m.poll_file(&s.id).unwrap(), PollOutcome::Changed);
        assert_eq!(slot_ids(&path).len(), 1);

        // After renewing, an old copy (old key) is healed while open and refused after a lock.
        m.renew_key(&s.id, &|_| unreachable!()).unwrap();
        fs::write(&path, &with_slot).unwrap();
        assert_eq!(m.poll_file(&s.id).unwrap(), PollOutcome::Changed);
        assert!(m.get_store(&s.id).is_ok());
        m.lock(&s.id, LockReason::Manual);
        fs::write(&path, &with_slot).unwrap();
        assert_eq!(
            m.unlock(&s.id, Some("pw"), None, None).unwrap_err().code.as_deref(),
            Some("VAULT_ROLLBACK")
        );
        assert_eq!(
            m.unlock_with(
                &s.id,
                UnlockMethod::YubiKey {
                    serials: &[9],
                    password: None,
                    respond
                }
            )
            .unwrap_err()
            .code
            .as_deref(),
            Some("VAULT_ROLLBACK")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_certificate_unlock_needs_confirmation() {
        let dir = temp_dir();
        let path = dir.join("tofu.tpvault");
        let a = manager();
        let s = a.create(&path, "Team", "pw", None, false).unwrap();
        a.add_slot(
            &s.id,
            NewSlot::Certificate {
                label: "C",
                cert: cert_params("fp"),
                secret: &[3; 32],
                password: None,
            },
        )
        .unwrap();
        let b = manager();
        b.push_entry(entry_for(&s.id, &path));
        let fps = vec!["fp".to_string()];
        let unwrap: &CertUnwrap = &|_, _| Ok(Zeroizing::new([3u8; 32]));
        let err = b
            .unlock_with(
                &s.id,
                UnlockMethod::Certificate {
                    fingerprints: &fps,
                    password: None,
                    unwrap,
                    trust_new: false,
                },
            )
            .unwrap_err();
        assert_eq!(err.code.as_deref(), Some("VAULT_CONFIRM_NEW"));
        let vault_id = a.registry()[0].vault_id.clone().unwrap();
        assert!(err.message.contains(&short_id(&vault_id)), "message shows the vault code");
        assert!(b.get_store(&s.id).is_err());
        b.unlock_with(
            &s.id,
            UnlockMethod::Certificate {
                fingerprints: &fps,
                password: None,
                unwrap,
                trust_new: true,
            },
        )
        .unwrap();
        b.lock(&s.id, LockReason::Manual);
        // Pinned now: no confirmation needed any more.
        b.unlock_with(
            &s.id,
            UnlockMethod::Certificate {
                fingerprints: &fps,
                password: None,
                unwrap,
                trust_new: false,
            },
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_removals_never_leave_zero_slots() {
        let dir = temp_dir();
        let path = dir.join("z.tpvault");
        let a = manager();
        let s = a.create(&path, "Z", "pw", None, false).unwrap();
        let respond: &YubiKeyRespond = &soft_yubikey;
        let s2 = a
            .add_slot(
                &s.id,
                NewSlot::YubiKey {
                    label: "Y",
                    serial: 4,
                    slot: 2,
                    password: None,
                    respond,
                },
            )
            .unwrap();
        let (pw_slot, yk_slot) = (s2.slots[0].id.clone(), s2.slots[1].id.clone());
        let b = manager();
        b.push_entry(entry_for(&s.id, &path));
        b.unlock(&s.id, Some("pw"), None, None).unwrap();
        // Both devices see two slots; each removes a different one.
        a.remove_slot(&s.id, &yk_slot).unwrap();
        let err = b.remove_slot(&s.id, &pw_slot).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("VAULT_LAST_SLOT"));
        assert_eq!(slot_ids(&path), vec![pw_slot]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_slot_kdf_is_refused_without_running_it() {
        let dir = temp_dir();
        let path = dir.join("dos.tpvault");
        let m = manager();
        let s = m.create(&path, "D", "pw", None, false).unwrap();
        m.lock(&s.id, LockReason::Manual);
        // A share writer raises the Argon2 memory of the slot: parsing rejects it.
        let bytes = fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let tampered = text.replacen("\"m\":8", "\"m\":1048576", 1);
        assert_ne!(text, tampered);
        fs::write(&path, tampered.as_bytes()).unwrap();
        assert_eq!(
            m.unlock(&s.id, Some("pw"), None, None).unwrap_err().code.as_deref(),
            Some("VAULT_CORRUPT")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_never_recreates_a_missing_file() {
        let dir = temp_dir();
        let path = dir.join("gone.tpvault");
        let a = manager();
        let s = a.create(&path, "Gone", "pw", None, false).unwrap();
        fs::remove_file(&path).unwrap();
        let err = a.upsert(&s.id, "hosts", json!({"label":"h","address":"1"})).err().unwrap();
        assert_eq!(err.code.as_deref(), Some("VAULT_FILE_MISSING"));
        assert!(!path.exists(), "file must not be recreated from local state");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_new_never_overwrites() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("taken.tpvault");
        fs::write(&path, b"other device").unwrap();
        let err = write_new(&path, b"new").err().unwrap();
        assert_eq!(err.code.as_deref(), Some("VAULT_FILE_EXISTS"));
        assert_eq!(fs::read(&path).unwrap(), b"other device");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyfile_must_be_a_regular_file() {
        let dir = temp_dir();
        fs::create_dir_all(&dir).unwrap();
        assert!(read_keyfile(&dir).is_err(), "directories are not key files");
        assert!(read_keyfile(&dir.join("missing")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    // -- manager behaviour ---------------------------------------------------

    #[test]
    fn host_remove_cascades_as_tombstones() {
        let dir = temp_dir();
        let m = manager();
        let s = m.create(&dir.join("c.tpvault"), "C", "pw", None, false).unwrap();
        let h = m.upsert(&s.id, "hosts", json!({"label":"h","address":"x"})).unwrap();
        let hid = h["id"].as_str().unwrap().to_string();
        let f = m.upsert(&s.id, "forwards", json!({"hostId": hid, "bindPort": 1})).unwrap();
        let fid = f["id"].as_str().unwrap().to_string();
        m.remove(&s.id, "hosts", &hid).unwrap();
        assert!(m.snapshot(&s.id).unwrap().forwards.is_empty());
        let map = m.open.lock().unwrap();
        let tombs = &map[&s.id].tombstones;
        assert!(tombs.contains_key(&format!("hosts:{hid}")));
        assert!(tombs.contains_key(&format!("forwards:{fid}")));
        drop(map);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn removed_key_clears_reference_and_bumps_host() {
        let dir = temp_dir();
        let m = manager();
        let s = m.create(&dir.join("k.tpvault"), "K", "pw", None, false).unwrap();
        let k = m.upsert(&s.id, "keys", json!({"label":"k","privateKey":"PRIV"})).unwrap();
        let kid = k["id"].as_str().unwrap().to_string();
        let h = m.upsert(&s.id, "hosts", json!({"label":"h","address":"x","keyId": kid})).unwrap();
        let hid = h["id"].as_str().unwrap().to_string();
        let before = m.get_store(&s.id).unwrap().get("hosts", &hid).unwrap()["updatedAt"].clone();
        m.remove(&s.id, "keys", &kid).unwrap();
        let store = m.get_store(&s.id).unwrap();
        let host = store.get("hosts", &hid).unwrap();
        assert!(host["keyId"].is_null());
        assert_ne!(host["updatedAt"], before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_from_local_rewrites_references() {
        let dir = temp_dir();
        let m = manager();
        let s = m.create(&dir.join("cp.tpvault"), "CP", "pw", None, false).unwrap();
        let local = mem_store();
        let key = local.upsert("keys", json!({"label":"k","privateKey":"SECRET-KEY"})).unwrap();
        let kid = key["id"].as_str().unwrap().to_string();
        let snip = local.upsert("snippets", json!({"label":"s","command":"uptime"})).unwrap();
        let sid = snip["id"].as_str().unwrap().to_string();
        let group = local.upsert("groups", json!({"name":"g","startupSnippetId": sid})).unwrap();
        let gid = group["id"].as_str().unwrap().to_string();
        let host = local
            .upsert(
                "hosts",
                json!({"label":"h","address":"a","keyId": kid, "groupId": gid, "startupSnippetId": sid}),
            )
            .unwrap();
        let hid = host["id"].as_str().unwrap().to_string();

        let copy = m.copy_from_local(&s.id, &local, "hosts", &hid).unwrap();
        let new_id = copy["id"].as_str().unwrap().to_string();
        assert_ne!(new_id, hid);
        let store = m.get_store(&s.id).unwrap();
        let new_host = store.get_resolved("hosts", &new_id).unwrap().unwrap();
        let new_key = new_host["keyId"].as_str().unwrap();
        assert_ne!(new_key, kid);
        assert_eq!(store.get_resolved("keys", new_key).unwrap().unwrap()["privateKey"], "SECRET-KEY");
        assert_eq!(new_host["groupId"].as_str().map(|g| g != gid), Some(true));
        let new_snip = new_host["startupSnippetId"].as_str().unwrap();
        assert!(store.get("snippets", new_snip).is_some());
        let new_group = store.get("groups", new_host["groupId"].as_str().unwrap()).unwrap();
        assert_eq!(new_group["startupSnippetId"], new_snip);
        // the local store is untouched
        assert!(local.get("hosts", &hid).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_rejects_unknown_collection() {
        let dir = temp_dir();
        let m = manager();
        let s = m.create(&dir.join("u.tpvault"), "U", "pw", None, false).unwrap();
        assert!(m.copy_from_local(&s.id, &mem_store(), "knownHosts", "x").is_err());
        assert!(m.upsert(&s.id, "history", json!({})).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_all_and_idle_helpers() {
        let dir = temp_dir();
        let m = manager();
        let a = m.create(&dir.join("a.tpvault"), "A", "pw", None, false).unwrap();
        let b = m.create(&dir.join("b.tpvault"), "B", "pw", None, false).unwrap();
        assert!(m.lock_idle(0).is_empty());
        assert!(m.lock_idle(15).is_empty());
        let mut ids: Vec<String> = m.lock_all(LockReason::Quit).into_iter().map(|l| l.id).collect();
        ids.sort();
        let mut expected = vec![a.id.clone(), b.id.clone()];
        expected.sort();
        assert_eq!(ids, expected);
        assert!(m.unlocked_ids().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forget_removes_registry_and_password_but_keeps_file() {
        let dir = temp_dir();
        let path = dir.join("f.tpvault");
        let m = manager();
        let s = m.create(&path, "F", "pw", None, true).unwrap();
        m.forget(&s.id).unwrap();
        assert!(m.list().is_empty());
        assert!(path.exists());
        assert!(m.passwords.get(&account(&s.id)).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_existing_reads_header_only() {
        let dir = temp_dir();
        let path = dir.join("existing.tpvault");
        let m = manager();
        let s = m.create(&path, "Original", "pw", None, false).unwrap();
        m.lock(&s.id, LockReason::Manual);
        let other = manager();
        let added = other.add_existing(&path).unwrap();
        assert!(added.locked);
        assert_eq!(added.name, "existing", "name is the file name until unlock");
        assert!(other.add_existing(&path).unwrap().id != s.id);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manager_is_shareable_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<VaultManager>();
        assert_send_sync::<Arc<Store>>();
    }

    #[test]
    fn locked_vault_store_is_not_available() {
        let m = manager();
        assert_eq!(m.get_store("nope").err().unwrap().code.as_deref(), Some("VAULT_LOCKED"));
    }

    #[test]
    fn rename_persists_in_file() {
        let dir = temp_dir();
        let path = dir.join("n.tpvault");
        let m = manager();
        let s = m.create(&path, "Alt", "pw", None, false).unwrap();
        let renamed = m.rename(&s.id, " Neu ").unwrap();
        assert_eq!(renamed.name, "Neu");
        m.lock(&s.id, LockReason::Manual);
        assert_eq!(m.unlock(&s.id, Some("pw"), None, None).unwrap().name, "Neu");
        let _ = fs::remove_dir_all(&dir);
    }
}
