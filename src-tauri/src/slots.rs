//! Vault file format v2: one random data key (DEK) wrapped in several key slots.
//!
//! ```text
//! "TPVAULT1" | version u16 LE = 2 | header length u32 LE | header JSON | XChaCha20-Poly1305(DEK, payload)
//! ```
//! The payload AEAD uses every byte before it (magic, version, length, header JSON with
//! all slots) as associated data, so nobody without the DEK can add, drop or change a slot.
//! Each slot additionally wraps the DEK with its own key-encryption key (KEK), bound to
//! the slot's metadata as associated data.
//!
//! KEK derivation per slot:
//! - with a password: Argon2id(F || SHA256(password) [|| SHA256(keyfile)], slot salt)
//! - without:          HKDF-SHA256(F, slot salt, "TerminalPlus vault slot v2 <kind>")
//!
//! F is the factor secret: none for a password slot, the 20-byte HMAC-SHA1 response for a
//! YubiKey slot, the 32-byte secret recovered with the private key for a certificate slot.
//! The header also carries a key-check value (KCV) of the DEK: it changes only when the
//! DEK is renewed, so other devices notice a re-key but not a new slot.

use crate::error::{AppError, AppResult};
use crate::store::Store;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload as AeadPayload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"TPVAULT1";
pub const VERSION: u16 = 2;
const PREFIX_LEN: usize = 14;
const MAX_HEADER_BYTES: usize = 1024 * 1024;
const MAX_SLOTS: usize = 256;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 32;
pub const KCV_LEN: usize = 16;
pub const YUBIKEY_CHALLENGE_LEN: usize = 32;
// Slot KDF parameters come from a file anyone with write access can change, and are
// run before anything is authenticated: keep them bounded (256 MiB, 10 passes, 8 lanes).
const MAX_M_COST: u32 = 256 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 8;

fn corrupt(msg: impl Into<String>) -> AppError {
    AppError::with_code(msg, "VAULT_CORRUPT")
}

fn random<const N: usize>() -> [u8; N] {
    use chacha20poly1305::aead::rand_core::RngCore;
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

mod b64 {
    use super::B64;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        B64.decode(s).map_err(serde::de::Error::custom)
    }
}

/// Argon2id cost parameters of a password slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for Kdf {
    fn default() -> Self {
        Self { m: 65536, t: 3, p: 1 }
    }
}

impl Kdf {
    pub fn validate(&self) -> AppResult<()> {
        if (1..=MAX_P_COST).contains(&self.p) && (1..=MAX_T_COST).contains(&self.t) && self.m <= MAX_M_COST && self.m >= 8 * self.p {
            Ok(())
        } else {
            Err(corrupt("KDF-Parameter liegen außerhalb der erlaubten Grenzen"))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SlotKind {
    Password,
    Yubikey,
    Certificate,
}

impl SlotKind {
    fn as_str(self) -> &'static str {
        match self {
            SlotKind::Password => "password",
            SlotKind::Yubikey => "yubikey",
            SlotKind::Certificate => "certificate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YubikeyParams {
    pub serial: u32,
    /// OTP slot of the key (1 or 2).
    pub slot: u8,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertWrap {
    pub alg: String,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertParams {
    pub fingerprint: String,
    pub subject: String,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// Public key (SubjectPublicKeyInfo DER), so the slot can be re-wrapped on a key renewal.
    #[serde(with = "b64")]
    pub spki: Vec<u8>,
    pub wrapped: CertWrap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrap {
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ct: Vec<u8>,
}

/// One key slot. Everything except `wrap` is bound into the wrap's associated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Slot {
    pub id: String,
    pub kind: SlotKind,
    pub label: String,
    pub created_at: String,
    /// The slot also needs its own password.
    pub password: bool,
    /// The password part also needs a key file.
    pub keyfile: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<Kdf>,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yubikey: Option<YubikeyParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertParams>,
    pub wrap: Wrap,
}

/// Fixed-order view of a slot without its wrap: the wrap's associated data.
#[derive(Serialize)]
struct SlotAad<'a> {
    domain: &'static str,
    kcv: &'a str,
    id: &'a str,
    kind: SlotKind,
    label: &'a str,
    created_at: &'a str,
    password: bool,
    keyfile: bool,
    kdf: &'a Option<Kdf>,
    salt: &'a [u8],
    yubikey: &'a Option<YubikeyParams>,
    certificate: &'a Option<CertParams>,
}

impl Slot {
    fn aad(&self, kcv: &str) -> Vec<u8> {
        serde_json::to_vec(&SlotAad {
            domain: "tpvault-slot-v2",
            kcv,
            id: &self.id,
            kind: self.kind,
            label: &self.label,
            created_at: &self.created_at,
            password: self.password,
            keyfile: self.keyfile,
            kdf: &self.kdf,
            salt: &self.salt,
            yubikey: &self.yubikey,
            certificate: &self.certificate,
        })
        .unwrap_or_default()
    }

    fn validate(&self) -> AppResult<()> {
        let ok_kind = match self.kind {
            SlotKind::Password => self.password && self.yubikey.is_none() && self.certificate.is_none(),
            SlotKind::Yubikey => {
                self.yubikey
                    .as_ref()
                    .is_some_and(|y| (y.slot == 1 || y.slot == 2) && y.challenge.len() == YUBIKEY_CHALLENGE_LEN)
                    && self.certificate.is_none()
            }
            SlotKind::Certificate => self.certificate.is_some() && self.yubikey.is_none(),
        };
        let ok_kdf = match (self.password, &self.kdf) {
            (true, Some(k)) => k.validate().is_ok(),
            (false, None) => !self.keyfile,
            _ => false,
        };
        if ok_kind && ok_kdf && self.salt.len() == SALT_LEN && self.wrap.nonce.len() == NONCE_LEN && !self.id.is_empty() {
            Ok(())
        } else {
            Err(corrupt("Ungültiger Schlüssel-Slot in der Vault-Datei"))
        }
    }

    /// Public, non-secret description for the UI.
    pub fn info(&self) -> SlotInfo {
        SlotInfo {
            id: self.id.clone(),
            kind: self.kind,
            label: self.label.clone(),
            created_at: self.created_at.clone(),
            password: self.password,
            keyfile: self.keyfile,
            serial: self.yubikey.as_ref().map(|y| y.serial),
            yubikey_slot: self.yubikey.as_ref().map(|y| y.slot),
            fingerprint: self.certificate.as_ref().map(|c| c.fingerprint.clone()),
            subject: self.certificate.as_ref().map(|c| c.subject.clone()),
            algorithm: self.certificate.as_ref().map(|c| c.algorithm.clone()),
            not_after: self.certificate.as_ref().and_then(|c| c.not_after.clone()),
        }
    }
}

/// Slot description sent to the UI (readable without unlocking).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotInfo {
    pub id: String,
    pub kind: SlotKind,
    pub label: String,
    pub created_at: String,
    pub password: bool,
    pub keyfile: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yubikey_slot: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// Plain header of a v2 file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderV2 {
    /// Key-check value of the DEK (hex).
    pub kcv: String,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    pub slots: Vec<Slot>,
    /// Removed slot ids with removal time, so a merge does not bring them back.
    #[serde(default)]
    pub removed_slots: BTreeMap<String, String>,
    /// Grows with every slot removal and key renewal. Devices remember the highest value
    /// they saw and refuse an older file (rollback to a copy with a removed slot or an
    /// old data key). Authenticated as part of the payload's associated data.
    #[serde(default)]
    pub epoch: u64,
}

impl HeaderV2 {
    pub fn validate(&self) -> AppResult<()> {
        if self.nonce.len() != NONCE_LEN || self.kcv.len() != KCV_LEN * 2 || self.slots.len() > MAX_SLOTS {
            return Err(corrupt("Vault-Kopf ist ungültig"));
        }
        let mut ids = std::collections::HashSet::new();
        for s in &self.slots {
            s.validate()?;
            if !ids.insert(s.id.as_str()) {
                return Err(corrupt("Doppelter Schlüssel-Slot in der Vault-Datei"));
            }
        }
        Ok(())
    }

    pub fn slot(&self, id: &str) -> Option<&Slot> {
        self.slots.iter().find(|s| s.id == id)
    }
}

/// Returns the format version of a vault file (1 or 2), checking the magic.
pub fn file_version(bytes: &[u8]) -> AppResult<u16> {
    if bytes.len() < 10 || bytes[..8] != MAGIC[..] {
        return Err(corrupt("Datei ist keine gültige Vault-Datei"));
    }
    Ok(u16::from_le_bytes([bytes[8], bytes[9]]))
}

/// Parses a v2 file into (header, header bytes = payload AAD, ciphertext).
pub fn parse(bytes: &[u8]) -> AppResult<(HeaderV2, &[u8], &[u8])> {
    if file_version(bytes)? != VERSION {
        return Err(corrupt("Unbekannte Vault-Version"));
    }
    if bytes.len() < PREFIX_LEN {
        return Err(corrupt("Datei ist keine gültige Vault-Datei (zu kurz)"));
    }
    let len = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    if len > MAX_HEADER_BYTES || bytes.len() < PREFIX_LEN + len {
        return Err(corrupt("Vault-Kopf ist ungültig"));
    }
    let header: HeaderV2 =
        serde_json::from_slice(&bytes[PREFIX_LEN..PREFIX_LEN + len]).map_err(|_| corrupt("Vault-Kopf ist beschädigt"))?;
    header.validate()?;
    Ok((header, &bytes[..PREFIX_LEN + len], &bytes[PREFIX_LEN + len..]))
}

/// The data key of an unlocked vault.
pub struct Dek {
    key: Zeroizing<[u8; 32]>,
}

impl Dek {
    pub fn random() -> Self {
        Self {
            key: Zeroizing::new(random::<32>()),
        }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(bytes),
        }
    }

    /// A second handle on the same key (for work outside a lock).
    pub fn clone_key(&self) -> Self {
        Self { key: self.key.clone() }
    }

    pub fn kcv(&self) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key[..]).expect("HMAC accepts any key length");
        mac.update(b"TerminalPlus vault key check v2");
        hex(&mac.finalize().into_bytes()[..KCV_LEN])
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        let raw: &[u8; 32] = &self.key;
        XChaCha20Poly1305::new(raw.into())
    }

    /// Encrypts `plain` with this DEK. `header.nonce` is replaced by a fresh one.
    pub fn seal(&self, header: &mut HeaderV2, plain: &[u8]) -> AppResult<Vec<u8>> {
        header.kcv = self.kcv();
        header.nonce = random::<NONCE_LEN>().to_vec();
        header.validate()?;
        if header.slots.is_empty() {
            return Err(AppError::with_code(
                "Der Vault hätte danach keinen Zugang mehr. Änderung nicht gespeichert",
                "VAULT_LAST_SLOT",
            ));
        }
        let json = serde_json::to_vec(header)?;
        if json.len() > MAX_HEADER_BYTES {
            return Err(AppError::new("Zu viele Schlüssel-Slots"));
        }
        let mut out = Vec::with_capacity(PREFIX_LEN + json.len() + plain.len() + 16);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
        let ct = self
            .cipher()
            .encrypt(XNonce::from_slice(&header.nonce), AeadPayload { msg: plain, aad: &out })
            .map_err(|_| AppError::new("Verschlüsselung fehlgeschlagen"))?;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a v2 file. `None` if the tag does not verify (wrong key or tampering).
    pub fn open(&self, bytes: &[u8]) -> AppResult<Option<(HeaderV2, Zeroizing<Vec<u8>>)>> {
        let (header, aad, ct) = parse(bytes)?;
        if header.kcv != self.kcv() {
            return Ok(None);
        }
        Ok(self
            .cipher()
            .decrypt(XNonce::from_slice(&header.nonce), AeadPayload { msg: ct, aad })
            .ok()
            .map(|plain| (header, Zeroizing::new(plain))))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Key-encryption key of one slot (zeroized on drop).
#[derive(Clone)]
pub struct Kek(Zeroizing<[u8; 32]>);

/// Secret inputs for a slot.
pub struct Factors<'a> {
    /// YubiKey response or certificate secret.
    pub secret: Option<&'a [u8]>,
    pub password: Option<&'a str>,
    pub keyfile: Option<&'a [u8]>,
}

fn derive_kek(slot_kind: SlotKind, password: bool, keyfile: bool, kdf: Option<Kdf>, salt: &[u8], f: &Factors) -> AppResult<Kek> {
    let mut material = Zeroizing::new(Vec::new());
    if let Some(secret) = f.secret {
        material.extend_from_slice(secret);
    }
    if password {
        let pw = f
            .password
            .ok_or_else(|| AppError::with_code("Passwort eingeben", "VAULT_NEEDS_PASSWORD"))?;
        material.extend_from_slice(&sha256(pw.as_bytes()));
        if keyfile {
            let kf = f
                .keyfile
                .ok_or_else(|| AppError::with_code("Dieser Zugang benötigt eine Schlüsseldatei", "VAULT_NEEDS_KEYFILE"))?;
            material.extend_from_slice(&sha256(kf));
        }
        let kdf = kdf.ok_or_else(|| corrupt("KDF-Parameter fehlen"))?;
        kdf.validate()?;
        let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|_| corrupt("KDF-Parameter ungültig"))?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(&material, salt, &mut out[..])
            .map_err(|_| corrupt("Schlüsselableitung fehlgeschlagen"))?;
        Ok(Kek(out))
    } else {
        if material.is_empty() {
            return Err(corrupt("Schlüssel-Slot ohne Faktor"));
        }
        let mut info = b"TerminalPlus vault slot v2 ".to_vec();
        info.extend_from_slice(slot_kind.as_str().as_bytes());
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(salt), &material)
            .expand(&info, &mut out[..])
            .map_err(|_| corrupt("Schlüsselableitung fehlgeschlagen"))?;
        Ok(Kek(out))
    }
}

impl Slot {
    /// Derives this slot's KEK from the given factors.
    pub fn kek(&self, f: &Factors) -> AppResult<Kek> {
        derive_kek(self.kind, self.password, self.keyfile, self.kdf, &self.salt, f)
    }

    /// Unwraps the DEK. `None` if the KEK does not fit (wrong factors).
    pub fn unwrap_dek(&self, kek: &Kek, kcv: &str) -> Option<Dek> {
        let raw: &[u8; 32] = &kek.0;
        let plain = XChaCha20Poly1305::new(raw.into())
            .decrypt(
                XNonce::from_slice(&self.wrap.nonce),
                AeadPayload {
                    msg: &self.wrap.ct,
                    aad: &self.aad(kcv),
                },
            )
            .ok()?;
        let plain = Zeroizing::new(plain);
        let bytes: [u8; 32] = plain.as_slice().try_into().ok()?;
        let dek = Dek::from_bytes(bytes);
        (dek.kcv() == kcv).then_some(dek)
    }

    /// (Re-)wraps `dek` into this slot with `kek`.
    pub fn wrap_dek(&mut self, kek: &Kek, dek: &Dek) -> AppResult<()> {
        let kcv = dek.kcv();
        let nonce = random::<NONCE_LEN>();
        let raw: &[u8; 32] = &kek.0;
        let ct = XChaCha20Poly1305::new(raw.into())
            .encrypt(
                XNonce::from_slice(&nonce),
                AeadPayload {
                    msg: &dek.key[..],
                    aad: &self.aad(&kcv),
                },
            )
            .map_err(|_| AppError::new("Verschlüsselung fehlgeschlagen"))?;
        self.wrap = Wrap { nonce: nonce.to_vec(), ct };
        Ok(())
    }
}

/// Everything needed to create a slot (secrets are passed separately to `new_slot`).
pub struct SlotSpec {
    pub kind: SlotKind,
    pub label: String,
    pub password: bool,
    pub keyfile: bool,
    pub kdf: Kdf,
    pub yubikey: Option<YubikeyParams>,
    pub certificate: Option<CertParams>,
}

/// Creates a slot holding `dek`. Returns the slot and its KEK (kept for key renewal).
pub fn new_slot(spec: SlotSpec, dek: &Dek, f: &Factors) -> AppResult<(Slot, Kek)> {
    let mut slot = Slot {
        id: crate::store::new_id(),
        kind: spec.kind,
        label: spec.label.trim().to_string(),
        created_at: Store::now_iso(),
        password: spec.password,
        keyfile: spec.password && spec.keyfile,
        kdf: spec.password.then_some(spec.kdf),
        salt: random::<SALT_LEN>().to_vec(),
        yubikey: spec.yubikey,
        certificate: spec.certificate,
        wrap: Wrap {
            nonce: vec![0; NONCE_LEN],
            ct: Vec::new(),
        },
    };
    slot.validate()?;
    let kek = slot.kek(f)?;
    slot.wrap_dek(&kek, dek)?;
    Ok((slot, kek))
}

/// A new random YubiKey challenge for a slot.
pub fn new_yubikey_challenge() -> Vec<u8> {
    random::<YUBIKEY_CHALLENGE_LEN>().to_vec()
}

/// Merges two slot tables of the same DEK: union by id, minus removed ids (from either side).
pub fn merge_slots(local: &HeaderV2, disk: &HeaderV2) -> (Vec<Slot>, BTreeMap<String, String>) {
    let mut removed = disk.removed_slots.clone();
    for (id, at) in &local.removed_slots {
        let keep = removed.get(id).is_none_or(|d| d < at);
        if keep {
            removed.insert(id.clone(), at.clone());
        }
    }
    let mut slots: Vec<Slot> = Vec::new();
    for s in disk.slots.iter().chain(local.slots.iter()) {
        if removed.contains_key(&s.id) || slots.iter().any(|x| x.id == s.id) {
            continue;
        }
        slots.push(s.clone());
    }
    (slots, removed)
}

/// Deterministic DEK for migrating a v1 vault: two devices migrating the same file at the
/// same time end up with the same DEK, so neither locks the other out.
pub fn migration_dek(v1_key: &[u8; 32], v1_salt: &[u8]) -> Dek {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(Some(v1_salt), v1_key)
        .expand(b"TerminalPlus vault v1 to v2 migration", &mut out)
        .expect("32 bytes is a valid HKDF output length");
    Dek::from_bytes(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> Kdf {
        Kdf { m: 64, t: 1, p: 1 }
    }

    fn pw_slot(dek: &Dek, pw: &str) -> Slot {
        new_slot(
            SlotSpec {
                kind: SlotKind::Password,
                label: "Passwort".into(),
                password: true,
                keyfile: false,
                kdf: fast(),
                yubikey: None,
                certificate: None,
            },
            dek,
            &Factors {
                secret: None,
                password: Some(pw),
                keyfile: None,
            },
        )
        .unwrap()
        .0
    }

    fn yk_slot(dek: &Dek, response: &[u8], password: Option<&str>) -> Slot {
        new_slot(
            SlotSpec {
                kind: SlotKind::Yubikey,
                label: "YubiKey".into(),
                password: password.is_some(),
                keyfile: false,
                kdf: fast(),
                yubikey: Some(YubikeyParams {
                    serial: 123,
                    slot: 2,
                    challenge: new_yubikey_challenge(),
                }),
                certificate: None,
            },
            dek,
            &Factors {
                secret: Some(response),
                password,
                keyfile: None,
            },
        )
        .unwrap()
        .0
    }

    fn header(slots: Vec<Slot>) -> HeaderV2 {
        HeaderV2 {
            kcv: String::new(),
            nonce: vec![0; NONCE_LEN],
            slots,
            removed_slots: BTreeMap::new(),
            epoch: 0,
        }
    }

    #[test]
    fn seal_open_and_unwrap_each_slot() {
        let dek = Dek::random();
        let a = pw_slot(&dek, "geheim-a");
        let y = yk_slot(&dek, &[7u8; 20], None);
        let yp = yk_slot(&dek, &[9u8; 20], Some("pin"));
        let mut h = header(vec![a, y, yp]);
        let bytes = dek.seal(&mut h, b"{\"x\":1}").unwrap();
        assert_eq!(file_version(&bytes).unwrap(), 2);
        let (parsed, _, _) = parse(&bytes).unwrap();
        let kcv = parsed.kcv.clone();

        let f = |secret: Option<&'static [u8]>, pw: Option<&'static str>| Factors {
            secret,
            password: pw,
            keyfile: None,
        };
        let s0 = &parsed.slots[0];
        assert!(s0.unwrap_dek(&s0.kek(&f(None, Some("geheim-a"))).unwrap(), &kcv).is_some());
        assert!(s0.unwrap_dek(&s0.kek(&f(None, Some("falsch"))).unwrap(), &kcv).is_none());
        let s1 = &parsed.slots[1];
        assert!(s1.unwrap_dek(&s1.kek(&f(Some(&[7u8; 20]), None)).unwrap(), &kcv).is_some());
        assert!(s1.unwrap_dek(&s1.kek(&f(Some(&[8u8; 20]), None)).unwrap(), &kcv).is_none());
        let s2 = &parsed.slots[2];
        assert!(s2.kek(&f(Some(&[9u8; 20]), None)).is_err(), "password required");
        assert!(s2.unwrap_dek(&s2.kek(&f(Some(&[9u8; 20]), Some("pin"))).unwrap(), &kcv).is_some());
        assert!(s2.unwrap_dek(&s2.kek(&f(Some(&[9u8; 20]), Some("nein"))).unwrap(), &kcv).is_none());

        let (h2, plain) = dek.open(&bytes).unwrap().unwrap();
        assert_eq!(&plain[..], b"{\"x\":1}");
        assert_eq!(h2.slots.len(), 3);
        assert!(Dek::random().open(&bytes).unwrap().is_none());
    }

    #[test]
    fn slot_table_is_authenticated() {
        let dek = Dek::random();
        let mut h = header(vec![pw_slot(&dek, "a"), yk_slot(&dek, &[1; 20], None)]);
        let bytes = dek.seal(&mut h, b"{}").unwrap();
        let (mut parsed, _, ct) = parse(&bytes).unwrap();
        // Drop a slot and re-assemble with the original ciphertext: the payload must not open.
        parsed.slots.pop();
        let json = serde_json::to_vec(&parsed).unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(MAGIC);
        forged.extend_from_slice(&VERSION.to_le_bytes());
        forged.extend_from_slice(&(json.len() as u32).to_le_bytes());
        forged.extend_from_slice(&json);
        forged.extend_from_slice(ct);
        assert!(dek.open(&forged).unwrap().is_none());

        // Flipping a slot's "password" flag breaks its wrap.
        let (parsed, _, _) = parse(&bytes).unwrap();
        let mut s = parsed.slots[1].clone();
        s.label = "anders".into();
        let kek = s
            .kek(&Factors {
                secret: Some(&[1; 20]),
                password: None,
                keyfile: None,
            })
            .unwrap();
        assert!(s.unwrap_dek(&kek, &parsed.kcv).is_none());
    }

    #[test]
    fn hostile_headers_are_rejected() {
        assert!(parse(b"TPVAULT1\x02\x00\xff\xff\xff\xff{}").is_err());
        assert!(parse(b"TPVAULT1\x02\x00\x02\x00\x00\x00{}").is_err());
        assert!(parse(b"NOTVAULT\x02\x00\x02\x00\x00\x00{}").is_err());
        assert!(parse(b"TPVAULT1\x02\x00").is_err());
        let dek = Dek::random();
        let mut slot = pw_slot(&dek, "a");
        slot.kdf = Some(Kdf { m: u32::MAX, t: 1, p: 1 });
        let mut h = header(vec![slot]);
        assert!(dek.seal(&mut h, b"{}").is_err());
        let mut empty = header(Vec::new());
        assert_eq!(dek.seal(&mut empty, b"{}").unwrap_err().code.as_deref(), Some("VAULT_LAST_SLOT"));
    }

    #[test]
    fn merge_keeps_both_additions_and_honours_removals() {
        let dek = Dek::random();
        let base = pw_slot(&dek, "a");
        let mine = yk_slot(&dek, &[1; 20], None);
        let theirs = yk_slot(&dek, &[2; 20], None);
        let local = header(vec![base.clone(), mine.clone()]);
        let disk = header(vec![base.clone(), theirs.clone()]);
        let (slots, _) = merge_slots(&local, &disk);
        let ids: Vec<_> = slots.iter().map(|s| s.id.clone()).collect();
        assert_eq!(ids.len(), 3);
        assert!(ids.contains(&mine.id) && ids.contains(&theirs.id));

        let mut local = header(vec![base.clone()]);
        local.removed_slots.insert(theirs.id.clone(), "2026-01-01T00:00:00.000Z".into());
        let disk = header(vec![base.clone(), theirs.clone()]);
        let (slots, removed) = merge_slots(&local, &disk);
        assert_eq!(slots.len(), 1);
        assert!(removed.contains_key(&theirs.id));
    }

    #[test]
    fn migration_dek_is_deterministic() {
        let a = migration_dek(&[5; 32], &[6; 32]);
        let b = migration_dek(&[5; 32], &[6; 32]);
        assert_eq!(a.kcv(), b.kcv());
        assert_ne!(a.kcv(), migration_dek(&[5; 32], &[7; 32]).kcv());
    }
}
