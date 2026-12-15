//! Zertifikats- und Schlüsselunterstützung für Vault-Slots vom Typ "Zertifikat".
//!
//! Ein Empfängerschlüssel (X.509-Zertifikat oder SubjectPublicKeyInfo) wickelt einen
//! zufälligen 32-Byte-Faktor F ein. RSA: RSA-OAEP(SHA-256). EC: ephemere ECDH plus HKDF.
//! Der Fingerabdruck ist der SHA-256 über den kanonisch neu kodierten SPKI-DER.

use std::fmt;

use base64::Engine;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::OsRng;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use pkcs8::der::asn1::{Ia5StringRef, PrintableStringRef, Utf8StringRef};
use pkcs8::der::{Decode, Encode};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey, EncryptedPrivateKeyInfo, ObjectIdentifier, PrivateKeyInfo};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

const INFO_PREFIX: &[u8] = b"TerminalPlus vault slot v2";
const ALG_RSA: &str = "rsa-oaep-sha256";
const ALG_P256: &str = "ecdh-p256-hkdf-sha256";
const ALG_P384: &str = "ecdh-p384-hkdf-sha256";

const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

#[derive(Clone, Debug)]
pub enum RecipientKey {
    Rsa(rsa::RsaPublicKey),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertSummary {
    /// Lowercase hex SHA-256 of the canonical SubjectPublicKeyInfo DER (also used to match keys).
    pub fingerprint: String,
    /// CN, or the full subject DN if no CN is present; "" for a bare public key.
    pub subject: String,
    /// RFC 3339 if a certificate.
    pub not_after: Option<String>,
    /// "RSA-2048", "RSA-3072", "RSA-4096", "EC P-256", "EC P-384".
    pub algorithm: String,
}

#[derive(Clone, Debug)]
pub struct RecipientCert {
    pub summary: CertSummary,
    pub spki_der: Vec<u8>,
    pub key: RecipientKey,
}

/// Private key; the secret material is zeroized when dropped by the inner key types.
pub struct PrivateKey {
    inner: PrivateKeyInner,
}

enum PrivateKeyInner {
    Rsa(Box<rsa::RsaPrivateKey>),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<geheim>)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Wrapped {
    pub alg: String,
    pub data: Vec<u8>,
}

fn unsupported(msg: &str) -> AppError {
    AppError::with_code(msg, "CERT_UNSUPPORTED")
}

fn unwrap_failed() -> AppError {
    AppError::with_code("Schlüsselumschlag konnte nicht entschlüsselt werden.", "CERT_UNWRAP_FAILED")
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint_of(spki_der: &[u8]) -> String {
    hex_lower(&Sha256::digest(spki_der))
}

fn rsa_bits(key: &rsa::RsaPublicKey) -> usize {
    key.n().bits()
}

fn algorithm_name(key: &RecipientKey) -> String {
    match key {
        RecipientKey::Rsa(k) => format!("RSA-{}", rsa_bits(k)),
        RecipientKey::P256(_) => "EC P-256".to_string(),
        RecipientKey::P384(_) => "EC P-384".to_string(),
    }
}

/// Canonical SPKI DER of a recipient key (re-encoded, so every source gives the same bytes).
fn canonical_spki(key: &RecipientKey) -> AppResult<Vec<u8>> {
    let doc = match key {
        RecipientKey::Rsa(k) => k.to_public_key_der(),
        RecipientKey::P256(k) => k.to_public_key_der(),
        RecipientKey::P384(k) => k.to_public_key_der(),
    }
    .map_err(|_| unsupported("Öffentlicher Schlüssel konnte nicht kodiert werden."))?;
    Ok(doc.as_bytes().to_vec())
}

fn recipient_from_key(key: RecipientKey, subject: String, not_after: Option<String>) -> AppResult<RecipientCert> {
    let spki_der = canonical_spki(&key)?;
    let summary = CertSummary {
        fingerprint: fingerprint_of(&spki_der),
        subject,
        not_after,
        algorithm: algorithm_name(&key),
    };
    Ok(RecipientCert { summary, spki_der, key })
}

/// Parses a SubjectPublicKeyInfo DER (RSA >= 2048, P-256, P-384).
pub fn recipient_from_spki(spki_der: &[u8]) -> AppResult<RecipientCert> {
    let key = if let Ok(k) = rsa::RsaPublicKey::from_public_key_der(spki_der) {
        if rsa_bits(&k) < 2048 {
            return Err(unsupported("RSA-Schlüssel mit weniger als 2048 Bit werden nicht unterstützt."));
        }
        RecipientKey::Rsa(k)
    } else if let Ok(k) = p256::PublicKey::from_public_key_der(spki_der) {
        RecipientKey::P256(k)
    } else if let Ok(k) = p384::PublicKey::from_public_key_der(spki_der) {
        RecipientKey::P384(k)
    } else {
        return Err(unsupported(
            "Dieser Schlüsseltyp wird nicht unterstützt (erlaubt: RSA ab 2048 Bit, ECC P-256, P-384).",
        ));
    };
    recipient_from_key(key, String::new(), None)
}

fn subject_string(name: &x509_cert::name::Name) -> String {
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid != OID_CN {
                continue;
            }
            if let Ok(s) = atv.value.decode_as::<Utf8StringRef>() {
                return s.as_str().to_string();
            }
            if let Ok(s) = atv.value.decode_as::<PrintableStringRef>() {
                return s.as_str().to_string();
            }
            if let Ok(s) = atv.value.decode_as::<Ia5StringRef>() {
                return s.as_str().to_string();
            }
        }
    }
    name.to_string()
}

fn recipient_from_cert_der(der: &[u8]) -> AppResult<RecipientCert> {
    let cert = x509_cert::Certificate::from_der(der).map_err(|_| unsupported("Kein gültiges X.509-Zertifikat."))?;
    let tbs = &cert.tbs_certificate;
    let spki_der = tbs
        .subject_public_key_info
        .to_der()
        .map_err(|_| unsupported("Zertifikat enthält keinen lesbaren öffentlichen Schlüssel."))?;
    let base = recipient_from_spki(&spki_der)?;
    let subject = subject_string(&tbs.subject);
    let not_after = Some(tbs.validity.not_after.to_date_time().to_string());
    Ok(RecipientCert {
        summary: CertSummary {
            subject,
            not_after,
            ..base.summary
        },
        ..base
    })
}

/// One PEM block: label, decoded DER, and whether it carried a legacy `Proc-Type: ...ENCRYPTED` header.
struct PemBlock {
    label: String,
    der: Zeroizing<Vec<u8>>,
    legacy_encrypted: bool,
}

fn pem_blocks(text: &str) -> AppResult<Vec<PemBlock>> {
    let bad = || unsupported("Ungültige PEM-Datei.");
    let mut blocks = Vec::new();
    let mut current: Option<(String, Zeroizing<String>, bool)> = None; // (label, base64 body, legacy)
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let label = rest.strip_suffix("-----").ok_or_else(bad)?;
            current = Some((label.to_string(), Zeroizing::new(String::new()), false));
        } else if let Some(rest) = line.strip_prefix("-----END ") {
            let label = rest.strip_suffix("-----").ok_or_else(bad)?;
            let (cur_label, body, legacy) = current.take().ok_or_else(bad)?;
            if cur_label != label {
                return Err(bad());
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(body.as_bytes())
                .map_err(|_| bad())?;
            blocks.push(PemBlock {
                label: cur_label,
                der: Zeroizing::new(decoded),
                legacy_encrypted: legacy,
            });
        } else if let Some((_, body, legacy)) = current.as_mut() {
            if line.is_empty() {
                continue;
            }
            if line.contains(':') {
                // PEM header lines such as "Proc-Type: 4,ENCRYPTED" or "DEK-Info: ...".
                if line.starts_with("Proc-Type") && line.contains("ENCRYPTED") {
                    *legacy = true;
                }
                continue;
            }
            body.push_str(line);
        }
    }
    Ok(blocks)
}

fn is_pem(bytes: &[u8]) -> bool {
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(0);
    bytes[start..].starts_with(b"-----BEGIN ")
}

/// Loads a recipient from a PEM or DER X.509 certificate or SubjectPublicKeyInfo.
pub fn load_recipient(bytes: &[u8]) -> AppResult<RecipientCert> {
    if is_pem(bytes) {
        let text = std::str::from_utf8(bytes).map_err(|_| unsupported("Ungültige PEM-Datei."))?;
        for block in pem_blocks(text)? {
            match block.label.as_str() {
                "CERTIFICATE" => return recipient_from_cert_der(&block.der),
                "PUBLIC KEY" => return recipient_from_spki(&block.der),
                _ => {}
            }
        }
        return Err(unsupported("Kein Zertifikat oder öffentlicher Schlüssel in der Datei gefunden."));
    }
    recipient_from_cert_der(bytes).or_else(|_| recipient_from_spki(bytes))
}

impl PrivateKey {
    fn public_spki(&self) -> AppResult<Vec<u8>> {
        match &self.inner {
            PrivateKeyInner::Rsa(k) => canonical_spki(&RecipientKey::Rsa(rsa::RsaPublicKey::from(&**k))),
            PrivateKeyInner::P256(k) => canonical_spki(&RecipientKey::P256(k.public_key())),
            PrivateKeyInner::P384(k) => canonical_spki(&RecipientKey::P384(k.public_key())),
        }
    }

    /// SHA-256 of the public SPKI DER, same as `CertSummary::fingerprint`.
    pub fn fingerprint(&self) -> String {
        match self.public_spki() {
            Ok(spki) => fingerprint_of(&spki),
            Err(_) => String::new(),
        }
    }
}

fn pkcs8_to_private(der: &[u8]) -> AppResult<PrivateKey> {
    let info = PrivateKeyInfo::try_from(der).map_err(|_| unsupported("Schlüssel konnte nicht gelesen werden."))?;
    let oid = info.algorithm.oid;
    let inner = if oid == OID_RSA {
        PrivateKeyInner::Rsa(Box::new(
            rsa::RsaPrivateKey::from_pkcs8_der(der).map_err(|_| unsupported("RSA-Schlüssel ungültig."))?,
        ))
    } else if oid == OID_EC {
        let curve = info
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
        match curve {
            Some(c) if c == OID_P256 => {
                PrivateKeyInner::P256(p256::SecretKey::from_pkcs8_der(der).map_err(|_| unsupported("EC-Schlüssel ungültig."))?)
            }
            Some(c) if c == OID_P384 => {
                PrivateKeyInner::P384(p384::SecretKey::from_pkcs8_der(der).map_err(|_| unsupported("EC-Schlüssel ungültig."))?)
            }
            _ => return Err(unsupported("Diese EC-Kurve wird nicht unterstützt (erlaubt: P-256, P-384).")),
        }
    } else {
        return Err(unsupported(
            "Dieser Schlüsseltyp wird nicht unterstützt (erlaubt: RSA, ECC P-256, P-384).",
        ));
    };
    Ok(PrivateKey { inner })
}

fn encrypted_pkcs8_to_private(der: &[u8], password: Option<&str>) -> AppResult<PrivateKey> {
    let pw = password.ok_or_else(|| {
        AppError::with_code(
            "Der Schlüssel ist passwortgeschützt. Bitte Passwort eingeben.",
            "CERT_PASSWORD_REQUIRED",
        )
    })?;
    let epki = EncryptedPrivateKeyInfo::from_der(der).map_err(|_| unsupported("Verschlüsselter Schlüssel ungültig."))?;
    let bad = || AppError::with_code("Das Passwort für den Schlüssel ist falsch.", "CERT_BAD_PASSWORD");
    let doc = epki.decrypt(pw.as_bytes()).map_err(|_| bad())?;
    let plain = Zeroizing::new(doc.as_bytes().to_vec());
    // A wrong password can still pass the padding check: a broken structure after decryption is a bad password.
    PrivateKeyInfo::try_from(plain.as_slice()).map_err(|_| bad())?;
    pkcs8_to_private(&plain)
}

fn pkcs1_to_private(der: &[u8]) -> AppResult<PrivateKey> {
    let key = rsa::RsaPrivateKey::from_pkcs1_der(der).map_err(|_| unsupported("RSA-Schlüssel ungültig."))?;
    Ok(PrivateKey {
        inner: PrivateKeyInner::Rsa(Box::new(key)),
    })
}

fn sec1_to_private(der: &[u8]) -> AppResult<PrivateKey> {
    let ec = sec1::EcPrivateKey::try_from(der).map_err(|_| unsupported("EC-Schlüssel ungültig."))?;
    let curve = ec.parameters.map(|sec1::EcParameters::NamedCurve(oid)| oid);
    let scalar = ec.private_key;
    let inner = match (curve, scalar.len()) {
        (Some(c), _) if c == OID_P256 => {
            PrivateKeyInner::P256(p256::SecretKey::from_slice(scalar).map_err(|_| unsupported("EC-Schlüssel ungültig."))?)
        }
        (Some(c), _) if c == OID_P384 => {
            PrivateKeyInner::P384(p384::SecretKey::from_slice(scalar).map_err(|_| unsupported("EC-Schlüssel ungültig."))?)
        }
        (Some(_), _) => return Err(unsupported("Diese EC-Kurve wird nicht unterstützt (erlaubt: P-256, P-384).")),
        (None, 32) => PrivateKeyInner::P256(p256::SecretKey::from_slice(scalar).map_err(|_| unsupported("EC-Schlüssel ungültig."))?),
        (None, 48) => PrivateKeyInner::P384(p384::SecretKey::from_slice(scalar).map_err(|_| unsupported("EC-Schlüssel ungültig."))?),
        _ => return Err(unsupported("EC-Kurve nicht erkennbar.")),
    };
    Ok(PrivateKey { inner })
}

/// Tries PKCS#12. `Ok(None)` means the data is not a PKCS#12 archive at all.
fn pkcs12_to_private(der: &[u8], password: Option<&str>) -> AppResult<Option<PrivateKey>> {
    let pw_for_try = password.unwrap_or("");
    let archive = match p12_keystore::Pkcs12Archive::from_pkcs12(der, pw_for_try) {
        Ok(a) => a,
        Err(e) => {
            let wrong_password = matches!(
                e,
                p12_keystore::error::Error::MacError(_) | p12_keystore::error::Error::Pkcs5Error(_)
            );
            if !wrong_password {
                return Ok(None);
            }
            return Err(match password {
                None => AppError::with_code(
                    "Die PKCS#12-Datei ist passwortgeschützt. Bitte Passwort eingeben.",
                    "CERT_PASSWORD_REQUIRED",
                ),
                Some(_) => AppError::with_code("Das Passwort für die PKCS#12-Datei ist falsch.", "CERT_BAD_PASSWORD"),
            });
        }
    };
    let key_bag = archive
        .keys
        .into_iter()
        .next()
        .ok_or_else(|| unsupported("Die PKCS#12-Datei enthält keinen privaten Schlüssel."))?;
    let key_der = Zeroizing::new(key_bag.key.as_der().to_vec());
    pkcs8_to_private(&key_der).map(Some)
}

/// Loads a private key from PEM or DER. Supports PKCS#8 (plain and encrypted), PKCS#1, SEC1 and PKCS#12.
///
/// Limitation: for a PKCS#12 archive with several keys only the first key bag is used. The signature has no
/// fingerprint parameter, so the caller must compare fingerprints (unwrap_secret does this and reports CERT_WRONG_KEY).
pub fn load_private_key(bytes: &[u8], password: Option<&str>) -> AppResult<PrivateKey> {
    if is_pem(bytes) {
        let text = std::str::from_utf8(bytes).map_err(|_| unsupported("Ungültige PEM-Datei."))?;
        let blocks = pem_blocks(text)?;
        for block in &blocks {
            let der = block.der.as_slice();
            let legacy_hint =
                "Dieser Schlüssel nutzt das alte verschlüsselte PEM-Format. Bitte mit 'openssl pkcs8 -topk8' in PKCS#8 konvertieren.";
            match block.label.as_str() {
                "PRIVATE KEY" => return pkcs8_to_private(der),
                "ENCRYPTED PRIVATE KEY" => return encrypted_pkcs8_to_private(der, password),
                "RSA PRIVATE KEY" | "EC PRIVATE KEY" if block.legacy_encrypted => {
                    return Err(unsupported(legacy_hint));
                }
                "RSA PRIVATE KEY" => return pkcs1_to_private(der),
                "EC PRIVATE KEY" => return sec1_to_private(der),
                _ => {}
            }
        }
        return Err(unsupported("Kein privater Schlüssel in der Datei gefunden."));
    }

    if let Ok(k) = pkcs8_to_private(bytes) {
        return Ok(k);
    }
    if EncryptedPrivateKeyInfo::from_der(bytes).is_ok() {
        return encrypted_pkcs8_to_private(bytes, password);
    }
    if let Some(k) = pkcs12_to_private(bytes, password)? {
        return Ok(k);
    }
    if let Ok(k) = pkcs1_to_private(bytes) {
        return Ok(k);
    }
    if let Ok(k) = sec1_to_private(bytes) {
        return Ok(k);
    }
    Err(unsupported(
        "Schlüsseldatei nicht erkannt (erlaubt: PEM, DER, PKCS#8, PKCS#1, SEC1, PKCS#12).",
    ))
}

/// MGF1 with SHA-256 (RFC 8017 B.2.1).
fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// RSAES-OAEP decoding (SHA-256, MGF1-SHA-256, empty label) of a raw RSA decryption result.
/// `block` is big-endian; leading zero bytes may be missing and are re-added to `key_bytes`.
pub fn rsa_oaep_decode(block: &[u8], key_bytes: usize) -> AppResult<Zeroizing<[u8; 32]>> {
    const H_LEN: usize = 32;
    if key_bytes < 2 * H_LEN + 2 || block.len() > key_bytes {
        return Err(unwrap_failed());
    }
    let mut em = Zeroizing::new(vec![0u8; key_bytes]);
    em[key_bytes - block.len()..].copy_from_slice(block);

    let y_ok = em[0].ct_eq(&0);
    let (masked_seed, masked_db) = em[1..].split_at(H_LEN);
    let seed = Zeroizing::new(
        masked_seed
            .iter()
            .zip(mgf1(masked_db, H_LEN))
            .map(|(a, b)| a ^ b)
            .collect::<Vec<u8>>(),
    );
    let db = Zeroizing::new(
        masked_db
            .iter()
            .zip(mgf1(&seed, key_bytes - H_LEN - 1))
            .map(|(a, b)| a ^ b)
            .collect::<Vec<u8>>(),
    );
    // Every check runs over the whole block; only the final accept/reject decision branches,
    // and it always yields the same error code.
    use p256::elliptic_curve::subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
    let l_hash = Sha256::digest(b"");
    let hash_ok = db[..H_LEN].ct_eq(&l_hash[..]);
    let rest = &db[H_LEN..];
    // The separator is the first non-zero byte of `rest`; find it without branching on its position.
    let mut looking = Choice::from(1u8);
    let mut sep_ok = Choice::from(0u8);
    let mut sep_idx: u64 = 0;
    for (i, b) in rest.iter().enumerate() {
        let is_zero = b.ct_eq(&0);
        let hit = looking & !is_zero;
        sep_idx.conditional_assign(&(i as u64), hit);
        sep_ok |= hit & b.ct_eq(&1);
        looking &= is_zero;
    }
    // sep_idx < rest.len() because rest is non-empty (key_bytes >= 2 * H_LEN + 2).
    let msg_len = rest.len() - (sep_idx as usize + 1);
    let len_ok = msg_len.ct_eq(&H_LEN);

    if !bool::from(y_ok & hash_ok & sep_ok & len_ok) {
        return Err(unwrap_failed());
    }
    // Accepted: the message is exactly the last H_LEN bytes of `rest`, so the index no longer depends on the data.
    let msg = &rest[rest.len() - H_LEN..];
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(msg);
    Ok(out)
}

/// Derives the factor F from an ECDH shared secret (x-coordinate) with HKDF-SHA256.
pub fn ecdh_secret_to_f(shared_x: &[u8], ephemeral_pub: &[u8], recipient_fingerprint: &str) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(INFO_PREFIX.len() + recipient_fingerprint.len());
    info.extend_from_slice(INFO_PREFIX);
    info.extend_from_slice(recipient_fingerprint.as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(ephemeral_pub), shared_x);
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is always a valid HKDF-SHA256 output length.
    hk.expand(&info, out.as_mut()).expect("HKDF-SHA256 liefert 32 Byte");
    out
}

macro_rules! ecdh_impl {
    ($wrap:ident, $unwrap:ident, $krate:ident, $alg:expr, $len:expr) => {
        fn $wrap(pk: &$krate::PublicKey, fp: &str) -> AppResult<(Zeroizing<[u8; 32]>, Wrapped)> {
            let eph = $krate::ecdh::EphemeralSecret::random(&mut OsRng);
            let eph_pub = eph.public_key().to_encoded_point(false);
            let shared = eph.diffie_hellman(pk);
            let f = ecdh_secret_to_f(shared.raw_secret_bytes().as_slice(), eph_pub.as_bytes(), fp);
            let wrapped = Wrapped {
                alg: $alg.to_string(),
                data: eph_pub.as_bytes().to_vec(),
            };
            Ok((f, wrapped))
        }

        fn $unwrap(sk: &$krate::SecretKey, eph: &[u8], fp: &str) -> AppResult<Zeroizing<[u8; 32]>> {
            if eph.len() != $len || eph[0] != 0x04 {
                return Err(unwrap_failed());
            }
            let encoded = $krate::EncodedPoint::from_bytes(eph).map_err(|_| unwrap_failed())?;
            let pk: $krate::PublicKey = Option::from($krate::PublicKey::from_encoded_point(&encoded)).ok_or_else(unwrap_failed)?;
            let shared = $krate::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            Ok(ecdh_secret_to_f(shared.raw_secret_bytes().as_slice(), eph, fp))
        }
    };
}

ecdh_impl!(wrap_p256, unwrap_p256, p256, ALG_P256, 65);
ecdh_impl!(wrap_p384, unwrap_p384, p384, ALG_P384, 97);

/// Creates a new factor secret F for this recipient and the data needed to recover it.
pub fn wrap_secret(recipient: &RecipientCert) -> AppResult<(Zeroizing<[u8; 32]>, Wrapped)> {
    match &recipient.key {
        RecipientKey::Rsa(pk) => {
            let mut f = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(f.as_mut());
            let data = pk
                .encrypt(&mut OsRng, rsa::Oaep::new::<Sha256>(), f.as_slice())
                .map_err(|_| unsupported("RSA-Verschlüsselung fehlgeschlagen."))?;
            Ok((
                f,
                Wrapped {
                    alg: ALG_RSA.to_string(),
                    data,
                },
            ))
        }
        RecipientKey::P256(pk) => wrap_p256(pk, &recipient.summary.fingerprint),
        RecipientKey::P384(pk) => wrap_p384(pk, &recipient.summary.fingerprint),
    }
}

/// Recovers F with a private key file. Fingerprint mismatch -> code "CERT_WRONG_KEY".
pub fn unwrap_secret(key: &PrivateKey, recipient_fingerprint: &str, w: &Wrapped) -> AppResult<Zeroizing<[u8; 32]>> {
    let wrong_key = || AppError::with_code("Dieser Schlüssel passt nicht zu diesem Zertifikat.", "CERT_WRONG_KEY");
    // Normalize once: the ECDH HKDF info uses the fingerprint bytes, so wrap and unwrap must see the same string.
    let fp = recipient_fingerprint.to_ascii_lowercase();
    if key.fingerprint() != fp {
        return Err(wrong_key());
    }
    match (&key.inner, w.alg.as_str()) {
        (PrivateKeyInner::Rsa(sk), ALG_RSA) => {
            let plain = Zeroizing::new(sk.decrypt(rsa::Oaep::new::<Sha256>(), &w.data).map_err(|_| unwrap_failed())?);
            if plain.len() != 32 {
                return Err(unwrap_failed());
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&plain);
            Ok(out)
        }
        (PrivateKeyInner::P256(sk), ALG_P256) => unwrap_p256(sk, &w.data, &fp),
        (PrivateKeyInner::P384(sk), ALG_P384) => unwrap_p384(sk, &w.data, &fp),
        _ => Err(wrong_key()),
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use rsa::traits::PrivateKeyParts;

    fn pem(text: &str) -> Vec<u8> {
        text.as_bytes().to_vec()
    }

    fn der_of(text: &str) -> Vec<u8> {
        pem_blocks(text).unwrap()[0].der.to_vec()
    }

    #[test]
    fn fingerprint_cert_matches_key() {
        for (cert, key) in [(P256_CERT, P256_KEY), (RSA_CERT, RSA_KEY)] {
            let rc = load_recipient(&pem(cert)).unwrap();
            let pk = load_private_key(&pem(key), None).unwrap();
            assert_eq!(rc.summary.fingerprint, pk.fingerprint());
            assert_eq!(rc.summary.fingerprint.len(), 64);
        }
    }

    #[test]
    fn spki_and_cert_same_fingerprint() {
        let a = load_recipient(&pem(P256_SPKI)).unwrap();
        let b = load_recipient(&pem(P256_CERT)).unwrap();
        assert_eq!(a.summary.fingerprint, b.summary.fingerprint);
        assert_eq!(a.summary.algorithm, "EC P-256");
    }

    #[test]
    fn cert_summary_fields() {
        let rc = load_recipient(&pem(RSA_CERT)).unwrap();
        assert_eq!(rc.summary.subject, "TP Test RSA");
        assert_eq!(rc.summary.algorithm, "RSA-2048");
        assert!(rc.summary.not_after.as_deref().unwrap().ends_with('Z'));
        let p = load_recipient(&pem(P384_SPKI)).unwrap();
        assert_eq!(p.summary.algorithm, "EC P-384");
        assert_eq!(p.summary.subject, "");
        assert!(p.summary.not_after.is_none());
    }

    #[test]
    fn der_cert_loads() {
        let rc = load_recipient(&der_of(P256_CERT)).unwrap();
        assert_eq!(rc.summary.subject, "TP Test P256");
    }

    #[test]
    fn rsa_small_key_rejected() {
        let key = rsa::RsaPrivateKey::new(&mut OsRng, 1024).unwrap();
        let der = canonical_spki(&RecipientKey::Rsa(rsa::RsaPublicKey::from(&key))).unwrap();
        let err = recipient_from_spki(&der).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("CERT_UNSUPPORTED"));
    }

    fn roundtrip(cert: &str, key: &str) {
        let rc = load_recipient(&pem(cert)).unwrap();
        let pk = load_private_key(&pem(key), None).unwrap();
        let (f, w) = wrap_secret(&rc).unwrap();
        let got = unwrap_secret(&pk, &rc.summary.fingerprint, &w).unwrap();
        assert_eq!(*f, *got);
    }

    #[test]
    fn roundtrip_p256() {
        roundtrip(P256_CERT, P256_KEY);
    }

    #[test]
    fn roundtrip_p384() {
        let rc = load_recipient(&pem(P384_SPKI)).unwrap();
        let pk = load_private_key(&pem(P384_KEY), None).unwrap();
        let (f, w) = wrap_secret(&rc).unwrap();
        assert_eq!(w.alg, ALG_P384);
        let got = unwrap_secret(&pk, &rc.summary.fingerprint, &w).unwrap();
        assert_eq!(*f, *got);
    }

    #[test]
    fn roundtrip_rsa() {
        roundtrip(RSA_CERT, RSA_KEY);
    }

    #[test]
    fn uppercase_fingerprint_gives_same_secret() {
        // EC unwrap must derive HKDF info from the same lowercase fingerprint that wrap used.
        for (cert, key) in [(P256_CERT, P256_KEY), (P384_SPKI, P384_KEY)] {
            let rc = load_recipient(&pem(cert)).unwrap();
            let pk = load_private_key(&pem(key), None).unwrap();
            let (f, w) = wrap_secret(&rc).unwrap();
            let upper = rc.summary.fingerprint.to_ascii_uppercase();
            let got = unwrap_secret(&pk, &upper, &w).unwrap();
            assert_eq!(*f, *got);
        }
    }

    #[test]
    fn wrong_key_rejected() {
        let rc = load_recipient(&pem(RSA_CERT)).unwrap();
        let (_, w) = wrap_secret(&rc).unwrap();
        let other = load_private_key(&pem(P256_KEY), None).unwrap();
        let err = unwrap_secret(&other, &rc.summary.fingerprint, &w).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("CERT_WRONG_KEY"));
    }

    #[test]
    fn tampered_wrapped_fails() {
        let rc = load_recipient(&pem(RSA_CERT)).unwrap();
        let pk = load_private_key(&pem(RSA_KEY), None).unwrap();
        let (_, mut w) = wrap_secret(&rc).unwrap();
        w.data[10] ^= 0x01;
        assert!(unwrap_secret(&pk, &rc.summary.fingerprint, &w).is_err());

        let rc = load_recipient(&pem(P256_CERT)).unwrap();
        let pk = load_private_key(&pem(P256_KEY), None).unwrap();
        let (_, mut w) = wrap_secret(&rc).unwrap();
        w.data[40] ^= 0x01;
        assert!(unwrap_secret(&pk, &rc.summary.fingerprint, &w).is_err());
        let (_, mut w) = wrap_secret(&rc).unwrap();
        w.alg = ALG_P384.to_string();
        assert!(unwrap_secret(&pk, &rc.summary.fingerprint, &w).is_err());
    }

    #[test]
    fn load_private_key_formats() {
        let rsa_fp = load_private_key(&pem(RSA_KEY), None).unwrap().fingerprint();
        // PKCS#1
        let k = load_private_key(&pem(RSA_PKCS1), None).unwrap();
        assert_eq!(k.fingerprint(), rsa_fp);
        // DER PKCS#8
        let k = load_private_key(&der_of(RSA_KEY), None).unwrap();
        assert_eq!(k.fingerprint(), rsa_fp);
        // Encrypted PKCS#8
        assert_eq!(
            load_private_key(&pem(RSA_ENC_PKCS8), None).unwrap_err().code.as_deref(),
            Some("CERT_PASSWORD_REQUIRED")
        );
        assert_eq!(
            load_private_key(&pem(RSA_ENC_PKCS8), Some("falsch")).unwrap_err().code.as_deref(),
            Some("CERT_BAD_PASSWORD")
        );
        let k = load_private_key(&pem(RSA_ENC_PKCS8), Some("geheim")).unwrap();
        assert_eq!(k.fingerprint(), rsa_fp);
        // SEC1 with an EC PARAMETERS block first
        let sec1 = format!("{P256_PARAMS}{P256_SEC1}");
        let k = load_private_key(&pem(&sec1), None).unwrap();
        assert_eq!(k.fingerprint(), load_private_key(&pem(P256_KEY), None).unwrap().fingerprint());
        let k = load_private_key(&pem(P384_SEC1), None).unwrap();
        assert_eq!(k.fingerprint(), load_private_key(&pem(P384_KEY), None).unwrap().fingerprint());
        // PEM bundle: certificate first, then the key
        let bundle = format!("{RSA_CERT}{RSA_KEY}");
        assert_eq!(load_private_key(&pem(&bundle), None).unwrap().fingerprint(), rsa_fp);
    }

    #[test]
    fn load_pkcs12() {
        let rsa_fp = load_private_key(&pem(RSA_KEY), None).unwrap().fingerprint();
        let p12 = base64::engine::general_purpose::STANDARD.decode(RSA_P12_PW).unwrap();
        assert_eq!(
            load_private_key(&p12, None).unwrap_err().code.as_deref(),
            Some("CERT_PASSWORD_REQUIRED")
        );
        assert_eq!(
            load_private_key(&p12, Some("falsch")).unwrap_err().code.as_deref(),
            Some("CERT_BAD_PASSWORD")
        );
        assert_eq!(load_private_key(&p12, Some("geheim")).unwrap().fingerprint(), rsa_fp);
        let p12_empty = base64::engine::general_purpose::STANDARD.decode(RSA_P12_NOPW).unwrap();
        assert_eq!(load_private_key(&p12_empty, None).unwrap().fingerprint(), rsa_fp);
        let p256_p12 = base64::engine::general_purpose::STANDARD.decode(P256_P12_PW).unwrap();
        let p256_fp = load_private_key(&pem(P256_KEY), None).unwrap().fingerprint();
        assert_eq!(load_private_key(&p256_p12, Some("geheim")).unwrap().fingerprint(), p256_fp);
    }

    #[test]
    fn unsupported_inputs() {
        assert_eq!(
            load_private_key(b"kein schluessel", None).unwrap_err().code.as_deref(),
            Some("CERT_UNSUPPORTED")
        );
        let legacy =
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(
            load_private_key(&pem(legacy), None).unwrap_err().code.as_deref(),
            Some("CERT_UNSUPPORTED")
        );
        assert_eq!(load_recipient(b"nichts").unwrap_err().code.as_deref(), Some("CERT_UNSUPPORTED"));
    }

    /// Raw RSA decryption without the `hazmat` feature (not enabled in this crate).
    fn raw_rsa_decrypt(key: &rsa::RsaPrivateKey, c: &[u8]) -> Vec<u8> {
        let c = rsa::BigUint::from_bytes_be(c);
        c.modpow(key.d(), key.n()).to_bytes_be()
    }

    #[test]
    fn rsa_oaep_decode_matches_raw_decryption() {
        let key = load_private_key(&pem(RSA_KEY), None).unwrap();
        let PrivateKeyInner::Rsa(sk) = &key.inner else {
            panic!("RSA erwartet")
        };
        let sk: &rsa::RsaPrivateKey = sk;
        let f = [7u8; 32];
        let ct = rsa::RsaPublicKey::from(sk)
            .encrypt(&mut OsRng, rsa::Oaep::new::<Sha256>(), &f)
            .unwrap();
        let block = raw_rsa_decrypt(sk, &ct);
        let got = rsa_oaep_decode(&block, sk.size()).unwrap();
        assert_eq!(*got, f);
        // A block with a leading zero that big-endian conversion dropped must still decode.
        assert!(block.len() <= sk.size());
        let bad = {
            let mut b = vec![0u8; sk.size()];
            b[..block.len()].copy_from_slice(&block);
            b[sk.size() - 1] ^= 1;
            b
        };
        assert!(rsa_oaep_decode(&bad, sk.size()).is_err());
    }

    /// OAEP-SHA256 encoded block for key size `k` from a label hash and the tail (PS || separator || message).
    fn oaep_em(lhash: &[u8], tail: &[u8], k: usize) -> Vec<u8> {
        let seed = [9u8; 32];
        let mut db = lhash.to_vec();
        db.extend_from_slice(tail);
        assert_eq!(db.len(), k - 33);
        let masked_db: Vec<u8> = db.iter().zip(mgf1(&seed, k - 33)).map(|(a, b)| a ^ b).collect();
        let masked_seed: Vec<u8> = seed.iter().zip(mgf1(&masked_db, 32)).map(|(a, b)| a ^ b).collect();
        let mut em = vec![0u8];
        em.extend(masked_seed);
        em.extend(masked_db);
        em
    }

    /// Tail after the label hash: zero padding, the separator byte, then the message.
    fn oaep_tail(msg: &[u8], k: usize, sep: u8) -> Vec<u8> {
        let mut tail = vec![0u8; k - 65 - 1 - msg.len()];
        tail.push(sep);
        tail.extend_from_slice(msg);
        tail
    }

    #[test]
    fn rsa_oaep_decode_rejects_malformed_blocks() {
        const K: usize = 256;
        let lhash = Sha256::digest(b"");
        let msg = [7u8; 32];
        let good = oaep_em(&lhash, &oaep_tail(&msg, K, 1), K);
        assert_eq!(*rsa_oaep_decode(&good, K).unwrap(), msg);

        let mut y_bad = good.clone();
        y_bad[0] = 1;
        assert!(rsa_oaep_decode(&y_bad, K).is_err(), "Y byte != 0");

        let wrong_label = oaep_em(&[0u8; 32], &oaep_tail(&msg, K, 1), K);
        assert!(rsa_oaep_decode(&wrong_label, K).is_err(), "corrupted lHash");

        let wrong_sep = oaep_em(&lhash, &oaep_tail(&msg, K, 2), K);
        assert!(rsa_oaep_decode(&wrong_sep, K).is_err(), "separator is not 0x01");

        let no_sep = oaep_em(&lhash, &[0u8; K - 65], K);
        assert!(rsa_oaep_decode(&no_sep, K).is_err(), "no separator");

        let short = oaep_em(&lhash, &oaep_tail(&[7u8; 31], K, 1), K);
        assert!(rsa_oaep_decode(&short, K).is_err(), "31-byte message");

        let long = oaep_em(&lhash, &oaep_tail(&[7u8; 33], K, 1), K);
        assert!(rsa_oaep_decode(&long, K).is_err(), "33-byte message");
    }

    #[test]
    fn ecdh_secret_to_f_deterministic() {
        let a = ecdh_secret_to_f(&[1u8; 32], &[4u8; 65], "ab");
        let b = ecdh_secret_to_f(&[1u8; 32], &[4u8; 65], "ab");
        let c = ecdh_secret_to_f(&[1u8; 32], &[4u8; 65], "ac");
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }
}

/// Throwaway keys generated with openssl only for these tests. They protect nothing.
#[cfg(test)]
pub(crate) mod fixtures {
    //! Testschluessel und Zertifikate (per openssl erzeugt). Keine echten Geheimnisse.
    pub const P256_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIBYzCCAQqgAwIBAgIUAW5ZXnLGfGl6PBjJmUKH91L+KkEwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMVFAgVGVzdCBQMjU2MCAXDTI2MTIxNTEyMTcyOFoYDzIxMjYx
MTIxMTIxNzI4WjAXMRUwEwYDVQQDDAxUUCBUZXN0IFAyNTYwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARmQdHA8+Mj18zzgX8PhapRwbN+2C5uBycNkLCYQnTdqclG
hZfV53NrI0geIum3WYhV5OxBZQ0SY0JNCe+FdJ/HozIwMDAdBgNVHQ4EFgQUu+gQ
m5uhhBrm54vHk/p/umUpz84wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNH
ADBEAiABVcJqHILUbB4cNzGyig+0QycB3mZGn5/aT6gBnAzWRgIgTTsAXhi+euEH
v/aqOTPqHS2fGEDJ27iwbLQ8aiEj7Ls=
-----END CERTIFICATE-----
"#;
    pub const P256_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgrLoHskF1uymB3ZUq
ie84M0g2mQQNGMgblg7DJBYd4T2hRANCAARmQdHA8+Mj18zzgX8PhapRwbN+2C5u
BycNkLCYQnTdqclGhZfV53NrI0geIum3WYhV5OxBZQ0SY0JNCe+FdJ/H
-----END PRIVATE KEY-----
"#;
    pub const P256_SPKI: &str = r#"-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZkHRwPPjI9fM84F/D4WqUcGzftgu
bgcnDZCwmEJ03anJRoWX1edzayNIHiLpt1mIVeTsQWUNEmNCTQnvhXSfxw==
-----END PUBLIC KEY-----
"#;
    pub const P256_SEC1: &str = r#"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIKy6B7JBdbspgd2VKonvODNINpkEDRjIG5YOwyQWHeE9oAoGCCqGSM49
AwEHoUQDQgAEZkHRwPPjI9fM84F/D4WqUcGzftgubgcnDZCwmEJ03anJRoWX1edz
ayNIHiLpt1mIVeTsQWUNEmNCTQnvhXSfxw==
-----END EC PRIVATE KEY-----
"#;
    pub const P256_PARAMS: &str = r#"-----BEGIN EC PARAMETERS-----
BggqhkjOPQMBBw==
-----END EC PARAMETERS-----
"#;
    pub const P384_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDepdvpoPFdUm22Th0d
lqbqc/NAOJ08G7Y/TyosAd9boAU5cpDuaiy/istS3qlUKIShZANiAAT4tz1Nt3Gr
5y7rw8ior15P6esWspQG2sU/Kc9UUo0d2NO9eUvtABJBY1sKqiPhZOFo3Jj0l1o2
irW8SyL98oQ3MghCa2JSBzA0hB+B3Dg2PSR2Ab9RkhZCoyTLOgIVukk=
-----END PRIVATE KEY-----
"#;
    pub const P384_SPKI: &str = r#"-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE+Lc9Tbdxq+cu68PIqK9eT+nrFrKUBtrF
PynPVFKNHdjTvXlL7QASQWNbCqoj4WThaNyY9JdaNoq1vEsi/fKENzIIQmtiUgcw
NIQfgdw4Nj0kdgG/UZIWQqMkyzoCFbpJ
-----END PUBLIC KEY-----
"#;
    pub const P384_SEC1: &str = r#"-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDDepdvpoPFdUm22Th0dlqbqc/NAOJ08G7Y/TyosAd9boAU5cpDuaiy/
istS3qlUKISgBwYFK4EEACKhZANiAAT4tz1Nt3Gr5y7rw8ior15P6esWspQG2sU/
Kc9UUo0d2NO9eUvtABJBY1sKqiPhZOFo3Jj0l1o2irW8SyL98oQ3MghCa2JSBzA0
hB+B3Dg2PSR2Ab9RkhZCoyTLOgIVukk=
-----END EC PRIVATE KEY-----
"#;
    pub const RSA_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIDFDCCAfygAwIBAgIUTjvI9kIq+yBGN76ORvmd44cFQTEwDQYJKoZIhvcNAQEL
BQAwKTEUMBIGA1UEAwwLVFAgVGVzdCBSU0ExETAPBgNVBAoMCFRlc3QgT3JnMCAX
DTI2MTIxNTEyMTcyOFoYDzIxMjYxMTIxMTIxNzI4WjApMRQwEgYDVQQDDAtUUCBU
ZXN0IFJTQTERMA8GA1UECgwIVGVzdCBPcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQDGaY3O/RJbgiUxV1ZUOdAr5BDgejnCCJz18hUGz4kP2Y+JispV
OUqqlPoWwwholAhMOlOSNeCAaUsHjk2qkwSzetv+Bhnue2xqpwQrwxpx6itkqCRb
e3krUozuQAPF+0XDTxQkt1XKNXxk6MBFB4pQVsmOk3LJ13E6MP8Gce31aqUB7035
ryDC2AWhT4p1ctDu1ixW79WvB5YMptVmQPW7QXJkl9WXqP6rintdTgQuTQVCuc/C
BxaTt11eTpacSMdlo/y9V0x0UMd6ciLhB73ICt8xoltQoFljXA0ifk+jq1+E9oLS
OQ3wb5oYwLlgnK0SdVYEKfu8/zwy1oqGQVvLAgMBAAGjMjAwMB0GA1UdDgQWBBSx
7aQwUsJ2rKC9mObKvTo7oJF5+zAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEB
CwUAA4IBAQCeGx3gjjgej9RhCUdiK5z4vSMovGLz0xisNgcxPFF9zvHEmyk4V5CF
kaf6RiZmVPUARQOVXNt3X88Wdk08EHSlswqFJ2bdZ0rdTSRJmZMPw6zRGgfzsfxG
XBAjllG0wepxWxTHXw4WBpydhY3Vfy2vmqTIx6gwtN64D8gdfNP3E7oPtKxVBDar
93hS7ZIG/zh0tV05oL0UrjiXCLToImbbuDuuiHKQFaNM6lTaFyCCaNBZhNVwXcQc
bpMnZZ95dj/uVh55fTb3Q/4n6O5RtgIOgEBvrVTUFhosrp+bKVoY4akum1zrnn9O
QsebtDr306zEP+ICu+EP/424ZIU09fzK
-----END CERTIFICATE-----
"#;
    pub const RSA_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDGaY3O/RJbgiUx
V1ZUOdAr5BDgejnCCJz18hUGz4kP2Y+JispVOUqqlPoWwwholAhMOlOSNeCAaUsH
jk2qkwSzetv+Bhnue2xqpwQrwxpx6itkqCRbe3krUozuQAPF+0XDTxQkt1XKNXxk
6MBFB4pQVsmOk3LJ13E6MP8Gce31aqUB7035ryDC2AWhT4p1ctDu1ixW79WvB5YM
ptVmQPW7QXJkl9WXqP6rintdTgQuTQVCuc/CBxaTt11eTpacSMdlo/y9V0x0UMd6
ciLhB73ICt8xoltQoFljXA0ifk+jq1+E9oLSOQ3wb5oYwLlgnK0SdVYEKfu8/zwy
1oqGQVvLAgMBAAECggEATiyZjHPmrzpUaB/mqjHLJPfrdF6D8kDNgxPaGABeGuoX
5VPTS4fStOoUrTIz1mx45nvWoJVsunuB7dyyGiJp6ENgeTIzNmTXvx/GA24QNdDT
PwoGpSq9f4W7dEWxluhdQMogACVh/lVbiTCxTKFfbC79pBjRUdh6SriySnpKDPbB
Vwd44mraDiPw0jnQHxFF7uW69NYltg3KhWh4Dq9fgnWEHXxYUgrLI6K3qyrFDFbi
/CSUGstOaH7V1NxmwQVno5PqdjFBi1IvPRB3JLQKTzBgdNJG8ekvF6dnuCzQv54y
tirXWnwZ9CuTFzJx21GLHBfQwKYb56HBWMg82vFCkQKBgQDvfL4GlR4C3L8xfen/
F1AwW0B+qWBXBWncqZ6Oih0UFvkvqdTEUF8/gomnma2VnWKpZxEo+RvBMnTDEENF
dD0IvCDez0bklgP0d2INEYJlmDPjabz/qqXRWApp87C8L5BchgrMLVrFS+n7ASog
dHXTf8nsQ5D2y7qNkushU2dF+wKBgQDUF8k3Ezu0wO7++dhHOTiAwpTXla+hmSiS
cl/rOKU9fmFEvz+htHjkWV8E6PvsUmgukdErIET2BFtH7PjGutvoNnteWfkmS4IF
+8OR9bLe1aX2EsA8jPBiWhottV0JFh6HKd+jQiw1ywTCQVOn8J04rwKXIUwk2BHY
4PN4RsDocQKBgHNInUEV70h5cyAj+MxvMI7Wnolah6HcXUV38Xe0TKMrG/Ex09Zc
yj0MXa9sbv8isCfUEZKjuBSccVClN3zro6XcygX3yayn+mdoQK8Byr+VMQU8FVsN
jpzjwL+YK2+rhdbEP9ZhztxC2vOVb+4HoeCaF13AeLwU/kzAeKemOoSZAoGBALC2
EMR+leSIS5jN+lF9b4J4nSLyaJ8vyQobmaeWTrbpsYlh/1Zv07oObIjexeek0YDb
pXdVL5/7CULoQm7yCX90xV1bgadSikcJ+WyHVj0rrVdVUC4jD7YidGVZEucbMtxT
Gy4fWE6JlLF1VIo8hAJSbsoUyCh6joQxCSpRaTFBAoGAfZzgfmCLOEHXmEyfijrN
0gE/kH58fQX1ELwX8R6a9Nzs5gHcLqUlZz3rU4f3B/I2KgQcxqkpF3P5s3WuBe+s
blLgsp8rvo4FS7k0UqPpVdewzQ45JwfqGzgXhsqZiYehhtU4547Sw0AA5bIH+JNW
EwZS7YHkYJaUHNAPZn11Nm8=
-----END PRIVATE KEY-----
"#;
    pub const RSA_PKCS1: &str = r#"-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAxmmNzv0SW4IlMVdWVDnQK+QQ4Ho5wgic9fIVBs+JD9mPiYrK
VTlKqpT6FsMIaJQITDpTkjXggGlLB45NqpMEs3rb/gYZ7ntsaqcEK8MaceorZKgk
W3t5K1KM7kADxftFw08UJLdVyjV8ZOjARQeKUFbJjpNyyddxOjD/BnHt9WqlAe9N
+a8gwtgFoU+KdXLQ7tYsVu/VrweWDKbVZkD1u0FyZJfVl6j+q4p7XU4ELk0FQrnP
wgcWk7ddXk6WnEjHZaP8vVdMdFDHenIi4Qe9yArfMaJbUKBZY1wNIn5Po6tfhPaC
0jkN8G+aGMC5YJytEnVWBCn7vP88MtaKhkFbywIDAQABAoIBAE4smYxz5q86VGgf
5qoxyyT363Reg/JAzYMT2hgAXhrqF+VT00uH0rTqFK0yM9ZseOZ71qCVbLp7ge3c
shoiaehDYHkyMzZk178fxgNuEDXQ0z8KBqUqvX+Fu3RFsZboXUDKIAAlYf5VW4kw
sUyhX2wu/aQY0VHYekq4skp6Sgz2wVcHeOJq2g4j8NI50B8RRe7luvTWJbYNyoVo
eA6vX4J1hB18WFIKyyOit6sqxQxW4vwklBrLTmh+1dTcZsEFZ6OT6nYxQYtSLz0Q
dyS0Ck8wYHTSRvHpLxenZ7gs0L+eMrYq11p8GfQrkxcycdtRixwX0MCmG+ehwVjI
PNrxQpECgYEA73y+BpUeAty/MX3p/xdQMFtAfqlgVwVp3KmejoodFBb5L6nUxFBf
P4KJp5mtlZ1iqWcRKPkbwTJ0wxBDRXQ9CLwg3s9G5JYD9HdiDRGCZZgz42m8/6ql
0VgKafOwvC+QXIYKzC1axUvp+wEqIHR103/J7EOQ9su6jZLrIVNnRfsCgYEA1BfJ
NxM7tMDu/vnYRzk4gMKU15WvoZkoknJf6zilPX5hRL8/obR45FlfBOj77FJoLpHR
KyBE9gRbR+z4xrrb6DZ7Xln5JkuCBfvDkfWy3tWl9hLAPIzwYloaLbVdCRYehynf
o0IsNcsEwkFTp/CdOK8ClyFMJNgR2ODzeEbA6HECgYBzSJ1BFe9IeXMgI/jMbzCO
1p6JWoeh3F1Fd/F3tEyjKxvxMdPWXMo9DF2vbG7/IrAn1BGSo7gUnHFQpTd866Ol
3MoF98msp/pnaECvAcq/lTEFPBVbDY6c48C/mCtvq4XWxD/WYc7cQtrzlW/uB6Hg
mhddwHi8FP5MwHinpjqEmQKBgQCwthDEfpXkiEuYzfpRfW+CeJ0i8mifL8kKG5mn
lk626bGJYf9Wb9O6DmyI3sXnpNGA26V3VS+f+wlC6EJu8gl/dMVdW4GnUopHCfls
h1Y9K61XVVAuIw+2InRlWRLnGzLcUxsuH1hOiZSxdVSKPIQCUm7KFMgoeo6EMQkq
UWkxQQKBgH2c4H5gizhB15hMn4o6zdIBP5B+fH0F9RC8F/EemvTc7OYB3C6lJWc9
61OH9wfyNioEHMapKRdz+bN1rgXvrG5S4LKfK76OBUu5NFKj6VXXsM0OOScH6hs4
F4bKmYmHoYbVOOeO0sNAAOWyB/iTVhMGUu2B5GCWlBzQD2Z9dTZv
-----END RSA PRIVATE KEY-----
"#;
    pub const RSA_ENC_PKCS8: &str = r#"-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFNTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQUYYDrUHSUQWQrVmy
9WS28wICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEDU3bMJy7unCtP7y
WODLbfUEggTQh+mvRFrm4PrddsPQUkHkMfhS0N/xxtbmG5EQZYYfCkrrlpTE4U3S
/Upu5lyUc0eyN83eFNCw/BrZ5FMlHUUkzNtAKONUmCCOBrKpj8aYJWWWktrQtyLT
jYztPaKPHXAE7bA2/KTFfLYprDCTiP7gZYHnwOAjo2cL8G53f5OhqVwk+LxoKQWo
i+FayZR7OsKNJ8jwkWdSJQvoWyKx4Ao5vAkdrH7/xbjvUKPW6DCLyJhbTw/cdU7G
4SUOqOldRXwy7+MEJfprNuIMOPsVSaDs1EBdHbZcilKd9XZJg4xKOhlbsC+SLxgR
xW1qFw+QWY7UvlCMLIKXYtFDnyyzm02tqFe1oRfmOqZ4EtYdbdjB1AXa+6i7M7Uw
QMQogRHku8J6T7AlAw/i9pcRZ4BM6Q4Ba0NBqjaMbmzQBXuh1hC8DB1+DkWz/4JX
b598d+f2naAtFvSR7Nd0HnV4DTRG3mCm5t6Y7pZqqwzuWlTgzpHhra5OIqmzWkML
OlRjwe/hSmtGgXWPDcilL0oRfHdceGW8zeirLbKtAHuo7/05/WM4h/Xq5tSLRgTs
Bok/NU+OlQd+/sGbcJtPZd1lRqOj11ypHAIHv0UdsJKk8RIdZ4QC7kW+56GomqFr
g1LmZMaEHz3tLGldeyPJIusUaLfFKEVlqtqLBZpsMr3AZW8HnZs8HxXvrPEzCr3/
eua2Pbdej3dJHhcScYzkiu6H6ckPxbKfrW/JaDc7FAlR+DNMQJl7yRS0xqLlIits
iuIPsxAciGIRzQDNDMZ2575K8d/FFkLTOtXm+N0AOkunVEkx53Zis5QXht+6g13I
rGv/S/dxE/jnZcr+avem3ADVbwrSmAe68reg+6NxQB2QYVV9zfpN+1f3LlUSjs+7
bPfGw8BQMVmYyPROXiS+QNchdM1O1p3aV0dbfOD8UfzXAlcrInVXYltr1XqWHUI+
uVt0hWG/MPtkKqOaIJ4bjh2XIVreukUmMtcZhV00sGzFshYHo298tE0zJbB0JIai
pjqoRihzsIW/XWRAmpsUjiKjNBdqtR0KlRJE3O3R4aswfyqgk4WARhouHy6kLZYQ
o35+0dWdbjMys0KpECmscIa/NtpE0vDgPJkzgg9Cjl7p+eTWdKO6vyPf3RWRdYEO
CCfoUOggZbE8yaM9gzS2wJ5D4DR2+DIz3GGtc9pjsYUli+x7jETMhDnG28UQDWo8
l+MkZYmmdQ/jWGWt0OH0rX552YkLKMFKyd1hp14rsBu4k7uXM666REpcuO0JGcb6
hJZvgTVv7ML56h36G28KiNedspvL6d2/YT2yxJ70yOY05opYPDOnCtXmtd69WJn2
Ub2XqANBFX6sFGO6pnpYf1zRGiLrR4RKwcLUDVC1vMb+AyU0eqp1D4I+cYZR+Tq4
2JOXzbVJOKc1Xc9gqx6Do7MpcyKUrIarmTKcYMNwuj8mvOkt14K+owMC5UUfWnIe
4dSCSQuCyfsz9JABEVKcFkQPB0kYnkuk8DPAWwzdtYQCu93qUtbU4x51/BJ+nQUm
PC1A3XjIfFkL3EyId8EfdupEESLLvCouJ1k+593+BCZ5i8BVn5+8KIVc7/uNrosZ
xlYzzXdd1oI7c10fKhXL7Hd7puoOHndLh0zsdqNvVRig2mNxx1ouBQM=
-----END ENCRYPTED PRIVATE KEY-----
"#;
    pub const RSA_P12_PW: &str = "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";
    pub const RSA_P12_NOPW: &str = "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";
    pub const P256_P12_PW: &str = "MIIEBAIBAzCCA7IGCSqGSIb3DQEHAaCCA6MEggOfMIIDmzCCAkoGCSqGSIb3DQEHBqCCAjswggI3AgEAMIICMAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAKblD1JYq6GklHXsetoSZJAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQpEeoAgWcvVZ4lqjG4y5r2YCCAcAQOBJm6tkZL5v2ovqwbxEtJejTeOLtjgSOpNJp/QQ8Fu0Fvx7AFCfSAp3CJQXHoPQBYLTAMJDugoDtnWt2qDP+46donIGZtFp2XOefQY7ZpxlnQKuRUYtozwB+nSGcLK+P3znCKW+qBpELWefAQFYd60mWjv+KU+wf6L+aAsGNEHoPIpTJypS4zcVpz9AHM2Pmv6vqig1zm1Mkvz9CTo5Nkmg1kXUsDp1oaaWcUGR/e/zDAEBZQ5AKPGlsyEw91ICHxT5Fs7b2dPsQCjiUq+wugYieEVS3lN1LQo/x1bie+1KCLno01PhTzeYaBfTRnfvtLBBwBZOIRPazUqsSpYYOO9r7ay5YEC3Aq4pYjFfKsG8PSDHxTymkheKh13B1So+J7/TES1L3kXTZIflavkyNjjlKvLnMqijXszCyedg/ORD/T/V6c6T7S2wYAIEX9O15+wvM+aPZn8wip01cKJ6EUa144g5BGTfkOOLkzlVC9DZKjButIqJMNSFtcFuvbV/vnjK6beolzwmbYfMd6O+2VCjh5XbVbkS+K1FVIpU9HYmfArrisex3twegtS54htNWp8BIHm+muRZlvp39yIuUMIIBSQYJKoZIhvcNAQcBoIIBOgSCATYwggEyMIIBLgYLKoZIhvcNAQwKAQKggfcwgfQwXwYJKoZIhvcNAQUNMFIwMQYJKoZIhvcNAQUMMCQEEBvYcUvUoEG7fJF9TVfsKdwCAggAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBAeCi7eAKL/3vrjvbe4uMKcBIGQUvuSDtCoxpiLy2hPhWkQH4uP24Q7YJ+R3LPFPjl0ymnOSkp2A1r0+O385UWKYeBMH+5dHywaBtIkXaH22D2DhE77ljuOPYyQma2CDwLbtnxsinQ1+GWSElKOkbnRAHVWufWlefrb+JwpGVbuoJB7nwpmQ17zzQY/P+/6xGzGdjlp37dg5zCgyCf6FnCnUe/fMSUwIwYJKoZIhvcNAQkVMRYEFFCcVNp+CfAj4AjABk3NcyTCkJ+6MEkwMTANBglghkgBZQMEAgEFAAQgbFRv3c3c15qfZ6ITvNL4Lhdt6R+60fRDdW6QyE+mSc8EEH/HZxIVQ1N/sx7MgRiVCtwCAggA";
}
