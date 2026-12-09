//! Secret encryption. A random 256-bit master key lives in the OS credential
//! store (macOS Keychain, Windows Credential Manager, Linux Secret Service);
//! every secret in the JSON store is AES-256-GCM encrypted with it.
//! There is deliberately no plaintext fallback.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

const SERVICE: &str = "TerminalPlus";
const ACCOUNT: &str = "master-key";
const PREFIX: &str = "enc2:";

/// Where the master key comes from (swappable for tests / CI).
pub trait KeySource: Send + Sync {
    fn load(&self) -> AppResult<Option<Vec<u8>>>;
    fn store(&self, key: &[u8]) -> AppResult<()>;
}

pub struct KeyringSource;

impl KeySource for KeyringSource {
    fn load(&self) -> AppResult<Option<Vec<u8>>> {
        let entry = keyring::Entry::new(SERVICE, ACCOUNT).map_err(keyring_err)?;
        match entry.get_password() {
            Ok(s) => Ok(Some(B64.decode(s.trim()).map_err(|e| AppError::new(e.to_string()))?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keyring_err(e)),
        }
    }
    fn store(&self, key: &[u8]) -> AppResult<()> {
        let entry = keyring::Entry::new(SERVICE, ACCOUNT).map_err(keyring_err)?;
        entry.set_password(&B64.encode(key)).map_err(keyring_err)
    }
}

fn keyring_err(e: keyring::Error) -> AppError {
    AppError::with_code(
        format!("Sicherer Schlüsselspeicher des Betriebssystems nicht verfügbar: {e}"),
        "KEYSTORE_UNAVAILABLE",
    )
}

/// In-memory key source for tests. The key bytes are wiped when the source is dropped.
#[derive(Default)]
pub struct MemorySource(pub Mutex<Option<Zeroizing<Vec<u8>>>>);

impl MemorySource {
    /// Fresh random key that never leaves memory (in-memory stores of unlocked vaults).
    pub fn random() -> Self {
        Self(Mutex::new(Some(Zeroizing::new(Aes256Gcm::generate_key(OsRng).to_vec()))))
    }
}

impl KeySource for MemorySource {
    fn load(&self) -> AppResult<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().as_ref().map(|k| k.to_vec()))
    }
    fn store(&self, key: &[u8]) -> AppResult<()> {
        *self.0.lock().unwrap() = Some(Zeroizing::new(key.to_vec()));
        Ok(())
    }
}

/// The cached master key is zeroized when the box is dropped (`Zeroizing`).
pub struct SecretBox {
    source: Box<dyn KeySource>,
    cached: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl SecretBox {
    pub fn new(source: Box<dyn KeySource>) -> Self {
        Self {
            source,
            cached: Mutex::new(None),
        }
    }

    /// Load the master key, creating it on first use.
    fn key(&self, create: bool) -> AppResult<Option<Zeroizing<Vec<u8>>>> {
        let mut cache = self.cached.lock().unwrap();
        if let Some(k) = cache.as_ref() {
            return Ok(Some(k.clone()));
        }
        let k = match self.source.load()? {
            Some(k) if k.len() == 32 => Some(Zeroizing::new(k)),
            Some(_) => return Err(AppError::with_code("Master-Schlüssel ist beschädigt", "DECRYPT_FAILED")),
            None if create => {
                let k = Zeroizing::new(Aes256Gcm::generate_key(OsRng).to_vec());
                self.source.store(&k)?;
                // Another instance may have created a key concurrently; adopt the
                // stored one so all instances encrypt with the same master key.
                match self.source.load()? {
                    Some(stored) if stored.len() == 32 => Some(Zeroizing::new(stored)),
                    _ => Some(k),
                }
            }
            None => None,
        };
        if let Some(k) = &k {
            *cache = Some(k.clone());
        }
        Ok(k)
    }

    pub fn encrypt(&self, plain: &str) -> AppResult<String> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        let key = self.key(true)?.expect("created");
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = cipher
            .encrypt(&nonce, plain.as_bytes())
            .map_err(|_| AppError::new("Verschlüsselung fehlgeschlagen"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(format!("{PREFIX}{}", B64.encode(out)))
    }

    pub fn decrypt(&self, value: &str) -> AppResult<String> {
        if value.is_empty() {
            return Ok(String::new());
        }
        let Some(b64) = value.strip_prefix(PREFIX) else {
            return Err(AppError::with_code("Unbekanntes Geheimnis-Format", "DECRYPT_FAILED"));
        };
        let fail = || {
            AppError::with_code(
                "Gespeichertes Geheimnis konnte nicht entschlüsselt werden (Schlüsselbund-Zugriff verweigert?)",
                "DECRYPT_FAILED",
            )
        };
        let key = self.key(false)?.ok_or_else(fail)?;
        let raw = B64.decode(b64).map_err(|_| fail())?;
        if raw.len() < 13 {
            return Err(fail());
        }
        let (nonce, ct) = raw.split_at(12);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let plain = cipher.decrypt(Nonce::from_slice(nonce), ct).map_err(|_| fail())?;
        String::from_utf8(plain).map_err(|_| fail())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let sb = SecretBox::new(Box::new(MemorySource::default()));
        let enc = sb.encrypt("geheim äöü").unwrap();
        assert!(enc.starts_with(PREFIX));
        assert_eq!(sb.decrypt(&enc).unwrap(), "geheim äöü");
        assert_eq!(sb.encrypt("").unwrap(), "");
        let mut bad = enc.clone();
        bad.pop();
        bad.push('A');
        assert!(sb.decrypt(&bad).is_err() || sb.decrypt(&bad).unwrap() != "geheim äöü");
        assert_eq!(sb.decrypt("plain").unwrap_err().code.as_deref(), Some("DECRYPT_FAILED"));
    }

    /// Simulates a concurrent creator: `store` persists a different key.
    struct RacingSource(Mutex<Option<Vec<u8>>>);

    impl KeySource for RacingSource {
        fn load(&self) -> AppResult<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn store(&self, _key: &[u8]) -> AppResult<()> {
            *self.0.lock().unwrap() = Some(vec![7u8; 32]);
            Ok(())
        }
    }

    #[test]
    fn create_adopts_stored_key() {
        let sb = SecretBox::new(Box::new(RacingSource(Mutex::new(None))));
        let enc = sb.encrypt("x").unwrap();
        assert_eq!(sb.cached.lock().unwrap().as_ref().map(|k| k.to_vec()), Some(vec![7u8; 32]));
        assert_eq!(sb.decrypt(&enc).unwrap(), "x");
    }

    #[test]
    fn large_secret_fits() {
        // RSA-4096 private keys are ~3.3 KB – stored in JSON, not in the keyring.
        let sb = SecretBox::new(Box::new(MemorySource::default()));
        let big = "x".repeat(8000);
        assert_eq!(sb.decrypt(&sb.encrypt(&big).unwrap()).unwrap(), big);
    }
}
