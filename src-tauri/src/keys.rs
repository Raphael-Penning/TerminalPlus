//! SSH key management: generate new keypairs, import existing private keys
//! (OpenSSH / PEM / PKCS#8 / PPK) and install public keys on remote hosts.

use russh::keys::decode_secret_key;
use russh::keys::ssh_key::private::{KeypairData, RsaKeypair};
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey};

use crate::error::{AppError, AppResult};
use crate::ssh::SshHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub private_key: String,
    /// "ssh-ed25519 AAAA… comment"
    pub public_key: String,
    /// Algorithm name, e.g. ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256
    pub key_type: String,
    /// SHA256:…
    pub fingerprint: String,
    pub encrypted: bool,
}

const NEEDS_PASSPHRASE_MSG: &str = "Dieser Schlüssel ist verschlüsselt – bitte Passphrase angeben";

fn info_from_key(key: &PrivateKey, private_key: String, encrypted: bool) -> AppResult<KeyInfo> {
    let public = key.public_key();
    Ok(KeyInfo {
        private_key,
        public_key: public.to_openssh()?,
        key_type: key.algorithm().as_str().to_string(),
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        encrypted,
    })
}

/// Generates a new keypair. `key_type`: "ed25519" | "ecdsa" | "rsa".
/// `bits`: ECDSA curve size (256/384/521, default 256) or RSA size (default 4096, min 2048).
/// A non-empty `passphrase` encrypts the private key.
pub fn generate(key_type: &str, bits: Option<u32>, comment: &str, passphrase: &str) -> AppResult<KeyInfo> {
    let mut rng = rand::rng();
    let mut key = match key_type.trim().to_ascii_lowercase().as_str() {
        "ed25519" => PrivateKey::random(&mut rng, Algorithm::Ed25519)?,
        "ecdsa" => {
            let curve = match bits.unwrap_or(256) {
                256 => EcdsaCurve::NistP256,
                384 => EcdsaCurve::NistP384,
                521 => EcdsaCurve::NistP521,
                other => {
                    return Err(AppError::new(format!(
                        "Ungültige ECDSA-Kurvengröße: {other} (erlaubt: 256, 384, 521)"
                    )))
                }
            };
            PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve })?
        }
        "rsa" => {
            let size = bits.unwrap_or(4096);
            if size < 2048 {
                return Err(AppError::new("RSA-Schlüssel benötigen mindestens 2048 Bit"));
            }
            let kp = RsaKeypair::random(&mut rng, size as usize)?;
            PrivateKey::new(KeypairData::from(kp), comment)?
        }
        other => return Err(AppError::new(format!("Unbekannter Schlüsseltyp: {other}"))),
    };
    key.set_comment(comment);
    let encrypted = !passphrase.is_empty();
    if encrypted {
        key = key.encrypt(&mut rng, passphrase)?;
    }
    let private_key = key.to_openssh(LineEnding::LF)?.to_string();
    info_from_key(&key, private_key, encrypted)
}

/// Imports an existing private key. Encrypted keys without a passphrase yield
/// the error code `NEEDS_PASSPHRASE`.
pub fn import(private_key: &str, passphrase: &str) -> AppResult<KeyInfo> {
    let mut text = private_key.trim_end().to_string();
    text.push('\n');

    let plain = decode_secret_key(&text, None);
    let looks_encrypted = match &plain {
        Ok(k) => k.is_encrypted(),
        Err(e) => {
            let msg = e.to_string().to_lowercase();
            msg.contains("encrypt") || msg.contains("passphrase") || msg.contains("password") || text.contains("ENCRYPTED")
        }
    };

    if looks_encrypted {
        if passphrase.is_empty() {
            return Err(AppError::with_code(NEEDS_PASSPHRASE_MSG, "NEEDS_PASSPHRASE"));
        }
        let key = decode_secret_key(&text, Some(passphrase))
            .map_err(|_| AppError::new("Passphrase ist falsch oder der Schlüssel ist ungültig"))?;
        // Even with the passphrase, an unencrypted key would be a parse problem; keep the
        // original text and report it as encrypted because a passphrase was required.
        return info_from_key(&key, text, true);
    }

    match plain {
        Ok(key) => info_from_key(&key, text, false),
        Err(e) => Err(AppError::new(format!(
            "Ungültiger oder nicht unterstützter privater Schlüssel: {e}"
        ))),
    }
}

/// Quotes a string for POSIX shell single quotes.
fn shell_single_quote(s: &str) -> String {
    s.replace('\'', "'\\''")
}

/// POSIX sh script that appends `key` to `~/.ssh/authorized_keys` unless it is
/// already present. If the file does not end with a newline, one is added first
/// so the new key does not get glued onto the last line. Prints `TP_OK` on success.
/// `key` must be a single line.
fn install_script(key: &str) -> String {
    let k = shell_single_quote(key);
    format!(
        "umask 077; mkdir -p ~/.ssh && f=~/.ssh/authorized_keys && touch \"$f\" && {{ grep -qxF '{k}' \"$f\" || {{ [ -s \"$f\" ] && [ \"$(tail -c1 \"$f\" | wc -l | tr -d ' ')\" = 0 ] && printf '\\n' >> \"$f\"; printf '%s\\n' '{k}' >> \"$f\"; }}; }} && echo TP_OK"
    )
}

/// Appends `public_key` to the remote `~/.ssh/authorized_keys` if it is not present yet.
pub async fn install_public_key(handle: &SshHandle, public_key: &str) -> AppResult<()> {
    let key = public_key.trim();
    if key.is_empty() || key.contains('\n') || key.contains('\r') {
        return Err(AppError::new("Ungültiger öffentlicher Schlüssel"));
    }
    let cmd = install_script(key);
    let (_code, stdout, stderr) = crate::ssh::exec(handle, &cmd).await?;
    if stdout.contains("TP_OK") {
        Ok(())
    } else {
        let detail = stderr.trim();
        if detail.is_empty() {
            Err(AppError::new("Öffentlicher Schlüssel konnte nicht installiert werden"))
        } else {
            Err(AppError::new(format!(
                "Öffentlicher Schlüssel konnte nicht installiert werden: {detail}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_ed25519() {
        let k = generate("ed25519", None, "test@host", "").unwrap();
        assert_eq!(k.key_type, "ssh-ed25519");
        assert!(k.public_key.starts_with("ssh-ed25519 "));
        assert!(k.public_key.ends_with("test@host"));
        assert!(k.fingerprint.starts_with("SHA256:"));
        assert!(!k.encrypted);
        assert!(k.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    }

    #[test]
    fn generate_ecdsa_curves() {
        for (bits, name) in [
            (None, "ecdsa-sha2-nistp256"),
            (Some(256), "ecdsa-sha2-nistp256"),
            (Some(384), "ecdsa-sha2-nistp384"),
            (Some(521), "ecdsa-sha2-nistp521"),
        ] {
            let k = generate("ecdsa", bits, "c", "").unwrap();
            assert_eq!(k.key_type, name);
        }
        assert!(generate("ecdsa", Some(192), "c", "").is_err());
    }

    #[test]
    fn generate_rsa() {
        let k = generate("rsa", Some(2048), "rsa@test", "").unwrap();
        assert_eq!(k.key_type, "ssh-rsa");
        assert!(k.public_key.starts_with("ssh-rsa "));
        assert!(generate("rsa", Some(1024), "c", "").is_err());
    }

    #[test]
    fn generate_unknown_type_fails() {
        assert!(generate("dsa", None, "c", "").is_err());
    }

    #[test]
    fn encrypted_roundtrip() {
        let k = generate("ed25519", None, "enc", "geheim").unwrap();
        assert!(k.encrypted);
        let err = import(&k.private_key, "").unwrap_err();
        assert_eq!(err.code.as_deref(), Some("NEEDS_PASSPHRASE"));
        let wrong = import(&k.private_key, "falsch").unwrap_err();
        assert!(wrong.code.is_none());
        let imported = import(&k.private_key, "geheim").unwrap();
        assert_eq!(imported.fingerprint, k.fingerprint);
        assert_eq!(imported.key_type, "ssh-ed25519");
        assert!(imported.encrypted);
    }

    #[test]
    fn import_unencrypted_roundtrip() {
        let k = generate("ed25519", None, "plain", "").unwrap();
        let imported = import(&k.private_key, "").unwrap();
        assert_eq!(imported.fingerprint, k.fingerprint);
        assert!(!imported.encrypted);
        assert!(imported.private_key.ends_with('\n'));
    }

    #[test]
    fn import_rejects_garbage() {
        assert!(import("das ist kein schlüssel", "").is_err());
        assert!(import("", "").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn install_script_appends_correctly() {
        let dir = std::env::temp_dir().join(format!("tp-keys-test-{}", uuid::Uuid::new_v4().simple()));
        let ssh = dir.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        let auth = ssh.join("authorized_keys");
        let run = |key: &str| {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(install_script(key))
                .env("HOME", &dir)
                .output()
                .unwrap();
            assert!(String::from_utf8_lossy(&out.stdout).contains("TP_OK"), "{:?}", out);
        };
        let key_a = "ssh-ed25519 AAAAa it's-a@host";
        let key_b = "ssh-ed25519 AAAAb b@host";
        // Empty file: no leading blank line.
        run(key_a);
        assert_eq!(std::fs::read_to_string(&auth).unwrap(), format!("{key_a}\n"));
        // Already present: no duplicate.
        run(key_a);
        assert_eq!(std::fs::read_to_string(&auth).unwrap(), format!("{key_a}\n"));
        // File without trailing newline: newline is inserted before the new key.
        std::fs::write(&auth, "ssh-rsa BBBB old").unwrap();
        run(key_b);
        assert_eq!(std::fs::read_to_string(&auth).unwrap(), format!("ssh-rsa BBBB old\n{key_b}\n"));
        // File with trailing newline: no extra blank line.
        run(key_a);
        assert_eq!(
            std::fs::read_to_string(&auth).unwrap(),
            format!("ssh-rsa BBBB old\n{key_b}\n{key_a}\n")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_quote_escapes() {
        assert_eq!(shell_single_quote("a'b"), "a'\\''b");
        assert_eq!(shell_single_quote("ssh-ed25519 AAAA x"), "ssh-ed25519 AAAA x");
    }
}
