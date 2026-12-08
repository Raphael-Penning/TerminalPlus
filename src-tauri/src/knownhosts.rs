//! Parser for OpenSSH `known_hosts` files (read-only view of the user's file).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostLine {
    /// Host pattern as written (may be hashed, `|1|…`, or `[host]:port`).
    pub host: String,
    pub key_type: String,
    /// "SHA256:" + unpadded base64 of the SHA-256 over the decoded key blob.
    pub fingerprint: String,
    pub public_key_b64: String,
}

/// Parses known_hosts text. Comment and blank lines are skipped, `@revoked` and
/// `@cert-authority` lines are dropped, comma-separated host lists are split and
/// lines whose key does not decode as base64 are skipped.
pub fn parse(text: &str) -> Vec<KnownHostLine> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let key_b64 = fields[2];
        let Ok(blob) = STANDARD.decode(key_b64) else { continue };
        let digest = Sha256::digest(&blob);
        let fingerprint = format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest));
        for host in fields[0].split(',').filter(|h| !h.is_empty()) {
            out.push(KnownHostLine {
                host: host.to_string(),
                key_type: fields[1].to_string(),
                fingerprint: fingerprint.clone(),
                public_key_b64: key_b64.to_string(),
            });
        }
    }
    out
}

/// Returns the content of `~/.ssh/known_hosts`.
pub fn read_default() -> AppResult<String> {
    let path = dirs::home_dir()
        .ok_or_else(|| AppError::new("~/.ssh/known_hosts nicht gefunden"))?
        .join(".ssh")
        .join("known_hosts");
    match std::fs::read_to_string(&path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(AppError::new("~/.ssh/known_hosts nicht gefunden")),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Base64 of arbitrary bytes standing in for a key blob.
    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn parses_plain_and_comma_hosts() {
        let text = format!("# comment\n\nexample.com,10.0.0.1 ssh-ed25519 {BLOB}\n");
        let lines = parse(&text);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].host, "example.com");
        assert_eq!(lines[1].host, "10.0.0.1");
        assert_eq!(lines[0].key_type, "ssh-ed25519");
        assert_eq!(lines[0].public_key_b64, BLOB);
        assert!(lines[0].fingerprint.starts_with("SHA256:"));
        assert!(!lines[0].fingerprint.ends_with('='));
        assert_eq!(lines[0].fingerprint, lines[1].fingerprint);
    }

    #[test]
    fn fingerprint_is_sha256_of_blob() {
        let lines = parse(&format!("h ssh-ed25519 {BLOB}\n"));
        let blob = STANDARD.decode(BLOB).unwrap();
        let expected = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&blob))
        );
        assert_eq!(lines[0].fingerprint, expected);
    }

    #[test]
    fn revoked_and_cert_authority_skipped() {
        let text = format!(
            "@revoked host.example ssh-ed25519 {BLOB}\n@cert-authority *.example ssh-ed25519 {BLOB}\nkeep.example ssh-ed25519 {BLOB}\n"
        );
        let lines = parse(&text);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].host, "keep.example");
    }

    #[test]
    fn hashed_hosts_kept() {
        let text = format!("|1|c2FsdA==|aGFzaA== ssh-rsa {BLOB}\n");
        let lines = parse(&text);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].host, "|1|c2FsdA==|aGFzaA==");
        assert_eq!(lines[0].key_type, "ssh-rsa");
    }

    #[test]
    fn invalid_base64_and_short_lines_skipped() {
        let text = "bad ssh-ed25519 !!!notbase64!!!\nshort ssh-ed25519\n";
        assert!(parse(text).is_empty());
    }

    #[test]
    fn bracketed_port_host() {
        let lines = parse(&format!("[host.example]:2222 ssh-ed25519 {BLOB} comment here\n"));
        assert_eq!(lines[0].host, "[host.example]:2222");
    }

    #[test]
    fn empty_input() {
        assert!(parse("").is_empty());
    }
}
