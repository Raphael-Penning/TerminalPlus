//! PIV-Smartcards (z. B. YubiKey im PIV-Modus) über PC/SC.
//!
//! Zertifikate werden aus den PIV-Datenobjekten gelesen. Zum Entsperren wird der
//! Schlüssel auf der Karte benutzt: ECDH (GENERAL AUTHENTICATE, Tag 0x85) oder
//! RSA-Entschlüsselung (GENERAL AUTHENTICATE, Tag 0x81). Die PIN wird in derselben
//! Transaktion direkt vor der Operation geprüft. Die Karte bleibt dabei ohne Berührung
//! nur für den Vorgang freigeschaltet.

use p256::elliptic_curve::sec1::FromEncodedPoint;
use pcsc::{Context, Protocols, Scope, ShareMode};
use zeroize::{Zeroize, Zeroizing};

use crate::certkey::{self, CertSummary, RecipientCert, RecipientKey, Wrapped};
use crate::error::{AppError, AppResult};

const PIV_AID: [u8; 9] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00];
const ALG_RSA2048: u8 = 0x07;
const ALG_RSA3072: u8 = 0x05;
const ALG_RSA4096: u8 = 0x16;
const ALG_ECCP256: u8 = 0x11;
const ALG_ECCP384: u8 = 0x14;
const MAX_PIN_LEN: usize = 8;
/// Upper bounds for GET RESPONSE chaining, so a hostile or broken reader cannot loop or grow memory forever.
const MAX_GET_RESPONSE_ROUNDS: usize = 256;
const MAX_RESPONSE_LEN: usize = 64 * 1024;

/// Byte-level transport to a PIV application. `transmit` returns the response data followed by SW1 SW2.
pub trait Transport {
    fn transmit(&mut self, apdu: &[u8]) -> AppResult<Vec<u8>>;
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardCert {
    pub reader: String,
    /// Hex slot name: "9d", "9a", "9c", "9e", "82".."95".
    pub slot: String,
    pub cert: CertSummary,
    #[serde(skip)]
    pub spki_der: Vec<u8>,
}

fn unavailable(msg: &str) -> AppError {
    AppError::with_code(msg, "PIV_UNAVAILABLE")
}

fn pcsc_error(e: pcsc::Error) -> AppError {
    AppError::with_code(format!("Smartcard-Fehler: {e}"), "PIV_UNAVAILABLE")
}

/// Object tag (5F C1 xx) for a PIV key slot, or None for other slots.
fn slot_object(slot: u8) -> Option<[u8; 3]> {
    match slot {
        0x9D => Some([0x5F, 0xC1, 0x0B]),
        0x9A => Some([0x5F, 0xC1, 0x05]),
        0x9C => Some([0x5F, 0xC1, 0x0A]),
        0x9E => Some([0x5F, 0xC1, 0x01]),
        0x82..=0x95 => Some([0x5F, 0xC1, 0x0D + (slot - 0x82)]),
        _ => None,
    }
}

/// Slots in read order: 9D first, then 9A, 9C, 9E, then the retired key-management slots 82..95.
fn slot_order() -> Vec<u8> {
    let mut v = vec![0x9D, 0x9A, 0x9C, 0x9E];
    v.extend(0x82..=0x95u8);
    v
}

fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], with_le: bool) -> Vec<u8> {
    let mut out = vec![cla, ins, p1, p2];
    if !data.is_empty() {
        out.push(data.len() as u8);
        out.extend_from_slice(data);
    }
    if with_le {
        out.push(0x00);
    }
    out
}

/// Splits a raw response into data and status word.
fn split_sw(resp: &[u8]) -> AppResult<(&[u8], u16)> {
    if resp.len() < 2 {
        return Err(unavailable("Ungültige Antwort der Smartcard."));
    }
    let (data, sw) = resp.split_at(resp.len() - 2);
    Ok((data, u16::from_be_bytes([sw[0], sw[1]])))
}

fn response_too_long() -> AppError {
    unavailable("Die Smartcard liefert eine ungewöhnlich lange Antwort.")
}

/// Sends one command and follows 61xx GET RESPONSE chaining, with bounded rounds and total length.
fn command(t: &mut dyn Transport, cmd: &[u8]) -> AppResult<(Vec<u8>, u16)> {
    let resp = t.transmit(cmd)?;
    let (data, mut sw) = split_sw(&resp)?;
    let mut out = data.to_vec();
    let mut rounds = 0usize;
    while sw >> 8 == 0x61 {
        rounds += 1;
        if rounds > MAX_GET_RESPONSE_ROUNDS || out.len() > MAX_RESPONSE_LEN {
            return Err(response_too_long());
        }
        let le = (sw & 0xFF) as u8;
        let resp = t.transmit(&[0x00, 0xC0, 0x00, 0x00, le])?;
        let (data, next) = split_sw(&resp)?;
        out.extend_from_slice(data);
        sw = next;
    }
    if out.len() > MAX_RESPONSE_LEN {
        return Err(response_too_long());
    }
    Ok((out, sw))
}

/// Sends a long command in chunks (CLA 0x10 for all but the last) and returns the final response.
fn command_chained(t: &mut dyn Transport, ins: u8, p1: u8, p2: u8, data: &[u8]) -> AppResult<(Vec<u8>, u16)> {
    let chunks: Vec<&[u8]> = data.chunks(255).collect();
    let last = chunks.len().saturating_sub(1);
    for (i, chunk) in chunks.iter().enumerate() {
        if i == last {
            return command(t, &apdu(0x00, ins, p1, p2, chunk, true));
        }
        let (_, sw) = command(t, &apdu(0x10, ins, p1, p2, chunk, false))?;
        if sw != 0x9000 {
            return Err(unavailable("Die Smartcard hat den Befehl abgelehnt."));
        }
    }
    command(t, &apdu(0x00, ins, p1, p2, &[], true))
}

fn select_piv(t: &mut dyn Transport) -> AppResult<bool> {
    let (_, sw) = command(t, &apdu(0x00, 0xA4, 0x04, 0x00, &PIV_AID, true))?;
    Ok(sw == 0x9000)
}

/// Reads a BER-TLV length; returns (length, bytes consumed).
fn ber_len(data: &[u8]) -> AppResult<(usize, usize)> {
    let bad = || unavailable("Ungültige TLV-Daten auf der Smartcard.");
    let first = *data.first().ok_or_else(bad)?;
    match first {
        0x00..=0x7F => Ok((first as usize, 1)),
        0x81 => Ok((*data.get(1).ok_or_else(bad)? as usize, 2)),
        0x82 => {
            let b = data.get(1..3).ok_or_else(bad)?;
            Ok((u16::from_be_bytes([b[0], b[1]]) as usize, 3))
        }
        0x83 => {
            let b = data.get(1..4).ok_or_else(bad)?;
            Ok((((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize, 4))
        }
        _ => Err(bad()),
    }
}

/// Parses one TLV with a single-byte tag. Returns (tag, value, rest).
fn tlv(data: &[u8]) -> AppResult<(u8, &[u8], &[u8])> {
    let tag = *data.first().ok_or_else(|| unavailable("Ungültige TLV-Daten auf der Smartcard."))?;
    let (len, used) = ber_len(&data[1..])?;
    let start = 1 + used;
    let end = start
        .checked_add(len)
        .ok_or_else(|| unavailable("Ungültige TLV-Daten auf der Smartcard."))?;
    if end > data.len() {
        return Err(unavailable("Ungültige TLV-Daten auf der Smartcard."));
    }
    Ok((tag, &data[start..end], &data[end..]))
}

/// Encodes a single-byte-tag TLV with BER length.
fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n <= 0xFF {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, (n & 0xFF) as u8]);
    }
    out.extend_from_slice(value);
    out
}

/// GET DATA for a PIV object. `Ok(None)` if the object is empty (6A82).
fn get_object(t: &mut dyn Transport, object: &[u8; 3]) -> AppResult<Option<Vec<u8>>> {
    let req = [0x5C, object.len() as u8, object[0], object[1], object[2]];
    let (data, sw) = command(t, &apdu(0x00, 0xCB, 0x3F, 0xFF, &req, true))?;
    // 6A82 (file not found) and any other status mean the object is empty.
    Ok((sw == 0x9000).then_some(data))
}

/// Certificate from a PIV cert object (tag 0x53 -> 0x70 cert, 0x71 CertInfo). Compressed certificates are skipped.
fn cert_from_object(object: &[u8]) -> AppResult<Option<Vec<u8>>> {
    let (tag, body, _) = tlv(object)?;
    if tag != 0x53 {
        return Err(unavailable("Unerwartetes Datenobjekt auf der Smartcard."));
    }
    let (tag, cert, mut rest) = tlv(body)?;
    if tag != 0x70 {
        return Err(unavailable("Unerwartetes Datenobjekt auf der Smartcard."));
    }
    let mut compressed = false;
    while !rest.is_empty() {
        let (t, v, r) = tlv(rest)?;
        if t == 0x71 {
            compressed = v.first().is_some_and(|b| b & 0x01 != 0);
        }
        rest = r;
    }
    if compressed {
        return Ok(None);
    }
    Ok(Some(cert.to_vec()))
}

/// Lists the certificates on one card (already selected PIV application).
fn read_card_certs(t: &mut dyn Transport, reader: &str) -> AppResult<Vec<CardCert>> {
    let mut out = Vec::new();
    for slot in slot_order() {
        let Some(object) = slot_object(slot) else { continue };
        let Some(data) = get_object(t, &object)? else { continue };
        let Some(der) = cert_from_object(&data).ok().flatten() else {
            continue;
        };
        let Ok(rc) = certkey::load_recipient(&der) else { continue };
        out.push(CardCert {
            reader: reader.to_string(),
            slot: format!("{slot:02x}"),
            cert: rc.summary,
            spki_der: rc.spki_der,
        });
    }
    Ok(out)
}

fn card_cert_for_slot(t: &mut dyn Transport, slot: u8) -> AppResult<Option<RecipientCert>> {
    let Some(object) = slot_object(slot) else { return Ok(None) };
    let Some(data) = get_object(t, &object)? else { return Ok(None) };
    let Some(der) = cert_from_object(&data).ok().flatten() else {
        return Ok(None);
    };
    Ok(certkey::load_recipient(&der).ok())
}

/// PIV algorithm reference for an RSA modulus of `key_bytes` bytes; 0 if the card does not offer it.
fn rsa_alg_ref(key_bytes: usize) -> u8 {
    match key_bytes {
        256 => ALG_RSA2048,
        384 => ALG_RSA3072,
        512 => ALG_RSA4096,
        _ => 0,
    }
}

fn alg_ref(recipient: &RecipientKey) -> AppResult<u8> {
    let alg = match recipient {
        RecipientKey::Rsa(k) => rsa_alg_ref(rsa::traits::PublicKeyParts::size(k)),
        RecipientKey::P256(_) => ALG_ECCP256,
        RecipientKey::P384(_) => ALG_ECCP384,
    };
    if alg == 0 {
        return Err(AppError::with_code(
            "Diese Schlüsselgröße wird von der Smartcard nicht unterstützt.",
            "CERT_UNSUPPORTED",
        ));
    }
    Ok(alg)
}

/// Checks the wrapped envelope and the card algorithm before the PIN is sent, so a bad input never costs a PIN try.
fn check_envelope(recipient: &RecipientKey, envelope: &[u8]) -> AppResult<u8> {
    let alg = alg_ref(recipient)?;
    let bad_envelope = || AppError::with_code("Der Umschlag ist für diesen Schlüssel ungültig.", "CERT_UNWRAP_FAILED");
    match recipient {
        RecipientKey::Rsa(k) => {
            if envelope.len() != rsa::traits::PublicKeyParts::size(k) {
                return Err(bad_envelope());
            }
        }
        RecipientKey::P256(_) => {
            // The point is sent to the card's private key: only accept a valid uncompressed point on the curve.
            if envelope.len() != 65 || envelope[0] != 0x04 {
                return Err(bad_envelope());
            }
            let enc = p256::EncodedPoint::from_bytes(envelope).map_err(|_| bad_envelope())?;
            let pk: Option<p256::PublicKey> = p256::PublicKey::from_encoded_point(&enc).into();
            pk.ok_or_else(bad_envelope)?;
        }
        RecipientKey::P384(_) => {
            if envelope.len() != 97 || envelope[0] != 0x04 {
                return Err(bad_envelope());
            }
            let enc = p384::EncodedPoint::from_bytes(envelope).map_err(|_| bad_envelope())?;
            let pk: Option<p384::PublicKey> = p384::PublicKey::from_encoded_point(&enc).into();
            pk.ok_or_else(bad_envelope)?;
        }
    }
    Ok(alg)
}

fn verify_pin(t: &mut dyn Transport, pin: &str) -> AppResult<()> {
    let mut padded = Zeroizing::new([0xFFu8; MAX_PIN_LEN]);
    padded[..pin.len()].copy_from_slice(pin.as_bytes());
    let cmd = Zeroizing::new(apdu(0x00, 0x20, 0x00, 0x80, padded.as_slice(), false));
    let (_, sw) = command(t, &cmd)?;
    match sw {
        0x9000 => Ok(()),
        0x6983 => Err(AppError::with_code("Die PIV-PIN ist gesperrt.", "PIV_PIN_BLOCKED")),
        s if s >> 4 == 0x63C => {
            let remaining = s & 0x0F;
            if remaining == 0 {
                return Err(AppError::with_code("Die PIV-PIN ist gesperrt.", "PIV_PIN_BLOCKED"));
            }
            Err(AppError::with_code(
                format!("Falsche PIN, noch {remaining} Versuche."),
                "PIV_BAD_PIN",
            ))
        }
        _ => Err(unavailable("Die Smartcard hat die PIN-Prüfung abgelehnt.")),
    }
}

/// Builds the GENERAL AUTHENTICATE data for ECDH (tag 0x85) or RSA decryption (tag 0x81).
fn general_auth_data(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut inner = vec![0x82, 0x00];
    inner.extend(encode_tlv(tag, payload));
    encode_tlv(0x7C, &inner)
}

/// Extracts the 0x82 response value from a GENERAL AUTHENTICATE response (tag 0x7C).
fn general_auth_result(resp: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
    let bad = || unavailable("Ungültige Antwort der Smartcard.");
    let (tag, body, _) = tlv(resp).map_err(|_| bad())?;
    if tag != 0x7C {
        return Err(bad());
    }
    let (tag, value, _) = tlv(body).map_err(|_| bad())?;
    if tag != 0x82 {
        return Err(bad());
    }
    Ok(Zeroizing::new(value.to_vec()))
}

/// Recovers F on one card that holds the key of `recipient_fingerprint`. `Ok(None)` if this card does not have it.
fn unwrap_on_transport(
    t: &mut dyn Transport,
    recipient_fingerprint: &str,
    pin: &str,
    w: &Wrapped,
) -> AppResult<Option<Zeroizing<[u8; 32]>>> {
    if !select_piv(t)? {
        return Ok(None);
    }
    let want = recipient_fingerprint.to_ascii_lowercase();
    let mut found = None;
    for slot in slot_order() {
        if let Some(rc) = card_cert_for_slot(t, slot)? {
            if rc.summary.fingerprint == want {
                found = Some((slot, rc));
                break;
            }
        }
    }
    let Some((slot, rc)) = found else { return Ok(None) };

    let mismatch = || AppError::with_code("Die Karte passt nicht zu diesem Umschlag.", "PIV_NOT_FOUND");
    match (&rc.key, w.alg.as_str()) {
        (RecipientKey::Rsa(_), "rsa-oaep-sha256") => {}
        (RecipientKey::P256(_), "ecdh-p256-hkdf-sha256") => {}
        (RecipientKey::P384(_), "ecdh-p384-hkdf-sha256") => {}
        _ => return Err(mismatch()),
    }

    let alg = check_envelope(&rc.key, &w.data)?;
    verify_pin(t, pin)?;

    let data = match &rc.key {
        RecipientKey::Rsa(_) => general_auth_data(0x81, &w.data),
        RecipientKey::P256(_) | RecipientKey::P384(_) => general_auth_data(0x85, &w.data),
    };
    let (resp, sw) = command_chained(t, 0x87, alg, slot, &data)?;
    let resp = Zeroizing::new(resp);
    if sw != 0x9000 {
        return Err(unavailable("Die Smartcard hat die Entschlüsselung abgelehnt."));
    }
    let result = general_auth_result(&resp)?;
    match &rc.key {
        RecipientKey::Rsa(k) => {
            let key_bytes = rsa::traits::PublicKeyParts::size(k);
            let f = certkey::rsa_oaep_decode(&result, key_bytes)?;
            Ok(Some(f))
        }
        RecipientKey::P256(_) | RecipientKey::P384(_) => {
            let field_len = if matches!(rc.key, RecipientKey::P256(_)) { 32 } else { 48 };
            if result.len() != field_len {
                return Err(unavailable("Ungültige Antwort der Smartcard."));
            }
            let f = certkey::ecdh_secret_to_f(&result, &w.data, &rc.summary.fingerprint);
            Ok(Some(f))
        }
    }
}

/// PC/SC transport bound to one open card transaction.
struct PcscTransport<'a> {
    card: &'a pcsc::Card,
    buf: Vec<u8>,
}

impl Drop for PcscTransport<'_> {
    fn drop(&mut self) {
        // The receive buffer may hold a shared secret from the last operation.
        self.buf.zeroize();
    }
}

impl Transport for PcscTransport<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> AppResult<Vec<u8>> {
        let resp = self.card.transmit(apdu, &mut self.buf).map_err(pcsc_error)?;
        Ok(resp.to_vec())
    }
}

fn reader_names(ctx: &Context) -> AppResult<Option<Vec<std::ffi::CString>>> {
    match ctx.list_readers_owned() {
        Ok(r) => Ok(Some(r)),
        Err(pcsc::Error::NoReadersAvailable) | Err(pcsc::Error::NoService) | Err(pcsc::Error::ServiceStopped) => Ok(None),
        Err(e) => Err(pcsc_error(e)),
    }
}

fn establish() -> AppResult<Option<Context>> {
    match Context::establish(Scope::User) {
        Ok(c) => Ok(Some(c)),
        Err(pcsc::Error::NoService) | Err(pcsc::Error::ServiceStopped) => Ok(None),
        Err(e) => Err(pcsc_error(e)),
    }
}

/// Runs `f` on every reader that holds a card. Cards that are absent, removed or unresponsive are skipped.
fn for_each_card<T>(mut f: impl FnMut(&str, &mut dyn Transport) -> AppResult<Option<T>>) -> AppResult<Option<T>> {
    let Some(ctx) = establish()? else { return Ok(None) };
    let Some(readers) = reader_names(&ctx)? else { return Ok(None) };
    for reader in readers {
        let name = reader.to_string_lossy().into_owned();
        let mut card = match ctx.connect(&reader, ShareMode::Shared, Protocols::ANY) {
            Ok(c) => c,
            Err(
                pcsc::Error::NoSmartcard
                | pcsc::Error::RemovedCard
                | pcsc::Error::UnresponsiveCard
                | pcsc::Error::UnpoweredCard
                | pcsc::Error::ResetCard,
            ) => continue,
            Err(e) => return Err(pcsc_error(e)),
        };
        let tx = match card.transaction() {
            Ok(tx) => tx,
            Err(
                pcsc::Error::NoSmartcard
                | pcsc::Error::RemovedCard
                | pcsc::Error::UnresponsiveCard
                | pcsc::Error::UnpoweredCard
                | pcsc::Error::ResetCard,
            ) => continue,
            Err(e) => return Err(pcsc_error(e)),
        };
        let mut t = PcscTransport {
            card: &tx,
            buf: vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED],
        };
        if let Some(v) = f(&name, &mut t)? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

/// Lists certificates on all inserted PIV cards (all readers).
/// Slots read: 9D first, then 9A, 9C, 9E, then the retired slots 82..95. Empty slots are skipped.
/// No PC/SC service or no reader gives an empty list; other PC/SC errors are returned.
pub fn list_certificates() -> AppResult<Vec<CardCert>> {
    let mut all: Vec<CardCert> = Vec::new();
    let _: Option<()> = for_each_card(|reader, t| {
        if select_piv(t)? {
            all.extend(read_card_certs(t, reader)?);
        }
        Ok(None)
    })?;
    Ok(all)
}

/// Finds the card and slot whose certificate fingerprint matches, verifies the PIN, and recovers F.
pub fn unwrap_with_card(recipient_fingerprint: &str, pin: &str, w: &Wrapped) -> AppResult<Zeroizing<[u8; 32]>> {
    if pin.is_empty() || pin.len() > MAX_PIN_LEN || !pin.is_ascii() {
        return Err(AppError::with_code(
            "Die PIN muss aus 1 bis 8 ASCII-Zeichen bestehen.",
            "PIV_BAD_PIN",
        ));
    }
    let result = for_each_card(|_, t| unwrap_on_transport(t, recipient_fingerprint, pin, w))?;
    result.ok_or_else(|| AppError::with_code("Keine passende Smartcard gefunden.", "PIV_NOT_FOUND"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certkey::fixtures::*;

    use rsa::traits::{PrivateKeyParts, PublicKeyParts};

    /// Software PIV card: P-256 key in slot 9A, RSA-2048 key in slot 9D, PIN "123456".
    struct MockCard {
        rsa: rsa::RsaPrivateKey,
        p256: p256::SecretKey,
        p256_cert: Vec<u8>,
        rsa_cert: Vec<u8>,
        pin: Vec<u8>,
        retries: u8,
        verified: bool,
        pending: Vec<u8>,
        chain: Vec<u8>,
        selected: bool,
        /// Returns a short shared secret from ECDH, to test the response length check.
        truncate_ecdh: bool,
        /// Serves a malformed certificate object in slot 9A.
        corrupt_p256: bool,
    }

    fn cert_der(pem_text: &str) -> Vec<u8> {
        let text = pem_text.trim();
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(body).unwrap()
    }

    impl MockCard {
        fn new() -> Self {
            let rsa = {
                use pkcs8::DecodePrivateKey;
                rsa::RsaPrivateKey::from_pkcs8_der(&cert_der(RSA_KEY)).unwrap()
            };
            let p256 = {
                use pkcs8::DecodePrivateKey;
                p256::SecretKey::from_pkcs8_der(&cert_der(P256_KEY)).unwrap()
            };
            MockCard {
                rsa,
                p256,
                p256_cert: cert_der(P256_CERT),
                rsa_cert: cert_der(RSA_CERT),
                pin: b"123456".to_vec(),
                retries: 3,
                verified: false,
                pending: Vec::new(),
                chain: Vec::new(),
                selected: false,
                truncate_ecdh: false,
                corrupt_p256: false,
            }
        }

        fn ok(data: &[u8]) -> Vec<u8> {
            let mut v = data.to_vec();
            v.extend_from_slice(&[0x90, 0x00]);
            v
        }

        fn status(sw: u16) -> Vec<u8> {
            sw.to_be_bytes().to_vec()
        }

        /// Stores a response and returns the first chunk with 61xx if more data is pending.
        fn respond(&mut self, data: Vec<u8>) -> Vec<u8> {
            if data.len() <= 256 {
                return Self::ok(&data);
            }
            self.pending = data;
            self.next_chunk()
        }

        fn next_chunk(&mut self) -> Vec<u8> {
            let n = self.pending.len().min(256);
            let chunk: Vec<u8> = self.pending.drain(..n).collect();
            let mut v = chunk;
            let remaining = self.pending.len();
            if remaining == 0 {
                v.extend_from_slice(&[0x90, 0x00]);
            } else {
                v.extend_from_slice(&[0x61, remaining.min(255) as u8]);
            }
            v
        }

        fn cert_object(&self, object: &[u8]) -> Option<Vec<u8>> {
            let cert = if object == [0x5F, 0xC1, 0x0B] {
                &self.rsa_cert
            } else if object == [0x5F, 0xC1, 0x05] {
                if self.corrupt_p256 {
                    return Some(vec![0x53, 0x05, 0x70, 0x09, 0x01]);
                }
                &self.p256_cert
            } else {
                return None;
            };
            let mut inner = encode_tlv(0x70, cert);
            inner.extend(encode_tlv(0x71, &[0x00]));
            inner.extend(encode_tlv(0xFE, &[]));
            Some(encode_tlv(0x53, &inner))
        }
    }

    impl Transport for MockCard {
        fn transmit(&mut self, cmd: &[u8]) -> AppResult<Vec<u8>> {
            let (cla, ins, p1, p2) = (cmd[0], cmd[1], cmd[2], cmd[3]);
            let body = &cmd[4..];
            if ins == 0xC0 {
                // GET RESPONSE carries only Le.
                return Ok(self.next_chunk());
            }
            // Lc / data (case 3/4) when present.
            let data: &[u8] = if body.is_empty() {
                &[]
            } else {
                let lc = body[0] as usize;
                &body[1..1 + lc]
            };
            // Command chaining: buffer until the last chunk arrives.
            if cla == 0x10 {
                self.chain.extend_from_slice(data);
                return Ok(Self::ok(&[]));
            }
            let full: Vec<u8> = if self.chain.is_empty() {
                data.to_vec()
            } else {
                let mut c = std::mem::take(&mut self.chain);
                c.extend_from_slice(data);
                c
            };

            match (ins, p1, p2) {
                (0xA4, 0x04, 0x00) => {
                    self.selected = full == PIV_AID;
                    if self.selected {
                        Ok(Self::ok(&[]))
                    } else {
                        Ok(Self::status(0x6A82))
                    }
                }
                (0xCB, 0x3F, 0xFF) => {
                    let object = &full[2..5];
                    match self.cert_object(object) {
                        Some(obj) => Ok(self.respond(obj).to_vec()),
                        None => Ok(Self::status(0x6A82)),
                    }
                }
                (0x20, 0x00, 0x80) => {
                    if self.retries == 0 {
                        return Ok(Self::status(0x6983));
                    }
                    if full.len() == 8 && full[..6] == self.pin[..] && full[6..] == [0xFF, 0xFF] {
                        self.retries = 3;
                        self.verified = true;
                        Ok(Self::status(0x9000))
                    } else {
                        self.retries -= 1;
                        self.verified = false;
                        if self.retries == 0 {
                            Ok(Self::status(0x6983))
                        } else {
                            Ok(Self::status(0x63C0 | self.retries as u16))
                        }
                    }
                }
                (0x87, alg, key) => {
                    if !self.verified {
                        return Ok(Self::status(0x6982));
                    }
                    self.verified = false;
                    // 7C { 82 00, 81|85 <payload> }
                    let (tag, outer, _) = tlv(&full).unwrap();
                    assert_eq!(tag, 0x7C);
                    let (t1, _, rest) = tlv(outer).unwrap();
                    assert_eq!(t1, 0x82);
                    let (t2, payload, _) = tlv(rest).unwrap();
                    let result = match (alg, key, t2) {
                        (ALG_RSA2048, 0x9D, 0x81) => {
                            let c = rsa::BigUint::from_bytes_be(payload);
                            let m = c.modpow(self.rsa.d(), self.rsa.n()).to_bytes_be();
                            let mut block = vec![0u8; 256];
                            block[256 - m.len()..].copy_from_slice(&m);
                            block
                        }
                        (ALG_ECCP256, 0x9A, 0x85) => {
                            let peer = p256::PublicKey::from_sec1_bytes(payload).unwrap();
                            let shared = p256::ecdh::diffie_hellman(self.p256.to_nonzero_scalar(), peer.as_affine());
                            let mut secret = shared.raw_secret_bytes().to_vec();
                            if self.truncate_ecdh {
                                secret.truncate(31);
                            }
                            secret
                        }
                        _ => return Ok(Self::status(0x6A80)),
                    };
                    Ok(self.respond(encode_tlv(0x7C, &encode_tlv(0x82, &result))).to_vec())
                }
                _ => Ok(Self::status(0x6D00)),
            }
        }
    }

    fn wrapped_for(cert: &str) -> (RecipientCert, Zeroizing<[u8; 32]>, Wrapped) {
        let rc = certkey::load_recipient(&cert_der(cert)).unwrap();
        let (f, w) = certkey::wrap_secret(&rc).unwrap();
        (rc, f, w)
    }

    #[test]
    fn lists_certificates_in_slot_order() {
        let mut card = MockCard::new();
        assert!(select_piv(&mut card).unwrap());
        let certs = read_card_certs(&mut card, "Mock Reader").unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].slot, "9d");
        assert_eq!(certs[1].slot, "9a");
        assert_eq!(certs[0].cert.algorithm, "RSA-2048");
        assert_eq!(certs[1].cert.algorithm, "EC P-256");
        assert_eq!(certs[0].reader, "Mock Reader");
        assert!(!certs[0].spki_der.is_empty());
    }

    #[test]
    fn ecdh_unwrap_via_card() {
        let (rc, f, w) = wrapped_for(P256_CERT);
        let mut card = MockCard::new();
        let got = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "123456", &w)
            .unwrap()
            .unwrap();
        assert_eq!(*got, *f);
    }

    #[test]
    fn rsa_unwrap_via_card() {
        let (rc, f, w) = wrapped_for(RSA_CERT);
        let mut card = MockCard::new();
        let got = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "123456", &w)
            .unwrap()
            .unwrap();
        assert_eq!(*got, *f);
    }

    #[test]
    fn unknown_fingerprint_is_not_found() {
        let (_, _, w) = wrapped_for(RSA_CERT);
        let mut card = MockCard::new();
        let got = unwrap_on_transport(&mut card, &"0".repeat(64), "123456", &w).unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn wrong_pin_reports_remaining_tries() {
        let (rc, _, w) = wrapped_for(RSA_CERT);
        let mut card = MockCard::new();
        let err = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "000000", &w).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("PIV_BAD_PIN"));
        assert!(err.message.contains("noch 2 Versuche"), "{}", err.message);
    }

    #[test]
    fn blocked_pin_reports_blocked() {
        let (rc, _, w) = wrapped_for(RSA_CERT);
        let mut card = MockCard::new();
        for _ in 0..2 {
            let e = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "000000", &w).unwrap_err();
            assert_eq!(e.code.as_deref(), Some("PIV_BAD_PIN"));
        }
        let e = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "000000", &w).unwrap_err();
        assert_eq!(e.code.as_deref(), Some("PIV_PIN_BLOCKED"));
        let e = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "123456", &w).unwrap_err();
        assert_eq!(e.code.as_deref(), Some("PIV_PIN_BLOCKED"));
    }

    #[test]
    fn pin_length_checked_locally() {
        let (_, _, w) = wrapped_for(RSA_CERT);
        assert_eq!(unwrap_with_card("00", "", &w).unwrap_err().code.as_deref(), Some("PIV_BAD_PIN"));
        assert_eq!(
            unwrap_with_card("00", "123456789", &w).unwrap_err().code.as_deref(),
            Some("PIV_BAD_PIN")
        );
    }

    #[test]
    fn ber_lengths() {
        assert_eq!(ber_len(&[0x7F]).unwrap(), (127, 1));
        assert_eq!(ber_len(&[0x81, 0xC8]).unwrap(), (200, 2));
        assert_eq!(ber_len(&[0x82, 0x01, 0x00]).unwrap(), (256, 3));
        assert_eq!(ber_len(&[0x83, 0x01, 0x00, 0x00]).unwrap(), (65536, 4));
        let enc = encode_tlv(0x7C, &vec![0u8; 300]);
        assert_eq!(&enc[..4], &[0x7C, 0x82, 0x01, 0x2C]);
    }

    #[test]
    fn long_response_uses_61xx_chaining() {
        let mut card = MockCard::new();
        select_piv(&mut card).unwrap();
        let obj = get_object(&mut card, &[0x5F, 0xC1, 0x0B]).unwrap().unwrap();
        let der = cert_from_object(&obj).unwrap().unwrap();
        assert_eq!(der, cert_der(RSA_CERT));
        assert!(der.len() > 256);
    }

    #[test]
    fn rsa_public_key_size_matches_alg_ref() {
        let rc = certkey::load_recipient(&cert_der(RSA_CERT)).unwrap();
        assert_eq!(alg_ref(&rc.key).unwrap(), ALG_RSA2048);
        if let RecipientKey::Rsa(k) = &rc.key {
            assert_eq!(k.size(), 256);
        }
    }

    #[test]
    fn invalid_ecdh_point_rejected_before_pin() {
        let (rc, _, mut w) = wrapped_for(P256_CERT);
        // Flipping the last byte (inside y) almost surely leaves the curve; the card must never see it.
        let last = w.data.len() - 1;
        w.data[last] ^= 0x01;
        let mut card = MockCard::new();
        let err = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "123456", &w).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("CERT_UNWRAP_FAILED"));
        assert_eq!(card.retries, 3, "no PIN attempt was made");
        assert!(!card.verified);
    }

    #[test]
    fn short_ecdh_response_is_unavailable() {
        let (rc, _, w) = wrapped_for(P256_CERT);
        let mut card = MockCard::new();
        card.truncate_ecdh = true;
        let err = unwrap_on_transport(&mut card, &rc.summary.fingerprint, "123456", &w).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("PIV_UNAVAILABLE"));
    }

    #[test]
    fn unsupported_rsa_size_rejected_before_pin() {
        // A 2050-bit modulus (257 bytes): valid for RsaPublicKey::new, not offered by PIV.
        let n = (rsa::BigUint::from(1u8) << 2049usize) + rsa::BigUint::from(1u8);
        let pk = rsa::RsaPublicKey::new(n, rsa::BigUint::from(65537u32)).unwrap();
        assert_eq!(rsa_alg_ref(pk.size()), 0);
        let err = check_envelope(&RecipientKey::Rsa(pk), &[0u8; 257]).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("CERT_UNSUPPORTED"));
    }

    #[test]
    fn malformed_cert_object_does_not_block_listing() {
        let mut card = MockCard::new();
        card.corrupt_p256 = true;
        assert!(select_piv(&mut card).unwrap());
        let certs = read_card_certs(&mut card, "Mock Reader").unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].slot, "9d");
    }

    /// Answers every GET RESPONSE with a full chunk and 61xx, forever.
    struct Endless {
        count: usize,
    }

    impl Transport for Endless {
        fn transmit(&mut self, _apdu: &[u8]) -> AppResult<Vec<u8>> {
            self.count += 1;
            let mut v = vec![0xAA; 255];
            v.extend_from_slice(&[0x61, 0xFF]);
            Ok(v)
        }
    }

    #[test]
    fn endless_get_response_is_bounded() {
        let mut t = Endless { count: 0 };
        let err = command(&mut t, &[0x00, 0xCB, 0x3F, 0xFF]).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("PIV_UNAVAILABLE"));
        assert!(t.count <= MAX_GET_RESPONSE_ROUNDS + 1, "{}", t.count);
    }
}
