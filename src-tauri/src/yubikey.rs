//! YubiKey HMAC-SHA1 challenge-response ueber das Yubico-OTP-HID-Protokoll
//! (kompatibel zu KeePassXC / ykman). Die Framing-Logik ist ueber den Trait
//! [`HidDevice`] vom realen USB-HID-Geraet getrennt, damit sie ohne Hardware testbar ist.

use std::ffi::{CStr, CString};
use std::thread;
use std::time::{Duration, Instant};

use hidapi::{DeviceInfo, HidApi};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

const YUBICO_VID: u16 = 0x1050;
const PAYLOAD_SIZE: usize = 64;
const FRAME_SIZE: usize = PAYLOAD_SIZE + 6;
const REPORT_SIZE: usize = 8;
const REPORT_DATA_SIZE: usize = 7;
const CRC_OK_RESIDUAL: u16 = 0xF0B8;
const RESP_PENDING_FLAG: u8 = 0x40;
const SLOT_WRITE_FLAG: u8 = 0x80;
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const SEQUENCE_MASK: u8 = 0x1F;
const RESET_FLAG: u8 = 0xFF;
const STATUS_OFFSET_TOUCH_LOW: usize = 5;
const STATUS_OFFSET_FLAGS: usize = 7;
const CONFIG1_VALID: u8 = 0x01;
const CONFIG2_VALID: u8 = 0x02;

const CMD_CHAL_HMAC1: u8 = 0x30;
const CMD_CHAL_HMAC2: u8 = 0x38;
const CMD_DEVICE_SERIAL: u8 = 0x10;
const HMAC_RESPONSE_LEN: usize = 20;
const SERIAL_LEN: usize = 4;

const TOUCH_TIMEOUT: Duration = Duration::from_secs(20);
/// Serien-Abfragen brauchen keine Beruehrung; kurze Zeitgrenze fuer Geraete-Probes.
const SERIAL_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Kurzes Fenster, in dem ein Leerlauf-Status (Flags 0) noch als Verarbeitung gilt, bevor "Slot leer" gemeldet wird.
const IDLE_GRACE: Duration = Duration::from_millis(500);
const PROCESSING_POLL: Duration = Duration::from_millis(20);
const TOUCH_POLL: Duration = Duration::from_millis(100);
const WRITE_READY_TRIES: usize = 50;
const WRITE_READY_POLL: Duration = Duration::from_millis(50);
/// Obergrenze fuer die Antwort: hoechstens 32 Report-Bloecke (Sequenzmaske 0x1F) zu je 7 Byte.
const MAX_RESPONSE_LEN: usize = 32 * REPORT_DATA_SIZE;

/// Informationen ueber einen angeschlossenen YubiKey.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct YubiKeyInfo {
    pub serial: u32,
    pub name: String,
    pub version: String,
    /// Konfigurierte Slots (1 und/oder 2). Ohne Angabe im Status: [1, 2].
    pub slots: Vec<u8>,
}

/// Low-level HID-Transport: 8-Byte-Feature-Reports ohne Report-ID.
pub trait HidDevice {
    fn write_report(&mut self, report: &[u8; 8]) -> AppResult<()>;
    fn read_report(&mut self) -> AppResult<[u8; 8]>;
}

/// Echter HID-Transport ueber hidapi. Feature-Reports werden mit fuehrendem Report-ID-Byte 0 gesendet.
pub struct HidApiDevice {
    dev: hidapi::HidDevice,
}

impl HidDevice for HidApiDevice {
    fn write_report(&mut self, report: &[u8; 8]) -> AppResult<()> {
        let mut buf = Zeroizing::new([0u8; REPORT_SIZE + 1]);
        buf[1..].copy_from_slice(report);
        self.dev.send_feature_report(&buf[..]).map_err(|e| hid_error(&e))
    }

    fn read_report(&mut self) -> AppResult<[u8; 8]> {
        let mut buf = Zeroizing::new([0u8; REPORT_SIZE + 1]);
        let n = self.dev.get_feature_report(&mut buf[..]).map_err(|e| hid_error(&e))?;
        if n < REPORT_SIZE + 1 {
            return Err(AppError::with_code(
                "YubiKey hat eine unvollständige Statusantwort gesendet.",
                "YUBIKEY_ERROR",
            ));
        }
        let mut out = [0u8; REPORT_SIZE];
        out.copy_from_slice(&buf[1..]);
        Ok(out)
    }
}

fn hid_error(e: &hidapi::HidError) -> AppError {
    AppError::with_code(format!("Kommunikation mit dem YubiKey fehlgeschlagen: {e}"), "YUBIKEY_ERROR")
}

fn yk_error(msg: &str) -> AppError {
    AppError::with_code(msg, "YUBIKEY_ERROR")
}

/// CRC-16 (reflektiert, Polynom 0x8408, Init 0xFFFF, ohne Final-XOR) wie ykpers/yubikit.
fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let carry = crc & 1;
            crc >>= 1;
            if carry == 1 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// Prueft eine Antwort inkl. angehaengter CRC: Rest ueber alle Bytes muss 0xF0B8 sein.
fn crc_residual_ok(data_with_crc: &[u8]) -> bool {
    crc16(data_with_crc) == CRC_OK_RESIDUAL
}

/// Baut das 70-Byte-Frame: Payload(64) || Slot(1) || CRC(2, little endian) || Fueller(3).
/// Die Frame-CRC wird roh gesendet (wie yubikit `format_frame`); nur Antworten des Schluessels sind invertiert.
fn format_frame(cmd: u8, payload: &[u8; PAYLOAD_SIZE]) -> [u8; FRAME_SIZE] {
    let mut frame = [0u8; FRAME_SIZE];
    frame[..PAYLOAD_SIZE].copy_from_slice(payload);
    frame[PAYLOAD_SIZE] = cmd;
    let crc = crc16(payload);
    frame[PAYLOAD_SIZE + 1..PAYLOAD_SIZE + 3].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// KeePassXC-kompatibles Padding: Challenge mit Bytes des Werts (64 - Laenge) auf 64 Byte auffuellen.
/// Laengere Eingaben als 64 Byte werden gekuerzt.
pub fn pad_challenge(challenge: &[u8]) -> [u8; 64] {
    let mut out = [0u8; PAYLOAD_SIZE];
    if challenge.len() >= PAYLOAD_SIZE {
        out.copy_from_slice(&challenge[..PAYLOAD_SIZE]);
        return out;
    }
    let fill = (PAYLOAD_SIZE - challenge.len()) as u8;
    out.fill(fill);
    out[..challenge.len()].copy_from_slice(challenge);
    out
}

/// Sendet ein Kommando und liefert genau `expect_len` verifizierte Datenbytes.
/// `on_touch` wird einmal aufgerufen, sobald der Schluessel auf Beruehrung wartet.
fn exchange(
    dev: &mut dyn HidDevice,
    cmd: u8,
    payload: &[u8; PAYLOAD_SIZE],
    expect_len: usize,
    on_touch: &dyn Fn(),
    timeout: Duration,
) -> AppResult<Zeroizing<Vec<u8>>> {
    let frame = Zeroizing::new(format_frame(cmd, payload));
    for seq in 0..10u8 {
        let start = usize::from(seq) * REPORT_DATA_SIZE;
        let chunk = &frame[start..start + REPORT_DATA_SIZE];
        // Nur erster und letzter Block werden immer gesendet, Null-Bloecke sonst uebersprungen.
        if seq != 0 && seq != 9 && chunk.iter().all(|&b| b == 0) {
            continue;
        }
        wait_until_writable(dev)?;
        let mut report = [0u8; REPORT_SIZE];
        report[..REPORT_DATA_SIZE].copy_from_slice(chunk);
        report[STATUS_OFFSET_FLAGS] = SLOT_WRITE_FLAG | seq;
        dev.write_report(&report)?;
    }

    let response = read_response(dev, on_touch, timeout)?;
    if response.len() < expect_len + 2 {
        return Err(yk_error("YubiKey hat eine zu kurze Antwort gesendet."));
    }
    if !crc_residual_ok(&response[..expect_len + 2]) {
        return Err(yk_error("Ungültige Prüfsumme in der Antwort des YubiKey."));
    }
    Ok(Zeroizing::new(response[..expect_len].to_vec()))
}

fn wait_until_writable(dev: &mut dyn HidDevice) -> AppResult<()> {
    for _ in 0..WRITE_READY_TRIES {
        if dev.read_report()?[STATUS_OFFSET_FLAGS] & SLOT_WRITE_FLAG == 0 {
            return Ok(());
        }
        thread::sleep(WRITE_READY_POLL);
    }
    Err(AppError::with_code(
        "YubiKey ist nicht bereit, Daten anzunehmen.",
        "YUBIKEY_TIMEOUT",
    ))
}

fn read_response(dev: &mut dyn HidDevice, on_touch: &dyn Fn(), timeout: Duration) -> AppResult<Zeroizing<Vec<u8>>> {
    let started = Instant::now();
    // Vorab mit voller Kapazitaet anlegen, damit kein Reallokieren Secret-Bytes im Heap zuruecklaesst.
    let mut response: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_LEN));
    let mut expected_seq: u8 = 0;
    let mut touch_notified = false;
    // Beginn des aktuellen Leerlauf-Status (Flags 0); wird bei jedem anderen Status zurueckgesetzt.
    let mut idle_since: Option<Instant> = None;
    let grace = IDLE_GRACE.min(timeout);

    loop {
        // Enthaelt Antwortbytes (Secret): beim Verlassen der Schleife wieder genullt.
        let report = Zeroizing::new(dev.read_report()?);
        let flags = report[STATUS_OFFSET_FLAGS];
        if flags != 0 {
            idle_since = None;
        }

        if flags & RESP_PENDING_FLAG != 0 {
            let seq = flags & SEQUENCE_MASK;
            if expected_seq == seq {
                if response.len() + REPORT_DATA_SIZE > MAX_RESPONSE_LEN {
                    return Err(yk_error("YubiKey hat eine zu lange Antwort gesendet."));
                }
                response.extend_from_slice(&report[..REPORT_DATA_SIZE]);
                expected_seq += 1;
            } else if seq == 0 {
                // Uebertragung abgeschlossen.
                reset_state(dev)?;
                return Ok(response);
            } else {
                // Veralteter Block: auf Fortschritt warten statt die Schleife ungebremst zu drehen.
                thread::sleep(PROCESSING_POLL);
            }
        } else if flags == 0 {
            if !response.is_empty() {
                return Err(yk_error("Unvollständige Antwort vom YubiKey."));
            }
            if touch_notified {
                return Err(AppError::with_code(
                    "Keine Berührung des YubiKey erkannt (Zeitüberschreitung).",
                    "YUBIKEY_TIMEOUT",
                ));
            }
            // Erster Status nach dem Senden kann noch leer sein, bevor der Schluessel das Frame verarbeitet hat.
            let idle = *idle_since.get_or_insert_with(Instant::now);
            if idle.elapsed() < grace {
                thread::sleep(PROCESSING_POLL);
            } else {
                return Err(AppError::with_code(
                    "Der gewählte Slot des YubiKey ist nicht für Challenge-Response konfiguriert.",
                    "YUBIKEY_SLOT_EMPTY",
                ));
            }
        } else if flags & RESP_TIMEOUT_WAIT_FLAG != 0 {
            if !touch_notified {
                touch_notified = true;
                on_touch();
            }
            thread::sleep(TOUCH_POLL);
        } else {
            thread::sleep(PROCESSING_POLL);
        }

        if started.elapsed() > timeout {
            let _ = reset_state(dev);
            return Err(AppError::with_code(
                "Keine Berührung des YubiKey erkannt (Zeitüberschreitung).",
                "YUBIKEY_TIMEOUT",
            ));
        }
    }
}

fn reset_state(dev: &mut dyn HidDevice) -> AppResult<()> {
    let mut report = [0u8; REPORT_SIZE];
    report[STATUS_OFFSET_FLAGS] = RESET_FLAG;
    dev.write_report(&report)
}

/// Status-Report: Bytes 1..4 Firmware-Version, 4 Programmier-Sequenz, 5..6 Touch/Konfig-Flags.
struct Status {
    version: (u8, u8, u8),
    touch_low: u8,
}

fn parse_status(report: &[u8; 8]) -> Status {
    Status {
        version: (report[1], report[2], report[3]),
        touch_low: report[STATUS_OFFSET_TOUCH_LOW],
    }
}

fn configured_slots(touch_low: u8) -> Vec<u8> {
    let mut slots = Vec::new();
    if touch_low & CONFIG1_VALID != 0 {
        slots.push(1);
    }
    if touch_low & CONFIG2_VALID != 0 {
        slots.push(2);
    }
    if slots.is_empty() {
        vec![1, 2]
    } else {
        slots
    }
}

fn read_serial(dev: &mut dyn HidDevice, timeout: Duration) -> AppResult<u32> {
    let data = exchange(dev, CMD_DEVICE_SERIAL, &[0u8; PAYLOAD_SIZE], SERIAL_LEN, &|| {}, timeout)?;
    let bytes: [u8; SERIAL_LEN] = data[..SERIAL_LEN]
        .try_into()
        .map_err(|_| yk_error("Ungültige Seriennummer-Antwort."))?;
    Ok(u32::from_be_bytes(bytes))
}

/// Fuehrt HMAC-SHA1-Challenge-Response auf einem bereits geoeffneten Geraet aus.
fn hmac_on_device(
    dev: &mut dyn HidDevice,
    slot: u8,
    challenge: &[u8; 64],
    on_touch_needed: &dyn Fn(),
    timeout: Duration,
) -> AppResult<Zeroizing<[u8; HMAC_RESPONSE_LEN]>> {
    let cmd = match slot {
        1 => CMD_CHAL_HMAC1,
        2 => CMD_CHAL_HMAC2,
        _ => return Err(yk_error("Ungültiger YubiKey-Slot (erlaubt: 1 oder 2).")),
    };
    let data = exchange(dev, cmd, challenge, HMAC_RESPONSE_LEN, on_touch_needed, timeout)?;
    let mut out = Zeroizing::new([0u8; HMAC_RESPONSE_LEN]);
    out.copy_from_slice(&data[..HMAC_RESPONSE_LEN]);
    Ok(out)
}

fn is_otp_interface(info: &DeviceInfo) -> bool {
    if info.vendor_id() != YUBICO_VID {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        info.interface_number() == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        info.usage_page() == 1 && info.usage() == 6
    }
}

/// Pfad und Produktname eines OTP-HID-Kandidaten.
fn candidate_paths(api: &HidApi) -> Vec<(CString, String)> {
    api.device_list()
        .filter(|info| is_otp_interface(info))
        .map(|info| {
            let name = info.product_string().unwrap_or("YubiKey").to_string();
            (info.path().to_owned(), name)
        })
        .collect()
}

fn open_path(api: &HidApi, path: &CStr) -> AppResult<HidApiDevice> {
    let dev = api.open_path(path).map_err(|e| hid_error(&e))?;
    Ok(HidApiDevice { dev })
}

fn new_api() -> AppResult<HidApi> {
    let api = HidApi::new().map_err(|e| hid_error(&e))?;
    // macOS oeffnet HID-Geraete standardmaessig exklusiv, das wuerde die Tastatur-Schnittstelle blockieren.
    #[cfg(target_os = "macos")]
    api.set_open_exclusive(false);
    Ok(api)
}

/// Listet alle angeschlossenen YubiKeys (Yubico-VID, OTP-HID-Schnittstelle).
/// Geraete, die sich nicht auslesen lassen, werden uebersprungen.
pub fn list() -> AppResult<Vec<YubiKeyInfo>> {
    let api = new_api()?;
    let mut keys: Vec<YubiKeyInfo> = Vec::new();
    for (path, name) in candidate_paths(&api) {
        let Ok(mut dev) = open_path(&api, &path) else {
            continue;
        };
        let Ok(status_report) = dev.read_report() else {
            continue;
        };
        let status = parse_status(&status_report);
        let Ok(serial) = read_serial(&mut dev, SERIAL_PROBE_TIMEOUT) else {
            continue;
        };
        if keys.iter().any(|k| k.serial == serial) {
            continue;
        }
        keys.push(YubiKeyInfo {
            serial,
            name,
            version: format!("{}.{}.{}", status.version.0, status.version.1, status.version.2),
            slots: configured_slots(status.touch_low),
        });
    }
    Ok(keys)
}

/// Sendet die (gepaddete) Challenge an `slot` (1 oder 2) des YubiKey mit der Seriennummer `serial`.
/// `on_touch_needed` wird aufgerufen, sobald der Schluessel auf Beruehrung wartet. Timeout: 20 s.
pub fn challenge_response(serial: u32, slot: u8, challenge: &[u8; 64], on_touch_needed: &dyn Fn()) -> AppResult<Zeroizing<[u8; 20]>> {
    if slot != 1 && slot != 2 {
        return Err(yk_error("Ungültiger YubiKey-Slot (erlaubt: 1 oder 2)."));
    }
    let api = new_api()?;
    for (path, _) in candidate_paths(&api) {
        let Ok(mut dev) = open_path(&api, &path) else {
            continue;
        };
        if read_serial(&mut dev, SERIAL_PROBE_TIMEOUT).ok() != Some(serial) {
            continue;
        }
        return hmac_on_device(&mut dev, slot, challenge, on_touch_needed, TOUCH_TIMEOUT);
    }
    Err(AppError::with_code(
        "Der YubiKey mit dieser Seriennummer ist nicht angeschlossen.",
        "YUBIKEY_NOT_FOUND",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    use std::cell::Cell;
    use std::collections::VecDeque;

    /// Software-YubiKey: parst Frames wie die Hardware, rechnet HMAC-SHA1 und liefert Reports zurueck.
    struct MockKey {
        serial: u32,
        version: (u8, u8, u8),
        slots: [Option<Vec<u8>>; 2],
        queue: VecDeque<[u8; 8]>,
        chunks: [Option<[u8; 7]>; 10],
        seen_seqs: Vec<u8>,
        touch_waits: usize,
        /// Anzahl leerer Status-Reports (Flags 0) vor der Antwort, simuliert Verarbeitungsverzoegerung.
        idle_before: usize,
        hang: bool,
        corrupt_response: bool,
    }

    impl MockKey {
        fn new(serial: u32) -> Self {
            Self {
                serial,
                version: (5, 4, 3),
                slots: [Some(b"0123456789abcdefghij".to_vec()), None],
                queue: VecDeque::new(),
                chunks: [None; 10],
                seen_seqs: Vec::new(),
                touch_waits: 0,
                idle_before: 0,
                hang: false,
                corrupt_response: false,
            }
        }

        fn respond(&mut self, cmd: u8, payload: &[u8; 64]) {
            if self.hang {
                return;
            }
            let data: Vec<u8> = match cmd {
                CMD_CHAL_HMAC1 | CMD_CHAL_HMAC2 => {
                    let idx = if cmd == CMD_CHAL_HMAC1 { 0 } else { 1 };
                    let Some(secret) = self.slots[idx].clone() else {
                        return;
                    };
                    // LT64-Semantik: abschliessende Bytes gleich dem letzten Byte werden entfernt.
                    let mut challenge = payload.to_vec();
                    let last = challenge[63];
                    while challenge.last() == Some(&last) {
                        challenge.pop();
                    }
                    let mut mac = Hmac::<Sha1>::new_from_slice(&secret).unwrap();
                    mac.update(&challenge);
                    mac.finalize().into_bytes().to_vec()
                }
                CMD_DEVICE_SERIAL => self.serial.to_be_bytes().to_vec(),
                _ => return,
            };
            debug_assert!(data.len() == HMAC_RESPONSE_LEN || data.len() == SERIAL_LEN);
            let mut resp = data.clone();
            let crc = !crc16(&data);
            resp.extend_from_slice(&crc.to_le_bytes());
            if self.corrupt_response {
                resp[0] ^= 0x01;
            }
            for _ in 0..self.idle_before {
                self.queue.push_back([0u8; 8]);
            }
            for _ in 0..self.touch_waits {
                let mut r = [0u8; 8];
                r[STATUS_OFFSET_FLAGS] = RESP_TIMEOUT_WAIT_FLAG;
                self.queue.push_back(r);
            }
            let mut padded = resp.clone();
            padded.resize(28, 0);
            for (i, c) in padded.chunks(7).enumerate() {
                let mut r = [0u8; 8];
                r[..7].copy_from_slice(c);
                r[STATUS_OFFSET_FLAGS] = RESP_PENDING_FLAG | i as u8;
                self.queue.push_back(r);
            }
            let mut end = [0u8; 8];
            end[STATUS_OFFSET_FLAGS] = RESP_PENDING_FLAG;
            self.queue.push_back(end);
        }

        fn process_frame(&mut self) {
            let mut frame = [0u8; FRAME_SIZE];
            for (i, c) in self.chunks.iter().enumerate() {
                if let Some(c) = c {
                    frame[i * 7..i * 7 + 7].copy_from_slice(c);
                }
            }
            self.chunks = [None; 10];
            let mut payload = [0u8; 64];
            payload.copy_from_slice(&frame[..64]);
            let cmd = frame[64];
            let crc = u16::from_le_bytes([frame[65], frame[66]]);
            if crc != crc16(&payload) {
                return;
            }
            self.respond(cmd, &payload);
        }
    }

    impl HidDevice for MockKey {
        fn write_report(&mut self, report: &[u8; 8]) -> AppResult<()> {
            if report[STATUS_OFFSET_FLAGS] == RESET_FLAG {
                self.queue.clear();
                self.chunks = [None; 10];
                return Ok(());
            }
            let seq = report[STATUS_OFFSET_FLAGS] & SEQUENCE_MASK;
            self.seen_seqs.push(seq);
            let mut c = [0u8; 7];
            c.copy_from_slice(&report[..7]);
            self.chunks[usize::from(seq)] = Some(c);
            if seq == 9 {
                self.process_frame();
            }
            Ok(())
        }

        fn read_report(&mut self) -> AppResult<[u8; 8]> {
            if let Some(r) = self.queue.pop_front() {
                return Ok(r);
            }
            if self.hang {
                let mut r = [0u8; 8];
                r[STATUS_OFFSET_FLAGS] = RESP_TIMEOUT_WAIT_FLAG;
                return Ok(r);
            }
            let mut r = [0u8; 8];
            r[1] = self.version.0;
            r[2] = self.version.1;
            r[3] = self.version.2;
            r[STATUS_OFFSET_TOUCH_LOW] = CONFIG1_VALID;
            Ok(r)
        }
    }

    fn hmac_ref(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }

    /// Status-Gerät, das immer denselben Report liefert und Lesezugriffe zaehlt.
    struct FixedStatusDevice {
        report: [u8; 8],
        reads: usize,
    }

    impl HidDevice for FixedStatusDevice {
        fn write_report(&mut self, _report: &[u8; 8]) -> AppResult<()> {
            Ok(())
        }

        fn read_report(&mut self) -> AppResult<[u8; 8]> {
            self.reads += 1;
            Ok(self.report)
        }
    }

    #[test]
    fn crc_check_value_and_residual() {
        // CRC-16/X-25 (IBM-SDLC) Pruefwert 0x906E aus dem crc-catalog, unabhaengig von crc16 festgelegt.
        // Roh (ohne Final-XOR) ergibt crc16 0x6F91; das Frame sendet die Roh-CRC.
        assert_eq!(crc16(b"123456789"), 0x6F91);
        assert_eq!(!crc16(b"123456789"), 0x906E);
        // Eine nach Konvention invertierte, LE angehaengte CRC ergibt konstant 0xF0B8
        for data in [&b""[..], b"a", b"hello world", &[0u8; 20][..]] {
            let mut d = data.to_vec();
            d.extend_from_slice(&(!crc16(data)).to_le_bytes());
            assert!(crc_residual_ok(&d));
        }
    }

    #[test]
    fn pad_challenge_vectors() {
        let p = pad_challenge(b"abc");
        assert_eq!(&p[..3], b"abc");
        assert!(p[3..].iter().all(|&b| b == 61));
        assert!(pad_challenge(&[]).iter().all(|&b| b == 64));
        let full = [7u8; 64];
        assert_eq!(pad_challenge(&full), full);
    }

    #[test]
    fn frame_encoding_matches_spec() {
        let mut payload = [0u8; 64];
        payload[..3].copy_from_slice(b"abc");
        let frame = format_frame(CMD_CHAL_HMAC2, &payload);
        assert_eq!(frame.len(), 70);
        assert_eq!(&frame[..64], &payload);
        assert_eq!(frame[64], 0x38);
        assert_eq!(&frame[65..67], &crc16(&payload).to_le_bytes());
        assert_eq!(&frame[67..70], &[0, 0, 0]);
    }

    #[test]
    fn zero_chunks_are_skipped() {
        let mut dev = MockKey::new(1);
        read_serial(&mut dev, SERIAL_PROBE_TIMEOUT).unwrap();
        // Seriennummer-Kommando: Payload nur Nullen, Slot-Byte 0x10 landet in Block 9.
        assert_eq!(dev.seen_seqs, vec![0, 9]);
    }

    #[test]
    fn serial_read() {
        let mut dev = MockKey::new(0x0102_0304);
        assert_eq!(read_serial(&mut dev, SERIAL_PROBE_TIMEOUT).unwrap(), 0x0102_0304);
    }

    #[test]
    fn serial_probe_on_stuck_device_returns_quickly() {
        // Geraet meldet dauerhaft "wartet auf Beruehrung": Seriennummer braucht keine Beruehrung und darf nicht 20 s haengen.
        let mut dev = FixedStatusDevice {
            report: {
                let mut r = [0u8; 8];
                r[STATUS_OFFSET_FLAGS] = RESP_TIMEOUT_WAIT_FLAG;
                r
            },
            reads: 0,
        };
        let started = Instant::now();
        let err = read_serial(&mut dev, Duration::from_millis(100)).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("YUBIKEY_TIMEOUT"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn stale_pending_sequence_does_not_busy_loop() {
        // Geraet wiederholt dauerhaft einen bereits verbrauchten Block (Seq 5, erwartet 0).
        // Ohne Pause in dieser Verzweigung wuerde die Schleife in 200 ms tausende Male laufen.
        let mut dev = FixedStatusDevice {
            report: {
                let mut r = [0u8; 8];
                r[STATUS_OFFSET_FLAGS] = RESP_PENDING_FLAG | 5;
                r
            },
            reads: 0,
        };
        let err = read_response(&mut dev, &|| {}, Duration::from_millis(200)).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("YUBIKEY_TIMEOUT"));
        assert!(dev.reads < 50, "zu viele Lesezugriffe ohne Pause: {}", dev.reads);
    }

    #[test]
    fn idle_status_before_response_is_tolerated() {
        // Die ersten Status-Reports nach dem Senden sind leer, bevor der Schluessel das Frame verarbeitet.
        let mut dev = MockKey::new(42);
        dev.idle_before = 3;
        let got = hmac_on_device(&mut dev, 1, &pad_challenge(b"abc"), &|| {}, Duration::from_secs(2)).unwrap();
        assert_eq!(&got[..], &hmac_ref(b"0123456789abcdefghij", b"abc")[..]);
    }

    #[test]
    fn hmac_slot1_roundtrip_lt64_semantics() {
        let mut dev = MockKey::new(42);
        let challenge = pad_challenge(b"abc");
        let got = hmac_on_device(&mut dev, 1, &challenge, &|| {}, Duration::from_secs(2)).unwrap();
        // Device strippt Fuell-Bytes: HMAC ueber "abc".
        assert_eq!(&got[..], &hmac_ref(b"0123456789abcdefghij", b"abc")[..]);
    }

    #[test]
    fn empty_slot_reports_slot_empty() {
        let mut dev = MockKey::new(42);
        let err = hmac_on_device(&mut dev, 2, &pad_challenge(b"x"), &|| {}, Duration::from_secs(2)).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("YUBIKEY_SLOT_EMPTY"));
    }

    #[test]
    fn touch_wait_calls_callback_once() {
        let mut dev = MockKey::new(42);
        dev.touch_waits = 3;
        let touches = Cell::new(0);
        let cb = || touches.set(touches.get() + 1);
        let got = hmac_on_device(&mut dev, 1, &pad_challenge(b"abc"), &cb, Duration::from_secs(5)).unwrap();
        assert_eq!(touches.get(), 1);
        assert_eq!(&got[..], &hmac_ref(b"0123456789abcdefghij", b"abc")[..]);
    }

    #[test]
    fn touch_never_given_times_out() {
        // hang: Frame wird ignoriert, Schluessel meldet dauerhaft "wartet auf Beruehrung".
        let mut dev = MockKey::new(42);
        dev.hang = true;
        let touches = Cell::new(0);
        let cb = || touches.set(touches.get() + 1);
        let err = hmac_on_device(&mut dev, 1, &pad_challenge(b"abc"), &cb, Duration::from_millis(250)).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("YUBIKEY_TIMEOUT"));
        assert_eq!(touches.get(), 1);
    }

    #[test]
    fn corrupted_response_is_rejected() {
        let mut dev = MockKey::new(42);
        dev.corrupt_response = true;
        let err = hmac_on_device(&mut dev, 1, &pad_challenge(b"abc"), &|| {}, Duration::from_secs(2)).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("YUBIKEY_ERROR"));
    }

    #[test]
    fn invalid_slot_rejected() {
        let mut dev = MockKey::new(42);
        assert!(hmac_on_device(&mut dev, 3, &pad_challenge(b"abc"), &|| {}, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn configured_slots_fallback() {
        assert_eq!(configured_slots(0), vec![1, 2]);
        assert_eq!(configured_slots(CONFIG2_VALID), vec![2]);
        assert_eq!(configured_slots(CONFIG1_VALID | CONFIG2_VALID), vec![1, 2]);
    }

    #[test]
    fn status_parsing() {
        let mut r = [0u8; 8];
        r[1] = 5;
        r[2] = 4;
        r[3] = 3;
        r[STATUS_OFFSET_TOUCH_LOW] = CONFIG2_VALID;
        let s = parse_status(&r);
        assert_eq!(s.version, (5, 4, 3));
        assert_eq!(configured_slots(s.touch_low), vec![2]);
    }
}
