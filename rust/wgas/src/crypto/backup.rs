//! Sicherungsdatei `WGASBK01` (`BackupAddEntry`, `BackupEncrypt`, `BackupDecrypt` in src/common.cpp):
//! Magic (8) | Iterationen u32 | Salz (16) | Nonce (12) | AES-256-GCM(Container) | Pruefwert (16). Schluessel aus dem
//! Passwort mit PBKDF2-HMAC-SHA256; Magic und Iterationen sind mit authentifiziert.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::cng::{self, CngError, Prf};
use crate::win::Secret;
use wgas_core::backup::{
    BackupEntryC, K_BACKUP_CONFIG, K_BACKUP_MAX_ENTRIES, K_BACKUP_NAME_MAX, K_BACKUP_TUNNEL, K_MAX_CONFIG_BYTES,
    K_MAX_TUNNEL_BYTES, backup_parse,
};
use wgas_core::validate::is_valid_tunnel_name;
use windows_sys::Win32::Foundation::{
    ERROR_BAD_FORMAT, ERROR_DECRYPTION_FAILED, ERROR_ENCRYPTION_FAILED, ERROR_FILE_TOO_LARGE, ERROR_INVALID_PARAMETER,
    ERROR_INVALID_PASSWORD,
};

const MAGIC: &[u8; 8] = b"WGASBK01";
/// PBKDF2-Runden neuer Sicherungen (`kBackupIterations`).
pub const ITERATIONS: u32 = 600_000;
/// Lesen: weniger bzw. mehr gilt als defekt (keine Endlos-Ableitung).
pub const MIN_ITERATIONS: u32 = 100_000;
pub const MAX_ITERATIONS: u32 = 10_000_000;
const AAD_BYTES: usize = 12;
const RANDOM_BYTES: usize = 28; // Salz + Nonce
pub const HEADER_BYTES: usize = AAD_BYTES + RANDOM_BYTES;
pub const TAG_BYTES: usize = 16;
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PLAIN: usize = MAX_FILE_BYTES - HEADER_BYTES - TAG_BYTES;

/// Klartext-Container (Aufbau siehe wgas-core `backup`); wird beim Verlassen ueberschrieben.
pub struct Container {
    buf: Secret,
    count: u32,
}

impl Default for Container {
    fn default() -> Self {
        Self::new()
    }
}

impl Container {
    pub fn new() -> Container {
        Container { buf: Secret(vec![0; 4]), count: 0 }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Eintrag anhaengen. Fehler: `ERROR_INVALID_PARAMETER` oder `ERROR_FILE_TOO_LARGE`.
    pub fn add(&mut self, kind: u8, name: &str, data: &[u8]) -> Result<(), u32> {
        let name: Vec<u16> = name.encode_utf16().collect();
        let max = match kind {
            K_BACKUP_CONFIG => K_MAX_CONFIG_BYTES,
            K_BACKUP_TUNNEL if is_valid_tunnel_name(&name) => K_MAX_TUNNEL_BYTES,
            _ => return Err(ERROR_INVALID_PARAMETER),
        };
        let len = u32::try_from(data.len()).ok().filter(|&n| n > 0 && n <= max).ok_or(ERROR_INVALID_PARAMETER)?;
        let name_len = u16::try_from(name.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        let full = usize::try_from(self.count).map_or(true, |n| n >= K_BACKUP_MAX_ENTRIES);
        if name.is_empty() || name.len() > K_BACKUP_NAME_MAX || full {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let mut entry = Secret(Vec::with_capacity(data.len().saturating_add(K_BACKUP_NAME_MAX * 2 + 7)));
        entry.0.push(kind);
        entry.0.extend(name_len.to_le_bytes());
        entry.0.extend(name.iter().flat_map(|u| u.to_le_bytes()));
        entry.0.extend(len.to_le_bytes());
        entry.0.extend_from_slice(data);
        let need = self.buf.len().saturating_add(entry.len());
        if need > MAX_PLAIN {
            return Err(ERROR_FILE_TOO_LARGE);
        }
        if need > self.buf.0.capacity() {
            // Nie vom Vec umziehen lassen: der alte Speicher bliebe mit privaten Schluesseln liegen.
            let mut bigger = Secret(Vec::with_capacity(need.saturating_mul(2)));
            bigger.0.extend_from_slice(&self.buf);
            self.buf = bigger;
        }
        self.buf.0.extend_from_slice(&entry);
        self.count = self.count.saturating_add(1);
        if let Some(head) = self.buf.0.first_chunk_mut::<4>() {
            *head = self.count.to_le_bytes();
        }
        Ok(())
    }
}

/// Ein Eintrag des entschluesselten Containers.
pub struct Entry<'a> {
    pub kind: u8,
    pub name: String,
    pub data: &'a [u8],
}

/// `BackupParse`: Container pruefen und zerlegen (Pruefung in wgas-core); `None` = ungueltig.
pub fn parse(plain: &[u8]) -> Option<Vec<Entry<'_>>> {
    let mut raw = vec![BackupEntryC::ZERO; K_BACKUP_MAX_ENTRIES];
    let n = backup_parse(plain, &mut raw)?;
    raw.iter()
        .take(n)
        .map(|e| {
            let start = usize::try_from(e.offset).ok()?;
            let end = start.checked_add(usize::try_from(e.len).ok()?)?;
            let name = String::from_utf16_lossy(wgas_core::text::wstr(&e.name));
            Some(Entry { kind: e.kind, name, data: plain.get(start..end)? })
        })
        .collect()
}

fn derive(pw: &[u8], salt: &[u8], iterations: u32) -> Result<Secret<[u8; 32]>, CngError> {
    let mut key = Secret([0u8; 32]);
    cng::pbkdf2(Prf::HmacSha256, pw, salt, iterations, &mut key.0)?;
    Ok(key)
}

/// `BackupEncrypt` mit zufaelligem Salz und Nonce.
pub fn encrypt(plain: &[u8], pw: &[u8], iterations: u32) -> Result<Vec<u8>, u32> {
    let mut random = [0u8; RANDOM_BYTES];
    cng::random(&mut random).map_err(|_| ERROR_ENCRYPTION_FAILED)?;
    encrypt_with(plain, pw, iterations, &random)
}

/// Wie `encrypt`, mit vorgegebenem Salz (16) und Nonce (12). Nur fuer Tests: ein wiederholter Nonce unter demselben
/// Schluessel bricht AES-GCM.
#[doc(hidden)]
pub fn encrypt_with(plain: &[u8], pw: &[u8], iterations: u32, random: &[u8; RANDOM_BYTES]) -> Result<Vec<u8>, u32> {
    if plain.len() < 4
        || plain.len() > MAX_PLAIN
        || pw.is_empty()
        || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations)
    {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut aad = Vec::with_capacity(AAD_BYTES);
    aad.extend_from_slice(MAGIC);
    aad.extend(iterations.to_le_bytes());
    let (salt, nonce) = random.split_last_chunk::<12>().ok_or(ERROR_INVALID_PARAMETER)?;
    // eigener Puffer fuer den Klartext: bei einem Fehler wird er ueberschrieben
    let mut data = Secret(plain.to_vec());
    let tag = derive(pw, salt, iterations)
        .and_then(|key| cng::aes256_gcm_encrypt(&key.0, nonce, &aad, &mut data.0))
        .map_err(|_| ERROR_ENCRYPTION_FAILED)?;
    Ok([&aad[..], random, &data, &tag].concat())
}

/// `BackupDecrypt`. Fehler: `ERROR_BAD_FORMAT` (keine Sicherung), `ERROR_INVALID_PASSWORD` (falsches Passwort oder
/// veraendert), `ERROR_DECRYPTION_FAILED`.
pub fn decrypt(file: &[u8], pw: &[u8]) -> Result<Secret, u32> {
    if file.len() < HEADER_BYTES + 4 + TAG_BYTES || file.len() > MAX_FILE_BYTES || !file.starts_with(MAGIC) {
        return Err(ERROR_BAD_FORMAT);
    }
    let (aad, rest) = file.split_at_checked(AAD_BYTES).ok_or(ERROR_BAD_FORMAT)?;
    let iterations = u32::from_le_bytes(*aad.last_chunk::<4>().ok_or(ERROR_BAD_FORMAT)?);
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(ERROR_BAD_FORMAT);
    }
    if pw.is_empty() {
        return Err(ERROR_INVALID_PASSWORD);
    }
    let (salt, rest) = rest.split_first_chunk::<16>().ok_or(ERROR_BAD_FORMAT)?;
    let (nonce, rest) = rest.split_first_chunk::<12>().ok_or(ERROR_BAD_FORMAT)?;
    let (data, tag) = rest.split_last_chunk::<TAG_BYTES>().ok_or(ERROR_BAD_FORMAT)?;
    let mut plain = Secret(data.to_vec());
    derive(pw, salt, iterations)
        .and_then(|key| cng::aes256_gcm_decrypt(&key.0, nonce, aad, &mut plain.0, tag))
        .map_err(|e| if e == CngError::TagMismatch { ERROR_INVALID_PASSWORD } else { ERROR_DECRYPTION_FAILED })?;
    Ok(plain)
}
