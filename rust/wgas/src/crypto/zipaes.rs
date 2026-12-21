//! Tunnel-Export als ZIP mit AES-256 (WinZip AE-2; `ZipAesBuild`, `ZipAesVerify` in src/common.cpp): Standard-ZIP, das
//! 7-Zip, WinRAR und Keka oeffnen. Dateien unkomprimiert, je Datei eigenes Salz; Schluessel mit PBKDF2-HMAC-SHA1
//! (1000 Runden, vom Format vorgegeben), Pruefung mit HMAC-SHA1.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::cng::{self, CngError, Prf};
use crate::win::Secret;
use wgas_core::backup::K_MAX_TUNNEL_BYTES;
use windows_sys::Win32::Foundation::{
    ERROR_ENCRYPTION_FAILED, ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER, ERROR_INVALID_PASSWORD,
};

pub const SALT_BYTES: usize = 16;
pub const MAX_FILES: usize = 64;
const MAC_BYTES: usize = 10; // HMAC-SHA1, gekuerzt
const OVERHEAD: u32 = 16 + 2 + 10; // Salz, Pruefwert, HMAC
const ITERATIONS: u32 = 1000;
const MAX_NAME: usize = 255;
const LOCAL_SIG: u32 = 0x0403_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const END_SIG: u32 = 0x0605_4b50;
/// Extrafeld 0x9901: 7 Bytes, AE-2, "AE", AES-256, gespeichert
const EXTRA: [u8; 11] = [0x01, 0x99, 7, 0, 2, 0, b'A', b'E', 3, 0, 0];

#[derive(Clone, Copy)]
pub struct ZipFile<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

/// Passwort nur druckbares ASCII: 7-Zip kodiert es in der Windows-Codepage des Rechners, andere Programme in UTF-8 -
/// Umlaute wuerden nur auf manchen Rechnern passen.
pub fn password_ok(pw: &[u8]) -> bool {
    !pw.is_empty() && pw.iter().all(|c| matches!(c, 0x20..=0x7E))
}

/// Druckbares ASCII ohne Pfad- und Laufwerksteile, nicht "." oder "..": kein Name fuehrt aus dem Zielordner.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= MAX_NAME
        && s.bytes().all(|c| matches!(c, 0x21..=0x7E) && !matches!(c, b'/' | b'\\' | b':'))
}

/// Laenge der Datei, wenn sie in ein Archiv darf (1 Byte bis 64 KiB, gueltiger Name).
fn file_len(f: &ZipFile) -> Option<u32> {
    u32::try_from(f.data.len()).ok().filter(|&n| n > 0 && n <= K_MAX_TUNNEL_BYTES && name_ok(f.name))
}

/// Alle Dateien erlaubt und Namen eindeutig (Windows unterscheidet Gross/klein nicht)?
fn files_ok(files: &[ZipFile]) -> bool {
    let unique = |(i, f): (usize, &ZipFile)| !files.iter().take(i).any(|o| o.name.eq_ignore_ascii_case(f.name));
    !files.is_empty()
        && files.len() <= MAX_FILES
        && files.iter().all(|f| file_len(f).is_some())
        && files.iter().enumerate().all(unique)
}

/// Gemeinsamer Teil von lokalem und zentralem Kopf ab "Version benoetigt". `stamp`: DOS-Zeit und -Datum.
fn common_head(out: &mut Vec<u8>, f: &ZipFile, stamp: [u8; 4]) {
    let len = file_len(f).unwrap_or(0);
    let name_len = u16::try_from(f.name.len()).unwrap_or(0);
    let extra_len = u16::try_from(EXTRA.len()).unwrap_or(0);
    for v in [51u16, 1, 99] {
        out.extend(v.to_le_bytes()); // Version 5.1, verschluesselt, Methode AES
    }
    out.extend(stamp);
    for v in [0, len.saturating_add(OVERHEAD), len] {
        out.extend(v.to_le_bytes()); // AE-2: keine CRC; gepackte und echte Groesse
    }
    out.extend(name_len.to_le_bytes());
    out.extend(extra_len.to_le_bytes());
}

fn local_head(f: &ZipFile, stamp: [u8; 4]) -> Vec<u8> {
    let mut h = LOCAL_SIG.to_le_bytes().to_vec();
    common_head(&mut h, f, stamp);
    h.extend(f.name.bytes().chain(EXTRA));
    h
}

fn central_head(f: &ZipFile, stamp: [u8; 4], offset: u32) -> Vec<u8> {
    let mut h = CENTRAL_SIG.to_le_bytes().to_vec();
    h.extend(63u16.to_le_bytes()); // erstellt mit: ZIP 6.3, MS-DOS
    common_head(&mut h, f, stamp);
    h.extend([0; 10]); // kein Kommentar, Datentraeger 0, keine Attribute
    h.extend(offset.to_le_bytes());
    h.extend(f.name.bytes().chain(EXTRA));
    h
}

/// Zentrales Verzeichnis und Ende ab Position `at`.
fn directory(files: &[ZipFile], offsets: &[u32], stamp: [u8; 4], at: usize) -> Vec<u8> {
    let mut d: Vec<u8> = files.iter().zip(offsets).flat_map(|(f, &o)| central_head(f, stamp, o)).collect();
    let size = u32::try_from(d.len()).unwrap_or(u32::MAX);
    let at = u32::try_from(at).unwrap_or(u32::MAX);
    let n = u16::try_from(files.len()).unwrap_or(0);
    d.extend(END_SIG.to_le_bytes());
    for v in [0, 0, n, n] {
        d.extend(v.to_le_bytes());
    }
    d.extend(size.to_le_bytes());
    d.extend(at.to_le_bytes());
    d.extend([0; 2]); // kein Kommentar
    d
}

/// Schluessel einer Datei aus Passwort und Salz.
struct Keys {
    aes: Secret<[u8; 32]>,
    mac: Secret<[u8; 32]>,
    check: [u8; 2],
}

fn derive(pw: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Keys, CngError> {
    let mut all = Secret([0u8; 66]);
    cng::pbkdf2(Prf::HmacSha1, pw, salt, ITERATIONS, &mut all.0)?;
    let mut k = Keys { aes: Secret([0; 32]), mac: Secret([0; 32]), check: [0; 2] };
    let targets = k.aes.0.iter_mut().chain(&mut k.mac.0).chain(&mut k.check);
    targets.zip(&all.0).for_each(|(to, from)| *to = *from);
    Ok(k)
}

/// AES-256-CTR wie WinZip: 16-Byte-Zaehler, little endian, beginnt bei 1. Ver- und Entschluesseln sind dasselbe.
fn ctr(key: &[u8; 32], data: &[u8]) -> Result<Secret, CngError> {
    let mut stream = Secret(Vec::with_capacity(data.len().next_multiple_of(16)));
    for counter in (1u128..).take(data.len().div_ceil(16)) {
        stream.0.extend(counter.to_le_bytes());
    }
    cng::aes256_ecb_encrypt(key, &mut stream.0)?;
    let mut out = Secret(data.to_vec());
    out.0.iter_mut().zip(&stream.0).for_each(|(o, s)| *o ^= *s);
    Ok(out)
}

fn mac(key: &[u8; 32], data: &[u8]) -> Result<[u8; MAC_BYTES], CngError> {
    let full = cng::hmac_sha1(key, data)?;
    let mut short = [0; MAC_BYTES];
    short.iter_mut().zip(full).for_each(|(s, f)| *s = f);
    Ok(short)
}

/// Archiv mit zufaelligem Salz und der Ortszeit als Zeitstempel.
pub fn build(files: &[ZipFile], pw: &[u8]) -> Result<Vec<u8>, u32> {
    let mut salts = vec![[0u8; SALT_BYTES]; files.len()];
    for s in &mut salts {
        cng::random(s).map_err(|_| ERROR_ENCRYPTION_FAILED)?;
    }
    build_with(files, pw, &salts, dos_now())
}

/// Wie `build` mit vorgegebenen Salzen und Zeitstempel (nur Tests).
#[doc(hidden)]
pub fn build_with(files: &[ZipFile], pw: &[u8], salts: &[[u8; SALT_BYTES]], stamp: [u8; 4]) -> Result<Vec<u8>, u32> {
    if !password_ok(pw) || !files_ok(files) || salts.len() != files.len() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut zip = Vec::new();
    let mut offsets = Vec::new();
    for (f, salt) in files.iter().zip(salts) {
        offsets.push(u32::try_from(zip.len()).map_err(|_| ERROR_INVALID_PARAMETER)?);
        zip.extend(local_head(f, stamp));
        let (check, enc, tag) = derive(pw, salt)
            .and_then(|k| {
                let enc = ctr(&k.aes.0, f.data)?;
                let tag = mac(&k.mac.0, &enc)?;
                Ok((k.check, enc, tag))
            })
            .map_err(|_| ERROR_ENCRYPTION_FAILED)?;
        zip.extend_from_slice(salt);
        zip.extend(check);
        zip.extend_from_slice(&enc);
        zip.extend(tag);
    }
    let dir = directory(files, &offsets, stamp, zip.len());
    zip.extend(dir);
    Ok(zip)
}

/// Prueft ein Archiv von `build`: genau diese Dateien in dieser Reihenfolge mit diesem Inhalt, sonst nichts. Fehler:
/// `ERROR_INVALID_PASSWORD` oder `ERROR_INVALID_DATA`.
pub fn verify(zip: &[u8], files: &[ZipFile], pw: &[u8]) -> Result<(), u32> {
    let bad = ERROR_INVALID_DATA;
    if !password_ok(pw) || !files_ok(files) {
        return Err(bad);
    }
    let stamp = *zip.get(10..).and_then(|z| z.first_chunk::<4>()).ok_or(bad)?;
    let position = |rest: &[u8]| zip.len().saturating_sub(rest.len());
    let mut rest = zip;
    let mut offsets = Vec::new();
    for f in files {
        offsets.push(u32::try_from(position(rest)).map_err(|_| bad)?);
        rest = rest.strip_prefix(&local_head(f, stamp)[..]).ok_or(bad)?;
        let (salt, r) = rest.split_first_chunk::<SALT_BYTES>().ok_or(bad)?;
        let (check, r) = r.split_first_chunk::<2>().ok_or(bad)?;
        let (enc, r) = r.split_at_checked(f.data.len()).ok_or(bad)?;
        let (tag, r) = r.split_first_chunk::<MAC_BYTES>().ok_or(bad)?;
        rest = r;
        let keys = derive(pw, salt).map_err(|_| bad)?;
        if keys.check != *check {
            return Err(ERROR_INVALID_PASSWORD);
        }
        if mac(&keys.mac.0, enc) != Ok(*tag) || !ctr(&keys.aes.0, enc).is_ok_and(|p| *p == *f.data) {
            return Err(bad);
        }
    }
    // Entpackprogramme lesen zuerst dieses Verzeichnis: es muss genau zu den lokalen Koepfen passen
    if rest == directory(files, &offsets, stamp, position(rest)) { Ok(()) } else { Err(bad) }
}

/// Ortszeit als DOS-Zeit und -Datum (je 16 Bit, little endian).
fn dos_now() -> [u8; 4] {
    // SAFETY: mit Nullen gueltig.
    let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: st beschreibbar.
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st) };
    let time = (st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2);
    let date = (st.wYear.saturating_sub(1980) << 9) | (st.wMonth << 5) | st.wDay;
    let ([a, b], [c, d]) = (time.to_le_bytes(), date.to_le_bytes());
    [a, b, c, d]
}
