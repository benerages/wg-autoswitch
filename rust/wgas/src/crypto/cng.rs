//! Duenne Huelle um Windows CNG (bcrypt.dll): Zufall, PBKDF2, AES-256-GCM, AES-256-ECB, HMAC-SHA1, SHA-256, ECDSA P-256. Eigene Kryptografie
//! gibt es hier nicht.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_AUTH_TAG_MISMATCH, STATUS_UNSUCCESSFUL};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_AES_ECB_ALG_HANDLE, BCRYPT_AES_GCM_ALG_HANDLE, BCRYPT_ALG_HANDLE, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION, BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB,
    BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_HASH_HANDLE, BCRYPT_HMAC_SHA1_ALG_HANDLE,
    BCRYPT_HMAC_SHA256_ALG_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    BCryptCreateHash, BCryptDecrypt, BCryptDeriveKeyPBKDF2, BCryptDestroyHash, BCryptDestroyKey, BCryptEncrypt,
    BCryptFinishHash, BCryptGenRandom, BCryptGenerateSymmetricKey, BCryptHash, BCryptHashData, BCryptImportKeyPair,
    BCryptVerifySignature,
};

/// Fehler eines CNG-Aufrufs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CngError {
    /// AES-GCM: Pruefwert passt nicht (falscher Schluessel oder veraenderte Daten)
    TagMismatch,
    Failed(NTSTATUS),
}

fn check(st: NTSTATUS) -> Result<(), CngError> {
    match st {
        0.. => Ok(()),
        STATUS_AUTH_TAG_MISMATCH => Err(CngError::TagMismatch),
        _ => Err(CngError::Failed(st)),
    }
}

fn len32(n: usize) -> Result<u32, CngError> {
    u32::try_from(n).map_err(|_| CngError::Failed(STATUS_UNSUCCESSFUL))
}

/// Kryptografisch sicherer Zufall des Systems.
pub fn random(buf: &mut [u8]) -> Result<(), CngError> {
    let n = len32(buf.len())?;
    // SAFETY: buf fasst n Bytes.
    check(unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) })
}

/// Pseudozufallsfunktion fuer PBKDF2.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prf {
    HmacSha256,
    HmacSha1,
}

pub fn pbkdf2(prf: Prf, pw: &[u8], salt: &[u8], iterations: u32, key: &mut [u8]) -> Result<(), CngError> {
    let alg = match prf {
        Prf::HmacSha256 => BCRYPT_HMAC_SHA256_ALG_HANDLE,
        Prf::HmacSha1 => BCRYPT_HMAC_SHA1_ALG_HANDLE,
    };
    let (pn, sn, kn) = (len32(pw.len())?, len32(salt.len())?, len32(key.len())?);
    // SAFETY: Zeiger und Laengen gehoeren zusammen.
    check(unsafe {
        BCryptDeriveKeyPBKDF2(alg, pw.as_ptr(), pn, salt.as_ptr(), sn, u64::from(iterations), key.as_mut_ptr(), kn, 0)
    })
}

struct Key(BCRYPT_KEY_HANDLE);

impl Key {
    fn new(alg: BCRYPT_ALG_HANDLE, key: &[u8; 32]) -> Result<Key, CngError> {
        let mut h: BCRYPT_KEY_HANDLE = std::ptr::null_mut();
        // SAFETY: Schluesselobjekt verwaltet Windows; key fasst 32 Bytes.
        check(unsafe { BCryptGenerateSymmetricKey(alg, &mut h, std::ptr::null_mut(), 0, key.as_ptr(), 32, 0) })?;
        Ok(Key(h))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: eigenes Handle.
        unsafe { BCryptDestroyKey(self.0) };
    }
}

fn gcm_info(nonce: &[u8; 12], aad: &[u8], tag: *mut u8) -> Result<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, CngError> {
    // SAFETY: mit Nullen gueltig.
    let mut info: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = unsafe { std::mem::zeroed() };
    info.cbSize = len32(std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>())?;
    info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
    info.pbNonce = nonce.as_ptr().cast_mut();
    info.cbNonce = 12;
    info.pbAuthData = aad.as_ptr().cast_mut();
    info.cbAuthData = len32(aad.len())?;
    info.pbTag = tag;
    info.cbTag = 16;
    Ok(info)
}

/// Verschluesselt `data` an Ort und Stelle; Ergebnis: der Pruefwert.
pub fn aes256_gcm_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Result<[u8; 16], CngError> {
    let k = Key::new(BCRYPT_AES_GCM_ALG_HANDLE, key)?;
    let mut tag = [0u8; 16];
    let info = gcm_info(nonce, aad, tag.as_mut_ptr())?;
    let n = len32(data.len())?;
    let mut done = 0u32;
    let p = data.as_mut_ptr();
    // SAFETY: Ein- und Ausgabe sind derselbe Puffer (von BCrypt erlaubt), je n Bytes; info zeigt auf lebende Daten.
    check(unsafe { BCryptEncrypt(k.0, p, n, (&raw const info).cast(), std::ptr::null_mut(), 0, p, n, &mut done, 0) })?;
    if done == n { Ok(tag) } else { Err(CngError::Failed(STATUS_UNSUCCESSFUL)) }
}

/// Entschluesselt `data` an Ort und Stelle; nur bei `Ok` ist der Inhalt brauchbar (sonst vom Aufrufer verwerfen).
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), CngError> {
    let k = Key::new(BCRYPT_AES_GCM_ALG_HANDLE, key)?;
    let mut tag = *tag;
    let info = gcm_info(nonce, aad, tag.as_mut_ptr())?;
    let n = len32(data.len())?;
    let mut done = 0u32;
    let p = data.as_mut_ptr();
    // SAFETY: wie beim Verschluesseln.
    check(unsafe { BCryptDecrypt(k.0, p, n, (&raw const info).cast(), std::ptr::null_mut(), 0, p, n, &mut done, 0) })?;
    if done == n { Ok(()) } else { Err(CngError::Failed(STATUS_UNSUCCESSFUL)) }
}

/// AES-256-ECB an Ort und Stelle, nur als Baustein fuer den Zaehlermodus von WinZip. Laenge: Vielfaches von 16.
pub fn aes256_ecb_encrypt(key: &[u8; 32], blocks: &mut [u8]) -> Result<(), CngError> {
    let k = Key::new(BCRYPT_AES_ECB_ALG_HANDLE, key)?;
    let n = len32(blocks.len())?;
    let mut done = 0u32;
    let p = blocks.as_mut_ptr();
    // SAFETY: Ein- und Ausgabe sind derselbe Puffer mit n Bytes, kein IV, keine Polsterung.
    check(unsafe { BCryptEncrypt(k.0, p, n, std::ptr::null(), std::ptr::null_mut(), 0, p, n, &mut done, 0) })?;
    if done == n { Ok(()) } else { Err(CngError::Failed(STATUS_UNSUCCESSFUL)) }
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; 20], CngError> {
    let mut out = [0u8; 20];
    let (kn, dn) = (len32(key.len())?, len32(data.len())?);
    // SAFETY: Zeiger und Laengen gehoeren zusammen; out fasst 20 Bytes (SHA-1).
    check(unsafe {
        BCryptHash(BCRYPT_HMAC_SHA1_ALG_HANDLE, key.as_ptr(), kn, data.as_ptr(), dn, out.as_mut_ptr(), 20)
    })?;
    Ok(out)
}

/// Laufende SHA-256-Berechnung.
struct Sha256(BCRYPT_HASH_HANDLE);

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: eigenes Handle.
        unsafe { BCryptDestroyHash(self.0) };
    }
}

impl Sha256 {
    fn new() -> Result<Sha256, CngError> {
        let mut h: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
        // SAFETY: Hash-Objekt verwaltet Windows; kein Schluessel.
        check(unsafe {
            BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut h, std::ptr::null_mut(), 0, std::ptr::null(), 0, 0)
        })?;
        Ok(Sha256(h))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CngError> {
        let n = len32(data.len())?;
        // SAFETY: data fasst n Bytes.
        check(unsafe { BCryptHashData(self.0, data.as_ptr(), n, 0) })
    }

    fn finish(self) -> Result<[u8; 32], CngError> {
        let mut out = [0u8; 32];
        // SAFETY: out fasst 32 Bytes (SHA-256).
        check(unsafe { BCryptFinishHash(self.0, out.as_mut_ptr(), 32, 0) })?;
        Ok(out)
    }
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 von `data`, 64 Hex-Zeichen klein.
pub fn sha256(data: &[u8]) -> Option<String> {
    let mut hash = Sha256::new().ok()?;
    hash.update(data).ok()?;
    Some(hex(&hash.finish().ok()?))
}

/// `Sha256File`: Pruefsumme einer Datei, 64 Hex-Zeichen klein; `None`, wenn sie nicht ganz lesbar ist.
pub fn sha256_file(path: &str) -> Option<String> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    // nur Lesen freigeben: waehrend der Pruefung schreibt niemand
    let mut f = std::fs::OpenOptions::new().read(true).share_mode(1).open(path).ok()?;
    let mut hash = Sha256::new().ok()?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match f.read(&mut buf).ok()? {
            0 => break,
            n => hash.update(buf.get(..n)?).ok()?,
        }
    }
    Some(hex(&hash.finish().ok()?))
}

/// `VerifyEcdsaP256`: ECDSA P-256 mit SHA-256. `key`: X||Y, `sig`: r||s (je 32 Byte, big endian). Jeder Fehler
/// zaehlt als ungueltig.
pub fn verify_ecdsa_p256(key: &[u8; 64], data: &[u8], sig: &[u8]) -> bool {
    let verify = || -> Result<(), CngError> {
        let sig: &[u8; 64] = sig.try_into().map_err(|_| CngError::Failed(STATUS_UNSUCCESSFUL))?;
        let mut hash = Sha256::new()?;
        hash.update(data)?;
        let digest = hash.finish()?;
        // BCRYPT_ECCKEY_BLOB, dahinter X und Y
        let head = BCRYPT_ECCKEY_BLOB { dwMagic: BCRYPT_ECDSA_PUBLIC_P256_MAGIC, cbKey: 32 };
        let blob = [&head.dwMagic.to_le_bytes()[..], &head.cbKey.to_le_bytes(), key].concat();
        let n = len32(blob.len())?;
        let mut h: BCRYPT_KEY_HANDLE = std::ptr::null_mut();
        // SAFETY: blob fasst n Bytes und beginnt mit dem Kopf (zwei u32).
        check(unsafe {
            BCryptImportKeyPair(
                BCRYPT_ECDSA_P256_ALG_HANDLE,
                std::ptr::null_mut(),
                BCRYPT_ECCPUBLIC_BLOB,
                &mut h,
                blob.as_ptr(),
                n,
                0,
            )
        })?;
        let k = Key(h);
        // SAFETY: digest fasst 32, sig 64 Bytes; keine Polsterung bei ECDSA.
        check(unsafe { BCryptVerifySignature(k.0, std::ptr::null(), digest.as_ptr(), 32, sig.as_ptr(), 64, 0) })
    };
    verify().is_ok()
}
