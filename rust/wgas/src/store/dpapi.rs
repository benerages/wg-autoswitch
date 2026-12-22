//! Tunnel-Konfigurationen verschluesseln wie WireGuard fuer Windows (`ProtectTunnelData`/`UnprotectTunnelData`
//! in src/common.cpp): DPAPI mit Maschinenschluessel, Beschreibung = Tunnelname; beim Entschluesseln muss der
//! Name exakt passen (sonst untergeschobene oder umbenannte Datei).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{Local, from_wide_ptr, last_error, wide};
use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

/// Kopiert einen von DPAPI gelieferten Puffer und ueberschreibt/gibt das Original frei.
fn take_blob(b: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let _free = Local(b.pbData.cast());
    if b.pbData.is_null() || b.cbData == 0 {
        return Vec::new();
    }
    // SAFETY: DPAPI liefert cbData Bytes ab pbData.
    let s = unsafe { std::slice::from_raw_parts_mut(b.pbData, b.cbData as usize) };
    let v = s.to_vec();
    crate::win::secure_zero(s);
    v
}

pub fn protect_tunnel(name: &str, plain: &[u8]) -> Result<Vec<u8>, u32> {
    if plain.is_empty() || name.is_empty() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| ERROR_INVALID_PARAMETER)?,
        pbData: plain.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let descr = wide(name);
    // SAFETY: Eingabe gueltig (DPAPI schreibt nicht hinein); Ausgabe wird mit LocalFree freigegeben.
    let ok = unsafe {
        CryptProtectData(
            &input,
            descr.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(take_blob(&out))
}

pub fn unprotect_tunnel(name: &str, enc: &[u8]) -> Result<Vec<u8>, u32> {
    if enc.is_empty() || name.is_empty() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(enc.len()).map_err(|_| ERROR_INVALID_PARAMETER)?,
        pbData: enc.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let mut descr: *mut u16 = std::ptr::null_mut();
    // SAFETY: wie oben; descr wird mit LocalFree freigegeben.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            &mut descr,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let _free_descr = Local(descr.cast());
    let mut plain = take_blob(&out);
    // SAFETY: descr ist nullptr oder nullterminiert.
    if unsafe { from_wide_ptr(descr) } != name {
        crate::win::secure_zero(&mut plain);
        return Err(ERROR_INVALID_DATA);
    }
    Ok(plain)
}
