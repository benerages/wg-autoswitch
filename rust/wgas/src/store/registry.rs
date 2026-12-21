//! Registry `HKLM\SOFTWARE\WgAutoSwitch`: Fail-safe-Tunnel (wie `RegReadFailsafe`/`RegWriteFailsafe`).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::wide;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW,
    RegGetValueW, RegSetValueExW,
};

/// Unterschluessel unter HKLM (`kRegKey`).
pub const REG_KEY: &str = r"SOFTWARE\WgAutoSwitch";
const FAILSAFE: &str = "FailsafeTunnel";

/// Gespeicherter Fail-safe-Tunnel, nur wenn er ein gueltiger Tunnelname ist.
pub fn failsafe_read() -> Option<String> {
    let key = wide(REG_KEY);
    let name = wide(FAILSAFE);
    let mut buf = [0u16; 33]; // kNameLen
    let mut cb: u32 = 66; // 33 UTF-16-Einheiten
    // SAFETY: Puffer und Laenge passen zusammen.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut cb,
        )
    };
    if rc != 0 {
        return None;
    }
    wgas_core::validate::is_valid_tunnel_name(&buf).then(|| {
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(buf.get(..n).unwrap_or(&[]))
    })
}

/// Fail-safe-Tunnel schreiben (nur als Administrator). Fehler: Win32-Code.
pub fn failsafe_write(tunnel: &str) -> Result<(), u32> {
    let key = wide(REG_KEY);
    let mut hk: HKEY = std::ptr::null_mut();
    // SAFETY: key nullterminiert; hk wird geschlossen.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hk,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    let name = wide(FAILSAFE);
    let val = wide(tunnel);
    let bytes = u32::try_from(val.len().saturating_mul(2)).unwrap_or(u32::MAX);
    // SAFETY: val nullterminiert, bytes = Laenge inklusive Nullzeichen.
    let rc = unsafe { RegSetValueExW(hk, name.as_ptr(), 0, REG_SZ, val.as_ptr().cast(), bytes) };
    // SAFETY: eigener Schluessel.
    unsafe { RegCloseKey(hk) };
    if rc == 0 { Ok(()) } else { Err(rc) }
}

/// Nur fuer Tests: den Wert wieder entfernen.
pub fn failsafe_delete_for_tests() {
    let key = wide(REG_KEY);
    let name = wide(FAILSAFE);
    // SAFETY: beide nullterminiert.
    unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr()) };
}
