//! Registry `HKLM\SOFTWARE\WgAutoSwitch`: Fail-safe-Tunnel (wie `RegReadFailsafe`/`RegWriteFailsafe`).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::wide;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::System::EventLog::{EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteKeyW, RegGetValueW,
    RegSetValueExW,
};

/// Unterschluessel unter HKLM (`kRegKey`).
pub const REG_KEY: &str = r"SOFTWARE\WgAutoSwitch";
const FAILSAFE: &str = "FailsafeTunnel";
/// Ereignisquelle unter HKLM (`kEvtKey`).
pub const EVENT_KEY: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Application\WgAutoSwitch";
/// Autostart der Oberflaeche unter HKCU (`kRunKey`, `kRunValue`).
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "WgAutoSwitchGui";

fn check(rc: u32) -> Result<(), u32> {
    if rc == 0 { Ok(()) } else { Err(rc) }
}

/// Offener Schluessel unter HKLM, wird beim Verlassen geschlossen.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: eigener Schluessel.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Schluessel oeffnen, bei Bedarf anlegen.
    fn create(path: &str, access: u32) -> Result<Key, u32> {
        let path = wide(path);
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY: path nullterminiert; h gehoert danach dem Key.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                std::ptr::null(),
                0,
                access,
                std::ptr::null(),
                &mut h,
                std::ptr::null_mut(),
            )
        })?;
        Ok(Key(h))
    }

    fn set(&self, name: &str, ty: REG_VALUE_TYPE, data: &[u8]) -> Result<(), u32> {
        let name = wide(name);
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: name nullterminiert, data fasst len Bytes.
        check(unsafe { RegSetValueExW(self.0, name.as_ptr(), 0, ty, data.as_ptr(), len) })
    }

    fn set_text(&self, name: &str, ty: REG_VALUE_TYPE, text: &str) -> Result<(), u32> {
        let bytes: Vec<u8> = wide(text).iter().flat_map(|u| u.to_le_bytes()).collect();
        self.set(name, ty, &bytes)
    }
}

/// Ereignisquelle registrieren; `exe` enthaelt die Meldungstexte als Ressource.
pub fn register_event_source(exe: &str) -> Result<(), u32> {
    let types = u32::from(EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE);
    let key = Key::create(EVENT_KEY, KEY_SET_VALUE)?;
    key.set_text("EventMessageFile", REG_EXPAND_SZ, exe)?;
    key.set("TypesSupported", REG_DWORD, &types.to_le_bytes())
}

/// Schluessel fuer den Fail-safe-Tunnel anlegen, damit der Dienst ihn lesen kann.
pub fn create_settings_key() -> Result<(), u32> {
    Key::create(REG_KEY, KEY_READ).map(|_| ())
}

/// Schluessel unter HKLM ohne Unterschluessel loeschen; fehlt er, ist das kein Fehler.
pub fn delete_key(path: &str) -> Result<(), u32> {
    let path = wide(path);
    // SAFETY: path nullterminiert.
    match unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        rc => check(rc),
    }
}

/// Autostart der Oberflaeche des ausfuehrenden Kontos entfernen (Ergebnis egal wie in 1.10).
pub fn delete_autostart() {
    let (key, name) = (wide(RUN_KEY), wide(RUN_VALUE));
    // SAFETY: beide nullterminiert.
    unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) };
}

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
    Key::create(REG_KEY, KEY_SET_VALUE)?.set_text(FAILSAFE, REG_SZ, tunnel)
}

/// Nur fuer Tests: den Wert wieder entfernen.
pub fn failsafe_delete_for_tests() {
    let key = wide(REG_KEY);
    let name = wide(FAILSAFE);
    // SAFETY: beide nullterminiert.
    unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr()) };
}
