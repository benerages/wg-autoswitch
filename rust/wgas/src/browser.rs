//! Browser fuer die Portal-Anmeldung (src/common.cpp: `PortalBrowserKind`, `DefaultBrowserPath`,
//! `PortalBrowserCmdLine`, `LaunchPortalBrowser`): nur bekannte Browser, privates Fenster, Testseite von Microsoft.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{Handle, last_error, wide};
use windows_sys::Win32::Foundation::{ERROR_BAD_PATHNAME, ERROR_FILE_NOT_FOUND, MAX_PATH};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Threading::{CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW};
use windows_sys::Win32::UI::Shell::{ASSOCF_IS_PROTOCOL, ASSOCF_NOTRUNCATE, ASSOCSTR_EXECUTABLE, AssocQueryStringW};

/// Seite, die ein Captive Portal umleitet (`kPortalUrl`).
pub const PORTAL_URL: &str = "http://www.msftconnecttest.com/redirect";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Edge,
    Chromium,
    Firefox,
    Unknown,
}

const KNOWN: [(&str, Kind); 7] = [
    ("msedge.exe", Kind::Edge),
    ("chrome.exe", Kind::Chromium),
    ("brave.exe", Kind::Chromium),
    ("vivaldi.exe", Kind::Chromium),
    ("firefox.exe", Kind::Firefox),
    ("librewolf.exe", Kind::Firefox),
    ("waterfox.exe", Kind::Firefox),
];

/// `PortalBrowserKind`: Art nach dem Dateinamen.
pub fn kind(path: &str) -> Kind {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    KNOWN.iter().find(|(exe, _)| base.eq_ignore_ascii_case(exe)).map_or(Kind::Unknown, |&(_, k)| k)
}

/// `PortalBrowserCmdLine`: Befehlszeile mit privatem Fenster; `None` fuer unbekannte Browser.
pub fn cmd_line(path: &str) -> Option<String> {
    match kind(path) {
        Kind::Edge => Some(format!("\"{path}\" --inprivate --new-window {PORTAL_URL}")),
        Kind::Chromium => Some(format!("\"{path}\" --incognito --new-window {PORTAL_URL}")),
        Kind::Firefox => Some(format!("\"{path}\" -private-window {PORTAL_URL}")),
        Kind::Unknown => None,
    }
}

/// `DefaultBrowserPath`: Programm fuer https (Standardbrowser des aufrufenden Benutzers).
pub fn default_browser_path() -> Option<String> {
    let mut buf = [0u16; MAX_PATH as usize];
    let mut cch = MAX_PATH;
    let https = wide("https");
    let open = wide("open");
    // SAFETY: buf fasst cch Zeichen; Texte nullterminiert.
    let hr = unsafe {
        AssocQueryStringW(
            ASSOCF_IS_PROTOCOL | ASSOCF_NOTRUNCATE,
            ASSOCSTR_EXECUTABLE,
            https.as_ptr(),
            open.as_ptr(),
            buf.as_mut_ptr(),
            &mut cch,
        )
    };
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if hr < 0 || n == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(buf.get(..n).unwrap_or(&[])))
}

/// `LaunchPortalBrowser`: nur Laufwerkspfade (C:\...), vorhandene Datei ohne Reparse-Point, bekannter Browser.
pub fn launch(path: &str) -> Result<(), u32> {
    let b = path.as_bytes();
    let drive = matches!(b.first(), Some(c) if c.is_ascii_alphabetic());
    if !drive || b.get(1) != Some(&b':') || b.get(2) != Some(&b'\\') {
        return Err(ERROR_BAD_PATHNAME);
    }
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    if attr == INVALID_FILE_ATTRIBUTES || attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    let Some(cmd) = cmd_line(path) else { return Err(ERROR_BAD_PATHNAME) };
    // wie wchar_t cmd[MAX_PATH + 128] mit FormatExact
    if cmd.encode_utf16().count() >= (MAX_PATH as usize).saturating_add(128) {
        return Err(ERROR_BAD_PATHNAME);
    }
    let mut cmd_w = wide(&cmd);
    // SAFETY: Strukturen duerfen null sein bis auf cb.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0);
    // SAFETY: wie oben.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: w und cmd_w nullterminiert, cmd_w beschreibbar.
    let ok = unsafe {
        CreateProcessW(
            w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    } != 0;
    if !ok {
        return Err(last_error());
    }
    drop(Handle::new(pi.hThread));
    drop(Handle::new(pi.hProcess));
    Ok(())
}
