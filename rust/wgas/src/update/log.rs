//! Protokoll eines Updates (`UpdateLog` in src/wgas.cpp): jeder Schritt mit Uhrzeit und Fehlernummer in
//! <Datenordner>\update.log (nur fuer Admins/SYSTEM beschreibbar). Damit bleibt ein Abbruch nachvollziehbar, auch wenn
//! msiexec (eigenes Protokoll update-msi.log) gar nicht gestartet wurde. Fehler beim Schreiben sind unerheblich. Die
//! Texte sind wie in 1.10 deutsch und unuebersetzt.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

pub struct UpdateLog(Option<File>);

impl UpdateLog {
    /// Neues Protokoll (ein altes wird ersetzt); waehrend des Updates von anderen lesbar.
    pub fn open(path: &str) -> UpdateLog {
        let mut o = OpenOptions::new();
        o.write(true).create(true).truncate(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_WRITE_THROUGH);
        UpdateLog(o.open(path).ok())
    }

    pub fn line(&self, text: &str) {
        let Some(mut f) = self.0.as_ref() else { return };
        // SAFETY: mit Nullen gueltig.
        let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
        // SAFETY: t beschreibbar.
        unsafe { GetLocalTime(&mut t) };
        let at = [t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds];
        let _ = f.write_all(&format_line(at, text));
    }
}

/// "JJJJ-MM-TT hh:mm:ss.mmm  Text\r\n" in UTF-8, hoechstens 1023 Zeichen (Puffer in 1.10).
pub fn format_line(at: [u16; 7], text: &str) -> Vec<u8> {
    let [year, month, day, h, m, s, ms] = at;
    let line = format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}.{ms:03}  {text}");
    let mut line: String = line.chars().take(1021).collect();
    line.push_str("\r\n");
    line.into_bytes()
}
