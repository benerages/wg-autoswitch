//! config.ini laden wie `LoadConfig` in src/common.cpp: Datei pruefen (Pfad, Lesbarkeit, kein UTF-8-BOM), Sektionen
//! mit der Profile-API lesen, auswerten mit wgas-core (`parse_config_iter`, gleiche Regeln und Reihenfolge der
//! Fehler) und den Fehler mit denselben uebersetzten Texten melden. Dazu `build_failsafe_config` (Registry).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use wgas_core::config::{ConfigErr, SectionText, add_tunnel, code, parse_config_iter};
use wgas_core::decide::reset_config;
use wgas_core::types::{Config, K_MAX_RULES};

/// Puffergroessen der Profile-API wie in src/common.cpp.
const SEC_BUF_CHARS: usize = 16384;
const NAMES_BUF_CHARS: usize = 8192;
const MAX_SECTIONS: usize = NAMES_BUF_CHARS / 2;

/// Leere Konfiguration (keine Tunnel, Voreinstellungen).
pub fn empty_config() -> Box<Config> {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    c
}

/// Meldung zum Fehler aus wgas-core (`FormatConfigError`); `sec` = Sektionsname wie in der Datei.
fn format_error(e: &ConfigErr, sec: &str) -> String {
    let key_len = e.key.iter().position(|&c| c == 0).unwrap_or(e.key.len());
    let key = String::from_utf16_lossy(e.key.get(..key_len).unwrap_or(&[]));
    let n = i64::from(e.number);
    let s = |tpl: &'static str| cfmt(t(tpl), &[Arg::S(sec)]);
    match e.code {
        code::INVALID_LINE => s("Ungültige Zeile in [%ls] (erwartet: schluessel = wert)."),
        code::UNKNOWN_KEY => cfmt(t("Unbekannter Schlüssel «%ls» in [%ls]."), &[Arg::S(&key), Arg::S(sec)]),
        code::DUPLICATE_KEY => cfmt(t("Doppelter Schlüssel «%ls» in [%ls]."), &[Arg::S(&key), Arg::S(sec)]),
        code::DEFAULT_TUNNEL => t(
            "[general] default_tunnel fehlt oder ist ungültig (A-Z a-z 0-9 _ = + . -, max. 32 Zeichen, nicht «none»).",
        )
        .to_string(),
        code::DEBOUNCE => t("[general] debounce_ms muss zwischen 500 und 10000 liegen.").to_string(),
        code::NO_NETWORK => t("[general] no_network: on oder off.").to_string(),
        code::CAPTIVE_PORTAL => t("[general] captive_portal: wait oder ignore.").to_string(),
        code::HEALTH_CHECK => t("[general] health_check: on oder off.").to_string(),
        code::FALLBACK_TUNNEL => {
            t("[general] fallback_tunnel: ungültiger Tunnelname (A-Z a-z 0-9 _ = + . -, max. 32 Zeichen) oder none.")
                .to_string()
        }
        code::LEAK_PROTECTION => t("[general] leak_protection: switching, strict oder off.").to_string(),
        code::TOO_MANY_TUNNELS => cfmt(t("Mehr als %d Tunnel."), &[Arg::I(n)]),
        code::DUPLICATE_SECTION => s("Doppelte Sektion [%ls]."),
        code::UNKNOWN_SECTION => s("Unbekannte Sektion [%ls] (erlaubt: [general], [network.<name>])."),
        code::INVALID_RULE_NAME => s("Ungültiger Regelname [%ls]."),
        code::TOO_MANY_RULES => cfmt(t("Mehr als %d Regeln."), &[Arg::I(n)]),
        code::RULE_TYPE => s("[%ls] type: ethernet, wifi, mobile oder other."),
        code::RULE_GATEWAY_MAC => s("[%ls] gateway_mac: Format 00:11:22:33:44:55."),
        code::RULE_BSSID => s("[%ls] bssid: Format 00:11:22:33:44:55."),
        code::RULE_DNS_SUFFIX => s("[%ls] dns_suffix ungültig (A-Z a-z 0-9 . -)."),
        code::RULE_SSID => s("[%ls] ssid: 1-32 Byte."),
        code::RULE_TUNNEL_MISSING => s("[%ls] tunnel fehlt (Tunnelname oder none)."),
        code::RULE_TUNNEL_NAME => s("[%ls] tunnel: ungültiger Name."),
        code::RULE_NONE_TOO_WEAK => s(
            "[%ls] tunnel = none braucht gateway_mac UND dns_suffix, ssid oder bssid (eine SSID allein ist fälschbar).",
        ),
        code::RULE_NO_FEATURE => {
            s("[%ls] braucht mindestens ein Merkmal (type, ssid, bssid, gateway_mac, dns_suffix).")
        }
        code::SECTION_TOO_LARGE => s("Sektion [%ls] ist zu gross."),
        code::TOO_MANY_SECTIONS => t("Zu viele Sektionen.").to_string(),
        other => cfmt(t("config.ini: unbekannter Fehler %u."), &[Arg::U(u64::from(other))]),
    }
}

/// Eine Sektion der Profile-API: Text (nur die gelesenen Zeichen samt letztem Nullzeichen) oder zu gross.
struct Section {
    name: Vec<u16>,
    body: Option<Vec<u16>>,
    too_large: bool,
}

impl Section {
    fn text(&self) -> SectionText<'_> {
        SectionText { name: &self.name, body: self.body.as_deref(), too_large: self.too_large }
    }
}

/// `LoadConfig`: Konfiguration aus `path`, sonst die (uebersetzte) Meldung.
#[cfg(windows)]
pub fn load_config(path: &str) -> Result<Box<Config>, String> {
    let full = sys::full_path(path)
        .map_err(|e| cfmt(t("%ls nicht gefunden (Fehler %lu)."), &[Arg::S(path), Arg::U(u64::from(e))]))?;
    match sys::first_bytes(&full) {
        Err(e) if e == sys::ERROR_ACCESS_DENIED => {
            return Err(cfmt(t("Kein Lesezugriff auf %ls (als Administrator ausführen)."), &[Arg::S(&full)]));
        }
        Err(e) => return Err(cfmt(t("%ls nicht gefunden (Fehler %lu)."), &[Arg::S(&full), Arg::U(u64::from(e))])),
        Ok(b) if b.starts_with(&[0xEF, 0xBB, 0xBF]) => {
            return Err(t("config.ini ist als UTF-8 mit BOM gespeichert. Bitte als UTF-16 LE speichern.").to_string());
        }
        Ok(_) => {}
    }
    let general = sys::read_section(&full, "general");
    let general = Section { name: "general".encode_utf16().collect(), body: general.0, too_large: general.1 };
    let (names, too_many) = sys::section_names(&full);
    // Texte nur fuer [network.*] bis kMaxRules (mehr liest die Auswertung nie, siehe LoadConfig)
    let mut sections: Vec<Section> = Vec::new();
    let mut loaded = 0usize;
    for name in names.into_iter().take(MAX_SECTIONS) {
        let mut s = Section { name, body: None, too_large: false };
        let is_rule = wgas_core::validate::starts_with_i(&s.name, &"network.".encode_utf16().collect::<Vec<u16>>());
        if loaded < K_MAX_RULES && is_rule {
            let n = String::from_utf16_lossy(&s.name);
            let (body, big) = sys::read_section(&full, &n);
            s.body = body;
            s.too_large = big;
            loaded = loaded.saturating_add(1);
        }
        sections.push(s);
    }
    let mut c = empty_config();
    match parse_config_iter(&general.text(), sections.iter().map(Section::text), too_many, &mut c) {
        Ok(()) => Ok(c),
        Err(e) => {
            let sec = usize::try_from(e.section)
                .ok()
                .and_then(|i| sections.get(i))
                .map_or_else(|| "general".to_string(), |s| String::from_utf16_lossy(&s.name));
            Err(format_error(&e, &sec))
        }
    }
}

/// `BuildFailsafeConfig`: nur der Fail-safe-Tunnel aus der Registry als Standardtunnel.
#[cfg(windows)]
pub fn build_failsafe_config() -> Option<Box<Config>> {
    let name = crate::store::registry::failsafe_read()?;
    let mut c = empty_config();
    let w: Vec<u16> = name.encode_utf16().collect();
    c.default_tunnel = add_tunnel(&mut c, &w)?;
    Some(c)
}

#[cfg(windows)]
pub use sys::full_path;

#[cfg(windows)]
mod sys {
    use super::{NAMES_BUF_CHARS, SEC_BUF_CHARS};
    use crate::win::{Handle, last_error, wide};
    pub use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows_sys::Win32::Foundation::{ERROR_FILENAME_EXCED_RANGE, GENERIC_READ};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFullPathNameW, OPEN_EXISTING,
        ReadFile,
    };
    use windows_sys::Win32::System::WindowsProgramming::{GetPrivateProfileSectionNamesW, GetPrivateProfileSectionW};

    const MAX_PATH: usize = 260;

    /// Absoluter Pfad (GetPrivateProfile* sucht blosse Dateinamen sonst in %SystemRoot%).
    pub fn full_path(path: &str) -> Result<String, u32> {
        let w = wide(path);
        let mut buf = [0u16; MAX_PATH];
        // SAFETY: buf fasst MAX_PATH Zeichen.
        let n =
            unsafe { GetFullPathNameW(w.as_ptr(), MAX_PATH as u32, buf.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        if n == 0 {
            return Err(last_error());
        }
        if n >= MAX_PATH {
            return Err(ERROR_FILENAME_EXCED_RANGE);
        }
        Ok(String::from_utf16_lossy(buf.get(..n).unwrap_or(&[])))
    }

    /// Lesbarkeit pruefen (die Profile-API meldet fehlenden Zugriff nicht) und die ersten 3 Bytes (BOM).
    pub fn first_bytes(path: &str) -> Result<Vec<u8>, u32> {
        let w = wide(path);
        // SAFETY: w nullterminiert.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        let h = Handle::new(h).ok_or_else(last_error)?;
        let mut b = [0u8; 3];
        let mut got = 0u32;
        // SAFETY: b fasst 3 Bytes.
        let ok = unsafe { ReadFile(h.raw(), b.as_mut_ptr(), 3, &mut got, std::ptr::null_mut()) } != 0;
        Ok(if ok { b.get(..got as usize).unwrap_or(&[]).to_vec() } else { Vec::new() })
    }

    /// `ReadSection`: Text der Sektion bis einschliesslich des letzten Nullzeichens, oder zu gross.
    pub fn read_section(path: &str, sec: &str) -> (Option<Vec<u16>>, bool) {
        let (wp, ws) = (wide(path), wide(sec));
        let mut buf = vec![0u16; SEC_BUF_CHARS];
        // SAFETY: buf fasst SEC_BUF_CHARS Zeichen.
        let n = unsafe { GetPrivateProfileSectionW(ws.as_ptr(), buf.as_mut_ptr(), SEC_BUF_CHARS as u32, wp.as_ptr()) }
            as usize;
        if n >= SEC_BUF_CHARS.saturating_sub(2) {
            return (None, true);
        }
        let len = if n == 0 { 2 } else { n.saturating_add(1) };
        buf.truncate(len);
        (Some(buf), false)
    }

    /// Sektionsnamen in Dateireihenfolge; `true` = Namensliste passte nicht in den Puffer.
    pub fn section_names(path: &str) -> (Vec<Vec<u16>>, bool) {
        let wp = wide(path);
        let mut buf = vec![0u16; NAMES_BUF_CHARS];
        // SAFETY: buf fasst NAMES_BUF_CHARS Zeichen.
        let n =
            unsafe { GetPrivateProfileSectionNamesW(buf.as_mut_ptr(), NAMES_BUF_CHARS as u32, wp.as_ptr()) } as usize;
        if n >= NAMES_BUF_CHARS.saturating_sub(2) {
            return (Vec::new(), true);
        }
        let names =
            buf.get(..n).unwrap_or(&[]).split(|&c| c == 0).take_while(|s| !s.is_empty()).map(<[u16]>::to_vec).collect();
        (names, false)
    }
}
