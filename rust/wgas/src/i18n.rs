//! Sprachwahl und Uebersetzung (wie src/i18n.cpp). Die Texte stammen aus src/i18n_table.h, der einzigen Quelle
//! auch fuer die C++-Oberflaeche; build.rs erzeugt daraus die sortierte Tabelle. Schluessel = deutscher Text.

use std::sync::atomic::{AtomicU8, Ordering};

include!(concat!(env!("OUT_DIR"), "/i18n_gen.rs"));

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    De,
    En,
}

static LANG: AtomicU8 = AtomicU8::new(1); // Voreinstellung Englisch wie i18n.cpp

pub fn set_lang(l: Lang) {
    LANG.store(if l == Lang::De { 0 } else { 1 }, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    if LANG.load(Ordering::Relaxed) == 0 { Lang::De } else { Lang::En }
}

/// Anzahl der Eintraege (Test: alle Eintraege aus src/i18n_table.h uebernommen).
pub fn table_len() -> usize {
    TABLE.len()
}

/// Text in der aktuellen Sprache; unbekannter Schluessel: der Schluessel selbst (wie `T()`).
pub fn t(key: &'static str) -> &'static str {
    if lang() == Lang::De {
        return key;
    }
    match TABLE.binary_search_by(|(k, _)| (*k).cmp(key)) {
        Ok(i) => TABLE.get(i).map_or(key, |(_, en)| en),
        Err(_) => key,
    }
}

/// Wie `t`, fuer zur Laufzeit gebildete Schluessel (z. B. aus einer Tabelle von Texten).
pub fn t_dyn(key: &str) -> Option<&'static str> {
    let i = TABLE.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
    let (k, en) = TABLE.get(i)?;
    Some(if lang() == Lang::De { k } else { en })
}

/// Sprache der Kommandozeile: `HKCU\Software\WgAutoSwitch\Language` ("de"/"en"), sonst Sprache der Benutzeroberflaeche.
#[cfg(windows)]
pub fn lang_for_cli() -> Lang {
    match language_override().as_deref() {
        Some("de") => Lang::De,
        Some("en") => Lang::En,
        _ => from_langid(unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() }),
    }
}

/// Sprache des Dienstes: Sprache der Systemoberflaeche.
#[cfg(windows)]
pub fn lang_for_service() -> Lang {
    from_langid(unsafe { windows_sys::Win32::Globalization::GetSystemDefaultUILanguage() })
}

#[cfg(windows)]
fn from_langid(id: u16) -> Lang {
    const LANG_GERMAN: u16 = 0x07;
    if id & 0x3ff == LANG_GERMAN { Lang::De } else { Lang::En }
}

/// Wert `Language` unter `HKCU\Software\WgAutoSwitch`, kleingeschrieben, nur "de" oder "en".
#[cfg(windows)]
fn language_override() -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};
    let sub: Vec<u16> = "Software\\WgAutoSwitch\0".encode_utf16().collect();
    let name: Vec<u16> = "Language\0".encode_utf16().collect();
    let mut buf = [0u16; 4];
    let mut cb: u32 = 8;
    // SAFETY: Puffer und Laenge passen zusammen; Zeichenketten sind nullterminiert.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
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
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let v = String::from_utf16_lossy(buf.get(..len)?).to_ascii_lowercase();
    matches!(v.as_str(), "de" | "en").then_some(v)
}
