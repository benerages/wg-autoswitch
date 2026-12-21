//! Zeichenketten fester Laenge wie in den C++-Structs (nullterminiert, `WChar`).
//!
//! Bewusst ohne Umweg ueber `String`: SSIDs und Namen koennen einzelne Surrogates enthalten, die eine
//! Umwandlung in UTF-8 veraendern wuerde. Alles bleibt `&[WChar]`, verglichen wird Einheit fuer Einheit.

use crate::WChar;

/// Text bis zum ersten Nullzeichen (ohne dieses); ohne Nullzeichen der ganze Puffer.
pub fn wstr(buf: &[WChar]) -> &[WChar] {
    match buf.iter().position(|&c| c == 0) {
        Some(n) => &buf[..n],
        None => buf,
    }
}

/// Kopiert `src` (bis zu dessen Nullzeichen) nach `dst` und schneidet auf `dst.len() - 1` Zeichen ab;
/// `dst` ist danach immer nullterminiert (wie `StrCopy` in decide.h). Ein leerer Puffer bleibt leer.
pub fn str_copy(dst: &mut [WChar], src: &[WChar]) {
    // Ohne Indexierung: kein Grenzpruefungs-Panic moeglich (und keine Panic-Laufzeit im Programm).
    let Some((last, head)) = dst.split_last_mut() else {
        return;
    };
    let mut n = 0;
    for (d, &c) in head.iter_mut().zip(wstr(src)) {
        *d = c;
        n += 1;
    }
    match head.get_mut(n) {
        Some(slot) => *slot = 0,
        None => *last = 0,
    }
}

/// Text aus einem Rust-Literal (fuer Tests und feste Schluesselwoerter), kodiert wie `L"..."` der C++-Seite:
/// UTF-16 unter Windows, UTF-32 (ein Zeichen = eine Einheit) in den Linux-Tests.
#[cfg(windows)]
pub fn w(s: &str) -> Vec<WChar> {
    s.encode_utf16().collect()
}

/// Text aus einem Rust-Literal (fuer Tests und feste Schluesselwoerter), kodiert wie `L"..."` der C++-Seite:
/// UTF-16 unter Windows, UTF-32 (ein Zeichen = eine Einheit) in den Linux-Tests.
#[cfg(not(windows))]
pub fn w(s: &str) -> Vec<WChar> {
    s.chars().map(|c| c as WChar).collect()
}
