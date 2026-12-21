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
    let Some(cap) = dst.len().checked_sub(1) else {
        return;
    };
    let src = wstr(src);
    let n = src.len().min(cap);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

/// Text aus einem Rust-Literal (fuer Tests und feste Schluesselwoerter).
// Unter Windows ist WChar = u16 und die Umwandlung leer, in den Linux-Tests (u32) noetig.
#[allow(clippy::useless_conversion)]
pub fn w(s: &str) -> Vec<WChar> {
    s.encode_utf16().map(WChar::from).collect()
}
