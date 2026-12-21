//! Kleine Helfer und Pruefungen (src/decide.h: StrIEq bis CompareVersion), Einheit fuer Einheit wie in C++.
//!
//! Eingaben sind Textausschnitte; ein Nullzeichen beendet den Text (wie in C++). Gross-/Kleinschreibung wird
//! nur fuer A-Z angeglichen.

use crate::WChar;
use crate::text::wstr;
use crate::types::{K_DNS_LEN, K_NAME_LEN, K_RULE_LEN};

const fn ch(c: char) -> WChar {
    c as WChar
}

pub fn ascii_lower(c: WChar) -> WChar {
    if (ch('A')..=ch('Z')).contains(&c) {
        c - ch('A') + ch('a')
    } else {
        c
    }
}

fn is_digit(c: WChar) -> bool {
    (ch('0')..=ch('9')).contains(&c)
}

fn is_alnum(c: WChar) -> bool {
    (ch('a')..=ch('z')).contains(&c) || (ch('A')..=ch('Z')).contains(&c) || is_digit(c)
}

/// Zeichen an Position `i`, 0 hinter dem Ende (wie das Nullzeichen in C++).
fn at(s: &[WChar], i: usize) -> WChar {
    s.get(i).copied().unwrap_or(0)
}

pub fn str_eq(a: &[WChar], b: &[WChar]) -> bool {
    wstr(a) == wstr(b)
}

pub fn str_ieq(a: &[WChar], b: &[WChar]) -> bool {
    let (a, b) = (wstr(a), wstr(b));
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(&x, &y)| ascii_lower(x) == ascii_lower(y))
}

pub fn starts_with_i(s: &[WChar], prefix: &[WChar]) -> bool {
    let (s, prefix) = (wstr(s), wstr(prefix));
    s.len() >= prefix.len() && str_ieq(&s[..prefix.len()], prefix)
}

pub fn contains_i(s: &[WChar], needle: &[WChar]) -> bool {
    let (s, needle) = (wstr(s), wstr(needle));
    needle.is_empty() || (0..s.len()).any(|i| starts_with_i(&s[i..], needle))
}

fn hex_val(c: WChar) -> Option<u8> {
    match c {
        _ if is_digit(c) => Some((c - ch('0')) as u8),
        _ if (ch('a')..=ch('f')).contains(&c) => Some((c - ch('a')) as u8 + 10),
        _ if (ch('A')..=ch('F')).contains(&c) => Some((c - ch('A')) as u8 + 10),
        _ => None,
    }
}

/// "00:11:22:aa:bb:cc" oder "00-11-22-AA-BB-CC".
pub fn parse_mac(s: &[WChar]) -> Option<[u8; 6]> {
    let s = wstr(s);
    let mut out = [0u8; 6];
    let mut p = 0;
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_val(at(s, p))?;
        let lo = hex_val(at(s, p + 1))?;
        *byte = hi * 16 + lo;
        p += 2;
        if i < 5 {
            let sep = at(s, p);
            if sep != ch(':') && sep != ch('-') {
                return None;
            }
            p += 1;
        }
    }
    (p == s.len()).then_some(out)
}

pub fn mac_eq(a: &[u8; 6], b: &[u8; 6]) -> bool {
    a == b
}

pub fn mac_is_zero(m: &[u8; 6]) -> bool {
    m.iter().all(|&b| b == 0)
}

/// Nur Ziffern, hoechstens 9 Stellen (kein Ueberlauf moeglich).
pub fn parse_uint(s: &[WChar]) -> Option<u32> {
    let s = wstr(s);
    if s.is_empty() || s.len() > 9 || !s.iter().all(|&c| is_digit(c)) {
        return None;
    }
    Some(s.iter().fold(0u32, |v, &c| v * 10 + u32::from(c - ch('0'))))
}

/// "2,5", "2.5", "3" -> Millisekunden; hoechstens 100 s und drei Nachkommastellen.
pub fn parse_seconds(s: &[WChar]) -> Option<u32> {
    let s = wstr(s);
    let mut p = 0;
    while at(s, p) == ch(' ') {
        p += 1;
    }
    let (mut whole, mut frac, mut scale, mut digits) = (0u32, 0u32, 1000u32, 0);
    while is_digit(at(s, p)) {
        whole = whole * 10 + u32::from(at(s, p) - ch('0'));
        if whole > 100 {
            return None;
        }
        p += 1;
        digits += 1;
    }
    if at(s, p) == ch(',') || at(s, p) == ch('.') {
        p += 1;
        let mut n = 0;
        while is_digit(at(s, p)) {
            if n >= 3 {
                return None;
            }
            scale /= 10;
            frac += u32::from(at(s, p) - ch('0')) * scale;
            p += 1;
            n += 1;
            digits += 1;
        }
    }
    while at(s, p) == ch(' ') {
        p += 1;
    }
    (p == s.len() && digits > 0).then_some(whole * 1000 + frac)
}

/// Reservierte Windows-Geraetenamen (CON, PRN, AUX, NUL, COM1-9, LPT1-9), auch mit Endung.
pub fn is_reserved_dos_name(s: &[WChar]) -> bool {
    let s = wstr(s);
    let base: Vec<WChar> = s
        .iter()
        .copied()
        .take_while(|&c| c != ch('.'))
        .map(ascii_lower)
        .collect();
    let is = |name: &str| base.iter().copied().eq(name.chars().map(ch));
    match base.len() {
        3 => is("con") || is("prn") || is("aux") || is("nul"),
        4 => {
            (ch('1')..=ch('9')).contains(&base[3])
                && (is_prefix(&base, "com") || is_prefix(&base, "lpt"))
        }
        _ => false,
    }
}

fn is_prefix(base: &[WChar], p: &str) -> bool {
    base.iter()
        .copied()
        .zip(p.chars().map(ch))
        .all(|(a, b)| a == b)
}

/// Tunnelname wie WireGuard fuer Windows: [A-Za-z0-9_=+.-], 1..32 Zeichen, nicht "none", nicht auf "."
/// endend, kein reservierter Geraetename.
pub fn is_valid_tunnel_name(s: &[WChar]) -> bool {
    let s = wstr(s);
    let ok = |c: WChar| is_alnum(c) || [ch('_'), ch('='), ch('+'), ch('.'), ch('-')].contains(&c);
    !s.is_empty()
        && s.len() < K_NAME_LEN
        && s.iter().all(|&c| ok(c))
        && !str_ieq(s, &[ch('n'), ch('o'), ch('n'), ch('e')])
        && s.last() != Some(&ch('.'))
        && !is_reserved_dos_name(s)
}

pub fn is_valid_rule_name(s: &[WChar]) -> bool {
    let s = wstr(s);
    let ok = |c: WChar| is_alnum(c) || [ch('_'), ch('.'), ch('-')].contains(&c);
    !s.is_empty() && s.len() < K_RULE_LEN && s.iter().all(|&c| ok(c))
}

pub fn is_valid_dns_suffix(s: &[WChar]) -> bool {
    let s = wstr(s);
    let ok = |c: WChar| is_alnum(c) || c == ch('.') || c == ch('-');
    !s.is_empty() && s.len() < K_DNS_LEN && s.iter().all(|&c| ok(c))
}

/// "1.2.3" oder "v1.2.3" -> [1,2,3]; genau drei Zahlen mit je hoechstens 5 Stellen.
pub fn parse_version(s: &[WChar]) -> Option<[u32; 3]> {
    let s = wstr(s);
    let mut p = usize::from(at(s, 0) == ch('v') || at(s, 0) == ch('V'));
    let mut out = [0u32; 3];
    for (i, part) in out.iter_mut().enumerate() {
        let mut digits = 0;
        while is_digit(at(s, p)) {
            digits += 1;
            if digits > 5 {
                return None;
            }
            *part = *part * 10 + u32::from(at(s, p) - ch('0'));
            p += 1;
        }
        if digits == 0 {
            return None;
        }
        if i < 2 {
            if at(s, p) != ch('.') {
                return None;
            }
            p += 1;
        }
    }
    (p == s.len()).then_some(out)
}

/// <0: a aelter, 0: gleich, >0: a neuer.
pub fn compare_version(a: &[u32; 3], b: &[u32; 3]) -> i32 {
    match a.cmp(b) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}
