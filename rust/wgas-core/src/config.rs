//! config.ini auswerten und schreiben (bis 1.9 `LoadConfig`/`WriteConfigText` in common.cpp).
//!
//! Datei, BOM-Pruefung und die Profile-API bleiben in C++: Rust bekommt die Sektionstexte (Zeilen nullgetrennt,
//! wie `GetPrivateProfileSectionW` sie liefert) und meldet Fehler als Code mit Feldern; den Text dazu erzeugt C++
//! mit den uebersetzten Meldungen. Reihenfolge der Pruefungen und erster gemeldeter Fehler wie in 1.9.
//! Ohne Allokation und ohne Indexierung, die einen Panic ausloesen koennte.
// Der Fehlertyp traegt den Schluessel als festes Feld: bewusst ohne Box (keine Allokation).
#![allow(clippy::result_large_err)]

use crate::WChar;
use crate::decide::{reset_config, rule_strong_enough};
use crate::text::{str_copy, wstr};
use crate::types::*;
use crate::validate::{
    is_valid_dns_suffix, is_valid_rule_name, is_valid_tunnel_name, mac_is_zero, parse_mac, parse_uint, starts_with_i,
    str_ieq,
};

/// Fehlercodes (gleiche Werte in src/wgas_core.h, `WGAS_CFG_*`).
pub mod code {
    pub const NONE: u32 = 0;
    pub const INVALID_LINE: u32 = 1;
    pub const UNKNOWN_KEY: u32 = 2;
    pub const DUPLICATE_KEY: u32 = 3;
    pub const DEFAULT_TUNNEL: u32 = 4;
    pub const DEBOUNCE: u32 = 5;
    pub const NO_NETWORK: u32 = 6;
    pub const CAPTIVE_PORTAL: u32 = 7;
    pub const HEALTH_CHECK: u32 = 8;
    pub const FALLBACK_TUNNEL: u32 = 9;
    pub const LEAK_PROTECTION: u32 = 10;
    pub const TOO_MANY_TUNNELS: u32 = 11;
    pub const DUPLICATE_SECTION: u32 = 12;
    pub const UNKNOWN_SECTION: u32 = 13;
    pub const INVALID_RULE_NAME: u32 = 14;
    pub const TOO_MANY_RULES: u32 = 15;
    pub const RULE_TYPE: u32 = 16;
    pub const RULE_GATEWAY_MAC: u32 = 17;
    pub const RULE_BSSID: u32 = 18;
    pub const RULE_DNS_SUFFIX: u32 = 19;
    pub const RULE_SSID: u32 = 20;
    pub const RULE_TUNNEL_MISSING: u32 = 21;
    pub const RULE_TUNNEL_NAME: u32 = 22;
    pub const RULE_NONE_TOO_WEAK: u32 = 23;
    pub const RULE_NO_FEATURE: u32 = 24;
    pub const SECTION_TOO_LARGE: u32 = 25;
    pub const TOO_MANY_SECTIONS: u32 = 26;
}

/// Laenge des Schluessels in Fehlermeldungen (wie der Puffer in `SplitLine`).
pub const K_KEY_LEN: usize = 64;
/// Rohwerte ab dieser Laenge gelten als zu lang (Puffer `raw[512]` in `ReadKey`).
const K_RAW_LEN: usize = 511;
/// Sektion `[general]` in `ConfigErr::section`.
pub const SECTION_GENERAL: i32 = -1;

/// Eine Sektion: Name und Text (Zeilen nullgetrennt, Ende = leere Zeile). `body = None`: nicht gelesen (leer).
#[derive(Clone, Copy)]
pub struct SectionText<'a> {
    pub name: &'a [WChar],
    pub body: Option<&'a [WChar]>,
    /// Text passte nicht in den Puffer der Profile-API (Fehler erst an der Stelle, an der 1.9 ihn las).
    pub too_large: bool,
}

/// Erster Fehler: Code, Sektion (Index in `sections` oder [`SECTION_GENERAL`]), Schluessel, Zahl (Grenze).
#[derive(Clone, Copy, Debug)]
pub struct ConfigErr {
    pub code: u32,
    pub section: i32,
    pub key: [WChar; K_KEY_LEN],
    pub number: i32,
}

impl ConfigErr {
    fn new(code: u32, section: i32) -> Self {
        ConfigErr { code, section, key: [0; K_KEY_LEN], number: 0 }
    }
    fn with_key(code: u32, section: i32, key: &[WChar]) -> Self {
        let mut e = Self::new(code, section);
        str_copy(&mut e.key, key);
        e
    }
    fn with_number(code: u32, section: i32, number: usize) -> Self {
        let mut e = Self::new(code, section);
        e.number = i32::try_from(number).unwrap_or(i32::MAX);
        e
    }
}

const fn ch(c: char) -> WChar {
    c as WChar
}

/// Literal als Feld von `WChar` (nur ASCII), zur Uebersetzungszeit.
macro_rules! wlit {
    ($s:literal) => {{
        const B: &[u8] = $s.as_bytes();
        const N: usize = B.len();
        const W: [WChar; N] = {
            let mut w = [0 as WChar; N];
            let mut i = 0;
            while i < N {
                w[i] = B[i] as WChar;
                i += 1;
            }
            w
        };
        &W
    }};
}

fn is_blank(c: WChar) -> bool {
    c == ch(' ') || c == ch('\t')
}

/// Zeilen eines Sektionstexts bis zur ersten leeren Zeile (wie `for (p = secBuf; *p; p += wcslen(p) + 1)`).
fn lines(body: &[WChar]) -> impl Iterator<Item = &[WChar]> {
    body.split(|&c| c == 0).take_while(|l| !l.is_empty())
}

enum Split<'a> {
    Skip,
    Invalid,
    Pair(&'a [WChar], &'a [WChar]),
}

/// `SplitLine`: Kommentar/Leerzeile, ungueltig (kein '=', leerer oder zu langer Schluessel) oder Schluessel + Rohwert.
fn split_line(line: &[WChar]) -> Split<'_> {
    let start = line.iter().position(|&c| !is_blank(c)).unwrap_or(line.len());
    let rest = line.get(start..).unwrap_or(&[]);
    match rest.first() {
        None => return Split::Skip,
        Some(&c) if c == ch(';') || c == ch('#') => return Split::Skip,
        _ => {}
    }
    // Schluessel hoechstens K_KEY_LEN - 1 Zeichen, danach muss '=' folgen
    let eq = rest.iter().take(K_KEY_LEN).position(|&c| c == ch('='));
    let Some(eq) = eq.filter(|&i| i < K_KEY_LEN) else {
        return Split::Invalid;
    };
    let Some((key, value)) = rest.split_at_checked(eq) else {
        return Split::Invalid;
    };
    let key_end = key.iter().rposition(|&c| !is_blank(c)).map_or(0, |i| i + 1);
    let key = key.get(..key_end).unwrap_or(&[]);
    if key.is_empty() {
        return Split::Invalid;
    }
    Split::Pair(key, value.get(1..).unwrap_or(&[]))
}

/// `CleanValue`: Leerraum und Kommentar am Ende entfernen; "..." schuetzt den Inhalt.
fn clean_value(v: &[WChar]) -> &[WChar] {
    let start = v.iter().position(|&c| !is_blank(c)).unwrap_or(v.len());
    let s = v.get(start..).unwrap_or(&[]);
    if s.first() == Some(&ch('"')) {
        let inner = s.get(1..).unwrap_or(&[]);
        let end = inner.iter().position(|&c| c == ch('"')).unwrap_or(inner.len());
        return inner.get(..end).unwrap_or(&[]);
    }
    let mut end = s.len();
    for (i, &c) in s.iter().enumerate() {
        let after_blank = i == 0 || s.get(i - 1).is_some_and(|&p| is_blank(p));
        if (c == ch(';') || c == ch('#')) && after_blank {
            end = i;
            break;
        }
    }
    let s = s.get(..end).unwrap_or(&[]);
    let end = s.iter().rposition(|&c| !is_blank(c)).map_or(0, |i| i + 1);
    s.get(..end).unwrap_or(&[])
}

enum Read<'a> {
    Missing,
    TooLong,
    Value(&'a [WChar]),
}

/// `ReadKey`: erster Eintrag mit diesem Schluessel; zu lang ab `cap` Zeichen nach dem Kuerzen.
fn read_key<'a>(body: &'a [WChar], key: &[WChar], cap: usize) -> Read<'a> {
    for line in lines(body) {
        let Split::Pair(k, raw) = split_line(line) else { continue };
        if !str_ieq(k, key) {
            continue;
        }
        if raw.len() >= K_RAW_LEN {
            return Read::TooLong;
        }
        let v = clean_value(raw);
        return if v.len() >= cap { Read::TooLong } else { Read::Value(v) };
    }
    Read::Missing
}

/// `CheckKeys`: jede Zeile "schluessel = wert", Schluessel erlaubt und hoechstens einmal.
fn check_keys(body: &[WChar], allowed: &[&[WChar]], section: i32) -> Result<(), ConfigErr> {
    let mut seen = [false; 16];
    for line in lines(body) {
        let key = match split_line(line) {
            Split::Skip => continue,
            Split::Invalid => return Err(ConfigErr::new(code::INVALID_LINE, section)),
            Split::Pair(k, _) => k,
        };
        let Some(idx) = allowed.iter().position(|a| str_ieq(key, a)) else {
            return Err(ConfigErr::with_key(code::UNKNOWN_KEY, section, key));
        };
        match seen.get_mut(idx) {
            Some(true) => return Err(ConfigErr::with_key(code::DUPLICATE_KEY, section, key)),
            Some(s) => *s = true,
            None => {}
        }
    }
    Ok(())
}

fn is(v: &[WChar], word: &[WChar]) -> bool {
    str_ieq(v, word)
}

/// `AddTunnel`: Index des (neuen) Tunnels, `None` bei mehr als `K_MAX_TUNNELS`.
pub fn add_tunnel(c: &mut Config, name: &[WChar]) -> Option<i32> {
    let n = usize::try_from(c.tunnel_count).unwrap_or(0).min(K_MAX_TUNNELS);
    if let Some(i) = c.tunnels.iter().take(n).position(|t| str_ieq(t, name)) {
        return i32::try_from(i).ok();
    }
    let slot = c.tunnels.get_mut(n)?;
    str_copy(slot, name);
    c.tunnel_count = i32::try_from(n + 1).ok()?;
    i32::try_from(n).ok()
}

fn add_tunnel_or_err(c: &mut Config, name: &[WChar], section: i32) -> Result<i32, ConfigErr> {
    add_tunnel(c, name).ok_or(ConfigErr::with_number(code::TOO_MANY_TUNNELS, section, K_MAX_TUNNELS))
}

/// `ParseKind`
pub fn parse_kind(s: &[WChar]) -> Option<IfKind> {
    if is(s, wlit!("ethernet")) || is(s, wlit!("lan")) {
        Some(IfKind::ETHERNET)
    } else if is(s, wlit!("wifi")) || is(s, wlit!("wlan")) {
        Some(IfKind::WIFI)
    } else if is(s, wlit!("mobile")) || is(s, wlit!("mobilfunk")) {
        Some(IfKind::MOBILE)
    } else if is(s, wlit!("other")) {
        Some(IfKind::OTHER)
    } else {
        None
    }
}

/// Laenge in UTF-8-Bytes; `None` bei ungueltigem Text (einzelne Surrogates, ausserhalb Unicode).
fn utf8_len(s: &[WChar]) -> Option<usize> {
    let mut n = 0usize;
    let mut it = s.iter().copied().peekable();
    while let Some(c) = it.next() {
        let c = u32::from(c);
        n += match c {
            0..=0x7F => 1,
            0x80..=0x7FF => 2,
            0xD800..=0xDBFF if cfg!(windows) => {
                it.next_if(|&l| (0xDC00..=0xDFFF).contains(&u32::from(l)))?;
                4
            }
            0xD800..=0xDFFF => return None,
            0x800..=0xFFFF => 3,
            0x1_0000..=0x10_FFFF => 4,
            _ => return None,
        };
    }
    Some(n)
}

/// Wertet [general] und die Sektionen (alle Namen in Dateireihenfolge, auch [general]) aus.
/// `too_many_sections`: die Namensliste passte nicht in den Puffer (gemeldet nach den Fehlern in [general]).
pub fn parse_config(
    general: &SectionText,
    sections: &[SectionText],
    too_many_sections: bool,
    c: &mut Config,
) -> Result<(), ConfigErr> {
    parse_config_iter(general, sections.iter().copied(), too_many_sections, c)
}

/// Wie [`parse_config`], die Sektionen als Iterator (C-Schnittstelle: ohne Zwischenspeicher).
pub fn parse_config_iter<'a>(
    general: &SectionText,
    sections: impl Iterator<Item = SectionText<'a>>,
    too_many_sections: bool,
    c: &mut Config,
) -> Result<(), ConfigErr> {
    const GENERAL_KEYS: [&[WChar]; 7] = [
        wlit!("default_tunnel"),
        wlit!("debounce_ms"),
        wlit!("no_network"),
        wlit!("captive_portal"),
        wlit!("health_check"),
        wlit!("fallback_tunnel"),
        wlit!("leak_protection"),
    ];
    const RULE_KEYS: [&[WChar]; 6] =
        [wlit!("type"), wlit!("ssid"), wlit!("bssid"), wlit!("gateway_mac"), wlit!("dns_suffix"), wlit!("tunnel")];
    const G: i32 = SECTION_GENERAL;
    reset_config(c);

    if general.too_large {
        return Err(ConfigErr::new(code::SECTION_TOO_LARGE, G));
    }
    let gb = general.body.unwrap_or(&[]);
    check_keys(gb, &GENERAL_KEYS, G)?;
    match read_key(gb, wlit!("default_tunnel"), K_NAME_LEN) {
        Read::Value(v) if is_valid_tunnel_name(v) => c.default_tunnel = add_tunnel_or_err(c, v, G)?,
        _ => return Err(ConfigErr::new(code::DEFAULT_TUNNEL, G)),
    }
    match read_key(gb, wlit!("debounce_ms"), 16) {
        Read::Missing => {}
        Read::Value(v) => match parse_uint(v) {
            Some(ms) if (500..=10000).contains(&ms) => c.debounce_ms = ms,
            _ => return Err(ConfigErr::new(code::DEBOUNCE, G)),
        },
        Read::TooLong => return Err(ConfigErr::new(code::DEBOUNCE, G)),
    }
    match read_key(gb, wlit!("no_network"), 8) {
        Read::Missing => {}
        Read::Value(v) if is(v, wlit!("on")) => c.no_network_on = true,
        Read::Value(v) if is(v, wlit!("off")) => {}
        _ => return Err(ConfigErr::new(code::NO_NETWORK, G)),
    }
    match read_key(gb, wlit!("captive_portal"), 8) {
        Read::Missing => {}
        Read::Value(v) if is(v, wlit!("ignore")) => c.captive_wait = false,
        Read::Value(v) if is(v, wlit!("wait")) => c.captive_wait = true,
        _ => return Err(ConfigErr::new(code::CAPTIVE_PORTAL, G)),
    }
    match read_key(gb, wlit!("health_check"), 8) {
        Read::Missing => {}
        Read::Value(v) if is(v, wlit!("on")) => c.health_check = true,
        Read::Value(v) if is(v, wlit!("off")) => c.health_check = false,
        _ => return Err(ConfigErr::new(code::HEALTH_CHECK, G)),
    }
    // Ersatztunnel: leer oder "none" = keiner. Ob er installiert ist, prueft wgas check (wie bei Regeln).
    match read_key(gb, wlit!("fallback_tunnel"), K_NAME_LEN) {
        Read::Missing => {}
        Read::Value(v) if v.is_empty() || is(v, wlit!("none")) => {}
        Read::Value(v) if is_valid_tunnel_name(v) => c.fallback_tunnel = add_tunnel_or_err(c, v, G)?,
        _ => return Err(ConfigErr::new(code::FALLBACK_TUNNEL, G)),
    }
    match read_key(gb, wlit!("leak_protection"), 16) {
        Read::Missing => {}
        Read::Value(v) if is(v, wlit!("switching")) => c.leak_mode = LeakMode::SWITCHING,
        Read::Value(v) if is(v, wlit!("strict")) => c.leak_mode = LeakMode::STRICT,
        Read::Value(v) if is(v, wlit!("off")) => c.leak_mode = LeakMode::OFF,
        _ => return Err(ConfigErr::new(code::LEAK_PROTECTION, G)),
    }
    if too_many_sections {
        return Err(ConfigErr::new(code::TOO_MANY_SECTIONS, G));
    }

    let mut seen_general = false;
    for (i, sec) in sections.enumerate() {
        let si = i32::try_from(i).unwrap_or(i32::MAX);
        let name = wstr(sec.name);
        if is(name, wlit!("general")) {
            if seen_general {
                return Err(ConfigErr::new(code::DUPLICATE_SECTION, si));
            }
            seen_general = true;
            continue;
        }
        if !starts_with_i(name, wlit!("network.")) {
            return Err(ConfigErr::new(code::UNKNOWN_SECTION, si));
        }
        let rname = name.get(8..).unwrap_or(&[]);
        if !is_valid_rule_name(rname) {
            return Err(ConfigErr::new(code::INVALID_RULE_NAME, si));
        }
        let count = usize::try_from(c.rule_count).unwrap_or(0).min(K_MAX_RULES);
        if c.rules.iter().take(count).any(|r| str_ieq(&r.name, rname)) {
            return Err(ConfigErr::new(code::DUPLICATE_SECTION, si));
        }
        if count >= K_MAX_RULES {
            return Err(ConfigErr::with_number(code::TOO_MANY_RULES, si, K_MAX_RULES));
        }
        if sec.too_large {
            return Err(ConfigErr::new(code::SECTION_TOO_LARGE, si));
        }
        let body = sec.body.unwrap_or(&[]);
        check_keys(body, &RULE_KEYS, si)?;
        let rule = parse_rule(c, rname, body, si)?;
        if let Some(slot) = c.rules.get_mut(count) {
            *slot = rule;
            c.rule_count = i32::try_from(count + 1).unwrap_or(i32::MAX);
        }
    }
    Ok(())
}

fn parse_rule(c: &mut Config, rname: &[WChar], body: &[WChar], si: i32) -> Result<Rule, ConfigErr> {
    let fail = |code| Err(ConfigErr::new(code, si));
    let mut r = Rule::zeroed();
    str_copy(&mut r.name, rname);
    r.tunnel = K_NO_TUNNEL;
    match read_key(body, wlit!("type"), 16) {
        Read::Missing => {}
        Read::Value(v) if parse_kind(v).is_some() => {
            r.kind = parse_kind(v).unwrap_or_default();
            r.has_kind = true;
        }
        _ => return fail(code::RULE_TYPE),
    }
    match read_key(body, wlit!("gateway_mac"), 32) {
        Read::Missing => {}
        Read::Value(v) => match parse_mac(v) {
            Some(m) if !mac_is_zero(&m) => {
                r.gw_mac = m;
                r.has_mac = true;
            }
            _ => return fail(code::RULE_GATEWAY_MAC),
        },
        Read::TooLong => return fail(code::RULE_GATEWAY_MAC),
    }
    match read_key(body, wlit!("bssid"), 32) {
        Read::Missing => {}
        Read::Value(v) => match parse_mac(v) {
            Some(m) if !mac_is_zero(&m) => {
                r.bssid = m;
                r.has_bssid = true;
            }
            _ => return fail(code::RULE_BSSID),
        },
        Read::TooLong => return fail(code::RULE_BSSID),
    }
    match read_key(body, wlit!("dns_suffix"), K_DNS_LEN) {
        Read::Missing => {}
        Read::Value([]) => {}
        Read::Value(v) if is_valid_dns_suffix(v) => {
            str_copy(&mut r.dns_suffix, v);
            r.has_dns = true;
        }
        _ => return fail(code::RULE_DNS_SUFFIX),
    }
    match read_key(body, wlit!("ssid"), K_SSID_LEN) {
        Read::Missing => {}
        Read::Value([]) => {}
        Read::Value(v) if utf8_len(v).is_some_and(|n| (1..=32).contains(&n)) => {
            str_copy(&mut r.ssid, v);
            r.has_ssid = true;
        }
        _ => return fail(code::RULE_SSID),
    }
    let Read::Value(t) = read_key(body, wlit!("tunnel"), K_NAME_LEN) else {
        return fail(code::RULE_TUNNEL_MISSING);
    };
    if !is(t, wlit!("none")) {
        if !is_valid_tunnel_name(t) {
            return fail(code::RULE_TUNNEL_NAME);
        }
        r.tunnel = add_tunnel_or_err(c, t, si)?;
    }
    if !rule_strong_enough(&r) {
        return fail(if r.tunnel == K_NO_TUNNEL { code::RULE_NONE_TOO_WEAK } else { code::RULE_NO_FEATURE });
    }
    Ok(r)
}

// ------------------------------------------------------------ Schreiben

/// Schreibt in einen festen Puffer und zaehlt auch, was nicht mehr hineinpasst.
struct Out<'a> {
    buf: &'a mut [WChar],
    len: usize,
}

impl Out<'_> {
    fn c(&mut self, c: WChar) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = c;
        }
        self.len = self.len.saturating_add(1);
    }
    fn w(&mut self, s: &[WChar]) {
        for &c in wstr(s) {
            self.c(c);
        }
    }
    fn a(&mut self, s: &str) {
        for b in s.bytes() {
            self.c(WChar::from(b));
        }
    }
    fn uint(&mut self, v: u32) {
        let mut digits = [0u8; 10];
        let (mut v, mut n) = (v, 0);
        loop {
            if let Some(d) = digits.get_mut(n) {
                *d = b'0' + (v % 10) as u8;
            }
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for &d in digits.iter().take(n).rev() {
            self.c(WChar::from(d));
        }
    }
    fn mac(&mut self, m: &[u8; 6]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in m.iter().enumerate() {
            if i > 0 {
                self.c(ch(':'));
            }
            for nib in [b >> 4, b & 15] {
                self.c(WChar::from(HEX.get(usize::from(nib)).copied().unwrap_or(b'0')));
            }
        }
    }
}

/// `KindKey`
fn kind_key(k: IfKind) -> &'static str {
    match k {
        IfKind::ETHERNET => "ethernet",
        IfKind::WIFI => "wifi",
        IfKind::MOBILE => "mobile",
        _ => "other",
    }
}

/// `AppendValue`: Wert, wenn noetig in "..."; `false`, wenn nicht darstellbar (Anfuehrungszeichen, Steuerzeichen).
fn append_value(o: &mut Out, key: &str, v: &[WChar]) -> bool {
    let v = wstr(v);
    let mut quote = v.first() == Some(&ch(' ')) || v.last() == Some(&ch(' '));
    for &c in v {
        if c == ch('"') || c < 0x20 {
            return false;
        }
        if c == ch(';') || c == ch('#') {
            quote = true;
        }
    }
    o.a(key);
    o.a(" = ");
    if quote {
        o.c(ch('"'));
    }
    o.w(v);
    if quote {
        o.c(ch('"'));
    }
    o.a("\r\n");
    true
}

fn tunnel_name(c: &Config, idx: i32) -> Option<&[WChar]> {
    let n = usize::try_from(c.tunnel_count).unwrap_or(0).min(K_MAX_TUNNELS);
    usize::try_from(idx).ok().filter(|&i| i < n).and_then(|i| c.tunnels.get(i)).map(|t| &t[..])
}

fn write_body(c: &Config, o: &mut Out) -> bool {
    let Some(def) = tunnel_name(c, c.default_tunnel) else { return false };
    o.a("; WG-AutoSwitch configuration (written by WG-AutoSwitch)\r\n");
    o.a("; Features of the current network: wgas check   Apply: wgas reload\r\n\r\n[general]\r\n");
    o.a("default_tunnel = ");
    o.w(def);
    o.a("\r\ndebounce_ms = ");
    o.uint(c.debounce_ms);
    o.a("\r\nno_network = ");
    o.a(if c.no_network_on { "on" } else { "off" });
    o.a("\r\ncaptive_portal = ");
    o.a(if c.captive_wait { "wait" } else { "ignore" });
    o.a("\r\n");
    // Neue Schluessel nur abweichend von der Voreinstellung schreiben (aeltere Versionen lehnen sie ab).
    if !c.health_check {
        o.a("health_check = off\r\n");
    }
    if c.fallback_tunnel != K_NO_TUNNEL {
        let Some(fb) = tunnel_name(c, c.fallback_tunnel) else { return false };
        o.a("fallback_tunnel = ");
        o.w(fb);
        o.a("\r\n");
    }
    match c.leak_mode {
        LeakMode::OFF => o.a("leak_protection = off\r\n"),
        LeakMode::STRICT => o.a("leak_protection = strict\r\n"),
        LeakMode::SWITCHING => {}
        _ => return false,
    }
    for r in crate::decide::rules(c) {
        if !is_valid_rule_name(&r.name) {
            return false;
        }
        let tunnel = if r.tunnel == K_NO_TUNNEL {
            None
        } else {
            match tunnel_name(c, r.tunnel) {
                Some(t) => Some(t),
                None => return false,
            }
        };
        if r.has_dns && !is_valid_dns_suffix(&r.dns_suffix) {
            return false;
        }
        o.a("\r\n[network.");
        o.w(&r.name);
        o.a("]\r\n");
        if r.has_kind {
            o.a("type = ");
            o.a(kind_key(r.kind));
            o.a("\r\n");
        }
        if r.has_ssid && !append_value(o, "ssid", &r.ssid) {
            return false;
        }
        if r.has_bssid {
            o.a("bssid = ");
            o.mac(&r.bssid);
            o.a("\r\n");
        }
        if r.has_mac {
            o.a("gateway_mac = ");
            o.mac(&r.gw_mac);
            o.a("\r\n");
        }
        if r.has_dns {
            o.a("dns_suffix = ");
            o.w(&r.dns_suffix);
            o.a("\r\n");
        }
        o.a("tunnel = ");
        match tunnel {
            Some(t) => o.w(t),
            None => o.a("none"),
        }
        o.a("\r\n");
    }
    true
}

/// Text fuer config.ini (`WriteConfigText`). `true` nur, wenn alles gueltig ist und der Text samt
/// 2 Zeichen Reserve in `out` passt; sonst ist `out` leer (falls es Platz fuer das Nullzeichen hat).
pub fn write_config(c: &Config, out: &mut [WChar]) -> bool {
    let mut o = Out { buf: out, len: 0 };
    let ok = write_body(c, &mut o);
    let len = o.len;
    let fits = len.saturating_add(2) < out.len();
    match out.get_mut(if ok && fits { len } else { 0 }) {
        Some(slot) => *slot = 0,
        None => return false,
    }
    ok && fits
}
