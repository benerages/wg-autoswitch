//! Status-Antwort der Pipe (bis 1.9 `ParseStatus` in common.cpp).
//!
//! Zeilen "TAG<Tab>feld<Tab>..." mit '\n' getrennt. Neue Zeilen und Felder sind abwaertskompatibel: fehlende Felder
//! sind leer, unbekannte Zeilen werden uebergangen. Zahlen wie `_wtoi`/`wcstoul`/`_wcstoui64` der C-Laufzeit.
//! Ohne Allokation und ohne Indexierung, die einen Panic ausloesen koennte.

use crate::WChar;
use crate::config::add_tunnel;
use crate::decide::reset_config;
use crate::text::{str_copy, wstr};
use crate::types::*;
use crate::validate::{is_valid_tunnel_name, parse_mac, str_eq, str_ieq};

/// Tunnel-Dienste insgesamt (Konfiguration + installiert), `kMaxKnown` in src/common.h.
pub const K_MAX_KNOWN: usize = 32;
/// Hauptversion des Statusprotokolls, die diese Version versteht (`kStatusProtoMajor`).
pub const K_STATUS_PROTO_MAJOR: u32 = 2;
/// `TState::Error` (src/common.h)
pub const TSTATE_ERROR: i32 = 5;

/// Spiegel von `TunInfo` (src/common.h).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TunInfo {
    pub name: [WChar; K_NAME_LEN],
    pub state: i32,
    pub rx: u64,
    pub tx: u64,
}

/// Spiegel von `StatusModel` (src/common.h); Bedeutung der Felder siehe dort.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatusModel {
    pub connected: bool,
    pub err: u32,
    pub proto_major: u32,
    pub proto_newer: bool,
    pub installed: bool,
    pub mode: [WChar; 16],
    pub paused_until: u64,
    pub manual_tunnel: [WChar; K_NAME_LEN],
    pub cfg_valid: bool,
    pub cfg_err: [WChar; 512],
    pub target: [WChar; K_NAME_LEN],
    pub captive: bool,
    pub failsafe: bool,
    pub conflict: bool,
    pub snap_ok: bool,
    pub portal: bool,
    pub captive_expired: bool,
    pub tun_list_ok: bool,
    pub portal_login_left: i32,
    pub portal_end_seq: u32,
    pub portal_end_reason: i32,
    pub health_seq: u32,
    pub health_event: i32,
    pub health_tunnel: [WChar; K_NAME_LEN],
    pub fallback_active: bool,
    pub fallback_from: [WChar; K_NAME_LEN],
    pub guard_known: bool,
    pub guard_active: bool,
    pub guard_failed: bool,
    pub guard_seq: u32,
    pub guard_event: i32,
    pub start_err: u32,
    pub start_retry: i32,
    pub conn: i32,
    pub why: [WChar; 768],
    pub n_if: i32,
    pub ifs: [IfInfo; K_MAX_IFS],
    pub if_rule: [[WChar; K_RULE_LEN]; K_MAX_IFS],
    pub n_tun: i32,
    pub tun: [TunInfo; K_MAX_KNOWN],
    pub cfg: Config,
    pub svc_version: [WChar; 16],
    pub state_seq: u64,
}

impl StatusModel {
    /// Alle Bytes 0 (wie `ZeroBytes` in C++).
    pub fn zeroed() -> Self {
        // SAFETY: alle Felder sind Zahlen, bool, Felder davon oder Structs mit derselben Eigenschaft.
        unsafe { core::mem::zeroed() }
    }
}

const fn ch(c: char) -> WChar {
    c as WChar
}

/// Leerraum wie `isspace` im C-Gebietsschema.
fn is_space(c: WChar) -> bool {
    c == ch(' ') || (0x09..=0x0D).contains(&c)
}

/// Vorzeichen und Ziffern nach fuehrendem Leerraum: (negativ, Wert, Ueberlauf). Wert begrenzt auf `max`.
fn digits(s: &[WChar], max: u64) -> (bool, u64, bool) {
    let mut it = s.iter().copied().skip_while(|&c| is_space(c)).peekable();
    let neg = match it.peek() {
        Some(&c) if c == ch('-') => {
            it.next();
            true
        }
        Some(&c) if c == ch('+') => {
            it.next();
            false
        }
        _ => false,
    };
    let (mut v, mut over) = (0u64, false);
    for c in it {
        let Some(d) = c.checked_sub(ch('0')).filter(|&d| d <= 9) else { break };
        match v.checked_mul(10).and_then(|x| x.checked_add(u64::from(d))) {
            Some(x) if x <= max => v = x,
            _ => over = true,
        }
    }
    (neg, v, over)
}

/// `_wtoi`: bei Ueberlauf `i32::MAX` bzw. `i32::MIN` (Verhalten der MSVC-Laufzeit).
pub fn wtoi(s: &[WChar]) -> i32 {
    let (neg, v, over) = digits(s, 1 << 31);
    let v = i64::try_from(v).unwrap_or(i64::MAX);
    let v = if neg { -v } else { v };
    if over {
        return if neg { i32::MIN } else { i32::MAX };
    }
    i32::try_from(v).unwrap_or(if neg { i32::MIN } else { i32::MAX })
}

/// `wcstoul` (32 Bit wie unter Windows): Ueberlauf = `u32::MAX`, "-n" = 2^32 - n.
pub fn wcstoul(s: &[WChar]) -> u32 {
    let (neg, v, over) = digits(s, u64::from(u32::MAX));
    if over {
        return u32::MAX;
    }
    let v = u32::try_from(v).unwrap_or(u32::MAX);
    if neg { v.wrapping_neg() } else { v }
}

/// `_wcstoui64`: Ueberlauf = `u64::MAX`, "-n" = 2^64 - n.
pub fn wcstoui64(s: &[WChar]) -> u64 {
    let (neg, v, over) = digits(s, u64::MAX);
    if over {
        return u64::MAX;
    }
    if neg { v.wrapping_neg() } else { v }
}

/// Aufzaehlungswert: unbekannte Werte (neuerer Dienst, defekte Antwort) auf einen sicheren Wert.
fn status_enum(s: &[WChar], max_valid: i32, fallback: i32) -> i32 {
    let v = wtoi(s);
    if (0..=max_valid).contains(&v) { v } else { fallback }
}

/// Felder einer Zeile (Tab-getrennt); nach dem letzten Feld liefert `next` leere Felder (wie `NextField`).
struct Fields<'a> {
    rest: Option<&'a [WChar]>,
}

impl<'a> Fields<'a> {
    fn next(&mut self) -> &'a [WChar] {
        let Some(rest) = self.rest else { return &[] };
        match rest.iter().position(|&c| c == ch('\t')) {
            Some(i) => {
                self.rest = rest.get(i + 1..);
                rest.get(..i).unwrap_or(&[])
            }
            None => {
                self.rest = None;
                rest
            }
        }
    }
    fn flag(&mut self) -> bool {
        wtoi(self.next()) == 1
    }
}

fn idx(n: i32) -> usize {
    usize::try_from(n).unwrap_or(0)
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Felder auf den Ausgangsstand (jeder Aufruf beginnt neu, das Modell wird wiederverwendet). `state_seq`,
/// `connected`, `err` und `installed` bleiben (setzt der Aufrufer).
fn reset(m: &mut StatusModel) {
    m.proto_major = 0; // sehr alte Dienste senden V nicht
    m.proto_newer = false;
    m.n_if = 0;
    m.n_tun = 0;
    for s in [&mut m.mode[..], &mut m.manual_tunnel, &mut m.cfg_err, &mut m.target, &mut m.why, &mut m.svc_version] {
        if let Some(c) = s.first_mut() {
            *c = 0;
        }
    }
    m.paused_until = 0;
    m.cfg_valid = false;
    m.captive = false;
    m.failsafe = false;
    m.conflict = false;
    m.portal = false;
    m.captive_expired = false;
    m.portal_login_left = 0; // aeltere Dienste senden PLOGIN/PLEND nicht
    m.portal_end_reason = 0;
    m.portal_end_seq = 0;
    m.health_seq = 0; // aeltere Dienste senden HEALTH/OPT2 nicht
    m.health_event = 0;
    m.health_tunnel[0] = 0;
    m.fallback_active = false;
    m.fallback_from[0] = 0;
    m.guard_known = false; // aeltere Dienste senden GUARD nicht
    m.guard_active = false;
    m.guard_failed = false;
    m.guard_seq = 0;
    m.guard_event = 0;
    m.start_err = 0; // START fehlt ohne Startfehler und bei aelteren Diensten
    m.start_retry = 0;
    m.snap_ok = true; // aeltere Dienste senden SNAP/TUNOK nicht
    m.tun_list_ok = true;
    m.conn = 0;
    reset_config(&mut m.cfg);
}

macro_rules! w {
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

/// Wertet die Status-Antwort `rsp` (bis zum ersten Nullzeichen) in `m` aus.
pub fn parse_status(rsp: &[WChar], m: &mut StatusModel) {
    reset(m);
    for line in wstr(rsp).split(|&c| c == ch('\n')) {
        let mut f = Fields { rest: Some(line) };
        let tag = f.next();
        let is = |t: &[WChar]| str_eq(tag, t);
        if is(w!("V")) {
            m.proto_major = wcstoul(f.next()); // "2" oder "2.1": Hauptversion
            m.proto_newer = m.proto_major > K_STATUS_PROTO_MAJOR;
        } else if is(w!("SEQ")) {
            m.state_seq = wcstoui64(f.next());
        } else if is(w!("SVC")) {
            str_copy(&mut m.mode, f.next());
            m.paused_until = wcstoui64(f.next());
            str_copy(&mut m.manual_tunnel, f.next());
        } else if is(w!("VER")) {
            str_copy(&mut m.svc_version, f.next());
        } else if is(w!("CFG")) {
            m.cfg_valid = f.flag();
            str_copy(&mut m.cfg_err, f.next());
        } else if is(w!("OPT")) {
            m.cfg.debounce_ms = wtoi(f.next()) as u32; // wie static_cast<unsigned>(_wtoi(...))
            m.cfg.no_network_on = f.flag();
            m.cfg.captive_wait = f.flag();
            let def = f.next();
            if is_valid_tunnel_name(def) {
                m.cfg.default_tunnel = add_tunnel(&mut m.cfg, def).unwrap_or(-2);
            }
        } else if is(w!("OPT2")) {
            m.cfg.health_check = f.flag();
            let fb = f.next();
            if is_valid_tunnel_name(fb) {
                m.cfg.fallback_tunnel = add_tunnel(&mut m.cfg, fb).unwrap_or(-2);
            }
        } else if is(w!("HEALTH")) {
            m.health_seq = wcstoul(f.next());
            m.health_event = wtoi(f.next());
            str_copy(&mut m.health_tunnel, f.next());
        } else if is(w!("GUARD")) {
            m.guard_known = true;
            m.guard_active = f.flag();
            let mode = wtoi(f.next());
            if let Ok(mode @ 0..=2) = u8::try_from(mode) {
                m.cfg.leak_mode = LeakMode(mode);
            }
            m.guard_seq = wcstoul(f.next());
            m.guard_event = wtoi(f.next());
            m.guard_failed = f.flag(); // fehlt bei aelteren Diensten: 0
        } else if is(w!("START")) {
            m.start_err = wcstoul(f.next());
            m.start_retry = wtoi(f.next()).max(0);
        } else if is(w!("FALLBACK")) {
            m.fallback_active = f.flag();
            str_copy(&mut m.fallback_from, f.next());
        } else if is(w!("TARGET")) {
            str_copy(&mut m.target, f.next());
            m.captive = f.flag();
            m.failsafe = f.flag();
            m.conflict = f.flag();
        } else if is(w!("PLOGIN")) {
            m.portal_login_left = wtoi(f.next()).max(0);
        } else if is(w!("PLEND")) {
            m.portal_end_seq = wcstoul(f.next());
            m.portal_end_reason = wtoi(f.next());
        } else if is(w!("CONN")) {
            m.conn = status_enum(f.next(), i32::from(Connectivity::INTERNET.0), i32::from(Connectivity::UNKNOWN.0));
        } else if is(w!("SNAP")) {
            m.snap_ok = f.flag();
        } else if is(w!("PORTAL")) {
            m.portal = f.flag();
        } else if is(w!("CAPTIVETO")) {
            m.captive_expired = f.flag();
        } else if is(w!("TUNOK")) {
            m.tun_list_ok = f.flag();
        } else if is(w!("WHY")) {
            str_copy(&mut m.why, f.next());
        } else if is(w!("IF")) {
            parse_if(m, &mut f);
        } else if is(w!("TUN")) {
            let n = idx(m.n_tun);
            if let Some(t) = m.tun.get_mut(n) {
                str_copy(&mut t.name, f.next());
                t.state = status_enum(f.next(), TSTATE_ERROR, TSTATE_ERROR);
                t.rx = wcstoui64(f.next());
                t.tx = wcstoui64(f.next());
                m.n_tun = count(n + 1);
            }
        } else if is(w!("RULE")) {
            parse_rule(&mut m.cfg, &mut f);
        }
    }
}

fn parse_if(m: &mut StatusModel, f: &mut Fields) {
    let n = idx(m.n_if);
    let (Some(i), Some(rule)) = (m.ifs.get_mut(n), m.if_rule.get_mut(n)) else { return };
    *i = IfInfo::zeroed();
    let mobile = i32::from(IfKind::MOBILE.0);
    i.kind = IfKind(u8::try_from(status_enum(f.next(), mobile, 0)).unwrap_or(0));
    str_copy(&mut i.alias, f.next());
    if let Some(mac) = parse_mac(f.next()) {
        i.gw_mac = mac;
        i.has_mac = true;
    }
    str_copy(&mut i.dns_suffix, f.next());
    let ssid = f.next();
    if !ssid.is_empty() {
        i.has_ssid = true;
        str_copy(&mut i.ssid, ssid);
    }
    if let Some(mac) = parse_mac(f.next()) {
        i.bssid = mac;
        i.has_bssid = true;
    }
    str_copy(rule, f.next());
    // Optionales Feld (ab 1.9.0): WLAN-Name ohne gueltiges UTF-8, nur zur Anzeige.
    let lossy = f.next();
    if !i.has_ssid && !lossy.is_empty() {
        i.ssid_lossy = true;
        str_copy(&mut i.ssid, lossy);
    }
    m.n_if = count(n + 1);
}

fn parse_rule(c: &mut Config, f: &mut Fields) {
    let n = idx(c.rule_count);
    if n >= K_MAX_RULES {
        return;
    }
    let mut r = Rule::zeroed();
    str_copy(&mut r.name, f.next());
    let kind = wtoi(f.next()); // -1 = beliebig
    if kind >= 0 {
        r.has_kind = true;
        r.kind = u8::try_from(kind).ok().filter(|&k| k <= IfKind::MOBILE.0).map_or(IfKind::OTHER, IfKind);
    }
    let ssid = f.next();
    if !ssid.is_empty() {
        r.has_ssid = true;
        str_copy(&mut r.ssid, ssid);
    }
    if let Some(mac) = parse_mac(f.next()) {
        r.bssid = mac;
        r.has_bssid = true;
    }
    if let Some(mac) = parse_mac(f.next()) {
        r.gw_mac = mac;
        r.has_mac = true;
    }
    let dns = f.next();
    if !dns.is_empty() {
        r.has_dns = true;
        str_copy(&mut r.dns_suffix, dns);
    }
    let tun = f.next();
    let none: &[WChar] = w!("none");
    r.tunnel = if str_ieq(tun, none) { K_NO_TUNNEL } else { add_tunnel(c, tun).unwrap_or(-2) };
    let counted = r.tunnel >= -1;
    if let Some(slot) = c.rules.get_mut(n) {
        *slot = r; // wie in 1.9 auch dann geschrieben, wenn die Regel nicht zaehlt
    }
    if counted {
        c.rule_count = count(n + 1);
    }
}
