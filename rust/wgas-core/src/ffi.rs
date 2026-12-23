//! C-Schnittstelle (src/wgas_core.h).
//!
//! Vertrag fuer alle Exporte: Textzeiger sind nullterminiert oder nullptr (= leer); Ausgabezeiger zeigen auf
//! beschreibbaren Speicher der angegebenen Groesse. Bei `false` bleibt die Ausgabe unveraendert.

use crate::WChar;
use crate::decide;
use crate::guard;
use crate::health;
use crate::notify;
use crate::types::*;
use crate::validate;
use core::mem::{offset_of, size_of};

/// Ausgabepuffer aus C++ (darf ungenullt sein, z. B. HeapAlloc ohne HEAP_ZERO_MEMORY): erst mit Nullbytes
/// fuellen, dann als Slice verwenden - eine Referenz auf ungenullten Speicher waere in Rust undefiniert.
///
/// # Safety
/// `p` zeigt auf `n` beschreibbare Elemente; fuer `T` sind Nullbytes ein gueltiger Wert.
pub unsafe fn zeroed_out<'a, T>(p: *mut T, n: usize) -> &'a mut [T] {
    // SAFETY: laut Vertrag beschreibbar, und nach dem Nullen gueltig.
    unsafe {
        core::ptr::write_bytes(p, 0, n);
        core::slice::from_raw_parts_mut(p, n)
    }
}

/// Feld aus Zeiger + Anzahl; nullptr oder Anzahl <= 0 = leer.
///
/// # Safety
/// `p` zeigt auf mindestens `n` lesbare Elemente, wenn `n > 0` und `p` nicht nullptr ist.
pub unsafe fn slice<'a, T>(p: *const T, n: i32) -> &'a [T] {
    if p.is_null() || n <= 0 {
        return &[];
    }
    // SAFETY: laut Vertrag.
    unsafe { core::slice::from_raw_parts(p, n as usize) }
}

/// # Safety
/// `c` ist gueltig; `ifs` siehe [`slice`]. `n < 0` heisst wie in C++ "Zustand unbekannt" (Fail-safe).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_decide(
    c: *const Config,
    ifs: *const IfInfo,
    n: i32,
    conn: Connectivity,
    state_known: bool,
    captive_expired: bool,
) -> Decision {
    // SAFETY: laut Vertrag.
    let (c, f) = unsafe { (&*c, slice(ifs, n)) };
    // nullptr mit Anzahl > 0 ist ein Widerspruch: Fail-safe statt "kein Netz" (das hiesse Tunnel aus).
    let consistent = n >= 0 && (n == 0 || !ifs.is_null());
    decide::decide(c, f, conn, state_known && consistent, captive_expired)
}

/// # Safety
/// Siehe [`slice`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_net_fingerprint(ifs: *const IfInfo, n: i32) -> u64 {
    decide::net_fingerprint(unsafe { slice(ifs, n) })
}

/// # Safety
/// Beide Zeiger gueltig.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_match_rule(c: *const Config, f: *const IfInfo) -> i32 {
    unsafe { decide::match_rule(&*c, &*f) }
}

/// # Safety
/// Beide Zeiger gueltig.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_rule_matches(r: *const Rule, f: *const IfInfo) -> bool {
    unsafe { decide::rule_matches(&*r, &*f) }
}

/// # Safety
/// `r` gueltig.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_rule_strong_enough(r: *const Rule) -> bool {
    unsafe { decide::rule_strong_enough(&*r) }
}

/// # Safety
/// `e` gueltig und beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_captive_update(
    e: *mut CaptiveEpisode,
    fp: u64,
    conn: Connectivity,
    now_ms: u64,
    timeout_ms: u64,
) -> bool {
    unsafe { decide::captive_update(&mut *e, fp, conn, now_ms, timeout_ms) }
}

/// # Safety
/// `e` gueltig und beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_captive_remaining(
    e: *mut CaptiveEpisode,
    hold: bool,
    now_ms: u64,
    timeout_ms: u64,
) -> u64 {
    unsafe { decide::captive_remaining(&mut *e, hold, now_ms, timeout_ms) }
}

/// Nullterminierter Text als Ausschnitt (ohne das Nullzeichen); nullptr = leer.
///
/// # Safety
/// `p` ist nullptr oder zeigt auf einen nullterminierten `WChar`-Text, der waehrend `'a` gueltig bleibt.
pub unsafe fn cstr<'a>(p: *const WChar) -> &'a [WChar] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0;
    // SAFETY: laut Vertrag nullterminiert; gelesen wird nur bis einschliesslich des Nullzeichens.
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

/// Schreibt `v` nach `out`, falls vorhanden; gibt zurueck, ob `v` vorhanden war.
///
/// # Safety
/// `out` ist nullptr oder beschreibbar.
unsafe fn put<T>(out: *mut T, v: Option<T>) -> bool {
    match v {
        Some(v) if !out.is_null() => {
            // SAFETY: laut Vertrag beschreibbar.
            unsafe { out.write(v) };
            true
        }
        Some(_) => true,
        None => false,
    }
}

/// # Safety
/// Siehe Modul-Vertrag; `out` fasst 6 Bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_mac(s: *const WChar, out: *mut u8) -> bool {
    unsafe { put(out.cast::<[u8; 6]>(), validate::parse_mac(cstr(s))) }
}

/// # Safety
/// Siehe Modul-Vertrag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_uint(s: *const WChar, out: *mut u32) -> bool {
    unsafe { put(out, validate::parse_uint(cstr(s))) }
}

/// # Safety
/// Siehe Modul-Vertrag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_seconds(s: *const WChar, out_ms: *mut u32) -> bool {
    unsafe { put(out_ms, validate::parse_seconds(cstr(s))) }
}

/// # Safety
/// Siehe Modul-Vertrag; `out` fasst 3 Zahlen.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_version(s: *const WChar, out: *mut u32) -> bool {
    unsafe { put(out.cast::<[u32; 3]>(), validate::parse_version(cstr(s))) }
}

/// # Safety
/// Siehe Modul-Vertrag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_is_reserved_dos_name(s: *const WChar) -> bool {
    validate::is_reserved_dos_name(unsafe { cstr(s) })
}

/// # Safety
/// Siehe Modul-Vertrag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_is_valid_tunnel_name(s: *const WChar) -> bool {
    validate::is_valid_tunnel_name(unsafe { cstr(s) })
}

/// # Safety
/// Siehe Modul-Vertrag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_is_valid_rule_name(s: *const WChar) -> bool {
    validate::is_valid_rule_name(unsafe { cstr(s) })
}

/// # Safety
/// Siehe Modul-Vertrag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_is_valid_dns_suffix(s: *const WChar) -> bool {
    validate::is_valid_dns_suffix(unsafe { cstr(s) })
}

/// Spiegel von `WgasLayout` in src/wgas_core.h.
#[repr(C)]
pub struct Layout {
    pub size: [u32; 11],
    pub offset: [u32; 80],
}

/// Groessen und Feld-Offsets der gespiegelten Typen (Reihenfolge wie in src/wgas_core.h beschrieben).
pub fn layout() -> Layout {
    macro_rules! o {
        ($t:ty, $f:ident) => {
            offset_of!($t, $f) as u32
        };
    }
    Layout {
        size: [
            size_of::<IfInfo>() as u32,
            size_of::<Rule>() as u32,
            size_of::<Config>() as u32,
            size_of::<Decision>() as u32,
            size_of::<CaptiveEpisode>() as u32,
            size_of::<TunnelHealth>() as u32,
            size_of::<GuardInput>() as u32,
            size_of::<GuardWant>() as u32,
            size_of::<SwitchView>() as u32,
            size_of::<SwitchNotifier>() as u32,
            size_of::<LocationHint>() as u32,
        ],
        offset: [
            o!(IfInfo, kind),
            o!(IfInfo, has_mac),
            o!(IfInfo, gw_mac),
            o!(IfInfo, has_ssid),
            o!(IfInfo, ssid),
            o!(IfInfo, ssid_lossy),
            o!(IfInfo, has_bssid),
            o!(IfInfo, bssid),
            o!(IfInfo, dns_suffix),
            o!(IfInfo, alias),
            o!(Rule, name),
            o!(Rule, has_kind),
            o!(Rule, kind),
            o!(Rule, has_mac),
            o!(Rule, gw_mac),
            o!(Rule, has_dns),
            o!(Rule, dns_suffix),
            o!(Rule, has_ssid),
            o!(Rule, ssid),
            o!(Rule, has_bssid),
            o!(Rule, bssid),
            o!(Rule, tunnel),
            o!(Config, debounce_ms),
            o!(Config, default_tunnel),
            o!(Config, no_network_on),
            o!(Config, captive_wait),
            o!(Config, health_check),
            o!(Config, fallback_tunnel),
            o!(Config, leak_mode),
            o!(Config, tunnel_count),
            o!(Config, tunnels),
            o!(Config, rule_count),
            o!(Config, rules),
            o!(Decision, tunnel),
            o!(Decision, captive_hold),
            o!(Decision, fail_safe),
            o!(Decision, conflict),
            o!(CaptiveEpisode, fp),
            o!(CaptiveEpisode, since_ms),
            o!(CaptiveEpisode, expired),
            o!(TunnelHealth, start_ms),
            o!(TunnelHealth, rx_since_ms),
            o!(TunnelHealth, last_ms),
            o!(TunnelHealth, last_rx),
            o!(TunnelHealth, last_tx),
            o!(TunnelHealth, last_disc),
            o!(TunnelHealth, tx_at_rx),
            o!(TunnelHealth, disc_at_rx),
            o!(TunnelHealth, disc_since_ms),
            o!(TunnelHealth, disc_last_ms),
            o!(TunnelHealth, disc_seen),
            o!(TunnelHealth, have),
            o!(TunnelHealth, unreachable),
            o!(GuardInput, mode),
            o!(GuardInput, want_tunnel),
            o!(GuardInput, untrusted),
            o!(GuardInput, tunnel_up),
            o!(GuardInput, paused),
            o!(GuardInput, manual_off),
            o!(GuardInput, portal),
            o!(GuardInput, switching),
            o!(GuardInput, cap_expired),
            o!(GuardWant, on),
            o!(GuardWant, tunnel_permit),
            o!(SwitchView, connected),
            o!(SwitchView, automatic),
            o!(SwitchView, fallback),
            o!(SwitchView, seq),
            o!(SwitchView, target),
            o!(SwitchNotifier, have),
            o!(SwitchNotifier, prev_automatic),
            o!(SwitchNotifier, prev_fallback),
            o!(SwitchNotifier, pending),
            o!(SwitchNotifier, shown_any),
            o!(SwitchNotifier, seq),
            o!(SwitchNotifier, due_ms),
            o!(SwitchNotifier, last_shown_ms),
            o!(SwitchNotifier, base),
            o!(LocationHint, seen),
            o!(LocationHint, since_ms),
        ],
    }
}

/// # Safety
/// `out` zeigt auf einen beschreibbaren `WgasLayout` (oder ist nullptr: dann nichts).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_core_layout(out: *mut Layout) {
    if out.is_null() {
        return;
    }
    // SAFETY: laut Vertrag gueltig und beschreibbar.
    unsafe { out.write(layout()) };
}

/// # Safety
/// `h` gueltig und beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_health_reset(h: *mut TunnelHealth, now_ms: u64) {
    // Ohne Referenz auf den (moeglicherweise uninitialisierten) alten Inhalt: direkt neu schreiben.
    let mut fresh = TunnelHealth::default();
    health::health_reset(&mut fresh, now_ms);
    unsafe { h.write(fresh) }
}

/// # Safety
/// `h` gueltig und beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_health_update(
    h: *mut TunnelHealth,
    now_ms: u64,
    rx: u64,
    tx: u64,
    disc: u64,
) -> HealthVerdict {
    unsafe { health::health_update(&mut *h, now_ms, rx, tx, disc) }
}

#[unsafe(no_mangle)]
pub extern "C" fn wgas_health_on_dead(fails: i32, can_fallback: bool) -> HealthAction {
    health::health_on_dead(fails, can_fallback)
}

#[unsafe(no_mangle)]
pub extern "C" fn wgas_health_backoff_ms(fails: i32) -> u64 {
    health::health_backoff_ms(fails)
}

/// # Safety
/// `i` gueltig.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_guard_decide(i: *const GuardInput) -> GuardWant {
    guard::guard_decide(unsafe { &*i })
}

#[unsafe(no_mangle)]
pub extern "C" fn wgas_guard_begin_switch(
    mode: LeakMode,
    want_tunnel: bool,
    untrusted: bool,
    tunnel_up: bool,
    paused: bool,
    portal: bool,
    capped_here: bool,
) -> bool {
    guard::guard_begin_switch(mode, want_tunnel, untrusted, tunnel_up, paused, portal, capped_here)
}

/// # Safety
/// `v.target` ist nullptr oder nullterminiert und bleibt waehrend des Aufrufs gueltig.
unsafe fn switch_state(v: &SwitchView) -> notify::SwitchState<'_> {
    notify::SwitchState {
        connected: v.connected,
        automatic: v.automatic,
        fallback: v.fallback,
        seq: v.seq,
        target: unsafe { cstr(v.target) },
    }
}

/// # Safety
/// `n` beschreibbar, `v` gueltig (Text siehe Modul-Vertrag).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_switch_note_on_status(n: *mut SwitchNotifier, v: *const SwitchView, now_ms: u64) -> bool {
    unsafe { notify::switch_note_on_status(&mut *n, &switch_state(&*v), now_ms) }
}

/// # Safety
/// `n` beschreibbar, `v` gueltig (Text siehe Modul-Vertrag).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_switch_note_on_timer(n: *mut SwitchNotifier, v: *const SwitchView, now_ms: u64) -> bool {
    unsafe { notify::switch_note_on_timer(&mut *n, &switch_state(&*v), now_ms) }
}

/// # Safety
/// `c` gueltig; `if_rule` siehe [`slice`] (`n_if` Eintraege zu je `K_RULE_LEN` Zeichen); `target` siehe
/// Modul-Vertrag; `if_idx` beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_switch_note_reason(
    c: *const Config,
    if_rule: *const [WChar; K_RULE_LEN],
    n_if: i32,
    target: *const WChar,
    if_idx: *mut i32,
) -> SwitchReason {
    let (reason, idx) = unsafe { notify::switch_note_reason(&*c, slice(if_rule, n_if), cstr(target)) };
    unsafe { if_idx.write(idx) };
    reason
}

/// # Safety
/// Siehe [`slice`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_wifi_name_missing(ifs: *const IfInfo, n: i32) -> bool {
    notify::wifi_name_missing(unsafe { slice(ifs, n) })
}

/// # Safety
/// `h` beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_location_hint_update(
    h: *mut LocationHint,
    valid: bool,
    missing: bool,
    now_ms: u64,
) -> bool {
    unsafe { notify::location_hint_update(&mut *h, valid, missing, now_ms) }
}

/// Spiegel von `WgasSection` in src/wgas_core.h: eine Sektion von config.ini.
#[repr(C)]
pub struct Section {
    /// Name (ohne Klammern), `name_len` Zeichen; ein Nullzeichen darin beendet ihn.
    pub name: *const WChar,
    pub name_len: usize,
    /// Text wie von `GetPrivateProfileSectionW` (Zeilen nullgetrennt); nullptr = nicht gelesen (leer).
    pub body: *const WChar,
    pub body_len: usize,
    /// Text passte nicht in den Puffer der Profile-API.
    pub too_large: bool,
}

/// Spiegel von `WgasConfigError` in src/wgas_core.h.
#[repr(C)]
pub struct ConfigError {
    pub code: u32,
    /// Index in `sections` oder -1 fuer [general].
    pub section: i32,
    pub key: [WChar; crate::config::K_KEY_LEN],
    pub number: i32,
}

// Layout wie in src/wgas_core.h (dort dieselben Pruefungen)
const _: () = assert!(size_of::<Section>() == 5 * size_of::<usize>());
const _: () = assert!(size_of::<ConfigError>() == 12 + 64 * size_of::<WChar>());

/// # Safety
/// `s` gueltig; `name`/`body` zeigen auf `name_len`/`body_len` lesbare Zeichen (oder sind nullptr).
unsafe fn section_text(s: &Section) -> crate::config::SectionText<'_> {
    let len = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    crate::config::SectionText {
        name: unsafe { slice(s.name, len(s.name_len)) },
        body: if s.body.is_null() { None } else { Some(unsafe { slice(s.body, len(s.body_len)) }) },
        too_large: s.too_large,
    }
}

/// Wertet config.ini aus (siehe `crate::config::parse_config`). `out` wird immer neu geschrieben, `err` bei
/// Erfolg mit Code 0. Hoechstens 8192 Sektionen (mehr passen nicht in die Namensliste von C++).
///
/// # Safety
/// `general` gueltig; `sections` zeigt auf `n` Eintraege (oder nullptr bei `n == 0`), jeder wie in
/// [`section_text`]; `out` und `err` beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_config_parse(
    general: *const Section,
    sections: *const Section,
    n: usize,
    too_many_sections: bool,
    out: *mut Config,
    err: *mut ConfigError,
) -> bool {
    if general.is_null() || out.is_null() || err.is_null() {
        return false;
    }
    let secs = unsafe { slice(sections, i32::try_from(n.min(8192)).unwrap_or(0)) };
    // Sektionen ohne Allokation durchreichen: Iterator ueber die C-Eintraege.
    let general = unsafe { section_text(&*general) };
    // SAFETY: Config besteht nur aus Zahlen/Feldern davon; Nullbytes sind gueltig.
    unsafe { core::ptr::write_bytes(out, 0, 1) };
    let c = unsafe { &mut *out };
    let result = crate::config::parse_config_iter(
        &general,
        secs.iter().map(|s| unsafe { section_text(s) }),
        too_many_sections,
        c,
    );
    let e = match result {
        Ok(()) => ConfigError { code: 0, section: 0, key: [0; crate::config::K_KEY_LEN], number: 0 },
        Err(e) => ConfigError { code: e.code, section: e.section, key: e.key, number: e.number },
    };
    unsafe { err.write(e) };
    result.is_ok()
}

/// Schreibt den Text fuer config.ini (siehe `crate::config::write_config`).
///
/// # Safety
/// `c` gueltig; `out` zeigt auf `cap` beschreibbare Zeichen (oder ist nullptr bei `cap == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_config_write(c: *const Config, out: *mut WChar, cap: usize) -> bool {
    if c.is_null() || out.is_null() || cap == 0 {
        return false;
    }
    let buf = unsafe { zeroed_out(out, cap) };
    crate::config::write_config(unsafe { &*c }, buf)
}

/// Spiegel von `WgasStatusLayout` in src/wgas_core.h: Groessen von TunInfo und StatusModel, dann die Offsets
/// aller Felder von TunInfo und StatusModel in Deklarationsreihenfolge (src/common.h).
#[repr(C)]
pub struct StatusLayout {
    pub size: [u32; 2],
    pub offset: [u32; 47],
}

/// Layout von `TunInfo` und `StatusModel`, wie wgas-core sie sieht (Abgleich in tests/test_parsers.cpp).
pub fn status_layout() -> StatusLayout {
    use crate::status::{StatusModel as S, TunInfo as T};
    macro_rules! o {
        ($t:ty, $f:ident) => {
            offset_of!($t, $f) as u32
        };
    }
    StatusLayout {
        size: [size_of::<T>() as u32, size_of::<S>() as u32],
        offset: [
            o!(T, name),
            o!(T, state),
            o!(T, rx),
            o!(T, tx),
            o!(S, connected),
            o!(S, err),
            o!(S, proto_major),
            o!(S, proto_newer),
            o!(S, installed),
            o!(S, mode),
            o!(S, paused_until),
            o!(S, manual_tunnel),
            o!(S, cfg_valid),
            o!(S, cfg_err),
            o!(S, target),
            o!(S, captive),
            o!(S, failsafe),
            o!(S, conflict),
            o!(S, snap_ok),
            o!(S, portal),
            o!(S, captive_expired),
            o!(S, tun_list_ok),
            o!(S, portal_login_left),
            o!(S, portal_end_seq),
            o!(S, portal_end_reason),
            o!(S, health_seq),
            o!(S, health_event),
            o!(S, health_tunnel),
            o!(S, fallback_active),
            o!(S, fallback_from),
            o!(S, guard_known),
            o!(S, guard_active),
            o!(S, guard_failed),
            o!(S, guard_seq),
            o!(S, guard_event),
            o!(S, start_err),
            o!(S, start_retry),
            o!(S, conn),
            o!(S, why),
            o!(S, n_if),
            o!(S, ifs),
            o!(S, if_rule),
            o!(S, n_tun),
            o!(S, tun),
            o!(S, cfg),
            o!(S, svc_version),
            o!(S, state_seq),
        ],
    }
}

/// # Safety
/// `out` zeigt auf einen beschreibbaren `WgasStatusLayout` (oder ist nullptr: dann nichts).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_status_layout(out: *mut StatusLayout) {
    if !out.is_null() {
        unsafe { out.write(status_layout()) };
    }
}

/// Wertet die Status-Antwort des Dienstes aus (siehe `crate::status::parse_status`).
///
/// # Safety
/// `rsp` zeigt auf `len` lesbare Zeichen (oder ist nullptr bei `len == 0`). `m` ist beschreibbar und
/// initialisiert (genullt oder von einem frueheren Aufruf gefuellt), wie es alle C++-Aufrufer sicherstellen.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_status(rsp: *const WChar, len: usize, m: *mut crate::status::StatusModel) {
    if m.is_null() {
        return;
    }
    let text: &[WChar] = if rsp.is_null() || len == 0 { &[] } else { unsafe { core::slice::from_raw_parts(rsp, len) } };
    crate::status::parse_status(text, unsafe { &mut *m });
}

/// Wertet das Release-JSON von GitHub aus (siehe `crate::update::parse_release_json`).
///
/// # Safety
/// `js` zeigt auf `len` lesbare Bytes (oder ist nullptr bei `len == 0`); `arch` und `repo` siehe Modul-Vertrag;
/// `u` ist beschreibbar und initialisiert (die C++-Aufrufer nullen es vorher).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_release_json(
    js: *const u8,
    len: usize,
    arch: *const WChar,
    repo: *const WChar,
    u: *mut crate::update::UpdateInfo,
) {
    if u.is_null() || js.is_null() {
        return;
    }
    let js = unsafe { core::slice::from_raw_parts(js, len) };
    crate::update::parse_release_json(js, unsafe { cstr(arch) }, unsafe { cstr(repo) }, unsafe { &mut *u });
}

/// Pruefsumme zu `file` aus SHA256SUMS.txt (siehe `crate::update::parse_sha256sums`) als nullterminierter Text
/// in `hex_out` (mindestens 65 Zeichen); sonst `false` und `hex_out` leer.
///
/// # Safety
/// `text` zeigt auf `len` lesbare Bytes (oder ist nullptr); `file` siehe Modul-Vertrag; `hex_out` zeigt auf
/// `cap` beschreibbare Zeichen (oder ist nullptr).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_sha256sums(
    text: *const u8,
    len: usize,
    file: *const WChar,
    hex_out: *mut WChar,
    cap: usize,
) -> bool {
    if text.is_null() || file.is_null() || hex_out.is_null() || cap < 65 {
        return false;
    }
    let out = unsafe { zeroed_out(hex_out, cap) };
    if let Some(first) = out.first_mut() {
        *first = 0;
    }
    let text = unsafe { core::slice::from_raw_parts(text, len) };
    let Some(hex) = crate::update::parse_sha256sums(text, unsafe { cstr(file) }) else { return false };
    for (o, &h) in out.iter_mut().zip(hex.iter()) {
        *o = WChar::from(h);
    }
    if let Some(end) = out.get_mut(64) {
        *end = 0;
    }
    true
}

/// `wg-autoswitch-<x.y.z>-windows-<arch>.msi`; die Version nur bei Erfolg nach `ver` (3 Zahlen).
///
/// # Safety
/// `name` und `arch` siehe Modul-Vertrag (nullptr = false); `ver` beschreibbar fuer 3 Zahlen oder nullptr.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_parse_msi_package_name(name: *const WChar, arch: *const WChar, ver: *mut u32) -> bool {
    if name.is_null() || arch.is_null() {
        return false;
    }
    let v = crate::update::parse_msi_package_name(unsafe { cstr(name) }, unsafe { cstr(arch) });
    unsafe { put(ver.cast::<[u32; 3]>(), v) }
}

/// Groesse von `UpdateInfo` und die Offsets seiner Felder (Abgleich in tests/test_parsers.cpp).
///
/// # Safety
/// `out` zeigt auf 10 beschreibbare Zahlen (oder ist nullptr).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_update_layout(out: *mut u32) {
    use crate::update::UpdateInfo as U;
    if out.is_null() {
        return;
    }
    let v: [u32; 10] = [
        size_of::<U>() as u32,
        offset_of!(U, available) as u32,
        offset_of!(U, version) as u32,
        offset_of!(U, tag) as u32,
        offset_of!(U, page_url) as u32,
        offset_of!(U, pkg_url) as u32,
        offset_of!(U, pkg_name) as u32,
        offset_of!(U, sums_url) as u32,
        offset_of!(U, sig_url) as u32,
        offset_of!(U, notes) as u32,
    ];
    unsafe { out.cast::<[u32; 10]>().write(v) };
}

// Layout von BackupEntryC und HiddenKeys wie in src/wgas_core.h bzw. src/common.h (dort dieselben Pruefungen)
const _: () = {
    use crate::backup::BackupEntryC as B;
    use crate::tunnelkeys::HiddenKeys as H;
    let w = size_of::<WChar>();
    assert!(offset_of!(B, name) == w);
    assert!(offset_of!(B, offset) == (w + 65 * w).div_ceil(4) * 4);
    assert!(size_of::<B>() == offset_of!(B, offset) + 8);
    assert!(offset_of!(H, n_peers) == 64 * w);
    assert!(offset_of!(H, peer_pub) == 64 * w + 4);
    assert!(offset_of!(H, peer_psk) == 64 * w + 4 + 32 * 64 * w);
};

/// Zerlegt den Klartext-Container der Sicherung (siehe `crate::backup::backup_parse`): Eintraege mit Offset und
/// Laenge der Daten in `plain`. Bei `false` sind alle `cap` Eintraege genullt und `count` = 0.
///
/// # Safety
/// `plain` zeigt auf `len` lesbare Bytes; `out` auf `cap` beschreibbare Eintraege; `count` beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_backup_parse(
    plain: *const u8,
    len: usize,
    out: *mut crate::backup::BackupEntryC,
    cap: i32,
    count: *mut i32,
) -> bool {
    if count.is_null() {
        return false;
    }
    unsafe { count.write(0) };
    if out.is_null() || cap <= 0 {
        return false;
    }
    // Zuerst nullen: bei jedem Fehler ist out leer, und Rust sieht nie ungenullten Speicher.
    let out = unsafe { zeroed_out(out, usize::try_from(cap).unwrap_or(0)) };
    if plain.is_null() || len < 4 {
        return false;
    }
    let plain = unsafe { core::slice::from_raw_parts(plain, len) };
    match crate::backup::backup_parse(plain, out) {
        Some(n) => {
            unsafe { count.write(i32::try_from(n).unwrap_or(0)) };
            true
        }
        None => false,
    }
}

/// # Safety
/// `text` zeigt auf `len` lesbare Zeichen (Ende auch am ersten Nullzeichen); `out` auf `cap` beschreibbare
/// Zeichen oder ist nullptr (`cap` = 0: nur die Laenge abfragen).
unsafe fn text_and_out<'a>(
    text: *const WChar,
    len: usize,
    out: *mut WChar,
    cap: usize,
) -> (&'a [WChar], &'a mut [WChar]) {
    let t: &[WChar] = if text.is_null() { &[] } else { unsafe { core::slice::from_raw_parts(text, len) } };
    let o: &mut [WChar] = if out.is_null() { &mut [] } else { unsafe { zeroed_out(out, cap) } };
    (t, o)
}

/// Verbirgt die Schluessel (siehe `crate::tunnelkeys::hide_tunnel_keys`); Rueckgabe = benoetigte Laenge samt
/// Nullzeichen (der Text steht nur in `out`, wenn `cap` mindestens so gross ist).
///
/// # Safety
/// Siehe [`text_and_out`]; `k` beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_hide_tunnel_keys(
    text: *const WChar,
    len: usize,
    k: *mut crate::tunnelkeys::HiddenKeys,
    out: *mut WChar,
    cap: usize,
) -> usize {
    if k.is_null() {
        return 0;
    }
    let (t, o) = unsafe { text_and_out(text, len, out, cap) };
    // k darf ungenullt sein (wird ohnehin neu geschrieben): erst nullen, dann als Referenz verwenden.
    unsafe { core::ptr::write_bytes(k, 0, 1) };
    crate::tunnelkeys::hide_tunnel_keys(t, unsafe { &mut *k }, o)
}

/// Setzt die Schluessel wieder ein (siehe `crate::tunnelkeys::restore_tunnel_keys`); Rueckgabe wie oben.
///
/// # Safety
/// Siehe [`text_and_out`]; `k` gueltig; `unknown` beschreibbar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_restore_tunnel_keys(
    text: *const WChar,
    len: usize,
    k: *const crate::tunnelkeys::HiddenKeys,
    out: *mut WChar,
    cap: usize,
    unknown: *mut bool,
) -> usize {
    if k.is_null() || unknown.is_null() {
        return 0;
    }
    let (t, o) = unsafe { text_and_out(text, len, out, cap) };
    let mut unk = false;
    let n = crate::tunnelkeys::restore_tunnel_keys(t, unsafe { &*k }, o, &mut unk);
    unsafe { unknown.write(unk) };
    n
}
