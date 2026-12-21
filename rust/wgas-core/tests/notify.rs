// Uebernommen aus tests/test_decide.cpp ("Hinweis bei Tunnelwechsel ...", "Standorthinweis ...").
use wgas_core::WChar;
use wgas_core::decide::reset_config;
use wgas_core::notify::*;
use wgas_core::text::{str_copy, w, wstr};
use wgas_core::types::*;

fn view(target: &[WChar], seq: u64, automatic: bool, fallback: bool) -> SwitchState<'_> {
    SwitchState { connected: true, automatic, fallback, seq, target }
}

fn base_of(n: &SwitchNotifier) -> Vec<WChar> {
    wstr(&n.base).to_vec()
}

#[test]
fn switch_note_sequence() {
    let (home, office, backup, none) = (w("wg-home"), w("wg-office"), w("wg-backup"), w(""));
    let v = |t: &'static [WChar]| view(t, 5, true, false);
    let home: &'static [WChar] = home.leak();
    let office: &'static [WChar] = office.leak();
    let backup: &'static [WChar] = backup.leak();
    let none: &'static [WChar] = none.leak();
    let mut n = SwitchNotifier::zeroed();
    assert!(!switch_note_on_status(&mut n, &v(home), 1000));
    assert!(!n.pending);
    assert!(!switch_note_on_timer(&mut n, &v(home), 1000));
    assert!(!switch_note_on_status(&mut n, &v(home), 2000));
    assert!(!n.pending);
    assert!(switch_note_on_status(&mut n, &v(none), 3000));
    assert!(n.pending && n.due_ms == 3000 + K_SWITCH_NOTE_SETTLE_MS);
    assert!(switch_note_on_timer(&mut n, &v(none), 6000));
    assert!(!n.pending && n.base[0] == 0);
    assert!(switch_note_on_status(&mut n, &v(home), 7000));
    assert_eq!(n.due_ms, 6000 + K_SWITCH_NOTE_GAP_MS);
    assert!(!switch_note_on_status(&mut n, &v(office), 8000));
    assert!(n.pending && n.due_ms == 16000);
    assert!(switch_note_on_timer(&mut n, &v(office), 16000));
    assert_eq!(base_of(&n), office);
    assert!(switch_note_on_status(&mut n, &v(home), 30000));
    assert!(!switch_note_on_status(&mut n, &v(office), 31000));
    assert!(!n.pending);
    assert!(!switch_note_on_timer(&mut n, &v(office), 33000));
    assert!(switch_note_on_status(&mut n, &v(home), 40000));
    let upper = w("WG-OFFICE");
    assert!(!switch_note_on_timer(&mut n, &view(&upper, 5, true, false), 43000));
    assert!(!switch_note_on_status(&mut n, &view(home, 6, false, false), 50000));
    assert!(!n.pending);
    assert!(!switch_note_on_status(&mut n, &view(backup, 7, true, false), 51000));
    assert!(!n.pending && base_of(&n) == backup);
    assert!(switch_note_on_status(&mut n, &view(none, 8, true, false), 60000));
    assert!(!switch_note_on_status(&mut n, &view(home, 9, false, false), 61000));
    assert!(!n.pending);
    assert!(!switch_note_on_timer(&mut n, &view(home, 9, false, false), 63000));
    assert!(!switch_note_on_status(&mut n, &view(home, 10, true, false), 64000));
    assert!(!switch_note_on_status(&mut n, &view(backup, 11, true, true), 70000));
    assert!(!n.pending && base_of(&n) == backup);
    assert!(!switch_note_on_status(&mut n, &view(backup, 12, true, true), 71000));
    assert!(switch_note_on_status(&mut n, &view(none, 13, true, false), 80000));
    assert!(switch_note_on_timer(&mut n, &view(none, 13, true, false), 83000));
    let off = SwitchState { connected: false, ..view(none, 5, true, false) };
    assert!(!switch_note_on_status(&mut n, &off, 90000));
    assert!(!switch_note_on_status(&mut n, &view(home, 1, true, false), 91000));
    assert!(!n.pending && base_of(&n) == home);
    assert!(switch_note_on_status(&mut n, &view(none, 2, true, false), 100_000));
    assert!(!switch_note_on_status(&mut n, &off, 101_000));
    assert!(!switch_note_on_timer(&mut n, &view(none, 2, true, false), 103_000));
    assert!(!switch_note_on_status(&mut n, &view(none, 3, true, false), 104_000));
    assert!(!switch_note_on_status(&mut n, &view(home, 1, true, false), 110_000));
    assert!(!n.pending && base_of(&n) == home);
    assert!(switch_note_on_status(&mut n, &view(none, 2, true, false), 120_000));
}

fn base_config() -> Box<Config> {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    str_copy(&mut c.tunnels[0], &w("wg-home"));
    str_copy(&mut c.tunnels[1], &w("wg-office"));
    c.tunnel_count = 2;
    c.default_tunnel = 0;
    str_copy(&mut c.rules[0].name, &w("home-lan"));
    c.rules[0].tunnel = K_NO_TUNNEL;
    str_copy(&mut c.rules[1].name, &w("home-wlan"));
    c.rules[1].tunnel = K_NO_TUNNEL;
    str_copy(&mut c.rules[2].name, &w("office"));
    c.rules[2].tunnel = 1;
    c.rule_count = 3;
    c
}

#[test]
fn switch_note_reason_cases() {
    let c = base_config();
    let mut r = [[0 as WChar; K_RULE_LEN]; 3];
    str_copy(&mut r[0], &w("office"));
    let on = SwitchReason::TUNNEL_ON;
    assert_eq!(switch_note_reason(&c, &r[..1], &w("wg-office")), (on, 0));
    assert_eq!(switch_note_reason(&c, &r[..1], &w("WG-Office")), (on, 0));
    assert_eq!(switch_note_reason(&c, &r[..1], &w("wg-home")), (on, -1));
    r[0][0] = 0;
    assert_eq!(switch_note_reason(&c, &r[..1], &w("wg-home")), (on, -1));
    str_copy(&mut r[1], &w("home-lan"));
    assert_eq!(switch_note_reason(&c, &r[..2], &w("")), (SwitchReason::OFF_TRUSTED, 1));
    assert_eq!(switch_note_reason(&c, &r[..0], &w("")), (SwitchReason::OFF_NO_NETWORK, -1));
    r[1][0] = 0;
    assert_eq!(switch_note_reason(&c, &r[..2], &w("")), (SwitchReason::OFF_UNKNOWN, -1));
    str_copy(&mut r[0], &w("gibt-es-nicht"));
    assert_eq!(switch_note_reason(&c, &r[..1], &w("")), (SwitchReason::OFF_UNKNOWN, -1));
    assert_eq!(switch_note_reason(&c, &r[..1], &w("wg-office")), (on, -1));
}

#[test]
fn switch_note_reason_ignores_out_of_range_tunnel_index() {
    let mut c = base_config();
    c.rules[2].tunnel = 40; // ausserhalb des Felds: nie lesen, passt nicht
    let mut r = [[0 as WChar; K_RULE_LEN]; 1];
    str_copy(&mut r[0], &w("office"));
    assert_eq!(switch_note_reason(&c, &r, &w("wg-office")), (SwitchReason::TUNNEL_ON, -1));
}

fn iface(kind: IfKind, ssid: Option<&str>) -> IfInfo {
    let mut f = IfInfo::zeroed();
    f.kind = kind;
    if let Some(s) = ssid {
        f.has_ssid = true;
        str_copy(&mut f.ssid, &w(s));
    }
    f
}

#[test]
fn wifi_name_missing_cases() {
    let mut f = [iface(IfKind::ETHERNET, None), iface(IfKind::WIFI, None)];
    assert!(wifi_name_missing(&f));
    assert!(!wifi_name_missing(&f[..1]));
    assert!(!wifi_name_missing(&[]));
    f[1].has_bssid = true;
    assert!(!wifi_name_missing(&f));
    f[1].has_bssid = false;
    f[1] = iface(IfKind::WIFI, Some("MeinWLAN"));
    assert!(!wifi_name_missing(&f));
    assert!(!wifi_name_missing(&[iface(IfKind::MOBILE, None)]));
}

#[test]
fn location_hint_after_10s() {
    let mut h = LocationHint::default();
    let ms = K_LOCATION_HINT_MS;
    assert!(!location_hint_update(&mut h, true, true, 1000));
    assert!(!location_hint_update(&mut h, true, true, 1000 + ms - 1));
    assert!(location_hint_update(&mut h, true, true, 1000 + ms));
    assert!(location_hint_update(&mut h, true, true, 60000));
    assert!(!location_hint_update(&mut h, true, false, 61000));
    assert!(!location_hint_update(&mut h, true, true, 62000));
    assert!(!location_hint_update(&mut h, true, true, 70000));
    assert!(location_hint_update(&mut h, true, true, 72000));
    assert!(!location_hint_update(&mut h, false, true, 73000));
    assert!(!location_hint_update(&mut h, true, true, 74000));
}
