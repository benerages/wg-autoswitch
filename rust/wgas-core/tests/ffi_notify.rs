// C-Exporte: Leak-Schutz, Schalt-Hinweise (SwitchView mit Zeiger), Standorthinweis.
use wgas_core::WChar;
use wgas_core::decide::reset_config;
use wgas_core::ffi::*;
use wgas_core::text::{str_copy, w};
use wgas_core::types::*;

fn z(s: &str) -> Vec<WChar> {
    let mut v = w(s);
    v.push(0);
    v
}

#[test]
fn guard_exports() {
    let i = GuardInput {
        mode: LeakMode::STRICT,
        want_tunnel: true,
        untrusted: true,
        tunnel_up: true,
        ..Default::default()
    };
    unsafe {
        let g = wgas_guard_decide(&i);
        assert!(g.on && g.tunnel_permit);
    }
    assert!(wgas_guard_begin_switch(LeakMode::SWITCHING, true, true, false, false, false, false));
}

#[test]
fn switch_note_exports_with_pointer_view() {
    let home = z("wg-home");
    let none = z("");
    let mut n = SwitchNotifier::zeroed();
    let v = |t: *const WChar| SwitchView { connected: true, automatic: true, fallback: false, seq: 5, target: t };
    unsafe {
        assert!(!wgas_switch_note_on_status(&mut n, &v(home.as_ptr()), 1000));
        assert!(wgas_switch_note_on_status(&mut n, &v(none.as_ptr()), 2000));
        assert!(wgas_switch_note_on_timer(&mut n, &v(none.as_ptr()), 5000));
        // nullptr als Soll-Tunnel = leer
        assert!(!wgas_switch_note_on_status(&mut n, &v(core::ptr::null()), 6000));
    }
}

#[test]
fn switch_note_reason_export() {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    str_copy(&mut c.tunnels[0], &w("wg-office"));
    c.tunnel_count = 1;
    str_copy(&mut c.rules[0].name, &w("office"));
    c.rules[0].tunnel = 0;
    c.rule_count = 1;
    let mut r = [[0 as WChar; K_RULE_LEN]; 2];
    str_copy(&mut r[1], &w("office"));
    let mut idx = 99;
    unsafe {
        assert_eq!(
            wgas_switch_note_reason(&*c, r.as_ptr(), 2, z("wg-office").as_ptr(), &mut idx),
            SwitchReason::TUNNEL_ON
        );
        assert_eq!(idx, 1);
        assert_eq!(
            wgas_switch_note_reason(&*c, core::ptr::null(), 0, z("").as_ptr(), &mut idx),
            SwitchReason::OFF_NO_NETWORK
        );
        assert_eq!(idx, -1);
    }
}

#[test]
fn location_exports() {
    let mut f = [IfInfo::zeroed()];
    f[0].kind = IfKind::WIFI;
    let mut h = LocationHint::default();
    unsafe {
        assert!(wgas_wifi_name_missing(f.as_ptr(), 1));
        assert!(!wgas_wifi_name_missing(core::ptr::null(), 0));
        assert!(!wgas_location_hint_update(&mut h, true, true, 0));
        assert!(wgas_location_hint_update(&mut h, true, true, K_LOCATION_HINT_MS));
    }
}
