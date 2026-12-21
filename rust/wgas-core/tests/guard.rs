// Uebernommen aus tests/test_decide.cpp ("Schutz vor Datenlecks ...").
use wgas_core::guard::*;
use wgas_core::types::*;

fn base() -> GuardInput {
    GuardInput {
        mode: LeakMode::SWITCHING,
        want_tunnel: true,
        untrusted: true,
        tunnel_up: false,
        paused: false,
        manual_off: false,
        portal: false,
        switching: true,
        cap_expired: false,
    }
}

#[test]
fn leak_mode_values_match_status_line() {
    assert_eq!((LeakMode::OFF.0, LeakMode::SWITCHING.0, LeakMode::STRICT.0), (0, 1, 2));
}

#[test]
fn guard_decide_cases() {
    let b = base();
    let w = guard_decide(&b);
    assert!(w.on && !w.tunnel_permit);
    assert!(!guard_decide(&GuardInput { tunnel_up: true, ..b }).on);
    assert!(!guard_decide(&GuardInput { cap_expired: true, ..b }).on);
    assert!(!guard_decide(&GuardInput { switching: false, ..b }).on);
    let no_want = GuardInput { want_tunnel: false, ..b };
    assert!(!guard_decide(&no_want).on);
    assert!(!guard_decide(&GuardInput { mode: LeakMode::STRICT, ..no_want }).on);
    let trusted = GuardInput { untrusted: false, ..b };
    assert!(!guard_decide(&trusted).on);
    assert!(!guard_decide(&GuardInput { mode: LeakMode::STRICT, ..trusted }).on);
    for mode in [LeakMode::SWITCHING, LeakMode::STRICT] {
        assert!(!guard_decide(&GuardInput { mode, paused: true, ..b }).on);
        assert!(!guard_decide(&GuardInput { mode, manual_off: true, ..b }).on);
        assert!(!guard_decide(&GuardInput { mode, portal: true, ..b }).on);
    }
    assert!(!guard_decide(&GuardInput { mode: LeakMode::OFF, ..b }).on);
    let strict = GuardInput { mode: LeakMode::STRICT, switching: false, ..b };
    let w = guard_decide(&strict);
    assert!(w.on && !w.tunnel_permit);
    let w = guard_decide(&GuardInput { tunnel_up: true, ..strict });
    assert!(w.on && w.tunnel_permit);
    let w = guard_decide(&GuardInput { switching: true, cap_expired: true, ..strict });
    assert!(w.on && !w.tunnel_permit);
    assert!(!guard_decide(&b).tunnel_permit);
    // unbekannter Modus (vom C++-Teil durchgereicht): wie switching, nie strict
    let w = guard_decide(&GuardInput { mode: LeakMode(7), ..b });
    assert!(w.on && !w.tunnel_permit);
}

#[test]
fn guard_begin_switch_cases() {
    let s = LeakMode::SWITCHING;
    assert!(guard_begin_switch(s, true, true, false, false, false, false));
    assert!(!guard_begin_switch(LeakMode::STRICT, true, true, false, false, false, false));
    assert!(!guard_begin_switch(LeakMode::OFF, true, true, false, false, false, false));
    assert!(!guard_begin_switch(s, false, true, false, false, false, false));
    assert!(!guard_begin_switch(s, true, false, false, false, false, false));
    assert!(!guard_begin_switch(s, true, true, true, false, false, false));
    assert!(!guard_begin_switch(s, true, true, false, true, false, false));
    assert!(!guard_begin_switch(s, true, true, false, false, true, false));
    assert!(!guard_begin_switch(s, true, true, false, false, false, true));
    assert_eq!(K_GUARD_SWITCH_MS, 30000);
}
