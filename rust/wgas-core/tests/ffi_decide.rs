// C-Exporte der Entscheidung: Felder als Zeiger + Anzahl wie in decide.h.
use wgas_core::decide::{net_fingerprint, reset_config};
use wgas_core::ffi::*;
use wgas_core::text::{str_copy, w};
use wgas_core::types::*;

fn cfg() -> Box<Config> {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    str_copy(&mut c.tunnels[0], &w("wg-home"));
    c.tunnel_count = 1;
    c.default_tunnel = 0;
    c
}

#[test]
fn decide_export_matches_semantics() {
    let c = cfg();
    let f = [IfInfo::zeroed()];
    unsafe {
        let d = wgas_decide(&*c, f.as_ptr(), 1, Connectivity::INTERNET, true, false);
        assert_eq!(d.tunnel, 0);
        // keine Schnittstelle (auch nullptr) -> aus
        let d = wgas_decide(&*c, core::ptr::null(), 0, Connectivity::NONE, true, false);
        assert_eq!(d.tunnel, K_NO_TUNNEL);
        // negative Anzahl wie in C++: Fail-safe
        let d = wgas_decide(&*c, core::ptr::null(), -1, Connectivity::NONE, true, false);
        assert!(d.fail_safe && d.tunnel == 0);
        // Widerspruch nullptr + Anzahl > 0: nie "kein Netz" (Tunnel aus), sondern Fail-safe
        let d = wgas_decide(&*c, core::ptr::null(), 1, Connectivity::INTERNET, true, false);
        assert!(d.fail_safe && d.tunnel == 0);
        assert_eq!(wgas_net_fingerprint(f.as_ptr(), 1), net_fingerprint(&f));
        assert_eq!(wgas_net_fingerprint(core::ptr::null(), 0), net_fingerprint(&[]));
        assert_eq!(wgas_match_rule(&*c, &f[0]), -1);
        let r = Rule::zeroed();
        assert!(!wgas_rule_matches(&r, &f[0]) && !wgas_rule_strong_enough(&r));
    }
}

#[test]
fn captive_exports() {
    let mut e = CaptiveEpisode::default();
    unsafe {
        assert!(!wgas_captive_update(&mut e, 1, Connectivity::CONSTRAINED, 10, 100));
        assert_eq!(wgas_captive_remaining(&mut e, true, 10, 100), 100);
        assert!(wgas_captive_update(&mut e, 1, Connectivity::CONSTRAINED, 110, 100));
    }
}
