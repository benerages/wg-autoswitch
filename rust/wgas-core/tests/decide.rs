// Uebernommen aus tests/test_decide.cpp: Regeln, Entscheidung, Captive Portal, BSSID, ungueltige SSID,
// Fingerabdruck, RuleStrongEnough.
use wgas_core::WChar;
use wgas_core::decide::*;
use wgas_core::text::{str_copy, w};
use wgas_core::types::*;

const HOME_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const OFFICE_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
const OTHER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const INET: Connectivity = Connectivity::INTERNET;

fn set(dst: &mut [WChar], s: &str) {
    str_copy(dst, &w(s));
}

/// Grundkonfiguration wie MakeBaseConfig: Tunnel 0 = wg-home (Standard), 1 = wg-office.
fn base() -> Box<Config> {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    set(&mut c.tunnels[0], "wg-home");
    set(&mut c.tunnels[1], "wg-office");
    c.tunnel_count = 2;
    c.default_tunnel = 0;
    let lan = &mut c.rules[0];
    set(&mut lan.name, "home-lan");
    lan.has_kind = true;
    lan.kind = IfKind::ETHERNET;
    lan.has_mac = true;
    lan.gw_mac = HOME_MAC;
    lan.has_dns = true;
    set(&mut lan.dns_suffix, "home.lan");
    lan.tunnel = K_NO_TUNNEL;
    let wlan = &mut c.rules[1];
    set(&mut wlan.name, "home-wlan");
    wlan.has_kind = true;
    wlan.kind = IfKind::WIFI;
    wlan.has_ssid = true;
    set(&mut wlan.ssid, "MeinWLAN");
    wlan.has_mac = true;
    wlan.gw_mac = HOME_MAC;
    wlan.tunnel = K_NO_TUNNEL;
    let office = &mut c.rules[2];
    set(&mut office.name, "office");
    office.has_mac = true;
    office.gw_mac = OFFICE_MAC;
    office.has_dns = true;
    set(&mut office.dns_suffix, "corp.example");
    office.tunnel = 1;
    c.rule_count = 3;
    c
}

fn iface(kind: IfKind, mac: Option<[u8; 6]>, dns: &str, ssid: Option<&str>) -> IfInfo {
    let mut f = IfInfo::zeroed();
    f.kind = kind;
    if let Some(m) = mac {
        f.has_mac = true;
        f.gw_mac = m;
    }
    set(&mut f.dns_suffix, dns);
    if let Some(s) = ssid {
        f.has_ssid = true;
        set(&mut f.ssid, s);
    }
    f
}

fn tunnel(c: &Config, f: &[IfInfo]) -> i32 {
    decide(c, f, INET, true, false).tunnel
}

#[test]
fn reset_config_defaults() {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    assert_eq!(c.debounce_ms, 2500);
    assert_eq!(c.default_tunnel, K_NO_TUNNEL);
    assert_eq!(c.fallback_tunnel, K_NO_TUNNEL);
    assert!(c.health_check && !c.captive_wait && !c.no_network_on);
    assert_eq!(c.leak_mode, LeakMode::SWITCHING);
}

#[test]
fn no_network_off_unless_no_network_on() {
    let mut c = base();
    assert_eq!(
        decide(&c, &[], Connectivity::NONE, true, false).tunnel,
        K_NO_TUNNEL
    );
    c.no_network_on = true;
    assert_eq!(decide(&c, &[], Connectivity::NONE, true, false).tunnel, 0);
}

#[test]
fn trusted_and_spoofed_networks() {
    let c = base();
    let e = IfKind::ETHERNET;
    let wf = IfKind::WIFI;
    assert_eq!(
        tunnel(&c, &[iface(e, Some(HOME_MAC), "home.lan", None)]),
        K_NO_TUNNEL
    );
    assert_eq!(
        tunnel(&c, &[iface(e, Some(HOME_MAC), "HOME.Lan", None)]),
        K_NO_TUNNEL
    );
    assert_eq!(
        tunnel(&c, &[iface(e, Some(OTHER_MAC), "home.lan", None)]),
        0
    );
    assert_eq!(
        tunnel(&c, &[iface(wf, Some(OTHER_MAC), "", Some("MeinWLAN"))]),
        0
    );
    assert_eq!(tunnel(&c, &[iface(wf, None, "", Some("MeinWLAN"))]), 0);
    assert_eq!(
        tunnel(&c, &[iface(wf, Some(HOME_MAC), "", Some("meinwlan"))]),
        0
    );
    assert_eq!(
        tunnel(&c, &[iface(wf, Some(HOME_MAC), "", Some("MeinWLAN"))]),
        K_NO_TUNNEL
    );
    assert_eq!(tunnel(&c, &[iface(e, Some(OTHER_MAC), "", None)]), 0); // Handy-Hotspot
}

#[test]
fn multiple_interfaces() {
    let c = base();
    let lan = iface(IfKind::ETHERNET, Some(HOME_MAC), "home.lan", None);
    let wlan = iface(IfKind::WIFI, Some(HOME_MAC), "", Some("MeinWLAN"));
    let hotel = iface(IfKind::WIFI, Some(OTHER_MAC), "", Some("Hotel"));
    let office = iface(IfKind::ETHERNET, Some(OFFICE_MAC), "corp.example", None);
    let mobile = iface(IfKind::MOBILE, Some(OTHER_MAC), "", None);
    assert_eq!(tunnel(&c, &[lan, wlan]), K_NO_TUNNEL);
    assert_eq!(tunnel(&c, &[lan, hotel]), 0);
    assert_eq!(tunnel(&c, &[office]), 1);
    assert_eq!(tunnel(&c, &[office, wlan]), 1);
    let d = decide(&c, &[office, mobile], INET, true, false);
    assert!(d.tunnel == 0 && d.conflict && !d.fail_safe);
}

#[test]
fn unknown_state_is_fail_safe() {
    let c = base();
    let d = decide(
        &c,
        &[iface(IfKind::ETHERNET, Some(HOME_MAC), "home.lan", None)],
        INET,
        false,
        false,
    );
    assert!(d.tunnel == 0 && d.fail_safe);
}

#[test]
fn captive_portal() {
    let mut c = base();
    let hotel = [iface(IfKind::WIFI, Some(OTHER_MAC), "", Some("Hotel-Gast"))];
    let cons = Connectivity::CONSTRAINED;
    let d = decide(&c, &hotel, cons, true, false);
    assert!(d.tunnel == 0 && !d.captive_hold); // Vorgabe ignore
    c.captive_wait = true;
    let d = decide(&c, &hotel, cons, true, false);
    assert!(d.tunnel == K_NO_TUNNEL && d.captive_hold);
    let d = decide(&c, &hotel, INET, true, false);
    assert!(d.tunnel == 0 && !d.captive_hold);
    let d = decide(&c, &hotel, cons, true, true); // Wartezeit abgelaufen
    assert!(d.tunnel == 0 && !d.captive_hold);
    let home = [iface(IfKind::ETHERNET, Some(HOME_MAC), "home.lan", None)];
    let d = decide(&c, &home, cons, true, false);
    assert!(d.tunnel == K_NO_TUNNEL && !d.captive_hold);
}

#[test]
fn captive_episode() {
    const TO: u64 = 5 * 60 * 1000;
    let mut e = CaptiveEpisode::default();
    let cons = Connectivity::CONSTRAINED;
    assert!(!captive_update(&mut e, 111, cons, 1000, TO) && !e.expired);
    assert_eq!(captive_remaining(&mut e, true, 1000, TO), TO);
    assert!(!captive_update(&mut e, 111, cons, 1000 + TO - 1, TO) && !e.expired);
    assert_eq!(captive_remaining(&mut e, true, 1000 + TO - 1, TO), 1);
    assert!(!captive_update(
        &mut e,
        111,
        Connectivity::UNKNOWN,
        2000,
        TO
    ));
    assert!(captive_update(&mut e, 111, cons, 1000 + TO, TO) && e.expired);
    assert!(!captive_update(&mut e, 111, cons, 1000 + 2 * TO, TO) && e.expired);
    assert_eq!(captive_remaining(&mut e, false, 1000 + 2 * TO, TO), 0);
    assert!(!captive_update(&mut e, 222, cons, 1000 + 2 * TO, TO) && !e.expired && e.since_ms == 0);
    captive_remaining(&mut e, true, 5000 + 2 * TO, TO);
    assert_ne!(e.since_ms, 0);
    assert!(!captive_update(&mut e, 222, INET, 6000 + 2 * TO, TO) && e.since_ms == 0);
    assert!(captive_remaining(&mut e, false, 6000 + 2 * TO, TO) == 0 && e.since_ms == 0);
    // Beginn bei Zeit 0 wird als 1 gemerkt (0 heisst "haelt nicht zurueck")
    let mut z = CaptiveEpisode::default();
    assert_eq!(captive_remaining(&mut z, true, 0, TO), TO);
    assert_eq!(z.since_ms, 1);
}

#[test]
fn rule_strength_rules() {
    let mut r = Rule::zeroed();
    r.tunnel = K_NO_TUNNEL;
    r.has_ssid = true;
    assert!(!rule_strong_enough(&r)); // nur SSID
    r.has_ssid = false;
    r.has_mac = true;
    assert!(!rule_strong_enough(&r)); // nur MAC
    r.has_ssid = true;
    assert!(rule_strong_enough(&r)); // MAC + SSID
    r.has_ssid = false;
    r.has_dns = true;
    assert!(rule_strong_enough(&r)); // MAC + DNS
    r.has_mac = false;
    r.has_ssid = true;
    assert!(!rule_strong_enough(&r)); // DNS + SSID ohne MAC
    r.tunnel = 1;
    assert!(rule_strong_enough(&r)); // Tunnel-Regel
    let mut e = Rule::zeroed();
    e.tunnel = 1;
    assert!(!rule_strong_enough(&e)); // leer
}

#[test]
fn bssid_as_second_feature() {
    let ap = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    let mut r = Rule::zeroed();
    r.tunnel = K_NO_TUNNEL;
    r.has_mac = true;
    r.gw_mac = HOME_MAC;
    r.has_bssid = true;
    r.bssid = ap;
    assert!(rule_strong_enough(&r));
    let mut f = iface(IfKind::WIFI, Some(HOME_MAC), "", Some("X"));
    assert!(!rule_matches(&r, &f));
    f.has_bssid = true;
    f.bssid = ap;
    assert!(rule_matches(&r, &f));
    f.bssid[5] = 0x61;
    assert!(!rule_matches(&r, &f));
}

#[test]
fn lossy_ssid_never_matches() {
    let mut r = Rule::zeroed();
    r.tunnel = K_NO_TUNNEL;
    r.has_mac = true;
    r.gw_mac = HOME_MAC;
    r.has_ssid = true;
    set(&mut r.ssid, "Caf\u{FFFD}");
    let mut f = iface(IfKind::WIFI, Some(HOME_MAC), "", None);
    set(&mut f.ssid, "Caf\u{FFFD}");
    f.ssid_lossy = true;
    assert!(!rule_matches(&r, &f));
    f.has_ssid = true;
    f.ssid_lossy = false;
    assert!(rule_matches(&r, &f));
}

#[test]
fn rule_without_feature_never_matches() {
    let r = Rule::zeroed();
    assert!(!rule_matches(&r, &iface(IfKind::OTHER, None, "", None)));
}

#[test]
fn match_rule_first_wins_and_respects_count() {
    let mut c = base();
    let lan = iface(IfKind::ETHERNET, Some(HOME_MAC), "home.lan", None);
    assert_eq!(match_rule(&c, &lan), 0);
    c.rule_count = 0;
    assert_eq!(match_rule(&c, &lan), -1);
    c.rule_count = 999; // ungueltige Anzahl: nie ueber das Feld hinaus lesen
    assert_eq!(match_rule(&c, &lan), 0);
}

#[test]
fn fingerprint_semantics() {
    let a = iface(IfKind::WIFI, Some(HOME_MAC), "home.lan", Some("MeinWLAN"));
    let mut b = a;
    b.has_bssid = true;
    b.bssid[0] = 1;
    assert_eq!(net_fingerprint(&[a]), net_fingerprint(&[b]));
    let c = iface(IfKind::WIFI, Some(OTHER_MAC), "home.lan", Some("MeinWLAN"));
    assert_ne!(net_fingerprint(&[a]), net_fingerprint(&[c]));
    let d = iface(IfKind::WIFI, Some(HOME_MAC), "HOME.LAN", Some("MeinWLAN"));
    assert_eq!(net_fingerprint(&[a]), net_fingerprint(&[d]));
    assert_ne!(net_fingerprint(&[a]), net_fingerprint(&[]));
    let ab = [
        iface(IfKind::ETHERNET, Some(HOME_MAC), "home.lan", None),
        iface(
            IfKind::WIFI,
            Some(OFFICE_MAC),
            "corp.example",
            Some("Office"),
        ),
    ];
    assert_eq!(net_fingerprint(&ab), net_fingerprint(&[ab[1], ab[0]]));
    assert_ne!(net_fingerprint(&[a, a]), net_fingerprint(&[]));
    assert_ne!(net_fingerprint(&[a, a]), net_fingerprint(&[a]));
}

#[test]
fn fingerprint_matches_cpp_value() {
    // Werte der C++-Version (src/decide.h NetFingerprint, 1.9.1) fuer dieselben Schnittstellen.
    let a = [
        iface(IfKind::WIFI, Some(HOME_MAC), "home.lan", Some("MeinWLAN")),
        iface(IfKind::ETHERNET, Some(OFFICE_MAC), "corp.example", None),
    ];
    assert_eq!(net_fingerprint(&a[..0]), 14695981039346656037);
    assert_eq!(net_fingerprint(&a[..1]), 2369410023016938329);
    assert_eq!(net_fingerprint(&a), 14238230004943079467);
}
