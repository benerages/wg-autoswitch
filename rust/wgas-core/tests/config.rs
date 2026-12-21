// result_large_err: Fehlertyp bewusst ohne Box; unnecessary_cast: WChar ist unter Linux 32 Bit.
#![allow(clippy::result_large_err, clippy::unnecessary_cast)]
// config.ini auswerten und schreiben (common.cpp LoadConfig / WriteConfigText bis 1.9.x).
use wgas_core::WChar;
use wgas_core::config::{ConfigErr, SectionText, code, parse_config, write_config};
use wgas_core::decide::reset_config;
use wgas_core::ffi::*;
use wgas_core::text::{str_copy, w, wstr};
use wgas_core::types::*;
use wgas_core::validate::{parse_mac, str_eq};

/// Sektionstext wie von GetPrivateProfileSectionW: Zeilen nullgetrennt, am Ende zwei Nullzeichen.
fn body(lines: &[&str]) -> Vec<WChar> {
    let mut v = Vec::new();
    for l in lines {
        v.extend(w(l));
        v.push(0);
    }
    v.push(0);
    if lines.is_empty() {
        v.push(0);
    }
    v
}

struct Ini {
    general: Vec<WChar>,
    general_too_large: bool,
    sections: Vec<(Vec<WChar>, Vec<WChar>, bool)>,
    too_many_sections: bool,
}

impl Ini {
    fn new(general: &[&str]) -> Self {
        Ini { general: body(general), general_too_large: false, sections: Vec::new(), too_many_sections: false }
    }
    fn sec(mut self, name: &str, lines: &[&str]) -> Self {
        self.sections.push((w(name), body(lines), false));
        self
    }
    fn big(mut self, name: &str) -> Self {
        self.sections.push((w(name), body(&[]), true));
        self
    }
    fn parse(&self) -> Result<Box<Config>, ConfigErr> {
        let general_name = w("general");
        let g = SectionText { name: &general_name, body: Some(&self.general), too_large: self.general_too_large };
        let secs: Vec<SectionText> =
            self.sections.iter().map(|(n, b, big)| SectionText { name: n, body: Some(b), too_large: *big }).collect();
        let mut c = Box::new(Config::zeroed());
        parse_config(&g, &secs, self.too_many_sections, &mut c).map(|_| c)
    }
}

fn err(ini: Ini) -> ConfigErr {
    match ini.parse() {
        Ok(_) => panic!("Fehler erwartet"),
        Err(e) => e,
    }
}

fn general() -> Ini {
    Ini::new(&["default_tunnel = wg-home"])
}

#[test]
fn general_section() {
    let c = general().parse().unwrap();
    assert_eq!(c.debounce_ms, 2500);
    assert!(!c.no_network_on && !c.captive_wait && c.health_check);
    assert_eq!(c.leak_mode, LeakMode::SWITCHING);
    assert_eq!((c.tunnel_count, c.default_tunnel, c.fallback_tunnel), (1, 0, K_NO_TUNNEL));
    assert!(str_eq(&c.tunnels[0], &w("wg-home")));

    let c = Ini::new(&[
        "  default_tunnel = wg-home ; Kommentar",
        "; ganze Zeile Kommentar",
        "# auch Kommentar",
        "debounce_ms = 3250",
        "no_network = ON",
        "captive_portal = wait",
        "health_check = off",
        "fallback_tunnel = WG-HOME",
        "leak_protection = Strict",
    ])
    .parse()
    .unwrap();
    assert_eq!(c.debounce_ms, 3250);
    assert!(c.no_network_on && c.captive_wait && !c.health_check);
    assert_eq!((c.fallback_tunnel, c.tunnel_count), (0, 1));
    assert_eq!(c.leak_mode, LeakMode::STRICT);

    for (v, fb) in [("none", K_NO_TUNNEL), ("", K_NO_TUNNEL), ("wg-backup", 1)] {
        let c = Ini::new(&["default_tunnel = wg-home", &format!("fallback_tunnel = {v}")]).parse().unwrap();
        assert_eq!(c.fallback_tunnel, fb, "{v}");
    }
}

#[test]
fn general_errors() {
    let e = err(Ini::new(&[]));
    assert_eq!((e.code, e.section), (code::DEFAULT_TUNNEL, -1));
    for v in ["none", "CON", "wg.", "abcdefghijklmnopqrstuvwxyz0123456"] {
        assert_eq!(err(Ini::new(&[&format!("default_tunnel = {v}")])).code, code::DEFAULT_TUNNEL, "{v}");
    }
    let cases: &[(&str, u32)] = &[
        ("debounce_ms = 400", code::DEBOUNCE),
        ("debounce_ms = 10001", code::DEBOUNCE),
        ("debounce_ms = 1e3", code::DEBOUNCE),
        ("debounce_ms = 12345678901234567", code::DEBOUNCE),
        ("no_network = yes", code::NO_NETWORK),
        ("no_network =", code::NO_NETWORK),
        ("captive_portal = sometimes", code::CAPTIVE_PORTAL),
        ("health_check = yes", code::HEALTH_CHECK),
        ("health_check =", code::HEALTH_CHECK),
        ("fallback_tunnel = wg home!", code::FALLBACK_TUNNEL),
        ("fallback_tunnel = abcdefghijklmnopqrstuvwxyz0123456", code::FALLBACK_TUNNEL),
        ("leak_protection = on", code::LEAK_PROTECTION),
        ("leak_protection =", code::LEAK_PROTECTION),
    ];
    for &(line, want) in cases {
        let e = err(Ini::new(&["default_tunnel = wg-home", line]));
        assert_eq!((e.code, e.section), (want, -1), "{line}");
    }
    let e = err(Ini::new(&["default_tunnel = wg-home", "fallback = x"]));
    assert_eq!((e.code, e.section), (code::UNKNOWN_KEY, -1));
    assert_eq!(wstr(&e.key), &w("fallback")[..]);
    let e = err(Ini::new(&["default_tunnel = wg-home", "DEFAULT_TUNNEL = wg-other"]));
    assert_eq!(e.code, code::DUPLICATE_KEY);
    assert_eq!(wstr(&e.key), &w("DEFAULT_TUNNEL")[..]);
    for line in ["default_tunnel", " = x", &format!("{} = 1", "k".repeat(70))] {
        assert_eq!(err(Ini::new(&["default_tunnel = wg-home", line])).code, code::INVALID_LINE, "{line}");
    }
    let mut ini = general();
    ini.general_too_large = true;
    let e = err(ini);
    assert_eq!((e.code, e.section), (code::SECTION_TOO_LARGE, -1));
    let mut ini = general();
    ini.too_many_sections = true;
    assert_eq!(err(ini).code, code::TOO_MANY_SECTIONS);
    // Fehler in [general] vor "zu viele Sektionen" (Reihenfolge wie in 1.9)
    let mut ini = Ini::new(&["default_tunnel = wg-home", "debounce_ms = 1"]);
    ini.too_many_sections = true;
    assert_eq!(err(ini).code, code::DEBOUNCE);
}

#[test]
fn values_comments_and_quotes() {
    let rule = |line: &str| general().sec("network.x", &[line, "tunnel = wg-home"]).parse();
    let c = rule("ssid = \" Caf\u{e9} #1; Gast \"").unwrap();
    assert!(c.rules[0].has_ssid && str_eq(&c.rules[0].ssid, &w(" Caf\u{e9} #1; Gast ")));
    let c = rule("ssid = Gast#5").unwrap(); // # ohne Leerzeichen davor gehoert zum Wert
    assert!(str_eq(&c.rules[0].ssid, &w("Gast#5")));
    let c = rule("ssid = \"offen").unwrap(); // fehlendes Schlussanfuehrungszeichen: Rest der Zeile
    assert!(str_eq(&c.rules[0].ssid, &w("offen")));
    let c = rule("dns_suffix = home.lan\t; Kommentar").unwrap();
    assert!(str_eq(&c.rules[0].dns_suffix, &w("home.lan")));
    assert_eq!(rule("dns_suffix = home.lan;x").err().unwrap().code, code::RULE_DNS_SUFFIX);
    // leerer Wert = nicht gesetzt (dann fehlt hier das Merkmal)
    assert_eq!(rule("ssid =").err().unwrap().code, code::RULE_NO_FEATURE);
    assert_eq!(rule("dns_suffix = ; nur Kommentar").err().unwrap().code, code::RULE_NO_FEATURE);
    // Rohwert ab 511 Zeichen ist zu lang, auch wenn er nach dem Kuerzen passen wuerde
    let long = format!("dns_suffix = a{} ;", " ".repeat(509));
    assert_eq!(rule(&long).err().unwrap().code, code::RULE_DNS_SUFFIX);
}

#[test]
fn rule_sections() {
    let c = general()
        .sec(
            "network.home-wifi",
            &[
                "type = wlan",
                "ssid = Home",
                "bssid = AA-BB-CC-DD-EE-FF",
                "gateway_mac = 00:11:22:33:44:55",
                "dns_suffix = home.lan",
                "tunnel = none",
            ],
        )
        .sec("network.office", &["type = LAN", "dns_suffix = corp.example", "tunnel = wg-office"])
        .sec("GENERAL", &[]) // [general] kommt in der Namensliste vor und wird uebersprungen
        .parse();
    let c = match c {
        Ok(c) => c,
        Err(e) => panic!("{}", e.code),
    };
    assert_eq!(c.rule_count, 2);
    let r = &c.rules[0];
    assert!(str_eq(&r.name, &w("home-wifi")));
    assert!(r.has_kind && r.kind == IfKind::WIFI && r.has_ssid && r.has_bssid && r.has_mac && r.has_dns);
    assert_eq!(r.bssid, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    assert_eq!(r.tunnel, K_NO_TUNNEL);
    assert_eq!((c.rules[1].kind, c.rules[1].tunnel, c.tunnel_count), (IfKind::ETHERNET, 1, 2));
}

#[test]
fn rule_errors() {
    let one = |lines: &[&str]| err(general().sec("network.x", lines));
    let cases: &[(&[&str], u32)] = &[
        (&["dns_suffix", "tunnel = wg-home"], code::INVALID_LINE),
        (&["typ = wifi", "tunnel = wg-home"], code::UNKNOWN_KEY),
        (&["type = wifi", "Type = lan", "tunnel = wg-home"], code::DUPLICATE_KEY),
        (&["type = bus", "tunnel = wg-home"], code::RULE_TYPE),
        (&["gateway_mac = 00:00:00:00:00:00", "tunnel = wg-home"], code::RULE_GATEWAY_MAC),
        (&["gateway_mac = 00:11:22:33:44", "tunnel = wg-home"], code::RULE_GATEWAY_MAC),
        (&["bssid = zz", "tunnel = wg-home"], code::RULE_BSSID),
        (&["dns_suffix = a_b", "tunnel = wg-home"], code::RULE_DNS_SUFFIX),
        (
            &[
                "ssid = \u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}",
                "tunnel = wg-home",
            ],
            code::RULE_SSID,
        ),
        (&["type = wifi"], code::RULE_TUNNEL_MISSING),
        (&["type = wifi", "tunnel ="], code::RULE_TUNNEL_NAME),
        (&["type = wifi", "tunnel = CON"], code::RULE_TUNNEL_NAME),
        (&["ssid = x", "tunnel = none"], code::RULE_NONE_TOO_WEAK),
        (&["gateway_mac = 00:11:22:33:44:55", "tunnel = none"], code::RULE_NONE_TOO_WEAK),
        (&["tunnel = wg-home"], code::RULE_NO_FEATURE),
    ];
    for &(lines, want) in cases {
        let e = one(lines);
        assert_eq!((e.code, e.section), (want, 0), "{lines:?}");
    }
    // tunnel zu lang: gilt als fehlend (wie ReadKey != 1)
    assert_eq!(one(&["type = wifi", "tunnel = abcdefghijklmnopqrstuvwxyz0123456"]).code, code::RULE_TUNNEL_MISSING);
    // 32 Byte UTF-8 sind erlaubt, 33 nicht
    let ok = general().sec(
        "network.x",
        &[
            "ssid = \u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}",
            "tunnel = wg-home",
        ],
    );
    assert!(ok.parse().is_ok());
    assert_eq!(
        one(&[
            "ssid = \u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}a",
            "tunnel = wg-home"
        ])
        .code,
        code::RULE_SSID
    );
}

#[test]
fn ssid_with_lone_surrogate_is_rejected() {
    // Ungueltiges UTF-16 hat keine UTF-8-Laenge: Fehler statt Ersatzzeichen
    let mut line = w("ssid = Gast");
    line.push(0xD800);
    let mut b = line;
    b.push(0);
    b.extend(w("tunnel = wg-home"));
    b.extend([0, 0]);
    let g = body(&["default_tunnel = wg-home"]);
    let (gn, sn) = (w("general"), w("network.x"));
    let secs = [SectionText { name: &sn, body: Some(&b), too_large: false }];
    let mut c = Box::new(Config::zeroed());
    let e =
        parse_config(&SectionText { name: &gn, body: Some(&g), too_large: false }, &secs, false, &mut c).err().unwrap();
    assert_eq!(e.code, code::RULE_SSID);
}

#[test]
fn section_errors_in_order() {
    let e = err(general().sec("foo", &[]));
    assert_eq!((e.code, e.section), (code::UNKNOWN_SECTION, 0));
    let e = err(general().sec("general", &[]).sec("General", &[]));
    assert_eq!((e.code, e.section), (code::DUPLICATE_SECTION, 1));
    let e = err(general().sec("network.a b", &["type = wifi", "tunnel = wg-home"]));
    assert_eq!(e.code, code::INVALID_RULE_NAME);
    let e = err(general().sec("network.", &[]));
    assert_eq!(e.code, code::INVALID_RULE_NAME);
    let r = ["type = wifi", "tunnel = wg-home"];
    let e = err(general().sec("network.a", &r).sec("network.A", &r));
    assert_eq!((e.code, e.section), (code::DUPLICATE_SECTION, 1));
    // Name wird vor der Groesse geprueft
    assert_eq!(err(general().big("network.a b")).code, code::INVALID_RULE_NAME);
    let e = err(general().sec("network.a", &r).big("network.b"));
    assert_eq!((e.code, e.section), (code::SECTION_TOO_LARGE, 1));

    let mut ini = general();
    for i in 0..33 {
        ini = ini.sec(&format!("network.r{i}"), &r);
    }
    let e = err(ini);
    assert_eq!((e.code, e.section, e.number), (code::TOO_MANY_RULES, 32, 32));

    let mut ini = general();
    for i in 0..16 {
        ini = ini.sec(&format!("network.r{i}"), &["type = wifi", &format!("tunnel = t{i}")]);
    }
    let e = err(ini);
    assert_eq!((e.code, e.section, e.number), (code::TOO_MANY_TUNNELS, 15, 16));
}

/// Konfiguration aus TestConfigRoundTrip (tests/test_parsers.cpp).
fn roundtrip_config() -> Box<Config> {
    let mut c = Box::new(Config::zeroed());
    reset_config(&mut c);
    c.debounce_ms = 3250;
    c.no_network_on = true;
    c.captive_wait = true;
    str_copy(&mut c.tunnels[0], &w("wg-home"));
    str_copy(&mut c.tunnels[1], &w("wg-office"));
    c.tunnel_count = 2;
    c.default_tunnel = 0;
    let r0 = &mut c.rules[0];
    str_copy(&mut r0.name, &w("home-wifi"));
    r0.has_kind = true;
    r0.kind = IfKind::WIFI;
    r0.has_ssid = true;
    str_copy(&mut r0.ssid, &w(" Caf\u{e9} #1; Gast "));
    r0.has_mac = true;
    r0.gw_mac = parse_mac(&w("00:11:22:33:44:55")).unwrap();
    r0.has_bssid = true;
    r0.bssid = parse_mac(&w("aa:bb:cc:dd:ee:ff")).unwrap();
    r0.has_dns = true;
    str_copy(&mut r0.dns_suffix, &w("home.lan"));
    r0.tunnel = K_NO_TUNNEL;
    let r1 = &mut c.rules[1];
    str_copy(&mut r1.name, &w("office"));
    r1.has_kind = true;
    r1.kind = IfKind::ETHERNET;
    r1.has_dns = true;
    str_copy(&mut r1.dns_suffix, &w("corp.example"));
    r1.tunnel = 1;
    c.rule_count = 2;
    c
}

const CPP_TEXT: &str = "; WG-AutoSwitch configuration (written by WG-AutoSwitch)\r\n\
; Features of the current network: wgas check   Apply: wgas reload\r\n\r\n\
[general]\r\ndefault_tunnel = wg-home\r\ndebounce_ms = 3250\r\nno_network = on\r\ncaptive_portal = wait\r\n\
\r\n[network.home-wifi]\r\ntype = wifi\r\nssid = \" Caf\u{e9} #1; Gast \"\r\nbssid = aa:bb:cc:dd:ee:ff\r\n\
gateway_mac = 00:11:22:33:44:55\r\ndns_suffix = home.lan\r\ntunnel = none\r\n\
\r\n[network.office]\r\ntype = ethernet\r\ndns_suffix = corp.example\r\ntunnel = wg-office\r\n";

#[test]
fn write_matches_cpp_text() {
    let c = roundtrip_config();
    let mut out = vec![0 as WChar; 4096];
    assert!(write_config(&c, &mut out));
    assert_eq!(wstr(&out), &w(CPP_TEXT)[..]);
    // Text + 2 Zeichen Reserve muessen passen (wie WriteConfigText)
    let need = w(CPP_TEXT).len();
    assert!(!write_config(&c, &mut vec![0; need + 2]));
    assert!(write_config(&c, &mut vec![0; need + 3]));
    assert!(!write_config(&c, &mut []));
}

/// Zerlegt geschriebenen Text wie die Profile-API: Sektionen in Reihenfolge, Zeilen ausser Leerzeilen.
fn split_ini(text: &[WChar]) -> Vec<(Vec<WChar>, Vec<WChar>)> {
    let mut out: Vec<(Vec<WChar>, Vec<WChar>)> = Vec::new();
    let s: String = char::decode_utf16(text.iter().map(|&c| c as u16)).map(|r| r.unwrap()).collect();
    for line in s.split("\r\n") {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((w(name), Vec::new()));
        } else if let Some(last) = out.last_mut()
            && !line.is_empty()
        {
            last.1.extend(w(line));
            last.1.push(0);
        }
    }
    for s in &mut out {
        s.1.push(0);
        if s.1.len() == 1 {
            s.1.push(0);
        }
    }
    out
}

#[test]
fn roundtrip() {
    let c = roundtrip_config();
    let mut out = vec![0 as WChar; 4096];
    assert!(write_config(&c, &mut out));
    let secs = split_ini(wstr(&out));
    let (gname, gbody) = &secs[0];
    let rest: Vec<SectionText> =
        secs.iter().map(|(n, b)| SectionText { name: n, body: Some(b), too_large: false }).collect();
    let mut back = Box::new(Config::zeroed());
    parse_config(&SectionText { name: gname, body: Some(gbody), too_large: false }, &rest, false, &mut back).unwrap();
    let mut again = vec![0 as WChar; 4096];
    assert!(write_config(&back, &mut again));
    assert_eq!(wstr(&out), wstr(&again));
    assert_eq!(back.rule_count, 2);
    assert_eq!(back.rules[0].gw_mac, c.rules[0].gw_mac);
}

#[test]
fn write_rejects_invalid() {
    let mut c = roundtrip_config();
    let mut out = vec![0 as WChar; 4096];
    c.rules[1].tunnel = 99;
    assert!(!write_config(&c, &mut out));
    assert_eq!(out[0], 0);
    let mut c = roundtrip_config();
    c.leak_mode = LeakMode(7);
    assert!(!write_config(&c, &mut out));
    let mut c = roundtrip_config();
    c.fallback_tunnel = 7;
    assert!(!write_config(&c, &mut out));
    let mut c = roundtrip_config();
    str_copy(&mut c.rules[0].ssid, &w("a\"b"));
    assert!(!write_config(&c, &mut out));
    let mut c = roundtrip_config();
    c.default_tunnel = K_NO_TUNNEL;
    assert!(!write_config(&c, &mut out));
    // Abweichungen von der Voreinstellung werden geschrieben
    let mut c = roundtrip_config();
    c.health_check = false;
    c.fallback_tunnel = 1;
    c.leak_mode = LeakMode::OFF;
    assert!(write_config(&c, &mut out));
    let t: String = char::decode_utf16(wstr(&out).iter().map(|&c| c as u16)).map(|r| r.unwrap()).collect();
    assert!(t.contains("health_check = off\r\nfallback_tunnel = wg-office\r\nleak_protection = off\r\n"));
}

#[test]
fn ffi_parse_and_write() {
    let g = body(&["default_tunnel = wg-home"]);
    let s = body(&["typo = 1"]);
    let (gn, sn) = (w("general"), w("network.x"));
    let gsec = Section { name: gn.as_ptr(), name_len: gn.len(), body: g.as_ptr(), body_len: g.len(), too_large: false };
    let secs =
        [Section { name: sn.as_ptr(), name_len: sn.len(), body: s.as_ptr(), body_len: s.len(), too_large: false }];
    let mut c = Box::new(Config::zeroed());
    let mut e = ConfigError { code: 0, section: 0, key: [0; 64], number: 0 };
    unsafe {
        assert!(wgas_config_parse(&gsec, core::ptr::null(), 0, false, &mut *c, &mut e));
        assert_eq!(e.code, 0);
        assert!(!wgas_config_parse(&gsec, secs.as_ptr(), 1, false, &mut *c, &mut e));
        assert_eq!((e.code, e.section), (code::UNKNOWN_KEY, 0));
        assert_eq!(wstr(&e.key), &w("typo")[..]);
        // ohne Sektionstext: leer (wie eine fehlende Sektion)
        let empty =
            Section { name: gn.as_ptr(), name_len: gn.len(), body: core::ptr::null(), body_len: 0, too_large: false };
        assert!(!wgas_config_parse(&empty, core::ptr::null(), 0, false, &mut *c, &mut e));
        assert_eq!(e.code, code::DEFAULT_TUNNEL);

        let rt = roundtrip_config();
        let mut out = vec![0 as WChar; 4096];
        assert!(wgas_config_write(&*rt, out.as_mut_ptr(), out.len()));
        assert_eq!(wstr(&out), &w(CPP_TEXT)[..]);
        assert!(!wgas_config_write(&*rt, out.as_mut_ptr(), 10));
        assert!(!wgas_config_write(&*rt, core::ptr::null_mut(), 0));
    }
}
