// config.ini laden wie LoadConfig in src/common.cpp (Profile-API, Auswertung in wgas-core, uebersetzte Meldungen);
// Faelle wie TestConfigErrors/TestConfigHealth/TestConfigLeak in tests/test_parsers.cpp.
#![cfg(windows)]
use wgas::config::load_config;
use wgas::i18n::{Lang, set_lang};
use wgas_core::types::{K_NO_TUNNEL, LeakMode};

/// Datei mit eigenem Namen je Fall (die Profile-API haelt Dateien im Cache), UTF-16 LE mit BOM wie WriteUtf16File.
fn ini(tag: &str, text: &str) -> String {
    let p = std::env::temp_dir().join(format!("wgas-rs-cfg-{}-{tag}.ini", std::process::id()));
    let mut bytes = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        bytes.extend(u.to_le_bytes());
    }
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().into_owned()
}

fn load(tag: &str, text: &str) -> Result<Box<wgas_core::types::Config>, String> {
    let p = ini(tag, text);
    let r = load_config(&p);
    let _ = std::fs::remove_file(&p);
    r
}

#[test]
fn errors_like_1_10() {
    set_lang(Lang::En);
    // UTF-8 mit BOM: klare Ablehnung
    let p = std::env::temp_dir().join(format!("wgas-rs-cfg-{}-bom.ini", std::process::id()));
    std::fs::write(&p, b"\xEF\xBB\xBF[general]\r\ndefault_tunnel = wg-home\r\n").unwrap();
    let e = load_config(&p.to_string_lossy()).err().unwrap();
    assert!(e.contains("BOM"), "{e}");
    let _ = std::fs::remove_file(&p);
    // fehlende Datei
    let e = load_config(r"C:\does-not-exist\wgas\config.ini").err().unwrap();
    assert!(e.contains(r"C:\does-not-exist\wgas\config.ini"), "{e}");
    // Zeile ohne '='
    assert!(load("noeq", "[general]\r\ndefault_tunnel = wg-home\r\n\r\n[network.x]\r\ndns_suffix\r\ntype = wifi\r\ntunnel = wg-home\r\n").is_err());
    // doppelter und unbekannter Schluessel: Meldung nennt Schluessel und Sektion wie in der Datei
    let e = load("dupkey", "[general]\r\ndefault_tunnel = wg-home\r\ndefault_tunnel = wg-other\r\n").err().unwrap();
    assert!(e.contains("default_tunnel") && e.contains("[general]"), "{e}");
    let e = load(
        "unkkey",
        "[general]\r\ndefault_tunnel = wg-home\r\n\r\n[network.Office]\r\ntypo = 1\r\ntunnel = wg-home\r\n",
    )
    .err()
    .unwrap();
    assert!(e.contains("typo") && e.contains("[network.Office]"), "{e}");
    let e =
        load("unksec", "[general]\r\ndefault_tunnel = wg-home\r\n\r\n[wifi.home]\r\ntype = wifi\r\n").err().unwrap();
    assert!(e.contains("[wifi.home]"), "{e}");
    // zu grosse Sektion (Kommentare laesst die Profile-API weg, daher echte Zeilen)
    let mut big = String::from("[general]\r\ndefault_tunnel = wg-home\r\n\r\n[network.big]\r\n");
    for i in 0..1200 {
        big += &format!("k{i:04} = 0123456789\r\n");
    }
    big += "type = wifi\r\ntunnel = wg-home\r\n";
    let e = load("bigsec", &big).err().unwrap();
    assert!(e.contains("[network.big]"), "{e}");
}

#[test]
fn options_like_1_10() {
    let c = load("health-none", "[general]\r\ndefault_tunnel = wg-home\r\n").unwrap();
    assert!(c.health_check && c.fallback_tunnel == K_NO_TUNNEL && c.tunnel_count == 1 && !c.captive_wait);
    assert_eq!(c.leak_mode, LeakMode::SWITCHING);
    let c = load("fb-rule", "[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = wg-office\r\n\r\n[network.office]\r\ndns_suffix = corp.example\r\ntunnel = wg-office\r\n").unwrap();
    assert!(c.tunnel_count == 2 && c.rules[0].tunnel == c.fallback_tunnel);
    let c = load("leak-strict", "[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = STRICT\r\n").unwrap();
    assert_eq!(c.leak_mode, LeakMode::STRICT);
    assert!(load("leak-bad", "[general]\r\ndefault_tunnel = wg-home\r\nleak_protection = on\r\n").is_err());
    assert!(load("captive-bad", "[general]\r\ndefault_tunnel = wg-home\r\ncaptive_portal = sometimes\r\n").is_err());
}

#[test]
fn snapshot_smoke() {
    let s = wgas::net::collect_interfaces(None, false);
    assert!(s.ok);
    for f in &s.ifs {
        let alias = String::from_utf16_lossy(wgas_core::text::wstr(&f.alias));
        assert!(!alias.is_empty());
    }
    let _ = wgas::net::connectivity();
    let scm = wgas::scm::Scm::open_connect().expect("SCM");
    let (known, ok) = wgas::scm::enum_tunnels(Some(&scm), None);
    assert!(ok, "Dienste aufzaehlen");
    assert!(known.len() <= 32);
    assert_eq!(wgas::scm::query_tunnel(&scm, "wgas-rs-gibt-es-nicht"), wgas::scm::TState::Missing);
}

#[test]
fn dns_servers_smoke() {
    // Leckschutz und Portal-Anmeldung geben Port 53 nur zu diesen Servern frei
    let d = wgas::net::dns_servers();
    eprintln!("DNS: {:?} {}", d.v4.iter().map(|&a| std::net::Ipv4Addr::from(a)).collect::<Vec<_>>(), d.v6.len());
    assert!(d.v4.len() <= 8 && d.v6.len() <= 8);
    assert!(!d.v4.contains(&0));
}
