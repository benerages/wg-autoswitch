// Statusblock (BuildStatus in src/wgas.cpp): was der Dienst schreibt, liest wgas-core (Oberflaeche, wgas status)
// unveraendert zurueck.
#![cfg(windows)]
use wgas::engine::{Engine, Event, World};
use wgas::i18n::{Lang, set_lang};
use wgas::net::Snapshot;
use wgas::pipe::status::{StatusInputs, TunStatus, build_status};
use wgas::scm::TState;
use wgas_core::status::{StatusModel, parse_status};
use wgas_core::text::wstr;
use wgas_core::types::{Config, Connectivity, IfInfo, IfKind, LeakMode};

fn cfg() -> Box<Config> {
    let text = "[general]\r\ndefault_tunnel = wg-home\r\nfallback_tunnel = wg-backup\r\nleak_protection = strict\r\ndebounce_ms = 3000\r\n\r\n[network.office]\r\ndns_suffix = corp.example\r\ngateway_mac = 00:11:22:33:44:55\r\ntunnel = none\r\n\r\n[network.cafe]\r\ntype = wifi\r\nssid = Café\r\ntunnel = wg-backup\r\n";
    let p = std::env::temp_dir().join(format!("wgas-rs-status-{}.ini", std::process::id()));
    let mut b = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        b.extend(u.to_le_bytes());
    }
    std::fs::write(&p, b).unwrap();
    let c = wgas::config::load_config(&p.to_string_lossy()).unwrap();
    let _ = std::fs::remove_file(&p);
    c
}

fn put(dst: &mut [u16], s: &str) {
    for (i, u) in s.encode_utf16().enumerate() {
        dst[i] = u;
    }
}

fn ifs() -> Vec<IfInfo> {
    let mut a: IfInfo = unsafe { std::mem::zeroed() };
    a.kind = IfKind::ETHERNET;
    a.has_mac = true;
    a.gw_mac = [0, 0x11, 0x22, 0x33, 0x44, 0x55];
    put(&mut a.dns_suffix, "corp.example");
    put(&mut a.alias, "Ethernet\t2"); // Steuerzeichen werden zu '?'
    let mut b: IfInfo = unsafe { std::mem::zeroed() };
    b.kind = IfKind::WIFI;
    b.has_ssid = true;
    put(&mut b.ssid, "Café");
    b.has_bssid = true;
    b.bssid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    put(&mut b.alias, "WLAN");
    vec![a, b]
}

fn s(b: &[u16]) -> String {
    String::from_utf16_lossy(wstr(b))
}

#[test]
fn status_roundtrip_through_wgas_core() {
    set_lang(Lang::En);
    let world = World {
        now_ms: 1_000,
        now_ft: 133_000_000_000_000_000,
        snap: Snapshot { ok: true, ifs: ifs() },
        conn: Connectivity::INTERNET,
        tunnels: vec![],
        traffic: None,
        refresh: None,
    };
    let mut e = Engine::new();
    let _ = e.start(cfg(), true, String::new(), &world);
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &world);
    e.st.health_seq = 4;
    e.st.health_event = 2;
    e.st.health_event_tunnel = "wg-backup".into();
    e.st.fallback_active = true;
    e.st.fallback_from = "wg-home".into();
    e.st.guard_seq = 3;
    e.st.guard_event = 1;
    e.st.portal_end_seq = 2;
    e.st.portal_end_reason = 4;
    let inputs = StatusInputs {
        seq: 42,
        now_ms: 1_000,
        tun_ok: true,
        tunnels: vec![
            TunStatus { name: "wg-home".into(), state: TState::Running, rx: 10, tx: 20 },
            TunStatus { name: "wg-backup".into(), state: TState::Stopped, rx: 0, tx: 0 },
            TunStatus { name: "wg-x".into(), state: TState::Missing, rx: 0, tx: 0 },
        ],
    };
    let text = build_status(&e, &inputs);
    assert!(text.starts_with("V\t2\nSEQ\t42\nVER\t"), "{text}");
    let w: Vec<u16> = text.encode_utf16().collect();
    let mut m = Box::new(StatusModel::zeroed());
    parse_status(&w, &mut m);
    assert_eq!(m.state_seq, 42);
    assert_eq!(s(&m.mode), "auto");
    assert!(m.cfg_valid && m.snap_ok && m.tun_list_ok);
    assert_eq!(m.cfg.debounce_ms, 3000);
    assert_eq!(m.cfg.leak_mode, LeakMode::STRICT);
    assert_eq!(m.n_if, 2);
    assert_eq!(s(&m.ifs[0].alias), "Ethernet?2");
    assert_eq!(s(&m.ifs[1].ssid), "Café");
    assert_eq!(m.ifs[1].bssid, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    assert_eq!(s(&m.if_rule[0]), "office");
    assert_eq!(s(&m.if_rule[1]), "cafe");
    assert_eq!(m.n_tun, 3);
    assert_eq!((s(&m.tun[0].name).as_str(), m.tun[0].state, m.tun[0].rx, m.tun[0].tx), ("wg-home", 3, 10, 20));
    assert_eq!(m.tun[2].state, 0);
    assert_eq!(m.cfg.rule_count, 2);
    assert_eq!((m.health_seq, m.health_event, s(&m.health_tunnel).as_str()), (4, 2, "wg-backup"));
    assert!(m.fallback_active);
    assert_eq!(s(&m.fallback_from), "wg-home");
    assert_eq!((m.guard_seq, m.guard_event), (3, 1));
    assert_eq!((m.portal_end_seq, m.portal_end_reason), (2, 4));
    assert_eq!(s(&m.target), e.st.last_target);
    assert_eq!(m.conflict, e.st.last_decision.conflict);
    assert!(!text.contains("\nSTART\t"), "ohne Startfehler keine zusaetzliche Zeile");
    assert_eq!((m.start_err, m.start_retry), (0, 0));
    // Startfehler: Fehlercode und Sekunden bis zum naechsten Versuch
    let _ = e.handle(Event::Debounce, &world);
    let _ = e.handle(Event::Applied { ok: true, err: 11001 }, &world);
    if e.st.last_target.is_empty() {
        panic!("Testnetz braucht einen Tunnel");
    }
    let w: Vec<u16> = build_status(&e, &inputs).encode_utf16().collect();
    parse_status(&w, &mut m);
    assert_eq!((m.start_err, m.start_retry), (11001, 30));
    // Pause und manuelle Wahl
    e.st.paused_until = 133_000_000_600_000_000;
    let text = build_status(&e, &inputs);
    let w: Vec<u16> = text.encode_utf16().collect();
    parse_status(&w, &mut m);
    assert_eq!(s(&m.mode), "paused");
    assert_eq!(m.paused_until, 133_000_000_600_000_000);
}
