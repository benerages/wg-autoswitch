// Schutz vor Datenlecks und Portal-Anmeldung (wie GuardSync/GuardBefore/GuardAfter/GuardTimer/GuardPreCheck und
// PortalStart/PortalTick/PortalEnd/PortalFinish in src/wgas.cpp), gegen eine nachgebildete Plattform.
#![cfg(windows)]
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use wgas::engine::{Action, Engine, Event, Platform, ReqKind, Request, Timer, World};
use wgas::i18n::{Lang, set_lang};
use wgas::net::Snapshot;
use wgas::scm::TState;
use wgas::store::eventlog::Level;
use wgas_core::types::{Config, Connectivity, IfInfo, IfKind};

#[derive(Default)]
struct Mock {
    running: HashSet<String>,
    luid: Option<u64>,
    guard_err: u32,
    guard_on: bool,
    guard_luid: u64,
    guard_applies: u32,
    portal_on: bool,
    portal_err: u32,
    internet: bool,
    pause_err: u32,
    pause_until: u64,
    /// dieser Zeitgeber laesst sich nicht stellen
    broken: Option<Timer>,
}

struct P(Rc<RefCell<Mock>>);

impl Platform for P {
    fn arm(&mut self, timer: Timer, _ms: u64) -> u32 {
        if self.0.borrow().broken == Some(timer) { 1450 } else { 0 }
    }
    fn arm_pause(&mut self, until_ft: u64) -> u32 {
        let mut m = self.0.borrow_mut();
        if m.pause_err == 0 {
            m.pause_until = until_ft;
        }
        m.pause_err
    }
    fn tunnel_running(&mut self, name: &str) -> bool {
        self.0.borrow().running.contains(&name.to_ascii_lowercase())
    }
    fn tunnel_luid(&mut self, _alias: &str) -> Option<u64> {
        self.0.borrow().luid
    }
    fn guard_apply(&mut self, luid: u64) -> u32 {
        let mut m = self.0.borrow_mut();
        m.guard_applies += 1;
        if m.guard_err != 0 {
            m.guard_on = false;
            return m.guard_err;
        }
        m.guard_on = true;
        m.guard_luid = luid;
        0
    }
    fn guard_stop(&mut self) {
        self.0.borrow_mut().guard_on = false;
    }
    fn guard_active(&self) -> bool {
        self.0.borrow().guard_on
    }
    fn resolve_browser(&mut self, requested: &str) -> Option<String> {
        Some(if requested.is_empty() { r"C:\Edge\msedge.exe".to_string() } else { requested.to_string() })
    }
    fn portal_fw_start(&mut self, _browser: &str) -> u32 {
        let mut m = self.0.borrow_mut();
        if m.portal_err == 0 {
            m.portal_on = true;
        }
        m.portal_err
    }
    fn portal_fw_stop(&mut self) {
        self.0.borrow_mut().portal_on = false;
    }
    fn portal_fw_active(&self) -> bool {
        self.0.borrow().portal_on
    }
    fn probe_internet(&mut self) -> bool {
        self.0.borrow().internet
    }
}

fn cfg(tag: &str, general: &str) -> Box<Config> {
    let text = format!(
        "[general]\r\ndefault_tunnel = wg-home\r\n{general}\r\n[network.office]\r\ndns_suffix = corp.example\r\ngateway_mac = 00:11:22:33:44:55\r\ntunnel = none\r\n"
    );
    let p = std::env::temp_dir().join(format!("wgas-rs-guard-{}-{tag}.ini", std::process::id()));
    let mut b = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        b.extend(u.to_le_bytes());
    }
    std::fs::write(&p, b).unwrap();
    let c = wgas::config::load_config(&p.to_string_lossy()).unwrap();
    let _ = std::fs::remove_file(&p);
    c
}

fn iface(dns: &str, mac: [u8; 6]) -> IfInfo {
    let mut f: IfInfo = unsafe { std::mem::zeroed() };
    f.kind = IfKind::ETHERNET;
    f.has_mac = true;
    f.gw_mac = mac;
    for (i, u) in dns.encode_utf16().enumerate() {
        f.dns_suffix[i] = u;
    }
    f
}

fn w(now: u64, net: &str) -> World {
    let ifs = match net {
        "office" => vec![iface("corp.example", [0, 0x11, 0x22, 0x33, 0x44, 0x55])],
        "none" => vec![],
        other => vec![iface(&format!("{other}.example"), [2; 6])],
    };
    World {
        now_ms: now,
        now_ft: 133_000_000_000_000_000,
        snap: Snapshot { ok: true, ifs },
        conn: Connectivity::INTERNET,
        tunnels: vec![("wg-home".into(), TState::Stopped)],
        traffic: None,
        refresh: None,
    }
}

fn logs(a: &[Action]) -> Vec<(Level, String)> {
    a.iter().filter_map(|x| if let Action::Log(l, s) = x { Some((*l, s.clone())) } else { None }).collect()
}
fn applies(a: &[Action]) -> Vec<Option<String>> {
    a.iter().filter_map(|x| if let Action::Apply { target, .. } = x { Some(target.clone()) } else { None }).collect()
}
fn replies(a: &[Action]) -> Vec<String> {
    a.iter().filter_map(|x| if let Action::Reply(s) = x { Some(s.clone()) } else { None }).collect()
}
fn timers(a: &[Action], t: Timer) -> Vec<u64> {
    a.iter().filter_map(|x| if let Action::SetTimer(tt, ms) = x { (*tt == t).then_some(*ms) } else { None }).collect()
}
fn req(kind: ReqKind) -> Event {
    Event::Request(Request { kind, who: "tester".into() })
}

/// Engine gestartet im Netz `net`, Startauswertung abgeschlossen (mit dem Tunnel laufend, falls `up`).
fn engine(general: &str, tag: &str, net: &str, up: bool) -> (Engine, Rc<RefCell<Mock>>) {
    set_lang(Lang::En);
    let m = Rc::new(RefCell::new(Mock { luid: Some(7), ..Mock::default() }));
    let mut e = Engine::with_platform(Box::new(P(m.clone())));
    let _ = e.start(cfg(tag, general), true, String::new(), &w(0, net));
    if up {
        m.borrow_mut().running.insert("wg-home".into());
    }
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(0, net));
    (e, m)
}

#[test]
fn switching_guard_on_until_tunnel_up_max_30s() {
    let (mut e, m) = engine("", "sw", "office", false);
    assert!(!m.borrow().guard_on, "vertrautes Netz: keine Sperre");
    // Netzwechsel ins fremde Netz: Sperre schon vor der Entprellung, Zeitgrenze 30 s
    let a = e.handle(Event::NetChanged, &w(100, "hotel"));
    assert!(m.borrow().guard_on);
    assert_eq!(timers(&a, Timer::Guard), vec![30_000]);
    assert!(logs(&a).iter().any(|(_, s)| s.contains("30 s")), "{:?}", logs(&a));
    assert!(a.contains(&Action::Pulse));
    let a = e.handle(Event::Debounce, &w(2_600, "hotel"));
    assert_eq!(applies(&a), vec![Some("wg-home".into())]);
    m.borrow_mut().running.insert("wg-home".into());
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(3_000, "hotel"));
    assert!(!m.borrow().guard_on, "Tunnel laeuft: Sperre weg");
    assert!(a.contains(&Action::Cancel(Timer::Guard)));
    // Tunnel kommt nicht hoch: nach 30 s Sperre aufheben und melden
    let (mut e, m) = engine("", "sw2", "office", false);
    let _ = e.handle(Event::NetChanged, &w(100, "hotel"));
    let _ = e.handle(Event::Debounce, &w(2_600, "hotel"));
    let _ = e.handle(Event::Applied { ok: true, err: 1053 }, &w(12_000, "hotel"));
    assert!(m.borrow().guard_on);
    let a = e.handle(Event::GuardTimer, &w(30_200, "hotel"));
    assert!(!m.borrow().guard_on);
    assert!(logs(&a).iter().any(|(l, _)| *l == Level::Warning), "{:?}", logs(&a));
    assert_eq!(e.guard_event().1, 1);
}

#[test]
fn capped_network_no_new_guard_until_change() {
    let (mut e, m) = engine("", "cap", "office", false);
    let _ = e.handle(Event::NetChanged, &w(100, "hotel"));
    let _ = e.handle(Event::GuardTimer, &w(30_200, "hotel"));
    assert!(!m.borrow().guard_on);
    // dasselbe Netz: nicht erneut sperren
    let _ = e.handle(Event::NetChanged, &w(31_000, "hotel"));
    assert!(!m.borrow().guard_on);
    // anderes fremdes Netz: wieder schuetzen
    let _ = e.handle(Event::NetChanged, &w(32_000, "cafe"));
    assert!(m.borrow().guard_on);
}

#[test]
fn strict_guard_stays_with_tunnel_permit() {
    let (mut e, m) = engine("leak_protection = strict\r\n", "strict", "hotel", true);
    assert!(m.borrow().guard_on, "streng: Sperre bleibt");
    assert_eq!(m.borrow().guard_luid, 7, "Tunnel-Adapter freigegeben");
    // Adapter nicht auffindbar: bis zu 5 Versuche im Abstand von 2 s, dann ohne Sperre (fail-open), einmal gemeldet
    m.borrow_mut().luid = None;
    let a = e.handle(Event::Debounce, &w(5_000, "hotel"));
    let _ = applies(&a);
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(5_000, "hotel"));
    assert_eq!(timers(&a, Timer::Guard), vec![2_000]);
    assert!(m.borrow().guard_on, "Sperre ohne Freigabe, solange gesucht wird");
    let mut all = Vec::new();
    for k in 0..5 {
        all.extend(e.handle(Event::GuardTimer, &w(7_000 + 2_000 * k, "hotel")));
    }
    assert!(!m.borrow().guard_on);
    assert_eq!(logs(&all).iter().filter(|(l, _)| *l == Level::Warning).count(), 1);
    assert_eq!(e.guard_event().1, 2);
}

#[test]
fn pause_portal_manual_off_remove_guard() {
    let (mut e, m) = engine("leak_protection = strict\r\n", "rm", "hotel", true);
    assert!(m.borrow().guard_on);
    let _ = e.handle(req(ReqKind::Pause("5".into())), &w(1_000, "hotel"));
    assert!(!m.borrow().guard_on, "Pause hebt die Sperre auf");
    let _ = e.handle(req(ReqKind::Resume), &w(2_000, "hotel"));
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(2_000, "hotel"));
    assert!(m.borrow().guard_on);
    let _ = e.handle(req(ReqKind::Disconnect), &w(3_000, "hotel"));
    m.borrow_mut().running.clear();
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(3_000, "hotel"));
    assert!(!m.borrow().guard_on, "manuell getrennt: keine Sperre");
    let _ = e.handle(req(ReqKind::Auto), &w(4_000, "hotel"));
    m.borrow_mut().running.insert("wg-home".into());
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(4_000, "hotel"));
    assert!(m.borrow().guard_on);
    let a = e.handle(req(ReqKind::PortalStart(String::new())), &w(5_000, "hotel"));
    assert!(!m.borrow().guard_on && m.borrow().portal_on, "Portal-Filter statt Sperre, nie beide");
    assert!(logs(&a).iter().any(|(_, s)| s.contains("portal")), "{:?}", logs(&a));
}

#[test]
fn portal_blocks_switch_commands() {
    let (mut e, m) = engine("", "pb", "hotel", true);
    let a = e.handle(req(ReqKind::PortalStart(r"C:\B\chrome.exe".into())), &w(1_000, "hotel"));
    assert_eq!(applies(&a), vec![None], "Tunnel aus");
    assert!(replies(&a).is_empty());
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(1_000, "hotel"));
    assert_eq!(replies(&a), vec![r"OK	C:\B\chrome.exe".to_string()]);
    assert!(e.portal_active() && m.borrow().portal_on);
    for k in [
        ReqKind::Connect("wg-home".into()),
        ReqKind::Disconnect,
        ReqKind::Auto,
        ReqKind::Pause("5".into()),
        ReqKind::Resume,
    ] {
        let r = replies(&e.handle(req(k), &w(2_000, "hotel")));
        assert!(r.len() == 1 && r[0].starts_with("ERR\t"), "{r:?}");
    }
    // erneuter Start: idempotent
    assert_eq!(
        replies(&e.handle(req(ReqKind::PortalStart(String::new())), &w(3_000, "hotel"))),
        vec![r"OK	C:\B\chrome.exe".to_string()]
    );
    // ohne Netz kein Start
    let (mut e2, _) = engine("", "pb2", "hotel", true);
    let r = replies(&e2.handle(req(ReqKind::PortalStart(String::new())), &w(1_000, "none")));
    assert!(r.len() == 1 && r[0].starts_with("ERR\t"));
}

#[test]
fn portal_ends_on_internet_timeout_cancel_network_change() {
    let start = |tag: &str| {
        let (mut e, m) = engine("", tag, "hotel", true);
        let _ = e.handle(req(ReqKind::PortalStart(String::new())), &w(1_000, "hotel"));
        let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(1_000, "hotel"));
        (e, m)
    };
    // 1: Internet erreichbar
    let (mut e, m) = start("pe1");
    m.borrow_mut().internet = true;
    let a = e.handle(Event::PortalTick, &w(6_000, "hotel"));
    assert_eq!(applies(&a), vec![Some("wg-home".into())]);
    assert!(m.borrow().portal_on, "Filter erst nach dem Tunnelstart weg");
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(6_500, "hotel"));
    assert!(!m.borrow().portal_on && !e.portal_active());
    assert_eq!(e.portal_end(), (1, 1));
    assert!(logs(&a).iter().any(|(l, _)| *l == Level::Info));
    // 2: Zeitlimit; dazwischen alle 5 s eine Probe
    let (mut e, _) = start("pe2");
    assert_eq!(timers(&e.handle(Event::PortalTick, &w(6_000, "hotel")), Timer::Portal), vec![5_000]);
    let _ = e.handle(Event::PortalTick, &w(301_000, "hotel"));
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(301_000, "hotel"));
    assert_eq!(e.portal_end(), (1, 2));
    // 3: abgebrochen
    let (mut e, _) = start("pe3");
    let a = e.handle(req(ReqKind::PortalStop), &w(2_000, "hotel"));
    assert_eq!(applies(&a).len(), 1);
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(2_000, "hotel"));
    assert_eq!(replies(&a), vec!["OK".to_string()]);
    assert_eq!(e.portal_end(), (1, 3));
    // 4: Netzwechsel
    let (mut e, _) = start("pe4");
    let _ = e.handle(Event::Debounce, &w(9_000, "cafe"));
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(9_000, "cafe"));
    assert_eq!(e.portal_end(), (1, 4));
}

#[test]
fn guard_apply_error_fails_open_logs_once() {
    set_lang(Lang::En);
    let m = Rc::new(RefCell::new(Mock { luid: Some(7), guard_err: 5, ..Mock::default() }));
    let mut e = Engine::with_platform(Box::new(P(m.clone())));
    let a = e.start(cfg("err", "leak_protection = strict\r\n"), true, String::new(), &w(0, "hotel"));
    let l = logs(&a);
    assert_eq!(l.iter().filter(|(_, s)| s.contains("wgas install")).count(), 1, "{l:?}");
    assert_eq!(e.guard_event().1, 2);
    let seq = e.guard_event().0;
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(0, "hotel"));
    assert!(logs(&a).iter().all(|(_, s)| !s.contains("wgas install")), "nur einmal je Fehlerphase");
    assert_eq!(e.guard_event().0, seq);
    assert!(!m.borrow().guard_on);
}

#[test]
fn pause_timer_failure_leaves_automation_running() {
    let (mut e, m) = engine(
        "leak_protection = strict
",
        "pt",
        "hotel",
        true,
    );
    m.borrow_mut().pause_err = 1450;
    let a = e.handle(req(ReqKind::Pause("5".into())), &w(1_000, "hotel"));
    let r = replies(&a);
    assert!(r.len() == 1 && r[0].starts_with("ERR	") && r[0].contains("1450"), "{r:?}");
    assert_eq!(e.st.paused_until, 0, "keine Pause ohne Zeitgeber");
    assert!(m.borrow().guard_on, "Sperre bleibt");
    assert!(logs(&a).iter().any(|(l, s)| *l == Level::Error && s.contains("1450")));
    m.borrow_mut().pause_err = 0;
    let _ = e.handle(req(ReqKind::Pause("5".into())), &w(1_000, "hotel"));
    assert_eq!(m.borrow().pause_until, e.st.paused_until);
    assert_ne!(e.st.paused_until, 0);
}

#[test]
fn guard_timer_failure_never_blocks_without_end() {
    // switching: ohne Zeitgrenze gar nicht erst sperren, und das Netz gilt nicht als abgelaufen
    let (mut e, m) = engine("", "tf1", "office", false);
    m.borrow_mut().broken = Some(Timer::Guard);
    let _ = e.handle(Event::NetChanged, &w(100, "hotel"));
    assert!(!m.borrow().guard_on && m.borrow().guard_applies == 0);
    assert!(!e.st.guard_capped);
    assert_eq!(e.guard_event(), (0, 0));
    // Zeitgeber wieder in Ordnung: im selben Netz schuetzen
    m.borrow_mut().broken = None;
    let _ = e.handle(Event::NetChanged, &w(200, "hotel"));
    assert!(m.borrow().guard_on);
    // strict, Adapter nicht gefunden und kein Zeitgeber fuer die naechste Suche: sofort ohne Sperre weiter
    let (mut e, m) = engine(
        "leak_protection = strict
",
        "tf2",
        "hotel",
        true,
    );
    let before = m.borrow().guard_applies;
    m.borrow_mut().luid = None;
    m.borrow_mut().broken = Some(Timer::Guard);
    let _ = e.handle(Event::Debounce, &w(5_000, "hotel"));
    assert!(!m.borrow().guard_on);
    assert_eq!(m.borrow().guard_applies, before, "keine Sperre ohne Freigabe des laufenden Tunnels");
    assert_eq!(e.guard_event().1, 2);
}

#[test]
fn portal_timer_failure_aborts_before_any_change() {
    let (mut e, m) = engine("", "tf3", "hotel", true);
    let _ = e.handle(req(ReqKind::Pause("5".into())), &w(500, "hotel"));
    m.borrow_mut().broken = Some(Timer::Portal);
    let a = e.handle(req(ReqKind::PortalStart(String::new())), &w(1_000, "hotel"));
    let r = replies(&a);
    assert!(r.len() == 1 && r[0].starts_with("ERR	") && r[0].contains("1450"), "{r:?}");
    assert!(applies(&a).is_empty(), "Tunnel bleibt unberuehrt");
    assert!(!m.borrow().portal_on && !e.portal_active());
    assert_ne!(e.st.paused_until, 0, "Pause bleibt");
    assert_eq!(e.portal_end(), (0, 0));
    // waehrend der Anmeldung: nie Filter ohne absehbares Ende
    let (mut e, m) = engine("", "tf4", "hotel", true);
    let _ = e.handle(req(ReqKind::PortalStart(String::new())), &w(1_000, "hotel"));
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(1_000, "hotel"));
    m.borrow_mut().broken = Some(Timer::Portal);
    let a = e.handle(Event::PortalTick, &w(6_000, "hotel"));
    assert_eq!(applies(&a), vec![Some("wg-home".into())]);
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(6_000, "hotel"));
    assert!(!m.borrow().portal_on && !e.portal_active());
}

#[test]
fn debounce_and_health_timer_failures() {
    let (mut e, m) = engine("", "tf5", "office", false);
    m.borrow_mut().broken = Some(Timer::Debounce);
    let a = e.handle(Event::NetChanged, &w(100, "hotel"));
    assert_eq!(applies(&a), vec![Some("wg-home".into())], "ohne Entprellung sofort bewerten");
    m.borrow_mut().broken = Some(Timer::Health);
    m.borrow_mut().running.insert("wg-home".into());
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(200, "hotel"));
    assert_eq!(e.health_tunnel(), "", "ohne Zeitgeber keine Ueberwachung");
}

#[test]
fn state_signal_comes_before_the_reply() {
    let (mut e, _) = engine("", "ord", "hotel", true);
    let _ = e.handle(req(ReqKind::Disconnect), &w(1_000, "hotel"));
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(1_000, "hotel"));
    let pulse = a.iter().position(|x| *x == Action::Pulse).unwrap();
    let reply = a.iter().position(|x| matches!(x, Action::Reply(_))).unwrap();
    assert!(pulse < reply);
}

#[test]
fn shutdown_removes_filters_and_logs() {
    let (mut e, m) = engine(
        "leak_protection = strict
",
        "sd",
        "hotel",
        true,
    );
    assert!(m.borrow().guard_on);
    let mut a = Vec::new();
    e.shutdown(&mut a);
    assert!(!m.borrow().guard_on);
    assert_eq!(logs(&a).len(), 1);
    let _ = e.handle(req(ReqKind::PortalStart(String::new())), &w(1_000, "hotel"));
    let mut a = Vec::new();
    e.shutdown(&mut a);
    assert!(!m.borrow().portal_on && !e.portal_active());
    assert_eq!(logs(&a).len(), 1);
}
