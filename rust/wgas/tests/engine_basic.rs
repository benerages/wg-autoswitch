// Ablaufsteuerung des Dienstes (wie Evaluate, SetPause, HandleRequest connect/disconnect/auto/pause in src/wgas.cpp):
// reine Logik, Ereignisse rein, Aktionen raus.
#![cfg(windows)]
use wgas::engine::{Action, Engine, Event, ReqKind, Request, Timer, World};
use wgas::i18n::{Lang, set_lang};
use wgas::net::Snapshot;
use wgas::scm::TState;
use wgas::store::eventlog::Level;
use wgas_core::types::{Config, Connectivity, IfInfo, IfKind};

fn cfg(tag: &str, extra_general: &str) -> Box<Config> {
    let text = format!(
        "[general]\r\ndefault_tunnel = wg-home\r\ndebounce_ms = 2500\r\n{extra_general}\r\n[network.office]\r\ndns_suffix = corp.example\r\ngateway_mac = 00:11:22:33:44:55\r\ntunnel = none\r\n"
    );
    let p = std::env::temp_dir().join(format!("wgas-rs-engine-{}-{tag}.ini", std::process::id()));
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
    for (i, u) in "Ethernet".encode_utf16().enumerate() {
        f.alias[i] = u;
    }
    f
}

fn world(now_ms: u64, ifs: Vec<IfInfo>, conn: Connectivity) -> World {
    World {
        now_ms,
        now_ft: 133_000_000_000_000_000 + now_ms * 10_000,
        snap: Snapshot { ok: true, ifs },
        conn,
        tunnels: vec![("wg-home".into(), TState::Stopped), ("wg-office".into(), TState::Stopped)],
        traffic: None,
        refresh: None,
    }
}

fn trusted(now: u64) -> World {
    world(now, vec![iface("corp.example", [0, 0x11, 0x22, 0x33, 0x44, 0x55])], Connectivity::INTERNET)
}
fn untrusted(now: u64) -> World {
    world(now, vec![iface("hotel.example", [2, 2, 2, 2, 2, 2])], Connectivity::INTERNET)
}

fn applies(a: &[Action]) -> Vec<Option<String>> {
    a.iter().filter_map(|x| if let Action::Apply { target, .. } = x { Some(target.clone()) } else { None }).collect()
}
fn timers(a: &[Action], t: Timer) -> Vec<u64> {
    a.iter().filter_map(|x| if let Action::SetTimer(tt, ms) = x { (*tt == t).then_some(*ms) } else { None }).collect()
}
fn logs(a: &[Action]) -> Vec<(Level, String)> {
    a.iter().filter_map(|x| if let Action::Log(l, s) = x { Some((*l, s.clone())) } else { None }).collect()
}
fn replies(a: &[Action]) -> Vec<String> {
    a.iter().filter_map(|x| if let Action::Reply(s) = x { Some(s.clone()) } else { None }).collect()
}
fn ok() -> Event {
    Event::Applied { ok: true, err: 0 }
}
fn req(kind: ReqKind) -> Event {
    Event::Request(Request { kind, who: "tester".into() })
}

/// Engine gestartet im Netz `w`, Startauswertung abgeschlossen.
fn started(c: Box<Config>, w: &World) -> (Engine, Vec<Action>) {
    set_lang(Lang::En);
    let mut e = Engine::new();
    let mut a = e.start(c, true, String::new(), w);
    a.extend(e.handle(ok(), w));
    (e, a)
}

#[test]
fn trusted_to_untrusted_switches_after_debounce() {
    let (mut e, a) = started(cfg("t2u", ""), &trusted(0));
    assert_eq!(applies(&a), vec![None]);
    let a = e.handle(Event::NetChanged, &untrusted(100));
    assert_eq!(timers(&a, Timer::Debounce), vec![2500]);
    assert!(applies(&a).is_empty(), "erst nach der Entprellung schalten");
    let a = e.handle(Event::Debounce, &untrusted(2600));
    assert_eq!(applies(&a), vec![Some("wg-home".to_string())]);
    let a = e.handle(ok(), &untrusted(2700));
    assert!(a.contains(&Action::Pulse));
    assert!(timers(&a, Timer::Retry).is_empty());
}

#[test]
fn event_storm_one_evaluation() {
    let (mut e, _) = started(cfg("storm", ""), &trusted(0));
    let mut all = Vec::new();
    for i in 0..10 {
        all.extend(e.handle(Event::NetChanged, &untrusted(100 * i)));
    }
    assert_eq!(timers(&all, Timer::Debounce).len(), 10, "jedes Ereignis stellt die Entprellung neu");
    assert!(applies(&all).is_empty());
    let a = e.handle(Event::Debounce, &untrusted(3500));
    assert_eq!(applies(&a).len(), 1);
}

#[test]
fn no_network_off_unless_no_network_on() {
    let (_, a) = started(cfg("nonet-off", ""), &world(0, vec![], Connectivity::NONE));
    assert_eq!(applies(&a), vec![None]);
    let (_, a) = started(cfg("nonet-on", "no_network = on\r\n"), &world(0, vec![], Connectivity::NONE));
    assert_eq!(applies(&a), vec![Some("wg-home".to_string())]);
}

#[test]
fn retry_backoff_30s_2min_10min() {
    set_lang(Lang::En);
    let w = untrusted(0);
    let mut e = Engine::new();
    let _ = e.start(cfg("retry", ""), true, String::new(), &w);
    let a = e.handle(Event::Applied { ok: true, err: 1062 }, &w);
    assert_eq!(timers(&a, Timer::Retry), vec![30_000]);
    assert!(logs(&a).iter().any(|(l, s)| *l == Level::Error && s.contains("wg-home") && s.contains("1062")));
    let mut stages = Vec::new();
    for _ in 0..3 {
        let a = e.handle(Event::Retry, &w);
        assert_eq!(applies(&a).len(), 1);
        let a = e.handle(Event::Applied { ok: true, err: 1062 }, &w);
        stages.push(timers(&a, Timer::Retry));
        if stages.len() == 3 {
            assert_eq!(logs(&a).len(), 1, "danach nur noch eine Meldung");
        } else {
            assert!(logs(&a).is_empty(), "Startfehler nur beim ersten Mal melden");
        }
    }
    assert_eq!(stages, vec![vec![120_000], vec![600_000], vec![]]);
    // unvollstaendige Dienstliste ohne Startfehler: wiederholen, aber nicht als Fehler melden
    let a = e.handle(Event::Debounce, &w);
    assert_eq!(applies(&a).len(), 1);
    let a = e.handle(Event::Applied { ok: false, err: 0 }, &w);
    assert_eq!(timers(&a, Timer::Retry), vec![30_000]);
    assert!(logs(&a).is_empty());
}

/// Status (START): letzter Startfehler und Zeit bis zum naechsten Versuch, solange der Tunnel nicht laeuft.
#[test]
fn start_error_and_next_try_are_visible() {
    let w = untrusted(1_000);
    let (mut e, _) = started(cfg("starterr", ""), &w);
    assert_eq!(e.start_error(1_000), None);
    let _ = e.handle(Event::Debounce, &w);
    let _ = e.handle(Event::Applied { ok: true, err: 11001 }, &w);
    assert_eq!(e.start_error(1_000), Some((11001, 30)));
    assert_eq!(e.start_error(11_500), Some((11001, 20)), "angebrochene Sekunden aufrunden");
    assert_eq!(e.start_error(99_000), Some((11001, 0)));
    // Wiederholungen aufgebraucht: kein naechster Zeitpunkt mehr
    for _ in 0..3 {
        let _ = e.handle(Event::Retry, &w);
        let _ = e.handle(Event::Applied { ok: true, err: 11001 }, &w);
    }
    assert_eq!(e.start_error(1_000), Some((11001, 0)));
    // Automatik neu anstossen (Knopf "Jetzt erneut versuchen"): Erfolg loescht den Fehler
    let _ = e.handle(req(ReqKind::Auto), &w);
    let _ = e.handle(ok(), &w);
    assert_eq!(e.start_error(1_000), None);
    // Pause: der Dienst versucht nichts mehr
    let _ = e.handle(Event::Debounce, &w);
    let _ = e.handle(Event::Applied { ok: true, err: 11001 }, &w);
    let _ = e.handle(req(ReqKind::Pause("5".into())), &w);
    assert_eq!(e.start_error(1_000), None);
    // von Hand verbunden: Fehler ja, aber kein geplanter Versuch
    let _ = e.handle(req(ReqKind::Resume), &w);
    let _ = e.handle(ok(), &w);
    let _ = e.handle(req(ReqKind::Connect("wg-office".into())), &w);
    let _ = e.handle(Event::Applied { ok: true, err: 5 }, &w);
    assert_eq!(e.start_error(1_000), Some((5, 0)));
}

/// Ohne Netz ist ein gescheiterter Start zu erwarten: Hinweis statt Fehler, naechster Versuch beim naechsten Netz.
#[test]
fn failed_start_without_network_is_only_a_hint() {
    let none = world(0, vec![], Connectivity::NONE);
    let (mut e, _) = started(cfg("nonet-hint", "no_network = on\r\n"), &none);
    let _ = e.handle(Event::Debounce, &none);
    let a = e.handle(Event::Applied { ok: true, err: 11001 }, &none);
    let l = logs(&a);
    assert_eq!(l.len(), 1, "{l:?}");
    assert!(l[0].0 == Level::Info && l[0].1.contains("wg-home") && l[0].1.contains("No network"), "{l:?}");
    assert_eq!(timers(&a, Timer::Retry), vec![30_000]);
    let mut later = Vec::new();
    for _ in 0..3 {
        let _ = e.handle(Event::Retry, &none);
        later.extend(logs(&e.handle(Event::Applied { ok: true, err: 11001 }, &none)));
    }
    assert!(later.is_empty(), "{later:?}");
}

#[test]
fn pause_until_and_resume() {
    let w = untrusted(1000);
    let (mut e, _) = started(cfg("pause", ""), &w);
    let a = e.handle(req(ReqKind::Pause("5".into())), &w);
    assert_eq!(e.st.paused_until, w.now_ft + 5 * 60 * 10_000_000);
    assert!(a.contains(&Action::Cancel(Timer::Debounce)) && a.contains(&Action::Cancel(Timer::Retry)));
    assert_eq!(replies(&a), vec!["OK".to_string()]);
    assert!(logs(&a).iter().any(|(_, s)| s.contains("tester")));
    // pausiert: Netzereignisse und Entprellung tun nichts
    assert!(e.handle(Event::NetChanged, &trusted(2000)).is_empty());
    assert!(applies(&e.handle(Event::Debounce, &trusted(5000))).is_empty());
    assert_eq!(replies(&e.handle(req(ReqKind::Pause("1441".into())), &w)), vec!["ERR\tMinutes 0..1440.".to_string()]);
    // fortsetzen: neu bewerten, Antwort erst nach dem Schalten
    let a = e.handle(req(ReqKind::Resume), &w);
    assert_eq!(applies(&a).len(), 1);
    assert!(replies(&a).is_empty());
    assert_eq!(replies(&e.handle(ok(), &w)), vec!["OK".to_string()]);
    // Pause laeuft ab
    let _ = e.handle(req(ReqKind::Pause("1".into())), &w);
    let a = e.handle(Event::PauseEnd, &w);
    assert!(logs(&a).iter().any(|(_, s)| s == "Pause ended."));
    assert_eq!(applies(&a).len(), 1);
}

#[test]
fn manual_choice_bound_to_fingerprint() {
    let w = untrusted(0);
    let (mut e, _) = started(cfg("manual", ""), &w);
    assert_eq!(
        replies(&e.handle(req(ReqKind::Connect("wg-nope".into())), &w)),
        vec!["ERR\tUnknown tunnel.".to_string()]
    );
    let a = e.handle(req(ReqKind::Connect("WG-OFFICE".into())), &w);
    assert_eq!(applies(&a), vec![Some("WG-OFFICE".to_string())]);
    assert_eq!(replies(&e.handle(ok(), &w)), vec!["OK".to_string()]);
    // gleiches Netz: manuelle Wahl bleibt
    assert_eq!(applies(&e.handle(Event::Debounce, &untrusted(5000))), vec![Some("WG-OFFICE".to_string())]);
    let _ = e.handle(ok(), &w);
    // anderes Netz: zurueck zur Automatik
    let a = e.handle(Event::Debounce, &trusted(9000));
    assert_eq!(applies(&a), vec![None]);
    assert!(logs(&a).iter().any(|(_, s)| s.contains("manual")));
    let _ = e.handle(ok(), &w);
    // trennen: manuell ohne Tunnel; Fehler beim Schalten wird als ERR-Text beantwortet
    let a = e.handle(req(ReqKind::Disconnect), &w);
    assert_eq!(applies(&a), vec![None]);
    let r = replies(&e.handle(Event::Applied { ok: true, err: 1060 }, &w));
    assert!(r.len() == 1 && r[0].starts_with("ERR\t"), "{r:?}");
}

#[test]
fn captive_wait_holds_then_expires_after_timeout() {
    let w0 = world(0, vec![iface("hotel.example", [2; 6])], Connectivity::CONSTRAINED);
    let (mut e, a) = started(cfg("captive", "captive_portal = wait\r\n"), &w0);
    assert_eq!(applies(&a), vec![None], "wartet auf die Anmeldung");
    assert_eq!(timers(&a, Timer::Captive), vec![300_000 + 500]);
    assert!(logs(&a).iter().any(|(l, _)| *l == Level::Warning));
    let w1 = world(300_600, vec![iface("hotel.example", [2; 6])], Connectivity::CONSTRAINED);
    let a = e.handle(Event::Captive, &w1);
    assert_eq!(applies(&a), vec![Some("wg-home".to_string())]);
    assert!(logs(&a).iter().any(|(l, _)| *l == Level::Warning), "Ablauf wird protokolliert");
    assert!(a.contains(&Action::Cancel(Timer::Captive)));
}

#[test]
fn suspend_cancels_debounce_resume_reevaluates() {
    let (mut e, _) = started(cfg("suspend", ""), &trusted(0));
    assert_eq!(e.handle(Event::Suspend, &trusted(10)), vec![Action::Cancel(Timer::Debounce)]);
    let a = e.handle(Event::Resume, &untrusted(20));
    assert_eq!(timers(&a, Timer::Debounce), vec![2500]);
}

#[test]
fn invalid_config_uses_failsafe() {
    set_lang(Lang::En);
    let w = trusted(0);
    let mut e = Engine::new();
    // Fail-safe-Konfiguration (nur der gespeicherte Standardtunnel), Datei ungueltig
    let a = e.start(cfg("fs", ""), false, "bad file".into(), &w);
    assert!(logs(&a).iter().any(|(l, s)| *l == Level::Error && s.contains("bad file") && s.contains("wg-home")));
    assert_eq!(applies(&a), vec![Some("wg-home".to_string())], "auch im vertrauten Netz: Tunnel an");
}
