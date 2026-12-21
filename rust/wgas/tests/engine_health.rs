// Tunnel-Ueberwachung und Ersatztunnel (wie HealthTick, HealthFollow, RestartTunnel-Pfade in src/wgas.cpp).
#![cfg(windows)]
use wgas::engine::{Action, Engine, Event, ReqKind, Request, Timer, World};
use wgas::i18n::{Lang, set_lang};
use wgas::net::Snapshot;
use wgas::scm::TState;
use wgas::store::eventlog::Level;
use wgas_core::types::{Config, Connectivity, IfInfo, IfKind};

fn cfg(tag: &str, general: &str) -> Box<Config> {
    let text = format!("[general]\r\ndefault_tunnel = wg-home\r\n{general}");
    let p = std::env::temp_dir().join(format!("wgas-rs-health-{}-{tag}.ini", std::process::id()));
    let mut b = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        b.extend(u.to_le_bytes());
    }
    std::fs::write(&p, b).unwrap();
    let c = wgas::config::load_config(&p.to_string_lossy()).unwrap();
    let _ = std::fs::remove_file(&p);
    c
}

fn iface(dns: &str) -> IfInfo {
    let mut f: IfInfo = unsafe { std::mem::zeroed() };
    f.kind = IfKind::ETHERNET;
    f.has_mac = true;
    f.gw_mac = [2, 2, 2, 2, 2, 2];
    for (i, u) in dns.encode_utf16().enumerate() {
        f.dns_suffix[i] = u;
    }
    f
}

/// Netz `dns`; `fb` = Ersatztunnel installiert; Zaehler des ueberwachten Tunnels.
fn w(now: u64, dns: &str, fb: bool, traffic: Option<(u64, u64, u64)>) -> World {
    let mut tunnels = vec![("wg-home".to_string(), TState::Running), ("wg-other".to_string(), TState::Running)];
    tunnels.push(("wg-backup".to_string(), if fb { TState::Stopped } else { TState::Missing }));
    World {
        now_ms: now,
        now_ft: 133_000_000_000_000_000,
        snap: Snapshot { ok: true, ifs: vec![iface(dns)] },
        conn: Connectivity::INTERNET,
        tunnels,
        traffic,
        refresh: None,
    }
}

fn logs(a: &[Action]) -> Vec<(Level, String)> {
    a.iter().filter_map(|x| if let Action::Log(l, s) = x { Some((*l, s.clone())) } else { None }).collect()
}
fn applies(a: &[Action]) -> Vec<Option<String>> {
    a.iter().filter_map(|x| if let Action::Apply { target, .. } = x { Some(target.clone()) } else { None }).collect()
}
fn timers(a: &[Action], t: Timer) -> Vec<u64> {
    a.iter().filter_map(|x| if let Action::SetTimer(tt, ms) = x { (*tt == t).then_some(*ms) } else { None }).collect()
}
fn restarts(a: &[Action]) -> Vec<String> {
    a.iter().filter_map(|x| if let Action::Restart(n) = x { Some(n.clone()) } else { None }).collect()
}

/// Engine mit laufendem, ueberwachtem wg-home (Messbasis rx=100, tx=100 bei `t0`).
fn running(general: &str, tag: &str, fb: bool) -> Engine {
    set_lang(Lang::En);
    let mut e = Engine::new();
    let _ = e.start(cfg(tag, general), true, String::new(), &w(0, "x.example", fb, None));
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(0, "x.example", fb, Some((100, 100, 0))));
    assert_eq!(timers(&a, Timer::Health), vec![10_000], "Ueberwachung startet nach dem Schalten");
    assert_eq!(e.health_tunnel(), "wg-home");
    e
}

/// Drei Takte ohne Empfang, aber mit Senden ab `t0` (Basis rx=100): der dritte urteilt "tot".
fn dead(e: &mut Engine, t0: u64, fb: bool) -> Vec<Action> {
    let mut tx = 100;
    let mut last = Vec::new();
    for k in 1..=3 {
        tx += 1000;
        last = e.handle(Event::HealthTick, &w(t0 + 10_000 * k, "x.example", fb, Some((100, tx, 0))));
    }
    last
}

fn restarted_ok(e: &mut Engine, now: u64, fb: bool) -> Vec<Action> {
    e.handle(Event::Restarted { err: 0 }, &w(now, "x.example", fb, Some((100, 100, 0))))
}

#[test]
fn dead_tunnel_restarts_twice_then_fallback() {
    let mut e = running("fallback_tunnel = wg-backup\r\n", "fb", true);
    let a = dead(&mut e, 0, true);
    assert_eq!(restarts(&a), vec!["wg-home".to_string()]);
    assert!(logs(&a).iter().any(|(l, s)| *l == Level::Warning && s.contains("1 of 2")), "{:?}", logs(&a));
    let a = restarted_ok(&mut e, 30_500, true);
    assert_eq!(timers(&a, Timer::Health), vec![10_000]);
    assert_eq!(e.health_event(), (1, "wg-home".to_string()));
    let a = dead(&mut e, 30_500, true);
    assert_eq!(restarts(&a).len(), 1);
    let _ = restarted_ok(&mut e, 61_000, true);
    // dritter Ausfall: Ersatztunnel statt weiterer Neustarts
    let a = dead(&mut e, 61_000, true);
    assert!(restarts(&a).is_empty());
    assert_eq!(applies(&a), vec![Some("wg-backup".to_string())]);
    assert!(a.contains(&Action::Cancel(Timer::Health)));
    assert_eq!(e.health_event(), (2, "wg-backup".to_string()));
    let a = e.handle(Event::Applied { ok: true, err: 0 }, &w(92_000, "x.example", true, Some((5, 5, 0))));
    assert_eq!(e.health_tunnel(), "wg-backup", "Ersatztunnel wird ueberwacht");
    assert_eq!(timers(&a, Timer::Health), vec![10_000]);
}

#[test]
fn no_fallback_backoff_1_5_15_min() {
    // Ersatztunnel konfiguriert, aber nicht installiert: Warten mit 1, 5, 15, 15 Minuten
    let mut e = running("fallback_tunnel = wg-backup\r\n", "nofb", false);
    let mut t = 0;
    for _ in 0..2 {
        let _ = dead(&mut e, t, false);
        t += 30_500;
        let _ = restarted_ok(&mut e, t, false);
    }
    let a = dead(&mut e, t, false);
    assert_eq!(timers(&a, Timer::Health), vec![60_000]);
    assert!(logs(&a).iter().any(|(l, _)| *l == Level::Error));
    assert!(logs(&a).iter().any(|(_, s)| s.contains("wg-backup")), "Ersatztunnel nicht installiert");
    assert_eq!(e.health_event().0, 3);
    let mut waits = Vec::new();
    let mut now = t + 30_000;
    for _ in 0..3 {
        // Wartezeit vorbei: Neustart, danach wieder tot
        now += 60_000;
        let a = e.handle(Event::HealthTick, &w(now, "x.example", false, Some((100, 99_999, 0))));
        assert_eq!(restarts(&a).len(), 1);
        let a = e.handle(Event::Restarted { err: 0 }, &w(now, "x.example", false, Some((100, 100, 0))));
        assert!(logs(&a).iter().any(|(_, s)| s.contains("again")), "{:?}", logs(&a));
        let a = dead(&mut e, now, false);
        waits.push(timers(&a, Timer::Health));
        now += 30_000;
    }
    assert_eq!(waits, vec![vec![300_000], vec![900_000], vec![900_000]]);
}

#[test]
fn recovered_after_restart_logs_event_4() {
    let mut e = running("", "rec", true);
    let _ = dead(&mut e, 0, true);
    let _ = restarted_ok(&mut e, 30_500, true);
    let a = e.handle(Event::HealthTick, &w(40_500, "x.example", true, Some((5_000, 200, 0))));
    assert!(logs(&a).iter().any(|(l, s)| *l == Level::Info && s.contains("wg-home")));
    assert_eq!(e.health_event(), (4, "wg-home".to_string()));
    assert!(a.contains(&Action::Pulse));
}

#[test]
fn unreachable_discards_event_5() {
    let mut e = running("", "unr", true);
    let mut a = Vec::new();
    for k in 1..=3u64 {
        a = e.handle(Event::HealthTick, &w(10_000 * k, "x.example", true, Some((100, 100, 10 * k))));
    }
    assert_eq!(restarts(&a).len(), 1);
    assert!(logs(&a).iter().any(|(_, s)| s.contains("handshake")), "{:?}", logs(&a));
    let _ = restarted_ok(&mut e, 30_500, true);
    assert_eq!(e.health_event(), (5, "wg-home".to_string()));
    // ohne Netz kein Urteil: Messung beginnt neu, kein Neustart
    let mut e = running("", "unr2", true);
    for k in 1..=3u64 {
        let mut world = w(10_000 * k, "x.example", true, Some((100, 100, 10 * k)));
        world.refresh = Some(Box::new(|| (Snapshot { ok: true, ifs: vec![] }, Connectivity::NONE)));
        a = e.handle(Event::HealthTick, &world);
    }
    assert!(restarts(&a).is_empty());
    assert_eq!(timers(&a, Timer::Health), vec![10_000]);
}

#[test]
fn fallback_cleared_on_network_change() {
    let mut e = running("fallback_tunnel = wg-backup\r\n", "fbclr", true);
    for k in 0..2 {
        let _ = dead(&mut e, 30_500 * k, true);
        let _ = restarted_ok(&mut e, 30_500 * (k + 1), true);
    }
    let _ = dead(&mut e, 61_000, true);
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(92_000, "x.example", true, Some((5, 5, 0))));
    // gleiches Netz: Ersatztunnel bleibt
    assert_eq!(
        applies(&e.handle(Event::Debounce, &w(95_000, "x.example", true, None))),
        vec![Some("wg-backup".into())]
    );
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(95_000, "x.example", true, Some((5, 5, 0))));
    // anderes Netz: zurueck zum Tunnel aus den Regeln
    let a = e.handle(Event::Debounce, &w(99_000, "y.example", true, None));
    assert_eq!(applies(&a), vec![Some("wg-home".into())]);
    assert!(logs(&a).iter().any(|(_, s)| s.contains("wg-home") && s.contains("Fallback")), "{:?}", logs(&a));
}

#[test]
fn manual_tunnel_health_restarts_but_no_fallback() {
    let mut e = running("fallback_tunnel = wg-backup\r\n", "man", true);
    let world = w(1_000, "x.example", true, None);
    let _ = e.handle(Event::Request(Request { kind: ReqKind::Connect("wg-other".into()), who: "t".into() }), &world);
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(1_000, "x.example", true, Some((100, 100, 0))));
    assert_eq!(e.health_tunnel(), "wg-other");
    let mut t = 1_000;
    for _ in 0..2 {
        let a = dead(&mut e, t, true);
        assert_eq!(restarts(&a), vec!["wg-other".to_string()]);
        t += 30_500;
        let _ = restarted_ok(&mut e, t, true);
    }
    let a = dead(&mut e, t, true);
    assert!(applies(&a).is_empty(), "kein Ersatztunnel bei manueller Wahl");
    assert_eq!(timers(&a, Timer::Health), vec![60_000]);
}

#[test]
fn restart_failure_falls_back_to_evaluate_and_pause_stops_health() {
    let mut e = running("", "rf", true);
    let _ = dead(&mut e, 0, true);
    let a = e.handle(Event::Restarted { err: 1053 }, &w(30_500, "x.example", true, None));
    assert!(logs(&a).iter().any(|(l, s)| *l == Level::Warning && s.contains("1053")));
    assert_eq!(applies(&a).len(), 1, "Startfehler: uebliche Auswertung mit Wiederholungen");
    assert!(a.contains(&Action::Cancel(Timer::Health)));
    let _ = e.handle(Event::Applied { ok: true, err: 0 }, &w(31_000, "x.example", true, Some((1, 1, 0))));
    let a = e.handle(
        Event::Request(Request { kind: ReqKind::Pause("5".into()), who: "t".into() }),
        &w(32_000, "x.example", true, None),
    );
    assert!(a.contains(&Action::Cancel(Timer::Health)));
    assert_eq!(e.health_tunnel(), "");
    // von aussen gestoppt: Ueberwachung ruht
    let mut e = running("", "ext", true);
    let mut world = w(10_000, "x.example", true, Some((100, 200, 0)));
    world.tunnels[0].1 = TState::Stopped;
    let a = e.handle(Event::HealthTick, &world);
    assert!(logs(&a).iter().any(|(l, _)| *l == Level::Warning));
    assert_eq!(e.health_tunnel(), "");
}
