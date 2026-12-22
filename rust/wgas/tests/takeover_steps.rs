// Uebernahme eines Tunnels der WireGuard-App: Reihenfolge, Rueckweg bei jedem Fehler, Fortsetzen nach einem Abbruch.
// Attrappe statt Dienststeuerung; echte Dienste nur in tests/tunnel/Test-Takeover.ps1 (CI).
#![cfg(windows)]
use wgas::cli::takeover::{Steps, take_over};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum S {
    Missing,
    Stopped,
    Running,
}
use S::{Missing, Running, Stopped};

struct World {
    own: S,
    old: S,
    fail: Vec<&'static str>,
    calls: Vec<&'static str>,
    both_ran: bool,
}

impl World {
    fn new(own: S, old: S, fail: &[&'static str]) -> World {
        World { own, old, fail: fail.to_vec(), calls: Vec::new(), both_ran: false }
    }
    fn call(&mut self, what: &'static str, f: impl FnOnce(&mut World)) -> u32 {
        self.calls.push(what);
        if self.fail.contains(&what) {
            return 5;
        }
        f(self);
        self.both_ran |= self.own == Running && self.old == Running;
        0
    }
}

impl Steps for World {
    fn create_own(&mut self, _: &str) -> u32 {
        self.call("create", |w| {
            if w.own == Missing {
                w.own = Stopped
            }
        })
    }
    fn stop_old(&mut self, _: &str) -> u32 {
        self.call("stop", |w| w.old = Stopped)
    }
    fn remove_old(&mut self, _: &str) -> u32 {
        self.call("remove", |w| w.old = Missing)
    }
    fn start_own(&mut self, _: &str) -> u32 {
        self.call("start", |w| w.own = Running)
    }
    fn delete_own(&mut self, _: &str) -> u32 {
        self.call("delete", |w| w.own = Missing)
    }
    fn restore_old(&mut self, _: &str, running: bool) -> u32 {
        self.call("restore", |w| w.old = if running { Running } else { Stopped })
    }
}

#[test]
fn running_tunnel_moves_in_order() {
    let mut w = World::new(Missing, Running, &[]);
    assert_eq!(take_over(&mut w, "a", true), Ok(()));
    assert_eq!(w.calls, ["create", "stop", "remove", "start"]);
    assert_eq!((w.own, w.old, w.both_ran), (Running, Missing, false));
}

#[test]
fn stopped_tunnels_stay_stopped() {
    let mut w = World::new(Missing, Stopped, &[]);
    assert_eq!(take_over(&mut w, "a", false), Ok(()));
    assert_eq!((w.own, w.old), (Stopped, Missing));
}

#[test]
fn each_failing_step_returns_to_the_old_service() {
    for (fail, step) in [
        ("create", "Tunnel-Dienst anlegen"),
        ("stop", "Tunnel anhalten"),
        ("remove", "Tunnel-Dienst entfernen"),
        ("start", "Tunnel starten"),
    ] {
        for running in [true, false] {
            if fail == "start" && !running {
                continue;
            }
            let before = if running { Running } else { Stopped };
            let mut w = World::new(Missing, before, &[fail]);
            let f = take_over(&mut w, "a", running).unwrap_err();
            assert_eq!((f.step, f.code, f.back), (step, 5, true), "{fail}");
            assert_eq!((w.own, w.old, w.both_ran), (Missing, before, false), "{fail}");
        }
    }
}

#[test]
fn failed_return_is_reported() {
    // Alter Dienst laesst sich nicht wieder anlegen: der eigene bleibt, damit der Tunnel nicht verschwindet
    let mut w = World::new(Missing, Running, &["start", "restore"]);
    let f = take_over(&mut w, "a", true).unwrap_err();
    assert_eq!((f.step, f.back), ("Tunnel starten", false));
    assert_eq!((w.own, w.old), (Stopped, Missing));
    // eigener Dienst laesst sich nicht entfernen: der alte wird nicht daneben gestartet
    let mut w = World::new(Missing, Running, &["start", "delete"]);
    assert!(!take_over(&mut w, "a", true).unwrap_err().back);
    assert_eq!((w.own, w.old, w.both_ran), (Stopped, Missing, false));
}

#[test]
fn half_done_takeover_is_finished() {
    // Abbruch nach dem Anlegen bzw. nach dem Anhalten: beide Dienste da
    for (old, running) in [(Running, true), (Stopped, false)] {
        let mut w = World::new(Stopped, old, &[]);
        assert_eq!(take_over(&mut w, "a", running), Ok(()));
        assert_eq!((w.own, w.old), (if running { Running } else { Stopped }, Missing));
    }
}
