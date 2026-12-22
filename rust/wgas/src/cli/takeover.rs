//! `wgas install`: Tunnel, die WG-AutoSwitch bis 2.0 ueber die WireGuard-App angelegt hat, auf eigene Dienste umstellen
//! und zu gespeicherten Tunneln fehlende Dienste anlegen. Die Tunneldateien aendern sich dabei nie. Waehrend ein
//! laufender Tunnel wechselt, sperrt `InstallGuard` jeden Verkehr daran vorbei.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::out::{out, warn};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::runtime;
use crate::scm::{Owner, Scm, TState, enum_tunnels, query_service, start_tunnel, stop_service};
use crate::store::files::file_exists;
use crate::store::paths::Paths;
use crate::tunnels::{
    DPAPI_SUFFIX, Existing, create_own_service, delete_own_service, delete_tunnel_service, existing, own_host,
    read_tunnel_config, reinstall_app_service, service_conf_path, set_own_command, set_own_host, tunnel_file_path,
    tunnel_stem_from_file,
};
use crate::wfp::{Firewall, tunnel_hosts};
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use wgas_core::types::{K_GUARD_SWITCH_MS, LeakMode};

/// Schritte der Uebernahme eines Tunnels (im Test eine Attrappe). Ergebnis: 0 oder Fehlercode.
pub trait Steps {
    /// eigenen Dienst anlegen (angehalten); gibt es ihn schon, nur auf die aktuelle Laufzeit stellen
    fn create_own(&mut self, name: &str) -> u32;
    fn stop_old(&mut self, name: &str) -> u32;
    fn remove_old(&mut self, name: &str) -> u32;
    fn start_own(&mut self, name: &str) -> u32;
    fn delete_own(&mut self, name: &str) -> u32;
    /// alten Dienst wieder anlegen, falls er fehlt, und in den vorigen Zustand bringen
    fn restore_old(&mut self, name: &str, running: bool) -> u32;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Failed {
    /// Schritt (deutscher Text fuer `t`)
    pub step: &'static str,
    pub code: u32,
    /// Der alte Dienst ist wieder da wie zuvor.
    pub back: bool,
}

const CREATE: &str = "Tunnel-Dienst anlegen";
const STOP: &str = "Tunnel anhalten";
const REMOVE: &str = "Tunnel-Dienst entfernen";
const START: &str = "Tunnel starten";

/// Einen Tunnel uebernehmen. Bei jedem Fehler zurueck zum alten Dienst; gelingt auch das nicht, bleibt der eigene
/// Dienst: nie ein Tunnel ganz ohne Dienst.
pub fn take_over(s: &mut dyn Steps, name: &str, was_running: bool) -> Result<(), Failed> {
    let ok = |step: &'static str, code: u32| if code == 0 { Ok(()) } else { Err((step, code)) };
    let done = ok(CREATE, s.create_own(name))
        .and_then(|()| ok(STOP, s.stop_old(name)))
        .and_then(|()| ok(REMOVE, s.remove_old(name)))
        .and_then(|()| if was_running { ok(START, s.start_own(name)) } else { Ok(()) });
    let Err((step, code)) = done else { return Ok(()) };
    let back = s.delete_own(name) == 0 && s.restore_old(name, was_running) == 0;
    if !back {
        let _ = s.create_own(name);
    }
    Err(Failed { step, code, back })
}

struct Real<'a> {
    p: &'a Paths,
    scm: &'a Scm,
    sid: &'a str,
}

impl Steps for Real<'_> {
    fn create_own(&mut self, name: &str) -> u32 {
        match query_service(self.scm, Owner::Own, name) {
            TState::Missing => create_own_service(self.scm, self.p, name, Some(self.sid)),
            _ => set_own_command(self.scm, self.p, name),
        }
        .err()
        .unwrap_or(0)
    }
    fn stop_old(&mut self, name: &str) -> u32 {
        stop_service(self.scm, Owner::App, name, crate::scm::TUNNEL_WAIT_MS)
    }
    fn remove_old(&mut self, name: &str) -> u32 {
        delete_tunnel_service(self.scm, Owner::App, name).err().unwrap_or(0)
    }
    fn start_own(&mut self, name: &str) -> u32 {
        start_tunnel(self.scm, name)
    }
    fn delete_own(&mut self, name: &str) -> u32 {
        delete_own_service(self.scm, name).err().unwrap_or(0)
    }
    fn restore_old(&mut self, name: &str, running: bool) -> u32 {
        if query_service(self.scm, Owner::App, name) != TState::Missing {
            return if running { start_tunnel(self.scm, name) } else { 0 };
        }
        let conf = tunnel_file_path(self.p, name, true).unwrap_or_default();
        u32::from(!reinstall_app_service(self.p, self.scm, name, &conf, running, Some(self.sid)))
    }
}

fn is_running(s: TState) -> bool {
    matches!(s, TState::Running | TState::StartPending)
}

/// Dienste der WireGuard-App, die eine Datei aus unserem Tunnelordner benutzen, auch neben einem eigenen Dienst
/// (abgebrochene Uebernahme). `encrypted`: nur solche mit verschluesselter Datei.
fn app_services(p: &Paths, scm: &Scm, encrypted: bool) -> Vec<String> {
    let kinds: &[bool] = if encrypted { &[true] } else { &[true, false] };
    let ours = |name: &str| {
        let Some(conf) = service_conf_path(scm, Owner::App, name) else { return false };
        kinds.iter().filter_map(|&d| tunnel_file_path(p, name, d)).any(|f| f.eq_ignore_ascii_case(&conf))
    };
    enum_tunnels(Some(scm), None).0.into_iter().map(|k| k.name).filter(|n| ours(n)).collect()
}

/// Laufender Tunnel, den dieses `install` unterbrechen wird (Uebernahme oder neues WireGuard in `host`): dann braucht es
/// die Sperre.
pub fn running_to_switch(p: &Paths, scm: &Scm, host: &str) -> Option<String> {
    let app = app_services(p, scm, false).into_iter().find(|n| is_running(query_service(scm, Owner::App, n)));
    app.or_else(|| own_tunnels(scm).into_iter().find(|n| needs_restart(scm, n, host)))
}

fn own_tunnels(scm: &Scm) -> Vec<String> {
    enum_tunnels(Some(scm), None).0.into_iter().filter(|k| k.owner == Owner::Own).map(|k| k.name).collect()
}

fn folder(host: &str) -> &str {
    host.rsplit_once('\\').map_or("", |(dir, _)| dir)
}

/// Laeuft der eigene Tunnel mit einem anderen WireGuard als dem neben `host`? Ist nur das Startprogramm neu, laeuft er
/// ungestoert weiter und wechselt beim naechsten Start.
fn needs_restart(scm: &Scm, name: &str, host: &str) -> bool {
    is_running(query_service(scm, Owner::Own, name))
        && own_host(scm, name).is_some_and(|old| !runtime::same_wireguard(folder(&old), folder(host)))
}

/// Eigenen Dienst auf `host` stellen; braucht der laufende Tunnel ein neues WireGuard, wechselt er sofort. Startet er
/// damit nicht, zurueck zum bisherigen.
fn move_to(p: &Paths, scm: &Scm, name: &str, host: &str, guard: &InstallGuard) -> Result<(), (&'static str, u32)> {
    let Some(old) = own_host(scm, name).filter(|o| !o.eq_ignore_ascii_case(host)) else { return Ok(()) };
    let restart = needs_restart(scm, name, host);
    set_own_host(scm, p, name, host).map_err(|e| (CREATE, e))?;
    if !restart {
        return Ok(());
    }
    let done = match stop_service(scm, Owner::Own, name, crate::scm::TUNNEL_WAIT_MS) {
        0 => match start_tunnel(scm, name) {
            0 => Ok(()),
            e => Err((START, e)),
        },
        e => Err((STOP, e)),
    };
    if done.is_err() {
        let _ = stop_service(scm, Owner::Own, name, crate::scm::TUNNEL_WAIT_MS);
        let _ = set_own_host(scm, p, name, &old);
        let _ = start_tunnel(scm, name);
    }
    guard.refresh(name);
    done
}

/// Alle Tunnel auf eigene Dienste bringen. Fehler betreffen nur den einzelnen Tunnel und erscheinen als Warnung.
/// `host`: Startprogramm der aktuellen Laufzeitkopie.
pub fn run(p: &Paths, scm: &Scm, sid: &str, host: &str, guard: &InstallGuard) {
    let mut real = Real { p, scm, sid };
    for name in app_services(p, scm, true) {
        if !tunnel_file_path(p, &name, true).is_some_and(|f| file_exists(&f)) {
            continue; // Datei fehlt: nichts, womit ein eigener Dienst laufen koennte
        }
        let was_running = [Owner::App, Owner::Own].iter().any(|&o| is_running(query_service(scm, o, &name)));
        let n = Arg::S(&name);
        match take_over(&mut real, &name, was_running) {
            Ok(()) => out(&cfmt(t("Tunnel «%ls» braucht die WireGuard-App nicht mehr.\n"), &[n])),
            Err(f) => {
                let text = if f.back {
                    "WARNUNG: Tunnel «%ls» nicht umgestellt, er läuft weiter über die WireGuard-App: %ls (Fehler %lu).\n"
                } else {
                    "WARNUNG: Tunnel «%ls» nicht vollständig umgestellt: %ls (Fehler %lu). Bitte prüfen und nötigenfalls neu importieren.\n"
                };
                warn(&cfmt(t(text), &[n, Arg::S(t(f.step)), Arg::U(f.code.into())]));
            }
        }
        if was_running {
            guard.refresh(&name);
        }
    }
    add_missing(p, scm, sid);
    let mut used = Vec::new();
    for name in own_tunnels(scm) {
        if let Err((step, e)) = move_to(p, scm, &name, host, guard) {
            warn(&cfmt(
                t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"),
                &[Arg::S(&format!("{} «{name}»", t(step))), Arg::U(e.into())],
            ));
        }
        match own_host(scm, &name) {
            Some(h) => used.push(h),
            None => return, // unbekannt, was noch gebraucht wird: nichts aufraeumen
        }
    }
    runtime::clean_unused(p, &used);
}

/// Gespeicherte Tunnel ohne Dienst (WireGuard-App entfernt, Neuinstallation): Dienst anlegen.
fn add_missing(p: &Paths, scm: &Scm, sid: &str) {
    for name in stored(p) {
        if !matches!(existing(scm, p, &name), Existing::None | Existing::Foreign)
            || read_tunnel_config(p, &name).is_err()
        {
            continue;
        }
        match create_own_service(scm, p, &name, Some(sid)) {
            Ok(()) => out(&cfmt(t("Tunnel «%ls» wieder eingerichtet.\n"), &[Arg::S(&name)])),
            Err(e) => warn(&cfmt(
                t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"),
                &[Arg::S(&format!("{} «{name}»", t(CREATE))), Arg::U(e.into())],
            )),
        }
    }
}

/// Namen aller verschluesselt gespeicherten Tunnel.
fn stored(p: &Paths) -> Vec<String> {
    let files = std::fs::read_dir(&p.tun_dir).into_iter().flatten().flatten();
    files
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.to_ascii_lowercase().ends_with(DPAPI_SUFFIX))
        .filter_map(|n| tunnel_stem_from_file(&n))
        .collect()
}

/// Gibt es ueberhaupt Tunnel, fuer die eigene Dienste noetig sind?
pub fn needed(p: &Paths, scm: &Scm) -> bool {
    !stored(p).is_empty() || !app_services(p, scm, false).is_empty()
}

/// Leckschutz, solange `wgas install` einen laufenden Tunnel umstellt: Der Dienst steht dann und kann nicht sperren.
/// Endet mit diesem Wert und mit dem Prozess (dynamische Sitzung); in der Einstellung "beim Umschalten" spaetestens
/// nach 30 s, auch wenn ein Schritt haengt. Deshalb haelt ein eigener Thread die Filter.
#[derive(Default)]
pub struct InstallGuard {
    /// Name des Tunnels, dessen (neuer) Adapter frei sein soll
    tunnel: Option<Sender<String>>,
    thread: Option<JoinHandle<()>>,
    strict: bool,
}

impl InstallGuard {
    /// Sperre setzen; `tunnel` laeuft gerade. Laesst sie sich nicht setzen: Warnung, die Umstellung geht weiter.
    pub fn hold(mode: LeakMode, p: &Paths, tunnel: &str) -> InstallGuard {
        if mode == LeakMode::OFF {
            return InstallGuard::default();
        }
        let strict = mode == LeakMode::STRICT;
        let hosts = tunnel_hosts(p);
        let first = tunnel.to_string();
        let (tx, rx) = channel::<String>();
        let (ready_tx, ready_rx) = channel::<u32>();
        let luid = |name: &str| crate::net::tunnel_luid(name).unwrap_or(0);
        let work = move || {
            let mut fw = Firewall::for_installer();
            let e = fw.guard_apply(&hosts, luid(&first));
            if ready_tx.send(e).is_err() || e != 0 {
                return;
            }
            let began = Instant::now();
            let limit = Duration::from_millis(K_GUARD_SWITCH_MS);
            loop {
                let next =
                    if strict { rx.recv().ok() } else { rx.recv_timeout(limit.saturating_sub(began.elapsed())).ok() };
                let Some(name) = next else { return };
                let _ = fw.guard_apply(&hosts, luid(&name));
            }
        };
        let thread = std::thread::Builder::new().spawn(work);
        let e = match &thread {
            Ok(_) => ready_rx.recv().unwrap_or(1),
            Err(e) => e.raw_os_error().map_or(1, i32::cast_unsigned),
        };
        if e != 0 {
            warn(&cfmt(
                t("WARNUNG: Schutz vor Datenlecks während der Umstellung nicht aktiv (Fehler 0x%08lX).\n"),
                &[Arg::U(e.into())],
            ));
            return InstallGuard::default();
        }
        InstallGuard { tunnel: Some(tx), thread: thread.ok(), strict }
    }

    /// Der Tunnel laeuft wieder: seinen neuen Adapter freigeben.
    pub fn refresh(&self, tunnel: &str) {
        if let Some(tx) = &self.tunnel {
            let _ = tx.send(tunnel.to_string());
        }
    }

    /// Umstellung fertig: "beim Umschalten" endet hier, "streng" erst, wenn der Dienst wieder laeuft (Drop).
    pub fn switched(self) -> InstallGuard {
        if self.strict { self } else { InstallGuard::default() }
    }
}

impl Drop for InstallGuard {
    fn drop(&mut self) {
        self.tunnel = None; // beendet den Thread
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}
