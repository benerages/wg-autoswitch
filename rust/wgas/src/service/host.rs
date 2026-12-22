//! Hauptthread des Dienstes (src/wgas.cpp: `ServiceMain`, `ApplyTunnel`, `RestartTunnel`, `LoadState`, `PulseState`,
//! `PipeTryCreate`, `ShutdownService`): einziger Wartepunkt ohne Timeout, Messwerte fuer die Ablaufsteuerung,
//! Ausfuehren ihrer Aktionen.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::notify::{self, Applying, Notifications};
use super::platform::WinPlatform;
use super::timers::WTimer;
use super::{EV_NET, EV_RELOAD, EV_STOP, TM_DEBOUNCE, set_status};
use crate::cfmt::{Arg, cfmt};
use crate::engine::{Action, Engine, Event, ReqKind, Request, Timer, World};
use crate::i18n::t;
use crate::net::{Snapshot, collect_interfaces, connectivity};
use crate::pipe::client::PIPE_NAME;
use crate::pipe::request::parse_request;
use crate::pipe::server::{PIPE_IDLE_MS, PIPE_RETRY_MS, PipeServer, Step, squatter_pid};
use crate::pipe::status::{StatusInputs, TunStatus, build_status};
use crate::scm::{
    Known, Owner, Scm, TState, TUNNEL_WAIT_MS, enum_tunnels, query_service, query_tunnel, services_to_stop,
    start_tunnel, stop_service, stop_tunnel,
};
use crate::store::eventlog::{self, Level};
use crate::store::paths::Paths;
use crate::wfp::Firewall;
use crate::win::{Handle, Local, last_error, wide};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use wgas_core::types::{Config, Connectivity};
use wgas_core::validate::str_ieq;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ENVVAR_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_NOT_ENOUGH_MEMORY, ERROR_SERVICE_DOES_NOT_EXIST, FILETIME, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Services::{
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING,
    SERVICE_STOPPED,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemTimeAsFileTime, GetTickCount64};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
    PROCESS_POWER_THROTTLING_STATE, ProcessPowerThrottling, ResetEvent, SetEvent, SetProcessInformation,
    WaitForMultipleObjects,
};

/// Zustandssignal fuer die Oberflaeche (`kStateEvent`, `kStateEvent1`).
const STATE_EVENTS: [&str; 2] = [r"Global\WgAutoSwitchState", r"Global\WgAutoSwitchState1"];
/// Statusabfrage: Dienstliste hoechstens so alt (`kKnownMaxAgeMs`).
const KNOWN_MAX_AGE_MS: u64 = 10_000;

fn log(level: Level, text: &str) {
    eventlog::log(level, text);
}

fn now_ms() -> u64 {
    // SAFETY: ohne Argumente.
    unsafe { GetTickCount64() }
}

fn now_ft() -> u64 {
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: ft beschreibbar.
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn ieq(a: &str, b: &str) -> bool {
    let (x, y): (Vec<u16>, Vec<u16>) = (a.encode_utf16().collect(), b.encode_utf16().collect());
    str_ieq(&x, &y)
}

/// `EnterLowPowerMode`: nur EcoQoS (effiziente Kerne), keine Hintergrund-Prioritaet - unter Last kaemen Umschalten
/// und Sperre sonst erst spaet zum Zug.
fn enter_low_power_mode() {
    let mask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
    let p = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: mask,
        StateMask: mask,
    };
    let size = u32::try_from(std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>()).unwrap_or(0);
    // SAFETY: p passt zur Informationsklasse.
    unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&p as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            size,
        )
    };
}

fn event(manual: bool) -> Result<Handle, u32> {
    // SAFETY: unbenannt, nicht gesetzt.
    Handle::new(unsafe { CreateEventW(std::ptr::null(), i32::from(manual), 0, std::ptr::null()) })
        .ok_or_else(|| last_error().max(1))
}

/// `PulseState`: monotoner Zaehler; Ereignis `seq & 1` ist gesetzt, das andere frei.
struct StateSignal {
    ev: Option<[Handle; 2]>,
    seq: u64,
}

impl StateSignal {
    /// Zugriff: SYSTEM, Administratoren und das Dienstkonto selbst (oeffnet nach einem Neustart die von der
    /// Oberflaeche noch gehaltenen Objekte); interaktive Benutzer nur SYNCHRONIZE. Ein Fehler haelt den Dienst
    /// nicht auf (die Oberflaeche zeigt Aenderungen dann etwas spaeter).
    fn create() -> StateSignal {
        let made = Self::create_events();
        if let Err(e) = &made {
            log(
                Level::Warning,
                &cfmt(
                    t(
                        "Zustandssignal für die Oberfläche nicht verfügbar (Fehler %lu); sie zeigt Änderungen etwas später an.",
                    ),
                    &[Arg::U((*e).into())],
                ),
            );
        }
        StateSignal { ev: made.ok(), seq: 0 }
    }

    fn create_events() -> Result<[Handle; 2], u32> {
        let sid = crate::store::acl::service_sid().ok_or(ERROR_INVALID_PARAMETER)?;
        let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})(A;;0x00100000;;;IU)"));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: sddl nullterminiert; sd wird freigegeben.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        let _sd = Local(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let make = |name: &str, set: i32| {
            let n = wide(name);
            // SAFETY: sa und Name gueltig.
            Handle::new(unsafe { CreateEventW(&sa, 1, set, n.as_ptr()) }).ok_or_else(last_error)
        };
        let [n0, n1] = STATE_EVENTS;
        let (e0, e1) = (make(n0, 1)?, make(n1, 0)?);
        // Bestehende Objekte (Oberflaeche haelt sie noch offen) behalten ihren alten Zustand.
        // SAFETY: eigene Handles.
        unsafe {
            SetEvent(e0.raw());
            ResetEvent(e1.raw());
        }
        Ok([e0, e1])
    }

    fn pulse(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        let Some([e0, e1]) = &self.ev else { return };
        let (prev, next) = if self.seq & 1 == 1 { (e0, e1) } else { (e1, e0) };
        // SAFETY: eigene Handles.
        unsafe {
            ResetEvent(prev.raw());
            SetEvent(next.raw());
        }
    }
}

/// Handles der Hauptschleife; leben bis nach dem Setzen von STOPPING.
pub(super) struct Waits {
    stop: Handle,
    net: Handle,
    reload: Handle,
    debounce: WTimer,
    retry: WTimer,
    pause: WTimer,
    captive: WTimer,
    portal: WTimer,
    health: WTimer,
    guard: WTimer,
    pipe: WTimer,
}

impl Waits {
    fn new() -> Result<Waits, u32> {
        Ok(Waits {
            stop: event(true)?,
            net: event(false)?,
            reload: event(false)?,
            debounce: WTimer::new()?,
            retry: WTimer::new()?,
            pause: WTimer::new()?,
            captive: WTimer::new()?,
            portal: WTimer::new()?,
            health: WTimer::new()?,
            guard: WTimer::new()?,
            pipe: WTimer::new()?,
        })
    }

    pub(super) fn timer(&self, t: Timer) -> &WTimer {
        match t {
            Timer::Debounce => &self.debounce,
            Timer::Retry => &self.retry,
            Timer::Pause => &self.pause,
            Timer::Captive => &self.captive,
            Timer::Portal => &self.portal,
            Timer::Health => &self.health,
            Timer::Guard => &self.guard,
            Timer::PipeIdle => &self.pipe,
        }
    }

    /// `ArmTimer`: Fehler wird protokolliert.
    fn arm(&self, timer: Timer, ms: u64) -> bool {
        match self.timer(timer).arm(ms) {
            Ok(()) => true,
            Err(e) => {
                log(Level::Error, &cfmt(t("Zeitgeber konnte nicht gesetzt werden (Fehler %lu)."), &[Arg::U(e.into())]));
                false
            }
        }
    }
}

struct Host {
    engine: Engine,
    pipe: PipeServer,
    waits: Rc<Waits>,
    signal: StateSignal,
    paths: Paths,
    /// Konfiguration der Ablaufsteuerung fuer Netzabfragen (`collect_interfaces` laesst verwaltete Tunnel aus)
    cfg: Rc<Config>,
    /// bekannte Tunneldienste (`g_known`) und Zeitpunkt der Liste (0 = neu lesen)
    known: Vec<Known>,
    known_at: u64,
    pipe_err_logged: bool,
}

fn open_scm() -> Result<Scm, u32> {
    Scm::open(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE).ok_or_else(last_error)
}

impl Host {
    /// `LoadState`, Dateizugriff: gueltige config.ini, sonst Fail-safe-Tunnel aus der Registry, sonst leer.
    fn load_config(paths: &Paths) -> (Box<Config>, bool, String) {
        let loaded = crate::store::acl::config_is_secure(paths).and_then(|()| crate::config::load_config(&paths.cfg));
        match loaded {
            Ok(c) => (c, true, String::new()),
            Err(e) => {
                let c = crate::config::build_failsafe_config().unwrap_or_else(crate::config::empty_config);
                (c, false, e)
            }
        }
    }

    /// Messwerte zum Ereignis. Das Netz wird erst abgefragt, wenn die Ablaufsteuerung es braucht; `resolve_mac`
    /// false: Gateway-MAC nur aus dem Nachbar-Cache (Vorpruefung bei Netzereignissen, nicht blockierend).
    fn world(&self, resolve_mac: bool) -> World {
        let cfg = Rc::clone(&self.cfg);
        World {
            now_ms: now_ms(),
            now_ft: now_ft(),
            snap: Snapshot { ok: false, ifs: Vec::new() },
            conn: Connectivity::UNKNOWN,
            tunnels: Vec::new(),
            traffic: None,
            refresh: Some(Box::new(move || (collect_interfaces(Some(&cfg), resolve_mac), connectivity()))),
        }
    }

    /// Ereignis verarbeiten und die Aktionen ausfuehren, samt Folgeereignissen (Ergebnis des
    /// Schaltens). `true`, wenn eine Pipe-Anfrage beantwortet wurde.
    fn dispatch(&mut self, ev: Event, w: &World) -> bool {
        let first = self.engine.handle(ev, w);
        self.run(first)
    }

    fn run(&mut self, first: Vec<Action>) -> bool {
        let mut replied = false;
        let mut actions = first;
        loop {
            // Ergebnis des Schaltens (hoechstens eines je Aktionsliste, immer deren letzte Wirkung)
            let mut follow: Option<(Event, Option<String>)> = None;
            for a in actions {
                match a {
                    Action::Apply { target, why, t0_ms } => {
                        let (ok, err) = self.apply_tunnel(target.as_deref(), &why, t0_ms);
                        follow = Some((Event::Applied { ok, err }, target));
                    }
                    Action::Restart(name) => {
                        let err = self.restart_tunnel(&name);
                        follow = Some((Event::Restarted { err }, Some(name)));
                    }
                    Action::SetTimer(..) | Action::Cancel(_) => {} // schon ueber Platform geschehen
                    Action::Log(level, text) => log(level, &text),
                    Action::Pulse => self.signal.pulse(),
                    Action::Reply(text) => {
                        self.reply(&text);
                        replied = true;
                    }
                }
            }
            let Some((ev, tunnel)) = follow else { return replied };
            let mut w = self.world(true);
            w.traffic = tunnel.as_deref().and_then(crate::net::traffic);
            actions = self.engine.handle(ev, &w);
        }
    }

    /// `ApplyTunnel`: hoechstens ein Tunnel aktiv; protokolliert nur echte Wechsel. Ergebnis: Dienstliste
    /// vollstaendig, Fehler beim Schalten selbst. Bei unvollstaendiger Liste wird trotzdem geschaltet (Schutz geht
    /// vor), nicht gelistete Tunnel bleiben unberuehrt.
    fn apply_tunnel(&mut self, want: Option<&str>, why: &str, t0_ms: u64) -> (bool, u32) {
        let t0 = if t0_ms != 0 { t0_ms } else { now_ms() };
        let scm = match open_scm() {
            Ok(s) => s,
            Err(e) => return (self.engine.st.tun_list_ok, e),
        };
        let (known, list_ok) = enum_tunnels(Some(&scm), Some(&self.cfg));
        if !list_ok {
            let e = last_error();
            log(
                Level::Warning,
                &cfmt(
                    t("Liste der Tunnel-Dienste unvollständig (Fehler %lu)."),
                    &[Arg::U(if e != 0 { e } else { ERROR_NOT_ENOUGH_MEMORY }.into())],
                ),
            );
        }
        self.known = known;
        self.known_at = now_ms();
        notify::refresh_luids(&self.known);
        let applying = Applying::begin();
        // Erst alle Stopps anfordern (ohne Warten), dann mit EINER gemeinsamen Frist auf STOPPED warten.
        let mut stopping: Vec<(Owner, String)> = services_to_stop(&self.known, want);
        stopping.retain(|(owner, name)| {
            matches!(query_service(&scm, *owner, name), TState::Running | TState::StartPending | TState::StopPending)
        });
        for (owner, name) in &stopping {
            let _ = stop_service(&scm, *owner, name, 0);
        }
        let deadline = now_ms().saturating_add(u64::from(TUNNEL_WAIT_MS));
        let mut err = 0u32;
        for (owner, name) in &stopping {
            let left = u32::try_from(deadline.saturating_sub(now_ms())).unwrap_or(0);
            let e = stop_service(&scm, *owner, name, left);
            if e == 0 {
                log(Level::Info, &cfmt(t("Tunnel «%ls» ausgeschaltet. %ls"), &[Arg::S(name), Arg::S(why)]));
            } else {
                if err == 0 {
                    err = e;
                }
                log(
                    Level::Warning,
                    &cfmt(t("Tunnel «%ls» liess sich nicht stoppen (Fehler %lu)."), &[Arg::S(name), Arg::U(e.into())]),
                );
            }
        }
        // Laeuft ein anderer Tunnel noch (Stopp gescheitert/abgelaufen), keinen zweiten starten.
        if let Some(want) = want.filter(|_| err == 0) {
            err = match query_tunnel(&scm, want) {
                TState::Running => 0,
                TState::Missing => ERROR_SERVICE_DOES_NOT_EXIST,
                TState::Error => ERROR_ACCESS_DENIED,
                _ => {
                    let e = start_tunnel(&scm, want);
                    if e == 0 {
                        log(
                            Level::Info,
                            &cfmt(
                                t("Tunnel «%ls» eingeschaltet. %ls Schaltdauer: %llu ms."),
                                &[Arg::S(want), Arg::S(why), Arg::U(now_ms().saturating_sub(t0))],
                            ),
                        );
                    }
                    e
                }
            };
        }
        notify::refresh_luids(&self.known);
        drop(applying);
        (list_ok, err)
    }

    /// `RestartTunnel`: wie beim Schalten Netzereignisse des Tunnel-Adapters ignorieren.
    fn restart_tunnel(&self, name: &str) -> u32 {
        let Some(scm) = Scm::open(SC_MANAGER_CONNECT) else { return last_error() };
        let _applying = Applying::begin();
        let mut e = stop_tunnel(&scm, name, TUNNEL_WAIT_MS);
        if e == 0 {
            e = start_tunnel(&scm, name);
        }
        notify::refresh_luids(&self.known);
        e
    }

    /// Takt der Ueberwachung: Zustand des ueberwachten Tunnels und des Ersatztunnels, Zaehler.
    fn health_world(&self) -> World {
        let mut w = self.world(true);
        let name = self.engine.health_tunnel().to_string();
        if name.is_empty() {
            return w;
        }
        let scm = Scm::open(SC_MANAGER_CONNECT);
        let ts = scm.as_ref().map_or(TState::Error, |s| query_tunnel(s, &name));
        let fb = self.engine.tunnel_name(self.engine.cfg.fallback_tunnel);
        if let Some(s) = &scm
            && !fb.is_empty()
            && !ieq(&fb, &name)
        {
            w.tunnels.push((fb.clone(), query_tunnel(s, &fb)));
        }
        w.traffic = crate::net::traffic(&name);
        w.tunnels.push((name, ts));
        w
    }

    /// Statusantwort: Dienstliste hoechstens alle 10 s neu lesen (die Oberflaeche fragt alle 2 s).
    fn status(&mut self) -> String {
        let scm = open_scm().ok();
        let now = now_ms();
        if self.known_at == 0 || now.saturating_sub(self.known_at) >= KNOWN_MAX_AGE_MS {
            let (known, ok) = enum_tunnels(scm.as_ref(), Some(&self.cfg));
            self.known = known;
            self.engine.st.tun_list_ok = ok;
            self.known_at = now;
        }
        let tunnels = self
            .known
            .iter()
            .map(|k| {
                let n = &k.name;
                let state = scm.as_ref().map_or(TState::Error, |s| query_tunnel(s, n));
                let (rx, tx) = if state == TState::Running {
                    crate::net::traffic(n).map_or((0, 0), |(rx, tx, _)| (rx, tx))
                } else {
                    (0, 0)
                };
                TunStatus { name: n.clone(), state, rx, tx }
            })
            .collect();
        let inputs = StatusInputs { seq: self.signal.seq, now_ms: now, tun_ok: self.engine.st.tun_list_ok, tunnels };
        build_status(&self.engine, &inputs)
    }

    /// `HandleRequest`: Status direkt, alles andere ueber die Ablaufsteuerung.
    fn request(&mut self, bytes: &[u8]) {
        let Some(kind) = parse_request(bytes) else {
            self.pipe_reset();
            return;
        };
        if kind == ReqKind::Status {
            let text = self.status();
            self.reply(&text);
        } else {
            let who = self.pipe.client_user();
            let mut w = self.world(true);
            if matches!(kind, ReqKind::Connect(_)) {
                let (known, _) = enum_tunnels(open_scm().ok().as_ref(), Some(&self.cfg));
                w.tunnels = known.iter().map(|k| (k.name.clone(), TState::Stopped)).collect();
                self.known = known;
            }
            if !self.dispatch(Event::Request(Request { kind, who }), &w) {
                self.pipe_reset(); // nie eine Verbindung ohne Antwort offen halten
            }
        }
    }

    /// Antwort senden; Zeitlimit vorher stellen. Ist der Client schon weg, lauscht die Pipe wieder: kein Zeitgeber,
    /// der den Dienst im Leerlauf weckt.
    fn reply(&mut self, text: &str) {
        self.waits.arm(Timer::PipeIdle, PIPE_IDLE_MS);
        if !self.pipe.respond(text) {
            self.waits.pipe.cancel();
            self.pipe_check();
        }
    }

    fn pipe_reset(&mut self) {
        self.waits.pipe.cancel();
        self.pipe.reset();
        self.pipe_check();
    }

    /// Lauschen gescheitert: spaeter erneut versuchen statt dauerhaft tot.
    fn pipe_check(&self) {
        if self.pipe.needs_retry() {
            self.waits.arm(Timer::PipeIdle, PIPE_IDLE_MS);
        }
    }

    fn pipe_event(&mut self) {
        match self.pipe.on_event() {
            Step::ArmIdle => {
                self.waits.arm(Timer::PipeIdle, PIPE_IDLE_MS);
            }
            Step::Request(bytes) => self.request(&bytes),
            Step::Closed | Step::Rejected | Step::None => self.waits.pipe.cancel(),
        }
        self.pipe_check();
    }

    /// `PipeTryCreate`: scheitert das Anlegen (z. B. Name belegt), einmal protokollieren und alle 10 s wiederholen.
    fn pipe_try_create(&mut self) {
        let Err(e) = self.pipe.create() else {
            if self.pipe_err_logged {
                log(Level::Info, t("Status-Pipe jetzt verfügbar."));
            }
            self.pipe_err_logged = false;
            self.pipe_check();
            return;
        };
        if !self.pipe_err_logged {
            let pid = squatter_pid(PIPE_NAME);
            let text = if pid != 0 {
                cfmt(
                    t(
                        "Status-Pipe ist von Prozess %lu belegt (Fehler %lu); Oberfläche ohne Verbindung. Neuer Versuch alle 10 s.",
                    ),
                    &[Arg::U(pid.into()), Arg::U(e.into())],
                )
            } else {
                cfmt(
                    t("Status-Pipe nicht verfügbar (Fehler %lu); Oberfläche ohne Verbindung. Neuer Versuch alle 10 s."),
                    &[Arg::U(e.into())],
                )
            };
            log(Level::Warning, &text);
            self.pipe_err_logged = true;
        }
        self.waits.arm(Timer::PipeIdle, PIPE_RETRY_MS);
    }

    fn reload(&mut self) {
        let (cfg, valid, err) = Self::load_config(&self.paths);
        self.cfg = Rc::new(*cfg);
        self.known_at = 0; // Tunnel der neuen Konfiguration in die Liste aufnehmen
        let w = self.world(true);
        self.dispatch(Event::Reload(cfg, valid, err), &w);
    }

    /// Hauptschleife bis zum Stopp; Ergebnis: Exitcode des Dienstes.
    fn main_loop(&mut self) -> u32 {
        // Pipe-Ereignis immer mitwarten: ohne Pipe bleibt es frei, und der Zeitgeber weckt fuer den naechsten Versuch.
        let hs: [HANDLE; 12] = [
            self.waits.stop.raw(),
            self.waits.net.raw(),
            self.waits.reload.raw(),
            self.waits.debounce.raw(),
            self.waits.retry.raw(),
            self.waits.pause.raw(),
            self.waits.captive.raw(),
            self.waits.portal.raw(),
            self.waits.health.raw(),
            self.waits.guard.raw(),
            self.pipe.event(),
            self.waits.pipe.raw(),
        ];
        loop {
            // Einziger Wartepunkt: ohne Timeout -> keine Weckungen im Leerlauf.
            // SAFETY: 12 gueltige Handles, leben laenger als die Schleife.
            let r = unsafe { WaitForMultipleObjects(12, hs.as_ptr(), 0, INFINITE) };
            let ev = match r.wrapping_sub(WAIT_OBJECT_0) {
                0 => return 0,
                1 => {
                    let w = self.world(false);
                    self.dispatch(Event::NetChanged, &w);
                    continue;
                }
                2 => {
                    self.reload();
                    continue;
                }
                3 => Event::Debounce,
                4 => Event::Retry,
                5 => Event::PauseEnd,
                6 => Event::Captive,
                7 => Event::PortalTick,
                8 => {
                    let w = self.health_world();
                    self.dispatch(Event::HealthTick, &w);
                    continue;
                }
                9 => Event::GuardTimer,
                10 => {
                    self.pipe_event();
                    continue;
                }
                11 => {
                    if self.pipe.is_created() {
                        self.pipe_reset();
                    } else {
                        self.pipe_try_create();
                    }
                    continue;
                }
                _ => {
                    // WAIT_FAILED: mit echtem Fehlercode enden, damit der SCM neu startet
                    let e = match last_error() {
                        0 => ERROR_INVALID_HANDLE,
                        e => e,
                    };
                    log(
                        Level::Error,
                        &cfmt(
                            t("Dienst kann nicht weiterlaufen: %ls (Fehler %lu)."),
                            &[Arg::S("WaitForMultipleObjects"), Arg::U(e.into())],
                        ),
                    );
                    return e;
                }
            };
            let w = self.world(true);
            self.dispatch(ev, &w);
        }
    }
}

fn log_start_error(what: &str, e: u32) {
    log(Level::Error, &cfmt(t("Dienst kann nicht starten: %ls (Fehler %lu)."), &[Arg::S(what), Arg::U(e.into())]));
}

/// `ShutdownService`: STOPPING exklusiv setzen -> Rueckrufe abmelden (wartet laufende ab) -> Filter weg ->
/// SERVICE_STOPPED -> Handles schliessen. Ein Exitcode loest die Wiederherstellungsaktion des SCM aus.
fn shutdown(exit_code: u32, host: Option<Host>, mut notes: Notifications, was_running: bool) {
    *notify::STOPPING.write().unwrap_or_else(|p| p.into_inner()) = true;
    set_status(SERVICE_STOP_PENDING, 0, 3000);
    notes.cancel();
    if let Some(mut h) = host {
        let mut actions = Vec::new();
        h.engine.shutdown(&mut actions);
        for a in actions {
            if let Action::Log(level, text) = a {
                log(level, &text);
            }
        }
        if was_running {
            h.signal.pulse();
            log(Level::Info, t("WG-AutoSwitch beendet."));
        }
        // Pipe vor SERVICE_STOPPED schliessen: ein sofort neu gestarteter Dienst legt sie als erste Instanz an.
        for p in [&EV_STOP, &EV_NET, &EV_RELOAD, &TM_DEBOUNCE] {
            p.store(std::ptr::null_mut(), Ordering::Release);
        }
        drop(h);
    }
    set_status(SERVICE_STOPPED, exit_code, 0);
}

pub(super) fn service_main() {
    *notify::STOPPING.write().unwrap_or_else(|p| p.into_inner()) = false;
    set_status(SERVICE_START_PENDING, 0, 5000);
    crate::i18n::set_lang(crate::i18n::lang_for_service()); // Ereignisprotokoll in der Systemsprache
    enter_low_power_mode();

    let Some(paths) = Paths::init() else {
        log_start_error(t("Programmpfade"), ERROR_ENVVAR_NOT_FOUND);
        shutdown(ERROR_ENVVAR_NOT_FOUND, None, Notifications::default(), false);
        return;
    };
    // Ohne Ereignisse und Zeitgeber ist der Dienst nutzlos -> Start abbrechen (echter Fehlercode).
    let (waits, pipe) = match Waits::new().and_then(|w| PipeServer::new(PIPE_NAME).map(|p| (w, p))) {
        Ok((w, p)) => (Rc::new(w), p),
        Err(e) => {
            log_start_error(t("Ereignisse und Zeitgeber"), e);
            shutdown(e, None, Notifications::default(), false);
            return;
        }
    };
    EV_STOP.store(waits.stop.raw(), Ordering::Release);
    EV_NET.store(waits.net.raw(), Ordering::Release);
    EV_RELOAD.store(waits.reload.raw(), Ordering::Release);
    TM_DEBOUNCE.store(waits.debounce.raw(), Ordering::Release);

    let signal = StateSignal::create();
    let (cfg, valid, err) = Host::load_config(&paths);
    let engine = Engine::with_platform(Box::new(WinPlatform {
        waits: Rc::clone(&waits),
        firewall: Firewall::default(),
        wg_exe: paths.wg_exe.clone(),
    }));
    let mut host = Host {
        engine,
        pipe,
        waits,
        signal,
        paths,
        cfg: Rc::new(*cfg),
        known: Vec::new(),
        known_at: 0,
        pipe_err_logged: false,
    };
    host.pipe_try_create();

    let (notes, e) = Notifications::register();
    if let Some(&first) = e.iter().find(|&&c| c != 0) {
        // Ohne Netz-Benachrichtigungen bliebe der Tunnel bei jedem Netzwechsel im alten Zustand.
        let [e1, e2, e3] = e;
        log(
            Level::Error,
            &cfmt(
                t("Netzwerk-Benachrichtigungen unvollständig (%lu/%lu/%lu)."),
                &[Arg::U(e1.into()), Arg::U(e2.into()), Arg::U(e3.into())],
            ),
        );
        shutdown(first, Some(host), notes, false);
        return;
    }
    set_status(SERVICE_RUNNING, 0, 0);
    let w = host.world(true);
    let first = host.engine.start(cfg, valid, err, &w);
    host.run(first);
    let code = host.main_loop();
    shutdown(code, Some(host), notes, true);
}
