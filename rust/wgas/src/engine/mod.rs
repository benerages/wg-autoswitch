//! Ablaufsteuerung des Dienstes als reine Logik: Ereignisse rein, Aktionen raus (src/wgas.cpp: `Evaluate`,
//! `SetPause`, `HandleRequest`, Hauptschleife von `ServiceMain`). Keine Windows-Aufrufe: Messwerte kommen ueber
//! `World`, Wirkungen (Schalten, Zeitgeber, Protokoll) gehen als `Action` an die Hauptschleife.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod evaluate;
mod guard;
mod health;
pub mod portal;
pub mod state;

use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::net::Snapshot;
use crate::scm::TState;
use crate::store::eventlog::Level;
use state::SvcState;
use wgas_core::types::{Config, Connectivity};

/// Wiederholungen nach einem Startfehler (`kRetryMs`): 30 s, 2 min, 10 min.
pub const RETRY_MS: [u64; 3] = [30_000, 120_000, 600_000];
/// Hoechstens so lange auf eine Captive-Portal-Anmeldung warten (`kCaptiveTimeoutMs`).
pub const CAPTIVE_TIMEOUT_MS: u64 = 5 * 60 * 1000;

/// Zeitgeber der Hauptschleife.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Timer {
    Debounce,
    Retry,
    Pause,
    Captive,
    Portal,
    Health,
    Guard,
    PipeIdle,
}

pub use crate::pipe::request::{ReqKind, Request};

pub enum Event {
    /// Netz-Benachrichtigung (Schnittstelle, Adresse, Konnektivitaet)
    NetChanged,
    Debounce,
    Retry,
    PauseEnd,
    Captive,
    PortalTick,
    HealthTick,
    GuardTimer,
    /// Konfiguration neu geladen: Konfiguration (bzw. Fail-safe), gueltig, Fehlertext
    Reload(Box<Config>, bool, String),
    /// Rueckkehr aus dem Standby (wie ein Netzereignis)
    Resume,
    /// Standby beginnt
    Suspend,
    Request(Request),
    /// Ergebnis einer `Action::Apply`: `ok` = Dienstliste vollstaendig, `err` = Fehler beim Schalten (0 = keiner).
    /// `World.traffic`: Zaehler des Soll-Tunnels (Messbasis der Ueberwachung).
    Applied {
        ok: bool,
        err: u32,
    },
    /// Ergebnis einer `Action::Restart` (0 = laeuft wieder); `World.traffic`: Zaehler danach.
    Restarted {
        err: u32,
    },
}

/// Messwerte zum Zeitpunkt des Ereignisses.
pub struct World {
    /// GetTickCount64
    pub now_ms: u64,
    /// FILETIME (UTC)
    pub now_ft: u64,
    pub snap: Snapshot,
    pub conn: Connectivity,
    /// bekannte Tunnel (`EnumTunnels`) mit Zustand
    pub tunnels: Vec<(String, TState)>,
    /// Zaehler des ueberwachten Tunnels (rx, tx, verworfen)
    pub traffic: Option<(u64, u64, u64)>,
    /// Frische Netzabfrage auf Abruf (beim Takt der Ueberwachung nur im seltenen Fall gebraucht); `None` = `snap`
    /// und `conn` sind aktuell.
    pub refresh: Option<Box<dyn Fn() -> (Snapshot, Connectivity)>>,
}

/// Synchrone Abfragen und Firewall-Aufrufe, deren Ergebnis den Ablauf sofort steuert (fail-open der Sperre,
/// Meldungen je Fehlerphase, "Tunnel laeuft?"). Im Dienst Windows (SCM, WFP), in Tests nachgebildet.
pub trait Platform {
    /// Zeitgeber fuer das Ende der Pause stellen (absolute Zeit, FILETIME UTC); 0 oder Win32-Fehler
    fn arm_pause(&mut self, _until_ft: u64) -> u32 {
        0
    }
    /// Zeitgeber einmalig in `ms` Millisekunden stellen (`ArmTimer`); 0 oder Win32-Fehler. Synchron, weil das
    /// Ergebnis den Ablauf steuert: nie eine Sperre oder Portal-Filter ohne absehbares Ende.
    fn arm(&mut self, _timer: Timer, _ms: u64) -> u32 {
        0
    }
    fn cancel(&mut self, _timer: Timer) {}
    /// Tunneldienst laeuft (`TunnelRunning`)
    fn tunnel_running(&mut self, name: &str) -> bool;
    /// LUID des Tunnel-Adapters (`ConvertInterfaceAliasToLuid`)
    fn tunnel_luid(&mut self, alias: &str) -> Option<u64>;
    /// Sperre setzen bzw. aktualisieren (`GuardFwApply`); bei einem Fehler ist kein Filtersatz aktiv
    fn guard_apply(&mut self, luid: u64) -> u32;
    fn guard_stop(&mut self);
    fn guard_active(&self) -> bool;
    /// gepruefter Browser fuer die Portal-Anmeldung, sonst Edge (`ResolvePortalBrowser`)
    fn resolve_browser(&mut self, requested: &str) -> Option<String>;
    fn portal_fw_start(&mut self, browser: &str) -> u32;
    fn portal_fw_stop(&mut self);
    fn portal_fw_active(&self) -> bool;
    /// Internet erreichbar (`PortalProbeInternet`)
    fn probe_internet(&mut self) -> bool;
}

/// Plattform ohne Firewall: Tunnel gelten nach dem Schalten als laufend, Filter nur als Merker.
#[derive(Default)]
pub struct NullPlatform {
    guard: bool,
    portal: bool,
}

impl Platform for NullPlatform {
    fn tunnel_running(&mut self, name: &str) -> bool {
        !name.is_empty()
    }
    fn tunnel_luid(&mut self, _alias: &str) -> Option<u64> {
        Some(1)
    }
    fn guard_apply(&mut self, _luid: u64) -> u32 {
        self.guard = true;
        0
    }
    fn guard_stop(&mut self) {
        self.guard = false;
    }
    fn guard_active(&self) -> bool {
        self.guard
    }
    fn resolve_browser(&mut self, requested: &str) -> Option<String> {
        Some(requested.to_string())
    }
    fn portal_fw_start(&mut self, _browser: &str) -> u32 {
        self.portal = true;
        0
    }
    fn portal_fw_stop(&mut self) {
        self.portal = false;
    }
    fn portal_fw_active(&self) -> bool {
        self.portal
    }
    fn probe_internet(&mut self) -> bool {
        false
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    /// Tunnel schalten (`ApplyTunnel`): `target` an, alle anderen aus (`None` = alle aus). `why` und `t0_ms`
    /// (Ausloeser, 0 = jetzt) fuer das Protokoll. Die Hauptschleife antwortet mit `Event::Applied`.
    Apply {
        target: Option<String>,
        why: String,
        t0_ms: u64,
    },
    /// Tunnel stoppen und neu starten (Ueberwachung); Antwort `Event::Restarted`
    Restart(String),
    /// Zeitgeber gestellt bzw. abgebrochen: schon ueber `Platform` geschehen, hier nur zum Nachvollziehen des Ablaufs
    SetTimer(Timer, u64),
    Cancel(Timer),
    Log(Level, String),
    /// Zustandssignal fuer die Oberflaeche
    Pulse,
    /// Antwort auf die laufende Pipe-Anfrage
    Reply(String),
}

/// Was nach dem laufenden `Apply` noch zu tun ist.
#[derive(Clone, Debug)]
enum Pending {
    /// Auswertung; danach ggf. Antwort an die Pipe
    Evaluate { reply: Option<String>, use_manual: bool },
    /// manuelles Verbinden/Trennen; Antwort haengt vom Ergebnis ab
    Manual,
    /// Neustart durch die Ueberwachung: nach der Backoff-Wartezeit bzw. ob der Server unerreichbar war
    Restart { backoff: bool, unreachable: bool },
}

pub struct Engine {
    pub st: SvcState,
    pub cfg: Box<Config>,
    pending: Option<Pending>,
    platform: Box<dyn Platform>,
    /// Netzabfrage der letzten Auswertung (`g_snap`, fuer den Status)
    last_snap: Snapshot,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

fn log(a: &mut Vec<Action>, level: Level, text: String) {
    a.push(Action::Log(level, text));
}

impl Engine {
    pub fn new() -> Engine {
        Self::with_platform(Box::new(NullPlatform::default()))
    }

    pub fn with_platform(platform: Box<dyn Platform>) -> Engine {
        Engine {
            st: SvcState { tun_list_ok: true, ..SvcState::default() },
            cfg: Box::new(Config::zeroed()),
            pending: None,
            platform,
            last_snap: Snapshot { ok: false, ifs: Vec::new() },
        }
    }

    /// `ArmTimer`: stellen und protokollieren; Fehler: Win32-Code (der Aufrufer entscheidet wie in C++).
    fn arm(&mut self, timer: Timer, ms: u64, a: &mut Vec<Action>) -> Result<(), u32> {
        let e = self.platform.arm(timer, ms);
        if e != 0 {
            log(a, Level::Error, cfmt(t("Zeitgeber konnte nicht gesetzt werden (Fehler %lu)."), &[Arg::U(e.into())]));
            return Err(e);
        }
        a.push(Action::SetTimer(timer, ms));
        Ok(())
    }

    fn cancel(&mut self, timer: Timer, a: &mut Vec<Action>) {
        self.platform.cancel(timer);
        a.push(Action::Cancel(timer));
    }

    /// `LoadState`: Ergebnis des Ladens uebernehmen und Fehler protokollieren. Eine ungueltige Datei kommt mit
    /// der Fail-safe-Konfiguration (nur Standardtunnel) oder ganz ohne Tunnel.
    fn load(&mut self, cfg: Box<Config>, valid: bool, err: String, a: &mut Vec<Action>) {
        self.cfg = cfg;
        self.st.cfg_err = err;
        self.st.cfg_valid = valid;
        if valid {
            return;
        }
        if self.cfg.tunnel_count > 0 {
            let def = self.label(self.cfg.default_tunnel);
            log(
                a,
                Level::Error,
                cfmt(
                    t("Konfiguration nicht verwendbar: %ls Fail-safe: Tunnel «%ls» bleibt an."),
                    &[Arg::S(&self.st.cfg_err), Arg::S(&def)],
                ),
            );
        } else {
            // Ohne gespeicherten Fail-safe-Tunnel kein Schutz vortaeuschen; Grund geht ueber CFG an die Oberflaeche.
            let mut e = std::mem::take(&mut self.st.cfg_err);
            e.push_str(t(
                " Kein Fail-safe-Tunnel gespeichert – ohne Tunnel! (Sicherung wiederherstellen oder als Administrator «wgas setconfig <Datei> /force» bzw. «wgas install» ausführen.)",
            ));
            // wie Appendf in wchar_t cfgErr[512]
            self.st.cfg_err = truncate_units(&e, 511);
            log(a, Level::Error, cfmt(t("Konfiguration nicht verwendbar: %ls"), &[Arg::S(&self.st.cfg_err)]));
        }
    }

    /// Dienststart: Konfiguration uebernehmen, Start protokollieren, erste Auswertung.
    pub fn start(&mut self, cfg: Box<Config>, valid: bool, err: String, w: &World) -> Vec<Action> {
        let mut a = Vec::new();
        self.load(cfg, valid, err, &mut a);
        log(
            &mut a,
            Level::Info,
            cfmt(
                t("WG-AutoSwitch gestartet. Regeln: %d, Standardtunnel «%ls»."),
                &[Arg::I(self.cfg.rule_count.into()), Arg::S(&self.label(self.cfg.default_tunnel))],
            ),
        );
        self.evaluate(false, None, w, &mut a);
        a
    }

    pub fn handle(&mut self, ev: Event, w: &World) -> Vec<Action> {
        let mut a = Vec::new();
        let paused = self.st.paused_until != 0;
        match ev {
            Event::NetChanged | Event::Resume => {
                if !paused {
                    if self.st.switch_t0 == 0 {
                        self.st.switch_t0 = w.now_ms.max(1); // Beginn fuer die Schaltdauer im Protokoll
                    }
                    // schon vor der Entprellung sperren, wenn gleich ein Tunnel startet
                    self.guard_pre_check(w, &mut a);
                    let ms = u64::from(self.cfg.debounce_ms);
                    if self.arm(Timer::Debounce, ms, &mut a).is_err() {
                        self.evaluate(false, None, w, &mut a);
                    }
                }
            }
            Event::Suspend => self.cancel(Timer::Debounce, &mut a), // im Standby nichts tun
            Event::Debounce | Event::Captive => {
                if !paused {
                    self.evaluate(false, None, w, &mut a);
                }
            }
            Event::Retry => {
                if !paused {
                    self.evaluate(true, None, w, &mut a);
                }
            }
            Event::PauseEnd => {
                self.st.paused_until = 0;
                self.st.manual = false;
                log(&mut a, Level::Info, t("Pause beendet.").to_string());
                self.evaluate(false, None, w, &mut a);
            }
            Event::Reload(cfg, valid, err) => {
                self.load(cfg, valid, err, &mut a);
                if self.st.cfg_valid {
                    log(
                        &mut a,
                        Level::Info,
                        cfmt(
                            t("Konfiguration neu geladen. Regeln: %d, Standardtunnel «%ls»."),
                            &[Arg::I(self.cfg.rule_count.into()), Arg::S(&self.label(self.cfg.default_tunnel))],
                        ),
                    );
                }
                self.st.manual = false; // neue Regeln/Konfiguration direkt anwenden
                self.fallback_clear(&mut a);
                self.cancel(Timer::Debounce, &mut a);
                if !paused {
                    self.evaluate(false, None, w, &mut a); // gleicht auch die Sperre an (neuer Modus)
                } else {
                    self.guard_sync(w, &mut a);
                    a.push(Action::Pulse);
                }
            }
            Event::Request(r) => self.request(r, w, &mut a),
            Event::PortalTick => self.portal_tick(w, &mut a),
            Event::GuardTimer => self.guard_timer(w, &mut a),
            Event::Applied { ok, err } => self.applied(ok, err, w, &mut a),
            Event::Restarted { err } => self.restarted(err, w, &mut a),
            Event::HealthTick => self.health_tick(w, &mut a),
        }
        a
    }

    /// Dienst endet: Filter ausdruecklich entfernen (die dynamischen Sitzungen raeumten sie ohnehin ab).
    pub fn shutdown(&mut self, a: &mut Vec<Action>) {
        if self.platform.portal_fw_active() {
            self.platform.portal_fw_stop();
            self.st.portal_active = false;
            log(
                a,
                Level::Info,
                t("Portal-Anmeldung beendet, weil der Dienst beendet wird. Firewall-Regeln entfernt.").to_string(),
            );
        }
        if self.platform.guard_active() {
            self.platform.guard_stop();
            log(
                a,
                Level::Info,
                t("Schutz vor Datenlecks: Sperre aufgehoben, weil der Dienst beendet wird.").to_string(),
            );
        }
    }

    /// Netzabfrage der letzten Auswertung.
    pub fn last_snap(&self) -> &Snapshot {
        &self.last_snap
    }

    /// Sperre des Leckschutzes aktiv (GUARD).
    pub fn guard_active(&self) -> bool {
        self.platform.guard_active()
    }

    /// Startfehler des Soll-Tunnels und Sekunden bis zum naechsten Versuch (0 = keiner geplant); START im Status.
    pub fn start_error(&self, now_ms: u64) -> Option<(u32, u64)> {
        (self.st.start_err != 0)
            .then(|| (self.st.start_err, self.st.retry_at.saturating_sub(now_ms).div_ceil(1000)))
    }

    /// Name des Tunnels `idx` der Konfiguration ("" ausserhalb).
    pub fn tunnel_name(&self, idx: i32) -> String {
        self.tunnel(idx)
    }

    /// Name des Tunnels `idx` der Konfiguration ("" ausserhalb).
    fn tunnel(&self, idx: i32) -> String {
        match usize::try_from(idx) {
            Ok(i) if idx < self.cfg.tunnel_count => {
                self.cfg.tunnels.get(i).map(|n| crate::cli::common::ws(n)).unwrap_or_default()
            }
            _ => String::new(),
        }
    }

    /// `TunnelLabel`: Name oder "kein Tunnel".
    fn label(&self, idx: i32) -> String {
        crate::cli::common::tunnel_label(&self.cfg, idx)
    }

    /// `FallbackClear`: Ersatztunnel aufheben.
    fn fallback_clear(&mut self, a: &mut Vec<Action>) {
        if !self.st.fallback_active {
            return;
        }
        self.st.fallback_active = false;
        log(
            a,
            Level::Info,
            cfmt(
                t("Ersatztunnel aufgehoben (statt «%ls»): Automatik entscheidet wieder."),
                &[Arg::S(&self.st.fallback_from)],
            ),
        );
        self.st.fallback_from.clear();
    }

    fn request(&mut self, r: Request, w: &World, a: &mut Vec<Action>) {
        let who = r.who.as_str();
        let switching = matches!(
            r.kind,
            ReqKind::Connect(_) | ReqKind::Disconnect | ReqKind::Auto | ReqKind::Pause(_) | ReqKind::Resume
        );
        // Waehrend der Portal-Anmeldung keine anderen Schaltbefehle: der Tunnel muss aus bleiben.
        if self.st.portal_active && switching {
            a.push(Action::Reply(t("ERR\tDie Portal-Anmeldung läuft noch. Bitte zuerst beenden.").to_string()));
            return;
        }
        match r.kind {
            ReqKind::Connect(name) => self.manual_switch(Some(name), who, w, a),
            ReqKind::Disconnect => self.manual_switch(None, who, w, a),
            ReqKind::Auto => {
                log(a, Level::Info, cfmt(t("Zurück zur Automatik. Benutzer: %ls"), &[Arg::S(who)]));
                self.fallback_clear(a);
                self.st.manual = false;
                if self.st.paused_until == 0 {
                    self.evaluate(false, Some("OK".to_string()), w, a);
                } else {
                    a.push(Action::Pulse);
                    a.push(Action::Reply("OK".to_string()));
                }
            }
            ReqKind::Pause(arg) => {
                let w16: Vec<u16> = arg.encode_utf16().collect();
                match wgas_core::validate::parse_uint(&w16).filter(|&m| m <= 1440) {
                    Some(m) => self.pause(m, who, w, a),
                    None => a.push(Action::Reply(t("ERR\tMinuten 0..1440.").to_string())),
                }
            }
            ReqKind::Resume => self.pause(0, who, w, a),
            ReqKind::PortalStart(browser) => self.portal_start(&browser, who, w, a),
            // nicht aktiv: nichts zu tun
            ReqKind::PortalStop => self.end_portal(portal::PORTAL_END_CANCEL, Some("OK".to_string()), w, a),
            // Status (Task 10)
            ReqKind::Status | ReqKind::Unknown => a.push(Action::Reply(t("ERR\tUnbekannter Befehl.").to_string())),
        }
    }

    /// connect/disconnect: manuelle Wahl gilt bis zum naechsten echten Netzwechsel.
    fn manual_switch(&mut self, name: Option<String>, who: &str, w: &World, a: &mut Vec<Action>) {
        if let Some(n) = &name {
            let nw: Vec<u16> = n.encode_utf16().collect();
            let known = w.tunnels.iter().any(|(k, _)| {
                let kw: Vec<u16> = k.encode_utf16().collect();
                wgas_core::validate::str_ieq(&kw, &nw)
            });
            if !wgas_core::validate::is_valid_tunnel_name(&nw) || !known {
                a.push(Action::Reply(t("ERR\tUnbekannter Tunnel.").to_string()));
                return;
            }
        }
        self.fallback_clear(a);
        self.st.manual = true;
        self.st.manual_fp = self.st.last_fp;
        self.st.manual_fp_pending = !self.st.last_fp_valid;
        self.st.manual_tunnel = name.unwrap_or_default();
        self.st.last_target = self.st.manual_tunnel.clone();
        if self.st.manual_tunnel.is_empty() {
            log(
                a,
                Level::Info,
                cfmt(t("Manuell getrennt (gilt bis zum nächsten Netzwechsel). Benutzer: %ls"), &[Arg::S(who)]),
            );
        } else {
            log(
                a,
                Level::Info,
                cfmt(
                    t("Manuell verbunden: «%ls» (gilt bis zum nächsten Netzwechsel). Benutzer: %ls"),
                    &[Arg::S(&self.st.manual_tunnel), Arg::S(who)],
                ),
            );
        }
        self.cancel(Timer::Captive, a);
        // Trennen hebt die Sperre auf; Verbinden sperrt im fremden Netz, bis der Tunnel laeuft (switching).
        let (m, untrusted, fp) = (self.st.manual_tunnel.clone(), self.st.last_decision.tunnel >= 0, self.st.last_fp);
        self.guard_before(&m, untrusted, fp, w, a);
        let target = Some(self.st.manual_tunnel.clone()).filter(|s| !s.is_empty());
        a.push(Action::Apply { target, why: t("(manuell)").to_string(), t0_ms: w.now_ms });
        self.pending = Some(Pending::Manual);
    }

    /// `SetPause` (0 = fortsetzen) und anschliessende Auswertung wie in `HandleRequest`.
    fn pause(&mut self, minutes: u32, who: &str, w: &World, a: &mut Vec<Action>) {
        if minutes == 0 {
            self.fallback_clear(a); // Fortsetzen ist eine Benutzeraktion
            self.cancel(Timer::Pause, a);
            if self.st.paused_until != 0 {
                log(a, Level::Info, cfmt(t("Pause aufgehoben. Benutzer: %ls"), &[Arg::S(who)]));
            }
            self.st.paused_until = 0;
            self.st.manual = false; // Automatik fortsetzen hebt auch eine manuelle Wahl auf
            self.evaluate(false, Some("OK".to_string()), w, a);
            return;
        }
        let until = w.now_ft.saturating_add(u64::from(minutes).saturating_mul(60 * 10_000_000));
        // Zuerst der Zeitgeber: ohne ihn keine Pause (sie endete nie)
        let e = self.platform.arm_pause(until);
        if e != 0 {
            log(a, Level::Error, cfmt(t("Pause konnte nicht gesetzt werden (Fehler %lu)."), &[Arg::U(e.into())]));
            let sys = crate::cli::common::sys_message(e);
            a.push(Action::Reply(cfmt(
                t("ERR	Pause konnte nicht gesetzt werden: %ls (Fehler %lu). Bitte erneut versuchen."),
                &[Arg::S(if sys.is_empty() { "-" } else { &sys }), Arg::U(e.into())],
            )));
            return;
        }
        self.st.paused_until = until;
        self.cancel(Timer::Debounce, a);
        self.cancel(Timer::Retry, a);
        self.st.start_err = 0;
        self.st.retry_at = 0;
        self.cancel(Timer::Captive, a);
        self.health_stop(a); // waehrend der Pause ist der Dienst nicht zustaendig
        self.fallback_clear(a);
        self.guard_switch_end(a);
        self.guard_sync(w, a); // Pause hebt die Sperre immer auf
        log(
            a,
            Level::Info,
            cfmt(
                t("Automatik pausiert bis %ls. Benutzer: %ls"),
                &[Arg::S(&crate::cli::status_time(until)), Arg::S(who)],
            ),
        );
        a.push(Action::Pulse);
        a.push(Action::Reply("OK".to_string()));
    }
}

/// Text auf hoechstens `max` UTF-16-Einheiten kuerzen (wie `_TRUNCATE` in einem festen Puffer).
pub(crate) fn truncate_units(s: &str, max: usize) -> String {
    let w: Vec<u16> = s.encode_utf16().take(max).collect();
    String::from_utf16_lossy(&w)
}

/// Netz und Konnektivitaet zum Ereignis: frisch abgefragt, falls die Hauptschleife das anbietet.
pub(crate) fn measure(w: &World) -> (Snapshot, Connectivity) {
    match &w.refresh {
        Some(f) => f(),
        None => (w.snap.clone(), w.conn),
    }
}
